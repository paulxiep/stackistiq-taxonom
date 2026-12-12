# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Folders -> project tree -> repositories -> files. Standard library only, read-only.

The tree keeps every folder the user gave, in its place:
- tops are the given folders that aren't inside another given folder, in the order given; no
  parent folder is ever added;
- below them: given folders, repository roots, and the plain folders between a given folder and
  the repositories inside it (group nodes, which hold no files);
- every file belongs to exactly one node: the deepest node of its repository containing it.

A repository is a git repository, or a folder outside git with a manifest (the top-most one),
or a given folder with neither inside or around it. A git repository around a given folder that
holds nothing under it (a home-folder dotfiles repository) is not its repository: the folder is
scanned as a folder outside git. Whether it holds something there is read from the scanned
commit (D31: a staged deletion or an untracked file changes nothing), plus, in an unfiltered
scan, which reads the working tree by design, the index. Each checkout's HEAD is resolved once,
here, and every later read uses that commit. Clones of one repository (same fingerprint, or a
shallow clone sharing commits or its remote with another checkout) are read once, from one
checkout chosen deterministically; the others are kept as `duplicates` so their own commits and
diverged files can be accounted for (scan.py).

Nested repositories (submodules included) under a path Linguist or .gitattributes mark vendored
are third-party code: no node, no lines, no commits, unless given directly.

Fingerprints never make a path guessable (D17): a folder outside git is identified by its file
list and sizes, a remote without its credentials, and with --anonymise every fingerprint is an
HMAC under a key made for the run.

Names never come from folders above a given folder: nodes are named after their own folder, and
a repository whose root is above a given folder takes that folder's name.

An inventory lists one repository's files with their owning node, from the working tree (git's
tracked + untracked-not-ignored files, or a directory walk outside git) or from a fixed git
revision (ls-tree + cat-file). Tracked files are always listed (Linguist's rules and
.gitattributes decide downstream what is vendored); the hand-written directory list only prunes
untracked files and directory walks, by exact folder name."""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import os
import secrets
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

from common import slug
from gitcmd import (BlobReader, check_attr, check_attr_at, commit_parents, enclosing_git_root, fingerprint,
                    git_remote, has_git, head_state, is_ancestor, is_partial_clone, is_shallow, known_commits,
                    ls_tree, repo_files, tracks_under)
from history import shallow_commits
from loc import LINGUIST_ATTRS

PROJECT_MARKERS = {
    "package.json", "deno.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "requirements.in", "Pipfile",
    "Cargo.toml", "go.mod", "Gemfile", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts",
    "mix.exs", "pubspec.yaml", "build.sbt",
}
PROJECT_MARKER_GLOBS = ("*.csproj", "*.sln", "*.fsproj")


def is_marker_dir(names) -> bool:
    names = set(names)
    return bool(names & PROJECT_MARKERS) or any(fnmatch.fnmatch(n, g) for n in names for g in PROJECT_MARKER_GLOBS)


# ----------------------------------------------------------------------------- tree model

@dataclass
class Repo:
    """A scanned codebase. root is the checkout that was read (absolute; never in the artifact)."""
    root: Path
    git: bool
    fingerprint: dict
    history: str = "none"  # full | shallow | none
    scope: str = "all"
    id: str = ""
    name: str = ""  # display name: the read checkout's folder name, or "Repo N" when anonymised
    selected: list[str] = field(default_factory=list)  # repo-relative folders read ("" = the whole repo)
    exclude: list[str] = field(default_factory=list)  # repo-relative roots of nested repositories (read separately)
    duplicates: list[Path] = field(default_factory=list)  # other checkouts of the same repository, not read
    explicit: bool = False  # the checkout, or a folder inside it, was given
    vendored_nested: list[str] = field(default_factory=list)  # repo-relative roots of vendored nested repos (left out)
    head: str | None = None  # the commit HEAD named when the tree was built: every later read uses it
    head_problem: str | None = None  # "unreadable": HEAD names a commit the repository can't read (D33)
    dup_heads: dict[str, str | None] = field(default_factory=dict)  # str(duplicate root) -> its HEAD commit
    incomplete: str | None = None  # D33: "unreadable" | "missing_objects" | "time_budget" (set by the scan)
    lineage: str = ""  # checkouts of one project lineage (same root commit, or a shallow clone of it) share it (D42)
    lineage_checkouts: list[Path] = field(default_factory=list)  # every checkout of the lineage found (D42)
    identity: tuple[str, bytes | None] | None = None  # the lineage's identity map (set by the scan, D42)
    identity_unreadable: frozenset[str] = frozenset()  # lineage checkouts (str(root)) whose committed map can't be read (D52)
    identity_conflicts: object = None  # history.IdentityConflicts: raw identities diverged members map differently (D56)

    @property
    def git_root(self) -> Path | None:
        return self.root if self.git else None


@dataclass
class Node:
    path: Path  # absolute folder (never in the artifact)
    given: bool
    id: str = ""
    name: str = ""
    parent: str | None = None
    repo: str | None = None  # id of the repository whose files this node holds; None for a group node
    rel: str | None = None  # folder relative to the repository root ("" = its root)
    children: list[str] = field(default_factory=list)
    anonymised: bool = False


class Tree:
    def __init__(self, nodes: list[Node], repos: list[Repo], notes: list[str]):
        self.nodes = nodes  # tree order: each parent before its children
        self.repos = repos  # in order of first appearance in the tree
        self.notes = notes
        self.by_id = {n.id: n for n in nodes}
        self.repo_by_id = {r.id: r for r in repos}
        # repo id -> [(repo-relative folder, node id)], deepest first
        self._owners: dict[str, list[tuple[str, str]]] = {}
        for n in nodes:
            if n.repo is not None:
                self._owners.setdefault(n.repo, []).append((n.rel or "", n.id))
        for owners in self._owners.values():
            owners.sort(key=lambda o: (-len(o[0]), o[0]))

    def node_of_path(self, repo: str, rel: str) -> str | None:
        """The deepest node of `repo` containing the repo-relative path `rel`, or None."""
        for folder, nid in self._owners.get(repo, ()):
            if not folder or rel == folder or rel.startswith(folder + "/"):
                return nid
        return None

    def nodes_of(self, repo: str) -> list[Node]:
        return [self.by_id[nid] for _, nid in self._owners.get(repo, ())]

    def subtree(self, nid: str) -> list[str]:
        out, stack = [], [nid]
        while stack:
            cur = stack.pop()
            out.append(cur)
            stack.extend(reversed(self.by_id[cur].children))
        return out

    def node_relative(self, nid: str, repo_rel: str) -> str:
        """A repo-relative path made relative to the node's folder (evidence refs)."""
        folder = self.by_id[nid].rel or ""
        return repo_rel[len(folder) + 1:] if folder and repo_rel.startswith(folder + "/") else repo_rel


@dataclass
class _Spot:
    root: Path
    git: bool
    explicit: bool = False
    dropped: bool = False
    repo: Repo | None = None


class Heads:
    """Each checkout's HEAD, resolved once per scan (gitcmd.head_state)."""

    def __init__(self) -> None:
        self._got: dict[Path, tuple[str | None, str | None]] = {}

    def state(self, root: Path) -> tuple[str | None, str | None]:
        if root not in self._got:
            self._got[root] = head_state(root)
        return self._got[root]

    def __call__(self, root: Path) -> str | None:
        return self.state(root)[0]


def _holds(repo: Path, rel: str, committed: bool, heads: Heads) -> bool:
    """Whether the repository holds files under `rel` (gitcmd.tracks_under): in the scanned
    commit, and in an unfiltered scan also in the index. Unknown (an unreadable commit) counts
    as held: the folder stays in the repository, which is then flagged incomplete (D33)."""
    head, problem = heads.state(repo)
    got = tracks_under(repo, rel, head, index=not committed)
    return got is not False or problem is not None


def _find_spots(root: Path, vendor_dirs: set[str], notes: list[str] | None = None, committed: bool = False,
                heads: Heads | None = None) -> list[tuple[Path, bool]]:
    """Repository roots at, inside, or (for a given sub-folder of a repository) around `root`.
    A git repository starts at its .git (a folder or a gitfile); outside git the top-most folder
    with a manifest starts one. Nested repositories are found from the filesystem and the
    scanned commit only, never from ignore rules (D41): info/exclude, .gitignore,
    core.excludesFile and global ignore files can't hide one. The walk prunes only the fixed list
    of heavy folders, by exact name (vendor_dirs: node_modules, .venv...), and walks one of them
    anyway when the repository around it holds files or submodules (gitlinks) there."""
    heads = heads or Heads()
    found: list[tuple[Path, bool]] = []
    owner: dict[str, Path | None] = {}
    outer = enclosing_git_root(root)
    if outer is not None and not has_git(root):
        if _holds(outer, root.relative_to(outer).as_posix(), committed, heads):
            found.append((outer, True))
            owner[str(root)] = outer
        elif notes is not None:
            notes.append(f"{root} is inside the git repository {outer}, which doesn't track it"
                         f"{' in the scanned commit' if committed else ''}: scanned as a folder outside git")

    def walk_vendor_dir(path: str, current: Path | None) -> bool:
        if current is None or not has_git(current):
            return False
        return _holds(current, Path(path).relative_to(current).as_posix(), committed, heads)

    for dirpath, dirnames, filenames in os.walk(str(root)):
        current = owner.get(dirpath)
        is_git = ".git" in dirnames or ".git" in filenames
        if (is_git or (current is None and is_marker_dir(filenames))) and (current is None or str(current) != dirpath):
            current = Path(dirpath)
            found.append((current, is_git))
        dirnames[:] = sorted(n for n in dirnames if n != ".git"
                             and (n not in vendor_dirs or walk_vendor_dir(os.path.join(dirpath, n), current)))
        for n in dirnames:
            owner[os.path.join(dirpath, n)] = current
    return found


def display_name(name: str) -> str:
    """A folder name as text: bytes that aren't UTF-8 (kept as surrogate escapes) become U+FFFD."""
    return name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _vendored_dir(outer: "_Spot", rel: str, vendored: Callable[[str], bool] | None, committed: bool = False,
                  heads: Heads | None = None) -> bool:
    """A folder of `outer` that .gitattributes (linguist-vendored, which wins) or Linguist's
    vendored paths mark third-party: the scanned commit's .gitattributes in a contributor scan
    (D31), the working tree's in an unfiltered one."""
    if outer.git:
        head = (heads or Heads())(outer.root) if committed else None
        if committed and head is None:
            values: dict = {}
        elif committed:
            values = check_attr_at(outer.root, [f"{rel}/x"], ["linguist-vendored"], head) or {}
        else:
            values = check_attr(outer.root, [f"{rel}/x"], ["linguist-vendored"])
        value = values.get(f"{rel}/x", {}).get("linguist-vendored")
        if value in ("set", "true"):
            return True
        if value in ("unset", "false"):
            return False
    return bool(vendored and vendored(rel + "/"))


def _anchors(s: "_Spot", heads: Heads) -> list[str]:
    """Commits that identify a shallow clone's history: HEAD, the cut commits and their parents."""
    out = [h] if (h := heads(s.root)) else []
    for c in shallow_commits(s.root):
        out.append(c)
        out += list(commit_parents(s.root, c) or ())
    return out


def canonical_path(p: Path) -> str:
    """A path as compared for every order decision (D43, D56): NFC, "/", by code point."""
    return unicodedata.normalize("NFC", Path(p).as_posix())


def _inside(path: Path, folder: Path) -> bool:
    return path != folder and path.is_relative_to(folder)


def build_tree(given: list[Path], vendor_dirs: set[str], anonymise: bool = False,
               vendored: Callable[[str], bool] | None = None, fingerprints: dict[Path, dict] | None = None,
               committed: bool = False) -> Tree:
    """The project tree for resolved, de-duplicated folders in the order they were given.
    `vendored` is Linguist's vendored-path test (repo-relative); `fingerprints` replaces the path
    hash of a given folder outside git (an extracted zip: its content hash). `committed` (a
    contributor scan): what a repository holds is read from its HEAD commit only (D31)."""
    notes: list[str] = []
    heads = Heads()
    given_set = set(given)
    scan_roots = [g for g in given if not any(_inside(g, h) for h in given)]

    spots: dict[Path, _Spot] = {}
    for root in scan_roots:
        for path, git in _find_spots(root, vendor_dirs, notes, committed, heads):
            spots.setdefault(path, _Spot(path, git))
    for g in given:  # a given folder with no repository in or around it is one itself
        if not any(g.is_relative_to(s) or s.is_relative_to(g) for s in spots):
            spots[g] = _Spot(g, False)

    # Nested repositories (submodules included) under a vendored path of the repository around
    # them are third-party code: left out entirely, unless a folder at or inside them, or between
    # them and that repository, was given.
    vendored_out: dict[Path, Path] = {}  # left-out root -> the repository it sits in
    for s in sorted(spots.values(), key=lambda s: len(s.root.parts)):
        outers = [o for o in spots.values() if _inside(s.root, o.root)]
        if not outers:
            continue
        outer = max(outers, key=lambda o: len(o.root.parts))
        if any(g.is_relative_to(s.root) or (_inside(s.root, g) and _inside(g, outer.root)) for g in given):
            continue  # given directly
        if (v := next((v for v in vendored_out if _inside(s.root, v)), None)) is not None:
            vendored_out[s.root] = vendored_out[v]  # inside a left-out repository
        elif _vendored_dir(outer, s.root.relative_to(outer.root).as_posix(), vendored, committed, heads):
            vendored_out[s.root] = outer.root
            notes.append(f"{s.root} is a repository under a vendored path of {outer.root}: third-party code, left out")
    for v in vendored_out:
        del spots[v]

    # Repositories, with clones of one repository read from one checkout.
    chosen: dict[Path, _Spot] = {}  # root of a checkout that isn't read -> the checkout read instead
    by_fp: dict[tuple[str, str], list[_Spot]] = {}
    for s in sorted(spots.values(), key=lambda s: str(s.root)):
        s.explicit = s.root in given_set or any(g.is_relative_to(s.root) for g in given)
        fp = fingerprint(s.root, s.root if s.git else None, vendor_dirs, heads(s.root) if s.git else None)
        if not s.git and fingerprints and s.root in fingerprints:
            fp = fingerprints[s.root]
        history = ("shallow" if is_shallow(s.root) else "full") if s.git else "none"
        s.repo = Repo(s.root, s.git, fp, history, explicit=s.explicit)
        if s.git:
            s.repo.head, s.repo.head_problem = heads.state(s.root)
        if fp["kind"] != "path-hash":
            by_fp.setdefault((fp["kind"], fp["value"]), []).append(s)

    # Candidates for one repository: the same fingerprint, or (a shallow clone's fingerprint can't
    # be its root commit, see gitcmd.fingerprint) a shallow clone whose HEAD, cut commits or their
    # parents another checkout holds, or which shares its remote. They are read as one only when
    # they are the same history (D4'): equal HEADs, or one behind the other. Diverged checkouts
    # stay separate repositories.
    group: dict[Path, Path] = {}

    def find(x: Path) -> Path:
        while group.get(x, x) != x:
            x = group[x]
        return x

    def union(a: Path, b: Path) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            group[max(ra, rb, key=str)] = min(ra, rb, key=str)

    for clones in by_fp.values():
        for other in clones[1:]:
            union(clones[0].root, other.root)
    gits = sorted((s for s in spots.values() if s.git), key=lambda s: str(s.root))
    for s in gits:
        if s.repo.history != "shallow":  # type: ignore[union-attr]
            continue
        anchors, remote = _anchors(s, heads), git_remote(s.root)
        for t in gits:
            if t is s or find(t.root) == find(s.root):
                continue
            if (remote and git_remote(t.root) == remote) or known_commits(t.root, anchors):
                union(s.root, t.root)
    # D42: the checkouts of one project lineage (the candidates above: one root commit, or a
    # shallow clone of it) resolve identities through one combined identity map (scan.py).
    lineage_of: dict[Path, list[Path]] = {}
    for s in gits:
        lineage_of.setdefault(find(s.root), []).append(s.root)
    for s in gits:
        s.repo.lineage = str(find(s.root))  # type: ignore[union-attr]
        s.repo.lineage_checkouts = sorted(lineage_of[find(s.root)], key=str)  # type: ignore[union-attr]

    def drop(other: _Spot, keep: _Spot) -> None:
        other.dropped = True
        chosen[other.root] = keep
        keep.repo.duplicates.append(other.root)  # type: ignore[union-attr]
        keep.repo.dup_heads[str(other.root)] = heads(other.root)  # type: ignore[union-attr]
        notes.append(f"{other.root} is the same repository as {keep.root}; read once from {keep.root}")

    # D56: ancestry decides, never commit time or input order. Checkouts of one repository are
    # read as one only when they are the same history (D4': equal HEADs, or one an ancestor of
    # the other); the one read is the checkout whose HEAD contains every other member's. Among
    # equal HEADs: a complete history before a shallow one, a checkout with all its objects
    # before a partial clone (D22, D52: what it lacks is never fetched), then canonical path
    # (NFC, "/", by code point).
    partial: dict[Path, bool] = {}

    def is_partial(root: Path) -> bool:
        if root not in partial:
            partial[root] = is_partial_clone(root)
        return partial[root]

    def tie(s: _Spot) -> tuple:
        return (s.repo.history == "shallow", is_partial(s.root), canonical_path(s.root))  # type: ignore[union-attr]

    def behind(a: _Spot, b: _Spot) -> bool:
        """a's HEAD is b's, or an ancestor of it (asked in b, which holds both if it's true)."""
        ha, hb = heads(a.root), heads(b.root)
        return ha is not None and hb is not None and (ha == hb or is_ancestor(b.root, ha, hb))

    def same_history(a: _Spot, b: _Spot) -> bool:
        return behind(a, b) or behind(b, a)

    members: dict[Path, list[_Spot]] = {}
    for s in gits:
        members.setdefault(find(s.root), []).append(s)
    for candidates in members.values():
        if len(candidates) < 2:
            continue
        clusters: list[list[_Spot]] = []
        for s in sorted(candidates, key=lambda s: canonical_path(s.root)):
            home = next((c for c in clusters if all(same_history(s, t) for t in c)), None)
            if home is None:
                clusters.append([s])
            else:
                home.append(s)
        for clones in clusters:
            if len(clones) < 2:
                continue
            # The members are pairwise ancestor-related, so one HEAD contains all the others
            # (several when HEADs are equal). Decided on a fixed snapshot of the members: the
            # key never reads the list being sorted.
            snapshot = list(clones)
            tops = [s for s in snapshot if all(behind(t, s) for t in snapshot)]
            keep = min(tops or snapshot, key=tie)
            for other in sorted((s for s in snapshot if s is not keep), key=lambda s: canonical_path(s.root)):
                drop(other, keep)
        if len(clusters) > 1:
            notes.append("diverged checkouts of one repository, scanned as separate repositories: "
                         + ", ".join(str(c[0].root) for c in clusters))

    def read_from(root: Path) -> _Spot:
        """The checkout read for a checkout that isn't (following a dropped one's own choice)."""
        keep = chosen[root]
        while keep.dropped:
            keep = chosen[keep.root]
        return keep

    deepest = sorted(spots.values(), key=lambda s: -len(s.root.parts))

    def spot_of(path: Path) -> _Spot | None:
        return next((s for s in deepest if path.is_relative_to(s.root)), None)

    # Nodes: given folders, repository roots inside them, and the plain folders in between.
    paths: dict[Path, bool] = {g: True for g in given}
    for s in spots.values():
        if not any(s.root.is_relative_to(g) for g in given):
            continue  # a repository around a given sub-folder: the sub-folder is the node
        paths.setdefault(s.root, False)
        if s.root in given_set:
            continue
        for a in s.root.parents:  # up to the nearest given folder (one exists: see above)
            if a in given_set:
                break
            if not any(_inside(a, t.root) for t in spots.values()):
                paths.setdefault(a, False)

    nodes: dict[Path, Node] = {}
    node_spot: dict[Path, _Spot] = {}
    shown_root: dict[Path, Path] = {}  # node -> the checkout its name is taken from, when not the one read
    for p, is_given in paths.items():
        n = Node(p, is_given)
        s = spot_of(p)
        if s is not None and not s.dropped:
            node_spot[p] = s
            n.rel = p.relative_to(s.root).as_posix() if p != s.root else ""
        elif s is not None and is_given:
            # A given folder in a clone that isn't read: the same repo-relative folder of the
            # checkout that is read. It keeps its place and name in the tree.
            # D51: whether the folder is there is read from the read checkout's commit (ls-tree at
            # its HEAD), never its index or working tree: a staged deletion or an untracked folder
            # changes nothing. Unknown (an unreadable commit) keeps it, flagged incomplete (D33).
            keep, rel = read_from(s.root), p.relative_to(s.root).as_posix() if p != s.root else ""
            if _holds(keep.root, rel, True, heads) if rel else True:
                node_spot[p], n.rel, shown_root[p] = keep, rel, s.root
            else:
                notes.append(f"{p}: {rel} isn't in {keep.root}, the checkout read for this repository "
                              f"(different revisions?); left out")
                n.given = False  # explained by the note above
        nodes[p] = n
    # Two given folders that map onto the same folder of one checkout: read once, in the first.
    owner: dict[tuple[Path, str], Path] = {}
    for p in sorted(node_spot, key=lambda p: (p in shown_root, list(paths).index(p))):
        key = (node_spot[p].root, nodes[p].rel or "")
        if key in owner:
            notes.append(f"{p} is the same folder of the same repository as {owner[key]}; read once from {owner[key]}")
            del node_spot[p]
            nodes[p].rel = None
            nodes[p].given = False  # explained by the note above
            shown_root.pop(p, None)
        else:
            owner[key] = p

    def parent_of(p: Path) -> Path | None:
        return next((a for a in p.parents if a in nodes), None)

    # Drop group nodes with no repository below them (e.g. a clone read from another checkout).
    holding = set(node_spot)
    keep_paths = set(holding)
    for p in holding:
        a = parent_of(p)
        while a is not None:
            keep_paths.add(a)
            a = parent_of(a)
    for p in nodes:
        if p not in keep_paths and nodes[p].given:
            notes.append(f"{p} holds no repository that is read here; left out of the tree")
    nodes = {p: n for p, n in nodes.items() if p in keep_paths}

    # Tree order: tops in the order given, children by folder name.
    children: dict[Path | None, list[Path]] = {}
    for p in nodes:
        children.setdefault(parent_of(p), []).append(p)
    order: list[Path] = []
    tops = [g for g in given if g in nodes and parent_of(g) is None]

    def visit(p: Path) -> None:
        order.append(p)
        for c in sorted(children.get(p, []), key=lambda c: (c.name, str(c))):
            visit(c)

    for t in tops:
        visit(t)

    repos: list[Repo] = []
    used: set[str] = set()
    for i, p in enumerate(order, 1):
        n = nodes[p]
        par = parent_of(p)
        s = node_spot.get(p)
        if s is not None and s.repo is not None:
            if not s.repo.id:
                s.repo.id = f"repo-{len(repos) + 1}"
                s.repo.name = f"Repo {len(repos) + 1}" if anonymise else display_name(s.repo.root.name)
                repos.append(s.repo)
            n.repo = s.repo.id
        if anonymise:
            n.name, base = f"Project {i}", f"project-{i}"
        else:
            n.name = display_name(p.name)  # its own folder: never one above a given folder
            base = slug(n.name)
        nid, k = base, 2
        while nid in used:
            nid, k = f"{base}-{k}", k + 1
        used.add(nid)
        n.id = nid
        n.anonymised = anonymise
    for p in order:
        par = parent_of(p)
        if par is not None:
            nodes[p].parent = nodes[par].id
            nodes[par].children.append(nodes[p].id)
    # A repository whose root is above all of its given folders is named after them, never after
    # a folder above them: its top given folders' node names in tree order, joined with " + "
    # ("api + web"; one folder: its name). Node names are already neutral with --anonymise.
    for r in repos:
        if any(r.root.is_relative_to(g) for g in given):
            continue
        mine = [p for p in order if nodes[p].given and nodes[p].repo == r.id]
        tops_of = [p for p in mine if not any(_inside(p, q) for q in mine)]
        if tops_of:
            r.name = " + ".join(nodes[p].name for p in tops_of)

    for r in repos:
        own = [nodes[p] for p in order if nodes[p].repo == r.id]
        rels = sorted({n.rel or "" for n in own}, key=lambda x: (len(x), x))
        r.selected = []
        for rel in rels:  # the minimal set of folders covering the repo's nodes
            if not any(rel == s or not s or rel.startswith(s + "/") for s in r.selected):
                r.selected.append(rel)
        r.exclude = sorted({t.root.relative_to(r.root).as_posix() for t in spots.values() if _inside(t.root, r.root)}
                           | {v.relative_to(r.root).as_posix() for v in vendored_out if _inside(v, r.root)})
        r.vendored_nested = sorted(v.relative_to(r.root).as_posix() for v, o in vendored_out.items() if o == r.root)
    # D28: fingerprints stay distinct within the artifact: diverged checkouts of one repository
    # share a root commit, and identical folders outside git share their content hash. Later
    # ones (in tree order) get a counter suffix.
    taken: dict[tuple[str, str], int] = {}
    for r in repos:
        key = (r.fingerprint["kind"], r.fingerprint["value"])
        taken[key] = taken.get(key, 0) + 1
        if taken[key] > 1:
            value = r.fingerprint["value"]
            suffix = f"{taken[key]:02x}"
            value = (value if len(value) + len(suffix) <= 64 else value[:64 - len(suffix)]) + suffix
            r.fingerprint = {"kind": r.fingerprint["kind"], "value": value}
    if anonymise:
        # D17: no fingerprint can be looked up or guessed: each is an HMAC under a key made for
        # this run, so equal fingerprints stay equal within the artifact and match nothing else.
        key = secrets.token_bytes(32)
        for r in repos:
            fp = r.fingerprint
            digest = hmac.new(key, f"{fp['kind']}\0{fp['value']}".encode("utf-8"), hashlib.sha256).hexdigest()[:40]
            r.fingerprint = {"kind": fp["kind"], "value": digest}
    return Tree([nodes[p] for p in order], repos, notes)


# ----------------------------------------------------------------------------- inventory

@dataclass(frozen=True)
class FileItem:
    path: str  # repo-relative, "/"-separated
    node: str  # owning node id
    size: int | None  # bytes, when known without reading
    parent: str  # name of the folder holding the file (the repository folder for top-level files)
    reader: Callable[[], bytes | None] = field(repr=False, compare=False)

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    def read(self) -> bytes | None:
        return self.reader()


class Inventory:
    """One repository's files, sorted by path. mode: 'worktree' or 'revision'; listing: how the
    files were listed ('git', 'walk' or 'revision')."""

    def __init__(self, repo: Repo, files: list[FileItem], mode: str, listing: str, rev: str | None = None,
                 blobs: BlobReader | None = None):
        self.repo, self.files, self.mode, self.listing, self.rev = repo, files, mode, listing, rev
        self._blobs = blobs
        self._paths = {f.path for f in files}
        self._attrs: dict[str, dict[str, str]] | None = None
        self.attributes_unknown = False  # a committed .gitattributes can't be read (D33)

    def __iter__(self) -> Iterator[FileItem]:
        return iter(self.files)

    def __len__(self) -> int:
        return len(self.files)

    def __enter__(self) -> "Inventory":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def exists(self, rel: str) -> bool:
        return rel in self._paths

    def attributes(self) -> dict[str, dict[str, str]]:
        """.gitattributes linguist-* values per path (git repositories only)."""
        if self._attrs is None:
            self._attrs = {}
            if self.repo.git and self.files and self.rev is not None:
                got = check_attr_at(self.repo.root, [f.path for f in self.files], LINGUIST_ATTRS, self.rev, blobs=self._blobs)
                self.attributes_unknown = got is None
                self._attrs = got or {}
            elif self.repo.git and self.files:
                self._attrs = check_attr(self.repo.root, [f.path for f in self.files], LINGUIST_ATTRS)
        return self._attrs

    @property
    def missing_objects(self) -> bool:
        """A blob or tree of the revision couldn't be read (D33: the repository is incomplete)."""
        return self.attributes_unknown or bool(self._blobs is not None and self._blobs.missing)

    def close(self) -> None:
        if self._blobs is not None:
            self._blobs.close()


def _keep(rel: str, repo: Repo) -> bool:
    """Not in a nested repository (read separately, or left out as vendored)."""
    return not any(rel == e or rel.startswith(e + "/") for e in repo.exclude)


def _vendor_dir_file(rel: str, vendor_dirs: set[str]) -> bool:
    """An untracked file inside a folder on the hand-written list (exact folder names)."""
    return any(p in vendor_dirs for p in rel.split("/")[:-1])


def _parent_name(rel: str, repo: Repo) -> str:
    parts = rel.split("/")
    return parts[-2] if len(parts) > 1 else display_name(repo.root.name)


def _disk_reader(path: str) -> Callable[[], bytes | None]:
    def read() -> bytes | None:
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            return None
    return read


def worktree_inventory(tree: Tree, repo: Repo, vendor_dirs: set[str]) -> Inventory:
    """The working tree: inside git the files git knows (tracked plus untracked-not-ignored, so
    uncommitted work counts); elsewhere a directory walk. Symlinks and special files are skipped."""
    found = repo_files(repo.root, repo.selected) if repo.git else None
    listing = "git"
    listed: list[str] | None = None
    if found is not None:
        tracked, untracked = found
        listed = sorted(tracked + [u for u in untracked if not _vendor_dir_file(u, vendor_dirs)])
    if listed is None:
        listing, listed = "walk", []
        for sel in repo.selected or [""]:
            base = repo.root / sel if sel else repo.root
            for dirpath, dirnames, filenames in os.walk(str(base)):
                dirnames[:] = sorted(n for n in dirnames if n not in vendor_dirs and n != ".git")
                rel_dir = Path(dirpath).relative_to(repo.root).as_posix()
                for name in filenames:
                    if name != ".git":  # a gitfile (a repository git refuses is walked: D39)
                        listed.append(name if rel_dir == "." else f"{rel_dir}/{name}")
        listed = sorted(set(listed))
    files = []
    for rel in listed:
        if not _keep(rel, repo) or (nid := tree.node_of_path(repo.id, rel)) is None:
            continue
        abs_path = os.path.join(str(repo.root), *rel.split("/"))
        try:
            st = os.lstat(abs_path)
        except OSError:
            continue  # deleted but still tracked
        if not stat.S_ISREG(st.st_mode):
            continue
        files.append(FileItem(rel, nid, st.st_size, _parent_name(rel, repo), _disk_reader(abs_path)))
    return Inventory(repo, files, "worktree", listing)


def revision_inventory(tree: Tree, repo: Repo, vendor_dirs: set[str], rev: str) -> Inventory | None:
    """The files at a fixed git revision, read from git's object store through the commit view
    (never the working tree or the index, D31). None if the revision can't be listed."""
    if not repo.git:
        return None
    blobs = ls_tree(repo.root, rev, repo.selected)
    if blobs is None:
        return None
    reader = BlobReader(repo.root)
    files = []
    for _mode, oid, size, rel in blobs:
        if not _keep(rel, repo) or (nid := tree.node_of_path(repo.id, rel)) is None:
            continue
        files.append(FileItem(rel, nid, size, _parent_name(rel, repo), lambda oid=oid: reader.read(oid)))
    return Inventory(repo, files, "revision", "revision", rev=rev, blobs=reader)
