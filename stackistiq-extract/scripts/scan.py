#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""stackistiq-extract scan: local folders -> draft stackistiq artifact.

Standard library only (Python 3.12, the highest version preinstalled across agent sandboxes).
Reads the taxonom JSON bundle and any number of folders (or .zip files), then:
- builds the project tree: the given folders are the tops, with repositories and the folders
  between them below (inventory.py); clones of one repository are read once;
- reads each repository's files once: inside git only the files git knows (tracked, plus
  untracked-not-ignored), so .gitignore'd data and build output are never read;
- counts lines of code per language and node, as GitHub Linguist decides which files count and
  with tokei's line model (loc.py);
- matches manifests, imports, file names, tool configuration and commands against taxonom
  detection hints, and checks whether each technology is actually used (usage.py);
- counts commits and merges per set of project nodes they touched (history.py).

Contributor scope (--contributor=VALUE, repeatable: an email or name:<Name>): for git repositories, only the selected
identities' work counts. HEAD is resolved once and everything is read at that commit, so a
contributor scan is a pure function of the scanned commit (D31): which folders a repository
holds, its files, its identity map (.mailmap), .gitattributes and .git-blame-ignore-revs all come
from the commit, never the index, the working tree or any git config; the identity map is the
union of the committed maps of every checkout of the project lineage (D42). Commits count when a
selected identity authored or co-authored them. Lines of code count when Git attributes the
surviving line to a selected author (git blame: the last change to a line); evidence counts when a
selected author made its fact true (what the file says: a package, a module, the technology a
command runs, a tool config), followed back through edits, moves, renames, merges and copies
(history.Provenance, D13); moved code follows the fact's own lines (D40). Bots, judged by the
identity written in the commit before any mailmap (D42), are never credited, unless that raw
identity is selected explicitly. A fact nobody can be credited with (a shallow cut, the walk's
time budget) keeps its observation, flagged not_checked. Folders outside git can't be attributed:
they stay scope "all" and renderers show them separately. --list-identities runs only the log
pass and writes the identities to the report, so the user can pick theirs first; each identity's
numbers are what a scan with --contributor <it> alone counts (D50: one eligibility calculation,
`eligible`, for the listing, contributor totals and commits[]).

Evidence history uses each revision's own resolution context (D47: local modules, workspace
packages and path aliases as they were at that commit, built from the whole repository, D48), so
replacing a local module with the real dependency is a transition credited to whoever did it.

Checkouts of one repository are read once, from one checkout, when they are the same history (equal
HEADs, or one behind the other). Diverged checkouts (two apps started from one starter, two clones
that went their own ways) are separate repositories with their own files and lines (D4'); a commit
they share (the same hash, or the same rebase identity: patch-id, author and author date) counts
once, at the checkout where it qualifies (D32: a selected author, and a selected folder it touches
there) whose given path sorts first (D43), whatever order the folders were given in; copies
inside one checkout are separate commits, matched one to one across checkouts.

A repository whose commit, objects or attribution can't be fully read, or that git refuses to
open, stays in the artifact with its folders, flagged `incomplete` (D33, D39): its numbers are
lower bounds, never "no work". A contributor-scoped repository is left out only when it is
definitely empty: read fully, and nothing hidden (no unattributed line or fact, no skipped file).

Each artifact entry is one (technology, ecosystem, function) row with one observation per project
node, filed under the ecosystem the evidence was found in. Only direct dependencies count:
lockfiles are not read, and pins a lock tool marks as transitive are skipped. Writes:

  --out     stackistiq.json  draft artifact (no absolute paths, names or emails; safe to share
                             after review)
  --report  scan-report.json local-only details for the agent: absolute paths, identities,
                             duplicate checkouts, unmatched dependencies to classify, unplaced
                             evidence, unconfirmed pins, the reason for each use flag, skipped
                             files, unattributed lines

usage: scan.py [--taxonomy taxonom.json] [--out stackistiq.json] [--report scan-report.json]
               [--label TEXT] [--anonymise] [--contributor=VALUE ...] [--list-identities]
               PATH [PATH ...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import unicodedata
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import gitcmd
import history
import loc
import usage
from inventory import FileItem, Inventory, Node, Repo, Tree, build_tree, revision_inventory, worktree_inventory
from taxonomy import Taxonomy, pkg_key

SCANNER = {"name": "stackistiq-extract", "version": "0.2.0"}
MAX_FILES_PER_REPO = 50_000  # files considered per repository (in path order); the rest aren't read
NOTEBOOK_LANGUAGE = "jupyter-notebook"


@dataclass
class NodeScan:
    """Everything read for one project node (internal; the report and artifact are built from it)."""
    node: Node
    evidence: usage.NodeEvidence
    languages: dict[str, loc.Counts] = field(default_factory=dict)  # stat group -> counts
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (repo-relative path, reason)
    excluded: Counter = field(default_factory=Counter)  # LoC exclusion reason -> files
    rows: list[usage.Row] = field(default_factory=list)
    unresolved: int = 0  # files of an extension several languages claim, not settled by content
    # Contributor scope only: counted lines by attribution ("selected", "other_authors",
    # "unattributed:<reason>") and files with lines left unattributed, by reason.
    lines: Counter = field(default_factory=Counter)
    unattributed_files: Counter = field(default_factory=Counter)


# ----------------------------------------------------------------------------- history

@dataclass
class RepoHistory:
    head: str | None  # HEAD of the checkout read, resolved once; every contributor-scope read uses it
    commits: list[history.Commit] | None  # None: no commits, or git failed
    notes: list[str] = field(default_factory=list)
    shallow_union: bool = False  # a duplicate's own history is cut by a shallow boundary
    shared: set[str] = field(default_factory=set)  # commits counted in an earlier repository (D4', D32)
    partial: bool = False  # a partial clone: objects it lacks are never fetched (D22)
    problem: str | None = None  # D33: an INCOMPLETE reason
    # D52, D56: the participants (history.Participant.role; WHOLE: every one) of a commit whose
    # identity can't be told: a commit read only from checkouts whose committed .mailmap can't be
    # read and held by no readable checkout (resolve_identities), or a raw identity the lineage's
    # diverged maps give to different people (read_history)
    unknown_roles: dict[str, frozenset] = field(default_factory=dict)
    id_candidates: set[str] = field(default_factory=set)  # commits read only from unreadable-map checkouts
    readable_shas: set[str] = field(default_factory=set)  # commits read from readable-map checkouts
    conflicted: dict[str, frozenset] = field(default_factory=dict)  # D56: commit -> its conflicting roles

    @property
    def identity_unknown(self) -> bool:
        """Whose work some part of a commit is can't be told (D33, D52, D56)."""
        return bool(self.unknown_roles)


# D33: why a repository's numbers are lower bounds, most severe first: one reason is shown, the
# most severe that applies (an unreadable commit; objects or a committed .mailmap that can't be
# read; diverged identity maps that disagree on someone; the time budget).
INCOMPLETE = ("unreadable", "missing_objects", "identity_conflict", "time_budget")


def worst(*reasons: str | None) -> str | None:
    """The most severe of the INCOMPLETE reasons given (None when there is none)."""
    got = [r for r in reasons if r]
    return min(got, key=INCOMPLETE.index) if got else None


WHOLE = "*"  # an unknown role standing for every participant of the commit


class Participants:
    """D50, D52, D56: the one policy for who took part in a commit, as listing, totals, blame and
    evidence all read it. A participant whose identity can't be told (unknown_roles) never makes
    a commit anyone's, and is never listed; the others keep their part: a known author keeps
    their commit, lines and evidence beside an unknown co-author, a known co-author keeps the
    commit beside an unknown author (whose lines and evidence then stay unknown, never
    another's). A bot is judged by its raw identity (D42), which no identity map can make unknown."""

    def __init__(self, hist: "RepoHistory | None"):
        self.roles = hist.unknown_roles if hist is not None else {}

    def unknown(self, c: history.Commit, p: history.Participant) -> bool:
        got = self.roles.get(c.sha)
        return bool(got) and (WHOLE in got or (not p.bot and p.role in got))

    def people(self, c: history.Commit) -> dict[str, str]:
        """{identity: name} of the commit's known participants."""
        return history.people(c, lambda p: self.unknown(c, p))

    def hidden(self, c: history.Commit) -> dict[str, str]:
        """{identity: name} of participants whose identity can't be told (for the listing's note)."""
        return {p.identity: p.name for p in history.participants(c) if self.unknown(c, p)}

    def selects(self, c: history.Commit, emails: frozenset[str] | set[str]) -> bool:
        """A selected identity is a known participant (D32)."""
        return any(e in emails for e in self.people(c))

    def author_unknown(self, c: history.Commit) -> bool:
        """Whose the commit's own changes are (lines, evidence) can't be told."""
        return self.unknown(c, history.participants(c)[0])


PATCH_ID_LIMIT = 5000  # commits compared by patch-id per repository pair; beyond it, by hash only


def lineage_identity(repo: Repo, heads: dict[str, str | None] | None = None
                     ) -> tuple[tuple[str, bytes | None] | None, frozenset[str], history.IdentityConflicts]:
    """D42, D52, D56: the one identity map of the repository's project lineage (every checkout
    sharing its root commit, diverged or not, inventory.Repo.lineage_checkouts), so a commit hash
    has one identity across the artifact (history.lineage_identity_map): ancestry decides, never
    commit time: a descendant's committed .mailmap supersedes its ancestors'; diverged members'
    entries union, and a raw identity they map to different people is a conflict (that
    participant is unknown). Returns (map, members (str(root)) whose committed map can't be read,
    history.IdentityConflicts). An unreadable member doesn't poison the others: only its own
    commits no readable member holds are unknown (resolve_identities). (None, ∅, no conflicts)
    outside git or without a commit."""
    if not repo.git or not repo.head:
        return None, frozenset(), history.IdentityConflicts()
    heads = heads or {}
    members: dict[str, tuple[Path, str]] = {}
    for root in repo.lineage_checkouts or [repo.root]:
        head = repo.head if root == repo.root else heads[str(root)] if str(root) in heads else gitcmd.head_sha(root)
        if head:
            members[str(root)] = (root, head)
    maps = [(m, history.identity_map(root, head)) for m, (root, head) in sorted(members.items())]
    unreadable = frozenset(m for m, (kind, _c) in maps if kind == "unreadable")
    known: dict[tuple[str, str], bool] = {}

    def contains(a: str, b: str) -> bool:
        (ra, ha), (_rb, hb) = members[a], members[b]
        if ha == hb:
            return True
        if (a, b) not in known:
            known[(a, b)] = gitcmd.is_ancestor(ra, hb, ha)
        return known[(a, b)]
    combined, conflicts = history.lineage_identity_map(maps, contains)
    return combined, unreadable, conflicts


def resolve_identities(tree: Tree, histories: dict[str, "RepoHistory | None"]) -> None:
    """D52, D56: a commit read only from checkouts whose committed .mailmap can't be read uses the
    lineage map when a readable checkout of the lineage holds the same commit (by hash); the rest
    are wholly unknown (missing_objects). A participant the diverged maps give to different
    people is unknown (identity_conflict). Unknown participants are never credited, and the
    repository is flagged incomplete."""
    readable: dict[str, set[str]] = {}
    for r in tree.repos:
        if (h := histories.get(r.id)) is not None:
            readable.setdefault(r.lineage or str(r.root), set()).update(h.readable_shas)
    for r in tree.repos:
        h = histories.get(r.id)
        if h is None:
            continue
        whole = h.id_candidates - readable.get(r.lineage or str(r.root), set())
        h.unknown_roles = {**h.conflicted, **{sha: frozenset({WHOLE}) for sha in whole}}
        if whole:
            h.problem = worst(h.problem, "missing_objects")
            h.notes.append(f"{r.root}: a committed .mailmap of its project can't be read; whose work "
                           f"{len(whole)} commit(s) are stays unknown")
        if h.conflicted:
            h.problem = worst(h.problem, "identity_conflict")


def read_history(repo: Repo) -> RepoHistory | None:
    """The log pass of a git repository (None outside git): the checkout read, plus any other
    checkout of the same history (equal, or behind or ahead of it, D4'), as one union of commits
    by hash, every log mapped by one identity map: the lineage's (repo.identity, set by main from
    lineage_identity, D42), else the scanned commit's .mailmap. Their uncommitted work isn't read
    (a note says so)."""
    if not repo.git:
        return None
    head = repo.head
    status: dict = {}
    identity = repo.identity
    unreadable = set(repo.identity_unreadable)
    if identity is None and head:
        identity = history.identity_map(repo.root, head)
        if identity[0] == "unreadable":
            unreadable.add(str(repo.root))
    hist = RepoHistory(head, history.log_commits(repo.root, head, status=status, identity=identity) if head else None,
                       partial=gitcmd.is_partial_clone(repo.root))
    everything_unknown = status.get("mailmap") == "unreadable"  # no member's map is readable

    def account(root: Path, shas: Iterable[str]) -> None:
        if everything_unknown or str(root) in unreadable:
            hist.id_candidates.update(shas)
        else:
            hist.readable_shas.update(shas)
    account(repo.root, (c.sha for c in hist.commits or []))
    if repo.head_problem:
        hist.problem = repo.head_problem
        hist.notes.append(f"{repo.root}: git can't open the repository, or read the commit its HEAD names: no commit "
                          f"is counted, and its numbers are lower bounds (incomplete: unreadable)")
    elif head and (hist.commits is None or status.get("paths") == "unknown"):
        hist.problem = worst(hist.problem, "missing_objects")
    if hist.partial:
        hist.notes.append(f"{repo.root} is a partial clone: objects it lacks are never fetched; "
                          f"what depends on them is flagged unattributed (unreadable_history)")
    for dup in repo.duplicates:
        dup_head = repo.dup_heads[str(dup)] if str(dup) in repo.dup_heads else gitcmd.head_sha(dup)
        # one identity map for the whole repository (its lineage's, D42)
        theirs = history.log_commits(dup, dup_head, identity=identity) if dup_head else None
        have = {c.sha for c in hist.commits or []}
        own = [c for c in theirs or [] if c.sha not in have]
        account(dup, (c.sha for c in theirs or []))
        if own:
            hist.commits = history.union_commits(hist.commits or [], own)
            hist.shallow_union |= any(c.boundary for c in own)
        wip = gitcmd.uncommitted_paths(dup) if dup_head else []
        if own or wip:
            hist.notes.append(f"{dup} is the same history as {repo.root}: {len(own)} commit(s) of its own, counted; "
                              f"{len(wip)} uncommitted file(s), not read")
    if repo.identity_conflicts:
        conflicts = repo.identity_conflicts
        raw: set[tuple[str, str]] = set()
        for c in hist.commits or []:
            roles = frozenset(p.role for p in history.participants(c)
                              if not p.bot and conflicts.conflicted(p.raw_name, p.raw_email))
            if roles:
                hist.conflicted[c.sha] = roles
                raw.update((p.raw_name, p.raw_email) for p in history.participants(c) if p.role in roles)
        if hist.conflicted:
            hist.notes.append(f"{repo.root}: diverged checkouts of its project map {len(raw)} "
                              f"identit{'y' if len(raw) == 1 else 'ies'} to different people in their committed "
                              f".mailmap files; whose part in {len(hist.conflicted)} commit(s) that is stays unknown "
                              f"(the other participants keep theirs)")
    return hist


class Checkout:
    """One checkout as the eligibility calculation sees it (D50): its repository, its log, the
    nodes a changed path maps to, and an index of its commits by the identities that can select
    them (history.people), so a calculation for one identity reads only that identity's commits."""

    def __init__(self, tree: Tree, repo: Repo, hist: RepoHistory | None):
        self.tree, self.repo, self.hist = tree, repo, hist
        self.node_of, self.pathless = _node_mapper(tree, repo)
        self.commits: list[history.Commit] = (hist.commits or []) if hist is not None and repo.history != "none" else []
        self.who = Participants(hist)
        self._by_identity: dict[str, list[int]] | None = None

    def nodes(self, c: history.Commit) -> set[str]:
        """The selected nodes of this checkout a commit touches. A commit that changes no path (an
        empty commit, a merge with an empty first-parent diff, or one whose changes are unknown: a
        shallow boundary, unreadable trees) touches the root node when the whole repository is
        selected, and nothing when only sub-folders are."""
        if not c.paths:
            return {self.pathless} if self.pathless is not None else set()
        return {n for n in map(self.node_of, c.paths) if n is not None}

    def candidates(self, emails: frozenset[str] | None) -> list[history.Commit]:
        """The commits some identity of `emails` can select (every commit when None), log order."""
        if emails is None:
            return self.commits
        if self._by_identity is None:
            self._by_identity = {}
            for i, c in enumerate(self.commits):
                for e in self.who.people(c):
                    self._by_identity.setdefault(e, []).append(i)
        idx = sorted({i for e in emails for i in self._by_identity.get(e, ())})
        return [self.commits[i] for i in idx]


def qualifies(c: history.Commit, co: Checkout, emails: frozenset[str] | None) -> bool:
    """The commit qualifies in this checkout (D32): a selected author or co-author among its known
    participants (Participants: bots by their raw identity, D42; an explicit selection of a raw
    bot identity, D15; never through a participant whose identity is unknown, D52, D56; any
    commit when no one is selected), touching a selected node of the checkout (Checkout.nodes)."""
    if co.hist is None or co.repo.history == "none":
        return False
    if emails is not None and not co.who.selects(c, emails):
        return False
    return bool(co.nodes(c))


@dataclass
class Selection:
    """Who is selected, and where each shared commit is counted for them (D43): the one input,
    with the checkout, of `eligible`."""
    emails: frozenset[str] | None
    shared: dict[str, set[str]] = field(default_factory=dict)  # repo id -> commits counted at an earlier checkout


def eligible(c: history.Commit, co: Checkout, sel: Selection) -> bool:
    """D50: the one eligibility calculation. A commit counts in a checkout when it qualifies
    there (a selected raw author or co-author, touching a selected node, or pathless with the
    whole repository selected) and it isn't counted once already elsewhere in the lineage (D43:
    at the qualifying checkout whose given path sorts first). --list-identities totals,
    contributor totals and the artifact's commits[] all count what this function admits."""
    return qualifies(c, co, sel.emails) and c.sha not in sel.shared.get(co.repo.id, ())


def placement_key(tree: Tree, repo: Repo) -> str:
    """D43: where a shared commit is counted doesn't depend on the order folders were given in:
    checkouts are taken by their given path (the shallowest folder of the checkout in the tree),
    normalised (NFC, "/"), compared by Unicode code point. Paths are compared whole: their common
    prefix (the folder the inputs share) doesn't change the order."""
    paths = [n.path for n in tree.nodes if n.repo == repo.id] or [repo.root]
    return min(unicodedata.normalize("NFC", Path(p).as_posix()) for p in paths)


def select(tree: Tree, checkouts: dict[str, Checkout], emails: set[str] | frozenset[str] | None,
           pids: dict[tuple[Path, str], str | None] | None = None) -> tuple[Selection, list[str]]:
    """D32, D43: the Selection for `emails`. A commit present in several checkouts (the same
    hash, or the same rebase identity: `git patch-id --stable`, the author after the lineage's
    identity map and the author date, D16) counts once, at the checkout where it qualifies whose
    given path sorts first (placement_key), so totals and placement don't depend on input order.
    Checking where it qualifies first means a commit is never discarded in a checkout where it
    counts because an earlier one holds it without counting it.
    Copies inside one checkout (the same rebase identity twice: a double cherry-pick) are separate
    commits there; matching across checkouts is one-to-one (a multiset): a copy is shared only
    while an earlier checkout's counted copy is left unmatched. A hash match pairs first (the
    very same commit), then rebase identities among what's left. Rebase identities are compared
    only between checkouts that share some history (an identical commit in two unrelated projects
    is two commits); identical patches by different authors are different commits. `pids` caches
    patch ids across calls (one per identity in --list-identities). Returns notes too."""
    sel = Selection(frozenset(emails) if emails is not None else None)
    notes: list[str] = []
    pids = {} if pids is None else pids

    def rebase_ids(root: Path, commits: list[history.Commit]) -> dict[str, tuple | None]:
        need = [c.sha for c in commits if (root, c.sha) not in pids and not c.is_merge]
        got = gitcmd.patch_ids(root, need) if need else {}
        for sha_ in need:
            pids[(root, sha_)] = got.get(sha_)
        return {c.sha: (pid, c.author, c.author_time) if (pid := pids.get((root, c.sha))) and c.author_time is not None
                else None for c in commits}

    order = sorted((co for co in checkouts.values() if co.commits),
                   key=lambda co: (placement_key(tree, co.repo), co.repo.id))
    # (checkout, all its hashes, the commits it counts) for the checkouts already placed
    earlier: list[tuple[Checkout, set[str], list[history.Commit]]] = []
    for co in order:
        r = co.repo
        mine = {c.sha for c in co.commits}
        elig = [c for c in co.candidates(sel.emails) if qualifies(c, co, sel.emails)]
        shared: set[str] = set()
        related = [(c2, theirs, counted) for c2, theirs, counted in earlier if mine & theirs]
        if related:
            pool: dict[str, tuple[Repo, history.Commit]] = {}  # every commit counted so far in this lineage
            for c2, _theirs, counted in related:
                for c in counted:
                    pool.setdefault(c.sha, (c2.repo, c))
            same = {c.sha for c in elig if c.sha in pool}
            own = sorted((c for c in elig if c.sha not in pool and not c.is_merge), key=lambda c: c.sha)
            # counted copies not paired by hash with a commit of this checkout: each can pair once
            avail = [(r2, c) for sha_, (r2, c) in sorted(pool.items()) if sha_ not in mine and not c.is_merge]
            copies: set[str] = set()
            if own and avail and len(own) + len(avail) <= PATCH_ID_LIMIT:
                left: Counter = Counter()
                for r2 in {id(r2): r2 for r2, _c in avail}.values():
                    left.update(v for v in rebase_ids(r2.root, [c for q, c in avail if q is r2]).values() if v)
                for sha_, v in sorted(rebase_ids(r.root, own).items()):
                    if v and left[v] > 0:
                        left[v] -= 1
                        copies.add(sha_)
            shared = same | copies
            if same or copies:
                firsts = sorted({str(pool[s_][0].root) for s_ in same} | {str(c2.repo.root) for c2, _c, _k in related})
                notes.append(f"{r.root} shares history with {', '.join(firsts)}: {len(same)} common commit(s)"
                             + (f" and {len(copies)} copied (amended, rebased or cherry-picked) commit(s)" if copies else "")
                             + " counted once, where their given path sorts first")
        sel.shared[r.id] = shared
        earlier.append((co, mine, [c for c in elig if c.sha not in shared]))
    return sel, notes


def counted(co: Checkout, sel: Selection) -> list[history.Commit]:
    """The commits `eligible` admits in this checkout, log order."""
    return [c for c in co.candidates(sel.emails) if eligible(c, co, sel)]


def _node_mapper(tree: Tree, repo: Repo):
    def node_of(path: str) -> str | None:
        # A nested repository's files are its own, but a submodule bump (the gitlink path itself)
        # is a change to this repository: it counts on this repository's node holding it.
        if any(path.startswith(e + "/") for e in repo.exclude):
            return None
        return tree.node_of_path(repo.id, path)
    return node_of, (tree.node_of_path(repo.id, "") if "" in repo.selected else None)


def commit_rows(co: Checkout, sel: Selection) -> list[dict]:
    """Artifact commits[] rows for one checkout: the commits `eligible` admits (D50), grouped by
    the set of nodes each touched, so any subtree total counts each commit once. A path maps to
    the deepest node of this repo holding it; paths outside the given folders, or in a nested
    repository, map to none, so a repository given through sub-folders counts only commits
    touching them (no pathspecs needed: the one unrestricted log also serves blame). A commit
    that changes no path counts on the root node when the whole repository is selected, and
    nowhere when only sub-folders are: a lower bound for sub-folders when its changes are unknown."""
    groups: dict[tuple[str, ...], list[int]] = {}
    for c in counted(co, sel):
        g = groups.setdefault(tuple(sorted(co.nodes(c))), [0, 0])
        g[1 if c.is_merge else 0] += 1
    return [{"repo": co.repo.id, "projects": list(k), "commits": n, "merges": m} for k, (n, m) in sorted(groups.items())]


@dataclass
class ContributorScope:
    """Contributor scope for one git repository: the selected (normalised) emails and its log."""
    emails: set[str]
    hist: RepoHistory
    budget: float | None = None  # seconds for the provenance walk (D13); None: history.WALK_BUDGET
    contexts: "RevisionContexts | None" = None  # Context@R for every revision R (D47), HEAD's included

    @property
    def author_of(self) -> dict[str, str]:
        return {c.sha: c.author for c in self.hist.commits or []}


def attribute(tree: Tree, repo: Repo, inv: Inventory, scope: ContributorScope, counted: list[tuple[FileItem, loc.FileLoc]],
              scans: dict[str, NodeScan], tax: Taxonomy, syntaxes: loc.Syntaxes, rules: loc.Rules) -> dict:
    """Attribute counted lines and evidence (at HEAD), then keep only the selected authors'.
    - Lines: git blame, the surviving line's last change (git-fame semantics). Co-author trailers
      don't count. Each file is classified whole before lines are filtered. A line a bot only
      edited stays with the human whose line it was; a line a bot added is nobody's (D38).
    - Evidence (D13, D25): the commit that made its fact true in its file (history.Provenance:
      what the file says, with that commit's .gitattributes, followed through edits, moves
      between sections, files and renames, merges, copies and bot reformats). A file name match
      is a fact too: whoever made the file exist.
    A bot's line or fact belongs to nobody (not unattributed), unless that identity was selected
    (D15). A fact nobody can be credited with (a shallow cut, the time budget, an unreadable or
    missing version, the repository's own ignored revisions) is unattributed: its observation
    stays, flagged not_checked (D14), with the reason in the report. A fact several commits
    brought together (D23) is credited to each of them."""
    nodes = tree.nodes_of(repo.id)

    def repo_path(node: Node, rel: str) -> str:
        return f"{node.rel}/{rel}" if node.rel else rel

    locs = [(n, l) for n in nodes for l in scans[n.id].evidence.locations()]
    wanted: dict[str, set] = {}
    for n, l in locs:
        if l.fact is not None:
            wanted.setdefault(repo_path(n, l.path), set()).add(l.fact)
    paths = sorted({f.path for f, _ in counted})
    blamed: dict[str, list[history.Hit]] = {}
    failed: dict[str, str] = {}
    origins: dict[tuple[str, object], history.Origin] = {}
    walk: dict = {"facts": 0, "steps": 0, "seconds": 0.0, "unattributed": {}}
    commits = scope.hist.commits or []
    who = Participants(scope.hist)
    unknown = {c.sha for c in commits if who.author_unknown(c)}  # D52, D56: whose changes these are can't be told
    bots = history.bot_commits(commits, scope.emails)
    mine_shas = {c.sha for c in commits if history.authored(c, scope.emails) and c.sha not in unknown}  # D42
    ignored = history.ignored_revisions(repo.root, commits, rev=scope.hist.head) \
        if scope.hist.head and commits else frozenset()
    all_unknown = bool(commits) and all(c.sha in unknown for c in commits)
    if all_unknown:
        failed = {p: "identity_unknown" for p in paths}  # whose work anything is can't be told (D33)
    elif ignored is None:
        # The committed .git-blame-ignore-revs can't be read: every blame and walk answer could
        # change with it (D33), so nothing is attributed.
        failed = {p: "unreadable_history" for p in paths}
    elif scope.hist.head and commits:
        if paths:
            # The ignore-revs list (the repo's .git-blame-ignore-revs) lives in a temp folder
            # outside the repository.
            tmp = gitcmd.make_temp("stackistiq-blame-")
            try:
                try:
                    ignore = history.ignore_revs_file(repo.root, commits, tmp, rev=scope.hist.head)
                except ValueError:
                    ignore = None
                blamed, failed = history.blame_files(repo.root, scope.hist.head, paths, ignore,
                                                     ignored=ignored if ignore else frozenset(), bots=bots)
            finally:
                gitcmd.drop_temp(tmp)
        if wanted:
            origins, walk = history.fact_origins(repo.root, scope.hist.head, commits, wanted,
                                                 fact_extractor(tax, syntaxes, rules), techs=fact_technologies(tax),
                                                 ignored=ignored,
                                                 budget=history.WALK_BUDGET if scope.budget is None else scope.budget,
                                                 locate=fact_locator(tax, syntaxes, rules), contexts=scope.contexts)
            if scope.contexts is not None:
                walk["contexts"] = scope.contexts.stats()
    else:
        failed = {p: "no_history" for p in paths}

    def credited(sha: str | None) -> bool | None:
        """True: a selected author's commit; False: anyone else's, a bot's included; None: unknown."""
        if sha is None or sha in unknown:
            return None
        return sha not in bots and sha in mine_shas

    for f, fl in counted:
        ns = scans[f.node]
        total = sum(c.code + c.comment + c.blank for c in fl.counts.values())
        b = blamed.get(f.path)
        if fl.lines is None:
            why = "notebook_layout"
        elif b is None:
            why = f"blame_{failed.get(f.path, 'failed')}"
        elif len(b) != len(fl.lines):
            why = "blame_length_mismatch"
        else:
            why = None
        if why:
            # None of its lines can be attributed: the node's counts are a lower bound.
            ns.lines[f"unattributed:{why}"] += total
            ns.unattributed_files[why] += 1
            ns.skipped.append((f.path, f"unattributed_{why}"))
            continue
        mine: dict[str, loc.Counts] = {}
        missing: Counter = Counter()  # lines that may be the selected authors': by reason
        for i, tagged in enumerate(fl.lines):
            if tagged is None:
                continue  # notebook JSON structure: never counted
            hit = b[i]
            if hit.sha is None:
                missing[hit.why or "unknown"] += 1
            elif hit.sha in unknown:
                missing["identity_unknown"] += 1
            elif hit.sha in bots:
                ns.lines["bots"] += 1
            elif hit.sha in mine_shas:
                ns.lines["selected"] += 1
                mine.setdefault(tagged[0], loc.Counts(files=1)).add_lines([tagged[1]])
            else:
                ns.lines["other_authors"] += 1
        for reason, n in sorted(missing.items()):  # e.g. a commit a shallow clone cut off
            ns.lines[f"unattributed:{reason}"] += n
            ns.unattributed_files[reason] += 1
            ns.skipped.append((f.path, f"unattributed_{reason}"))
        for lid, c in mine.items():
            ns.languages.setdefault(tax.stat_group(lid), loc.Counts()).merge(c)

    def verdict(node: Node, l: usage.Loc) -> tuple[bool | None, str | None]:
        """(True: a selected author made the fact true; False: others (or bots) did; None:
        Git couldn't say, and why)."""
        if l.fact is None:
            return None, "no_fact"
        origin = origins.get((repo_path(node, l.path), l.fact))
        if origin is None:
            return None, ("identity_unknown" if all_unknown else
                          "unreadable_history" if ignored is None else "no_history")
        verdicts = [credited(s) for s in origin.shas]
        if any(verdicts):
            return True, None
        if origin.why:
            return None, origin.why
        if any(v is None for v in verdicts):
            return None, "identity_unknown"
        return False, None

    unattributed: Counter = Counter()
    for n in nodes:
        cache: dict[usage.Loc, tuple[bool | None, str | None]] = {}

        def judged(l: usage.Loc, n: Node = n, cache=cache) -> tuple[bool | None, str | None]:
            if l not in cache:
                cache[l] = verdict(n, l)
            return cache[l]

        keep = lambda l, judged=judged: judged(l)[0]  # noqa: E731
        why = lambda l, judged=judged: judged(l)[1] if judged(l)[0] is None else None  # noqa: E731
        scans[n.id].evidence.retain(keep, why)  # D14: None keeps the evidence, flagged with why
        unattributed.update(v[1] or "unknown" for v in cache.values() if v[0] is None)
    return {"blamed_files": len(blamed), "blame_failed": dict(Counter(failed.values())),
            "fact_walk": walk, "unattributed_locations": dict(sorted(unattributed.items())),
            "missing_objects": bool(walk.get("missing_objects")) or (scope.hist.partial and bool(failed))
            or ignored is None,
            "time_budget": bool(walk.get("unattributed", {}).get("time_budget"))}


def fact_extractor(tax: Taxonomy, syntaxes: loc.Syntaxes, rules: loc.Rules, local=None):
    """history.Extract for the provenance walk: the facts one version of a file states, by the
    HEAD scan's own extraction (usage.file_facts), read as the scan reads files (size cap,
    binary check) with that commit's .gitattributes values (D21), Linguist's vendored paths
    and those values deciding vendoring the same way as at HEAD, and that commit's resolution
    context (D47: the walk passes Context@R as the last argument; `local` is the default for a
    caller that passes none).
    A version that can't be read (over the size cap, binary) states unknown facts (None: D24
    looks further back, D33 flags) when evidence collection would read its content; otherwise
    its content can't matter, and it states what its path alone says (detect.files)."""
    def extract(path: str, data: bytes, attrs: dict[str, str], ctx=local):
        kw = {"local": ctx} if ctx is not None else {}
        text: str | None = None
        if len(data) <= rules.max_bytes and not loc.is_binary(data):
            text = data.decode("utf-8", "replace")
        elif _content_matters(path, attrs):
            return None  # what it said is unknown
        # {fact: its first location}: history reads the facts (the keys) and their lines (D40)
        return usage.file_facts(path, text, tax, vendored=rules.vendored, attrs=attrs, syntaxes=syntaxes, **kw)

    def _content_matters(path: str, attrs: dict[str, str]) -> bool:
        name = path.rsplit("/", 1)[-1]
        parent = path.rsplit("/", 2)[-2] if "/" in path else ""
        return usage.needs_text(path, name, parent, tax, (attrs or {}).get("linguist-language"))
    return extract


def fact_locator(tax: Taxonomy, syntaxes: loc.Syntaxes, rules: loc.Rules, local=None):
    """history.Locate (D40, review 14): every occurrence of every fact in one version of a file,
    in one pass of the scan's own extraction (usage.fact_occurrences): {fact: {(first, last):
    identity}}, each statement with the lines it takes and what tells it from another; a
    whole-file fact (detect.files) is stated on no line ({}). None when the version can't be read.
    The walk passes that commit's resolution context (D47) as the last argument."""
    def locate(path: str, data: bytes, attrs: dict[str, str], ctx=local):
        if len(data) > rules.max_bytes or loc.is_binary(data):
            return None
        kw = {"local": ctx} if ctx is not None else {}
        return usage.fact_occurrences(path, data.decode("utf-8", "replace"), tax, vendored=rules.vendored,
                                      attrs=attrs, syntaxes=syntaxes, **kw)
    return locate


CONTEXT_CHAIN = 256  # first-parent steps looked through for a context known to be the same (RevisionContexts.at)


def pathspec_matches(spec: str, path: str) -> bool:
    """git pathspec matching, as the walk's inputs are written (usage.pathspec_matches)."""
    return usage.pathspec_matches(spec, path)


class RevisionContexts(history.Contexts):
    """D47, D48: Context@R for any revision R, usage.LocalModules.build over R's WHOLE tree
    (whichever folders were selected) with R's own config contents and linguist attributes. Tree
    objects are read once each (gitcmd.BlobReader caches them by id, so unchanged folders cost
    nothing at the next revision), and contexts are cached by usage.Summary's key: a key that
    changes only when resolution can (a keyed config blob, the set of folders, a resolvable file
    added or removed). A commit whose first-parent diff only edits the content of existing files
    the Summary doesn't key (usage.LocalModules.keyed, the same rule that builds the key) has its
    parent's context, without listing its tree, unless the context reads one of them (a source
    file a TypeScript project may pull in by an import: usage.LocalModules.source_scope). fast_path=False computes every revision's context
    (tests compare the two)."""

    def __init__(self, root: Path, rules: loc.Rules, commits: list[history.Commit] | None = None, *,
                 fast_path: bool = True):
        self.root, self.rules, self.fast_path = root, rules, fast_path
        self.commits = {c.sha: c for c in commits or []}
        self._blobs = gitcmd.BlobReader(root)
        self._at: dict[str, tuple[object, object] | None] = {}
        self._by_key: dict[object, object] = {}
        self._imports: dict[str | None, object] = {}  # blob id -> usage.ts_program_imports of it
        self._sourced: dict[tuple, tuple] = {}  # (Summary key, source blobs) -> (signature key, context)
        self._by_signature: dict[tuple, object] = {}  # signature key -> the context shared by it
        self._attr_sets: dict[tuple, dict[str, dict]] = {}  # .gitattributes blobs -> {path: linguist values}
        self._vendored: dict[str, bool] = {}  # path -> Linguist's vendored-path rule: a pure function of the path

        def vendored(path: str) -> bool:
            if path not in self._vendored:
                self._vendored[path] = bool(rules.vendored(path))
            return self._vendored[path]
        self.vendored = vendored  # asked once per path for the whole history, not once per revision
        self.built = self.listed = self.reused = 0
        self.seconds = 0.0

    def close(self) -> None:
        self._blobs.close()

    def stats(self) -> dict:
        return {"built": self.built, "listed": self.listed, "reused": self.reused, "seconds": round(self.seconds, 3)}

    def listing(self, commit: str) -> dict[str, str] | None:
        """{path: blob id} for every file of the commit's tree (symlinks and submodules left out);
        None when a tree can't be read."""
        root = self._blobs.root_tree(commit)
        if root is None:
            return None
        out: dict[str, str] = {}
        stack: list[tuple[str, str]] = [("", root)]
        while stack:
            prefix, tid = stack.pop()
            entries = self._blobs.tree(tid)
            if entries is None:
                return None
            for name, (mode, oid) in entries.items():
                rel = prefix + os.fsdecode(name)
                if mode == "40000":
                    stack.append((rel + "/", oid))
                elif mode.startswith("100"):
                    out[rel] = oid
        self.listed += 1
        return out

    def _content_only(self, c: history.Commit) -> bool:
        """C's first-parent diff only edits existing files whose content the Summary doesn't key
        (usage.LocalModules.keyed): its context is its parent's."""
        if not self.fast_path or not c.parents or c.paths_unknown:
            return False
        p = c.parents[0]
        for q in c.paths:
            if usage.LocalModules.keyed(q) or self._blobs.lookup(c.sha, q)[0] != "blob" \
                    or self._blobs.lookup(p, q)[0] != "blob":
                return False
        return True

    def at(self, commit: str) -> tuple[object, object] | None:
        if commit in self._at:
            return self._at[commit]
        start = time.monotonic()
        chain: list[str] = []
        cur = commit
        while cur not in self._at and len(chain) < CONTEXT_CHAIN:
            c = self.commits.get(cur)
            if c is None or not self._content_only(c):
                break
            chain.append(cur)
            cur = c.parents[0]
        if cur not in self._at:
            self._at[cur] = self._compute(cur)
        got = self._at[cur]
        for x in reversed(chain):  # oldest first: each takes the context of the one before it
            ctx = got[1] if got is not None else None
            if isinstance(ctx, usage.LocalModules) and ctx.source_scope() & set(self.commits[x].paths):
                got = self._compute(x)  # it edited a file whose imports the context reads
            else:
                self.reused += 1
            self._at[x] = got
        self.seconds += time.monotonic() - start
        return self._at[commit]

    def _attributes(self, commit: str, files: dict[str, str]) -> dict | None:
        """Linguist attributes of every path at `commit` (vendoring, D48), by git's engine. A path's
        values depend only on the .gitattributes files on its path, so they are asked once per set
        of .gitattributes blobs: a later commit with the same set asks only for its new paths."""
        gattrs = tuple(sorted((p, oid) for p, oid in files.items() if p == ".gitattributes" or p.endswith("/.gitattributes")))
        if not gattrs:
            return {}
        known = self._attr_sets.setdefault(gattrs, {})
        todo = [p for p in sorted(files) if p not in known]
        if todo:
            got = gitcmd.check_attr_at(self.root, todo, loc.LINGUIST_ATTRS, commit, blobs=self._blobs)
            if got is None:
                return None
            for p in todo:
                known[p] = got.get(p, {})
        return {p: known[p] for p in files if known.get(p)}

    def _compute(self, commit: str) -> tuple[object, object] | None:
        files = self.listing(commit)
        if files is None:
            return None
        attrs = self._attributes(commit, files)
        if attrs is None:
            return None
        # D54: the key is the hash of everything resolution depends on (usage.Summary).
        summary = usage.LocalModules.summarize(sorted(files), vendored=self.vendored, attrs=attrs,
                                               blob_id=lambda p: files.get(p))
        if summary.key not in self._by_key:
            def read_blob(_path: str, oid: str | None):
                """D55: a config's text, None when absent, UNKNOWN when it can't be read."""
                if not oid:
                    return None
                data = self._blobs.read(oid)
                return usage.UNKNOWN if data is None else data.decode("utf-8", "replace")
            self._by_key[summary.key] = usage.LocalModules.from_summary(summary, read_blob)
            self.built += 1
        ctx = self._by_key[summary.key]
        scope = ctx.source_scope()
        if not scope:
            return summary.key, ctx
        # review 13: its answers also read these files' imports: keyed by their blobs as well, and
        # shared (with its key) by every revision whose programs come out the same (review 14:
        # facts are then read once, not again at each edit of a source file)
        key = (summary.key, tuple((p, files.get(p)) for p in sorted(scope)))
        if key not in self._sourced:
            def imports(p: str):
                """usage.ts_program_imports of the file's blob, parsed once per blob for the whole history."""
                oid = files.get(p)
                if oid not in self._imports:
                    data = self._blobs.read(oid) if oid else None
                    self._imports[oid] = None if data is None else usage.ts_program_imports(data.decode("utf-8", "replace"),
                                                                                         jsx=usage._jsx(p))
                return self._imports[oid]
            full = ctx.with_sources(imports)
            sig = (summary.key, full.program_signature())
            self._sourced[key] = (sig, self._by_signature.setdefault(sig, full))
        return self._sourced[key]

    def inputs(self, context: object, fact: object, path: str) -> list[str]:
        return list(context.inputs(fact, path)) if isinstance(context, usage.LocalModules) else []

    def matches(self, spec: str, path: str) -> bool:
        return pathspec_matches(spec, path)

    def unknown(self, context: object, fact: object, path: str) -> bool:
        return isinstance(context, usage.LocalModules) and context.unknown_for(fact, path)


def worktree_context(repo: Repo, rules: loc.Rules, vendor_dirs: set[str]):
    """D48 for an unfiltered scan of a git repository: the resolution context of the whole working
    tree (the files git knows, as the scan lists them), whichever folders were selected."""
    found = gitcmd.repo_files(repo.root, [""]) if repo.git else None
    if found is None:
        return None
    tracked, untracked = found
    listed = sorted(set(tracked) | {u for u in untracked if not any(p in vendor_dirs for p in u.split("/")[:-1])})
    paths = [p for p in listed if not p.endswith("/") and os.path.isfile(os.path.join(str(repo.root), *p.split("/")))
             and not os.path.islink(os.path.join(str(repo.root), *p.split("/")))]

    def read(p: str) -> str | None:
        try:
            return Path(repo.root, *p.split("/")).read_bytes().decode("utf-8", "replace")
        except OSError:
            return None
    attrs = gitcmd.check_attr(repo.root, paths, loc.LINGUIST_ATTRS)
    return usage.LocalModules.build(paths, read, vendored=rules.vendored, attrs=attrs)


def local_modules(tree: Tree, repo: Repo, inv: Inventory, rules: loc.Rules, vendor_dirs: set[str] | None = None,
                  scope: "ContributorScope | None" = None):
    """The repository's own modules (usage.LocalModules, D37), repository-wide (D48): in contributor
    scope, Context@HEAD of the scanned commit's whole tree (the walk's own provider, so the HEAD
    scan and history agree); in an unfiltered git scan, the whole working tree's; outside git, the
    folder read."""
    if scope is not None and scope.contexts is not None and scope.hist.head:
        got = scope.contexts.at(scope.hist.head)
        return None if got is None else got[1]
    if repo.git and inv.mode == "worktree":
        ctx = worktree_context(repo, rules, vendor_dirs or set())
        if ctx is not None:
            return ctx
    return usage.LocalModules.from_inventory(inv, vendored=rules.vendored)


def fact_technologies(tax: Taxonomy):
    """history.Techs: the technologies a fact names (D23's fallback when a fact changes kind on
    a move: [tool.ruff] in pyproject.toml -> ruff.toml), by usage.fact_technologies."""
    return lambda fact: usage.fact_technologies(fact, tax)


# ----------------------------------------------------------------------------- reading

def claimed(tax: Taxonomy, rel: str) -> bool:
    """A counted language claims this file by name or extension, so a None from resolve_language
    means unresolved (several claimants, not settled), not "no language of ours"."""
    name = rel.rsplit("/", 1)[-1]
    if name in tax.lang_of_filename:
        return True
    lower = name.lower()
    dot = lower.find(".", 1)
    while dot != -1:
        if tax.langs_of_ext.get(lower[dot:]):
            return True
        dot = lower.find(".", dot + 1)
    return False


def scan_repo(tree: Tree, repo: Repo, tax: Taxonomy, rules: loc.Rules, syntaxes: loc.Syntaxes,
              scans: dict[str, NodeScan], inv: Inventory | None = None, scope: ContributorScope | None = None) -> dict:
    """Read one repository once (its working tree, unless another inventory is given, e.g. a
    fixed revision), feeding both line counts and evidence. With a contributor scope, counts and
    evidence are then limited to what Git attributes to the selected authors."""
    def kernel(name: str) -> str | None:
        return tax.lang_by_name.get(name.casefold())

    pending: list[tuple[FileItem, loc.FileLoc]] = []
    attribution: dict | None = None
    # An empty revision inventory is a valid committed snapshot: only None means the working tree.
    with (inv if inv is not None else worktree_inventory(tree, repo, tax.vendor_dirs)) as inv:
        attrs = inv.attributes()
        local = local_modules(tree, repo, inv, rules, tax.vendor_dirs, scope)
        kw = {"local": local} if local is not None else {}
        for i, f in enumerate(inv):
            ns = scans[f.node]
            a = attrs.get(f.path)
            override = (a or {}).get("linguist-language")
            # An extension several languages claim may need the file's content (Linguist's rules):
            # such a file is a counting candidate until the content settles it, or doesn't.
            by_content = tax.content_decides(f.path, override)
            lang = None if by_content else tax.resolve_language(f.path, None, override)
            if lang is None and not by_content and not override and f.path.lower().endswith(loc.NOTEBOOK_EXT):
                lang = NOTEBOOK_LANGUAGE
            candidate = lang is not None or by_content or (not override and claimed(tax, f.path))
            why = loc.exclusion(f.path, tax.lang_type(lang) if lang else None, rules, a) if candidate else None
            if why:
                ns.excluded[why] += 1
            counted = candidate and why is None
            text, problem = None, None
            if counted or usage.needs_text(f.path, f.name, f.parent, tax, override):
                if i >= MAX_FILES_PER_REPO:
                    problem = "file_cap"
                elif f.size is not None and f.size > rules.max_bytes:
                    problem = "over_size_cap"
                elif (data := f.read()) is None:
                    problem = "unreadable"
                elif loc.is_binary(data):
                    problem = "binary"
                else:
                    text = data.decode("utf-8", "replace")
            if by_content and text is not None:
                lang = tax.resolve_language(f.path, text, override)
            # Linguist's content rule says it's a format we don't count (a Qt .ts catalogue, not TypeScript).
            other_format = by_content and text is not None and lang is None and tax.content_excludes(f.path, text, override)
            if counted:
                if problem == "binary":
                    ns.excluded["binary"] += 1
                elif problem:
                    ns.skipped.append((f.path, problem))
                elif other_format:
                    ns.excluded["other_format"] += 1
                elif lang is None:  # not counted under a guessed language: a lower bound instead
                    ns.skipped.append((f.path, "unresolved_language"))
                    ns.unresolved += 1
                elif (g := loc.generated(f.path, text or "", rules, a)):
                    ns.excluded[g] += 1
                elif (fl := loc.classify_file(f.path, text or "", lang, syntaxes, kernel)) is None:
                    ns.skipped.append((f.path, "unreadable_notebook"))  # not nbformat (bad JSON, cells or sources)
                elif scope is not None:
                    pending.append((f, fl))  # counted once its lines are attributed
                else:
                    for lid, counts in fl.counts.items():
                        ns.languages.setdefault(tax.stat_group(lid), loc.Counts()).merge(counts)
            # Evidence reads the file in the same language the line counts use (one resolution).
            usage.collect(ns.evidence, tax, f.path, tree.node_relative(f.node, f.path), f.name, f.parent, text,
                          inv.exists, rules.vendored, syntaxes, lang, override, attrs=a, **kw)
        # What an import or command means comes from all of the repository's declarations,
        # before contributor scope filters evidence by author.
        usage.link_declarations([scans[n.id].evidence for n in tree.nodes_of(repo.id)], tax)
        # Frozen pins are confirmed by the node's imports before contributor scope filters them by
        # author (D26): whose import it is doesn't decide whether a pin is a direct dependency.
        for n in tree.nodes_of(repo.id):
            usage.confirm_pins(scans[n.id].evidence, tax)
        if scope is not None:
            attribution = attribute(tree, repo, inv, scope, pending, scans, tax, syntaxes, rules)
        out = {
            "id": repo.id, "path": str(repo.root), "fingerprint": repo.fingerprint, "history": repo.history,
            "scope": repo.scope, "file_listing": inv.listing, "selected": repo.selected,
            "excluded_nested": repo.exclude, "vendored_nested": repo.vendored_nested,
            "duplicates": [str(d) for d in repo.duplicates],
            "files": len(inv), "truncated": len(inv) > MAX_FILES_PER_REPO,
        }
        if attribution is not None:
            out["attribution"] = attribution
        out["missing_objects"] = inv.missing_objects or bool((attribution or {}).get("missing_objects"))
        out["time_budget"] = bool((attribution or {}).get("time_budget"))
        return out


# ----------------------------------------------------------------------------- artifact

def finish_nodes(scans: dict[str, NodeScan], tax: Taxonomy) -> None:
    """Drop the user's own packages from unmatched, and build each node's rows (frozen pins are
    decided per repository in scan_repo, before contributor scope)."""
    # Packages that any scanned project declares itself (its own crates/packages, or a sibling
    # project depended on by another) are the user's code, not unmatched third-party technologies.
    own = set().union(*(ns.evidence.own_packages for ns in scans.values())) if scans else set()
    for ns in scans.values():
        ne = ns.evidence
        ne.unmatched = {u: v for u, v in ne.unmatched.items() if (u.split(":", 1)[0], pkg_key(*u.split(":", 1))) not in own}
        ns.rows = usage.observations(ne, tax)


def prune(tree: Tree, scans: dict[str, NodeScan], commits: list[dict]) -> tuple[Tree, list[str]]:
    """Contributor scope: drop nodes of contributor-scoped repositories that are definitely empty
    of the selected identities' work (D39), then group nodes and repositories left empty. A node
    is dropped only when the scan read its repository fully (no `incomplete` flag) and the node
    has no commits, attributed lines or observations, no unattributed lines (a shallow cut, a
    failed blame, an ignored revision...), no unattributed facts (kept as flagged observations)
    and no skipped files: whatever couldn't be read might be theirs. Ids are kept, so the tree
    stays valid."""
    touched = {p for row in commits for p in row["projects"]}
    scoped = {r.id for r in tree.repos if r.scope == "contributors"}
    incomplete = {r.id for r in tree.repos if r.incomplete}  # D33: never "no work", so never dropped

    def live(n: Node) -> bool:
        if n.repo is None:
            return False
        ns = scans[n.id]
        unattributed = any(k.startswith("unattributed:") and v for k, v in ns.lines.items())
        return (n.repo not in scoped or n.repo in incomplete or n.id in touched or bool(ns.languages) or bool(ns.rows)
                or unattributed or bool(ns.skipped) or bool(ns.unattributed_files))

    keep = {nid for n in tree.nodes if live(n) for nid in _ancestors(tree, n.id)}
    nodes = [n for n in tree.nodes if n.id in keep]
    for n in nodes:
        n.children = [c for c in n.children if c in keep]
    repos = [r for r in tree.repos if any(n.repo == r.id for n in nodes)]
    dropped = [n.name for n in tree.nodes if n.id not in keep]
    return Tree(nodes, repos, tree.notes), dropped


def _ancestors(tree: Tree, nid: str) -> list[str]:
    out = []
    cur: str | None = nid
    while cur is not None:
        out.append(cur)
        cur = tree.by_id[cur].parent
    return out


def build_artifact(tree: Tree, scans: dict[str, NodeScan], tax: Taxonomy, label: str | None,
                   commits: list[dict] | None = None, scope: str = "all", anonymise: bool = False) -> dict:
    """The artifact. `scope` is what was requested ("contributors" with --contributor), so
    renderers keep folders outside git separate even when no contributor work was found.
    `anonymise` also anonymises evidence refs (one ref numbering per node)."""
    entries: dict[tuple[str, str, str], list[dict]] = {}
    for node in tree.nodes:
        if node.id not in scans:
            continue
        refs = usage.RefMaker(anonymise=anonymise)
        for row in scans[node.id].rows:
            obs = row.observation(node.id, refs=refs)
            for fn in tax.techs[row.technology]["functions"]:
                entries.setdefault((row.technology, row.ecosystem, fn), []).append(obs)

    projects = []
    for n in tree.nodes:
        p: dict = {"id": n.id, "name": n.name}
        if n.parent:
            p["parent"] = n.parent
        if n.anonymised:
            p["anonymised"] = True
        if n.repo:
            p["repo"] = n.repo
            ns = scans[n.id]
            if ns.languages:
                p["languages"] = {lid: c.as_dict() for lid, c in sorted(ns.languages.items(), key=lambda kv: (-kv[1].code, kv[0]))}
            if ns.skipped:
                p["skipped_files"] = len(ns.skipped)
        projects.append(p)

    return {
        "artifact_version": "0.1",
        "taxonom_version": tax.version,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "generator": SCANNER,
        **({"subject": {"label": label}} if label else {}),
        "scope": scope,
        "repos": [{"id": r.id, "name": r.name, "fingerprint": r.fingerprint, "history": r.history, "scope": r.scope,
                   **({"incomplete": r.incomplete} if r.incomplete else {})} for r in tree.repos],
        "projects": projects,
        "commits": commits or [],
        "entries": [
            {"technology": t, "ecosystem": e, "function": f, "observations": sorted(obs, key=lambda o: o["project"])}
            for (t, e, f), obs in sorted(entries.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0]))
        ],
    }


def node_report(ns: NodeScan) -> dict:
    n, ne = ns.node, ns.evidence
    return {
        "id": n.id, "name": n.name, "path": str(n.path), "parent": n.parent, "repo": n.repo, "folder": n.rel,
        "languages": {lid: c.as_dict() for lid, c in sorted(ns.languages.items())},
        "loc_excluded": dict(sorted(ns.excluded.items())),
        "skipped_files": len(ns.skipped),
        "unresolved_language_files": ns.unresolved,
        "skipped":[{"path": p, "reason": r} for p, r in ns.skipped[:100]],
        "detected": sorted(ne.evidence),
        "use": [{"technology": r.technology, "ecosystem": r.ecosystem, "use": r.use, "reason": r.reason}
                for r in ns.rows if r.source == "detected"],
        "incomplete_checks": dict(sorted(ne.incomplete.items())),
        "unmatched_dependencies": sorted(ne.unmatched)[:300],
        "utilities_hidden": len(ne.utilities_hidden),
        # Left out of the artifact for the agent to review with the user:
        "unplaced": ne.unplaced[:100],
        "unconfirmed_pins": ne.unconfirmed_pins[:300],
        # Dependencies of dependencies, never placed:
        "transitive_skipped": ne.transitive_skipped,
        "frozen_pins_not_imported": sum(1 for r, p, _ in ne.frozen_unmatched if f"{r}:{p}" not in ne.unmatched),
    }


def attribution_report(ns: NodeScan) -> dict:
    """Counted lines by who Git attributes them to (contributor scope)."""
    lines = ns.lines
    return {
        "lines_selected": lines["selected"],
        "lines_other_authors": lines["other_authors"],
        "lines_bots": lines["bots"],
        "lines_unattributed": {k.split(":", 1)[1]: v for k, v in sorted(lines.items()) if k.startswith("unattributed:")},
        "files_unattributed": dict(sorted(ns.unattributed_files.items())),
    }


def identity_rows(commits: list[history.Commit] | None) -> list[dict]:
    return [{**i, "bot": history.is_bot_identity(i["name"], i["email"])} for i in history.identities(commits or [])]


# ----------------------------------------------------------------------------- inputs

def safe_extract(zip_path: Path) -> Path:
    """The zip's contents in a temp folder: its single top-level folder, or a folder named after
    the zip file (its stem) holding several top-level entries. Never a temp folder's name."""
    dest = gitcmd.make_temp("stackistiq-zip-")  # removed when the scan ends, however it ends (D44)
    folder = dest / (zip_path.stem or "archive")
    try:
        with zipfile.ZipFile(zip_path) as z:
            for member in z.infolist():
                target = (folder / member.filename).resolve()
                if not target.is_relative_to(folder.resolve()):
                    raise SystemExit(f"refusing unsafe path in zip: {member.filename}")
            z.extractall(folder)
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError, NotImplementedError) as e:
        raise SystemExit(f"not a readable zip file: {zip_path} ({e.__class__.__name__})") from None
    entries = [e for e in folder.iterdir() if e.name != "__MACOSX"] if folder.is_dir() else []
    if not entries:
        raise SystemExit(f"empty zip file: {zip_path}")
    return entries[0] if len(entries) == 1 and entries[0].is_dir() else folder


def resolve_inputs(paths: list[str]) -> tuple[list[Path], list[str], dict[Path, dict]]:
    """Resolved folders in the order given, each once. Folders inside another given folder are
    kept: they become nodes in the tree, but files are still read only once. Also returns the
    fingerprints of extracted zips (a hash of the zip's content: the same zip, the same repository)."""
    notes: list[str] = []
    out: list[Path] = []
    fingerprints: dict[Path, dict] = {}
    for raw in paths:
        p = Path(raw).expanduser()
        if not p.exists():
            raise SystemExit(f"not found: {raw}")
        if p.is_file() and p.suffix.lower() == ".zip":
            digest = hashlib.sha256(p.read_bytes()).hexdigest()[:32]
            p = safe_extract(p).resolve()
            fingerprints[p] = {"kind": "path-hash", "value": digest}
        elif not p.is_dir():
            raise SystemExit(f"not a folder or .zip file: {raw}")
        p = p.resolve()
        if p in out:
            notes.append(f"{p} was given more than once; scanned once")
            continue
        out.append(p)
    return out, notes, fingerprints


def contributor_value(value: str) -> str:
    """A --contributor value (D60): an identity's `select` value from --list-identities, its email
    (with or without "@") or "name:<Name>" for an identity without one. A blank one (an empty
    variable in a script) would silently turn a contributor scan into a scan of everyone's work,
    so it is an error. A value matching no identity is reported in a note. Pass values starting
    with "-" as --contributor=VALUE."""
    v = value.strip()
    if not v or history.selection_key(v) in ("", history.NAME_PREFIX):
        raise argparse.ArgumentTypeError("empty identity")
    return v


contributor_email = contributor_value  # the older name


def main(argv: list[str] | None = None) -> int:
    """The scan, inside gitcmd.scan_session (D44): a signal (SIGTERM, SIGHUP, SIGINT) or an
    exception leaves no temp folder or child process behind, and every repository's shallow
    file is read once."""
    with gitcmd.scan_session():
        return _main(argv)


def _main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="folders or .zip files to scan; they become the tops of the project tree")
    ap.add_argument("--taxonomy", default=str(here.parent / "taxonom.json"))
    ap.add_argument("--out", default="stackistiq.json")
    ap.add_argument("--report", default=None)
    ap.add_argument("--label", default=None, help="title shown on the rendered matrix")
    ap.add_argument("--anonymise", action="store_true", help="replace project names with 'Project N'")
    ap.add_argument("--contributor", action="append", default=[], metavar="VALUE", type=contributor_value,
                    help="count only this git identity's work: a `select` value from --list-identities, an email "
                         "or name:<Name> (repeatable; write --contributor=VALUE for a value starting with '-')")
    ap.add_argument("--list-identities", action="store_true",
                    help="only list the git identities of each repository in --report; no artifact is written")
    args = ap.parse_args(argv)  # exits (status 2) before anything is read or written on a bad argument
    if args.list_identities and not args.report:
        ap.error("--list-identities writes only the report: give --report")
    emails = {history.selection_key(e) for e in args.contributor} or None

    bundle = json.loads(Path(args.taxonomy).read_text(encoding="utf-8"))
    tax = Taxonomy(bundle)
    history.configure_bots(bundle.get("bots"))
    rules = loc.Rules.from_bundle(bundle)
    syntaxes = loc.Syntaxes(tax.languages)
    given, notes, zip_fingerprints = resolve_inputs(args.paths)
    # The identity listing predicts contributor scans (D50), so it reads the tree as they do: from
    # each checkout's commit (D31).
    tree = build_tree(given, tax.vendor_dirs, anonymise=args.anonymise, vendored=rules.vendored,
                      fingerprints=zip_fingerprints, committed=emails is not None or args.list_identities)
    notes += tree.notes
    lineage_maps: dict[str, tuple] = {}  # D42, D52: one identity map per project lineage
    for r in tree.repos:
        if r.git and r.head and r.lineage not in lineage_maps:
            known = {str(x.root): x.head for x in tree.repos if x.git}
            known.update((k, v) for x in tree.repos for k, v in x.dup_heads.items())
            lineage_maps[r.lineage] = lineage_identity(r, known)
        if r.git and r.head:
            r.identity, r.identity_unreadable, r.identity_conflicts = lineage_maps[r.lineage]
    histories = {r.id: read_history(r) for r in tree.repos}
    resolve_identities(tree, histories)
    for r in tree.repos:
        if (h := histories[r.id]) is not None:
            notes += h.notes
            if h.shallow_union and r.history == "full":
                r.history = "shallow"  # another checkout's own commits stop at a shallow cut
    checkouts = {r.id: Checkout(tree, r, histories[r.id]) for r in tree.repos}
    pids: dict[tuple[Path, str], str | None] = {}  # patch ids, shared by every selection of this run

    if args.list_identities:
        return list_identities(tree, given, notes, histories, Path(args.report), checkouts, pids)

    sel, shared_notes = select(tree, checkouts, emails, pids)  # D50: the one selection of this scan
    notes += shared_notes
    if emails is not None:  # D60: a value that matches nothing is said, never silent
        everyone = {e for co in checkouts.values() for c in co.commits for e in history.people(c)}  # unknown parts too
        for value in sorted(emails - everyone):
            notes.append(f"--contributor {value}: matches no identity in the scanned repositories "
                         f"(see the `select` values of --list-identities)")
    for r in tree.repos:
        if (h := histories[r.id]) is not None:
            h.shared = sel.shared.get(r.id, set())

    scans = {n.id: NodeScan(n, usage.NodeEvidence(n.id)) for n in tree.nodes if n.repo}
    repo_reports, commits = [], []
    for r in tree.repos:
        hist, scope, inv = histories[r.id], None, None
        problem = hist.problem if hist is not None else None
        if emails is not None and hist is not None:
            r.scope = "contributors"
            scope = ContributorScope(emails, hist)
            if hist.head:
                scope.contexts = RevisionContexts(r.root, rules, hist.commits)
            inv = revision_inventory(tree, r, tax.vendor_dirs, hist.head) if hist.head else None
            if inv is None:  # no commits, or a commit whose trees can't be read: nothing is attributable
                if hist.head or problem:
                    problem = worst(problem, "missing_objects")
                    notes.append(f"{r.root}: the files of the scanned commit can't be read; counts are lower bounds")
                else:
                    notes.append(f"{r.root}: no commit at HEAD; nothing attributed")
                inv = Inventory(r, [], "revision", "none")
        try:
            rep = scan_repo(tree, r, tax, rules, syntaxes, scans, inv, scope)
        finally:
            if scope is not None and scope.contexts is not None:
                scope.contexts.close()
        # D33: unreadable never means empty. The repository and its folders stay, flagged.
        if rep.pop("missing_objects", False):
            problem = worst(problem, "missing_objects")
        if rep.pop("time_budget", False):
            problem = worst(problem, "time_budget")
        r.incomplete = problem
        if problem:
            rep["incomplete"] = problem
        if hist is not None:
            rep["partial_clone"] = hist.partial
            rep["shared_commits"] = len(hist.shared)
        rows = commit_rows(checkouts[r.id], sel)
        commits += rows
        if hist is not None:
            all_commits = hist.commits or []
            rep["head"] = hist.head
            rep["commits"] = sum(not c.is_merge for c in all_commits)
            rep["merges"] = sum(c.is_merge for c in all_commits)
            rep["identities"] = identity_rows(hist.commits)  # every commit of the log, whoever's
            if scope is not None:
                mine = counted(checkouts[r.id], sel)  # the commits[] rows' commits (D50)
                rep["selected_commits"] = sum(not c.is_merge for c in mine)
                rep["selected_merges"] = sum(c.is_merge for c in mine)
        repo_reports.append(rep)
    finish_nodes(scans, tax)

    full_tree, dropped = tree, []
    if emails is not None:
        tree, dropped = prune(tree, scans, commits)
        if dropped:
            notes.append(f"left out (no work by the selected contributors): {', '.join(dropped)}")
    artifact = build_artifact(tree, scans, tax, args.label, commits, "contributors" if emails is not None else "all",
                              anonymise=args.anonymise)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")

    if args.report:
        def project(n: Node) -> dict:
            if n.id not in scans:
                p = {"id": n.id, "name": n.name, "path": str(n.path), "parent": n.parent, "group": True}
            else:
                p = node_report(scans[n.id])
                if full_tree.repo_by_id[n.repo].scope == "contributors":
                    p["attribution"] = attribution_report(scans[n.id])
            if n.id not in tree.by_id:
                p["dropped"] = True
            return p

        report = {
            "note": "Local scan details. Contains absolute paths and identities; do not publish.",
            "roots": [str(g) for g in given],
            "notes": notes,
            "scope": "contributors" if emails is not None else "all",
            **({"contributors": sorted(emails),
                "not_attributable": [{"id": r.id, "path": str(r.root)} for r in full_tree.repos if r.scope == "all"]}
               if emails is not None else {}),
            "repos": repo_reports,
            "projects": [project(n) for n in full_tree.nodes],
        }
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    techs = {e["technology"] for e in artifact["entries"]}
    code = sum(scans[n.id].languages[lid].code for n in tree.nodes if n.id in scans for lid in scans[n.id].languages)
    n_commits = sum(c["commits"] for c in commits)
    n_merges = sum(c["merges"] for c in commits)
    print(f"scanned {len(tree.repos)} repo(s) in {len(tree.nodes)} project node(s) from {len(given)} folder(s): "
          f"{len(techs)} technologies, {len(artifact['entries'])} entries, {code} lines of code, "
          f"{n_commits} commits, {n_merges} merges{' (selected contributors)' if emails is not None else ''} -> {args.out}")
    for n in notes:
        print(f"  note: {n}")
    return 0


def list_identities(tree: Tree, given: list[Path], notes: list[str], histories: dict[str, RepoHistory | None],
                    report_path: Path, checkouts: dict[str, Checkout] | None = None,
                    pids: dict | None = None) -> int:
    """The log pass only: who committed, for the user to pick their identities. Each identity's
    numbers are what a scan with `--contributor <it>` alone would count (D50: the same `eligible`,
    so commits shared by several checkouts count once, and only commits touching the given
    folders count). Identities with no such commit aren't listed (a note gives how many)."""
    checkouts = checkouts or {r.id: Checkout(tree, r, histories[r.id]) for r in tree.repos}
    pids = {} if pids is None else pids
    names: dict[str, Counter] = {}
    for co in checkouts.values():
        for c in co.commits:
            for email, name in history.people(c).items():
                got = names.setdefault(email, Counter())
                if name:
                    got[name] += 1
    per_repo: dict[str, list[dict]] = {r.id: [] for r in tree.repos}
    rows: list[dict] = []
    hidden = 0
    unknown_hidden = 0
    for email in sorted(names):
        name = names[email].most_common(1)[0][0] if names[email] else ""
        shown = history.key_email(email)  # D60: `select` is what to pass
        sel, _notes = select(tree, checkouts, {email}, pids)
        total, repos = [0, 0], []
        for r in tree.repos:
            mine = counted(checkouts[r.id], sel)
            if mine:
                n, m = sum(not c.is_merge for c in mine), sum(c.is_merge for c in mine)
                total[0] += n
                total[1] += m
                repos.append(r.id)
                per_repo[r.id].append({"name": name, "email": shown, "select": email, "commits": n, "merges": m,
                                       "bot": history.is_bot_identity(name, shown)})
        if not repos:
            # whose commits can't be told (D52) is not the same as no commit in the given folders
            if any(email in co.who.hidden(c) and co.nodes(c) for co in checkouts.values() for c in co.commits):
                unknown_hidden += 1
            else:
                hidden += 1
            continue
        rows.append({"name": name, "email": shown, "select": email, "commits": total[0], "merges": total[1],
                     "bot": history.is_bot_identity(name, shown), "repos": repos})
    order = lambda r: (-r["commits"], -r["merges"], r["email"])  # noqa: E731
    if hidden:
        notes = [*notes, f"{hidden} identit{'y' if hidden == 1 else 'ies'} with no commit touching the given folders "
                         f"not listed"]
    unknown_repos = [str(co.repo.root) for co in checkouts.values() if co.hist is not None and co.hist.unknown_roles]
    if unknown_repos:
        notes = [*notes, f"who took part in some commits can't be told in {', '.join(unknown_repos)} (a committed "
                         f".mailmap that can't be read, or conflicting ones): those participants aren't listed under "
                         f"anyone, and the commits' other participants keep them"
                         + (f"; {unknown_hidden} identit{'y' if unknown_hidden == 1 else 'ies'} seen only as such "
                            f"participants not listed" if unknown_hidden else "")]
    repos_out = []
    for r in tree.repos:
        hist = histories[r.id]
        repos_out.append({"id": r.id, "path": str(r.root), "history": r.history,
                          "identities": sorted(per_repo[r.id], key=order),
                          **({} if hist is not None else {"note": "not a git repository: no history to attribute"}),
                          **({"incomplete": hist.problem} if hist is not None and hist.problem else {})})
    report = {
        "note": "Local identity list. Contains names, emails and absolute paths; do not publish.",
        "roots": [str(g) for g in given],
        "notes": notes,
        "identities": sorted(rows, key=order),
        "unlisted_identities": hidden + unknown_hidden,
        "repos": repos_out,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"listed {len(report['identities'])} identit{'y' if len(report['identities']) == 1 else 'ies'} "
          f"in {len(tree.repos)} repo(s) -> {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
