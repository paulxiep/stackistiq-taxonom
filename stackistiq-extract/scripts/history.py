# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Git history for contributor scope: one log pass (commits, identities, touched paths), blame at
a fixed revision, and the provenance of facts. Standard library only, read-only: every command
runs in the checkout's commit view (gitcmd.run_view, D31), so the identity map, the ignore list
and attributes come from the scanned commit, never the working tree, the index or config; the
only file written is an ignore-revs list in a temp folder outside the repository.

Two attributions:
- Lines of code: the surviving line's last change (git-fame's and gitinspector's method,
  `git blame --porcelain -w -M -C -C` at one revision), so the wording says so. A line a bot only
  edited stays with the human who wrote it (D38: bot commits are blamed through with
  --ignore-rev); a line git can't pass through a bot commit (one the bot added) is nobody's.
- Evidence (D13): the commit that made the fact true, a fact being what a file says (a
  package, a module, the technology a command runs, a tool config), whatever its section,
  version, position or formatting. Provenance walks the commits that changed the file, through
  renames, moves between files, copies, merges and bot reformats. Reverting a revert, or
  uncommenting, credits whoever made the fact true again.

Bots (data/bots.yml), judged from the author identity written in the commit before any mailmap
(D42), are never credited, and their lines never go to a neighbour: a line or fact a bot
introduced belongs to nobody, unless that raw identity was selected explicitly (D15). The
repository's own .git-blame-ignore-revs stays an ignore list; a line or fact git can't attribute
past an ignored commit is unattributable."""
from __future__ import annotations

import difflib
import json
import os
import re
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path
from typing import Callable, Iterable, Mapping, NamedTuple

from gitcmd import (ABSENT, HEX, UNKNOWN, BlobReader, attribute_inputs, check_attr_at, commit_parents, diff_tree,
                    drop_temp, make_temp, resolve, run_view, shallow_snapshot)
from loc import LINGUIST_ATTRS  # the attributes the HEAD scan reads, read the same way at every commit


@dataclass(frozen=True)
class Commit:
    sha: str
    parents: tuple[str, ...]
    author: str                  # mailmap-resolved, normalised email (normalise_email)
    author_name: str             # mailmap-resolved
    coauthors: tuple[str, ...]   # normalised, mailmap-resolved emails from Co-authored-by trailers, one per raw
                                 # identity written (D53; the author's own raw identity again is left out). Two raw
                                 # identities mapped to one person both stay: people() counts that person once
    paths: tuple[str, ...]       # repo-relative paths changed; a merge is diffed against its first parent
    coauthor_names: tuple[str, ...] = ()  # names matching coauthors, for the local identity report
    boundary: bool = False  # a shallow clone cut its parents off: paths unknown (empty), parents real
    author_time: int | None = None  # author date (seconds): part of the rebase identity (D32)
    unknown_paths: bool = False  # the trees can't be read (a partial clone, D33): paths unknown (empty)
    raw_author: str = ""  # the author email as written in the commit, normalised, before any mailmap (D42)
    raw_name: str = ""  # the author name as written in the commit
    coauthors_raw: tuple[str, ...] = ()  # each co-author's email as written in its trailer (normalised), as coauthors
    coauthor_raw_names: tuple[str, ...] = ()  # each co-author's name as written in its trailer

    @property
    def raw_bot(self) -> bool:
        """The author as written in the commit is a bot (D42: judged before the mailmap)."""
        return is_bot_identity(self.raw_name or self.author_name, self.raw_author or self.author)

    @property
    def paths_unknown(self) -> bool:
        return self.boundary or self.unknown_paths

    @property
    def is_merge(self) -> bool:
        return len(self.parents) > 1


# ---------------------------------------------------------------- identities

NOREPLY = re.compile(r"^\d+\+(.+@users\.noreply\.github\.com)$")


def normalise_email(email: str) -> str:
    """Casefold; GitHub's "ID+login@users.noreply.github.com" and "login@..." are the same account."""
    e = email.strip().casefold()
    m = NOREPLY.match(e)
    return m.group(1) if m else e


NAME_PREFIX = "name:"
EMAIL_PREFIX = "email:"
RESERVED_PREFIXES = (NAME_PREFIX, EMAIL_PREFIX)


def email_key(email: str) -> str:
    """The key of an identity with an email (D60): the normalised email, written "email:<e>"
    when the email itself starts with a reserved prefix (an imported "name:olduser" address), so
    no email key can equal a name key. Empty without an email."""
    e = normalise_email(email)
    return EMAIL_PREFIX + e if e.startswith(RESERVED_PREFIXES) else e


def identity_key(email: str, name: str) -> str:
    """The key an identity is selected by (D60): its email key, or, for an identity without an
    email (an empty author email), "name:<Name>". Keys are one namespace: each names one identity."""
    e = email_key(email)
    return e if e else (NAME_PREFIX + name.strip() if name.strip() else "")


def selection_key(value: str) -> str:
    """A --contributor value as an identity key (D60), the inverse of the listing's `select`:
    "name:<Name>" a name key (the name trimmed), "email:<e>" the email <e> whatever it starts
    with, anything else an email (which may lack "@": an svn-import author like "olduser")."""
    v = value.strip()
    head = v[:max(map(len, RESERVED_PREFIXES))].casefold()
    if head.startswith(NAME_PREFIX):
        return NAME_PREFIX + v[len(NAME_PREFIX):].strip()
    if head.startswith(EMAIL_PREFIX):
        return email_key(v[len(EMAIL_PREFIX):])
    return email_key(v)


def key_email(key: str) -> str:
    """The email an identity key stands for ("" for a name key): what the listing shows."""
    if key.startswith(NAME_PREFIX):
        return ""
    return key[len(EMAIL_PREFIX):] if key.startswith(EMAIL_PREFIX) else key


# Bot identities come from the taxonom bundle's `bots` (data/bots.yml); scan.py passes the bundle
# it loaded, and anything else (tests, other callers) reads the bundle next to the scripts.
_BOTS: tuple[tuple[str, ...], frozenset[str], frozenset[str]] | None = None
_BUNDLE = Path(__file__).resolve().parent.parent / "taxonom.json"


def configure_bots(spec: dict | None) -> None:
    """Use the bundle's bot list: {"suffixes": [...], "names": [...], "emails": [...]}."""
    global _BOTS
    spec = spec or {}
    _BOTS = (tuple(x.casefold() for x in spec.get("suffixes") or ()),
             frozenset(_bot_key(x) for x in spec.get("names") or ()),
             frozenset(normalise_email(x) for x in spec.get("emails") or ()))


def _bot_spec() -> tuple[tuple[str, ...], frozenset[str], frozenset[str]]:
    if _BOTS is None:
        try:
            configure_bots(json.loads(_BUNDLE.read_text(encoding="utf-8")).get("bots"))
        except (OSError, ValueError):
            configure_bots({"suffixes": ["[bot]"]})
    assert _BOTS is not None
    return _BOTS


def _bot_key(text: str) -> str:
    """casefolded, GitHub's "<id>+" prefix removed, spaces and underscores as "-"."""
    t = re.sub(r"^\d+\+", "", text.strip().casefold())
    return re.sub(r"[\s_]+", "-", t)


def is_bot_identity(name: str, email: str) -> bool:
    """A bot: the whole email is a listed automation address ("action@github.com", the default
    identity of GitHub Actions workflows), or the name or the email's local part ends with a
    listed suffix ("dependabot[bot]", "ID+renovate[bot]@users.noreply.github.com"), or is a listed
    name, alone or followed by "-bot"/" bot" ("Renovate Bot", "renovate@...", "snyk-bot@...")."""
    suffixes, names, emails = _bot_spec()
    if normalise_email(email) in emails:
        return True
    for text in (name, email.split("@", 1)[0]):
        key = _bot_key(text)
        if not key:
            continue
        if any(key.endswith(sfx) for sfx in suffixes):
            return True
        if key in names or (key.endswith("-bot") and key[:-4] in names):
            return True
    return False


def is_bot(commit: Commit) -> bool:
    """The commit's author is a bot, judged from the identity written in the commit, before the
    mailmap (D42): a mailmap entry mapping a bot to a person doesn't make the bot's work theirs."""
    return commit.raw_bot


def bot_commits(commits: Iterable[Commit], selected_emails: set[str] | frozenset[str] = frozenset()) -> frozenset[str]:
    """The commits whose author is a bot (as written in the commit, D42), and so credited to
    nobody (D2), except an explicitly selected raw bot identity: a selection beats the bot list
    for that scan (D15)."""
    return frozenset(c.sha for c in commits if is_bot(c) and (c.raw_author or c.author) not in selected_emails)


def authored(commit: Commit, emails: set[str] | frozenset[str]) -> bool:
    """A selected identity authored the commit: the mailmap-resolved author is selected, unless
    the commit's own author is a bot (D42), whose work is a selected identity's only when that
    raw bot identity itself is selected (D15)."""
    if is_bot(commit):
        return (commit.raw_author or commit.author) in emails
    return commit.author in emails


AUTHOR = "author"  # the author's role; a co-author's is ("co", its raw name, its raw identity key)


class Participant(NamedTuple):
    """One person's part in a commit (D42, D53): their role, the identity that selects it (after
    the lineage's identity map, a bot's raw identity), its name, and the raw name and email
    written in the commit or trailer (what an identity map is asked about)."""
    role: object
    identity: str
    name: str
    raw_name: str
    raw_email: str
    bot: bool


def participants(commit: Commit) -> list[Participant]:
    """The commit's author, then its co-authors, as people(): a bot's identity is the raw one
    written in the commit or trailer (bots are judged before any mapping)."""
    n = len(commit.coauthors)
    raws = commit.coauthors_raw if len(commit.coauthors_raw) == n else commit.coauthors
    raw_names = commit.coauthor_raw_names if len(commit.coauthor_raw_names) == n else ("",) * n
    names = commit.coauthor_names if len(commit.coauthor_names) == n else ("",) * n
    raw_author = commit.raw_author or commit.author
    out = [Participant(AUTHOR, raw_author if is_bot(commit) else commit.author,
                       (commit.raw_name or commit.author_name) if is_bot(commit) else commit.author_name,
                       commit.raw_name, key_email(raw_author), is_bot(commit))]
    for mapped, raw, raw_name, name in zip(commit.coauthors, raws, raw_names, names):
        bot = is_bot_identity(raw_name, raw)
        out.append(Participant(("co", raw_name, raw), raw if bot else mapped, raw_name if bot else name, raw_name,
                               key_email(raw), bot))
    return out


def people(commit: Commit, unknown: Callable[[Participant], bool] | None = None) -> dict[str, str]:
    """{identity: name}: who can select this commit (D42, D53). An identity is the author's or a
    co-author's email after the lineage's identity map, except a bot's, which is the raw identity
    written in the commit or trailer (bots are judged before any mapping): a mailmap entry mapping
    a bot to a person doesn't make the bot's commit that person's. Each identity once. `unknown`
    leaves out participants whose identity can't be told (D52, D56)."""
    out: dict[str, str] = {}
    for p in participants(commit):
        if unknown is None or not unknown(p):
            out.setdefault(p.identity, p.name)
    return out


def identities(commits: Iterable[Commit]) -> list[dict]:
    """[{name, email, commits, merges}] for every identity that can select a commit (people), sorted
    by commits, most first. A commit counts once per identity; the name is the one that identity
    used most. A bot's commit is listed under the bot's own identity, whatever the mailmap says (D42).
    Every commit of the log counts here; the identity listing of a scan counts only the commits
    each identity would get if selected (scan.eligible, D50)."""
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    names: dict[str, Counter] = defaultdict(Counter)
    for c in commits:
        for email, name in people(c).items():
            counts[email][1 if c.is_merge else 0] += 1
            if name:
                names[email][name] += 1
    rows = [{"name": names[e].most_common(1)[0][0] if names[e] else "", "email": e, "commits": n, "merges": m}
            for e, (n, m) in counts.items()]
    return sorted(rows, key=lambda r: (-r["commits"], -r["merges"], r["email"]))


def union_commits(*logs: Iterable[Commit]) -> list[Commit]:
    """Commits of several checkouts of one repository, each once by hash (shared history counts
    once), in first-seen order. Where one checkout has a commit as a shallow boundary (changed
    paths unknown) and another has it whole, the whole one is kept."""
    out: dict[str, Commit] = {}
    for log in logs:
        for c in log:
            prev = out.get(c.sha)
            if prev is None or (prev.paths_unknown and not c.paths_unknown):
                out[c.sha] = c
    return list(out.values())


def selected(commit: Commit, emails: set[str] | frozenset[str]) -> bool:
    """A selected identity can select the commit (people): its author or a co-author, after the
    identity map, a bot only by its raw identity (D42; an explicit selection of a raw bot identity
    makes it a person, D15). Emails already normalised."""
    return any(e in emails for e in people(commit))


def commit_groups(commits: Iterable[Commit], node_of_path: Callable[[str], str | None],
                  keep: Callable[[Commit], bool] = lambda c: True, pathless: str | None = None) -> list[dict]:
    """[{"projects": [sorted node ids], "commits": n, "merges": m}] grouped by the set of nodes a commit
    touched, so any subtree total counts each commit once. Commits touching no node are skipped.
    A commit that changes no path at all (an empty commit, a merge whose first-parent diff is empty,
    or a shallow boundary commit whose changes are unknown) counts on `pathless`: the repository's root node when the whole repository is selected; with
    only sub-folders selected (pathless None) it touches none of them and is skipped."""
    groups: dict[tuple[str, ...], list[int]] = defaultdict(lambda: [0, 0])
    for c in commits:
        if not keep(c):
            continue
        if not c.paths:
            nodes = {pathless} if pathless is not None else set()
        else:
            nodes = {n for n in map(node_of_path, c.paths) if n is not None}
        if nodes:
            groups[tuple(sorted(nodes))][1 if c.is_merge else 0] += 1
    return [{"projects": list(k), "commits": n, "merges": m} for k, (n, m) in sorted(groups.items())]


# ---------------------------------------------------------------- log pass

# One header per commit; -z ends each field with NUL. Names, emails and trailers can't hold NUL,
# and paths are NUL-terminated, so any byte (spaces, newlines, non-ASCII) survives.
LOG_FORMAT = ("%x1e%H%x00%P%x00%aN%x00%aE%x00%at%x00%(trailers:key=Co-authored-by,valueonly,unfold,separator=%x1f)%x00"
              "%an%x00%ae%x00")
HEADER = re.compile(rb"\x1e([0-9a-f]{40}|[0-9a-f]{64})")
CONTACT = re.compile(r"^(.*?)\s*<([^<>]*)>\s*$")
MAILMAP_CHUNK = 200  # contacts per check-mailmap call, well under any command-line limit
MAILMAP = ".mailmap"


def combined_identity_map(maps: Iterable[tuple[str, bytes | None]]) -> tuple[str, bytes | None]:
    """D52: the union of the READABLE committed maps (identity_map of each member), in the order
    given (a later entry for the same identity replaces an earlier one, as git reads a mailmap).
    An unreadable member doesn't poison the others; only when no member is readable and some are
    unreadable is the map unknown. A project lineage combines its members by ancestry instead
    (lineage_identity_map, D56)."""
    parts: list[bytes] = []
    readable = unreadable = False
    for kind, content in maps:
        if kind == "unreadable":
            unreadable = True
            continue
        readable = True
        if kind == "blob" and content:
            parts.append(content if content.endswith(b"\n") else content + b"\n")
    if unreadable and not readable:
        return "unreadable", None
    return ("blob", b"".join(parts)) if parts else ("none", None)


MailmapKey = tuple[str, str | None]  # (commit email casefolded, commit name casefolded or None)


def parse_mailmap(content: bytes) -> dict[MailmapKey, tuple[str | None, str | None]]:
    """A .mailmap as git reads it: {(commit email, commit name or None): (proper name or None,
    proper email or None)}; a later line for the same key sets the fields it names (git's
    add_mapping). Comment lines (#) and lines without an email are skipped."""
    out: dict[MailmapKey, tuple[str | None, str | None]] = {}
    for raw in content.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m1 = re.match(r"^([^<]*)<([^>]*)>(.*)$", line)
        if not m1:
            continue
        name1, email1, rest = m1.group(1).strip() or None, m1.group(2).strip(), m1.group(3)
        m2 = re.match(r"^([^<]*)<([^>]*)>", rest)
        if m2:
            name2, email2 = m2.group(1).strip() or None, m2.group(2).strip()
            key: MailmapKey = (email2.casefold(), name2.casefold() if name2 else None)
            value = (name1, email1 or None)
        else:
            key, value = (email1.casefold(), None), (name1, None)
        old = out.get(key, (None, None))
        out[key] = (value[0] if value[0] is not None else old[0], value[1] if value[1] is not None else old[1])
    return out


def render_mailmap(entries: dict[MailmapKey, tuple[str | None, str | None]]) -> bytes:
    """parse_mailmap's entries as mailmap lines git reads back to the same mapping."""
    lines = []
    for (email, name), (pname, pemail) in sorted(entries.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        if pemail is None and name is None:
            lines.append(f"{pname or ''} <{email}>")
        else:
            lines.append(f"{pname or ''} <{pemail or email}> {name or ''} <{email}>".replace("  ", " ").strip())
    return "".join(line + "\n" for line in lines).encode("utf-8")


def mailmap_identity(entries: dict[MailmapKey, tuple[str | None, str | None]], name: str, email: str) -> str | None:
    """The identity key git's mailmap gives the raw identity "name <email>" (a name-qualified
    entry before an email-only one, both matched casefolded), None when no entry maps it.
    `entries` keyed as parse_mailmap's, emails normalised or not: `email` is compared both ways."""
    e = normalise_email(email)
    hit = (entries.get((email.casefold(), name.casefold())) or entries.get((e, name.casefold()))
           or entries.get((email.casefold(), None)) or entries.get((e, None)))
    if hit is None:
        return None
    pname, pemail = hit
    return identity_key(pemail if pemail is not None else email, pname if pname is not None else name)


@dataclass(frozen=True)
class IdentityConflicts:
    """D56 by effective mapping: the identity maps of a lineage's diverged tops (parsed, in member
    order). A raw identity (name and email as written) conflicts when two tops map it to different
    identities; a top that doesn't map it never conflicts, and a display-name-only difference
    (the same identity key) is no conflict. Judged per raw name and email, so a name-specific rule
    conflicting leaves another name on the same email alone, whatever order the inputs came in."""
    tops: tuple[dict, ...] = ()

    def __post_init__(self) -> None:
        # keyed by normalised email too (participants carry normalised raw emails: a GitHub
        # "ID+login@users.noreply.github.com" is "login@users.noreply.github.com")
        object.__setattr__(self, "tops", tuple({**t, **{(normalise_email(e), n): v for (e, n), v in t.items()}}
                                               for t in self.tops))

    def conflicted(self, name: str, email: str) -> bool:
        if len(self.tops) < 2:
            return False
        return len({k for t in self.tops if (k := mailmap_identity(t, name, email)) is not None}) > 1

    def __bool__(self) -> bool:
        return len(self.tops) > 1


def lineage_identity_map(members: list[tuple[str, tuple[str, bytes | None]]],
                         contains: Callable[[str, str], bool]) -> tuple[tuple[str, bytes | None], IdentityConflicts]:
    """D42, D52, D56: one identity map for a project lineage. `members` are (member id, its
    committed map); contains(a, b) tells whether member a's HEAD contains member b's (b is a's
    ancestor, or the same commit). Ancestry decides, never commit time: a member whose HEAD
    another readable member's HEAD contains is superseded (its map is an older version of the
    descendant's). The remaining members have diverged: their entries union (the map git reads
    the log with), and IdentityConflicts tells which raw identities they map to different people
    (those participants are unknown: flagged, never guessed). Unreadable members don't poison the
    others (D52); only when none is readable is the map unknown. Returns ((kind, content),
    conflicts)."""
    readable = [(m, c) for m, (k, c) in members if k != "unreadable"]
    if not readable:
        return (("unreadable", None) if members else ("none", None)), IdentityConflicts()
    ids = [m for m, _c in readable]
    tops = []
    for m, content in readable:
        superseded = any(o != m and contains(o, m) and not (contains(m, o) and o > m) for o in ids)
        if not superseded:
            tops.append((m, content))
    parsed = [parse_mailmap(content or b"") for _m, content in sorted(tops)]
    merged: dict[MailmapKey, tuple[str | None, str | None]] = {}
    for entries in parsed:
        for key, (pn, pe) in entries.items():
            on, oe = merged.get(key, (None, None))
            merged[key] = (on if on is not None else pn, oe if oe is not None else pe)
    return (("blob", render_mailmap(merged)) if merged else ("none", None)), IdentityConflicts(tuple(parsed))


def identity_map(repo: Path, rev: str) -> tuple[str, bytes | None]:
    """The identity map of commit `rev` (D31): ("none", None) when the commit has no .mailmap,
    ("blob", content) when it has a readable one, ("unreadable", None) when it has one that can't
    be read, or its trees can't (D33: identities are then unknown, never unmapped)."""
    commit = resolve(repo, rev)
    if commit is None:
        return "unreadable", None
    reader = BlobReader(repo)
    try:
        kind, oid = reader.lookup(commit, MAILMAP)
        if kind == ABSENT:
            return "none", None
        data = reader.read(oid) if kind == "blob" and oid else None
        return ("unreadable", None) if data is None else ("blob", data)
    finally:
        reader.close()


class _MailmapFile:
    """The identity map as a temp file outside the repository, for `-c mailmap.file=` (gitcmd.PINNED
    clears mailmap.file and mailmap.blob, and the commit view has no working tree whose .mailmap
    git would read: this file is the only map)."""

    def __init__(self, content: bytes | None):
        self.tmp = make_temp("stackistiq-mailmap-") if content else None
        self.args: list[str] = []
        if self.tmp is not None and content is not None:
            path = self.tmp / "mailmap"
            path.write_bytes(content)
            self.args = ["-c", f"mailmap.file={path}"]

    def __enter__(self) -> "_MailmapFile":
        return self

    def __exit__(self, *exc) -> None:
        if self.tmp is not None:
            drop_temp(self.tmp)


def log_commits(repo: Path, rev: str, pathspecs: list[str] | None = None, timeout: int = 600, *,
                identity: tuple[str, bytes | None] | None = None, status: dict | None = None) -> list[Commit] | None:
    """Every commit reachable from rev, newest first, in ONE `git log` pass: mailmap applied (%aN/%aE,
    co-authors through check-mailmap), changed paths with merges diffed against their first parent,
    renames as delete + add (both sides touched). With pathspecs, only commits whose changes touch them,
    each listing only the matching paths. Nothing is excluded otherwise (bots, empty commits stay).
    The identity map is the .mailmap committed in rev (or `identity`, identity_map() of another
    commit: one map for several checkouts of one repository) and nothing else (D31): not the
    working tree's, not mailmap.file or mailmap.blob from any config.
    In a shallow clone the cut-off commits look like roots (no parents). When the trees can't be
    read (a treeless partial clone), the commits are still listed, their paths unknown
    (unknown_paths; status["paths"] = "unknown"); status["mailmap"] is "unreadable" when the
    identity map can't be read (identities are then unmapped and must not be trusted). Returns
    None if git fails."""
    status = status if status is not None else {}
    commit = resolve(repo, rev)
    if commit is None:
        return None
    kind, content = identity or identity_map(repo, commit)
    status["mailmap"] = kind
    with _MailmapFile(content) as mm:
        base = [*mm.args, "log", "-z", "--no-color", "--no-show-signature", "--no-ext-diff", "--no-textconv",
                "--encoding=UTF-8", f"--format={LOG_FORMAT}"]
        args = [*base[:-1], "--no-renames", "--no-relative", "--diff-merges=first-parent", "--name-only", base[-1]]
        if pathspecs:
            # No history simplification: walk every commit and keep those whose own first-parent diff
            # touches the pathspecs (default simplification would hide side-branch commits and merges).
            args += ["--full-history", "--sparse"]
        out = run_view(repo, *args, "--end-of-options", commit, "--", *(pathspecs or []), timeout=timeout)
        unknown_paths = False
        if out is None and not pathspecs:
            out = run_view(repo, *base, "--end-of-options", commit, "--", timeout=timeout)
            unknown_paths = out is not None
        if out is None:
            return None
        if unknown_paths:
            status["paths"] = "unknown"
        raw = _parse_log(out, unknown_paths)
        raw_ids = {r[0]: (r[7], r[8]) for r in raw}
        raw = [r[:7] for r in raw]
        # A shallow clone's boundary commits look like roots, and their diff lists every file as added.
        # Their real parents are in the commit object (so a merge stays a merge); their changed paths
        # are unknown (the parent tree is missing), so they touch no folder (see commit_groups).
        cut = shallow_commits(repo)
        boundary = {r[0] for r in raw if r[0] in cut}
        raw = [(sha, _commit_parents(repo, sha) or parents, name, email, at, trailers, []) if sha in boundary
               else (sha, parents, name, email, at, trailers, paths)
               for sha, parents, name, email, at, trailers, paths in raw]
        if pathspecs:
            raw = [r for r in raw if r[6]]
        resolved = _mailmap(repo, {c for r in raw for c in r[5]}, mm.args)
    commits = []
    for sha, parents, name, email, at, trailers, paths in raw:
        author = identity_key(email, name)
        raw_name, raw_email = raw_ids.get(sha, ("", ""))
        raw_author = identity_key(raw_email, raw_name)
        # D53: every raw participant is kept as written, deduplicated only on the raw identity (name
        # and email) and never on what the identity map makes of it: whether a mapping can be
        # trusted is decided later, per participant (IdentityConflicts), and only then do known
        # identities collapse (people). So the order of the trailers can't decide who keeps the
        # commit, and a name-specific mapping (Old B <shared> -> Bea beside author Old A <shared>
        # -> Alex) keeps both people. A trailer repeating the author's own raw identity (the same
        # name and email as written) adds nothing; whether two raw identities are one person is
        # never judged here by a mapping that may itself conflict.
        co: dict[tuple[str, str], tuple[str, str, str, str]] = {}
        for contact in trailers:
            co_name, co_email = resolved.get(contact, ("", ""))
            co_email = email_key(co_email)
            c_raw_name, c_raw = _contact_raw(contact)
            raw_key = c_raw or co_email
            if not co_email or (raw_key == raw_author and c_raw_name.casefold() == raw_name.casefold()):
                continue
            co.setdefault((c_raw_name.casefold(), raw_key), (co_email, co_name, c_raw_name, raw_key))
        commits.append(Commit(sha, parents, author, name, tuple(v[0] for v in co.values()), tuple(paths),
                              tuple(v[1] for v in co.values()), sha in boundary, at,
                              unknown_paths and sha not in boundary, raw_author, raw_name,
                              tuple(v[3] for v in co.values()), tuple(v[2] for v in co.values())))
    return commits


def _contact_raw(contact: str) -> tuple[str, str]:
    """(name, normalised email) of a co-author trailer value as written (before the mailmap)."""
    m = CONTACT.match(contact)
    if m and m.group(2).strip():
        return m.group(1).strip(), email_key(m.group(2))
    c = contact.strip()
    return "", email_key(c) if re.fullmatch(r"[^\s<>@]+@[^\s<>]+", c) else ""


def _commit_parents(repo: Path, sha: str) -> tuple[str, ...] | None:
    return commit_parents(repo, sha)


def _parse_log(out: bytes, pathless: bool = False) -> list[tuple]:
    """(sha, parents, name, email, author time, co-author contacts, paths, raw name, raw email)
    per commit from the -z log output (pathless: a log without --name-only); name and email are
    the mailmap's, the raw ones as written in the commit (D42)."""
    toks = out.split(b"\0")
    raw, i, n = [], 0, len(toks)
    while i < n:
        m = HEADER.fullmatch(toks[i].lstrip(b"\n"))
        if not m or i + 7 >= n:
            i += 1
            continue
        parents = tuple(toks[i + 1].decode("ascii", "replace").split())
        name, email = (t.decode("utf-8", "replace").strip() for t in toks[i + 2:i + 4])
        at_s = toks[i + 4].decode("ascii", "replace").strip()
        at = int(at_s) if at_s.lstrip("-").isdigit() else None
        trailers = [t.strip() for t in toks[i + 5].decode("utf-8", "replace").split("\x1f") if t.strip()]
        raw_name, raw_email = (t.decode("utf-8", "replace").strip() for t in toks[i + 6:i + 8]) if i + 7 < n else ("", "")
        i += 9  # toks[i + 8] is the empty record terminator -z adds after the format
        paths: list[str] = []
        first = True
        while i < n and not HEADER.fullmatch(toks[i].lstrip(b"\n")):
            p = toks[i][1:] if first and toks[i].startswith(b"\n") else toks[i]  # "\n" separates header and paths
            first = False
            if p and not pathless:
                paths.append(os.fsdecode(p))
            i += 1
        raw.append((m.group(1).decode("ascii"), parents, name, email, at, trailers, paths, raw_name, raw_email))
    return raw


def _mailmap(repo: Path, contacts: set[str], mm_args: list[str] | None = None) -> dict[str, tuple[str, str]]:
    """Co-author trailer value -> (name, email) after the commit's identity map (mm_args). Values git
    can't parse as a contact keep their raw email (or are dropped if there is none)."""
    parsed: dict[str, tuple[str, str]] = {}
    for c in contacts:
        m = CONTACT.match(c)
        if m and m.group(2).strip():
            parsed[c] = (m.group(1).strip(), m.group(2).strip())
        elif re.fullmatch(r"[^\s<>@]+@[^\s<>]+", c):
            parsed[c] = ("", c)
    keys = sorted(parsed)
    for start in range(0, len(keys), MAILMAP_CHUNK):
        chunk = keys[start:start + MAILMAP_CHUNK]
        query = [f"{n} <{e}>" if n else f"<{e}>" for n, e in (parsed[k] for k in chunk)]
        out = run_view(repo, *(mm_args or []), "check-mailmap", "--end-of-options", *query, timeout=60)
        lines = (out or b"").decode("utf-8", "replace").split("\n")
        if out is None or len(lines) < len(chunk):
            continue  # keep the unmapped values; they are still casefolded by normalise_email
        for key, line in zip(chunk, lines):
            if (m := CONTACT.match(line)):
                parsed[key] = (m.group(1).strip() or parsed[key][0], m.group(2).strip())
    return parsed


# ---------------------------------------------------------------- blame

def shallow_commits(repo: Path) -> frozenset[str]:
    """Commits whose parents a shallow clone cut off; lines blamed to them may be older. The
    checkout's shallow file as read once per scan (gitcmd.shallow_snapshot, D44), the same one
    the commit view hands to git."""
    return shallow_snapshot(repo)


BLAME_HEADER = re.compile(rb"^([0-9a-f]{40}|[0-9a-f]{64}) (\d+) (\d+)(?: \d+)?$")
BLAME_OPTIONS = ("blame", "--porcelain", "-w", "-M", "-C", "-C", "--root", "--no-textconv", "--no-ignore-revs-file")


class Hit(NamedTuple):
    """Blame's answer for one line at the blamed revision."""
    sha: str | None  # the commit; None if unattributable (why)
    line: int  # the line's number in that commit's version of `path`
    path: str  # the file in that commit (moves and copies follow their origin)
    text: str  # the line's text at the blamed revision
    why: str | None = None  # "shallow_boundary" | "ignored_revision" when sha is None
    raw: str | None = None  # the commit git named, even when it isn't attributable


def _unquote(b: bytes) -> bytes:
    """A C-quoted path from git porcelain output ("filename" lines) back to its bytes."""
    if not (len(b) >= 2 and b.startswith(b'"') and b.endswith(b'"')):
        return b
    out, i, body = bytearray(), 0, b[1:-1]
    esc = {ord("n"): 10, ord("t"): 9, ord("r"): 13, ord("a"): 7, ord("b"): 8, ord("f"): 12, ord("v"): 11,
           ord("\\"): 92, ord('"'): 34}
    while i < len(body):
        c = body[i]
        if c == 92 and i + 1 < len(body):
            n = body[i + 1]
            if n in esc:
                out.append(esc[n])
                i += 2
                continue
            if 48 <= n <= 55 and i + 3 < len(body) and all(48 <= x <= 55 for x in body[i + 1:i + 4]):
                out.append(int(body[i + 1:i + 4], 8))
                i += 4
                continue
        out.append(c)
        i += 1
    return bytes(out)


def _parse_porcelain(out: bytes, shallow: frozenset[str], unblamable: frozenset[str] = frozenset(),
                     unblamable_why: str = "ignored_revision") -> dict[int, Hit]:
    """{final line number: Hit} from `git blame --porcelain`. Lines blamed to a shallow clone's cut
    commit, or to a "boundary", are unattributable (shallow_boundary); so are lines still blamed to
    a commit in `unblamable` (git couldn't pass the line through an ignored commit)."""
    hits: dict[int, Hit] = {}
    boundary: set[str] = set()
    fname_of: dict[str, str] = {}
    sha, orig, final, fname, in_header = None, 0, 0, None, True
    for line in out.split(b"\n"):
        if in_header:
            if (m := BLAME_HEADER.match(line)):
                sha, orig, final, fname = m.group(1).decode("ascii"), int(m.group(2)), int(m.group(3)), None
                in_header = False
            continue
        if line.startswith(b"\t"):  # the line's content ends each record
            path = fname if fname is not None else fname_of.get(sha or "", "")
            text = line[1:].decode("utf-8", "replace")
            if sha in shallow or sha in boundary:
                hits[final] = Hit(None, orig, path, text, "shallow_boundary", sha)
            elif sha in unblamable:
                hits[final] = Hit(None, orig, path, text, unblamable_why, sha)
            else:
                hits[final] = Hit(sha, orig, path, text, None, sha)
            in_header = True
        elif line == b"boundary":
            boundary.add(sha or "")
        elif line.startswith(b"filename "):
            fname = os.fsdecode(_unquote(line[len(b"filename "):]))
            fname_of[sha or ""] = fname
    return hits


def _parse_blame(out: bytes, shallow: frozenset[str]) -> list[str | None]:
    hits = _parse_porcelain(out, shallow)
    return [h.sha if (h := hits.get(i)) else None for i in range(1, max(hits, default=0) + 1)]


def _blame(repo: Path, rev: str, path: str, ignore_file: Path | None, timeout: int = 120) -> bytes | None:
    commit = resolve(repo, rev)  # blame's revision parsing doesn't take --end-of-options: a commit id only
    if commit is None:
        return None
    # --root: a true root commit is not a boundary; shallow cuts come from the shallow file instead.
    # --no-ignore-revs-file drops any blame.ignoreRevsFile so results are reproducible (D31; the
    # commit view has no config of its own anyway).
    args = list(BLAME_OPTIONS)
    if ignore_file is not None:
        args += ["--ignore-revs-file", str(ignore_file)]
    return run_view(repo, *args, commit, "--", path, timeout=timeout)


def blame_detail(repo: Path, rev: str, path: str, ignore_revs: Path | None = None, *,
                 ignored: frozenset[str] = frozenset(), shallow: frozenset[str] | None = None,
                 timeout: int = 120, unblamable_why: str = "ignored_revision") -> list[Hit] | None:
    """Blame of every line of `path` at `rev` (lines follow git's "\\n" split, so the last line needs
    no newline). Whitespace-only changes are ignored (-w); moved or copied lines follow their origin,
    including copies of files the creating commit touched (-M -C -C). `ignore_revs` is the
    repository's own ignore list, and `ignored` its commits: a line git still blames on one of them
    couldn't be passed through it and is unattributable. A fixed revision never sees uncommitted
    lines: they are absent, not unattributed. None if git fails (missing path, timeout)."""
    if shallow is None:
        shallow = shallow_commits(repo)
    out = _blame(repo, rev, path, ignore_revs, timeout=timeout)
    if out is None:
        return None
    hits = _parse_porcelain(out, shallow, ignored, unblamable_why)
    n = max(hits, default=0)
    if any(i not in hits for i in range(1, n + 1)):
        return None
    return [hits[i] for i in range(1, n + 1)]


def blame_lines(repo: Path, rev: str, path: str, ignore_revs: Path | None = None, *,
                shallow: frozenset[str] | None = None, ignored: frozenset[str] = frozenset(),
                timeout: int = 120) -> list[str | None] | None:
    """The commit each line of `path` at `rev` is attributed to (the last change to a surviving line),
    or None for an unattributable line (see blame_detail). None if git fails."""
    hits = blame_detail(repo, rev, path, ignore_revs, ignored=ignored, shallow=shallow, timeout=timeout)
    return None if hits is None else [h.sha for h in hits]


def author_lines(blame: list[str | None], author_of: dict[str, str], emails: set[str],
                 bots: set[str] | frozenset[str] = frozenset()) -> list[bool]:
    """True where the line's blame commit was authored (mailmap-resolved, normalised) by one of emails
    and isn't a bot commit (`bots`: their lines belong to nobody). author_of comes from an
    unrestricted log_commits pass, since -C can attribute a line to a commit that only touched
    another folder. Co-author trailers don't count for lines."""
    return [s is not None and s not in bots and author_of.get(s) in emails for s in blame]


def blame_files(repo: Path, rev: str, paths: Iterable[str], ignore_revs: Path | None = None, *,
                ignored: frozenset[str] = frozenset(), bots: frozenset[str] = frozenset(), workers: int | None = None,
                timeout: int = 120) -> tuple[dict[str, list[Hit]], dict[str, str]]:
    """blame_detail for many files on a bounded thread pool (each file is one git process, so
    threads only wait). Returns ({path: hits}, {path: "timeout" | "failed"}); never raises.

    `bots` (D38): bot commits (selected identities already left out, D15). A line whose blame
    lands on one is blamed again through the bot commits (--ignore-rev): a line the bot only
    edited (a version bump) goes back to the human line it changed (pass_bot_lines); a line git
    can't pass through (one the bot added) keeps the bot's commit, and belongs to nobody."""
    shallow = shallow_commits(repo)
    workers = workers or min(8, os.cpu_count() or 2)
    commit = resolve(repo, rev) or rev
    bot_file: Path | None = None
    tmp = make_temp("stackistiq-bots-") if bots else None
    if tmp is not None:
        bot_file = tmp / "ignore-revs"
        listed = set(bots) | set(ignored)
        bot_file.write_text("".join(s + "\n" for s in sorted(listed)), encoding="ascii")
    reader = BlobReader(repo) if bots else None

    def one(path: str) -> tuple[str, list[Hit] | None, float]:
        start = time.monotonic()
        hits = blame_detail(repo, commit, path, ignore_revs, ignored=ignored, shallow=shallow, timeout=timeout)
        if hits is not None and bot_file is not None and reader is not None and any(h.sha in bots for h in hits):
            through = blame_detail(repo, commit, path, bot_file, ignored=ignored | bots, shallow=shallow, timeout=timeout,
                                   unblamable_why="bot")
            hits = None if through is None or len(through) != len(hits) else pass_bot_lines(hits, through, bots, reader)
        return path, hits, time.monotonic() - start

    done: dict[str, list[Hit]] = {}
    failed: dict[str, str] = {}
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for path, lines, took in pool.map(one, list(dict.fromkeys(paths))):
                if lines is None:
                    failed[path] = "timeout" if took >= timeout else "failed"
                else:
                    done[path] = lines
    finally:
        if reader is not None:
            reader.close()
        if tmp is not None:
            drop_temp(tmp)
    return done, failed


PASS_SIMILARITY = 0.5  # how alike a bot-edited line and the human line it came from must be


def pass_bot_lines(plain: list[Hit], through: list[Hit], bots: frozenset[str], blobs: BlobReader) -> list[Hit]:
    """D38: the lines plain blame gives to a bot commit, decided by blame through the bot commits.
    git's --ignore-rev hands a line it can't match exactly to a nearby line's commit, so a line
    passes to the commit `through` names only when that commit's version of the line (its text
    at the line blame names) is alike (PASS_SIMILARITY) and no other line claims it: not a line
    plain blame already gives to that very line, nor a more alike bot-edited line. Every other bot
    line, and one git couldn't pass at all, keeps its bot commit: nobody's."""
    out = list(plain)
    texts: dict[tuple[str, str], list[str] | None] = {}

    def line_text(sha: str, path: str, n: int) -> str | None:
        if (sha, path) not in texts:
            data = blobs.read(f"{sha}:{path}") if "\n" not in path else None
            texts[(sha, path)] = None if data is None else data.decode("utf-8", "replace").split("\n")
        lines = texts[(sha, path)]
        return lines[n - 1] if lines is not None and 0 < n <= len(lines) else None

    claimed = {(h.sha, h.path, h.line) for h in plain if h.sha is not None and h.sha not in bots}
    best: dict[tuple[str, str, int], tuple[float, int]] = {}
    for i, (p, t) in enumerate(zip(plain, through)):
        if p.sha is None or p.sha not in bots or t.sha is None or t.sha in bots:
            continue
        slot = (t.sha, t.path, t.line)
        if slot in claimed:
            continue
        old = line_text(t.sha, t.path, t.line)
        if old is None:
            continue
        score = difflib.SequenceMatcher(None, old.strip(), p.text.strip(), autojunk=False).ratio()
        if score >= PASS_SIMILARITY and (slot not in best or score > best[slot][0]):
            best[slot] = (score, i)
    for _score, i in best.values():
        t = through[i]
        out[i] = Hit(t.sha, t.line, t.path, plain[i].text, None, t.sha)
    return out


# ---------------------------------------------------------------- fact provenance (evidence, D13)

WALK_BUDGET = 60.0  # seconds of provenance walking per repository; facts left after it are unattributed


class Origin(NamedTuple):
    """Who made a fact true (D13): the introducing commits, usually one; several when the fact
    came together from several files at once (D23: each origin is credited). `why` is set when
    a branch of the walk couldn't be settled (D14: the fact keeps its observation, flagged):
    "time_budget", "shallow_boundary" (the history is cut before the origin), "ignored_revision"
    (a commit of the repository's own .git-blame-ignore-revs), "unreadable_history" (an older
    version, commit or tree can't be read: over the size cap, missing from a partial clone)."""
    shas: tuple[str, ...]
    why: str | None = None

    @property
    def sha(self) -> str | None:
        """The one introducer, when the walk found exactly one and nothing is unsettled."""
        return self.shas[0] if len(self.shas) == 1 and self.why is None else None


# extract(path, blob, attrs) -> the facts the file's content states at that path under that
# commit's .gitattributes values for it, or None if they can't be told and the content could
# matter (too large or binary for a file whose content evidence is read). A version whose blob is
# missing is unknown without asking.
# Facts are any hashable keys (usage.FactKey in the scan). With a Contexts provider, extract and
# locate get one more argument: the resolution context of that commit (D47, Context@R).
Extract = Callable[..., "Iterable[object] | None"]
# locate(path, blob, attrs) -> every occurrence of every fact in that version, in one pass:
# {fact: {(first, last): identity}}, each statement with its span of lines (1-based, however many
# lines it takes) and its identity (what tells it from another statement of the fact, comments
# and layout aside; None: its lines' text tells). {} for a fact stated on no line (a whole-file
# fact); None when the version can't be read (D40, review 14). Without it, a Mapping returned by
# extract gives each fact's first location (.first, .last).
Locate = Callable[..., "Mapping[object, Mapping[tuple[int, int], str | None]] | None"]
Span = tuple[int, int]
STATEMENTS_SEP = "\x1f"  # a locate identity holding several statements on the same lines
# techs(fact) -> the technologies a fact names (D23's fallback for a fact that changed kind).
Techs = Callable[[object], "Iterable[str]"]

# The walk's unit: ((head path, head fact), fact traced here, occurrence). The occurrence is the
# span of lines one statement of the fact takes in the version being read (D58: each occurrence is
# followed on its own, so who wrote which one survives every move); None for a fact stated on no
# line, or whose lines can't be told (followed by file); EVERY for "each occurrence here" (a head
# fact, or one that came out of a version that couldn't be read line by line).
EVERY = "every"
_Pair = tuple[tuple[str, object], object, object]


class Contexts:
    """D47: the resolution context of every revision, Context@R, for holds(F, R) = F in
    file_facts(path@R, content@R, attrs@R, local=Context@R). The scan's provider (scan.py) builds
    it from R's whole tree and caches it by a key that changes only when resolution can change;
    this base class is the interface (and the "no context" provider: one context for all)."""

    def at(self, commit: str) -> tuple[object, object] | None:
        """(key, context) at `commit`; None when it can't be built (unknown, D33)."""
        return None, None

    def inputs(self, context: object, fact: object, path: str) -> Iterable[str]:
        """Pathspecs (git :(glob) magic) whose change can alter whether `fact` holds for the
        file `path` under `context`; the file and its .gitattributes are added by the walk."""
        return ()

    def matches(self, spec: str, path: str) -> bool:
        """Whether the repo-relative `path` matches the pathspec `spec`."""
        return spec == path

    def unknown(self, context: object, fact: object, path: str) -> bool:
        """D55: whether `fact`'s truth in `path` is unknown under `context` (a config input of its
        resolution can't be read)."""
        return False


class Provenance:
    """Who introduced each fact true at `head` (D13). A fact is (file, kind, key): what a file
    says (a package, a module, the technology a command runs, a tool config, a file name match),
    whatever its section, version, line or formatting. A fact's inputs are the file's path, its
    content and that commit's .gitattributes values for it (D21), answered by git's own engine
    (gitcmd.check_attr_at, D35); facts are cached per (blob id, path, attributes).

    A fact's truth at revision R is holds(F, R) (D47): F is among the facts of p's content at R,
    with R's attributes, under Context@R, the resolution context built from R's whole tree
    (`contexts`: local modules, workspace packages, path aliases), never HEAD's layout.

    For a fact of file p at commit X, C is the last commit at or before X, along first parents
    over full history (merges count when their first-parent diff does), that changed one of the
    fact's inputs: p itself, a .gitattributes on p's folder path, the root one (which defines
    macros) included (D35), or a path its resolution reads at X (Contexts.inputs, D47: a local
    `fastapi.py`, a tsconfig alias, a workspace package's manifest). So an attribute-only or a
    resolution-only change that makes a fact start qualifying is a transition like any other
    ("unvendored by Cy" credits Cy; Bea replacing a local fastapi.py with the real dependency
    credits Bea). Then:
    1. if a parent P of C holds the fact in the same file at P's path (P:p, or the path git's
       rename detection gives, -M), continue from P (the first such parent);
    2. else, the fact moved between files (D23): a file present in every parent of C that C
       deleted, or changed so that it lost the fact, held it. Every such source is an origin: the
       walk continues from each. The very same fact only (D49: kind and key);
    3. else, if C created p as a copy of a file of P holding the fact (git -C -C: D3), continue
       from that file;
    4. moved code keeps every origin (D34): when C changed another file too, or created p,
       `git blame -C -C` of p over C alone names the files C moved or copied lines from; each
       such file X that held the fact in C's parent is an origin as well, whether or not p held
       the fact already (consolidating into an existing file credits both authors); a fact of
       the same technology under another kind ([tool.ruff] moved to ruff.toml) is an origin of
       one nothing else matched only when the fact's own lines came from that fact's lines (D49);
    5. what is left, C introduced.
    An older version that can't be read is skipped (D24): the walk goes on to the next readable
    version of the same path, and only if that one doesn't hold the fact is the fact flagged.
    Anything else that can't be read and might change the answer (a move or copy source, a
    blamed source, a parent's tree, an attributes file) makes the fact unknown (D33): flagged,
    never absent, and never confidently someone else's. A missing object (a partial clone) is
    unknown, never absent (D22). Bots are walked through like anyone; a fact a bot introduced is
    credited to nobody by the caller (D2). Reverting a revert, or uncommenting, credits whoever
    made the fact true again. The time budget covers the whole repository: what is pending when
    it runs out is unattributed."""

    def __init__(self, repo: Path, head: str, commits: Iterable[Commit], extract: Extract, *,
                 techs: Techs | None = None, shallow: frozenset[str] | None = None,
                 ignored: frozenset[str] = frozenset(), budget: float = WALK_BUDGET, locate: Locate | None = None,
                 contexts: Contexts | None = None, reuse: bool = True):
        self.repo, self.head, self.extract, self.ignored, self.budget = repo, head, extract, ignored, budget
        self.techs, self.locate, self.contexts = techs, locate, contexts
        # D57: reuse the context of the version a fact was read at while what changed since
        # doesn't touch the fact's inputs (False: Context@R built at every version, for tests)
        self.reuse = reuse
        self._rule: Callable[[str, str], tuple | None] | None = None  # the current step's context reuse
        self._spec_cache: dict[tuple, frozenset[str]] = {}
        self._chains: dict[tuple[str, str], tuple[frozenset[str], frozenset[str]]] = {}
        self.reused = 0  # versions read with a reused context (cost accounting)
        self.commits = {c.sha: c for c in commits}
        cut = shallow_commits(repo) if shallow is None else shallow
        # A shallow clone's cut commits, except a true root (no parents in the commit object:
        # nothing was cut off; a clone as deep as the history still lists it).
        self.boundary = frozenset(s for s in set(cut) | {s for s, c in self.commits.items() if c.boundary}
                                  if s not in self.commits or self.commits[s].parents)
        self._touch: dict[str, set[str]] | None = None  # path -> commits whose first-parent diff touches it
        self._inputs: dict[tuple[str, frozenset[str]], set[str]] = {}  # (path, input specs) -> commits changing one
        self._spec_hits: dict[str, set[str]] = {}  # pathspec -> commits whose changes match it (D47)
        self._spec_matched: dict[str, frozenset[str]] = {}  # pathspec -> changed paths matching it
        self._last: dict[tuple[str, str, frozenset[str]], tuple[str | None, str | None]] = {}
        self._merge_paths: dict[str, frozenset[str] | None] = {}
        self._carry_cache: dict[tuple, dict[Span, Span] | None] = {}
        self._missing_blobs: set[str] = set()  # blobs the store lacks (a partial clone): content unknown  # merge -> paths changed against its other parents
        self._blobs = BlobReader(repo)
        self._facts: dict[tuple, frozenset | None] = {}  # (blob id, path, attributes) -> facts
        self._attrs: dict[tuple, dict[str, str] | None] = {}  # (path, .gitattributes ids) -> values
        self._attr_paths: set[str] = set()  # every path the walk asks attributes for: asked together (D44)
        self._first_lines: dict[tuple, dict] = {}  # (blob id, path, attributes) -> {fact: span of its first location}
        self._located: dict[tuple, Mapping | None] = {}  # (blob id, path, attributes, context) -> locate()
        self._line_sources: dict[tuple[str, str], dict[int, tuple[str | None, str, int]] | None] = {}
        self._texts: dict[tuple[str, str], list[str] | None] = {}  # (commit, path) -> lines
        self._diff_cache: dict[tuple[str, str, str], tuple | None] = {}  # (C, parent, file) -> _line_diff
        self._evidence_cache: dict[tuple, "_Evidence"] = {}  # (C, parents, fact) -> _evidence
        self._bases: dict[tuple[str, ...], str | None] = {}  # a merge's parents -> their merge base
        self._rename_cache: dict[tuple[str, str], dict[str, str] | None] = {}  # (C, parent) -> renames
        self.attr_calls = 0  # check-attr runs (cost accounting)
        self._diffs: dict[tuple[str, str, bool], list[tuple[str, str, str]] | None] = {}
        self._techs: dict[object, frozenset[str]] = {}
        self.steps = 0  # commits visited (cost accounting)
        self.blames = 0  # blame runs for moved code (D34)
        self.seconds = 0.0

    def close(self) -> None:
        self._blobs.close()

    def __enter__(self) -> "Provenance":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def missing_objects(self) -> bool:
        """An object some commit or tree names couldn't be read (D33: the repository is incomplete)."""
        return self._blobs.missing

    # ------------------------------------------------------------ git reads, cached

    def _touched(self, path: str, specs: frozenset[str] = frozenset()) -> set[str]:
        """The commits that changed one of the fact inputs of `path` (D35, D47): the file, a
        .gitattributes on its folder path, or a path matching one of `specs` (what resolution
        reads: local modules, manifests, tsconfig chains...). Matched against the changed paths
        the log pass already listed (each commit's first-parent diff): no git call."""
        key = (path, specs)
        if key not in self._inputs:
            touch = self._touch_index()
            got = set(touch.get(path, ()))
            for a in attribute_files(path):
                got |= touch.get(a, set())
            for spec in specs:
                if spec not in self._spec_hits:
                    self._spec_hits[spec] = {sha for q in self._spec_paths(spec) for sha in touch[q]}
                got |= self._spec_hits[spec]
            self._inputs[key] = got
        return self._inputs[key]

    def _merge_touches(self, c: "Commit", path: str, specs: frozenset[str]) -> bool:
        """Whether a merge's other side (a parent but its first) changed one of `path`'s fact
        inputs since the merge base: that side's history then reaches the merge, even when both
        sides made the same change (the log lists first-parent diffs only). True when that can't
        be read: the merge is then a step, where every parent is compared."""
        if len(c.parents) < 2:
            return False
        if c.sha not in self._merge_paths:
            base = self._merge_base(c.parents)
            got: set[str] | None = None if base is None else set()
            for other in c.parents[1:] if base is not None else ():
                d = self.diff(base, other)
                if d is None:
                    got = None
                    break
                got |= {q for _st, old, new in d for q in (old, new) if q}  # type: ignore[operator]
            self._merge_paths[c.sha] = None if got is None else frozenset(got)
        changed = self._merge_paths[c.sha]
        if changed is None:
            return True
        if path in changed or any(a in changed for a in attribute_files(path)):
            return True
        match = self.contexts.matches if self.contexts is not None else (lambda sp, q: sp == q)
        return any(match(spec, q) for spec in specs for q in changed)

    def _touch_index(self) -> dict[str, set[str]]:
        """path -> the commits whose first-parent diff changed it (the log pass's paths)."""
        if self._touch is None:
            self._touch = defaultdict(set)
            for c in self.commits.values():
                for p in c.paths:
                    self._touch[p].add(c.sha)
        return self._touch

    def _spec_paths(self, spec: str) -> frozenset[str]:
        """The changed paths of the whole log that match `spec`: each spec is matched once against
        each distinct path (the matcher is the costly part of D47's visits and D57's reuse)."""
        if spec not in self._spec_matched:
            match = self.contexts.matches if self.contexts is not None else (lambda sp, q: sp == q)
            self._spec_matched[spec] = frozenset(q for q in self._touch_index() if match(spec, q))
        return self._spec_matched[spec]

    def last_change(self, x: str, path: str, specs: frozenset[str] = frozenset()) -> tuple[str | None, str | None]:
        """(C, None): the last commit at or before x (along first parents) that changed one of
        `path`'s fact inputs (the file, its .gitattributes, `specs`: D47) against any of its
        parents (a merge that kept its first parent's version still brings the other side's
        history: review 13); (None, why) when the walk can't tell (a shallow cut, a commit the
        log doesn't hold, a commit whose changed paths are unknown)."""
        touched = self._touched(path, specs)
        chain: list[tuple[str, str, frozenset[str]]] = []
        cur = x
        while True:
            if (cur, path, specs) in self._last:
                result = self._last[(cur, path, specs)]
                break
            c = self.commits.get(cur)
            if c is None:
                result = (None, "unreadable_history")
                break
            if cur in self.boundary:
                result = (None, "shallow_boundary")  # what it changed is unknown
                break
            if c.unknown_paths:
                result = (None, "unreadable_history")
                break
            chain.append((cur, path, specs))
            if cur in touched or not c.parents or self._merge_touches(c, path, specs):
                result = (cur, None)
                break
            cur = c.parents[0]
        for key in chain:
            self._last[key] = result
        return result

    def attributes(self, commit: str, path: str) -> dict[str, str] | None:
        """`path`'s linguist attributes at `commit`, from that commit's .gitattributes only, by
        git's engine (D21, D35); None if one of them can't be read (D33). One check-attr per
        commit asks for every path the walk needs there (D44): each path asked so far, and every
        head path wanted, so a history of attribute-only commits costs one git call per commit,
        not one per commit and file."""
        ok, ids = attribute_inputs(self._blobs, commit, path)
        if not ok:
            return None
        self._attr_paths.add(path)
        key = (path, ids)
        if key not in self._attrs:
            if not ids:
                self._attrs[key] = {}
            else:
                todo: dict[str, tuple] = {}
                for q in sorted(self._attr_paths):
                    okq, idq = attribute_inputs(self._blobs, commit, q)
                    if okq and idq and (q, idq) not in self._attrs:
                        todo[q] = idq
                self.attr_calls += 1
                got = check_attr_at(self.repo, list(todo), LINGUIST_ATTRS, commit, blobs=self._blobs)
                for q, idq in todo.items():
                    self._attrs[(q, idq)] = None if got is None else got.get(q, {})
        return self._attrs[key]

    def state(self, commit: str, path: str) -> tuple[str, frozenset | None]:
        """("absent", empty) when the commit has no such file, ("unknown", None) when it can't be
        told (a missing tree or commit), ("file", facts) otherwise, facts None when that version
        can't be read and its content could matter (over the size cap, a blob missing from a
        partial clone, an unreadable .gitattributes)."""
        kind, oid = self._blobs.lookup(commit, path)
        if kind == ABSENT:
            return "absent", frozenset()
        if kind == UNKNOWN or oid is None:
            return "unknown", None
        attrs = self.attributes(commit, path)
        if attrs is None:
            return "file", None
        ctx = self._ctx_for(commit, path)
        if ctx is None:
            return "file", None  # the resolution context can't be built: what it states is unknown (D33)
        key = (oid, path, tuple(sorted(attrs.items())), ctx[0])
        if key not in self._facts:
            data = self._blobs.read(oid)  # a blob the store lacks: unknown, whatever the path (D22)
            if data is None:
                self._missing_blobs.add(oid)
            found = None if data is None else self._extract(path, data, attrs, ctx[1])
            self._facts[key] = None if found is None else frozenset(found)
            if isinstance(found, Mapping):
                self._first_lines[key] = {f: _loc_spans(at) for f, at in found.items()}
        return "file", self._facts[key]

    def _context(self, commit: str) -> tuple[object, object] | None:
        """(key, Context@commit) (D47); (None, None) without a provider; None when unknown."""
        return (None, None) if self.contexts is None else self.contexts.at(commit)

    def _ctx_for(self, commit: str, path: str) -> tuple[object, object] | None:
        """The context `path`'s version at `commit` is read under: the current step's reused one
        when D57 allows it (or D59's content-following one), else Context@commit."""
        if self._rule is not None:
            got = self._rule(commit, path)
            if got is not None:
                return got
        return self._context(commit)

    def _specs_of(self, ctx: tuple[object, object], facts: frozenset, path: str) -> frozenset[str]:
        """inputs() of `facts` for the file `path` under `ctx`, cached."""
        if self.contexts is None:
            return frozenset()
        key = (ctx[0], facts, path)
        if key not in self._spec_cache:
            out: set[str] = set()
            for f in facts:
                out.update(self.contexts.inputs(ctx[1], f, path))
            self._spec_cache[key] = frozenset(out)
        return self._spec_cache[key]

    def _changed(self, x: str, c: str) -> tuple[frozenset[str], frozenset[str]]:
        """(paths changed by the commits from x down to c along first parents, c excluded; the
        same with c included), from the log pass's per-commit changed paths (D57)."""
        key = (x, c)
        if key not in self._chains:
            newer: set[str] = set()
            cur = x
            while cur != c:
                commit = self.commits.get(cur)
                if commit is None or not commit.parents:
                    break
                newer.update(commit.paths)
                cur = commit.parents[0]
            own = self.commits[c].paths if c in self.commits else ()
            self._chains[key] = (frozenset(newer), frozenset(newer | set(own)))
        return self._chains[key]

    def _touches(self, changed: frozenset[str], specs: frozenset[str], path: str) -> bool:
        """Whether a changed path is one of `path`'s attribute files or matches an input spec."""
        if any(is_attribute_file(q) for q in changed):
            return True
        return any(not changed.isdisjoint(self._spec_paths(sp)) for sp in specs)

    def unknown_for(self, commit: str, path: str, fact: object) -> bool:
        """D55: whether the fact's truth in `path` at `commit` is unknown because a config input
        of its resolution can't be read there (usage.LocalModules.unknown_for)."""
        ctx = self._ctx_for(commit, path)
        if ctx is None:
            return True
        return self.contexts is not None and self.contexts.unknown(ctx[1], fact, path)

    def _extract(self, path: str, data: bytes, attrs: dict[str, str], ctx: object):
        return self.extract(path, data, attrs) if self.contexts is None else self.extract(path, data, attrs, ctx)

    def text_lines(self, commit: str, path: str) -> list[str] | None:
        """The lines of `path` at `commit` ("\n" numbering), None if it can't be read."""
        key = (commit, path)
        if key not in self._texts:
            kind, oid = self._blobs.lookup(commit, path)
            data = self._blobs.read(oid) if kind == "blob" and oid else None
            self._texts[key] = None if data is None else data.decode("utf-8", "replace").split("\n")
        return self._texts[key]

    def fact_spans(self, commit: str, path: str, fact: object) -> frozenset[Span] | None:
        """D40: every occurrence of `fact` in `path` at `commit`, as its span of lines (empty for
        a whole-file fact, which no line states); None when that can't be told."""
        got = self._located_at(commit, path, fact)
        return None if got is None else frozenset(got)

    def _located_at(self, commit: str, path: str, fact: object) -> Mapping[Span, str | None] | None:
        """{span: identity} of the fact's occurrences (locate, one pass per file version)."""
        kind, held = self.state(commit, path)
        if kind != "file" or held is None or fact not in held:
            return None
        _k, oid = self._blobs.lookup(commit, path)
        attrs = self.attributes(commit, path)
        ctx = self._ctx_for(commit, path)
        if oid is None or attrs is None or ctx is None:
            return None
        key = (oid, path, tuple(sorted(attrs.items())), ctx[0])
        if self.locate is None:
            spans = self._first_lines.get(key, {}).get(fact)
            return None if spans is None else dict.fromkeys(spans)
        if key not in self._located:
            data = self._blobs.read(oid)
            self._located[key] = None if data is None else (
                self.locate(path, data, attrs) if self.contexts is None else self.locate(path, data, attrs, ctx[1]))
        got = self._located[key]
        return None if got is None else got.get(fact, {})

    def fact_lines(self, commit: str, path: str, fact: object) -> frozenset[int] | None:
        """Every line of the fact's occurrences (fact_spans); None when that can't be told."""
        spans = self.fact_spans(commit, path, fact)
        return None if spans is None else frozenset(n for a, b in spans for n in range(a, b + 1))

    def _statements(self, commit: str, path: str, fact: object) -> list[tuple]:
        """The occurrences of `fact` as walk units: (first, last), or (first, last, identity) for
        each of several statements on the same lines (review 15: one of them followed alone)."""
        by: dict[Span, list[str]] = defaultdict(list)
        for sp, t in self.occurrences(commit, path, fact) or []:
            by[sp].append(t)
        return [sp if len(ts) == 1 else (*sp, t) for sp, ts in sorted(by.items()) for t in ts]

    def occurrences(self, commit: str, path: str, fact: object) -> list[tuple[Span, str]] | None:
        """[(span, text)] of the fact's occurrences, the text being its identity (locate's: the
        statement without comments or layout), else its lines whitespace-normalised: what tells
        one occurrence from another (`import fastapi` from `from fastapi import FastAPI`); None
        when that can't be told."""
        got = self._located_at(commit, path, fact)
        texts = self.text_lines(commit, path) if got and any(not i or "" in i.split(STATEMENTS_SEP) for i in got.values()) else []
        if got is None or texts is None:
            return None
        out: list[tuple[Span, str]] = []
        for (a, b), ident in sorted(got.items()):
            lines = "\n".join(" ".join(texts[n - 1].split()) for n in range(a, b + 1) if 0 < n <= len(texts)) if texts else ""
            # several statements on the same lines: one occurrence each, on the same span
            out += [((a, b), part or lines) for part in (ident.split(STATEMENTS_SEP) if ident else [None])]
        return out

    def facts(self, commit: str, path: str) -> frozenset | None:
        """The facts of `path` at `commit`: empty if there is no such file, None if unknown."""
        return self.state(commit, path)[1]

    def diff(self, parent: str, commit: str, copies: bool = False) -> list[tuple[str, str, str]] | None:
        key = (parent, commit, copies)
        if key not in self._diffs:
            self._diffs[key] = diff_tree(self.repo, parent, commit, copies)
        return self._diffs[key]

    def techs_of(self, fact: object) -> frozenset[str]:
        if fact not in self._techs:
            self._techs[fact] = frozenset(self.techs(fact)) if self.techs else frozenset()
        return self._techs[fact]

    def line_sources(self, c: str, path: str, parents: tuple[str, ...]) -> dict[int, tuple[str | None, str, int]] | None:
        """D34, D40: where each line of `path` at C comes from, by `git blame -C -C` over C alone
        (`C ^P...`: older lines stop at C's parents, under the file they were in there):
        {line: (parent, file there, its line there)} for a line C moved or copied (or kept),
        {line: (None, path, 0)} for a line C wrote itself. None if blame fails (D33: unknown)."""
        key = (c, path)
        if key not in self._line_sources:
            self.blames += 1
            out = run_view(self.repo, "blame", "--porcelain", "-w", "-M", "-C", "-C", "--no-textconv",
                           "--no-ignore-revs-file", c, *(f"^{p}" for p in parents), "--", path, timeout=120)
            self._line_sources[key] = None if out is None else _porcelain_sources(out, c, path)
        return self._line_sources[key]

    # ------------------------------------------------------------ the walk

    def origins(self, wanted: dict[str, Iterable[object]]) -> dict[tuple[str, object], Origin]:
        """{(path at head, fact): Origin} for the facts asked per file at head."""
        start = time.monotonic()
        deadline = start + self.budget
        self._attr_paths.update(p for p, fs in wanted.items() if fs)  # asked together at each commit (D44)
        found: dict[tuple[str, object], set[tuple[str | None, str | None]]] = defaultdict(set)
        pending: list[tuple] = [
            (self.head, p, frozenset(((p, f), f, EVERY) for f in fs), None) for p, fs in sorted(wanted.items()) if fs]
        seen: set[tuple[str, str, _Pair]] = set()
        try:
            while pending:
                if time.monotonic() > deadline:
                    for _x, _p, pairs, _c in pending:
                        for item, *_rest in pairs:
                            found[item].add((None, "time_budget"))
                    break
                x, path, pairs, carry = pending.pop()
                pairs = frozenset(pr for pr in pairs if (x, path, pr) not in seen)
                if not pairs:
                    continue
                seen.update((x, path, pr) for pr in pairs)
                moves, carries = self._step(x, path, pairs, found, carry)
                for (target, tpath), moved in moves.items():
                    pending.append((target, tpath, frozenset(moved), carries.get((target, tpath))))
        finally:
            self.seconds += time.monotonic() - start
        out: dict[tuple[str, object], Origin] = {}
        for item in {i for _p, fs in wanted.items() for i in ((_p, f) for f in fs)}:
            got = found.get(item, set())
            shas = tuple(sorted({s for s, _w in got if s is not None}))
            whys = sorted({w for s, w in got if s is None and w})
            out[item] = Origin(shas, whys[0] if whys else (None if shas else "unreadable_history"))
        return out

    def _missing(self, commit: str, path: str) -> bool:
        """Whether `path`'s version at `commit` is a blob the store lacks (state() read it)."""
        kind, oid = self._blobs.lookup(commit, path)
        return kind == "blob" and oid in self._missing_blobs

    def _readable_older(self, p: str, path: str, specs: frozenset[str] = frozenset()) -> tuple[str | None, frozenset | None, str | None]:
        """D24: the version of `path` at p can't be read. (commit, facts, None) for the next
        readable older version on the same path (along first parents), or (None, None, why) when
        there is none: the file began in the unreadable stretch, or the history can't be read.
        Only versions read and refused (over the size cap, binary) are passed over: a version
        whose blob the store lacks (a partial clone) may have changed anything, so the answer is
        unknown there (review 14)."""
        if self._missing(p, path):
            return None, None, "unreadable_history"
        cur = p
        while True:
            c, why = self.last_change(cur, path, specs)
            if c is None:
                return None, None, why
            parents = self.commits[c].parents
            if not parents:
                return None, None, "unreadable_history"
            kind, held = self.state(parents[0], path)
            if kind == "absent":
                return None, None, "unreadable_history"  # created unreadable: the origin can't be told
            if kind == "unknown":
                return None, None, "unreadable_history"
            if held is not None:
                return parents[0], held, None
            if self._missing(parents[0], path):
                return None, None, "unreadable_history"
            cur = parents[0]

    def _step(self, x: str, path: str, pairs: frozenset[_Pair],
              found: dict[tuple[str, object], set[tuple[str | None, str | None]]],
              carry: tuple | None = None) -> tuple[dict[tuple[str, str], set[_Pair]], dict[tuple[str, str], tuple]]:
        """One commit of the walk for `pairs` of `path` at x, read under `carry` ((key, context,
        sticky): the context x's version was read under, None for Context@x): settles some in
        `found`, and returns the rest by where they continue, {(parent, path there): pairs},
        with the context to read them under where it is reused (D57, D59)."""
        self.steps += 1
        facts = frozenset(pr[1] for pr in pairs)
        cur = carry[:2] if carry is not None else self._context(x)
        sticky = carry is not None and carry[2]
        specs = self._specs_of(cur, facts, path) if cur is not None else frozenset()
        c, why = self.last_change(x, path, specs)
        if c is None:
            for item, *_rest in pairs:
                found[item].add((None, why))
            return {}, {}
        parents = self.commits[c].parents
        newer, through = self._changed(x, c)

        def rule(commit: str, q: str) -> tuple | None:
            """D57: the current context still holds for q's version at C or at C's first parent
            when nothing changed since x touches the facts' inputs for q, nor its attributes.
            D59: a content-following branch keeps its context for its own file."""
            if cur is None or self.contexts is None:
                return None
            if sticky and q == path and (commit == c or commit in parents):
                return cur
            if not self.reuse:
                return None
            if commit == c:
                changed = newer
            elif parents and commit == parents[0]:
                changed = through
            else:
                return None
            if self._touches(changed, self._specs_of(cur, facts, q), q):
                return None
            self.reused += 1
            return cur
        self._rule = rule
        try:
            moves, carries = self._step_at(c, x, path, pairs, found, parents, specs, facts, cur, sticky)
        finally:
            self._rule = None
        return moves, carries

    def _step_at(self, c: str, x: str, path: str, pairs: frozenset[_Pair],
                 found: dict[tuple[str, object], set[tuple[str | None, str | None]]], parents: tuple[str, ...],
                 specs: frozenset[str], facts: frozenset, cur: tuple | None,
                 sticky: bool) -> tuple[dict[tuple[str, str], set[_Pair]], dict[tuple[str, str], tuple]]:
        """_step's rules at C, the last commit at or before x that changed one of the inputs."""
        moves: dict[tuple[str, str], set[_Pair]] = defaultdict(set)
        carries: dict[tuple[str, str], tuple] = {}
        expanded: set[_Pair] = set()
        for pr in pairs:
            if pr[2] != EVERY:
                expanded.add(pr)
                continue
            spans = self.fact_spans(c, path, pr[1])
            expanded.update((pr[0], pr[1], sp) for sp in self._statements(c, path, pr[1])) if spans \
                else expanded.add((pr[0], pr[1], None))
        stated = frozenset(pr for pr in expanded if pr[2] is not None)
        if stated:
            # each occurrence on its own (D58); one whose span isn't found here follows the file
            expanded -= stated
            expanded |= self._trace_lines(c, path, parents, stated, moves, carries, found, specs, sticky)
        pairs = frozenset(expanded)
        left = set(pairs)

        def settle(pr: _Pair, sha: str | None, why: str | None = None) -> None:
            found[pr[0]].add((sha, why))
            left.discard(pr)

        def flag(pr: _Pair, why: str = "unreadable_history") -> None:
            """D33: something that might change the answer can't be read; whatever else is found
            stays, but the fact is never settled with confidence."""
            found[pr[0]].add((None, why))

        unknown: set[_Pair] = set()  # a parent's version can't be told: never a guess

        def holds(p: str, q: str, prs: set[_Pair]) -> None:
            """Move the pairs whose fact (p, q) holds; skip unreadable versions (D24). A fact whose
            resolution reads a config that can't be read at p is unknown there (D55)."""
            if self.contexts is not None:
                for pr in [pr for pr in prs if self.unknown_for(p, q, pr[1])]:
                    unknown.add(pr)
                    prs = prs - {pr}
            kind, held = self.state(p, q)
            if kind == "unknown":
                unknown.update(prs)
                return
            if kind == "absent":
                return
            at = p
            if held is None:
                at, held, why = self._readable_older(p, q, specs if q == path else frozenset())
                if at is None:
                    for pr in prs:
                        settle(pr, None, why)
                    return
            for pr in [pr for pr in prs if pr[1] in held]:
                moves[(at, q)].add(pr)
                left.discard(pr)
            if at == p and q == path and self._rule is not None and (got := self._rule(p, q)) is not None:
                carries[(p, q)] = (*got, sticky)
            if at != p:  # skipped an unreadable stretch that doesn't hold it: the origin is in there
                for pr in [pr for pr in prs if pr in left]:
                    settle(pr, None, "unreadable_history")

        # 1. the same file in a parent (its path there by rename detection). A merge whose
        # parents both hold the fact follows every parent whose occurrences survive in it
        # (_merge_holders): branches that each added evidence each keep their author.
        via_rename: set[_Pair] = set()
        if len(parents) > 1 and left:
            for pr in sorted(left, key=repr):
                for p in self._merge_holders(c, path, parents, pr[1]):
                    holds(p, path, {pr})
        for p in parents:
            if not left:
                break
            kind, _ = self._blobs.lookup(p, path)
            if kind == "blob":
                holds(p, path, set(left))
                continue
            if kind == UNKNOWN:
                unknown.update(left)
                continue
            entries = self.diff(p, c)
            if entries is None:
                unknown.update(left)
                continue
            src = next((old for st, old, new in entries if st == "R" and new == path), None)
            if src is not None:
                before = set(left)
                holds(p, src, set(left))
                via_rename |= before - left
        for pr in unknown & left:
            settle(pr, None, "unreadable_history")
        # D59: a merge isn't an introducer by context alone, nor by combining its parents'
        # unchanged lines: a fact only the merged context makes hold follows the parents its
        # lines came from, read under the merge's context (whoever introduced the line is credited).
        if left and len(parents) > 1:
            self._merged_lines(c, path, parents, left, moves, carries, flag)
        # A file git paired as renamed is one of the files C deleted: other deleted files that
        # held the fact are origins too (D23: consolidating files credits each of them).
        if via_rename and parents:
            extra: dict[tuple[str, str], set[_Pair]] = defaultdict(set)
            self._moves(c, path, parents, set(via_rename), extra, lambda *a, **k: None, flag)
            for target, prs in extra.items():
                moves[target] |= prs
        # 2. moves between files (D23) of a fact stated on no line, or whose lines can't be
        # told. A fact stated on lines moves by its occurrences instead (_trace_lines).
        rest = set(left)
        if rest and parents:
            before = set(rest)
            self._moves(c, path, parents, rest, moves, settle, flag)
            left -= before - rest
        # 3. a copy of a file of the parent (D3). A copy git pairs by similarity may share only
        # boilerplate with its source (a licence header): a fact stated on lines follows its own
        # lines instead (rule 4, D40), so here only a whole-file fact, or one whose lines can't
        # be told, follows the copy. A rename (the source is gone) is the same file: rule 1.
        if left and parents and self._blobs.lookup(parents[0], path)[0] == ABSENT:
            whole = {pr for pr in left if not self.fact_lines(c, path, pr[1])}
            for p in parents:
                if not left:
                    break
                for st, old, new in self.diff(p, c, copies=True) or []:
                    cand = set(left) if st == "R" else whole & left
                    if cand and st in "CR" and new == path and old:
                        holds(p, old, cand)
        # 4. another fact of the same technology whose content became this file's (D49)
        if parents:
            self._moved_code(c, path, parents, pairs, left, moves, flag)
        # 5. c introduced what is left
        for pr in list(left):
            settle(pr, *self._credit(c))
        return moves, carries

    def _merged_lines(self, c: str, path: str, parents: tuple[str, ...], left: set[_Pair],
                      moves: dict[tuple[str, str], set[_Pair]], carries: dict[tuple[str, str], tuple], flag) -> None:
        """D59 for a fact followed by file: at a merge C, one still unsettled after rule 1 follows
        each parent whose file C's equals and which states it under C's context, read there with
        that context (a sticky carry). Occurrences do the same line by line (_trace_lines)."""
        here = self._ctx_for(c, path)
        mine = self._blobs.lookup(c, path)[1]
        if here is None or mine is None:
            return
        same = [p for p in parents if self._blobs.lookup(p, path)[1] == mine]

        def stating(p: str, fact: object) -> frozenset[int] | None:
            """The lines of path at parent p stating `fact` under the merge's context."""
            saved = self._rule
            self._rule = lambda commit, q: here if (commit == p and q == path) else (
                saved(commit, q) if saved is not None else None)
            try:
                return self.fact_lines(p, path, fact)
            finally:
                self._rule = saved

        for pr in sorted(left, key=repr):
            lines = self.fact_lines(c, path, pr[1])
            if lines is None:
                continue
            if not same:
                continue  # a fact followed by file follows only a parent's identical file
            targets = [p for p in same if stating(p, pr[1]) is not None]
            for p in targets:
                moves[(p, path)].add(pr)
                carries[(p, path)] = (*here, True)
            if targets:
                left.discard(pr)

    def _credit(self, c: str) -> tuple[str | None, str | None]:
        return (None, "ignored_revision") if c in self.ignored else (c, None)

    def _merge_holders(self, c: str, path: str, parents: tuple[str, ...], fact: object) -> list[str]:
        """Rule 1 at a merge: the parents a fact of `path` follows when two or more of them hold
        it there. Each such parent whose occurrences of it (by text) survive in the merge, so
        two branches that added different evidence each keep their author, whichever parent is
        first; every holder when none survives by text, or for a fact stated on no line. [] when
        fewer than two parents hold it: the parents are then followed in order (one holder)."""
        holders = [p for p in parents if self._blobs.lookup(p, path)[0] == "blob"
                   and fact in (self.facts(p, path) or ())]
        if len(holders) < 2:
            return []
        mine = self.occurrences(c, path, fact)
        if not mine:
            return holders
        texts = {t for _s, t in mine}
        surviving = [p for p in holders if texts & {t for _s, t in self.occurrences(p, path, fact) or ()}]
        return surviving or holders

    def _trace_lines(self, c: str, path: str, parents: tuple[str, ...], units: frozenset[_Pair],
                     moves: dict[tuple[str, str], set[_Pair]], carries: dict[tuple[str, str], tuple],
                     found: dict[tuple[str, object], set[tuple[str | None, str | None]]],
                     specs: frozenset[str], sticky: bool) -> set[_Pair]:
        """D58: follows each occurrence of a fact in `path` at C on its own. An occurrence whose
        lines C left unchanged against a parent's version of the file (its path there through a
        rename) is that version's occurrence on those lines (each such parent of a merge; one
        that states the fact only under the merge's context is read with it, D59), and C made
        the fact true itself when that line didn't state it there (a new context). An occurrence
        C changed against every parent is matched across the whole commit (_evidence): to the
        occurrences given up with its very text, else to one rewritten in its own file, else to
        those rewritten while moving; C wrote it when none was given up, and is credited beside
        the sources when it added more than were given up. Only then may another fact of the
        same technology be its origin, on blame's positive evidence (D49). Returns the units
        whose span isn't an occurrence here, to be followed by file."""
        orphans: set[_Pair] = set()
        here = self._ctx_for(c, path)
        merge = len(parents) > 1
        sources: list[tuple[str, object]] = []  # (parent, the file's path there; None: new; UNKNOWN)
        for p in parents:
            kind, _ = self._blobs.lookup(p, path)
            if kind == "blob":
                sources.append((p, path))
            elif kind == UNKNOWN:
                sources.append((p, UNKNOWN))
            else:
                ren = self._renames(c, p)
                # through a rename; else a byte-identical copy of a file it keeps (D3: the
                # copier wrote nothing)
                sources.append((p, UNKNOWN if ren is None else (ren.get(path) or self._exact_copy(c, p, path))))
        occ: dict[object, dict[Span, list[str]]] = {}
        for pr in sorted(units, key=repr):
            item, fact, span = pr
            if fact not in occ:
                occ[fact] = defaultdict(list)
                for sp, t in self.occurrences(c, path, fact) or []:
                    occ[fact][sp].append(t)
            texts = occ[fact].get(span[:2])
            if texts and len(span) == 3 and span[2] is not None:  # one statement of several on these lines
                texts = [span[2]] if span[2] in texts else []
            if not texts:
                orphans.add((item, fact, None))
                continue
            mine = (lambda sp: (*sp, span[2])) if len(span) == 3 and span[2] is not None else (lambda sp: sp)  # noqa: E731
            lines = range(span[0], span[1] + 1)
            targets: list[tuple[str, str, _Pair, tuple | None]] = []
            own = unknown = kept = False
            for p, src in sources:
                if src is UNKNOWN:
                    unknown = True
                    continue
                if src is None:
                    continue
                kind, held = self.state(p, src)  # type: ignore[arg-type]
                if kind == "unknown":
                    unknown = True
                    continue
                if held is None:  # D24: the version can't be read: the next readable older one, by file
                    kept = True
                    at, older, why = self._readable_older(p, src, specs if src == path else frozenset())  # type: ignore[arg-type]
                    if at is None:
                        found[item].add((None, why))
                    elif fact in older:  # type: ignore[operator]
                        targets.append((at, src, (item, fact, EVERY), None))  # type: ignore[arg-type]
                    else:
                        found[item].add((None, "unreadable_history"))
                    continue
                diff = self._line_diff(c, p, path, src)  # type: ignore[arg-type]
                if diff is None:
                    unknown = True
                    continue
                mapping = diff[2]
                if not all(n in mapping for n in lines):
                    continue  # C changed it against this parent
                wanted = {mapping[n] for n in lines}
                touching = [sp for sp in sorted(self.fact_spans(p, src, fact) or ()) if any(sp[0] <= n <= sp[1] for n in wanted)] \
                    if fact in held else []  # type: ignore[arg-type]
                # kept only as the very same statement: one that grew, shrank or merged with
                # another is a statement C changed (review 14), matched across the commit
                hit = [sp for sp in touching if set(range(sp[0], sp[1] + 1)) == wanted]
                if touching and not hit:
                    continue
                kept = True
                if self.contexts is not None and self.unknown_for(p, src, fact):  # type: ignore[arg-type]
                    unknown = True  # D55
                    continue
                if hit:
                    got = self._rule(p, src) if src == path and self._rule is not None else None  # type: ignore[arg-type]
                    targets += [(p, src, (item, fact, mine(sp)), (*got, sticky) if got is not None else None) for sp in hit]  # type: ignore[misc]
                    if src != path and (self._renames(c, p) or {}).get(path) == src:
                        # D23: git pairs a renamed file by similarity, so an identical occurrence
                        # given up elsewhere in the commit and added back nowhere came here too
                        targets += [(q_p, q, (item, fact, (*sp, text)), None) for text in texts
                                    for q_p, q, sp in self._evidence(c, parents, fact).leftover(text)]
                    continue
                if merge and here is not None and src == path:
                    hit = [sp for sp in sorted(self._spans_under(here, p, path, fact) or ())
                           if any(sp[0] <= n <= sp[1] for n in wanted)]
                    if hit:
                        targets += [(p, path, (item, fact, mine(sp)), (*here, True)) for sp in hit]
                        continue
                own = True  # the line was there, stating the fact only now (a new context)
            if not kept and not unknown:
                if not parents:
                    own = True
                else:
                    ev = self._evidence(c, parents, fact)
                    given = []
                    for text in texts:  # each statement on these lines matched on its own
                        got, extra = ev.sources(path, text)
                        # the very statement given up there: the same text, else (a rewrite) each
                        # statement given up on those lines
                        for p, q, sp in got:
                            there = [t for t, sps in ev.removed.get((p, q), {}).items() if sp in sps]
                            given += [(p, q, (*sp, t)) for t in ([text] if text in there else there or [None])]
                        if ev.unknown(text):
                            unknown = True  # a file C changed can't be read: it may be where this came from
                        else:
                            own = own or extra
                    targets += [(p, q, (item, fact, sp), None) for p, q, sp in given]
                    if not given and self.techs and not unknown:
                        other = self._other_kind(c, path, parents, pr, lines, found)
                        targets += [(p, q, moved, None) for (p, q), moved in other]
                        own = own and not other
            for p, q, moved, carry in targets:
                moves[(p, q)].add(moved)
                if carry is not None:
                    carries[(p, q)] = carry
            if own:
                found[item].add(self._credit(c))
            if unknown:
                found[item].add((None, "unreadable_history"))  # D33: never settled with confidence
        return orphans

    def _carried(self, c: str, p: str, q: str, src: str, fact: object) -> dict[Span, Span] | None:
        """{span at C: span in parent p} of the occurrences of `fact` C kept as the very same
        statement in `q` (its version `src` in p): every line of it unchanged, and those lines
        exactly one occurrence on both sides (a statement that grew, shrank or merged with
        another is one C changed). None when that can't be told."""
        key = (c, p, q, src, fact)
        if key not in self._carry_cache:
            diff = self._line_diff(c, p, q, src)

            def spans(at: str, f: str) -> frozenset[Span] | None:
                kind, held = self.state(at, f)
                if kind == "absent" or (held is not None and fact not in held):
                    return frozenset()
                return None if held is None else self.fact_spans(at, f, fact)
            mine, theirs = spans(c, q), spans(p, src)
            out: dict[Span, Span] | None = None
            if diff is not None and mine is not None and theirs is not None:
                m = diff[2]
                by_lines = {frozenset(range(a, b + 1)): (a, b) for a, b in theirs}
                out = {}
                for a, b in mine:
                    if all(n in m for n in range(a, b + 1)):
                        if (sp := by_lines.get(frozenset(m[n] for n in range(a, b + 1)))) is not None:
                            out[(a, b)] = sp
            self._carry_cache[key] = out
        return self._carry_cache[key]

    def _exact_copy(self, c: str, p: str, path: str) -> str | None:
        """The file of parent p that `path` at C is a byte-identical copy of (git's copy
        detection, the copy's content unchanged; with copies git may pair this one as the rename
        and another as the copy), None if none."""
        mine = self._blobs.lookup(c, path)[1]
        for st, old, new in sorted(self.diff(p, c, copies=True) or []):
            if st in "CR" and new == path and old and self._blobs.lookup(p, old)[1] == mine:
                return old
        return None

    def _spans_under(self, here: tuple, p: str, path: str, fact: object) -> frozenset[Span] | None:
        """The fact's occurrences in path at parent p read under the merge's context `here` (D59)."""
        saved = self._rule
        self._rule = lambda commit, q: here if (commit == p and q == path) else (
            saved(commit, q) if saved is not None else None)
        try:
            return self.fact_spans(p, path, fact)
        finally:
            self._rule = saved

    def _other_kind(self, c: str, path: str, parents: tuple[str, ...], pr: _Pair, lines: Iterable[int],
                    found: dict) -> set:
        """D49 (D23's fallback): another fact of the same technology, in a file C changed, whose own
        lines `git blame -C -C` over C alone traces these lines to. Blame runs only when such a
        file can be one."""
        commit = self.commits[c]
        others = [q for q in commit.paths if q != path and not is_attribute_file(q)]
        created = self._blobs.lookup(parents[0], path)[0] == ABSENT
        if not created and not self._may_hold(others, parents, frozenset({pr}), {pr}):
            return set()
        sources = self.line_sources(c, path, parents)
        if sources is None:
            found[pr[0]].add((None, "unreadable_history"))
            return set()
        got, _every = self._traced(path, pr, lines, self.techs_of(pr[1]), sources,
                                   lambda p, why="unreadable_history": found[p[0]].add((None, why)))
        return got

    def _traced(self, path: str, pr: _Pair, lines: Iterable[int], want: frozenset[str],
                sources: dict[int, tuple[str | None, str, int]], flag) -> tuple[set, bool]:
        """({((parent, file), unit)}, every line traced) for the lines blame traces to another
        fact G of the same technology (`want`) in another file: G's own lines (a whole-file fact's
        are its non-blank lines), the unit G's occurrence there."""
        out: set = set()
        every = True
        for n in lines:
            p, q, orig = sources.get(n, (None, path, 0))
            if p is None or q == path:
                every = False
                continue
            kind, held = self.state(p, q)
            if kind == "absent":
                every = False
                continue
            if kind == "unknown" or held is None:
                flag(pr)  # a source that can't be read might hold it (D33)
                every = False
                continue
            g = next((g for g in sorted(held, key=repr) if g != pr[1] and want & self.techs_of(g)
                      and orig in ((self.fact_lines(p, q, g) or frozenset()) or self._blank_free(p, q))), None)
            if g is None:
                every = False
                continue
            sp = next((s for s in sorted(self.fact_spans(p, q, g) or ()) if s[0] <= orig <= s[1]), None)
            out.add(((p, q), (pr[0], g, sp)))
        return out, every

    def _moved_code(self, c: str, path: str, parents: tuple[str, ...], pairs: frozenset[_Pair], left: set[_Pair],
                    moves: dict[tuple[str, str], set[_Pair]], flag) -> None:
        """D34, D49 for a fact followed by file: a whole-file fact still unsettled whose content
        lines `git blame -C -C` over C alone all traces to another fact of the same technology
        (D23's fallback: [tool.ruff] in pyproject.toml -> ruff.toml) moves there; a fact whose
        lines can't be told is flagged when lines came from other files (D33). Blame runs only
        when it can name another file: C changed some other file, or created `path`."""
        todo = [pr for pr in sorted(pairs, key=repr)
                if (got := self.occurrences(c, path, pr[1])) is None or (not got and self.techs and pr in left)]
        if not todo:
            return
        commit = self.commits[c]
        others = [q for q in commit.paths if q != path and not is_attribute_file(q)]
        created = self._blobs.lookup(parents[0], path)[0] == ABSENT
        if not created and not self._may_hold(others, parents, frozenset(todo), left):
            return
        sources = self.line_sources(c, path, parents)
        if sources is None:
            for pr in todo:
                flag(pr)
            return
        for pr in todo:
            if self.occurrences(c, path, pr[1]) is None:
                if any(p is not None and q != path for p, q, _o in sources.values()):
                    flag(pr)  # which lines state it can't be told, and lines came from other files (D33)
                continue
            lines = self._blank_free(c, path)
            if not lines:
                continue
            got, every = self._traced(path, pr, sorted(lines), self.techs_of(pr[1]), sources, flag)
            for target, moved in got:
                moves[target].add(moved)
            if every:
                left.discard(pr)

    def _line_diff(self, c: str, parent: str, q: str,
                   src: str | None = None) -> tuple[frozenset[int], frozenset[int], dict[int, int]] | None:
        """(the lines C removed from the file, as numbered in the parent's version at `src`
        (default q); the lines it added, as numbered in C's version at q; {C's line: the parent's
        line} for the lines it kept), compared whitespace-normalised; None if unreadable."""
        src = src or q
        key = (c, parent, q, src)
        if key not in self._diff_cache:
            kind_p, _ = self._blobs.lookup(parent, src)
            before = self.text_lines(parent, src) if kind_p == "blob" else []
            kind_c, _ = self._blobs.lookup(c, q)
            after = self.text_lines(c, q) if kind_c == "blob" else []
            if before is None or after is None or UNKNOWN in (kind_p, kind_c):
                self._diff_cache[key] = None
            else:
                a = [" ".join(t.split()) for t in before]
                b = [" ".join(t.split()) for t in after]
                removed: set[int] = set()
                added: set[int] = set()
                kept: dict[int, int] = {}
                for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
                    if tag == "equal":
                        kept.update((j1 + k + 1, i1 + k + 1) for k in range(i2 - i1))
                    if tag in ("delete", "replace"):
                        removed.update(i + 1 for i in range(i1, i2) if a[i])
                    if tag in ("insert", "replace"):
                        added.update(j + 1 for j in range(j1, j2) if b[j])
                self._diff_cache[key] = (frozenset(removed), frozenset(added), kept)
        return self._diff_cache[key]

    def _renames(self, c: str, parent: str) -> dict[str, str] | None:
        """{path at C: its path in `parent`} for the files git pairs as renamed; None if unreadable."""
        key = (c, parent)
        if key not in self._rename_cache:
            first = c in self.commits and self.commits[c].parents[:1] == (parent,)
            entries = self._changes(c, parent) if first else self.diff(parent, c)
            self._rename_cache[key] = None if entries is None else {new: old for st, old, new in entries if st == "R"}
        return self._rename_cache[key]

    def _merge_base(self, parents: tuple[str, ...]) -> str | None:
        """The merge base of a merge's parents (git merge-base --octopus); None if git can't tell."""
        if parents not in self._bases:
            out = run_view(self.repo, "merge-base", "--octopus", *parents, timeout=60)
            sha = out.decode("ascii", "replace").split()[0] if out and out.split() else None
            self._bases[parents] = sha if sha and re.fullmatch(r"[0-9a-f]{40,64}", sha) else None
        return self._bases[parents]

    def _merge_dropped(self, parents: tuple[str, ...], p: str, q: str, fact: object, gone: Counter) -> Counter:
        """Of the occurrences a merge dropped from q against parent p, those it dropped itself: not
        one another parent had already deleted since the merge base (that side's commit is the
        mover, or the deleter). When the base can't be told, only what every parent still had."""
        base = self._merge_base(parents)

        def texts(at: str | None) -> Counter | None:
            if at is None:
                return None
            kind, held = self.state(at, q)
            if kind == "absent" or (held is not None and fact not in held):
                return Counter()
            occ = None if held is None else self.occurrences(at, q, fact)
            return None if occ is None else Counter(t for _s, t in occ)

        had, mine = texts(base), texts(p)
        out = Counter(gone)
        for other in parents:
            if other == p:
                continue
            there = texts(other)
            if there is None:
                continue  # can't be told: the removal stays the merge's
            for t in list(out):
                # counted by copies: only the drops beyond what the other side deleted since the
                # base are the merge's own (without a base: beyond what the other side still had)
                if had is not None:
                    own = out[t] - max(0, had[t] - there[t])
                else:
                    kept = (mine[t] if mine is not None else out[t]) - gone[t]
                    own = min(out[t], max(0, there[t] - kept))
                if own > 0:
                    out[t] = own
                else:
                    del out[t]
        return out

    def _changes(self, c: str, parent: str) -> list[tuple[str, str, str]] | None:
        """What C changed against its first parent, as diff() gives it, from the log's changed
        paths: git's rename detection is asked only when C both added and deleted files (no
        rename is possible otherwise)."""
        if c not in self.commits:
            return self.diff(parent, c)
        paths = self.commits[c].paths
        old = {q: self._blobs.lookup(parent, q)[0] != ABSENT for q in paths}
        new = {q: self._blobs.lookup(c, q)[0] != ABSENT for q in paths}
        if not all(old.values()) and not all(new.values()):
            return self.diff(parent, c)
        return [("M", q if old[q] else "", q if new[q] else "") for q in paths]

    def _added(self, c: str, parents: tuple[str, ...], path: str) -> frozenset[int] | None:
        """The lines of `path` at C that C added: changed against every parent (a merge adds
        only what none of its parents had there). None if unreadable."""
        got: frozenset[int] | None = None
        for p in parents:
            ren = self._renames(c, p) or {}
            diff = self._line_diff(c, p, path, ren.get(path, path))
            if diff is None:
                return None
            got = diff[1] if got is None else got & diff[1]
        return got or frozenset()

    def _evidence(self, c: str, parents: tuple[str, ...], fact: object) -> "_Evidence":
        """D58: the occurrences of `fact` C added and removed across every file it changed, by
        text: an occurrence is removed when C changed one of its lines against a parent (each
        parent of a merge: what it drops from either side, _merge_dropped), added when C changed
        one of its lines against every parent (_added). A renamed file is compared with its
        version before the rename, and is one file on both sides (its path at C). One table per
        commit and fact, so every occurrence reads the same matching, whatever the order of
        files, parents or the walk. A file whose versions can't be read is listed as such."""
        key = (c, parents, fact)
        if key not in self._evidence_cache:
            removed: dict[tuple[str, str], dict[str, tuple[Span, ...]]] = {}
            ident: dict[tuple[str, str], str] = {}
            added: dict[str, Counter] = {}
            unreadable: dict[object, frozenset[str] | None] = {}
            new_paths: set[str] = set()
            back: dict[str, dict[str, str]] = {}  # parent -> {path at C: its path there} for renames
            for i, p in enumerate(parents):
                entries = self._changes(c, p) if i == 0 else self.diff(p, c)
                if entries is None:
                    unreadable[(p, "")] = None  # what C changed against it can't be told
                    continue
                forward = {old: new for st, old, new in entries if st == "R"}
                back[p] = {new: old for old, new in forward.items()}
                for st, old, new in entries:
                    if new and not is_attribute_file(new):
                        new_paths.add(new)
                    if not old or is_attribute_file(old):
                        continue
                    target = forward.get(old, old)
                    diff = self._line_diff(c, p, target, old)
                    kind, held = self.state(p, old)
                    occ = [] if kind == "absent" or (held is not None and fact not in held) else (
                        None if held is None or diff is None else self.occurrences(p, old, fact))
                    if occ is None:
                        before = self.text_lines(p, old)
                        unreadable[(p, old)] = None if before is None or diff is None else frozenset(
                            " ".join(before[n - 1].split()) for n in diff[0])
                        continue
                    gone: dict[str, list[Span]] = defaultdict(list)
                    carried = self._carried(c, p, target, old, fact)
                    kept = None if carried is None else set(carried.values())
                    for (a, b), t in occ:
                        # given up: a line of it removed, or it is no longer that statement
                        if any(n in diff[0] for n in range(a, b + 1)) or (kept is not None and (a, b) not in kept):  # type: ignore[index]
                            gone[t].append((a, b))
                    if len(parents) > 1:
                        keep = self._merge_dropped(parents, p, old, fact, Counter({t: len(v) for t, v in gone.items()}))
                        gone = defaultdict(list, {t: v for t, v in gone.items() if keep[t]})
                    if gone:
                        removed[(p, old)] = {t: tuple(v) for t, v in gone.items()}
                        ident[(p, old)] = target
            for q in sorted(new_paths):
                lines = self._added(c, parents, q)
                kind, held = self.state(c, q)
                occ = [] if kind == "absent" or not lines or (held is not None and fact not in held) else (
                    None if held is None or lines is None else self.occurrences(c, q, fact))
                if occ is None:
                    continue  # C's own version can't be read: it can't be a source
                whole: set[Span] = set()  # the occurrences some parent had as the very same statement
                for p in parents:
                    src = back.get(p, {}).get(q, q)
                    if self.state(p, src)[0] == "file":
                        whole |= set(self._carried(c, p, q, src, fact) or ())
                got = Counter(t for (a, b), t in occ if any(n in lines for n in range(a, b + 1))  # type: ignore[operator]
                              or (a, b) not in whole)
                if got:
                    added[q] = got
            self._evidence_cache[key] = _Evidence(removed, ident, added, unreadable)
        return self._evidence_cache[key]

    def _blank_free(self, commit: str, path: str) -> frozenset[int]:
        """The non-blank lines of `path` at `commit` (the lines a whole-file fact's content is)."""
        lines = self.text_lines(commit, path) or []
        return frozenset(i for i, t in enumerate(lines, 1) if t.strip())

    def _may_hold(self, files: list[str], parents: tuple[str, ...], pairs: frozenset[_Pair], left: set[_Pair]) -> bool:
        """Whether one of `files` held one of the pairs' facts in a parent (or, for a pair still
        unsettled, a fact of the same technology), or can't be read (D33)."""
        want = {pr[1] for pr in pairs}
        techs = frozenset().union(*(self.techs_of(pr[1]) for pr in left)) if self.techs and left else frozenset()
        for q in files:
            for p in parents:
                kind, held = self.state(p, q)
                if kind == "unknown" or (kind == "file" and held is None):
                    return True
                if held and (want & held or (techs and any(techs & self.techs_of(g) for g in held))):
                    return True
        return False

    def _moves(self, c: str, path: str, parents: tuple[str, ...], left: set[_Pair],
               moves: dict[tuple[str, str], set[_Pair]], settle, flag) -> None:
        """Rule 2 (D23, D49): sources are files present in every parent of C that C deleted, or
        changed so that they lost the fact (a renamed file is compared with its new path). Every
        source holding the very same fact (kind and key) is an origin. Another fact of the same
        technology (D23's fallback) never is here: ownership moves between kinds only on
        positive evidence, the fact's own lines traced to the source fact's lines (D49,
        _moved_code). A candidate that can't be read (D33) leaves every fact unknown: one no
        source matched isn't C's, and one a source matched may have more origins."""
        candidates: set[str] = set()
        renamed: dict[str, str] = {}  # a renamed file lives on in C under its new path
        failed = False
        for p in parents:
            entries = self.diff(p, c)
            if entries is None:
                failed = True
                continue
            for st, old, new in entries:
                if old and old != path and st in "DRMT":
                    candidates.add(old)
                    if st == "R" and new:
                        renamed.setdefault(old, new)
        lost: list[tuple[str, str, frozenset]] = []  # (source path, parent holding it, facts it lost)
        for q in sorted(candidates):
            states = [self.state(p, q) for p in parents]
            if any(k == "absent" for k, _ in states):
                continue  # a parent had already deleted it: not something C did
            if any(k == "unknown" or held is None for k, held in states):
                failed = True  # its version in a parent can't be read: it may have held the fact
                continue
            kind, now = self.state(c, renamed.get(q, q))
            if kind == "unknown" or now is None and kind != "absent":
                failed = True
                continue
            for p, (_k, held) in zip(parents, states):
                gone = held - (now or frozenset())  # type: ignore[operator]
                if gone:
                    lost.append((q, p, gone))
                    break
        matched: set[_Pair] = set()
        for pr in list(left):
            sources = [(q, p) for q, p, gone in lost if pr[1] in gone]
            for q, p in sources:
                moves[(p, q)].add(pr)
                matched.add(pr)
        for pr in matched:
            left.discard(pr)
        if failed:
            for pr in matched:
                flag(pr)
            for pr in list(left):
                settle(pr, None, "unreadable_history")


def fact_origins(repo: Path, head: str, commits: Iterable[Commit], wanted: dict[str, Iterable[object]],
                 extract: Extract, *, techs: Techs | None = None, shallow: frozenset[str] | None = None,
                 ignored: frozenset[str] = frozenset(), budget: float = WALK_BUDGET,
                 locate: Locate | None = None, contexts: Contexts | None = None,
                 reuse: bool = True) -> tuple[dict[tuple[str, object], Origin], dict]:
    """Provenance.origins for the facts asked per head path, and the walk's cost:
    {"facts", "steps", "blames", "seconds", "unattributed": {why: n}, "missing_objects": bool}."""
    with Provenance(repo, resolve(repo, head) or head, commits, extract, techs=techs, shallow=shallow, ignored=ignored,
                    budget=budget, locate=locate, contexts=contexts, reuse=reuse) as walk:
        out = walk.origins(wanted)
        cost = {"facts": len(out), "steps": walk.steps, "blames": walk.blames, "attr_calls": walk.attr_calls,
                "contexts_reused": walk.reused,
                "seconds": round(walk.seconds, 3),
                "unattributed": dict(Counter(o.why for o in out.values() if o.why)),
                "missing_objects": walk.missing_objects}
        return out, cost


IGNORE_REVS = ".git-blame-ignore-revs"


def ignored_revisions(repo: Path, commits: Iterable[Commit], rev: str) -> frozenset[str] | None:
    """The repository's own .git-blame-ignore-revs, read from commit `rev` (D31: never the working
    tree), limited to known commits, since git refuses an unknown one. None when the commit has
    the file but it can't be read (D33: blame results are then unknown). Bot commits are not in
    it: their lines are passed through separately (D38, blame_files)."""
    listed = _repo_ignore_revs(repo, rev)
    if listed is None:
        return None
    known = {c.sha for c in commits}
    return frozenset(s for s in listed if s in known)


def ignore_revs_file(repo: Path, commits: Iterable[Commit], tmpdir: Path, rev: str) -> Path | None:
    """Write ignored_revisions() into tmpdir (which must be outside the repo) for blame's
    --ignore-revs-file. None if nothing to ignore (or the list can't be read)."""
    if Path(tmpdir).resolve().is_relative_to(Path(repo).resolve()):
        raise ValueError("ignore-revs file must be written outside the scanned repository")
    shas = sorted(ignored_revisions(repo, list(commits), rev) or ())
    if not shas:
        return None
    out = Path(tmpdir) / "blame-ignore-revs"
    out.write_text("".join(s + "\n" for s in shas), encoding="ascii")
    return out


def _repo_ignore_revs(repo: Path, rev: str) -> list[str] | None:
    commit = resolve(repo, rev)
    if commit is None:
        return None
    reader = BlobReader(repo)
    try:
        kind, oid = reader.lookup(commit, IGNORE_REVS)
        if kind == ABSENT:
            return []
        data = reader.read(oid) if kind == "blob" and oid else None
    finally:
        reader.close()
    if data is None:
        return None
    text = data.decode("utf-8", "replace")
    return [m.group(1).casefold() for line in text.splitlines()
            if (m := re.match(r"\s*([0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b", line))]


class _Evidence(NamedTuple):
    """D58: one commit's occurrences of a fact: those it removed ({(parent, path there): {text:
    their spans}}, each file's identity its path at C, ident), those it added ({path at C: {text:
    how many}}), and, for each file whose facts can't be read, the lines it removed
    (whitespace-normalised; None when even they can't be told): an occurrence may have come
    from one of them (D33)."""
    removed: dict[tuple[str, str], dict[str, tuple[Span, ...]]]
    ident: dict[tuple[str, str], str]
    added: dict[str, Counter]
    unreadable: dict[object, frozenset[str] | None]

    def sources(self, path: str, text: str) -> tuple[list[tuple[str, str, Span]], bool]:
        """([(parent, file there, span)] an occurrence C added to `path` with this text came
        from, whether C wrote it too). The occurrences given up with the same text (which copy
        went where can't be told: all of them), C as well when it added more of that text than
        were given up. Otherwise the occurrences given up beyond the copies of their text added
        back, and those added whose text nobody gave up, pair up within each file first (rewritten
        in place: the file's own), then across files (rewritten while moving, D23), C as well
        when more were added than left over; with none, C wrote it. Counted per occurrence (one
        statement, however many lines), so blank lines and line length never change the answer."""
        given: Counter = Counter()
        for by in self.removed.values():
            for t, spans in by.items():
                given[t] += len(spans)
        made: Counter = Counter()
        for n in self.added.values():
            made.update(n)
        if given[text]:
            return ([(p, q, sp) for (p, q), by in sorted(self.removed.items()) for sp in by.get(text, ())],
                    made[text] > given[text])
        left = {t: given[t] - made[t] for t in given if given[t] > made[t]}
        spare: Counter = Counter()
        for k, by in self.removed.items():
            spare[self.ident[k]] += sum(min(len(spans), left.get(t, 0)) for t, spans in by.items())
        new = Counter({q: sum(k for t, k in n.items() if not given[t]) for q, n in self.added.items()})

        def spans_of(files: Iterable[str]) -> list[tuple[str, str, Span]]:
            want = set(files)
            return [(p, q, sp) for (p, q), by in sorted(self.removed.items()) if self.ident[(p, q)] in want
                    for t, spans in by.items() if left.get(t) for sp in spans]
        # The occurrences left over are counted once for the whole commit (review 14): when one
        # of two identical copies given up was added back, only one is left to be rewritten,
        # whichever file it was in. Rewrites pair within each file first, then across files.
        # When fewer are left over than files that could pair in place, which file's rewrite is
        # the leftover can't be told: each such file keeps its own source and C is credited
        # beside it (review 15: plausible and the same whatever the files are called).
        total = sum(left.values())
        paired = Counter({i: min(spare[i], new[i]) for i in spare})
        short = sum(paired.values()) > total
        if paired[path]:
            return spans_of([path]), new[path] > paired[path] or short
        remaining = max(0, total - sum(paired.values()))
        pool = [i for i in sorted(spare) if spare[i] > paired[i]]
        if not pool or not remaining:
            return [], True
        return spans_of(pool), sum(new.values()) - sum(paired.values()) > remaining

    def leftover(self, text: str) -> list[tuple[str, str, Span]]:
        """The occurrences with this text given up beyond the copies of it added back (all of
        them: which ones can't be told), [] when every one was added back."""
        given = sum(len(by.get(text, ())) for by in self.removed.values())
        made = sum(n[text] for n in self.added.values())
        return [(p, q, sp) for (p, q), by in sorted(self.removed.items()) for sp in by.get(text, ())] if given > made else []

    def unknown(self, text: str) -> bool:
        """Whether a file that can't be read may have given up this occurrence: what it removed
        is unknown, or it removed one of its lines, or (no readable file gave up this text, so
        it may have been rewritten while moving) any line."""
        same = any(text in by for by in self.removed.values())
        lines = set(text.split("\n"))
        return any(gone is None or (gone & lines if same else gone) for gone in self.unreadable.values())


def _loc_spans(at: object) -> frozenset[Span] | None:
    """The occurrence of a location with .first and .last (usage.Loc): empty for a whole-file
    one, None when it has none or can't be pinned."""
    first, last = getattr(at, "first", None), getattr(at, "last", None)
    if not isinstance(first, int) or not isinstance(last, int):
        return None
    if first == 0 and last == 0:
        return frozenset()
    return frozenset({(first, last)}) if 0 < first <= last else None


def _porcelain_sources(out: bytes, c: str, path: str) -> dict[int, tuple[str | None, str, int]]:
    """{final line: (boundary commit, file there, line there)} from `git blame --porcelain C
    ^P...`, (None, path, 0) for a line C itself wrote."""
    sources: dict[int, tuple[str | None, str, int]] = {}
    fname_of: dict[str, str] = {}
    boundary: set[str] = set()
    sha, orig, final, fname, in_header = None, 0, 0, None, True
    for line in out.split(b"\n"):
        if in_header:
            if (m := BLAME_HEADER.match(line)):
                sha, orig, final, fname = m.group(1).decode("ascii"), int(m.group(2)), int(m.group(3)), None
                in_header = False
            continue
        if line.startswith(b"\t"):
            name = fname if fname is not None else fname_of.get(sha or "", path)
            sources[final] = (None, path, 0) if sha == c and sha not in boundary else (sha, name, orig)
            in_header = True
        elif line == b"boundary":
            boundary.add(sha or "")
        elif line.startswith(b"filename "):
            fname = os.fsdecode(_unquote(line[len(b"filename "):]))
            fname_of[sha or ""] = fname
    return sources


def attribute_files(path: str) -> list[str]:
    """The .gitattributes paths that can decide `path`'s attributes: the root's, then each folder's."""
    parts = path.split("/")[:-1]
    return [".gitattributes"] + [f"{'/'.join(parts[:i])}/.gitattributes" for i in range(1, len(parts) + 1)]


def is_attribute_file(path: str) -> bool:
    return path == ".gitattributes" or path.endswith("/.gitattributes")
