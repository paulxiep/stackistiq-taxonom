# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Read-only git helpers. Repository config can't trigger helpers (fsmonitor off), only the
repository being read is marked safe, and nothing is ever written to a repository (not even the
index refresh git does opportunistically: --no-optional-locks).

A scan reads commits, never mutable state (D31). Every read of commits, trees and blobs runs in
the checkout's commit view: a bare repository in a temp folder that holds only an alternates link
to the checkout's object store (view). The working tree, the index, $GIT_DIR/info/*, replace
refs and the repository's config can't reach those reads. System and global config are off for
every call, and the keys that change answers are pinned on the command line (PINNED). Only the
reads that are about the working tree by design (an unfiltered scan's file list and attributes,
the HEAD ref, the shallow file, the remote of a shallow clone) touch the checkout itself.

Never fetch (D22): a partial clone's missing objects would be fetched from its promisor remote
on first use, writing packs into the repository. Every git call runs with lazy fetching off
(GIT_NO_LAZY_FETCH), no terminal prompt, no optional locks and every transport protocol
disallowed (protocol.allow=never); the commit view has no promisor remote at all. A missing
object is unknown, never absent: callers flag what depends on it.

Paths are bytes to git: every path git prints is decoded with os.fsdecode and every path passed
back is encoded with os.fsencode, so a file name that isn't UTF-8 round-trips to the same file
(surrogate escapes on POSIX) instead of being replaced and silently lost."""
from __future__ import annotations

import atexit
import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import NamedTuple

from common import read_text, sha


def has_git(path: Path) -> bool:
    return (path / ".git").exists()


# ----------------------------------------------------------------------------- config isolation (D31)

# Every git call runs without the system and global config (GIT_CONFIG_NOSYSTEM, GIT_CONFIG_GLOBAL
# pointing at an empty file), without replace refs or grafts, and with every key that could
# change an answer pinned to git's default on the command line. The environment is an allowlist
# for git's own variables (D44): every GIT_* variable of the caller is dropped (GIT_DIR,
# GIT_INDEX_FILE, GIT_ATTR_SOURCE, GIT_NOTES_REF, GIT_DEFAULT_HASH, every GIT_TRACE* and
# GIT_TRACE2* target, which would write files, possibly into the repository...), except
# GIT_EXEC_PATH (where a relocated git finds its own programs); then GIT_ENV is set.
GIT_ENV = {"GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_ASKPASS": "",
           "SSH_ASKPASS": "", "GCM_INTERACTIVE": "never", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_ATTR_NOSYSTEM": "1", "GIT_PAGER": "cat", "PAGER": "cat",
           "GIT_GRAFT_FILE": os.path.join(os.devnull, "none"), "LC_ALL": "C", "LANGUAGE": ""}
KEEP_GIT_ENV = frozenset({"GIT_EXEC_PATH"})  # the only caller GIT_* variable passed through
# Keys pinned to git's defaults (or to "nothing"): repository-local config can't change results.
PINNED = (
    "core.fsmonitor=false", "protocol.allow=never", "fetch.recurseSubmodules=false", "core.attributesFile=" + os.devnull,
    "core.quotePath=false", "core.precomposeUnicode=false", "core.commentChar=#", "core.abbrev=40",
    "mailmap.file=", "mailmap.blob=", "log.mailmap=true", "log.showRoot=true", "log.follow=false",
    "log.showSignature=false", "log.decorate=false", "log.abbrevCommit=false", "log.diffMerges=first-parent",
    "log.date=default",
    "diff.renames=true", "diff.renameLimit=1000", "diff.algorithm=myers", "diff.indentHeuristic=true",
    "diff.context=3", "diff.interHunkContext=0", "diff.noprefix=false", "diff.mnemonicPrefix=false",
    "diff.suppressBlankEmpty=false", "diff.relative=false", "diff.ignoreSubmodules=none", "diff.orderFile=" + os.devnull,
    "diff.srcPrefix=a/", "diff.dstPrefix=b/", "diff.colorMoved=no", "color.ui=false",
    "blame.ignoreRevsFile=", "blame.markUnblamableLines=false", "blame.markIgnoredLines=false",
    "blame.blankBoundary=false", "blame.showRoot=false", "blame.showEmail=false", "blame.coloring=none",
    "i18n.logOutputEncoding=UTF-8", "i18n.commitEncoding=UTF-8", "trailer.separators=:", "trailer.where=end",
    "core.notesRef=refs/notes/stackistiq-none", "core.splitIndex=false", "core.untrackedCache=false",
    "status.showUntrackedFiles=normal", "core.hooksPath=" + os.devnull, "pack.packSizeLimit=0", "gc.auto=0",
    "maintenance.auto=false", "core.commitGraph=true", "core.useReplaceRefs=false", "grep.patternType=basic",
)


def _pinned() -> list[str]:
    return [a for kv in PINNED for a in ("-c", kv)]


def git_argv(cwd: Path, repo: Path, *args: str) -> list[str]:
    """A git command on the checkout itself (the working tree, the index, HEAD's ref): only the
    reads that are about the working tree, by design, go through here (see view_argv)."""
    return ["git", "--no-optional-locks", "-c", f"safe.directory={repo.as_posix()}", *_pinned(), "-C", str(cwd), *args]


def git_env() -> dict[str, str]:
    """The environment for every git call (D22, D31, D44): never fetch, never prompt, never lock,
    no system or global config, no replace refs or grafts, no caller GIT_* variable (nothing
    pointing elsewhere, no trace target that would write a file)."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") or k in KEEP_GIT_ENV}
    return {**env, **GIT_ENV}


def checkout_env(repo: Path) -> dict[str, str]:
    """git_env() for a command on the checkout: repository discovery stops at the checkout's own
    folder (GIT_CEILING_DIRECTORIES is its parent), so a .git that git refuses (a garbage HEAD, an
    unknown extension) is never mistaken for an enclosing repository's folder."""
    parent = str(Path(repo).parent)
    return {**git_env(), **({"GIT_CEILING_DIRECTORIES": parent} if parent != str(repo) else {})}


def split_paths(out: bytes | None) -> list[str]:
    """NUL-separated paths from git -z output, decoded losslessly (os.fsdecode)."""
    return [os.fsdecode(f) for f in (out or b"").split(b"\0") if f]


# ----------------------------------------------------------------------------- processes, temp folders, signals (D44)

# Every child process and temp folder of a scan is registered here, so a signal (SIGTERM, SIGHUP,
# SIGINT) or an exception leaves nothing behind: scan_session() kills the children, removes the
# temp folders (commit views, the identity map, blame ignore lists, an extracted zip) and stops
# any further git call from starting.
_PROCS: set[subprocess.Popen] = set()
_TEMPS: dict[str, None] = {}  # insertion-ordered set of temp folders to remove
_STATE_LOCK = threading.RLock()
_STOPPING = threading.Event()


class Stopped(Exception):
    """The scan is stopping (a signal arrived): no new git process is started."""


def popen(argv: list[str], **kw) -> subprocess.Popen:
    """subprocess.Popen, registered for cleanup; refuses to start once the scan is stopping."""
    with _STATE_LOCK:
        if _STOPPING.is_set():
            raise Stopped()
        p = subprocess.Popen(argv, **kw)
        _PROCS.add(p)
        return p


def release(p: subprocess.Popen) -> None:
    with _STATE_LOCK:
        _PROCS.discard(p)


def run_proc(argv: list[str], *, env: dict[str, str], cwd: str | None = None, input: bytes | None = None,
             timeout: float = 60) -> tuple[int | None, bytes, bytes]:
    """(exit status, stdout, stderr) of a command; status None when it couldn't run, timed out or
    the scan is stopping (the process is killed, never left running)."""
    try:
        p = popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except (OSError, ValueError, Stopped):
        return None, b"", b""
    try:
        out, err = p.communicate(input=input, timeout=timeout)
        return p.returncode, out, err
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, b"", b""
    finally:
        if p.poll() is None:
            p.kill()
            try:
                p.wait(timeout=10)
            except subprocess.SubprocessError:
                pass
        release(p)


def make_temp(prefix: str) -> Path:
    """A temp folder outside every repository, removed by cleanup() (a signal, an exception or
    the end of the scan) if the caller hasn't removed it (drop_temp) before."""
    with _STATE_LOCK:
        path = tempfile.mkdtemp(prefix=prefix)
        _TEMPS[path] = None
        return Path(path)


def drop_temp(path: Path | str) -> None:
    with _STATE_LOCK:
        _TEMPS.pop(str(path), None)
    shutil.rmtree(path, ignore_errors=True)


def kill_children() -> None:
    with _STATE_LOCK:
        procs = list(_PROCS)
    for p in procs:
        try:
            if p.poll() is None:
                p.kill()
        except OSError:
            pass


def cleanup() -> None:
    """Kill every registered child process and remove every registered temp folder (commit
    views included: the next scan makes them again, with a fresh shallow snapshot)."""
    kill_children()
    with _STATE_LOCK:
        procs, temps = list(_PROCS), list(_TEMPS)
        _TEMPS.clear()
    for p in procs:
        try:
            p.wait(timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
    with _VIEWS_LOCK:
        _VIEWS.clear()
    for t in temps:
        shutil.rmtree(t, ignore_errors=True)


class scan_session:
    """One scan, start to finish (scan.main): SIGTERM, SIGHUP and SIGINT stop it cleanly (no new
    git process, children killed, then SystemExit(128 + signal), so every `finally` runs), and on
    any exit the children and temp folders are cleaned up. Signal handlers are installed only in
    the main thread (and not for a signal the caller ignores), and the previous ones are
    restored."""

    SIGNALS = ("SIGTERM", "SIGHUP", "SIGINT")

    def __init__(self) -> None:
        self.saved: dict[int, object] = {}

    def __enter__(self) -> "scan_session":
        _STOPPING.clear()
        if threading.current_thread() is threading.main_thread():
            for name in self.SIGNALS:
                sig = getattr(signal, name, None)
                if sig is None or signal.getsignal(sig) == signal.SIG_IGN:
                    continue  # one the caller ignores (a background job's SIGINT) stays ignored
                try:
                    self.saved[sig] = signal.signal(sig, self._stop)
                except (OSError, ValueError):
                    pass
        return self

    @staticmethod
    def _stop(signum, _frame) -> None:
        _STOPPING.set()
        kill_children()
        raise SystemExit(128 + signum)

    def __exit__(self, *exc) -> None:
        _STOPPING.set()
        try:
            cleanup()
        finally:
            for sig, handler in self.saved.items():
                try:
                    signal.signal(sig, handler)  # type: ignore[arg-type]
                except (OSError, ValueError):
                    pass
            _STOPPING.clear()


def run_git_full(cwd: Path, repo: Path, *args: str, timeout: int = 60,
                 input: bytes | None = None) -> tuple[int | None, bytes, bytes]:
    """(exit status, stdout, stderr) of a read-only git command on the checkout (run_git)."""
    return run_proc(git_argv(cwd, repo, *args), env=checkout_env(repo), input=input, timeout=timeout)


def run_git(cwd: Path, repo: Path, *args: str, timeout: int = 60, input: bytes | None = None) -> bytes | None:
    """Run a read-only git command on the checkout (working tree, index, refs). Repo config can't
    trigger helpers (fsmonitor off), and only this repository is marked safe. Returns stdout, or
    None if git is missing or fails."""
    code, out, _err = run_git_full(cwd, repo, *args, timeout=timeout, input=input)
    return out if code == 0 else None


# ----------------------------------------------------------------------------- the commit view (D31)

class _View(NamedTuple):
    gitdir: Path  # a bare repository in a temp folder whose only content is the checkout's object store
    shallow: frozenset[str]  # the checkout's shallow file, read once when the view was made (D44)


_VIEWS: dict[str, _View | None] = {}
_VIEWS_LOCK = threading.Lock()


def _cleanup_views() -> None:
    cleanup()


atexit.register(_cleanup_views)


def view(repo: Path) -> Path | None:
    """The commit view of a checkout (D31): a bare repository made in a temp folder outside it,
    holding nothing of its own but an alternates link to the checkout's object store and a copy of
    its shallow file. Every read of commits, trees and blobs runs there, so nothing mutable in the
    checkout can change an answer: not the working tree or the index (a staged deletion, an
    untracked file, a working-tree .mailmap or .gitattributes), not $GIT_DIR/info/attributes,
    info/grafts or refs/replace, and not one key of the repository's own config. Revisions are
    resolved in the checkout first (resolve). None if the object store can't be found.

    The shallow file is copied once, when the view is made (D44: once per repository per scan),
    so a `fetch --unshallow` during the scan can't make the log and blame see different
    histories; scan_session() drops the views at the end of the scan."""
    v = _view(repo)
    return None if v is None else v.gitdir


def _view(repo: Path) -> _View | None:
    key = str(Path(repo).resolve())
    with _VIEWS_LOCK:
        if key not in _VIEWS:
            _VIEWS[key] = _make_view(Path(key))
        return _VIEWS[key]


def shallow_snapshot(repo: Path) -> frozenset[str]:
    """The commits the checkout's shallow file cut off, as read once per scan (view)."""
    v = _view(repo)
    return frozenset() if v is None else v.shallow


def _make_view(repo: Path) -> _View | None:
    out = run_git(repo, repo, "rev-parse", "--path-format=absolute", "--git-path", "objects", "--git-path", "shallow",
                  "--show-object-format", timeout=20)
    lines = (out or b"").decode("utf-8", "surrogateescape").split("\n")
    if len(lines) < 3 or not lines[0] or not os.path.isdir(lines[0]) or "\n" in lines[0]:
        return None
    objects, shallow, fmt = lines[0], lines[1], lines[2].strip() or "sha1"
    if not re.fullmatch(r"sha1|sha256", fmt):
        return None
    try:
        data = Path(shallow).read_bytes() if shallow else b""
    except FileNotFoundError:
        data = b""
    except OSError:
        return None  # a shallow file that exists but can't be read: which commits are cut is unknown
    tmp = make_temp("stackistiq-view-")
    (tmp / "objects" / "info").mkdir(parents=True)
    (tmp / "refs" / "heads").mkdir(parents=True)
    (tmp / "refs" / "tags").mkdir(parents=True)
    (tmp / "HEAD").write_text("ref: refs/heads/stackistiq-none\n", encoding="ascii")
    (tmp / "config").write_text("[core]\n\trepositoryformatversion = 1\n\tbare = true\n"
                                f"[extensions]\n\tobjectformat = {fmt}\n", encoding="ascii")
    (tmp / "objects" / "info" / "alternates").write_bytes(os.fsencode(objects) + b"\n")
    if data:
        (tmp / "shallow").write_bytes(data)
    cut = frozenset(c for c in data.decode("ascii", "replace").split() if HEX.fullmatch(c))
    return _View(tmp, cut)


def view_argv(gitdir: Path, *args: str) -> list[str]:
    return ["git", "--no-optional-locks", "--git-dir", str(gitdir), "-c", f"safe.directory={gitdir.as_posix()}",
            *_pinned(), *args]


def run_view(repo: Path, *args: str, timeout: int = 60, input: bytes | None = None,
             env: dict[str, str] | None = None) -> bytes | None:
    """Run a read-only git command in the checkout's commit view (view). None on failure."""
    gitdir = view(repo)
    if gitdir is None:
        return None
    code, out, _err = run_proc(view_argv(gitdir, *args), env={**git_env(), **(env or {})}, cwd=str(gitdir),
                               input=input, timeout=timeout)
    return out if code == 0 else None


HEX = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def resolve(repo: Path, rev: str) -> str | None:
    """A revision name as a commit id, resolved in the checkout (refs live there, not in the
    view). A full commit id is returned as is."""
    if HEX.fullmatch(rev):
        return rev
    if rev.startswith("-"):
        return None
    out = run_git(repo, repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}", timeout=20)
    s = (out or b"").decode("ascii", "replace").strip()
    return s if HEX.fullmatch(s) else None


def head_state(repo: Path) -> tuple[str | None, str | None]:
    """(commit, None) for the commit HEAD names, resolved once so every later read uses the same
    revision; (None, None) for an unborn HEAD (no commits yet: genuinely empty); (None,
    "unreadable") when git refuses the repository (an unknown extension or format version, a
    gitfile pointing nowhere, a linked worktree whose main repository moved, a garbage HEAD), HEAD
    names something unreadable, or anything else goes wrong (D33, D39). An unborn HEAD is told
    apart from a failure by git's exit status and stderr, never assumed: git opened the
    repository, HEAD is a symbolic ref to a branch, that branch doesn't exist, and nothing was
    said on stderr."""
    code, out, err = run_git_full(repo, repo, "rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD", timeout=20)
    s = out.decode("ascii", "replace").strip()
    if code == 0 and HEX.fullmatch(s):
        kind = run_view(repo, "cat-file", "-t", s, timeout=20)
        if (kind or b"").strip() != b"commit":
            return None, "unreadable"
        return s, None
    if code != 1 or err.strip() or out.strip():
        return None, "unreadable"  # git refused the repository (status 128 with a message), or worse
    code, out, err = run_git_full(repo, repo, "symbolic-ref", "-q", "HEAD", timeout=20)
    ref = out.decode("utf-8", "surrogateescape").strip()
    if code != 0 or err.strip() or not ref.startswith("refs/heads/"):
        return None, "unreadable"  # a detached HEAD that names nothing, or a symbolic ref git can't read
    code, out, err = run_git_full(repo, repo, "for-each-ref", "--format=%(refname)", "--end-of-options", ref, timeout=20)
    if code != 0 or err.strip() or ref in out.decode("utf-8", "surrogateescape").split("\n"):
        return None, "unreadable"  # the branch exists (or is broken) and still names no commit
    return None, None


def git_root_commit(repo: Path, head: str) -> str | None:
    out = run_view(repo, "rev-list", "--max-parents=0", "--end-of-options", head, timeout=20)
    commits = sorted(c for c in (out or b"").decode("ascii", "replace").split() if HEX.fullmatch(c))
    return commits[0] if commits else None


def git_remote(path: Path) -> str | None:
    """The origin URL, normalised (normalise_remote): no scheme, credentials or user name."""
    git = path / ".git"
    config = git / "config" if git.is_dir() else None
    text = read_text(config) if config else None
    if not text:
        return None
    m = re.search(r"\[remote \"origin\"\][^\[]*?url\s*=\s*(\S+)", text, re.S)
    if not m:
        return None
    return normalise_remote(m.group(1))


def normalise_remote(url: str) -> str:
    """A remote URL as host/path, the same for every way of writing it (D17): lower-cased, no
    scheme, no user name, password or token (userinfo), no query or fragment, no ".git" suffix.
    https://user:token@Host/org/repo.git, ssh://git@host:22/org/repo and git@host:org/repo all
    keep only the host and path, so a fingerprint hashed from it never carries a credential."""
    u = url.strip().lower()
    u = re.sub(r"^[a-z][a-z0-9+.-]*://", "", u)  # scheme
    u = re.split(r"[?#]", u, maxsplit=1)[0]  # query and fragment (tokens are sometimes passed there)
    authority, slash, rest = u.partition("/")
    if "@" not in authority and ":" in authority and "@" in rest:
        # user:pass/word@host/path: an unencoded "/" in the password ends the authority early
        authority, slash, rest = rest.split("@", 1)[1].partition("/")
    authority = authority.rsplit("@", 1)[-1]  # userinfo: everything up to the last "@"
    u = (authority + slash + rest).replace(":", "/")
    u = re.sub(r"(?:\.git)?/*$", "", u)
    return u


def enclosing_git_root(path: Path) -> Path | None:
    for parent in path.parents:
        if has_git(parent):
            return parent
    return None


def tracks_under(repo: Path, rel: str, rev: str | None, index: bool) -> bool | None:
    """Whether the repository holds any file under the repo-relative folder `rel` (D31): in the
    scanned commit `rev` (ls-tree, read in the commit view), and, when `index` (an unfiltered
    scan, which reads the working tree by design), also in the index. A home-folder repository
    that ignores everything, or tracks only dotfiles, tracks nothing under a project folder inside
    it: that folder is not part of it. None when the commit's trees can't be read (unknown, D33:
    the caller keeps the folder in the repository, flagged)."""
    unknown = False
    if rev is not None:
        out = run_view(repo, "--literal-pathspecs", "ls-tree", "-r", "-z", "--name-only", "--full-tree", rev, "--",
                       rel or ".", timeout=120)
        if out:
            return True
        unknown = out is None
    if index:
        out = run_git(repo, repo, "--literal-pathspecs", "ls-files", "-z", "--cached", "--", rel or ".", timeout=120)
        if out:
            return True
    return None if unknown else False


def uncommitted_paths(repo: Path) -> list[str]:
    """Repo-relative files that differ from HEAD in the working tree: modified or deleted tracked
    files and untracked-not-ignored ones (a note only: never read). Read-only (no index refresh)."""
    changed = run_git(repo, repo, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "HEAD", "--", timeout=300)
    untracked = run_git(repo, repo, "ls-files", "-z", "--others", "--exclude-standard", timeout=300)
    return sorted(set(split_paths(changed)) | set(split_paths(untracked)))


def commit_parents(repo: Path, sha: str) -> tuple[str, ...] | None:
    """The parents named in a commit object (present even when a shallow clone lacks them)."""
    out = run_view(repo, "cat-file", "commit", sha, timeout=20)
    if out is None:
        return None
    header = out.split(b"\n\n", 1)[0].decode("ascii", "replace")
    return tuple(ln.split()[1] for ln in header.split("\n") if ln.startswith("parent ") and len(ln.split()) == 2)


def diff_tree(repo: Path, parent: str, commit: str, copies: bool = False) -> list[tuple[str, str, str]] | None:
    """What `commit` changed against `parent`: [(status letter, old path, new path)], with git's
    rename detection (-M, 50% similarity; R entries name both paths) and, with copies, its copy
    detection over every file of the parent (-C -C: C entries, the source unchanged). Added files
    have old path "", deleted ones new path "". None if git fails (a parent the clone lacks)."""
    if not (re.fullmatch(r"[0-9a-f]{40,64}", parent) and re.fullmatch(r"[0-9a-f]{40,64}", commit)):
        return None
    find = ["-M", "-C", "-C"] if copies else ["-M"]
    out = run_view(repo, "diff-tree", "-r", "-z", "--name-status", "--no-ext-diff", "--no-textconv", *find,
                   parent, commit, timeout=120)
    if out is None:
        return None
    toks = out.split(b"\0")
    entries: list[tuple[str, str, str]] = []
    i = 0
    while i < len(toks):
        status = toks[i].decode("ascii", "replace")
        if not status:
            i += 1
            continue
        letter = status[0]
        if letter in "RC" and i + 2 < len(toks):
            entries.append((letter, os.fsdecode(toks[i + 1]), os.fsdecode(toks[i + 2])))
            i += 3
        elif i + 1 < len(toks):
            path = os.fsdecode(toks[i + 1])
            entries.append((letter, "" if letter == "A" else path, "" if letter == "D" else path))
            i += 2
        else:
            break
    return entries


PATCH_ID_CHUNK = 500  # commits per patch-id pass


def patch_ids(repo: Path, shas: list[str], timeout: int = 300) -> dict[str, str]:
    """{commit: `git patch-id --stable`} for non-merge commits of this repository: the same change
    gets the same id after an amend, a rebase or a cherry-pick (D16). Empty commits have none."""
    shas = [s for s in dict.fromkeys(shas) if re.fullmatch(r"[0-9a-f]{40,64}", s)]
    out: dict[str, str] = {}
    for start in range(0, len(shas), PATCH_ID_CHUNK):
        chunk = shas[start:start + PATCH_ID_CHUNK]
        log = run_view(repo, "log", "--stdin", "--no-walk=unsorted", "-p", "--no-color", "--no-ext-diff", "--no-textconv",
                       "--no-renames", "--diff-merges=off", "--format=commit %H",
                       input="".join(s + "\n" for s in chunk).encode("ascii"), timeout=timeout)
        if not log:
            continue
        ids = run_view(repo, "patch-id", "--stable", input=log, timeout=timeout)
        for line in (ids or b"").decode("ascii", "replace").splitlines():
            parts = line.split()
            if len(parts) == 2:
                out[parts[1]] = parts[0]
    return out


def known_commits(repo: Path, shas: list[str]) -> set[str]:
    """The commits of `shas` this repository's object store holds."""
    shas = [s for s in shas if re.fullmatch(r"[0-9a-f]{40,64}", s)]
    if not shas:
        return set()
    out = run_view(repo, "cat-file", "--batch-check", input="".join(s + "\n" for s in shas).encode("ascii"), timeout=120)
    found = set()
    for line in (out or b"").decode("ascii", "replace").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "commit":
            found.add(parts[0])
    return found


FOLDER_FINGERPRINT_FILES = 50_000  # files listed for a folder's fingerprint (in walk order); the rest aren't


def fingerprint(path: Path, git_root: Path | None, skip_dirs: set[str] | frozenset[str] = frozenset(),
                head: str | None = None) -> dict:
    """The repository's identity across clones: its root commit; for a shallow clone, whose
    oldest commit is only where the clone was cut (it depends on the depth), its remote (without
    credentials: normalise_remote). A shallow clone and a full checkout of one repository are also
    matched by HEAD (inventory.build_tree). A folder outside git (or a repository with neither)
    is identified by its content, never its location (folder_fingerprint)."""
    if git_root is not None:
        shallow = is_shallow(git_root)
        if not shallow and head and (c := git_root_commit(git_root, head)):
            return {"kind": "git-root-commit", "value": c}
        if (remote := git_remote(git_root)):
            return {"kind": "git-remote-hash", "value": sha(remote)}
    return {"kind": "path-hash", "value": folder_fingerprint(path, skip_dirs)}


def folder_fingerprint(path: Path, skip_dirs: set[str] | frozenset[str] = frozenset()) -> str:
    """A folder's identity outside git (D17, D28): a hash of its sorted relative paths, each with
    its content's git blob id, so it can't be guessed from a path (a user name, a client's name)
    and two folders with the same names and sizes but other content differ. Folders named in
    skip_dirs (node_modules, .venv…) and .git are left out; symlinks aren't followed. The same
    files in another place give the same value; the kind stays "path-hash" for the schema."""
    entries: list[str] = []
    root = str(path)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(n for n in dirnames if n != ".git" and n not in skip_dirs)
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        for name in sorted(filenames):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            entries.append(f"{os.fsencode(rel).hex()} {_blob_id(os.path.join(dirpath, name))}")
            if len(entries) >= FOLDER_FINGERPRINT_FILES:
                break
        if len(entries) >= FOLDER_FINGERPRINT_FILES:
            break
    return sha("\n".join(sorted(entries)), 32)


def _blob_id(file: str) -> str:
    """git's blob id of a regular file's content (sha1 of "blob <size>\\0" + content); for a
    symlink or unreadable file, its type and size only."""
    try:
        st = os.lstat(file)
        if not stat.S_ISREG(st.st_mode):
            return f"other-{st.st_size}"
        h = hashlib.sha1(f"blob {st.st_size}\0".encode("ascii"))
        with open(file, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unreadable"


def is_ancestor(repo: Path, commit: str, rev: str) -> bool:
    """Whether `commit` exists in this repository and is reachable from the commit `rev`."""
    if not (HEX.fullmatch(commit) and HEX.fullmatch(rev)):
        return False
    return run_view(repo, "merge-base", "--is-ancestor", commit, rev, timeout=60) is not None


def head_sha(repo: Path) -> str | None:
    """The commit HEAD points at (head_state without the reason)."""
    return head_state(repo)[0]


def is_shallow(repo: Path) -> bool:
    """Whether the checkout is a shallow clone, by the shallow file as read once per scan (D44)."""
    return bool(shallow_snapshot(repo))


def repo_files(repo: Path, pathspecs: list[str]) -> tuple[list[str], list[str]] | None:
    """Working-tree files git knows, repo-relative, limited to the given repo-relative folders
    ("" = everything): (tracked, untracked-but-not-ignored), each sorted."""
    specs = [p for p in pathspecs if p]
    tail = ["--", *specs] if specs else []
    tracked = run_git(repo, repo, "--literal-pathspecs", "ls-files", "-z", "--cached", *tail, timeout=300)
    others = run_git(repo, repo, "--literal-pathspecs", "ls-files", "-z", "--others", "--exclude-standard", *tail, timeout=300)
    if tracked is None or others is None:
        return None
    t = set(split_paths(tracked))
    return sorted(t), sorted(set(split_paths(others)) - t)


def ls_tree(repo: Path, rev: str, pathspecs: list[str]) -> list[tuple[str, str, int | None, str]] | None:
    """Blobs at a revision: (mode, object id, size, repo-relative path). Symlinks and submodules
    (gitlinks) are left out: they aren't files of this repository."""
    specs = [p for p in pathspecs if p]
    commit = resolve(repo, rev)
    if commit is None:
        return None
    out = run_view(repo, "--literal-pathspecs", "ls-tree", "-r", "-z", "-l", "--full-tree", commit,
                   *(["--", *specs] if specs else []), timeout=300)
    if out is None:
        return None
    items = []
    for raw in out.split(b"\0"):
        if not raw or b"\t" not in raw:
            continue
        meta_b, path_b = raw.split(b"\t", 1)
        meta, path = meta_b.decode("ascii", "replace"), os.fsdecode(path_b)
        parts = meta.split()
        if len(parts) != 4 or parts[1] != "blob" or parts[0] in ("120000", "160000"):
            continue
        items.append((parts[0], parts[2], int(parts[3]) if parts[3].isdigit() else None, path))
    return sorted(items, key=lambda it: it[3])


ABSENT = "absent"  # lookup(): no such path at that commit
UNKNOWN = "unknown"  # lookup(): an object on the way is missing (partial or broken clone): can't tell


class BlobReader:
    """Reads objects on demand through one long-running `git cat-file --batch` (read-only; no
    filters or textconv are applied; never fetches, D22). Thread-safe; close() when done.

    Paths at a commit are resolved through its trees (lookup), so a path that isn't there is told
    apart from a blob that is missing from a partial clone: the first is ABSENT, the second
    UNKNOWN, and only the first may be read as "the file didn't exist"."""

    def __init__(self, repo: Path):
        self.repo = repo
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self._trees: dict[str, dict[bytes, tuple[str, str]] | None] = {}  # tree id -> {name: (mode, id)}
        self._roots: dict[str, str | None] = {}  # commit -> root tree id
        self._have: dict[str, bool] = {}
        self.missing = False  # an object named by a commit or tree couldn't be read (D33: missing_objects)

    def read(self, oid: str) -> bytes | None:
        """A blob by object id, or by "<rev>:<path>" (a path holding a newline can't be asked)."""
        got = self.read_named(oid)
        return None if got is None else got[1]

    def read_named(self, name_: str) -> tuple[str, bytes] | None:
        """(blob id, content) of a blob by object id or "<rev>:<path>"; None if there is no such
        blob (a missing path or object, a tree). A path holding a newline is resolved with
        rev-parse first (the batch protocol is line-based)."""
        name = os.fsencode(name_)
        if b"\n" in name:
            out = run_view(self.repo, "rev-parse", "--verify", "--quiet", "--end-of-options", name_, timeout=60)
            oid = (out or b"").decode("ascii", "replace").strip()
            if not re.fullmatch(r"[0-9a-f]{40,64}", oid):
                return None
            name = oid.encode("ascii")
        got = self._object(name)
        if got is None or got[0] != "blob":
            return None
        return got[1], got[2]

    def has(self, oid: str) -> bool:
        """Whether the object store holds this object (its content is read and dropped)."""
        if oid not in self._have:
            self._have[oid] = self._object(oid.encode("ascii")) is not None
        return self._have[oid]

    def _object(self, name: bytes) -> tuple[str, str, bytes] | None:
        """(type, id, content), or None when git has no such object (or the batch failed)."""
        with self.lock:
            try:
                if self.proc is None:
                    gitdir = view(self.repo)
                    if gitdir is None:
                        self.missing = True
                        return None
                    self.proc = popen(view_argv(gitdir, "cat-file", "--batch"), env=git_env(), cwd=str(gitdir),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                assert self.proc.stdin is not None and self.proc.stdout is not None
                self.proc.stdin.write(name + b"\n")
                self.proc.stdin.flush()
                header = self.proc.stdout.readline().split()
                if len(header) != 3:
                    if HEX.fullmatch(name.decode("ascii", "replace")):
                        self.missing = True  # an object some commit or tree names isn't in the store (D33)
                    return None  # "<name> missing" (or ambiguous)
                data = self.proc.stdout.read(int(header[2]))
                self.proc.stdout.read(1)  # the newline after the content
                return header[1].decode("ascii"), header[0].decode("ascii"), data
            except (OSError, ValueError, AssertionError, Stopped):
                self.close()
                return None

    def _tree(self, oid: str) -> dict[bytes, tuple[str, str]] | None:
        if oid not in self._trees:
            got = self._object(oid.encode("ascii"))
            entries: dict[bytes, tuple[str, str]] | None = None
            if got is not None and got[0] == "tree":
                entries, data, i, width = {}, got[2], 0, len(oid) // 2
                while i < len(data):
                    sp = data.index(b" ", i)
                    nul = data.index(b"\0", sp)
                    entries[data[sp + 1:nul]] = (data[i:sp].decode("ascii"), data[nul + 1:nul + 1 + width].hex())
                    i = nul + 1 + width
            self._trees[oid] = entries
        return self._trees[oid]

    def root_tree(self, commit: str) -> str | None:
        """The root tree id of a commit (cached); None when the commit can't be read."""
        if commit not in self._roots:
            got = self._object(commit.encode("ascii"))
            root = None
            if got is not None and got[0] == "commit":
                m = re.match(rb"tree ([0-9a-f]{40,64})\n", got[2])
                root = m.group(1).decode("ascii") if m else None
            self._roots[commit] = root
        return self._roots[commit]

    def tree(self, oid: str) -> dict[bytes, tuple[str, str]] | None:
        """A tree's entries {name: (mode, id)}, read once per tree id (unchanged folders are shared
        by every revision that has them); None when it can't be read."""
        return self._tree(oid)

    def lookup(self, commit: str, path: str) -> tuple[str, str | None]:
        """(kind, blob id) of `path` at `commit`: ("blob", id) when the commit has a file there
        (its content may still be missing: read it to know), (ABSENT, None) when it hasn't, and
        (UNKNOWN, None) when the commit or a tree on the way is missing."""
        tree_id = self.root_tree(commit)
        if tree_id is None:
            return UNKNOWN, None
        parts = os.fsencode(path).split(b"/")
        for i, part in enumerate(parts):
            tree = self._tree(tree_id)
            if tree is None:
                return UNKNOWN, None
            entry = tree.get(part)
            if entry is None:
                return ABSENT, None
            mode, oid = entry
            last = i == len(parts) - 1
            if last:
                if mode.startswith("100"):
                    return "blob", oid
                return ABSENT, None  # a folder, a symlink or a submodule: not a file of this repository
            if mode != "40000":
                return ABSENT, None
            tree_id = oid
        return ABSENT, None

    def close(self) -> None:
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.wait(timeout=10)
            except (OSError, subprocess.SubprocessError):
                self.proc.kill()
                try:
                    self.proc.wait(timeout=10)
                except (OSError, subprocess.SubprocessError):
                    pass
            if self.proc.stdout:
                self.proc.stdout.close()
            release(self.proc)
            self.proc = None


def is_partial_clone(repo: Path) -> bool:
    """A partial clone (--filter): some objects are left to be fetched on demand, which this
    scanner never does (D22); what depends on them is flagged unknown."""
    out = run_git(repo, repo, "config", "--get-regexp", r"^(extensions\.partialclone|remote\..*\.promisor)$", timeout=20)
    return any(line.split(None, 1)[-1].strip().lower() not in ("", "false")
               for line in (out or b"").decode("utf-8", "replace").splitlines())


def _parse_check_attr(out: bytes | None) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    fields = (out or b"").split(b"\0")
    for i in range(0, len(fields) - 2, 3):
        path, attr, value = os.fsdecode(fields[i]), fields[i + 1].decode("utf-8", "replace"), fields[i + 2].decode("utf-8", "replace")
        if value != "unspecified":
            result.setdefault(path, {})[attr] = value
    return result


def check_attr(repo: Path, paths: list[str], attrs: list[str], rev: str | None = None) -> dict[str, dict[str, str]]:
    """gitattributes values for repo-relative paths: {path: {attr: value}}, leaving out
    'unspecified'. Values are 'set', 'unset' or a string. With rev, the .gitattributes files of
    that commit decide, by git's own engine (check_attr_at; an unreadable one gives {} here: use
    check_attr_at to tell). Without rev, the working tree's (an unfiltered scan, by design)."""
    if rev is not None:
        return check_attr_at(repo, paths, attrs, rev) or {}
    if not paths:
        return {}
    stdin = b"\0".join(os.fsencode(p) for p in paths) + b"\0"
    return _parse_check_attr(run_git(repo, repo, "check-attr", "--stdin", "-z", *attrs, input=stdin, timeout=300))


_INDEX_SEQ = iter(range(1 << 62))


def check_attr_at(repo: Path, paths: list[str], attrs: list[str], rev: str,
                  blobs: "BlobReader | None" = None) -> dict[str, dict[str, str]] | None:
    """gitattributes values at commit `rev` (D21, D35), from that commit's .gitattributes files
    only, answered by git itself in the commit view: `check-attr --source` (git >= 2.40), else a
    temporary index of the commit in the view (`read-tree` + `check-attr --cached`). Macros
    ([attr]), `binary` and every pattern rule are git's. Nothing else applies: not the working
    tree, the index, $GIT_DIR/info/attributes, core.attributesFile or the system file (D31).
    None when a .gitattributes on the way can't be read (a partial clone: git would silently
    read it as empty, so it is checked here first, D33) or git fails."""
    commit = resolve(repo, rev)
    if commit is None:
        return None
    if not paths:
        return {}
    own = blobs is None
    reader = blobs or BlobReader(repo)
    try:
        for d in sorted({p.rsplit("/", 1)[0] if "/" in p else "" for p in paths}):
            if not attribute_inputs(reader, commit, d + "/x" if d else "x")[0]:
                return None
    finally:
        if own:
            reader.close()
    stdin = b"\0".join(os.fsencode(p) for p in paths) + b"\0"
    out = run_view(repo, "check-attr", f"--source={commit}", "--stdin", "-z", *attrs, input=stdin, timeout=300)
    if out is None:
        gitdir = view(repo)
        if gitdir is None:
            return None
        index = gitdir / f"stackistiq-index-{os.getpid()}-{next(_INDEX_SEQ)}"
        try:
            env = {"GIT_INDEX_FILE": str(index)}
            if run_view(repo, "read-tree", commit, env=env, timeout=300) is None:
                return None
            out = run_view(repo, "check-attr", "--cached", "--stdin", "-z", *attrs, input=stdin, env=env, timeout=300)
        finally:
            index.unlink(missing_ok=True)
        if out is None:
            return None
    return _parse_check_attr(out)


def attribute_inputs(blobs: "BlobReader", commit: str, path: str) -> tuple[bool, tuple[tuple[int, str], ...]]:
    """(readable, ids): the .gitattributes files that decide `path`'s attributes at `commit` (the
    root's, which also defines macros, then each folder's down to the file's), as (depth, blob
    id). readable is False when a tree or one of those blobs is missing (D33)."""
    parts = path.split("/")
    ids = []
    for depth in range(len(parts)):
        folder = "/".join(parts[:depth])
        kind, oid = blobs.lookup(commit, f"{folder}/.gitattributes" if folder else ".gitattributes")
        if kind == UNKNOWN:
            return False, ()
        if oid is not None:
            if not blobs.has(oid):
                return False, ()
            ids.append((depth, oid))
    return True, tuple(ids)
