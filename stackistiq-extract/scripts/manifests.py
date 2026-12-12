# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Manifest parsing: the third-party dependencies a project declares directly. Standard library only.
Lockfiles are never read, and constraint-only sections are skipped: they list dependencies of
dependencies, not technologies the project chose.

Each declaration keeps the source lines it was parsed from (internal only, for blame attribution
in contributor scope), each with its token: the text on that line that makes it this declaration
(the package name as written, a Maven coordinate value), so a version bump or a trailing comma on
the same line doesn't change who declared it. The stdlib JSON and TOML parsers give no positions,
so small locators walk the same text again; a declaration they can't pin to its own lines
unambiguously keeps no lines and can't be attributed to anyone.

A manifest that doesn't parse (bad JSON or TOML, a byte order mark is not one: it is stripped,
nesting deeper than the parsers follow) is reported through Manifest.error, never swallowed."""
from __future__ import annotations

import ast
import bisect
import configparser
import json
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Callable, NamedTuple
from xml.parsers import expat

from common import read_text, strip_bom
from loc import Syntax, masked_lines
from taxonomy import norm_pypi

Span = tuple[int, int]  # first and last 1-based line ("\n" numbering, as git blame counts)
KeyPath = tuple[str, ...]
Pin = tuple[int, str | None]  # (1-based line, the deciding token as written on it, or None)
# What a parser of untrusted text may raise: malformed input, or nesting deeper than the stdlib
# parsers (json, tomllib, expat callbacks) follow. Caught per file: the file is unreadable.
PARSE_ERRORS = (ValueError, tomllib.TOMLDecodeError, AttributeError, TypeError, KeyError, IndexError,
                RecursionError, MemoryError, UnicodeError)


def norm_docker(image: str) -> str:
    """postgres:16 / docker.io/library/postgres / ghcr.io/org/img@sha256:.. -> postgres / org/img"""
    image = image.split("@", 1)[0]
    parts = image.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    if parts and parts[0] == "library":
        parts = parts[1:]
    name = "/".join(parts)
    return name.rsplit(":", 1)[0] if ":" in name.split("/")[-1] else name


DEP_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def pep508_name(spec: str) -> str | None:
    if re.search(r"@\s*(file:|\.{0,2}/)", spec):  # "pkg @ file:///..." or "pkg @ ./local": a local path
        return None
    m = DEP_NAME.match(spec)
    return m.group(1) if m else None


LOCAL_NPM_SPECS = ("workspace:", "file:", "link:", "portal:")


def source(path: PurePath, text: str | None) -> str:
    """The manifest's content: the given text (e.g. a blob at a git revision), else read from disk."""
    return strip_bom(text) if text is not None else (read_text(Path(path)) or "")


def declared_names(path: PurePath, text: str | None = None) -> list[tuple[str, str]]:
    """Package names a manifest declares for itself (so a monorepo's own crates/packages,
    referenced by its other members, aren't reported as unmatched dependencies)."""
    name = path.name
    src = source(path, text)
    try:
        if name == "Cargo.toml":
            n = tomllib.loads(src).get("package", {}).get("name")
            return [("cargo", n)] if isinstance(n, str) else []
        if name == "package.json":
            n = json.loads(src or "{}").get("name")
            return [("npm", n)] if isinstance(n, str) else []
        if name == "pyproject.toml":
            data = tomllib.loads(src)
            n = data.get("project", {}).get("name") or data.get("tool", {}).get("poetry", {}).get("name")
            return [("pypi", n)] if isinstance(n, str) else []
        if name == "composer.json":
            n = json.loads(src or "{}").get("name")
            return [("composer", n)] if isinstance(n, str) else []
    except PARSE_ERRORS:
        pass
    return []


# ----------------------------------------------------------------------------- source positions

class LineIndex:
    """Character offset -> 1-based line ("\\n" numbering)."""

    def __init__(self, text: str):
        self.newlines = [i for i, ch in enumerate(text) if ch == "\n"]

    def line(self, pos: int) -> int:
        return bisect.bisect_left(self.newlines, pos) + 1

    def span(self, start: int, end: int) -> Span:
        """Lines of the characters text[start:end] (end exclusive)."""
        return self.line(start), self.line(max(start, end - 1))


JSON_WS = " \t\r\n"
JSON_SCALAR = re.compile(r"[^,\]}\s]+")


class JsonMember(NamedTuple):
    key: Span  # the key token's lines (a name token: what a declaration is)
    value: Span  # the value's lines (a string never spans lines; an object or array may)
    text: object  # the parsed value
    raw: str = ""  # the key as written between its quotes (escapes not decoded)


def json_positions(text: str) -> dict[KeyPath, list[JsonMember]] | None:
    """Every object member by its path of keys from the root ("[]" for an array item), e.g.
    ("dependencies", "express") or ("scripts", "build"). A key written twice in one object has
    two members (json.loads keeps the last), so a caller can tell it's ambiguous. None unless
    json.loads accepts the text: the walk agrees with it on what is valid."""
    text = strip_bom(text)
    try:
        json.loads(text)
    except (ValueError, RecursionError, MemoryError):
        return None
    idx, n = LineIndex(text), len(text)
    out: dict[KeyPath, list[JsonMember]] = {}
    pos = 0

    def ws() -> None:
        nonlocal pos
        while pos < n and text[pos] in JSON_WS:
            pos += 1

    def string() -> str:
        nonlocal pos
        j = pos + 1
        while text[j] != '"':
            j += 2 if text[j] == "\\" else 1
        raw, pos = text[pos:j + 1], j + 1
        return json.loads(raw)

    def value(path: KeyPath) -> object:
        nonlocal pos
        ws()
        c = text[pos]
        if c == "{":
            pos += 1
            obj: dict = {}
            ws()
            if text[pos] == "}":
                pos += 1
                return obj
            while True:
                ws()
                k0 = pos
                key = string()
                k1 = pos
                raw = text[k0 + 1:k1 - 1]
                ws()
                pos += 1  # ":"
                ws()
                v0 = pos
                obj[key] = v = value(path + (key,))
                out.setdefault(path + (key,), []).append(JsonMember(idx.span(k0, k1), idx.span(v0, pos), v, raw))
                ws()
                pos += 1  # "," or "}"
                if text[pos - 1] == "}":
                    return obj
        if c == "[":
            pos += 1
            items: list = []
            ws()
            if text[pos] == "]":
                pos += 1
                return items
            while True:
                items.append(value(path + ("[]",)))
                ws()
                pos += 1  # "," or "]"
                if text[pos - 1] == "]":
                    return items
        if c == '"':
            return string()
        m = JSON_SCALAR.match(text, pos)
        pos = m.end()  # type: ignore[union-attr]
        return json.loads(m.group())  # type: ignore[union-attr]

    try:
        value(())
    except (IndexError, ValueError, AttributeError, RecursionError, MemoryError):
        return None
    return out


def json_member(positions: dict[KeyPath, list[JsonMember]] | None, path: KeyPath) -> JsonMember | None:
    """The one member at `path`, or None when it is missing or written more than once."""
    found = (positions or {}).get(path, [])
    return found[0] if len(found) == 1 else None


BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
TOML_SCALAR = re.compile(r"[^,\]}\n#]+")


class TomlEntry(NamedTuple):
    path: KeyPath  # the full key path (enclosing table + dotted key)
    table: KeyPath  # the enclosing [table] (or [[array table]])
    span: Span  # from the key to the end of the value (multi-line values included)
    raws: tuple[str, ...]  # each segment of the dotted key as written (quotes kept)
    items: tuple[tuple[Span, str], ...] | None  # an array value: each item's lines and raw text


class TomlPositions:
    """Where keys, tables and array items sit in a TOML document (tomllib gives no positions).
    Run only on text tomllib has accepted; raises ValueError on anything it doesn't follow.
    - entries: (key path, enclosing table path, span) for each key = value, with dotted keys
      resolved and multi-line values (arrays, strings, inline tables) spanning their lines;
      records: the same with each key segment as written and an array value's items;
    - tables: (path, span) for each [table] / [[array table]], from its header to the line before
      the next header of any table, trailing blank lines left out; headers: (path, line, each
      segment as written);
    - arrays: key path -> the item spans of each array value assigned to it."""

    def __init__(self, text: str):
        self.text, self.i, self.idx = text, 0, LineIndex(text)
        self.entries: list[tuple[KeyPath, KeyPath, Span]] = []
        self.records: list[TomlEntry] = []
        self.tables: list[tuple[KeyPath, Span]] = []
        self.headers: list[tuple[KeyPath, int, tuple[str, ...]]] = []
        self.arrays: dict[KeyPath, list[list[Span]]] = {}
        self.array_raw: dict[KeyPath, list[list[str]]] = {}
        try:
            self._document()
        except IndexError as e:
            raise ValueError("unexpected end of TOML") from e

    # -- reading
    def _ws(self) -> None:
        while self.i < len(self.text) and self.text[self.i] in " \t":
            self.i += 1

    def _ws_lines(self) -> None:
        """Whitespace, newlines and comments (between array items, inline table entries, lines)."""
        s = self.text
        while self.i < len(s):
            if s[self.i] in " \t\r\n":
                self.i += 1
            elif s[self.i] == "#":
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def _expect(self, token: str) -> None:
        if not self.text.startswith(token, self.i):
            raise ValueError(f"expected {token!r} at {self.i}")
        self.i += len(token)

    def _basic(self) -> str:
        s, j = self.text, self.i + 1
        while s[j] != '"':
            if s[j] == "\n":
                raise ValueError("newline in a string")
            j += 2 if s[j] == "\\" else 1
        raw, self.i = s[self.i + 1:j], j + 1
        try:
            return json.loads(f'"{raw}"')
        except ValueError:
            return raw

    def _literal(self) -> str:
        j = self.text.index("'", self.i + 1)
        raw, self.i = self.text[self.i + 1:j], j + 1
        return raw

    def _multiline(self, delim: str, escapes: bool) -> None:
        s, pos = self.text, self.i + 3
        while True:
            j = s.index(delim, pos)
            backslashes = 0
            while escapes and s[j - 1 - backslashes] == "\\":
                backslashes += 1
            if backslashes % 2:
                pos = j + 1
                continue
            end = j + 3
            extra = 0
            while extra < 2 and end < len(s) and s[end] == delim[0]:  # up to two quotes before the closing ones
                end, extra = end + 1, extra + 1
            self.i = end
            return

    def _key(self) -> str:
        c = self.text[self.i]
        if c == '"':
            return self._basic()
        if c == "'":
            return self._literal()
        m = BARE_KEY.match(self.text, self.i)
        if not m:
            raise ValueError(f"expected a key at {self.i}")
        self.i = m.end()
        return m.group()

    def _key_path(self) -> tuple[KeyPath, tuple[str, ...]]:
        """The dotted key, parsed and as written (each segment's raw text, quotes kept)."""
        start = self.i
        parts, raws = [self._key()], [self.text[start:self.i]]
        while True:
            j = self.i
            self._ws()
            if self.i < len(self.text) and self.text[self.i] == ".":
                self.i += 1
                self._ws()
                start = self.i
                parts.append(self._key())
                raws.append(self.text[start:self.i])
            else:
                self.i = j
                return tuple(parts), tuple(raws)

    def _value(self, depth: int = 0) -> list[tuple[Span, str]] | None:
        """Skip one value; an array returns each item's span and raw text. Nesting deeper than
        tomllib's own limit is refused (ValueError), never a RecursionError."""
        if depth > 900:
            raise ValueError("TOML nested too deeply")
        s = self.text
        if s.startswith('"""', self.i):
            self._multiline('"""', True)
        elif s.startswith("'''", self.i):
            self._multiline("'''", False)
        elif s[self.i] == '"':
            self._basic()
        elif s[self.i] == "'":
            self._literal()
        elif s[self.i] == "[":
            self.i += 1
            items: list[tuple[Span, str]] = []
            while True:
                self._ws_lines()
                if s[self.i] == "]":
                    self.i += 1
                    return items
                start = self.i
                self._value(depth + 1)
                items.append((self.idx.span(start, self.i), s[start:self.i]))
                self._ws_lines()
                if s[self.i] == ",":
                    self.i += 1
                elif s[self.i] != "]":
                    raise ValueError(f"expected ',' or ']' at {self.i}")
        elif s[self.i] == "{":
            self.i += 1
            while True:
                self._ws_lines()
                if s[self.i] == "}":
                    self.i += 1
                    return None
                self._key_path()
                self._ws()
                self._expect("=")
                self._ws()
                self._value(depth + 1)
                self._ws_lines()
                if s[self.i] == ",":
                    self.i += 1
                elif s[self.i] != "}":
                    raise ValueError(f"expected ',' or '}}' at {self.i}")
        else:
            m = TOML_SCALAR.match(s, self.i)
            if not m or not m.group().strip():
                raise ValueError(f"expected a value at {self.i}")
            self.i += len(m.group().rstrip())
        return None

    def _document(self) -> None:
        s = self.text
        table: KeyPath = ()
        headers: list[tuple[KeyPath, int]] = []
        while True:
            self._ws_lines()
            if self.i >= len(s):
                break
            start = self.i
            if s[self.i] == "[":
                array = s.startswith("[[", self.i)
                self.i += 2 if array else 1
                self._ws()
                table, raws = self._key_path()
                self._ws()
                self._expect("]]" if array else "]")
                headers.append((table, self.idx.line(start)))
                self.headers.append((table, self.idx.line(start), raws))
            else:
                key, raws = self._key_path()
                self._ws()
                self._expect("=")
                self._ws()
                items = self._value()
                path = table + key
                span = self.idx.span(start, self.i)
                self.entries.append((path, table, span))
                self.records.append(TomlEntry(path, table, span, raws, tuple(items) if items is not None else None))
                if items is not None:
                    self.arrays.setdefault(path, []).append([sp for sp, _ in items])
                    self.array_raw.setdefault(path, []).append([raw for _, raw in items])
            self._ws()
            if self.i < len(s) and s[self.i] == "#":
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            if self.i < len(s) and s[self.i] not in "\r\n":
                raise ValueError(f"expected the end of a line at {self.i}")
        lines = s.split("\n")
        for k, (path, first) in enumerate(headers):
            last = headers[k + 1][1] - 1 if k + 1 < len(headers) else len(lines)
            while last > first and not lines[last - 1].strip():
                last -= 1  # blank lines before the next table belong to neither
            self.tables.append((path, (first, last)))

    # -- queries
    def under(self, prefix: KeyPath) -> list[Span]:
        """The lines that define `prefix` and everything below it: its tables and sub-tables (each
        its own range), plus keys outside them (dotted keys, inline tables) whose path is below it."""
        n = len(prefix)
        spans = [span for path, span in self.tables if path[:n] == prefix]
        spans += [span for path, table, span in self.entries if path[:n] == prefix and table[:n] != prefix]
        return sorted(set(spans))

    def name_pins(self, prefix: KeyPath) -> list[Pin]:
        """The lines naming `prefix`, each with the segment that names it as written: its key
        (`tokio = …`, `tokio.version = …`) or its table header (`[dependencies.tokio]`), not the
        values below it. A version bump on its own line doesn't change who declared it."""
        n = len(prefix)
        pins: dict[int, str | None] = {}
        for path, line, raws in self.headers:
            if path[:n] == prefix:
                pins.setdefault(line, _unquote(raws[n - 1]) if len(raws) >= n else None)
        for rec in self.records:
            if rec.path[:n] == prefix and rec.table[:n] != prefix:
                k = n - 1 - len(rec.table)
                pins.setdefault(rec.span[0], _unquote(rec.raws[k]) if 0 <= k < len(rec.raws) else None)
        return sorted(pins.items())

    def name_lines(self, prefix: KeyPath) -> list[Span]:
        """name_pins' lines as spans."""
        return [(line, line) for line, _ in self.name_pins(prefix)]

    def item(self, path: KeyPath, index: int, count: int) -> list[Span]:
        """The span of item `index` of the one array assigned to `path`, if it has `count` items."""
        arrays = self.arrays.get(path, [])
        if len(arrays) == 1 and len(arrays[0]) == count:
            return [arrays[0][index]]
        return []


def _unquote(raw: str) -> str:
    """A TOML key segment's text as it appears inside its quotes (still a substring of the line)."""
    return raw[1:-1] if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0] else raw


def toml_positions(text: str) -> TomlPositions | None:
    try:
        return TomlPositions(strip_bom(text))
    except (ValueError, RecursionError, MemoryError):
        return None


# ----------------------------------------------------------------------------- declarations

class Dep(NamedTuple):
    registry: str
    package: str
    ref: str  # rel#anchor (kept for callers that print it); refs are built by common.make_ref
    spans: tuple[Span, ...] = ()  # the declaration's own lines; () = couldn't be pinned
    tokens: tuple[str | None, ...] = ()  # per span: the deciding text as written on its line
    anchor: str | None = None  # where in the manifest (section.package), for the ref


def _dep(registry: str, package: str, rel: str, anchor: str | None, pins: list[Pin] | tuple[Pin, ...] = ()) -> Dep:
    """A declaration from its (line, token) pins: one per line, in line order."""
    by_line: dict[int, str | None] = {}
    for line, token in pins:
        if line not in by_line or (by_line[line] is None and token is not None):
            by_line[line] = token
    lines = sorted(by_line)
    return Dep(registry, package, f"{rel}#{anchor}" if anchor else rel, tuple((n, n) for n in lines),
               tuple(by_line[n] for n in lines), anchor)


@dataclass
class Manifest:
    deps: list[Dep]  # dependencies the project declares directly
    frozen: bool = False  # pip-freeze style list: every line pinned, nothing says which pins were chosen
    transitive: int = 0  # pins a lock tool marked as required only by other packages (skipped)
    error: str | None = None  # why the manifest couldn't be read (reported as an incomplete check)
    includes: list[str] = field(default_factory=list)  # requirements files it includes (-r), as written


REQUIREMENTS_NAME = re.compile(r"(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.(?:txt|in)")


def is_requirements(name: str, parent: str) -> bool:
    """requirements.txt, requirements-dev.txt, dev-requirements.txt, requirements/*.txt (.in too)."""
    return bool(REQUIREMENTS_NAME.fullmatch(name)) or (parent == "requirements" and name.endswith((".txt", ".in")))


PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[^\s;,]+\s*(;.*)?$")
LOCK_SOURCES = ("(pyproject.toml)", "(setup.py)", "(setup.cfg)")
INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s*=\s*|\s+|(?=[^\s=]))(\S+)")
REQUIREMENT_LINE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*(?:(?:===|==|!=|~=|>=|<=|<|>)\s*[^\s,;#]+\s*(?:,\s*(?:===|==|!=|~=|>=|<=|<|>)\s*[^\s,;#]+\s*)*)?"
    r"(?:;[^#]*)?(?:\s+--hash=\S+)*\s*\\?")


def looks_like_requirements(text: str) -> bool:
    """Every line a requirement, an option (-r, -e, --hash…), a comment or blank, and at least one
    requirement: a file other files include with -r (base.txt), told apart from prose."""
    found = False
    for raw in strip_bom(text).split("\n"):
        line = raw.split(" #", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
        if not line or line.startswith("-"):
            continue
        if not REQUIREMENT_LINE.fullmatch(line):
            return False
        found = True
    return found


def parse_requirements(path: PurePath, rel: str, text: str | None = None,
                       exists: Callable[[PurePath], bool] | None = None) -> Manifest:
    """requirements*.txt / *.in. Only direct dependencies count:
    - a compiled .txt next to its .in source (pip-compile, uv pip compile) is skipped: the .in is read;
    - lock-tool output marks each pin with '# via ...'; a pin required only by other packages
      (no '-r'/'-c' file and no pyproject/setup source among its 'via' items) is transitive and skipped;
    - a file without annotations where every line is pinned (pip freeze) is `frozen`: the caller keeps
      its pins only where the project's code imports them;
    - `-r other.txt` includes are listed in Manifest.includes for the caller to read."""
    exists = exists or (lambda p: Path(p).is_file())
    if path.suffix == ".txt" and exists(path.with_suffix(".in")):
        return Manifest([])
    src = source(path, text)
    reqs: list[tuple[str, str, int, list[str]]] = []  # (name, ref, line, via items)
    includes: list[str] = []
    annotated, all_pinned, in_via = False, True, False

    def via_items(text: str) -> list[str]:
        return [v.strip() for v in text.split(",") if v.strip()]

    for number, raw in enumerate(src.split("\n"), 1):
        raw = raw.rstrip("\r")
        stripped = raw.strip()
        if stripped.startswith("#"):
            comment = stripped.lstrip("#").strip()
            if (m := re.match(r"via\b(.*)$", comment)):
                annotated = True
                items = via_items(m.group(1))
                if reqs:
                    reqs[-1][3].extend(items)
                in_via = not items  # "# via" alone opens an indented block of "#   item" lines
            elif in_via and reqs and comment:
                reqs[-1][3].extend(via_items(comment))
            continue
        in_via = False
        hash_ = re.search(r"(?:^|\s)#", raw)  # pip: a comment starts at a # after whitespace
        code, comment = (raw[:hash_.start()], raw[hash_.end():]) if hash_ else (raw, "")
        line = code.strip().rstrip("\\").strip()
        if (m := INCLUDE.match(line)):
            includes.append(m.group(1))
            continue
        if not line or line.startswith("-") or "://" in line:
            continue
        if not (n := pep508_name(line)):
            continue
        if not PINNED.match(line):
            all_pinned = False
        reqs.append((n, n, number, []))
        if (m := re.match(r"\s*via\b(.*)$", comment.strip())):  # older pip-compile: "foo==1.0  # via bar, baz"
            annotated = True
            reqs[-1][3].extend(via_items(m.group(1)))
            in_via = not reqs[-1][3]

    def direct(via: list[str]) -> bool:
        return not via or any(v.startswith(("-r", "-c")) or v.endswith(LOCK_SOURCES) for v in via)

    deps = [_dep("pypi", n, rel, anchor, [(line, n)]) for n, anchor, line, via in reqs if not annotated or direct(via)]
    if annotated:
        return Manifest(deps, transitive=len(reqs) - len(deps), includes=includes)
    return Manifest(deps, frozen=bool(reqs) and all_pinned, includes=includes)


LocalTarget = Callable[[str], bool]  # repo-relative folder -> a path dependency to it is the project's own


def read_manifest(path: PurePath, rel: str, text: str | None = None,
                  exists: Callable[[PurePath], bool] | None = None, *, local_target: LocalTarget | None = None) -> Manifest:
    """Parse a manifest from disk, or from `text` (`exists` then says which sibling files exist).
    A manifest that doesn't parse comes back with `error` set and no dependencies. `local_target`
    (D45): see declarations()."""
    src = source(path, text)
    if is_requirements(path.name, path.parent.name):
        return parse_requirements(path, rel, src, exists)
    try:
        return Manifest(_declarations(path, rel, src, local_target))
    except PARSE_ERRORS as e:
        return Manifest([], error=f"{type(e).__name__}: {str(e)[:200]}")


def parse_manifest(path: PurePath, rel: str, text: str | None = None,
                   exists: Callable[[PurePath], bool] | None = None) -> list[tuple[str, str, str]]:
    """(registry, package, ref) triples for the third-party dependencies a manifest declares directly."""
    return [(d.registry, d.package, d.ref) for d in declarations(path, rel, text, exists)]


def _one(member: JsonMember | None) -> list[Pin]:
    return [(member.key[0], member.raw)] if member is not None and member.key[0] == member.key[1] else []


def declarations(path: PurePath, rel: str, text: str | None = None,
                 exists: Callable[[PurePath], bool] | None = None, *, local_target: LocalTarget | None = None) -> list[Dep]:
    """Third-party dependencies a manifest declares directly, each with the lines of its name
    token (the minimal source that makes it a declaration of that package: a version bump on
    another line doesn't change its author). Comments never declare anything. Local
    path/workspace dependencies are skipped: they are the user's own code, not technologies.
    Lockfiles are never read, and constraint-only sections (go.mod '// indirect', Maven
    dependencyManagement, Gradle platforms) are skipped: they list dependencies of dependencies.
    With `local_target` (D45), a path dependency (Cargo `path`, npm `file:`/`link:`/`portal:`,
    Poetry `path`, a uv path source) into the repository is declared like any other dependency
    when local_target says its target folder (repo-relative, from `path` as a repo-relative
    manifest path) isn't the project's own (LocalModules.own_target: it holds only vendored
    files); one leaving the repository (a sibling project) stays the user's own. Without it,
    every path dependency is the project's own. A workspace reference (`workspace:`, uv
    `workspace = true`) always is. A manifest that doesn't parse gives [] here; read_manifest reports why."""
    if is_requirements(path.name, path.parent.name):
        return parse_requirements(path, rel, source(path, text), exists).deps
    try:
        return _declarations(path, rel, source(path, text), local_target)
    except PARSE_ERRORS:
        return []


GRADLE_MAP = re.compile(
    r"\bgroup\s*[:=]\s*([\"'])([\w.-]+)\1\s*,\s*name\s*[:=]\s*([\"'])([\w.-]+)\3")
GRADLE_STRING = re.compile(r"[\"']([\w.-]+):([\w.-]+):[^\"'\n]+[\"']")


def _declarations(path: PurePath, rel: str, src: str, local_target: LocalTarget | None = None) -> list[Dep]:
    """declarations() for an already-read, BOM-free text. Raises one of PARSE_ERRORS when the
    manifest doesn't parse."""
    name = path.name
    idx = LineIndex(src)
    out: list[Dep] = []

    def own(target: object) -> bool:
        """A path dependency's target is the project's own code (D45)."""
        if local_target is None:
            return True
        if not isinstance(target, str):
            return False
        folder = posixpath.normpath(posixpath.join(path.parent.as_posix(), target.replace("\\", "/")))
        return folder == ".." or folder.startswith(("../", "/")) or local_target("" if folder == "." else folder)

    def at(pos: int, token: str | None) -> Pin:
        return idx.line(pos), token

    if name in ("package.json", "composer.json"):
        data = json.loads(src or "{}")
        if not isinstance(data, dict):
            raise ValueError(f"{name} is not a JSON object")
        pos = json_positions(src)
        if name == "package.json":
            sections, registry = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"), "npm"
        else:
            sections, registry = ("require", "require-dev"), "composer"
        for section in sections:
            deps = data.get(section) or {}
            if not isinstance(deps, dict):
                continue
            for pkg, spec in deps.items():
                if registry == "npm" and isinstance(spec, str) and spec.startswith(LOCAL_NPM_SPECS):
                    if spec.startswith("workspace:") or own(spec.split(":", 1)[1]):
                        continue
                if registry == "composer" and (pkg == "php" or pkg.startswith("ext-")):
                    continue
                out.append(_dep(registry, pkg, rel, f"{section}.{pkg}", _one(json_member(pos, (section, pkg)))))
    elif name == "pyproject.toml":
        data = tomllib.loads(src)
        pos = toml_positions(src)
        uv_sources = data.get("tool", {}).get("uv", {}).get("sources", {})
        local = {norm_pypi(k) for k, v in uv_sources.items()
                 if isinstance(v, dict) and (v.get("workspace") or ("path" in v and own(v["path"])))}
        proj = data.get("project", {})

        def add(n: str | None, anchor: str, pins: list[Pin]) -> None:
            if n and norm_pypi(n) not in local:
                out.append(_dep("pypi", n, rel, anchor, pins))

        def array(key: KeyPath, specs: list, anchor: Callable[[str], str]) -> None:
            if not isinstance(specs, list):
                return
            for i, spec in enumerate(specs):
                if isinstance(spec, str):
                    n = pep508_name(spec)
                    item = pos.item(key, i, len(specs)) if pos else []
                    add(n, anchor(n or ""), [(a, n) for a, _ in item])  # the requirement string's first line

        array(("project", "dependencies"), proj.get("dependencies", []), lambda n: f"project.dependencies.{n}")
        for group, specs in (proj.get("optional-dependencies") or {}).items():
            array(("project", "optional-dependencies", group), specs,
                  lambda n, g=group: f"project.optional-dependencies.{g}.{n}")
        for group, specs in (data.get("dependency-groups") or {}).items():
            array(("dependency-groups", group), specs, lambda n, g=group: f"dependency-groups.{g}.{n}")
        poetry = data.get("tool", {}).get("poetry", {})
        sections_: dict[str, tuple[KeyPath, dict]] = {
            "dependencies": (("tool", "poetry", "dependencies"), poetry.get("dependencies", {})),
            "dev-dependencies": (("tool", "poetry", "dev-dependencies"), poetry.get("dev-dependencies", {})),
        }
        for group, g in (poetry.get("group") or {}).items():
            sections_[f"group.{group}.dependencies"] = (("tool", "poetry", "group", group, "dependencies"), g.get("dependencies", {}))
        for section, (key, deps) in sections_.items():
            for n, spec in deps.items():
                if n.lower() == "python" or (isinstance(spec, dict) and "path" in spec and own(spec["path"])):
                    continue
                add(n, f"tool.poetry.{section}.{n}", pos.name_pins(key + (n,)) if pos else [])
    elif name == "Pipfile":
        data = tomllib.loads(src)
        pos = toml_positions(src)
        for section in ("packages", "dev-packages"):
            for n in data.get(section, {}):
                out.append(_dep("pypi", n, rel, f"{section}.{n}", pos.name_pins((section, n)) if pos else []))
    elif name == "Cargo.toml":
        data = tomllib.loads(src)
        pos = toml_positions(src)
        tables: list[tuple[str, KeyPath, dict]] = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            tables.append((section, (section,), data.get(section, {})))
        tables.append(("workspace.dependencies", ("workspace", "dependencies"), data.get("workspace", {}).get("dependencies", {})))
        for target, tdata in data.get("target", {}).items():
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                tables.append((f"target.{target}.{section}", ("target", target, section), tdata.get(section, {})))
        for section, key, deps in tables:
            for k, val in deps.items():
                if isinstance(val, dict) and "path" in val and own(val["path"]):
                    continue  # a local crate (workspace member or sibling project)
                pkg = val.get("package", k) if isinstance(val, dict) else k
                out.append(_dep("cargo", pkg, rel, f"{section}.{k}", pos.name_pins(key + (k,)) if pos else []))
    elif name == "go.mod":
        block = False
        for number, line in enumerate(src.split("\n"), 1):
            if "// indirect" in line:
                continue  # transitive dependency, not something the project chose
            s = line.split("//", 1)[0].strip()
            if re.match(r"require\s*\($", s):
                block = True
                continue
            if block and s == ")":
                block = False
                continue
            m = re.match(r"^(?:require\s+)?([^\s()]+)\s+v[\w.+-]+", s) if (block or s.startswith("require ")) else None
            if m:
                out.append(_dep("go", m.group(1), rel, f"require.{m.group(1)}", [(number, m.group(1))]))
    elif name == "Gemfile":
        code = masked_code(src, RUBY)
        for m in re.finditer(r"^[ \t]*gem[ \t(]+([\"'])([^\"'\n]+)\1", code, re.M):
            out.append(_dep("rubygems", m.group(2), rel, f"gem.{m.group(2)}", [at(m.start(2), m.group(2))]))
    elif name.endswith((".csproj", ".fsproj")):
        refs = package_references(src)
        if refs is None:  # malformed XML: what the text says, never attributable
            refs = [(m.group(1), []) for m in re.finditer(r"<PackageReference\s+Include=\"([^\"]+)\"", masked_xml(src))]
        for pkg, pins in refs:
            out.append(_dep("nuget", pkg, rel, f"PackageReference.{pkg}", pins))
    elif name == "pom.xml":
        found = pom_dependencies(src)
        if found is None:  # malformed XML: what the text says, never attributable
            text = re.sub(r"<dependencyManagement>.*?</dependencyManagement>|<plugin>.*?</plugin>", "", masked_xml(src), flags=re.S)
            found = []
            for dep in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
                g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", dep.group(1))
                a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", dep.group(1))
                if g and a:
                    found.append((g.group(1), a.group(1), []))
        for group, artifact, pins in found:
            out.append(_dep("maven", f"{group}:{artifact}", rel, f"dependency.{artifact}", pins))
    elif name in ("build.gradle", "build.gradle.kts"):
        code = masked_code(src, C_LIKE)  # a commented-out dependency isn't one

        def platform(start: int) -> bool:  # a BOM: version constraints for other dependencies
            return bool(re.search(r"\b(?:enforcedPlatform|platform)\s*\(\s*$", code[:start]))

        for m in GRADLE_STRING.finditer(code):
            if not platform(m.start()):
                out.append(_dep("maven", f"{m.group(1)}:{m.group(2)}", rel, m.group(2),
                                [at(m.start(1), f"{m.group(1)}:{m.group(2)}")]))
        for m in GRADLE_MAP.finditer(code):  # map notation: group: 'g', name: 'a', version: 'v'
            if not platform(m.start()):
                out.append(_dep("maven", f"{m.group(2)}:{m.group(4)}", rel, m.group(4),
                                [at(m.start(4), m.group(4)), at(m.start(2), m.group(2))]))
    elif name == "mix.exs":
        code = masked_code(src, ELIXIR)
        body = re.search(r"^[ \t]*defp?[ \t]+deps\b.*?(?=^[ \t]*defp?[ \t]|\Z)", code, re.M | re.S)
        for m in re.finditer(r"\{\s*:(\w+)\s*,", body.group() if body else ""):
            out.append(_dep("hex", m.group(1), rel, f"deps.{m.group(1)}", [at(body.start() + m.start(1), m.group(1))]))  # type: ignore[union-attr]
    elif name.endswith(".sbt"):
        # sbt: "group" %% "artifact" % version (also % and %%%), and addSbtPlugin("group" % "artifact" % v).
        # Recorded as maven "group:artifact"; %% cross-version suffixes are not part of the name here.
        code = masked_code(src, C_LIKE)  # a commented-out dependency isn't one
        for m in re.finditer(r"addSbtPlugin\(\s*\"([\w.-]+)\"\s*%\s*\"([\w.-]+)\"", code):
            out.append(_dep("maven", f"{m.group(1)}:{m.group(2)}", rel, f"addSbtPlugin.{m.group(2)}",
                            [at(m.start(2), m.group(2)), at(m.start(1), m.group(1))]))
        for m in re.finditer(r"\"([\w.-]+)\"\s*%{1,3}\s*\"([\w.-]+)\"\s*%", code):
            if not re.search(r"addSbtPlugin\(\s*$", code[: m.start()].rsplit("\n", 1)[-1]):
                out.append(_dep("maven", f"{m.group(1)}:{m.group(2)}", rel, f"libraryDependencies.{m.group(2)}",
                                [at(m.start(2), m.group(2)), at(m.start(1), m.group(1))]))
    elif name == "Dockerfile" or name.endswith(".Dockerfile") or name.startswith("Dockerfile."):
        stages: set[str] = set()  # names declared with "FROM ... AS <stage>" in this Dockerfile
        # ARGs declared before the first FROM: the only ones a FROM line can use (name -> value, line)
        args: dict[str, tuple[str, int]] = {}
        seen_from = False
        for ins in dockerfile_instructions(src):
            if ins.keyword == "ARG" and not seen_from:
                for m in DOCKER_ARG.finditer(ins.text):
                    if m.group(2) is not None:
                        args[m.group(1)] = (m.group(2).strip("\"'"), ins.line(m.start(2)))
                continue
            if ins.keyword != "FROM":
                continue
            seen_from = True
            words = [(m.group(), m.start()) for m in re.finditer(r"\S+", ins.text) if m.group() != "\\"]
            words = [w for w in words if not w[0].startswith("--")]
            if not words:
                continue
            img, pos_ = words[0]
            pins = [(ins.line(pos_), image_name(img))]
            if "$" in img:  # FROM ${BASE}: the ARG default, pinned where the image is written
                used = [args.get(m.group(1) or m.group(2)) for m in DOCKER_VAR.finditer(img)]
                img = DOCKER_VAR.sub(lambda m: args.get(m.group(1) or m.group(2), ("$", 0))[0], img)
                whole = image_name(img)  # the token where an ARG holds the whole image name
                pins = [(u[1], whole if whole in u[0] else None) for u in used if u] + [(pins[0][0], None)]
            if "$" not in img and img and img.lower() != "scratch" and img.lower() not in stages:
                out.append(_dep("docker", norm_docker(img), rel, "FROM", pins))
            if len(words) >= 3 and words[1][0].upper() == "AS":
                stages.add(words[2][0].lower())
    elif re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", name):
        for img, line in compose_image_lines(src):
            out.append(_dep("docker", norm_docker(img), rel, "image", [(line, image_name(img))]))
    return out


DOCKER_ARG = re.compile(r"([A-Za-z_]\w*)(?:=(\"[^\"]*\"|'[^']*'|\S*))?")
DOCKER_VAR = re.compile(r"\$\{([A-Za-z_]\w*)(?::?[-+][^}]*)?\}|\$([A-Za-z_]\w*)")


def image_name(image: str) -> str:
    """An image reference as written, without its tag or digest (a version bump keeps the token)."""
    image = image.split("@", 1)[0]
    head, _, last = image.rpartition("/")
    return f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]


# ----------------------------------------------------------------------------- XML (expat)

def _xml_parser() -> "expat.XMLParserType":
    # The file was decoded as UTF-8; expat reads those bytes whatever the XML declaration says.
    # No external entities are fetched (expat only does when a handler asks for them).
    return expat.ParserCreate(encoding="UTF-8")


def pom_dependencies(src: str) -> list[tuple[str, str, list[Pin]]] | None:
    """(groupId, artifactId, pins) for each <dependency> outside dependencyManagement and
    plugins, read with expat. The pins are the lines holding the coordinate values' text, each
    with the text on that line: comments, the element tags and other children (version, scope)
    never count. None if the XML is malformed."""
    p = _xml_parser()
    stack: list[str] = []
    found: list[tuple[str, str, list[Pin]]] = []
    cur: dict | None = None  # the open dependency: depth, field being read, {field: [text, {line: text}]}

    def start(tag: str, _attrs) -> None:
        nonlocal cur
        tag = tag.rsplit(":", 1)[-1]
        stack.append(tag)
        if tag == "dependency" and cur is None and not any(a in ("dependencyManagement", "plugin") for a in stack[:-1]):
            cur = {"depth": len(stack), "field": None, "groupId": ["", {}], "artifactId": ["", {}]}
        elif cur is not None and len(stack) == cur["depth"] + 1 and tag in ("groupId", "artifactId"):
            cur["field"] = tag

    def end(_tag: str) -> None:
        nonlocal cur
        if cur is not None and len(stack) == cur["depth"] + 1:
            cur["field"] = None
        elif cur is not None and len(stack) == cur["depth"]:
            (g, gl), (a, al) = cur["groupId"], cur["artifactId"]
            if g.strip() and a.strip():
                pins = {n: t.strip() for n, t in gl.items()}
                pins.update({n: t.strip() for n, t in al.items()})  # same line: the artifactId decides
                found.append((g.strip(), a.strip(), sorted(pins.items())))
            cur = None
        stack.pop()

    def chars(data: str) -> None:
        if cur is not None and cur["field"] and len(stack) == cur["depth"] + 1:
            field_ = cur[cur["field"]]
            field_[0] += data
            if data.strip():
                n = p.CurrentLineNumber
                field_[1][n] = field_[1].get(n, "") + data

    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, chars
    try:
        p.Parse(src.encode("utf-8", "surrogatepass"), True)
    except (expat.ExpatError, RecursionError, ValueError):
        return None
    return found


def package_references(src: str) -> list[tuple[str, list[Pin]]] | None:
    """(package, pins) for each <PackageReference Include="…"> of an MSBuild project, read with
    expat; the pin is the Include value's line. None if the XML is malformed."""
    data = src.encode("utf-8", "surrogatepass")
    p = _xml_parser()
    found: list[tuple[str, list[Pin]]] = []

    def start(tag: str, attrs: dict) -> None:
        if tag.rsplit(":", 1)[-1] == "PackageReference" and attrs.get("Include"):
            m = re.compile(rb"\bInclude\s*=\s*[\"']").search(data, p.CurrentByteIndex)
            line = data.count(b"\n", 0, m.end()) + 1 if m else p.CurrentLineNumber
            found.append((attrs["Include"], [(line, attrs["Include"])]))

    p.StartElementHandler = start
    try:
        p.Parse(data, True)
    except (expat.ExpatError, RecursionError, ValueError):
        return None
    return found


def masked_xml(src: str) -> str:
    """XML with comments blanked (lines kept), for the regex fallback on malformed files."""
    return re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group()), src, flags=re.S)


# ----------------------------------------------------------------------------- Dockerfile

class Heredoc(NamedTuple):
    delimiter: str
    text: str  # the body (lines joined with "\n"; <<- strips leading tabs)
    starts: tuple[tuple[int, int], ...]  # (offset in text, 1-based file line) for each body line


class Instruction(NamedTuple):
    keyword: str  # upper case
    text: str  # the arguments: continuation lines joined with "\n" (their "\" kept), comment lines dropped
    starts: tuple[tuple[int, int], ...]  # (offset in text, 1-based file line) where each source line begins
    heredocs: tuple[Heredoc, ...] = ()  # RUN <<EOF … EOF bodies, in order

    def line(self, offset: int) -> int:
        k = bisect.bisect_right([o for o, _ in self.starts], offset) - 1
        return self.starts[max(k, 0)][1]


# The fallback when the shell lexer can't follow the line: `<<` (never the `<<<` of a here-string).
HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*([\"']?)([A-Za-z_][\w.-]*)\2")


def _heredoc_operators(body: str) -> list[tuple[str, bool]]:
    """(delimiter, strip_tabs) for each heredoc an instruction opens, read by the shell lexer
    (quotes, comments and here-strings understood)."""
    import shell  # shell imports this module: imported when first needed
    try:
        return shell.heredoc_delimiters(body)
    except shell.ShellError:
        return [(m.group(3), m.group(1) == "-") for m in HEREDOC.finditer(body)]


def dockerfile_instructions(text: str) -> list[Instruction]:
    """A Dockerfile's instructions with their source lines: continuation lines ("\\" at the end)
    joined, comment lines inside them dropped (as Docker does), heredoc bodies (RUN <<EOF … EOF)
    kept apart in Instruction.heredocs, so a body line is never read as an instruction."""
    lines = [ln.rstrip("\r") for ln in strip_bom(text).split("\n")]
    out: list[Instruction] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.lstrip()
        m = re.match(r"([A-Za-z]+)(?:\s+|$)", s)
        if not s or s.startswith("#") or not m:
            i += 1
            continue
        parts = [(raw[len(raw) - len(s) + m.end():], i + 1)]
        while parts[-1][0].rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            if lines[i].lstrip().startswith("#"):
                continue
            parts.append((lines[i], i + 1))
        joined, starts, offset = [], [], 0
        for part, number in parts:
            starts.append((offset, number))
            joined.append(part)
            offset += len(part) + 1
        body = "\n".join(joined)
        i += 1
        heredocs = []
        for delim, strip_tabs in (_heredoc_operators(body) if "<<" in body else []):
            pieces, at, hstarts = [], 0, []
            while i < len(lines) and lines[i].strip() != delim:  # each body follows, up to its delimiter line
                piece = lines[i].lstrip("\t") if strip_tabs else lines[i]
                hstarts.append((at, i + 1))
                pieces.append(piece)
                at += len(piece) + 1
                i += 1
            i += 1
            heredocs.append(Heredoc(delim, "\n".join(pieces), tuple(hstarts)))
        out.append(Instruction(m.group(1).upper(), body, tuple(starts), tuple(heredocs)))
    return out


# ----------------------------------------------------------------------------- comments in code-like manifests

C_LIKE = Syntax.from_spec({"line_comment": ["//"], "block_comment": [["/*", "*/"]],
                           "quotes": [['"', '"'], ["'", "'"]], "doc_quotes": [['"""', '"""']]})  # Gradle, sbt
RUBY = Syntax.from_spec({"line_comment": ["#"], "block_comment": [["=begin", "=end"]],
                         "quotes": [['"', '"'], ["'", "'"]]})  # Gemfile
ELIXIR = Syntax.from_spec({"line_comment": ["#"], "quotes": [['"', '"'], ["'", "'"]],
                           "doc_quotes": [['"""', '"""'], ["'''", "'''"]]})  # mix.exs


def masked_code(text: str, syntax: Syntax | None) -> str:
    """The text with comments blanked and strings kept, so offsets and lines still match the file
    (a commented-out dependency is no dependency)."""
    raw = text.split("\n")
    lines = masked_lines(text, syntax, keep_strings=True)
    lines += [""] * (len(raw) - len(lines))  # the empty line after a final newline
    return "\n".join(m + ("\r" if r.endswith("\r") else "") for m, r in zip(lines, raw))


IMAGE_LINE = re.compile(r"^\s*image:\s*[\"']?([^\"'\s#]+)")


def compose_image_lines(text: str) -> list[tuple[str, int]]:
    """(image, 1-based line) for the third-party images a compose file uses. A service that also
    has `build:` builds its own image (its `image:` is just the tag), so it is skipped. Variables
    and YAML aliases are skipped."""
    blocks: list[list[tuple[int, str]]] = []
    in_services, svc_indent = False, None
    numbered = [(i, ln.rstrip("\r")) for i, ln in enumerate(text.split("\n"), 1)]
    for number, line in numbered:
        if re.match(r"^services:\s*(#.*)?$", line):
            in_services, svc_indent = True, None
            blocks.append([])
            continue
        if in_services and line and not line[0].isspace() and not line.lstrip().startswith("#"):
            in_services = False  # next top-level key
        if not in_services:
            continue
        m = re.match(r"^(\s+)[\w.-]+:\s*(#.*)?$", line)
        if m and (svc_indent is None or len(m.group(1)) == svc_indent):
            svc_indent = len(m.group(1))
            blocks.append([])  # a new service
        if blocks:
            blocks[-1].append((number, line))
    if not blocks:  # no services: section (unusual layout): fall back to every image line
        blocks = [numbered]
    images = []
    for block in blocks:
        if any(re.match(r"^\s*build:", ln) for _, ln in block):
            continue
        for number, ln in block:
            if (m := IMAGE_LINE.match(ln)) and "$" not in m.group(1) and not m.group(1).startswith(("*", "&")):
                images.append((m.group(1), number))
    return images


def compose_images(text: str) -> list[str]:
    return [img for img, _ in compose_image_lines(text)]


def tool_entries(text: str) -> list[tuple[str, int, int, str | None]]:
    """pyproject.toml tool configuration: (tool name, first line, last line, token), 1-based,
    one item per source line that configures the tool, in (tool, line) order:
    - each key = value under the tool (in its tables, or dotted / inline under [tool]), its token
      the first key segment as written; the lines of a multi-line value are credited too: each
      array item line with the item as its token, other continuation lines (strings, inline
      tables) as one range without a token.
    Table headers, comments, blank lines and the closing ] of an array configure nothing on their
    own (an empty [tool.X] table sets nothing). A tool's own
    configuration is a sign that the tool is used, not just installed."""
    pos = toml_positions(text)
    if pos is None:
        return []
    out: set[tuple[str, int, int, str | None]] = set()
    for rec in pos.records:
        if not (len(rec.path) > 1 and rec.path[0] == "tool"):
            continue
        name = rec.path[1]
        k = 1 - len(rec.table)  # the key segment naming the tool, when the key itself names it
        token = _unquote(rec.raws[k] if 0 <= k < len(rec.raws) else rec.raws[0])
        first, last = rec.span
        out.add((name, first, first, token))
        if last > first:
            if rec.items is not None:
                for (a, b), raw in rec.items:
                    if a > first:
                        out.add((name, a, a, raw.strip()) if a == b else (name, a, b, None))
            else:
                out.add((name, first + 1, last, None))
    return sorted(out, key=lambda t: (t[0], t[1], t[2], t[3] or ""))


def tool_sections(text: str) -> list[tuple[str, int, int]]:
    """tool_entries without tokens: (tool name, first line, last line)."""
    return [(name, a, b) for name, a, b, _ in tool_entries(text)]


def is_manifest(name: str, parent: str) -> bool:
    return (
        name in ("package.json", "pyproject.toml", "Pipfile", "Cargo.toml", "go.mod", "Gemfile", "composer.json",
                 "pom.xml", "build.gradle", "build.gradle.kts", "mix.exs", "Dockerfile")
        or name.endswith((".csproj", ".fsproj", ".Dockerfile", ".sbt"))
        or name.startswith("Dockerfile.")
        or is_requirements(name, parent)
        or bool(re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", name))
    )


# ----------------------------------------------------------------------------- the project's own modules (D37)
# What a repository's configuration says about its own importable code, for usage.LocalModules.
# Read, never run: setup.py through ast (literal arguments only), the rest through their parsers.

class PythonLayout(NamedTuple):
    """Where a Python project's own top-level modules live, relative to its manifest's folder.
    explicit: the manifest lists its packages (packages, package-dir, packages.find where, py-modules,
    Poetry or Hatch packages, Flit or uv module names); otherwise setuptools' automatic discovery
    applies (src/ when present, else the folder itself)."""
    bases: tuple[str, ...]
    names: tuple[str, ...]
    explicit: bool


def _top(name: object) -> str | None:
    """The top-level module of a dotted package name or a path ("pkg.sub", "pkg/**/*.py", "mod.py")."""
    if not isinstance(name, str):
        return None
    first = re.split(r"[./\\]", name.strip().removesuffix(".py"), 1)[0]
    return first if re.fullmatch(r"[A-Za-z_]\w*", first) else None


def _strs(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, (list, tuple)) else []


def python_layout(name: str, text: str) -> PythonLayout:
    """The package listing in a pyproject.toml, setup.cfg or setup.py (D37). A file that doesn't
    parse lists nothing (automatic discovery)."""
    bases: list[str] = []
    names: list[str] = []
    explicit = False

    def package_dir(mapping: object) -> None:
        nonlocal explicit
        if isinstance(mapping, str):
            mapping = {"": mapping}
        if not isinstance(mapping, dict):
            return
        for k, v in mapping.items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            explicit = True
            if k == "":
                bases.append(v)
            elif (t := _top(k)):
                names.append(t)

    try:
        if name == "pyproject.toml":
            data = tomllib.loads(text)
            tool = data.get("tool", {})
            st = tool.get("setuptools", {}) if isinstance(tool, dict) else {}
            if isinstance(st, dict):
                package_dir(st.get("package-dir"))
                pk = st.get("packages")
                if isinstance(pk, list):
                    explicit = True
                    names += [t for p in pk if (t := _top(p))]
                elif isinstance(pk, dict):
                    explicit = True
                    for key in ("find", "find-namespace"):
                        if isinstance(pk.get(key), dict):
                            bases += _strs(pk[key].get("where", ["."])) or ["."]
                if (mods := _strs(st.get("py-modules"))):
                    explicit = True
                    names += [t for m in mods if (t := _top(m))]
            poetry = tool.get("poetry", {}).get("packages") if isinstance(tool.get("poetry"), dict) else None
            for item in poetry if isinstance(poetry, list) else []:
                if isinstance(item, dict) and (t := _top(item.get("include"))):
                    explicit = True
                    names.append(t)
                    if isinstance(item.get("from"), str):
                        bases.append(item["from"])
            hatch = tool.get("hatch", {})
            wheel = hatch.get("build", {}).get("targets", {}).get("wheel", {}) if isinstance(hatch, dict) else {}
            for p in _strs(wheel.get("packages") if isinstance(wheel, dict) else None):
                explicit = True
                p = p.strip("/")
                bases.append(p.rsplit("/", 1)[0] if "/" in p else ".")
                if (t := _top(p.rsplit("/", 1)[-1])):
                    names.append(t)
            flit = tool.get("flit", {})
            if isinstance(flit, dict) and isinstance(flit.get("module"), dict) and (t := _top(flit["module"].get("name"))):
                explicit = True
                names.append(t)
            uv = tool.get("uv", {})
            backend = uv.get("build-backend") if isinstance(uv, dict) else None
            if isinstance(backend, dict):
                explicit = True
                bases.append(backend["module-root"] if isinstance(backend.get("module-root"), str) else "src")
                names += [t for m in _strs(backend.get("module-name")) if (t := _top(m))]
        elif name == "setup.cfg":
            cfg = configparser.ConfigParser(interpolation=None)
            cfg.read_string(text)
            if cfg.has_section("options"):
                opts = cfg["options"]
                pd = opts.get("package_dir", "")
                for line in re.split(r"[\n,]", pd):
                    if "=" in line:
                        k, v = (x.strip() for x in line.split("=", 1))
                        package_dir({k: v})
                pk = opts.get("packages", "").strip()
                if pk.startswith(("find:", "find_namespace:")):
                    explicit = True
                    where = cfg.get("options.packages.find", "where", fallback=".")
                    bases += [w for w in re.split(r"[\s,]+", where) if w] or ["."]
                elif pk:
                    explicit = True
                    names += [t for p in re.split(r"[\s,]+", pk) if (t := _top(p))]
                mods = opts.get("py_modules", "").strip()
                if mods:
                    explicit = True
                    names += [t for m in re.split(r"[\s,]+", mods) if (t := _top(m))]
        elif name == "setup.py":
            for node in ast.walk(ast.parse(text)):
                if not (isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "setup"):
                    continue
                for kw in node.keywords:
                    v = kw.value
                    if kw.arg in ("packages", "py_modules") and isinstance(v, (ast.List, ast.Tuple)):
                        lits = [e.value for e in v.elts if isinstance(e, ast.Constant)]
                        explicit = explicit or bool(lits)
                        names += [t for p in lits if (t := _top(p))]
                    elif kw.arg == "packages" and isinstance(v, ast.Call):
                        explicit = True
                        where = [a for a in v.args[:1] if isinstance(a, ast.Constant)]
                        where += [k.value for k in v.keywords if k.arg == "where" and isinstance(k.value, ast.Constant)]
                        bases += [w.value for w in where if isinstance(w.value, str)] or ["."]
                    elif kw.arg == "package_dir" and isinstance(v, ast.Dict):
                        package_dir({k.value: d.value for k, d in zip(v.keys, v.values)
                                     if isinstance(k, ast.Constant) and isinstance(d, ast.Constant)})
    except (SyntaxError, configparser.Error, *PARSE_ERRORS):
        pass
    return PythonLayout(tuple(bases), tuple(names), explicit)


def _jsonc(text: str) -> object:
    """JSON with comments and trailing commas, as tsconfig.json and jsconfig.json allow."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))


class TsConfig(NamedTuple):
    """What a tsconfig.json or jsconfig.json says about module resolution and the files it
    governs: its extends (as written), compilerOptions.paths and baseUrl, and its `files`,
    `include` and `exclude` lists and `references` paths, as written (None when unset)."""
    extends: tuple[str, ...]
    paths: dict[str, tuple[str, ...]] | None
    base_url: str | None
    files: tuple[str, ...] | None = None
    include: tuple[str, ...] | None = None
    exclude: tuple[str, ...] | None = None
    references: tuple[str, ...] = ()
    allow_js: bool | None = None  # compilerOptions.allowJs
    check_js: bool | None = None  # compilerOptions.checkJs (allowJs's default when that is unset)
    out_dir: str | None = None  # compilerOptions.outDir: excluded by default
    declaration_dir: str | None = None  # compilerOptions.declarationDir: excluded by default


def ts_config(text: str) -> TsConfig | None:
    """A tsconfig/jsconfig's resolution settings, or None when it doesn't parse."""
    try:
        data = _jsonc(strip_bom(text))
    except PARSE_ERRORS:
        return None
    if not isinstance(data, dict):
        return None
    opts = data.get("compilerOptions")
    opts = opts if isinstance(opts, dict) else {}
    paths = opts.get("paths")
    paths = ({k: tuple(_strs(v)) for k, v in paths.items() if isinstance(k, str)} if isinstance(paths, dict) else None)
    base = opts.get("baseUrl")

    def listed(key: str) -> tuple[str, ...] | None:
        return tuple(_strs(data[key])) if isinstance(data.get(key), list) else None
    refs = data.get("references")
    refs = tuple(r["path"] for r in refs if isinstance(r, dict) and isinstance(r.get("path"), str)) \
        if isinstance(refs, list) else ()
    allow, check = opts.get("allowJs"), opts.get("checkJs")
    out, decl = (v if isinstance(v := opts.get(k), str) and v.strip() else None for k in ("outDir", "declarationDir"))
    return TsConfig(tuple(_strs(data.get("extends"))), paths, base if isinstance(base, str) else None,
                    listed("files"), listed("include"), listed("exclude"), refs,
                    allow if isinstance(allow, bool) else None, check if isinstance(check, bool) else None, out, decl)


GO_DIRECTIVE = re.compile(r"^\s*(module|replace|use)\b\s*(\(?)(.*)$")


def go_layout(text: str) -> tuple[str | None, list[tuple[str, str]], list[str]]:
    """(module path, [(replaced module path, target as written)], use folders) of a go.mod or
    go.work. Only replacements by a folder (`./x`, `../x`, `/x`, `.`) are kept: one by another
    module version names no folder of the project."""
    module: str | None = None
    replaced: list[tuple[str, str]] = []
    uses: list[str] = []
    block: str | None = None
    for raw in text.split("\n"):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block is not None:
            if line == ")":
                block = None
                continue
            directive, rest = block, line
        elif (m := GO_DIRECTIVE.match(line)):
            directive, rest = m.group(1), m.group(3).strip()
            if m.group(2):
                block = directive
                if not rest:
                    continue
        else:
            continue
        if directive == "module":
            module = rest.strip('"') or None
        elif directive == "use":
            uses.append(rest.strip('"'))
        elif "=>" in rest:
            left, right = (x.split() for x in rest.split("=>", 1))
            if left and right and (right[0].startswith(("./", "../", "/")) or right[0] in (".", "..")):
                replaced.append((left[0].strip('"'), right[0].strip('"')))
    return module, replaced, uses


def go_modules(text: str) -> tuple[str | None, list[str], list[str]]:
    """(module path, module paths replaced by a folder, use folders): go_layout without targets."""
    module, replaced, uses = go_layout(text)
    return module, [x for x, _ in replaced], uses


class CargoLayout(NamedTuple):
    """What a Cargo.toml says about the project's own crates (D37, D45): its [package] and [lib]
    names (as `use` writes them: "-" -> "_"), its path dependencies and [patch.*] path entries
    (name as used, target path as written), and its [workspace] members and exclude globs."""
    names: tuple[str, ...]
    path_deps: tuple[tuple[str, str], ...]
    members: tuple[str, ...]
    exclude: tuple[str, ...]


def cargo_layout(text: str) -> CargoLayout:
    try:
        data = tomllib.loads(strip_bom(text))
    except PARSE_ERRORS:
        return CargoLayout((), (), (), ())
    names: list[str] = []
    for table in ("package", "lib"):
        if isinstance(data.get(table), dict) and isinstance(data[table].get("name"), str):
            names.append(data[table]["name"].replace("-", "_"))
    tables = [data.get(k) for k in ("dependencies", "dev-dependencies", "build-dependencies")]
    ws = data.get("workspace")
    ws = ws if isinstance(ws, dict) else {}
    tables.append(ws.get("dependencies"))
    target = data.get("target")
    for spec in (target.values() if isinstance(target, dict) else []):
        if isinstance(spec, dict):
            tables += [spec.get(k) for k in ("dependencies", "dev-dependencies", "build-dependencies")]
    patch = data.get("patch")
    for spec in (patch.values() if isinstance(patch, dict) else []):  # [patch.crates-io] x = { path = "x" } (D61)
        tables.append(spec)
    deps = [(k.replace("-", "_"), v["path"]) for t in tables if isinstance(t, dict) for k, v in t.items()
            if isinstance(v, dict) and isinstance(v.get("path"), str)]
    return CargoLayout(tuple(names), tuple(deps), tuple(_strs(ws.get("members"))), tuple(_strs(ws.get("exclude"))))


class NpmLayout(NamedTuple):
    """What a package.json says about the project's own packages (D37, D45): its name, its
    workspace globs (`workspaces` as an array or {packages}), the dependency names it takes from
    another workspace member (`workspace:`), and those it links to a path (`file:`, `link:`,
    `portal:`; name, target as written)."""
    name: str | None
    workspaces: tuple[str, ...]
    workspace_deps: tuple[str, ...]
    path_deps: tuple[tuple[str, str], ...]
    entry: str | None = None  # `types` (or `typings`), else `main`: the file TypeScript resolves the package to
    manager: str | None = None  # `packageManager`'s name (npm, pnpm, yarn, bun): the tool that reads the workspace


def npm_layout(text: str) -> NpmLayout:
    try:
        data = json.loads(strip_bom(text) or "{}")
    except PARSE_ERRORS:
        return NpmLayout(None, (), (), ())
    if not isinstance(data, dict):
        return NpmLayout(None, (), (), ())
    ws = data.get("workspaces")
    globs = _strs(ws.get("packages") if isinstance(ws, dict) else ws)
    wdeps: list[str] = []
    pdeps: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(section)
        for k, v in (deps.items() if isinstance(deps, dict) else []):
            if isinstance(v, str) and v.startswith("workspace:"):
                wdeps.append(k)
            elif isinstance(v, str) and v.startswith(("file:", "link:", "portal:")):
                pdeps.append((k, v.split(":", 1)[1]))
    name = data.get("name")
    entry = next((data[k] for k in ("types", "typings", "main") if isinstance(data.get(k), str)), None)
    pm = data.get("packageManager")
    manager = pm.split("@", 1)[0].strip().casefold() or None if isinstance(pm, str) else None
    return NpmLayout(name if isinstance(name, str) else None, tuple(globs), tuple(wdeps), tuple(pdeps), entry, manager)


def _yaml_scalar(item: str) -> str | None:
    """A plain or quoted YAML scalar as written in a list (None when it isn't one)."""
    item = item.strip()
    if len(item) >= 2 and item[0] == item[-1] and item[0] in "'\"":
        body = item[1:-1]
        return body.replace("''", "'") if item[0] == "'" else body
    if not item or item[0] in "'\"[]{}&*!|>%@`" and not item.startswith("!"):
        return None
    return item


def _yaml_flow(value: str) -> list[str] | None:
    """The items of a YAML flow sequence `[a, 'b, c', "d"]` (commas inside quotes kept), None
    when it isn't one."""
    if not (value.startswith("[") and value.endswith("]")):
        return None
    items, cur, quote = [], "", None
    for ch in value[1:-1]:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur += ch
        elif ch == ",":
            items.append(cur)
            cur = ""
        else:
            cur += ch
    if quote:
        return None
    if cur.strip():
        items.append(cur)
    out = [_yaml_scalar(i) for i in items]
    return None if any(o is None for o in out) else [o for o in out if o]  # type: ignore[misc]


def pnpm_workspace(text: str) -> list[str] | None:
    """The `packages:` globs of a pnpm-workspace.yaml as pnpm reads them: a block sequence (its
    `- ` items indented or level with the key) or a flow sequence (`['a', "b,c"]`, over one line
    or several) of plain or quoted strings, the key quoted or not, anchors (&name) ignored, exclusions kept as written (`!pattern`: usage.WorkspaceGlobs reads them as
    excludes). [] without a top-level `packages:` key; None when its value is neither (malformed:
    unknown, never "no workspace")."""
    lines = text.replace("\r\n", "\n").split("\n")
    anchor = r"(?:&[^\s\[\]{},]+\s*)?"  # an anchor (&name) names the node: it doesn't change it
    for i, line in enumerate(lines):
        if not (m := re.match(r"""(?:packages|'packages'|"packages")\s*:(.*)$""", line)):
            continue
        value = re.sub(r"^" + anchor, "", re.sub(r"\s+#.*$", "", m.group(1)).strip())
        if value.startswith("[") and not value.endswith("]"):  # a flow sequence over several lines
            for more in lines[i + 1:]:
                value += " " + re.sub(r"\s+#.*$", "", more).strip()
                if value.endswith("]"):
                    break
        if value:
            return _yaml_flow(value)
        out: list[str] = []
        for rest in lines[i + 1:]:
            body = rest.strip()
            if not body or body.startswith("#"):
                continue
            item = re.match(r"(\s*)-(?:\s+(.*?))?\s*(?:\s#.*)?$", rest)
            if item is None:
                if rest[:1].isspace():
                    return None  # an indented line that isn't a list item: a mapping, malformed here
                break  # the next top-level key
            scalar = _yaml_scalar(re.sub(r"^" + anchor, "", item.group(2) or ""))
            if scalar is None:
                return None
            out.append(scalar)
        return out
    return []


def pnpm_workspace_globs(text: str) -> list[str]:
    """pnpm_workspace's globs, [] when malformed."""
    return pnpm_workspace(text) or []


def python_links(name: str, text: str) -> tuple[list[str], list[str]]:
    """(linked folders, workspace member globs) a Python manifest declares (D48), targets as
    written, relative to the manifest's folder: uv path sources, Poetry path dependencies,
    `[tool.uv.workspace] members` (its `exclude` entries as "!pattern"), and a requirements file's editable or local path entries
    (`-e ./libs/x`, `./libs/x`)."""
    links: list[str] = []
    members: list[str] = []
    try:
        if name == "pyproject.toml":
            data = tomllib.loads(strip_bom(text))
            tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
            uv = tool.get("uv", {}) if isinstance(tool.get("uv"), dict) else {}
            sources = uv.get("sources", {})
            for v in (sources.values() if isinstance(sources, dict) else []):
                if isinstance(v, dict) and isinstance(v.get("path"), str):
                    links.append(v["path"])
            ws = uv.get("workspace")
            if isinstance(ws, dict):
                members += _strs(ws.get("members"))
                members += ["!" + x for x in _strs(ws.get("exclude"))]  # usage.WorkspaceGlobs: an exclusion
            poetry = tool.get("poetry", {}) if isinstance(tool.get("poetry"), dict) else {}
            groups = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
            groups += [g.get("dependencies") for g in (poetry.get("group") or {}).values() if isinstance(g, dict)]
            for deps in groups:
                for v in (deps.values() if isinstance(deps, dict) else []):
                    if isinstance(v, dict) and isinstance(v.get("path"), str):
                        links.append(v["path"])
        elif is_requirements(name, ""):
            for line in strip_bom(text).split("\n"):
                m = re.match(r"\s*(?:(?:-e|--editable)(?:\s+|=))?((?:\.{1,2}/|/)[^\s#;\[]*)", line)
                if m:
                    links.append(m.group(1))
    except PARSE_ERRORS:
        pass
    return links, members


def path_dependency_targets(name: str, text: str) -> list[str]:
    """Every path dependency target a manifest names, as written (Cargo `path`, npm `file:`,
    `link:`, `portal:`, uv and Poetry `path`): the folders whose vendoring decides whether each is
    declared (D45)."""
    if name == "Cargo.toml":
        return [t for _k, t in cargo_layout(text).path_deps]
    if name == "package.json":
        return [t for _k, t in npm_layout(text).path_deps]
    if name == "pyproject.toml":
        return python_links(name, text)[0]
    return []


def pytest_paths(name: str, text: str) -> list[str]:
    """pytest's `pythonpath` entries (D61), relative to the config's folder: pyproject.toml
    [tool.pytest.ini_options], pytest.ini and tox.ini [pytest], setup.cfg [tool:pytest]."""
    try:
        if name == "pyproject.toml":
            opts = tomllib.loads(strip_bom(text)).get("tool", {}).get("pytest", {}).get("ini_options", {})
            value = opts.get("pythonpath") if isinstance(opts, dict) else None
            return _strs(value) if not isinstance(value, str) else value.split()
        section = {"pytest.ini": "pytest", "tox.ini": "pytest", "setup.cfg": "tool:pytest"}.get(name)
        if section is None:
            return []
        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        cfg.read_string(strip_bom(text))
        return cfg.get(section, "pythonpath", fallback="").split()
    except (configparser.Error, *PARSE_ERRORS):
        return []
