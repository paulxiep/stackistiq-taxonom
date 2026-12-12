# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Evidence and the actual-use check. Standard library only; scanned code is only read, never run.

Per project node, files yield evidence for technologies:
- package: a direct dependency in a manifest, or a container image;
- import: an import statement (Taxonom imports, an exact npm specifier, a cargo crate, a go module);
- file: a file name or path matching Taxonom detect.files;
- config: a tool's own configuration section (pyproject.toml [tool.<name>]);
- command: the tool run in command position in scripts, CI, a Makefile, hooks or containers.

`use` per (technology, ecosystem, node): found on a positive signal (import, file, config,
command, or a container image); not_found when every applicable check completed without one;
not_checked when no check exists (jvm, php, ruby…), the module name would be a guess, or input
couldn't be read. Flags are for review; nothing is dropped because of them.

Imports are read from executable code only: Python through the standard library's own parser
(ast, with names located through tokenize), JavaScript and TypeScript through a lexer that knows
strings, template literals, regex literals, comments and JSX text, other languages on a copy with
comments and strings blanked. Vue, Svelte and Astro components and MDX are read through their
script blocks, frontmatter and ESM lines; notebooks through their code cells, under the kernel's
language. Which technology an import or command means is decided from every declaration in the
repository (link_declarations) before contributor scope filters evidence by author.

An import that resolves to the repository's own code (LocalModules: a module or package of the
project, a workspace package, a tsconfig alias, the go.mod module, a workspace crate) is not
third-party evidence (D37); a dynamic Python import counts only when its callee is bound to the
real importlib.import_module or __import__ (D36).

Linguist-vendored paths (third-party code) give no evidence of any kind (D5), except the
repository's own tooling folders Linguist only keeps out of language statistics (.github/…).

Evidence keeps the 1-based lines supporting it, each with its deciding token (internal only, for
blame attribution: see Loc). Refs are built by common.make_ref (always safe; anonymised on
request through RefMaker)."""
from __future__ import annotations

import ast
import bisect
import configparser
import fnmatch
import copy
import functools
import hashlib
import io
import json
import posixpath
import re
import tokenize
import tomllib
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Callable, Iterable, Mapping, NamedTuple

import loc
from common import RefMaker, make_ref, strip_bom  # noqa: F401  (RefMaker: re-exported for scan.py)
from manifests import (CargoLayout, Manifest, NpmLayout, cargo_layout, declarations, declared_names, go_layout, is_manifest,
                       is_requirements, looks_like_requirements, npm_layout, parse_requirements, path_dependency_targets,
                       pnpm_workspace, pnpm_workspace_globs, pytest_paths, python_layout, python_links, read_manifest, tool_entries,
                       ts_config, TsConfig)
from shell import ShellError, commands_in, script_source  # noqa: F401  (commands_in: re-exported)
from taxonomy import Taxonomy, norm_pypi, pkg_key

MAX_EVIDENCE = 5
KIND_ORDER = {"package": 0, "import": 1, "file": 2, "config": 3, "command": 4, "inferred": 5}
USE_KINDS = {"import", "file", "config", "command"}
HIGH_KINDS = {"package", "file", "config", "command"}

# Where an import check exists: registry -> ecosystem whose imports are read. Registries missing
# here (maven, composer, rubygems, nuget, hex) have no reliable package-to-module mapping.
IMPORT_ECOSYSTEM = {"npm": "javascript", "cargo": "rust", "go": "go", "pypi": "python"}

UNPINNED = -1


class FactKey(NamedTuple):
    """What a file says, independent of where in the file (D13). The path is implied by the file.

    kind and key, by kind (keys are opaque strings: compare them, don't parse them):
    - "package": "<registry>:<normalised name>" (pkg_key: PEP 503 for PyPI, lower-case where the
      registry is case-insensitive), e.g. "npm:express", "pypi:django", "docker:nginx" (an image,
      tag and digest dropped). The section (dependencies, devDependencies, a Gradle
      configuration), version and line are not part of it.
    - "import": "<ecosystem>:<module key>", e.g. "python:fastapi", "javascript:@scope/pkg".
      `import a.b` gives both "python:a" and "python:a.b".
    - "command": the technologies the command word resolves to (taxonomy commands), sorted and
      comma-joined, e.g. "astro"; a word no technology claims keys as "word:<name>" (link_declarations
      may still tie it to a declared package's bare name). The word is already the basename:
      `node_modules/.bin/astro`, `$(BIN)/astro` and `npx astro` are one fact.
    - "config": the tool's name in [tool.<name>] (pyproject.toml), e.g. "ruff".
    - "file": a technology the file's name or path matches (detect.files), e.g. "docker"."""
    kind: str
    key: str


class Loc(NamedTuple):
    """Where a piece of evidence is written: the contract with history.py (D13; D1 superseded).

    - path: node-relative, "/"-separated (the file the evidence is in);
    - first, last: 1-based lines ("\\n" numbering, as git blame counts). (path, 0, 0) is the
      whole file (detect.files evidence: one attributed code line credits it);
      (path, UNPINNED, UNPINNED) is in that file but on no line that could be pinned: never
      attributable;
    - token: the exact text that decides the evidence, as written on line `first`: a package
      or dependency name in a manifest, a module specifier, a command word's tool name, a Maven
      coordinate value, a TOML key or table segment, an item of a tool's configuration array.
      Invariant: token is not None only when first == last >= 1, and then `token in line` holds
      for that line of the file as read (BOM stripped; checked when the Loc is made, else None).
      None where no single token applies (whole-file evidence, a multi-line configuration value).

    - fact: the FactKey this location supports. Every Loc collect() makes carries one; the same
      file's file_facts() has exactly that key (with the first Loc giving it). history.py credits
      the location to the commit that made `fact` true in the file (D13), so it never needs to
      re-derive what a line means: ev.locs, ne.imports, ne.commands, ne.pins, ne.unmatched and
      ne.locations() all hold Locs with .fact set.

    A Loc is a 5-tuple: loc[0..2] read as before, loc[3] is the token, loc[4] the fact."""
    path: str
    first: int
    last: int
    token: str | None = None
    fact: FactKey | None = None


NOTEBOOK_CHECK = "imports:notebook"  # incomplete-check key: notebooks whose code cells weren't read
AUTO = object()  # collect(): resolve the file's language there
COMPONENT_LANGS = {"vue", "svelte", "astro", "mdx"}  # read through their script blocks (D11)
JS_LANGS = {"javascript", "typescript", "tsx"}
# Folders and files Linguist marks vendored only to keep them out of language statistics: the
# repository's own CI and tooling, written by its authors. Their evidence counts (a stated D5
# deviation: github-actions is detected from .github/workflows, and CI commands are use evidence).
OWN_TOOLING = re.compile(r"(^|/)\.(github|gitlab|teamcity|circleci|buildkite)/"
                         r"|(^|/)(Jenkinsfile|Vagrantfile|\.gitpod\.Dockerfile|\.gitattributes|\.gitignore|\.gitmodules)$")
# Files other requirements files may include with -r (base.txt, dev.txt…): read and kept aside
# until link_declarations knows whether anything includes them.
REQ_CANDIDATE = re.compile(r"(?i)(^|[-_.])(req\w*|base|common|core|dev|develop|development|test|tests|testing|prod|"
                           r"production|local|docs|lint|ci|staging|extras?|optional|constraints)([-_.][\w.-]*)?\.(txt|in)$")


def _blank(text: str) -> str:
    """Spaces for every character but newlines: offsets and line numbers are kept."""
    return re.sub(r"[^\n]", " ", text)


class _Lines:
    """A file's lines (split on "\\n"), to check that a token is written on the line it pins."""

    def __init__(self, text: str | None):
        self.lines = text.split("\n") if text else []

    def loc(self, path: str, first: int, last: int | None = None, token: str | None = None,
            fact: FactKey | None = None) -> Loc:
        last = first if last is None else last
        if token is not None and not (first == last >= 1 and first <= len(self.lines) and token
                                      and token in self.lines[first - 1]):
            token = None
        return Loc(path, first, last, token, fact)


# ----------------------------------------------------------------------------- imports

# Import syntax is matched on a masked copy of the file: comments and every kind of string
# (docstrings, template literals, raw strings, regex literals, JSX text) blanked, their
# delimiters kept. A keyword counts only in executable code, and a specifier is a blank literal
# `"   "` whose text is read from the original at the same position. A literal counts only as
# the complete argument or clause: require("a" + b) or a template with ${…} names no module.
# Every import is located on the line holding its module name or specifier.
LIT = r"""(?P<{q}>["'`])[ ]*(?P={q})"""  # a masked string literal
JS_END = r"""[ \t]*(?=;|\n|\Z|(?:with|assert)\b)"""  # what may follow a from/import clause's specifier
JS_IMPORT = re.compile(
    r"(?<![\w$.])require\s*\(\s*(?P<r>" + LIT.format(q="q1") + r")\s*\)"
    r"|(?<![\w$.])import\s*\(\s*(?P<d>" + LIT.format(q="q2") + r")\s*[,)]"
    r"|(?<![\w$.])from\s*(?P<f>" + LIT.format(q="q3") + r")" + JS_END
    + r"|(?<![\w$.])import\s*(?P<i>" + LIT.format(q="q4") + r")" + JS_END
)
STATIC_GROUPS = ("f", "i")  # import/export declarations: only at the top level (depth 0)
PY_FROM = re.compile(r"^[ \t]*from[ \t]+(?:\\\n[ \t]*)?([A-Za-z_][\w.]*)[ \t]*(?:\\\n[ \t]*)?import\b", re.M)
PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+((?:[^\n;\\]|\\\n)+)", re.M)
PY_NAME = re.compile(r"[A-Za-z_][\w.]*")
RS_IMPORT = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use\s+(?:::)?([A-Za-z_]\w*)|extern\s+crate\s+([A-Za-z_]\w*))", re.M)
GO_LIT = r'(?:"[ ]*"|`[ ]*`)'
GO_IMPORT = re.compile(r"^[ \t]*import[ \t]*(?:\(([^)]*)\)|((?:[\w.]+[ \t]+)?" + GO_LIT + r")[ \t]*(?=;|\n|\Z))", re.M)
GO_SPEC = re.compile(r"[ \t]*(?:[\w.]+[ \t]+)?(" + GO_LIT + r")[ \t]*")  # one spec of an import block
RUST_BUILTIN = {"crate", "self", "super", "std", "core", "alloc"}
RS_MOD = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*[;{]", re.M)  # a module the file declares
# Without the language's syntax, at least string contents are masked.
PLAIN_STRINGS = loc.Syntax.from_spec({"quotes": [['"', '"'], ["'", "'"], ["`", "`"]]})

class Hit(tuple):
    """One import found: (import key, 1-based line of the module's name, token as written), the
    3-tuple Found has always held, carrying the statement it is part of (review 14): .first and
    .last, the lines the whole statement takes, and .ident, its text without comments or layout
    (what tells one statement from another: `from fastapi import (FastAPI,)` from
    `from fastapi import (APIRouter,)`; None: the module's line as written)."""

    def __new__(cls, key: str, line: int, token: str, first: int | None = None, last: int | None = None,
                ident: str | None = None) -> "Hit":
        self = super().__new__(cls, (key, line, token))
        self.first, self.last, self.ident = line if first is None else first, line if last is None else last, ident
        return self

    def moved(self, row: Callable[[int], int]) -> "Hit":
        """The same hit with its lines renumbered by `row`."""
        return Hit(self[0], row(self[1]), self[2], row(self.first), row(self.last), self.ident)

    @property
    def statement(self) -> tuple[int, int, str | None]:
        return self.first, self.last, self.ident


Found = list  # [Hit]: (import key, 1-based line, token as written), each with its statement


def _hit(h: tuple) -> tuple[int, int, str | None]:
    """A found import's statement: (first line, last line, identity)."""
    return h.statement if isinstance(h, Hit) else (h[1], h[1], None)


def _js_ident(segment: str) -> str:
    """A JavaScript statement's identity: its tokens, with what a formatter changes dropped:
    comments, layout, a trailing comma before a closing bracket, the final semicolon, and the
    quote style of a string (every literal written with double quotes)."""
    toks: list[str] = []
    for m in _JS_TOKEN.finditer(segment):
        if m.lastgroup in ("ws", "line", "block"):
            continue
        t = m.group()
        if m.lastgroup == "str":
            t = json.dumps(re.sub(r"\\(.)", r"\1", t[1:-1]))
        if t in ")]}" and toks and toks[-1] == ",":
            toks.pop()
        toks.append(t)
    while toks and toks[-1] == ";":
        toks.pop()
    return " ".join(toks)


# -- JavaScript / TypeScript lexer

JS_SPACE = re.compile(r"\s+")
JS_WORD = re.compile(r"(?:[^\W\d]|\$)(?:\w|\$|‌|‍)*")
JS_NUMBER = re.compile(r"\d[\w.]*|\.\d\w*")
JSX_NAME = re.compile(r"(?:[^\W\d]|\$)[\w$.:-]*")
TEMPLATE_STOP = re.compile(r"[`\\]|\$\{")
JSX_TEXT_STOP = re.compile(r"[{<]")
# After these words an expression starts, so `/` opens a regex literal and `<` a JSX element.
STATEMENT_HEADS = {"if", "while", "for", "with"}
EXPRESSION_KEYWORDS = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case",
                       "do", "else", "yield", "await", "extends", "default"}


REGEX_FOLLOWER = re.compile(r"[ \t]*(?:(?:in|instanceof|as|satisfies)\b|[^\w$'\"`\s]|\n|\Z)")


def _regex_end(text: str, i: int) -> int | None:
    """The end of a regex literal starting at text[i] == "/" (flags included), or None when it
    can't be one, so the `/` was a division (D20): the line ends first (a regex literal never
    spans lines), or what follows on the line couldn't follow a regex literal (an identifier, a
    number or a string: `of / 2; f(); 1 / 3` is two divisions)."""
    j, n, in_class = i + 1, len(text), False
    while j < n:
        c = text[j]
        if c == "\n":
            return None
        if c == "\\":
            j += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            j += 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            return j if REGEX_FOLLOWER.match(text, j) else None
        j += 1
    return None


def _string_end(text: str, i: int, quote: str) -> tuple[int, bool]:
    """(index after the closing quote, closed) for a '…' or "…" string starting at text[i]; an
    unterminated string ends at the line's end."""
    j, n = i + 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1, True
        if c == "\n":
            return j, False
        j += 1
    return n, False


def _jsx_start(text: str, i: int) -> bool:
    """`<` at text[i] in expression position opens a JSX element (not a TSX generic `<T,>`)."""
    if text.startswith("<>", i):
        return True
    m = JSX_NAME.match(text, i + 1)
    if not m:
        return False
    rest = text[m.end():m.end() + 40].lstrip()
    return not (rest.startswith(",") or re.match(r"extends\b", rest))


def js_mask(text: str, jsx: bool) -> tuple[str, list[tuple[int, int]]]:
    """A JavaScript/TypeScript file with comments, string and template contents, regex literals
    and JSX text blanked (offsets and lines kept; string delimiters kept), plus (offset, depth)
    marks: depth is 0 at the top level, and counts open brackets, template expressions and JSX.
    A regex literal is told from division by the previous significant token (an operand before
    `/` means division); `<` in expression position opens JSX when `jsx` (not in .ts files)."""
    out = list(text)
    n = len(text)
    frames: list[list] = [["code", []]]  # code frames carry their open brackets
    marks: list[tuple[int, int]] = [(0, 0)]
    expr = True  # an expression may start here (regex literal, JSX)
    after_dot = False
    word = ""  # the previous token, when it was a word
    i = 0

    def blank(a: int, b: int) -> None:
        if b > a:
            out[a:b] = _blank(text[a:b])

    def mark(at: int) -> None:
        depth = sum(len(f[1]) for f in frames if f[0] == "code") + len(frames) - 1
        if marks[-1][0] == at:
            marks[-1] = (at, depth)
        else:
            marks.append((at, depth))

    if text.startswith("#!"):  # a hashbang line
        end = text.find("\n")
        i = n if end == -1 else end
        blank(0, i)
    while i < n:
        f = frames[-1]
        kind = f[0]
        c = text[i]
        if kind == "code":
            if c.isspace():
                i = JS_SPACE.match(text, i).end()  # type: ignore[union-attr]
                continue
            if c == "/":
                nxt = text[i + 1:i + 2]
                if nxt == "/":
                    end = text.find("\n", i)
                    end = n if end == -1 else end
                    blank(i, end)
                    i = end
                    continue
                if nxt == "*":
                    end = text.find("*/", i + 2)
                    end = n if end == -1 else end + 2
                    blank(i, end)
                    i = end
                    continue
                if expr and (end := _regex_end(text, i)) is not None:
                    blank(i, end)
                    i, expr, after_dot, word = end, False, False, ""
                    continue
                i, expr, after_dot, word = i + 1, True, False, ""
                continue
            if c in "'\"":
                end, closed = _string_end(text, i, c)
                blank(i + 1, end - 1 if closed else end)
                i, expr, after_dot, word = end, False, False, ""
                continue
            if c == "`":
                frames.append(["tpl"])
                mark(i + 1)
                i += 1
                continue
            if (m := JS_WORD.match(text, i)):
                expr = m.group() in EXPRESSION_KEYWORDS and not after_dot
                word = "" if after_dot else m.group()
                after_dot = False
                i = m.end()
                continue
            if c.isdigit() or (c == "." and text[i + 1:i + 2].isdigit()):
                i = JS_NUMBER.match(text, i).end()  # type: ignore[union-attr]
                expr, after_dot, word = False, False, ""
                continue
            if c == "<" and jsx and expr and _jsx_start(text, i):
                frames.append(["tag"])
                mark(i)
                i += 1
                continue
            if c in "([{":
                # `if (…)`, `while (…)`, `for (…)`, `with (…)`: a statement follows its `)`
                f[1].append("K" if c == "(" and word in STATEMENT_HEADS else c)
                mark(i + 1)
                i, expr, after_dot, word = i + 1, True, False, ""
                continue
            if c in ")]}":
                if c == "}" and not f[1] and len(frames) > 1:
                    frames.pop()  # the end of a ${…} or a JSX {…}
                    mark(i)
                    i += 1
                    continue
                opened = f[1].pop() if f[1] else ""
                if opened:
                    mark(i)
                i, expr, after_dot, word = i + 1, c == "}" or opened == "K", False, ""
                continue
            if text.startswith("...", i):
                i, expr, after_dot = i + 3, True, False
                continue
            if c == "." or text.startswith("?.", i):
                i += 1 if c == "." else 2
                expr, after_dot = False, True
                continue
            if text.startswith("++", i) or text.startswith("--", i):
                i += 2  # postfix after an operand keeps it an operand; prefix keeps an expression
                continue
            i, expr, after_dot, word = i + 1, True, False, ""
        elif kind == "tpl":
            m = TEMPLATE_STOP.search(text, i)
            if m is None:
                blank(i, n)
                break
            blank(i, m.start())
            if m.group() == "\\":
                blank(m.start(), min(m.start() + 2, n))
                i = m.start() + 2
            elif m.group() == "`":
                frames.pop()
                mark(m.start())
                i, expr = m.end(), False
            else:
                frames.append(["code", []])
                mark(m.end())
                i, expr = m.end(), True
        elif kind == "tag":
            if c.isspace():
                i += 1
            elif c == "{":
                frames.append(["code", []])
                mark(i + 1)
                i, expr = i + 1, True
            elif c in "'\"":
                end = text.find(c, i + 1)
                end = n if end == -1 else end
                blank(i + 1, end)
                i = end + 1
            elif text.startswith("/>", i):
                frames.pop()
                mark(i + 2)
                i, expr = i + 2, False
            elif c == ">":
                frames[-1] = ["kids"]
                i += 1
            elif c == "<":
                frames.append(["tag"])
                i += 1
            else:
                i += 1
        elif kind == "kids":
            m = JSX_TEXT_STOP.search(text, i)
            if m is None:
                blank(i, n)
                break
            blank(i, m.start())
            i = m.start()
            if text[i] == "{":
                frames.append(["code", []])
                mark(i + 1)
                i, expr = i + 1, True
            elif text.startswith("</", i):
                frames.append(["close"])
                i += 2
            else:
                frames.append(["tag"])
                mark(i)
                i += 1
        else:  # "close": </name>
            end = text.find(">", i)
            i = n if end == -1 else end + 1
            frames.pop()
            if len(frames) > 1:
                frames.pop()  # the element's children
            mark(i)
            expr = False
    return "".join(out), marks


def _python_source(text: str) -> str:
    """The text Python's parser reads, with git's line numbering kept: CRLF becomes LF, and a lone
    CR (a newline to Python, not to git) becomes a space."""
    return text.replace("\r\n", "\n").replace("\r", " ")


def python_imports(text: str, local: "LocalModules | None" = None, path: str = "",
                   known: frozenset[str] = frozenset()) -> Found | None:
    """Imports in executable Python code, from the standard library's parser (D10): each module
    named by `import a.b` or `from a.b import c` (relative imports are the project's own code), and
    by a literal dynamic import whose callee is bound to the real function (D36, _dynamic_imports),
    on the line of its name, its token the module as written. An import `local` resolves inside
    the project (D37), from the file at repo path `path`, is no evidence (`known`: the taxonomy's
    third-party modules, which a namespace folder never makes local, D45); a repo-local importlib
    or builtins shadows the standard library's for dynamic imports. None when the file doesn't
    parse (Python 2, a syntax error, nesting deeper than the parser follows)."""
    src = _python_source(text)
    is_local = (lambda m, names=(): local.python(path, m, names, known)) if local is not None else None
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        return None
    found: list[tuple[int, int, str, tuple[str, ...], ast.AST]] = []
    froms: list[ast.ImportFrom] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(a.lineno, a.col_offset, a.name, (), node) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            froms.append(node)
    if "__import__" in src or "importlib" in src:  # otherwise nothing can be bound to either
        try:
            found += [(arg.lineno, arg.col_offset + 1, mod, (), arg) for arg, mod in _dynamic_imports(tree, is_local)]
        except RecursionError:
            pass  # nested deeper than the scope pass follows: its dynamic imports aren't evidence
    if froms:
        where = _module_positions(src)
        for node in froms:
            line, col = where.get((node.lineno, node.col_offset), (node.lineno, node.col_offset))
            found.append((line, col, node.module, tuple(a.name for a in node.names if a.name != "*"), node))  # type: ignore[arg-type]
    out: Found = []
    for line, _col, mod, names, node in sorted(found, key=lambda f: f[:4]):
        if is_local is not None and is_local(mod, names):
            continue
        # the statement (a dynamic import: its argument), as Python reads it: layout and comments
        # don't make another statement
        first, last = node.lineno, getattr(node, "end_lineno", None) or node.lineno
        ident = ast.unparse(node) if isinstance(node, (ast.Import, ast.ImportFrom)) else None
        out += [Hit(mod, line, mod, first, last, ident), Hit(mod.split(".")[0], line, mod, first, last, ident)]
    return out


# -- Python bindings (D36): which function a dynamic import's callee is bound to

_UNKNOWN = ("unknown",)
_CYCLE = ("cycle",)  # a binding that refers back to the name being resolved: adds no value
IMPORT_MODULE = ("func", "import_module")
DUNDER_IMPORT = ("func", "__import__")
# importlib.__all__ (what `from importlib import *` binds that matters here)
_IMPORTLIB_STAR = {"import_module", "__import__"}


class _Scope:
    """One Python scope: module, function (def, lambda), class or comprehension. binds maps a name
    to every binding of it in this scope: ("module", dotted) for an imported module object,
    ("attr", module, name) for a from-import, ("expr", node, scope) for `name = expr` (and walrus),
    or _UNKNOWN (def, class, a parameter, for, with, except, del, unpacking, a pattern…)."""
    __slots__ = ("kind", "parent", "binds", "globals", "nonlocals", "star")

    def __init__(self, kind: str, parent: "_Scope | None"):
        self.kind, self.parent = kind, parent
        self.binds: dict[str, list[tuple]] = {}
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()
        self.star: list[str | None] = []  # modules of `from m import *` (None: relative)


class _Binder:
    """A scope pass over a module (D36): every binding, each scope's global and nonlocal names, and
    every call with the scope its callee is evaluated in. Decorators, defaults, annotations, class
    bases and a comprehension's first iterable are evaluated in the enclosing scope, as Python does."""

    def __init__(self, tree: ast.Module, shadowed: Callable[[str], bool] | None = None):
        self.shadowed = shadowed or (lambda m: False)  # a module name the project's own code shadows
        self.module = _Scope("module", None)
        self.scopes = [self.module]
        self.calls: list[tuple[ast.Call, _Scope]] = []
        self.body(self.module, tree.body)
        self._redirect()

    def new(self, kind: str, parent: _Scope) -> _Scope:
        s = _Scope(kind, parent)
        self.scopes.append(s)
        return s

    @staticmethod
    def bind(scope: _Scope, name: str, value: tuple) -> None:
        scope.binds.setdefault(name, []).append(value)

    def target(self, scope: _Scope, node: ast.AST, value: tuple = _UNKNOWN) -> None:
        if isinstance(node, ast.Name):
            self.bind(scope, node.id, value)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for elt in node.elts:
                self.target(scope, elt)
        elif isinstance(node, ast.Starred):
            self.target(scope, node.value)
        else:  # an attribute or a subscript: its parts are read
            self.visit(scope, node)

    def params(self, scope: _Scope, args: ast.arguments) -> None:
        for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
            if a is not None:
                self.bind(scope, a.arg, _UNKNOWN)

    def signature(self, scope: _Scope, args: ast.arguments, annotations: bool) -> None:
        """Defaults (and annotations) of a def or lambda, read in the enclosing scope."""
        for d in (*args.defaults, *[d for d in args.kw_defaults if d is not None]):
            self.visit(scope, d)
        if annotations:
            for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
                if a is not None and a.annotation is not None:
                    self.visit(scope, a.annotation)

    def body(self, scope: _Scope, stmts: list[ast.stmt]) -> None:
        for s in stmts:
            self.visit(scope, s)

    def pattern(self, scope: _Scope, p: ast.AST) -> None:
        for node in ast.walk(p):
            if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                self.bind(scope, node.name, _UNKNOWN)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                self.bind(scope, node.rest, _UNKNOWN)
            elif isinstance(node, ast.MatchValue):
                self.visit(scope, node.value)
            elif isinstance(node, ast.MatchClass):
                self.visit(scope, node.cls)

    def visit(self, scope: _Scope, node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                self.visit(scope, d)
            self.signature(scope, node.args, True)
            if node.returns is not None:
                self.visit(scope, node.returns)
            self.bind(scope, node.name, _UNKNOWN)
            inner = self.new("function", scope)
            self.params(inner, node.args)
            self.body(inner, node.body)
        elif isinstance(node, ast.ClassDef):
            for e in (*node.decorator_list, *node.bases, *[k.value for k in node.keywords]):
                self.visit(scope, e)
            self.bind(scope, node.name, _UNKNOWN)
            self.body(self.new("class", scope), node.body)
        elif isinstance(node, ast.Lambda):
            self.signature(scope, node.args, False)
            inner = self.new("function", scope)
            self.params(inner, node.args)
            self.visit(inner, node.body)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            gens = node.generators
            self.visit(scope, gens[0].iter)
            inner = self.new("comprehension", scope)
            for k, g in enumerate(gens):
                if k:
                    self.visit(inner, g.iter)
                self.target(inner, g.target)
                for cond in g.ifs:
                    self.visit(inner, cond)
            for e in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)):
                self.visit(inner, e)
        elif isinstance(node, ast.NamedExpr):
            self.visit(scope, node.value)
            owner = scope
            while owner.kind == "comprehension" and owner.parent is not None:
                owner = owner.parent  # a walrus binds in the enclosing non-comprehension scope
            self.bind(owner, node.target.id, ("expr", node.value, scope))
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    self.bind(scope, a.asname, ("module", a.name))
                else:
                    top = a.name.split(".")[0]
                    self.bind(scope, top, ("module", top))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module if node.level == 0 else None
            for a in node.names:
                if a.name == "*":
                    scope.star.append(mod)
                else:
                    self.bind(scope, a.asname or a.name, ("attr", mod, a.name) if mod else _UNKNOWN)
        elif isinstance(node, ast.Global):
            scope.globals.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            scope.nonlocals.update(node.names)
        elif isinstance(node, ast.Assign):
            self.visit(scope, node.value)
            for t in node.targets:
                self.target(scope, t, ("expr", node.value, scope))
        elif isinstance(node, ast.AnnAssign):
            self.visit(scope, node.annotation)
            if node.value is not None:
                self.visit(scope, node.value)
            self.target(scope, node.target, ("expr", node.value, scope) if node.value is not None else _UNKNOWN)
        elif isinstance(node, ast.AugAssign):
            self.visit(scope, node.value)
            self.target(scope, node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.visit(scope, node.iter)
            self.target(scope, node.target)
            self.body(scope, node.body)
            self.body(scope, node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self.visit(scope, item.context_expr)
                if item.optional_vars is not None:
                    self.target(scope, item.optional_vars)
            self.body(scope, node.body)
        elif isinstance(node, ast.ExceptHandler):
            if node.type is not None:
                self.visit(scope, node.type)
            if node.name:
                self.bind(scope, node.name, _UNKNOWN)
            self.body(scope, node.body)
        elif isinstance(node, ast.Delete):
            for t in node.targets:
                self.target(scope, t)  # `del name` makes the name local to the scope
        elif isinstance(node, ast.match_case):
            self.pattern(scope, node.pattern)
            if node.guard is not None:
                self.visit(scope, node.guard)
            self.body(scope, node.body)
        elif isinstance(node, getattr(ast, "TypeAlias", ())):
            self.bind(scope, node.name.id, _UNKNOWN)
        else:
            if isinstance(node, ast.Call):
                self.calls.append((node, scope))
            for child in ast.iter_child_nodes(node):
                self.visit(scope, child)

    def _redirect(self) -> None:
        """Bindings of a name declared global go to the module scope, of one declared nonlocal to
        the enclosing function scope that holds it (innermost scopes first, so chains resolve)."""
        for s in reversed(self.scopes):
            for name in list(s.binds):
                if name in s.globals:
                    self.module.binds.setdefault(name, []).extend(s.binds.pop(name))
                elif name in s.nonlocals:
                    vals = s.binds.pop(name)
                    p = s.parent
                    while p is not None and p.kind != "module":
                        if p.kind == "function" and (name in p.globals or name in p.binds or name in p.nonlocals):
                            dest = self.module if name in p.globals else p
                            dest.binds.setdefault(name, []).extend(vals)
                            break
                        p = p.parent

    def lookup(self, scope: _Scope, name: str, seen: frozenset) -> tuple:
        """What `name`, read in `scope`, is bound to: a value every binding agrees on, else _UNKNOWN."""
        s, first = scope, True
        while s is not None:
            if s.kind == "module":
                vals = list(s.binds.get(name, []))
                for mod in s.star:
                    if mod == "importlib" and name in _IMPORTLIB_STAR:
                        vals.append(("attr", "importlib", name))
                    elif not name.startswith("_"):
                        vals.append(_UNKNOWN)  # any other star import may bind it
                if not vals:
                    return DUNDER_IMPORT if name == "__import__" else _UNKNOWN  # a builtin, or unbound
                return self.merge(s, name, vals, seen)
            if name in s.globals:
                s = self.module
                continue
            if s.kind == "class":
                if first and name in s.binds:  # a class body resolves its own names (D45)
                    return self.merge(s, name, s.binds[name], seen)
            elif name in s.binds:
                return self.merge(s, name, s.binds[name], seen)
            s, first = s.parent, False
        return _UNKNOWN

    def merge(self, scope: _Scope, name: str, vals: list[tuple], seen: frozenset) -> tuple:
        key = (id(scope), name)
        if key in seen:
            return _CYCLE  # `importlib = importlib` adds nothing; `a = b; b = a` alone is unknown
        seen = seen | {key}
        out = {self.value(v, seen) for v in vals} - {_CYCLE}
        if not out:
            return _UNKNOWN if not seen - {key} else _CYCLE
        return out.pop() if len(out) == 1 else _UNKNOWN

    def value(self, binding: tuple, seen: frozenset) -> tuple:
        kind = binding[0]
        if kind == "module":
            return _UNKNOWN if self.shadowed(binding[1].split(".")[0]) else binding
        if kind == "attr":
            if self.shadowed(binding[1].split(".")[0]):
                return _UNKNOWN  # from a repo-local importlib (D45)
            return self.attribute(("module", binding[1]), binding[2])
        if kind == "expr":
            return self.evaluate(binding[1], binding[2], seen)
        return _UNKNOWN

    @staticmethod
    def attribute(base: tuple, attr: str) -> tuple:
        if base[0] != "module":
            return _UNKNOWN
        if base[1] == "importlib" and attr == "import_module":
            return IMPORT_MODULE
        if base[1] in ("importlib", "builtins") and attr == "__import__":
            return DUNDER_IMPORT
        return ("module", f"{base[1]}.{attr}")

    def evaluate(self, node: ast.AST, scope: _Scope, seen: frozenset = frozenset()) -> tuple:
        if isinstance(node, ast.Name):
            return self.lookup(scope, node.id, seen)
        if isinstance(node, ast.Attribute):
            return self.attribute(self.evaluate(node.value, scope, seen), node.attr)
        return _UNKNOWN


MODULE_NAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")


def _argument(call: ast.Call, position: int, keyword: str) -> ast.AST | None:
    if len(call.args) > position:
        return call.args[position]
    return next((k.value for k in call.keywords if k.arg == keyword), None)


def _dynamic_imports(tree: ast.Module, is_local: Callable[[str], bool] | None = None) -> list[tuple[ast.AST, str]]:
    """(argument node, module) for each call whose callee is bound to the real importlib.import_module
    or the builtin __import__ (D36: through `import importlib [as x]`, `from importlib import
    import_module [as y]`, importlib.__import__, builtins.__import__, or a plain alias of one of
    them), with a string-literal module name. A relative name, a non-zero __import__ level, or a
    callee shadowed or bound to anything else in its scope is no evidence, and so is one reached
    through a repo-local importlib or builtins module (`is_local`, D45)."""
    binder = _Binder(tree, is_local)
    out: list[tuple[ast.AST, str]] = []
    for call, scope in binder.calls:
        f = call.func
        if not (isinstance(f, ast.Name) or (isinstance(f, ast.Attribute) and f.attr in ("import_module", "__import__"))):
            continue  # only a name (maybe an alias) or `<module>.import_module` can be bound to one
        target = binder.evaluate(call.func, scope)
        if target not in (IMPORT_MODULE, DUNDER_IMPORT):
            continue
        arg = _argument(call, 0, "name")
        if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str) and MODULE_NAME.fullmatch(arg.value)):
            continue  # a computed or relative name
        if target == DUNDER_IMPORT:
            level = _argument(call, 4, "level")
            if level is not None and not (isinstance(level, ast.Constant) and level.value == 0):
                continue  # a relative __import__ (or one whose level isn't known)
        out.append((arg, arg.value))
    return out


def _python_lines(text: str) -> tuple[str, list[int]]:
    """The text Python reads, every line ending a "\n" (a lone CR ends a line for Python, but not
    for git), and for each of its lines the git line it is on (1-based)."""
    src = text.replace("\r\n", "\n")
    rows, line = [1], 1
    for ch in src:
        if ch == "\n":
            line += 1
            rows.append(line)
        elif ch == "\r":
            rows.append(line)
    return src.replace("\r", "\n"), rows


def _module_positions(src: str) -> dict[tuple[int, int], tuple[int, int]]:
    """For each `from` keyword's position, where its module name starts (it may be on a
    continuation line: `from \\` newline `fastapi import x`)."""
    out: dict[tuple[int, int], tuple[int, int]] = {}
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (tokenize.TokenError, SyntaxError, ValueError, RecursionError, MemoryError):
        return out
    skip = {tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT}
    for k, t in enumerate(toks):
        if t.type == tokenize.NAME and t.string == "from":
            j = k + 1
            while j < len(toks) and toks[j].type in skip:
                j += 1
            if j < len(toks) and toks[j].type == tokenize.NAME:
                out[t.start] = toks[j].start
    return out


def _from_names(masked: str, at: int) -> tuple[str, ...]:
    """The names a masked `from m import …` imports, read from just after `import`: a parenthesised
    list (lines may break) or the rest of the logical line (backslash continuations followed)."""
    rest = masked[at:]
    stripped = rest.lstrip(" \t")
    if stripped.startswith("("):
        end = stripped.find(")")
        body = stripped[1:] if end == -1 else stripped[1:end]
    else:
        m = re.match(r"(?:[^\n\\;]|\\\n)*", rest)
        body = m.group() if m else ""
    names = []
    for part in body.replace("\\\n", " ").split(","):
        if (n := re.match(r"\s*([A-Za-z_]\w*)", part)):
            names.append(n.group(1))
    return tuple(names)


def _masked_imports(lang: str, text: str, syntax: loc.Syntax | None, local: "LocalModules | None" = None,
                    path: str = "", known: frozenset[str] = frozenset()) -> Found:
    """Imports on a masked copy of the file (comments and strings blanked by the language's
    syntax): Python's fallback when the file doesn't parse, Rust and Go. An import `local`
    resolves inside the project (D37) is skipped, and so is a Rust `use` of a module the file
    declares itself (`mod config;` then `use config::X`)."""
    original = "\n".join(ln.rstrip("\r") for ln in loc.split_lines(text))
    masked = "\n".join(loc.masked_lines(text, syntax or PLAIN_STRINGS, keep_strings=False))
    starts = [0] + [i + 1 for i, ch in enumerate(masked) if ch == "\n"]

    def line(pos: int) -> int:
        return bisect.bisect_right(starts, pos)

    def spec(start: int, end: int) -> str:
        return original[start + 1:end - 1]  # the literal's text, read where the mask has blanks

    kept: list[str] = []

    def hit(mod: str, n: int, token: str, last: int | None = None) -> Hit:
        """The import on line n (its statement through line `last`), told apart by its lines
        without comments or layout."""
        if not kept:
            kept.extend(loc.masked_lines(text, syntax or PLAIN_STRINGS, keep_strings=True))
        last = n if last is None else last
        ident = " ".join(" ".join(kept[k - 1] for k in range(n, last + 1) if 0 < k <= len(kept)).split())
        return Hit(mod, n, token, n, last, ident or None)

    out: Found = []
    if lang == "python":
        hits: list[tuple[int, str, tuple[str, ...], int]] = []
        for m in PY_FROM.finditer(masked):
            rest = masked[m.end():]
            close = rest.find(")") if rest.lstrip(" \t").startswith("(") else -1
            end = m.end() + close if close != -1 else m.end()  # a parenthesised list: to its ")"
            hits.append((m.start(1), m.group(1), _from_names(masked, m.end()), line(end)))
        for m in PY_IMPORT.finditer(masked):  # import a.b as c, \ d
            at = m.start(1)
            for part in m.group(1).split(","):
                if (name := PY_NAME.search(part)):
                    hits.append((at + name.start(), name.group(), (), line(m.end(1))))
                at += len(part) + 1
        for pos, mod, names, last in sorted(hits):  # the same locality rule as the ast path (D45 parity)
            if local is None or not local.python(path, mod, names, known):
                n = line(pos)
                out += [hit(mod, n, mod, max(n, last)), hit(mod.split(".")[0], n, mod, max(n, last))]
    elif lang == "rust":
        own = set(RS_MOD.findall(masked))
        for m in RS_IMPORT.finditer(masked):
            g = 1 if m.group(1) else 2
            if not (mod := m.group(g)) or mod in RUST_BUILTIN or (g == 1 and mod in own):
                continue
            if local is None or not local.rust(path, mod):
                out.append(hit(mod, line(m.start(g)), mod))
    elif lang == "go":
        for m in GO_IMPORT.finditer(masked):
            if m.group(2) is not None:
                specs = [(m.start(2), m.group(2))]
            else:  # an import block: one spec per line (or ;), each `[alias] "path"` and nothing else
                specs, at = [], m.start(1)
                for piece in re.split(r"([;\n])", m.group(1)):
                    if piece not in (";", "\n"):
                        specs.append((at, piece))
                    at += len(piece)
            for at, piece in specs:
                s = GO_SPEC.fullmatch(piece) if m.group(2) is None else re.search(GO_LIT, piece)
                if s is None:
                    continue
                start = at + s.start(1 if m.group(2) is None else 0)
                end = at + s.end(1 if m.group(2) is None else 0)
                if (mod := spec(start, end)) and mod == mod.strip() and (local is None or not local.go(path, mod)):
                    out.append(hit(mod, line(start), mod))
    return out


JS_KEYWORD = re.compile(r"(?<![\w$.])(?:import|export)\b")
JS_OWN_REQUIRE = re.compile(r"(?<![\w$.])(?:function\s*\*?\s*|(?:const|let|var|class)\s+)require\b")
JS_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|\r?\n|(.))", re.S)


def _js_unescape(text: str) -> str:
    """A JavaScript string literal's value from its text between the quotes (its escapes:
    \\u{…}, \\uXXXX, \\xXX, a line continuation, any other escaped character as itself)."""
    if "\\" not in text:
        return text
    simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}

    def one(m: re.Match) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            try:
                return chr(int(code, 16))
            except (ValueError, OverflowError):
                return ""
        ch = m.group(4)
        return "" if ch is None else simple.get(ch, ch)
    return JS_ESCAPE.sub(one, text)
# What a require()/import() call's statement starts with, read backwards from the call on the masked
# text: a declaration of what it binds (`const {a, b} =`, `let x = await`), or TypeScript's
# `import x = require(…)`.
JS_BINDING = re.compile(r"(?:(?<![\w$.])(?:const|let|var)\s+(?:\{[^{}]*\}|\[[^\[\]]*\]|[\w$]+)"
                        r"|(?<![\w$.])(?:export\s+)?import\s+(?:type\s+)?[\w$]+)\s*=\s*(?:await\s+)?\Z")
TS_REFERENCE = re.compile(r"""^\s*///\s*<reference\s+path\s*=\s*(?:'([^']*)'|"([^"]*)")""")


class JsStatement(NamedTuple):
    """One module specifier a JavaScript or TypeScript file names (js_statements)."""
    spec: str  # as written, relative ones included
    line: int  # the specifier's line
    first: int  # the lines the whole statement takes
    last: int
    ident: str  # its tokens, comments and layout dropped


def js_statements(text: str, jsx: bool) -> tuple[list[JsStatement], list[str]]:
    """(every require(…), import(…) and top-level import/export … from of a JavaScript or
    TypeScript file, its `/// <reference path>` paths), read on js_mask's view: what a template
    literal, regular expression, comment or string holds never counts; a specifier must be a
    plain literal (a template without substitutions is one, `import("x" + y)` isn't). The one scanner behind both
    the import evidence (js_imports) and the files a TypeScript program pulls in (LocalModules)."""
    original = "\n".join(ln.rstrip("\r") for ln in loc.split_lines(text))
    masked, marks = js_mask(original, jsx=jsx)
    starts = [0] + [i + 1 for i, ch in enumerate(masked) if ch == "\n"]
    positions = [p for p, _ in marks]
    keywords = [k.start() for k in JS_KEYWORD.finditer(masked)]

    def line(pos: int) -> int:
        return bisect.bisect_right(starts, pos)

    out: list[JsStatement] = []
    own_require = bool(JS_OWN_REQUIRE.search(masked))  # the file's own `require`, not the module loader's
    for m in JS_IMPORT.finditer(masked):
        g = next(k for k in ("r", "d", "f", "i") if m.group(k) is not None)
        if g in STATIC_GROUPS and marks[bisect.bisect_right(positions, m.start()) - 1][1] != 0:
            continue  # an import declaration only exists at the top level
        if g == "r" and own_require:
            continue
        mod = _js_unescape(original[m.start(g) + 1:m.end(g) - 1])
        if not mod or "${" in mod or not mod.strip() or mod != mod.strip():
            continue
        if g == "f":  # import … from / export … from: the statement starts at its keyword
            k = bisect.bisect_left(keywords, m.start()) - 1
            a, b = (keywords[k] if k >= 0 else m.start()), m.end()
        elif g == "i":
            a, b = m.start(), m.end()
        else:  # a call: from the declaration it binds (`const {\n a,\n} = require("x")`), else
            # the start of its line, to the end of its last line
            bound = JS_BINDING.search(masked, max(0, m.start() - 2000), m.start())
            a = bound.start() if bound else starts[line(m.start()) - 1]
            b = (masked.find("\n", m.end()) + 1 or len(masked) + 1) - 1
        out.append(JsStatement(mod, line(m.start(g)), line(a), line(max(a, b - 1)), _js_ident(original[a:b])))
    refs: list[str] = []
    in_block = False
    for raw, code in zip(original.split("\n"), masked.split("\n")):
        if code.strip():
            break  # references count only at the head of the file
        if in_block:  # a block comment's text, a `///` line in it included
            in_block = "*/" not in raw
            continue
        if (r := TS_REFERENCE.match(raw)):
            refs.append(r.group(1) if r.group(1) is not None else r.group(2))
        elif "/*" in raw:
            in_block = "*/" not in raw[raw.index("/*") + 2:]
    return out, refs


def js_imports(lang: str, text: str, local: "LocalModules | None" = None, path: str = "") -> Found:
    """The third-party modules of js_statements: a relative, absolute or package-internal `#x`
    specifier, and one `local` resolves inside the project (D37) from the file at repo path
    `path`, name none."""
    out: Found = []
    for st in js_statements(text, jsx=lang != "typescript")[0]:
        mod = st.spec
        if mod.startswith((".", "/", "#")):
            continue
        if local is not None and local.javascript(path, mod):
            continue
        key = mod.removeprefix("node:")
        parts = key.split("/")
        root = "/".join(parts[:2]) if key.startswith("@") else parts[0]
        out += [Hit(key, st.line, mod, st.first, st.last, st.ident), Hit(root, st.line, mod, st.first, st.last, st.ident)]
    return out


def source_imports(lang: str, text: str, syntax: loc.Syntax | None = None, *, local: "LocalModules | None" = None,
                   path: str = "", known: frozenset[str] = frozenset()) -> tuple[Found, bool]:
    """(imports, complete) for one source file in `lang`. complete is False only for a Python
    file that doesn't parse and where the fallback lexer found no import: no conclusion.
    `local` (D37) drops imports that resolve inside the project, for the file at repo path `path`."""
    text = strip_bom(text)
    if lang == "python":
        src, rows = _python_lines(text)
        found = python_imports(src, local, path, known)
        complete = True
        if found is None:
            found = _masked_imports(lang, src, syntax, local, path, known)
            complete = bool(found)
        row = lambda n: rows[n - 1] if 0 < n <= len(rows) else n  # noqa: E731
        return [h.moved(row) if isinstance(h, Hit) else (h[0], row(h[1]), h[2]) for h in found], complete
    if lang in JS_LANGS:
        return js_imports(lang, text, local, path), True
    if lang in ("rust", "go"):
        return _masked_imports(lang, text, syntax, local, path), True
    return [], True


def module_imports(lang: str, text: str, syntax: loc.Syntax | None = None) -> list[tuple[str, int]]:
    """(import key, 1-based line) pairs: each import's full module and its root module, on the
    line holding the module's name or specifier. Only imports in executable code count."""
    return [(k, n) for k, n, _ in source_imports(lang, text, syntax)[0]]


def module_keys(lang: str, text: str) -> set[str]:
    """Candidate import keys (root module and full module) for a source file."""
    return {k for k, _ in module_imports(lang, text)}


# -- components (D11)

SCRIPT_CLOSE = re.compile(r"</script\s*>", re.I)
STYLE_CLOSE = re.compile(r"</style\s*>", re.I)
HTML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
FENCE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
SCRIPT_LANGS = {"ts": "typescript", "typescript": "typescript", "tsx": "tsx", "js": "javascript", "jsx": "javascript",
                "javascript": "javascript"}


NOT_CODE_TYPES = re.compile(r"(?i)(application|text)/(ld\+json|json|x-template|template|html|x-handlebars\S*)|importmap")
VOID_ELEMENTS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
                 "track", "wbr"}
TAG_START = re.compile(r"<(/?)([A-Za-z][\w:.-]*)")


def _script_lang(attrs: str, default: str) -> str | None:
    """The JS language of a <script> block from its attributes: None for one that holds no code
    of its own (an external src=, JSON-LD, a template), "" for code in a language we don't read
    (lang="coffee", type="text/coffeescript"): an incomplete check."""
    if re.search(r"\bsrc\s*=", attrs, re.I):
        return None
    t = re.search(r"\btype\s*=\s*[\"']?([^\"'\s>]+)", attrs, re.I)
    if t and t.group(1).lower() not in ("module", "text/javascript", "application/javascript", "text/typescript", "ts"):
        return None if NOT_CODE_TYPES.match(t.group(1)) else ""
    lang = re.search(r"\blang\s*=\s*[\"']?([\w-]+)", attrs, re.I)
    return SCRIPT_LANGS.get(lang.group(1).lower(), "") if lang else default


def _tag_end(html: str, i: int) -> int | None:
    """The index after the `>` closing a tag whose attributes start at i (quoted values skipped)."""
    n = len(html)
    while i < n:
        c = html[i]
        if c in "\"'":
            end = html.find(c, i + 1)
            if end == -1:
                return None
            i = end + 1
        elif c == ">":
            return i + 1
        else:
            i += 1
    return None


def _script_blocks(html: str, top_only: bool, start: int = 0) -> tuple[list[tuple[str, int, int]], bool]:
    """(attributes, content start, content end) of each <script> element, read tag by tag (an
    attribute value holding "<script>" is no tag). top_only: only those at the top level, as Vue
    and Svelte read them (a <script> in a template or <svelte:head> is page markup). False when
    a script or tag is left open."""
    out: list[tuple[str, int, int]] = []
    stack: list[str] = []
    pos = start
    while (m := TAG_START.search(html, pos)):
        closing, name = m.group(1), m.group(2).lower()
        end = _tag_end(html, m.end())
        if end is None:
            return out, False
        if closing:
            if name in stack:  # close it and any element left open inside it (<li>, <p>)
                del stack[len(stack) - 1 - stack[::-1].index(name):]
            pos = end
            continue
        attrs = html[m.end():end - 1]
        if name in ("script", "style"):
            close = (SCRIPT_CLOSE if name == "script" else STYLE_CLOSE).search(html, end)
            if close is None:
                return out, False
            if name == "script" and (not stack or not top_only):
                out.append((attrs, end, close.start()))
            pos = close.end()
            continue
        if name not in VOID_ELEMENTS and not attrs.rstrip().endswith("/"):
            stack.append(name)
        pos = end
    return out, True


def component_scripts(lang: str, text: str) -> tuple[list[tuple[str, str]], bool]:
    """([(JS language, text)], ok) for a Vue, Svelte or Astro component or an MDX document: each
    script region (a <script> block, Astro's --- frontmatter, MDX's top-level import/export
    blocks outside code fences) as a copy of the whole file with everything else blanked, so
    lines stay the file's. ok is False when a region can't be delimited (an unclosed <script> or
    frontmatter)."""
    regions: list[tuple[str, int, int]] = []
    ok = True
    if lang == "mdx":
        fence: str | None = None
        lines = text.split("\n")
        offsets, at = [], 0
        for ln in lines:
            offsets.append(at)
            at += len(ln) + 1
        k = 0
        while k < len(lines):
            ln = lines[k]
            if (m := FENCE.match(ln)):
                if fence is None:
                    fence = m.group(1)
                elif m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                    fence = None
            elif fence is None and re.match(r"(import|export)\b", ln):
                start = offsets[k]
                while k + 1 < len(lines) and lines[k + 1].strip():
                    k += 1
                regions.append(("javascript", start, offsets[k] + len(lines[k])))
            k += 1
    else:
        html = HTML_COMMENT.sub(lambda m: _blank(m.group()), text)
        pos, default = 0, "typescript" if lang == "astro" else "javascript"
        if lang == "astro" and (m := re.match(r"\A\s*---[ \t]*\r?\n", text)):
            end = re.compile(r"^---[ \t]*\r?$", re.M).search(text, m.end())
            if end is None:
                return [], False
            regions.append(("typescript", m.end(), end.start()))
            pos = end.end()
        blocks, ok = _script_blocks(html, lang != "astro", pos)
        for attrs, a, b in blocks:
            sl = _script_lang(attrs, default)
            if sl == "":
                ok = False  # code in a language we don't read: no conclusion from this file
            elif sl is not None:
                regions.append((sl, a, b))
    return [(sl, _blank(text[:a]) + text[a:b] + _blank(text[b:])) for sl, a, b in regions], ok


# ----------------------------------------------------------------------------- the project's own modules (D37)

PY_PROJECT_FILES = ("pyproject.toml", "setup.cfg", "setup.py")
CONFIG_NAMES = {*PY_PROJECT_FILES, "Pipfile", "pytest.ini", "tox.ini", "package.json", "pnpm-workspace.yaml", "go.mod",
                "go.work", "Cargo.toml", ".gitattributes"}
JS_CONFIG_FILE = re.compile(r"(tsconfig|jsconfig)(\.[\w.-]+)?\.json")
TS_EXTS = (".ts", ".tsx", ".d.ts", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".d.mts", ".d.cts")  # what TypeScript tries (D48)
# A JavaScript extension TypeScript replaces by its TypeScript sources first (checked with tsc
# --traceResolution under bundler and nodenext): "./local.js" resolves to local.ts.
TS_SUBSTITUTE = {".js": (".ts", ".tsx", ".d.ts"), ".jsx": (".tsx", ".d.ts"), ".mjs": (".mts", ".d.mts"),
                 ".cjs": (".cts", ".d.cts")}
RESOLVABLE_EXTS = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")  # context_key: their presence
MAX_CONFIG_BYTES = 1024 * 1024
GLOB = ":(glob)"


def _norm_dir(path: str) -> str | None:
    """A repo-relative folder, normalised ("" = the root); None when it leaves the repository."""
    n = posixpath.normpath(path) if path else "."
    if n == ".":
        return ""
    if n == ".." or n.startswith(("../", "/")):
        return None
    return n


def _join(base: str, rel: str) -> str | None:
    return _norm_dir(posixpath.join(base, rel.replace("\\", "/")))


def _ts_match(pattern: str, spec: str) -> str | None:
    """What a compilerOptions.paths pattern ("@/*", "app/*", "exact") captures from a specifier
    ("" for an exact match), or None when it doesn't match."""
    if "*" not in pattern:
        return "" if spec == pattern else None
    pre, _, suf = pattern.partition("*")
    if len(spec) >= len(pre) + len(suf) and spec.startswith(pre) and spec.endswith(suf):
        return spec[len(pre):len(spec) - len(suf)]
    return None


def _under(path: str, scope: str) -> bool:
    """`path` is in folder `scope` ("" = the whole repository)."""
    return not scope or path.startswith(scope + "/")


def _segment_rx(segment: str, dot: bool = True) -> str:
    """One path segment of a workspace glob as a regex: `*` and `?` never cross "/", `[...]` a
    class (`[!x]` negated); with dot False, a wildcard never matches a leading "." (npm's and
    pnpm's globs skip hidden folders unless the pattern names the dot)."""
    rx, i, n = [] if dot or segment.startswith(".") else ["(?!\\.)"], 0, len(segment)
    while i < n:
        ch = segment[i]
        if ch == "*":
            rx.append("[^/]*")
        elif ch == "?":
            rx.append("[^/]")
        elif ch == "[" and (j := segment.find("]", i + 2)) != -1:
            body = segment[i + 1:j]
            rx.append("[" + ("^" + re.escape(body[1:]) if body[:1] in "!^" else re.escape(body)).replace("\\-", "-") + "]")
            i = j
        else:
            rx.append(re.escape(ch))
        i += 1
    return "".join(rx)


def _braces(pattern: str) -> list[str]:
    """A glob's `{a,b}` alternatives expanded (nested ones too), as npm's and pnpm's globs do."""
    m = re.search(r"\{([^{}]*,[^{}]*)\}", pattern)
    if m is None:
        return [pattern]
    return [x for alt in m.group(1).split(",") for x in _braces(pattern[:m.start()] + alt + pattern[m.end():])]


def glob_match(rel: str, pattern: str, dot: bool = True) -> bool:
    """Whether the folder `rel` matches a workspace member glob as npm, pnpm, Cargo and uv read
    it: segment by segment, `*`/`?` within one folder name, `**` any number of folders (none
    included), `{a,b}` alternatives. `packages/*` names direct children only. With dot False
    (npm, pnpm), wildcards skip hidden folders."""
    alternatives = _braces(pattern)
    if len(alternatives) > 1:
        return any(glob_match(rel, alt, dot) for alt in alternatives)
    parts = [p for p in pattern.split("/") if p not in ("", ".")]
    segs = [s for s in rel.split("/") if s]

    def match(i: int, j: int) -> bool:
        if i == len(parts):
            return j == len(segs)
        if parts[i] == "**":
            return any(match(i + 1, k) for k in range(j, len(segs) + 1)
                       if dot or not any(s.startswith(".") for s in segs[j:k]))
        return j < len(segs) and re.fullmatch(_segment_rx(parts[i], dot), segs[j]) is not None and match(i + 1, j + 1)
    return match(0, 0)


class WorkspaceRules(NamedTuple):
    """How a package manager reads its workspace member patterns (checked against npm, pnpm,
    Cargo and uv): `ordered` patterns apply in order, a later one overriding an earlier
    (npm: `["packages/*", "!packages/a", "packages/a"]` includes a); otherwise an exclusion
    always wins. `dot`: wildcards match hidden folders."""
    ordered: bool
    dot: bool


WORKSPACE_RULES = {"npm": WorkspaceRules(ordered=True, dot=False), "pnpm": WorkspaceRules(ordered=False, dot=False),
                   "cargo": WorkspaceRules(ordered=False, dot=True), "uv": WorkspaceRules(ordered=False, dot=True)}


class WorkspaceGlobs(NamedTuple):
    """A workspace's member patterns in the order written, each (excluded, glob): `!pattern` in
    an npm or pnpm list, and Cargo's and uv's `exclude` (after the members), read by one
    package manager's WorkspaceRules."""
    patterns: tuple[tuple[bool, str], ...]
    rules: WorkspaceRules = WORKSPACE_RULES["cargo"]

    @classmethod
    def of(cls, patterns: Iterable[str], excludes: Iterable[str] = (), manager: str = "cargo") -> "WorkspaceGlobs":
        def clean(g: str) -> str:
            g = g.strip().removeprefix("./").rstrip("/")
            return posixpath.normpath(g) if g else "."
        out = [(g.strip().startswith("!"), clean(g.strip().removeprefix("!"))) for g in patterns]
        out += [(True, clean(g)) for g in excludes]
        return cls(tuple(out), WORKSPACE_RULES[manager])

    def names(self, rel: str) -> bool:
        hit = [(neg, glob_match(rel, g, self.rules.dot)) for neg, g in self.patterns]
        if self.rules.ordered:
            state = False
            for neg, matched in hit:
                if matched:
                    state = not neg
            return state
        return any(m for neg, m in hit if not neg) and not any(m for neg, m in hit if neg)


def _members(root: str, globs: Iterable[str], excludes: Iterable[str], candidates: Iterable[str],
             manager: str = "cargo") -> set[str]:
    """The candidate folders a workspace at `root` names by its member patterns, as `manager`
    reads them (WorkspaceGlobs)."""
    spec = WorkspaceGlobs.of(globs, excludes, manager)
    return {d for d in candidates if d != root and _under(d, root) and spec.names(d[len(root) + 1:] if root else d)}


def ts_candidates(path: str) -> tuple[str, ...]:
    """The files TypeScript tries for a module path, in its order (D48): the path's TypeScript
    substitutes (TS_SUBSTITUTE: "x.js" -> x.ts, x.tsx, x.d.ts), the path itself, then the path with
    each extension added and its index files. One table for resolution and for inputs()."""
    return (*ts_file_candidates(path), *ts_index_candidates(path))


def ts_file_candidates(path: str) -> tuple[str, ...]:
    """The files TypeScript tries for a module path as a file: its substitutes, itself, and
    the path with each extension added (ts_candidates without the folder's index files)."""
    stem, ext = posixpath.splitext(path)
    subs = tuple(stem + e for e in TS_SUBSTITUTE.get(ext, ()))
    own = (path,) if path.endswith(TS_EXTS) else ()
    return (*subs, *own, *(path + e for e in TS_EXTS))


def ts_index_candidates(path: str) -> tuple[str, ...]:
    """A folder's index files, in the order TypeScript tries them."""
    return tuple(f"{path}/index{e}" for e in TS_EXTS)


def _python_config(path: str) -> bool:
    """A configuration file the Python layout reads (from_summary)."""
    name = posixpath.basename(path)
    return (name in PY_PROJECT_FILES or name in ("Pipfile", "pytest.ini", "tox.ini")
            or is_requirements(name, posixpath.basename(posixpath.dirname(path))))


def _glob_escape(path: str) -> str:
    return re.sub(r"([*?\[\]\\])", r"\\\1", path)


def _spec(pattern: str) -> str:
    return GLOB + pattern


def _here(path: str) -> list[str]:
    """Pathspecs for a path that may be a file, a file with a resolution extension, or a folder."""
    e = _glob_escape(path)
    return [_spec(e), _spec(e + ".*"), _spec(e + "/**")] if path else [_spec("**")]


TS_SOURCE_EXTS = (".ts", ".tsx", ".d.ts", ".mts", ".cts", ".d.mts", ".d.cts")  # a TypeScript project's own kinds
_JS_TOKEN = re.compile(r"""(?P<ws>\s+)|(?P<line>//[^\n]*)|(?P<block>/\*.*?(?:\*/|\Z))
    |(?P<str>'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")|(?P<name>[A-Za-z_$][\w$]*)|(?P<num>\d[\w.]*)|(?P<punct>.)""", re.S | re.X)


def _jsx(path: str) -> bool:
    """Whether a file may hold JSX (everything but .ts, .mts and .cts)."""
    return not path.endswith((".ts", ".mts", ".cts"))


def ts_program_imports(text: str, jsx: bool = True) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(module specifiers, `/// <reference path>` paths) a JavaScript or TypeScript file names:
    js_statements, the same scanner the import evidence reads (LocalModules._program)."""
    found, refs = js_statements(text, jsx)
    return tuple(st.spec for st in found), tuple(refs)


def _resolve_aliases(projects: Iterable[tuple], spec: str) -> list[str]:
    """The repo-relative paths compilerOptions.paths and baseUrl map the bare specifier `spec` to,
    in the order tsc tries them (D48): only the winning paths pattern (an exact one, else the
    wildcard with the longest prefix), then baseUrl. `projects`: ((aliases, baseUrl folder),)."""
    out: list[str] = []
    for aliases, base in projects:
        matched = [(pattern, targets, tbase, star) for pattern, targets, tbase in aliases
                   if (star := _ts_match(pattern, spec)) is not None]
        if matched:
            exact = [m for m in matched if "*" not in m[0]]
            _p, targets, tbase, star = exact[0] if exact else max(matched, key=lambda m: len(m[0].partition("*")[0]))
            out += [p for t in targets if (p := _join(tbase, t.replace("*", star, 1))) is not None]
        if base is not None and (p := _join(base, spec)) is not None:
            out.append(p)
    return out


def _ts_specs(path: str) -> set[str]:
    """Pathspecs for a TypeScript module path: _here's, and each file ts_candidates tries."""
    return set(_here(path)) | {_spec(_glob_escape(c)) for c in ts_candidates(path)}


def pathspec_matches(spec: str, path: str) -> bool:
    """Whether git's pathspec `spec` matches the repo-relative file `path`: `:(glob)` magic
    (`**/` any folders, `/**` everything inside, `*` and `?` within one name, `[…]`, `\\` escapes)
    or a literal; either matches the path itself or a folder above it, as git does."""
    glob = spec.startswith(GLOB)
    pattern = spec[len(GLOB):] if glob else spec
    if not glob:
        return path == pattern or path.startswith(pattern.rstrip("/") + "/")
    rx, i, n = [], 0, len(pattern)
    while i < n:
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            rx.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == n:
            rx.append("/.*")
            i += 3
        elif pattern.startswith("**", i):
            rx.append(".*")
            i += 2
        elif pattern[i] == "*":
            rx.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            rx.append("[^/]")
            i += 1
        elif pattern[i] == "\\" and i + 1 < n:
            rx.append(re.escape(pattern[i + 1]))
            i += 2
        elif pattern[i] == "[" and (j := pattern.find("]", i + 2)) != -1:
            body = pattern[i + 1:j]
            rx.append("[" + ("^" + re.escape(body[1:]) if body[:1] in "!^" else re.escape(body)).replace("\\-", "-") + "]")
            i = j + 1
        else:
            rx.append(re.escape(pattern[i]))
            i += 1
    compiled = re.compile("".join(rx), re.S)
    candidates = [path] + [path[:k] for k in range(len(path)) if path[k] == "/"]
    return any(compiled.fullmatch(c) for c in candidates)


def _malformed(name: str, text: str) -> bool:
    """A config its own parser rejects beyond recovery (D55): unknown, never read as empty."""
    try:
        if name == "package.json":
            return not isinstance(json.loads(text or "{}"), dict)
        if name.endswith(".json"):
            return ts_config(text) is None
        if name == "pnpm-workspace.yaml":
            return pnpm_workspace(text) is None
        if name in ("pyproject.toml", "Pipfile", "Cargo.toml"):
            tomllib.loads(text)
        elif name in ("setup.cfg", "pytest.ini", "tox.ini"):
            configparser.ConfigParser(interpolation=None, strict=False).read_string(text)
        elif name == "setup.py":
            ast.parse(text)
    except (ValueError, SyntaxError, configparser.Error, RecursionError, MemoryError, TypeError):
        return True
    return False


class _Unknown:
    """read()'s answer for a config that exists but can't be read (a missing object in a partial
    clone, an unreadable file): the resolution context is unknown for facts depending on it (D55)."""
    __slots__ = ()

    def __repr__(self) -> str:
        return "usage.UNKNOWN"


UNKNOWN = _Unknown()


def _canonical(*parts: object) -> str:
    h = hashlib.sha256()
    for part in parts:
        for item in (sorted(part) if isinstance(part, (set, frozenset)) else part):  # type: ignore[union-attr]
            h.update((repr(item) + "\n").encode("utf-8", "surrogateescape"))
        h.update(b"\0")
    return h.hexdigest()


@dataclass(frozen=True)
class Summary:
    """Everything module resolution reads from one revision's tree (D54), vendoring already
    applied: two trees with equal Summaries give equal contexts, and key hashes it.

    - files: the project's own (non-vendored) resolvable source files (.py, .ts/.tsx/.d.ts/.js/
      .jsx/.mjs/.cjs/.mts/.cts);
    - dirs: folders holding at least one own file, "" included when there is any;
    - vendored_dirs: folders holding only vendored files;
    - configs: (path, blob id) of each own configuration file (LocalModules.is_config) and own
      *.json (a tsconfig can extend any JSON file), sorted."""
    files: frozenset[str]
    dirs: frozenset[str]
    vendored_dirs: frozenset[str]
    configs: tuple[tuple[str, str | None], ...]
    key: str = field(init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "key", _canonical(self.files, self.dirs, self.vendored_dirs, self.configs))


CONFIG_DIR = "${configDir}"  # TypeScript 5.5: the folder of the config in use, in path options
TS_DEFAULT_EXCLUDE = ("node_modules", "bower_components", "jspm_packages")  # tsc's exclude when none is set
JS_SOURCE_EXTS = (".js", ".jsx", ".mjs", ".cjs")
# the TypeScript files that stand for a JavaScript file of the same name in a project's include
TS_SHADOWS = {".js": (".ts", ".tsx", ".d.ts"), ".jsx": (".ts", ".tsx", ".d.ts"), ".mjs": (".mts", ".d.mts"),
              ".cjs": (".cts", ".d.cts")}  # a TypeScript project's files only with allowJs


class TsProject(NamedTuple):
    """One tsconfig/jsconfig as resolution reads it: its paths aliases ((pattern, targets, folder
    they resolve against), ...), its baseUrl folder, the files it governs (explicit files, include
    and exclude globs, repo-relative), the configs it references, and the JSON files its extends
    chain reads or tries."""
    aliases: tuple
    base: str | None
    files: frozenset[str]
    include: tuple[str, ...]
    exclude: tuple[str, ...]
    refs: tuple[str, ...]
    chain: tuple[str, ...]
    allow_js: bool = False

    def governs(self, path: str, exists: Callable[[str], bool] = lambda p: False) -> bool:
        """Whether `path` is one of the project's files by its files, include and exclude, as
        tsc reads them: a pattern whose last segment has no wildcard and no extension names a
        folder (everything below it), any other one files at its own depth (`*`: one level);
        JavaScript files only with allowJs (jsconfig.json's default), and not one a TypeScript
        file of the same name stands for (app.js beside app.ts: `exists` tells which files
        there are). Other extensions a pattern names explicitly (.vue, .svelte) are left to the
        frameworks' TypeScript tools, which read the same config."""
        def hit(pattern: str) -> bool:
            last = pattern.rsplit("/", 1)[-1]
            folder = not any(ch in last for ch in "*?[") and not posixpath.splitext(last)[1]
            return glob_match(path, pattern) or (folder and glob_match(path, pattern + "/**"))
        if path in self.files:
            return True
        if path.endswith(JS_SOURCE_EXTS):
            stem, ext = posixpath.splitext(path)
            if not self.allow_js or any(exists(stem + e) for e in TS_SHADOWS.get(ext, ())):
                return False
        return any(hit(i) for i in self.include) and not any(hit(x) for x in self.exclude)


class _PyProject(NamedTuple):
    bases: tuple[str, ...]  # folders whose top-level modules the project imports as its own
    names: frozenset[str]  # top-level names its listings (and its linked projects') declare


class LocalModules:
    """A repository's own importable code at one revision: the resolution context of D47 (an
    import that resolves to it is the project's, not evidence of a third-party technology).
    Declarations in manifests still count (a path dependency only stops being one when its target
    is the project's own); only import evidence is judged. Built from a whole repository tree at
    any revision (build), never from a selection (D48), and passed to collect() and file_facts();
    file_facts stays a pure function of its arguments. context_key() keys a cache of contexts;
    inputs() names, per fact, the paths whose change can alter whether it holds (D47).

    Only non-vendored files count (Linguist's paths, linguist-vendored): a vendored copy of a
    library is excluded by vendoring, never made local, and a path dependency, replace or
    workspace link to a vendored or missing folder (or one outside the repository) leaves the name
    third-party (D45).

    - Python, per project (D48): the importing file's project is the nearest folder above it
      holding a pyproject.toml, setup.py or setup.cfg, else the repository. An absolute import is
      local when its top-level module is a module (`x.py`) or a regular package (`x/__init__.py`)
      in the importing file's folder (unless that folder is itself a regular package: then it
      isn't on sys.path), the project's folder or its src/, a package folder its manifests list
      (packages, package-dir, packages.find where, py-modules, Poetry, Hatch, Flit and uv
      settings), or the same folders of a project it links (uv path sources and workspace
      members, Poetry path dependencies, a requirements file's `-e ./x` or `./x`); or when it is a
      top-level name those listings declare. A sibling project's modules never shadow. A
      namespace folder (no __init__.py) counts only when the import names a module or subpackage
      inside it (`import ns.mod`, `from ns import mod`), and never for a name the repository
      declares as a dependency or the taxonomy knows as a third-party module (`known`): an
      installed regular package wins over it (D45). Relative imports are always the project's own.
    - JavaScript/TypeScript, per manifest scope (D45): a package.json `name` is local inside its
      workspace (the folder of the package.json or pnpm-workspace.yaml whose workspace globs
      list it), else inside its own folder; a `workspace:` dependency, and a `file:`/`link:`/
      `portal:` one to a folder of the project, inside the depending package's folder. A
      compilerOptions.paths alias of the nearest folder holding a tsconfig*.json or
      jsconfig*.json (extends followed within the repository), or a specifier under its baseUrl,
      is local only when it resolves to a file of the repository by TypeScript's rules (D48: the
      file, its .ts/.tsx/.d.ts/.js/.jsx/.mjs/.cjs forms, /index.* and package.json
      types/main): `"*": ["./src/*"]` with no src/react* leaves react to node_modules, as the
      compiler does. Package `imports` (`#x`) are always local.
    - Go, per module: an import at or under a go.mod's module path, inside that module's folder;
      under a go.work's folder, the module of each folder it uses; a module a replace directive
      points at a folder of the project, inside the replacing module's (or go.work's) folder.
    - Rust, per manifest scope: a crate's [package] and [lib] names inside its workspace (the
      Cargo.toml whose [workspace] members list it), else inside its own folder; a path
      dependency to a folder of the project, inside the depending manifest's folder (a
      [workspace.dependencies] one inside the workspace)."""

    __slots__ = ("files", "dirs", "vendored_dirs", "py_dirs", "py_projects", "py_declared", "js_scoped", "js_projects",
                 "js_names", "js_member", "js_entry", "go_scoped", "rust_scoped", "targets", "summary", "unknown",
                 "py_related", "manifest_scope", "_js_cache", "_py_cache", "_unknown_cache", "_reader", "_scope",
                 "_programs")

    def __init__(self, files: frozenset[str] = frozenset(), *, dirs: frozenset[str] = frozenset(),
                 vendored_dirs: frozenset[str] = frozenset(), py_dirs: frozenset[str] = frozenset(),
                 py_projects: Mapping[str, _PyProject] | None = None, py_declared: frozenset[str] = frozenset(),
                 js_scoped: tuple[tuple[str, frozenset[str]], ...] = (),
                 js_projects: Mapping[str, "TsProject"] | None = None, js_entry: Mapping[str, str] | None = None,
                 go_scoped: tuple[tuple[str, str, str], ...] = (), rust_scoped: tuple[tuple[str, frozenset[str]], ...] = (),
                 targets: Mapping[str, tuple[str, ...]] | None = None, js_names: frozenset[str] = frozenset(),
                 js_member: Mapping[str, str] | None = None,
                 summary: Summary | None = None, unknown: frozenset[str] = frozenset(),
                 py_related: Mapping[str, frozenset[str]] | None = None, manifest_scope: Mapping[str, str] | None = None):
        self.files, self.dirs, self.vendored_dirs, self.py_dirs = files, dirs, vendored_dirs, py_dirs
        self.py_projects = dict(py_projects or {"": _PyProject(("", "src"), frozenset())})
        self.py_declared = py_declared
        self.js_scoped, self.js_entry = js_scoped, dict(js_entry or {})
        # tsconfig/jsconfig path -> what it says (TsProject); js_names: every such file by name, read or not
        self.js_projects, self.js_names = dict(js_projects or {}), js_names
        # project folder (a package.json's, or a pnpm-workspace.yaml's) -> the workspace root listing it
        # as a member (npm or pnpm), else itself
        self.js_member = dict(js_member or {})
        self.go_scoped, self.rust_scoped = go_scoped, rust_scoped
        # in-repo folders named as link targets, existing or not, by what names them: a manifest's
        # path, or "go:" / "rust:" / "js:" / "py:" for each ecosystem's links (inputs())
        self.targets = dict(targets or {})
        self.summary = summary
        self.unknown = unknown  # configs that couldn't be read or parsed (D55)
        # Python project folder -> the projects whose configs lay out its imports: itself, the ones it
        # links to and its workspace's (consulted())
        self.py_related = dict(py_related or {})
        # package.json / Cargo.toml path -> the folder its names are visible in (its workspace's, or its own)
        self.manifest_scope = dict(manifest_scope or {})
        self._js_cache: dict[str, tuple] = {}  # caches only: answers depend on the fields above
        self._unknown_cache: dict[tuple[FactKey, str], bool] = {}
        self._py_cache: dict[str, tuple[tuple[str, ...], frozenset[str]]] = {}
        # A file's imports at this revision (ts_program_imports), for the import graph a TypeScript
        # project's files pull in (_program): set by build() and by with_sources(); None when no
        # file outside every include can be pulled in (source_scope() is empty) or none is given.
        self._reader: Callable[[str], tuple[tuple[str, ...], tuple[str, ...]] | None] | None = None
        self._scope: frozenset[str] | None = None
        self._programs: dict[str, tuple[frozenset[str], bool]] = {}

    def source_scope(self) -> frozenset[str]:
        """The JavaScript and TypeScript files whose contents this context's answers can depend on
        (D47 for review 13): when a file no tsconfig/jsconfig's patterns cover sits under a config
        with paths or baseUrl, an import can pull it into that project, through any chain of
        files anywhere in the repository, so every such file counts. Empty otherwise, which is
        nearly always: the context is then a function of its Summary alone."""
        if self._scope is None:
            dirs = {posixpath.dirname(p) for p, proj in self.js_projects.items() if proj.aliases or proj.base is not None}
            mine = [f for f in sorted(self.files) if f.endswith(TS_EXTS)]
            loose = any(self._ts_patterns(f)[0] is None and not self._ts_patterns(f)[2]
                        for f in mine if any(_under(f, d) for d in dirs))
            self._scope = frozenset(mine) if loose else frozenset()
        return self._scope

    def program_signature(self) -> tuple:
        """What this context's answers read from its source files, as a value: every project's
        program and whether it is certain (_program). Two contexts of one Summary with the same
        signature answer alike, so a provider may share one between revisions."""
        return tuple((p, *self._program(p)) for p in sorted(self.js_projects))

    def with_sources(self, imports: Callable[[str], tuple[tuple[str, ...], tuple[str, ...]] | None]) -> "LocalModules":
        """This context reading the imports of source_scope()'s files with `imports` (ts_program_imports
        of their text at one revision, None when unreadable): the provider keys it by those
        files' blob ids as well."""
        out = copy.copy(self)
        out._reader, out._js_cache, out._unknown_cache, out._programs = imports, {}, {}, {}
        return out

    def _program(self, config: str) -> tuple[frozenset[str], bool]:
        """(the files of a TypeScript project as tsc lists them, whether that list is uncertain):
        those its patterns cover, and every file they import or reference (`/// <reference
        path>`), transitively, each import resolved by js_resolve with the project's options (only
        the module it resolves to joins, not every alias target); a JavaScript file only with
        allowJs. Uncertain when a file on the way can't be read (a partial clone, a missing
        object): what it imports is unknown, never taken as nothing."""
        if config not in self._programs:
            proj = self.js_projects[config]
            opts = ((proj.aliases, proj.base),)
            todo = [f for f in sorted(self.source_scope()) if proj.governs(f, self.files.__contains__)]
            seen = set(todo)
            uncertain = False
            while todo:
                f = todo.pop()
                got = self._reader(f) if self._reader is not None else None
                if got is None:
                    uncertain = True
                    continue
                specs, refs = got
                hits = []
                for spec in specs:
                    hit, unknown = self.js_resolution(f, spec, opts)
                    hits.append(hit)
                    uncertain = uncertain or unknown
                hits += [p if p in self.files else self._ts_target(p)
                         for r in refs if (p := _join(posixpath.dirname(f), r)) is not None]
                for hit in hits:
                    if hit is not None and hit not in seen and (proj.allow_js or hit.endswith(TS_SOURCE_EXTS)):
                        seen.add(hit)
                        todo.append(hit)
            self._programs[config] = (frozenset(seen), uncertain)  # type: ignore[assignment]
        return self._programs[config]  # type: ignore[return-value]

    @staticmethod
    def is_config(path: str) -> bool:
        """A configuration file by name: one whose content build() reads to lay out modules."""
        name = posixpath.basename(path)
        return (name in CONFIG_NAMES or bool(JS_CONFIG_FILE.fullmatch(name))
                or is_requirements(name, posixpath.basename(posixpath.dirname(path))))

    @classmethod
    def keyed(cls, path: str) -> bool:
        """A file whose content the Summary keys by blob id (D54): every configuration file, and
        every *.json, since a tsconfig can extend any JSON file. The one rule for what a context
        reads: an edit to any other existing file can't change the context (scan.RevisionContexts
        reuses its parent's)."""
        return cls.is_config(path) or path.endswith(".json")

    @classmethod
    def summarize(cls, paths: Iterable[str], *, vendored: Callable[[str], bool] | None = None,
                  attrs: Mapping[str, Mapping[str, str]] | None = None,
                  blob_id: Callable[[str], str | None]) -> Summary:
        """The Summary of one revision's whole tree (D54): `paths` every repo-relative file path
        at that revision (never only the selected folders), `vendored` Linguist's vendored-path
        rule and `attrs` that revision's linguist-* values per path (combined by is_vendored),
        `blob_id(path)` a config's blob id, asked only for own config and *.json files."""
        attrs = attrs or {}
        paths = list(paths)
        own = [p for p in paths if not is_vendored(p, vendored, attrs.get(p))]
        own_set = set(own)
        dirs: set[str] = {""} if own else set()
        for p in own:
            d = posixpath.dirname(p)
            while d and d not in dirs:
                dirs.add(d)
                d = posixpath.dirname(d)
        vendored_dirs: set[str] = set()
        for p in paths:
            if p not in own_set:
                d = posixpath.dirname(p)
                while d and d not in vendored_dirs and d not in dirs:
                    vendored_dirs.add(d)
                    d = posixpath.dirname(d)
        configs = tuple(sorted((p, blob_id(p)) for p in own if cls.keyed(p)))
        return Summary(frozenset(p for p in own if p.endswith(RESOLVABLE_EXTS)), frozenset(dirs),
                       frozenset(vendored_dirs - dirs), configs)

    @classmethod
    def context_key(cls, paths: Iterable[str], blob_id: Callable[[str], str | None], *,
                    vendored: Callable[[str], bool] | None = None,
                    attrs: Mapping[str, Mapping[str, str]] | None = None) -> str:
        """summarize(...).key: the key a context is cached by (D54)."""
        return cls.summarize(paths, vendored=vendored, attrs=attrs, blob_id=blob_id).key

    @classmethod
    def build(cls, paths: Iterable[str], read: Callable[[str], object], *,
              vendored: Callable[[str], bool] | None = None, attrs: Mapping[str, Mapping[str, str]] | None = None,
              roots: Iterable[str] = ()) -> "LocalModules":
        """summarize + from_summary in one step, blob ids standing for the content read: `read(path)`
        is a config's text, None or UNKNOWN when it can't be read (unknown, D55). `roots` is
        ignored (kept for older callers): the selection never narrows resolution (D48)."""
        texts: dict[str, object] = {}

        def text(p: str) -> object:
            if p not in texts:
                t = read(p)
                texts[p] = t if isinstance(t, str) else UNKNOWN
            return texts[p]

        def blob(p: str) -> str | None:
            t = text(p)
            return hashlib.sha1(t.encode("utf-8", "surrogateescape")).hexdigest() if isinstance(t, str) else None

        summary = cls.summarize(paths, vendored=vendored, attrs=attrs, blob_id=blob)
        out = cls.from_summary(summary, lambda p, _blob: text(p))
        out._reader = lambda p: ts_program_imports(t, jsx=_jsx(p)) if isinstance(t := read(p), str) else None
        return out

    @classmethod
    def from_summary(cls, summary: Summary, read: Callable[[str, str | None], object]) -> "LocalModules":
        """The context of a Summary (D54): reads nothing but the contents of the configs it names,
        lazily, by `read(path, blob_id)`: a str (present), None (absent: as if not there) or
        UNKNOWN (D55). A config that is unknown, over the size cap or malformed beyond recovery is
        left out and listed in .unknown: every fact whose inputs() name it is unknown (unknown_for)."""
        blobs = dict(summary.configs)
        files, dirs = summary.files, summary.dirs
        unknown: set[str] = set()
        texts: dict[str, str | None] = {}

        def text_of(p: str) -> str | None:
            """The config's text, or None when absent or unknown (unknown recorded)."""
            if p not in texts:
                t = read(p, blobs.get(p)) if p in blobs else None
                if t is UNKNOWN or (isinstance(t, str) and len(t) > MAX_CONFIG_BYTES):
                    unknown.add(p)
                    t = None
                elif isinstance(t, str):
                    t = strip_bom(t)
                    if _malformed(posixpath.basename(p), t):
                        unknown.add(p)
                        t = None
                else:
                    t = None
                texts[p] = t
            return texts[p]

        py_dirs: set[str] = set()
        for p in files:
            if p.endswith(".py"):
                d = posixpath.dirname(p)
                while d and d not in py_dirs:
                    py_dirs.add(d)
                    d = posixpath.dirname(d)

        targets: dict[str, list[str]] = {}

        def link(folder: str, target: str, by: str) -> str | None:
            """A link target's folder when it holds the project's own files (recorded either way)."""
            t = _join(folder, target)
            if t is None:
                return None
            targets.setdefault(by, []).append(t)
            return t if t in dirs else None

        py_bases: dict[str, set[str]] = {}
        py_names: dict[str, set[str]] = {}
        py_links: dict[str, list[str]] = {}
        py_members: dict[str, list[str]] = {}
        declared: set[str] = set()
        cargo: dict[str, CargoLayout] = {}
        npm: dict[str, NpmLayout] = {}
        pnpm: dict[str, list[str]] = {}
        gomods: dict[str, tuple] = {}
        gowork: dict[str, tuple] = {}
        configs: dict[str, str] = {}  # tsconfig/jsconfig path -> text
        py_project_dirs = {posixpath.dirname(p) for p in blobs if posixpath.basename(p) in PY_PROJECT_FILES} | {""}

        def py_project(folder: str) -> str:
            while folder not in py_project_dirs:
                folder = posixpath.dirname(folder)
            return folder

        for p in sorted(blobs):
            name, folder = posixpath.basename(p), posixpath.dirname(p)
            if name in PY_PROJECT_FILES or name in ("Pipfile", "pytest.ini", "tox.ini") \
                    or is_requirements(name, posixpath.basename(folder)):
                if (t := text_of(p)) is None:
                    continue
                owner = py_project(folder)
                py_bases.setdefault(owner, set()).update(b for b in (_join(folder, x) for x in pytest_paths(name, t))
                                                         if b is not None)
                if name in ("pytest.ini", "tox.ini"):
                    continue
                for dep in declarations(PurePosixPath(p), p, t):
                    if dep.registry == "pypi":
                        declared.update(guessed_modules(dep.package) | {dep.package.lower().replace("-", "_")})
                links, members = python_links(name, t)
                for target in links:
                    if (ld := link(folder, target, "py:")) is not None:
                        py_links.setdefault(owner, []).append(ld)
                if name == "pyproject.toml":
                    py_members.setdefault(owner, []).extend(members)
                    targets[p] = [x for x in (_join(folder, x) for x in path_dependency_targets(name, t)) if x is not None]
                if name not in PY_PROJECT_FILES:
                    continue
                layout = python_layout(name, t)
                py_bases.setdefault(folder, set()).update(b for b in (_join(folder, x) for x in layout.bases) if b is not None)
                py_names.setdefault(folder, set()).update(layout.names)
            elif name == "package.json":
                npm[folder] = npm_layout(text_of(p) or "")
                targets[p] = [x for x in (_join(folder, t) for _k, t in npm[folder].path_deps) if x is not None]
            elif name == "pnpm-workspace.yaml":
                pnpm[folder] = pnpm_workspace_globs(text_of(p) or "")
            elif JS_CONFIG_FILE.fullmatch(name):
                if (t := text_of(p)) is not None:
                    configs[p] = t
            elif name in ("go.mod", "go.work"):
                if (t := text_of(p)) is not None:
                    (gomods if name == "go.mod" else gowork)[folder] = go_layout(t)
            elif name == "Cargo.toml":
                cargo[folder] = cargo_layout(text_of(p) or "")
                targets[p] = [x for x in (_join(folder, t) for _k, t in cargo[folder].path_deps) if x is not None]

        # Python: each project's bases and names, its linked projects' and workspace members' added
        def own_py(d: str) -> tuple[set[str], set[str]]:
            return {d, f"{d}/src" if d else "src", *py_bases.get(d, ())}, set(py_names.get(d, ()))

        workspace: dict[str, set[str]] = {}  # member -> its workspace's projects
        for w, globs in py_members.items():
            group = _members(w, globs, (), py_project_dirs, "uv") | {w}
            for m in group:
                workspace.setdefault(m, set()).update(group)
        projects: dict[str, _PyProject] = {}
        related: dict[str, frozenset[str]] = {}
        for d in py_project_dirs:
            bases, names = own_py(d)
            related[d] = frozenset({d, *py_links.get(d, ()), *workspace.get(d, ())})
            for other in related[d] - {d}:
                b, n = own_py(other)
                bases |= b
                names |= n
            projects[d] = _PyProject(tuple(sorted(bases)), frozenset(names))

        def scoped(pairs: Iterable[tuple[str, str]]) -> tuple[tuple[str, frozenset[str]], ...]:
            by: dict[str, set[str]] = {}
            for scope, n in pairs:
                by.setdefault(scope, set()).add(n)
            return tuple(sorted((k, frozenset(v)) for k, v in by.items()))

        # Rust: a crate's names inside its workspace; path dependencies and [patch] path entries
        # inside their manifest's folder
        rust: list[tuple[str, str]] = []
        workspace_of: dict[str, str] = {}
        for w, lay in sorted(cargo.items()):
            for m in _members(w, lay.members, lay.exclude, cargo, "cargo"):
                workspace_of.setdefault(m, w)
        for d, lay in cargo.items():
            rust += [(workspace_of.get(d, d), n) for n in lay.names]
            rust += [(d, k) for k, target in lay.path_deps if link(d, target, "rust:") is not None]
        # JavaScript: a package's name inside its workspace, linked dependencies inside the package
        js: list[tuple[str, str]] = []
        ws_of: dict[str, str] = {}
        # One package manager reads a workspace (packageManager names it; else a
        # pnpm-workspace.yaml means pnpm, which ignores package.json's workspaces), and only
        # its own list counts, by its own rules (WORKSPACE_RULES).
        members_of: dict[str, set[str]] = {}
        for w in {*npm, *pnpm}:
            manager = npm[w].manager if w in npm and npm[w].manager else ("pnpm" if w in pnpm else "npm")
            if manager == "pnpm":
                members_of[w] = _members(w, pnpm.get(w, ()), (), npm, "pnpm")
            else:
                # another manager reads this root: its pnpm-workspace.yaml is never read, so one
                # that can't be read or parsed changes nothing (review 14)
                unknown.discard(_join(w, "pnpm-workspace.yaml") or "pnpm-workspace.yaml")
                if w in npm and npm[w].workspaces:
                    members_of[w] = _members(w, npm[w].workspaces, (), npm, "npm")
        for w in sorted(members_of, key=len, reverse=True):  # the nearest workspace wins
            for m in members_of[w]:
                ws_of.setdefault(m, w)
        entry: dict[str, str] = {}
        for d, lay in npm.items():
            if lay.name:
                js.append((ws_of.get(d, d), lay.name))
            js += [(d, k) for k in lay.workspace_deps]
            js += [(d, k) for k, target in lay.path_deps if link(d, target, "js:") is not None]
            if lay.entry and (e := _join(d, lay.entry)) is not None:
                entry[d] = e
        # Go: (module path, scope, folder holding its packages) for a module inside its folder,
        # go.work uses and local replace targets
        go: list[tuple[str, str, str]] = []
        for d, (module, replaces, _uses) in gomods.items():
            if module:
                go.append((module, d, d))
            go += [(x, d, t) for x, target in replaces if (t := link(d, target, "go:")) is not None]
        for w, (_module, replaces, uses) in gowork.items():
            for u in uses:
                if (ud := link(w, u, "go:")) is not None and ud in gomods and gomods[ud][0]:
                    go.append((gomods[ud][0], w, ud))
            go += [(x, w, t) for x, target in replaces if (t := link(w, target, "go:")) is not None]

        js_projects, js_named = cls._ts_options(configs, set(blobs), text_of)
        # a referenced config that can't be parsed is unknown like a config by name (D55)
        unknown.update(p for p in js_named if p not in js_projects and p not in configs and text_of(p) is not None)
        scope_of = {posixpath.join(d, "package.json"): ws_of.get(d, d) for d in npm}
        scope_of.update({posixpath.join(d, "Cargo.toml"): workspace_of.get(d, d) for d in cargo})
        return cls(files, dirs=dirs, vendored_dirs=summary.vendored_dirs, py_dirs=frozenset(py_dirs),
                   py_projects=projects, py_declared=frozenset(declared), js_scoped=scoped(js),
                   js_projects=js_projects, js_entry=entry, go_scoped=tuple(sorted(set(go))),
                   js_names=frozenset(p for p in blobs if JS_CONFIG_FILE.fullmatch(posixpath.basename(p))) | js_named,
                   js_member={d: ws_of.get(d, d) for d in (*npm, *pnpm)},
                   rust_scoped=scoped(rust), targets={k: tuple(sorted(set(v))) for k, v in targets.items()},
                   summary=summary, unknown=frozenset(unknown), py_related=related, manifest_scope=scope_of)

    @classmethod
    def from_inventory(cls, inv, *, vendored: Callable[[str], bool] | None = None,
                       roots: Iterable[str] = ()) -> "LocalModules":
        """build() from a scan Inventory (items with .path and .read() -> bytes | None, and
        .attributes()). Correct only for an inventory of the whole repository (D48)."""
        items = {f.path: f for f in inv}

        def read(p: str) -> str | None:
            f = items.get(p)
            if f is None or (f.size is not None and f.size > MAX_CONFIG_BYTES):
                return None
            data = f.read()
            return None if data is None else data.decode("utf-8", "replace")

        return cls.build(items, read, vendored=vendored, attrs=inv.attributes())

    def own_target(self, folder: str) -> bool:
        """A path dependency to this repo-relative folder is the project's own, so not declared
        (manifests.declarations' local_target, D45): anything but a folder holding only vendored
        files (a vendored copy of a library stays a declared third-party dependency). Its imports
        are local only where the folder holds the project's own files (build)."""
        return folder not in self.vendored_dirs

    def unknown_for(self, fact: FactKey, importer: str) -> bool:
        """Whether this context is unknown for `fact` in the file `importer` (D55): a config its
        resolution consults couldn't be read or parsed. Its truth at this revision is then unknown,
        whatever file_facts says (flag it, never settle it). A config that can't be read elsewhere
        (a sibling project's) changes nothing here."""
        k = (fact, importer)
        if k not in self._unknown_cache:
            loose = fact[0] == "import" and fact[1].startswith("javascript:") and importer in self.source_scope()
            self._unknown_cache[k] = bool(self.unknown) and not self.unknown.isdisjoint(self.consulted(fact, importer)) \
                or loose and self._ts_membership(importer)[2]
        return self._unknown_cache[k]

    def consulted(self, fact: FactKey, importer: str) -> frozenset[str]:
        """The configuration files whose content decides whether `fact` holds in the file
        `importer` at this revision (D55): what its resolution reads, by the same tables the
        queries use, or would read first (a nearer tsconfig that can't be parsed). Narrower than
        inputs(), the paths to watch, which also names files that could appear. Package, command,
        config and file facts read no other file's content: none.
        - Python: the configs of the importer's project and of the projects it links to or shares
          a workspace with; any pyproject.toml above the project (a workspace that may list it);
          every declaring config when a folder of the module's top-level name could make it a
          namespace package (declared names decide those).
        - JavaScript: the tsconfig/jsconfig files of the folders from the importer up to the
          nearest holding one, and the files their extends chains read; package.json and
          pnpm-workspace.yaml files whose names are visible from the importer (its folders, its
          workspace's members), and the package.json of a folder an alias maps the module to.
        - Go and Rust: the manifests whose modules or crates are visible from the importer."""
        kind, key = fact
        if kind != "import" or self.summary is None:
            return frozenset()
        eco, _, mod = key.partition(":")
        configs = [p for p, _b in self.summary.configs]
        out: set[str] = set()
        if eco == "python":
            project = self.python_project(importer)
            group = self.py_related.get(project, frozenset({project}))
            top = mod.split(".")[0]
            folder = posixpath.dirname(importer)
            bases = {folder, *(self.py_projects.get(project) or _PyProject(("", "src"), frozenset())).bases}
            namespace = any((f"{b}/{top}" if b else top) in self.py_dirs for b in bases)
            for c in configs:
                name, where = posixpath.basename(c), posixpath.dirname(c)
                if not _python_config(c):
                    continue
                above = name == "pyproject.toml" and where != project and _under(project, where)
                if namespace or above or self.python_project(c) in group:
                    out.add(c)
        elif eco == "javascript":
            out.update(self._chain_for(importer))
            for c in configs:
                name, where = posixpath.basename(c), posixpath.dirname(c)
                if name == "pnpm-workspace.yaml" and _under(importer, where):
                    out.add(c)
                elif name == "package.json" and (_under(importer, where)
                                                 or self._js_visible(importer, self.manifest_scope.get(c, where))):
                    out.add(c)
            out.update(posixpath.join(t, "package.json") for t in self._alias_paths(importer, mod))
        elif eco == "go":
            roots = {root for _m, scope, root in self.go_scoped if _under(importer, scope)}
            out.update(c for c in configs if posixpath.basename(c) in ("go.mod", "go.work")
                       and (_under(importer, posixpath.dirname(c)) or posixpath.dirname(c) in roots))
        elif eco == "rust":
            out.update(c for c in configs if posixpath.basename(c) == "Cargo.toml"
                       and _under(importer, self.manifest_scope.get(c, posixpath.dirname(c))))
        return frozenset(out & set(configs))

    def _alias_paths(self, importer: str, spec: str) -> list[str]:
        """The repo-relative paths the importer's project config maps the bare specifier `spec`
        to, in the order tsc tries them (D48, _resolve_aliases)."""
        return _resolve_aliases(self._ts_for(importer), spec)

    def _js_package(self, importer: str) -> str | None:
        """The importer's project folder: the nearest folder above it holding a package.json or a
        pnpm-workspace.yaml. None if none."""
        d = posixpath.dirname(importer)
        while True:
            if d in self.js_member:
                return d
            if not d:
                return None
            d = posixpath.dirname(d)

    def _js_visible(self, importer: str, scope: str) -> bool:
        """Names scoped to `scope` (a package folder or a workspace root) are visible from the
        importer: its own package is that folder, or a member of that workspace. A package outside
        the workspace is its own project root, with its own installs (as npm resolves it)."""
        pkg = self._js_package(importer)
        if pkg is None:  # in no project: node_modules folders above it (any workspace's links) apply
            return _under(importer, scope)
        return pkg == scope or self.js_member.get(pkg) == scope

    # -- D47: what a fact's truth depends on

    def inputs(self, fact: FactKey, importer: str) -> list[str]:
        """Git pathspecs (`:(glob)` magic, repo-relative) naming every path whose change, other
        than the file `importer` itself and the .gitattributes on its path, can change whether
        `fact` holds in that file under the context built at that revision (D47). Declarative: no
        git call. Valid for this context back to the next change of any configuration input,
        which is always among them (recompute at each revision visited). Command, config and file
        facts depend on nothing else: []."""
        kind, key = fact
        attributes = _spec("**/.gitattributes")
        if kind == "package":
            mine = self.targets.get(importer, ())
            return sorted({attributes, *(s for t in mine for s in _here(t))}) if mine else []
        if kind != "import":
            return []
        eco, _, mod = key.partition(":")
        out: set[str] = {attributes}
        if eco == "python":
            top = _glob_escape(mod.split(".")[0])
            folder = posixpath.dirname(importer)
            out |= {_spec(f"**/{top}.py"), _spec(f"**/{top}/**"), _spec("**/pyproject.toml"), _spec("**/setup.py"),
                    _spec("**/setup.cfg"), _spec("**/Pipfile"), _spec("**/*requirements*.txt"),
                    _spec("**/*requirements*.in"), _spec("**/requirements/**"), _spec("**/pytest.ini"),
                    _spec("**/tox.ini"), _spec("**/importlib.py"),
                    _spec("**/importlib/**"), _spec("**/builtins.py"), _spec("**/builtins/**"),
                    _spec(_glob_escape(f"{folder}/__init__.py".lstrip("/")))}
        elif eco == "javascript":
            out |= {_spec("**/package.json"), _spec("**/pnpm-workspace.yaml"), _spec("**/tsconfig*.json"),
                    _spec("**/jsconfig*.json")}
            out |= {s for t in self.targets.get("js:", ()) for s in _here(t)}
            out |= {_spec(_glob_escape(j)) for j in self._chain_for(importer)}
            if importer in self.source_scope():  # an import in any of them can pull it into a project
                out |= {_spec("**/*" + ext) for ext in TS_EXTS}
            for aliases, _base_url in self._ts_for(importer):
                for pattern, targets, tbase in aliases:
                    star = _ts_match(pattern, mod)
                    broad = star is None and pattern.partition("*")[0].startswith(mod + "/")
                    if star is None and not broad:
                        continue
                    for t in targets:
                        if broad or pattern.partition("*")[2] or (star and "*" not in t and "*" in pattern):
                            g = _join(tbase, t.replace("*", "\0"))
                            if g is not None:  # what the alias could map a longer specifier to
                                stem = _glob_escape(g).replace("\0", "**")
                                out |= {_spec(stem), _spec(stem + "*"), _spec(stem + "/**")}
            out |= {s for path in self._alias_paths(importer, mod) for s in (*_ts_specs(path), *self._entry_specs(path))}
        elif eco == "go":
            out |= {_spec("**/go.mod"), _spec("**/go.work")} | {s for t in self.targets.get("go:", ()) for s in _here(t)}
            for module, _scope, root in self.go_scoped:  # the package's folder in a module
                if mod.startswith(module + "/") and (folder := _join(root, mod[len(module) + 1:])) is not None:
                    out |= set(_here(folder))
        elif eco == "rust":
            out |= {_spec("**/Cargo.toml")} | {s for t in self.targets.get("rust:", ()) for s in _here(t)}
        else:
            return []
        return sorted(out)

    def _entry_specs(self, folder: str) -> set[str]:
        e = self.js_entry.get(folder)
        return _ts_specs(e) if e is not None else set()

    @staticmethod
    def _ts_options(configs: dict[str, str], json_paths: set[str],
                    text_of: Callable[[str], str | None]) -> tuple[dict[str, "TsProject"], frozenset[str]]:
        """tsconfig/jsconfig path -> TsProject for every readable one: its paths and baseUrl, the
        files it governs (files, include, exclude) and its references, with what its extends chain
        gives it (D61: followed to any JSON file of the repository; a config's own setting replaces
        the inherited one, and inherited include/exclude/files stay relative to the config that
        wrote them), and every JSON file that chain reads or tries."""
        parsed: dict[str, TsConfig | None] = {p: ts_config(t) for p, t in configs.items()}

        def config(p: str) -> "TsConfig | None":
            if p not in parsed:
                t = text_of(p) if p in json_paths else None
                parsed[p] = ts_config(t) if t is not None else None
            return parsed[p]

        def at_config(here: str, value: str) -> str | None:
            """A path option relative to the config that sets it; `${configDir}` (TypeScript 5.5) is
            kept to stand for the folder of the config in use, filled in per project (in_project)."""
            return value if value.startswith(CONFIG_DIR) else _join(here, value)

        def rebase(here: str, items: tuple[str, ...] | None) -> tuple[str, ...] | None:
            return None if items is None else tuple(x for i in items if (x := at_config(here, i)) is not None)

        def in_project(leaf: str, value: str | None) -> str | None:
            if value is None or not value.startswith(CONFIG_DIR):
                return value
            return _join(leaf, "./" + value[len(CONFIG_DIR):].lstrip("/"))

        def effective(p: str, seen: frozenset, chain: set[str]) -> dict | None:
            cfg = config(p)
            if cfg is None or p in seen:
                return None
            got: dict = {"paths": None, "paths_dir": None, "base": None, "files": None, "include": None, "exclude": None,
                         "allow_js": None, "check_js": None, "out_dir": None, "declaration_dir": None}
            for ext in reversed(cfg.extends):  # later entries of an extends array win
                if not ext.startswith((".", "/")):
                    continue  # a package's config (@tsconfig/node20): no aliases of the project's
                target = _join(posixpath.dirname(p), ext)
                if target is None:
                    continue
                tried = [target] if target.endswith(".json") else [target, target + ".json"]
                chain.update(tried)
                inherited = effective(next((t for t in tried if t in json_paths), tried[-1]), seen | {p}, chain)
                for k, v in (inherited or {}).items():
                    if got[k] is None and v is not None and k != "paths_dir":
                        got[k] = v
                        if k == "paths":
                            got["paths_dir"] = inherited["paths_dir"]
            here = posixpath.dirname(p)
            if cfg.base_url is not None:
                got["base"] = at_config(here, cfg.base_url)
            if cfg.paths is not None:
                got["paths"], got["paths_dir"] = cfg.paths, here
            if cfg.allow_js is not None:
                got["allow_js"] = cfg.allow_js
            if cfg.check_js is not None:
                got["check_js"] = cfg.check_js
            for k in ("out_dir", "declaration_dir"):  # each its own option, relative to the config setting it
                if getattr(cfg, k) is not None:
                    got[k] = at_config(here, getattr(cfg, k))
            for k in ("files", "include", "exclude"):
                if getattr(cfg, k) is not None:
                    got[k] = rebase(here, getattr(cfg, k))
            return got

        out: dict[str, TsProject] = {}
        todo = sorted(configs)
        named = set(configs)  # every config a project can be read from: by name, or referenced
        while todo:
            p = todo.pop(0)
            chain: set[str] = set()
            got = effective(p, frozenset(), chain)
            if got is None:
                continue
            here = posixpath.dirname(p)
            got["base"] = in_project(here, got["base"])
            for k in ("files", "include", "exclude"):
                if got[k] is not None:
                    got[k] = tuple(x for v in got[k] if (x := in_project(here, v)) is not None)
            # targets resolve against baseUrl when set, else the folder of the config defining paths;
            # a `${configDir}` target against this config's folder
            tbase = got["base"] if got["base"] is not None else (got["paths_dir"] or "")
            aliases = tuple((pat, tuple(x for t in targets if (x := (in_project(here, t) if t.startswith(CONFIG_DIR)
                                                                         else _join(tbase, t))) is not None), "")
                            for pat, targets in (got["paths"] or {}).items())
            refs = tuple(r if r.endswith(".json") else posixpath.join(r, "tsconfig.json")
                         for x in parsed[p].references if (r := _join(here, x)) is not None)  # type: ignore[union-attr]
            files = frozenset(got["files"] or ())
            include = got["include"] if got["include"] is not None else (() if got["files"] is not None else
                                                                          (posixpath.join(here, "**/*") if here else "**/*",))
            # tsc's default exclude: the package folders and the build's output (outDir, declarationDir)
            exclude = got["exclude"] if got["exclude"] is not None else tuple(
                posixpath.join(here, x) if here else x for x in TS_DEFAULT_EXCLUDE) + tuple(
                (d + "/**/*" if d else "**/*") for k in ("out_dir", "declaration_dir")  # a folder, dotted or not
                if (d := in_project(here, got[k])) is not None)
            # allowJs: as set, else checkJs (which turns it on), else jsconfig.json's default
            allow = next((v for v in (got["allow_js"], got["check_js"] or None) if v is not None),
                         posixpath.basename(p) == "jsconfig.json")
            out[p] = TsProject(aliases, got["base"], files, include, exclude, refs, tuple(sorted(chain)), allow)
            for r in refs:  # a referenced config may have any name (project.json)
                if r in json_paths and r not in named:
                    named.add(r)
                    todo.append(r)
        return out, frozenset(named)

    def _ts_project(self, importer: str) -> tuple[str | None, tuple[str, ...]]:
        """(the project config governing the importer, every config read deciding it):
        _ts_patterns', else the first config seen there whose program (_program) pulls the
        importer in through an import of one of its files, as tsc does."""
        return self._ts_membership(importer)[:2]  # type: ignore[return-value]

    def _ts_membership(self, importer: str) -> tuple[str | None, tuple[str, ...], bool]:
        """_ts_project's answer and whether it is unknown: a program that might pull the importer
        in can't be listed (_program), before one that does."""
        found, seen, stop = self._ts_patterns(importer)
        unsure = False
        if found is None and not stop and importer in self.source_scope():
            for p in seen:
                if p not in self.js_projects:
                    continue
                files, uncertain = self._program(p)  # type: ignore[misc]
                if importer in files:
                    found = p
                    break
                unsure = unsure or uncertain
        return found, seen, unsure and found is None

    def _ts_patterns(self, importer: str) -> tuple[str | None, tuple[str, ...], bool]:
        """(the project config whose patterns govern the importer, every config read deciding it,
        whether a config that can't be read stopped the search), as TypeScript's editor service
        finds a file's project: from the importer's folder up, the
        folder's tsconfig.json, then its jsconfig.json, when it governs the file (files, include,
        exclude, allowJs) or the first config it references (depth first, any file name) does;
        other tsconfig.*.json files govern only through references. None when there is none, or when a config on the way can't be read
        (consulted then names it: the answer is unknown)."""
        if importer in self._js_cache:
            return self._js_cache[importer]
        seen: list[str] = []
        found: str | None = None
        d = posixpath.dirname(importer)
        while True:
            stop = False
            for p in (posixpath.join(d, n) for n in ("tsconfig.json", "jsconfig.json")):
                if p not in self.js_names:
                    continue
                seen.append(p)
                proj = self.js_projects.get(p)
                if proj is None:
                    stop = True  # it can't be read: it might be the file's project (unknown)
                    break
                found = p if proj.governs(importer, self.files.__contains__) else self._ts_referenced(proj.refs, importer, seen, {p})
                if found is not None:
                    break
            if found is not None or stop or not d:
                break
            d = posixpath.dirname(d)
        self._js_cache[importer] = (found, tuple(seen), stop)
        return self._js_cache[importer]

    def _ts_referenced(self, refs: tuple[str, ...], importer: str, seen: list[str], visited: set[str]) -> str | None:
        """The first config, in reference order and depth first (a solution's references'
        references), that governs the importer; every config read is added to `seen` (a
        malformed one before the match: it might have claimed the file, so the answer depends on it)."""
        for r in refs:
            if r in visited or r not in self.js_names:
                continue
            visited.add(r)
            seen.append(r)
            rp = self.js_projects.get(r)
            if rp is None:
                continue
            if rp.governs(importer, self.files.__contains__):
                return r
            if (deeper := self._ts_referenced(rp.refs, importer, seen, visited)) is not None:
                return deeper
        return None

    def _chain_for(self, importer: str) -> tuple[str, ...]:
        """Every config file deciding the importer's project, and the files their extends chains read."""
        _found, seen = self._ts_project(importer)
        return tuple(sorted({*seen, *(c for p in seen if (proj := self.js_projects.get(p)) for c in proj.chain)}))

    # -- queries (importer: the importing file's repo-relative path)

    def _py_resolves(self, base: str, parts: list[str], names: tuple[str, ...], known: frozenset[str] | set[str]) -> bool:
        top = f"{base}/{parts[0]}" if base else parts[0]
        if top + ".py" in self.files or top + "/__init__.py" in self.files:
            return True
        if top in self.py_dirs and parts[0] not in self.py_declared and parts[0] not in known:
            for sub in (parts[1:2] or names):  # a namespace folder: only what it holds
                q = f"{top}/{sub}"
                if q + ".py" in self.files or q in self.py_dirs:
                    return True
        return False

    def python_project(self, importer: str) -> str:
        """The importing file's Python project folder (D48): the nearest above it with a
        pyproject.toml, setup.py or setup.cfg, else the repository ("")."""
        folder = posixpath.dirname(importer)
        while folder and folder not in self.py_projects:
            folder = posixpath.dirname(folder)
        return folder if folder in self.py_projects else ""

    def python(self, importer: str, module: str, names: tuple[str, ...] = (),
               known: frozenset[str] | set[str] = frozenset()) -> bool:
        """`import module` (or `from module import names`) in the file at `importer` is the
        project's own. `known`: top-level modules the taxonomy knows as third-party, which a
        namespace folder never makes local."""
        parts = module.split(".")
        folder = posixpath.dirname(importer)
        if (cached := self._py_cache.get(folder)) is None:
            project = self.py_projects.get(self.python_project(importer)) or _PyProject(("", "src"), frozenset())
            # The importing file's folder is on sys.path only when the file runs as a script: never
            # inside a regular package, where `from celery import Celery` in proj/celery.py or a
            # sibling module is the installed library (siblings are imported relatively there).
            script_dir = () if f"{folder}/__init__.py".lstrip("/") in self.files else (folder,)
            cached = self._py_cache[folder] = (tuple(sorted({*script_dir, *project.bases})), project.names)
        bases, listed = cached
        if parts[0] in listed:
            return True
        return any(self._py_resolves(b, parts, names, known) for b in bases)

    def _ts_for(self, importer: str) -> tuple:
        """((aliases, baseUrl folder),) of the importer's project config (_ts_project), or ()."""
        found, _seen = self._ts_project(importer)
        return ((self.js_projects[found].aliases, self.js_projects[found].base),) if found else ()

    def _ts_file(self, path: str) -> bool:
        return self._ts_target(path) is not None

    def _ts_target(self, path: str) -> str | None:
        """The repository file a module path resolves to by TypeScript's rules (D48), in its
        order: the path as a file (its TypeScript substitutes, x.js -> x.ts; itself; path + an
        extension), then as a folder: its package.json's types, typings or main (resolved the
        same way, once), then its index files (review 15: the entry point comes first). None: no
        file of the repository, which leaves the specifier to node_modules."""
        return self._ts_resolution(path)[0]

    def _ts_resolution(self, path: str) -> tuple[str | None, bool]:
        """(_ts_target, whether that is unknown): a folder whose package.json can't be read may
        name an entry point that comes before anything found after it (D55)."""
        hit = next((c for c in ts_file_candidates(path) if c in self.files), None)
        if hit is not None:
            return hit, False
        if posixpath.join(path, "package.json").lstrip("/") in self.unknown:
            return None, True
        if (e := self.js_entry.get(path)) is not None:
            hit = next((c for c in ts_candidates(e) if c in self.files), None)
        if hit is None:
            hit = next((c for c in ts_index_candidates(path) if c in self.files), None)
        return hit, False

    def js_resolve(self, importer: str, spec: str, projects: tuple | None = None) -> str | None:
        """The one module resolver (review 14): the repository file `spec`, written in the file at
        `importer`, resolves to, as tsc resolves it; None when it is left to node_modules. A
        relative or absolute specifier from the importer's folder; a bare one through the
        project's compilerOptions.paths (its winning pattern's targets, in order: the first that
        resolves is the module, the others are never read) and then baseUrl. `projects`:
        ((aliases, baseUrl folder),) to resolve with, by default the importer's own project's.
        Both the import evidence (javascript) and the files a project pulls in (_program) read it."""
        return self.js_resolution(importer, spec, projects)[0]

    def js_resolution(self, importer: str, spec: str, projects: tuple | None = None) -> tuple[str | None, bool]:
        """(js_resolve's answer, whether it is unknown: a step on the way read a package.json
        that can't be read, before anything resolved)."""
        if spec.startswith((".", "/")):
            base = _join(posixpath.dirname(importer), spec.lstrip("/") if spec.startswith("/") else spec)
            return (None, False) if base is None else self._ts_resolution(base)
        for path in _resolve_aliases(self._ts_for(importer) if projects is None else projects, spec):
            hit, unknown = self._ts_resolution(path)
            if hit is not None or unknown:
                return hit, unknown
        return None, False

    def javascript(self, importer: str, spec: str) -> bool:
        """The bare specifier `spec` in the file at `importer` names the project's own code."""
        if spec.startswith("#"):
            return True
        if spec.startswith("node:"):
            return False
        parts = spec.split("/")
        package = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
        if any(package in names and self._js_visible(importer, scope) for scope, names in self.js_scoped):
            return True
        return self.js_resolve(importer, spec) is not None

    def go(self, importer: str, path: str) -> bool:
        """The Go import path is in one of the project's own modules visible from `importer`."""
        for m, scope, root in self.go_scoped:
            if not _under(importer, scope):
                continue
            if path == m:
                return True
            if path.startswith(m + "/") and _join(root, path[len(m) + 1:]) in self.dirs:
                return True  # a package folder of that module holding the project's own files
        return False

    def rust(self, importer: str, crate: str) -> bool:
        """The crate a Rust `use`/`extern crate` names is one of the project's own, from `importer`."""
        return any(crate in names and _under(importer, scope) for scope, names in self.rust_scoped)


LocalModules.EMPTY = LocalModules()  # type: ignore[attr-defined]


# ----------------------------------------------------------------------------- evidence per node

@dataclass
class Evidence:
    kind: str
    path: str  # node-relative file (for kind "inferred": "built_on:<technology>")
    eco: str | None  # the ecosystem it was found in (None: no language of its own)
    locs: list[Loc] = field(default_factory=list)  # supporting lines (internal only)
    package: tuple[str, str] | None = None  # (registry, name) for package evidence
    anchor: str | None = None  # where in the file (scripts.build, tool.ruff, dependencies.x)
    # Contributor scope (D14): why Git couldn't attribute any of its lines, when none was the
    # selected identities' and some couldn't be attributed. Kept as a flag, never a use signal.
    unattributed: str | None = None

    @property
    def ref(self) -> str:
        """The safe, non-anonymised ref (make_ref)."""
        return self.path if self.kind == "inferred" else make_ref(self.path, self.anchor)

    @property
    def use(self) -> bool:
        """A use signal: more than a declaration. A container image in compose or a Dockerfile is run."""
        return self.kind in USE_KINDS or (self.package is not None and self.package[0] == "docker")

    @property
    def confirms(self) -> bool:
        """A use signal that can confirm use: attributed (D14)."""
        return self.use and self.unattributed is None

    def artifact(self, refs: Callable[[str, str | None], str] | None = None) -> dict:
        """The artifact's evidence item; `refs` (a RefMaker for the node) builds the ref, e.g.
        anonymised. A built_on inference's ref names a taxonom technology, never a path."""
        if self.kind == "inferred" or refs is None:
            return {"kind": self.kind, "ref": self.ref}
        return {"kind": self.kind, "ref": refs(self.path, self.anchor)}


@dataclass
class Pin:
    tid: str
    registry: str
    package: str
    anchor: str | None
    eco: str | None
    loc: Loc


class NodeEvidence:
    """What one project node's files say about technologies, before placement on the matrix."""

    def __init__(self, node: str):
        self.node = node
        self.evidence: dict[str, dict[tuple[str, str], Evidence]] = {}  # tech -> (kind, ref) -> evidence
        self.imports: dict[str, dict[str, list[Loc]]] = {}  # ecosystem -> import key -> locations
        # an import location -> the statements it stands for: (first line, last line, identity)
        self.statements: dict[Loc, set[tuple[int, int, str | None]]] = {}
        self.commands: dict[str, list[tuple[str, str | None, Loc]]] = {}  # command -> [(path, anchor, location)]
        self.pins: list[Pin] = []  # frozen requirements pins, decided once imports are known
        self.frozen_unmatched: list[tuple[str, str, Loc]] = []
        self.pins_decided = False
        self.unconfirmed: list[tuple[Loc, dict]] = []  # frozen pins no import confirmed, and where
        self.unmatched: dict[str, list[Loc]] = {}  # "registry:package" -> declarations
        self.utilities_hidden: set[str] = set()
        self.transitive_skipped = 0
        self.own_packages: set[tuple[str, str]] = set()
        self.incomplete: dict[str, int] = {}  # check -> unread inputs ("imports:<eco>", "commands", "manifests", "context:<eco>")
        self.unsettled: set[tuple[str, str, str]] = set()  # imports whose resolution context is unknown (D55)
        self.unreadable: list[dict] = []  # manifests whose parser gave up, and why (report only)
        self.unplaced: list[dict] = []
        # Contributor scope (D14): imports and commands Git couldn't attribute -> why
        self.unattributed: dict[Loc, str] = {}
        # requirements -r includes (repo path of the including file, target as written), and the
        # files that may be included, kept until link_declarations: repo path -> (rel, text)
        self.req_includes: list[tuple[str, str]] = []
        self.req_candidates: dict[str, tuple[str, str]] = {}
        self.req_read: set[str] = set()  # manifests already read (repo paths)

    def add(self, tid: str, kind: str, path: str, eco: str | None, at: Loc,
            package: tuple[str, str] | None = None, anchor: str | None = None) -> None:
        items = self.evidence.setdefault(tid, {})
        key = (kind, make_ref(path, anchor))
        ev = items.get(key)
        if ev is None:
            ev = items[key] = Evidence(kind, path, eco, [], package, anchor)
        if at not in ev.locs:
            ev.locs.append(at)

    @property
    def unconfirmed_pins(self) -> list[dict]:
        """Frozen pins no import confirms (report items); one Git couldn't attribute in contributor
        scope says why under "unattributed" (D26)."""
        return [dict(item, unattributed=self.unattributed[at]) if at in self.unattributed else item
                for at, item in self.unconfirmed]

    def unattributed_unmatched(self) -> dict[str, str]:
        """Unmatched dependencies kept only because Git couldn't attribute them: name -> why (D26)."""
        return {name: self.unattributed[locs[0]] for name, locs in sorted(self.unmatched.items())
                if all(at in self.unattributed for at in locs)}

    def miss(self, check: str) -> None:
        self.incomplete[check] = self.incomplete.get(check, 0) + 1

    def locations(self) -> set[Loc]:
        """Every supporting location retain() would test (to know which files to blame)."""
        out = {at for items in self.evidence.values() for ev in items.values() for at in ev.locs}
        out.update(at for keys in self.imports.values() for locs in keys.values() for at in locs)
        out.update(c[2] for cmds in self.commands.values() for c in cmds)
        out.update(p.loc for p in self.pins)
        out.update(at for at, _ in self.unconfirmed)
        out.update(f[2] for f in self.frozen_unmatched)
        out.update(at for locs in self.unmatched.values() for at in locs)
        return out

    def retain(self, keep: Callable[[Loc], bool | None], why: Callable[[Loc], str | None] | None = None) -> None:
        """Keep only evidence and signals whose supporting lines pass `keep` (contributor scope:
        lines Git attributes to the selected identities). Call before observations(). `keep` says
        True (a selected identity's line), False (another author's: removed) or None (Git couldn't
        attribute it); `why` gives the reason for a None ("time_budget", "shallow_boundary",
        "ignored_revision", "unreadable_history", "no_history", "blame_failed").

        D14: evidence with no True line and some None line stays, flagged Evidence.unattributed
        (the first None line's reason); imports and commands on None lines stay too, listed in
        self.unattributed. Neither is ever a use signal: use_state makes such a row not_checked,
        "Git couldn't attribute (<why>): <kind>: <ref>", never found."""
        def reason(at: Loc) -> str:
            return (why(at) if why else None) or "unknown"

        for tid in list(self.evidence):
            for key, ev in list(self.evidence[tid].items()):
                verdicts = [(at, keep(at)) for at in ev.locs]
                mine = [at for at, ok in verdicts if ok]
                unknown = [at for at, ok in verdicts if ok is None]
                if mine:
                    ev.locs = mine
                elif unknown:
                    ev.locs, ev.unattributed = unknown, reason(unknown[0])
                else:
                    del self.evidence[tid][key]
            if not self.evidence[tid]:
                del self.evidence[tid]

        def kept(at: Loc) -> bool:
            ok = keep(at)
            if ok is None:
                self.unattributed[at] = reason(at)
            return ok is not False

        for keys in self.imports.values():
            for k in list(keys):
                keys[k] = [at for at in keys[k] if kept(at)]
                if not keys[k]:
                    del keys[k]
        for name in list(self.commands):
            self.commands[name] = [c for c in self.commands[name] if kept(c[2])]
            if not self.commands[name]:
                del self.commands[name]
        # D26: pins, frozen pins, unconfirmed pins and unmatched dependencies Git couldn't
        # attribute stay too, flagged in self.unattributed.
        self.pins = [p for p in self.pins if kept(p.loc)]
        self.unconfirmed = [u for u in self.unconfirmed if kept(u[0])]
        self.frozen_unmatched = [f for f in self.frozen_unmatched if kept(f[2])]
        self.unmatched = {k: v for k, v in ((k, [at for at in v if kept(at)]) for k, v in self.unmatched.items()) if v}


def is_vendored(repo_rel: str, vendored: Callable[[str], bool] | None, attrs: Mapping[str, str] | None = None) -> bool:
    """Third-party code (D5, D6): .gitattributes linguist-vendored decides when set (=false
    rescues); otherwise Linguist's vendored paths, except the repository's own tooling."""
    flag = (attrs or {}).get("linguist-vendored")
    if flag in loc.TRUE:
        return True
    if flag in loc.FALSE:
        return False
    return bool(vendored and vendored(repo_rel)) and not _own_tooling(repo_rel)


@functools.lru_cache(maxsize=1 << 16)
def _own_tooling(repo_rel: str) -> bool:
    """The repository's own tooling (OWN_TOOLING), by path alone: asked again at every revision."""
    return OWN_TOOLING.search(repo_rel) is not None


def needs_text(rel: str, name: str, parent: str, tax: Taxonomy, override: str | None = None) -> bool:
    """Whether evidence collection reads this file's content."""
    if tax.content_decides(rel, override):
        return True  # its language (maybe one with imports) is settled by the content
    lang = tax.resolve_language(rel, None, override)
    return (is_manifest(name, parent) or name == "pyproject.toml" or script_source(rel, name) is not None
            or bool(lang and (tax.eco_of_lang.get(lang) or lang in COMPONENT_LANGS))
            or name.lower().endswith(loc.NOTEBOOK_EXT)
            or "." not in name.lstrip(".")  # an extension-less script may have a shell shebang
            or bool(REQ_CANDIDATE.search(name)))


def import_eligible(rel: str, name: str, tax: Taxonomy, vendored: Callable[[str], bool] | None,
                    attrs: Mapping[str, str] | None = None) -> bool:
    """Source files whose imports count: not minified/lock/map files (vendor.files) and not
    third-party code (is_vendored). Documentation and examples still count."""
    if any(fnmatch.fnmatch(name, g) for g in tax.vendor_files):
        return False
    return not is_vendored(rel, vendored, attrs)


def add_manifest(ne: NodeEvidence, tax: Taxonomy, rel: str, manifest: Manifest, lines: _Lines) -> None:
    """A parsed manifest's declarations as evidence (or pins, or unmatched dependencies)."""
    ne.transitive_skipped += manifest.transitive
    for dep in manifest.deps:
        # The declaration's own lines, as parsed; none pinned: never attributable.
        tokens = dep.tokens or (None,) * len(dep.spans)
        registry, pkg = dep.registry, dep.package
        fact = package_fact(registry, pkg)
        locs = ([lines.loc(rel, a, b, t, fact) for (a, b), t in zip(dep.spans, tokens)]
                or [Loc(rel, UNPINNED, UNPINNED, None, fact)])
        dep_eco = "shared" if registry == "docker" else tax.eco_of_registry.get(registry)
        matched = tax.match_package(registry, pkg)
        if manifest.frozen:  # decided once the node's imports are known (one line per pin)
            if matched:
                ne.pins.extend(Pin(tid, registry, pkg, dep.anchor, dep_eco, locs[0]) for tid in matched)
            elif not tax.is_utility(registry, pkg):
                ne.frozen_unmatched.append((registry, pkg, locs[0]))
            continue
        for tid in matched:
            for at in locs:
                ne.add(tid, "package", rel, dep_eco, at, (registry, pkg), dep.anchor)
        if matched:
            continue
        if tax.is_utility(registry, pkg):
            ne.utilities_hidden.add(f"{registry}:{pkg}")
        else:
            ne.unmatched.setdefault(f"{registry}:{pkg}", []).extend(locs)


def collect(ne: NodeEvidence, tax: Taxonomy, repo_rel: str, rel: str, name: str, parent: str, text: str | None,
            exists: Callable[[str], bool], vendored: Callable[[str], bool] | None = None,
            syntaxes: loc.Syntaxes | None = None, language: str | None | object = AUTO,
            override: str | None = None, *, attrs: Mapping[str, str] | None = None,
            local: "LocalModules | None" = None) -> None:
    """Add one file's evidence to its node. rel is node-relative (refs), repo_rel repo-relative.
    text is None when the file couldn't be read (oversize, unreadable, past the file cap).
    `language` is the file's one resolved language (Taxonomy.resolve_language: .gitattributes
    `override`, name, extension, content), the same the line counts use; AUTO resolves it here.
    `attrs` are the file's .gitattributes linguist-* values (linguist-vendored=false rescues a
    path Linguist calls vendored). A vendored file gives no evidence of any kind (D5). A file
    whose language stays unknown is an incomplete import check for every ecosystem its candidate
    languages belong to. A parser that gives up (malformed or too deeply nested input) makes its
    check incomplete; it never stops the scan. `local` (D37, LocalModules: the repository's own
    modules) makes an import that resolves inside the project no evidence; declarations still
    count. None: no repository context (only relative and `#` imports are the project's own)."""
    if is_vendored(repo_rel, vendored, attrs):
        return
    if text is not None:
        text = strip_bom(text)
    syntaxes = syntaxes or loc.Syntaxes(tax.languages)
    lang = tax.resolve_language(repo_rel, text, override) if language is AUTO else language
    eco = tax.eco_of_lang.get(lang) if isinstance(lang, str) else None
    lines = _Lines(text)
    for tid in tax.match_files(rel, name):
        ne.add(tid, "file", rel, eco, Loc(rel, 0, 0, None, FactKey("file", tid)))  # e.g. playwright.config.ts

    if is_manifest(name, parent):
        if text is None:
            ne.miss("manifests")
        else:
            path = PurePosixPath(repo_rel)
            for registry, own in declared_names(path, text):
                ne.own_packages.add((registry, pkg_key(registry, own)))
            manifest = read_manifest(path, rel, text, exists=lambda p: exists(str(p)),
                                     local_target=local.own_target if local is not None else None)
            if manifest.error:
                ne.miss("manifests")
                ne.unreadable.append({"path": rel, "reason": manifest.error})
            add_manifest(ne, tax, rel, manifest, lines)
            ne.req_read.add(repo_rel)
            ne.req_includes.extend((repo_rel, inc) for inc in manifest.includes)
    elif text is not None and REQ_CANDIDATE.search(name) and len(text) <= 256 * 1024 and looks_like_requirements(text):
        ne.req_candidates[repo_rel] = (rel, text)

    if name == "pyproject.toml" and text is not None:
        for section, first, last, token in tool_entries(text):  # one location per configuring line
            for tid in tax.match_package("pypi", section):
                ne.add(tid, "config", rel, "python", lines.loc(rel, first, last, token, FactKey("config", section)),
                       anchor=f"tool.{section}")

    if (src := script_source(repo_rel, name, text)) is not None:
        if text is None:
            ne.miss("commands")
        else:
            try:
                scripts = list(src.extract(text))
            except (ShellError, RecursionError, MemoryError):
                ne.miss("commands")  # e.g. a package.json that isn't JSON: its scripts weren't read
                scripts = []
            for script in scripts:
                try:
                    found = script.commands()
                except ShellError:  # unbalanced quotes: no command read from it, and said so
                    ne.miss("commands")
                    continue
                anchor = script.anchor or None
                for cmd, line in found:  # each on the line of its own command word
                    at = lines.loc(rel, line, line, cmd, command_fact(cmd, tax))
                    # Only recorded: a command confirms a technology the repository detects
                    # otherwise; it never detects one on its own (D18, link_declarations).
                    ne.commands.setdefault(cmd, []).append((rel, anchor, at))

    if not import_eligible(repo_rel, name, tax, None):
        return
    known = python_known(tax) if local is not None else frozenset()
    if name.lower().endswith(loc.NOTEBOOK_EXT):
        notebook_imports(ne, tax, rel, text, syntaxes, local, repo_rel)
    elif lang in COMPONENT_LANGS:
        if text is None:
            ne.miss("imports:javascript")
            return
        regions, ok = component_scripts(lang, text)  # type: ignore[arg-type]
        if not ok:
            ne.miss("imports:javascript")
        for sl, region in regions:
            for h in source_imports(sl, region, local=local, path=repo_rel)[0]:
                key, line, token = h
                if _settled(ne, local, "javascript", key, repo_rel):
                    add_import(ne, tax, "javascript", key, lines.loc(rel, line, line, token), _hit(h))
    elif eco and lang:
        if text is None:
            ne.miss(f"imports:{eco}")
            return
        found, complete = source_imports(lang, text, syntaxes.get(lang), local=local, path=repo_rel,  # type: ignore[arg-type]
                                         known=known)
        if not complete:
            ne.miss(f"imports:{eco}")
        for h in found:
            key, line, token = h
            if _settled(ne, local, eco, key, repo_rel):
                add_import(ne, tax, eco, key, lines.loc(rel, line, line, token), _hit(h))
    elif lang is None and not override:
        # No language to read it as (content unread, or several candidates and nothing settles
        # it): any import ecosystem one of its candidate languages has could be confirmed here.
        if text is not None and tax.content_excludes(repo_rel, text):
            return  # another format (a Qt .ts catalogue): no imports in it
        for e in sorted({tax.eco_of_lang[l] for l in tax.candidate_languages(repo_rel) if l in tax.eco_of_lang}):
            ne.miss(f"imports:{e}")


_KNOWN: dict[int, frozenset[str]] = {}


def python_known(tax: Taxonomy) -> frozenset[str]:
    """Top-level Python modules the taxonomy knows as third-party (its import names): a namespace
    folder never makes one local (D45)."""
    if (out := _KNOWN.get(id(tax))) is None:
        names = {k[1] for k in tax.by_import if k[0] == "python"}
        names |= {n for spec in tax.import_names.values() for n in spec.get("python", [])}
        out = _KNOWN[id(tax)] = frozenset(n.split(".")[0] for n in names)
    return out


def _settled(ne: NodeEvidence, local: "LocalModules | None", eco: str, key: str, path: str) -> bool:
    """Whether an import's resolution is known (D55). One whose context is unknown (a config it
    depends on couldn't be read or parsed) is no evidence and leaves the check incomplete."""
    if local is not None and local.unknown_for(FactKey("import", f"{eco}:{key}"), path):
        if (eco, path, key) not in ne.unsettled:
            ne.unsettled.add((eco, path, key))
            ne.miss(f"context:{eco}")
        return False
    return True


def add_import(ne: NodeEvidence, tax: Taxonomy, eco: str, key: str, at: Loc,
               statement: tuple[int, int, str | None] | None = None) -> None:
    at = at._replace(fact=FactKey("import", f"{eco}:{key}"))
    ne.imports.setdefault(eco, {}).setdefault(key, []).append(at)
    if statement is not None:
        ne.statements.setdefault(at, set()).add(statement)
    for tid in tax.by_import.get((eco, key), []):
        ne.add(tid, "import", at.path, eco, at)


def package_fact(registry: str, pkg: str) -> FactKey:
    return FactKey("package", f"{registry}:{pkg_key(registry, pkg)}")


def command_fact(cmd: str, tax: Taxonomy) -> FactKey:
    tids = tax.by_command.get(cmd) or ([cmd] if cmd in tax.techs else None)
    return FactKey("command", ",".join(sorted(set(tids))) if tids else f"word:{cmd}")


IMPORT_REGISTRY = {eco: registry for registry, eco in IMPORT_ECOSYSTEM.items()}


def fact_technologies(fact: FactKey, tax: Taxonomy) -> frozenset[str]:
    """The technology ids a fact can support (D23's technology fallback), so FactKey stays opaque
    outside this module. From the fact alone, without the repository's declarations: a package's
    matches; an import's taxonomy imports or the package of that name; a command's technologies,
    or for an unclaimed word the packages it is the bin name of; a [tool.X] table's PyPI match;
    a detect.files match's technology."""
    kind, key = fact
    if kind == "file":
        return frozenset([key]) if key in tax.techs else frozenset()
    if kind == "config":
        return frozenset(tax.match_package("pypi", key))
    if kind == "package":
        registry, _, name = key.partition(":")
        return frozenset(tax.match_package(registry, name))
    if kind == "import":
        eco, _, mod = key.partition(":")
        out = set(tax.by_import.get((eco, mod), []))
        out |= {tid for tid, names in tax.import_names.items() if mod in names.get(eco, [])}
        if (registry := IMPORT_REGISTRY.get(eco)) and registry != "pypi":
            out |= set(tax.match_package(registry, mod.replace("_", "-") if registry == "cargo" else mod))
        return frozenset(out)
    if kind == "command":
        if key.startswith("word:"):
            word = key[5:]
            return frozenset(t for r in ("npm", "pypi", "cargo") for t in tax.match_package(r, word))
        return frozenset(t for t in key.split(",") if t in tax.techs)
    return frozenset()


_SYNTAXES: dict[int, loc.Syntaxes] = {}


def file_facts(path: str, text: str | None, tax: Taxonomy, *, vendored: bool | Callable[[str], bool],
               attrs: Mapping[str, str] | None, lang: str | None = None,
               syntaxes: loc.Syntaxes | None = None, local: "LocalModules | None" = None) -> dict[FactKey, Loc]:
    """The facts one version of a file states (D13, D21), each with the first location stating it.

    A fact's input is (path, content, attributes at that commit). Pure: the result depends only
    on the arguments; nothing is cached by content. It runs collect(), the HEAD scan's own
    extraction, on a scratch node, so a fact is true here exactly when the HEAD scan would make
    evidence (or an import, command, pin or unmatched dependency) from it; every Loc the HEAD
    scan holds has .fact set to one of these keys.

    - path: the file's repo-relative path in that version (it decides manifest type, script
      source, language and Linguist's vendored paths); Locs carry it.
    - vendored (required, D21): whether that version is third-party code. Pass Linguist's path
      rule (`rules.vendored`, a callable): it is combined with `attrs` by is_vendored, the HEAD
      scan's own path (linguist-vendored=true/false decides when set, the repository's own
      tooling is never vendored). Or pass a bool computed with is_vendored(path, rules.vendored,
      attrs): then it is taken as is. A vendored version states nothing.
    - attrs (required, may be None or {}): that commit's .gitattributes linguist-* values for
      the path (linguist-vendored, linguist-language).
    - lang: the resolved language when the caller knows it (None: resolve from path, attrs'
      linguist-language and content, as the scan does).
    - local (D37): the repository's LocalModules, the same object the HEAD scan passes to
      collect(), so an import of the project's own code is no fact in either. History builds it
      once, from the scanned commit's (HEAD's) layout, and uses it for every older version: an
      import's locality is judged against the project as it is now (D13 consistency). None: no
      repository context.
    A requirements file only another one includes (base.txt) states its packages here; at HEAD
    they count once something includes it. Facts of a file nobody can read (text None) are empty."""
    ne = _collected(path, text, tax, vendored=vendored, attrs=attrs, lang=lang, syntaxes=syntaxes, local=local)
    if ne is None:
        return {}
    out: dict[FactKey, Loc] = {}
    for at in sorted(ne.locations(), key=lambda l: (l.first, l.last, l.token or "", l.fact or ("", ""))):
        if at.fact is not None:
            out.setdefault(at.fact, at)
    return out


def _collected(path: str, text: str | None, tax: Taxonomy, *, vendored: bool | Callable[[str], bool],
               attrs: Mapping[str, str] | None, lang: str | None = None, syntaxes: loc.Syntaxes | None = None,
               local: "LocalModules | None" = None) -> "NodeEvidence | None":
    """collect() over one version of one file on a scratch node (file_facts' contract); None when
    that version is vendored."""
    attrs = dict(attrs or {})
    if isinstance(vendored, bool):
        if vendored:
            return None
        attrs.pop("linguist-vendored", None)  # already decided by the caller
        rule: Callable[[str], bool] | None = None
    else:
        rule = vendored
    if is_vendored(path, rule, attrs):
        return None
    ne = NodeEvidence("")
    name = posixpath.basename(path)
    parent = posixpath.basename(posixpath.dirname(path))
    if syntaxes is None:
        syntaxes = _SYNTAXES.get(id(tax)) or _SYNTAXES.setdefault(id(tax), loc.Syntaxes(tax.languages))
    override = (attrs or {}).get("linguist-language")
    collect(ne, tax, path, path, name, parent, text, lambda p: False, rule, syntaxes,
            AUTO if lang is None else lang, override, attrs=attrs, local=local)
    for rel, req in ne.req_candidates.values():
        add_manifest(ne, tax, rel, parse_requirements(PurePosixPath(rel), rel, req, exists=lambda p: False), _Lines(req))
    return ne


TOML_HEADER = re.compile(r"\s*\[\[?[^\[\],=\"']*(?:\"[^\"]*\"[^\[\],=\"']*)*\]\]?\s*(?:#.*)?$")  # [table], [[array of tables]]
STATEMENTS_SEP = "\x1f"  # between the identities of several statements on the same lines (fact_occurrences)
Occurrences = dict[tuple[int, int], "str | None"]  # (first line, last line) of a statement -> its identity


def fact_occurrences(path: str, text: str | None, tax: Taxonomy, *, vendored: bool | Callable[[str], bool],
                     attrs: Mapping[str, str] | None, syntaxes: loc.Syntaxes | None = None,
                     local: "LocalModules | None" = None) -> dict[FactKey, Occurrences]:
    """Every occurrence of every fact one version of a file states (review 14), in one pass of the
    HEAD scan's own extraction (file_facts gives each fact's first location): {fact: {(first,
    last): identity}}, each statement with the lines it takes and its identity (Hit.ident: its
    text without comments or layout; None where only its lines tell it, as for a manifest line).
    A whole-file fact (detect.files) is stated on no line: {}. Locations on no line that could be
    pinned are left out."""
    ne = _collected(path, text, tax, vendored=vendored, attrs=attrs, syntaxes=syntaxes, local=local)
    out: dict[FactKey, Occurrences] = {}
    if ne is None:
        return out
    lines = (text or "").split("\n")
    tables: dict[FactKey, list[list[int]]] = {}  # a tool's tables: [first, last] each
    statements: dict[FactKey, set[tuple[int, int, str | None]]] = {}
    for at in sorted(ne.locations(), key=lambda l: (l.first, l.last)):
        if at.fact is None:
            continue
        got = out.setdefault(at.fact, {})
        if at.first == 0 and at.last == 0:
            continue  # the whole file
        if not 0 < at.first <= at.last:
            continue
        if at.fact.kind == "config":
            # one statement per table: its header, and the items of its arrays up to the next
            # header, whose locations are parts of that table, not statements of their own
            mine = tables.setdefault(at.fact, [])
            if not mine or any(TOML_HEADER.match(lines[n]) for n in range(mine[-1][1], min(at.first, len(lines) + 1) - 1)):
                mine.append([at.first, at.last])  # a table header since the last one: another table
            else:
                mine[-1][1] = max(mine[-1][1], at.last)
            continue
        statements.setdefault(at.fact, set()).update(ne.statements.get(at) or {(at.first, at.last, None)})
    for fact, found in statements.items():
        by: dict[tuple[int, int], list[str | None]] = {}
        for first, last, ident in found:
            by.setdefault((first, last), []).append(ident)
        for span, idents in by.items():
            # several statements on the same lines: each keeps its own identity (STATEMENTS_SEP;
            # "" for one told by its lines' text)
            out[fact][span] = idents[0] if len(idents) == 1 else STATEMENTS_SEP.join(sorted(i or "" for i in idents))
    for fact, spans in tables.items():
        out[fact].update(dict.fromkeys((a, b) for a, b in spans))
    return out


IPYTHON_BODY_MAGICS = {"time", "timeit", "capture", "prun", "debug", "python", "python3"}


def _cell_python(source: str) -> str | None:
    """A notebook code cell as Python, lines kept: IPython line magics (%…) and shell escapes
    (!…) become `pass`; a cell magic (%%bash, %%sql…) makes the cell another language (None)."""
    lines = source.split("\n")
    if lines and lines[0].lstrip().startswith("%%"):
        words = lines[0].lstrip()[2:].split(None, 1)
        if not words or words[0] not in IPYTHON_BODY_MAGICS:
            return None
        lines[0] = ""
    out = []
    for ln in lines:
        s = ln.lstrip()
        out.append(ln[:len(ln) - len(s)] + "pass" if s.startswith(("%", "!")) else ln)
    return "\n".join(out)


def notebook_imports(ne: NodeEvidence, tax: Taxonomy, rel: str, text: str | None, syntaxes: loc.Syntaxes,
                     local: "LocalModules | None" = None, repo_rel: str | None = None) -> None:
    """Imports in a notebook's code cells, read as the kernel's language (Python cells with
    IPython magics neutralised). Lines keep their raw file numbers where the layout maps them
    (nbformat's one source line per raw line); otherwise the import counts but can't be
    attributed. A notebook that can't be examined (unreadable, not JSON, an unknown kernel
    language, a cell that doesn't parse and shows no import) is an incomplete check, so a declared
    package whose only use might be there is not_checked rather than not_found."""
    nb = loc.parse_notebook(text) if text is not None else None
    lang = tax.lang_by_name.get(loc.kernel_name(nb).casefold()) if nb is not None else None
    if nb is None or lang is None:
        ne.miss(NOTEBOOK_CHECK)
        return
    eco = tax.eco_of_lang.get(lang)
    if eco is None:
        return  # a language with no ecosystem: no package of ours can be imported there
    lines = _Lines(text)
    for source, rows in loc.code_cells(text, nb):  # type: ignore[arg-type]
        if lang == "python" and (source := _cell_python(source)) is None:  # type: ignore[assignment]
            continue
        found, complete = source_imports(lang, source, syntaxes.get(lang), local=local,
                                         path=rel if repo_rel is None else repo_rel,
                                         known=python_known(tax) if local is not None else frozenset())
        if not complete:
            ne.miss(NOTEBOOK_CHECK)
        for h in found:
            key, line, token = h
            row = lambda n: rows[n - 1] if rows is not None and 0 < n <= len(rows) else UNPINNED  # noqa: E731
            raw = row(line)
            if _settled(ne, local, eco, key, rel if repo_rel is None else repo_rel):
                first, last, ident = _hit(h)
                add_import(ne, tax, eco, key, lines.loc(rel, raw, raw, token),
                           (row(first), row(last), ident) if raw != UNPINNED else None)


def _read_includes(nes: list[NodeEvidence], tax: Taxonomy) -> None:
    """requirements files that other requirements files include (-r base.txt), wherever they are
    in the repository, read as requirements in their own node (chains followed, each file once)."""
    owners = {path: ne for ne in nes for path in ne.req_candidates}
    queue = [(src, inc) for ne in nes for src, inc in ne.req_includes]
    read: set[str] = set().union(*(ne.req_read for ne in nes)) if nes else set()
    while queue:
        src, inc = queue.pop(0)
        target = posixpath.normpath(posixpath.join(posixpath.dirname(src), inc))
        if target in read or target not in owners:
            continue
        read.add(target)
        ne = owners[target]
        rel, text = ne.req_candidates[target]
        manifest = parse_requirements(PurePosixPath(target), rel, text, exists=lambda p: False)
        add_manifest(ne, tax, rel, manifest, _Lines(text))
        queue.extend((target, i) for i in manifest.includes)


def link_declarations(nes: list[NodeEvidence], tax: Taxonomy) -> None:
    """Imports and commands that use a package some node of the repository declares become
    evidence for that package's technology, in the node where they are written. Call once per
    repository, after every file is collected and before contributor scope filters evidence by
    author: what an import means comes from all of the repository's declarations, while each
    supporting line is still attributed on its own (the import to whoever wrote the import).
    requirements -r includes are read first, so their declarations count too."""
    _read_includes(nes, tax)
    for ne in nes:
        ne.req_candidates = {}  # their texts are no longer needed
        confirm_pins(ne, tax)  # D26: against the node's imports before any author filter
    declared: dict[tuple[str, tuple[str, str]], str | None] = {}  # (tech, (registry, package)) -> eco
    for ne in nes:
        for tid, items in ne.evidence.items():
            for ev in items.values():
                if ev.kind == "package" and ev.package is not None:
                    declared.setdefault((tid, ev.package), ev.eco)
    # D18, D27: commands confirm any technology the repository detects by a declaration, its
    # configuration or its files (never one they name alone: `cap` is also Capistrano's).
    detected: dict[str, str | None] = {}  # tech -> ecosystem of the detecting evidence
    packages: dict[str, set[tuple[str, str]]] = {}  # tech -> its declared packages
    for ne in nes:
        for tid, items in ne.evidence.items():
            for ev in items.values():
                if ev.kind in ("package", "config", "file"):
                    detected.setdefault(tid, ev.eco)
                if ev.kind == "package" and ev.package is not None:
                    packages.setdefault(tid, set()).add(ev.package)
    for ne in nes:
        for (tid, (registry, pkg)), eco in sorted(declared.items(), key=lambda kv: (kv[0][0], kv[0][1])):
            if registry == "docker":
                continue  # an image in compose or a Dockerfile is run: already a use signal
            status, hits = _import_hits(registry, pkg, tid, tax, ne)
            for _key, at in hits if status == "ok" else []:
                ne.add(tid, "import", at.path, eco, at)
        for tid, eco in sorted(detected.items()):
            for name in sorted(command_names(tid, packages.get(tid, set()), tax)):
                for path, anchor, at in ne.commands.get(name, []):
                    # a package.json script runs in the npm toolchain: where a technology only a
                    # file detects (tauri.conf.json) and several ecosystems claim is placed
                    here = eco or SCRIPT_ECOSYSTEM.get(posixpath.basename(path))
                    ne.add(tid, "command", path, here, at, anchor=anchor)


SCRIPT_ECOSYSTEM = {"package.json": "javascript", "tox.ini": "python", "pyproject.toml": "python"}


def command_names(tid: str, packages: set[tuple[str, str]] | list[tuple[str, str]], tax: Taxonomy) -> set[str]:
    """The command words that run a technology (D27): its detect.commands aliases, its id, and
    the bin name of each declared package (bare_name; a scoped npm package's tail, like the
    `cli` of @nestjs/cli, is too generic to be one)."""
    names = set(tax.tech_commands.get(tid, [])) | {tid}
    names |= {bare_name(r, p) for r, p in packages if not (r == "npm" and p.startswith("@"))}
    return names


def guessed_modules(pkg: str) -> set[str]:
    """A PyPI distribution's likely module names ("python-dateutil" -> python_dateutil, python)."""
    n = norm_pypi(pkg)
    return {n.replace("-", "_"), n.split("-")[0]}


def confirm_pins(ne: NodeEvidence, tax: Taxonomy) -> None:
    """A frozen requirements file (pip freeze) lists every installed package, most of them
    dependencies of dependencies. A pin counts only where the node's Python code imports it:
    any of its code, whoever wrote it (D26), so link_declarations decides pins before contributor
    scope; a later call does nothing. The pin's own line is still attributed on its own."""
    if ne.pins_decided:
        return  # once, before contributor scope: link_declarations calls it (D26)
    ne.pins_decided = True
    keys = ne.imports.get("python", {})
    for pin in ne.pins:
        names = set(tax.import_names.get(pin.tid, {}).get("python", [])) or guessed_modules(pin.package)
        if names & keys.keys():
            ne.add(pin.tid, "package", pin.loc.path, pin.eco, pin.loc, (pin.registry, pin.package), pin.anchor)
        else:
            ne.unconfirmed.append((pin.loc, {"technology": pin.tid, "package": f"{pin.registry}:{pin.package}",
                                             "ref": make_ref(pin.loc.path, pin.anchor)}))
    ne.pins = []
    for registry, pkg, at in ne.frozen_unmatched:
        if guessed_modules(pkg) & keys.keys():
            ne.unmatched.setdefault(f"{registry}:{pkg}", []).append(at)


# ----------------------------------------------------------------------------- placement and use

def resolve_eco(tid: str, eco: str | None, tax: Taxonomy) -> str | None:
    """The one ecosystem a piece of evidence files the technology under, or None if it can't be
    told (left for review). Never spreads one use to the technology's other ecosystems."""
    ecos = tax.techs[tid]["ecosystems"]
    if eco in ecos:
        return eco
    shared = [e for e in ecos if e in tax.shared]
    if shared:  # a service: client packages and config in any language are evidence of using it
        return shared[0]
    if len(ecos) == 1:  # e.g. pyright installed from npm is still a Python tool
        return ecos[0]
    return None


def inferred_eco(base: str, eco: str, tax: Taxonomy) -> str | None:
    """Where a built_on base goes for a row in `eco`: the same ecosystem, or the base's only one."""
    ecos = tax.techs[base]["ecosystems"]
    return eco if eco in ecos else ecos[0] if len(ecos) == 1 else None


def bare_name(registry: str, pkg: str) -> str:
    """The command a package is usually run as: npm's unscoped tail, a go module's last part."""
    if registry == "npm":
        return pkg.rsplit("/", 1)[-1]
    if registry == "go":
        return pkg.rstrip("/").rsplit("/", 1)[-1]
    return pkg.lower() if registry == "pypi" else pkg


def _import_hits(registry: str, pkg: str, tid: str, tax: Taxonomy, ne: NodeEvidence) -> tuple[str, list[tuple[str, Loc]]]:
    """('ok' | 'no_mapping' | 'guess', [(import key, location)]) for one declared package."""
    eco = IMPORT_ECOSYSTEM.get(registry)
    if eco is None:
        return "no_mapping", []
    keys = ne.imports.get(eco, {})
    names = set(tax.import_names.get(tid, {}).get(eco, []))
    if registry == "npm":
        names.add(pkg)
    elif registry == "cargo":
        names.add(pkg.replace("-", "_"))
    elif registry == "pypi" and not names:
        return "guess", []
    hits = [(k, at) for k in names for at in keys.get(k, [])]
    if registry == "go":
        hits += [(k, at) for k, locs in keys.items() if k == pkg or k.startswith(pkg + "/") for at in locs]
    return "ok", hits


@dataclass
class Row:
    """A technology in one ecosystem, observed in one node."""
    technology: str
    ecosystem: str
    source: str  # detected | built_on
    evidence: list[Evidence]
    confidence: str = "high"
    use: str | None = None
    reason: str = ""

    def observation(self, project: str, cap: int = MAX_EVIDENCE,
                    refs: Callable[[str, str | None], str] | None = None) -> dict:
        """The artifact observation. `refs` builds each evidence ref: pass the node's RefMaker
        (common.RefMaker(anonymise=True) under --anonymise, D8); without it refs are make_ref's.
        Items whose refs come out the same (two anonymised package.json) are shown once."""
        items = sorted(self.evidence, key=lambda e: (KIND_ORDER[e.kind], e.ref))
        shown = items[:cap]
        if self.use == "found" and not any(e.confirms for e in shown):
            signal = next(e for e in items if e.confirms)  # keep at least one use signal after capping
            shown = sorted(shown[:cap - 1] + [signal], key=lambda e: (KIND_ORDER[e.kind], e.ref))
        obs = {"project": project, "source": self.source, "confidence": self.confidence}
        if self.use is not None:
            obs["use"] = self.use
        seen: list[dict] = []
        for e in shown:
            if (item := e.artifact(refs)) not in seen:
                seen.append(item)
        obs["evidence"] = seen
        return obs


def use_state(tid: str, eco: str, items: list[Evidence], tax: Taxonomy, ne: NodeEvidence) -> tuple[str, str, list[Evidence]]:
    """(use, reason, extra evidence) for a detected row. Extra evidence holds the import or
    command that confirmed a declared package, so a found row always shows its signal."""
    signals = [e for e in items if e.confirms]
    if signals:
        first = sorted(signals, key=lambda e: (KIND_ORDER[e.kind], e.ref))[0]
        return "found", f"{first.kind}: {first.ref}", []
    packages = sorted({e.package for e in items if e.package is not None})
    extra: list[Evidence] = []
    gaps: list[str] = []
    lost: list[tuple[str, str, str]] = []  # (why, kind, ref): support Git couldn't attribute (D14)
    if all(e.unattributed for e in items):  # nothing attributed detects it: a flag, not a finding
        lost += [(e.unattributed, e.kind, e.ref) for e in items]  # type: ignore[misc]
    lost += [(e.unattributed, e.kind, e.ref) for e in items if e.unattributed and e.use]
    for name in sorted(command_names(tid, packages, tax)):
        for path, anchor, at in ne.commands.get(name, []):
            if at in ne.unattributed:
                lost.append((ne.unattributed[at], "command", make_ref(path, anchor)))
                continue
            ev = next((x for x in extra if (x.path, x.anchor) == (path, anchor) and x.kind == "command"), None)
            if ev is None:
                extra.append(ev := Evidence("command", path, None, [], anchor=anchor))
            ev.locs.append(at)
    for registry, pkg in packages:
        status, hits = _import_hits(registry, pkg, tid, tax, ne)
        if status == "no_mapping":
            gaps.append(f"no package-to-module mapping for {registry}")
        elif status == "guess":
            gaps.append(f"module name of pypi:{pkg} would be a guess (no taxonom imports)")
        else:
            if (missing := ne.incomplete.get(f"imports:{IMPORT_ECOSYSTEM[registry]}")):
                gaps.append(f"{missing} {IMPORT_ECOSYSTEM[registry]} source file(s) not read")
            if (missing := ne.incomplete.get(f"context:{IMPORT_ECOSYSTEM[registry]}")):
                gaps.append(f"{missing} import(s) whose module resolution is unknown (a configuration file couldn't be read)")
            if (missing := ne.incomplete.get(NOTEBOOK_CHECK)):
                gaps.append(f"{missing} notebook(s) not examined (unreadable, not JSON, or an unknown kernel language)")
        for _key, at in hits:
            if at in ne.unattributed:
                lost.append((ne.unattributed[at], "import", make_ref(at.path)))
                continue
            ev = next((x for x in extra if x.path == at.path and x.kind == "import"), None)
            if ev is None:
                extra.append(ev := Evidence("import", at.path, IMPORT_ECOSYSTEM[registry], []))
            ev.locs.append(at)
    if extra:
        first = sorted(extra, key=lambda e: (KIND_ORDER[e.kind], e.ref))[0]
        return "found", f"{first.kind}: {first.ref}", extra
    if ne.incomplete.get("commands"):
        gaps.append(f"{ne.incomplete['commands']} script(s) not read or not parseable")
    gaps += [f"Git couldn't attribute ({w}): {k}: {r}" for w, k, r in sorted(set(lost))[:3]]
    if gaps:
        return "not_checked", "; ".join(sorted(set(gaps))), []
    names = ", ".join(f"{r}:{p}" for r, p in packages)
    return "not_found", f"declared ({names}) but no import, command or config found", []


def observations(ne: NodeEvidence, tax: Taxonomy) -> list[Row]:
    """Detected rows (placed, with use) plus built_on inferences for one node, in a stable order.
    Also fills ne.unplaced with evidence that can't be tied to one of its technology's ecosystems."""
    grouped: dict[tuple[str, str], list[Evidence]] = {}
    loose: dict[str, list[Evidence]] = {}  # evidence no ecosystem of its own places
    for tid, items in ne.evidence.items():
        for ev in items.values():
            if (eco := resolve_eco(tid, ev.eco, tax)) is not None:
                grouped.setdefault((tid, eco), []).append(ev)
            else:
                loose.setdefault(tid, []).append(ev)
    for tid, evs in loose.items():  # joins the technology's one placed row (tauri.conf.json + its npm script)
        rows_of = [k for k in grouped if k[0] == tid]
        if len(rows_of) == 1:
            grouped[rows_of[0]].extend(evs)
    placed = {tid for tid, _ in grouped}
    ne.unplaced = [
        {"technology": tid, "ref": ev.ref, "ecosystems": tax.techs[tid]["ecosystems"]}
        for tid, items in sorted(ne.evidence.items()) if tid not in placed for ev in items.values()
    ]
    rows: list[Row] = []
    for (tid, eco), items in sorted(grouped.items()):
        use, reason, extra = use_state(tid, eco, items, tax, ne)
        evidence = items + extra
        kinds = {e.kind for e in evidence}
        rows.append(Row(tid, eco, "detected", evidence, "high" if kinds & HIGH_KINDS else "medium", use, reason))

    # built_on inference (transitive), per detected row, only where that row isn't detected itself,
    # and only from a row something attributed supports (D26: a flag infers nothing)
    inferred: dict[tuple[str, str], Row] = {}
    supported = {(r.technology, r.ecosystem) for r in rows if any(e.unattributed is None for e in r.evidence)}
    for tid, eco in sorted(supported):
        stack = [(b, tid, eco) for b in tax.techs[tid].get("built_on", [])]
        seen: set[tuple[str, str]] = set()
        while stack:
            base, via, via_eco = stack.pop()
            if base not in tax.techs or (base_eco := inferred_eco(base, via_eco, tax)) is None:
                continue  # no single ecosystem to put it in: not guessed
            if (base, base_eco) in seen or (base, base_eco) in grouped:
                continue
            seen.add((base, base_eco))
            row = inferred.setdefault((base, base_eco), Row(base, base_eco, "built_on", [], "medium"))
            if not any(e.ref == f"built_on:{via}" for e in row.evidence):
                row.evidence.append(Evidence("inferred", f"built_on:{via}", base_eco))
            stack.extend((b, base, base_eco) for b in tax.techs[base].get("built_on", []))
    return rows + [inferred[k] for k in sorted(inferred)]
