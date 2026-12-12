# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Lines of code: pure functions, standard library only.

Line classification ports tokei's model (MIT OR Apache-2.0) driven by the bundle's
languages[*].syntax, which is imported from tokei's languages.json:
- a fast path for lines that contain no syntax token;
- otherwise a state machine over comment and quote delimiters, the longest delimiter first at
  each position, with nested block comments, quotes with backslash escapes and verbatim quotes.

Deliberate differences from tokei (scc and cloc agree with the first three):
- a line with any code on it is code, even when it starts or ends inside a comment;
- a blank line is blank, even inside a block comment or a multi-line string;
- docstrings (doc_quotes opening a line) count as comment; a doc quote after code on the same
  line (x = \"\"\"...) is an ordinary string, so it stays code;
- .ipynb notebooks: code cells count under the kernel language and markdown cells as comment.

Which files count follows GitHub Linguist's language statistics (MIT): languages of type
programming or markup, minus vendored, documentation and generated files, with .gitattributes
linguist-* overrides. Lines are split on "\\n" only, as git blame numbers them."""
from __future__ import annotations

import fnmatch
import functools
import json
import re
from dataclasses import dataclass, field
from typing import Callable, Mapping

CODE, COMMENT, BLANK = "code", "comment", "blank"
MAX_BYTES = 1024 * 1024  # larger files are skipped (counted in skipped_files)
NOTEBOOK_EXT = ".ipynb"
DEFAULT_KERNEL = "python"


# ----------------------------------------------------------------------------- counts

@dataclass
class Counts:
    files: int = 0
    code: int = 0
    comment: int = 0
    blank: int = 0

    def add_lines(self, classes: list[str]) -> None:
        for c in classes:
            if c == CODE:
                self.code += 1
            elif c == COMMENT:
                self.comment += 1
            else:
                self.blank += 1

    def merge(self, other: "Counts") -> None:
        self.files += other.files
        self.code += other.code
        self.comment += other.comment
        self.blank += other.blank

    def as_dict(self) -> dict:
        return {"files": self.files, "code": self.code, "comment": self.comment, "blank": self.blank}


def split_lines(text: str) -> list[str]:
    """Lines as git blame numbers them: split on "\\n" only; a final newline doesn't start a
    line, a final line without one is a line. "\\r" is kept (stripped only when classifying)."""
    if text.startswith("\ufeff"):
        text = text[1:]  # a byte order mark is not content (the line count is unchanged)
    if not text:
        return []
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return lines


# ----------------------------------------------------------------------------- syntax

def _unescape(delim: str) -> str:
    # tokei's languages.json writes `"` as `\"` (template escaping); accept either form.
    return delim.replace('\\"', '"')


def _pairs(value) -> tuple[tuple[str, str], ...]:
    out = []
    for p in value or []:
        if isinstance(p, (list, tuple)) and len(p) == 2 and p[0] and p[1]:
            out.append((_unescape(p[0]), _unescape(p[1])))
    return tuple(out)


def _alternation(tokens) -> re.Pattern | None:
    tokens = sorted(set(tokens), key=lambda t: (-len(t), t))  # longest delimiter first
    return re.compile("|".join(re.escape(t) for t in tokens)) if tokens else None


@dataclass(frozen=True)
class Syntax:
    line_comment: tuple[str, ...] = ()
    block_comment: tuple[tuple[str, str], ...] = ()
    nested: bool = False
    nested_comments: tuple[tuple[str, str], ...] = ()
    quotes: tuple[tuple[str, str], ...] = ()
    verbatim_quotes: tuple[tuple[str, str], ...] = ()
    doc_quotes: tuple[tuple[str, str], ...] = ()
    # compiled
    tokens: re.Pattern | None = field(default=None, compare=False)
    kinds: dict = field(default_factory=dict, compare=False)  # start token -> (kind, end)
    openers: dict = field(default_factory=dict, compare=False)  # block start -> end, valid inside a comment
    _inside: dict = field(default_factory=dict, compare=False)  # end delimiter -> pattern used inside a comment
    _quote_end: dict = field(default_factory=dict, compare=False)  # (end, verbatim) -> pattern used inside a quote

    @classmethod
    def from_spec(cls, spec: Mapping | None) -> "Syntax | None":
        if not spec:
            return None
        s = cls(
            line_comment=tuple(_unescape(c) for c in spec.get("line_comment") or [] if c),
            block_comment=_pairs(spec.get("block_comment")),
            nested=bool(spec.get("nested")),
            nested_comments=_pairs(spec.get("nested_comments")),
            quotes=_pairs(spec.get("quotes")),
            verbatim_quotes=_pairs(spec.get("verbatim_quotes")),
            doc_quotes=_pairs(spec.get("doc_quotes")),
        )
        kinds: dict[str, tuple[str, str | None]] = {}
        # Registered from weakest to strongest so that an identical delimiter keeps the
        # stronger meaning (tokei checks doc quotes, then verbatim, then quotes, then comments).
        for c in s.line_comment:
            kinds[c] = ("line", None)
        for a, b in s.block_comment + s.nested_comments:
            kinds[a] = ("block", b)
        for a, b in s.quotes:
            kinds[a] = ("quote", b)
        for a, b in s.verbatim_quotes:
            kinds[a] = ("verbatim", b)
        for a, b in s.doc_quotes:
            kinds[a] = ("doc", b)
        object.__setattr__(s, "kinds", kinds)
        object.__setattr__(s, "tokens", _alternation(kinds))
        openers = dict(s.nested_comments)
        if s.nested:
            openers.update(dict(s.block_comment))
        object.__setattr__(s, "openers", openers)
        return s

    def inside_comment(self, end: str) -> re.Pattern:
        if end not in self._inside:
            # The closing delimiter wins over an opener of the same text.
            alts = [end] + sorted((o for o in self.openers if o != end), key=lambda t: (-len(t), t))
            self._inside[end] = re.compile("|".join(re.escape(t) for t in alts))
        return self._inside[end]

    def inside_quote(self, end: str, verbatim: bool) -> re.Pattern:
        key = (end, verbatim)
        if key not in self._quote_end:
            self._quote_end[key] = re.compile(re.escape(end) if verbatim else r"\\.|" + re.escape(end))
        return self._quote_end[key]


# String forms tokei's languages.json leaves out, added to the bundle's syntax (per field, the
# items are appended). Without them a raw string's content would look like code: a Go template
# in backticks holding `import "x"` would be read as an import.
SYNTAX_ADDITIONS: dict[str, dict[str, list]] = {
    "go": {"verbatim_quotes": [["`", "`"]], "quotes": [["'", "'"]]},  # raw strings, runes
}


class Syntaxes:
    """Compiled syntax per language id, built on first use from the bundle's languages[*].syntax
    plus SYNTAX_ADDITIONS."""

    def __init__(self, languages: Mapping[str, Mapping]):
        self.languages = languages
        self.cache: dict[str, Syntax | None] = {}

    def get(self, lang: str | None) -> Syntax | None:
        if lang is None:
            return None
        if lang not in self.cache:
            spec = dict((self.languages.get(lang) or {}).get("syntax") or {})
            for key, items in SYNTAX_ADDITIONS.get(lang, {}).items():
                spec[key] = list(spec.get(key) or []) + [i for i in items if i not in (spec.get(key) or [])]
            self.cache[lang] = Syntax.from_spec(spec)
        return self.cache[lang]


# ----------------------------------------------------------------------------- classification

def classify_lines(text: str, syntax: Syntax | None) -> list[str]:
    """One class per line (split_lines numbering): CODE, COMMENT or BLANK. Without syntax,
    every non-blank line is code. The whole file is classified, so multi-line comments and
    strings are right whatever subset of lines a caller keeps afterwards."""
    return _walk(split_lines(text), syntax)


def masked_lines(text: str, syntax: Syntax | None, keep_strings: bool) -> list[str]:
    """The file's lines (split_lines numbering, "\r" dropped) with comments and docstrings blanked
    to spaces, so a pattern only meets executable syntax at its original line and column. String
    contents are blanked too unless keep_strings (JavaScript and Go import specifiers are strings).
    Without syntax the lines are returned as they are."""
    lines = split_lines(text)
    spans: list[tuple[int, int, int, str]] = []
    _walk(lines, syntax, spans)
    out = [ln.rstrip("\r") for ln in lines]
    for i, a, b, kind in spans:
        if kind != "string" or not keep_strings:
            out[i] = out[i][:a] + " " * (b - a) + out[i][b:]
    return out


def _walk(lines: list[str], syntax: Syntax | None, spans: list[tuple[int, int, int, str]] | None = None) -> list[str]:
    """The line classifier. With `spans`, also records (line index, start, end, kind) for every
    comment ("comment"), docstring ("doc") and string content ("string") on a line."""
    if syntax is None or syntax.tokens is None:
        return [CODE if ln.strip() else BLANK for ln in lines]
    out: list[str] = []
    stack: list[str] = []  # open block comments: their closing delimiters
    quote: str | None = None  # closing delimiter of the open string
    quote_kind = ""  # "quote", "verbatim" or "doc"
    tokens = syntax.tokens
    kinds = syntax.kinds
    record = spans is not None
    for row, raw in enumerate(lines):
        line = raw.rstrip("\r")
        if not line.strip():
            out.append(BLANK)  # deliberate: blank even inside a comment or a string
            continue
        if quote is None and not stack and not tokens.search(line):
            out.append(CODE)  # fast path: no syntax token on the line
            continue
        code = quote is not None and quote_kind != "doc"
        comment = bool(stack) or (quote is not None and quote_kind == "doc")
        opened = 0  # where the open string's content or the outermost open comment starts on this line
        i, n = 0, len(line)
        while i < n:
            if quote is not None:
                m = syntax.inside_quote(quote, quote_kind == "verbatim").search(line, i)
                if m is None:
                    if record:
                        spans.append((row, opened, n, "doc" if quote_kind == "doc" else "string"))
                    break
                i = m.end()
                if m.group() == quote:
                    if record:
                        spans.append((row, opened, m.start(), "doc" if quote_kind == "doc" else "string"))
                    quote = None
                continue
            if stack:
                m = syntax.inside_comment(stack[-1]).search(line, i)
                if m is None:
                    if record:
                        spans.append((row, opened, n, "comment"))
                    break
                i = m.end()
                if m.group() == stack[-1]:
                    stack.pop()
                    if record and not stack:
                        spans.append((row, opened, i, "comment"))
                else:
                    stack.append(syntax.openers[m.group()])
                continue
            m = tokens.search(line, i)
            if line[i: m.start() if m else n].strip():
                code = True
            if m is None:
                break
            kind, end = kinds[m.group()]
            i = m.end()
            if kind == "line":
                comment = True
                if record:
                    spans.append((row, m.start(), n, "comment"))
                break
            if kind == "block":
                stack.append(end)  # type: ignore[arg-type]
                comment, opened = True, m.start()
            elif kind == "doc" and not code:
                quote, quote_kind, comment, opened = end, "doc", True, i
            else:
                # A doc quote after code on the line is an ordinary string literal.
                quote, quote_kind, code, opened = end, ("verbatim" if kind == "verbatim" else "quote"), True, i
        out.append(CODE if code else COMMENT if comment else CODE)
    return out


@dataclass
class FileLoc:
    """Line counts for one file. `lines` has one item per raw line (split_lines numbering):
    (language, class), or None for a line that isn't counted (notebook JSON structure).
    `lines` is None when raw lines can't be mapped to counted lines (a notebook not in
    nbformat's one-source-line-per-raw-line layout)."""
    counts: dict[str, Counts]
    lines: list[tuple[str, str] | None] | None


def classify_file(path: str, text: str, lang: str, syntaxes: Syntaxes,
                  kernel_language: Callable[[str], str | None] | None = None) -> FileLoc | None:
    """Classify a whole file. Returns None for a notebook that isn't valid JSON."""
    if path.lower().endswith(NOTEBOOK_EXT):
        return classify_notebook(text, syntaxes, kernel_language)
    classes = classify_lines(text, syntaxes.get(lang))
    c = Counts(files=1)
    c.add_lines(classes)
    tagged = {k: (lang, k) for k in (CODE, COMMENT, BLANK)}
    return FileLoc({lang: c}, [tagged[k] for k in classes])


# ----------------------------------------------------------------------------- notebooks

def _cell_lines(source) -> list[str]:
    text = "".join(source) if isinstance(source, list) else source if isinstance(source, str) else ""
    return split_lines(text)


def _valid_source(source) -> bool:
    """nbformat: a cell's source is a string or a list of strings (absent counts as empty)."""
    return source is None or isinstance(source, str) or (isinstance(source, list) and all(isinstance(s, str) for s in source))


def parse_notebook(text: str) -> dict | None:
    """The notebook document, or None if it isn't nbformat JSON: a cell list whose cells are
    objects with a valid source. A malformed notebook is unreadable, never a crash."""
    try:
        nb = json.loads(text.removeprefix("\ufeff"))
    except (ValueError, RecursionError, MemoryError):  # deep nesting: unreadable, never a crash
        return None
    if not isinstance(nb, dict) or not isinstance(nb.get("cells"), list):
        return None
    if not all(isinstance(c, dict) and _valid_source(c.get("source")) for c in nb["cells"]):
        return None
    return nb


def kernel_name(nb: dict) -> str:
    """The kernel's language as the notebook states it (kernelspec, then language_info, else python)."""
    meta = nb.get("metadata") if isinstance(nb.get("metadata"), dict) else {}
    spec = meta.get("kernelspec") if isinstance(meta.get("kernelspec"), dict) else {}
    info = meta.get("language_info") if isinstance(meta.get("language_info"), dict) else {}
    name = spec.get("language") or info.get("name")
    return name if isinstance(name, str) and name.strip() else DEFAULT_KERNEL


def code_cells(text: str, nb: dict) -> list[tuple[str, list[int] | None]]:
    """Each code cell's source, with the 1-based raw file line of each of its lines, or None for
    every cell when the layout doesn't map lines one to one (notebook_line_map)."""
    mapping = notebook_line_map(text, nb["cells"])
    out = []
    for i, cell in enumerate(nb["cells"]):
        if isinstance(cell, dict) and cell.get("cell_type") == "code":
            src = _cell_lines(cell.get("source"))
            rows = mapping[i] if mapping is not None and len(mapping[i]) == len(src) else None
            out.append(("\n".join(src), rows))
    return out


def classify_notebook(text: str, syntaxes: Syntaxes,
                      kernel_language: Callable[[str], str | None] | None = None) -> FileLoc | None:
    """Code cells count under the kernel language (metadata.kernelspec.language, then
    language_info.name, default python); markdown cells count as comment; raw cells don't count."""
    nb = parse_notebook(text)
    if nb is None:
        return None
    name = kernel_name(nb)
    # An unknown kernel keeps its own name, made a valid language id ("Python 3" -> python-3).
    lang = ((kernel_language(name) if kernel_language else None)
            or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or DEFAULT_KERNEL)
    syntax = syntaxes.get(lang)
    counts = Counts(files=1)
    per_cell: list[list[str] | None] = []
    for cell in nb["cells"]:
        if not isinstance(cell, dict):
            per_cell.append(None)
            continue
        src = _cell_lines(cell.get("source"))
        if cell.get("cell_type") == "code":
            classes = classify_lines("\n".join(src), syntax)
        elif cell.get("cell_type") == "markdown":
            classes = [COMMENT if s.strip() else BLANK for s in src]
        else:
            per_cell.append(None)
            continue
        counts.add_lines(classes)
        per_cell.append(classes)
    mapping = notebook_line_map(text, nb["cells"])
    if mapping is not None and any(c is not None and len(c) != len(m) for c, m in zip(per_cell, mapping)):
        mapping = None
    lines: list[tuple[str, str] | None] | None = None
    if mapping is not None:
        lines = [None] * len(split_lines(text))
        for cell_i, classes in enumerate(per_cell):
            if classes is None:
                continue
            for line_i, cls in enumerate(classes):
                lines[mapping[cell_i][line_i] - 1] = (lang, cls)
    return FileLoc({lang: counts}, lines)


SOURCE_KEY = re.compile(r'^\s*"source"\s*:\s*\[\s*(\]\s*,?\s*)?$')


def notebook_line_map(text: str, cells: list) -> list[list[int]] | None:
    """For each cell, the 1-based raw line of each source line, when every source line sits on
    its own raw line (nbformat's layout: "source": [ then one JSON string per line). None
    otherwise, so a caller can report those lines as unattributable."""
    raw = split_lines(text)
    pos = 0
    out: list[list[int]] = []
    for cell in cells:
        src = cell.get("source") if isinstance(cell, dict) else None
        if not isinstance(src, list) or not all(isinstance(it, str) for it in src):
            return None  # a single source string spans several lines on one raw line
        items = src
        # Each item must be exactly one line (only the last may lack its newline).
        if any(it.count("\n") - (1 if it.endswith("\n") else 0) for it in items):
            return None
        while pos < len(raw) and not SOURCE_KEY.match(raw[pos]):
            pos += 1
        if pos >= len(raw):
            return None
        pos += 1
        rows = []
        for it in items:
            if pos >= len(raw):
                return None
            try:
                if json.loads(raw[pos].strip().rstrip(",")) != it:
                    return None
            except (ValueError, RecursionError):
                return None
            rows.append(pos + 1)
            pos += 1
        out.append(rows)
    return out


# ----------------------------------------------------------------------------- which files count

TRUE, FALSE = ("set", "true"), ("unset", "false")
LINGUIST_ATTRS = ["linguist-generated", "linguist-vendored", "linguist-documentation", "linguist-language",
                  "linguist-detectable"]


def _matcher(patterns) -> Callable[[str], bool] | None:
    """One regex for many Linguist path patterns (Ruby syntax already converted by the build)."""
    pats = []
    for p in patterns or []:
        if p.startswith("(?i)"):  # a global flag must become a scoped one inside an alternation
            p = f"(?i:{p[4:]})"
        try:
            re.compile(p)
        except re.error:
            continue
        pats.append(p)
    if not pats:
        return None
    try:
        combined = re.compile("|".join(f"(?:{p})" for p in pats))
        test: Callable[[str], bool] = lambda path: combined.search(path) is not None  # noqa: E731
    except re.error:
        compiled = [re.compile(p) for p in pats]
        test = lambda path: any(c.search(path) for c in compiled)  # noqa: E731
    # a pure function of the path, asked again for every version of a file (history): remembered
    return functools.lru_cache(maxsize=1 << 16)(test)


@dataclass(frozen=True)
class Rules:
    vendor_files: tuple[str, ...] = ()
    vendored: Callable[[str], bool] | None = None
    documentation: Callable[[str], bool] | None = None
    header_lines: int = 0
    header_markers: tuple[str, ...] = ()
    minified_extensions: frozenset = frozenset()
    minified_average: int = 110
    max_bytes: int = MAX_BYTES

    @classmethod
    def from_bundle(cls, data: Mapping) -> "Rules":
        vendor = data.get("vendor") or {}
        stats = data.get("stats") or {}
        gen = vendor.get("generated") or {}
        mini = gen.get("minified") or {}
        return cls(
            vendor_files=tuple(vendor.get("files") or ()),
            vendored=_matcher(stats.get("vendored")),
            documentation=_matcher(stats.get("documentation")),
            header_lines=int(gen.get("header_lines") or 0),
            header_markers=tuple(m.casefold() for m in gen.get("header_markers") or ()),
            minified_extensions=frozenset(e.lower() for e in mini.get("extensions") or ()),
            minified_average=int(mini.get("average_line_length") or 110),
        )


def _flag(attrs: Mapping[str, str] | None, name: str) -> bool | None:
    v = (attrs or {}).get(name)
    return True if v in TRUE else False if v in FALSE else None


def exclusion(path: str, lang_type: str | None, rules: Rules, attrs: Mapping[str, str] | None = None) -> str | None:
    """Why a file of a known language doesn't count, from its repo-relative path alone (None if
    it counts so far; is_generated() still needs its content). Linguist semantics."""
    detectable = _flag(attrs, "linguist-detectable")
    if detectable is False:
        return "not_detectable"
    if lang_type not in (None, "programming", "markup") and not detectable:
        return "type"
    name = path.rsplit("/", 1)[-1]
    if any(fnmatch.fnmatch(name, g) for g in rules.vendor_files):
        return "vendor_file"
    flag = _flag(attrs, "linguist-vendored")
    if flag or (flag is None and rules.vendored and rules.vendored(path)):
        return "vendored"
    flag = _flag(attrs, "linguist-documentation")
    if flag or (flag is None and rules.documentation and rules.documentation(path)):
        return "documentation"
    if _flag(attrs, "linguist-generated"):
        return "generated"
    return None


# Linguist's generated.rb (MIT), ported check by check: the same file names, the same lines
# (lines = data.split("\n", -1), so lines[-1] is "" after a final newline) and the same tests.
# One stated addition: Go's language-neutral marker line (golang.org/s/generatedcode,
# `// Code generated … DO NOT EDIT.`, a whole line in the first 40) counts for every extension,
# not only .go: protoc, sqlc, buf and oapi-codegen write it into TypeScript, Python and others.
GENERATED_NAMES = re.compile("|".join([
    r"(?:^|/)\.idea/", r"(^Pods|/Pods)/", r"(^|/)Carthage/Build/", r"__generated__/", r"\.feature\.cs$",
    r"composer\.lock", r"Cargo\.lock", r"Cargo\.toml\.orig", r"deno\.lock", r"(^|/)flake\.lock$",
    r"(^|/)MODULE\.bazel\.lock$", r"node_modules/",
    r"vendor/((?!-)[-0-9A-Za-z]+(?<!-)\.)+(com|edu|gov|in|me|net|org|fm|io)", r"(Gopkg|glide)\.lock",
    r"Package\.resolved", r"poetry\.lock", r"pdm\.lock", r"uv\.lock", r"pixi\.lock", r"(^|/)(\w+\.)?esy.lock$",
    r"npm-shrinkwrap\.json", r"package-lock\.json", r"pnpm-lock\.yaml", r"(?:^|/)bun\.lockb?$",
    r"(?:^|/)apm\.lock\.yaml$", r"(?:^|/)\.terraform\.lock\.hcl$", r"(^|/)\.pnp\..*$", r"Godeps/",
    r".\.zep\.(?:c|h|php)$", r"(?:^|/)htmlcov/", r"Pipfile\.lock", r"(?:^|/)mise(?:\.[^/]+)?\.lock$",
    r"(?:^|/)\.secrets\.baseline$", r"(?:^|/)(Julia)?Manifest(-v\d+\.\d+)?\.toml$",
    r"(?:^|/)\.sqlx/query-[a-f\d]{64}\.json$",
]))
GENERATED_NAMES_I = re.compile(r"(?:^|/)gradlew(?:\.bat)?$|(?:^|/)mvnw(?:\.cmd)?$|_tlb\.pas$", re.I)
GO_MARKER = re.compile(r"^// Code generated .* DO NOT EDIT\.$")
PROTOBUF_EXTENSIONS = {".py", ".java", ".h", ".cc", ".cpp", ".m", ".rb", ".php"}
THRIFT_EXTENSIONS = {".rb", ".py", ".go", ".js", ".m", ".java", ".h", ".cc", ".cpp", ".php"}
HAXE_EXTENSIONS = {".js", ".py", ".lua", ".cpp", ".h", ".java", ".cs", ".php"}


def _at(lines: list[str], i: int) -> str:
    """lines[i] as Ruby reads it: a missing line is nil, which no test matches."""
    try:
        return lines[i]
    except IndexError:
        return ""


def linguist_generated(path: str, text: str) -> bool:
    """Linguist's Generated#generated? for one file (name and content); minified files apart,
    which generated() reports separately."""
    if GENERATED_NAMES.search(path) or GENERATED_NAMES_I.search(path):
        return True
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    ext = name[dot:] if dot > 0 else ""
    low = ext.lower()
    if ext in (".nib", ".xcworkspacedata", ".xcuserstate"):
        return True
    lines = text[: 512 * 1024].split("\n")
    count = len(lines) if text else 0
    if not text:
        lines = []
    if ext == ".go" and count > 1 and any(ln.startswith("// Code generated ") for ln in lines[:40]):
        return True  # Linguist's generated_go?
    if count > 1 and any(GO_MARKER.match(ln.rstrip("\r")) for ln in lines[:40]):
        return True  # the stated addition: the same marker, in its full form, in any language
    head = lines[0] if lines else ""
    if low in (".js", ".css") and any(re.match(r"/[*/][#@] source(?:Mapping)?URL|sourceURL=", l) or "sourceURL=" in l
                                      for l in lines[-2:]):
        return True
    if low == ".map" and (re.search(r"(\.css|\.js)\.map$", name, re.I) or re.match(r'{"version":\d+,', head)
                          or head.startswith("/** Begin line maps. **/{")):
        return True
    if ext == ".js" and (head.startswith("// Generated by ") or _coffee(lines)):
        return True
    if ext == ".js" and re.search(r"^(?:[^/]|/[^*])*/\*(?:[^*]|\*[^/])*Generated by PEG.js", "".join(lines[:5]), re.M):
        return True
    if low == ".xml" and count > 3 and "<doc>" in _at(lines, 1) and "<assembly>" in _at(lines, 2) and "</doc>" in _at(lines, -2):
        return True
    if ext in (".ps", ".eps", ".pfa") and _postscript(text, lines):
        return True
    if ext in (".c", ".cpp") and count > 1 and "Generated by Cython" in head:
        return True
    if low in (".cs", ".vb") and _net_code(name, text, low):
        return True
    if ext == ".proto" and count > 1 and any("This file was autogenerated by go-to-protobuf" in l for l in lines[:20]):
        return True
    if ext in PROTOBUF_EXTENSIONS and count > 1 and any(
            "Generated by the protocol buffer compiler.  DO NOT EDIT!" in l for l in lines[:3]):
        return True
    if ext == ".js" and count > 6 and "GENERATED CODE -- DO NOT EDIT!" in _at(lines, 5):
        return True
    if ext == ".ts" and count > 4 and "Code generated by protoc-gen-ts_proto. DO NOT EDIT." in head:
        return True
    if ext == ".rb" and count > 1 and any("Code generated by protoc-gen-twirp_ruby" in l and "DO NOT EDIT." in l
                                          for l in lines[:3]):
        return True
    if ext in THRIFT_EXTENSIONS and any("Autogenerated by Thrift Compiler" in l for l in lines[:6]):
        return True
    if ext == ".h" and count > 2 and "/* DO NOT EDIT THIS FILE - it is machine generated */" in head \
            and "#include <jni.h>" in _at(lines, 1):
        return True
    if ext == ".yml" and count > 2 and "recorded_with: VCR" in _at(lines, -2):
        return True
    if ext == ".g" and count > 2 and "generated by Xtest" in _at(lines, 1):
        return True
    if ext == ".mod" and count > 1 and ("PCBNEW-LibModule-V" in head or "GFORTRAN module version '" in head):
        return True
    if ext == ".meta" and count > 1 and "fileFormatVersion: " in head:
        return True
    if ext == ".rb" and count > 2 and _at(lines, 2).startswith("# This file is automatically generated by Racc"):
        return True
    if ext == ".java" and count > 1 and (head.startswith("/* The following code was generated by JFlex ")
                                         or head.startswith("// This is a generated file. Not intended for manual editing.")):
        return True
    if ext == ".Rd" and count > 1 and "% Generated by roxygen2: do not edit by hand" in head:
        return True
    if (m := re.search(r"(?:\A|/)public/(400|404|406-unsupported-browser|422|500)\.html\Z", path)) and any(
            f"<!-- This file lives in public/{m.group(1)}.html -->" in l for l in lines):
        return True
    if ext == ".js" and count > 1 and (head.startswith("/* parser generated by jison ") or head.startswith("/* generated by jison-lex ")):
        return True
    if ext in (".cpp", ".hpp", ".h", ".cc") and count > 1 and head.startswith("// Generated by the gRPC"):
        return True
    if ext == ".py" and count > 1 and head.startswith("# Generated by the gRPC Python"):
        return True
    if ext == ".dart" and count > 1 and any(re.search(r"generated code\W{2,3}do not modify", l.lower()) for l in lines[:3]):
        return True
    if path.endswith("ppport.h") and count > 10 and "Automatically created by Devel::PPPort" in _at(lines, 8):
        return True
    if ext in (".yy", ".yyp") and count > 3 and (re.search(r"^\s*[{\[]", "".join(lines[:3]), re.M)
                                                 or re.match(r"\d\.\d\.\d.+\|\{", head)):
        return True
    if ext in (".c", ".h") and count > 0 and (
            re.match(r"/\* GIMP [a-zA-Z0-9\- ]+ C\-Source image dump \(.+?\.c\) \*/", head)
            or re.match(r"/\*  GIMP header image file format \([a-zA-Z0-9\- ]+\)\: .+?\.h  \*/", head)):
        return True
    if low == ".dsp" and any("# Microsoft Developer Studio Generated Build File" in l for l in lines[:3]):
        return True
    if ext in HAXE_EXTENSIONS and any("Generated by Haxe" in l for l in lines[:3]):
        return True
    if low in (".html", ".htm", ".xhtml") and count > 1 and _html(lines):
        return True
    if low == ".java" and any("This file is generated by jOOQ." in l for l in lines[:2]):
        return True
    if low == ".rbi" and count >= 5 and re.match(r"# typed:", head) and "DO NOT EDIT MANUALLY" in _at(lines, 2) \
            and re.match(r"# Please (run|instead update this file by running) `bin/tapioca", _at(lines, 4)):
        return True
    if low == ".frm" and count > 0 and "TYPE=VIEW" in head:
        return True
    return False


def _coffee(lines: list[str]) -> bool:
    if not (lines and lines[0] == "(function() {" and len(lines) >= 2 and lines[-2] == "}).call(this);" and lines[-1] == ""):
        return False
    score = 0
    for line in lines:
        if "var " in line:
            score += len(re.findall(r"(_fn|_i|_len|_ref|_results)", line))
            score += 3 * len(re.findall(r"(__bind|__extends|__hasProp|__indexOf|__slice)", line))
    return score >= 3


def _postscript(text: str, lines: list[str]) -> bool:
    if re.search(r"^\s*(?:currentfile eexec\s+|/sfnts\s+\[\s<)", text, re.M):
        return True
    creator = next((l for l in lines[:10] if l.startswith("%%Creator: ")), None)
    if creator is None:
        return False
    if re.search(r"[0-9]|draw|mpage|ImageMagick|inkscape|MATLAB|PCBNEW|pnmtops|\(Unknown\)|Serif Affinity|Filterimage -tops", creator):
        return True
    return "EAGLE" in creator and any(l.startswith("%%Title: EAGLE Drawing ") for l in lines[:5])


def _net_code(name: str, text: str, low: str) -> bool:
    if re.match(r"TemporaryGeneratedFile_", name, re.I) or re.search(r"\.(designer|generated|g|g\.i)\.(cs|vb)\Z", name, re.I):
        return True
    if low == ".vb":
        trivia = re.compile(r"(?:\s+|\ufeff|('[^\r\n]*|[Rr][Ee][Mm](?=[ \t]|\r|\n|\Z)[^\r\n]*)|(\#[^\r\n]*))")
    else:
        trivia = re.compile(r"(?:\s+|\ufeff|(//[^\r\n]*|/\*.*?(?:\*/|\Z))|(\#[^\r\n]*))", re.S)
    pos = 0
    while (m := trivia.match(text, pos)) and m.end() > pos:
        if m.group(2) and re.match(r"\#[ \t]*(if|elif|else|endif|end[ \t]+if)\b", m.group(2), re.I):
            return False
        if m.group(1) and ("<autogenerated" in m.group(1) or "<auto-generated" in m.group(1)):
            return True
        pos = m.end()
    return False


def _html(lines: list[str]) -> bool:
    if any("<!-- Generated by pkgdown: do not edit by hand -->" in l for l in lines[:2]):
        return True
    if len(lines) > 2 and lines[2].startswith("<!-- This is an automatically generated file."):
        return True
    if any(re.search(r"<!--\s+Generated by Doxygen\s+[.0-9]+\s*-->", l, re.I) for l in lines[:31]):
        return True
    for attrs in re.findall(r"<meta(\s+[^>]+)>", " ".join(lines[:31]), re.I):
        found = {k.lower(): v.strip("\"'") for k, v in re.findall(
            r"(?<![^\s])(name|content|value)\s*=\s*(\"[^\"]+\"|'[^']+'|[^\s\"']+)", attrs.rstrip("/").strip(), re.I)}
        if found.get("name", "").lower() == "generator" and any(
                re.match(r"(org\s+mode|j?latex2html|groff|makeinfo|texi2html|ronn)\b", found.get(k, ""), re.I)
                for k in ("content", "value")):
            return True
    return False


def generated(path: str, text: str, rules: Rules, attrs: Mapping[str, str] | None = None) -> str | None:
    """'generated' (Linguist's generated.rb checks, linguist_generated) or 'minified' (a long
    average line in a .js/.css file), unless .gitattributes says linguist-generated=false.
    The bundle's header_markers substrings are no longer used: a docstring saying "generated by"
    is not a generated file (D12)."""
    if _flag(attrs, "linguist-generated") is False:
        return None
    text = text.removeprefix("\ufeff")
    if linguist_generated(path, text):
        return "generated"
    dot = path.rfind(".")
    if dot != -1 and path[dot:].lower() in rules.minified_extensions:
        lines = text.split("\n")
        if text and sum(len(ln) for ln in lines) // len(lines) > rules.minified_average:
            return "minified"
    return None


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:8000]
