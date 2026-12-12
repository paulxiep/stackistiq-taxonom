# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Commands in script-bearing files: which tools a project runs, and on which source line.
Standard library only; nothing is ever executed.

A small POSIX shell lexer finds words in command position. It follows the shell's own
rules (shlex's POSIX word rules, checked against shlex in the tests), and adds what shlex lacks
for this job:
- the offset of every word, so each command keeps its source line;
- operators that start a command (newline, ;, &, &&, ||, |, |&, (, $( and backticks);
- comments (# at the start of a word, up to the end of the line);
- redirections (the word after > or < is a file name);
- heredoc bodies (skipped: text fed to a command is not a command line).

Unbalanced quotes raise ShellError: the caller reports the script as not checked rather than
guessing. Each script-bearing format has an extractor yielding Script blocks: the shell text, plus
where each of its source lines starts. Exec forms (a JSON array in a Dockerfile, a YAML list in a
compose file) are argv lists, not shell."""
from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, replace
from typing import Callable, Iterable

from manifests import dockerfile_instructions, json_member, json_positions

UNPINNED = -1  # a line that couldn't be pinned (see usage.UNPINNED)


class ShellError(ValueError):
    """Text the lexer can't follow (unbalanced quotes): no command can be read from it."""


@dataclass(frozen=True)
class Word:
    text: str  # after quote removal
    offset: int  # where it starts in the script text


# ----------------------------------------------------------------------------- lexer

# Longest first where one is a prefix of another (<<< before <<- before <<, <( before <).
OPERATORS = ("<<<", ";;&", "&&", "||", ";;", ";&", "|&", "<<-", "<<", ">>", "<&", ">&", "<>", ">|", "<(", ">(",
             ";", "&", "|", "(", ")", "<", ">")
STARTS_COMMAND = {"\n", ";", ";;", ";&", ";;&", "&&", "||", "|", "|&", "&", "(", "$(", "`", "<(", ">("}
REDIRECTS = {"<", ">", ">>", "<&", ">&", "<>", ">|"}
CASE_ITEM_END = {";;", ";&", ";;&"}
BLANKS = " \t\r"


SUBST = "__subst__"  # a command substitution's output, as a word: it names no tool


class _Lexer:
    """One pass over a script: simple commands (words in order), and the heredocs it opens.
    Follows the shell grammar far enough to know where commands start:
    - a heredoc's body (<<, <<-, quoted or escaped delimiters, several on one line) is skipped;
      a here-string's word (<<<) and a redirection's target are data, not commands;
    - process substitution <(…) and >(…), $(…), backticks and ( subshells start commands;
    - `case WORD in` … `pat|pat)` … `;;` … `esac`: the words before `)` are patterns;
    - `name() { … }` / `function name …`: the name is defined, not run;
    - a redirection's file-descriptor number (2>&1) is not a word;
    - a command substitution ($(…) or `…`) runs its own commands; where it closes, the
      enclosing command goes on, the substitution standing for one word (SUBST) that joins a
      word written right after it: `$(npm bin)/eslint` runs eslint, `echo $(date) vite` runs echo."""

    def __init__(self, text: str):
        self.text = text
        self.cur: list[Word] = []
        self.commands: list[list[Word]] = [self.cur]
        self.opened: list[tuple[str, bool]] = []  # every heredoc delimiter, in order (strip_tabs)
        self.case: list[str] = []  # nested case states: "header", "pattern" or "body"
        # open substitutions: [kind "$(" or "`", the enclosing command, its case states, open parens]
        self.subst: list[list] = []
        self.glue = -1  # offset where a closed substitution ended: a word starting there joins it
        self._run()

    def _new(self) -> None:
        if self.cur:
            self.cur = []
            self.commands.append(self.cur)

    def _open(self, kind: str, at: int) -> None:
        joined = at > 0 and bool(self.cur) and self.text[at - 1] not in " \t\r\n;|&()<>"
        self.subst.append([kind, self.cur, self.case, 0, joined])
        self.cur, self.case = [], []
        self.commands.append(self.cur)

    def _close(self, at: int) -> None:
        _kind, outer, case, _parens, joined = self.subst.pop()
        self.cur, self.case = outer, case
        if joined:  # X=$(pwd), --out=`pwd`: part of the word written before it
            self.cur[-1] = Word(self.cur[-1].text + SUBST, self.cur[-1].offset)
        else:
            self.cur.append(Word(SUBST, at))
        self.glue = at

    def _command_position(self) -> bool:
        return all(w.text in KEYWORDS for w in self.cur)

    def _run(self) -> None:
        text, n = self.text, len(self.text)
        i = 0
        pending: list[tuple[str, bool]] = []  # heredoc delimiters waiting for the next newline
        skip_next = False  # the next word is a redirection target or a here-string
        heredoc_next: bool | None = None  # "<<-" (True) or "<<" (False) seen: the next word is a delimiter
        while i < n:
            c = text[i]
            if c in BLANKS:
                i += 1
                continue
            if c == "\\" and text.startswith("\n", i + 1):  # line continuation
                i += 2
                continue
            if c == "\n":
                i += 1
                for delim, strip_tabs in pending:  # skip each pending heredoc's body
                    while i <= n:
                        end = text.find("\n", i)
                        line = text[i:end if end != -1 else n]
                        i = (end + 1) if end != -1 else n + 1
                        if (line.lstrip("\t") if strip_tabs else line).rstrip("\r") == delim:
                            break
                i = min(i, n)
                pending = []
                self._new()
                continue
            if c == "#":  # a comment: to the end of the line (the newline still ends the command)
                end = text.find("\n", i)
                i = end if end != -1 else n
                continue
            if text.startswith("$(", i) and not text.startswith("$((", i):
                skip_next = False  # `cat <<< $(astro build)`: the substitution runs
                self._open("$(", i)
                i += 2
                continue
            if c == "`":
                skip_next = False
                if self.subst and self.subst[-1][0] == "`":
                    self._close(i + 1)
                else:
                    self._open("`", i)
                i += 1
                continue
            if c == ")" and self.subst and self.subst[-1][0] == "$(" and not self.subst[-1][3] \
                    and not (self.case and self.case[-1] == "pattern"):
                i += 1
                self._close(i)
                continue
            op = next((o for o in OPERATORS if text.startswith(o, i)), None)
            if op is not None:
                i += len(op)
                if self.subst and self.subst[-1][0] == "$(" and op in ("(", "<(", ">(", ")"):
                    self.subst[-1][3] += 1 if op != ")" else -1  # parentheses inside $( … )
                state = self.case[-1] if self.case else None
                if op == "<<<":
                    skip_next = True
                elif op in ("<<", "<<-"):
                    heredoc_next = op == "<<-"
                elif op in REDIRECTS:
                    skip_next = True
                elif state == "pattern" and op in ("(", "|"):
                    pass  # `(pat|pat)`: part of a case pattern
                elif state == "pattern" and op == ")":
                    self.case[-1] = "body"
                    self._new()
                elif state is not None and op in CASE_ITEM_END:
                    self.case[-1] = "pattern"
                    self._new()
                elif op == "(" and self._function_name() and text[i:].lstrip(" \t").startswith(")"):
                    del self.cur[:]  # name() …: a function definition, not a command
                    i = text.index(")", i) + 1
                    if self.subst and self.subst[-1][0] == "$(":
                        self.subst[-1][3] -= 1
                elif op in STARTS_COMMAND:
                    self._new()
                    skip_next = False
                continue
            start = i
            word, i = _word(text, i)
            if start == self.glue and self.cur and self.cur[-1].text == SUBST:
                self.cur[-1] = Word(SUBST + word.text, self.cur[-1].offset)  # $(npm bin)/eslint
                continue
            if word.text.isdigit() and i < n and text[i] in "<>":
                continue  # 2>&1, 3<file: a file descriptor
            if heredoc_next is not None:
                pending.append((word.text, heredoc_next))
                self.opened.append((word.text, heredoc_next))
                heredoc_next = None
                continue
            if skip_next:
                skip_next = False
                continue
            state = self.case[-1] if self.case else None
            if state == "header":
                if word.text == "in":
                    self.case[-1] = "pattern"
                    self._new()
                continue
            if state == "pattern":
                if word.text == "esac":
                    self.case.pop()
                    self._new()
                continue  # a pattern
            if self._command_position():
                if word.text == "case":
                    self.case.append("header")
                    continue
                if word.text == "esac" and self.case:
                    self.case.pop()
                    continue
            self.cur.append(word)

    def _function_name(self) -> bool:
        words = [w.text for w in self.cur]
        return len(words) == 1 or (len(words) == 2 and words[0] == "function")


def simple_commands(text: str) -> list[list[Word]]:
    """The text's simple commands: the words between operators that start a command. Words
    after a redirection operator (file names), here-strings, case patterns and heredoc bodies
    are left out. Raises ShellError on an unbalanced quote."""
    return [c for c in _Lexer(text).commands if c]


def heredoc_delimiters(text: str) -> list[tuple[str, bool]]:
    """(delimiter, strip_tabs) for each heredoc the text opens, in order (quote removal done:
    <<'EOF' and <<"EOF" both give EOF; <<< here-strings are not heredocs)."""
    return _Lexer(text).opened


def _word(text: str, i: int) -> tuple[Word, int]:
    """One word from position i: quote removal and escapes as in POSIX sh; $(( )) and ${ } stay
    inside the word. Raises ShellError on an unbalanced quote."""
    start, out, n = i, [], len(text)
    while i < n:
        c = text[i]
        if c in BLANKS or c == "\n" or c == "`" or (text.startswith("$(", i) and not text.startswith("$((", i)):
            break
        if any(text.startswith(o, i) for o in OPERATORS):
            break
        if c == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                out.append(text[i + 1])
            i += 2
        elif c == "'":
            end = text.find("'", i + 1)
            if end == -1:
                raise ShellError("unbalanced single quote")
            out.append(text[i + 1:end])
            i = end + 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n and text[j + 1] in '"\\$`\n':
                    if text[j + 1] != "\n":
                        out.append(text[j + 1])
                    j += 2
                    continue
                out.append(text[j])
                j += 1
            if j >= n:
                raise ShellError("unbalanced double quote")
            i = j + 1
        elif text.startswith("$((", i) or text.startswith("${", i):
            close, j = ("))", i + 3) if text.startswith("$((", i) else ("}", i + 2)
            end = text.find(close, j)
            if end == -1:
                raise ShellError("unbalanced expansion")
            out.append(text[i:end + len(close)])
            i = end + len(close)
        else:
            out.append(c)
            i += 1
    return Word("".join(out), start), i


# ----------------------------------------------------------------------------- command position

# Runners that run another tool: the tool is the next word after the runner's own options.
RUNNERS: tuple[tuple[str, ...], ...] = tuple(sorted((
    ("npx",), ("npm", "exec"), ("npm", "x"), ("pnpm",), ("pnpm", "exec"), ("pnpm", "dlx"), ("yarn",), ("yarn", "dlx"),
    ("yarn", "workspace"), ("yarn", "run"), ("bunx",), ("bun", "x"), ("bun", "run"),
    ("uv", "run"), ("uvx",), ("poetry", "run"), ("pipx", "run"), ("cargo",), ("go", "run"),
), key=len, reverse=True))
RUNNER_SET = set(RUNNERS)
# Each runner's options that take a value as the next word (`uv run --with ruff python x.py`
# runs python; ruff is only installed). Options written `--with=ruff` are one word anyway.
UV_INDEX = {"--index", "--index-url", "--extra-index-url", "--default-index", "--find-links", "-f",
            "--python", "-p", "--with", "-w", "--with-editable", "--with-requirements", "--directory",
            "--project", "--config-file", "--cache-dir", "--color", "--exclude-newer", "--prerelease",
            "--resolution", "--python-preference", "--keyring-provider", "--index-strategy"}
RUNNER_OPTIONS: dict[tuple[str, ...], set[str]] = {
    ("uv", "run"): UV_INDEX | {"--package", "--extra", "--group", "--only-group", "--no-group", "--env-file",
                               "--refresh-package", "--reinstall-package", "--upgrade-package", "-P"},
    ("uvx",): UV_INDEX | {"--from"},
    ("npx",): {"-p", "--package", "-c", "--call", "-w", "--workspace"},
    ("npm", "exec"): {"-p", "--package", "-c", "--call", "-w", "--workspace"},
    ("npm", "x"): {"-p", "--package", "-c", "--call", "-w", "--workspace"},
    ("pnpm",): {"--filter", "-F", "--dir", "-C", "--reporter", "--loglevel"},
    ("pnpm", "exec"): {"--filter", "-F", "--dir", "-C"},
    ("pnpm", "dlx"): {"--package", "--allow-build"},
    ("yarn",): {"--cwd"},
    ("yarn", "dlx"): {"-p", "--package"},
    ("bunx",): {"-p", "--package"},
    ("bun", "x"): {"-p", "--package"},
    ("poetry", "run"): {"-C", "--directory", "-P", "--project"},
    ("pipx", "run"): {"--spec", "--python", "--pip-args", "--index-url"},
    ("go", "run"): {"-tags", "-C", "-mod", "-modfile", "-ldflags", "-gcflags", "-asmflags", "-o", "-exec", "-p",
                    "-overlay", "-pkgdir", "-toolexec", "-coverpkg"},
}
# Runners whose own operands come before the tool: `yarn workspace <name> <tool>`.
RUNNER_OPERANDS: dict[tuple[str, ...], int] = {("yarn", "workspace"): 1}
# Words that run the next command, each with its options that take a value and the number of
# operands before the command (`timeout 5 cmd`). `command -v` only prints a path: no command.
PREFIXES: dict[str, tuple[frozenset[str], int]] = {
    "sudo": (frozenset({"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D", "-T", "-R", "--user", "--group",
                        "--chdir", "--host", "--prompt"}), 0),
    "doas": (frozenset({"-u", "-C"}), 0),
    "env": (frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}), 0),
    "exec": (frozenset({"-a"}), 0),
    "time": (frozenset({"-f", "-o", "--format", "--output"}), 0),
    "nice": (frozenset({"-n", "--adjustment"}), 0),
    "ionice": (frozenset({"-c", "-n", "-p"}), 0),
    "nohup": (frozenset(), 0),
    "corepack": (frozenset(), 0),  # corepack pnpm …: the package manager it runs
    "command": (frozenset(), 0),
    "builtin": (frozenset(), 0),
    "stdbuf": (frozenset({"-i", "-o", "-e"}), 0),
    "timeout": (frozenset({"-s", "-k", "--signal", "--kill-after"}), 1),
    "xargs": (frozenset({"-n", "-I", "-L", "-P", "-s", "-d", "-E", "-a", "--max-args", "--replace", "--max-lines",
                         "--max-procs", "--delimiter", "--arg-file", "--eof"}), 0),
}
PYTHON = re.compile(r"python[\d.]*|py|pypy[\d.]*")
PYTHON_VALUE_OPTIONS = {"-X", "-W", "-Q"}
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{"}  # a command follows
NOT_COMMANDS = {"for", "case", "select", "fi", "done", "esac", "}", "in"}  # no command in this one
COMMAND_NAME = re.compile(r"^[\w@.+-]+$")


def tool_name(word: str) -> str:
    """The tool a command word runs: a path's last part (./node_modules/.bin/next -> next), a
    version pin dropped (tsc@5 -> tsc); scoped npm names (@scope/pkg) kept."""
    if word.startswith("@"):
        return word
    word = word.rsplit("/", 1)[-1]
    return word.split("@", 1)[0]


def _skip_options(words: list[Word], k: int, takes_value: set[str] | frozenset[str]) -> int:
    """The index after the options starting at k (and their values); `--` ends them."""
    while k < len(words):
        t = words[k].text
        if t == "--":
            return k + 1
        if not t.startswith("-") or t == "-":
            break
        k += 2 if t in takes_value else 1
    return k


def command_words(words: list[Word]) -> list[Word]:
    """The words of one simple command that are tools being run: the command word (after
    assignments, keywords and prefixes like sudo/env/time/xargs with their options), and the tool
    after a declared runner (npx tsc, uv run pytest, python -m pytest…), past the runner's options
    and their values."""
    found: list[Word] = []
    k = 0
    while k < len(words):
        t = words[k].text
        if t in KEYWORDS or ASSIGNMENT.match(t):
            k += 1
        elif t == "function":  # `function name { …`: the name is defined, not run
            k += 2
        elif t in PREFIXES:
            if t == "command" and k + 1 < len(words) and words[k + 1].text in ("-v", "-V"):
                return found
            takes_value, operands = PREFIXES[t]
            k = _skip_options(words, k + 1, takes_value) + operands
        else:
            break
    if k < len(words) and words[k].text in NOT_COMMANDS:
        return []
    while k < len(words):
        name = tool_name(words[k].text)
        if not name or name.startswith("-") or not COMMAND_NAME.match(name):
            break
        found.append(Word(name, words[k].offset))
        if PYTHON.fullmatch(name):  # python [options] -m module: the module is the tool
            j = k + 1
            while j < len(words) and words[j].text.startswith("-") and words[j].text not in ("-m", "-c", "-"):
                j += 2 if words[j].text in PYTHON_VALUE_OPTIONS else 1
            if j + 1 < len(words) and words[j].text == "-m":
                k = j + 1
                continue
            break
        rest = [tool_name(w.text) for w in words[k:]]
        runner = next((r for r in RUNNERS if tuple(rest[:len(r)]) == r), None)
        if runner is None:
            break
        k = _skip_options(words, k + len(runner), RUNNER_OPTIONS.get(runner, set())) + RUNNER_OPERANDS.get(runner, 0)
        if len(runner) == 1 and k < len(words) and (runner[0], words[k].text) in RUNNER_SET:
            sub = (runner[0], words[k].text)  # pnpm --filter web exec vitest
            k = _skip_options(words, k + 1, RUNNER_OPTIONS.get(sub, set()))
    return found


def shell_commands(text: str) -> list[Word]:
    """Tools run by a shell script, each with its offset. Raises ShellError if unparseable."""
    return [w for words in simple_commands(text) for w in command_words(words)]


def commands_in(text: str) -> list[str]:
    """Tool names run by a shell command line (names only)."""
    return [w.text for w in shell_commands(text)]


# ----------------------------------------------------------------------------- script blocks

@dataclass(frozen=True)
class Script:
    """A piece of shell (or an exec-form argv) in a file, with where its source lines start."""
    anchor: str
    text: str
    starts: tuple[tuple[int, int], ...]  # (offset in text, 1-based file line), ascending offsets
    argv: tuple[Word, ...] | None = None  # exec form: the argument list, no shell
    error: str | None = None  # why its commands can't be read (commands() raises ShellError)

    def line(self, offset: int) -> int:
        k = bisect.bisect_right([o for o, _ in self.starts], offset) - 1
        return self.starts[max(k, 0)][1]

    def commands(self) -> list[tuple[str, int]]:
        """(tool, line) for each tool this script runs. Raises ShellError if unparseable."""
        if self.error:
            raise ShellError(self.error)
        words = command_words(list(self.argv)) if self.argv is not None else shell_commands(self.text)
        return [(w.text, self.line(w.offset)) for w in words]


def _block(anchor: str, pieces: list[tuple[str, int]], sep: str = "\n") -> Script:
    """A Script from (text, line) pieces joined by sep."""
    text, starts, offset = [], [], 0
    for piece, line in pieces:
        starts.append((offset, line))
        text.append(piece)
        offset += len(piece) + len(sep)
    return Script(anchor, sep.join(text), tuple(starts))


def _argv(anchor: str, items: list[tuple[str, int]]) -> Script:
    words, starts, offset = [], [], 0
    for value, line in items:
        words.append(Word(value, offset))
        starts.append((offset, line))
        offset += len(value) + 1
    return Script(anchor, " ".join(v for v, _ in items), tuple(starts), tuple(words))


def package_json_scripts(text: str) -> Iterable[Script]:
    """package.json "scripts": each value is shell, on the value's line (a JSON string is one
    line, though its key may sit on another)."""
    pos = json_positions(text)
    if pos is None:
        raise ShellError("package.json is not valid JSON: its scripts can't be read")
    for (path, members) in pos.items():
        if len(path) != 2 or path[0] != "scripts":
            continue
        m = json_member(pos, path)
        value = members[-1].text
        if isinstance(value, str):
            yield _block(f"scripts.{path[1]}", [(value, m.value[0] if m else UNPINNED)])


def _logical_lines(lines: list[tuple[str, int]]) -> list[list[tuple[str, int]]]:
    """Lines joined where one ends with a backslash (the shell's line continuation)."""
    out: list[list[tuple[str, int]]] = []
    for text, number in lines:
        if out and out[-1][-1][0].rstrip("\r").endswith("\\"):
            out[-1].append((text, number))
        else:
            out.append([(text, number)])
    return out


MAKE_RULE = re.compile(r"^([^\s:#=][^:=]*?)\s*::?(?!=)")
MAKE_ASSIGN = re.compile(r"^(?:(?:export|override|private)\s+)*([A-Za-z_][\w.-]*)\s*(\?=|:::=|::=|:=|\+=|!=|=)\s*(.*)$")
MAKE_UNKNOWN = "__make__"  # what an unknown make expansion becomes: a word that names no tool


MAKE_TARGET_ASSIGN = re.compile(r"^[^\s:#=][^:=]*?:(?!=)\s*(?:(?:export|override|private)\s+)*"
                                r"([A-Za-z_][\w.-]*)\s*(\?=|:::=|::=|:=|\+=|!=|=)\s*(.*)$")
MAKE_DEFINE = re.compile(r"^(?:(?:export|override)\s+)*define\s+([A-Za-z_][\w.-]*)\s*(?:=|:=|::=|\?=)?\s*$")
MAKE_DEPTH = 16  # nested expansions followed
MAKE_BUDGET = 64 * 1024  # characters one recipe line may expand to


class MakeTooDeep(ShellError):
    """A recipe line whose expansion is deeper or larger than we follow: its commands are unknown."""


def make_variables(text: str) -> dict[str, str]:
    """The Makefile's variables: simple assignments (VAR = value, :=, ?=, +=) outside recipes,
    target-specific ones (`build: BIN := …`, taken as global: a recipe sees its target's), and
    define … endef blocks (a canned recipe: each body line, its @ - + prefixes dropped, becomes
    a line of the value); `!=` (a shell command's output) is unknown."""
    out: dict[str, str] = {}
    define: tuple[str, list[str]] | None = None
    for ln in text.split("\n"):
        ln = ln.rstrip("\r")
        s = ln.strip()
        if define is not None:
            if s == "endef":
                out[define[0]] = "\n".join(define[1])
                define = None
            else:
                define[1].append(ln.lstrip("\t").lstrip(" \t@+-"))
            continue
        if ln.startswith("\t"):
            continue
        if (m := MAKE_DEFINE.match(s)):
            define = (m.group(1), [])
            continue
        if not (m := MAKE_ASSIGN.match(s) or MAKE_TARGET_ASSIGN.match(s)):
            continue
        name, op, value = m.group(1), m.group(2), re.split(r"(?<!\\)#", m.group(3), maxsplit=1)[0].strip()
        if op == "!=":
            out[name] = MAKE_UNKNOWN
        elif op == "+=":
            out[name] = f"{out[name]} {value}" if name in out else value
        elif op == "?=":
            out.setdefault(name, value)
        else:
            out[name] = value
    return out


def expand_make(text: str, variables: dict[str, str], depth: int = 0, budget: list[int] | None = None) -> str:
    """A recipe line as the shell will see it: $$ is a $; $(VAR) and ${VAR} are the variable's
    value when the Makefile sets it, else (functions, automatic and unknown variables) a word
    that names no tool, so `$(BIN)/astro` runs astro and `$(X) build` runs no tool of ours.
    Raises MakeTooDeep past MAKE_DEPTH nested expansions or MAKE_BUDGET characters (recursive or
    exponential definitions): then nobody can say what the line runs."""
    budget = budget if budget is not None else [MAKE_BUDGET]
    out, i, n = [], 0, len(text)

    def value(name: str) -> str:
        if depth >= MAKE_DEPTH:
            raise MakeTooDeep("make expansion nested too deeply")
        v = expand_make(variables[name], variables, depth + 1, budget)
        budget[0] -= len(v)
        if budget[0] < 0:
            raise MakeTooDeep("make expansion too large")
        return v

    while i < n:
        c = text[i]
        if c != "$" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt == "$":
            out.append("$")
            i += 2
        elif nxt in "({":
            close, level, j = (")" if nxt == "(" else "}"), 1, i + 2
            while j < n and level:
                level += 1 if text[j] == nxt else -1 if text[j] == close else 0
                j += 1
            if level:  # unbalanced: left as written
                out.append(text[i:])
                break
            name = text[i + 2:j - 1].strip()
            out.append(value(name) if name in variables else MAKE_UNKNOWN)
            i = j
        else:  # $@, $<, $X: a one-character variable
            out.append(value(nxt) if nxt in variables else MAKE_UNKNOWN)
            i += 2
    return "".join(out)


def make_recipes(text: str) -> Iterable[Script]:
    """Makefile recipe lines (a tab first), with their @, - and + prefixes dropped and make's
    expansions done (expand_make); a recipe line continued with a backslash is one shell command.
    A define … endef body is a variable's value, not a recipe (it runs where a recipe expands
    it). The anchor is the rule's first target, unless it is a path (holds / or \\): then none.
    A line whose expansion is too deep or too large is a Script with an error (an incomplete check)."""
    variables = make_variables(text)
    target, recipe = "recipe", []
    blocks: list[tuple[str, list[tuple[str, int]], str | None]] = []
    error: str | None = None
    in_define = False
    for number, ln in enumerate(text.split("\n"), 1):
        ln = ln.rstrip("\r")
        if in_define:
            in_define = ln.strip() != "endef"
            continue
        continued = bool(recipe) and recipe[-1][0].endswith("\\")
        if ln.startswith("\t") or continued:
            body = ln[1:] if ln.startswith("\t") else ln
            try:
                expanded = expand_make(body, variables)
            except MakeTooDeep as e:
                expanded, error = "", str(e)
            if not continued:  # @, - and + prefixes, also from a variable (Q = @; $(Q)cmd)
                expanded = expanded.lstrip(" \t@+-")
            recipe.append((expanded, number))
            if not body.endswith("\\"):
                blocks.append((target, recipe, error))
                recipe, error = [], None
            continue
        if recipe:
            blocks.append((target, recipe, error))
            recipe, error = [], None
        if MAKE_DEFINE.match(ln.strip()):
            in_define = True
            continue
        if (m := MAKE_RULE.match(ln)):
            first = m.group(1).split()[0]
            target = "" if ("/" in first or "\\" in first or "$" in first) else first
    if recipe:
        blocks.append((target, recipe, error))
    for target, pieces, err in blocks:
        script = _block(target, pieces)
        yield replace(script, error=err) if err else script


JUST_RECIPE = re.compile(r"^@?([A-Za-z_][\w-]*)[^:=]*:(?!=)")


def just_recipes(text: str) -> Iterable[Script]:
    """justfile recipe bodies (indented lines). A recipe with a shebang for something other
    than a shell isn't shell, so it is left out."""
    recipe, shell_ok, pieces = "recipe", True, []
    for number, ln in enumerate(text.split("\n"), 1):
        ln = ln.rstrip("\r")
        if ln[:1] in (" ", "\t") and ln.strip():
            body = ln.strip()
            if not pieces and body.startswith("#!"):
                shell_ok = bool(re.search(r"\b(sh|bash|zsh|dash)\b", body))
                continue
            if shell_ok:
                pieces.append((body.lstrip("@-") if not pieces or not pieces[-1][0].endswith("\\") else body, number))
            continue
        if ln.strip() and (m := JUST_RECIPE.match(ln)):
            for block in _logical_lines(pieces):
                yield _block(recipe, block)
            recipe, shell_ok, pieces = m.group(1), True, []
    for block in _logical_lines(pieces):
        yield _block(recipe, block)


SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"}
SHELL_SHEBANG = re.compile(r"#![ \t]*\S*?\b(?:env[ \t]+(?:-\S+[ \t]+)*)?(?:\S*/)?(sh|bash|dash|zsh|ksh|ash|mksh)\b")


def is_shell_shebang(first_line: str) -> bool:
    return bool(SHELL_SHEBANG.match(first_line.strip()))


def dockerfile_commands(text: str) -> Iterable[Script]:
    """RUN, CMD and ENTRYPOINT: the shell form as shell, the exec form (a JSON array) as argv.
    RUN's own flags (--mount=…) are not part of the command. A RUN heredoc body is a script when
    the RUN line is only heredocs (`RUN <<EOF`) or runs a shell (`RUN bash <<EOF`), unless the
    body's shebang names another interpreter; otherwise it is data (`RUN cat <<EOF > f`)."""
    for ins in dockerfile_instructions(text):
        if ins.keyword not in ("RUN", "CMD", "ENTRYPOINT"):
            continue
        body = ins.text
        lead = len(body) - len(body.lstrip())
        if ins.keyword == "RUN":
            while (m := re.match(r"--\S+\s+", body[lead:])):
                lead += m.end()
        rest = body[lead:]
        if rest.lstrip().startswith("["):
            argv = _json_argv(rest.replace("\\\n", " \n"))
            if argv is not None:
                yield _argv(ins.keyword, [(v, ins.line(lead + off)) for v, off in argv])
                continue
        starts = tuple((max(o - lead, 0), line) for o, line in ins.starts)
        yield Script(ins.keyword, rest, starts)
        if ins.keyword == "RUN" and ins.heredocs:
            cmds = simple_commands(rest)
            first = command_words(cmds[0]) if cmds else []
            if cmds and not (first and first[0].text in SHELLS and len(cmds) == 1):
                continue  # the bodies are some command's input
            for h in ins.heredocs:
                head = h.text.split("\n", 1)[0]
                if h.starts and (not head.startswith("#!") or is_shell_shebang(head)):
                    yield Script(ins.keyword, h.text, h.starts)


def shell_script(text: str) -> Iterable[Script]:
    """A shell script file: the whole text, each line on its own line."""
    starts, at = [], 0
    for number, ln in enumerate(text.split("\n"), 1):
        starts.append((at, number))
        at += len(ln) + 1
    yield Script("", text, tuple(starts))


def _json_argv(text: str) -> list[tuple[str, int]] | None:
    """A JSON array of strings with each item's offset, or None if it isn't one."""
    try:
        items = json.loads(text)
    except ValueError:
        return None
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        return None
    out, at = [], 0
    for x in items:
        at = text.find('"', at)
        out.append((x, at))
        at = text.find('"', at + 1)
        while text[at - 1] == "\\" and (len(text[:at]) - len(text[:at].rstrip("\\"))) % 2:
            at = text.find('"', at + 1)
        at += 1
    return out


def precommit_hooks(text: str) -> Iterable[Script]:
    """pre-commit hooks: each hook id is the tool the hook runs, and a hook's `entry:` (a local
    hook's command line, or a repository hook's override) is a command."""
    for number, ln in enumerate(text.split("\n"), 1):
        if (m := re.match(r"^\s*(?:-\s+)?id:\s*['\"]?([\w.-]+)", ln)):
            yield _argv(f"hooks.{m.group(1)}", [(m.group(1), number)])
    for _key, value in yaml_values(text, {"entry"}):
        yield from (value if isinstance(value, list) else [value])


def tox_commands(text: str) -> Iterable[Script]:
    """tox.ini commands, commands_pre and commands_post: one command per (logical) line."""
    in_cmds, lines = False, []
    for number, ln in enumerate(text.split("\n"), 1):
        ln = ln.rstrip("\r")
        if (m := re.match(r"^(commands(?:_pre|_post)?)\s*=\s*(.*)$", ln)):
            in_cmds = True
            if m.group(2).strip():
                lines.append((m.group(2).strip(), number))
        elif in_cmds and ln[:1] in (" ", "\t") and ln.strip():
            lines.append((ln.strip(), number))
        elif ln.strip():
            in_cmds = False
    for block in _logical_lines(lines):
        yield _block("commands", block)


# ----------------------------------------------------------------------------- YAML values

YAML_KEY = re.compile(r"^(\s*)(?:-\s+)?([\w.-]+):(?:[ \t]+(.*))?$")
YAML_BLOCK_ITEM = re.compile(r"^(\s*)-\s+([|>][-+0-9]*)\s*(?:#.*)?$")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _yaml_scalar(value: str, number: int) -> tuple[str, int] | None:
    """An inline YAML scalar's text: quotes removed (double-quoted escapes decoded), a trailing
    comment dropped. None for an alias, a tag or a flow mapping."""
    v = value.strip()
    if not v or v[0] in "*&!{":
        return None
    if v[0] == '"':
        end = re.match(r'"(?:[^"\\]|\\.)*"', v)
        if not end:
            return None
        try:
            return json.loads(end.group()), number
        except ValueError:
            return end.group()[1:-1], number
    if v[0] == "'":
        end = re.match(r"'(?:[^']|'')*'", v)
        return (end.group()[1:-1].replace("''", "'"), number) if end else None
    return re.split(r"\s+#", v, maxsplit=1)[0], number


def _yaml_flow_list(value: str, number: int) -> list[tuple[str, int]] | None:
    v = re.split(r"\s+#", value.strip(), maxsplit=1)[0]
    if not v.startswith("["):
        return None
    try:
        items = json.loads(v)
    except ValueError:
        items = [_yaml_scalar(x, number)[0] if _yaml_scalar(x, number) else x.strip() for x in v.strip("[]").split(",")]
    return [(str(x), number) for x in items]


YAML_MAPPING_ITEM = re.compile(r"^([\w.-]+):(?:[ \t]+(.*))?$")
FLOW_VALUE = re.compile(r"""[{,][ \t]*([\w.-]+)[ \t]*:[ \t]+("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,}]+)""")


def _flow_mapping_values(line: str, keys: set[str], number: int) -> list[tuple[str, tuple[str, int]]]:
    """(key, scalar) for each of `keys` in a one-line flow mapping (`- {name: b, run: astro build}`)."""
    if "{" not in line:
        return []
    start = line.index("{")
    if not line[:start].strip(" -") == "":
        return []  # `key: {…}` is the key's value, read where the key is
    out = []
    for m in FLOW_VALUE.finditer(line, start):
        if m.group(1) in keys and (scalar := _yaml_scalar(m.group(2).strip(), number)) is not None:
            out.append((m.group(1), scalar))
    return out


def _block_scalar(lines: list[str], i: int, parent: int, indicator: str) -> tuple[list[tuple[str, int]], str, int]:
    """A | or > block scalar's lines (dedented), its join separator, and the next line index."""
    body: list[tuple[int, str]] = []
    while i < len(lines) and (not lines[i].strip() or _indent(lines[i]) > parent):
        body.append((i + 1, lines[i]))
        i += 1
    while body and not body[-1][1].strip():
        body.pop()
    width = min((_indent(t) for _, t in body if t.strip()), default=0)
    pieces = [(t[width:], n) for n, t in body]
    return pieces, ("\n" if indicator.startswith("|") else " "), i


def yaml_values(text: str, keys: set[str]) -> Iterable[tuple[str, list[Script] | Script]]:
    """For each `keys` entry in a YAML file: (key, Script) for a scalar (inline, quoted or a |
    or > block), or (key, [Script, …]) for a sequence (block or flow). A light reader for CI
    and compose files, not a YAML parser."""
    lines = [ln.rstrip("\r") for ln in text.split("\n")]
    i = 0
    while i < len(lines):
        m = YAML_KEY.match(lines[i])
        if not m or m.group(2) not in keys:
            for key, scalar in _flow_mapping_values(lines[i], keys, i + 1):  # - {name: x, run: y}
                yield key, _block(key, [scalar])
            # Another key's block scalar (`script: |`, `- |`) is text: a `run:` inside it is no key.
            block = (m.group(3) or "").strip() if m else None
            item = YAML_BLOCK_ITEM.match(lines[i]) if not m else None
            if block is not None and block[:1] in ("|", ">"):
                i = _block_scalar(lines, i + 1, len(m.group(1)), block)[2]
            elif item:
                i = _block_scalar(lines, i + 1, len(item.group(1)), item.group(2))[2]
            else:
                i += 1
            continue
        parent, key, value = len(m.group(1)), m.group(2), (m.group(3) or "")
        number = i + 1
        i += 1
        v = value.strip()
        if v[:1] in ("|", ">"):
            pieces, sep, i = _block_scalar(lines, i, parent, v)
            yield key, _block(key, pieces, sep)
        elif v.startswith("["):
            items = _yaml_flow_list(v, number) or []
            yield key, [_block(key, [item]) for item in items]
        elif v and not v.startswith("#"):
            if (scalar := _yaml_scalar(v, number)) is not None:
                yield key, _block(key, [scalar])
        else:  # a block sequence below the key
            items: list[Script] = []
            while i < len(lines):
                ln = lines[i]
                s = ln.strip()
                if not s or s.startswith("#"):
                    i += 1
                    continue
                if _indent(ln) < parent or (_indent(ln) == parent and not s.startswith("-")):
                    break
                if not s.startswith("-"):
                    break
                item_indent = _indent(ln)
                item = s[1:].strip()
                i += 1
                if item[:1] in ("|", ">"):
                    pieces, sep, i = _block_scalar(lines, i, item_indent, item)
                    items.append(_block(key, pieces, sep))
                    continue
                if item.startswith("["):  # a nested list (GitLab flattens them)
                    items.extend(_block(key, [x]) for x in _yaml_flow_list(item, i) or [])
                    continue
                if (mk := YAML_MAPPING_ITEM.match(item)):  # `- cmd: x` (Taskfile), `- task: y`
                    if mk.group(1) in keys and (scalar := _yaml_scalar(mk.group(2) or "", i)) is not None:
                        items.append(_block(key, [scalar]))
                    continue
                if item.startswith("{"):
                    items.extend(_block(key, [sc]) for k, sc in _flow_mapping_values(item, keys, i))
                    continue
                scalar = _yaml_scalar(item, i)
                pieces = [scalar] if scalar else []
                # A plain item continued on deeper lines is folded into one line.
                while scalar and item[:1] not in "\"'" and i < len(lines) and lines[i].strip() \
                        and _indent(lines[i]) > item_indent and not lines[i].strip().startswith("#"):
                    pieces.append((lines[i].strip(), i + 1))
                    i += 1
                if pieces:
                    items.append(_block(key, pieces, " "))
            yield key, items


def ci_scripts(keys: set[str]) -> Callable[[str], Iterable[Script]]:
    """CI keys whose values are shell scripts (a sequence holds one script per item)."""
    def extract(text: str) -> Iterable[Script]:
        for _key, value in yaml_values(text, keys):
            yield from (value if isinstance(value, list) else [value])
    return extract


def compose_commands(text: str) -> Iterable[Script]:
    """compose command and entrypoint: a string is a command line, a sequence is argv."""
    for key, value in yaml_values(text, {"command", "entrypoint"}):
        if isinstance(value, list):
            if value:
                yield _argv(key, [(s.text, s.starts[0][1]) for s in value])
        else:
            yield value


# ----------------------------------------------------------------------------- sources

@dataclass(frozen=True)
class ScriptSource:
    name: str
    match: Callable[[str, str], bool]  # (repo-relative path, file name)
    extract: Callable[[str], Iterable[Script]]


COMPOSE = re.compile(r"(docker-)?compose(\.[\w-]+)?\.ya?ml")
DOCKERFILE = re.compile(r"Dockerfile(\..+)?|.+\.[Dd]ockerfile")
SHELL_EXTENSIONS = (".sh", ".bash", ".zsh", ".ksh", ".bats", ".dash", ".ash")
TASKFILE = re.compile(r"(?i)taskfile(\.dist)?\.ya?ml")  # go-task
HUSKY_HOOK = re.compile(r"(^|/)\.husky/[^/._][^/.]*$")  # .husky/pre-commit (not .husky/_/…)
SCRIPT_SOURCES: tuple[ScriptSource, ...] = (
    ScriptSource("package.json scripts", lambda rel, n: n == "package.json", package_json_scripts),
    ScriptSource("Makefile", lambda rel, n: n in ("Makefile", "makefile", "GNUmakefile") or n.endswith(".mk"), make_recipes),
    ScriptSource("justfile", lambda rel, n: n.lower() in ("justfile", ".justfile") or n.endswith(".just"), just_recipes),
    ScriptSource("GitHub workflow", lambda rel, n: bool(re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel)),
                 ci_scripts({"run"})),
    ScriptSource("GitLab CI", lambda rel, n: n in (".gitlab-ci.yml", ".gitlab-ci.yaml"),
                 ci_scripts({"script", "before_script", "after_script"})),
    ScriptSource("Dockerfile", lambda rel, n: bool(DOCKERFILE.fullmatch(n)), dockerfile_commands),
    ScriptSource("compose", lambda rel, n: bool(COMPOSE.fullmatch(n)), compose_commands),
    ScriptSource("pre-commit", lambda rel, n: n in (".pre-commit-config.yaml", ".pre-commit-config.yml"), precommit_hooks),
    ScriptSource("tox", lambda rel, n: n == "tox.ini", tox_commands),
    ScriptSource("Taskfile", lambda rel, n: bool(TASKFILE.fullmatch(n)), ci_scripts({"cmds", "cmd"})),
    ScriptSource("shell script", lambda rel, n: n.lower().endswith(SHELL_EXTENSIONS) or bool(HUSKY_HOOK.search(rel)),
                 shell_script),
)
SHEBANG_SOURCE = ScriptSource("shell script (shebang)", lambda rel, n: False, shell_script)


def script_source(rel: str, name: str, text: str | None = None) -> ScriptSource | None:
    """The script-bearing format of a file, by its path; with its text, an extension-less file
    whose shebang names a shell is a shell script too."""
    found = next((s for s in SCRIPT_SOURCES if s.match(rel, name)), None)
    if found is None and text is not None and "." not in name and text.startswith("#!"):
        if is_shell_shebang(text.split("\n", 1)[0]):
            return SHEBANG_SOURCE
    return found
