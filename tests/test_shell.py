# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/shell.py: the shell lexer (against shlex as the oracle for
word splitting), command position, and every script-bearing source with its source lines.
Run in Docker: docker compose run --rm test"""
import shlex
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import shell  # noqa: E402


def names(text: str) -> list[str]:
    return shell.commands_in(text)


def cmds(scripts) -> list[tuple[str, list[tuple[str, int]]]]:
    return [(s.anchor, s.commands()) for s in scripts]


class LexerTest(unittest.TestCase):
    def test_words_agree_with_shlex(self):
        """Without operators, the lexer's words are shlex's POSIX words."""
        for text in ['a "b c" d', "a 'b \"c\" d' e", 'a "b \\" c" d', "a\\ b c", 'x"y"z \'q\'r',
                     'echo "a\\\\b" \'c\\d\'', "a\tb", 'say "it\'s"']:
            words = [w.text for c in shell.simple_commands(text) for w in c]
            self.assertEqual(words, shlex.split(text, posix=True), text)
        # One deliberate difference: POSIX sh drops a backslash-newline (a line continuation);
        # shlex keeps the newline in the word.
        self.assertEqual([w.text for c in shell.simple_commands("a\\\nb") for w in c], ["ab"])

    def test_offsets(self):
        text = 'FOO=1 "my tool" --x\n  next build'
        self.assertEqual([(w.text, w.offset) for c in shell.simple_commands(text) for w in c],
                         [("FOO=1", 0), ("my tool", 6), ("--x", 16), ("next", 22), ("build", 27)])

    def test_unbalanced_quotes_raise(self):
        for text in ['echo "a', "echo 'a", 'echo "a\\"']:
            with self.assertRaises(shell.ShellError, msg=text):
                shell.simple_commands(text)


class CommandPositionTest(unittest.TestCase):
    def test_separators(self):
        self.assertEqual(names("a; b && c || d | e & f\ng"), list("abcdefg"))
        self.assertEqual(names("(cd web && vite build)"), ["cd", "vite"])
        self.assertEqual(names("x=$(astro check) y=`tsc -v`"), ["astro", "tsc"])
        self.assertEqual(names("npx tsc -p . && uv run pytest -q"), ["npx", "tsc", "uv", "pytest"])
        self.assertEqual(names("echo tsc; python -m mypy src | tee out"), ["echo", "python", "mypy", "tee"])
        self.assertEqual(names("NODE_ENV=production ./node_modules/.bin/next build"), ["next"])
        self.assertEqual(names("pnpm exec vitest run $(poetry run black --version)"), ["pnpm", "vitest", "poetry", "black"])

    def test_separators_inside_quotes_are_text(self):
        self.assertEqual(names('echo "Example; astro build"'), ["echo"])
        self.assertEqual(names("echo 'a && astro build | b'"), ["echo"])
        self.assertEqual(names('echo "it\'s; astro build"'), ["echo"])  # a quote inside the other quotes
        self.assertEqual(names('echo "say \\"x; astro\\" now"'), ["echo"])  # escaped quotes
        self.assertEqual(names("echo a\\;astro b"), ["echo"])  # an escaped separator
        self.assertEqual(names('echo "$(astro build)"'), ["echo"])  # substitution inside quotes isn't followed

    def test_comments(self):
        self.assertEqual(names("echo done # old recipe; astro build"), ["echo"])
        self.assertEqual(names("# astro build\nvite build"), ["vite"])
        self.assertEqual(names("echo a#b; tsc"), ["echo", "tsc"])  # # inside a word isn't a comment
        self.assertEqual(names("echo '# not; a comment' ; tsc"), ["echo", "tsc"])  # a comment char inside quotes
        self.assertEqual(names('echo "x" # "unclosed'), ["echo"])  # a quote inside a comment

    def test_heredoc_bodies_are_not_commands(self):
        self.assertEqual(names("cat <<EOF > notes\nastro build\nEOF\nvite build"), ["cat", "vite"])
        self.assertEqual(names("cat <<-'END'\n\tastro build\n\tEND\ntsc"), ["cat", "tsc"])
        self.assertEqual(names('cat <<"X"\nastro build; tsc\nX'), ["cat"])

    def test_redirections_and_keywords(self):
        self.assertEqual(names("> out.log astro build 2>&1"), ["astro"])
        self.assertEqual(names("if ! tsc --noEmit; then eslint .; else exit 1; fi"), ["tsc", "eslint", "exit"])
        self.assertEqual(names("for f in astro vite; do ruff $f; done"), ["ruff"])
        self.assertEqual(names("sudo env CI=1 time pytest"), ["pytest"])

    def test_continuations_tabs_and_crlf(self):
        self.assertEqual(names("npm ci && \\\n  astro build"), ["npm", "astro"])
        self.assertEqual(names("npm\tci\t&&\tastro\tbuild"), ["npm", "astro"])
        self.assertEqual(names("npm ci\r\nastro build\r\n"), ["npm", "astro"])

    def test_expansions_stay_in_words(self):
        self.assertEqual(names("echo ${A:-x; astro}; tsc"), ["echo", "tsc"])
        self.assertEqual(names("echo $((1; 2)) && tsc"), ["echo", "tsc"])


class SourcesTest(unittest.TestCase):
    def test_package_json_value_line(self):
        pj = '{\n  "scripts": {\n    "build":\n      "astro build",\n    "lint": "eslint . && tsc"\n  }\n}\n'
        self.assertEqual(cmds(shell.package_json_scripts(pj)),
                         [("scripts.build", [("astro", 4)]), ("scripts.lint", [("eslint", 5), ("tsc", 5)])])
        dup = '{"scripts": {"a": "vite", "a": "astro build"}}'
        self.assertEqual(cmds(shell.package_json_scripts(dup)), [("scripts.a", [("astro", shell.UNPINNED)])])
        with self.assertRaises(shell.ShellError):  # not JSON: reported as unread, never an empty list
            list(shell.package_json_scripts('{"scripts": {"a": "vite",}}'))

    def test_makefile(self):
        mk = ("# astro build\nbuild: deps\n\t@uv run pytest  # ; astro build\n\t-echo 'a; tsc' \\\n\t  && vite build\n"
              "lint:\n\truff check . && echo $$HOME\n")
        self.assertEqual(cmds(shell.make_recipes(mk)),
                         [("build", [("uv", 3), ("pytest", 3)]), ("build", [("echo", 4), ("vite", 5)]),
                          ("lint", [("ruff", 7), ("echo", 7)])])

    def test_justfile(self):
        jf = "test:\n    @pytest -q\n    echo 'x; tsc'\npy:\n    #!/usr/bin/env python3\n    import os\n"
        self.assertEqual(cmds(shell.just_recipes(jf)), [("test", [("pytest", 2)]), ("test", [("echo", 3)])])

    def test_ci_yaml(self):
        gh = ("jobs:\n  t:\n    steps:\n      - run: |\n          npm ci # ; astro build\n          cat <<EOF\n"
              "          astro build\n          EOF\n          npx vitest run\n      - run: \"echo 'a'; tsc\"  # c\n"
              "      - run: echo hi # ; astro build\n")
        self.assertEqual(cmds(shell.ci_scripts({"run"})(gh)),
                         [("run", [("npm", 5), ("cat", 6), ("npx", 9), ("vitest", 9)]),
                          ("run", [("echo", 10), ("tsc", 10)]), ("run", [("echo", 11)])])
        gl = "test:\n  script:\n    - pytest -q\n    - >\n      mypy\n      src\n    - [\"ruff check\", \"tsc\"]\n  image: python:3.12\n"
        self.assertEqual([c for _, c in cmds(shell.ci_scripts({"script"})(gl))],
                         [[("pytest", 3)], [("mypy", 5)], [("ruff", 7)], [("tsc", 7)]])  # a nested list is flattened
        gl2 = "test:\n  script: [\"ruff check .\", \"tsc\"]\n"
        self.assertEqual([c for _, c in cmds(shell.ci_scripts({"script"})(gl2))], [[("ruff", 2)], [("tsc", 2)]])

    def test_dockerfile(self):
        df = ('FROM node:22\nRUN npm ci && \\\n    # a comment line\n    npx tsc\nRUN --mount=type=cache,target=/x pip install x\n'
              'CMD ["node", \\\n     "dist/index.js"]\nENTRYPOINT ["/usr/bin/tini", "--"]\nRUN <<EOF\nastro build\nEOF\n'
              'RUN echo "a; astro build"\n')
        self.assertEqual(cmds(shell.dockerfile_commands(df)),
                         [("RUN", [("npm", 2), ("npx", 4), ("tsc", 4)]), ("RUN", [("pip", 5)]), ("CMD", [("node", 6)]),
                          ("ENTRYPOINT", [("tini", 8)]), ("RUN", []), ("RUN", [("astro", 10)]), ("RUN", [("echo", 12)])])

    def test_compose(self):
        dc = ("services:\n  web:\n    command: [\"npx\", \"astro\", \"dev\"]\n  worker:\n    command:\n      - celery\n"
              "      - -A\n  db:\n    entrypoint: sh -c 'echo; tsc'\n")
        self.assertEqual(cmds(shell.compose_commands(dc)),
                         [("command", [("npx", 3), ("astro", 3)]), ("command", [("celery", 6)]), ("entrypoint", [("sh", 9)])])

    def test_precommit_and_tox(self):
        pc = "repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    hooks:\n      - id: ruff\n"
        self.assertEqual(cmds(shell.precommit_hooks(pc)), [("hooks.ruff", [("ruff", 4)])])
        tox = "[testenv]\ncommands =\n    pytest {posargs}\n    coverage report # ; astro build\ndeps = x\n"
        self.assertEqual(cmds(shell.tox_commands(tox)), [("commands", [("pytest", 3)]), ("commands", [("coverage", 4)])])

    def test_unparseable_script_raises(self):
        with self.assertRaises(shell.ShellError):
            next(iter(shell.package_json_scripts('{"scripts": {"a": "echo \\"x"}}'))).commands()



class HereStringTest(unittest.TestCase):
    """Round 4 #11 (t1 #6, #6b): `<<<` is a here-string (one word of data), not a heredoc."""

    def test_probe_here_string_then_command(self):
        self.assertEqual(names('grep -q site <<< "$npm_package_name"\nastro build'), ["grep", "astro"])

    def test_neighbours(self):
        self.assertEqual(names("cat <<<EOF\nastro build\nEOF"), ["cat", "astro", "EOF"])  # EOF is a command here
        self.assertEqual(names("read a <<< 'x y'; tsc"), ["read", "tsc"])
        self.assertEqual(names("cat <<< $(astro build)"), ["cat", "astro"])  # the substitution runs
        self.assertEqual(names("cat <<<x <<EOF\nastro\nEOF\nvite"), ["cat", "vite"])
        self.assertEqual(shell.heredoc_delimiters('a <<< "b" <<-\'E\' <<"F" <<\\G'), [("E", True), ("F", False), ("G", False)])

    def test_dockerfile_here_string_keeps_later_instructions(self):
        df = 'FROM python:3.12 AS build\nRUN grep -q x <<< "abc" || true\nFROM nginx:1.27\n'
        import manifests
        self.assertEqual([i.keyword for i in manifests.dockerfile_instructions(df)], ["FROM", "RUN", "FROM"])
        df2 = "RUN echo '<<EOF' && tsc\nRUN vite\n"  # quoted: no heredoc opened
        self.assertEqual(cmds(shell.dockerfile_commands(df2)), [("RUN", [("echo", 1), ("tsc", 1)]), ("RUN", [("vite", 2)])])


class HeredocTest(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(names("cat <<A <<'B'\nastro\nA\ntsc\nB\nvite"), ["cat", "vite"])  # two on one line
        self.assertEqual(names("cat <<-E\n\t\tastro\n\tE\nvite"), ["cat", "vite"])  # <<- strips tabs
        self.assertEqual(names("cat << \"E\"\nastro\nE\r\nvite"), ["cat", "vite"])  # CRLF delimiter line
        self.assertEqual(names("cat <<E\nastro\n E\nE\nvite"), ["cat", "vite"])  # an indented E is body

    def test_dockerfile_run_heredoc_bodies(self):
        """Round 4 #12 (t3 #20, t4 #20b): a RUN heredoc body is a shell script."""
        df = ("FROM node:20\nRUN <<EOF\nnpm ci\nastro build\nEOF\n"
              "RUN python3 <<EOF\nimport vite\nEOF\n"  # python's input: not shell
              "RUN <<EOF\n#!/usr/bin/env python3\ntsc()\nEOF\n"  # a python shebang: not shell
              "RUN bash <<-EOF\n\tvitest run\n\tEOF\n"  # a shell reading it
              "COPY <<EOF /etc/x\nruff\nEOF\n"  # a file's content
              "RUN <<A <<B\neslint .\nA\nprettier .\nB\nCMD [\"node\"]\n")
        got = [(a, c) for a, c in cmds(shell.dockerfile_commands(df)) if c]
        self.assertEqual(got, [("RUN", [("npm", 3), ("astro", 4)]), ("RUN", [("python3", 6)]), ("RUN", [("bash", 13)]),
                               ("RUN", [("vitest", 14)]), ("RUN", [("eslint", 20)]), ("RUN", [("prettier", 22)]),
                               ("CMD", [("node", 24)])])


class MakeExpansionTest(unittest.TestCase):
    """Round 4 #13 (t2 #11): make expands $(X) and ${X} before the shell sees the line."""

    def recipes(self, mk: str):
        return [c for _, c in cmds(shell.make_recipes(mk))]

    def test_probe_bin_variable(self):
        self.assertEqual(self.recipes("BIN=node_modules/.bin\nbuild:\n\t$(BIN)/astro build\n"), [[("astro", 3)]])

    def test_neighbours(self):
        mk = ("PY ?= python3\nTOOLS := ${PWD}/bin\nall:\n\t${TOOLS}/ruff check .\n\t$(PY) -m pytest\n"
              "\t$(UNKNOWN) build\n\techo $$(tsc -v) $@\n\t$(shell vite) x\n")
        self.assertEqual(self.recipes(mk), [[("ruff", 4)], [("python3", 5), ("pytest", 5)], [(shell.MAKE_UNKNOWN, 6)],
                                            [("echo", 7), ("tsc", 7)], [(shell.MAKE_UNKNOWN, 8)]])
        with self.assertRaises(shell.MakeTooDeep):  # a loop is no conclusion (round 5 #18)
            shell.expand_make("$(A)", {"A": "$(B)", "B": "$(A)"})

    def test_target_anchor_is_never_a_path(self):
        """Round 4 #7 (t8 #44): an absolute or path-like target is not an anchor."""
        mk = "/home/someone/www/index.html: src/x\n\tastro build\nout/app: x\n\ttsc\nbuild:\n\tvite\n"
        self.assertEqual([s.anchor for s in shell.make_recipes(mk)], ["", "", "build"])


class ShellGrammarTest(unittest.TestCase):
    def test_case_patterns_are_not_commands(self):
        sh = "case \"$1\" in\n  build|b) astro build ;;\n  (lint) eslint . ;&\n  *) vite ;;\nesac\ntsc"
        self.assertEqual(names(sh), ["astro", "eslint", "vite", "tsc"])
        self.assertEqual(names("case x in a) case y in b) ruff;; esac;; esac; tsc"), ["ruff", "tsc"])

    def test_functions_subshells_and_prefixes(self):
        self.assertEqual(names("build() { astro build; }\nfunction lint { eslint .; }\nfunction t() ( tsc )"),
                         ["astro", "eslint", "tsc"])
        self.assertEqual(names("(cd web; exec vite build) && nohup time -p pytest & xargs -n 1 -I{} ruff {}"),
                         ["cd", "vite", "pytest", "ruff"])
        self.assertEqual(names("timeout -s KILL 30 vitest run; sudo -u ci env -u X FOO=1 tsc; command -v astro"),
                         ["vitest", "tsc"])
        self.assertEqual(names("diff <(eslint a) >(tee b) 2>/dev/null 3<in"), ["diff", "eslint", "tee"])

    def test_runner_option_values_are_not_tools(self):
        """Round 4 #16 (t5 #33): `uv run --with ruff python …` runs python."""
        self.assertEqual(names("uv run --with ruff python tools/gen.py"), ["uv", "python"])
        self.assertEqual(names("uvx --from ruff ruff check"), ["uvx", "ruff"])
        self.assertEqual(names("npx -p typescript tsc --noEmit"), ["npx", "tsc"])
        self.assertEqual(names("pnpm --filter web exec vitest run"), ["pnpm", "vitest"])
        self.assertEqual(names("poetry run -C api pytest"), ["poetry", "pytest"])
        self.assertEqual(names("python3 -u -W ignore -m mypy src; python -c 'import ruff'"), ["python3", "mypy", "python"])
        self.assertEqual(names("uv run --with=ruff -- pytest"), ["uv", "pytest"])


class ShellScriptSourceTest(unittest.TestCase):
    """Round 4 #14 (t5 #32): shell script files are script sources."""

    def test_sources(self):
        self.assertIsNotNone(shell.script_source("scripts/build.sh", "build.sh"))
        self.assertIsNotNone(shell.script_source("x/deploy.bash", "deploy.bash"))
        self.assertIsNotNone(shell.script_source(".husky/pre-commit", "pre-commit"))
        self.assertIsNone(shell.script_source(".husky/_/husky.sh".replace(".sh", ""), "husky"))
        self.assertIsNotNone(shell.script_source("bin/release", "release", "#!/usr/bin/env bash\nastro build\n"))
        self.assertIsNotNone(shell.script_source("bin/x", "x", "#!/bin/sh -e\nastro build\n"))
        self.assertIsNone(shell.script_source("bin/gen", "gen", "#!/usr/bin/env python3\nprint(1)\n"))
        self.assertIsNone(shell.script_source("bin/x", "x", "astro build\n"))

    def test_lines(self):
        src = shell.script_source("b.sh", "b.sh")
        self.assertEqual(cmds(src.extract("#!/bin/sh\nset -e\n\nastro build \\\n  --x\ntsc\n")),
                         [("", [("set", 2), ("astro", 4), ("tsc", 6)])])


class YamlBlockScalarTest(unittest.TestCase):
    """Round 4 P3c (t5 #36): a `run:` inside another key's block scalar is text."""

    def test_probe(self):
        wf = ("jobs:\n  notes:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n"
              "            const body = `\n            run: astro build\n            `;\n      - run: tsc\n")
        self.assertEqual(cmds(shell.ci_scripts({"run"})(wf)), [("run", [("tsc", 10)])])

    def test_neighbours(self):
        wf = ("a: >-\n  run: astro\nb:\n  - |\n    run: vite\n  - run: eslint\nc: |2\n    run: x\n"
              "run: |\n  ruff\n  run: not-a-key\n")
        self.assertEqual(cmds(shell.ci_scripts({"run"})(wf)), [("run", [("eslint", 6)]), ("run", [("ruff", 10)])])


class SubstitutionTest(unittest.TestCase):
    """Round 5 #12 (t3 #41): a closing backtick or `)` ends a substitution, not the command
    around it; a substitution glued to a path is the path's prefix (the basename rule)."""

    def test_probe(self):
        self.assertEqual(sorted(names("#!/bin/sh\necho `date` vite\nX=`pwd` ; echo done\n$(npm bin)/eslint src\n")),
                         sorted(["echo", "date", "pwd", "echo", "npm", "eslint"]))

    def test_neighbours(self):
        self.assertEqual(sorted(names("X=$(pwd) astro build")), sorted(["pwd", "astro"]))  # an assignment's value
        self.assertEqual(sorted(names("`npm bin`/vitest run && echo `astro` done")), sorted(["npm", "vitest", "echo", "astro"]))
        self.assertEqual(sorted(names("echo $(echo $(tsc -v)) vite; vitest")), sorted(["echo", "echo", "tsc", "vitest"]))
        self.assertEqual(sorted(names("x=$(case $a in (b) tsc ;; esac) vite")), sorted(["tsc", "vite"]))  # ) of a case pattern
        self.assertEqual(sorted(names("echo $( (cd web && vite build) ) astro")), sorted(["echo", "cd", "vite"]))
        self.assertEqual(sorted(names("$(which tsc) --build")), sorted(["which", shell.SUBST]))  # no path written
        self.assertEqual(sorted(names("cat <<< $(astro build) | vitest")), sorted(["cat", "astro", "vitest"]))


class RunnerTableTest(unittest.TestCase):
    """Round 5 #13 (t12 #111): the runners that run another package's tool."""

    def test_probe(self):
        self.assertEqual([names(c) for c in ("npm exec vitest run", "npm x -- eslint .", "yarn workspace web astro build")],
                         [["npm", "vitest"], ["npm", "eslint"], ["yarn", "astro"]])

    def test_neighbours(self):
        cases = {
            "yarn dlx -p typescript tsc": ["yarn", "tsc"],
            "pnpm dlx create-vite": ["pnpm", "create-vite"],
            "pnpm --filter web exec vitest": ["pnpm", "vitest"],
            "pnpm -F web exec -- vitest": ["pnpm", "vitest"],
            "bunx --bun vite": ["bunx", "vite"],
            "bun x vite": ["bun", "vite"],
            "npm exec --package=eslint -- eslint .": ["npm", "eslint"],
            "npm exec -w web -- vitest": ["npm", "vitest"],
            "npm run build": ["npm"],  # a script name, not a tool
            "yarn workspace @scope/web run build": ["yarn", "run"],
        }
        for line, want in cases.items():
            with self.subTest(line=line):
                self.assertEqual(names(line), want)


class MakeDefineTest(unittest.TestCase):
    """Round 5 #18 (t12 #116, t5 #56b): define … endef is a variable, not a recipe; an expansion
    too deep or too large to follow is an incomplete check, never a guess."""

    def recipes(self, mk: str):
        return [c for _, c in cmds(shell.make_recipes(mk))]

    def test_probe_canned_recipe(self):
        mk = ("build: BIN := node_modules/.bin\nbuild::\n\t$(BIN)/astro build\ndefine run-tests\n\tvitest run\nendef\n"
              "test:\n\t$(run-tests)\n")
        self.assertEqual(cmds(shell.make_recipes(mk)), [("build", [("astro", 3)]), ("test", [("vitest", 8)])])

    def test_probe_deep_expansion(self):
        lines = ["V0 := astro"] + [f"V{i} := $(V{i - 1}) $(V{i - 1})" for i in range(1, 30)]
        mk = "\n".join(lines) + "\nbuild:\n\t$(V8) build\nbig:\n\t$(V20) build\n"
        scripts = list(shell.make_recipes(mk))
        self.assertEqual(scripts[0].commands()[0], ("astro", 32))
        with self.assertRaises(shell.ShellError):
            scripts[1].commands()

    def test_neighbours(self):
        self.assertEqual(self.recipes("define HELP\n\techo vite build\nendef\nall:\n\t@echo ok\n"), [[("echo", 5)]])
        self.assertEqual(self.recipes("define T =\n@vitest\n-tsc\nendef\na:\n\t$(T)\nb:\n\t$(T)\n"),
                         [[("vitest", 6), ("tsc", 6)], [("vitest", 8), ("tsc", 8)]])
        rec = list(shell.make_recipes("A = $(B) $(B)\nB = $(A) $(A)\nbuild:\n\t$(A) astro build\nok:\n\ttsc\n"))
        self.assertRaises(shell.ShellError, rec[0].commands)
        self.assertEqual(rec[1].commands(), [("tsc", 6)])  # the rest of the Makefile still counts
        self.assertEqual(self.recipes("export define X\n\tvite\nendef\n"), [])


if __name__ == "__main__":
    unittest.main()
