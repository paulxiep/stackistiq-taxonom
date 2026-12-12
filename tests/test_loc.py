# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/loc.py (line counts). Fixtures are strings or temp folders
built at runtime. Run in Docker: docker compose run --rm test"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import gitcmd  # noqa: E402
import loc  # noqa: E402

TAXONOMY = ROOT / "stackistiq-extract" / "taxonom.json"
BUNDLE = json.loads(TAXONOMY.read_text(encoding="utf-8"))
HAS_GIT = shutil.which("git") is not None

# Syntax as tokei's languages.json gives it (MIT OR Apache-2.0), in the bundle's field names.
SYNTAX = {
    "c": {"line_comment": ["//"], "block_comment": [["/*", "*/"]], "quotes": [['"', '"']]},
    "go": {"line_comment": ["//"], "block_comment": [["/*", "*/"]], "quotes": [['"', '"']]},
    "java": {"line_comment": ["//"], "block_comment": [["/*", "*/"]], "quotes": [['"', '"']]},
    "javascript": {"line_comment": ["//"], "block_comment": [["/*", "*/"]], "quotes": [['"', '"'], ["'", "'"], ["`", "`"]]},
    "python": {"line_comment": ["#"], "quotes": [['"', '"'], ["'", "'"]], "doc_quotes": [['"""', '"""'], ["'''", "'''"]]},
    "rust": {"line_comment": ["//"], "block_comment": [["/*", "*/"]], "nested": True,
             "quotes": [['"', '"'], ['#"', '"#']], "verbatim_quotes": [['r##"', '"##'], ['r#"', '"#']]},
}

# ---------------------------------------------------------------------------------------------
# Conformance fixtures from tokei's tests/data (MIT OR Apache-2.0, https://github.com/XAMPPRocky/tokei),
# commit c14f744716272fadeb27a74443cdffa0af35f82f (v15.0.0, the commit pinned in
# tools/import/sources.json). Each file's first line holds tokei's expected counts.
TOKEI_C = (  # tests/data/c.c (CRLF line endings in tokei's repository)
    '// 50 lines 33 code 8 comments 9 blanks\n\n/* /* we can\'t nest block comments in c, but we can start one */\nint main(void) {\n\tchar *start = "/*";\n\n\tint x = 1;\n\tx += 2; // end of line comment */\n}\n\nvoid foo() {\n\tchar *esc = "\\"/*escaped quotes in a string and block comment*/\\"";\n\tfunc1();\n\tfunc2();\n\tchar *next_line =\n\t\t"*/ /*string on new line\\\n\t\tcontinued to another line\\\n\t\tbar();\\\n\t\t*/";\n\n\tchar *next_line2 = "line1\\\n\t\t// not a real comment\\\n\t\tline3*/";\n\n\t/* Block comment\n\t// line comment in a block comment\n\tend block comment*/\n\n\tchar *late_start = // "\n\t\t"wow\\\n\t\tthat\'s pretty neat";\n\n\tchar *late_start2 = /* " */\n\t\t"*/ still just a string"; // but this is a line comment\n}\n\nvoid foobar() {\n\tint a = 4; // /*\n    int b = 5;\n    int c = 6; // */\n}\n\n/*\\\n / comment\n\\*/\nstruct Point {\n    int x;\n    int y;\n    int z;\n};\n'
).replace("\n", "\r\n")
TOKEI_GO = (  # tests/data/go.go
    '// 37 lines 24 code 6 comments 7 blanks\n\n// Package main is a test file.\npackage main\n\nimport (\n\t"errors"\n)\n\n/* /**/\nfunc main() {\n\tstart := "/*"\n\n\tfor {\n\t\tif len(start) >= 2 && start[1] == \'*\' && start[0] == \'/\' { // found the */\n\t\t\tbreak\n\t\t}\n\t}\n\n\tif err := Foo(42, start); err != nil {\n\t\tpanic(err)\n\t}\n}\n\n// Foo is a function. /* nested comment */\nfunc Foo(\n\t// first\n\ta int,\n\ts string, /* second */\n) (err error) {\n\tm := `a\nmultiline\nstring`\n\treturn errors.New(m)\n}\n\n// end of file\n'
)
TOKEI_JAVA = (  # tests/data/java.java
    '/* 37 lines 23 code 5 comments 9 blanks */\n\n/*\n * Simple test class\n */\npublic class Test\n{\n    int j = 0; // Not counted\n    public static void main(String[] args)\n    {\n        Foo f = new Foo();\n        f.bar();\n        \n    }\n}\n\nclass Foo\n{\n    public void bar()\n    {\n      System.out.println("FooBar"); //Not counted\n    }\n}\n\n// issues/915\npublic class BackSlash {\n    public void run()\n    {\n      "\\\\"; // 1 code + 2 blanks\n\n\n      "\\\\"; // 1 code + 3 blanks\n\n\n\n    }\n}\n'
)
TOKEI_JS = (  # tests/data/javascript.js
    '// 33 lines, 14 code, 12 comments, 7 blanks\n\n/*\n * /* Nested comment\n * // single line comment\n * */\n\n/*\n\nfunction add(a, b) {\n  return a + b;\n}\n*/\n\nclass Rectangle {\n  constructor(width, height) {\n    this.width = width;\n    this.height = height;\n  }\n\n  get area() {\n    return this.calcArea();\n  }\n\n  calcArea() {\n    return this.width * this.height;\n  }\n}\n\nlet rect = new Rectangle(20, 20);\nconsole.log(rect.area); // 400\n\n// Comment\n'
)
TOKEI_PY = (  # tests/data/python.py
    '# 15 lines, 10 code, 2 comments, 3 blanks\n\n\ndef add(x, y):\n    """\n    Hello World\n    # Real Second line\n    Second line\n    """\n\n    string = "Hello World  #\\\n    "\n    y += len(string)\n    # Add the two numbers.\n    x + y\n'
)
HEADER = re.compile(r"(\d+) lines,? (\d+) code,? (\d+) comments,? (\d+) blanks")


def counts(text: str, lang: str) -> tuple[int, int, int, int]:
    classes = loc.classify_lines(text, loc.Syntax.from_spec(SYNTAX[lang]))
    return len(classes), classes.count(loc.CODE), classes.count(loc.COMMENT), classes.count(loc.BLANK)


def header(text: str) -> tuple[int, int, int, int]:
    return tuple(int(x) for x in HEADER.search(text).groups())  # type: ignore[union-attr,return-value]


class TokeiConformanceTest(unittest.TestCase):
    def test_exact_matches(self):
        for text, lang in ((TOKEI_C, "c"), (TOKEI_GO, "go"), (TOKEI_JAVA, "java")):
            with self.subTest(lang=lang):
                self.assertEqual(counts(text, lang), header(text))

    def test_blank_line_inside_a_block_comment_is_blank(self):
        # Deliberate difference: tokei counts the blank line inside "/*\n\nfunction add…*/" as a
        # comment (12 comments, 7 blanks); here a blank line is always blank.
        self.assertEqual(header(TOKEI_JS), (33, 14, 12, 7))
        self.assertEqual(counts(TOKEI_JS, "javascript"), (33, 14, 11, 8))

    def test_docstrings_count_as_comments(self):
        # Deliberate difference: tokei counts the 5-line docstring as code (10 code, 2 comments).
        self.assertEqual(header(TOKEI_PY), (15, 10, 2, 3))
        self.assertEqual(counts(TOKEI_PY, "python"), (15, 5, 7, 3))

    def test_bundle_syntax_gives_the_same_counts(self):
        syntaxes = loc.Syntaxes(BUNDLE["languages"])
        if syntaxes.get("c") is None:
            self.skipTest("bundle has no languages[*].syntax yet")
        for text, lang in ((TOKEI_C, "c"), (TOKEI_GO, "go"), (TOKEI_JAVA, "java"), (TOKEI_JS, "javascript"), (TOKEI_PY, "python")):
            with self.subTest(lang=lang):
                classes = loc.classify_lines(text, syntaxes.get(lang))
                self.assertEqual(classes, loc.classify_lines(text, loc.Syntax.from_spec(SYNTAX[lang])))


class LineModelTest(unittest.TestCase):
    def classify(self, text: str, lang: str) -> list[str]:
        return loc.classify_lines(text, loc.Syntax.from_spec(SYNTAX[lang]))

    def test_nested_block_comments(self):
        text = "/* a /* nested */ still comment */\nfn x() {}\n"
        self.assertEqual(self.classify(text, "rust"), [loc.COMMENT, loc.CODE])
        # C doesn't nest: the first */ closes the comment, so the rest of the line is code.
        self.assertEqual(self.classify(text, "c"), [loc.CODE, loc.CODE])

    def test_comment_markers_inside_strings(self):
        text = 'let s = "/* not a comment";\nlet t = "// nor this";\nlet u = r#"a "/*" b"#;\n// real\n'
        self.assertEqual(self.classify(text, "rust"), [loc.CODE, loc.CODE, loc.CODE, loc.COMMENT])

    def test_escaped_quote_keeps_the_string_open(self):
        text = 's = "a \\" # still string"\n# comment\n'
        self.assertEqual(self.classify(text, "python"), [loc.CODE, loc.COMMENT])

    def test_any_code_makes_a_code_line(self):
        text = "/* start\nend */ int x;\nint y; /* tail\n*/\n"
        self.assertEqual(self.classify(text, "c"), [loc.COMMENT, loc.CODE, loc.CODE, loc.COMMENT])

    def test_docstrings_and_string_assignments(self):
        text = 'def f():\n    """Doc\n\n    more\n    """\n    x = """data\n    still data\n    """\n'
        self.assertEqual(self.classify(text, "python"),
                         [loc.CODE, loc.COMMENT, loc.BLANK, loc.COMMENT, loc.COMMENT, loc.CODE, loc.CODE, loc.CODE])

    def test_blank_lines_inside_comments_and_strings(self):
        text = "/*\n\n*/\nlet s = `a\n\nb`;\n"
        self.assertEqual(self.classify(text, "javascript"),
                         [loc.COMMENT, loc.BLANK, loc.COMMENT, loc.CODE, loc.BLANK, loc.CODE])

    def test_language_without_syntax_counts_non_blank_lines_as_code(self):
        self.assertEqual(loc.classify_lines("a\n\n# b\n", None), [loc.CODE, loc.BLANK, loc.CODE])

    def test_lines_split_like_git_blame(self):
        # Only "\n" ends a line; "\r" is stripped when classifying; form feeds don't split.
        self.assertEqual(loc.split_lines("a\r\nb\x0cc\nd"), ["a\r", "b\x0cc", "d"])
        self.assertEqual(loc.split_lines("a\n"), ["a"])
        self.assertEqual(loc.classify_lines("x\r\n\r\n", None), [loc.CODE, loc.BLANK])

    def test_classify_file_returns_per_line_classes(self):
        syntaxes = loc.Syntaxes({"python": {"syntax": SYNTAX["python"]}})
        fl = loc.classify_file("a.py", "import os\n\n# c\n", "python", syntaxes)
        self.assertEqual(fl.lines, [("python", loc.CODE), ("python", loc.BLANK), ("python", loc.COMMENT)])
        self.assertEqual(fl.counts["python"].as_dict(), {"files": 1, "code": 1, "comment": 1, "blank": 1})


def notebook(cells, kernel="python", indent=1) -> str:
    nb = {"cells": [{"cell_type": t, "metadata": {}, "source": src} for t, src in cells],
          "metadata": {"kernelspec": {"language": kernel, "name": kernel}}, "nbformat": 4, "nbformat_minor": 5}
    return json.dumps(nb, indent=indent) + "\n"


class NotebookTest(unittest.TestCase):
    def setUp(self):
        self.syntaxes = loc.Syntaxes({"python": {"syntax": SYNTAX["python"]}})

    def test_cells_count_under_the_kernel_language(self):
        text = notebook([("markdown", ["# Title\n", "\n", "Some text"]),
                         ("code", ["import polars as pl\n", "\n", "# note\n", "df = pl.DataFrame()"]),
                         ("raw", ["ignored"])])
        fl = loc.classify_file("nb/analysis.ipynb", text, "jupyter-notebook", self.syntaxes, lambda n: n.lower())
        self.assertEqual(fl.counts["python"].as_dict(), {"files": 1, "code": 2, "comment": 3, "blank": 2})
        # nbformat's layout: each source line sits on its own raw line, so lines map one-to-one.
        raw = loc.split_lines(text)
        mapped = {i + 1: v for i, v in enumerate(fl.lines) if v is not None}
        self.assertEqual(len(mapped), 7)
        line = next(n for n, row in enumerate(raw, 1) if "import polars" in row)
        self.assertEqual(mapped[line], ("python", loc.CODE))

    def test_non_standard_layout_has_no_line_mapping(self):
        text = json.dumps({"cells": [{"cell_type": "code", "source": "a = 1\nb = 2\n"}], "metadata": {}})
        fl = loc.classify_file("x.ipynb", text, "jupyter-notebook", self.syntaxes)
        self.assertIsNone(fl.lines)
        self.assertEqual(fl.counts["python"].code, 2)

    def test_invalid_notebook(self):
        self.assertIsNone(loc.classify_file("x.ipynb", "{not json", "jupyter-notebook", self.syntaxes))

    def test_deep_or_odd_notebooks_are_unreadable_not_a_crash(self):
        """Round 4 #6 (t3 #22): nesting deeper than json follows makes the notebook unreadable."""
        deep = '{"cells":[],"metadata":' + "[" * 200000 + "]" * 200000 + "}"
        for text in (deep, "", "\x00\x01", "[]", '{"cells": {}}', '{"cells": [null]}', '{"cells": [{"source": [1]}]}'):
            with self.subTest(text=text[:30]):
                self.assertIsNone(loc.classify_file("x.ipynb", text, "jupyter-notebook", self.syntaxes))
        bom = "\ufeff" + notebook([("code", ["import os\n"])])
        self.assertEqual(loc.classify_file("x.ipynb", bom, "jupyter-notebook", self.syntaxes).counts["python"].code, 1)


class GeneratedTest(unittest.TestCase):
    """D12 (round 4 #21): Linguist's generated.rb checks, at their exact positions and forms;
    prose that merely says "generated by" never excludes a file."""

    RULES = loc.Rules(minified_extensions=frozenset({".js", ".css"}))

    def gen(self, path: str, text: str) -> str | None:
        return loc.generated(path, text, self.RULES)

    def test_docstring_mentioning_generation_is_not_generated(self):
        """t2 #12: a docstring saying tokens are "generated by the auth service"."""
        doc = '"""Helpers for session tokens.\n\nTokens are generated by the auth service and checked here.\n"""\nimport hmac\n'
        self.assertIsNone(self.gen("tokens.py", doc))
        self.assertIsNone(self.gen("a.py", "# This file is generated by hand. Do not edit.\nx = 1\n"))
        self.assertIsNone(self.gen("a.js", "/* @generated docs say hi */\nvar x;\n"))
        self.assertIsNone(self.gen("a.ts", "  // Code generated by x. DO NOT EDIT.\nlet a;\n"))  # not at the line start

    def test_linguist_markers_at_their_positions(self):
        self.assertEqual(self.gen("x.go", "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage x\n"), "generated")
        self.assertEqual(self.gen("x_pb2.py", "# a\n# b\n# Generated by the protocol buffer compiler.  DO NOT EDIT!\n"), "generated")
        self.assertIsNone(self.gen("x_pb2.py", "# a\n# b\n# c\n# Generated by the protocol buffer compiler.  DO NOT EDIT!\n"))
        self.assertEqual(self.gen("x.js", "// Generated by CoffeeScript 1.12.7\nvar a;\n"), "generated")
        self.assertEqual(self.gen("x_grpc.py", "# Generated by the gRPC Python protocol compiler plugin. DO NOT EDIT!\nimport grpc\n"),
                         "generated")
        self.assertEqual(self.gen("Form.Designer.cs", "partial class F {}\n"), "generated")
        self.assertEqual(self.gen("x.cs", "\ufeff// <auto-generated>\n// tool\nclass A {}\n"), "generated")
        self.assertIsNone(self.gen("x.cs", "class A {}\n// <auto-generated>\n"))  # after code: not leading trivia
        self.assertEqual(self.gen("app.js", "var a = 1;\n//# sourceMappingURL=app.js.map\n"), "generated")
        self.assertEqual(self.gen("x.dart", "// GENERATED CODE - DO NOT MODIFY BY HAND\nclass A {}\n"), "generated")
        self.assertEqual(self.gen("pkg/package-lock.json", "{}"), "generated")
        self.assertEqual(self.gen("src/__generated__/q.graphql.ts", "export {}\n"), "generated")

    def test_go_marker_counts_for_every_language(self):
        """Stated deviation: Go's whole-line marker (golang.org/s/generatedcode) is language neutral."""
        self.assertEqual(self.gen("gen.js", "// Code generated by a tool. DO NOT EDIT.\nvar x = 1;\n"), "generated")
        self.assertIsNone(self.gen("gen.js", "// Code generated by a tool. Edit freely.\nvar x = 1;\n"))

    def test_bom_and_crlf(self):
        self.assertEqual(self.gen("x.go", "\ufeff// Code generated by x. DO NOT EDIT.\r\npackage x\r\n"), "generated")
        self.assertEqual(self.gen("x.py", ""), None)
        self.assertEqual(loc.split_lines("\ufeffa\n\nb"), ["a", "", "b"])
        self.assertEqual(loc.classify_lines("\ufeff\nx = 1\n", loc.Syntax.from_spec(SYNTAX["python"])), [loc.BLANK, loc.CODE])


class EligibilityTest(unittest.TestCase):
    def setUp(self):
        self.rules = loc.Rules(
            vendor_files=("*.min.js",),
            vendored=loc._matcher(["(^|/)third[-_]?party/"]),
            documentation=loc._matcher(["^[Dd]ocs?/"]),
            header_lines=10,
            header_markers=("code generated", "do not edit"),
            minified_extensions=frozenset({".js", ".css"}),
            minified_average=110,
        )

    def test_path_rules(self):
        self.assertEqual(loc.exclusion("web/app.min.js", "programming", self.rules), "vendor_file")
        self.assertEqual(loc.exclusion("lib/third_party/x.c", "programming", self.rules), "vendored")
        self.assertEqual(loc.exclusion("docs/conf.py", "programming", self.rules), "documentation")
        self.assertEqual(loc.exclusion("data/x.json", "data", self.rules), "type")
        self.assertIsNone(loc.exclusion("src/main.py", "programming", self.rules))
        self.assertIsNone(loc.exclusion("src/style.css", "markup", self.rules))

    def test_generated_and_minified(self):
        pb = "# -*- coding: utf-8 -*-\n# Generated by the protocol buffer compiler.  DO NOT EDIT!\nx = 1\n"
        self.assertEqual(loc.generated("api_pb2.py", pb, self.rules), "generated")
        self.assertEqual(loc.generated("bundle.js", "var a=1;" * 40 + "\n", self.rules), "minified")
        self.assertIsNone(loc.generated("app.js", "const a = 1;\nconst b = 2;\n", self.rules))
        late = "x = 1\n" * 20 + "# code generated below, do not edit\n"
        self.assertIsNone(loc.generated("late.py", late, self.rules))  # marker below the header lines

    def test_attribute_overrides(self):
        self.assertIsNone(loc.exclusion("docs/conf.py", "programming", self.rules, {"linguist-documentation": "false"}))
        self.assertEqual(loc.exclusion("src/x.py", "programming", self.rules, {"linguist-vendored": "set"}), "vendored")
        self.assertEqual(loc.exclusion("src/x.py", "programming", self.rules, {"linguist-generated": "true"}), "generated")
        self.assertEqual(loc.exclusion("src/x.py", "programming", self.rules, {"linguist-detectable": "false"}), "not_detectable")
        self.assertIsNone(loc.generated("gen.py", "# Code generated. DO NOT EDIT.\n", self.rules, {"linguist-generated": "unset"}))

    def test_every_stats_regex_in_the_bundle_compiles(self):
        stats = BUNDLE.get("stats")
        if not stats:
            self.skipTest("bundle has no stats yet")
        for key in ("vendored", "documentation"):
            self.assertTrue(stats[key], key)
            for pattern in stats[key]:
                with self.subTest(pattern=pattern):
                    re.compile(pattern)
        rules = loc.Rules.from_bundle(BUNDLE)
        self.assertTrue(rules.vendored("node_modules/x/index.js"))
        self.assertTrue(rules.documentation("docs/index.py"))
        self.assertFalse(rules.vendored("src/main.py"))

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_gitattributes_override(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "docs").mkdir()
            (tmp / "gen").mkdir()
            (tmp / ".gitattributes").write_text("docs/** linguist-documentation=false\ngen/*.py linguist-generated\n"
                                                "*.inc linguist-language=Python\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(tmp)], check=True, capture_output=True)
            attrs = gitcmd.check_attr(tmp, ["docs/conf.py", "gen/api.py", "src/x.inc", "src/y.py"], loc.LINGUIST_ATTRS)
            self.assertEqual(attrs["docs/conf.py"], {"linguist-documentation": "false"})
            self.assertEqual(attrs["gen/api.py"], {"linguist-generated": "set"})
            self.assertEqual(attrs["src/x.inc"], {"linguist-language": "Python"})
            self.assertNotIn("src/y.py", attrs)
            self.assertIsNone(loc.exclusion("docs/conf.py", "programming", self.rules, attrs["docs/conf.py"]))
            self.assertEqual(loc.exclusion("gen/api.py", "programming", self.rules, attrs["gen/api.py"]), "generated")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
