# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for Taxonomy.resolve_language: extensions several languages claim are settled by Linguist's
content rules (data/heuristics.yml), an explicit override, or left unresolved. The fixtures are
short source snippets written for these tests, run against the bundled taxonom.json.
Run in Docker: docker compose run --rm test"""
import json
import re
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
from taxonomy import HEURISTIC_FLAGS, Taxonomy  # noqa: E402

BUNDLE = json.loads((ROOT / "stackistiq-extract" / "taxonom.json").read_text(encoding="utf-8"))
TAX = Taxonomy(BUNDLE)

MATLAB = "function y = double_it(x)\n  y = 2 * x;\nend\n"
OBJC = "#import <Foundation/Foundation.h>\n\n@interface Shape : NSObject\n- (double)area;\n@end\n"
MERCURY = ":- module shapes.\n:- interface.\n:- pred area(int::in, int::out) is det.\n"


def walk(cond):
    """Every regex of a heuristic condition."""
    for key in ("pattern", "negative_pattern"):
        if key in cond:
            yield cond[key]
    for sub in cond.get("and", ()):
        yield from walk(sub)


class ResolveLanguage(unittest.TestCase):
    def test_m_by_content(self):
        self.assertEqual(TAX.resolve_language("src/example.m", MATLAB), "matlab")
        self.assertEqual(TAX.resolve_language("src/Shape.m", OBJC), "objective-c")
        self.assertEqual(TAX.resolve_language("src/shapes.m", MERCURY), "mercury")

    def test_m_matching_nothing_is_unresolved(self):
        self.assertIsNone(TAX.resolve_language("src/data.m", "x\ny\n"))
        self.assertIsNone(TAX.resolve_language("src/empty.m", ""))

    def test_content_unavailable_is_unresolved(self):
        self.assertIsNone(TAX.resolve_language("src/example.m", None))
        self.assertTrue(TAX.content_decides("src/example.m"))
        self.assertFalse(TAX.content_decides("src/app.py"))
        self.assertFalse(TAX.content_decides("src/example.m", "MATLAB"))

    def test_h_headers(self):
        self.assertEqual(TAX.resolve_language("include/a.h", "int add(int a, int b);\n"), "c")  # fallback rule
        self.assertEqual(TAX.resolve_language("include/a.h", "#include <vector>\nstd::vector<int> v;\n"), "cpp")
        self.assertEqual(TAX.resolve_language("include/a.h", "namespace foo {\nint x;\n}\n"), "cpp")
        self.assertEqual(TAX.resolve_language("include/a.h", OBJC), "objective-c")

    def test_override_wins(self):
        self.assertEqual(TAX.resolve_language("src/example.m", MERCURY, "MATLAB"), "matlab")
        self.assertEqual(TAX.resolve_language("src/example.m", None, "matlab"), "matlab")
        self.assertEqual(TAX.resolve_language("src/script.txt", "print(1)\n", "Python"), "python")
        self.assertEqual(TAX.resolve_language("a.h", "int x;\n", "objective-c"), "objective-c")

    def test_override_to_a_language_we_do_not_count(self):
        self.assertIsNone(TAX.resolve_language("src/example.m", MATLAB, "Text"))

    def test_unambiguous_extension_and_filename(self):
        self.assertEqual(TAX.resolve_language("pkg/app.py", None), "python")
        self.assertEqual(TAX.resolve_language("pkg/app.py", "anything\n"), "python")
        self.assertEqual(TAX.resolve_language("Dockerfile", None), "dockerfile")
        # .ts can also be a Qt translation catalogue (XML): a head read settles it.
        self.assertEqual(TAX.resolve_language("web/types.d.ts", "export type X = 1;\n"), "typescript")
        self.assertIsNone(TAX.resolve_language("web/types.d.ts", None))

    def test_unknown_extension(self):
        self.assertIsNone(TAX.resolve_language("notes.unknownext", "x\n"))
        self.assertIsNone(TAX.resolve_language("LICENSE", "x\n"))

    def test_no_tie_break_by_primary_extension_or_id(self):
        # Without content rules, a shared extension is only settled by a single ecosystem language.
        t = Taxonomy({**BUNDLE, "heuristics": {}})
        for ext, ids in t.langs_of_ext.items():
            got = t.resolve_language(f"f{ext}", None)
            if len(ids) > 1:
                eco = [i for i in ids if i in t.eco_of_lang]
                self.assertEqual(got, eco[0] if len(eco) == 1 else None, ext)

    def test_first_rule_wins_and_conditions_combine(self):
        t = Taxonomy({**BUNDLE, "heuristics": {".h": [
            {"language": "cpp", "pattern": "^a", "negative_pattern": "stop"},
            {"language": "objective-c", "and": [{"pattern": "^a"}, {"negative_pattern": "^b"}]},
            {"language": "c"},
        ]}})
        self.assertEqual(t.resolve_language("x.h", "a\n"), "cpp")
        self.assertEqual(t.resolve_language("x.h", "a stop\n"), "objective-c")
        self.assertEqual(t.resolve_language("x.h", "a stop\nb\n"), "c")
        self.assertEqual(t.resolve_language("x.h", "zzz"), "c")

    def test_rule_for_a_language_not_counted(self):
        t = Taxonomy({**BUNDLE, "heuristics": {".h": [{"language": None, "pattern": "^//"}, {"language": "c"}]}})
        self.assertIsNone(t.resolve_language("x.h", "// text\n"))
        self.assertEqual(t.resolve_language("x.h", "int a;\n"), "c")

    def test_loc_language_delegates(self):
        self.assertEqual(TAX.loc_language("src/example.m", head_text=MATLAB), "matlab")
        self.assertEqual(TAX.loc_language("src/example.m", "Python", MATLAB), "python")
        self.assertIsNone(TAX.loc_language("src/example.m"))


class HostileContent(unittest.TestCase):
    """Round 4 robustness class: content rules on a BOM, CRLF, binary noise or deep nesting."""

    def test_bom_and_crlf_do_not_hide_a_rule(self):
        self.assertEqual(TAX.resolve_language("src/Shape.m", "\ufeff" + OBJC), "objective-c")
        self.assertEqual(TAX.resolve_language("src/Shape.m", OBJC.replace("\n", "\r\n")), "objective-c")
        self.assertEqual(TAX.resolve_language("src/example.m", "\ufeff" + MATLAB), "matlab")

    def test_every_ambiguous_extension_survives_hostile_text(self):
        noise = bytes(range(256)).decode("utf-8", "replace") * 50
        texts = ["", "\ufeff", "\x00" * 100, noise, "(" * 50000, "\n" * 50000, " \n\t\r\n" * 10000, "a" * 200000]
        start = time.monotonic()
        for ext in TAX.heuristics:
            for text in texts:
                TAX.resolve_language(f"f{ext}", text)
                TAX.content_excludes(f"f{ext}", text)
        # Blank-line runs made `^\s*` rules retry from every line: minutes for one file.
        self.assertLess(time.monotonic() - start, 60)


class BundledHeuristics(unittest.TestCase):
    def test_every_regex_compiles(self):
        self.assertGreater(len(BUNDLE["heuristics"]), 100)
        count = 0
        for ext, rules in BUNDLE["heuristics"].items():
            self.assertRegex(ext, r"^\.[a-z0-9_.+-]+$")
            for rule in rules:
                for rx in walk(rule):
                    count += 1
                    try:
                        re.compile(rx, HEURISTIC_FLAGS)
                    except re.error as e:
                        self.fail(f"{ext}: {rx!r}: {e}")
        self.assertGreater(count, 200)

    def test_languages_are_known(self):
        for ext, rules in BUNDLE["heuristics"].items():
            for rule in rules:
                lang = rule["language"]
                for l in [lang] if isinstance(lang, str) else lang or []:
                    self.assertIn(l, BUNDLE["languages"], ext)


if __name__ == "__main__":
    unittest.main()
