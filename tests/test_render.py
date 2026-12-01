# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/render.py. Run in Docker: docker compose run --rm test"""
import copy
import json
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import render  # noqa: E402

TAXONOMY = json.loads((ROOT / "stackistiq-extract" / "taxonom.json").read_text(encoding="utf-8"))
EXAMPLE = json.loads((ROOT / "examples" / "example.stackistiq.json").read_text(encoding="utf-8"))
SVG_NS = "{http://www.w3.org/2000/svg}"


class RenderTest(unittest.TestCase):
    def test_matrix_rolls_up_and_orders_by_taxonomy(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        rows = [r for r, _ in m["rows"]]
        cols = [c for c, _ in m["cols"]]
        self.assertEqual(cols[-1], "shared")  # shared always last
        self.assertIn("backend", rows)  # api rolled up into backend
        self.assertNotIn("api", rows)
        self.assertLess(rows.index("backend"), rows.index("database"))
        self.assertEqual([i["label"] for i in m["cells"][("backend", "rust")]], ["Axum"])

    def test_no_rollup_keeps_sub_functions(self):
        rows = [r for r, _ in render.build_matrix(EXAMPLE, TAXONOMY, rollup=False)["rows"]]
        self.assertIn("api", rows)
        self.assertNotIn("backend", rows)

    def test_inferred_items_sort_last_and_render_dashed(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        frontend = m["cells"][("frontend", "javascript")]
        self.assertEqual([(i["label"], i["inferred"]) for i in frontend], [("Next.js", False), ("React", True)])
        svg, _, _ = render.render_svg(m)
        self.assertIn('class="ci"', svg)
        self.assertIn("dashed = inferred", svg)

    def test_svg_is_well_formed_and_contains_every_technology(self):
        svg, width, height = render.render_svg(render.build_matrix(EXAMPLE, TAXONOMY))
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, f"{SVG_NS}svg")
        self.assertEqual((int(root.get("width")), int(root.get("height"))), (width, height))
        texts = {t.text for t in root.iter(f"{SVG_NS}text")}
        for name in ("Axum", "FastAPI", "Polars", "PostgreSQL", "Docker", "Rust", "Shared"):
            self.assertIn(name, texts)
        self.assertIn("prefers-color-scheme:dark", svg)

    def test_text_is_escaped(self):
        art = copy.deepcopy(EXAMPLE)
        art["subject"] = {"label": '<Jo & "Co">'}
        svg, _, _ = render.render_svg(render.build_matrix(art, TAXONOMY))
        ET.fromstring(svg)  # still well-formed
        self.assertNotIn("<Jo", svg)

    def test_markdown_table(self):
        table = render.markdown_table(render.build_matrix(EXAMPLE, TAXONOMY))
        self.assertIn("| **Backend** |", table)
        self.assertIn("*React*", table)  # inferred in italics
        self.assertEqual(len({line.count("|") for line in table.splitlines()}), 1)  # consistent columns

    def test_cli_writes_svg_and_markdown(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            art = tmp / "stackistiq.json"
            art.write_text(json.dumps(EXAMPLE), encoding="utf-8")
            render.main([str(art), "--out-dir", str(tmp / "out"), "--title", "Gustav"])
            svg = (tmp / "out" / "stackistiq.svg").read_text(encoding="utf-8")
            md = (tmp / "out" / "stackistiq.md").read_text(encoding="utf-8")
            self.assertIn(">Gustav<", svg)
            self.assertIn("](stackistiq.svg)", md)
            self.assertIn('<img src="stackistiq.svg"', md)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_unknown_technology_is_shown_by_id(self):
        art = copy.deepcopy(EXAMPLE)
        art["entries"][0]["technology"] = "home-grown-framework"
        m = render.build_matrix(art, TAXONOMY)
        self.assertIn("home-grown-framework", [i["label"] for v in m["cells"].values() for i in v])


if __name__ == "__main__":
    unittest.main()
