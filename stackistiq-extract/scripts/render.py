#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""stackistiq-extract render: stackistiq.json -> stack matrix SVG + Markdown.

Standard library only (Python 3.12). A deliberately simple renderer: one table, light/dark
following the viewer's colour scheme, inferred technologies drawn dashed.

Writes <out-dir>/<name>.svg and <out-dir>/<name>.md (embed snippets + a plain-text table).

usage: render.py stackistiq.json [--taxonomy taxonom.json] [--out-dir .] [--name stackistiq]
                 [--title TEXT] [--no-rollup]
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from html import escape
from pathlib import Path

# ----------------------------------------------------------------------------- matrix


def top_level(fn: str, functions: dict) -> str:
    seen = set()
    while functions.get(fn, {}).get("parent") and fn not in seen:
        seen.add(fn)
        fn = functions[fn]["parent"]
    return fn


def build_matrix(artifact: dict, taxonomy: dict, rollup: bool = True) -> dict:
    """Pivot flat entries into rows (functions) x columns (ecosystems), ordered by the taxonomy."""
    techs, ecos, fns = taxonomy["technologies"], taxonomy["ecosystems"], taxonomy["functions"]
    cells: dict[tuple[str, str], dict[str, dict]] = {}
    for e in artifact.get("entries", []):
        row = top_level(e["function"], fns) if rollup else e["function"]
        cell = cells.setdefault((row, e["ecosystem"]), {})
        item = cell.setdefault(e["technology"], {
            "label": techs.get(e["technology"], {}).get("name", e["technology"]),
            "inferred": True,
        })
        item["inferred"] = item["inferred"] and e.get("source") == "built_on"

    def ordered(ids: set[str], known: list[str]) -> list[str]:
        return [i for i in known if i in ids] + sorted(i for i in ids if i not in known)

    eco_order = [i for i, e in ecos.items() if e.get("kind") != "shared"] + [i for i, e in ecos.items() if e.get("kind") == "shared"]
    rows = ordered({r for r, _ in cells}, list(fns))
    cols = ordered({c for _, c in cells}, eco_order)
    return {
        "title": (artifact.get("subject") or {}).get("label") or "Stack matrix",
        "taxonom_version": artifact.get("taxonom_version", "?"),
        "rows": [(r, fns.get(r, {}).get("name", r)) for r in rows],
        "cols": [(c, ecos.get(c, {}).get("name", c)) for c in cols],
        "cells": {
            k: sorted(v.values(), key=lambda i: (i["inferred"], i["label"].casefold()))
            for k, v in cells.items()
        },
    }


def items(m: dict, row: str, col: str) -> list[dict]:
    return m["cells"].get((row, col), [])


# ----------------------------------------------------------------------------- svg

FONT = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
STYLE = (
    ".bg{fill:#fff}.t{fill:#1f2933;font-weight:700}.h{fill:#1f2933;font-weight:600}.l{stroke:#d9e2e8}"
    ".c{fill:#d8f0e9}.ci{fill:#f4f7f9;stroke:#6b7c88;stroke-dasharray:3 2}.ct{fill:#1f2933}.m{fill:#6b7c88}"
    "@media (prefers-color-scheme:dark){.bg{fill:#0d1117}.t,.h,.ct{fill:#e6edf3}.l{stroke:#30363d}"
    ".c{fill:#16423a}.ci{fill:#161b22;stroke:#8b949e}.m{fill:#8b949e}}"
)


def text_width(text: str, size: float) -> float:
    """Rough width estimate (no font metrics available in the standard library)."""
    return sum(0.32 if ch in "ijlI.,:;'|!()[] " else 0.66 if ch.isupper() else 0.56 for ch in text) * size


def render_svg(m: dict) -> tuple[str, int, int]:
    pad, size, chip_h, gap, row_pad = 20, 13, 22, 6, 8
    chip_w = lambda label: math.ceil(text_width(label, size)) + 16  # noqa: E731
    label_w = math.ceil(max([text_width(lbl, size) for _, lbl in m["rows"]] + [60])) + 24
    col_w = []
    for c, clabel in m["cols"]:
        widest = max([text_width(clabel, size) + 12] + [chip_w(i["label"]) + 12 for r, _ in m["rows"] for i in items(m, r, c)])
        col_w.append(min(240, max(110, math.ceil(widest))))

    # Wrap chips within each cell.
    layout: dict[tuple[str, str], list[tuple[int, int, int, dict]]] = {}
    row_h = []
    for r, _ in m["rows"]:
        lines = 1
        for (c, _), w in zip(m["cols"], col_w):
            x = line = 0
            placed = []
            for it in items(m, r, c):
                cw = min(chip_w(it["label"]), w - 12)
                if x and x + cw > w - 12:
                    x, line = 0, line + 1
                placed.append((x, line, cw, it))
                x += cw + gap
            layout[(r, c)] = placed
            lines = max(lines, line + 1)
        row_h.append(lines * (chip_h + gap) - gap + 2 * row_pad)

    table_w = label_w + sum(col_w)
    width = max(pad * 2 + table_w, 300)
    head_y = pad + 46
    height = head_y + 12 + sum(row_h) + 40

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{escape(m["title"])}" font-family="{FONT}">',
        f"<title>{escape(m['title'])}</title><style>{STYLE}</style>",
        f'<rect class="bg" width="{width}" height="{height}" rx="10"/>',
        f'<text class="t" x="{pad}" y="{pad + 18}" font-size="17">{escape(m["title"])}</text>',
    ]
    x = pad + label_w
    for (c, clabel), w in zip(m["cols"], col_w):
        out.append(f'<text class="h" x="{x + 6}" y="{head_y}" font-size="{size}">{escape(clabel)}</text>')
        x += w
    y = head_y + 12
    out.append(f'<line class="l" x1="{pad}" x2="{pad + table_w}" y1="{y}" y2="{y}"/>')
    for (r, rlabel), h in zip(m["rows"], row_h):
        out.append(f'<text class="h" x="{pad}" y="{y + row_pad + 15}" font-size="{size}">{escape(rlabel)}</text>')
        x = pad + label_w
        for (c, _), w in zip(m["cols"], col_w):
            placed = layout[(r, c)]
            if not placed:
                out.append(f'<text class="m" x="{x + 6}" y="{y + row_pad + 15}" font-size="{size}">–</text>')
            for px, line, cw, it in placed:
                cx, cy = x + 6 + px, y + row_pad + line * (chip_h + gap)
                out.append(f'<rect class="{"ci" if it["inferred"] else "c"}" x="{cx}" y="{cy}" width="{cw}" height="{chip_h}" rx="5"/>')
                out.append(f'<text class="ct" x="{cx + 8}" y="{cy + 15}" font-size="{size}">{escape(it["label"])}</text>')
            x += w
        y += h
        out.append(f'<line class="l" x1="{pad}" x2="{pad + table_w}" y1="{y}" y2="{y}"/>')
    inferred = any(i["inferred"] for v in m["cells"].values() for i in v)
    note = f"stackistiq · taxonom {m['taxonom_version']}" + (" · dashed = inferred" if inferred else "")
    out.append(f'<text class="m" x="{pad}" y="{y + 24}" font-size="11">{escape(note)}</text></svg>')
    return "".join(out), width, height


# ----------------------------------------------------------------------------- markdown


def markdown_table(m: dict) -> str:
    cell = lambda s: s.replace("|", "\\|")  # noqa: E731
    lines = ["| | " + " | ".join(cell(l) for _, l in m["cols"]) + " |", "|---|" + "---|" * len(m["cols"])]
    for r, rlabel in m["rows"]:
        vals = []
        for c, _ in m["cols"]:
            its = items(m, r, c)
            vals.append(", ".join(f"*{cell(i['label'])}*" if i["inferred"] else cell(i["label"]) for i in its) or "–")
        lines.append(f"| **{cell(rlabel)}** | " + " | ".join(vals) + " |")
    return "\n".join(lines)


def snippets(m: dict, svg_name: str, width: int, height: int) -> str:
    alt = escape(f"{m['title']}: " + ", ".join(l for _, l in m["cols"]))
    return "\n".join([
        "<!-- Markdown embed -->",
        f"![{alt.replace('[', '').replace(']', '')}]({svg_name})",
        "",
        "<!-- HTML embed -->",
        f'<img src="{svg_name}" alt="{alt}" width="{width}" height="{height}">',
        "",
        "<!-- Text version -->",
        markdown_table(m),
        "",
    ])


# ----------------------------------------------------------------------------- cli


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("artifact")
    ap.add_argument("--taxonomy", default=str(here.parent / "taxonom.json"))
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--name", default="stackistiq")
    ap.add_argument("--title", default=None, help="override the artifact's subject label")
    ap.add_argument("--no-rollup", action="store_true", help="show sub-functions as their own rows")
    args = ap.parse_args(argv)

    artifact = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    taxonomy = json.loads(Path(args.taxonomy).read_text(encoding="utf-8"))
    if not isinstance(artifact.get("entries"), list):
        raise SystemExit(f"{args.artifact} doesn't look like a stackistiq artifact (no 'entries' list)")
    unknown = sorted({e["technology"] for e in artifact["entries"] if e["technology"] not in taxonomy["technologies"]})
    if unknown:
        print(f"  note: not in taxonom {taxonomy['taxonom_version']}, shown by id: {', '.join(unknown)}")

    m = build_matrix(artifact, taxonomy, rollup=not args.no_rollup)
    if args.title:
        m["title"] = args.title
    svg, width, height = render_svg(m)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{args.name}.svg").write_text(svg, encoding="utf-8")
    (out / f"{args.name}.md").write_text(snippets(m, f"{args.name}.svg", width, height), encoding="utf-8")
    print(f"wrote {out / (args.name + '.svg')} ({width}x{height}) and {out / (args.name + '.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
