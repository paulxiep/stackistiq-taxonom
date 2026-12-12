#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""stackistiq-extract render: stackistiq.json -> stack matrix SVG + Markdown.

Standard library only (Python 3.12). A deliberately simple renderer: a matrix built from the
observations plus a per-project summary (code, languages, commits, merges), light/dark following
the viewer's colour scheme, inferred technologies drawn dashed. A contributor-scoped artifact
renders work that can't be attributed to the selected contributors as a separate section.

Writes <out-dir>/<name>.svg and <out-dir>/<name>.md (embed snippets + a plain-text table).

usage: render.py stackistiq.json [--taxonomy taxonom.json] [--out-dir .] [--name stackistiq]
                 [--title TEXT] [--no-rollup] [--no-summary]
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from html import escape as _html_escape
from pathlib import Path

# ----------------------------------------------------------------------------- hostile text

NAME_MAX, TITLE_MAX = 60, 80
NO_TECHNOLOGIES = "No technologies detected"
_DROP = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff\u202a-\u202e\u2066-\u2069]"
)


def clean(s, limit: int = NAME_MAX) -> str:
    """Display-safe text (mirrors creche's clean()): drops XML-invalid characters (C0 controls except
    tab/LF/CR, DEL and C1 controls, U+FFFE/FFFF, lone surrogates) and bidi overrides/isolates, turns
    tab/LF/CR into a space, and truncates to `limit` code points with an ellipsis."""
    s = re.sub("[\t\n\r]", " ", str(s))
    s = _DROP.sub("", s)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def escape(s) -> str:
    """XML text and attribute escaping of clean text: & < > " '."""
    return _html_escape(clean(s, 10**9), quote=True)


# ----------------------------------------------------------------------------- numbers

UNVERIFIED = ("not_found", "not_checked")
SEPARATE_TITLE = "Not attributable to selected contributors"
EMPTY_MAIN = "No work attributed to the selected contributors"
DASH = "—"
AT_LEAST = "≥"


def fmt_count(n: int) -> str:
    """Display rounding: exact below 1000, else round half up to one decimal of k or M, dropping '.0'."""
    if n < 1000:
        return str(n)
    tenths, unit = (n + 50) // 100, "k"  # tenths of thousands
    if tenths >= 10000:  # 999,950 and up reads as millions
        tenths, unit = (n + 50_000) // 100_000, "M"
    whole, frac = divmod(tenths, 10)
    return f"{whole}{unit}" if frac == 0 else f"{whole}.{frac}{unit}"


# ----------------------------------------------------------------------------- matrix


def top_level(fn: str, functions: dict) -> str:
    seen = set()
    while functions.get(fn, {}).get("parent") and fn not in seen:
        seen.add(fn)
        fn = functions[fn]["parent"]
    return fn


class Tree:
    """The project tree with repo scopes: subtree and depth lookups for the summary."""

    def __init__(self, artifact: dict):
        self.repos = {r["id"]: r for r in artifact.get("repos", [])}
        self.nodes = {p["id"]: p for p in artifact.get("projects", [])}
        self.children: dict[str, list[str]] = {}
        for pid, p in self.nodes.items():
            if p.get("parent") in self.nodes:
                self.children.setdefault(p["parent"], []).append(pid)
        self.order = list(self.nodes)  # projects[] is in tree order
        self.commits = artifact.get("commits", [])
        self.split = artifact.get("scope") == "contributors"  # the requested scope, not what repos hold

    def scope(self, pid: str) -> str:
        repo = self.repos.get(self.nodes.get(pid, {}).get("repo"), {})
        return repo.get("scope", "all")

    def incomplete(self, pid: str) -> bool:
        repo = self.repos.get(self.nodes.get(pid, {}).get("repo"), {})
        return bool(repo.get("incomplete"))

    def repo_in_section(self, rid: str, contributors: bool) -> bool:
        if not self.split:
            return contributors
        return (self.repos[rid].get("scope", "all") == "contributors") == contributors

    def history(self, pid: str) -> str:
        repo = self.repos.get(self.nodes.get(pid, {}).get("repo"), {})
        return repo.get("history", "none")

    def depth(self, pid: str) -> int:
        d, seen = 0, {pid}
        while self.nodes[pid].get("parent") in self.nodes and self.nodes[pid]["parent"] not in seen:
            pid = self.nodes[pid]["parent"]
            seen.add(pid)
            d += 1
        return d

    def path(self, pid: str) -> list[str]:
        names, seen = [], set()
        while pid in self.nodes and pid not in seen:
            seen.add(pid)
            names.append(clean(self.nodes[pid].get("name", pid)))
            pid = self.nodes[pid].get("parent")
        return names[::-1]

    def subtree(self, pid: str) -> set[str]:
        out, stack = set(), [pid]
        while stack:
            n = stack.pop()
            if n not in out:
                out.add(n)
                stack.extend(self.children.get(n, []))
        return out

    def in_section(self, pid: str, contributors: bool) -> bool:
        """Does an observation or node belong to the main (True) or the separate (False) section?"""
        if not self.split:
            return contributors  # unfiltered: everything is in the one (main) section
        return (self.scope(pid) == "contributors") == contributors


def build_summary(tree: Tree, taxonomy: dict, main: bool) -> list[dict]:
    """One row per project node in tree order (the separate section lists nodes by path)."""
    langs = taxonomy.get("languages", {})
    members = {p for p in tree.order if tree.nodes[p].get("repo") and tree.in_section(p, main)}
    rows = []
    for pid in tree.order:
        sub = tree.subtree(pid) & members
        if tree.split and (pid not in members if not main else not sub):
            continue
        totals: dict[str, int] = {}
        for n in sub:
            for lid, st in (tree.nodes[n].get("languages") or {}).items():
                totals[lid] = totals.get(lid, 0) + st.get("code", 0)
        code = sum(totals.values())
        partial_code = any(tree.nodes[n].get("skipped_files") or tree.incomplete(n) for n in sub)
        with_history = [n for n in sub if tree.history(n) != "none"]
        row_commits = [c for c in tree.commits if set(c.get("projects", [])) & sub]
        shallow = any(tree.history(n) == "shallow" or tree.incomplete(n) for n in with_history)
        top = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:3]

        def hist(total: int) -> str:
            if not with_history:
                return DASH
            return (AT_LEAST if shallow else "") + fmt_count(total)

        rows.append({
            "id": pid,
            "label": " / ".join(tree.path(pid)) if tree.split and not main else clean(tree.nodes[pid].get("name", pid)),
            "depth": 0 if tree.split and not main else tree.depth(pid),
            "code": (AT_LEAST if partial_code else "") + fmt_count(code),
            "languages": [clean(langs.get(lid, {}).get("name", lid)) for lid, n in top if n > 0],
            "commits": hist(sum(c.get("commits", 0) for c in row_commits)),
            "merges": hist(sum(c.get("merges", 0) for c in row_commits)),
        })
    return rows


def build_repos(tree: Tree, taxonomy: dict, main: bool) -> list[dict]:
    """Repository totals, one row per repo whose own total is not already a project row: it spans
    several nodes, or its node's subtree total also includes another repository's work."""
    langs = taxonomy.get("languages", {})
    rows = []
    for rid, repo in tree.repos.items():
        nodes = [p for p in tree.order if tree.nodes[p].get("repo") == rid]
        if not nodes or not tree.in_section(nodes[0], main):
            continue
        mixed = any(
            tree.nodes[x].get("repo") not in (None, rid) and tree.in_section(x, main)
            for n in nodes for x in tree.subtree(n)
        )
        if len(nodes) < 2 and not mixed:
            continue
        totals: dict[str, int] = {}
        for n in nodes:
            for lid, st in (tree.nodes[n].get("languages") or {}).items():
                totals[lid] = totals.get(lid, 0) + st.get("code", 0)
        partial = bool(repo.get("incomplete")) or any(tree.nodes[n].get("skipped_files") for n in nodes)
        shallow = repo.get("history") == "shallow" or bool(repo.get("incomplete"))
        has_history = repo.get("history", "none") != "none"
        cs = [c for c in tree.commits if c.get("repo") == rid]
        top = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:3]

        def hist(total: int) -> str:
            return DASH if not has_history else (AT_LEAST if shallow else "") + fmt_count(total)

        rows.append({
            "id": rid, "label": clean(repo.get("name", rid)), "depth": 0,
            "code": (AT_LEAST if partial else "") + fmt_count(sum(totals.values())),
            "languages": [clean(langs.get(lid, {}).get("name", lid)) for lid, n in top if n > 0],
            "commits": hist(sum(c.get("commits", 0) for c in cs)),
            "merges": hist(sum(c.get("merges", 0) for c in cs)),
        })
    return rows


INCOMPLETE_REASONS = (("unreadable", "unreadable"), ("missing_objects", "missing objects"),
                      ("identity_conflict", "identity conflict"), ("time_budget", "time limit"))


def incomplete_counts(tree: Tree, main: bool) -> dict[str, int]:
    out: dict[str, int] = {}
    for rid, repo in tree.repos.items():
        if repo.get("incomplete") and tree.repo_in_section(rid, main):
            out[repo["incomplete"]] = out.get(repo["incomplete"], 0) + 1
    return out


def _repos_word(n: int) -> str:
    return "repository" if n == 1 else "repositories"


def _is(n: int) -> str:
    return "is" if n == 1 else "are"


def incomplete_note(counts: dict[str, int]) -> str | None:
    """Section note for repositories whose numbers are lower bounds (None when there are none)."""
    n = sum(counts.values())
    if not n:
        return None
    why = ", ".join(f"{counts[k]} {label}" for k, label in INCOMPLETE_REASONS if counts.get(k))
    return f"{n} {_repos_word(n)} {_is(n)} incomplete ({why})"


def shallow_count(tree: Tree, main: bool) -> int:
    return sum(1 for rid, r in tree.repos.items() if r.get("history") == "shallow" and tree.repo_in_section(rid, main))


def empty_message(incomplete: int, shallow: int) -> str:
    """Message for a main section with no attributed work; never claims 'no work' next to doubtful repos."""
    if incomplete:
        extra = f" and {shallow} {_repos_word(shallow)} {'has' if shallow == 1 else 'have'} shallow history" if shallow else ""
        return f"No work could be attributed: {incomplete} {_repos_word(incomplete)} {_is(incomplete)} incomplete{extra}."
    if shallow:
        return (f"No work attributed in the history that could be read: "
                f"{shallow} {_repos_word(shallow)} {'has' if shallow == 1 else 'have'} shallow history.")
    return EMPTY_MAIN


def has_main_work(artifact: dict, tree: Tree) -> bool:
    """Is there contributor work in the main section? Decided from the data, not display options."""
    nodes = {p for p in tree.order if tree.nodes[p].get("repo") and tree.in_section(p, True)}
    return (
        any(tree.nodes[n].get("languages") for n in nodes)
        or any(set(c.get("projects", [])) & nodes for c in tree.commits)
        or any(o["project"] in nodes for e in artifact.get("entries", []) for o in e.get("observations", []))
    )


def _pivot(artifact: dict, taxonomy: dict, tree: Tree, main: bool, rollup: bool) -> dict:
    """Pivot observations into rows (functions) x columns (ecosystems), ordered by the taxonomy."""
    techs, ecos, fns = taxonomy["technologies"], taxonomy["ecosystems"], taxonomy["functions"]
    cells: dict[tuple[str, str], dict[str, dict]] = {}
    for e in artifact.get("entries", []):
        obs = [o for o in e.get("observations", []) if tree.in_section(o["project"], main)]
        if not obs:
            continue
        row = top_level(e["function"], fns) if rollup else e["function"]
        cell = cells.setdefault((row, e["ecosystem"]), {})
        item = cell.setdefault(e["technology"], {
            "label": clean(techs.get(e["technology"], {}).get("name", e["technology"])),
            "obs": [],
        })
        item["obs"].extend(obs)

    for cell in cells.values():
        for item in cell.values():
            obs = item.pop("obs")
            item["inferred"] = all(o.get("source") == "built_on" for o in obs)
            item["unverified"] = all(o.get("use") in UNVERIFIED for o in obs)
            item["projects"] = sorted({o["project"] for o in obs})

    def ordered(ids: set[str], known: list[str]) -> list[str]:
        return [i for i in known if i in ids] + sorted(i for i in ids if i not in known)

    eco_order = [i for i, e in ecos.items() if e.get("kind") != "shared"] + [i for i, e in ecos.items() if e.get("kind") == "shared"]
    rows = ordered({r for r, _ in cells}, list(fns))
    cols = ordered({c for _, c in cells}, eco_order)
    return {
        "heading": None if main else SEPARATE_TITLE,
        "rows": [(r, clean(fns.get(r, {}).get("name", r))) for r in rows],
        "cols": [(c, clean(ecos.get(c, {}).get("name", c))) for c in cols],
        "cells": {
            k: sorted(v.values(), key=lambda i: (i["inferred"], i["label"].casefold()))
            for k, v in cells.items()
        },
        "summary": [],
        "repos": [],
    }


def build_matrix(artifact: dict, taxonomy: dict, rollup: bool = True, summary: bool = True) -> dict:
    """The main matrix (with its summary rows); `extra` holds the separate section of a
    contributor-scoped artifact, or None."""
    tree = Tree(artifact)
    m = _pivot(artifact, taxonomy, tree, True, rollup)
    m.update({
        "title": clean((artifact.get("subject") or {}).get("label") or "Stack matrix", TITLE_MAX),
        "taxonom_version": artifact.get("taxonom_version", "?"),
        "extra": None,
    })
    if summary:
        m["summary"] = build_summary(tree, taxonomy, True)
        m["repos"] = build_repos(tree, taxonomy, True)
    main_counts = incomplete_counts(tree, True)
    if tree.split and not has_main_work(artifact, tree):
        m["empty"] = empty_message(sum(main_counts.values()), shallow_count(tree, True))
    elif incomplete_note(main_counts):
        m["note"] = incomplete_note(main_counts)
    if tree.split:
        extra = _pivot(artifact, taxonomy, tree, False, rollup)
        extra["summary"] = build_summary(tree, taxonomy, False) if summary else []
        extra["repos"] = build_repos(tree, taxonomy, False) if summary else []
        extra["note"] = incomplete_note(incomplete_counts(tree, False))
        if extra["rows"] or extra["summary"] or extra["note"]:
            m["extra"] = extra
    return m


def sections(m: dict) -> list[dict]:
    return [m] + ([m["extra"]] if m.get("extra") else [])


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
PAD, SIZE, INDENT = 20, 13, 14
REPO_HEAD = "Repository"
SUMMARY_HEAD = ("Project", "Code", "Top languages", "Commits", "Merges")


def text_width(text: str, size: float) -> float:
    """Rough width estimate (no font metrics available in the standard library)."""
    return sum(0.32 if ch in "ijlI.,:;'|!()[] " else 0.66 if ch.isupper() else 0.56 for ch in text) * size


def _matrix_block(m: dict, y: int) -> tuple[list[str], int, int]:
    """The matrix table starting at y: (elements, table width, end y)."""
    pad, size, chip_h, gap, row_pad = PAD, SIZE, 22, 6, 8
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
    out: list[str] = []
    x = pad + label_w
    for (c, clabel), w in zip(m["cols"], col_w):
        out.append(f'<text class="h" x="{x + 6}" y="{y}" font-size="{size}">{escape(clabel)}</text>')
        x += w
    y += 12
    out.append(f'<line class="l" x1="{pad}" x2="{pad + table_w}" y1="{y}" y2="{y}"/>')
    for (r, rlabel), h in zip(m["rows"], row_h):
        out.append(f'<text class="h" x="{pad}" y="{y + row_pad + 15}" font-size="{size}">{escape(rlabel)}</text>')
        x = pad + label_w
        for (c, _), w in zip(m["cols"], col_w):
            placed = layout[(r, c)]
            if not placed:
                out.append(f'<text class="m" x="{x + 6}" y="{y + row_pad + 15}" font-size="{size}">{DASH}</text>')
            for px, line, cw, it in placed:
                cx, cy = x + 6 + px, y + row_pad + line * (chip_h + gap)
                out.append(f'<rect class="{"ci" if it["inferred"] else "c"}" x="{cx}" y="{cy}" width="{cw}" height="{chip_h}" rx="5"/>')
                out.append(f'<text class="ct" x="{cx + 8}" y="{cy + 15}" font-size="{size}">{escape(it["label"])}</text>')
            x += w
        y += h
        out.append(f'<line class="l" x1="{pad}" x2="{pad + table_w}" y1="{y}" y2="{y}"/>')
    return out, table_w, y


def _summary_block(rows: list[dict], y: int, head0: str = "Project") -> tuple[list[str], int, int]:
    """The summary table starting at y: (elements, table width, end y)."""
    pad, size, row_h = PAD, SIZE, 24
    cell = lambda r: (  # noqa: E731
        ", ".join(r["languages"]) or DASH)
    name_w = math.ceil(max([text_width(head0, size)] + [text_width(r["label"], size) + r["depth"] * INDENT for r in rows])) + 24
    num_w = [max(64, math.ceil(max([text_width(h, size)] + [text_width(r[k], size) for r in rows])) + 20)
             for h, k in ((SUMMARY_HEAD[1], "code"), (SUMMARY_HEAD[3], "commits"), (SUMMARY_HEAD[4], "merges"))]
    lang_w = max(110, math.ceil(max([text_width(SUMMARY_HEAD[2], size)] + [text_width(cell(r), size) for r in rows])) + 24)
    code_w, commits_w, merges_w = num_w
    table_w = name_w + code_w + lang_w + commits_w + merges_w
    xs = {  # right edges of the numeric columns, left edge of the others
        "code": pad + name_w + code_w - 10,
        "lang": pad + name_w + code_w + 6,
        "commits": pad + name_w + code_w + lang_w + commits_w - 10,
        "merges": pad + table_w - 10,
    }
    out = [
        f'<text class="h" x="{pad}" y="{y + 16}" font-size="{size}">{head0}</text>',
        f'<text class="h" x="{xs["code"]}" y="{y + 16}" font-size="{size}" text-anchor="end">{SUMMARY_HEAD[1]}</text>',
        f'<text class="h" x="{xs["lang"]}" y="{y + 16}" font-size="{size}">{SUMMARY_HEAD[2]}</text>',
        f'<text class="h" x="{xs["commits"]}" y="{y + 16}" font-size="{size}" text-anchor="end">{SUMMARY_HEAD[3]}</text>',
        f'<text class="h" x="{xs["merges"]}" y="{y + 16}" font-size="{size}" text-anchor="end">{SUMMARY_HEAD[4]}</text>',
    ]
    y += row_h
    out.append(f'<line class="l" x1="{pad}" x2="{pad + table_w}" y1="{y}" y2="{y}"/>')
    for r in rows:
        ty = y + 16
        out.append(f'<text class="ct" x="{pad + r["depth"] * INDENT}" y="{ty}" font-size="{size}">{escape(r["label"])}</text>')
        out.append(f'<text class="ct" x="{xs["code"]}" y="{ty}" font-size="{size}" text-anchor="end">{escape(r["code"])}</text>')
        out.append(f'<text class="{"ct" if r["languages"] else "m"}" x="{xs["lang"]}" y="{ty}" font-size="{size}">{escape(cell(r))}</text>')
        for key in ("commits", "merges"):
            out.append(f'<text class="{"m" if r[key] == DASH else "ct"}" x="{xs[key]}" y="{ty}" font-size="{size}" text-anchor="end">{escape(r[key])}</text>')
        y += row_h
    out.append(f'<line class="l" x1="{pad}" x2="{pad + table_w}" y1="{y}" y2="{y}"/>')
    return out, table_w, y


def render_svg(m: dict) -> tuple[str, int, int]:
    body: list[str] = []
    widths = [0]
    y = PAD + 46  # the first header baseline
    inferred = False
    for n, sec in enumerate(sections(m)):
        if sec["heading"]:
            y += 16
            body.append(f'<text class="t" x="{PAD}" y="{y}" font-size="15">{escape(sec["heading"])}</text>')
            y += 30
        if sec["rows"]:
            els, w, y = _matrix_block(sec, y)
            body += els
            widths.append(w)
        else:
            note_text = sec.get("empty", NO_TECHNOLOGIES)
            body.append(f'<text class="m" x="{PAD}" y="{y}" font-size="{SIZE}">{escape(note_text)}</text>')
            y += 6
        if sec["summary"]:
            y += 24
            els, w, y = _summary_block(sec["summary"], y)
            body += els
            widths.append(w)
        if sec.get("repos"):
            y += 24
            els, w, y = _summary_block(sec["repos"], y, REPO_HEAD)
            body += els
            widths.append(w)
        if sec.get("note"):
            y += 22
            body.append(f'<text class="m" x="{PAD}" y="{y}" font-size="{SIZE}">{escape(sec["note"])}</text>')
            widths.append(math.ceil(text_width(sec["note"], SIZE)))
        inferred = inferred or any(i["inferred"] for v in sec["cells"].values() for i in v)
    width = max(PAD * 2 + max(widths), 300)
    note = f"stackistiq · taxonom {m['taxonom_version']}" + (" · dashed = inferred" if inferred else "")
    body.append(f'<text class="m" x="{PAD}" y="{y + 24}" font-size="11">{escape(note)}</text></svg>')
    height = y + 40
    head = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{escape(m["title"])}" font-family="{FONT}">',
        f"<title>{escape(m['title'])}</title><style>{STYLE}</style>",
        f'<rect class="bg" width="{width}" height="{height}" rx="10"/>',
        f'<text class="t" x="{PAD}" y="{PAD + 18}" font-size="17">{escape(m["title"])}</text>',
    ]
    return "".join(head + body), width, height


# ----------------------------------------------------------------------------- markdown

INDENT_MD = "· "  # GitHub trims leading spaces in cells, so each depth level is a visible "· "


def _md(s: str) -> str:
    """Markdown cell and image-alt text: & < > become entities; escapes \\ | ` [ ] ( ) * _ ~ ! and a leading # or -; newlines become spaces."""
    t = clean(s, 10**9).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"([\\|`\[\]()*_~!])", r"\\\1", t)
    return "\\" + t if t[:1] in ("#", "-") else t


def markdown_table(m: dict) -> str:
    lines = ["| | " + " | ".join(_md(l) for _, l in m["cols"]) + " |", "|---|" + "---|" * len(m["cols"])]
    for r, rlabel in m["rows"]:
        vals = []
        for c, _ in m["cols"]:
            its = items(m, r, c)
            vals.append(", ".join(_md_item(i) for i in its) or DASH)
        lines.append(f"| **{_md(rlabel)}** | " + " | ".join(vals) + " |")
    return "\n".join(lines)


def _md_item(i: dict) -> str:
    label = _md(i["label"]) + ("?" if i.get("unverified") else "")  # ? = use not confirmed
    return f"*{label}*" if i["inferred"] else label


def summary_table(rows: list[dict], head0: str = "Project") -> str:
    lines = ["| " + " | ".join((head0,) + SUMMARY_HEAD[1:]) + " |", "|---|--:|---|--:|--:|"]
    for r in rows:
        lines.append("| " + " | ".join([
            INDENT_MD * r["depth"] + _md(r["label"]), r["code"], _md(", ".join(r["languages"]) or DASH), r["commits"], r["merges"],
        ]) + " |")
    return "\n".join(lines)


def text_version(m: dict) -> str:
    parts = []
    for sec in sections(m):
        if sec["heading"]:
            parts.append(f"**{sec['heading']}**")
        if sec["rows"]:
            parts.append(markdown_table(sec))
        else:
            parts.append(_md(sec.get("empty", NO_TECHNOLOGIES)))
        if sec["summary"]:
            parts.append(summary_table(sec["summary"]))
        if sec.get("repos"):
            parts.append(summary_table(sec["repos"], REPO_HEAD))
        if sec.get("note"):
            parts.append(sec["note"])
    return "\n\n".join(parts)


def snippets(m: dict, svg_name: str, width: int, height: int) -> str:
    raw_alt = f"{m['title']}: " + ", ".join(l for _, l in m["cols"])
    if not m["cols"]:
        raw_alt = f"{m['title']}: " + (m.get("empty") or "no technologies detected")
    alt, md_alt = escape(raw_alt), _md(raw_alt)
    return "\n".join([
        "<!-- Markdown embed -->",
        f"![{md_alt.replace('[', '').replace(']', '')}]({svg_name})",
        "",
        "<!-- HTML embed -->",
        f'<img src="{svg_name}" alt="{alt}" width="{width}" height="{height}">',
        "",
        "<!-- Text version -->",
        text_version(m),
        "",
    ])


# ----------------------------------------------------------------------------- cli


ENUMS = {
    "scope": ("all", "contributors"),
    "history": ("full", "shallow", "none"),
    "incomplete": ("unreadable", "missing_objects", "identity_conflict", "time_budget"),
    "use": ("found", "not_found", "not_checked"),
    "source": ("detected", "built_on", "agent"),
    "kind": ("package", "import", "file", "config", "command", "inferred"),
}


def enum_errors(artifact: dict) -> list[str]:
    """Unknown values of the enum fields this renderer reads (the schema's enums)."""
    errors: list[str] = []

    def check(where: str, field: str, value) -> None:
        if value is not None and value not in ENUMS[field]:
            errors.append(f"{where}: unknown {field} {value!r} (expected one of {', '.join(ENUMS[field])})")

    check("artifact", "scope", artifact.get("scope", "all"))
    for r in artifact.get("repos", []):
        for field in ("scope", "history", "incomplete"):
            check(f"repo {r.get('id', '?')}", field, r.get(field))
    for e in artifact.get("entries", []):
        for o in e.get("observations", []):
            at = f"{e.get('technology', '?')} @ {o.get('project', '?')}"
            check(at, "source", o.get("source"))
            check(at, "use", o.get("use"))
            for ev in o.get("evidence", []):
                check(at, "kind", ev.get("kind"))
    return errors


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("artifact")
    ap.add_argument("--taxonomy", default=str(here.parent / "taxonom.json"))
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--name", default="stackistiq")
    ap.add_argument("--title", default=None, help="override the artifact's subject label")
    ap.add_argument("--no-rollup", action="store_true", help="show sub-functions as their own rows")
    ap.add_argument("--no-summary", action="store_true", help="hide the per-project summary table")
    args = ap.parse_args(argv)

    artifact = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    taxonomy = json.loads(Path(args.taxonomy).read_text(encoding="utf-8"))
    entries = artifact.get("entries")
    if not isinstance(entries, list) or any(not isinstance(e.get("observations"), list) for e in entries):
        raise SystemExit(f"{args.artifact} doesn't look like a stackistiq artifact (entries with observations expected)")
    bad = enum_errors(artifact)
    if bad:
        raise SystemExit(f"{args.artifact} is not a valid stackistiq artifact:\n  " + "\n  ".join(bad))
    unknown = sorted({e["technology"] for e in entries if e.get("observations") and e["technology"] not in taxonomy["technologies"]})
    if unknown:
        print(f"  note: not in taxonom {taxonomy['taxonom_version']}, shown by id: {', '.join(unknown)}")

    m = build_matrix(artifact, taxonomy, rollup=not args.no_rollup, summary=not args.no_summary)
    if args.title:
        m["title"] = clean(args.title, TITLE_MAX)
    svg, width, height = render_svg(m)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{args.name}.svg").write_text(svg, encoding="utf-8")
    (out / f"{args.name}.md").write_text(snippets(m, f"{args.name}.svg", width, height), encoding="utf-8")
    print(f"wrote {out / (args.name + '.svg')} ({width}x{height}) and {out / (args.name + '.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
