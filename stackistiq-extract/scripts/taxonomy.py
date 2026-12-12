# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""The taxonom bundle (taxonom.json) as lookup indexes for the scanner. Standard library only."""
from __future__ import annotations

import fnmatch
import re

from common import register_extensions


# Linguist reads the first 50 KB; its rules are Ruby regexes with line anchors and ASCII classes.
HEURISTIC_BYTES = 50 * 1024
HEURISTIC_FLAGS = re.MULTILINE | re.ASCII
# Many rules start `^\s*` in multi-line mode, and Python's re retries that from every line start
# across every following blank line: thousands of blank lines take minutes. A run of blank lines
# is read as one blank line, which no rule can tell apart from many (except a first-N-lines rule
# counting them: a deliberate approximation, so a hostile file can't stall the scan).
BLANK_RUN = re.compile(r"\n(?:[ \t\f\v\r]*\n){2,}")


def norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pkg_key(registry: str, name: str) -> str:
    """Normalised package name for comparisons (PyPI: PEP 503; most registries: case-insensitive)."""
    if registry == "pypi":
        return norm_pypi(name)
    return name if registry in ("go", "docker") else name.lower()


def file_rule_match(pattern: str, rel: str, name: str) -> bool:
    if "/" in pattern:
        return fnmatch.fnmatchcase(rel, pattern) or (pattern.startswith("**/") and fnmatch.fnmatchcase(rel, pattern[3:]))
    return fnmatch.fnmatchcase(name, pattern)


class Taxonomy:
    def __init__(self, data: dict):
        self.version: str = data["taxonom_version"]
        self.techs: dict = data["technologies"]
        self.ecosystems: dict = data["ecosystems"]
        self.languages: dict = data["languages"]
        vendor = data.get("vendor", {})
        self.vendor_dirs = set(vendor.get("directories", []))
        self.vendor_files = vendor.get("files", [])
        # Known-but-hidden general-purpose packages (taxonom data/utilities.yml): never placed on
        # the matrix and never reported as unmatched.
        self.utilities: dict[str, list[str]] = {
            reg: [pkg_key(reg, p) for p in pats] for reg, pats in (data.get("utilities") or {}).items()
        }

        # language -> ecosystem, registry -> ecosystem
        self.eco_of_lang: dict[str, str] = {}
        self.eco_of_registry: dict[str, str] = {}
        self.shared: set[str] = {eid for eid, e in self.ecosystems.items() if e.get("kind") == "shared"}
        for eid, e in self.ecosystems.items():
            for lang in e.get("languages", []):
                self.eco_of_lang[lang] = eid
            if e.get("kind") != "shared":
                for r in e.get("registries", []):
                    self.eco_of_registry[r] = eid

        # extension -> language (prefer languages that belong to an ecosystem; skip ambiguous)
        by_ext: dict[str, list[str]] = {}
        for lid, lang in self.languages.items():
            for ext in lang.get("extensions", []):
                by_ext.setdefault(ext.lower(), []).append(lid)
        register_extensions(by_ext)  # anonymised refs keep only these extensions (D19)
        self.lang_of_ext: dict[str, str] = {}
        for ext, lids in by_ext.items():
            if len(lids) > 1:
                preferred = [l for l in lids if l in self.eco_of_lang]
                lids = preferred if preferred else lids
            if len(lids) == 1:
                self.lang_of_ext[ext] = lids[0]

        # detection indexes
        self.by_package: dict[tuple[str, str], list[str]] = {}
        self.package_globs: dict[str, list[tuple[str, str]]] = {}  # registry -> [(pattern, tech)]
        self.go_modules: list[tuple[str, str]] = []
        self.by_import: dict[tuple[str, str], list[str]] = {}  # (ecosystem, module) -> techs
        self.import_names: dict[str, dict[str, list[str]]] = {}  # tech -> ecosystem -> module names
        self.file_rules: list[tuple[str, str]] = []
        for tid, t in self.techs.items():
            d = t.get("detect", {})
            for reg, names in d.get("packages", {}).items():
                for n in names:
                    if any(c in n for c in "*?["):  # e.g. maven "org.http4s:http4s-*"
                        self.package_globs.setdefault(reg, []).append((pkg_key(reg, n), tid))
                        continue
                    key = norm_pypi(n) if reg == "pypi" else n.lower() if reg in ("npm", "cargo", "rubygems", "composer") else n
                    self.by_package.setdefault((reg, key), []).append(tid)
                    if reg == "go":
                        self.go_modules.append((n, tid))
            # Import names belong to one ecosystem each: keyed by ecosystem, or a plain list for a
            # technology with a single language ecosystem. Never copied to its other ecosystems.
            imports = d.get("imports") or {}
            if isinstance(imports, list):
                lang_ecos = [e for e in t["ecosystems"] if e not in self.shared]
                imports = {lang_ecos[0]: imports} if len(lang_ecos) == 1 else {}
            self.import_names[tid] = imports
            for eco, names in imports.items():
                for imp in names:
                    self.by_import.setdefault((eco, imp), []).append(tid)
            for pattern in d.get("files", []):
                self.file_rules.append((pattern, tid))
        # Fast paths: exact basenames are a dict lookup; globs share one combined regex used as a
        # pre-check, so the common "matches nothing" case costs one regex call per file.
        self.file_exact: dict[str, list[str]] = {}
        self.file_globs: list[tuple[str, str]] = []
        for pattern, tid in self.file_rules:
            if "/" not in pattern and not any(c in pattern for c in "*?["):
                self.file_exact.setdefault(pattern, []).append(tid)
            else:
                self.file_globs.append((pattern, tid))
        name_globs = [p for p, _ in self.file_globs if "/" not in p]
        path_globs = [p for p, _ in self.file_globs if "/" in p] + [p[3:] for p, _ in self.file_globs if p.startswith("**/")]
        self.name_glob_re = re.compile("|".join(fnmatch.translate(p) for p in name_globs)) if name_globs else None
        self.path_glob_re = re.compile("|".join(fnmatch.translate(p) for p in path_globs)) if path_globs else None

        # Commands a technology is run as (optional detect.commands, e.g. typescript -> tsc).
        self.tech_commands: dict[str, list[str]] = {}
        self.by_command: dict[str, list[str]] = {}
        for tid, t in self.techs.items():
            for cmd in t.get("detect", {}).get("commands") or []:
                self.tech_commands.setdefault(tid, []).append(cmd)
                self.by_command.setdefault(cmd, []).append(tid)

        # Line counting (Linguist language stats). Read defensively: older bundles lack these fields.
        self.stats: dict = data.get("stats") or {}
        self.generated: dict = vendor.get("generated") or {}
        self.lang_of_filename: dict[str, str] = {}
        self.lang_by_name: dict[str, str] = {}
        for lid, lang in sorted(self.languages.items()):
            for fname in lang.get("filenames", []):
                self.lang_of_filename.setdefault(fname, lid)
            for n in (lid, lang.get("name"), lang.get("linguist")):
                if isinstance(n, str):
                    self.lang_by_name.setdefault(n.casefold(), lid)
        # Extensions several languages claim (.m, .h, .pl) are settled by content, see resolve_language.
        self.langs_of_ext: dict[str, list[str]] = by_ext
        self.heuristics: dict[str, list[dict]] = data.get("heuristics") or {}
        self._regex: dict[str, re.Pattern] = {}
        # Extensions with a content rule for a format we don't count (`language: null`, or only
        # languages outside the bundle): their content is checked even with one counted claimant.
        self._format_rules = {ext for ext, rules in self.heuristics.items() if any(not self._named(r) for r in rules)}

    def lang_type(self, lang: str) -> str | None:
        """Linguist type of a language (programming, markup); None when the bundle doesn't say."""
        return self.languages.get(lang, {}).get("type")

    def stat_group(self, lang: str) -> str:
        """The language line counts are folded into (TSX counts as TypeScript)."""
        return self.languages.get(lang, {}).get("group", lang)

    def override_language(self, override: str) -> str | None:
        """A .gitattributes linguist-language value (a Linguist name or its dashed alias, any case)
        as one of our language ids; None when it names a language the bundle doesn't count."""
        key = override.strip().casefold()
        return self.lang_by_name.get(key.replace("-", " ")) or self.lang_by_name.get(key)

    def _candidates(self, rel: str) -> tuple[str | None, list[str]]:
        """(language by exact file name, else the languages claiming the longest matching
        extension: ".d.ts" before ".ts")."""
        name = rel.rsplit("/", 1)[-1]
        if (lid := self.lang_of_filename.get(name)):
            return lid, []
        lower = name.lower()
        dot = lower.find(".", 1)
        while dot != -1:
            if (ids := self.langs_of_ext.get(lower[dot:])):
                return None, [lower[dot:]] + ids
            dot = lower.find(".", dot + 1)
        return None, []

    def content_decides(self, rel: str, override: str | None = None) -> bool:
        """True when resolve_language needs the file's text for this path: no override, no file
        name match, and an extension Linguist has content rules for that either several languages
        claim or that can also be a format we don't count (a Qt .ts catalogue is XML, not TypeScript)."""
        if override:
            return False
        lid, found = self._candidates(rel)
        return (lid is None and len(found) > 1 and found[0] in self.heuristics
                and (len(found) > 2 or found[0] in self._format_rules))

    def candidate_languages(self, rel: str) -> list[str]:
        """Every language this path could be by name or extension (before content or overrides)."""
        lid, found = self._candidates(rel)
        return [lid] if lid else found[1:]

    def content_excludes(self, rel: str, head_text: str | None, override: str | None = None) -> bool:
        """True when the extension's first matching content rule names no language we count: the
        file is another format (not counted, and not unresolved either)."""
        if override or head_text is None:
            return False
        lid, found = self._candidates(rel)
        if lid is not None or not found or found[0] not in self.heuristics:
            return False
        rule = self._rule(found[0], head_text)
        return rule is not None and not self._named(rule)

    def _named(self, rule: dict) -> list[str]:
        """The counted languages a content rule names."""
        named = rule.get("language")
        return [l for l in ([named] if isinstance(named, str) else named or []) if l in self.languages]

    def _rule(self, ext: str, head_text: str) -> dict | None:
        """The first of the extension's content rules that holds for the start of the text."""
        head = head_text.removeprefix("\ufeff")[:HEURISTIC_BYTES]  # a byte order mark would hide a ^ rule
        head = BLANK_RUN.sub("\n\n", head)
        return next((r for r in self.heuristics.get(ext, ()) if self._holds(r, head)), None)

    def _holds(self, cond: dict, text: str) -> bool:
        """Linguist rule semantics: every part present must hold; no part at all always holds."""
        for key, want in (("pattern", True), ("negative_pattern", False)):
            if key in cond:
                rx = self._regex.get(cond[key])
                if rx is None:
                    rx = self._regex[cond[key]] = re.compile(cond[key], HEURISTIC_FLAGS)
                if bool(rx.search(text)) != want:
                    return False
        return all(self._holds(c, text) for c in cond.get("and", ()))

    def resolve_language(self, repo_rel_path: str, head_text: str | None, override: str | None = None) -> str | None:
        """Language of a file for line counts, or None when it is unresolved or not counted.

        In order: a .gitattributes linguist-language `override` (wins; None if it names a language
        we don't count); the exact file name; the longest matching extension. An extension claimed
        by several languages is settled by Linguist's content rules for it, applied to the start of
        `head_text` (first 50 KB): the first matching rule wins and a rule with no condition is the
        fallback. `head_text` None means the content is unavailable, so such a file is unresolved.
        A rule that names several candidates, or only a language we don't count, leaves the file
        unresolved unless exactly one of our candidates (or one ecosystem language) remains. Never a
        tie-break by primary extension or id. An extension with a single counted claimant is still
        checked when a rule can name a format we don't count (`.ts`: Qt XML or TypeScript): a match
        of that rule gives None (see content_excludes), no match gives the claimant. See
        content_decides for when the text is needed."""
        if override:
            return self.override_language(override)
        lid, found = self._candidates(repo_rel_path)
        if lid or not found:
            return lid
        ext, claimants = found[0], found[1:]
        rules = self.heuristics.get(ext)
        if len(claimants) == 1:
            if ext not in self._format_rules:
                return claimants[0]
            if head_text is None:
                return None
            rule = self._rule(ext, head_text)
            if rule is None:
                return claimants[0]
            return claimants[0] if claimants[0] in self._named(rule) else None
        if rules is None:
            left = claimants  # Linguist has no content rules for it
        elif head_text is None:
            return None
        else:
            rule = self._rule(ext, head_text)
            left = [l for l in (self._named(rule) if rule else []) if l in claimants]
        if len(left) > 1:
            left = [l for l in left if l in self.eco_of_lang]  # only ever the single ecosystem language
        return left[0] if len(left) == 1 else None

    def loc_language(self, rel: str, override: str | None = None, head_text: str | None = None) -> str | None:
        """Language for line counts: resolve_language (pass head_text for content-decided extensions)."""
        return self.resolve_language(rel, head_text, override)

    def match_files(self, rel: str, name: str) -> list[str]:
        tids = list(self.file_exact.get(name, []))
        if (self.name_glob_re and self.name_glob_re.match(name)) or (self.path_glob_re and self.path_glob_re.match(rel)):
            tids += [tid for pattern, tid in self.file_globs if file_rule_match(pattern, rel, name)]
        return tids

    def is_utility(self, registry: str, name: str) -> bool:
        key = pkg_key(registry, name)
        return any(fnmatch.fnmatchcase(key, pat) for pat in self.utilities.get(registry, []))

    def match_package(self, registry: str, name: str) -> list[str]:
        globbed = [tid for pat, tid in self.package_globs.get(registry, []) if fnmatch.fnmatchcase(pkg_key(registry, name), pat)]
        if registry == "pypi":
            name = norm_pypi(name)
        elif registry in ("npm", "cargo", "rubygems", "composer"):
            name = name.lower()
        if registry == "go":
            exact = [tid for mod, tid in self.go_modules if name == mod or name.startswith(mod + "/")]
        else:
            exact = self.by_package.get((registry, name), [])
        return sorted(set(exact) | set(globbed))
