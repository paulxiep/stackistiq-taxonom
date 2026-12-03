#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""stackistiq-extract scan: local folders -> draft stackistiq artifact.

Standard library only (Python 3.12, the highest version preinstalled across agent sandboxes).
Reads the taxonom JSON bundle, walks any number of folders (or .zip files), finds projects,
de-duplicates them, and matches manifests and config files against taxonom detection hints.
Inside git repositories only files git knows about are considered, so .gitignore'd data and build
output are never read. Source files are opened with --deep (import statements), and Python files
also when a frozen requirements file needs its pins confirmed by imports.

Each artifact entry is one (technology, ecosystem, function) row, filed under the ecosystem the
evidence was found in and carrying only that ecosystem's evidence. Only direct dependencies count:
lockfiles are not read, and pins a lock tool marks as transitive are skipped. Writes:

  --out     stackistiq.json  draft artifact (no absolute paths; safe to share after review)
  --report  scan-report.json local-only details for the agent: absolute paths, merged duplicates,
                             language stats, unmatched dependencies to classify, unplaced evidence
                             and unconfirmed pins to review

usage: scan.py [--taxonomy taxonom.json] [--out stackistiq.json] [--report scan-report.json]
               [--label TEXT] [--anonymise] [--deep] PATH [PATH ...]
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

SCANNER = {"name": "stackistiq-extract", "version": "0.1.0"}
MAX_FILES_PER_PROJECT = 50_000
MAX_SOURCE_BYTES = 256 * 1024
MAX_IMPORT_FILES = 5_000
MAX_EVIDENCE = 5

PROJECT_MARKERS = {
    "package.json", "deno.json", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "requirements.in", "Pipfile",
    "Cargo.toml", "go.mod", "Gemfile", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts",
    "mix.exs", "pubspec.yaml", "build.sbt",
}
PROJECT_MARKER_GLOBS = ("*.csproj", "*.sln", "*.fsproj")


# ----------------------------------------------------------------------------- helpers

def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "project"


def norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def norm_docker(image: str) -> str:
    """postgres:16 / docker.io/library/postgres / ghcr.io/org/img@sha256:.. -> postgres / org/img"""
    image = image.split("@", 1)[0]
    parts = image.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    if parts and parts[0] == "library":
        parts = parts[1:]
    name = "/".join(parts)
    return name.rsplit(":", 1)[0] if ":" in name.split("/")[-1] else name


def sha(text: str, n: int = 40) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


def read_text(path: Path, limit: int | None = None) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit) if limit else f.read()
    except OSError:
        return None


def has_git(path: Path) -> bool:
    return (path / ".git").exists()


def is_marker_dir(names: set[str]) -> bool:
    return bool(names & PROJECT_MARKERS) or any(fnmatch.fnmatch(n, g) for n in names for g in PROJECT_MARKER_GLOBS)


# ----------------------------------------------------------------------------- taxonomy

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


# ----------------------------------------------------------------------------- manifests

DEP_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def pep508_name(spec: str) -> str | None:
    if re.search(r"@\s*(file:|\.{0,2}/)", spec):  # "pkg @ file:///..." or "pkg @ ./local": a local path
        return None
    m = DEP_NAME.match(spec)
    return m.group(1) if m else None


def pkg_key(registry: str, name: str) -> str:
    """Normalised package name for comparisons (PyPI: PEP 503; most registries: case-insensitive)."""
    if registry == "pypi":
        return norm_pypi(name)
    return name if registry in ("go", "docker") else name.lower()


LOCAL_NPM_SPECS = ("workspace:", "file:", "link:", "portal:")


def declared_names(path: Path) -> list[tuple[str, str]]:
    """Package names a manifest declares for itself (so a monorepo's own crates/packages,
    referenced by its other members, aren't reported as unmatched dependencies)."""
    name = path.name
    try:
        if name == "Cargo.toml":
            n = tomllib.loads(read_text(path) or "").get("package", {}).get("name")
            return [("cargo", n)] if isinstance(n, str) else []
        if name == "package.json":
            n = json.loads(read_text(path) or "{}").get("name")
            return [("npm", n)] if isinstance(n, str) else []
        if name == "pyproject.toml":
            data = tomllib.loads(read_text(path) or "")
            n = data.get("project", {}).get("name") or data.get("tool", {}).get("poetry", {}).get("name")
            return [("pypi", n)] if isinstance(n, str) else []
        if name == "composer.json":
            n = json.loads(read_text(path) or "{}").get("name")
            return [("composer", n)] if isinstance(n, str) else []
    except (ValueError, tomllib.TOMLDecodeError, AttributeError, TypeError):
        pass
    return []


@dataclass
class Manifest:
    deps: list[tuple[str, str, str]]  # (registry, package, ref): dependencies the project declares directly
    frozen: bool = False  # pip-freeze style list: every line pinned, nothing says which pins were chosen
    transitive: int = 0  # pins a lock tool marked as required only by other packages (skipped)


def is_requirements(name: str, parent: str) -> bool:
    return bool(re.fullmatch(r"requirements[\w.-]*\.(txt|in)", name)) or (parent == "requirements" and name.endswith((".txt", ".in")))


PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[^\s;,]+\s*(;.*)?$")
LOCK_SOURCES = ("(pyproject.toml)", "(setup.py)", "(setup.cfg)")


def parse_requirements(path: Path, rel: str) -> Manifest:
    """requirements*.txt / *.in. Only direct dependencies count:
    - a compiled .txt next to its .in source (pip-compile, uv pip compile) is skipped: the .in is read;
    - lock-tool output marks each pin with '# via ...'; a pin required only by other packages
      (no '-r'/'-c' file and no pyproject/setup source among its 'via' items) is transitive and skipped;
    - a file without annotations where every line is pinned (pip freeze) is `frozen`: the caller keeps
      its pins only where the project's code imports them."""
    if path.suffix == ".txt" and path.with_suffix(".in").is_file():
        return Manifest([])
    reqs: list[tuple[str, str, list[str]]] = []  # (name, ref, via items)
    annotated, all_pinned, in_via = False, True, False

    def via_items(text: str) -> list[str]:
        return [v.strip() for v in text.split(",") if v.strip()]

    for raw in (read_text(path) or "").splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            comment = stripped.lstrip("#").strip()
            if (m := re.match(r"via\b(.*)$", comment)):
                annotated = True
                items = via_items(m.group(1))
                if reqs:
                    reqs[-1][2].extend(items)
                in_via = not items  # "# via" alone opens an indented block of "#   item" lines
            elif in_via and reqs and comment:
                reqs[-1][2].extend(via_items(comment))
            continue
        in_via = False
        code, _, comment = raw.partition("#")
        line = code.strip().rstrip("\\").strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        if not (n := pep508_name(line)):
            continue
        if not PINNED.match(line):
            all_pinned = False
        reqs.append((n, f"{rel}#{n}", []))
        if (m := re.match(r"\s*via\b(.*)$", comment.strip())):  # older pip-compile: "foo==1.0  # via bar, baz"
            annotated = True
            reqs[-1][2].extend(via_items(m.group(1)))
            in_via = not reqs[-1][2]

    def direct(via: list[str]) -> bool:
        return not via or any(v.startswith(("-r", "-c")) or v.endswith(LOCK_SOURCES) for v in via)

    if annotated:
        kept = [r for r in reqs if direct(r[2])]
        return Manifest([("pypi", n, ref) for n, ref, _ in kept], transitive=len(reqs) - len(kept))
    return Manifest([("pypi", n, ref) for n, ref, _ in reqs], frozen=bool(reqs) and all_pinned)


def read_manifest(path: Path, rel: str) -> Manifest:
    if is_requirements(path.name, path.parent.name):
        return parse_requirements(path, rel)
    return Manifest(parse_manifest(path, rel))


def parse_manifest(path: Path, rel: str) -> list[tuple[str, str, str]]:
    """Return (registry, package, ref) triples for third-party dependencies a manifest declares directly.
    Local path/workspace dependencies are skipped: they are the user's own code, not technologies.
    Lockfiles are never read, and constraint-only sections (go.mod '// indirect', Maven
    dependencyManagement, Gradle platforms) are skipped: they list dependencies of dependencies."""
    name = path.name
    out: list[tuple[str, str, str]] = []
    try:
        if name == "package.json":
            data = json.loads(read_text(path) or "{}")
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                for pkg, spec in (data.get(section) or {}).items():
                    if isinstance(spec, str) and spec.startswith(LOCAL_NPM_SPECS):
                        continue
                    out.append(("npm", pkg, f"{rel}#{section}.{pkg}"))
        elif name == "pyproject.toml":
            data = tomllib.loads(read_text(path) or "")
            uv_sources = data.get("tool", {}).get("uv", {}).get("sources", {})
            local = {norm_pypi(k) for k, v in uv_sources.items() if isinstance(v, dict) and ("path" in v or v.get("workspace"))}
            proj = data.get("project", {})

            def add(n: str | None, ref: str) -> None:
                if n and norm_pypi(n) not in local:
                    out.append(("pypi", n, ref))

            for spec in proj.get("dependencies", []):
                n = pep508_name(spec)
                add(n, f"{rel}#project.dependencies.{n}")
            for group, specs in proj.get("optional-dependencies", {}).items():
                for spec in specs:
                    n = pep508_name(spec)
                    add(n, f"{rel}#project.optional-dependencies.{group}.{n}")
            for group, specs in data.get("dependency-groups", {}).items():
                for spec in specs:
                    if isinstance(spec, str):
                        n = pep508_name(spec)
                        add(n, f"{rel}#dependency-groups.{group}.{n}")
            poetry = data.get("tool", {}).get("poetry", {})
            sections = {"dependencies": poetry.get("dependencies", {}), "dev-dependencies": poetry.get("dev-dependencies", {})}
            for group, g in poetry.get("group", {}).items():
                sections[f"group.{group}.dependencies"] = g.get("dependencies", {})
            for section, deps in sections.items():
                for n, spec in deps.items():
                    if n.lower() == "python" or (isinstance(spec, dict) and "path" in spec):
                        continue
                    add(n, f"{rel}#tool.poetry.{section}.{n}")
        elif name == "Pipfile":
            data = tomllib.loads(read_text(path) or "")
            for section in ("packages", "dev-packages"):
                for n in data.get(section, {}):
                    out.append(("pypi", n, f"{rel}#{section}.{n}"))
        elif is_requirements(name, path.parent.name):
            out.extend(parse_requirements(path, rel).deps)
        elif name == "Cargo.toml":
            data = tomllib.loads(read_text(path) or "")
            tables: list[tuple[str, dict]] = []
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                tables.append((section, data.get(section, {})))
            tables.append(("workspace.dependencies", data.get("workspace", {}).get("dependencies", {})))
            for target, tdata in data.get("target", {}).items():
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    tables.append((f"target.{target}.{section}", tdata.get(section, {})))
            for section, deps in tables:
                for key, val in deps.items():
                    if isinstance(val, dict) and "path" in val:
                        continue  # a local crate (workspace member or sibling project)
                    pkg = val.get("package", key) if isinstance(val, dict) else key
                    out.append(("cargo", pkg, f"{rel}#{section}.{key}"))
        elif name == "go.mod":
            text = read_text(path) or ""
            block = False
            for line in text.splitlines():
                if "// indirect" in line:
                    continue  # transitive dependency, not something the project chose
                s = line.split("//", 1)[0].strip()
                if s.startswith("require ("):
                    block = True
                    continue
                if block and s == ")":
                    block = False
                    continue
                m = re.match(r"^(?:require\s+)?([^\s()]+)\s+v[\w.+-]+", s) if (block or s.startswith("require ")) else None
                if m:
                    out.append(("go", m.group(1), f"{rel}#require.{m.group(1)}"))
        elif name == "Gemfile":
            for m in re.finditer(r"^\s*gem\s+[\"']([^\"']+)[\"']", read_text(path) or "", re.M):
                out.append(("rubygems", m.group(1), f"{rel}#gem.{m.group(1)}"))
        elif name == "composer.json":
            data = json.loads(read_text(path) or "{}")
            for section in ("require", "require-dev"):
                for pkg in (data.get(section) or {}):
                    if pkg != "php" and not pkg.startswith("ext-"):
                        out.append(("composer", pkg, f"{rel}#{section}.{pkg}"))
        elif name.endswith((".csproj", ".fsproj")):
            for m in re.finditer(r"<PackageReference\s+Include=\"([^\"]+)\"", read_text(path) or ""):
                out.append(("nuget", m.group(1), f"{rel}#PackageReference.{m.group(1)}"))
        elif name == "pom.xml":
            # dependencyManagement only pins versions (BOMs); a plugin's <dependencies> are the plugin's own.
            text = re.sub(r"<dependencyManagement>.*?</dependencyManagement>|<plugin>.*?</plugin>", "", read_text(path) or "", flags=re.S)
            for dep in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
                g = re.search(r"<groupId>\s*([^<\s]+)", dep.group(1))
                a = re.search(r"<artifactId>\s*([^<\s]+)", dep.group(1))
                if g and a:
                    out.append(("maven", f"{g.group(1)}:{a.group(1)}", f"{rel}#dependency.{a.group(1)}"))
        elif name in ("build.gradle", "build.gradle.kts"):
            text = read_text(path) or ""
            for m in re.finditer(r"[\"']([\w.-]+):([\w.-]+):[^\"']+[\"']", text):
                if re.search(r"\b(?:enforcedPlatform|platform)\s*\(\s*$", text[: m.start()]):
                    continue  # a BOM: version constraints for other dependencies, not a dependency
                out.append(("maven", f"{m.group(1)}:{m.group(2)}", f"{rel}#{m.group(2)}"))
        elif name == "mix.exs":
            for m in re.finditer(r"\{\s*:(\w+)\s*,", read_text(path) or ""):
                out.append(("hex", m.group(1), f"{rel}#deps.{m.group(1)}"))
        elif name.endswith(".sbt"):
            # sbt: "group" %% "artifact" % version (also % and %%%), and addSbtPlugin("group" % "artifact" % v).
            # Recorded as maven "group:artifact"; %% cross-version suffixes are not part of the name here.
            text = read_text(path) or ""
            for m in re.finditer(r"addSbtPlugin\(\s*\"([\w.-]+)\"\s*%\s*\"([\w.-]+)\"", text):
                out.append(("maven", f"{m.group(1)}:{m.group(2)}", f"{rel}#addSbtPlugin.{m.group(2)}"))
            for m in re.finditer(r"\"([\w.-]+)\"\s*%{1,3}\s*\"([\w.-]+)\"\s*%", text):
                if not re.search(r"addSbtPlugin\(\s*$", text[: m.start()].rsplit("\n", 1)[-1]):
                    out.append(("maven", f"{m.group(1)}:{m.group(2)}", f"{rel}#libraryDependencies.{m.group(2)}"))
        elif name == "Dockerfile" or name.endswith(".Dockerfile") or name.startswith("Dockerfile."):
            stages: set[str] = set()  # names declared with "FROM ... AS <stage>" in this Dockerfile
            for m in re.finditer(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", read_text(path) or "", re.M | re.I):
                img = m.group(1)
                if "$" not in img and img.lower() != "scratch" and img.lower() not in stages:
                    out.append(("docker", norm_docker(img), f"{rel}#FROM"))
                if m.group(2):
                    stages.add(m.group(2).lower())
        elif re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", name):
            for img in compose_images(read_text(path) or ""):
                out.append(("docker", norm_docker(img), f"{rel}#image"))
    except (ValueError, tomllib.TOMLDecodeError, AttributeError, TypeError):
        pass  # malformed manifest: ignore, scanning continues
    return out


IMAGE_LINE = re.compile(r"^\s*image:\s*[\"']?([^\"'\s#]+)")


def compose_images(text: str) -> list[str]:
    """Third-party images used by a compose file. A service that also has `build:` builds its own
    image (its `image:` is just the tag), so it is skipped. Variables and YAML aliases are skipped."""
    blocks: list[list[str]] = []
    in_services, svc_indent = False, None
    for line in text.splitlines():
        if re.match(r"^services:\s*(#.*)?$", line):
            in_services, svc_indent = True, None
            blocks.append([])
            continue
        if in_services and line and not line[0].isspace() and not line.lstrip().startswith("#"):
            in_services = False  # next top-level key
        if not in_services:
            continue
        m = re.match(r"^(\s+)[\w.-]+:\s*(#.*)?$", line)
        if m and (svc_indent is None or len(m.group(1)) == svc_indent):
            svc_indent = len(m.group(1))
            blocks.append([])  # a new service
        if blocks:
            blocks[-1].append(line)
    if not blocks:  # no services: section (unusual layout): fall back to every image line
        blocks = [[ln for ln in text.splitlines()]]
    images = []
    for block in blocks:
        if any(re.match(r"^\s*build:", ln) for ln in block):
            continue
        for ln in block:
            if (m := IMAGE_LINE.match(ln)) and "$" not in m.group(1) and not m.group(1).startswith(("*", "&")):
                images.append(m.group(1))
    return images


def is_manifest(name: str, parent: str) -> bool:
    return (
        name in ("package.json", "pyproject.toml", "Pipfile", "Cargo.toml", "go.mod", "Gemfile", "composer.json",
                 "pom.xml", "build.gradle", "build.gradle.kts", "mix.exs", "Dockerfile")
        or name.endswith((".csproj", ".fsproj", ".Dockerfile", ".sbt"))
        or name.startswith("Dockerfile.")
        or is_requirements(name, parent)
        or bool(re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", name))
    )


# ----------------------------------------------------------------------------- imports

PY_IMPORT = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*))", re.M)
JS_IMPORT = re.compile(
    r"""(?:\bfrom\s*['"]([^'"]+)['"]|\bimport\s*['"]([^'"]+)['"]|\brequire\(\s*['"]([^'"]+)['"]\s*\)|\bimport\(\s*['"]([^'"]+)['"]\s*\))"""
)
RS_IMPORT = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use\s+(?:::)?([A-Za-z_]\w*)|extern\s+crate\s+([A-Za-z_]\w*))", re.M)
GO_IMPORT = re.compile(r"\"([^\"\s]+)\"")
GO_BLOCK = re.compile(r"^\s*import\s*(?:\(([^)]*)\)|(?:\w+\s+)?(\"[^\"]+\"))", re.M | re.S)


def module_keys(lang: str, text: str) -> set[str]:
    """Return candidate import keys (root module and full module) for a source file."""
    keys: set[str] = set()
    if lang == "python":
        for a, b in PY_IMPORT.findall(text):
            for mod in ([a] if a else [m.strip() for m in b.split(",")]):
                if mod:
                    keys.update({mod, mod.split(".")[0]})
    elif lang in ("javascript", "typescript", "tsx"):
        for groups in JS_IMPORT.findall(text):
            mod = next((g for g in groups if g), "")
            if not mod or mod.startswith((".", "/")):
                continue
            mod = mod.removeprefix("node:")
            parts = mod.split("/")
            root = "/".join(parts[:2]) if mod.startswith("@") else parts[0]
            keys.update({mod, root})
    elif lang == "rust":
        for a, b in RS_IMPORT.findall(text):
            if (m := a or b) and m not in ("crate", "self", "super", "std", "core", "alloc"):
                keys.add(m)
    elif lang == "go":
        for block, single in GO_BLOCK.findall(text):
            for m in GO_IMPORT.findall(block or single):
                keys.add(m)
    return keys


# ----------------------------------------------------------------------------- projects

@dataclass
class Project:
    path: Path
    name: str
    fingerprint: dict
    scan_roots: list[Path] = field(default_factory=list)
    excluded: set[Path] = field(default_factory=set)  # nested projects scanned separately
    languages: dict[str, int] = field(default_factory=dict)
    # tech -> evidence; each item keeps the ecosystem it was found in ("eco": a package's registry,
    # an import's or matched file's language; None when the file has no language). Internal only.
    evidence: dict[str, list[dict]] = field(default_factory=dict)
    import_keys: dict[str, set[str]] = field(default_factory=dict)  # ecosystem -> module names imported (--deep)
    pins: list[tuple[str, str, str, str, str | None]] = field(default_factory=list)  # frozen requirements: (tech, registry, package, ref, eco)
    frozen_unmatched: list[tuple[str, str]] = field(default_factory=list)  # frozen pins with no taxonom match: (registry, package)
    unconfirmed_pins: list[dict] = field(default_factory=list)  # frozen pins the code never imports
    unplaced: list[dict] = field(default_factory=list)  # evidence that can't be tied to one of the tech's ecosystems
    transitive_skipped: int = 0
    unmatched: set[str] = field(default_factory=set)
    utilities_hidden: set[str] = field(default_factory=set)
    own_packages: set[tuple[str, str]] = field(default_factory=set)  # (registry, normalised name)
    duplicates: list[str] = field(default_factory=list)
    truncated: bool = False
    git_root: Path | None = None  # repository this project lives in, if any
    listing: str = "walk"  # how files were listed: "git" (tracked + untracked, honours .gitignore) or "walk"
    id: str = ""
    display: str = ""
    anonymised: bool = False


def run_git(cwd: Path, repo: Path, *args: str, timeout: int = 60) -> bytes | None:
    """Run a read-only git command. Repo config can't trigger helpers (fsmonitor off), and only
    this repository is marked safe. Returns stdout, or None if git is missing or fails."""
    try:
        r = subprocess.run(
            ["git", "-c", f"safe.directory={repo.as_posix()}", "-c", "core.fsmonitor=false", "-C", str(cwd), *args],
            capture_output=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def git_root_commit(path: Path, repo: Path) -> str | None:
    out = run_git(path, repo, "rev-list", "--max-parents=0", "HEAD", timeout=20)
    commits = sorted(c for c in (out or b"").decode("ascii", "replace").split() if re.fullmatch(r"[0-9a-f]{40,64}", c))
    return commits[0] if commits else None


def git_files(cwd: Path, repo: Path) -> list[str] | None:
    """Files git knows under cwd (tracked, plus untracked-but-not-ignored), relative to cwd."""
    out = run_git(cwd, repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if out is None:
        return None
    return [f for f in out.decode("utf-8", "replace").split("\0") if f]


def git_ignored_dirs(cwd: Path, repo: Path) -> set[str]:
    """Absolute paths of git-ignored directories under cwd (git lists them without descending)."""
    out = run_git(cwd, repo, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
    if not out:
        return set()
    base = str(cwd)
    return {os.path.normpath(os.path.join(base, d)) for d in out.decode("utf-8", "replace").split("\0") if d.endswith("/")}


def git_remote(path: Path) -> str | None:
    git = path / ".git"
    config = git / "config" if git.is_dir() else None
    text = read_text(config) if config else None
    if not text:
        return None
    m = re.search(r"\[remote \"origin\"\][^\[]*?url\s*=\s*(\S+)", text, re.S)
    if not m:
        return None
    url = re.sub(r"\.git$", "", m.group(1).strip().lower())
    url = re.sub(r"^(?:https?://|ssh://|git@)", "", url).replace(":", "/")
    return url


def enclosing_git_root(path: Path) -> Path | None:
    for parent in path.parents:
        if has_git(parent):
            return parent
    return None


def fingerprint(path: Path, git_root: Path | None) -> dict:
    if git_root is not None:
        if (c := git_root_commit(path, git_root)):
            return {"kind": "git-root-commit", "value": c}
        if (remote := git_remote(git_root)):
            return {"kind": "git-remote-hash", "value": sha(remote)}
    return {"kind": "path-hash", "value": sha(str(path.resolve()), 32)}


def discover(root: Path, tax: Taxonomy) -> list[Project]:
    """Find projects under root. A git repository is one project (nested repos are separate);
    outside git, the top-most folder with a manifest is one project. Vendored folders and
    git-ignored folders (datasets, build output…) are never walked."""
    projects: list[Project] = []
    owner: dict[str, Project] = {}  # directory -> project that starts there
    inherit: dict[str, Project | None] = {}  # directory -> project it belongs to
    prune: set[str] = set()
    outer = enclosing_git_root(root)
    if outer is not None and not has_git(root):
        # A sub-folder of a repository was given: scan just that folder as part of the repo.
        rel = root.relative_to(outer).as_posix()
        p = Project(root, f"{outer.name}/{rel}", fingerprint(root, outer), [root], git_root=outer)
        projects.append(p)
        owner[str(root)] = p
        prune |= git_ignored_dirs(root, outer)

    for dirpath, dirnames, filenames in os.walk(str(root)):
        current = owner.get(dirpath) or inherit.get(dirpath)
        is_git = ".git" in dirnames or ".git" in filenames
        starts = is_git or (current is None and is_marker_dir(set(filenames)))
        if starts and not (current is not None and str(current.path) == dirpath):
            d = Path(dirpath)
            p = Project(d, d.name, fingerprint(d, d if is_git else None), [d], git_root=d if is_git else None)
            if current is not None:
                current.excluded.add(d)
            projects.append(p)
            owner[dirpath] = p
            current = p
            if is_git:
                prune |= git_ignored_dirs(d, d)
        dirnames[:] = sorted(n for n in dirnames if n not in tax.vendor_dirs and os.path.join(dirpath, n) not in prune)
        for n in dirnames:
            inherit[os.path.join(dirpath, n)] = current

    if not projects:
        # Plain folder of code without manifests or git: treat it as one project.
        projects.append(Project(root, root.name, fingerprint(root, None), [root]))
    return projects


def iter_files(p: Project, tax: Taxonomy):
    """Yield (absolute path, path relative to the scan root, file name, parent folder name).
    Inside git: the files git knows about (so .gitignore'd data and build output are skipped).
    Elsewhere: a directory walk. Vendored folders and nested projects are skipped either way."""
    excluded = {str(e) for e in p.excluded}
    for scan_root in p.scan_roots:
        root_s = str(scan_root)
        listed = git_files(scan_root, p.git_root) if p.git_root is not None else None
        if listed is not None:
            p.listing = "git"
            for rel in listed:
                parts = rel.split("/")
                if any(part in tax.vendor_dirs for part in parts[:-1]):
                    continue
                abs_path = os.path.join(root_s, *parts)
                if excluded and any(abs_path.startswith(e + os.sep) for e in excluded):
                    continue
                yield abs_path, rel, parts[-1], parts[-2] if len(parts) > 1 else os.path.basename(root_s)
            continue
        for dirpath, dirnames, filenames in os.walk(root_s):
            if dirpath in excluded:
                dirnames[:] = []
                continue
            dirnames[:] = sorted(n for n in dirnames if n not in tax.vendor_dirs and os.path.join(dirpath, n) not in excluded)
            rel_dir = os.path.relpath(dirpath, root_s).replace(os.sep, "/")
            parent = os.path.basename(dirpath)
            for name in sorted(filenames):
                yield os.path.join(dirpath, name), (name if rel_dir == "." else f"{rel_dir}/{name}"), name, parent


def ignored_file(name: str, tax: Taxonomy) -> bool:
    return any(fnmatch.fnmatch(name, g) for g in tax.vendor_files)


def file_rule_match(pattern: str, rel: str, name: str) -> bool:
    if "/" in pattern:
        return fnmatch.fnmatchcase(rel, pattern) or (pattern.startswith("**/") and fnmatch.fnmatchcase(rel, pattern[3:]))
    return fnmatch.fnmatchcase(name, pattern)


def add_evidence(p: Project, tid: str, kind: str, ref: str, eco: str | None) -> None:
    ev = p.evidence.setdefault(tid, [])
    if not any(e["kind"] == kind and e["ref"] == ref for e in ev):
        ev.append({"kind": kind, "ref": ref, "eco": eco})


def source_files(p: Project, tax: Taxonomy, langs: set[str] | None = None):
    """Yield (relative path, language, text) for source files worth reading for imports, capped by
    MAX_IMPORT_FILES and MAX_SOURCE_BYTES. langs limits the languages read."""
    count = 0
    for abs_path, rel, name, _ in iter_files(p, tax):
        if count >= MAX_IMPORT_FILES:
            return
        lang = tax.lang_of_ext.get(os.path.splitext(name)[1].lower())
        if not lang or (langs is not None and lang not in langs) or ignored_file(name, tax):
            continue
        try:
            if os.path.getsize(abs_path) > MAX_SOURCE_BYTES:
                continue
        except OSError:
            continue
        count += 1
        if (text := read_text(Path(abs_path))):
            yield rel, lang, text


def scan_project(p: Project, tax: Taxonomy, deep: bool = False) -> None:
    """Match manifests and config files against taxonom. With deep=True, also read source files
    for import statements (slower; only adds technologies used without any manifest)."""
    walk_project(p, tax, deep)
    confirm_pins(p, tax, deep)


def walk_project(p: Project, tax: Taxonomy, deep: bool) -> None:
    files_seen = 0
    import_files = 0
    for abs_path, rel, name, parent in iter_files(p, tax):
        files_seen += 1
        if files_seen > MAX_FILES_PER_PROJECT:
            p.truncated = True
            return

        lang = tax.lang_of_ext.get(os.path.splitext(name)[1].lower())
        if (file_tids := tax.match_files(rel, name)):
            file_eco = tax.eco_of_lang.get(lang) if lang else None  # e.g. playwright.config.ts -> javascript
            for tid in file_tids:
                add_evidence(p, tid, "file", rel, file_eco)

        if is_manifest(name, parent):
            path = Path(abs_path)
            for registry, own in declared_names(path):
                p.own_packages.add((registry, pkg_key(registry, own)))
            manifest = read_manifest(path, rel)
            p.transitive_skipped += manifest.transitive
            for registry, pkg, ref in manifest.deps:
                eco = "shared" if registry == "docker" else tax.eco_of_registry.get(registry)
                matched = tax.match_package(registry, pkg)
                if manifest.frozen:  # decided after the walk, once imports are known
                    if matched:
                        p.pins.extend((tid, registry, pkg, ref, eco) for tid in matched)
                    elif not tax.is_utility(registry, pkg):
                        p.frozen_unmatched.append((registry, pkg))
                    continue
                for tid in matched:
                    add_evidence(p, tid, "package", ref, eco)
                if matched:
                    continue
                if tax.is_utility(registry, pkg):
                    p.utilities_hidden.add(f"{registry}:{pkg}")
                else:
                    p.unmatched.add(f"{registry}:{pkg}")

        if ignored_file(name, tax) or not lang:
            continue
        stat_lang = tax.languages.get(lang, {}).get("group", lang)
        p.languages[stat_lang] = p.languages.get(stat_lang, 0) + 1
        eco = tax.eco_of_lang.get(lang)
        if not deep or not eco or import_files >= MAX_IMPORT_FILES:
            continue
        try:
            if os.path.getsize(abs_path) > MAX_SOURCE_BYTES:
                continue
        except OSError:
            continue
        import_files += 1
        text = read_text(Path(abs_path))
        if not text:
            continue
        keys = module_keys(lang, text)
        p.import_keys.setdefault(eco, set()).update(keys)
        for key in keys:
            for tid in tax.by_import.get((eco, key), []):
                if sum(1 for ev in p.evidence.get(tid, []) if ev["eco"] == eco) < MAX_EVIDENCE * 2:
                    add_evidence(p, tid, "import", rel, eco)


def confirm_pins(p: Project, tax: Taxonomy, deep: bool) -> None:
    """A frozen requirements file (pip freeze) lists every installed package, most of them
    dependencies of dependencies. A pin counts only where the project's Python code imports it."""
    if not p.pins and not p.frozen_unmatched:
        return
    if deep:
        keys = p.import_keys.get("python", set())
    else:
        keys = set()
        for _, lang, text in source_files(p, tax, {"python"}):
            keys |= module_keys(lang, text)

    def guessed_modules(pkg: str) -> set[str]:  # "python-dateutil" -> python_dateutil, python
        n = norm_pypi(pkg)
        return {n.replace("-", "_"), n.split("-")[0]}

    for tid, registry, pkg, ref, eco in p.pins:
        names = set(tax.import_names.get(tid, {}).get("python", [])) or guessed_modules(pkg)
        if names & keys:
            add_evidence(p, tid, "package", ref, eco)
        else:
            p.unconfirmed_pins.append({"technology": tid, "package": f"{registry}:{pkg}", "ref": ref})
    for registry, pkg in p.frozen_unmatched:
        if guessed_modules(pkg) & keys:
            p.unmatched.add(f"{registry}:{pkg}")


# ----------------------------------------------------------------------------- artifact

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


def build_artifact(projects: list[Project], tax: Taxonomy, label: str | None) -> dict:
    entries: dict[tuple[str, str, str], dict] = {}

    def add(tid: str, eco: str, fn: str, pid: str, evidence: list[dict], confidence: str, source: str) -> None:
        key = (tid, eco, fn)
        e = entries.setdefault(key, {
            "technology": tid, "ecosystem": eco, "function": fn, "projects": [], "evidence": [],
            "confidence": confidence, "source": source,
        })
        if pid not in e["projects"]:
            e["projects"].append(pid)
        for ev in evidence[:MAX_EVIDENCE]:
            item = {"project": pid, **ev}
            if item not in e["evidence"]:
                e["evidence"].append(item)
        rank = {"high": 2, "medium": 1, "low": 0}
        if rank[confidence] > rank[e["confidence"]]:
            e["confidence"] = confidence
        if source == "detected":
            e["source"] = "detected"

    for p in projects:
        pid = p.id
        # One row per (technology, ecosystem it was found in), carrying only that ecosystem's evidence.
        rows: dict[tuple[str, str], list[dict]] = {}
        for tid, evidence in p.evidence.items():
            for ev in evidence:
                if (eco := resolve_eco(tid, ev["eco"], tax)) is not None:
                    rows.setdefault((tid, eco), []).append({"kind": ev["kind"], "ref": ev["ref"]})
        placed = {tid for tid, _ in rows}
        p.unplaced = [
            {"technology": tid, "ref": ev["ref"], "ecosystems": tax.techs[tid]["ecosystems"]}
            for tid, evidence in sorted(p.evidence.items()) if tid not in placed for ev in evidence
        ]
        for (tid, eco), evidence in rows.items():
            kinds = {ev["kind"] for ev in evidence}
            confidence = "high" if kinds & {"package", "file"} else "medium"
            ordered = sorted(evidence, key=lambda ev: ({"package": 0, "file": 1, "import": 2}[ev["kind"]], ev["ref"]))
            for fn in tax.techs[tid]["functions"]:
                add(tid, eco, fn, pid, ordered, confidence, "detected")

        # built_on inference (transitive), per detected row, only where that row isn't detected itself
        for tid, eco in sorted(rows):
            stack = [(b, tid, eco) for b in tax.techs[tid].get("built_on", [])]
            seen: set[tuple[str, str]] = set()
            while stack:
                base, via, via_eco = stack.pop()
                if base not in tax.techs or (base_eco := inferred_eco(base, via_eco, tax)) is None:
                    continue  # no single ecosystem to put it in: not guessed
                if (base, base_eco) in seen or (base, base_eco) in rows:
                    continue
                seen.add((base, base_eco))
                for fn in tax.techs[base]["functions"]:
                    add(base, base_eco, fn, pid, [{"kind": "inferred", "ref": f"built_on:{via}"}], "medium", "built_on")
                stack.extend((b, base, base_eco) for b in tax.techs[base].get("built_on", []))

    ordered = sorted(entries.values(), key=lambda e: (e["ecosystem"], e["function"], e["technology"]))
    for e in ordered:
        e["projects"].sort()
        e["evidence"].sort(key=lambda ev: (ev["project"], ev["kind"], ev["ref"]))
    artifact = {
        "artifact_version": "0.1",
        "taxonom_version": tax.version,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "generator": SCANNER,
        **({"subject": {"label": label}} if label else {}),
        "projects": [
            {"id": p.id, "name": p.display, **({"anonymised": True} if p.anonymised else {}), "fingerprint": p.fingerprint}
            for p in projects
        ],
        "entries": ordered,
    }
    return artifact


# ----------------------------------------------------------------------------- inputs

def safe_extract(zip_path: Path) -> Path:
    dest = Path(tempfile.mkdtemp(prefix="stackistiq-"))
    with zipfile.ZipFile(zip_path) as z:
        for member in z.infolist():
            target = (dest / member.filename).resolve()
            if not target.is_relative_to(dest.resolve()):
                raise SystemExit(f"refusing unsafe path in zip: {member.filename}")
        z.extractall(dest)
    entries = [e for e in dest.iterdir() if e.name != "__MACOSX"]
    return entries[0] if len(entries) == 1 and entries[0].is_dir() else dest


def resolve_roots(paths: list[str]) -> tuple[list[Path], list[str]]:
    notes: list[str] = []
    roots: list[Path] = []
    for raw in paths:
        p = Path(raw).expanduser()
        if not p.exists():
            raise SystemExit(f"not found: {raw}")
        if p.is_file() and p.suffix.lower() == ".zip":
            p = safe_extract(p)
        roots.append(p.resolve())
    kept: list[Path] = []
    for r in sorted(set(roots), key=lambda x: len(x.parts)):
        parent = next((k for k in kept if r.is_relative_to(k)), None)
        if parent:
            notes.append(f"{r} is inside {parent}; scanned once")
        else:
            kept.append(r)
    if len(set(roots)) < len(roots):
        notes.append("the same folder was given more than once; scanned once")
    return kept, notes


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="folders or .zip files to scan")
    ap.add_argument("--taxonomy", default=str(here.parent / "taxonom.json"))
    ap.add_argument("--out", default="stackistiq.json")
    ap.add_argument("--report", default=None)
    ap.add_argument("--label", default=None, help="title shown on the rendered matrix")
    ap.add_argument("--anonymise", action="store_true", help="replace project names with 'Project N'")
    ap.add_argument("--deep", action="store_true",
                    help="also read source files for imports (slower; only needed for code without manifests)")
    args = ap.parse_args(argv)

    tax = Taxonomy(json.loads(Path(args.taxonomy).read_text(encoding="utf-8")))
    roots, notes = resolve_roots(args.paths)

    projects: list[Project] = []
    by_fp: dict[tuple[str, str], Project] = {}
    for root in roots:
        for p in discover(root, tax):
            key = (p.fingerprint["kind"], p.fingerprint["value"])
            if key in by_fp:
                first = by_fp[key]
                first.duplicates.append(str(p.path))
                if p.path not in first.scan_roots and not any(p.path.is_relative_to(s) for s in first.scan_roots):
                    first.scan_roots.append(p.path)
                    first.excluded |= p.excluded
                notes.append(f"{p.path} is the same repository as {first.path}; merged")
                continue
            by_fp[key] = p
            projects.append(p)

    used: set[str] = set()
    for i, p in enumerate(projects, 1):
        scan_project(p, tax, deep=args.deep)
        base = f"project-{i}" if args.anonymise else slug(p.name.split("/")[0] if "/" in p.name else p.name)
        pid, n = base, 2
        while pid in used:
            pid, n = f"{base}-{n}", n + 1
        used.add(pid)
        p.id = pid
        p.display = f"Project {i}" if args.anonymise else p.name
        p.anonymised = args.anonymise

    # Packages that any scanned project declares itself (its own crates/packages, or a sibling
    # project depended on by another) are the user's code, not unmatched third-party technologies.
    own = set().union(*(p.own_packages for p in projects)) if projects else set()
    for p in projects:
        p.unmatched = {u for u in p.unmatched if (u.split(":", 1)[0], pkg_key(*u.split(":", 1))) not in own}

    artifact = build_artifact(projects, tax, args.label)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")

    if args.report:
        report = {
            "note": "Local scan details. Contains absolute paths; do not publish.",
            "roots": [str(r) for r in roots],
            "notes": notes,
            "projects": [
                {
                    "id": p.id, "name": p.name, "path": str(p.path),
                    "fingerprint": p.fingerprint, "duplicates": p.duplicates, "truncated": p.truncated,
                    "file_listing": p.listing,
                    "languages": dict(sorted(p.languages.items(), key=lambda kv: -kv[1])),
                    "detected": sorted(p.evidence),
                    "unmatched_dependencies": sorted(p.unmatched)[:300],
                    "utilities_hidden": len(p.utilities_hidden),
                    # Left out of the artifact for the agent to review with the user:
                    "unplaced": p.unplaced[:100],
                    "unconfirmed_pins": p.unconfirmed_pins[:300],
                    # Dependencies of dependencies, never placed:
                    "transitive_skipped": p.transitive_skipped,
                    "frozen_pins_not_imported": sum(1 for r, n in p.frozen_unmatched if f"{r}:{n}" not in p.unmatched),
                }
                for p in projects
            ],
        }
        Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    techs = {e["technology"] for e in artifact["entries"]}
    print(f"scanned {len(projects)} project(s) from {len(roots)} root(s): {len(techs)} technologies, "
          f"{len(artifact['entries'])} entries -> {args.out}")
    for n in notes:
        print(f"  note: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
