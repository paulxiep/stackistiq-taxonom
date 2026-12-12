# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Small helpers shared by the stackistiq-extract scripts (standard library only)."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath

BOM = "﻿"


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "project"


def sha(text: str, n: int = 40) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


def strip_bom(text: str) -> str:
    """The text without a leading UTF-8 byte order mark (an editor artefact, never content)."""
    return text[1:] if text.startswith(BOM) else text


def read_text(path: Path, limit: int | None = None) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return strip_bom(f.read(limit) if limit else f.read())
    except OSError:
        return None


# ----------------------------------------------------------------------------- evidence refs

# Characters that break JSON consumers, Markdown or SVG: controls and lone surrogates (a file name
# that isn't UTF-8, decoded with os.fsdecode).
UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
SAFE_EXT = re.compile(r"\.[A-Za-z0-9_+-]{1,12}")
# File names that say nothing about the user (D8): standard manifest and tool file names.
STANDARD_NAMES = frozenset({
    "package.json", "pyproject.toml", "Cargo.toml", "go.mod", "pom.xml", "Dockerfile", "requirements.txt",
    "Pipfile", "Gemfile", "composer.json", "build.gradle", "build.gradle.kts", "settings.gradle", "mix.exs",
    "build.sbt", "setup.py", "setup.cfg", "tox.ini", "Makefile", "makefile", "GNUmakefile", "justfile",
    "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", ".gitlab-ci.yml",
    ".pre-commit-config.yaml", ".pre-commit-config.yml", "tsconfig.json", "deno.json", "angular.json",
})
TOOL_ANCHOR = re.compile(r"tool\.[A-Za-z0-9_-]+")  # pyproject.toml [tool.X]: kept by --anonymise
# Extensions an anonymised ref may keep (D19): those a bundled language uses (Taxonomy registers
# them) and those of manifests. Any other extension could be a name (Dockerfile.acmecorp).
MANIFEST_EXTENSIONS = {".json", ".toml", ".txt", ".in", ".lock", ".mod", ".xml", ".gradle", ".kts", ".exs",
                       ".sbt", ".csproj", ".fsproj", ".vbproj", ".yaml", ".yml", ".cfg", ".ini"}
KNOWN_EXTENSIONS: set[str] = set(MANIFEST_EXTENSIONS)


def register_extensions(exts) -> None:
    """Add a bundled taxonomy's language extensions to the ones anonymised refs may keep."""
    KNOWN_EXTENSIONS.update(e.lower() for e in exts if SAFE_EXT.fullmatch(e))


DRIVE = re.compile(r"[A-Za-z]:")
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")  # http:, file:, javascript:, C: (D29)
INFERRED_REF = re.compile(r"built_on:[A-Za-z0-9_.-]+")  # an inferred item's ref names a technology
SEPARATOR = re.compile(r"[\\/]")
ANCHOR_UNSAFE = re.compile(r"[\\/~]|\.\.")


def unsafe_ref(ref: str) -> bool:
    """The ref rules (D19, D29), rule for rule as creche's validator (renderer/src/validate.ts
    unsafeRef) applies them; tests/ref_vectors.json holds the shared cases. Unsafe:
    - any C0 or C1 control, U+2028 or U+2029, or a lone surrogate anywhere;
    - a scheme at the start (`^[A-Za-z][A-Za-z0-9+.-]*:`: http:, file:, C:);
    - then, split at the first "#" into path and anchor: a path with a leading "/" or "\\", a
      ".." segment, a segment starting with a drive letter ("C:"), or a "~" (segments split on
      "/" and "\\"); an anchor containing "/", "\\", "~" or "..".
    A pure ref check: an inferred item's ref (built_on:<technology>) is checked by
    unsafe_evidence instead."""
    path, _, anchor = ref.partition("#")
    return bool(
        UNPRINTABLE.search(ref)
        or SCHEME.match(ref)
        or path[:1] in ("/", "\\")
        or any(seg == ".." or DRIVE.match(seg) for seg in SEPARATOR.split(path))
        or "~" in path
        or ANCHOR_UNSAFE.search(anchor)
    )


def unsafe_evidence(kind: str, ref: str) -> bool:
    """An evidence item's ref breaks the rules for its kind: an inferred item's ref must be
    `built_on:<technology id>` (INFERRED_REF); every other kind's must pass unsafe_ref."""
    return not INFERRED_REF.fullmatch(ref) if kind == "inferred" else unsafe_ref(ref)


def _printable(text: str) -> str:
    return UNPRINTABLE.sub("\ufffd", text)


def _ext(name: str, anonymise: bool) -> str:
    ext = PurePosixPath(name).suffix
    if not SAFE_EXT.fullmatch(ext) or (anonymise and ext.lower() not in KNOWN_EXTENSIONS):
        return ""
    return ext


def _neutral(path: str, anonymise: bool = False) -> str:
    """A safe stand-in for an unsafe path: its base name, else `file` with its extension."""
    base = SEPARATOR.split(path)[-1]
    if not anonymise and base and "#" not in base and not unsafe_ref(base) and base not in (".", ".."):
        return base
    return "file" + _ext(base, anonymise)


def make_ref(path: str, anchor: str | None = None, *, anonymise: bool = False,
             numbering: dict[str, int] | None = None) -> str:
    """The one way an evidence ref is built: `path` (node-relative, "/"-separated), plus
    `#anchor` when given. The result always passes unsafe_ref (D19, D29): controls, U+2028/2029
    and lone surrogates become U+FFFD; a path breaking the rules (or holding "#") becomes a neutral base
    name; an anchor breaking them is dropped (never repaired: half an anchor misleads).

    anonymise (D8): standard manifest names (STANDARD_NAMES) keep their base name, any other
    path becomes `file-N` plus its extension when a bundled language or manifest uses it
    (KNOWN_EXTENSIONS; D19), N counted per node in `numbering` (path -> N; pass the same dict
    for every ref of one node, e.g. through RefMaker), and every anchor is dropped except a
    pyproject `tool.X` table name."""
    path, anchor = _printable(path), (_printable(anchor) if anchor else None)
    if anonymise:
        name = SEPARATOR.split(path)[-1]
        if name in STANDARD_NAMES:
            path = name
        else:
            numbering = numbering if numbering is not None else {}
            n = numbering.setdefault(path, len(numbering) + 1)
            path = f"file-{n}{_ext(name, True)}"
        if anchor and not TOOL_ANCHOR.fullmatch(anchor):
            anchor = None
    if not path or "#" in path or unsafe_ref(path):
        path = _neutral(path)
    if anchor and unsafe_ref(f"{path}#{anchor}"):
        anchor = None
    return f"{path}#{anchor}" if anchor else path


class RefMaker:
    """make_ref for one project node: one instance per node, so --anonymise numbers that node's
    files file-1, file-2… in the order refs are asked for. Call as refs(path, anchor)."""

    def __init__(self, anonymise: bool = False):
        self.anonymise = anonymise
        self.numbering: dict[str, int] = {}

    def __call__(self, path: str, anchor: str | None = None) -> str:
        return make_ref(path, anchor, anonymise=self.anonymise, numbering=self.numbering)
