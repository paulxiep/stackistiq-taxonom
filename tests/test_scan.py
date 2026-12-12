# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/scan.py and the modules it orchestrates (inventory.py,
usage.py, manifests.py). Fixtures are built in temp folders at runtime.
Run in Docker: docker compose run --rm test"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import history  # noqa: E402
import inventory  # noqa: E402
import manifests  # noqa: E402
import render  # noqa: E402
import scan  # noqa: E402
import usage  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

TAXONOMY = ROOT / "stackistiq-extract" / "taxonom.json"
SCHEMA = ROOT / "schema" / "artifact.schema.json"
HAS_GIT = shutil.which("git") is not None
GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def write(base: Path, rel: str, text: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, env=GIT_ENV, capture_output=True)


def git_init(path: Path) -> None:
    git(path, "init", "-q")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "init")


class patched_env:
    """Set environment variables for a block (hostile git config, D31), restoring them after."""

    def __init__(self, **values: str):
        self.values, self.saved = values, {}

    def __enter__(self):
        for k, v in self.values.items():
            self.saved[k] = os.environ.get(k)
            os.environ[k] = v
        return self

    def __exit__(self, *exc):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class ScanTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "out" / "stackistiq.json"
        self.report = self.tmp / "out" / "report.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_scan(self, *paths, extra=()):
        scan.main([*map(str, paths), "--taxonomy", str(TAXONOMY), "--out", str(self.out), "--report", str(self.report), *extra])
        artifact = json.loads(self.out.read_text())
        self.assert_no_names_above(artifact, paths)
        return artifact, json.loads(self.report.read_text())

    def assert_no_names_above(self, artifact, paths):
        """D7, on every scan: no node or repo name comes from a folder above a given top (the temp
        folders the fixtures live in), and the artifact never names the temp folder at all."""
        text = json.dumps(artifact, ensure_ascii=False)
        self.assertNotIn(self.tmp.name, text)
        tops = [Path(p).resolve() for p in paths]
        tops = [t for t in tops if not any(t != u and t.is_relative_to(u) for u in tops)]
        above = {a.name for t in tops for a in t.parents if a.is_relative_to(self.tmp.resolve()) and a.name}
        names = [p["name"] for p in artifact["projects"]] + [r["name"] for r in artifact["repos"]]
        for name in names:
            self.assertFalse(name.startswith(("stackistiq-", "tmp")), name)
            for a in above:
                self.assertFalse(name == a or name.startswith(a + "/") or f"/{a}/" in name, (name, a))

    @staticmethod
    def entries(artifact):
        return {(e["technology"], e["ecosystem"], e["function"]): e for e in artifact["entries"]}

    @staticmethod
    def obs(entry, project=None):
        """The entry's observation in `project` (or its only one)."""
        found = [o for o in entry["observations"] if project is None or o["project"] == project]
        assert len(found) == 1, found
        return found[0]

    @staticmethod
    def node(report, name):
        return next(p for p in report["projects"] if p["name"] == name)

    @staticmethod
    def projects(artifact):
        return {p["id"]: p for p in artifact["projects"]}


class ScanTest(ScanTestBase):
    # ---------------------------------------------------------------- fixtures

    def rust_app(self, base: Path) -> Path:
        app = base / "atlas-api"
        write(app, "Cargo.toml", '[package]\nname = "atlas"\n\n[dependencies]\naxum = "0.8"\ntokio = { version = "1", features = ["full"] }\nlancedb = "0.20"\n')
        write(app, "src/main.rs", "use axum::Router;\nuse tokio::net::TcpListener;\nfn main() {}\n")
        write(app, "compose.yaml", "services:\n  db:\n    image: docker.io/library/postgres:16\n")
        write(app, "Dockerfile", "FROM rust:1.90 AS build\nFROM debian:bookworm-slim\n")
        write(app, "target/debug/junk.rs", "use bevy::prelude::*;\n")  # vendored build output: ignored
        return app

    def py_app(self, base: Path) -> Path:
        app = base / "data-notebooks"
        write(app, "pyproject.toml", '[project]\nname = "nb"\ndependencies = ["FastAPI>=0.110", "duckdb", "some-unknown-lib"]\n')
        write(app, "pipelines/ingest.py", "import polars as pl\nfrom fastapi import FastAPI\n")
        write(app, "node_modules/express/package.json", '{"dependencies": {"express": "4"}}')  # vendored: ignored
        return app

    def js_app(self, base: Path) -> Path:
        app = base / "web"
        write(app, "package.json", '{"dependencies": {"next": "16.0.0"}, "devDependencies": {"vitest": "4"}}')
        write(app, "app/page.tsx", 'import { useState } from "react";\nexport default function Page() { return null }\n')
        write(app, "package-lock.json", "{}")
        return app

    # ---------------------------------------------------------------- detection and placement

    def test_detects_places_and_infers(self):
        base = self.tmp / "code"
        self.rust_app(base), self.py_app(base), self.js_app(base)
        artifact, report = self.run_scan(base)
        e = self.entries(artifact)

        self.assertEqual([p["name"] for p in artifact["projects"]], ["code", "atlas-api", "data-notebooks", "web"])
        self.assertEqual(len(artifact["repos"]), 3)
        self.assertEqual(self.obs(e[("axum", "rust", "api")])["confidence"], "high")
        self.assertIn(("tokio", "rust", "concurrency"), e)
        # Libraries are filed under the ecosystem where they were used.
        self.assertIn(("lancedb", "rust", "vector-search"), e)
        self.assertIn(("duckdb", "python", "database"), e)
        self.assertNotIn(("duckdb", "javascript", "database"), e)
        # Services go to shared, matched via normalised docker image names.
        self.assertIn(("postgresql", "shared", "database"), e)
        self.assertIn(("docker", "shared", "containers"), e)
        # PEP 503 name normalisation (FastAPI -> fastapi); imports are always read.
        self.assertEqual(self.obs(e[("fastapi", "python", "api")])["use"], "found")
        polars = self.obs(e[("polars", "python", "dataframes")])
        self.assertEqual((polars["confidence"], polars["use"]), ("medium", "found"))  # import-only
        # built_on: Next.js implies React; React is imported too, so detected wins.
        self.assertIn(("nextjs", "javascript", "frontend"), e)
        self.assertEqual(self.obs(e[("react", "javascript", "frontend")])["source"], "detected")
        # Vendored dirs are not scanned.
        self.assertNotIn("bevy", {k[0] for k in e})
        self.assertNotIn("express", {k[0] for k in e})
        # Unmatched dependencies are reported for the agent, not put in the artifact.
        self.assertIn("pypi:some-unknown-lib", self.node(report, "data-notebooks")["unmatched_dependencies"])
        self.assertEqual(self.projects(artifact)["data-notebooks"]["languages"]["python"]["code"], 2)
        self.assertEqual(self.projects(artifact)["atlas-api"]["languages"]["rust"]["files"], 1)  # target/ skipped

    def test_built_on_inference_when_not_detected(self):
        app = self.tmp / "shop"
        write(app, "package.json", '{"dependencies": {"next": "16.0.0"}}')
        artifact, _ = self.run_scan(app)
        react = self.obs(self.entries(artifact)[("react", "javascript", "frontend")])
        self.assertEqual((react["source"], react["confidence"]), ("built_on", "medium"))
        self.assertEqual(react["evidence"], [{"kind": "inferred", "ref": "built_on:nextjs"}])
        self.assertNotIn("use", react)

    def test_git_repo_is_one_project_even_with_many_manifests(self):
        if not HAS_GIT:
            self.skipTest("git not installed")
        repo = self.tmp / "mono"
        write(repo, "packages/a/package.json", '{"dependencies": {"react": "19"}}')
        write(repo, "packages/b/pyproject.toml", '[project]\nname="b"\ndependencies=["django"]\n')
        git_init(repo)
        artifact, _ = self.run_scan(repo)
        self.assertEqual(len(artifact["projects"]), 1)
        self.assertEqual(artifact["repos"][0]["history"], "full")
        techs = {e["technology"] for e in artifact["entries"]}
        self.assertTrue({"react", "django"} <= techs)
        refs = {ev["ref"] for e in artifact["entries"] for o in e["observations"] for ev in o["evidence"]}
        self.assertIn("packages/a/package.json#dependencies.react", refs)

    def test_zip_input_and_anonymise(self):
        src = self.tmp / "src"
        self.py_app(src)
        zpath = self.tmp / "upload.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            for f in src.rglob("*"):
                if f.is_file():
                    z.write(f, f.relative_to(src).as_posix())
        artifact, _ = self.run_scan(zpath, extra=["--anonymise", "--label", "Me"])
        self.assertEqual(artifact["projects"][0], {**artifact["projects"][0], "id": "project-1", "name": "Project 1", "anonymised": True})
        self.assertEqual(artifact["subject"]["label"], "Me")
        self.assertEqual([r["name"] for r in artifact["repos"]], ["Repo 1"])
        self.assertIn("fastapi", {e["technology"] for e in artifact["entries"]})

    def test_zip_names_fingerprints_and_errors(self):
        """R4 P3a: a zip with several top-level entries is named after the zip file, the same zip
        is the same repository on every run, and an unreadable zip is a clean error."""
        zpath = self.tmp / "upload.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            z.writestr("package.json", '{"name":"x","dependencies":{"express":"^4"}}\n')
            z.writestr("index.js", 'const e = require("express");\n')
        first, _ = self.run_scan(zpath)
        second, _ = self.run_scan(zpath)
        self.assertEqual(([p["name"] for p in first["projects"]], [r["name"] for r in first["repos"]]), (["upload"], ["upload"]))
        self.assertEqual(first["repos"][0]["fingerprint"], second["repos"][0]["fingerprint"])
        self.assertIn("express", {e["technology"] for e in first["entries"]})
        one = self.tmp / "one.zip"  # a single top-level folder keeps its own name
        with zipfile.ZipFile(one, "w") as z:
            z.writestr("inner-app/main.py", "x = 1\n")
        artifact, _ = self.run_scan(one)
        self.assertEqual([p["name"] for p in artifact["projects"]], ["inner-app"])
        for name, data in (("bad.zip", b"PK\x03\x04garbage"), ("empty.zip", b""), ("text.zip", b"not a zip")):
            (self.tmp / name).write_bytes(data)
            with self.assertRaises(SystemExit) as ctx:
                self.run_scan(self.tmp / name)
            self.assertIsInstance(ctx.exception.code, str, name)
            self.assertIn("zip", ctx.exception.code)
        write(self.tmp, "notes.txt", "x\n")
        with self.assertRaises(SystemExit) as ctx:  # a plain file that isn't a zip
            self.run_scan(self.tmp / "notes.txt")
        self.assertIn("not a folder", str(ctx.exception.code))

    def test_zip_slip_is_refused(self):
        zpath = self.tmp / "evil.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            z.writestr("../escape.txt", "x")
        with self.assertRaises(SystemExit):
            self.run_scan(zpath)

    def test_manifest_parsers(self):
        d = self.tmp / "m"
        write(d, "go.mod", "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgolang.org/x/text v0.3.0 // indirect\n)\n")
        write(d, "Gemfile", "source 'https://rubygems.org'\ngem 'rails', '~> 8.0'\n")
        write(d, "requirements-dev.txt", "# tools\npytest==8.0  # test\n-e .\nhttps://x/y.whl\n")
        write(d, "Cargo.toml", '[dependencies]\nmy-tokio = { package = "tokio", version = "1" }\n')
        got = {(r, n) for f in ("go.mod", "Gemfile", "requirements-dev.txt", "Cargo.toml")
               for r, n, _ in manifests.parse_manifest(d / f, f)}
        self.assertNotIn(("go", "golang.org/x/text"), got)  # "// indirect" = transitive, skipped
        self.assertTrue({("go", "github.com/gin-gonic/gin"), ("rubygems", "rails"),
                         ("pypi", "pytest"), ("cargo", "tokio")} <= got)
        self.assertEqual(manifests.norm_docker("ghcr.io/org/img:1@sha256:abc"), "org/img")
        self.assertEqual(manifests.norm_docker("bitnami/postgresql:15"), "bitnami/postgresql")
        self.assertEqual(manifests.norm_docker("localhost:5000/app"), "app")

    def test_manifest_from_text_and_declaration_lines(self):
        text = '[project]\nname = "x"\ndependencies = [\n  "fastapi",\n  "polars>=1",\n]\n\n[tool.ruff]\nline-length = 100\n'
        m = manifests.read_manifest(Path("svc/pyproject.toml"), "pyproject.toml", text, exists=lambda p: False)
        self.assertEqual([(d.ref, d.spans) for d in m.deps], [("pyproject.toml#project.dependencies.fastapi", ((4, 4),)),
                                                               ("pyproject.toml#project.dependencies.polars", ((5, 5),))])
        self.assertEqual(manifests.tool_sections(text), [("ruff", 9, 9)])  # the trailing blank line isn't Ruff's
        # A compiled requirements.txt defers to its .in sibling, also when files come from a git revision.
        m = manifests.read_manifest(Path("requirements.txt"), "requirements.txt", "django==5\n",
                                    exists=lambda p: str(p) == "requirements.in")
        self.assertEqual(m.deps, [])

    def test_local_workspace_packages_are_not_unmatched(self):
        repo = self.tmp / "monorepo"
        write(repo, "Cargo.toml", '[workspace]\nmembers = ["engine", "sdk"]\n\n[workspace.dependencies]\n'
                                  'core-engine = { path = "engine" }\nrayon = "1"\n')
        write(repo, "engine/Cargo.toml", '[package]\nname = "core-engine"\n\n[dependencies]\nrayon = { workspace = true }\n')
        write(repo, "sdk/Cargo.toml", '[package]\nname = "core-sdk"\n\n[dependencies]\n'
                                      'core-engine = { workspace = true }\nsibling = { path = "../../sibling" }\nmystery-crate = "1"\n')
        write(repo, "web/package.json", '{"name": "@acme/web", "dependencies": {"@acme/ui": "workspace:*", "left-pad": "1"}}')
        write(repo, "py/pyproject.toml", '[project]\nname = "core-py"\ndependencies = ["core-shared", "local @ file:///x"]\n'
                                         '[tool.uv.sources]\ncore-shared = { workspace = true }\n')
        artifact, report = self.run_scan(repo)
        self.assertEqual(sorted(report["projects"][0]["unmatched_dependencies"]), ["cargo:mystery-crate", "npm:left-pad"])
        self.assertIn("rayon", {e["technology"] for e in artifact["entries"]})

    def test_sibling_project_is_not_unmatched_in_another(self):
        base = self.tmp / "workspace"
        write(base, "shared-lib/pyproject.toml", '[project]\nname = "shared-lib"\n')
        write(base, "app/pyproject.toml", '[project]\nname = "app"\ndependencies = ["shared-lib", "fastapi"]\n')
        _, report = self.run_scan(base)
        for p in report["projects"]:
            self.assertNotIn("pypi:shared-lib", p.get("unmatched_dependencies", []))

    def test_dockerfile_stage_names_are_not_images(self):
        d = self.tmp / "svc"
        write(d, "Dockerfile", "FROM rust:1.90 AS deps\nFROM deps AS build\nFROM --platform=linux/amd64 postgres:16 AS db\nFROM build\n")
        images = [n for r, n, _ in manifests.parse_manifest(d / "Dockerfile", "Dockerfile") if r == "docker"]
        self.assertEqual(images, ["rust", "postgres"])

    def test_utilities_are_hidden_not_unmatched(self):
        app = self.tmp / "tool"
        write(app, "Cargo.toml", '[package]\nname = "tool"\n\n[dependencies]\nserde = "1"\nanyhow = "1"\ntree-sitter-python = "0.23"\nrayon = "1"\n')
        write(app, "package.json", '{"devDependencies": {"@types/node": "26", "typescript": "7"}}')
        artifact, report = self.run_scan(app)
        p = report["projects"][0]
        self.assertEqual(p["unmatched_dependencies"], [])
        self.assertEqual(p["utilities_hidden"], 5)
        self.assertEqual({e["technology"] for e in artifact["entries"]}, {"rayon"})

    def test_compose_skips_self_built_images_and_aliases(self):
        text = (
            "x-img: &img postgres:16\n"
            "services:\n"
            "  api:\n"
            "    build: .\n"
            "    image: acme-api:latest\n"
            "  db:\n"
            "    image: postgres:16\n"
            "  cache:\n"
            "    image: *img\n"
            "  queue:\n"
            "    image: ${QUEUE_IMAGE}\n"
            "volumes:\n"
            "  data:\n"
        )
        self.assertEqual(manifests.compose_images(text), ["postgres:16"])

    def test_sbt_dependencies_and_plugins(self):
        d = self.tmp / "svc"
        write(d, "build.sbt",
              'ThisBuild / scalaVersion := "3.8.3"\n'
              'libraryDependencies ++= Seq(\n'
              '  "org.http4s" %% "http4s-ember-server" % V.http4s,\n'
              '  "org.typelevel" %%% "cats-effect" % "3.6.0",\n'
              '  "org.postgresql" % "postgresql" % "42.7.4",\n'
              '  "org.scalameta" %% "munit" % "1.0.0" % Test\n'
              ')\n')
        write(d, "project/plugins.sbt", 'addSbtPlugin("org.scalameta" % "sbt-scalafmt" % "2.5.4")\n')
        deps = {n for f in ("build.sbt", "project/plugins.sbt") for r, n, _ in manifests.parse_manifest(d / f, f) if r == "maven"}
        self.assertEqual(deps, {"org.http4s:http4s-ember-server", "org.typelevel:cats-effect",
                                "org.postgresql:postgresql", "org.scalameta:munit", "org.scalameta:sbt-scalafmt"})
        artifact, _ = self.run_scan(d)
        e = self.entries(artifact)
        self.assertIn(("http4s", "jvm", "api"), e)  # matched through the glob org.http4s:http4s-*
        self.assertIn(("cats-effect", "jvm", "concurrency"), e)
        self.assertIn(("postgresql", "shared", "database"), e)
        self.assertIn(("scalafmt", "jvm", "code-quality"), e)
        self.assertEqual(self.obs(e[("http4s", "jvm", "api")])["use"], "not_checked")  # no jvm import mapping

    def test_imports_are_always_read(self):
        app = self.tmp / "scripts"
        write(app, "requirements.txt", "fastapi\n")
        write(app, "etl.py", "import polars as pl\n")
        artifact, _ = self.run_scan(app)
        e = self.entries(artifact)
        polars = self.obs(e[("polars", "python", "dataframes")])
        self.assertEqual(polars["evidence"], [{"kind": "import", "ref": "etl.py"}])
        self.assertEqual(self.obs(e[("fastapi", "python", "api")])["use"], "not_found")  # declared, never imported

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_git_ignored_folders_are_not_scanned(self):
        repo = self.tmp / "research"
        write(repo, ".gitignore", "data/\n")
        write(repo, "pyproject.toml", '[project]\nname = "research"\ndependencies = ["numpy"]\n')
        write(repo, "data/vendored/package.json", '{"dependencies": {"express": "4"}}')  # ignored: never read
        git_init(repo)
        write(repo, "new/Cargo.toml", '[package]\nname = "new"\n\n[dependencies]\nrayon = "1"\n')  # untracked, not ignored
        artifact, report = self.run_scan(repo)
        techs = {e["technology"] for e in artifact["entries"]}
        self.assertIn("numpy", techs)
        self.assertIn("rayon", techs)
        self.assertNotIn("express", techs)
        self.assertEqual(report["repos"][0]["file_listing"], "git")

    # ---------------------------------------------------------------- one entry per ecosystem used

    def test_one_use_fills_only_its_own_ecosystem(self):
        app = self.tmp / "notes-search"
        write(app, "pyproject.toml", '[project]\nname = "notes"\ndependencies = ["lancedb"]\n')
        artifact, _ = self.run_scan(app)
        rows = {(e["technology"], e["ecosystem"]) for e in artifact["entries"] if e["technology"] == "lancedb"}
        self.assertEqual(rows, {("lancedb", "python")})  # LanceDB also lists rust and javascript: not filled

    def test_each_ecosystem_entry_carries_only_its_own_evidence(self):
        app = self.tmp / "notes-search"
        write(app, "pyproject.toml", '[project]\nname = "notes"\ndependencies = ["lancedb"]\n')
        write(app, "web/db.ts", 'import { connect } from "@lancedb/lancedb";\n')
        artifact, _ = self.run_scan(app)
        e = self.entries(artifact)
        py = self.obs(e[("lancedb", "python", "vector-search")])
        js = self.obs(e[("lancedb", "javascript", "vector-search")])
        self.assertEqual([ev["ref"] for ev in py["evidence"]], ["pyproject.toml#project.dependencies.lancedb"])
        self.assertEqual(py["confidence"], "high")
        self.assertEqual([(ev["kind"], ev["ref"]) for ev in js["evidence"]], [("import", "web/db.ts")])
        self.assertEqual(js["confidence"], "medium")  # import-only, not lifted by the Python manifest
        self.assertNotIn(("lancedb", "rust", "vector-search"), e)

    def test_import_names_belong_to_one_ecosystem(self):
        app = self.tmp / "etl"
        write(app, "dates.py", "import arrow\n")  # the arrow datetime library, not Apache Arrow
        artifact, _ = self.run_scan(app)
        self.assertNotIn("apache-arrow", {e["technology"] for e in artifact["entries"]})
        write(app, "tables.py", "import pyarrow as pa\n")
        write(app, "native/src/lib.rs", "use arrow::array::Int32Array;\n")
        artifact, _ = self.run_scan(app)
        rows = {e["ecosystem"] for e in artifact["entries"] if e["technology"] == "apache-arrow"}
        self.assertEqual(rows, {"python", "rust"})

    def test_file_evidence_uses_the_files_language_or_is_left_for_review(self):
        app = self.tmp / "ui-tests"
        write(app, "playwright.config.ts", "export default {}\n")
        write(app, "schema.proto", 'syntax = "proto3";\n')
        artifact, report = self.run_scan(app)
        rows = {(e["technology"], e["ecosystem"]) for e in artifact["entries"]}
        self.assertIn(("playwright", "javascript"), rows)  # a TypeScript config file
        self.assertNotIn("protobuf", {t for t, _ in rows})  # .proto has no language ecosystem: not guessed
        unplaced = report["projects"][0]["unplaced"]
        self.assertEqual([(u["technology"], u["ref"]) for u in unplaced], [("protobuf", "schema.proto")])

    def test_registry_outside_the_technologys_ecosystems(self):
        app = self.tmp / "lint"
        write(app, "package.json", '{"devDependencies": {"pyright": "1"}}')
        artifact, _ = self.run_scan(app)
        self.assertEqual({(e["technology"], e["ecosystem"]) for e in artifact["entries"]}, {("pyright", "python")})

    def test_built_on_is_not_placed_in_a_guessed_ecosystem(self):
        app = self.tmp / "infra"
        write(app, "main.tf", 'resource "null_resource" "x" {}\n')
        artifact, _ = self.run_scan(app)
        techs = {(e["technology"], e["ecosystem"]) for e in artifact["entries"]}
        self.assertIn(("terraform", "shared"), techs)
        self.assertNotIn("hcl", {t for t, _ in techs})  # HCL lists go/rust/python: none follows from shared

    # ---------------------------------------------------------------- direct dependencies only

    def test_lock_tool_transitive_pins_are_skipped(self):
        app = self.tmp / "api"
        write(app, "requirements.txt",
              "#\n# This file is autogenerated by pip-compile with Python 3.12\n#    pip-compile requirements-src.in\n#\n"
              "anyio==4.6.0\n    # via starlette\n"
              "fastapi==0.115.0\n    # via -r requirements-src.in\n"
              "starlette==0.38.6\n    # via\n    #   fastapi\n"
              "uvicorn==0.30.0  # via -r requirements-src.in\n"
              "pydantic==2.9.0 \\\n    --hash=sha256:00\n    # via\n    #   api (pyproject.toml)\n    #   fastapi\n")
        m = manifests.read_manifest(app / "requirements.txt", "requirements.txt")
        self.assertEqual({d.package for d in m.deps}, {"fastapi", "uvicorn", "pydantic"})
        self.assertEqual(m.transitive, 2)
        self.assertFalse(m.frozen)
        artifact, report = self.run_scan(app)
        e = self.entries(artifact)
        self.assertEqual(self.obs(e[("fastapi", "python", "api")])["source"], "detected")
        self.assertEqual(self.obs(e[("starlette", "python", "api")])["source"], "built_on")  # only via FastAPI
        self.assertEqual(report["projects"][0]["transitive_skipped"], 2)

    def test_compiled_requirements_defer_to_their_in_file(self):
        app = self.tmp / "site"
        write(app, "requirements.in", "django\n")
        write(app, "requirements.txt", "asgiref==3.8.1\n    # via django\ndjango==5.1\n    # via -r requirements.in\n")
        self.assertEqual(manifests.parse_manifest(app / "requirements.txt", "requirements.txt"), [])
        artifact, _ = self.run_scan(app)
        django = self.obs(self.entries(artifact)[("django", "python", "backend")])
        self.assertEqual([ev["ref"] for ev in django["evidence"]], ["requirements.in#django"])

    def test_frozen_requirements_count_only_imported_pins(self):
        app = self.tmp / "service"
        write(app, "requirements.txt", "anyio==4.6.0\nfastapi==0.115.0\nnumpy==2.1.0\nsome-internal-lib==1.0\nuvicorn==0.30.0\n")
        write(app, "app/main.py", "from fastapi import FastAPI\n")
        artifact, report = self.run_scan(app)
        techs = {e["technology"] for e in artifact["entries"] if e["observations"][0]["source"] == "detected"}
        self.assertEqual(techs, {"fastapi"})
        p = report["projects"][0]
        self.assertEqual(sorted(u["technology"] for u in p["unconfirmed_pins"]), ["numpy", "uvicorn"])
        self.assertEqual(p["unmatched_dependencies"], [])  # unimported unknown pins are noise, not candidates
        self.assertEqual(p["frozen_pins_not_imported"], 2)

    def test_maven_and_gradle_constraints_are_not_dependencies(self):
        d = self.tmp / "jvm"
        write(d, "pom.xml",
              "<project><dependencyManagement><dependencies><dependency><groupId>org.example</groupId>"
              "<artifactId>platform-bom</artifactId><type>pom</type></dependency></dependencies></dependencyManagement>"
              "<dependencies><dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId></dependency></dependencies>"
              "<build><plugins><plugin><artifactId>some-maven-plugin</artifactId><dependencies><dependency>"
              "<groupId>org.ow2.asm</groupId><artifactId>asm</artifactId></dependency></dependencies></plugin></plugins></build></project>")
        write(d, "build.gradle.kts",
              'dependencies {\n  implementation(platform("org.example:platform-bom:1.0"))\n'
              '  implementation(enforcedPlatform("org.example:other-bom:1.0"))\n  implementation("com.example:http-client:4.12.0")\n}\n')
        pom = {n for _, n, _ in manifests.parse_manifest(d / "pom.xml", "pom.xml")}
        gradle = {n for _, n, _ in manifests.parse_manifest(d / "build.gradle.kts", "build.gradle.kts")}
        self.assertEqual(pom, {"org.postgresql:postgresql"})
        self.assertEqual(gradle, {"com.example:http-client"})


class TreeTest(ScanTestBase):
    """The project tree: given folders are the tops, kept in their place."""

    def tree_of(self, artifact):
        return [(p["name"], p.get("parent"), p.get("repo")) for p in artifact["projects"]]

    def test_nested_and_repeated_folders(self):
        base = self.tmp / "code"
        write(base, "atlas-api/Cargo.toml", '[package]\nname = "atlas"\n[dependencies]\naxum = "0.8"\n')
        write(base, "atlas-api/src/main.rs", "use axum::Router;\nfn main() {}\n")
        artifact, report = self.run_scan(base, base / "atlas-api", base)
        self.assertEqual(self.tree_of(artifact), [("code", None, None), ("atlas-api", "code", "repo-1")])
        self.assertEqual(len(artifact["repos"]), 1)
        self.assertTrue(any("more than once" in n for n in report["notes"]))
        self.assertEqual(self.projects(artifact)["atlas-api"]["languages"]["rust"]["files"], 1)  # read once

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_nested_given_folder_keeps_its_place(self):
        code = self.tmp / "code"
        app = code / "atlas-api"
        write(app, "Cargo.toml", '[package]\nname = "atlas"\n[dependencies]\naxum = "0.8"\n')
        write(app, "src/main.rs", "use axum::Router;\nfn main() {}\n")
        write(app, "dashboard/package.json", '{"dependencies": {"three": "0.170"}}')
        write(app, "dashboard/src/scene.ts", 'import * as THREE from "three";\nexport const s = new THREE.Scene();\n')
        git_init(app)
        artifact, _ = self.run_scan(code, app / "dashboard")
        self.assertEqual(self.tree_of(artifact), [("code", None, None), ("atlas-api", "code", "repo-1"),
                                                  ("dashboard", "atlas-api", "repo-1")])
        p = self.projects(artifact)
        self.assertEqual(set(p["atlas-api"]["languages"]), {"rust"})  # each file in its deepest node
        self.assertEqual(set(p["dashboard"]["languages"]), {"typescript"})
        three = self.obs(self.entries(artifact)[("threejs", "javascript", "graphics")])
        self.assertEqual(three["project"], "dashboard")
        self.assertIn({"kind": "import", "ref": "src/scene.ts"}, three["evidence"])  # relative to the node

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_two_given_sub_folders_of_one_repo_stay_two_nodes(self):
        shop = self.tmp / "shop"
        write(shop, "api/pyproject.toml", '[project]\nname = "api"\ndependencies = ["fastapi"]\n')
        write(shop, "api/app/main.py", "from fastapi import FastAPI\n")
        write(shop, "web/package.json", '{"dependencies": {"next": "16"}}')
        write(shop, "web/app/page.tsx", "export default function Page() { return null }\n")
        write(shop, "other/x.py", "print(1)\n")  # not selected: not read
        git_init(shop)
        artifact, report = self.run_scan(shop / "api", shop / "web")
        # D7: names never come from a folder above a given folder ("shop" is above both).
        self.assertEqual(self.tree_of(artifact), [("api", None, "repo-1"), ("web", None, "repo-1")])
        self.assertEqual([p["id"] for p in artifact["projects"]], ["api", "web"])
        self.assertEqual(len(artifact["repos"]), 1)
        self.assertEqual(report["repos"][0]["selected"], ["api", "web"])
        self.assertEqual(artifact["repos"][0]["name"], "api + web")  # the given folders it covers, never "shop"
        self.assertNotIn("shop", json.dumps(artifact))
        self.assertEqual(self.projects(artifact)["api"]["languages"]["python"]["files"], 1)
        fastapi = self.obs(self.entries(artifact)[("fastapi", "python", "api")])
        self.assertEqual((fastapi["project"], fastapi["evidence"][0]["ref"]), ("api", "pyproject.toml#project.dependencies.fastapi"))
        # One given sub-folder: its own name. Anonymised: the neutral node names, joined.
        artifact, _ = self.run_scan(shop / "web")
        self.assertEqual([r["name"] for r in artifact["repos"]], ["web"])
        artifact, _ = self.run_scan(shop / "api", shop / "web", extra=["--anonymise"])
        self.assertEqual([r["name"] for r in artifact["repos"]], ["Project 1 + Project 2"])
        self.assertNotIn("shop", json.dumps(artifact))
        # A given folder nested in another given folder of the repo isn't listed twice.
        artifact, _ = self.run_scan(shop / "api", shop / "api" / "app", shop / "web")
        self.assertEqual([r["name"] for r in artifact["repos"]], ["api + web"])

    def test_siblings_given_alone_stay_separate_tops(self):
        a, b = self.tmp / "ws" / "alpha", self.tmp / "ws" / "beta"
        write(a, "pyproject.toml", '[project]\nname = "alpha"\n')
        write(b, "package.json", '{"name": "beta"}')
        artifact, _ = self.run_scan(b, a)
        self.assertEqual(self.tree_of(artifact), [("beta", None, "repo-1"), ("alpha", None, "repo-2")])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_nested_repo_is_a_child_node(self):
        outer = self.tmp / "outer"
        write(outer, "main.py", "import os\n")
        write(outer, "libs/inner/lib.py", "x = 1\ny = 2\n")
        git_init(outer / "libs" / "inner")
        write(outer, ".gitignore", "")
        git(outer, "init", "-q")
        artifact, _ = self.run_scan(outer)
        self.assertEqual(self.tree_of(artifact), [("outer", None, "repo-1"), ("inner", "outer", "repo-2")])
        p = self.projects(artifact)
        self.assertEqual(p["outer"]["languages"]["python"]["code"], 1)  # inner's files aren't outer's
        self.assertEqual(p["inner"]["languages"]["python"]["code"], 2)

    def test_intermediate_folders_become_group_nodes(self):
        code = self.tmp / "code"
        write(code, "work/client/api/pyproject.toml", '[project]\nname = "api"\n')
        write(code, "oss/lib/Cargo.toml", '[package]\nname = "lib"\n')
        artifact, report = self.run_scan(code)
        self.assertEqual(self.tree_of(artifact), [
            ("code", None, None), ("oss", "code", None), ("lib", "oss", "repo-1"),
            ("work", "code", None), ("client", "work", None), ("api", "client", "repo-2"),
        ])
        self.assertTrue(self.node(report, "work").get("group"))

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_same_repository_cloned_twice_is_read_once(self):
        app = self.tmp / "a" / "atlas-api"
        write(app, "Cargo.toml", '[package]\nname = "atlas"\n[dependencies]\naxum = "0.8"\n')
        git_init(app)
        clone = self.tmp / "b" / "atlas-copy"
        subprocess.run(["git", "clone", "-q", str(app), str(clone)], check=True, capture_output=True)
        artifact, report = self.run_scan(self.tmp / "a", self.tmp / "b")
        self.assertEqual(len(artifact["repos"]), 1)
        self.assertEqual(artifact["repos"][0]["fingerprint"]["kind"], "git-root-commit")
        self.assertEqual(len(report["repos"][0]["duplicates"]), 1)
        self.assertEqual([p["name"] for p in artifact["projects"]], ["a", "atlas-api"])  # the copy's folder is dropped
        # D56 (was: an explicitly given checkout wins): equal HEADs go by canonical path.
        artifact, report = self.run_scan(self.tmp / "a", clone)
        self.assertEqual(report["repos"][0]["path"], str(app.resolve()))
        artifact, report = self.run_scan(clone, self.tmp / "a")
        self.assertEqual(report["repos"][0]["path"], str(app.resolve()))

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_given_folders_in_two_clones_keep_their_nodes(self):
        """#7: clone-a/api and clone-b/web at the same revision: both nodes, read from one checkout."""
        origin = self.tmp / "origin"
        write(origin, "api/main.py", "x = 1\ny = 2\n")
        write(origin, "web/app.ts", "export const z = 1;\n")
        git_init(origin)
        a, b = self.tmp / "clone-a", self.tmp / "clone-b"
        for c in (a, b):
            subprocess.run(["git", "clone", "-q", str(origin), str(c)], check=True, capture_output=True)
        write(b, "extra/x.py", "z = 1\n")  # only in clone-b's working tree
        artifact, report = self.run_scan(a / "api", b / "web", b / "extra")
        self.assertEqual(self.tree_of(artifact), [("api", None, "repo-1"), ("web", None, "repo-1")])
        self.assertEqual([r["name"] for r in artifact["repos"]], ["api + web"])  # neither clone's folder
        p = self.projects(artifact)
        self.assertEqual(p["api"]["languages"]["python"]["code"], 2)
        self.assertEqual(p["web"]["languages"]["typescript"]["code"], 1)
        self.assertEqual(report["repos"][0]["path"], str(a.resolve()))
        self.assertTrue(any("extra" in n and "left out" in n for n in report["notes"]))

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_shallow_clone_history(self):
        app = self.tmp / "src" / "atlas-api"
        write(app, "a.py", "x = 1\n")
        git_init(app)
        write(app, "b.py", "y = 2\n")
        git(app, "add", "-A")
        git(app, "commit", "-q", "-m", "two")
        clone = self.tmp / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{app}", str(clone)], check=True, capture_output=True)
        artifact, _ = self.run_scan(clone)
        self.assertEqual(artifact["repos"][0]["history"], "shallow")
        # Only the commit the clone kept is counted (renderers show it as "≥ 1").
        self.assertEqual(artifact["commits"], [{"repo": "repo-1", "projects": ["shallow"], "commits": 1, "merges": 0}])

    def test_tree_model_for_history(self):
        code = self.tmp / "code"
        write(code, "svc/pyproject.toml", '[project]\nname = "svc"\n')
        write(code, "svc/api/main.py", "x = 1\n")
        tree = inventory.build_tree([code.resolve(), (code / "svc" / "api").resolve()], set())
        self.assertEqual([n.id for n in tree.nodes], ["code", "svc", "api"])
        self.assertEqual(tree.node_of_path("repo-1", "api/main.py"), "api")
        self.assertEqual(tree.node_of_path("repo-1", "pyproject.toml"), "svc")
        self.assertEqual(tree.subtree("code"), ["code", "svc", "api"])
        self.assertEqual(tree.node_relative("api", "api/main.py"), "main.py")


class UseTest(ScanTestBase):
    """The actual-use check and the evidence kinds behind it."""

    def test_mixed_evidence_across_repos(self):
        code = self.tmp / "code"
        write(code, "r1/package.json", '{"dependencies": {"pg": "8"}}')
        write(code, "r1/src/db.js", 'import pg from "pg";\n')
        write(code, "r2/package.json", '{"dependencies": {"pg": "8"}}')
        write(code, "r2/src/index.js", "console.log(1);\n")
        write(code, "r3/pom.xml", "<project><dependencies><dependency><groupId>org.postgresql</groupId>"
                                  "<artifactId>postgresql</artifactId></dependency></dependencies></project>")
        artifact, report = self.run_scan(code)
        entry = self.entries(artifact)[("postgresql", "shared", "database")]
        self.assertEqual([(o["project"], o["use"]) for o in entry["observations"]],
                         [("r1", "found"), ("r2", "not_found"), ("r3", "not_checked")])
        self.assertIn({"kind": "import", "ref": "src/db.js"}, self.obs(entry, "r1")["evidence"])
        reasons = {n["name"]: n["use"][0]["reason"] for n in report["projects"] if n.get("use")}
        self.assertIn("maven", reasons["r3"])
        self.assertIn("no import, command or config", reasons["r2"])

    def test_command_and_config_evidence(self):
        app = self.tmp / "web"
        write(app, "package.json", '{\n  "scripts": {\n    "lint": "eslint . && tsc --noEmit"\n  },\n'
                                   '  "devDependencies": {"eslint": "9", "vitest": "4", "prettier": "3"}\n}\n')
        write(app, ".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - run: |\n          npm ci\n"
                                               "          CI=true npx vitest run\n")
        write(app, "tools/pyproject.toml", '[project]\nname = "tools"\n[dependency-groups]\ndev = ["ruff"]\n'
                                           '[tool.ruff]\nline-length = 100\n')
        artifact, report = self.run_scan(app)
        e = self.entries(artifact)
        eslint = self.obs(e[("eslint", "javascript", "code-quality")])
        self.assertEqual(eslint["use"], "found")
        self.assertIn({"kind": "command", "ref": "package.json#scripts.lint"}, eslint["evidence"])
        vitest = self.obs(e[("vitest", "javascript", "testing")])  # only CI runs it: no LoC, still evidence
        self.assertEqual(vitest["use"], "found")
        self.assertIn({"kind": "command", "ref": ".github/workflows/ci.yml#run"}, vitest["evidence"])
        ruff = self.obs(e[("ruff", "python", "code-quality")])
        self.assertEqual(ruff["use"], "found")
        self.assertIn({"kind": "config", "ref": "tools/pyproject.toml#tool.ruff"}, ruff["evidence"])
        prettier = self.obs(e[("prettier", "javascript", "code-quality")])
        self.assertEqual(prettier["use"], "not_found")
        self.assertNotIn("yaml", self.projects(artifact)["web"].get("languages", {}))

    def test_pypi_module_guess_is_not_checked(self):
        app = self.tmp / "db"
        write(app, "pyproject.toml", '[project]\nname = "db"\ndependencies = ["asyncpg"]\n')
        write(app, "main.py", "print(1)\n")
        artifact, report = self.run_scan(app)
        pg = self.obs(self.entries(artifact)[("postgresql", "shared", "database")])
        self.assertEqual(pg["use"], "not_checked")
        self.assertIn("guess", report["projects"][0]["use"][0]["reason"])

    def test_found_observation_keeps_a_use_signal_after_capping(self):
        app = self.tmp / "svc"
        write(app, "pyproject.toml", '[project]\nname = "svc"\ndependencies = ["fastapi"]\n'
                                     '[dependency-groups]\na = ["fastapi"]\nb = ["fastapi"]\nc = ["fastapi"]\nd = ["fastapi"]\ne = ["fastapi"]\n')
        write(app, "zz/main.py", "from fastapi import FastAPI\n")
        artifact, _ = self.run_scan(app)
        o = self.obs(self.entries(artifact)[("fastapi", "python", "api")])
        self.assertEqual(o["use"], "found")
        self.assertEqual(len(o["evidence"]), 5)
        self.assertEqual(o["evidence"][-1], {"kind": "import", "ref": "zz/main.py"})

    def test_capped_file_is_skipped_and_blocks_a_conclusion(self):
        app = self.tmp / "big"
        write(app, "pyproject.toml", '[project]\nname = "big"\ndependencies = ["fastapi"]\n')
        write(app, "small.py", "x = 1\n")
        write(app, "huge.py", "x = 1\n" * 200_000)  # 1.2 MB: over the size cap
        artifact, report = self.run_scan(app)
        node = self.projects(artifact)["big"]
        self.assertEqual(node["skipped_files"], 1)
        self.assertEqual(node["languages"]["python"]["files"], 1)
        self.assertEqual(report["projects"][0]["skipped"], [{"path": "huge.py", "reason": "over_size_cap"}])
        self.assertEqual(self.obs(self.entries(artifact)[("fastapi", "python", "api")])["use"], "not_checked")

    def test_file_cap_counts_as_skipped(self):
        app = self.tmp / "many"
        for name in ("a.py", "b.py", "c.py", "d.py"):
            write(app, name, "x = 1\n")
        old, scan.MAX_FILES_PER_REPO = scan.MAX_FILES_PER_REPO, 2
        try:
            artifact, report = self.run_scan(app)
        finally:
            scan.MAX_FILES_PER_REPO = old
        node = self.projects(artifact)["many"]
        self.assertEqual((node["languages"]["python"]["files"], node["skipped_files"]), (2, 2))
        self.assertEqual({s["reason"] for s in report["projects"][0]["skipped"]}, {"file_cap"})
        self.assertTrue(report["repos"][0]["truncated"])

    def test_loc_exclusions(self):
        app = self.tmp / "site"
        write(app, "package.json", '{"name": "site"}')
        write(app, "src/app.js", "const a = 1;\n// c\n\n")
        write(app, "src/app.min.js", "var a=1;\n")
        write(app, "src/gen.js", "// Code generated by a tool. DO NOT EDIT.\nvar x = 1;\n")
        write(app, "src/bundle.js", "var a=1;" * 40 + "\n")
        write(app, "docs/example.js", "const d = 1;\n")
        write(app, "README.md", "# Site\n")
        artifact, report = self.run_scan(app)
        self.assertEqual(self.projects(artifact)["site"]["languages"],
                         {"javascript": {"files": 1, "code": 1, "comment": 1, "blank": 1}})
        excluded = report["projects"][0]["loc_excluded"]
        self.assertEqual(excluded.get("vendor_file"), 1)
        self.assertEqual(excluded.get("generated"), 1)
        self.assertEqual(excluded.get("minified"), 1)
        self.assertEqual(excluded.get("documentation"), 1)

    def test_commands_in_command_position(self):
        self.assertEqual(usage.commands_in("npx tsc -p . && uv run pytest -q"), ["npx", "tsc", "uv", "pytest"])
        self.assertEqual(usage.commands_in("echo tsc; python -m mypy src | tee out"), ["echo", "python", "mypy", "tee"])
        self.assertEqual(usage.commands_in("NODE_ENV=production ./node_modules/.bin/next build"), ["next"])
        self.assertEqual(usage.commands_in("pnpm exec vitest run $(poetry run black --version)"),
                         ["pnpm", "vitest", "poetry", "black"])

    def test_imports_count_only_in_executable_code(self):
        """#4: commented-out imports and docstring examples aren't imports."""
        app = self.tmp / "site"
        write(app, "package.json", '{"dependencies": {"react": "19"}}')
        write(app, "src/app.js", '// import React from "react";\n/* import { useState } from "react";\n*/\n'
                                 'const url = "http://x"; // import "react"\nconsole.log(url);\n')
        write(app, "tools/doc.py", '"""Usage:\n\n>>> from fastapi import FastAPI\n    from fastapi import FastAPI\n"""\n'
                                   'import os  # import fastapi\n')
        artifact, _ = self.run_scan(app)
        e = self.entries(artifact)
        self.assertEqual(self.obs(e[("react", "javascript", "frontend")])["use"], "not_found")
        self.assertNotIn("fastapi", {k[0] for k in e})
        self.assertNotIn("starlette", {k[0] for k in e})
        # Masking keeps line numbers: the import on line 3 is still line 3.
        tax = Taxonomy(json.loads(TAXONOMY.read_text(encoding="utf-8")))
        syntax = scan.loc.Syntaxes(tax.languages).get("javascript")
        self.assertEqual(usage.module_imports("javascript", '/* a\nimport b from "vue" */\nimport c from "vue";\n', syntax),
                         [("vue", 3), ("vue", 3)])

    def test_notebook_imports(self):
        """#6: notebook code cells are read under the kernel language; an unreadable notebook
        leaves a declared package not_checked, not not_found."""
        app = self.tmp / "nb"
        cell = {"cell_type": "code", "metadata": {}, "outputs": [], "execution_count": None,
                "source": ["# setup\n", "from fastapi import FastAPI\n"]}
        nb = {"cells": [cell], "metadata": {"kernelspec": {"language": "python"}}, "nbformat": 4, "nbformat_minor": 5}
        write(app, "pyproject.toml", '[project]\nname = "nb"\ndependencies = ["fastapi"]\n')
        write(app, "explore.ipynb", json.dumps(nb, indent=1) + "\n")
        artifact, _ = self.run_scan(app)
        fastapi = self.obs(self.entries(artifact)[("fastapi", "python", "api")])
        self.assertEqual(fastapi["use"], "found")
        self.assertIn({"kind": "import", "ref": "explore.ipynb"}, fastapi["evidence"])
        write(app, "explore.ipynb", "{not json")
        artifact, report = self.run_scan(app)
        self.assertEqual(self.obs(self.entries(artifact)[("fastapi", "python", "api")])["use"], "not_checked")
        self.assertIn("notebook", report["projects"][0]["use"][0]["reason"])

    def test_unresolved_language_is_skipped_not_guessed(self):
        """A file of an extension several languages claim, not settled by its content, isn't
        counted under a guessed language: it is a skipped file (a lower bound)."""
        app = self.tmp / "mixed"
        write(app, "src/main.rs", "fn main() {}\n")  # .rs: Rust or RenderScript; content settles it
        write(app, "src/notes.rs", "zzz\n")  # nothing settles it
        artifact, report = self.run_scan(app)
        node = self.projects(artifact)["mixed"]
        self.assertEqual((node["languages"]["rust"]["files"], node["skipped_files"]), (1, 1))
        self.assertEqual(report["projects"][0]["unresolved_language_files"], 1)
        self.assertEqual(report["projects"][0]["skipped"], [{"path": "src/notes.rs", "reason": "unresolved_language"}])

    def test_declaration_locations_come_from_parsing(self):
        """#2 and #5 at the parser level: each declaration's own lines, or none when not pinned."""
        pj = '{\n  "description": "an Express app",\n  "dependencies": {\n    "express": "4"\n  }\n}\n'
        self.assertEqual(manifests.declarations(Path("package.json"), "package.json", pj)[0].spans, ((4, 4),))
        cargo = ('[package]\nname = "a"\n[dependencies]\nserde = "1"\n[target.\'cfg(unix)\'.dependencies]\nnix = "0.1"\n'
                 '[dependencies.rand]\nversion = "0.8"\n\n')
        self.assertEqual({d.package: d.spans for d in manifests.declarations(Path("Cargo.toml"), "Cargo.toml", cargo)},
                         {"serde": ((4, 4),), "nix": ((6, 6),), "rand": ((7, 7),)})  # the name token: the header
        py = ('[project]\nname = "x"\ndependencies = [\n  "fastapi",  # web\n  "[not a header]",\n]\n'
              '[tool.ruff]\nx = 1\n[project.optional-dependencies]\ndev = ["pytest"]\n[tool.ruff.lint]\nselect = []\n'
              '[tool]\nblack.line-length = 1\n')
        deps = manifests.declarations(Path("pyproject.toml"), "pyproject.toml", py)
        self.assertEqual([(d.package, d.spans) for d in deps], [("fastapi", ((4, 4),)), ("pytest", ((10, 10),))])
        self.assertEqual(manifests.tool_sections(py), [("black", 14, 14), ("ruff", 8, 8), ("ruff", 12, 12)])
        df = "\n\nFROM rust:1 AS build\nFROM debian\n"
        self.assertEqual([(d.package, d.spans) for d in manifests.declarations(Path("Dockerfile"), "Dockerfile", df)],
                         [("rust", ((3, 3),)), ("debian", ((4, 4),))])

    def test_import_lines_are_the_specifier_lines(self):
        """R2 #1: multi-line JS/TS forms, Python from-imports and Go blocks use the specifier's line."""
        tax = Taxonomy(json.loads(TAXONOMY.read_text(encoding="utf-8")))
        syn = scan.loc.Syntaxes(tax.languages)
        js = 'const a = require(\n  "express"\n);\nimport {\n  b,\n} from\n  "react";\nconst c = await import(\n  "vue");\n'
        self.assertEqual(usage.module_imports("javascript", js, syn.get("javascript")),
                         [("express", 2), ("express", 2), ("react", 7), ("react", 7), ("vue", 9), ("vue", 9)])
        py = "from fastapi import (\n    FastAPI,\n)\nimport os, polars.io as pl\n"
        self.assertEqual(usage.module_imports("python", py, syn.get("python")),
                         [("fastapi", 1), ("fastapi", 1), ("os", 4), ("os", 4), ("polars.io", 4), ("polars", 4)])
        go = 'import (\n\t"fmt"\n\tgin "github.com/gin-gonic/gin"\n)\nimport "os"\n'
        self.assertEqual(usage.module_imports("go", go, syn.get("go")),
                         [("fmt", 2), ("github.com/gin-gonic/gin", 3), ("os", 5)])

    def test_import_text_inside_a_string_is_not_an_import(self):
        """R2 #2: the import keyword must be executable syntax, not part of a string literal."""
        app = self.tmp / "site"
        write(app, "package.json", '{"dependencies": {"react": "19"}}')
        write(app, "src/doc.js", "const s = \"import React from 'react'\";\nconst t = `require('react')`;\n")
        artifact, _ = self.run_scan(app)
        self.assertEqual(self.obs(self.entries(artifact)[("react", "javascript", "frontend")])["use"], "not_found")

    def test_quoted_separator_does_not_start_a_command(self):
        """R2 #5: `echo "Example; astro build"` runs echo only."""
        app = self.tmp / "docs-site"
        write(app, "package.json", '{\n  "scripts": {"help": "echo \\"Example; astro build\\""},\n'
                                   '  "devDependencies": {"astro": "5"}\n}\n')
        write(app, "Makefile", "help:\n\t@echo 'Run: npm i && astro dev'\n")
        artifact, _ = self.run_scan(app)
        astro = self.obs(self.entries(artifact)[("astro", "javascript", "static-sites")])
        self.assertEqual((astro["use"], [e["kind"] for e in astro["evidence"]]), ("not_found", ["package"]))
        self.assertEqual(usage.commands_in('echo "a; tsc" && vitest run'), ["echo", "vitest"])
        self.assertEqual(usage.commands_in("echo 'x | y' ; ruff check \\; done"), ["echo", "ruff"])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_gitattributes_language_also_drives_imports(self):
        """R2 #7: one language per file: a .src marked Python counts as Python and its imports count."""
        app = self.tmp / "svc"
        write(app, ".gitattributes", "*.src linguist-language=Python\n")
        write(app, "pyproject.toml", '[project]\nname = "svc"\ndependencies = ["fastapi"]\n')
        write(app, "app.src", "from fastapi import FastAPI\napp = FastAPI()\n")
        git_init(app)
        artifact, _ = self.run_scan(app)
        self.assertEqual(self.projects(artifact)["svc"]["languages"]["python"]["code"], 2)
        fastapi = self.obs(self.entries(artifact)[("fastapi", "python", "api")])
        self.assertEqual(fastapi["use"], "found")
        self.assertIn({"kind": "import", "ref": "app.src"}, fastapi["evidence"])

    def test_qt_translation_catalogue_is_not_typescript(self):
        """R2 #8: a .ts file Linguist's content rule calls Qt XML isn't counted; TypeScript still is."""
        app = self.tmp / "ui"
        write(app, "package.json", '{"name": "ui"}')
        write(app, "i18n/app_de.ts", '<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n<TS version="2.1" language="de">\n</TS>\n')
        write(app, "src/main.ts", "export const x: number = 1;\n")
        artifact, report = self.run_scan(app)
        node = self.projects(artifact)["ui"]
        self.assertEqual(node["languages"], {"typescript": {"files": 1, "code": 1, "comment": 0, "blank": 0}})
        self.assertNotIn("skipped_files", node)
        self.assertEqual(report["projects"][0]["loc_excluded"].get("other_format"), 1)

    def test_malformed_notebook_is_unreadable_and_the_scan_continues(self):
        """R2 #10: a cell source of [null] is reported, not a crash."""
        app = self.tmp / "nb"
        bad = {"cells": [{"cell_type": "code", "metadata": {}, "outputs": [], "source": [None]}],
               "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
        write(app, "bad.ipynb", json.dumps(bad))
        write(app, "pyproject.toml", '[project]\nname = "nb"\ndependencies = ["fastapi"]\n')
        write(app, "app.py", "x = 1\n")
        artifact, report = self.run_scan(app)
        node = self.projects(artifact)["nb"]
        self.assertEqual((node["languages"]["python"]["code"], node["skipped_files"]), (1, 1))
        self.assertEqual(report["projects"][0]["skipped"], [{"path": "bad.ipynb", "reason": "unreadable_notebook"}])
        self.assertEqual(self.obs(self.entries(artifact)[("fastapi", "python", "api")])["use"], "not_checked")

    # ---------------------------------------------------------------- third review regressions

    def test_unread_file_leaves_its_ecosystems_unchecked(self):
        """R3 #5: a file whose content wasn't read (size cap, file cap, unresolved language) could
        have confirmed a use: not_checked, for every ecosystem its candidate languages have."""
        app = self.tmp / "web"
        write(app, "package.json", '{"dependencies": {"react": "19", "express": "4"}}')
        write(app, "src/big.ts", 'import React from "react";\n' + "export const x = 1;\n" * 60_000)  # over the size cap
        artifact, report = self.run_scan(app)
        e = self.entries(artifact)
        self.assertEqual(self.obs(e[("react", "javascript", "frontend")])["use"], "not_checked")
        self.assertIn("javascript source file(s) not read", report["projects"][0]["use"][0]["reason"])
        write(app, "src/big.ts", "export const x = 1;\n")  # read now: nothing imports react
        artifact, _ = self.run_scan(app)
        self.assertEqual(self.obs(self.entries(artifact)[("react", "javascript", "frontend")])["use"], "not_found")
        old, scan.MAX_FILES_PER_REPO = scan.MAX_FILES_PER_REPO, 1  # past the file cap
        try:
            artifact, _ = self.run_scan(app)
        finally:
            scan.MAX_FILES_PER_REPO = old
        self.assertEqual(self.obs(self.entries(artifact)[("react", "javascript", "frontend")])["use"], "not_checked")

    def test_go_raw_string_holds_no_import(self):
        """R3 #6: an import example in a Go backtick string (a template) isn't an import."""
        app = self.tmp / "crawler"
        write(app, "go.mod", "module x\n\nrequire github.com/chromedp/chromedp v0.11.0\n")
        write(app, "gen.go", 'package main\n\nimport "fmt"\n\nconst tpl = `package main\n\nimport "github.com/chromedp/chromedp"\n`\n'
                             "\nfunc main() { fmt.Println(tpl) }\n")
        artifact, _ = self.run_scan(app)
        self.assertEqual(self.obs(self.entries(artifact)[("chromedp", "go", "testing")])["use"], "not_found")

    def test_concatenated_specifier_is_not_an_import(self):
        """R3 #7: require("express" + "-" + name) asks for another module."""
        app = self.tmp / "api"
        write(app, "package.json", '{"dependencies": {"express": "4"}}')
        write(app, "server.js", 'const name = "session";\nconst m = require("express" + "-" + name);\n'
                                "const t = require(`express-${name}`);\n")
        artifact, _ = self.run_scan(app)
        self.assertEqual(self.obs(self.entries(artifact)[("express", "javascript", "api")])["use"], "not_found")

    def test_shell_comment_hides_a_command(self):
        """R3 #8: `echo done # old recipe; astro build` runs echo only."""
        app = self.tmp / "docs"
        write(app, "package.json", '{"devDependencies": {"astro": "5"}}')
        write(app, "Makefile", "build:\n\techo done # old recipe; astro build\n")
        write(app, ".github/workflows/ci.yml", "jobs:\n  b:\n    steps:\n      - run: |\n          echo 'astro build'\n"
                                               "          cat <<EOF\n          astro build\n          EOF\n")
        artifact, _ = self.run_scan(app)
        astro = self.obs(self.entries(artifact)[("astro", "javascript", "static-sites")])
        self.assertEqual((astro["use"], [e["kind"] for e in astro["evidence"]]), ("not_found", ["package"]))

    def test_unparseable_script_is_not_checked(self):
        """A script with unbalanced quotes gives no command, and says the check is incomplete."""
        app = self.tmp / "docs"
        write(app, "package.json", '{"scripts": {"b": "echo \\"oops; astro build"}, "devDependencies": {"astro": "5"}}')
        artifact, report = self.run_scan(app)
        self.assertEqual(self.obs(self.entries(artifact)[("astro", "javascript", "static-sites")])["use"], "not_checked")
        self.assertIn("not parseable", report["projects"][0]["use"][0]["reason"])

    def test_evidence_keeps_supporting_lines(self):
        tax = Taxonomy(json.loads(TAXONOMY.read_text(encoding="utf-8")))
        ne = usage.NodeEvidence("svc")
        text = '"""Service."""\n\nimport os\nfrom fastapi import FastAPI\n'
        usage.collect(ne, tax, "svc/app/main.py", "app/main.py", "main.py", "app", text, lambda p: False)
        ev = ne.evidence["fastapi"][("import", "app/main.py")]
        self.assertEqual([l[:4] for l in ev.locs], [("app/main.py", 4, 4, "fastapi")])
        self.assertEqual([l.fact for l in ev.locs], [usage.FactKey("import", "python:fastapi")])
        manifest = '[project]\nname = "svc"\ndependencies = [\n  "fastapi",\n]\n'
        usage.collect(ne, tax, "svc/pyproject.toml", "pyproject.toml", "pyproject.toml", "svc", manifest, lambda p: False)
        ev = ne.evidence["fastapi"][("package", "pyproject.toml#project.dependencies.fastapi")]
        self.assertEqual([l[:4] for l in ev.locs], [("pyproject.toml", 4, 4, "fastapi")])
        # Contributor scope can keep only attributed lines before observations are built.
        ne.retain(lambda loc: loc[0] == "pyproject.toml")
        rows = usage.observations(ne, tax)
        self.assertEqual([(r.technology, r.use) for r in rows if r.source == "detected"], [("fastapi", "not_found")])


@unittest.skipUnless(HAS_GIT, "git not installed")
class InventoryTest(ScanTestBase):
    def make_repo(self) -> Path:
        repo = self.tmp / "svc"
        write(repo, "app/main.py", "import os\n")
        write(repo, "node_modules/x/index.js", "x\n")
        write(repo, ".gitignore", "build/\n")
        git_init(repo)
        write(repo, "app/main.py", "import os\nimport sys\n")  # uncommitted edit
        write(repo, "app/extra.py", "x = 1\n")  # untracked
        write(repo, "build/out.py", "y = 1\n")  # ignored
        write(repo, "app/node_modules/y/index.js", "y\n")  # untracked, in a folder on the hand-written list
        return repo

    def test_working_tree_and_revision_modes(self):
        repo = self.make_repo()
        tree = inventory.build_tree([repo.resolve()], {"node_modules"})
        r = tree.repos[0]
        with inventory.worktree_inventory(tree, r, {"node_modules"}) as inv:
            self.assertEqual(inv.listing, "git")
            # D6: a tracked file is never dropped by the hand-written folder list (Linguist decides
            # downstream that node_modules is vendored); an untracked one in such a folder is.
            self.assertEqual([f.path for f in inv], [".gitignore", "app/extra.py", "app/main.py", "node_modules/x/index.js"])
            self.assertEqual(next(f for f in inv if f.path == "app/main.py").read(), b"import os\nimport sys\n")
            self.assertEqual({f.node for f in inv}, {"svc"})
        with inventory.revision_inventory(tree, r, {"node_modules"}, "HEAD") as inv:
            self.assertEqual(inv.mode, "revision")
            self.assertEqual([f.path for f in inv], [".gitignore", "app/main.py", "node_modules/x/index.js"])
            main = next(f for f in inv if f.path == "app/main.py")
            self.assertEqual((main.read(), main.size), (b"import os\n", 10))
            self.assertTrue(inv.exists("app/main.py") and not inv.exists("app/extra.py"))

    def test_untracked_file_counts_in_a_working_tree_scan(self):
        repo = self.make_repo()
        artifact, report = self.run_scan(repo)
        self.assertEqual(self.projects(artifact)["svc"]["languages"]["python"], {"files": 2, "code": 3, "comment": 0, "blank": 0})


ALEX = ("Alex Atlas", "a@example.invalid")
BEA = ("Bea Birch", "b@example.invalid")
CY = ("Cy Cedar", "c@example.invalid")
BOT = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")
RENOVATE = ("Renovate Bot", "renovate@whitesourcesoftware.com")  # self-hosted: no [bot] suffix


@unittest.skipUnless(HAS_GIT, "git not installed")
class ContributorTest(ScanTestBase):
    """Commits for every git repository, --list-identities and --contributor (the plan's approval checks)."""

    def setUp(self):
        super().setUp()
        self.tick = 0

    def env(self, who):
        self.tick += 1
        date = f"2024-01-01T00:{self.tick // 60:02d}:{self.tick % 60:02d}Z"
        return {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": who[0], "GIT_AUTHOR_EMAIL": who[1], "GIT_AUTHOR_DATE": date,
                "GIT_COMMITTER_NAME": who[0], "GIT_COMMITTER_EMAIL": who[1], "GIT_COMMITTER_DATE": date}

    def git_as(self, repo: Path, who, *args: str) -> None:
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=self.env(who), capture_output=True)

    def commit(self, repo: Path, who, files: dict | None = None, msg: str = "change") -> None:
        if not (repo / ".git").exists():
            repo.mkdir(parents=True, exist_ok=True)
            self.git_as(repo, who, "init", "-q", "-b", "main")
        for rel, text in (files or {}).items():
            write(repo, rel, text)
        self.git_as(repo, who, "add", "-A")
        self.git_as(repo, who, "commit", "-q", "--allow-empty", "-m", msg)

    def contributor_scan(self, *paths, people=()):
        extra = [a for who in people for a in ("--contributor", who[1])]
        return self.run_scan(*paths, extra=extra)

    @staticmethod
    def total(artifact, subtree: set[str]) -> tuple[int, int]:
        """A subtree's commits and merges as renderers derive them: rows intersecting the subtree."""
        rows = [c for c in artifact["commits"] if subtree & set(c["projects"])]
        return sum(c["commits"] for c in rows), sum(c["merges"] for c in rows)

    # ---------------------------------------------------------------- approval checks

    def test_shared_file(self):
        repo = self.tmp / "shop"
        self.commit(repo, ALEX, {"app/main.py": "import fastapi\n\nx = 1\n"})
        self.commit(repo, BEA, {"app/main.py": "import fastapi\n\nx = 2\n"})
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        fastapi = self.obs(self.entries(artifact)[("fastapi", "python", "api")])
        self.assertEqual((fastapi["use"], fastapi["evidence"]), ("found", [{"kind": "import", "ref": "app/main.py"}]))
        self.assertEqual(self.projects(artifact)["shop"]["languages"]["python"], {"files": 1, "code": 1, "comment": 0, "blank": 1})
        self.assertEqual(self.node(report, "shop")["attribution"]["lines_other_authors"], 1)
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn(("fastapi", "python", "api"), self.entries(artifact))
        self.assertEqual(self.projects(artifact)["shop"]["languages"]["python"]["code"], 1)  # only x = 2
        self.assertEqual(artifact["repos"][0]["scope"], "contributors")

    def shared_commit_repo(self) -> Path:
        repo = self.tmp / "shop"
        self.commit(repo, CY, {"README.md": "# shop\n"})
        self.commit(repo, ALEX, {"api/main.py": "x = 1\n", "web/app.ts": "export const y = 1;\n"},
                    msg=f"Add api and web\n\nCo-authored-by: {BEA[0]} <{BEA[1]}>\n")
        return repo

    def test_shared_commit_counts_once(self):
        repo = self.shared_commit_repo()
        one = [{"repo": "repo-1", "projects": ["api", "web"], "commits": 1, "merges": 0}]
        for people in ([ALEX], [BEA], [ALEX, BEA]):
            artifact, _ = self.contributor_scan(repo / "api", repo / "web", people=people)
            self.assertEqual(artifact["commits"], one, people)
            self.assertEqual(self.total(artifact, {"api"}), (1, 0))
            self.assertEqual(self.total(artifact, {"web"}), (1, 0))
        # Both folders under one given parent: the parent's union is still one commit.
        artifact, _ = self.contributor_scan(repo, repo / "api", repo / "web", people=[ALEX, BEA])
        self.assertEqual([(p["id"], p.get("parent")) for p in artifact["projects"]],
                         [("shop", None), ("api", "shop"), ("web", "shop")])
        self.assertEqual(artifact["commits"], [{"repo": "repo-1", "projects": ["api", "web"], "commits": 1, "merges": 0}])
        self.assertEqual(self.total(artifact, {"shop", "api", "web"}), (1, 0))
        # Unfiltered, the other author's commit counts too.
        artifact, _ = self.run_scan(repo, repo / "api", repo / "web")
        self.assertEqual(self.total(artifact, {"shop", "api", "web"}), (2, 0))
        self.assertEqual(artifact["repos"][0]["scope"], "all")

    def test_sole_contributor_totals_equal_the_unfiltered_scan(self):
        repo = self.tmp / "atlas-api"
        nb = {"cells": [{"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                         "source": ["import polars as pl\n", "\n", "# load\n", "df = pl.DataFrame()"]},
                        {"cell_type": "markdown", "metadata": {}, "source": ["# Notes\n", "text"]}],
              "metadata": {"kernelspec": {"language": "python", "name": "python3"}}, "nbformat": 4, "nbformat_minor": 5}
        self.commit(repo, ALEX, {"pyproject.toml": '[project]\nname = "atlas"\ndependencies = ["fastapi", "polars"]\n',
                                 "src/main.py": '"""Service."""\nfrom fastapi import FastAPI\n\napp = FastAPI()  # app\n',
                                 "notebooks/explore.ipynb": json.dumps(nb, indent=1) + "\n"})
        self.git_as(repo, ALEX, "checkout", "-q", "-b", "side")
        self.commit(repo, ALEX, {"web/app.ts": "/* app */\nexport const x = 1;\n"})
        self.git_as(repo, ALEX, "checkout", "-q", "main")
        self.commit(repo, ALEX, {"src/util.py": "def f():\n    return 1\n"})
        self.git_as(repo, ALEX, "merge", "-q", "--no-ff", "side", "-m", "merge side")
        plain, _ = self.run_scan(repo)
        mine, report = self.contributor_scan(repo, people=[ALEX])
        self.check_shape(mine)
        self.assertEqual(plain["projects"], mine["projects"])
        self.assertEqual(plain["commits"], mine["commits"])
        self.assertEqual(plain["commits"], [{"repo": "repo-1", "projects": ["atlas-api"], "commits": 3, "merges": 1}])
        self.assertEqual(plain["entries"], mine["entries"])
        self.assertEqual(self.node(report, "atlas-api")["attribution"]["lines_unattributed"], {})

    def test_untracked_work_counts_only_unfiltered(self):
        repo = self.tmp / "svc"
        self.commit(repo, ALEX, {"app/main.py": "import os\n"})
        write(repo, "app/main.py", "import os\nimport sys\n")  # uncommitted edit
        write(repo, "app/extra.py", "import fastapi\n")  # untracked
        plain, _ = self.run_scan(repo)
        mine, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.projects(plain)["svc"]["languages"]["python"]["code"], 3)
        self.assertIn(("fastapi", "python", "api"), self.entries(plain))
        self.assertEqual(self.projects(mine)["svc"]["languages"]["python"], {"files": 1, "code": 1, "comment": 0, "blank": 0})
        self.assertNotIn(("fastapi", "python", "api"), self.entries(mine))

    def test_shallow_clone(self):
        src = self.tmp / "src" / "atlas-api"
        self.commit(src, ALEX, {"a.py": "x = 1\n"})
        self.commit(src, ALEX, {"b.py": "y = 2\n"})
        clone = self.tmp / "clone"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{src.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=self.env(ALEX))
        artifact, report = self.contributor_scan(clone, people=[ALEX])
        self.assertEqual((artifact["repos"][0]["history"], artifact["repos"][0]["scope"]), ("shallow", "contributors"))
        self.assertEqual(artifact["commits"], [{"repo": "repo-1", "projects": ["clone"], "commits": 1, "merges": 0}])
        # Every line comes from the cut-off commit: unattributed, and counted in the report.
        self.assertEqual(self.node(report, "clone")["attribution"]["lines_unattributed"], {"shallow_boundary": 2})
        self.assertNotIn("languages", self.projects(artifact)["clone"])

    def test_folder_outside_git_stays_scope_all(self):
        code = self.tmp / "code"
        self.commit(code / "atlas-api", ALEX, {"main.py": "import fastapi\n"})
        write(code, "notes/pyproject.toml", '[project]\nname = "notes"\ndependencies = ["polars"]\n')
        artifact, report = self.contributor_scan(code, people=[ALEX])
        self.check_shape(artifact)
        self.assertEqual({r["id"]: r["scope"] for r in artifact["repos"]}, {"repo-1": "contributors", "repo-2": "all"})
        self.assertIn("notes", self.projects(artifact))
        self.assertEqual([r["path"] for r in report["not_attributable"]], [str((code / "notes").resolve())])
        self.assertFalse([c for c in artifact["commits"] if c["repo"] == "repo-2"])

    def test_identities_stay_in_the_report(self):
        code = self.tmp / "code"
        self.shared_commit_repo()
        shop = self.tmp / "shop"
        self.commit(shop, BOT, {"api/requirements.txt": "fastapi>=0.115\n"})
        self.commit(shop, ("Alex at work", "12345+Alex@users.noreply.github.com"), {"api/more.py": "z = 1\n"})
        write(code, "notes/pyproject.toml", '[project]\nname = "notes"\n')
        out = self.out
        scan.main([str(shop), str(code), "--taxonomy", str(TAXONOMY), "--out", str(out), "--report", str(self.report),
                   "--list-identities"])
        self.assertFalse(out.exists())  # identities only: no artifact
        report = json.loads(self.report.read_text())
        idents = {i["email"]: i for i in report["identities"]}
        self.assertEqual(idents[ALEX[1]]["commits"], 1)
        self.assertEqual(idents[BEA[1]]["commits"], 1)  # as co-author
        self.assertTrue(idents["dependabot[bot]@users.noreply.github.com"]["bot"])
        self.assertIn("alex@users.noreply.github.com", idents)  # normalised noreply
        self.assertEqual([r["history"] for r in report["repos"]], ["full", "none"])
        artifact, report = self.contributor_scan(shop, code, people=[ALEX, ("", "ALEX@users.noreply.github.com")])
        self.check_shape(artifact)
        text = json.dumps(artifact)
        for name, _email in (ALEX, BEA, CY, BOT):
            self.assertNotIn(name, text)
        self.assertNotIn("example.invalid", text)
        self.assertNotIn("noreply", text)
        self.assertNotIn(str(self.tmp), text)
        self.assertIn(ALEX[1], json.dumps(report))
        self.assertEqual(self.total(artifact, {"shop"}), (2, 0))  # both of Alex's identities

    def test_bot_bump_does_not_take_a_declaration(self):
        repo = self.tmp / "svc"
        self.commit(repo, ALEX, {"requirements.txt": "fastapi>=0.110\nuvicorn>=0.29\n", "app.py": "x = 1\n"})
        self.commit(repo, BOT, {"requirements.txt": "fastapi>=0.115\nuvicorn>=0.29\n"})
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        fastapi = self.obs(self.entries(artifact)[("fastapi", "python", "api")])
        self.assertIn({"kind": "package", "ref": "requirements.txt#fastapi"}, fastapi["evidence"])
        self.assertEqual(artifact["commits"], [{"repo": "repo-1", "projects": ["svc"], "commits": 1, "merges": 0}])
        # The bot's own identity, selected alone, gets nothing: its change is looked through.
        artifact, _ = self.contributor_scan(repo, people=[BOT])
        self.assertNotIn(("fastapi", "python", "api"), self.entries(artifact))

    # ---------------------------------------------------------------- review regressions

    def test_requested_scope_is_written(self):
        """#1: the artifact says what was requested, so a folder outside git stays separate even
        when the selected contributors have no git work at all."""
        code = self.tmp / "code"
        self.commit(code / "atlas-api", ALEX, {"main.py": "import fastapi\n"})
        write(code, "notes/pyproject.toml", '[project]\nname = "notes"\ndependencies = ["fastapi"]\n')
        write(code, "notes/app.py", "from fastapi import FastAPI\n")
        artifact, _ = self.contributor_scan(code, people=[BEA])
        self.check_shape(artifact)
        self.assertEqual(artifact["scope"], "contributors")
        self.assertEqual([(r["history"], r["scope"]) for r in artifact["repos"]], [("none", "all")])  # git node pruned
        self.assertEqual([p["id"] for p in artifact["projects"]], ["code", "notes"])
        self.assertEqual(self.obs(self.entries(artifact)[("fastapi", "python", "api")])["project"], "notes")
        # Nothing at all for the selected contributors: still a valid, contributor-scoped artifact.
        artifact, _ = self.contributor_scan(code / "atlas-api", people=[BEA])
        self.check_shape(artifact)
        self.assertEqual((artifact["scope"], artifact["repos"], artifact["projects"]), ("contributors", [], []))
        plain, _ = self.run_scan(code)
        self.assertEqual(plain["scope"], "all")

    def test_declaration_is_attributed_by_its_parsed_location(self):
        """#2: the dependency key in "dependencies", not the first line naming the package."""
        repo = self.tmp / "shop"
        self.commit(repo, ALEX, {"package.json": '{\n  "description": "an Express app",\n  "name": "shop"\n}\n'})
        self.commit(repo, BEA, {"package.json": '{\n  "description": "an Express app",\n  "name": "shop",\n'
                                                '  "dependencies": {\n    "express": "4"\n  }\n}\n'})
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        express = self.obs(self.entries(artifact)[("express", "javascript", "api")])
        self.assertEqual(express["evidence"], [{"kind": "package", "ref": "package.json#dependencies.express"}])
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertNotIn("express", {e["technology"] for e in artifact["entries"]})

    def test_import_resolves_against_the_repositorys_declarations(self):
        """#3: what an import means comes from every declaration; each line is attributed on its own."""
        repo = self.tmp / "api"
        self.commit(repo, BEA, {"package.json": '{\n  "dependencies": {\n    "fastify": "5"\n  }\n}\n'})
        self.commit(repo, ALEX, {"src/server.js": 'import Fastify from "fastify";\nFastify();\n'})
        entry = ("fastify", "javascript", "api")
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        fastify = self.obs(self.entries(artifact)[entry])
        self.assertEqual((fastify["use"], fastify["evidence"]), ("found", [{"kind": "import", "ref": "src/server.js"}]))
        artifact, report = self.contributor_scan(repo, people=[BEA])
        fastify = self.obs(self.entries(artifact)[entry])
        self.assertEqual((fastify["use"], fastify["evidence"]),
                         ("not_found", [{"kind": "package", "ref": "package.json#dependencies.fastify"}]))

    def test_tool_tables_are_separate_ranges(self):
        """#5: [project] between [tool.ruff] and [tool.ruff.lint] isn't Ruff configuration."""
        repo = self.tmp / "svc"
        self.commit(repo, BEA, {"pyproject.toml": '[tool.ruff]\nline-length = 100\n\n[project]\nname = "svc"\n\n'
                                                  '[tool.ruff.lint]\nselect = ["E"]\n'})
        self.commit(repo, ALEX, {"pyproject.toml": '[tool.ruff]\nline-length = 100\n\n[project]\nname = "service"\n\n'
                                                   '[tool.ruff.lint]\nselect = ["E"]\n'})
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertNotIn("ruff", {e["technology"] for e in artifact["entries"]})
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        ruff = self.obs(self.entries(artifact)[("ruff", "python", "code-quality")])
        self.assertEqual((ruff["use"], ruff["evidence"]), ("found", [{"kind": "config", "ref": "pyproject.toml#tool.ruff"}]))

    def test_unattributable_notebook_is_a_lower_bound(self):
        """#8: a notebook whose cell lines don't map to raw lines can't be attributed: skipped_files."""
        repo = self.tmp / "nb"
        nb = {"cells": [{"cell_type": "code", "metadata": {}, "outputs": [], "execution_count": None,
                         "source": "import os\nx = 1\n"}],
              "metadata": {"kernelspec": {"language": "python"}}, "nbformat": 4, "nbformat_minor": 5}
        self.commit(repo, ALEX, {"explore.ipynb": json.dumps(nb) + "\n"})
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        self.check_shape(artifact)
        self.assertGreaterEqual(self.projects(artifact)["nb"]["skipped_files"], 1)
        self.assertEqual(self.node(report, "nb")["skipped"], [{"path": "explore.ipynb", "reason": "unattributed_notebook_layout"}])

    def test_pathless_commit_counts_for_a_whole_repository(self):
        """#9: an empty commit touches no path: it counts on the root node of a whole-repository
        selection, and in no sub-folder selection."""
        repo = self.tmp / "shop"
        self.commit(repo, ALEX, {"api/main.py": "x = 1\n"})
        self.commit(repo, BEA)  # --allow-empty
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        self.check_shape(artifact)
        self.assertEqual([p["id"] for p in artifact["projects"]], ["shop"])
        self.assertEqual(artifact["commits"], [{"repo": "repo-1", "projects": ["shop"], "commits": 1, "merges": 0}])
        artifact, _ = self.contributor_scan(repo / "api", people=[BEA])
        self.assertEqual((artifact["projects"], artifact["commits"]), ([], []))
        plain, _ = self.run_scan(repo)
        self.assertEqual(self.total(plain, {"shop"}), (2, 0))

    # ---------------------------------------------------------------- second review regressions

    def test_import_is_attributed_to_its_specifier_line(self):
        """R2 #1: in a multi-line require, whoever wrote the module specifier gets the import."""
        repo = self.tmp / "api"
        self.commit(repo, ALEX, {"src/server.js": 'const http = require(\n  "node:http"\n);\n'})
        self.commit(repo, BEA, {"src/server.js": 'const http = require(\n  "express"\n);\n'})
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        express = self.obs(self.entries(artifact)[("express", "javascript", "api")])
        self.assertEqual((express["use"], express["evidence"]), ("found", [{"kind": "import", "ref": "src/server.js"}]))
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertNotIn("express", {e["technology"] for e in artifact["entries"]})

    def test_maven_dependency_is_attributed_to_its_coordinates(self):
        """R2 #3: a comment added inside someone else's <dependency> doesn't make its author."""
        repo = self.tmp / "ledger"
        pom = ("<project>\n  <dependencies>\n    <dependency>\n      <groupId>junit</groupId>\n"
               "      <artifactId>junit</artifactId>\n{}    </dependency>\n  </dependencies>\n</project>\n")
        self.commit(repo, ALEX, {"pom.xml": pom.format("")})
        self.commit(repo, BEA, {"pom.xml": pom.format("      <!-- pinned by the platform -->\n")})
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("junit", {e["technology"] for e in artifact["entries"]})
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertIn(("junit", "jvm", "testing"), self.entries(artifact))

    def shallow_pair(self, build) -> tuple[Path, Path]:
        """A repository built by `build` and a depth-1 clone of it."""
        origin = self.tmp / "origin" / "shop"
        build(origin)
        clone = self.tmp / "clone" / "shop"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{origin.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=self.env(ALEX))
        return origin, clone

    def assert_lower_bound(self, origin: Path, clone: Path, sub: str, who, expect: tuple[int, int]):
        """Commits and merges from the shallow clone never exceed full history's, for the same
        selection and identity; `expect` is the shallow result."""
        results = []
        for root in (origin, clone):
            artifact, _ = self.contributor_scan(root / sub if sub else root, people=[who])
            results.append(self.total(artifact, {p["id"] for p in artifact["projects"]}))
        (full_c, full_m), (shallow_c, shallow_m) = results
        self.assertLessEqual(shallow_c, full_c, (sub, who))
        self.assertLessEqual(shallow_m, full_m, (sub, who))
        self.assertEqual((shallow_c, shallow_m), expect, (sub, who))

    def test_shallow_lower_bound_never_exceeds_full_history(self):
        """R2 #4: a boundary commit's changed paths are unknown (it counts only on the root of a
        whole-repository selection), and its real parent count keeps a merge a merge."""
        def docs_only(repo):  # the cut-off tip is a docs-only commit by Bea
            self.commit(repo, ALEX, {"api/main.py": "x = 1\n"})
            self.commit(repo, BEA, {"docs/guide.md": "# Guide\n"})
        origin, clone = self.shallow_pair(docs_only)
        self.assert_lower_bound(origin, clone, "api", BEA, (0, 0))  # not credited under api/
        self.assert_lower_bound(origin, clone, "", BEA, (1, 0))
        self.assert_lower_bound(origin, clone, "api", ALEX, (0, 0))
        self.assert_lower_bound(origin, clone, "", ALEX, (0, 0))
        shutil.rmtree(self.tmp / "origin")
        shutil.rmtree(self.tmp / "clone")

        def merge_only(repo):  # Bea's only commit is the merge at the tip
            self.commit(repo, ALEX, {"api/main.py": "x = 1\n"})
            self.git_as(repo, ALEX, "checkout", "-q", "-b", "side")
            self.commit(repo, ALEX, {"web/app.ts": "export const y = 1;\n"})
            self.git_as(repo, ALEX, "checkout", "-q", "main")
            self.commit(repo, ALEX, {"api/util.py": "z = 1\n"})
            self.git_as(repo, BEA, "merge", "-q", "--no-ff", "side", "-m", "merge side")
        origin, clone = self.shallow_pair(merge_only)
        self.assert_lower_bound(origin, clone, "", BEA, (0, 1))  # a merge, not an ordinary commit
        self.assert_lower_bound(origin, clone, "web", BEA, (0, 0))
        self.assert_lower_bound(origin, clone, "", ALEX, (0, 0))

    def test_unattributable_use_signal_is_not_checked(self):
        """R2 #6: a sole contributor's import in a compact notebook. Its lines can't be blamed,
        but D13 attributes the fact, not the line: found (the notebook's LoC stay unattributed)."""
        repo = self.tmp / "nb"
        nb = {"cells": [{"cell_type": "code", "metadata": {}, "outputs": [], "execution_count": None,
                         "source": ["from fastapi import FastAPI\n", "app = FastAPI()\n"]}],
              "metadata": {"kernelspec": {"language": "python"}}, "nbformat": 4, "nbformat_minor": 5}
        self.commit(repo, ALEX, {"pyproject.toml": '[project]\nname = "nb"\ndependencies = ["fastapi"]\n',
                                 "explore.ipynb": json.dumps(nb) + "\n"})  # one line: cells don't map
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.obs(self.entries(artifact)[("fastapi", "python", "api")])["use"], "found")
        self.assertIn({"path": "explore.ipynb", "reason": "unattributed_notebook_layout"}, self.node(report, "nb")["skipped"])
        plain, _ = self.run_scan(repo)
        self.assertEqual(self.obs(self.entries(plain)[("fastapi", "python", "api")])["use"], "found")

    def test_empty_committed_tree_is_a_valid_snapshot(self):
        """R2 #9: an empty revision inventory isn't replaced by the working tree."""
        repo = self.tmp / "svc"
        self.commit(repo, ALEX)  # an empty tree
        write(repo, "wip.py", "import fastapi\n")  # untracked
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        self.check_shape(artifact)
        node = self.projects(artifact)["svc"]
        self.assertNotIn("skipped_files", node)
        self.assertNotIn("languages", node)
        self.assertEqual(artifact["entries"], [])
        self.assertEqual(report["repos"][0]["files"], 0)

    # ---------------------------------------------------------------- third review regressions

    def test_blank_or_invalid_contributor_is_an_error(self):
        """R3 #1: an empty --contributor (an unset variable) must not become an unfiltered scan. D60:
        any non-blank value is accepted ("nobody" is an email without "@", or matches nothing and
        says so in a note); "name:" with no name is blank."""
        repo = self.tmp / "svc"
        self.commit(repo, ALEX, {"app.py": "x = 1\n"})
        art, report = self.contributor_scan(repo, people=[("", "nobody")])
        self.assertTrue(any("--contributor nobody: matches no identity" in n for n in report["notes"]), report["notes"])
        shutil.rmtree(self.out.parent)
        for bad in ("", "   ", "\t", "name:", "name:  "):
            with self.assertRaises(SystemExit) as ctx:
                scan.main([str(repo), "--taxonomy", str(TAXONOMY), "--out", str(self.out), "--report", str(self.report),
                           "--contributor", bad])
            self.assertEqual(ctx.exception.code, 2, repr(bad))
            self.assertFalse(self.out.exists() or self.report.exists(), repr(bad))

    def test_script_command_is_attributed_to_its_value(self):
        """R3 #2: the author of the script's value (the invocation), not of its key, runs the tool."""
        repo = self.tmp / "site"
        pj = '{{\n  "scripts": {{\n    "build":\n      "{}"\n  }},\n  "devDependencies": {{"astro": "5"}}\n}}\n'
        self.commit(repo, ALEX, {"package.json": pj.format("vite build")})
        self.commit(repo, BEA, {"package.json": pj.format("astro build")})
        entry = ("astro", "javascript", "static-sites")
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        astro = self.obs(self.entries(artifact)[entry])
        self.assertEqual((astro["use"], astro["evidence"]), ("found", [{"kind": "command", "ref": "package.json#scripts.build"}]))
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        astro = self.obs(self.entries(artifact)[entry])  # Alex declared it, and didn't run it
        self.assertEqual((astro["use"], [e["kind"] for e in astro["evidence"]]), ("not_found", ["package"]))

    def test_maven_coordinate_value_lines(self):
        """R3 #3: a comment inside a multi-line <groupId> isn't the coordinate's text."""
        repo = self.tmp / "ledger"
        pom = ("<project>\n  <dependencies>\n    <dependency>\n      <groupId>\n        junit\n{}      </groupId>\n"
               "      <artifactId>junit</artifactId>\n      <version>{}</version>\n    </dependency>\n  </dependencies>\n</project>\n")
        self.commit(repo, ALEX, {"pom.xml": pom.format("", "4.12")})
        self.commit(repo, BEA, {"pom.xml": pom.format("        <!-- pinned by the platform -->\n", "4.12")})
        self.commit(repo, CY, {"pom.xml": pom.format("        <!-- pinned by the platform -->\n", "4.13.2")})  # a version bump
        for who, credited in ((ALEX, True), (BEA, False), (CY, False)):
            artifact, _ = self.contributor_scan(repo, people=[who])
            self.assertEqual(("junit", "jvm", "testing") in self.entries(artifact), credited, who)

    def test_version_bump_and_whitespace_edits_keep_the_author(self):
        """A human's version bump on its own line, or a whitespace-only edit, doesn't take the
        declaration or the import (blame -w; the span is the name token's line)."""
        repo = self.tmp / "engine"
        cargo = '[package]\nname = "engine"\n\n[dependencies.tokio]\nversion = "{}"\n'
        self.commit(repo, ALEX, {"Cargo.toml": cargo.format("1.0"), "src/main.rs": "use tokio::runtime;\nfn main() {}\n"})
        self.commit(repo, BEA, {"Cargo.toml": cargo.format("1.40"), "src/main.rs": "use  tokio::runtime;  \nfn main() {}\n"})
        artifact, _ = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("tokio", {e["technology"] for e in artifact["entries"]})
        artifact, _ = self.contributor_scan(repo, people=[ALEX])
        tokio = self.obs(self.entries(artifact)[("tokio", "rust", "concurrency")])
        self.assertEqual((tokio["use"], [e["kind"] for e in tokio["evidence"]]), ("found", ["package", "import"]))

    def test_shallow_and_full_checkout_are_one_repository(self):
        """R3 #4: a depth-1 clone next to its full checkout (either order): one repository, read
        from the complete history."""
        full = self.tmp / "full" / "atlas"
        self.commit(full, ALEX, {"a.py": "x = 1\n"})
        self.commit(full, ALEX, {"b.py": "y = 2\n"})
        shallow = self.tmp / "shallow" / "atlas"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{full.as_posix()}", str(shallow)],
                       check=True, capture_output=True, env=self.env(ALEX))
        for order in ((full, shallow), (shallow, full)):
            artifact, report = self.run_scan(*order)
            self.check_shape(artifact)
            self.assertEqual([(r["history"], r["name"]) for r in artifact["repos"]], [("full", "atlas")], order)
            self.assertEqual(sum(c["code"] for p in artifact["projects"] for c in p.get("languages", {}).values()), 2, order)
            self.assertEqual(self.total(artifact, {p["id"] for p in artifact["projects"]}), (2, 0), order)
            self.assertEqual(report["repos"][0]["path"], str(full.resolve()), order)

    # ---------------------------------------------------------------- fourth review: shared helpers

    def techs(self, artifact) -> set[str]:
        return {e["technology"] for e in artifact["entries"]}

    @staticmethod
    def code(artifact) -> int:
        return sum(c["code"] for p in artifact["projects"] for c in p.get("languages", {}).values())

    def assert_shallow_le_full(self, origin: Path, people, subs=("",), depths=(1, 2)):
        """Shallow <= full, for every history fixture: a depth-1 and a depth-2 clone never report
        more commits, merges, code lines or technologies for an identity than full history does."""
        for depth in depths:
            clone = self.tmp / f"shallow-{depth}" / origin.name
            shutil.rmtree(clone.parent, ignore_errors=True)
            subprocess.run(["git", "clone", "-q", "--depth", str(depth), f"file://{origin.as_posix()}", str(clone)],
                           check=True, capture_output=True, env=self.env(ALEX))
            for who in people:
                for sub in subs:
                    full, _ = self.contributor_scan(origin / sub if sub else origin, people=[who])
                    part, part_report = self.contributor_scan(clone / sub if sub else clone, people=[who])
                    every = lambda a: {p["id"] for p in a["projects"]}  # noqa: E731
                    (fc, fm), (pc, pm) = self.total(full, every(full)), self.total(part, every(part))
                    where = (origin.name, depth, who, sub)
                    self.assertLessEqual(pc, fc, where)
                    self.assertLessEqual(pm, fm, where)
                    self.assertLessEqual(self.code(part), self.code(full), where)
                    # D14: a fact the cut hides from attribution stays as a not_checked flag; what
                    # the clone attributes is a lower bound.
                    self.assertLessEqual(self.attributed_techs(part_report), self.techs(full), where)
            shutil.rmtree(clone.parent, ignore_errors=True)

    @staticmethod
    def flagged(reason: str) -> bool:
        return "Git couldn't attribute" in reason

    def attributed_techs(self, report) -> set[str]:
        """Detected technologies with an observation that isn't an unattributed flag (D14):
        a use reason without "Git couldn't attribute"."""
        return {u["technology"] for p in report["projects"] if not p.get("dropped") for u in p.get("use", [])
                if not (u["use"] == "not_checked" and self.flagged(u["reason"]))}

    def flags(self, report) -> dict[str, str]:
        """technology -> reason, for its unattributed (D14) observations."""
        return {u["technology"]: u["reason"] for p in report["projects"] for u in p.get("use", [])
                if u["use"] == "not_checked" and self.flagged(u["reason"])}

    def add_submodule(self, repo: Path, lib: Path, at: str) -> None:
        self.git_as(repo, ALEX, "-c", "protocol.file.allow=always", "submodule", "add", "-q", lib.as_posix(), at)

    def clone(self, src: Path, dest: Path, *flags: str) -> Path:
        url = f"file://{src.as_posix()}" if "--depth" in flags else str(src)
        subprocess.run(["git", "clone", "-q", *flags, url, str(dest)], check=True, capture_output=True, env=self.env(ALEX))
        return dest

    @staticmethod
    def every(artifact) -> set[str]:
        return {p["id"] for p in artifact["projects"]}

    # ---------------------------------------------------------------- fourth review: token blame (D1)

    def test_trailing_comma_keeps_the_declaration_and_command(self):
        """R4 #1 (t6 #37): B's trailing comma doesn't take A's express declaration or astro script."""
        repo = self.tmp / "comma"
        self.commit(repo, ALEX, {"package.json": '{\n  "name": "demo",\n  "scripts": {\n    "build": "astro build"\n  },\n'
                                                 '  "dependencies": {\n    "astro": "^4.0.0",\n    "express": "^4.18.0"\n  }\n}\n'})
        self.commit(repo, BEA, {"package.json": '{\n  "name": "demo",\n  "scripts": {\n    "build": "astro build",\n    "lint": "echo lint"\n  },\n'
                                                '  "dependencies": {\n    "astro": "^4.0.0",\n    "express": "^4.18.0",\n    "zod": "^3.0.0"\n  }\n}\n'})
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("express", self.techs(bea))
        self.assertNotIn("astro", self.techs(bea))
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertIn("express", self.techs(alex))
        self.assertEqual(self.obs(self.entries(alex)[("astro", "javascript", "static-sites")])["use"], "found")
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_pep621_append_keeps_the_declaration(self):
        """R4 #1 (t6 #38)."""
        repo = self.tmp / "comma2"
        self.commit(repo, ALEX, {"pyproject.toml": '[project]\nname = "x"\nversion = "0"\ndependencies = [\n    "fastapi"\n]\n'})
        self.commit(repo, BEA, {"pyproject.toml": '[project]\nname = "x"\nversion = "0"\ndependencies = [\n    "fastapi",\n    "httpx"\n]\n'})
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("fastapi", self.techs(bea))
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertIn("fastapi", self.techs(alex))
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_version_bumps_by_humans_and_bots_keep_the_declaration(self):
        repo = self.tmp / "bumps"
        self.commit(repo, ALEX, {"package.json": '{\n  "dependencies": {\n    "express": "^4.18.0",\n    "react": "^18.0.0"\n  }\n}\n'})
        self.commit(repo, BEA, {"package.json": '{\n  "dependencies": {\n    "express": "^4.19.0",\n    "react": "^18.0.0"\n  }\n}\n'})
        self.commit(repo, RENOVATE, {"package.json": '{\n  "dependencies": {\n    "express": "^4.21.0",\n    "react": "^18.3.1"\n  }\n}\n'})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual({"express", "react"} & self.techs(alex), {"express", "react"})
        for who in (BEA, RENOVATE):
            other, _ = self.contributor_scan(repo, people=[who])
            self.assertFalse({"express", "react"} & self.techs(other), who)
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    # ---------------------------------------------------------------- fourth review: bots (D2)

    def test_bot_added_line_is_nobodys(self):
        """R4 #2 (t1 #2): lines a bot added aren't handed to the human whose line it touched."""
        repo = self.tmp / "botline"
        self.commit(repo, ALEX, {"package.json": '{\n  "name": "demo",\n  "dependencies": {\n    "react": "^18.0.0"\n  }\n}\n'})
        self.commit(repo, BOT, {"package.json": '{\n  "name": "demo",\n  "dependencies": {\n    "react": "^18.0.0",\n'
                                                '    "react-dom": "^18.0.0",\n    "express": "^4.0.0"\n  }\n}\n'})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertIn("react", self.techs(alex))
        self.assertNotIn("express", self.techs(alex))
        # D15: a bot identity selected explicitly is not a bot for that scan: its line is its own.
        bot, _ = self.contributor_scan(repo, people=[BOT])
        self.assertIn("express", self.techs(bot))  # (react-dom also maps to react)
        both, _ = self.contributor_scan(repo, people=[ALEX, BOT])
        self.assertTrue({"react", "express"} <= self.techs(both))
        self.assert_shallow_le_full(repo, [ALEX, BOT])

    def test_bot_identities_in_name_and_email_forms(self):
        """R4 #20 (t9 #49) and neighbours: a self-hosted Renovate, a bot named only in its email,
        a [bot] name. Their lines count for nobody: not the human's, and not a lower bound."""
        repo = self.tmp / "renov"
        self.commit(repo, ALEX, {"app.py": "x = 1\n"})
        self.commit(repo, RENOVATE, {"a.py": "a = 1\n"})
        self.commit(repo, ("Ops", "snyk-bot@example.invalid"), {"b.py": "b = 1\n"})
        self.commit(repo, ("pre-commit-ci[bot]", "66853113+pre-commit-ci[bot]@users.noreply.github.com"), {"c.py": "c = 1\n"})
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.projects(artifact)["renov"]["languages"]["python"]["code"], 1)
        self.assertNotIn("skipped_files", self.projects(artifact)["renov"])  # not a lower bound
        attribution = self.node(report, "renov")["attribution"]
        self.assertEqual((attribution["lines_bots"], attribution["lines_other_authors"], attribution["lines_unattributed"]), (3, 0, {}))
        listed = {i["email"]: i["bot"] for i in report["repos"][0]["identities"]}
        self.assertEqual(listed, {ALEX[1]: False, RENOVATE[1]: True, "snyk-bot@example.invalid": True,
                                  "pre-commit-ci[bot]@users.noreply.github.com": True})
        self.assert_shallow_le_full(repo, [ALEX])

    def test_bot_coauthors_and_bot_merges(self):
        """A human's commit co-authored by a bot is the human's; a bot's commit co-authored by a
        human counts as the human's commit, but its lines are nobody's; a bot's merge of a human
        branch is the bot's merge, and the merged lines stay the human's."""
        mergify = ("Mergify", "noreply@mergify.com")
        repo = self.tmp / "botco"
        self.commit(repo, ALEX, {"a.py": "a = 1\n"}, msg=f"a\n\nCo-authored-by: {BOT[0]} <{BOT[1]}>\n")
        self.commit(repo, BOT, {"b.py": "b = 1\n"}, msg=f"b\n\nCo-authored-by: {BEA[0]} <{BEA[1]}>\n")
        self.git_as(repo, BEA, "checkout", "-q", "-b", "feature")
        self.commit(repo, BEA, {"c.py": "c = 1\nd = 2\n"})
        self.git_as(repo, BEA, "checkout", "-q", "main")
        self.commit(repo, ALEX, {"e.py": "e = 1\n"})
        self.git_as(repo, mergify, "merge", "-q", "--no-ff", "feature", "-m", "merge feature")
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual((self.total(alex, {"botco"}), self.code(alex)), ((2, 0), 2))
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual((self.total(bea, {"botco"}), self.code(bea)), ((2, 0), 2))  # the co-authored bot commit counts
        bot, _ = self.contributor_scan(repo, people=[mergify])
        self.assertEqual((self.total(bot, self.every(bot)), self.code(bot)), ((0, 1), 0))
        self.assert_shallow_le_full(repo, [ALEX, BEA, mergify])

    # ---------------------------------------------------------------- fourth review: copies (D3)

    def test_plain_copy_is_the_originals(self):
        """R4 #3 (t3 #19): copying a file doesn't make the copier its author."""
        repo = self.tmp / "copyc"
        body = ('import fastapi\n\napp = fastapi.FastAPI()\n\n\n@app.get("/health")\n'
                'def health_check_endpoint_for_the_service():\n    return {"status": "ok", "service": "demo-service-name"}\n')
        self.commit(repo, ALEX, {"util.py": body, "requirements.txt": "fastapi\n"})
        self.commit(repo, BEA, {"util_copy.py": body}, msg="copy")
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual((self.code(bea), self.techs(bea)), (0, set()))
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.code(alex), 10)
        self.assertEqual(self.obs(self.entries(alex)[("fastapi", "python", "api")])["use"], "found")
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_copy_into_another_folder_and_renamed_copy(self):
        repo = self.tmp / "copies"
        body = "".join(f"def function_number_{i}_with_a_long_name(argument):\n    return argument + {i}\n" for i in range(4))
        self.commit(repo, ALEX, {"src/core.py": body})
        self.commit(repo, BEA, {"lib/vendor_copy.py": body, "src/core_renamed.py": body}, msg="copies")
        (repo / "src" / "core.py").unlink()
        self.commit(repo, BEA, msg="drop the original")
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual(self.code(bea), 0)
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.code(alex), 16)
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    # ---------------------------------------------------------------- fourth review: clones (D4)

    def test_diverged_clones_are_separate_repositories(self):
        """D4' (replaces R4 #4's lower bound): diverged clones are two repositories with their own
        files and lines; the commit they share counts once, in the first in tree order."""
        src = self.tmp / "clone-src"
        self.commit(src, ALEX, {"base.py": "print(1)\n"})
        one, two = self.clone(src, self.tmp / "work" / "one"), self.clone(src, self.tmp / "work" / "two")
        self.commit(two, BEA, {"mine.py": "import fastapi\n", "requirements.txt": "fastapi\n"}, msg="b work")
        self.commit(one, ALEX, {"other.py": "x = 2\n"}, msg="a work")
        bea, report = self.contributor_scan(self.tmp / "work", people=[BEA])
        self.check_shape(bea)
        self.assertEqual([r["name"] for r in bea["repos"]], ["two"])  # one holds nothing of Bea's
        self.assertEqual(self.total(bea, self.every(bea)), (1, 0))
        self.assertEqual(self.obs(self.entries(bea)[("fastapi", "python", "api")])["use"], "found")  # two's files are read
        self.assertNotIn("skipped_files", next(p for p in bea["projects"] if p.get("repo")))
        plain, report = self.run_scan(self.tmp / "work")
        self.assertEqual([r["name"] for r in plain["repos"]], ["one", "two"])
        self.assertEqual(len({r["fingerprint"]["value"] for r in plain["repos"]}), 2)  # D28: distinct
        self.assertEqual(self.total(plain, self.every(plain)), (3, 0))  # base (in one), a work, b work
        self.assertEqual(self.total(plain, {"one"}), (2, 0))
        self.assertEqual(self.total(plain, {"two"}), (1, 0))
        self.assertIn("fastapi", self.techs(plain))
        self.assertFalse(any(p.get("skipped_files") for p in plain["projects"]))
        self.assertTrue(any("shares history" in n and "1 common commit" in n for n in report["notes"]), report["notes"])

    def test_clone_behind_another_is_read_once_without_a_lower_bound(self):
        """D4': a clone behind another is the same history: read once, from the newer; the older
        one's uncommitted work isn't read and no longer marks a lower bound."""
        src = self.tmp / "csrc"
        self.commit(src, ALEX, {"a.py": "x = 1\n"})
        older = self.clone(src, self.tmp / "w2" / "older")
        self.commit(src, ALEX, {"b.py": "y = 2\n"}, msg="newer")
        self.clone(src, self.tmp / "w2" / "newer")
        write(older, "wip.py", "import fastapi\napp = fastapi.FastAPI()\n")
        write(older, "requirements.txt", "fastapi\n")
        plain, report = self.run_scan(self.tmp / "w2")
        self.assertEqual([r["name"] for r in plain["repos"]], ["newer"])
        node = next(p for p in plain["projects"] if p.get("repo"))
        self.assertEqual((node["name"], node.get("skipped_files")), ("newer", None))
        self.assertEqual(self.total(plain, self.every(plain)), (2, 0))
        self.assertTrue(any("2 uncommitted file(s), not read" in n for n in report["notes"]), report["notes"])

    def test_two_apps_from_one_starter(self):
        """R6 #13 (t7 #40): two apps cloned from one starter are two repositories, each with its
        own name, files and technologies; the starter's commit counts once."""
        starter = self.tmp / "starter"
        self.commit(starter, CY, {"package.json": '{"name":"starter","dependencies":{"react":"^18"}}\n',
                                  "index.js": 'import React from "react";\n'}, msg="starter")
        apps = self.tmp / "apps"
        shop, blog = self.clone(starter, apps / "shop-app"), self.clone(starter, apps / "blog-app")
        self.commit(shop, ALEX, {"package.json": '{"name":"shop","dependencies":{"react":"^18","express":"^4"}}\n',
                                 "server.js": 'const e = require("express");\n'}, msg="shop")
        self.commit(blog, ALEX, {"requirements.txt": "fastapi\n", "api.py": "import fastapi\n"}, msg="blog")
        plain, _ = self.run_scan(apps)
        self.check_shape(plain)
        self.assertEqual(sorted(r["name"] for r in plain["repos"]), ["blog-app", "shop-app"])
        projects = {p["name"]: p for p in plain["projects"]}
        ids = self.projects(plain)
        where = {e["technology"]: {ids[o["project"]]["name"] for o in e["observations"]} for e in plain["entries"]}
        self.assertEqual(where["express"], {"shop-app"})
        self.assertEqual(where["fastapi"], {"blog-app"})
        self.assertEqual(where["react"], {"shop-app", "blog-app"})
        self.assertEqual(self.total(plain, self.every(plain)), (3, 0))  # starter once, shop, blog
        self.assertEqual(self.total(plain, {projects["blog-app"]["id"]}), (2, 0))  # first in tree order
        alex, alex_report = self.contributor_scan(apps, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (2, 0))
        self.assertEqual({"express", "fastapi"} & self.techs(alex), {"express", "fastapi"})
        self.assertNotIn("react", self.attributed_techs(alex_report))
        cy, _ = self.contributor_scan(apps, people=[CY])
        self.assertEqual(self.total(cy, self.every(cy)), (1, 0))  # the starter commit, once
        self.assertIn("react", self.techs(cy))

    def test_starter_repo_given_with_its_apps(self):
        """Neighbours of R6 #13: the starter itself (behind both apps) joins one of them; an app
        rebased with an amended starter commit still shares it by patch-id."""
        starter = self.tmp / "st"
        self.commit(starter, CY, {"a.py": "x = 1\n"}, msg="starter")
        ws = self.tmp / "ws"
        self.clone(starter, ws / "base")
        one, two = self.clone(starter, ws / "one"), self.clone(starter, ws / "two")
        self.commit(one, ALEX, {"one.py": "1\n"})
        self.commit(two, BEA, {"two.py": "2\n"})
        plain, _ = self.run_scan(ws)
        self.assertEqual(len(plain["repos"]), 2)  # base is behind both: read with one of them
        self.assertEqual(self.total(plain, self.every(plain)), (3, 0))
        self.commit(starter, CY, {"b.py": "y = 1\n"}, msg="starter 2")
        amended = self.clone(starter, self.tmp / "ws2" / "amended")
        self.git_as(amended, BEA, "commit", "-q", "--amend", "-m", "starter 2, reworded")
        self.clone(starter, self.tmp / "ws2" / "plain")
        self.commit(self.tmp / "ws2" / "plain", ALEX, {"p.py": "p\n"})
        art, _ = self.run_scan(self.tmp / "ws2")
        self.assertEqual(len(art["repos"]), 2)
        self.assertEqual(self.total(art, self.every(art)), (3, 0))  # root, amended copy once, p

    def test_equal_clones_add_nothing(self):
        src = self.tmp / "eq"
        self.commit(src, ALEX, {"a.py": "x = 1\n"})
        self.clone(src, self.tmp / "e" / "one")
        self.clone(src, self.tmp / "e" / "two")
        plain, report = self.run_scan(self.tmp / "e")
        self.assertNotIn("skipped_files", next(p for p in plain["projects"] if p.get("repo")))
        self.assertEqual(self.total(plain, self.every(plain)), (1, 0))
        self.assertFalse([n for n in report["notes"] if "has work" in n])

    def test_three_clones_count_each_commit_once(self):
        src = self.tmp / "tri"
        self.commit(src, ALEX, {"a.py": "x = 1\n"})
        clones = [self.clone(src, self.tmp / "t" / n) for n in ("c1", "c2", "c3")]
        self.commit(clones[0], ALEX, {"one.py": "1\n"})
        self.commit(clones[1], BEA, {"two.py": "2\n"})
        self.commit(clones[2], BEA, {"three.py": "3\n"}, msg="three")
        # c3 also gets c2's commit, through a merge
        self.git_as(clones[2], BEA, "pull", "-q", "--no-rebase", "--no-edit", str(clones[1]), "main")
        bea, _ = self.contributor_scan(self.tmp / "t", people=[BEA])
        self.assertEqual(len(bea["repos"]), 1)
        self.assertEqual(self.total(bea, self.every(bea)), (2, 1))
        plain, _ = self.run_scan(self.tmp / "t")
        self.assertEqual(self.total(plain, self.every(plain)), (4, 1))

    def test_shallow_clone_diverged_from_a_full_one(self):
        """D4': a depth-1 clone whose tip isn't in the full checkout has diverged from it: a
        repository of its own (shallow, a lower bound); its commit counts there."""
        src = self.tmp / "sd"
        self.commit(src, ALEX, {"a.py": "x = 1\n"})
        self.commit(src, ALEX, {"b.py": "y = 1\n"})
        full = self.clone(src, self.tmp / "s" / "full")
        self.commit(src, BEA, {"c.py": "z = 1\n"}, msg="only upstream")
        self.clone(src, self.tmp / "s" / "shallow", "--depth", "1")
        self.commit(full, ALEX, {"d.py": "w = 1\n"}, msg="only in full")
        bea, report = self.contributor_scan(self.tmp / "s", people=[BEA])
        self.assertEqual([r["history"] for r in bea["repos"]], ["shallow"])
        self.assertEqual([r["path"] for r in report["repos"]], [str(full.resolve()), str((self.tmp / "s" / "shallow").resolve())])
        self.assertEqual(self.total(bea, self.every(bea)), (1, 0))
        plain, _ = self.run_scan(self.tmp / "s")
        self.assertEqual(self.total(plain, self.every(plain)), (4, 0))

    # ---------------------------------------------------------------- fourth review: submodules (D5, #24, #25)

    def test_vendored_submodule_is_left_out(self):
        """R4 #19 (t9 #48): a third-party submodule under third_party/: no node, lines or commits."""
        lib = self.tmp / "src" / "tplib"
        self.commit(lib, BEA, {"core.py": "import numpy\n\ndef f():\n    return numpy.zeros(3)\n", "requirements.txt": "numpy\n"})
        app = self.tmp / "tpapp"
        self.commit(app, ALEX, {"app.py": 'print("app")\n', "third_party/copied/v.py": "x = 1\ny = 2\n"})
        self.add_submodule(app, lib, "third_party/tplib")
        self.commit(app, ALEX, msg="add")
        artifact, report = self.run_scan(app)
        self.check_shape(artifact)
        self.assertEqual([p["name"] for p in artifact["projects"]], ["tpapp"])
        self.assertEqual(len(artifact["repos"]), 1)
        self.assertNotIn("numpy", self.techs(artifact))
        self.assertEqual(self.projects(artifact)["tpapp"]["languages"]["python"]["code"], 1)  # copied/ is vendored too
        self.assertEqual(report["repos"][0]["vendored_nested"], ["third_party/tplib"])
        self.assertEqual(self.total(artifact, {"tpapp"}), (2, 0))
        # Given directly, the user asked for it: scanned.
        artifact, _ = self.run_scan(app, app / "third_party" / "tplib")
        self.assertIn("numpy", self.techs(artifact))
        self.assertEqual([p["name"] for p in artifact["projects"]], ["tpapp", "tplib"])
        self.assert_shallow_le_full(app, [ALEX])

    def test_submodule_vendored_by_gitattributes_or_rescued(self):
        lib = self.tmp / "src" / "dep"
        self.commit(lib, BEA, {"core.py": "import numpy\n", "requirements.txt": "numpy\n"})
        app = self.tmp / "app"
        self.commit(app, ALEX, {"app.py": "x = 1\n", ".gitattributes": "ext/** linguist-vendored\n"})
        other = self.tmp / "src" / "other"
        self.commit(other, BEA, {"other.py": "y = 1\n"})
        self.add_submodule(app, lib, "ext/dep")
        self.add_submodule(app, other, "lib/other")  # not vendored: a nested repository
        self.commit(app, ALEX, msg="add")
        artifact, report = self.run_scan(app)
        self.assertEqual([p["name"] for p in artifact["projects"]], ["app", "other"])
        self.assertEqual(report["repos"][0]["vendored_nested"], ["ext/dep"])
        write(app, ".gitattributes", "third_party/** linguist-vendored=false\n")
        (app / "third_party").mkdir()
        self.git_as(app, ALEX, "mv", "ext/dep", "third_party/dep")
        self.commit(app, ALEX, msg="rescue")
        artifact, report = self.run_scan(app)
        self.assertEqual([p["name"] for p in artifact["projects"]], ["app", "dep", "other"])  # rescued: nested
        self.assertEqual(report["repos"][0]["vendored_nested"], [])

    def test_submodule_bump_counts_for_the_outer_repository(self):
        """R4 #24 (t6 #39) and #25 (t8 #45): a commit that only bumps a submodule is a change to
        the outer repository; a shallow clone's count never exceeds full history's."""
        lib = self.tmp / "src" / "sublib"
        self.commit(lib, ALEX, {"lib.py": "x = 1\n"})
        app = self.tmp / "supmod"
        self.commit(app, ALEX, {"app.py": "y = 1\n"})
        self.add_submodule(app, lib, "lib")
        self.commit(app, ALEX, msg="add submodule")
        self.commit(app / "lib", ALEX, {"lib.py": "x = 1\nz = 2\n"}, msg="lib change")
        self.commit(app, BEA, msg="bump submodule")
        plain, _ = self.run_scan(app)
        self.assertEqual(self.total(plain, {"supmod"}), (3, 0))
        bea, _ = self.contributor_scan(app, people=[BEA])
        self.assertEqual(bea["commits"], [{"repo": "repo-1", "projects": ["supmod"], "commits": 1, "merges": 0}])
        self.assert_shallow_le_full(app, [ALEX, BEA])
        # A selected sub-folder holding a submodule's gitlink counts that submodule's bumps.
        self.commit(app, ALEX, {"pkg/app2.py": "q = 1\n"})
        self.add_submodule(app, lib, "pkg/inner")
        self.commit(app, ALEX, msg="add inner")
        self.commit(app / "pkg" / "inner", ALEX, {"lib.py": "x = 3\n"}, msg="inner change")
        self.commit(app, BEA, msg="bump inner")
        bea, _ = self.contributor_scan(app / "pkg", people=[BEA])
        self.assertEqual(self.total(bea, {"pkg"}), (1, 0))
        self.assert_shallow_le_full(app, [BEA], subs=("pkg",))

    # ---------------------------------------------------------------- fourth review: non-UTF-8 and odd names (#23)

    def test_non_utf8_and_odd_file_names(self):
        """R4 #23 (t5 #24c), t10 #53: every file counts in both scans; refs and names stay valid text."""
        repo = self.tmp / "latin1"
        repo.mkdir(parents=True)
        self.git_as(repo, ALEX, "init", "-q", "-b", "main")
        for n in (os.fsdecode(b"caf\xe9.py"), "-rf.py", "[x].py", 'quote"d.py', "new\nline.py", "sp ace.py"):
            (repo / n).write_bytes(b"import fastapi\nprint(fastapi)\n")
        write(repo, "requirements.txt", "fastapi\n")
        self.git_as(repo, ALEX, "add", "-A")
        self.git_as(repo, ALEX, "commit", "-q", "-m", "init")
        for artifact, _ in (self.run_scan(repo), self.contributor_scan(repo, people=[ALEX])):
            self.check_shape(artifact)
            node = self.projects(artifact)["latin1"]
            self.assertEqual(node["languages"]["python"], {"files": 6, "code": 12, "comment": 0, "blank": 0}, artifact["scope"])
            self.assertNotIn("skipped_files", node)
            self.assertEqual(self.obs(self.entries(artifact)[("fastapi", "python", "api")])["use"], "found")
            json.dumps(artifact, ensure_ascii=False).encode("utf-8")  # no lone surrogates
            for e in artifact["entries"]:
                for o in e["observations"]:
                    for ev in o["evidence"]:
                        self.assertIsNone(re.search(r"[\x00-\x1f\ud800-\udfff]", ev["ref"]), ev)

    def test_non_utf8_folder_name_is_a_valid_name(self):
        code = self.tmp / "code"
        inner = Path(os.fsdecode(os.fsencode(str(code)) + b"/proj\xff"))
        self.commit(inner, ALEX, {"main.py": "x = 1\n"})
        for artifact, _ in (self.run_scan(code), self.contributor_scan(code, people=[ALEX])):
            self.assertEqual([p["name"] for p in artifact["projects"]], ["code", "proj�"])
            self.assertEqual([r["name"] for r in artifact["repos"]], ["proj�"])
            json.dumps(artifact, ensure_ascii=False).encode("utf-8")

    # ---------------------------------------------------------------- fourth review: enclosing repositories (D7, #26)

    def home_repo(self, gitignore: str | None, track_project: bool) -> Path:
        home = self.tmp / "homeuser-xq"
        if gitignore is not None:
            write(home, ".gitignore", gitignore)
        write(home, ".bashrc", "alias x=y\n")
        project = home / "projects" / "notes-app"
        write(project, "package.json", '{"name": "n", "dependencies": {"express": "^4"}}\n')
        write(project, "index.js", 'const e = require("express");\n')
        self.commit(home, ALEX)
        if gitignore is None and not track_project:
            self.git_as(home, ALEX, "rm", "-r", "-q", "--cached", "projects")
            self.git_as(home, ALEX, "commit", "-q", "-m", "untrack")
        return project

    def test_home_repository_that_ignores_the_folder(self):
        """R4 #26 (t4 #28): the given folder is its own folder outside git, named after itself."""
        project = self.home_repo("*\n!.bashrc\n!.gitignore\n", track_project=False)
        artifact, report = self.run_scan(project)
        self.assertEqual([(r["name"], r["history"]) for r in artifact["repos"]], [("notes-app", "none")])
        self.assertEqual([p["name"] for p in artifact["projects"]], ["notes-app"])
        self.assertIn("express", self.techs(artifact))
        self.assertNotIn("homeuser", json.dumps(artifact))
        self.assertTrue(any("doesn't track it" in n for n in report["notes"]))
        mine, _ = self.contributor_scan(project, people=[ALEX])
        self.assertEqual(mine["repos"][0]["scope"], "all")  # not attributable: rendered separately

    def test_home_repository_tracking_only_dotfiles(self):
        project = self.home_repo(None, track_project=False)
        artifact, _ = self.run_scan(project)
        self.assertEqual([(r["name"], r["history"]) for r in artifact["repos"]], [("notes-app", "none")])
        self.assertNotIn("homeuser", json.dumps(artifact))

    def test_home_repository_tracking_the_folder(self):
        project = self.home_repo(None, track_project=True)
        artifact, _ = self.run_scan(project)
        self.assertEqual([(r["name"], r["history"]) for r in artifact["repos"]], [("notes-app", "full")])
        self.assertEqual([p["name"] for p in artifact["projects"]], ["notes-app"])
        self.assertNotIn("homeuser", json.dumps(artifact))
        mine, _ = self.contributor_scan(project, people=[ALEX])
        self.assertIn("express", self.techs(mine))
        self.assertEqual(self.total(mine, {"notes-app"}), (1, 0))
        self.assertNotIn("homeuser", json.dumps(mine))

    def test_home_repository_tracking_part_of_the_folder(self):
        project = self.home_repo(None, track_project=True)
        write(project, "server.js", 'const e = require("express");\n')  # untracked, not ignored
        artifact, _ = self.run_scan(project)
        self.assertEqual(artifact["repos"][0]["history"], "full")
        self.assertEqual(self.projects(artifact)["notes-app"]["languages"]["javascript"]["files"], 2)

    # ---------------------------------------------------------------- fourth review: tracked folders on the skip list (D6, #22)

    def test_tracked_folders_named_like_build_output_count(self):
        """R4 #22 (t2 #13): internal/env/ and cmd/build/ are source; an untracked env/ isn't read;
        Linguist decides vendor/, and linguist-vendored=false rescues."""
        repo = self.tmp / "envpkg"
        self.commit(repo, ALEX, {"go.mod": "module example.invalid/app\n\ngo 1.22\n",
                                 "internal/env/env.go": 'package env\n\nimport "os"\n\nfunc Get(k string) string { return os.Getenv(k) }\n',
                                 "cmd/build/main.go": "package main\n\nfunc main() {}\n",
                                 "main.go": "package main\n\nfunc helper() {}\n",
                                 "vendor/example.invalid/dep/dep.go": "package dep\n",
                                 "third_party/keep/k.go": "package keep\n",
                                 ".gitattributes": "third_party/keep/** linguist-vendored=false\n"})
        write(repo, "env/lib/site.py", "x = 1\n")  # an untracked virtualenv
        artifact, report = self.run_scan(repo)
        langs = self.projects(artifact)["envpkg"]["languages"]
        self.assertEqual((langs["go"]["files"], "python" in langs), (3, False))  # main, cmd/build, the rescued file
        # Linguist's own rules vendor env/ and vendor/ (as GitHub does); our folder list doesn't drop anything.
        self.assertEqual(self.node(report, "envpkg")["loc_excluded"].get("vendored"), 2)
        mine, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.projects(mine)["envpkg"]["languages"]["go"]["files"], 3)
        write(repo, ".gitattributes", "third_party/keep/** linguist-vendored=false\ninternal/env/** linguist-vendored=false\n")
        self.commit(repo, ALEX, msg="rescue env")
        for artifact, _ in (self.run_scan(repo), self.contributor_scan(repo, people=[ALEX])):
            self.assertEqual(self.projects(artifact)["envpkg"]["languages"]["go"]["files"], 4)

    # ---------------------------------------------------------------- fourth review: --anonymise refs (D8, #27)

    def test_anonymise_also_anonymises_refs(self):
        """R4 #27 (t2 #15)."""
        repo = self.tmp / "anonref"
        self.commit(repo, ALEX, {"clients/acme-portal/package.json": '{"name":"acme-portal","dependencies":{"express":"^4"},'
                                 '"scripts":{"deploy-acme-prod":"astro build"},"devDependencies":{"astro":"^4"}}\n',
                                 "clients/acme-portal/index.js": 'const e = require("express");\n'})
        for extra in (["--anonymise"], ["--anonymise", "--contributor", ALEX[1]]):
            artifact, _ = self.run_scan(repo, extra=extra)
            text = json.dumps(artifact)
            self.assertNotIn("acme", text)
            self.assertNotIn("anonref", text)
            refs = {ev["ref"] for e in artifact["entries"] for o in e["observations"] for ev in o["evidence"]}
            self.assertIn("package.json", refs)
            self.assertTrue(any(re.fullmatch(r"file-\d+\.js", r) for r in refs), refs)

    # ---------------------------------------------------------------- fifth review: fact provenance (D13)

    @staticmethod
    def pkg(deps=None, dev=None, scripts=None) -> str:
        doc = {"name": "demo"}
        if scripts:
            doc["scripts"] = scripts
        if deps:
            doc["dependencies"] = deps
        if dev:
            doc["devDependencies"] = dev
        return json.dumps(doc, indent=2) + "\n"

    def kinds(self, artifact, tech) -> set[str]:
        return {ev["kind"] for e in artifact["entries"] if e["technology"] == tech for o in e["observations"] for ev in o["evidence"]}

    def use_of(self, artifact, tech) -> str | None:
        uses = {o.get("use") for e in artifact["entries"] if e["technology"] == tech for o in e["observations"]
                if o["source"] == "detected"}
        return uses.pop() if len(uses) == 1 else (None if not uses else str(sorted(uses)))

    def test_role_change_and_string_to_code_credit_the_editor(self):
        """R5 #1 (t1 #1, #2, #7b): a token that was text (echo's argument, a string) and becomes
        the fact (a command, an import) on the same line is the editor's fact."""
        repo = self.tmp / "role"
        self.commit(repo, ALEX, {"package.json": self.pkg({"react": "^18"}, dev={"astro": "^4"}, scripts={"build": "echo astro"}),
                                 "requirements.txt": "fastapi\n", "app.py": 'NAME = "fastapi"\n', "a.js": 'const name = "react";\n'})
        self.commit(repo, BEA, {"package.json": self.pkg({"react": "^18"}, dev={"astro": "^4"}, scripts={"build": "astro build"}),
                                "app.py": "import fastapi\n", "a.js": 'const name = "react"; const R = require("react");\n'})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertNotIn("command", self.kinds(alex, "astro"))
        self.assertNotEqual(self.use_of(alex, "fastapi"), "found")
        self.assertNotEqual(self.use_of(alex, "react"), "found")
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual((self.use_of(bea, "fastapi"), self.use_of(bea, "react")), ("found", "found"))
        if "astro" in self.techs(bea):  # a command alone may not detect (D18); if it does, it's Bea's command
            self.assertIn("command", self.kinds(bea, "astro"))
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_command_path_spellings_are_one_fact(self):
        """R5 #2 (t1 #3): a flag added to `./node_modules/.bin/astro build`, then the same tool
        spelled through npx: the command stays Alex's; Bea and Cy introduced nothing."""
        repo = self.tmp / "binpath"
        self.commit(repo, ALEX, {"package.json": self.pkg(dev={"astro": "^4"}, scripts={"build": "./node_modules/.bin/astro build"})})
        self.commit(repo, BEA, {"package.json": self.pkg(dev={"astro": "^4"}, scripts={"build": "./node_modules/.bin/astro build --verbose"})})
        self.commit(repo, CY, {"package.json": self.pkg(dev={"astro": "^4.1"}, scripts={"build": "npx astro build --verbose"})})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual((self.use_of(alex, "astro"), "command" in self.kinds(alex, "astro")), ("found", True))
        for who in (BEA, CY):
            other, _ = self.contributor_scan(repo, people=[who])
            self.assertNotIn("astro", self.techs(other), who)
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_facts_follow_renames_conversions_and_bot_moves(self):
        """R5 #3 (t15 #140, #141; t1 #9; t2 #19): a JS -> TS conversion, a rename with most lines
        rewritten, and a bot's move with a quote reformat keep each import with Alex."""
        repo = self.tmp / "moves"
        self.commit(repo, ALEX, {"package.json": self.pkg({"express": "^4", "react": "^18"}), "requirements.txt": "fastapi\n",
                                 "src/server.js": 'const express = require("express");\nconst app = express();\n'
                                                  'app.get("/", (req, res) => res.send("ok"));\napp.listen(3000);\n',
                                 "app.py": "import fastapi\n\n" + "".join(f"def f{i}():\n    return {i}\n\n" for i in range(4)),
                                 "ui.js": "import React from 'react';\nexport const a = React;\n"})
        self.git_as(repo, BEA, "mv", "src/server.js", "src/server.ts")
        self.git_as(repo, BEA, "mv", "app.py", "main.py")
        self.commit(repo, BEA, {"src/server.ts": 'import express, { Request, Response } from "express";\n'
                                                 'const app: express.Express = express();\n'
                                                 'app.get("/", (req: Request, res: Response) => res.send("ok"));\n'
                                                 'app.listen(Number(process.env.PORT ?? 3000));\n',
                                "main.py": "import fastapi\n\n" + "".join(f"def g{i}():\n    return {i * 2}\n\n" for i in range(4))},
                    msg="convert to TS, rename")
        (repo / "ui.js").unlink()
        self.commit(repo, ("pre-commit-ci[bot]", "66853113+pre-commit-ci[bot]@users.noreply.github.com"),
                    {"web/ui.js": 'import React from "react";\nexport const a = React;\n'}, msg="fmt+move")
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertFalse({"express", "fastapi", "react"} & self.techs(bea), self.techs(bea))
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        for tech in ("express", "fastapi", "react"):
            self.assertEqual((self.use_of(alex, tech), "import" in self.kinds(alex, tech)), ("found", True), tech)
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_section_move_keeps_the_declaration(self):
        """R5 #4 (t10 #101): express moved from devDependencies to dependencies stays Alex's."""
        repo = self.tmp / "devmove"
        self.commit(repo, ALEX, {"package.json": self.pkg({"react": "^18"}, dev={"vitest": "^1", "express": "^4"})})
        self.commit(repo, BEA, {"package.json": self.pkg({"react": "^18", "express": "^4"}, dev={"vitest": "^1"})})
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("express", self.techs(bea))
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertIn("express", self.techs(alex))
        self.assert_shallow_le_full(repo, [ALEX, BEA])

    def test_300_bumps_have_no_step_cap(self):
        """R5 #7 (t10 #106, t5 #62): 300 version bumps by a human and a bot: no cap, so the
        declarations stay Alex's, the bumper gets nothing, and the walk is timed in the report.
        Past the time budget the facts stay as not_checked flags (D14), never dropped or guessed."""
        repo = self.tmp / "bumps300"
        self.commit(repo, ALEX, {"package.json": self.pkg({"express": "^4.0.0", "react": "^18.0.0"})})
        for i in range(1, 301):
            deps = {"express": f"^4.{i}.0", "react": f"^18.{i}.0", **({f"lib{i}": "1"} if i % 7 == 0 else {})}
            self.commit(repo, BEA if i % 2 else BOT, {"package.json": self.pkg(deps)})
        start = time.monotonic()
        alex, report = self.contributor_scan(repo, people=[ALEX])
        took = time.monotonic() - start
        self.assertTrue({"express", "react"} <= self.techs(alex))
        # Attributed to Alex, not flagged: the walk finished. `use` is the actual-use check, the
        # same as the unfiltered scan's: no file imports or runs either, so not_found, not found.
        self.assertEqual(self.flags(report), {})
        plain, _ = self.run_scan(repo)
        for tech in ("express", "react"):
            self.assertEqual((self.use_of(alex, tech), self.use_of(plain, tech)), ("not_found", "not_found"), tech)
        walk = report["repos"][0]["attribution"]["fact_walk"]
        self.assertGreaterEqual(walk["steps"], 300)
        print(f"\n  [300 bumps] scan {took:.2f}s, provenance walk {walk['seconds']}s, {walk['steps']} steps", file=sys.stderr)
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertFalse({"express", "react"} & self.techs(bea))
        saved = history.WALK_BUDGET
        history.WALK_BUDGET = 0.0
        try:
            late, late_report = self.contributor_scan(repo, people=[BEA])
        finally:
            history.WALK_BUDGET = saved
        flags = self.flags(late_report)
        self.assertTrue({"express", "react"} <= set(flags), flags)
        self.assertIn("time_budget", flags["express"])
        self.assertEqual(self.obs(self.entries(late)[("express", "javascript", "api")])["use"], "not_checked")

    def test_reverting_a_revert_and_uncommenting_credit_the_restorer(self):
        """R5 #22 (t1 #12, #13; t10 #105), the documented rule: whoever makes a fact true again
        introduced it."""
        repo = self.tmp / "revert"
        self.commit(repo, ALEX, {"package.json": self.pkg({"react": "^18"}), "requirements.txt": "fastapi\n",
                                 "app.py": "import os\nimport fastapi\n"})
        self.commit(repo, ALEX, {"package.json": self.pkg({"react": "^18", "express": "^4"})})
        self.git_as(repo, BEA, "revert", "--no-edit", "HEAD")
        self.git_as(repo, CY, "revert", "--no-edit", "HEAD")
        self.commit(repo, BEA, {"app.py": "import os\n# import fastapi\n"})
        self.commit(repo, CY, {"app.py": "import os\nimport fastapi\n"})
        cy, _ = self.contributor_scan(repo, people=[CY])
        self.assertIn("express", self.techs(cy))
        self.assertEqual(self.use_of(cy, "fastapi"), "found")
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertNotIn("express", self.techs(alex))
        self.assertNotEqual(self.use_of(alex, "fastapi"), "found")
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertFalse({"express", "fastapi"} & self.techs(bea))

    def test_merge_second_parent_and_cherry_pick(self):
        """t1 #10, #15: a fact merged in from a branch is its author's, not the merger's; a
        cherry-pick keeps the picked commit's author."""
        repo = self.tmp / "merges"
        self.commit(repo, ALEX, {"package.json": self.pkg({"react": "^18"})})
        self.git_as(repo, BEA, "checkout", "-q", "-b", "feat")
        self.commit(repo, BEA, {"package.json": self.pkg({"react": "^18", "express": "^4"})})
        self.git_as(repo, BEA, "checkout", "-q", "-b", "pick", "main")
        self.commit(repo, BEA, {"requirements.txt": "fastapi\n"})
        self.git_as(repo, ALEX, "checkout", "-q", "main")
        self.commit(repo, ALEX, {"README.md": "x\n"})
        self.git_as(repo, CY, "merge", "-q", "--no-ff", "feat", "-m", "merge")
        self.git_as(repo, CY, "cherry-pick", "pick")
        cy, _ = self.contributor_scan(repo, people=[CY])
        self.assertFalse({"express", "fastapi"} & self.techs(cy))
        self.assertEqual(self.total(cy, self.every(cy)), (0, 1))  # the merge; the pick is Bea's commit
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertTrue({"express", "fastapi"} <= self.techs(bea))
        self.assert_shallow_le_full(repo, [BEA, CY])

    def test_several_selected_contributors(self):
        """Facts and commits of several selected identities: each once, whoever of them made it."""
        repo = self.tmp / "team"
        self.commit(repo, ALEX, {"package.json": self.pkg({"express": "^4"})})
        self.commit(repo, BEA, {"package.json": self.pkg({"express": "^4", "react": "^18"})})
        self.commit(repo, CY, {"package.json": self.pkg({"express": "^4.1", "react": "^18.1"})}, msg=f"bump\n\nCo-authored-by: {BEA[0]} <{BEA[1]}>\n")
        ab, _ = self.contributor_scan(repo, people=[ALEX, BEA])
        self.assertTrue({"express", "react"} <= self.techs(ab))
        self.assertEqual(self.total(ab, self.every(ab)), (3, 0))  # Cy's commit is co-authored by Bea: counted once
        ac, _ = self.contributor_scan(repo, people=[ALEX, CY])
        self.assertEqual({"express", "react"} & self.techs(ac), {"express"})
        cy, _ = self.contributor_scan(repo, people=[CY])
        self.assertFalse({"express", "react"} & self.techs(cy))
        self.assert_shallow_le_full(repo, [ALEX, BEA, CY])

    def test_unattributed_fact_keeps_its_observation(self):
        """D14: in a depth-1 clone nobody can be credited with what the cut hides: the observation
        stays, not_checked, with the reason in the report. Full history settles it."""
        repo = self.tmp / "origin" / "svc"
        self.commit(repo, ALEX, {"package.json": self.pkg({"express": "^4"})})
        self.commit(repo, BEA, {"README.md": "docs\n"})
        clone = self.clone(repo, self.tmp / "shallow" / "svc", "--depth", "1")
        part, report = self.contributor_scan(clone, people=[BEA])
        self.assertEqual(self.obs(self.entries(part)[("express", "javascript", "api")])["use"], "not_checked")
        self.assertIn("shallow_boundary", self.flags(report)["express"])
        self.assertEqual(report["repos"][0]["attribution"]["fact_walk"]["unattributed"].get("shallow_boundary"), 1)
        full, full_report = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("express", self.techs(full))
        self.assertEqual(self.flags(full_report), {})
        alex, alex_report = self.contributor_scan(repo, people=[ALEX])
        self.assertIn("express", self.attributed_techs(alex_report))
        self.assertIn("express", self.techs(alex))

    # ---------------------------------------------------------------- fifth review: identities, clones, fingerprints

    def test_explicit_selection_beats_the_bot_list(self):
        """R5 #8 (t2 #17, D15): people whose name or email matches the bot list get their own
        work when selected; bots nobody selected stay nobody's."""
        repo = self.tmp / "humanbot"
        robot, pyup, renovate = ("Bot", "robot@example.invalid"), ("Pat Pyup", "pyup@example.invalid"), ("Renovate Smith", "renovate@example.invalid")
        self.commit(repo, robot, {"a.py": "import os\nprint(os.name)\n"})
        self.commit(repo, pyup, {"b.py": "x = 2\n"})
        self.commit(repo, renovate, {"c.py": "y = 3\n"})
        for who, code in ((robot, 2), (pyup, 1), (renovate, 1)):
            artifact, report = self.contributor_scan(repo, people=[who])
            self.assertEqual((self.total(artifact, self.every(artifact)), self.code(artifact)), ((1, 0), code), who)
        artifact, report = self.contributor_scan(repo, people=[robot, pyup])
        self.assertEqual((self.total(artifact, self.every(artifact)), self.code(artifact)), ((2, 0), 3))
        self.assertEqual(self.node(report, "humanbot")["attribution"]["lines_bots"], 1)  # renovate's, unselected
        listed = {i["email"]: i["bot"] for i in report["repos"][0]["identities"]}
        self.assertEqual(listed, {robot[1]: False, pyup[1]: True, renovate[1]: True})  # the list itself is unchanged

    def test_github_action_identity_is_a_bot(self):
        """R5 #20 (t2 #20): the GitHub Actions default identity's dependency line is nobody's."""
        repo = self.tmp / "ghaction"
        self.commit(repo, ALEX, {"package.json": self.pkg({"react": "^18"})})
        self.commit(repo, ("GitHub Action", "action@github.com"), {"package.json": self.pkg({"react": "^18", "express": "^4"})})
        self.commit(repo, ("actions-user", "actions@github.com"), {"package.json": self.pkg({"react": "^18", "express": "^4", "zod": "^3"})})
        artifact, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual({"react", "express", "zod"} & self.techs(artifact), {"react"})
        listed = {i["email"]: i["bot"] for i in report["repos"][0]["identities"]}
        self.assertEqual(listed, {ALEX[1]: False, "action@github.com": True, "actions@github.com": True})

    def test_amended_rebased_or_picked_copy_counts_once(self):
        """R5 #9 (t2 #22, D16): clones' commits are united by hash and by patch-id: an amended,
        rebased or cherry-picked copy of a commit is one commit; a different change still counts."""
        d0 = self.tmp / "d0"
        self.commit(d0, ALEX, {"a.py": "x = 1\n"})
        self.commit(d0, ALEX, {"b.py": "y = 2\n"})
        d1 = self.clone(d0, self.tmp / "d1")
        self.git_as(d1, ALEX, "commit", "-q", "--amend", "-m", "c2 reworded")
        artifact, report = self.run_scan(d0, d1)
        self.assertEqual(self.total(artifact, self.every(artifact)), (2, 0))
        self.assertTrue(any("copied (amended, rebased or cherry-picked)" in n for n in report["notes"]), report["notes"])
        mine, _ = self.contributor_scan(d0, d1, people=[ALEX])
        self.assertEqual(self.total(mine, self.every(mine)), (2, 0))
        # a rebased copy (onto a new upstream commit) and a cherry-picked copy, plus one real change
        self.commit(d0, BEA, {"c.py": "z = 3\n"})
        d2 = self.clone(d0, self.tmp / "d2")
        self.git_as(d2, ALEX, "reset", "-q", "--hard", "HEAD~2")
        self.git_as(d2, ALEX, "cherry-pick", "main@{1}~1")  # b.py, picked: a copy
        self.commit(d2, CY, {"d.py": "w = 4\n"})  # new
        artifact, _ = self.run_scan(d0, d1, d2)
        self.assertEqual(self.total(artifact, self.every(artifact)), (4, 0))
        cy, _ = self.contributor_scan(d0, d1, d2, people=[CY])
        self.assertEqual(self.total(cy, self.every(cy)), (1, 0))

    def test_fingerprints_are_not_guessable(self):
        """R5 #10 (t8 #82, D17): a folder outside git is fingerprinted by its file list, never its
        path; --anonymise turns every fingerprint into a per-run HMAC; a remote is hashed without
        its credentials."""
        def folder(at: Path) -> Path:
            write(at, "pyproject.toml", '[project]\nname = "loose"\ndependencies = ["fastapi"]\n')
            write(at, "app.py", "import fastapi\n")
            return at
        one, two = folder(self.tmp / "ws" / "client-project"), folder(self.tmp / "elsewhere" / "copy")
        a1, _ = self.run_scan(one)
        a2, _ = self.run_scan(two)
        fp1, fp2 = a1["repos"][0]["fingerprint"], a2["repos"][0]["fingerprint"]
        self.assertEqual(fp1, fp2)  # same files, another place: same value
        for p in (one, two):
            for n in (32, 40, 64):
                self.assertNotEqual(fp1["value"], hashlib.sha256(str(p.resolve()).encode()).hexdigest()[:n])
        write(two, "app.py", "import fastapi\nimport os\n")
        self.assertNotEqual(self.run_scan(two)[0]["repos"][0]["fingerprint"], fp1)
        # --anonymise: an HMAC per run, equal within the artifact
        repo = self.tmp / "gitrepo"
        self.commit(repo, ALEX, {"a.py": "x = 1\n"})
        self.commit(repo, ALEX, {"b.py": "y = 1\n"})
        root = subprocess.run(["git", "-C", str(repo), "rev-list", "--max-parents=0", "HEAD"], capture_output=True, check=True).stdout.decode().strip()
        anon1, _ = self.run_scan(repo, one, extra=["--anonymise"])
        anon2, _ = self.run_scan(repo, one, extra=["--anonymise"])
        values = [r["fingerprint"]["value"] for r in anon1["repos"]]
        self.assertNotIn(root, values)
        self.assertNotIn(fp1["value"], values)
        self.assertNotEqual(values, [r["fingerprint"]["value"] for r in anon2["repos"]])
        both, _ = self.run_scan(one, folder(self.tmp / "third" / "copy"), extra=["--anonymise"])
        self.assertNotEqual(both["repos"][0]["fingerprint"], both["repos"][1]["fingerprint"])  # D28: kept distinct
        self.check_shape(anon1)
        # a shallow clone's remote, with a token in it: hashed without it
        clone = self.clone(repo, self.tmp / "sh" / "gitrepo", "--depth", "1")
        self.git_as(clone, ALEX, "remote", "set-url", "origin", "https://user:ghp_secret@Example.invalid/org/repo.git")
        art, _ = self.run_scan(clone)
        expect = hashlib.sha256(b"example.invalid/org/repo").hexdigest()[:40]
        self.assertEqual(art["repos"][0]["fingerprint"], {"kind": "git-remote-hash", "value": expect})

    # ---------------------------------------------------------------- sixth review

    @staticmethod
    def git_snapshot(repo: Path) -> dict:
        """Every file under .git, byte for byte (content hash, size, mtime): packs, loose objects,
        the index, config, the shallow and promisor files."""
        out = {}
        for dirpath, _dirs, files in os.walk(repo / ".git"):
            for name in files:
                f = Path(dirpath) / name
                st = f.lstat()
                out[f.relative_to(repo).as_posix()] = (hashlib.sha256(f.read_bytes()).hexdigest(), st.st_size, st.st_mtime_ns)
        return out

    def partial_source(self) -> Path:
        src = self.tmp / "pc_src"
        self.commit(src, ALEX, {"requirements.txt": "django\n", "app.py": "import django\n"})
        self.commit(src, BEA, {"app.py": "import django\nx = 1\n"})
        self.commit(src, BEA, {"requirements.txt": "django\nfastapi\n"})
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            self.git_as(src, ALEX, "config", key, "true")
        return src

    def test_partial_clone_is_never_fetched_into(self):
        """R6 #3, #4 (t3 #15b, pc2; D22): scanning a blobless partial clone, with its promisor
        remote reachable or gone, leaves .git byte-identical (no lazy fetch); what needs a missing
        object is flagged, never guessed; the report says it is a partial clone."""
        src = self.partial_source()
        for name, spec in (("blobless", "blob:none"), ("limited", "blob:limit=8"), ("treeless", "tree:0")):
            clone = self.tmp / name / "pc"
            subprocess.run(["git", "clone", "-q", f"--filter={spec}", f"file://{src.as_posix()}", str(clone)],
                           check=True, capture_output=True, env=self.env(ALEX))
            before = self.git_snapshot(clone)
            plain, plain_report = self.run_scan(clone)
            alex, report = self.contributor_scan(clone, people=[ALEX])
            bea, _ = self.contributor_scan(clone, people=[BEA])
            self.assertEqual(self.git_snapshot(clone), before, name)  # nothing fetched, nothing written
            self.check_shape(alex)
            self.assertTrue(report["repos"][0]["partial_clone"], name)
            self.assertTrue(any("partial clone" in n for n in report["notes"]), name)
            self.assertIn("django", self.techs(plain), name)
            bea_report = self.contributor_scan(clone, people=[BEA])[1]
            if name == "limited":  # blobs up to 8 bytes are there: "django\n" can be read, the import's file can't
                self.assertIn("fastapi", self.attributed_techs(bea_report), name)
                self.assertIn("django", self.flags(report), name)  # A's import: its old version is missing
            else:  # older versions are missing: nobody can be credited, each fact is a flag
                self.assertIn("django", self.flags(report), name)
                self.assertNotIn("django", self.attributed_techs(report), name)
                self.assertNotIn("fastapi", self.attributed_techs(bea_report), name)
                self.assertIn("fastapi", self.flags(bea_report), name)
            self.assertLessEqual(self.code(alex) + self.code(bea), self.code(plain), name)
        # the promisor remote gone: the same answers, still nothing written
        shutil.move(str(src), str(self.tmp / "gone"))
        clone = self.tmp / "blobless" / "pc"
        before = self.git_snapshot(clone)
        alex, report = self.contributor_scan(clone, people=[ALEX])
        self.assertEqual(self.git_snapshot(clone), before)
        self.assertIn("django", self.flags(report))

    def test_fact_cache_and_attributes_per_commit(self):
        """R6 #1, #2 (t1 #1, #2, #2b): the blob cache is keyed by path and attributes, and each
        version is read with its own commit's .gitattributes and Linguist's vendored paths."""
        repo = self.tmp / "oid1"
        self.commit(repo, ALEX, {"requirements.txt": "django\nflask\n", "z.txt": "django\nflask\n"})
        (repo / "z.txt").unlink()
        self.commit(repo, BEA, {"requirements.txt": "django\nflask\nsqlalchemy\n", "zz.py": "import flask\n"})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertTrue({"django", "flask"} <= self.techs(alex))
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertFalse({"django"} & self.techs(bea))
        g = self.tmp / "gattr"
        self.commit(g, ALEX, {"requirements.txt": "django\n", "legacy/app.py": "import django\n", "vendor/lib.py": "import django\n\n\nclass Vendored:\n    pass\n"})
        (g / "src").mkdir()
        self.git_as(g, BEA, "mv", "legacy/app.py", "src/app.py")
        self.git_as(g, BEA, "mv", "vendor/lib.py", "src/lib.py")
        self.commit(g, BEA, msg="move")
        self.commit(g, CY, {".gitattributes": "legacy/** linguist-vendored\n"})
        alex, _ = self.contributor_scan(g, people=[ALEX])
        self.assertIn("import", self.kinds(alex, "django"))  # src/app.py: A's own import
        bea, bea_report = self.contributor_scan(g, people=[BEA])
        self.assertIn("import", self.kinds(bea, "django"))  # src/lib.py: third-party code B brought in
        self.assert_shallow_le_full(g, [ALEX, BEA])

    def test_evil_merge_and_several_introducers(self):
        """R6 #5, #6 (t1 #6, t17, t12 #70): an evil merge writing an import that a file main had
        deleted held is the merger's; consolidating two files credits both authors."""
        repo = self.tmp / "evil"
        self.commit(repo, ALEX, {"requirements.txt": "django\n", "legacy.py": "import django\n", "app.py": "x = 1\n"})
        self.git_as(repo, BEA, "checkout", "-q", "-b", "side")
        self.commit(repo, BEA, {"app.py": "x = 2\n"})
        self.git_as(repo, ALEX, "checkout", "-q", "main")
        (repo / "legacy.py").unlink()
        self.commit(repo, ALEX, {"app.py": "x = 3\n"}, msg="drop legacy")
        subprocess.run(["git", "-C", str(repo), "merge", "-q", "--no-edit", "side"], env=self.env(CY), capture_output=True)
        self.commit(repo, CY, {"app.py": "import django\nx = 4\n"}, msg="merge")
        cy, _ = self.contributor_scan(repo, people=[CY])
        self.assertEqual(self.use_of(cy, "django"), "found")
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertNotEqual(self.use_of(alex, "django"), "found")
        amb = self.tmp / "amb2"
        self.commit(amb, CY, {"requirements.txt": "django\n"})
        self.commit(amb, BEA, {"zeta_b.py": 'import django\n\ndef b1():\n    return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"\n'})
        self.commit(amb, ALEX, {"alpha_a.py": 'import django\n\ndef a1():\n    return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n'})
        for f in ("alpha_a.py", "zeta_b.py"):
            (amb / f).unlink()
        self.commit(amb, CY, {"merged.py": "import django\nimport os\n\nX = os.getcwd()\n"}, msg="consolidate")
        for who in (ALEX, BEA):
            art, _ = self.contributor_scan(amb, people=[who])
            self.assertEqual(self.use_of(art, "django"), "found", who)
        cy, _ = self.contributor_scan(amb, people=[CY])
        self.assertNotIn("import", self.kinds(cy, "django"))
        self.assert_shallow_le_full(amb, [ALEX, BEA, CY])

    def test_whole_file_and_moved_config_facts(self):
        """R6 #11, #12 (t13 #74, t12 #71), with D49: a Dockerfile B rewrote stays A's docker;
        [tool.ruff] moved into ruff.toml stays A's ruff when blame traces ruff.toml's lines to the
        table's lines. A one-line table (too short for git to trace a copy) carries no positive
        evidence: B's ruff.toml is B's (it was A's before D49)."""
        block = ('line-length = 100\ntarget-version = "py312"\n'
                 'extend-exclude = ["migrations", "generated_protobufs", "third_party_snapshots"]\n')
        repo = self.tmp / "dfile"
        self.commit(repo, ALEX, {"Dockerfile": 'FROM python:3.11\nCMD ["python", "app.py"]\n',
                                 "pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + block})
        self.commit(repo, BEA, {"Dockerfile": 'FROM python:3.12\nCMD ["python", "-u", "app.py"]\n',
                                "pyproject.toml": '[project]\nname="x"\n', "ruff.toml": block})
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertFalse({"docker", "ruff"} & self.techs(bea), self.techs(bea))
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertTrue({"docker", "ruff"} <= self.techs(alex))
        self.assertEqual(self.kinds(alex, "ruff"), {"file"})
        self.assert_shallow_le_full(repo, [ALEX, BEA])
        short = self.tmp / "dfile-short"
        self.commit(short, ALEX, {"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\nline-length = 100\n'})
        self.commit(short, BEA, {"pyproject.toml": '[project]\nname="x"\n', "ruff.toml": "line-length = 100\n"})
        self.assertIn("ruff", self.techs(self.contributor_scan(short, people=[BEA])[0]))
        self.assertNotIn("ruff", self.techs(self.contributor_scan(short, people=[ALEX])[0]))

    def test_oversized_older_version_is_skipped(self):
        """R6 #15 (t1 #3): B padded app.py past the size cap, C trimmed it: the import is A's."""
        repo = self.tmp / "cap1"
        self.commit(repo, ALEX, {"requirements.txt": "django\n", "app.py": "import django\n"})
        self.commit(repo, BEA, {"app.py": "import django\nX = 1\n# " + "y" * (1024 * 1024 + 10) + "\n"})
        self.commit(repo, CY, {"app.py": "import django\nX = 2\n"})
        alex, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.use_of(alex, "django"), "found")
        self.assertEqual(report["repos"][0]["attribution"]["fact_walk"]["unattributed"], {})
        cy, _ = self.contributor_scan(repo, people=[CY])
        self.assertNotIn("django", self.techs(cy))

    def test_frozen_pins_are_confirmed_before_the_author_filter(self):
        """R6 #8, the scan-ordering half (t4 #21): A's frozen pins are confirmed by B's imports:
        the pins are A's declarations, the imports B's use."""
        repo = self.tmp / "frz2"
        self.commit(repo, ALEX, {"requirements.txt": "django==4.2.1\nfastapi==0.110.0\n"})
        self.commit(repo, BEA, {"app.py": "import fastapi\nimport django\n"})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertTrue({"django", "fastapi"} <= self.techs(alex), self.techs(alex))
        self.assertEqual(self.kinds(alex, "fastapi"), {"package"})
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual(self.use_of(bea, "fastapi"), "found")
        self.assertNotIn("package", self.kinds(bea, "fastapi"))

    def test_folder_fingerprints_include_content(self):
        """R6 #14 (t8 #41b, D28): folders with the same names and sizes but other content differ;
        identical folders get distinct fingerprints within one artifact (a suffix), with or
        without --anonymise."""
        def folder(at: Path, pkg: str) -> Path:
            write(at, "app.py", f"import {pkg}\n")
            write(at, "requirements.txt", f"{pkg}\n")
            return at
        one, two = folder(self.tmp / "ng" / "one", "fastapi"), folder(self.tmp / "ng" / "two", "pandasx")
        art, _ = self.run_scan(one, two)
        fps = [r["fingerprint"] for r in art["repos"]]
        self.assertNotEqual(fps[0], fps[1])
        same = folder(self.tmp / "ng" / "same", "fastapi")
        for extra in ((), ("--anonymise",)):
            art, _ = self.run_scan(one, same, extra=list(extra))
            fps = [r["fingerprint"] for r in art["repos"]]
            self.assertNotEqual(fps[0], fps[1], extra)
            self.check_shape(art)
        alone, _ = self.run_scan(same)
        self.assertEqual(alone["repos"][0]["fingerprint"], self.run_scan(one)[0]["repos"][0]["fingerprint"])

    # ---------------------------------------------------------------- seventh review (D31-D35, D38)

    FASTAPI_APP = "from fastapi import FastAPI\napp = FastAPI()\n"

    @staticmethod
    def stable(artifact) -> str:
        """The artifact as bytes, without the one field that is a clock reading."""
        return json.dumps({k: v for k, v in artifact.items() if k != "generated_at"}, indent=2, sort_keys=True)

    def fastapi_api_repo(self) -> Path:
        """Alex's api/ holds one commit and FastAPI; web/ is Bea's."""
        repo = self.tmp / "shop"
        self.commit(repo, ALEX, {"api/main.py": self.FASTAPI_APP, "api/requirements.txt": "fastapi\n"})
        self.commit(repo, BEA, {"web/index.js": 'const e = require("express");\n', "web/package.json": '{"dependencies": {"express": "4"}}\n'})
        return repo

    def test_staged_deletion_never_changes_folder_membership(self):
        """R7 #1 (D31): staging the removal of api/'s only tracked files and adding an untracked
        Django draft changes nothing: one commit, FastAPI, scope contributors, no Django."""
        repo = self.fastapi_api_repo()
        before, _ = self.contributor_scan(repo / "api", people=[ALEX])
        self.git_as(repo, ALEX, "rm", "-q", "-r", "api")
        write(repo, "api/draft.py", "import django\n")
        write(repo, "api/requirements.txt", "django\n")  # untracked now
        after, report = self.contributor_scan(repo / "api", people=[ALEX])
        self.check_shape(after)
        self.assertEqual(self.stable(after), self.stable(before))
        self.assertEqual((after["repos"][0]["scope"], after["repos"][0]["history"]), ("contributors", "full"))
        self.assertEqual(self.total(after, self.every(after)), (1, 0))
        self.assertIn("fastapi", self.techs(after))
        self.assertNotIn("django", self.techs(after))
        # The unfiltered scan reads the working tree by design: the folder is still the repo's (index or commit).
        plain, _ = self.run_scan(repo / "api")
        self.assertEqual(plain["repos"][0]["history"], "full")
        self.assertIn("django", self.techs(plain))

    def test_kept_on_disk_staged_addition_and_untracked_folders(self):
        """R7 #1 neighbours: `git rm --cached` keeps the files on disk (same answer); a folder that
        only the index holds (a staged addition) or only the working tree holds (untracked) isn't
        in the scanned commit: a contributor scan reads it as a folder outside git; an unfiltered
        scan, which reads the working tree, keeps the staged one in the repository."""
        repo = self.fastapi_api_repo()
        before, _ = self.contributor_scan(repo / "api", people=[ALEX])
        self.git_as(repo, ALEX, "rm", "-q", "-r", "--cached", "api")
        self.assertEqual(self.stable(self.contributor_scan(repo / "api", people=[ALEX])[0]), self.stable(before))
        write(repo, "staged/x.py", "import flask\n")
        self.git_as(repo, ALEX, "add", "staged")
        write(repo, "loose/y.py", "import httpx\n")
        for folder in ("staged", "loose"):
            mine, report = self.contributor_scan(repo / folder, people=[ALEX])
            self.assertEqual((mine["repos"][0]["history"], mine["repos"][0]["scope"]), ("none", "all"), folder)
            self.assertTrue(any("doesn't track it in the scanned commit" in n for n in report["notes"]), folder)
        plain, _ = self.run_scan(repo / "staged")
        self.assertEqual(plain["repos"][0]["history"], "full")

    def test_uncommitted_mailmap_never_moves_work(self):
        """R7 #2 (D31): a working-tree .mailmap mapping Alex to Bea changes nothing; neighbours: a
        staged one, one from repository config (mailmap.file, mailmap.blob) or global config."""
        repo = self.fastapi_api_repo()
        alex0, _ = self.contributor_scan(repo, people=[ALEX])
        bea0, _ = self.contributor_scan(repo, people=[BEA])
        hostile = f"{BEA[0]} <{BEA[1]}> <{ALEX[1]}>\n"
        write(repo, ".mailmap", hostile)
        self.assertEqual(self.stable(self.contributor_scan(repo, people=[ALEX])[0]), self.stable(alex0))
        self.git_as(repo, ALEX, "add", ".mailmap")
        self.assertEqual(self.stable(self.contributor_scan(repo, people=[ALEX])[0]), self.stable(alex0))
        write(self.tmp, "hostile.mailmap", hostile)
        blob = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", str(self.tmp / "hostile.mailmap")],
                              check=True, capture_output=True, env=self.env(ALEX)).stdout.decode().strip()
        self.git_as(repo, ALEX, "config", "mailmap.file", str(self.tmp / "hostile.mailmap"))
        self.git_as(repo, ALEX, "config", "mailmap.blob", blob)
        write(self.tmp, "global.gitconfig", f"[mailmap]\n\tfile = {self.tmp / 'hostile.mailmap'}\n")
        with patched_env(GIT_CONFIG_GLOBAL=str(self.tmp / "global.gitconfig"), GIT_CONFIG_SYSTEM=str(self.tmp / "global.gitconfig")):
            alex, _ = self.contributor_scan(repo, people=[ALEX])
            bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual((self.stable(alex), self.stable(bea)), (self.stable(alex0), self.stable(bea0)))
        self.assertIn("fastapi", self.techs(alex))
        self.assertNotIn("fastapi", self.techs(bea))

    def test_committed_mailmap_is_the_identity_map(self):
        """R7 #2 neighbours: the .mailmap committed at HEAD maps Alex's old address (commits and
        co-author trailers) to Alex; one deleted before HEAD maps nothing; an unfiltered scan's
        identity list uses the committed map too."""
        repo = self.tmp / "mm"
        old = ("Alex Old", "alex.old@example.invalid")
        self.commit(repo, old, {"api/main.py": self.FASTAPI_APP, "api/requirements.txt": "fastapi\n"})
        self.commit(repo, BEA, {"web/a.py": "x = 1\n"}, msg=f"web\n\nCo-authored-by: {old[0]} <{old[1]}>\n")
        self.commit(repo, ALEX, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{old[1]}>\n"})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (3, 0))  # old address, co-authored, own
        self.assertIn("fastapi", self.techs(alex))
        write(repo, ".mailmap", "")  # an uncommitted emptying changes nothing
        plain, report = self.run_scan(repo)
        self.assertNotIn(old[1], [i["email"] for i in report["repos"][0]["identities"]])
        (repo / ".mailmap").unlink()
        self.commit(repo, ALEX, msg="drop mailmap")
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (2, 0))  # .mailmap and its removal only
        self.assertNotIn("fastapi", self.techs(alex))

    def test_contributor_scan_is_a_pure_function_of_the_commit(self):
        """D31: every mutable input made hostile gives a byte-identical contributor artifact:
        staged deletion and addition, untracked files, a working-tree .mailmap, .gitattributes and
        .git-blame-ignore-revs, $GIT_DIR/info/attributes, info/grafts and a replace ref, global and
        system config (mailmap.file, blame.ignoreRevsFile, core.attributesFile, diff.renames,
        log.showRoot) and the same keys in the repository's own config."""
        repo = self.tmp / "pure"
        old = ("Alex Old", "alex.old@example.invalid")
        self.commit(repo, ALEX, {"api/main.py": self.FASTAPI_APP, "api/requirements.txt": "fastapi\n",
                                 ".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{old[1]}>\n", ".gitattributes": "docs/** linguist-documentation\n",
                                 "docs/conf.py": "import sphinx\n"})
        self.commit(repo, old, {"web/index.js": 'const e = require("express");\n', "web/package.json": '{"dependencies": {"express": "4"}}\n'})
        self.commit(repo, BEA, {"api/extra.py": "import httpx\n", "api/requirements.txt": "fastapi\nhttpx\n"})
        self.commit(repo, BEA, {"api/main.py": "from fastapi import FastAPI\napp  =  FastAPI()\n"})
        fmt = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, check=True).stdout.decode().strip()
        self.commit(repo, ALEX, {".git-blame-ignore-revs": fmt + "\n"})
        self.git_as(repo, ALEX, "mv", "api/extra.py", "api/moved.py")
        self.commit(repo, BEA, msg="rename")
        commits = subprocess.run(["git", "-C", str(repo), "rev-list", "HEAD"], capture_output=True, check=True).stdout.decode().split()
        scans = lambda: [self.stable(self.contributor_scan(*paths, people=who)[0])  # noqa: E731
                         for paths in ((repo,), (repo / "api", repo / "web")) for who in ([ALEX], [BEA], [old])]
        reference = scans()
        _, ref_report = self.run_scan(repo)
        # --- every mutable input made hostile
        self.git_as(repo, ALEX, "rm", "-q", "--cached", "api/main.py")      # staged deletion, kept on disk
        self.git_as(repo, ALEX, "rm", "-q", "web/index.js")                 # staged deletion, gone from disk
        write(repo, "api/new.py", "import django\n")
        self.git_as(repo, ALEX, "add", "api/new.py")                        # staged addition
        write(repo, "web/draft.js", 'const k = require("koa");\n')        # untracked
        write(repo, "cli/main.go", 'package main\nimport "github.com/spf13/cobra"\n')
        write(repo, ".mailmap", f"{BEA[0]} <{BEA[1]}> <{ALEX[1]}>\n{BEA[0]} <{BEA[1]}> <{old[1]}>\n")
        write(repo, ".gitattributes", "* linguist-vendored\n")
        write(repo, ".git-blame-ignore-revs", "".join(c + "\n" for c in commits))
        (repo / ".git" / "info").mkdir(exist_ok=True)
        write(repo, ".git/info/attributes", "* linguist-vendored\n*.py linguist-language=Ruby\n")
        write(repo, ".git/info/grafts", commits[1] + "\n")  # makes the second-newest commit a root
        bea_copy = subprocess.run(["git", "-C", str(repo), "commit-tree", f"{commits[-1]}^{{tree}}", "-m", "replaced"],
                                  capture_output=True, check=True, env=self.env(BEA)).stdout.decode().strip()
        self.git_as(repo, ALEX, "replace", commits[-1], bea_copy)
        write(self.tmp, "hostile/mailmap", f"{BEA[0]} <{BEA[1]}> <{ALEX[1]}>\n")
        write(self.tmp, "hostile/revs", "".join(c + "\n" for c in commits))
        write(self.tmp, "hostile/attrs", "* linguist-vendored\n")
        config = (f"[mailmap]\n\tfile = {self.tmp / 'hostile/mailmap'}\n[blame]\n\tignoreRevsFile = {self.tmp / 'hostile/revs'}\n"
                  f"\tmarkUnblamableLines = true\n[core]\n\tattributesFile = {self.tmp / 'hostile/attrs'}\n\tquotePath = true\n"
                  f"[diff]\n\trenames = false\n\tcontext = 0\n\tnoprefix = true\n[log]\n\tshowRoot = false\n\tfollow = true\n"
                  f"[i18n]\n\tlogOutputEncoding = ISO-8859-1\n[trailer]\n\tseparators = :=\n")
        write(self.tmp, "hostile/gitconfig", config)
        for line in config.replace("\t", "").splitlines():
            if line.startswith("["):
                section = line.strip("[]")
            else:
                key, value = (s.strip() for s in line.split("=", 1))
                self.git_as(repo, ALEX, "config", f"{section}.{key}", value)
        with patched_env(GIT_CONFIG_GLOBAL=str(self.tmp / "hostile/gitconfig"),
                         GIT_CONFIG_SYSTEM=str(self.tmp / "hostile/gitconfig")):
            hostile = scans()
            _, report = self.run_scan(repo)
        for got, want in zip(hostile, reference):
            self.assertEqual(got, want)
        # An unfiltered scan reads the working tree by design, but its identities are the commit's.
        self.assertEqual(report["repos"][0]["identities"], ref_report["repos"][0]["identities"])

    def diverged_pair(self) -> tuple[Path, Path, Path]:
        """left and right: clones of one shop, diverged. The shared commit by Alex touches api/
        only; each clone then gets a commit of its own."""
        src = self.tmp / "d-src"
        self.commit(src, CY, {"api/base.py": "x = 0\n", "web/base.ts": "export const w = 0;\n"})
        self.commit(src, ALEX, {"api/main.py": self.FASTAPI_APP}, msg="api work")
        left, right = self.clone(src, self.tmp / "co" / "left"), self.clone(src, self.tmp / "co" / "right")
        self.commit(left, CY, {"web/l.ts": "export const l = 1;\n"}, msg="left")
        self.commit(right, CY, {"api/r.py": "r = 1\n"}, msg="right")
        return src, left, right

    def test_shared_commit_counts_where_it_qualifies(self):
        """R7 #3 (D32): across two diverged checkouts, `left/web right/api` and the reverse both
        give Alex his one commit: it touches only api/, so it counts in right whatever the order."""
        _src, left, right = self.diverged_pair()
        for paths in ((left / "web", right / "api"), (right / "api", left / "web")):
            alex, _ = self.contributor_scan(*paths, people=[ALEX])
            self.check_shape(alex)
            self.assertEqual(self.total(alex, self.every(alex)), (1, 0), paths)
            self.assertEqual({r["name"] for r in alex["repos"] if any(c["repo"] == r["id"] for c in alex["commits"])}, {"api"})
            plain, _ = self.run_scan(*paths)
            # base (qualifies in both: counted once, where the given path sorts first, D43:
            # left/web, whatever the order), api work (right only), left, right
            self.assertEqual(self.total(plain, self.every(plain)), (4, 0), paths)
            self.assertEqual((self.total(plain, {"api"}), self.total(plain, {"web"})), ((2, 0), (2, 0)), paths)

    def test_shared_commits_are_independent_of_input_order(self):
        """R7 #3 neighbour: every permutation of three checkouts' folders gives the same totals,
        overall and per repository where a commit qualifies in one place only."""
        import itertools
        _src, left, right = self.diverged_pair()
        third = self.clone(self.tmp / "d-src", self.tmp / "co" / "third")
        self.commit(third, ALEX, {"web/t.ts": "export const t = 1;\n"}, msg="third")
        folders = [left / "web", right / "api", third / "web"]
        seen = set()
        for people in ([ALEX], [CY], [ALEX, CY], None):
            results = set()
            for perm in itertools.permutations(folders):
                art = self.contributor_scan(*perm, people=people)[0] if people else self.run_scan(*perm)[0]
                names = {r["id"]: r["name"] for r in art["repos"]}
                per_name = tuple(sorted((names[c["repo"]], c["commits"]) for c in art["commits"]))
                results.add((self.total(art, self.every(art)), per_name if people == [ALEX] else ()))
            self.assertEqual(len(results), 1, (people, results))
            seen |= results
        self.assertIn(((2, 0), (("api", 1), ("web", 1))), seen)  # Alex: api work (right), third

    def test_identical_patches_by_two_authors_are_two_commits(self):
        """R7 #3 neighbours (D32): the same patch written independently by Alex in left and Bea in
        right is two commits; the same author's copy with another author date is two commits; a
        cherry-pick (same patch, author and author date) is one, counted where it qualifies."""
        src = self.tmp / "p-src"
        self.commit(src, CY, {"api/base.py": "x = 0\n", "web/base.ts": "export const w = 0;\n"})
        left, right = self.clone(src, self.tmp / "pp" / "left"), self.clone(src, self.tmp / "pp" / "right")
        self.commit(left, ALEX, {"api/same.py": "same = 1\n"}, msg="same")
        self.commit(right, BEA, {"api/same.py": "same = 1\n"}, msg="same")
        both, _ = self.contributor_scan(left, right, people=[ALEX, BEA])
        self.assertEqual(self.total(both, self.every(both)), (2, 0))
        self.commit(left, ALEX, {"api/redo.py": "redo = 1\n"}, msg="redo")
        self.commit(right, ALEX, {"api/redo.py": "redo = 1\n"}, msg="redo")  # same patch, a later author date
        alex, _ = self.contributor_scan(left, right, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (3, 0))
        self.commit(left, ALEX, {"web/pick.ts": "export const p = 1;\n"}, msg="pick")
        pick = subprocess.run(["git", "-C", str(left), "rev-parse", "HEAD"], capture_output=True, check=True).stdout.decode().strip()
        self.git_as(right, ALEX, "fetch", "-q", str(left), pick)
        self.git_as(right, ALEX, "cherry-pick", pick)
        for paths in ((left / "api", right / "web"), (right / "web", left / "api")):
            alex, _ = self.contributor_scan(*paths, people=[ALEX])
            names = {r["id"]: r["name"] for r in alex["repos"]}
            self.assertIn(("web", 1), {(names[c["repo"]], c["commits"]) for c in alex["commits"]}, paths)

    def test_unreadable_partial_clone_stays_incomplete(self):
        """R7 #4 (D33): a --filter=tree:0 --no-checkout clone holds Alex's commit but not its
        trees: the repository and its folder stay, flagged incomplete, never "no work"."""
        src = self.partial_source()
        clone = self.tmp / "tl" / "pc"
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=tree:0", f"file://{src.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=self.env(ALEX))
        before = self.git_snapshot(clone)
        alex, report = self.contributor_scan(clone, people=[ALEX])
        self.check_shape(alex)
        self.assertEqual([(r["name"], r.get("incomplete")) for r in alex["repos"]], [("pc", "missing_objects")])
        self.assertEqual([p["name"] for p in alex["projects"]], ["pc"])
        self.assertLessEqual(self.total(alex, self.every(alex))[0], 1)  # a lower bound of the truth (1)
        plain, _ = self.run_scan(clone)
        self.assertEqual(plain["repos"][0].get("incomplete"), "missing_objects")
        self.assertEqual(self.git_snapshot(clone), before)

    def test_incomplete_neighbours(self):
        """R7 #4 neighbours: a blobless clone whose committed .mailmap is missing (identities
        unknown: nothing is credited, flagged), HEAD naming a missing commit (unreadable), the
        walk's time budget running out (time_budget), and a healthy repository (no flag)."""
        src = self.tmp / "mm_src"
        self.commit(src, ALEX, {"requirements.txt": "django\n", "app.py": "import django\n",
                                ".mailmap": f"{ALEX[0]} <{ALEX[1]}> <alex.old@example.invalid>\n"})
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            self.git_as(src, ALEX, "config", key, "true")
        healthy, _ = self.contributor_scan(src, people=[ALEX])
        self.assertNotIn("incomplete", healthy["repos"][0])
        clone = self.tmp / "bl" / "pc"
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=blob:none", f"file://{src.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=self.env(ALEX))
        alex, report = self.contributor_scan(clone, people=[ALEX])
        self.check_shape(alex)
        self.assertEqual(alex["repos"][0].get("incomplete"), "missing_objects")
        self.assertEqual((alex["commits"], [p["name"] for p in alex["projects"]]), ([], ["pc"]))
        self.assertNotIn("django", self.attributed_techs(report))
        broken = self.tmp / "broken"
        self.commit(broken, ALEX, {"app.py": "x = 1\n"})
        write(broken, ".git/refs/heads/main", "0123456789abcdef0123456789abcdef01234567\n")
        for art in (self.contributor_scan(broken, people=[ALEX])[0], self.run_scan(broken)[0]):
            self.check_shape(art)
            self.assertEqual(([r.get("incomplete") for r in art["repos"]], [p["name"] for p in art["projects"]]),
                             (["unreadable"], ["broken"]))
        saved = history.WALK_BUDGET
        history.WALK_BUDGET = 0.0
        try:
            timed, report = self.contributor_scan(src, people=[ALEX])
        finally:
            history.WALK_BUDGET = saved
        self.assertEqual(timed["repos"][0].get("incomplete"), "time_budget")
        self.assertIn("django", self.flags(report))

    def test_unreadable_move_source_gives_no_definite_credit(self):
        """R7 #5 (D33), end to end: Alex's oversized file held the import; Bea moved its two lines
        into a small file and deleted it: no definite credit for Bea, and the walk reports it."""
        repo = self.tmp / "mv"
        big = "# " + "y" * (1024 * 1024 + 10) + "\n"
        self.commit(repo, CY, {"requirements.txt": "fastapi\n"})
        self.commit(repo, ALEX, {"big.py": self.FASTAPI_APP + big})
        (repo / "big.py").unlink()
        self.commit(repo, BEA, {"small.py": self.FASTAPI_APP})
        bea, report = self.contributor_scan(repo, people=[BEA])
        self.assertNotIn("fastapi", self.attributed_techs(report))
        self.assertIn("fastapi", self.flags(report))
        self.assertEqual(report["repos"][0]["attribution"]["fact_walk"]["unattributed"], {"unreadable_history": 1})
        self.assertNotIn("starlette", self.techs(bea))

    def test_consolidation_into_an_existing_file_credits_the_original_author(self):
        """R7 #6 (D34) as refined by D40, end to end: Cy moved Alex's FastAPI function, with its
        own `from fastapi import` line, into Bea's file, which kept its import: Alex and Bea both
        get FastAPI. A moved function without a line of the fact moves nothing (Bea alone)."""
        fn_a = ("def alex_builds_the_application(argument_value):\n    from fastapi import FastAPI\n"
                "    return FastAPI(title=str(argument_value * 2 + 1000000))\n")
        fn_plain = "def alex_function_with_a_long_name(argument_value):\n    return argument_value * 2 + 1000000\n"
        fn_b = "def bea_function_with_another_long_name(other_value):\n    return other_value - 3 + 2000000\n"
        for moved, credited in ((fn_a, {ALEX, BEA}), (fn_plain, {BEA})):
            repo = self.tmp / ("cons" if moved is fn_a else "cons-plain")
            self.commit(repo, BEA, {"requirements.txt": "fastapi\n"})
            self.commit(repo, ALEX, {"alex.py": "import os\n\n" + moved})
            self.commit(repo, BEA, {"bea.py": "from fastapi import FastAPI\n\n" + fn_b})
            (repo / "alex.py").unlink()
            self.commit(repo, CY, {"bea.py": "from fastapi import FastAPI\n\n" + fn_b + "\n" + moved})
            for who in (ALEX, BEA, CY):
                _, report = self.contributor_scan(repo, people=[who])
                self.assertEqual("fastapi" in self.attributed_techs(report), who in credited, (repo.name, who))

    def test_attribute_only_changes_are_transitions(self):
        """R7 #7, #8 (D35), end to end: Alex added the import, Bea vendored the file, Cy
        unvendored it: Cy gets FastAPI, Alex doesn't. A macro-vendored file moved out of the
        vendored folder by Bea is Bea's, not Alex's."""
        repo = self.tmp / "attr"
        self.commit(repo, BEA, {"requirements.txt": "fastapi\n"})
        self.commit(repo, ALEX, {"lib/app.py": "import fastapi\n"})
        self.commit(repo, BEA, {".gitattributes": "lib/** linguist-vendored\n"})
        self.commit(repo, CY, {".gitattributes": "# none\n"})
        self.assertIn("fastapi", self.attributed_techs(self.contributor_scan(repo, people=[CY])[1]))
        self.assertNotIn("fastapi", self.attributed_techs(self.contributor_scan(repo, people=[ALEX])[1]))
        macro = self.tmp / "macro"
        self.commit(macro, CY, {"requirements.txt": "fastapi\n", ".gitattributes": "[attr]external linguist-vendored\nthird/** external\n"})
        self.commit(macro, ALEX, {"third/app.py": "import fastapi\n"})
        (macro / "src").mkdir()
        self.git_as(macro, BEA, "mv", "third/app.py", "src/app.py")
        self.commit(macro, BEA, msg="move")
        self.assertNotIn("fastapi", self.attributed_techs(self.contributor_scan(macro, people=[ALEX])[1]))
        self.assertIn("fastapi", self.attributed_techs(self.contributor_scan(macro, people=[BEA])[1]))

    def test_bot_edited_line_keeps_its_human_author(self):
        """R7 #11 (D38): Alex's one line, version-bumped by Dependabot, stays Alex's line (1, not
        0); selected explicitly, Dependabot is a person and the line is its (D15); a line the bot
        added is nobody's."""
        repo = self.tmp / "botloc"
        self.commit(repo, ALEX, {"deps.py": 'FASTAPI = "0.110.0"\n'})
        self.commit(repo, BOT, {"deps.py": 'FASTAPI = "0.115.0"\n'})
        alex, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.code(alex), 1)
        bot, _ = self.contributor_scan(repo, people=[BOT])
        self.assertEqual(self.code(bot), 1)
        self.commit(repo, BOT, {"deps.py": 'FASTAPI = "0.115.0"\nHTTPX = "0.27.0"\n'})
        alex, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.code(alex), 1)
        self.assertEqual(self.node(report, "botloc")["attribution"]["lines_bots"], 1)

    # ---------------------------------------------------------------- eighth review (D39-D44)

    def one_repo(self, path: Path, who=ALEX) -> Path:
        """t5's mk_one: a FastAPI app in two commits by `who`."""
        self.commit(path, who, {"requirements.txt": "fastapi\n", "main.py": self.FASTAPI_APP})
        self.commit(path, who, {"util.py": "x = 1\n"})
        return path

    @staticmethod
    def repo_flags(artifact) -> list:
        return sorted((r["name"], r.get("incomplete")) for r in artifact["repos"])

    @staticmethod
    def rev(repo: Path, rev: str = "HEAD") -> str:
        return subprocess.run(["git", "-C", str(repo), "rev-parse", rev], capture_output=True, check=True).stdout.decode().strip()

    def refused_repos(self) -> dict:
        """t5 #30, #31, #31b, #32: repositories git refuses to open."""
        cases = {}
        r30 = self.one_repo(self.tmp / "refused" / "r30")
        self.git_as(r30, ALEX, "config", "core.repositoryformatversion", "1")
        self.git_as(r30, ALEX, "config", "extensions.futurething", "yes")
        cases["r30"] = r30
        src = self.one_repo(self.tmp / "src31")
        r31 = self.tmp / "refused" / "r31"
        r31.mkdir(parents=True)
        for f in ("requirements.txt", "main.py", "util.py"):
            shutil.copy(src / f, r31 / f)
        write(r31, ".git", f"gitdir: {(self.tmp / 'gone' / '.git' / 'modules' / 'r31').as_posix()}\n")
        cases["r31"] = r31
        main = self.one_repo(self.tmp / "r31m")
        wt = self.tmp / "refused" / "r31w"
        self.git_as(main, ALEX, "worktree", "add", "-q", str(wt), "-b", "w")
        shutil.move(str(main), str(self.tmp / "r31m-moved"))
        cases["r31w"] = wt
        r32 = self.one_repo(self.tmp / "refused" / "r32")
        write(r32, ".git/HEAD", "garbage\n")
        cases["r32"] = r32
        return cases

    def test_repository_git_refuses_stays_unreadable(self):
        """R8 P1-1 (t5 #30, #31, #31b, #32, #38; t11 #30b; D39): git refuses to open the
        repository (an unknown extension, a gitfile pointing nowhere, a linked worktree whose main
        repository moved, a garbage HEAD). It stays, `incomplete: unreadable`, in both scopes,
        with its folder: never "no work", never left out, no commits claimed, nothing written."""
        for name, path in self.refused_repos().items():
            before = self.git_snapshot(path) if (path / ".git").is_dir() else None
            alex, report = self.contributor_scan(path, people=[ALEX])
            self.check_shape(alex)
            self.assertEqual(self.repo_flags(alex), [(name, "unreadable")], name)
            self.assertEqual([p["name"] for p in alex["projects"]], [name], name)
            self.assertEqual(alex["commits"], [], name)
            self.assertFalse(any("left out" in n for n in report["notes"]), name)
            plain, plain_report = self.run_scan(path)
            self.check_shape(plain)
            self.assertEqual(self.repo_flags(plain), [(name, "unreadable")], name)
            self.assertEqual((plain["commits"], plain_report["repos"][0]["incomplete"]), ([], "unreadable"), name)
            if before is not None:
                self.assertEqual(self.git_snapshot(path), before, name)
        # t5 #38: next to a healthy repository, both stay; only the refused one is flagged
        port = self.tmp / "port38"
        self.one_repo(port / "good")
        shutil.copytree(self.tmp / "refused" / "r30", port / "refused", symlinks=True)
        for who in (ALEX, BEA):
            art, _ = self.contributor_scan(port, people=[who])
            self.check_shape(art)
            self.assertIn(("refused", "unreadable"), self.repo_flags(art), who)
        alex, _ = self.contributor_scan(port, people=[ALEX])
        self.assertEqual(self.repo_flags(alex), [("good", None), ("refused", "unreadable")])
        self.assertEqual(self.total(alex, self.every(alex)), (2, 0))

    def test_unborn_head_is_empty_and_a_failure_is_never_unborn(self):
        """D39 neighbours: an unborn HEAD (nothing committed yet, or an orphan branch checked out)
        is genuinely empty: left out of a contributor scan, unflagged in an unfiltered one. A
        broken branch ref, a format version git doesn't know and a garbage HEAD inside an
        enclosing repository (git must not climb to it: the inner folder isn't the outer's) are
        unreadable, never unborn."""
        unborn = self.tmp / "unborn"
        unborn.mkdir()
        self.git_as(unborn, ALEX, "init", "-q", "-b", "main")
        write(unborn, "app.py", "import django\n")
        orphan = self.one_repo(self.tmp / "orphan")
        self.git_as(orphan, ALEX, "checkout", "-q", "--orphan", "fresh")
        for path in (unborn, orphan):
            alex, report = self.contributor_scan(path, people=[ALEX])
            self.assertEqual(alex["repos"], [], path.name)
            self.assertTrue(any("no commit at HEAD" in n for n in report["notes"]), path.name)
            plain, _ = self.run_scan(path)
            self.assertEqual(self.repo_flags(plain), [(path.name, None)], path.name)
        broken = self.one_repo(self.tmp / "brokenref")
        write(broken, ".git/refs/heads/main", "not-a-commit\n")
        version = self.one_repo(self.tmp / "version")
        self.git_as(version, ALEX, "config", "core.repositoryformatversion", "99")
        outer = self.tmp / "outer"
        self.commit(outer, BEA, {"README.md": "outer\n", "bea.py": "import flask\n", "requirements.txt": "flask\n"})
        inner = self.one_repo(outer / "inner")
        write(inner, ".git/HEAD", "garbage\n")
        for path in (broken, version, inner):
            for art in (self.contributor_scan(path, people=[ALEX])[0], self.run_scan(path)[0]):
                self.check_shape(art)
                self.assertEqual(self.repo_flags(art), [(path.name, "unreadable")], path.name)
                self.assertEqual(art["commits"], [], path.name)
                self.assertNotIn("flask", self.techs(art), path.name)
        bea, _ = self.contributor_scan(outer, people=[BEA])
        self.assertEqual(self.repo_flags(bea), [("inner", "unreadable"), ("outer", None)])
        self.assertEqual(self.total(bea, self.every(bea)), (1, 0))

    def test_shallow_cut_holding_the_work_is_kept(self):
        """R8 P1-2 (t13 #18, t12 #15; D39): a depth-1 clone whose cut hides Alex's only commit and
        lines, given whole or through its sub-folder: it stays (history shallow, its lines
        unattributed: a lower bound), never "no work"."""
        src = self.tmp / "sh18"
        self.commit(src, ALEX, {"api/a.py": "x = 1\ny = 2\n"})
        self.commit(src, BEA, {"api/z.py": "z = 1\n"})
        clone = self.clone(src, self.tmp / "c" / "sh18", "--depth", "1")
        up = self.tmp / "up15"
        self.commit(up, ALEX, {"a.py": "a1 = 1\na2 = 2\na3 = 3\n"})
        self.commit(up, BEA, {"b.py": "b = 1\n"})
        self.commit(up, BEA, {"c.py": "c = 1\n"})
        up_clone = self.clone(up, self.tmp / "c" / "up15", "--depth", "1")
        for paths in ((clone,), (clone / "api",), (up_clone,)):
            alex, report = self.contributor_scan(*paths, people=[ALEX])
            self.check_shape(alex)
            self.assertEqual([(r["history"], r.get("incomplete")) for r in alex["repos"]], [("shallow", None)], paths)
            self.assertEqual(len(alex["projects"]), 1, paths)
            self.assertGreater(alex["projects"][0].get("skipped_files", 0), 0, paths)
            self.assertFalse(any("left out" in n for n in report["notes"]), paths)
            self.assertEqual(self.code(alex), 0, paths)  # nothing is credited past the cut

    def test_shallow_cut_holding_nothing_is_empty(self):
        """D39 neighbour: a shallow clone cut at a commit whose tree is empty, then Bea's work
        only: the cut hides no line or fact, so Alex's scan leaves it out, and Bea's counts her
        line."""
        src = self.tmp / "empty-cut"
        self.commit(src, ALEX, {"a.py": "x = 1\n"})
        (src / "a.py").unlink()
        self.commit(src, BEA, msg="empty tree")
        self.commit(src, BEA, {"y.py": "y = 1\n"})
        clone = self.clone(src, self.tmp / "c" / "empty-cut", "--depth", "2")
        alex, report = self.contributor_scan(clone, people=[ALEX])
        self.assertEqual(alex["repos"], [])
        self.assertTrue(any("left out" in n for n in report["notes"]))
        bea, _ = self.contributor_scan(clone, people=[BEA])
        self.assertEqual((self.repo_flags(bea), self.code(bea)), ([("empty-cut", None)], 1))

    def test_unattributed_facts_and_skipped_files_keep_a_node(self):
        """D39 neighbours: in one scan of three of Bea's repositories, the one whose fact was
        introduced in an ignored revision (an unattributed fact) and the one with a file over the
        size cap (a skipped file) stay in Alex's artifact; the one with nothing hidden goes."""
        base = self.tmp / "three"
        self.commit(base / "ignored", BEA, {"requirements.txt": "django\n"})
        self.commit(base / "ignored", BEA, {".git-blame-ignore-revs": self.rev(base / "ignored") + "\n"})
        self.commit(base / "big", BEA, {"big.py": "# " + "y" * (1024 * 1024 + 10) + "\n", "notes.txt": "n\n"})
        self.commit(base / "clean", BEA, {"c.py": "c = 1\n"})
        alex, report = self.contributor_scan(base, people=[ALEX])
        self.check_shape(alex)
        self.assertEqual(self.repo_flags(alex), [("big", None), ("ignored", None)])
        self.assertIn("django", self.flags(report))
        self.assertTrue(any("left out" in n and "clean" in n for n in report["notes"]))

    def nested_tools(self, name: str) -> Path:
        """t1 #2: Alex's shop with a nested checkout tools/ (Flask) of its own."""
        repo = self.tmp / name
        self.commit(repo, ALEX, {"api/main.py": self.FASTAPI_APP, "api/requirements.txt": "fastapi\n"})
        self.commit(repo / "tools", ALEX, {"requirements.txt": "flask\n", "app.py": "import flask\n"})
        return repo

    def test_nested_repository_is_found_whatever_ignores_it(self):
        """R8 P1-4 (t1 #2, D41): a nested checkout hidden by info/exclude, an untracked or a
        committed .gitignore, the repository's core.excludesFile, or a global ignore file
        ($XDG_CONFIG_HOME/git/ignore, ~/.config/git/ignore) is still found: both scopes give the
        same artifact as without them, Flask included."""
        repo = self.nested_tools("nest")
        reference = (self.stable(self.contributor_scan(repo, people=[ALEX])[0]), self.stable(self.run_scan(repo)[0]))
        self.assertIn("flask", self.techs(json.loads(reference[0])))
        home = self.tmp / "home"
        write(home, ".config/git/ignore", "tools/\n")
        write(self.tmp, "xdg/git/ignore", "tools/\n")
        write(self.tmp, "excl", "tools/\n")

        def hide(how: str):
            if how == "exclude":
                write(repo, ".git/info/exclude", "tools/\n")
            elif how == "gitignore":
                write(repo, ".gitignore", "tools/\n")
            elif how == "committed":
                self.commit(repo, ALEX, {".gitignore": "tools/\n"}, msg="ignore tools")
            elif how == "excludesFile":
                self.git_as(repo, ALEX, "config", "core.excludesFile", str(self.tmp / "excl"))
            if how == "global":
                return patched_env(HOME=str(home), XDG_CONFIG_HOME=str(self.tmp / "xdg"))
            return patched_env()

        for how in ("exclude", "gitignore", "excludesFile", "global", "committed"):
            with hide(how):
                got = (self.stable(self.contributor_scan(repo, people=[ALEX])[0]), self.stable(self.run_scan(repo)[0]))
            if how == "committed":  # one more commit of Alex's: the same nodes and technologies
                for g in got:
                    self.assertIn("flask", self.techs(json.loads(g)), how)
                    self.assertEqual(sorted(p["name"] for p in json.loads(g)["projects"]), ["nest", "tools"], how)
            else:
                self.assertEqual(got, reference, how)
            write(repo, ".git/info/exclude", "")
            if how != "committed":
                (repo / ".gitignore").unlink(missing_ok=True)
            subprocess.run(["git", "-C", str(repo), "config", "--unset", "core.excludesFile"], capture_output=True)

    def test_nested_repository_discovery_neighbours(self):
        """D41 neighbours: a checkout deep inside an ignored data folder and an absorbed submodule
        (a gitfile) in an ignored folder are found; a checkout inside node_modules (a heavy folder,
        untracked) isn't; a submodule (a gitlink of the scanned commit) inside build/ is."""
        repo = self.tmp / "outer"
        self.commit(repo, ALEX, {".gitignore": "data/\nvendorish/\nnode_modules/\n", "main.py": "x = 1\n"})
        self.commit(repo / "data" / "raw" / "tool", ALEX, {"app.py": "import flask\n", "requirements.txt": "flask\n"})
        self.commit(repo / "node_modules" / "dep", BEA, {"index.js": 'require("express");\n',
                                                         "package.json": '{"dependencies": {"express": "4"}}\n'})
        lib = self.tmp / "lib"
        self.commit(lib, ALEX, {"requirements.txt": "pandas\n", "client.py": "import pandas\n"})
        self.add_submodule(repo, lib, "build/lib")
        self.commit(repo, ALEX, msg="submodule")
        absorbed = self.tmp / "absorbed-src"
        self.commit(absorbed, ALEX, {"requirements.txt": "django\n", "views.py": "import django\n"})
        self.git_as(repo, ALEX, "-c", "protocol.file.allow=always", "submodule", "add", "-q", "-f", absorbed.as_posix(),
                    "vendorish/abs")
        self.git_as(repo, ALEX, "rm", "-q", "--cached", "vendorish/abs")  # untracked again, its gitfile kept
        self.assertTrue((repo / "vendorish" / "abs" / ".git").is_file())
        for art in (self.contributor_scan(repo, people=[ALEX])[0], self.run_scan(repo)[0]):
            self.check_shape(art)
            self.assertEqual(sorted(p["name"] for p in art["projects"]), ["abs", "lib", "outer", "tool"])
            self.assertTrue({"flask", "pandas", "django"} <= self.techs(art), self.techs(art))
            self.assertNotIn("express", self.techs(art))

    def test_double_cherry_pick_counts_twice_in_every_order(self):
        """R8 P2-5 (t4 #20, D43): Alex's fix is cherry-picked twice in one checkout (two copies,
        each its own commit there) and once in another: two commits, whatever order and names
        the checkouts are given in; the first checkout alone also gives two."""
        import itertools
        src = self.tmp / "o20"
        self.commit(src, BEA, {"api/a.txt": "a\n", "web/w.txt": "w\n"})
        self.git_as(src, ALEX, "checkout", "-q", "-b", "topic")
        self.commit(src, ALEX, {"api/fix.txt": "fix\n"}, msg="fix")
        fix = self.rev(src)
        self.git_as(src, ALEX, "checkout", "-q", "main")
        p = self.clone(src, self.tmp / "co" / "p20")
        q = self.clone(src, self.tmp / "co" / "q20")
        self.git_as(p, BEA, "fetch", "-q", "origin", "topic")
        for b in ("b1", "b2"):
            self.git_as(p, BEA, "checkout", "-q", "-b", b, "origin/main")
            self.commit(p, BEA, {f"web/{b}.txt": b}, msg=b)
            self.git_as(p, BEA, "cherry-pick", fix)
        self.git_as(p, BEA, "checkout", "-q", "main")
        for b in ("b1", "b2"):
            self.git_as(p, BEA, "merge", "-q", "--no-ff", b, "-m", f"merge {b}")
        self.git_as(q, BEA, "fetch", "-q", "origin", "topic")
        self.git_as(q, ALEX, "cherry-pick", fix)
        self.assertEqual(self.total(self.contributor_scan(p, people=[ALEX])[0], {"p20"}), (2, 0))
        z = self.tmp / "co" / "a-q"  # the same checkout as q under a name that sorts before p20
        shutil.copytree(q, z, symlinks=True)
        for pair in ((p, q), (p, z)):
            for perm in itertools.permutations(pair):
                art, _ = self.contributor_scan(*perm, people=[ALEX])
                self.assertEqual(self.total(art, self.every(art)), (2, 0), [x.name for x in perm])

    def test_copies_match_one_to_one_across_checkouts(self):
        """D43 neighbours (a multiset): y holds Alex's original f, its revert and a pick of f again
        (three commits); z holds two picks of f and a revert (no original); x the original only.
        Totals are the union by one-to-one matching, in every order."""
        import itertools
        src = self.tmp / "m-src"
        self.commit(src, BEA, {"api/a.txt": "a\n", "web/w.txt": "w\n"})
        x = self.clone(src, self.tmp / "m" / "x")
        self.commit(x, ALEX, {"api/f.txt": "f\n"}, msg="f")
        f = self.rev(x)
        y = self.clone(x, self.tmp / "m" / "y")
        self.commit(y, BEA, {"web/y.txt": "y\n"}, msg="y")
        self.git_as(y, ALEX, "revert", "--no-edit", f)
        self.git_as(y, ALEX, "cherry-pick", f)
        z = self.clone(src, self.tmp / "m" / "z")
        self.git_as(z, ALEX, "fetch", "-q", str(x), f)
        self.git_as(z, ALEX, "cherry-pick", f)
        self.commit(z, BEA, {"web/z.txt": "z\n"}, msg="z")
        self.git_as(z, ALEX, "revert", "--no-edit", "HEAD~1")
        self.git_as(z, ALEX, "cherry-pick", f)
        # x+y: f, revert, f again = 3; with z: z's two copies of f pair with x's f and y's pick,
        # z's revert pairs with y's revert (the same patch, author and date? no: its own date) -> 4
        for folders, want in (((x, y), 3), ((x, z), 3), ((x, y, z), 4)):
            for perm in itertools.permutations(folders):
                art, _ = self.contributor_scan(*perm, people=[ALEX])
                self.assertEqual(self.total(art, self.every(art))[0], want, [p.name for p in perm])

    def three_checkouts(self) -> dict:
        """t4 #21: three clones with authored and co-authored commits, picks and a merge."""
        coauth = lambda who: f"\n\nCo-authored-by: {who[0]} <{who[1]}>\n"  # noqa: E731
        src = self.tmp / "o21"
        self.commit(src, CY, {"api/a.txt": "a\n", "web/w.txt": "w\n", "lib/l.txt": "l\n"})
        self.commit(src, ALEX, {"api/a.txt": "a\na2\n"}, msg="api2")
        self.commit(src, BEA, {"web/w.txt": "w\nw2\n"}, msg="web2" + coauth(ALEX))
        co = {n: self.clone(src, self.tmp / "t" / f"{n}-21") for n in "xyz"}
        self.commit(co["x"], BEA, {"lib/l.txt": "l\nl2\n", "web/w9.txt": "w9\n"}, msg="lib2" + coauth(ALEX))
        l2 = self.rev(co["x"])
        self.commit(co["x"], ALEX, {"api/a.txt": "a\na2\na3\n"}, msg="api3")
        a3 = self.rev(co["x"])
        self.commit(co["y"], CY, {"web/w.txt": "w\nw2\nw3\n"}, msg="web3")
        self.git_as(co["y"], CY, "fetch", "-q", str(co["x"]), "main")
        self.git_as(co["y"], CY, "cherry-pick", a3)
        self.git_as(co["y"], CY, "cherry-pick", l2)
        self.commit(co["z"], CY, {"lib/z.txt": "z\n"}, msg="z0")
        self.git_as(co["z"], CY, "fetch", "-q", str(co["x"]), "main")
        self.git_as(co["z"], CY, "merge", "-q", "--no-ff", "FETCH_HEAD", "-m", "merge x")
        self.commit(co["z"], ALEX, {"lib/l.txt": "l\nl2\nl3\n"}, msg="lib3")
        return co

    def test_shared_commit_totals_and_placement_are_order_independent(self):
        """R8 SPEC-17 (t4 #21, D43), the input-order permutation test: three checkouts given in
        all six orders, as sub-folders (x/api, y/web, z/lib) and whole, give the same totals and
        the same placement (which repository each commit is counted in)."""
        import itertools
        co = self.three_checkouts()
        for folders in ([co["x"] / "api", co["y"] / "web", co["z"] / "lib"], [co["x"], co["y"], co["z"]]):
            for people in ([ALEX], [ALEX, BEA, CY]):
                results = set()
                for perm in itertools.permutations(folders):
                    art, _ = self.contributor_scan(*perm, people=people)
                    self.check_shape(art)
                    # node names, not repository names: a repository read through several given folders
                    # is named after them in tree order, which is the input order by design
                    nodes = {p["id"]: p["name"] for p in art["projects"]}
                    placement = tuple(sorted((tuple(sorted(nodes[n] for n in c["projects"])), c["commits"], c["merges"])
                                             for c in art["commits"]))
                    results.add((self.total(art, self.every(art)), placement))
                self.assertEqual(len(results), 1, (folders[0].name, people, results))

    def test_shared_commit_goes_to_the_first_path(self):
        """D43: a commit shared by two checkouts where it qualifies in both is counted in the one
        whose given path sorts first (code point order), whatever the input order."""
        src = self.tmp / "first-src"
        self.commit(src, ALEX, {"api/a.txt": "a\n"}, msg="shared")
        for names in (("b-co", "a-co"), ("a-co", "b-co")):
            one = self.clone(src, self.tmp / "f" / names[0])
            two = self.clone(src, self.tmp / "f" / names[1])
            self.commit(one, BEA, {"api/one.txt": "1\n"}, msg="one")
            self.commit(two, BEA, {"api/two.txt": "2\n"}, msg="two")
            for order in ((one, two), (two, one)):
                art, _ = self.contributor_scan(*order, people=[ALEX])
                names_of = {r["id"]: r["name"] for r in art["repos"]}
                self.assertEqual([(names_of[c["repo"]], c["commits"]) for c in art["commits"]], [("a-co", 1)],
                                 [o.name for o in order])
            shutil.rmtree(self.tmp / "f")

    def test_rebased_copy_across_checkouts_with_different_mailmaps(self):
        """R8 P2-6 (t14 #22, D42): Alex's old-address patch is merged in one checkout, whose
        committed .mailmap maps the old address to Alex, and cherry-picked in a diverged one
        without a .mailmap. One identity map for the lineage makes both copies Alex's: counted
        once, in both orders, with both addresses selected or only the new one."""
        old = ("Alex Old", "alex@old.example.invalid")
        x = self.tmp / "mm22"
        self.commit(x, BEA, {"api/a.txt": "a\n", "web/w.txt": "w\n"})
        y = self.clone(x, self.tmp / "mm22-y")
        self.git_as(x, ALEX, "checkout", "-q", "-b", "f")
        self.commit(x, old, {"api/p.txt": "p\n"}, msg="patch")
        patch = self.rev(x)
        self.git_as(x, ALEX, "checkout", "-q", "main")
        self.commit(x, ALEX, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{old[1]}>\n"}, msg="mailmap")
        self.git_as(x, ALEX, "merge", "-q", "--no-ff", "f", "-m", "merge f")
        self.commit(y, BEA, {"web/y.txt": "y\n"}, msg="y")
        self.git_as(y, BEA, "fetch", "-q", str(x), "f")
        self.git_as(y, BEA, "cherry-pick", patch)
        for people in ([ALEX, old], [ALEX]):
            for order in ((x, y), (y, x)):
                art, _ = self.contributor_scan(*order, people=people)
                self.assertEqual(self.total(art, self.every(art)), (2, 1), (people, [o.name for o in order]))

    def test_lineage_identity_map(self):
        """R8 SPEC-18 and D42 neighbours: a diverged checkout without the .mailmap still maps
        Alex's old address (his lines and FastAPI are his there too); when two checkouts' maps
        disagree, the newest HEAD's wins."""
        old = ("Alex Old", "alex@old.example.invalid")
        shop = self.tmp / "lin" / "shop"
        self.commit(shop, old, {"api/main.py": self.FASTAPI_APP, "api/requirements.txt": "fastapi\n"}, msg="api")
        shop_old = self.clone(shop, self.tmp / "lin" / "shop-old")
        self.commit(shop_old, BEA, {"web/x.js": "export const x = 1;\n"}, msg="diverge")
        self.commit(shop, ALEX, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{old[1]}>\n"}, msg="mailmap")
        alone, _ = self.contributor_scan(shop_old, people=[ALEX])
        self.assertEqual(alone["repos"], [])  # alone, its own commits say nothing of Alex
        both, _ = self.contributor_scan(shop, shop_old, people=[ALEX])
        projects = {p["name"]: p for p in both["projects"]}
        self.assertEqual(projects["shop-old"]["languages"]["python"]["code"], 2)
        self.assertIn("fastapi", self.techs(both))
        # D56 (was: the newest HEAD wins): diverged checkouts mapping the old address to different
        # people make its commits unknown, flagged, never guessed by commit time. R11 #3: the reason
        # is identity_conflict (was missing_objects, though every object is readable)
        self.commit(shop_old, BEA, {".mailmap": f"{BEA[0]} <{BEA[1]}> <{old[1]}>\n"}, msg="bea's map")
        for who in (ALEX, BEA):
            art, report = self.contributor_scan(shop, shop_old, people=[who])
            self.assertNotIn("fastapi", self.attributed_techs(report), who)
            self.assertIn("identity_conflict", {r.get("incomplete") for r in art["repos"]}, who)

    def test_bot_mapped_to_a_person_stays_a_bot(self):
        """R8 SPEC-16 (t9 #84, D42): a committed .mailmap maps Dependabot to Alex: the bot's
        commit and line stay nobody's (whether a commit is a bot's is judged before the map),
        and the identity list shows the bot; selecting the raw bot address makes them the
        selection's (D15); a bot co-author mapped to Alex doesn't make Alex a co-author."""
        repo = self.tmp / "d84"
        self.commit(repo, ALEX, {"a.py": "a = 1\n"})
        self.commit(repo, BOT, {"b.py": "b = 2\n"})
        self.commit(repo, ALEX, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{BOT[1]}>\n"}, msg="mailmap")
        alex, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual((self.total(alex, self.every(alex)), self.code(alex)), ((2, 0), 1))
        self.assertEqual(self.node(report, "d84")["attribution"]["lines_bots"], 1)
        listed = {i["email"]: i["bot"] for i in report["repos"][0]["identities"]}
        self.assertTrue(listed.get("dependabot[bot]@users.noreply.github.com"), listed)
        both, _ = self.contributor_scan(repo, people=[ALEX, BOT])
        self.assertEqual((self.total(both, self.every(both)), self.code(both)), ((3, 0), 2))
        self.commit(repo, BEA, {"c.py": "c = 3\n"}, msg=f"c\n\nCo-authored-by: {BOT[0]} <{BOT[1]}>\n")
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (2, 0))

    def test_unshallow_during_the_scan_changes_nothing(self):
        """R8 P2-9 (t12 #15 up15-mid, D44): the clone is unshallowed right after the log pass:
        the shallow file was read once, so the artifact equals a plain scan of the shallow clone
        (no blame or walk past the cut the log never saw)."""
        src = self.tmp / "up15"
        self.commit(src, ALEX, {"a.py": "a1 = 1\na2 = 2\na3 = 3\n", "requirements.txt": "fastapi\n", "m.py": "import fastapi\n"})
        self.commit(src, BEA, {"b.py": "b = 1\n"})
        self.commit(src, BEA, {"c.py": "c = 1\n"})
        plain_clone = self.clone(src, self.tmp / "p" / "up15", "--depth", "1")
        clone = self.clone(src, self.tmp / "q" / "up15", "--depth", "1")
        reference, _ = self.contributor_scan(plain_clone, people=[ALEX])
        orig = scan.read_history

        def hooked(r, *a, **k):
            h = orig(r, *a, **k)
            subprocess.run(["git", "-C", str(clone), "fetch", "-q", "--unshallow"], check=True, capture_output=True)
            return h
        scan.read_history = hooked
        try:
            got, _ = self.contributor_scan(clone, people=[ALEX])
        finally:
            scan.read_history = orig
        self.assertEqual(self.stable(got), self.stable(reference))
        self.assertEqual(got["repos"][0]["history"], "shallow")

    def test_hostile_environment_changes_nothing_and_writes_nothing(self):
        """R8 P3-10 (t1 #1, D44): GIT_DIR, GIT_WORK_TREE and GIT_INDEX_FILE pointing at another
        repository, a GIT_DIR gitfile, notes refs, XDG and system config (mailmap.file, attributes,
        ignore), GIT_CONFIG_COUNT parameters, TZ and LANG, GIT_DEFAULT_HASH, GIT_ATTR_SOURCE, a
        ceiling, and every trace variable pointed into the scanned .git: the artifacts are
        byte-identical, and .git byte for byte unchanged (no trace file written)."""
        repo = self.fastapi_api_repo()
        self.commit(repo, ALEX, {"api/util.py": "def helper():\n    return 2\n"})
        other = self.tmp / "other"
        self.commit(other, ALEX, {"api/main.py": "import django\n", "api/requirements.txt": "django\n"})
        reference = self.stable(self.contributor_scan(repo, people=[ALEX])[0])
        plain_reference = self.stable(self.run_scan(repo)[0])
        write(self.tmp, "gitfile", f"gitdir: {(other / '.git').as_posix()}\n")
        write(self.tmp, "xdg/git/config", f"[mailmap]\n\tfile = {self.tmp / 'xdg' / 'mm'}\n[log]\n\tdate = iso\n")
        write(self.tmp, "xdg/mm", f"{BEA[0]} <{BEA[1]}> <{ALEX[1]}>\n")
        write(self.tmp, "xdg/git/attributes", "*.py linguist-vendored\n")
        write(self.tmp, "xdg/git/ignore", "api/\n")
        g = repo / ".git"
        traces = {k: str(g / k.lower()) for k in ("GIT_TRACE", "GIT_TRACE2", "GIT_TRACE2_EVENT", "GIT_TRACE2_PERF",
                                                   "GIT_TRACE_PACKET", "GIT_TRACE_SETUP", "GIT_TRACE_PERFORMANCE",
                                                   "GIT_TRACE_CURL", "GIT_TRACE_PACK_ACCESS", "GIT_TRACE_SHALLOW",
                                                   "GIT_TRACE_REFS", "GIT_TRACE_FSMONITOR", "GIT_TRACE_PACKFILE")}
        before = self.git_snapshot(repo)
        variants = [
            {"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other), "GIT_INDEX_FILE": str(other / ".git" / "index")},
            {"GIT_DIR": str(self.tmp / "gitfile")},
            {"GIT_NOTES_REF": "refs/notes/x", "GIT_NOTES_DISPLAY_REF": "refs/notes/x"},
            {"XDG_CONFIG_HOME": str(self.tmp / "xdg")},
            {"GIT_CONFIG_SYSTEM": str(self.tmp / "xdg" / "git" / "config"), "GIT_CONFIG_NOSYSTEM": ""},
            {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "mailmap.file", "GIT_CONFIG_VALUE_0": str(self.tmp / "xdg" / "mm")},
            {"TZ": "Asia/Tokyo", "LANG": "th_TH.UTF-8", "LC_ALL": "th_TH.UTF-8"},
            {"GIT_DEFAULT_HASH": "sha256", "GIT_TEST_DEFAULT_HASH": "sha256", "GIT_ATTR_SOURCE": "HEAD~1"},
            {"GIT_CEILING_DIRECTORIES": str(repo), "GIT_DISCOVERY_ACROSS_FILESYSTEM": "1"},
            traces,
        ]
        for env in variants:
            with patched_env(**env):
                got = self.stable(self.contributor_scan(repo, people=[ALEX])[0])
                plain = self.stable(self.run_scan(repo)[0]) if env is traces else plain_reference
            self.assertEqual(got, reference, sorted(env))
            self.assertEqual(plain, plain_reference, sorted(env))
            self.assertEqual(self.git_snapshot(repo), before, sorted(env))

    def scan_driver(self) -> Path:
        """A scan whose blame step announces itself and waits, so a signal lands mid-scan."""
        driver = self.tmp / "driver" / "slow_scan.py"
        write(driver.parent, driver.name,
              "import sys, time\n"
              f"sys.path.insert(0, {str(ROOT / 'stackistiq-extract' / 'scripts')!r})\n"
              "import history, scan\n"
              "orig = history.blame_files\n"
              "def slow(*a, **k):\n"
              "    print('SLEEPING', flush=True)\n"
              "    time.sleep(60)\n"
              "    return orig(*a, **k)\n"
              "history.blame_files = slow\n"
              "sys.exit(scan.main(sys.argv[1:]))\n")
        return driver

    @staticmethod
    def processes_mentioning(text: str) -> list:
        out = []
        for pid in (os.listdir("/proc") if os.path.isdir("/proc") else []):
            if pid.isdigit():
                try:
                    cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
                except OSError:
                    continue
                if text in cmd:
                    out.append(cmd)
        return out

    @unittest.skipUnless(os.name == "posix", "POSIX signals")
    def test_signals_and_crashes_leave_nothing_behind(self):
        """R8 P3-11 (t11 #14b, t3 #14, D44): SIGTERM, SIGHUP or SIGINT mid-scan (blame waiting,
        commit views made) exits 128 + the signal with no temp folder, no child process left (no
        orphaned cat-file) and .git byte for byte unchanged; an exception (an output path that
        can't be written) and a zip scan (its extraction) leave no temp folder either."""
        import signal
        repo = self.tmp / "sig"
        self.commit(repo, ALEX, {"api/main.py": self.FASTAPI_APP, "api/requirements.txt": "fastapi\n",
                                 ".mailmap": f"{ALEX[0]} <{ALEX[1]}> <old@example.invalid>\n"})
        self.commit(repo, BEA, {"web/index.js": "export const x = 1;\n"})
        driver = self.scan_driver()
        before = self.git_snapshot(repo)
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            tmpdir = self.tmp / f"tmp-{sig.name}"
            tmpdir.mkdir()
            env = {**os.environ, "TMPDIR": str(tmpdir), "PYTHONDONTWRITEBYTECODE": "1"}
            p = subprocess.Popen([sys.executable, str(driver), str(repo), "--taxonomy", str(TAXONOMY),
                                  "--out", str(self.tmp / "o.json"), "--contributor", ALEX[1]],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
            try:
                self.assertEqual(p.stdout.readline().strip(), b"SLEEPING", sig.name)
                self.assertTrue(list(tmpdir.iterdir()), sig.name)  # the commit view exists mid-scan
                p.send_signal(sig)
                code = p.wait(timeout=60)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
                p.stdout.close()
            self.assertEqual(code, 128 + sig, sig.name)
            self.assertEqual(list(tmpdir.iterdir()), [], sig.name)
            self.assertEqual(self.processes_mentioning(str(tmpdir)), [], sig.name)
            self.assertEqual(self.git_snapshot(repo), before, sig.name)
        tmpdir = self.tmp / "tmp-crash"
        tmpdir.mkdir()
        write(self.tmp, "afile", "x\n")
        env = {**os.environ, "TMPDIR": str(tmpdir), "PYTHONDONTWRITEBYTECODE": "1"}
        script = str(ROOT / "stackistiq-extract" / "scripts" / "scan.py")
        r = subprocess.run([sys.executable, script, str(repo), "--taxonomy", str(TAXONOMY), "--out",
                            str(self.tmp / "afile" / "x.json"), "--contributor", ALEX[1]], capture_output=True, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list(tmpdir.iterdir()), [])
        archive = self.tmp / "sig.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("sig/api/main.py", self.FASTAPI_APP)
            z.writestr("sig/api/requirements.txt", "fastapi\n")
        r = subprocess.run([sys.executable, script, str(archive), "--taxonomy", str(TAXONOMY), "--out",
                            str(self.tmp / "z.json")], capture_output=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(list(tmpdir.iterdir()), [])
        self.assertIn("fastapi", self.techs(json.loads((self.tmp / "z.json").read_text())))
        self.assertEqual(self.git_snapshot(repo), before)

    # ---------------------------------------------------------------- ninth review (D47-D53)

    def listing(self, *paths) -> dict:
        report = self.tmp / "out" / "identities.json"
        scan.main([*map(str, paths), "--taxonomy", str(TAXONOMY), "--report", str(report), "--list-identities"])
        return json.loads(report.read_text())

    def assert_listing_matches(self, *paths) -> dict:
        """D50: for every identity --list-identities shows, a scan with --contributor <it> alone
        counts the listed commits and merges, overall and per repository."""
        listed = self.listing(*paths)
        for ident in listed["identities"]:
            art, _ = self.run_scan(*paths, extra=[f"--contributor={ident['select']}"])  # D60: the exact value
            got = (ident["commits"], ident["merges"])
            self.assertEqual(self.total(art, self.every(art)), got, (ident["email"], [str(p) for p in paths]))
            per_repo = {r["id"]: (0, 0) for r in listed["repos"]}
            for row in art["commits"]:
                n, m = per_repo[row["repo"]]
                per_repo[row["repo"]] = (n + row["commits"], m + row["merges"])
            want = {r["id"]: next(((i["commits"], i["merges"]) for i in r["identities"] if i["select"] == ident["select"]),
                                  (0, 0)) for r in listed["repos"]}
            self.assertEqual(per_repo, want, ident["select"])
        return listed

    def test_listing_counts_what_a_contributor_scan_counts(self):
        """R9 #9 (D50): a commit shared by two diverged checkouts was listed twice and counted
        once; identities whose commits touched none of the given folders were listed. Now the
        listing counts each identity's eligible commits (deduplicated across checkouts, limited
        to the given folders), and every listed number equals that identity's contributor scan,
        across folder orders, whole checkouts, sub-folders, merges, co-authors and bots."""
        _src, left, right = self.diverged_pair()
        self.commit(left, BEA, {"docs/guide.md": "# guide\n"}, msg="docs only")
        self.commit(right, BOT, {"api/requirements.txt": "fastapi==1\n"},
                    msg=f"bump\n\nCo-authored-by: {BEA[0]} <{BEA[1]}>\n")
        listed = self.listing(left / "web", right / "api")
        idents = {i["email"]: i for i in listed["identities"]}
        self.assertEqual(idents[ALEX[1]]["commits"], 1)  # the shared "api work" once, not twice
        self.assertNotIn("docs", json.dumps(listed["identities"]))
        self.assertEqual(idents[BEA[1]]["commits"], 1)  # the bump, as co-author; her docs commit touches no given folder
        self.assertGreaterEqual(listed["unlisted_identities"], 0)
        for paths in ((left / "web", right / "api"), (right / "api", left / "web"), (left, right), (right, left),
                      (left / "docs", right / "web"), (left / "api", right / "api")):
            self.assert_listing_matches(*paths)

    def test_listing_matches_neighbours(self):
        """D50 neighbours: a merge, a pathless (empty) commit with the root and with a sub-folder
        selected, an identity with commits only outside the given folder (not listed), a rebased
        copy across diverged checkouts, a bot mapped to a person by the mailmap (D42) and a bot
        commit co-authored by that person (D53)."""
        repo = self.tmp / "nb"
        self.commit(repo, ALEX, {"api/a.py": "a = 1\n", "web/w.ts": "export const w = 1;\n"})
        self.git_as(repo, BEA, "checkout", "-q", "-b", "f")
        self.commit(repo, BEA, {"web/f.ts": "export const f = 1;\n"}, msg="feature")
        self.git_as(repo, ALEX, "checkout", "-q", "main")
        self.commit(repo, ALEX, {"api/b.py": "b = 1\n"})
        self.git_as(repo, ALEX, "merge", "-q", "--no-ff", "f", "-m", "merge f")
        self.commit(repo, CY, {}, msg="empty")
        self.commit(repo, CY, {"docs/x.md": "x\n"}, msg="docs")
        self.commit(repo, ALEX, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{BOT[1]}>\n"}, msg="mailmap")
        self.commit(repo, BOT, {"api/requirements.txt": "fastapi==1\n"}, msg=f"bump\n\nCo-authored-by: {ALEX[0]} <{ALEX[1]}>\n")
        other = self.clone(repo, self.tmp / "nb2")
        self.commit(repo, ALEX, {"api/c.py": "c = 1\n"}, msg="c")
        self.commit(other, BEA, {"web/o.ts": "export const o = 1;\n"}, msg="o")
        self.git_as(other, ALEX, "fetch", "-q", str(repo), "main")
        self.git_as(other, ALEX, "cherry-pick", self.rev(repo))
        for paths in ((repo,), (repo / "api",), (repo / "web", repo / "api"), (repo, other), (other / "api", repo / "web")):
            listed = self.assert_listing_matches(*paths)
            if paths == (repo / "api",):
                self.assertNotIn(CY[1], {i["email"] for i in listed["identities"]})  # empty and docs only
            if paths == (repo,):
                self.assertIn(CY[1], {i["email"] for i in listed["identities"]})  # the empty commit, root selected

    def test_contributor_totals_ignore_the_working_tree_in_the_listing(self):
        """D50 with D31: the listing reads folder membership from the commit, as contributor scans
        do: a staged deletion of api/ changes neither."""
        repo = self.fastapi_api_repo()
        self.git_as(repo, ALEX, "rm", "-q", "-r", "api")
        write(repo, "api/draft.py", "import django\n")  # untracked: keeps the folder on disk
        listed = self.assert_listing_matches(repo / "api")
        self.assertEqual({i["email"]: i["commits"] for i in listed["identities"]}, {ALEX[1]: 1})

    def identical_checkouts(self) -> tuple[Path, Path]:
        """Two clones of one shop at the same commit: Alex's api/ (FastAPI), Bea's web/."""
        src = self.fastapi_api_repo()
        a, b = self.clone(src, self.tmp / "ck" / "a-co"), self.clone(src, self.tmp / "ck" / "b-co")
        return a, b

    def test_clone_consolidation_reads_the_commit(self):
        """R9 #1 (D51): web/ from one checkout and api/ from an identical one; staging the
        deletion of api/ in the checkout read (a-co, first by path) made Alex's result vanish.
        Folder existence in the read checkout comes from its commit. Neighbours: an unstaged
        working-tree deletion, the folders given in the other order, and a staged addition of
        a folder the commit doesn't hold."""
        a, b = self.identical_checkouts()
        before, _ = self.contributor_scan(a / "web", b / "api", people=[ALEX])
        self.assertEqual(self.total(before, self.every(before)), (1, 0))
        self.assertIn("fastapi", self.techs(before))
        self.git_as(a, ALEX, "rm", "-q", "-r", "api")
        for order in ((a / "web", b / "api"), (b / "api", a / "web")):
            after, report = self.contributor_scan(*order, people=[ALEX])
            self.assertEqual(self.total(after, self.every(after)), (1, 0), order)
            self.assertIn("fastapi", self.techs(after), order)
            self.assertEqual(report["repos"][0]["path"], str(a.resolve()))
        self.assertEqual(self.stable(self.contributor_scan(a / "web", b / "api", people=[ALEX])[0]), self.stable(before))
        self.git_as(a, ALEX, "reset", "-q", "--hard")
        shutil.rmtree(a / "api")  # deleted on disk, not staged
        self.assertEqual(self.stable(self.contributor_scan(a / "web", b / "api", people=[ALEX])[0]), self.stable(before))
        self.git_as(a, ALEX, "checkout", "-q", "--", "api")
        write(a, "extra/new.py", "import django\n")
        self.git_as(a, ALEX, "add", "extra")  # staged in the read checkout only
        write(b, "extra/new.py", "import django\n")
        art, report = self.contributor_scan(a / "web", b / "api", b / "extra", people=[ALEX])
        self.assertNotIn("django", self.techs(art))

    def test_clone_consolidation_neighbours(self):
        """D51 neighbours: the checkout read is ahead and deleted the folder in its commit while an
        untracked copy sits on disk: the folder is left out (as without the copy); an unfiltered
        scan follows the same commit rule for which folders a clone stands for."""
        a, b = self.identical_checkouts()
        self.commit(a, CY, {}, msg="ahead")
        self.git_as(a, CY, "rm", "-q", "-r", "api")
        self.commit(a, CY, {}, msg="drop api")
        clean, report = self.contributor_scan(a / "web", b / "api", people=[ALEX])
        self.assertTrue(any("api isn't in" in n for n in report["notes"]), report["notes"])
        write(a, "api/main.py", self.FASTAPI_APP)  # untracked in the read checkout
        dirty, report = self.contributor_scan(a / "web", b / "api", people=[ALEX])
        self.assertEqual(self.stable(dirty), self.stable(clean))
        plain, report = self.run_scan(a / "web", b / "api")
        self.assertTrue(any("api isn't in" in n for n in report["notes"]), report["notes"])

    def test_treeless_clone_of_the_same_commit_changes_nothing(self):
        """R9 #4 (D52): adding a treeless clone of the same commit left the readable repository's
        1 commit, 1 line and FastAPI `found` at >=0, >=0 and not_checked. The readable checkout is
        read (a partial clone is never preferred), and an unreadable member's map doesn't poison
        the lineage's. Neighbours: the treeless clone sorting first by path, a blobless clone
        (trees there, the .mailmap blob missing), and a committed .mailmap in the readable one."""
        src = self.tmp / "tl9" / "m-shop"
        self.commit(src, ALEX, {"main.py": "import fastapi\n", "requirements.txt": "fastapi\n",
                                ".mailmap": f"{ALEX[0]} <{ALEX[1]}> <alex@old.example.invalid>\n"})
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            self.git_as(src, ALEX, "config", key, "true")
        alone, _ = self.contributor_scan(src, people=[ALEX])
        self.assertEqual((self.total(alone, self.every(alone)), self.code(alone), self.use_of(alone, "fastapi")),
                         ((1, 0), 1, "found"))
        for name, flt in (("a-treeless", "tree:0"), ("z-treeless", "tree:0"), ("a-blobless", "blob:none")):
            clone = self.tmp / "tl9" / name
            subprocess.run(["git", "clone", "-q", "--no-checkout", f"--filter={flt}", f"file://{src.as_posix()}", str(clone)],
                           check=True, capture_output=True, env=self.env(ALEX))
            before = self.git_snapshot(clone)
            for order in ((src, clone), (clone, src)):
                art, report = self.contributor_scan(*order, people=[ALEX])
                self.check_shape(art)
                self.assertEqual((self.total(art, self.every(art)), self.code(art), self.use_of(art, "fastapi")),
                                 ((1, 0), 1, "found"), (name, order))
                self.assertEqual([r.get("incomplete") for r in art["repos"]], [None], (name, order))
            self.assertEqual(self.git_snapshot(clone), before)
            shutil.rmtree(clone)

    def test_unreadable_member_commits_held_elsewhere_are_known(self):
        """D52 neighbours: a treeless checkout ahead of a readable one is read (it holds every
        other's history) but its trees are missing: the commits the readable clone also holds keep
        their identities (the lineage map), its own newer commit stays unknown: not credited, and
        the repository is flagged incomplete. With no readable member at all, nothing is known."""
        src = self.tmp / "u9" / "src"
        self.commit(src, ALEX, {"a.py": "a = 1\n", ".mailmap": f"{ALEX[0]} <{ALEX[1]}> <alex@old.example.invalid>\n"})
        self.commit(src, ("Alex Old", "alex@old.example.invalid"), {"b.py": "b = 1\n"})
        old = self.clone(src, self.tmp / "u9" / "old")
        self.commit(src, ("Alex Old", "alex@old.example.invalid"), {"c.py": "c = 1\n"})
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            self.git_as(src, ALEX, "config", key, "true")
        ahead = self.tmp / "u9" / "ahead"
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=tree:0", f"file://{src.as_posix()}", str(ahead)],
                       check=True, capture_output=True, env=self.env(ALEX))
        art, report = self.contributor_scan(old, ahead, people=[ALEX])
        self.check_shape(art)
        self.assertEqual([r.get("incomplete") for r in art["repos"]], ["missing_objects"])
        self.assertEqual(self.total(art, self.every(art))[0], 2)  # the two commits `old` holds; c.py's is unknown
        alone, _ = self.contributor_scan(ahead, people=[ALEX])
        self.assertEqual((self.total(alone, self.every(alone))[0], [r.get("incomplete") for r in alone["repos"]]),
                         (0, ["missing_objects"]))

    def test_bot_author_mapped_to_its_coauthor(self):
        """R9 #8 (D53): Dependabot authors a commit with Alex as co-author; a committed mailmap maps
        Dependabot to Alex. Alex still gets the commit (as co-author), the bot's line stays
        nobody's. Neighbours: Alex's two addresses as two trailers on Bea's commit (counted once),
        Bea's trailer naming herself (no duplicate), and the listing equals the scan."""
        repo = self.tmp / "d53"
        self.commit(repo, ALEX, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> <{BOT[1]}>\n{ALEX[0]} <{ALEX[1]}> <alex@old.example.invalid>\n"})
        self.commit(repo, BOT, {"requirements.txt": "fastapi==1.0\n"}, msg=f"bump\n\nCo-authored-by: {ALEX[0]} <{ALEX[1]}>\n")
        alex, report = self.contributor_scan(repo, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (2, 0))
        self.assertEqual(self.node(report, "d53")["attribution"]["lines_selected"], 0)
        self.assertNotIn("fastapi", self.attributed_techs(report))  # the bot's declaration is nobody's
        self.commit(repo, BEA, {"b.txt": "b\n"}, msg=f"b\n\nCo-authored-by: Alex Old <alex@old.example.invalid>\n"
                                                      f"Co-authored-by: {ALEX[0]} <{ALEX[1]}>\nCo-authored-by: {BEA[0]} <{BEA[1]}>\n")
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual((self.total(alex, self.every(alex)), self.total(bea, self.every(bea))), ((3, 0), (1, 0)))
        listed = self.assert_listing_matches(repo)
        self.assertEqual({i["email"]: i["commits"] for i in listed["identities"]},
                         {ALEX[1]: 3, BEA[1]: 1, "dependabot[bot]@users.noreply.github.com": 1})

    def test_moved_declaration_and_first_import(self):
        """R9 #2 (D49) end to end: Alex declared FastAPI in requirements.txt; Bea moved it to
        pyproject.toml and wrote the first import. Alex keeps the declaration, use not_found;
        Bea gets FastAPI found through her import."""
        repo = self.tmp / "d49"
        self.commit(repo, ALEX, {"requirements.txt": "fastapi\n", "util.py": "x = 1\n"})
        (repo / "requirements.txt").unlink()
        self.commit(repo, BEA, {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["fastapi"]\n',
                                "main.py": self.FASTAPI_APP})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertEqual((self.kinds(alex, "fastapi"), self.use_of(alex, "fastapi")), ({"package"}, "not_found"))
        self.assertEqual(self.use_of(bea, "fastapi"), "found")
        self.assertEqual(self.kinds(bea, "fastapi") & {"package"}, set())

    def test_resolution_replaced_by_the_real_dependency(self):
        """R9 #3 (D47) end to end: Alex imported a local fastapi.py; Bea replaced it with the real
        dependency: Bea gets FastAPI found (and Starlette), Alex nothing. The same with a
        TypeScript alias replaced by React. Neighbour (D31): an untracked fastapi.py in the
        working tree changes nothing in a contributor scan."""
        repo = self.tmp / "d47"
        self.commit(repo, ALEX, {"fastapi.py": "def profile():\n    return 1\n", "main.py": "import fastapi\nfastapi.profile()\n"})
        (repo / "fastapi.py").unlink()
        self.commit(repo, BEA, {"requirements.txt": "fastapi\n"})
        alex, _ = self.contributor_scan(repo, people=[ALEX])
        bea, _ = self.contributor_scan(repo, people=[BEA])
        self.assertFalse({"fastapi", "starlette"} & self.techs(alex), self.techs(alex))
        self.assertEqual(self.use_of(bea, "fastapi"), "found")
        write(repo, "fastapi.py", "x = 1\n")  # untracked: not in the commit
        self.assertEqual(self.stable(self.contributor_scan(repo, people=[BEA])[0]), self.stable(bea))
        web = self.tmp / "d47ts"
        self.commit(web, ALEX, {"tsconfig.json": '{"compilerOptions": {"paths": {"react": ["./src/shim/react.ts"]}}}\n',
                                "src/shim/react.ts": "export const h = 1;\n",
                                "src/app.ts": 'import React from "react";\nconsole.log(React);\n',
                                "package.json": '{"name": "web"}\n'})
        (web / "src/shim/react.ts").unlink()
        self.commit(web, BEA, {"tsconfig.json": '{"compilerOptions": {}}\n',
                               "package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n'})
        alex, _ = self.contributor_scan(web, people=[ALEX])
        bea, _ = self.contributor_scan(web, people=[BEA])
        self.assertNotIn("react", self.techs(alex))
        self.assertEqual(self.use_of(bea, "react"), "found")

    def test_resolution_context_is_repository_wide(self):
        """R9 #5, H side (D48): the resolution context is built from the whole repository at the
        scanned commit, whichever folders are selected: a local package named react linked
        through file:../ui, and a parent tsconfig alias, give frontend/ alone the same verdicts
        as the whole repository, in contributor and unfiltered scans."""
        repo = self.tmp / "d48"
        self.commit(repo, ALEX, {"ui/package.json": '{"name": "react"}\n', "ui/index.js": "module.exports = 1;\n",
                                 "frontend/package.json": '{"name": "fe", "dependencies": {"react": "file:../ui", "vue": "^3"}}\n',
                                 "frontend/app.js": 'import React from "react";\n',
                                 "tsconfig.json": '{"compilerOptions": {"paths": {"vue": ["./shim/vue.ts"]}}}\n',
                                 "shim/vue.ts": "export const v = 1;\n", "frontend/view.ts": 'import Vue from "vue";\n'})
        for runner in (lambda *p: self.contributor_scan(*p, people=[ALEX])[0], lambda *p: self.run_scan(*p)[0]):
            whole, alone = runner(repo), runner(repo / "frontend")
            self.assertEqual(({"react", "vue"} & self.techs(whole)), ({"react", "vue"} & self.techs(alone)))
            self.assertNotIn("react", self.techs(alone))  # the project's own package, linked
            # vue is declared, but its only import resolves to the parent tsconfig's shim
            self.assertEqual((self.use_of(whole, "vue"), self.use_of(alone, "vue")), ("not_found", "not_found"))

    # ---------------------------------------------------------------- tenth review (D55-D60)

    def ahead_pair(self, base: Path, stamp_a: str | None = None, stamp_b: str | None = None) -> tuple[Path, Path]:
        """t16: m (Alex's FastAPI app) and a clone one commit ahead (Bea's Django), committed in
        the same second unless dates are given (t18: the clone's clock behind)."""
        m = base / "m61"
        self.commit(m, ALEX, {"requirements.txt": "fastapi\n", "main.py": self.FASTAPI_APP})
        ahead = self.clone(m, base / "m61b")
        env = dict(self.env(BEA))
        if stamp_b:
            env.update(GIT_AUTHOR_DATE=stamp_b, GIT_COMMITTER_DATE=stamp_b)
        write(ahead, "requirements.txt", "fastapi\ndjango\n")
        write(ahead, "web.py", "import django\n")
        subprocess.run(["git", "-C", str(ahead), "add", "-A"], check=True, env=env, capture_output=True)
        subprocess.run(["git", "-C", str(ahead), "commit", "-q", "-m", "django"], check=True, env=env, capture_output=True)
        return m, ahead

    def test_clone_choice_by_ancestry(self):
        """R10 #2 (t16, D56): a clone one commit ahead, committed in the same second, was read or
        not depending on folder names (the sort key read the list being sorted, so ancestry was
        never asked). The descendant is read in every order and under every name: Bea's Django
        is found; the ancestor's checkout is the duplicate."""
        m, ahead = self.ahead_pair(self.tmp / "t16")
        renamed = self.tmp / "t16" / "a61b"
        shutil.copytree(ahead, renamed)
        for order in ((m, ahead), (ahead, m), (renamed, m), (m, renamed)):
            art, report = self.contributor_scan(*order, people=[BEA])
            self.assertEqual(self.total(art, self.every(art)), (1, 0), order)
            self.assertEqual(self.use_of(art, "django"), "found", order)
            self.assertNotEqual(report["repos"][0]["path"], str(m.resolve()), order)
        plain, _ = self.run_scan(m, ahead)
        self.assertIn("django", self.techs(plain))

    def test_ancestry_is_actually_asked(self):
        """t17 (D56): building the tree asks git whether one HEAD contains the other, and the
        answer decides; commit time is never read."""
        m, ahead = self.ahead_pair(self.tmp / "t17")
        calls = []
        orig = inventory.is_ancestor

        def spy(repo, c, r):
            v = orig(repo, c, r)
            calls.append((repo, v))
            return v
        inventory.is_ancestor = spy
        try:
            with scan.gitcmd.scan_session():
                tree = inventory.build_tree([m, ahead], set(), committed=True)
        finally:
            inventory.is_ancestor = orig
        self.assertTrue(any(v for _r, v in calls), calls)
        self.assertEqual([(r.root, r.duplicates) for r in tree.repos], [(ahead.resolve(), [m.resolve()])])
        self.assertFalse(hasattr(scan.gitcmd, "head_time"))

    def test_clone_choice_neighbours(self):
        """t18 and D56 neighbours: (1) the ahead clone's clock is behind (its HEAD's committer
        date is older): the descendant is still read; (2) three clones in a chain, given in every
        order: the newest descendant is read; (3) equal HEADs go by canonical path, whatever the
        order given; (4) diverged clones stay separate repositories."""
        import itertools
        m, ahead = self.ahead_pair(self.tmp / "t18", stamp_b="2020-01-01T00:00:00Z")
        for order in ((m, ahead), (ahead, m)):
            art, report = self.contributor_scan(*order, people=[BEA])
            self.assertEqual(report["repos"][0]["path"], str(ahead.resolve()), order)
            self.assertEqual(self.use_of(art, "django"), "found")
        third = self.clone(ahead, self.tmp / "t18" / "a-third")
        self.commit(third, CY, {"c.py": "c = 1\n"}, msg="third")
        for order in itertools.permutations([m, ahead, third]):
            _art, report = self.run_scan(*order)
            self.assertEqual(report["repos"][0]["path"], str(third.resolve()), order)
        x, y = self.clone(m, self.tmp / "t18eq" / "y-co"), self.clone(m, self.tmp / "t18eq" / "x-co")
        for order in ((x, y), (y, x)):
            _art, report = self.run_scan(*order)
            self.assertEqual(report["repos"][0]["path"], str(y.resolve()), order)  # "x-co" sorts first
        div = self.clone(m, self.tmp / "t18" / "div")
        self.commit(div, CY, {"d.py": "d = 1\n"}, msg="diverge")
        art, _ = self.run_scan(ahead, div)
        self.assertEqual(len(art["repos"]), 2)

    def test_descendant_mailmap_wins(self):
        """R10 #5 (t14, D56): the ancestor's .mailmap maps alt@ to Alex, the descendant's remaps it
        to Bea: the descendant's wins, so the alt commit is Bea's in every order and under every
        folder name (it was decided by commit time). Neighbours: the descendant alone; the
        ancestor alone keeps its own map; a descendant that deleted its .mailmap drops the
        mapping (its file supersedes the ancestor's)."""
        alt = ("Someone", "alt@example.invalid")
        m = self.tmp / "t14" / "m50"
        self.commit(m, ALEX, {".mailmap": f"Alex <{ALEX[1]}> <{alt[1]}>\n", "api/a.py": "a = 1\n"})
        self.commit(m, alt, {"api/x.py": "x = 1\n"}, msg="alt work")
        b = self.clone(m, self.tmp / "t14" / "m50b")
        self.commit(b, BEA, {".mailmap": f"Bea <{BEA[1]}> <{alt[1]}>\n"}, msg="remap")
        a50b, n50 = self.tmp / "t14" / "a50b", self.tmp / "t14" / "n50"
        shutil.copytree(b, a50b)
        shutil.copytree(m, n50)
        for order in ((m, b), (a50b, m), (n50, b), (b, n50)):
            alex, _ = self.contributor_scan(*order, people=[ALEX])
            bea, _ = self.contributor_scan(*order, people=[BEA])
            self.assertEqual((self.total(alex, self.every(alex)), self.total(bea, self.every(bea))), ((1, 0), (2, 0)), order)
        alone, _ = self.contributor_scan(m, people=[ALEX])
        self.assertEqual(self.total(alone, self.every(alone)), (2, 0))
        gone = self.clone(m, self.tmp / "t14" / "gone")
        (gone / ".mailmap").unlink()
        self.commit(gone, BEA, {}, msg="drop mailmap")
        alex, _ = self.contributor_scan(m, gone, people=[ALEX])
        self.assertEqual(self.total(alex, self.every(alex)), (1, 0))

    def test_identities_without_an_email_are_selectable(self):
        """R10 #6 (t6 e32, t22, D60): an author without "@" (an svn import), one with an empty
        email, and one whose email starts with "-": each listed identity has a `select` value
        that, passed as --contributor=VALUE, selects exactly its listed commits."""
        repo = self.tmp / "e32"
        self.commit(repo, ALEX, {"a.py": "x = 1\n"})
        self.commit(repo, ("Old User", "olduser"), {"b.py": "y = 1\n"}, msg="svnimport")
        write(repo, "c.py", "z = 1\n")
        env = {**self.env(("Anon", "")), "GIT_AUTHOR_EMAIL": "", "GIT_COMMITTER_EMAIL": "c@example.invalid"}
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "anon"], check=True, env=env, capture_output=True)
        self.commit(repo, ("Dash", "-dash@example.invalid"), {"d.py": "w = 1\n"}, msg="dash")
        listed = self.assert_listing_matches(repo)
        selects = {i["select"] for i in listed["identities"]}
        self.assertEqual(selects, {ALEX[1], "olduser", "name:Anon", "-dash@example.invalid"})
        self.assertEqual({i["select"]: i["email"] for i in listed["identities"]}["name:Anon"], "")

    def test_unknown_identities_are_said_so_in_the_listing(self):
        """R10 P3c (t7 e41t, D60): a lone treeless clone's identities can't be read: the listing
        says so, instead of "no commit touching the given folders"."""
        src = self.partial_source()
        clone = self.tmp / "e41t" / "pc"
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=tree:0", f"file://{src.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=self.env(ALEX))
        listed = self.listing(clone)
        self.assertEqual(listed["identities"], [])
        self.assertTrue(any("can't be read" in n for n in listed["notes"]), listed["notes"])
        self.assertFalse(any("no commit touching" in n for n in listed["notes"]), listed["notes"])

    def test_unreadable_config_makes_the_context_unknown(self):
        """R10 #3 (t20 o70/c70, o71/c71, D55): in a blob:none clone an older pyproject.toml (whose
        packages.find made lib/fastapi the project's own) or tsconfig.json (whose alias made react
        local) is missing: the context was built as if it were absent, crediting Alex. The fact's
        truth there is unknown: flagged, credited to nobody, while the full repository credits
        Cy, who replaced the local module with the real dependency. Neighbours: the full clone, and
        a config edited after the introducing commit (only the context makes the truth unknown)."""
        o70 = self.tmp / "o70"
        find = '\n\n[tool.setuptools.packages.find]\nwhere = ["lib"]\n'
        self.commit(o70, ALEX, {"pyproject.toml": '[project]\nname="d"\ndependencies=[]' + find,
                                "lib/fastapi/__init__.py": "", "app.py": "from fastapi import FastAPI\n"})
        self.commit(o70, BEA, {"pyproject.toml": '[project]\nname="d"\ndependencies=["flask"]' + find})
        shutil.rmtree(o70 / "lib")
        self.commit(o70, CY, {"pyproject.toml": '[project]\nname="d"\ndependencies=["flask", "fastapi"]' + find})
        o71 = self.tmp / "o71"
        self.commit(o71, ALEX, {"package.json": '{"name":"app","dependencies":{"react":"18"}}\n',
                                "tsconfig.json": '{"compilerOptions":{"paths":{"react":["./src/shim/react.ts"]}}}\n',
                                "src/shim/react.ts": "export default 1;\n",
                                "src/app.ts": 'import React from "react";\nexport const x = React;\n'})
        self.commit(o71, BEA, {"tsconfig.json": '{"compilerOptions":{"strict":true,"paths":{"react":["./src/shim/react.ts"]}}}\n'})
        (o71 / "tsconfig.json").unlink()
        (o71 / "src/shim/react.ts").unlink()
        self.commit(o71, CY, {})
        # neighbour: the unreadable config isn't one the introducing commit changed (a later
        # commit edits it), so only the context, not a changed file, says the truth is unknown
        o73 = self.tmp / "o73"
        self.commit(o73, ALEX, {"pyproject.toml": '[project]\nname="d"\ndependencies=["fastapi"]' + find,
                                "lib/fastapi/__init__.py": "", "app.py": "from fastapi import FastAPI\n"})
        shutil.rmtree(o73 / "lib")
        self.commit(o73, CY, {})
        self.commit(o73, BEA, {"pyproject.toml": '[project]\nname="d"\ndependencies=["fastapi", "flask"]' + find})
        for src, tech in ((o70, "fastapi"), (o71, "react"), (o73, "fastapi")):
            self.git_as(src, ALEX, "config", "uploadpack.allowFilter", "true")
            full_cy, _ = self.contributor_scan(src, people=[CY])
            self.assertEqual(self.use_of(full_cy, tech), "found", src.name)
            clone = self.tmp / "c" / src.name
            subprocess.run(["git", "clone", "-q", "--filter=blob:none", f"file://{src.as_posix()}", str(clone)],
                           check=True, capture_output=True, env=self.env(ALEX))
            before = self.git_snapshot(clone)
            for who in (ALEX, BEA, CY):
                art, report = self.contributor_scan(clone, people=[who])
                self.assertNotIn(tech, self.attributed_techs(report), (src.name, who))
                self.assertIn(tech, self.flags(report), (src.name, who))
                self.assertGreaterEqual(report["repos"][0]["attribution"]["fact_walk"]["unattributed"].get("unreadable_history", 0), 1)
            self.assertEqual(self.git_snapshot(clone), before)

    def test_t10_shape_within_budget(self):
        """R10 #4 (t10, D57), scaled to 400 commits: every commit adds or removes a module (a new
        context key each time); context reuse keeps the walk well within the budget, nothing is
        left to time_budget, and nearly every version is read under a reused context."""
        repo = self.tmp / "pf60"
        files = {"requirements.txt": "fastapi\nrequests\n"}
        files.update({f"app/f{i}.py": f"from fastapi import FastAPI\nimport requests\nx{i} = 1\n" for i in range(1, 41)})
        self.commit(repo, ALEX, files)
        for n in range(1, 401):
            p = repo / f"app/f{n % 40 + 1}.py"
            p.write_text(p.read_text() + f"y{n} = {n}\n")
            gone = repo / f"gen/g{n - 1}.py"
            if n % 3 == 0 and gone.exists():
                gone.unlink()
            else:
                write(repo, f"gen/g{n}.py", "z=1\n")
            self.commit(repo, ALEX if n % 2 == 0 else BEA, {})
        start = time.monotonic()
        art, report = self.contributor_scan(repo, people=[BEA])
        took = time.monotonic() - start
        walk = report["repos"][0]["attribution"]["fact_walk"]
        self.assertEqual(walk["unattributed"], {}, walk)
        self.assertNotIn("incomplete", art["repos"][0])
        self.assertLess(walk["seconds"], 10.0, walk)
        self.assertGreater(walk["contexts_reused"], walk["contexts"]["built"], walk)
        self.assertLess(took, 60.0)

    # ---------------------------------------------------------------- eleventh review: ten attribution findings

    @staticmethod
    def uses(art, tid="fastapi") -> list:
        """The use flags of a technology's observations, in artifact order."""
        return [o.get("use") for e in art["entries"] if e["technology"] == tid for o in e["observations"]]

    @staticmethod
    def counts(art) -> tuple[int, int]:
        """(commits, lines of code) across the artifact."""
        return (sum(c["commits"] for c in art["commits"]),
                sum(l["code"] for p in art["projects"] for l in p.get("languages", {}).values()))

    def as_(self, who, *paths, extra=()):
        select = who if isinstance(who, str) else who[1]
        return self.run_scan(*paths, extra=["--contributor=" + select, *extra])[0]

    def test_r11_inherited_config_edit_rebuilds_the_context(self):
        """R11 #1: tsconfig.json extends shared.json, which holds a react alias to a local shim.
        Bea editing only shared.json (an existing JSON file, no config by name) changes resolution:
        removing the alias makes React Bea's, adding it takes it from everyone, and a later README
        commit changes neither verdict. Control: an unrelated JSON edit leaves the alias alone."""
        alias = '{"compilerOptions":{"paths":{"react":["./shim.ts"]}}}'
        base = {"tsconfig.json": '{"extends":"./shared.json"}', "app.ts": 'import {version} from "react";\nconsole.log(version);\n',
                "shim.ts": 'export const version="local";\n', "data.json": '{"a":1}'}
        for initial, change, want in ((alias, {"shared.json": "{}"}, [[], ["found"]]),
                                      ("{}", {"shared.json": alias}, [[], []]),
                                      (alias, {"data.json": '{"a":2}'}, [[], []])):
            q = self.tmp / f"r11-1-{len(list(self.tmp.glob('r11-1-*')))}"
            self.commit(q, ALEX, {**base, "shared.json": initial})
            self.commit(q, BEA, change)
            before = [self.uses(self.as_(w, q), "react") for w in (ALEX, BEA)]
            self.commit(q, CY, {"README.md": "# Hello\n"})
            after = [self.uses(self.as_(w, q), "react") for w in (ALEX, BEA)]
            self.assertEqual((before, after), (want, want), change)

    def diverge(self, author, co=None, names=("", ""), maps=(ALEX, BEA)):
        """A shared commit of api/app.py (author, optional co-author), cloned; each clone then
        commits its own .mailmap mapping raw@demo.invalid (name-qualified by `names`) to `maps`."""
        left = self.tmp / "dv" / "left"
        msg = "app" + (f"\n\nCo-authored-by: {co[0]} <{co[1]}>\n" if co else "")
        self.commit(left, author, {"api/app.py": "import fastapi\n"}, msg)
        right = self.clone(left, self.tmp / "dv" / "right")
        for p, who, qualifier in zip((left, right), maps, names):
            self.commit(p, CY, {".mailmap": f"{who[0]} <{who[1]}> {qualifier}<raw@demo.invalid>\n"})
        return left / "api", right / "api"

    def test_r11_overlapping_mailmap_rules_conflict(self):
        """R11 #2: diverged clones map one raw author to Alex by email and to Bea by name plus
        email. git would silently pick Bea; the author is unknown for both, in either input
        order, and listed under nobody."""
        paths = self.diverge(("Old Name", "raw@demo.invalid"), names=("", "Old Name "))
        for pair in (paths, paths[::-1]):
            self.assertEqual(self.listing(*pair)["identities"], [], pair)
            for who in (ALEX, BEA):
                art = self.as_(who, *pair)
                self.assertEqual(self.counts(art), (0, 0), (who, pair))
                self.assertIn("not_checked", self.uses(art), (who, pair))
                self.assertNotIn("found", self.uses(art), (who, pair))
                self.assertEqual({r.get("incomplete") for r in art["repos"]}, {"identity_conflict"})

    def test_r11_conflict_is_per_raw_name(self):
        """R11 #2 neighbours: a name-specific conflict leaves another name on that email alone;
        maps that agree are no conflict."""
        other = ("Other Name", "raw@demo.invalid")
        self.assertEqual(self.uses(self.as_(other, *self.diverge(other, names=("Old Name ", "Old Name ")))),
                         ["found", "found"])
        shutil.rmtree(self.tmp / "dv")
        paths = self.diverge(("Old Name", "raw@demo.invalid"), maps=(ALEX, ALEX))
        art = self.as_(ALEX, *paths)
        self.assertEqual((self.counts(art), self.uses(art)), ((1, 2), ["found", "found"]))
        self.assertNotIn("incomplete", json.dumps(art["repos"]))

    def test_r11_conflict_hides_only_that_participant(self):
        """R11 #3: a conflicting co-author no longer hides Cy, the known author: Cy keeps the
        shared commit (once), the line and FastAPI in each diverged clone. Roles reversed, Cy keeps
        the co-author's commit credit and no lines or technology (the author is unknown). The
        repository says identity_conflict, never missing objects, and the anonymised artifact names
        nobody."""
        raw = ("Old Name", "raw@demo.invalid")
        paths = self.diverge(CY, raw)
        art = self.as_(CY, *paths)
        self.assertEqual((self.counts(art), self.uses(art)), ((1, 2), ["found", "found"]))
        self.assertEqual([i["select"] for i in self.listing(*paths)["identities"]], [CY[1]])
        anon = self.as_(CY, *paths, extra=["--anonymise"])
        text = json.dumps(anon)
        self.assertNotIn("missing_objects", text)
        self.assertEqual({r.get("incomplete") for r in anon["repos"]}, {"identity_conflict"})
        note = render.build_matrix(anon, json.loads(TAXONOMY.read_text())).get("note") or ""
        self.assertIn("identity conflict", note)
        self.assertNotIn("missing objects", note)
        for value in [*ALEX, *BEA, *CY, *raw, "app.py", str(self.tmp)]:
            self.assertNotIn(value, text)
        shutil.rmtree(self.tmp / "dv")
        paths = self.diverge(raw, CY)
        art = self.as_(CY, *paths)
        self.assertEqual(self.counts(art), (1, 0))
        self.assertNotIn("found", self.uses(art))
        self.assertEqual([i["select"] for i in self.listing(*paths)["identities"]], [CY[1]])

    def test_r11_docstring_mention_is_no_occurrence(self):
        """R11 #4: Bea deletes `import fastapi` from a docstring in Alex's file (which really imports
        FastAPI elsewhere) and writes it as code under api/: only Bea owns it, and Alex gets
        neither FastAPI nor the inferred Starlette there. Control: moving Alex's real import line
        keeps Alex."""
        q = self.tmp / "r11-4"
        real = "from fastapi import FastAPI\napp = FastAPI()\n"
        self.commit(q, ALEX, {"real.py": '"""Example:\nimport fastapi\n"""\n' + real})
        self.commit(q, BEA, {"real.py": real, "api/main.py": "import fastapi\n\ndef build():\n    return fastapi.FastAPI()\n"})
        a, b = (self.as_(w, q / "api") for w in (ALEX, BEA))
        self.assertEqual((self.uses(a), self.uses(a, "starlette"), self.uses(b)), ([], [], ["found"]))
        q = self.tmp / "r11-4b"
        self.commit(q, ALEX, {"real.py": "import fastapi\nx = 1\n"})
        self.commit(q, BEA, {"real.py": "x = 1\n", "api/main.py": "import fastapi\n\ndef build():\n    return 1\n"})
        self.assertEqual([self.uses(self.as_(w, q / "api")) for w in (ALEX, BEA)], [["found"], []])

    def test_r11_clean_merge_keeps_each_lines_author(self):
        """R11 #5: Alex adds the import while a local fastapi.py shim exists; on a branch Bea
        removes the shim, declares fastapi and edits an unrelated line of the same file; Cy's
        clean merge makes the import a real one. Alex is credited (their line, under the merged
        context), Bea keeps the declaration only, Cy gets nothing. Control: a merge whose
        resolution writes the import itself credits the merger."""
        base = "VERSION = 1\n" + "".join(f"CONST_{n} = {n}\n" for n in range(12)) + "DEBUG = False\n"
        for introduce in (False, True):
            q = self.tmp / f"r11-5-{introduce}"
            self.commit(q, CY, {"fastapi.py": "class FastAPI: pass\n", "main.py": base})
            self.git_as(q, BEA, "checkout", "-q", "-b", "feature")
            (q / "fastapi.py").unlink()
            self.commit(q, BEA, {"main.py": base.replace("False", "True"), "requirements.txt": "fastapi\n"})
            self.git_as(q, ALEX, "checkout", "-q", "main")
            if introduce:
                self.commit(q, ALEX, {"other.py": "x = 1\n"})
                self.git_as(q, CY, "merge", "-q", "--no-ff", "--no-commit", "feature")
                write(q, "main.py", "from fastapi import FastAPI\n" + base.replace("False", "True"))
                self.git_as(q, CY, "add", "-A")
                self.git_as(q, CY, "commit", "-q", "-m", "merge with an import")
                want = [[], ["not_found"], ["found"]]
            else:
                self.commit(q, ALEX, {"main.py": "from fastapi import FastAPI\n" + base})
                self.git_as(q, CY, "merge", "-q", "--no-ff", "feature", "-m", "clean merge")
                want = [["found"], ["not_found"], []]
            self.assertEqual([self.uses(self.as_(w, q)) for w in (ALEX, BEA, CY)], want, introduce)

    def test_r11_identical_short_lines_move_one_to_one(self):
        """R11 #6: Alex's and Bea's files each lose an identical short import in the commit that
        adds both lines to Cy's file, which already used FastAPI: all three keep credit, whichever
        source path sorts first. Controls, where the source keeps another occurrence (so no whole
        fact moves, D23): one removal and one addition is the source author's alone; one removal
        and two additions leaves the second line the committer's own."""
        for left, right in (("left.py", "right.py"), ("z_left.py", "a_right.py")):
            q = self.tmp / f"r11-6-{left}"
            self.commit(q, ALEX, {left: "import fastapi\nx=1\n"})
            self.commit(q, BEA, {right: "import fastapi\ny=2\n"})
            dest = "import fastapi\nz=3\n"
            self.commit(q, CY, {"both/end.py": dest})
            self.commit(q, CY, {left: "x=1\n", right: "y=2\n", "both/end.py": dest + "\ndef a():\n    import fastapi\n    return 1\n"
                                + "\ndef b():\n    import fastapi\n    return 2\n"})
            self.assertEqual([self.uses(self.as_(w, q / "both")) for w in (ALEX, BEA, CY)], [["found"]] * 3, left)
        two = "def f():\n    import fastapi\n\ndef g():\n    import fastapi\n"
        for added, bea in ((1, []), (2, ["found"])):
            q = self.tmp / f"r11-6-{added}"
            self.commit(q, ALEX, {"a.py": "import fastapi\n\ndef f():\n    import fastapi\n"})
            self.commit(q, BEA, {"a.py": "import fastapi\n\ndef f():\n    pass\n",
                                 "both/end.py": two if added == 2 else "def f():\n    import fastapi\n"})
            self.assertEqual([self.uses(self.as_(w, q / "both")) for w in (ALEX, BEA)], [["found"], bea], added)

    def test_r11_one_removal_two_destinations(self):
        """R11 adversarial: one commit moves Alex's only import of FastAPI into two new files.
        One removal covers one addition: Cy wrote the other, and which is which can't be told, so
        both are credited, whatever the destination names. Control: 2 sources into 1 destination
        credits both sources and not the committer."""
        for d1, d2 in (("d1/x.py", "d2/x.py"), ("d1/b.py", "d1/a.py")):
            q = self.tmp / f"r11-a2-{d1.replace('/', '-')}"
            self.commit(q, ALEX, {"src.py": "import fastapi\nx = 1\n"})
            self.commit(q, CY, {"src.py": "x = 1\n", d1: "import fastapi\n", d2: "import fastapi\n"})
            self.assertEqual([self.uses(self.as_(w, q)) for w in (ALEX, CY)], [["found"]] * 2, d1)
        q = self.tmp / "r11-a2-two"
        self.commit(q, ALEX, {"a.py": "import fastapi\nx = 1\n"})
        self.commit(q, BEA, {"b.py": "import fastapi\ny = 1\n"})
        self.commit(q, CY, {"a.py": "x = 1\n", "b.py": "y = 1\n", "dest/c.py": "import fastapi\n"})
        self.assertEqual([self.uses(self.as_(w, q / "dest")) for w in (ALEX, BEA, CY)], [["found"], ["found"], []])

    def test_r11_pnpm_forms(self):
        """R11 adversarial: a flow-style pnpm list names members like a block list; a malformed
        pnpm-workspace.yaml at the workspace root is unknown, never "no workspace"."""
        for yaml, want in (("packages: ['packages/*']\n", ["not_found"]), ("packages:\n  - 'packages/*'\n", ["not_found"]),
                           ("packages: {broken\n", ["not_checked"]), ("packages: ['tools/*']\n", ["found"])):
            q = self.tmp / f"r11-pnpm-{len(list(self.tmp.glob('r11-pnpm-*')))}"
            self.commit(q, ALEX, {"pnpm-workspace.yaml": yaml, "package.json": '{"name": "root"}',
                                  "packages/other/package.json": '{"name": "react"}',
                                  "packages/web/package.json": '{"name": "web", "dependencies": {"react": "19"}}',
                                  "packages/web/a.ts": 'import {version} from "react";\nconsole.log(version);\n'})
            self.assertEqual(self.uses(self.as_(ALEX, q / "packages/web"), "react"), want, yaml)

    def test_r11_context_cost_on_a_large_tree(self):
        """R11 adversarial: 2,000 files and 60 package.json version bumps: every bump rebuilds the
        context (its content is keyed), but the vendored-path rule is asked once per path, so the
        walk finishes far inside its budget and both technologies are found."""
        q = self.tmp / "r11-big"
        files = {"requirements.txt": "fastapi\n", "app.py": "import fastapi\nN = 0\n", "tsconfig.json": "{}",
                 "package.json": '{"name":"w","version":"0.0.0","dependencies":{"react":"19"}}',
                 "web/app.ts": 'import {version} from "react";\nconsole.log(version, 0);\n'}
        files.update({f"pkg{k % 20}/m{k}.py": "x = 1\n" for k in range(1000)})
        files.update({f"js{k % 20}/m{k}.ts": "export const x = 1;\n" for k in range(1000)})
        self.commit(q, ALEX, files)
        for n in range(1, 61):
            self.commit(q, BEA, {"app.py": f"import fastapi\nN = {n}\n",
                                 "package.json": '{"name":"w","version":"0.0.%d","dependencies":{"react":"19"}}' % n})
        art, report = self.run_scan(q, extra=["--contributor=" + ALEX[1]])
        walk = report["repos"][0]["attribution"]["fact_walk"]
        self.assertEqual((self.uses(art), self.uses(art, "react")), (["found"], ["found"]))
        self.assertEqual(walk["unattributed"], {}, walk)
        self.assertLess(walk["contexts"]["seconds"], 10.0, walk)

    def test_r11_sibling_config_is_not_this_imports(self):
        """R11 #7: breaking and repairing an unrelated sibling's pyproject.toml or tsconfig.json
        leaves Alex's FastAPI or React found throughout. Control: breaking the applicable config
        (the importer's own project) leaves it genuinely unknown."""
        for folder, tid, config, files, bad, good in [
                ("api", "fastapi", "pyproject.toml", {"api/pyproject.toml": '[project]\nname="api"\n',
                                                     "api/requirements.txt": "fastapi\n",
                                                     "api/main.py": "import fastapi\n"}, "[broken\n", '[project]\nname="tool"\n'),
                ("web", "react", "tsconfig.json", {"web/tsconfig.json": "{}",
                                                  "web/package.json": '{"name":"web","dependencies":{"react":"19"}}',
                                                  "web/app.ts": 'import {version} from "react";\nconsole.log(version);\n'},
                 "not JSON", "{}")]:
            q = self.tmp / f"r11-7-{tid}"
            self.commit(q, ALEX, files)
            stages = [self.uses(self.as_(ALEX, q / folder), tid)]
            for who, content in ((BEA, bad), (CY, good)):
                self.commit(q, who, {"sibling/" + config: content})
                stages.append(self.uses(self.as_(ALEX, q / folder), tid))
            self.assertEqual(stages, [["found"]] * 3, tid)
            self.commit(q, BEA, {f"{folder}/{config}": bad})
            self.assertEqual(self.uses(self.as_(ALEX, q / folder), tid), ["not_checked"], tid)

    def test_r11_typescript_extension_substitution(self):
        """R11 #8: an alias from react to ./local.js resolves, as tsc does, to the existing
        local.ts: a local import, no React. Control: ./missing.js with no such file falls back to
        node_modules, so the declared react stays found."""
        tsconfig = ('{"compilerOptions":{"paths":{"react":["./%s"]},"module":"esnext",'
                    '"moduleResolution":"bundler","noEmit":true}}')
        for target, want in (("local.js", []), ("missing.js", ["found"])):
            q = self.tmp / f"r11-8-{target}"
            self.commit(q, ALEX, {"package.json": '{"name":"app","dependencies":{"react":"19"}}',
                                  "tsconfig.json": tsconfig % target,
                                  "app.ts": 'import {version} from "react";\nconsole.log(version);\n',
                                  "local.ts": 'export const version="local";\n'})
            got = self.uses(self.as_(ALEX, q), "react")
            self.assertEqual(got, want or ["not_found"], target)

    def test_r11_workspace_globs_match_as_npm_does(self):
        """R11 #9: with workspaces packages/*, a nested sample named react under
        packages/other/examples is no member: the real react in packages/web stays found.
        packages/** reaches it (a local react: not_found), and excluding it restores found."""
        for globs, want in ((["packages/*"], ["found"]), (["packages/**"], ["not_found"]),
                            (["packages/**", "!packages/other/examples/widgets"], ["found"])):
            q = self.tmp / f"r11-9-{len(globs)}-{globs[0][-1]}"
            self.commit(q, ALEX, {"package.json": json.dumps({"workspaces": globs}),
                                  "packages/web/package.json": '{"name":"web","dependencies":{"react":"19"}}',
                                  "packages/web/src/main.ts": 'import {version} from "react";\nconsole.log(version);\n'})
            self.commit(q, BEA, {"packages/other/examples/widgets/package.json": '{"name":"react"}'})
            self.assertEqual(self.uses(self.as_(ALEX, q / "packages/web"), "react"), want, globs)

    def test_r11_selectors_never_collide(self):
        """R11 #10: the author named olduser with an empty email and an author whose imported
        address is literally name:olduser get separate select values; each round-trips to only
        its own commit, line and technology. Plain email and name: selectors work as before."""
        q = self.tmp / "r11-10"
        self.commit(q, ("olduser", ""), {"legacy.py": "import fastapi\n"})
        self.commit(q, ("Other", "name:olduser"), {"other.py": "import flask\n"})
        self.commit(q, ALEX, {"a.py": "import django\n"})
        rows = self.assert_listing_matches(q)["identities"]
        self.assertEqual(sorted(r["select"] for r in rows), sorted([ALEX[1], "email:name:olduser", "name:olduser"]))
        for row in rows:
            art = self.as_(row["select"], q)
            self.assertEqual(self.counts(art), (1, 1), row)
            own = {"": "fastapi", "name:olduser": "flask", ALEX[1]: "django"}[row["email"]]
            self.assertEqual({e["technology"] for e in art["entries"] if "found" in self.uses(art, e["technology"])}, {own}, row)
        self.assertEqual(self.counts(self.as_("email:" + ALEX[1], q)), (1, 1))

    # ---------------------------------------------------------------- twelfth review: ten more findings

    def r12(self, name: str) -> Path:
        return self.tmp / "r12" / name

    def mailmaps(self, left: Path, right: Path, line: str = "<raw@demo.invalid>") -> None:
        """Each clone commits a .mailmap mapping `line` to its own person (Alex left, Bea right)."""
        for p, who in ((left, ALEX), (right, BEA)):
            self.commit(p, CY, {".mailmap": f"{who[0]} <{who[1]}> {line}\n"})

    def test_r12_known_coauthor_survives_both_trailer_orders(self):
        """R12 #1: Cy's commit with a co-author whose identity the clones' mailmaps send to
        different people (conflicting) and Alex as a second co-author. In both trailer orders
        Alex keeps the commit (no lines: Cy wrote them), the conflict is reported, and the
        conflicting participant is listed under nobody. Control: without Alex's trailer, Alex
        has no commit."""
        for i, order in enumerate((("Unclear <raw@demo.invalid>", f"{ALEX[0]} <{ALEX[1]}>"),
                                   (f"{ALEX[0]} <{ALEX[1]}>", "Unclear <raw@demo.invalid>"),
                                   ("Unclear <raw@demo.invalid>",))):
            left = self.r12(f"order{i}") / "left"
            self.commit(left, CY, {"api/app.py": "import fastapi\n"},
                        "work\n\n" + "".join(f"Co-authored-by: {co}\n" for co in order))
            right = self.clone(left, left.parent / "right")
            self.mailmaps(left, right)
            paths = (left / "api", right / "api")
            rows = {r["select"] for r in self.listing(*paths)["identities"]}
            art = self.as_(ALEX, *paths)
            want = (1, 0) if len(order) == 2 else (0, 0)
            self.assertEqual((rows, self.counts(art), {r.get("incomplete") for r in art["repos"]}),
                             ({ALEX[1], CY[1]} if len(order) == 2 else {CY[1]}, want, {"identity_conflict"}), order)

    def test_r12_name_qualified_author_and_coauthor(self):
        """R12 #1: author Old A and co-author Old B share one address; name-specific mailmap lines
        send them to Alex and Bea. Both keep the commit (Alex its lines). Control: a trailer
        repeating the author's own raw identity adds no one."""
        q = self.r12("named")
        self.commit(q, ("Old A", "shared@demo.invalid"), {"api/app.py": "import fastapi\n"},
                    "work\n\nCo-authored-by: Old B <shared@demo.invalid>\nCo-authored-by: Old A <shared@demo.invalid>\n")
        self.commit(q, CY, {".mailmap": f"{ALEX[0]} <{ALEX[1]}> Old A <shared@demo.invalid>\n"
                                        f"{BEA[0]} <{BEA[1]}> Old B <shared@demo.invalid>\n"})
        self.assertEqual([self.counts(self.as_(w, q / "api")) for w in (ALEX, BEA)], [(1, 1), (1, 0)])
        self.assertEqual({r["select"]: r["commits"] for r in self.listing(q / "api")["identities"]},
                         {ALEX[1]: 1, BEA[1]: 1})

    def test_r12_clean_merge_keeps_both_introducers(self):
        """R12 #2: Alex and Bea each add a different FastAPI import to one file on their own
        branch; Cy's clean merge keeps both. Both are credited, Cy isn't, whichever branch is the
        merge's first parent. Control: when Bea's branch drops its import before the merge, only
        Alex is credited."""
        base = "VERSION = 1\n" + "".join(f"CONST_{n} = {n}\n" for n in range(12)) + "DEBUG = False\n"
        for i, (first, dropped) in enumerate(((0, False), (1, False), (0, True))):
            q = self.r12(f"merge{i}")
            self.commit(q, CY, {"main.py": base})
            self.git_as(q, BEA, "checkout", "-q", "-b", "feature")
            self.commit(q, BEA, {"main.py": base + "\nfrom fastapi import APIRouter\nrouter=APIRouter()\n"})
            if dropped:
                self.commit(q, BEA, {"main.py": base + "\nrouter=None\n"})
            self.git_as(q, ALEX, "checkout", "-q", "main")
            self.commit(q, ALEX, {"main.py": "from fastapi import FastAPI\napp=FastAPI()\n" + base})
            if first:
                self.git_as(q, BEA, "checkout", "-q", "feature")
            self.git_as(q, CY, "merge", "-q", "--no-ff", "main" if first else "feature", "-m", "clean merge")
            want = [["found"], [] if dropped else ["found"], []]
            self.assertEqual([self.uses(self.as_(w, q)) for w in (ALEX, BEA, CY)], want, (first, dropped))

    def test_r12_distinguishable_moves_keep_their_own_origins(self):
        """R12 #3: Cy moves Alex's `import fastapi` into web/ and Bea's `from fastapi import
        FastAPI` into api/ in one commit: each project credits only the author of the line it
        received. Control: identical lines can't be told apart, so both authors are credited in
        both projects."""
        for i, (left, right) in enumerate((("import fastapi", "from fastapi import FastAPI"),
                                           ("import fastapi", "import fastapi"))):
            q = self.r12(f"moves{i}")
            self.commit(q, ALEX, {"left.py": f"{left}\nx=1\n"})
            self.commit(q, BEA, {"right.py": f"{right}\ny=2\n"})
            self.commit(q, CY, {"left.py": "x=1\n", "right.py": "y=2\n",
                                "web/main.py": f"{left}\nz=5\n", "api/main.py": f"{right}\nz=3\n"})
            for dest, owner in (("web", [ALEX]), ("api", [BEA])):
                got = [w for w in (ALEX, BEA, CY) if "found" in self.uses(self.as_(w, q / dest))]
                self.assertEqual(got, owner if i == 0 else [ALEX, BEA], (dest, left, right))

    def test_r12_copies_credit_the_copier_consistently(self):
        """R12 #4: one occurrence given up while another stays, two copies added elsewhere: the
        original author and the copier are both credited. A blank line between two imports can't
        change who owns them: the moved line is Alex's, the new one Bea's either way. Control:
        one given up, one added: only the original author."""
        q = self.r12("copy")
        self.commit(q, ALEX, {"src.py": "import fastapi\n\ndef f():\n    import fastapi\n"})
        self.commit(q, CY, {"src.py": "import fastapi\n\ndef f():\n    pass\n",
                            "d1/x.py": "import fastapi\n", "d2/x.py": "import fastapi\n"})
        self.assertEqual([self.uses(self.as_(w, q / "d1")) for w in (ALEX, CY)], [["found"], ["found"]])
        q = self.r12("copy1")
        self.commit(q, ALEX, {"src.py": "import fastapi\n\ndef f():\n    import fastapi\n"})
        self.commit(q, CY, {"src.py": "import fastapi\n\ndef f():\n    pass\n", "d1/x.py": "import fastapi\n"})
        self.assertEqual([self.uses(self.as_(w, q / "d1")) for w in (ALEX, CY)], [["found"], []])
        for i, gap in enumerate(("", "\n", "\n\n")):
            q = self.r12(f"gap{i}")
            self.commit(q, ALEX, {"legacy.py": "from fastapi import FastAPI\nx=1\n"})
            self.commit(q, BEA, {"legacy.py": "x=1\n",
                                 "api/main.py": "from fastapi import FastAPI\n" + gap + "from fastapi import APIRouter\n"})
            self.assertEqual([self.uses(self.as_(w, q / "api")) for w in (ALEX, BEA)], [["found"], ["found"]], repr(gap))

    def found_by(self, path: Path) -> list:
        """Who of Alex, Bea and Cy is credited with FastAPI in `path`."""
        return [w[0] for w in (ALEX, BEA, CY) if "found" in self.uses(self.as_(w, path))]

    def test_r12_given_up_copies_are_counted(self):
        """R12 adversarial: Alex and Bea each give up `import fastapi`; Cy re-adds it once and
        writes `from fastapi import FastAPI` elsewhere. One given-up copy is re-added nowhere, so
        the rewritten line came from Alex's or Bea's: both, in both projects, whichever project
        gets which line. Control: when both copies are re-added, the rewritten line is Cy's."""
        for i, (one, two, again) in enumerate((("web", "api", False), ("api", "web", False), ("web", "api", True))):
            q = self.r12(f"counted{i}")
            self.commit(q, ALEX, {"a.py": "import fastapi\nx=1\n"})
            self.commit(q, BEA, {"b.py": "import fastapi\ny=2\n"})
            self.commit(q, CY, {"a.py": "x=1\n", "b.py": "y=2\n", f"{one}/c.py": "import fastapi\nz=1\n",
                                f"{two}/d.py": "from fastapi import FastAPI\nw=2\n",
                                **({"lib/e.py": "import fastapi\n"} if again else {})})
            self.assertEqual(self.found_by(q / one), ["Alex Atlas", "Bea Birch"], (one, again))
            self.assertEqual(self.found_by(q / two), ["Cy Cedar"] if again else ["Alex Atlas", "Bea Birch"], (two, again))

    def test_r12_rename_rewrites_in_its_own_file(self):
        """R12 adversarial: Cy renames old/a.py to new/a.py, rewriting its `import fastapi` as `from
        fastapi import FastAPI`, and writes `from fastapi import Depends` in web/: the rename keeps
        Alex's import (rule 1), and the rewrite pairs within the renamed file, so web/ is Cy's.
        Control: moving the line out of the renamed file credits Alex in web/."""
        pad = "".join(f"VALUE_{n} = {n}\n" for n in range(15))
        for i, (renamed, web, want) in enumerate((("from fastapi import FastAPI\n" + pad, "from fastapi import Depends\n", "Cy Cedar"),
                                                  (pad, "import fastapi\n", "Alex Atlas"))):
            q = self.r12(f"rename{i}")
            self.commit(q, ALEX, {"old/a.py": "import fastapi\n" + pad})
            (q / "old/a.py").unlink()
            self.commit(q, CY, {"new/a.py": renamed, "web/b.py": web + "q=1\n"})
            self.assertEqual(self.found_by(q / "web"), [want])
            if i == 0:
                self.assertEqual(self.found_by(q / "new"), ["Alex Atlas"])

    def test_r12_merge_moves_follow_every_parent(self):
        """R12 adversarial: Cy's merge moves an import, either out of Alex's a.py into web/ (Alex's
        branch) or out of Bea's helper.py into web/main.py, which holds Alex's import. Credit is
        the same whichever branch is the merge's first parent."""
        pad = "".join(f"VALUE_{n} = {n}\n" for n in range(15))
        for first in (0, 1):
            q = self.r12(f"mmove{first}")
            self.commit(q, CY, {"web/main.py": "VERSION = 1\n" + pad})
            self.git_as(q, BEA, "checkout", "-q", "-b", "feat")
            self.commit(q, BEA, {"helper.py": "from fastapi import Depends\nh=1\n"})
            self.git_as(q, ALEX, "checkout", "-q", "main")
            self.commit(q, ALEX, {"web/main.py": "import fastapi\nVERSION = 1\n" + pad, "a.py": "import flask\nx=1\n"})
            if first:
                self.git_as(q, CY, "checkout", "-q", "feat")
            self.git_as(q, CY, "merge", "-q", "--no-ff", "--no-commit", "main" if first else "feat")
            write(q, "helper.py", "h=1\n")
            write(q, "a.py", "x=1\n")
            write(q, "web/main.py", "import fastapi\nfrom fastapi import Depends\nVERSION = 1\n" + pad)
            write(q, "web/app.py", "import flask\ny=1\n")
            self.git_as(q, CY, "add", "-A")
            self.git_as(q, CY, "commit", "-q", "-m", "merge and move")
            self.assertEqual(self.found_by(q / "web"), ["Alex Atlas", "Bea Birch"], first)
            self.assertEqual([w[0] for w in (ALEX, BEA, CY) if "found" in self.uses(self.as_(w, q / "web"), "flask")],
                             ["Alex Atlas"], first)

    def ts_app(self, q: Path, opts: dict, extra: dict | None = None) -> list:
        self.commit(q, ALEX, {"package.json": '{"name":"app","dependencies":{"react":"19"}}',
                              "tsconfig.json": json.dumps({"compilerOptions": {"module": "esnext",
                                                                               "moduleResolution": "bundler", **opts}}),
                              "app.ts": 'import {version} from "react";\nconsole.log(version);\n',
                              "src/react.ts": 'export const version="local";\n', **(extra or {})})
        return self.uses(self.as_(ALEX, q), "react")

    def test_r12_tsconfig_paths_uses_the_winning_pattern(self):
        """R12 #5 (checked with tsc --traceResolution): an exact pattern beats a wildcard, and of
        wildcards the longest prefix wins; when the winner's target is missing, tsc goes to
        node_modules, not to another pattern. Controls: a lone "*" resolves src/react.ts, and a
        winning pattern whose target exists is local."""
        for i, (paths, want) in enumerate((({"react": ["./missing.js"], "*": ["./src/*"]}, ["found"]),
                                           ({"*": ["./src/*"], "react": ["./missing.js"]}, ["found"]),
                                           ({"*": ["./src/*"], "re*": ["./other/*"]}, ["found"]),
                                           ({"*": ["./src/*"]}, ["not_found"]),
                                           ({"*": ["./other/*"], "re*": ["./src/re*"]}, ["not_found"]))):
            self.assertEqual(self.ts_app(self.r12(f"ts{i}"), {"paths": paths}), want, paths)

    def test_r12_only_the_governing_tsconfig_applies(self):
        """R12 #6: tsconfig.demos.json beside web/tsconfig.json (include src) governs demo/ only
        through references, so neither its alias nor its being malformed reaches src/. Controls:
        referenced by tsconfig.json (files: [], references), its alias applies to the files it
        includes, and a malformed tsconfig.json itself still leaves resolution unknown."""
        files = {"web/package.json": '{"name":"web","dependencies":{"react":"19"}}',
                 "web/tsconfig.json": '{"include":["src"]}',
                 "web/src/main.ts": 'import {version} from "react";\nconsole.log(version);\n',
                 "web/demo/react.ts": 'export const version="local";\n'}
        demos = '{"include":["src"],"compilerOptions":{"paths":{"react":["./demo/react.ts"]}}}'
        for i, (change, want) in enumerate((({"web/tsconfig.demos.json": demos.replace('"src"', '"demo"')}, ["found"]),
                                            ({"web/tsconfig.demos.json": "not valid JSON"}, ["found"]),
                                            ({"web/tsconfig.demos.json": demos,
                                              "web/tsconfig.json": '{"files":[],"references":[{"path":"./tsconfig.demos.json"}]}'},
                                             ["not_found"]),
                                            ({"web/tsconfig.json": "not valid JSON"}, ["not_checked"]))):
            q = self.r12(f"tsdemo{i}")
            self.commit(q, ALEX, files)
            self.commit(q, BEA, change)
            self.assertEqual(self.uses(self.as_(ALEX, q / "web"), "react"), want, change)

    def workspace(self, q: Path, opts: dict, yaml: str | None = None, folder: str = "packages/web") -> list:
        """A workspace with packages/other named react; Alex imports react in `folder`."""
        files = {"package.json": json.dumps({"name": "root", **opts}),
                 "packages/other/package.json": '{"name":"react","version":"19.0.0"}',
                 folder + "/package.json": '{"name":"web","dependencies":{"react":"19"}}',
                 folder + "/a.ts": 'import {version} from "react";\nconsole.log(version);\n',
                 **({"pnpm-workspace.yaml": yaml} if yaml is not None else {})}
        self.commit(q, ALEX, files)
        return self.uses(self.as_(ALEX, q / folder), "react")

    def test_r12_valid_pnpm_lists(self):
        """R12 #7 (checked with pnpm 11.9.0): an indented or unindented block sequence and a flow
        sequence holding a quoted brace pattern all list packages/other: React there is local.
        Controls: a malformed list is unknown (not_checked), and a file without packages is no
        workspace."""
        for i, (yaml, want) in enumerate((("packages:\n  - 'packages/*'\n", ["not_found"]),
                                          ("packages:\n- 'packages/*'\n", ["not_found"]),
                                          ("packages: ['packages/{web,other}']\n", ["not_found"]),
                                          ('"packages":\n  - packages/*\n', ["not_found"]),
                                          ("packages: [\n  'packages/*',\n]\n", ["not_found"]),
                                          ("packages: &pk\n  - &p 'packages/*'\n", ["not_found"]),
                                          ("packages: ['packages/*'\n", ["not_checked"]),
                                          ("onlyBuiltDependencies:\n- esbuild\n", ["found"]))):
            self.assertEqual(self.workspace(self.r12(f"pnpm{i}"), {}, yaml), want, yaml)

    def test_r12_workspace_patterns_by_package_manager(self):
        """R12 #8: npm reads its patterns in order, so a later pattern re-includes what an earlier
        `!` excluded (checked with npm); pnpm's exclusions always win (checked with pnpm)."""
        patterns = ["packages/*", "!packages/other", "packages/other"]
        self.assertEqual(self.workspace(self.r12("npm"), {"workspaces": patterns}), ["not_found"])
        yaml = "packages:\n" + "".join(f"  - '{p}'\n" for p in patterns)
        self.assertEqual(self.workspace(self.r12("pnpm"), {}, yaml), ["found"])
        self.assertEqual(self.workspace(self.r12("npm-out"), {"workspaces": patterns[:2]}), ["found"])

    def test_r12_independent_app_outside_the_workspace(self):
        """R12 #9: apps/independent has its own package.json and is no workspace member: a member
        named react doesn't make its React local, and renaming that member changes no credit.
        Control: a member app (packages/web) does resolve the member."""
        q = self.r12("outside")
        before = self.workspace(q, {"workspaces": ["packages/*"]}, folder="apps/independent")
        self.commit(q, BEA, {"packages/other/package.json": '{"name":"other","version":"19.0.0"}'})
        after = [self.uses(self.as_(w, q / "apps/independent"), "react") for w in (ALEX, BEA)]
        self.assertEqual((before, after), (["found"], [["found"], []]))
        self.assertEqual(self.workspace(self.r12("member"), {"workspaces": ["packages/*"]}), ["not_found"])

    def test_r12_identity_note_keeps_known_people(self):
        """R12 #10: Cy authors a commit beside a conflicting co-author: Cy is listed with it, and
        the note says only the participants that can't be told go unlisted, never the commits."""
        left = self.r12("note") / "left"
        self.commit(left, CY, {"api/app.py": "import fastapi\n"}, "work\n\nCo-authored-by: Unclear <raw@demo.invalid>\n")
        right = self.clone(left, left.parent / "right")
        self.mailmaps(left, right)
        report = self.listing(left / "api", right / "api")
        self.assertEqual([(i["select"], i["commits"]) for i in report["identities"]], [(CY[1], 1)])
        notes = " ".join(report["notes"])
        self.assertNotIn("those commits aren't listed under anyone", notes)
        self.assertIn("those participants aren't listed under anyone, and the commits' other participants keep them", notes)

    # ---------------------------------------------------------------- thirteenth review: occurrences

    def r13(self, name: str) -> Path:
        return self.tmp / "r13" / name

    def test_r13_shared_email_roles_under_conflict(self):
        """R13 #1: author Old A and co-author Old B share an address; the clones agree Old B is Alex
        and disagree on Old A. Alex keeps the commit (no lines) whichever clone holds which map.
        Control: when they also disagree on Old B, nobody is listed."""
        for i, agree in ((0, True), (1, True), (0, False)):
            left = self.r13(f"roles{i}{agree}") / "left"
            self.commit(left, ("Old A", "shared@demo.invalid"), {"api/app.py": "import fastapi\n"},
                        "work\n\nCo-authored-by: Old B <shared@demo.invalid>\n")
            right = self.clone(left, left.parent / "right")
            for j, folder in enumerate((left, right)):
                w = (ALEX, BEA)[i ^ j]
                b = ALEX if agree else w
                self.commit(folder, CY, {".mailmap": f"{w[0]} <{w[1]}> Old A <shared@demo.invalid>\n"
                                                     f"{b[0]} <{b[1]}> Old B <shared@demo.invalid>\n"})
            paths = (left / "api", right / "api")
            listed = [p["select"] for p in self.listing(*paths)["identities"]]
            art = self.as_(ALEX, *paths)
            # Old A's evidence stays unknown (not_checked), never Alex's or anyone's
            self.assertEqual((listed, self.counts(art), "found" in self.uses(art)),
                             (([ALEX[1]], (1, 0), False) if agree else ([], (0, 0), False)), (i, agree))

    def owners(self, path: Path, tid: str = "fastapi") -> list:
        return [w[0] for w in (ALEX, BEA, CY) if "found" in self.uses(self.as_(w, path), tid)]

    def test_r13_occurrences_keep_their_authors_across_commits(self):
        """R13 #2: Alex's and Bea's imports are consolidated into one file, then split into web/ and
        api/: each keeps its own author through both commits. Bea's import added to Alex's file and
        later moved out is Bea's, and the file it left keeps Alex's. Control: identical lines
        can't be told apart, so both authors in both."""
        a, b = "import fastapi\n", "from fastapi import FastAPI\n"
        for i, (one, two) in enumerate(((a, b), (a, a))):
            q = self.r13(f"split{i}")
            self.commit(q, ALEX, {"old1.py": one + "x=1\n"})
            self.commit(q, BEA, {"old2.py": two + "y=1\n"})
            self.commit(q, CY, {"old1.py": "x=1\n", "old2.py": "y=1\n", "both/app.py": one + two + "z=1\n"})
            self.assertEqual(self.owners(q / "both"), ["Alex Atlas", "Bea Birch"])
            self.commit(q, CY, {"both/app.py": "z=1\n", "web/w.py": one + "k=1\n", "api/a.py": two + "t=2\n"})
            want = [["Alex Atlas"], ["Bea Birch"]] if i == 0 else [["Alex Atlas", "Bea Birch"]] * 2
            self.assertEqual([self.owners(q / f) for f in ("web", "api")], want)
        q = self.r13("later")
        self.commit(q, ALEX, {"lib/old.py": a + "x=1\n"})
        self.commit(q, BEA, {"lib/old.py": a + b + "x=1\n"})
        self.assertEqual(self.owners(q / "lib"), ["Alex Atlas", "Bea Birch"])  # each occurrence its author
        self.commit(q, CY, {"lib/old.py": a + "x=1\n", "api/file.py": b + "w=1\n"})
        self.assertEqual([self.owners(q / f) for f in ("api", "lib")], [["Bea Birch"], ["Alex Atlas"]])

    def test_r13_rename_keeps_only_its_own_occurrence(self):
        """R13 #3: Alex's file is renamed unchanged into web/ while Bea's different import moves to
        api/: web/ is Alex's alone. Control (D23): an identical import given up beside the rename
        and re-added nowhere was consolidated into it: both."""
        filler = "".join(f"VAR_{n} = {n}\n" for n in range(20))
        for i, two in enumerate(("from fastapi import FastAPI\n", "import fastapi\n")):
            q = self.r13(f"rename{i}")
            self.commit(q, ALEX, {"old1.py": "import fastapi\n" + filler})
            self.commit(q, BEA, {"old2.py": two + "y=2\n"})
            (q / "old1.py").unlink()
            self.commit(q, CY, {"web/main.py": "import fastapi\n" + filler, "old2.py": "y=2\n",
                                **({"api/main.py": two + "z=2\n"} if i == 0 else {})})
            self.assertEqual(self.owners(q / "web"), ["Alex Atlas"] if i == 0 else ["Alex Atlas", "Bea Birch"])
            if i == 0:
                self.assertEqual(self.owners(q / "api"), ["Bea Birch"])

    def test_r13_one_copy_rule_for_every_line_length(self):
        """R13 #4: one occurrence given up, two added: the original author and the copier, for a
        short and a long import alike, and also when the copies go into files that already use
        FastAPI. Controls: a byte-identical file copy is the original's (D3: the copier wrote
        nothing), and an edited copy whose source keeps its line is the copier's, at any length."""
        long = "from fastapi import FastAPI, APIRouter, HTTPException, Depends\n"
        for i, line in enumerate(("import fastapi\n", long)):
            q = self.r13(f"copies{i}")
            self.commit(q, ALEX, {"src.py": line + "x=1\n"})
            self.commit(q, CY, {"src.py": "x=1\n", "web/main.py": line + "y=2\n", "api/main.py": line + "z=3\n"})
            self.assertEqual(self.owners(q), ["Alex Atlas", "Cy Cedar"], line)
            q = self.r13(f"kept{i}")
            self.commit(q, ALEX, {"src.py": line + "x=1\n"})
            self.commit(q, CY, {"web/main.py": line + "y=2\n"})
            self.assertEqual(self.owners(q / "web"), ["Cy Cedar"], line)
            q = self.r13(f"exact{i}")
            self.commit(q, ALEX, {"src.py": line + "x=1\n"})
            self.commit(q, CY, {"web/main.py": line + "x=1\n"})
            self.assertEqual(self.owners(q / "web"), ["Alex Atlas"], line)
        q = self.r13("existing")
        self.commit(q, ALEX, {"legacy.py": "import fastapi\nx=1\n"})
        self.commit(q, BEA, {"web/existing.py": "import fastapi\nz=2\n", "api/existing.py": "import fastapi\ny=2\n"})
        self.commit(q, CY, {"legacy.py": "x=1\n",
                            "web/existing.py": "import fastapi\nz=2\n\ndef get():\n    import fastapi\n    return fastapi\n",
                            "api/existing.py": "import fastapi\ny=2\n\ndef fetch():\n    import fastapi\n    return fastapi\n"})
        self.assertEqual([self.owners(q / f) for f in ("web", "api")], [["Alex Atlas", "Bea Birch", "Cy Cedar"]] * 2)

    TS_ALIAS = {"compilerOptions": {"paths": {"react": ["./shim.ts"]}, "moduleResolution": "bundler",
                                    "module": "esnext", "noEmit": True}}

    def ts_project(self, label: str, importer: str, extra: dict) -> list:
        """React's use flags for `importer` (which imports react) in a fixture with a local shim."""
        q = self.r13(label)
        files = {"package.json": {"name": "demo", "dependencies": {"react": "19"}},
                 "shim.ts": 'export const version="local";\n', "server/app.ts": "export const value=1;\n",
                 importer: 'import {version} from "react";\nconsole.log(version);\n', **extra}
        self.commit(q, ALEX, {k: v if isinstance(v, str) else json.dumps(v) for k, v in files.items()})
        return self.uses(self.as_(ALEX, q), "react")

    def test_r13_javascript_project_selection(self):
        """R13 #5, #6 (checked with the TypeScript language service): a jsconfig.json beside a
        tsconfig.json that doesn't cover the file governs it; a .js file is a tsconfig project's
        only with allowJs; a referenced config may have any file name. Controls: the same
        config without the reference, and a .ts file under the same tsconfig."""
        alias, opts = self.TS_ALIAS, self.TS_ALIAS["compilerOptions"]
        js = {"jsconfig.json": {**alias, "include": ["client"]}}
        cases = (("jsonly", "client/app.js", js, "not_found"),
                 ("mixed", "client/app.js", {**js, "tsconfig.json": {"include": ["server"]}}, "not_found"),
                 ("allowjs", "client/app.js", {"tsconfig.json": {"compilerOptions": {**opts, "allowJs": True}}}, "not_found"),
                 ("nojs", "client/app.js", {"tsconfig.json": alias}, "found"),
                 ("tsfile", "client/app.ts", {"tsconfig.json": alias}, "not_found"),
                 ("anyname", "client/app.ts", {"tsconfig.json": {"files": [], "references": [{"path": "./project.json"}]},
                                               "project.json": {**alias, "include": ["client"]}}, "not_found"),
                 ("unreferenced", "client/app.ts", {"tsconfig.json": {"files": []},
                                                    "project.json": {**alias, "include": ["client"]}}, "found"))
        for label, importer, extra, want in cases:
            self.assertEqual(self.ts_project(label, importer, extra), [want], label)

    def test_r13_project_membership_as_tsc_lists_it(self):
        """R13 #7: include ["*"] takes the config folder's own files, not nested ones; a file outside
        include that an included file imports is in the project (tsc lists it). Controls: include
        ["client"] covers the folder; nothing imports the file: not in the project."""
        alias = self.TS_ALIAS
        cases = (("star", {"tsconfig.json": {**alias, "include": ["*"]}}, "found"),
                 ("folder", {"tsconfig.json": {**alias, "include": ["client"]}}, "not_found"),
                 ("pulled", {"tsconfig.json": {**alias, "include": ["server"]}, "server/app.ts": 'import "../client/app";\n'},
                  "not_found"),
                 ("unpulled", {"tsconfig.json": {**alias, "include": ["server"]}}, "found"))
        for label, extra, want in cases:
            self.assertEqual(self.ts_project(label, "client/app.ts", extra), [want], label)

    def test_r13_pulled_in_by_a_later_import(self):
        """R13 #7 in history: client/app.ts imports react (a local shim through the alias) from the
        start, outside include; Bea later imports it from an included file, which pulls it into
        the project and makes React local. Alex's evidence is credited while it was third-party
        and goes away once local: the walk reads the imports of the revision it is at."""
        q = self.r13("pulled-later")
        files = {"package.json": {"name": "demo", "dependencies": {"react": "19"}}, "shim.ts": "export const v=1;\n",
                 "tsconfig.json": {**self.TS_ALIAS, "include": ["server"]}, "server/app.ts": "export const value=1;\n",
                 "client/app.ts": 'import {version} from "react";\nconsole.log(version);\n'}
        self.commit(q, ALEX, {k: v if isinstance(v, str) else json.dumps(v) for k, v in files.items()})
        self.assertEqual(self.uses(self.as_(ALEX, q), "react"), ["found"])
        self.commit(q, BEA, {"server/app.ts": 'import "../client/app";\nexport const value=1;\n'})
        self.assertEqual(self.uses(self.as_(ALEX, q), "react"), ["not_found"])
        self.assertNotIn("found", self.uses(self.as_(BEA, q), "react"))

    def test_r13_one_package_manager_reads_the_workspace(self):
        """R13 #8: a pnpm project (packageManager or pnpm-workspace.yaml) reads only
        pnpm-workspace.yaml, so its exclusion keeps the member named react out, whatever
        package.json's workspaces say. Controls: packageManager npm reads only package.json's list."""
        def run(label, pkg, yaml):
            q = self.r13(label)
            self.commit(q, ALEX, {"package.json": json.dumps({"name": "root", "private": True, **pkg}),
                                  **({"pnpm-workspace.yaml": yaml} if yaml else {}),
                                  "packages/other/package.json": '{"name":"react","version":"19.0.0"}',
                                  "packages/web/package.json": '{"name":"web","dependencies":{"react":"19"}}',
                                  "packages/web/app.ts": 'import {version} from "react";\nconsole.log(version);\n'})
            return self.uses(self.as_(ALEX, q / "packages/web"), "react")
        yaml = "packages:\n  - 'packages/*'\n  - '!packages/other'\n"
        ws = {"workspaces": ["packages/*"]}
        self.assertEqual(run("pnpm-declared", {**ws, "packageManager": "pnpm@11.9.0"}, yaml), ["found"])
        self.assertEqual(run("pnpm-file", ws, yaml), ["found"])
        self.assertEqual(run("npm-declared", {**ws, "packageManager": "npm@11.0.0"}, yaml), ["not_found"])
        self.assertEqual(run("npm-only", ws, None), ["not_found"])

    # ---------------------------------------------------------------- fourteenth review

    def r14(self, name: str) -> Path:
        return self.tmp / "r14" / name

    def test_r14_every_occurrence_counts_however_many(self):
        """R14 #1: Alex writes 70 imports inside functions, Bea adds the 71st: both (no cap). Cy
        deletes the first: still Alex and Bea, never Cy. Control: Bea's import at the top too."""
        def block(n):
            return f"def get_{n}():\n    import fastapi\n    return fastapi\n\n"
        original = "".join(block(n) for n in range(70))
        for top in (False, True):
            q = self.r14(f"many-{top}")
            self.commit(q, ALEX, {"main.py": original})
            self.commit(q, BEA, {"main.py": ("import fastapi\n" + original) if top else original + block(70)})
            self.assertEqual(self.owners(q), ["Alex Atlas", "Bea Birch"], top)
            if not top:
                self.commit(q, CY, {"main.py": original[len(block(0)):] + block(70)})
                self.assertEqual(self.owners(q), ["Alex Atlas", "Bea Birch"])

    def test_r14_statements_are_told_apart_by_their_whole_text(self):
        """R14 #2: different multi-line imports of one module move to separate projects: each keeps
        its own author (Python and TypeScript). Control: identical statements can't be told apart
        (each new file gets a line of its own: a byte-identical file is paired by git instead)."""
        for ext, tech, a, b in (("py", "fastapi", "from fastapi import (\n    FastAPI,\n)\n", "from fastapi import (\n    APIRouter,\n)\n"),
                                ("ts", "react", 'import {\n  createElement,\n} from "react";\n', 'import {\n  useState,\n} from "react";\n')):
            for same in (False, True):
                q = self.r14(f"multi-{ext}-{same}")
                two = a if same else b
                x, y = ("x = 1\n", "y = 2\n") if ext == "py" else ("const x = 1;\n", "const y = 2;\n")
                note = "# " if ext == "py" else "// "
                self.commit(q, ALEX, {"oldA." + ext: a + x})
                self.commit(q, BEA, {"oldB." + ext: two + y})
                self.commit(q, CY, {"oldA." + ext: x, "oldB." + ext: y, "web/main." + ext: a + x + note + "ok\n",
                                    "api/router." + ext: two + y + note + "other\n"})
                want = [["Alex Atlas", "Bea Birch"]] * 2 if same else [["Alex Atlas"], ["Bea Birch"]]
                self.assertEqual([self.owners(q / f, tech) for f in ("web", "api")], want, (ext, same))

    def test_r14_comments_and_layout_keep_a_statement(self):
        """R14 #3: Cy adds a trailing comment to each of two imports by Alex and Bea, then moves
        Bea's: Bea's alone, as without the comments. A statement grown in place (an item added to
        a tool table) stays its author's too."""
        for changed in (False, True):
            q = self.r14(f"comments-{changed}")
            a, b = "from fastapi import FastAPI\n", "from fastapi import APIRouter\n"
            self.commit(q, ALEX, {"one.py": a + "x=1\n"})
            self.commit(q, BEA, {"one.py": a + b + "x=1\n"})
            if changed:
                a, b = a.rstrip() + "  # app\n", b.rstrip() + "  # routes\n"
                self.commit(q, CY, {"one.py": a + b + "x=1\n"})
            self.commit(q, CY, {"one.py": a + "x=1\n", "api/app.py": b + "r=3\n"})
            self.assertEqual(self.owners(q / "api"), ["Bea Birch"], changed)

    def test_r14_copies_given_up_are_counted_once(self):
        """R14 #4: Alex and Bea each give up `import fastapi`; Cy adds one back and two rewritten
        imports: one rewrite has a source, the other is Cy's. Control: one rewrite only."""
        for extra in (False, True):
            q = self.r14(f"rewrites-{extra}")
            self.commit(q, ALEX, {"l.py": "import fastapi\nx=1\n"})
            self.commit(q, BEA, {"r.py": "import fastapi\ny=2\n"})
            self.commit(q, CY, {"l.py": "x=1\n", "r.py": "y=2\n", "web/w.py": "import fastapi\nk=3\n",
                                "api/f.py": "from fastapi import FastAPI\nz=4\n",
                                **({"second/app.py": "from fastapi import APIRouter\nc=5\n"} if extra else {})})
            self.assertEqual(self.owners(q), ["Alex Atlas", "Bea Birch"] + (["Cy Cedar"] if extra else []), extra)

    def r14_ts(self, server: str, *, options=None, app="client/app.ts", files=None) -> dict:
        opts = {"module": "esnext", "moduleResolution": "bundler", "noEmit": True, "paths": {"react": ["./shim.ts"]},
                **(options or {})}
        return {"package.json": '{"name":"example","dependencies":{"react":"19"}}',
                "tsconfig.json": json.dumps({"compilerOptions": opts, "include": ["server"]}),
                "shim.ts": 'export const version="local";\n', "server/entry.ts": server,
                app: 'import {version} from "react";\nconsole.log(version);\n', **(files or {})}

    def r14_react(self, label: str, *args, **kw) -> list:
        q = self.r14(label)
        self.commit(q, ALEX, self.r14_ts(*args, **kw))
        return self.uses(self.as_(ALEX, q), "react")

    def test_r14_a_source_that_cant_be_read_is_unknown(self):
        """R14 #5: in a partial clone, a file that may pull client/app.ts into the project can't
        be read: React there is unknown (not_checked), never a confident use, at HEAD and in
        history; the clone's object store is untouched. Control: the full clone."""
        q = self.r14("partial-source")
        self.commit(q, ALEX, self.r14_ts('import "../client/app";\n' + "// a comment\n" * 100))
        self.git_as(q, ALEX, "config", "uploadpack.allowFilter", "true")

        def clone(label, *args):
            dest = self.r14(label)
            subprocess.run(["git", "clone", "-q", *args, q.as_uri(), str(dest)], check=True, capture_output=True, env=self.env(ALEX))
            return dest
        self.assertNotIn("found", self.uses(self.as_(ALEX, q / "client"), "react"))
        limited = clone("limited", "--no-checkout", "--filter=blob:limit=700")
        (limited / "client").mkdir()
        self.assertNotIn("found", self.uses(self.as_(ALEX, limited / "client"), "react"))
        self.commit(q, BEA, {"server/entry.ts": "export const n = 1;\n"})
        self.assertEqual([self.uses(self.as_(w, q), "react") for w in (ALEX, BEA)], [["not_found"], ["found"]])
        partial = clone("partial", "--filter=blob:none")
        before = self.git_snapshot(partial)
        got = self.uses(self.as_(ALEX, partial), "react")
        self.assertEqual(self.git_snapshot(partial), before)
        self.assertNotIn("found", got)
        self.assertIn("not_checked", got)

    def test_r14_one_resolver_for_evidence_and_membership(self):
        """R14 #6: only the alias target that resolves joins the project (the first of two), so
        removing that import changes nothing and credits nobody; a folder's package.json entry
        point is followed. Control: the only target is client/app.ts."""
        opts = {"paths": {"react": ["./shim.ts"], "entry": ["./server/live.ts", "./client/app.ts"]}}
        q = self.r14("first-target")
        self.commit(q, ALEX, self.r14_ts("export const noop = 1;\n", options=opts, files={"server/live.ts": "export const live = 1;\n"}))
        self.commit(q, BEA, {"server/entry.ts": 'import "entry";\n'})
        self.assertEqual(self.uses(self.as_(ALEX, q), "react"), ["found"])
        self.commit(q, CY, {"server/entry.ts": "export const noop = 2;\n"})
        self.assertEqual([self.uses(self.as_(w, q), "react") for w in (ALEX, CY)], [["found"], []])
        only = {"paths": {"react": ["./shim.ts"], "entry": ["./client/app.ts"]}}
        self.assertEqual(self.r14_react("only-target", 'import "entry";\n', options=only), ["not_found"])
        self.assertEqual(self.r14_react("entry-point", 'import "../client";\n',
                                        files={"client/package.json": '{"name":"independent","types":"./app.ts"}'}), ["not_found"])

    def test_r14_the_evidence_scanner_decides_what_pulls_a_file_in(self):
        """R14 #7: a template literal without substitutions and an import inside a template
        expression pull client/app.ts in; a concatenated specifier and a regular expression's
        text don't."""
        cases = (("literal", "const load = () => import(`../client/app`);\n", {}, "not_found"),
                 ("expression", 'async function s(){return `use ${await import("../client/app")}`;}\n', {}, "not_found"),
                 ("concat", 'const load = () => import("../client/app" + "-other");\n', {}, "found"),
                 ("regex", 'if (true) /import("client")/.test("ok");\n',
                  {"paths": {"react": ["./shim.ts"], "client": ["./client/app.ts"]}}, "found"))
        for label, text, opts, want in cases:
            self.assertEqual(self.r14_react(label, text, options=opts), [want], label)

    def test_r14_tsconfig_defaults(self):
        """R14 #8: checkJs turns allowJs on; outDir (and declarationDir) are excluded by default,
        so a file there is in no project. A dist/ folder is vendored (Linguist), so its imports
        are never read. Controls: without checkJs, without outDir."""
        cases = (("check", {"checkJs": True}, "server/app.js", "not_found"),
                 ("nocheck", {}, "server/app.js", "found"),
                 ("out", {"outDir": "./server/out"}, "server/out/app.ts", "found"),
                 ("decl", {"declarationDir": "./server/types"}, "server/types/app.ts", "found"),
                 ("noout", {}, "server/out/app.ts", "not_found"),
                 ("dist", {"outDir": "./server/dist"}, "server/dist/app.ts", "not_found"))
        for label, opts, app, want in cases:
            self.assertEqual(self.r14_react(label, "export const x = 1;\n", options=opts, app=app), [want], label)

    def test_r14_an_unused_manager_file_is_never_read(self):
        """R14 #9: in an npm-managed workspace, a malformed pnpm-workspace.yaml (and its repair)
        changes nothing. Control: under pnpm (no packageManager) a malformed one is unknown, and
        stays so after the repair: the walk passes the revision where React's resolution was
        unknown, so Alex's import can't be said to have stayed third-party (D55)."""
        for manager, want in (("npm@11.13.0", [["found"]] * 3), (None, [["found"], ["not_checked"], ["not_checked"]])):
            q = self.r14(f"manager-{manager}")
            root = {"name": "root", "workspaces": ["packages/*"], **({"packageManager": manager} if manager else {})}
            self.commit(q, ALEX, {"package.json": json.dumps(root),
                                  "packages/web/package.json": '{"name":"web","dependencies":{"react":"19"}}',
                                  "packages/web/app.ts": 'import {version} from "react";\nconsole.log(version);\n'})
            states = [self.uses(self.as_(ALEX, q / "packages/web"), "react")]
            for who, yaml in ((BEA, "packages: ['bad'\n"), (CY, "packages: ['packages/*']\n")):
                self.commit(q, who, {"pnpm-workspace.yaml": yaml})
                states.append(self.uses(self.as_(ALEX, q / "packages/web"), "react"))
            self.assertEqual(states, want, manager)

    def test_r14_adversarial_statements(self):
        """R14 adversarial pass: a statement added on another's line is its author's, and only
        splitting two statements onto two lines changes nobody's; a multi-line require()
        destructuring is told apart by what it binds; a formatter's trailing comma or quote style
        never changes ownership."""
        a, b = "from fastapi import FastAPI", "from fastapi import APIRouter"
        q = self.r14("one-line")
        self.commit(q, ALEX, {"one.py": a + "\nx=1\n"})
        self.commit(q, BEA, {"one.py": f"{a}; {b}\nx=1\n"})
        self.assertEqual(self.owners(q), ["Alex Atlas", "Bea Birch"])
        q = self.r14("split")
        self.commit(q, ALEX, {"one.py": f"{a}; {b}\nx=1\n"})
        self.commit(q, BEA, {"one.py": f"{a}\n{b}\nx=1\n"})
        self.assertEqual(self.owners(q), ["Alex Atlas"])
        q = self.r14("require")
        self.commit(q, ALEX, {"oldA.js": 'const {\n  createElement,\n} = require("react");\nx();\n'})
        self.commit(q, BEA, {"oldB.js": 'const {\n  useState,\n} = require("react");\ny();\n'})
        self.commit(q, CY, {"oldA.js": "x();\n", "oldB.js": "y();\n",
                            "web/main.js": 'const {\n  createElement,\n} = require("react");\nx();\n// ok\n',
                            "api/router.js": 'const {\n  useState,\n} = require("react");\ny();\n// other\n'})
        self.assertEqual([self.owners(q / f, "react") for f in ("web", "api")], [["Alex Atlas"], ["Bea Birch"]])
        q = self.r14("prettier")
        self.commit(q, ALEX, {"a.ts": "import {\n  useState,\n} from 'react';\nconst a = 1;\n"})
        self.commit(q, BEA, {"b.ts": 'import { useState } from "react";\nconst b = 2;\n'})
        self.commit(q, CY, {"a.ts": "const a = 1;\n", "b.ts": "const b = 2;\n", "web/w.ts": 'import { useState } from "react";\nconst w = 3;\n'})
        self.assertEqual(self.owners(q / "web", "react"), ["Alex Atlas", "Bea Birch"])

    def test_r14_adversarial_tsconfig_options(self):
        """R14 adversarial pass: outDir and declarationDir are separate options (a child's outDir
        keeps an inherited declarationDir excluded); `${configDir}` is the folder of the config in
        use, in paths and in outDir. Controls: the same without the option."""
        base = {"compilerOptions": {"declarationDir": "../decl"}}
        child = {"extends": "./configs/base.json", "compilerOptions": {"outDir": "./gen", "paths": {"react": ["./shim.ts"]}}}
        self.assertEqual(self.r14_react("decl-inherited", "export const x = 1;\n", app="decl/app.ts",
                                        files={"configs/base.json": json.dumps(base), "tsconfig.json": json.dumps(child)}), ["found"])
        self.assertEqual(self.r14_react("decl-none", "export const x = 1;\n", app="decl/app.ts",
                                        files={"configs/base.json": "{}", "tsconfig.json": json.dumps(child)}), ["not_found"])
        dirs = {"compilerOptions": {"paths": {"react": ["${configDir}/shim.ts"]}, "outDir": "${configDir}/gen"}}
        tsconfig = json.dumps({"extends": "./configs/base.json"})
        for app, want in (("client/app.ts", "not_found"), ("gen/app.ts", "found")):
            self.assertEqual(self.r14_react(f"configdir-{app[:3]}", "export const x = 1;\n", app=app,
                                            files={"configs/base.json": json.dumps(dirs), "tsconfig.json": tsconfig}), [want], app)

    def test_r14_a_missing_version_in_history_is_unknown(self):
        """R14 adversarial pass: Bea removes Alex's import and pads the file past what a partial
        clone holds; Cy adds the import back. The full clone credits Cy; the partial clone can't
        read Bea's version, so it can't skip it to Alex's: unknown, and no fetch. Control: a
        version over the size cap is read and refused, and is passed over (D24)."""
        q = self.r14("missing-middle")
        self.commit(q, ALEX, {"x.py": "import fastapi\nx = 1\n"})
        self.commit(q, BEA, {"x.py": "x = 1\n" + "# padding\n" * 200})
        self.commit(q, CY, {"x.py": "import fastapi\nx = 1\n" + "# padding\n" * 200})
        self.assertEqual(self.owners(q), ["Cy Cedar"])
        self.git_as(q, ALEX, "config", "uploadpack.allowFilter", "true")
        partial = self.r14("missing-middle-clone")
        subprocess.run(["git", "clone", "-q", "--filter=blob:limit=700", q.as_uri(), str(partial)],
                       check=True, capture_output=True, env=self.env(ALEX))
        before = self.git_snapshot(partial)
        got = [self.uses(self.as_(w, partial)) for w in (ALEX, BEA, CY)]
        self.assertEqual(self.git_snapshot(partial), before)
        self.assertFalse(any("found" in g for g in got[:2]), got)
        self.assertIn("not_checked", sum(got, []))

    # ---------------------------------------------------------------- fifteenth review

    def test_r15_one_statement_of_a_shared_line_moves_alone(self):
        """R15 #1: Alex writes an import, Bea adds another on the same line, Cy moves Bea's alone:
        Bea's there (Python and TypeScript). Control: Cy moves Alex's instead: Alex's."""
        for ext, tech, a, b in (("py", "fastapi", "from fastapi import FastAPI", "from fastapi import APIRouter"),
                                ("ts", "react", 'import { useEffect } from "react"', 'import { useState } from "react"')):
            for moved, keep, who in ((b, a, "Bea Birch"), (a, b, "Alex Atlas")):
                q = self.r14(f"r15-line-{ext}-{who[0]}")
                f = "all." + ext
                self.commit(q, ALEX, {f: a + "\n"})
                self.commit(q, BEA, {f: a + "; " + b + "\n"})
                self.commit(q, CY, {f: keep + "\n", "dest/app." + ext: moved + "\n"})
                self.assertEqual(self.owners(q / "dest", tech), [who], (ext, who))

    def test_r15_file_names_never_decide(self):
        """R15 #2: two identical imports rewritten in place while one copy is added elsewhere: one
        of the rewrites is the committer's, which can't be told, so each rewritten file keeps its
        author beside Cy, whatever the folders are called."""
        got = []
        for i, (a, b) in enumerate((("a", "z"), ("z", "a"))):
            q = self.r14(f"r15-names-{i}")
            self.commit(q, ALEX, {a + "/l.py": "import fastapi\nx=1\n"})
            self.commit(q, BEA, {b + "/r.py": "import fastapi\ny=2\n"})
            self.commit(q, CY, {a + "/l.py": "from fastapi import FastAPI\nx=1\n", b + "/r.py": "from fastapi import APIRouter\ny=2\n",
                                "extra/main.py": "import fastapi\nk=3\n"})
            got.append((self.owners(q / a), self.owners(q / b), self.owners(q / "extra")))
        self.assertEqual(got[0], got[1])
        self.assertEqual(got[0], (["Alex Atlas", "Cy Cedar"], ["Bea Birch", "Cy Cedar"], ["Alex Atlas", "Bea Birch"]))

    def test_r15_resolution_in_history_and_folders(self):
        """R15 #3, #4: a folder's package.json entry point comes before its index file, and a
        partial clone missing an older package.json that decides the program leaves React
        unknown instead of crediting the wrong person. Control: the full clone credits Bea."""
        q = self.r14("r15-index")
        self.commit(q, ALEX, self.r14_ts('import "../client";\n', files={
            "client/package.json": '{"name":"example-client","types":"./app.ts"}', "client/index.ts": "export const o = 1;\n"}))
        self.assertEqual(self.uses(self.as_(ALEX, q), "react"), ["not_found"])
        self.commit(q, BEA, {"client/package.json": '{"name":"example-client","types":"./index.ts"}'})
        self.assertEqual([self.uses(self.as_(w, q), "react") for w in (ALEX, BEA)], [["not_found"], ["found"]])
        q = self.r14("r15-bridge")
        self.commit(q, ALEX, self.r14_ts('import "../bridge";\n', files={"bridge/package.json": '{"name":"bridge","types":"../client/app.ts"}'}))
        self.git_as(q, ALEX, "config", "uploadpack.allowFilter", "true")
        self.commit(q, BEA, {"bridge/package.json": '{"name":"bridge"}'})
        self.assertEqual([self.uses(self.as_(w, q), "react") for w in (ALEX, BEA)], [["not_found"], ["found"]])
        dest = self.r14("r15-bridge-blobless")
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", q.as_uri(), str(dest)], check=True, capture_output=True,
                       env=self.env(ALEX))
        before = self.git_snapshot(dest)
        self.assertEqual(self.uses(self.as_(ALEX, dest), "react"), ["not_checked"])
        self.assertEqual(self.git_snapshot(dest), before)

    def test_r15_program_edges(self):
        """R15 #5-#7: a reference inside a block comment and a require() the file declares pull
        nothing in; an escaped specifier is its value; a dotted outDir is a folder; app.js beside
        app.ts isn't the project's. Controls: the plain forms."""
        cases = (("comment", '/*\n/// <reference path="../client/app.ts" />\n*/\nexport const a=true;\n', {}, "client/app.ts", "found"),
                 ("reference", '/// <reference path="../client/app.ts" />\nexport const a=true;\n', {}, "client/app.ts", "not_found"),
                 ("own-require", 'function require(x: string) { return x; }\nexport const a=require("../client/app");\n', {},
                  "client/app.ts", "found"),
                 ("require", 'export const a=require("../client/app");\n', {}, "client/app.ts", "not_found"),
                 ("escape", 'import "../client/\\u0061pp";\n', {}, "client/app.ts", "not_found"),
                 ("dotted-out", "export const a = 1;\n", {"outDir": "./server/build.esm"}, "server/build.esm/app.ts", "found"))
        for label, server, opts, app, want in cases:
            self.assertEqual(self.r14_react("r15-" + label, server, options=opts, app=app), [want], label)
        for label, files, want in (("shadowed", {"server/app.ts": "export const t=1;\n"}, "found"), ("alone", {}, "not_found")):
            self.assertEqual(self.r14_react("r15-" + label, "export const z=1;\n", options={"allowJs": True}, app="server/app.js",
                                            files=files), [want], label)

    def check_shape(self, artifact):
        ArtifactShapeTest.check(self, artifact)


class ArtifactShapeTest(ScanTestBase):
    """The artifact follows schema/artifact.schema.json (checked by hand: no jsonschema library)."""

    def check(self, artifact):
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        defs = schema["$defs"]
        ident = re.compile(defs["id"]["pattern"])

        def keys(obj, d):
            self.assertTrue(set(d["required"]) <= obj.keys(), (d["required"], obj))
            self.assertTrue(obj.keys() <= d["properties"].keys(), obj.keys() - d["properties"].keys())

        keys(artifact, schema)
        self.assertEqual(artifact["artifact_version"], "0.1")
        self.assertRegex(artifact["taxonom_version"], schema["properties"]["taxonom_version"]["pattern"])
        repo_ids = set()
        for r in artifact["repos"]:
            keys(r, defs["repo"])
            keys(r["fingerprint"], defs["repo"]["properties"]["fingerprint"])
            self.assertRegex(r["fingerprint"]["value"], defs["repo"]["properties"]["fingerprint"]["properties"]["value"]["pattern"])
            self.assertIn(r["history"], defs["repo"]["properties"]["history"]["enum"])
            self.assertIn(r["scope"], defs["repo"]["properties"]["scope"]["enum"])
            if "incomplete" in r:  # D33
                self.assertIn(r["incomplete"], defs["repo"]["properties"]["incomplete"]["enum"])
            if r["history"] == "none":
                self.assertEqual(r["scope"], "all")
            repo_ids.add(r["id"])
        seen = set()
        holding = set()
        for p in artifact["projects"]:
            keys(p, defs["project"])
            self.assertRegex(p["id"], ident)
            self.assertNotIn(p["id"], seen)
            if "parent" in p:
                self.assertIn(p["parent"], seen)  # tree order: parent first
            seen.add(p["id"])
            if "repo" in p:
                self.assertIn(p["repo"], repo_ids)
                holding.add(p["id"])
            for field in ("languages", "skipped_files"):
                if field in p:
                    self.assertIn("repo", p)
            for lid, stats in p.get("languages", {}).items():
                self.assertRegex(lid, ident)
                keys(stats, defs["language_stats"])
                self.assertTrue(all(isinstance(v, int) and v >= 0 for v in stats.values()))
        node_repo = {p["id"]: p.get("repo") for p in artifact["projects"]}
        history = {r["id"]: r["history"] for r in artifact["repos"]}
        groups = []
        for c in artifact["commits"]:
            keys(c, defs["commit_group"])
            self.assertNotEqual(history[c["repo"]], "none")
            self.assertTrue(c["projects"])
            self.assertEqual(c["projects"], sorted(set(c["projects"])))
            self.assertTrue(all(node_repo.get(p) == c["repo"] for p in c["projects"]), c)
            self.assertTrue(all(isinstance(c[k], int) and c[k] >= 0 for k in ("commits", "merges")))
            groups.append((c["repo"], tuple(c["projects"])))
        self.assertEqual(len(groups), len(set(groups)))  # one row per (repo, node set)
        order = list(defs["evidence"]["properties"]["kind"]["enum"])
        for e in artifact["entries"]:
            keys(e, defs["entry"])
            projects = [o["project"] for o in e["observations"]]
            self.assertEqual(projects, sorted(set(projects)))
            for o in e["observations"]:
                keys(o, defs["observation"])
                self.assertIn(o["project"], holding)
                self.assertEqual("use" in o, o["source"] == "detected")
                self.assertLessEqual(len(o["evidence"]), 5)
                for ev in o["evidence"]:
                    keys(ev, defs["evidence"])
                    self.assertIn(ev["kind"], order)
                    self.assertFalse(ev["ref"].startswith(("/", "\\")) or ":" in ev["ref"][:3])
                kinds = [(order.index(ev["kind"]), ev["ref"]) for ev in o["evidence"]]
                self.assertEqual(kinds, sorted(kinds))

    def test_shape_and_privacy(self):
        code = self.tmp / "code"
        write(code, "atlas-api/Cargo.toml", '[package]\nname = "atlas"\n[dependencies]\naxum = "0.8"\ntokio = "1"\n')
        write(code, "atlas-api/src/main.rs", "use axum::Router;\nfn main() {}\n")
        write(code, "atlas-api/compose.yaml", "services:\n  db:\n    image: postgres:16\n")
        write(code, "shop/package.json", '{"dependencies": {"next": "16", "pg": "8"}}')
        write(code, "shop/web/page.tsx", "export default function Page() { return null }\n")
        if HAS_GIT:
            git_init(code / "atlas-api")
        artifact, _ = self.run_scan(code)
        self.check(artifact)
        text = json.dumps(artifact)
        self.assertNotIn(str(self.tmp), text)
        self.assertNotIn("example.invalid", text)
        self.assertEqual(artifact["generator"]["version"], "0.2.0")

    def test_example_artifact_passes_the_same_checks(self):
        example = json.loads((ROOT / "examples" / "example.stackistiq.json").read_text(encoding="utf-8"))
        self.check(example)


if __name__ == "__main__":
    unittest.main()
