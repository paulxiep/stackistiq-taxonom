# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/scan.py. Fixtures are built in temp folders at runtime.
Run in Docker: docker compose run --rm test"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import scan  # noqa: E402

TAXONOMY = ROOT / "stackistiq-extract" / "taxonom.json"
HAS_GIT = shutil.which("git") is not None


def write(base: Path, rel: str, text: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def git_init(path: Path) -> None:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "init"]):
        subprocess.run(["git", "-C", str(path), *cmd], check=True, env=env, capture_output=True)


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "out" / "stackistiq.json"
        self.report = self.tmp / "out" / "report.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_scan(self, *paths, extra=()):
        scan.main([*map(str, paths), "--taxonomy", str(TAXONOMY), "--out", str(self.out), "--report", str(self.report), *extra])
        return json.loads(self.out.read_text()), json.loads(self.report.read_text())

    def entries(self, artifact):
        return {(e["technology"], e["ecosystem"], e["function"]): e for e in artifact["entries"]}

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

    # ---------------------------------------------------------------- tests

    def test_detects_places_and_infers(self):
        base = self.tmp / "code"
        self.rust_app(base), self.py_app(base), self.js_app(base)
        artifact, report = self.run_scan(base, extra=["--deep"])  # import evidence needs --deep
        e = self.entries(artifact)

        self.assertEqual(len(artifact["projects"]), 3)
        self.assertIn(("axum", "rust", "api"), e)
        self.assertEqual(e[("axum", "rust", "api")]["confidence"], "high")
        self.assertIn(("tokio", "rust", "concurrency"), e)
        # Libraries are filed under the ecosystem where they were used.
        self.assertIn(("lancedb", "rust", "vector-search"), e)
        self.assertIn(("duckdb", "python", "database"), e)
        self.assertNotIn(("duckdb", "javascript", "database"), e)
        # Services go to shared, matched via normalised docker image names.
        self.assertIn(("postgresql", "shared", "database"), e)
        self.assertIn(("docker", "shared", "containers"), e)
        # PEP 503 name normalisation (FastAPI -> fastapi); import-only evidence is medium confidence.
        self.assertIn(("fastapi", "python", "api"), e)
        self.assertEqual(e[("polars", "python", "dataframes")]["confidence"], "medium")
        # built_on: Next.js implies React, inferred (React is also imported -> detected wins).
        self.assertIn(("nextjs", "javascript", "frontend"), e)
        self.assertEqual(e[("react", "javascript", "frontend")]["source"], "detected")
        # Vendored dirs are not scanned.
        self.assertNotIn("bevy", {k[0] for k in e})
        self.assertNotIn("express", {k[0] for k in e})
        # Unmatched dependencies are reported for the agent, not put in the artifact.
        py = next(p for p in report["projects"] if p["name"] == "data-notebooks")
        self.assertIn("pypi:some-unknown-lib", py["unmatched_dependencies"])
        self.assertIn("python", py["languages"])

    def test_built_on_inference_when_not_detected(self):
        app = self.tmp / "shop"
        write(app, "package.json", '{"dependencies": {"next": "16.0.0"}}')
        artifact, _ = self.run_scan(app)
        react = self.entries(artifact)[("react", "javascript", "frontend")]
        self.assertEqual(react["source"], "built_on")
        self.assertEqual(react["confidence"], "medium")
        self.assertEqual(react["evidence"][0]["ref"], "built_on:nextjs")

    def test_artifact_has_no_absolute_paths_and_valid_shape(self):
        base = self.tmp / "code"
        self.rust_app(base), self.py_app(base)
        artifact, _ = self.run_scan(base)
        text = json.dumps(artifact)
        self.assertNotIn(str(self.tmp), text)
        ids = {p["id"] for p in artifact["projects"]}
        for e in artifact["entries"]:
            self.assertTrue(set(e["projects"]) <= ids)
            for ev in e["evidence"]:
                self.assertIn(ev["project"], e["projects"])
                self.assertFalse(ev["ref"].startswith(("/", "\\")) or ":" in ev["ref"][:3])
        self.assertEqual(artifact["artifact_version"], "0.1")

    def test_nested_and_repeated_roots_scanned_once(self):
        base = self.tmp / "code"
        app = self.rust_app(base)
        artifact, report = self.run_scan(base, app, base)
        self.assertEqual(len(artifact["projects"]), 1)
        self.assertTrue(any("inside" in n for n in report["notes"]))

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_same_repository_cloned_twice_is_one_project(self):
        app = self.rust_app(self.tmp / "a")
        git_init(app)
        clone = self.tmp / "b" / "atlas-copy"
        subprocess.run(["git", "clone", "-q", str(app), str(clone)], check=True, capture_output=True)
        artifact, report = self.run_scan(app, clone)
        self.assertEqual(len(artifact["projects"]), 1)
        self.assertEqual(artifact["projects"][0]["fingerprint"]["kind"], "git-root-commit")
        self.assertEqual(len(report["projects"][0]["duplicates"]), 1)

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_git_repo_is_one_project_even_with_many_manifests(self):
        repo = self.tmp / "mono"
        write(repo, "packages/a/package.json", '{"dependencies": {"react": "19"}}')
        write(repo, "packages/b/pyproject.toml", '[project]\nname="b"\ndependencies=["django"]\n')
        git_init(repo)
        artifact, _ = self.run_scan(repo)
        self.assertEqual(len(artifact["projects"]), 1)
        techs = {e["technology"] for e in artifact["entries"]}
        self.assertTrue({"react", "django"} <= techs)

    def test_zip_input_and_anonymise(self):
        src = self.tmp / "src"
        self.py_app(src)
        zpath = self.tmp / "upload.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            for f in src.rglob("*"):
                if f.is_file():
                    z.write(f, f.relative_to(src).as_posix())
        artifact, _ = self.run_scan(zpath, extra=["--anonymise", "--label", "Me"])
        self.assertEqual(artifact["projects"][0]["name"], "Project 1")
        self.assertTrue(artifact["projects"][0]["anonymised"])
        self.assertEqual(artifact["subject"]["label"], "Me")
        self.assertIn("fastapi", {e["technology"] for e in artifact["entries"]})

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
               for r, n, _ in scan.parse_manifest(d / f, f)}
        self.assertNotIn(("go", "golang.org/x/text"), got)  # "// indirect" = transitive, skipped
        self.assertTrue({("go", "github.com/gin-gonic/gin"), ("rubygems", "rails"),
                         ("pypi", "pytest"), ("cargo", "tokio")} <= got)
        self.assertEqual(scan.norm_docker("ghcr.io/org/img:1@sha256:abc"), "org/img")
        self.assertEqual(scan.norm_docker("bitnami/postgresql:15"), "bitnami/postgresql")
        self.assertEqual(scan.norm_docker("localhost:5000/app"), "app")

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
        unmatched = report["projects"][0]["unmatched_dependencies"]
        self.assertEqual(sorted(unmatched), ["cargo:mystery-crate", "npm:left-pad"])
        self.assertIn("rayon", {e["technology"] for e in artifact["entries"]})

    def test_sibling_project_is_not_unmatched_in_another(self):
        base = self.tmp / "workspace"
        write(base, "shared-lib/pyproject.toml", '[project]\nname = "shared-lib"\n')
        write(base, "app/pyproject.toml", '[project]\nname = "app"\ndependencies = ["shared-lib", "fastapi"]\n')
        _, report = self.run_scan(base)
        for p in report["projects"]:
            self.assertNotIn("pypi:shared-lib", p["unmatched_dependencies"])

    def test_dockerfile_stage_names_are_not_images(self):
        d = self.tmp / "svc"
        write(d, "Dockerfile", "FROM rust:1.90 AS deps\nFROM deps AS build\nFROM --platform=linux/amd64 postgres:16 AS db\nFROM build\n")
        images = [n for r, n, _ in scan.parse_manifest(d / "Dockerfile", "Dockerfile") if r == "docker"]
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
        self.assertEqual(scan.compose_images(text), ["postgres:16"])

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
        deps = {n for f in ("build.sbt", "project/plugins.sbt") for r, n, _ in scan.parse_manifest(d / f, f) if r == "maven"}
        self.assertEqual(deps, {"org.http4s:http4s-ember-server", "org.typelevel:cats-effect",
                                "org.postgresql:postgresql", "org.scalameta:munit", "org.scalameta:sbt-scalafmt"})
        artifact, _ = self.run_scan(d)
        e = self.entries(artifact)
        self.assertIn(("http4s", "jvm", "api"), e)  # matched through the glob org.http4s:http4s-*
        self.assertIn(("cats-effect", "jvm", "concurrency"), e)
        self.assertIn(("postgresql", "shared", "database"), e)
        self.assertIn(("scalafmt", "jvm", "code-quality"), e)

    def test_imports_are_only_read_with_deep(self):
        app = self.tmp / "scripts"
        write(app, "requirements.txt", "fastapi\n")
        write(app, "etl.py", "import polars as pl\n")
        artifact, _ = self.run_scan(app)
        self.assertNotIn("polars", {e["technology"] for e in artifact["entries"]})
        artifact, _ = self.run_scan(app, extra=["--deep"])
        self.assertIn("polars", {e["technology"] for e in artifact["entries"]})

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
        self.assertEqual(report["projects"][0]["file_listing"], "git")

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
        artifact, _ = self.run_scan(app, extra=["--deep"])
        e = self.entries(artifact)
        py, js = e[("lancedb", "python", "vector-search")], e[("lancedb", "javascript", "vector-search")]
        self.assertEqual([ev["ref"] for ev in py["evidence"]], ["pyproject.toml#project.dependencies.lancedb"])
        self.assertEqual(py["confidence"], "high")
        self.assertEqual([(ev["kind"], ev["ref"]) for ev in js["evidence"]], [("import", "web/db.ts")])
        self.assertEqual(js["confidence"], "medium")  # import-only, not lifted by the Python manifest
        self.assertNotIn(("lancedb", "rust", "vector-search"), e)

    def test_import_names_belong_to_one_ecosystem(self):
        app = self.tmp / "etl"
        write(app, "dates.py", "import arrow\n")  # the arrow datetime library, not Apache Arrow
        artifact, _ = self.run_scan(app, extra=["--deep"])
        self.assertNotIn("apache-arrow", {e["technology"] for e in artifact["entries"]})
        write(app, "tables.py", "import pyarrow as pa\n")
        write(app, "native/src/lib.rs", "use arrow::array::Int32Array;\n")
        artifact, _ = self.run_scan(app, extra=["--deep"])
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
        m = scan.read_manifest(app / "requirements.txt", "requirements.txt")
        self.assertEqual({n for _, n, _ in m.deps}, {"fastapi", "uvicorn", "pydantic"})
        self.assertEqual(m.transitive, 2)
        self.assertFalse(m.frozen)
        artifact, report = self.run_scan(app)
        e = self.entries(artifact)
        self.assertEqual(e[("fastapi", "python", "api")]["source"], "detected")
        self.assertEqual(e[("starlette", "python", "api")]["source"], "built_on")  # only via FastAPI, never detected
        self.assertEqual(report["projects"][0]["transitive_skipped"], 2)

    def test_compiled_requirements_defer_to_their_in_file(self):
        app = self.tmp / "site"
        write(app, "requirements.in", "django\n")
        write(app, "requirements.txt", "asgiref==3.8.1\n    # via django\ndjango==5.1\n    # via -r requirements.in\n")
        self.assertEqual(scan.parse_manifest(app / "requirements.txt", "requirements.txt"), [])
        artifact, _ = self.run_scan(app)
        django = self.entries(artifact)[("django", "python", "backend")]
        self.assertEqual([ev["ref"] for ev in django["evidence"]], ["requirements.in#django"])

    def test_frozen_requirements_count_only_imported_pins(self):
        app = self.tmp / "service"
        write(app, "requirements.txt", "anyio==4.6.0\nfastapi==0.115.0\nnumpy==2.1.0\nsome-internal-lib==1.0\nuvicorn==0.30.0\n")
        write(app, "app/main.py", "from fastapi import FastAPI\n")
        for extra in ((), ("--deep",)):  # imports are checked for frozen pins even without --deep
            artifact, report = self.run_scan(app, extra=extra)
            techs = {e["technology"] for e in artifact["entries"] if e["source"] == "detected"}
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
        pom = {n for _, n, _ in scan.parse_manifest(d / "pom.xml", "pom.xml")}
        gradle = {n for _, n, _ in scan.parse_manifest(d / "build.gradle.kts", "build.gradle.kts")}
        self.assertEqual(pom, {"org.postgresql:postgresql"})
        self.assertEqual(gradle, {"com.example:http-client"})


if __name__ == "__main__":
    unittest.main()
