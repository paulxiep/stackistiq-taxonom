# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""End-to-end evidence tests through scan.main: the round 4 review's evidence rows (owner E),
each with the reviewer's probe (scratchpad adv/tN.sh) as a fixture and neighbours of it.
Fixtures are temp folders built at runtime with neutral names and @example.invalid identities.
Run in Docker: docker compose run --rm test"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import scan  # noqa: E402
from common import unsafe_ref  # noqa: E402

TAXONOMY = ROOT / "stackistiq-extract" / "taxonom.json"
HAS_GIT = shutil.which("git") is not None
ALICE = ("Alice Example", "a@example.invalid")
BOB = ("Bob Example", "b@example.invalid")


def write(base: Path, rel: str, text: str | bytes) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8", newline="")


class EvidenceTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "out" / "stackistiq.json"
        self.report = self.tmp / "out" / "report.json"
        self.tick = 0

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, *paths, extra=()):
        scan.main([*map(str, paths), "--taxonomy", str(TAXONOMY), "--out", str(self.out), "--report", str(self.report),
                   *extra])
        return json.loads(self.out.read_text(encoding="utf-8")), json.loads(self.report.read_text(encoding="utf-8"))

    def as_(self, repo: Path, who, files: dict | None = None, msg: str = "change") -> None:
        """Commit `files` (written first) as `who`."""
        self.tick += 1
        date = f"2024-01-01T00:{self.tick // 60:02d}:{self.tick % 60:02d}Z"
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_NAME": who[0], "GIT_AUTHOR_EMAIL": who[1], "GIT_AUTHOR_DATE": date,
               "GIT_COMMITTER_NAME": who[0], "GIT_COMMITTER_EMAIL": who[1], "GIT_COMMITTER_DATE": date}
        if not (repo / ".git").exists():
            repo.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True, env=env, capture_output=True)
        for rel, text in (files or {}).items():
            write(repo, rel, text)
        for args in (["add", "-A"], ["commit", "-q", "--allow-empty", "-m", msg]):
            subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)

    def scan_as(self, repo: Path, who):
        return self.scan(repo, extra=["--contributor", who[1]])

    @staticmethod
    def rows(artifact) -> dict[str, dict]:
        """technology -> its (only) observation, any ecosystem and function."""
        return {e["technology"]: o for e in artifact["entries"] for o in e["observations"]}

    @staticmethod
    def refs(artifact) -> set[str]:
        return {ev["kind"] + ":" + ev["ref"] for e in artifact["entries"] for o in e["observations"] for ev in o["evidence"]}

    def use(self, artifact, tech: str) -> str | None:
        return self.rows(artifact).get(tech, {}).get("use")


@unittest.skipUnless(HAS_GIT, "git not installed")
class FactProvenanceTest(EvidenceTestBase):
    """Round 4 #1 then D13/D25: a trailing comma, a version bump or an argument edit doesn't move a
    fact to the editor; a whole-file fact (the Dockerfile: docker) is whoever made the file exist."""

    def test_probe_package_json_trailing_comma(self):
        """t6 #37."""
        repo = self.tmp / "comma"
        self.as_(repo, ALICE, {"package.json": '{\n  "name": "demo",\n  "scripts": {\n    "build": "astro build"\n  },\n'
                                               '  "dependencies": {\n    "astro": "^4.0.0",\n    "express": "^4.18.0"\n  }\n}\n'})
        self.as_(repo, BOB, {"package.json": '{\n  "name": "demo",\n  "scripts": {\n    "build": "astro build",\n'
                                             '    "lint": "echo lint"\n  },\n  "dependencies": {\n    "astro": "^4.0.0",\n'
                                             '    "express": "^4.18.0",\n    "zod": "^3.0.0"\n  }\n}\n'})
        self.assertEqual(set(self.rows(self.scan_as(repo, BOB)[0])), {"zod"})
        alice = self.rows(self.scan_as(repo, ALICE)[0])
        self.assertEqual((set(alice), alice["astro"]["use"]), ({"astro", "express"}, "found"))

    def test_probe_pep621_trailing_comma(self):
        """t6 #38."""
        repo = self.tmp / "comma2"
        self.as_(repo, ALICE, {"pyproject.toml": '[project]\nname = "x"\nversion = "0"\ndependencies = [\n    "fastapi"\n]\n'})
        self.as_(repo, BOB, {"pyproject.toml": '[project]\nname = "x"\nversion = "0"\ndependencies = [\n    "fastapi",\n'
                                               '    "httpx"\n]\n'})
        self.assertNotIn("fastapi", self.rows(self.scan_as(repo, BOB)[0]))
        self.assertIn("fastapi", self.rows(self.scan_as(repo, ALICE)[0]))

    def test_neighbours_version_bumps_and_argument_edits_and_whole_file_facts(self):
        repo = self.tmp / "bumps"
        self.as_(repo, ALICE, {"requirements.txt": "fastapi==0.110\n", "Makefile": "build:\n\tastro build\n",
                               "package.json": '{"devDependencies": {"astro": "^4"}}\n',
                               "Dockerfile": "FROM nginx:1.25\n", "app.py": "import fastapi\n"})
        self.as_(repo, BOB, {"requirements.txt": "fastapi==0.115  # pinned\n", "Makefile": "build:\n\tastro build --verbose\n",
                             "package.json": '{"devDependencies": {"astro": "^5"}}\n', "Dockerfile": "FROM nginx:1.27\n",
                             "app.py": "import fastapi  # web\n"})
        self.assertEqual(self.rows(self.scan_as(repo, BOB)[0]), {})  # D25: the Dockerfile's existence is Alice's too
        self.assertTrue({"fastapi", "astro", "nginx", "docker"} <= set(self.rows(self.scan_as(repo, ALICE)[0])))


@unittest.skipUnless(HAS_GIT, "git not installed")
class ToolConfigTest(EvidenceTestBase):
    """Round 4 #5 (t1 #1): a comment or blank line inside [tool.X] earns no config credit."""

    PY = '[project]\nname = "demo"\nversion = "0.1.0"\n\n[tool.ruff]\nline-length = 100\n'

    def test_probe(self):
        repo = self.tmp / "ruffc"
        self.as_(repo, ALICE, {"pyproject.toml": self.PY, "app.py": "x = 1\n"})
        self.as_(repo, BOB, {"pyproject.toml": self.PY + '# pytest settings follow\n\n[tool.pytest.ini_options]\naddopts = "-q"\n'})
        bob = self.rows(self.scan_as(repo, BOB)[0])
        self.assertIn("pytest", bob)
        self.assertNotIn("ruff", bob)

    def test_neighbours(self):
        repo = self.tmp / "ruff2"
        self.as_(repo, ALICE, {"pyproject.toml": '[tool.ruff]\nselect = [\n  "E",\n]\n\n[tool.black]\nline-length = 88\n'})
        # Bob: a comment and a blank line in black's table, and an item in ruff's array: the
        # facts "configures ruff" and "configures black" were already true (D13), so neither is his.
        self.as_(repo, BOB, {"pyproject.toml": '[tool.ruff]\nselect = [\n  "E",\n  "F",\n]\n\n[tool.black]\n# style\n\n'
                                               'line-length = 88\n', "sub/pyproject.toml": "[tool.mypy]\nstrict = true\n"})
        bob = self.rows(self.scan_as(repo, BOB)[0])
        self.assertEqual(set(bob), {"mypy"})


class RobustnessScanTest(EvidenceTestBase):
    """Round 4 #6 (t3 #21-23) and #9 (t1 #3, #8): hostile files never stop a scan; parse
    failures are reported; a byte order mark hides nothing."""

    def test_probe_deep_files(self):
        app = self.tmp / "deep"
        write(app, "package.json", '{"name":"x","a":' + "[" * 200000 + "]" * 200000 + "}")
        write(app, "n.ipynb", '{"cells":[],"metadata":' + "[" * 200000 + "]" * 200000 + "}")
        write(app, "sub/pyproject.toml", '[project]\nname="x"\nx = ' + "[" * 100000 + "]" * 100000 + "\n")
        write(app, "web/a.js", "(" * 100000 + "require('express')")
        write(app, "web/b.py", "x = " + "[" * 100000 + "\nimport fastapi\n")
        write(app, "a.py", "print(1)\n")
        artifact, report = self.scan(app)
        node = report["projects"][0]
        self.assertEqual(node["incomplete_checks"].get("manifests"), 2)
        self.assertEqual(artifact["projects"][0]["languages"]["python"]["files"], 2)
        self.assertIn({"path": "n.ipynb", "reason": "unreadable_notebook"}, node["skipped"])

    def test_probe_bom(self):
        app = self.tmp / "bom"
        write(app, "app.py", b"\xef\xbb\xbfimport fastapi\n")
        write(app, "requirements.txt", b"\xef\xbb\xbffastapi\n")
        write(app, "web/package.json", b'\xef\xbb\xbf{"name":"x","devDependencies":{"eslint":"^9"}}\n')
        write(app, "web/a.js", b"\xef\xbb\xbfexport const a = 1;\n")
        write(app, "Dockerfile", b"\xef\xbb\xbfFROM nginx:1.27\n")
        artifact, report = self.scan(app)
        rows = self.rows(artifact)
        self.assertEqual(rows["fastapi"]["use"], "found")
        self.assertIn("eslint", rows)
        self.assertIn("nginx", rows)
        self.assertEqual(report["projects"][0]["incomplete_checks"], {})

    def test_invalid_manifest_is_reported(self):
        app = self.tmp / "broken"
        write(app, "package.json", '{"devDependencies": {"eslint": "9"},}')  # trailing comma: not JSON
        write(app, "index.js", "require('eslint')\n")
        artifact, report = self.scan(app)
        # D55: the malformed package.json also leaves the import's resolution unknown (could it name eslint?)
        self.assertEqual(report["projects"][0]["incomplete_checks"], {"commands": 1, "manifests": 1, "context:javascript": 1})
        self.assertEqual(self.use(artifact, "eslint"), None)  # nothing declared it readably, nothing settled it

    def test_binary_and_invalid_utf8_behind_source_extensions(self):
        app = self.tmp / "bin"
        write(app, "requirements.txt", "fastapi\n")
        write(app, "a.py", b"import fastapi\n\xff\xfe\x80 = 1\n")  # invalid UTF-8 after the import
        write(app, "b.py", b"\x00\x01\x02 import os")
        write(app, "c.js", b"\xc3\x28require('express')")
        write(app, "Makefile", b"all:\n\t\xff astro build\n")
        artifact, _ = self.scan(app)
        self.assertEqual(self.use(artifact, "fastapi"), "found")


class LexerScanTest(EvidenceTestBase):
    """Round 4 #10 (t1 #4, #5; t5 #31) and #17 (t2 #18)."""

    def test_probes(self):
        cases = {
            "jsre": ({"index.js": 'const re = /require("express")/;\nconsole.log(re.test(process.argv[2]));\n'}, "not_found"),
            "jsx": ({"Docs.jsx": 'export default function Docs() {\n  return <pre>\nimport express from "express"\n</pre>;\n}\n'},
                    "not_found"),
            "jsapos": ({"server.js": "const clean = (s) => s.replace(/'/g, \"\");\nconst express = require(\"express\");\n"
                                     "const name = 'app';\nmodule.exports = { clean, express, name };\n"}, "found"),
            "tsx": ({"App.tsx": 'import type { Request } from "express";\n'
                                'export const App = () => <div>{/* import React from "react" */}</div>;\n'}, "found"),
        }
        for name, (files, want) in cases.items():
            with self.subTest(name=name):
                app = self.tmp / name
                write(app, "package.json", '{"name":"x","dependencies":{"express":"^4"}}\n')
                for rel, text in files.items():
                    write(app, rel, text)
                self.assertEqual(self.use(self.scan(app)[0], "express"), want)

    def test_python_continuation_and_docstrings(self):
        app = self.tmp / "pycont"
        write(app, "requirements.txt", "fastapi\npolars\n")
        write(app, "app.py", "import os, \\\n    fastapi\nprint(os, fastapi)\n")
        write(app, "doc.py", '"""Example:\n\n    import polars\n"""\nx = "import polars"\n')
        artifact, _ = self.scan(app)
        self.assertEqual((self.use(artifact, "fastapi"), self.use(artifact, "polars")), ("found", "not_found"))


class ScriptScanTest(EvidenceTestBase):
    """Round 4 #11-#14, #16 and P3c: commands from every script source, read as the shell would."""

    PKG = '{"name":"x","devDependencies":{"astro":"^4"}}\n'

    def astro(self, files: dict) -> tuple[str | None, set[str]]:
        app = self.tmp / f"app{self.tick}"
        self.tick += 1
        write(app, "package.json", self.PKG)
        for rel, text in files.items():
            write(app, rel, text)
        artifact, _ = self.scan(app)
        return self.use(artifact, "astro"), {r for r in self.refs(artifact) if r.startswith("command:")}

    def test_probe_here_strings(self):
        """t1 #6, #6b."""
        pj = ('{\n  "name": "x",\n  "scripts": {\n    "build": "grep -q site <<< \\"$npm_package_name\\"\\nastro build"\n'
              '  },\n  "devDependencies": {"astro": "^4"}\n}\n')
        app = self.tmp / "herestr"
        write(app, "package.json", pj)
        write(app, "Dockerfile", 'FROM python:3.12 AS build\nRUN grep -q x <<< "abc" || true\nFROM nginx:1.27\n')
        artifact, _ = self.scan(app)
        self.assertEqual(self.use(artifact, "astro"), "found")
        self.assertIn("nginx", self.rows(artifact))

    def test_probe_dockerfile_heredoc(self):
        """t3 #20 / t4 #20b, and a python heredoc beside it."""
        self.assertEqual(self.astro({"Dockerfile": "FROM node:20\nRUN <<EOF\nnpm ci\nastro build\nEOF\n"}),
                         ("found", {"command:Dockerfile#RUN"}))
        self.assertEqual(self.astro({"Dockerfile": "FROM node:20\nRUN python3 <<EOF\nastro\nEOF\n"})[0], "not_found")

    def test_probe_make_expansions(self):
        """t2 #11 and t1 #7."""
        self.assertEqual(self.astro({"Makefile": "BIN=node_modules/.bin\nbuild:\n\t$(BIN)/astro build\n"}),
                         ("found", {"command:Makefile#build"}))
        self.assertEqual(self.astro({"Makefile": "build:\n\t${UNSET}/astro build\n\techo $$(date)\n"})[0], "found")
        self.assertEqual(self.astro({"Makefile": "build:\n\techo '$(astro build)'\n"})[0], "not_found")

    def test_probe_make_target_anchor(self):
        """t8 #44: an absolute target never reaches a ref."""
        use, refs = self.astro({"Makefile": "/home/someone/www/index.html: src/index.astro\n"
                                            "\tastro build --outDir /home/someone/www\n"})
        self.assertEqual((use, refs), ("found", {"command:Makefile"}))

    def test_probe_shell_scripts(self):
        """t5 #32, with a husky hook and an extension-less script."""
        self.assertEqual(self.astro({"scripts/build.sh": "#!/bin/sh\nset -e\nastro build\n"}),
                         ("found", {"command:scripts/build.sh"}))
        self.assertEqual(self.astro({".husky/pre-push": "astro check\n"})[0], "found")
        self.assertEqual(self.astro({"bin/release": "#!/usr/bin/env bash\nastro build\n"})[0], "found")
        self.assertEqual(self.astro({"bin/gen": "#!/usr/bin/env python3\nastro = 1\n"})[0], "not_found")

    def test_probe_runner_flag_value(self):
        """t5 #33: `uv run --with ruff python …` doesn't run ruff."""
        app = self.tmp / "uvwith"
        write(app, "pyproject.toml", '[project]\nname = "x"\nversion = "0"\ndependencies = []\n[dependency-groups]\ndev = ["ruff"]\n')
        write(app, "Makefile", "gen:\n\tuv run --with ruff python tools/gen.py\nlint:\n\tuvx --from ruff ruff check\n")
        artifact, _ = self.scan(app)
        self.assertEqual({r for r in self.refs(artifact) if r.startswith("command:")}, {"command:Makefile#lint"})

    def test_probe_block_scalar_run(self):
        """t5 #36 (P3c)."""
        wf = ("on: workflow_dispatch\njobs:\n  notes:\n    runs-on: ubuntu-latest\n    steps:\n"
              "      - uses: actions/github-script@v7\n        with:\n          script: |\n            const body = `\n"
              "            run: astro build\n            `;\n            console.log(body);\n")
        self.assertEqual(self.astro({".github/workflows/release.yml": wf})[0], "not_found")


class ComponentScanTest(EvidenceTestBase):
    """Round 4 #15 (t1 #9): imports in Vue, Svelte, Astro and MDX files."""

    def test_probe_and_neighbours(self):
        app = self.tmp / "vuesfc"
        write(app, "package.json", '{"name":"x","dependencies":{"vue":"^3","three":"^0.160","react":"^18","zod":"^3"}}\n')
        write(app, "src/main.js", 'import { createApp } from "vue";\nimport App from "./App.vue";\ncreateApp(App).mount("#app");\n')
        write(app, "src/App.vue", '<script setup>\nimport * as THREE from "three";\nconst s = new THREE.Scene();\n</script>\n'
                                  "<template><div/></template>\n")
        write(app, "src/page.astro", '---\nimport React from "react";\n---\n<p>import z from "zod"</p>\n')
        write(app, "docs/a.mdx", "```js\nimport z from 'zod'\n```\n")
        artifact, _ = self.scan(app)
        rows = self.rows(artifact)
        self.assertEqual(rows["threejs"]["use"], "found")
        self.assertIn({"kind": "import", "ref": "src/App.vue"}, rows["threejs"]["evidence"])
        self.assertEqual(rows["react"]["use"], "found")
        self.assertEqual(rows["zod"]["use"], "not_found")


class VendoredScanTest(EvidenceTestBase):
    """Round 4 #18 (t1 #10, D5): vendored manifests, commands and config give no evidence."""

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_probe(self):
        app = self.tmp / "vend"
        self.as_(app, ALICE, {"third_party/lib/package.json": '{"name":"lib","dependencies":{"express":"^4"}}\n',
                              "deps/x/requirements.txt": "flask\n", "vendor/tool/Makefile": "all:\n\tastro build\n",
                              "vendor/tool/pyproject.toml": "[tool.ruff]\nx = 1\n", "main.py": "print(1)\n",
                              ".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - run: npx vitest run\n"})
        artifact, _ = self.scan(app)
        self.assertEqual(set(self.rows(artifact)), {"github-actions"})  # .github/ is the repo's own (OWN_TOOLING)

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_gitattributes_rescues_and_marks(self):
        repo = self.tmp / "attrs"
        self.as_(repo, ALICE, {".gitattributes": "third_party/** linguist-vendored=false\nsrc/copied/** linguist-vendored\n",
                               "third_party/own/requirements.txt": "flask\n", "src/copied/package.json": '{"dependencies":{"express":"4"}}',
                               "main.py": "print(1)\n"})
        rows = self.rows(self.scan(repo)[0])
        self.assertIn("flask", rows)
        self.assertNotIn("express", rows)


class GeneratedScanTest(EvidenceTestBase):
    """Round 4 #21 (t2 #12, D12)."""

    def test_probe(self):
        app = self.tmp / "genfp"
        write(app, "tokens.py", '"""Helpers for session tokens.\n\nTokens are generated by the auth service and checked here.\n'
                                '"""\nimport hmac\n\n\ndef check(token: str, key: bytes) -> bool:\n'
                                "    return hmac.compare_digest(token.encode(), key)\n")
        write(app, "api_pb2.py", "# -*- coding: utf-8 -*-\n# Generated by the protocol buffer compiler.  DO NOT EDIT!\nx = 1\n")
        artifact, report = self.scan(app)
        self.assertEqual(artifact["projects"][0]["languages"]["python"]["files"], 1)
        self.assertEqual(report["projects"][0]["loc_excluded"], {"generated": 1})


class ManifestFormsScanTest(EvidenceTestBase):
    """Round 4 P3b (t2 #26, #27): Gradle map notation, *-requirements.txt and -r includes."""

    def test_probes(self):
        app = self.tmp / "forms"
        write(app, "build.gradle", "dependencies {\n    testImplementation group: 'junit', name: 'junit', version: '4.13.2'\n}\n")
        write(app, "requirements.txt", "-r base.txt\n")
        write(app, "base.txt", "flask\n")
        write(app, "app.py", "import flask\n")
        write(app, "dev-requirements.txt", "django\n")
        write(app, "notes.txt", "django is not declared here\n")
        artifact, _ = self.scan(app)
        rows = self.rows(artifact)
        self.assertIn("junit", rows)
        self.assertEqual(rows["flask"]["use"], "found")
        self.assertIn({"kind": "package", "ref": "base.txt#flask"}, rows["flask"]["evidence"])
        self.assertEqual(rows["django"]["evidence"], [{"kind": "package", "ref": "dev-requirements.txt#django"}])


class AnonymisedRefsTest(EvidenceTestBase):
    """Round 4 #27 (t2 #15, D8): --anonymise leaves no folder, file or script name in refs."""

    def test_probe(self):
        app = self.tmp / "anonref"
        write(app, "clients/acme-portal/package.json",
              '{"name":"acme-portal","dependencies":{"express":"^4"},"scripts":{"deploy-acme-prod":"astro build"},'
              '"devDependencies":{"astro":"^4"}}\n')
        write(app, "clients/acme-portal/index.js", 'const e = require("express");\n')
        write(app, "pyproject.toml", '[tool.ruff]\nline-length = 1\n')
        artifact, _ = self.scan(app, extra=["--anonymise"])
        refs = self.refs(artifact)
        self.assertFalse([r for r in refs if "acme" in r or "clients" in r], refs)
        self.assertIn("import:file-1.js", refs)
        self.assertIn("config:pyproject.toml#tool.ruff", refs)
        self.assertFalse([r for r in refs if unsafe_ref(r.split(":", 1)[1])])


class Round5ScanTest(EvidenceTestBase):
    """Round 5 probes (adv2) end to end through scan.main."""

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_path_command_flag_edit_keeps_the_fact(self):
        """#2 (t1 #3): a flag added to `./node_modules/.bin/astro build` leaves the astro command
        fact with whoever wrote it (D13: command facts key on the technology)."""
        repo = self.tmp / "binpath"
        pj = '{\n  "name": "x",\n  "scripts": {\n    "build": "./node_modules/.bin/astro build%s"\n  },\n  "devDependencies": {"astro": "^4"}\n}\n'
        self.as_(repo, ALICE, {"package.json": pj % ""})
        self.as_(repo, BOB, {"package.json": pj % " --verbose"})
        alice = self.refs(self.scan_as(repo, ALICE)[0])
        self.assertIn("command:package.json#scripts.build", alice)
        self.assertNotIn("command:package.json#scripts.build", self.refs(self.scan_as(repo, BOB)[0]))

    def test_refs_follow_the_creche_rules(self):
        """#5 (t9 #90) and #6 (t6 #70)."""
        app = self.tmp / "absanchor"
        write(app, "package.json", json.dumps({"name": "x", "scripts": {"/home/someone/deploy": "astro build",
                                                                        "\\\\fileserver\\someone": "vitest run"},
                                               "devDependencies": {"astro": "^4", "vitest": "^1"}}))
        write(app, ".github/workflows/ci.yml", "on: push\njobs:\n  /home/someone/job:\n    runs-on: x\n    steps:\n"
                                               "      - run: npx astro build\n")
        write(app, "compose.yaml", "services:\n  /home/someone/svc:\n    image: postgres:16\n")
        write(app, "deploy-acmecorp/Dockerfile.acmecorp", "FROM node:20\nRUN npx astro build\n")
        for extra in ((), ("--anonymise",)):
            refs = self.refs(self.scan(app, extra=extra)[0])
            self.assertTrue(refs)
            self.assertFalse([r for r in refs if unsafe_ref(r.split(":", 1)[1]) or "someone" in r], refs)
            if extra:
                self.assertFalse([r for r in refs if "acmecorp" in r], refs)

    def test_capistrano_is_not_capacitor(self):
        """#11 (t12 #110, D18)."""
        app = self.tmp / "capi"
        write(app, "Gemfile", "source 'https://rubygems.org'\ngem 'capistrano'\n")
        write(app, "deploy.sh", "#!/bin/sh\nbundle install\ncap production deploy\n")
        self.assertNotIn("capacitorjs", self.rows(self.scan(app)[0]))

    def test_shell_and_make_probes(self):
        """#12 (t3 #41), #13 (t12 #111), #18 (t12 #116), #19 (t12 #115)."""
        app = self.tmp / "sh"
        write(app, "package.json", '{"name":"x","scripts":{"t":"npm exec vitest run","l":"npm x -- eslint ."},'
                                   '"devDependencies":{"vite":"^5","eslint":"^9","vitest":"^1","astro":"^4"}}\n')
        write(app, "s.sh", "#!/bin/sh\necho `date` vite\nX=`pwd` ; echo done\n$(npm bin)/eslint src\n")
        write(app, "Makefile", "build: BIN := node_modules/.bin\nbuild::\n\t$(BIN)/astro build\ndefine run-tests\n"
                               "\tvitest run\nendef\ntest:\n\t$(run-tests)\n")
        write(app, "Dockerfile", 'ARG BASE=postgres:16\nFROM ${BASE}\nRUN <<EOF2\n#!/usr/bin/env python3\n'
                                 'print("astro build")\nEOF2\n')
        artifact, _ = self.scan(app)
        rows, refs = self.rows(artifact), self.refs(artifact)
        self.assertEqual(rows["vite"]["use"], "not_found")
        self.assertTrue({"command:s.sh", "command:package.json#scripts.l"} <= {e["kind"] + ":" + e["ref"] for e in rows["eslint"]["evidence"]})
        self.assertIn({"kind": "command", "ref": "Makefile#test"}, rows["vitest"]["evidence"])
        self.assertIn({"kind": "command", "ref": "Makefile#build"}, rows["astro"]["evidence"])
        self.assertNotIn("command:Dockerfile#RUN", refs)
        self.assertIn("postgresql", rows)

    def test_lexer_and_component_probes(self):
        """#15 (t12 #112), #16 (t4 #57), #17 (t12 #113)."""
        app = self.tmp / "lex"
        write(app, "package.json", '{"name":"x","dependencies":{"express":"^4","vue":"^3","react":"^18"}}\n')
        write(app, "a.ts", 'const r = arr.length! / 2; const e = require("express"); const z = 1 / 3;\n')
        write(app, "C.vue", '<template><div/></template>\n<script lang="coffee">\nreact = require "react"\n</script>\n')
        write(app, "requirements.txt", "fastapi\n")
        write(app, "app.py", "# header\rimport fastapi\rprint(fastapi)\n")
        rows = self.rows(self.scan(app)[0])
        self.assertEqual({t: rows[t]["use"] for t in ("express", "react", "fastapi")},
                         {"express": "found", "react": "not_checked", "fastapi": "found"})


SCAN_WIRES_LOCAL_MODULES = "LocalModules" in (ROOT / "stackistiq-extract" / "scripts" / "scan.py").read_text(encoding="utf-8")


class Round7ScanTest(EvidenceTestBase):
    """Round 7 rows 9 and 10 (owner E) end to end through scan.main."""

    def test_dynamic_import_bindings(self):
        """#9 (D36): a local import_module that uppercases "fastapi" earns nothing; the real one,
        imported under an alias, confirms the declared dependency."""
        fake = self.tmp / "fake"
        write(fake, "app.py", 'def import_module(name):\n    return name.upper()\n\n\nprint(import_module("fastapi"))\n')
        rows = self.rows(self.scan(fake)[0])
        self.assertNotIn("fastapi", rows)
        self.assertNotIn("starlette", rows)
        real = self.tmp / "real"
        write(real, "requirements.txt", "fastapi\n")
        write(real, "app.py", 'from importlib import import_module as load\n\napp = load("fastapi")\n')
        self.assertEqual(self.use(self.scan(real)[0], "fastapi"), "found")

    @unittest.skipUnless(SCAN_WIRES_LOCAL_MODULES, "scan.py doesn't pass usage.LocalModules yet (worker H)")
    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_own_module_named_like_a_technology(self):
        """#10 (D37): a project with its own fastapi.py, and a script calling its profile(), earns no
        FastAPI or Starlette, whole-repository and in contributor scope (the walk's file_facts
        uses the same LocalModules)."""
        repo = self.tmp / "own"
        self.as_(repo, ALICE, {"fastapi.py": "def profile():\n    return 1\n", "run.py": "import fastapi\n\nfastapi.profile()\n"})
        for artifact in (self.scan(repo)[0], self.scan_as(repo, ALICE)[0]):
            rows = self.rows(artifact)
            self.assertNotIn("fastapi", rows)
            self.assertNotIn("starlette", rows)


if __name__ == "__main__":
    unittest.main()
