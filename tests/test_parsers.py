# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Adversarial tests for the source-position parsers: JSON and TOML locators, Maven and MSBuild
XML (expat), imports on the masked view, and comments in every manifest type. The span of each
piece of evidence is the minimal source that determines it.
Run in Docker: docker compose run --rm test"""
import json
import random
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import loc  # noqa: E402
import manifests as M  # noqa: E402
import shell  # noqa: E402
import usage  # noqa: E402
from common import RefMaker, make_ref, unsafe_evidence, unsafe_ref  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

TAX = Taxonomy(json.loads((ROOT / "stackistiq-extract" / "taxonom.json").read_text(encoding="utf-8")))
SYN = loc.Syntaxes(TAX.languages)


def deps(name: str, text: str) -> list[tuple[str, tuple]]:
    return [(d.package, d.spans) for d in M.declarations(Path(name), name, text)]


def imports(lang: str, text: str) -> list[tuple[str, int]]:
    return usage.module_imports(lang, text, SYN.get(lang))


class JsonTest(unittest.TestCase):
    def test_agrees_with_json_loads_on_validity(self):
        for text in ['{"a": 1,}', '{"a": 1} x', "{'a': 1}", '{"a": 1 // c\n}', '{"a": [1, 2,]}', "", "{"]:
            self.assertIsNone(M.json_positions(text), text)
        for text in ['{"a": NaN, "b": -Infinity, "c": [true, null, 1e3]}', '[]', '"x"', '{"\\u0041": {"b": []}}']:
            self.assertIsNotNone(M.json_positions(text), text)

    def test_members_keep_key_and_value_lines(self):
        text = '{\r\n  "dependencies": {\r\n    "express"\r\n      :\r\n  "4",\r\n\t"a\\"b": "1"\r\n  }\r\n}\r\n'
        pos = M.json_positions(text)
        m = M.json_member(pos, ("dependencies", "express"))
        self.assertEqual((m.key, m.value, m.text), ((3, 3), (5, 5), "4"))
        self.assertEqual(M.json_member(pos, ("dependencies", 'a"b')).key, (6, 6))
        self.assertEqual(M.json_member(pos, ("dependencies",)).value, (2, 7))

    def test_duplicate_key_is_unpinned(self):
        self.assertEqual(deps("package.json", '{"dependencies": {"express": "4", "express": "5"}}'), [("express", ())])

    def test_package_json_declaration_is_the_key(self):
        pj = '{\n  "description": "an Express app with \\"express\\" in it",\n  "dependencies": {\n    "express":\n      "^4"\n  }\n}\n'
        self.assertEqual(deps("package.json", pj), [("express", ((4, 4),))])


class TomlTest(unittest.TestCase):
    def test_name_lines(self):
        cargo = ('[dependencies]\r\nserde = "1"\r\ntokio.version = "1"\r\ntokio.features = ["full"]\r\n'
                 "[dependencies.rand]\r\nversion = \"0.8\"\r\n[dependencies.'quoted.name']\r\nversion = \"1\"\r\n"
                 '[target."cfg(unix)".dependencies]\r\nnix = { version = "0.1", features = [\r\n  "fs" ] }\r\n')
        self.assertEqual(dict(deps("Cargo.toml", cargo)),
                         {"serde": ((2, 2),), "tokio": ((3, 3), (4, 4)), "rand": ((5, 5),), "quoted.name": ((7, 7),),
                          "nix": ((10, 10),)})

    def test_arrays_and_strings_that_look_like_headers(self):
        py = ('[project]\nname = "x"\ndescription = """\n[tool.black]\n"""\ndependencies = [\n'
              '  # "flask",\n  "fastapi",  # web\n  \'polars>=1\',\n]\n[tool.ruff]\nx = 1\n')
        self.assertEqual(deps("pyproject.toml", py), [("fastapi", ((8, 8),)), ("polars", ((9, 9),))])
        self.assertEqual(M.tool_sections(py), [("ruff", 12, 12)])  # the [tool.black] in a string is text

    def test_poetry_version_bump_line_is_not_the_name(self):
        py = '[tool.poetry.dependencies.django]\nversion = "5"\nextras = ["bcrypt"]\n'
        self.assertEqual(deps("pyproject.toml", py), [("django", ((1, 1),))])


class XmlTest(unittest.TestCase):
    POM = ("<project>\n  <dependencyManagement><dependencies><dependency><groupId>org.example</groupId>\n"
           "    <artifactId>bom</artifactId></dependency></dependencies></dependencyManagement>\n"
           "  <dependencies>\n    <!-- <dependency><groupId>junit</groupId><artifactId>junit</artifactId></dependency> -->\n"
           "    <dependency>\n      <groupId>\n        org.postgresql<!-- note -->\n      </groupId>\n"
           "      <artifactId><![CDATA[postgresql]]></artifactId>\n      <version>42</version>\n"
           "      <exclusions><exclusion><groupId>x</groupId><artifactId>y</artifactId></exclusion></exclusions>\n"
           "    </dependency>\n  </dependencies>\n  <build><plugins><plugin><dependencies><dependency>\n"
           "    <groupId>org.ow2.asm</groupId><artifactId>asm</artifactId></dependency></dependencies></plugin></plugins></build>\n"
           "</project>\n")

    def test_pom_coordinates_are_the_value_lines(self):
        self.assertEqual(deps("pom.xml", self.POM), [("org.postgresql:postgresql", ((8, 8), (10, 10)))])

    def test_malformed_pom_is_unpinned(self):
        self.assertEqual(deps("pom.xml", "<project><dependencies><dependency><groupId>junit</groupId>"
                                         "<artifactId>junit</artifactId></dependency></dependencies>"),
                         [("junit:junit", ())])

    def test_csproj(self):
        cs = ('<Project>\n  <!-- <PackageReference Include="Old" /> -->\n  <ItemGroup>\n    <PackageReference\n'
              '      Version="1"\n      Include="Serilog" />\n  </ItemGroup>\n</Project>\n')
        self.assertEqual(deps("app.csproj", cs), [("Serilog", ((6, 6),))])


class CommentedOutTest(unittest.TestCase):
    """A commented-out dependency is no dependency, in every manifest type."""

    CASES = {
        "requirements.txt": "# fastapi\n  # django==5\n",
        "pyproject.toml": '[project]\nname = "x"\ndependencies = [\n  # "fastapi",\n]\n',
        "Pipfile": "[packages]\n# django = \"*\"\n",
        "Cargo.toml": "[dependencies]\n# tokio = \"1\"\n",
        "package.json": '{"description": "// \\"dependencies\\": {\\"express\\": \\"4\\"}"}',
        "composer.json": '{"description": "laravel/framework"}',
        "go.mod": "module x\n\n// require github.com/gin-gonic/gin v1.10.0\nrequire (\n\t// github.com/a/b v1.0.0\n)\n",
        "Gemfile": "# gem 'rails'\n=begin\ngem 'sinatra'\n=end\nputs \"gem 'x'\"\n",
        "app.csproj": '<Project><!-- <PackageReference Include="Serilog" /> --></Project>',
        "pom.xml": "<project><dependencies><!-- <dependency><groupId>junit</groupId>"
                   "<artifactId>junit</artifactId></dependency> --></dependencies></project>",
        "build.gradle": "dependencies {\n  // implementation 'com.squareup.okhttp3:okhttp:4.12.0'\n"
                        "  /* implementation(\"org.postgresql:postgresql:42.7.4\") */\n}\n",
        "build.sbt": 'libraryDependencies ++= Seq(\n  // "org.typelevel" %% "cats-effect" % "3.6.0",\n)\n',
        "mix.exs": "defp deps do\n  [\n    # {:phoenix, \"~> 1.7\"},\n  ]\nend\n",
        "Dockerfile": "# FROM postgres:16\nFROM scratch\n",
        "compose.yaml": "services:\n  db:\n    # image: postgres:16\n    build: .\n",
    }

    def test_every_manifest_type(self):
        for name, text in self.CASES.items():
            self.assertEqual(deps(name, text), [], name)

    def test_live_neighbours_still_count(self):
        self.assertEqual(deps("Gemfile", "gem \"rails\" # 'sinatra'\n"), [("rails", ((1, 1),))])
        self.assertEqual(deps("build.gradle", 'implementation("a.b:c:1") // "x.y:z:2"\n'), [("a.b:c", ((1, 1),))])
        self.assertEqual(deps("mix.exs", "def project, do: [{:ok, 1}]\ndefp deps do\n  [{:phoenix, \"~> 1.7\"}]\nend\n"),
                         [("phoenix", ((3, 3),))])
        self.assertEqual(deps("Dockerfile", "FROM \\\n  --platform=linux/amd64 \\\n  postgres:16 AS db\n"),
                         [("postgres", ((3, 3),))])


class ImportTest(unittest.TestCase):
    def test_js_complete_argument_only(self):
        js = ('require("express" + "-" + name);\nrequire(`express`);\nrequire(`express-${name}`);\n'
              'const s = "import React from \'react\'";\nimport x from "vue" + y;\nimport("lodash", { with: {} });\n'
              'require( /* c */ "pg" /* d */ );\nimport type { T } from "zod";\nexport * from "yup"\n'
              "obj.require('no');\nimport 'side-effect';\n")
        self.assertEqual(sorted({k for k, _ in imports("javascript", js)}),
                         ["express", "lodash", "pg", "side-effect", "yup", "zod"])

    def test_js_template_literals_and_comments(self):
        js = ("const tpl = `\nimport React from 'react'\nrequire('express')\n`;\n// import a from 'b'\n"
              "/*\nimport c from 'd'\n*/\nconst q = '/* not a comment */'; import e from 'vue';\n")
        self.assertEqual(imports("javascript", js), [("vue", 9), ("vue", 9)])

    def test_js_crlf_and_tabs(self):
        js = 'const a = require(\r\n\t"express"\r\n);\r\nimport {\r\n\tb\r\n} from\t"react"\r\n'
        self.assertEqual(imports("javascript", js), [("express", 2), ("express", 2), ("react", 6), ("react", 6)])

    def test_go(self):
        go = ('package main\n\nimport (\n\t"fmt" // the "os" package\n\tc "github.com/chromedp/chromedp"\n\t_ `embed`\n'
              '\t/* "net/http" */\n)\n\nconst tpl = `\nimport "github.com/gin-gonic/gin"\n`\nvar r = \'"\'\n'
              'import "os"\n')
        self.assertEqual(imports("go", go), [("fmt", 4), ("github.com/chromedp/chromedp", 5), ("embed", 6), ("os", 14)])

    def test_python(self):
        py = ('s = f"""\nimport flask\n"""\nt = r\'from django import x\'\nfrom fastapi import (  # web\n'
              "    FastAPI,\n)\n\timport os\nimport polars as pl, numpy\r\n# import torch\n")
        self.assertEqual([k for k, _ in imports("python", py)], ["fastapi", "fastapi", "os", "os", "polars", "polars", "numpy", "numpy"])



def pins(name: str, text: str) -> dict[str, list[tuple[int, str | None]]]:
    """package -> [(line, token)] for a manifest's declarations (D1 tokens)."""
    return {d.package: [(a, t) for (a, _), t in zip(d.spans, d.tokens)] for d in M.declarations(Path(name), name, text)}


def collected(files: dict[str, str]) -> usage.NodeEvidence:
    ne = usage.NodeEvidence("n")
    for rel, text in files.items():
        name = rel.rsplit("/", 1)[-1]
        parent = rel.rsplit("/", 2)[-2] if "/" in rel else ""
        usage.collect(ne, TAX, rel, rel, name, parent, text, lambda p: False, syntaxes=SYN)
    usage.link_declarations([ne], TAX)
    return ne


class TokenTest(unittest.TestCase):
    """D1 (round 4 #1): each declaration line carries the token that makes it that declaration,
    as written, so a trailing comma, a version bump or a neighbour added on the next line doesn't
    move the credit (history.py walks the token's history)."""

    def test_probe_package_json_trailing_comma(self):
        """t6 #37: B appends a dependency after express and adds a comma to express's line."""
        pj = ('{\n  "name": "demo",\n  "scripts": {\n    "build": "astro build",\n    "lint": "echo lint"\n  },\n'
              '  "dependencies": {\n    "astro": "^4.0.0",\n    "express": "^4.18.0",\n    "zod": "^3.0.0"\n  }\n}\n')
        got = pins("package.json", pj)
        self.assertEqual((got["astro"], got["express"], got["zod"]), ([(8, "astro")], [(9, "express")], [(10, "zod")]))

    def test_probe_pep621_trailing_comma(self):
        """t6 #38."""
        py = '[project]\nname = "x"\nversion = "0"\ndependencies = [\n    "fastapi",\n    "httpx"\n]\n'
        self.assertEqual(pins("pyproject.toml", py), {"fastapi": [(5, "fastapi")], "httpx": [(6, "httpx")]})

    def test_every_manifest_type(self):
        cases = {
            "Cargo.toml": ('[dependencies]\ntokio = { version = "1" }\n[dependencies.rand]\nversion = "0.8"\n'
                           "[dependencies.'quoted.name']\nversion = \"1\"\n",
                           {"tokio": [(2, "tokio")], "rand": [(3, "rand")], "quoted.name": [(5, "quoted.name")]}),
            "pom.xml": ("<project><dependencies><dependency>\n<groupId>junit</groupId>\n<artifactId>junit</artifactId>\n"
                        "<version>4</version></dependency></dependencies></project>\n",
                        {"junit:junit": [(2, "junit"), (3, "junit")]}),
            "Dockerfile": ("FROM ghcr.io/org/img:1@sha256:abc AS b\nFROM postgres:16\n",
                           {"org/img": [(1, "ghcr.io/org/img")], "postgres": [(2, "postgres")]}),
            "compose.yaml": ("services:\n  db:\n    image: 'docker.io/library/redis:7'\n", {"redis": [(3, "docker.io/library/redis")]}),
            "go.mod": ("module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1,\n)\n",
                       {"github.com/gin-gonic/gin": [(4, "github.com/gin-gonic/gin")]}),
            "Gemfile": ('gem "rails", "~> 7"\n', {"rails": [(1, "rails")]}),
            "app.csproj": ('<Project><ItemGroup>\n<PackageReference Include="Serilog" Version="3" />\n</ItemGroup></Project>',
                           {"Serilog": [(2, "Serilog")]}),
            "build.gradle": ("dependencies {\n  implementation 'org.postgresql:postgresql:42.7.0'\n"
                             "  testImplementation group: 'junit', name: 'junit', version: '4.13.2'\n}\n",
                             {"org.postgresql:postgresql": [(2, "org.postgresql:postgresql")], "junit:junit": [(3, "junit")]}),
            "build.sbt": ('libraryDependencies += "org.typelevel" %%\n  "cats-core" % "2"\n',
                          {"org.typelevel:cats-core": [(1, "org.typelevel"), (2, "cats-core")]}),
            "mix.exs": 'defp deps do\n  [{:phoenix, "~> 1.7"},]\nend\n',
            "Pipfile": '[packages]\nDjango = "*"\n',
            "requirements.txt": "Django[argon2]>=5,<6  # web\n\tflask\n",
        }
        cases["mix.exs"] = (cases["mix.exs"], {"phoenix": [(2, "phoenix")]})
        cases["Pipfile"] = (cases["Pipfile"], {"Django": [(2, "Django")]})
        cases["requirements.txt"] = (cases["requirements.txt"], {"Django": [(1, "Django")], "flask": [(2, "flask")]})
        for name, (text, want) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(pins(name, text), want)

    def test_token_is_always_on_its_line(self):
        """The Loc invariant for every producer: a token is None or written on its one line."""
        files = {
            "package.json": '{\n "dependencies": {"express": "4", "@scope/x": "1"},\n "scripts": {"b": "astro build && tsc"}\n}\n',
            "pyproject.toml": '[project]\ndependencies = [\n  "fastapi",\n]\n[tool.ruff]\nselect = [\n  "E",\n]\n'
                              'x = """\nmulti\n"""\n',
            "requirements-dev.txt": "ruff\npytest==8\n",
            "app.py": "import os, \\\n    fastapi\nfrom \\\n  polars import x\n",
            "web/a.js": 'const a = require(\n  "express"\n);\nimport b from "react"\n',
            "web/b.tsx": 'import type { X } from "zod";\nexport const A = () => <div>{require("vue")}</div>;\n',
            "Makefile": "BIN=node_modules/.bin\nQ = @\nbuild:\n\t$(BIN)/astro build\n\t$(Q)tsc\n",
            ".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - run: |\n          npx vitest run\n",
            "Dockerfile": "FROM node:20\nRUN <<EOF\nnpm ci\nEOF\n",
            "nb.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": ["import fastapi\n"], "metadata": {}}],
                                    "metadata": {"kernelspec": {"language": "python"}}}, indent=1),
            "App.vue": '<template/>\n<script setup lang="ts">\nimport x from "vue"\n</script>\n',
        }
        ne = collected(files)
        lines = {rel: text.split("\n") for rel, text in files.items()}
        locs = ne.locations()
        self.assertTrue(any(at.token for at in locs))
        for at in locs:
            self.assertEqual(len(at), 5)
            self.assertIsNotNone(at.fact, at)
            if at.token is not None:
                self.assertTrue(at.first == at.last >= 1, at)
                self.assertIn(at.token, lines[at.path][at.first - 1], at)
        cmd = [at for at in locs if at.path == "Makefile" and at.token]
        self.assertEqual({(at.first, at.token) for at in cmd}, {(4, "astro"), (5, "tsc")})


class ToolEntriesTest(unittest.TestCase):
    """Round 4 #5 (t1 #1): only key/value lines configure a tool; comments, blank lines and
    headers never earn config credit."""

    def test_probe_comment_between_tables(self):
        py = ('[project]\nname = "demo"\nversion = "0.1.0"\n\n[tool.ruff]\nline-length = 100\n# pytest settings follow\n\n'
              '[tool.pytest.ini_options]\naddopts = "-q"\n')
        self.assertEqual(M.tool_entries(py), [("pytest", 10, 10, "addopts"), ("ruff", 6, 6, "line-length")])

    def test_multi_line_values_and_forms(self):
        py = ('[tool.ruff.lint]\nselect = [\n  "E",\n  # "W",\n  "F", "I",\n]\nextend = """\nx\n"""\n'
              '[tool]\nblack.line-length = 88\n[tool.mypy]\noverrides = { a = 1,\n  b = 2 }\n\n'
              '[other]\ntool.isort.profile = "x"\n')
        got = M.tool_entries(py)
        self.assertEqual([t for t in got if t[0] == "ruff"],
                         [("ruff", 2, 2, "select"), ("ruff", 3, 3, '"E"'), ("ruff", 5, 5, '"F"'), ("ruff", 5, 5, '"I"'),
                          ("ruff", 7, 7, "extend"), ("ruff", 8, 9, None)])
        self.assertEqual([t for t in got if t[0] == "black"], [("black", 11, 11, "black")])
        self.assertEqual([t for t in got if t[0] == "mypy"], [("mypy", 13, 13, "overrides"), ("mypy", 14, 14, None)])
        self.assertNotIn("isort", {t[0] for t in got})  # other.tool.isort is not [tool]
        root = 'tool.ruff.line-length = 1\n"tool"."pytest".x = 2\n'
        self.assertEqual(M.tool_entries(root), [("pytest", 2, 2, "pytest"), ("ruff", 1, 1, "ruff")])
        self.assertEqual(M.tool_entries("[tool.ruff]\n"), [])  # an empty table configures nothing
        self.assertEqual(M.tool_entries("[tool.ruff\n"), [])  # not TOML


class JsLexerTest(unittest.TestCase):
    """D10 for JS/TS (round 4 #10): regex literals, JSX text, template literals and comments are
    never code; import declarations count only at the top level."""

    def js(self, text: str, lang: str = "javascript") -> list[tuple[str, int]]:
        return sorted({(k, n) for k, n in imports(lang, text) if "/" not in k or k.startswith("@")})

    def test_probes(self):
        self.assertEqual(self.js('const re = /require("express")/;\nconsole.log(re.test(process.argv[2]));\n'), [])  # t1 #4
        self.assertEqual(self.js('export default function Docs() {\n  return <pre>\nimport express from "express"\n'
                                 '</pre>;\n}\n'), [])  # t1 #5
        self.assertEqual(self.js("const clean = (s) => s.replace(/'/g, \"\");\nconst express = require(\"express\");\n"
                                 "const name = 'app';\n"), [("express", 2)])  # t5 #31

    def test_regex_or_division(self):
        cases = {
            'x = a / b; y = require("zod") / c;\n': [("zod", 1)],  # division, not a regex up to the next /
            'if (x) y = (a) / 2; require("pg"); z = 1 / 3\n': [("pg", 1)],  # after )
            'v = arr[0] / 2; require("pg"); k / 3\n': [("pg", 1)],  # after ]
            'i++ / 2; require("pg") / 1\n': [("pg", 1)],  # after a postfix ++
            "function f(s) { return /'/.test(s) && require(\"pg\") }\n": [("pg", 1)],  # after return
            'const r = /[/\'"]/g; require("pg")\n': [("pg", 1)],  # a / inside a class
            'typeof /x"/ === "object"; require("pg")\n': [("pg", 1)],  # after typeof
            'x =\n/require("no")/; require("pg")\n': [("pg", 2)],  # a regex after = on the next line
            'const ñ = 1 / 2; const 变量 = require("pg") / 3;\n': [("pg", 1)],  # Unicode identifiers
            "x = {}\n/require('no')/.test(y); require('pg')\n": [("pg", 2)],  # after a block's }
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.js(text), want)

    def test_templates_strings_and_comments(self):
        cases = {
            'const a = `x ${`y ${require("pg")}`} z`;\n': [("pg", 1)],  # nested templates: the expression runs
            'const b = `import React from "react"`; require("vue")\n': [("vue", 1)],
            'const c = `a${"`"}b`; require("vue")\n': [("vue", 1)],  # a backtick inside a ${} string
            'const s = "a \\" require(\'x\') \\" b"; require("vue")\n': [("vue", 1)],  # escaped quotes
            "const s2 = 'it\\'s require(\"x\")'; require('vue')\n": [("vue", 1)],
            'import /* x */ a /* y */ from /* z */ "vue"\n': [("vue", 1)],
            '/* import a from "x" */ // require("y")\nrequire(/*"q"*/ "pg")\n': [("pg", 2)],
            "#!/usr/bin/env node\nrequire('pg')\n": [("pg", 2)],
            "\ufeffimport a from 'vue'\r\n\tconst b = require(\t'pg'\t)\r\n": [("pg", 2), ("vue", 1)],  # BOM, CRLF, tabs
            "const t = `\nimport x from 'react'\n${y}\n`;\n": [],
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.js(text), want)

    def test_jsx(self):
        cases = {
            '<a title="require(\'x\')" />; require("pg")\n': [("pg", 1)],  # an attribute string
            'const d = <div>{require("pg")}</div>;\n': [("pg", 1)],  # a JSX expression runs
            'const e = <p>a {"b"} import c from "d"</p>;\n': [],
            'const f = <>import x from "y"</>;\n': [],
            'const g = <a><b>import x from "y"</b><c/></a>; require("pg")\n': [("pg", 1)],
            'function h() {\n  return (\n    <div>\n      import "x"\n    </div>\n  );\n}\nrequire("pg")\n': [("pg", 8)],
            'const i = <div>{/* import React from "react" */}</div>;\n': [],  # t10 #55
            'const j = a < b; import k from "vue"\n': [("vue", 1)],  # a comparison, not JSX
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.js(text), want)
        self.assertEqual(self.js('const f = <T,>(x: T) => x;\nimport a from "vue"\n', "tsx"), [("vue", 2)])
        self.assertEqual(self.js('const f = <T extends object>(x: T) => x;\nimport a from "vue"\n', "tsx"), [("vue", 2)])
        self.assertEqual(self.js('const x = <T>y; import a from "vue"\n', "typescript"), [("vue", 1)])  # no JSX in .ts

    def test_declarations_only_at_top_level(self):
        self.assertEqual(self.js('function f() {\n  const o = { from: 1 }; import("pg");\n}\nexport { a } from "vue"\n'),
                         [("pg", 2), ("vue", 4)])
        self.assertEqual(self.js('class A { m() { return import("pg") } }\nif (x) { s = `${a}`; import b from "zod" }\n'),
                         [("pg", 1)])
        self.assertEqual(self.js('const s = `${x}`; export * from "yup";\n'), [("yup", 1)])


class PythonImportTest(unittest.TestCase):
    """D10 (round 4 #17): Python imports come from ast, positions from tokenize; the masked lexer
    is only the fallback for files that don't parse."""

    def py(self, text: str):
        found, complete = usage.source_imports("python", text, SYN.get("python"))
        return sorted({(k, n) for k, n, _ in found}), complete

    def test_probe_continuation(self):
        """t2 #18: `import os, \\` continued onto the next line."""
        self.assertEqual(self.py("import os, \\\n    fastapi\nprint(os, fastapi)\n"),
                         ([("fastapi", 2), ("os", 1)], True))

    def test_executable_code_only(self):
        text = ('"""Usage:\n    from fastapi import FastAPI\n"""\ns = f"import flask {x}"\n'
                "if TYPE_CHECKING:\n    from polars import DataFrame\ndef f():\n    import numpy as np\n"
                "from . import sibling\nfrom .pkg import y\nfrom \\\n  django.db import models\n# import torch\n")
        self.assertEqual(self.py(text), ([("django", 12), ("django.db", 12), ("numpy", 8), ("polars", 6)], True))

    def test_fallback_and_incomplete(self):
        self.assertEqual(self.py('print "py2"\nimport flask\n'), ([("flask", 2)], True))  # Python 2: the lexer finds it
        self.assertEqual(self.py("def f(:\n    pass\n"), ([], False))  # no parse, nothing found: no conclusion
        deep = "x = " + "[" * 5000 + "]" * 5000 + "\nimport flask\n"
        self.assertEqual(self.py(deep), ([("flask", 2)], True))  # too deep for the parser
        self.assertEqual(self.py("import flask\x00\n"), ([("flask", 1)], True))  # a NUL byte

    def test_lexing_classes(self):
        self.assertEqual(self.py("\ufeffimport a\r\nimport b\r\n\tif x:\n\t\timport c\n"),
                         ([("a", 1), ("b", 2), ("c", 4)], True))  # unexpected indent: the fallback lexer reads it
        self.assertEqual(self.py("import a\r\nif x:\r\n\timport b\r\n")[0], [("a", 1), ("b", 3)])
        self.assertEqual(self.py("import ñame, café.x as y\n")[0], [("café", 1), ("café.x", 1), ("ñame", 1)])
        self.assertEqual(self.py("s = 'a\\'import x'\nt = r\"\\\"\"\nimport b\n")[0], [("b", 3)])


class NotebookCellTest(unittest.TestCase):
    def test_magics(self):
        nb = {"cells": [{"cell_type": "code", "metadata": {}, "source": ["%matplotlib inline\n", "!pip install x\n",
                                                                           "import fastapi\n"]},
                        {"cell_type": "code", "metadata": {}, "source": ["%%bash\n", "import torch\n"]},
                        {"cell_type": "code", "metadata": {}, "source": ["%%time\n", "import polars\n"]}],
              "metadata": {"kernelspec": {"language": "python"}}}
        ne = collected({"n.ipynb": json.dumps(nb, indent=1)})
        self.assertEqual(sorted(k for k in ne.imports["python"] if "." not in k), ["fastapi", "polars"])
        self.assertEqual(ne.incomplete, {})


class ComponentTest(unittest.TestCase):
    """D11 (round 4 #15): Vue, Svelte and Astro script blocks, Astro frontmatter and MDX ESM lines."""

    def comp(self, lang: str, text: str) -> tuple[list[tuple[str, int]], bool]:
        regions, ok = usage.component_scripts(lang, text)
        return sorted({(k, n) for sl, r in regions for k, n, _ in usage.source_imports(sl, r)[0] if "/" not in k}), ok

    def test_probe_vue(self):
        """t1 #9."""
        vue = '<script setup>\nimport * as THREE from "three";\nconst s = new THREE.Scene();\n</script>\n<template><div/></template>\n'
        self.assertEqual(self.comp("vue", vue), ([("three", 2)], True))

    def test_neighbours(self):
        vue = ('<template>\n  <p>import a from "no"</p>\n</template>\n<!-- <script>import b from "no2"</script> -->\n'
               '<script lang="ts">\nimport type { X } from "zod"\n</script>\n<script src="x.js"></script>\n'
               '<script type="application/ld+json">{"import": "x"}</script>\n')
        self.assertEqual(self.comp("vue", vue), ([("zod", 6)], True))
        svelte = '<script context="module" lang="ts">import { a } from "pg";</script>\n<h1>{"import x from \'y\'"}</h1>\n'
        self.assertEqual(self.comp("svelte", svelte), ([("pg", 1)], True))
        astro = '---\nimport React from "react";\n---\n<div>import x from "y"</div>\n<script>import "vue"</script>\n'
        self.assertEqual(self.comp("astro", astro), ([("react", 2), ("vue", 5)], True))
        mdx = "import { Chart } from 'chart.js'\n\n# Title\n\n```js\nimport x from 'y'\n```\nexport const meta = {}\nimport z from 'q'\n"
        self.assertEqual(self.comp("mdx", mdx), ([("chart.js", 1), ("q", 9)], True))
        self.assertEqual(self.comp("vue", "<script>\nimport a from 'vue'\n")[1], False)  # unclosed
        self.assertEqual(self.comp("astro", "---\nimport a from 'vue'\n")[1], False)

    def test_unextractable_component_is_not_checked(self):
        ne = collected({"package.json": '{"dependencies": {"vue": "3"}}', "App.vue": "<script>\nimport { ref } from 'vue'\n"})
        self.assertEqual(ne.incomplete.get("imports:javascript"), 1)


class RefTest(unittest.TestCase):
    """D9 (round 4 #7), D8 (#27) and D19 (round 5 #5, #6): one function builds every ref, and
    no ref it builds breaks creche's rules."""

    def test_unsafe_parts(self):
        self.assertEqual(make_ref("Makefile", "/home/someone/www/index.html"), "Makefile")  # t8 #44
        self.assertEqual(make_ref("/etc/passwd"), "passwd")
        self.assertEqual(make_ref("C:/Users/someone/app.py"), "app.py")
        self.assertEqual(make_ref("../x/app.py", "a"), "app.py#a")
        self.assertEqual(make_ref("~/x"), "x")
        self.assertEqual(make_ref("a/~b/c.py"), "c.py")
        self.assertEqual(make_ref("x", "..y"), "x")
        self.assertEqual(make_ref("x", "C:\\y"), "x")
        self.assertEqual(make_ref("x", "scripts.build"), "x#scripts.build")
        self.assertEqual(make_ref("package.json", "dependencies.@types/node"), "package.json")  # D19: no "/" in an anchor
        self.assertEqual(make_ref("a\nb/c\x1b.py"), "a\ufffdb/c\ufffd.py")
        self.assertEqual(make_ref("caf\udce9.py"), "caf\ufffd.py")
        self.assertEqual(make_ref("x/.."), "file")
        self.assertEqual(make_ref("~"), "file")
        self.assertEqual(make_ref("a /b.py"), "a /b.py")  # relative: fine
        self.assertEqual(make_ref("a#b/c.py", "x"), "c.py#x")  # a "#" in the path would move the anchor
        self.assertEqual(make_ref(""), "file")

    @staticmethod
    def creche_rejects(ref: str) -> bool:
        """The D19/D29 rules transcribed from their statement, independent of common.py."""
        hash_ = ref.find("#")
        path = ref if hash_ < 0 else ref[:hash_]
        anchor = "" if hash_ < 0 else ref[hash_ + 1:]
        return bool(re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]", ref)
                    or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", ref)
                    or re.match(r"^[\\/]", path)
                    or any(seg == ".." or re.match(r"^[A-Za-z]:", seg) for seg in re.split(r"[\\/]", path))
                    or "~" in path
                    or re.search(r"[\\/~]|\.\.", anchor))

    def test_probes(self):
        """t9 #90 and craft/ref-5.json (round 5 #5); t6 #70 (#6): anchors that hold a path, and
        an extension that is a name."""
        self.assertEqual(make_ref("package.json", "scripts./home/someone/deploy"), "package.json")
        self.assertEqual(make_ref("package.json", "scripts.\\\\fileserver\\someone"), "package.json")
        self.assertEqual(make_ref(".github/workflows/ci.yml", "jobs./home/someone/job"), ".github/workflows/ci.yml")
        self.assertEqual(make_ref("compose.yaml", "services./home/someone/svc"), "compose.yaml")
        self.assertEqual(make_ref("pkg.json", "scripts.\\\\server\\share"), "pkg.json")
        refs = RefMaker(anonymise=True)
        self.assertEqual(refs("deploy-acmecorp/Dockerfile.acmecorp", "RUN"), "file-1")
        self.assertEqual(refs("vitest.acmecorp.config.ts"), "file-2.ts")
        self.assertEqual(refs("requirements-acmecorp.txt"), "file-3.txt")
        self.assertEqual(refs("notes.acme-corp"), "file-4")

    def test_neighbours(self):
        for anchor in ("a~b", "a..b", "x/y", "x\\y", "..", "~", "/"):
            self.assertEqual(make_ref("f.py", anchor), "f.py", anchor)
        for anchor in ("scripts.build:prod", "jobs.test", "a.b-c_d", "dependencies.@scope", "C:x"):
            self.assertEqual(make_ref("f.py", anchor), f"f.py#{anchor}", anchor)
        self.assertEqual(make_ref("src/C:/x.py"), "x.py")
        self.assertEqual(make_ref("src/aC:x.py"), "src/aC:x.py")  # not a drive letter: segment starts "aC"
        self.assertEqual(make_ref("\\\\host\\share\\a.py"), "a.py")
        self.assertEqual(make_ref("a/.../b"), "a/.../b")  # "..." isn't ".."
        self.assertEqual(make_ref("x", "tool.ruff", anonymise=True), "file-1#tool.ruff")

    def test_never_unsafe(self):
        rnd = random.Random(4)
        alphabet = "ab/\\.~:#C \n\t\x00\x85\u2028\udce9-_+"
        for _ in range(20000):
            path = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 12)))
            anchor = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 8))) or None
            for anonymise in (False, True):
                ref = make_ref(path, anchor, anonymise=anonymise, numbering={})
                self.assertFalse(unsafe_ref(ref), (path, anchor, ref))
                self.assertFalse(self.creche_rejects(ref), (path, anchor, ref))
                self.assertFalse(any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in ref), (path, anchor, ref))
                self.assertTrue(ref)

    def test_anonymise(self):
        refs = RefMaker(anonymise=True)
        self.assertEqual(refs("clients/acme-portal/package.json", "scripts.deploy-acme-prod"), "package.json")
        self.assertEqual(refs("clients/acme-portal/index.js"), "file-1.js")
        self.assertEqual(refs("src/acme/util.ts"), "file-2.ts")
        self.assertEqual(refs("clients/acme-portal/index.js"), "file-1.js")
        self.assertEqual(refs("pyproject.toml", "tool.ruff"), "pyproject.toml#tool.ruff")
        self.assertEqual(refs("pyproject.toml", "project.optional-dependencies.acme.x"), "pyproject.toml")
        self.assertEqual(refs("bin/acme-deploy"), "file-3")
        self.assertEqual(RefMaker()("clients/acme/index.js", "x"), "clients/acme/index.js#x")


class RequirementsTest(unittest.TestCase):
    """Round 4 P3b: requirements file names, -r includes and Gradle map notation."""

    def test_names(self):
        for name in ("requirements.txt", "requirements-dev.txt", "dev-requirements.txt", "requirements_test.in",
                     "test.requirements.txt"):
            self.assertTrue(M.is_requirements(name, "x"), name)
        for name in ("requirements.md", "myrequirements.txt", "notes.txt"):
            self.assertFalse(M.is_requirements(name, "x"), name)
        self.assertTrue(M.is_requirements("base.txt", "requirements"))

    def test_includes_and_candidates(self):
        m = M.parse_requirements(Path("requirements.txt"), "requirements.txt",
                                 "-r base.txt\n--requirement=common/dev.txt\n-rprod.txt\n-c constraints.txt\nflask # web\n",
                                 exists=lambda p: False)
        self.assertEqual((m.includes, [d.package for d in m.deps]), (["base.txt", "common/dev.txt", "prod.txt"], ["flask"]))
        self.assertTrue(M.looks_like_requirements("# base\nflask>=2,<3\n-e .\nrequests[socks]==2.31 ; python_version>'3'\n"))
        self.assertFalse(M.looks_like_requirements("hello world\nflask\n"))
        self.assertFalse(M.looks_like_requirements("# only comments\n"))

    def test_include_chain_through_link_declarations(self):
        ne = collected({"requirements.txt": "-r reqs/base.txt\n", "reqs/base.txt": "-r ../common.txt\nflask\n",
                        "common.txt": "django\n", "unrelated-dev.txt": "fastapi\n", "app.py": "import flask\n"})
        self.assertEqual(set(ne.evidence) & {"flask", "django", "fastapi"}, {"flask", "django"})
        self.assertEqual(ne.evidence["flask"][("package", "reqs/base.txt#flask")].locs, [usage.Loc("reqs/base.txt", 2, 2, "flask", usage.FactKey("package", "pypi:flask"))])


class RobustnessTest(unittest.TestCase):
    """Round 4 #6 as a class: every parser, on every hostile input, gives up per file and says so;
    none raises. Deep nesting, empty files, binary bytes behind a source extension, invalid UTF-8."""

    NAMES = ["package.json", "composer.json", "pyproject.toml", "Pipfile", "Cargo.toml", "go.mod", "Gemfile", "pom.xml",
             "app.csproj", "build.gradle", "build.gradle.kts", "mix.exs", "build.sbt", "Dockerfile", "compose.yaml",
             "requirements.txt", "dev-requirements.txt", "base.txt", "Makefile", "justfile", ".github/workflows/ci.yml",
             ".gitlab-ci.yml", ".pre-commit-config.yaml", "tox.ini", "run.sh", "bin/tool", "x.py", "x.js", "x.mjs", "x.ts",
             "x.tsx", "x.go", "x.rs", "App.vue", "C.svelte", "p.astro", "d.mdx", "n.ipynb", "x.m", "x.h"]

    @staticmethod
    def texts() -> list[str]:
        rnd = random.Random(6)
        noise = bytes(rnd.randrange(256) for _ in range(4000)).decode("utf-8", "replace")
        d = 5000
        return [
            "", "\ufeff", "\x00" * 10 + "binary\x00", noise, "\udce9\ud800 lone surrogates", b"\xff\xfe\xc3(".decode("utf-8", "replace"),
            "[" * d, "{" * d, "(" * d, "`${" * d, "<a>" * d, "${" * d, "$(" * d, "<<EOF\n" * 50, "'" * 3 + '"', "\\",
            "\r\r\r", '{"a":' + "[" * 200000 + "]" * 200000 + "}", "x = " + "[" * 100000 + "]" * 100000 + "\n",
            '{"cells":[],"metadata":' + "[" * 200000 + "]" * 200000 + "}", "<project>" + "<a>" * d + "</a>" * d + "</project>",
            "#!/bin/sh\n" + "if x; then " * d, "\t" * d + "\n" + "-" * d,
        ]

    def test_no_parser_raises(self):
        for text in self.texts():
            ne = usage.NodeEvidence("n")
            for rel in self.NAMES:
                name = rel.rsplit("/", 1)[-1]
                with self.subTest(file=rel, text=text[:20]):
                    usage.collect(ne, TAX, rel, rel, name, "", text, lambda p: False, syntaxes=SYN)
            usage.link_declarations([ne], TAX)
            usage.confirm_pins(ne, TAX)
            usage.observations(ne, TAX)
            for rel in ("x.py", "x.js", "Makefile"):
                loc.classify_lines(text, SYN.get({"x.py": "python", "x.js": "javascript"}.get(rel)))

    def test_parse_failures_are_reported(self):
        """Round 4 #9 (t1 #8) and #6 (t3 #21, #23): unreadable manifests are incomplete checks."""
        for name, text in (("package.json", '{"a":' + "[" * 200000 + "]" * 200000 + "}"),
                           ("pyproject.toml", "[project]\nx = " + "[" * 100000 + "]" * 100000 + "\n"),
                           ("package.json", '{"devDependencies": {"eslint": "9"},}'),
                           ("Cargo.toml", "[dependencies\n")):
            with self.subTest(name=name, text=text[:20]):
                ne = collected({name: text})
                self.assertEqual(ne.incomplete.get("manifests"), 1)
                self.assertEqual(len(ne.unreadable), 1)
                self.assertTrue(M.read_manifest(Path(name), name, text).error)

    def test_bom_is_stripped_everywhere(self):
        """Round 4 #9 (t1 #3, #8): a byte order mark never hides imports or empties a manifest."""
        bom = "\ufeff"
        ne = collected({"package.json": bom + '{"name":"x","devDependencies":{"eslint":"^9","astro":"^4"},"scripts":{"l":"eslint ."}}',
                        "app.py": bom + "import fastapi\n", "requirements.txt": bom + "fastapi\n",
                        "pyproject.toml": bom + '[tool.ruff]\nline-length = 1\n', "web.js": bom + "require('express')\n",
                        "Dockerfile": bom + "FROM nginx:1\n", "Makefile": bom + "a:\n\tastro build\n",
                        "go.mod": bom + "module x\nrequire github.com/gin-gonic/gin v1.9.1\n"})
        self.assertTrue({"eslint", "fastapi", "ruff", "nginx", "astro"} <= set(ne.evidence), sorted(ne.evidence))
        self.assertIn("go:github.com/gin-gonic/gin", ne.unmatched)
        self.assertIn("express", ne.imports["javascript"])
        self.assertEqual(ne.incomplete, {})
        self.assertIn(usage.Loc("app.py", 1, 1, "fastapi", usage.FactKey("import", "python:fastapi")), ne.imports["python"]["fastapi"])


def facts(path: str, text: str) -> dict:
    return {(k.kind, k.key): (at.first, at.token) for k, at in usage.file_facts(path, text, TAX, vendored=False, attrs=None).items()}


class FileFactsTest(unittest.TestCase):
    """D13 (round 5 #1, #2): file_facts is the HEAD scan's own extraction for one file; a fact's
    key ignores section, version and position, so moving or bumping a declaration keeps it."""

    FILES = {
        "package.json": '{\n "dependencies": {"express": "4", "@scope/x": "1"},\n "scripts": {"b": "astro build && tsc"}\n}\n',
        "pyproject.toml": '[project]\ndependencies = [\n  "Fast_API",\n]\n[tool.ruff]\nselect = [\n  "E",\n]\n',
        "requirements-dev.txt": "ruff\npytest==8\n",
        "base.txt": "flask==3\n",
        "app.py": "import os, \\\n    fastapi\nimport polars.io\n",
        "web/a.js": 'const a = require(\n  "express"\n);\nimport b from "react"\n',
        "App.vue": '<template/>\n<script setup lang="ts">\nimport x from "vue"\n</script>\n',
        "Makefile": "BIN=node_modules/.bin\nbuild:\n\t$(BIN)/astro build\n\tmytool x\n",
        "Dockerfile": "FROM node:20\nRUN <<EOF\nnpm ci\nEOF\n",
        "nb.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": ["import fastapi\n"], "metadata": {}}],
                                "metadata": {"kernelspec": {"language": "python"}}}, indent=1),
        "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n",
    }

    def test_same_definition_as_the_head_scan(self):
        """Every location the HEAD scan holds has a fact, and the file's file_facts has it."""
        ne = collected(self.FILES)
        by_path: dict[str, set] = {}
        for at in ne.locations():
            self.assertIsNotNone(at.fact, at)
            by_path.setdefault(at.path, set()).add(at.fact)
        for path, text in self.FILES.items():
            with self.subTest(path=path):
                got = usage.file_facts(path, text, TAX, vendored=False, attrs=None)
                self.assertLessEqual(by_path.get(path, set()), set(got))
                for fact, at in got.items():
                    self.assertEqual((at.path, at.fact), (path, fact))
        self.assertEqual(set(by_path), set(self.FILES) - {"base.txt"})  # nothing includes base.txt at HEAD

    def test_keys(self):
        self.assertEqual(facts("package.json", self.FILES["package.json"]),
                         {("package", "npm:express"): (2, "express"), ("package", "npm:@scope/x"): (2, "@scope/x"),
                          ("command", "astro"): (3, "astro"), ("command", "word:tsc"): (3, "tsc")})
        self.assertIn(("package", "pypi:fast-api"), facts("pyproject.toml", self.FILES["pyproject.toml"]))
        self.assertIn(("config", "ruff"), facts("pyproject.toml", self.FILES["pyproject.toml"]))
        self.assertEqual(set(facts("app.py", self.FILES["app.py"])),
                         {("import", "python:os"), ("import", "python:fastapi"), ("import", "python:polars"),
                          ("import", "python:polars.io")})
        self.assertEqual(facts("base.txt", self.FILES["base.txt"]), {("package", "pypi:flask"): (1, "flask")})
        self.assertEqual(facts("Makefile", self.FILES["Makefile"]),
                         {("command", "astro"): (3, "astro"), ("command", "word:mytool"): (4, "mytool")})
        self.assertEqual(facts("docker-compose.yml", self.FILES["docker-compose.yml"])[("package", "docker:postgres")], (3, "postgres"))
        self.assertIn(("file", "docker"), facts("Dockerfile", self.FILES["Dockerfile"]))
        nb = facts("nb.ipynb", self.FILES["nb.ipynb"])
        self.assertEqual(list(nb), [("import", "python:fastapi")])
        self.assertIn("import fastapi", self.FILES["nb.ipynb"].split("\n")[nb[("import", "python:fastapi")][0] - 1])

    def test_position_section_and_version_free(self):
        """t1 #1, #2, #7b: what an edit does to facts decides attribution."""
        before = '{"dependencies": {"express": "^4.0.0"}}'
        moved = '{\n  "devDependencies": {\n    "express": "^5.1.0"\n  }\n}'
        self.assertEqual(set(facts("package.json", before)), set(facts("package.json", moved)))
        self.assertEqual(set(facts("Makefile", "b:\n\tastro build\n")),
                         set(facts("Makefile", "b:\n\tnode_modules/.bin/astro build --verbose\n")))
        self.assertEqual(set(facts("Makefile", "b:\n\tnpx astro build\n")), {("command", "astro"), ("command", "word:npx")})
        self.assertEqual(set(facts("Makefile", "b:\n\techo astro\n")), {("command", "word:echo")})
        self.assertEqual(set(facts("a.js", 'import x from "react"\n')), set(facts("a.ts", 'import x from "react";\n')))
        self.assertEqual(set(facts("requirements.txt", "Django==4\n")), set(facts("requirements.txt", "django>=5  # web\n")))
        self.assertEqual(facts("a.py", "x = 1\n"), {})
        self.assertEqual(facts("a.py", None), {})

    def test_pure_and_tolerant(self):
        for path in RobustnessTest.NAMES:
            for text in ("", "\ufeff", "[" * 5000, "\x00binary"):
                self.assertEqual(usage.file_facts(path, text, TAX, vendored=False, attrs=None),
                                 usage.file_facts(path, text, TAX, vendored=False, attrs=None))
        self.assertEqual(usage.file_facts("src/package.json", '{"dependencies":{"express":"4"}}', TAX,
                                          vendored=lambda p: False, attrs={"linguist-vendored": "true"}), {})
        self.assertIn(usage.FactKey("import", "python:fastapi"),
                      usage.file_facts("tool", "#!/usr/bin/env python\nimport fastapi\n", TAX, vendored=False, attrs={},
                                       lang="python"))

    def test_vendoring_and_attributes_are_inputs(self):
        """D21 (round 6 #1, #2): a fact's input is (path, content, attributes at that commit);
        regex and attribute vendoring take the HEAD scan's path (is_vendored)."""
        pj = '{"dependencies": {"express": "4"}}'
        rule = lambda p: p.startswith(("vendor/", "third_party/"))  # noqa: E731
        express = usage.FactKey("package", "npm:express")
        self.assertEqual(usage.file_facts("vendor/x/package.json", pj, TAX, vendored=rule, attrs={}), {})
        self.assertIn(express, usage.file_facts("vendor/x/package.json", pj, TAX, vendored=rule,
                                                attrs={"linguist-vendored": "false"}))  # rescued at that commit
        self.assertEqual(usage.file_facts("app/package.json", pj, TAX, vendored=rule, attrs={"linguist-vendored": "set"}), {})
        self.assertIn(express, usage.file_facts("app/package.json", pj, TAX, vendored=rule, attrs={}))
        self.assertEqual(usage.file_facts("app/package.json", pj, TAX, vendored=True, attrs={}), {})
        self.assertIn(express, usage.file_facts("vendor/x/package.json", pj, TAX, vendored=False,
                                                attrs={"linguist-vendored": "true"}))  # the caller's verdict stands
        self.assertIn(usage.FactKey("file", "github-actions"),
                      usage.file_facts(".github/workflows/ci.yml", "on: push\n", TAX, vendored=lambda p: True, attrs={}))
        # same content, other attributes: other facts (nothing is cached by content)
        ts = 'import x from "react"\n'
        self.assertIn(usage.FactKey("import", "javascript:react"), usage.file_facts("a.ts", ts, TAX, vendored=False, attrs={}))
        self.assertNotIn(usage.FactKey("import", "javascript:react"),
                         usage.file_facts("a.ts", ts, TAX, vendored=False, attrs={"linguist-language": "Markdown"}))
        with self.assertRaises(TypeError):
            usage.file_facts("a.py", "import os\n", TAX)  # type: ignore[call-arg]  vendored is never implied


class UnattributedTest(unittest.TestCase):
    """D14: in contributor scope, support Git couldn't attribute is flagged, never deleted and
    never a finding."""

    FILES = {"package.json": '{"dependencies": {"express": "4", "astro": "4", "zod": "3"},\n "scripts": {"b": "astro build"}}\n',
             "a.js": 'require("express")\nrequire("zod")\n', "pyproject.toml": '[tool.ruff]\nline-length = 1\n'}

    def scoped(self, verdict) -> dict[str, tuple[str, str]]:
        ne = collected(self.FILES)
        ne.retain(verdict, lambda at: "shallow_boundary")
        usage.confirm_pins(ne, TAX)
        return {r.technology: (r.use, r.reason) for r in usage.observations(ne, TAX) if r.source == "detected"}

    def test_unattributed_evidence_stays_not_checked(self):
        """1 and 2: nothing attributed: every row stays, not_checked with the reason."""
        rows = self.scoped(lambda at: None)
        self.assertEqual(set(rows), {"express", "astro", "zod", "ruff"})
        for tid, (use, reason) in rows.items():
            self.assertEqual(use, "not_checked", tid)
            self.assertTrue(reason.startswith("Git couldn't attribute (shallow_boundary): "), reason)
        self.assertIn("Git couldn't attribute (shallow_boundary): config: pyproject.toml#tool.ruff", rows["ruff"][1])

    def test_unattributed_import_or_command_does_not_confirm(self):
        """3: the declaration is the selected author's; the import or command line isn't attributable."""
        rows = self.scoped(lambda at: True if at.path == "package.json" and at.fact.kind == "package" else None)
        self.assertEqual(rows["express"], ("not_checked", "Git couldn't attribute (shallow_boundary): import: a.js"))
        self.assertEqual(rows["astro"][0], "not_checked")
        self.assertIn("command: package.json#scripts.b", rows["astro"][1])
        rows = self.scoped(lambda at: True if at.path == "package.json" and at.fact.kind == "package" else
                           (None if at.fact == usage.FactKey("import", "javascript:zod") else False))
        self.assertEqual((rows["zod"][0], rows["express"][0]), ("not_checked", "not_found"))

    def test_false_still_removes_and_true_still_finds(self):
        self.assertEqual(self.scoped(lambda at: False), {})
        rows = self.scoped(lambda at: None if at.path == "a.js" and at.first == 2 else True)
        self.assertEqual(rows["express"][0], "found")
        self.assertEqual(rows["zod"][0], "not_checked")
        rows = self.scoped(lambda at: at.path == "a.js" or None)  # imports mine, declarations unknown
        self.assertEqual(rows["express"][0], "found")


class LexerRecoveryTest(unittest.TestCase):
    """D20 (round 5 #15): a regex literal never spans a line and is never followed by an
    operand; a quote left open ends at the line's end. Then the `/` was a division."""

    def js(self, text: str, lang: str = "javascript") -> list[tuple[str, int]]:
        return sorted({(k, n) for k, n, _ in usage.source_imports(lang, text)[0]})

    def test_probes(self):
        self.assertEqual(self.js('const r = arr.length! / 2; const e = require("express"); const z = 1 / 3;\n', "typescript"),
                         [("express", 1)])  # t12 #112
        self.assertEqual(self.js('const of = 4, x = of / 2; const y = require("express"); const z = 1 / 3;\n'),
                         [("express", 1)])  # t4 #47
        self.assertEqual(self.js('const n = ({ a: 1 }).a; const m = {}\n/ 2; const e = require("express"); const k = 1 / 1;\n',
                                 "typescript"), [("express", 2)])  # t4 #49

    def test_neighbours(self):
        cases = {
            'const t = `${a}` / 2; const e = require("express"); const q = 2 / 1;\n': [("express", 1)],  # t4 #48
            'x = a ? /re/ : b; require("pg")\n': [("pg", 1)],  # a real regex: ":" may follow
            'ok = /require\\("no"\\)/.test(s); require("pg")\n': [("pg", 1)],
            'm = /a/g in o; require("pg")\n': [("pg", 1)],
            'r = /x/ as RegExp; require("pg")\n': [("pg", 1)],
            'a = b\n  / c / d; require("pg")\n': [("pg", 2)],
            "s = 'open\nrequire('pg')\n": [("pg", 2)],  # an unterminated quote ends at the line's end
            's = "a\\\nb"; require("pg")\n': [("pg", 2)],  # a continued string line is one string
            'if (x) /re"/.exec(y); require("pg")\n': [("pg", 1)],  # after if (…): a regex
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.js(text, "typescript"), want)


class ComponentScriptTest(unittest.TestCase):
    """Round 5 #16 (t4 #57, #58): a script in a language we don't read is no conclusion; only
    top-level <script> blocks are a Vue or Svelte component's code."""

    def comp(self, lang: str, text: str) -> tuple[list[str], bool]:
        regions, ok = usage.component_scripts(lang, text)
        return sorted({k for sl, r in regions for k, _, _ in usage.source_imports(sl, r)[0] if "/" not in k}), ok

    def test_probes(self):
        self.assertEqual(self.comp("vue", '<template><div/></template>\n<script lang="coffee">\nexpress = require "express"\n</script>\n'),
                         ([], False))
        vue = ('<template>\n  <code v-pre>&lt;script&gt; require("express") </code>\n  <p title="<script>">x</p>\n</template>\n'
               '<script>\nimport axios from "axios";\n</script>\n')
        self.assertEqual(self.comp("vue", vue), (["axios"], True))

    def test_neighbours(self):
        self.assertEqual(self.comp("vue", '<template>\n<div><script>import a from "no"</script></div>\n</template>\n'
                                          '<script setup>import b from "vue"</script>\n'), (["vue"], True))
        self.assertEqual(self.comp("svelte", '<svelte:head><script>import x from "no"</script></svelte:head>\n'
                                             '<ul><li>a<li>b</ul>\n<script>import y from "d3"</script>\n'), (["d3"], True))
        self.assertEqual(self.comp("astro", '---\nimport a from "axios"\n---\n<div><script>import t from "three"</script></div>\n'),
                         (["axios", "three"], True))  # Astro bundles a <script> anywhere in the page
        self.assertEqual(self.comp("vue", '<script type="text/x-template" id="t"><p>import a from "no"</p></script>\n'
                                          '<script>import v from "vue"</script>\n'), (["vue"], True))
        self.assertEqual(self.comp("vue", '<script type="text/coffeescript">x = require "vue"</script>\n'), ([], False))
        self.assertEqual(self.comp("svelte", '<style>\n  .a::after { content: "<script>" }\n</style>\n<script>import "d3"</script>'),
                         (["d3"], True))
        self.assertEqual(self.comp("vue", '<template><p title="x>'), ([], False))  # a tag left open


class PythonDynamicImportTest(unittest.TestCase):
    """Round 5 #17 (t12 #113, t3 #37): a lone CR ends a line for Python; literal __import__ and
    importlib.import_module calls are imports."""

    def py(self, text: str):
        found, complete = usage.source_imports("python", text, SYN.get("python"))
        return sorted({(k, n) for k, n, _ in found if "." not in k}), complete

    def test_probes(self):
        self.assertEqual(self.py("# header\rimport fastapi\rprint(fastapi)\n"), ([("fastapi", 1)], True))
        text = ('import importlib\nfrom typing import TYPE_CHECKING\nfa = __import__("fastapi")\n'
                'hx = importlib.import_module("httpx")\ntry:\n    import ujson as json\nexcept ImportError:\n'
                '    import json\nif TYPE_CHECKING:\n    import orjson\n')
        got = {k for k, _ in self.py(text)[0]}
        self.assertTrue({"fastapi", "httpx", "ujson", "orjson"} <= got, got)

    def test_neighbours(self):
        self.assertEqual(self.py('m = __import__(name)\nn = importlib.import_module(".sub", "pkg")\n'), ([], True))
        self.assertEqual(self.py('from importlib import import_module\nx = import_module(\n    "polars"\n)\n'),
                         ([("importlib", 1), ("polars", 3)], True))
        self.assertEqual(self.py("import a\r\nimport b\rimport c\nimport d\n"), ([("a", 1), ("b", 2), ("c", 2), ("d", 3)], True))
        self.assertEqual(self.py('print "x"\rimport flask\r'), ([("flask", 1)], True))  # the fallback maps lines too
        self.assertEqual(self.py('s = "__import__(\'fastapi\')"\n'), ([], True))


class DockerArgTest(unittest.TestCase):
    """Round 5 #19 (t12 #115): ARG defaults substitute in FROM."""

    def test_probe(self):
        text = 'ARG BASE=postgres:16\nFROM ${BASE}\nRUN <<EOF2\n#!/usr/bin/env python3\nprint("astro build")\nEOF2\n'
        self.assertEqual(pins("Dockerfile", text), {"postgres": [(1, "postgres"), (2, None)]})
        ne = collected({"Dockerfile": text, "package.json": '{"devDependencies": {"astro": "4"}}'})
        self.assertIn("postgresql", ne.evidence)
        self.assertNotIn("command", {k for k, _ in ne.evidence.get("astro", {})})  # the heredoc is python

    def test_neighbours(self):
        self.assertEqual(pins("Dockerfile", "ARG IMG\nFROM $IMG\n"), {})
        self.assertEqual(pins("Dockerfile", 'ARG REG=ghcr.io/org\nARG TAG="1.2"\nFROM ${REG}/img:${TAG} AS b\nFROM b\n'),
                         {"org/img": [(1, None), (2, None), (3, None)]})
        self.assertEqual(pins("Dockerfile", "FROM node:20\nARG LATE=redis\nFROM $LATE\n"), {"node": [(1, "node")]})
        self.assertEqual(pins("Dockerfile", "ARG A=nginx:1 B=redis:7\nFROM $B\n"), {"redis": [(1, "redis"), (2, None)]})


class CommandConfirmsTest(unittest.TestCase):
    """D18 (round 5 #11, t12 #110): a command confirms a technology the repository detects
    otherwise; it never detects one alone. `cap` is no longer Capacitor's alias."""

    def techs(self, files: dict[str, str]) -> dict[str, str]:
        ne = collected(files)
        return {r.technology: r.use for r in usage.observations(ne, TAX) if r.source == "detected"}

    def test_probe(self):
        got = self.techs({"Gemfile": "source 'https://rubygems.org'\ngem 'capistrano'\n",
                          "deploy.sh": "#!/bin/sh\nbundle install\ncap production deploy\n"})
        self.assertNotIn("capacitorjs", got)
        self.assertNotIn("cap", TAX.by_command)

    def test_neighbours(self):
        self.assertNotIn("astro", self.techs({"Makefile": "b:\n\tastro build\n"}))  # a command alone
        self.assertEqual(self.techs({"astro.config.ts": "export default {}\n", "Makefile": "b:\n\tastro build\n"})["astro"],
                         "found")  # detected by its config file, the command confirms
        ne = collected({"astro.config.ts": "export default {}\n", "Makefile": "b:\n\tastro build\n"})
        self.assertIn(("command", "Makefile#b"), ne.evidence["astro"])
        got = self.techs({"package.json": '{"devDependencies": {"@capacitor/cli": "6"}, "scripts": {"s": "cap sync"}}'})
        self.assertEqual(got["capacitorjs"], "not_found")  # cap names no technology any more
        self.assertEqual(self.techs({"web/App.svelte": "<p/>\n", "Makefile": "x:\n\tsvelte-kit sync\n"}).get("sveltejs"), "found")


class ComponentFileTest(unittest.TestCase):
    """Round 5 #14 (t3 #33, #34; t4 #59): component files are use signals for their framework,
    and every astro.config extension is Astro's."""

    def techs(self, files):
        ne = collected(files)
        return {r.technology: (r.use, sorted(e.ref for e in r.evidence)) for r in usage.observations(ne, TAX) if r.source == "detected"}

    def test_probes(self):
        got = self.techs({"package.json": '{"dependencies":{"svelte":"^4","express":"^4","d3":"^7"}}',
                          "App.svelte": '<script context="module" lang="ts">\n  import * as d3 from "d3";\n</script>\n'
                                        '{#if x > 1}\n  <p>import express from "express"</p>\n{/if}\n'})
        self.assertEqual((got["sveltejs"][0], got["d3js"][0], got["express"][0]), ("found", "found", "not_found"))
        self.assertIn("App.svelte", got["sveltejs"][1])
        got = self.techs({"package.json": '{"dependencies":{"vue":"^3","pinia":"^2","express":"^4"}}',
                          "Comp.vue": '<template>\n  <div>require("express")</div>\n</template>\n<script setup lang="ts">\n'
                                      "import { defineStore } from 'pinia'\n</script>\n"})
        self.assertEqual((got["vue"][0], got["express"][0]), ("found", "not_found"))
        got = self.techs({"package.json": '{"dependencies":{"express":"^4","axios":"^1","astro":"^4","three":"^0"}}',
                          "P.astro": '---\nimport axios from "axios";\n---\n<pre>import express from "express"</pre>\n'
                                     '<script>\n  import * as THREE from "three";\n</script>\n'})
        self.assertEqual({t: u for t, (u, _) in got.items()},
                         {"express": "not_found", "astro": "found", "threejs": "found"})  # axios: a hidden utility

    def test_neighbours(self):
        for name in ("astro.config.mjs", "astro.config.js", "astro.config.cjs", "astro.config.ts", "astro.config.mts"):
            self.assertIn("astro", self.techs({name: "export default {}\n"}), name)
        self.assertEqual(self.techs({"src/App.vue": "<template/>\n"})["vue"][0], "found")
        ne = usage.NodeEvidence("n")
        usage.collect(ne, TAX, "vendor/x/A.vue", "vendor/x/A.vue", "A.vue", "x", "<template/>", lambda p: False,
                      lambda p: p.startswith("vendor/"), syntaxes=SYN)
        self.assertEqual(ne.evidence, {})  # a vendored component is not the project's
        self.assertNotIn("astro", self.techs({"docs/astro.config.md": "x\n"}))


class RefVectorTest(unittest.TestCase):
    """D29 (round 6 #16): tests/ref_vectors.json, the cases creche's validator shares."""

    VECTORS = json.loads((ROOT / "tests" / "ref_vectors.json").read_text(encoding="utf-8"))["vectors"]

    def test_vectors(self):
        self.assertGreater(len([v for v in self.VECTORS if v["kind"] != "inferred"]), 100)
        for v in self.VECTORS:
            with self.subTest(ref=ascii(v["ref"]), kind=v["kind"]):
                self.assertEqual(not unsafe_evidence(v["kind"], v["ref"]), v["ok"])
                if v["kind"] != "inferred":
                    self.assertEqual(RefTest.creche_rejects(v["ref"]), not v["ok"])

    def test_make_ref_repairs_every_rejected_vector(self):
        for v in self.VECTORS:
            if v["kind"] == "inferred":
                continue
            path, _, anchor = v["ref"].partition("#")
            for anonymise in (False, True):
                ref = make_ref(path, anchor or None, anonymise=anonymise, numbering={})
                self.assertFalse(unsafe_ref(ref), (ascii(v["ref"]), ascii(ref)))

    def test_probes_schemes_and_separators(self):
        """The fuzz probes: schemes and line separators in paths become neutral names."""
        self.assertEqual(make_ref("javascript:alert(1)"), "file")
        self.assertEqual(make_ref("http://example.invalid/x.js"), "x.js")
        self.assertEqual(make_ref("a:b.py"), "file.py")
        self.assertEqual(make_ref("a\u2028b.py", "x\u2029"), "a\ufffdb.py#x\ufffd")
        self.assertEqual(make_ref("a\x85.py"), "a\ufffd.py")
        self.assertEqual(make_ref("src/a.py", "http:x"), "src/a.py#http:x")  # an anchor is no scheme

    def test_inferred_refs_name_technologies(self):
        self.assertFalse([t for t in TAX.techs if unsafe_evidence("inferred", f"built_on:{t}")])
        self.assertTrue(unsafe_evidence("inferred", "built_on:a/b"))
        self.assertFalse(unsafe_ref("built_on:nextjs"))  # "_" can't be in a scheme; the kind still decides
        self.assertTrue(unsafe_evidence("package", "builton:nextjs"))


def scoped_rows(files: dict[str, str], verdict) -> tuple[usage.NodeEvidence, dict[str, usage.Row]]:
    """collect + link_declarations, contributor scope by `verdict`, then the scan's later steps."""
    ne = collected(files)
    ne.retain(verdict, lambda at: "time_budget")
    usage.confirm_pins(ne, TAX)  # what scan.py still calls after retain: now a no-op
    return ne, {r.technology: r for r in usage.observations(ne, TAX)}


class FlaggedNotDroppedTest(unittest.TestCase):
    """D26 (round 6 #7, #8, #9): pins, frozen pins, unconfirmed pins and unmatched dependencies
    nobody can be credited with stay flagged; pins are decided on the repository's unfiltered
    imports; a row with only unattributed support infers nothing (built_on)."""

    FRZ = {"requirements.txt": "django==4.2.1\nfastapi==0.110.0\nanyio==4.0.0\nflask==3.0.0\n", "app.py": "import fastapi\nimport django\n",
           "package.json": '{"name":"x","dependencies":{"react":"^18"},"scripts":{"b":"astro build"}}\n',
           "a.js": 'import React from "react";\n'}

    def test_probe_budget_zero(self):
        """t4 #20, #24: nothing attributable (a walk budget of 0)."""
        ne, rows = scoped_rows(self.FRZ, lambda at: None)
        for tid in ("django", "fastapi", "react"):
            self.assertEqual(rows[tid].use, "not_checked", tid)
            self.assertIn("Git couldn't attribute (time_budget)", rows[tid].reason)
        self.assertEqual([p["package"] for p in ne.unconfirmed_pins], ["pypi:flask"])  # a pin nothing imports
        self.assertEqual(ne.unconfirmed_pins[0]["unattributed"], "time_budget")
        self.assertFalse([r for r in rows.values() if r.source == "built_on"])  # no starlette from a flag

    def test_probe_unmatched(self):
        """t13 #77."""
        ne, _ = scoped_rows({"requirements.txt": "some-unknown-pkg-xyz\nanother-unknown-abc\n", "a.py": "x=1\n"},
                            lambda at: None)
        self.assertEqual(ne.unattributed_unmatched(),
                         {"pypi:another-unknown-abc": "time_budget", "pypi:some-unknown-pkg-xyz": "time_budget"})
        ne, _ = scoped_rows({"requirements.txt": "some-unknown-pkg-xyz\n"}, lambda at: False)
        self.assertEqual(ne.unmatched, {})  # another author's: removed, as before

    def test_probe_pins_confirmed_before_the_author_filter(self):
        """t4 #21: A wrote the frozen pins, B the imports; A's pins are declarations, B's use isn't A's."""
        files = {"requirements.txt": "django==4.2.1\nfastapi==0.110.0\n", "app.py": "import fastapi\nimport django\n"}
        ne, rows = scoped_rows(files, lambda at: at.path == "requirements.txt")
        self.assertEqual({t: rows[t].use for t in ("django", "fastapi")}, {"django": "not_found", "fastapi": "not_found"})
        self.assertEqual(ne.unconfirmed_pins, [])
        loose = {"requirements.txt": "django>=4.2\nfastapi\n", "app.py": files["app.py"]}  # frz3: the same answer
        _, rows = scoped_rows(loose, lambda at: at.path == "requirements.txt")
        self.assertEqual({t: rows[t].use for t in ("django", "fastapi")}, {"django": "not_found", "fastapi": "not_found"})

    def test_neighbours(self):
        # B wrote everything: nothing of it is A's, nothing is flagged
        ne, rows = scoped_rows(self.FRZ, lambda at: False)
        self.assertEqual((rows, ne.unconfirmed_pins, ne.unattributed), ({}, [], {}))
        # mixed: pins A's, imports unattributable: declared by A, use not_checked, built_on from A's row
        ne, rows = scoped_rows(self.FRZ, lambda at: True if at.path == "requirements.txt" else None)
        self.assertEqual(rows["fastapi"].use, "not_checked")
        self.assertIn("starlette", {r.technology for r in rows.values() if r.source == "built_on"})
        # a pin import-confirmed only in another node of the repository stays unconfirmed in its own
        a, b = usage.NodeEvidence("a"), usage.NodeEvidence("b")
        usage.collect(a, TAX, "a/requirements.txt", "requirements.txt", "requirements.txt", "a", "django==4.2.1\nflask==3.0\n",
                      lambda p: False, syntaxes=SYN)
        usage.collect(b, TAX, "b/app.py", "app.py", "app.py", "b", "import django\n", lambda p: False, syntaxes=SYN)
        usage.link_declarations([a, b], TAX)
        self.assertEqual(sorted(p["package"] for p in a.unconfirmed_pins), ["pypi:django", "pypi:flask"])
        usage.confirm_pins(a, TAX)  # idempotent
        self.assertEqual(len(a.unconfirmed_pins), 2)


class CommandsConfirmAnyDetectedTest(unittest.TestCase):
    """D27 (round 6 #10): a command confirms any technology the repository detects, by its
    aliases, its id or a declared package's bin name; still never detects one alone."""

    def test_probes(self):
        """t10 #60 (config-detected ruff) and #61 (file-detected pytest), the command by A."""
        files = {"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\nline-length = 100\n', "Makefile": "lint:\n\truff check .\n"}
        _, rows = scoped_rows(files, lambda at: at.path == "Makefile")
        self.assertEqual((rows["ruff"].use, [e.ref for e in rows["ruff"].evidence]), ("found", ["Makefile#lint"]))
        files = {"conftest.py": "import os\n", "test_x.py": "def test_x():\n    assert True\n", "Makefile": "test:\n\tpytest -q\n"}
        _, rows = scoped_rows(files, lambda at: at.path == "Makefile")
        self.assertEqual(rows["pytest"].use, "found")

    def test_neighbours(self):
        self.assertNotIn("ruff", scoped_rows({"Makefile": "lint:\n\truff check .\n"}, lambda at: True)[1])  # alone
        _, rows = scoped_rows({"package.json": '{"dependencies": {"next": "14"}}', "Makefile": "f:\n\tnext build\n"},
                              lambda at: True)
        self.assertIn(("command", "Makefile#f"), {(e.kind, e.ref) for e in rows["nextjs"].evidence})  # the bin name
        _, rows = scoped_rows({"package.json": '{"devDependencies": {"@nestjs/cli": "10"}, "scripts": {"x": "cli build"}}'},
                              lambda at: True)
        self.assertNotIn("command", {e.kind for e in rows["nestjs"].evidence})  # a scoped package's tail names nothing
        self.assertEqual(usage.command_fact("ruff", TAX), usage.FactKey("command", "ruff"))  # D13 key: the id


class ScriptSourcesRound6Test(unittest.TestCase):
    """Round 6 #19 (t10 #62, t14, t15): more places commands are written, and Tauri's config."""

    def cmds(self, rel: str, text: str) -> list[str]:
        src = shell.script_source(rel, rel.rsplit("/", 1)[-1], text)
        self.assertIsNotNone(src, rel)
        return [c for s in src.extract(text) for c, _ in s.commands()]

    def test_probes(self):
        self.assertIn("astro", self.cmds("Taskfile.yml", 'version: "3"\ntasks:\n  b:\n    cmds:\n      - astro build\n'))
        self.assertIn("astro", self.cmds(".pre-commit-config.yaml", "repos:\n- repo: local\n  hooks:\n  - id: a\n    name: a\n"
                                                                    "    entry: astro check\n    language: system\n"))
        for line in ("corepack pnpm astro build", "yarn run astro build", "bun run astro build"):
            self.assertIn("astro", shell.commands_in(line), line)
        self.assertIn("astro", self.cmds(".github/workflows/ci.yml", "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n"
                                                                     "      - {name: build, run: astro build}\n"))
        ne = collected({"src-tauri/tauri.conf.json": '{"productName":"x"}', "package.json": '{"scripts":{"tauri":"tauri dev"}}'})
        self.assertEqual({k for k, _ in ne.evidence.get("tauri", {})}, {"file", "command"})
        rows = {(r.technology, r.ecosystem): r.use for r in usage.observations(ne, TAX)}
        self.assertEqual(rows.get(("tauri", "javascript")), "found")  # placed by the npm script (t10 #62)
        row = next(r for r in usage.observations(ne, TAX) if r.technology == "tauri")
        self.assertEqual(sorted(e.ref for e in row.evidence), ["package.json#scripts.tauri", "src-tauri/tauri.conf.json"])
        self.assertEqual(ne.unplaced, [])
        ne = collected({"src-tauri/tauri.conf.json": '{"productName":"x"}'})
        usage.observations(ne, TAX)
        self.assertEqual([u["technology"] for u in ne.unplaced], ["tauri"])  # alone: left for review

    def test_neighbours(self):
        task = ('version: "3"\ntasks:\n  b:\n    cmds:\n      - cmd: vite build\n      - task: other\n      - defer: tsc\n'
                '  c:\n    cmd: vitest run\n')
        self.assertEqual(self.cmds("Taskfile.yaml", task), ["vite", "vitest"])
        self.assertEqual(self.cmds(".github/workflows/ci.yml", "jobs:\n  b:\n    steps:\n      - {name: 'x, y', run: \"tsc -b\"}\n"
                                                               "      - with: {run: no}\n"), ["tsc"])
        self.assertEqual(self.cmds(".pre-commit-config.yaml", "repos:\n- repo: https://example.invalid/r\n  hooks:\n  - id: ruff\n"),
                         ["ruff"])
        self.assertEqual(shell.commands_in("corepack enable"), ["corepack", "enable"][1:] or ["enable"])
        for name in ("tauri.conf.json5", "Tauri.toml"):
            self.assertIn("tauri", collected({f"src-tauri/{name}": "x"}).evidence, name)


class FactTechnologiesTest(unittest.TestCase):
    """usage.fact_technologies: the technologies a fact supports, keys kept opaque (round 6)."""

    def test_every_kind(self):
        ft = lambda kind, key: set(usage.fact_technologies(usage.FactKey(kind, key), TAX))  # noqa: E731
        self.assertEqual(ft("package", "npm:express"), {"express"})
        self.assertEqual(ft("package", "docker:postgres"), {"postgresql"})
        self.assertIn("fastapi", ft("import", "python:fastapi"))
        self.assertIn("react", ft("import", "javascript:react"))
        self.assertEqual(ft("command", "astro"), {"astro"})
        self.assertIn("nextjs", ft("command", "word:next"))  # the bin name of a package
        self.assertEqual(ft("command", "word:echo"), set())
        self.assertEqual(ft("config", "ruff"), {"ruff"})
        self.assertEqual(ft("file", "docker"), {"docker"})
        self.assertEqual(ft("file", "no-such-tech"), set())

    def test_every_head_fact_names_its_evidence(self):
        """Each Loc's fact supports the technology it is evidence for (or is a link the
        repository's declarations make: an unclaimed command word, a guessed PyPI module)."""
        ne = collected(FileFactsTest.FILES)
        for tid, items in ne.evidence.items():
            for ev in items.values():
                for at in ev.locs:
                    linked = at.fact.key.startswith(("word:", "python:"))  # tied by a declaration elsewhere
                    if not linked:
                        self.assertIn(tid, usage.fact_technologies(at.fact, TAX), (tid, at))


# ----------------------------------------------------------------------------- round 7 (E): rows 9 and 10

def dyn(text: str) -> set[str]:
    """Root modules a Python file's imports give (static and dynamic)."""
    return {k for k, _, _ in usage.source_imports("python", text, SYN.get("python"))[0] if "." not in k}


def node_rows(files: dict[str, str], local: "usage.LocalModules | None" = None,
              vendored=None) -> tuple[usage.NodeEvidence, dict[str, usage.Row]]:
    """collect (with the repository's LocalModules, as scan.py passes it) + link_declarations + rows."""
    ne = usage.NodeEvidence("n")
    for rel, text in files.items():
        name = rel.rsplit("/", 1)[-1]
        parent = rel.rsplit("/", 2)[-2] if "/" in rel else ""
        usage.collect(ne, TAX, rel, rel, name, parent, text, lambda p: False, vendored=vendored, syntaxes=SYN, local=local)
    usage.link_declarations([ne], TAX)
    return ne, {r.technology: r for r in usage.observations(ne, TAX)}


def local_of(files: dict[str, str], vendored=None, roots=()) -> usage.LocalModules:
    return usage.LocalModules.build(files, files.get, vendored=vendored, roots=roots)


def local_rows(files: dict[str, str], vendored=None, roots=()) -> tuple[usage.NodeEvidence, dict[str, usage.Row]]:
    return node_rows(files, local_of(files, vendored, roots), vendored)


class BindingTest(unittest.TestCase):
    """D36 (round 7 #9): a dynamic import counts only when its callee is bound, in its scope, to
    the real importlib.import_module or the builtin __import__, with a string-literal name."""

    def test_reviewer_case(self):
        """A local import_module that uppercases a string earns nothing; the aliased real one does."""
        fake = 'def import_module(name):\n    return name.upper()\n\n\nprint(import_module("fastapi"))\n'
        _, rows = node_rows({"requirements.txt": "fastapi\n", "app.py": fake})
        self.assertEqual(rows["fastapi"].use, "not_found")
        _, rows = node_rows({"app.py": fake})
        self.assertNotIn("fastapi", rows)
        self.assertNotIn("starlette", rows)
        real = 'from importlib import import_module as load\n\napp = load("fastapi")\n'
        _, rows = node_rows({"requirements.txt": "fastapi\n", "app.py": real})
        self.assertEqual(rows["fastapi"].use, "found")
        self.assertEqual(rows["fastapi"].reason, "import: app.py")

    def test_real_bindings(self):
        for text in ('import importlib as il\nil.import_module("fastapi")\n',
                     'import importlib\nimportlib.import_module("fastapi")\n',
                     'import importlib.util\nimportlib.import_module(name="fastapi")\n',  # `import a.b` binds a
                     'import importlib\nimportlib.__import__("fastapi")\n',
                     'import builtins\nbuiltins.__import__("fastapi")\n',
                     'from importlib import __import__ as imp\nimp("fastapi")\n',
                     'from importlib import *\nimport_module("fastapi")\n',
                     'import importlib\nload = importlib.import_module\nload("fastapi")\n',  # a plain alias
                     'from importlib import import_module\ndef f():\n    return import_module("fastapi")\n',
                     'from importlib import import_module\nclass C:\n    def m(self):\n        return import_module("fastapi")\n',
                     'def f():\n    from importlib import import_module as im\n    return im("fastapi")\n',
                     '__import__("fastapi")\n',
                     'mods = [__import__(n) for n in ["x"]] + [__import__("fastapi")]\n',
                     'from importlib import import_module\ndef outer():\n    def inner():\n        return import_module("fastapi")\n'):
            with self.subTest(text=text):
                self.assertIn("fastapi", dyn(text))

    def test_shadowed_or_unresolved_callees(self):
        for text in (
                'from importlib import import_module\ndef f(import_module):\n    import_module("fastapi")\n',  # parameter
                'from importlib import import_module as load\ndef g():\n    global load\n    load = str.upper\nload("fastapi")\n',
                'def outer():\n    from importlib import import_module as m\n    def inner():\n        nonlocal m\n        m = str.upper\n'
                '    return m("fastapi")\n',
                'import importlib.util as u\nu.import_module("fastapi")\n',  # u is importlib.util
                'import_module("fastapi")\n',  # bound to nothing
                'from mylib import import_module\nimport_module("fastapi")\n',
                'from importlib import import_module\nfrom helpers import *\nimport_module("fastapi")\n',  # a star import may rebind it
                'from . import importlib\nimportlib.import_module("fastapi")\n',  # the project's own module
                '__import__ = print\n__import__("fastapi")\n',
                'def f():\n    __import__("fastapi")\n    del __import__\n',  # del makes it local
                'x = (lambda __import__: __import__("fastapi"))(print)\n',  # a lambda parameter
                'x = [__import__("fastapi") for __import__ in (print,)]\n',  # a comprehension variable
                'from importlib import import_module as load\nif (load := str.upper):\n    load("fastapi")\n',  # walrus
                'from importlib import import_module as load\n[load := str.upper for _ in ()]\nload("fastapi")\n',  # walrus binds outside
                'from importlib import import_module\nclass C:\n    import_module = str.upper\n    import_module("fastapi")\n',
                'import importlib\nfor importlib in ():\n    pass\nimportlib.import_module("fastapi")\n',
                'import importlib\nwith open("f") as importlib:\n    importlib.import_module("fastapi")\n',
                'import importlib\ntry:\n    pass\nexcept Exception as importlib:\n    pass\nimportlib.import_module("fastapi")\n',
                'import importlib\nimportlib, x = None, 1\nimportlib.import_module("fastapi")\n',
                'import importlib\nclass importlib:\n    pass\nimportlib.import_module("fastapi")\n',
                'a = b\nb = a\na("fastapi")\n',  # a binding cycle
                'import importlib\ngetattr(importlib, "import_module")("fastapi")\n',
                'import importlib\nimportlib.reload("fastapi")\n',
                'from importlib import import_module\nimport_module(NAME)\n',
                'from importlib import import_module\nimport_module("." + "fastapi")\n',
                'from importlib import import_module\nimport_module(".fastapi", "pkg")\n',
                '__import__("fastapi", globals(), locals(), [], 1)\n',  # a relative __import__
                '__import__("fastapi", level=lvl)\n',
                'match cmd:\n    case [__import__]:\n        __import__("fastapi")\n'):
            with self.subTest(text=text):
                self.assertNotIn("fastapi", dyn(text))

    def test_dotted_name_and_position(self):
        """__import__("a.b") gives a (and a.b, as `import a.b` does), on the literal's line."""
        found = usage.source_imports("python", 'x = __import__(\n    "fastapi.routing")\n', SYN.get("python"))[0]
        self.assertEqual(sorted(found), [("fastapi", 2, "fastapi.routing"), ("fastapi.routing", 2, "fastapi.routing")])

    def test_relative_imports_stay_local(self):
        self.assertEqual(dyn("from . import fastapi\nfrom .fastapi import app\nfrom ..django import x\n"), set())

    def test_no_binding_pass_without_a_candidate(self):
        """Files that never mention importlib or __import__ skip the scope pass: same result."""
        deep = "x = " + "(" * 90 + "1" + ")" * 90 + "\nimport flask\n"
        self.assertEqual(dyn(deep), {"flask"})


class LocalModulesPythonTest(unittest.TestCase):
    """D37 (round 7 #10), Python: an import that resolves inside the project is not third-party evidence."""

    def test_reviewer_case(self):
        """A project with its own fastapi.py, and a script calling its profile(), earns no FastAPI or Starlette."""
        files = {"fastapi.py": "def profile():\n    return 1\n", "run.py": "import fastapi\n\nfastapi.profile()\n"}
        ne, rows = local_rows(files)
        self.assertNotIn("fastapi", rows)
        self.assertNotIn("starlette", rows)
        self.assertNotIn("fastapi", ne.imports.get("python", {}))
        _, rows = node_rows(files)  # without repository context it would be FastAPI
        self.assertIn("fastapi", rows)

    def test_local_package_shadows_a_declared_dependency(self):
        files = {"requirements.txt": "fastapi\n", "fastapi/__init__.py": "", "app.py": "from fastapi import profile\n"}
        _, rows = local_rows(files)
        self.assertEqual(rows["fastapi"].use, "not_found")  # the declaration still counts
        self.assertEqual({e.kind for e in rows["fastapi"].evidence}, {"package"})

    def test_namespace_package(self):
        """A namespace folder counts only for what it holds: an installed regular package wins the bare name."""
        lm = local_of({"company/billing.py": "", "fastapi/notes.py": "", "company/sub/x.py": ""})
        self.assertTrue(lm.python("app.py", "company.billing"))
        self.assertTrue(lm.python("app.py", "company", ("billing",)))  # from company import billing
        self.assertTrue(lm.python("app.py", "company.sub.x"))
        self.assertFalse(lm.python("app.py", "company"))
        self.assertFalse(lm.python("app.py", "fastapi"))
        self.assertFalse(lm.python("app.py", "fastapi", ("FastAPI",)))
        _, rows = local_rows({"fastapi/notes.py": "x = 1\n", "app.py": "import fastapi\n"})
        self.assertEqual(rows["fastapi"].use, "found")

    def test_src_layout_and_projects(self):
        """D48: a project's src/ is its own; a sibling project's is not, whatever the selection."""
        files = {"svc/pyproject.toml": "[project]\nname = 'svc'\n", "svc/src/flask/__init__.py": "",
                 "svc/tests/test_app.py": "import flask\n", "other/app.py": "import flask\n"}
        for roots in ((), ["svc", "other"], ["other"]):
            lm = local_of(files, roots=roots)
            self.assertTrue(lm.python("svc/tests/test_app.py", "flask"))  # the project's src/
            self.assertFalse(lm.python("other/app.py", "flask"))  # another project's src/
        lm = local_of({"svc/src/flask/__init__.py": "", "svc/a.py": "", "src/django/__init__.py": ""}, roots=["svc"])
        self.assertFalse(lm.python("svc/a.py", "flask"))  # no manifest: the repository is the project
        self.assertTrue(lm.python("svc/a.py", "django"))  # and its src/ is a base

    def test_package_listings(self):
        cases = [
            ("pyproject.toml", "[tool.setuptools.packages.find]\nwhere = ['lib']\n", "lib/django/__init__.py"),
            ("pyproject.toml", "[tool.setuptools]\npackage-dir = {'' = 'code'}\npackages = ['django']\n", "code/django/__init__.py"),
            ("pyproject.toml", "[tool.setuptools]\npackages = ['django']\n", None),  # a listed name, wherever it is
            ("pyproject.toml", "[tool.poetry]\npackages = [{include = 'django', from = 'pkgs'}]\n", None),
            ("pyproject.toml", "[tool.hatch.build.targets.wheel]\npackages = ['source/django']\n", None),
            ("setup.cfg", "[options]\npackage_dir =\n    =lib\npackages = find:\n[options.packages.find]\nwhere = lib\n",
             "lib/django/__init__.py"),
            ("setup.cfg", "[options]\npackages =\n    django\n    django.sub\n", None),
            ("setup.py", "from setuptools import setup, find_packages\nsetup(packages=find_packages(where='lib'))\n",
             "lib/django/__init__.py"),
            ("setup.py", "import setuptools\nsetuptools.setup(name='x', py_modules=['django'])\n", None),
        ]
        for manifest, text, module in cases:
            with self.subTest(manifest=manifest, text=text):
                files = {f"proj/{manifest}": text, "proj/tools/run.py": "import django\n"}
                if module:
                    files[f"proj/{module}"] = ""
                lm = local_of(files)
                self.assertTrue(lm.python("proj/tools/run.py", "django"))
                self.assertFalse(lm.python("tools/run.py", "django"))  # outside the listing project (D48)
        self.assertFalse(local_of({"proj/setup.py": "setup(packages=find_packages(where='lib'))\n"}).python("a.py", "django"))
        self.assertFalse(local_of({"proj/setup.py": "this is not python(\n"}).python("a.py", "django"))

    def test_importing_files_folder(self):
        files = {"scripts/fastapi.py": "", "scripts/run.py": "import fastapi\n", "web/main.py": "import fastapi\n"}
        ne, _ = local_rows(files)
        self.assertEqual({at.path for at in ne.imports["python"]["fastapi"]}, {"web/main.py"})
        # Inside a regular package the folder isn't on sys.path: proj/celery.py's `from celery
        # import Celery` (and a sibling's) is the installed library, the Django + Celery layout.
        lm = local_of({"proj/__init__.py": "", "proj/celery.py": "", "proj/tasks.py": ""})
        self.assertFalse(lm.python("proj/celery.py", "celery"))
        self.assertFalse(lm.python("proj/tasks.py", "celery"))
        self.assertTrue(lm.python("proj/tasks.py", "proj.celery"))

    def test_vendored_copy_is_excluded_by_vendoring_not_locality(self):
        vendored = lambda p: p.startswith("vendor/")  # noqa: E731
        files = {"vendor/fastapi/__init__.py": "import starlette\n", "app.py": "import fastapi\n"}
        lm = local_of(files, vendored)
        self.assertFalse(lm.python("app.py", "fastapi"))
        ne, rows = local_rows(files, vendored)
        self.assertIn("fastapi", rows)
        self.assertNotIn("starlette", ne.imports["python"])  # the vendored copy gives no evidence at all

    def test_masked_fallback_and_notebooks(self):
        files = {"fastapi.py": "", "old.py": 'print "py2"\nimport fastapi\n',
                 "nb.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": ["import fastapi\n"], "metadata": {}}],
                                         "metadata": {"kernelspec": {"language": "python"}}})}
        ne, rows = local_rows(files)
        self.assertNotIn("fastapi", rows)

    def test_monorepo_workspace(self):
        files = {"libs/shared/pyproject.toml": "[tool.poetry]\nname='shared'\npackages=[{include='flask', from='src'}]\n",
                 "libs/shared/src/flask/__init__.py": "", "apps/api/main.py": "import flask\nimport django\n",
                 "apps/api/requirements.txt": "django\n-e ../../libs/shared\n"}
        ne, rows = local_rows(files, roots=["libs/shared", "apps/api"])
        self.assertNotIn("flask", rows)
        self.assertEqual(rows["django"].use, "found")


class LocalModulesJsTest(unittest.TestCase):
    """D37, JavaScript and TypeScript: workspace package names, tsconfig/jsconfig paths (extends
    followed within the repository) and baseUrl, and package `imports` (#x)."""

    def test_workspace_names(self):
        files = {"package.json": '{"name": "root", "workspaces": ["packages/*"], "dependencies": {"react": "18"}}',
                 "packages/ui/package.json": '{"name": "@acme/ui"}', "packages/react/package.json": '{"name": "react"}',
                 "apps/web/a.ts": 'import x from "@acme/ui/button";\nimport r from "react";\nimport v from "vue";\n'}
        ne, rows = local_rows(files)
        self.assertEqual(set(ne.imports["javascript"]), {"vue"})  # a workspace package named react shadows npm's
        self.assertEqual(rows["react"].use, "not_found")

    def test_tsconfig_alias_colliding_with_an_npm_name(self):
        files = {"package.json": '{"dependencies": {"react": "18", "vue": "3"}}',
                 "tsconfig.json": '{\n  // the shim\n  "compilerOptions": {"paths": {"react": ["./src/shim/react.ts"], "@/*": ["./src/*"],},},\n}\n',
                 "src/a.ts": 'import r from "react";\nimport b from "@/b";\nimport v from "@vue/runtime-core";\n',
                 "src/shim/react.ts": "", "src/b.ts": ""}
        ne, rows = local_rows(files)
        self.assertEqual(set(ne.imports["javascript"]), {"@vue/runtime-core"})  # "@/*" doesn't swallow "@vue/…"
        self.assertEqual(rows["react"].use, "not_found")

    def test_extends_chain_and_nearest_config(self):
        files = {"tsconfig.base.json": '{"compilerOptions": {"paths": {"~lib/*": ["libs/*"]}}}',
                 "packages/app/tsconfig.json": '{"extends": "../../tsconfig.base", "compilerOptions": {"strict": true}}',
                 "packages/other/tsconfig.json": '{"compilerOptions": {"paths": {"#none": []}}}', "libs/util.ts": ""}
        lm = local_of(files)
        self.assertTrue(lm.javascript("packages/app/src/x.ts", "~lib/util"))
        self.assertFalse(lm.javascript("packages/other/x.ts", "~lib/util"))  # its own config replaces the root's
        # no tsconfig.json governs tools/: a tsconfig.*.json governs files only through references,
        # and tsc's inferred project has no paths (review 6)
        self.assertFalse(lm.javascript("tools/x.ts", "~lib/util"))
        lm = local_of({"a/tsconfig.json": '{"extends": "../b/tsconfig.json"}',
                       "b/tsconfig.json": '{"extends": "../a/tsconfig.json", "compilerOptions": {"paths": {"x": ["./x"]}}}',
                       "b/x.ts": ""})
        self.assertTrue(lm.javascript("a/m.ts", "x"))  # a cycle is followed once

    def test_alias_to_node_modules_and_package_extends_are_not_local(self):
        lm = local_of({"jsconfig.json": '{"extends": "@tsconfig/node20/tsconfig.json", '
                                        '"compilerOptions": {"paths": {"react": ["./node_modules/preact/compat"]}}}'})
        self.assertFalse(lm.javascript("a.js", "react"))

    def test_base_url_and_package_imports(self):
        files = {"tsconfig.json": '{"compilerOptions": {"baseUrl": "src"}}', "src/utils/index.ts": "", "src/vue.ts": "",
                 "a.ts": 'import u from "utils";\nimport i from "#internal/db";\nimport v from "vue";\nimport fs from "node:fs";\n'}
        ne, _ = local_rows(files)
        self.assertEqual(set(ne.imports["javascript"]), {"fs"})  # vue resolves to src/vue.ts under baseUrl
        self.assertEqual(set(js_keys('import i from "#internal/db";\n')), set())  # always local, even without context

    def test_vendored_package_json_names_nothing(self):
        vendored = lambda p: p.startswith("vendor/") or "/node_modules/" in f"/{p}"  # noqa: E731
        files = {"vendor/react/package.json": '{"name": "react"}', "node_modules/vue/package.json": '{"name": "vue"}',
                 "a.js": 'import r from "react";\nimport v from "vue";\n'}
        ne, _ = local_rows(files, vendored)
        self.assertEqual(set(ne.imports["javascript"]), {"react", "vue"})

    def test_components_use_it_too(self):
        files = {"tsconfig.json": '{"compilerOptions": {"paths": {"vue": ["./src/vue-shim.ts"]}}}', "src/vue-shim.ts": "",
                 "App.vue": '<template/>\n<script setup lang="ts">\nimport x from "vue"\n</script>\n'}
        ne, _ = local_rows(files)
        self.assertNotIn("vue", ne.imports.get("javascript", {}))


def js_keys(text: str) -> list[str]:
    return [k for k, _, _ in usage.source_imports("javascript", text)[0]]


class LocalModulesGoRustTest(unittest.TestCase):
    """D37, Go (module paths, local replace targets) and Rust (the repository's own crates)."""

    GO = ('package main\n\nimport (\n\t"example.com/app/internal/db"\n\t"example.com/application/x"\n'
          '\t"gorm.io/gorm"\n\t"example.com/lib"\n\t"example.com/tools/gen"\n\t"example.com/fork"\n)\n')

    def go_keys(self, files: dict[str, str], vendored=None) -> set[str]:
        files = {**files, "cmd/main.go": self.GO}
        ne, _ = local_rows(files, vendored)
        return {k for k in ne.imports.get("go", {})}

    def test_module_paths_and_replace(self):
        mod = ("module example.com/app\n\ngo 1.22\n\nrequire (\n\tgorm.io/gorm v1.25.0\n\texample.com/fork v1.0.0\n)\n\n"
               "replace example.com/lib => ./lib\nreplace (\n\texample.com/fork v1.0.0 => example.com/fork2 v1.1.0\n)\n")
        files = {"go.mod": mod, "lib/go.mod": "module example.com/lib\n", "tools/go.mod": "module example.com/tools // generators\n",
                 "internal/db/db.go": "package db\n", "tools/gen/gen.go": "package gen\n",
                 "go.work": "go 1.22\nuse (\n\t.\n\t./tools\n)\n"}
        got = self.go_keys(files)
        self.assertEqual(got, {"example.com/application/x", "gorm.io/gorm", "example.com/fork"})
        # D45: a replace out of the repository, or another module seen without go.work, stays third-party
        got = self.go_keys({**files, "go.mod": mod.replace("./lib", "../lib"), "go.work": "go 1.22\n"})
        self.assertEqual(got, {"example.com/application/x", "gorm.io/gorm", "example.com/fork", "example.com/lib",
                               "example.com/tools/gen"})

    def test_replace_to_a_local_fork_of_a_dependency(self):
        mod = "module example.com/app\nrequire gorm.io/gorm v1.25.0\nreplace gorm.io/gorm v1.25.0 => ./forks/gorm\n"
        files = {"go.mod": mod, "forks/gorm/go.mod": "module gorm.io/gorm\n", "main.go": 'package main\nimport "gorm.io/gorm"\n'}
        _, rows = local_rows(files)
        self.assertEqual(rows["gorm"].use, "not_found")  # declared, but the import is the project's own copy
        _, rows = local_rows({**files, "go.mod": "module example.com/app\nrequire gorm.io/gorm v1.25.0\n"})
        self.assertEqual(rows["gorm"].use, "found")

    def test_the_library_itself_and_vendored_go_mod(self):
        got = self.go_keys({"go.mod": "module gorm.io/gorm\n", "vendor/example.com/app/go.mod": "module example.com/app\n"},
                           vendored=lambda p: p.startswith("vendor/"))
        self.assertNotIn("gorm.io/gorm", got)
        self.assertIn("example.com/app/internal/db", got)  # a vendored go.mod makes nothing local
        self.assertEqual(M.go_modules("module \"example.com/q\"\nuse (\n\t./a\n)\nreplace x => .\n"),
                         ("example.com/q", ["x"], ["./a"]))

    def rust(self, files: dict[str, str], vendored=None) -> tuple[set[str], dict]:
        ne, rows = local_rows(files, vendored)
        return set(ne.imports.get("rust", {})), rows

    def test_workspace_members(self):
        files = {"Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\nshared = { path = "crates/shared-x" }\n',
                 "crates/core/Cargo.toml": '[package]\nname = "acme-core"\n[lib]\nname = "acmecore"\n[dependencies]\ntokio = "1"\n'
                                           'util = { path = "../util", package = "acme-util" }\n',
                 "crates/tokio/Cargo.toml": '[package]\nname = "tokio"\n',
                 "crates/util/Cargo.toml": '[package]\nname = "acme-util"\n', "crates/shared-x/Cargo.toml": '[package]\nname = "x"\n',
                 "crates/core/src/main.rs": "use acme_core::x;\nuse acmecore::y;\nuse util::z;\nuse shared::w;\n"
                                            "use tokio::spawn;\nuse axum::Router;\nextern crate acme_core;\n"}
        keys, rows = self.rust(files)
        self.assertEqual(keys, {"axum"})
        self.assertEqual(rows["tokio"].use, "not_found")  # a workspace crate named tokio shadows the dependency

    def test_modules_the_file_declares(self):
        keys, _ = self.rust({"src/main.rs": "mod tokio;\npub(crate) mod axum {\n}\nuse tokio::x;\nuse axum::y;\nextern crate tokio;\n"})
        self.assertEqual(keys, {"tokio"})  # extern crate always names a crate

    def test_vendored_cargo_names_nothing(self):
        keys, _ = self.rust({"vendor/tokio/Cargo.toml": '[package]\nname = "tokio"\n', "src/main.rs": "use tokio::x;\n"},
                            vendored=lambda p: p.startswith("vendor/"))
        self.assertEqual(keys, {"tokio"})
        self.assertEqual(M.cargo_layout("not toml ["), M.CargoLayout((), (), (), ()))


class LocalModulesFactsTest(unittest.TestCase):
    """D37 keeps D13: file_facts with the repository's LocalModules is the HEAD scan's extraction."""

    FILES = {"fastapi.py": "def profile():\n    return 1\n", "run.py": "import fastapi\nimport flask\n",
             "tsconfig.json": '{"compilerOptions": {"paths": {"react": ["./shim.ts"]}}}',
             "a.ts": 'import r from "react";\nimport v from "vue";\n', "go.mod": "module example.com/app\n",
             "main.go": 'package main\nimport "example.com/app/db"\n'}

    def test_same_definition_as_the_head_scan(self):
        lm = local_of(self.FILES)
        ne, _ = node_rows(self.FILES, lm)
        by_path: dict[str, set] = {}
        for at in ne.locations():
            by_path.setdefault(at.path, set()).add(at.fact)
        for path, text in self.FILES.items():
            with self.subTest(path=path):
                got = set(usage.file_facts(path, text, TAX, vendored=False, attrs=None, local=lm))
                self.assertEqual(by_path.get(path, set()), got)
        self.assertEqual(set(usage.file_facts("run.py", self.FILES["run.py"], TAX, vendored=False, attrs={}, local=lm)),
                         {usage.FactKey("import", "python:flask")})
        self.assertIn(usage.FactKey("import", "python:fastapi"),
                      usage.file_facts("run.py", self.FILES["run.py"], TAX, vendored=False, attrs={}))  # no context
        self.assertEqual(usage.file_facts("run.py", self.FILES["run.py"], TAX, vendored=False, attrs={}, local=usage.LocalModules.EMPTY),
                         usage.file_facts("run.py", self.FILES["run.py"], TAX, vendored=False, attrs={}))

    def test_from_inventory(self):
        class Item:
            def __init__(self, path, data):
                self.path, self.data, self.size = path, data, len(data)

            def read(self):
                return self.data

        class Inv(list):
            def attributes(self):
                return {"lib/fastapi.py": {"linguist-vendored": "set"}}

        inv = Inv([Item("fastapi.py", b""), Item("lib/fastapi.py", b""), Item("go.mod", b"module example.com/app\n"),
                   Item("x/x.go", b"package x\n")])
        lm = usage.LocalModules.from_inventory(inv, vendored=None, roots=["lib"])
        self.assertTrue(lm.python("run.py", "fastapi"))
        self.assertTrue(lm.go("main.go", "example.com/app/x"))
        lm = usage.LocalModules.from_inventory(Inv([Item("lib/fastapi.py", b"")]), roots=["lib"])
        self.assertFalse(lm.python("lib/run.py", "fastapi"))  # linguist-vendored: left out


# ----------------------------------------------------------------------------- round 8 (E): P2-7, P3-12, P3-13

VENDOR = lambda p: p.startswith(("vendor/", "third_party/")) or "/vendor/" in p  # noqa: E731  (Linguist-like)


class Round8BindingTest(unittest.TestCase):
    """D45 bindings (round 8 P3-12, adv4 t8 b67, b70c, b69, b69b)."""

    def test_class_body_alias(self):
        """b67: a class-body alias resolves in the class scope; b68: a method can't see it."""
        self.assertIn("fastapi", dyn('import importlib\nclass K:\n    load = importlib.import_module\n    mod = load("fastapi")\n'))
        self.assertNotIn("fastapi", dyn('import importlib\nclass K:\n    load = importlib.import_module\n    def m(self):\n'
                                        '        return load("fastapi")\n'))
        self.assertNotIn("fastapi", dyn('import importlib\nload = importlib.import_module\nclass K:\n    load = str.upper\n'
                                        '    load("fastapi")\n'))  # the class's own binding, not the global
        self.assertIn("fastapi", dyn('import importlib\nload = importlib.import_module\nclass K:\n    x = load("fastapi")\n'))

    def test_self_assignment(self):
        """b70c: `importlib = importlib` is still the real module; other self-references aren't."""
        self.assertIn("fastapi", dyn('import importlib\nimportlib = importlib\nimportlib.import_module("fastapi")\n'))
        self.assertIn("fastapi", dyn('from importlib import import_module as im\nim = im\nalias = im\nalias = alias\nalias("fastapi")\n'))
        self.assertNotIn("fastapi", dyn('import importlib\nimportlib = importlib.util\nimportlib.import_module("fastapi")\n'))
        self.assertNotIn("fastapi", dyn('a = a\na("fastapi")\n'))
        self.assertNotIn("fastapi", dyn('a = b\nb = a\na("fastapi")\n'))

    def test_repo_local_importlib_shadows_the_standard_library(self):
        """b69, b69b: a repo-local importlib.py or importlib/ package isn't the standard library."""
        app = 'import importlib\nm = importlib.import_module("fastapi")\n'
        fake = "def import_module(name):\n    return name.upper()\n"
        for shadow in ("importlib.py", "importlib/__init__.py"):
            with self.subTest(shadow=shadow):
                _, rows = local_rows({"requirements.txt": "fastapi\n", "app.py": app, shadow: fake})
                self.assertEqual(rows["fastapi"].use, "not_found")
        _, rows = local_rows({"requirements.txt": "fastapi\n", "app.py": 'from importlib import import_module\nimport_module("fastapi")\n',
                              "importlib.py": fake})
        self.assertEqual(rows["fastapi"].use, "not_found")  # a from-import of the local module too
        _, rows = local_rows({"requirements.txt": "fastapi\n", "app.py": app, "tools/importlib.py": fake}, roots=["tools"])
        self.assertEqual(rows["fastapi"].use, "found")  # tools/ isn't on app.py's path
        _, rows = local_rows({"requirements.txt": "fastapi\n", "app.py": 'x = __import__("fastapi")\n', "builtins.py": fake})
        self.assertEqual(rows["fastapi"].use, "found")  # __import__ comes from the interpreter, not builtins.py
        _, rows = local_rows({"requirements.txt": "fastapi\n", "app.py": 'import builtins\nbuiltins.__import__("fastapi")\n',
                              "builtins.py": fake})
        self.assertEqual(rows["fastapi"].use, "not_found")
        _, rows = local_rows({"requirements.txt": "fastapi\n", "app.py": app, "vendor/importlib.py": fake}, VENDOR)
        self.assertEqual(rows["fastapi"].use, "found")  # a vendored copy shadows nothing


class Round8NamespaceTest(unittest.TestCase):
    """D45 (round 8 P2-7, adv4 t8 72): a namespace folder never makes a declared dependency, or a
    third-party module the taxonomy knows, local."""

    def test_probe(self):
        files = {"requirements.txt": "fastapi\n", "fastapi/security.py": "TOKEN = 1\n",
                 "fastapi/main.py": "from fastapi.security import OAuth2PasswordBearer\nfrom fastapi import security\n"}
        _, rows = local_rows(files)
        self.assertEqual(rows["fastapi"].use, "found")

    def test_neighbours(self):
        _, rows = local_rows({"fastapi/security.py": "", "app.py": "from fastapi import security\n"})
        self.assertEqual(rows["fastapi"].use, "found")  # known to the taxonomy, even undeclared
        lm = local_of({"requirements.txt": "acme-tools\n", "acme_tools/cli.py": "", "company/billing.py": ""})
        self.assertFalse(lm.python("app.py", "acme_tools.cli"))  # declared, unknown to the taxonomy
        self.assertTrue(lm.python("app.py", "company.billing"))  # neither: still the project's own
        self.assertTrue(lm.python("app.py", "fastapi", known={"x"}) is False)
        _, rows = local_rows({"requirements.txt": "fastapi\n", "fastapi/__init__.py": "", "app.py": "import fastapi\n"})
        self.assertEqual(rows["fastapi"].use, "not_found")  # a regular package still shadows (D37)
        lm = local_of({"pyproject.toml": "[tool.setuptools]\npackages = ['fastapi']\n", "requirements.txt": "fastapi\n"})
        self.assertTrue(lm.python("app.py", "fastapi"))  # a name the project's own listing declares

    def test_fallback_lexer_follows_the_same_rule(self):
        """71: polars/ holds helpers.py; a parsable and an unparsable file give the same verdict."""
        base = {"requirements.txt": "polars\n", "polars/helpers.py": "X = 1\n"}
        _, good = local_rows({**base, "good.py": "from polars import helpers\n"})
        _, bad = local_rows({**base, "bad.py": 'print "py2"\nfrom polars import helpers\n'})
        self.assertEqual((good["polars"].use, bad["polars"].use), ("found", "found"))
        lm = local_of({"company/billing.py": "", "company/tax.py": ""})
        for text in ("from company import billing\n", "from company import (\n    tax as t,\n    billing,\n)\n",
                     "from company import \\\n    billing\n"):
            with self.subTest(text=text):
                self.assertEqual(usage.python_imports(text, lm, "app.py"), [])
                self.assertEqual(usage._masked_imports("python", text, None, lm, "app.py"), [])


PARITY_LAYOUTS = [
    {"fastapi.py": "", "scripts/fastapi.py": "", "proj/__init__.py": "", "proj/celery.py": ""},
    {"requirements.txt": "fastapi\npolars\n", "fastapi/security.py": "", "polars/helpers.py": "", "company/billing.py": "",
     "company/sub/x.py": ""},
    {"svc/pyproject.toml": "[project]\nname = 'svc'\n", "svc/src/flask/__init__.py": "", "lib/django/__init__.py": "",
     "pyproject.toml": "[tool.setuptools.packages.find]\nwhere = ['lib']\n", "importlib.py": ""},
    {"libs/shared/pyproject.toml": "[tool.poetry]\npackages=[{include='flask', from='src'}]\n", "vendor/celery/__init__.py": ""},
]
PARITY_IMPORTERS = ["app.py", "scripts/run.py", "proj/tasks.py", "svc/tests/test_app.py", "tools/run.py", "fastapi/main.py"]
PARITY_STATEMENTS = [
    "import fastapi", "import fastapi.security", "from fastapi import security", "from fastapi.security import X",
    "from fastapi import (\n    security,\n    FastAPI as F,\n)", "from fastapi import \\\n    security",
    "import company.billing", "from company import billing", "from company import sub", "import company",
    "from company.sub import x", "import polars", "from polars import helpers", "import flask", "from flask import Flask",
    "from django import forms", "import celery", "from celery import Celery", "from proj import celery", "import proj.celery",
    "import importlib", "import os, flask as f, company.billing", "from scripts import fastapi",
]


class FallbackParityTest(unittest.TestCase):
    """D45 parity (round 8 P3-13): the fallback lexer and the ast path give the same local and
    third-party verdicts for every Python fixture here, under every layout."""

    def fixtures(self) -> list[str]:
        texts = [s + "\n" for s in PARITY_STATEMENTS]
        for cls in (LocalModulesPythonTest, Round8NamespaceTest, LocalModulesFactsTest):
            for value in vars(cls).values():
                if isinstance(value, dict):
                    texts += [t for k, t in value.items() if k.endswith(".py")]
        for layout in PARITY_LAYOUTS:
            texts += [t for k, t in layout.items() if k.endswith(".py") and t]
        return [t for t in texts if "importlib." not in t and "__import__" not in t]

    def test_same_verdicts(self):
        known = usage.python_known(TAX)
        for layout in PARITY_LAYOUTS:
            lm = local_of(layout, VENDOR, roots=["svc", "libs/shared"])
            for text in self.fixtures():
                for importer in PARITY_IMPORTERS:
                    with self.subTest(layout=sorted(layout), text=text, importer=importer):
                        tree = usage.python_imports(text, lm, importer, known)
                        self.assertIsNotNone(tree)
                        masked = usage._masked_imports("python", text, None, lm, importer, known)
                        self.assertEqual(sorted(set(tree)), sorted(set(masked)))


class Round8ScopeTest(unittest.TestCase):
    """D45 (round 8 P2-7, adv4 t8 74, 74b, 75): locality needs a non-vendored target inside the
    repository, and local names hold only in their manifest's scope."""

    def test_cargo_path_dependency_on_a_vendored_crate(self):
        """74: Tokio is declared, its use judged by the imports."""
        files = {"Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\ntokio = { path = "vendor/tokio" }\n',
                 "vendor/tokio/Cargo.toml": '[package]\nname = "tokio"\nversion = "1.0.0"\n',
                 "vendor/tokio/src/lib.rs": "pub fn spawn() {}\n", "src/main.rs": "use tokio::spawn;\nfn main() { spawn(); }\n"}
        _, rows = local_rows(files, VENDOR)
        self.assertEqual(rows["tokio"].use, "found")
        self.assertIn("package", {e.kind for e in rows["tokio"].evidence})
        for target, files2, expect in (
                ("crates/tokio", {"crates/tokio/Cargo.toml": '[package]\nname = "tokio"\n'}, None),  # the project's own: no row
                ("missing/tokio", {}, "found"),  # nothing there: not local, so the import is third-party
                ("../tokio", {}, "found")):  # outside the repository: not local either
            with self.subTest(target=target):
                f = {**files, **files2, "Cargo.toml": files["Cargo.toml"].replace("vendor/tokio", target)}
                del f["vendor/tokio/Cargo.toml"], f["vendor/tokio/src/lib.rs"]
                _, rows = local_rows(f, VENDOR)
                self.assertEqual(rows.get("tokio") and rows["tokio"].use, expect)

    def test_path_dependency_in_one_member_only(self):
        """74b: a path dependency in one workspace member doesn't make the crate local in another."""
        files = {"Cargo.toml": '[workspace]\nmembers = ["app", "shim"]\n',
                 "app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\ntokio = "1"\n',
                 "app/src/main.rs": "use tokio::runtime::Runtime;\nfn main() {}\n",
                 "shim/Cargo.toml": '[package]\nname = "shim"\nversion = "0.1.0"\n[dev-dependencies]\ntokio = { path = "../vendor/tokio-mock" }\n',
                 "shim/src/lib.rs": "pub fn x() {}\n"}
        _, rows = local_rows(files, VENDOR)
        self.assertEqual(rows["tokio"].use, "found")
        files["shim/Cargo.toml"] = files["shim/Cargo.toml"].replace("../vendor/tokio-mock", "../mocks/tokio")
        files["mocks/tokio/Cargo.toml"] = '[package]\nname = "tokio-mock"\n'
        files["shim/src/lib.rs"] = "use tokio::x;\n"
        ne, rows = local_rows(files, VENDOR)
        self.assertEqual({at.path for at in ne.imports["rust"]["tokio"]}, {"app/src/main.rs"})  # local in shim only
        self.assertEqual(rows["tokio"].use, "found")
        lm = local_of({**files, "tools/fixture/Cargo.toml": '[package]\nname = "fixture-crate"\n'}, VENDOR)
        self.assertTrue(lm.rust("app/src/main.rs", "shim"))  # a member's own name, across the workspace
        self.assertFalse(lm.rust("app/src/main.rs", "fixture_crate"))  # not a member: local only to itself
        self.assertTrue(lm.rust("tools/fixture/src/main.rs", "fixture_crate"))

    def test_js_scopes(self):
        files = {"package.json": '{"name": "root", "workspaces": ["packages/*"]}',
                 "packages/a/package.json": '{"name": "@acme/a", "dependencies": {"react": "18"}}',
                 "packages/b/package.json": '{"name": "@acme/b", "dependencies": {"react": "file:../../shims/react", "vue": "file:../../vendor/vue"}}',
                 "shims/react/index.js": "", "vendor/vue/package.json": '{"name": "vue"}',
                 "packages/a/x.js": 'import r from "react";\nimport b from "@acme/b";\n',
                 "packages/b/y.js": 'import r from "react";\nimport v from "vue";\nimport a from "@acme/a";\n',
                 "test/fixtures/basic/package.json": '{"name": "express"}',
                 "server/package.json": '{"name": "server", "dependencies": {"express": "4"}}',
                 "server/s.js": 'const e = require("express");\n'}
        ne, rows = local_rows(files, VENDOR)
        js = {k: {at.path for at in v} for k, v in ne.imports["javascript"].items()}
        self.assertEqual(js, {"react": {"packages/a/x.js"}, "vue": {"packages/b/y.js"}, "express": {"server/s.js"}})
        self.assertEqual(rows["express"].use, "found")  # a fixture package.json named express is local to itself
        self.assertEqual(rows["vue"].use, "found")  # file: to a vendored folder: declared and third-party
        self.assertIn("package", {e.kind for e in rows["vue"].evidence})
        lm = local_of({"pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n  - \"libs/**\"\n  - '!libs/legacy'\n",
                       "libs/ui/core/package.json": '{"name": "@acme/core"}', "other/package.json": '{"name": "solo"}'})
        self.assertTrue(lm.javascript("apps/web/a.ts", "@acme/core"))
        self.assertFalse(lm.javascript("apps/web/a.ts", "solo"))
        self.assertTrue(lm.javascript("other/src/a.ts", "solo"))  # a package's own name, inside itself

    def test_go_replace_to_a_vendored_fork(self):
        """75 (and t8 77): a replace or go.work use of a vendored folder leaves the module third-party."""
        mod = "module example.invalid/app\n\ngo 1.22\n\nrequire gorm.io/gorm v1.25.0\n\nreplace gorm.io/gorm => ./third_party/gorm\n"
        files = {"go.mod": mod, "third_party/gorm/go.mod": "module gorm.io/gorm\n", "third_party/gorm/gorm.go": "package gorm\n",
                 "main.go": 'package main\n\nimport "gorm.io/gorm"\n\nfunc main() { _ = gorm.Open }\n'}
        _, rows = local_rows(files, VENDOR)
        self.assertEqual(rows["gorm"].use, "found")
        files = {"go.work": "go 1.22\n\nuse ./app\nuse ./vendor/gorm.io/gorm\n", "vendor/gorm.io/gorm/go.mod": "module gorm.io/gorm\n",
                 "app/go.mod": "module example.invalid/app\n\ngo 1.22\n\nrequire gorm.io/gorm v1.25.0\n",
                 "app/main.go": 'package main\n\nimport "gorm.io/gorm"\n'}
        _, rows = local_rows(files, VENDOR)
        self.assertEqual(rows["gorm"].use, "found")
        files["forks/gorm/go.mod"] = "module gorm.io/gorm\n"
        files["go.work"] = "go 1.22\n\nuse ./app\nuse ./forks/gorm\n"
        _, rows = local_rows(files, VENDOR)
        self.assertEqual(rows["gorm"].use, "not_found")  # go.work uses a fork of the project's own

    def test_declarations_with_local_targets(self):
        """M.declarations' local_target: a path dependency is declared unless its target is the project's own."""
        own = lambda folder: not folder.startswith("vendor/")  # noqa: E731  (vendored-only folders aren't)
        cargo = ('[dependencies]\ntokio = { path = "vendor/tokio" }\nx = { path = "crates/x" }\n'
                 'sibling = { path = "../../sibling" }\n')
        self.assertEqual([d.package for d in M.declarations(Path("Cargo.toml"), "Cargo.toml", cargo, local_target=own)], ["tokio"])
        self.assertEqual([d.package for d in M.declarations(Path("Cargo.toml"), "Cargo.toml", cargo)], [])  # no context
        pj = '{"dependencies": {"react": "file:shims/react", "vue": "link:vendor/vue", "w": "file:../w", "a": "workspace:*"}}'
        self.assertEqual([d.package for d in M.declarations(Path("package.json"), "package.json", pj, local_target=own)], ["vue"])
        pp = ('[project]\nname = "x"\ndependencies = ["core", "flask"]\n[tool.uv.sources]\ncore = { path = "libs/core" }\n'
              'flask = { path = "vendor/flask" }\n[tool.poetry.dependencies]\ndjango = { path = "vendor/django" }\n')
        self.assertEqual(sorted(d.package for d in M.declarations(Path("pyproject.toml"), "pyproject.toml", pp, local_target=own)),
                         ["django", "flask"])


# ----------------------------------------------------------------------------- round 9 (E): D47, D48 (rows 3, 5, 6, 7)

VENDOR9 = lambda p: p.startswith(("vendor/", "third_party/", "node_modules/")) or "/node_modules/" in p  # noqa: E731


def holds(fact: usage.FactKey, importer: str, repo: dict[str, str], vendored=VENDOR9) -> bool:
    """holds(F, R) (D47): F in file_facts(path@R, content@R, local=Context@R)."""
    ctx = usage.LocalModules.build(repo, repo.get, vendored=vendored)
    return fact in usage.file_facts(importer, repo[importer], TAX, vendored=vendored, attrs={}, local=ctx)


def blobs(repo: dict[str, str]):
    return lambda p: str(hash(repo[p])) if p in repo else None


def summary_of(repo: dict[str, str], vendored=VENDOR9) -> "usage.Summary":
    return usage.LocalModules.summarize(repo, vendored=vendored, blob_id=blobs(repo))


class ResolutionContextTest(unittest.TestCase):
    """D47 (round 9 #3): a fact's truth at R uses the context built from R's tree; inputs() names
    the paths whose change can flip it, and context_key() changes only with them."""

    PY = usage.FactKey("import", "python:fastapi")
    TS = usage.FactKey("import", "javascript:react")

    def test_local_module_replaced_by_the_real_dependency(self):
        """Alex imports a local fastapi.py; Bea replaces it with the real dependency."""
        alex = {"fastapi.py": "def profile():\n    return 1\n", "app.py": "import fastapi\n"}
        bea = {"requirements.txt": "fastapi\n", "app.py": "import fastapi\n"}
        self.assertFalse(holds(self.PY, "app.py", alex))
        self.assertTrue(holds(self.PY, "app.py", bea))
        specs = usage.LocalModules.build(alex, alex.get).inputs(self.PY, "app.py")
        for changed in ("fastapi.py", "requirements.txt"):
            self.assertTrue(any(usage.pathspec_matches(s, changed) for s in specs), changed)  # the walk visits Bea's commit
        self.assertNotEqual(usage.LocalModules.context_key(alex, blobs(alex)), usage.LocalModules.context_key(bea, blobs(bea)))

    def test_ts_alias_replaced_by_react(self):
        alex = {"tsconfig.json": '{"compilerOptions": {"paths": {"react": ["./src/react-lite.ts"]}}}',
                "src/react-lite.ts": "export {}\n", "src/a.ts": 'import r from "react";\n'}
        bea = {"tsconfig.json": "{}", "package.json": '{"dependencies": {"react": "18"}}', "src/a.ts": alex["src/a.ts"]}
        self.assertFalse(holds(self.TS, "src/a.ts", alex))
        self.assertTrue(holds(self.TS, "src/a.ts", bea))
        specs = usage.LocalModules.build(alex, alex.get).inputs(self.TS, "src/a.ts")
        for changed in ("src/react-lite.ts", "tsconfig.json", "package.json"):
            self.assertTrue(any(usage.pathspec_matches(s, changed) for s in specs), changed)
        mid = {k: v for k, v in alex.items() if k != "src/react-lite.ts"}  # only the alias target deleted
        self.assertTrue(holds(self.TS, "src/a.ts", mid))

    def test_context_key(self):
        repo = {"app.py": "import fastapi\n", "README.md": "x\n", "package.json": "{}", "src/a.ts": ""}
        key = lambda r: usage.LocalModules.context_key(r, blobs(r))  # noqa: E731
        k0 = key(repo)
        self.assertEqual(k0, key({**repo, "app.py": "import flask\n", "README.md": "y\n"}))  # content edits
        self.assertEqual(k0, key({**repo, "NOTES.md": ""}))  # a non-source file in an existing folder
        self.assertNotEqual(k0, key({**repo, "fastapi.py": ""}))  # a resolvable module appears
        self.assertNotEqual(k0, key({**repo, "package.json": '{"name": "x"}'}))  # a config blob changes
        self.assertNotEqual(k0, key({**repo, "lib/data.bin": ""}))  # a new folder (path dependency targets)
        self.assertNotEqual(k0, key({**repo, ".gitattributes": "x linguist-vendored\n"}))
        asked: list[str] = []
        usage.LocalModules.context_key(repo, lambda p: asked.append(p) or "b")
        self.assertEqual(sorted(asked), ["package.json"])  # blob ids only for config files

    def test_inputs_by_kind(self):
        ctx = usage.LocalModules.build({"Cargo.toml": '[dependencies]\ntokio = { path = "vendor/tokio" }\n'}, lambda p: None)
        self.assertEqual(ctx.inputs(usage.FactKey("command", "astro"), "package.json"), [])
        self.assertEqual(ctx.inputs(usage.FactKey("config", "ruff"), "pyproject.toml"), [])
        self.assertEqual(ctx.inputs(usage.FactKey("file", "docker"), "Dockerfile"), [])
        repo = {"Cargo.toml": '[dependencies]\ntokio = { path = "vendor/tokio" }\n'}
        specs = usage.LocalModules.build(repo, repo.get).inputs(usage.FactKey("package", "cargo:tokio"), "Cargo.toml")
        self.assertTrue(any(usage.pathspec_matches(s, "vendor/tokio/Cargo.toml") for s in specs))
        self.assertFalse(any(usage.pathspec_matches(s, "src/main.rs") for s in specs))
        self.assertEqual(usage.LocalModules.build(repo, repo.get).inputs(usage.FactKey("package", "npm:x"), "package.json"), [])
        self.assertTrue(all(s.startswith(":(glob)") for s in usage.LocalModules.build(repo, repo.get).inputs(self.PY, "a.py")))

    def test_pathspec_matcher(self):
        m = usage.pathspec_matches
        self.assertTrue(m(":(glob)**/fastapi.py", "fastapi.py"))
        self.assertTrue(m(":(glob)**/fastapi.py", "a/b/fastapi.py"))
        self.assertFalse(m(":(glob)**/fastapi.py", "a/xfastapi.py"))
        self.assertTrue(m(":(glob)**/fastapi/**", "a/fastapi/x/y.py"))
        self.assertTrue(m(":(glob)src/react.*", "src/react.d.ts"))
        self.assertFalse(m(":(glob)src/react.*", "src/react/index.ts"))
        self.assertTrue(m(":(glob)src/react", "src/react/index.ts"))  # a leading folder matches, as in git
        self.assertTrue(m(":(glob)a\\*b", "a*b"))
        self.assertFalse(m(":(glob)a\\*b", "axb"))
        self.assertTrue(m(":(glob)**/tsconfig*.json", "x/tsconfig.app.json"))
        self.assertTrue(m("docs", "docs/a.md"))

    def test_build_at_any_revision(self):
        """build() is a pure function of one tree: two revisions give two independent contexts."""
        r1 = {"fastapi.py": "", "app.py": "import fastapi\n"}
        r2 = {"app.py": "import fastapi\n"}
        c1, c2 = usage.LocalModules.build(r1, r1.get), usage.LocalModules.build(r2, r2.get)
        self.assertTrue(c1.python("app.py", "fastapi"))
        self.assertFalse(c2.python("app.py", "fastapi"))
        self.assertTrue(usage.LocalModules.build(r1, r1.get).python("app.py", "fastapi"))  # nothing kept between builds


class RepositoryWideContextTest(unittest.TestCase):
    """D48 (round 9 #5): the context is the whole repository's, whatever the selection."""

    def test_file_link_and_parent_tsconfig(self):
        files = {"frontend/package.json": '{"name": "frontend", "dependencies": {"react": "file:../ui"}}',
                 "ui/package.json": '{"name": "react", "main": "index.js"}', "ui/index.js": "",
                 "tsconfig.json": '{"compilerOptions": {"paths": {"@ui/*": ["ui/*"]}}}', "ui/button.tsx": "",
                 "frontend/src/a.ts": 'import r from "react";\nimport b from "@ui/button";\n'}
        for roots in ((), ["frontend"], ["frontend", "ui"]):
            lm = local_of(files, roots=roots)
            self.assertTrue(lm.javascript("frontend/src/a.ts", "react"), roots)
            self.assertTrue(lm.javascript("frontend/src/a.ts", "@ui/button"), roots)
        ne, rows = local_rows(files)
        self.assertNotIn("react", rows)
        selected = {k: v for k, v in files.items() if k.startswith("frontend/")}  # what a selection-built context saw
        self.assertFalse(local_of(selected).javascript("frontend/src/a.ts", "react"))

    def test_neighbours(self):
        files = {"frontend/package.json": '{"dependencies": {"react": "file:../ui"}}', "frontend/src/a.ts": ""}
        self.assertFalse(local_of(files).javascript("frontend/src/a.ts", "react"))  # the link's folder is missing
        files = {"tsconfig.json": '{"compilerOptions": {"paths": {"@ui/*": ["ui/*"]}}}', "ui/button.tsx": "",
                 "frontend/tsconfig.json": '{"compilerOptions": {"strict": true}}'}
        self.assertFalse(local_of(files).javascript("frontend/src/a.ts", "@ui/button"))  # the nearest config wins
        files["frontend/tsconfig.json"] = '{"extends": "../tsconfig.json"}'
        self.assertTrue(local_of(files).javascript("frontend/src/a.ts", "@ui/button"))
        files = {"api/pyproject.toml": "[project]\nname='api'\n", "api/fastapi.py": "", "api/main.py": ""}
        self.assertEqual({local_of(files, roots=r).python("api/main.py", "fastapi") for r in ((), ["api"], ["web"])}, {True})


class TsResolutionTest(unittest.TestCase):
    """D48 (round 9 #6): an alias is local only when its target resolves to a file of the repository."""

    def test_catch_all_alias_without_a_target(self):
        files = {"package.json": '{"dependencies": {"react": "18"}}', "tsconfig.json": '{"compilerOptions": {"paths": {"*": ["./src/*"]}}}',
                 "src/app.tsx": 'import r from "react";\nimport u from "utils";\n', "src/utils.ts": ""}
        ne, rows = local_rows(files, VENDOR9)
        self.assertEqual(rows["react"].use, "found")
        self.assertEqual(set(ne.imports["javascript"]), {"react"})  # utils resolves to src/utils.ts

    def test_resolution_forms(self):
        base = {"tsconfig.json": '{"compilerOptions": {"paths": {"*": ["./src/*"]}}}'}
        cases = [({"src/react.d.ts": ""}, True), ({"src/react/index.tsx": ""}, True), ({"src/react.mjs": ""}, True),
                 ({"src/react/package.json": '{"types": "lib/main.d.ts"}', "src/react/lib/main.d.ts": ""}, True),
                 ({"src/react/package.json": '{"main": "dist/index"}', "src/react/dist/index.js": ""}, True),
                 ({"src/react/package.json": '{"main": "dist/index.js"}'}, False),  # main names a missing file
                 ({"src/react.css": ""}, False), ({"src/react/readme.md": ""}, False),
                 ({"node_modules/react/index.js": ""}, False)]
        for extra, local in cases:
            with self.subTest(extra=extra):
                self.assertEqual(local_of({**base, **extra}, VENDOR9).javascript("src/app.tsx", "react"), local)
        lm = local_of({"tsconfig.json": '{"compilerOptions": {"baseUrl": "src"}}', "src/react/readme.md": ""}, VENDOR9)
        self.assertFalse(lm.javascript("a.ts", "react"))
        lm = local_of({"tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}', "src/x/y.ts": ""})
        self.assertTrue(lm.javascript("a.ts", "@/x/y"))
        self.assertFalse(lm.javascript("a.ts", "@/x/z"))


class PythonProjectScopeTest(unittest.TestCase):
    """D48 (round 9 #7): Python locality is per project (nearest pyproject/setup.py/setup.cfg),
    plus the packages it links."""

    def test_sibling_project_module(self):
        files = {"apps/tool/pyproject.toml": "[project]\nname = 'tool'\n", "apps/tool/fastapi.py": "def profile():\n    pass\n",
                 "apps/web/pyproject.toml": "[project]\nname = 'web'\ndependencies = ['fastapi']\n",
                 "apps/web/main.py": "from fastapi import FastAPI\n", "apps/tool/run.py": "import fastapi\n"}
        ne, rows = local_rows(files)
        self.assertEqual(rows["fastapi"].use, "found")
        self.assertEqual({at.path for at in ne.imports["python"]["fastapi"]}, {"apps/web/main.py"})  # local in tool only
        for roots in (["apps/web"], ["apps"], ()):
            self.assertFalse(local_of(files, roots=roots).python("apps/web/main.py", "fastapi"))

    def test_linked_packages_extend_the_project(self):
        tool = {"apps/tool/pyproject.toml": "[project]\nname = 'tool'\n", "apps/tool/fastapi.py": ""}
        for web in ("[project]\nname = 'web'\n[tool.uv.sources]\ntool = { path = '../tool' }\n",
                    "[tool.poetry.dependencies]\ntool = { path = '../tool', develop = true }\n",
                    "[tool.uv.workspace]\nmembers = ['../*']\n"):
            with self.subTest(web=web):
                lm = local_of({**tool, "apps/web/pyproject.toml": web})
                self.assertEqual(lm.python("apps/web/main.py", "fastapi"), "workspace" not in web)
        lm = local_of({**tool, "apps/web/pyproject.toml": "[project]\nname='web'\n", "apps/web/requirements.txt": "-e ../tool\n"})
        self.assertTrue(lm.python("apps/web/main.py", "fastapi"))  # an editable install
        lm = local_of({**tool, "pyproject.toml": "[tool.uv.workspace]\nmembers = ['apps/*']\n",
                       "apps/web/pyproject.toml": "[project]\nname='web'\n"})
        self.assertTrue(lm.python("apps/web/main.py", "fastapi"))  # a workspace member's module
        lm = local_of({**tool, "apps/web/pyproject.toml": "[tool.uv.sources]\ntool = { path = '../../vendor/tool' }\n",
                       "vendor/tool/fastapi.py": ""}, VENDOR9)
        self.assertFalse(lm.python("apps/web/main.py", "fastapi"))  # a vendored link target

    def test_root_module_and_nested_project(self):
        files = {"fastapi.py": "", "svc/pyproject.toml": "[project]\nname='svc'\n", "svc/app.py": "", "scripts/run.py": ""}
        lm = local_of(files)
        self.assertFalse(lm.python("svc/app.py", "fastapi"))  # the repository's module isn't svc's
        self.assertTrue(lm.python("scripts/run.py", "fastapi"))  # no project above: the repository's
        self.assertEqual(lm.python_project("svc/app.py"), "svc")
        self.assertEqual(lm.python_project("scripts/run.py"), "")


# -- D47 property: flipping any path outside inputs() never changes holds()

PROP_IMPORTERS = {
    "apps/web/main.py": "import fastapi\nfrom company import billing\nimport importlib\nm = importlib.import_module('flask')\n",
    "main.py": "import fastapi\nimport company.billing\n",
    "frontend/src/a.ts": 'import r from "react";\nimport b from "@ui/button";\nimport u from "utils/x";\n',
    "svc/main.go": 'package main\n\nimport (\n\t"gorm.io/gorm"\n\t"example.com/app/db"\n)\n',
    "crates/app/src/main.rs": "use tokio::x;\nuse shared::y;\n",
    "crates/app/Cargo.toml": '[package]\nname = "app"\n[dependencies]\ntokio = { path = "../../vendor/tokio" }\n'
                             'shared = { path = "../shared" }\nserde = "1"\n',
}
PROP_FACTS = {
    "apps/web/main.py": ["python:fastapi", "python:company", "python:company.billing", "python:flask"],
    "main.py": ["python:fastapi", "python:company", "python:company.billing"],
    "frontend/src/a.ts": ["javascript:react", "javascript:@ui/button", "javascript:utils/x", "javascript:utils"],
    "svc/main.go": ["go:gorm.io/gorm", "go:example.com/app/db"],
    "crates/app/src/main.rs": ["rust:tokio", "rust:shared"],
    "crates/app/Cargo.toml": ["package:cargo:tokio", "package:cargo:shared", "package:cargo:serde"],
}
PROP_UNIVERSE: dict[str, list[str]] = {
    # Python
    "fastapi.py": [""], "apps/web/fastapi.py": [""], "apps/tool/fastapi.py": [""], "apps/web/src/fastapi/__init__.py": [""],
    "fastapi/security.py": [""], "company/billing.py": [""], "apps/web/company/billing.py": [""], "apps/web/__init__.py": [""],
    "apps/web/pyproject.toml": ["[project]\nname='web'\n", "[tool.uv.sources]\ntool = { path = '../tool' }\n",
                                "[tool.setuptools]\npackages = ['fastapi']\n", "[project]\ndependencies = ['company']\n"],
    "apps/tool/pyproject.toml": ["[project]\nname='tool'\n", "[tool.setuptools]\npackages=['company']\n"],
    "pyproject.toml": ["[tool.uv.workspace]\nmembers = ['apps/*']\n", "[project]\nname='root'\n"],
    "apps/web/requirements.txt": ["fastapi\n", "-e ../tool\n", "company\n"], "requirements.txt": ["fastapi\n", "company\n"],
    "vendor/fastapi.py": [""], "importlib.py": [""], "apps/web/importlib/__init__.py": [""], "flask.py": [""],
    "README.md": [""], "apps/web/notes.txt": [""], "docs/fastapi.md": [""], "apps/web/setup.cfg": ["[options]\npackages = find:\n"],
    # JavaScript / TypeScript
    "package.json": ['{"name": "root", "workspaces": ["frontend", "ui"]}', '{"dependencies": {"react": "18"}}'],
    "frontend/package.json": ['{"name": "frontend", "dependencies": {"react": "file:../ui"}}', '{"name": "frontend"}'],
    "ui/package.json": ['{"name": "react"}', '{"name": "@ui/kit", "main": "index.js"}'], "ui/index.js": [""],
    "tsconfig.json": ['{"compilerOptions": {"paths": {"*": ["./src/*"]}}}', '{"compilerOptions": {"paths": {"@ui/*": ["ui/*"]}}}',
                      '{"compilerOptions": {"baseUrl": "."}}'],
    "frontend/tsconfig.json": ['{"extends": "../tsconfig.json"}', '{"compilerOptions": {"paths": {"*": ["./src/*"]}}}',
                               '{"compilerOptions": {"baseUrl": "src"}}'],
    "src/react.ts": [""], "frontend/src/react.ts": [""], "frontend/src/react/index.tsx": [""], "ui/button.tsx": [""],
    "ui/button/index.ts": [""], "frontend/src/utils/x.ts": [""], "utils/x.ts": [""], "frontend/src/react/package.json": ['{"main": "m.js"}'],
    "frontend/src/react/m.js": [""], "pnpm-workspace.yaml": ["packages:\n  - 'ui'\n  - 'frontend'\n"],
    "node_modules/react/index.js": [""], "frontend/README.md": [""],
    # Go
    "svc/go.mod": ["module example.com/app\n", "module example.com/app\nreplace gorm.io/gorm => ../forks/gorm\n",
                   "module example.com/other\n"],
    "go.mod": ["module example.com/app\n", "module gorm.io/gorm\n"], "forks/gorm/go.mod": ["module gorm.io/gorm\n"],
    "forks/gorm/gorm.go": [""], "go.work": ["go 1.22\nuse ./forks/gorm\n", "go 1.22\nuse (\n\t./svc\n)\n"],
    "vendor/gorm/go.mod": ["module gorm.io/gorm\n"], "svc/db/db.go": [""],
    # Rust
    "Cargo.toml": ['[workspace]\nmembers = ["crates/*"]\n', '[package]\nname = "root"\n'],
    "crates/shared/Cargo.toml": ['[package]\nname = "shared"\n', '[package]\nname = "tokio"\n'], "crates/shared/src/lib.rs": [""],
    "vendor/tokio/Cargo.toml": ['[package]\nname = "tokio"\n'], "vendor/tokio/src/lib.rs": [""], "crates/tokio/Cargo.toml": ['[package]\nname = "tokio"\n'],
}


class InputsPropertyTest(unittest.TestCase):
    """D47: for random small repositories, flipping (adding, removing or rewriting) any path outside
    inputs(F, importer) never changes holds(F, R) for that importer."""

    def verdicts(self, repo: dict[str, str]) -> tuple[usage.LocalModules, dict[tuple[str, str], bool]]:
        ctx = usage.LocalModules.build(repo, repo.get, vendored=VENDOR9)
        out = {}
        for importer, facts in PROP_FACTS.items():
            got = usage.file_facts(importer, repo[importer], TAX, vendored=VENDOR9, attrs={}, local=ctx)
            for f in facts:
                kind, _, key = f.partition(":")
                out[(importer, f)] = usage.FactKey(kind, key) in got
        return ctx, out

    def test_flips_outside_inputs_never_change_the_verdict(self):
        rng = random.Random(9)
        changed_inside = 0
        outside: dict = {(i, f): 0 for i, facts in PROP_FACTS.items() for f in facts}
        for trial in range(80):
            repo = dict(PROP_IMPORTERS)
            for path, variants in PROP_UNIVERSE.items():
                if rng.random() < 0.45:
                    repo[path] = rng.choice(variants)
            ctx, before = self.verdicts(repo)
            specs = {(i, f): ctx.inputs(usage.FactKey(*f.split(":", 1)), i) for i, f in before}
            for path, variants in PROP_UNIVERSE.items():
                flips = [None] if path in repo else []
                flips += [v for v in variants if repo.get(path) != v]
                for v in flips:
                    flipped = dict(repo)
                    if v is None:
                        del flipped[path]
                    else:
                        flipped[path] = v
                    _, after = self.verdicts(flipped)
                    same_key = summary_of(repo) == summary_of(flipped)
                    if same_key:  # D54: equal Summary => equal verdicts, for every fact
                        self.assertEqual(after, before, (trial, path, v))
                    for item, verdict in before.items():
                        inside = any(usage.pathspec_matches(s, path) for s in specs[item])
                        outside[item] += not inside
                        if after[item] != verdict:
                            changed_inside += 1
                            self.assertTrue(inside, (trial, item, path, v, specs[item]))
                            self.assertFalse(same_key, (trial, item, path, v))  # the cache key saw it too
        self.assertGreater(changed_inside, 50)  # the universe really exercises resolution
        self.assertTrue(all(n > 100 for n in outside.values()), outside)  # and inputs() are never everything


# ----------------------------------------------------------------------------- round 10 (E): D54, D55, D61

DIST = lambda p: VENDOR9(p) or "/dist/" in f"/{p}" or "/testdata/" in f"/{p}"  # noqa: E731  (Linguist-like)


class SummaryKeyTest(unittest.TestCase):
    """D54 (round 10 #1, adv5 t1 p1, t2 p1c, t3 p1d): the key is the hash of the Summary the context
    is built from, vendoring applied, so key and context can't disagree."""

    REACT = usage.FactKey("import", "javascript:react")
    BASE = {"web/package.json": '{"name":"web","dependencies":{"react":"file:../ui"}}',
            "web/app.js": 'import React from "react";\nexport const x = React;\n', "ui/dist/index.js": "module.exports = 1;\n"}

    def test_vendored_only_sibling_folder(self):
        """p1: removing ui/README.md leaves ui/ holding only vendored files: the file: link stops
        being local, and the Summary (so the key) changes with it."""
        with_readme = {**self.BASE, "ui/README.md": "# ui\n"}
        self.assertFalse(holds(self.REACT, "web/app.js", with_readme, DIST))
        self.assertTrue(holds(self.REACT, "web/app.js", self.BASE, DIST))
        self.assertNotEqual(summary_of(with_readme, DIST), summary_of(self.BASE, DIST))
        self.assertNotEqual(summary_of(with_readme, DIST).key, summary_of(self.BASE, DIST).key)

    def test_neighbours(self):
        # p1b: README added later: local again
        self.assertFalse(holds(self.REACT, "web/app.js", {**self.BASE, "ui/README.md": ""}, DIST))
        # p1c: README dropped and a vendored file added in the same commit: still third-party
        self.assertTrue(holds(self.REACT, "web/app.js", {**self.BASE, "ui/dist/b.js": "x\n"}, DIST))
        # p1d: a Go replace to a folder holding vendored testdata and a README
        go = {"go.mod": "module example.invalid/app\nrequire github.com/aws/aws-sdk-go v1.0.0\n"
                        "replace github.com/aws/aws-sdk-go => ./sdk\n",
              "main.go": 'package main\nimport "github.com/aws/aws-sdk-go"\n', "sdk/testdata/x.txt": "data\n"}
        fact = usage.FactKey("import", "go:github.com/aws/aws-sdk-go")
        self.assertFalse(holds(fact, "main.go", {**go, "sdk/README.md": "# fork\n"}, DIST))
        self.assertTrue(holds(fact, "main.go", go, DIST))
        self.assertNotEqual(summary_of(go, DIST).key, summary_of({**go, "sdk/README.md": ""}, DIST).key)
        # a content edit of a non-config, non-resolvable file never changes the Summary
        self.assertEqual(summary_of({**go, "sdk/README.md": "a"}, DIST), summary_of({**go, "sdk/README.md": "b"}, DIST))
        # a Go import under a module path needs that package's folder (t3 p10b)
        nested = {"go.mod": "module github.com/aws\n", "main.go": 'package main\nimport "github.com/aws/aws-sdk-go/aws"\n'}
        self.assertTrue(holds(usage.FactKey("import", "go:github.com/aws/aws-sdk-go/aws"), "main.go", nested))
        self.assertFalse(holds(usage.FactKey("import", "go:github.com/aws/aws-sdk-go/aws"), "main.go",
                               {**nested, "aws-sdk-go/aws/aws.go": "package aws\n"}))

    def test_from_summary_reads_only_named_configs(self):
        repo = {**self.BASE, "ui/README.md": "", "tsconfig.json": '{"extends": "./configs/base.json"}',
                "configs/base.json": '{"compilerOptions": {"paths": {"x": ["./x"]}}}', "data/big.json": "[1]"}
        summary = summary_of(repo, DIST)
        asked: list[tuple] = []
        ctx = usage.LocalModules.from_summary(summary, lambda path, blob: asked.append((path, blob)) or repo.get(path))
        self.assertTrue(ctx.javascript("web/app.js", "react"))
        names = {path for path, _ in asked}
        self.assertTrue(names <= {path for path, _ in summary.configs})
        self.assertNotIn("data/big.json", names)  # a JSON file no extends names isn't read
        self.assertTrue(all(blob == dict(summary.configs)[path] for path, blob in asked))
        built = usage.LocalModules.build(repo, repo.get, vendored=DIST)
        self.assertEqual(built.summary.files, summary.files)
        self.assertEqual(built.javascript("web/app.js", "react"), ctx.javascript("web/app.js", "react"))
        asked_ids: list[str] = []
        usage.LocalModules.summarize(repo, vendored=DIST, blob_id=lambda p: asked_ids.append(p) or "b")
        self.assertEqual(sorted(asked_ids), ["configs/base.json", "data/big.json", "tsconfig.json", "web/package.json"])


class UnknownContextTest(unittest.TestCase):
    """D55 (round 10 #3, adv5 t20 o70/c70, o71/c71): a config that can't be read or parsed makes
    the context unknown for every fact whose inputs() name it."""

    PY = usage.FactKey("import", "python:fastapi")
    TS = usage.FactKey("import", "javascript:react")

    def ctx(self, repo: dict[str, str], missing=(), vendored=VENDOR9) -> usage.LocalModules:
        summary = usage.LocalModules.summarize(repo, vendored=vendored, blob_id=blobs(repo))
        return usage.LocalModules.from_summary(summary, lambda p, b: usage.UNKNOWN if p in missing else repo.get(p))

    def test_partial_clone_python(self):
        """o70: the older pyproject.toml (listing lib/) is missing: unknown, never "as if empty"."""
        repo = {"pyproject.toml": '[project]\nname="d"\n[tool.setuptools.packages.find]\nwhere = ["lib"]\n',
                "lib/fastapi/__init__.py": "", "app.py": "from fastapi import FastAPI\n"}
        self.assertTrue(self.ctx(repo).python("app.py", "fastapi"))
        ctx = self.ctx(repo, missing={"pyproject.toml"})
        self.assertEqual(ctx.unknown, frozenset({"pyproject.toml"}))
        self.assertTrue(ctx.unknown_for(self.PY, "app.py"))
        self.assertFalse(ctx.unknown_for(self.TS, "src/a.ts"))  # a Python config says nothing about JS
        self.assertFalse(ctx.unknown_for(usage.FactKey("command", "astro"), "package.json"))

    def test_partial_clone_tsconfig(self):
        """o71: the older tsconfig.json (aliasing react) is missing."""
        repo = {"package.json": '{"name":"app","dependencies":{"react":"18"}}', "src/shim/react.ts": "",
                "tsconfig.json": '{"compilerOptions":{"paths":{"react":["./src/shim/react.ts"]}}}',
                "src/app.ts": 'import React from "react";\n'}
        ctx = self.ctx(repo, missing={"tsconfig.json"})
        self.assertTrue(ctx.unknown_for(self.TS, "src/app.ts"))
        self.assertFalse(ctx.unknown_for(self.PY, "app.py"))
        self.assertFalse(self.ctx(repo).unknown_for(self.TS, "src/app.ts"))

    def test_neighbours(self):
        repo = {"tsconfig.json": '{"extends": "./configs/base.json"}', "configs/base.json": "{}",
                "src/app.ts": 'import React from "react";\n', "package.json": "{}"}
        self.assertTrue(self.ctx(repo, missing={"configs/base.json"}).unknown_for(self.TS, "src/app.ts"))  # an extends target
        self.assertTrue(self.ctx({**repo, "tsconfig.json": "{not json"}).unknown_for(self.TS, "src/app.ts"))  # malformed
        self.assertTrue(self.ctx({**repo, "package.json": "[1,"}).unknown_for(self.TS, "src/app.ts"))
        self.assertTrue(self.ctx({**repo, "package.json": " " * (2 * 1024 * 1024)}).unknown_for(self.TS, "src/app.ts"))  # over the cap
        absent = usage.LocalModules.from_summary(summary_of(repo), lambda p, b: None)  # absent: as if not there
        self.assertEqual(absent.unknown, frozenset())
        self.assertTrue(self.ctx({"Cargo.toml": "[x"}).unknown_for(usage.FactKey("import", "rust:tokio"), "src/main.rs"))
        self.assertFalse(self.ctx({"Cargo.toml": "[x"}).unknown_for(usage.FactKey("import", "go:x.io/y"), "main.go"))
        self.assertTrue(usage.LocalModules.build({"setup.py": "def (", "a.py": ""}, {"setup.py": "def (", "a.py": ""}.get)
                        .unknown_for(self.PY, "a.py"))

    def test_head_scan_never_settles_an_unknown_import(self):
        files = {"package.json": '{"dependencies": {"react": "18"}}', "tsconfig.json": "{broken",
                 "src/app.ts": 'import React from "react";\n'}
        ne, rows = local_rows(files)
        self.assertEqual(rows["react"].use, "not_checked")
        self.assertIn("module resolution is unknown", rows["react"].reason)
        files["tsconfig.json"] = "{}"
        self.assertEqual(local_rows(files)[1]["react"].use, "found")
        facts = usage.file_facts("src/app.ts", files["src/app.ts"], TAX, vendored=False, attrs={},
                                 local=usage.LocalModules.build({**files, "tsconfig.json": "{broken"},
                                                                {**files, "tsconfig.json": "{broken"}.get))
        self.assertNotIn(self.TS, facts)  # file_facts agrees with the HEAD scan; unknown_for says why


class Round11ResolutionTest(unittest.TestCase):
    """R11 #1, #7, #8, #9 at the module level: one keyed rule, consulted configs, TypeScript's
    extension substitution and workspace globs as the package managers read them."""

    PY = usage.FactKey("import", "python:fastapi")
    TS = usage.FactKey("import", "javascript:react")

    def ctx(self, repo: dict[str, str], missing=()) -> usage.LocalModules:
        summary = usage.LocalModules.summarize(repo, vendored=VENDOR9, blob_id=blobs(repo))
        return usage.LocalModules.from_summary(summary, lambda p, b: usage.UNKNOWN if p in missing else repo.get(p))

    def test_keyed_is_what_the_summary_keys(self):
        repo = {"shared.json": "{}", "tsconfig.json": "{}", "app.ts": "", "README.md": "", "requirements.txt": ""}
        keyed = {p for p, _b in usage.LocalModules.summarize(repo, blob_id=blobs(repo)).configs}
        self.assertEqual(keyed, {p for p in repo if usage.LocalModules.keyed(p)})
        self.assertEqual(keyed, {"shared.json", "tsconfig.json", "requirements.txt"})

    def test_glob_match(self):
        m = usage.glob_match
        self.assertTrue(m("packages/web", "packages/*"))
        self.assertFalse(m("packages/other/examples/widgets", "packages/*"))  # npm: one level
        self.assertTrue(m("packages/other/examples/widgets", "packages/**"))
        self.assertTrue(m("packages", "packages/**"))
        self.assertTrue(m("a/b/c", "a/**/c") and m("a/c", "a/**/c"))
        self.assertTrue(m("apps/web-1", "apps/web-[0-9]") and not m("apps/web-x", "apps/web-[0-9]"))
        self.assertTrue(m("packages/web", "packages/{web,other}") and not m("packages/third", "packages/{web,other}"))
        self.assertFalse(m("packages/.hidden", "packages/*", dot=False))  # npm and pnpm skip hidden folders
        self.assertTrue(m("packages/.hidden", "packages/.*", dot=False) and m("packages/.hidden", "packages/*"))
        self.assertEqual(M.pnpm_workspace("packages: ['a/*', \"!a/b\"]\n"), ["a/*", "!a/b"])
        self.assertEqual(M.pnpm_workspace("onlyBuiltDependencies:\n  - esbuild\n"), [])
        self.assertIsNone(M.pnpm_workspace("packages: {broken\n"))
        self.assertIsNone(M.pnpm_workspace("packages:\n  a: b\n"))
        spec = usage.WorkspaceGlobs.of(["packages/**", "!packages/skip"], ["packages/old"])
        self.assertEqual([spec.names(d) for d in ("packages/web", "packages/skip", "packages/old")], [True, False, False])
        self.assertEqual(M.pnpm_workspace_globs("packages:\n  - 'packages/*'\n  - '!packages/skip'\n"),
                         ["packages/*", "!packages/skip"])
        self.assertEqual(M.python_links("pyproject.toml", '[tool.uv.workspace]\nmembers = ["libs/*"]\nexclude = ["libs/old"]\n')[1],
                         ["libs/*", "!libs/old"])

    def test_workspace_members_by_segment(self):
        base = {"package.json": '{"workspaces": ["packages/*"]}', "packages/web/package.json": '{"name": "web"}',
                "packages/other/examples/widgets/package.json": '{"name": "react"}', "packages/web/src/a.ts": ""}
        self.assertFalse(self.ctx(base).javascript("packages/web/src/a.ts", "react"))
        deep = {**base, "package.json": '{"workspaces": ["packages/**"]}'}
        self.assertTrue(self.ctx(deep).javascript("packages/web/src/a.ts", "react"))
        cut = {**base, "package.json": '{"workspaces": ["packages/**", "!packages/other/examples/widgets"]}'}
        self.assertFalse(self.ctx(cut).javascript("packages/web/src/a.ts", "react"))
        pnpm = {**base, "package.json": "{}", "pnpm-workspace.yaml": "packages:\n  - 'packages/**'\n  - '!packages/other/**'\n"}
        self.assertFalse(self.ctx(pnpm).javascript("packages/web/src/a.ts", "react"))

    def test_typescript_substitution(self):
        self.assertEqual(usage.ts_candidates("x/local.js")[:4], ("x/local.ts", "x/local.tsx", "x/local.d.ts", "x/local.js"))
        self.assertEqual(usage.ts_candidates("l.mjs")[:2], ("l.mts", "l.d.mts"))
        self.assertEqual(usage.ts_candidates("l.cjs")[:2], ("l.cts", "l.d.cts"))
        self.assertEqual(usage.ts_candidates("l.jsx")[:2], ("l.tsx", "l.d.ts"))
        alias = lambda t: '{"compilerOptions":{"paths":{"react":["./%s"]}}}' % t  # noqa: E731
        for target, local, want in (("local.js", "local.ts", True), ("local.mjs", "local.d.mts", True),
                                    ("missing.js", "local.ts", False), ("local.js", "other.ts", False)):
            repo = {"tsconfig.json": alias(target), "app.ts": "", local: ""}
            ctx = self.ctx(repo)
            self.assertEqual(ctx.javascript("app.ts", "react"), want, (target, local))
            # the substitute is watched: adding or removing it can change the answer
            self.assertTrue(any(usage.pathspec_matches(s, usage.ts_candidates(target)[0])
                                for s in ctx.inputs(self.TS, "app.ts")), target)

    def test_consulted_configs(self):
        """D55 narrowed: only configs the decision reads make it unknown; inputs() still watches
        every place a config could appear."""
        repo = {"api/pyproject.toml": '[project]\nname="api"\n', "api/main.py": "import fastapi\n",
                "sibling/pyproject.toml": "[broken", "web/tsconfig.json": "{}", "web/package.json": '{"name": "web"}',
                "web/app.ts": "", "other/tsconfig.json": "not JSON", "requirements.txt": "fastapi\n"}
        ctx = self.ctx(repo)
        self.assertEqual(ctx.unknown, frozenset({"sibling/pyproject.toml", "other/tsconfig.json"}))
        self.assertFalse(ctx.unknown_for(self.PY, "api/main.py"))
        self.assertFalse(ctx.unknown_for(self.TS, "web/app.ts"))
        self.assertEqual(ctx.consulted(self.PY, "api/main.py"), {"api/pyproject.toml"})
        self.assertTrue(any(usage.pathspec_matches(s, "sibling/pyproject.toml") for s in ctx.inputs(self.PY, "api/main.py")))
        # applicable: the importer's own project, a workspace root above it, a nearer tsconfig
        self.assertTrue(self.ctx({**repo, "api/pyproject.toml": "[x"}).unknown_for(self.PY, "api/main.py"))
        self.assertTrue(self.ctx({**repo, "pyproject.toml": "[x"}).unknown_for(self.PY, "api/main.py"))
        self.assertTrue(self.ctx({**repo, "web/src/tsconfig.json": "[1,"}).unknown_for(self.TS, "web/src/app.ts"))
        # a namespace folder of the module's name: every declaring config decides it
        self.assertTrue(self.ctx({**repo, "api/fastapi/mod.py": ""}).unknown_for(self.PY, "api/main.py"))
        # a workspace member's package.json is visible from a sibling member
        ws = {"package.json": '{"workspaces": ["packages/*"]}', "packages/ui/package.json": "[1,",
              "packages/web/package.json": '{"name": "web"}', "packages/web/a.ts": "", "tools/package.json": "[1,"}
        self.assertTrue(self.ctx(ws).unknown_for(self.TS, "packages/web/a.ts"))
        self.assertFalse(self.ctx({**ws, "packages/ui/package.json": "{}"}).unknown_for(self.TS, "packages/web/a.ts"))


class Round12ResolutionTest(unittest.TestCase):
    """R12 #5-#9 at the module level: each package manager's own pattern semantics, pnpm's YAML
    forms, the winning compilerOptions.paths pattern, the governing tsconfig, and workspace
    names visible only inside the workspace."""

    PY, TS, ctx = Round11ResolutionTest.PY, Round11ResolutionTest.TS, Round11ResolutionTest.ctx

    def test_pnpm_yaml_forms(self):
        w = M.pnpm_workspace
        self.assertEqual(w("packages:\n  - 'a/*'\n"), ["a/*"])
        self.assertEqual(w("packages:\n- 'a/*'\n- \"!a/b\"  # gone\nother: 1\n"), ["a/*", "!a/b"])
        self.assertEqual(w("packages: ['a/{b,c}', \"d, e\", f]\n"), ["a/{b,c}", "d, e", "f"])
        self.assertEqual(w("packages: []\n"), [])
        self.assertEqual(w('"packages":\n  - a/*\n'), ["a/*"])
        self.assertEqual(w("packages: [\n  'a/*',  # first\n  b\n]\n"), ["a/*", "b"])
        self.assertEqual(w("packages: &pk\n  - &p 'a/*'\n"), ["a/*"])
        self.assertIsNone(w("packages: *pk\n"))  # an alias to elsewhere: not read, so unknown
        self.assertEqual(w("catalog:\n  react: 19\n"), [])
        for bad in ("packages: ['a'\n", "packages:\n  a: b\n", "packages: {a: b}\n", "packages: ['a', [b]]\n"):
            self.assertIsNone(w(bad), bad)

    def test_patterns_per_package_manager(self):
        pats = ["packages/*", "!packages/other", "packages/other"]
        names = lambda manager: [usage.WorkspaceGlobs.of(pats, (), manager).names(d)  # noqa: E731
                                 for d in ("packages/web", "packages/other")]
        self.assertEqual(names("npm"), [True, True])  # in order: the later pattern re-includes it
        self.assertEqual(names("pnpm"), [True, False])  # an exclusion always wins
        self.assertEqual(names("cargo"), [True, False])
        npm = usage.WorkspaceGlobs.of(["packages/*", "packages/other", "!packages/other"], (), "npm")
        self.assertFalse(npm.names("packages/other"))  # a later exclusion still wins in npm
        self.assertEqual(usage.WorkspaceGlobs.of(["packages/*"], ["packages/old"], "cargo").names("packages/old"), False)

    def test_winning_paths_pattern(self):
        def local(paths, extra=()):
            repo = {"tsconfig.json": json.dumps({"compilerOptions": {"paths": paths}}), "app.ts": "",
                    "src/react.ts": "", **dict(extra)}
            return self.ctx(repo).javascript("app.ts", "react")
        self.assertFalse(local({"react": ["./missing.js"], "*": ["./src/*"]}))  # exact wins, target missing
        self.assertFalse(local({"*": ["./src/*"], "re*": ["./other/*"]}))  # the longest prefix wins
        self.assertTrue(local({"*": ["./src/*"]}))
        self.assertTrue(local({"*": ["./other/*"], "re*": ["./src/re*"]}))
        self.assertTrue(local({"react": ["./missing.js", "./src/react.ts"], "*": ["./other/*"]}))  # its targets in order

    def test_governing_tsconfig(self):
        alias = '{"include":["demo"],"compilerOptions":{"paths":{"react":["./shim.ts"]}}}'
        repo = {"web/tsconfig.json": '{"include":["src"]}', "web/tsconfig.demos.json": alias, "web/shim.ts": "",
                "web/src/a.ts": "", "web/demo/a.ts": ""}
        ctx = self.ctx(repo)
        self.assertFalse(ctx.javascript("web/src/a.ts", "react") or ctx.javascript("web/demo/a.ts", "react"))
        self.assertNotIn("web/tsconfig.demos.json", ctx.consulted(self.TS, "web/src/a.ts"))
        self.assertFalse(self.ctx({**repo, "web/tsconfig.demos.json": "[1,"}).unknown_for(self.TS, "web/src/a.ts"))
        solution = {**repo, "web/tsconfig.json": '{"files":[],"references":[{"path":"./tsconfig.demos.json"}]}'}
        ctx = self.ctx(solution)
        self.assertTrue(ctx.javascript("web/demo/a.ts", "react"))  # governed through the reference
        self.assertFalse(ctx.javascript("web/src/a.ts", "react"))  # included by neither
        self.assertIn("web/tsconfig.demos.json", ctx.consulted(self.TS, "web/demo/a.ts"))
        self.assertTrue(self.ctx({**solution, "web/tsconfig.demos.json": "[1,"}).unknown_for(self.TS, "web/demo/a.ts"))
        # references are followed depth first: a solution's reference that is itself a solution
        nested = {**solution, "web/tsconfig.demos.json": '{"files":[],"references":[{"path":"./tsconfig.inner.json"}]}',
                  "web/tsconfig.inner.json": alias}
        self.assertTrue(self.ctx(nested).javascript("web/demo/a.ts", "react"))
        # a malformed reference before the governing one might have claimed the file: unknown;
        # after it, it can't matter
        app = '{"include":["src"]}'
        for refs, want in ((["./tsconfig.bad.json", "./tsconfig.app.json"], True), (["./tsconfig.app.json", "./tsconfig.bad.json"], False)):
            ctx = self.ctx({**repo, "web/tsconfig.app.json": app, "web/tsconfig.bad.json": "[1,",
                            "web/tsconfig.json": json.dumps({"files": [], "references": [{"path": r} for r in refs]})})
            self.assertEqual(ctx.unknown_for(self.TS, "web/src/a.ts"), want, refs)
        # an extended config's include stays relative to the config that wrote it
        inherit = {"base/tsconfig.json": '{"include":["../web/src"],"compilerOptions":{"paths":{"react":["../web/shim.ts"]}}}',
                   "web/tsconfig.json": '{"extends":"../base/tsconfig.json"}', "web/shim.ts": "", "web/src/a.ts": "",
                   "web/test/a.ts": ""}
        ctx = self.ctx(inherit)
        self.assertEqual([ctx.javascript(f, "react") for f in ("web/src/a.ts", "web/test/a.ts")], [True, False])

    def test_workspace_names_stay_in_the_workspace(self):
        repo = {"package.json": '{"workspaces": ["packages/*"]}', "packages/react/package.json": '{"name": "react"}',
                "packages/web/package.json": '{"name": "web"}', "apps/solo/package.json": '{"name": "solo"}',
                "scripts/x.ts": "", "packages/web/a.ts": "", "apps/solo/a.ts": "", "a.ts": ""}
        ctx = self.ctx(repo)
        self.assertEqual([ctx.javascript(f, "react") for f in ("packages/web/a.ts", "a.ts", "scripts/x.ts", "apps/solo/a.ts")],
                         [True, True, True, False])
        self.assertTrue(ctx.javascript("apps/solo/a.ts", "solo"))  # its own name, inside itself
        self.assertFalse(ctx.unknown_for(self.TS, "apps/solo/a.ts") or
                         self.ctx({**repo, "packages/react/package.json": "[1,"}).unknown_for(self.TS, "apps/solo/a.ts"))


class Round13ResolutionTest(unittest.TestCase):
    """R13 #5-#8 at the module level: which tsconfig/jsconfig is a file's project, as the
    TypeScript language service decides, and one package manager per workspace."""

    PY, TS, ctx = Round11ResolutionTest.PY, Round11ResolutionTest.TS, Round11ResolutionTest.ctx
    ALIAS = '"compilerOptions": {"paths": {"react": ["./shim.ts"]}}'

    def local(self, repo: dict, importer: str) -> bool:
        return self.ctx({"shim.ts": "", importer: "", **repo}).javascript(importer, "react")

    def test_membership_patterns(self):
        proj = usage.TsProject((), None, frozenset(), ("*", "src", "lib/*.ts", "deep/**/*"), ("src/gen",), (), ())
        self.assertEqual([proj.governs(f) for f in ("a.ts", "x/a.ts", "src/x/a.ts", "src/gen/a.ts", "lib/a.ts",
                                                       "lib/x/a.ts", "deep/a/b.tsx", "a.js")],
                         [True, False, True, False, True, False, True, False])
        self.assertTrue(proj._replace(allow_js=True).governs("a.js"))
        self.assertTrue(proj._replace(files=frozenset({"x/a.js"})).governs("x/a.js"))  # listed files always

    def test_project_selection(self):
        alias = "{" + self.ALIAS + "}"
        self.assertFalse(self.local({"tsconfig.json": alias}, "c/app.js"))  # no allowJs: not its file
        self.assertTrue(self.local({"tsconfig.json": "{" + self.ALIAS[:-2] + '}, "allowJs": true}}'}, "c/app.js"))
        self.assertTrue(self.local({"jsconfig.json": alias}, "c/app.js"))  # jsconfig: allowJs by default
        self.assertTrue(self.local({"tsconfig.json": '{"include": ["server"]}', "jsconfig.json": alias}, "c/app.js"))
        self.assertFalse(self.local({"tsconfig.json": alias, "jsconfig.json": '{"include": ["x"]}'}, "c/app.js"))
        ref = '{"files": [], "references": [{"path": "./project.json"}]}'
        self.assertTrue(self.local({"tsconfig.json": ref, "project.json": alias}, "c/app.ts"))
        self.assertFalse(self.local({"tsconfig.json": '{"files": []}', "project.json": alias}, "c/app.ts"))
        broken = self.ctx({"tsconfig.json": ref, "project.json": "[1,", "c/app.ts": ""})
        self.assertIn("project.json", broken.unknown)  # a malformed referenced config is unknown (D55)
        self.assertTrue(broken.unknown_for(self.TS, "c/app.ts"))

    def test_program_membership(self):
        base = {"tsconfig.json": '{"include": ["server"], ' + self.ALIAS + "}", "shim.ts": "",
                "server/app.ts": "export const a = 1;\n", "client/app.ts": "", "client/deep.ts": ""}
        built = lambda repo: usage.LocalModules.build(list(repo), repo.get)  # noqa: E731 - reads sources
        self.assertFalse(built(base).javascript("client/app.ts", "react"))
        pulled = {**base, "server/app.ts": 'import "../client/app";\n', "client/app.ts": "export * from './deep.js';\n"}
        ctx = built(pulled)
        self.assertEqual([ctx.javascript(f, "react") for f in ("client/app.ts", "client/deep.ts")], [True, True])
        self.assertIn("client/app.ts", ctx.source_scope())
        self.assertTrue(any(usage.pathspec_matches(s, "server/app.ts") for s in ctx.inputs(self.TS, "client/app.ts")))
        # nearly always nothing is read: every file covered, or no paths/baseUrl
        self.assertEqual(built({**base, "tsconfig.json": "{" + self.ALIAS + "}"}).source_scope(), frozenset())
        self.assertEqual(built({**base, "tsconfig.json": '{"include": ["server"]}'}).source_scope(), frozenset())

    def test_program_imports_are_lexed(self):
        """Review 13 adversarial pass: comments, strings, template literals and regular
        expressions never pull a file in; a triple-slash reference path at the head does."""
        cases = {
            'import a from "x";\nimport {b, default as c} from \'y\'\nimport "z"\nexport * from "w"\n'
            'export {default} from "v"\nexport * as n from "u"': ("x", "y", "z", "w", "v", "u"),
            '// import "../a"\nconst s = "import(\'../b\')";\nconst t = `require("c") ${ `import("d")` }`;\n/* import "e" */': (),
            'const r = /import "x"/g; const q = a / b / c; import("dyn"); require( "req" ); x.require("no");'
            ' import x = require("eq");': ("dyn", "req", "eq"),
            'import type {T} from "types"; export type {U} from "t2"; export const from = 1;'
            ' export function f(){ return g(from, "no") }': ("types", "t2"),
        }
        for text, want in cases.items():
            self.assertEqual(usage.ts_program_imports(text)[0], want, text)
        self.assertEqual(usage.ts_program_imports('/// <reference path="../c/app.ts" />\n/// <reference types="node" />\n'
                                                  'import "a"\n/// <reference path="late.ts" />'), (("a",), ("../c/app.ts",)))

    def test_program_follows_what_tsc_lists(self):
        base = {"tsconfig.json": '{"include": ["server"], ' + self.ALIAS + "}", "shim.ts": "",
                "server/app.ts": "", "client/app.ts": "", "lib/x.js": 'import "../client/app";\n'}
        built = lambda repo: usage.LocalModules.build(list(repo), repo.get)  # noqa: E731
        local = lambda repo: built({**base, **repo}).javascript("client/app.ts", "react")  # noqa: E731
        self.assertTrue(local({"server/app.ts": '/// <reference path="../client/app.ts" />\n'}))
        self.assertFalse(local({"server/app.ts": '// import "../client/app";\n'}))
        self.assertFalse(local({"server/app.ts": 'import "../lib/x.js";\n'}))  # a .js file without allowJs: not followed
        self.assertTrue(local({"server/app.ts": 'import "../lib/x.js";\n',
                               "tsconfig.json": '{"include": ["server"], "compilerOptions": {"allowJs": true, '
                                                '"paths": {"react": ["./shim.ts"]}}}'}))
        # a chain through a file outside the config's folder: the scope holds every source file
        chain = {"pkg/tsconfig.json": '{"include": ["src"], ' + self.ALIAS.replace("./shim", "./shim") + "}",
                 "pkg/shim.ts": "", "pkg/src/main.ts": 'import "../../shared/mid";\n',
                 "shared/mid.ts": 'import "../pkg/client/app";\n', "pkg/client/app.ts": ""}
        ctx = built(chain)
        self.assertIn("shared/mid.ts", ctx.source_scope())
        self.assertTrue(ctx.javascript("pkg/client/app.ts", "react"))
        self.assertFalse(built({**chain, "shared/mid.ts": ""}).javascript("pkg/client/app.ts", "react"))

    def test_one_package_manager(self):
        self.assertEqual(M.npm_layout('{"packageManager": "pnpm@11.9.0+sha512.abc"}').manager, "pnpm")
        self.assertIsNone(M.npm_layout("{}").manager)
        base = {"packages/other/package.json": '{"name": "react"}', "packages/web/package.json": '{"name": "web"}',
                "packages/web/a.ts": ""}
        yaml = "packages:\n  - 'packages/*'\n  - '!packages/other'\n"

        def local(pkg, with_yaml=True):
            repo = {**base, "package.json": json.dumps({"workspaces": ["packages/*"], **pkg}),
                    **({"pnpm-workspace.yaml": yaml} if with_yaml else {})}
            return self.ctx(repo).javascript("packages/web/a.ts", "react")
        self.assertEqual([local({"packageManager": "pnpm@11"}), local({}), local({"packageManager": "npm@11"}),
                          local({}, with_yaml=False), local({"packageManager": "yarn@4"})], [False, False, True, True, True])


class Round14Test(unittest.TestCase):
    """R14 at the module level: every occurrence in one pass, each a whole statement with its
    identity; one JavaScript scanner and one module resolver; tsconfig defaults; the package
    manager that reads a workspace."""

    PY, TS, ctx = Round11ResolutionTest.PY, Round11ResolutionTest.TS, Round11ResolutionTest.ctx

    @staticmethod
    def occ(path: str, text: str) -> dict:
        return usage.fact_occurrences(path, text, TAX, vendored=False, attrs={})

    def test_every_occurrence_in_one_pass(self):
        text = "".join(f"def f{n}():\n    import fastapi\n\n" for n in range(100))
        got = self.occ("app.py", text)[usage.FactKey("import", "python:fastapi")]
        self.assertEqual(len(got), 100)  # no cap
        self.assertEqual(set(got.values()), {"import fastapi"})

    def test_a_statement_is_its_whole_text(self):
        py = "from fastapi import (\n    FastAPI,  # app\n)\nimport fastapi  # web\n"
        got = self.occ("app.py", py)[usage.FactKey("import", "python:fastapi")]
        self.assertEqual(got, {(1, 3): "from fastapi import FastAPI", (4, 4): "import fastapi"})
        ts = 'import {\n  useState, // state\n} from "react";\nconst R = require("react");\n'
        got = self.occ("app.ts", ts)[usage.FactKey("import", "javascript:react")]
        self.assertEqual(got, {(1, 3): 'import { useState } from "react"', (4, 4): 'const R = require ( "react" )'})
        # a tool's table is one statement: its items are parts of it
        toml = '[tool.ruff]\nselect = [\n  "E",\n  "F",\n]\n\n[tool.ruff.lint]\nignore = ["E1"]\n'
        self.assertEqual(set(self.occ("pyproject.toml", toml)[usage.FactKey("config", "ruff")]), {(2, 4), (8, 8)})

    def test_identities_after_the_adversarial_pass(self):
        fact = usage.FactKey("import", "python:fastapi")
        two = self.occ("app.py", "from fastapi import FastAPI; from fastapi import APIRouter\n")[fact]
        self.assertEqual(sorted(two[(1, 1)].split(usage.STATEMENTS_SEP)),
                         ["from fastapi import APIRouter", "from fastapi import FastAPI"])  # each its own
        py2 = 'print "x"\nfrom fastapi import (\n    FastAPI,\n)\nfrom fastapi import (\n    APIRouter,\n)\n'
        got = self.occ("app.py", py2)[fact]  # the fallback reads a parenthesised list to its ")"
        self.assertEqual(sorted(got), [(2, 4), (5, 7)])
        self.assertNotEqual(got[(2, 4)], got[(5, 7)])
        react = usage.FactKey("import", "javascript:react")
        js = self.occ("a.js", 'const {\n  a,\n} = require("react");\nconst b = await import(\'react\');\n')[react]
        self.assertEqual(js, {(1, 3): 'const { a } = require ( "react" )', (4, 4): 'const b = await import ( "react" )'})

    def test_one_javascript_scanner(self):
        found, refs = usage.js_statements(
            '/// <reference path="../c/app.ts" />\nimport(`./lit`);\nconst a = `x ${await import("./expr")}`;\n'
            'import("./a" + b);\nif (x) /import("re")/.test(y);\n// import "./comment"\nexport * from "./re-export";\n'
            '/// <reference path="late.ts" />\n', jsx=False)
        self.assertEqual([st.spec for st in found], ["./lit", "./expr", "./re-export"])
        self.assertEqual(refs, ["../c/app.ts"])
        self.assertEqual(usage.ts_program_imports('import x from "./y";\n'), (("./y",), ()))

    def test_one_resolver(self):
        tsconfig = '{"include": ["server"], "compilerOptions": {"paths": {"react": ["./shim.ts"], "e": ["./s/live.ts", "./c/app.ts"]}}}'
        base = {"tsconfig.json": tsconfig, "shim.ts": "", "s/live.ts": "", "c/app.ts": "", "server/entry.ts": 'import "e";\n'}
        ctx = usage.LocalModules.build(list(base), base.get)
        self.assertEqual(ctx.js_resolve("server/entry.ts", "e"), "s/live.ts")  # the first target that resolves
        self.assertFalse(ctx.javascript("c/app.ts", "react"))  # so c/app.ts isn't pulled in
        nolive = {k: v for k, v in base.items() if k != "s/live.ts"}
        self.assertTrue(usage.LocalModules.build(list(nolive), nolive.get).javascript("c/app.ts", "react"))
        entry = {**base, "server/entry.ts": 'import "../c";\n', "c/package.json": '{"types": "./app.ts"}'}
        ctx = usage.LocalModules.build(list(entry), entry.get)
        self.assertEqual(ctx.js_resolve("server/entry.ts", "../c"), "c/app.ts")  # a folder's entry point
        self.assertTrue(ctx.javascript("c/app.ts", "react"))
        # a file on the way that can't be read: membership unknown, never "not pulled in"
        unread = usage.LocalModules.build(list(base), lambda p: None if p == "server/entry.ts" else base.get(p))
        self.assertTrue(unread.unknown_for(self.TS, "c/app.ts"))
        self.assertFalse(usage.LocalModules.build(list(base), base.get).unknown_for(self.TS, "c/app.ts"))

    def test_tsconfig_defaults(self):
        cfg = M.ts_config('{"compilerOptions": {"checkJs": true, "outDir": "out", "declarationDir": "types"}}')
        self.assertEqual((cfg.check_js, cfg.out_dir, cfg.declaration_dir), (True, "out", "types"))

        def governs(options, f):
            repo = {"tsconfig.json": json.dumps({"compilerOptions": options}), f: ""}
            return usage.LocalModules.build(list(repo), repo.get)._ts_project(f)[0] == "tsconfig.json"
        self.assertTrue(governs({"checkJs": True}, "a.js"))
        self.assertFalse(governs({}, "a.js"))
        self.assertFalse(governs({"checkJs": True, "allowJs": False}, "a.js"))  # allowJs as set wins
        self.assertFalse(governs({"outDir": "./out"}, "out/a.ts"))
        self.assertTrue(governs({}, "out/a.ts"))

    def test_only_the_active_manager_file_is_read(self):
        base = {"packages/web/package.json": '{"name": "web"}', "packages/web/a.ts": "", "pnpm-workspace.yaml": "packages: ['bad'\n"}
        for pkg, unknown in (('{"packageManager": "npm@11", "workspaces": ["packages/*"]}', False),
                             ('{"workspaces": ["packages/*"]}', True), ('{"packageManager": "pnpm@11"}', True)):
            ctx = self.ctx({**base, "package.json": pkg})
            self.assertEqual(ctx.unknown_for(self.TS, "packages/web/a.ts"), unknown, pkg)


class Round15Test(unittest.TestCase):
    """R15 at the module level: TypeScript's folder resolution order and what makes a project's
    import graph, kept to what matters in practice."""

    def test_escapes_and_declared_require(self):
        self.assertEqual(usage._js_unescape(r"../client/\u0061pp\x2e\u{74}s\/x"), "../client/app.ts/x")
        found = usage.js_statements('function require(x) { return x; }\nrequire("./a");\nimport "./b";\n', jsx=False)[0]
        self.assertEqual([st.spec for st in found], ["./b"])
        refs = usage.js_statements('/*\n/// <reference path="./a.ts" />\n*/\n/// <reference path="./b.ts" />\nx;\n', jsx=False)[1]
        self.assertEqual(refs, ["./b.ts"])

    def test_folder_resolution_order(self):
        repo = {"c/package.json": '{"types": "./app.ts"}', "c/index.ts": "", "c/app.ts": "", "x.ts": ""}
        ctx = usage.LocalModules.build(list(repo), repo.get)
        self.assertEqual(ctx.js_resolve("x.ts", "./c"), "c/app.ts")  # the entry point before index
        unread = usage.LocalModules.build(list(repo), lambda p: None if p == "c/package.json" else repo.get(p))
        self.assertEqual(unread.js_resolution("x.ts", "./c"), (None, True))  # it might name another file
        self.assertEqual(ctx.js_resolution("x.ts", "./c"), ("c/app.ts", False))

    def test_project_files(self):
        proj = usage.TsProject((), None, frozenset(), ("**/*",), ("out/**/*",), (), (), True)
        there = {"a.ts", "a.js", "b.js"}.__contains__
        self.assertEqual([proj.governs(f, there) for f in ("a.js", "b.js", "a.ts", "out/c.ts")], [False, True, True, False])
        repo = {"tsconfig.json": '{"compilerOptions": {"outDir": "./build.esm"}}', "build.esm/a.ts": "", "src/a.ts": ""}
        ctx = usage.LocalModules.build(list(repo), repo.get)
        self.assertEqual([ctx._ts_project(f)[0] for f in ("build.esm/a.ts", "src/a.ts")], [None, "tsconfig.json"])


class ResolutionGapsTest(unittest.TestCase):
    """D61 (round 10 P3a, adv5 t2 p9, p8, p11): extends to any JSON file, pytest pythonpath, Cargo [patch]."""

    def test_tsconfig_extends_any_json(self):
        """p9, p9b."""
        for base in ("configs/base.json", "configs/tsconfig.base.json"):
            with self.subTest(base=base):
                repo = {base: '{"compilerOptions":{"baseUrl":"..","paths":{"react":["src/shim/react.ts"]}}}',
                        "tsconfig.json": '{"extends":"./%s"}' % base, "src/shim/react.ts": "export default 1;\n",
                        "package.json": '{"name":"app"}', "src/app.ts": 'import React from "react";\n'}
                self.assertFalse(holds(usage.FactKey("import", "javascript:react"), "src/app.ts", repo))
                specs = usage.LocalModules.build(repo, repo.get).inputs(usage.FactKey("import", "javascript:react"), "src/app.ts")
                self.assertTrue(any(usage.pathspec_matches(sp, base) for sp in specs))
        repo = {"tsconfig.json": '{"extends":"./configs/base"}', "configs/base.json": '{"compilerOptions":{"paths":{"x":["./x.ts"]}}}',
                "configs/x.ts": ""}
        self.assertTrue(local_of(repo).javascript("a.ts", "x"))  # extension added, paths relative to base.json
        repo = {"tsconfig.json": '{"extends":"./configs/missing.json"}', "a.ts": ""}
        specs = local_of(repo).inputs(usage.FactKey("import", "javascript:x"), "a.ts")
        self.assertTrue(any(usage.pathspec_matches(sp, "configs/missing.json") for sp in specs))  # appearing later matters

    def test_pytest_pythonpath(self):
        """p8."""
        repo = {"pyproject.toml": '[project]\nname="demo"\ndependencies=["requests"]\n\n[tool.pytest.ini_options]\npythonpath = ["helpers"]\n',
                "helpers/fastapi.py": "class FastAPI: pass\n", "tests/test_a.py": "from fastapi import FastAPI\n"}
        self.assertFalse(holds(usage.FactKey("import", "python:fastapi"), "tests/test_a.py", repo))
        for name, text in (("pytest.ini", "[pytest]\npythonpath = helpers other\n"),
                           ("tox.ini", "[tox]\n[pytest]\npythonpath = helpers\n"),
                           ("setup.cfg", "[tool:pytest]\npythonpath =\n    helpers\n")):
            with self.subTest(name=name):
                r = {"pyproject.toml": "[project]\nname='demo'\n", name: text, "helpers/fastapi.py": "",
                     "tests/test_a.py": "from fastapi import FastAPI\n"}
                self.assertTrue(local_of(r).python("tests/test_a.py", "fastapi"))
                specs = local_of(r).inputs(usage.FactKey("import", "python:fastapi"), "tests/test_a.py")
                self.assertTrue(any(usage.pathspec_matches(sp, name) for sp in specs))
        r = {"svc/pyproject.toml": '[tool.pytest.ini_options]\npythonpath = ["helpers"]\n', "svc/helpers/fastapi.py": "",
             "web/pyproject.toml": "[project]\nname='web'\n"}
        self.assertFalse(local_of(r).python("web/app.py", "fastapi"))  # another project's pytest path

    def test_cargo_patch(self):
        """p11: [patch.crates-io] to an in-repo fork is local; to a vendored one it isn't."""
        for crate in ("serde", "tokio"):
            repo = {"Cargo.toml": f'[package]\nname = "app"\n[dependencies]\n{crate} = "1"\n\n[patch.crates-io]\n{crate} = {{ path = "{crate}" }}\n',
                    "src/main.rs": f"use {crate}::x;\nfn main() {{}}\n", f"{crate}/Cargo.toml": f'[package]\nname = "{crate}"\n',
                    f"{crate}/src/lib.rs": ""}
            with self.subTest(crate=crate):
                self.assertFalse(holds(usage.FactKey("import", f"rust:{crate}"), "src/main.rs", repo))
                if crate == "tokio":  # serde is a hidden utility: no declaration fact either way
                    self.assertTrue(holds(usage.FactKey("package", "cargo:tokio"), "Cargo.toml", repo))  # still declared
        repo = {"Cargo.toml": '[dependencies]\ntokio = "1"\n[patch.crates-io]\ntokio = { path = "vendor/tokio" }\n',
                "vendor/tokio/src/lib.rs": "", "src/main.rs": "use tokio::x;\n"}
        self.assertTrue(holds(usage.FactKey("import", "rust:tokio"), "src/main.rs", repo))
        repo = {"Cargo.toml": '[workspace]\nmembers = ["app"]\n[patch.crates-io]\ntokio = { path = "forks/tokio" }\n',
                "forks/tokio/src/lib.rs": "", "app/Cargo.toml": '[package]\nname = "app"\n', "app/src/main.rs": "use tokio::x;\n"}
        self.assertFalse(holds(usage.FactKey("import", "rust:tokio"), "app/src/main.rs", repo))  # a workspace-wide patch


if __name__ == "__main__":
    unittest.main()
