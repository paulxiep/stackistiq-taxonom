# Stackistiq Taxonom

**A common language for professional experience.**

Taxonom is the open taxonomy behind Stackistiq. It describes technologies, the ecosystems they belong to, what they're used for, and how they relate to each other. The taxonomy is pure data: YAML that people can read, and a JSON bundle that any tool can load.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Status: proof of concept](https://img.shields.io/badge/status-proof%20of%20concept-orange.svg)

> Experience has a structure. Conventional recruitment searches for the *words* describing experience. Stackistiq searches for the *relationships between* experiences. Taxonom is where those relationships live.

## What is Stackistiq?

There are three ways to look at it:

1. **Stack + Statistique** (French for statistics): a *statistiq* of your stack.
2. **Stackist + IQ**: your IQ according to a Stackist, someone who believes in Stackism.
3. Imagine a conversation:

   > **HR of the Githyanki company:** Your stack, istik?
   >
   > **Gustav, the candidate:** &lt;Produce the artifact.&gt;
   >
   > **HR of the Githyanki company:** The artifact, give it to me.

Stackistiq is experience intelligence for both sides of the hiring pipeline: **find and get found beyond Ctrl+F.**
- **Professionals** get discovered for what they can do, not just the keywords they match.
- **Employers** find relevant experience, even where they didn't think to look.

| Part | What it does |
|---|---|
| **Taxonom** | The shared vocabulary: technologies, ecosystems, functions, relations |
| [**stackistiq-extract**](#the-stackistiq-extract-skill) | An agent skill that reads your local projects and writes your stack matrix (`stackistiq.json`) plus an embeddable SVG |

## The matrix

Experience is placed on a grid. **Ecosystems** are the columns and **functions** are the rows.

```
            ecosystem →   Rust      Python    JavaScript/TS   Shared
function ↓
Web APIs                  Axum      FastAPI   Express
Frontend                                      React
Dataframes                Polars    Polars
Databases                 DuckDB    DuckDB                    PostgreSQL
```

Different stacks, shared experience: Axum and FastAPI sit in the same row, so the experience transfers even though the languages differ.

| Concept | File | Notes |
|---|---|---|
| Domains | `data/domains.yml` | The top-level profession; `software` for now. The schema is domain-neutral |
| Ecosystems | `data/ecosystems.yml` | Columns. `shared` holds tools that don't belong to one language |
| Functions | `data/functions.yml` | Rows, hierarchical through `parent` (e.g. *Web APIs* under *Backend*) |
| Technologies | `data/technologies/*.yml` | Cell contents: detection hints and relations |
| Languages | `data/languages.yml` | Generated from GitHub Linguist; used for language statistics |
| Vendor exclusions | `data/vendor.yml` | Folders scanners skip (`node_modules`, `target`, …) |
| Utilities | `data/utilities.yml` | Known but hidden: general-purpose packages (`serde`, `anyhow`, `@types/*`, base images) that scanners recognise but never place on the matrix |

### Placement: which column?

- **Libraries used in-process** (frameworks, ORMs, Polars, DuckDB, LanceDB, LangGraph…) list in Taxonom every ecosystem they support. An artifact files each use under **the ecosystem where it was actually used**: LanceDB found in `Cargo.toml` goes under Rust, and nowhere else. If a `pyproject.toml` also uses it, that is a separate Python entry with its own evidence. Evidence that can't be tied to one ecosystem, such as a lone `.proto` file for Protobuf, is left for review instead of guessed.
- **Servers, services and tools you run or connect to** (PostgreSQL, Redis, Docker, CI, cloud, SaaS) go under **`shared`**. Their client packages in any language (`pg`, `asyncpg`) count as evidence that you use the service.

### Relations

| Relation | Meaning | Direction |
|---|---|---|
| same function | Technologies in the same row are related through the matrix itself | implicit |
| `alternative_to` | Fills the same role and could replace it, even across ecosystems (Axum ↔ FastAPI) | symmetric: declare it once and the build mirrors it |
| `built_on` | Uses it underneath, so experience implies some exposure (Next.js → React) | directional |

### Example Taxonom entry

This is a technology entry from `data/technologies/rust.yml`: Taxonom data, not scanner output. `ecosystems` lists where LanceDB *can* be used. Detection hints are keyed the same way: packages by registry, imports by ecosystem.

```yaml
lancedb:
  name: LanceDB
  ecosystems: [rust, python, javascript]
  functions: [vector-search]
  detect:
    packages:
      cargo: [lancedb]
      pypi: [lancedb]
      npm: ["@lancedb/lancedb", vectordb]
    imports:
      rust: [lancedb]
      python: [lancedb]
      javascript: ["@lancedb/lancedb", vectordb]
  homepage: https://lancedb.com
  source: manual
```

A project that uses LanceDB only from Python produces a single artifact entry, under Python:

```json
{
  "technology": "lancedb",
  "ecosystem": "python",
  "function": "vector-search",
  "projects": ["notes-search"],
  "evidence": [{ "project": "notes-search", "kind": "package", "ref": "pyproject.toml#project.dependencies.lancedb" }],
  "confidence": "high",
  "source": "detected"
}
```

## Using the data

You don't need any of the tooling to use Taxonom. Read **`stackistiq-extract/taxonom.json`**: a single file with `taxonom_version`, `domains`, `languages`, `ecosystems`, `functions`, `technologies` and `vendor`. Relations are already mirrored, and it validates against the schemas in `schema/`.

Pin a version. Every Stackistiq artifact records the `taxonom_version` it was built with.

## The stackistiq-extract skill

**Different stacks. Shared experience.**

stackistiq-extract is an agent skill that reads your local projects and writes your **stack matrix**: a portable artifact (`stackistiq.json`) showing which technologies you've used, in which ecosystem, and for what. Every entry carries evidence, and everything runs on your machine.

### What you get

```
                     JavaScript / TypeScript   Python    Rust      Shared
Backend              —                         FastAPI   Axum      —
Frontend             Next.js, React*           —         —         —
Data                 —                         Polars    —         —
Databases            —                         DuckDB    LanceDB   PostgreSQL
Infrastructure       —                         —         —         Docker
                                                         * inferred from Next.js
```

FastAPI and Axum share a row: different stacks, shared experience. Behind every cell is evidence, such as `Cargo.toml#dependencies.axum` or `src/routes/mod.rs`, so the matrix can be checked rather than just believed.

### Quick start

1. **Install the skill.** Copy the `stackistiq-extract/` folder into your agent's skills directory (for Claude Code, `~/.claude/skills/stackistiq-extract/`).
2. **Ask your agent** something like *"Map my stack from ~/code and ~/work/api"*. It runs the scanner, reviews the results with you, and writes `stackistiq.json`.
3. **Embed it.** The skill also renders `stackistiq.svg`, which follows the viewer's light or dark theme. Commit it next to your profile README and paste the Markdown embed from `stackistiq.md`.

You can also run the scripts directly:

```sh
python3 stackistiq-extract/scripts/scan.py ~/code ~/work/api --label "Gustav" --out stackistiq.json --report scan-report.json
python3 stackistiq-extract/scripts/render.py stackistiq.json        # -> stackistiq.svg + stackistiq.md
```

Both need only a stock **Python 3.12**, the highest version preinstalled across agent sandboxes from different providers.

### How it works

1. **Roots.** Give it any number of folders or `.zip` files. Folders inside another root, and folders given twice, are scanned once.
2. **Projects.** Each git repository is one project, and nested repositories are separate. Outside git, the top-most folder with a manifest is one project. Vendored and build folders (`node_modules`, `target`, `.venv`…) are skipped.
3. **De-duplication.** Projects are fingerprinted by git root commit, falling back to a hash of the origin URL, then a path hash. The same repository cloned twice counts once.
4. **Detection.** Dependencies in npm, PyPI, Cargo, Go, RubyGems, Composer, NuGet, Maven and Hex manifests, plus Docker images, file patterns and source imports, are matched against Taxonom. Only dependencies you chose directly count:
   - Lockfiles aren't read.
   - Dependencies of dependencies are skipped: go.mod `// indirect`, pins that pip-compile or uv mark `# via <package>`, Maven `dependencyManagement` and Gradle platforms.
   - A frozen `pip freeze` list counts only for packages your Python code imports. The rest are listed for review.
5. **Placement.**
   - Libraries go under the ecosystem where you used them: LanceDB in `Cargo.toml` goes under Rust. Each ecosystem gets its own entry with only its own evidence. One use never fills a library's other ecosystems.
   - Servers and services (PostgreSQL, Docker, CI, cloud) go under Shared.
   - Evidence with no ecosystem of its own (a `.proto` file for a multi-language library) isn't guessed. It's listed for review.
   - `built_on` relations add inferred entries in the same ecosystem, e.g. React from Next.js.
6. **Review.** The agent walks you through the result, classifies notable dependencies the scanner missed, and only removes entries you agree to.
7. **Render.** `render.py` draws a simple matrix SVG and a Markdown table from the artifact.

### Build your own renderer

`render.py` is deliberately basic. The artifact format is open: [`schema/artifact.schema.json`](schema/artifact.schema.json) defines it, and display names for technologies, ecosystems and functions come from `stackistiq-extract/taxonom.json`. Anyone can build their own visualisation on top: a different layout, an interactive page, a CV section. Contributions that improve `render.py` are welcome too.

### Privacy

- The skill never uploads code and never uses the network.
- `stackistiq.json` contains no absolute paths, only paths relative to each project root. With `--anonymise`, project names are hidden too.
- `scan-report.json` holds local paths for the agent's review. Keep it to yourself.

## Repository layout

```
data/                  source of truth (YAML)
  technologies/        one file per ecosystem; the file is for grouping only
  languages.yml        generated from Linguist
  utilities.yml        known-but-hidden packages
schema/                JSON Schemas for every data file, plus artifact.schema.json (the artifact contract)
stackistiq-extract/    the distributable skill (folder name = skill name)
  SKILL.md             instructions the agent follows
  scripts/scan.py      deterministic scanner (Python 3.12 standard library)
  scripts/render.py    basic SVG + Markdown renderer (standard library)
  taxonom.json         the built bundle for consumers (written by the build)
  artifact.schema.json, LICENSE, NOTICE   copied in by the build
examples/              example artifact
tests/                 scanner + renderer tests
tools/                 build + Linguist import (TypeScript, runs in Docker)
```

## Development

Everything runs in Docker, so the only thing you need installed is Docker. The skill itself never uses Docker.

```sh
docker compose run --rm tools                         # validate + build stackistiq-extract/taxonom.json
docker compose run --rm tools node build.ts --check   # validate only
docker compose run --rm tools npm run import          # regenerate data/languages.yml from the pinned Linguist commit
docker compose run --rm tools npx tsc -p .            # type-check the tooling
docker compose run --rm test                          # scanner + renderer unit tests (Python 3.12)
docker compose run --rm -v "$HOME/code:/in/code:ro" scan /in/code   # try the scanner in a clean Python 3.12
docker compose run --rm render                        # out/stackistiq.json -> out/stackistiq.svg + .md
```

The build fails if any reference (`domain`, `parent`, `group`, `languages`, `ecosystems`, `functions`, `alternative_to`, `built_on`) points to an id that doesn't exist.

## Contributing

Missing a technology, or think one is in the wrong row or column? Open an issue or a pull request.

- **Adding a technology:** add it to the file for its main ecosystem in `data/technologies/` (`shared.yml` for services). Use a lowercase id (`^[a-z0-9]+(-[a-z0-9]+)*$`) that's unique across all files, and give it the **most specific** function. Use `source: manual`.
- **Fixing an entry:** edit it in place. That includes entries marked `source: stack-analyser`, which were seeded once and are now ordinary data.
- **Utilities:** a general-purpose package that shouldn't appear on the matrix (serialisation, error types, type stubs) goes in `data/utilities.yml`.
- **Languages:** `data/languages.yml` is generated from Linguist, so don't edit it by hand.
- **Before opening a PR:** run the build so validation passes.

### The scanner and skill

- **Wrong or missing detection:** include the manifest snippet (e.g. the `dependencies` block), what was detected, and what you expected. Don't paste private code.
- **Scanner errors:** include the command, the Python version and the error output. Redact absolute paths if they're private.
- **Format questions:** open an issue describing the use case. Changes to the artifact schema affect every tool that reads it.
- **Standard library only.** The scripts in `stackistiq-extract/scripts/` must run on a stock Python 3.12, the highest version preinstalled across agent sandboxes. No third-party imports.
- **Safety:** never execute code from scanned projects, never use the network, and never write absolute paths into the artifact.
- **Tests:** every new manifest parser or behaviour gets a test in `tests/` (`test_scan.py`, `test_render.py`), using fixtures built at runtime.
- **Third-party code:** call out any code you didn't write yourself in the PR description, with its source, license and copyright holders, and keep its notices.

Contributions are accepted under the Apache License 2.0 (its section 5), so no CLA is needed. Fuller contribution guidelines and a code of conduct will follow as the project opens up.

## Status

This is a proof of concept. The software domain is populated, with about 720 technologies across JavaScript/TypeScript, Python, Rust, Go, the JVM, PHP, Ruby and shared services. Other professions come later on the same schema. Ids and file formats may still change before 1.0, and published versions are tracked in `VERSION`. The artifact format is at version `0.1` and may change before 1.0; the version is recorded in every artifact.

## Acknowledgements

Taxonom builds on two MIT-licensed projects:
- [GitHub Linguist](https://github.com/github-linguist/linguist): language definitions, regenerated from a pinned commit.
- [specfy/stack-analyser](https://github.com/specfy/stack-analyser): the initial set of technology entries (marked `source: stack-analyser`), imported once and maintained here since.

Their license notices are reproduced in [NOTICE](NOTICE).

## License

[Apache License 2.0](LICENSE), covering the data, the artifact format, the skill and the tooling. Data derived from upstream projects keeps its original MIT notices; see [NOTICE](NOTICE).

**Your artifacts are yours.** The `stackistiq.json` files you generate are your own data.
