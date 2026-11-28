# Stackistiq Taxonom

**A common language for professional experience.**

Taxonom is the open taxonomy behind Stackistiq. It describes technologies, the ecosystems they belong to, what they're used for, and how they relate to each other. It's pure data: YAML that people can read, and a JSON bundle that any tool can load.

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
| **Taxonom** (this repo) | The shared vocabulary: technologies, ecosystems, functions, relations |
| [Extrait](https://github.com/paulxiep/stackistiq-extrait) | An agent skill that reads your local projects and writes your stack matrix (`stackistiq.json`) plus an embeddable SVG |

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

- **Libraries used in-process** (frameworks, ORMs, Polars, DuckDB, LanceDB, LangGraph…) list every ecosystem they support. An artifact files each one under **the ecosystem where it was actually used**: LanceDB found in `Cargo.toml` goes under Rust.
- **Servers, services and tools you run or connect to** (PostgreSQL, Redis, Docker, CI, cloud, SaaS) go under **`shared`**. Their client packages in any language (`pg`, `asyncpg`) count as evidence that you use the service.

### Relations

| Relation | Meaning | Direction |
|---|---|---|
| same function | Technologies in the same row are related through the matrix itself | implicit |
| `alternative_to` | Fills the same role and could replace it, even across ecosystems (Axum ↔ FastAPI) | symmetric: declare it once and the build mirrors it |
| `built_on` | Uses it underneath, so experience implies some exposure (Next.js → React) | directional |

### Example entry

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
    imports: [lancedb]
  homepage: https://lancedb.com
  source: manual
```

## Using the data

You don't need any of the tooling to use Taxonom. Read **`dist/taxonom.json`**: a single file with `taxonom_version`, `domains`, `languages`, `ecosystems`, `functions`, `technologies` and `vendor`. Relations are already mirrored, and it validates against the schemas in `schema/`.

Pin a version. Every Stackistiq artifact records the `taxonom_version` it was built with.

## Repository layout

```
data/                  source of truth (YAML)
  technologies/        one file per ecosystem; the file is for grouping only
  languages.yml        generated from Linguist
  utilities.yml        known-but-hidden packages
schema/                JSON Schemas for every data file
dist/taxonom.json      built bundle for consumers
tools/                 build + Linguist import (TypeScript, runs in Docker)
```

## Development

Everything runs in Docker, so the only thing you need installed is Docker.

```sh
docker compose run --rm tools                         # validate + build dist/taxonom.json
docker compose run --rm tools node build.ts --check   # validate only
docker compose run --rm tools npm run import          # regenerate data/languages.yml from the pinned Linguist commit
docker compose run --rm tools npx tsc -p .            # type-check the tooling
```

The build fails if any reference (`domain`, `parent`, `group`, `languages`, `ecosystems`, `functions`, `alternative_to`, `built_on`) points to an id that doesn't exist.

## Contributing

Missing a technology, or think one is in the wrong row or column? Open an issue or a pull request.

- **Adding a technology:** add it to the file for its main ecosystem in `data/technologies/` (`shared.yml` for services). Use a lowercase id (`^[a-z0-9]+(-[a-z0-9]+)*$`) that's unique across all files, and give it the **most specific** function. Use `source: manual`.
- **Fixing an entry:** edit it in place. That includes entries marked `source: stack-analyser`, which were seeded once and are now ordinary data.
- **Utilities:** a general-purpose package that shouldn't appear on the matrix (serialisation, error types, type stubs) goes in `data/utilities.yml`.
- **Languages:** `data/languages.yml` is generated from Linguist, so don't edit it by hand.
- **Before opening a PR:** run the build so validation passes.

Contributions are accepted under the Apache License 2.0 (its section 5), so no CLA is needed. Fuller contribution guidelines and a code of conduct will follow as the project opens up.

## Status

This is a proof of concept. The software domain is populated, with about 720 technologies across JavaScript/TypeScript, Python, Rust, Go, the JVM, PHP, Ruby and shared services. Other professions come later on the same schema. Ids and file formats may still change before 1.0, and published versions are tracked in `VERSION`.

## Acknowledgements

Taxonom builds on two MIT-licensed projects:
- [GitHub Linguist](https://github.com/github-linguist/linguist): language definitions, regenerated from a pinned commit.
- [specfy/stack-analyser](https://github.com/specfy/stack-analyser): the initial set of technology entries (marked `source: stack-analyser`), imported once and maintained here since.

Their license notices are reproduced in [NOTICE](NOTICE).

## License

[Apache License 2.0](LICENSE). Data derived from upstream projects keeps its original MIT notices; see [NOTICE](NOTICE).
