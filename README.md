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
| [**stackistiq-extract**](#the-stackistiq-extract-skill) | An agent skill that reads your local projects and writes your stack matrix (`stackistiq.json`), with lines of code and commits per project, plus an embeddable SVG |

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
| Languages | `data/languages.yml` | Generated from GitHub Linguist (programming and markup languages), with comment and string syntax from tokei, or scc where tokei has none; used for lines of code |
| Language heuristics | `data/heuristics.yml` | Generated from GitHub Linguist: content rules that settle extensions several languages share (`.m`, `.h`, `.rs`…) |
| Language statistics | `data/stats.yml` | Generated from GitHub Linguist: vendored and documentation paths that line counts leave out |
| Vendor exclusions | `data/vendor.yml` | Folders scanners skip (`node_modules`, `target`, …) and how generated files are recognised |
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

A project that uses LanceDB only from Python produces a single artifact entry, under Python, with one observation for that project:

```json
{
  "technology": "lancedb",
  "ecosystem": "python",
  "function": "vector-search",
  "observations": [
    {
      "project": "notes-search",
      "source": "detected",
      "confidence": "high",
      "use": "found",
      "evidence": [
        { "kind": "package", "ref": "pyproject.toml#project.dependencies.lancedb" },
        { "kind": "import", "ref": "search/index.py" }
      ]
    }
  ]
}
```

## Using the data

You don't need any of the tooling to use Taxonom. Read **`stackistiq-extract/taxonom.json`**: a single file with `taxonom_version`, `domains`, `languages`, `ecosystems`, `functions`, `technologies`, `utilities`, `vendor` and `stats`. Relations are already mirrored, and it validates against the schemas in `schema/`.

Pin a version. Every Stackistiq artifact records the `taxonom_version` it was built with.

## The stackistiq-extract skill

**Different stacks. Shared experience.**

stackistiq-extract is an agent skill that reads your local projects and writes your **stack matrix**: a portable artifact (`stackistiq.json`) showing which technologies you've used, in which ecosystem, and for what. Every entry carries evidence, and everything runs on your machine. Each project in the artifact also shows its lines of code per language, and its commits and merges, so you can see what each part of the matrix rests on.

### What you get

```
                     JavaScript / TypeScript   Python    Rust      Shared
Backend              —                         FastAPI   Axum      —
Frontend             Next.js, React*           —         —         —
Data                 —                         Polars    —         —
Databases            —                         DuckDB    LanceDB   PostgreSQL
Infrastructure       —                         —         —         Docker
                                                         * inferred from Next.js

Project              Code     Languages                Commits   Merges
code                 4.4k     Rust, Python, TypeScript     221       16
  atlas-api          3.1k     Rust, TypeScript             155       11
  notes-search       1.3k     Python                        66        5
```

FastAPI and Axum share a row: different stacks, shared experience. Behind every cell is evidence, such as `Cargo.toml#dependencies.axum` or `src/routes/mod.rs`, so the matrix can be checked rather than just believed. Line counts and commits help you review that evidence. They aren't a score: two people who report the same stack match the same way, whether or not one of them can share code.

### Quick start

1. **Install the skill.** Copy the `stackistiq-extract/` folder into your agent's skills directory (for Claude Code, `~/.claude/skills/stackistiq-extract/`).
2. **Ask your agent** something like *"Map my stack from ~/code and ~/work/api"*, or *"…only my own commits"*. It runs the scanner, reviews the results with you, and writes `stackistiq.json`.
3. **Embed it.** The skill also renders `stackistiq.svg`, which follows the viewer's light or dark theme. Commit it next to your profile README and paste the Markdown embed from `stackistiq.md`.

You can also run the scripts directly:

```sh
python3 stackistiq-extract/scripts/scan.py ~/code ~/work/api --label "Gustav" --out stackistiq.json --report scan-report.json
python3 stackistiq-extract/scripts/render.py stackistiq.json        # -> stackistiq.svg + stackistiq.md

# only your own work in shared repositories: list the identities, then pick yours
python3 stackistiq-extract/scripts/scan.py ~/code --list-identities --report identities.json
python3 stackistiq-extract/scripts/scan.py ~/code --contributor=me@example.com --contributor=12345+me@users.noreply.github.com --out stackistiq.json --report scan-report.json
```

Both need only a stock **Python 3.12**, the highest version preinstalled across agent sandboxes from different providers.

### How it works

1. **Project tree.** Give it any number of folders or `.zip` files. Each folder you give is the top of a project tree:
   - its repositories, and the folders between them, become branches, so a folder holding several repositories is one project;
   - a folder given inside another keeps its place in that tree;
   - folders given side by side stay separate.
2. **Repositories.** Each git repository is one repository, and nested repositories are separate. Outside git, the top-most folder with a manifest counts as one. Vendored and build folders (`node_modules`, `target`, `.venv`…) are skipped.
3. **De-duplication.** Repositories are fingerprinted by git root commit, falling back to a hash of the origin URL, then a path hash. The same repository cloned twice is scanned once, from one checkout. Overlapping folders are read once.
4. **Detection.** Dependencies in npm, PyPI, Cargo, Go, RubyGems, Composer, NuGet, Maven and Hex manifests, plus Docker images, file patterns and source imports, are matched against Taxonom. Only dependencies you chose directly count:
   - Lockfiles aren't read.
   - Dependencies of dependencies are skipped: go.mod `// indirect`, pins that pip-compile or uv mark `# via <package>`, Maven `dependencyManagement` and Gradle platforms.
   - A frozen `pip freeze` list counts only for packages your Python code imports. The rest are listed for review.
5. **Actual use.** A dependency in a manifest isn't proof of use, so each finding is checked against the code:
   - **`found`:** something positive was seen: an import, the tool run as a command (in package scripts, CI, a Makefile or hooks), its configuration, or a service's container image.
   - **`not_found`:** every check ran and found nothing.
   - **`not_checked`:** there's no reliable way to check, e.g. JVM, PHP and Ruby packages.

   Nothing is dropped because of these flags: they're there for you to review.
6. **Placement.**
   - Libraries go under the ecosystem where you used them: LanceDB in `Cargo.toml` goes under Rust. Each ecosystem gets its own entry with only its own evidence. One use never fills a library's other ecosystems.
   - Each project folder that supports an entry is its own observation, with its own evidence and use flag.
   - Servers and services (PostgreSQL, Docker, CI, cloud) go under Shared.
   - Evidence with no ecosystem of its own (a `.proto` file for a multi-language library) isn't guessed. It's listed for review.
   - `built_on` relations add inferred observations in the same ecosystem and project, e.g. React from Next.js.
7. **Lines of code.** Lines are counted as code, comment or blank with [tokei](https://github.com/XAMPPRocky/tokei)'s language definitions and line model, filled in from [scc](https://github.com/boyter/scc) where tokei has none; in a language with neither, every non-blank line counts as code. An extension several languages share is settled by Linguist's content heuristics or a `linguist-language` override; a file neither settles isn't counted and is reported instead. Two choices differ from tokei: docstrings count as comments, and notebooks count their code cells under the kernel's language. As in [GitHub Linguist](https://github.com/github-linguist/linguist)'s language statistics, vendored, generated and documentation files are left out, and `.gitattributes` `linguist-*` overrides are respected. Each file is counted once, in the deepest project folder that holds it.
8. **Commits.** Commits and merge commits are counted separately, from the history behind the current commit. They're grouped by the project folders each commit touched, so a commit that touches two folders counts once in their parent.
9. **Own work only (optional).** With `--contributor`:
   - commits count if one of your identities authored or co-authored them;
   - lines of code are the surviving lines that `git blame` attributes to you at the current commit;
   - technologies count when you introduced the fact that supports them: the import, command, configuration key or dependency declaration. The scanner re-reads each earlier version of the file with the same extractor and walks back to the commit that made the fact true. Reformatting, version bumps, trailing commas, moving a dependency to another section, and renaming or moving a file don't change who introduced it. Reverting a revert, or uncommenting, credits whoever made the fact true again.

   Moving the line that states a fact into another file, even one that already used the technology, keeps every original author (copying nearby lines such as a licence header, or a docstring that only mentions a package, moves nothing). Every occurrence of a fact, one whole statement however many lines it takes, is followed on its own through history, however many a file holds, so each import keeps its own author however often it is moved, and a file's technology counts for everyone whose statement survives in it. Statements are told apart by their text without comments or layout, even when several share a line: adding a comment or reflowing an import doesn't change whose it is. Where it can't be told which of several people wrote an occurrence, every plausible one is credited, the same way whatever the files are called: the result is a first draft you can edit. When a commit adds more copies of a line than it removes, its author is credited beside the original, for any line length; copying a line whose source keeps it is the copier's, while a byte-identical copy of a whole file is the original's. A clean merge keeps whoever wrote each line, on either branch. Whoever makes a fact true again is credited: reverting a revert, uncommenting, or un-vendoring a file through `.gitattributes`. Imports of the project's own modules aren't counted as third-party technologies, judged by the project's layout at the time each import was written, and resolved as TypeScript and the package managers resolve them: only the tsconfig or jsconfig whose project holds a file applies (its `include`, `exclude` with `outDir` excluded by default, `allowJs` or `checkJs`, `references`, and the files its own files import, each import resolved to the one module TypeScript picks, a folder's `package.json` entry point before its `index` file), the package manager a project uses reads its own workspace list by its own rules (another manager's file is never read), and a workspace's packages aren't visible to a project outside it. When a file that decides this can't be read, as in a partial clone, the import is flagged as unknown, never guessed.

   Bots are never credited. A line a bot only edited stays with its human author; a line a bot added belongs to nobody. An identity you select is never treated as a bot.

   Only the scanned commit counts. Identities (`.mailmap`), attributes, `.git-blame-ignore-revs` and folder membership come from it, never from staged or uncommitted changes, or from your global git config. If diverged clones' `.mailmap` files map someone to different people, only that person's part is unknown; the commit's other authors keep theirs.

   The scanner never fetches or writes. Anything Git can't read is shown as incomplete, never as empty:
   - evidence it couldn't attribute is flagged `not_checked`;
   - a repository it couldn't fully read, such as a partial clone missing objects, or one whose identities conflict as above, is marked `incomplete`, and its numbers show as "≥".

   Folders outside git can't be attributed, so they are shown separately.
10. **Review.** The agent walks you through the result and the flags, and adds what the scanner couldn't place, such as notable dependencies it missed. It never removes or rewrites entries: editing the artifact is up to you.
11. **Render.** `render.py` draws a simple matrix SVG, a summary of lines of code and commits per project, and Markdown tables, all from the artifact.

### Build your own renderer

`render.py` is deliberately basic. The artifact format is open: [`schema/artifact.schema.json`](schema/artifact.schema.json) defines it, and display names for technologies, ecosystems, functions and languages come from `stackistiq-extract/taxonom.json`. Anyone can build their own visualisation on top: a different layout, an interactive page, a CV section. Contributions that improve `render.py` are welcome too.

### Privacy

- The skill never uploads code and never uses the network.
- `stackistiq.json` contains no absolute paths, only paths relative to each project folder, and never contributor names or email addresses. With `--anonymise`, project names are hidden too.
- `scan-report.json` and `identities.json` hold local paths and, when you choose your own work, names and email addresses from git history. They're for the agent's review. Keep them to yourself.

## Repository layout

```
data/                  source of truth (YAML)
  technologies/        one file per ecosystem; the file is for grouping only
  languages.yml        generated from Linguist + tokei + scc
  heuristics.yml       generated from Linguist: content rules for shared extensions
  stats.yml            generated from Linguist: paths left out of line counts
  utilities.yml        known-but-hidden packages
schema/                JSON Schemas for every data file, plus artifact.schema.json (the artifact contract)
stackistiq-extract/    the distributable skill (folder name = skill name)
  SKILL.md             instructions the agent follows
  scripts/             Python 3.12 standard library only
    scan.py            the scanner's command line: project tree, detection, artifact and report
    inventory.py       the files of each repository (working tree or a fixed commit)
    loc.py             lines of code
    usage.py           actual-use evidence: imports, commands, configuration
    history.py         commits, identities and git blame attribution
    manifests.py       manifest parsers
    taxonomy.py        lookups over taxonom.json
    gitcmd.py          read-only git commands
    render.py          basic SVG + Markdown renderer
  taxonom.json         the built bundle for consumers (written by the build)
  artifact.schema.json, LICENSE, NOTICE   copied in by the build
examples/              example artifact
tests/                 scanner, line-count, history and renderer tests
tools/                 build + Linguist and tokei import (TypeScript, runs in Docker)
```

## Development

Everything runs in Docker, so the only thing you need installed is Docker. The skill itself never uses Docker.

```sh
docker compose run --rm tools                         # validate + build stackistiq-extract/taxonom.json
docker compose run --rm tools node build.ts --check   # validate only
docker compose run --rm tools npm run import          # regenerate the generated data files from the pinned Linguist, tokei and scc commits
docker compose run --rm tools npx tsc -p .            # type-check the tooling
docker compose run --rm test                          # scanner, line-count, history + renderer unit tests (Python 3.12)
docker compose run --rm -v "$HOME/code:/in/code:ro" scan /in/code   # try the scanner in a clean Python 3.12
docker compose run --rm render                        # out/stackistiq.json -> out/stackistiq.svg + .md
```

The build fails if any reference (`domain`, `parent`, `group`, `languages`, `ecosystems`, `functions`, `alternative_to`, `built_on`) points to an id that doesn't exist.

## Contributing

Missing a technology, or think one is in the wrong row or column? Open an issue or a pull request.

- **Adding a technology:** add it to the file for its main ecosystem in `data/technologies/` (`shared.yml` for services). Use a lowercase id (`^[a-z0-9]+(-[a-z0-9]+)*$`) that's unique across all files, and give it the **most specific** function. Use `source: manual`.
- **Fixing an entry:** edit it in place. That includes entries marked `source: stack-analyser`, which were seeded once and are now ordinary data.
- **Utilities:** a general-purpose package that shouldn't appear on the matrix (serialisation, error types, type stubs) goes in `data/utilities.yml`.
- **Languages:** `data/languages.yml`, `data/stats.yml` and `data/heuristics.yml` are generated from Linguist, tokei and scc, so don't edit them by hand.
- **Before opening a PR:** run the build so validation passes.

### The scanner and skill

- **Wrong or missing detection:** include the manifest snippet (e.g. the `dependencies` block), what was detected, and what you expected. Don't paste private code.
- **Scanner errors:** include the command, the Python version and the error output. Redact absolute paths if they're private.
- **Format questions:** open an issue describing the use case. Changes to the artifact schema affect every tool that reads it.
- **Standard library only.** The scripts in `stackistiq-extract/scripts/` must run on a stock Python 3.12, the highest version preinstalled across agent sandboxes. No third-party imports.
- **Safety:** never execute code from scanned projects, never use the network, and never write absolute paths into the artifact.
- **Tests:** every new manifest parser or behaviour gets a test in `tests/` (`test_scan.py`, `test_loc.py`, `test_history.py`, `test_render.py`), using fixtures built at runtime.
- **Third-party code:** call out any code you didn't write yourself in the PR description, with its source, license and copyright holders, and keep its notices.

Contributions are accepted under the Apache License 2.0 (its section 5), so no CLA is needed. Fuller contribution guidelines and a code of conduct will follow as the project opens up.

## Status

This is a proof of concept. The software domain is populated, with about 720 technologies across JavaScript/TypeScript, Python, Rust, Go, the JVM, PHP, Ruby and shared services. Other professions come later on the same schema. Ids and file formats may still change before 1.0, and published versions are tracked in `VERSION`. The artifact format is at version `0.1` and may change before 1.0; the version is recorded in every artifact.

## Acknowledgements

Taxonom builds on four open projects:
- [GitHub Linguist](https://github.com/github-linguist/linguist) (MIT): language definitions, content heuristics, and the vendored, documentation and generated-file rules used for line counts, regenerated from a pinned commit.
- [tokei](https://github.com/XAMPPRocky/tokei) (MIT or Apache-2.0): comment and string syntax for counting lines of code, regenerated from a pinned commit, and the line model the scanner follows.
- [scc](https://github.com/boyter/scc) (MIT): comment and string syntax for languages tokei doesn't define, regenerated from a pinned commit.
- [specfy/stack-analyser](https://github.com/specfy/stack-analyser) (MIT): the initial set of technology entries (marked `source: stack-analyser`), imported once and maintained here since.

Their license notices are reproduced in [NOTICE](NOTICE).

## License

[Apache License 2.0](LICENSE), covering the data, the artifact format, the skill and the tooling. Data derived from upstream projects keeps its original notices; see [NOTICE](NOTICE).

**Your artifacts are yours.** The `stackistiq.json` files you generate are your own data.
