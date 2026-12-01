---
name: stackistiq-extract
description: Builds a stackistiq stack matrix (stackistiq.json) from the user's local project folders. It finds the technologies used across any number of repositories and places each one on an ecosystem × function matrix with evidence. Use when the user wants to map their tech stack or software experience across projects, create or update a stackistiq artifact, or produce an embeddable stack matrix for a profile, CV or portfolio.
license: Apache-2.0 (see LICENSE and NOTICE in this folder).
---

# stackistiq-extract: local folders → stackistiq.json

The output is a **stackistiq artifact**: a JSON file listing which technologies were used, in which ecosystem (column) and for which function (row), with evidence from the scanned projects. `artifact.schema.json` (next to this file) is the contract. `taxonom.json` is the pinned taxonomy that defines the valid ids.

Everything runs locally. Never upload the user's code or the scan report anywhere.

## 1. Agree on the inputs

Ask which folders to scan. Any number is fine: a folder of many repositories, single repositories, or sub-folders. The scanner de-duplicates nested folders, repeated folders and clones of the same repository.

Also ask:
- **Title:** the label shown on the matrix, e.g. their name or handle. Optional.
- **Project names:** whether they should be hidden (`--anonymise`). Suggest hiding them when private client or employer work is involved.

## 2. Run the scanner

Run the bundled scripts with the Python available to you. Find it by trying `python3 --version`, then `python --version`, then `py -3 --version` on Windows. Use the first that reports 3.12 or newer, written `<python>` below. Don't use Docker or install anything.

| Environment | What to do |
|---|---|
| Python ≥ 3.12 (most agent sandboxes and dev machines) | `<python> <skill-dir>/scripts/scan.py FOLDER [FOLDER ...] --out stackistiq.json --report scan-report.json [--label "Name"] [--anonymise]` |
| Chat sandbox without the user's disk | Ask the user to upload a **zip** of the folders, then run the same command with `upload.zip` in place of the folders |
| No Python ≥ 3.12 | Follow **Manual fallback** below |

`scan.py` uses only the Python standard library. `git`, if present, is used to recognise the same repository in two places.

## 3. Review with the user

Read `scan-report.json`. It's local only and contains absolute paths.

1. List the projects found. Mention any `notes`, such as merged duplicates or skipped nested folders, and any project marked `truncated` (very large; partially scanned).
2. Summarise the matrix by function, then ecosystem, using names from `taxonom.json`. Point out entries with `source: built_on`; they are inferred, e.g. React from Next.js.
3. Ask the user whether anything is wrong. A dependency might have been tried once, or only be used in tests or examples. Remove those entries from `stackistiq.json` only with the user's agreement.

## 4. Classify what the scanner missed

`unmatched_dependencies` in the report lists packages with no Taxonom match. For the notable ones only (skip small utilities):

- **If it clearly is a technology already in `taxonom.json`** (check `name` and `aliases`; e.g. a renamed or scoped package), add an entry:
  - `source: "agent"` and `confidence: "medium"`.
  - A `note` that explains the match.
  - `package` evidence with the manifest location, e.g. `"ref": "pyproject.toml#project.dependencies.foo"`.
  - Place it by the usual rules: libraries go under the ecosystem of the manifest they came from; servers and services go under `shared`. Use one of the technology's `functions`.
- **If it isn't in Taxonom at all,** never invent an id. List these to the user as **Taxonom candidates**: suggestions for the taxonomy, not part of the artifact.

## 5. Finish

- `stackistiq.json` must validate against `artifact.schema.json`.
  - Evidence `ref`s are relative to the project root and never absolute paths.
  - Every `technology`, `ecosystem` and `function` is an id from `taxonom.json`.
- Render it:
  ```
  <python> <skill-dir>/scripts/render.py stackistiq.json [--out-dir .] [--title "Name"] [--no-rollup]
  ```
  This writes `stackistiq.svg`, which follows the viewer's light or dark theme, and `stackistiq.md`, which holds a Markdown embed, an HTML embed and a plain-text table. Without Python, write the plain-text table yourself from the artifact.
- Tell the user where the files are. To show the matrix on a GitHub profile, they commit `stackistiq.svg` next to the README and paste the Markdown embed.
- Remind them that `scan-report.json` holds local paths and shouldn't be shared.

## Placement rules (also used by the scanner)

- **Libraries used in-process** (frameworks, ORMs, Polars, DuckDB, LanceDB, LangGraph…) go under the ecosystem where they were used: LanceDB found in `Cargo.toml` goes under `rust`.
- **Servers, services and tools you run or connect to** (PostgreSQL, Redis, Docker, CI, cloud, SaaS) go under `shared`. Their client packages are evidence of use.
- **Confidence:** a package or file match is `high`; import-only is `medium`; `built_on` inference is `medium`.

## Manual fallback (no Python ≥ 3.12)

Do what `scan.py` does with your own file tools:

1. **Find projects.** Each git repository is one project; outside git, the top-most folder with a manifest is one. Skip every directory named in `taxonom.json` → `vendor.directories`.
2. **Read the manifests:** `package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`, `Dockerfile`, `compose*.yaml`. Match each dependency against `technologies[*].detect.packages[<registry>]`. Registries are npm, pypi (compare lowercase with `-`/`_`/`.` treated alike), cargo, go, rubygems, composer, and docker (image name without registry host, `library/` or tag).
3. **Check files.** Match `technologies[*].detect.files` globs against project files.
4. **Add inferences.** For each detected technology, add its `built_on` technologies that weren't detected themselves, with `source: "built_on"`.
5. **Write the artifact.**
   - Fill in `artifact_version: "0.1"`, `taxonom_version` from `taxonom.json`, `generated_at` (UTC), `projects` and `entries`, following `artifact.schema.json`.
   - Fingerprint each project with `path-hash`: the first 32 hex characters of the SHA-256 of its absolute path.
