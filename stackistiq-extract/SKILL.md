---
name: stackistiq-extract
description: Builds a stackistiq stack matrix (stackistiq.json) from the user's local project folders. It finds the technologies the code actually uses across any number of repositories, places each one on an ecosystem × function matrix with evidence, and records lines of code per language and commit counts per project and repository, optionally for the user's own commits only. Use when the user wants to map their tech stack or software experience across projects, create or update a stackistiq artifact, or produce an embeddable stack matrix for a profile, CV or portfolio.
license: Apache-2.0 (see LICENSE and NOTICE in this folder).
---

# stackistiq-extract: local folders → stackistiq.json

The output is a **stackistiq artifact**: a JSON file listing which technologies were used, in which ecosystem (column) and for which function (row), with evidence from the scanned projects, plus lines of code per language and commit counts for each project folder. `artifact.schema.json` (next to this file) is the contract. `taxonom.json` is the pinned taxonomy that defines the valid ids.

Line counts, commits and use evidence help the user review what goes into their matrix. They are not scores: two people who report the same stack match the same way, whether or not one of them can share code.

Everything runs locally. Never upload the user's code or the scan report anywhere.

## 1. Agree on the inputs

Ask which folders to scan. Any number is fine: a folder of many repositories, single repositories, or sub-folders.
- **Each folder given is a top of the project tree.** Folders and repositories inside it become its branches, so a folder holding several repositories is one project with those repositories under it.
- A folder given inside another given folder keeps its place in that tree.
- Folders given side by side stay separate: the scanner never adds a parent folder the user didn't give.
- Overlapping folders and clones of the same repository are scanned once.

Also ask:
- **Title:** the label shown on the matrix, e.g. their name or handle. Optional.
- **Project names:** whether they should be hidden (`--anonymise`). Suggest hiding them when private client or employer work is involved.
- **Own work only:** whether the matrix should cover only their own commits in shared repositories. If so, follow step 2b.

## 2. Run the scanner

Run the bundled scripts with the Python available to you. Find it by trying `python3 --version`, then `python --version`, then `py -3 --version` on Windows. Use the first that reports 3.12 or newer, written `<python>` below. Don't use Docker or install anything.

| Environment | What to do |
|---|---|
| Python ≥ 3.12 (most agent sandboxes and dev machines) | `<python> <skill-dir>/scripts/scan.py FOLDER [FOLDER ...] --out stackistiq.json --report scan-report.json [--label "Name"] [--anonymise]` |
| Chat sandbox without the user's disk | Ask the user to upload a **zip** of the folders, then run the same command with `upload.zip` in place of the folders. A zip without `.git` folders has no commit history, so step 2b doesn't apply |
| No Python ≥ 3.12 | Follow **Manual fallback** below |

`scan.py` uses only the Python standard library. `git`, if present, is used to read history and to recognise the same repository in two places. The scan reads source files to check which technologies the code actually uses and to count lines of code.

### 2b. Own work only

1. List the identities first; this reads only git history, not the code:
   ```
   <python> <skill-dir>/scripts/scan.py FOLDER [FOLDER ...] --list-identities --report identities.json
   ```
2. Show the user the names and emails in `identities.json`, with commit counts, and ask which are theirs. People often have several: work, personal, and GitHub `noreply` addresses.
   - Each count is exactly what a scan with that identity alone would count: only commits touching the given folders, each counted once across clones.
   - Identities with no such commits aren't listed. The report says how many were left out.
   - Each identity has a `select` value: the exact string to pass to `--contributor`. That is its email, or `name:<Name>` when it has no email (`email:<address>` for an address that itself starts with `name:` or `email:`).
3. Run the scan once with each chosen identity's `select` value. Always use the `--contributor=VALUE` form, so values starting with `-` work:
   ```
   <python> <skill-dir>/scripts/scan.py FOLDER [FOLDER ...] --contributor=VALUE [--contributor=VALUE ...] --out stackistiq.json --report scan-report.json [--label "Name"] [--anonymise]
   ```

What counts:
- **Commits:** the ones they authored or co-authored (a `Co-authored-by` trailer).
- **Lines of code:** surviving lines whose `git blame` author they are at the current commit.
  - A line a bot only edited, such as a version bump, stays with its human author.
  - A line a bot added belongs to nobody.
- **Technologies:** these count when they introduced the fact that supports them: the import, the command, the configuration key or the dependency declaration.
  - Editing someone else's file doesn't make its imports theirs.
  - These keep the original introducer: reformatting, version bumps, moving a dependency to another section, renaming or moving a file, and moving the line that states the fact into another file (even one that already used the technology). Copying nearby lines, such as a licence header, moves nothing, and neither does a comment or docstring that only mentions the package. Each occurrence (one whole statement) is followed on its own, however many a file holds, so a moved statement keeps its own author through any number of moves, and a file's technology counts for everyone whose statement survives in it. Comments and layout don't change whose a statement is, even with several statements on one line. Where ownership can't be told apart, every plausible person is credited, the same whatever the files are called. A commit that adds more copies than it removes credits its author beside the original, whatever the line's length; a copy whose source keeps it is the copier's, a byte-identical file copy the original's. A clean merge keeps whoever wrote each line, on either branch.
  - Whoever makes a fact true again is credited: reverting a revert, uncommenting, or un-vendoring a file through `.gitattributes`.
  - An import of the project's own module (a local `fastapi.py`, a workspace package, a tsconfig alias), resolved as TypeScript and the package managers do, isn't a third-party technology. Only the tsconfig or jsconfig whose project holds the file applies (as TypeScript's language service decides, `outDir` excluded and `checkJs` counting as `allowJs`), the package manager the project uses reads its own workspace list (another manager's file is never read), and a workspace's packages are local only inside that workspace. A file that decides it but can't be read leaves the import unknown.
- **Bots** are never credited, even when a `.mailmap` maps a bot to a person, unless the user selected the bot's own identity.
- **Clones and copies of one project** share one identity map, so a commit has the same author everywhere. The most recent history's `.mailmap` wins. If diverged copies map the same identity differently, only that person's part is flagged as unknown, never guessed: the commit's other authors keep theirs. A commit present in several of them is counted once, in the first folder (by path) where it qualifies.
- **Only the scanned commit counts.** Membership, identities (`.mailmap`), `.gitattributes`, `.git-blame-ignore-revs` and history are read from that commit, never from staged or uncommitted changes, or from the user's global git config.
- **Unreadable is never empty.** The scanner never fetches or writes. When Git can't read what attribution needs, the result is shown as incomplete. This covers a partial clone missing objects, an unreadable repository, a file over the size cap in an old version, and a shallow clone's cut.
  - Evidence it couldn't attribute keeps `use: not_checked` and a reason in the report.
  - A repository it couldn't fully read, or whose diverged copies disagree about someone's identity (`identity_conflict`), keeps its folders and is marked `incomplete`, and the renderers show "≥".
  - Mention these flags in the review; don't drop them.

Attribution reads history with `git blame` and the files' earlier versions, so it takes longer on large repositories.

Folders outside git can't be attributed. They are kept, and shown separately as "Not attributable to selected contributors".

## 3. Review with the user

Read `scan-report.json`. It's local only: it contains absolute paths and, for 2b, names and email addresses.

1. **Show the project tree** with lines of code per language and commits / merges for each project and repository. Mention any `notes`, such as merged duplicate checkouts, and anything counted partially: skipped files, shallow clones, unattributed lines.
2. **Summarise the matrix** by function, then ecosystem, using names from `taxonom.json`. Point out:
   - observations with `source: built_on`, which are inferred (e.g. React from Next.js);
   - observations flagged by the use check:
     - **`use: not_found`:** declared, but no import, command or configuration shows the code using it. It may be a leftover dependency.
     - **`use: not_checked`:** the scanner can't check use for it (e.g. JVM, PHP or Ruby packages, or a Python package whose module name it can't be sure of).

   The report gives the reason for each.
3. **Never remove or rewrite entries.** The artifact is self-reported, and editing it is the user's job, done later by them. If they say something is wrong, point them to the flag or evidence that shows it.
4. **Go through what the scanner left out for review:**
   - **`unplaced`:** evidence that doesn't say which ecosystem it belongs to, e.g. a `.proto` file for Protobuf, which several languages use. Ask the user which language they used it from.
   - **`unconfirmed_pins`:** packages from a frozen requirements file (`pip freeze`) that the Python code never imports. Most are dependencies of dependencies. Ask the user whether they chose any of them directly, e.g. a CLI such as `uvicorn`.

   For each one the user confirms, add an observation following **Placement rules**:
   - `source: "agent"` and `confidence: "medium"`;
   - the project from the report;
   - the ecosystem the user named;
   - the reported evidence;
   - a `note`.

   Add it to the existing entry for that technology, ecosystem and function, or create the entry.

With 2b, everything in the report was already limited to the selected contributors' work, so additions stay within their own work too.

## 4. Classify what the scanner missed

`unmatched_dependencies` in the report lists packages with no Taxonom match. For the notable ones only (skip small utilities):

- **If it clearly is a technology already in `taxonom.json`** (check `name` and `aliases`; e.g. a renamed or scoped package), add an observation:
  - `source: "agent"` and `confidence: "medium"`.
  - A `note` that explains the match.
  - `package` evidence with the manifest location relative to the project folder, e.g. `"ref": "pyproject.toml#project.dependencies.foo"`.
  - Place it by the usual rules: libraries go under the ecosystem of the manifest they came from; servers and services go under `shared`. Use one of the technology's `functions`.
- **If it isn't in Taxonom at all,** never invent an id. List these to the user as **Taxonom candidates**: suggestions for the taxonomy, not part of the artifact.

## 5. Finish

- `stackistiq.json` must validate against `artifact.schema.json`.
  - Evidence `ref`s are relative to the observation's project folder and never absolute paths.
  - Every `technology`, `ecosystem` and `function` is an id from `taxonom.json`.
  - Agent observations have no `use` field.
- Render it:
  ```
  <python> <skill-dir>/scripts/render.py stackistiq.json [--out-dir .] [--title "Name"] [--no-rollup] [--no-summary]
  ```
  This writes `stackistiq.svg`, which follows the viewer's light or dark theme, and `stackistiq.md`, which holds a Markdown embed, an HTML embed and plain-text tables. Both show the matrix and a summary of lines of code and commits per project. Without Python, write the plain-text matrix table yourself from the artifact.
- Tell the user where the files are. To show the matrix on a GitHub profile, they commit `stackistiq.svg` next to the README and paste the Markdown embed.
- Remind them that `scan-report.json` (and `identities.json`) hold local paths and identities and shouldn't be shared.

## Placement rules (also used by the scanner)

- **One entry per ecosystem where it was used.** A technology's `ecosystems` in `taxonom.json` lists where it *can* be used. It is never a list to fill in.
  - LanceDB found in `Cargo.toml` goes under `rust` and nowhere else.
  - If a `pyproject.toml` also uses it, that is a separate `python` entry.
  - Each observation's evidence comes only from its own ecosystem: the manifest's registry, or the language of the source file.
- **One observation per project folder.** Evidence from two projects becomes two observations of the same entry.
- **Libraries used in-process** (frameworks, ORMs, Polars, DuckDB, LanceDB, LangGraph…) go under the ecosystem where they were used.
- **Servers, services and tools you run or connect to** (PostgreSQL, Redis, Docker, CI, cloud, SaaS) go under `shared`. Their client packages are evidence of use.
- **Can't tell which ecosystem:** don't guess. Ask the user.
- **Only direct dependencies:**
  - never lockfiles;
  - never dependencies of dependencies (go.mod `// indirect`, requirements pins marked `# via <package>`, Maven `dependencyManagement`).
- **Actual use:** a declared dependency is flagged, not dropped, when the code shows no use of it.
  - `found` needs a positive signal: an import, the tool run as a command in scripts, CI, a Makefile or hooks, its configuration section or file, or a service's container image.
  - `not_found` means every check ran and found nothing.
  - `not_checked` means it couldn't be checked.
- **Confidence:** a package, file, configuration or command match is `high`; import-only is `medium`; `built_on` inference is `medium`.

## Manual fallback (no Python ≥ 3.12)

Do what `scan.py` does with your own file tools. Lines of code and commit counts need the script, so leave them out.

1. **Build the project tree.** Each folder the user gave is a top `projects` node. Each git repository inside it, or outside git the top-most folder with a manifest, is a `repos` entry with a node of its own; folders between a given folder and a repository are nodes without `repo`. Skip every directory named in `taxonom.json` → `vendor.directories`.
2. **Read the manifests:** `package.json`, `pyproject.toml`, `requirements*.in` / `requirements*.txt`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`, `Dockerfile`, `compose*.yaml`.
   - Match each dependency against `technologies[*].detect.packages[<registry>]`. Registries are npm, pypi (compare lowercase with `-`/`_`/`.` treated alike), cargo, go, rubygems, composer, and docker (image name without registry host, `library/` or tag).
   - Read only direct dependencies; never lockfiles. Skip go.mod lines marked `// indirect`.
   - In a compiled requirements file, skip pins whose `# via` names only other packages. Prefer the `.in` file when there is one.
   - In a `pip freeze` list, keep a pin only if the code imports it.
3. **Check files.** Match `technologies[*].detect.files` globs against project files.
4. **Check use.** Look for an import of each matched package, a command that runs it, or its configuration. Set `use: "found"` when you see one; otherwise `"not_checked"`.
5. **Place.** For each match, make one observation per project under the ecosystem where it was found:
   - the registry's ecosystem for a package (npm → `javascript`, pypi → `python`, cargo → `rust`, docker → `shared`);
   - the file's language for a file match.

   Keep only that ecosystem's evidence. A service goes under `shared`. A technology with a single ecosystem goes there. When neither tells you, ask the user instead of copying the match to the technology's other ecosystems.
6. **Add inferences.** For each observation, add its `built_on` technologies in the same ecosystem (or the base's only ecosystem) with `source: "built_on"` in the same project, unless that technology was detected there itself.
7. **Write the artifact.**
   - Fill in `artifact_version: "0.1"`, `taxonom_version` from `taxonom.json`, `generated_at` (UTC), `repos`, `projects`, `commits: []` and `entries`, following `artifact.schema.json`.
   - Fingerprint each repository with `path-hash`: the first 32 hex characters of the SHA-256 of its sorted relative file paths, one per line. Never hash the absolute path. Use `history: "none"` and `scope: "all"`.
