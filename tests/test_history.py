# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/history.py. Repositories are built in temp folders at runtime,
with fixed identities and dates. Run in Docker: docker compose run --rm test"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import gitcmd  # noqa: E402
import scan  # noqa: E402
import history  # noqa: E402
import loc  # noqa: E402
import usage  # noqa: E402
from history import Commit  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

BUNDLE = json.loads((ROOT / "stackistiq-extract" / "taxonom.json").read_text(encoding="utf-8"))
TAX = Taxonomy(BUNDLE)
RULES = loc.Rules.from_bundle(BUNDLE)
EXTRACT = scan.fact_extractor(TAX, loc.Syntaxes(TAX.languages), RULES)
LOCATE = scan.fact_locator(TAX, loc.Syntaxes(TAX.languages), RULES)  # every line stating a fact (D40)

HAS_GIT = shutil.which("git") is not None

A = ("Alex Atlas", "a@example.invalid")
B = ("Bea Birch", "b@example.invalid")
BOT = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")
C = ("Cy Cedar", "c@example.invalid")


class Repo:
    """A throwaway repository; every commit gets explicit identities and the next fixed date."""

    def __init__(self, path: Path):
        self.path = path
        self.tick = 0
        path.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")

    def env(self, who=A):
        self.tick += 1
        date = f"2024-01-01T00:{self.tick // 60:02d}:{self.tick % 60:02d}Z"
        return {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": who[0], "GIT_AUTHOR_EMAIL": who[1], "GIT_AUTHOR_DATE": date,
                "GIT_COMMITTER_NAME": who[0], "GIT_COMMITTER_EMAIL": who[1], "GIT_COMMITTER_DATE": date}

    def git(self, *args, who=A) -> str:
        r = subprocess.run(["git", "-C", str(self.path), *args], check=True, env=self.env(who), capture_output=True)
        return r.stdout.decode("utf-8")

    def write(self, rel: str, text: str) -> None:
        p = self.path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))

    def commit(self, who=A, msg="change", files: dict | None = None) -> str:
        for rel, text in (files or {}).items():
            self.write(rel, text)
        self.git("add", "-A", who=who)
        self.git("commit", "-q", "--allow-empty", "-m", msg, who=who)
        return self.head()

    def head(self) -> str:
        return self.git("rev-parse", "HEAD").strip()


def extract(path: str, data: bytes, attrs: dict | None = None):
    """The scan's own fact extraction, as the scan runs it (scan.fact_extractor: usage.file_facts
    with that commit's attributes and Linguist's vendored paths; None over the size cap or for
    a binary version)."""
    return EXTRACT(path, data, attrs or {})


def head_fact(repo: Path, path: str, kind: str, name: str, rev: str = "HEAD", attrs: dict | None = None) -> usage.FactKey:
    """The one fact of `kind` the file states at rev whose key names `name` (npm:express,
    python:fastapi, astro...)."""
    data = subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{path}"], check=True, capture_output=True).stdout
    if attrs is None:  # that revision's .gitattributes, as the HEAD scan reads them
        attrs = gitcmd.check_attr(repo, [path], history.LINGUIST_ATTRS, rev).get(path, {})
    facts = [f for f in extract(path, data, attrs) or () if f.kind == kind and
             (f.key == name or f.key.rsplit(":", 1)[-1] == name or name in f.key.split(","))]
    assert len(facts) == 1, (path, kind, name, sorted(extract(path, data, attrs)))
    return facts[0]


def origin(repo: Path, path: str, kind: str, name: str, rev: str = "HEAD", budget: float = 60.0,
           ignored: frozenset[str] = frozenset()):
    """The commit that made the fact true (D13), a sorted tuple of them when there are several
    (D23), or why nobody can be credited ("why:<reason>")."""
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", rev], check=True, capture_output=True).stdout.decode().strip()
    fact = head_fact(repo, path, kind, name, head)
    out, _ = history.fact_origins(repo, head, history.log_commits(repo, head), {path: [fact]}, extract,
                                  techs=scan.fact_technologies(TAX), budget=budget, ignored=ignored, locate=LOCATE)
    o = out[(path, fact)]
    if o.why:
        return f"why:{o.why}"
    return o.shas[0] if len(o.shas) == 1 else o.shas


def node_of(path: str):
    top = path.split("/", 1)[0]
    return top if top in ("api", "web") else None


def total(groups: list[dict], nodes: set[str]) -> tuple[int, int]:
    """Subtree total as renderers compute it: rows whose projects intersect the subtree."""
    rows = [g for g in groups if nodes & set(g["projects"])]
    return sum(g["commits"] for g in rows), sum(g["merges"] for g in rows)


class PureTest(unittest.TestCase):
    def test_normalise_email(self):
        self.assertEqual(history.normalise_email(" Mixed.Case@Example.Invalid "), "mixed.case@example.invalid")
        self.assertEqual(history.normalise_email("12345+Login@users.noreply.github.com"), "login@users.noreply.github.com")
        self.assertEqual(history.normalise_email("login@users.noreply.github.com"), "login@users.noreply.github.com")
        self.assertEqual(history.normalise_email("12345+x@example.invalid"), "12345+x@example.invalid")

    def test_is_bot(self):
        bot = Commit("0" * 40, (), history.normalise_email(BOT[1]), BOT[0], (), ())
        self.assertTrue(history.is_bot(bot))
        self.assertTrue(history.is_bot(Commit("0" * 40, (), "renovate[bot]@users.noreply.github.com", "Renovate", (), ())))
        self.assertFalse(history.is_bot(Commit("0" * 40, (), A[1], A[0], (), ())))

    def test_bot_identities_from_the_bundled_list(self):
        """D2 (t9 #49): known bots by name or email local part, with or without [bot] or -bot."""
        bots = [("Renovate Bot", "renovate@whitesourcesoftware.com"), ("renovate[bot]", "29139614+renovate[bot]@users.noreply.github.com"),
                ("Someone", "renovate-bot@example.invalid"), ("github-actions", "41898282+github-actions[bot]@users.noreply.github.com"),
                ("GitHub Actions", "actions@example.invalid"), ("snyk-bot", "snyk-bot@snyk.io"), ("pre-commit-ci[bot]", "x@example.invalid"),
                ("Mergify", "noreply@mergify.com"), ("allcontributors[bot]", "x@example.invalid"), ("greenkeeper[bot]", "g@example.invalid"),
                ("dependabot-preview[bot]", "d@example.invalid"), ("Dependabot", "support@github.com")]
        for name, email in bots:
            self.assertTrue(history.is_bot_identity(name, email), (name, email))
        humans = [("Renovation Crew", "crew@example.invalid"), ("Bob", "bob@example.invalid"), ("Abbot Costello", "abbot@example.invalid"),
                  ("Snyker", "snyker@example.invalid"), ("Robot Fan", "robot@example.invalid")]
        for name, email in humans:
            self.assertFalse(history.is_bot_identity(name, email), (name, email))

    def test_automation_emails_and_names_are_bots(self):
        """R5 #20 (t2 #20): the GitHub Actions default identity, and neighbours, are bots; people
        whose local part merely looks like one (action@, actions@ elsewhere) aren't."""
        for name, email in [("GitHub Action", "action@github.com"), ("Someone", "action@github.com"),
                            ("actions-user", "actions@github.com"), ("GitHub Actions", "x@example.invalid"),
                            ("Travis CI", "travis@travis-ci.org"), ("ci", "ACTION@GitHub.com")]:
            self.assertTrue(history.is_bot_identity(name, email), (name, email))
        for name, email in [("Action Jackson", "action@example.invalid"), ("Ana", "actions@example.invalid"),
                            ("Travis", "travis@example.invalid")]:
            self.assertFalse(history.is_bot_identity(name, email), (name, email))

    def test_explicit_selection_beats_the_bot_list(self):
        """D15 (t2 #17): an identity the user selects is never a bot for that scan; the others
        still are."""
        pyup = Commit("1" * 40, (), "pyup@example.invalid", "Pat Pyup", (), ("a",))
        renovate = Commit("2" * 40, (), "renovate@example.invalid", "Renovate Smith", (), ("b",))
        robot = Commit("3" * 40, (), "robot@example.invalid", "Bot", (), ("c",))
        commits = [pyup, renovate, robot]
        self.assertEqual(history.bot_commits(commits), {pyup.sha, renovate.sha})
        self.assertEqual(history.bot_commits(commits, {"pyup@example.invalid"}), {renovate.sha})
        self.assertEqual(history.bot_commits(commits, {"pyup@example.invalid", "renovate@example.invalid"}), set())

    def test_remote_fingerprint_text_has_no_credentials(self):
        """D17: every spelling of a remote gives host/path, without user, password or token."""
        same = ["https://github.com/Org/Repo.git", "https://user:s3cret@github.com/org/repo",
                "https://x-access-token:ghp_abc@github.com/org/repo.git/", "ssh://git@github.com/org/repo.git",
                "git@github.com:org/repo.git", "https://user:pa/ss@github.com/org/repo", "https://github.com/org/repo?token=abc",
                "HTTPS://oauth2:glpat-x@GitHub.com/org/repo#frag"]
        for url in same:
            self.assertEqual(gitcmd.normalise_remote(url), "github.com/org/repo", url)
        for url in same:
            for secret in ("user", "s3cret", "ghp_abc", "pa/ss", "token", "glpat", "oauth2", "x-access"):
                self.assertNotIn(secret, gitcmd.normalise_remote(url), url)

    def test_porcelain_filenames_are_unquoted_bytes(self):
        sha = "1" * 40
        out = (f"{sha} 3 1 1\nauthor x\nfilename \"caf\\351 \\\"q\\\".py\"\n\tline\n").encode()
        hit = history._parse_porcelain(out, frozenset())[1]
        self.assertEqual((hit.sha, hit.line, os.fsencode(hit.path)), (sha, 3, b'caf\xe9 "q".py'))

    def test_parse_blame_marks_shallow_and_boundary(self):
        s1, s2 = "1" * 40, "2" * 40
        out = (f"{s1} 1 1 1\nauthor x\nboundary\nfilename f\n\tone\n"
               f"{s2} 1 2 2\nauthor y\nfilename f\n\ttwo\n{s2} 2 3\n\tthree\n").encode()
        self.assertEqual(history._parse_blame(out, frozenset()), [None, s2, s2])
        self.assertEqual(history._parse_blame(out, frozenset({s2})), [None, None, None])
        self.assertEqual(history._parse_blame(b"", frozenset()), [])

    def test_pathless_commits_count_on_the_given_node(self):
        empty = Commit("a" * 40, ("b" * 40,), "a@example.invalid", "A", (), ())
        merge = Commit("c" * 40, ("a" * 40, "d" * 40), "a@example.invalid", "A", (), ())
        touched = Commit("e" * 40, (), "a@example.invalid", "A", (), ("api/x.py",))
        commits = [empty, merge, touched]
        self.assertEqual(history.commit_groups(commits, node_of),
                         [{"projects": ["api"], "commits": 1, "merges": 0}])
        self.assertEqual(history.commit_groups(commits, node_of, pathless="api"),
                         [{"projects": ["api"], "commits": 2, "merges": 1}])

    def test_identities_count_each_commit_once(self):
        cs = [Commit("1" * 40, (), "a@x", "A", ("b@x",), ("f",), ("B",)),
              Commit("2" * 40, ("0" * 40, "3" * 40), "a@x", "A", (), ("f",)),
              Commit("3" * 40, (), "b@x", "B", ("a@x",), ("f",))]
        self.assertEqual(history.identities(cs), [
            {"name": "A", "email": "a@x", "commits": 2, "merges": 1},
            {"name": "B", "email": "b@x", "commits": 2, "merges": 0}])


@unittest.skipUnless(HAS_GIT, "git not installed")
class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = Repo(self.tmp / "acme")
        self.out = self.tmp / "work"  # temp files go here, outside the repo
        self.out.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def log(self, rev="HEAD", pathspecs=None):
        commits = history.log_commits(self.repo.path, rev, pathspecs)
        self.assertIsNotNone(commits)
        return commits

    # ------------------------------------------------------------ log pass

    def test_mailmap_merges_two_emails_of_one_person(self):
        r = self.repo
        r.commit(A, files={"api/main.py": "x = 1\n"})
        r.commit(("Alex at work", "Alex.Atlas@Work.Example.invalid"), files={"api/main.py": "x = 2\n"})
        r.commit(B, files={"web/app.ts": "let y = 1\n"})
        r.commit(A, files={".mailmap": f"{A[0]} <{A[1]}> <alex.atlas@work.example.invalid>\n"})
        commits = self.log()
        self.assertEqual({c.author for c in commits}, {A[1], B[1]})
        self.assertEqual({c.author_name for c in commits}, {A[0], B[0]})
        self.assertEqual(history.identities(commits), [
            {"name": A[0], "email": A[1], "commits": 3, "merges": 0},
            {"name": B[0], "email": B[1], "commits": 1, "merges": 0}])

    def test_merge_counted_separately_with_first_parent_paths(self):
        r = self.repo
        r.commit(A, files={"api/main.py": "x = 1\n", "web/app.ts": "let y = 1\n"})
        r.git("checkout", "-q", "-b", "side")
        r.commit(B, files={"web/ünï côde.ts": "let z = 1\n"})
        r.git("checkout", "-q", "main")
        r.commit(A, files={"api/main.py": "x = 2\n"})
        r.git("merge", "-q", "--no-ff", "side", "-m", "merge side")
        commits = self.log()
        self.assertEqual(len(commits), 4)
        merge = commits[0]
        self.assertTrue(merge.is_merge)
        self.assertEqual(len(merge.parents), 2)
        self.assertEqual(merge.paths, ("web/ünï côde.ts",))  # first-parent diff: only what the side branch brought
        root = commits[-1]
        self.assertEqual(root.parents, ())
        self.assertEqual(set(root.paths), {"api/main.py", "web/app.ts"})  # the root commit is diffed too
        groups = history.commit_groups(commits, node_of)
        self.assertEqual(groups, [{"projects": ["api"], "commits": 1, "merges": 0},
                                  {"projects": ["api", "web"], "commits": 1, "merges": 0},
                                  {"projects": ["web"], "commits": 1, "merges": 1}])
        self.assertEqual(total(groups, {"api", "web"}), (3, 1))

    def test_coauthored_commit_counts_once(self):
        r = self.repo
        r.commit(B, files={".mailmap": f"{B[0]} <{B[1]}> <bea@old.example.invalid>\n"})
        r.commit(A, msg="Add api and web\n\nCo-authored-by: Bea B <Bea@Old.Example.invalid>\n",
                 files={"api/main.py": "x = 1\n", "web/app.ts": "let y = 1\n"})
        commits = self.log()
        shared = commits[0]
        self.assertEqual(shared.author, A[1])
        self.assertEqual(shared.coauthors, (B[1],))  # trailer email resolved through the mailmap
        self.assertEqual(shared.coauthor_names, (B[0],))
        for emails in ({A[1]}, {B[1]}, {A[1], B[1]}):
            groups = history.commit_groups(commits, node_of, lambda c: history.selected(c, emails))
            self.assertEqual(groups, [{"projects": ["api", "web"], "commits": 1, "merges": 0}], emails)
            self.assertEqual(total(groups, {"api"}), (1, 0))
            self.assertEqual(total(groups, {"web"}), (1, 0))
            self.assertEqual(total(groups, {"api", "web"}), (1, 0))  # their parent: still one commit
        self.assertEqual(history.identities(commits)[0], {"name": B[0], "email": B[1], "commits": 2, "merges": 0})

    def test_noreply_and_case_normalised_in_log(self):
        r = self.repo
        r.commit(("Login", "12345+Login@users.noreply.github.com"), files={"a.txt": "1\n"})
        r.commit(("Login", "LOGIN@users.noreply.github.com"), files={"a.txt": "2\n"})
        r.commit(("Cy", "Cy@Example.Invalid"), files={"a.txt": "3\n"})
        self.assertEqual([c.author for c in self.log()],
                         ["cy@example.invalid", "login@users.noreply.github.com", "login@users.noreply.github.com"])

    def test_log_with_pathspecs_limits_to_a_folder(self):
        r = self.repo
        r.commit(A, files={"api/main.py": "x = 1\n", "web/app.ts": "let y = 1\n"})
        r.commit(B, files={"web/app.ts": "let y = 2\n"})
        r.git("checkout", "-q", "-b", "side")
        r.commit(B, files={"api/extra.py": "z = 1\n"})
        r.git("checkout", "-q", "main")
        r.commit(A, files={"web/app.ts": "let y = 3\n"})
        r.git("merge", "-q", "--no-ff", "side", "-m", "merge side")
        r.commit(A, msg="empty")
        everything = self.log()
        api = self.log(pathspecs=["api"])
        self.assertEqual(len(everything), 6)
        self.assertEqual([(c.is_merge, c.paths) for c in api],
                         [(True, ("api/extra.py",)), (False, ("api/extra.py",)), (False, ("api/main.py",))])

    # ------------------------------------------------------------ blame

    def authors(self, commits):
        return {c.sha: c.author for c in commits}

    def test_shared_file_lines_belong_to_their_authors(self):
        r = self.repo
        a = r.commit(A, files={"app/main.py": "import fastapi\n\nx = 1\n"})
        b = r.commit(B, files={"app/main.py": "import fastapi\n\nx = 2\n"})
        head = r.head()
        blame = history.blame_lines(r.path, head, "app/main.py", None)
        self.assertEqual(blame, [a, a, b])
        author_of = self.authors(self.log())
        self.assertEqual(history.author_lines(blame, author_of, {B[1]}), [False, False, True])
        self.assertEqual(history.author_lines(blame, author_of, {A[1]}), [True, True, False])

    def test_fixed_revision_never_sees_uncommitted_lines(self):
        r = self.repo
        a = r.commit(A, files={"main.py": "x = 1"})  # no trailing newline: still one line
        r.write("main.py", "x = 1\ny = 2\n")
        self.assertEqual(history.blame_lines(r.path, a, "main.py", None), [a])

    def test_rename_keeps_original_author(self):
        r = self.repo
        a = r.commit(A, files={"old/util.py": "def f():\n    return 1\n"})
        r.git("mv", "old", "new", who=B)
        b = r.commit(B, msg="move")
        r.commit(B, files={"new/util.py": "def f():\n    return 1\n# moved\n"})
        blame = history.blame_lines(r.path, r.head(), "new/util.py", None)
        self.assertEqual(blame[:2], [a, a])
        self.assertNotIn(b, blame)

    def test_code_moved_to_another_file_keeps_original_author(self):
        r = self.repo
        block = "def parse_settings(raw_value):\n    cleaned_value = raw_value.strip().lower()\n    return cleaned_value\n"
        a = r.commit(A, files={"api/core.py": "import os\n\n" + block})
        b = r.commit(B, msg="split", files={"api/core.py": "import os\n", "api/settings.py": "# settings\n" + block})
        self.assertEqual(history.blame_lines(r.path, b, "api/settings.py", None), [b, a, a, a])

    def test_bot_lines_belong_to_nobody(self):
        """D2, D38: a line a bot added counts for no one and never goes to a neighbour; a line a
        bot only edited (a version bump) stays with the human who wrote it; a bot's version bump
        doesn't take the dependency (the fact walk)."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi==0.110.0\nuvicorn==0.29.0\n"})
        bump = r.commit(BOT, files={"requirements.txt": "fastapi==0.115.2\nuvicorn==0.29.0\nhttpx==0.27\n"})
        commits = self.log()
        self.assertEqual([history.is_bot(c) for c in commits], [True, False])
        self.assertIsNone(history.ignore_revs_file(r.path, commits, self.out, rev="HEAD"))  # not the repo's list
        blame = history.blame_lines(r.path, bump, "requirements.txt", None)
        self.assertEqual(blame, [bump, a, bump])  # plain blame
        bots = frozenset(c.sha for c in commits if history.is_bot(c))
        done, failed = history.blame_files(r.path, bump, ["requirements.txt"], bots=bots)
        self.assertEqual(([h.sha for h in done["requirements.txt"]], failed), ([a, a, bump], {}))  # D38
        bots = {c.sha for c in commits if history.is_bot(c)}
        self.assertEqual(history.author_lines(blame, self.authors(commits), {A[1]}, bots), [False, True, False])
        self.assertEqual(history.author_lines(blame, self.authors(commits), {BOT[1]}, bots), [False, False, False])
        self.assertEqual(origin(r.path, "requirements.txt", "package", "fastapi"), a)  # the bump is walked through
        self.assertEqual(origin(r.path, "requirements.txt", "package", "httpx"), bump)  # the bot's: credited to nobody

    def test_repo_ignore_revs_unblamable_line_is_unattributed(self):
        """D2: the repository's own ignore list stays; a line its ignored commit added can't be
        passed to anyone, so it is unattributable, not the ignored commit's author's."""
        r = self.repo
        a = r.commit(A, files={"main.py": "x=1\n"})
        fmt = r.commit(B, files={"main.py": "x = 1\n\n\ndef brand_new_function_added_by_formatting():\n    return 2\n"})
        r.commit(A, files={".git-blame-ignore-revs": f"{fmt}\n"})
        commits = self.log()
        ignore = history.ignore_revs_file(r.path, commits, self.out, rev="HEAD")
        ignored = history.ignored_revisions(r.path, commits, rev="HEAD")
        hits = history.blame_detail(r.path, "HEAD", "main.py", ignore, ignored=ignored)
        self.assertEqual(hits[0].sha, a)
        self.assertEqual({(h.sha, h.why) for h in hits[3:]}, {(None, "ignored_revision")})

    # ------------------------------------------------------------ copies (D3)

    def test_plain_copy_follows_the_original_author(self):
        """t3 #19: `cp util.py util_copy.py` doesn't make the copier the author (-C -C)."""
        r = self.repo
        body = ('import fastapi\n\napp = fastapi.FastAPI()\n\n\n@app.get("/health")\n'
                'def health_check_endpoint_for_the_service():\n    return {"status": "ok", "service": "demo-service-name"}\n')
        a = r.commit(A, files={"util.py": body})
        r.commit(B, msg="copy", files={"util_copy.py": body})
        blame = history.blame_lines(r.path, "HEAD", "util_copy.py")
        self.assertEqual(set(blame), {a})
        self.assertEqual(origin(r.path, "util_copy.py", "import", "fastapi"), a)  # D3 in the fact walk: a copy

    def test_copy_with_an_edit_credits_only_the_edit(self):
        r = self.repo
        body = "".join(f"def function_number_{i}_with_a_long_name(argument):\n    return argument + {i}\n" for i in range(4))
        a = r.commit(A, files={"src/core.py": body})
        b = r.commit(B, files={"src/copy.py": body + "def added_by_the_copier():\n    return 0\n"})
        blame = history.blame_lines(r.path, "HEAD", "src/copy.py")
        self.assertEqual((set(blame[:8]), set(blame[8:])), ({a}, {b}))

    def test_ignore_revs_file_reads_repo_list(self):
        r = self.repo
        a = r.commit(A, files={"main.py": "x=1\n"})
        fmt = r.commit(B, files={"main.py": "x = 1\n"})
        r.commit(A, files={".git-blame-ignore-revs": f"# formatting\n{fmt}\n{'f' * 40}\n"})
        commits = self.log()
        ignore = history.ignore_revs_file(r.path, commits, self.out, rev="HEAD")
        self.assertEqual(ignore.read_text().split(), [fmt])  # the unknown sha is dropped
        self.assertEqual(history.blame_lines(r.path, "HEAD", "main.py", ignore), [a])
        self.assertIsNone(history.ignore_revs_file(r.path, commits[2:], self.out, rev="HEAD"))  # none known at the root
        with self.assertRaises(ValueError):
            history.ignore_revs_file(r.path, commits, r.path / "tmp", rev="HEAD")

    def test_shallow_clone_boundary_lines_are_unattributed(self):
        r = self.repo
        r.commit(A, files={"main.py": "a = 1\n"})
        r.commit(A, files={"main.py": "a = 1\nb = 2\n"})
        top = r.commit(B, files={"main.py": "a = 1\nb = 2\nc = 3\n"})
        clone = self.tmp / "clone"
        subprocess.run(["git", "clone", "-q", "--depth", "2", f"file://{r.path.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=r.env())
        self.assertTrue(gitcmd.is_shallow(clone))
        self.assertFalse(gitcmd.is_shallow(r.path))
        commits = history.log_commits(clone, "HEAD")
        self.assertEqual(len(commits), 2)
        self.assertEqual(history.blame_lines(clone, "HEAD", "main.py", None), [None, None, top])
        # in the full repository the root commit is attributed, not a boundary
        self.assertNotIn(None, history.blame_lines(r.path, "HEAD", "main.py", None))

    def test_blame_files_returns_failures(self):
        r = self.repo
        a = r.commit(A, files={"one.py": "1\n", "dir with space/twö.py": "2\n3\n"})
        done, failed = history.blame_files(r.path, a, ["one.py", "dir with space/twö.py", "missing.py", "one.py"], workers=2)
        self.assertEqual({p: [h.sha for h in hits] for p, hits in done.items()}, {"one.py": [a], "dir with space/twö.py": [a, a]})
        self.assertEqual(failed, {"missing.py": "failed"})

    def test_no_writes_in_scanned_repo(self):
        r = self.repo
        r.commit(A, files={".mailmap": f"{A[0]} <{A[1]}> <old@example.invalid>\n", "app/main.py": "import os\n"})
        r.commit(BOT, msg="bump\n\nCo-authored-by: Old <old@example.invalid>\n", files={"app/main.py": "import os\nimport re\n"})
        r.write("app/main.py", "import os\nimport re\nimport sys\n")  # an uncommitted edit stays as it is
        before = snapshot(r.path)
        commits = history.log_commits(r.path, "HEAD")
        history.log_commits(r.path, "HEAD", ["app"])
        ignore = history.ignore_revs_file(r.path, commits, self.out, rev="HEAD")
        history.blame_files(r.path, "HEAD", ["app/main.py", ".mailmap"], ignore)
        history.shallow_commits(r.path)
        self.assertEqual(origin(r.path, "app/main.py", "import", "re"), commits[0].sha)  # the provenance walk reads only
        self.assertEqual(snapshot(r.path), before)


def pkg(deps: dict | None = None, dev: dict | None = None, scripts: dict | None = None) -> str:
    """A package.json, one entry per line (as npm writes it)."""
    doc = {"name": "demo"}
    if scripts:
        doc["scripts"] = scripts
    if deps:
        doc["dependencies"] = deps
    if dev:
        doc["devDependencies"] = dev
    return json.dumps(doc, indent=2) + "\n"


@unittest.skipUnless(HAS_GIT, "git not installed")
class ProvenanceTest(unittest.TestCase):
    """D13: the commit that made a fact true, by the scan's own extraction, through history.
    Probe ids (tN #k) are round 5's adversarial review (adv2); the rest are neighbours."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = Repo(self.tmp / "acme")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def who(self, path, kind, name, **kw):
        return origin(self.repo.path, path, kind, name, **kw)

    # ------------------------------------------------------------ role and position (R5 #1, #2)

    def test_role_change_on_the_same_line(self):
        """t1 #1: `echo astro` -> `astro build`: the astro command is the editor's; the echo stays A's."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg(scripts={"build": "echo astro"}, dev={"astro": "^4"})})
        b = r.commit(B, files={"package.json": pkg(scripts={"build": "astro build"}, dev={"astro": "^4"})})
        self.assertEqual(self.who("package.json", "command", "astro"), b)
        self.assertEqual(self.who("package.json", "package", "astro"), a)

    def test_string_then_import_on_the_same_line(self):
        """t1 #2: `NAME = "fastapi"` -> `import fastapi`: B made the import true."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n", "app.py": 'NAME = "fastapi"\n'})
        b = r.commit(B, files={"app.py": "import fastapi\n"})
        self.assertEqual(self.who("app.py", "import", "fastapi"), b)

    def test_command_path_and_flag_edits_keep_the_command(self):
        """t1 #3 (R5 #2): `./node_modules/.bin/astro build` gaining a flag, then spelled `npx astro`
        and `$(npm bin)/astro`: one fact, still A's."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg(scripts={"build": "./node_modules/.bin/astro build"}, dev={"astro": "^4"})})
        r.commit(B, files={"package.json": pkg(scripts={"build": "./node_modules/.bin/astro build --verbose"}, dev={"astro": "^4"})})
        r.commit(C, files={"package.json": pkg(scripts={"build": "npx astro build --verbose"}, dev={"astro": "^4"})})
        self.assertEqual(self.who("package.json", "command", "astro"), a)

    def test_image_tag_bump_and_import_joins(self):
        """t1 #4, #5, #6: a tag bump keeps the image; joining or splitting import lines keeps
        each module with whoever imported it first."""
        r = self.repo
        a = r.commit(A, files={"Dockerfile": "FROM docker.io/library/postgres:15\n", "requirements.txt": "fastapi\nhttpx\n",
                               "app.py": "import os\n", "split.py": "import os, httpx\n"})
        r.commit(B, files={"Dockerfile": "FROM docker.io/library/postgres:16\n"})
        b = r.commit(B, files={"app.py": "import os\nimport fastapi\n"})
        r.commit(C, files={"app.py": "import os, fastapi\n", "split.py": "import os\nimport httpx\n"})
        self.assertEqual(self.who("Dockerfile", "package", "postgres"), a)
        self.assertEqual((self.who("app.py", "import", "fastapi"), self.who("app.py", "import", "os")), (b, a))
        self.assertEqual(self.who("split.py", "import", "httpx"), a)

    def test_same_token_twice_on_a_line(self):
        """t1 #7, #7b: the string "react" was A's, the require of react is B's."""
        r = self.repo
        r.commit(A, files={"package.json": pkg({"react": "^18", "express": "^4"}), "a.js": 'const name = "react";\n',
                           "b.js": 'const a = require("react");\n'})
        b = r.commit(B, files={"a.js": 'const name = "react"; const R = require("react");\n',
                               "b.js": 'const a = require("react"), b = require("express");\n'})
        self.assertEqual(self.who("a.js", "import", "react"), b)
        self.assertEqual(self.who("b.js", "import", "express"), b)
        self.assertNotEqual(self.who("b.js", "import", "react"), b)

    def test_token_moved_to_another_line(self):
        """t1 #8 and t10 #100: sorting dependencies, or hoisting an import from a function body to
        the top of the file, moves a line, not a fact."""
        r = self.repo
        body = "".join(f"    v{i} = {i}\n" for i in range(30))
        a = r.commit(A, files={"package.json": pkg({"react": "^18", "express": "^4"}), "requirements.txt": "fastapi\n",
                               "app.py": "import os\n\n\ndef f():\n" + body + "    import fastapi\n    return fastapi\n"})
        r.commit(B, files={"package.json": json.dumps({"name": "demo", "dependencies": {"express": "^4", "react": "^18"}}, indent=2) + "\n",
                           "app.py": "import os\nimport fastapi\n\n\ndef f():\n" + body + "    return fastapi\n"})
        self.assertEqual((self.who("package.json", "package", "react"), self.who("package.json", "package", "express")), (a, a))
        self.assertEqual(self.who("app.py", "import", "fastapi"), a)

    def test_section_move_keeps_the_declaration(self):
        """t10 #101 (R5 #4): devDependencies -> dependencies; also -> peerDependencies, and a
        PyPI name respelled (t10 #103: Flask_SQLAlchemy -> flask-sqlalchemy)."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg({"react": "^18"}, dev={"vitest": "^1", "express": "^4"}),
                               "requirements.txt": "Flask_SQLAlchemy==2.0\nFlask==2.0\n"})
        r.commit(B, files={"package.json": pkg({"react": "^18", "express": "^4"}, dev={"vitest": "^1"}),
                           "requirements.txt": "flask-sqlalchemy==3.0\nflask==3.0\n"})
        self.assertEqual(self.who("package.json", "package", "express"), a)
        self.assertEqual(self.who("requirements.txt", "package", "flask-sqlalchemy"), a)
        r.commit(C, files={"package.json": json.dumps({"name": "demo", "peerDependencies": {"react": "^18", "express": "^4"},
                                                       "devDependencies": {"vitest": "^1"}}, indent=2) + "\n"})
        self.assertEqual(self.who("package.json", "package", "express"), a)

    def test_require_to_import_on_the_same_line(self):
        """t10 #104: converting require() to import is the same module fact."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg({"express": "^4"}), "a.js": 'const express = require("express");\n'})
        r.commit(B, files={"a.js": 'import express from "express";\n'})
        self.assertEqual(self.who("a.js", "import", "express"), a)

    # ------------------------------------------------------------ files: renames, moves, copies (R5 #3)

    def test_rename_plus_edit(self):
        """t1 #9, t15 #141: renamed and edited in one commit, above or below git's 50% similarity."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\n",
                               "app.py": "import fastapi\n\n" + "".join(f"def f{i}():\n    return {i}\n\n" for i in range(4))})
        (r.path / "app.py").unlink()
        r.commit(B, files={"main.py": "import fastapi\n\n" + "".join(f"def g{i}():\n    return {i * 2}\n\n" for i in range(4))})
        self.assertEqual(self.who("main.py", "import", "fastapi"), a)
        # below 50%: git sees a delete and an add; the deleted file held the fact (a move between files)
        (r.path / "main.py").unlink()
        r.commit(C, files={"service.py": "import fastapi\n\n\nclass Service:\n    name = 'svc'\n    port = 8000\n"
                                         "    host = '0.0.0.0'\n    debug = False\n"})
        self.assertEqual(self.who("service.py", "import", "fastapi"), a)

    def test_js_to_ts_conversion(self):
        """t15 #140: server.js -> server.ts with type annotations: require becomes import."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg({"express": "^4", "react": "^18"}),
                               "src/server.js": 'const express = require("express");\nconst app = express();\n'
                                                'app.get("/", (req, res) => res.send("ok"));\napp.listen(3000);\n'})
        r.git("mv", "src/server.js", "src/server.ts", who=B)
        r.commit(B, msg="convert to TS", files={"src/server.ts": 'import express, { Request, Response } from "express";\n'
                                                                 'const app: express.Express = express();\n'
                                                                 'app.get("/", (req: Request, res: Response) => res.send("ok"));\n'
                                                                 'app.listen(Number(process.env.PORT ?? 3000));\n'})
        self.assertEqual(self.who("src/server.ts", "import", "express"), a)

    def test_file_split_into_two(self):
        """A file split in two: the fact that left the old file keeps its origin in the new one."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\nhttpx\n", "app.py": "import fastapi\nimport httpx\n\nx = 1\n"})
        b = r.commit(B, files={"app.py": "import fastapi\n\nx = 1\n", "client.py": "import httpx\nimport json\n"})
        self.assertEqual((self.who("client.py", "import", "httpx"), self.who("client.py", "import", "json")), (a, b))
        self.assertEqual(self.who("app.py", "import", "fastapi"), a)

    def test_two_files_merged_into_one(self):
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\nhttpx\n", "app.py": "import fastapi\n"})
        b = r.commit(B, files={"client.py": "import httpx\n"})
        (r.path / "client.py").unlink()
        r.commit(C, files={"app.py": "import fastapi\nimport httpx\n"})
        self.assertEqual((self.who("app.py", "import", "fastapi"), self.who("app.py", "import", "httpx")), (a, b))

    def test_fact_in_an_unchanged_file_is_not_a_move(self):
        """Rule 2 looks only at files the commit deleted or changed: a new import of a module
        other files already import is the new file's author's (unless it is a copy)."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n", "a.py": "import fastapi\n\nAPP = 'a'\n"})
        b = r.commit(B, files={"b.py": "from fastapi import FastAPI\n\n\ndef build():\n    return FastAPI(title='b service')\n",
                               "a.py": "import fastapi\n\nAPP = 'a2'\n"})  # a.py changed but kept the fact
        self.assertEqual(self.who("b.py", "import", "fastapi"), b)

    def test_small_files_moved_by_copy_and_remove(self):
        """t10 #102: cp + git rm of tiny files (a move git may or may not pair)."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\n", "svc1/app.py": "import fastapi\n", "svc1/Dockerfile": "FROM postgres:16\n"})
        for f in ("app.py", "Dockerfile"):
            (r.path / "svc1" / f).unlink()
        r.commit(B, files={"svc2/app.py": "import fastapi\n", "svc2/Dockerfile": "FROM postgres:16\n"})
        self.assertEqual((self.who("svc2/app.py", "import", "fastapi"), self.who("svc2/Dockerfile", "package", "postgres")), (a, a))

    def test_copy_keeps_its_origin_and_an_edited_copy_too(self):
        """D3 in the fact walk: a byte-identical copy keeps the original's facts (the copier wrote
        nothing). Review 13: in an edited copy an occurrence nobody gave up is the copier's, for
        any line length (it used to follow blame, which traces only long lines: kept.py was the
        original's)."""
        r = self.repo
        body = "".join(f"def function_number_{i}_with_a_long_name(argument):\n    return argument + {i}\n" for i in range(6))
        a = r.commit(A, files={"requirements.txt": "fastapi\nhttpx\n", "core.py": "import fastapi\n" + body})
        r.commit(B, files={"plain.py": "import fastapi\n" + body})
        self.assertEqual(self.who("plain.py", "import", "fastapi"), a)
        b = r.commit(B, files={"copy.py": "import fastapi\nimport httpx\n" + body + "def extra():\n    return 0\n",
                               "kept.py": "import fastapi\n" + body + "def extra():\n    return 0\n"})
        self.assertEqual((self.who("copy.py", "import", "fastapi"), self.who("copy.py", "import", "httpx")), (b, b))
        self.assertEqual(self.who("kept.py", "import", "fastapi"), b)

    def test_copy_with_another_technologys_import(self):
        """R8 (t6 #47, D40): Bea's new file starts with her own pandas and FastAPI imports, then
        copies Alex's helper; Alex's file imported pandas only. Neither import line came from
        Alex's file: both are Bea's (no technology fallback through nearby lines)."""
        r = self.repo
        helper = ('\n\ndef slugify_title(value):\n    cleaned = "".join(ch for ch in value.lower() if ch.isalnum() or ch == " ")\n'
                  '    return "-".join(part for part in cleaned.split() if part)\n')
        r.commit(A, files={"requirements.txt": "fastapi\npandas\n", "alex.py": "import pandas\n" + helper})
        b = r.commit(B, files={"bea.py": "import pandas\nimport fastapi\n" + helper + "\n\ndef frame():\n    return pandas.DataFrame()\n"})
        self.assertEqual((self.who("bea.py", "import", "pandas"), self.who("bea.py", "import", "fastapi")), (b, b))

    # ------------------------------------------------------------ merges, picks, reverts (R5 #22)

    def test_fact_from_a_merges_second_parent(self):
        """t1 #10: express came in from the merged branch: its author, not the merger's."""
        r = self.repo
        r.commit(A, files={"package.json": pkg({"react": "^18"})})
        r.git("checkout", "-q", "-b", "feat")
        b = r.commit(B, files={"package.json": pkg({"react": "^18", "express": "^4"})})
        r.git("checkout", "-q", "main")
        r.commit(A, files={"README.md": "x\n"})
        r.git("merge", "-q", "--no-ff", "feat", "-m", "merge", who=C)
        self.assertEqual(self.who("package.json", "package", "express"), b)

    def test_conflict_resolution_keeps_both_sides(self):
        """t1 #11: C resolves a conflict keeping both lines: each side keeps its author."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg({"react": "^18"})})
        r.git("checkout", "-q", "-b", "feat")
        b = r.commit(B, files={"package.json": pkg({"express": "^4"})})
        r.git("checkout", "-q", "main")
        r.commit(A, files={"package.json": pkg({"react": "^18.2"})})
        subprocess.run(["git", "-C", str(r.path), "merge", "-q", "feat", "-m", "merge"], env=r.env(C), capture_output=True)
        r.commit(C, msg="merge", files={"package.json": pkg({"react": "^18.2", "express": "^4"})})
        self.assertEqual(len(history.log_commits(r.path, "HEAD")[0].parents), 2)
        self.assertEqual((self.who("package.json", "package", "react"), self.who("package.json", "package", "express")), (a, b))

    def test_both_parents_hold_the_fact_follows_both(self):
        """Review 2: a merge whose parents both hold the fact, its line rewritten in resolving the
        conflict (neither parent's text survives), follows both parents, whichever is first: both
        branches added the dependency. (It used to prefer the first parent.)"""
        r = self.repo
        r.commit(A, files={"package.json": pkg({"react": "^18"})})
        r.git("checkout", "-q", "-b", "feat")
        b = r.commit(B, files={"package.json": pkg({"react": "^18", "express": "^4"})})
        r.git("checkout", "-q", "main")
        a2 = r.commit(A, files={"package.json": pkg({"react": "^18", "express": "^4.1"})})
        subprocess.run(["git", "-C", str(r.path), "merge", "-q", "feat", "-m", "merge"], env=r.env(C), capture_output=True)
        r.commit(C, msg="merge", files={"package.json": pkg({"react": "^18", "express": "^4.2"})})
        self.assertEqual(self.who("package.json", "package", "express"), tuple(sorted((a2, b))))
        self.assertNotEqual(a2, b)

    def test_cherry_pick_keeps_its_author(self):
        """t1 #15: C cherry-picks B's commit: git keeps B as the author."""
        r = self.repo
        r.commit(A, files={"package.json": pkg({"react": "^18"})})
        r.git("checkout", "-q", "-b", "feat")
        r.commit(B, files={"package.json": pkg({"react": "^18", "express": "^4"})})
        r.git("checkout", "-q", "main")
        r.git("cherry-pick", "feat", who=C)
        picked = r.head()
        self.assertEqual(self.who("package.json", "package", "express"), picked)
        self.assertEqual(history.log_commits(r.path, "HEAD")[0].author, B[1])

    def test_revert_of_a_revert_and_uncommenting(self):
        """t1 #12, #13, t10 #105 (R5 #22, the documented rule): whoever makes a fact true again
        introduced it: the re-reverter, the re-adder, the uncommenter."""
        r = self.repo
        r.commit(A, files={"package.json": pkg({"react": "^18"}), "requirements.txt": "fastapi\n", "app.py": "import os\nimport fastapi\n"})
        r.commit(A, files={"package.json": pkg({"react": "^18", "express": "^4"})})
        r.git("revert", "--no-edit", "HEAD", who=B)
        r.git("revert", "--no-edit", "HEAD", who=C)
        rerevert = r.head()
        self.assertEqual(self.who("package.json", "package", "express"), rerevert)
        r.commit(B, files={"app.py": "import os\n# import fastapi\n"})
        c = r.commit(C, files={"app.py": "import os\nimport fastapi\n"})
        self.assertEqual(self.who("app.py", "import", "fastapi"), c)


    # ------------------------------------------------------------ round 6: a fact's input (D21)

    def test_fact_cache_is_keyed_by_path_not_blob(self):
        """R6 #1 (t1 #1): the same content under another name (read first, as a file B deleted)
        states other facts: requirements.txt keeps A's declarations."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "django\nflask\n", "z.txt": "django\nflask\n",
                               "notes.md": "django\nflask\n", "lib/requirements.txt": "django\nflask\n"})
        (r.path / "z.txt").unlink()
        b = r.commit(B, files={"requirements.txt": "django\nflask\nsqlalchemy\n", "zz.py": "import flask\n",
                               "lib/requirements.txt": "django\nflask\nhttpx\n"})
        for path in ("requirements.txt", "lib/requirements.txt"):
            self.assertEqual((self.who(path, "package", "django"), self.who(path, "package", "flask")), (a, a), path)
        self.assertEqual(self.who("requirements.txt", "package", "sqlalchemy"), b)
        self.assertEqual(self.who("zz.py", "import", "flask"), b)

    def test_attributes_come_from_each_commit(self):
        """R6 #2 (t1 #2): a later .gitattributes vendoring the old folder doesn't rewrite history:
        A's import in legacy/ was A's own code, moved by B."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "django\n", "legacy/app.py": "import django\n"})
        (r.path / "src").mkdir()
        r.git("mv", "legacy/app.py", "src/app.py", who=B)
        r.commit(B, msg="move")
        r.commit(C, files={".gitattributes": "legacy/** linguist-vendored\n"})
        self.assertEqual(self.who("src/app.py", "import", "django"), a)

    def test_vendored_by_linguist_path_states_nothing(self):
        """R6 #2 (t1 #2b): a file in vendor/ is third-party code (Linguist's paths, the same test as
        at HEAD): moving its import into src/ is the mover's fact."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "django\n", "vendor/app.py": "import django\n"})
        (r.path / "src").mkdir()
        r.git("mv", "vendor/app.py", "src/app.py", who=B)
        b = r.commit(B, msg="move")
        self.assertEqual(self.who("src/app.py", "import", "django"), b)

    def test_unvendoring_by_attributes_introduces_the_fact(self):
        """Neighbour (t1 #2c): the file was vendored by .gitattributes when A added it; B's
        attribute change made its import the project's: B introduced it. Re-vendoring a folder,
        or a nested .gitattributes, is read the same way."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "django\nhttpx\n", ".gitattributes": "third_party/** linguist-vendored\n",
                           "third_party/app.py": "import django\n", "pkg/.gitattributes": "gen/* linguist-vendored\n",
                           "pkg/gen/client.py": "import httpx\n"})
        b = r.commit(B, files={".gitattributes": "third_party/** linguist-vendored=false\n"})
        c = r.commit(C, files={"pkg/.gitattributes": "# nothing vendored here any more\n"})
        self.assertEqual(self.who("third_party/app.py", "import", "django"), b)
        self.assertEqual(self.who("pkg/gen/client.py", "import", "httpx"), c)

    def test_attributes_at_a_revision_match_git(self):
        """D35: attributes at a commit are git's own answers (check-attr --source in the commit
        view): patterns, nested files, macros ([attr]) and the built-in `binary` macro; the
        hand-written evaluator is gone."""
        self.assertFalse(hasattr(gitcmd, "attributes_at"))
        r = self.repo
        files = {".gitattributes": "[attr]external linguist-vendored -diff\nlegacy/** linguist-vendored\n"
                                   "*.gen.py linguist-generated\n/top.py linguist-documentation\n"
                                   "docs/[ab].md -linguist-documentation\nthird/* external\n*.bin binary\n",
                 "sub/.gitattributes": "*.py linguist-vendored=false\nx.py !linguist-generated\n",
                 "legacy/a.py": "", "legacy/deep/b.py": "", "sub/x.gen.py": "", "sub/top.py": "", "top.py": "",
                 "docs/a.md": "", "docs/c.md": "", "sub/x.py": "", "third/t.py": "", "a.bin": ""}
        r.commit(A, files=files)
        paths = ["legacy/a.py", "legacy/deep/b.py", "sub/x.gen.py", "sub/top.py", "top.py", "docs/a.md", "docs/c.md",
                 "sub/x.py", "third/t.py", "a.bin", "missing/z.py"]
        attrs = ["linguist-vendored", "linguist-generated", "linguist-documentation", "diff", "text", "external"]
        ours = gitcmd.check_attr_at(r.path, paths, attrs, r.head())
        out = subprocess.run(["git", "-C", str(r.path), "check-attr", "-z", "--stdin", *attrs],
                             input="\0".join(paths).encode() + b"\0", capture_output=True, check=True,
                             env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}).stdout
        theirs = {}
        f = out.split(b"\0")
        for i in range(0, len(f) - 2, 3):
            if f[i + 2] != b"unspecified":
                theirs.setdefault(f[i].decode(), {})[f[i + 1].decode()] = f[i + 2].decode()
        self.assertEqual(ours, theirs)
        self.assertEqual(ours["third/t.py"], {"external": "set", "linguist-vendored": "set", "diff": "unset"})
        self.assertEqual(ours["a.bin"], {"diff": "unset", "text": "unset"})

    # ------------------------------------------------------------ round 6: moves are what C did (D23)

    def test_merge_does_not_take_a_file_one_parent_deleted(self):
        """R6 #5 (t1 #6, t17): an evil merge writes `import django`; the side branch still has
        legacy.py (with that import) that main had deleted earlier. Not a move by the merge: the
        merger introduced it. Control: without the legacy file, the same."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "django\n", "legacy.py": "import django\n", "app.py": "x = 1\n"})
        r.git("checkout", "-q", "-b", "side")
        r.commit(B, files={"app.py": "x = 2\n"})
        r.git("checkout", "-q", "main")
        (r.path / "legacy.py").unlink()
        r.commit(A, msg="drop legacy")
        r.commit(A, files={"app.py": "x = 3\n"})
        subprocess.run(["git", "-C", str(r.path), "merge", "-q", "--no-edit", "side"], env=r.env(C), capture_output=True)
        merge = r.commit(C, msg="merge", files={"app.py": "import django\nx = 4\n"})
        self.assertEqual(len(history.log_commits(r.path, "HEAD")[0].parents), 2)
        self.assertEqual(self.who("app.py", "import", "django"), merge)

    def fresh(self) -> Repo:
        self.n = getattr(self, "n", 0) + 1
        return Repo(self.tmp / f"r13-{self.n}")

    def merged(self, order: int, side, main, merge_files=None, merger=C) -> str:
        """A merge of branch `side` (commits by `side`) and main (by `main`), each a list of
        (who, files) after the current HEAD; order 0 merges side into main, 1 main into side."""
        r = self.repo
        r.git("checkout", "-q", "-b", "side")
        for who, files in side:
            r.commit(who, files=files)
        r.git("checkout", "-q", "main")
        for who, files in main:
            r.commit(who, files=files)
        if order:
            r.git("checkout", "-q", "side")
        subprocess.run(["git", "-C", str(r.path), "merge", "-q", "--no-ff", "--no-commit", "side" if not order else "main"],
                       env=r.env(merger), capture_output=True)
        return r.commit(merger, msg="merge", files=merge_files or {})

    def test_r13_identical_change_on_both_sides_is_both_authors(self):
        """Review 13 adversarial pass: Alex on main and Bea on a branch make the same change; the
        merge differs from neither parent, so the log's first-parent diff doesn't list the file.
        The other side still changed it since the merge base: both, whichever parent is first."""
        for order in (0, 1):
            self.repo = self.fresh()
            self.repo.commit(C, files={"requirements.txt": "django\n", "app/x.py": "x = 1\n"})
            line = {"app/x.py": "import django\nx = 1\n"}
            merge = self.merged(order, [(B, line)], [(A, line)])
            sides = [c.sha for c in history.log_commits(self.repo.path, "HEAD") if c.sha != merge][:2]
            self.assertEqual(self.origin_of("app/x.py", "import", "django")[0], history.Origin(tuple(sorted(sides))), order)

    def test_r13_merge_counts_the_copies_the_other_side_deleted(self):
        """Review 13 adversarial pass: Alex's file states django twice; Bea's branch deletes one
        copy, and the merge takes that deletion and adds web/b.py: the merge gave up nothing of
        its own (Bea did), so web/b.py is the merger's, in both orders. Copies are counted, not
        just texts."""
        for order in (0, 1):
            self.repo = self.fresh()
            self.repo.commit(A, files={"requirements.txt": "django\n",
                                       "a.py": "import django\n\ndef f():\n    import django\n    return 1\n"})
            merge = self.merged(order, [(B, {"a.py": "import django\n\ndef f():\n    return 1\n"})],
                                [(A, {"other.py": "y = 1\n"})],
                                {"a.py": "import django\n\ndef f():\n    return 1\n", "web/b.py": "import django\n"})
            self.assertEqual(self.origin_of("web/b.py", "import", "django")[0], history.Origin((merge,)), order)

    def test_r13_byte_identical_copies_whichever_git_pairs(self):
        """Review 13 adversarial pass: Cy deletes Alex's file and adds two byte-identical copies;
        git pairs one as the rename (which one depends on -M or -C -C), the other as a copy:
        both are Alex's (D3: the copier wrote nothing), whatever the names."""
        body = "import django\n" + "".join(f"VALUE_{n} = {n}\n" for n in range(20))
        for names in (("web/a.py", "api/a.py"), ("api/a.py", "web/a.py"), ("z/a.py", "b/a.py")):
            self.repo = self.fresh()
            a = self.repo.commit(A, files={"requirements.txt": "django\n", "src/a.py": body})
            (self.repo.path / "src" / "a.py").unlink()
            self.repo.commit(C, files={names[0]: body, names[1]: body})
            self.assertEqual([self.who(n, "import", "django") for n in names], [a, a], names)

    def test_merge_that_moves_a_fact_out_of_a_file_both_parents_have(self):
        """Neighbour: legacy.py is in both parents and the merge deletes it, moving its import:
        a real move by the merge, so the import keeps its origin."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "django\n", "legacy.py": "import django\n", "app.py": "x = 1\n"})
        r.git("checkout", "-q", "-b", "side")
        r.commit(B, files={"app.py": "x = 2\n"})
        r.git("checkout", "-q", "main")
        r.commit(A, files={"other.py": "y = 1\n"})
        subprocess.run(["git", "-C", str(r.path), "merge", "-q", "--no-edit", "side"], env=r.env(C), capture_output=True)
        (r.path / "legacy.py").unlink()
        r.commit(C, msg="merge", files={"app.py": "import django\nx = 4\n"})
        self.assertEqual(self.who("app.py", "import", "django"), a)

    def test_fact_reappearing_after_an_earlier_delete_is_not_a_move(self):
        """Neighbour: legacy.py was deleted in an earlier commit; a later commit writing the same
        import elsewhere is its own author's."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "django\n", "legacy.py": "import django\n"})
        (r.path / "legacy.py").unlink()
        r.commit(B, msg="drop legacy")
        c = r.commit(C, files={"app.py": "import django\n"})
        self.assertEqual(self.who("app.py", "import", "django"), c)

    def test_several_sources_are_several_introducers(self):
        """R6 #6 (t12 #70, t1 #8): two deleted files both held the import, consolidated into one:
        both their authors introduced it; a third file that kept it isn't a source."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "django\n"})
        b = r.commit(B, files={"zeta_b.py": 'import django\n\ndef b1():\n    return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"\n'})
        a = r.commit(A, files={"alpha_a.py": 'import django\n\ndef a1():\n    return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n',
                               "keep.py": "import django\nK = 1\n"})
        for f in ("alpha_a.py", "zeta_b.py"):
            (r.path / f).unlink()
        r.commit(C, msg="consolidate", files={"merged.py": "import django\nimport os\n\nX = os.getcwd()\n",
                                              "keep.py": "import django\nK = 2\n"})
        self.assertEqual(self.who("merged.py", "import", "django"), tuple(sorted((a, b))))
        self.assertEqual(self.who("merged.py", "import", "os"), r.head())

    def test_consolidation_git_pairs_as_a_rename_credits_every_source(self):
        """R6 #6 neighbour (t1 #8): two deleted files both held the import, and git pairs one of
        them with the new file as a rename: both are origins. (With byte-identical files, as in
        the probe, A's later file is a copy of B's (D3) and B is the one origin.)"""
        r = self.repo
        r.commit(C, files={"requirements.txt": "django\n", "z_first.py": "x=1\n"})
        b = r.commit(B, files={"b_mod.py": "import django\n\n\ndef bee():\n    return 'bbbbbbbbbbbbbbbbbbbbbb'\n"})
        a = r.commit(A, files={"a_mod.py": "import django\n\n\ndef ay():\n    return 'aaaaaaaaaaaaaaaaaaaaaaaaa'\n"})
        for f in ("a_mod.py", "b_mod.py"):
            (r.path / f).unlink()
        r.commit(C, files={"merged.py": "import django\nimport os\n\n\ndef bee():\n    return 'bbbbbbbbbbbbbbbbbbbbbb'\n"})
        status = self.repo.git("diff", "--name-status", "-M", "HEAD~1", "HEAD")
        self.assertRegex(status, r"(?m)^R\d+\tb_mod\.py\tmerged\.py$")  # git pairs one source as a rename
        self.assertEqual(self.who("merged.py", "import", "django"), tuple(sorted((a, b))))
        # a plain rename keeps a single origin
        r.git("mv", "merged.py", "renamed.py", who=C)
        r.commit(C, msg="rename")
        self.assertEqual(self.who("renamed.py", "import", "django"), tuple(sorted((a, b))))

    RUFF_BLOCK = ('line-length = 100\ntarget-version = "py312"\n'
                  'extend-exclude = ["migrations", "generated_protobufs", "third_party_snapshots"]\n')

    def test_technology_fallback_for_a_fact_that_changed_kind(self):
        """R6 #12 (t12 #71) as refined by D49: [tool.ruff] moved from pyproject.toml to ruff.toml
        keeps A's ruff when ruff.toml's lines came from the table's own lines (blame traces the
        block); [tool.mypy] -> mypy.ini, rewritten in another syntax, has no line evidence, so it
        is B's (it was A's before D49). A ruff.toml added while [tool.ruff] stays is B's when its
        lines are B's own; when B copied the table's lines into it, it is a copy of A's lines
        and A's (D3, D34: copies follow their origin; D49: positive line evidence; before round 9
        rule 2 required the source to lose the fact, so this was B's)."""
        r = self.repo
        a = r.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF_BLOCK
                               + '\n[tool.mypy]\nstrict = true\n'})
        b = r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n', "ruff.toml": self.RUFF_BLOCK,
                               "mypy.ini": "[mypy]\nstrict = True\n"})
        self.assertEqual((self.who("ruff.toml", "file", "ruff"), self.who("mypy.ini", "file", "mypy")), (a, b))
        r2 = Repo(self.tmp / "kept")
        r2.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF_BLOCK})
        b2 = r2.commit(B, files={"ruff.toml": "line-length = 120\n"})
        self.assertEqual(origin(r2.path, "ruff.toml", "file", "ruff"), b2)
        r3 = Repo(self.tmp / "copied")
        a3 = r3.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF_BLOCK})
        r3.commit(B, files={"ruff.toml": self.RUFF_BLOCK})
        self.assertEqual(origin(r3.path, "ruff.toml", "file", "ruff"), a3)

    # ------------------------------------------------------------ round 6: whole-file facts (D25)

    def test_whole_file_fact_belongs_to_whoever_made_the_file(self):
        """R6 #11 (t13 #74, #75): a Dockerfile B rewrote line by line, a workflow a bot reformatted
        or moved, stay their creator's; recreated after a delete, the file is the recreator's."""
        r = self.repo
        a = r.commit(A, files={"Dockerfile": 'FROM python:3.11\nCMD ["python", "app.py"]\n',
                               ".github/workflows/ci.yml": "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"})
        r.commit(B, files={"Dockerfile": 'FROM python:3.12\nCMD ["python", "-u", "app.py"]\n'})
        r.commit(("pre-commit-ci[bot]", "66853113+pre-commit-ci[bot]@users.noreply.github.com"),
                 files={".github/workflows/ci.yml": 'on: push\njobs:\n  t:\n    runs-on: "ubuntu-latest"\n'})
        self.assertEqual(self.who("Dockerfile", "file", "docker"), a)
        self.assertEqual(self.who(".github/workflows/ci.yml", "file", "github-actions"), a)
        r.git("mv", ".github/workflows/ci.yml", ".github/workflows/test.yml", who=BOT)
        r.commit(BOT, msg="rename workflow")
        self.assertEqual(self.who(".github/workflows/test.yml", "file", "github-actions"), a)
        (r.path / "Dockerfile").unlink()
        r.commit(B, msg="drop docker")
        c = r.commit(C, files={"Dockerfile": "FROM node:20\n"})
        self.assertEqual(self.who("Dockerfile", "file", "docker"), c)

    # ------------------------------------------------------------ round 6: unreadable versions (D24)

    def test_unreadable_version_is_skipped(self):
        """R6 #15 (t1 #3): an older version over the size cap (or binary) is skipped: A's import,
        before it, still holds the fact."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "django\n", "app.py": "import django\n", "b.py": "import django\n"})
        r.commit(B, files={"app.py": "import django\nX = 1\n# " + "y" * (RULES.max_bytes + 10) + "\n"})
        r.write("b.py", "")
        (r.path / "b.py").write_bytes(b"\x00\x01binary\x00")
        r.commit(B, msg="binary")
        r.commit(C, files={"app.py": "import django\nX = 2\n", "b.py": "import django\n"})
        self.assertEqual(self.who("app.py", "import", "django"), a)
        self.assertEqual(self.who("b.py", "import", "django"), a)

    def test_fact_born_in_an_unreadable_stretch_is_flagged(self):
        """Neighbours of R6 #15: the import first appeared in the oversized version, or the file
        was created oversized: the origin can't be told."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "django\n", "app.py": "X = 0\n"})
        big = "# " + "y" * (RULES.max_bytes + 10) + "\n"
        r.commit(B, files={"app.py": "import django\nX = 1\n" + big, "new.py": "import django\n" + big})
        r.commit(C, files={"app.py": "import django\nX = 2\n", "new.py": "import django\n"})
        self.assertEqual(self.who("app.py", "import", "django"), "why:unreadable_history")
        self.assertEqual(self.who("new.py", "import", "django"), "why:unreadable_history")

    # ------------------------------------------------------------ bots (D2)

    def test_bot_reformat_or_move_is_walked_through(self):
        """t2 #19, #18: a bot moves a file and reformats its quotes; a bot merges and moves a
        human's file: the facts keep their human origin. A fact a bot introduced is the bot's
        commit (credited to nobody by the scan)."""
        r = self.repo
        a = r.commit(A, files={"package.json": pkg({"react": "^18"}), "a.js": "import React from 'react';\nexport const a = React;\n"})
        (r.path / "a.js").unlink()
        r.commit(("pre-commit-ci[bot]", "66853113+pre-commit-ci[bot]@users.noreply.github.com"),
                 files={"src/a.js": 'import React from "react";\nexport const a = React;\n'})
        self.assertEqual(self.who("src/a.js", "import", "react"), a)
        r.git("checkout", "-q", "-b", "feat")
        b = r.commit(B, files={"requirements.txt": "fastapi\n", "app.py": "import fastapi\nprint(fastapi)\n"})
        r.git("checkout", "-q", "main")
        r.git("merge", "-q", "--no-ff", "feat", "-m", "merge", who=("mergify[bot]", "mergify[bot]@users.noreply.github.com"))
        r.git("mv", "app.py", "src/app.py", who=BOT)
        r.commit(BOT, msg="move")
        self.assertEqual(self.who("src/app.py", "import", "fastapi"), b)
        bump = r.commit(BOT, files={"package.json": pkg({"react": "^18", "zod": "^3"})})
        self.assertEqual(self.who("package.json", "package", "zod"), bump)

    # ------------------------------------------------------------ limits (R5 #7, D14)

    def test_300_bumps_are_walked_within_the_budget(self):
        """t5 #62, t10 #106: 300 commits bump the same lines (humans and a bot): no step cap, so
        the declarations stay A's; timed."""
        r = self.repo
        deps = {"express": "^4.0.0", "react": "^18.0.0"}
        a = r.commit(A, files={"package.json": pkg(deps)})
        for i in range(1, 301):
            d = {"express": f"^4.{i}.0", "react": f"^18.{i}.0"}
            if i % 7 == 0:
                d[f"lib{i}"] = "1"
            r.commit(B if i % 2 else BOT, files={"package.json": pkg(d)})
        head = r.head()
        commits = history.log_commits(r.path, head)
        facts = [head_fact(r.path, "package.json", "package", n) for n in ("express", "react")]
        start = time.monotonic()
        out, cost = history.fact_origins(r.path, head, commits, {"package.json": facts}, extract)
        took = time.monotonic() - start
        self.assertEqual({o for o in out.values()}, {history.Origin((a,))})
        self.assertGreaterEqual(cost["steps"], 300)
        self.assertLess(took, 30, cost)
        print(f"\n  [300 bumps] provenance walk: {took:.2f}s, {cost['steps']} steps", file=sys.stderr)
        # Past the budget, what is left is unattributed, never guessed.
        out, cost = history.fact_origins(r.path, head, commits, {"package.json": facts}, extract, budget=0.0)
        self.assertEqual({o for o in out.values()}, {history.Origin((), "time_budget")})
        self.assertEqual(cost["unattributed"], {"time_budget": 2})

    def test_shallow_cut_is_unattributed(self):
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi==0.1\n"})
        r.commit(B, files={"requirements.txt": "fastapi==0.2\n"})
        top = r.commit(C, files={"requirements.txt": "fastapi==0.3\nhttpx\n"})
        self.assertEqual(self.who("requirements.txt", "package", "fastapi"), a)
        for depth, fastapi in ((1, "why:shallow_boundary"), (2, "why:shallow_boundary"), (3, a)):
            clone = self.tmp / f"clone{depth}"
            subprocess.run(["git", "clone", "-q", "--depth", str(depth), f"file://{r.path.as_posix()}", str(clone)],
                           check=True, capture_output=True, env=r.env())
            self.assertEqual(origin(clone, "requirements.txt", "package", "fastapi"), fastapi, depth)
            self.assertEqual(origin(clone, "requirements.txt", "package", "httpx"),
                             "why:shallow_boundary" if depth == 1 else top, depth)

    def test_ignored_revision_that_introduced_a_fact_is_unattributed(self):
        """D2: a commit of the repository's ignore list is passed through when it keeps a fact,
        and leaves the fact unattributed when it introduced it."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\n"})
        fmt = r.commit(B, files={"requirements.txt": "FastAPI\nhttpx\n"})
        ignored = frozenset({fmt})
        self.assertEqual(self.who("requirements.txt", "package", "fastapi", ignored=ignored), a)
        self.assertEqual(self.who("requirements.txt", "package", "httpx", ignored=ignored), "why:ignored_revision")

    def test_unreadable_older_version_is_unattributed(self):
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n"})
        r.commit(B, files={"requirements.txt": "fastapi\nhttpx\n"})
        head = r.head()
        fact = head_fact(r.path, "requirements.txt", "package", "fastapi")

        def picky(path, data, attrs):
            return None  # e.g. an older version over the size cap: what it said is unknown
        out, _ = history.fact_origins(r.path, head, history.log_commits(r.path, head), {"requirements.txt": [fact]}, picky)
        self.assertEqual(out[("requirements.txt", fact)], history.Origin((), "unreadable_history"))


    # ------------------------------------------------------------ round 7 (D33, D34, D35)

    def origin_of(self, path, kind, name, rev="HEAD", repo=None):
        """The whole Origin (shas and why together: D33 keeps found origins and still flags)."""
        repo = repo or self.repo.path
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", rev], check=True, capture_output=True).stdout.decode().strip()
        fact = head_fact(repo, path, kind, name, head)
        out, cost = history.fact_origins(repo, head, history.log_commits(repo, head), {path: [fact]}, extract,
                                         techs=scan.fact_technologies(TAX), locate=LOCATE)
        return out[(path, fact)], cost

    BIG = "# " + "y" * (RULES.max_bytes + 10) + "\n"
    FN_A = "def alex_function_with_a_long_name(argument_value):\n    return argument_value * 2 + 1000000\n"
    FN_B = "def bea_function_with_another_long_name(other_value):\n    return other_value - 3 + 2000000\n"
    FN_A_LOCAL = ("def alex_builds_the_application(argument_value):\n    from fastapi import FastAPI\n"
                  "    return FastAPI(title=str(argument_value * 2 + 1000000))\n")
    FN_B_LOCAL = ("def bea_builds_another_application(other_value):\n    from fastapi import FastAPI\n"
                  "    return FastAPI(title=str(other_value - 3 + 2000000))\n")

    def test_unreadable_move_source_makes_the_fact_unknown(self):
        """R7 #5 (D33): Alex's file held the FastAPI import and was over the size cap; Bea moved
        its two executable lines into a small file and deleted it: nobody is credited, flagged."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        r.commit(A, files={"big.py": "from fastapi import FastAPI\napp = FastAPI()\n" + self.BIG})
        (r.path / "big.py").unlink()
        r.commit(B, files={"small.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
        o, cost = self.origin_of("small.py", "import", "fastapi")
        self.assertEqual(o, history.Origin((), "unreadable_history"))
        self.assertEqual(cost["unattributed"], {"unreadable_history": 1})

    def test_unreadable_source_that_kept_the_file_is_unknown_too(self):
        """R7 #5 neighbour: the oversized file is only trimmed (still over the cap), not deleted."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        r.commit(A, files={"big.py": "from fastapi import FastAPI\napp = FastAPI()\n" + self.BIG})
        r.commit(B, files={"big.py": "X = 1\n" + self.BIG, "small.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
        self.assertEqual(self.origin_of("small.py", "import", "fastapi")[0], history.Origin((), "unreadable_history"))

    def test_unreadable_file_whose_content_cant_matter_doesnt_block(self):
        """R7 #5 neighbour: an oversized data file (nothing ever reads its content for evidence)
        deleted in the same commit can't have held the import: Bea is credited."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        r.commit(A, files={"data.csv": "a,b\n" + "1,2\n" * (RULES.max_bytes // 4 + 10)})
        (r.path / "data.csv").unlink()
        b = r.commit(B, files={"small.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
        self.assertEqual(self.origin_of("small.py", "import", "fastapi")[0], history.Origin((b,)))

    def test_readable_source_plus_unreadable_candidate_keeps_the_origin_flagged(self):
        """R7 #5 neighbour: one deleted source is readable (Alex's), another oversized one isn't:
        Alex stays an origin, and the fact is flagged (it may have more origins)."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        a = r.commit(A, files={"a.py": "from fastapi import FastAPI\n\n" + self.FN_A})
        r.commit(B, files={"big.py": "from fastapi import FastAPI\n" + self.BIG})
        for f in ("a.py", "big.py"):
            (r.path / f).unlink()
        r.commit(C, files={"merged.py": "from fastapi import FastAPI\nimport os\n"})
        self.assertEqual(self.origin_of("merged.py", "import", "fastapi")[0], history.Origin((a,), "unreadable_history"))

    def test_moved_code_into_an_existing_file_keeps_the_facts_own_line(self):
        """R7 #6 as refined by D40: Cy moved Alex's function into Bea's file, which kept its own
        import, and deleted Alex's file. The fact's line is Bea's import: the moved function
        holds no line of it, so only Bea is its origin (the function merely sits nearby)."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        r.commit(A, files={"alex.py": "from fastapi import FastAPI\n\n" + self.FN_A})
        b = r.commit(B, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B})
        (r.path / "alex.py").unlink()
        r.commit(C, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B + "\n" + self.FN_A})
        o, cost = self.origin_of("bea.py", "import", "fastapi")
        self.assertEqual(o, history.Origin((b,)))
        self.assertGreaterEqual(cost["blames"], 1)

    def test_moved_code_holding_a_line_of_the_fact_credits_both_authors(self):
        """R7 #6 (D34, D40): Alex's moved function holds its own `from fastapi import` line: the
        fact is stated on Bea's line and on the moved line, so Alex and Bea are both origins and
        Cy, who wrote neither line, isn't."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        a = r.commit(A, files={"alex.py": "import os\n\n" + self.FN_A_LOCAL})
        b = r.commit(B, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B})
        (r.path / "alex.py").unlink()
        r.commit(C, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B + "\n" + self.FN_A_LOCAL})
        self.assertEqual(self.origin_of("bea.py", "import", "fastapi")[0], history.Origin(tuple(sorted((a, b)))))

    def test_copied_code_into_an_existing_file(self):
        """R7 #6 neighbour (D40): Cy copies Alex's functions into Bea's file (Alex's files stay).
        Bea's import is Bea's. The second copy brings an import of its own (inside Alex's
        function), whose source keeps it: nothing was given up, so that occurrence is Cy's, whatever
        blame traces (review 13: one rule for every line length; it used to be Alex's)."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        a = r.commit(A, files={"alex.py": "from fastapi import FastAPI\n\n" + self.FN_A, "lib.py": "import os\n\n" + self.FN_A_LOCAL})
        b = r.commit(B, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B})
        r.commit(C, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B + "\n" + self.FN_A,
                           "alex.py": "from fastapi import FastAPI\n\n" + self.FN_A + "\nX = 1\n"})
        self.assertEqual(self.origin_of("bea.py", "import", "fastapi")[0], history.Origin((b,)))
        r.commit(C, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B + "\n" + self.FN_A + "\n" + self.FN_A_LOCAL,
                           "lib.py": "import os\n\n" + self.FN_A_LOCAL + "\nY = 1\n"})
        c = history.log_commits(r.path, "HEAD")[0].sha
        self.assertEqual(self.origin_of("bea.py", "import", "fastapi")[0], history.Origin(tuple(sorted((b, c)))))
        self.assertNotIn(a, (b, c))

    def test_code_moved_from_a_file_without_the_fact_adds_no_origin(self):
        """R7 #6 neighbour: the moved function came from a file that never imported FastAPI."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        r.commit(A, files={"alex.py": "import os\n\n" + self.FN_A})
        b = r.commit(B, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B})
        (r.path / "alex.py").unlink()
        r.commit(C, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B + "\n" + self.FN_A})
        self.assertEqual(self.origin_of("bea.py", "import", "fastapi")[0], history.Origin((b,)))

    def test_edit_of_one_file_alone_runs_no_blame(self):
        """R7 #6 neighbour (cost): a commit that changes only the file can't have moved code into
        it from another file, so no blame runs there; only the commit that created it is blamed."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        b = r.commit(B, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B})
        r.commit(C, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B + "\nY = 2\n"})
        o, cost = self.origin_of("bea.py", "import", "fastapi")
        self.assertEqual((o, cost["blames"]), (history.Origin((b,)), 1))

    def test_new_file_from_lines_of_two_files_credits_both(self):
        """R7 #6 neighbour (D40): Cy builds a new file from two functions that each hold their
        author's own import line and trims the originals: both authors are origins, Cy isn't."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        a = r.commit(A, files={"alex.py": "import os\n\n" + self.FN_A_LOCAL})
        b = r.commit(B, files={"bea.py": "import sys\n\n" + self.FN_B_LOCAL})
        r.commit(C, files={"alex.py": "import os\nA = 1\n", "bea.py": "import sys\nB = 1\n",
                           "both.py": "import re\n\n" + self.FN_A_LOCAL + "\n" + self.FN_B_LOCAL})
        self.assertEqual(self.origin_of("both.py", "import", "fastapi")[0], history.Origin(tuple(sorted((a, b)))))

    def test_new_file_whose_fact_line_its_author_wrote(self):
        """R7 #6 neighbour (D40): Cy builds a new file from two functions without a line of the
        fact and writes the import himself: Cy alone, though both source files imported FastAPI."""
        r = self.repo
        r.commit(C, files={"requirements.txt": "fastapi\n"})
        r.commit(A, files={"alex.py": "from fastapi import FastAPI\n\n" + self.FN_A})
        r.commit(B, files={"bea.py": "from fastapi import FastAPI\n\n" + self.FN_B})
        c = r.commit(C, files={"alex.py": "from fastapi import FastAPI\nA = 1\n", "bea.py": "from fastapi import FastAPI\nB = 1\n",
                               "both.py": "import fastapi as web\n\n" + self.FN_A + "\n" + self.FN_B})
        self.assertEqual(self.origin_of("both.py", "import", "fastapi")[0], history.Origin((c,)))

    def test_attribute_only_restoration_credits_the_restorer(self):
        """R7 #7 (D35): Alex added the import, Bea marked the file vendored, Cy unvendored it:
        the walk visits the attribute commits, so Cy made the fact true again."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n", "lib/app.py": "import fastapi\n"})
        r.commit(B, files={".gitattributes": "lib/** linguist-vendored\n"})
        c = r.commit(C, files={".gitattributes": "# nothing vendored\n"})
        self.assertEqual(self.who("lib/app.py", "import", "fastapi"), c)

    def test_attribute_restoration_in_a_nested_file_and_by_override(self):
        """R7 #7 neighbours: vendored by a nested .gitattributes and restored by a root override
        (linguist-vendored=false), or the reverse; an unrelated attribute change keeps Alex."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\nhttpx\nrich\n", "pkg/gen/app.py": "import fastapi\n",
                               "other/x.py": "import httpx\n", "keep/k.py": "import rich\n"})
        r.commit(B, files={"pkg/.gitattributes": "gen/** linguist-vendored\n", ".gitattributes": "other/** linguist-vendored\n"})
        r.commit(C, files={".gitattributes": "other/** linguist-vendored\npkg/gen/** linguist-vendored=false\n"})
        self.assertEqual(gitcmd.check_attr_at(r.path, ["pkg/gen/app.py"], ["linguist-vendored"], "HEAD"),
                         {"pkg/gen/app.py": {"linguist-vendored": "set"}})  # the nested file still wins over the root
        d = r.commit(C, files={"pkg/.gitattributes": "# none\n"})
        self.assertEqual(self.who("pkg/gen/app.py", "import", "fastapi"), d)
        e = r.commit(B, files={".gitattributes": "pkg/gen/** linguist-vendored=false\n"})  # other/ un-vendored
        self.assertEqual(self.who("other/x.py", "import", "httpx"), e)
        self.assertEqual(self.who("keep/k.py", "import", "rich"), a)  # never vendored: attribute commits don't matter

    def test_language_attribute_that_makes_an_import_count(self):
        """R7 #7 neighbour: a .src file becomes Python through linguist-language: whoever set
        the attribute made its import a fact."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n", "tool.src": "import fastapi\n"})
        b = r.commit(B, files={".gitattributes": "*.src linguist-language=Python\n"})
        self.assertEqual(self.who("tool.src", "import", "fastapi"), b)

    def test_attribute_macros_are_gits(self):
        """R7 #8 (D35): a committed `[attr]external linguist-vendored` macro vendored Alex's
        third/ source; Bea moved it to src/: Bea's fact. Neighbours: a macro defined in a nested
        .gitattributes isn't a macro (git ignores it), and a macro unsetting the attribute."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\nhttpx\n", ".gitattributes": "[attr]external linguist-vendored\nthird/** external\n",
                           "third/app.py": "import fastapi\n"})
        (r.path / "src").mkdir()
        r.git("mv", "third/app.py", "src/app.py", who=B)
        b = r.commit(B, msg="move")
        self.assertEqual(self.who("src/app.py", "import", "fastapi"), b)
        r2 = Repo(self.tmp / "nested")
        a2 = r2.commit(A, files={"requirements.txt": "fastapi\n", "pkg/.gitattributes": "[attr]external linguist-vendored\nthird/** external\n",
                                 "pkg/third/app.py": "import fastapi\n"})
        r2.git("mv", "pkg/third", "pkg/src", who=B)
        r2.commit(B, msg="move")
        self.assertEqual(origin(r2.path, "pkg/src/app.py", "import", "fastapi"), a2)
        r3 = Repo(self.tmp / "unset")
        r3.commit(A, files={"requirements.txt": "fastapi\n", ".gitattributes": "vendor/** linguist-vendored\n",
                            "vendor/app.py": "import fastapi\n"})
        c3 = r3.commit(C, files={".gitattributes": "[attr]ours -linguist-vendored\nvendor/** linguist-vendored\nvendor/app.py ours\n"})
        self.assertEqual(origin(r3.path, "vendor/app.py", "import", "fastapi"), c3)

    def test_info_attributes_and_working_tree_attributes_dont_reach_history(self):
        """R7 #8 neighbour (D31): $GIT_DIR/info/attributes and an uncommitted .gitattributes
        vendoring everything change nothing in the walk."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\n", "app.py": "import fastapi\n"})
        r.commit(B, files={"app.py": "import fastapi\nX = 1\n"})
        (r.path / ".git" / "info").mkdir(exist_ok=True)
        (r.path / ".git" / "info" / "attributes").write_text("* linguist-vendored\n")
        r.write(".gitattributes", "* linguist-vendored\n")
        self.assertEqual(self.who("app.py", "import", "fastapi"), a)
        self.assertEqual(gitcmd.check_attr_at(r.path, ["app.py"], ["linguist-vendored"], "HEAD"), {})

    def test_unreadable_attributes_file_is_unknown(self):
        """R7 #5 neighbour (D33): in a partial clone that lacks the commit's .gitattributes blob,
        attributes are unknown (git would read them as empty): never a confident answer."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n", "app.py": "import fastapi\n",
                           ".gitattributes": "# " + "z" * 400 + "\nlegacy/** linguist-vendored\n"})
        r.commit(B, files={"app.py": "import fastapi\nX = 1\n"})
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            r.git("config", key, "true")
        clone = self.tmp / "pc"
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=blob:limit=200", f"file://{r.path.as_posix()}", str(clone)],
                       check=True, capture_output=True, env=r.env())
        head = r.head()
        self.assertIsNone(gitcmd.check_attr_at(clone, ["app.py"], history.LINGUIST_ATTRS, head))
        fact = usage.FactKey("import", "python:fastapi")
        out, cost = history.fact_origins(clone, head, history.log_commits(clone, head), {"app.py": [fact]}, extract)
        self.assertEqual(out[("app.py", fact)], history.Origin((), "unreadable_history"))
        self.assertTrue(cost["missing_objects"])

    def test_attributes_fall_back_to_a_temporary_index(self):
        """D35: on a git without `check-attr --source`, a temporary index of the commit, made in
        the commit view, gives git's same answers (macros included); the checkout is untouched."""
        r = self.repo
        r.commit(A, files={".gitattributes": "[attr]external linguist-vendored\nthird/** external\n",
                           "third/a.py": "", "b.py": ""})
        r.write(".gitattributes", "* -linguist-vendored\n")
        paths = ["third/a.py", "b.py"]
        want = gitcmd.check_attr_at(r.path, paths, ["linguist-vendored"], "HEAD")
        self.assertEqual(want, {"third/a.py": {"linguist-vendored": "set"}})
        real = gitcmd.run_view
        asked = []

        def without_source(repo, *args, **kw):
            asked.append(args)
            return None if any(a.startswith("--source") for a in args) else real(repo, *args, **kw)

        before = snapshot(r.path)
        gitcmd.run_view = without_source
        try:
            got = gitcmd.check_attr_at(r.path, paths, ["linguist-vendored"], "HEAD")
        finally:
            gitcmd.run_view = real
        self.assertEqual(got, want)
        self.assertTrue(any("read-tree" in a for a in asked))
        self.assertEqual(snapshot(r.path), before)

    # ------------------------------------------------------------ round 7: bot-edited lines (D38)

    def test_bot_edited_line_stays_with_its_author(self):
        """R7 #11 (D38): a bot's version bump of Alex's one line leaves the line Alex's; a line
        the bot added is the bot's (nobody's); neighbours: the bot's trailing comma plus a new
        line next to it (git's guess for the new line lands on the comma line, which is
        claimed), a bot reformatting every line, and a line Bea edited before the bot."""
        r = self.repo
        a = r.commit(A, files={"deps.py": 'FASTAPI = "0.110.0"\n'})
        bump = r.commit(BOT, files={"deps.py": 'FASTAPI = "0.115.0"\n'})
        commits = history.log_commits(r.path, "HEAD")
        bots = frozenset({bump})
        done, _ = history.blame_files(r.path, bump, ["deps.py"], bots=bots)
        self.assertEqual([h.sha for h in done["deps.py"]], [a])
        add = r.commit(BOT, files={"deps.py": 'FASTAPI = "0.115.0"\nHTTPX = "0.27.0"\n'})
        done, _ = history.blame_files(r.path, add, ["deps.py"], bots=frozenset({bump, add}))
        self.assertEqual([h.sha for h in done["deps.py"]], [a, add])
        r2 = Repo(self.tmp / "js")
        a2 = r2.commit(A, files={"list.js": 'export const deps = [\n  "express-session-store",\n  "lodash-utilities"\n];\n'})
        b2 = r2.commit(BOT, files={"list.js": 'export const deps = [\n  "express-session-store",\n  "lodash-utilities",\n  "left-pad-helper"\n];\n'})
        done, _ = history.blame_files(r2.path, b2, ["list.js"], bots=frozenset({b2}))
        self.assertEqual([h.sha for h in done["list.js"]], [a2, a2, a2, b2, a2])
        r3 = Repo(self.tmp / "fmt")
        a3 = r3.commit(A, files={"m.py": "x = 'one'\ny = 'two'\nz = 'three'\n"})
        b3 = r3.commit(B, files={"m.py": "x = 'one'\ny = 'TWO'\nz = 'three'\n"})
        f3 = r3.commit(BOT, files={"m.py": 'x = "one"\ny = "TWO"\nz = "three"\n'})
        done, _ = history.blame_files(r3.path, f3, ["m.py"], bots=frozenset({f3}))
        self.assertEqual([h.sha for h in done["m.py"]], [a3, b3, a3])
        del commits

    # ------------------------------------------------------------ round 8 (D40: moved code follows the fact's own lines)

    HDR = ("# Copyright (c) Example Organisation Limited. All rights reserved worldwide.\n"
           "# Licensed under the Example Public Licence, version 2.0 (the \"Licence\").\n"
           "# You may not use this file except in compliance with the Licence terms.\n"
           "# Distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.\n")
    HELPER = ('\n\ndef slugify_title(value):\n    cleaned = "".join(ch for ch in value.lower() if ch.isalnum() or ch == " ")\n'
              '    return "-".join(part for part in cleaned.split() if part)\n')

    def test_licence_header_never_moves_a_fact(self):
        """R8 P1-3 (t6b #40, D40): Bea's new file starts with the licence header of Alex's FastAPI
        file and imports FastAPI herself further down: the import is Bea's, not Alex's, and Alex
        keeps his own file's import."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\n", "api/server.py": self.HDR + "import fastapi\n\nAPP = fastapi.FastAPI()\n"})
        b = r.commit(B, files={"tools/cli.py": self.HDR + '\ndef banner():\n    return "tools"\n\n\ndef make():\n'
                                               '    from fastapi import FastAPI\n    return FastAPI(title="tools")\n'})
        self.assertEqual(self.origin_of("tools/cli.py", "import", "fastapi")[0], history.Origin((b,)))
        self.assertEqual(self.origin_of("api/server.py", "import", "fastapi")[0], history.Origin((a,)))

    def test_header_added_to_an_existing_file_keeps_its_author(self):
        """R8 P1-3 control (t6b #40b): Cy adds Alex's licence header on top of Bea's file: Bea
        keeps her import."""
        r = self.repo
        r.commit(A, files={"requirements.txt": "fastapi\n", "api/server.py": self.HDR + "import fastapi\n\nAPP = fastapi.FastAPI()\n"})
        body = 'from fastapi import FastAPI\n\n\ndef make():\n    return FastAPI(title="tools")\n'
        b = r.commit(B, files={"tools/cli.py": body})
        r.commit(C, files={"tools/cli.py": self.HDR + body})
        self.assertEqual(self.origin_of("tools/cli.py", "import", "fastapi")[0], history.Origin((b,)))

    def test_helper_copied_beside_an_existing_import(self):
        """R8 P1-3 (t6 #46, #46b, D40): Cy copies a helper from Alex's FastAPI file into Bea's,
        which imports FastAPI on its own line; in the second history Cy also edits Alex's file in
        that commit (so blame searches it). Bea's import stays Bea's alone either way."""
        for touch in (False, True):
            repo = Repo(self.tmp / f"helper-{touch}")
            alex = "import fastapi\n\nAPP = fastapi.FastAPI()\n" + self.HELPER
            a = repo.commit(A, files={"requirements.txt": "fastapi\n", "alex.py": alex})
            b = repo.commit(B, files={"bea.py": "from fastapi import APIRouter\n\nrouter = APIRouter()\n"})
            files = {"bea.py": "from fastapi import APIRouter\n\nrouter = APIRouter()\n" + self.HELPER}
            if touch:
                files["alex.py"] = alex + "# shared helpers\n"
            repo.commit(C, files=files)
            self.assertEqual(self.origin_of("bea.py", "import", "fastapi", repo=repo.path)[0], history.Origin((b,)), touch)
            self.assertEqual(self.origin_of("alex.py", "import", "fastapi", repo=repo.path)[0], history.Origin((a,)), touch)

    def test_fact_line_copied_with_its_block_moves_the_fact(self):
        """D40 neighbour: Cy's new file copies Alex's import together with the code after it, and
        Alex's file keeps it: nothing was given up, so the copy is Cy's (review 13: blame tracing
        the block no longer makes a long line the original's while a short one is the copier's).
        Moved instead (Alex's file gives it up): Alex's."""
        r = self.repo
        block = "from fastapi import FastAPI\napplication_instance = FastAPI(title=\"service\", version=\"1.0.0\")\n"
        a = r.commit(A, files={"requirements.txt": "fastapi\n", "alex.py": block + self.HELPER})
        c = r.commit(C, files={"svc.py": block + "\n\ndef health():\n    return {\"ok\": True}\n",
                               "alex.py": block + self.HELPER + "# moved\n"})
        self.assertEqual(self.origin_of("svc.py", "import", "fastapi")[0], history.Origin((c,)))
        r.commit(C, files={"svc2.py": block + "\nY = 2\n", "alex.py": self.HELPER + "# moved\n"})
        self.assertEqual(self.origin_of("svc2.py", "import", "fastapi")[0], history.Origin((a,)))

    def test_fact_line_copied_from_a_string_is_the_copiers(self):
        """D40 neighbour: the lines Cy copied were documentation in Alex's file (a string, no fact
        there), and code in Cy's: Cy made the fact true."""
        r = self.repo
        doc = ('EXAMPLE = """\nfrom fastapi import FastAPI\napplication_for_documentation = FastAPI(title="documented example")\n"""\n')
        r.commit(A, files={"requirements.txt": "fastapi\n", "alex.py": doc})
        c = r.commit(C, files={"svc.py": 'from fastapi import FastAPI\napplication_for_documentation = FastAPI(title="documented example")\n',
                               "alex.py": doc + "X = 1\n"})
        self.assertEqual(self.origin_of("svc.py", "import", "fastapi")[0], history.Origin((c,)))

    def test_copied_line_and_own_line_of_one_fact_credit_both(self):
        """D40: Cy copies Alex's function (lib.py keeps it) and adds his own import: Cy's. A copy
        whose source keeps it gives nothing up (review 13; it used to add Alex by blame)."""
        r = self.repo
        a = r.commit(A, files={"requirements.txt": "fastapi\n", "lib.py": "import os\n\n" + self.FN_A_LOCAL})
        c = r.commit(C, files={"svc.py": "import fastapi.routing\n\n" + self.FN_A_LOCAL,
                               "lib.py": "import os\n\n" + self.FN_A_LOCAL + "\nZ = 1\n"})
        self.assertEqual(self.origin_of("svc.py", "import", "fastapi")[0], history.Origin((c,)))
        self.assertNotEqual(a, c)

class Round8Test(unittest.TestCase):
    """Round 8 (D39, D42, D44) at the module level: head states, identities judged before the
    mailmap, the lineage identity map, batched attributes, process and environment hygiene."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_head_states_tell_unborn_from_failure(self):
        """D39: an unborn HEAD is (None, None); git refusing the repository, a broken branch ref
        or a HEAD naming a missing commit is (None, "unreadable"), never unborn."""
        r = Repo(self.tmp / "unborn")
        self.assertEqual(gitcmd.head_state(r.path), (None, None))
        r.commit(A, files={"a.py": "x = 1\n"})
        self.assertEqual(gitcmd.head_state(r.path), (r.head(), None))
        r.git("checkout", "-q", "--orphan", "fresh")
        self.assertEqual(gitcmd.head_state(r.path), (None, None))
        cases = {}
        for name, damage in (("ext", lambda p: (p / ".git" / "config").write_text(
                                 "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tfuturething = yes\n")),
                             ("head", lambda p: (p / ".git" / "HEAD").write_text("garbage\n")),
                             ("ref", lambda p: (p / ".git" / "refs" / "heads" / "main").write_text("nonsense\n")),
                             ("missing", lambda p: (p / ".git" / "refs" / "heads" / "main").write_text("1" * 40 + "\n")),
                             ("gitfile", lambda p: (shutil.rmtree(p / ".git"), (p / ".git").write_text("gitdir: /nowhere/x\n")))):
            rr = Repo(self.tmp / name)
            rr.commit(A, files={"a.py": "x = 1\n"})
            damage(rr.path)
            cases[name] = gitcmd.head_state(rr.path)
        self.assertEqual(cases, {k: (None, "unreadable") for k in cases})
        # inside an enclosing repository, a refused inner repository never resolves to the outer's HEAD
        outer = Repo(self.tmp / "outer")
        outer.commit(B, files={"o.py": "o = 1\n"})
        inner = Repo(outer.path / "inner")
        inner.commit(A, files={"i.py": "i = 1\n"})
        (inner.path / ".git" / "HEAD").write_text("garbage\n")
        self.assertEqual(gitcmd.head_state(inner.path), (None, "unreadable"))

    def test_bot_is_judged_before_the_mailmap(self):
        """D42: a mailmap mapping Dependabot to Alex keeps its commit a bot's (raw identity);
        `authored` and `selected` give it to Alex only if the raw bot address is selected."""
        r = Repo(self.tmp / "bots")
        r.commit(A, files={"a.py": "a = 1\n"})
        bot = r.commit(BOT, files={"b.py": "b = 1\n"})
        r.commit(A, files={".mailmap": f"{A[0]} <{A[1]}> <{BOT[1]}>\n"})
        commits = {c.sha: c for c in history.log_commits(r.path, "HEAD")}
        c = commits[bot]
        self.assertEqual((c.author, c.raw_author), (A[1], "dependabot[bot]@users.noreply.github.com"))
        self.assertTrue(history.is_bot(c))
        self.assertEqual(history.bot_commits(commits.values(), {A[1]}), frozenset({bot}))
        self.assertFalse(history.authored(c, {A[1]}))
        self.assertTrue(history.authored(c, {A[1], history.normalise_email(BOT[1])}))
        self.assertEqual(history.bot_commits(commits.values(), {history.normalise_email(BOT[1])}), frozenset())
        rows = {i["email"]: i["commits"] for i in history.identities(commits.values())}
        self.assertEqual(rows, {A[1]: 2, "dependabot[bot]@users.noreply.github.com": 1})

    def test_combined_identity_map(self):
        """D42, D52: the union of a lineage's readable committed maps, the newest (last) winning a
        conflict; unreadable only when none is readable."""
        older = (f"{A[0]} <{A[1]}> <old@example.invalid>\n").encode()
        newer = (f"{B[0]} <{B[1]}> <old@example.invalid>\nCy <c@example.invalid> <cy@old.example.invalid>").encode()
        kind, content = history.combined_identity_map([("blob", older), ("none", None), ("blob", newer)])
        r = Repo(self.tmp / "mm")
        r.commit(("Old", "old@example.invalid"), files={"a.py": "a = 1\n"})
        r.commit(("Cy Old", "cy@old.example.invalid"), files={"b.py": "b = 1\n"})
        authors = sorted(c.author for c in history.log_commits(r.path, "HEAD", identity=(kind, content)))
        self.assertEqual(authors, [B[1], "c@example.invalid"])
        self.assertEqual(history.combined_identity_map([("none", None)]), ("none", None))
        # D52: an unreadable member doesn't poison the readable ones; only all-unreadable is unknown
        self.assertEqual(history.combined_identity_map([("blob", older), ("unreadable", None)]), ("blob", older))
        self.assertEqual(history.combined_identity_map([("unreadable", None), ("none", None)]), ("none", None))
        self.assertEqual(history.combined_identity_map([("unreadable", None)]), ("unreadable", None))

    def test_attribute_churn_asks_git_once_per_commit(self):
        """R8 P2-8 (t11 #56b, t7 #56, D44): 20 files with facts and 60 attribute-only commits:
        check-attr runs once per commit visited (each asks for every path the walk needs there),
        not once per commit and file; the answers stay per path (a commit that vendors one file
        is a transition for that file only)."""
        r = Repo(self.tmp / "churn")
        files = {"requirements.txt": "fastapi\nflask\n"}
        files.update({f"src/a/m{i}.py": "import fastapi\n" for i in range(10)})
        files.update({f"src/b/n{i}.py": "import flask\n" for i in range(10)})
        a = r.commit(A, files=files)
        attrs = ""
        for i in range(60):
            attrs += f"*.bin{i} binary\n"
            r.commit(B, files={".gitattributes": attrs})
        r.commit(B, files={".gitattributes": attrs + "src/a/m0.py linguist-vendored\n"})
        c = r.commit(C, files={".gitattributes": attrs})
        head = r.head()
        commits = history.log_commits(r.path, head)
        wanted = {}
        for p in files:
            data = (r.path / p).read_bytes()
            wanted[p] = list(extract(p, data, {}) or ())
        start = time.monotonic()
        out, cost = history.fact_origins(r.path, head, commits, wanted, extract, techs=scan.fact_technologies(TAX),
                                         locate=LOCATE)
        took = time.monotonic() - start
        self.assertLessEqual(cost["attr_calls"], 63 + 2, cost)  # one per commit visited, not one per commit and file
        self.assertEqual(cost["unattributed"], {})
        m0 = [o for (p, f), o in out.items() if p == "src/a/m0.py" and f.kind == "import"]
        self.assertEqual(m0, [history.Origin((c,))])  # unvendored by Cy: Cy's
        others = {o for (p, f), o in out.items() if p != "src/a/m0.py" and f.kind == "import"}
        self.assertEqual(others, {history.Origin((a,))})
        print(f"\n  [attribute churn] walk {took:.2f}s, {cost['steps']} steps, {cost['attr_calls']} check-attr runs")

    def test_environment_is_an_allowlist(self):
        """D44: no caller GIT_* variable reaches git (traces, GIT_DIR, GIT_ATTR_SOURCE...), except
        GIT_EXEC_PATH; git's own settings are set."""
        saved = dict(os.environ)
        try:
            os.environ.update({"GIT_TRACE2_EVENT": "/x", "GIT_TRACE": "1", "GIT_DIR": "/x", "GIT_ATTR_SOURCE": "HEAD",
                               "GIT_TR2_X": "1", "git_trace": "1", "GIT_EXEC_PATH": "/usr/lib/git-core", "OTHER": "1"})
            env = gitcmd.git_env()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        caller_git = {k for k in env if k.upper().startswith("GIT_")} - set(gitcmd.GIT_ENV)
        self.assertEqual(caller_git, {"GIT_EXEC_PATH"})
        self.assertEqual(env["OTHER"], "1")
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")

    def test_shallow_file_is_read_once_per_scan(self):
        """R8 P2-9 (D44): the commit view keeps the shallow file it was made with, whatever
        happens to the checkout's afterwards, until the scan session ends."""
        src = Repo(self.tmp / "src")
        src.commit(A, files={"a.py": "a = 1\n"})
        src.commit(B, files={"b.py": "b = 1\n"})
        clone = self.tmp / "clone"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{src.path.as_posix()}", str(clone)], check=True,
                       capture_output=True)
        with gitcmd.scan_session():
            cut = history.shallow_commits(clone)
            self.assertEqual(len(cut), 1)
            subprocess.run(["git", "-C", str(clone), "fetch", "-q", "--unshallow"], check=True, capture_output=True)
            self.assertEqual(history.shallow_commits(clone), cut)
            self.assertTrue(gitcmd.is_shallow(clone))
        with gitcmd.scan_session():
            self.assertEqual(history.shallow_commits(clone), frozenset())

    def test_session_cleans_up_processes_and_temp_folders(self):
        """D44: a session removes its temp folders and kills a still-running cat-file, and once
        stopping, no git process starts."""
        r = Repo(self.tmp / "s")
        r.commit(A, files={"a.py": "a = 1\n"})
        with gitcmd.scan_session():
            reader = gitcmd.BlobReader(r.path)
            self.assertIsNotNone(reader.read(f"{r.head()}:a.py"))
            proc = reader.proc
            gitdir = gitcmd.view(r.path)
            mailmap = gitcmd.make_temp("stackistiq-test-")
        self.assertIsNotNone(proc.poll())
        self.assertFalse(gitdir.exists())
        self.assertFalse(mailmap.exists())
        gitcmd._STOPPING.set()
        try:
            self.assertEqual(gitcmd.run_proc(["git", "--version"], env=gitcmd.git_env())[0], None)
        finally:
            gitcmd._STOPPING.clear()
        self.assertEqual(gitcmd.run_proc(["git", "--version"], env=gitcmd.git_env())[0], 0)


def origin_at(repo: Path, path: str, kind: str, name: str, rev: str = "HEAD", reuse: bool = True):
    """origin() with D47's revision contexts (scan.RevisionContexts: Context@R from R's whole
    tree, as a contributor scan walks): the head fact is read under HEAD's context, and "no-fact"
    when HEAD's context makes the file state none (an import of the project's own module)."""
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", rev], check=True, capture_output=True).stdout.decode().strip()
    commits = history.log_commits(repo, head)
    ctxs = scan.RevisionContexts(repo, RULES, commits)
    try:
        _key, ctx = ctxs.at(head)
        data = subprocess.run(["git", "-C", str(repo), "show", f"{head}:{path}"], check=True, capture_output=True).stdout
        attrs = gitcmd.check_attr(repo, [path], history.LINGUIST_ATTRS, head).get(path, {})
        facts = [f for f in EXTRACT(path, data, attrs, ctx) or () if f.kind == kind and
                 (f.key == name or f.key.rsplit(":", 1)[-1] == name or name in f.key.split(","))]
        if not facts:
            return "no-fact"
        assert len(facts) == 1, facts
        out, cost = history.fact_origins(repo, head, commits, {path: facts}, EXTRACT, techs=scan.fact_technologies(TAX),
                                         locate=LOCATE, contexts=ctxs, reuse=reuse)
    finally:
        ctxs.close()
    o = out[(path, facts[0])]
    if o.why:
        return f"why:{o.why}"
    return o.shas[0] if len(o.shas) == 1 else o.shas


class Round9Test(unittest.TestCase):
    """Round 9 at the module level: D47 (a fact's truth at R under Context@R, resolution inputs
    visited), D49 (no ownership transfer across kinds without line evidence), D52, D53."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.n = 0

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fresh(self, name: str | None = None) -> Repo:
        self.n += 1
        return Repo(self.tmp / (name or f"r{self.n}"))

    # ------------------------------------------------------------ D49: evidence continuity

    # One technology (pytest) under each of the five kinds, each in its own file.
    KINDS = {
        "package": ("requirements.txt", "pytest\n", "pypi:pytest"),
        "import": ("tests/test_a.py", "import pytest\n", "python:pytest"),
        "command": ("Makefile", "test:\n\tpytest -q\n", "pytest"),
        "config": ("pyproject.toml", '[project]\nname = "x"\n\n[tool.pytest.ini_options]\naddopts = "-q"\n', "pytest"),
        "file": ("pytest.ini", "[pytest]\naddopts = -q\n", "pytest"),
    }

    def test_cross_kind_matrix_needs_line_evidence(self):
        """D49 matrix: declaration, import, command, config and file facts of one technology.
        For every ordered pair of kinds, Alex states the fact under the first kind; Bea, in one
        commit, deletes that file and states it under the second kind with nothing copied: the
        new fact is Bea's (before D49, rule 2's technology fallback handed every one to Alex).
        The same kind moved to another file stays Alex's (rule 2, same FactKey)."""
        names = list(self.KINDS)
        for src in names:
            for dst in names:
                spath, stext, _ = self.KINDS[src]
                dpath, dtext, dkey = self.KINDS[dst]
                r = self.fresh()
                a = r.commit(A, files={spath: stext})
                (r.path / spath).unlink()
                if src == dst:
                    dpath = "moved/" + dpath  # the same fact in another file
                b = r.commit(B, files={dpath: dtext})
                with self.subTest(src=src, dst=dst):
                    self.assertEqual(origin(r.path, dpath, dst, dkey), a if src == dst else b)

    RUFF = ('line-length = 100\ntarget-version = "py312"\n'
            'extend-exclude = ["migrations", "generated_protobufs", "third_party_snapshots"]\n')

    def test_config_and_file_transfer_only_through_their_own_lines(self):
        """D49 positive evidence, both directions: [tool.ruff]'s own lines copied into ruff.toml
        keep Alex's ruff, and ruff.toml's lines copied into [tool.ruff] keep it too. The same
        move with a short table (git traces no copy) is Bea's."""
        r = self.fresh()
        a = r.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF})
        r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n', "ruff.toml": self.RUFF})
        self.assertEqual(origin(r.path, "ruff.toml", "file", "ruff"), a)
        r = self.fresh()
        a = r.commit(A, files={"ruff.toml": self.RUFF, "pyproject.toml": '[project]\nname="x"\n'})
        (r.path / "ruff.toml").unlink()
        r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF})
        self.assertEqual(origin(r.path, "pyproject.toml", "config", "ruff"), a)
        for short_src in ("config", "file"):
            r = self.fresh()
            if short_src == "config":
                r.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\nline-length = 100\n'})
                b = r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n', "ruff.toml": "line-length = 100\n"})
                self.assertEqual(origin(r.path, "ruff.toml", "file", "ruff"), b)
            else:
                r.commit(A, files={"ruff.toml": "line-length = 100\n", "pyproject.toml": '[project]\nname="x"\n'})
                (r.path / "ruff.toml").unlink()
                b = r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\nline-length = 100\n'})
                self.assertEqual(origin(r.path, "pyproject.toml", "config", "ruff"), b)

    def test_copied_neighbour_lines_never_carry_another_kind(self):
        """D49 neighbours: lines git traces, but not the source fact's own lines, never move a
        fact to another kind: (1) a long comment block of requirements.txt copied into the new
        pytest.ini beside a new line; (2) ruff.toml built from pyproject.toml's [project] lines
        (not [tool.ruff]'s); (3) a whole-file fact whose new file is empty; (4) the source keeps
        its fact (nothing moved): the new kind is Bea's."""
        header = "# Pinned for the integration suite; keep in sync with the deployment images\n" * 2
        r = self.fresh()
        r.commit(A, files={"requirements.txt": header + "pytest\n"})
        (r.path / "requirements.txt").unlink()
        b = r.commit(B, files={"pytest.ini": header + "[pytest]\n"})
        self.assertEqual(origin(r.path, "pytest.ini", "file", "pytest"), b)
        project = 'description = "A long description line that git can trace between files"\n'
        r = self.fresh()
        r.commit(A, files={"pyproject.toml": '[project]\nname="x"\n' + project + '\n[tool.ruff]\nline-length = 100\n'})
        b = r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n', "ruff.toml": project})
        self.assertEqual(origin(r.path, "ruff.toml", "file", "ruff"), b)
        r = self.fresh()
        r.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF})
        b = r.commit(B, files={"pyproject.toml": '[project]\nname="x"\n', "ruff.toml": ""})
        self.assertEqual(origin(r.path, "ruff.toml", "file", "ruff"), b)
        r = self.fresh()
        r.commit(A, files={"pyproject.toml": '[project]\nname="x"\n\n[tool.ruff]\n' + self.RUFF})
        b = r.commit(B, files={"ruff.toml": "line-length = 120\n"})
        self.assertEqual(origin(r.path, "ruff.toml", "file", "ruff"), b)

    def test_moved_declaration_stays_and_the_first_import_is_the_importers(self):
        """D49 reviewer case: Alex's requirements.txt FastAPI moved by Bea to pyproject.toml, in
        the commit that also adds the first FastAPI import: the declaration (same FactKey, moved)
        stays Alex's, the import is Bea's. Neighbours: the import in a file Bea renamed from one
        without it, and in an existing file Bea edited."""
        r = self.fresh()
        a = r.commit(A, files={"requirements.txt": "fastapi\n", "app.py": "x = 1\n"})
        (r.path / "requirements.txt").unlink()
        b = r.commit(B, files={"pyproject.toml": '[project]\nname = "x"\ndependencies = ["fastapi"]\n',
                               "main.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
        self.assertEqual(origin(r.path, "pyproject.toml", "package", "fastapi"), a)
        self.assertEqual(origin(r.path, "main.py", "import", "fastapi"), b)
        r = self.fresh()
        r.commit(A, files={"requirements.txt": "fastapi\n", "app.py": "x = 1\ny = 2\nz = 3\n"})
        (r.path / "requirements.txt").unlink()
        r.git("mv", "app.py", "server.py")
        b = r.commit(B, files={"pyproject.toml": '[project]\nname = "x"\ndependencies = ["fastapi"]\n',
                               "server.py": "import fastapi\nx = 1\ny = 2\nz = 3\n"})
        self.assertEqual(origin(r.path, "server.py", "import", "fastapi"), b)
        r = self.fresh()
        r.commit(A, files={"requirements.txt": "fastapi\n", "app.py": "x = 1\n"})
        (r.path / "requirements.txt").unlink()
        b = r.commit(B, files={"app.py": "import fastapi\nx = 1\n", "pyproject.toml": '[project]\nname = "x"\ndependencies = ["fastapi"]\n'})
        self.assertEqual(origin(r.path, "app.py", "import", "fastapi"), b)

    # ------------------------------------------------------------ D47: revision context

    def test_local_module_replaced_by_the_real_dependency(self):
        """D47 reviewer case: Alex imports a local fastapi.py; Bea deletes it and declares the
        real FastAPI: under Context@R the import was the project's own until Bea's commit, so
        Bea made it a FastAPI import (before D47, HEAD's layout everywhere made it Alex's)."""
        r = self.fresh()
        r.commit(A, files={"fastapi.py": "def profile():\n    return 1\n", "main.py": "import fastapi\nfastapi.profile()\n"})
        (r.path / "fastapi.py").unlink()
        b = r.commit(B, files={"requirements.txt": "fastapi\n"})
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), b)

    def test_ts_alias_replaced_by_react(self):
        """D47 reviewer case, TypeScript: Alex's `react` alias to a shim; Bea removes the alias
        and the shim and declares React: the import became React's in Bea's commit."""
        r = self.fresh()
        r.commit(A, files={"tsconfig.json": '{"compilerOptions": {"paths": {"react": ["./src/shim/react.ts"]}}}\n',
                           "src/shim/react.ts": "export const h = 1;\n",
                           "src/app.ts": 'import React from "react";\nconsole.log(React);\n',
                           "package.json": '{"name": "web"}\n'})
        (r.path / "src/shim/react.ts").unlink()
        b = r.commit(B, files={"tsconfig.json": '{"compilerOptions": {}}\n',
                               "package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n'})
        self.assertEqual(origin_at(r.path, "src/app.ts", "import", "react"), b)

    def test_only_a_resolution_input_changes(self):
        """D47 neighbours where the importing file never changes: (1) a local module added then
        removed (Bea's fastapi.py shadows Alex's real import; Cy removes it: Cy's); (2) an alias
        added then removed (Cy's); (3) a workspace package named react renamed by Bea (Bea's);
        (4) at HEAD, a local module still present: no fact at all."""
        r = self.fresh()
        r.commit(A, files={"requirements.txt": "fastapi\n", "main.py": "import fastapi\n"})
        r.commit(B, files={"fastapi.py": "x = 1\n"})
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), "no-fact")
        (r.path / "fastapi.py").unlink()
        c = r.commit(C, files={})
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), c)
        r = self.fresh()
        r.commit(A, files={"package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n',
                           "src/app.ts": 'import React from "react";\n', "src/shim.ts": "export const h = 1;\n"})
        r.commit(B, files={"tsconfig.json": '{"compilerOptions": {"paths": {"react": ["./src/shim.ts"]}}}\n'})
        self.assertEqual(origin_at(r.path, "src/app.ts", "import", "react"), "no-fact")
        c = r.commit(C, files={"tsconfig.json": '{"compilerOptions": {}}\n'})
        self.assertEqual(origin_at(r.path, "src/app.ts", "import", "react"), c)
        r = self.fresh()
        r.commit(A, files={"package.json": '{"name": "root", "private": true, "workspaces": ["packages/*", "app"]}\n',
                           "packages/ui/package.json": '{"name": "react"}\n', "packages/ui/index.js": "module.exports = 1;\n",
                           "app/package.json": '{"name": "app", "dependencies": {"react": "^19"}}\n',
                           "app/index.js": 'import React from "react";\n'})
        self.assertEqual(origin_at(r.path, "app/index.js", "import", "react"), "no-fact")
        b = r.commit(B, files={"packages/ui/package.json": '{"name": "@acme/ui"}\n'})
        self.assertEqual(origin_at(r.path, "app/index.js", "import", "react"), b)

    def test_resolution_changes_that_dont_change_the_verdict(self):
        """D47 neighbours: a visited resolution change that leaves the fact holding keeps the
        original author: (1) a sibling project's fastapi.py removed (D48: it never shadowed this
        project's import); (2) a file added under src/ beside a `"*": ["./src/*"]` alias that has
        no src/react (D48: not local); (3) the local module's content edited (the import stays
        the project's own at HEAD: no fact)."""
        r = self.fresh()
        a = r.commit(A, files={"api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["fastapi"]\n',
                               "api/main.py": "import fastapi\n",
                               "tools/pyproject.toml": '[project]\nname = "tools"\n', "tools/fastapi.py": "x = 1\n"})
        (r.path / "tools/fastapi.py").unlink()
        r.commit(B, files={})
        self.assertEqual(origin_at(r.path, "api/main.py", "import", "fastapi"), a)
        r = self.fresh()
        a = r.commit(A, files={"tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"*": ["./src/*"]}}}\n',
                               "package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n',
                               "src/app.ts": 'import React from "react";\n'})
        r.commit(B, files={"src/other.ts": "export const o = 1;\n"})
        self.assertEqual(origin_at(r.path, "src/app.ts", "import", "react"), a)
        r = self.fresh()
        r.commit(A, files={"fastapi.py": "x = 1\n", "main.py": "import fastapi\n"})
        r.commit(B, files={"fastapi.py": "x = 2\n"})
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), "no-fact")

    def test_contexts_are_cached_by_key_and_content_edits_reuse_them(self):
        """D47 cost: contexts are built once per context key; a commit that only edits existing
        non-config files takes its parent's context without listing its tree."""
        r = self.fresh()
        r.commit(A, files={"requirements.txt": "fastapi\n", "main.py": "import fastapi\n", "notes.py": "n = 0\n"})
        for i in range(20):
            r.commit(B, files={"notes.py": f"n = {i + 1}\n"})
        head = r.head()
        commits = history.log_commits(r.path, head)
        ctxs = scan.RevisionContexts(r.path, RULES, commits)
        try:
            keys = {ctxs.at(c.sha)[0] for c in commits}
        finally:
            ctxs.close()
        self.assertEqual(len(keys), 1)
        self.assertEqual((ctxs.built, ctxs.listed), (1, 1))

    # ------------------------------------------------------------ D52, D53 at the log level

    def test_coauthor_mapped_to_a_bot_author_is_kept(self):
        """D53: Dependabot authors a commit with Alex as co-author; a committed mailmap maps
        Dependabot to Alex. The trailer (another raw identity) is kept: Alex can select the
        commit, the bot is its author by its raw identity. Neighbours: a trailer repeating the
        raw author is dropped; two trailers of one person (old and new address) count once in people()."""
        r = self.fresh()
        r.commit(A, files={".mailmap": f"{A[0]} <{A[1]}> <{BOT[1]}>\n{A[0]} <{A[1]}> <alex@old.example.invalid>\n"})
        r.commit(BOT, files={"requirements.txt": "fastapi==1\n"}, msg=f"bump\n\nCo-authored-by: {A[0]} <{A[1]}>\n")
        r.commit(B, files={"b.txt": "b\n"}, msg=f"b\n\nCo-authored-by: {B[0]} <{B[1]}>\n"
                                                  f"Co-authored-by: Alex Old <alex@old.example.invalid>\n"
                                                  f"Co-authored-by: {A[0]} <{A[1]}>\n")
        bump, b = history.log_commits(r.path, "HEAD")[1], history.log_commits(r.path, "HEAD")[0]
        self.assertTrue(history.selected(bump, {A[1]}))
        self.assertFalse(history.authored(bump, {A[1]}))
        self.assertEqual(set(history.people(bump)), {"dependabot[bot]@users.noreply.github.com", A[1]})
        self.assertEqual(set(history.people(b)), {B[1], A[1]})
        # both raw identities stay participants until their mappings are judged (review 1: a
        # conflicting one must never hide the other); people() counts Alex once
        self.assertEqual(b.coauthors, (A[1], A[1]))
        rows = {i["email"]: i["commits"] for i in history.identities(history.log_commits(r.path, "HEAD"))}
        self.assertEqual(rows[A[1]], 3)  # the mailmap commit, the bump as co-author, b as co-author


class EvidenceTest(unittest.TestCase):
    """R12-R13 (D58): matching one commit's added occurrences of a fact to those it gave up."""

    def ev(self, removed, added, unreadable=None, ident=None):
        from collections import Counter
        rm = {("P", q): {t: tuple((i, i) for i in range(1, ts.count(t) + 1)) for t in ts} for q, ts in removed.items()}
        return history._Evidence(rm, {("P", q): (ident or {}).get(q, q) for q in removed},
                                 {q: Counter(t) for q, t in added.items()}, unreadable or {})

    @staticmethod
    def files(got):
        return sorted({q for _p, q, _s in got[0]}), got[1]

    def test_same_text_first(self):
        ev = self.ev({"left.py": ["import fastapi"], "right.py": ["from fastapi import FastAPI"]},
                     {"web/m.py": ["import fastapi"], "api/m.py": ["from fastapi import FastAPI"]})
        self.assertEqual(self.files(ev.sources("web/m.py", "import fastapi")), (["left.py"], False))
        self.assertEqual(self.files(ev.sources("api/m.py", "from fastapi import FastAPI")), (["right.py"], False))

    def test_more_copies_than_given_up(self):
        ev = self.ev({"src.py": ["import fastapi"]}, {"d1/x.py": ["import fastapi"], "d2/x.py": ["import fastapi"]})
        self.assertEqual(self.files(ev.sources("d1/x.py", "import fastapi")), (["src.py"], True))
        ev = self.ev({"a.py": ["import fastapi"], "b.py": ["import fastapi"]}, {"d/x.py": ["import fastapi"]})
        self.assertEqual(self.files(ev.sources("d/x.py", "import fastapi")), (["a.py", "b.py"], False))  # consolidated
        self.assertEqual(sorted({q for _p, q, _s in ev.leftover("import fastapi")}), ["a.py", "b.py"])
        self.assertEqual(self.ev({"a.py": ["import x"]}, {"b.py": ["import x"]}).leftover("import x"), [])
        # copies are counted: one of two given up is re-added nowhere, so a rewritten line came
        # from one of them (which can't be told: both)
        ev = self.ev({"a.py": ["import fastapi"], "b.py": ["import fastapi"]},
                     {"c.py": ["import fastapi"], "d.py": ["from fastapi import FastAPI"]})
        self.assertEqual(self.files(ev.sources("d.py", "from fastapi import FastAPI")), (["a.py", "b.py"], False))

    def test_copies_added_back_are_counted_once(self):
        """R14 #4: two identical occurrences given up, one added back: one is left over, so of two
        rewrites one has a source and the other is C's own, whichever file the leftover was in."""
        ev = self.ev({"l.py": ["import fastapi"], "r.py": ["import fastapi"]},
                     {"w.py": ["import fastapi"], "f.py": ["from fastapi import FastAPI"],
                      "s.py": ["from fastapi import APIRouter"]})
        self.assertEqual(self.files(ev.sources("f.py", "from fastapi import FastAPI")), (["l.py", "r.py"], True))
        ev = self.ev({"l.py": ["import fastapi"], "r.py": ["import fastapi"]},
                     {"w.py": ["import fastapi"], "f.py": ["from fastapi import FastAPI"]})
        self.assertEqual(self.files(ev.sources("f.py", "from fastapi import FastAPI")), (["l.py", "r.py"], False))

    def test_ambiguous_in_place_rewrites_are_order_free(self):
        """R15 #2: one leftover for two files rewriting in place: each keeps its own source and
        C is credited beside it, whatever the names."""
        for l, r in (("a.py", "z.py"), ("z.py", "a.py")):
            ev = self.ev({l: ["import fastapi"], r: ["import fastapi"]},
                         {l: ["from fastapi import FastAPI"], r: ["from fastapi import APIRouter"], "x.py": ["import fastapi"]})
            self.assertEqual(self.files(ev.sources(l, "from fastapi import FastAPI")), ([l], True))
            self.assertEqual(self.files(ev.sources(r, "from fastapi import APIRouter")), ([r], True))

    def test_rewritten_in_moving_and_in_place(self):
        ev = self.ev({"old.py": ["from fastapi import A, B"]}, {"new.py": ["from fastapi import (\nA,\nB,\n)"]})
        self.assertEqual(self.files(ev.sources("new.py", "from fastapi import (\nA,\nB,\n)")), (["old.py"], False))
        # an occurrence rewritten in its own file pairs up there: it gives nothing to another file
        ev = self.ev({"b.js": ['const a = require("react");']},
                     {"b.js": ['const a = require("react"), b = 1;'], "a.js": ['const R = require("react");']})
        self.assertEqual(self.files(ev.sources("a.js", 'const R = require("react");')), ([], True))
        self.assertEqual(self.files(ev.sources("b.js", 'const a = require("react"), b = 1;')), (["b.js"], False))
        # a renamed file is one file: its rewrite pairs within it (ident: its path at C)
        ev = self.ev({"old/a.py": ["import fastapi"]},
                     {"new/a.py": ["from fastapi import FastAPI"], "web/b.py": ["from fastapi import Depends"]},
                     ident={"old/a.py": "new/a.py"})
        self.assertEqual(self.files(ev.sources("web/b.py", "from fastapi import Depends")), ([], True))
        self.assertEqual(self.files(ev.sources("new/a.py", "from fastapi import FastAPI")), (["old/a.py"], False))
        self.assertEqual(self.files(self.ev({}, {"n.py": ["import x"]}).sources("n.py", "import x")), ([], True))

    def test_unreadable_files_only_where_they_could_have_given_it(self):
        ev = self.ev({}, {"x.py": ["import fastapi"]}, {"bin": None})
        self.assertTrue(ev.unknown("import fastapi"))  # what it removed is unknown
        ev = self.ev({"a.py": ["import fastapi"]}, {"x.py": ["import fastapi"]}, {"big.py": frozenset({"x = 1"})})
        self.assertFalse(ev.unknown("import fastapi"))  # a readable file gave the text; big.py didn't remove it
        ev = self.ev({}, {"x.py": ["import fastapi"]}, {"big.py": frozenset({"x = 1"})})
        self.assertTrue(ev.unknown("import fastapi"))  # it may have been rewritten from big.py's line
        self.assertFalse(self.ev({}, {}, {"big.py": frozenset()}).unknown("import fastapi"))


def walk_all(repo: Path, reuse: bool, fast_path: bool = True) -> tuple[dict, dict]:
    """Every fact of every file at HEAD, walked with D57's context reuse or with Context@R built
    at every version (and, with fast_path False, every context computed from its own tree, never
    taken from a parent's): ({(path, fact): Origin}, cost)."""
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True).stdout.decode().strip()
    commits = history.log_commits(repo, head)
    ctxs = scan.RevisionContexts(repo, RULES, commits, fast_path=fast_path)
    try:
        _key, ctx = ctxs.at(head)
        wanted = {}
        for path in subprocess.run(["git", "-C", str(repo), "ls-files"], check=True, capture_output=True).stdout.decode().split():
            data = subprocess.run(["git", "-C", str(repo), "show", f"{head}:{path}"], check=True, capture_output=True).stdout
            facts = EXTRACT(path, data, {}, ctx) or ()
            if facts:
                wanted[path] = set(facts)
        return history.fact_origins(repo, head, commits, wanted, EXTRACT, techs=scan.fact_technologies(TAX),
                                    locate=LOCATE, contexts=ctxs, reuse=reuse)
    finally:
        ctxs.close()


class Round10Test(unittest.TestCase):
    """Round 10 at the module level: D56 (the lineage map by ancestry), D57 (context reuse equals
    a full rebuild), D58 (exact moves of short lines), D59 (merges and context)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.n = 0

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fresh(self) -> Repo:
        self.n += 1
        return Repo(self.tmp / f"r{self.n}")

    # ------------------------------------------------------------ D58

    def test_short_line_moved_exactly_keeps_its_author(self):
        """t4 p24 (D58): Bea moves `from fastapi import Depends` out of Alex's a.py (which keeps
        another FastAPI import) into her new b.py: the identical line removed from a file holding
        the fact is a move, though too short for blame's copy detection: Alex's."""
        r = self.fresh()
        a = r.commit(A, files={"requirements.txt": "fastapi\n",
                               "a.py": "from fastapi import FastAPI\nfrom fastapi import Depends\napp = FastAPI()\n"})
        r.commit(B, files={"a.py": "from fastapi import FastAPI\napp = FastAPI()\n",
                           "b.py": "from fastapi import Depends\nx = Depends\n"})
        self.assertEqual(origin(r.path, "b.py", "import", "fastapi"), a)

    def test_exact_move_neighbours(self):
        """D58 neighbours: (1) the identical line written in a new file without removing it
        anywhere is Bea's; (2) re-indented (whitespace-normalised equal) still moves; (3) a line
        removed from a file that didn't hold the fact (a docs snippet) moves nothing; (4) a move
        into an existing file keeps Alex's credit too."""
        r = self.fresh()
        r.commit(A, files={"a.py": "from fastapi import FastAPI\nfrom fastapi import Depends\n"})
        b = r.commit(B, files={"b.py": "from fastapi import Depends\n"})
        self.assertEqual(origin(r.path, "b.py", "import", "fastapi"), b)
        r = self.fresh()
        a = r.commit(A, files={"a.py": "from fastapi import FastAPI\nif True:\n    from fastapi import Depends\n"})
        r.commit(B, files={"a.py": "from fastapi import FastAPI\nif True:\n    pass\n", "b.py": "from fastapi  import Depends\n"})
        self.assertEqual(origin(r.path, "b.py", "import", "fastapi"), a)
        r = self.fresh()
        r.commit(A, files={"README.md": "Use it:\n\nfrom fastapi import Depends\n", "a.py": "import os\n"})
        b = r.commit(B, files={"README.md": "Use it.\n", "b.py": "from fastapi import Depends\n"})
        self.assertEqual(origin(r.path, "b.py", "import", "fastapi"), b)
        r = self.fresh()
        a = r.commit(A, files={"a.py": "from fastapi import FastAPI\nfrom fastapi import Depends\n", "b.py": "x = 1\n"})
        r.commit(B, files={"a.py": "from fastapi import FastAPI\n", "b.py": "from fastapi import Depends\nx = 1\n"})
        self.assertEqual(origin(r.path, "b.py", "import", "fastapi"), a)

    # ------------------------------------------------------------ D59

    def test_merge_that_only_changes_the_context(self):
        """t20 p72 (D59): Bea drops the local fastapi.py on a branch; Alex adds the import on main
        (local then); Cy merges. The merge's main.py is Alex's version: the import became
        FastAPI's only through the context, so Alex, who wrote the line, is the introducer (not
        Cy, the merger)."""
        r = self.fresh()
        r.commit(C, files={"requirements.txt": "fastapi\n", "fastapi.py": "class FastAPI: pass\n", "main.py": "x = 1\n"})
        r.git("checkout", "-q", "-b", "b")
        (r.path / "fastapi.py").unlink()
        r.commit(B, files={})
        r.git("checkout", "-q", "main")
        a = r.commit(A, files={"main.py": "from fastapi import FastAPI\nx = 1\n"})
        r.git("merge", "-q", "--no-ff", "b", "-m", "merge", who=C)
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), a)

    def test_merge_context_neighbours(self):
        """D59 neighbours: (1) the merged file equals the second parent's version (the import came
        in on the branch while main dropped the local module): the branch's author; (2) an evil
        merge that writes the import itself is the merge's; (3) the same context change at a
        non-merge commit stays a transition (Bea's, D47)."""
        r = self.fresh()
        r.commit(C, files={"requirements.txt": "fastapi\n", "fastapi.py": "class FastAPI: pass\n", "main.py": "x = 1\n"})
        r.git("checkout", "-q", "-b", "b")
        a = r.commit(A, files={"main.py": "from fastapi import FastAPI\nx = 1\n"})
        r.git("checkout", "-q", "main")
        (r.path / "fastapi.py").unlink()
        r.commit(B, files={})
        r.git("merge", "-q", "--no-ff", "b", "-m", "merge", who=C)
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), a)
        r = self.fresh()
        r.commit(C, files={"requirements.txt": "fastapi\n", "main.py": "x = 1\n"})
        r.git("checkout", "-q", "-b", "b")
        r.commit(B, files={"b.txt": "b\n"})
        r.git("checkout", "-q", "main")
        r.commit(A, files={"a.txt": "a\n"})
        r.git("merge", "-q", "--no-ff", "--no-commit", "b", who=C)
        r.write("main.py", "import fastapi\nx = 1\n")
        r.git("add", "-A", who=C)
        r.git("commit", "-q", "-m", "evil merge", who=C)
        m = r.head()
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), m)
        r = self.fresh()
        r.commit(A, files={"requirements.txt": "fastapi\n", "fastapi.py": "x = 1\n", "main.py": "import fastapi\n"})
        (r.path / "fastapi.py").unlink()
        b = r.commit(B, files={})
        self.assertEqual(origin_at(r.path, "main.py", "import", "fastapi"), b)

    # ------------------------------------------------------------ D57

    def t10_like(self, commits: int) -> Repo:
        """adv5 t10's shape, scaled: 40 importer files; each commit appends to one and adds or
        removes a generated module (a new context key every commit)."""
        r = self.fresh()
        files = {"requirements.txt": "fastapi\nrequests\n"}
        files.update({f"app/f{i}.py": f"from fastapi import FastAPI\nimport requests\nx{i} = 1\n" for i in range(1, 41)})
        r.commit(A, files=files)
        for n in range(1, commits + 1):
            i = n % 40 + 1
            p = r.path / f"app/f{i}.py"
            p.write_text(p.read_text() + f"y{n} = {n}\n")
            gone = r.path / f"gen/g{n - 1}.py"
            if n % 3 == 0 and gone.exists():
                gone.unlink()
            else:
                r.write(f"gen/g{n}.py", "z=1\n")
            r.commit(A if n % 2 == 0 else B, files={})
        return r

    def test_context_reuse_equals_a_full_rebuild(self):
        """D57: reusing a context while what changed doesn't touch a fact's inputs gives exactly
        the verdicts of building Context@R at every version, on t10's shape and on round 9's
        resolution fixtures; and it builds far fewer contexts."""
        r = self.t10_like(120)
        fast, fcost = walk_all(r.path, reuse=True)
        slow, scost = walk_all(r.path, reuse=False)
        self.assertEqual(fast, slow)
        self.assertGreater(fcost["contexts_reused"], 0)
        self.assertEqual(scost["contexts_reused"], 0)
        # resolution fixtures: a local module replaced, an alias removed, a workspace package renamed
        r = self.fresh()
        r.commit(A, files={"fastapi.py": "x = 1\n", "main.py": "import fastapi\n", "other.py": "import fastapi\ny = 1\n"})
        (r.path / "fastapi.py").unlink()
        r.commit(B, files={"requirements.txt": "fastapi\n"})
        r.commit(C, files={"other.py": "import fastapi\ny = 2\n", "gen.py": "z = 1\n"})
        r2 = self.fresh()
        r2.commit(A, files={"package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n',
                            "src/app.ts": 'import React from "react";\n', "src/shim.ts": "export const h = 1;\n",
                            "tsconfig.json": '{"compilerOptions": {"paths": {"react": ["./src/shim.ts"]}}}\n'})
        r2.commit(B, files={"tsconfig.json": '{"compilerOptions": {}}\n'})
        r2.commit(C, files={"src/app.ts": 'import React from "react";\nexport const a = React;\n', "src/new.ts": "export {};\n"})
        for repo in (r.path, r2.path):
            self.assertEqual(walk_all(repo, reuse=True)[0], walk_all(repo, reuse=False)[0], repo)

    def test_r11_fast_paths_equal_a_forced_rebuild(self):
        """R11 #1: the whole walk with both fast paths (a content-only commit's context taken from
        its parent, D57's reuse) equals the walk computing every revision's context from its own
        tree, on t10's shape and on edits to an existing JSON file a tsconfig extends; and the
        fast paths still build far fewer contexts when the edits don't touch resolution."""
        r = self.t10_like(120)
        fast, fcost = walk_all(r.path, reuse=True)
        slow, scost = walk_all(r.path, reuse=False, fast_path=False)
        self.assertEqual(fast, slow)
        self.assertEqual(scost["contexts_reused"], 0)
        alias = '{"compilerOptions": {"paths": {"react": ["./src/shim.ts"]}}}\n'
        for initial, edit in ((alias, "{}\n"), ("{}\n", alias)):
            r2 = self.fresh()
            r2.commit(A, files={"package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n',
                                "tsconfig.json": '{"extends": "./configs/shared.json"}\n', "configs/shared.json": initial,
                                "src/app.ts": 'import React from "react";\n', "src/shim.ts": "export const h = 1;\n"})
            r2.commit(B, files={"configs/shared.json": edit})
            r2.commit(C, files={"src/app.ts": 'import React from "react";\nexport const a = React;\n'})
            r2.commit(A, files={"README.md": "# r\n"})
            self.assertEqual(walk_all(r2.path, reuse=True)[0], walk_all(r2.path, reuse=False, fast_path=False)[0], initial)

    def test_r13_source_reading_context_equals_a_forced_rebuild(self):
        """R13 #7: when a TypeScript project can pull a file in by an import, the context reads the
        imports of its sources: a content-only edit to one of them gets its own context (not its
        parent's), and the fast walk still equals the forced rebuild at every revision, through an
        import that pulls client/app.ts in, its removal, and unrelated edits."""
        r = self.fresh()
        r.commit(A, files={"package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n',
                           "tsconfig.json": '{"include": ["server"], "compilerOptions": {"paths": {"react": ["./shim.ts"]}}}\n',
                           "shim.ts": "export const v = 1;\n", "server/app.ts": "export const s = 1;\n",
                           "client/app.ts": 'import React from "react";\n'})
        r.commit(B, files={"server/app.ts": 'import "../client/app";\nexport const s = 1;\n'})
        r.commit(C, files={"client/app.ts": 'import React from "react";\nexport const c = React;\n'})
        r.commit(A, files={"server/app.ts": "export const s = 2;\n"})
        r.commit(B, files={"notes.md": "n\n"})
        fast, _cost = walk_all(r.path, reuse=True)
        self.assertEqual(fast, walk_all(r.path, reuse=False, fast_path=False)[0])
        # a chain through a file outside the config's folder, which a later commit cuts
        r = self.fresh()
        r.commit(A, files={"package.json": '{"name": "web", "dependencies": {"react": "^19"}}\n',
                           "pkg/tsconfig.json": '{"include": ["src"], "compilerOptions": {"paths": {"react": ["./shim.ts"]}}}\n',
                           "pkg/shim.ts": "export const v = 1;\n", "pkg/src/main.ts": 'import "../../shared/mid";\n',
                           "shared/mid.ts": 'import "../pkg/client/app";\n', "pkg/client/app.ts": 'import React from "react";\n'})
        r.commit(B, files={"shared/mid.ts": "export const m = 1;\n"})
        fast, _cost = walk_all(r.path, reuse=True)
        self.assertEqual(fast, walk_all(r.path, reuse=False, fast_path=False)[0])
        self.assertIn("pkg/client/app.ts", {p for p, _f in fast})  # React is third-party at HEAD, and walked

    def test_r11_context_fast_path_skips_irrelevant_edits(self):
        """R11 #1's optimisation boundary: on a long history of edits to existing source files
        (and an unrelated Markdown file), RevisionContexts builds one context, reusing it for
        every content-only commit; an edit to any JSON file (a possible extends target) rebuilds."""
        r = self.fresh()
        r.commit(A, files={"package.json": '{"name": "web"}\n', "src/app.ts": "export const a = 0;\n", "notes.md": "x\n",
                           "data.json": "{}\n"})
        for n in range(1, 201):
            r.commit(A if n % 2 else B, files={"src/app.ts": f"export const a = {n};\n"} if n % 3 else {"notes.md": f"{n}\n"})
        head = r.head()
        commits = history.log_commits(r.path, head)
        ctxs = scan.RevisionContexts(r.path, RULES, commits)
        try:
            for c in commits:
                ctxs.at(c.sha)
            self.assertEqual(ctxs.stats()["built"], 1, ctxs.stats())
            self.assertLessEqual(ctxs.stats()["listed"], 2, ctxs.stats())
        finally:
            ctxs.close()
        r.commit(B, files={"data.json": '{"a": 1}\n'})
        head = r.head()
        commits = history.log_commits(r.path, head)
        ctxs = scan.RevisionContexts(r.path, RULES, commits)
        try:
            ctxs.at(head)
            self.assertEqual(ctxs.stats()["listed"], 1)  # computed from its own tree, not its parent's
        finally:
            ctxs.close()

    # ------------------------------------------------------------ D55

    def test_unknown_context_is_never_settled(self):
        """D55 at the walk: when the context at a version says a fact's truth is unknown (a config
        input can't be read there), the fact is flagged unreadable_history, never credited to the
        commit after it, even though every object of the repository can be read. Neighbours: an
        unknown context for another fact changes nothing; the same walk with nothing unknown
        credits Cy."""
        r = self.fresh()
        r.commit(A, files={"pyproject.toml": '[project]\nname = "d"\ndependencies = ["fastapi"]\n',
                           "fastapi.py": "x = 1\n", "app.py": "import fastapi\nimport requests\n"})
        (r.path / "fastapi.py").unlink()
        c = r.commit(C, files={"requirements.txt": "requests\n"})
        head = r.head()
        commits = history.log_commits(r.path, head)
        parent = commits[0].parents[0]

        class Forced(scan.RevisionContexts):
            def __init__(self, *a, unknown_fact=None, **k):
                super().__init__(*a, **k)
                self.unknown_fact = unknown_fact

            def at(self, commit):
                got = super().at(commit)
                return (("forced", got[0]), got[1]) if commit == parent and got is not None else got

            def unknown(self, context, fact, path):
                return fact == self.unknown_fact and self._at.get(parent, (None, None))[1] is context

        fastapi = usage.FactKey("import", "python:fastapi")
        for unknown_fact, want in ((fastapi, "why:unreadable_history"), (usage.FactKey("import", "python:requests"), c),
                                   (None, c)):
            ctxs = Forced(r.path, RULES, commits, unknown_fact=unknown_fact)
            try:
                out, _ = history.fact_origins(r.path, head, commits, {"app.py": [fastapi]}, EXTRACT,
                                              techs=scan.fact_technologies(TAX), locate=LOCATE, contexts=ctxs)
            finally:
                ctxs.close()
            o = out[("app.py", fastapi)]
            self.assertEqual(f"why:{o.why}" if o.why else o.shas[0], want, unknown_fact)

    # ------------------------------------------------------------ D56: the lineage map

    def test_lineage_map_by_ancestry(self):
        """D56: a descendant's map supersedes its ancestor's (even an entry it dropped); diverged
        members' entries union; a raw identity two diverged members map differently is a
        conflict; an unreadable member doesn't poison the others. R11 #2 (was: conflicts were the
        raw emails of entries keyed alike, left out of the map): conflicts are judged per raw name
        and email by the mapping each top actually gives it (IdentityConflicts), so overlapping
        email-only and name-qualified rules conflict, and another name on that email doesn't."""
        old = b"Alex <a@example.invalid> <x@example.invalid>\nCy <c@example.invalid> <cy@example.invalid>\n"
        new = b"Bea <b@example.invalid> <x@example.invalid>\n"
        chain = {("new", "old"), ("new", "new"), ("old", "old")}
        contains = lambda a, b: (a, b) in chain  # noqa: E731
        (kind, content), conflicts = history.lineage_identity_map([("old", ("blob", old)), ("new", ("blob", new))], contains)
        self.assertEqual((kind, history.parse_mailmap(content)),
                         ("blob", {("x@example.invalid", None): ("Bea", "b@example.invalid")}))
        self.assertFalse(conflicts)
        self.assertFalse(conflicts.conflicted("X", "x@example.invalid"))
        diverged = lambda a, b: a == b  # noqa: E731
        (kind, content), conflicts = history.lineage_identity_map([("old", ("blob", old)), ("new", ("blob", new))], diverged)
        for order in ([("old", ("blob", old)), ("new", ("blob", new))], [("new", ("blob", new)), ("old", ("blob", old))]):
            _m, conflicts = history.lineage_identity_map(order, diverged)
            self.assertTrue(conflicts.conflicted("Anyone", "X@example.invalid"))
            self.assertFalse(conflicts.conflicted("Cy", "cy@example.invalid"))  # only one top maps it
        self.assertEqual(history.parse_mailmap(content)[("cy@example.invalid", None)], ("Cy", "c@example.invalid"))
        # overlapping rules: email-only to Alex, name-qualified to Bea: "Old" conflicts, "Other" doesn't
        left, right = b"Alex <a@example.invalid> <r@example.invalid>\n", b"Bea <b@example.invalid> Old <r@example.invalid>\n"
        for order in ([("l", ("blob", left)), ("r", ("blob", right))], [("r", ("blob", right)), ("l", ("blob", left))]):
            _m, conflicts = history.lineage_identity_map(order, diverged)
            self.assertTrue(conflicts.conflicted("old", "R@example.invalid"))
            self.assertFalse(conflicts.conflicted("Other", "r@example.invalid"))
        # a GitHub noreply address: participants carry it normalised ("ID+" dropped)
        nr = b"<123+raw@users.noreply.github.com>"
        _m, conflicts = history.lineage_identity_map([("l", ("blob", b"Alex <a@example.invalid> " + nr + b"\n")),
                                                      ("r", ("blob", b"Bea <b@example.invalid> " + nr + b"\n"))], diverged)
        self.assertTrue(conflicts.conflicted("R", history.normalise_email("123+raw@users.noreply.github.com")))
        # a display name only: the same identity, no conflict
        _m, conflicts = history.lineage_identity_map([("l", ("blob", b"Alex A <a@example.invalid> <r@example.invalid>\n")),
                                                      ("r", ("blob", b"Alex B <a@example.invalid> <r@example.invalid>\n"))], diverged)
        self.assertFalse(conflicts.conflicted("R", "r@example.invalid"))
        (kind, content), conflicts = history.lineage_identity_map([("old", ("blob", old)), ("new", ("unreadable", None))], contains)
        self.assertEqual(history.parse_mailmap(content)[("x@example.invalid", None)], ("Alex", "a@example.invalid"))
        self.assertFalse(conflicts)
        self.assertEqual(history.lineage_identity_map([("x", ("unreadable", None))], diverged)[0], ("unreadable", None))
        # parse/render round trip through git: name-only, email-only and name-qualified entries
        text = (b"# comment\nAlex Atlas <a@example.invalid>\n<b@example.invalid> <bea@old.example.invalid>\n"
                b"Cy <c@example.invalid> Old Cy <cy@example.invalid>\n")
        self.assertEqual(history.parse_mailmap(history.render_mailmap(history.parse_mailmap(text))), history.parse_mailmap(text))


def snapshot(root: Path) -> dict:
    """Every file and folder under root (.git included) with size and mtime, read without git."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            st = os.lstat(os.path.join(dirpath, name))
            out[os.path.relpath(os.path.join(dirpath, name), root)] = (st.st_size, st.st_mtime_ns)
    return out


if __name__ == "__main__":
    unittest.main()
