"""scripts/github_matrix.py: the Windows and macOS matrix for a merge request, and the reuse of a
green run for a release. Fakes only: no network, no push, no real remote.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir


def _load():
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("_gm_github_matrix", ROOT / "scripts" / "github_matrix.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


G = _load()
TREE = "1" * 40
WF = ".github/workflows/ci.yml"


def _run(tree=TREE, event="push", conclusion="success", path=WF, rid=1, head_sha="2" * 40):
    return {"id": rid, "event": event, "status": "completed", "conclusion": conclusion, "path": path,
            "head_sha": head_sha, "html_url": f"https://github.invalid/runs/{rid}",
            "jobs_url": f"https://api.github.invalid/runs/{rid}/jobs", "head_commit": {"tree_id": tree}}


def _jobs(*conclusions):
    return [{"status": "completed", "conclusion": c} for c in conclusions]


def _git(cwd, *args, env=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


class BranchNameTests(unittest.TestCase):
    def test_one_branch_per_commit(self):
        self.assertEqual(G.branch_name(42, "abcdef0123456789" * 2 + "abcdef01"), "ci-mr/42-abcdef012345")
        self.assertNotEqual(G.branch_name(42, "a" * 40), G.branch_name(42, "b" * 40))

    def test_refuses_what_is_no_iid_or_sha(self):
        for iid, sha in (("4x", "a" * 40), ("", "a" * 40), (7, "a" * 11), (7, "A" * 40), (7, "../main" + "a" * 12)):
            with self.subTest(iid=iid, sha=sha), self.assertRaises(ValueError):
                G.branch_name(iid, sha)


class CleanupTests(unittest.TestCase):
    NOW = 100 * 86400.0

    def test_older_commits_of_the_same_mr_and_old_branches_go(self):
        refs = {"ci-mr/7-aaaaaaaaaaaa": self.NOW - 60,       # this MR, an older commit
                "ci-mr/7-bbbbbbbbbbbb": self.NOW,            # the branch just pushed
                "ci-mr/70-cccccccccccc": self.NOW - 60,      # another MR whose iid starts with 7
                "ci-mr/8-dddddddddddd": self.NOW - 15 * 86400,   # another MR, older than 14 days
                "ci-mr/9-eeeeeeeeeeee": self.NOW - 13 * 86400,   # another MR, younger
                "main": 0}
        self.assertEqual(G.branches_to_delete(refs, 7, "ci-mr/7-bbbbbbbbbbbb", self.NOW),
                         ["ci-mr/7-aaaaaaaaaaaa", "ci-mr/8-dddddddddddd"])

    def test_the_kept_branch_is_never_deleted_even_when_old(self):
        self.assertEqual(G.branches_to_delete({"ci-mr/7-aaaaaaaaaaaa": 0}, 7, "ci-mr/7-aaaaaaaaaaaa", self.NOW), [])


class ReusableRunTests(unittest.TestCase):
    def _find(self, runs, jobs=None):
        asked = []

        def jobs_of(run):
            asked.append(run["id"])
            return (jobs or {}).get(run["id"], _jobs("success", "success"))
        return G.reusable_run(TREE, runs, jobs_of), asked

    def test_a_green_push_run_on_the_same_tree_is_reused(self):
        run, _a = self._find([_run(tree="3" * 40, rid=1), _run(rid=2), _run(rid=3)])
        self.assertEqual(run["id"], 2)

    def test_a_tree_that_differs_in_one_character_is_not_reused(self):
        run, asked = self._find([_run(tree="1" * 39 + "2"), _run(tree="1" * 39), _run(tree=None)])
        self.assertIsNone(run)
        self.assertEqual(asked, [])

    def test_a_pull_request_run_tested_another_tree_and_does_not_count(self):
        run, asked = self._find([_run(event="pull_request")])
        self.assertIsNone(run)
        self.assertEqual(asked, [])

    def test_skipped_failed_or_missing_jobs_do_not_count(self):
        # the release commit's run concludes success with every job skipped
        for jobs in (_jobs("skipped", "skipped"), _jobs("success", "failure"), _jobs("success", "cancelled"), []):
            with self.subTest(jobs=jobs):
                run, _a = self._find([_run(rid=5)], {5: jobs})
                self.assertIsNone(run)

    def test_a_red_run_or_another_workflow_does_not_count(self):
        run, _a = self._find([_run(conclusion="failure"), _run(path=".github/workflows/other.yml")])
        self.assertIsNone(run)

    def test_a_short_or_odd_tree_is_refused(self):
        for tree in ("", "1" * 12, "1" * 40 + "\n", "G" * 40):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                G.reusable_run(tree, [], lambda r: [])

    def test_two_commits_with_the_same_tree_match_and_a_changed_file_does_not(self):
        # real git: the release candidate is another commit (a merge) with the tree of the merge request run
        with tempfile.TemporaryDirectory() as d:
            # a git hook runs this suite with GIT_INDEX_FILE and GIT_DIR set: without them removed, the
            # throw-away repository's `git add` staged its file in the real repository (2026-10-15)
            clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env = dict(clean, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull)
            _git(d, "init", "-q", env=env)
            Path(d, "a.txt").write_text("one\n")
            _git(d, "add", "a.txt", env=env)
            _git(d, "commit", "-q", "-m", "x", env=env)
            first = _git(d, "rev-parse", "HEAD", env=env)
            twin = _git(d, "commit-tree", f"{first}^{{tree}}", "-p", first, "-m", "same files", env=env)
            Path(d, "a.txt").write_text("two\n")
            _git(d, "commit", "-q", "-am", "y", env=env)
            changed = _git(d, "rev-parse", "HEAD", env=env)
            cwd = os.getcwd()
            os.chdir(d)
            try:
                with mock.patch.dict(os.environ, env, clear=True):
                    trees = {name: G.tree_of(sha) for name, sha in
                             (("first", first), ("twin", twin), ("changed", changed))}
            finally:
                os.chdir(cwd)
        self.assertNotEqual(first, twin)
        runs = [_run(tree=trees["first"], head_sha=first)]
        self.assertIsNotNone(G.reusable_run(trees["twin"], runs, lambda r: _jobs("success")))
        self.assertIsNone(G.reusable_run(trees["changed"], runs, lambda r: _jobs("success")))


class ReuseCommandTests(unittest.TestCase):
    def _reuse(self, answers):
        urls = []

        def fake_get(url, tries=3):
            urls.append(url)
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return a
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            cwd = os.getcwd()
            os.chdir(d)
            try:
                with mock.patch.object(G, "_get", fake_get), mock.patch.object(G, "tree_of", lambda sha: TREE), \
                        redirect_stdout(out), redirect_stderr(err):
                    rc = G.cmd_reuse("4" * 40)
                f = Path(G.RELEASE_DECISION)
                self.written = json.loads(f.read_text()) if f.exists() else None
            finally:
                os.chdir(cwd)
        return rc, out.getvalue(), err.getvalue(), urls

    def test_the_file_of_a_reuse_passes_the_check_of_the_release(self):
        # the writer and the reader must agree, or the mirror skips its push and the release waits for nothing
        run = _run(rid=9) | {"html_url": f"https://github.com/{G.CI_REPO}/actions/runs/9"}
        with tempfile.TemporaryDirectory() as d:
            cwd = os.getcwd()
            os.chdir(d)
            try:
                with mock.patch.object(G, "_get", lambda url, tries=3: {"workflow_runs": [run]} if "runs?" in url
                                       else {"jobs": _jobs("success")}), \
                        mock.patch.object(G, "tree_of", lambda sha: TREE), redirect_stdout(io.StringIO()), \
                        redirect_stderr(io.StringIO()):
                    self.assertEqual(G.cmd_reuse("4" * 40), 0)
                    self.assertEqual(G.cmd_reused("4" * 40), 0)
                    self.assertEqual(G.cmd_reused("5" * 40), 1)
            finally:
                os.chdir(cwd)

    def test_a_reused_run_is_written_for_the_release_with_its_commit(self):
        rc, _o, _e, _u = self._reuse([{"workflow_runs": [_run(rid=9)]}, {"jobs": _jobs("success")}])
        self.assertEqual(rc, 0)
        self.assertEqual(self.written, {"sha": "4" * 40, "reused": "https://github.invalid/runs/9"})
        rc, _o, _e, _u = self._reuse([{"workflow_runs": []}, {"workflow_runs": []}])
        self.assertEqual((rc, self.written), (1, None))

    def test_the_ci_repository_then_the_mirror_and_stdout_is_the_run_url(self):
        rc, out, err, urls = self._reuse([{"workflow_runs": [_run(tree="3" * 40)]},
                                          {"workflow_runs": [_run(rid=9)]}, {"jobs": _jobs("success")}])
        self.assertEqual(rc, 0)
        self.assertEqual(out, "https://github.invalid/runs/9\n")
        self.assertIn("same tree 111111111111", err)
        self.assertTrue(urls[0].startswith(f"https://api.github.com/repos/{G.CI_REPO}/actions/runs?event=push"))
        self.assertTrue(urls[1].startswith(f"https://api.github.com/repos/{G.MIRROR_REPO}/actions/runs?"))

    def test_no_run_or_no_answer_is_no_reuse(self):
        rc, out, _e, _u = self._reuse([{"workflow_runs": []}, {"workflow_runs": []}])
        self.assertEqual((rc, out), (1, ""))
        rc, out, err, _u = self._reuse([RuntimeError("github api: 403")])
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("no reuse", err)


REPORT = textwrap.dedent("""\
    test_ok (tests.test_a.A.test_ok) ... ok
    test_bad (tests.test_a.A.test_bad) ... FAIL

    ======================================================================
    ERROR: test_b (unittest.loader._FailedTest.test_b)
    ----------------------------------------------------------------------
    ImportError: Failed to import test module: test_b
    Traceback (most recent call last):
      File "x.py", line 1, in <module>
    ModuleNotFoundError: No module named 'winreg2'


    ======================================================================
    FAIL: test_bad (tests.test_a.A.test_bad) (case='C:\\\\x')
    ----------------------------------------------------------------------
    Traceback (most recent call last):
      File "tests/test_a.py", line 9, in test_bad
        self.assertEqual(1, 2)
    AssertionError: 1 != 2

    ----------------------------------------------------------------------
    Ran 2 tests in 0.010s

    FAILED (failures=1, errors=1)
    """)


class UnittestReportTests(unittest.TestCase):
    def test_each_failure_with_the_last_line_of_its_traceback(self):
        self.assertEqual(G.unittest_failures(REPORT), [
            ("test_b (unittest.loader._FailedTest.test_b)", "ModuleNotFoundError: No module named 'winreg2'"),
            ("test_bad (tests.test_a.A.test_bad) (case='C:\\\\x')", "AssertionError: 1 != 2")])

    def test_annotations_escape_and_stay_within_the_limit(self):
        lines = G.annotations([("t (m.C.t) (k=1, v=a:b)", "50% done\nnext")], 1)
        self.assertEqual(lines, ["::error title=t (m.C.t) (k=1%2C v=a%3Ab)::50%25 done%0Anext"])
        many = [(f"t{i}", "r") for i in range(14)]
        lines = G.annotations(many, 1)
        self.assertEqual(len(lines), G.MAX_ANNOTATIONS)
        self.assertEqual(lines[-1], "::error title=5 more failing tests::" + "%0A".join(f"t{i}" for i in range(9, 14)))
        self.assertEqual(len(G.annotations(many[:10], 1)), 10)

    def test_a_crash_without_a_failure_line_is_named_too(self):
        self.assertIn("exited 3 without a FAIL or ERROR line", G.annotations([], 3)[0])

    def test_the_wrapper_keeps_the_exit_code_and_annotates_a_real_failure(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "tests").mkdir()
            Path(d, "tests", "test_x.py").write_text(textwrap.dedent("""\
                import unittest
                class T(unittest.TestCase):
                    def test_good(self):
                        pass
                    def test_bad(self):
                        self.assertEqual("a", "b")
                """))
            p = subprocess.run([sys.executable, str(ROOT / "scripts" / "github_matrix.py"), "unit"], cwd=d,
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 1, p.stdout)
            self.assertIn("test_good (test_x.T", p.stdout)
            self.assertRegex(p.stdout, r"::error title=test_bad \(test_x\.T[^:]*::AssertionError: 'a' != 'b'")


class SharedWaitTests(unittest.TestCase):
    def test_the_wait_returns_the_newest_run_per_name_for_the_report(self):
        w = G.wait_for_github_checks
        answer = {"check_runs": [{"id": 1, "name": "win", "status": "completed", "conclusion": "cancelled"},
                                 {"id": 2, "name": "win", "status": "completed", "conclusion": "failure"},
                                 {"id": 3, "name": "mac", "status": "completed", "conclusion": "success"}]}

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        import json
        body = json.dumps(answer).encode()
        with mock.patch.object(w.urllib.request, "urlopen", lambda req, timeout=30: _Resp(body)), \
                redirect_stdout(io.StringIO()):
            rc, runs = w.wait("cafe1234beef", "o/r", 1, poll=60)
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(r["id"] for r in runs), [2, 3])


class WaitJobTests(unittest.TestCase):
    """windows_macos pushes and writes matrix.json; the delayed windows_macos_wait waits for that commit (#122). The
    decision is an artifact: a pipeline variable outranks a dotenv variable, so a variable must change nothing."""

    def wait(self, decision, env=None):
        calls = []

        def fake_wait(sha, repo, timeout, poll=30):
            calls.append((sha, repo, timeout))
            return 1, []
        with tempfile.TemporaryDirectory() as d:
            cwd = os.getcwd()
            os.chdir(d)
            try:
                if decision is not None:
                    Path("matrix.json").write_text(decision if isinstance(decision, str) else json.dumps(decision))
                with mock.patch.dict(os.environ, env or {}), \
                        mock.patch.object(G.wait_for_github_checks, "wait", fake_wait), \
                        mock.patch.object(G, "_report_failures", lambda runs: None), redirect_stdout(io.StringIO()):
                    return G.cmd_wait(), calls
            finally:
                os.chdir(cwd)

    def test_a_reused_run_passes_without_a_wait(self):
        self.assertEqual(self.wait({"sha": "", "reused": f"https://github.com/{G.CI_REPO}/actions/runs/1"}), (0, []))

    def test_no_commit_fails_and_does_not_wait(self):
        for decision in (None, "", "not json", [], {"sha": ""}, {"sha": "abc"}, {"sha": "g" * 40},
                         {"sha": "", "reused": None}, {"sha": "", "reused": True}, {"sha": "", "reused": "None"},
                         {"sha": "", "reused": "https://github.invalid/runs/1"}, {"sha": None, "reused": ""}):
            with self.subTest(decision=decision):
                self.assertEqual(self.wait(decision), (1, []))

    def test_the_wait_takes_the_pushed_commit_and_a_red_matrix_fails(self):
        rc, calls = self.wait({"sha": "a" * 40, "reused": ""}, {"MATRIX_TIMEOUT_MIN": "32"})
        self.assertEqual(rc, 1)
        self.assertEqual(calls, [("a" * 40, G.CI_REPO, 32.0)])

    def test_the_jobs_read_no_variable_for_the_commit_or_the_reuse(self):
        # matrix.json carries both: a dotenv or pipeline variable must not be able to stand in for it
        import re
        src = "".join((ROOT / "scripts" / f).read_text(encoding="utf-8")
                      for f in ("github_matrix.py", "wait_for_github_checks.py"))
        read = set(re.findall(r"(?:os\.environ(?:\.get)?[\[(]|getenv\()[\"']([A-Z_0-9]+)", src))
        self.assertEqual(read, {"CI_MERGE_REQUEST_IID", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "MATRIX_TIMEOUT_MIN"})

    def test_the_mr_job_writes_the_pushed_commit_or_the_reused_run(self):
        sha = "c" * 40
        # CI_COMMIT_SHA names another commit: the job takes the commit of its checkout (git rev-parse HEAD)
        env = {"CI_MERGE_REQUEST_IID": "7", "CI_COMMIT_SHA": "e" * 40, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "next"}
        ok = subprocess.CompletedProcess([], 0, "", "")
        for found, want in (({"html_url": "u", "head_sha": "d" * 40}, {"sha": "", "reused": "u"}),
                            (None, {"sha": sha, "reused": ""})):
            with self.subTest(found=found), tempfile.TemporaryDirectory() as d:
                cwd = os.getcwd()
                os.chdir(d)
                try:
                    with mock.patch.dict(os.environ, env), mock.patch.object(G, "_merged_commit", lambda h, t: h), \
                            mock.patch.object(G, "_git", lambda *a, **k: sha), \
                            mock.patch.object(G, "tree_of", lambda s: TREE), \
                            mock.patch.object(G, "find_reuse", lambda t: found), \
                            mock.patch.object(G.subprocess, "run", lambda *a, **k: ok), \
                            mock.patch.object(G, "_cleanup", lambda i, k: None), redirect_stdout(io.StringIO()):
                        self.assertEqual(G.cmd_mr(), 0)
                    self.assertEqual(json.loads(Path("matrix.json").read_text()), want)
                finally:
                    os.chdir(cwd)


class ReleaseReadsTheRunTests(unittest.TestCase):
    """The release job reads the reused run from release-matrix.json, an artifact of the mirror job, and only for the
    commit of its checkout. A pipeline variable outranks a dotenv variable: with MATRIX_REUSED_RUN as a dotenv
    variable, a pipeline on main with that variable released without a green Windows and macOS matrix (#122)."""

    def reused(self, decision, sha="5" * 40, env=None):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            cwd = os.getcwd()
            os.chdir(d)
            try:
                if decision is not None:
                    Path(G.RELEASE_DECISION).write_text(
                        decision if isinstance(decision, str) else json.dumps(decision))
                with mock.patch.dict(os.environ, env or {}), redirect_stdout(out), redirect_stderr(err):
                    return G.main(["github_matrix.py", "reused", sha]), out.getvalue()
            finally:
                os.chdir(cwd)

    def test_the_run_of_this_commit_is_reused(self):
        for run in (f"https://github.com/{G.CI_REPO}/actions/runs/3", f"https://github.com/{G.MIRROR_REPO}/actions/runs/4"):
            with self.subTest(run=run):
                self.assertEqual(self.reused({"sha": "5" * 40, "reused": run}), (0, run + "\n"))

    def test_no_file_another_commit_or_no_run_waits(self):
        run = f"https://github.com/{G.CI_REPO}/actions/runs/3"
        for decision in (None, "", "not json", [], {}, "null", {"sha": "6" * 40, "reused": run}, {"sha": "5" * 40},
                         {"sha": "5" * 40, "reused": ""}, {"sha": "5" * 39, "reused": run}, {"reused": run},
                         {"sha": "5" * 40, "reused": None}, {"sha": "5" * 40, "reused": True},
                         {"sha": "5" * 40, "reused": [run]}, {"sha": "5" * 40, "reused": " "},
                         {"sha": "5" * 40, "reused": "u"}, {"sha": "5" * 40, "reused": run + "\n"},
                         {"sha": "5" * 40, "reused": "https://github.com/other/repo/actions/runs/3"},
                         {"sha": "5" * 40, "reused": f"https://github.com/{G.CI_REPO}/actions/runs/x"},
                         {"sha": ["5" * 40], "reused": run}):
            with self.subTest(decision=decision):
                self.assertEqual(self.reused(decision), (1, ""))
        self.assertEqual(self.reused({"sha": "", "reused": run}, sha=""), (1, ""))

    def test_a_variable_cannot_stand_in_for_the_file(self):
        forged = f"https://github.com/{G.CI_REPO}/actions/runs/7"
        env = {"MATRIX_REUSED_RUN": forged, "RELEASE_MATRIX": "x", "CI_COMMIT_SHA": "6" * 40}
        self.assertEqual(self.reused(None, env=env), (1, ""))
        # the file of another commit stays another commit's, whatever the variables say
        self.assertEqual(self.reused({"sha": "6" * 40, "reused": forged}, env=env), (1, ""))

    def test_the_mirror_skips_its_push_only_when_the_release_check_passes(self):
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        mirror = ci[ci.index("\nmirror:\n"):]
        mirror = mirror[:mirror.index("\n\n")]
        self.assertIn('&& python3 scripts/github_matrix.py reused "$(git rev-parse HEAD)" >/dev/null; then', mirror)
        push = mirror.index("git push ssh://")
        self.assertIn("rm -f release-matrix.json", mirror[mirror.index("exit 0"):push])

    def test_the_release_reads_the_file_for_its_checkout_and_no_variable(self):
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("MATRIX_REUSED_RUN", ci)
        self.assertNotRegex(ci, r"(?m)^\s*dotenv:")     # no job hands a decision on as a variable
        release = ci[ci.index("\nrelease:\n"):]
        release = release[:release.index("\n\n")]
        self.assertIn('if run=$(python3 scripts/github_matrix.py reused "$(git rev-parse HEAD)"); then', release)
        self.assertRegex(release, r"needs: \[[^\]]*\bmirror\]")
        mirror = ci[ci.index("\nmirror:\n"):]
        mirror = mirror[:mirror.index("\n\n")]
        self.assertIn("- rm -f release-matrix.json", mirror)
        self.assertIn('scripts/github_matrix.py reuse "$(git rev-parse HEAD)"', mirror)
        self.assertIn("paths: [release-matrix.json]", mirror)
        self.assertEqual(G.RELEASE_DECISION, "release-matrix.json")


if __name__ == "__main__":
    unittest.main()
