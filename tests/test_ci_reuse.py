"""A test job on main reuses a merge request pass only on exactly the same git tree (scripts/ci_reuse.py, #122)."""
from __future__ import annotations

import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("ci_reuse", ROOT / "scripts" / "ci_reuse.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

TEST_JOBS = ("unit", "unit_python39", "beliefs_can_fail_replay", "harness_claude", "harness_codex")
H, C1, C2, C3 = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
T, U = ("1" * 40, "2" * 40)


NOW = 1_800_000_000.0         # the time of the main commit
DAY = 86400.0


def pipeline(sha=C1, status="success", ref="refs/merge-requests/7/head", pid=42, age=3600.0):
    started = datetime.datetime.fromtimestamp(NOW - age, datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    return {"last_pipeline": {"id": pid, "sha": sha, "status": status, "ref": ref, "web_url": f"p/{pid}",
                              "created_at": started}}


class PureTests(unittest.TestCase):
    def test_only_commits_with_the_tree_of_head_are_candidates(self):
        log = f"{H} {T}\n{C1} {U}\n{C2} {T}\n{C3} {T}\n"
        self.assertEqual(R.same_tree_commits(log, H), [C2, C3])
        # the first line must be head: another order names no candidate
        self.assertEqual(R.same_tree_commits(f"{C1} {T}\n{C2} {T}\n", H), [])
        self.assertEqual(R.same_tree_commits("", H), [])

    def test_only_a_green_merge_request_pipeline_on_that_commit_counts(self):
        self.assertEqual(R.mr_pipeline(pipeline(), C1, NOW)["id"], 42)
        self.assertEqual(R.mr_pipeline(pipeline(age=R.MAX_AGE_DAYS * DAY - 1), C1, NOW)["id"], 42)
        no_time = pipeline()
        no_time["last_pipeline"]["created_at"] = "yesterday"
        for bad in (pipeline(status="failed"), pipeline(status="running"), pipeline(sha=C2),
                    pipeline(ref="main"), pipeline(ref="refs/merge-requests/7/merge"),
                    pipeline(pid="42"), {"last_pipeline": None}, {},
                    pipeline(age=R.MAX_AGE_DAYS * DAY + 1), pipeline(age=-60), no_time):
            with self.subTest(bad=bad):
                self.assertIsNone(R.mr_pipeline(bad, C1, NOW))

    def test_a_record_must_name_the_job_the_commit_the_tree_and_the_pipeline(self):
        good = {"job": "unit", "sha": C1, "tree": T, "pipeline": 42}
        self.assertTrue(R.record_matches(good, "unit", C1, T, 42))
        for key, value in (("job", "unit_python39"), ("sha", C2), ("tree", U), ("pipeline", 41)):
            with self.subTest(key=key):
                self.assertFalse(R.record_matches(dict(good, **{key: value}), "unit", C1, T, 42))
        self.assertFalse(R.record_matches({}, "unit", C1, T, 42))


class ReusableTests(unittest.TestCase):
    """reusable() with the two GitLab answers stubbed: each missing or odd answer is no reuse."""

    LOG = f"{H} {T}\n{C1} {T}\n"

    def run_with(self, commit, records, log=None, commits=None):
        def api(path, raw=False):
            if path.startswith("repository/commits/"):
                answer = (commits or {}).get(path.rsplit("/", 1)[1], commit)
                if isinstance(answer, Exception):
                    raise answer
                return answer
            job = path.split("?job=")[1]
            rec = records.get(job)
            if isinstance(rec, Exception) or rec is None:
                raise rec or R.urllib.error.HTTPError(path, 404, "not found", {}, None)
            return json.dumps(rec).encode()
        with mock.patch.object(R, "_api", api), mock.patch("sys.stdout"):
            return R.reusable(list(TEST_JOBS), H, log or self.LOG, NOW)

    def rec(self, job, **kw):
        return dict({"job": job, "sha": C1, "tree": T, "pipeline": 42}, **kw)

    def test_every_job_with_its_record_is_reused(self):
        jobs, source = self.run_with(pipeline(), {j: self.rec(j) for j in TEST_JOBS})
        self.assertEqual(jobs, list(TEST_JOBS))
        self.assertEqual(source, "p/42")

    def test_a_candidate_without_records_passes_on_to_the_next_one(self):
        # the next tip has the tree too, but its last pipeline is the release merge request pipeline, which runs no
        # test job (all 12 reuses of the dry run went this way)
        log = f"{H} {T}\n{C2} {T}\n{C1} {T}\n"
        release = pipeline(sha=C2, pid=40, ref="refs/merge-requests/9/head")
        records = {j: self.rec(j) for j in TEST_JOBS}     # they name C1 and pipeline 42, so C2 gets none
        jobs, source = self.run_with(pipeline(), records, log=log, commits={C2: release, C1: pipeline()})
        self.assertEqual((jobs, source), (list(TEST_JOBS), "p/42"))

    def test_a_job_without_a_record_runs(self):
        records = {j: self.rec(j) for j in TEST_JOBS if j != "harness_claude"}
        jobs, _ = self.run_with(pipeline(), records)
        self.assertEqual(jobs, [j for j in TEST_JOBS if j != "harness_claude"])

    def test_a_record_of_another_pipeline_or_tree_runs_the_job(self):
        records = {j: self.rec(j) for j in TEST_JOBS}
        records["unit"] = self.rec("unit", pipeline=41)
        records["harness_codex"] = self.rec("harness_codex", tree=U)
        jobs, _ = self.run_with(pipeline(), records)
        self.assertEqual(jobs, ["unit_python39", "beliefs_can_fail_replay", "harness_claude"])

    def test_no_answer_and_a_red_pipeline_reuse_nothing(self):
        records = {j: self.rec(j) for j in TEST_JOBS}
        for commit in (OSError("down"), pipeline(status="failed"), pipeline(ref="main"),
                       R.urllib.error.HTTPError("x", 429, "too many", {}, None)):
            with self.subTest(commit=commit):
                self.assertEqual(self.run_with(commit, records), ([], ""))

    def test_an_artifact_that_is_no_json_runs_the_job(self):
        records = {j: self.rec(j) for j in TEST_JOBS}
        records["unit"] = ValueError("no json")
        jobs, _ = self.run_with(pipeline(), records)
        self.assertNotIn("unit", jobs)
        self.assertEqual(len(jobs), 4)


class CheckTests(unittest.TestCase):
    def test_the_age_of_a_pass_counts_to_the_time_of_the_run_not_of_the_commit(self):
        seen = []

        def git(*args):
            return "1000" if args[:3] == ("log", "-1", "--format=%ct") else (H if args[0] == "rev-parse" else "")

        def reusable(jobs, head, log, now, dry_run=False):
            seen.append(now)
            return [], ""
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.object(R, "_git", git), mock.patch.object(R, "reusable", reusable), \
                        mock.patch("sys.stdout"):
                    R.cmd_check(["unit"])
                    self.assertTrue(Path("reuse.json").exists())
            finally:
                os.chdir(cwd)
        self.assertGreater(seen[0], 1_700_000_000)


class RecordTests(unittest.TestCase):
    def test_record_writes_only_in_a_merge_request_pipeline_and_names_the_tree(self):
        def git(*args):
            return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        env = dict(os.environ, CI_JOB_NAME="unit", CI_COMMIT_SHA=git("rev-parse", "HEAD"), CI_PIPELINE_ID="42",
                   GIT_DIR=git("rev-parse", "--absolute-git-dir"))
        cmd = [sys.executable, str(ROOT / "scripts" / "ci_reuse.py"), "record"]
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(cmd, cwd=tmp, env=dict(env, CI_PIPELINE_SOURCE="push"), check=True, capture_output=True)
            self.assertFalse((Path(tmp) / "ci-tested").exists())
            subprocess.run(cmd, cwd=tmp, env=dict(env, CI_PIPELINE_SOURCE="merge_request_event"), check=True,
                           capture_output=True)
            rec = json.loads((Path(tmp) / "ci-tested" / "unit.json").read_text(encoding="utf-8"))
        self.assertEqual(rec, {"job": "unit", "sha": env["CI_COMMIT_SHA"], "tree": git("rev-parse", "HEAD^{tree}"),
                               "pipeline": 42})

    def test_a_replay_job_records_only_a_replay_of_every_belief(self):
        # a merge request into next replays the beliefs its change can touch (scripts/replay_select.py): such a run is
        # no pass of the tree, and main must never reuse it (#122)
        def git(*args):
            return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        head = git("rev-parse", "HEAD")
        env = dict(os.environ, CI_PIPELINE_SOURCE="merge_request_event", CI_PIPELINE_ID="42",
                   GIT_DIR=git("rev-parse", "--absolute-git-dir"))
        cmd = [sys.executable, str(ROOT / "scripts" / "ci_reuse.py"), "record"]
        full = {"kind": "python", "full": True, "beliefs": 676, "of": 676, "sha": head}
        cases = [
            ("beliefs_can_fail_replay", "replay-scope-python.json", full, True),
            ("beliefs_can_fail_replay", "replay-scope-python.json", dict(full, full=False, beliefs=23), False),
            ("beliefs_can_fail_replay", "replay-scope-python.json", dict(full, sha="e" * 40), False),
            ("beliefs_can_fail_replay", "replay-scope-python.json", dict(full, kind="mod"), False),
            ("beliefs_can_fail_replay", None, None, False),
            ("harness_claude", "replay-scope-mod.json", dict(full, kind="mod"), True),
            ("harness_claude", "replay-scope-mod.json", dict(full, kind="mod", full=False, beliefs=0), False),
            ("harness_claude", "replay-scope-python.json", full, False),
            ("unit", None, None, True),
        ]
        for job, name, scope, recorded in cases:
            with self.subTest(job=job, scope=scope), tempfile.TemporaryDirectory() as tmp:
                if name:
                    (Path(tmp) / name).write_text(json.dumps(scope), encoding="utf-8")
                r = subprocess.run(cmd, cwd=tmp, env=dict(env, CI_JOB_NAME=job), check=True, capture_output=True,
                                   text=True)
                self.assertEqual((Path(tmp) / "ci-tested" / f"{job}.json").exists(), recorded, r.stdout)
                if not recorded:
                    self.assertIn("not recorded", r.stdout)

    def test_every_job_that_runs_the_replay_needs_a_scope(self):
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        for job, (name, kind) in R.SCOPE_OF_JOB.items():
            with self.subTest(job):
                body = ci.split(f"\n{job}:\n", 1)[1].split("\n\n", 1)[0]
                line = next(x for x in body.splitlines()
                            if "replay_can_fail.py" in x and not x.lstrip().startswith("#"))
                self.assertIn(f"--scope-file {name}", line)
                self.assertEqual("--mod" in line, kind == "mod")
        jobs = [m.group(1) for m in re.finditer(r"^([a-z_0-9]+):\n(?:(?!^\S).*\n)*?.*replay_can_fail\.py", ci, re.M)]
        self.assertEqual(sorted(set(jobs)), sorted(R.SCOPE_OF_JOB), "every job that replays beliefs has a scope")


class DecisionTests(unittest.TestCase):
    """The test job reads the decision from the artifact of reuse_mr_result, never from a variable."""

    def decision(self, **kw):
        return dict({"pipeline": "9", "commit": C1, "jobs": ["unit", "harness_claude"], "from": "p/42"}, **kw)

    def test_only_a_named_job_of_this_pipeline_and_commit_is_reused(self):
        self.assertTrue(R.is_reused(self.decision(), "unit", "9", C1))
        self.assertFalse(R.is_reused(self.decision(), "unit_python39", "9", C1))
        self.assertFalse(R.is_reused(self.decision(), "unit", "8", C1))
        self.assertFalse(R.is_reused(self.decision(), "unit", "", C1))
        self.assertFalse(R.is_reused(self.decision(), "unit", "9", C2))
        self.assertFalse(R.is_reused(self.decision(), "unit", "9", ""))
        self.assertFalse(R.is_reused(self.decision(jobs="unit harness_claude"), "unit", "9", C1))
        self.assertFalse(R.is_reused([], "unit", "9", C1))

    def run_reused(self, decision, head, env):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".git"))
            Path(tmp, ".git", "HEAD").write_text(head + "\n", encoding="utf-8")
            if decision is not None:
                Path(tmp, "reuse.json").write_text(json.dumps(decision), encoding="utf-8")
            clean = {k: v for k, v in os.environ.items() if not k.startswith(("MAISECRETS_REUSED", "CI_"))}
            return subprocess.run([sys.executable, str(ROOT / "scripts" / "ci_reuse.py"), "reused", "unit"],
                                  cwd=tmp, env=dict(clean, **env), capture_output=True, text=True).returncode

    def test_the_job_line_ends_the_job_only_with_the_file_of_this_pipeline(self):
        self.assertEqual(self.run_reused(self.decision(), C1, {"CI_PIPELINE_ID": "9"}), 0)
        self.assertEqual(self.run_reused(self.decision(), C1, {"CI_PIPELINE_ID": "10"}), 1)
        self.assertEqual(self.run_reused(self.decision(), "ref: refs/heads/main", {"CI_PIPELINE_ID": "9"}), 1)

    def test_the_decision_reads_no_variable_of_its_own(self):
        # the decision travels as reuse.json: a dotenv or pipeline variable must not be able to stand in for it
        src = (ROOT / "scripts" / "ci_reuse.py").read_text(encoding="utf-8")
        read = set(re.findall(r"(?:os\.environ(?:\.get)?[\[(]|getenv\()[\"']([A-Z_0-9]+)", src))
        self.assertNotRegex(src, r"\benviron\b(?!\.get\(|\[)")
        self.assertEqual(read, {"GITLAB_DRY_RUN_TOKEN", "CI_JOB_TOKEN", "CI_PIPELINE_SOURCE", "CI_JOB_NAME",
                                "CI_PIPELINE_ID"})


class CiFileTests(unittest.TestCase):
    """Each test job starts with the reuse check, records its pass last, and keeps the record."""

    def test_each_test_job_checks_first_and_records_last(self):
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        for job in TEST_JOBS:
            body = ci[ci.index(f"\n{job}:\n"):]
            body = body[:body.index("\n\n")]
            with self.subTest(job=job):
                script = body[body.index("  script:\n"):].splitlines()[1:]
                steps = [s.strip() for s in script if s.strip().startswith("- ")]
                self.assertEqual(steps[0], "- *reused")
                self.assertRegex(steps[-1], r"^- python3? scripts/ci_reuse\.py record$")
                if job != "unit_python39":      # it extends unit
                    self.assertIn("needs: *needs_reuse", body)
                    self.assertIn("artifacts: *tested_record", body)

    def test_the_decision_is_an_artifact_and_the_check_needs_main(self):
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        block = ci[ci.index(".reused: &reused"):]
        block = block[:block.index("\n\n")]
        self.assertIn('"${CI_COMMIT_BRANCH:-}" = "main"', block)
        self.assertIn('python3 scripts/ci_reuse.py reused "$CI_JOB_NAME"; then exit 0; fi', block)
        self.assertNotIn("MAISECRETS_REUSED", ci)
        job = ci[ci.index("\nreuse_mr_result:"):]
        job = job[:job.index("\n\n")]
        self.assertIn("allow_failure: true", job)
        self.assertIn("|| true", job)
        self.assertIn("paths: [reuse.json]", job)
        self.assertNotIn("dotenv", job)
        for name in TEST_JOBS:
            self.assertIn(name, job)

if __name__ == "__main__":
    unittest.main()
