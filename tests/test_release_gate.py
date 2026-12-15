"""scripts/release_gate.py: the diff since the last release decides what to measure, and a span the candidate masks
worse than the release stops the gate (2026-10-22: 0.7.6 shipped a phone number it lost, found only after release)."""
from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import release_gate as gate  # noqa: E402


def result(outcomes: dict, sha: str = "abc") -> dict:
    return {"cases_sha256": sha, "per_case": outcomes}


class ReleaseGateTests(unittest.TestCase):
    def test_the_cpu_step_waits_for_two_quiet_readings_and_no_longer_than_its_limit(self):
        # the benchmark runs count hits at any load; only the CPU time waits for a quiet machine
        loads = iter([3.0, 0.4, 2.0, 0.4, 0.3])
        with mock.patch.object(gate.os, "getloadavg", lambda: (next(loads), 0, 0), create=True), \
                mock.patch.object(gate.time, "sleep") as sleep:
            gate.wait_for_quiet(limit=1.0, wait=3600, step=1)
        self.assertEqual(sleep.call_count, 4, "busy, quiet, busy again, then two quiet readings")
        now = [0.0]                                      # a clock that the mocked sleep moves on
        with mock.patch.object(gate.os, "getloadavg", lambda: (5.0, 0, 0), create=True), \
                mock.patch.object(gate.time, "sleep", lambda s: now.__setitem__(0, now[0] + s)), \
                mock.patch.object(gate.time, "monotonic", lambda: now[0]):
            waited = gate.wait_for_quiet(limit=1.0, wait=120, step=20)
        self.assertTrue(120 <= waited <= 140, waited)    # the limit, and at most one step past it

    def test_the_diff_decides_whether_to_measure(self):
        kind = gate.classify(["maisecrets/detection/personal.py", "docs/BENCHMARKS.md"])
        self.assertTrue(kind["retest"])
        self.assertFalse(kind["live"])
        kind = gate.classify(["maisecrets/hooks.py", "claude-mod/maisecrets-mod.mjs", "tests/test_x.py"])
        self.assertFalse(kind["retest"])
        self.assertTrue(kind["live"])
        kind = gate.classify(["docs/BENCHMARK-V3.md", "bench/run.py", ".gitlab-ci.yml", ".claude-plugin/plugin.json"])
        self.assertEqual((False, False), (kind["retest"], kind["live"]))

    def test_a_span_masked_worse_stops_the_gate(self):
        base = result({"a": ["full", "missed", "fp"], "b": ["partial"]})
        better = result({"a": ["full", "full", "fp"], "b": ["full"]})
        worse = result({"a": ["missed", "full"], "b": ["partial", "fp", "fp"]})
        self.assertEqual(0, gate.compare(base, better)["worse"])
        r = gate.compare(base, worse)
        self.assertEqual(1, r["worse"])
        self.assertEqual([1, 2], r["fp"])
        self.assertFalse(gate.compare(base, result({}, sha="other"))["comparable"])
        kind = gate.classify(["maisecrets/detection/core.py"])
        self.assertTrue(gate.report(kind, {"x": gate.compare(base, worse)}, None)[1])
        self.assertFalse(gate.report(kind, {"x": gate.compare(base, better)}, None)[1])

    def test_holdout_recall_may_not_fall(self):
        kind = gate.classify(["maisecrets/detection/core.py"])
        self.assertTrue(gate.report(kind, {}, (0.63, 0.61))[1])
        self.assertFalse(gate.report(kind, {}, (0.63, 0.63))[1])

    def test_the_run_is_compared_with_the_gzip_results_of_the_release(self):
        with tempfile.TemporaryDirectory() as d:
            base, run = Path(d) / "base", Path(d) / "run"
            base.mkdir()
            run.mkdir()
            with gzip.open(base / "nemotron-dev-maisecrets-full.json.gz", "wt", encoding="utf-8") as f:
                json.dump(result({"a": ["full"]}), f)
            (run / "nemotron-dev-maisecrets-full.json").write_text(json.dumps(result({"a": ["missed"]})))
            (run / "gretel-dev-maisecrets-full.json").write_text(json.dumps(result({"a": ["full"]})))
            out = gate.compare_dirs(base, run)
            self.assertEqual(1, out["nemotron-dev-maisecrets-full"]["worse"])
            self.assertFalse(out["gretel-dev-maisecrets-full"]["comparable"])



def git(cwd: Path, *args: str) -> str:
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.com")
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout.strip()


class HoldoutPairTests(unittest.TestCase):
    def test_the_last_release_is_read_before_the_candidate_writes_its_row(self):
        # bench/run.py appends the candidate's row to HOLDOUT-LOG.md: read after it, the gate compared a run with
        # itself (#13)
        root = Path(tempfile.mkdtemp(prefix="gate-holdout-"))
        (root / "bench").mkdir()
        log = root / "bench" / "HOLDOUT-LOG.md"
        log.write_text("| 2026-11-07 | v0.8.29 | holdout-v2 | x | 0.6473 |\n", encoding="utf-8")
        git(root, "init", "-q")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "baseline")

        def run_candidate():
            with open(log, "a", encoding="utf-8") as f:
                f.write("| 2026-11-08 | cand | holdout-v2 | x | 0.6100 |\n")
            return 0.61
        with mock.patch.object(gate, "ROOT", root):
            self.assertEqual(gate.holdout_pair(run_candidate), (0.6473, 0.61))
            # a second run of the gate: the failed row of the first stays in the working file, not in the baseline
            self.assertEqual(gate.holdout_pair(run_candidate), (0.6473, 0.61))


class MeasuredBaselineTests(unittest.TestCase):
    """The measurement of the gate is the next baseline: the release commit changes only the version, so the tag
    holds the measured code, and --verify-tag shows it by the git trees."""

    def repo(self, d: str) -> Path:
        r = Path(d) / "repo"
        (r / "maisecrets").mkdir(parents=True)
        (r / ".claude-plugin").mkdir()
        (r / "maisecrets" / "core.py").write_text("x = 1\n")
        (r / ".claude-plugin" / "plugin.json").write_text('{"version": "0.0.1"}\n')
        git(r, "init", "-q")
        git(r, "add", "-A")
        git(r, "commit", "-qm", "a")
        return r

    def test_the_next_version_moves_the_last_number(self):
        # empty, not unset: a project CI variable for an approved release reaches every job of the pipeline
        with mock.patch.dict(os.environ, {"MAISECRETS_RELEASE_BUMP": ""}):
            self.assertEqual("0.7.7", gate.next_version("v0.7.6"))
            self.assertEqual("1.0.10", gate.next_version("v1.0.9"))

    def test_an_approved_bump_names_the_baseline_of_the_minor_or_major_version(self):
        self.assertEqual("0.8.0", gate.next_version("v0.7.20", "minor"))
        self.assertEqual("1.0.0", gate.next_version("v0.7.20", "major"))
        with mock.patch.dict(os.environ, {"MAISECRETS_RELEASE_BUMP": "minor"}):
            self.assertEqual("0.8.0", gate.next_version("v0.7.20"))
        with mock.patch.dict(os.environ, {"MAISECRETS_RELEASE_BUMP": ""}):
            self.assertEqual("0.7.21", gate.next_version("v0.7.20"))

    def test_kept_results_are_gzip_without_local_paths_and_name_the_measured_trees(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.repo(d)
            out, dest = Path(d) / "out", Path(d) / "dest"
            out.mkdir()
            run = result({"a": ["full"]})
            run["scanner"] = {"python": str(Path.home() / "venv" / "bin" / "python3"), "checkout": str(r)}
            (out / "nemotron-dev-maisecrets-full.json").write_text(json.dumps(run))
            (out / "holdout-v2.json").write_text(json.dumps(run))
            (out / "release-gate.md").write_text("**Gate: passed**\n")
            gate.keep(out, dest, r, "0.0.2")
            text = gzip.open(dest / "nemotron-dev-maisecrets-full.json.gz", "rt", encoding="utf-8").read()
            self.assertNotIn(str(Path.home()), text)
            self.assertIn("<candidate>", text)
            self.assertTrue((dest / "holdout-v2" / "holdout-v2-v0.0.2.json.gz").exists())
            self.assertTrue((dest / "release-gate.md").exists())
            first = (dest / "nemotron-dev-maisecrets-full.json.gz").read_bytes()
            gate.keep(out, dest, r, "0.0.2")
            self.assertEqual(first, (dest / "nemotron-dev-maisecrets-full.json.gz").read_bytes())
            measured = json.loads((dest / "measured.json").read_text())
            self.assertEqual(git(r, "rev-parse", "HEAD"), measured["commit"])
            self.assertIn({"dir": "maisecrets", "tree": git(r, "rev-parse", "HEAD:maisecrets")}, measured["trees"])
            self.assertIn("measured.json", (dest / "SHA256SUMS").read_text())

    def test_a_windows_path_escaped_inside_json_is_replaced_too(self):
        # json.dumps writes C:\\Users\\… for C:\Users\…; the first version replaced only the plain form, and the
        # Windows runner kept the local paths (2026-10-22, release MR !213)
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            r = self.repo(d)
            out, dest = Path(d) / "out", Path(d) / "dest"
            out.mkdir()
            home = "C:\\Users\\tester"
            run = result({"a": ["full"]})
            run["scanner"] = {"python": home + "\\venv\\python.exe"}
            (out / "nemotron-dev-maisecrets-full.json").write_text(json.dumps(run))
            with mock.patch.object(gate.Path, "home", return_value=Path(home)):
                gate.keep(out, dest, r, "0.0.2")
            text = gzip.open(dest / "nemotron-dev-maisecrets-full.json.gz", "rt", encoding="utf-8").read()
            self.assertNotIn("tester", text)
            self.assertIn("<home>", text)

    def test_a_tag_that_changes_only_the_version_holds_the_measured_code(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.repo(d)
            res = r / "bench" / "results" / "2026-01-01-v3-0.0.2"
            res.mkdir(parents=True)
            trees = [{"dir": k, "tree": v} for k, v in gate.runtime_trees("HEAD", r).items()]
            (res / "measured.json").write_text(json.dumps({"trees": trees}))
            (r / ".claude-plugin" / "plugin.json").write_text('{"version": "0.0.2"}\n')
            git(r, "commit", "-qam", "release")
            git(r, "tag", "v0.0.2")
            self.assertEqual([], gate.verify_tag("v0.0.2", r))
            (r / "maisecrets" / "core.py").write_text("x = 2\n")
            git(r, "commit", "-qam", "change")
            git(r, "tag", "v0.0.3")
            (res.parent / "2026-01-01-v3-0.0.3").mkdir()
            (res.parent / "2026-01-01-v3-0.0.3" / "measured.json").write_text((res / "measured.json").read_text())
            self.assertEqual(["maisecrets"], gate.verify_tag("v0.0.3", r))

    def test_a_release_without_a_retest_keeps_the_last_results_and_its_own_trees(self):
        # 0.8.14 changed no detection: the gate measured nothing and wrote no results, so --verify-tag found no
        # measured.json, and the next gate would have found no baseline (2026-11-03)
        with tempfile.TemporaryDirectory() as d:
            r = self.repo(d)
            prev = Path(d) / "2026-01-01-v3-0.0.2"
            (prev / "holdout-v2").mkdir(parents=True)
            (prev / "nemotron-dev-maisecrets-full.json.gz").write_bytes(b"run")
            (prev / "holdout-v2" / "SHA256SUMS").write_text("x  holdout-v2-v0.0.2.json.gz\n")
            (prev / "measured.json").write_text('{"commit": "old"}')
            dest = r / "bench" / "results" / "2026-01-02-v3-0.0.3"
            gate.keep_unchanged(prev, dest, r, "0.0.3", "v0.0.2")
            self.assertEqual((dest / "nemotron-dev-maisecrets-full.json.gz").read_bytes(), b"run")
            self.assertTrue((dest / "holdout-v2" / "SHA256SUMS").exists())
            measured = json.loads((dest / "measured.json").read_text())
            self.assertEqual(git(r, "rev-parse", "HEAD"), measured["commit"], "this candidate, not the last release")
            self.assertIn("v0.0.2", (dest / "NOTE.md").read_text())
            self.assertIn("measured.json", (dest / "SHA256SUMS").read_text())
            (r / ".claude-plugin" / "plugin.json").write_text('{"version": "0.0.3"}\n')
            git(r, "commit", "-qam", "release")
            git(r, "tag", "v0.0.3")
            self.assertEqual([], gate.verify_tag("v0.0.3", r))



class CoverageAndTimeTests(unittest.TestCase):
    """The gate's floor for the catalog coverage and its limit for the CPU time (0.7.9)."""

    def test_coverage_may_not_fall_and_another_catalog_commit_is_not_compared(self):
        from unittest import mock
        pinned = {"commits": {"a": "c1", "b": "c1", "c": "c1"},
                  "counts": {"a": {"bare": 10, "label": 20}, "b": {"bare": 5, "label": 5},
                             "c": {"bare": 1, "label": 1}}}
        got = {"commits": {"a": "c1", "b": "c1", "c": "other"},
               "counts": {"maisecrets": {"a": {"bare": 11, "label": 20}, "b": {"bare": 4, "label": 6},
                                         "c": {"bare": 0, "label": 0}}}}
        with tempfile.TemporaryDirectory() as d:
            out, cov = Path(d), Path(d) / "pinned.json"
            cov.write_text(json.dumps(pinned))

            def fake_run(cmd, **_kw):
                (out / "coverage.json").write_text(json.dumps(got))
            with mock.patch.object(gate, "COVERAGE", cov), mock.patch.object(gate.subprocess, "run", fake_run):
                lines, failed = gate.coverage_check(Path(d), Path(d), out, "python3")
        self.assertTrue(failed)
        text = "\n".join(lines)
        self.assertIn("| b | 5 → 4 **fell** | 5 → 6 |", text)
        self.assertIn("| a | 10 → 11 | 20 → 20 |", text)
        self.assertIn("| c | not compared", text)
        got["counts"]["maisecrets"]["b"]["bare"] = 5
        with tempfile.TemporaryDirectory() as d:
            out, cov = Path(d), Path(d) / "pinned.json"
            cov.write_text(json.dumps(pinned))
            with mock.patch.object(gate, "COVERAGE", cov), mock.patch.object(
                    gate.subprocess, "run", lambda cmd, **_k: (out / "coverage.json").write_text(json.dumps(got))):
                self.assertFalse(gate.coverage_check(Path(d), Path(d), out, "python3")[1])

    def test_more_than_a_fifth_more_cpu_time_stops_the_gate(self):
        med = {"base": {"tool_1mb": 4.0, "prompt": 0.5}, "candidate": {"tool_1mb": 4.4, "prompt": 0.65}}
        # the paired ratio of the prompt decides, not the medians: +30 % in the medians, 1.05 in pairs
        self.assertFalse(gate.time_report(med, "v1", 3, (1.0, 1.0), 8, {"prompt": 1.05})[1])
        med["candidate"]["tool_1mb"] = 4.9
        lines, failed = gate.time_report(med, "v1", 3, (1.0, 1.0), 8)
        self.assertTrue(failed)
        self.assertIn("**slower**", "\n".join(lines))
        self.assertIn("say little", "\n".join(gate.time_report(med, "v1", 3, (12.0, 3.0), 8)[0]))

    def test_a_short_prompt_more_than_a_tenth_slower_in_pairs_stops_the_gate(self):
        # 0.9.61 showed 1.19 from one block of 200 prompts at equal code; in pairs equal code stays within 0.94-1.04
        med = {"base": {"tool_1mb": 4.0, "prompt": 0.39}, "candidate": {"tool_1mb": 4.0, "prompt": 0.39}}
        lines, failed = gate.time_report(med, "v1", 3, (1.0, 1.0), 8, {"prompt": 1.12})
        self.assertTrue(failed)
        self.assertIn("| short prompt | 0.39 ms | 0.39 ms | 1.12 **slower** |", "\n".join(lines))
        self.assertFalse(gate.time_report(med, "v1", 3, (1.0, 1.0), 8, {"prompt": 1.08})[1])

    def test_the_paired_prompt_runs_both_checkouts_in_worker_processes(self):
        # 200 prompts a block: the CPU clock of Windows moves in steps of about 16 ms
        with tempfile.TemporaryDirectory() as d:
            text = Path(d) / "t.txt"
            text.write_text("deploy log line with a timeout on the build step\n" * 50, encoding="utf-8")
            r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "time_detector.py"), "--prompt-pair",
                                str(ROOT), str(ROOT), str(text), "2", "200"], capture_output=True, text=True,
                               timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual(sorted(got), ["base", "candidate", "ratio"])
        self.assertGreater(got["base"], 0.0)
        self.assertGreater(got["candidate"], 0.0)
        self.assertTrue(0.2 < got["ratio"] < 5.0, got)

    def test_the_time_check_takes_the_prompt_from_the_pairs_of_each_round(self):
        calls, pairs = [], iter([{"base": 0.40, "candidate": 0.48, "ratio": 1.20},
                                 {"base": 0.38, "candidate": 0.41, "ratio": 1.15},
                                 {"base": 0.50, "candidate": 0.52, "ratio": 1.04}])

        def run(cmd, **_k):
            calls.append(cmd)
            out = pairs.__next__() if "--prompt-pair" in cmd else {"tool_1mb": 4.0, "one_line": 0.3}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(out), "")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(gate.subprocess, "run", run), \
                mock.patch.object(gate, "_git"), mock.patch.object(gate, "wait_for_quiet"), \
                mock.patch.object(gate.os, "getloadavg", return_value=(1.0, 1.0, 1.0), create=True), \
                mock.patch.object(gate, "_time_text", return_value=Path(d) / "t.txt"):
            lines, failed = gate.time_check(Path(d), "v1", Path(d))
        self.assertEqual(sum("--prompt-pair" in c for c in calls), 3, "one pair run in each round")
        self.assertEqual(len(calls), 9)
        self.assertTrue(failed, "the median of the paired ratios is 1.15: above 1.1")
        self.assertIn("| short prompt | 0.4 ms | 0.48 ms | 1.15 **slower** |", "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
