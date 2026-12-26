"""scripts/replay_can_fail.py mutates a file, runs the owning tests and puts the file back. A file with CRLF line ends
(the Windows launcher hooks/run.cmd) must come back byte for byte: read as text and written back, it came back with
LF ends after a replay in the work tree."""
import os
import shutil
import signal
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import tomllib  # noqa: F401
except ImportError:     # Python < 3.11: the replay needs tomllib
    tomllib = None

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir
sys.path.insert(0, str(ROOT / "scripts"))

LAUNCHER = b"@echo off\r\nrem a launcher\r\necho deny\r\nexit /b 0\r\n"
TEST = '''import unittest
from pathlib import Path


class T(unittest.TestCase):
    def test_deny(self):
        self.assertIn("deny", (Path(__file__).resolve().parent.parent / "launch.cmd").read_text())
'''


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class ByteRestoreTests(unittest.TestCase):
    def test_a_crlf_file_comes_back_byte_for_byte_after_a_replay(self):
        import replay_can_fail as R
        root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts" / "_run_tests_json.py", root / "scripts" / "_run_tests_json.py")
        (root / "tests").mkdir()
        (root / "tests" / "test_launch.py").write_text(TEST, encoding="utf-8")
        (root / "launch.cmd").write_bytes(LAUNCHER)
        # the second anchor holds a line end of the file: counted on text that read_text made, it is not there; the
        # third is written with LF, as every anchor of beliefs/*.toml, and the file holds CRLF (a Windows checkout)
        for find, replace in (("echo deny", "echo allow"), ("echo deny\r\nexit", "echo allow\r\nexit"),
                              ("echo deny\nexit", "echo allow\nexit")):
            with self.subTest(find=find):
                belief = {"belief": "b", "control": "C13", "runner": ["tests/test_launch.py::T::test_deny"],
                          "proof": {"file": "launch.cmd", "find": find, "replace": replace}}
                ok, why = R.replay(belief, root)
                self.assertTrue(ok, why)
                self.assertIsNone(R._baseline(belief, root), "the parallel replay counts the anchor the same way")
                self.assertEqual((root / "launch.cmd").read_bytes(), LAUNCHER, "the CRLF line ends came back")


    def test_a_multi_line_anchor_with_lf_counts_once_in_a_crlf_file_and_the_mutation_keeps_its_line_ends(self):
        import replay_can_fail as R
        text = "def f(v):\r\n    if v:\r\n        return 1\r\n    return 0\r\n"
        find, replace = "    if v:\n        return 1", "    if False:\n        return 1"
        self.assertEqual(R.anchor_count(text, find), 1)
        self.assertEqual(R.anchor_count(text.replace("\r\n", "\n"), find), 1, "an LF file as before")
        mutated = text.replace(R.in_line_ends_of(text, find), R.in_line_ends_of(text, replace), 1)
        self.assertEqual(mutated, "def f(v):\r\n    if False:\r\n        return 1\r\n    return 0\r\n")


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class ModGreenRunTests(unittest.TestCase):
    """The mod's suite (`claude plugin test`) runs every *.test.ts at once. The baseline of each belief of the mod ran
    those same tests again on the same unmutated tree: 36 runs of about 40 s in harness_claude (#122). One green run
    serves them all; each mutation still runs the suite on its own."""

    MOD = "guard one\nguard two {state}\n"

    def replay(self, jobs, state="ok", second="", claude="claude", stateful=False, extra=(), green_here_only=False):
        import subprocess as sp
        import time
        from unittest import mock
        import replay_can_fail as R
        root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-mod-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "mod.txt").write_text(self.MOD.format(state=state), encoding="utf-8")
        runs = []
        self.trees = []   # per run: (its tree, the text of mod.txt, whether the state of a green run was there)

        def fake_run(cmd, cwd=None, **kw):
            if cmd[1:3] != ["plugin", "test"]:
                raise AssertionError(f"unexpected command {cmd}")
            tree = Path(cmd[3])
            text = (tree / "mod.txt").read_text(encoding="utf-8")
            runs.append(text)
            if stateful and text == self.MOD.format(state=state):
                (tree / "state.txt").write_text("made at the green run", encoding="utf-8")
            has_state = (tree / "state.txt").exists()
            self.trees.append((str(tree.resolve()), text, has_state))
            if stateful and text != self.MOD.format(state=state):
                time.sleep(0.3)   # the mutations overlap, each in its own copy
            out = "tests/a.test.ts:\n"
            if green_here_only and tree.resolve() != root.resolve():
                text = "red in a copy"   # every test of the mod fails in a copy: each belief replays here
            first = "guard one" in text and (has_state or not stateful)
            out += f"({'pass' if first else 'fail'}) the first guard holds [1.00ms]\n"
            if second != "missing":
                verdict = second or ('pass' if 'guard two ok' in text else 'fail')
                out += f"({verdict}) the second guard holds [1.00ms]\n"
            return sp.CompletedProcess(cmd, 0, out, "")
        beliefs = [
            {"belief": "one", "control": "C2", "runner": ["tests/a.test.ts::the first guard holds"],
             "proof": {"file": "mod.txt", "find": "guard one", "replace": "guard gone"}},
            {"belief": "two", "control": "C2", "runner": ["tests/a.test.ts::the second guard holds"],
             "proof": {"file": "mod.txt", "find": "guard two", "replace": "guard none"}},
            *extra,
        ]
        child = _popen_of(lambda cmd, kw: fake_run(cmd, **kw))
        with mock.patch.object(R, "ROOT", root), mock.patch.object(R.subprocess, "Popen", child), \
                mock.patch("shutil.which", lambda name: claude if name == "claude" else None):
            results = R.replay_all(beliefs, jobs)
        self.assertEqual((root / "mod.txt").read_text(encoding="utf-8"), self.MOD.format(state=state))
        return {b["belief"]: (ok, why) for b, ok, why in results}, runs

    def test_one_green_run_serves_every_baseline_and_each_mutation_runs_its_own(self):
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                verdicts, runs = self.replay(jobs)
                self.assertEqual({k: ok for k, (ok, _w) in verdicts.items()}, {"one": True, "two": True}, verdicts)
                self.assertEqual(sum("guard gone" in r for r in runs), 1)
                self.assertEqual(sum("guard none" in r for r in runs), 1)
                # one green run per tree that runs a belief of the mod, before its first mutation there; a baseline
                # per belief made it 4 in one tree. With jobs 2 a copy that ran no green run of its own took the one
                # of another copy (round 2, B1)
                green = self.MOD.format(state="ok")
                trees = {t for t, _text, _s in self.trees}
                for tree in trees:
                    mine = [text for t, text, _s in self.trees if t == tree]
                    self.assertEqual(mine[0], green, f"the first run in {tree} is its green run")
                    self.assertEqual(mine.count(green), 1, f"one green run in {tree}")
                if jobs == 1:
                    self.assertEqual(len(runs), 3, runs)

    def test_a_mod_suite_cut_in_a_copy_fails_its_beliefs_with_no_run_here(self):
        # round 3, H1: a mod suite cut at its timeout in a copy read as "broken", an ordinary failure, and the beliefs
        # replayed here and passed
        from unittest import mock
        import replay_can_fail as R
        root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-mod-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "mod.txt").write_text(self.MOD.format(state="ok"), encoding="utf-8")
        calls = []

        def bounded(cmd, cwd):
            tree = Path(cmd[3]).resolve()
            text = (tree / "mod.txt").read_text(encoding="utf-8")
            calls.append(tree)
            if tree != root.resolve() and text == self.MOD.format(state="ok"):
                return "", "", None, True     # the green run in a copy is cut at its timeout
            out = "tests/a.test.ts:\n"
            out += f"({'pass' if 'guard one' in text else 'fail'}) the first guard holds [1.00ms]\n"
            out += f"({'pass' if 'guard two ok' in text else 'fail'}) the second guard holds [1.00ms]\n"
            return out, "", 0, False
        beliefs = [
            {"belief": "one", "control": "C2", "runner": ["tests/a.test.ts::the first guard holds"],
             "proof": {"file": "mod.txt", "find": "guard one", "replace": "guard gone"}},
            {"belief": "two", "control": "C2", "runner": ["tests/a.test.ts::the second guard holds"],
             "proof": {"file": "mod.txt", "find": "guard two", "replace": "guard none"}},
        ]
        with mock.patch.object(R, "ROOT", root), mock.patch.object(R, "_run_bounded", bounded), \
                mock.patch("shutil.which", lambda name: "claude" if name == "claude" else None), \
                mock.patch("builtins.print"):
            results = R.replay_all(beliefs, 2)
        self.assertEqual([ok for _b, ok, _w in results], [False, False], results)
        self.assertNotIn(root.resolve(), calls, "nothing ran here")

    def test_the_beliefs_that_replay_here_share_one_green_run_here(self):
        # round 2, M1: each belief of the mod that replayed here ran the suite again for its baseline, unlike --jobs 1
        serial, _runs = self.replay(1)
        verdicts, runs = self.replay(2, green_here_only=True)
        self.assertEqual(verdicts, serial)
        green = self.MOD.format(state="ok")
        mine = [text for t, text, _s in self.trees if not Path(t).name.startswith("tree-")]
        self.assertEqual(mine.count(green), 1, mine)
        self.assertEqual(sorted(mine), sorted([green, "guard gone\nguard two ok\n", "guard one\nguard none ok\n"]))

    def test_a_mutation_without_effect_is_no_kill_in_a_copy_without_its_own_green_run(self):
        # round 2, B1: the green run of the mod's suite in one copy left state there; a mutation without effect ran
        # in another copy without that state, went red, and counted as a kill
        same = [{"belief": f"same{i}", "control": "C2", "runner": ["tests/a.test.ts::the first guard holds"],
                 "proof": {"file": "mod.txt", "find": "guard one", "replace": "guard one" + " " * i}}
                for i in (1, 2)]
        serial, _runs = self.replay(1, stateful=True, extra=same)
        self.assertFalse(serial["same1"][0], serial)
        self.assertIn("stayed GREEN", serial["same1"][1])
        verdicts, _runs = self.replay(4, stateful=True, extra=same)
        self.assertEqual(verdicts, serial)
        mutated = [(t, s) for t, text, s in self.trees if text != self.MOD.format(state="ok")]
        self.assertEqual(len(mutated), 4)
        self.assertEqual([t for t, s in mutated if not s], [], "each copy ran its own green run first")

    def test_a_test_red_in_the_green_run_fails_its_belief_before_any_mutation(self):
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                verdicts, runs = self.replay(jobs, state="broken")
                self.assertTrue(verdicts["one"][0], verdicts)
                self.assertEqual(verdicts["two"], (False, "the owning tests are red before the mutation; no evidence"))
                self.assertFalse(any("guard none" in r for r in runs), "no mutation of a belief that was red first")

    def test_a_skip_or_a_missing_line_in_the_green_run_is_no_green(self):
        skipped = "an owning test was skipped here (a missing tool?); a skip is no evidence"
        broken = "an owning test cannot run here (an import or a class set-up fails); no evidence"
        for jobs in (1, 2):
            for second, why in (("skip", skipped), ("todo", skipped), ("missing", broken)):
                with self.subTest(jobs=jobs, second=second):
                    verdicts, runs = self.replay(jobs, second=second)
                    self.assertTrue(verdicts["one"][0], verdicts)
                    self.assertFalse(verdicts["two"][0])
                    self.assertTrue(verdicts["two"][1].startswith(why), verdicts["two"])
                    self.assertFalse(any("guard none" in r for r in runs))

    def test_in_a_replay_a_broken_mod_baseline_names_the_green_run(self):
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                verdicts, _runs = self.replay(jobs, second="missing")
                self.assertIn("claude plugin test ended with exit code 0", verdicts["two"][1], verdicts)

    def test_without_the_claude_binary_every_belief_of_the_mod_cannot_run(self):
        broken = "an owning test cannot run here (an import or a class set-up fails); no evidence"
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                verdicts, runs = self.replay(jobs, claude=None)
                self.assertEqual({k: (ok, why.startswith(broken)) for k, (ok, why) in verdicts.items()},
                                 {"one": (False, True), "two": (False, True)}, verdicts)
                self.assertEqual(runs, [])


GUARD = "LIMIT = 1\n"
GUARD_TEST = '''import subprocess
import sys
import unittest
from pathlib import Path

HERE = str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, HERE)
import guard  # noqa: E402


class T(unittest.TestCase):
    def test_limit_here(self):
        self.assertEqual(guard.LIMIT, 1)

    def test_limit_in_a_child(self):
        # -I ignores PYTHONPYCACHEPREFIX: this child reads and writes the tree's own __pycache__
        code = "import sys; sys.path.insert(0, sys.argv[1]); import guard; print(guard.LIMIT)"
        out = subprocess.run([sys.executable, "-I", "-c", code, HERE], capture_output=True, text=True).stdout
        self.assertEqual(out.strip(), "1")
'''
LEAVER_TEST = '''import os
import subprocess
import sys
import unittest


class T(unittest.TestCase):
    def test_leaves_a_child(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        with open(os.environ["LEAVER_PID"], "w") as fh:
            fh.write(str(child.pid))

    def test_leaves_nothing(self):
        pass

    def test_hangs_with_a_child(self):
        self.test_leaves_a_child()
        import time
        time.sleep(30)
'''


def _tree(test_text: str, name: str) -> Path:
    root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-cache-"))
    (root / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts" / "_run_tests_json.py", root / "scripts" / "_run_tests_json.py")
    (root / "tests").mkdir()
    (root / "tests" / name).write_text(test_text, encoding="utf-8")
    return root


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class SharedCacheTests(unittest.TestCase):
    """Every test run of one tree shares one bytecode cache (#122): an empty cache per run compiled every module
    again, 0.2 to 0.4 s of a run of about 1 s. A mutation of the same length keeps the size of the source, so only a
    time stamp of its own keeps a .pyc of the unmutated code from looking current (2026-09-27): in the shared cache,
    and in the tree's __pycache__ that a child started with -I uses."""

    def setUp(self):
        self.root = _tree(GUARD_TEST, "test_guard.py")
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "guard.py").write_text(GUARD, encoding="utf-8")
        self.stamp = (self.root / "guard.py").stat().st_mtime_ns

    def belief(self, test: str, *replacements: str) -> dict:
        proofs = [{"file": "guard.py", "find": "LIMIT = 1", "replace": r, "path": r} for r in replacements]
        runner = [f"tests/test_guard.py::T::{test}"]
        if len(proofs) == 1:
            return {"belief": test, "control": "C1", "runner": runner, "proof": proofs[0]}
        return {"belief": test, "control": "C1", "kind": "invariant", "runner": runner, "proof": proofs}

    def assert_restored(self):
        import replay_can_fail as R
        self.assertEqual((self.root / "guard.py").read_text(encoding="utf-8"), GUARD)
        self.assertGreater((self.root / "guard.py").stat().st_mtime_ns, self.stamp,
                           "the restored file gets a stamp it never had, later than its own")
        for test in ("test_limit_here", "test_limit_in_a_child"):
            self.assertEqual(R.run_tests(self.belief(test, "LIMIT = 2")["runner"], self.root)[0], 0,
                             f"{test}: the restored file runs green, no .pyc of a mutation is left")

    def test_a_mutation_of_the_same_length_turns_the_test_red_in_this_process_and_in_a_child(self):
        import replay_can_fail as R
        for test in ("test_limit_here", "test_limit_in_a_child"):
            with self.subTest(test):
                # the green run compiles guard.py; the mutation keeps its size
                ok, why = R.replay(self.belief(test, "LIMIT = 2"), self.root)
                self.assertTrue(ok, why)
                self.assert_restored()

    def test_each_mutation_of_one_file_is_compiled_again(self):
        import replay_can_fail as R
        # an invariant: two mutations of the same length in the same file, one after the other
        for test in ("test_limit_here", "test_limit_in_a_child"):
            with self.subTest(test):
                ok, why = R.replay(self.belief(test, "LIMIT = 2", "LIMIT = 3"), self.root)
                self.assertTrue(ok, why)
                self.assert_restored()

    def test_a_mutation_that_changes_nothing_stays_green_right_after_one_that_did(self):
        import replay_can_fail as R
        # an invariant runs its mutations one after the other, with no run of the restored file between them: a .pyc
        # of the first must not answer for the second, which would prove the belief by a false red
        for test in ("test_limit_here", "test_limit_in_a_child"):
            with self.subTest(test):
                ok, why = R.replay(self.belief(test, "LIMIT = 2", "LIMIT =+1"), self.root)
                self.assertFalse(ok, "the same value, written otherwise, keeps the test green")
                self.assertIn("LIMIT =+1 (guard.py): the owning tests stayed GREEN", why)
                self.assert_restored()

    def test_a_file_with_a_time_stamp_in_the_future_gets_a_later_one_for_its_mutation(self):
        from unittest import mock
        import replay_can_fail as R
        import time
        # the file's own stamp lies ahead of the clock by exactly what the replay adds to the clock
        now = int(time.time())
        os.utime(self.root / "guard.py", (now + 2, now + 2))
        self.stamp = (self.root / "guard.py").stat().st_mtime_ns
        with mock.patch("time.time", return_value=float(now)):
            ok, why = R.replay(self.belief("test_limit_in_a_child", "LIMIT = 2"), self.root)
        self.assertTrue(ok, why)
        self.assert_restored()

    def test_no_pyc_of_a_mutation_stays_in_the_trees_own_cache(self):
        import replay_can_fail as R
        ok, why = R.replay(self.belief("test_limit_in_a_child", "LIMIT = 2"), self.root)
        self.assertTrue(ok, why)
        self.assertEqual(list((self.root / "__pycache__").glob("guard.*.pyc")), [],
                         "the -I child's .pyc of the mutation was removed with the restore")

    def test_a_mutated_file_that_a_test_removes_comes_back_with_its_mode_and_a_later_stamp(self):
        from unittest import mock
        import replay_can_fail as R
        import time
        (self.root / "tests" / "test_remover.py").write_text(
            "import os\nimport unittest\nfrom pathlib import Path\n\n"
            "GUARD = Path(__file__).resolve().parent.parent / 'guard.py'\n\n\n"
            "class T(unittest.TestCase):\n    def test_removes(self):\n"
            "        if 'LIMIT = 2' in GUARD.read_text():\n"
            "            Path(os.environ['SEEN_STAMP']).write_text(str(GUARD.stat().st_mtime_ns))\n"
            "            GUARD.unlink()\n            self.fail('mutated')\n",
            encoding="utf-8")
        (self.root / "guard.py").chmod(0o750)
        seen = self.root / "seen"
        belief = {"belief": "b", "control": "C1", "runner": ["tests/test_remover.py::T::test_removes"],
                  "proof": {"file": "guard.py", "find": "LIMIT = 1", "replace": "LIMIT = 2"}}
        # the clock stands still: the restore of a removed file must still get a stamp the mutation did not have
        with mock.patch.dict(os.environ, {"SEEN_STAMP": str(seen)}), \
                mock.patch("time.time", return_value=float(int(time.time()))):
            ok, why = R.replay(belief, self.root)
        self.assertTrue(ok, why)
        guard = self.root / "guard.py"
        self.assertEqual(guard.read_text(encoding="utf-8"), GUARD)
        if os.name == "posix":
            self.assertEqual(guard.stat().st_mode & 0o777, 0o750, "the mode it had before the test removed it")
        self.assertGreater(guard.stat().st_mtime_ns, int(seen.read_text()), "a later stamp than the mutation's")

    @unittest.skipUnless(os.name == "posix", "the executable bit is POSIX")
    def test_a_mutated_file_keeps_its_mode(self):
        import replay_can_fail as R
        tool = self.root / "tool.sh"
        tool.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        tool.chmod(0o755)
        (self.root / "tests" / "test_tool.py").write_text(
            "import os\nimport unittest\nfrom pathlib import Path\n\n\nclass T(unittest.TestCase):\n"
            "    def test_runs(self):\n"
            "        self.assertTrue(os.access(Path(__file__).resolve().parent.parent / 'tool.sh', os.X_OK))\n",
            encoding="utf-8")
        belief = {"belief": "b", "control": "C1", "runner": ["tests/test_tool.py::T::test_runs"],
                  "proof": {"file": "tool.sh", "find": "echo ok", "replace": "echo no"}}
        ok, why = R.replay(belief, self.root)
        # the test checks the mode alone: a mutation of the text must leave it green, not red by a lost mode
        self.assertFalse(ok)
        self.assertIn("stayed GREEN", why)
        self.assertEqual(tool.stat().st_mode & 0o777, 0o755)
        self.assertEqual(sorted(p.name for p in self.root.iterdir() if p.name.startswith(".")), [],
                         "no file of the replay is left beside the mutated one")


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
@unittest.skipUnless(os.name == "posix", "the runner's process group is POSIX")
class LeftBehindTests(unittest.TestCase):
    """The replay found a process a test left behind by waiting 0.3 s after each run and looking for files written
    into the run's bytecode cache. The runner now starts a process group of its own; the replay asks the group."""

    def run_one(self, test: str) -> tuple[str, float]:
        import contextlib
        import io
        import time
        from unittest import mock
        import replay_can_fail as R
        root = _tree(LEAVER_TEST, "test_leaver.py")
        self.addCleanup(shutil.rmtree, root, True)
        pidfile = root / "pid"
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"LEAVER_PID": str(pidfile)}), contextlib.redirect_stderr(err):
            t0 = time.monotonic()
            rc, _out = R.run_tests([f"tests/test_leaver.py::T::{test}"], root, "b")
            spent = time.monotonic() - t0
        self.assertEqual(rc, 0)
        if pidfile.exists():
            pid = int(pidfile.read_text())
            self.addCleanup(lambda: _kill(pid))
        return err.getvalue(), spent

    def test_a_child_left_behind_is_named(self):
        err, spent = self.run_one("test_leaves_a_child")
        self.assertIn("still ran after the test runner ended", err)
        self.assertLess(spent, 10, "the replay does not wait for the child (it sleeps 30 s)")

    def test_a_run_that_times_out_ends_its_children_too(self):
        from unittest import mock
        import replay_can_fail as R
        root = _tree(LEAVER_TEST, "test_leaver.py")
        self.addCleanup(shutil.rmtree, root, True)
        pidfile = root / "pid"
        with mock.patch.dict(os.environ, {"LEAVER_PID": str(pidfile)}), mock.patch.object(R, "RUN_TIMEOUT", 3):
            rc, outcomes = R.run_tests(["tests/test_leaver.py::T::test_hangs_with_a_child"], root, "b")
        # a hang no longer ends the replay (#122, !729): the run gives no verdict, and the note names the timeout and
        # the test that ran at the cut (#276)
        self.assertEqual(rc, R.TIMED_OUT, outcomes)
        note = R.run_note(root, ["tests/test_leaver.py::T::test_hangs_with_a_child"], outcomes)
        self.assertIn("no verdict for: T::test_hangs_with_a_child", note)
        self.assertIn("timed out after 3 s (scripts/replay_can_fail.py RUN_TIMEOUT); the test running at the cut: "
                      "test_hangs_with_a_child; tests that ended: 0; not started: 0", note)
        pid = int(pidfile.read_text())
        self.addCleanup(lambda: _kill(pid))
        self.assertFalse(_alive(pid), "the child of the test was killed with the runner")

    def test_a_replay_that_is_stopped_ends_the_run_and_its_children(self):
        # a cancelled CI job sends SIGTERM (restored_on_any_exit turns it into SystemExit), a person types Ctrl-C:
        # the runner has a session of its own, so the signal does not reach it, and the replay must end it
        import subprocess
        import time
        from unittest import mock
        import replay_can_fail as R
        root = _tree(LEAVER_TEST, "test_leaver.py")
        self.addCleanup(shutil.rmtree, root, True)
        pidfile = root / "pid"
        real_wait = subprocess.Popen.wait
        runners = []

        def wait(proc, timeout=None):
            if timeout is None:
                return real_wait(proc)
            runners.append(proc.pid)
            deadline = time.monotonic() + 20
            while not pidfile.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            raise KeyboardInterrupt
        with mock.patch.dict(os.environ, {"LEAVER_PID": str(pidfile)}), \
                mock.patch.object(subprocess.Popen, "wait", wait):
            with self.assertRaises(KeyboardInterrupt):
                R.run_tests(["tests/test_leaver.py::T::test_hangs_with_a_child"], root, "b")
        child = int(pidfile.read_text())
        self.addCleanup(lambda: _kill(child))
        self.assertFalse(_alive(runners[0]), "the runner was ended")
        self.assertFalse(_alive(child), "the child of the test was ended")

    def test_a_signal_ends_the_runs_of_the_worker_threads(self):
        # a signal reaches only the main thread; the runners of the workers have sessions of their own
        import subprocess
        import threading
        import time
        from unittest import mock
        import replay_can_fail as R
        self.addCleanup(R._STOP.clear)
        root = _tree(LEAVER_TEST, "test_leaver.py")
        self.addCleanup(shutil.rmtree, root, True)
        pidfile = root / "pid"
        runners = []
        real_popen = subprocess.Popen

        def popen(*a, **kw):
            proc = real_popen(*a, **kw)
            runners.append(proc.pid)
            return proc
        done = {}
        with mock.patch.dict(os.environ, {"LEAVER_PID": str(pidfile)}), mock.patch.object(R.subprocess, "Popen", popen):
            worker = threading.Thread(target=lambda: done.setdefault(
                "rc", R.run_tests(["tests/test_leaver.py::T::test_hangs_with_a_child"], root, "b")[0]))
            worker.start()
            deadline = time.monotonic() + 20
            while not pidfile.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            child = int(pidfile.read_text())
            self.addCleanup(lambda: _kill(child))
            with self.assertRaises(SystemExit) as stop:
                R._on_signal(signal.SIGTERM, None)
            self.assertEqual(stop.exception.code, 128 + signal.SIGTERM)
            worker.join(20)
        self.assertFalse(worker.is_alive(), "the worker's run ended at once")
        self.assertFalse(_alive(runners[0]), "the runner was ended")
        self.assertFalse(_alive(child), "the child of the test was ended")
        with self.assertRaises(SystemExit):
            R.run_tests(["tests/test_leaver.py::T::test_leaves_nothing"], root, "b")
        with self.assertRaises(KeyboardInterrupt):
            R._on_signal(signal.SIGINT, None)

    def test_a_stop_while_the_main_thread_holds_the_runner_lock_does_not_hang(self):
        import threading
        import replay_can_fail as R
        self.addCleanup(R._STOP.clear)

        def stop_inside():
            with R._RUNNERS_LOCK:
                R._stop_all()
        worker = threading.Thread(target=stop_inside, daemon=True)
        worker.start()
        worker.join(5)
        self.assertFalse(worker.is_alive(), "a signal in the middle of a serial run must not wait for itself")

    def test_each_replay_starts_without_the_stop_of_an_earlier_one(self):
        import contextlib
        import io
        import replay_can_fail as R
        R._STOP.set()
        self.addCleanup(R._STOP.clear)
        with contextlib.redirect_stdout(io.StringIO()):
            R.main(["--belief", "no-such-belief"])
        self.assertFalse(R._STOP.is_set())

    def test_a_run_without_a_child_is_quiet(self):
        err, _spent = self.run_one("test_leaves_nothing")
        self.assertNotIn("still ran", err)


def _alive(pid: int) -> bool:
    import time
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        try:
            # a killed child that nobody reaps (PID 1 of a container) stays a zombie: dead too
            with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
                if fh.read().rpartition(")")[2].split()[0] == "Z":
                    return False
        except OSError:
            pass
        time.sleep(0.05)
    return True


def _kill(pid: int) -> None:
    import signal
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _popen_of(run):
    """A fake subprocess.Popen whose communicate() gives what run(cmd, kw) gives: a CompletedProcess, or a
    TimeoutExpired (then a second communicate() gives its output)."""
    import subprocess as sp

    class Child:
        def __init__(self, cmd, **kw):
            # no real pid: never 0, which os.killpg would read as the replay's own group
            self.args, self.pid, self.kw, self.cut = cmd, 4194304 + 12345, kw, None

        def communicate(self, timeout=None):
            if self.cut is not None:
                return self.cut
            try:
                r = run(self.args, dict(self.kw, timeout=timeout))
            except sp.TimeoutExpired as e:
                def text(b):
                    return b.decode() if isinstance(b, bytes) else (b or "")
                self.cut, self.returncode = (text(e.output), text(e.stderr)), -9
                raise
            self.returncode = r.returncode
            return r.stdout, r.stderr

        def kill(self):
            pass
    return Child


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class ModBrokenNoteTests(unittest.TestCase):
    """A mutation of the mod whose owning test has no line says why: the run's exit code or its timeout, and the end of
    its output (#122: c30 gave "broke an import" in CI and passed locally, with nothing to read)."""

    def verdict(self, run):
        import subprocess as sp
        from unittest import mock
        import replay_can_fail as R
        root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-note-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "mod.txt").write_text("guard one\n", encoding="utf-8")
        belief = {"belief": "one", "control": "C2", "runner": ["tests/a.test.ts::the guard holds"],
                  "proof": {"file": "mod.txt", "find": "guard one", "replace": "guard gone"}}
        with mock.patch.object(R.subprocess, "Popen", _popen_of(lambda cmd, kw: run(sp, cmd, kw))), \
                mock.patch.object(R.os, "killpg", lambda *a: None, create=True), \
                mock.patch("shutil.which", lambda name: "claude"):
            return R._replay_one(belief, R.proofs_of(belief)[0], root)

    def test_a_missing_line_names_the_exit_code_and_the_end_of_the_output(self):
        out = "tests/a.test.ts:\nerror: an uncaught rejection in a test\n"
        ok, why, _red = self.verdict(lambda sp, cmd, kw: sp.CompletedProcess(cmd, 3, out, "bun: killed"))
        self.assertFalse(ok)
        self.assertIn("no outcome for: the guard holds", why)
        self.assertIn("exit code 3", why)
        self.assertIn("an uncaught rejection", why)
        self.assertIn("bun: killed", why)

    def test_a_timeout_names_the_timeout_and_proves_nothing(self):
        # the owning test's line came before the timeout: still no proof, a red as little as a green
        for verdict in ("fail", "pass"):
            def run(sp, cmd, kw, verdict=verdict):
                self.assertEqual(kw.get("timeout"), 600)
                raise sp.TimeoutExpired(cmd, 600, output=f"tests/a.test.ts:\n({verdict}) the guard holds\n".encode())
            with self.subTest(verdict=verdict):
                ok, why, _red = self.verdict(run)
                self.assertFalse(ok)
                self.assertIn("timed out after 600 s (scripts/replay_can_fail.py RUN_TIMEOUT)", why)
                self.assertIn("1 test lines", why)

    def test_a_run_ended_by_a_signal_proves_nothing(self):
        # the owning test's (fail) line came, then the run was killed: no red
        ok, why, _red = self.verdict(lambda sp, cmd, kw: sp.CompletedProcess(
            cmd, -9, "tests/a.test.ts:\n(fail) the guard holds\n", ""))
        self.assertFalse(ok)
        self.assertIn("exit code -9", why)

    def test_a_timed_out_green_run_gives_no_baseline(self):
        import subprocess as sp
        from unittest import mock
        import replay_can_fail as R

        def run(cmd, kw):
            raise sp.TimeoutExpired(cmd, 600, output=b"tests/a.test.ts:\n(pass) the guard holds\n")
        with mock.patch.object(R.subprocess, "Popen", _popen_of(run)), \
                mock.patch.object(R.os, "killpg", lambda *a: None, create=True), \
                mock.patch("shutil.which", lambda name: "claude"):
            self.assertEqual(R.mod_suite(Path(tempfile.mkdtemp(prefix="maisecrets-replay-green-"))), {})

    def test_the_note_keeps_the_end_and_masks_a_secret(self):
        token = "ghp_" + "Zq7Lm2Xc9Vb4Nn1Ss8Dd6Ff3Gg5Hh0Jj2Kk4P"
        out = "tests/a.test.ts:\n" + "\n".join(f"line {i} " + "x" * 200 for i in range(20)) + "\nTHE LAST LINE\n"
        ok, why, _red = self.verdict(lambda sp, cmd, kw: sp.CompletedProcess(cmd, 1, out, f"token {token}\n"))
        self.assertFalse(ok)
        self.assertIn("THE LAST LINE", why)
        self.assertNotIn("line 0 ", why)
        self.assertNotIn(token, why)
        self.assertIn("<SECRET>", why, "premise: the detector found the token")


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class CutRunTests(unittest.TestCase):
    """A run that a signal ended, or that a stop of the replay cut, proves nothing and leaves no runner (#122)."""

    def test_a_python_run_ended_by_a_signal_is_a_crash_also_with_a_report(self):
        import json
        from unittest import mock
        import replay_can_fail as R
        root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-sig-"))
        self.addCleanup(shutil.rmtree, root, True)

        class Killed:
            def __init__(self, cmd, **kw):
                Path(cmd[2]).write_text(json.dumps({"tests.test_x.T.test_guard": "fail"}), encoding="utf-8")
                self.pid, self.returncode = 4194304 + 7, -9

            def wait(self, timeout=None):
                return -9
        with mock.patch.object(R.subprocess, "Popen", Killed), \
                mock.patch.object(R, "_left_behind", lambda pid: False):
            rc, outcomes = R.run_tests(["tests/test_x.py::T::test_guard"], root, "b")
        self.assertEqual(rc, R.CRASHED, outcomes)
        note = R.run_note(root, ["tests/test_x.py::T::test_guard"], outcomes)
        self.assertIn("no valid report for: T::test_guard", note)
        self.assertIn("exit code -9", note)

    def test_a_stop_during_the_mod_run_ends_its_group_and_a_late_drain_keeps_the_output(self):
        import subprocess as sp
        from unittest import mock
        import replay_can_fail as R
        killed, plain, registered = [], [], []

        class Child:
            pid = 4194304 + 9

            def __init__(self, cmd, **kw):
                self.calls = 0

            def communicate(self, timeout=None):
                registered.append(self.pid in R._RUNNERS)
                self.calls += 1
                if mode == "stop":
                    raise KeyboardInterrupt
                if self.calls == 1:
                    raise sp.TimeoutExpired("claude", timeout)
                self.drain = timeout
                # CPython's TimeoutExpired holds bytes here, also with text=True
                raise sp.TimeoutExpired("claude", timeout, output=b"tests/a.test.ts:\nLINE-BEFORE\n",
                                        stderr=b"an error line\n")

            def kill(self):
                plain.append("kill")
        with mock.patch.object(R.subprocess, "Popen", Child), \
                mock.patch.object(R.os, "killpg", lambda pid, sig: killed.append(pid), create=True):
            mode = "stop"
            with self.assertRaises(KeyboardInterrupt):
                R._run_bounded(["claude"], Path("."))
            if os.name == "posix":
                self.assertEqual((killed, plain), ([Child.pid], []), "the stop ends the run's whole group")
            self.assertEqual(registered, [True], "a stop in the main thread knows this runner")
            self.assertNotIn(Child.pid, R._RUNNERS)
            mode = "late"
            out, err, rc, timed_out = R._run_bounded(["claude"], Path("."))
        self.assertEqual((rc, timed_out), (None, True))
        self.assertIn("LINE-BEFORE", out, "the lines that came before the kill stay")
        self.assertIn("stayed open 30 s", err)
        self.assertIn("an error line", err)

    def test_a_broken_baseline_in_another_tree_names_the_shared_green_run(self):
        import replay_can_fail as R
        R._LAST_RUN.clear()
        self.addCleanup(R._LAST_RUN.clear)
        # keyed by str(root), as the replay keys them: on Windows str(Path("/a/tree")) is "\\a\\tree"
        a, b = str(Path("/a/tree")), str(Path("/b/tree"))
        R._LAST_RUN["green:" + a] = {"rc": 3, "timeout": False, "lines": 0, "tail": ["boom"],
                                     "what": "claude plugin test"}
        R._LAST_RUN["green:" + b] = {"rc": 7, "timeout": False, "lines": 0, "tail": ["bang"],
                                     "what": "claude plugin test"}
        R._LAST_RUN[a] = {"rc": 1, "timeout": False, "lines": None, "tail": [], "what": "the Python tests"}
        note = R.run_note(Path("/a/tree"), ["tests/a.test.ts::the guard holds"], {}, green=True)
        self.assertIn("claude plugin test ended with exit code 3", note, "not the tree's own Python run")
        self.assertIn("boom", note)
        # round 3, L2: the green run of another copy is not this copy's
        self.assertNotIn("bang", note)


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class StopRaceTests(unittest.TestCase):
    """A stop that comes while a worker thread starts a mod run still ends that run (#122, Gate A)."""

    def test_a_stop_during_the_start_of_a_run_ends_it(self):
        import threading
        import time
        from unittest import mock
        import replay_can_fail as R
        started, release, killed = threading.Event(), threading.Event(), []

        class Child:
            pid = 4194304 + 21

            def __init__(self, cmd, **kw):
                started.set()
                release.wait(5)          # the start takes a while; the stop comes now

            returncode = -9

            def communicate(self, timeout=None):
                # the run ends when the stop kills its group, or after 1 s when the stop missed it
                for _ in range(20):
                    if self.pid in killed:
                        break
                    time.sleep(0.05)
                return "", ""

            def kill(self):
                pass
        R._STOP.clear()
        self.addCleanup(R._STOP.clear)
        # Windows has neither os.killpg nor signal.SIGKILL; the logic under test is the same there
        with mock.patch.object(R.subprocess, "Popen", Child), \
                mock.patch.object(R.os, "killpg", lambda pid, sig: killed.append(pid), create=True), \
                mock.patch.object(R.signal, "SIGKILL", 9, create=True):
            def work():
                R._run_bounded(["c"], Path("."))
            worker = threading.Thread(target=work)
            worker.start()
            self.assertTrue(started.wait(5), "premise: the start began")
            stopper = threading.Thread(target=R._stop_all)
            stopper.start()
            release.set()
            stopper.join(5)
            worker.join(5)
        self.assertIn(Child.pid, killed, "the stop ended the run that started while it came")


SLOW_TEST = '''import os
import time
import unittest


class T(unittest.TestCase):
    def test_red_at_once(self):
        self.fail("red")

    def test_green(self):
        with open(os.path.join(os.environ["SLOW_DIR"], "green.runs"), "a") as fh:
            fh.write("x")

    def test_always_slow(self):
        time.sleep(30)

    def test_crash(self):
        os._exit(3)

    @unittest.expectedFailure
    def test_expected_to_fail(self):
        self.fail("red, as expected")


class Klass(unittest.TestCase):
    def test_a_passes(self):
        pass

    def test_b_hangs(self):
        time.sleep(30)

    def test_c_never_starts(self):
        self.fail("red, but never run")


class BadTearDown(unittest.TestCase):
    def test_x(self):
        pass

    @classmethod
    def tearDownClass(cls):
        raise RuntimeError("the class check fails")
'''


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
@unittest.skipUnless(os.name == "posix", "the runner's process group is POSIX")
class MissingOutcomeTests(unittest.TestCase):
    """One run, no second one (#276). A run cut at its timeout gives no verdict, and its note names the test at the
    cut, the tests that ended and the tests not started. A report that does not fit its run is a crash. A test that
    failed to load is "broken", also in a cut run. A red needs a failed owning test."""

    def setUp(self):
        from unittest import mock
        import replay_can_fail as R
        self.R = R
        self.root = _tree(SLOW_TEST, "test_slow.py")
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "guard.txt").write_text("guard on\n", encoding="utf-8")
        for p in (mock.patch.dict(os.environ, {"SLOW_DIR": str(self.root)}), mock.patch.object(R, "RUN_TIMEOUT", 3)):
            p.start()
            self.addCleanup(p.stop)

    def ids(self, *names, cls="T"):
        return [f"tests/test_slow.py::{cls}::{n}" if n else f"tests/test_slow.py::{cls}" for n in names]

    def belief(self, ids):
        return {"belief": "b", "control": "C2", "runner": ids,
                "proof": {"file": "guard.txt", "find": "guard on", "replace": "guard off"}}

    def verdict(self, ids):
        belief = self.belief(ids)
        return self.R._replay_one(belief, self.R.proofs_of(belief)[0], self.root)

    def test_a_cut_run_is_no_verdict_also_after_a_red_and_runs_no_second_time(self):
        ok, why, red = self.verdict(self.ids("test_red_at_once", "test_green", "test_always_slow"))
        self.assertEqual((ok, red), (False, set()), why)
        self.assertIn("did not end in time under the mutation; a cut run is no evidence", why)
        self.assertIn("timed out after 3 s (scripts/replay_can_fail.py RUN_TIMEOUT); the test running at the cut: "
                      "test_always_slow; tests that ended: 2; not started: 0", why)
        self.assertEqual((self.root / "green.runs").read_text(), "x", "no test runs a second time")

    def test_a_class_cut_in_one_method_is_no_verdict_and_names_the_method(self):
        # codex round 1, B1: a pass of one method of a class selector, a cut in the next, the third never started
        rc, outcomes = self.R.run_tests(self.ids(None, cls="Klass"), self.root, "b")
        self.assertEqual((rc, outcomes), (self.R.TIMED_OUT, {"tests.test_slow.Klass": "timeout"}))
        note = self.R.run_note(self.root, self.ids(None, cls="Klass"), outcomes)
        self.assertIn("the test running at the cut: test_b_hangs; tests that ended: 1; not started: 1", note)

    def test_a_load_failure_is_broken_also_when_an_earlier_test_hangs(self):
        # codex round 2, B1: the failed import runs after the hang; the runner records it before the first test
        (self.root / "tests" / "test_gone.py").write_text("import no_such_module_of_276\n", encoding="utf-8")
        ok, why, red = self.verdict(self.ids("test_always_slow") + ["tests/test_gone.py::D::test_d"])
        self.assertEqual((ok, red), (False, set()), why)
        self.assertIn("the mutation broke an import or a class set-up", why)

    def test_a_broken_import_is_named_and_never_a_red(self):
        (self.root / "tests" / "test_slow.py").write_text("import no_such_module_of_276\n" + SLOW_TEST,
                                                          encoding="utf-8")
        ok, why, red = self.verdict(self.ids("test_red_at_once"))
        self.assertEqual((ok, red), (False, set()), why)
        self.assertIn("the mutation broke an import or a class set-up", why)

    def test_a_crash_is_named_and_proves_nothing(self):
        ok, why, red = self.verdict(self.ids("test_red_at_once", "test_crash"))
        self.assertEqual((ok, red), (False, set()), why)
        self.assertIn("a red there proves nothing", why)
        self.assertIn("no valid report for: T::test_red_at_once; T::test_crash", why)
        self.assertIn("exit code 3", why)

    def test_an_expected_failure_is_no_evidence(self):
        # codex round 2, H3: an expected failure is red in the report and exit code 0
        ok, why, red = self.verdict(self.ids("test_expected_to_fail"))
        self.assertEqual((ok, red), (False, set()), why)
        self.assertIn("expected failure under the mutation", why)

    def test_a_failed_class_teardown_of_an_owning_class_is_a_red(self):
        # c5's class finds a value-serving child still alive in tearDownClass; that fixture stays evidence
        ok, why, red = self.verdict(self.ids(None, cls="BadTearDown"))
        self.assertTrue(ok, why)
        self.assertEqual(red, {"tearDownClass (tests.test_slow.BadTearDown)"})

    def reported(self, report, code, collected=("tests.test_x.T.test_guard",), raw=False):
        """The verdict of _replay_one when the runner writes `report` and exits with `code`."""
        import json
        from unittest import mock

        class Exits:
            def __init__(self, cmd, **kw):
                Path(cmd[2]).write_text(report if raw else json.dumps(report), encoding="utf-8")
                Path(cmd[2] + ".collected").write_text(json.dumps({"ids": list(collected), "broken": []}),
                                                       encoding="utf-8")
                self.pid, self.returncode = 4194304 + 11, code

            def wait(self, timeout=None):
                return self.returncode
        with mock.patch.object(self.R.subprocess, "Popen", Exits), \
                mock.patch.object(self.R, "_left_behind", lambda pid: False):
            belief = self.belief(["tests/test_x.py::T::test_guard"])
            return self.R._replay_one(belief, self.R.proofs_of(belief)[0], self.root)

    def test_a_report_that_does_not_fit_its_run_is_a_crash(self):
        guard = "tests.test_x.T.test_guard"
        cases = {
            "codex round 1 B2: passes, exit code 3": ({guard: "pass"}, 3),
            "passes, exit code 1": ({guard: "pass"}, 1),
            "codex round 2 H3: a red, exit code 0": ({guard: "fail"}, 0),
            "codex round 2 B3: a foreign red": ({guard: "pass", "foreign": "fail"}, 1),
            "a fixture of a foreign class": ({guard: "pass", "tearDownClass (tests.test_y.U)": "fail"}, 1),
            "codex round 2 M3: an unknown outcome": ({guard: "green"}, 0),
            "an owning test with no outcome": ({}, 0),
        }
        for name, (report, code) in cases.items():
            with self.subTest(name):
                ok, why, red = self.reported(report, code)
                self.assertEqual((ok, red), (False, set()), why)
                self.assertIn("a report that does not fit its run", why)
        with self.subTest("a collected test with no outcome"):
            ok, why, _red = self.reported({guard: "fail"}, 1, collected=(guard, guard + "_2"))
            self.assertIn("a report that does not fit its run", why)
        for raw in ("[1, 2]", "{not json"):
            with self.subTest(raw=raw):
                ok, why, _red = self.reported(raw, 1, raw=True)
                self.assertIn("a report that does not fit its run", why)
        with self.subTest("premise: a fitting red is a red"):
            self.assertEqual(self.reported({guard: "fail"}, 1)[:1], (True,))
        for name, report, code in (("a skipped subTest, a red", {guard + " [0]": "skip", guard: "fail"}, 1),
                                   ("an unexpected success", {guard: "xpass"}, 1)):
            with self.subTest(name):
                ok, why, red = self.reported(report, code)
                self.assertEqual((ok, red), (False, set()), why)
                self.assertIn("skipped or is an expected failure", why)

    def test_a_cut_baseline_names_the_test_at_the_cut(self):
        # codex round 1, M3: the note of a baseline names each test by what it did
        belief = self.belief(self.ids("test_green", "test_always_slow"))
        for why in (self.R.replay(belief, self.root)[1], self.R._baseline(belief, self.root)):
            with self.subTest(why=why[:40]):
                self.assertIn("gave no verdict before the mutation (a timeout)", why)
                self.assertIn("the test running at the cut: test_always_slow; tests that ended: 1; not started: 0",
                              why)


PAR_TEST = '''import json
import os
import time
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parent.parent / "guard.txt"


def seen(name):
    text = GUARD.read_text()
    start = time.time()
    time.sleep(2.5 if "slow" in text else float(os.environ.get("PAR_SLEEP", "0")))
    rec = {"test": name, "guard": text.strip(), "tree": str(GUARD.parent), "start": start, "end": time.time()}
    with open(os.path.join(os.environ["PAR_DIR"], f"{os.getpid()}-{name}.json"), "w") as fh:
        json.dump(rec, fh)
    return text


class T(unittest.TestCase):
    def test_a(self):
        self.assertNotIn("a-off", seen("a"))

    def test_b(self):
        self.assertNotIn("b-off", seen("b"))
'''
STATE_TEST = '''import json
import os
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
GUARD = HERE / "guard.txt"
FIXTURE = HERE / "fixture.txt"


def note(name, text, green=True):
    rec = {"test": name, "guard": text.strip(), "tree": str(HERE), "fixture": FIXTURE.exists(), "green": green}
    with open(os.path.join(os.environ["PAR_DIR"], f"{os.getpid()}-{name}.json"), "w") as fh:
        json.dump(rec, fh)


class T(unittest.TestCase):
    def test_c(self):
        text = GUARD.read_text()
        if text == "guard\\n":
            FIXTURE.write_text("made at the green run")   # state that the green run leaves in its tree
        time.sleep(float(os.environ.get("PAR_SLEEP", "0")))
        note("c", text)
        self.assertTrue(FIXTURE.exists(), "no fixture")
        self.assertNotIn("c-off", text)

    def test_g(self):
        text = GUARD.read_text()
        note("g", text)
        if os.environ.get("PAR_SIGNAL") and text == "g-off one\\n":
            import signal
            os.kill(os.getppid(), signal.SIGTERM)   # the replay is stopped while its mutation is in this tree
            time.sleep(5)
        self.assertTrue((HERE / ".git").is_dir(), "no repository")
        self.assertNotIn("g-off", text)

    def test_h(self):
        # green in this tree and in the first copy that runs it green, red in any other copy
        text = GUARD.read_text()
        token = Path(os.environ["PAR_DIR"]) / "token.txt"
        green = (text != "guard\\n" or str(HERE) == os.environ["PAR_ROOT"] or not token.exists()
                 or token.read_text() == str(HERE))
        if text == "guard\\n" and green and str(HERE) != os.environ["PAR_ROOT"]:
            token.write_text(str(HERE))
        note("h", text, green)
        self.assertTrue(green, "red in this copy")
        self.assertNotIn("h-off", text)
'''


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class OneBeliefManyWorkersTests(unittest.TestCase):
    """One belief with many mutations ran one mutation after the other in this tree, whatever --jobs said (CI job
    19304728940: 31 mutations, 28 min). Now its mutations share the workers; each worker mutates its own copy of the
    tree, so two mutations of the same file never meet, and the answer is the serial one."""

    def setUp(self):
        from unittest import mock
        import replay_can_fail as R
        self.R = R
        self.root = _tree(PAR_TEST, "test_par.py")
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "guard.txt").write_text("guard\n", encoding="utf-8")
        self.notes = Path(tempfile.mkdtemp(prefix="maisecrets-replay-par-"))
        self.addCleanup(shutil.rmtree, self.notes, True)
        p = mock.patch.dict(os.environ, {"PAR_DIR": str(self.notes)})
        p.start()
        self.addCleanup(p.stop)

    def belief(self, *replacements, runner=("a", "b"), module="test_par"):
        proofs = [{"file": "guard.txt", "find": "guard", "replace": r, "path": f"m{i}"}
                  for i, r in enumerate(replacements, 1)]
        return {"belief": "b", "control": "C1", "kind": "invariant",
                "runner": [f"tests/{module}.py::T::test_{n}" for n in runner], "proof": proofs}

    def replay(self, belief, jobs, copies=True):
        import json
        from unittest import mock
        for p in self.notes.glob("*.json"):
            p.unlink()
        (self.root / "fixture.txt").unlink(missing_ok=True)
        stamp = (self.root / "guard.txt").stat().st_mtime_ns
        with mock.patch.object(self.R, "ROOT", self.root), mock.patch("builtins.print"):
            [(_b, ok, why)] = self.R.replay_all([belief], jobs)
        self.assertEqual((self.root / "guard.txt").read_text(encoding="utf-8"), "guard\n")
        if jobs > 1 and copies:
            self.assertEqual((self.root / "guard.txt").stat().st_mtime_ns, stamp, "this tree was never mutated")
        return (ok, why), [json.loads(p.read_text()) for p in self.notes.glob("*.json")]

    def state_tree(self):
        (self.root / "tests" / "test_state.py").write_text(STATE_TEST, encoding="utf-8")

    def cli(self, belief, jobs):
        import contextlib
        import io
        from unittest import mock
        out = io.StringIO()
        with mock.patch.object(self.R, "ROOT", self.root), mock.patch.object(self.R, "load", lambda: [belief]), \
                contextlib.redirect_stdout(out):
            rc = self.R.main(["--belief", "b", "--jobs", str(jobs)])
        return rc, out.getvalue()

    def test_the_mutations_of_one_belief_run_at_once_each_in_its_own_tree(self):
        from unittest import mock
        p = mock.patch.dict(os.environ, {"PAR_SLEEP": "0.8"})
        p.start()
        self.addCleanup(p.stop)
        belief = self.belief("a-off one", "a-off two", "b-off three", "b-off four")
        verdict, runs = self.replay(belief, 4)
        self.assertEqual(verdict, (True, "red under each of 4 mutations, every owning test killed, green restored"))
        from collections import Counter
        mutated = [r for r in runs if r["guard"] != "guard"]
        # each mutation runs both owning tests, whole, once (Gate A review, L1: two runs of one mutation and none
        # of another passed a count of 8)
        self.assertEqual(Counter((r["guard"], r["test"]) for r in mutated),
                         Counter((g, t) for g in ("a-off one", "a-off two", "b-off three", "b-off four")
                                 for t in ("a", "b")))
        greens = [r for r in runs if r["guard"] == "guard"]
        for tree in {r["tree"] for r in mutated}:
            self.assertEqual(sorted(r["test"] for r in greens if r["tree"] == tree), ["a", "b"],
                             "a copy runs a mutation only after one green run of the belief there")
        for r in mutated:
            # one mutation, never two: the guard of a run holds its own mutation only
            self.assertEqual(sum(w in r["guard"] for w in ("one", "two", "three", "four")), 1, r)
            self.assertNotEqual(Path(r["tree"]).resolve(), self.root.resolve(), "a worker mutates its own copy")
        spans = sorted((r["start"], r["end"], r["guard"]) for r in mutated)
        overlap = any(b[0] < a[1] and a[2] != b[2] for a, b in zip(spans, spans[1:]))
        self.assertTrue(overlap, f"two mutations ran at the same time: {spans}")
        self.assertGreater(len({r["tree"] for r in mutated}), 1, "more than one worker")

    def test_the_answer_is_the_serial_one_for_every_count_of_jobs(self):
        cases = (
            self.belief("a-off b-off", "b-off"),
            self.belief("a-off", "a-off "),                       # b is never red: ballast
            self.belief("nothing slow", "nothing"),               # green under m1, which ends last
            self.belief("a-off slow", "nothing", "also nothing"),  # the first that failed is m2, not m3
        )
        for belief in cases:
            serial, _runs = self.replay(belief, 1)
            for jobs in (2, 3):
                with self.subTest(replace=[p["replace"] for p in belief["proof"]], jobs=jobs):
                    self.assertEqual(self.replay(belief, jobs)[0], serial)
        self.assertTrue(self.replay(cases[2], 2)[0][1].startswith("m1 (guard.txt): the owning tests stayed GREEN"))

    def no_copy(self):
        from unittest import mock

        def refused(*_a):
            raise AssertionError("a copy of the tree was made")
        p = mock.patch.object(self.R, "_tree_copy", refused)
        p.start()
        self.addCleanup(p.stop)

    def test_one_job_or_one_mutation_stays_in_this_tree(self):
        one = self.belief("a-off b-off")
        self.assertTrue(self.R._serial([one], 4), "one mutation in all")
        single = dict(one, proof=one["proof"][0], kind="mechanism")
        self.assertTrue(self.R._serial([single], 4))
        self.assertTrue(self.R._serial([one, one], 1))
        self.assertFalse(self.R._serial([self.belief("a-off", "b-off")], 2))
        # and the replay itself (Gate A review, L2): one mutation with two jobs runs here, with no copy
        self.no_copy()
        verdict, runs = self.replay(one, 2, copies=False)
        self.assertEqual(verdict, (True, "red under each of 1 mutations, every owning test killed, green restored"))
        self.assertEqual({Path(r["tree"]).resolve() for r in runs}, {self.root.resolve()})
        self.assertEqual(len(runs), 4, "the green run and the mutation, each of both tests")

    def test_a_copy_runs_a_mutation_only_after_a_green_run_there(self):
        # Gate A review, B1: the green run ran in one copy, and a mutation without any effect ran in another, where
        # the state of the green run was missing: a red there read as a kill
        from unittest import mock
        p = mock.patch.dict(os.environ, {"PAR_SLEEP": "0.5"})
        p.start()
        self.addCleanup(p.stop)
        self.state_tree()
        belief = self.belief("same one", "same two", "same three", "c-off", runner=("c",), module="test_state")
        serial, _runs = self.replay(belief, 1)
        self.assertTrue(serial[1].startswith("m1 (guard.txt): the owning tests stayed GREEN"), serial)
        verdict, runs = self.replay(belief, 4)
        self.assertEqual(verdict, serial)
        mutated = [r for r in runs if r["guard"] != "guard"]
        self.assertEqual(len(mutated), 4)
        self.assertEqual([r for r in mutated if not r["fixture"]], [], "each copy ran the green run first")

    def test_a_belief_that_is_not_green_in_a_copy_replays_here(self):
        # Gate A review, H1: a copy has no .git; a test that needs it was red in the copy and failed the belief
        self.state_tree()
        (self.root / ".git").mkdir()
        belief = self.belief("g-off one", "g-off two", runner=("g",), module="test_state")
        serial, _runs = self.replay(belief, 1)
        self.assertEqual(serial, (True, "red under each of 2 mutations, every owning test killed, green restored"))
        verdict, runs = self.replay(belief, 2, copies=False)
        self.assertEqual(verdict, serial)
        here = [r for r in runs if Path(r["tree"]).resolve() == self.root.resolve()]
        self.assertEqual(sorted(r["guard"] for r in here), ["g-off one", "g-off two", "guard"])

    def test_no_mutation_runs_in_a_copy_where_the_belief_is_red(self):
        # B1: the green run in a second copy is red; a mutation must not run there, the belief replays here
        from unittest import mock
        self.state_tree()
        p = mock.patch.dict(os.environ, {"PAR_ROOT": str(self.root.resolve())})
        p.start()
        self.addCleanup(p.stop)
        for replacements, ok in ((("h-off one", "h-off two"), True), (("h-off one", "same"), False)):
            belief = self.belief(*replacements, runner=("h",), module="test_state")
            serial, _runs = self.replay(belief, 1)
            self.assertEqual(serial[0], ok, serial)
            (self.notes / "token.txt").unlink(missing_ok=True)
            with self.subTest(replace=replacements):
                verdict, runs = self.replay(belief, 2, copies=False)
                self.assertEqual(verdict, serial)
                self.assertIn(False, [r["green"] for r in runs], "a second copy ran the belief red")
                for tree in {r["tree"] for r in runs if r["guard"] != "guard"}:
                    self.assertIn(True, [r["green"] for r in runs if r["tree"] == tree and r["guard"] == "guard"],
                                  f"a mutation ran in {tree}, where the belief was not green")
                # round 2, L1: the belief replayed here, whole: its green run and each of its mutations (the set; the
                # records of test_h hold no time)
                here = [r["guard"] for r in runs if Path(r["tree"]).resolve() == self.root.resolve()]
                self.assertEqual(sorted(here), sorted(["guard", *replacements]))

    def test_a_timeout_in_a_copy_fails_the_belief_with_no_replay_here(self):
        # round 2, HIGH-1: each belief whose green run timed out in a copy replayed here, one after the other
        verdict, here = self.fake_runs(self.belief("a-off", "b-off"), 2, {"tree-0": "timeout", "tree-1": "timeout"})
        self.assertTrue(verdict[1].startswith("the owning tests gave no verdict before the mutation (a timeout)"),
                        verdict)
        self.assertFalse(verdict[0])
        self.assertEqual(here, [], "nothing ran here")

    def fake_runs(self, belief, jobs, unmutated, then=()):
        """replay_all with run_tests replaced: in a copy named in `unmutated` the green run is red ("red") or cut
        ("timeout"); a run of a mutation fails every owning test after 0.3 s. Returns the verdict and the runs here."""
        import time
        from unittest import mock
        here, calls, lock = [], [], __import__("threading").Lock()

        def run_tests(ids, root, belief_name=""):
            root = Path(root).resolve()
            guard = (root / "guard.txt").read_text(encoding="utf-8")
            if root == self.root.resolve():
                with lock:
                    here.append(guard.strip())
            if guard != "guard\n":
                time.sleep(0.3)
                return 1, {self.R.outcome_id(t): "fail" for t in ids}
            how = None
            if root != self.root.resolve():
                with lock:
                    calls.append(root.name)
                    # by copy name, or by the order of the green runs in copies: "then" holds the answers after the
                    # first green run (the one before the mutations)
                    how = unmutated.get(root.name) or (then[len(calls) - 2] if 2 <= len(calls) < len(then) + 2
                                                       else None)
            if how == "timeout":
                return self.R.TIMED_OUT, {self.R.outcome_id(t): "timeout" for t in ids}
            if how == "red":
                return 1, {self.R.outcome_id(t): "fail" for t in ids}
            return 0, {self.R.outcome_id(t): "pass" for t in ids}
        with mock.patch.object(self.R, "run_tests", run_tests), mock.patch.object(self.R, "ROOT", self.root), \
                mock.patch("builtins.print"):
            [(_b, ok, why)] = self.R.replay_all([belief], jobs)
        return (ok, why), here

    def test_a_timeout_in_any_copy_fails_the_belief_whatever_came_first(self):
        # round 3, H2: only the first copy that was not green was looked at; an ordinary red in one copy hid a timeout
        # in another, and the belief replayed here and passed
        belief = self.belief("a-off b-off", "a-off b-off ", "a-off b-off  ")
        # two copies: tree-0 is green and busy with a mutation; tree-1 answers red to m1 or m2 and, taken again at once
        # by m3, a timeout: the ordinary red always comes first in proof order
        verdict, here = self.fake_runs(belief, 2, {}, then=("red", "timeout"))
        self.assertFalse(verdict[0], verdict)
        self.assertIn("no verdict before the mutation (a timeout)", verdict[1])
        self.assertEqual(here, [], "nothing ran here")

    def test_two_beliefs_that_share_one_proof_keep_their_own_results(self):
        # round 3, H3: the results were keyed by the identity of the proof dict; the second belief overwrote the first
        from unittest import mock
        proof = {"file": "guard.txt", "find": "guard", "replace": "a-off b-off"}
        x = {"belief": "x", "control": "C1", "runner": ["tests/test_par.py::T::test_a"], "proof": proof}
        y = dict(x, belief="y")
        orig = self.R._replay_one

        def raising_for_x(belief, p, root=self.R.ROOT):
            if belief["belief"] == "x":
                raise OSError("x could not write its mutation")
            return orig(belief, p, root)
        for jobs in (1, 2):
            with self.subTest(jobs=jobs), mock.patch.object(self.R, "_replay_one", raising_for_x), \
                    mock.patch.object(self.R, "ROOT", self.root), mock.patch("builtins.print"), \
                    self.assertRaisesRegex(OSError, "x could not write"):
                self.R.replay_all([x, y], jobs)

    def test_a_stop_in_a_worker_makes_no_fresh_copy(self):
        # Opus round 3, LOW-1: a copy was made again after a SystemExit
        from unittest import mock
        orig_copy, orig_one, copies = self.R._tree_copy, self.R._replay_one, []

        def counted(tmp, n):
            copies.append(n)
            return orig_copy(tmp, n)

        def stopping(belief, proof, root=self.R.ROOT):
            if proof["path"] == "m1":
                raise SystemExit("the replay was stopped")
            return orig_one(belief, proof, root)
        with mock.patch.object(self.R, "_tree_copy", counted), mock.patch.object(self.R, "_replay_one", stopping), \
                self.assertRaises(SystemExit):
            self.replay(self.belief("a-off", "b-off"), 2)
        self.assertEqual(copies, [0, 1], "no copy after the stop")

    def test_a_belief_with_one_mutation_runs_no_more_than_serially(self):
        # round 2, MEDIUM-1: a green run in each copy added 19 to 42 % runs; with one mutation, the green run and the
        # mutation are one task in one copy
        import json
        from unittest import mock
        x = dict(self.belief("a-off", runner=("a",)), belief="x", kind="mechanism")
        y = dict(self.belief("b-off", runner=("b",)), belief="y", kind="mechanism")
        x["proof"], y["proof"] = x["proof"][0], y["proof"][0]
        counts = {}
        for jobs in (1, 2):
            for p in self.notes.glob("*.json"):
                p.unlink()
            with mock.patch.object(self.R, "ROOT", self.root), mock.patch("builtins.print"):
                verdicts = [(ok, why) for _b, ok, why in self.R.replay_all([x, y], jobs)]
            self.assertEqual(verdicts, [(True, "red under the mutation, green restored")] * 2)
            runs = [json.loads(p.read_text()) for p in self.notes.glob("*.json")]
            counts[jobs] = len(runs)
            for test in ("a", "b"):
                trees = {r["tree"] for r in runs if r["test"] == test}
                self.assertEqual(len(trees), 1, f"the green run and the mutation of test_{test} share one tree")
        self.assertEqual(counts, {1: 4, 2: 4})

    @unittest.skipUnless(os.name == "posix", "a SIGTERM to the parent process")
    def test_a_signal_during_a_replay_here_stops_it_and_restores_the_file(self):
        # round 2, LOW-1
        from unittest import mock
        self.state_tree()
        (self.root / ".git").mkdir()
        p = mock.patch.dict(os.environ, {"PAR_SIGNAL": "1"})
        p.start()
        self.addCleanup(p.stop)
        belief = self.belief("g-off one", "g-off two", runner=("g",), module="test_state")
        with self.assertRaises(SystemExit) as cut:
            self.replay(belief, 2, copies=False)
        self.assertEqual(cut.exception.code, 128 + 15)
        self.assertEqual((self.root / "guard.txt").read_text(encoding="utf-8"), "guard\n")
        import json
        guards = [json.loads(p.read_text())["guard"] for p in self.notes.glob("*.json")]
        self.assertIn("g-off one", guards)
        self.assertNotIn("g-off two", guards, "the replay stopped at the signal")

    def test_a_mutation_that_raised_is_not_hidden_by_a_replay_here(self):
        # round 2, H1: mutation 1 raised in a copy, the other copy was not green, and the replay here passed: the
        # exception was gone
        from unittest import mock
        self.state_tree()
        p = mock.patch.dict(os.environ, {"PAR_ROOT": str(self.root.resolve())})
        p.start()
        self.addCleanup(p.stop)
        orig = self.R._replay_one

        def raising_in_a_copy(belief, proof, root=self.R.ROOT):
            if Path(root).resolve() != self.root.resolve():
                raise OSError("the restore failed")
            return orig(belief, proof, root)
        p = mock.patch.object(self.R, "_replay_one", raising_in_a_copy)
        p.start()
        self.addCleanup(p.stop)
        belief = self.belief("h-off one", "h-off two", runner=("h",), module="test_state")
        self.assertTrue(self.replay(belief, 1)[0][0])
        (self.notes / "token.txt").unlink(missing_ok=True)
        with self.assertRaisesRegex(OSError, "the restore failed"):
            self.replay(belief, 2, copies=False)

    def test_a_copy_is_not_used_again_after_a_mutation_raised_or_was_not_restored(self):
        # round 2, H1: the copy went back to the queue and could hold the mutation
        import json
        import time
        from unittest import mock
        import threading
        orig = self.R._replay_one
        for how in ("raise", "unrestored"):
            cut, after_cut = {}, threading.Event()

            def first_breaks(belief, proof, root=self.R.ROOT):
                if proof["path"] == "m1":
                    cut.update(tree=str(Path(root).resolve()), at=time.time())
                    after_cut.set()
                    if how == "raise":
                        raise OSError("the restore failed")
                    return False, "the file was not restored", set()
                # every other mutation waits for the cut, so mutations are still to run when it comes: on a slow
                # runner (Windows) the other worker ran m2..m6 before the green run of m1 ended
                after_cut.wait(120)
                return orig(belief, proof, root)
            belief = self.belief("a-off b-off", "a-off", "b-off", "a-off b-off ", "a-off  ", "b-off  ")
            with self.subTest(how=how), mock.patch.object(self.R, "_replay_one", first_breaks):
                for p in self.notes.glob("*.json"):
                    p.unlink()
                if how == "raise":
                    with self.assertRaisesRegex(OSError, "the restore failed"):
                        self.replay(belief, 2)
                else:
                    self.assertEqual(self.replay(belief, 2)[0], (False, "m1 (guard.txt): the file was not restored"))
                runs = [json.loads(p.read_text()) for p in self.notes.glob("*.json")]
                later = [r for r in runs if r["start"] > cut["at"]]
                self.assertTrue(later, "other mutations ran after the cut")
                self.assertEqual([r for r in later if str(Path(r["tree"]).resolve()) == cut["tree"]], [],
                                 "no run in the copy of the cut")

    def test_a_temporary_folder_inside_the_tree_keeps_the_replay_here(self):
        # Gate A review, M1: TMPDIR=$PWD/tmp made the copy of the tree copy itself
        from unittest import mock
        inner = self.root / "tmp"
        inner.mkdir()
        p = mock.patch.object(tempfile, "tempdir", str(inner))
        p.start()
        self.addCleanup(p.stop)
        self.no_copy()
        belief = self.belief("a-off", "b-off")
        with mock.patch.object(self.R, "ROOT", self.root):
            self.assertTrue(self.R._serial([belief], 2))
        self.assertFalse(self.R._serial([belief], 2), "a temporary folder outside the tree")
        verdict, runs = self.replay(belief, 2, copies=False)
        self.assertEqual(verdict, (True, "red under each of 2 mutations, every owning test killed, green restored"))
        self.assertEqual({Path(r["tree"]).resolve() for r in runs}, {self.root.resolve()})
        self.assertEqual([p.name for p in inner.glob("maisecrets-replay-*")], [], "no folder for copies")

    def test_one_belief_prints_the_same_lines_for_every_count_of_jobs(self):
        # Gate A review, M2: with two jobs a failure printed a second line, "failed: ..."
        for belief in (self.belief("nothing", "a-off b-off"), self.belief("a-off", "b-off")):
            rc1, out1 = self.cli(belief, 1)
            with self.subTest(replace=[p["replace"] for p in belief["proof"]]):
                self.assertEqual(len(out1.splitlines()), 2, out1)
                self.assertEqual(self.cli(belief, 2), (rc1, out1.replace("(1 job(s))", "(2 job(s))")))

    def test_a_later_mutation_that_raises_does_not_hide_an_earlier_failure(self):
        # Gate A review, M3: replay() stops at its first failure and never meets a later error
        from unittest import mock
        orig = self.R._replay_one

        def raising(belief, proof, root=self.R.ROOT):
            if proof["path"] == "m2":
                raise OSError("the mutation could not be written")
            return orig(belief, proof, root)
        p = mock.patch.object(self.R, "_replay_one", raising)
        p.start()
        self.addCleanup(p.stop)
        first_fails = self.belief("nothing", "a-off b-off")
        serial, _runs = self.replay(first_fails, 1)
        self.assertTrue(serial[1].startswith("m1 (guard.txt): the owning tests stayed GREEN"), serial)
        self.assertEqual(self.replay(first_fails, 2)[0], serial)
        for jobs in (1, 2):
            with self.subTest(jobs=jobs), self.assertRaisesRegex(OSError, "could not be written"):
                self.replay(self.belief("a-off", "b-off"), jobs)


@unittest.skipUnless(os.environ.get("MAISECRETS_REPLAY_STRESS") == "1" and tomllib is not None,
                     "a stress check of about 6 minutes: MAISECRETS_REPLAY_STRESS=1")
class TimingStressTests(unittest.TestCase):
    """The timing beliefs under the load of their own workers. A test of c1 that crosses a deadline of wall time (7 s
    a call in tests/_timing.py, the 60 s of finishes() in tests/test_scan_never_backtracks.py) fails like a kill, so a
    mutation without any effect would read as killed. Six such mutations run here among the 31 of c1, with --jobs 6
    (or MAISECRETS_REPLAY_STRESS_JOBS); none may be red. Measured 2026-12-26: 12 of them at a load of up to 66, none
    red. Run it again on a new runner or after a change to the timing tests."""

    BELIEF = "c1-a-long-run-after-a-label-scans-in-linear-time"
    NOOPS = (("maisecrets/detection/value_checks.py", "import bisect\n"),
             ("maisecrets/detection/own_rules.py", "from .lazy_regex import LazyRx as _LazyRx\n"),
             ("maisecrets/detection/core.py", "import contextlib\n"))

    def test_no_mutation_without_effect_is_red_under_the_load_of_the_workers(self):
        from unittest import mock
        import replay_can_fail as R
        tmp = tempfile.mkdtemp(prefix="maisecrets-replay-stress-")
        self.addCleanup(shutil.rmtree, tmp, True)
        copy = R._tree_copy(tmp, 0)
        [c1] = [b for b in R.load() if b["belief"] == self.BELIEF]
        noops = [{"file": f, "find": a, "replace": f"{a}_STRESS_NOOP_{k} = 0\n", "path": f"noop {k}"}
                 for k, (f, a) in enumerate(self.NOOPS * 2)]
        proofs = list(R.proofs_of(c1))
        belief = dict(c1, proof=noops[:2] + proofs[:15] + noops[2:4] + proofs[15:] + noops[4:])
        seen = {}
        orig = R._replay_one

        def logged(b, proof, root=R.ROOT):
            result = orig(b, proof, root)
            if proof["path"].startswith("noop "):
                seen[proof["path"]] = result
            return result
        jobs = int(os.environ.get("MAISECRETS_REPLAY_STRESS_JOBS", "6"))
        with mock.patch.object(R, "ROOT", copy), mock.patch.object(R, "_replay_one", logged), \
                mock.patch("builtins.print"):
            R.replay_all([belief], jobs)
        self.assertEqual(sorted(seen), [f"noop {k}" for k in range(6)])
        for path, (ok, why, red) in sorted(seen.items()):
            with self.subTest(path=path):
                self.assertEqual((ok, red), (False, set()), why)
                self.assertIn("stayed GREEN", why)


if __name__ == "__main__":
    unittest.main()
