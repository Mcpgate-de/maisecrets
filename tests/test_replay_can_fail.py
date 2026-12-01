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

    def replay(self, jobs, state="ok", second="", claude="claude"):
        import subprocess as sp
        from unittest import mock
        import replay_can_fail as R
        root = Path(tempfile.mkdtemp(prefix="maisecrets-replay-mod-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "mod.txt").write_text(self.MOD.format(state=state), encoding="utf-8")
        runs = []

        def fake_run(cmd, cwd=None, **kw):
            if cmd[1:3] != ["plugin", "test"]:
                raise AssertionError(f"unexpected command {cmd}")
            text = (Path(cmd[3]) / "mod.txt").read_text(encoding="utf-8")
            runs.append(text)
            out = "tests/a.test.ts:\n"
            out += f"({'pass' if 'guard one' in text else 'fail'}) the first guard holds [1.00ms]\n"
            if second != "missing":
                verdict = second or ('pass' if 'guard two ok' in text else 'fail')
                out += f"({verdict}) the second guard holds [1.00ms]\n"
            return sp.CompletedProcess(cmd, 0, out, "")
        beliefs = [
            {"belief": "one", "control": "C2", "runner": ["tests/a.test.ts::the first guard holds"],
             "proof": {"file": "mod.txt", "find": "guard one", "replace": "guard gone"}},
            {"belief": "two", "control": "C2", "runner": ["tests/a.test.ts::the second guard holds"],
             "proof": {"file": "mod.txt", "find": "guard two", "replace": "guard none"}},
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
                # 1 green run and 2 mutations; a baseline per belief made it 4
                self.assertEqual(len(runs), 3, runs)
                self.assertEqual(sum("guard gone" in r for r in runs), 1)
                self.assertEqual(sum("guard none" in r for r in runs), 1)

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
        # a hang no longer ends the replay (#122, !729): the run is broken and the note names the timeout
        self.assertEqual(rc, R.BROKEN, outcomes)
        self.assertIn("timed out after 3 s", R.run_note(root, ["tests/test_leaver.py::T::test_hangs_with_a_child"],
                                                         outcomes))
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

    def test_a_python_run_ended_by_a_signal_is_broken_also_with_a_report(self):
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
        self.assertEqual(rc, R.BROKEN, outcomes)
        self.assertIn("exit code -9", R.run_note(root, ["tests/test_x.py::T::test_guard"], outcomes))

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
        R._LAST_RUN["green"] = {"rc": 3, "timeout": False, "lines": 0, "tail": ["boom"], "what": "claude plugin test"}
        R._LAST_RUN["/a/tree"] = {"rc": 1, "timeout": False, "lines": None, "tail": [], "what": "the Python tests"}
        note = R.run_note(Path("/a/tree"), ["tests/a.test.ts::the guard holds"], {}, green=True)
        self.assertIn("claude plugin test ended with exit code 3", note, "not the tree's own Python run")
        self.assertIn("boom", note)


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


if __name__ == "__main__":
    unittest.main()
