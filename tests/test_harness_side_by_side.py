"""harness/run.py runs its scenarios side by side (#122): each in a child of its own with its own ports, the output in
the order of the scenarios, and every failure counted, a crashed child too. Fakes only: no client runs here."""
import importlib.util
import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir


def _load():
    sys.path.insert(0, str(ROOT / "harness"))
    spec = importlib.util.spec_from_file_location("_hsbs_run", ROOT / "harness" / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = _load()


class SideBySideTests(unittest.TestCase):
    def run_all(self, answers, jobs=3):
        import threading
        import time
        calls, active, lock = [], [], threading.Lock()
        self.clash = []
        test = self

        class FakeChild:
            def __init__(self, cmd, stdout=None, stderr=None, text=True, env=None, start_new_session=False):
                self.args, self.pid = cmd, 0
                name, port = cmd[-1], env["MAISECRETS_HARNESS_PORT"]
                calls.append((name, port, env["MAISECRETS_HARNESS_FRONT_PORT"], "CLAUDE_CONFIG_DIR" in env,
                              env.get("MAISECRETS_HARNESS_PLUGIN_DIR")))
                self.answer, self.port = answers[name], port

            def communicate(self, timeout=None):
                if self.answer == "hang":
                    if timeout is not None:
                        raise R.subprocess.TimeoutExpired(self.args, timeout)
                    self.returncode = -9
                    return "", ""
                with lock:
                    if self.port in active:
                        test.clash.append(self.port)
                    active.append(self.port)
                time.sleep(0.05)      # the children overlap
                with lock:
                    active.remove(self.port)
                self.returncode, out, err = self.answer
                return out, err

            def kill(self):
                pass
        buf = io.StringIO()
        with mock.patch.object(R.subprocess, "Popen", FakeChild), \
                mock.patch.object(R.os, "killpg", lambda *a: None, create=True), \
                mock.patch.object(R.shutil, "copytree", lambda src, dst, ignore=None: Path(dst).mkdir(parents=True)), \
                redirect_stdout(buf), mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": "/given"}):
            total = R.run_side_by_side(list(answers), jobs)
        return total, buf.getvalue(), calls

    def test_the_output_keeps_the_order_and_every_failure_counts(self):
        ok = "client configuration: /x\n[OK ] {n}  requests=1\n\nfailures: 0\n"
        answers = {"a": (0, ok.format(n="a"), ""),
                   "b": (1, "client configuration: /y\n[FAIL] b: the value reached the model\n\nfailures: 1\n", ""),
                   "c": (1, "client configuration: /z\nTraceback\n", "KeyError: boom\n"),
                   "d": (0, ok.format(n="d"), "")}
        total, out, calls = self.run_all(answers)
        self.assertEqual(total, 2, out)
        lines = out.splitlines()
        self.assertEqual([ln[:9] for ln in lines if ln.startswith("[")],
                         ["[OK ] a  ", "[FAIL] b:", "[FAIL] c:", "[OK ] d  "], out)
        self.assertIn("KeyError: boom", out, "the stderr of a crashed child shows")
        self.assertNotIn("client configuration", out)
        self.assertNotIn("failures:", out)
        # each child gets its own two ports and no shared client configuration
        self.assertEqual(sorted(c[0] for c in calls), ["a", "b", "c", "d"])
        for _n, port, front, shared, plugin in calls:
            self.assertNotEqual(port, front)
            self.assertFalse(shared)
            self.assertTrue(plugin and "slot-" in plugin, "a private plugin copy per slot")
        self.assertEqual(len({c[4] for c in calls}), len({c[1] for c in calls}), "one plugin copy per slot")
        self.assertTrue({c[1] for c in calls} <= {str(R.SLOT_PORTS + 2 * i) for i in range(3)})
        self.assertGreater(len({c[1] for c in calls}), 1, "premise: children ran at once")
        self.assertEqual(self.clash, [], "two children at once on one port")

    def test_an_exit_code_that_contradicts_the_count_or_a_hang_is_a_failure(self):
        answers = {"a": (1, "[OK ] a\n\nfailures: 0\n", "Traceback: late crash\n"),
                   "b": (0, "[FAIL] b: x\n\nfailures: 2\n", ""),
                   "c": "hang"}
        total, out, _calls = self.run_all(answers)
        self.assertEqual(total, 1 + 2 + 1, out)
        self.assertIn("late crash", out)
        self.assertIn("ran over 900 s", out)

    def test_a_passing_child_keeps_its_stderr_and_a_count_adds_up(self):
        answers = {"a": (0, "[OK ] a\n\nfailures: 0\n", "a warning of the child\n"),
                   "b": (1, "[FAIL] b\n[FAIL] b\n[FAIL] b\n\nfailures: 3\n", "")}
        total, out, _calls = self.run_all(answers)
        self.assertEqual(total, 3, out)
        self.assertIn("a warning of the child", out)

    def test_a_child_takes_its_ports_from_the_variables(self):
        env = {"MAISECRETS_HARNESS_PORT": "8902", "MAISECRETS_HARNESS_FRONT_PORT": "8903"}
        with mock.patch.dict(os.environ, env):
            child = _load()
        self.assertEqual((child.PORT, child.FRONT_PORT), (8902, 8903))
        self.assertEqual(child.SLOT_PORTS, 8912, "the slots move with a second worktree's port")

    def test_a_given_client_configuration_or_a_golden_update_runs_one_after_the_other(self):
        seen = []
        with mock.patch.object(R, "run_side_by_side", lambda names, jobs: seen.append(jobs) or 0), \
                mock.patch.object(R, "run_scenario", lambda n, sc, u: []), \
                mock.patch.object(R.shutil, "which", lambda n: "/bin/" + n), redirect_stdout(io.StringIO()):
            names = [n for n, sc in R.SCENARIOS.items() if not sc.get("shell_tool") and not sc.get("needs")
                     and not sc.get("guard") and not sc.get("code_mode")][:4]
            self.assertEqual(len(names), 4, "premise: four plain scenarios")
            for env, argv, want in (({"CLAUDE_CONFIG_DIR": "/given"}, names, []),
                                    ({"MAISECRETS_HARNESS_JOBS": "3"}, names + ["--update-golden"], []),
                                    ({"MAISECRETS_HARNESS_JOBS": "3", "MAISECRETS_HARNESS_CHILD": "1"}, names, []),
                                    ({"MAISECRETS_HARNESS_JOBS": "3"}, names, [3])):
                with self.subTest(env=env, argv=argv[-1]):
                    seen.clear()
                    clean = {k: v for k, v in os.environ.items()
                             if k not in ("CLAUDE_CONFIG_DIR", "MAISECRETS_HARNESS_CHILD", "MAISECRETS_HARNESS_JOBS")}
                    with mock.patch.dict(os.environ, {**clean, **env}, clear=True), \
                            mock.patch.object(R.sys, "argv", ["run.py", *argv]):
                        self.assertEqual(R.main(), 0)
                    self.assertEqual(seen, want)

    def test_the_worker_count_follows_the_quota_and_the_variable(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import _cpus
        with mock.patch.object(_cpus, "usable", return_value=2), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAISECRETS_HARNESS_JOBS", None)
            self.assertEqual(R.workers(86), 2)
        with mock.patch.object(_cpus, "usable", return_value=7), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAISECRETS_HARNESS_JOBS", None)
            self.assertEqual(R.workers(86), 3)
            self.assertEqual(R.workers(1), 1)
            os.environ["MAISECRETS_HARNESS_JOBS"] = "5"
            self.assertEqual(R.workers(86), 5)


if __name__ == "__main__":
    unittest.main()
