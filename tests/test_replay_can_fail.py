"""scripts/replay_can_fail.py mutates a file, runs the owning tests and puts the file back. A file with CRLF line ends
(the Windows launcher hooks/run.cmd) must come back byte for byte: read as text and written back, it came back with
LF ends after a replay in the work tree."""
import shutil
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
        with mock.patch.object(R, "ROOT", root), mock.patch.object(R.subprocess, "run", fake_run), \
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
                    self.assertEqual(verdicts["two"], (False, why))
                    self.assertFalse(any("guard none" in r for r in runs))

    def test_without_the_claude_binary_every_belief_of_the_mod_cannot_run(self):
        broken = "an owning test cannot run here (an import or a class set-up fails); no evidence"
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                verdicts, runs = self.replay(jobs, claude=None)
                self.assertEqual(verdicts, {"one": (False, broken), "two": (False, broken)})
                self.assertEqual(runs, [])


if __name__ == "__main__":
    unittest.main()
