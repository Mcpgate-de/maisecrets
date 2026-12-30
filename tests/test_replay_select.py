"""The beliefs a merge request into next replays (scripts/replay_select.py, the selection M1+ of #122): those whose
mutated file, runner test file, own file or imported test helper the change touches; every belief when the replay,
its job or test data changes; the mod's beliefs when the mod or a *.test.ts file changes."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import tomllib
except ImportError:     # Python < 3.11: the replay needs tomllib
    tomllib = None

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir
sys.path.insert(0, str(ROOT / "scripts"))
import replay_select as S  # noqa: E402


def belief(name, runner, *files):
    proofs = [{"file": f, "find": "x", "replace": "y"} for f in files]
    return {"belief": name, "control": "C1", "runner": runner, "proof": proofs[0] if len(proofs) == 1 else proofs}


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="maisecrets-select-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_a.py").write_text("import test_shared\n", encoding="utf-8")
        (self.root / "tests" / "test_b.py").write_text("from tests.test_also import X\n", encoding="utf-8")
        for name in ("test_shared.py", "test_also.py", "test_c.py"):
            (self.root / "tests" / name).write_text("X = 1\n", encoding="utf-8")
        self.a = belief("a", ["tests/test_a.py::T::t"], "maisecrets/a.py")
        self.b = belief("b", ["tests/test_b.py::T::t"], "maisecrets/b.py", "maisecrets/c.py")
        self.m = belief("m", ["tests/mod.test.ts::the mod holds"], "claude-mod/maisecrets-mod.mjs")

    def chosen(self, *changed):
        picked, why, every = S.select([self.a, self.b, self.m], list(changed), self.root)
        return [b["belief"] for b in picked], why, every

    def test_a_belief_runs_when_a_file_it_names_changes(self):
        for changed, names in ((["maisecrets/a.py"], ["a"]), (["maisecrets/c.py"], ["b"]),
                               (["tests/test_b.py"], ["b"]), (["beliefs/a.toml"], ["a"]),
                               (["beliefs/m.toml"], ["m"])):
            with self.subTest(changed=changed):
                picked, why, every = self.chosen(*changed)
                self.assertEqual(picked, names)
                self.assertEqual(every, "")
                self.assertTrue(all(why[n] for n in names), "each belief names why it runs")

    def test_a_change_no_belief_names_selects_none(self):
        self.assertEqual(self.chosen("maisecrets/other.py", "docs/TESTING.md", "tests/test_c.py")[0], [])

    def test_the_replay_its_job_a_test_helper_and_test_data_run_every_belief(self):
        every = ["scripts/replay_can_fail.py", "scripts/_run_tests_json.py", "scripts/replay_select.py",
                 ".gitlab-ci.yml"]
        self.assertEqual(sorted(S.ALL_FILES), sorted(every))
        # a helper imported by a string, a relative import, a deleted helper, data a helper reads: the source does not
        # say for sure which test uses them
        shared = ["tests/_isolate.py", "tests/conformance/cases.py", "tests/client_payloads/one.json",
                  "tests/client_tools.json"]
        for path in every + shared:
            with self.subTest(path):
                picked, why, reason = self.chosen(path)
                self.assertEqual(picked, ["a", "b", "m"])
                self.assertIn(path, reason)

    def test_a_test_module_that_another_test_imports_selects_the_beliefs_of_its_importers(self):
        # test_a imports test_shared, which imports test_deep; test_b imports tests.test_also
        (self.root / "tests" / "test_shared.py").write_text("import test_deep\n", encoding="utf-8")
        (self.root / "tests" / "test_deep.py").write_text("X = 1\n", encoding="utf-8")
        S._IMPORTERS.clear()
        self.addCleanup(S._IMPORTERS.clear)
        for path, names in (("tests/test_shared.py", ["a"]), ("tests/test_deep.py", ["a"]),
                            ("tests/test_also.py", ["b"]), ("tests/test_c.py", [])):
            with self.subTest(path):
                picked, why, reason = self.chosen(path)
                self.assertEqual((picked, reason), (names, ""))
                for n in names:
                    self.assertIn("which its runner test file", why[n][0])

    def test_the_mod_beliefs_run_when_the_mod_or_a_test_of_it_changes(self):
        self.assertEqual(self.chosen("claude-mod/other.mjs")[0], ["m"])
        self.assertEqual(self.chosen("tests/hub.test.ts")[0], ["m"])
        self.assertEqual(self.chosen("maisecrets/hooks.py")[0], [], "a Python change leaves the mod's beliefs")


@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class RealBeliefsTests(unittest.TestCase):
    """The selection over the real beliefs/*.toml."""

    @classmethod
    def setUpClass(cls):
        import replay_can_fail
        cls.beliefs = replay_can_fail.load()
        cls.proofs_of = staticmethod(replay_can_fail.proofs_of)

    def test_a_change_of_its_mutated_file_selects_every_belief(self):
        files = sorted({p["file"] for b in self.beliefs for p in self.proofs_of(b)})
        self.assertGreater(len(files), 50, "a population test needs its population")
        missed = []
        for f in files:
            picked = {b["belief"] for b in S.select(self.beliefs, [f], ROOT)[0]}
            missed += [b["belief"] for b in self.beliefs
                       if f in {p["file"] for p in self.proofs_of(b)} and b["belief"] not in picked]
        self.assertEqual(missed, [])

    def test_a_change_of_its_runner_test_file_selects_every_belief(self):
        missed = []
        for b in self.beliefs:
            for r in {t.partition("::")[0] for t in b["runner"]}:
                if b["belief"] not in {x["belief"] for x in S.select(self.beliefs, [r], ROOT)[0]}:
                    missed.append((b["belief"], r))
        self.assertEqual(missed, [])

    def test_a_test_module_that_runs_inside_another_selects_its_beliefs(self):
        # test_deposit imports test_sref_client (Gate B, 2026-11-30): a change of the imported module selected 3 of
        # the 67 beliefs whose tests run its code
        files = {"tests/test_sref_client.py", "tests/test_deposit.py"}
        runs_it = [b["belief"] for b in self.beliefs if {t.partition("::")[0] for t in b["runner"]} & files]
        self.assertGreater(len(runs_it), 60)
        picked = {b["belief"] for b in S.select(self.beliefs, ["tests/test_sref_client.py"], ROOT)[0]}
        self.assertEqual(sorted(set(runs_it) - picked), [])

    def test_every_file_the_selection_reads_starts_the_job(self):
        # the job runs in a merge request only when a path of .tested_when_changed changed: a belief's file outside it
        # would never be selected (Gate A, 2026-11-30: scripts/replay_select.py was missing)
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        # every changes: list of the template (the paths outside tests/, then tests/), up to the next top-level key
        block = re.split(r"\n(?=\S)", ci.split("\n.tested_when_changed:\n", 1)[1], maxsplit=1)[0]
        globs = [line.strip()[2:] for line in block.splitlines() if line.startswith("        - ")]
        self.assertGreater(len(globs), 5)
        paths = set(S.ALL_FILES)
        for b in self.beliefs:
            paths |= {p["file"] for p in self.proofs_of(b)} | {t.partition("::")[0] for t in b["runner"]}
            paths.add(f"beliefs/{b['belief']}.toml")
        missing = sorted(p for p in paths
                         if not any(p == g or (g.endswith("/**/*") and p.startswith(g[:-4])) for g in globs))
        self.assertEqual(missing, [])

@unittest.skipIf(tomllib is None, "tomllib is Python 3.11+, like the replay")
class ScopeTests(unittest.TestCase):
    """The replay writes, after its run, whether it ran and proved every belief of its kind; scripts/ci_reuse.py
    records only such a run."""

    def run_main(self, *args, results=None):
        import contextlib
        import io
        import json
        from unittest import mock
        import replay_can_fail as R
        beliefs = [belief("a", ["tests/test_a.py::T::t"], "maisecrets/a.py"),
                   belief("b", ["tests/test_b.py::T::t"], "maisecrets/b.py"),
                   belief("m", ["tests/mod.test.ts::the mod holds"], "claude-mod/maisecrets-mod.mjs")]
        out = Path(tempfile.mkdtemp(prefix="maisecrets-scope-")) / "scope.json"
        self.addCleanup(shutil.rmtree, out.parent, True)

        def replay_all(chosen, jobs):
            return [(b, (results or {}).get(b["belief"], True), "red") for b in chosen]
        with mock.patch.object(R, "load", return_value=beliefs), mock.patch.object(R, "replay_all", replay_all), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            rc = R.main([*args, "--jobs", "2", "--scope-file", str(out)])
        scope = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
        return rc, scope, log.getvalue()

    def test_only_a_proven_run_of_every_belief_of_its_kind_is_full(self):
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        if not head:
            self.skipTest("no git checkout")
        rc, scope, _log = self.run_main()
        self.assertEqual((rc, scope), (0, {"kind": "python", "full": True, "beliefs": 2, "of": 2, "sha": head}))
        rc, scope, _log = self.run_main("--mod")
        self.assertEqual((scope["kind"], scope["full"], scope["beliefs"]), ("mod", True, 1))
        rc, scope, _log = self.run_main(results={"b": False})
        self.assertEqual((rc, scope["full"]), (1, False), "a failed run is no pass")
        rc, scope, _log = self.run_main("--belief", "a")
        self.assertFalse(scope["full"])
        # no change since HEAD: the selection holds no belief, the job is green, and its scope is not full
        rc, scope, log = self.run_main("--changed-since", head)
        self.assertEqual((rc, scope["full"], scope["beliefs"]), (0, False, 0))
        self.assertIn("selection M1+: 0 of 2 Python beliefs", log)
        rc, scope, _log = self.run_main("--list")
        self.assertIsNone(scope, "a list runs nothing and writes no scope")

class ChangedFilesTests(unittest.TestCase):
    def test_both_sides_of_a_rename_count_and_a_missing_base_raises(self):
        root = Path(tempfile.mkdtemp(prefix="maisecrets-select-git-"))
        self.addCleanup(shutil.rmtree, root, True)

        def git(*args):
            return subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args], cwd=root,
                                  check=True, capture_output=True, text=True).stdout.strip()
        git("init", "-q")
        (root / "old.py").write_text("A = 1\n" * 20, encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", "one")
        base = git("rev-parse", "HEAD")
        git("mv", "old.py", "new.py")
        git("commit", "-qm", "two")
        self.assertEqual(sorted(S.changed_files(base, root)), ["new.py", "old.py"])
        with self.assertRaises(subprocess.CalledProcessError):
            S.changed_files("f" * 40, root)


if __name__ == "__main__":
    unittest.main()
