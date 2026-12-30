"""The beliefs a merge request into next replays (scripts/replay_select.py, the selection M1+ of #122): those whose
mutated file, runner test file, own file or imported test helper the change touches; every belief when the replay,
its job or test data changes; the mod's beliefs when the mod or a *.test.ts file changes."""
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


_OWN = object()


def belief(name, runner, *files, control=_OWN):
    """A belief; by default in a control of its own, so the control rule adds no other belief to it."""
    proofs = [{"file": f, "find": "x", "replace": "y"} for f in files]
    return {"belief": name, "control": f"K-{name}" if control is _OWN else control, "runner": runner,
            "proof": proofs[0] if len(proofs) == 1 else proofs}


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


class ControlTests(unittest.TestCase):
    """A change of a mutated file selects every other belief of that belief's control too (#310), except for the
    controls of CONTROLS_NOT_EXPANDED."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="maisecrets-select-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "tests").mkdir()
        self.net = belief("x-net", ["tests/test_x.py::T::a"], "maisecrets/net.py", control="CX")
        self.line = belief("x-line", ["tests/test_x.py::T::b"], "maisecrets/line.py", control="CX")
        self.xmod = belief("x-mod", ["tests/x.test.ts::holds"], "claude-mod/x.mjs", control="CX")
        self.other = belief("y", ["tests/test_y.py::T::t"], "maisecrets/y.py", control="CY")
        self.c1a = belief("c1-a", ["tests/test_c1.py::T::a"], "maisecrets/c1a.py", control="C1")
        self.c1b = belief("c1-b", ["tests/test_c1.py::T::b"], "maisecrets/c1b.py", control="C1")
        self.python = [self.net, self.line, self.other, self.c1a, self.c1b]
        self.everyone = self.python + [self.xmod]

    def chosen(self, *changed, beliefs=None, population=None):
        picked, why, every = S.select(self.python if beliefs is None else beliefs, list(changed), self.root,
                                      population)
        self.assertEqual(every, "")
        return sorted(b["belief"] for b in picked), why

    def test_a_mutated_file_of_a_control_selects_every_belief_of_that_control(self):
        picked, why = self.chosen("maisecrets/net.py")
        self.assertEqual(picked, ["x-line", "x-net"])
        self.assertIn("control CX", why["x-line"][0])
        self.assertIn("maisecrets/net.py", why["x-line"][0])
        self.assertEqual(why["x-net"], ["its mutated file maisecrets/net.py changed"])

    def test_c1_selects_only_the_beliefs_of_the_changed_file(self):
        self.assertEqual(S.CONTROLS_NOT_EXPANDED, frozenset({"C1"}))
        self.assertEqual(self.chosen("maisecrets/c1a.py")[0], ["c1-a"])

    def test_a_file_no_proof_names_selects_nothing_more(self):
        self.assertEqual(self.chosen("maisecrets/other.py", "docs/TESTING.md")[0], [])
        # the control rule follows the mutated files only: a runner test file or a belief's own file adds no belief of
        # its control (the older rules for test modules, helpers and *.test.ts files stay as they were)
        self.assertEqual(self.chosen("tests/test_y.py")[0], ["y"])
        self.assertEqual(self.chosen("tests/test_x.py")[0], ["x-line", "x-net"], "both name the runner file")
        self.assertEqual(self.chosen("beliefs/x-net.toml")[0], ["x-net"])

    def test_a_belief_with_no_control_is_selected_by_its_files_alone(self):
        bare = {"belief": "bare", "runner": ["tests/test_z.py::T::t"], "proof": {"file": "maisecrets/net.py"}}
        self.assertEqual(self.chosen("maisecrets/net.py", beliefs=self.python + [bare])[0], ["bare", "x-line", "x-net"])
        self.assertEqual(self.chosen("maisecrets/line.py", beliefs=self.python + [bare])[0], ["x-line", "x-net"])

    def test_a_mutated_file_of_the_mod_selects_the_python_beliefs_of_its_control(self):
        # the replay selects the Python and the mod beliefs in two runs: the control is read from every belief
        self.assertEqual(self.chosen("claude-mod/x.mjs", population=self.everyone)[0], ["x-line", "x-net"])
        self.assertEqual(self.chosen("maisecrets/line.py", beliefs=[self.xmod], population=self.everyone)[0],
                         ["x-mod"])

    def test_no_candidates_select_nothing_whatever_the_population(self):
        self.assertEqual(self.chosen("maisecrets/net.py", beliefs=[], population=self.everyone), ([], {}))

    def test_a_control_that_is_no_string_touches_no_control(self):
        # Gate A: a TOML array as control raised TypeError, also for a belief of the other runner
        odd = belief("odd", ["tests/test_odd.py::T::t"], "maisecrets/net.py", "maisecrets/odd.py")
        odd["control"] = ["CX", "CY"]
        self.assertEqual(self.chosen("maisecrets/net.py", beliefs=self.python + [odd])[0], ["odd", "x-line", "x-net"])
        self.assertEqual(self.chosen("maisecrets/odd.py", beliefs=self.python + [odd])[0], ["odd"])
        self.assertEqual(self.chosen("maisecrets/odd.py", population=self.everyone + [odd])[0], [])
        self.assertEqual(self.chosen("maisecrets/net.py", population=self.everyone + [odd])[0], ["x-line", "x-net"])

    def test_a_malformed_belief_of_the_other_runner_stops_no_selection(self):
        # Gate A round 2: a list as proof file or a number as name raised TypeError in the other run
        bad_file = belief("bad-file", ["claude-mod/x.test.ts::t"], "claude-mod/x.mjs", control="CX")
        bad_file["proof"]["file"] = ["claude-mod/x.mjs"]
        bad_name = belief("bad-name", ["claude-mod/y.test.ts::t"], "claude-mod/y.mjs", control="CX")
        bad_name["belief"] = 7
        no_proof = {"belief": "no-proof", "control": "CX", "runner": ["claude-mod/z.test.ts::t"]}
        for odd in (bad_file, bad_name, no_proof):
            with self.subTest(odd=odd["belief"]):
                self.assertEqual(self.chosen("maisecrets/net.py", population=self.everyone + [odd])[0],
                                 ["x-line", "x-net"])

    def test_an_empty_control_is_a_control_as_before(self):
        # Gate A round 3: reading "" as no control selected fewer beliefs than the base
        empty = belief("empty", ["tests/test_e.py::T::t"], "maisecrets/net.py", control="")
        other = belief("other", ["tests/test_o.py::T::t"], "maisecrets/other.py", control="")
        self.assertEqual(self.chosen("maisecrets/net.py", beliefs=[empty, other])[0], ["empty", "other"])

    def test_a_belief_of_the_other_run_without_a_name_stops_no_selection(self):
        nameless = {"control": "CX", "runner": ["claude-mod/n.test.ts::t"], "proof": {"file": "maisecrets/net.py"}}
        self.assertEqual(self.chosen("maisecrets/net.py", population=self.everyone + [nameless])[0],
                         ["x-line", "x-net"])

    def hub(self, *controls):
        """One belief per control that mutates maisecrets/hub.py, and one more belief of the first control."""
        out = [belief(f"hub-{c}", [f"tests/test_hub.py::T::{c}"], "maisecrets/hub.py", control=c) for c in controls]
        return out + [belief("first-other", ["tests/test_first.py::T::t"], "maisecrets/first.py", control=controls[0])]

    def test_a_file_of_more_than_five_controls_expands_none(self):
        self.assertEqual(S.MAX_CONTROLS_PER_FILE, 5)
        six = self.hub("K1", "K2", "K3", "K4", "K5", "K6")
        picked = self.chosen("maisecrets/hub.py", beliefs=six)[0]
        self.assertEqual(picked, sorted(f"hub-K{i}" for i in range(1, 7)), "the file selection alone")
        self.assertEqual(S.capped(six, {"maisecrets/hub.py"}),
                         ["maisecrets/hub.py is the mutated file of 6 controls (more than 5): no control expansion"])
        # C1 counts as one of the controls, although it is never expanded
        with_c1 = self.hub("K1", "K2", "K3", "K4", "K5", "C1")
        self.assertNotIn("first-other", self.chosen("maisecrets/hub.py", beliefs=with_c1)[0])

    def test_a_file_of_exactly_five_controls_expands_them(self):
        five = self.hub("K1", "K2", "K3", "K4", "K5")
        self.assertIn("first-other", self.chosen("maisecrets/hub.py", beliefs=five)[0])
        self.assertEqual(S.capped(five, {"maisecrets/hub.py"}), [])
        # a file under the limit still expands when another changed file is over it
        six = self.hub("K1", "K2", "K3", "K4", "K5", "K6")
        extra = belief("first-third", ["tests/test_first.py::T::u"], "maisecrets/third.py", control="K1")
        self.assertIn("first-other", self.chosen("maisecrets/hub.py", "maisecrets/third.py", beliefs=six + [extra])[0])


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

    def test_a_change_of_ssh_net_selects_the_c21_belief_of_ssh_line(self):
        # !1036 changed maisecrets/ssh_net.py; this belief (its mutated file is ssh_line.py) went red on main only
        c21 = {b["belief"] for b in self.beliefs if b["control"] == "C21"}
        self.assertGreater(len(c21), 50)
        name = "c21-a-find-program-is-read-without-its-quotes"
        self.assertIn(name, c21)
        self.assertNotIn("maisecrets/ssh_net.py", {p["file"] for b in self.beliefs if b["belief"] == name
                                                   for p in self.proofs_of(b)})
        self.assertTrue([b for b in self.beliefs if b["control"] == "C21"
                         and "maisecrets/ssh_net.py" in {p["file"] for p in self.proofs_of(b)}],
                        "the premise: a C21 belief mutates ssh_net.py")
        self.assertLessEqual(len(S.controls_by_file(self.beliefs, {"maisecrets/ssh_net.py"})["maisecrets/ssh_net.py"]),
                             S.MAX_CONTROLS_PER_FILE)
        picked = {b["belief"] for b in S.select(self.beliefs, ["maisecrets/ssh_net.py"], ROOT)[0]}
        self.assertEqual(sorted(c21 - picked), [])

    def test_a_change_of_hooks_py_expands_no_control(self):
        # maisecrets/hooks.py is the mutated file of about 30 controls: expanded, it would add about 460 beliefs
        f = "maisecrets/hooks.py"
        self.assertGreater(len(S.controls_by_file(self.beliefs, {f})[f]), S.MAX_CONTROLS_PER_FILE)
        picked, why, every = S.select(self.beliefs, [f], ROOT)
        self.assertEqual(every, "")
        self.assertEqual([n for n, rs in why.items() if any("its control" in r for r in rs)], [])
        naming = {b["belief"] for b in self.beliefs if f in {p["file"] for p in self.proofs_of(b)}}
        self.assertEqual({b["belief"] for b in picked}, naming)
        self.assertEqual(len(S.capped(self.beliefs, {f})), 1)

    def test_a_file_only_c1_names_selects_only_the_beliefs_that_name_it(self):
        c1 = [b for b in self.beliefs if b["control"] == "C1"]
        self.assertGreater(len(c1), 200)
        by_file = {}
        for b in self.beliefs:
            for p in self.proofs_of(b):
                by_file.setdefault(p["file"], set()).add(b["control"])
        only_c1 = sorted(f for f, controls in by_file.items() if controls == {"C1"})
        self.assertTrue(only_c1, "a file that only C1 beliefs mutate")
        for f in only_c1:
            with self.subTest(f):
                naming = {b["belief"] for b in c1 if f in {p["file"] for p in self.proofs_of(b)}}
                self.assertLess(len(naming), len(c1))
                picked, why, every = S.select(self.beliefs, [f], ROOT)
                self.assertEqual(({b["belief"] for b in picked}, every), (naming, ""))

    def test_a_file_no_belief_names_selects_none(self):
        for f in ("docs/TESTING.md", "maisecrets/__init__.py", "README.md"):
            with self.subTest(f):
                names = {p["file"] for b in self.beliefs for p in self.proofs_of(b)}
                names |= {t.partition("::")[0] for b in self.beliefs for t in b["runner"]}
                self.assertNotIn(f, names)
                self.assertEqual(S.select(self.beliefs, [f], ROOT)[0], [])

    def test_every_file_the_selection_reads_starts_the_job(self):
        # the job runs in a merge request only when a path of .tested_when_changed changed: a belief's file outside it
        # would never be selected (Gate A, 2026-11-30: scripts/replay_select.py was missing)
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        block = ci.split("\n.tested_when_changed:\n", 1)[1].split("changes:\n", 1)[1].split("    - if:", 1)[0]
        globs = [line.strip()[2:] for line in block.splitlines() if line.strip().startswith("- ")]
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

    def test_the_python_run_reads_the_controls_of_the_mod_beliefs_too(self):
        import contextlib
        import io
        from unittest import mock
        import replay_can_fail as R
        beliefs = [belief("x-line", ["tests/test_x.py::T::t"], "maisecrets/line.py", control="CX"),
                   belief("y", ["tests/test_y.py::T::t"], "maisecrets/y.py", control="CY"),
                   belief("x-mod", ["tests/x.test.ts::holds"], "claude-mod/x.mjs", control="CX")]
        with mock.patch.object(R, "load", return_value=beliefs), \
                mock.patch.object(S, "changed_files", return_value=["claude-mod/x.mjs"]), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            rc = R.main(["--changed-since", "a" * 40, "--list"])
        listed = [line.split()[0] for line in log.getvalue().splitlines() if line and not line[0].isspace()
                  and not line.startswith("selection")]
        self.assertEqual((rc, listed), (0, ["x-line"]))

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
