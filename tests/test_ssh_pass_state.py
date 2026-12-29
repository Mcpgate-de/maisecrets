"""#306: each independent classify() call has its own pass state, which its nested calls share. Before, the state was
module-wide: a call in a second thread, while a first one ran, read as a nested call of the first (the first's start
folder, no second view), and its last write landed after the first had emptied the tables, so a table outlived both
calls. Synthetic text, classified only, never run."""
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from maisecrets import ssh_consent, ssh_line  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

LINE_A = "osascript -e 'do shell script \"echo ssh\"' ssh"       # a nested line per script string
LINE_B = "echo start; bash -c 'true\nssh h1 rm -f /tmp/x'"      # the second view reads the code over its line break
WAIT = 20


def state() -> dict:
    """The pass state as the calling thread sees it."""
    p = ssh_consent._PASS
    tables = {n: len(getattr(m, n)) for m, names in (
        (ssh_consent, ("_NESTED", "_WALKS", "_BUILT")),
        (ssh_line, ("_LINE_SEEN", "_CMD_SEEN", "_WRITES_SEEN", "_OSA_PASS", "_PART_SEEN", "_RUNS_TEXT_LAST",
                    "_ZSH_LAST", "_SHELL_SEEN", "_WORDS_SEEN"))) for n in names}
    return {"env": p.env, "cwd": p.cwd, "shell_view": p.shell_view, "depth": ssh_consent._DEPTH[0],
            "walk": ssh_line._WALK[0], "tables": {n: k for n, k in tables.items() if k}}


EMPTY = {"env": None, "cwd": None, "shell_view": False, "depth": 0, "walk": None, "tables": {}}


class PassPerThread(unittest.TestCase):
    def test_two_overlapping_calls_keep_their_own_pass_and_leave_none(self):
        solo = {"A": ssh_consent.classify(LINE_A, parse), "B": ssh_consent.classify(LINE_B, parse)}
        self.assertEqual(state(), EMPTY)
        inside = {n: threading.Event() for n in "AB"}
        go = {n: threading.Event() for n in "AB"}
        returned_a = threading.Event()
        both = threading.Barrier(2, timeout=WAIT)
        got: dict = {}
        real_read, real_joined = ssh_line._applescript_read, ssh_consent._with_joined

        def hold(name: str) -> None:
            me = threading.current_thread().name
            if me == name and not inside[name].is_set():
                inside[name].set()
                self.assertTrue(go[name].wait(WAIT))

        def read(*args):                     # A holds in its pass, with its osascript index built
            hold("A")
            got["A tables while held"] = dict(state()["tables"])
            return real_read(*args)

        def joined(*args):                   # B holds before it reads its line
            hold("B")
            return real_joined(*args)

        def run(name: str, line: str, cwd: str) -> None:
            try:
                got[name] = ssh_consent.classify(line, parse, cwd=cwd)
                got[name + " state at return"] = state()
                if name == "A":
                    returned_a.set()
                both.wait()                  # both calls returned
                got[name + " state after both"] = state()
            except BaseException as exc:  # noqa: BLE001 - reported below
                got[name + " error"] = repr(exc)
                returned_a.set()
                both.abort()

        with mock.patch.object(ssh_line, "_applescript_read", read), \
                mock.patch.object(ssh_consent, "_with_joined", joined):
            a = threading.Thread(target=run, args=("A", LINE_A, "/tmp/a"), name="A", daemon=True)
            b = threading.Thread(target=run, args=("B", LINE_B, "/tmp/b"), name="B", daemon=True)
            a.start()
            self.assertTrue(inside["A"].wait(WAIT))
            b.start()
            self.assertTrue(inside["B"].wait(WAIT))      # B holds inside its call while A holds inside its own
            go["A"].set()
            self.assertTrue(returned_a.wait(WAIT))       # A returns while B still holds
            go["B"].set()
            a.join(WAIT)
            b.join(WAIT)
        self.assertFalse(a.is_alive() or b.is_alive())
        self.assertEqual([k for k in got if k.endswith("error")], [])
        for name in "AB":
            with self.subTest(name):
                self.assertEqual((got[name].kind, got[name].why), (solo[name].kind, solo[name].why))
                self.assertEqual(got[name + " state at return"], EMPTY)
                self.assertEqual(got[name + " state after both"], EMPTY)
        self.assertIn("_OSA_PASS", got["A tables while held"])
        self.assertEqual(state(), EMPTY)

    def test_a_nested_call_shares_the_pass_of_its_thread(self):
        seen = []
        real = ssh_line._applescript_index

        def index(*args):
            seen.append(state())
            return real(*args)

        with mock.patch.object(ssh_line, "_applescript_index", index):
            # bash -c runs a nested classify() of its code, which reads the osascript part inside the same pass
            self.assertEqual(ssh_consent.classify("bash -c \"osascript -e 'do shell script \\\"ssh h1 rm x\\\"'\"",
                                                  parse, cwd="/tmp/c").kind, "unknown")
        self.assertTrue(seen)
        self.assertTrue(all(s["env"] == {} and s["cwd"] == "/tmp/c" and s["depth"] >= 1 for s in seen))
        self.assertEqual(state(), EMPTY)

    def test_the_view_the_walk_and_the_line_tables_are_per_thread(self):
        # Gate B of #304: a write in another thread must not show here (a module global would)
        def other() -> None:
            ssh_consent._VIEW[0] = "legacy"
            ssh_line._WALK[:] = [["w"], 7, {}]
            ssh_line._LINE_SEEN["k"] = 1
            ssh_consent._DEPTH[0] = 5
            for table in (ssh_consent._BUILT, ssh_line._SHELL_SEEN, ssh_line._WORDS_SEEN):   # #301's tables
                table["k"] = 1

        t = threading.Thread(target=other, daemon=True)
        t.start()
        t.join(WAIT)
        self.assertEqual((ssh_consent._VIEW[0], ssh_line._WALK[0], ssh_consent._DEPTH[0]), ("new", None, 0))
        for table in (ssh_line._LINE_SEEN, ssh_consent._BUILT, ssh_line._SHELL_SEEN, ssh_line._WORDS_SEEN):
            self.assertNotIn("k", table)

    def test_the_shell_view_of_ssh_line_is_the_view_of_the_pass(self):
        self.assertIs(ssh_line._sh_view(), False)
        ssh_consent._PASS.shell_view = True
        try:
            self.assertIs(ssh_line._sh_view(), True)
        finally:
            ssh_consent._PASS.shell_view = False


if __name__ == "__main__":
    unittest.main()
