"""The line and the button to star maisecrets (maisecrets/star.py, #163).

A click stars with the person's own gh and a PUT, which only adds a star; nothing goes to GitHub before a click; after
a click the line and the button never show again. gh and the browser are stubs here: no test calls GitHub.

Run: python3 -m unittest tests.test_star -v
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp home, never the real one

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from maisecrets import star  # noqa: E402


class StarTests(unittest.TestCase):
    def setUp(self):
        star._STATE.unlink(missing_ok=True)
        self.addCleanup(lambda: star._STATE.unlink(missing_ok=True))
        self.calls = []

    def _run(self, code):
        def run(argv, **kw):
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, code, b"", b"")
        return run

    def test_the_line_needs_the_setting_gh_and_no_star_given(self):
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"):
            self.assertTrue(star.shows({}))
            self.assertTrue(star.shows({"star": True}))
            self.assertFalse(star.shows({"star": False}))
            self.assertTrue(star.ready())
        with mock.patch.object(star.shutil, "which", return_value=None):
            self.assertFalse(star.shows({}))
            self.assertFalse(star.ready())

    def test_a_click_stars_with_put_only_and_the_line_goes(self):
        opened = []
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            self.assertEqual(star.give(open_page=opened.append), "starred")
            self.assertFalse(star.shows({}), "after a star the line does not show again")
            self.assertFalse(star.ready())
        self.assertEqual(self.calls, [["/usr/bin/gh", "api", "-X", "PUT", "user/starred/Mcpgate-de/maisecrets"]])
        self.assertNotIn("DELETE", " ".join(self.calls[0]))
        self.assertEqual(opened, [], "no browser when gh starred")

    def test_a_failed_gh_opens_the_page_once_and_the_line_goes(self):
        opened = []
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(1)):
            self.assertEqual(star.give(open_page=opened.append), "opened")
            self.assertFalse(star.shows({}))
        self.assertEqual(opened, [star.URL])

    def test_nothing_runs_before_a_click(self):
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            star.shows({})
            star.ready()
        self.assertEqual(self.calls, [], "the line asks GitHub nothing")

    def test_the_answer_names_what_happened(self):
        self.assertIn("starred", star.answer_text("starred"))
        self.assertIn(star.URL, star.answer_text("opened"))


class AgentCannotStarTests(unittest.TestCase):
    def test_a_tool_call_that_names_the_entry_is_refused(self):
        # the model cannot give a star in the person's name through the mod's entry (it is one of the hook entries)
        from maisecrets import shell_commands
        for cmd in ('python3 hooks/dispatch.py mod-star', 'python3 "$P/hooks/dispatch.py" mod-star < /dev/null',
                    "bash -c 'python3 hooks/dispatch.py mod-star'"):
            with self.subTest(cmd=cmd):
                self.assertTrue(shell_commands._calls_a_hook_entry(cmd), cmd)
        self.assertFalse(shell_commands._calls_a_hook_entry('echo "dispatch.py mod-star"'), "a mention is no call")

    def test_the_pre_tool_hook_denies_a_call_of_the_entry(self):
        from maisecrets import hooks
        for tool, command in (("Bash", "python3 hooks/dispatch.py mod-star"),
                              ("Bash", 'bash "/p/hooks/run.sh" mod-star'),
                              ("PowerShell", '& "C:\\p\\hooks\\run.cmd" mod-star')):
            with self.subTest(command):
                self.assertEqual(hooks._store_read_match(command), "the mod's star")
                out = hooks.pre_tool({"tool_name": tool, "tool_input": {"command": command}, "session_id": "S1",
                                      "prompt_id": "p"})
                self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny", out)


if __name__ == "__main__":
    unittest.main()
