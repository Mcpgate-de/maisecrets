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
        self.envs = []

    def _run(self, code):
        def run(argv, **kw):
            self.calls.append(argv)
            self.envs.append(kw.get("env"))
            return subprocess.CompletedProcess(argv, code, b"", b"")
        return run

    def test_the_line_needs_the_setting_and_no_star_given_also_without_gh(self):
        for gh in ("/usr/bin/gh", None):
            with self.subTest(gh=gh), mock.patch.object(star.shutil, "which", return_value=gh):
                self.assertTrue(star.shows({}))
                self.assertTrue(star.shows({"star": True}))
                self.assertFalse(star.shows({"star": False}))
                self.assertTrue(star.ready())

    def test_without_gh_the_click_opens_the_page_and_runs_nothing(self):
        opened = []

        def page(url):
            opened.append(url)
            return True
        with mock.patch.object(star.shutil, "which", return_value=None), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            self.assertEqual(star.give(open_page=page), "opened")
        self.assertEqual((self.calls, opened), ([], [star.URL]))
        self.assertFalse(star.shows({}))

    def test_a_click_stars_with_put_only_and_the_line_goes(self):
        opened = []
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            self.assertEqual(star.give(open_page=opened.append), "starred")
            self.assertFalse(star.shows({}), "after a star the line does not show again")
            self.assertFalse(star.ready())
        self.assertEqual(self.calls, [["/usr/bin/gh", "api", "--hostname", "github.com", "-X", "PUT",
                                       "user/starred/Mcpgate-de/maisecrets"]])
        self.assertNotIn("DELETE", " ".join(self.calls[0]))
        self.assertEqual(opened, [], "no browser when gh starred")

    def test_a_failed_gh_opens_the_page_once_and_the_line_goes(self):
        opened = []

        def page(url):
            opened.append(url)
            return True
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(1)):
            self.assertEqual(star.give(open_page=page), "opened")
            self.assertFalse(star.shows({}))
        self.assertEqual(opened, [star.URL])

    def test_when_the_page_does_not_open_either_the_line_stays(self):
        def broken(url):
            raise OSError("no browser")
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(1)):
            self.assertEqual(star.give(open_page=lambda url: False), "failed")
            self.assertEqual(star.give(open_page=broken), "failed")
            self.assertTrue(star.shows({}), "nothing happened, so the line stays")
        self.assertIn(star.URL, star.answer_text("failed"))

    def test_a_star_given_calls_nothing_again(self):
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            self.assertEqual(star.give(), "starred")
            self.assertEqual(star.give(), "starred")
        self.assertEqual(len(self.calls), 1, "a second click finds the note and calls nothing")

    def test_gh_gets_the_persons_github_com_login_not_a_token_or_host_of_the_environment(self):
        # the names are built: a token variable of gh, a host and an unrelated one, none of which may reach gh
        planted = {"GH_" + "TOKEN": "my-test-token", "GITHUB_" + "TOKEN": "my-test-token", "GH_" + "HOST": "x.example",
                   "SOME_OTHER_SECRET": "my-test-token"}
        with mock.patch.dict(star.os.environ, planted), \
                mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            star.give()
        self.assertEqual([k for k in planted if k in self.envs[0]], [])
        self.assertIn("PATH", self.envs[0], "the rest of the environment stays")
        self.assertEqual(self.calls[0][2:4], ["--hostname", "github.com"])

    def test_nothing_runs_before_a_click(self):
        with mock.patch.object(star.shutil, "which", return_value="/usr/bin/gh"), \
                mock.patch.object(star.subprocess, "run", side_effect=self._run(0)):
            star.shows({})
            star.ready()
        self.assertEqual(self.calls, [], "the line asks GitHub nothing")

    def test_the_answer_names_what_happened(self):
        self.assertIn("starred", star.answer_text("starred"))
        self.assertIn(star.URL, star.answer_text("opened"))


class StarEdgeTests(unittest.TestCase):
    """Gate B of #163: a second click while one runs, a browser that prints, a page that opened noted."""

    def setUp(self):
        star._STATE.unlink(missing_ok=True)
        self.addCleanup(lambda: star._STATE.unlink(missing_ok=True))

    def test_a_click_while_another_runs_is_busy_and_keeps_the_line(self):
        with mock.patch.object(star, "_lock_for", side_effect=star.LockTimeout("held")), \
                mock.patch.object(star.subprocess, "run") as run:
            self.assertEqual(star.give(), "busy")
        run.assert_not_called()
        self.assertFalse(star.given())
        self.assertIn("Another click", star.answer_text("busy"))

    def test_a_page_opened_before_is_not_thanked_as_a_star(self):
        with mock.patch.object(star.shutil, "which", return_value=None):
            self.assertEqual(star.give(open_page=lambda url: True), "opened")
            self.assertEqual(star.give(open_page=lambda url: True), "opened", "the note says what happened")

    def test_a_browser_that_prints_does_not_reach_the_answer(self):
        # the dispatcher prints its JSON on standard output; a browser child inherits it
        import tempfile
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            saved_out, saved_err = os.dup(1), os.dup(2)
            try:
                os.dup2(out.fileno(), 1)
                os.dup2(err.fileno(), 2)

                def printing_browser(url):
                    os.write(1, b"Opening in existing browser session.\n")
                    return True
                with mock.patch.object(star.shutil, "which", return_value=None):
                    how = star.give(open_page=printing_browser)
                os.write(1, b"{}\n")
            finally:
                os.dup2(saved_out, 1)
                os.dup2(saved_err, 2)
                os.close(saved_out)
                os.close(saved_err)
            out.seek(0)
            err.seek(0)
            self.assertEqual(how, "opened")
            self.assertEqual(out.read(), b"{}\n", "only the answer stands on standard output")
            self.assertIn(b"Opening in existing browser session.", err.read())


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
