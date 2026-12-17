"""Each test starts with the Claude Code client of mcp_servers, whatever an earlier test left (#205).

The hook dispatcher sets the client of each payload in a process global; a test that sent a Codex payload left
"codex", and a later test that called the hooks past the dispatcher read Codex's server list. tests/_isolate.py
sets the client back before each test. The two tests run in this order (unittest sorts them by name).

Run: python3 -m unittest tests.test_client_starts_fresh -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one

from maisecrets import mcp_servers  # noqa: E402


class ClientStartsFreshTests(unittest.TestCase):
    def test_a_leaves_the_codex_client(self):
        mcp_servers.use_client("codex")
        self.assertTrue(mcp_servers.is_codex(), "premise: the client is Codex now")

    def test_b_starts_with_the_claude_code_client(self):
        self.assertFalse(mcp_servers.is_codex(), "the test before left Codex; this one starts with Claude Code")


class NoRealHomeTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "the exact HOME form is checked on POSIX; Windows uses USERPROFILE")
    def test_a_fallback_to_the_home_folder_reads_the_temp_home_of_the_run(self):
        # #212: with CODEX_HOME removed, codex_home() fell back to the person's ~/.codex
        from maisecrets import codex_servers
        from pathlib import Path
        self.assertNotIn("CODEX_HOME", os.environ)
        home = Path(_isolate.TMP, "home")
        self.assertEqual(Path(os.path.expanduser("~")), home)
        self.assertEqual(codex_servers.codex_home(), home / ".codex")

    @unittest.skipIf(os.name == "nt", "the account home comes from the password database on POSIX")
    def test_the_vault_guard_also_knows_the_account_home(self):
        # Gate A of #212: with HOME in a temp folder, the guard of maisecrets.home protected that folder only; a test
        # child given the person's own vault home was not refused
        import tempfile
        from pathlib import Path
        from unittest import mock
        from maisecrets import home as home_mod
        account = tempfile.mkdtemp(prefix="account-home-")
        Path(account, home_mod._DEFAULT_HOME.name).mkdir()
        entry = mock.Mock(pw_dir=account)
        with mock.patch("pwd.getpwuid", return_value=entry):
            self.assertTrue(home_mod._within_default_home(Path(account, home_mod._DEFAULT_HOME.name)))
            self.assertTrue(home_mod._within_default_home(Path(account, home_mod._DEFAULT_HOME.name, "x")))
            self.assertFalse(home_mod._within_default_home(Path(account, "elsewhere")))

    def test_the_vault_guard_knows_the_home_the_run_started_with(self):
        # Gate B of #212: with no password database (Windows) or a start HOME that is not the account's, the guard
        # protected only the temp home
        import tempfile
        from pathlib import Path
        from unittest import mock
        from maisecrets import home as home_mod
        start = tempfile.mkdtemp(prefix="start-home-")
        Path(start, home_mod._DEFAULT_HOME.name).mkdir()
        with mock.patch.dict(os.environ, {"MAISECRETS_TEST_REAL_HOME": start}), \
                mock.patch.dict(sys.modules, {"pwd": None}):
            self.assertTrue(home_mod._within_default_home(Path(start, home_mod._DEFAULT_HOME.name)))


if __name__ == "__main__":
    unittest.main()
