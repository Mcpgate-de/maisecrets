"""`maisecrets sref` run as a program reads the server list of the client that runs it (#211).

The hook dispatcher sets the client of vault_refs per payload; the CLI never did, so `sref status` in a Codex setup
read Claude Code's server list and named none of the Codex servers.

Run: python3 -m unittest tests.test_cli_client -v
"""
from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import cli, vault_refs  # noqa: E402


class CliClientTests(unittest.TestCase):
    def run_sref(self, client):
        import tempfile
        seen = []
        empty = tempfile.mkdtemp(prefix="cli-client-profile-")      # never the person's own client config
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": empty, "CODEX_HOME": empty}), \
                mock.patch.object(cli, "_client_now", return_value=client), \
                mock.patch.dict(cli.COMMANDS, {"sref": lambda args: seen.append(vault_refs.is_codex()) or 0}):
            cli.main(["sref", "status"])
        return seen

    def test_sref_in_codex_reads_the_codex_list(self):
        self.assertEqual(self.run_sref("codex"), [True])

    def test_sref_elsewhere_reads_the_claude_code_list(self):
        vault_refs.use_client("codex")          # left by something before: the command sets its own client
        self.assertEqual(self.run_sref("claude"), [False])
        vault_refs.use_client("codex")
        self.assertEqual(self.run_sref(None), [False], "outside a client session: Claude Code's list, as before")


if __name__ == "__main__":
    unittest.main()
