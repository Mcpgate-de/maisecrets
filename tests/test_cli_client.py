"""`maisecrets sref` run as a program reads the server list of the client that runs it (#211).

The hook dispatcher sets the client of vault_refs per payload; the CLI never did, so `sref status` in a Codex setup
read Claude Code's server list and named none of the Codex servers. The real command runs against two synthetic
client configs; the discovery is replaced and records the server it would ask. No network.

Run: python3 -m unittest tests.test_cli_client -v
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import cli, sref_client, vault_refs  # noqa: E402

CLAUDE_URL = "https://claude-side.example.org/mcp"
CODEX_URL = "https://codex-side.example.org/mcp"


class CliClientTests(unittest.TestCase):
    def setUp(self):
        before = vault_refs._CLIENT["name"]
        self.addCleanup(vault_refs.use_client, before)
        root = tempfile.TemporaryDirectory(prefix="cli-client-")
        self.addCleanup(root.cleanup)
        claude, codex = Path(root.name, "claude"), Path(root.name, "codex")
        claude.mkdir()
        codex.mkdir()
        (claude / ".claude.json").write_text(json.dumps({"mcpServers": {"cc": {"type": "http", "url": CLAUDE_URL}}}))
        (codex / "config.toml").write_text(f'[mcp_servers.cx]\nurl = "{CODEX_URL}"\n')
        env = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(claude), "CODEX_HOME": str(codex)})
        env.start()
        self.addCleanup(env.stop)

    def asked(self, client, argv=("sref", "status")) -> list:
        urls = []
        with mock.patch.object(cli, "_client_now", return_value=client), \
                mock.patch.object(sref_client, "discover_typed",
                                  lambda cfg, url, **k: urls.append(url) or (None, "no answer")), \
                redirect_stdout(io.StringIO()):
            cli.main(list(argv))
        return urls

    @unittest.skipIf(sys.version_info < (3, 11), "a Codex config is read from Python 3.11 (tomllib, C27)")
    def test_the_entry_route_of_the_slash_command_reads_the_same_list(self):
        # Gate B of #211: /maisecrets sref status runs the entry command, which calls the sref command directly
        self.assertEqual(self.asked("codex", ("entry", "sref", "status")), [CODEX_URL])

    def test_a_client_that_a_hook_set_from_its_payload_stays(self):
        vault_refs.use_client("claude", from_payload=True)
        self.assertEqual(self.asked("codex"), [CLAUDE_URL], "a hook of Claude Code: its payload's client")

    @unittest.skipIf(sys.version_info < (3, 11), "a Codex config is read from Python 3.11 (tomllib, C27)")
    def test_sref_in_codex_asks_the_codex_server(self):
        self.assertEqual(self.asked("codex"), [CODEX_URL])

    def test_sref_elsewhere_asks_the_claude_code_server(self):
        vault_refs.use_client("codex")          # left by something before: the command sets its own client
        self.assertEqual(self.asked("claude"), [CLAUDE_URL])
        vault_refs.use_client("codex")
        self.assertEqual(self.asked(None), [CLAUDE_URL], "outside a client session: Claude Code's list, as before")


if __name__ == "__main__":
    unittest.main()
