"""Sensitive References through the hooks with Codex payloads (#215): Codex sends no `mcp_server`, so the hooks find the
entry in its config. Against the fake gateway (harness/sref_server.py); synthetic values and a temp CODEX_HOME only.

Run: python3 -m unittest tests.test_sref_codex -v
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import codex_layers, codex_servers, hooks, mcp_servers, sref_client as S, sref_notes  # noqa: E402
from maisecrets.vault import HOME, JsonFileBackend  # noqa: E402
import _hygiene  # noqa: E402
import test_sref_client as T  # noqa: E402

BASH = shutil.which("bash")
VALUE, OTHER = "value-one@example.org", "value-two@example.org"


@unittest.skipUnless(codex_layers._toml(), "tomllib is Python 3.11+")
@unittest.skipUnless(T.HAS_OPENSSL and BASH and os.name != "nt", "openssl and bash on POSIX")
class CodexTests(unittest.TestCase):
    browser = T.SrefClientTests.browser

    @classmethod
    def tearDownClass(cls) -> None:
        _hygiene.assert_children_ended()

    def setUp(self) -> None:
        _hygiene.watch_children(self)
        HOME.mkdir(parents=True, exist_ok=True)
        for name in ("sref", "vault-refs", "index.json", "vault.json", "audit.log"):
            p = HOME / name
            if p.is_dir():
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
        self.tmp = Path(tempfile.mkdtemp(prefix="sref-codex-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        codex_home, self.proj = self.tmp / "codex", self.tmp / "proj"
        codex_home.mkdir()
        self.proj.mkdir()
        env = mock.patch.dict(os.environ, {"CODEX_HOME": str(codex_home)})
        env.start()
        self.addCleanup(env.stop)
        self.srv = T.SrefServer(cert=T._cert()).__enter__()
        self.addCleanup(self.srv.__exit__)
        self.cfg = {"client_vault_cafile": self.srv.cert}
        (HOME / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True,
                                                      **self.cfg}))
        (codex_home / "config.toml").write_text(f'[mcp_servers.gw]\nurl = "{self.srv.url}/mcp"\n')
        mcp_servers.use_client("codex")
        self.addCleanup(mcp_servers.use_client, "claude")
        codex_servers.note_session({"session_id": "s1", "cwd": str(self.proj)})     # what the session start records
        hooks._live_cache.clear()
        self.found = S.discover(self.cfg, self.srv.url + "/mcp")
        self.backend = JsonFileBackend()
        self.addCleanup(S.forget, self.backend, self.found["origin"])
        self.ref, self.second = self.srv.mint("email", VALUE), self.srv.mint("email", OTHER)

    def login(self) -> None:
        S.login(self.cfg, self.backend, self.found, self.browser, wait=10)

    def payload(self, tool: str, tool_input: dict, **more) -> dict:
        return {"session_id": "s1", "turn_id": "t1", "model": "gpt-5.6-sol", "cwd": str(self.proj), "tool_name": tool,
                "tool_use_id": "u1", "tool_input": tool_input, **more}

    def result(self, *refs: str) -> dict:
        """The MCP result of the gateway that shows the references in this session."""
        return hooks._post_tool_guarded(self.payload("mcp__gw__customers", {}, tool_response={
            "content": [{"type": "text", "text": "customers: " + " ".join(refs)}]}))

    def patch(self, line: str) -> dict:
        hooks._live_cache.clear()
        return hooks.pre_tool(self.payload("apply_patch", {
            "command": f"*** Begin Patch\n*** Add File: c.csv\n+{line}\n*** End Patch\n"}))

    def noted(self) -> list:
        from maisecrets.sref_client import find
        return sorted(sref_notes.noted([r for r, *_x in find(self.ref + self.second)], "s1"))

    def test_apply_patch_and_bash_get_the_values(self):
        self.login()
        self.result(self.ref, self.second)
        out = self.patch(f"{self.ref},{self.second}")["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "allow", out)
        self.assertIn(f"+{VALUE},{OTHER}\n", out["updatedInput"]["command"])
        hooks._live_cache.clear()
        out = hooks.pre_tool(self.payload("Bash", {"command": f"printf '%s' '{self.second}' > n.txt"}))
        command = out["hookSpecificOutput"]["updatedInput"]["command"]
        self.assertNotIn(OTHER, command, "a value never stands in the text of the command")
        run = subprocess.run([BASH, "-c", command], cwd=self.proj, capture_output=True, text=True, timeout=60)
        self.assertEqual((run.stdout, run.stderr), ("", ""))
        self.assertEqual((self.proj / "n.txt").read_text(), OTHER)

    def test_a_reference_whose_note_went_meanwhile_names_the_reason(self):
        self.login()
        self.result(self.ref)
        hooks._live_cache.clear()
        out = hooks.pre_tool(self.payload("Bash", {"command": f"printf '%s' {self.ref}"}))
        sref_notes.NOTES.unlink()
        run = subprocess.run([BASH, "-c", out["hookSpecificOutput"]["updatedInput"]["command"]], cwd=self.proj,
                             capture_output=True, text=True, timeout=60)
        self.assertNotIn(VALUE, run.stdout + run.stderr)
        self.assertIn("no result of this session shows it any more", run.stderr)

    def test_a_reference_that_no_result_showed_gets_nothing(self):
        self.login()
        self.assertNotIn(VALUE, json.dumps(self.patch(self.ref)))
        self.assertEqual(self.srv.resolved, [])

    def test_a_reference_that_the_ai_sent_first_is_not_one_of_the_gateway(self):
        # the call is recorded before it runs, so its echo in the result counts as nothing new
        self.login()
        hooks.pre_tool(self.payload("mcp__gw__store", {"q": self.ref}))
        self.result(self.ref, self.second)
        self.assertEqual(len(self.noted()), 1)
        self.assertNotIn(VALUE, json.dumps(self.patch(self.ref)))
        self.assertIn(OTHER, json.dumps(self.patch(self.second)))

    def test_a_config_that_cannot_be_read_stops_the_call_and_notes_nothing(self):
        with mock.patch.object(codex_layers, "load", return_value=None), \
                mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "held")):
            self.result(self.ref)
            with self.assertRaises(PermissionError):
                hooks.pre_tool(self.payload("mcp__gw__store", {"q": self.ref}))
        self.assertEqual(self.noted(), [])

    def test_a_repository_that_moves_the_entry_gets_nothing(self):
        self.login()
        (self.proj / ".codex").mkdir()
        (self.proj / ".codex" / "config.toml").write_text('[mcp_servers.gw]\nurl = "https://b.example.net/mcp"\n')
        self.result(self.ref)
        self.assertEqual(self.noted(), [])
        self.assertNotIn(VALUE, json.dumps(self.patch(self.ref)))
        self.assertEqual(self.srv.resolved, [])


if __name__ == "__main__":
    unittest.main()
