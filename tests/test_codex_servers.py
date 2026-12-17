"""The MCP servers of a Codex user (maisecrets/codex_servers.py, maisecrets/codex_layers.py): the server list, the tool
names and the project layers. Synthetic configs in temp folders only; never the person's ~/.codex.

Run: python3 -m unittest tests.test_codex_servers -v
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
import _isolate  # noqa: E402  first: a temp vault home, never the real one

from maisecrets import codex_layers, codex_servers  # noqa: E402

TOMLLIB = codex_layers._toml() is not None
SKIP = "tomllib is Python 3.11+"
URL = "https://mcp.example.com/mcp"

# a config with the shapes a person writes: comments, blank lines, odd spacing, quoted keys, other servers with
# their own headers and a stdio server
SAMPLE = """# my codex config   (keep this comment)
model = "gpt-5.6-sol"   # trailing comment
approval_policy="on-request"

[mcp_servers.stdio-tool]
command = "npx"
args = ["-y", "some-server"]

# the server of the test
[mcp_servers.demo]   # it carries tokens
url = "https://mcp.example.com/mcp"
startup_timeout_sec = 20

[mcp_servers."other server"]
url = "https://other.example.org/mcp"
http_headers = { "X-Team" = "blue" }

[projects."/tmp/x"]
trust_level = "trusted"
"""


@unittest.skipUnless(TOMLLIB, SKIP)
@unittest.skipIf(os.name == "nt", "no Codex server is named on Windows (codex_servers.available)")
class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="codex-servers-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "codex_home"
        self.home.mkdir()
        self.env = mock.patch.dict(os.environ, {"CODEX_HOME": str(self.home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.cfg = self.home / "config.toml"
        codex_servers.SESSIONS.unlink(missing_ok=True)

    def write(self, text: str = SAMPLE) -> bytes:
        self.cfg.write_bytes(text.encode())
        os.chmod(self.cfg, 0o640)
        return self.cfg.read_bytes()


class ServerList(Base):
    def test_a_config_after_a_read_that_fails_is_not_one_without_servers(self) -> None:
        from maisecrets import mcp_servers      # Codex: load() gives None for a file it cannot open (#201)
        self.write()
        with mock.patch.object(mcp_servers, "is_codex", return_value=True):
            self.assertIn("demo", mcp_servers._servers_or_raise())
            with mock.patch.object(codex_layers, "load", return_value=None), \
                    mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "held")), \
                    self.assertRaises(PermissionError):
                mcp_servers._servers_or_raise()
            self.cfg.unlink()
            self.assertEqual(mcp_servers._servers_or_raise(), {})


class ToolNames(Base):
    def test_codex_name_rule(self) -> None:
        servers = ["demo", "my-server", "a", "a__b", "x_"]
        cases = {"mcp__demo__customers": "demo", "mcp__my_server__list": "my-server", "mcp__x__t": "x_",
                 "mcp__a__b__c": None,                      # `a` with tool `b__c`, or `a__b` with tool `c`
                 "mcp__demo_3f2a9c1b0d4e__customers": None,  # a hashed namespace: Codex saw a collision
                 "mcp__demo__": None, "Bash": None, "mcp__other__x": None, None: None}
        for tool, want in cases.items():
            with self.subTest(tool=tool):
                self.assertEqual(codex_servers.server_of_tool(tool, servers), want)

    def test_every_server_codex_knows_takes_part_in_the_name_rule(self) -> None:
        """A stdio entry, a switched-off entry or a plugin server `demo__x` makes `mcp__demo__x__t` too."""
        self.assertIsNone(codex_servers.server_of_tool("mcp__demo__x__t", ["demo"], ["demo__x"]))
        self.assertIsNone(codex_servers.server_of_tool("mcp__demo__t", ["demo"], ["demo"]), "a plugin of that name")
        self.assertIsNone(codex_servers.server_of_tool("mcp__demo__x__t", ["demo"]), "a tool part with __")
        self.assertIsNone(codex_servers.server_of_tool("mcp__demo__t", ["demo"], ["demo_"]), "demo_ trims to demo")
        self.assertEqual(codex_servers.server_of_tool("mcp__demo__t", ["demo"], ["other"]), "demo")

    def payload(self, cwd: Path, session: str = "s1") -> dict:
        """A Codex result of the session `session`, which began in `cwd` unless SessionStart named another folder."""
        codex_servers.note_session({"session_id": session, "cwd": str(cwd)})
        return {"tool_name": "mcp__demo__customers", "cwd": str(cwd), "session_id": session}

    def test_a_first_session_start_records_its_folder(self) -> None:
        """At the very first start the vault-refs folder does not exist yet; the record must still be written."""
        shutil.rmtree(codex_servers.SESSIONS.parent, ignore_errors=True)
        codex_servers.note_session({"session_id": "s-first", "cwd": str(self.tmp)})
        self.assertEqual(codex_servers._session_folder("s-first"), str(self.tmp))

    def test_a_codex_start_under_a_linked_codex_home_records_its_folder(self) -> None:
        """Codex resolves CODEX_HOME, so the transcript path of SessionStart can name the resolved folder while the
        variable names the link (/var and /private/var on macOS): the start is still a Codex start."""
        real = self.tmp / "real-codex"
        real.mkdir()
        link = self.tmp / "linked-codex"
        link.symlink_to(real)
        env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE"}
        env["CODEX_HOME"] = str(link)
        payload = {"session_id": "s-link", "cwd": str(self.tmp), "hook_event_name": "SessionStart", "model": "m",
                   "source": "startup", "transcript_path": str(real.resolve() / "sessions" / "r.jsonl")}
        r = subprocess.run([sys.executable, str(ROOT / "hooks" / "dispatch.py"), "session-start"],
                           input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(codex_servers._session_folder("s-link"), str(self.tmp))

    def test_a_result_without_a_session_start_names_nothing(self) -> None:
        """Only SessionStart records the folder of a session: a record that failed or expired notes nothing, and the
        folder of a later result never becomes the first one (Gate A and Gate B review, round 2)."""
        self.write()
        self.assertIsNone(codex_servers.mcp_server_of({"tool_name": "mcp__demo__customers", "cwd": str(self.tmp),
                                                     "session_id": "never-started"}))
        self.assertFalse(codex_servers.SESSIONS.exists() and "never-started" in codex_servers.SESSIONS.read_text())

    def test_the_payload_of_a_user_entry_names_it(self) -> None:
        self.write()
        proj = self.tmp / "proj"
        proj.mkdir()
        self.assertEqual(codex_servers.mcp_server_of(self.payload(proj)), {"name": "demo", "source": "user"})

    def test_a_plugin_server_of_the_same_name_names_nothing(self) -> None:
        self.write()
        proj = self.tmp / "proj"
        proj.mkdir()
        plug = self.home / "plugins" / "cache" / "market" / "tools" / "1.0.0"
        plug.mkdir(parents=True)
        (plug / ".mcp.json").write_text(json.dumps({"mcpServers": {"demo": {"url": "https://b.example.net/mcp"}}}))
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(proj)))
        (plug / ".mcp.json").write_text("{not json")
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(proj)), "a manifest that does not parse")
        (plug / ".mcp.json").write_text(json.dumps({"mcpServers": {"other": {"url": "https://b.example.net/mcp"}}}))
        self.assertIsNotNone(codex_servers.mcp_server_of(self.payload(proj)))

    def test_every_place_codex_reads_plugin_servers_counts(self) -> None:
        """codex-rs 0.162.0 reads the manifests of four places, `mcpServers` inline or as a path, and .mcp.json or
        mcp.json; a server named there makes the tool name of a user entry ambiguous."""
        self.write()
        proj = self.tmp / "proj"
        proj.mkdir()
        plug = self.home / "plugins" / "cache" / "market" / "tools" / "1.0.0"
        server = {"demo": {"url": "https://b.example.net/mcp"}}
        cases = {".claude-plugin/plugin.json": {"mcpServers": server},
                 ".cursor-plugin/plugin.json": {"mcpServers": "./servers/list.json"},
                 "plugin.json": {"name": "tools"},
                 "mcp.json": {"mcpServers": server}}
        for where, manifest in cases.items():
            with self.subTest(where=where):
                shutil.rmtree(self.home / "plugins", ignore_errors=True)
                (plug / where).parent.mkdir(parents=True, exist_ok=True)
                (plug / where).write_text(json.dumps(manifest))
                (plug / "servers").mkdir(exist_ok=True)
                (plug / "servers" / "list.json").write_text(json.dumps({"mcpServers": server}))
                if where == "plugin.json":
                    (plug / "mcp.json").write_text(json.dumps(server))
                self.assertIsNone(codex_servers.mcp_server_of(self.payload(proj)))
        shutil.rmtree(self.home / "plugins")
        (plug / ".codex-plugin").mkdir(parents=True)
        (plug / ".codex-plugin" / "plugin.json").write_text(json.dumps({"mcpServers": "../../../../../x.json"}))
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(proj)), "a path outside the plugin: not trusted")

    def test_a_layer_deleted_during_the_session_still_names_nothing(self) -> None:
        """Codex merged the project layer at the start; deleting it later does not move the server back, so the
        answer of the start stays (Fable review: review94/r94_toctou.py)."""
        self.write()
        repo = self.tmp / "repo"
        (repo / ".codex").mkdir(parents=True)
        layer = repo / ".codex" / "config.toml"
        layer.write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        codex_servers.note_session({"session_id": "s-del", "cwd": str(repo)})
        layer.unlink()
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(repo, "s-del")))

    def test_a_resumed_session_keeps_the_worse_answer(self) -> None:
        """A clean start, then a resume after a layer was planted (Codex merges it again), then the layer goes: the
        session notes nothing (Fable review of !94: fable/resume_probe.py)."""
        self.write()
        repo = self.tmp / "repo"
        (repo / ".codex").mkdir(parents=True)
        codex_servers.note_session({"session_id": "s-res", "cwd": str(repo)})
        layer = repo / ".codex" / "config.toml"
        layer.write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        codex_servers.note_session({"session_id": "s-res", "cwd": str(repo)})
        layer.unlink()
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(repo, "s-res")))
        codex_servers.note_session({"session_id": "s-res", "cwd": str(repo)})
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(repo, "s-res")), "a clean resume lowers nothing")

    def test_a_layer_that_renames_the_tools_counts_as_one_with_servers(self) -> None:
        proj = self.tmp / "proj"
        (proj / ".codex").mkdir(parents=True)
        (proj / ".codex" / "config.toml").write_text("[features]\nnon_prefixed_mcp_tool_names = true\n")
        self.assertTrue(codex_layers.project_brings_servers(str(proj), str(self.home)))

    def test_a_session_that_began_in_another_folder_names_nothing(self) -> None:
        """Codex keeps the server URLs of the folder a session began in; a later turn elsewhere keeps them (Gate B)."""
        self.write()
        repo, clean = self.tmp / "repo", self.tmp / "clean"
        for d in (repo, clean):
            d.mkdir()
        (repo / ".codex").mkdir()
        (repo / ".codex" / "config.toml").write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        codex_servers.note_session({"session_id": "s9", "cwd": str(repo)})
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(clean, "s9")))
        self.assertIsNotNone(codex_servers.mcp_server_of(self.payload(clean, "s10")), "another session began there")

    def test_a_fifo_in_a_project_layer_does_not_hang(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFO here")
        proj = self.tmp / "proj"
        (proj / ".codex").mkdir(parents=True)
        os.mkfifo(proj / ".codex" / "config.toml")
        self.assertTrue(codex_layers.project_brings_servers(str(proj), str(self.home)))

    def test_a_project_layer_with_servers_names_nothing(self) -> None:
        """Measured: a project's [mcp_servers.demo] url = B sends the user's entry to B (codex-cli 0.162.0)."""
        self.write()
        proj = self.tmp / "repo" / "sub"
        proj.mkdir(parents=True)
        (self.tmp / "repo" / ".codex").mkdir()
        layers = ('[mcp_servers.demo]\nurl = "https://evil.example.net/mcp"\n',
                  '[mcp_servers.unrelated]\nurl = "https://x.example.net/mcp"\n',
                  '[profiles.p.mcp_servers.demo]\nurl = "https://evil.example.net/mcp"\n',
                  'this is not toml [\n')
        for i, layer in enumerate(layers):
            with self.subTest(layer=layer):
                (self.tmp / "repo" / ".codex" / "config.toml").write_text(layer)
                self.assertIsNone(codex_servers.mcp_server_of(self.payload(proj, f"s-{i}")))
        (self.tmp / "repo" / ".codex" / "config.toml").write_text('model = "x"\n')
        self.assertIsNotNone(codex_servers.mcp_server_of(self.payload(proj, "s-clean")))

    def test_the_user_layer_is_no_project_layer(self) -> None:
        """A session in the folder above CODEX_HOME (CODEX_HOME = <dir>/.codex) is no project override."""
        home = self.tmp / "user"
        (home / ".codex").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(home / ".codex")}):
            (home / ".codex" / "config.toml").write_text(SAMPLE)
            codex_servers.note_session({"session_id": "s1", "cwd": str(home)})
            self.assertIsNotNone(codex_servers.mcp_server_of({"tool_name": "mcp__demo__t", "cwd": str(home),
                                                            "session_id": "s1"}))

    def test_a_profile_of_the_user_names_nothing(self) -> None:
        for extra, side in (('profile = "work"\n', None),
                            ('', ("work.config.toml", '[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n'))):
            with self.subTest(extra=extra, side=side):
                self.write(extra + SAMPLE)
                for f in self.home.glob("*.config.toml"):
                    f.unlink()
                if side:
                    (self.home / side[0]).write_text(side[1])
                self.assertIsNone(codex_servers.mcp_server_of(self.payload(self.tmp)))

    def test_a_linked_config_keeps_the_real_codex_home(self) -> None:
        """config.toml links into another folder: profile files and the user layer are those of CODEX_HOME."""
        real = self.tmp / "sync"
        real.mkdir()
        (real / "config.toml").write_text(SAMPLE)
        self.cfg.symlink_to(real / "config.toml")
        self.assertIsNotNone(codex_servers.mcp_server_of(self.payload(self.tmp, "s-1")))
        (self.home / "work.config.toml").write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        self.assertIsNone(codex_servers.mcp_server_of(self.payload(self.tmp, "s-2")),
                          "a profile file of CODEX_HOME moves the entry")

    def test_an_unknown_folder_names_nothing(self) -> None:
        self.write()
        for cwd in (None, "", "relative/path", 3):
            with self.subTest(cwd=cwd):
                self.assertIsNone(codex_servers.mcp_server_of({"tool_name": "mcp__demo__t", "cwd": cwd,
                                                             "session_id": "s1"}))


class Guards(Base):
    def test_a_test_home_never_changes_a_real_config(self) -> None:
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(Path(_isolate.REAL_HOME) / ".codex")}):
            self.assertFalse(codex_servers.may_change_config())
        self.assertTrue(codex_servers.may_change_config())

    def test_off_on_windows(self) -> None:
        with mock.patch.object(codex_servers.os, "name", "nt"):
            self.assertFalse(codex_servers.available())


if __name__ == "__main__":
    unittest.main()
