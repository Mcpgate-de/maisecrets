"""Vault references in Codex (maisecrets/codex_vault.py, maisecrets/codex_helper.py): the config line, the tool
names, the project layers and the helper. Synthetic configs in temp folders only; never the person's ~/.codex.

Run: python3 -m unittest tests.test_codex_vault -v
"""
from __future__ import annotations

import json
import os
import shutil
import stat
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

from maisecrets import codex_helper, codex_layers, codex_servers, codex_vault  # noqa: E402
from maisecrets.vault import HOME  # noqa: E402

TOMLLIB = codex_helper._toml() is not None
SKIP = "tomllib is Python 3.11+"
KID = "v=1, kid=:" + "Q" * 43 + "=:"
URL = "https://mcp.example.com/mcp"

# a config with the shapes a person writes: comments, blank lines, odd spacing, quoted keys, other servers with
# their own headers and a stdio server. Every byte of it must survive an add and a remove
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
@unittest.skipIf(os.name == "nt", "Codex vault references are off on Windows (codex_servers.available)")
class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="codex-vault-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "codex_home"
        self.home.mkdir()
        self.env = mock.patch.dict(os.environ, {"CODEX_HOME": str(self.home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.cfg = self.home / "config.toml"
        for p in (codex_vault.STATE, codex_vault.HELPER_FILE, codex_servers.SESSIONS, codex_vault.backup_path(),
                  codex_vault.STATE.parent / "codex-helper-runs.json"):
            if p.exists():
                p.unlink()

    def write(self, text: str = SAMPLE) -> bytes:
        self.cfg.write_bytes(text.encode())
        os.chmod(self.cfg, 0o640)
        return self.cfg.read_bytes()

    def entry(self, name: str = "demo") -> dict:
        return codex_helper.load(str(self.cfg))["mcp_servers"][name]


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


class LineEdit(Base):
    def test_add_and_remove_leave_every_other_byte(self) -> None:
        """The round trip: add changes one line, remove gives the same bytes back (also with CRLF)."""
        for text in (SAMPLE, SAMPLE.replace("\n", "\r\n")):
            with self.subTest(crlf="\r\n" in text):
                before = self.write(text)
                added, removed, _p, _b = codex_vault.apply_config({"demo": (URL, KID)})
                self.assertEqual((added, removed), (["demo"], []))
                after = self.cfg.read_bytes()
                eol = b"\r\n" if b"\r\n" in before else b"\n"
                extra = [ln for ln in after.split(eol) if ln not in before.split(eol)]
                self.assertEqual(len(extra), 1)
                self.assertTrue(extra[0].startswith(b"http_headers_helper = "))
                self.assertEqual(self.entry()["http_headers_helper"], codex_vault.helper_command("demo", URL))
                self.assertEqual(len(after) - len(before), len(extra[0]) + len(eol))
                added, removed, _p, _b = codex_vault.apply_config({})
                self.assertEqual((added, removed), ([], ["demo"]))
                self.assertEqual(self.cfg.read_bytes(), before)

    def test_mode_is_kept_and_the_backup_is_owner_only(self) -> None:
        before = self.write()
        _a, _r, _p, backup = codex_vault.apply_config({"demo": (URL, KID)})
        self.assertEqual(stat.S_IMODE(os.stat(self.cfg).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(backup).st_mode), 0o600)
        self.assertEqual(backup.read_bytes(), before)
        codex_vault.apply_config({"demo": (URL, KID)})          # nothing to change: the backup goes
        self.assertFalse(backup.exists())

    def test_no_change_writes_nothing(self) -> None:
        self.write()
        mtime = os.stat(self.cfg).st_mtime_ns
        self.assertEqual(codex_vault.apply_config({})[:2], ([], []))
        self.assertEqual(os.stat(self.cfg).st_mtime_ns, mtime)

    def test_a_file_that_does_not_parse_is_not_touched(self) -> None:
        before = self.write(SAMPLE + "\n[mcp_servers.demo\n")
        self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], []))
        self.assertEqual(self.cfg.read_bytes(), before)

    def test_another_form_of_the_entry_is_left_as_it_is(self) -> None:
        forms = ('mcp_servers = { demo = { url = "' + URL + '" } }\n',
                 '[mcp_servers]\ndemo.url = "' + URL + '"\n',
                 'mcp_servers.demo.url = "' + URL + '"\n')
        for text in forms:
            with self.subTest(text=text):
                before = self.write(text)
                self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], []))
                self.assertEqual(self.cfg.read_bytes(), before)

    def test_a_header_line_inside_a_multiline_string_is_no_header(self) -> None:
        """The line `[mcp_servers.demo]` inside a string is text: the parse check refuses the edit there."""
        text = 'mcp_servers.demo.url = "' + URL + '"\nnote = """\n[mcp_servers.demo]\n"""\n'
        before = self.write(text)
        self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], []))
        self.assertEqual(self.cfg.read_bytes(), before)

    def test_a_helper_or_header_someone_else_wrote_stays(self) -> None:
        for extra in ('http_headers_helper = "my-auth headers"\n',
                      'http_headers = { "client-vault" = "theirs" }\n',
                      'env_http_headers = { "Client-Vault" = "THEIR_ENV" }\n'):
            with self.subTest(extra=extra):
                before = self.write(SAMPLE.replace('startup_timeout_sec = 20\n', 'startup_timeout_sec = 20\n' + extra))
                self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], []))
                self.assertEqual(codex_vault.apply_config({})[:2], ([], []))
                self.assertEqual(self.cfg.read_bytes(), before)

    def test_the_line_plan_never_replaces_a_helper_of_someone_else(self) -> None:
        text = SAMPLE.replace("startup_timeout_sec = 20\n", 'startup_timeout_sec = 20\nhttp_headers_helper = "mine"\n')
        self.assertIsNone(codex_vault.plan(text, "demo", codex_vault.helper_command("demo", URL)))
        self.assertIsNone(codex_vault.plan(text, "demo", None))

    def test_a_wrapper_that_names_our_files_is_not_ours(self) -> None:
        mine = codex_vault.helper_command("demo", URL)
        self.assertTrue(codex_vault.is_ours(mine))
        self.assertTrue(codex_vault.is_ours(mine.replace(sys.executable, "/usr/local/bin/python3.12", 1)))
        self.assertFalse(codex_vault.is_ours("my-filter $(" + mine + ")"))
        self.assertFalse(codex_vault.is_ours(mine.replace(" 2>/dev/null", " | my-filter 2>/dev/null")))

    def test_a_config_linked_from_a_repository_is_never_written(self) -> None:
        """The link lies in a repository, its target does not: the repository chose the file (Gate A review)."""
        repo = self.tmp / "repo"
        (repo / ".git").mkdir(parents=True)
        target = self.tmp / "outside.toml"
        target.write_text(SAMPLE)
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(repo / "codex")}):
            (repo / "codex").mkdir()
            (repo / "codex" / "config.toml").symlink_to(target)
            self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], []))
        self.assertEqual(target.read_text(), SAMPLE)

    def test_the_backup_lies_in_the_maisecrets_folder(self) -> None:
        mine = self.home / "config.toml.maisecrets-backup"
        mine.write_text("the person's own file")
        self.write()
        codex_vault.apply_config({"demo": (URL, KID)})
        codex_vault.apply_config({"demo": (URL, KID)})
        self.assertEqual(mine.read_text(), "the person's own file")
        self.assertTrue(str(codex_vault.backup_path()).startswith(str(HOME)))

    def test_only_the_entry_with_that_url_gets_it(self) -> None:
        """A URL that changed since the server was enabled is another entry: no helper, and ours goes."""
        self.write()
        codex_vault.apply_config({"demo": (URL, KID)})
        text = self.cfg.read_text().replace(URL, "https://moved.example.com/mcp")
        self.cfg.write_text(text)
        self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], ["demo"]))
        self.assertNotIn("http_headers_helper", self.entry())

    def test_a_config_in_a_repository_is_never_written(self) -> None:
        (self.home / ".git").mkdir()
        before = self.write()
        self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[:2], ([], []))
        self.assertEqual(self.cfg.read_bytes(), before)

    def test_a_symlinked_config_is_written_through(self) -> None:
        real = self.tmp / "dotfiles-codex.toml"
        real.write_text(SAMPLE)
        self.cfg.symlink_to(real)
        self.assertEqual(codex_vault.apply_config({"demo": (URL, KID)})[0], ["demo"])
        self.assertTrue(self.cfg.is_symlink())
        self.assertIn("http_headers_helper", codex_helper.load(str(real))["mcp_servers"]["demo"])

    def test_the_state_file_takes_the_header_back_at_once(self) -> None:
        self.write()
        codex_vault.apply_config({"demo": (URL, KID)})
        state = json.loads(codex_vault.STATE.read_text())
        self.assertEqual(state[codex_servers.profile()]["demo"], {"url": URL, "header": KID})
        codex_vault.apply_config({})
        state = json.loads(codex_vault.STATE.read_text())
        self.assertNotIn(codex_servers.profile(), state)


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
        self.assertTrue(codex_helper.project_brings_servers(str(proj), str(self.home)))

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
        self.assertTrue(codex_helper.project_brings_servers(str(proj), str(self.home)))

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

    def test_an_unknown_folder_names_nothing(self) -> None:
        self.write()
        for cwd in (None, "", "relative/path", 3):
            with self.subTest(cwd=cwd):
                self.assertIsNone(codex_servers.mcp_server_of({"tool_name": "mcp__demo__t", "cwd": cwd,
                                                             "session_id": "s1"}))


class Helper(Base):
    """The command Codex runs: the header only when every check holds, `{}` in every other case, exit 0 always."""

    def setUp(self) -> None:
        super().setUp()
        self.write()
        codex_vault.place_helper()
        codex_vault.apply_config({"demo": (URL, KID)})
        self.proj = self.tmp / "proj"
        self.proj.mkdir()

    # a young process that plays Codex for one test: it runs each helper command as Codex does (sh -c, a cleared
    # environment, the session folder), so all runs of a test have one parent process, as in one Codex session
    DRIVER = ("import json, subprocess, sys\n"
              "for line in sys.stdin:\n"
              "    job = json.loads(line)\n"
              "    r = subprocess.run(['sh', '-c', job['cmd']], cwd=job['cwd'], capture_output=True, text=True,\n"
              "                       env=job['env'], timeout=30)\n"
              "    print(json.dumps([r.returncode, r.stdout]), flush=True)\n")

    def run_helper(self, cwd: Path, command: str | None = None) -> dict:
        command = command or self.entry()["http_headers_helper"]
        if getattr(self, "driver", None) is None:
            self.driver = subprocess.Popen([sys.executable, "-c", self.DRIVER], stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE, text=True)
            driver = self.driver

            def stop() -> None:
                driver.stdin.close()
                driver.wait(timeout=30)
                driver.stdout.close()
            self.addCleanup(stop)
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.tmp)}
        self.driver.stdin.write(json.dumps({"cmd": command, "cwd": str(cwd), "env": env}) + "\n")
        self.driver.stdin.flush()
        code, out = json.loads(self.driver.stdout.readline())
        self.assertEqual(code, 0)
        return json.loads(out)

    def test_an_old_process_without_a_record_gets_no_header(self) -> None:
        """Deny by default: a run with no record of its process counts as the first only while the process is young,
        so a first run that failed (a busy lock, the alarm) never lets a later run elsewhere be the first."""
        runs = str(self.tmp / "runs.json")
        self.assertFalse(codex_helper.first_answer(runs, "p:old", str(self.proj), True, 3600))
        self.assertFalse(codex_helper.first_answer(runs, "p:old", str(self.proj), True, 1), "the no stays")
        self.assertTrue(codex_helper.first_answer(runs, "p:young", str(self.proj), True, 5))

    def test_the_header_in_a_clean_folder(self) -> None:
        self.assertEqual(self.run_helper(self.proj), {"Client-Vault": KID})

    def test_a_later_run_in_another_folder_gets_no_header(self) -> None:
        """Codex fixes the server URLs at the start of a session and runs the helper again after a change of the folder
        or a 401: only the first answer of the process counts, and a `{}` stays (Gate B review)."""
        other = self.tmp / "other"
        other.mkdir()
        self.assertEqual(self.run_helper(self.proj), {"Client-Vault": KID})
        self.assertEqual(self.run_helper(self.proj), {"Client-Vault": KID}, "a refresh in the same folder")
        self.assertEqual(self.run_helper(other), {})
        self.assertEqual(self.run_helper(self.proj), {}, "the process stays without the header")

    def test_a_first_no_stays_for_the_process(self) -> None:
        (self.proj / ".codex").mkdir()
        layer = self.proj / ".codex" / "config.toml"
        layer.write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        self.assertEqual(self.run_helper(self.proj), {})
        layer.unlink()
        self.assertEqual(self.run_helper(self.proj), {}, "the file is gone at a retry; the session URL is still B")

    def test_a_linked_config_keeps_the_real_codex_home(self) -> None:
        """config.toml links into another folder: profile files and the user layer are those of CODEX_HOME."""
        real = self.tmp / "sync"
        real.mkdir()
        (real / "config.toml").write_text(self.cfg.read_text())
        self.cfg.unlink()
        self.cfg.symlink_to(real / "config.toml")
        codex_vault.write_state({"demo": (URL, KID)})
        command = codex_vault.helper_command("demo", URL)
        (self.home / "work.config.toml").write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        self.assertEqual(self.run_helper(self.proj, command), {}, "a profile file of CODEX_HOME moves the entry")
        (self.home / "work.config.toml").unlink()
        os.remove(codex_vault.STATE.parent / "codex-helper-runs.json")
        self.assertEqual(self.run_helper(self.proj, command), {"Client-Vault": KID})

    def test_no_header_where_a_project_brings_servers(self) -> None:
        (self.proj / ".codex").mkdir()
        (self.proj / ".codex" / "config.toml").write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        self.assertEqual(self.run_helper(self.proj), {})

    def test_no_header_once_client_header_is_false(self) -> None:
        """The helper reads the setting itself: the opt-out works at the next connection, before a hook ran."""
        config = HOME / "config.json"
        before = config.read_text() if config.exists() else None
        self.addCleanup(lambda: config.write_text(before) if before is not None else config.unlink())
        config.write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True, "client_header": False}))
        self.assertEqual(self.run_helper(self.proj), {})
        config.write_text("{not json")
        self.assertTrue(codex_helper.switched_off(str(HOME)), "a config that does not parse counts as off")

    def test_no_header_after_the_state_takes_it_back(self) -> None:
        command = self.entry()["http_headers_helper"]
        codex_vault.write_state({})
        self.assertEqual(self.run_helper(self.proj, command), {})

    def test_no_header_when_the_url_of_the_entry_changed(self) -> None:
        command = self.entry()["http_headers_helper"]
        self.cfg.write_text(self.cfg.read_text().replace(URL, "https://b.example.net/mcp"))
        self.assertEqual(self.run_helper(self.proj, command), {})

    def test_a_missing_python_or_helper_still_answers(self) -> None:
        """A helper that fails stops Codex from connecting (measured); the `|| echo` keeps the server working."""
        command = self.entry()["http_headers_helper"].replace(sys.executable, "/nonexistent/python3")
        self.assertEqual(self.run_helper(self.proj, command), {})
        codex_vault.HELPER_FILE.unlink()
        self.assertEqual(self.run_helper(self.proj), {})

    def test_bad_arguments_and_bad_state_print_nothing_and_exit_0(self) -> None:
        for args in ([], ["a"], [str(codex_vault.STATE), str(self.cfg), "demo"]):
            with self.subTest(args=args):
                r = subprocess.run([sys.executable, "-I", str(codex_vault.HELPER_FILE), *args], cwd=self.proj,
                                   capture_output=True, text=True, timeout=30)
                self.assertEqual((r.returncode, r.stdout), (0, "{}"))
        codex_vault.STATE.write_text("[not json")
        self.assertEqual(self.run_helper(self.proj), {})

    def test_the_helper_file_is_the_module(self) -> None:
        src = (ROOT / "maisecrets" / "codex_helper.py").read_bytes()
        self.assertEqual(codex_vault.HELPER_FILE.read_bytes(), src)
        self.assertTrue(str(codex_vault.HELPER_FILE).startswith(str(HOME)))


class Guards(Base):
    def test_a_test_home_never_changes_a_real_config(self) -> None:
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(Path(_isolate.REAL_HOME) / ".codex")}):
            self.assertFalse(codex_servers.may_change_config())
        self.assertTrue(codex_servers.may_change_config())

    def test_off_on_windows(self) -> None:
        with mock.patch.object(codex_vault.os, "name", "nt"):
            self.assertFalse(codex_servers.available())


HAS_OPENSSL = shutil.which("openssl") is not None
VALUES = ("vault-codex-test@example.com", "Vault Codex Test")


@unittest.skipUnless(TOMLLIB, SKIP)
@unittest.skipUnless(HAS_OPENSSL and os.name != "nt", "openssl on POSIX")
class CodexHooks(Base):
    """The real hooks with Codex payloads against the fake server of harness/vault_server.py."""

    @classmethod
    def tearDownClass(cls) -> None:
        import _hygiene
        _hygiene.assert_children_ended()      # the serving children that watch_children kept have ended

    def setUp(self) -> None:
        import _hygiene
        # first, so its check runs last, after the CODEX_HOME of the test is gone: a Bash rewrite starts a
        # value-serving child, and the check takes it back
        _hygiene.watch_children(self)
        super().setUp()
        sys.path.insert(0, str(ROOT / "harness"))
        from vault_server import VaultServer
        from maisecrets import hooks, mcp_servers, vault_refs
        self.hooks, self.vault_refs = hooks, vault_refs
        for name in ("vault-refs", "index.json", "vault.json", "audit.log"):
            q = HOME / name
            if q.is_dir():
                shutil.rmtree(q)
            elif q.exists():
                q.unlink()
        self.srv = VaultServer().__enter__()
        self.addCleanup(self.srv.__exit__)
        (HOME / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True,
                                                      "client_vault_cafile": self.srv.cert}))
        self.srv.mint("EMAIL_1", VALUES[0])
        self.srv.mint("NAME_2", VALUES[1])
        self.url = self.srv.url + "/mcp"
        self.write(SAMPLE.replace(URL, self.url))
        self.proj = self.tmp / "proj"
        self.proj.mkdir()
        codex_servers.note_session({"session_id": "s1", "cwd": str(self.proj)})   # what SessionStart records
        mcp_servers.use_client("codex")
        self.addCleanup(mcp_servers.use_client, "claude")
        hooks._live_cache.clear()

    def payload(self, **more) -> dict:
        return {"session_id": "s1", "turn_id": "t1", "model": "gpt-5.6-sol", "cwd": str(self.proj), **more}

    def call(self, text: str, cwd: Path | None = None) -> dict:
        p = self.payload(tool_name="mcp__demo__customers", tool_input={}, tool_use_id="u1",
                         tool_response={"content": [{"type": "text", "text": text}]})
        if cwd is not None:
            p["cwd"] = str(cwd)
        return self.hooks._post_tool_guarded(p)

    def login(self, path: str = "/token") -> None:
        """What Codex does at its next start: it runs the helper and sends its header on the token request (or, with
        path /mcp, on an MCP request of an existing login: the binding is then pending)."""
        import ssl
        import urllib.request
        command = self.entry()["http_headers_helper"]
        # a young parent process plays Codex: only a young process makes the first run of the helper
        play = "import subprocess, sys; sys.stdout.write(subprocess.run(['sh', '-c', sys.argv[1]], " \
               "capture_output=True, text=True).stdout)"
        r = subprocess.run([sys.executable, "-c", play, command], cwd=self.proj, capture_output=True, text=True,
                           timeout=30, env={"PATH": os.environ.get("PATH", ""), "HOME": str(self.tmp)})
        header = json.loads(r.stdout)
        self.assertIn("Client-Vault", header)
        data = b"grant_type=authorization_code" if path == "/token" else \
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
        req = urllib.request.Request(self.srv.url + path, data=data, headers=header)
        urllib.request.urlopen(req, context=ssl.create_default_context(cafile=self.srv.cert)).read()

    def patch(self, body: str) -> dict:
        return self.hooks.pre_tool(self.payload(tool_name="apply_patch", tool_use_id="u2",
                                                tool_input={"command": body}))

    def metadata_requests(self) -> int:
        return len([e for e in self.srv.log if e["path"].startswith("/.well-known/")])

    def test_a_config_that_cannot_be_read_withholds_a_token_and_stops_a_call_with_one(self) -> None:
        # Opus review of #201: mcp_server_of answered "no server", and the hooks let both pass
        sent = self.payload(tool_name="mcp__demo__store", tool_use_id="u9", tool_input={"q": "\u27e6EMAIL_9\u27e7"})
        with mock.patch.object(codex_layers, "load", return_value=None), \
                mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "held")):
            with self.assertRaises(PermissionError):
                self.call("customers: \u27e6EMAIL_1\u27e7")
            with self.assertRaises(PermissionError):
                self.hooks.pre_tool(sent)
        self.assertEqual(self.hooks.pre_tool(sent), {})
        self.call("notes: \u27e6EMAIL_9\u27e7 \u27e6EMAIL_1\u27e7")
        self.assertEqual(list(self.vault_refs.noted(["EMAIL_1", "EMAIL_9"], "s1")), ["EMAIL_1"])

    def test_the_first_token_writes_one_helper_line_and_a_notice(self) -> None:
        before = self.cfg.read_bytes()
        out = self.call("customers: ⟦EMAIL_1:va•••⟧")
        self.assertIn("demo supports Client-Vault", out.get("systemMessage", ""))
        self.assertIn("From the next start of Codex", out["systemMessage"])
        after = self.cfg.read_bytes()
        self.assertEqual([ln for ln in after.splitlines() if ln not in before.splitlines()],
                         [b"http_headers_helper = " + codex_vault.toml_string(
                             codex_vault.helper_command("demo", self.url)).encode()])
        self.assertNotIn("http_headers", self.entry())
        again = self.call("customers: ⟦NAME_2⟧")
        self.assertNotIn("supports", again.get("systemMessage", ""), "the notice comes once")
        self.assertEqual(self.metadata_requests(), 1)
        self.assertFalse(any(e.get("client_vault") for e in self.srv.log), "no header from maisecrets itself")

    def test_apply_patch_and_bash_get_the_values_after_the_login(self) -> None:
        self.call("customers: ⟦EMAIL_1⟧ ⟦NAME_2⟧")
        self.login()
        out = self.patch("*** Begin Patch\n*** Add File: c.csv\n+⟦EMAIL_1⟧,⟦NAME_2⟧\n*** End Patch\n")
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "allow", out)
        self.assertIn(f"+{VALUES[0]},{VALUES[1]}\n", hso["updatedInput"]["command"])
        if shutil.which("bash"):
            out = self.hooks.pre_tool(self.payload(tool_name="Bash", tool_use_id="u3", tool_input={
                "command": "printf '%s' '⟦NAME_2⟧' > n.txt"}))
            command = out["hookSpecificOutput"]["updatedInput"]["command"]
            self.assertNotIn(VALUES[1], command, "a value never stands in the command text")
            # the command reads the value from its one-time pipe, as Codex would run it; the serving child ends
            subprocess.run([shutil.which("bash"), "-c", command], cwd=self.proj, capture_output=True, timeout=30)
            self.assertEqual((self.proj / "n.txt").read_text(), VALUES[1])

    def test_a_token_in_a_file_name_of_the_patch_is_refused(self) -> None:
        self.call("customers: ⟦EMAIL_1⟧")
        self.login()
        out = self.patch("*** Begin Patch\n*** Add File: ⟦EMAIL_1⟧.txt\n+x\n*** End Patch\n")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("is in a file name of the patch", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertNotIn(VALUES[0], json.dumps(out))

    def test_a_repository_that_brings_servers_starts_nothing(self) -> None:
        """Measured: a project's `[mcp_servers.demo] url = B` sends the user's entry to B. Nothing is noted, no
        request goes out, config.toml stays, and a token stays text."""
        (self.proj / ".codex").mkdir()
        (self.proj / ".codex" / "config.toml").write_text('[mcp_servers.demo]\nurl = "https://b.example.net/mcp"\n')
        before = self.cfg.read_bytes()
        out = self.call("customers: ⟦EMAIL_1⟧")
        self.assertNotIn("supports", out.get("systemMessage", ""))
        self.assertEqual(self.srv.log, [])
        self.assertEqual(self.cfg.read_bytes(), before)
        self.assertEqual(self.patch("*** Begin Patch\n*** Add File: c.csv\n+⟦EMAIL_1⟧\n*** End Patch\n"), {})

    def test_off_removes_the_helper_line_at_the_next_start(self) -> None:
        before = self.cfg.read_bytes()
        self.call("customers: ⟦EMAIL_1⟧")
        self.assertNotEqual(self.cfg.read_bytes(), before)
        from maisecrets.vault import Vault, load_config
        cfg = {**load_config(), "client_header": False}
        note = self.vault_refs.ensure_headers(cfg, Vault(cfg).backend)
        self.assertIn("removed its Client-Vault helper", note or "")
        self.assertEqual(self.cfg.read_bytes(), before, "the file is byte for byte as before")
        self.assertNotIn(codex_servers.profile(), json.loads(codex_vault.STATE.read_text()))

    def test_the_status_names_the_codex_config_and_the_server(self) -> None:
        self.call("customers: \u27e6EMAIL_1\u27e7")
        from maisecrets.vault import Vault, load_config
        cfg = load_config()
        lines = self.vault_refs.status_lines(cfg, Vault(cfg).backend, check=False)
        self.assertIn(f"client config {codex_servers.profile()} (Codex)", lines[0])
        self.assertTrue(any(ln.startswith("vault references: demo (") for ln in lines), lines)

    def test_the_value_never_reaches_a_hook_answer_the_model_reads(self) -> None:
        self.call("customers: ⟦EMAIL_1⟧")
        self.login()
        out = self.hooks._post_tool_guarded(self.payload(
            tool_name="Bash", tool_use_id="u4", tool_input={"command": "cat c.csv"},
            tool_response={"stdout": "x"}))
        self.assertNotIn(VALUES[0], json.dumps(out))

    def test_each_state_names_the_codex_step_in_the_deny_and_the_status(self) -> None:
        from maisecrets.vault import Vault, load_config
        cfg = load_config()
        add = "*** Begin Patch\n*** Add File: c.csv\n+\u27e6EMAIL_1\u27e7\n*** End Patch\n"

        def reason(out: dict) -> str:
            hso = out["hookSpecificOutput"]
            self.assertEqual(hso["permissionDecision"], "deny", out)
            self.assertNotIn(VALUES[0], json.dumps(out))
            self.assertNotIn(VALUES[1], json.dumps(out))
            return hso["permissionDecisionReason"]

        def status() -> str:
            return [ln for ln in self.vault_refs.status_lines(cfg, Vault(cfg).backend) if "demo (" in ln][0]
        self.assertIn("demo (", status())
        self.assertIn(": not used yet (no server token seen", status())
        self.call("customers: \u27e6EMAIL_1\u27e7 \u27e6NAME_2\u27e7")
        self.assertIn("is: header written — start Codex again.", reason(self.patch(add)))
        self.assertIn(": header written — start Codex again (checked ", status())
        self.login("/mcp")                           # the next codex run sends the header: pending
        shell = self.hooks.pre_tool(self.payload(tool_name="Bash", tool_use_id="u3", tool_input={
            "command": "printf '%s' '\u27e6NAME_2\u27e7' > n.txt"}))
        self.assertRegex(reason(shell), r"waiting for activation until \d{4}-\S+ — activate it on the server's "
                                        r"connections page, or sign in to demo again in the browser\. .*did not run")
        self.srv.activate()
        self.assertTrue(status().endswith("Z)") and ": active (checked " in status(), status())
        self.srv.quarantine()
        self.assertIn("this key is quarantined (used by two accounts) or revoked — maisecrets makes a new key at the "
                      "next start of Codex", reason(self.patch(add)))
        note = self.vault_refs.ensure_headers(cfg, Vault(cfg).backend)
        self.assertIn("made a new key", note)
        self.assertIn("made a new key. Start Codex again (a new codex run sends it)", note)
        self.assertIsNone(self.vault_refs.session_check(cfg, Vault(cfg).backend), "the line told it")


if __name__ == "__main__":
    unittest.main()
