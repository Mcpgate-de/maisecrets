"""The old vault references are gone (#215): a session start takes back what maisecrets itself wrote for them
(maisecrets/old_vault_refs.py), and a token of their form is plain text. Synthetic configs in temp folders only.

Run: python3 -m unittest tests.test_old_vault_refs -v
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import codex_layers, codex_servers, home, hooks, mcp_servers, old_vault_refs as O  # noqa: E402
from maisecrets.vault import HOME, Vault, load_config  # noqa: E402
import _hygiene  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

GW, OTHER = "https://gw.example", "https://other.example"
# every file of the old protocol in 0.9.64, by its own list and not by the one of the code
OLD_FILES = (HOME / "bin" / "codex-vault-helper.py", *(O.DIR / n for n in (
    "notes.json", "sent.json", "pending.json", "states.json", "codex-helper-runs.json", "codex-helper.json")))
STAYS = ("released.json", "codex-sessions.json", "endpoints.json")      # files in the folder that others use


def tok(key: str, display: str = "") -> str:
    """A token of the old form, built here: no file holds one as a literal."""
    return "\u27e6" + key + (":" + display if display else "") + "\u27e7"


def kid(k: bytes) -> str:
    return base64.b64encode(hashlib.sha256(k).digest()).decode()


def header(k: bytes) -> str:
    return f"v=1, kid=:{kid(k)}:"


class Base(unittest.TestCase):
    def setUp(self) -> None:
        HOME.mkdir(parents=True, exist_ok=True)
        for name in ("sref", "vault-refs", "bin", "index.json", "vault.json", "audit.log"):
            p = HOME / name
            if p.is_dir():
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
        (HOME / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True}))
        self.tmp = Path(tempfile.mkdtemp(prefix="old-vault-refs-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.profile = self.tmp / "claude"
        self.codex = self.tmp / "codex"
        self.profile.mkdir()
        self.codex.mkdir()
        env = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.profile), "CODEX_HOME": str(self.codex)})
        env.start()
        self.addCleanup(env.stop)
        self.config = self.profile / ".claude.json"
        self.backend = Vault(load_config()).backend
        self.k = b"k" * 32

    def used(self, who: str | None = None, k: bytes | None = None, origins=(GW,)) -> None:
        """What a maisecrets with the old protocol left: the key in the store and each state file."""
        who, k = who or mcp_servers.profile(), k or self.k
        O.DIR.mkdir(parents=True, exist_ok=True)
        data = json.loads(O.KEYS.read_text()) if O.KEYS.exists() else {}
        data[who] = {o: {"kid": kid(k), "created": "2026-10-20T10:00:00Z", "entries": [["gw", o + "/mcp"]]}
                     for o in origins}
        O.KEYS.write_text(json.dumps(data))
        for o in origins:
            self.backend.put(self.store_name(who, o), k.hex(), label="x", comment="x")
        for f in OLD_FILES:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("{}")
        for name in STAYS:
            (O.DIR / name).write_text('{"kept": {}}')

    def store_name(self, who: str, origin: str) -> str:
        return "_maisecrets_vref_" + hashlib.sha256(f"{who}\0{origin}".encode()).hexdigest()[:24]

    def write(self, servers: dict) -> bytes:
        self.config.write_text(json.dumps({"numStartups": 3, "mcpServers": servers, "other": "Ümlaut"}, indent=2,
                                          ensure_ascii=False), encoding="utf-8")
        os.chmod(self.config, 0o640)
        return self.config.read_bytes()

    def servers(self) -> dict:
        return json.loads(self.config.read_text(encoding="utf-8"))["mcpServers"]

    def store_keys(self) -> list:
        return [k for k in self.backend.keys() if k.startswith("_maisecrets_vref_")]

    def left(self) -> list:
        return [f.name for f in (*OLD_FILES, O.KEYS, O.COPIES) if f.exists()]

    def assertClean(self) -> None:
        self.assertEqual((self.left(), self.store_keys()), ([], []))
        for name in STAYS:
            self.assertEqual((O.DIR / name).read_text(), '{"kept": {}}', name)


class ClaudeCodeTests(Base):
    def test_one_start_takes_everything_back_and_the_next_one_the_copy(self):
        ours = {"type": "http", "url": GW + "/mcp"}
        before = self.write({"gw": {**ours, "headers": {"Client-Vault": header(self.k)}},
                             "two": {**ours, "headers": {"X-Team": "blue", "client-vault": header(self.k)}},
                             "local": {"command": "npx"}})
        self.used()
        note = O.clean(self.backend)
        self.assertIn("out of 2 MCP server(s)", note)
        self.assertIn("Sensitive References replaced them", note)
        self.assertEqual(self.servers(), {"gw": ours, "two": {**ours, "headers": {"X-Team": "blue"}},
                                          "local": {"command": "npx"}})
        after = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual((after["numStartups"], after["other"]), (3, "Ümlaut"))
        copy = self.profile / ".claude.json.maisecrets-backup"
        self.assertEqual(copy.read_bytes(), before)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(copy).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(self.config).st_mode), 0o640)
        self.assertEqual((self.left(), self.store_keys()), ([O.COPIES.name], []), "only the path of the copy is left")
        self.assertIsNone(O.clean(self.backend), "the line comes once")
        self.assertFalse(copy.exists(), "the copy holds each server's credentials: it stays for one start")
        self.assertClean()
        self.assertEqual(sorted(p.name for p in self.profile.iterdir()), [".claude.json"], "no lock, no temp file")

    def test_a_header_of_someone_else_stays(self):
        theirs = header(b"t" * 32)
        before = self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": theirs}},
                             "odd": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k) + " "}},
                             "list": {"url": GW + "/mcp", "headers": ["Client-Vault"]}, "no": 7})
        self.used()
        self.assertIsNone(O.clean(self.backend))
        self.assertEqual(self.config.read_bytes(), before, "not one byte changed")
        self.assertClean()

    def test_a_second_key_of_an_unfinished_change_counts_as_ours(self):
        new = b"n" * 32
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(new)}}})
        self.used()
        data = json.loads(O.KEYS.read_text())
        data[mcp_servers.profile()][GW]["rotating"] = kid(new)
        O.KEYS.write_text(json.dumps(data))
        self.assertIsNotNone(O.clean(self.backend))
        self.assertEqual(self.servers(), {"gw": {"url": GW + "/mcp"}})

    def test_a_locked_config_is_tried_again_at_the_next_start(self):
        before = self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        lock = self.profile / ".claude.json.lock"
        lock.mkdir()
        with mock.patch.object(O, "BUDGET", 0.2), mock.patch.object(O, "LOCK_STALE", 3600):
            self.assertIsNone(O.clean(self.backend))
        self.assertTrue(lock.is_dir(), "the lock of the client stays")
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual((self.left(), self.store_keys()), (["keys.json"], []), "the other steps ran")
        lock.rmdir()
        self.assertIn("out of 1 MCP server(s)", O.clean(self.backend))
        self.assertNotIn("headers", self.servers()["gw"])

    def test_a_stale_lock_of_the_client_is_taken_over(self):
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        lock = self.profile / ".claude.json.lock"
        lock.mkdir()
        os.utime(lock, (time.time() - 60,) * 2)
        self.assertIsNotNone(O.clean(self.backend))
        self.assertFalse(lock.exists())

    def test_a_config_that_does_not_parse_is_not_touched_and_is_tried_again(self):
        self.used()
        self.config.write_text("{half")
        self.assertIsNone(O.clean(self.backend))
        self.assertEqual(self.config.read_text(), "{half")
        self.assertEqual(self.left(), ["keys.json"])
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.assertIsNotNone(O.clean(self.backend))

    def test_a_store_that_refuses_keeps_the_record_and_the_line_comes_once(self):
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        with mock.patch.object(type(self.backend), "delete", side_effect=RuntimeError("no answer")):
            self.assertIn("out of 1 MCP server(s)", O.clean(self.backend))
            self.assertEqual((self.left(), len(self.store_keys())), (["keys.json", O.COPIES.name], 1))
            self.assertIsNone(O.clean(self.backend), "the config was done: no second line")
            self.assertFalse((self.profile / ".claude.json.maisecrets-backup").exists(), "the copy waits for no store")
            self.assertEqual(self.left(), ["keys.json"])
        self.assertIsNone(O.clean(self.backend))
        self.assertClean()

    def test_the_copy_is_on_the_record_before_it_exists(self):
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        copy = self.profile / ".claude.json.maisecrets-backup"
        for name in ("_note_copy", "_replace"):         # the start dies there
            with self.subTest(name), mock.patch.object(O, name, side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    O.clean(self.backend)
                self.assertEqual(copy.exists(), O.COPIES.exists())
        self.assertTrue(copy.exists())
        self.assertEqual(json.loads(O.COPIES.read_text()), {mcp_servers.profile(): str(copy)})

    def test_a_start_that_died_leaves_no_temporary_config(self):
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        with mock.patch.object(O.os, "unlink"), mock.patch.object(O.os, "fsync", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            O._replace(str(self.config), "half")
        self.assertEqual(len(list(self.profile.iterdir())), 2, "the rest of the dead start")
        self.assertIsNotNone(O.clean(self.backend))
        O.clean(self.backend)
        self.assertEqual(sorted(p.name for p in self.profile.iterdir()), [".claude.json"])

    def test_a_config_that_is_not_there_is_tried_again(self):
        self.used()
        self.assertIsNone(O.clean(self.backend))
        self.assertEqual(self.left(), ["keys.json"])
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.assertIsNotNone(O.clean(self.backend))

    def test_a_slow_store_ends_at_the_deadline(self):
        self.write({})
        self.used(origins=tuple(f"https://gw{i}.example" for i in range(20)))
        real = type(self.backend).delete

        def slow(backend, name):
            time.sleep(0.1)
            return real(backend, name)
        with mock.patch.object(O, "BUDGET", 0.3), mock.patch.object(type(self.backend), "delete", slow):
            O.clean(self.backend)
        self.assertGreater(len(self.store_keys()), 10)
        self.assertEqual(self.left(), ["keys.json"])
        O.clean(self.backend)
        self.assertClean()

    def test_a_file_that_cannot_go_keeps_the_record(self):
        self.write({})
        self.used()
        notes = O.DIR / "notes.json"
        notes.unlink()
        notes.mkdir()                                    # unlink fails on every system, also for root
        self.assertIsNone(O.clean(self.backend))
        self.assertIn("keys.json", self.left())
        notes.rmdir()
        O.clean(self.backend)
        self.assertClean()

    def test_the_stale_config_file_and_a_link_are_treated_as_the_client_does(self):
        stale = self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        fresh = self.profile / ".config.json"
        target = self.tmp / "dotfiles.json"
        target.write_bytes(stale)
        if os.name == "nt":
            self.skipTest("a symbolic link needs a privilege on Windows")
        fresh.symlink_to(target)
        self.assertIsNotNone(O.clean(self.backend))
        self.assertTrue(fresh.is_symlink())
        self.assertNotIn("headers", json.loads(target.read_text(encoding="utf-8"))["mcpServers"]["gw"])
        self.assertEqual(self.config.read_bytes(), stale, "the client does not read this file")

    def test_another_profile_keeps_its_record_for_its_own_start(self):
        self.write({"gw": {"url": GW + "/mcp"}})
        self.used()
        self.used(who="/another/profile/.claude.json", origins=(GW, OTHER))
        O.clean(self.backend)
        self.assertEqual(list(json.loads(O.KEYS.read_text())), ["/another/profile/.claude.json"])
        self.assertEqual(self.store_keys(), [], "no key is of use any more, whoever made it")
        before = os.stat(O.KEYS).st_mtime_ns
        with mock.patch.object(self.backend, "delete", side_effect=AssertionError("asked the store")), \
                mock.patch.object(O, "_delete_files", side_effect=AssertionError("looked for files")), \
                mock.patch.object(O, "_bounded", side_effect=AssertionError("took a lock")):
            self.assertIsNone(O.clean(self.backend))
        self.assertEqual(os.stat(O.KEYS).st_mtime_ns, before, "nothing to do for this profile")

    def test_a_new_key_that_an_older_maisecrets_made_meanwhile_stays_on_the_record(self):
        self.write({"gw": {"url": GW + "/mcp"}})
        self.used()
        real = O._delete_files

        def meanwhile():
            data = json.loads(O.KEYS.read_text())
            data[mcp_servers.profile()][GW]["kid"] = kid(b"m" * 32)
            O.KEYS.write_text(json.dumps(data))
            return real()
        with mock.patch.object(O, "_delete_files", meanwhile):
            O.clean(self.backend)
        self.assertEqual(json.loads(O.KEYS.read_text())[mcp_servers.profile()][GW]["kid"], kid(b"m" * 32))

    def ours(self) -> dict:
        return {"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}}

    def test_a_config_with_half_an_emoji_is_cleaned_and_keeps_it(self):
        self.write(self.ours())
        text = self.config.read_text(encoding="utf-8").replace('"Ümlaut"', '"Ümlaut \\ud83d"')
        self.config.write_text(text, encoding="utf-8")
        self.used()
        self.assertIsNotNone(O.clean(self.backend))
        after = self.config.read_text(encoding="utf-8")
        self.assertIn('"Ümlaut \\ud83d"', after)
        self.assertNotIn("Client-Vault", after)

    def test_a_write_that_fails_leaves_no_copy(self):
        before = self.write(self.ours())
        self.used()
        for failure in (OSError("full"), ValueError("no form")):
            with self.subTest(failure), mock.patch.object(O, "_replace", side_effect=failure):
                self.assertIsNone(O.clean(self.backend))
            self.assertFalse((self.profile / ".claude.json.maisecrets-backup").exists())
            self.assertEqual(self.config.read_bytes(), before)
        self.assertIsNotNone(O.clean(self.backend))

    def test_a_config_with_a_byte_order_mark_is_cleaned_and_keeps_it(self):
        self.config.write_bytes(b"\xef\xbb\xbf" + self.write(self.ours()))
        self.used()
        self.assertIsNotNone(O.clean(self.backend))
        after = self.config.read_bytes()
        self.assertTrue(after.startswith(b"\xef\xbb\xbf{"))
        self.assertNotIn(b"Client-Vault", after)

    def test_a_header_that_an_older_maisecrets_wrote_again_keeps_the_record(self):
        before = self.write(self.ours())
        self.used()
        real = O._delete_files

        def meanwhile():
            self.config.write_bytes(before)
            return real()
        with mock.patch.object(O, "_delete_files", meanwhile):
            O.clean(self.backend)
        self.assertIn("keys.json", self.left())
        self.assertIsNotNone(O.clean(self.backend))
        self.assertNotIn("headers", self.servers()["gw"])

    def test_an_old_temporary_config_goes_also_without_a_header(self):
        self.write({"gw": {"url": GW + "/mcp"}})
        for age, stays in ((60, False), (0, True)):
            with self.subTest(age=age):
                self.used()
                tmp = self.profile / ".claude.json.maisecrets.tmp"
                tmp.write_text("half")
                os.utime(tmp, (time.time() - age,) * 2)
                O.clean(self.backend)
                self.assertEqual(tmp.exists(), stays, "a young one can belong to a start that runs now")

    def test_a_config_that_changed_before_the_lock_is_not_written(self):
        before = self.write(self.ours())
        self.used()
        fresh = self.profile / ".config.json"
        real = O._FolderLock.__enter__

        def enter(lock):
            fresh.write_text(json.dumps({"mcpServers": {}}))        # the client takes this file from now on
            return real(lock)
        with mock.patch.object(O._FolderLock, "__enter__", enter):
            self.assertIsNone(O.clean(self.backend))
        self.assertEqual(self.config.read_bytes(), before)
        self.assertIn("keys.json", self.left())

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a privilege on Windows")
    def test_a_link_that_changed_before_the_lock_is_not_written(self):
        before = self.write(self.ours())
        one, two = self.tmp / "one.json", self.tmp / "two.json"
        one.write_bytes(before)
        two.write_bytes(before)
        self.config.unlink()
        self.config.symlink_to(one)
        self.used()
        real = O._FolderLock.__enter__

        def enter(lock):
            self.config.unlink()
            self.config.symlink_to(two)
            return real(lock)
        with mock.patch.object(O._FolderLock, "__enter__", enter):
            self.assertIsNone(O.clean(self.backend))
        self.assertEqual((one.read_bytes(), two.read_bytes()), (before, before))

    def test_a_copy_of_an_older_version_goes_too(self):
        self.write({"gw": {"url": GW + "/mcp"}})
        self.used()
        copy = self.profile / ".claude.json.maisecrets-backup"
        copy.write_text("{}")
        O.clean(self.backend)
        self.assertEqual(json.loads(O.COPIES.read_text()), {mcp_servers.profile(): str(copy)})
        O.clean(self.backend)
        self.assertFalse(copy.exists())
        self.assertClean()

    def test_the_copy_of_another_profile_stays_on_the_record(self):
        self.write(self.ours())
        self.used()
        other = {"/another/profile/.claude.json": "/another/profile/.claude.json.maisecrets-backup"}
        O.COPIES.write_text(json.dumps(other))
        self.assertIsNotNone(O.clean(self.backend))
        self.assertEqual(set(json.loads(O.COPIES.read_text())), {*other, mcp_servers.profile()})
        O.clean(self.backend)
        self.assertEqual(json.loads(O.COPIES.read_text()), other)

    def test_a_lock_that_another_process_took_over_stays(self):
        folder = self.tmp / "a.lock"
        with O._FolderLock(folder, time.monotonic() + 1):
            os.rename(folder, self.tmp / "mine")            # kept, so the new folder has another inode
            folder.mkdir()
        self.assertTrue(folder.is_dir())
        with O._FolderLock(self.tmp / "b.lock", time.monotonic() + 1):
            pass
        self.assertFalse((self.tmp / "b.lock").exists())

    def test_damaged_records_go(self):
        self.write({})
        for text in ("{half", "[]", json.dumps({mcp_servers.profile(): 5})):
            with self.subTest(text):
                self.used()
                O.KEYS.write_text(text)
                self.assertIsNone(O.clean(self.backend))
                self.assertFalse(O.DIR.joinpath("notes.json").exists())

    def test_the_record_names_no_file_to_delete_but_a_copy_of_maisecrets(self):
        precious = self.tmp / "precious.txt"
        precious.write_text("x")
        self.write({})
        self.used()
        O.COPIES.write_text(json.dumps({mcp_servers.profile(): str(precious)}))
        O.clean(self.backend)
        self.assertTrue(precious.exists())

    def test_with_nothing_to_clean_it_looks_once_and_opens_nothing(self):
        for case in ("no folder", "only files of others"):
            with self.subTest(case):
                if case != "no folder":
                    O.DIR.mkdir()
                    for name in (*STAYS, ".lock"):
                        (O.DIR / name).write_text("{}")
                looks, real = [], os.listdir

                def never(*a, **kw):
                    raise AssertionError("more than one look")
                with mock.patch.object(O.os, "listdir", side_effect=lambda p: looks.append(p) or real(p)), \
                        mock.patch.object(Path, "read_text", never), mock.patch.object(O, "_bounded", never), \
                        mock.patch.object(mcp_servers, "_may_change_config", never):
                    self.assertIsNone(O.clean(None))
                self.assertEqual(looks, [O.DIR])

    def test_a_config_maisecrets_may_not_change_stops_it(self):
        before = self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        with mock.patch.object(mcp_servers, "_may_change_config", return_value=False):
            self.assertIsNone(O.clean(self.backend))
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(len(self.left()), len(O.FILES) + 1)


SAMPLE = """# my codex config   (keep this comment)
model = "gpt-5.6-sol"   # trailing comment

[mcp_servers.demo]   # it carries references
url = "https://gw.example/mcp"
startup_timeout_sec = 20

[mcp_servers."other server"]
url = "https://other.example/mcp"
http_headers_helper = "my-auth headers"
"""


@unittest.skipUnless(codex_layers._toml(), "tomllib is Python 3.11+")
@unittest.skipIf(os.name == "nt", "the old protocol was off in Codex on Windows")
class CodexTests(Base):
    def setUp(self) -> None:
        super().setUp()
        mcp_servers.use_client("codex")
        self.addCleanup(mcp_servers.use_client, "claude")
        self.toml = self.codex / "config.toml"

    def line(self, name: str = "demo", url: str = GW + "/mcp") -> str:
        parts = [sys.executable, "-I", str(O.HELPER_FILE), str(O.HELPER_STATE), str(self.codex), name, url]
        return " ".join(shlex.quote(p) for p in parts) + " 2>/dev/null || echo '{}'"

    def with_line(self, text: str = SAMPLE, value: str | None = None) -> str:
        head = "[mcp_servers.demo]   # it carries references\n"
        self.assertIn(head, text)
        return text.replace(head, head + "http_headers_helper = " + json.dumps(value or self.line()) + "\n")

    def test_one_start_takes_the_line_out_and_leaves_every_other_byte(self):
        for eol in ("\n", "\r\n"):
            with self.subTest(eol=eol):
                with_line = self.with_line().replace("\n", eol).encode()
                self.toml.write_bytes(with_line)
                os.chmod(self.toml, 0o640)
                self.used()
                O.HELPER_FILE.parent.mkdir(exist_ok=True)
                O.HELPER_FILE.write_text("# the old helper\n")
                note = O.clean(self.backend)
                self.assertIn("helper line out of 1 MCP server(s)", note)
                self.assertEqual(self.toml.read_bytes(), SAMPLE.replace("\n", eol).encode())
                self.assertEqual(stat.S_IMODE(os.stat(self.toml).st_mode), 0o640)
                copy = O._codex_backup()
                self.assertEqual((copy.read_bytes(), stat.S_IMODE(os.stat(copy).st_mode)), (with_line, 0o600))
                self.assertFalse(O.HELPER_FILE.exists())
                self.assertIsNone(O.clean(self.backend))
                self.assertFalse(copy.exists())
                self.assertClean()

    def test_a_helper_line_of_someone_else_stays(self):
        wrapper = "my-filter $(" + self.line() + ")"
        piped = self.line().replace(" 2>/dev/null", " | my-filter 2>/dev/null")
        expanded = self.line("NAME").replace(" NAME ", ' "$(my-filter)" ')  # seven words, but a shell runs one
        self.assertIn("my-filter", expanded)
        for value in (wrapper, piped, expanded, "my-auth headers"):
            with self.subTest(value):
                before = self.with_line(value=value)
                self.toml.write_text(before)
                self.used()
                self.assertIsNone(O.clean(self.backend))
                self.assertEqual(self.toml.read_text(), before)
                self.assertClean()

    def test_a_config_of_a_repository_is_never_written(self):
        # the link lies in a repository, or its target does: the repository carries the file
        repo = self.tmp / "repo"
        (repo / ".git").mkdir(parents=True)
        for link_home, target in ((repo / "codex", self.tmp / "outside.toml"),
                                  (self.tmp / "plain", repo / "inside.toml")):
            link_home.mkdir()
            (link_home / "config.toml").symlink_to(target)
            with self.subTest(target.name), mock.patch.dict(os.environ, {"CODEX_HOME": str(link_home)}):
                self.codex = link_home
                before = self.with_line()
                target.write_text(before)
                self.used(who=mcp_servers.profile())
                self.assertIn("could not take", O.clean(self.backend))
                self.assertEqual(target.read_text(), before)

    def test_the_helper_line_of_another_codex_home_is_not_ours(self):
        self.assertTrue(O.is_ours(self.line()))
        self.codex = self.tmp / "another"
        self.codex.mkdir()
        self.assertFalse(O.is_ours(self.line()))

    def test_a_line_that_cannot_go_alone_is_named_and_does_nothing(self):
        inline = f'mcp_servers = {{ demo = {{ url = "{GW}/mcp", http_headers_helper = {json.dumps(self.line())} }} }}\n'
        self.toml.write_text(inline)
        self.used()
        note = O.clean(self.backend)
        self.assertIn("could not take", note)
        self.assertIn(O.HELPER_FILE.name, note)
        self.assertEqual(self.toml.read_text(), inline)
        self.assertIsNone(O.clean(self.backend), "said once")
        r = subprocess.run(["sh", "-c", self.line()], capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "{}"), "Codex still connects, with no header")

    def test_a_config_in_a_repository_is_never_written(self):
        (self.codex / ".git").mkdir()
        self.toml.write_text(self.with_line())
        self.used()
        self.assertIn("could not take", O.clean(self.backend))
        self.assertEqual(self.toml.read_text(), self.with_line())

    def test_an_old_temporary_file_in_a_repository_stays(self):
        (self.codex / ".git").mkdir()
        self.toml.write_text(self.with_line())
        tmp = Path(str(self.toml) + ".maisecrets.tmp")
        tmp.write_text("x")
        os.utime(tmp, (time.time() - 3 * O.LOCK_STALE,) * 2)
        self.used()
        O.clean(self.backend)
        self.assertTrue(tmp.exists())

    def test_a_line_inside_a_string_is_no_line(self):
        """The entry in another form, and a text that looks like its table: the line in the text stays."""
        text = 'note = """\n[mcp_servers.demo]\nhttp_headers_helper = ' + json.dumps(self.line()) + '\n"""\n' + \
            f'mcp_servers.demo.url = "{GW}/mcp"\n'
        for ours in ("", "mcp_servers.demo.http_headers_helper = " + json.dumps(self.line()) + "\n"):
            with self.subTest(ours=bool(ours)):
                self.toml.write_text(text + ours)
                self.used()
                note = O.clean(self.backend)
                self.assertEqual("could not take" in (note or ""), bool(ours))
                self.assertEqual(self.toml.read_text(), text + ours)

    def test_a_write_of_codex_meanwhile_is_kept(self):
        self.toml.write_text(self.with_line())
        self.used()
        real = mcp_servers._backup

        def codex_writes(path, backup):
            if "[new]" not in self.toml.read_text():
                self.toml.write_text(self.toml.read_text() + "\n[new]\nx = 1\n")
            real(path, backup)
        with mock.patch.object(mcp_servers, "_backup", codex_writes):
            self.assertIsNotNone(O.clean(self.backend))
        self.assertEqual(self.toml.read_text(), SAMPLE + "\n[new]\nx = 1\n")

    def test_a_linked_config_is_written_through(self):
        target = self.tmp / "dotfiles.toml"
        target.write_text(self.with_line())
        self.toml.symlink_to(target)
        self.used()
        self.assertIsNotNone(O.clean(self.backend))
        self.assertTrue(self.toml.is_symlink())
        self.assertEqual(target.read_text(), SAMPLE)

    def test_a_codex_start_keeps_the_record_of_claude_code(self):
        self.used()
        mcp_servers.use_client("claude")
        self.used()
        mcp_servers.use_client("codex")
        self.toml.write_text(self.with_line())
        self.assertIsNotNone(O.clean(self.backend))
        O.clean(self.backend)
        self.assertEqual(list(json.loads(O.KEYS.read_text())), [str(self.config.resolve())])
        self.assertNotEqual(codex_servers.profile(), str(self.config.resolve()))


class SessionStartTests(Base):
    def start(self) -> dict:
        p = subprocess.run([sys.executable, str(ROOT / "hooks" / "dispatch.py"), "session-start"],
                           input=json.dumps({"session_id": "s1", "hook_event_name": "SessionStart", "source": "startup",
                                             "cwd": str(self.tmp), **CLAUDE}),
                           capture_output=True, text=True, timeout=60, env={**os.environ, "CLAUDECODE": "1"})
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_the_start_cleans_and_tells_the_person_once(self):
        self.write({"gw": {"url": GW + "/mcp", "headers": {"Client-Vault": header(self.k)}}})
        self.used()
        (O.DIR / "released.json").unlink()
        first, second = self.start(), self.start()
        self.assertIn("took its old Client-Vault header", first["systemMessage"])
        self.assertNotIn("Client-Vault", first["hookSpecificOutput"]["additionalContext"], "for the person only")
        self.assertNotIn("Client-Vault", json.dumps(second))
        self.assertEqual(self.left(), [])

    def test_a_cleanup_that_fails_never_stops_the_start(self):
        self.write({})
        self.used()
        O.KEYS.unlink()
        O.KEYS.mkdir()                                   # a read fails on every system, also for root
        self.assertEqual(self.start()["hookSpecificOutput"]["hookEventName"], "SessionStart")

    def test_the_removed_setting_in_the_config_or_a_policy_has_no_effect(self):
        for value in (True, False, "no", 7):
            with self.subTest(value=value):
                (HOME / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True,
                                                              "client_header": value}))
                self.assertEqual(load_config()["config_warning"], "", "no line about it at each start")
                self.assertNotIn("client_header", load_config()["user_keys"])
                self.assertIn("hookSpecificOutput", self.start())
                out = hooks.pre_tool({"tool_name": "Bash", "session_id": "s1", **CLAUDE,
                                      "tool_input": {"command": "echo hello"}})
                self.assertEqual(out, {})
        policy = self.tmp / "policy.json"
        policy.write_text(json.dumps({"client_header": False}))
        with mock.patch.dict(home.POLICY_PATHS, {platform.system(): policy}):
            cfg = load_config()
        self.assertEqual((cfg["config_warning"], cfg["policy_keys"], cfg.get("client_header")), ("", [], None))


class PlainTextTests(Base):
    """A token of the old form: no deny, no request, no note, no withheld result, and no finding."""

    def setUp(self) -> None:
        _hygiene.watch_children(self)        # first, so its check runs after the environment of the test is gone
        super().setUp()
        self.write({"gw": {"url": GW + "/mcp"}})
        hooks._live_cache.clear()
        self.addCleanup(hooks._live_cache.clear)
        for target in ("http.client.HTTPSConnection", "urllib.request.urlopen", "socket.create_connection"):
            p = mock.patch(target, side_effect=AssertionError("a request went out"))
            p.start()
            self.addCleanup(p.stop)

    def result(self, text: str) -> dict:
        return hooks._post_tool_guarded({"tool_name": "mcp__gw__customers", "session_id": "s1", **CLAUDE,
                                         "mcp_server": {"name": "gw", "source": "user"}, "tool_input": {},
                                         "tool_response": [{"type": "text", "text": text}]})

    def pre(self, tool: str, **tool_input) -> dict:
        return hooks.pre_tool({"tool_name": tool, "session_id": "s1", **CLAUDE, "cwd": str(self.tmp),
                               "mcp_server": {"name": "gw", "source": "user"}, "tool_input": tool_input})

    def test_a_result_with_a_token_makes_no_request_and_no_note(self):
        config = self.config.read_bytes()
        self.assertEqual(self.result(f"customers: {tok('EMAIL_1', 'va•••')} {tok('NAME_2')}"), {})
        self.assertEqual(self.config.read_bytes(), config)
        self.assertFalse(O.DIR.exists(), "no state file")
        self.assertFalse((HOME / "sref").exists())

    def test_a_token_in_any_call_stays_text(self):
        t = tok("EMAIL_1")
        for tool, args in (("Write", {"file_path": str(self.tmp / "a.csv"), "content": t}),
                           ("Write", {"file_path": str(self.tmp / t), "content": "x"}),
                           ("Edit", {"file_path": str(self.tmp / "a.csv"), "old_string": "x", "new_string": t}),
                           ("Bash", {"command": f"printf %s '{t}'"}), ("Bash", {"command": f"echo {t} | base64"}),
                           ("mcp__gw__send", {"to": t})):
            with self.subTest(tool=tool, args=args):
                self.assertEqual(self.pre(tool, **args), {})

    def test_a_broken_state_folder_withholds_nothing(self):
        O.DIR.mkdir()
        for name in ("notes.json", "sent.json", "pending.json", "keys.json"):
            (O.DIR / name).mkdir()
        self.assertEqual(self.result(tok("EMAIL_1")), {})
        self.assertEqual(self.pre("mcp__gw__send", to=tok("EMAIL_1")), {})

    def test_a_token_beside_a_stored_value_is_no_place_for_a_value(self):
        # the refusals of shell forms look at places where a value goes in; this text is none
        e = Vault(load_config()).put("my-test-token-value-12345", "SECRET", "test", session="s1")
        for other in (f"echo '{tok('NAME_2')}' | base64", f"scp a.tgz host.example:'{tok('NAME_2', 'x')}'"):
            with self.subTest(other):
                out = self.pre("Bash", command=f"{other}; printf %s {e.ref}")["hookSpecificOutput"]
                self.assertIn(other, out["updatedInput"]["command"], "not refused, and the text as it was")

    def test_the_detector_takes_a_token_for_no_value(self):
        from maisecrets import detect
        for text in (f"password: {tok('SECRET_1')}", f"api_key={tok('SECRET_12')}",
                     f"e-mail: {tok('EMAIL_1', 'va•••')}",
                     json.dumps({"password": tok("SECRET_3"), "iban": tok("IBAN_4")}, ensure_ascii=False),
                     f"| name | password |\n|---|---|\n| {tok('NAME_2')} | {tok('SECRET_1')} |"):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text, channel=channel):
                    self.assertEqual([m.value for m in detect.findings(text, channel=channel)], [])


if __name__ == "__main__":
    unittest.main()
