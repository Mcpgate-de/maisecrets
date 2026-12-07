"""#172: a loopback host name (vault.LOOPBACK_NAMES: localhost, ...) is never a secret, a user name or a person. An
older version stored `localhost` as a user name, and the entry was hunted in every later text. After the next session
start (hooks/dispatch.py, in a child process with the temp home) such an entry is weak, whoever stored it, and its
placeholder still resolves. A new entry of a loopback name is weak at once. Other default words are not touched.
Synthetic values only."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks, vault  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CLAUDE = {"cwd": "/tmp"}
SESSION = "D1"


def run_hook(event: str, payload: dict) -> dict:
    r = subprocess.run([sys.executable, str(ROOT / "hooks" / "dispatch.py"), event], input=json.dumps(payload),
                       capture_output=True, text=True, timeout=60, env=dict(os.environ))
    assert r.returncode == 0, r.stderr[-500:]
    return json.loads(r.stdout) if r.stdout.strip() else {}


def old_entry(value: str, type_: str, kind: str) -> str:
    """An entry as an older version stored it: not weak."""
    entry = vault.Vault().put(value, type_, kind, session=SESSION)
    v = vault.Vault()
    v._index["entries"][entry.key]["weak"] = False
    v._save_index()
    return entry.key


def live() -> set:
    return set(vault.Vault().live_fingerprints().values())


def start() -> None:
    run_hook("session-start", {"hook_event_name": "SessionStart", "session_id": SESSION, **CLAUDE})


def prompt(text: str) -> dict:
    """The prompt hook in this process with the clipboard replaced: a block copies the prompt to the clipboard."""
    hooks._live_cache.clear()
    with mock.patch.object(hooks, "_clipboard", return_value=False):
        return hooks.user_prompt({"hook_event_name": "UserPromptSubmit", "session_id": SESSION, "source": "user",
                                  "transcript_path": "", **CLAUDE, "prompt": text}) or {}


def _clear() -> None:
    for f in ("index.json", "vault.json"):
        try:
            os.unlink(Path(vault.HOME, f))
        except FileNotFoundError:
            pass


class LoopbackNameEntryTests(unittest.TestCase):
    def setUp(self):
        _clear()
        self.addCleanup(_clear)    # the index marks of a session start (own_name_checked) must not reach other modules

    def test_an_old_loopback_entry_is_no_longer_hunted_after_the_session_start(self):
        keys = {"localhost": old_entry("localhost", "USERNAME", "username-after-label"),
                "Localhost": old_entry("Localhost", "NAME", "remote:hf"),
                "LOCALHOST": old_entry("LOCALHOST", "SECRET", "manual"),       # even a chosen one, as the own name
                "LocalHost": old_entry("LocalHost", "SECRET", "ds-keyword-colon"),
                "localHost": old_entry("localHost", "USERNAME", "username-after-label")}
        self.assertTrue(set(keys.values()) <= live(), "premise: the old entries are hunted")
        self.assertEqual(prompt("set REDIS_HOST=localhost now").get("decision"), "block",
                         "premise: the old entry blocks a prompt that types it")
        start()
        self.assertEqual(set(keys.values()) & live(), set())
        for value, key in keys.items():
            self.assertEqual(vault.Vault().get(key, session=SESSION), (value, "ok"))
        self.assertNotEqual(prompt("set REDIS_HOST=localhost now").get("decision"), "block")

    def test_a_new_loopback_entry_is_weak_at_once_in_any_case(self):
        for value in ("localhost", "Localhost", "lOcAlHoSt", " localhost.localdomain "):
            with self.subTest(value=value):
                self.assertTrue(vault.is_weak("manual", value))
                self.assertTrue(vault.is_weak("username-after-label", value))

    def test_other_default_words_and_random_values_stay_hunted(self):
        keep = {old_entry("postgres", "SECRET", "ds-keyword-colon"), old_entry("changeme", "SECRET", "manual"),
                old_entry("Kx7Qp2" + "Zr9Lm4Wn", "SECRET", "ds-keyword-colon")}
        start()
        self.assertTrue(keep <= live())

    def test_the_index_is_not_written_when_no_loopback_entry_is_live(self):
        old_entry("Kx7Qp2" + "Zr9Lm4Wn", "SECRET", "ds-keyword-colon")
        index = Path(vault.HOME, "index.json")
        before = (index.stat().st_mtime_ns, index.read_bytes())
        self.assertEqual(vault.Vault().weaken_loopback_names(), [])
        self.assertEqual((index.stat().st_mtime_ns, index.read_bytes()), before)

    def test_a_missing_key_file_of_the_encrypted_store_is_not_made(self):
        key = old_entry("localhost", "USERNAME", "username-after-label")
        v = vault.Vault()
        v._fpkey_cache = None
        v.backend.key_file = str(Path(vault.HOME, "no-such-key-file"))
        with mock.patch.object(v.backend, "get", side_effect=AssertionError("the store was read")):
            self.assertEqual(v.weaken_loopback_names(), [])
        self.assertFalse(Path(v.backend.key_file).exists())
        self.assertIn(key, live())

    def test_a_store_without_its_fingerprint_key_marks_nothing_and_starts(self):
        key = old_entry("localhost", "USERNAME", "username-after-label")
        v = vault.Vault()
        v.backend.delete(vault.FP_KEY_ENTRY)
        self.assertEqual(v.weaken_loopback_names(), [])
        self.assertIsNone(v.backend.get(vault.FP_KEY_ENTRY), "no new key is made")
        self.assertIn(key, live())


if __name__ == "__main__":
    unittest.main()
