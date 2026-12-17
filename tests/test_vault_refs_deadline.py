"""Vault references: every lock wait of a hook step ends at the step's deadline (L1, 2026-10-16).

Each lock of the path waited up to its own 6 s, one after the other: the post-tool hook could pass its 16 s watchdog,
which then withheld the output of the tool, and the resolve of a pre-tool call could pass its 7 s watchdog. The lock of
vault references (vault-refs/.lock) and the lock of the store (.lock) are held here by another process, and the lock's
own wait is set to 30 s. Each step must end within 2 s after its deadline (3 s for a whole hook): a wait that ends at
any other bound fails (Gate A review).

Run: python3 -m unittest tests.test_vault_refs_deadline -v
"""
from __future__ import annotations

import json
import os
import shutil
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
Path(os.environ["MAISECRETS_HOME"]).mkdir(parents=True, exist_ok=True)
Path(os.environ["MAISECRETS_HOME"], "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import hooks, mcp_servers, state_files, vault, vault_refs  # noqa: E402
from maisecrets.vault import HOME, LockTimeout, Vault, load_config  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

OPEN, CLOSE = "⟦", "⟧"
URL = "https://127.0.0.1:9/mcp"
ORIGIN = "https://127.0.0.1:9"
# the same lock call as vault._Lock, per platform; the lock is held until the test kills the child
_HOLD = ("import os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
         "if os.name == 'nt':\n    import msvcrt; msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)\n"
         "else:\n    import fcntl; fcntl.flock(fd, fcntl.LOCK_EX)\n"
         "print('held', flush=True); time.sleep(120)")


class Base(unittest.TestCase):
    def setUp(self) -> None:
        state_files.DIR.mkdir(parents=True, exist_ok=True)
        for f in (vault_refs.NOTES, vault_refs.SENT, mcp_servers.ENDPOINTS):
            if f.exists():
                f.unlink()
        self.profile = Path(tempfile.mkdtemp(prefix="vault-refs-deadline-"))
        self.addCleanup(shutil.rmtree, self.profile, True)
        (self.profile / ".claude.json").write_text(json.dumps({"mcpServers": {"srv": {"type": "http", "url": URL}}}))
        p = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.profile)})
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(vault._Lock, "LOCK_DEADLINE", 30.0)     # an unbounded wait would take 30 s
        p.start()
        self.addCleanup(p.stop)

    def hold(self, path: Path) -> None:
        child = subprocess.Popen([sys.executable, "-c", _HOLD, str(path)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.assertEqual(child.stdout.readline().strip(), "held")

    def result_payload(self) -> dict:
        return {"tool_name": "mcp__srv__customers", "mcp_server": {"name": "srv", "source": "user"},
                "session_id": "s1", **CLAUDE, "tool_response": [{"type": "text", "text": f"see {OPEN}EMAIL_1{CLOSE}"}]}


class PostToolTests(Base):
    def test_a_busy_lock_ends_at_the_budget_and_withholds_the_token(self):
        self.hold(state_files.DIR / ".lock")
        with mock.patch.object(vault_refs, "NOTE_BUDGET", 0.5):
            started = time.monotonic()
            with self.assertRaises(LockTimeout):
                vault_refs.note_result(self.result_payload(), load_config(), Vault(load_config()).backend)
            self.assertLess(time.monotonic() - started, 0.5 + 2.0, "the wait ends at the budget of 0.5 s")
            started = time.monotonic()
            with self.assertRaises(LockTimeout):        # the hook fails closed: a token shown without a note (#201)
                hooks._post_tool_guarded(self.result_payload())
            self.assertLess(time.monotonic() - started, 0.5 + 3.0, "the budget")
            plain = {**self.result_payload(), "tool_response": [{"type": "text", "text": "plain words"}]}
            self.assertNotIn("withheld", json.dumps(hooks._post_tool_guarded(plain)), "no token: the output passes")
        self.assertFalse(vault_refs.NOTES.exists())

    def test_a_deadline_from_the_caller_bounds_the_wait(self):
        # the hook gives no deadline and note_result takes NOTE_BUDGET; a caller's deadline counts the same way
        self.hold(state_files.DIR / ".lock")
        started = time.monotonic()
        with self.assertRaises(LockTimeout):
            vault_refs.note_result(self.result_payload(), load_config(), None, deadline=time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")


    def test_the_codex_config_waits_until_the_deadline_only(self):
        # Codex writes its helper line, not a header: that path takes the key of each enabled origin from the store
        # too, inside the budget of the post-tool hook
        self.hold(HOME / ".lock")
        backend = Vault(load_config()).backend
        with mock.patch.object(mcp_servers, "is_codex", return_value=True), \
                mock.patch.object(vault_refs, "_enabled", return_value={ORIGIN: [("srv", URL)]}):
            started = time.monotonic()
            with self.assertRaises(LockTimeout):
                vault_refs._apply_config(load_config(), backend, lock_wait=1.0, deadline=time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")

class ResolveTests(Base):
    def test_forget_and_the_key_wait_until_the_deadline_only(self):
        self.hold(state_files.DIR / ".lock")
        started = time.monotonic()
        with self.assertRaises(LockTimeout):
            vault_refs.forget(["EMAIL_1"], ORIGIN, URL, time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")
        backend = Vault(load_config()).backend
        self.hold(HOME / ".lock")
        started = time.monotonic()
        with self.assertRaises(LockTimeout):
            vault_refs._key(backend, ORIGIN, False, deadline=time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")

    def test_a_busy_lock_costs_the_answer_of_the_metadata_only_its_cache(self):
        meta = json.dumps({"client_vault_endpoint": ORIGIN + "/vault/resolve"}).encode()
        self.hold(state_files.DIR / ".lock")
        with mock.patch.object(vault_refs, "_request", return_value=(200, {"content-type": "application/json"}, meta)):
            started = time.monotonic()
            got = vault_refs.endpoint({}, URL, time.monotonic() + 0.3)
            self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")
        self.assertEqual(got, ORIGIN + "/vault/resolve")
        self.assertFalse(mcp_servers.ENDPOINTS.exists(), "not cached: the next call asks again")

    def test_the_resolve_passes_its_deadline_to_every_wait(self):
        # a note for the key, so the resolve reaches the store for the key of the origin
        vault_refs.NOTES.write_text(json.dumps({mcp_servers.profile(): {ORIGIN: {"EMAIL_1": {
            "type": "EMAIL", "seen": {URL: vault_refs._now_iso()}, "display": {URL: ""}, "conflict": [],
            "sessions": {URL: ["s1"]}}}}}))
        self.hold(HOME / ".lock")
        backend = Vault(load_config()).backend
        started = time.monotonic()
        with self.assertRaises(LockTimeout):
            vault_refs.resolve({}, backend, ["EMAIL_1"], "s1", deadline=time.monotonic() + 0.3)
        self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")


class BoundedLockTests(Base):
    def test_the_lock_keeps_its_own_wait_for_every_other_step(self):
        lock = vault._lock_for(state_files.DIR / ".lock")
        with state_files._bounded(lock, time.monotonic() + 0.5):
            self.assertEqual(lock.depth, 1)
            with state_files._bounded(lock, time.monotonic() - 1):     # held already: a re-entry, no wait
                self.assertEqual(lock.depth, 2)
        self.assertEqual(lock.depth, 0)
        self.assertNotIn("LOCK_DEADLINE", vars(lock))
        self.assertEqual(lock.LOCK_DEADLINE, 30.0)


if __name__ == "__main__":
    unittest.main()
