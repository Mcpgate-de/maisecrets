"""The values a gateway gave a session for its references (maisecrets/released_values.py): in the store for an hour, so
a later output that shows one gets the reference instead; never lost or shown when a read fails (#201). Also the
reads of the JSON state files and the bounded lock (maisecrets/state_files.py).

Run: python3 -m unittest tests.test_released_values -v
"""
from __future__ import annotations

import contextlib
import io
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

from maisecrets import hooks, mcp_servers, released_values, state_files, vault  # noqa: E402
from maisecrets.vault import HOME, LockTimeout, Vault, load_config  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

KEY = "sref:person:" + "q" * 24
REF = "\u27e6" + KEY + "\u27e7"
VALUE = "Person Two Example"
OTHER = "sref:person:" + "o" * 24
ORIGIN = "https://gw.example"


class Base(unittest.TestCase):
    def setUp(self) -> None:
        HOME.mkdir(parents=True, exist_ok=True)
        for name in ("sref", "vault-refs", "index.json", "vault.json", "audit.log"):
            p = HOME / name
            if p.is_dir():
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
        self.profile = Path(tempfile.mkdtemp(prefix="released-profile-"))
        env = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.profile)})
        env.start()
        self.addCleanup(env.stop)
        self.work = Path(tempfile.mkdtemp(prefix="released-work-"))
        self.config({})
        (self.profile / ".claude.json").write_text(json.dumps({"mcpServers": {"demo": {"url": ORIGIN + "/mcp"}}}))
        hooks._live_cache.clear()
        self.addCleanup(hooks._live_cache.clear)

    def config(self, extra: dict) -> None:
        (HOME / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True, **extra}))

    def give(self, session: str = "s1") -> None:
        released_values.remember_released(Vault(load_config()).backend, session, {KEY: (VALUE, ORIGIN)})

    def output(self, text: str) -> dict:
        hooks._live_cache.clear()                     # one hook process per call in the client; one process here
        return hooks._post_tool_guarded({"tool_name": "Bash", "session_id": "s1", **CLAUDE,
                                         "tool_input": {"command": "cat out.csv"},
                                         "tool_response": {"stdout": text, "stderr": ""}})


class ReleasedValuesTests(Base):
    def test_a_value_echoed_by_a_command_is_redacted_to_the_reference(self):
        self.give()
        upd = self.output(f"got:{VALUE}\n")["hookSpecificOutput"]["updatedToolOutput"]
        self.assertNotIn(VALUE, json.dumps(upd))
        self.assertIn(REF, upd["stdout"])

    def test_a_short_or_word_value_is_not_hunted_in_later_output(self):
        short = {"sref:word:" + "w" * 24: ("true", ORIGIN), "sref:person:" + "n" * 24: ("Annabelle", ORIGIN)}
        released_values.remember_released(Vault().backend, "s1", short)
        self.assertNotIn("sref:", json.dumps(self.output("construed Annabelle\n")))

    def test_a_clock_that_steps_back_a_little_keeps_a_released_value(self):
        # #202: with no margin a step back of one second after a release ended the record, and the value was no longer
        # replaced in later output
        now = time.time()
        self.assertFalse(released_values._expired({"t": now, "u": now}, now - 30))
        self.assertTrue(released_values._expired({"t": now, "u": now}, now - 120), "two minutes back")

    def test_a_released_value_leaves_the_store_after_its_hour(self):
        self.give()
        self.assertTrue(released_values.has_released())
        later = time.time() + released_values.RELEASE_WINDOW + 10
        with mock.patch.object(released_values.time, "time", return_value=later):
            self.assertFalse(released_values.has_released())
            released_values.prune_released(Vault().backend)
        self.assertFalse((HOME / "vault-refs" / "released.json").exists())
        names = [k for k in Vault().backend.keys() if k.startswith("_maisecrets_vrel_")]
        self.assertEqual(names, [])

    def test_a_session_at_work_keeps_its_values_until_the_cap(self):
        # each tool output of the session renews them for RELEASE_WINDOW; RELEASE_CAP after they were given they go
        self.give()
        backend, t0 = Vault().backend, time.time()
        pair = (VALUE, REF)
        now, renewals = t0, 0
        while now + released_values.RELEASE_WINDOW - 600 < t0 + released_values.RELEASE_CAP:
            now += released_values.RELEASE_WINDOW - 600      # always inside the window of the last tool output
            renewals += 1
            with mock.patch.object(released_values.time, "time", return_value=now):
                self.assertIn(pair, released_values.released(backend, "s1"), f"renewal {renewals}")
        self.assertGreater(renewals, 20)
        with mock.patch.object(released_values.time, "time", return_value=t0 + released_values.RELEASE_CAP + 1):
            self.assertEqual(released_values.released(backend, "s1"), [])
        self.assertEqual([k for k in backend.keys() if k.startswith("_maisecrets_vrel_")], [])

    def test_a_session_without_a_tool_output_loses_its_values_after_the_window(self):
        self.give()
        with mock.patch.object(released_values.time, "time",
                               return_value=time.time() + released_values.RELEASE_WINDOW + 10):
            self.assertEqual(released_values.released(Vault().backend, "s1"), [])

    def test_the_end_of_a_session_deletes_its_values_and_no_other(self):
        self.give()
        backend = Vault().backend
        other = {OTHER: ("other-session-" + "value9", ORIGIN)}
        released_values.remember_released(backend, "s2", other)
        self.assertEqual(released_values.end_session(backend, "s1"), 1)
        self.assertEqual(released_values.released(backend, "s1"), [])
        self.assertEqual(released_values.released(backend, "s2"), [(other[OTHER][0], f"\u27e6{OTHER}\u27e7")])
        self.assertEqual(len([k for k in backend.keys() if k.startswith("_maisecrets_vrel_")]), 1)
        self.assertEqual(released_values.end_session(backend, "s2"), 1)
        self.assertFalse((HOME / "vault-refs" / "released.json").exists())

    def test_a_delete_that_fails_at_the_session_end_stays_indexed_and_expired(self):
        self.give()
        backend = Vault().backend
        released_values.remember_released(backend, "s1", {OTHER: ("second-" + "value9", ORIGIN)})
        names = [i["name"] for i in json.loads((HOME / "vault-refs" / "released.json").read_text())["s1"]]
        self.assertEqual(len(names), 2, "premise: two entries")
        real = backend.delete

        def one_fails(name):
            if name == names[0]:
                raise RuntimeError("keychain delete failed (rc 1)")
            real(name)
        with mock.patch.object(backend, "delete", one_fails):
            self.assertEqual(released_values.end_session(backend, "s1"), 1)
        left = json.loads((HOME / "vault-refs" / "released.json").read_text())["s1"]
        self.assertEqual([(i["name"], i["t"]) for i in left], [(names[0], 0)], "only the failed one, expired")
        self.assertEqual(released_values.released(backend, "s1"), [], "an expired entry is not hunted")
        self.assertFalse((HOME / "vault-refs" / "released.json").exists(), "the prune took it")

    def test_a_session_end_that_the_client_stops_leaves_its_values_to_the_next_prune(self):
        # the client may stop a SessionEnd hook at its exit: entries popped before their delete stayed in the store
        # with no index row naming them, past the 24 hours (Opus review)
        import subprocess
        self.give()
        child = ("import os, sys\nsys.path[:0] = [sys.argv[1] + '/tests', sys.argv[1]]\n"
                 "from maisecrets import released_values\nfrom maisecrets.vault import Vault\n"
                 "b = Vault().backend\nb.delete = lambda name: os._exit(9)\nreleased_values.end_session(b, 's1')\n")
        r = subprocess.run([sys.executable, "-c", child, str(ROOT)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 9, r.stderr[-300:])
        backend = Vault().backend
        self.assertTrue([k for k in backend.keys() if k.startswith("_maisecrets_vrel_")], "premise: still stored")
        released_values.prune_released(backend)
        self.assertEqual([k for k in backend.keys() if k.startswith("_maisecrets_vrel_")], [])

    def test_repair_keeps_the_values_a_server_gave_this_hour(self):
        self.give()
        Vault().repair()
        self.assertIn((VALUE, REF), released_values.released(Vault().backend, "s1"))

    def unreadable(self, path, times, after=0):
        """The reads of path fail after the first `after`, `times` of them, as Windows refuses a file that another
        process holds."""
        real, left, good = Path.read_text, [times], [after]

        def read_text(p, *a, **kw):
            if p == path and good[0] > 0:
                good[0] -= 1
            elif p == path and left[0] > 0:
                left[0] -= 1
                raise PermissionError(13, "held by another process")
            return real(p, *a, **kw)
        return mock.patch.object(Path, "read_text", read_text)

    def test_the_index_of_server_values_survives_a_read_that_fails(self):
        # a lost index leaves the values in the store for good, and the next output shows them unmasked (#201)
        now, old = time.time(), time.time() - 10**6
        for name, change, t, reads, fails, ended in (
                ("prune, first look", lambda b: released_values.prune_released(b), old, 0, True, False),
                ("prune, under the lock", lambda b: released_values.prune_released(b), old, 1, True, False),
                ("renew", lambda b: released_values._touch("s1", now), now - 100, 0, False, False),
                ("mask an output", lambda b: released_values.released(b, "s1"), now, 0, True, False),
                ("end", lambda b: released_values.end_session(b, "s1"), now, 0, True, False),
                ("end, after the deletes", lambda b: released_values.end_session(b, "s1"), now, 1, True, True)):
            with self.subTest(name):
                released_values.RELEASED.parent.mkdir(parents=True, exist_ok=True)
                item = {"name": "n1", "t": t, "u": t}
                released_values.RELEASED.write_text(json.dumps({"s1": [item], "s2": [item]}), encoding="utf-8")
                store, raised = mock.Mock(), False
                with self.unreadable(released_values.RELEASED, 10**6, after=reads):
                    try:
                        change(store)
                    except PermissionError:
                        raised = True
                self.assertEqual(raised, fails)
                self.assertEqual(store.delete.call_count, 1 if ended else 0)
                # an ended session's entry is marked expired and stays in the index for the next prune
                self.assertEqual(json.loads(released_values.RELEASED.read_text(encoding="utf-8")),
                                 {"s1": [{**item, "t": 0} if ended else item], "s2": [item]})

    def test_a_connector_list_after_a_read_that_fails_is_not_an_empty_one(self):
        path = mcp_servers._connectors_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
        with self.unreadable(path, 10**6), self.assertRaises(PermissionError):
            mcp_servers._servers_or_raise(with_connectors=True)
        self.assertEqual(mcp_servers._servers_or_raise(with_connectors=True), mcp_servers.user_servers())
        with self.unreadable(path, 10**6):
            self.assertIn("demo", mcp_servers._servers_or_raise(), "a server of the person needs no connector list")

    def test_a_value_of_a_server_is_withheld_after_a_read_that_fails(self):
        # Opus review of #201: with a name service the first failed look left "nothing live" behind, and the value
        # reached the model
        value = "Zorblat-Quenn 7712 Ypsil"
        for service in (None, {"url": "http://127.0.0.1:9/x"}):
            self.config({**({"remote_detector": service} if service else {})})
            released_values.remember_released(Vault(load_config()).backend, "s1", {KEY: (value, "https://x.example")})
            for broken in (False, True):
                with self.subTest(service=bool(service), broken=broken):
                    hooks._live_cache.clear()
                    self.addCleanup(hooks._live_cache.clear)
                    with self.unreadable(released_values.RELEASED, 10**6 if broken else 0):
                        try:
                            out = hooks._post_tool_guarded({
                                "tool_name": "Bash", "session_id": "s1", **CLAUDE, "tool_input": {"command": "cat f"},
                                "tool_response": {"stdout": "row " + value, "stderr": ""}})
                        except PermissionError as exc:
                            out = hooks._failure("post-tool", {"tool_name": "Bash", **CLAUDE}, exc)
                    self.assertTrue(out, "the result as it is reaches the model")
                    self.assertNotIn("Zorblat", json.dumps(out))

    def test_a_prompt_blocks_until_the_index_is_a_day_old_after_a_read_that_fails(self):
        released_values.RELEASED.parent.mkdir(parents=True, exist_ok=True)
        released_values.RELEASED.write_text("{}", encoding="utf-8")
        prompt = {"hook_event_name": "UserPromptSubmit", "session_id": "s9", **CLAUDE, "cwd": str(self.work),
                  "prompt": "hello world"}
        with self.unreadable(released_values.RELEASED, 10**6):
            hooks._live_cache.clear()
            self.addCleanup(hooks._live_cache.clear)
            with self.assertRaises(PermissionError):
                hooks.user_prompt(prompt)
            self.assertTrue(released_values.has_released(), "not known")
            with self.assertRaises(PermissionError):
                released_values.released(mock.Mock(), "s1")
            old = time.time() - released_values.RELEASE_CAP - 60
            os.utime(released_values.RELEASED, (old, old))
            self.assertFalse(released_values.has_released())
            self.assertEqual(released_values.released(mock.Mock(), "s1"), [])
            hooks._live_cache.clear()
            self.assertNotEqual(hooks.user_prompt(prompt).get("decision"), "block")
        for error in (PermissionError, IsADirectoryError):
            answer = hooks._failure("user-prompt", prompt, error(13, "no", str(released_values.RELEASED)))
            self.assertIn("released.json", json.dumps(answer), "the person can find the file")

    def test_a_notification_with_a_server_value_never_passes_after_a_read_that_fails(self):
        from maisecrets import notification_pass
        value = "Zorblat-Quenn 7712 Ypsil"
        text = f"<task-notification>\n<summary>done {value}</summary>\n</task-notification>"
        payload = {"hook_event_name": "UserPromptSubmit", "session_id": "s1", **CLAUDE, "cwd": str(self.work),
                   "prompt": text}
        self.addCleanup(hooks._live_cache.clear)
        for ticket in (False, True):
            with self.subTest(ticket=ticket):
                released_values.remember_released(Vault(load_config()).backend, "s1",
                                             {KEY: (value, "https://x.example")})
                hooks._live_cache.clear()
                if ticket:
                    notification_pass.mark("s1", [text])
                with self.unreadable(released_values.RELEASED, 10**6), self.assertRaises(PermissionError):
                    hooks.user_prompt(payload)

    def test_a_store_index_counts_as_live_after_a_read_that_fails(self):
        from maisecrets.vault import INDEX
        Vault(load_config()).put("Quorblat-Venn 8813 Zipsil", "SECRET", "typed", session="s1")
        self.addCleanup(hooks._live_cache.clear)
        hooks._live_cache.clear()
        with self.unreadable(INDEX, 10**6):
            self.assertTrue(hooks._has_live({}))

    def test_a_read_that_fails_is_tried_again_only_until_the_deadline(self):
        for left, least, most in ((-1.0, 1, 1), (0.05, 1, 3), (None, 2, 26)):
            with self.subTest(left=left):
                reads = []

                def read_text(p, *a, **kw):
                    reads.append(p)
                    raise PermissionError(13, "held by another process")
                with mock.patch.object(Path, "read_text", read_text), self.assertRaises(PermissionError):
                    state_files._read_or_raise(released_values.RELEASED,
                                               None if left is None else time.monotonic() + left)
                self.assertTrue(least <= len(reads) <= most, len(reads))

    def test_a_half_written_client_config_is_read_again_and_is_never_one_without_servers(self):
        path = mcp_servers.claude_json()
        whole = path.read_text(encoding="utf-8")
        for half in (whole[:40], "[]", ""):
            path.write_text(half, encoding="utf-8")
            with self.assertRaises(OSError) as caught:
                mcp_servers._servers_or_raise(time.monotonic() + 0.1)
            self.assertEqual(caught.exception.filename, str(path), "the person can find the file")
        real = state_files._read_again
        with mock.patch.object(mcp_servers, "_read_again", side_effect=[whole[:40], whole] + [real(path, 0)] * 9):
            path.write_text(whole, encoding="utf-8")
            self.assertIn("demo", mcp_servers._servers_or_raise(), "the client finished its write")
        path.write_text("\ufeff" + whole, encoding="utf-8")       # an editor on Windows
        self.assertIn("demo", mcp_servers._servers_or_raise())

    def test_a_write_of_the_index_or_the_connectors_after_a_read_that_fails_changes_nothing(self):
        self.give()
        connectors = mcp_servers._connectors_file()
        connectors.parent.mkdir(parents=True, exist_ok=True)
        connectors.write_text('{"another profile": {"kept": {}}}', encoding="utf-8")
        for path, change in ((connectors, lambda: mcp_servers._write_connectors(lambda mine: None)),
                             (released_values.RELEASED, lambda: released_values.remember_released(
                                 mock.Mock(), "s2", {KEY: ("x@example.org", ORIGIN)}))):
            with self.subTest(path.name):
                before = path.read_bytes()
                with self.unreadable(path, 10**6), self.assertRaises(PermissionError):
                    change()
                self.assertEqual(path.read_bytes(), before)
                change()
                self.assertNotEqual(path.read_bytes(), before, "premise: the change writes the file")


class ExpireCommandTests(Base):
    def expire(self) -> tuple[int, str, str]:
        from maisecrets import cli
        later, out, err = time.time() + released_values.RELEASE_WINDOW + 10, io.StringIO(), io.StringIO()
        with mock.patch.object(released_values.time, "time", return_value=later), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.cmd_expire([])
        return rc, out.getvalue(), err.getvalue()

    def server_names(self) -> list:
        return [k for k in Vault().backend.keys() if k.startswith("_maisecrets_vrel_")]

    def test_the_expire_command_removes_an_expired_value_a_server_gave_and_counts_it(self):
        self.give()
        self.assertEqual(len(self.server_names()), 1, "premise: stored")
        rc, out, err = self.expire()
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("purged 1 expired set(s) of values a server gave", out)
        self.assertEqual(self.server_names(), [])
        self.assertFalse((HOME / "vault-refs" / "released.json").exists())

    def test_a_delete_the_store_refuses_is_reported_and_ends_with_1(self):
        self.give()
        self.give("s2")
        names = self.server_names()
        self.assertEqual(len(names), 2, "premise: two entries")
        backend_class = type(Vault().backend)
        real = backend_class.delete

        def refuse_one(this, name):
            if name == names[0]:
                raise RuntimeError("store refused the delete")
            return real(this, name)
        with mock.patch.object(backend_class, "delete", refuse_one):
            rc, out, err = self.expire()
        self.assertEqual(rc, 1)
        self.assertIn("purged 1 expired set(s) of values a server gave", out)
        self.assertIn("1 expired set(s) of values a server gave are still in the store", err)
        self.assertEqual(self.server_names(), [names[0]], "the refused one stays, indexed for the next sweep")
        left = json.loads((HOME / "vault-refs" / "released.json").read_text())
        self.assertEqual([i["name"] for items in left.values() for i in items], [names[0]])

    def test_a_store_that_does_not_answer_is_reported_in_either_sweep_and_ends_with_1(self):
        from maisecrets.home import CodedError
        backend_class = type(Vault().backend)

        def hang(this, name):
            raise CodedError("the store did not answer in 5 s", "store.timeout-keychain", "timeout")
        self.give()
        with mock.patch.object(backend_class, "delete", hang):
            rc, out, err = self.expire()
        self.assertEqual(rc, 1)
        self.assertIn("the sweep of the expired values a server gave stopped: the store did not answer", err)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(len(self.server_names()), 1, "kept for the next sweep")
        # the sweep of the stored values does not answer: the sweep of the server values runs all the same
        with mock.patch.object(Vault, "expire", side_effect=CodedError("no answer", "store.timeout-keychain",
                                                                       "timeout")):
            rc, out, err = self.expire()
        self.assertEqual(rc, 1)
        self.assertIn("the sweep of the expired stored values stopped: no answer", err)
        self.assertNotRegex(out, r"purged \S+ expired value\(s\)", "no count for a sweep that did not run")
        self.assertIn("purged 1 expired set(s) of values a server gave", out)
        self.assertEqual(self.server_names(), [])

    def test_nothing_a_server_gave_prints_only_the_stored_values_line(self):
        rc, out, err = self.expire()
        self.assertEqual((rc, out, err), (0, "purged 0 expired value(s)\n", ""))


class BoundedLockTests(Base):
    def test_the_lock_keeps_its_own_wait_for_every_other_step(self):
        lock = vault._lock_for(state_files.DIR / ".lock")
        with state_files._bounded(lock, time.monotonic() + 0.5):
            self.assertEqual(lock.depth, 1)
            with state_files._bounded(lock, time.monotonic() - 1):     # held already: a re-entry, no wait
                self.assertEqual(lock.depth, 2)
        self.assertEqual(lock.depth, 0)
        self.assertNotIn("LOCK_DEADLINE", vars(lock))

    def test_the_wait_ends_at_the_deadline(self):
        hold = ("import sys, time\ntry:\n import fcntl\n f = open(sys.argv[1], 'a+'); fcntl.flock(f, fcntl.LOCK_EX)\n"
                "except ImportError:\n import msvcrt\n f = open(sys.argv[1], 'a+'); f.seek(0)\n"
                " msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)\nprint('held', flush=True)\ntime.sleep(60)\n")
        path = state_files.DIR / ".lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        child = subprocess.Popen([sys.executable, "-c", hold, str(path)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.assertEqual(child.stdout.readline().strip(), "held")
        started = time.monotonic()
        with mock.patch.object(vault._Lock, "LOCK_DEADLINE", 30.0), self.assertRaises(LockTimeout), \
                state_files._bounded(vault._lock_for(path), time.monotonic() + 0.3):
            pass
        self.assertLess(time.monotonic() - started, 0.3 + 2.0, "the wait ends near the deadline of 0.3 s")


if __name__ == "__main__":
    unittest.main()
