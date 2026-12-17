"""A resolver login serves the MCP server it was made for (#218), and the answers of the contract have their own words
(#219). The fake gateway is harness/sref_server.py.

Run: python3 -m unittest tests.test_a_login_belongs_to_its_server -v
"""
from __future__ import annotations

import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import test_sref_client as T  # noqa: E402
from maisecrets import sref_client as S  # noqa: E402

REF = "sref:secret:" + "a" * 32


@unittest.skipUnless(T.HAS_OPENSSL and os.name != "nt", "openssl on POSIX")
class Base(unittest.TestCase):
    setUp = T.SrefClientTests.setUp
    browser = T.SrefClientTests.browser
    login = T.SrefClientTests.login

    def other(self, **ends) -> dict:
        """The record of another MCP URL on the same origin, with endpoints of its own."""
        return {**self.found, "path": "/tenant-b/mcp", **ends}

    def record(self) -> dict:
        return S._load(self.backend, self.found["origin"])

    def expire(self) -> None:
        S._keep(self.backend, self.found["origin"], {**self.record(), "expires": time.time() - 5})


class BindingTests(Base):
    def test_another_server_of_the_host_gets_no_token(self):
        self.login()
        origin, sent = self.found["origin"], []
        real = S._request

        def watch(cfg, method, url, headers, *a, **kw):
            sent.append(url)
            return real(cfg, method, url, headers, *a, **kw)
        ner = {"endpoint": origin + "/b/ner", "scope": "x"}
        with mock.patch.object(S, "_request", watch):
            for ends in ({"resolve": origin + "/b/resolve"}, {"token": origin + "/b/token"}, {"ner": ner},
                         {"deposit": {"deposit_endpoint": origin + "/b/deposit"}}, {"pairing": origin + "/b/pair"},
                         {"token_check": origin + "/b/check"}):
                with self.subTest(ends), self.assertRaisesRegex(S.Refused, "belongs to another MCP server"):
                    S.resolve(self.cfg, self.backend, self.other(**ends), [REF], "local_file", "x")
        self.assertEqual(sent, [])

    def test_another_server_renews_no_login(self):
        self.login()
        self.expire()
        before = self.record()
        with self.assertRaisesRegex(S.Refused, "belongs to another MCP server"):
            S._refresh_locked(self.cfg, self.backend, self.other(token=self.found["origin"] + "/b/token"), None,
                              time.monotonic() + 5)
        self.assertEqual(self.record(), before)
        self.assertEqual(len(self.srv.refreshes), 0)

    def test_a_second_url_of_the_same_gateway_uses_the_login(self):
        self.login()
        self.srv.values[REF] = "value-one"
        self.assertEqual(S.resolve(self.cfg, self.backend, self.other(), [REF], "local_file", "x"), {REF: "value-one"})
        self.expire()
        S._refresh_locked(self.cfg, self.backend, self.other(), None, time.monotonic() + 5)
        self.assertEqual(self.record()["server"][0], "/mcp", "the login stays with the server it was made for")

    def test_the_own_server_may_move_its_endpoints(self):
        self.login()
        moved = {**self.found, "pairing": self.found["origin"] + "/new/pairing"}
        self.srv.values[REF] = "value-one"
        self.assertEqual(S.resolve(self.cfg, self.backend, moved, [REF], "local_file", "x"), {REF: "value-one"})
        self.expire()
        S._refresh_locked(self.cfg, self.backend, moved, None, time.monotonic() + 5)
        self.assertEqual(self.record()["server"], S._server_of(moved))

    def test_a_login_of_an_older_version_stays_and_is_bound_at_its_renewal(self):
        self.login()
        old = self.record()
        del old["server"]
        S._keep(self.backend, self.found["origin"], old)
        self.srv.values[REF] = "value-one"
        self.assertEqual(S.resolve(self.cfg, self.backend, self.found, [REF], "local_file", "x"), {REF: "value-one"})
        self.expire()
        S._refresh_locked(self.cfg, self.backend, self.found, None, time.monotonic() + 5)
        self.assertEqual(self.record()["server"], S._server_of(self.found))


class TokenCheckTests(Base):
    def check(self) -> str:
        return S.login_check(self.cfg, self.backend, self.found, time.monotonic() + 5)

    def test_the_check_asks_the_token_check_and_resolves_nothing(self):
        self.login()
        with mock.patch.object(S, "_CHECK_BODY", None):
            self.assertEqual(self.check(), "yes")
        self.assertEqual((self.srv.token_checks, self.srv.resolved), (1, []))

    def test_a_login_of_another_server_is_named_so_and_asks_nothing(self):
        self.login()
        checks = self.srv.token_checks
        got = S.login_check(self.cfg, self.backend, self.other(token_check=self.found["origin"] + "/b/check"),
                            time.monotonic() + 5)
        self.assertEqual((got, self.srv.token_checks), ("other", checks))
        self.assertTrue(S.logged_in(self.backend, self.found["origin"]))

    def test_a_person_the_gateway_blocks_is_not_called_signed_in(self):
        self.login()
        for answer in ((403, {"error": "not_enabled"}), (403, {"error": "insufficient_scope"}),
                       (429, {"error": "quota_exceeded"}), (503, {})):
            with self.subTest(answer):
                self.srv.check_answer = answer
                self.assertEqual(self.check(), "unknown")
                self.assertTrue(S.logged_in(self.backend, self.found["origin"]))

    def test_a_gateway_without_a_token_check_is_asked_as_before(self):
        self.srv.token_check = False
        self.found = S.discover(self.cfg, self.srv.url + "/mcp")
        self.assertIsNone(self.found["token_check"])
        self.login()
        self.assertEqual(self.check(), "yes")
        self.assertEqual(self.srv.token_checks, 0)
        with mock.patch.object(S, "_post", return_value=(403, {"error": "not_enabled"})):
            self.assertEqual(self.check(), "unknown")

    def test_a_token_check_on_another_origin_is_not_asked(self):
        self.login()
        self.found = {**self.found, "token_check": "https://other.example/check"}
        self.assertEqual(self.check(), "yes")
        self.assertEqual(self.srv.token_checks, 0)


class WordsTests(Base):
    def test_a_failed_audit_says_that_nothing_was_released(self):
        with mock.patch.object(S, "_post", return_value=(503, {"error": "audit_unavailable", "blocked": False})), \
                self.assertRaisesRegex(S.Refused, "could not write its audit record, so it released no value"):
            S.resolve(self.cfg, self.backend, self.found, [REF], "local_file", "x")

    def test_too_many_proofs_say_to_wait(self):
        with mock.patch.object(S, "_post", return_value=(429, {"error": "quota_exceeded"})), \
                self.assertRaisesRegex(S.Refused, "too many proofs in a short time"):
            S.pairing_proof(self.cfg, self.backend, self.found, "n" * 43)


@unittest.skipUnless(T.HAS_OPENSSL and os.name != "nt", "openssl on POSIX")
class DeviceBindingTests(unittest.TestCase):
    """A waiting device code and its client belong to the MCP server that started them (Gate B of #218)."""
    setUp = T.DeviceLoginTests.setUp
    deadline = T.DeviceLoginTests.deadline
    due = T.DeviceLoginTests.due

    def other(self) -> dict:
        return {**self.found, "path": "/tenant-b/mcp", "token": self.origin + "/b/token"}

    def test_the_code_of_another_server_is_not_asked_for(self):
        S.device_start(self.cfg, self.backend, self.found, self.deadline())
        self.due()
        self.assertEqual(S.device_poll(self.cfg, self.backend, self.other(), self.deadline()), (S.DEVICE_NONE, 0))
        self.assertFalse(S._code_waits(self.backend, self.other(), time.time()))
        self.assertEqual(self.srv.device_polls, 0)
        self.assertTrue(S._code_waits(self.backend, self.found, time.time()))

    def test_a_code_still_waits_when_the_own_server_moves_its_endpoints(self):
        S.device_start(self.cfg, self.backend, self.found, self.deadline())
        moved = {**self.found, "token": self.origin + "/v2/token"}
        self.assertTrue(S._code_waits(self.backend, moved, time.time()))

    def test_a_code_of_an_older_version_is_not_asked_for(self):
        S.device_start(self.cfg, self.backend, self.found, self.deadline())
        rec = S.device_pending(self.backend, self.origin)
        S._device_keep(self.backend, self.origin, {k: v for k, v in rec.items() if k != "server"})
        self.due()
        self.assertEqual(S.device_poll(self.cfg, self.backend, self.found, self.deadline()), (S.DEVICE_NONE, 0))
        self.assertEqual(self.srv.device_polls, 0)

    def test_another_server_registers_a_client_of_its_own(self):
        S.device_start(self.cfg, self.backend, self.found, self.deadline())
        first = S.device_pending(self.backend, self.origin)["client_id"]
        S.device_start(self.cfg, self.backend, self.found, self.deadline())
        self.assertEqual(S.device_pending(self.backend, self.origin)["client_id"], first, "the own server reuses it")
        S.device_start(self.cfg, self.backend, {**self.found, "path": "/tenant-b/mcp",
                                                "resolve": self.origin + "/b/resolve"}, self.deadline())
        self.assertNotEqual(S.device_pending(self.backend, self.origin)["client_id"], first)


class ServedTests(Base):
    def test_status_does_not_call_a_login_of_another_server_its_own(self):
        self.login()
        self.assertTrue(S.serves(self.backend, self.found))
        self.assertFalse(S.serves(self.backend, self.other(resolve=self.found["origin"] + "/b/resolve")))

    def test_the_command_child_names_each_refusal_of_the_client(self):
        import inspect

        from maisecrets import hooks
        # each Refused of the client says why (the login of another server too), never the text of another error;
        # the child runs: a key that no result of the session shows is refused with its reason
        import tempfile
        d = tempfile.mkdtemp()
        fifo = os.path.join(d, "f")
        sref = {"key": "SREF_x1", "session": "s-probe", "program": "cat", "command": "cat x", "cwd": d,
                "around": [], "client": "codex"}
        self.assertTrue(hooks._serve_value_later(fifo, "", seconds=10, sref=sref))
        with open(fifo, encoding="utf-8") as fh:
            got = fh.read()
        self.assertTrue(got.startswith(hooks.SREF_REFUSED) and len(got) > len(hooks.SREF_REFUSED), got[:80])
        self.assertIn("isinstance(e, Refused)", inspect.getsource(hooks._serve_value_later))

    def test_a_discovery_cached_before_the_server_binding_is_asked_again(self):
        from maisecrets import ner_gateway
        old = {k: v for k, v in self.found.items() if k != "path"}
        with mock.patch.object(ner_gateway, "_cached", return_value=old), \
                mock.patch.object(S, "discover", return_value=self.found) as asked:
            self.assertEqual(ner_gateway.found_for(self.cfg, self.found["origin"], "u", time.monotonic() + 5)["path"],
                             self.found["path"])
        asked.assert_called_once()


if __name__ == "__main__":
    unittest.main()
