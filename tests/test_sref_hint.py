"""#109: a gateway that offers Sensitive References and no login: the session start says once how to sign in.

The line comes from files only: the kept metadata answer (endpoints.json, read by mcp_servers.offers_sref) and the
login in the store. No request goes out for it.

Run: python3 -m unittest tests.test_sref_hint -v
"""
from __future__ import annotations

import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from maisecrets import mcp_servers, ner_health as H, server_net, sref_client as S, sref_hooks  # noqa: E402
from maisecrets.vault import JsonFileBackend  # noqa: E402

ORIGIN = "https://gw.example.test"
URL = ORIGIN + "/mcp"
SERVERS = {"team-gateway": URL, "other": "https://other.example.test/mcp"}
LINE = ("💡 maisecrets: the MCP server team-gateway (gw.example.test) can show you masked values on your screen. "
        "To allow it, type: /maisecrets sref login team-gateway")


def P(session: str, **extra) -> dict:
    return {"session_id": session, **extra}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.backend = JsonFileBackend()
        for f in (H.STATE, H._WARNED, mcp_servers.ENDPOINTS):
            f.unlink(missing_ok=True)
            self.addCleanup(f.unlink, missing_ok=True)
        self.addCleanup(S.forget, self.backend, ORIGIN)
        for target, value in (("maisecrets.mcp_servers.user_servers", SERVERS), ("maisecrets.cowork.active", False)):
            p = mock.patch(target, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def seen(self, offers: object = True, url: str = URL) -> None:
        """An offer in the file; note_offer writes it (OffersTests)."""
        mcp_servers.ENDPOINTS.parent.mkdir(parents=True, exist_ok=True)
        data = json.loads(mcp_servers.ENDPOINTS.read_text()) if mcp_servers.ENDPOINTS.exists() else {}
        data[url] = {"endpoint": None, "t": time.time(), "sref": offers}
        mcp_servers.ENDPOINTS.write_text(json.dumps(data))

    def lines(self, payload: dict, cfg: dict | None = None, codex: bool = False) -> list:
        return H.sref_hint_lines(cfg or {"backend": "jsonfile"}, payload, self.backend, codex=codex)


class OffersTests(Base):
    def test_the_metadata_answer_keeps_whether_it_names_sensitive_references(self):
        self.assertFalse(mcp_servers.offers_sref(URL), "never asked: nothing known")
        self.seen()
        self.assertTrue(mcp_servers.offers_sref(URL))
        self.assertFalse(mcp_servers.offers_sref(SERVERS["other"]))

    def test_a_record_without_a_plain_yes_is_no_offer(self):
        for offers in (None, "yes", 1):
            with self.subTest(offers=offers):
                self.seen(offers)
                self.assertFalse(mcp_servers.offers_sref(URL))

    def test_an_old_answer_is_no_offer(self):
        self.seen()
        with mock.patch.object(mcp_servers.time, "time", return_value=time.time() + mcp_servers.SREF_SEEN_KEEP + 60):
            self.assertFalse(mcp_servers.offers_sref(URL))


    def test_a_call_that_found_no_login_keeps_the_offer_for_the_next_start(self):
        ref = "sref:secret:" + "a" * 32
        for call in (lambda: sref_hooks.precheck({}, self.backend, [ref], "s1"),
                     lambda: self.assertRaises(S.Refused, sref_hooks.fetch, {}, self.backend, [ref], "s1",
                                               ("file", "x"))):
            mcp_servers.ENDPOINTS.unlink(missing_ok=True)
            with mock.patch("maisecrets.sref_notes.noted", return_value={f"⟦{ref}⟧": (ORIGIN, URL)}), \
                    mock.patch.object(S, "discover", return_value={"origin": ORIGIN}):
                call()
            self.assertTrue(mcp_servers.offers_sref(URL))
            self.assertEqual(self.lines(P("after-" + str(id(call)))), [LINE])

    def test_a_server_that_names_no_resolver_leaves_no_offer(self):
        ref = "sref:secret:" + "a" * 32
        with mock.patch("maisecrets.sref_notes.noted", return_value={f"⟦{ref}⟧": (ORIGIN, URL)}), \
                mock.patch.object(S, "discover", return_value=None):
            sref_hooks.precheck({}, self.backend, [ref], "s1")
        self.assertFalse(mcp_servers.offers_sref(URL))


class HintTests(Base):
    def test_once_per_session(self):
        self.seen()
        self.assertEqual(self.lines(P("s1")), [LINE])
        self.assertEqual(self.lines(P("s1")), [], "the same session: not again")
        self.assertEqual(self.lines(P("s2")), [LINE], "a new session hears it once")

    def test_no_line_without_an_offer(self):
        self.assertEqual(self.lines(P("s1")), [])
        self.seen(None)
        self.assertEqual(self.lines(P("s1")), [])

    def test_no_line_with_a_login(self):
        self.seen()
        S._keep(self.backend, ORIGIN, {"refresh": "r-synthetic", "access": "a-synthetic", "scope": "x",
                                       "expires": time.time() + 3600})
        self.assertEqual(self.lines(P("s1")), [])

    def test_the_setting_turns_it_off_for_one_server(self):
        self.seen()
        cfg = {"backend": "jsonfile", "sref_hint_off": ["team-gateway"]}
        self.assertEqual(self.lines(P("s1"), cfg), [])
        cfg = {"backend": "jsonfile", "sref_hint_off": ["other"]}
        self.assertEqual(self.lines(P("s1"), cfg), [LINE])

    def test_the_name_source_gateway_gets_its_own_line_only(self):
        # start_line names the missing login of the gateway that is the name source: no second line for it
        self.seen()
        cfg = {"backend": "jsonfile", "remote_detector": {"url": ORIGIN, "gateway": ORIGIN, "gateway_url": URL}}
        self.assertEqual(self.lines(P("s1"), cfg), [])

    def test_only_where_a_person_sees_it(self):
        self.seen()
        self.assertEqual(self.lines(P("s1", agent_id="a1")), [], "a subagent")
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "sdk-py"}):
            self.assertEqual(self.lines(P("s2")), [], "a headless run")
        with mock.patch("maisecrets.cowork.active", return_value=True):
            self.assertEqual(self.lines(P("s3")), [], "Cowork: a login there lasts one task")
        self.assertEqual(self.lines(P("s1")), [LINE], "not claimed by the runs that did not show it")

    def test_one_line_per_gateway_and_none_for_a_name_that_is_no_word(self):
        self.seen()
        servers = {"team-gateway": URL, "team-gateway-2": ORIGIN + "/other", "my gateway": URL}
        with mock.patch("maisecrets.mcp_servers.user_servers", return_value=servers):
            self.seen(url=ORIGIN + "/other")
            reads = []
            with mock.patch.object(S, "logged_in", side_effect=lambda b, o: reads.append(o) or False):
                self.assertEqual(self.lines(P("s1")), [LINE], "one origin, one login, one line")
            self.assertEqual(reads, [ORIGIN], "one store read per gateway: each is a keychain call")
        with mock.patch("maisecrets.mcp_servers.user_servers", return_value={"my gateway": URL}):
            self.assertEqual(self.lines(P("s2")), [], "a name with a space cannot go into the command")

    def test_codex_reads_the_codex_server_list(self):
        # the session start sets the client later; the hint sets it itself (review of #109)
        from maisecrets import mcp_servers
        mcp_servers.use_client("claude")
        self.addCleanup(mcp_servers.use_client, "claude")
        seen = []
        with mock.patch("maisecrets.mcp_servers.user_servers",
                        side_effect=lambda: seen.append(mcp_servers.is_codex()) or {}), \
                mock.patch("maisecrets.settings.person_sees_hook_lines", return_value=True):
            self.lines(P("s1"), codex=True)
        self.assertEqual(seen, [True])

    def test_codex_gets_its_prompt_form(self):
        self.seen()
        with mock.patch("maisecrets.settings.person_sees_hook_lines", return_value=True):
            self.assertEqual(self.lines(P("s1"), codex=True),
                             [LINE.replace("/maisecrets sref login", "maisecrets: sref login")])

    def test_no_request_goes_out_for_the_hint(self):
        self.seen()

        def no_request(*a, **kw):
            raise AssertionError("a request went out for the hint")
        with mock.patch.object(server_net, "_request", no_request), mock.patch.object(S, "_get_json", no_request), \
                mock.patch("urllib.request.urlopen", no_request), mock.patch("http.client.HTTPSConnection", no_request):
            self.assertEqual(self.lines(P("s1")), [LINE])


class SessionStartTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "run.sh: the session start of a POSIX launcher")
    def test_the_session_start_shows_the_line_once(self):
        import subprocess
        import tempfile
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            store = home / "store"
            (store / "vault-refs").mkdir(parents=True)
            (store / "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True}))
            (store / ".announced").write_text("x\n")          # not the first start: no welcome
            (store / "vault-refs" / "endpoints.json").write_text(json.dumps(
                {URL: {"endpoint": None, "t": time.time(), "sref": True}}))
            (home / ".claude.json").write_text(json.dumps({"mcpServers": {"team-gateway": {"type": "http",
                                                                                           "url": URL}}}))
            env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "CODEX_"))}
            env.update({"HOME": str(home), "MAISECRETS_" + "HOME": str(store), "PYTHONDONTWRITEBYTECODE": "1",
                        "CLAUDECODE": "1"})

            def start() -> str:
                r = subprocess.run(["bash", str(root / "hooks" / "run.sh"), "session-" + "start"],
                                   input=json.dumps({"session_id": "S-start", "hook_event_name": "SessionStart"}),
                                   capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                return json.loads(r.stdout).get("systemMessage", "")
            self.assertIn(LINE, start())
            self.assertNotIn("can show you masked values", start(), "once per session")


if __name__ == "__main__":
    unittest.main()
