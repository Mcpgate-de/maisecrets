"""/maisecrets:ner at a glance (maisecrets/ner_view.py): a head line, one short line per check with the marks and the
arrow column of /maisecrets:status, the details under `all`; and the arguments of the command: an argument it does not
know is answered and changes nothing, a server name of the person's configuration sets the gateway source.

Run: python3 -m unittest tests.test_ner_view -v
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import cli, hooks, ner_gateway, ner_setup, ner_view, remote_layer, settings  # noqa: E402
from maisecrets.detection import remote  # noqa: E402
from maisecrets.vault import HOME, load_config  # noqa: E402
import _hygiene  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402

TEST_CONFIG = {"backend": "jsonfile", "allow_plaintext_store": True}
CONFIG = Path(HOME, "config.json")
GW = "https://gw.example.com"
SERVERS = {"team-gateway": GW + "/mcp", "other": "https://other.example.org/mcp"}
TODAY = {"gateway": 40, "rules": 2, "why:too_long": 2}


def tearDownModule():  # noqa: N802 - unittest hook
    CONFIG.write_text(json.dumps(TEST_CONFIG))
    _hygiene.assert_pristine()


def _reset(**user) -> None:
    CONFIG.write_text(json.dumps({**TEST_CONFIG, **user}))


def _prompt(text: str, client: dict = CLAUDE) -> dict:
    return hooks.user_prompt({"prompt": text, "session_id": "S1", **client})


def _conf() -> dict:
    return load_config().get("remote_detector")


class _Det:
    def __init__(self, status):
        self.st = status

    def ask(self, text, spans):
        return [], self.st


def _gateway(answers=True, why="", doc=None, cause=""):
    """The gateway source without a gateway: the detector of the login and the status document, as the report meets
    them. `cause`: what the detector records when it gives none (ner_gateway.LAST)."""
    det = None if why else _Det(remote.RemoteStatus("hf", "", "ok" if answers else "unavailable",
                                                    "" if answers else "busy", ms=202.4))
    doc = doc if doc is not None else {"quota": {"requests_left": 58, "requests_per_minute": 60}}

    def from_config(*_a, **_k):
        ner_gateway.LAST["cause"] = cause
        return det, why
    return (mock.patch.object(remote_layer, "from_config", side_effect=from_config,
                              return_value=(det, why)),
            mock.patch.object(ner_gateway, "status", return_value=(doc, "")),
            mock.patch.object(ner_setup, "gateway_server", return_value="team-gateway"))


class ViewTests(unittest.TestCase):
    def setUp(self):
        _reset()
        counts = mock.patch.object(ner_setup, "today_counts", return_value=dict(TODAY))
        counts.start()
        self.addCleanup(counts.stop)

    def render(self, conf, show_all=False, client="claude"):
        return ner_view.render(conf, 0.0, show_all, client)

    def test_off_is_one_line_and_how_to_turn_it_on(self):
        code, lines = self.render(None)
        self.assertEqual(code, 0)
        self.assertEqual(lines, ["names: off (the rules alone: in a tool result a name after a label such as "
                                 "name:, in a prompt none)",
                                 "to turn it on: /maisecrets ner local (a container on this computer, about 690 MB), "
                                 "url URL (a service of your team) or gateway URL (your MCP gateway)"])
        self.assertEqual(self.render(None, client="codex")[1][1],
                         "to turn it on: maisecrets: ner local (a container on this computer, about 690 MB), url URL "
                         "(a service of your team) or gateway URL (your MCP gateway)")

    def test_the_gateway_fits_on_one_screen(self):
        conf = ner_setup.updated({}, "gateway:" + GW + "/mcp")
        a, b, c = _gateway()
        with a, b, c:
            code, lines = self.render(conf)
        self.assertEqual(code, 0)
        self.assertEqual(lines, [
            "names: gateway gw.example.com · answers (202 ms) with your login", "",
            " ✓ source      gateway (tool results; prompts with the maisecrets mod)",
            " ✓ login       has the name scope",
            " ✓ quota       58 of 60 requests this minute",
            " ✓ today       40 of 42 texts checked by the service, 2 rules alone", "",
            "all details: /maisecrets ner all"])
        self.assertTrue(all(len(x) <= 80 for x in lines))

    def test_the_gateway_row_says_whether_long_texts_go_in_pieces(self):
        # #105: the gateway announces `ner_pieces`; an older gateway keeps the rules alone above max_chars
        conf = ner_setup.updated({}, "gateway:" + GW + "/mcp")
        for pieces, row in ((True, " \u2713 long texts  checked in pieces"),
                            (False, " \u2013 long texts  over 20,000 chars: rules alone")):
            with self.subTest(pieces=pieces):
                a, b, c = _gateway()
                det = a.kwargs["return_value"][0]
                det.pieces, det.max_chars, det.timeout = pieces, 20000, 3.0
                with a, b, c:
                    _code, lines = self.render(conf)
                self.assertEqual(lines[4], row, lines)
                self.assertTrue(all(len(x) <= 80 for x in lines))
        # #105: more than one piece at once is named; one is the row of before
        self.assertEqual(ner_view._gateway_checks({"login": "ok", "pieces": True, "parallel": 2}, "claude")[1].fact,
                         "checked in pieces, 2 at once")
        self.assertEqual(ner_view._gateway_checks({"login": "ok", "pieces": True, "parallel": 1}, "claude")[1].fact,
                         "checked in pieces")

    def test_the_view_says_when_the_persons_timeout_replaces_the_gateways_deadline(self):
        conf = {**ner_setup.updated({}, "gateway:" + GW + "/mcp"), "timeout_ms": 900}
        for announced, row in ((5400, " ! wait        timeout_ms 900 ms, gateway 5,400  \u2192  remove timeout_ms"),
                               (600, " \u2713 wait        timeout_ms 900 ms, gateway 600"), (None, None)):
            with self.subTest(announced=announced):
                a, b, c = _gateway()
                det = a.kwargs["return_value"][0]
                det.pieces, det.max_chars, det.timeout, det.gateway_deadline_ms = True, 20000, 0.9, announced
                with a, b, c:
                    _code, lines = self.render(conf)
                waits = [x for x in lines if "wait " in x]
                self.assertEqual(waits, [row] if row else [], lines)

    def test_a_gateway_without_the_name_scope_exits_4_and_names_the_login(self):
        conf = ner_setup.updated({}, "gateway:" + GW)
        a, b, c = _gateway(why="the login lacks the name scope; the person runs /maisecrets:sref login once more",
                           cause="no_scope")
        with a, b, c:
            code, lines = self.render(conf)
            self.assertEqual(code, 4)
            self.assertIn(" ✗ login       lacks the name scope  →  /maisecrets sref login team-gateway",
                          lines)
            self.assertIn("needs a login with the name scope", lines[0])
            code, lines = self.render(conf, client="codex")
        self.assertIn("→  maisecrets: sref login team-gateway", "\n".join(lines))
        self.assertEqual(lines[-1], "all details: maisecrets: ner all")

    def test_a_low_quota_and_a_busy_gateway_are_named(self):
        conf = ner_setup.updated({}, "gateway:" + GW)
        a, b, c = _gateway(answers=False, doc={"quota": {"requests_left": 2, "requests_per_minute": 60}})
        with a, b, c:
            code, lines = self.render(conf)
        self.assertEqual(code, 1)
        text = "\n".join(lines)
        self.assertIn("! quota       2 of 60 requests this minute", text)
        self.assertIn("✗ gateway     no result (busy)", text)
        self.assertIn("gives no result", lines[0])

    def test_the_local_service_shows_service_image_and_load(self):
        conf = {"url": ner_setup.LOCAL_URL, "format": "hf"}
        facts = {"local": True, "answers": True, "probe": "the service: answers (12 ms), model m, types PER",
                 "proof": "ok", "tool": "docker", "image": ("behind", "v2.0.3800", "v2.0.3916"),
                 "load": "load: 4 workers, 25 % in use, 0 waiting, CPU 3 % of 2 cores"}

        def report(conf, wait=0.0, facts_out=None):
            facts_out.update(facts)
            return 0, ["names from a service: (details)", "start: x", "login: y"]
        with mock.patch.object(ner_setup, "report", side_effect=report):
            code, lines = self.render(conf)
            self.assertEqual(code, 0)
            self.assertEqual(lines[:6], [
                "names: local 127.0.0.1:8765 · answers (12 ms)", "",
                " ✓ source      local (tool results; prompts with the maisecrets mod)",
                " ✓ service     answers, proves its secret",
                " ! image       v2.0.3800, behind the pin  →  a new session updates it",
                " ✓ load        4 workers, 25 % in use"])
            # the details: the lines of the report, without those the checks already say
            code, lines = self.render(conf, show_all=True)
        self.assertEqual(lines[-2:], ["Details", "names from a service: (details)"])

    def test_the_local_service_not_running_exits_3(self):
        conf = {"url": ner_setup.LOCAL_URL, "format": "hf"}
        with mock.patch.object(ner_setup, "probe", return_value=(False, "the service: does not answer")), \
                mock.patch.object(ner_setup.shutil, "which", side_effect=lambda n: "/x/docker" if n == "docker"
                                  else None):
            code, lines = self.render(conf)
        self.assertEqual(code, 3)
        self.assertEqual(lines[0], "names: local 127.0.0.1:8765 · does not answer")
        self.assertIn(" ✗ service     not running  →  /maisecrets ner local (docker)", lines)

    def test_a_url_shows_whether_it_is_reachable(self):
        conf = {"url": "http://10.0.0.5:8765/", "format": "hf", "allow_network": True}
        with mock.patch.object(ner_setup, "probe", return_value=(True, "the service: answers (9 ms), model m")), \
                mock.patch("maisecrets.ner_metrics.load_line", return_value="load: no load data (none)"):
            code, lines = self.render(conf)
        self.assertEqual(code, 0)
        self.assertEqual(lines[:4], ["names: url 10.0.0.5:8765 · answers (9 ms)", "",
                                     " ✓ source      url (tool results; prompts with the maisecrets mod)",
                                     " ✓ reachable   answers (9 ms)"])
        with mock.patch.object(ner_setup, "probe", return_value=(False, "the service: does not answer (URLError)")):
            code, lines = self.render(conf)
        self.assertEqual(code, 1)
        self.assertIn(" ✗ reachable   does not answer (URLError)  →  check the address with its team", lines)

    def test_all_shows_the_details(self):
        conf = ner_setup.updated({}, "gateway:" + GW)
        a, b, c = _gateway()
        with a, b, c:
            code, lines = self.render(conf, show_all=True)
        self.assertEqual(code, 0)
        i = lines.index("Details")
        self.assertTrue(lines[i + 1].startswith("names from a service: the gateway https://gw.example.com"))
        self.assertTrue(any(x.startswith("load: your quota this minute: 58 of 60") for x in lines[i:]))
        self.assertNotIn("all details: /maisecrets ner all", lines)

    def test_today_is_a_warn_only_for_a_notable_share(self):
        for counts, state in (({"gateway": 40, "rules": 9, "why:too_long": 9}, "ok"),       # under RULES_MIN
                              ({"gateway": 400, "rules": 60, "why:too_long": 60}, "ok"),    # under RULES_SHARE
                              ({"gateway": 2, "rules": 199, "why:too_long": 197, "why:timeout": 2}, "warn"),
                              ({}, "n/a")):
            with self.subTest(counts=counts), mock.patch.object(ner_setup, "today_counts", return_value=counts):
                self.assertEqual(ner_view.today_check().state, state)
        with mock.patch.object(ner_setup, "today_counts", return_value={"gateway": 2, "rules": 199,
                                                                        "why:too_long": 197}):
            self.assertEqual(ner_view.today_check().fact, "199 of 201 texts rules alone (197 too long)")

    def test_today_names_the_share_from_the_line_cache(self):
        with mock.patch.object(ner_setup, "today_counts", return_value={"local": 10, "chars": 8000, "cached": 2000}):
            self.assertEqual(ner_view.today_check().fact,
                             "10 of 10 texts checked by the service, line cache: 25 % of the characters not sent")
        with mock.patch.object(ner_setup, "today_counts", return_value={"gateway": 2, "rules": 199, "chars": 100,
                                                                        "cached": 10, "why:too_long": 197}):
            check = ner_view.today_check()
            self.assertEqual((check.state, check.fact), ("warn", "199 of 201 texts rules alone (197 too long), "
                                                                  "line cache: 10 % of the characters not sent"))
        with mock.patch.object(ner_setup, "today_counts", return_value={"local": 10, "chars": 8000}):
            self.assertNotIn("line cache", ner_view.today_check().fact)

    def test_the_command_prints_the_view_and_all(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.cmd_ner([]), 0)
        self.assertTrue(buf.getvalue().startswith("names: off (the rules alone: "))
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.cmd_ner(["all"])
        self.assertIn("\nDetails\n", buf.getvalue())


class ArgumentTests(unittest.TestCase):
    def setUp(self):
        _reset()
        servers = mock.patch("maisecrets.mcp_servers.user_servers", return_value=dict(SERVERS))
        servers.start()
        self.addCleanup(servers.stop)

    def test_an_argument_it_does_not_know_is_answered_and_changes_nothing(self):
        before = CONFIG.read_text()
        for text, client in (("/maisecrets:ner phase-gateway", CLAUDE), ("/maisecrets:ner turn it on please", CLAUDE),
                             ("maisecrets: ner phase-gateway", CODEX)):
            with self.subTest(text=text):
                out = _prompt(text, client)
                self.assertEqual(out.get("decision"), "block", out)
                self.assertIn("does not know", out["reason"])
                self.assertIn("gateway NAME", out["reason"])
                self.assertIn("Nothing was changed", out["reason"])
                self.assertEqual(CONFIG.read_text(), before)
        self.assertIn(". maisecrets: ner takes: local", _prompt("maisecrets: ner phase-gateway", CODEX)["reason"])

    def test_all_and_no_argument_change_nothing_and_reach_the_command(self):
        for text in ("/maisecrets:ner", "/maisecrets:ner all", "/maisecrets:ner ALL", "maisecrets: ner all"):
            with self.subTest(text=text):
                self.assertIsNone(settings.parse_prompt(text))
        # a question that starts like the Codex form is text for the AI
        self.assertIsNone(settings.parse_prompt("maisecrets: ner is it on?"))
        self.assertIsNone(settings.parse_prompt("maisecrets: ner what does it do"))

    def test_a_server_name_after_gateway_or_alone_sets_the_gateway_source(self):
        for text, client in (("/maisecrets:ner gateway team-gateway", CLAUDE), ("/maisecrets:ner team-gateway", CLAUDE),
                             ("maisecrets: ner team-gateway", CODEX)):
            with self.subTest(text=text):
                _reset()
                out = _prompt(text, client)
                said = json.dumps(out)
                self.assertIn("maisecrets: done. Names are now found by the gateway gw.example.com.", said)
                # the client of the prompt decides what the answer says about typed prompts (field case 2026-12-10)
                want = ("in Codex the prompts you type keep the rules alone" if client is CODEX
                        else "the prompts you type, where the maisecrets mod rewrites them in Claude Code")
                self.assertIn(want, said)
                self.assertEqual(_conf()["gateway"], GW)
                self.assertEqual(_conf()["gateway_url"], GW + "/mcp")

    def test_an_unknown_server_name_after_gateway_is_answered(self):
        out = _prompt("/maisecrets:ner gateway no-such-server")
        self.assertEqual(out.get("decision"), "block")
        self.assertIn("no MCP server of that name (it has: other, team-gateway)", out["reason"])
        self.assertFalse(_conf())

    def test_a_keyword_is_never_taken_as_a_server_name(self):
        with mock.patch("maisecrets.mcp_servers.user_servers", return_value={"gateway": GW, "all": GW, "url": GW}):
            for text in ("/maisecrets:ner gateway", "/maisecrets:ner url"):
                with self.subTest(text=text):
                    # a keyword without its value: the answer names what is missing (UX test, 2026-11-17)
                    reason = _prompt(text)["reason"]
                    self.assertIn(" needs ", reason)
                    self.assertNotIn("Your servers: all", reason, "a keyword is no server name to offer")
                    self.assertFalse(_conf())
            self.assertIsNone(settings.parse_prompt("/maisecrets:ner all"))

    def test_a_trailing_slash_sets_the_same_gateway(self):
        a = ner_setup.updated({}, "gateway:https://gw.example.com")
        b = ner_setup.updated({}, "gateway:https://gw.example.com/")
        self.assertEqual({k: v for k, v in a.items() if k != "gateway_url"},
                         {k: v for k, v in b.items() if k != "gateway_url"})
        self.assertEqual(a["gateway"], GW)
        _prompt("/maisecrets:ner gateway https://gw.example.com/")
        with_slash = _conf()
        _prompt("/maisecrets:ner gateway https://gw.example.com")
        self.assertEqual(with_slash["gateway"], _conf()["gateway"])
        self.assertEqual(with_slash["url"], _conf()["url"])
        self.assertEqual(ner_setup.describe(with_slash), ner_setup.describe(_conf()))

    def test_a_tool_call_that_carries_a_server_name_alone_is_refused(self):
        for command in ("codex exec 'maisecrets: ner team-gateway'", 'claude -p "/maisecrets:ner team-gateway"',
                        "echo /maisecrets:ner team-gateway"):
            with self.subTest(command=command):
                self.assertTrue(settings.IN_A_COMMAND_RE.search(command))
        for command in ("claude -p '/maisecrets:ner all'", "bash run.sh ner all", "grep -n 'maisecrets:ner' x"):
            with self.subTest(command=command):
                self.assertFalse(settings.IN_A_COMMAND_RE.search(command))

    def test_the_answer_lists_the_forms_of_the_argument_hint(self):
        hint = re.search(r'argument-hint: "\[(.*)\]"', (ROOT / "commands" / "ner.md").read_text()).group(1)
        for word in ("local", "url URL", "gateway NAME", "all", "off"):
            self.assertIn(word, hint)
