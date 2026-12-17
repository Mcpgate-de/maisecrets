"""A name check whose setup ran out of time records how long the setup took and the step that used the time (#207).

ner.log wrote such a line with 0 ms and no step, so three field cases of 2026-12-16 could not say whether the
gateway or the computer was slow. Now the line carries the setup's time, the step that took the most time
(discovery, login, token) and the cause the gateway path named. The real gateway setup runs (ner_gateway.detector)
with fake steps that wait: no network.

Run: python3 -m unittest tests.test_ner_log_setup_step -v
"""
from __future__ import annotations

import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import ner_gateway, ner_setup, remote_layer, sref_client  # noqa: E402

URL = "https://gw.example.org/mcp"
CFG = {"remote_detector": {"url": URL, "gateway": True, "allow_network": True}}
FOUND = {"ner": {"scope": "ner", "endpoint": "https://gw.example.org/ner", "max_chars": 20000}}


def last_line() -> dict:
    return json.loads(ner_setup._log_path().read_text(encoding="utf-8").splitlines()[-1])


class SetupStepTests(unittest.TestCase):
    def setUp(self):
        path = ner_setup._log_path()
        if path.exists():
            path.unlink()

    def gateway(self, discovery=0.0, login=0.0, token=0.0, logged_in=True, token_error=None,
                discovery_times_out=False):
        """The real gateway setup; each step waits the seconds given. Patches end with the test."""
        def found_for(cfg, origin, url, deadline):
            time.sleep(discovery)
            if discovery_times_out and time.monotonic() >= deadline:
                sref_client.DISCOVERY.update(why="timeout")    # as server_net._request does at a passed deadline
                return None
            return FOUND

        def load(backend, origin, deadline):
            time.sleep(login)
            return {"refresh": "r", "scope": "ner"} if logged_in else {}

        def access(cfg, backend, found, deadline):
            time.sleep(token)
            if token_error is not None:
                raise token_error
            return "test-token-" + "a" * 24              # a token RemoteDetector takes: a detector comes back
        for target, name, value in ((ner_gateway, "found_for", found_for),
                                    (sref_client, "_load_or_refuse", load),
                                    (sref_client, "_access", access)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("maisecrets.vault.make_backend", lambda cfg: object())
        p.start()
        self.addCleanup(p.stop)

    def prompt(self, budget: float):
        remote_layer._prepare(CFG, ["a short text"], lambda s: [], kind="prompt", deadline=time.monotonic() + budget)
        return last_line()

    def test_a_slow_token_step_is_named(self):
        self.gateway(token=0.15, token_error=sref_client.Renewing("the renewal ran out of time"))
        line = self.prompt(0.05)
        self.assertEqual((line["source"], line["why"]), ("rules", "timeout"), "premise: the rules alone, late")
        self.assertGreaterEqual(line["ms"], 100, "the setup's own time, not 0")
        self.assertEqual((line.get("step"), line.get("cause")), ("token", "slow"))

    def test_a_slow_store_read_is_not_counted_against_the_token(self):
        # Gate B of #207: the login step used the time, and the token step only ended the setup
        self.gateway(login=0.15, token_error=sref_client.Renewing("no time left"))
        self.assertEqual(self.prompt(0.05).get("step"), "login")

    def test_a_slow_discovery_then_no_login_names_the_discovery(self):
        # Gate B of #207: the login ended the setup at once, the discovery used the time
        self.gateway(discovery=0.15, logged_in=False)
        line = self.prompt(0.05)
        self.assertEqual(line.get("step"), "discovery")

    def test_a_login_that_fails_at_once_is_no_late_step(self):
        # Gate A of #207: an immediate no_login counted as "1 late in the login"
        self.gateway(logged_in=False)
        remote_layer._prepare(CFG, ["a short text"], lambda s: [], kind="tool")
        line = last_line()
        self.assertNotIn("step", line)
        self.assertTrue(line.get("cause"), "the gateway's cause stays")

    def test_a_deadline_that_passed_before_the_setup_names_no_step(self):
        # Gate B of #207: the setup did not use the time; round 2: also when the discovery then fails as slow
        self.gateway(discovery_times_out=True)
        line = self.prompt(-0.01)
        self.assertEqual(line.get("cause"), "slow", "premise: the discovery failed at the passed deadline")
        self.assertNotIn("step", line)

    def test_a_late_setup_that_returned_a_detector_names_the_slow_step(self):
        # Gate B of #207: the real setup ends in "ready", which is no step that used the time; round 2: a detector
        # really comes back, so the line is the one after the ask
        from maisecrets.detection import remote
        asked = []
        real_ask = remote.RemoteDetector.ask
        with mock.patch.object(remote.RemoteDetector, "ask",
                               lambda self, *a, **k: asked.append(1) or real_ask(self, *a, **k)):
            self.gateway(token=0.15)
            line = self.prompt(0.05)
        self.assertEqual(asked, [1], "premise: a detector came back and was asked")
        self.assertGreaterEqual(line["ms"], 100)
        self.assertEqual(line.get("step"), "token")

    def test_a_setup_that_took_most_of_the_wait_shows_its_time(self):
        # Gate B round 2 of #207: 270 ms of 300 ms in the setup, then the ask ran out: the line said 13 ms only
        from maisecrets.detection import remote

        def late_ask(self, text, occupied, deadline, *a, **k):
            time.sleep(max(0.0, deadline - time.monotonic()))
            return [], remote.RemoteStatus(state="unavailable", reason="timeout", ms=5.0)
        with mock.patch.object(remote.RemoteDetector, "ask", late_ask):
            self.gateway(discovery=0.2)
            line = self.prompt(0.3)
        self.assertEqual(line.get("why"), "timeout")
        self.assertGreaterEqual(line.get("setup_ms", 0), 150, line)

    def test_a_tool_result_whose_token_step_ran_out_names_it(self):
        # Gate B round 3: a tool result has no deadline; the gateway's own wait (cause slow) names the step
        self.gateway(token=0.12, token_error=sref_client.Renewing("the renewal ran out of time"))
        remote_layer._prepare(CFG, ["a short text"], lambda s: [], kind="tool")
        line = last_line()
        self.assertEqual((line.get("step"), line.get("cause")), ("token", "slow"))

    def test_an_answered_check_carries_no_setup_time(self):
        from maisecrets.detection import remote
        with mock.patch.object(remote.RemoteDetector, "ask",
                               lambda self, *a, **k: ([], remote.RemoteStatus(state="ok", ms=40.0))):
            self.gateway(discovery=0.05)
            line = self.prompt(2.0)
        self.assertNotIn("setup_ms", line)
        self.assertNotIn("step", line)

    def test_a_former_calls_cause_is_not_taken_over(self):
        ner_gateway.LAST.update(step="token", cause="slow", began=time.monotonic() - 5, ms={"token": 5000})

        def bad_conf(cfg, fallback=False, deadline=None):
            return None, "timeout_ms is no number of milliseconds"
        with mock.patch.object(remote_layer, "from_config", bad_conf):
            remote_layer._prepare(CFG, ["text"], lambda s: [], kind="tool")
        line = last_line()
        self.assertNotIn("step", line)
        self.assertNotIn("cause", line)

    def test_a_long_cause_is_kept_whole(self):
        ner_setup.log("rules", "tool", 10, 0, why="setup", cause="renewal_uncertain")
        self.assertEqual(last_line()["cause"], "renewal_uncertain")

    def test_a_service_that_is_no_gateway_names_no_step(self):
        cfg = {"remote_detector": {"url": "http://127.0.0.1:9/ner"}}
        ner_gateway.LAST.update(step="token", cause="slow")        # left from an earlier gateway call

        def no_setup(cfg, fallback=False, deadline=None):
            time.sleep(0.12)
            return None, "timeout_ms is no number of milliseconds"
        with mock.patch.object(remote_layer, "from_config", no_setup):
            remote_layer._prepare(cfg, ["text"], lambda s: [], kind="prompt", deadline=time.monotonic() + 0.05)
        line = last_line()
        self.assertGreaterEqual(line["ms"], 100, "the setup's time is kept without a gateway too")
        self.assertNotIn("step", line)
        self.assertNotIn("cause", line)

    def test_the_ner_view_names_where_the_setups_ran_out_today(self):
        from maisecrets import ner_view
        for _ in range(3):
            ner_setup.log("rules", "tool", 200, 0, why="timeout", ms=2100, step="token", cause="slow")
        ner_setup.log("rules", "prompt", 50, 0, why="timeout", ms=900, step="discovery")
        check = ner_view.today_check()
        self.assertIn("3 late in the token", check.fact)
        self.assertIn("1 late in the discovery", check.fact)


if __name__ == "__main__":
    unittest.main()
