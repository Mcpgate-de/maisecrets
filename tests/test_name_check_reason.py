"""#176: the band names why the name service did not answer a result, and a line of the mod's second net in ner.log
says it is the second net's. The marker of a receipt and the answer of the second net carry the reason word apart from
a cause (a cause is a state of the session, its own line names it).

Run: python3 -m unittest tests.test_name_check_reason -v
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks, ner_setup, remote_layer, second_net  # noqa: E402
from maisecrets.vault import HOME  # noqa: E402


class ReasonInTheBandTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(remote_layer.NER_DOWN.clear)

    def test_a_result_the_service_did_not_answer_carries_its_reason(self):
        remote_layer.NER_DOWN.update({"band": (0, "rules"), "why": "timeout"})
        self.assertEqual(second_net.band(), {"share": 0, "mode": "rules", "why": "timeout"})
        self.assertEqual(second_net._rest(), " rest 0 rules why:timeout")

    def test_a_rest_of_another_form_carries_no_reason(self):
        for b in ((40, "rules"), (0, "whole"), (0, "long"), (30, "cut")):
            with self.subTest(band=b):
                remote_layer.NER_DOWN.update({"band": b, "why": "timeout"})
                self.assertNotIn("why", second_net.band())

    def test_a_cause_goes_first_and_takes_no_reason(self):
        remote_layer.NER_DOWN.update({"band": (0, "rules", "no_login"), "why": "unauthorized"})
        self.assertEqual(second_net.band(), {"share": 0, "mode": "rules", "cause": "no_login"})
        self.assertEqual(second_net._rest(), " rest 0 rules no_login")

    def test_only_a_reason_the_band_names_is_sent(self):
        # Gate A: an older mod reads a third word of at most 32 characters; only the reasons of the mod's WHY go out
        for why in ("", "Timeout", "a reason with spaces", "x" * 29, "not_ours", "policy", "unauthorized"):
            with self.subTest(why=why):
                remote_layer.NER_DOWN.update({"band": (0, "rules"), "why": why})
                self.assertEqual(second_net.band(), {"share": 0, "mode": "rules"})
                self.assertEqual(second_net._rest(), " rest 0 rules")


class SecondNetLineTests(unittest.TestCase):
    LOG = Path(HOME, "ner.log")

    def setUp(self):
        ner_setup.VIA["v"] = ""       # another module's mask_result in this process set it (one process per call there)
        self.addCleanup(lambda: ner_setup.VIA.update(v=""))
        self.addCleanup(lambda: self.LOG.unlink(missing_ok=True))
        self.LOG.unlink(missing_ok=True)

    def lines(self) -> list:
        return [json.loads(x) for x in self.LOG.read_text(encoding="utf-8").splitlines()]

    def test_a_line_of_the_second_net_says_so_and_a_hook_line_does_not(self):
        ner_setup.log("gateway", "tool", 200, 0, why="timeout", ms=7002)
        ner_setup.VIA["v"] = "net"
        ner_setup.log("rules", "tool", 200, 0, why="timeout", ms=7002)
        hook, net = self.lines()
        self.assertNotIn("via", hook)
        self.assertEqual(net["via"], "net")

    def test_a_line_the_second_net_writes_says_so_and_the_mark_ends_with_the_call(self):
        from unittest import mock

        def post_tool(payload):
            ner_setup.log("gateway", "tool", 10, 0, ms=5)     # the name check inside the second net's call
            return {}
        with mock.patch.object(hooks, "post_tool", post_tool):
            second_net.mask_result({"session_id": "S176", "tool_name": "Bash", "texts": ["plain text"]})
        ner_setup.log("gateway", "tool", 10, 0, ms=5)         # a later line of the same process
        net, later = self.lines()
        self.assertEqual(net.get("via"), "net")
        self.assertNotIn("via", later)

    def test_the_mark_ends_when_the_call_fails(self):
        with self.assertRaises(ValueError):
            second_net.mask_result({"texts": "no list"})
        self.assertEqual(ner_setup.VIA["v"], "")


if __name__ == "__main__":
    unittest.main()
