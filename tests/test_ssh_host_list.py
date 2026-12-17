"""The settings view shows every host ssh may change freely, and a consent ask says that an approval holds for the host
as written (#209). The row cut the list after 29 characters, the person could not see whether an alias of the ssh
config was in it, and consent asks came again. Synthetic host names.

Run: python3 -m unittest tests.test_ssh_host_list -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import consent_store, settings  # noqa: E402

HOSTS = ["build-host", "root@deploy.example.org:2323", "build-host-alias", "web3.example.org"]
KEY = "ssh_autonomous_hosts"


class HostListTests(unittest.TestCase):
    def test_a_long_list_shows_its_count_and_the_command_of_the_client(self):
        cfg = {KEY: HOSTS}
        self.assertIn("4 entries: /maisecrets settings " + KEY, settings._row(KEY, cfg))
        self.assertIn("4 entries: maisecrets: settings " + KEY, settings._row(KEY, cfg, codex=True))
        self.assertNotIn("…", settings._row(KEY, cfg), "no host is cut in the middle")

    def test_another_long_list_keeps_its_old_row(self):
        row = settings._row("rule_dirs", {"rule_dirs": ["/a/very/long/folder/name/one", "/another/long/folder"]})
        self.assertIn("…", row)

    def test_a_short_list_shows_whole(self):
        self.assertIn("build-host", settings._row(KEY, {KEY: ["build-host"]}))

    def test_the_card_lists_every_host_once_on_its_own_line_also_under_a_policy(self):
        for cfg in ({KEY: HOSTS, "ssh_consent": True}, {KEY: HOSTS, "ssh_consent": True, "policy_keys": [KEY]}):
            with self.subTest(policy=bool(cfg.get("policy_keys"))):
                card = settings._card(KEY, cfg)
                lines = [line.strip() for line in card]
                for h in HOSTS:
                    self.assertEqual(lines.count(h), 1, f"{h}: one line of its own")
                self.assertNotIn(HOSTS[1], card[0], "the head names the count, not the list again")
                self.assertTrue(any("alias" in line and "host group" in line for line in lines))

    def test_a_consent_ask_names_the_alias_and_the_host_group(self):
        c = {"kind": "write", "hosts": ["build-host-alias"], "named": ["build-host-alias"], "why": "a write"}
        for n in (1, 2):
            with self.subTest(n=n):
                text = consent_store.ask_text(c, n)
                self.assertIn("as maisecrets names it in this message", text)
                self.assertIn("the autonomous list covers them only when its entry is the group's name", text)

    def test_the_sentence_matches_what_the_autonomous_list_allows(self):
        # Gate B of #209: a member in the list does not cover the other members of its group; the group's name does
        from maisecrets import hooks
        groups = {"build": ["build-host", "build-host-alias"]}
        member = {KEY: ["build-host"], "ssh_host_groups": groups}
        self.assertFalse(hooks._autonomous(["build-host-alias"], member))
        self.assertTrue(hooks._autonomous(["build-host-alias"], {KEY: ["build"], "ssh_host_groups": groups}))
        card = settings._card(KEY, member)
        self.assertTrue(any("unless the entry is the name of a host group that holds both" in line for line in card))

    def test_a_group_entry_shows_its_hosts_and_one_entry_is_one(self):
        cfg = {KEY: ["build"], "ssh_host_groups": {"build": ["build-host", "build-host-alias"]}, "ssh_consent": True}
        card = settings._card(KEY, cfg)
        want = "build   (host group: build-host, build-host-alias)"
        self.assertTrue(any(line.strip() == want for line in card), card)
        self.assertIn("1 entry", card[0])
        self.assertNotIn("1 entries", card[0])

    def test_the_codex_refusal_names_the_rule_before_the_sentence_to_type(self):
        from maisecrets import hooks
        c = {"kind": "write", "hosts": ["build-host-alias"], "named": ["build-host-alias"], "why": "a write"}
        text = hooks._consent_codex_refusal({"session_id": "s209"}, c)
        self.assertLess(text.index("as maisecrets names it in this message"), text.index("the user types exactly this"))


if __name__ == "__main__":
    unittest.main()
