"""The text of a terminal window title is scanned on its own (#213).

An address in HTML entities inside a window title (OSC 0/1/2) was found nowhere: the raw scan cannot decode it, and
the cleaned copy removes the escape with its text. Now each title is scanned as a text of its own, and a value it finds
keeps its own place in the title. The cases of the designs that review refused stay as they were on the base: a token
split by a title, an IBAN head in a title, a company name in a title next to an encoded street, a password prompt after
a title, a record field next to a title field, a password in a title stored as itself. Synthetic values.

Run: python3 -m unittest tests.test_osc_titles -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

STREET = "Gro" + "&szlig;" + "e Lindenstra" + "&szlig;" + "e 5, 10115 Berlin"
IBAN = "DE89" + "&nbsp;3704&nbsp;0044&nbsp;0532&nbsp;0130&nbsp;00"
MAIL = "kontakt" + "@zylvarix-test.de"
ESC, BEL = "\x1b", "\x07"


def scan(text):
    ms = Detector().findings(text, "tool")
    for m in ms:
        assert m.value == text[m.start:m.end], (m, text[m.start:m.end])     # the span and the value agree
    return [(m.type, m.start, m.end) for m in ms]


def post(text, session="s213"):
    from maisecrets import hooks
    from _hygiene import CLAUDE
    hooks._live_cache.clear()
    return hooks.post_tool({"tool_name": "Bash", "session_id": session, "tool_use_id": "t-" + session, **CLAUDE,
                            "tool_input": {"command": "make"}, "tool_response": {"stdout": text, "stderr": ""}})


class TitleTests(unittest.TestCase):
    def test_an_encoded_address_in_a_title_is_found_at_its_place(self):
        self.assertTrue([t for t in scan(STREET) if t[0] == "ADDRESS"], "premise: alone it is found")
        for opener, end in (("]0;", BEL), ("]2;", ESC + "\\"), ("]1;", BEL)):
            with self.subTest(opener=opener):
                text = "build log\n" + ESC + opener + STREET + end + "\ndone"
                got = [t[1:] for t in scan(text) if t[0] == "ADDRESS"]
                self.assertEqual(len(got), 1, got)
                a, b = got[0]
                start = text.index(STREET)
                self.assertTrue(start <= a < b <= start + len(STREET), (got, start))

    def test_the_result_hook_masks_the_value_and_keeps_no_terminal_command(self):
        for value in (STREET, "IBAN: " + IBAN):
            with self.subTest(value=value[:8]):
                out = post("x " + ESC + "]0;" + value + BEL + " done", "s213" + value[:3])
                spec = out.get("hookSpecificOutput", {})
                self.assertIn("updatedToolOutput", spec, out)
                shown = str(spec["updatedToolOutput"])
                self.assertIn("done", shown)
                self.assertNotIn("Lindenstra", shown)
                self.assertNotIn("0532", shown)
                for part in (str(out.get("systemMessage", "")), str(spec.get("additionalContext", ""))):
                    self.assertNotIn("\x1b]", part.split("updatedToolOutput")[0] if part else "")

    def test_a_password_in_a_title_is_stored_as_itself(self):
        # Gate B round 2 of #213: a whole-escape finding stored the escape, and the bare password showed later
        pw = "Kv7" + "tRm2qX9wLp4z"
        first = post("x " + ESC + "]0;mysql --password=" + pw + " shop" + BEL + " y", "s213pw")
        self.assertNotIn(pw, str(first))
        later = post("retry: login with " + pw + " refused", "s213pw")
        self.assertNotIn(pw, str(later), "the same password later is masked as the stored value")

    def test_a_password_at_the_end_of_a_title_is_stored_without_the_terminator(self):
        # Gate B round 3 of #213: the whole-text hit ran through BEL or ESC-backslash, and the bare value showed later
        for n, end in enumerate((BEL, ESC + "\\")):
            pw = "Qm4" + "zRt8vLx2wN" + str(n)
            with self.subTest(end=repr(end)):
                text = "x " + ESC + "]0;mysql --password=" + pw + end + "\ndone"
                got = [(m.start, m.end, m.value) for m in Detector().findings(text, "tool")]
                self.assertIn((text.index(pw), text.index(pw) + len(pw), pw), got, got)
                first = post(text, "s213end%d" % n)
                self.assertNotIn(pw, str(first))
                later = post("retry: login with " + pw + " refused", "s213end%d" % n)
                self.assertNotIn(pw, str(later), "the stored value is the password, not the password and BEL")

    def test_a_value_at_the_end_of_any_terminal_command_leaves_the_terminator(self):
        # Gate B round 4 of #213: a long title, a C1 title and an OSC 8 link kept the terminator in the stored value
        pw = "Wb6" + "nXq3rTz8Lk"
        for n, text in enumerate((
                "x " + ESC + "]0;" + "a" * 520 + " --password=" + pw + BEL + " done",
                "x \x9d0;mysql --password=" + pw + "\x9c done",
                "x " + ESC + "]8;;https://h.example/?password=" + pw + ESC + "\\link" + ESC + "]8;;" + ESC + "\\")):
            with self.subTest(n=n):
                hits = [m for m in Detector().findings(text, "tool") if pw in m.value]
                self.assertTrue(hits, "premise: found")
                for m in hits:
                    self.assertNotIn("\x07", m.value)
                    self.assertNotIn("\x1b", m.value)
                    self.assertNotIn("\x9c", m.value)

    def test_a_plain_value_in_a_title_keeps_its_own_span(self):
        text = "x " + ESC + "]0;" + MAIL + ": " + STREET + BEL + " y"
        got = scan(text)
        self.assertIn(("EMAIL", text.index(MAIL), text.index(MAIL) + len(MAIL)), got, got)
        self.assertTrue([t for t in got if t[0] == "ADDRESS" and t[1] >= text.index(STREET)], got)
        self.assertFalse([t for t in got if t[1] == text.index(ESC)], "no finding over the escape")

    def test_a_display_never_carries_a_terminal_command(self):
        from maisecrets import placeholder
        iban = "DE89 3704 0044 0532 0130 00"
        for t, inner in (("IBAN", iban), ("EMAIL", MAIL)):
            with self.subTest(t=t):
                self.assertIsNotNone(placeholder.display_for(t, inner), "premise: the value alone has a display")
                self.assertIsNone(placeholder.display_for(t, ESC + "]0;" + inner + BEL))
                self.assertIsNone(placeholder.display_for(t, "\x9d0;" + inner + "\x9c"))
        coloured = ESC + "[01;31m" + MAIL[:7] + ESC + "[m" + MAIL[7:]
        self.assertEqual(placeholder.display_for("EMAIL", coloured), placeholder.display_for("EMAIL", MAIL),
                         "a colour code inside a value: the display without it")

    def test_a_deadline_during_a_title_keeps_the_offsets_of_the_text(self):
        # Gate A of #213: a cut title scan raised with offsets of the title and lost the hits before it
        from maisecrets.detection import osc_titles
        from maisecrets.detection.core import Match
        from maisecrets.detection.deadline import ScanIncomplete
        text = "x " + ESC + "]0;first title" + BEL + " y " + ESC + "]0;second title" + BEL
        first = Match("rule", "SECRET", "first", 0, 1)

        def cut(title):
            if title.startswith("second"):
                raise ScanIncomplete([Match("rule", "SECRET", "sec", 0, 3)])      # offsets of the title
            return [Match("rule", "ADDRESS", "fir", 0, 5)]
        with self.assertRaises(ScanIncomplete) as ctx:
            osc_titles.add(text, [first], cut)
        got = [(m.type, m.start, m.end) for m in ctx.exception.findings]
        a = text.index("first title")
        self.assertEqual(got, [("SECRET", 0, 1), ("ADDRESS", a, a + 5)])

    def test_the_deadline_is_checked_between_titles(self):
        from unittest import mock
        from maisecrets.detection import osc_titles
        from maisecrets.detection.core import Match
        from maisecrets.detection.deadline import ScanIncomplete
        text = ESC + "]0;one" + BEL + ESC + "]0;two" + BEL
        calls = []

        def scan_one(title):
            calls.append(title)
            return [Match("rule", "ADDRESS", title, 0, len(title))]
        with mock.patch.object(osc_titles._deadline, "passed", return_value=True), self.assertRaises(ScanIncomplete):
            osc_titles.add(text, [], scan_one)
        self.assertEqual(calls, ["one"], "the second title is not scanned past the deadline")
        with mock.patch.object(osc_titles._deadline, "passed", return_value=True):
            self.assertEqual(len(osc_titles.add(ESC + "]0;one" + BEL, [], scan_one)), 1, "a whole scan raises nothing")

    def test_each_distinct_title_is_scanned_once_the_result_is_sorted_and_hits_win(self):
        from maisecrets.detection import osc_titles
        from maisecrets.detection.core import Match
        calls = []

        def scan_one(title):
            calls.append(title)
            return [Match("rule", "ADDRESS", title, 0, len(title))] if title == "home" else []
        text = (ESC + "]0;home" + BEL + "a\n") * 5 + ESC + "]0;zsh" + BEL + " late"
        late = Match("rule", "SECRET", "late", len(text) - 4, len(text))
        on_first = Match("rule", "EMAIL", "ho", 3, 5)                          # a hit inside the first title
        got = osc_titles.add(text, [late, on_first], scan_one)
        self.assertEqual(len(calls), 2, "five equal titles: one scan")
        self.assertEqual([m.start for m in got], sorted(m.start for m in got))
        self.assertEqual(len(got), 6, "the first title keeps its hit; four more titles and the late hit")
        self.assertIn(on_first, got)

    def test_the_title_limit_counts_distinct_texts(self):
        repeated = "".join(ESC + "]0;zsh" + BEL + "$ ls\n" for _ in range(80))
        text = repeated + ESC + "]0;" + STREET + BEL
        self.assertTrue([t for t in scan(text) if t[0] == "ADDRESS"], "80 equal titles count once")
        many = "".join(ESC + f"]0;zsh {i}" + BEL + "\n" for i in range(70)) + ESC + "]0;" + STREET + BEL
        self.assertEqual([t for t in scan(many) if t[0] == "ADDRESS"], [], "past 64 distinct titles: not scanned")

    def test_only_a_tool_result_and_only_a_title_on_one_line(self):
        from maisecrets.detection import core
        text = "x " + ESC + "]0;" + STREET + BEL + " y"
        self.assertEqual([m for m in core.scan(text, channel="prompt") if m.type == "ADDRESS"], [],
                         "a prompt: as before")
        broken = "x " + ESC + "]0;build\n" + STREET + BEL + " y"
        got = [m for m in core.scan(broken, channel="tool") if m.type == "ADDRESS"]
        self.assertEqual(len(got), 1, "an escape open on its line stays in the copy, as on the base: one finding")

    def test_a_link_a_colour_and_a_plain_title_add_nothing(self):
        for text in ("x" + ESC + "]8;;https://example.com" + BEL + "link" + ESC + "]8;;" + BEL + "y",
                     "x" + ESC + "]4;1;rgb:ff/00/00" + BEL + "y", "x" + ESC + "]0;make test passed" + BEL + "y",
                     "x" + ESC + "]0;" + STREET + "a" * 600 + BEL + "y"):
            with self.subTest(text=text[:20]):
                self.assertEqual(scan(text), [])

    def test_the_cases_review_refused_stay_as_on_the_base(self):
        head, tail = "ghp_" + "Zq9w" * 4 + "Ab", "Cd" + "x7Lm" * 4 + "Pq"
        split = "key " + head + ESC + "]0;dev@box: ~/proj" + BEL + tail + " end"
        self.assertTrue(any(t[0] == "SECRET" and t[1] <= split.index(head) and t[2] >= split.index(tail) + len(tail)
                            for t in scan(split)), "a token split by a title is still found whole")
        around = "key " + head + ESC + "]0;" + STREET + BEL + tail + " end"
        self.assertTrue(any(t[0] == "SECRET" and t[1] <= around.index(head) for t in scan(around)),
                        "a token split around a title with a value: still whole")
        iban = ESC + "]0;DE89 3704 0044" + BEL + " 0532 0130 00 more"
        self.assertEqual([t for t in scan(iban) if t[0] == "IBAN"], [], "a title is no neighbour of the text")
        street = ESC + "]0;Muster GmbH" + BEL + "Anschrift: " + STREET
        self.assertTrue([t for t in scan(street) if t[0] == "ADDRESS"], "a title gives no context to the text")
        prompt = ESC + "]0;dev@box: ~/proj" + BEL + "$ sudo make install\nPassword:"
        self.assertEqual(scan(prompt), [], "a password prompt after a title stores no title")

    def test_a_record_field_next_to_a_title_field_keeps_its_finding(self):
        record = {"title": ESC + "]0;build log" + BEL, "company": "Example GmbH", "address": STREET}
        alone = {(m.start, m.end) for leaf, m in leaves.findings_by_leaf(Detector(), {"address": STREET})
                 if leaf is not None and m.type == "ADDRESS"}
        self.assertTrue(alone, "premise")
        got = {(m.start, m.end) for leaf, m in leaves.findings_by_leaf(Detector(), record)
               if leaf is not None and leaf.path == ("address",) and m.type == "ADDRESS"}
        self.assertEqual(got, alone)


if __name__ == "__main__":
    unittest.main()
