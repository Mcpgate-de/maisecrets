"""A personal key/value line as the first line of a multi-line field (#314).

The gateway's consumer scans a record with its own label (`label=`). A key with `:` or `=` (`Kontakt: Details`,
`Feld=Wert`) is a label that cannot stand on a line of a record, so the string is scanned alone after it:
`Kontakt: Details: SSN: <number>` and `ok then` on the next line. With a line break first, the label line
`Kontakt: Details:` is a key/value line of its own, the reader of key/value lines sees two of them (a record) and the
SSN line is found (kv-personal-field). At the field start the step of #245 read the string alone after a line break,
without its label line, so the record had one line and the number stayed in clear. Now the step reads the string
once more after its label line where that line is a key/value line of its own: the line at the field start is found
as after a line break, in findings_by_leaf with `label=` and in findings() and findings_with() with fields=.

Not changed: under an ordinary key (`notes`) the label line has no value, and one key/value line alone is no record,
with or without a line break first (an old gap, docs/KNOWN-GAPS.md).

Synthetic values only: an SSN of the area 987 (never issued) and the SSN that the repository uses as a test value.

Run: python3 -m unittest tests.test_field_lines_314 -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from _timing import assert_linear  # noqa: E402
from unittest import mock  # noqa: E402
from maisecrets.detection import (NO_REFERENCES, NO_SOURCES, Active, Detector, Host, Sources, core, leaves,  # noqa: E402
                                  user_rule)

SSNS = ("-".join(("987", "65", "4320")), "-".join(("536", "22", "8726")))
ENDS = {"lf": "\n", "crlf": "\r\n", "cr": "\r"}
KEYS = ("Kontakt: Details", "Feld=Wert")


def detector() -> Detector:
    return Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="test"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))


def by_leaf(d, key: str, value: str) -> list:
    got = leaves.findings_by_leaf(d, {"title": None, key: value}, "tool", label=lambda path: key)
    return sorted((m.start, m.end, m.type) for leaf, m in got if leaf is not None and leaf.path == (key,))


def with_fields(d, key: str, value: str, remote: bool = False) -> list:
    pre = key + ": "
    text = pre + value
    span = [(len(pre), len(text), (key,))]
    got = d.findings_with(text, "tool", fields=span).findings if remote else d.findings(text, "tool", fields=span)
    return sorted((m.start - len(pre), m.end - len(pre), m.type) for m in got if m.end > len(pre))


_WORD = r"(SSN)(?=:)"
_HEAD = r"(?m)^(SSN: \d{3})"


def _own_rules(*rules) -> Detector:
    """A detector with rules of your own: a pattern (str) is a rule `synth-<n>` of type SECRET for the word ssn."""
    made = [user_rule(f"synth-{i}", "SECRET", r, keywords=("ssn",), secret_group=1) if isinstance(r, str) else r
            for i, r in enumerate(rules)]

    class Given(Sources):
        def user_rules(self):
            return made
    return Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                    references=NO_REFERENCES, host=Host(user="", year=2026))


def reads(d, key: str, value: str) -> dict:
    with mock.patch.object(core, "USER_RULE_BUDGET", 60.0):
        return _reads(d, key, value)


def _reads(d, key: str, value: str) -> dict:
    return {"by_leaf": by_leaf(d, key, value), "fields": with_fields(d, key, value),
            "findings_with": with_fields(d, key, value, remote=True)}


class AKeyValueLineAtAFieldStart(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_the_line_at_the_field_start_is_found_as_after_a_line_break(self):
        for key in KEYS:
            for ssn in SSNS:
                for ename, end in ENDS.items():
                    text = "SSN: " + ssn + end + "ok then"
                    start = text.index(ssn)
                    for how, got in reads(self.d, key, text).items():
                        with self.subTest(key=key, ssn=ssn, end=ename, read=how):
                            self.assertEqual(got, [(start, start + len(ssn), "ID_NUMBER")])   # 0.9.70: []

    def test_the_control_with_a_line_break_first_keeps_its_finding(self):
        # the issue's control: the scan of before reads the label line and the SSN line as one record
        for key in KEYS:
            for ename, end in ENDS.items():
                text = end + "SSN: " + SSNS[0] + end + "ok then"
                start = text.index(SSNS[0])
                with self.subTest(key=key, end=ename):
                    self.assertEqual(by_leaf(self.d, key, text), [(start, start + len(SSNS[0]), "ID_NUMBER")])

    def test_a_label_line_with_no_value_of_its_own_reads_as_before(self):
        # `notes:` is no key/value line: one key/value line alone is no record, with a line break first too
        for value in ("SSN: " + SSNS[0] + "\nok then", "\nSSN: " + SSNS[0] + "\nok then"):
            for how, got in reads(self.d, "notes", value).items():
                with self.subTest(value=value[:2], read=how):
                    self.assertEqual(got, [])

    def test_the_label_line_itself_is_never_a_finding_of_the_string(self):
        # a person key in the label line: its value is the label's, not a part of the string
        text = "SSN: " + SSNS[0] + "\nok then"
        start = text.index(SSNS[0])
        for key in ("Name: " + "Details", "SSN: " + SSNS[1]):
            with self.subTest(key=key):
                self.assertEqual(by_leaf(self.d, key, text), [(start, start + len(SSNS[0]), "ID_NUMBER")])
                self.assertEqual(with_fields(self.d, key, text), [(start, start + len(SSNS[0]), "ID_NUMBER")])
                whole = key + ": " + text
                raw = [m for m in self.d.findings(whole, "tool", fields=[(len(key) + 2, len(whole), (key,))])
                       if m.kind == "kv-personal-field"]
                self.assertEqual([(m.start - len(key) - 2, m.end - len(key) - 2) for m in raw],
                                 [(start, start + len(SSNS[0]))])

    def test_a_record_of_two_lines_in_the_string_reads_as_before(self):
        text = "SSN: " + SSNS[0] + "\nCity: Berlin\nok then"
        start = text.index(SSNS[0])
        for key in KEYS + ("notes",):
            for how, got in reads(self.d, key, text).items():
                with self.subTest(key=key, read=how):
                    self.assertIn((start, start + len(SSNS[0]), "ID_NUMBER"), got)

    def test_a_union_of_the_read_before_stays_whole(self):
        # a rule of your own that anchors at a line start finds `SSN: 987` at the field start and holds the finding
        # of another rule of your own (`SSN`): its union (#284) masks the line, as in 0.9.70. The hit after the label
        # line comes last, on free characters only: it never stops the union
        text = "SSN: " + SSNS[0] + "\nok then"
        for how, got in reads(_own_rules(_HEAD, _WORD), KEYS[0], text).items():
            with self.subTest(read=how):
                covered = {i for s, e, _t in got for i in range(s, e)}
                self.assertLessEqual(set(range(0, 16)), covered)
                self.assertFalse([1 for (a, b, _t), (c, _d, _u) in zip(got, got[1:]) if c < b])   # no overlap

    def test_the_hit_after_the_label_line_comes_in_beside_a_finding_of_the_read_before(self):
        # the other order: `SSN` alone is the finding of before, and the SSN after the label line is added
        text = "SSN: " + SSNS[0] + "\nok then"
        start = text.index(SSNS[0])
        for how, got in reads(_own_rules(_WORD, _HEAD), KEYS[0], text).items():
            with self.subTest(read=how):
                self.assertIn((start, start + len(SSNS[0]), "ID_NUMBER"), got)
                self.assertIn((0, 3, "SECRET"), got)

    def test_a_value_after_the_label_line_never_takes_the_place_of_a_spread_value(self):
        # Gate A of #314: the value of a rule of your own at a field start spreads into a third field first; the
        # address after the label line, which holds that place too, comes in later on free characters only
        d = _own_rules(user_rule("synth-old", "SECRET", r"(?m)^OLD: (Street-Alpha9)", keywords=("old",),
                                 secret_group=1))
        obj = {"SSN: " + SSNS[0]: "Address: 10  Maple  Street\nok then", "Note: x": "OLD: Street-Alpha9\nok then",
               "note": "10  Maple  Street-Alpha9"}
        with mock.patch.object(core, "USER_RULE_BUDGET", 60.0):
            got = leaves.findings_by_leaf(d, obj, "tool", label=lambda path: str(path[-1]))
        third = sorted((m.start, m.end, m.kind) for leaf, m in got if leaf is not None and leaf.path == ("note",))
        self.assertEqual(third, [(11, 24, "user:synth-old")])   # b0e4a92b: (0, 17) the address, `-Alpha9` in clear

    def test_a_long_label_line_is_read_up_to_the_look_back(self):
        # a label line of 300 characters is a key/value line too (the look-back is 1,024 characters)
        key = "Kontakt: " + "Details " * 37
        text = "SSN: " + SSNS[0] + "\nok then"
        start = text.index(SSNS[0])
        self.assertEqual(with_fields(self.d, key.strip(), text), [(start, start + len(SSNS[0]), "ID_NUMBER")])
        self.assertEqual(with_fields(self.d, "Kontakt: " + "D" * 1100, text), [])

    def test_a_value_after_the_label_line_never_takes_the_place_of_a_union_value_in_either_field_order(self):
        # Gate B round 2 of #314: the union of #284 in `notes` (`Street: <ssn>`) spreads into `note`; the address
        # after the label line holds the start of that place and comes in last, into its own string only
        d = _own_rules(user_rule("synth-w", "SECRET", r"(?<=: )(Street)(?=:)", keywords=("street",), secret_group=1),
                       user_rule("synth-h", "SECRET", r"(?m)^(Street: \d{3})", keywords=("street",), secret_group=1))
        first = ("SSN: " + SSNS[0], "Address: 10  Maple  Street\nok then")
        union = ("notes", "Street: " + SSNS[0] + "\nok then")
        for order in ((first, union), (union, first)):
            obj = dict(order)
            obj["note"] = "10  Maple  Street: " + SSNS[0]
            with self.subTest(first=order[0][0]), mock.patch.object(core, "USER_RULE_BUDGET", 60.0):
                got = leaves.findings_by_leaf(d, obj, "tool", label=lambda path: str(path[-1]))
                third = {i for leaf, m in got if leaf is not None and leaf.path == ("note",)
                         for i in range(m.start, m.end)}
                self.assertLessEqual(set(range(11, 30)), third)   # 70b1955e, address first: (0, 17) only

    def test_a_value_after_the_label_line_never_takes_the_place_of_a_spread_user_finding(self):
        # Gate A round 2 of #314: a finding of a rule of your own in one field spreads into the others (#245); the
        # address after the label line holds part of that place and comes in last, so the whole value stays masked
        def old(first):
            return _own_rules(user_rule("synth-a", "SECRET", first, keywords=("old",), secret_group=1),
                              user_rule("synth-b", "SECRET", r"(?<=OLD: )(Maple)", keywords=("old",), secret_group=1))
        cases = (
            (old(r"(?m)^OLD: (Maple  Street-Alpha9)"), [("SSN: " + SSNS[0], "Address: 10  Maple  Street\nok then"),
                                                        ("Note: x", "OLD: Maple  Street-Alpha9\nok then"),
                                                        ("plain", "10  Maple  Street-Alpha9")], "plain", (4, 24)),
            (old(r"(?m)^OLD: (Maple  Street\nAlpha9)"),
             [("Note: x", "OLD: Maple  Street\nAlpha9\nok then"),
              ("SSN: " + SSNS[0], "Address: 10  Maple  Street\nAlpha9\nok then")], "SSN: " + SSNS[0], (13, 33)))
        for d, fields, watch, (a, b) in cases:
            for order in (fields, fields[::-1]):
                with self.subTest(order=[k for k, _v in order]), mock.patch.object(core, "USER_RULE_BUDGET", 60.0):
                    got = leaves.findings_by_leaf(d, dict(order), "tool", label=lambda path: str(path[-1]))
                    seen = {i for leaf, m in got if leaf is not None and leaf.path == (watch,)
                            for i in range(m.start, m.end)}
                    self.assertLessEqual(set(range(a, b)), seen)   # 70b1955e: the address only, the rest visible

    def test_a_deadline_in_the_read_after_the_label_line_keeps_the_hits_of_the_reads_before(self):
        # Gate A round 3 of #314: the cut read raised ScanIncomplete with no findings, and the finding of the read
        # before was lost; now only the read after the label line gives nothing
        from maisecrets.detection import field_lines
        d = _own_rules(user_rule("synth-old", "SECRET", r"(?m)^OLD: (Street-Alpha9)", keywords=("old",),
                                 secret_group=1))
        cut = mock.Mock(side_effect=core.ScanIncomplete([]))
        with mock.patch.object(core, "USER_RULE_BUDGET", 60.0), mock.patch.object(field_lines, "_lead_read", cut):
            got = leaves.findings_by_leaf(d, {"Note: x": "OLD: Street-Alpha9\nok then"}, "tool",
                                          label=lambda path: str(path[-1]))
            spans = {(m.start, m.end) for leaf, m in got if leaf is not None}
            text = with_fields(d, "Note: x", "OLD: Street-Alpha9\nok then")
        self.assertTrue(cut.called, "the read after the label line ran")
        self.assertIn((5, 18), spans)
        self.assertIn((5, 18), {(a, b) for a, b, _t in text})

    def test_many_fields_whose_values_share_every_run_cost_linear_time(self):
        # Gate A and Gate B of #314: addresses that share each run of letters and digits, with blanks of each width
        # and signs before them of each length: one shape (offset, length) per value. A spread of the values after
        # the label line looked at each value for each field (_spread), or at each shape for each place (_spread_exact)
        import itertools

        def make(n):
            obj = {}
            for i, (k, w) in zip(range(n), itertools.product(range(0, 120), itertools.product(range(2, 6), repeat=3))):
                sp = [" " * x for x in w]
                obj[f"SSN: {SSNS[0]} #{i}"] = ("Address: " + "~" * k + "10" + sp[0] + "Maple" + sp[1] + "Oak" + sp[2]
                                               + "Street\nok then")
            return obj

        def run(obj):
            got = leaves.findings_by_leaf(self.d, obj, "tool", label=lambda path: str(path[-1]))
            self.assertEqual(sum(m.type == "ADDRESS" for _l, m in got), len(obj))
        assert_linear(self, run, make, 4096, hang=40.0, wall=120.0)

    def test_many_fields_under_a_key_value_label_cost_linear_time(self):
        def make(n):
            return {f"Kontakt x{i}: Details": f"SSN: {SSNS[0]}\nok then {i}" for i in range(n)}

        def run(obj):
            got = leaves.findings_by_leaf(self.d, obj, "tool", label=lambda path: str(path[-1]))
            self.assertEqual(len(got), len(obj))
        # 1,024 fields: about 0.4 ms each on a laptop, and a Windows runner took over 3 s (the hang bound) for 2,048
        assert_linear(self, run, make, 1024, wall=20.0)


if __name__ == "__main__":
    unittest.main()
