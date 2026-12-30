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
from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, leaves  # noqa: E402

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


def reads(d, key: str, value: str) -> dict:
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

    def test_a_record_of_two_lines_in_the_string_reads_as_before(self):
        text = "SSN: " + SSNS[0] + "\nCity: Berlin\nok then"
        start = text.index(SSNS[0])
        for key in KEYS + ("notes",):
            for how, got in reads(self.d, key, text).items():
                with self.subTest(key=key, read=how):
                    self.assertIn((start, start + len(SSNS[0]), "ID_NUMBER"), got)

    def test_a_union_of_the_read_before_stays_whole(self):
        # a rule of your own that anchors at a line start finds `SSN: 987` at the field start and holds the finding
        # of another rule of your own (`SSN`): its union (#284) masks the line, as in 0.9.70
        from unittest import mock
        from maisecrets.detection import Sources, core, user_rule
        word = user_rule("synth-word", "SECRET", r"(SSN)(?=:)", keywords=("ssn",), secret_group=1)
        head = user_rule("synth-head", "SECRET", r"(?m)^(SSN: \d{3})", keywords=("ssn",), secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [head, word]
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        text = "SSN: " + SSNS[0] + "\nok then"
        with mock.patch.object(core, "USER_RULE_BUDGET", 60.0):
            for how, got in reads(d, KEYS[0], text).items():
                with self.subTest(read=how):
                    covered = {i for s, e, _t in got for i in range(s, e)}
                    self.assertLessEqual(set(range(0, 16)), covered)

    def test_a_hit_after_the_label_line_that_overlaps_a_hit_of_the_read_before_is_dropped(self):
        # a hit of the read before that overlaps a finding waits for the union of #284; a hit after the label line
        # that took its characters first could stop that union
        from maisecrets.detection import core, field_lines

        def hit(a, b):
            return core.Match("kv-personal-field", "ID_NUMBER", "x" * (b - a), a, b)
        more = [hit(0, 3), hit(5, 16), hit(20, 24), hit(30, 31)]
        reads_before = [hit(2, 4), hit(10, 12), hit(24, 30)]
        self.assertEqual([(m.start, m.end) for m in field_lines._apart(more, reads_before)], [(20, 24), (30, 31)])
        self.assertEqual(field_lines._apart(more, []), more)

    def test_many_fields_under_a_key_value_label_cost_linear_time(self):
        def make(n):
            return {f"Kontakt x{i}: Details": f"SSN: {SSNS[0]}\nok then {i}" for i in range(n)}

        def run(obj):
            got = leaves.findings_by_leaf(self.d, obj, "tool", label=lambda path: str(path[-1]))
            self.assertEqual(len(got), len(obj))
        assert_linear(self, run, make, 2048, wall=20.0)


if __name__ == "__main__":
    unittest.main()
