"""A password export or a secret table that starts a field is found behind its label (#208, ai-gateway #2624).

The two rules took a line start only at position 0 and after a line break. Behind `notes: ` (a field of fields=, or a
string of a record in findings_by_leaf) the header row did not start a line, and no cell was found; with a line
break after the label every cell was. Synthetic rows, built at run time.

Run: python3 -m unittest tests.test_export_at_a_field_start -v
"""
from __future__ import annotations

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

R = random.Random(208)


def pw() -> str:
    return "".join(R.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(14)) + "!7"


ROWS = [(f"https://site{i}.example.com/login", f"user{i}", pw()) for i in range(6)]
EXPORT = "url,username,password\n" + "\n".join(",".join(r) for r in ROWS)
TABLE = "| service | password |\n|---|---|\n" + "\n".join(f"| svc{i} | {r[2]} |" for i, r in enumerate(ROWS))
SECRETS = {r[2] for r in ROWS}


def found(ms, text) -> set:
    return {text[m.start:m.end] for m in ms} & SECRETS


class FieldsTests(unittest.TestCase):
    def test_an_export_and_a_table_behind_a_label_with_fields(self):
        d = Detector()
        for name, body in (("export", EXPORT), ("table", TABLE)):
            with self.subTest(name):
                self.assertEqual(found(d.findings("notes: \n" + body, "tool"), "notes: \n" + body), SECRETS,
                                 "premise: with a line break after the label every cell is found")
                text = "notes: " + body
                ms = d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
                want = sorted((text.index(v), text.index(v) + len(v)) for v in SECRETS)
                self.assertEqual(sorted((m.start, m.end) for m in ms if m.type == "SECRET"), want,
                                 "each password once, at its place, and no other secret")


class RecordTests(unittest.TestCase):
    def test_an_export_and_a_table_as_the_string_of_a_record(self):
        d = Detector()
        for name, body in (("export", EXPORT), ("table", TABLE)):
            with self.subTest(name):
                got = {leaf.value[m.start:m.end] for leaf, m in leaves.findings_by_leaf(d, {"notes": body})
                       if leaf is not None} & SECRETS
                self.assertEqual(got, SECRETS)

    def test_line_ends_of_other_systems(self):
        d = Detector()
        for name, nl in (("crlf", "\r\n"), ("tab table", None)):
            with self.subTest(name):
                if nl:
                    body = EXPORT.replace("\n", nl)
                else:
                    body = "service\tpassword\n" + "\n".join(f"svc{i}\t{r[2]}" for i, r in enumerate(ROWS))
                got = {leaf.value[m.start:m.end] for leaf, m in leaves.findings_by_leaf(d, {"notes": body})
                       if leaf is not None} & SECRETS
                self.assertEqual(got, SECRETS)


class FieldBoundaryTests(unittest.TestCase):
    """Gate A of #208: a header in one field read the next field as its rows. Each field alone gives nothing, so the
    two together must give nothing either."""

    def test_two_fields_never_form_a_table_together(self):
        d = Detector()
        for first, second in (("service\tpassword", "build\trelease208\n"),
                              ("url,username,password\n", "build,job,release208\n")):
            with self.subTest(first=first):
                text = "notes: " + first + second
                a, b = 7, 7 + len(first)
                spans = [(a, b, ("notes",)), (b, len(text), ("more",))]
                got = [m for m in d.findings(text, "tool", fields=spans) if m.type == "SECRET" and m.end > b]
                self.assertEqual(got, [], "no finding in the second span")

    def test_two_strings_of_a_record_never_form_a_table_together(self):
        d = Detector()
        got = [m for leaf, m in leaves.findings_by_leaf(d, {"a": "service\tpassword", "b": "build\trelease208"})
               if leaf is not None and m.type == "SECRET"]
        self.assertEqual(got, [])


class GateBTests(unittest.TestCase):
    """Gate B of #208: the first repair cut the whole text at span starts and ends."""

    def test_a_span_inside_a_row_does_not_cut_a_table_it_does_not_own(self):
        d = Detector()
        text = "f: intro line\n" + EXPORT
        third = text.index(ROWS[2][0])
        for spans in ([(third, third + 10, ("x",))], [(0, len(text), ("f",)), (third, third + 10, ("x",))]):
            with self.subTest(spans=len(spans)):
                self.assertEqual(found(d.findings(text, "tool", fields=spans), text), SECRETS)

    def test_text_after_the_span_on_its_line_does_not_change_the_last_row(self):
        d = Detector()
        for body in (EXPORT, TABLE):
            for tail in ('"}', "</notes>", " (end)", ",more", "'"):
                with self.subTest(tail=tail, body=body[:5]):
                    text = '{"notes": "' + body + tail
                    a = len('{"notes": "')
                    ms = d.findings(text, "tool", fields=[(a, a + len(body), ("notes",))])
                    got = sorted((m.start, m.end) for m in ms if m.type == "SECRET")
                    want = sorted((text.index(v), text.index(v) + len(v)) for v in SECRETS)
                    self.assertEqual(got, want)

    def test_the_cost_of_the_spans_grows_with_their_number_not_with_its_square(self):
        # Gate B of #208: a fixed bound at 2000 spans passed the quadratic round-1 code too (one loop over all spans
        # for each header). Four times the spans cost about four times as much here (measured 3.8), the round-1 code
        # 8.1; below 16000 spans its square part was too small to see
        import time
        d = Detector()

        def cost(n: int) -> float:
            # one field per line, a header behind a label and no row: round 1 read each such table to the text's end
            parts, spans, at = [], [], 0
            for i in range(n):
                lab, val = f"k{i}: ", "service\tpassword"
                spans.append((at + len(lab), at + len(lab) + len(val), (f"k{i}",)))
                parts.append(lab + val + "\n")
                at += len(parts[-1])
            text = "".join(parts)
            t = time.process_time()
            d.findings(text, "tool", fields=spans)
            return time.process_time() - t

        cost(200)                       # the first scan compiles the rules: not part of either measure
        small, large = cost(4000), cost(16000)
        self.assertLess(large, 5.5 * small, f"{large:.2f} s for 16000 spans, {small:.2f} s for 4000")


class NoNewHitsTests(unittest.TestCase):
    def test_the_file_name_does_not_make_a_field_an_export(self):
        # Gate B of #208: the span pass gave the file's path to the export rule; a field is no file (_fields.added)
        d = Detector()
        text = "notes: password,comment\n" + "Zq9release" + "2084xQ!7,fine\n"
        start = text.index("password")
        spans = [(start, len(text), ("note",))]
        def spans_of(ms):
            return {(m.start, m.end) for m in ms}
        plain = spans_of(d.findings(text, "tool", fields=spans))
        named = spans_of(d.findings(text, "tool", fields=spans, path="dump/passwords.csv"))
        self.assertEqual(plain, set(), "premise: no finding without a path")
        whole = spans_of(d.findings(text, "tool", path="dump/passwords.csv"))
        self.assertEqual(named, whole, "the span adds nothing for a file name")

    def test_a_header_inside_a_sentence_is_still_no_header(self):
        # only a field start counts, not any position: prose that names columns is no export
        d = Detector()
        text = "columns: " + EXPORT                        # a label in the text, but no field starts there
        self.assertEqual(found(d.findings(text, "tool"), text), set(), "no field: the export starts no line")


if __name__ == "__main__":
    unittest.main()
