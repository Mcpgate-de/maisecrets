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
                got = [text[m.start:m.end] for m in d.findings(text, "tool", fields=spans) if m.type == "SECRET"]
                self.assertNotIn("release208", got)

    def test_two_strings_of_a_record_never_form_a_table_together(self):
        d = Detector()
        got = [m for leaf, m in leaves.findings_by_leaf(d, {"a": "service\tpassword", "b": "build\trelease208"})
               if leaf is not None and m.type == "SECRET"]
        self.assertEqual(got, [])


class NoNewHitsTests(unittest.TestCase):
    def test_a_header_inside_a_sentence_is_still_no_header(self):
        # only a field start counts, not any position: prose that names columns is no export
        d = Detector()
        text = "columns: " + EXPORT                        # a label in the text, but no field starts there
        self.assertEqual(found(d.findings(text, "tool"), text), set(), "no field: the export starts no line")


if __name__ == "__main__":
    unittest.main()
