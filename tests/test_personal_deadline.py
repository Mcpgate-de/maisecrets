"""The step of the personal data checks the deadline between its parts (#203). On a 1 MiB tool result its form part took
up to 0.5 s and the rest up to 0.75 s on the reference host, with one check between them, so a scan could run past
its deadline by about as much. Without a deadline nothing changes.

Run: python3 -m unittest tests.test_personal_deadline -v
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import deadline, personal  # noqa: E402

REGIONS = ("generic", "de", "us")
# a form hit in an early block of the form part, and hits of later blocks of both parts
TEXT = "\n".join([
    "password " + "Sommer" + "#Wind-" + "2024x",     # secret-password-with-sign, the first block of the forms
    "Adresse: Hafenweg 3, 20457 Hamburg",            # address-after-label, a later block of the forms
    "Geburtsdatum: 12.03.1985",                      # birth-date-after-label, the first block of the rest
    "user: https://anna.beispiel@host.example.org/x",  # the address above also gives address-street-postcode-city,
                                                     # the last block of the rest
])


def kinds(hits) -> set:
    return {h[2] for h in hits}


class PersonalDeadlineTests(unittest.TestCase):
    def test_without_a_deadline_every_part_runs(self):
        got = kinds(personal.hits(TEXT, "tool", REGIONS))
        self.assertTrue({"address-after-label", "birth-date-after-label"} <= got, got)

    def test_a_passed_deadline_stops_the_step_before_any_regex_runs(self):
        token = deadline.set_for(0.0)        # passed long ago
        try:
            got = personal.hits(TEXT, "tool", REGIONS)
        finally:
            deadline.reset(token)
        self.assertEqual(got, [], "each loop checks before its first hit")

    def test_a_deadline_that_passes_in_the_rest_stops_it_at_the_next_hit(self):
        self.assertIn("address-street-postcode-city", kinds(personal.hits(TEXT, "tool", REGIONS)),
                      "premise: the last block of the rest finds")
        late = []
        real = personal._label_starts.finditer

        def finditer(rx, text, *a, **k):
            for m in real(rx, text, *a, **k):
                yield m
                if rx is personal._BIRTH_RE:
                    late.append(1)              # the birth date block took its hit: the deadline passes now
        with mock.patch.object(personal._label_starts, "finditer", finditer), \
                mock.patch.object(personal._deadline, "passed", lambda d=None: bool(late)):
            got = kinds(personal.hits(TEXT, "tool", REGIONS))
        self.assertTrue(late, "premise: the birth date block ran")
        self.assertIn("birth-date-after-label", got, "the hit in hand is kept")
        self.assertNotIn("address-street-postcode-city", got)

def _vat_id(body: str) -> str:
    """DE, the eight digits of `body` and their check digit (ISO 7064, MOD 11,10)."""
    p = 10
    for ch in body:
        s = (int(ch) + p) % 10 or 10
        p = 2 * s % 11
    return "DE" + body + str((11 - p) % 10)


class PartialEvidenceTests(unittest.TestCase):
    """A personal step that the deadline cut has seen the company before the address but not yet the person's name
    above it: it must not free the company's numbers on that half of the evidence (Gate A of #203)."""

    def test_a_cut_personal_step_frees_no_company_number(self):
        from maisecrets.detection import Detector
        vat = _vat_id("27391846")
        text = ("Hanne " + "Kolbeck <hanne@beispiel.test>\nBeispiel GmbH\nLindenstraße 42, 10115 Berlin\n"
                "USt-IdNr.: " + vat)

        def masked(found):
            a = text.index(vat)
            return any(m.start <= a and m.end >= a + len(vat) for m in found)
        self.assertTrue(masked(Detector().findings(text, "tool")), "premise: a person's name keeps the mask")
        seen: list = []
        real = personal.hits

        def hits(t, channel, regions, company=None):
            seen.append(company)
            return real(t, channel, regions, company)

        def passed(d=None):
            # the deadline passes once the address blocks put the company window in, before the name blocks run
            return any(c for c in seen if c)
        with mock.patch.object(personal, "hits", hits), mock.patch.object(personal._deadline, "passed", passed):
            found = Detector().findings(text, "tool")
        self.assertTrue(any(c for c in seen if c), "premise: the company window was filled")
        self.assertTrue(masked(found), "the VAT id stays masked when the step was cut")


class EveryBlockTests(unittest.TestCase):
    """Gate B of #203: the behaviour tests show that each part has a check, not that each block has one. Here the
    source says it: in `_form_hits` and in the rest of `_hits`, each top-level block after the first one follows a
    deadline check."""

    @staticmethod
    def _is_check(node) -> bool:
        import ast
        return (isinstance(node, ast.If) and isinstance(node.test, ast.Call)
                and ast.unparse(node.test) == "_deadline.passed()"
                and len(node.body) == 1 and isinstance(node.body[0], ast.Return))

    def _unchecked(self, name: str, first: str, end: str) -> list:
        import ast
        tree = ast.parse(Path(personal.__file__).read_text(encoding="utf-8"))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
        body = fn.body
        i = next(k for k, n in enumerate(body) if first in ast.unparse(n).split("\n")[0])
        j = next(k for k, n in enumerate(body) if k > i and ast.unparse(n).startswith(end))
        out = []
        for k in range(i + 1, j):
            node = body[k]
            if self._is_check(node) or "channel != 'tool'" in ast.unparse(node).split("\n")[0] \
                    or isinstance(node, ast.Assign):      # a name for later blocks (low = text.lower()), no block
                continue
            if not self._is_check(body[k - 1]):
                out.append(node.lineno)
        return out

    def test_each_block_of_the_form_part_follows_a_check(self):
        self.assertEqual(self._unchecked("_form_hits", "'secret-password-with-sign' in want", "return out"), [])

    def test_the_loop_over_the_address_forms_checks_at_each_form_and_hit(self):
        # Gate B of #203: this one block ran 1.3 s on a MiB of addresses without a check
        import ast
        tree = ast.parse(Path(personal.__file__).read_text(encoding="utf-8"))
        loop = next(n for n in ast.walk(tree) if isinstance(n, ast.For) and ast.unparse(n.iter) == "_ADDRESS_FORMS"
                    and ast.unparse(n.target) == "(regs, rx)")
        k = next(i for i, n in enumerate(loop.body) if isinstance(n, ast.For))
        self.assertTrue(k > 0 and self._is_check(loop.body[k - 1]), "a check at each form, before its regex runs")
        inner = loop.body[k]
        self.assertTrue(self._is_check(inner.body[0]), "a check at each hit")

    def test_each_regex_loop_checks_at_each_hit_and_the_last_step_is_checked(self):
        # Gate B of #203, round 2: the last block of the rest ran 1.9 s on a MiB of addresses, after the last check
        import ast
        tree = ast.parse(Path(personal.__file__).read_text(encoding="utf-8"))
        for name in ("_form_hits", "_hits"):
            fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
            loops = [n for n in ast.walk(fn) if isinstance(n, ast.For) and "finditer" in ast.unparse(n.iter)]
            self.assertGreater(len(loops), 10, "premise: the loops are found")
            bare = [n.lineno for n in loops if not self._is_check(n.body[0])]
            self.assertEqual(bare, [], f"{name}: a loop without a check at each hit")
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_hits")
        self.assertTrue(self._is_check(fn.body[-2]), "a check before _address_with_its_place")

    def test_the_hits_of_a_cut_step_reach_the_findings(self):
        # Gate B of #203, round 3: a deadline check in the loop that adds the step's hits dropped all of them, so a cut
        # scan masked none of the passwords and addresses the step had found
        from maisecrets.detection import Detector, ScanIncomplete
        text = TEXT
        cut = []
        real = personal.hits

        def hits(*a, **k):
            out = real(*a, **k)
            cut.append(1)                       # the deadline passes right after the step returns
            return out
        full = {(m.start, m.end) for m in Detector().findings(text, "tool") if m.kind in personal.RULE_IDS}
        self.assertTrue(full, "premise: the full scan keeps hits of the step")
        with mock.patch.object(personal, "hits", hits), \
                mock.patch.object(personal._deadline, "passed", lambda d=None: bool(cut)):
            try:
                found = Detector().findings(text, "tool")
            except ScanIncomplete as e:
                found = e.findings
        self.assertTrue(cut, "premise: the step ran")
        self.assertLessEqual(full, {(m.start, m.end) for m in found}, "the step's hits are in the findings")

    def test_each_block_of_the_rest_follows_a_check(self):
        self.assertEqual(self._unchecked("_hits", "'birth-date-after-label' in want",
                                         "return _address_with_its_place"), [])


class CleanedCopyTests(unittest.TestCase):
    def test_a_deadline_that_passed_in_the_personal_step_builds_no_cleaned_copy(self):
        # Gate A of #203: the step returned what it had, and the copy was still normalised and scanned
        import time
        from maisecrets.detection import Detector, ScanIncomplete, core
        real = personal.hits
        Detector().findings("warm up: Adresse: Hafenweg 3", "tool")   # the first scan builds its tables
        ran = []

        end = time.monotonic() + 5              # far enough for the rules before the step on a busy host

        def slow_hits(*a, **k):
            ran.append(1)
            time.sleep(max(0.0, end - time.monotonic()) + 0.05)   # the deadline passes while the step runs
            return real(*a, **k)
        copies = []
        with mock.patch.object(personal, "hits", slow_hits), \
                mock.patch.object(core, "_scan_cleaned_copy", lambda *a, **k: copies.append(1)):
            with self.assertRaises(ScanIncomplete):
                Detector().findings("Adresse: Hafenweg 3, 20457 Hamburg\n" * 5, "tool",
                                    deadline=end)
        self.assertEqual(ran, [1], "premise: the scan reached the personal step before its deadline")
        self.assertEqual(copies, [])


class FieldStepTests(unittest.TestCase):
    """The step of `fields=` (detection/fields.py `added`) ran after the rules with a test of each hit against every
    hit before it: 800,000 characters with 21,000 hits returned "done" seconds past a late deadline (#203)."""

    def test_the_overlap_test_answers_as_the_test_against_every_span(self):
        import random
        from maisecrets.detection.fields import _Spans
        rnd = random.Random(203)
        for _ in range(300):
            pairs = []
            for _ in range(rnd.randint(0, 12)):
                a = rnd.randint(0, 60)
                pairs.append((a, a + rnd.randint(1, 15)))
            spans = _Spans(pairs[: len(pairs) // 2])
            for a, b in pairs[len(pairs) // 2:]:
                spans.add(a, b)
            for _ in range(20):
                a = rnd.randint(0, 70)
                b = a + rnd.randint(1, 10)
                self.assertEqual(spans.overlaps(a, b), any(a < y and x < b for x, y in pairs), (pairs, a, b))

    def test_a_deadline_in_the_field_step_cuts_it_with_offsets_of_the_text(self):
        from maisecrets.detection import Detector, ScanIncomplete, fields
        text = "notes: \n" + "".join(f"api_key = \"{_token(i)}\"\n" for i in range(200))
        field = [(8, len(text), ("notes",))]
        full = Detector().findings(text, "tool", fields=field)
        self.assertGreater(len(full), 100, "premise: many hits")
        with mock.patch.object(fields._deadline, "passed", lambda d=None: True):
            with self.assertRaises(ScanIncomplete) as cut:
                Detector().findings(text, "tool", fields=field, deadline=10 ** 9)
        got = cut.exception.findings
        self.assertTrue(got, "the hits of the rules stay")
        for m in got:
            self.assertEqual(text[m.start:m.end], m.value, "offsets of the text, not of the field's own scan")


class FieldInnerCutTests(unittest.TestCase):
    def test_a_cut_scan_of_a_field_gives_the_hits_of_the_text_not_its_own(self):
        from maisecrets.detection import ScanIncomplete, fields
        from maisecrets.detection.core import Match
        text = "notes: \nthe value is here"
        outer = [Match("rule-a", "SECRET", "value", 12, 17)]

        def scan(t):
            # the field's own scan hits at its own offsets, then the deadline cuts it
            raise ScanIncomplete([Match("rule-b", "SECRET", "notes", 0, 5)])
        with self.assertRaises(ScanIncomplete) as cut:
            fields.added(text, outer, ((8, len(text), "notes"),), scan)
        self.assertEqual([(m.start, m.end) for m in cut.exception.findings], [(12, 17)])


class FieldLoopEdgesTests(unittest.TestCase):
    """Gate A of #203, round 2: the check ran only at a hit, so a field with no hit finished after the deadline."""

    def test_a_passed_deadline_scans_no_further_field(self):
        from maisecrets.detection import ScanIncomplete, fields
        scans = []
        with mock.patch.object(fields._deadline, "passed", lambda d=None: True):
            with self.assertRaises(ScanIncomplete):
                fields.added("notes: some text", [], ((7, 16, "notes"),), lambda t: scans.append(t) or [])
        self.assertEqual(scans, [])

    def test_a_deadline_that_passes_in_the_last_scan_gives_no_done(self):
        from maisecrets.detection import ScanIncomplete, fields
        late = []

        def scan(t):
            late.append(1)                      # the deadline passes while the last field is scanned; no hit
            return []
        with mock.patch.object(fields._deadline, "passed", lambda d=None: bool(late)):
            with self.assertRaises(ScanIncomplete):
                fields.added("notes: some text", [], ((7, 16, "notes"),), scan)


class MarkdownRowsTests(unittest.TestCase):
    """Gate A of #203, round 2: a cut in the second row of a Markdown table lost the hit of the first row."""

    ROW1 = "| Date of Birth | " + "12.03." + "1985 |"
    ROW2 = "| Date of Birth | " + "04.07." + "1979 |"

    def test_a_cut_in_a_later_row_keeps_the_hits_of_the_rows_before(self):
        from maisecrets.detection import ScanIncomplete, core, fields
        text = "patient record\n" + self.ROW1 + "\n" + self.ROW2 + "\n"
        full = fields.md_key_value_hits(text, [], lambda t: core.scan(t, channel="tool"))
        self.assertEqual(len([m for m in full if m.type == "BIRTH_DATE"]), 2, "premise: both rows give a hit")

        def scanner(t):
            if "04.07." in t:                   # the deadline passes in the second row's scan
                raise ScanIncomplete([])
            return core.scan(t, channel="tool")
        with self.assertRaises(ScanIncomplete) as cut:
            fields.md_key_value_hits(text, [], scanner)
        got = [(m.type, text[m.start:m.end]) for m in cut.exception.findings]
        self.assertIn(("BIRTH_DATE", "12.03." + "1985"), got)

    def test_the_scan_passes_on_the_hits_a_cut_field_step_gives(self):
        from maisecrets.detection import ScanIncomplete, core, fields
        from maisecrets.detection.core import Match
        text = "patient record\n" + self.ROW1 + "\n"
        row1 = Match("md-table-personal-column", "BIRTH_DATE", "12.03." + "1985", text.index("12.03."),
                     text.index("12.03.") + 10)

        def cut(*a, **k):
            raise ScanIncomplete([row1])
        with mock.patch.object(fields, "md_key_value_hits", cut):
            with self.assertRaises(ScanIncomplete) as got:
                core.scan(text, channel="tool")
        self.assertIn(row1, got.exception.findings)


def _token(i: int) -> str:
    import random
    r = random.Random(i)
    return "".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789") for _ in range(24))


def _source_lines() -> list:
    return Path(personal.__file__).read_text(encoding="utf-8").splitlines()




if __name__ == "__main__":
    unittest.main()
