"""The gateway's feedback on 0.9.69 (#311): the forms that masked less than its second per-field label-line scan.

1. A union of #284 ended at the first `</` in the hit: `requirepass <IBAN>-xyz</9x!` at a field start left `</9x!`
   in clear. Now only a closing tag (`</`, a tag name, `>`) ends it; where that hit takes no union, the cut of 0.9.69
   is taken, so no union of 0.9.69 is lost.
2. The same with a lone CR as the line end.
3. A key/value line in a multi-line field under a key with `:` or `=`: intended. The reader of key/value lines needs
   two of them (a record); the consumer's label line `Kontakt: Details:` is a key/value line of its own and gave the
   second one. Under `notes` its label line has no value, and the number stays in clear in both readings.
4. A VAT id after its company's address in the same record: intended. The id of a company is no personal data, as in
   the single-line form; the consumer's second scan reads the string without the address.
5. `AUTH <IBAN>-extra-testpass9` with CRLF line ends: the AUTH rule allows blanks before the line end, not a CR. The
   second read of the step reads the CR of a CRLF as a blank.

Synthetic values only: a documented test IBAN, a card number that passes the Luhn check and is no documented one, a
phone number of the reserved Berlin test range, an SSN that the repository uses as a test value, and a VAT id with a
valid check digit built from parts.

Run: python3 -m unittest tests.test_field_lines_311 -v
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

IBAN = "DE89" + "3704" + "0044" + "0532" + "0130" + "00"
CARD = "4532" + "0151" + "1283" + "0366"
PHONE = "+4930" + "12345678"
SSN = "-".join(("536", "22", "8726"))
ENDS = {"lf": "\n", "crlf": "\r\n", "cr": "\r"}
PARTS = {"iban": IBAN, "card": CARD, "phone": PHONE}
ADDRESS = "Beispiel GmbH, Lindenstrasse 11, 10115 Berlin"


def vat_id(digits: str) -> str:
    """A German VAT id with the check digit of ISO 7064 MOD 11,10 for eight digits."""
    p = 10
    for c in digits:
        s = (int(c) + p) % 10 or 10
        p = 2 * s % 11
    return "DE" + digits + str((11 - p) % 10)


VAT = vat_id("1357" + "9246")


def detector(regions=("generic", "de")) -> Detector:
    return Detector(regions=Active(regions=regions, languages=("en", "de"), source="test"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))


def last_key(path) -> str:
    return next((str(k) for k in reversed(path) if not isinstance(k, int)), "")


def in_record(d, obj: dict, key: str, label=None) -> list:
    kw = {"label": label} if label else {}
    return sorted((m.start, m.end, m.type) for leaf, m in leaves.findings_by_leaf(d, obj, "tool", **kw)
                  if leaf is not None and leaf.path and leaf.path[-1] == key)


def with_fields(d, key: str, value: str) -> list:
    pre = key + ": "
    text = pre + value
    return sorted((m.start - len(pre), m.end - len(pre), m.type)
                  for m in d.findings(text, "tool", fields=[(len(pre), len(text), (key,))]) if m.end > len(pre))


def core_findings(d, text: str, spans) -> list:
    """findings() of `text` with the fields= spans (start, end) under the key `notes`."""
    fields = [(a, b, ("notes",)) for a, b in spans]
    return sorted((m.start, m.end, m.type) for m in d.findings(text, "tool", fields=fields))


def reads(d, key: str, value: str, other=None) -> dict:
    """The record scan with the library's label and with the caller's, and findings() with fields=."""
    obj = {"title": "One line.", key: value} if other is None else {**other, key: value}
    return {"library": in_record(d, obj, key), "caller": in_record(d, obj, key, last_key),
            "fields": with_fields(d, key, value)}


class AUnionEndsOnlyAtAClosingTag(unittest.TestCase):
    """Classes 1 and 2: `</` with no tag name and `>` is a part of the password."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_a_password_with_a_lone_angle_slash_is_masked_whole_at_a_field_start(self):
        for label in ("requirepass", "masterauth"):
            for pname, part in PARTS.items():
                value = part + "-xyz</9x!"
                for ename, end in ENDS.items():
                    text = f"{label} {value}{end}bind 127.0.0.1{end}"
                    start = len(label) + 1
                    for how, got in reads(self.d, "notes", text).items():
                        with self.subTest(label=label, part=pname, end=ename, read=how):
                            self.assertEqual(got, [(start, start + len(value), "SECRET")])   # 0.9.69: up to `</`

    def test_the_same_password_after_a_line_break_stays_masked_whole(self):
        # the control of the issue: with a line break first the scan of before reads the line start itself. A lone
        # CR first is no line start for the rules, and the step does not read a string whose first line is blank:
        # 0.9.69 and this release mask the IBAN only there (docs/KNOWN-GAPS.md)
        for ename, end in (("lf", "\n"), ("crlf", "\r\n")):
            value = IBAN + "-xyz</9x!"
            text = f"{end}requirepass {value}{end}bind 127.0.0.1{end}"
            start = text.index(value)
            got = reads(self.d, "notes", text)
            with self.subTest(end=ename):
                self.assertEqual(got["library"], [(start, start + len(value), "SECRET")])

    def test_a_closing_tag_still_ends_the_union(self):
        # Codex Gate A of #284: in HTML `</code>` after the Redis value is markup
        for tag in ("</code>", "</td>", "</ns:item>"):
            value = IBAN + "-xyz"
            text = f"<code>\rrequirepass {value}{tag}\nnext"
            start = text.index(value)
            for how, got in reads(self.d, "notes", text).items():
                with self.subTest(tag=tag, read=how):
                    self.assertEqual(got, [(start, start + len(value), "SECRET")])

    def test_a_union_of_the_cut_of_before_is_kept_where_the_longer_hit_takes_none(self):
        # a rule of your own finds `9x!` and the line after it: the hit up to its end overlaps that finding in part
        # and takes no union. The cut of 0.9.69 (up to `</`) holds the IBAN whole and stays: without it `-xyz`
        # was in clear
        from unittest import mock
        from maisecrets.detection import Sources, core, user_rule
        rule = user_rule("synth-tail", "SECRET", r"(9x!\s+bind)", keywords=("bind",), secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        d = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        value = IBAN + "-xyz</9x!"
        text = f"requirepass {value}\nbind 127.0.0.1\n"
        with mock.patch.object(core, "USER_RULE_BUDGET", 60.0):
            got = reads(d, "notes", text)
        tail = text.index("9x!")
        for how, spans in got.items():
            with self.subTest(read=how):
                covered = {i for s, e, _t in spans for i in range(s, e)}
                self.assertLessEqual(set(range(12, text.index("</"))), covered)   # 0.9.69: the union up to `</`
                self.assertLessEqual(set(range(tail, text.index("bind") + 4)), covered)

    def test_the_cut_reads_each_angle_slash_once(self):
        from maisecrets.detection import core, field_lines

        def make(n):
            text = "requirepass " + "a</9" * n + "</b>"
            return core.Match("k", "SECRET", "", 12, len(text), 1.0, None), text

        def run(arg):
            m, text = arg
            self.assertEqual(field_lines._cut(m, text).end, len(text) - 4)
        assert_linear(self, run, make, 262144)


class AnAuthLineWithCrlf(unittest.TestCase):
    """Class 5: the CR of a CRLF reads as a blank in the second read of the step."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_an_auth_line_with_crlf_is_masked_whole(self):
        for pname, part in PARTS.items():
            value = part + "-extra-testpass9"
            for ename, end in ENDS.items():
                text = f"AUTH {value}{end}PING{end}"
                for how, got in reads(self.d, "notes", text).items():
                    with self.subTest(part=pname, end=ename, read=how):
                        self.assertEqual(got, [(5, 5 + len(value), "SECRET")])   # 0.9.69 CRLF: the part only

    def test_the_second_read_keeps_the_offsets(self):
        from maisecrets.detection import field_lines
        for s, want in (("a\r\nb", "a \nb"), ("a\rb", "a\nb"), ("a\r\r\nb", "a\n \nb"), ("ab", "ab"), ("a\r", "a\n")):
            with self.subTest(s=s):
                self.assertEqual(field_lines._second(s), want)

    def test_a_long_run_of_crlf_costs_linear_time(self):
        from maisecrets.detection import field_lines
        assert_linear(self, field_lines._second, lambda n: "\r" * n + "\r\n" * n, 262144)

    def test_many_crlf_lines_cost_linear_time_up_to_a_large_field(self):
        def make(n):
            return {"title": "t", "notes": "".join(f"AUTH {IBAN}-x{i:06d}\r\nPING\r\n" for i in range(n))}

        def run(obj):
            got = leaves.findings_by_leaf(self.d, obj, "tool")
            self.assertTrue(got)
        assert_linear(self, run, make, 2048, wall=20.0)


class AKeyValueLineUnderAKeyWithAColon(unittest.TestCase):
    """Class 3, intended: the reader of key/value lines (personal._kv_line_hits) needs a record of two lines."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()
        cls.us = detector(("generic", "de", "us"))

    def test_one_key_value_line_is_no_record_under_any_key(self):
        # the issue's shape, as the gateway pins it: one `SSN: …` line and a line of text. The consumer's second scan
        # wrote `Kontakt: Details:` on a line of its own, a key/value line itself, so its scan read two such lines
        for key in ("Kontakt: Details", "a=b", "notes"):
            for ename, end in ENDS.items():
                with self.subTest(key=key, end=ename):
                    self.assertEqual(reads(self.d, key, f"SSN: {SSN}{end}ok then")["library"], [])

    def test_the_finding_of_the_consumer_comes_from_its_label_line(self):
        start = len("Kontakt: Details:\nSSN: ")
        self.assertEqual([(m.start, m.end) for m in self.d.findings(f"Kontakt: Details:\nSSN: {SSN}\nok then", "tool")],
                         [(start, start + len(SSN))])
        self.assertEqual(self.d.findings(f"notes:\nSSN: {SSN}\nok then", "tool"), [])   # a label with no value

    def test_a_second_key_value_line_in_the_string_masks_the_number_under_every_key(self):
        for key in ("Kontakt: Details", "a=b", "notes"):
            for ename, end in ENDS.items():
                text = f"name: synthetic{end}SSN: {SSN}{end}ok then"
                start = text.index(SSN)
                with self.subTest(key=key, end=ename):
                    self.assertEqual(reads(self.d, key, text)["library"], [(start, start + len(SSN), "ID_NUMBER")])

    def test_with_the_us_region_the_number_is_masked_under_every_key(self):
        for key in ("Kontakt: Details", "a=b", "notes"):
            for ename, end in ENDS.items():
                for how, got in reads(self.us, key, f"SSN: {SSN}{end}ok then").items():
                    with self.subTest(key=key, end=ename, read=how):
                        self.assertEqual(got, [(5, 5 + len(SSN), "US_SSN")])


class AVatIdAfterItsCompanysAddress(unittest.TestCase):
    """Class 4, intended: company_numbers._free_company_numbers (docs/DETECTION.md, the record guarantee)."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_the_vat_id_of_a_company_stays_text_in_one_line_and_in_several(self):
        for value in [VAT] + [VAT + end + "Deutschland" for end in ENDS.values()]:
            with self.subTest(value=value[11:]):
                self.assertEqual(in_record(self.d, {"address": ADDRESS, "vat": value}, "vat"), [])

    def test_without_the_address_the_vat_id_is_masked(self):
        for end in ENDS.values():
            value = VAT + end + "Deutschland"
            with self.subTest(end=repr(end)):
                self.assertEqual(in_record(self.d, {"title": "x", "vat": value}, "vat"), [(0, 11, "DE_VAT_ID")])
                self.assertEqual(with_fields(self.d, "vat", value), [(0, 11, "DE_VAT_ID")])

    def test_after_a_persons_address_the_vat_id_is_masked(self):
        # no legal form before the address: a sole trader's id stays masked
        obj = {"address": "Lindenstrasse 11, 10115 Berlin", "vat": VAT + "\nDeutschland"}
        self.assertEqual(in_record(self.d, obj, "vat"), [(0, 11, "DE_VAT_ID")])


def given(patterns, regions=("generic",)) -> Detector:
    """A detector with rules of your own, (id, type, pattern, keywords) each, the secret in group 1."""
    from maisecrets.detection import Sources, user_rule
    rules = [user_rule(i, t, p, keywords=k, secret_group=1) for i, t, p, k in patterns]

    class Given(Sources):
        def user_rules(self):
            return rules
    return Detector(regions=Active(regions=regions, languages=("en",), source="test"), sources=Given(),
                    references=NO_REFERENCES, host=Host(user="", year=2026))


class NoCharacterOfBaseIsLost(unittest.TestCase):
    """Round 2 of the reviews of #311: forms where the first version masked fewer characters than base (5f0871d2).
    The spans in the comments are those of base."""

    def setUp(self):
        from unittest import mock
        from maisecrets.detection import core
        self.budget = mock.patch.object(core, "USER_RULE_BUDGET", 60.0)   # the rules here are not about their time
        self.budget.start()
        self.addCleanup(self.budget.stop)

    def test_a_field_inside_the_value_keeps_the_union_up_to_the_first_angle_slash(self):
        # Gate B round 1 (GB-B1): the hit up to its end is cut at the separator before the inner field (`IBAN-x`);
        # the cut of 0.9.69 at `</` gave the longer union `IBAN-x,y`. The longer of both is taken
        d = detector()
        text = "description: requirepass " + IBAN + "-x,y</9x!,next=ok\nbind x"
        k = text.index("ok\n")
        got = d.findings(text, "tool", fields=[(13, len(text), ("description",)), (k, k + 2, ("description", "next"))])
        covered = {i for m in got for i in range(m.start, m.end)}
        start = text.index(IBAN)
        self.assertLessEqual(set(range(start, text.index("</"))), covered)   # base: [25,51), `IBAN-x,y`

    def test_a_rule_that_needs_a_crlf_after_a_lone_cr_line_start_keeps_its_hit(self):
        # Gate A round 1 (GA-B1): the read where a lone CR ends a line keeps each CRLF as it is; the read of the CR
        # of a CRLF as a blank is one more read, not its replacement
        d = given([("synth-crlf", "SECRET", r"(?m)^synth-ticket (\w{8})\r\n", ("synth-ticket",))])
        body = "note\rsynth-ticket " + "Ab3d" + "Ef5g" + "\r\nmore"
        start = body.index("Ab3d")
        for how, got in reads(d, "notes", body).items():
            with self.subTest(read=how):
                self.assertIn((start, start + 8, "SECRET"), got)   # base: [18,26) in each API

    def test_the_part_of_a_union_before_its_first_angle_slash_spreads_as_before(self):
        # Gate A rounds 1 and 3 (GA-B2): base spread the union up to `</` into a copy in another string; the wider
        # union of this release does not stand there. An ID_NUMBER rule: no other step finds the copy (with a SECRET
        # rule a step of the release before finds it, and the test could not fail)
        d = given([("synth-x", "ID_NUMBER", r"(?<=requirepass )(X\d{5})", ("requirepass",))])
        for value, tail in (("X12345" + "-xyz", "</9x!"), ("X12345" + "-qv7k", "</a!b")):
            obj = {"notes": f"requirepass {value}{tail}\nbind 127.0.0.1\n", "body": f"copy {value} there"}
            got = in_record(d, obj, "body")
            with self.subTest(tail=tail):
                self.assertEqual([(s, e) for s, e, _t in got], [(5, 5 + len(value))])   # base: [5,15)

    def test_many_crlf_lines_with_a_hit_of_the_blank_read_each_cost_linear_time(self):
        # Gate A round 1 (GA-B3): two anchored rules that need a blank before the line end; the read of the CR of
        # a CRLF as a blank gives a hit on each line
        d = given([("synth-a", "SECRET", r"(?m)^a(\d{6}) $", ()), ("synth-b", "SECRET", r"(?m)^b(\d{6}) $", ())])

        def make(n):
            return {"title": "t", "notes": "note\n" + "".join(f"a{i:06d}\r\nb{i:06d}\r\n" for i in range(n))}

        def run(obj):
            leaves.findings_by_leaf(d, obj, "tool")
        # the fixture times what it claims: each line of it gives a hit of the blank read
        got = [m for leaf, m in leaves.findings_by_leaf(d, make(64), "tool") if leaf and leaf.path == ("notes",)]
        self.assertEqual(len(got), 128)
        assert_linear(self, run, make, 4096, wall=20.0)

    def test_a_blank_read_hit_of_an_outer_field_takes_no_place_of_the_inner_fields_hit(self):
        # Gate A round 2 (GA-B1): the outer field's read of a CRLF as a blank gave `alpha` first, and the inner field's
        # hit of the read of #284 (`alpha omega`) was refused. The reads of the release before are admitted first
        d = given([("synth-crlf", "SECRET", r"(?m)^inner\ncue (alpha omega)\r\n", ("cue",)),
                   ("synth-blank", "SECRET", r"(?m)^cue (alpha) omega $", ("cue",))])
        text = "wrap: outside inner\rcue alpha omega\r\nend"
        fields = [(text.index("outside"), len(text), ("wrap",)), (text.index("inner"), len(text), ("wrap", "inner"))]
        a = text.index("alpha")
        for api, got in (("fields", d.findings(text, "tool", fields=fields)),
                         ("with", d.findings_with(text, "tool", fields=fields).findings)):
            with self.subTest(api=api):
                covered = {i for m in got for i in range(m.start, m.end)}
                self.assertLessEqual(set(range(a, a + len("alpha omega"))), covered)   # base: `alpha omega`

    def test_a_hit_of_the_lone_cr_read_after_the_angle_slash_keeps_its_characters(self):
        # Gate B round 2 (GB-M2), not reproduced: base masks the union up to `</` only ([12,38)); the rule of your
        # own adds no hit there. Every character of base stays masked
        d = given([("synth-tail", "SECRET", r"(?m)(9x!$\s^\w+)", ())], regions=("generic", "de"))
        value = IBAN + "-xyz</9x!"
        text = f"requirepass {value}\rbind 127.0.0.1\n"
        for how, got in (("record", in_record(d, {"title": "t", "notes": text}, "notes")),
                         ("fields", with_fields(d, "notes", text))):
            with self.subTest(read=how):
                self.assertLessEqual(set(range(12, text.index("</"))), {i for s, e, _t in got for i in range(s, e)})

    def test_the_closing_tag_needs_a_name_and_an_angle(self):
        # Gate B round 1 (M1): `</ab!` has no `>`: it stays in the value; `</td >` with a blank is a tag
        d = detector()
        tails = (("</ab!", False), ("</td >", True), ("</" + "t" * 80 + ">", True), ("</td" + " " * 6 + ">", True))
        for tail, tag in tails:
            value = IBAN + "-xyz"
            text = f"requirepass {value}{tail}\nbind 127.0.0.1\n"
            got = in_record(d, {"title": "t", "notes": text}, "notes")
            end = 12 + len(value) + (0 if tag else len(tail))
            with self.subTest(tail=tail[:8]):
                if tag and " " in tail:   # the Redis rule takes one word: no hit, the IBAN alone as in base
                    self.assertEqual(got, [(12, 12 + len(IBAN), "IBAN")])
                else:
                    self.assertEqual(got, [(12, end, "SECRET")])

    def test_a_hit_with_an_angle_slash_before_the_finding_it_holds_takes_the_union(self):
        # round 3 (the second pass): the cut of base at the first `</` leaves no part of the IBAN in the hit, so base
        # masks the IBAN alone; with no closing tag the hit holds it whole and the union masks the value
        d = detector()
        value = "ab</9x!" + IBAN
        text = f"requirepass {value}\nbind 127.0.0.1\n"
        self.assertEqual(in_record(d, {"title": "t", "notes": text}, "notes"), [(12, 12 + len(value), "SECRET")])

    def test_a_hit_of_the_blank_read_that_the_text_after_the_field_takes_away_is_dropped(self):
        # round 3 (L4): fields= reads the field before the text after it; a hit of the read where the CR of a CRLF is
        # a blank that needs the end of the text stays only where the field ends the text
        d = given([("synth-end", "SECRET", r"(?m)^cue (alpha) \n\Z", ())])
        field = "head\r\ncue alpha\r\n"
        for after, hit in (("", True), ("more text\n", False)):
            text = "wrap: " + field + after
            got = core_findings(d, text, [(6, 6 + len(field))])
            a = text.index("alpha")
            with self.subTest(after=after):
                self.assertEqual(any(s <= a and a + 5 <= e for s, e, _t in got), hit)

    def test_a_widening_takes_no_characters_of_a_finding_after_the_angle_slash(self):
        # Gate B r3: without the overlap check of the widening, the union ran over a card or phone after `</` and gave
        # overlapping spans; head and base keep the cut part and the finding after it apart
        d = detector()
        for pname, part in (("card", CARD), ("phone", PHONE)):
            value = IBAN + "-x</9x!" + part
            text = f"requirepass {value}\nbind 127.0.0.1\n"
            after = text.index(part)
            for how, got in reads(d, "notes", text).items():
                with self.subTest(part=pname, read=how):
                    spans = sorted((s, e) for s, e, _t in got)
                    self.assertTrue(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), got)   # no overlap
                    self.assertIn((12, text.index("</")), spans)
                    self.assertTrue(any(s <= after and after + len(part) <= e for s, e in spans), got)


class TheReadOfACrlfAsABlankComesLast(unittest.TestCase):
    """#313: the read of the CR of a CRLF as a blank (mode 2 of #311) is optional. It takes no characters of a value of
    the first pass before its spread, it runs after the first read is kept, and its time has a budget of its own."""

    RULE = ("synth-tk", "SECRET", r"(?m)^synth-ticket (\w{8})", ("synth-ticket",))
    TOKEN = "Ab3d" + "Ef5g"

    def setUp(self):
        from unittest import mock
        from maisecrets.detection import core
        self.budget = mock.patch.object(core, "USER_RULE_BUDGET", 60.0)
        self.budget.start()
        self.addCleanup(self.budget.stop)

    def test_a_copy_of_a_spread_value_before_a_crlf_is_masked_whole(self):
        # finding 1: the rule `synth-tail` takes the end of the copy in the read of the CR of a CRLF as a blank; that
        # hit took its characters before the spread, and the copy of the value of `notes` was refused whole
        d = given([("synth-x", "ID_NUMBER", r"(?<=requirepass )(X\d{5})", ("requirepass",)),
                   ("synth-tail", "ID_NUMBER", r"(?m)^copy \S+?-(qz\w*) $", ())])
        value = "X12345" + "-qz7k"
        for end in ("\n", "\r\n"):
            obj = {"notes": f"requirepass {value}</9x!\nbind 127.0.0.1\n", "body": f"copy {value}{end}there"}
            with self.subTest(end=repr(end)):   # one finding: the hit of the CRLF read joins the copy (a union)
                self.assertEqual(in_record(d, obj, "body"), [(5, 5 + len(value), "SECRET")])

    def test_a_copy_that_meets_two_other_copies_keeps_every_character_of_base(self):
        # round 1 of the gates: the copy that the spread now places first refused a copy that base placed. Both
        # orders are merged; the spans of base are in the comments
        v1, v2, v3 = "X12345" + "-qz7k", "Ab345" + "-X12345", "qz7k" + "-Y54321"
        tail = ("synth-tail", "ID_NUMBER", r"(?m)^copy \S+?-(qz\w*) $", ())
        cases = (("gate B", given([("synth-x", "ID_NUMBER", r"(?<=requirepass )(X\d{5})", ("requirepass",)),
                                   ("synth-y", "ID_NUMBER", r"(?<=masterauth qz7k-)(Y\d{5})", ("masterauth",)),
                                   ("synth-h", "ID_NUMBER", r"(?m)^copy (\w*X\d)\S* $", ()), tail]),
                  {"notes": f"requirepass {v1}</9x!\nbind 1\n", "conf": f"masterauth {v3}</9x!\nbind 2\n",
                   "body": f"copy {v1}-Y54321\r\nthere"}, 23),   # base [5,7) [12,23)
                 ("gate A", given([("synth-x", "ID_NUMBER", r"(?<=requirepass )(X\d{5})", ("requirepass",)),
                                   ("synth-a", "ID_NUMBER", r"(?<=masterauth )(Ab\d{3})", ("masterauth",)), tail]),
                  {"notes": f"requirepass {v1}</9x!\nbind 1\n", "conf": f"masterauth {v2}</9x!\nbind 2\n",
                   "body": f"copy Ab345-{v1}\r\nthere"}, 22))   # base [5,17) [18,22)
        for name, d, obj, end in cases:
            with self.subTest(case=name):
                self.assertEqual(in_record(d, obj, "body"), [(5, end, "SECRET")])   # one union holds all of base

    def test_a_deadline_in_the_crlf_read_keeps_the_hit_of_the_first_read(self):
        # finding 2: the deadline passes inside the read of mode 2; the hit that the first read of the same string
        # gave is in ScanIncomplete.findings
        from unittest import mock
        from maisecrets.detection import ScanIncomplete, core, field_lines
        d = given([self.RULE])
        body = "synth-ticket " + self.TOKEN + "\r\nmore\r\n"
        text = "notes: " + body
        clock, alone = {"now": 1000.0}, field_lines._alone

        def late_in_mode_2(part, on, channel, path, tail, fixtures=True, lone_cr=False):
            if lone_cr == 2:
                clock["now"] = 1e9
            return alone(part, on, channel, path, tail, fixtures, lone_cr)
        calls = (("fields", lambda: d.findings(text, "tool", fields=[(7, len(text), ("notes",))], deadline=2000.0),
                  lambda m: m, 20),
                 ("record", lambda: leaves.findings_by_leaf(d, {"title": "t", "notes": body}, "tool", deadline=2000.0),
                  lambda p: p[1] if p[0] is not None and p[0].path == ("notes",) else None, 13))
        for api, call, match, at in calls:
            clock["now"] = 1000.0
            with self.subTest(api=api), mock.patch.object(field_lines, "_alone", late_in_mode_2), \
                    mock.patch.object(core.time, "monotonic", lambda: clock["now"]):
                with self.assertRaises(ScanIncomplete) as cm:
                    call()
                self.assertIn((at, at + 8), [(m.start, m.end) for m in map(match, cm.exception.findings) if m])

    def test_the_crlf_read_does_not_spend_the_budget_of_a_rule_of_your_own(self):
        # finding 3: each step of a rule's regex costs one tick of a fake clock. The budget is set just above what the
        # rule spends without the read of mode 2; that read must not take the rule out
        import time
        from unittest import mock
        from maisecrets.detection import core, field_lines

        class Ticks:
            n = 0.0

            def __getattr__(self, name):
                return getattr(time, name)

            def perf_counter(self):
                self.n += 1.0
                return self.n
        body = "synth-ticket " + self.TOKEN + "\r\nmore\r\nsynth-ticket zz\r\n"
        text = "notes: " + body
        modes = field_lines._modes

        def spend(without_mode_2: bool, budget: float):
            d, slow = given([self.RULE]), mock.Mock()
            with mock.patch.object(core, "time", Ticks()), mock.patch.object(core, "USER_RULE_BUDGET", budget), \
                    mock.patch.object(core, "USER_RULE_BUDGET_PER_MB", 0.0), \
                    mock.patch.object(core, "_too_slow", slow), \
                    mock.patch.object(field_lines, "_modes", (lambda p: tuple(x for x in modes(p) if x != 2))
                                      if without_mode_2 else modes):
                got = d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
                got += [m for leaf, m in leaves.findings_by_leaf(d, {"title": "t", "notes": body}, "tool") if leaf]
            return d._regex_time["user:synth-tk"], slow.call_count, sorted((m.start, m.end) for m in got)
        spent, _slow, found = spend(True, 60.0)
        self.assertIn((20, 28), found)   # the fixture reads the field: the rule runs in the step
        self.assertEqual(spend(False, spent + 0.5)[1:], (0, found))

    def test_a_rule_slow_only_in_the_crlf_read_is_watched_and_taken_out(self):
        # round 1 of the gates (HIGH): the time of the read of mode 2 has its own sum, but the watch sees it. Over the
        # budget only the read of mode 2 stops (round 2). One tick of a fake clock per step of the regex
        import time
        from unittest import mock
        from maisecrets.detection import core, field_lines

        class Ticks:
            n = 0.0

            def __getattr__(self, name):
                return getattr(time, name)

            def perf_counter(self):
                self.n += 1.0
                return self.n
        rule = ("synth-blank", "SECRET", r"(?m)^synth-ticket (\w{8}) $", ("synth-ticket",))   # hits in mode 2 only
        body = "".join(f"synth-ticket Ab3d{i:04d}\r\n" for i in range(12))
        text = "notes: " + body

        modes = field_lines._modes

        def scan(budget: float, without_mode_2=False):
            d, slow = given([rule]), mock.Mock()
            with mock.patch.object(core, "time", Ticks()), mock.patch.object(core, "USER_RULE_BUDGET", budget), \
                    mock.patch.object(core, "USER_RULE_BUDGET_PER_MB", 0.0), \
                    mock.patch.object(core, "_too_slow", slow), \
                    mock.patch.object(field_lines, "_modes", (lambda p: tuple(x for x in modes(p) if x != 2))
                                      if without_mode_2 else modes):
                d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
                return d.slowest_user_rule(), slow, d
        (_r, main), _slow, _d = scan(60.0, True)
        (watched, total), slow, _d = scan(60.0)
        self.assertEqual((watched.id, slow.call_count), ("user:synth-blank", 0))
        self.assertGreater(total, main + 1)   # the watch sees the time of the read of mode 2
        _seen, slow, d = scan(main + 0.5)
        self.assertEqual((slow.call_count, d._spare_off), (0, {"user:synth-blank"}))
        spent = dict(d._spare_time)
        with mock.patch.object(core, "USER_RULE_BUDGET", main + 0.5):   # still over: mode 2 no longer runs the rule
            d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
        self.assertEqual(d._spare_time, spent)

    @staticmethod
    def _charged(charge: float):
        """core.time with a perf_counter that adds `charge` seconds to the first step of a rule's regex in the read of
        mode 2 (field_lines._alone with lone_cr 2) and nothing to any other step. Base 1a6fb298 has that read too."""
        import contextlib
        import time
        from unittest import mock
        from maisecrets.detection import core, field_lines
        state, alone = {"mode2": False, "n": 100.0, "calls": 0}, field_lines._alone

        class Clock:
            def __getattr__(self, name):
                return getattr(time, name)

            def perf_counter(self):
                if state["mode2"]:
                    state["calls"] += 1
                    if state["calls"] == 2:   # the end of the first step
                        state["n"] += charge
                return state["n"]

        def mode_2(part, on, channel, path, tail, fixtures=True, lone_cr=False):
            state["mode2"] = lone_cr == 2
            try:
                return alone(part, on, channel, path, tail, fixtures, lone_cr)
            finally:
                state["mode2"] = False
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(core, "time", Clock()))
        stack.enter_context(mock.patch.object(field_lines, "_alone", mode_2))
        return stack

    def _watched(self, rule=None):
        from maisecrets.detection import Sources, user_rule
        rule = rule or self.RULE
        rules, slow = [user_rule(*rule[:3], keywords=rule[3], secret_group=1)], []

        class Given(Sources):
            def user_rules(self):
                return rules

            def note_slow(self, rule, ms):
                slow.append(rule.id)
        return Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                        references=NO_REFERENCES, host=Host(user="", year=2026)), slow

    def test_a_crlf_read_within_the_allowance_of_both_reads_keeps_the_rule(self):
        # round 2 of the gates: a large read earns the rule time for each MB; the read of mode 2 costs more than the
        # floor of the budget but less than the allowance of both reads. 1a6fb298 keeps the rule; so must this
        self.budget.stop()   # the default budget (0.5 s, and 0.1 s for each MB)
        self.addCleanup(self.budget.start)
        d, slow = self._watched()
        big = "synth-ticket " + "w" * 1_000_000
        body = "synth-ticket " + self.TOKEN + "\r\nmore\r\n"
        with self._charged(0.55):
            d.findings(big, "tool")
            leaves.findings_by_leaf(d, {"title": "t", "notes": body}, "tool")
        self.assertGreater(d.slowest_user_rule()[1], 0.549)   # the charge landed in the read of mode 2
        got = [(m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, {"notes": "synth-ticket zz9Yx8Ww\n"}, "tool")
               if leaf]
        self.assertEqual((slow, getattr(d, "_spare_off", set()), got), ([], set(), [(13, 21)]))

    def test_a_slow_crlf_read_loses_no_hit_of_the_other_reads_of_the_record(self):
        # round 2 of the gates: one step of the read of mode 2 goes over the budget (default constants). With the LF
        # string first, 1a6fb298 masks it; here no order loses it and only the read of mode 2 stops, on one detector
        self.budget.stop()   # the default budget (0.5 s, and 0.1 s for each MB)
        self.addCleanup(self.budget.start)
        d, slow = self._watched()
        notes, message = "synth-ticket " + self.TOKEN + "\r\nmore\r\n", "synth-ticket zz9Yx8Ww\nmore\n"
        for call, obj in enumerate(({"message": message, "notes": notes}, {"notes": notes, "message": message}) * 2):
            with self.subTest(call=call, first=next(iter(obj))), self._charged(0.500005):
                got = {(leaf.path, m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, obj, "tool") if leaf}
                self.assertIn((("message",), 13, 21), got)
                self.assertIn((("notes",), 13, 21), got)
        self.assertEqual(slow, [])
        self.assertGreater(d.slowest_user_rule()[1], 0.500004)   # the charge landed in the read of mode 2

    def test_the_crlf_read_runs_again_once_the_rule_is_back_inside_its_allowance(self):
        # gate A round 3: a CRLF read over the budget stopped that read for the rule for good, also after a reload of
        # the rules (use_regions: _forget without the sums) and after a large read earned the rule more time. Base
        # 1a6fb298 runs the read again there and finds the value. Default budget constants
        self.budget.stop()   # the default budget (0.5 s, and 0.1 s for each MB)
        self.addCleanup(self.budget.start)
        rule = ("synth-blank", "SECRET", r"(?m)^synth-ticket (\w{8}) $", ("synth-ticket",))   # hits in mode 2 only
        d, _slow = self._watched(rule)
        with self._charged(0.55):
            leaves.findings_by_leaf(d, {"title": "t", "notes": "synth-ticket Ab3d0001\r\nmore\r\n"}, "tool")
        self.assertGreater(d.slowest_user_rule()[1], 0.549)   # the charge landed in the read of mode 2
        d._forget()   # what use_regions() does to the default detector
        d.findings("synth-ticket " + "w" * 1_120_000, "tool")   # 0.112 s more allowance: both sums are inside again
        body = "synth-ticket " + self.TOKEN + "\r\nmore\r\n"
        text = "notes: " + body
        got = d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
        self.assertIn((20, 28), [(m.start, m.end) for m in got])
        self.assertIn((13, 21), [(m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, {"notes": body}, "tool")
                                 if leaf])

    def test_a_reset_during_the_crlf_read_keeps_the_scan(self):
        # round 1 of the gates: Detector.reset() while a rule of your own runs in the read of mode 2 replaced the sums
        # under it (KeyError); the scan keeps its hit, as base does
        from unittest import mock
        from maisecrets.detection import core
        d = given([self.RULE])
        body = "synth-ticket " + self.TOKEN + "\r\nmore\r\n"
        text = "notes: " + body
        matches = core._matches

        def reset_first(rule, scanned, channel="prompt"):
            found = matches(rule, scanned, channel)
            if not (core.SPARE_READ.get() and rule.id.startswith("user:")):
                return found

            def run():
                d.reset()
                yield from found
            return run()
        with mock.patch.object(core, "_matches", reset_first):
            got = d.findings(text, "tool", fields=[(7, len(text), ("notes",))])
        self.assertIn((20, 28), [(m.start, m.end) for m in got])


if __name__ == "__main__":
    unittest.main()
