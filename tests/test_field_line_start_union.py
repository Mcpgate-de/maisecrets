"""A longer hit at a field start takes the union with the findings it overlaps (#284).

The step of #245 reads a string with a line break that stands after its label once more alone, as at a line start.
It added a hit of that read only where it overlapped no finding. A password that holds the shape of a card number, an
IBAN or a phone number (`requirepass <IBAN>-extra-testpass9`) was found there whole by the Redis rule, but the IBAN of
the scan of before overlapped it, so the hit was dropped and `-extra-testpass9` stayed in clear. The gateway's own
second scan took the union of both scans and masked the whole value.

Now a hit of the step that overlaps findings of before and reaches past them replaces them with one finding of the
union. The finding is a SECRET when any of them is one: the label says that the whole value is a password, and a card
number inside a password is no card of a person. A lone CR ends a line in the string read alone, as an LF does. The
label forms that the scan of before masks whole (netrc, `password:`, env lines) stay as they are. Synthetic values
only: a documented test IBAN, a card number that passes the Luhn check and is no documented one, a phone number of
the reserved Berlin test range, and values that name themselves.

Run: python3 -m unittest tests.test_field_line_start_union -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, leaves  # noqa: E402

IBAN = "DE89" + "3704" + "0044" + "0532" + "0130" + "00"
CARD = "4532" + "0151" + "1283" + "0366"   # passes the Luhn check; not a documented test number
PHONE = "+4930" + "12345678"
VALUES = {"card": CARD + "-extra-testpass9", "iban": IBAN + "-extra-testpass9", "phone": PHONE + "-extra-testpass9",
          "testpass_iban": "testpass-" + IBAN}
ENDS = {"lf": "\n", "crlf": "\r\n", "cr": "\r"}
# the rules that read a line start and take the whole last word: the keyword, then the value
ANCHORED = {"requirepass": "requirepass {v}{e}bind 127.0.0.1{e}", "masterauth": "masterauth {v}{e}bind 127.0.0.1{e}",
            "auth": "AUTH {v}{e}PING{e}"}
# the label forms that the scan of before masks whole: they keep their reading (frozen on origin/next b2021045)
WHOLE = {"netrc": ("machine db.example.org login synth password {v}{e}default login x{e}", 44),
         "password_colon": ("password: {v}{e}user: synth{e}", 10),
         "env": ("DB_PASSWORD={v}{e}APP_ENV=local{e}", 12)}
CONTAINERS = {"description": lambda t: {"issue": {"title": "synthetic", "description": t}},
              "note_body": lambda t: [{"id": 7, "body": t, "author": "synthetic"}]}
# what origin/next (b2021045) gave for the Redis forms: the card, IBAN or phone part only (the issue's shape)
FROZEN_NEXT = {"card": (0, 16), "iban": (0, 22), "phone": (0, 13), "testpass_iban": (9, 31)}


def detector() -> Detector:
    return Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="test"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))


def last_key(path) -> str:
    return next((str(k) for k in reversed(path) if not isinstance(k, int)), "")


def record(d, obj, text, label=None) -> list:
    kw = {"label": label} if label else {}
    return sorted((m.start, m.end, m.type) for leaf, m in leaves.findings_by_leaf(d, obj, "tool", **kw)
                  if leaf is not None and leaf.value == text)


def with_fields(d, text: str, path=("issue", "description")) -> list:
    pre = f"{path[-1]}: "
    key = pre + text
    return sorted((m.start - len(pre), m.end - len(pre), m.type)
                  for m in d.findings(key, "tool", fields=[(len(pre), len(key), path)]) if m.end > len(pre))


def reads(d, text: str) -> dict:
    """Each way the gateway reads the string: a record scan per container and label, and findings() with fields=."""
    out = {}
    for cname, make in CONTAINERS.items():
        for mode, label in (("library", None), ("caller", last_key)):
            out[cname, mode] = record(d, make(text), text, label)
    out["fields"] = with_fields(d, text)
    return out


class TheUnionOfAnOverlap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_a_password_that_holds_a_card_iban_or_phone_is_masked_whole_at_a_field_start(self):
        for form, shape in ANCHORED.items():
            start = shape.index("{v}")
            for vname, value in VALUES.items():
                for ename, end in ENDS.items():
                    if (form, ename) == ("auth", "crlf"):
                        continue   # the AUTH rule ends at an LF only; docs/KNOWN-GAPS.md, and the next test
                    text = shape.format(v=value, e=end)
                    want = [(start, start + len(value), "SECRET")]
                    for how, got in reads(self.d, text).items():
                        with self.subTest(form=form, value=vname, end=ename, read=how):
                            self.assertEqual(got, want)

    def test_an_auth_line_with_crlf_keeps_its_reading_of_before(self):
        # the AUTH rule ends a line at an LF only (no CR before it); the second read of #253 finds it in the LF form
        # and adds only where each hit it overlaps has its type, so the IBAN stays alone (docs/KNOWN-GAPS.md)
        text = ANCHORED["auth"].format(v=VALUES["iban"], e="\r\n")
        for how, got in reads(self.d, text).items():
            with self.subTest(read=how):
                self.assertEqual(got, [(5, 5 + len(IBAN), "IBAN")])

    def test_every_character_that_next_masked_stays_masked(self):
        # the differential on the issue's shapes: next's span of the card, IBAN or phone part lies inside the union
        for form, shape in ANCHORED.items():
            start = shape.index("{v}")
            for vname, value in VALUES.items():
                a, b = FROZEN_NEXT[vname]
                for ename, end in ENDS.items():
                    text = shape.format(v=value, e=end)
                    for how, got in reads(self.d, text).items():
                        with self.subTest(form=form, value=vname, end=ename, read=how):
                            covered = {i for s, e, _t in got for i in range(s, e)}
                            self.assertLessEqual(set(range(start + a, start + b)), covered)

    def test_a_label_form_that_was_masked_whole_keeps_its_reading(self):
        for form, (shape, start) in WHOLE.items():
            for vname, value in VALUES.items():
                for ename, end in ENDS.items():
                    text = shape.format(v=value, e=end)
                    for how, got in reads(self.d, text).items():
                        with self.subTest(form=form, value=vname, end=ename, read=how):
                            self.assertEqual(got, [(start, start + len(value), "SECRET")])

    def test_the_value_of_the_union_is_its_text(self):
        text = ANCHORED["requirepass"].format(v=VALUES["iban"], e="\n")
        obj = CONTAINERS["description"](text)
        got = [(leaf, m) for leaf, m in leaves.findings_by_leaf(self.d, obj, "tool") if leaf is not None]
        self.assertEqual(len(got), 1)
        leaf, m = got[0]
        self.assertEqual(m.value, VALUES["iban"])
        self.assertEqual(m.value, leaf.value[m.start:m.end])
        self.assertEqual(m.kind, "label-redis-conf-password")
        pre = "description: "
        got = self.d.findings(pre + text, "tool", fields=[(len(pre), len(pre) + len(text), ("description",))])
        self.assertEqual([(m.start, m.end, m.type, m.kind, m.value) for m in got],
                         [(len(pre) + 12, len(pre) + 12 + len(VALUES["iban"]), "SECRET", "label-redis-conf-password",
                           VALUES["iban"])])

    def test_the_union_spreads_only_into_free_characters(self):
        # a value found by the step spreads to the other strings of the record into free characters only (#245): in
        # another string the IBAN of the scan of before stays as it is (docs/KNOWN-GAPS.md)
        value = VALUES["iban"]
        obj = {"issue": {"description": ANCHORED["requirepass"].format(v=value, e="\n"), "note": value}}
        got = {(tuple(leaf.path), m.start, m.end) for leaf, m in leaves.findings_by_leaf(self.d, obj, "tool")
               if leaf is not None}
        self.assertIn((("issue", "description"), 12, 12 + len(value)), got)
        self.assertIn((("issue", "note"), 0, len(IBAN)), got)


class ALoneCarriageReturn(unittest.TestCase):
    """A lone CR ends a line in the string read alone, as an LF does."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_a_redis_line_ended_by_a_lone_cr_is_masked_at_a_field_start(self):
        sample = "Synth-Pass-424242-Kp7x"
        for text, start in ((f"requirepass {sample}\rbind 127.0.0.1\r", 12), (f"AUTH {sample}\rPING\r", 5)):
            for how, got in reads(self.d, text).items():
                with self.subTest(text=text[:5], read=how):
                    self.assertEqual(got, [(start, start + len(sample), "SECRET")])

    def test_a_lone_cr_in_a_text_with_lf_lines_ends_the_line_of_the_field(self):
        # the second read of #253 makes a lone CR an LF only in a text with no LF: here only the step reads it so
        sample = "Synth-Pass-424242-Kp7x"
        for body, start in ((f"requirepass {sample}\rbind 127.0.0.1\r", 12), (f"AUTH {sample}\rPING\r", 5)):
            text = "title: synthetic\ndescription: " + body
            a = len(text) - len(body)
            with self.subTest(text=body[:5]):
                self.assertEqual(self.d.findings(text, "tool"), [], "premise: the text alone reads no line start")
                got = [(m.start - a, m.end - a, m.type)
                       for m in self.d.findings(text, "tool", fields=[(a, len(text), ("description",))])]
                self.assertEqual(got, [(start, start + len(sample), "SECRET")])

    def test_a_password_line_last_in_the_field_with_a_lone_cr_after_it_is_masked(self):
        # Gate B F1: a record reads the string before a line break of its own; a CR at the end of the string is lone
        # there too (it read "\r" + "\n" as a CRLF, and the AUTH rule ends at an LF only)
        sample = "Synth-Pass-424242-Kp7x"
        for form, shape in (("requirepass", "note\nrequirepass {v}{e}"), ("masterauth", "note\nmasterauth {v}{e}"),
                            ("auth", "note\nAUTH {v}{e}")):
            for vname, value in (("sample", sample), ("iban", VALUES["iban"])):
                for ename, end in (("cr", "\r"), ("cr_cr", "\r\r")):
                    text = shape.format(v=value, e=end)
                    start = text.index(value)
                    for how, got in reads(self.d, text).items():
                        with self.subTest(form=form, value=vname, end=ename, read=how):
                            self.assertEqual(got, [(start, start + len(value), "SECRET")])

    def test_the_value_of_a_hit_read_in_the_lf_form_is_text_of_the_string(self):
        # a hit read in the LF form gives the value of the string: a CR that the read saw as an LF stays a CR
        from maisecrets.detection import core, field_lines
        w = "\nAUTH a\rb\r"
        lf = "\nAUTH a\nb\n"
        hit = core.Match("k", "SECRET", "a\nb", 6, 9, 1.0, "")
        self.assertEqual(field_lines._text_of(hit, w, lf), "a\rb")
        inner = core.Match("k", "SECRET", "b", 6, 9, 1.0, "")   # a capture inside the hit
        self.assertEqual(field_lines._text_of(inner, w, lf), "b")
        own = core.Match("k", "SECRET", "decoded", 6, 9, 1.0, "")   # a value of its own
        self.assertEqual(field_lines._text_of(own, w, lf), "decoded")

    def test_a_cr_before_a_crlf_is_no_line_end_of_its_own(self):
        # "\r\r\n" is one line end for #253: a first version that read its first CR as an LF lost this finding
        import crlf_cases
        cid, text, key = next(c for c in crlf_cases.texts() if c[0] == "fuzz1" + repr("\r\r\n"))
        self.assertEqual(key, "password", "premise: the case of the differential")
        obj = {"issue": {"title": "synthetic", key: text}}
        self.assertEqual([(s, e) for s, e, _t in record(self.d, obj, text)], [(6, 18)])   # origin/next b2021045
        self.assertEqual([(s, e) for s, e, _t in with_fields(self.d, text, ("issue", key))], [(6, 18)])

    def test_a_crlf_line_end_stays_one_line_end(self):
        # only a CR with no LF after it becomes a line end: a CRLF string reads as before
        sample = "Synth-Pass-424242-Kp7x"
        text = f"AUTH {sample}\r\nPING\r\n"
        for how, got in reads(self.d, text).items():
            with self.subTest(read=how):
                self.assertEqual(got, [(5, 5 + len(sample), "SECRET")])


class TheCostOfAUnion(unittest.TestCase):
    """Gate B F2: a string with a union per line cost the square of its lines (replaced) and a second scan by every
    rule; a read of a string with N unions is linear now."""

    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_replaced_is_linear_in_the_findings_and_unions_of_a_string(self):
        # 40,000 unions over 40,000 findings of one string: the pairwise test of e7f2d8ae took 22 s here, this 0.1 s
        import time
        from types import SimpleNamespace
        from maisecrets.detection import core, field_lines
        leaf, n = SimpleNamespace(path=("notes",), start=1), 40000
        found = [(leaf, core.Match("iban", "IBAN", "x", 10 * i + 2, 10 * i + 5)) for i in range(n)]
        new = [(leaf, core.Match("redis", "SECRET", "x", 10 * i, 10 * i + 8)) for i in range(n)]
        t0 = time.process_time()
        left = field_lines.replaced(found + [(leaf, core.Match("iban", "IBAN", "x", 10 * n + 2, 10 * n + 5))], new)
        self.assertLess(time.process_time() - t0, 2.0)
        self.assertEqual([(m.start, m.end) for _leaf, m in left], [(10 * n + 2, 10 * n + 5)])

    def test_a_string_with_a_union_per_line_reads_once_per_string(self):
        # one step read and one confirmation read per string, each by the step's rules and the rules of the findings
        # of before: never a read by every rule, never a read per union
        from unittest import mock
        from maisecrets.detection import field_lines
        lines = 200
        text = "note\n" + "".join(f"requirepass {IBAN}-x{i}\r" for i in range(lines))
        real_alone, real_on, calls = field_lines._alone, field_lines._on, {"alone": [], "on": 0}

        def alone(part, on, *a, **k):
            calls["alone"].append(on)
            return real_alone(part, on, *a, **k)

        def on(part, rules):
            calls["on"] += 1
            return real_on(part, rules)
        with mock.patch.object(field_lines, "_alone", alone), mock.patch.object(field_lines, "_on", on):
            got = record(self.d, CONTAINERS["description"](text), text)
        values = [f"{IBAN}-x{i}" for i in range(lines)]
        want = sorted((text.index(v + "\r"), text.index(v + "\r") + len(v), "SECRET") for v in values)
        self.assertEqual(got, want, "premise: a union per line, the whole password")   # next: the IBANs only
        # the read as the text is, the read where a lone CR ends a line, the confirmation of the unions
        self.assertEqual(len(calls["alone"]), 3)
        self.assertNotIn(None, calls["alone"])
        self.assertLessEqual(calls["on"], 3)   # per read of the string, never per union

    def test_many_unions_that_share_their_runs_spread_in_linear_time(self):
        # codex round 4 HIGH: unions that differ only in their signs share every run, and the rarest-run index of
        # _spread tried each of them in each string that holds those runs: 4,000 lines took 4.9 s in the spread, the
        # exact spread of #240 takes 0.05 s (one lookup per place of a first run and shape of a value: codex round 5,
        # so the values here differ in their length and in the offset of their first run too)
        import time
        from unittest import mock
        signs = "!#$%&+-./:=?@^~"   # no `*`: three of them are Markdown emphasis

        def mark(i: int, size: int) -> str:
            out = ""
            for _ in range(size):
                out, i = out + signs[i % len(signs)], i // len(signs)
            return out
        n = 4000
        values = [f"{signs[:i % 4]}{IBAN}{mark(i, 12 + i % 5)}commonsuffix" for i in range(n)]
        self.assertEqual(len({(len(v), v.index(IBAN)) for v in values}), 20, "premise: 20 shapes of a first run")
        obj = {"notes": "note\n" + "".join(f"requirepass {v}\r" for v in values),
               "copies": [f"{IBAN} and commonsuffix {i}" for i in range(n)]}
        real, spent = leaves._spread, [0.0]

        def spread(*a, **k):
            t0 = time.process_time()
            try:
                return real(*a, **k)
            finally:
                spent[0] += time.process_time() - t0
        with mock.patch.object(leaves, "_spread", spread):
            got = leaves.findings_by_leaf(self.d, obj, "tool")
        unions = {leaf.value[m.start:m.end] for leaf, m in got if leaf is not None and leaf.path == ("notes",)
                  and m.type == "SECRET"}
        self.assertEqual(unions, set(values), "premise: a union per line")
        self.assertLess(spent[0], 1.0)


def given(patterns) -> Detector:
    """A detector with rules of your own, in this order, each with its secret in group 1."""
    from maisecrets.detection import Sources, user_rule
    rules = [user_rule(f"synth-ticket-{i}", "SECRET", p, keywords=("synth-ticket",), secret_group=1)
             for i, p in enumerate(patterns)]

    class Given(Sources):
        def user_rules(self):
            return rules
    return Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                    references=NO_REFERENCES, host=Host(user="", year=2026))


def spans_with_fields(d, body: str, starts, prefix="notes: ") -> list:
    text = prefix + body
    fields = [(len(prefix) + s, len(text), ("notes",)) for s in starts]
    return sorted((m.start - len(prefix), m.end - len(prefix)) for m in d.findings(text, "tool", fields=fields)
                  if m.end > len(prefix))


class NoCharacterOfNextIsLost(unittest.TestCase):
    """Codex Gate A of #284: two cases where the first version masked fewer characters than origin/next (b2021045),
    with rules of your own. The values in brackets are the spans of next, frozen."""

    def setUp(self):
        from unittest import mock
        from maisecrets.detection import core
        self.budget = mock.patch.object(core, "USER_RULE_BUDGET", 60.0)   # the rules here are not about their time
        self.budget.start()
        self.addCleanup(self.budget.stop)

    def test_a_union_of_one_span_hides_no_hit_of_a_later_span(self):
        d = given((r"(?m)^synth-ticket (X12345 Y67890)", r"(?m)^X12345 (Y67890 Z11111)", r"synth-ticket (X12345)"))
        got = spans_with_fields(d, "synth-ticket X12345 Y67890 Z11111\nsynth-ticket", (0, 13))
        covered = {i for s, e in got for i in range(s, e)}
        self.assertLessEqual(set(range(13, 19)) | set(range(20, 33)), covered)   # next: [13,19) and [20,33)

    def test_a_rule_that_takes_a_cr_inside_a_value_keeps_its_hit(self):
        d = given((r'(?m)^synth-ticket "([^"\n]+)"',))
        body = 'synth-ticket "alpha\rbeta"\nok'
        self.assertEqual(spans_with_fields(d, body, (0,)), [(14, 24)])   # next: [14,24)
        got = sorted((m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, {"title": "t", "notes": body}, "tool")
                     if leaf is not None and leaf.value == body)
        self.assertEqual(got, [(14, 24)])

    def test_a_rule_before_the_hit_that_holds_a_part_keeps_its_finding_with_fields(self):
        # the #245 review case "a rule before it holds a part" in a fields= read: the rule of the finding of before
        # reads the span alone too, takes its part first, and the step's hit is no union (next: [17,20))
        d = given((r"TICKET-\d{3}\.(\d{3})", r"(?m)^SYNTH-TICKET-(\d{3}\.\d)"))
        self.assertEqual(spans_with_fields(d, "SYNTH-TICKET-424.242 x\nok", (0,)), [(17, 20)])

    def test_a_union_stops_before_a_closing_tag(self):
        # Codex Gate A of #284: the Redis rule takes one word, and in HTML `</code>` stands right after the value
        d = detector()
        value = IBAN + "-xyz"
        text = f"<code>\rrequirepass {value}</code>\nnext"
        start = text.index(value)
        for how, got in reads(d, text).items():
            with self.subTest(read=how):
                self.assertEqual(got, [(start, start + len(value), "SECRET")])

    def test_a_value_of_the_second_read_spreads_only_after_the_password_alone_on_a_first_line(self):
        # codex round 4 BLOCKER 1, built-in rules: the Redis value that the read where a lone CR ends a line found in
        # one string spread into another before #240 read it, and took the place of its longer finding there
        d = detector()
        value = "Ab3d" + "E5gH" + "9k"
        body = value + "!" + "Xy7" + "Zq2" + "\nnext"
        for order in ("notes", "body"):
            obj = {"issue": {"notes": "x\rrequirepass " + value + "\rmore", "body": body}}
            if order == "body":
                obj = {"issue": {"body": body, "notes": obj["issue"]["notes"]}}
            got = {(tuple(leaf.path), m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, obj, "tool")
                   if leaf is not None}
            with self.subTest(first=order):
                self.assertIn((("issue", "body"), 0, 17), got)   # next: [0,17), the password alone on its line
                self.assertNotIn((("issue", "body"), 0, 10), got)
                self.assertIn((("issue", "notes"), 14, 24), got)

    def test_a_value_of_the_second_read_spreads_into_free_characters(self):
        # after every step of before, a value of #284 spreads to the other strings of the record as found (exact)
        d = detector()
        value = "Ab3d" + "E5gH" + "9k"
        obj = {"issue": {"notes": "x\nnote\rrequirepass " + value + "\rmore", "title": f"see {value} there"}}
        got = sorted((tuple(leaf.path), m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, obj, "tool")
                     if leaf is not None)
        self.assertEqual(got, [(("issue", "notes"), 19, 29), (("issue", "title"), 4, 14)])   # next: none

    def test_a_hit_of_the_second_read_takes_no_place_of_the_password_alone_on_a_first_line(self):
        # codex round 4 BLOCKER 2, a rule of your own: the read where a lone CR ends a line gave a short capture, and
        # #240 then refused its longer finding of the whole first line (next: [0,13)) in each API
        d = given((r"(?m)^([A-Za-z0-9]{6})(?=.{7}$)",))
        body = "Ab3d" + "E5" + "!" + "Gh7J" + "k9" + "\r" + "synth-ticket" + "\n" + "more"
        self.assertEqual(spans_with_fields(d, body, (0,)), [(0, 13)])
        text = "notes: " + body
        got = d.findings_with(text, "tool", fields=[(7, len(text), ("notes",))]).findings
        self.assertEqual([(m.start - 7, m.end - 7) for m in got], [(0, 13)])
        got = sorted((m.start, m.end) for leaf, m in leaves.findings_by_leaf(d, {"title": "t", "notes": body}, "tool")
                     if leaf is not None and leaf.value == body)
        self.assertEqual(got, [(0, 13)])

    def test_a_union_stops_before_a_field_that_starts_inside_it(self):
        # codex round 4 MEDIUM: the Redis rule takes one word, and `,next=ok` after the value is a field of its own
        d = detector()
        value = IBAN + "-extra-testpass9"
        pre, body = "description: ", f"requirepass {value},next=ok\nbind x"
        text = pre + body
        k, start = text.index("ok\n"), len(pre) + 12
        outer = (len(pre), len(text), ("description",))
        for inner in ((k, k + 2), (text.index("next="), k + 2)):
            got = [(m.start, m.end, m.type)
                   for m in d.findings(text, "tool", fields=[outer, (*inner, ("description", "next"))])]
            with self.subTest(inner=inner):
                self.assertEqual(got, [(start, start + len(value), "SECRET")])
        # with no field inside it the comma may be a part of the password: the union holds it
        self.assertEqual([(m.start, m.end) for m in d.findings(text, "tool", fields=[outer])], [(start, k + 2)])

    def test_a_long_run_of_cr_before_an_lf_costs_linear_time(self):
        # e7f2d8ae's pattern `\r+(?![\r\n])` retried the run from each of its CRs: the square of the run (10.9 s)
        import time
        from maisecrets.detection import field_lines
        n = 40000
        text = "\r" * n + "\n"
        t0 = time.process_time()
        self.assertEqual(field_lines._LONE_CR.sub(field_lines._as_lf, text), "\n" * (n - 1) + "\r\n")
        self.assertLess(time.process_time() - t0, 1.0)
        self.assertEqual(field_lines._LONE_CR.sub(field_lines._as_lf, "a\r\rb\r\r\nc\r"), "a\n\nb\n\r\nc\n")


class WhatStaysAsItWas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = detector()

    def test_a_value_that_names_itself_stays_text_after_auth(self):
        # the issue's second observation: AUTH my-test-token-… under a description. The Redis rule refuses a value
        # that names itself as a test value at a real line start too, so the step adds nothing there either
        text = "AUTH my-test-token-4242abcd\nPING\n"
        self.assertEqual(self.d.findings(text, "tool"), [], "premise: at a real line start too")
        for how, got in reads(self.d, text).items():
            with self.subTest(read=how):
                self.assertEqual(got, [])

    def test_a_redis_line_ended_by_cr_cr_lf_is_masked_whole(self):
        # Gate B F3: the rules end a line at one CR before an LF at most, so origin/next (b2021045) masked the IBAN
        # only. The second read takes the first CR of "\r\r\n" as an LF; the first read keeps every hit of next (a
        # version that read "\r\r\n" so in the only read lost a key value of the CRLF corpus: ALoneCarriageReturn)
        for form, shape in ANCHORED.items():
            text = shape.format(v=VALUES["iban"], e="\r\r\n")
            start = shape.index("{v}")
            for how, got in reads(self.d, text).items():
                with self.subTest(form=form, read=how):
                    self.assertEqual(got, [(start, start + len(VALUES["iban"]), "SECRET")])

    def test_a_string_of_one_line_keeps_its_reading(self):
        # #245 reads only a string with a line break; a string of one line is no line start (docs/KNOWN-GAPS.md)
        text = "requirepass " + VALUES["iban"]
        for how, got in reads(self.d, text).items():
            with self.subTest(read=how):
                self.assertEqual(got, [(12, 34, "IBAN")])

    def test_a_hit_inside_a_finding_adds_nothing(self):
        # a hit of the step that a finding of before covers whole reaches past nothing: the finding stays as it is
        from maisecrets.detection import core, field_lines
        text = "abcdefghij"
        before = [core.Match("synthetic-before", "SECRET", text[0:8], 0, 8, 1.0, None)]
        taken = field_lines._Taken([], len(text), before)
        self.assertIsNone(taken.widen(core.Match("synthetic-step", "SECRET", text[2:6], 2, 6, 1.0, None)))
        self.assertEqual(taken.gone, set())
        # and two findings that hold the hit between them: it reaches past nothing
        before = [core.Match("synthetic-iban", "IBAN", text[2:4], 2, 4, 1.0, None),
                  core.Match("synthetic-phone", "PHONE", text[4:6], 4, 6, 1.0, None)]
        taken = field_lines._Taken([], len(text), before)
        self.assertIsNone(taken.widen(core.Match("synthetic-step", "SECRET", text[2:6], 2, 6, 1.0, None)))
        self.assertEqual(taken.gone, set())
        self.assertIsNotNone(taken.widen(core.Match("synthetic-step", "SECRET", text[2:7], 2, 7, 1.0, None)))

    def test_a_hit_that_a_finding_covers_in_part_adds_nothing(self):
        # a finding that reaches out of the hit: a rule that the step does not run may hold that part in the string
        # alone too, and both scans of the gateway then mask less than a union (#245, "a rule before it holds a part")
        from maisecrets.detection import core, field_lines
        text = "abcdefghijklmnop"
        before = [core.Match("synthetic-before", "SECRET", text[8:14], 8, 14, 1.0, None)]
        taken = field_lines._Taken([], len(text), before)
        self.assertIsNone(taken.widen(core.Match("synthetic-step", "SECRET", text[2:10], 2, 10, 1.0, None)))
        # and a hit that holds it whole takes the union, with the type of the SECRET
        before = [core.Match("synthetic-iban", "IBAN", text[4:8], 4, 8, 1.0, None)]
        taken = field_lines._Taken([], len(text), before)
        step = core.Match("synthetic-step", "SECRET", text[2:10], 2, 10, 1.0, None)
        got = taken.widen(step)
        self.assertEqual(got, (2, 10, before))
        self.assertEqual(taken.gone, {id(before[0])})
        union = field_lines._union(step, *got, text)
        self.assertEqual((union.kind, union.type, union.value, union.start, union.end),
                         ("synthetic-step", "SECRET", text[2:10], 2, 10))

    def test_the_union_is_a_secret_when_any_part_is_one(self):
        # a key/value reader of a person type that holds a SECRET of before: the union keeps the strictest handling
        from maisecrets.detection import core, field_lines
        text = "abcdefghijklmnop"
        inner = core.Match("synthetic-token", "SECRET", text[4:8], 4, 8, 1.0, None)
        step = core.Match("synthetic-person", "PHONE", text[2:12], 2, 12, 1.0, None)
        union = field_lines._union(step, 2, 12, [inner], text)
        self.assertEqual((union.kind, union.type, union.value, union.start, union.end),
                         ("synthetic-token", "SECRET", text[2:12], 2, 12))

    def test_a_hit_that_overlaps_a_key_part_adds_nothing(self):
        # findings_with() passes the key parts of the late rules as taken: a hit of the step never widens one
        from maisecrets.detection import core, field_lines
        text = "abcdefghijklmnop"
        before = [core.Match("synthetic-iban", "IBAN", text[3:6], 3, 6, 1.0, None)]
        taken = field_lines._Taken([(8, 11)], len(text), before)
        self.assertIsNone(taken.widen(core.Match("synthetic-step", "SECRET", text[2:14], 2, 14, 1.0, None)))
        self.assertEqual(taken.gone, set())
        self.assertFalse(taken.take(2, 14))
        # without the key part the same hit takes the union
        taken = field_lines._Taken([], len(text), before)
        self.assertIsNotNone(taken.widen(core.Match("synthetic-step", "SECRET", text[2:14], 2, 14, 1.0, None)))


def typed(specs) -> Detector:
    """A detector with rules of your own of the types given, (type, pattern) each, the secret in group 1."""
    from maisecrets.detection import Sources, user_rule
    rules = [user_rule(f"synth-ticket-{i}", t, p, keywords=("synth-ticket",), secret_group=1)
             for i, (t, p) in enumerate(specs)]

    class Given(Sources):
        def user_rules(self):
            return rules
    return Detector(regions=Active(regions=("generic",), languages=("en",), source="test"), sources=Given(),
                    references=NO_REFERENCES, host=Host(user="", year=2026))


def covered(d, body: str = "", obj=None) -> dict:
    """The characters of each API's finished result: findings and findings_with with fields= (offsets of `body`), and
    each string of findings_by_leaf (of `obj`, else of {"title", "notes": body})."""
    out = {}
    if obj is None:
        pre = "notes: "
        text = pre + body
        fields = [(len(pre), len(text), ("notes",))]
        for api, got in (("fields", d.findings(text, "tool", fields=fields)),
                         ("with", d.findings_with(text, "tool", fields=fields).findings)):
            out[api] = {i - len(pre) for m in got for i in range(max(m.start, len(pre)), m.end)}
        obj = {"title": "synthetic", "notes": body}
    for leaf, m in leaves.findings_by_leaf(d, obj, "tool"):
        if leaf is not None:
            out.setdefault(leaf.path[-1], set()).update(range(m.start, m.end))
    return out


class TheFinishedResultKeepsEveryCharacter(unittest.TestCase):
    """Gate A and B of round 5 of #284: the hits of #284 were admitted before the LF copy of #253 was merged and before
    the rest of a password around a token (#262) was found, and each of those steps then masked less than on
    origin/next (b2021045). Now each entry point admits them on its finished result. The spans in brackets are those
    of next, frozen; each must stay covered in every API."""

    def setUp(self):
        from unittest import mock
        from maisecrets.detection import core
        self.budget = mock.patch.object(core, "USER_RULE_BUDGET", 60.0)   # the rules here are not about their time
        self.budget.start()
        self.addCleanup(self.budget.stop)

    def assertKeeps(self, got: dict, want: dict) -> None:
        for api, span in want.items():
            with self.subTest(api=api):
                self.assertLessEqual(set(range(*span)), got.get(api, set()))

    def test_a_union_of_the_lf_copy_over_two_types_stays_whole(self):
        # Opus round 5: the LF read gave a union over a finding of another type, and union() of #253 dropped it with
        # the findings it held ([16,19) was left of [5,19))
        v = "QZ" + "1234" + "5678" + "9"
        d = typed([("MYNUM", r"(?m)(QZ\d{9})(?=-ab-cd$)"), ("OTHER", r"QZ\d{9}(-ab)")])
        got = covered(d, f"AUTH {v}-ab-cd\r\nPING synth-ticket\r\n")
        self.assertKeeps(got, {"fields": (5, 19), "with": (5, 19), "notes": (5, 19)})

    def test_a_short_hit_of_a_lone_cr_line_keeps_the_longer_finding_of_the_lf_copy(self):
        # codex round 5: a NAME of the read where a lone CR ends a line took six characters first, and the LF merge
        # then refused the SECRET of twelve ([18,24) was left of [18,30))
        w = "Ab3d" + "Ef5g" + "Hi7j"
        d = typed([("NAME", r"(?m)^synth-ticket (\w{6})"), ("SECRET", r"(?m)synth-ticket (\w{12})$")])
        got = covered(d, f"note\rsynth-ticket {w}\r\nmore")
        self.assertKeeps(got, {"fields": (18, 30), "with": (18, 30), "notes": (18, 30)})

    def test_a_hit_of_a_lone_cr_line_keeps_the_rest_of_the_password_around_a_token(self):
        # codex round 5: an admitted hit took the password label, and #262 then found no password around the token
        # ([35,63) was left of [31,67))
        from test_token_inside_a_password import runner_token
        d = given([r"(?m)^synth-ticket (\w+)"])
        got = covered(d, f"note\rsynth-ticket db_password9=abc.{runner_token()}!xyz\nend")
        self.assertKeeps(got, {"fields": (31, 67), "with": (31, 67), "notes": (31, 67)})
        # and each API takes the hit of #284 on its finished result (findings_with too: not inside its findings())
        self.assertKeeps(got, {"fields": (18, 30), "with": (18, 30), "notes": (18, 30)})

    def test_a_spread_hit_of_a_lone_cr_line_keeps_the_password_of_another_string(self):
        # codex round 5: the value spread into the label of another string's password ([17,45) was left of [13,49))
        from test_token_inside_a_password import runner_token
        d = given([r"(?m)^synth-ticket (\S+)"])
        obj = {"notes": "note\rsynth-ticket db_password9\nmore", "body": f"db_password9=abc.{runner_token()}!xyz"}
        got = covered(d, obj=obj)
        self.assertKeeps(got, {"body": (13, 49)})
        self.assertEqual(got["notes"], set(range(18, 30)), "premise: the hit of #284 is admitted")

    def test_unions_over_many_sets_of_rules_read_the_string_once(self):
        # Opus round 5: the confirmation read ran once per set of the rules of the findings a union held: 105 sets
        # in one string read it 105 times (68K characters: 4.96 s, next 0.87 s). Now once per string
        import random
        import string
        from unittest import mock
        from maisecrets.detection import field_lines
        rnd = random.Random(7)

        def run(n: int) -> str:
            return "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))
        shapes = [lambda: "gh" + "p_" + run(36), lambda: "gh" + "o_" + run(36), lambda: "gh" + "u_" + run(36),
                  lambda: "gh" + "r_" + run(36), lambda: "glp" + "at-" + run(20), lambda: "glr" + "t-" + run(20),
                  lambda: "gld" + "t-" + run(20), lambda: "lin" + "_api_" + run(40)]
        pairs = [(a, b) for a in range(len(shapes)) for b in range(a + 1, len(shapes))]
        values = [f"{shapes[a]()}-{shapes[b]()}-zz-extra{i}" for i, (a, b) in enumerate(pairs)]
        # a lone CR between the lines and an LF at the end: only the read of #284 sees a line start there
        body = "x\r" + "".join(f"requirepass {v}\r" for v in values) + "\n"
        real, reads = field_lines._whole, []

        def whole(part, *a, **k):
            reads.append(len(part))
            return real(part, *a, **k)
        with mock.patch.object(field_lines, "_whole", whole):
            got = covered(detector(), body)
        kinds = {m.kind for m in detector().findings("notes: " + body, "tool")}
        self.assertGreaterEqual(len(kinds), 6, "premise: the parts are findings of several rules")
        for v in values:
            at = body.index(v)
            self.assertLessEqual(set(range(at, at + len(v))), got["fields"], "premise: a union per line")
        self.assertLessEqual(len(reads), 3, "once per string and API, not once per set of rules")

    def test_a_cut_in_the_admission_reads_no_string_the_spread_may_reach_to_its_end(self):
        # codex round 5 MEDIUM: a cut in the admission kept a string that the spread of a union would reach in `read`
        from unittest import mock
        from maisecrets.detection import ScanIncomplete, field_lines
        d = given([r"(?m)^synth-ticket (\S+)"])
        obj = {"title": "see db_password9 here", "notes": "note\rsynth-ticket db_password9\nmore",
               "other": f"nothing here but {IBAN}"}
        whole = leaves.findings_by_leaf(d, obj, "tool")
        self.assertIn(("title", "db_password9"), {(leaf.path[-1], leaf.value[m.start:m.end]) for leaf, m in whole},
                      "premise: the hit spreads into the title")
        with mock.patch.object(field_lines, "_admit", side_effect=ScanIncomplete([])):
            with self.assertRaises(ScanIncomplete) as cut:
                leaves.findings_by_leaf(d, obj, "tool")
        self.assertEqual([leaf.path for leaf in cut.exception.read], [("other",)])
        self.assertTrue(any(m.type == "IBAN" for _leaf, m in cut.exception.findings), "the findings of before stay")

    def test_a_hit_over_a_finding_that_starts_before_it_or_ends_after_it_takes_no_union(self):
        # the three bisects of holds(): a finding that the hit holds only in part keeps the hit out, before it or after
        from maisecrets.detection import core, field_lines
        text = "abcdefghijklmnopqrst"

        def holds(spans, x, y):
            soft = [core.Match("synthetic", "IBAN", text[a:b], a, b, 1.0, None) for a, b in spans]
            got = field_lines._Taken([], len(text), soft).holds(x, y)
            return None if got is None else [(m.start, m.end) for m in got]
        self.assertIsNone(holds([(0, 5), (6, 8)], 2, 14))     # starts before the hit
        self.assertIsNone(holds([(6, 8), (12, 16)], 2, 14))   # ends after the hit
        self.assertIsNone(holds([(0, 20), (6, 8)], 2, 14))    # around the hit
        self.assertEqual(holds([(0, 2), (6, 8), (10, 12), (14, 16)], 2, 14), [(6, 8), (10, 12)])

    def test_a_finding_around_many_short_ones_refuses_each_hit_at_once(self):
        # codex round 5 HIGH: one finding around many short ones kept the furthest end above each hit, and each test
        # listed every finding before it (4,000 hits: 0.33 s, doubling the hits took four times as long)
        import time
        from maisecrets.detection import core, field_lines

        def run(n: int) -> float:
            size = 10 * n + 10
            soft = [core.Match("wide", "SECRET", "", 0, size, 1.0, None)]
            soft += [core.Match("short", "IBAN", "", 10 * i + 2, 10 * i + 5, 1.0, None) for i in range(n)]
            taken = field_lines._Taken([], size, soft)
            t0 = time.process_time()
            refused = sum(taken.holds(10 * i + 1, 10 * i + 8) is None for i in range(n))
            spent = time.process_time() - t0
            self.assertEqual(refused, n)
            return spent
        self.assertLess(run(40000), 1.0)   # the listing of before: about 30 s


class AStringIsNotItsPath(unittest.TestCase):
    def test_two_strings_with_the_same_path_keep_their_own_findings(self):
        # Opus round 6: the keys 1 and "1" (True and "true", None and "null") give one path; a string known by its
        # path took the findings of the other one, and the IBAN of one string was lost (next masked both)
        d = detector()
        redis = "requirepass " + VALUES["iban"] + "\nbind 127.0.0.1\n"
        plain = "hello world " + IBAN + " end"
        for a, b in ((1, "1"), ("1", 1), (True, "true"), ("true", True), (None, "null"), ("null", None)):
            for first in ("plain", "redis"):
                obj = {a: plain, b: redis} if first == "plain" else {a: redis, b: plain}
                got = {(leaf.value == redis, m.start, m.end) for leaf, m in
                       leaves.findings_by_leaf(d, obj, "tool", label=lambda p: "description") if leaf is not None}
                with self.subTest(keys=(a, b), first=first):
                    self.assertIn((False, 12, 34), got)   # the IBAN of the plain string
                    self.assertTrue({(True, 12, 34), (True, 12, 50)} & got)   # the redis string keeps its IBAN

    def test_equal_strings_of_two_objects_compare_once_per_string(self):
        # codex round 6: the cache of the confirmation read is shared by the strings of a record and keyed by the
        # string; for an equal string of another object each hit compared the whole string (16,000 hits: 0.8 s)
        from types import SimpleNamespace
        from unittest import mock
        from maisecrets.detection import core, field_lines
        compared = []

        class Counted(str):
            __hash__ = str.__hash__

            def __eq__(self, other):
                compared.append(1)
                return str.__eq__(self, other)

        n = 400
        text = "".join(f"x{i:05d}yyyy " for i in range(n))
        first = SimpleNamespace(path=("a",), start=1, value=Counted(text))
        second = SimpleNamespace(path=("b",), start=2 + len(text), value="".join(list(text)))   # equal, its own object
        self.assertIsNot(first.value, second.value)
        out, later, ours = [], [], {}
        for leaf in (first, second):
            for i in range(n):
                out.append((leaf, core.Match("short", "IBAN", "", 10 * i + 1, 10 * i + 5, 1.0, None)))
                later.append((leaf, core.Match("wide", "SECRET", "", 10 * i, 10 * i + 9, 1.0, None), False))
        confirmed = {("wide", 10 * i, 10 * i + 9) for i in range(n)}
        with mock.patch.object(field_lines, "_whole", lambda *a, **k: confirmed):
            new = field_lines.record_union(out, later, ours, "tool", {})
        self.assertEqual(len(new), 2 * n)   # the premise: each hit takes its union in both strings
        self.assertLessEqual(len(compared), 4)   # before: two whole compares per hit of the second string


if __name__ == "__main__":
    unittest.main()
