"""The label rules of the rule loop try their regex only near a label word (#129): the same matches and findings.

Run: python3 -m unittest tests.test_label_places -v
Each match of a rule of core._AT_LABEL_WORDS holds one of its literals (a label word, a command name) at most a few
characters after its start: label_starts.leads_near passes over a part of bounded width before the word (the compound
of "db-password"), and finditer_near tries the regex at each start in that reach of a place of the word, in order.
Four regexes of the literal forms (_literal_hits) take the places of their leading literals. The references: the
regex over the whole text, and whole scans with every rule on its old path. The corpus: the false-hit corpora, the
bench bank, 300 KB of the documents, texts made for each rule in every label language, and each text again in upper
case and with the letters that `re` folds in its own way.
"""
from __future__ import annotations

import os
import random
import re
import string
import sys
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import fp_corpus  # noqa: E402
import fp_corpus_forms  # noqa: E402
import fp_corpus_pii  # noqa: E402
from bench import cases as bench_cases  # noqa: E402
from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, core, label_starts  # noqa: E402
from maisecrets.detection import value_checks  # noqa: E402
from maisecrets.detection.regions import label_languages_available  # noqa: E402

ODD = {"s": "ſ", "k": "K", "i": "ı", "I": "İ", "u": "µ"}
# values made at run time: a literal value after a label would be a secret shape in the tree (scripts/scan_tree.py)
_RNG = random.Random(129)
V = "".join(_RNG.choice(string.ascii_letters) for _ in range(6)) + "7#" + "".join(
    _RNG.choice(string.ascii_letters + string.digits) for _ in range(6))
TOKEN = "".join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(120))


def variants(text: str) -> list:
    odd = "".join(ODD.get(c, c) for c in text)
    return [text, text.upper(), odd, odd.upper()]


def fixtures() -> list:
    """A text for each routed rule and each label word: the compound before the word, every language."""
    out = [f"use {V} as the password", f"the password for the vpn box is {V}", f"the wifi password here is {V}",
           f"my password is {V}.", f"mysql -u root -p{V} db", f"redis-cli -h host -a {V} ping",
           f"tool --db-password {V} --x", f"define('AUTH_KEY', '{V}{V}');", f"x-amz-security-token: {TOKEN}",
           f"the api key is {V}{V}", f"my api key is {V}{V}", 'passwords = ["' + V + V + '"]',
           f"(pw:{V})", f"host/pwd: {V} more", 'variable "db_password" {\n  default = "' + V + '"\n}',
           f"CREATE USER x IDENTIFIED BY '{V}';", f"ConvertTo-SecureString '{V}' -AsPlainText"]
    for words in core._PW_WORDS_OF.values():
        for w in words:
            word = re.sub(r"\(\?:([^|)]*)\|[^)]*\)", r"\1", w).replace("[ \\t]+", " ").replace("[ -]", " ")
            word = word.replace("(?:", "").replace(")?", "").replace("[码碼]", "码")
            for form in ("{w}: {v}", "{w} {v}.", "Admin-{w} ist {v}", "db-{w} -> {v}", "the {w}, {v}, works",
                         "wlan{w} = {v}", "my{w} {v}"):
                out.append(form.format(w=word, v=V))
    return out


def corpus() -> list:
    texts = fixtures()
    for rows in (fp_corpus.NO_HIT, fp_corpus.HIT, fp_corpus_pii.PII_NO_HIT, fp_corpus_pii.POSITIVE,
                 fp_corpus_forms.FORMS_NO_HIT, fp_corpus_forms.FORMS_HIT):
        texts += [row[1].replace("§", "") for row in rows if isinstance(row[1], str)]
    texts += [c["text"] for c in bench_cases.load_bank(ROOT / "bench" / "bank")]
    return texts


def docs(size: int = 300_000) -> list:
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "docs").glob("*.md")))
    return [text[i:i + 50_000] for i in range(0, size, 50_000)]


def every_language() -> Detector:
    langs = tuple(label_languages_available())
    return Detector(regions=Active(regions=("generic", "de", "us"), languages=langs, source="test"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="test", year=2026))


def any_length():
    """Every text takes the places, also a short one."""
    import contextlib
    stack = contextlib.ExitStack()
    stack.enter_context(unittest.mock.patch.object(label_starts, "MIN_TEXT", 0))
    stack.enter_context(unittest.mock.patch.object(core, "_LABEL_MIN_TEXT", 0))
    return stack


def spans(matches) -> list:
    return [(m.span(), m.groups()) for m in matches]


def plain(rx, text, room=0, extra=frozenset()):
    return rx.finditer(text)


LITERAL_FORMS = {"_LIT_NOTE[1]": value_checks._LIT_NOTE[1], "_LIT_TF": value_checks._LIT_TF,
                 "_LIT_SQL": value_checks._LIT_SQL, "_LIT_PS": value_checks._LIT_PS}


class LabelPlaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = every_language()
        cls.det.findings("x", channel="tool")
        with cls.det.activate():
            cls.rules = {r.id: r for r in core.rules() if r.id in core._AT_LABEL_WORDS}

    def reach(self, rule) -> int:
        return 0 if rule.id == "label-secret-list" else core._LABEL_REACH

    def test_each_routed_rule_has_label_words_and_the_corpus_hits_it(self):
        self.assertEqual(set(self.rules), set(core._AT_LABEL_WORDS), "a routed rule is not among the rules")
        texts = corpus()
        for rid, rule in sorted(self.rules.items()):
            with self.subTest(rule=rid):
                for t in ("x", "密码"):        # both forms of a rule with CJK words
                    rx = rule.regex._for(t)
                    self.assertIsNotNone(label_starts.leads_near(rx.pattern, rx.flags, self.reach(rule)),
                                         "a routed rule lost its label words")
                self.assertTrue(any(rule.regex._for(t).search(t) for t in texts), "no text of the corpus hits it")
        for name, rx in LITERAL_FORMS.items():
            with self.subTest(form=name):
                self.assertIsNotNone(label_starts.leads(rx.pattern, rx.flags))
                self.assertTrue(any(rx.search(t) for t in texts), "no text of the corpus hits it")

    def test_each_routed_rule_finds_what_its_regex_finds(self):
        texts = [v for t in corpus() for v in variants(t)] + [v for d in docs() for v in variants(d)]
        hits = 0
        with any_length():
            for t in texts:
                for rid, rule in self.rules.items():
                    rx = rule.regex._for(t)
                    want = spans(rx.finditer(t))
                    got = spans(core._near_label(rule, t, self.reach(rule)))
                    if got != want:
                        with self.subTest(rule=rid, text=t[:40]):
                            self.assertEqual(got, want)
                    hits += len(want)
                for name, rx in LITERAL_FORMS.items():
                    want = spans(rx.finditer(t))
                    got = spans(label_starts.finditer_near(rx, t, 0, core._LABEL_CHARS))
                    if got != want:
                        with self.subTest(form=name, text=t[:40]):
                            self.assertEqual(got, want)
                    hits += len(want)
        self.assertGreater(hits, 500, "the corpus has matches to compare")

    def test_a_scan_finds_what_it_found_on_the_old_path(self):
        texts = [v for t in corpus() for v in variants(t)] + docs(100_000)
        for channel in ("tool", "prompt"):
            with self.subTest(channel=channel):
                with unittest.mock.patch.object(core, "_near_label", lambda *a: None), \
                        unittest.mock.patch.object(label_starts, "finditer_near", plain):
                    before = [self.det.findings(t, channel=channel) for t in texts]
                with any_length():
                    after = [self.det.findings(t, channel=channel) for t in texts]
                for t, b, a in zip(texts, before, after):
                    if [(m.kind, m.start, m.end) for m in a] != [(m.kind, m.start, m.end) for m in b]:
                        with self.subTest(text=t[:40]):
                            self.assertEqual(a, b)
                self.assertTrue(any(any(m.kind in core._AT_LABEL_WORDS for m in b) for b in before),
                                "the premise: a routed rule finds something")

    def test_a_long_text_takes_the_places_and_finds_the_same(self):
        rng = random.Random(7)
        filler = "\n".join(" ".join(rng.choice(["deploy", "pass", "the", "db-pass", "Kennwort", "using", "word"])
                                    for _ in range(12)) for _ in range(2400))
        text = filler + "\n" + "\n".join(fixtures()) + "\n" + filler.upper()
        self.assertGreaterEqual(len(text), core._LABEL_MIN_TEXT)
        for channel in ("tool", "prompt"):
            with unittest.mock.patch.object(core, "_near_label", lambda *a: None), \
                    unittest.mock.patch.object(label_starts, "finditer_near", plain):
                before = self.det.findings(text, channel=channel)
            self.assertEqual(self.det.findings(text, channel=channel), before)
            self.assertTrue(any(m.kind in core._AT_LABEL_WORDS for m in before), "the premise: a routed hit")
        self.assertIsNone(getattr(label_starts._SLOT, "text", None), "the scan keeps its text after its end")

    def test_a_scan_without_the_personal_data_pass_keeps_no_text(self):
        # the pass releases the text at its end; a scan with a rule list of its own has no pass
        text = "the db-password is " + V + "\n" + "word " * 7000
        rule = self.rules["label-password-after-word"]
        with self.det.activate(), any_length():
            got = core._scan(text, rule_list=[rule], channel="tool")
        self.assertTrue(got, "the premise: the rule finds the value")
        self.assertIsNone(getattr(label_starts._SLOT, "text", None), "the scan keeps its text after its end")

    def test_a_literal_stands_within_its_reach_in_every_match(self):
        rng = random.Random(11)
        heads = ["", "(?:[a-z]{1,4}-)?", "[xy]{2}", "(?:q|[0-9]{0,3})", "(?:ab|[a-c]{3})?", "\\w?", "\\w{1,3}",
                 "[0-9]{1,2}", "(?:\\w{1,4}|)"]
        for _ in range(1500):
            words = ["".join(rng.choice("abKſ") for _ in range(rng.randint(1, 3))) for _ in range(3)]
            words.append(rng.choice(words).upper())      # the same literal in another case
            # a passed part before the whole group, or before each way of its own (the same literal in two ways)
            body = "|".join(rng.choice(heads) + re.escape(w) + rng.choice(["", "?", "+", "[0-9]?", r"\b"])
                            for w in words)
            head = rng.choice(heads)
            group = rng.choice(["(?:{})", "({})", "(\\d?(?:{}))"]).format(body)
            pattern = rng.choice(["(?i)", "", "(?<![a-z])", "(?i)(?<!x)"]) + head + group + rng.choice(
                ["", ":", r"\s*=", "[ab]"])
            rx = re.compile(pattern)
            lead = label_starts.leads_near(rx.pattern, rx.flags, 6)
            text = "".join(rng.choice("abcxyzKkqſSK01:=- ") for _ in range(400))
            if lead is None:
                continue
            for m in rx.finditer(text):
                with self.subTest(pattern=pattern):
                    self.assertTrue(any(re.match(re.escape(s), text[m.start() + k:], re.IGNORECASE)
                                        for s, off in lead.items() for k in range(off + 1)),
                                    f"{m.group()!r} holds none of {lead} in its reach")
            with any_length():
                self.assertEqual(spans(label_starts.finditer_near(rx, text, 6)), spans(rx.finditer(text)), pattern)

    def test_the_reach_passes_over_bounded_parts_only(self):
        self.assertEqual(label_starts.leads_near(r"(?:[a-z]{2,5}-)?pass", 0, 24), {"-pa": 5, "pas": 0})
        self.assertIsNone(label_starts.leads_near(r"(?:[a-z]{2,30}-)?pass", 0, 24), "past the room")
        self.assertIsNone(label_starts.leads_near(r"[a-z]+-pass", 0, 24), "no bound")
        self.assertIsNone(label_starts.leads_near(r"(?:[a-z]{2,5}-)?pass", 0, 0), "no room: leads() as before")
        self.assertEqual(label_starts.leads_near(r"(?:(?!)x|ab)c", 0, 1), {"abc": 0}, "(?!) holds no string")
        # leads() as before #129: a parser that makes (?!) a FAILURE op ends the literal there (None); one that makes
        # it an empty look-ahead passes it, so the way gives "xc" (which Python does which is the parser's matter)
        parser, constants = label_starts._parser()
        failure = any(op is getattr(constants, "FAILURE", object()) for op, _av in parser.parse(r"(?!)x", 0))
        before = None if failure else ("abc", "xc")
        self.assertEqual(label_starts.leads(r"(?:(?!)x|ab)c", 0), before)
        self.assertEqual(label_starts.leads(r"(?:[a-z]{2,5}-)?pass", 0), None)

    def test_a_place_found_later_can_reach_back_before_an_earlier_one(self):
        # "-pa" reaches 20 back, "pas" none: a start before the place of "pas" must still be tried for the "-pa"
        # that the finder gives after it
        rx = re.compile(r"(?<![\w-])(?:[a-z]{2,20}-)?pass(?:word)?:[ \t]+(\w+)")
        for text in ("x pass x " + "abcdefghij-password: v1 " + "pass " * 3,
                     # the place of "pass" inside the compound comes first; the "-pa" after it reaches back past it
                     "y" * 40 + " " + "abcdefghij" + "pass" + "abcdef" + "-password: v1 " + "pass " * 3):
            with any_length():
                self.assertEqual(spans(label_starts.finditer_near(rx, text, 24)), spans(rx.finditer(text)), text)
                self.assertTrue(spans(rx.finditer(text)))

    def test_a_short_literal_in_the_copy_carries_the_reach_of_its_way(self):
        # "Q" (after up to 5 digits) and "qz" fold to "q" and "qz" in the copy: the finder takes "qz", whose reach
        # must be that of "q", or the match "12qz" (the Q way, starting 2 before the place) is lost
        rx = re.compile(r"(?i)(?:[0-9]{1,5}Q[a-z]|qz)")
        self.assertEqual(label_starts.leads_near(rx.pattern, rx.flags, 24), {"Q": 5, "qz": 0})
        text = "x 12qz yy 3Qa qz " * 3
        with any_length():
            self.assertEqual(spans(label_starts.finditer_near(rx, text, 24)), spans(rx.finditer(text)))

    def test_each_literal_keeps_the_largest_reach_of_its_ways(self):
        # Gate B: each case lost or moved a match under a one-line fault in the offsets (_merge, the shorter literal
        # that keeps a longer one, the offset of a sub-pattern after a passed part, a literal that differs in case)
        cases = [(r"(?:\w{1,5}sa|SAB)", 8, "  xxxxsab  "), (r"(?:pa|\w{1,3}pa)", 8, "  xxpa  "),
                 (r"(?:pa|\w{1,4}pas)", 8, "  xxpas  "), (r"\w{1,4}(\d{1,3}pa)", 12, "  xxxx123pa  ")]
        with any_length():
            for pattern, room, text in cases:
                rx = re.compile(pattern)
                with self.subTest(pattern=pattern):
                    self.assertIsNotNone(label_starts.leads_near(pattern, 0, room))
                    self.assertEqual(spans(label_starts.finditer_near(rx, text, room)), spans(rx.finditer(text)))
                    self.assertTrue(spans(rx.finditer(text)))

    def test_places_inside_a_long_match_are_passed_over(self):
        # each place inside a long match was listed and dropped one by one: 1 MB took 17.5 s (Gate B)
        rx = re.compile(r"(?i)(?:[a-z]{1,3}-)?pw=\S+")
        text = "x pw=" + "a-pw=" * 60000
        with any_length():
            got = spans(label_starts.finditer_near(rx, text, 8))
        self.assertEqual(got, spans(rx.finditer(text)))
        offs = label_starts.leads_near(rx.pattern, rx.flags, 8)
        finder = re.compile(label_starts._trie({s.lower(): k for s, k in offs.items()}))

        class Counted:
            n = 0

            def search(self, *a):
                Counted.n += 1
                return finder.search(*a)
        self.assertEqual(spans(label_starts._near_places(rx, Counted(), {s.lower(): k for s, k in offs.items()},
                                                         text, text.lower())), got)
        self.assertLess(Counted.n, 100, "the places inside the long match were listed one by one")

    def test_the_tree_of_the_finder_matches_what_the_alternation_matches(self):
        rng = random.Random(3)
        for _ in range(300):
            words = {"".join(rng.choice("ab-c") for _ in range(rng.randint(1, 4))) for _ in range(rng.randint(1, 8))}
            text = "".join(rng.choice("abc- x") for _ in range(300))
            flat = re.compile("|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)))
            tree = re.compile(label_starts._trie(words))
            for pos in range(len(text) + 1):
                a, b = flat.search(text, pos), tree.search(text, pos)
                self.assertEqual(a and (a.start(), a.group()), b and (b.start(), b.group()), (words, pos))

    def test_a_dense_text_falls_back_after_its_budget_and_finds_the_same(self):
        rule = self.rules["label-password-after-word"]
        text = "ab-pass " * 6000 + "the db-password is " + V + "\n"
        rx = rule.regex._for(text)

        class Counted:
            def __init__(self, rx):
                self.rx, self.pattern, self.flags, self.tries = rx, rx.pattern, rx.flags, 0

            def match(self, *a):
                self.tries += 1
                return self.rx.match(*a)

            def finditer(self, *a):
                return self.rx.finditer(*a)
        counted = Counted(rx)
        self.assertEqual(spans(label_starts.finditer_near(counted, text, core._LABEL_REACH, core._LABEL_CHARS)),
                         spans(rx.finditer(text)))
        self.assertLessEqual(counted.tries, max(64, len(text) // label_starts._DENSE) + 1)
        self.assertGreater(counted.tries, 0, "the places were not used")


if __name__ == "__main__":
    unittest.main()
