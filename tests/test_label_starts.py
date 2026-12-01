"""A label regex of the personal-data pass is tried only where a match can start (#129): the same matches and findings.

Run: python3 -m unittest tests.test_label_starts -v
maisecrets/detection/label_starts.py finds the places of a pattern's leading literals in a copy of the text whose
characters stand for their case groups (as `re` matches them under re.IGNORECASE) and tries the pattern only there.
The references: `rx.finditer(text)` for each regex with leading literals, and whole scans with the old loop. The
corpus: the false-hit corpora, the bench bank, the documents of the repository, and each text again in upper case and
with the letters that `re` folds in its own way (the long s, the Kelvin sign, the dotless i, the capital I with dot).
Each of the routed regexes must match somewhere in the corpus and its fixtures.
"""
from __future__ import annotations

import os
import random
import re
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
from maisecrets import detect  # noqa: E402
from maisecrets.detection import id_labels, label_starts, personal, phone_forms  # noqa: E402

# the letters that re folds in its own way under re.IGNORECASE, or that str.lower() changes in length
ODD = {"s": "ſ", "k": "K", "i": "ı", "I": "İ", "u": "µ"}


def variants(text: str) -> list:
    odd = "".join(ODD.get(c, c) for c in text)
    return [text, text.upper(), odd, odd.upper()]


# synthetic texts for the routed regexes that the corpora do not hit
FIXTURES = ["payer: Ada Quill\nPolicyholder = \"Bo Varn-Lind\"\n", "Dear Ada Quill, the build is green.\nHi Bo,\n",
            "Hello Ada!\nHey Cy Moor: done\n", "Mrs. Ada Quill and Mr Bo Varn signed. MS. Cy Lee\n",
            "the \u03bcm value, \u039cM and \u00b5m"]


def corpus() -> list:
    texts = list(FIXTURES)
    for rows in (fp_corpus.NO_HIT, fp_corpus.HIT, fp_corpus_pii.PII_NO_HIT, fp_corpus_pii.POSITIVE,
                 fp_corpus_forms.FORMS_NO_HIT, fp_corpus_forms.FORMS_HIT):
        texts += [row[1].replace("§", "") for row in rows if isinstance(row[1], str)]
    texts += [c["text"] for c in bench_cases.load_bank(ROOT / "bench" / "bank")]
    return texts


def label_regexes() -> list:
    """Every module-level regex of the pass that has leading literals."""
    out = []
    for mod in (personal, id_labels, phone_forms):
        for name, rx in sorted(vars(mod).items()):
            items = rx if isinstance(rx, tuple) else (rx,)
            for i, r in enumerate(items):
                if hasattr(r, "finditer") and isinstance(getattr(r, "pattern", None), str) and not isinstance(r, type):
                    if label_starts.leads(r.pattern, r.flags) is not None:
                        out.append((f"{mod.__name__.rsplit('.', 1)[1]}.{name}" + (f"[{i}]" if len(items) > 1 else ""),
                                    r))
    return out


NO_LEADS = {"_PERSON_CUE_RES[2]"}    # the name comes first: no literal start, it runs as before


def routed() -> dict:
    """The regexes whose call sites in personal.py take label_starts.finditer."""
    out = {n: getattr(personal, n) for n in (
        "_PHONE_DE_CUE_RE", "_PW_REFERENCE_RE", "_HEX48_RE", "_RECORD_LABEL_RE", "_ID_LETTERS_RE", "_SINGLE_NAME_RE",
        "_USERNAME_LABEL_RE", "_STREET_LABEL_RE", "_PHONE_GROUPS_RE", "_BIRTH_RE", "_ID_RE", "_NAME_LABEL_RE",
        "_ROLE_KEY_NAME_RE", "_PHONE_TIGHT_RE", "_PHONE_LOOSE_RE", "_ADDRESS_LABEL_RE", "_ADDRESS_LABEL_SHORT_RE")}
    out.update({f"_PERSON_CUE_RES[{i}]": r for i, r in enumerate(personal._PERSON_CUE_RES)})
    return out


def spans(matches) -> list:
    return [(m.span(), m.groups()) for m in matches]


def found(text: str, channel: str) -> list:
    return [(m.kind, m.type, m.start, m.end, m.value) for m in detect.findings(text, channel=channel)]


class LabelStartTests(unittest.TestCase):
    def test_every_call_site_of_the_pass_takes_the_places_and_each_regex_is_hit(self):
        src = (ROOT / "maisecrets" / "detection" / "personal.py").read_text(encoding="utf-8")
        self.assertEqual(src.count("_label_starts.finditer("), 16, "the call sites of #129")
        texts = corpus()
        for name, rx in routed().items():
            with self.subTest(regex=name):
                if name in NO_LEADS:
                    self.assertIsNone(label_starts.leads(rx.pattern, rx.flags), "it has literals now: route it")
                    continue           # no literal start: it runs as before
                self.assertIsNotNone(label_starts.leads(rx.pattern, rx.flags), "a routed regex lost its literals")
                self.assertTrue(any(rx.search(t) for t in texts), "no text of the corpus or the fixtures hits it")

    def test_each_construct_keeps_its_matches(self):
        cases = [(r"(?<=x)ab\w+", "xabc ab xabd"), (r"(?=ab)abc|abd", "abd abc"), (r"(?m)^ab:\w", "ab:1\nab:2"),
                 (r"(?i:ab)C", "ABC abC abc"), (r"a(?-i:B)c", "aBc abc ABC"), (r"(?:ab){0}cd", "cd abcd"),
                 (r"(?:ab){0,2}cd", "ababcd cd"), (r"ab+?c", "abbbc"), (r"(?:ab|)cd", "cd abcd"),
                 (r"(?:a(?:b|)|c)d", "abd ad cd"), (r"[a-c]bd", "abd cbd"), (r"[^x]bd", "abd xbd"),
                 (r"\bab\b", "ab cab ab"), (r"\u03bcm", "\u00b5m \u039cM \u03bcm"),
                 (r"(?i)stra\u00dfe", "STRASSE stra\u00dfe"), (r"(?!x)ab\w", "abx abc xab"),
                 (r"(?<!x)ab\w", "xabc ab1 abd"), (r"(?=a)[abc]d\w", "ad1 bd2 cd3"), (r"[abc]d", "ad bd cd dd")]
        if sys.version_info >= (3, 11):
            cases.append((r"ab++c", "abbbc abc ac"))
        with unittest.mock.patch.object(label_starts, "MIN_TEXT", 0):
            for pattern, text in cases:
                for flags in (0, re.IGNORECASE):
                    rx = re.compile(pattern, flags)
                    with self.subTest(pattern=pattern, flags=flags):
                        # a range or a negated class at the start has no literals: such a pattern runs as before
                        fallback = pattern.startswith(("[a-c]", "[^x]"))
                        self.assertEqual(label_starts.leads(rx.pattern, rx.flags) is None, fallback)
                        self.assertEqual(spans(label_starts.finditer(rx, text * 3)), spans(rx.finditer(text * 3)))

    def test_many_distinct_characters_and_short_texts_run_as_before_and_keep_nothing(self):
        rx = personal._BIRTH_RE
        rx.search("")
        many = "".join(chr(0x4E00 + i) for i in range(label_starts.MAX_CHARS + 10)) * 70 + " date of birth: 1984-02-03"
        self.assertEqual(spans(label_starts.finditer(rx, many)), spans(rx.finditer(many)))
        self.assertIsNone(label_starts._SLOT.cache.get(("fold", label_starts._ASCII | {
            c for s in label_starts._leads_of(rx) for c in s})), "more than MAX_CHARS: no copy")
        self.assertIs(label_starts._SLOT.cache.get("chars"), label_starts._MANY, "no set of every character is kept")
        few = "".join(chr(0x5E00 + i) for i in range(300)) * 120 + " date of birth: 1984-02-03"
        self.assertEqual(spans(label_starts.finditer(rx, few)), spans(rx.finditer(few)))
        kept = [k for k in label_starts._GROUP_OF if k[1] >= "\u5e00" and k[1] not in k[0]]
        self.assertFalse(kept, "characters of no group are kept")
        long = "date of birth: 1984-02-03 " * 2000
        list(label_starts.finditer(rx, long))
        self.assertIs(label_starts._SLOT.text, long)
        list(label_starts.finditer(rx, "short"))
        self.assertIsNone(label_starts._SLOT.text, "a long text and its copies stay after a short one")

    def test_each_label_regex_finds_what_finditer_finds(self):
        regexes = label_regexes()
        self.assertGreater(len(regexes), 20, "the premise: the regexes of the pass have leading literals")
        docs = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "docs").glob("*.md")))
        texts = [v for t in corpus() for v in variants(t)]
        texts += [v for i in range(0, 300_000, 50_000) for v in variants(docs[i:i + 50_000])]
        hits = 0
        with unittest.mock.patch.object(label_starts, "MIN_TEXT", 0):
            for t in texts:                 # the text outside: its copy is made once for every regex
                for name, rx in regexes:
                    want = spans(rx.finditer(t))
                    got = spans(label_starts.finditer(rx, t))
                    if got != want:
                        with self.subTest(regex=name, text=t[:40]):
                            self.assertEqual(got, want)
                    hits += len(want)
        self.assertGreater(hits, 1000, "the corpus has matches to compare")

    def test_a_scan_finds_what_it_found_with_finditer(self):
        texts = [v for t in corpus() for v in variants(t)]
        for channel in ("tool", "prompt"):
            with unittest.mock.patch.object(label_starts, "finditer", lambda rx, text: rx.finditer(text)):
                before = [found(t, channel) for t in texts]
            with unittest.mock.patch.object(label_starts, "MIN_TEXT", 0):
                for t, want in zip(texts, before):
                    with self.subTest(channel=channel, text=t[:40]):
                        self.assertEqual(found(t, channel), want)
            self.assertTrue(any(before))

    def test_a_long_text_takes_the_places_and_finds_the_same(self):
        rng = random.Random(129)
        filler = "\n".join(" ".join(rng.choice(["deploy", "build", "the", "cache", "Date", "Birth", "Phone", "street"])
                                    for _ in range(12)) for _ in range(800))
        day = f"19{rng.randint(50, 99)}-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"
        text = filler + f"\ndate of birth: {day}\n" + filler.upper() + f"\nDıſT: x\nDOB {day}\n"
        self.assertGreaterEqual(len(text), label_starts.MIN_TEXT)
        for name, rx in label_regexes():
            with self.subTest(regex=name):
                self.assertEqual(spans(label_starts.finditer(rx, text)), spans(rx.finditer(text)))
        before = None
        with unittest.mock.patch.object(label_starts, "finditer", lambda rx, t: rx.finditer(t)):
            before = found(text, "tool")
        self.assertEqual(found(text, "tool"), before)
        self.assertTrue(any(f[0] == "birth-date-after-label" for f in before), "the premise: the birth date is found")

    def test_the_leading_literals_start_every_match(self):
        rng = random.Random(7)
        for _ in range(300):
            words = ["".join(rng.choice("abcKſ") for _ in range(rng.randint(1, 4))) for _ in range(3)]
            pattern = rng.choice(["(?i)", "", "(?<![a-z])", "(?i)(?<!x)"]) + "(?:" + "|".join(
                re.escape(w) + rng.choice(["", "?", "+", "[0-9]?", r"\b"]) for w in words) + ")" + rng.choice(
                ["", ":", r"\s*=", "[ab]"])
            rx = re.compile(pattern)
            lead = label_starts.leads(rx.pattern, rx.flags)
            text = "".join(rng.choice("abcxyzKkſSK01:= ") for _ in range(400))
            if lead is None:
                continue
            for m in rx.finditer(text):
                with self.subTest(pattern=pattern):
                    self.assertTrue(any(re.match(re.escape(s), text[m.start():], re.IGNORECASE) for s in lead),
                                    f"{m.group()!r} starts with none of {lead}")
            with unittest.mock.patch.object(label_starts, "MIN_TEXT", 0):
                self.assertEqual(spans(label_starts.finditer(rx, text)), spans(rx.finditer(text)), pattern)

    def test_a_pattern_without_a_literal_start_runs_as_before(self):
        for pattern in (r"\d{3}-\d{4}", r"(?:a|)\w", r"[a-z]+", r"(?:x*)\d"):
            self.assertIsNone(label_starts.leads(pattern, 0), pattern)
        rx = re.compile(r"\d{3}")
        self.assertEqual(spans(label_starts.finditer(rx, "x 123 " * 20000)), spans(rx.finditer("x 123 " * 20000)))

    def test_the_copy_keeps_the_offsets_and_a_character_of_two_groups_runs_as_before(self):
        text = "İstanbul ſecret KK " * 3000
        alphabet = label_starts._ASCII
        copy, canon = label_starts._folded(text, alphabet)
        self.assertEqual(len(copy), len(text))
        self.assertEqual(copy[text.index("ſ")], canon["s"])
        self.assertEqual(copy[text.index("K")], canon["k"])
        # a character that re matches to two groups: no copy, the plain loop
        rx = re.compile("(?i)ab")
        text = "q ab " * 9000
        with unittest.mock.patch.object(label_starts, "_group_of",
                                        lambda a, c, x: label_starts._TWO if x == "q" else None):
            label_starts._SLOT.text = None
            self.assertIsNone(label_starts._folded(text, frozenset("ab")))
            with unittest.mock.patch.object(label_starts, "_at_places", None):   # the places are not used
                self.assertEqual(spans(label_starts.finditer(rx, text)), spans(rx.finditer(text)))
        label_starts._SLOT.text = None

    def test_a_literal_on_nearly_every_character_falls_back_and_finds_the_same(self):
        class Counted:
            """rx with a count of the tries at a place: the dense text must go back to finditer after its budget."""
            def __init__(self, rx):
                self.rx, self.pattern, self.flags, self.tries = rx, rx.pattern, rx.flags, 0

            def match(self, *a):
                self.tries += 1
                return self.rx.match(*a)

            def finditer(self, *a):
                return self.rx.finditer(*a)
        for name, rx, text in (("_PHONE_GROUPS_RE", personal._PHONE_GROUPS_RE, "+" * 40000 + " +49 30 1234567 "),
                               ("_ID_RE", personal._ID_RE, "id " * 15000 + "passport no: X1234567 "),
                               ("_NAME_LABEL_RE", personal._NAME_LABEL_RE, "name " * 9000 + "name: Ada Quill\n")):
            with self.subTest(regex=name):
                rx.search("")
                counted = Counted(rx)
                self.assertEqual(spans(label_starts.finditer(counted, text)), spans(rx.finditer(text)))
                self.assertLessEqual(counted.tries, max(64, len(text) // label_starts._DENSE) + 1)
                self.assertGreater(counted.tries, 0, "the places were not used")

    def test_the_pass_keeps_no_text_after_its_end(self):
        long = "date of birth: 1984-02-03 " * 2000
        personal.hits(long, "tool", ("generic", "de", "us"), [])
        self.assertIsNone(label_starts._SLOT.text, "the text of the pass and its copies stay after it")
        real = personal._hits

        def fails(text, *a):
            list(label_starts.finditer(personal._BIRTH_RE, text))   # fills the slot
            raise RuntimeError("a stop inside the pass")
        with unittest.mock.patch.object(personal, "_hits", fails), self.assertRaises(RuntimeError):
            personal.hits(long, "tool", ("generic", "de", "us"), [])
        self.assertIsNone(label_starts._SLOT.text, "a pass that stops keeps the text")
        self.assertTrue(real)

    def test_each_routed_regex_takes_the_places_on_a_long_text(self):
        class Counted:
            def __init__(self, rx):
                self.rx, self.pattern, self.flags, self.tries = rx, rx.pattern, rx.flags, 0

            def match(self, *a):
                self.tries += 1
                return self.rx.match(*a)

            def finditer(self, *a):
                return self.rx.finditer(*a)
        text = "\n".join(corpus())
        while len(text) < label_starts.MIN_TEXT:
            text += "\n" + text
        for name, rx in routed().items():
            if name in NO_LEADS:
                continue
            with self.subTest(regex=name):
                rx.search("")
                counted = Counted(rx)
                self.assertEqual(spans(label_starts.finditer(counted, text)), spans(rx.finditer(text)))
                self.assertGreater(counted.tries, 0, "the regex did not take the places")
