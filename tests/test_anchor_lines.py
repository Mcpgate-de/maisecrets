"""A US address regex of the personal-data pass is tried only on the lines of its anchor (#129): the same matches.

Run: python3 -m unittest tests.test_anchor_lines -v
maisecrets/detection/anchor_lines.py searches the anchors (`, ST 12345`, `APO AE 12345`), takes the line of each one
and, for the two-line form, the line before it, joins the regions that overlap and runs `rx.finditer(text, lo, hi)`
on each region. The references: `rx.finditer(text)` for both regexes, and whole scans with the plain loop. The corpus:
the false-hit corpora, the bench bank, 300 KB of the documents, and invented addresses built at run time (one and two
lines, ZIP and ZIP+4, the military forms, at the start and the end of the text, next to each other, CRLF line ends,
two on one line, and near misses).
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
from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host  # noqa: E402
from maisecrets.detection import anchor_lines, personal  # noqa: E402

# (regex, the lines before its anchor line that a match can span), as the two call sites in personal.hits pass them
# the sha256 (16 hex) of each pattern that the proof of anchor_lines.py was checked for
PINS = {"_US_TWO_LINES_RE": "49d9375fa4693561", "_US_ONE_LINE_RE": "31272741a2c54c89"}
REGEXES = {"_US_TWO_LINES_RE": (personal._US_TWO_LINES_RE, 1), "_US_ONE_LINE_RE": (personal._US_ONE_LINE_RE, 0)}

STREETS = ["Harbor", "Mission", "Oak", "Cedar", "Lake", "Pine", "O'Neil", "St.", "Mill-Pond", "Grove"]
CITIES = ["Springfield", "North Amy", "Lake Mead", "Port St. Ives", "Rivertown", "East Emily", "Fall Creek Mills"]
BEFORE = ["", "at ", "to ", "is ", "in ", "on ", "from ", "address ", "Ship to: ", "(", "see; ", "x, ", "Release ",
          "\"", "'"]


def _zip(rng) -> str:
    z = "".join(str(rng.randint(0, 9)) for _ in range(5))
    return z + ("-" + "".join(str(rng.randint(0, 9)) for _ in range(4)) if rng.random() < 0.3 else "")


def _street(rng) -> str:
    unit = rng.choice(["", "", " Apt. 5", ", Suite 12B", " Unit 7", " # 3", " Ste 400"])
    return f"{rng.randint(1, 999999)} " + " ".join(rng.choice(STREETS) for _ in range(rng.randint(2, 5))) + unit


def address(rng, nl: str) -> str:
    """One invented address: a street and a city line, one line or two, or a military form."""
    states = personal._US_STATES.split("|")
    if rng.random() < 0.25:
        head = rng.choice([f"PSC {rng.randint(100, 99999)}, Box {rng.randint(100, 99999)}",
                           f"Unit {rng.randint(100, 99999)} Box {rng.randint(100, 99999)}",
                           "USNS Comfort", "USCGC Eagle", "USS Lake"])
        tail = f"{rng.choice(['APO', 'FPO', 'DPO'])} {rng.choice(['AA', 'AE', 'AP'])} {_zip(rng)[:5]}"
        return head + rng.choice([nl, ", ", " ", nl + " \t"]) + tail
    city = f"{rng.choice(CITIES)}, {rng.choice(states)} {_zip(rng)}"
    return _street(rng) + rng.choice([nl, nl, ", ", " ", "\t" + nl + " "]) + city


def near_miss(rng) -> str:
    """A text that holds an anchor or most of an address, but no match (or a match that ends elsewhere)."""
    z = _zip(rng)[:5]
    return rng.choice([
        f"{_street(rng)}\n{rng.choice(CITIES)}, Il {z}", f"{_street(rng)}\n{rng.choice(CITIES)}, IL {z[:4]}",
        f"{_street(rng)}\n{rng.choice(CITIES)} IL {z}", f"{_street(rng)}\n{rng.choice(CITIES)}, IL {z}x",
        f"{_street(rng)}\n{rng.choice(CITIES)}, IL {z}-", f"{_street(rng)}\n{rng.choice(CITIES)}, ZZ {z}",
        f"PSC 12, Box 3456\nAPO AE {z}", f"PSC 1234, Box 5678\nAPO AX {z}", f"PSC 1234 Box 5678, APO AE {z}",
        f"total, XY {z} items", f", AB {z}, CD {z}", f"APO AE {z}\nAPO AP {z}", f"\n\n, NY {z}\n\n",
        f"{_street(rng)}\n\n{rng.choice(CITIES)}, CA {z}", f"{rng.randint(1, 99)}\n{rng.choice(CITIES)}, CA {z}",
        f"{_street(rng)}\n{rng.choice(CITIES)}, CA {z}{z}"])


def synthetic(seed: int, count: int) -> list:
    """Texts of invented addresses in every arrangement the gate must keep."""
    rng = random.Random(seed)
    texts = []
    for _ in range(count):
        nl = rng.choice(["\n", "\r\n"])
        parts = []
        for _ in range(rng.randint(1, 6)):
            kind = rng.random()
            if kind < 0.55:
                parts.append(rng.choice(BEFORE) + address(rng, nl))
            elif kind < 0.8:
                parts.append(near_miss(rng))
            else:
                parts.append(" ".join(rng.choice(STREETS + CITIES + ["the", "build", "12", ","]) for _ in range(8)))
        seps = [nl, nl * 2, "; ", " ", ", ", nl + "  ", ""]
        text = parts[0]
        for p in parts[1:]:
            text += rng.choice(seps) + p
        texts.append(text)                                   # an address at the start and at the end of the text
        texts.append("intro line" + nl + text + nl + "outro")
    return texts


def corpus() -> list:
    texts = []
    for rows in (fp_corpus.NO_HIT, fp_corpus.HIT, fp_corpus_pii.PII_NO_HIT, fp_corpus_pii.POSITIVE,
                 fp_corpus_forms.FORMS_NO_HIT, fp_corpus_forms.FORMS_HIT):
        texts += [row[1].replace("§", "") for row in rows if isinstance(row[1], str)]
    texts += [c["text"] for c in bench_cases.load_bank(ROOT / "bench" / "bank")]
    return texts


def docs() -> list:
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "docs").glob("*.md")))
    return [text[i:i + 50_000] for i in range(0, 300_000, 50_000)]


def spans(matches) -> list:
    return [(m.span(), m.groups()) for m in matches]


def detector() -> Detector:
    from maisecrets.detection.regions import resolve
    languages = resolve({"regions": ["de", "us"]}, locale="C").languages
    return Detector(regions=Active(regions=("generic", "de", "us"), languages=languages, source="test"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="test", year=2026))


def found(det: Detector, text: str, channel: str) -> list:
    return [(m.kind, m.type, m.start, m.end, m.value) for m in det.findings(text, channel=channel, path="")]


def plain(rx, text, lines_before):
    return rx.finditer(text)


class AnchorLineTests(unittest.TestCase):
    def test_both_call_sites_take_the_anchor_lines(self):
        src = (ROOT / "maisecrets" / "detection" / "personal.py").read_text(encoding="utf-8")
        self.assertIn("_anchor_lines.finditer(_US_TWO_LINES_RE, text, 1)", src)
        self.assertIn("_anchor_lines.finditer(_US_ONE_LINE_RE, text, 0)", src)
        self.assertEqual(src.count("_anchor_lines.finditer("), 2)

    def test_the_premises_of_the_proof_hold_for_the_patterns(self):
        # B1: case-sensitive, and the anchor holds every state code; B2: the only line end outside a look-behind is
        # the `\r?\n` of the two-line form, one in each of its two ways
        anchor = re.compile(anchor_lines._ANCHOR_RE.pattern)
        for state in personal._US_STATES.split("|"):
            self.assertTrue(anchor.fullmatch(f", {state} 00000"), state)
        for mil in ("APO", "FPO", "DPO"):
            for area in ("AA", "AE", "AP"):
                self.assertTrue(anchor.fullmatch(f"{mil} {area} 00000"))
        for name, (rx, before) in REGEXES.items():
            self.assertFalse(rx.flags & (re.IGNORECASE | re.MULTILINE | re.DOTALL), name)
            body = rx.pattern.replace(r"(?<=\n)", "")
            self.assertEqual(body.count(r"\n"), body.count(r"[ \t]*\r?\n[ \t]*"), name)
            self.assertEqual(body.count(r"\r?\n"), 2 * before, name)
            self.assertNotIn("\\s", body, name)
            self.assertNotIn(".", body.replace(r"\.", "").replace("'.-", ""), name)

    def test_each_regex_finds_what_finditer_finds(self):
        texts = corpus() + docs() + synthetic(129, 1500)
        hits = {name: 0 for name in REGEXES}
        with unittest.mock.patch.object(anchor_lines, "MIN_TEXT", 0):
            for t in texts:
                for name, (rx, before) in REGEXES.items():
                    want = spans(rx.finditer(t))
                    got = spans(anchor_lines.finditer(rx, t, before))
                    if got != want:
                        with self.subTest(regex=name, text=t[:80]):
                            self.assertEqual(got, want)
                    hits[name] += len(want)
        for name, n in hits.items():
            self.assertGreater(n, 500, f"{name}: the corpus has matches to compare")

    def test_a_long_text_takes_the_regions_and_finds_the_same(self):
        rng = random.Random(7)
        filler = "\n".join(" ".join(rng.choice(["deploy", "build", "the", "cache", "12", "Oak"]) for _ in range(10))
                           for _ in range(600))
        text = "\n".join(synthetic(11, 40)) + "\n" + filler + "\n" + "\n".join(synthetic(12, 40))
        self.assertGreaterEqual(len(text), anchor_lines.MIN_TEXT)
        for name, (rx, before) in REGEXES.items():
            calls = []

            class Spy:
                def finditer(self, *a, rx=rx):
                    calls.append(len(a))
                    return rx.finditer(*a)
            with self.subTest(regex=name):
                want = spans(rx.finditer(text))
                self.assertTrue(want)
                self.assertEqual(spans(anchor_lines.finditer(Spy(), text, before)), want)
                self.assertGreater(len(calls), 1, "the long text did not take the regions")
                self.assertNotIn(1, calls, "the long text took one scan of the whole text")

    def test_the_regions_do_not_overlap_and_come_in_order(self):
        calls = []

        class Spy:
            def __init__(self, rx):
                self.rx = rx

            def finditer(self, text, lo=0, hi=None):
                calls.append((lo, len(text) if hi is None else hi))
                return self.rx.finditer(text, lo, len(text) if hi is None else hi)

        with unittest.mock.patch.object(anchor_lines, "MIN_TEXT", 0):
            for t in synthetic(3, 300):
                for name, (rx, before) in REGEXES.items():
                    calls.clear()
                    list(anchor_lines.finditer(Spy(rx), t, before))
                    for (lo1, hi1), (lo2, hi2) in zip(calls, calls[1:]):
                        with self.subTest(regex=name, text=t[:60]):
                            self.assertLess(hi1, lo2, "the regions overlap or come out of order")

    def test_a_short_text_runs_as_before(self):
        rx, before = REGEXES["_US_ONE_LINE_RE"]
        text = "12 Oak Lane, Springfield, IL 62704"
        with unittest.mock.patch.object(anchor_lines, "_ANCHOR_RE", None):   # not used below MIN_TEXT
            self.assertEqual(spans(anchor_lines.finditer(rx, text, before)), spans(rx.finditer(text)))

    def test_a_scan_finds_what_it_found_with_finditer(self):
        det = detector()
        texts = corpus() + synthetic(5, 400)
        long = "\n".join(synthetic(6, 300))
        self.assertGreaterEqual(len(long), anchor_lines.MIN_TEXT)
        for channel in ("tool", "prompt"):
            with unittest.mock.patch.object(anchor_lines, "finditer", plain):
                before = [found(det, t, channel) for t in texts]
                before_long = found(det, long, channel)
            with unittest.mock.patch.object(anchor_lines, "MIN_TEXT", 0):
                for t, want in zip(texts, before):
                    got = found(det, t, channel)
                    if got != want:
                        with self.subTest(channel=channel, text=t[:60]):
                            self.assertEqual(got, want)
            self.assertEqual(found(det, long, channel), before_long)
            if channel == "tool":
                kinds = {f[0] for rows in before for f in rows}
                self.assertTrue({"address-us-two-lines", "address-us-one-line"} <= kinds, "the premise: both rules hit")

    def test_the_patterns_are_the_ones_the_proof_was_made_for(self):
        # Gate A of #129: the proof (B1 to B4 in anchor_lines.py) holds for these patterns only; a branch without an
        # anchor would be missed on a long text. A changed pattern fails here: check the proof again, then the pins
        import hashlib
        pins = {name: hashlib.sha256(rx.pattern.encode()).hexdigest()[:16] for name, (rx, _b) in REGEXES.items()}
        self.assertEqual(pins, PINS, "a pattern changed: check B1 to B4 in anchor_lines.py again")

    def test_anchors_on_most_lines_take_one_scan_of_the_whole_text(self):
        lines = synthetic(5, 400)
        text = "\n".join(lines)
        while len(text) < anchor_lines.MIN_TEXT:
            text += "\n" + text
        for name, (rx, before) in REGEXES.items():
            calls = []

            class Counted:
                def finditer(self, *a, rx=rx):
                    calls.append(len(a))
                    return rx.finditer(*a)
            with self.subTest(regex=name):
                self.assertEqual(spans(anchor_lines.finditer(Counted(), text, before)), spans(rx.finditer(text)))
                self.assertEqual(calls, [1], "anchors on most lines: one scan of the whole text")


if __name__ == "__main__":
    unittest.main()
