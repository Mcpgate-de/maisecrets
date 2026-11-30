"""The keyword rules of detect-secrets try their regex only where their keyword group matches (#129): the same matches.

Run: python3 -m unittest tests.test_keyword_positions -v
Each match of these rules starts with the keyword group, so the places of the group are searched once per text and
shared by the six rules. Two references: the vendored regex over the whole text, and the matcher as it was before
#129 (finditer_before_129, a copy). The corpus: the false-hit corpora,
the bench bank, the documents of the repository, and texts made to hit the edges (a keyword at the end, keywords
inside each other, the `mai` look-behind, seven label languages of different scripts; Thai apart).
"""
from __future__ import annotations

import itertools
import os
import random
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
from maisecrets import detect  # noqa: E402
from maisecrets.detection import core, keyword_tail, regions  # noqa: E402


# values made at run time: a literal value after a label would be a secret shape in the tree (scripts/scan_tree.py)
_RNG = random.Random(129)
VALUE = "".join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(12))
OTHER = "".join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(11))


def finditer_before_129(self, text: str):
    """_KeywordTail.finditer as it was before #129, word for word: the reference of these tests."""
    self._compile()
    if keyword_tail._LONG_WORD_RUN_RE.search(text) is None:
        # no word run of 200 characters: the vendored regex backtracks at most that far per keyword, and its C
        # loop is faster than this one on ordinary lines
        yield from self._rx.finditer(text)
        return
    tails: dict = {}
    word = keyword_tail._WORD_RUN_ANY_RE
    pos, n = 0, len(text)
    while pos <= n:
        m = self._any.search(text, pos)
        if m is None:
            return
        p = m.start()
        w = word.match(text, m.end())
        if w is None or w.end() - m.end() < 200:
            # a short word run after the keyword: the vendored regex at p backtracks at most that far, and it is
            # the same regex. Only a keyword before a long run takes the loop below (codex verification of 0.6.16:
            # one long word made the whole text slow)
            r = self._rx.match(text, p)
            if r is not None:
                yield r
                pos = r.end() if r.end() > p else p + 1
            else:
                pos = p + 1
            continue
        hit = None
        e = -1
        # the first alternative to match at p is the one the regex tries first: the search found it
        for h in itertools.chain((m,), (self._head(i).match(text, p) for i, alone in enumerate(self._alone)
                                        if alone.match(text, p) is not None)):
            if h is None:
                continue
            q = h.end()
            w = word.match(text, q)
            e = w.end() if w is not None else q     # \w* takes the whole run after the keyword
            if e not in tails:
                tails[e] = self._tail.match(text, e)
            t = tails[e]
            if t is not None:
                hit = keyword_tail._HeadTail(text, h, t)
                break
        if hit is None:
            pos = p + 1
            run = word.match(text, p)
            if run is not None and run.end() == e and e > pos:
                # p starts a word run whose rest failed: a keyword later in the run that stays in it fails too.
                # Only an alternative that leaves the run can start a match before its end
                c = self._cross.search(text, pos, e + 256) if self._cross is not None else None
                pos = c.start() if c is not None and c.start() < e else e
            continue
        yield hit
        pos = hit.end() if hit.end() > p else p + 1


def edge_texts() -> list[str]:
    out = []
    for lang in LANGUAGES:
        for lab in regions.load_labels(lang):
            w = lab.prefilter
            out += [f"{w}: {VALUE}", f"{w}=\"{VALUE}\"", f"{w} = '{VALUE}';", f"my_{w}_x => \"{VALUE}\"",
                    f"{w}", f"x {w.upper()}:{VALUE}", f"{w}{w}: {VALUE} {w}={w}"]
    out += [f"maisecrets: {VALUE}", f"maisecret={VALUE} secret={VALUE}", f"passpassword={VALUE}",
            f"api_key={VALUE}\napi_key={OTHER}", "token:", "password", "", "key" * 3 + "=abcdefghijk",
            f"secret_key = \"{VALUE}\"; private_key: '{OTHER}'", f'pwd == "{VALUE}"',
            f"\\\"password\\\": \\\"{VALUE}\\\"", f"{{\"password\":\"{VALUE}\",\"apikey\":\"{OTHER}\"}}"]
    return out


def corpus() -> list[str]:
    texts = []
    for rows in (fp_corpus.NO_HIT, fp_corpus.HIT, fp_corpus_pii.PII_NO_HIT, fp_corpus_pii.POSITIVE,
                 fp_corpus_forms.FORMS_NO_HIT, fp_corpus_forms.FORMS_HIT):
        texts += [row[1].replace("§", "") for row in rows if isinstance(row[1], str)]
    texts += [c["text"] for c in bench_cases.load_bank(ROOT / "bench" / "bank")]
    return texts + edge_texts()


# languages with a space before the colon (fr), the fullwidth colon (zh, ja), another script (ru) and diacritics
# (pl): all 19 at once compile a head per alternative and take half a minute
LANGUAGES = ("en", "de", "fr", "zh", "ja", "ru", "pl")
# a Thai label ends in a run of Thai letters of any length: its keyword group never takes the places (a test below)


def keyword_tails() -> list:
    """Every keyword rule regex of detect-secrets, with the labels of LANGUAGES."""
    out = []
    for r in core._load_detect_secrets(LANGUAGES):
        rx = r.regex
        whole = rx._build(rx._labels) if isinstance(rx, core._LabelSubset) else rx
        if isinstance(whole, keyword_tail._KeywordTail):
            whole._compile()
            out.append((r.id, whole))
    return out


def groups(matches, n: int) -> list:
    """The span of each match and of each of its groups (a _HeadTail has no groups())."""
    return [tuple(m.span(i) for i in range(n + 1)) for m in matches]


def found(text: str, channel: str) -> list:
    return [(m.kind, m.type, m.start, m.end, m.value) for m in detect.findings(text, channel=channel)]


class KeywordPositionTests(unittest.TestCase):
    def test_the_rules_find_what_the_vendored_regex_finds(self):
        tails = keyword_tails()
        self.assertGreaterEqual(len(tails), 6, "the six keyword rules take the keyword path")
        # 200 KB of the documents in pieces of 20,000 characters: each piece costs the vendored regex and the search
        # of the places about 0.1 s, so the whole folder would take half a minute
        docs = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "docs").glob("*.md")))[:200_000]
        texts = corpus() + [docs[i:i + 20000] for i in range(0, len(docs), 20000)]
        # a word run of 200 characters sends a text through the loop of long runs, which runs as before
        long = "x" * 200
        texts += [t + "\n" + long for t in texts[::7]]
        texts += [long + "password=" + long, "api_key" + "k" * 300 + "=" + VALUE, "key" * 100 + "=" + VALUE]
        hits = 0
        short = unittest.mock.patch.object(keyword_tail, "_SHARED_MIN", 0)   # every text takes the places
        short.start()
        self.addCleanup(short.stop)
        for rid, kt in tails:
            for t in texts:
                want = groups(kt._rx.finditer(t), kt._rx.groups)
                first = groups(kt.finditer(t), kt._rx.groups)      # the first rule on a text: the vendored regex
                with self.subTest(rule=rid, text=t[:40]):
                    self.assertEqual(first, want)
                    self.assertEqual(groups(kt.finditer(t), kt._rx.groups), want)   # the second: the places
                    self.assertEqual(groups(finditer_before_129(kt, t), kt._rx.groups), want)
                hits += len(want)
        self.assertGreater(hits, 100, "the corpus has matches to compare")

    def test_a_scan_finds_what_it_found_with_every_offset_tried(self):
        texts = corpus()
        self.assertGreater(len(texts), 1000)
        for channel in ("tool", "prompt"):
            detect.reset_rules()
            with unittest.mock.patch.object(keyword_tail._KeywordTail, "finditer", finditer_before_129):
                before = [found(t, channel) for t in texts]
            detect.reset_rules()
            with unittest.mock.patch.object(keyword_tail, "_SHARED_MIN", 0):
                for t, want in zip(texts, before):
                    with self.subTest(channel=channel, text=t[:40]):
                        self.assertEqual(found(t, channel), want)
            self.assertTrue(any(before))

    def test_the_places_are_every_overlapping_match(self):
        import re
        rx = re.compile("(?<!mai)(password|pass|word)")      # the longest first: a place inside a match counts too
        text = "password maipass xpasswordword"
        want = [i for i in range(len(text) + 1) if rx.match(text, i)]
        self.assertEqual(list(keyword_tail._places(text, rx, 100)), want)
        self.assertEqual(list(keyword_tail._places("", re.compile("x*"), 100)), [0])

    def test_a_dense_text_stops_listing_at_its_bound(self):
        # codex review of #129: the whole list was made and then thrown away
        import re

        class Counted:
            def __init__(self):
                self.rx, self.calls = re.compile("pwd"), 0

            def search(self, *a):
                self.calls += 1
                return self.rx.search(*a)
        counted = Counted()
        self.assertIs(keyword_tail._places("pwd" * 10000, counted, 50), keyword_tail._DENSE)
        self.assertLessEqual(counted.calls, 52)

    def test_two_keyword_groups_on_one_text_keep_their_own_places(self):
        # the places are kept per keyword group: a rule with fewer label words must not hand its places to a rule
        # with more (in a scan the six rules have the same group, so only this test sees a shared key)
        r = next(r for r in core._load_detect_secrets(("en", "de")) if r.id == "ds-keyword-colon")
        few, many = r.regex._build([]), r.regex._build(r.regex._labels)
        text = f"Kennwort: {VALUE}\npassword: {OTHER}"
        want = groups(many._rx.finditer(text), many._rx.groups) if many._compile() is None else None
        self.assertTrue(any(text[s[0]:s[1]].startswith("Kennwort") for s, *_ in want), "the premise: a label match")
        with unittest.mock.patch.object(keyword_tail, "_SHARED_MIN", 0):
            few._compile()
            many._compile()
            for kt in (many, few, many, few, many):     # each rule follows one of the other group
                got = groups(kt.finditer(text), kt._rx.groups)
                self.assertEqual(got, groups(kt._rx.finditer(text), kt._rx.groups))
            self.assertEqual(got, want)

    def test_a_long_line_shares_its_places_and_leaves_the_text_index_alone(self):
        # Gate B of #129, rounds 1 and 2: places kept in the text index of the scan replaced the index of the whole
        # text at each line (171 KB: 0.28 s -> 26.7 s), and a cache of eight lines was cleared again and again by a
        # text of more lines. Now one text per thread, by identity: a line cut out anew takes the vendored regex
        from maisecrets.detection import text_index
        rng = random.Random(3)

        def line(k: int) -> str:
            rows = [{"name": f"svc{k}-{i}", "api_key": "".join(rng.choice(string.ascii_letters) for _ in range(20)),
                     "password": f"{VALUE}{i}"} for i in range(60)]
            return __import__("json").dumps(rows)
        one = line(0)
        self.assertGreater(len(one), 4096)
        texts = {"one line": (one, 1), "twenty different long lines": ("\n".join(line(k) for k in range(20)), 0)}
        real_index, real_places = text_index._text_index, keyword_tail._places

        def run(text: str) -> tuple:
            n = {"index": 0, "places": 0}

            def index(t):
                if getattr(text_index._TEXT_INDEX, "text", None) is not t:
                    n["index"] += 1
                return real_index(t)

            def places(t, rx, most):
                n["places"] += 1
                return real_places(t, rx, most)
            keyword_tail._SHARED.text = text_index._TEXT_INDEX.text = None
            with unittest.mock.patch.object(text_index, "_text_index", index), \
                    unittest.mock.patch.object(keyword_tail, "_places", places):
                detect.findings(text, channel="tool")
            return n["index"], n["places"]
        for name, (text, computed) in texts.items():
            with self.subTest(text=name):
                with unittest.mock.patch.object(keyword_tail, "_SHARED_MIN", 10 ** 9):
                    vendored, none = run(text)
                self.assertEqual(none, 0)
                index, places = run(text)
                self.assertLessEqual(index, vendored, "the keyword rules rebuilt the index of the scan")
                self.assertEqual(places, computed, "the places of one keyword group, once per text a rule sees again")

    def test_many_keyword_records_scan_in_linear_time_on_the_places_and_with_one_long_word(self):
        # codex review of #129: the places path in linear time, and the loop of long word runs (it runs as before)
        from test_scan_bounds import linear
        ids = [rid for rid, _kt in keyword_tails()]
        record = "pwd" + "=" + OTHER[:6] + " "     # a value built at run time (scripts/scan_tree.py)
        real, used = keyword_tail._places, []

        def places(t, rx, most):
            used.append(len(t))
            return real(t, rx, most)
        with unittest.mock.patch.object(keyword_tail, "_places", places):
            linear(self, lambda n: record * (n // len(record)), ids, 120_000)
        self.assertTrue(used, "the one-line records take the places")
        linear(self, lambda n: record * (n // len(record)) + "z" * 200, ids, 120_000)

    def test_a_text_dense_with_keywords_keeps_no_list_and_finds_the_same(self):
        kt = next(kt for rid, kt in keyword_tails() if rid == "ds-keyword-colon")
        dense = "pwd " * 5000 + "pwd: " + VALUE
        want = groups(kt._rx.finditer(dense), kt._rx.groups)
        for _ in range(3):
            self.assertEqual(groups(kt.finditer(dense), kt._rx.groups), want)
        self.assertIs(keyword_tail._SHARED.places, keyword_tail._DENSE, "a dense text keeps no list")

    def test_a_str_subclass_that_says_it_is_equal_is_never_given_the_places_of_another_text(self):
        # codex review of #129: a cache by content would ask the subclass whether it equals the kept text
        class Same(str):
            def __eq__(self, other):
                return True

            def __hash__(self):
                return 1
        filler = "the build is green " * 300
        a = Same("password: " + VALUE + " " + filler)
        b = Same(filler + "password: " + OTHER + " " + filler)
        kt = next(kt for rid, kt in keyword_tails() if rid == "ds-keyword-colon")
        for t in (a, b, a, b):
            self.assertEqual(groups(kt.finditer(t), kt._rx.groups), groups(kt._rx.finditer(t), kt._rx.groups))

    def test_a_long_text_is_not_kept_past_the_next_short_one_and_each_thread_has_its_own(self):
        import threading
        self.assertIsInstance(keyword_tail._SHARED, threading.local)
        kt = next(kt for rid, kt in keyword_tails() if rid == "ds-keyword-colon")
        long = "the build is green " * 400 + "password: " + VALUE
        list(kt.finditer(long))
        self.assertIs(keyword_tail._SHARED.text, long)
        list(kt.finditer("password: " + OTHER))
        self.assertIsNone(keyword_tail._SHARED.text, "the long text stays in memory after a short one")

    def test_a_keyword_group_of_unbounded_length_never_takes_the_places(self):
        # codex review of #129: a Thai label ends in [\u0E00-\u0E7F]*, and a search from each place read the rest of
        # the run again. Such a group runs the vendored regex as before (which is not linear on such a run either:
        # 3,000 labels take minutes, so the text here is short and the bound of _SHARED_MIN is lowered)
        r = next(r for r in core._load_detect_secrets(("en", "th")) if r.id == "ds-keyword-colon")
        kt = r.regex._build(r.regex._labels)
        kt._compile()
        self.assertFalse(kt._has_bounded_width())
        label = next(lab.prefilter for lab in regions.load_labels("th"))
        text = (label + " ") * 200 + label + ": " + VALUE
        calls = []
        real = keyword_tail._places

        def counted(t, rx, most):
            calls.append(1)
            return real(t, rx, most)
        with unittest.mock.patch.object(keyword_tail, "_SHARED_MIN", 0), \
                unittest.mock.patch.object(keyword_tail, "_places", counted):
            for _ in range(3):
                self.assertEqual(groups(kt.finditer(text), kt._rx.groups), groups(kt._rx.finditer(text), kt._rx.groups))
        self.assertEqual(calls, [], "an unbounded keyword group took the places")
        r_en = next(r for r in core._load_detect_secrets(("en",)) if r.id == "ds-keyword-colon")
        en = r_en.regex._build(r_en.regex._labels)
        en._compile()
        self.assertTrue(en._has_bounded_width(), "the premise: English is bounded")
