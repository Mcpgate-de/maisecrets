"""The gates of the rule loop answer from one pass over a long text (#129): the same decision for each rule.

Run: python3 -m unittest tests.test_gate_pass -v
For a text of prefilter.GATES_MIN characters and more, prefilter.Gates searches a tree of all the gate words of the
detector's scan order once (the lower case for keywords, literals without case and context words; the text for the
literals with case), instead of one search per word. The required literals keep their own check. The references: the
gate functions of the loop asked word by word (prefilter.any_keyword, prefilter.lacks_prefix,
core._has_context_word), rule by rule, and whole scans with the pass switched off. The corpus: the false-hit
corpora, the bench bank, 300 KB of the documents, texts made for the edges, each again in upper case and with the
letters that `re` and str.lower() fold in their own way.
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
from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host, core, prefilter  # noqa: E402
from maisecrets.detection.regions import label_languages_available  # noqa: E402

ODD = {"s": "ſ", "k": "K", "i": "ı", "I": "İ", "u": "µ"}


def variants(text: str) -> list:
    odd = "".join(ODD.get(c, c) for c in text)
    return [text, text.upper(), odd, odd.upper()]


# the edges: a word inside a longer word, at the start and the end of the text, a context word next to a letter of
# the boundary class (a digit, an umlaut), a literal with case in the other case
EDGES = ["password", "passwordx", "xpassword", "api_key=1", "port 8080", "report", "ort", "ört", "1ort", "ortß",
         "ghp_", "GHP_", "sk-", "xoxb-", "AKIA", "akia", "tokenä", "ätoken", "secret", "secretsecret",
         "key", "keys", "monkey", "Kennwort", "kennwort:", "iban DE", "ibanx", "bic", "İban"]


def corpus() -> list:
    texts = list(EDGES)
    for rows in (fp_corpus.NO_HIT, fp_corpus.HIT, fp_corpus_pii.PII_NO_HIT, fp_corpus_pii.POSITIVE,
                 fp_corpus_forms.FORMS_NO_HIT, fp_corpus_forms.FORMS_HIT):
        texts += [row[1].replace("§", "") for row in rows if isinstance(row[1], str)]
    texts += [c["text"] for c in bench_cases.load_bank(ROOT / "bench" / "bank")]
    return texts


def docs(size: int = 300_000) -> list:
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "docs").glob("*.md")))
    return [text[i:i + 50_000] for i in range(0, size, 50_000)]


def detectors() -> list:
    out = []
    for langs in (("en",), tuple(label_languages_available())):
        out.append(Detector(regions=Active(regions=("generic", "de", "us"), languages=langs, source="test"),
                            sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="test", year=2026)))
    return out


def gates_of(vocab, text: str, low: str):
    rx_low, rx_case = vocab.finders()
    return prefilter.Gates(vocab, prefilter._found(rx_low, low, vocab.low, vocab.context, None),
                           prefilter._found(rx_case, text, vocab.case, frozenset(), None))


def decisions(order, text: str, low: str, gates) -> list:
    """For each rule: (keyword gate, literal gate, context gate) as the loop asks them."""
    known = {} if gates is None else gates.keywords
    out = []
    for rule in order:
        if not hasattr(rule, "keywords"):
            continue
        kw = bool(rule.keywords) and not prefilter.any_keyword(rule.keywords, low, known)
        pre = (prefilter.lacks_prefix(rule.prefix, text, low) if gates is None
               else gates.lacks_prefix(rule.prefix, text, low))
        ctx = bool(rule.context) and not (core._has_context_word(low, rule.context) if gates is None
                                          else gates.has_context_word(rule.context, low, core._has_context_word))
        out.append((rule.id, kw, pre, ctx))
    return out


class GatePassTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dets = detectors()
        for d in cls.dets:
            d.findings("x", channel="tool")

    def order(self, det):
        with det.activate():
            return core._in_scan_order(core.rules())

    def test_each_rule_gets_the_same_decision_from_the_pass(self):
        full = [v for t in corpus() for v in variants(t)] + [v for d in docs() for v in variants(d)]
        changed = 0
        for det in self.dets:
            order = self.order(det)
            vocab = prefilter._Vocab(order)
            # every variant with the English labels; the plain texts with every label language (time of the suite)
            for t in full if det is self.dets[0] else corpus() + docs():
                low = core._lower(t)
                want = decisions(order, t, low, None)
                got = decisions(order, t, low, gates_of(vocab, t, low))
                if got != want:
                    with self.subTest(text=t[:40]):
                        self.assertEqual([g for g, w in zip(got, want) if g != w], [])
                changed += sum(any(x[1:]) for x in want)
        self.assertGreater(changed, 1000, "the premise: the gates skip rules in the corpus")

    def test_every_gate_word_of_a_text_is_found_once_per_place(self):
        rng = random.Random(129)
        vocab_words = ["pa", "pass", "password", "sword", "word", "or", "ort", "key", "monkey", "ke"]
        for _ in range(300):
            words = frozenset(rng.sample(vocab_words, rng.randint(1, len(vocab_words))))
            ctx = frozenset(w for w in words if rng.random() < 0.5)
            text = "".join(rng.choice(["pass", "word", "o", "r", "t", "key", "mon", " ", "1", "ä", "-"])
                           for _ in range(rng.randint(0, 60)))
            want = {c for c in ctx if core._has_context_word(text, (c,))}
            # pieces of 1 to 7 characters too: a word that starts at the end of a piece is read to its end
            for chunk in (prefilter._CHUNK, rng.randint(1, 7)):
                with unittest.mock.patch.object(prefilter, "_CHUNK", chunk):
                    seen, whole = prefilter._found(re.compile(prefilter._trie(words)), text, words, ctx, None)
                self.assertEqual(seen, {w for w in words if w in text}, (sorted(words), text, chunk))
                self.assertEqual(whole, want, (sorted(ctx), text, chunk))

    def test_a_scan_finds_what_it_found_without_the_pass(self):
        texts = [v for t in corpus() for v in variants(t)[:2]] + docs(100_000)
        det = self.dets[1]
        for channel in ("tool", "prompt"):
            with self.subTest(channel=channel):
                with unittest.mock.patch.object(prefilter, "gates", lambda *a: None):
                    before = [det.findings(t, channel=channel) for t in texts]
                with unittest.mock.patch.object(prefilter, "GATES_MIN", 0):
                    after = [det.findings(t, channel=channel) for t in texts]
                for t, b, a in zip(texts, before, after):
                    if a != b:
                        with self.subTest(text=t[:40]):
                            self.assertEqual(a, b)
                self.assertTrue(any(before))

    def test_a_long_text_takes_the_pass_and_finds_the_same(self):
        text = "\n".join(docs(200_000)) + "\n" + "\n".join(EDGES)
        self.assertGreaterEqual(len(text), prefilter.GATES_MIN)
        det = self.dets[0]
        calls = []
        real = prefilter.Gates
        with unittest.mock.patch.object(prefilter, "gates", lambda *a: None):
            before = det.findings(text, channel="tool")
        with unittest.mock.patch.object(prefilter, "Gates", lambda *a: calls.append(1) or real(*a)):
            self.assertEqual(det.findings(text, channel="tool"), before)
        self.assertTrue(calls, "the long text did not take the pass")
        self.assertTrue(before, "the premise: the text has findings")

    def test_a_scan_past_its_deadline_takes_no_pass(self):
        det = self.dets[0]
        order = self.order(det)
        text = ("password " + "y" * 60 + " ") * 2700     # one place per 70 characters: not dense
        self.assertIsNone(prefilter.gates(det, order, text, text, until=0.0), "the deadline passed before the pass")
        prefilter.gates(det, order, text, text)       # the tree is compiled: the clock below counts the pieces
        for ticks, where, passes in (([0.0, 10.0], "after the compile", 0),
                                     ([0.0, 0.0, 0.0, 10.0], "in the pass over the lower case", 1),
                                     ([0.0, 0.0, 0.0, 0.0, 0.0, 10.0], "after the last piece of the lower case", 1)):
            clock = iter(ticks + [10.0] * 20)
            calls = []
            real = prefilter._found
            with unittest.mock.patch.object(prefilter.time, "monotonic", lambda: next(clock)), \
                    unittest.mock.patch.object(prefilter, "_found", lambda *a: calls.append(1) or real(*a)):
                self.assertIsNone(prefilter.gates(det, order, text, text, until=5.0), where)
            self.assertEqual(len(calls), passes, f"{where}: a pass started after the deadline")
        self.assertIsNotNone(prefilter.gates(det, order, text, text, until=None))

    def test_a_scan_of_chosen_rules_asks_each_gate_as_before(self):
        text = "\n".join(docs(300_000))
        self.assertGreaterEqual(len(text), prefilter.GATES_MIN)
        with unittest.mock.patch.object(prefilter, "gates", side_effect=AssertionError("pass")), \
                self.dets[0].activate():
            core._scan(text, enabled={"email"}, channel="tool")

    def test_a_literal_without_case_and_a_rule_with_empty_fields(self):
        # no built-in rule has a literal without case today; a caller's rule may have no keywords or context (None)
        class R:
            def __init__(self, prefix, keywords=(), context=()):
                self.prefix, self.keywords, self.context, self.need = prefix, keywords, context, ()
                self.id, self.phase = "x", 1
        order = (R(("AbC", True)), R(("XyZ", False)), R(("", False), None, None))
        vocab = prefilter._Vocab(order)
        for text in ("xx abc yy", "xx ABC yy", "xx XyZ", "xx xyz", "nothing here"):
            low = core._lower(text)
            g = gates_of(vocab, text, low)
            for prefix in (("AbC", True), ("XyZ", False), ("abd", True), ("Q", False)):
                self.assertEqual(g.lacks_prefix(prefix, text, low), prefilter.lacks_prefix(prefix, text, low),
                                 (prefix, text))

    def test_a_caller_rule_list_loads_no_rules_and_takes_no_pass(self):
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="test"),
                       sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="test", year=2026))
        text = "word zq123456 " * 15000
        with det.activate():
            got = core._scan(text, rule_list=[core.user_rule("mine", "SECRET", r"zq[0-9]{6}")], channel="tool")
        self.assertTrue(got)
        self.assertIsNone(det._rules, "a scan with its own rule list loaded the built-in rules")

    def test_the_gate_words_are_built_once_for_every_order_of_a_detector(self):
        det = self.dets[0]
        text = "\n".join(docs(200_000))
        made = []
        real = prefilter._Vocab
        with unittest.mock.patch.object(prefilter, "_Vocab", lambda order: made.append(1) or real(order)):
            det._gate_words = (None, None)
            det.findings(text, channel="tool")
            with det.activate():
                order = core._in_scan_order(core.rules())
                with prefilter.with_response_rules(text, tuple(order[: len(order) // 2])):
                    det.findings(text, channel="tool")
        self.assertEqual(len(made), 1, "a second order built its own gate words")

    def test_a_word_outside_the_gate_words_is_asked_as_before(self):
        class R:
            def __init__(self, keywords=(), context=(), prefix=("", False)):
                self.prefix, self.keywords, self.context, self.need = prefix, keywords, context, ()
                self.id, self.phase = "x", 1
        long = "k" * 2000                     # longer than the recursion limit: it stays outside the tree
        vocab = prefilter._Vocab((R(keywords=("alpha", long), context=("beta", long), prefix=(long, False)),))
        self.assertNotIn(long, vocab.low)
        text = "alpha beta " + long + " gamma"
        low = core._lower(text)
        g = gates_of(vocab, text, low)
        asked = []
        self.assertTrue(g.has_context_word(("gamma",), low, lambda w, c: asked.append(c) or True))
        self.assertEqual(asked, [("gamma",)], "a context word outside the gate words was not asked")
        self.assertTrue(g.has_context_word((long,), low, core._has_context_word))
        self.assertTrue(prefilter.any_keyword((long,), low, g.keywords))
        self.assertFalse(g.lacks_prefix((long, False), text, low))

    def test_the_words_of_a_rule_of_your_own_stay_outside_the_pass(self):
        # one letter 64 times on a text of that letter: each place of the tree read 64 prefixes (codex review)
        own = core.user_rule("dense", "SECRET", r"a{64}b", keywords=("a" * 64,))
        own = core.replace(own, phase=core._registry.PHASES["user"]) if hasattr(core, "replace") else \
            __import__("dataclasses").replace(own, phase=core._registry.PHASES["user"])
        order = self.order(self.dets[0]) + (own,)
        vocab = prefilter._Vocab(order)
        self.assertNotIn("a" * 64, vocab.low)
        text = "a" * prefilter.GATES_MIN
        g = gates_of(vocab, text, text)
        self.assertTrue(prefilter.any_keyword(own.keywords, text, g.keywords), "the word is asked as before")

    def test_a_text_dense_with_gate_words_asks_each_gate_as_before(self):
        # one letter or one gate word on every character: each place costs Python, the questions run in C (codex)
        det = self.dets[1]          # every label language: the CJK words are gate words
        order = self.order(det)
        for text, kept in (("A" * prefilter.GATES_MIN, True), ("\u5bc6" * prefilter.GATES_MIN, False),
                           ("pass " * prefilter.GATES_MIN, False)):
            with self.subTest(text=text[:8]):
                low = core._lower(text)
                g = prefilter.gates(det, order, text, low)
                # dense with gate words in the lower case: no pass; dense only with literals of case (AAAA): the
                # lower-case answers stay, each literal of case is asked as before
                self.assertEqual(g is not None, kept)
                if g is not None:
                    self.assertIsNone(g.in_text)
                self.assertEqual(decisions(order, text, low, g), decisions(order, text, low, None))
        words = frozenset({"aaaa"})
        rx = re.compile(prefilter._trie(words))
        self.assertIs(prefilter._found(rx, "a" * 100_000, words, frozenset(), None), prefilter.DENSE)
        # the first dense piece stops the pass: the places visited in vain do not grow with the text
        calls = []

        class Counted:
            def search(self, *a):
                calls.append(1)
                return rx.search(*a)
        self.assertIs(prefilter._found(Counted(), "a" * 2_000_000, words, frozenset(), None), prefilter.DENSE)
        self.assertLess(len(calls), prefilter._SLACK + 20)
        self.assertIsNotNone(prefilter._found(rx, ("aaaa" + "x" * 20) * 4000, words, frozenset(), None))

    def test_a_short_text_asks_each_gate_as_before(self):
        self.assertIsNone(prefilter.gates(self.dets[0], (), "x" * (prefilter.GATES_MIN - 1), "x"))

    def test_the_gate_words_are_kept_per_order(self):
        det = self.dets[0]
        order = self.order(det)
        text = "y" * prefilter.GATES_MIN
        a = prefilter.gates(det, order, text, text)
        b = prefilter.gates(det, order, text, text)
        self.assertIs(a.vocab, b.vocab, "the gate words are built once for an order")
        c = prefilter.gates(det, tuple(order[:5]), text, text)
        self.assertIsNot(c.vocab, a.vocab, "another order has its own gate words")


if __name__ == "__main__":
    unittest.main()
