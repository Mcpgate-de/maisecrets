"""Detector.findings_many gives each text what one findings() call gives it, in the order of the texts (#162).

The texts run serially (workers=1) and in threads (workers=4); both must give the per-text lists of findings(). A
deadline that has passed ends the batch with ScanIncomplete: one entry per text, None for a text that never started,
`read` the indices that completed. A context variable of the caller reaches each worker thread. The thread safety of
the detector itself is tests/test_one_detector_many_threads.py.

Run: python3 -m unittest tests.test_findings_many -v
"""
from __future__ import annotations

import contextvars
import os
import random
import string
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Active, Detector, Host, NO_SOURCES, ScanIncomplete  # noqa: E402
from maisecrets.detection import many  # noqa: E402

R = random.Random(162)


def tok(n: int) -> str:
    return "".join(R.choice(string.ascii_letters + string.digits) for _ in range(n))


VALUE = f"{tok(10)}#{tok(5)}"   # found only after its field label "password"
TEXTS = [f"ghp_{tok(36)} and the deploy key", "a text with no value at all", f"password = {tok(18)}!",
         ("value: " + VALUE, [(7, 7 + len(VALUE), ("payload", "password"))]),
         f"IBAN DE89 3704 0044 0532 0130 00 for invoice {tok(6)}"]


def spans(found) -> list:
    return [(m.kind, m.type, m.start, m.end) for m in found]


class FindingsManyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="test"),
                           sources=NO_SOURCES, host=Host(user="", year=None))
        cls.one = []
        for t in TEXTS:
            text, fields = (t, None) if isinstance(t, str) else t
            cls.one.append(spans(cls.det.findings(text, "tool", fields=fields)))

    def test_the_premise_some_texts_have_findings_and_one_has_none(self):
        self.assertGreaterEqual(sum(1 for s in self.one if s), 3)
        self.assertEqual(self.one[1], [])

    def test_each_text_gets_what_one_call_gives_it(self):
        for workers in (1, 4):
            with self.subTest(workers=workers):
                got = self.det.findings_many(TEXTS, "tool", workers=workers)
                self.assertEqual([spans(f) for f in got], self.one)

    def test_the_fields_of_a_pair_reach_the_scan(self):
        text, fields = TEXTS[3]
        self.assertNotEqual(spans(self.det.findings(text, "tool", fields=fields)),
                            spans(self.det.findings(text, "tool")), "the premise: the fields change the findings")
        got = self.det.findings_many([TEXTS[3]], "tool", workers=1)
        self.assertEqual(spans(got[0]), self.one[3])

    def test_a_past_deadline_ends_the_batch_and_names_what_is_complete(self):
        for workers in (1, 4):
            with self.subTest(workers=workers):
                with self.assertRaises(ScanIncomplete) as cm:
                    self.det.findings_many(TEXTS, "tool", workers=workers, deadline=time.monotonic() - 1)
                self.assertEqual(cm.exception.reason, "deadline")
                self.assertEqual(cm.exception.read, [])
                self.assertEqual(cm.exception.findings, [None] * len(TEXTS))

    def test_a_deadline_inside_the_batch_keeps_the_complete_texts(self):
        calls = []

        class Stops:   # the third text passes the deadline
            def findings(self, text, channel, fields=None, deadline=None):
                calls.append(text)
                if len(calls) == 3:
                    raise ScanIncomplete(["part"])
                return [text]

        with self.assertRaises(ScanIncomplete) as cm:
            many.findings_many(Stops(), ["a", "b", "c", "d"], workers=1, deadline=time.monotonic() + 60)
        self.assertEqual(cm.exception.findings, [["a"], ["b"], ["part"], None])
        self.assertEqual(cm.exception.read, [0, 1])
        self.assertEqual(calls, ["a", "b", "c"])

    def test_an_error_of_a_scan_reaches_the_caller(self):
        class Fails:
            def findings(self, text, channel, fields=None, deadline=None):
                if text == "bad":
                    raise RuntimeError("a broken rule")
                return []

        for workers in (1, 3):
            with self.subTest(workers=workers), self.assertRaises(RuntimeError):
                many.findings_many(Fails(), ["a", "bad", "c"], workers=workers)

    def test_the_context_of_the_caller_reaches_each_thread(self):
        var = contextvars.ContextVar("caller", default="none")
        seen, threads = [], set()

        class Reads:   # a text that sets the variable must not leak it to the next text on its thread
            def findings(self, text, channel, fields=None, deadline=None):
                seen.append(var.get())
                var.set(text)
                threads.add(threading.get_ident())
                time.sleep(0.01)
                return []

        var.set("set by the caller")
        many.findings_many(Reads(), [f"text {i}" for i in range(16)], workers=4)
        self.assertGreater(len(threads - {threading.get_ident()}), 1, "the premise: other threads ran the texts")
        self.assertLess(len(threads), 16, "the premise: a thread ran more than one text")
        self.assertEqual(seen, ["set by the caller"] * 16)
        self.assertEqual(var.get(), "set by the caller")

    def test_with_the_gil_the_texts_run_in_the_calling_thread(self):
        threads = set()

        class Records:
            def findings(self, text, channel, fields=None, deadline=None):
                threads.add(threading.get_ident())
                return []

        real = many.free_threaded
        try:
            many.free_threaded = lambda: False
            many.findings_many(Records(), ["a"] * 6)
            self.assertEqual(threads, {threading.get_ident()})
            many.free_threaded = lambda: True
            threads.clear()
            many.findings_many(Records(), ["a"] * 6)
            if (os.cpu_count() or 1) > 1:
                self.assertNotIn(threading.get_ident(), threads, "free-threaded: a pool runs the texts")
        finally:
            many.free_threaded = real

    def test_a_wrong_item_or_worker_count_is_refused(self):
        with self.assertRaises(TypeError):
            self.det.findings_many(["a", 3])
        with self.assertRaises(ValueError):
            self.det.findings_many(["a"], workers=0)


if __name__ == "__main__":
    unittest.main()
