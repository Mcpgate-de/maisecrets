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

    def test_read_is_sorted_and_timing_is_the_stopped_text_record(self):
        record = object()

        slow_began, fast_done = threading.Event(), threading.Event()

        class Stops:   # text 0 is slow, text 1 completes first, text 2 stops once both are under way
            def findings(self, text, channel, fields=None, deadline=None):
                if text == "slow":
                    slow_began.set()
                    time.sleep(0.05)
                if text == "fast":
                    fast_done.set()
                if text == "stop":
                    self.ordered = slow_began.wait(10) and fast_done.wait(10)
                    e = ScanIncomplete([])
                    e.timing = record
                    raise e
                return []

        det = Stops()
        det._maisecrets_many_warm = True   # no first text alone: all three start together
        with self.assertRaises(ScanIncomplete) as cm:
            many.findings_many(det, ["slow", "fast", "stop"], workers=3, deadline=time.monotonic() + 60)
        self.assertTrue(det.ordered, "the premise: the slow and the fast text ran before the stop")
        self.assertEqual(cm.exception.read, [0, 1])
        self.assertIs(cm.exception.timing, record)

    def test_an_interrupt_of_the_caller_starts_no_more_texts(self):
        import _thread
        if threading.current_thread() is not threading.main_thread():
            self.skipTest("interrupt_main reaches the main thread only")
        started = []

        class Interrupts:   # the second text interrupts the caller once it surely waits on the threads
            def findings(self, text, channel, fields=None, deadline=None):
                started.append(text)
                if text == "t1":
                    time.sleep(0.1)
                    _thread.interrupt_main()
                time.sleep(0.05)
                return []

        det = Interrupts()
        det._maisecrets_many_warm = True
        with self.assertRaises(KeyboardInterrupt):
            many.findings_many(det, [f"t{i}" for i in range(80)], workers=2)
            time.sleep(1)   # the interrupt can land just after the call: it must still land in this block
        time.sleep(1.0)     # a thread that had not seen the halt would start about 40 more texts here
        self.assertIn("t1", started, "the premise: the interrupting text ran")
        self.assertLess(len(started), 30, "after the interrupt no new text may start (80 without the halt)")

    def test_an_error_of_a_scan_reaches_the_caller(self):
        class Fails:
            def findings(self, text, channel, fields=None, deadline=None):
                if text == "bad":
                    raise RuntimeError("a broken rule")
                return []

        for workers in (1, 3):
            with self.subTest(workers=workers), self.assertRaises(RuntimeError):
                many.findings_many(Fails(), ["a", "bad", "c"], workers=workers)

    def test_an_error_of_a_scan_stops_the_texts_after_it(self):
        started = []

        class FailsEarly:
            def findings(self, text, channel, fields=None, deadline=None):
                started.append(text)
                if text == "bad":
                    raise RuntimeError("a broken rule")
                time.sleep(0.2 if text == "slow" else 0.005)
                return []

        # the caller waits on "slow" while the other thread fails on "bad": the scan itself must stop the queue
        texts = ["warm", "slow", "bad"] + [f"t{i}" for i in range(40)]
        with self.assertRaises(RuntimeError):
            many.findings_many(FailsEarly(), texts, workers=2)
        self.assertIn("bad", started, "the premise: the bad text ran")
        self.assertLess(len(started), 10, "after the error the queued texts must not start")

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
        for workers, n in ((1, 4), (4, 1)):   # serially, and one text with a pool size
            with self.subTest(workers=workers, texts=n):
                seen.clear()
                many.findings_many(Reads(), [f"text {i}" for i in range(n)], workers=workers)
                self.assertEqual(seen, ["set by the caller"] * n)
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
                self.assertTrue(threads - {threading.get_ident()}, "free-threaded: a pool runs the texts")
        finally:
            many.free_threaded = real

    def test_a_wrong_item_or_worker_count_is_refused(self):
        for texts in (["a", 3], "abc", b"abc", {"a": None}, [["a", "b"]]):
            with self.subTest(texts=texts), self.assertRaises(TypeError):
                self.det.findings_many(texts)
        for workers in (True, 2.5, "2"):
            with self.subTest(workers=workers), self.assertRaises(TypeError):
                self.det.findings_many(["a"], workers=workers)
        for workers in (0, -1):
            with self.subTest(workers=workers), self.assertRaises(ValueError):
                self.det.findings_many(["a"], workers=workers)

    def test_an_empty_batch_gives_an_empty_list(self):
        for workers in (None, 1, 4):
            with self.subTest(workers=workers):
                self.assertEqual(self.det.findings_many([], workers=workers), [])
                self.assertEqual(self.det.findings_many(iter(()), workers=workers), [])
        real = many.free_threaded
        try:
            many.free_threaded = lambda: True   # the default of a free-threaded Python, on any build
            self.assertEqual(self.det.findings_many([]), [])
        finally:
            many.free_threaded = real

    def test_free_threaded_reads_the_running_python(self):
        gil = getattr(sys, "_is_gil_enabled", lambda: True)()
        self.assertEqual(many.free_threaded(), not gil)
        if not gil and (os.cpu_count() or 1) > 1:   # 3.14t: the default call uses a pool
            threads = set()

            class Records:
                def findings(self, text, channel, fields=None, deadline=None):
                    threads.add(threading.get_ident())
                    time.sleep(0.005)
                    return []

            many.findings_many(Records(), ["a"] * 8)
            self.assertTrue(threads - {threading.get_ident()}, "free-threaded: the default call runs texts in a pool")

    def test_a_cold_detector_scans_its_first_text_alone_once(self):
        log = []

        class Records:
            def findings(self, text, channel, fields=None, deadline=None):
                log.append((text, threading.get_ident()))
                time.sleep(0.005)
                return []

        det = Records()
        many.findings_many(det, ["first", "b", "c", "d"], workers=3)
        self.assertEqual(log[0], ("first", threading.get_ident()), "the first text runs alone, in the caller")
        self.assertTrue(all(t != threading.get_ident() for _, t in log[1:]), "the rest runs in the pool")
        log.clear()
        many.findings_many(det, ["e", "f", "g"], workers=3)
        self.assertTrue(all(t != threading.get_ident() for _, t in log), "a warm detector: all texts in the pool")


if __name__ == "__main__":
    unittest.main()
