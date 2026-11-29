"""A scan tells where its time went (#114): the rule pass, the name service (calls, pieces, the wait on a busy
service) and the stage where a deadline stopped it. The record holds numbers and rule ids, never a text or a value.

Run: python3 -m unittest tests.test_scan_timing -v
Every value is generated at run time, so no literal sits in the tree.
"""
from __future__ import annotations

import contextvars
import json
import os
import random
import string
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import (  # noqa: E402
    NO_REFERENCES, NO_SOURCES, Active, Detector, Host, ScanIncomplete, ScanTiming, leaves, scan_timing)
from maisecrets.detection import remote as rm  # noqa: E402
from maisecrets.detection import core, timing  # noqa: E402

R = random.Random(114)
D = Detector(regions=Active(regions=["generic"], languages=["en"], source="timing"), sources=NO_SOURCES,
             references=NO_REFERENCES, host=Host(user="", year=2026))


def rnd(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(R.choice(alphabet) for _ in range(n))


def text(lines: int = 30) -> str:
    out = []
    for i in range(lines):
        out += [f"token: {'gh' + 'p_' + rnd(36)}", f"mail {rnd(7, string.ascii_lowercase)}@corp-{i}.de",
                "the build failed again on runner " + rnd(5)]
    return "\n".join(out)


def values_of(t: str) -> list:
    """The words of the text that are not plain English: what must never stand in a record."""
    return [w for w in t.replace("\n", " ").split(" ") if len(w) >= 6 and any(c.isdigit() for c in w)]


class RulesTests(unittest.TestCase):
    def setUp(self):
        self.t = text()
        self.full = D.findings(self.t, channel="tool")
        self.assertGreater(len(self.full), 30, "premise: the text holds values for the rules")

    def assert_numbers_only(self, rec: ScanTiming):
        d = rec.as_dict()
        self.assertEqual(set(d), {"rules_ms", "ner_ms", "ner_calls", "ner_chunks", "ner_wait_ms", "chars_scanned",
                                  "chars_total", "stopped_in"})
        dumped = json.dumps(d) + repr(rec)
        for v in values_of(self.t):
            self.assertNotIn(v, dumped)
        for m in self.full:
            self.assertNotIn(m.value, dumped)

    def test_a_completed_scan_fills_the_record_it_was_asked_for(self):
        with scan_timing() as rec:
            got = D.findings(self.t, channel="tool")
        self.assertEqual(got, self.full, "the record changes no finding")
        self.assertGreater(rec.rules_ms, 0.0)
        self.assertEqual((rec.chars_total, rec.chars_scanned, rec.stopped_in), (len(self.t), len(self.t), None))
        self.assertEqual((rec.ner_calls, rec.ner_chunks, rec.ner_ms), (0, 0, 0.0))
        self.assert_numbers_only(rec)

    def test_without_a_deadline_or_a_record_a_scan_reads_no_clock_for_it(self):
        reads = []
        real = time.monotonic

        def counted():
            reads.append(1)
            return real()
        with mock.patch.object(time, "monotonic", counted):
            D.findings(self.t, channel="tool")
        self.assertEqual(reads, [], "a plain scan reads no clock")
        with mock.patch.object(time, "monotonic", counted), scan_timing():
            D.findings(self.t, channel="tool")
        self.assertEqual(len(reads), 2, "a timed scan reads the clock at its start and its end")

    def test_scans_in_several_threads_under_one_record_each_count(self):
        results = []
        meet = threading.Barrier(4, timeout=10)
        real = core.scan

        def together(*a, **kw):
            if a and a[0] is self.t:
                meet.wait()           # all four scans are inside findings() at once
            return real(*a, **kw)
        with mock.patch.object(core, "scan", together), scan_timing() as rec:
            threads = [threading.Thread(target=contextvars.copy_context().run,
                                        args=(lambda: results.append(D.findings(self.t, channel="tool")),))
                       for _ in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
        self.assertEqual(len(results), 4)
        self.assertEqual((rec.chars_total, rec.chars_scanned), (4 * len(self.t), 4 * len(self.t)))
        self.assertGreater(rec.rules_ms, 0.0)

    def test_a_stopped_scan_and_its_record_pickle_and_copy(self):
        import copy
        import dataclasses
        import pickle
        with self.assertRaises(ScanIncomplete) as cm:
            D.findings(self.t, channel="tool", deadline=time.monotonic() - 1)
        back = pickle.loads(pickle.dumps(cm.exception))
        self.assertEqual(back.timing, cm.exception.timing)
        self.assertEqual(copy.deepcopy(cm.exception.timing), cm.exception.timing)
        self.assertEqual(dataclasses.asdict(cm.exception.timing)["stopped_in"], "rules")

    def test_a_findings_inside_a_findings_adds_no_time_of_its_own(self):
        rec = ScanTiming()
        begun = timing.rules_begin(rec)
        self.assertIsNotNone(begun)
        self.assertIsNone(timing.rules_begin(rec), "the outer findings() counts the time once")
        timing.rules_end(rec, begun)
        self.assertIsNotNone(timing.rules_begin(rec), "after the end a new findings() counts again")

    def test_a_record_opened_inside_a_scan_counts_its_own_characters(self):
        with timing.entry(True) as (outer_rec, first):
            self.assertTrue(first)
            with timing.entry(True) as (_same, nested):
                self.assertFalse(nested, "a nested entry point on the same record counts nothing")
            with scan_timing() as inner, timing.entry(False) as (got, inner_first):
                self.assertIs(got, inner)
                self.assertTrue(inner_first, "the depth belongs to its record, not to the context alone")

    def test_without_a_deadline_or_a_record_a_scan_keeps_none(self):
        D.findings(self.t, channel="tool")
        self.assertIsNone(timing.current())
        with scan_timing():
            pass
        self.assertIsNone(timing.current(), "the block resets the record")

    def test_a_scan_stopped_at_its_deadline_carries_the_record(self):
        with self.assertRaises(ScanIncomplete) as cm:
            D.findings(self.t, channel="tool", deadline=time.monotonic() - 1)
        rec = cm.exception.timing
        self.assertIsInstance(rec, ScanTiming)
        self.assertEqual((rec.stopped_in, rec.chars_total, rec.chars_scanned), ("rules", len(self.t), 0))
        self.assertEqual(cm.exception.reason, "deadline")
        self.assertIsNone(timing.current(), "the record of a deadline lives only in the scan")
        self.assert_numbers_only(rec)

    def test_the_signature_of_before_still_builds_the_exception(self):
        e = ScanIncomplete([], "deadline", None)
        self.assertEqual((e.findings, e.reason, e.read, e.timing), ([], "deadline", None, None))
        with scan_timing() as rec:
            e = ScanIncomplete([], "deadline", None)
        self.assertIsNone(e.timing, "an exception a caller builds takes no record")
        self.assertIsNone(rec.stopped_in)

    def test_a_record_scan_stopped_at_its_deadline_names_the_rules_and_its_characters(self):
        obj = {"items": [{"note": line} for line in self.t.splitlines()]}
        with scan_timing() as whole:
            leaves.findings_by_leaf(D, obj)
        self.assertGreater(whole.chars_total, len(self.t))     # each string after its label
        self.assertEqual(whole.chars_scanned, whole.chars_total)
        with self.assertRaises(ScanIncomplete) as cm:
            leaves.findings_by_leaf(D, obj, deadline=time.monotonic() - 1)
        rec = cm.exception.timing
        self.assertEqual((rec.stopped_in, rec.chars_total, rec.chars_scanned), ("rules", whole.chars_total, 0))
        with self.assertRaises(ScanIncomplete) as cm:
            leaves.findings_by_leaf(D, obj, layout="json", deadline=time.monotonic() - 1)
        self.assertEqual(cm.exception.timing.stopped_in, "rules")
        self.assertGreater(cm.exception.timing.chars_total, 0)


class Service:
    """A name service that answers after `delay` seconds; with `busy`, the first request of each piece gets a 429
    {"error": "busy"} with a Retry-After of `busy` seconds."""

    def __init__(self, delay: float = 0.0, busy: float = 0.0, slow_word: str = "", slow: float = 0.0):
        self.delay, self.busy, self.requests, self.seen = delay, busy, 0, set()
        self.slow_word, self.slow = slow_word, slow     # a piece that holds this word waits `slow` seconds
        svc = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - http.server API
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                svc.requests += 1
                piece = json.loads(body)["inputs"]
                if svc.busy and piece not in svc.seen:
                    svc.seen.add(piece)
                    out = json.dumps({"error": "busy", "retry_after": svc.busy}).encode()
                    self.send_response(429)
                else:
                    time.sleep(svc.slow if svc.slow_word and svc.slow_word in piece else svc.delay)
                    out = b"[]"
                    self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                try:
                    self.wfile.write(out)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def prose(n: int) -> str:
    """Plain words, no value: the rules find nothing, the service gets every piece."""
    words = ["the", "build", "runs", "again", "after", "lunch", "and", "nobody", "knows", "why"]
    return " ".join(R.choice(words) for _ in range(n))


class NameServiceTests(unittest.TestCase):
    def test_a_slow_name_service_shows_its_calls_and_pieces_adding_up_to_the_budget(self):
        svc = Service(delay=0.25)
        self.addCleanup(svc.close)
        t = prose(400)
        det = rm.RemoteDetector(svc.url, timeout=1.0, max_chars=300)
        pieces = len(rm.plan_pieces(t, 300))
        self.assertGreaterEqual(pieces, 8, "premise: more pieces than the budget can take")
        start = time.monotonic()
        with scan_timing() as rec:
            r = D.findings_with(t, channel="tool", remote=det, deadline=start + 1.2)
        took = (time.monotonic() - start) * 1000
        self.assertEqual(r.remote.state, "partial")
        self.assertEqual(rec.stopped_in, "ner_request")
        # one piece after the other: each call is one piece, and their 250 ms fill the budget
        self.assertEqual(rec.ner_calls, rec.ner_chunks)
        # a request counts when it starts; the service counts it when the body arrived
        self.assertLessEqual(svc.requests, rec.ner_calls)
        self.assertLessEqual(rec.ner_calls, svc.requests + 1)
        self.assertTrue(3 <= rec.ner_chunks < pieces, rec.as_dict())
        self.assertAlmostEqual(rec.rules_ms + rec.ner_ms, took, delta=150)
        self.assertGreater(rec.ner_ms, 1000)
        self.assertEqual(rec.ner_wait_ms, 0.0)
        self.assertEqual(rec.chars_total, len(t))
        self.assertEqual(rec.chars_scanned, r.remote.checked_to)
        self.assertLess(rec.chars_scanned, rec.chars_total)

    def test_a_busy_service_shows_the_wait_and_a_second_call_per_piece(self):
        svc = Service(busy=0.1)
        self.addCleanup(svc.close)
        t = prose(120)
        det = rm.RemoteDetector(svc.url, timeout=2.0, max_chars=300)
        pieces = len(rm.plan_pieces(t, 300))
        self.assertGreaterEqual(pieces, 2, "premise: the text goes in pieces")
        with scan_timing() as rec:
            r = D.findings_with(t, channel="tool", remote=det, deadline=time.monotonic() + 10)
        self.assertEqual(r.remote.state, "ok")
        self.assertEqual((rec.ner_chunks, rec.ner_calls), (pieces, 2 * pieces))
        self.assertGreaterEqual(rec.ner_wait_ms, 100 * pieces * 0.9)
        self.assertLessEqual(rec.ner_wait_ms, rec.ner_ms)   # equal on a coarse clock
        self.assertEqual((rec.stopped_in, rec.chars_scanned, rec.chars_total), (None, len(t), len(t)))

    def test_with_pieces_in_parallel_the_stage_is_the_one_of_the_first_piece_not_kept(self):
        svc = Service(slow_word="zebra", slow=3.0)
        self.addCleanup(svc.close)
        t = "zebra " + prose(150)
        det = rm.RemoteDetector(svc.url, timeout=1.0, max_chars=300, parallel=3)
        pieces = len(rm.plan_pieces(t, 300))
        self.assertGreaterEqual(pieces, 3, "premise: more pieces than one")
        with scan_timing() as rec:
            r = D.findings_with(t, channel="tool", remote=det, deadline=time.monotonic() + 0.8)
        self.assertEqual((r.remote.state, r.remote.checked_to), ("unavailable", 0))
        self.assertEqual(rec.stopped_in, "ner_request")
        self.assertEqual(rec.chars_scanned, 0, "the first piece never came back")
        self.assertGreaterEqual(rec.ner_chunks, 3, "the other pieces went out at the same time")
        self.assertEqual(rec.ner_calls, rec.ner_chunks)

    def test_the_stage_is_the_one_of_the_first_piece_not_kept_not_the_last_one_written(self):
        st = timing.ner_state()
        timing.ner_count(st, piece=0, stage="ner_request")
        timing.ner_count(st, piece=1, stage="ner_wait")       # a later piece sleeps on a busy service
        self.assertEqual(timing.ner_stage(st), "ner_request", "piece 0 holds up checked_to")
        timing.ner_kept(st, kept_to=1)
        self.assertEqual(timing.ner_stage(st), "ner_wait")
        timing.ner_kept(st, merging=True)
        self.assertEqual(timing.ner_stage(st), "ner_merge")
        rec = ScanTiming()
        time.sleep(0.05)       # more than one tick of a coarse clock (Windows: about 16 ms)
        timing.ner_done(rec, time.monotonic(), st, None)
        self.assertGreater(rec.ner_wait_ms, 0.0, "a sleep that still runs counts up to the return")

    def test_a_join_that_returns_a_tick_early_still_names_the_stage(self):
        svc = Service(delay=2.0)
        self.addCleanup(svc.close)
        real = threading.Thread.join

        def early(th, timeout=None):     # a coarse clock (Windows) can end the wait a tick before the deadline
            if th.name == "maisecrets-remote" and timeout:
                timeout = max(0.0, timeout - 0.2)
            return real(th, timeout)
        with mock.patch.object(threading.Thread, "join", early), scan_timing() as rec:
            r = D.findings_with(prose(20), channel="tool", remote=rm.RemoteDetector(svc.url, timeout=5.0),
                                deadline=time.monotonic() + 0.6)
        self.assertEqual((r.remote.state, r.remote.reason), ("unavailable", "timeout"))
        self.assertEqual(rec.stopped_in, "ner_request")

    def test_a_deadline_while_the_answers_are_sorted_out_names_the_merge(self):
        svc = Service()
        self.addCleanup(svc.close)
        real = rm._Keeper.add

        def slow_add(keeper, spans, deadline):
            time.sleep(1.0)
            return real(keeper, spans, deadline)
        with mock.patch.object(rm._Keeper, "add", slow_add), scan_timing() as rec:
            r = D.findings_with(prose(20), channel="tool", remote=rm.RemoteDetector(svc.url, timeout=2.0),
                                deadline=time.monotonic() + 0.5)
        self.assertEqual(r.remote.reason, "timeout")
        self.assertEqual(rec.stopped_in, "ner_merge")

    def test_a_deadline_the_rules_used_up_is_not_blamed_on_the_name_service(self):
        svc = Service()
        self.addCleanup(svc.close)
        real = Detector.findings

        def slow(det, *a, **kw):
            out = real(det, *a, **kw)
            time.sleep(0.3)               # the last rule ran past the deadline: the rules check only between rules
            return out
        with mock.patch.object(Detector, "findings", slow), scan_timing() as rec:
            r = D.findings_with(prose(20), channel="tool", remote=rm.RemoteDetector(svc.url, timeout=2.0),
                                deadline=time.monotonic() + 0.1)
        self.assertEqual((r.remote.state, r.remote.reason), ("unavailable", "timeout"))
        self.assertEqual((rec.stopped_in, rec.ner_calls), ("rules", 0))

    def test_a_remote_of_the_caller_with_its_own_status_still_works(self):
        class Remote:
            format = "own"

            def ask(self, text, _occupied, _deadline):
                return [], "ok"
        r = D.findings_with(prose(10), channel="tool", remote=Remote())
        self.assertEqual(r.remote, "ok")
        with scan_timing() as rec:
            D.findings_with(prose(10), channel="tool", remote=Remote())
        self.assertEqual(rec.chars_scanned, 0, "a status without checked_to proves no character")

    def test_a_scan_without_a_record_and_without_a_deadline_counts_nothing(self):
        svc = Service()
        self.addCleanup(svc.close)
        r = D.findings_with(prose(20), channel="tool", remote=rm.RemoteDetector(svc.url, timeout=2.0))
        self.assertEqual(r.remote.state, "ok")
        self.assertIsNone(timing.current())


if __name__ == "__main__":
    unittest.main()
