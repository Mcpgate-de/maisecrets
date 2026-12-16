"""A scan tells where its time went (#114): the rule pass, the name service (calls, pieces, the wait on a busy
service) and the stage where a deadline stopped it. The record holds numbers and rule ids, never a text or a value.

Run: python3 -m unittest tests.test_scan_timing -v
Every value is generated at run time, so no literal sits in the tree.
"""
from __future__ import annotations

import contextvars
import itertools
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
    NO_REFERENCES, NO_SOURCES, Active, Detector, Host, References, ScanIncomplete, ScanTiming, Sources, leaves,
    scan_timing)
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
                                  "chars_total", "stopped_in", "slowest_rule", "slowest_rule_ms", "prepare_ms"})
        dumped = json.dumps(d) + repr(rec)
        for v in values_of(self.t):
            self.assertNotIn(v, dumped)
        for m in self.full:
            self.assertNotIn(m.value, dumped)

    def test_a_completed_scan_fills_the_record_it_was_asked_for(self):
        # time.monotonic() on Windows moves in steps of about 16 ms, so a short scan can read 0.0.
        # This clock moves 1 ms at each read.
        ticks = itertools.count()
        with mock.patch.object(time, "monotonic", lambda: next(ticks) / 1000), scan_timing() as rec:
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
        laps = []
        real_lap, real_init = timing._Lap.__call__, timing._Lap.__init__

        def lap_call(lap, step, now):
            laps.append(1)
            return real_lap(lap, step, now)

        def lap_init(lap, *a):
            laps.append(1)
            return real_init(lap, *a)
        with mock.patch.object(time, "monotonic", counted), scan_timing(), \
                mock.patch.object(timing._Lap, "__call__", lap_call), \
                mock.patch.object(timing._Lap, "__init__", lap_init):
            D.findings(self.t, channel="tool")
        self.assertGreater(len(laps), 2, "premise: the scan has steps")
        self.assertEqual(len(reads), 2 + len(laps), "start, end, and one read per step start or end, no more")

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
        again = timing.rules_begin(rec)
        self.assertIsNotNone(again, "after the end a new findings() counts again")
        timing.rules_end(rec, again)   # a begin left open would time the steps of every later scan of this thread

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
        # the deadline passes after the preparation (#152 checks it there): the rule pass stops
        with mock.patch.object(timing.Preparation, "check", lambda self: None):
            with self.assertRaises(ScanIncomplete) as cm:
                leaves.findings_by_leaf(D, obj, deadline=time.monotonic() - 1)
            rec = cm.exception.timing
            self.assertEqual((rec.stopped_in, rec.chars_total, rec.chars_scanned), ("rules", whole.chars_total, 0))
            with self.assertRaises(ScanIncomplete) as cm:
                leaves.findings_by_leaf(D, obj, layout="json", deadline=time.monotonic() - 1)
            self.assertEqual(cm.exception.timing.stopped_in, "rules")
            self.assertGreater(cm.exception.timing.chars_total, 0)

    def test_an_expired_deadline_stops_a_record_scan_before_its_preparation(self):
        # #152: the JSON text, the records and the rules of the response were built for a scan that could not start
        obj = {"items": [{"note": line} for line in self.t.splitlines()]}
        for layout in ("lines", "json"):
            with mock.patch.object(leaves, "json_text", side_effect=AssertionError("built")) as built, \
                    mock.patch.object(leaves, "_numbers_as_text", side_effect=AssertionError("copied")) as copied, \
                    mock.patch.object(leaves, "_response_order", side_effect=AssertionError("ordered")) as ordered, \
                    mock.patch.object(D, "findings", side_effect=AssertionError("scanned")) as scanned:
                with self.assertRaises(ScanIncomplete) as cm:
                    leaves.findings_by_leaf(D, obj, layout=layout, numbers=True, deadline=time.monotonic() - 1)
            calls = (copied.call_count, built.call_count, ordered.call_count, scanned.call_count)
            self.assertEqual(calls, (0, 0, 0, 0), layout)
            e = cm.exception
            self.assertEqual((e.findings, e.read, e.reason), ([], [], "deadline"), layout)
            self.assertEqual((e.timing.stopped_in, e.timing.chars_total, e.timing.chars_scanned), ("prepare", 0, 0))
            self.assertIsNone(timing.current())
            self.assert_numbers_only(e.timing)

    def stopped_in_preparation(self, obj, layout: str, after: str, before: str):
        """The deadline passes once leaves.<after> ran (on the clock of the preparation); leaves.<before> (or
        D.findings) must not run, and the scan stops in "prepare"."""
        real, late = time.monotonic, []
        step = getattr(leaves, after)

        def clock():
            return real() + (3600 if late else 0)

        def ran(*a):
            late.append(1)
            return step(*a)

        target = (D, "findings") if before == "findings" else (leaves, before)
        with mock.patch.object(timing, "time", mock.Mock(monotonic=clock)), \
                mock.patch.object(leaves, after, side_effect=ran), \
                mock.patch.object(*target, side_effect=AssertionError(before)) as never:
            with self.assertRaises(ScanIncomplete) as cm:
                leaves.findings_by_leaf(D, obj, layout=layout, deadline=real() + 60)
        self.assertTrue(late, after)
        self.assertEqual(never.call_count, 0, before)
        self.assertEqual((cm.exception.findings, cm.exception.read), ([], []))
        self.assertEqual(cm.exception.timing.stopped_in, "prepare")
        self.assertGreater(cm.exception.timing.prepare_ms, 0.0)

    def test_a_deadline_that_passes_while_a_record_scan_is_prepared_stops_before_the_next_step(self):
        many = {"items": [{"note": line} for line in self.t.splitlines()]}
        one = {"note": self.t, "title": "build"}   # one record: no record after it
        # after the JSON text, before the first record; after the last record, before the rules of the response
        self.stopped_in_preparation(many, "lines", "json_text", "_inline_sentences")
        self.stopped_in_preparation(one, "lines", "_segments", "_response_order")
        # layout json: after the JSON text, before the rule pass
        self.stopped_in_preparation(many, "json", "json_text", "findings")

    def test_a_deadline_that_passes_after_the_first_record_stops_before_the_second(self):
        many = {"items": [{"note": line} for line in self.t.splitlines()]}
        real, real_sentences, seen = time.monotonic, leaves._inline_sentences, []

        def clock():
            return real() + (3600 if seen else 0)

        def sentences(rec):
            seen.append(1)
            return real_sentences(rec)

        with mock.patch.object(timing, "time", mock.Mock(monotonic=clock)), \
                mock.patch.object(leaves, "_inline_sentences", side_effect=sentences):
            with self.assertRaises(ScanIncomplete) as cm:
                leaves.findings_by_leaf(D, many, deadline=real() + 60)
        self.assertEqual(len(seen), 1, "the second record is not built")
        self.assertEqual(cm.exception.timing.stopped_in, "prepare")

    def test_the_preparation_has_its_own_time_apart_from_the_rules(self):
        # a clock that moves 1 s at each read of the timing module: no coarse tick can give 0 ms (Windows)
        ticks = iter(range(10 ** 6))
        obj = {"items": [{"note": line} for line in self.t.splitlines()]}
        for layout in ("lines", "json"):
            with mock.patch.object(timing, "time", mock.Mock(monotonic=lambda: float(next(ticks)))):
                with scan_timing() as rec:
                    leaves.findings_by_leaf(D, obj, layout=layout)
            self.assertGreater(rec.prepare_ms, 0.0, layout)
            self.assertGreater(rec.rules_ms, 0.0, layout)

    def test_a_deadline_that_does_not_pass_changes_no_finding_of_a_record_scan(self):
        obj = {"items": [{"note": line, "id": i} for i, line in enumerate(self.t.splitlines())], "n": 10 ** 15}
        for layout in ("lines", "json"):
            plain = leaves.findings_by_leaf(D, obj, layout=layout, numbers=True)
            timed = leaves.findings_by_leaf(D, obj, layout=layout, numbers=True, deadline=time.monotonic() + 3600)
            self.assertGreater(len(plain), 30, layout)
            self.assertEqual(repr(timed), repr(plain), layout)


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

    def timed_out(self, timeout: float, parallel: int = 1, error=TimeoutError, reason: str = "timeout"):
        det = rm.RemoteDetector("http://127.0.0.1:9/", timeout=timeout, max_chars=300, parallel=parallel)

        def at_once(body, cap, gate=None, skip=None):
            if error is None:
                return b"[]"
            raise error   # the socket wait ended (or the service refused); the clock is not read
        with mock.patch.object(det, "_request", at_once), scan_timing() as rec:
            r = D.findings_with(prose(150), channel="tool", remote=det, deadline=time.monotonic() + 30.0)
        self.assertEqual((r.remote.state, r.remote.reason), ("unavailable", reason))
        return rec.stopped_in

    def test_a_request_whose_cap_is_the_deadline_names_the_stage_on_any_clock(self):
        self.assertEqual(self.timed_out(60.0), "ner_request", "one piece at a time, its cap is the deadline")
        self.assertEqual(self.timed_out(60.0, parallel=3), "ner_request", "pieces at once wait to the deadline")

    def test_a_request_that_ends_at_its_own_cap_names_no_stage(self):
        self.assertIsNone(self.timed_out(5.0), "the request's own timeout, not the deadline")
        self.assertIsNone(self.timed_out(60.0, error=rm._Unauthorized(401, ""), reason="unauthorized"),
                          "a refusal at a cap that is the deadline")
        self.assertIsNone(self.timed_out(60.0, error=rm._HttpStatus(504, ""), reason="timeout"),
                          "the service's own 504 at a cap that is the deadline")

    def test_a_merge_that_times_out_at_the_deadline_names_the_merge(self):
        def late(keeper, spans, cap):
            raise TimeoutError   # the merge passed its cap, and the thread ended before join() returned
        with mock.patch.object(rm._Keeper, "add", late):
            self.assertEqual(self.timed_out(60.0, error=None), "ner_merge")

    def test_a_retry_after_a_busy_answer_takes_the_cap_of_its_own_request(self):
        det = rm.RemoteDetector("http://127.0.0.1:9/", timeout=1.0)
        calls = []

        def busy_then_timeout(body, cap, gate=None, skip=None):
            calls.append(cap)
            if len(calls) == 1:
                e = rm._HttpStatus(429, "busy")
                e.retry_after = 0.4
                raise e
            raise TimeoutError
        deadline = time.monotonic() + 1.2   # after the wait the request's own cap (began + 1.0) is past it
        with mock.patch.object(det, "_request", busy_then_timeout), scan_timing() as rec:
            D.findings_with(prose(20), channel="tool", remote=det, deadline=deadline)
        self.assertEqual(len(calls), 2, "premise: a retry")
        self.assertLess(calls[0], deadline, "premise: the first cap is the request's own")
        self.assertEqual(calls[1], deadline, "premise: the second cap is the deadline")
        self.assertEqual(rec.stopped_in, "ner_request")

    def test_a_proof_that_times_out_at_the_deadline_names_the_stage(self):
        det = rm.RemoteDetector("http://127.0.0.1:9/", timeout=60.0, secret="test-" + rnd(40))

        def slow_proof(cap, gate=None):
            raise TimeoutError
        with mock.patch.object(det, "_prove", slow_proof), scan_timing() as rec:
            r = D.findings_with(prose(20), channel="tool", remote=det, deadline=time.monotonic() + 30.0)
        self.assertEqual((r.remote.state, rec.stopped_in), ("unavailable", "ner_request"))

    def test_an_answer_that_never_comes_names_the_stage(self):
        class Silent(rm.queue.Queue):
            def get(self, block=True, timeout=None):
                raise rm.queue.Empty
        with mock.patch.object(rm.queue, "Queue", Silent):
            self.assertEqual(self.timed_out(60.0, error=None), "ner_request")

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


class SlowReferences(References):
    """A References whose question about a hit takes `pause` seconds for a value that starts with `prefix`."""

    def __init__(self, prefix: str):
        self.prefix, self.pause, self.only_clean = prefix, 0.0, False

    def hit_is_a_reference(self, text, start, secret):
        if secret.startswith(self.prefix) and not (self.only_clean and "\x1b" in text):
            time.sleep(self.pause)
        return False


class SlowTerms(Sources):
    def __init__(self):
        self.pause = 0.0

    def term_matches(self, text):
        time.sleep(self.pause)
        return []


class SlowestRuleTests(unittest.TestCase):
    """#118: the record names the step of the rule pass that took the time."""

    def setUp(self):
        self.prefix = "gh" + "p_"
        self.t = text(3)
        self.refs = SlowReferences(self.prefix)
        self.d = Detector(regions=Active(regions=["generic"], languages=["en"], source="timing"), sources=NO_SOURCES,
                          references=self.refs, host=Host(user="", year=2026))
        found = self.d.findings(self.t)   # loads the rules before a clock counts
        kinds = {m.kind for m in found if m.value.startswith(self.prefix)}
        self.assertEqual(len(kinds), 1, "premise: one rule finds the tokens")
        self.kind = kinds.pop()
        self.assertEqual(sum(m.value.startswith(self.prefix) for m in found), 3, "premise: three tokens")

    def test_a_slow_references_callback_names_the_rule_that_asked_it(self):
        self.refs.pause = 0.05
        with scan_timing() as rec:
            self.d.findings(self.t)
        self.assertEqual(rec.slowest_rule, self.kind)
        self.assertGreaterEqual(rec.slowest_rule_ms, 120.0, "three hits of 50 ms each, in one step")
        self.assertLessEqual(rec.slowest_rule_ms, rec.rules_ms)
        self.assertEqual(rec.as_dict()["slowest_rule"], self.kind)

    def test_a_rule_in_the_cleaned_copy_of_a_tool_result_is_named_not_its_step(self):
        colour = "\x1b[32m" + self.t.replace("\n", "\x1b[0m\n\x1b[32m") + "\x1b[0m"
        found = self.d.findings(colour, channel="tool")
        self.assertEqual(sum(m.value.startswith(self.prefix) for m in found), 3, "premise: the copy finds the tokens")
        self.refs.pause, self.refs.only_clean = 0.05, True   # only the cleaned copy (no escape code) is slow
        with scan_timing() as rec:
            self.d.findings(colour, channel="tool")
        self.assertEqual(rec.slowest_rule, self.kind, "the rule in the copy, not the step personal around it")
        self.assertGreaterEqual(rec.slowest_rule_ms, 120.0)

    def test_the_work_before_the_first_rule_is_no_step(self):
        real = core._prefilter.alphabet_order

        def slow(*a, **kw):
            time.sleep(0.2)
            return real(*a, **kw)
        for channel in ("tool", "prompt"):
            with mock.patch.object(core._prefilter, "alphabet_order", slow), scan_timing() as rec:
                self.d.findings(self.t, channel=channel)
            self.assertLessEqual(rec.slowest_rule_ms, rec.rules_ms - 150.0, channel)

    def test_a_scan_cut_in_a_slow_step_names_that_step(self):
        self.refs.pause = 0.3
        with self.assertRaises(ScanIncomplete) as cm:
            self.d.findings(self.t, deadline=time.monotonic() + 0.2)
        rec = cm.exception.timing
        self.assertEqual(rec.stopped_in, "rules")
        self.assertEqual(rec.slowest_rule, self.kind, "the step the deadline cut is closed at the end of the pass")
        self.assertGreaterEqual(rec.slowest_rule_ms, 250.0)

    def test_a_step_that_is_no_rule_has_its_name(self):
        terms = SlowTerms()
        d = Detector(regions=Active(regions=["generic"], languages=["en"], source="timing"), sources=terms,
                     references=NO_REFERENCES, host=Host(user="", year=2026))
        d.findings(self.t)
        terms.pause = 0.2
        with scan_timing() as rec:
            d.findings(self.t)
        self.assertEqual((rec.slowest_rule, rec.slowest_rule_ms >= 150.0), ("terms", True))

    def test_scans_in_copied_contexts_during_a_pass_share_only_the_record(self):
        self.refs.pause = 0.02
        errors, results = [], []

        def scan():
            try:
                results.append(self.d.findings(self.t))
            except Exception as e:  # noqa: BLE001 - the test reports it
                errors.append(e)
        with scan_timing() as rec, timing.rules(self.t, None):
            threads = [threading.Thread(target=contextvars.copy_context().run, args=(scan,)) for _ in range(4)]
            for th in threads:
                th.start()
            self.d.findings(self.t)
            for th in threads:
                th.join()
        self.assertEqual((errors, len(results)), ([], 4))
        self.assertEqual(rec.slowest_rule, self.kind)
        self.assertGreaterEqual(rec.slowest_rule_ms, 50.0)

    def test_the_export_cells_are_a_step_of_their_own(self):
        real = core._export_hits

        def slow(*a, **kw):
            time.sleep(0.2)
            return real(*a, **kw)
        with mock.patch.object(core, "_export_hits", slow), scan_timing() as rec:
            self.d.findings(self.t, channel="tool")
        self.assertEqual((rec.slowest_rule, rec.slowest_rule_ms >= 150.0), ("export", True))

    def test_a_step_ends_when_its_scan_ends_not_at_the_end_of_the_pass(self):
        rule = next(r for r in self.d.rules() if r.id == self.kind)
        self.refs.pause = 0.02   # the step lasts many ticks of a coarse clock
        with scan_timing() as rec, timing.rules(self.t, None):
            self.assertTrue(self.d._run(core._scan, self.t, rule_list=[rule]), "premise: the rule finds the tokens")
            time.sleep(0.2)   # the pass goes on after the scan: no step of the scan runs now
        self.assertEqual(rec.slowest_rule, self.kind)
        self.assertLessEqual(rec.slowest_rule_ms, rec.rules_ms - 150.0, "the sleep after the scan is no part of it")

    def test_a_step_that_an_error_ends_is_closed_by_its_own_scan(self):
        rule = next(r for r in self.d.rules() if r.id == self.kind)

        def fail(text, start, secret):
            time.sleep(0.05)   # the step lasts many ticks of a coarse clock
            raise RuntimeError("a callback of the caller fails")
        with scan_timing() as rec, timing.rules(self.t, None):
            with mock.patch.object(self.refs, "hit_is_a_reference", fail), self.assertRaises(RuntimeError):
                self.d._run(core._scan, self.t, rule_list=[rule])
            time.sleep(0.2)   # the caller caught the error and goes on
        self.assertEqual(rec.slowest_rule, self.kind)
        self.assertLessEqual(rec.slowest_rule_ms, rec.rules_ms - 150.0, "the step ended with the error")

    def lap_of(self, rec):
        begun = timing.rules_begin(rec)
        self.addCleanup(timing.rules_end, rec, begun)
        return timing.lap({})

    def test_a_step_does_not_lose_the_time_of_a_nested_scan_of_the_step_before(self):
        rec = ScanTiming()
        lap = self.lap_of(rec)
        lap("a", 0.0)
        lap.inner = 0.5                 # a nested scan of 0.5 s inside step a
        lap("b", 1.0)
        lap(None, 2.0)
        self.assertEqual((rec.slowest_rule, round(rec.slowest_rule_ms)), ("b", 1000))

    def test_a_nested_scan_gives_back_the_open_lap(self):
        rec = ScanTiming()
        outer = self.lap_of(rec)
        inner = timing.lap({})
        self.assertIs(inner.parent, outer)
        inner.close(inner.born + 1.0)
        self.assertIs(timing._LAP.get(), outer)
        self.assertAlmostEqual(outer.inner, 1.0)

    def test_on_a_coarse_clock_a_pass_still_names_a_step(self):
        rec = ScanTiming()
        lap = self.lap_of(rec)
        lap("a", 5.0)
        lap("b", 5.0)
        lap(None, 5.0)
        self.assertEqual((rec.slowest_rule, rec.slowest_rule_ms), ("a", 0.0))

    def test_a_nested_scan_in_another_thread_or_record_takes_no_time_from_the_step(self):
        rec = ScanTiming()
        outer = self.lap_of(rec)

        def other_thread():
            timing.lap({}).close(time.monotonic() + 5)
        th = threading.Thread(target=contextvars.copy_context().run, args=(other_thread,))
        th.start()
        th.join()
        self.assertEqual(outer.inner, 0.0, "a copied context in another thread")
        own = ScanTiming()
        with scan_timing():
            begun = timing.rules_begin(own)
            timing.lap({}).close(time.monotonic() + 5)
            timing.rules_end(own, begun)
        self.assertEqual(outer.inner, 0.0, "a record of its own")

    def test_without_a_record_no_step_is_timed(self):
        self.refs.pause = 0.01
        reads = []
        real = time.monotonic

        def counted():
            reads.append(1)
            return real()
        with mock.patch.object(time, "monotonic", counted):
            self.d.findings(self.t)
        self.assertEqual(reads, [], "a slow step without a record reads no clock")
        self.assertIsNone(timing.lap({}), "outside a rule pass there is no lap")


if __name__ == "__main__":
    unittest.main()
