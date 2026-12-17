"""The line cache of the name service (maisecrets/detection/line_cache.py, #192): a line the service answered fully
before is answered from the cache and not sent again, its names land at the right place in the new text, and the
cache holds no text. A fake service on a loopback port answers as in test_remote_detector."""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import line_cache as lc  # noqa: E402
from maisecrets.detection import remote as rm  # noqa: E402
from test_remote_detector import NAME, PATIENT, Service  # noqa: E402

PLAIN = [f"line {i:02d}: the build ran the unit tests and wrote a short report" for i in range(12)]


def text_with_name(at: int = 5, lines=None) -> str:
    rows = list(lines or PLAIN)
    rows.insert(at, f"reviewed by {NAME} on the second day of the run")
    return "\n".join(rows)


class Stub:
    """A detector whose answer the test writes: `find(text)` gives (start, end) of the names; `cut` makes the answer
    partial after that many characters."""

    url, format, model, language, mask, ask_labels = "stub", "hf", "stub@1", "en", True, False
    classes, min_score = {"PER": "NAME"}, {"PER": 0.5}

    def __init__(self, find):
        self.find, self.sent, self.cut = find, [], None

    def status(self, state, reason="", added=0, ms=0.0, checked_to=0, total=0):
        return rm.RemoteStatus(self.format, self.model, state, reason, added, ms, checked_to, total)

    def ask(self, text, occupied, deadline=None, kind=None):
        self.sent.append(text)
        spans = [(s, e, "PER", 0.9) for s, e in self.find(text)]
        if self.cut is None:
            return spans, self.status("ok", checked_to=len(text), total=len(text))
        return [sp for sp in spans if sp[1] <= self.cut], self.status("partial", "timeout", checked_to=self.cut,
                                                                       total=len(text))


class LineCacheTests(unittest.TestCase):

    def setUp(self):
        self.svc = Service()
        self.addCleanup(self.svc.close)
        self.det = rm.RemoteDetector(self.svc.url, timeout=PATIENT)
        self.dir = tempfile.mkdtemp()
        self.cache = lc.SqliteLineCache(os.path.join(self.dir, "c.db"))
        self.addCleanup(self.cache.close)

    def sent(self) -> list:
        return [r["inputs"] for r in self.svc.received]

    def names_in(self, text: str, spans: list) -> list:
        return [text[s:e] for s, e, _t, _sc in spans]

    def ask(self, text, occupied=(), det=None):
        return (det or self.det).ask(text, list(occupied), cache=self.cache)

    def test_a_text_asked_again_is_answered_from_the_cache_and_not_sent(self):
        text = text_with_name()
        first, st1 = self.ask(text)
        second, st2 = self.ask(text)
        self.assertEqual((st1.state, st2.state), ("ok", "ok"))
        self.assertEqual(len(self.svc.received), 1)           # the premise: the first call went to the service
        self.assertEqual(self.names_in(text, first), [NAME])
        self.assertEqual(second, first)
        self.assertEqual(st2.cached, len(text))

    def test_a_new_line_goes_alone_and_a_cached_name_lands_at_its_new_place(self):
        self.ask(text_with_name())
        moved = "a new first line that the service has not seen yet\n" + text_with_name()
        spans, st = self.ask(moved)
        self.assertEqual(st.state, "ok")
        self.assertEqual(self.sent()[1], "a new first line that the service has not seen yet")
        self.assertEqual(self.names_in(moved, spans), [NAME])
        self.assertEqual(st.cached, len(moved) - len(self.sent()[1]))

    def test_a_name_in_a_new_line_is_found_and_the_far_lines_stay_home(self):
        self.ask("\n".join(PLAIN))
        text = text_with_name(at=6)
        spans, st = self.ask(text)
        self.assertEqual(st.state, "ok")
        self.assertIn(NAME, self.sent()[1])
        self.assertNotIn("line 00", self.sent()[1])
        self.assertNotIn("line 11", self.sent()[1])
        self.assertEqual(self.names_in(text, spans), [NAME])

    def test_a_line_whose_neighbour_changed_keeps_its_answer_and_only_the_neighbour_goes(self):
        # the limit of #192 (C30): the key is the line alone; a new heading above it goes, the line does not
        rows = list(PLAIN)
        rows[4] = f"{NAME} filed the report on the second day of the run"
        self.ask("\n".join(rows))
        rows[3] = "Reviewers of the release, in the order they signed"
        spans, _st = self.ask("\n".join(rows))
        self.assertEqual(self.sent()[1], rows[3])
        self.assertEqual(self.names_in("\n".join(rows), spans), [NAME])

    def test_a_changed_short_line_between_known_lines_goes_alone_and_its_name_is_found(self):
        rows = list(PLAIN)
        rows.insert(4, "a placeholder line")
        self.ask("\n".join(rows))
        rows[4] = NAME
        spans, _st = self.ask("\n".join(rows))
        self.assertEqual(self.sent()[1], NAME)
        self.assertEqual(self.names_in("\n".join(rows), spans), [NAME])

    def test_a_line_that_occurs_twice_with_different_names_is_not_cached(self):
        # Gate A of #192: two equal lines in one answer share a key; the second answer overwrote the first
        line = "the same line twice, where the service finds a name only once"

        def once(t):
            at = t.find(line)
            return [(at, at + 8)] if at >= 0 else []
        stub = Stub(once)
        text = "\n".join(PLAIN[:6] + [line] + PLAIN[6:] + [line])
        lc.ask(stub, text, [], None, None, self.cache)
        lines = lc._lines(text)
        keys = lc._keys(self.cache, lc.source_of(stub), text, lines, lc._cacheable(text, lines, []))
        self.assertNotIn(keys[6], self.cache.get([keys[6]]))
        self.assertIn(keys[0], self.cache.get([keys[0]]))     # premise: the other lines were stored

    def test_a_failed_answer_stores_nothing(self):
        text = text_with_name()
        self.svc.status = 500
        _spans, st = self.ask(text)
        self.assertEqual(st.state, "unavailable")
        self.svc.status = 200
        self.ask(text)
        self.assertEqual(self.sent()[-1], text, "the failed answer left an entry")

    def test_a_reduced_request_the_service_refuses_gives_the_status_of_a_text_without_a_cache(self):
        # Gate A of #192: with `partial` a fallback that needs `unavailable` would not run
        self.ask("\n".join(PLAIN))
        self.svc.status = 500
        spans, st = self.ask(text_with_name(at=6))
        self.assertEqual((spans, st.state, st.cached), ([], "unavailable", 0))

    def test_another_detector_does_not_read_the_answers_of_the_first(self):
        text = text_with_name()
        self.ask(text)
        other = rm.RemoteDetector(self.svc.url, timeout=PATIENT, model="another-model")
        self.ask(text, det=other)
        self.assertEqual(len(self.svc.received), 2)
        self.assertEqual(self.sent()[1], text)

    def test_a_line_with_a_finding_of_the_rules_is_never_cached_and_goes_as_filler(self):
        text = text_with_name()
        at = text.index(PLAIN[0])
        self.ask(text, [(at + 5, at + 7)])
        self.ask(text, [(at + 5, at + 7)])
        self.assertEqual(len(self.svc.received), 2)
        self.assertIn(rm.FILLER * 2, self.sent()[1])
        self.assertNotIn("line 05", self.sent()[1])          # only that line went
        self.assertNotIn(PLAIN[0][5:7] + PLAIN[0][7:], self.sent()[1])

    def test_a_finding_over_a_line_break_goes_as_filler_whole(self):
        # Gate A of #192: the line break inside a finding went out between two halves of filler
        self.ask("\n".join(PLAIN))
        text = text_with_name(at=6)
        a = text.index(PLAIN[8]) - 4
        self.ask(text, [(a, a + 8)])
        self.assertIn(rm.FILLER * 8, self.sent()[1])

    def test_two_lines_that_read_alike_to_the_service_but_differ_in_their_findings_share_no_entry(self):
        # Gate A of #192: 'xA' and '!A' with the first character a finding both read '_A' to the service
        rows = list(PLAIN)
        rows[5] = "x" + rows[5][1:]
        t1 = "\n".join(rows)
        at = t1.index(rows[5])
        self.ask(t1, [(at, at + 1)])
        rows[5] = "!" + rows[5][1:]
        self.ask("\n".join(rows), [(at, at + 1)])
        self.assertIn(rm.FILLER + rows[5][1:], self.sent()[1], "the second line was answered from the cache")

    def test_a_line_with_a_backslash_is_never_cached(self):
        rows = list(PLAIN)
        rows[5] = rows[5] + " \\u0041"
        text = "\n".join(rows)
        self.ask(text)
        self.ask(text)
        self.assertIn("line 05", self.sent()[1])

    def test_a_blank_line_between_new_lines_still_goes(self):
        # Gate A of #192: a name over a blank line lost the blank line in the reduced text
        self.ask("\n".join(PLAIN))
        text = "\n".join(PLAIN) + "\nsigned by the two owners of the release\n\nand their deputy for the week"
        self.ask(text)
        self.assertIn("release\n\nand their", self.sent()[1])

    def test_a_short_text_goes_as_before(self):
        self.ask("short text")
        self.ask("short text")
        self.assertEqual(len(self.svc.received), 2)

    def test_the_cache_file_holds_no_text_and_only_its_owner_reads_it(self):
        text = text_with_name()
        self.ask(text)
        raw = Path(self.cache.path).read_bytes()
        self.assertTrue(raw)                                # the premise: something was written
        self.assertNotIn(NAME.encode(), raw)
        self.assertNotIn(b"build ran the unit tests", raw)
        if os.name == "posix":
            self.assertEqual(os.stat(self.cache.path).st_mode & 0o777, 0o600)

    def test_an_old_entry_is_not_read(self):
        text = text_with_name()
        self.ask(text)
        db = sqlite3.connect(self.cache.path)
        db.execute("UPDATE lines SET t = ?", (int(time.time() - 2 * 86400),))
        db.commit()
        db.close()
        self.ask(text)
        self.assertEqual(len(self.svc.received), 2)
        self.assertEqual(self.sent()[1], text)

    def test_a_broken_entry_makes_the_whole_lookup_no_lookup(self):
        # Gate A of #192: an entry of JSON null raised outside the store's guard and dropped the names of the result
        text = text_with_name()
        self.ask(text)
        db = sqlite3.connect(self.cache.path)
        db.execute("UPDATE lines SET spans = 'null'")
        db.commit()
        db.close()
        spans, st = self.ask(text)
        self.assertEqual((st.state, self.sent()[1]), ("ok", text))
        self.assertEqual(self.names_in(text, spans), [NAME])

    def test_the_expiry_delete_reads_the_old_entries_by_time_not_the_whole_table(self):
        self.assertTrue(self.cache.ready())
        self.cache.put({b"k" * 16: [[0, 4, "PER", 0.9]]})
        plan = " ".join(str(r) for r in self.cache._db.execute(
            "EXPLAIN QUERY PLAN DELETE FROM lines WHERE t < ?", (0,)))
        self.assertIn("lines_t", plan)
        self.assertEqual(self.cache.get([b"k" * 16]), {b"k" * 16: [[0, 4, "PER", 0.9]]})

    def test_an_old_cache_file_opens_without_building_the_index(self):
        path = os.path.join(self.dir, "old.db")
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB)")
        db.execute("CREATE TABLE lines (h BLOB PRIMARY KEY, spans TEXT, t INTEGER)")
        db.execute("INSERT INTO meta VALUES ('key', ?)", (b"q" * 32,))
        db.execute("INSERT INTO lines VALUES (?, '[]', ?)", (b"k" * 16, int(time.time())))
        db.close()
        old = lc.SqliteLineCache(path)
        self.addCleanup(old.close)
        self.assertEqual(old.get([b"k" * 16]), {b"k" * 16: []})
        names = [r[0] for r in old._db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")]
        self.assertNotIn("lines_t", names)

    def test_a_new_cache_file_gets_its_tables_index_and_key_in_one_transaction(self):
        real = sqlite3.connect
        seen: list = []

        def traced(*a, **kw):
            db = real(*a, **kw)
            db.set_trace_callback(seen.append)
            return db
        with mock.patch.object(sqlite3, "connect", traced):
            fresh = lc.SqliteLineCache(os.path.join(self.dir, "fresh.db"))
            self.addCleanup(fresh.close)
            self.assertTrue(fresh.ready())
        writes = [i for i, q in enumerate(seen) if q.lstrip().upper().startswith(("CREATE", "INSERT"))]
        self.assertEqual(len(writes), 4, seen)
        begin = next(i for i, q in enumerate(seen) if q.strip().upper() == "BEGIN IMMEDIATE")
        commit = next(i for i, q in enumerate(seen) if q.strip().upper() == "COMMIT")
        self.assertTrue(begin < min(writes) and max(writes) < commit, seen)
        seen.clear()
        with mock.patch.object(sqlite3, "connect", traced):
            again = lc.SqliteLineCache(os.path.join(self.dir, "fresh.db"))
            self.addCleanup(again.close)
            self.assertTrue(again.ready())
        self.assertFalse([q for q in seen if q.lstrip().upper().startswith(("CREATE", "INSERT", "BEGIN"))], seen)

    def test_an_old_empty_cache_file_gets_the_index(self):
        path = os.path.join(self.dir, "half.db")
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("CREATE TABLE lines (h BLOB PRIMARY KEY, spans TEXT, t INTEGER)")   # a process stopped here
        db.close()
        half = lc.SqliteLineCache(path)
        self.addCleanup(half.close)
        self.assertTrue(half.ready())
        names = [r[0] for r in half._db.execute("SELECT name FROM sqlite_master WHERE type = 'index'")]
        self.assertIn("lines_t", names)

    def test_a_store_that_cannot_open_is_no_store(self):
        broken = lc.SqliteLineCache(self.dir)               # a directory, not a file
        text = text_with_name()
        _spans, st = self.det.ask(text, [], cache=broken)
        spans2, _st = self.det.ask(text, [], cache=broken)
        self.assertEqual((st.state, len(self.svc.received)), ("ok", 2))
        self.assertEqual(self.names_in(text, spans2), [NAME])

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "links")
    def test_a_link_at_the_file_or_the_folder_is_no_store(self):
        target = os.path.join(self.dir, "elsewhere.db")
        Path(target).write_bytes(b"")
        link = os.path.join(self.dir, "linked.db")
        os.symlink(target, link)
        self.assertFalse(lc.SqliteLineCache(link).ready())
        real = tempfile.mkdtemp()
        folder = os.path.join(self.dir, "folder")
        os.symlink(real, folder)
        self.assertFalse(lc.SqliteLineCache(os.path.join(folder, "c.db")).ready())
        self.assertEqual(os.listdir(real), [])

    def test_a_partial_answer_caches_only_the_lines_before_the_cut(self):
        text = text_with_name()
        lines = lc._lines(text)
        ok = lc._cacheable(text, lines, [])
        keys = lc._keys(self.cache, lc.source_of(self.det), text, lines, ok)
        lc._store(self.cache, lines, keys, ok, [True] * len(lines), [], lines[3][1])
        got = self.cache.get([k for k in keys if k])
        self.assertEqual(set(got), set(keys[:4]))

    def test_a_cut_inside_a_run_keeps_the_names_before_it(self):
        # Gate A of #192: the cut was rounded down to the start of its line, which dropped names before it
        stub = Stub(lambda t: [(t.index(NAME), t.index(NAME) + len(NAME))] if NAME in t else [])
        lc.ask(stub, "\n".join(PLAIN), [], None, None, self.cache)
        rows = list(PLAIN)
        rows[5] = NAME + " wrote this line, and the service stops in the middle of it"
        text = "\n".join(rows)
        stub.cut = len(NAME) + 10
        spans, st = lc.ask(stub, text, [], None, None, self.cache)
        self.assertEqual(st.state, "partial")
        self.assertEqual(st.checked_to, text.index(rows[5]) + stub.cut)
        self.assertEqual(self.names_in(text, spans), [NAME])

    def test_a_text_too_long_for_a_service_without_pieces_stays_too_long(self):
        # Gate A of #192: the reduced text was short enough and went, where the whole text would not
        det = rm.RemoteDetector(self.svc.url, timeout=PATIENT, max_chars=500, pieces=False)
        self.assertEqual(lc.source_of(det), lc.source_of(self.det))   # premise: the same cache entries
        self.ask("\n".join(PLAIN))                                    # warmed by a source that takes it
        _spans, st = self.ask("\n".join(PLAIN) + "\na new last line", det=det)
        self.assertEqual(st.state, "too_long")
        self.assertEqual(len(self.svc.received), 1)

    def test_a_name_over_the_seam_of_two_runs_keeps_a_part_in_each_run_and_its_runs_are_not_cached(self):
        def over_seam(t):
            at = t.find(lc.SEAM)
            return [(at - 3, at + 4)] if at > 0 else []
        stub = Stub(over_seam)
        lc.ask(stub, "\n".join(PLAIN), [], None, None, self.cache)
        rows = list(PLAIN)
        rows[2], rows[9] = "a change near the top of the text", "a change near the end of the text"
        spans, st = lc.ask(stub, "\n".join(rows), [], None, None, self.cache)
        self.assertIn(lc.SEAM, stub.sent[-1], "premise: two runs went")
        # Gate B of #192: the span was dropped whole, so a name at the end of one run and one at the start of the
        # next, which the service found without the cache, were lost
        text = "\n".join(rows)
        self.assertEqual(st.state, "ok")
        self.assertEqual([text[s:e] for s, e, _t, _c in spans], [rows[2][-3:], rows[9][:2]])
        lc.ask(stub, "\n".join(rows), [], None, None, self.cache)
        self.assertEqual(stub.sent[-1], stub.sent[-2], "a crossed run was stored")

    def test_after_a_cut_no_cached_name_is_kept_and_the_status_names_the_cut(self):
        stub = Stub(lambda t: [(t.index(NAME), t.index(NAME) + len(NAME))] if NAME in t else [])
        rows = list(PLAIN)
        rows[9] = NAME + " wrote the report on the second day of the run"
        text = "\n".join(rows)
        lc.ask(stub, text, [], None, None, self.cache)
        rows[2] = "a change near the top, and the service stops after it"
        text = "\n".join(rows)
        stub.cut = len(rows[2]) - 5                           # the answer stops inside the only line that went
        spans, st = lc.ask(stub, text, [], None, None, self.cache)
        self.assertEqual(st.state, "partial")
        self.assertEqual(st.checked_to, text.index(rows[2]) + stub.cut)
        self.assertEqual(spans, [], "a cached name after the cut was kept")

    def test_a_name_that_starts_before_a_cut_and_ends_after_it_is_kept(self):
        # Gate A round 3 of #192: the detector keeps a name its checked piece owns; the cache dropped it
        rows = list(PLAIN)
        rows[5] = NAME + " wrote this line, and the service stops in the middle of the name"
        text = "\n".join(rows)

        class Overlap(Stub):
            def ask(self, t, occupied, deadline=None, kind=None):
                self.sent.append(t)
                at = t.index(NAME)
                return [(at, at + len(NAME), "PER", 0.9)], self.status("partial", "timeout", checked_to=at + 2,
                                                                       total=len(t))
        stub = Overlap(lambda t: [])
        lc.ask(Stub(lambda t: []), "\n".join(PLAIN), [], None, None, self.cache)
        spans, st = lc.ask(stub, text, [], None, None, self.cache)
        self.assertEqual(stub.sent[-1], rows[5])                # premise: only the new line went
        self.assertEqual(st.state, "partial")
        self.assertEqual(self.names_in(text, spans), [NAME])

    def test_a_lookup_that_uses_up_the_time_asks_for_the_whole_text(self):
        # Gate A round 3 of #192: a slow store returned a late answer from the cache
        stub = Stub(lambda t: [])
        text = "\n".join(PLAIN)
        lc.ask(stub, text, [], None, None, self.cache)
        slow = self.cache.get

        def late(keys):
            time.sleep(0.2)
            return slow(keys)
        self.cache.get = late
        lc.ask(stub, text, [], time.monotonic() + 0.1, None, self.cache)
        self.assertEqual(stub.sent, [text, text])

    def test_a_line_seen_twice_whose_one_occurrence_a_name_crosses_is_not_cached(self):
        # Gate A round 3 of #192: the crossed occurrence was skipped and the other one stored an empty answer
        line = "a line that occurs twice in the same result"
        rows = PLAIN[:4] + ["Reviewed by", line] + PLAIN[4:] + [line]
        text = "\n".join(rows)

        def crossing(t):
            at = t.find("Reviewed by\n")
            return [(at + 9, at + 16)] if at >= 0 else []
        lc.ask(Stub(crossing), text, [], None, None, self.cache)
        lines = lc._lines(text)
        keys = lc._keys(self.cache, lc.source_of(Stub(crossing)), text, lines, lc._cacheable(text, lines, []))
        self.assertIn(keys[0], self.cache.get([keys[0]]))      # premise: the other lines were stored
        self.assertNotIn(keys[5], self.cache.get([keys[5]]))

    def test_a_line_that_occurs_again_after_the_cut_is_not_cached(self):
        # Gate B of #192: the occurrence after the cut is not settled; the key was stored from the first one
        line = "a line that occurs before the cut and after it"
        rows = PLAIN[:3] + [line] + PLAIN[3:] + [line]
        text = "\n".join(rows)
        stub = Stub(lambda t: [])
        stub.cut = text.index(PLAIN[6])
        lc.ask(stub, text, [], None, None, self.cache)
        lines = lc._lines(text)
        keys = lc._keys(self.cache, lc.source_of(stub), text, lines, lc._cacheable(text, lines, []))
        self.assertIn(keys[0], self.cache.get([keys[0]]))      # premise: a line before the cut was stored
        self.assertNotIn(keys[3], self.cache.get([keys[3]]))

    def test_new_blank_lines_alone_send_nothing(self):
        # Gate A round 3 of #192: an empty request made a service that refuses one report the whole text unavailable
        stub = Stub(lambda t: [])
        text = "\n".join(PLAIN)
        lc.ask(stub, text, [], None, None, self.cache)
        _spans, st = lc.ask(stub, text + "\n", [], None, None, self.cache)
        self.assertEqual((st.state, len(stub.sent)), ("ok", 1))

    def test_the_memory_store_keeps_its_size(self):
        mem = lc.MemoryLineCache(size=2)
        mem.put({b"a": [], b"b": [], b"c": []})
        self.assertEqual(set(mem.get([b"a", b"b", b"c"])), {b"b", b"c"})


class SessionCacheTests(unittest.TestCase):
    """The plugin's file per session (maisecrets/remote_layer.py)."""

    def test_a_session_gets_a_file_named_by_a_hash_and_its_end_removes_it(self):
        from maisecrets import remote_layer
        cfg = {"remote_detector": {"url": "http://127.0.0.1:9/"}}
        cache = remote_layer.session_cache(cfg, "session-one")
        self.assertIsNotNone(cache)
        self.assertTrue(cache.ready())
        path = remote_layer.cache_path("session-one")
        self.assertTrue(path.exists())
        self.assertNotIn("session-one", path.name)
        cache.close()
        remote_layer.drop_cache("session-one")
        self.assertFalse(path.exists())

    def test_the_setting_and_a_missing_session_turn_it_off(self):
        from maisecrets import remote_layer
        self.assertIsNone(remote_layer.session_cache({"remote_detector": {"url": "x", "line_cache": False}}, "s"))
        self.assertIsNone(remote_layer.session_cache({"remote_detector": {"url": "x"}}, None))

    def test_the_session_end_drops_the_cache_even_when_its_other_step_fails(self):
        from unittest import mock
        from maisecrets import released_values, remote_layer, session_end
        cache = remote_layer.session_cache({"remote_detector": {"url": "http://127.0.0.1:9/"}}, "session-end")
        cache.ready()
        cache.close()
        path = remote_layer.cache_path("session-end")
        self.assertTrue(path.exists())
        with mock.patch.object(released_values, "end_session", side_effect=RuntimeError("store")):
            self.assertFalse(session_end.run({"session_id": "session-end"}))
        self.assertFalse(path.exists())

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "links")
    def test_pruning_follows_no_linked_folder(self):
        import shutil
        from maisecrets import remote_layer
        from maisecrets.home import HOME
        real = tempfile.mkdtemp()
        victim = Path(real, "0" * 32 + ".db")
        victim.write_bytes(b"x")
        past = time.time() - 2 * 86400
        os.utime(victim, (past, past))
        folder = Path(HOME, remote_layer.CACHE_DIR)
        shutil.rmtree(folder, ignore_errors=True)
        os.symlink(real, folder)
        self.addCleanup(lambda: os.path.islink(folder) and os.unlink(folder))
        self.assertEqual(remote_layer.prune_caches(), 0)
        self.assertTrue(victim.exists())

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "links")
    def test_the_session_end_removes_the_journal_too(self):
        # Gate B of #192: no test held the journal file
        from maisecrets import remote_layer
        path = remote_layer.cache_path("session-journal")
        path.parent.mkdir(parents=True, exist_ok=True)
        journal = path.with_name(path.name + "-journal")
        path.write_bytes(b"x")
        journal.write_bytes(b"x")
        self.assertTrue(remote_layer.drop_cache("session-journal"))
        self.assertFalse(journal.exists() or path.exists())

    def test_wipe_empties_the_cache_folder_and_follows_no_link(self):
        # Gate B of #192: no test held the cache folder of wipe
        import shutil
        from maisecrets import remote_layer, vault
        from maisecrets.home import HOME
        cfg = {"backend": "jsonfile", "allow_plaintext_store": True}
        path = remote_layer.cache_path("session-wipe")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
        vault.wipe_everything(cfg)
        self.assertFalse(path.exists())
        if hasattr(os, "symlink") and os.name == "posix":
            real = tempfile.mkdtemp()
            victim = Path(real, path.name)
            victim.write_bytes(b"x")
            folder = Path(HOME, remote_layer.CACHE_DIR)
            shutil.rmtree(folder, ignore_errors=True)
            os.symlink(real, folder)
            self.addCleanup(lambda: os.path.islink(folder) and os.unlink(folder))
            vault.wipe_everything(cfg)
            self.assertTrue(victim.exists())

    def test_the_session_end_follows_no_linked_folder(self):
        # Gate A of #192: drop_cache removed the session's file inside the folder a link pointed at
        import shutil
        from maisecrets import remote_layer
        from maisecrets.home import HOME
        real = tempfile.mkdtemp()
        path = remote_layer.cache_path("session-link")
        victim = Path(real, path.name)
        victim.write_bytes(b"x")
        folder = Path(HOME, remote_layer.CACHE_DIR)
        shutil.rmtree(folder, ignore_errors=True)
        os.symlink(real, folder)
        self.addCleanup(lambda: os.path.islink(folder) and os.unlink(folder))
        remote_layer.drop_cache("session-link")
        self.assertTrue(victim.exists())

    def test_a_cache_file_that_cannot_go_makes_the_session_end_report_a_failure(self):
        # Gate A of #192: the session end reported success while the file stayed
        from unittest import mock
        from maisecrets import released_values, remote_layer, session_end
        cache = remote_layer.session_cache({"remote_detector": {"url": "http://127.0.0.1:9/"}}, "session-stays")
        cache.ready()
        cache.close()
        self.addCleanup(remote_layer.drop_cache, "session-stays")
        with mock.patch.object(Path, "unlink", side_effect=PermissionError("held")), \
                mock.patch.object(released_values, "end_session"):
            self.assertFalse(session_end.run({"session_id": "session-stays"}))
        self.assertTrue(remote_layer.cache_path("session-stays").exists())

    def test_a_file_older_than_a_day_goes_when_a_new_session_starts(self):
        from maisecrets import remote_layer
        cfg = {"remote_detector": {"url": "http://127.0.0.1:9/"}}
        old = remote_layer.session_cache(cfg, "session-old")
        old.ready()
        old.close()
        path = remote_layer.cache_path("session-old")
        past = time.time() - 2 * 86400
        os.utime(path, (past, past))
        remote_layer._PRUNED = False                          # a new process: it prunes once
        new = remote_layer.session_cache(cfg, "session-new")
        self.assertFalse(path.exists())
        new.close()
        remote_layer.drop_cache("session-new")


if __name__ == "__main__":
    unittest.main()
