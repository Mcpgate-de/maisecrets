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

    def test_a_new_line_goes_with_its_neighbours_and_a_cached_name_lands_at_its_new_place(self):
        self.ask(text_with_name())
        moved = "a new first line that the service has not seen yet\n" + text_with_name()
        spans, st = self.ask(moved)
        self.assertEqual(st.state, "ok")
        self.assertEqual(self.sent()[1], "\n".join(["a new first line that the service has not seen yet"] + PLAIN[:2]))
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

    def test_a_line_whose_neighbour_changed_is_asked_again(self):
        # Gate A of #192: an answer may depend on the line before (a heading); the window is part of the key
        rows = list(PLAIN)
        rows[4] = f"{NAME} filed the report on the second day of the run"
        self.ask("\n".join(rows))
        rows[3] = "Reviewers of the release, in the order they signed"
        self.ask("\n".join(rows))
        self.assertIn(NAME, self.sent()[1])

    def test_a_short_line_between_known_lines_goes_with_both_of_them(self):
        rows = list(PLAIN)
        rows.insert(4, "Ray Ito")
        self.ask("\n".join(rows))
        rows[4] = NAME
        spans, _st = self.ask("\n".join(rows))
        # the short line and both neighbours are new windows; each goes with its own neighbours
        self.assertEqual(self.sent()[1], "\n".join([PLAIN[2], PLAIN[3], NAME, PLAIN[4], PLAIN[5]]))
        self.assertEqual(self.names_in("\n".join(rows), spans), [NAME])

    def test_a_failed_answer_stores_nothing(self):
        bad = Service(status=500)
        self.addCleanup(bad.close)
        det = rm.RemoteDetector(bad.url, timeout=PATIENT)
        text = text_with_name()
        _spans, st = self.ask(text, det=det)
        self.assertEqual(st.state, "unavailable")
        self.ask(text)
        self.assertEqual(self.sent()[0], text, "the failed answer left an entry")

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
        self.assertNotIn("line 05", self.sent()[1])          # only that line and its neighbour went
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
        lc._store(self.cache, lines, keys, ok, [True] * len(lines), None, [], lines[3][1])
        got = self.cache.get([k for k in keys if k])
        self.assertEqual(set(got), set(keys[:4]))

    def test_a_cached_line_that_goes_along_as_a_neighbour_keeps_the_answer_of_its_whole_window(self):
        # probe of #192: the service finds the name only under its heading; the line went along without the heading
        stub = Stub(lambda t: [(t.index(NAME), t.index(NAME) + len(NAME))] if "Reviewers:\n" + NAME in t else [])
        rows = list(PLAIN)
        rows[3], rows[4] = "Reviewers:", NAME + " signed the release on the second day"
        first, _ = lc.ask(stub, "\n".join(rows), [], None, None, self.cache)
        self.assertEqual(len(first), 1)                      # premise: found in its window
        rows[6] = "a changed line two below the name, so the name line goes along"
        second, _ = lc.ask(stub, "\n".join(rows), [], None, None, self.cache)
        self.assertTrue(stub.sent[-1].startswith(rows[4]), "premise: the name line went without its heading")
        self.assertEqual(self.names_in("\n".join(rows), second), [NAME])
        rows[10] = "a change far away: the name line comes from the cache again"
        third, _ = lc.ask(stub, "\n".join(rows), [], None, None, self.cache)
        self.assertEqual(self.names_in("\n".join(rows), third), [NAME], "the narrower answer replaced the entry")

    def test_a_name_over_the_seam_of_two_runs_is_no_name_and_its_runs_are_not_cached(self):
        def over_seam(t):
            at = t.find(lc.SEAM)
            return [(at - 3, at + 4)] if at > 0 else []
        stub = Stub(over_seam)
        lc.ask(stub, "\n".join(PLAIN), [], None, None, self.cache)
        rows = list(PLAIN)
        rows[2], rows[9] = "a change near the top of the text", "a change near the end of the text"
        spans, st = lc.ask(stub, "\n".join(rows), [], None, None, self.cache)
        self.assertIn(lc.SEAM, stub.sent[-1], "premise: two runs went")
        self.assertEqual((spans, st.state), ([], "ok"))

    def test_after_a_cut_no_cached_name_is_kept_and_the_status_names_the_cut(self):
        stub = Stub(lambda t: [(t.index(NAME), t.index(NAME) + len(NAME))] if NAME in t else [])
        rows = list(PLAIN)
        rows[9] = NAME + " wrote the report on the second day of the run"
        text = "\n".join(rows)
        lc.ask(stub, text, [], None, None, self.cache)
        rows[2] = "a change near the top, and the service stops after it"
        text = "\n".join(rows)
        stub.cut = len(rows[1]) + 1 + len(rows[2])            # the answer covers only the first lines it got
        spans, st = lc.ask(stub, text, [], None, None, self.cache)
        self.assertEqual(st.state, "partial")
        self.assertLessEqual(st.checked_to, text.index(rows[3]) + 1)
        self.assertEqual(spans, [], "a cached name after the cut was kept")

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
        from maisecrets import remote_layer, session_end, vault_refs
        cache = remote_layer.session_cache({"remote_detector": {"url": "http://127.0.0.1:9/"}}, "session-end")
        cache.ready()
        cache.close()
        path = remote_layer.cache_path("session-end")
        self.assertTrue(path.exists())
        with mock.patch.object(vault_refs, "end_session", side_effect=RuntimeError("store")):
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

    def test_a_file_older_than_a_day_goes_when_a_new_session_starts(self):
        from maisecrets import remote_layer
        cfg = {"remote_detector": {"url": "http://127.0.0.1:9/"}}
        old = remote_layer.session_cache(cfg, "session-old")
        old.ready()
        old.close()
        path = remote_layer.cache_path("session-old")
        past = time.time() - 2 * 86400
        os.utime(path, (past, past))
        new = remote_layer.session_cache(cfg, "session-new")
        self.assertFalse(path.exists())
        new.close()
        remote_layer.drop_cache("session-new")


if __name__ == "__main__":
    unittest.main()
