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

    def test_a_text_asked_again_is_answered_from_the_cache_and_not_sent(self):
        text = text_with_name()
        first, st1 = self.det.ask(text, [], cache=self.cache)
        second, st2 = self.det.ask(text, [], cache=self.cache)
        self.assertEqual((st1.state, st2.state), ("ok", "ok"))
        self.assertEqual(len(self.svc.received), 1)           # the premise: the first call went to the service
        self.assertEqual(self.names_in(text, first), [NAME])
        self.assertEqual(second, first)
        self.assertEqual(st2.cached, len(text) - text.count("\n"))

    def test_only_the_new_lines_go_and_a_cached_name_lands_where_its_line_now_stands(self):
        self.det.ask(text_with_name(at=5), [], cache=self.cache)
        rows = ["a new first line that the service has not read yet"] + PLAIN
        moved = text_with_name(at=9, lines=rows)
        spans, st = self.det.ask(moved, [], cache=self.cache)
        self.assertEqual(st.state, "ok")
        self.assertEqual(self.sent()[1], "a new first line that the service has not read yet")
        self.assertEqual(self.names_in(moved, spans), [NAME])

    def test_a_name_in_a_new_line_is_found_and_cached_names_stay(self):
        self.det.ask("\n".join(PLAIN), [], cache=self.cache)
        text = text_with_name(at=3)
        spans, st = self.det.ask(text, [], cache=self.cache)
        self.assertEqual(st.state, "ok")
        self.assertNotIn("line 00", self.sent()[1])           # the known lines stayed home
        self.assertEqual(self.names_in(text, spans), [NAME])

    def test_a_failed_answer_stores_nothing(self):
        bad = Service(status=500)
        self.addCleanup(bad.close)
        det = rm.RemoteDetector(bad.url, timeout=PATIENT)
        text = text_with_name()
        _spans, st = det.ask(text, [], cache=self.cache)
        self.assertEqual(st.state, "unavailable")
        self.assertEqual(self.cache.get([k for k in lc._keys(self.cache, lc.source_of(det), text, lc._lines(text),
                                                              [], True, rm.FILLER) if k]), {})

    def test_another_detector_does_not_read_the_answers_of_the_first(self):
        text = text_with_name()
        self.det.ask(text, [], cache=self.cache)
        other = rm.RemoteDetector(self.svc.url, timeout=PATIENT, model="another-model")
        other.ask(text, [], cache=self.cache)
        self.assertEqual(len(self.svc.received), 2)
        self.assertEqual(self.sent()[1], text)

    def test_the_finding_of_a_rule_is_part_of_the_key(self):
        text = text_with_name()
        line = PLAIN[0]
        at = text.index(line)
        self.det.ask(text, [], cache=self.cache)
        # the same text with a finding of the rules in the first line: that line reads differently to the service
        self.det.ask(text, [(at + 5, at + 7)], cache=self.cache)
        self.assertEqual(len(self.svc.received), 2)
        self.assertIn(rm.FILLER * 2, self.sent()[1])
        self.assertEqual(self.sent()[1].count("\n"), 0)         # only that line went

    def test_a_line_that_a_finding_crosses_is_never_cached(self):
        text = text_with_name()
        a = text.index(PLAIN[1]) - 3                       # from the end of line 0 into line 1
        keys = lc._keys(self.cache, "s", text, lc._lines(text), [(a, a + 6)], True, rm.FILLER)
        self.assertIsNone(keys[0])
        self.assertIsNone(keys[1])
        self.assertIsNotNone(keys[2])

    def test_a_short_text_goes_as_before(self):
        self.det.ask("short text", [], cache=self.cache)
        self.det.ask("short text", [], cache=self.cache)
        self.assertEqual(len(self.svc.received), 2)

    def test_a_short_line_is_keyed_with_its_neighbours_and_a_blank_line_is_never_sent(self):
        def keys_of(t):
            return lc._keys(self.cache, "s", t, lc._lines(t), [], True, rm.FILLER)
        a = keys_of(PLAIN[0] + "\nRay Ito\n" + PLAIN[1])
        b = keys_of(PLAIN[0] + "\nRay Ito\n" + PLAIN[2])
        self.assertNotEqual(a[1], b[1], "a short line in another context must be asked again")
        self.assertEqual(a[0], b[0])
        self.assertEqual(keys_of(PLAIN[0] + "\n   \n" + PLAIN[1])[1], lc.BLANK)
        text = text_with_name().replace("\n", "\n\n")
        self.det.ask(text, [], cache=self.cache)
        changed = text.replace(PLAIN[0], "a new line the service has not read")
        self.det.ask(changed, [], cache=self.cache)
        self.assertEqual(self.sent()[1], "a new line the service has not read")

    def test_the_cache_file_holds_no_text_and_only_its_owner_reads_it(self):
        text = text_with_name()
        self.det.ask(text, [], cache=self.cache)
        raw = Path(self.cache.path).read_bytes()
        self.assertTrue(raw)                                # the premise: something was written
        self.assertNotIn(NAME.encode(), raw)
        self.assertNotIn(b"build ran the unit tests", raw)
        if os.name == "posix":
            self.assertEqual(os.stat(self.cache.path).st_mode & 0o777, 0o600)

    def test_an_old_entry_is_not_read(self):
        text = text_with_name()
        self.det.ask(text, [], cache=self.cache)
        db = sqlite3.connect(self.cache.path)
        db.execute("UPDATE lines SET t = ?", (int(time.time() - 2 * 86400),))
        db.commit()
        db.close()
        self.det.ask(text, [], cache=self.cache)
        self.assertEqual(len(self.svc.received), 2)
        self.assertEqual(self.sent()[1], text)

    def test_a_store_that_cannot_open_is_no_store(self):
        broken = lc.SqliteLineCache(self.dir)               # a directory, not a file
        text = text_with_name()
        spans, st = self.det.ask(text, [], cache=broken)
        spans2, _st = self.det.ask(text, [], cache=broken)
        self.assertEqual((st.state, len(self.svc.received)), ("ok", 2))
        self.assertEqual(self.names_in(text, spans2), [NAME])

    def test_a_partial_answer_caches_only_the_lines_before_the_cut(self):
        text = text_with_name()
        lines = lc._lines(text)
        keys = lc._keys(self.cache, lc.source_of(self.det), text, lines, [], True, rm.FILLER)
        lc._store(self.cache, text, lines, keys, [], lines[3][1])
        got = self.cache.get([k for k in keys if k])
        self.assertEqual(set(got), {k for k in keys[:4] if k})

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
