"""A cache of the name service's answers per line (#192).

Agents read the same lines again and again: the same file, the same search, the same diff. `ask(detector, text, ...)`
answers each line that the service answered fully before from the cache, and sends only the other lines, in their
order, joined with a line break. A cache entry holds the positions, types and scores of the names in one line, never
its text; its key is an HMAC of the line as the service would read it (the filler of the rules' findings included)
and of the detector's settings.

A line under MIN_LINE characters is keyed together with its two neighbours (alone it has no context); a line of white
space only is never sent alone. Never cached: a line that a finding of the rules crosses, a short line next to one,
a line of a part the service did not answer fully, a line that a name of the answer crosses. A store that fails
(locked, broken, a full disk) is no store: the text goes to the service as without a cache. The rules, the allow list
and the terms are not cached: they run on every call.

Two stores: MemoryLineCache (a long-running process, such as a gateway) and SqliteLineCache (a file, for hooks that
start a process per call; 0600, its own random HMAC key, entries older than `ttl` are not read)."""
from __future__ import annotations

import bisect
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import OrderedDict

MIN_LINE = 20          # a shorter line is always sent: cheap, and without its neighbours the answer is unsure
BLANK = b"blank"       # the key of a line of white space only: answered without a lookup, never stored
MIN_TEXT = 400         # a shorter text goes whole: the saving is too small for the lookups
_GET_CHUNK = 400       # keys per SQL query (SQLite allows 999 parameters in old builds)


class LineCache:
    """The store interface. `key` is the HMAC key (bytes); get() and put() never raise."""

    key: bytes = b""

    def get(self, keys: list) -> dict:       # pragma: no cover - interface
        return {}

    def put(self, entries: dict) -> None:    # pragma: no cover - interface
        return None


class MemoryLineCache(LineCache):
    """In memory, at most `size` lines, the oldest go first. For a process that lives across calls."""

    def __init__(self, size: int = 200_000, key: bytes | None = None):
        self.key = key or secrets.token_bytes(32)
        self.size = int(size)
        self._d: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def get(self, keys: list) -> dict:
        out = {}
        with self._lock:
            for k in keys:
                v = self._d.get(k)
                if v is not None:
                    self._d.move_to_end(k)
                    out[k] = v
        return out

    def put(self, entries: dict) -> None:
        with self._lock:
            for k, v in entries.items():
                self._d[k] = v
                self._d.move_to_end(k)
            while len(self._d) > self.size:
                self._d.popitem(last=False)


class SqliteLineCache(LineCache):
    """One SQLite file (0600). The HMAC key lives in the file: the cache can only confirm a line to someone who can
    read the file already. Entries older than `ttl` seconds are not read and are deleted at the next write."""

    def __init__(self, path, ttl: float = 86400.0, timeout: float = 0.2):
        self.path, self.ttl, self.timeout = str(path), float(ttl), float(timeout)
        self._db = None
        self._failed = False
        self.key = b""

    def _open(self):
        if self._db is not None or self._failed:
            return self._db
        try:
            import sqlite3
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            # the file exists with 0600 before SQLite opens it (SQLite gives its journal the same mode)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
            db = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None, check_same_thread=False)
            db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS lines (h BLOB PRIMARY KEY, spans TEXT, t INTEGER)")
            db.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('key', ?)", (secrets.token_bytes(32),))
            row = db.execute("SELECT v FROM meta WHERE k = 'key'").fetchone()
            if not row or not isinstance(row[0], (bytes, bytearray)) or len(row[0]) < 16:
                raise ValueError("no key")
            self.key = bytes(row[0])
            self._db = db
        except Exception:  # noqa: BLE001 - a store that cannot open is no store
            self._failed = True
            self._db = None
        return self._db

    def ready(self) -> bool:
        return self._open() is not None

    def get(self, keys: list) -> dict:
        db = self._open()
        if db is None or not keys:
            return {}
        out: dict = {}
        oldest = int(time.time() - self.ttl)
        try:
            for i in range(0, len(keys), _GET_CHUNK):
                part = keys[i:i + _GET_CHUNK]
                q = "SELECT h, spans FROM lines WHERE t >= ? AND h IN (%s)" % ",".join("?" * len(part))
                for h, spans in db.execute(q, (oldest, *part)):
                    out[bytes(h)] = json.loads(spans)
        except Exception:  # noqa: BLE001 - a locked or broken store answers nothing
            return {}
        return out

    def put(self, entries: dict) -> None:
        db = self._open()
        if db is None or not entries:
            return
        now = int(time.time())
        try:
            db.execute("BEGIN IMMEDIATE")
            db.executemany("INSERT OR REPLACE INTO lines (h, spans, t) VALUES (?, ?, ?)",
                           [(k, json.dumps(v), now) for k, v in entries.items()])
            db.execute("DELETE FROM lines WHERE t < ?", (int(now - self.ttl),))
            db.execute("COMMIT")
        except Exception:  # noqa: BLE001 - a lost write costs only a later request
            try:
                db.execute("ROLLBACK")
            except Exception:  # noqa: BLE001
                pass

    def close(self) -> None:
        if self._db is not None:
            try:
                self._db.close()
            except Exception:  # noqa: BLE001
                pass
            self._db = None


def _lines(text: str) -> list:
    """(start, end) of each line, without its line break."""
    out, at = [], 0
    while True:
        nl = text.find("\n", at)
        if nl < 0:
            out.append((at, len(text)))
            return out
        out.append((at, nl))
        at = nl + 1


def source_of(detector) -> str:
    """What makes an answer of this detector differ from another one's: its address, format, model, language, classes,
    thresholds and whether it masks the rules' findings."""
    return json.dumps([detector.url, detector.format, detector.model, detector.language,
                       sorted(detector.classes.items()), sorted(detector.min_score.items()), detector.mask,
                       detector.ask_labels])


def _keys(cache: LineCache, source: str, text: str, lines: list, occupied: list, mask: bool, filler: str) -> list:
    """The cache key of each line, or None for a line that is never cached."""
    starts = [a for a, _b in lines]
    inside: dict = {}
    crossed: set = set()
    for s, e in occupied:
        if e <= s:
            continue
        n = bisect.bisect_right(starts, s) - 1
        m = bisect.bisect_right(starts, e - 1) - 1
        if n == m and e <= lines[n][1]:
            inside.setdefault(n, []).append((s, e))
        else:
            crossed.update(range(max(n, 0), m + 1))     # a finding over a line break: its lines are never cached
    salt = source.encode("utf-8") + b"\x00"
    sent = []                                    # each line as the service reads it, None for a crossed one
    for n, (a, b) in enumerate(lines):
        if n in crossed:
            sent.append(None)
            continue
        line = text[a:b]
        if mask and n in inside:
            chars = list(line)
            for s, e in inside[n]:
                chars[s - a:e - a] = filler * (e - s)
            line = "".join(chars)
        sent.append(line)

    def mac(data: str) -> bytes:
        return hmac.new(cache.key, salt + data.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()[:16]
    out = []
    for n, line in enumerate(sent):
        if line is None:
            out.append(None)
        elif not line.strip():
            out.append(BLANK)                    # white space only: no name, never sent alone
        elif len(line) >= MIN_LINE:
            out.append(mac(line))
        else:
            # a short line (a key, a label, a name alone) is answered in its context: its key holds both neighbours
            before = sent[n - 1] if n > 0 else ""
            after = sent[n + 1] if n + 1 < len(sent) else ""
            out.append(None if before is None or after is None else mac("\x01" + before + "\n" + line + "\n" + after))
    return out


def ask(detector, text: str, occupied: list, deadline: float | None, kind: str | None, cache: LineCache) -> tuple:
    """detector.ask() with the lines that the service answered before taken from `cache`. The same (spans, status)
    as detector.ask(); the status's `cached` counts the characters answered from the cache."""
    from .remote import FILLER
    if len(text) < MIN_TEXT or not _ready(cache):
        return detector.ask(text, occupied, deadline, kind)
    lines = _lines(text)
    source = source_of(detector)
    keys = _keys(cache, source, text, lines, occupied, detector.mask, FILLER)
    hits = cache.get([k for k in keys if k is not None and k != BLANK])
    real = bool(hits)
    hits[BLANK] = []
    send = [i for i, k in enumerate(keys) if k is None or k not in hits]
    if not real or len(send) == len(lines):
        spans, status = detector.ask(text, occupied, deadline, kind)
        _store(cache, text, lines, keys, spans, status.checked_to if status.state in ("ok", "partial") else 0)
        return spans, status
    cached_spans = []
    cached_chars = 0
    for i, k in enumerate(keys):
        if k is not None and k in hits:
            a, _b = lines[i]
            if k != BLANK:
                cached_chars += lines[i][1] - a
            for s, e, ty, sc in hits[k]:
                cached_spans.append((a + s, a + e, ty, sc))
    if not send:
        status = detector.status("ok", added=len(cached_spans), ms=0.0, checked_to=len(text), total=len(text))
        return sorted(cached_spans), _with_cached(status, cached_chars)
    # the lines to send, joined with a line break, and where each one stands in both texts
    parts, red_starts, at = [], [], 0
    for i in send:
        a, b = lines[i]
        parts.append(text[a:b])
        red_starts.append(at)
        at += b - a + 1
    reduced = "\n".join(parts)
    red_occ = []
    for i, r in zip(send, red_starts):
        a, b = lines[i]
        for s, e in occupied:
            if a <= s and e <= b:
                red_occ.append((r + s - a, r + e - a))
            elif s < b and e > a:
                # a finding over a line break: the part inside this line goes as filler too
                red_occ.append((r + max(s, a) - a, r + min(e, b) - a))
    spans, st = detector.ask(reduced, red_occ, deadline, kind)
    checked = st.checked_to if st.state in ("ok", "partial") else 0
    new, per_line, broken = [], {}, set()
    for s, e, ty, sc in spans:
        n = bisect.bisect_right(red_starts, s) - 1
        m = bisect.bisect_right(red_starts, max(s, e - 1)) - 1
        if n < 0:
            continue
        if n != m and any(send[x + 1] != send[x] + 1 for x in range(n, m)):
            broken.update(range(n, m + 1))      # a name over lines that do not touch in the text: no name, not kept
            continue
        a = lines[send[n]][0]
        new.append((a + s - red_starts[n], a + e - red_starts[n], ty, sc))
        if n != m:
            broken.update(range(n, m + 1))      # a name over a line break: right in the text, but not per line
        else:
            per_line.setdefault(n, []).append((s - red_starts[n], e - red_starts[n], ty, sc))
    # the first line the service did not answer fully: the text is checked up to its start
    first_open = None
    for n, i in enumerate(send):
        if red_starts[n] + (lines[i][1] - lines[i][0]) > checked:
            first_open = n
            break
    entries = {}
    for n, i in enumerate(send):
        if first_open is not None and n >= first_open:
            break
        if keys[i] is not None and keys[i] != BLANK and n not in broken:
            entries[keys[i]] = per_line.get(n, [])
    if entries:
        cache.put(entries)
    kept = sorted(cached_spans + new)
    checked_to = len(text) if first_open is None else lines[send[first_open]][0]
    if first_open is None:
        status = detector.status("ok", added=len(kept), ms=st.ms, checked_to=checked_to, total=len(text))
    elif checked_to > 0:
        status = detector.status("partial", st.reason or "answer", added=len(kept), ms=st.ms, checked_to=checked_to,
                                 total=len(text))
    else:
        status = detector.status("unavailable", st.reason or "answer", ms=st.ms, total=len(text))
        kept = []
    return kept, _with_cached(status, cached_chars)


def _ready(cache) -> bool:
    ready = getattr(cache, "ready", None)
    return bool(ready()) if callable(ready) else bool(getattr(cache, "key", b""))


def _with_cached(status, chars: int):
    from dataclasses import replace
    return replace(status, cached=chars)


def _store(cache: LineCache, text: str, lines: list, keys: list, spans: list, checked: int) -> None:
    """The lines of a whole-text answer up to `checked`, each with its names; a line a name crosses is not stored."""
    if checked <= 0:
        return
    starts = [a for a, _b in lines]
    per_line, broken = {}, set()
    for s, e, ty, sc in spans:
        n = bisect.bisect_right(starts, s) - 1
        m = bisect.bisect_right(starts, max(s, e - 1)) - 1
        if n != m:
            broken.update(range(n, m + 1))
            continue
        per_line.setdefault(n, []).append((s - starts[n], e - starts[n], ty, sc))
    entries = {}
    for n, k in enumerate(keys):
        if lines[n][1] > checked:
            break
        if k is not None and k != BLANK and n not in broken:
            entries[k] = per_line.get(n, [])
    if entries:
        cache.put(entries)
