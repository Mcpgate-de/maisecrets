"""A cache of the name service's answers per line (#192).

Agents read the same lines again and again: the same file, the same search, the same diff. `ask(detector, text, ...)`
answers a line from the cache when the service answered it before in the same context, and sends the other lines.

The context of a line is the line and its two neighbours: the key of a line is an HMAC of these three lines (and of
the detector's settings), and a line that is not in the cache goes to the service together with both neighbours, so
each answer in the cache came from a request that held at least this window. The lines that go form whole runs of
the text (with their blank lines); two runs are joined with an empty line between them. An entry holds the
positions, types and scores of the names in its line, never its text.

Never cached, always sent: a line that holds or touches a finding of the rules or a stored value (the service reads
filler there, and the client's choice of spans depends on the finding), a line with a backslash (the service reads
the JSON escapes unescaped), a line that a name of the answer crosses, a line whose neighbours did not go with it,
and the lines after a cut. A reduced request that the service refuses or does not answer gives the status of a text
without a cache (so a fallback can take it); a store that fails or holds a broken entry is no store. The rules, the
allow list and the terms are not cached: they run on every call. The window is the immediate context only: a change
farther away in the text (a heading ten lines up) does not change the key, and the service may answer such a line
differently in the new text. The measurement of #192 checks how often that loses a name.

Two stores: MemoryLineCache (a long-running process, such as a gateway) and SqliteLineCache (a file, for hooks that
start a process per call; 0600, no link followed, its own random HMAC key, entries older than `ttl` are not read)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import time
from collections import OrderedDict

MIN_TEXT = 400         # a shorter text goes whole: the saving is too small for the lookups
SEAM = "\n\n"          # between two runs of the reduced text: an empty line, as between two paragraphs
STORE_RESERVE = 0.05   # seconds a lookup or a write needs at least before the deadline; with less, no cache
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

    def ready(self) -> bool:
        return True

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


def _private_dir(path: str) -> bool:
    """A folder of this user, no link, no access for others (POSIX); made with 0700 when missing."""
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    if os.name == "posix" and (st.st_uid != os.getuid() or st.st_mode & 0o077):
        return False
    return True


class SqliteLineCache(LineCache):
    """One SQLite file (0600). The HMAC key lives in the file: the cache can only confirm a line to someone who can
    read the file already. A link at the file or its folder, a file of another user or one others may read is no
    store. Entries older than `ttl` seconds are not read and are deleted at the next write."""

    def __init__(self, path, ttl: float = 86400.0, timeout: float = 0.05):
        self.path, self.ttl, self.timeout = str(path), float(ttl), float(timeout)
        self._db = None
        self._failed = False
        self.key = b""

    def _open(self):
        if self._db is not None or self._failed:
            return self._db
        try:
            import sqlite3
            parent = os.path.dirname(self.path) or "."
            if not _private_dir(parent):
                raise OSError("cache folder")
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(self.path, flags, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or os.name == "posix" and st.st_uid != os.getuid():
                    raise OSError("cache file")
                if os.name == "posix" and st.st_mode & 0o077:
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            if os.path.islink(self.path):     # a link put there between the check and SQLite's own open
                raise OSError("cache file")
            db = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None, check_same_thread=False)
            db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS lines (h BLOB PRIMARY KEY, spans TEXT, t INTEGER)")
            row = db.execute("SELECT v FROM meta WHERE k = 'key'").fetchone()
            if row is None:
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


def _cacheable(text: str, lines: list, occupied: list) -> list:
    """For each line: may its answer be cached at all (no finding of the rules in or at it, no backslash)."""
    ok = ["\\" not in text[a:b] for a, b in lines]
    if occupied:
        starts = [a for a, _b in lines]
        import bisect
        for s, e in occupied:
            # the line of each end, and every line between: a finding at a line's edge counts too
            n = max(bisect.bisect_right(starts, s) - 1, 0)
            m = max(bisect.bisect_right(starts, max(s, e)) - 1, 0)
            for x in range(n, m + 1):
                ok[x] = False
    return ok


def _keys(cache: LineCache, source: str, text: str, lines: list, ok: list) -> list:
    """The key of each cacheable line: its window (the line before, the line, the line after) and the source."""
    salt = source.encode("utf-8") + b"\x00"
    out = []
    for n, (a, b) in enumerate(lines):
        if not ok[n]:
            out.append(None)
            continue
        lo = lines[n - 1][0] if n > 0 else a
        hi = lines[n + 1][1] if n + 1 < len(lines) else b
        window = ("\x02" if n == 0 else "") + text[lo:hi] + ("\x03" if n + 1 == len(lines) else "")
        out.append(hmac.new(cache.key, salt + window.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()[:16])
    return out


def _valid(entry, length: int) -> bool:
    """A cache entry as put() wrote it: a list of [start, end, type, score] inside a line of `length` characters."""
    if not isinstance(entry, list):
        return False
    for item in entry:
        if not (isinstance(item, (list, tuple)) and len(item) == 4):
            return False
        s, e, ty, sc = item
        if not (type(s) is int and type(e) is int and 0 <= s < e <= length and isinstance(ty, str) and ty
                and isinstance(sc, (int, float)) and not isinstance(sc, bool) and 0.0 <= sc <= 1.0):
            return False
    return True


def _ready(cache) -> bool:
    ready = getattr(cache, "ready", None)
    return bool(ready()) if callable(ready) else bool(getattr(cache, "key", b""))


def _time_left(deadline: float | None) -> bool:
    return deadline is None or deadline - time.monotonic() > STORE_RESERVE


def ask(detector, text: str, occupied: list, deadline: float | None, kind: str | None, cache: LineCache) -> tuple:
    """detector.ask() with the lines that the service answered before in the same window taken from `cache`. The
    same (spans, status) as detector.ask(); the status's `cached` counts the characters that did not go."""
    from dataclasses import replace
    if len(text) < MIN_TEXT or not _time_left(deadline) or not _ready(cache):
        return detector.ask(text, occupied, deadline, kind)
    lines = _lines(text)
    ok = _cacheable(text, lines, occupied)
    keys = _keys(cache, source_of(detector), text, lines, ok)
    found = cache.get([k for k in keys if k is not None])
    hit = [False] * len(lines)
    for n, k in enumerate(keys):
        if k is not None and k in found:
            if not _valid(found[k], lines[n][1] - lines[n][0]):
                found = {}                      # a broken entry: the whole lookup is no lookup
                hit = [False] * len(lines)
                break
            hit[n] = True
    if not any(hit):
        spans, status = detector.ask(text, occupied, deadline, kind)
        if status.state in ("ok", "partial") and _time_left(deadline):
            _store(cache, lines, keys, ok, [True] * len(lines), [0] * len(lines), spans, status.checked_to)
        return spans, status
    if all(hit):
        kept = sorted((lines[n][0] + s, lines[n][0] + e, ty, sc) for n in range(len(lines))
                      for s, e, ty, sc in found[keys[n]])
        status = detector.status("ok", added=len(kept), ms=0.0, checked_to=len(text), total=len(text))
        return kept, replace(status, cached=len(text))
    # the lines that go: each line without an answer, and both its neighbours
    go = [False] * len(lines)
    for n, h in enumerate(hit):
        if not h:
            for x in (n - 1, n, n + 1):
                if 0 <= x < len(lines):
                    go[x] = True
    # runs of lines that go, as whole stretches of the text, joined with SEAM
    runs, n = [], 0
    while n < len(lines):
        if go[n]:
            m = n
            while m + 1 < len(lines) and go[m + 1]:
                m += 1
            runs.append((n, m))
            n = m + 1
        else:
            n += 1
    parts, red_at, at = [], [], 0      # red_at: (start in the reduced text, start in the text, end in the text)
    for n, m in runs:
        a, b = lines[n][0], lines[m][1]
        parts.append(text[a:b])
        red_at.append((at, a, b))
        at += b - a + len(SEAM)
    reduced = SEAM.join(parts)
    red_occ = []
    for s, e in occupied:
        for r, a, b in red_at:
            if s < b and e > a:
                red_occ.append((r + max(s, a) - a, r + min(e, b) - a))
    cached_chars = max(len(text) - len(reduced), 0)
    spans, st = detector.ask(reduced, red_occ, deadline, kind)
    if st.state not in ("ok", "partial"):
        # the service took nothing: the status of a text without a cache, so the caller's fallback can take it
        return [], replace(detector.status(st.state, st.reason, ms=st.ms, total=len(text)), cached=0)
    checked = st.checked_to
    import bisect
    run_starts = [r for r, _a, _b in red_at]
    fresh, crossed = [], set()
    for s, e, ty, sc in spans:
        i = bisect.bisect_right(run_starts, s) - 1
        r, a, b = red_at[i]
        if s - r >= b - a or e - r > b - a:     # a name in or over the seam joins two runs that do not touch: none
            crossed.update(range(i, i + 2))
            continue
        fresh.append((a + s - r, a + e - r, ty, sc))
    # how far the text is checked: up to the first line that goes and lies past `checked` in the reduced text
    checked_to = len(text)
    for (r, a, b), (n, m) in zip(red_at, runs):
        if r + (b - a) > checked:
            # the first line of this run that the answer did not cover
            for x in range(n, m + 1):
                if r + (lines[x][1] - a) > checked:
                    checked_to = lines[x][0]
                    break
            break
    # a line in the cache keeps the answer of its whole window, also where it went along as a neighbour (there the
    # service saw it with less context); a new line takes the fresh answer
    starts = [a for a, _b in lines]
    kept = []
    for sp in fresh:
        n0 = bisect.bisect_right(starts, sp[0]) - 1
        n1 = bisect.bisect_right(starts, max(sp[0], sp[1] - 1)) - 1
        if sp[1] <= checked_to and not all(hit[x] for x in range(n0, n1 + 1)):
            kept.append(sp)
    for n, h in enumerate(hit):
        if h and lines[n][1] <= checked_to:
            a = lines[n][0]
            for s, e, ty, sc in found[keys[n]]:
                if not any(a + s < ke and ks < a + e for ks, ke, _t, _c in kept):
                    kept.append((a + s, a + e, ty, sc))
    kept.sort()
    # store each new line that went with both its neighbours, before the cut and in no crossed run
    sent_with_window = [False] * len(lines)
    for i, (n, m) in enumerate(runs):
        if i in crossed:
            continue
        for x in range(n, m + 1):
            sent_with_window[x] = (not hit[x] and (x == 0 or x - 1 >= n) and (x + 1 == len(lines) or x + 1 <= m))
    if _time_left(deadline):
        _store(cache, lines, keys, ok, sent_with_window, None, fresh, checked_to)
    if checked_to >= len(text):
        status = detector.status("ok", added=len(kept), ms=st.ms, checked_to=len(text), total=len(text))
    elif checked_to > 0:
        status = detector.status("partial", st.reason or "answer", added=len(kept), ms=st.ms, checked_to=checked_to,
                                 total=len(text))
    else:
        status = detector.status("unavailable", st.reason or "answer", ms=st.ms, total=len(text))
        kept, cached_chars = [], 0
    return kept, replace(status, cached=cached_chars)


def _store(cache: LineCache, lines: list, keys: list, ok: list, whole: list, _unused, spans: list,
           checked: int) -> None:
    """The lines up to `checked` that went with their window (`whole`), each with its names; a line that a name
    crosses is not stored."""
    if checked <= 0:
        return
    import bisect
    starts = [a for a, _b in lines]
    per_line, broken = {}, set()
    for s, e, ty, sc in spans:
        n = bisect.bisect_right(starts, s) - 1
        m = bisect.bisect_right(starts, max(s, e - 1)) - 1
        if n != m or n < 0:
            broken.update(range(max(n, 0), m + 1))
            continue
        per_line.setdefault(n, []).append([s - starts[n], e - starts[n], ty, sc])
    entries = {}
    for n, k in enumerate(keys):
        if lines[n][1] > checked:
            break
        if k is not None and ok[n] and whole[n] and n not in broken:
            entries[k] = per_line.get(n, [])
    if entries:
        cache.put(entries)
