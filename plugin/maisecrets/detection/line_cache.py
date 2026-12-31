"""A cache of the name service's answers per line (#192).

Agents read the same lines again and again: the same file, the same search, the same diff. `ask(detector, text, ...)`
answers a line from the cache when the service answered it before, and sends only the other lines.

A line is answered alone: its key is an HMAC of the line (and of the detector's settings), and the lines without an
answer go as whole runs of the text (with their blank lines); two runs are joined with an empty line between them.
An entry holds the positions, types and scores of the names in its line, never its text. A name the service finds
over the seam of two runs keeps a part in each run, and neither run is stored.

Never cached, always sent: a line that holds or touches a finding of the rules or a stored value (the service reads
filler there, and the client's choice of spans depends on the finding), a line with a backslash (the service reads
the JSON escapes unescaped), a line that a name of the answer crosses, a line that occurs twice in one answer with
different names or with one occurrence the answer does not settle, and the lines after a cut. A text under MIN_TEXT
characters goes whole. With `mask: false` (a loopback service only, docs/ADMIN.md) a line with a finding goes as it
is, as without the cache; it is still never cached. A reduced request that the service refuses or does not answer
gives the status of a text without a cache (so a fallback can take it); a store that fails or holds a broken entry is
no store.
The rules, the allow list and the terms are not cached: they run on every call.

The limit (docs/THREAT-MODEL.md C30): the service reads context, and a line from the cache keeps the answer it got in
its earlier text. A name the service finds only with the lines around it in the new text is missed there. Measured
on 300 pairs of real tool results of one session (#192): 43 % fewer characters sent, no person name lost; the two
spans that differed were product words.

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
            row = self._schema(db)
            if not row or not isinstance(row[0], (bytes, bytearray)) or len(row[0]) < 16:
                raise ValueError("no key")
            self.key = bytes(row[0])
            self._db = db
        except Exception:  # noqa: BLE001 - a store that cannot open is no store
            self._failed = True
            self._db = None
        return self._db

    @staticmethod
    def _schema(db):
        """The key row; a file without the tables, the key or (on an empty table) the index gets them in ONE
        transaction: one write to the disk, not one per statement (on the Windows runner each took a share of the
        100 ms that a short wait has). The index lets the expiry delete of each write read the old entries by time;
        a table that holds entries keeps the scan, because the index would cost its open about 100 ms (200,000 rows)."""
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master")}
        row = db.execute("SELECT v FROM meta WHERE k = 'key'").fetchone() if "meta" in names else None
        empty = "lines" not in names or db.execute("SELECT 1 FROM lines LIMIT 1").fetchone() is None
        if row is not None and "lines" in names and ("lines_t" in names or not empty):
            return row
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS lines (h BLOB PRIMARY KEY, spans TEXT, t INTEGER)")
            if db.execute("SELECT 1 FROM lines LIMIT 1").fetchone() is None:
                db.execute("CREATE INDEX IF NOT EXISTS lines_t ON lines (t)")
            db.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('key', ?)", (secrets.token_bytes(32),))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return db.execute("SELECT v FROM meta WHERE k = 'key'").fetchone()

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
    """The key of each cacheable line: the line itself and the source. A line is answered alone: its neighbours are
    not part of the key (a name the service finds only with the line before it can be missed, docs/THREAT-MODEL.md
    C30)."""
    salt = source.encode("utf-8") + b"\x00"
    return [hmac.new(cache.key, salt + text[a:b].encode("utf-8", "surrogatepass"), hashlib.sha256).digest()[:16]
            if ok[n] else None for n, (a, b) in enumerate(lines)]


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
    """detector.ask() with the lines that the service answered before taken from `cache`; only the other lines go.
    The same (spans, status) as detector.ask(); the status's `cached` counts the characters that did not go."""
    from dataclasses import replace
    if len(text) < MIN_TEXT or not _time_left(deadline) or not _ready(cache):
        return detector.ask(text, occupied, deadline, kind)
    if not getattr(detector, "pieces", True) and len(text) > getattr(detector, "max_chars", len(text)):
        return detector.ask(text, occupied, deadline, kind)     # too long for this service: too_long, as before
    lines = _lines(text)
    ok = _cacheable(text, lines, occupied)
    keys = _keys(cache, source_of(detector), text, lines, ok)
    found = cache.get([k for k in keys if k is not None])
    if not _time_left(deadline):
        return detector.ask(text, occupied, deadline, kind)    # the lookup took the time: the text as without a cache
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
            _store(cache, lines, keys, ok, [True] * len(lines), spans, status.checked_to)
        return spans, status
    if all(hit):
        kept = sorted((lines[n][0] + s, lines[n][0] + e, ty, sc) for n in range(len(lines))
                      for s, e, ty, sc in found[keys[n]])
        status = detector.status("ok", added=len(kept), ms=0.0, checked_to=len(text), total=len(text))
        return kept, replace(status, cached=len(text))
    # runs of lines without an answer, as whole stretches of the text, joined with SEAM
    runs, n = [], 0
    while n < len(lines):
        if not hit[n]:
            m = n
            while m + 1 < len(lines) and not hit[m + 1]:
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
    if not reduced.strip() and not red_occ:
        # only blank lines are new: nothing for the service to read (a service may refuse an empty text)
        spans, st = [], detector.status("ok", checked_to=len(reduced), total=len(reduced))
    else:
        spans, st = detector.ask(reduced, red_occ, deadline, kind)
    if st.state not in ("ok", "partial"):
        # the service took nothing: the status of a text without a cache, so the caller's fallback can take it
        return [], replace(detector.status(st.state, st.reason, ms=st.ms, total=len(text)), cached=0, late=st.late)
    checked = st.checked_to
    import bisect
    run_starts = [r for r, _a, _b in red_at]
    fresh, crossed = [], set()
    for s, e, ty, sc in spans:
        i = bisect.bisect_right(run_starts, s) - 1
        r, a, b = red_at[i]
        if s - r >= b - a or e - r > b - a:
            # a name in or over the seam joins two runs that do not touch: each run keeps its own part (the service
            # may read the first word after the empty line as the rest of a name), and neither run is stored
            crossed.update(range(i, i + 2))
            if s - r < b - a:
                fresh.append((a + s - r, b, ty, sc))
            if i + 1 < len(red_at):
                r2, a2, b2 = red_at[i + 1]
                if e > r2:
                    fresh.append((a2, a2 + min(e - r2, b2 - a2), ty, sc))
            continue
        fresh.append((a + s - r, a + e - r, ty, sc))
    # how far the text is checked: the place of the cut in the reduced text, in the text (the start of the next run
    # when the cut falls into a seam)
    checked_to = len(text)
    for r, a, b in red_at:
        if r + (b - a) > checked:
            checked_to = a + max(checked - r, 0)
            break
    kept = [sp for sp in fresh if sp[0] < checked_to]    # the detector keeps a name that starts in a checked piece
    for n, h in enumerate(hit):
        if h and lines[n][1] <= checked_to:
            a = lines[n][0]
            kept.extend((a + s, a + e, ty, sc) for s, e, ty, sc in found[keys[n]])
    kept.sort()
    sent = [False] * len(lines)
    for i, (n, m) in enumerate(runs):
        if i not in crossed:
            for x in range(n, m + 1):
                sent[x] = True
    if _time_left(deadline):
        _store(cache, lines, keys, ok, sent, fresh, checked_to)
    if checked_to >= len(text):
        status = detector.status("ok", added=len(kept), ms=st.ms, checked_to=len(text), total=len(text))
    elif checked_to > 0:
        status = detector.status("partial", st.reason or "answer", added=len(kept), ms=st.ms, checked_to=checked_to,
                                 total=len(text))
    else:
        status = detector.status("unavailable", st.reason or "answer", ms=st.ms, total=len(text))
        kept, cached_chars = [], 0
    return kept, replace(status, cached=cached_chars)


def _store(cache: LineCache, lines: list, keys: list, ok: list, sent: list, spans: list, checked: int) -> None:
    """The lines up to `checked` that went (`sent`), each with its names. A line that a name crosses is not stored, and
    neither is a line that occurs twice with different answers."""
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
    entries, clash = {}, set()
    for n, k in enumerate(keys):
        if k is None or not ok[n]:
            continue
        if lines[n][1] > checked:
            clash.add(k)                    # after the cut: not settled, also where the line occurred before it
            continue
        if not sent[n] or n in broken:
            clash.add(k)                    # an occurrence the answer does not settle: no entry for this line
            continue
        got = sorted(per_line.get(n, []))
        if k in entries and entries[k] != got:
            clash.add(k)
        entries[k] = got
    for k in clash:
        entries.pop(k, None)
    if entries:
        cache.put(entries)
