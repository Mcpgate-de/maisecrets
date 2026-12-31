"""The scrub of the client's transcript: every form of a value is masked in place in the content of each record
(never in its structure, json_lines.content_spans), now and by a detached child that waits for the record. Moved
from hooks.py (release file size limit); hooks.<name> stays the same object."""
from __future__ import annotations

import json
import os
import subprocess
import sys

from . import incidents
from .debug_log import _debug
from .json_lines import _safe_spans, has_odd_escape, mask_digits_in_content, mask_in_content
from .lazy_regex import LazyRx as _LazyRx

_SESSION_ID_RE = _LazyRx(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


_HANDED: set = set()     # the transcripts whose watcher this process started


def _scrub_transcript_later(path: str, values: list[str], refs: list[str], seconds: float = 15.0,
                            session: str | None = None, hidden: bool = False):
    """Claude Code 2.1.283 writes the blocked prompt's transcript record AFTER the hook returned
    (measured 2026-09-26: at hook time the transcript file did not exist yet), so a scrub inside
    the hook finds nothing. A detached child polls the file for up to ``seconds`` and scrubs
    it as soon as the raw value appears. Values reach the child on stdin, never as arguments.
    Without a path (the mod gets none), the child looks for ``projects/*/<session>.jsonl`` under
    the client's config directory on each poll, as the harness finds a transcript."""
    bases: list[str] = []
    if not path:
        if not session or not _SESSION_ID_RE.fullmatch(session):
            return None
        bases = [os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")]
    code = (
        "import glob,json,os,sys,time\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from maisecrets.hooks import _mask_hidden_in_transcript, _debug\n"
        "from maisecrets.transcript_scrub import _last_pass, _resume_at, _scrub_pass\n"
        "spec = json.load(sys.stdin)\n"
        "def paths():\n"
        "    if spec['path']: return [spec['path']]\n"
        "    name = spec['session'] + '.jsonl'\n"
        "    return [p for b in spec['bases'] for p in glob.glob(os.path.join(b, 'projects', '*', name))]\n"
        "deadline = time.time() + spec['seconds']\n"
        "if spec.get('hidden'):\n"
        "    # invisible characters: mask again whenever the file changed, until the window closes. The file is\n"
        "    # stable only when it did not change during the pass; a grown file is read from where it grew\n"
        "    def sig():\n"
        "        try:\n"
        "            st = os.stat(spec['path'])\n"
        "            return (st.st_ino, st.st_size, st.st_mtime_ns)\n"
        "        except OSError:\n"
        "            return None\n"
        "    seen, done = None, None\n"
        "    while time.time() < deadline:\n"
        "        now = sig()\n"
        "        if now is not None and now != seen:\n"
        "            grown = done is not None and now[0] == done[0] and now[1] >= done[1]\n"
        "            masked = _mask_hidden_in_transcript(spec['path'], done[1] if grown else 0)\n"
        "            after = sig()\n"
        "            if after is not None and after[0] == now[0]:\n"
        "                # every byte up to the size at the start of this pass is clean now, also when the file grew\n"
        "                # during the pass (it did all the time: every pass read the whole file; Opus review)\n"
        "                done = now\n"
        "                seen = after if after[:2] == now[:2] and not masked else None\n"
        "            else:\n"
        "                seen, done = None, None      # replaced or gone: read it all again\n"
        "        time.sleep(0.2)\n"
        "elif spec['path']:\n"
        "    # a pass only when the file changed, and the state kept only after a pass that ran: a value that\n"
        "    # stands only in the structure stays, and each pass would read the whole file again for 15 s (#187)\n"
        "    seen, hits, done = None, 0, None\n"
        "    while time.time() < deadline:\n"
        "        try:\n"
        "            st = os.stat(spec['path'])\n"
        "            now = (st.st_ino, st.st_size, st.st_mtime_ns)\n"
        "        except OSError:\n"
        "            now = None\n"
        "        if now is not None and now != seen:\n"
        "            # only the lines after the last pass: a tool name that keeps its bytes would match every time\n"
        "            # from the last line start only when the same file grew; any other change is read whole\n"
        "            start = done[2] if done and done[0] == now[0] and now[1] > done[1] else 0\n"
        "            n = _scrub_pass(spec['path'], spec['values'], spec['refs'], True, start)\n"
        "            if n is not None:\n"
        "                seen, hits, done = now, hits + n, (now[0], now[1], _resume_at(spec['path'], now[1]))\n"
        "        time.sleep(0.2)\n"
        "    # the whole window: the record may come after an older hit; at its end an open last line is masked too\n"
        "    hits += _last_pass(spec['path'], spec['values'], spec['refs']) or 0\n"
        "    _debug('scrub-later: done' if hits else 'scrub-later: gave up')\n"
        "else:\n"
        "    # by session id (the mod): an older record of the value may come first, and the client may write\n"
        "    # the typed text more than once, so the child watches the whole window and reads a file again\n"
        "    # only when it grew\n"
        "    seen, done = {}, {}\n"
        "    while time.time() < deadline:\n"
        "        for p in paths():\n"
        "            try:\n"
        "                st = os.stat(p)\n"
        "            except OSError:\n"
        "                continue\n"
        "            # inode, size and mtime before the pass: a write during the pass, a same-size overwrite or a\n"
        "            # replaced file all differ next time; a pass that masked something changes mtime once more\n"
        "            sig = (st.st_ino, st.st_size, st.st_mtime_ns)\n"
        "            if seen.get(p) == sig:\n"
        "                continue\n"
        "            d = done.get(p)\n"
        "            # from the last line start only when the same file grew; any other change is read whole\n"
        "            start = d[2] if d and d[0] == sig[0] and sig[1] > d[1] else 0\n"
        "            if _scrub_pass(p, spec['values'], spec['refs'], True, start) is not None:\n"
        "                seen[p], done[p] = sig, (sig[0], sig[1], _resume_at(p, sig[1]))\n"
        "        time.sleep(0.2)\n"
        "    for p in paths():\n"
        "        _last_pass(p, spec['values'], spec['refs'])\n"
        "    _debug('scrub-later: window closed')\n"
    )
    try:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        child = subprocess.Popen([sys.executable, "-I", "-c", code, root], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        child.stdin.write(json.dumps({"path": path, "values": values, "refs": refs, "seconds": seconds,
                                      "bases": bases, "session": session or "", "hidden": hidden}).encode())
        child.stdin.close()
        _HANDED.add(path or session or "")
        return child          # the tests wait for it; the hooks never do
    except (OSError, ValueError) as exc:
        _debug("scrub-later: could not start")
        incidents.note("scrub.start", exc)
    return None


def _scrub_forms(values: list[str]) -> list[bytes]:
    """Every byte form a value takes in a JSONL transcript: JSON-escaped (with and without
    ASCII escapes for non-ASCII), doubly escaped, and plain; longest first, and the escaped
    forms before the plain one, so a plain replacement cannot eat half of an escape sequence
    (a value ending in a backslash broke the record; review, 2026-09-26)."""
    forms: list[bytes] = []
    for v in values:
        if not v or len(v) < 4 or v.isdigit():
            continue   # a short or all-digit form would mask JSON numbers and unrelated bytes
        esc_a = json.dumps(v)[1:-1]
        esc_u = json.dumps(v, ensure_ascii=False)[1:-1]
        cands = [json.dumps(esc_a)[1:-1], json.dumps(esc_u, ensure_ascii=False)[1:-1], esc_a, esc_u, v]
        for form in cands:
            b = form.encode("utf-8")
            if b and b not in forms:
                forms.append(b)
    forms.sort(key=len, reverse=True)
    return forms


def _scrub_digits_by_line(fd: int, digits: list[bytes]) -> int:
    """The all-digit pass, one whole JSONL line at a time, however long: inside an 8 MiB window a record
    that started in the previous window had no opening quote, and a value after it stayed (Codex review,
    2026-09-28). A changed line is written back at its own offset."""
    return _by_line(fd, digits, mask_digits_in_content)


def _wait_for_line_end(path: str, seconds: float = 5.0) -> int | None:
    """Before the last pass masks an open last line as plain bytes: give the client up to `seconds` to finish it
    (a long record such as the tool definitions is written in parts; a mask in its tool name is #187 again).
    The size at which the file ended with a line break: the last pass reads no further, so a record the client
    starts after this check is not masked half written. None: the tail stayed open, the pass masks it."""
    import time
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with open(path, "rb") as f:
                end = f.seek(0, os.SEEK_END)
                if end == 0:
                    return 0
                f.seek(end - 1)                  # the byte at the offset just measured, not the newest end
                if f.read(1) == b"\n":
                    return end
        except OSError:
            return None
        time.sleep(0.2)
    return None


def _last_pass(path: str, values: list[str], refs: list[str]) -> int | None:
    """The watcher's last pass: an open last line is masked as plain bytes, but only up to the size at which the file
    last ended a line; a record the client starts after that is not masked half written (#187, #189)."""
    return _scrub_pass(path, values, refs, False, upto=_wait_for_line_end(path))


def _lock_by(fd: int, until: float) -> bool:
    """Take the lock before `until` (time.monotonic()), trying again every 50 ms."""
    import fcntl
    import time
    while time.monotonic() < until:
        time.sleep(0.05)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            pass
    return False


def _resume_at(path: str, size: int) -> int:
    """The offset after the last line break in the first `size` bytes: a later pass starts there, so an open last
    line is read again and the lines before it are not (0 when it cannot tell)."""
    try:
        with open(path, "rb") as f:
            at = size
            while at > 0:
                step = min(1 << 16, at)
                f.seek(at - step)
                k = f.read(step).rfind(b"\n")
                if k >= 0:
                    return at - step + k + 1
                at -= step
    except OSError:
        pass
    return 0


def _by_line(fd: int, needles: list[bytes], mask, limit: int | None = None, tail_waits: bool = False,
             start_at: int = 0, until: float | None = None) -> int:
    """Run mask(line, needles) -> (line, hits) on each whole line that holds a needle, however long the line, up to
    `limit` bytes (the size when the pass began: a record the client appends meanwhile waits for the next pass), and
    write a changed line back at its own offset (the same length). A last line without its line break is a record
    the client may still write: with tail_waits it is masked only when it is complete JSON already (a mask in the
    middle of a tool name the client then finishes would stay, #187); the watcher's last pass masks it anyway.
    `until` (a time.monotonic() value) ends the pass early: the watcher reads the whole file after it."""
    import time
    odd = mask is mask_in_content     # a value in an escape the client does not write holds no form's bytes (#188)
    hits, pos, buf, read = 0, start_at, b"", start_at
    os.lseek(fd, start_at, os.SEEK_SET)
    while True:
        if until is not None and time.monotonic() > until:
            return hits
        want = 1 << 20 if limit is None else min(1 << 20, limit - read)
        data = os.read(fd, want) if want > 0 else b""
        read += len(data)
        buf += data
        start = 0
        while True:
            nl = buf.find(b"\n", start)
            if nl < 0 and data:
                break
            if until is not None and time.monotonic() > until:
                return hits
            line = buf[start:] if nl < 0 else buf[start:nl]
            last = nl < 0
            if until is not None and len(line) > INLINE_LINE_BYTES:
                line = b""                       # its decode can outlast the hook's watchdog: the watcher reads it
            if line and (any(d in line for d in needles) or (odd and has_odd_escape(line))) \
                    and not (last and tail_waits and _safe_spans(line) is None):
                masked, n = mask(line, needles)
                if n:
                    here = os.lseek(fd, 0, os.SEEK_CUR)      # os.pwrite is POSIX only (Windows has none)
                    os.lseek(fd, pos, os.SEEK_SET)
                    os.write(fd, masked)
                    os.lseek(fd, here, os.SEEK_SET)
                    hits += n
            if last:
                return hits
            pos += nl + 1 - start
            start = nl + 1
        buf = buf[start:]


INLINE_SECONDS = 3.0
INLINE_LINE_BYTES = 1 << 20     # a longer line is left to the watcher: decoding it in a hook can take seconds


def _scrub_transcript(path: str, values: list[str], refs: list[str]) -> bool:
    """Whether a pass masked anything (_scrub_pass). It runs inside a hook, whose watchdog blocks the prompt after
    7 s: on a long session it stops after INLINE_SECONDS, and the watcher every caller starts reads the whole file.
    In a hook it never runs past the watchdog: detection and the name service ran before it (#189). When this
    process started the file's watcher (_HANDED), it also leaves STORE_MARGIN for the hook's answer: a cooperative
    margin, checked between steps and lines, that the watcher makes up for. When the watcher did not start, the
    pass keeps its whole time up to the watchdog: never no inline pass and no watcher."""
    import time
    from .vault import STORE_MARGIN, hook_window
    until = time.monotonic() + INLINE_SECONDS
    window = hook_window()
    if window is not None:
        until = min(until, window[0] + window[1] - (STORE_MARGIN if path in _HANDED else 0.0))
    return bool(_scrub_pass(path, values, refs, until=until))


def _spent(until: float | None) -> bool:
    import time
    return until is not None and time.monotonic() >= until


def _scrub_pass(path: str, values: list[str], refs: list[str], tail_waits: bool = True,
                start_at: int = 0, until: float | None = None, upto: int | None = None) -> int | None:
    """The number of masked occurrences, or None when the pass could not run (a watcher then tries again).
    With tail_waits (the default: the client may still write it; a watcher follows each pass) a last line that is
    no complete record yet waits for a later pass; the watcher's last pass masks it as plain bytes. start_at, a line
    start, skips the lines a pass of the same watcher read already.
    Best effort: overwrite every occurrence of a value in the transcript IN PLACE with a
    mask of the same byte length. Same inode and same mode: a writer that keeps the file open
    keeps writing into it (os.replace lost every later record and turned 0600 into 0644;
    review 2026-09-26). The reference is not written, its length differs; the block notice
    named it. The file is read one whole line at a time, so a long session is scrubbed too
    (a 50 MB cap skipped it silently before). Only the content of a record is masked, never
    its structure (json_lines.content_spans, #187)."""
    if _spent(until):
        return 0            # the hook's time is up before the first step: the watcher reads the file (#189)
    try:
        if not path or not os.path.exists(path):
            _debug(f"scrub: skipped, path={'missing' if not path else 'absent'}")
            return None
        forms = _scrub_forms(values)
        digits = sorted({v.encode() for v in values if v and v.isdigit() and len(v) >= 6}, key=len, reverse=True)
        if not forms and not digits:
            return 0
        if _spent(until):
            return 0
        # binary on Windows: text mode turns \r\n into \n on read, and the in-place write lands at the wrong
        # offset (the GitHub Windows runner, 2026-09-28: the scrubbed records were no longer valid JSON)
        fd = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
        try:
            try:
                import fcntl
                # inside a hook (until): never wait on a watcher's pass; the watcher this caller started first
                # reads the file after it
                fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if until is not None else 0))
            except ImportError:
                pass
            except BlockingIOError:
                # busy: the watcher this caller started reads the file after it; with none, wait up to the time
                if path in _HANDED or not _lock_by(fd, until):
                    _debug("scrub: the transcript is busy, the watcher scrubs it")
                    return 0
            if _spent(until):
                return 0    # the wait for the lock used the time
            size = os.fstat(fd).st_size if upto is None else min(upto, os.fstat(fd).st_size)
            # one whole line at a time, and only in the content of a record: a key, an id, a role or a tool name
            # keeps its bytes (#187: a stored `Read` made the tool `****` in the request the client built again)
            hits = _by_line(fd, forms, mask_in_content, size, tail_waits, start_at, until) if forms else 0
            if digits:
                hits += _by_line(fd, digits, mask_digits_in_content, size, tail_waits, start_at, until)
            if hits:
                os.fsync(fd)
        finally:
            os.close(fd)
        _debug(f"scrub: {os.path.basename(path)} {size} bytes, {hits} value hits")
        return hits
    except OSError:
        return None
