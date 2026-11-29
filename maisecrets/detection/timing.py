"""Where the time of a scan went (#114): the rule pass, the name service, and the stage where a deadline stopped it.

A host with a time budget learns from ScanIncomplete only that the scan stopped. ScanTiming holds numbers from inside
the scan: milliseconds, counts and characters, never a text, a value or a finding. A Detector scan with a
`deadline` fills one by itself and puts it on ScanIncomplete as `timing`. For any other outcome, a caller opts in:

    with scan_timing() as t:
        detector.findings(text)
    t.as_dict()

Without a deadline and without scan_timing() a scan reads no extra clock. The record reads only time.monotonic()."""
from __future__ import annotations

import contextlib
import contextvars
import threading
import time
from dataclasses import dataclass, fields

from .deadline import ScanIncomplete

_CURRENT: contextvars.ContextVar = contextvars.ContextVar("maisecrets_scan_timing", default=None)
# per context, not on the record: a copied context (asyncio.to_thread, a task) shares the record, not these two
_DEPTH: contextvars.ContextVar = contextvars.ContextVar("maisecrets_scan_timing_depth", default=(None, 0))
_IN_RULES: contextvars.ContextVar = contextvars.ContextVar("maisecrets_scan_timing_rules", default=None)
# one lock for the counters of every record, not a field: a record (and a ScanIncomplete that carries it) stays
# picklable and copyable; an add holds it for microseconds
_LOCK = threading.Lock()


@dataclass
class ScanTiming:
    """The numbers of the scans that ran under one record. Times are milliseconds of time.monotonic().

    rules_ms: the rule pass (Detector.findings(), with the check of the fixtures after it). ner_ms: the name service,
    from the start of each ask() to its return. ner_calls: the requests to the service (a proof and a retry each count).
    ner_chunks: the pieces of text that went to the service. ner_wait_ms: the time a piece slept on a busy service's
    Retry-After before it asked again. chars_total: the characters of the texts the scan was given (for a record, the
    texts of its segments). chars_scanned: those that every stage of the scan checked to its end. stopped_in: the stage
    where the deadline stopped the scan ("rules", "ner_request", "ner_wait", "ner_merge"), None when nothing stopped it.
    Scans of one record in several threads add their times: a sum, not the time on the clock."""
    rules_ms: float = 0.0
    ner_ms: float = 0.0
    ner_calls: int = 0
    ner_chunks: int = 0
    ner_wait_ms: float = 0.0
    chars_scanned: int = 0
    chars_total: int = 0
    stopped_in: str | None = None
    def add(self, **counts) -> None:
        """Add to the counters, under the lock: scans in several threads can share one record."""
        with _LOCK:
            for k, v in counts.items():
                setattr(self, k, getattr(self, k) + v)

    def as_dict(self) -> dict:
        """The public fields, rounded to 0.1 ms, for a log line."""
        out = {}
        for f in fields(self):
            if not f.name.startswith("_"):
                v = getattr(self, f.name)
                out[f.name] = round(v, 1) if isinstance(v, float) else v
        return out


@contextlib.contextmanager
def scan_timing():
    """A record for the scans that this thread (this context) runs in the block, also those that complete."""
    rec = ScanTiming()
    token = _CURRENT.set(rec)
    try:
        yield rec
    finally:
        _CURRENT.reset(token)


def current():
    """The record of the running scan, or None."""
    return _CURRENT.get()


@contextlib.contextmanager
def entry(want: bool):
    """For an entry point of a scan: (record, outer). The record of the block around it, else a new one when `want`
    (a deadline was given), else None. `outer` is True for the first entry point on the record: it counts the
    characters, a nested one does not."""
    rec = _CURRENT.get()
    token = None
    if rec is None and want:
        rec = ScanTiming()
        token = _CURRENT.set(rec)
    if rec is None:
        yield None, False
        return
    owner, depth = _DEPTH.get()
    depth = depth + 1 if owner is rec else 1
    dtoken = _DEPTH.set((rec, depth))
    try:
        yield rec, depth == 1
    finally:
        _DEPTH.reset(dtoken)
        if token is not None:
            _CURRENT.reset(token)


def outer(rec) -> bool:
    """Whether the entry point that runs now is the first on `rec` in this context (it counts the characters)."""
    owner, depth = _DEPTH.get()
    return rec is not None and owner is rec and depth == 1


@contextlib.contextmanager
def rules(text: str, deadline):
    """Detector.findings(): its rule pass, its characters, and the record on a ScanIncomplete it raises."""
    with entry(deadline is not None) as (rec, first):
        begun = rules_begin(rec)
        if first:
            rec.add(chars_total=len(text))
        try:
            yield
        except ScanIncomplete as e:
            attach(e)
            raise
        finally:
            rules_end(rec, begun)
        if first:
            rec.add(chars_scanned=len(text))


@contextlib.contextmanager
def counted(text: str):
    """Detector.findings_with(): its characters, in a record that is there (a block; a record made for a deadline alone
    is lost with the Result, and a ScanIncomplete of the rules gets one from Detector.findings()). Yields done(n): n
    characters were checked by every step."""
    with entry(False) as (rec, first):
        if first:
            rec.add(chars_total=len(text))

        def done(n: int) -> None:
            if first:
                rec.add(chars_scanned=min(n, len(text)))
        yield done


def rules_begin(rec):
    """findings() starts: (token, start), or None when it adds no time (no record, or inside another findings())."""
    if rec is None or _IN_RULES.get() is rec:
        return None
    return _IN_RULES.set(rec), time.monotonic()


def rules_end(rec, begun) -> None:
    if begun is not None:
        _IN_RULES.reset(begun[0])
        rec.add(rules_ms=(time.monotonic() - begun[1]) * 1000)


def stop(stage: str, rec=None) -> None:
    """The deadline stopped the scan in `stage`; the first stage named stays."""
    rec = _CURRENT.get() if rec is None else rec
    if rec is not None:
        with _LOCK:
            if rec.stopped_in is None:
                rec.stopped_in = stage


def attach(exc):
    """The entry point of a scan raises `exc` (a ScanIncomplete): it gets the running record, and the record names the
    rule pass as the stage, the only one that raises it. Returns `exc`."""
    rec = _CURRENT.get()
    if rec is not None:
        exc.timing = rec
        stop("rules", rec)
    return exc


def ner_state() -> dict:
    """The counts of one remote.ask(), written by its piece threads under the lock."""
    return {"calls": 0, "chunks": 0, "wait": 0.0, "pieces": {}, "sleeping": {}, "kept_to": 0, "merging": False,
            "lock": threading.Lock()}


def ner_count(st: dict, calls: int = 0, chunks: int = 0, piece: int | None = None, stage: str | None = None) -> None:
    """A piece thread of remote.ask() adds its counts to the dict of that ask(), and the stage of its piece. The stage
    ner_wait starts a sleep of the piece; the next stage of the piece ends it and adds its time."""
    with st["lock"]:
        st["calls"] += calls
        st["chunks"] += chunks
        if piece is not None and stage is not None:
            st["pieces"][piece] = stage
            began = st["sleeping"].pop(piece, None)
            if began is not None:
                st["wait"] += time.monotonic() - began
            if stage == "ner_wait":
                st["sleeping"][piece] = time.monotonic()


def ner_kept(st: dict, kept_to: int | None = None, merging: bool | None = None) -> None:
    """The thread of remote.ask() that keeps the spans: the first piece not kept yet, and whether it merges now."""
    with st["lock"]:
        if kept_to is not None:
            st["kept_to"] = kept_to
        if merging is not None:
            st["merging"] = merging


def ner_stage(st: dict) -> str:
    """The stage that held up the text: the merge of the answers while it runs, else the stage of the first piece
    whose spans are not kept yet (the one that checked_to waits for, also with pieces in parallel)."""
    with st["lock"]:
        if st["merging"]:
            return "ner_merge"
        return st["pieces"].get(st["kept_to"], "ner_request")


def ner_done(rec, t0: float, st: dict, stopped: str | None) -> None:
    """remote.ask() returns: its time since `t0` and the counts so far go to the record; a piece thread that runs on
    after the deadline adds nothing more to it."""
    if rec is None:
        return
    with st["lock"]:
        now = time.monotonic()
        wait = st["wait"] + sum(now - began for began in st["sleeping"].values())   # a sleep that still runs
        rec.add(ner_ms=(now - t0) * 1000, ner_calls=st["calls"], ner_chunks=st["chunks"], ner_wait_ms=wait * 1000)
    if stopped is not None:
        stop(stopped, rec)
