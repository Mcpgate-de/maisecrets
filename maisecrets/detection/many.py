"""The findings of many independent texts, in parallel where the Python allows it (#162).

    results = detector.findings_many(["text one", ("value: x", [(7, 8, ("record", "name"))])], channel="tool")

Each result is the list that `detector.findings(text, channel, fields=...)` gives for that text, in the order of the
texts. On a free-threaded Python (3.14t, `sys._is_gil_enabled()` False) the texts run in threads over the one
detector: tests/test_one_detector_many_threads.py holds that each thread finds in each text what one call finds (for
findings() without fields, on a cold process; it does not reliably catch a cache published before it is filled). With
the GIL, threads gain nothing for a scan, which is pure Python, so the texts run one after the other unless the caller
asks for `workers`. A host that wants several cores with the GIL runs its own subinterpreters or processes, each with
its own detector (the measurement in #162).

The first batch of a detector that uses threads scans its first text alone before the others start: a cold detector
builds state in its first scans, and 8 threads that build it together used 10 to 35 % more CPU (#162, netcup).

Each text runs in its own copy of the caller's context, in threads and serially, so a `scan_timing()` record of the
caller reaches the scan and a text changes no context variable of the caller or of another text. A caller's
`References` or `Sources` object is called from these threads: it must allow that.

`deadline`, a time.monotonic() value, is one end for the whole batch. Past it the batch raises ScanIncomplete:
`findings` holds one entry per text (the full list of a text that completed, the hits so far of a text that stopped,
None for a text that never started), `read` the sorted indices of the texts that completed, and `timing` the record
of the first text that stopped (None when no text started).
"""
from __future__ import annotations

import contextvars
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .deadline import ScanIncomplete

_WARM = "_maisecrets_many_warm"   # set on a detector after its first threaded batch scanned a text alone


def free_threaded() -> bool:
    """Whether this Python runs without the GIL now (a free-threaded build that kept it off)."""
    return not getattr(sys, "_is_gil_enabled", lambda: True)()


def _cpus() -> int:
    count = getattr(os, "process_cpu_count", os.cpu_count)()   # 3.13+: the CPUs this process may use
    return count or 1


def _item(x, i: int) -> tuple:
    if isinstance(x, str):
        return x, None
    if isinstance(x, (list, tuple)) and len(x) == 2 and isinstance(x[0], str) and not isinstance(x[1], str):
        return x[0], x[1]
    raise TypeError(f"texts[{i}] must be a str or a (text, fields) pair, not {type(x).__name__}")


def findings_many(detector, texts, channel: str = "prompt", *, workers: int | None = None,
                  deadline: float | None = None) -> list:
    if isinstance(texts, (str, bytes, bytearray, dict)):
        raise TypeError(f"texts must be a list of texts, not one {type(texts).__name__}")
    items = [_item(x, i) for i, x in enumerate(texts)]
    if workers is not None and (not isinstance(workers, int) or isinstance(workers, bool) or workers < 1):
        raise ValueError("workers must be an int of 1 or more")
    if not items:
        return []
    if workers is None:
        workers = min(len(items), _cpus()) if free_threaded() else 1
    out: list = [None] * len(items)
    done: list = []
    halt = threading.Event()   # past the deadline or after an error: a text that has not started stays None
    stops: list = []

    def run(i: int) -> None:
        if halt.is_set() or (deadline is not None and time.monotonic() > deadline):
            halt.set()
            return
        text, fields = items[i]
        try:
            out[i] = detector.findings(text, channel, fields=fields, deadline=deadline)
        except ScanIncomplete as e:
            out[i] = list(e.findings)
            stops.append(e)
            halt.set()
            return
        except BaseException:
            halt.set()   # the other texts stop too; the error reaches the caller
            raise
        done.append(i)

    def own_context(i: int) -> None:
        contextvars.copy_context().run(run, i)

    first = 0
    if workers > 1 and len(items) > 1 and not getattr(detector, _WARM, False):
        own_context(0)   # a cold detector: its first scan alone (see the module text)
        first = 1
        try:
            setattr(detector, _WARM, True)
        except AttributeError:
            pass
    if workers == 1 or len(items) - first < 2:
        for i in range(first, len(items)):
            own_context(i)
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(items) - first)) as pool:
            futures = [pool.submit(contextvars.copy_context().run, run, i)   # copied in the caller's thread
                       for i in range(first, len(items))]
            try:
                for f in futures:
                    f.result()   # an error of a scan reaches the caller, as from findings()
            except BaseException:
                halt.set()   # an error here or an interrupt of the caller: the queued texts do not start
                raise
    if halt.is_set():
        stopped = stops[0] if stops else None
        exc = ScanIncomplete(out, stopped.reason if stopped else "deadline", sorted(done))
        exc.timing = stopped.timing if stopped else None
        raise exc
    return out
