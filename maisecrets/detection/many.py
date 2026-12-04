"""The findings of many independent texts, in parallel where the Python allows it (#162).

    results = detector.findings_many(["text one", ("value: x", [(7, 8, ("record", "name"))])], channel="tool")

Each result is the list that `detector.findings(text, channel, fields=...)` gives for that text, in the order of the
texts. On a free-threaded Python (3.14t, `sys._is_gil_enabled()` False) the texts run in threads over the one
detector: tests/test_one_detector_many_threads.py holds that each thread finds in each text what one call finds. With
the GIL, threads gain nothing for a scan, which is pure Python, so the texts run one after the other unless the caller
asks for `workers`. A host that wants several cores with the GIL runs its own subinterpreters or processes, each with
its own detector (the measurement in #162).

Each text runs in a copy of the caller's context, so a `scan_timing()` record and the detector's own context reach
the worker thread. A caller's `References` or `Sources` object is called from these threads: it must allow that.

`deadline`, a time.monotonic() value, is one end for the whole batch. Past it the batch raises ScanIncomplete:
`findings` holds one entry per text (the full list of a text that completed, the hits so far of a text that stopped,
None for a text that never started), and `read` the indices of the texts that completed.
"""
from __future__ import annotations

import contextvars
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .deadline import ScanIncomplete


def free_threaded() -> bool:
    """Whether this Python runs without the GIL now (a free-threaded build that kept it off)."""
    return not getattr(sys, "_is_gil_enabled", lambda: True)()


def _item(x, i: int) -> tuple:
    if isinstance(x, str):
        return x, None
    if isinstance(x, (list, tuple)) and len(x) == 2 and isinstance(x[0], str):
        return x[0], x[1]
    raise TypeError(f"texts[{i}] must be a str or a (text, fields) pair, not {type(x).__name__}")


def findings_many(detector, texts, channel: str = "prompt", *, workers: int | None = None,
                  deadline: float | None = None) -> list:
    items = [_item(x, i) for i, x in enumerate(texts)]
    if workers is None:
        workers = min(len(items), os.cpu_count() or 1) if free_threaded() else 1
    if workers < 1:
        raise ValueError("workers must be 1 or more")
    out: list = [None] * len(items)
    done: list = []
    halt = threading.Event()   # past the deadline: a text that has not started stays None
    stops: list = []

    def run(i: int) -> None:
        if halt.is_set() or (deadline is not None and time.monotonic() >= deadline):
            halt.set()
            return
        text, fields = items[i]
        try:
            out[i] = detector.findings(text, channel, fields=fields, deadline=deadline)
        except ScanIncomplete as e:
            out[i] = list(e.findings)
            stops.append(e.reason)
            halt.set()
            return
        except BaseException:
            halt.set()   # the other texts stop too; the error reaches the caller
            raise
        done.append(i)

    if workers == 1 or len(items) < 2:
        for i in range(len(items)):
            run(i)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(contextvars.copy_context().run, run, i) for i in range(len(items))]
            for f in futures:
                f.result()   # an error of a scan reaches the caller, as from findings()
    if halt.is_set():
        raise ScanIncomplete(out, stops[0] if stops else "deadline", sorted(done))
    return out
