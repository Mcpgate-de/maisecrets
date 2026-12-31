"""JSON state files of the maisecrets home, for the modules that keep one: a read that only looks, a read before a write
(a file that cannot be read now is never taken for an empty one), and a lock whose wait ends at a deadline."""
from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from .vault import HOME

DIR = HOME / "vault-refs"


def _read_json(path: Path) -> dict | None:
    """For a look only. None: absent, damaged, or not readable now."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_again(path: Path, seconds: float, deadline: float | None = None) -> str:
    """The text of a file; a file that is there and cannot be read (Windows refuses a file that another process
    holds) is tried again for these seconds, never past the deadline."""
    last = time.monotonic() + seconds
    last = last if deadline is None else min(last, deadline)
    while True:
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except OSError:
            if time.monotonic() + 0.02 > last:
                raise
            time.sleep(0.02)


def _read_or_raise(path: Path, deadline: float | None = None) -> dict:
    """The file's data, {} only for a file that is absent (or damaged: the data is gone). A file that cannot be read
    now still holds its data: {} before a write would overwrite it (a lost first sighting let an old token get
    another person's value, #201), and {} for the values to mask would show them. After 0.5 s of tries, or at the
    deadline, the error goes to the caller."""
    try:
        data = json.loads(_read_again(path, 0.5, deadline))
    except (FileNotFoundError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


@contextlib.contextmanager
def _bounded(lock, deadline: float | None):
    """`with lock`, with a wait that ends at the deadline (time.monotonic) of the step at the latest: the lock's own
    wait (6 s) is longer than the budget of a hook step. A lock this process holds already is entered at once.
    Raises LockTimeout as the lock does. Without a deadline, the lock as it is."""
    if deadline is None or lock.held_here():
        with lock:
            yield lock
        return
    # the wait of this call only, as an argument: a shared attribute was overwritten by a second waiter
    lock.enter(max(0.0, min(type(lock).LOCK_DEADLINE, deadline - time.monotonic())))
    try:
        yield lock
    finally:
        lock.__exit__(None, None, None)


def _part(data: dict, key: str) -> dict:
    """data[key], a new dict when it is absent or damaged."""
    if not isinstance(data.get(key), dict):
        data[key] = {}
    return data[key]
