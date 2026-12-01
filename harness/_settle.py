"""The end of a turn of the interactive client in a pty harness (screen.py, hint_screen.py, band_screen.py).
"""
from __future__ import annotations

import time
from pathlib import Path

# A turn ends when the client is idle: its spinner redraws the screen while a request or a hook runs, so the turn is
# over once the expected thing exists and then no byte came for QUIET s. The old fixed wait stays as the upper limit:
# a turn that never gets idle waits as long as before, and every check after it reads the screen as before (#122).
QUIET = 2.0


def settle(pump, limit: float, ready=lambda: True, quiet: float = QUIET) -> bool:
    """Pump the terminal until `ready()`, then `quiet` s without output after it, at most `limit` s. True when it got
    there."""
    end = time.time() + limit
    calm = time.time()
    seen = False
    while time.time() < end:
        got = pump(0.1)
        if got is None:
            return False      # the client ended: nothing more comes
        if got:
            calm = time.time()
        if not seen and ready():
            # the quiet counts from here: a request file exists before its answer reaches the client
            seen, calm = True, time.time()
        if seen and time.time() - calm >= quiet:
            return True
    return False


def requests_in(out: Path):
    """The count of model requests that the fake upstream wrote."""
    return lambda: len(list(out.glob("request_*.json")))
