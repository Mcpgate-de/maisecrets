"""Where the time of a hook went, in closed stages (#120), and the watchdog's helpers that hooks.py keeps here.

A watchdog timeout said only "it took longer than 7s". A direct measurement at a load of 40 gave 0.2 s for the whole
process, so the time went to a step that waits, and nothing said which. Each stage below adds its wall time in the
main thread of the hook process; the watchdog reads the sums at its moment (a stage that still runs counts up to that
moment) and names the slowest stage in its answer and in its incident marker. Closed names and numbers only: no text,
no path, no value.

`start` runs from the first line of hooks/dispatch.py to hooks.main: the import of maisecrets. The interpreter's own
start and the probe of run.sh come before it and are not counted. `other` is the rest of the whole time.
"""
from __future__ import annotations

import contextlib
import os
import threading
import time

STAGES = ("start", "lock", "store", "transcript", "rules", "names", "other")
LABELS = {"start": "the start of maisecrets (Python imports)", "lock": "the wait for the lock of the maisecrets store",
          "store": "the store (the keychain or the encrypted file)", "transcript": "the session transcript",
          "rules": "the detection rules", "names": "the name service", "other": "work outside the measured stages"}
MAX_DS = 9999                       # tenths of a second: the closed number of a record

# (seconds per stage, the stages that run: (stage, began, time of finished inner stages), outer first). Main thread
# only. Each change replaces the whole state with one store, so a reader (the SIGALRM handler, which can run between
# two lines of timed(), or the watchdog thread) sees the state before or after a change, never half of one
_STATE = {"v": ({s: 0.0 for s in STAGES}, ())}
_BEGAN = {"process": None, "main": None, "version": None}


def begin(process_began: float | None) -> None:
    """hooks.main starts: `process_began` is the time.perf_counter() of dispatch.py's first line (None without it)."""
    now = time.perf_counter()
    spent = {s: 0.0 for s in STAGES}
    _BEGAN["main"] = now
    if isinstance(process_began, float) and process_began <= now:
        _BEGAN["process"] = process_began
        spent["start"] = now - process_began
    else:
        _BEGAN["process"] = None
    _STATE["v"] = (spent, ())
    _BEGAN["version"] = None
    from . import notification_pass
    notification_pass._VERDICT["v"] = None      # one verdict per hook run


def read_version() -> None:
    """Read the version of this copy now, under the watchdog: an update can replace the plugin folder before the
    watchdog's thread writes its marker."""
    try:
        from .events import plugin_version
        _BEGAN["version"] = plugin_version()
    except Exception:  # noqa: BLE001 - the marker then carries no numbers
        _BEGAN["version"] = None


def version() -> str | None:
    """The version of the copy that runs this hook, as read at its start."""
    return _BEGAN["version"]


@contextlib.contextmanager
def timed(stage: str):
    """The wall time of the block counts for `stage`, less the time of the stages inside it. The main thread only:
    a thread of its own runs beside the hook, and its time is no part of the hook's wait."""
    if _BEGAN["main"] is None or threading.current_thread() is not threading.main_thread():
        yield
        return
    began = time.perf_counter()
    spent, stack = _STATE["v"]
    depth = len(stack)
    _STATE["v"] = (spent, stack + ((stage, began, 0.0),))
    try:
        yield
    finally:
        took = time.perf_counter() - began
        spent, stack = _STATE["v"]
        inner = stack[depth][2] if len(stack) > depth and stack[depth][1] == began else 0.0
        spent = dict(spent)
        spent[stage] = spent.get(stage, 0.0) + max(0.0, took - inner)
        stack = stack[:depth]
        if stack:
            outer = stack[-1]
            stack = stack[:-1] + ((outer[0], outer[1], outer[2] + took),)
        _STATE["v"] = (spent, stack)


def watch(module, names: tuple, stage: str) -> None:
    """Count each call of module.<name> for `stage` (the detection core is at its release size limit, so its calls are
    timed from here). Once per function: a second call does not wrap it again."""
    for name in names:
        fn = getattr(module, name, None)
        if fn is None or getattr(fn, "_hook_stage", None):
            continue

        def wrapped(*a, _fn=fn, **k):
            with timed(stage):
                return _fn(*a, **k)
        wrapped._hook_stage = stage
        wrapped.__wrapped__ = fn
        wrapped.__doc__ = fn.__doc__
        setattr(module, name, wrapped)


def snapshot(now: float | None = None) -> dict:
    """Seconds per stage up to `now`, the stages that still run included, and "other" for the rest. No lock: the
    SIGALRM handler runs it in the main thread, which may be inside timed() at that moment; it reads the one state
    that timed() replaces whole."""
    now = time.perf_counter() if now is None else now
    spent, stack = _STATE["v"]
    spent = dict(spent)
    for i, (stage, began, inner) in enumerate(stack):
        end = stack[i + 1][1] if i + 1 < len(stack) else now
        spent[stage] = spent.get(stage, 0.0) + max(0.0, end - began - inner)
    first = _BEGAN["process"] if _BEGAN["process"] is not None else _BEGAN["main"]
    total = max(0.0, now - first) if first is not None else 0.0
    spent["other"] = max(0.0, total - sum(v for k, v in spent.items() if k != "other"))
    spent["_total"] = total
    return spent


def slowest(now: float | None = None) -> tuple:
    """(stage, its tenths of a second, the tenths of the whole time). Never raises."""
    try:
        spent = snapshot(now)
        total = spent.pop("_total")
        # the watchdog's clock starts after `start`: the slowest stage is one inside its window
        stage = max((s for s in STAGES if s != "start"), key=lambda s: spent.get(s, 0.0))
        return stage, _ds(spent[stage]), _ds(total)
    except Exception:  # noqa: BLE001 - the answer must come; it then names no stage
        return "other", 0, 0


def _ds(seconds: float) -> int:
    return max(0, min(MAX_DS, int(round(seconds * 10))))


def timeout_why(seconds: float, stage: str, ds: int, total_ds: int) -> str:
    """The reason of a watchdog answer: the limit, the slowest stage in it and its time, and the start before it when
    that took half a second or more (the record keeps total_ds too)."""
    before = _STATE["v"][0].get("start", 0.0)     # fixed at begin(): the time before the watchdog's clock
    return (f"it took longer than {seconds:.0f}s (the computer may be busy). Of that time, {ds / 10:.1f} s went to "
            f"{LABELS.get(stage, LABELS['other'])}."
            + (f" Before it, {before:.1f} s went to {LABELS['start']}." if before >= 0.5 else ""))


# --- the watchdog's helpers, moved out of hooks.py (its release size limit); hooks.py imports them again ---

_TEST_WATCHDOG_MAX = 6.0   # below the shortest client timeout (10 s, hooks/hooks.json) with room for the answer


def test_watchdog_seconds(default: float) -> float:
    """The watchdog time, shortened only for the tests. MAISECRETS_TEST_WATCHDOG counts only when the test marker
    names the active home (tests/_isolate.py sets both), and only as a finite number above 0 and at most 6 s: an
    inherited environment cannot move the fail-closed answer past the client's timeout (codex review of 0.6.15)."""
    raw = os.environ.get("MAISECRETS_TEST_WATCHDOG")
    owned, home = os.environ.get("MAISECRETS_TEST_HOME_OWNED"), os.environ.get("MAISECRETS_HOME")
    if not (raw and owned and home) or os.path.realpath(owned) != os.path.realpath(home):
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    import math
    return value if math.isfinite(value) and 0 < value <= _TEST_WATCHDOG_MAX else default


# the typed text form: it works in a terminal, in the desktop app and in Cowork, with the mod and without it. The
# slash form is a command that only the person's own prompt may run, and with the mod its menu route refused it (#120)
REPORT_COMMAND = "maisecrets: report incident"


def incident_line(codex: bool, launcher: str) -> str:
    """The fixed line of every fail-closed answer: where the person finds a report they can read and send
    themselves (docs/DIAGNOSTICS.md, section 5). Codex shows no block reason of a typed form yet, so it names the
    terminal form."""
    if codex:
        return (f" maisecrets sent no report. Run {launcher} report incident in a terminal to see one you can read "
                "and send yourself.")
    return (f" maisecrets sent no report. Type {REPORT_COMMAND} as your prompt to see one you can read and send "
            "yourself.")


def prompt_again(codex: bool, launcher: str) -> str:
    """The last sentence of a prompt the hook could not check: the one next step when it comes again."""
    return " If this comes again, " + (f"run {launcher} report incident in a terminal to see a report you can send."
                                       if codex else f"type {REPORT_COMMAND} as your prompt to see a report you can "
                                                     "send.")


def arm_alarm(seconds: float, on_timeout, answering: dict):
    """The second watchdog, in the main thread: a SIGALRM timer whose handler gives the answer of the thread watchdog.
    A regex search holds the GIL for its whole run, so the thread watchdog cannot run while one backtracks; the
    client then ends the hook at its timeout, and that timeout lets the action through (measured on 0.6.14: a line
    of AWS key ids held a PostToolUse hook for 97 s). The `re` engine checks for signals while it runs, so the
    handler runs inside the search. Windows has no SIGALRM: there the thread watchdog stays alone, and a slow regex
    can still outrun it. Returns what disarm_alarm needs, or None."""
    import signal
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        return None

    def on_alarm(signum, frame) -> None:
        if not answering["v"]:                       # an answer in writing finishes; the thread watchdog stays
            on_timeout()
    try:
        before = signal.signal(signal.SIGALRM, on_alarm)
        signal.setitimer(signal.ITIMER_REAL, max(0.05, seconds))
    except (ValueError, OSError):
        return None
    return before


def disarm_alarm(before) -> None:
    if before is None:
        return
    import signal
    try:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
    except (ValueError, OSError):
        pass


def quarantine_running_rule(elapsed: float) -> None:
    """The watchdog answered after `elapsed` seconds. The rule of your own with the most time inside its regex is left
    out from the next call on, when that time is more than half of `elapsed`: then that rule held the hook. Else the
    time went to other work, and no rule is blamed: an agent could else take out one correct rule per call with a
    large output (Fable review, round 2; Opus review, round 3). Never raises."""
    try:
        from . import detect
        slowest_rule = detect.slowest_user_rule()
        if slowest_rule is not None and slowest_rule[1] > 0.5 * elapsed:
            from . import user_rules
            user_rules.note_slow(slowest_rule[0], slowest_rule[1] * 1000)
    except Exception:  # noqa: BLE001 - the answer is out; this only spares the next call
        pass
