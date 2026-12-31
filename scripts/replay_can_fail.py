#!/usr/bin/env python3
"""Replay every belief's proof: mutate the guarded code, run the owning tests, demand RED.

`beliefs/*.toml` names, per documented control, the tests that own it and one mutation
(file, find, replace) that removes the control. A test that stays green under that mutation
proves nothing about the control (docs/TESTING.md said "every control has a test that goes
red without it"; before this script that sentence was prose). Borrowed from the ai-gateway's
beliefs layer, cut to what a repository this size needs: no provenance vocabulary, no shards.

    python3 scripts/replay_can_fail.py             # every belief
    python3 scripts/replay_can_fail.py --belief X  # one
    python3 scripts/replay_can_fail.py --list
    python3 scripts/replay_can_fail.py --mod       # the beliefs whose tests are the mod's (*.test.ts)

A belief whose runners are tests of the Claude Code mod (`tests/<name>.test.ts::<test name>`) runs through
`claude plugin test`, which needs the client binary: the default run leaves those beliefs to `--mod`, which the
harness_claude job runs (its image has the binary), and says how many it left.

Each belief: the owning tests run once unmutated and must pass (a red baseline is not
evidence about the mutation; the mod's suite runs every *.test.ts at once, so when two or more beliefs of the
mod replay, one run of the unmutated tree before the first mutation serves the baseline of each of them), then the
file is mutated, the tests run again and must fail,
and the file is restored on every exit, signals included. With --jobs 1 the replay owns this
working tree for its length; with more (the default: one per CPU, up to 8, or
MAISECRETS_REPLAY_JOBS) each worker owns a private copy and runs one mutation at a time there. Three cases mutate
this tree with more jobs too: one mutation in all, or a temporary folder inside this tree (the whole replay runs
here); and a belief whose green run in a copy was red, skipped or broken (it replays here after the copies if its
green run is green here, with a warning on stderr; a timeout or a crash in a copy fails it with no replay here).
Never run it inside the test suite.
"""
from __future__ import annotations

import argparse
import enum
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import tomllib
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BELIEFS = ROOT / "beliefs"


def load() -> list[dict]:
    out = []
    for path in sorted(BELIEFS.glob("*.toml")):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        data["_path"] = path
        out.append(data)
    return out


def is_mod_test(test_id: str) -> bool:
    return test_id.partition("::")[0].endswith(".test.ts")


def is_mod_belief(belief: dict) -> bool:
    return any(is_mod_test(t) for t in belief["runner"])


def outcome_id(test_id: str) -> str:
    """The key of a test in the outcomes: the unittest id of a Python test, the runner id itself of a mod test."""
    return test_id if is_mod_test(test_id) else unittest_id(test_id)


def unittest_id(test_id: str) -> str:
    """tests/test_gates.py::Class::method -> tests.test_gates.Class.method"""
    file, _, rest = test_id.partition("::")
    module = file[:-3].replace("/", ".") if file.endswith(".py") else file.replace("/", ".")
    return module + ("." + rest.replace("::", ".") if rest else "")


# the longest one test run may take; then the runner and every process of its group are killed
RUN_TIMEOUT = 600
_CACHES: dict[str, str] = {}
_CACHES_LOCK = threading.Lock()


def _pyc_cache(root: Path) -> str:
    """The bytecode cache (PYTHONPYCACHEPREFIX) of every test run in one tree, made at the first run and kept until the
    replay ends.

    A run used to get an empty cache of its own, so each run compiled every module it imported again (0.2 to 0.4 s
    of a run of about 1 s, 2026-11-30). The replay changes one file at a time, the mutated one, and each write of it
    gets a time stamp that the file never had (_fresh_stamp), so no time-stamp .pyc of an earlier content looks
    current for it, in this cache or in the tree's __pycache__. A hash-based .pyc that a test writes
    without the check (unchecked-hash) is not covered; no test here writes one."""
    import atexit
    import tempfile
    key = str(root)
    with _CACHES_LOCK:
        if key not in _CACHES:
            cache = tempfile.mkdtemp(prefix="maisecrets-pyc-")
            atexit.register(shutil.rmtree, cache, True)
            _CACHES[key] = cache
        return _CACHES[key]


# the last stamp given to each path; one worker writes the files of its own tree copy
_GIVEN: dict[str, int] = {}


def _fresh_stamp(path: Path) -> int:
    """A time stamp in whole seconds that this file never had: later than now and than its own stamp, 2 s apart (a
    FAT file system keeps a time stamp in steps of 2 s). A time-stamp .pyc holds the whole seconds and the size of
    the source it was compiled from; a mutation of the same length written in the same second as an earlier compile
    matched it, and the tests ran the unmutated code and stayed green (2026-09-27).

    Each write of the replay, the mutation and the restore, gets one, so each stamp the file has is later than every
    stamp it had before, and no .pyc of an earlier content matches, whichever Python wrote it and wherever (a child
    started with -I ignores PYTHONPYCACHEPREFIX and writes into the tree's __pycache__). A .pyc that a process left
    behind by a test compiles from a stamp it saw and bytes it read a moment later matches no later stamp either. A
    stamp in the future, not in the past: an older content of a file in the working tree had a past stamp. After a
    replay in the working tree (--jobs 1) a mutated file keeps a stamp some minutes in the future; its content is
    the one it had."""
    import time
    try:
        own = int(path.stat().st_mtime)
    except FileNotFoundError:
        own = 0
    # and later than every stamp the replay gave this path: a file that a test removed has no stamp to read
    key = os.path.abspath(path)
    stamp = max(int(time.time()), own, _GIVEN.get(key, 0)) + 2
    _GIVEN[key] = stamp
    return stamp


_RUNNERS: set[int] = set()
# reentrant: _on_signal takes it in the main thread, which may hold it at that moment (a serial run)
_RUNNERS_LOCK = threading.RLock()
_STOP = threading.Event()


def _stop_all() -> None:
    """End the replay's test runs: no new run starts, and each running runner and its group are killed. A signal
    reaches only the main thread, and each runner has a session of its own (run_tests), so neither a SIGTERM of a
    cancelled job nor a Ctrl-C reaches a runner of a worker thread by itself."""
    _STOP.set()
    with _RUNNERS_LOCK:
        pids = list(_RUNNERS)
    for pid in pids:
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass


def _on_signal(signum, _frame):
    _stop_all()
    if signum == getattr(signal, "SIGINT", None):
        raise KeyboardInterrupt
    raise SystemExit(128 + signum)


def _group_alive(pgid: int) -> bool:
    """True while a process of the group ``pgid`` other than a zombie still runs."""
    if sys.platform.startswith("linux"):
        # a zombie keeps its group until its parent reaps it; in a container nobody may reap it
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/stat", encoding="utf-8", errors="replace") as fh:
                    fields = fh.read().rpartition(")")[2].split()
            except OSError:
                continue
            if len(fields) > 2 and fields[2] == str(pgid) and fields[0] != "Z":
                return True
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _left_behind(pgid: int, wait: float = 0.3) -> bool:
    """True when a process of the test run's group still runs ``wait`` seconds after the runner ended: a test left a
    child process behind. The replay waited a fixed 0.3 s after each run and then looked for files a process wrote
    into the run's bytecode cache; this returns as soon as the group is empty, which is the common case. A child that
    started a session of its own (setsid) is not in the group and is missed; outside Linux a zombie counts as
    running."""
    import time
    end = time.monotonic() + wait
    while _group_alive(pgid):
        if time.monotonic() >= end:
            return True
        time.sleep(0.02)
    return False


def run_tests(ids: list[str], root: Path = ROOT, belief: str = "") -> tuple[int, dict[str, str]]:
    """Run the owning tests once; return the verdict code and each test's outcome.

    Only a complete run gives a verdict, and only a report that fits its run (#276): an exit code of 0 or 1 that
    matches the outcomes, only known outcomes, and only the collected owning tests or a fixture of their class or
    module. Anything else is a crash. A run cut at RUN_TIMEOUT gives no verdict and runs no second time; its note
    names the test at the cut. A test that failed to load is "broken", also in a cut run.

    The runner starts in a process group of its own (POSIX), so a process a test left behind is found by its group.
    Every run of one tree shares one bytecode cache (_pyc_cache); each mutation has a time stamp of its own."""
    if any(is_mod_test(t) for t in ids):
        return run_mod_tests(ids, root)
    units = [unittest_id(t) for t in ids]
    run = _run_once(ids, root, belief)
    _LAST_RUN[str(root)] = run
    if run["collected"] is not None and run["collected"]["broken"]:
        return BROKEN, {u: "broken" for u in units}
    if run["timeout"]:
        return TIMED_OUT, {u: "timeout" for u in units}
    return _run_verdict(units, run)


_KNOWN = ("pass", "fail", "skip", "broken", "xfail", "xpass")


def _under(key: str, units: list) -> bool:
    return any(key == u or key.startswith(u + ".") for u in units)


def _owned(key: str, units: list, collected: set) -> bool:
    """A report key the replay asked for: a collected test or a subTest of one, a requested id with no test
    ("broken"), or a fixture of the class or module of a collected test, written "tearDownClass (tests.test_x.T)"."""
    # a subTest reports under its parent's id and its own label: "tests.test_x.T.test_a [0]"
    if key in collected or key in units or key.partition(" ")[0] in collected:
        return True
    m = re.fullmatch(r"(?:setUpClass|tearDownClass|setUpModule|tearDownModule) \(([\w.]+)\)", key)
    return bool(m) and any(c.startswith(m.group(1) + ".") for c in collected)


def _run_verdict(units: list, run: dict) -> tuple[int, dict]:
    """The verdict of a complete run from its report. A crash: a signal, no report or no list of collected tests, an
    exit code other than 0 and 1, an unknown outcome, a key the replay did not ask for, a requested or collected test
    without an outcome, exit code 1 with no failed, broken or unexpectedly passed test, exit code 0 with one."""
    outcomes, rc, collected = run["outcomes"], run["rc"], run["collected"]
    crash = CRASHED, {u: "crash" for u in units}
    if outcomes is None or collected is None or rc not in (0, 1):
        return crash
    ids = set(collected["ids"])
    if not all(isinstance(k, str) and v in _KNOWN and _owned(k, units, ids) for k, v in outcomes.items()):
        return crash
    if not all(any(_under(k, [u]) for k in outcomes) for u in units):
        return crash
    bad = any(v in ("fail", "broken", "xpass") for v in outcomes.values())
    if bad != (rc == 1):
        return crash
    if "broken" in outcomes.values():
        return BROKEN, outcomes
    if not all(c in outcomes for c in ids):
        return crash
    # a skipped owning test is no evidence either way: without git in the CI image the skill's
    # tests were skipped, the replay read the skip as green and failed C17 for the wrong reason,
    # and read it as "green before the mutation" too (2026-09-27). An expected failure, or a test marked so that
    # passes, is no evidence either (#276)
    if any(v in ("skip", "xfail", "xpass") for v in outcomes.values()):
        return SKIPPED, outcomes
    return (1 if "fail" in outcomes.values() else 0), outcomes


def _run_once(ids: list[str], root: Path, belief: str) -> dict:
    """One run of the runner: whether it was cut, its exit code, its report (None when it gave none or was ended by a
    signal) and its progress."""
    import json
    import tempfile
    posix = os.name == "posix"
    if _STOP.is_set():
        raise SystemExit("the replay was stopped")
    with tempfile.TemporaryDirectory(prefix="maisecrets-run-", ignore_cleanup_errors=True) as tmp:
        report = os.path.join(tmp, "outcomes.json")
        cmd = [sys.executable, str(root / "scripts" / "_run_tests_json.py"), report] + [unittest_id(t) for t in ids]
        env = dict(os.environ, PYTHONPYCACHEPREFIX=_pyc_cache(root))
        # the outcomes come from the report, not from the output; with pipes, a child that a test left behind holds
        # them open, and the replay waited until that child ended
        # the stop check, the start and the registration under one lock: a stop cannot fall between them (_stop_all)
        with _RUNNERS_LOCK:
            if _STOP.is_set():
                raise SystemExit("the replay was stopped")
            proc = subprocess.Popen(cmd, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
                                    start_new_session=posix)
            _RUNNERS.add(proc.pid)
        timed_out = False
        try:
            proc.wait(timeout=RUN_TIMEOUT)
        except subprocess.TimeoutExpired:
            # the run hangs (test_gates in !729): its group ends, it proves nothing, and the replay goes on with the
            # next belief; before, the exception ended the whole replay with no verdict for any belief (#122)
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL) if posix else proc.kill()
            except OSError:
                proc.kill()
            proc.wait()
        except BaseException:
            # a timeout, a SIGTERM of a cancelled job (restored_on_any_exit raises SystemExit), Ctrl-C: the whole
            # group, so no test runs on while the file is restored and the next run starts. The runner's own session
            # keeps it from a signal to the replay's group. On Windows only the runner, as before.
            try:
                os.killpg(proc.pid, signal.SIGKILL) if posix else proc.kill()
            except OSError:
                proc.kill()
            proc.wait()
            raise
        finally:
            with _RUNNERS_LOCK:
                _RUNNERS.discard(proc.pid)
        if posix and _left_behind(proc.pid):
            print(f"[WARN] {belief or ', '.join(ids)}: a process of its tests still ran after the test runner ended; "
                  "a test leaves a child process behind", file=sys.stderr, flush=True)
        rc = proc.returncode
        outcomes = None
        if not timed_out and rc is not None and rc >= 0:
            try:
                with open(report, encoding="utf-8") as fh:
                    outcomes = json.load(fh)
                if not isinstance(outcomes, dict):
                    outcomes = None
            except (OSError, ValueError):
                outcomes = None
        collected = _collected(report + ".collected")
        running, ended = _progress(report + ".progress")
    return {"rc": None if timed_out else rc, "timeout": timed_out, "limit": RUN_TIMEOUT, "lines": None, "tail": [],
            "what": "the Python tests", "outcomes": outcomes, "collected": collected, "running": running,
            "ended": ended}


def _collected(path: str) -> dict | None:
    """The runner's list of the concrete test ids and of the ids that failed to load; None when it is not there or
    not of that form."""
    import json
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not all(
            isinstance(data.get(k), list) and all(isinstance(i, str) for i in data[k]) for k in ("ids", "broken")):
        return None
    return {"ids": data["ids"], "broken": data["broken"]}


def _progress(path: str) -> tuple[str | None, int | None]:
    """The test that ran last and the count of tests that ended, from the runner's progress record."""
    import json
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    running, ended = data.get("running"), data.get("ended")
    return (running if isinstance(running, str) else None,
            ended if isinstance(ended, int) and not isinstance(ended, bool) else None)


SKIPPED = -1
BROKEN = -2
CRASHED = -3
TIMED_OUT = -4
_MOD_LINE = re.compile(r"^\((pass|fail|skip|todo)\) (.*?)(?: \[[0-9.]+m?s\])?$")


# the last test run in each tree: its exit code or its timeout, the count of test lines (mod), the end of its output
# (mod; the Python runner writes to /dev/null). A broken verdict names it, so a flake in CI says what happened (#122:
# c30 under load in !727, test_gates hung in !729)
_LAST_RUN: dict[str, dict] = {}


def _run_bounded(cmd: list[str], cwd: Path) -> tuple[str, str, int | None, bool]:
    """(stdout, stderr, exit code, timed out) of the mod's run, in a process group of its own: at RUN_TIMEOUT s, and on
    a stop of the replay, the group ends (a test child that started a session of its own is not in it; on Windows only
    the runner ends). The drain of the output after the kill waits at most 30 s and keeps what came."""
    posix = os.name == "posix"
    # a stop in the main thread (_stop_all) ends the runs of the worker threads too: it knows each runner's group. The
    # check, the start and the registration hold the lock together, so a stop cannot fall between them
    with _RUNNERS_LOCK:
        if _STOP.is_set():
            raise SystemExit("the replay was stopped")
        child = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 start_new_session=posix)
        _RUNNERS.add(child.pid)
    try:
        return _wait_bounded(child, posix)
    finally:
        with _RUNNERS_LOCK:
            _RUNNERS.discard(child.pid)


def _wait_bounded(child, posix: bool) -> tuple[str, str, int | None, bool]:
    def end_group() -> None:
        try:
            if posix and child.pid > 0:
                os.killpg(child.pid, signal.SIGKILL)
            else:
                child.kill()
        except OSError:
            child.kill()
    try:
        out, err = child.communicate(timeout=RUN_TIMEOUT)
        return out, err, child.returncode, False
    except subprocess.TimeoutExpired:
        end_group()
        try:
            out, err = child.communicate(timeout=30)
        except subprocess.TimeoutExpired as late:
            # a test child of its own session holds the pipes: keep what came, and stop waiting
            # TimeoutExpired holds bytes here, also with text=True
            out, err = _as_text(late.output), _as_text(late.stderr) + "\n(the output stayed open 30 s after the kill)"
        return _as_text(out), err if isinstance(err, str) else _as_text(err), None, True
    except BaseException:
        # a SIGTERM of a cancelled job, Ctrl-C: the run's own session keeps the signal from it, so end it here
        end_group()
        raise


def _as_text(b) -> str:
    return b.decode("utf-8", "replace") if isinstance(b, bytes) else (b or "")


def _tail(stream: str) -> list[str]:
    return [x.strip() for x in (stream or "").splitlines() if x.strip()][-6:]


def _masked(lines: list[str]) -> list[str]:
    """The lines with each finding of the detection core replaced by its type: the note goes to the CI log. Without the
    core (an import that fails), no line at all."""
    try:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from maisecrets import detect
        out = []
        for line in lines:
            for m in sorted(detect.scan(line), key=lambda m: -m.start):
                line = line[:m.start] + f"<{m.type}>" + line[m.end:]
            out.append(line)
        return out
    except Exception:  # noqa: BLE001 - no detector, no text
        return ["(output not shown: the detector did not load or failed)"]


def run_note(root: Path, ids: list[str], outcomes: dict[str, str], green: bool = False) -> str:
    """Why the owning tests have no outcome: the tests without one, and how the run that gave them ended: the shared
    green run of the mod (`green`), else the last run in `root`."""
    run = _LAST_RUN.get("green:" + str(root)) if green else _LAST_RUN.get(str(root))

    def of(kinds):
        return [t.partition("::")[2] or t for t in ids if outcomes.get(t, outcomes.get(outcome_id(t))) in kinds]
    # each missing outcome by its cause (#276): not collected or its class set-up failed, a run that crashed or was
    # ended by a signal or whose report does not fit it, a run cut at RUN_TIMEOUT
    parts = [f"{label}: {'; '.join(names)[:300]}" for label, names in (
        ("no outcome for", of(("broken", None))), ("no valid report for", of(("crash",))),
        ("no verdict for", of(("timeout",)))) if names]
    head = "; ".join(parts) or "no outcome for: "
    if run is None:
        return f" ({head}; no run recorded)"
    if run["timeout"]:
        told = f"{run.get('what', 'the run')} timed out after {run.get('limit', RUN_TIMEOUT)} s " \
               "(scripts/replay_can_fail.py RUN_TIMEOUT)"
        if "ended" in run:
            # from the runner's progress record and its list of the collected tests
            total = len(run["collected"]["ids"]) if run.get("collected") else None
            running, ended = run.get("running"), run.get("ended")
            told += f"; the test running at the cut: {running.rpartition('.')[2] if running else 'none'}"
            told += f"; tests that ended: {ended if ended is not None else 'unknown'}"
            if total is not None and ended is not None:
                told += f"; not started: {max(total - ended - (1 if running else 0), 0)}"
    else:
        told = f"{run.get('what', 'the run')} ended with exit code {run['rc']}"
    lines = "" if run.get("lines") is None else f", {run['lines']} test lines"
    tail = " | ".join(run["tail"])[-1500:]
    end = f"; end of its output: {tail}" if tail else ""
    return f" ({head}; {told}{lines}{end})"


def _green_suite(root: Path = ROOT) -> dict[str, str] | None:
    """The shared green run of the mod's suite in `root`; its record serves the notes of the baselines there, by root:
    two copies run their own green runs at the same time (round 3, L2)."""
    seen = mod_suite(root)
    if str(root) in _LAST_RUN:
        _LAST_RUN["green:" + str(root)] = _LAST_RUN[str(root)]
    return seen


class CutSuite(dict):
    """The outcomes of a run of the mod's suite that was cut at its timeout or by a signal: none. Its owning tests
    read as broken, as before, but a baseline knows it got no verdict (round 3, H1)."""


def mod_suite(root: Path = ROOT) -> dict[str, str] | None:
    """One run of the mod's tests (`claude plugin test`, every *.test.ts of the tree: 229 tests in about 40 s on the
    CI runner, 2026-11-30) and each test's outcome by its runner id, read from its line under its file's heading.
    None without the claude binary."""
    import shutil as _sh
    claude = _sh.which("claude")
    if claude is None:
        return None
    _LAST_RUN.pop(str(root), None)
    out, err, rc, timed_out = _run_bounded([claude, "plugin", "test", str(root)], root)
    lines = (out + "\n" + err).splitlines()
    _LAST_RUN[str(root)] = {"rc": rc, "timeout": timed_out, "limit": RUN_TIMEOUT, "what": "claude plugin test",
                            "lines": sum(bool(_MOD_LINE.match(x.rstrip())) for x in lines),
                            "tail": _masked(_tail(out) + _tail(err))}
    if timed_out or (rc is not None and rc < 0):
        return CutSuite()   # a run cut at its timeout or by a signal proves nothing: every owning test is "broken"
    seen: dict[str, str] = {}
    current = ""
    for line in lines:
        line = line.rstrip()
        if line.endswith(".test.ts:") and not line.startswith("("):
            current = line[:-1].strip()
            continue
        m = _MOD_LINE.match(line)
        if m and current:
            seen[f"{current}::{m.group(2)}"] = {"pass": "pass", "fail": "fail"}.get(m.group(1), "skip")
    return seen


def run_mod_tests(ids: list[str], root: Path = ROOT, suite: dict[str, str] | None = None) -> tuple[int, dict[str, str]]:
    """The outcome of each owning test of the mod: from `suite`, the outcomes of a run of the unmutated tree, or else
    from a run of its own (mod_suite). A test whose line is missing (renamed, or a file that did not load) is broken,
    not green."""
    seen = suite if suite is not None else mod_suite(root)
    if seen is None:
        return BROKEN, {t: "broken" for t in ids}
    outcomes = {t: seen.get(t, "broken") for t in ids}
    if "skip" in outcomes.values():
        return SKIPPED, outcomes
    if "broken" in outcomes.values():
        return BROKEN, outcomes
    return (1 if "fail" in outcomes.values() else 0), outcomes


def _text(path: Path) -> str:
    """A file's text as its bytes hold it: a CRLF file keeps its CRs, so the anchor is counted, the mutation written
    and the file restored on the same text, byte for byte (read_text would turn CRLF into LF)."""
    return path.read_bytes().decode("utf-8")


def in_line_ends_of(text: str, s: str) -> str:
    """`s` (an anchor or its replacement, written with LF) with the line ends of `text`: a file checked out with CRLF
    (hooks/run.cmd everywhere, every file on a Windows runner) holds its lines with CRLF, so a multi-line anchor with
    LF would not be found there."""
    return s.replace("\r\n", "\n").replace("\n", "\r\n") if "\r\n" in text else s


def anchor_count(text: str, find: str) -> int:
    """How often a proof's anchor stands in a file's text (_text), in the file's line ends."""
    return text.count(in_line_ends_of(text, find))


def _write_stamped(target: Path, data: bytes, mode: int | None = None) -> None:
    """Put ``data`` into ``target`` with a fresh time stamp (_fresh_stamp) in one step: written to a file beside it
    and renamed over it, so no process sees the new content under the stamp of the moment of the write. The file
    keeps its mode (a mutated shell script stays executable); a file that a test removed comes back."""
    import stat
    if mode is None:
        mode = stat.S_IMODE(target.stat().st_mode)
    tmp = target.with_name(f".{target.name}.replay-{os.getpid()}-{threading.get_ident()}")
    try:
        tmp.write_bytes(data)
        os.chmod(tmp, mode)
        stamp = _fresh_stamp(target)
        os.utime(tmp, (stamp, stamp))
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink()


@contextmanager
def restored_on_any_exit(target: Path, original: str):
    """Put the file back on every exit: a SIGTERM from a cancelled CI job would otherwise
    leave the mutation in the tree, indistinguishable from an edit. The restored file gets a fresh time stamp too."""
    import stat
    previous = {}
    mode = stat.S_IMODE(target.stat().st_mode)

    def put_back():
        # with the mode it had at the start: a test may have removed the file
        _write_stamped(target, original.encode("utf-8"), mode)
        # a .pyc of a mutation in the tree's own __pycache__ (a child started with -I) goes too: after a replay in the
        # working tree, an edit within the minutes the stamps run ahead could meet the stamp of a mutation
        if target.suffix == ".py":
            for pyc in (target.parent / "__pycache__").glob(f"{target.stem}.*.pyc"):
                try:
                    pyc.unlink()
                except OSError:
                    pass

    def restore_and_die(signum, _frame):
        put_back()
        signal.signal(signum, previous.get(signum, signal.SIG_DFL))
        raise SystemExit(128 + signum)
    # SIGHUP does not exist on Windows
    for sig in [getattr(signal, n) for n in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, n)]:
        try:
            previous[sig] = signal.signal(sig, restore_and_die)
        except (ValueError, OSError):
            pass
    try:
        yield
    finally:
        put_back()
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def proofs_of(belief: dict) -> list[dict]:
    """`[proof]` (a mechanism belief: one guard, one mutation) or `[[proof]]` (an invariant
    belief: one goal, a mutation per path to it)."""
    proof = belief["proof"]
    return proof if isinstance(proof, list) else [proof]


def is_invariant(belief: dict) -> bool:
    return belief.get("kind") == "invariant"


def _check_mutation(target: Path, mutated: str) -> str | None:
    # a mutation that breaks the syntax turns every test red for the wrong reason
    if target.suffix == ".py":
        try:
            compile(mutated, str(target), "exec")
        except SyntaxError as exc:
            return f"the mutation does not compile ({exc.msg}, line {exc.lineno}); a red proves nothing"
    if target.suffix in (".mjs", ".js", ".ts"):
        # a mutation that the module loader cannot parse makes every mod test fail for the wrong reason
        import shutil as _sh
        node = _sh.which("node")
        if node and target.suffix != ".ts":
            import os
            import tempfile
            fd, tmp = tempfile.mkstemp(suffix=target.suffix)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(mutated)
                r = subprocess.run([node, "--check", tmp], capture_output=True, text=True, timeout=60)
            finally:
                os.unlink(tmp)
            if r.returncode:
                return "the mutation does not parse (node --check); a red proves nothing"
    if target.suffix == ".json":
        import json
        try:
            json.loads(mutated)
        except ValueError as exc:
            return f"the mutation is not valid JSON ({exc}); a red proves nothing"
    return None


def _replay_one(belief: dict, proof: dict, root: Path = ROOT) -> tuple[bool, str, set[str]]:
    """Apply one mutation, run the owning tests, restore. Returns (red, why, the red test ids)."""
    target = root / proof["file"]
    original = _text(target)
    n = anchor_count(original, proof["find"])
    if n != 1:
        return False, f"anchor occurs {n} times in {proof['file']} (must be exactly once)", set()
    with restored_on_any_exit(target, original):
        mutated = original.replace(in_line_ends_of(original, proof["find"]),
                                   in_line_ends_of(original, proof["replace"]), 1)
        _write_stamped(target, mutated.encode("utf-8"))
        bad = _check_mutation(target, mutated)
        if bad:
            return False, bad, set()
        rc, outcomes = run_tests(belief["runner"], root, belief["belief"])
    if _text(target) != original:
        return False, "the file was not restored", set()
    if rc == SKIPPED:
        return False, ("an owning test was skipped or is an expected failure under the mutation; that is no "
                       "evidence"), set()
    if rc == BROKEN:
        return False, ("the mutation broke an import or a class set-up, so the owning tests did not run; "
                       "a red there proves nothing" + run_note(root, belief["runner"], outcomes)), set()
    if rc == CRASHED:
        return False, ("the test runner crashed, was ended by a signal or wrote a report that does not fit its run "
                       "under the mutation; a red there proves nothing" + run_note(root, belief["runner"], outcomes)),\
            set()
    if rc == TIMED_OUT:
        return False, ("the owning tests did not end in time under the mutation; a cut run is no evidence"
                       + run_note(root, belief["runner"], outcomes)), set()
    red = {tid for tid, o in outcomes.items() if o == "fail"}
    if rc == 0:
        return False, "the owning tests stayed GREEN under the mutation: they do not carry this belief", red
    if not red:   # a red needs a failed test, never an exit code alone (#276)
        return False, "no owning test failed under the mutation; no evidence", set()
    return True, "red", red


def _answered_by_green(belief: dict, green: dict[str, str] | None) -> bool:
    return green is not None and any(is_mod_test(t) for t in belief["runner"])


def _green_run(belief: dict, root: Path, green: dict[str, str] | None) -> tuple[int, dict[str, str], bool]:
    """The verdict code and the outcomes of the owning tests on the unmutated tree, and whether the run of the mod's
    suite was cut (CutSuite). The mod's suite runs every *.test.ts at once, so one run of the unmutated tree
    (`green`) answers the baseline of every belief of the mod: each belief ran the same 229 tests again, 36 runs of
    about 40 s in the harness_claude job (#122)."""
    if any(is_mod_test(t) for t in belief["runner"]):
        suite = green if green is not None else mod_suite(root)
        return (*run_mod_tests(belief["runner"], root, suite=suite), isinstance(suite, CutSuite)) \
            if suite is not None else (BROKEN, {t: "broken" for t in belief["runner"]}, False)
    return (*run_tests(belief["runner"], root, belief["belief"]), False)


def replay(belief: dict, root: Path = ROOT, green: dict[str, str] | None = None) -> tuple[bool, str]:
    why = _baseline(belief, root, green)
    if why is not None:
        return False, why
    return _mutations_here(belief, root)


def _mutations_here(belief: dict, root: Path) -> tuple[bool, str]:
    """replay() after its green run: each mutation in proof order, until the first that fails."""
    proofs = proofs_of(belief)
    killed: set[str] = set()
    for i, proof in enumerate(proofs, 1):
        ok, why, red = _replay_one(belief, proof, root)
        killed |= red
        if not ok:
            label = proof.get("path", f"mutation {i}")
            return False, (f"{label} ({proof['file']}): {why}" if len(proofs) > 1 else why)
    if is_invariant(belief):
        # a test that no mutation turns red proves nothing about the goal; it is ballast that
        # reads like coverage
        idle = [t for t in belief["runner"]
                if not any(k == outcome_id(t) or k.startswith(outcome_id(t) + ".") for k in killed)]
        if idle:
            return False, "no mutation turns these owning tests red: " + ", ".join(idle)
        return True, f"red under each of {len(proofs)} mutations, every owning test killed, green restored"
    return True, "red under the mutation, green restored"


_COPY_IGNORE = (".git", "__pycache__", ".ruff_cache", ".pytest_cache", "*.pyc", ".coverage*")


def _tree_copy(tmp: str, n: int) -> Path:
    """A private copy of the tree for one worker: a replay mutates files, so two replays in one
    tree would see each other's mutations. The copy has no .git; a belief whose tests need the
    repository history goes red at its baseline and says so."""
    dest = Path(tmp) / f"tree-{n}"
    shutil.copytree(ROOT, dest, ignore=shutil.ignore_patterns(*_COPY_IGNORE), symlinks=True)
    return dest


NO_VERDICT = "the owning tests gave no verdict before the mutation"


class NotGreen(enum.Enum):
    """How a green run failed. A run with NO_VERDICT (a timeout, a crash, a mod suite cut at its timeout or by a
    signal) fails its belief in any tree; a run that was only red, skipped or broken can depend on the copy (no .git),
    so the belief is tried in this tree (round 3, H2)."""
    NO_VERDICT = "no verdict"
    ORDINARY = "ordinary"


def _baseline(belief: dict, root: Path, green: dict[str, str] | None = None) -> str | None:
    """The checks of replay() before the first mutation; None when the mutations may run."""
    failed = _baseline_kind(belief, root, green)
    return None if failed is None else failed[1]


def _baseline_kind(belief: dict, root: Path, green: dict[str, str] | None = None) -> tuple[NotGreen, str] | None:
    """_baseline() with the kind of its failure."""
    for proof in proofs_of(belief):
        n = anchor_count(_text(root / proof["file"]), proof["find"])
        if n != 1:
            return NotGreen.ORDINARY, f"anchor occurs {n} times in {proof['file']} (must be exactly once)"
    first, seen, cut = _green_run(belief, root, green)
    if first == SKIPPED:
        return NotGreen.ORDINARY, "an owning test was skipped here (a missing tool?); a skip is no evidence"
    if first == BROKEN:
        return (NotGreen.NO_VERDICT if cut else NotGreen.ORDINARY,
                "an owning test cannot run here (an import or a class set-up fails); no evidence"
                + run_note(root, belief["runner"], seen, green=_answered_by_green(belief, green)))
    if first in (CRASHED, TIMED_OUT):
        cause = "a crash" if first == CRASHED else "a timeout"
        return NotGreen.NO_VERDICT, (NO_VERDICT + " (" + cause + "); no evidence"
                                     + run_note(root, belief["runner"], seen, green=_answered_by_green(belief, green)))
    if first != 0:
        return NotGreen.ORDINARY, "the owning tests are red before the mutation; no evidence"
    return None


def _verdict(belief: dict, results: list[tuple[bool, str, set[str]]]) -> tuple[bool, str]:
    """replay()'s answer from the results of each mutation, in proof order: the first that failed decides."""
    proofs = proofs_of(belief)
    killed: set[str] = set()
    for i, (proof, (ok, why, red)) in enumerate(zip(proofs, results), 1):
        killed |= red
        if not ok:
            label = proof.get("path", f"mutation {i}")
            return False, (f"{label} ({proof['file']}): {why}" if len(proofs) > 1 else why)
    if is_invariant(belief):
        idle = [t for t in belief["runner"]
                if not any(k == outcome_id(t) or k.startswith(outcome_id(t) + ".") for k in killed)]
        if idle:
            return False, "no mutation turns these owning tests red: " + ", ".join(idle)
        return True, f"red under each of {len(proofs)} mutations, every owning test killed, green restored"
    return True, "red under the mutation, green restored"


def _serial(beliefs: list[dict], jobs: int) -> bool:
    """True when the replay runs in this tree, one mutation after the other: one job, or one mutation in all. One
    belief with many mutations used to run here too, whatever --jobs said: c1-a-long-run-after-a-label-scans-in-linear-
    time (31 mutations) took 28 min alone in CI job 19304728940. A temporary folder inside this tree (TMPDIR=$PWD/tmp)
    keeps it here too: a copy of the tree into it would copy itself."""
    return jobs <= 1 or sum(len(proofs_of(b)) for b in beliefs) <= 1 or _temp_in_tree()


def _temp_in_tree() -> bool:
    import tempfile
    tmp, root = Path(tempfile.gettempdir()).resolve(), ROOT.resolve()
    return tmp == root or root in tmp.parents


def _here_green(cache: list, belief: dict) -> dict[str, str] | None:
    """For a belief of the mod: one green run of the mod's suite in this tree, the same for every belief that
    replays here, as with one job; run at the first of them only."""
    if not is_mod_belief(belief):
        return None
    if not cache:
        cache.append(_green_suite(ROOT))
    return cache[0]


def _raised_first(results: list[tuple[str, object]]) -> BaseException | None:
    """The exception of a mutation that raised before any mutation failed, in proof order; a copy that was not green
    does not hide it (round 2, H1)."""
    for tag, value in results:
        if tag == "raised":
            return value
        if tag == "done" and not value[0]:
            return None
    return None


def _resolve(belief: dict, results: list[tuple[str, object]]) -> tuple[bool, str]:
    """_verdict() over the tagged results of the mutations, in proof order: a mutation that raised raises here, unless
    an earlier mutation failed first, as replay() stops at its first failure (Gate A review, M3)."""
    plain = []
    for tag, value in results:
        if tag == "raised":
            raise value
        plain.append(value)
        if not value[0]:
            break
    return _verdict(belief, plain)


def replay_all(beliefs: list[dict], jobs: int) -> list[tuple[dict, bool, str]]:
    """The replay of every belief. With one job (or one mutation in all, or a temporary folder inside this tree) it
    runs in this tree, as it did before; with more, every worker owns a copy, and each task (a mutation, or the green
    run and the mutation of a belief with one) runs in the copy of its worker, so two mutations of the same file never
    meet. A belief whose green run in a copy was red, skipped or broken replays in this tree after the copies if it
    is green here, with a warning on stderr; a timeout or a crash in any copy fails it.

    With more than one job the work is split finer than a belief: first every belief's green run, then every
    mutation on its own, the costliest first (by the time of its green run; a belief of the mod whose baseline the
    shared run answered shows about 0 s, and its mutations, each a run of the whole suite, keep their order). One
    belief with 17 mutations held a
    worker for 612 s while the others waited (2026-11-01). The answer is replay()'s: the same checks, and the first
    mutation in proof order that failed decides.

    A copy runs the mutations of a belief only after the belief's tests were green in that copy: a test can leave
    state in its tree at the green run (Gate A review, B1). For the mod, one green run of its suite in each copy
    serves the baselines of the mod's beliefs in that copy (round 2, B1). A belief that is not green in a copy
    replays in this tree after the copies, as with one job: a copy has no .git (Gate A review, H1). A copy whose
    mutation raised or was not restored is dropped, and a fresh copy takes its place (round 2, H1)."""
    # every tree is unmutated here: one run of the mod's suite serves the baseline of each belief of the mod
    many_mod = sum(is_mod_belief(b) for b in beliefs) > 1
    if _serial(beliefs, jobs):
        if jobs > 1 and sum(len(proofs_of(b)) for b in beliefs) > 1:
            print("the temporary folder is inside this tree; the replay runs here, one mutation after the other",
                  file=sys.stderr, flush=True)
        green = _green_suite(ROOT) if many_mod else None
        return [(b, *replay(b, ROOT, green=green)) for b in beliefs]
    import itertools
    import queue
    import tempfile
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    jobs = min(jobs, sum(len(proofs_of(b)) for b in beliefs))
    with tempfile.TemporaryDirectory(prefix="maisecrets-replay-") as tmp:
        roots: queue.Queue = queue.Queue()
        for n in range(jobs):
            roots.put(_tree_copy(tmp, n))
        spare = itertools.count(jobs)
        lock = threading.Lock()
        green_in: dict[Path, set[str]] = {}   # per copy: the beliefs whose tests were green there
        suites: dict[Path, dict[str, str] | None] = {}   # per copy: the green run of the mod's suite there
        dirty: set[Path] = set()   # copies whose mutated file was not restored

        def fresh_copy() -> None:
            # an exception may have cut the restore: the copy may hold a mutation, so a fresh one replaces it
            if _STOP.is_set():
                roots.put(None)   # the replay stops: no new copy, and a waiting worker ends
                return
            try:
                roots.put(_tree_copy(tmp, next(spare)))
            except BaseException:
                roots.put(None)
                raise

        def in_a_tree(fn, *args):
            root = roots.get()
            if root is None:   # no fresh copy could be made, or the replay stops; it cannot go on
                roots.put(None)
                raise RuntimeError("no copy of the tree is left to replay in")
            try:
                out = fn(*args, root)
            except Exception:
                fresh_copy()
                raise
            except BaseException:   # a stop or Ctrl-C: no copy is made (Opus round 3, LOW-1)
                roots.put(None)
                raise
            if root in dirty:
                fresh_copy()
            else:
                roots.put(root)
            return out

        def green_here(bel: dict, root: Path) -> tuple[NotGreen, str] | None:
            suite = None
            if many_mod and is_mod_belief(bel):
                if root not in suites:
                    suites[root] = _green_suite(root)   # one worker holds a copy at a time
                suite = suites[root]
            failed = _baseline_kind(bel, root, suite)
            if failed is None:
                with lock:
                    green_in.setdefault(root, set()).add(id(bel))
            return failed

        def baseline(b: dict) -> tuple[tuple[NotGreen, str] | None, float]:
            t0 = time.monotonic()
            return in_a_tree(green_here, b), time.monotonic() - t0

        def mutate(bel: dict, proof: dict, root: Path) -> tuple[str, object]:
            if id(bel) not in green_in.get(root, ()):
                failed = green_here(bel, root)
                if failed is not None:
                    return "not green", failed
            result = _replay_one(bel, proof, root)
            if result[1] == "the file was not restored":
                with lock:
                    dirty.add(root)
            return "done", result

        def mutation(task: tuple) -> tuple[str, object]:
            _bi, _pi, bel, proof = task
            try:
                return in_a_tree(mutate, bel, proof)
            except Exception as exc:   # a stop is a SystemExit and ends the replay at once
                return "raised", exc

        # a belief with one mutation runs its green run and its mutation as one task in one copy, so it costs no more
        # runs than serially; only a belief with several mutations runs its green run first, once in each copy that
        # takes one of its mutations (round 2, MEDIUM-1: a green run per copy for every belief added 19 to 42 % runs)
        # results by (belief index, proof index): two beliefs may share one proof dict (round 3, H3)
        index = list(range(len(beliefs)))
        order = sorted(index, key=lambda i: -len(proofs_of(beliefs[i])) * len(beliefs[i]["runner"]))
        many = [i for i in order if len(proofs_of(beliefs[i])) > 1]
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            base = dict(zip(many, pool.map(baseline, [beliefs[i] for i in many])))
            for i in order:
                base.setdefault(i, (None, 0.0))
            tasks = [(i, j, beliefs[i], p) for i in order if base[i][0] is None
                     for j, p in enumerate(proofs_of(beliefs[i]))]
            tasks.sort(key=lambda t: -base[t[0]][1])   # stable: the beliefs with one mutation keep their order
            done = dict(zip(((t[0], t[1]) for t in tasks), pool.map(mutation, tasks)))
        out = []
        here_green: list = []   # one green run of the mod's suite in this tree serves every fallback, as serially
        for i, b in enumerate(beliefs):
            results = [] if base[i][0] is not None else [done[(i, j)] for j in range(len(proofs_of(b)))]
            not_green = [base[i][0]] if not results else [v for tag, v in results if tag == "not green"]
            if not_green:
                raised = _raised_first(results)
                if raised is not None:
                    raise raised
                cut = [why for kind, why in not_green if kind is NotGreen.NO_VERDICT]
                if cut:
                    # a timeout or a crash in any copy fails the belief, as serially; a replay here repeated each
                    # timeout one after the other (round 2, HIGH-1); every copy counts, not the first (round 3, H2)
                    ok, why = False, cut[0]
                elif (why := _baseline(b, ROOT, _here_green(here_green, b) if many_mod else None)) is not None:
                    ok = False   # not green here either: serially it failed here too
                else:
                    print(f"{b['belief']} is not green in a copy of the tree but green here; it replays here, in this "
                          "working tree", file=sys.stderr, flush=True)
                    ok, why = _mutations_here(b, ROOT)
            else:
                ok, why = _resolve(b, results)
            with lock:
                print(f"[{'OK ' if ok else 'FAIL'}] {b['belief']}: {why}", flush=True)
            out.append((b, ok, why))
        return out


def default_jobs() -> int:
    """MAISECRETS_REPLAY_JOBS, else one per usable CPU up to 8 (the cgroup quota, not the host: _cpus.py). Each job is
    one test process at a time."""
    import os
    env = os.environ.get("MAISECRETS_REPLAY_JOBS", "")
    if env.isdigit() and int(env) > 0:
        return int(env)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import _cpus
    return max(1, min(8, _cpus.usable()))


def _selected(beliefs: list[dict], base: str, kind: str, population: list[dict]) -> list[dict]:
    """The beliefs of the selection M1+ (scripts/replay_select.py), with the reason of each in the log. ``population``:
    every belief, of both kinds, whose mutated file can touch a control."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import replay_select
    try:
        changed = replay_select.changed_files(base, ROOT)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"selection M1+: every belief: no list of the changes since {base[:12]} ({type(exc).__name__})",
              flush=True)
        return beliefs
    chosen, why, every = replay_select.select(beliefs, changed, ROOT, population)
    if every:
        print(f"selection M1+: every {kind} belief ({len(beliefs)}): {every}", flush=True)
        return beliefs
    print(f"selection M1+: {len(chosen)} of {len(beliefs)} {kind} beliefs; {len(changed)} file(s) changed since "
          f"{base[:12]}")
    for line in replay_select.capped(population, set(changed)):
        print(f"  {line}")
    for b in chosen:
        print(f"  {b['belief']}: {'; '.join(why[b['belief']])}")
    # at once: a job that is cancelled or times out keeps its log only up to the last flush
    sys.stdout.flush()
    return chosen


def _write_scope(path: str, kind: str, ran: int, of: int, full: bool) -> None:
    """The scope of this run for scripts/ci_reuse.py: a partial replay is no pass of the tree, and main must not
    reuse it."""
    import json
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"kind": kind, "full": full, "beliefs": ran, "of": of, "sha": head}, fh)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--belief")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--jobs", type=int, default=None, help="parallel workers (default: one per usable CPU, up to 8)")
    ap.add_argument("--mod", action="store_true", help="only the beliefs whose tests are the mod's (*.test.ts)")
    ap.add_argument("--changed-since", metavar="SHA",
                    help="only the beliefs that the changes since SHA can touch (scripts/replay_select.py, a merge "
                         "request into next); every belief when git cannot tell")
    ap.add_argument("--scope-file", metavar="PATH",
                    help="write whether this run replayed every belief of its kind; scripts/ci_reuse.py records the "
                         "job only after a full run")
    args = ap.parse_args(argv)
    previous = {}
    _STOP.clear()
    if os.name == "posix" and threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            previous[sig] = signal.signal(sig, _on_signal)
    try:
        return _main(args)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _main(args) -> int:
    beliefs = population = load()
    left = []
    if args.belief:
        beliefs = [b for b in beliefs if b["belief"] == args.belief]
        if not beliefs:
            print(f"no belief named {args.belief}")
            return 2
    elif args.mod:
        beliefs = [b for b in beliefs if is_mod_belief(b)]
    else:
        left = [b for b in beliefs if is_mod_belief(b)]
        beliefs = [b for b in beliefs if not is_mod_belief(b)]
    total = len(beliefs)
    if args.changed_since and not args.belief:
        beliefs = _selected(beliefs, args.changed_since, "mod" if args.mod else "Python", population)
    kind = "mod" if args.mod else "python"
    full = not args.belief and len(beliefs) == total
    if args.list:
        for b in beliefs:
            files = ", ".join(sorted({p["file"] for p in proofs_of(b)}))
            print(f"{b['belief']:<55} {b['control']:<12} {files}")
        return 0
    if not beliefs and total and args.changed_since:
        print("no belief to replay: the change touches no file a belief names (the full replay runs on main and "
              "every night on next)")
        if args.scope_file:
            _write_scope(args.scope_file, kind, 0, total, full=False)
        return 0
    if not beliefs:
        print("no beliefs found; nothing was proven")
        return 1
    jobs = args.jobs if args.jobs is not None else default_jobs()
    results = replay_all(beliefs, jobs)
    failures = sum(not ok for _b, ok, _why in results)
    if _serial(beliefs, jobs):
        for b, ok, why in results:
            print(f"[{'OK ' if ok else 'FAIL'}] {b['belief']}: {why}")
    elif len(beliefs) > 1:   # one belief: its line above is the whole answer, as with one job
        for b, ok, why in results:
            if not ok:
                print(f"failed: {b['belief']}: {why}")
    print(f"{len(beliefs) - failures} of {len(beliefs)} beliefs proven; failures: {failures} ({jobs} job(s))")
    if left:
        print(f"{len(left)} belief(s) of the mod left to --mod, which needs the claude binary (the harness_claude job)")
    if args.scope_file:
        # after the run: the scope says what ran and was proven, not what was meant to run
        _write_scope(args.scope_file, kind, len(beliefs), total, full=full and not failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
