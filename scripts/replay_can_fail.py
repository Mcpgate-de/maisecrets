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
MAISECRETS_REPLAY_JOBS) each worker replays in a private copy and this tree is never mutated.
Never run it inside the test suite.
"""
from __future__ import annotations

import argparse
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
    """Run the owning tests once; return the exit code and each test's outcome.

    The runner starts in a process group of its own (POSIX), so a process a test left behind is found by its group.
    Every run of one tree shares one bytecode cache (_pyc_cache); each mutation has a time stamp of its own."""
    import json
    import tempfile
    if any(is_mod_test(t) for t in ids):
        return run_mod_tests(ids, root)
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
        _LAST_RUN[str(root)] = {"rc": None if timed_out else rc, "timeout": timed_out, "limit": RUN_TIMEOUT,
                                "lines": None, "tail": [], "what": "the Python tests"}
        try:
            if timed_out or (rc is not None and rc < 0):
                # cut at its timeout or ended by a signal: a report it wrote before proves nothing
                raise ValueError("a cut run proves nothing")
            with open(report, encoding="utf-8") as fh:
                outcomes = json.load(fh)
        except (OSError, ValueError):
            # the runner itself died (the mutation broke an import), or it was cut; every test counts as broken
            outcomes = {unittest_id(t): "broken" for t in ids}
    # a skipped owning test is no evidence either way: without git in the CI image the skill's
    # tests were skipped, the replay read the skip as green and failed C17 for the wrong reason,
    # and read it as "green before the mutation" too (2026-09-27)
    if "skip" in outcomes.values():
        return SKIPPED, outcomes
    if "broken" in outcomes.values():
        return BROKEN, outcomes
    return (1 if "fail" in outcomes.values() or proc.returncode else 0), outcomes


SKIPPED = -1
BROKEN = -2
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
    run = _LAST_RUN.get("green") if green else _LAST_RUN.get(str(root))
    missing = [t.partition("::")[2] or t for t in ids
               if outcomes.get(t, outcomes.get(outcome_id(t))) in ("broken", None)]
    if run is None:
        return f" (no outcome for: {'; '.join(missing)[:300]}; no run recorded)"
    limit = run.get("limit", RUN_TIMEOUT)
    how = (f"timed out after {limit} s (scripts/replay_can_fail.py RUN_TIMEOUT)" if run["timeout"]
           else f"ended with exit code {run['rc']}")
    lines = "" if run.get("lines") is None else f", {run['lines']} test lines"
    tail = " | ".join(run["tail"])[-1500:]
    end = f"; end of its output: {tail}" if tail else ""
    return f" (no outcome for: {'; '.join(missing)[:300]}; {run.get('what', 'the run')} {how}{lines}{end})"


def _green_suite(root: Path = ROOT) -> dict[str, str] | None:
    """The shared green run of the mod's suite; its record serves the notes of the baselines in every tree."""
    seen = mod_suite(root)
    if str(root) in _LAST_RUN:
        _LAST_RUN["green"] = _LAST_RUN[str(root)]
    return seen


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
        return {}     # a run cut at its timeout or by a signal proves nothing: every owning test is "broken"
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
        return False, "an owning test was skipped under the mutation; a skip is no evidence", set()
    if rc == BROKEN:
        return False, ("the mutation broke an import or a class set-up, so the owning tests did not run; "
                       "a red there proves nothing" + run_note(root, belief["runner"], outcomes)), set()
    red = {tid for tid, o in outcomes.items() if o == "fail"}
    if rc == 0:
        return False, "the owning tests stayed GREEN under the mutation: they do not carry this belief", red
    return True, "red", red


def _answered_by_green(belief: dict, green: dict[str, str] | None) -> bool:
    return green is not None and any(is_mod_test(t) for t in belief["runner"])


def _green_run(belief: dict, root: Path, green: dict[str, str] | None) -> int:
    """The exit code of the owning tests on the unmutated tree. The mod's suite runs every *.test.ts at once, so one
    run of the unmutated tree (`green`) answers the baseline of every belief of the mod: each belief ran the same 229
    tests again, 36 runs of about 40 s in the harness_claude job (#122)."""
    if green is not None and any(is_mod_test(t) for t in belief["runner"]):
        return run_mod_tests(belief["runner"], root, suite=green)[0]
    return run_tests(belief["runner"], root, belief["belief"])[0]


def replay(belief: dict, root: Path = ROOT, green: dict[str, str] | None = None) -> tuple[bool, str]:
    proofs = proofs_of(belief)
    for proof in proofs:
        target = root / proof["file"]
        n = anchor_count(_text(target), proof["find"])
        if n != 1:
            return False, f"anchor occurs {n} times in {proof['file']} (must be exactly once)"
    first = _green_run(belief, root, green)
    if first == SKIPPED:
        return False, "an owning test was skipped here (a missing tool?); a skip is no evidence"
    if first == BROKEN:
        return False, "an owning test cannot run here (an import or a class set-up fails); no evidence" + \
            run_note(root, belief["runner"], {}, green=_answered_by_green(belief, green))
    if first != 0:
        return False, "the owning tests are red before the mutation; no evidence"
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


def _baseline(belief: dict, root: Path, green: dict[str, str] | None = None) -> str | None:
    """The checks of replay() before the first mutation; None when the mutations may run."""
    for proof in proofs_of(belief):
        n = anchor_count(_text(root / proof["file"]), proof["find"])
        if n != 1:
            return f"anchor occurs {n} times in {proof['file']} (must be exactly once)"
    first = _green_run(belief, root, green)
    if first == SKIPPED:
        return "an owning test was skipped here (a missing tool?); a skip is no evidence"
    if first == BROKEN:
        return "an owning test cannot run here (an import or a class set-up fails); no evidence" + \
            run_note(root, belief["runner"], {}, green=_answered_by_green(belief, green))
    if first != 0:
        return "the owning tests are red before the mutation; no evidence"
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


def replay_all(beliefs: list[dict], jobs: int) -> list[tuple[dict, bool, str]]:
    """Each belief in a worker of its own. With one job the replay runs in this tree, as it did
    before; with more, every worker owns a copy, and this tree is never mutated at all.

    With more than one job the work is split finer than a belief: first every belief's green run, then every
    mutation on its own, the costliest first (by the time of its green run; a belief of the mod whose baseline the
    shared run answered shows about 0 s, and its mutations, each a run of the whole suite, keep their order). One
    belief with 17 mutations held a
    worker for 612 s while the others waited (2026-11-01). The answer is replay()'s: the same checks, and the first
    mutation in proof order that failed decides."""
    # every tree is unmutated here: one run of the mod's suite serves the baseline of each belief of the mod
    many_mod = sum(is_mod_belief(b) for b in beliefs) > 1
    if jobs <= 1 or len(beliefs) <= 1:
        green = _green_suite(ROOT) if many_mod else None
        return [(b, *replay(b, ROOT, green=green)) for b in beliefs]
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
        lock = threading.Lock()

        def in_a_tree(fn, *args):
            root = roots.get()
            try:
                return fn(*args, root)
            finally:
                roots.put(root)

        green = in_a_tree(_green_suite) if many_mod else None

        def baseline(b: dict) -> tuple[str | None, float]:
            t0 = time.monotonic()
            return in_a_tree(lambda bel, root: _baseline(bel, root, green), b), time.monotonic() - t0

        def mutation(task: tuple) -> tuple[bool, str, set[str]]:
            b, proof = task
            return in_a_tree(_replay_one, b, proof)

        order = sorted(beliefs, key=lambda b: -len(proofs_of(b)) * len(b["runner"]))
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            base = dict(zip((b["belief"] for b in order), pool.map(baseline, order)))
            tasks = [(b, p) for b in beliefs if base[b["belief"]][0] is None for p in proofs_of(b)]
            tasks.sort(key=lambda t: -base[t[0]["belief"]][1])
            done = dict(zip((id(t[1]) for t in tasks), pool.map(mutation, tasks)))
        out = []
        for b in beliefs:
            why = base[b["belief"]][0]
            ok, why = (False, why) if why is not None else _verdict(b, [done[id(p)] for p in proofs_of(b)])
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


def _selected(beliefs: list[dict], base: str, kind: str) -> list[dict]:
    """The beliefs of the selection M1+ (scripts/replay_select.py), with the reason of each in the log."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import replay_select
    try:
        changed = replay_select.changed_files(base, ROOT)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"selection M1+: every belief: no list of the changes since {base[:12]} ({type(exc).__name__})",
              flush=True)
        return beliefs
    chosen, why, every = replay_select.select(beliefs, changed, ROOT)
    if every:
        print(f"selection M1+: every {kind} belief ({len(beliefs)}): {every}", flush=True)
        return beliefs
    print(f"selection M1+: {len(chosen)} of {len(beliefs)} {kind} beliefs; {len(changed)} file(s) changed since "
          f"{base[:12]}")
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
    beliefs = load()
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
        beliefs = _selected(beliefs, args.changed_since, "mod" if args.mod else "Python")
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
    if jobs <= 1 or len(beliefs) <= 1:
        for b, ok, why in results:
            print(f"[{'OK ' if ok else 'FAIL'}] {b['belief']}: {why}")
    else:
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
