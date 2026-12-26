"""#281: what a Claude Code agent learns about the ssh form the hook reads.

Claude Code shows the ssh consent question to the person only. The agent reads the readable form in the session text
(FORM_RULE), and after a question about a form the hook cannot read, in the result of that call: PreToolUse leaves a
record (pend), and the PostToolUse or PostToolUseFailure of the same call takes it once (take).

The records live in a file of their own, never in the consent store: a lesson that fails, a malformed record or a
file that cannot be read costs the lesson only, never an approval, a code or an ask count. Strictly best effort, as
pend runs on the path of the ask (Codex review round 3, M3): each operation runs in a worker thread that the hook
waits for BUDGET_SECONDS at most; the lock does not wait (busy: no lesson); a file over MAX_BYTES is not parsed; the
write has no fsync and one rename with no retry; any error costs the lesson. A record lives LESSON_SECONDS. A record
holds the lesson's kind and its expiry; its key is a hash of session, agent and call id. No host, no command, no value.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

from .vault import HOME, _lock_for

STORE = "consent-lessons.json"
LOCK = ".consent-lessons.lock"
LESSON_SECONDS = 3600           # a call that never reports back (the person said no)
MAX_RECORDS = 64                # abandoned asks: the earliest expiry goes first
MAX_BYTES = 16384               # 64 records take about 6 KB; a larger file is not parsed on the ask path
BUDGET_SECONDS = 0.2            # the longest a hook waits for a lesson operation

FORM_RULE = ("Start ssh as its own command, as ssh HOST 'remote command'. With . or source, an alias, eval or a "
             "variable as the program in the same command, maisecrets cannot read the call and asks the user.")
_ASKED = "maisecrets asked the user before this command ran: "
LESSONS = {
    "form": (_ASKED + "it starts ssh in a form the hook cannot read. " + FORM_RULE + " In that form maisecrets reads "
             "the call, and a read-only command gets no question about an unreadable ssh form; other approval rules "
             "still apply."),
    "length": (_ASKED + "the command is too long for maisecrets to read. Shorten the command, for example with the "
               "long text in a file."),
    "ssh-dir": (_ASKED + "its text names a path under ~/.ssh, so it could change where ssh connects. To change a "
                "file, use the client's file edit tool, not a shell script whose text names a path under ~/.ssh; a "
                "real change to ~/.ssh still asks."),
}
# the lesson of each reason category of ssh_consent (Call.cat); a category not listed here gets no lesson:
# "none" (no advice fits), a startup file, rsync's own remote shell, a transport setting, any new reason
BY_CATEGORY = {"form": "form", "length": "length", "ssh-dir": "ssh-dir"}

_now = time.time


def _path():
    return HOME / STORE


def _key(session: str, agent: str | None, call: str) -> str:
    return hashlib.sha256(json.dumps([session, agent or "", call]).encode()).hexdigest()


def kind_of(c: dict | None) -> str | None:
    """The lesson of a consent question (hooks._ssh_consent), or None: only for a form the hook cannot read, and only
    for a mapped reason category."""
    if not c or not (c.get("kind") == "unknown" or not c.get("hosts")):
        return None
    cat = c.get("cat")
    return BY_CATEGORY.get(cat) if isinstance(cat, str) else None


def _live(data: object) -> dict:
    """The valid, unexpired records of a parsed file; anything else is dropped."""
    now = _now()
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict)
            and isinstance(v.get("kind"), str) and v["kind"] in LESSONS
            and isinstance(v.get("until"), (int, float)) and v["until"] > now}


def _read() -> dict | None:
    """One read of at most MAX_BYTES, no retry: the records, {} for a missing or malformed file, None for a file that
    cannot be read or is too large (left as it is)."""
    try:
        with _path().open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    if len(raw) > MAX_BYTES:
        return None
    try:
        return _live(json.loads(raw.decode("utf-8")))
    except ValueError:
        return {}


def _write(data: dict) -> None:
    """A temp file and one rename: no fsync and no retry (a lost lesson is the price; the consent store keeps both)."""
    path = _path()
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, sort_keys=True))
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _bounded(fn, *args):
    """Run fn in a daemon thread and wait BUDGET_SECONDS at most: a stalled disk costs the lesson, never the ask or
    the result (the hook has a timeout of its own). An error, or no answer in time, gives None."""
    out: list = []

    def run():
        try:
            out.append(fn(*args))
        except Exception:  # noqa: BLE001 - best effort: any error costs the lesson only
            pass

    worker = threading.Thread(target=run, name="maisecrets-consent-lesson", daemon=True)
    worker.start()
    worker.join(BUDGET_SECONDS)
    return out[0] if out else None


def _pend(key: str, kind: str) -> None:
    with _lock_for(HOME / LOCK).held(0):        # busy: LockTimeout, no lesson
        data = _read()
        if data is None:
            return                              # a file that cannot be read is left as it is
        data[key] = {"kind": kind, "until": _now() + LESSON_SECONDS}
        if len(data) > MAX_RECORDS:
            data = dict(sorted(data.items(), key=lambda kv: kv[1]["until"])[-MAX_RECORDS:])
        _write(data)


def pend(session: str | None, agent: str | None, call: str | None, kind: str | None) -> None:
    """PreToolUse returns the question for this call: its lesson waits for the call's post event."""
    if not (isinstance(session, str) and session and isinstance(call, str) and call and isinstance(kind, str)
            and kind in LESSONS):
        return
    _bounded(_pend, _key(session, agent, call), kind)


def _take(key: str) -> str | None:
    data = _read()
    if not data or key not in data:
        return None                             # a miss: one read, no lock, no write
    with _lock_for(HOME / LOCK).held(0):
        data = _read()
        rec = (data or {}).pop(key, None)
        if rec is None:
            return None
        _write(data)
    return LESSONS[rec["kind"]]


def take(session: str | None, agent: str | None, call: str | None) -> str | None:
    """The lesson of this call, once; None without one. No parse of the command."""
    if not (isinstance(session, str) and session and isinstance(call, str) and call):
        return None
    return _bounded(_take, _key(session, agent, call))
