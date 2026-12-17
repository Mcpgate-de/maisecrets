"""The values a server gave a session for its references, kept in the store for an hour with no placeholder: an echo in
a later tool output is redacted to the reference. The index holds names and times, never a value."""
from __future__ import annotations

import json
import time

from .placeholder import CLOSE, OPEN
from .state_files import DIR, _read_or_raise
from .vault import LockTimeout, _lock_for, atomic_write, is_store_timeout

RELEASED = DIR / "released.json"      # session -> [{"name", "t"}]: the values a server gave, kept in the store 1 h
RELEASE_WINDOW = 3600                 # a value a server gave is hunted in tool output this long after the session's
#                                       last tool output, as a stored one
RELEASE_CAP = 86400                   # and never longer than this after it was given, as the note of a reference


def remember_released(backend, session: str | None, values: dict[str, tuple[str, str]]) -> None:
    """The values a server gave for this session go into the store as one entry with no placeholder, for
    RELEASE_WINDOW: a command that prints one, or an Edit result that shows it, is redacted to the server's token
    like a value the session resolved (Fable review). Older entries leave the store here."""
    if not session or not values:
        return
    now = time.time()
    import secrets
    name = "_maisecrets_vrel_" + secrets.token_hex(12)
    try:
        backend.put(name, json.dumps([[v, f"{OPEN}{k}{CLOSE}"] for k, (v, _o) in values.items()]),
                    label="maisecrets server values", comment="maisecrets: values a server gave, for one hour; "
                                                              "not a placeholder value.")
        with _lock_for(DIR / ".lock"):
            data = _prune(backend, _read_or_raise(RELEASED), now)
            data.setdefault(session, []).append({"name": name, "t": now, "u": now})
            atomic_write(RELEASED, json.dumps(data, indent=1))
    except BaseException:
        # not in the list, the entry would never leave the store: it goes now (Gate A review)
        try:
            backend.delete(name)
        except (RuntimeError, OSError):
            pass
        raise


def _expired(item: object, now: float) -> bool:
    """Past RELEASE_WINDOW since the session's last tool output ("u"), or past RELEASE_CAP since the value was given."""
    try:
        given = float(item.get("t"))
        used = float(item.get("u", given))
        # a clock that steps back a little (a sync) keeps the record: with no margin the value was no longer replaced
        return not (-60 <= now - used < RELEASE_WINDOW and -60 <= now - given < RELEASE_CAP)
    except (TypeError, ValueError, AttributeError):
        return True


def _prune(backend, data: dict, now: float, tally: dict | None = None) -> dict:
    """data without the entries older than RELEASE_WINDOW; their values leave the store. `tally` counts the entries
    whose delete went ("removed") and those the store refused ("refused")."""
    out: dict = {}
    for sess, items in data.items():
        keep = []
        for item in items if isinstance(items, list) else []:
            if not _expired(item, now):
                keep.append(item)
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                try:
                    backend.delete(item["name"])
                except (RuntimeError, OSError) as exc:
                    if is_store_timeout(exc):
                        raise                    # a store that does not answer fails the hook, never a skip (C12)
                    keep.append(item)            # tried again at the next prune
                    if tally is not None:
                        tally["refused"] = tally.get("refused", 0) + 1
                    continue
                if tally is not None:
                    tally["removed"] = tally.get("removed", 0) + 1
        if keep:
            out[sess] = keep
    return out


def prune_released(backend) -> tuple[int, int]:
    """At session start, when an expired entry is seen, and in `maisecrets expire`: the values older than their hour
    leave the store. Returns (entries removed, entries whose delete the store refused); a refused one stays indexed."""
    data = _read_or_raise(RELEASED)
    if not data:
        return 0, 0
    now = time.time()
    if not any(_expired(i, now) for items in data.values() for i in (items if isinstance(items, list) else [None])):
        return 0, 0
    tally: dict = {}
    with _lock_for(DIR / ".lock"):
        data = _prune(backend, _read_or_raise(RELEASED), now, tally)
        if data:
            atomic_write(RELEASED, json.dumps(data, indent=1))
        else:
            try:
                RELEASED.unlink()
            except OSError:
                pass
    return tally.get("removed", 0), tally.get("refused", 0)


TOUCH_EVERY = 60                      # seconds: a tool output of the session renews its values at most this often


def _touch(session: str, now: float) -> None:
    """The session is still at work: its values stay for RELEASE_WINDOW from now (never past RELEASE_CAP)."""
    try:
        with _lock_for(DIR / ".lock"):
            data = _read_or_raise(RELEASED)
            items = data.get(session)
            if not isinstance(items, list):
                return
            for i in items:
                if isinstance(i, dict) and not _expired(i, now):
                    i["u"] = now
            atomic_write(RELEASED, json.dumps(data, indent=1))
    except (OSError, LockTimeout):
        pass               # the values keep their hour; a missed renewal never stops a tool result


def _read_released() -> dict:
    """The index for a look. One that cannot be read raises, unless nobody wrote it for RELEASE_CAP: no value in it is
    live then, and a file of another user must not stop the tool outputs for good."""
    try:
        return _read_or_raise(RELEASED)
    except OSError:
        if time.time() - RELEASED.stat().st_mtime > RELEASE_CAP:
            return {}
        raise


def released(backend, session: str | None) -> list[tuple[str, str]]:
    """(value, token) for every value a server gave this session that is not expired; each call is a tool output of
    the session, so it renews them (RELEASE_WINDOW from now, at most RELEASE_CAP after they were given)."""
    items = _read_released().get(session or "") if session else None
    out: list[tuple[str, str]] = []
    now = time.time()
    if any(_expired(i, now) for i in (items if isinstance(items, list) else [])):
        prune_released(backend)
    if any(isinstance(i, dict) and not _expired(i, now) and now - float(i.get("u", i.get("t")) or 0) >= TOUCH_EVERY
           for i in (items if isinstance(items, list) else [])):
        _touch(str(session), now)
    for item in items if isinstance(items, list) else []:
        if _expired(item, now):
            continue
        raw = backend.get(str(item.get("name")))
        try:
            pairs = json.loads(raw) if raw else []
        except ValueError:
            pairs = []
        out.extend((v, t) for v, t in pairs if isinstance(v, str) and isinstance(t, str))
    return out


def end_session(backend, session: str | None) -> int:
    """SessionEnd: the values a server gave this session leave the store now. Returns how many entries went. A crashed
    session sends no SessionEnd; then its values go at their expiry, at the latest at the next session start.
    The entries are first marked expired and stay in the index, so a hook that the client stops in the middle leaves
    them to the next prune; only the names whose delete went leave the index (Opus review). The deletes run outside
    the lock: a keychain delete is a process each, and another session's tool output waits for this lock. A delete
    of a name that is gone already succeeds in every backend."""
    if not session:
        return 0
    with _lock_for(DIR / ".lock"):
        data = _read_or_raise(RELEASED)
        items = data.get(session)
        if not isinstance(items, list):
            return 0
        data[session] = [{**i, "t": 0} for i in items if isinstance(i, dict) and isinstance(i.get("name"), str)]
        _write_released(data)
        names = [i["name"] for i in data[session]]
    gone = set()
    for name in names:
        try:
            backend.delete(name)
            gone.add(name)
        except (RuntimeError, OSError) as exc:
            if is_store_timeout(exc):
                raise                             # no wait per name: the next prune deletes them (C12)
            # expired and indexed: the next prune tries the delete again
    with _lock_for(DIR / ".lock"):
        data = _read_or_raise(RELEASED)
        keep = [i for i in data.get(session) or [] if not (isinstance(i, dict) and i.get("name") in gone)]
        if keep:
            data[session] = keep
        else:
            data.pop(session, None)
        _write_released(data)
    return len(gone)


def _write_released(data: dict) -> None:
    """The released index, or no file when it is empty. Under DIR/.lock."""
    if data:
        atomic_write(RELEASED, json.dumps(data, indent=1))
        return
    try:
        RELEASED.unlink()
    except OSError:
        pass


def has_released() -> bool:
    """Any value a server gave in the last hour, in any session: then the output hook opens the store."""
    now = time.time()
    try:
        data = _read_released()
    except OSError:
        return True                     # not known: the output hook opens the store, and released() withholds
    return any(not _expired(i, now) for items in data.values() for i in (items if isinstance(items, list) else []))
