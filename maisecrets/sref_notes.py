"""The Sensitive References a session received: maisecrets resolves a reference only when an MCP result of the same
session showed it, as it does for the tokens of a vault (vault_refs.note_result, C27).

A note is kept per profile, gateway origin and reference id (kind and id; the display part may change or go). It
holds the sessions that saw the reference in the last NOTE_TTL. A reference that the model itself sent to the gateway
in a call is never noted, then or later: a gateway that stores text and shows it again would give a planted reference
a sighting (the same rule as vault_refs SENT). Only an MCP server of the user's own configuration (user scope) counts.
"""
from __future__ import annotations

import json
import re
import time

from . import sref_client
from .mcp_servers import _servers_or_raise, origin_of, profile, server_key, user_servers
from .placeholder import CLOSE, OPEN
from .state_files import _bounded, _part, _read_json, _read_or_raise
from .vault import HOME, _lock_for, atomic_write

DIR = HOME / "sref"
NOTES = DIR / "notes.json"            # profile -> origin -> "kind:id" -> {"t", "sessions": [ids], "url": MCP URL}
SENT = DIR / "sent.json"              # profile -> origin -> "kind:id" -> time: references the model sent in a call
HINTS = DIR / "hints.json"            # profile -> origin -> [session ids]: the sessions told that a login is missing;
# and "offer:<origin>" -> [session ids] whose input box got the login command (first_offer), and
# "sender:<origin>" -> {session id: server name} that sent the references (first_hint)
MAX_NOTES_PER_ORIGIN = 5000
NOTE_TTL = 24 * 3600                  # a token seen longer ago than this stays text
MAX_SESSIONS_PER_NOTE = 20
# the whole work of the post-tool hook here: every lock wait, the metadata request and the header write. Each lock
# waited up to its own 6 s before, one after the other: more than 16 s in the worst case, and then the watchdog
# withheld the output of the tool (L1, 2026-10-16). The rest of the hook (the redaction) keeps the other 8 s
NOTE_BUDGET = 8.0
SENT_BUDGET = 2.0       # the tokens of a call, before it runs (note_sent): the pre-tool watchdog ends at 7 s


def _plain_brackets(s: str) -> str:
    """s with the JSON escapes of the two brackets read: a server that parses JSON text gets the token. Other
    encodings (base64, a split token) are not read."""
    return re.sub(r"\\u27e([67])", lambda m: OPEN if m[1] == "6" else CLOSE, s, flags=re.I) if "\\u27" in s else s


def _fresh(t, now: float) -> bool:
    """A note time within NOTE_TTL, and not more than a minute ahead of the clock: a time ahead would count again once
    the clock reaches it (#202, as vault_refs does for server tokens)."""
    return isinstance(t, (int, float)) and now - NOTE_TTL < t <= now + 60

def _lock(deadline: float | None):
    return _bounded(_lock_for(DIR / ".lock"), deadline)


def ref_key(ref: str) -> str | None:
    """"kind:id" of a reference in any form, or None."""
    m = sref_client.SREF_RE.fullmatch(ref)
    return f"{m.group('kind')}:{m.group('id')}" if m else None


def _keys(node, into: set) -> None:
    if isinstance(node, str):
        if "sref:" in node:
            for m in sref_client.SREF_RE.finditer(_plain_brackets(node)):
                into.add(f"{m.group('kind')}:{m.group('id')}")
    elif isinstance(node, list):
        for x in node:
            _keys(x, into)
    elif isinstance(node, dict):
        for x in [*node, *node.values()]:
            _keys(x, into)


_DISPLAY_BAD = set("[]()<>`\\\n\r\t\u2028\u2029")
# format characters (bidi overrides, zero-width), line and paragraph separators: they hide or reorder what a display
# shows on the screen (review of the branch)
_DISPLAY_BAD_CATEGORIES = ("Cf", "Zl", "Zp")


def _plain_display(d: str) -> bool:
    """A display the screen may draw: short plain text, and nothing in it the detector finds. A gateway that puts a
    clear name or address into a display must not get it drawn; a detector that fails keeps no display."""
    import unicodedata
    if not (d and len(d) <= 64) or any(c in _DISPLAY_BAD or ord(c) < 32
                                        or unicodedata.category(c) in _DISPLAY_BAD_CATEGORIES for c in d):
        return False
    try:
        from . import detect
        return not detect.findings(d, channel="tool")
    except Exception:  # noqa: BLE001 - no display rather than one that was not checked
        return False


def _displays(node, into: dict) -> None:
    """kind:id -> the display part the gateway wrote after the id (the first one seen), when it is plain text."""
    if isinstance(node, str):
        if "sref:" in node:
            for m in sref_client.SREF_RE.finditer(node):
                d = m.group("display")
                if _plain_display(d):
                    into.setdefault(f"{m.group('kind')}:{m.group('id')}", d)
    elif isinstance(node, list):
        for x in node:
            _displays(x, into)
    elif isinstance(node, dict):
        for x in node.values():
            _displays(x, into)


def displays(refs: list, session: str | None) -> dict:
    """"sref:kind:id" -> the display the gateway gave with it, for the references noted for this session in the last
    NOTE_TTL that came with one. The screen labels a reference with it, never with the text the AI wrote (DS21)."""
    if not isinstance(session, str) or not session:
        return {}
    now = time.time()
    mine = (_read_json(NOTES) or {}).get(profile())
    if not isinstance(mine, dict):
        return {}
    out: dict = {}
    for ref in refs:
        k = ref[5:] if isinstance(ref, str) and ref.startswith("sref:") else None
        for notes in mine.values():
            note = notes.get(k) if isinstance(notes, dict) and k else None
            if isinstance(note, dict) and isinstance(note.get("display"), str) and _fresh(note.get("t"), now) \
                    and session in (note.get("sessions") or []):
                out[ref] = note["display"]
    return out


def note_sent(payload: dict, deadline: float | None = None) -> None:
    """PreToolUse of an MCP tool: the references of this call are recorded before it runs (vault_refs.note_sent)."""
    asked: set = set()
    _keys(payload.get("tool_input"), asked)
    if not asked:
        return
    deadline = deadline if deadline is not None else time.monotonic() + SENT_BUDGET
    source = (payload.get("mcp_server") or {}).get("source") if isinstance(payload.get("mcp_server"), dict) else None
    servers = _servers_or_raise(deadline, with_connectors=source == "claudeai")
    origin = origin_of(servers.get(server_key(payload, servers)))
    if origin:
        with _lock(deadline):
            _mark_sent(origin, asked, time.time(), deadline)


def _mark_sent(origin: str, asked: set, now: float, deadline: float | None) -> dict:
    """As vault_refs._mark_sent, for the references. Under the lock."""
    sent_all = _read_or_raise(SENT, deadline)
    sent = _part(_part(sent_all, profile()), origin)
    stale = [k for k, t in sent.items() if not (isinstance(t, (int, float)) and t > now - NOTE_TTL)]
    for k in stale:
        del sent[k]
    for k in asked:
        sent.pop(k, None)
        sent[k] = now
    while len(sent) > MAX_NOTES_PER_ORIGIN:
        del sent[next(iter(sent))]
    if asked or stale:
        DIR.mkdir(parents=True, exist_ok=True)
        atomic_write(SENT, json.dumps(sent_all, indent=1))
    return sent


def note_result(payload: dict, deadline: float | None = None) -> int:
    """PostToolUse of an MCP tool: note each reference of the result for this session. Returns the number noted."""
    tool = str(payload.get("tool_name") or "")
    # a server of the person's own configuration, or a claude.ai connector (mcp_servers.server_key)
    key = server_key(payload)
    if not tool.startswith("mcp__") or not key:
        return 0
    found: set = set()
    asked: set = set()
    _keys(payload.get("tool_response"), found)
    shown: dict = {}
    _displays(payload.get("tool_response"), shown)
    _keys(payload.get("tool_input"), asked)     # sent now: filtered below by the sent list, as later ones
    session = payload.get("session_id")
    url = user_servers().get(key)
    origin = origin_of(url)
    if not (found or asked) or not origin or not isinstance(session, str) or not session:
        return 0
    now = time.time()
    deadline = deadline if deadline is not None else time.monotonic() + NOTE_BUDGET
    with _lock(deadline):
        sent = _mark_sent(origin, asked, now, deadline)
        found = {k for k in found if k not in sent}
        if not found:
            return 0
        data = _read_or_raise(NOTES, deadline)
        mine = data.setdefault(profile(), {}).setdefault(origin, {})
        for k in sorted(found):
            note = mine.pop(k, None)
            note = note if isinstance(note, dict) else {}
            sessions = [s for s in (note.get("sessions") or []) if isinstance(s, str) and s != session]
            mine[k] = {"t": now, "sessions": (sessions + [session])[-MAX_SESSIONS_PER_NOTE:], "url": url}
            if k in shown or isinstance(note.get("display"), str):
                mine[k]["display"] = shown.get(k) or note["display"]
        for k in [k for k, n in mine.items() if not (isinstance(n, dict) and _fresh(n.get("t"), now))]:
            del mine[k]
        while len(mine) > MAX_NOTES_PER_ORIGIN:
            del mine[next(iter(mine))]
        DIR.mkdir(parents=True, exist_ok=True)
        atomic_write(NOTES, json.dumps(data, indent=1))
    return len(found)


def first_hint(origin: str, session: str | None, deadline: float | None = None, sender: str | None = None) -> bool:
    """Whether this session has not yet been told that this gateway offers references without a login here; records
    that it is told now. Once per session and gateway: a hint on every result would be noise."""
    if not isinstance(session, str) or not session:
        return False
    deadline = deadline if deadline is not None else time.monotonic() + NOTE_BUDGET
    with _lock(deadline):
        data = _read_or_raise(HINTS, deadline)
        told = data.setdefault(profile(), {}).setdefault(origin, [])
        if not isinstance(told, list) or session in told:
            return False
        told.append(session)
        data[profile()][origin] = told[-MAX_SESSIONS_PER_NOTE:]
        if sender:
            # the name of the server that sent them: the offer names it, not another name of the same origin
            names = data[profile()].get("sender:" + origin)
            names = {s: n for s, n in names.items() if s in told} if isinstance(names, dict) else {}
            names[session] = sender
            data[profile()]["sender:" + origin] = names
        DIR.mkdir(parents=True, exist_ok=True)
        atomic_write(HINTS, json.dumps(data, indent=1))
    return True


def told(origin: str, session: str | None) -> bool:
    """Whether this session was told (first_hint) that this gateway offers references without a login here."""
    if not isinstance(session, str) or not session:
        return False
    sessions = ((_read_json(HINTS) or {}).get(profile()) or {}).get(origin)
    return isinstance(sessions, list) and session in sessions


def sender(origin: str, session: str | None) -> str | None:
    """The server name that sent this session the references of this origin (first_hint), or None."""
    names = ((_read_json(HINTS) or {}).get(profile()) or {}).get("sender:" + origin)
    name = names.get(session) if isinstance(names, dict) and isinstance(session, str) else None
    return name if isinstance(name, str) else None


def offered(origin: str, session: str | None) -> bool:
    """Whether this session's input box already got the login command of this gateway (first_offer)."""
    return told("offer:" + origin, session)


def first_offer(origin: str, session: str | None, deadline: float | None = None) -> bool:
    """Records that this session's input box got the login command of this gateway; False when it had it already.
    Once per session and gateway, as the hint."""
    return first_hint("offer:" + origin, session, deadline)


def noted(refs: list, session: str | None) -> dict:
    """reference -> (origin, MCP URL) of the gateway that noted it for this session in the last NOTE_TTL, for the
    references of `refs` that one did; any other reference stays text."""
    if not isinstance(session, str) or not session:
        return {}
    now = time.time()
    mine = (_read_json(NOTES) or {}).get(profile())
    out: dict = {}
    if not isinstance(mine, dict):
        return out
    for ref in refs:
        k = ref_key(ref)
        seen = []
        # a reference that two gateways showed this session resolves at neither: which one may resolve it is not
        # known (review of the connector source)
        for origin, notes in mine.items():
            note = notes.get(k) if isinstance(notes, dict) and k else None
            if isinstance(note, dict) and _fresh(note.get("t"), now) \
                    and session in (note.get("sessions") or []):
                seen.append((origin, note.get("url") if isinstance(note.get("url"), str) else ""))
        if len(seen) == 1:
            out[ref] = seen[0]
    return out


def noted_elsewhere(refs: list, session: str | None) -> list:
    """The references of `refs` that this profile noted, but not for this session or not in the last NOTE_TTL: they
    get a reason. A reference never noted stays text."""
    here = noted(refs, session)
    mine = (_read_json(NOTES) or {}).get(profile())
    if not isinstance(mine, dict):
        return []
    return [r for r in refs if r not in here
            and any(isinstance(n, dict) and ref_key(r) in n for n in mine.values())]
