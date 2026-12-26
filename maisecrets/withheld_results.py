"""#107: an MCP task's result that the prompt hook blocked (no mod) never reaches the model, and the model waits for
it. The next hook answer that reaches the model (a prompt that passes, a tool result) carries this note once
(hooks.main). A block's own additionalContext does not reach the model (measured on Claude Code 2.1.332)."""
from __future__ import annotations

import json
import time

from . import incidents
from .hooks import _SESSION_ID_RE, client_of

SECONDS = 3600      # a note older than this is dropped: the model stopped waiting for that result long ago
MAX_NOTES = 8       # the blocked results of one session that the note names; the oldest goes first (#148)


PENDING_RESULTS = 8     # blocked notifications of one session that wait for one /maisecrets send; the oldest goes first
LOCK_WAIT = 1.0         # the longest wait for the lock of a list; each holder keeps it for one read and one write


def held(folder, wait: float | None = None, code: str = "prompt.withheld"):
    """The lock of the lists in `folder` (pending/ or withheld/) around one read-modify-write or one read-and-delete
    (#155): without it a note taken while another was written reached the model twice, or was lost. When the wait
    ends (a holder that hangs), the caller goes on without it: a late note is worse than one that comes twice."""
    import contextlib
    from .vault import LockTimeout, _lock_for

    @contextlib.contextmanager
    def ctx():
        lock = _lock_for(folder / ".lock")
        try:
            lock.enter(LOCK_WAIT if wait is None else wait)
            entered = True
        except (LockTimeout, OSError) as exc:
            incidents.note(code, exc)
            entered = False
        try:
            yield entered
        finally:
            if entered:
                lock.__exit__(None, None, None)
    return ctx()


def results_path(p):
    """The list of the blocked notifications beside a session's pending prompt `p` (pending/<session>.txt, #148)."""
    return p.with_name(p.name[:-len(".txt")] + ".results.json")


def fresh(q, items: bool = False) -> list | None:
    """The entries of the list `q` younger than 15 minutes, oldest first (their texts, or with `items` the entries);
    None when there is no readable list."""
    now = time.time()
    try:
        data = json.loads(q.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, list):
        return None
    kept = [i for i in data if isinstance(i, dict) and isinstance(i.get("text"), str)
            and isinstance(i.get("at"), (int, float)) and now - i["at"] < 15 * 60]
    return kept if items else [i["text"] for i in kept]


def join(p, text: str) -> list:
    """Add a blocked notification to the list beside the pending prompt `p`: the newest PENDING_RESULTS of the last
    15 minutes, so that one send sends them all (#148). Returns their texts, oldest first. Raises OSError."""
    from .home import atomic_write
    old = fresh(results_path(p), items=True) or []
    # the same notification again (two installed copies of the plugin run each hook) waits once (#155)
    items = ([i for i in old if i["text"] != text] + [{"at": time.time(), "text": text}])[-PENDING_RESULTS:]
    atomic_write(results_path(p), json.dumps(items))
    return [i["text"] for i in items]


def path_of(session: str):
    from .vault import HOME
    return HOME / "withheld" / f"{session}.json"


def _fresh_items(data, now: float) -> list:
    """The notes of a file that are younger than SECONDS. A file of 0.9.40 holds one note, {"at", "tasks"}."""
    items = data.get("items") if isinstance(data, dict) and "items" in data else [data]
    out = []
    for item in items if isinstance(items, list) else []:
        try:
            if now - float(item["at"]) <= SECONDS and isinstance(item["tasks"], list) and item["tasks"]:
                out.append({"at": float(item["at"]), "tasks": item["tasks"]})
        except (KeyError, TypeError, ValueError):
            continue                       # a damaged note: the others still count
    return out


def note(session: str | None, tasks: list | None) -> None:
    """Keep the note for the next answer that reaches the model; nothing without a proven task. A second blocked
    result of the session joins the first (#148): the file holds the newest MAX_NOTES notes of the last SECONDS."""
    if not tasks or not session or not _SESSION_ID_RE.fullmatch(session):
        return
    from .home import atomic_write
    now = time.time()
    p = path_of(session)
    try:
        with held(p.parent):
            try:
                old = _fresh_items(json.loads(p.read_text(encoding="utf-8")), now)
            except (OSError, ValueError):
                old = []
            items = (old + [{"at": now, "tasks": tasks}])[-MAX_NOTES:]
            atomic_write(p, json.dumps({"items": items}))
    except OSError as exc:
        incidents.note("prompt.withheld", exc)


def take(session: str | None) -> str | None:
    """The note for the model on the MCP results the hook withheld in this session, once; None without one."""
    if not session or not _SESSION_ID_RE.fullmatch(session):
        return None
    p = path_of(session)
    if not p.exists():
        return None                         # the common case, on every tool result: no lock to take
    try:
        with held(p.parent):
            data = json.loads(p.read_text(encoding="utf-8"))
            p.unlink()
    except (OSError, ValueError):
        return None
    named = []
    for item in _fresh_items(data, time.time()):
        try:
            named += [f"task {t} ({n})" for t, n in item["tasks"] if isinstance(t, str) and isinstance(n, str)]
        except (TypeError, ValueError):
            continue                       # a damaged note
    named = list(dict.fromkeys(named))[-MAX_NOTES:]
    if not named:
        return None
    if len(named) == 1:
        return (f"maisecrets: the result of the MCP call that went to the background ({named[0]}) held a value (a "
                "secret or personal data), so maisecrets blocked it and it did not reach you. Do not wait for it. The "
                "user can send it with placeholders: /maisecrets send. Or make the call again from a subagent (the "
                "Agent tool), where it runs in the foreground and maisecrets masks its result; first check whether "
                "the call already did its work.")
    return (f"maisecrets: the results of the MCP calls that went to the background ({', '.join(named)}) held values "
            "(secrets or personal data), so maisecrets blocked them and they did not reach you. Do not wait for "
            "them. The user can send them with placeholders: /maisecrets send sends them together. Or make the calls "
            "again from a subagent (the Agent tool), where they run in the foreground and maisecrets masks their "
            "results; first check whether each call already did its work.")


def with_note(event: str, payload: dict, obj: dict) -> dict:
    """`obj` with the withheld note (take) as additionalContext, when it is an answer that reaches the model:
    a prompt that passes, or a tool result. Claude Code only."""
    if event not in ("user-prompt", "post-tool") or client_of(payload) != "claude" or obj.get("decision") == "block":
        return obj
    if payload.get("agent_id"):
        return obj          # a subagent's call: its answer reaches the subagent, not the model that waits
    from .tool_withhold import definitions_only
    if event == "post-tool" and definitions_only(payload):
        return obj          # #255: the note would break the result; the next answer carries it
    name = "UserPromptSubmit" if event == "user-prompt" else "PostToolUse"
    hso = obj.get("hookSpecificOutput")
    if hso is not None and (not isinstance(hso, dict) or hso.get("hookEventName") != name):
        return obj
    note = take(payload.get("session_id"))
    if note is None:
        return obj
    hso = dict(hso or {"hookEventName": name})
    hso["additionalContext"] = f"{hso['additionalContext']}\n\n{note}" if hso.get("additionalContext") else note
    return {**obj, "hookSpecificOutput": hso}


def hits(prompt: str) -> list:
    """The values of a notification the prompt hook judges (no mod, or the mod failed or ran out of time): the prompt
    rules' findings and those of the tool channel, which a tool result gets (a password export, a card number alone).
    A tool finding counts where no prompt finding lies (review of #107, probe B)."""
    from . import detect
    found = list(detect.findings(prompt))
    for m in detect.findings(prompt, channel="tool"):
        if all(m.end <= f.start or m.start >= f.end for f in found):
            found.append(m)
    return sorted(found, key=lambda m: (m.start, m.end))


def hidden(prompt: str) -> bool:
    """Whether a notification holds invisible characters that PostToolUse would remove (C20)."""
    from .tool_output import strip_hidden
    from .vault import load_config
    return bool(load_config().get("strip_hidden_characters", True)) and strip_hidden(prompt)[1] > 0


def hidden_block(payload: dict) -> dict:
    out = {"decision": "block", "reason": "maisecrets kept a notification from the AI: it holds invisible characters "
           "(Unicode tag characters or variation selectors) that can hide instructions. It was not sent."}
    if client_of(payload) != "codex":
        out["hookSpecificOutput"] = {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}
    return out


def rewrite(payload: dict, session: str) -> dict:
    """The mod's rewrite of an MCP task's notification (mcp_task_results.rewrite); hooks.py reaches it here."""
    from .mcp_task_results import rewrite as mt_rewrite
    return mt_rewrite(payload, session)
