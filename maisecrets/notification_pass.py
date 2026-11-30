"""#120, the maintainer's decision of 2026-11-29: a task notification that runs out of the prompt hook's time passes
with the rules alone ("rules only, then pass"); a typed prompt stays strict.

The prompt hook cannot tell a notification from a typed text that starts with the same tag: the input of a
UserPromptSubmit command hook has no source and no origin (Claude Code 2.1.332). The mod can: `prompt.submit` gives it
the origin `task-notification`, which the client sets. So the mod hands each such notification to Python
(hooks.rewrite_prompt), which leaves a ticket here: an empty file in the maisecrets home whose name is the SHA-256 of
the session and the exact text. The prompt hook takes the ticket (one unlink, once) for the same text in the same
session, runs the rules on it before any step that waits, and keeps the verdict. When the watchdog then answers, a
clean verdict lets the notification pass with a note that stored values and names stayed unchecked; a rule hit, a
hidden character, no verdict yet or no ticket gives the block as before. A typed or pasted prompt never has a ticket:
its origin is the person's, and the agent cannot write the home (C14). Without the mod nothing changes.
"""
from __future__ import annotations

import hashlib
import os
import time

TTL = 120.0                 # seconds: the hook runs right after the mod
NOTE = ("maisecrets: this notification was checked with the detection rules and the stored values only. The full "
        "check ran out of time, so names in it were not checked.")
_VERDICT: dict = {"v": None}
_SEEN: dict = {}            # the early findings of prepare(), for the rest of the hook: {"text", "hits", "hidden"}


def _dir():
    from .home import HOME
    return HOME / "notified"


def _name(session: str, text: str) -> str:
    return hashlib.sha256(f"{session}\0{text}".encode("utf-8", "surrogatepass")).hexdigest()


def mark(session: str, texts: list) -> None:
    """The mod's notification: a ticket for the text the prompt hook will see. A second ticket for the same text gets
    a new time. Tickets older than TTL go. Never raises."""
    try:
        d = _dir()
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        now = time.time()
        for n in os.listdir(d):
            try:
                if now - os.lstat(d / n).st_mtime > TTL:
                    os.unlink(d / n)
            except OSError:
                pass
        for text in texts:
            if isinstance(text, str) and text:
                p = d / _name(session, text)
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
                os.close(fd)
                os.utime(p)
    except Exception:  # noqa: BLE001 - without a ticket the hook stays strict
        pass


def ticket(payload: dict) -> dict:
    """The mod's call for a notification that is no MCP task's result: the ticket of its text, when the client sent it
    (origin task-notification) with the tag, in a session of a valid id. Nothing else runs. Always {}."""
    from .hooks import _SESSION_ID_RE
    prompt, session = payload.get("prompt"), payload.get("session_id")
    if payload.get("origin") == "task-notification" and isinstance(prompt, str) and "<task-notification>" in prompt \
            and isinstance(session, str) and _SESSION_ID_RE.fullmatch(session):
        mark(session, [prompt])
    return {}


def take(session, text: str) -> bool:
    """True once for a ticket of this session and text younger than TTL; the ticket is gone after it. Never raises."""
    try:
        if not isinstance(session, str) or not session:
            return False
        p = _dir() / _name(session, text)
        st = os.lstat(p)
        os.unlink(p)
        return time.time() - st.st_mtime <= TTL
    except Exception:  # noqa: BLE001 - no ticket: strict
        return False


def prepare(payload: dict, config) -> None:
    """At the start of the prompt hook: the verdict on a notification that holds a ticket, from the rules of both
    channels, the hidden characters and the store's exact values. Only Claude Code, only the main session (a
    subagent's prompt is no notification of the client), never in the demo (its answer is the demo's, Gate B). The
    stored values count: else the one notification that holds one is the one whose later steps wait (its scrub, its
    store), and the AI can load the computer (Gate B). A check that does not finish leaves no verdict: the block."""
    _VERDICT["v"] = None
    _SEEN.clear()
    from . import demo, hooks
    prompt, session = payload.get("prompt"), payload.get("session_id")
    if hooks.client_of(payload) != "claude" or payload.get("agent_id") or not isinstance(prompt, str) \
            or not prompt.lstrip().startswith("<task-notification>"):
        return
    if demo.damaged() or demo.active(session, payload.get("transcript_path")):
        return
    if not take(session, prompt):
        return
    from . import withheld_results as wr
    found, hidden_ = wr.hits(prompt), wr.hidden(prompt)
    _SEEN.update(text=prompt, hits=found, hidden=hidden_)
    if found or hidden_:
        _VERDICT["v"] = "hit"
        return
    try:
        cfg = config()
        if hooks._has_live(cfg):
            from .tool_output import _EXACT_MIN_LEN
            vault = hooks.Vault(cfg)
            resolved = [(v, r) for v, r in hooks._resolved_values(vault, session, prompt=True)
                        if len(v) >= _EXACT_MIN_LEN]
            if hooks._exact_spans(prompt, vault, session, resolved, prompt=True):
                _VERDICT["v"] = "hit"
                return
    except Exception:  # noqa: BLE001 - no verdict: the full check below decides, and its failure blocks
        return
    _VERDICT["v"] = "clean"


def hits(prompt: str) -> list:
    """withheld_results.hits, once per hook: prepare() ran it on this text already. A second scan could move a hook
    past its watchdog that the first scan alone did not (Gate A of #120)."""
    if _SEEN.get("text") == prompt:
        return list(_SEEN["hits"])
    from . import withheld_results as wr
    return wr.hits(prompt)


def hidden(prompt: str) -> bool:
    """withheld_results.hidden, once per hook (as hits)."""
    if _SEEN.get("text") == prompt:
        return _SEEN["hidden"]
    from . import withheld_results as wr
    return wr.hidden(prompt)


def timeout_answer(event: str) -> dict | None:
    """The watchdog's answer for a notification with a clean verdict: it passes with the note. None: the block."""
    if event != "user-prompt" or _VERDICT["v"] != "clean":
        return None
    return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": NOTE}}
