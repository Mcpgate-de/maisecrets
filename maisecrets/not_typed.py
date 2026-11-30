"""#123: a notification of the client that nobody typed enters with placeholders, so an unattended session goes on.

The prompt hook blocks a notification with a value and waits for `/maisecrets send`. Nobody types that in an
unattended run: on 2026-11-29 a session stood still for seven hours. The mod can tell such a text from a typed one
(`prompt.submit` gives the origin `task-notification`, which the client sets) and can change the text that the model
reads (measured for an MCP task's result, #107). So the mod asks Python here for each notification that is no proven
MCP task's result: the values of both detector channels and the store's exact values become placeholders, as in a
prompt the mod rewrites. The prompt hook then sees the masked text and lets it through; its primer tells the model what
the placeholders are.

What stays as before: a subagent's report that proves itself (C19) goes on as it came, and the hook passes it; a text
with invisible characters goes on as it came, and the hook blocks it (C20). Without the mod the prompt hook cannot tell
a notification from a typed text with the same tag and cannot change a prompt, so it blocks as before
(docs/THREAT-MODEL.md, C19).

A scheduled prompt (CronCreate, ScheduleWakeup) is different: the client gives the model its own copy of the prompt it
fires, so a rewrite in the mod changes only what the prompt hook sees (measured on Claude Code 2.1.332, harness
scheduled_prompt_masked). Its values are masked earlier, when the model schedules it: the PreToolUse hook replaces each
value in the `prompt` of the call with a placeholder of this session, as for a message to another session (C1). The
fired prompt then holds no value, and it passes the prompt hook with the mod and without it."""
from __future__ import annotations


def notification(payload: dict, cfg: dict, session: str) -> dict:
    """The mod's answer for a notification of the client that no other path rewrote: {"text", "count"} with a
    placeholder for each value, or {} (the text goes on as it came, and the prompt hook decides it)."""
    from . import demo, events, hooks
    from . import withheld_results as wr
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or wr.hidden(prompt):
        return {}                   # the hook blocks it (C20)
    if cfg.get("pass_agent_reports", True) and hooks.agent_report(
            {**payload, "transcript_path": demo._find_transcript(session) or ""}, prompt):
        return {}                   # a proven report: the hook passes it as it came (C19)
    matches = wr.hits(prompt)       # the rules of both channels: what the hook finds in a notification
    if not matches and not hooks._has_live(cfg):
        return {}
    vault = hooks.Vault(cfg)
    rewritten, entries, values, stored, matches = hooks._take_values_out(prompt, matches, cfg, vault, session)
    if not matches and not stored["n"]:
        return {}
    if cfg.get("scrub_transcript", True):
        # the client's own record of the notification keeps the text as it came (as for a prompt the mod rewrote)
        hooks._scrub_transcript_later("", values, [], session=session)
    events.record("UserPromptSubmit", "claude", entries, outcome="rewritten by the mod: a notification")
    return {"text": rewritten, "count": len(matches) + stored["n"]}


def scheduled(payload: dict, cfg: dict, tool_input) -> dict:
    """PreToolUse of a call that schedules a prompt: its `prompt` with a placeholder for each value the prompt hook
    would block when the prompt fires (the detector's prompt rules and the store's exact values), and a line that tells
    the model. {} when the prompt holds none."""
    from . import hooks
    text = tool_input.get("prompt") if isinstance(tool_input, dict) else None
    if not isinstance(text, str) or not text:
        return {}
    session = payload.get("session_id")
    # the fired prompt reaches the hook as a typed one and admits each reference it names (C4): a key of another
    # session, which the model can guess, must not get in that way (Gate A of #123)
    from .placeholder import find_refs
    refs = list(dict.fromkeys(k for k, _a, _b in find_refs(text)))
    if refs:
        vault = hooks.Vault(hooks.load_config())
        foreign = [k for k in refs if vault.status(k, session) in ("foreign-session", "no-session")]
        if foreign:
            return hooks._deny(f"maisecrets: the scheduled prompt names {', '.join(foreign)}, which this session was "
                               "not given. The task was not scheduled. Write the prompt without it.")
    matches = hooks._prompt_hits(text)
    if not matches and not hooks._has_live(cfg):
        return {}
    rewritten, entries, _values, _stored, _m = hooks._take_values_out(text, matches, cfg, hooks.Vault(cfg), session)
    if rewritten == text:
        return {}
    out = hooks._updated(payload, {**tool_input, "prompt": rewritten})
    shown = ", ".join(dict.fromkeys(e.ref for e in entries)) or "the stored values"
    out["hookSpecificOutput"]["additionalContext"] = (
        f"maisecrets: the scheduled prompt holds placeholders ({shown}) instead of the values, because maisecrets "
        "would block the prompt when it fires and nobody may be there to send it. The placeholders work in this "
        "session as anywhere else.")
    return out
