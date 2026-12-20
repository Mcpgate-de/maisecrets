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
fired prompt then holds no value, and it passes the prompt hook with the mod and without it. Its text is recorded:
the fired prompt reaches the hook with no source, as a typed one, and a recorded text admits no reference and changes
no setting (C4, C22). The mod records the text of every prompt of origin scheduled-trigger as well."""
from __future__ import annotations

import hashlib
import os
import re
import time
import unicodedata

# how long the text of a scheduled prompt counts as not typed: a recurring task of Claude Code ends after 7 days, a
# durable one can fire in a later session
RECORD_DAYS = 30


def _dir():
    from .home import HOME
    return HOME / "scheduled"


def _even(t: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFC", t)).strip()


def _form(text: str) -> str:
    """The form a record is named by: the text in its command form (`/ms list` is `/maisecrets:list`, as the hook reads
    it; Gate B, round 3) with its white space and Unicode form evened out, before and after (the command form is read
    from one line; Gate B, round 4). _control reads this form too, so no text it lets through shares a record with a
    control (Gate B, round 5)."""
    from .prompt_commands import canonical
    return _even(canonical(_even(text)))


def _name(text: str) -> str:
    """The name of a record: the SHA-256 of _form, case folded, so a client that trims, rewraps or recases the text
    it fires still matches (Gate B, round 2)."""
    return hashlib.sha256(_form(text).casefold().encode("utf-8", "surrogatepass")).hexdigest()


def record(text) -> bool:
    """The text of a prompt that a task will fire: when it comes back as a prompt, the person did not type it. By
    the text alone, not by the session: a durable task fires in a later one. False when it could not be written;
    never raises.

    A record of a text with a placeholder never expires: only the record keeps the fired text from bringing the key
    into another session (C4), and how late a durable task can fire is a client limit nobody measured (Gate B,
    round 6). Such a record holds one byte; a record of a text without one goes after RECORD_DAYS."""
    if not isinstance(text, str) or not text:
        return False
    try:
        from .placeholder import find_refs
        d = _dir()
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        now = time.time()
        for n in os.listdir(d):
            try:
                st = os.lstat(d / n)
                if st.st_size == 0 and now - st.st_mtime > RECORD_DAYS * 86400:
                    os.unlink(d / n)
            except OSError:
                pass
        p = d / _name(text)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            if find_refs(text):
                os.write(fd, b"r")          # kept for good (C4)
        finally:
            os.close(fd)
        os.utime(p)
        return True
    except Exception:  # noqa: BLE001 - no record: the caller decides (scheduled refuses a text with a reference)
        return False


def scheduled_text(prompt) -> bool:
    """Whether this prompt is the text of a scheduled task (record): it then admits no reference and changes no
    setting, as any prompt the person did not type. A person who types the same text only loses those rights."""
    if not isinstance(prompt, str) or not prompt.strip():
        return False
    try:
        os.stat(_dir() / _name(prompt))
        return True
    except FileNotFoundError:
        pass            # Windows says so also when the folder is a file: the folder decides below
    except Exception:  # noqa: BLE001 - the records cannot be read: not the person's, so no key comes in (C4)
        return True
    import stat
    try:
        return not stat.S_ISDIR(os.stat(_dir()).st_mode)     # no record here; a folder that is no folder: unreadable
    except FileNotFoundError:
        return False    # no record was ever written
    except Exception:  # noqa: BLE001 - as above
        return True


def recorded(prompt) -> bool:
    """Whether a record of this text exists. Unlike scheduled_text, records that cannot be read give False: this only
    adds a line to a block notice (#124)."""
    if not isinstance(prompt, str) or not prompt.strip():
        return False
    try:
        return (_dir() / _name(prompt)).is_file()
    except Exception:  # noqa: BLE001 - no line then
        return False


# the lines of a block notice when the blocked prompt is the text of a scheduled task, which waits for the person on
# each fire (#124): a value stored or a term added after the call masked it, or a task maisecrets did not see made (a
# task file); and a file that a mention names and that came after the call
LATE_VALUE = ("This prompt is the text of a scheduled task, and it holds a value, so it waits here each time it "
              "fires. Schedule it again with CronCreate or ScheduleWakeup (delete a recurring task first): its prompt "
              "then gets a placeholder.")
LATE_MENTION = ("This prompt is the text of a scheduled task, so it waits here each time it fires while the file "
                "exists. Schedule it again without the @ (delete a recurring task first), and ask for a Read of the "
                "file in it.")


def _marker(text: str) -> bool:
    """Whether a text holds a {{Name}} marker in any case or wrap: its record would also stand for the person's typed
    marker, which a recorded text does not take (Gate B, rounds 4 and 5)."""
    from . import term_files
    form = re.sub(r"\{\{([^{}]{1,200})\}\}", lambda m: "{{" + m.group(1).title() + "}}", _form(text))
    return bool(term_files.marker_forms(form))


def _control(text: str) -> bool:
    """Whether a text carries a maisecrets control that only the person may send: a settings change, a term command,
    the removal of an import or a stored value (not-a-secret), the demo switch, a deletion, a connector login, the ssh
    consent sentences (allow ssh, accept ssh files), a check ms:(...) or an inline ms:(value). Read in the text as it
    is and in the form its record is named by (_form), so a rewrapped command does not get a record that its typed
    copy shares."""
    from . import check_value, demo, not_a_secret, settings, term_files, value_files
    from .prompt_commands import canonical
    for t in dict.fromkeys((text, canonical(text), _form(text), _form(text).casefold())):     # as _name reads it
        if re.match(r"\s*/maisecrets:(?:forget|sref)\b|\s*maisecrets\s*:\s*(?:forget|sref)\b", t, re.I):
            return True         # a deletion and a connector login count only as the person's (C22)
        if term_files.parse_command(t) or check_value.parse_all(t) is not None or check_value.inline_marks(t):
            return True
        if settings.IN_A_COMMAND_RE.search(t) or value_files.removal_in_command(t) or not_a_secret.in_a_command(t) \
                or demo.in_a_command(t) \
                or re.search(r"maisecrets:\s*(?:allow\s+ssh\s+\S|accept\s+ssh\s+files)", t, re.I) \
                or settings.parse_prompt(t):
            return True
    return False


def forget_typed(payload: dict) -> None:
    """The mod's question for a prompt the person typed (origin composer or bridge): that text is the person's, so a
    record of it goes (a task file could have made one, and the person's own copy would lose its rights). Not for the
    origin sdk of a Cowork task (#140): there a message of the Dispatch agent and an accepted suggestion have it too,
    and a model's copy of a recorded text would take the record away, so the next fire would count as typed (C4,
    C22). The person's own copy in Cowork only keeps the limits of the recorded text."""
    try:
        if payload.get("origin") in ("composer", "bridge") and isinstance(payload.get("prompt"), str):
            os.unlink(_dir() / _name(payload["prompt"]))
    except Exception:  # noqa: BLE001 - no record, or none to remove
        pass


def mark_fired(payload: dict) -> dict:
    """The mod's call for a prompt of origin scheduled-trigger: its text counts as not typed, also for a task that
    no CronCreate call of this session made (a task file, another client). Always {}."""
    if payload.get("origin") == "scheduled-trigger":
        record(payload.get("prompt"))       # each fire renews it: a durable task can fire after RECORD_DAYS
    return {}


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


def _mention_refusal(text: str, payload: dict, cfg: dict) -> dict | None:
    """The refusal of a scheduled prompt with an @mention of a file that exists: the prompt hook blocks it on each
    fire, and nobody may be there (#124). Judged in the cwd of the call and at the time of the call: a durable task can
    fire in another folder, and a file can come later (the block notice then says so, LATE_MENTION)."""
    from . import hooks
    mention = hooks._blocking_mention(text, str(payload.get("cwd") or ""), cfg)
    if not mention:
        return None
    cut = (" (a value in the path became a placeholder, which ends the path)" if f"@{mention}⟦" in text
           else "")
    return hooks._deny(f"maisecrets: the scheduled prompt mentions @{mention}, a file or folder that exists{cut}. "
                       "maisecrets blocks such a prompt each time it fires, because the client would send what it "
                       "names. The task was not scheduled. Write the prompt without the @ and ask for a Read.")


def scheduled(payload: dict, cfg: dict, tool_input) -> dict:
    """PreToolUse of a call that schedules a prompt: its `prompt` with a placeholder for each value the prompt hook
    would block when the prompt fires (the detector's prompt rules, both channels for a text that starts like a
    notification, and the store's exact values), and a line that tells the model. {} when the prompt holds none. A
    prompt that the hook would block for another reason on each fire (an @mention, invisible characters in a
    notification) is refused (#124)."""
    from . import hooks
    text = tool_input.get("prompt") if isinstance(tool_input, dict) else None
    if not isinstance(text, str) or not text:
        return {}
    session = payload.get("session_id")
    # a control is refused, not recorded: a record would also refuse the person's own typed copy of it (Gate B,
    # round 2), and without a record the fired control would count as typed
    if _control(text):
        return hooks._deny("maisecrets: the scheduled prompt carries a maisecrets command that only the person sends. "
                           "The task was not scheduled. Write the prompt without it.")
    if _marker(text):
        return hooks._deny("maisecrets: the scheduled prompt holds a {{Name}} form, which maisecrets reads as a name "
                           "to mask when the person types it. The task was not scheduled. Write it without the double "
                           "braces.")
    note = text.lstrip().startswith("<task-notification>")
    from . import withheld_results
    if note and withheld_results.hidden(text):
        # the prompt hook blocks such a notification on each fire, before it masks anything (C20; Gate B of #124)
        return hooks._deny("maisecrets: the scheduled prompt starts like a notification and holds invisible characters "
                           "(Unicode tag characters or variation selectors). maisecrets blocks such a prompt each time "
                           "it fires. The task was not scheduled. Write the prompt without them.")
    # a key this session cannot resolve now: refused, also one that does not exist yet (the model can guess the next
    # key of a counter, Gate B). The fired text admits none anyway (record)
    from .placeholder import find_refs
    refs = list(dict.fromkeys(k for k, _a, _b in find_refs(text)))
    if refs:
        vault = hooks.Vault(hooks.load_config())
        foreign = [k for k in refs if vault.status(k, session) != "ok"]
        if foreign:
            return hooks._deny(f"maisecrets: the scheduled prompt names {', '.join(foreign)}, which this session was "
                               "not given. The task was not scheduled. Write the prompt without it.")
    # the rules the prompt hook uses when the text fires: both channels for a text that starts like a notification
    # (Gate B of #124: a value that only the tool channel finds was never masked, and each fire waited)
    if note:
        matches = withheld_results.hits(text)
    else:
        matches = hooks._prompt_hits(text)
    if not matches and not hooks._has_live(cfg):
        rewritten, entries = text, []
    else:
        rewritten, entries, _v, _s, _m = hooks._take_values_out(text, matches, cfg, hooks.Vault(cfg), session)
    # judged on the text that fires: a placeholder ends a mention's path, so the masked text can name a folder that
    # exists (Gate A of #124), and a value in a file name no longer names the file (Gate B). The values found are
    # stored also when the call is refused, as for the refusal below
    refused = _mention_refusal(rewritten, payload, cfg)
    if refused:
        return refused
    # the fired text admits no reference only with its record: without one, a text with a reference is refused
    if not record(rewritten) and (refs or entries):
        return hooks._deny("maisecrets: the scheduled prompt names a placeholder, and maisecrets could not record it "
                           "as a scheduled text. The task was not scheduled.")
    if rewritten == text:
        return {}
    out = hooks._updated(payload, {**tool_input, "prompt": rewritten})
    shown = ", ".join(dict.fromkeys(e.ref for e in entries)) or "the stored values"
    out["hookSpecificOutput"]["additionalContext"] = (
        f"maisecrets: the scheduled prompt holds placeholders ({shown}) instead of the values, because maisecrets "
        "would block the prompt when it fires and nobody may be there to send it. The placeholders work in this "
        "session as anywhere else.")
    return out
