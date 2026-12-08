"""Cowork (the Claude desktop app's Cowork tab) runs Claude Code in a Linux VM and marks it with
CLAUDE_CODE_ENTRYPOINT=remote_cowork (measured 2026-11-21, desktop 6.28899.6, Claude Code 2.1.330). Cowork knows a
plugin's commands by their short name only (`/maisecrets`, the entry), and it draws no panel, no row above the prompt
and no dropped or blocked prompt: an answer the mod drops, or the prompt hook's block, is not seen there. The mod's
answer to a command the prompt hook answers goes to the model as a request to show it (show_answer), and the hints
name such a command in its text form, `maisecrets: term add NAME` (forms.cowork)."""
from __future__ import annotations

import os
import re

ENTRYPOINT = "remote_cowork"
# the Cowork cloud entry points: Claude Code's own list of them is remote_cowork and remote_cowork_trigger (desktop app
# 6.28899.6, app.asar)
ENTRYPOINTS = frozenset({ENTRYPOINT, "remote_cowork_trigger"})


# On 2026-12-04 (desktop app 18.19841.1) the turns of a task before the AI's first tool call ran in a relay
# (`sdk-cli`, Claude Code 2.1.285) that loads no plugin at all (#158); the measurement below (0.9.46) saw a spare
# process that did load it. On 2026-12-08 (desktop app 18.35363.2) the app showed the prompt hook's block of such
# turns (no rewrite). docs/PROTECTION-MATRIX.md keeps the measurements.
# the first turn of a Cowork task runs in a spare Claude Code process that the VM started ahead (`--preload`, its
# spare socket): no CLAUDE_CODE_ENTRYPOINT in its environment, so Claude Code names itself sdk-cli there (2.1.335);
# the task's own process (remote_cowork) takes the conversation over after that turn (upgrade_relay_marker). The VM
# marks the spare with CLAUDE_CODE_REMOTE=true and a remote environment type (cloud_default), measured live with
# 0.9.46. Claude Code on the web runs in such a remote worker too, and its first turn may match the same way: no
# variable of the spare's environment names Cowork alone (CLAUDE_CODE_IS_COWORK exists in the binary, but it was not
# in the measured environment). A nested `claude -p` that the AI starts from that turn inherits the same variables and
# names itself sdk-cli too (from a later turn it keeps remote_cowork: nested_claude), so the two cannot be told
# apart (Gate review of !815): this guess only shows texts and refuses more (the Cowork answers, the connector and
# deposit refusals). It never makes a prompt the person's (C22): typed_parts and settings.nested_program read the
# variable itself, and a command in the first turn is not run (FIRST_TURN_TEXT)
_FIRST_TURN_ENTRIES = ("", "sdk-cli")
_ON = ("1", "true", "yes", "on")


def entrypoint() -> str:
    """CLAUDE_CODE_ENTRYPOINT, or ENTRYPOINT in the first turn of a Cowork task (the spare process, see above)."""
    entry = os.environ.get("CLAUDE_CODE_ENTRYPOINT", "")
    if entry in _FIRST_TURN_ENTRIES and os.environ.get("CLAUDE_CODE_REMOTE", "").strip().lower() in _ON \
            and os.environ.get("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE", "").strip():
        return ENTRYPOINT
    return entry


def first_turn() -> bool:
    """The guess of entrypoint(): a remote worker whose own entry point is sdk-cli or none (the first turn of a Cowork
    task, or a nested `claude -p` there)."""
    return entrypoint() != os.environ.get("CLAUDE_CODE_ENTRYPOINT", "")


# the answer to a maisecrets command in the first turn: it did not run, and the AI gets this line, not the text
FIRST_TURN_TEXT = ("maisecrets: the first message of a Cowork task cannot run a maisecrets command, because maisecrets "
                   "cannot tell that turn from a program that the AI starts. Nothing ran, and the AI did not get the "
                   "text of the message. Send the same message again.")
# the head of a command and the near forms that carry a name (terms._NEAR_RE: `maisecrets term add NAME`)
_COMMAND_RE = re.compile(r"\s*(?:/(?:maisecrets|ms)(?![\w/-])|maisecrets\s*:|maisecrets\s+terms?\s+(?:add|remove)\b)",
                         re.I)


def first_turn_command(prompt: object) -> tuple | None:
    """(lead, tail) of a maisecrets command in the first turn (first_turn), with the blocks the desktop app added
    around it (split_added); None for any other prompt. A text the cut cannot split counts when it names maisecrets:
    it is withheld too."""
    if not first_turn() or not isinstance(prompt, str):
        return None
    parts = split_added(prompt)
    if parts is None:
        return ("", "") if "maisecrets" in prompt.lower() else None
    return (parts[0], parts[2]) if _COMMAND_RE.match(parts[1]) else None


# a nested `claude -p` that the AI starts from its Bash in a Cowork task keeps CLAUDE_CODE_ENTRYPOINT=remote_cowork
# (Claude Code changes only `cli` to sdk-cli under -p), so its prompt looked like the person's. Measured in the VM
# (Claude Code 2.1.336): its hooks run under a second claude process, `claude -p …` ← timeout ← bash ← the task's
# own /opt/claude-code/bin/claude, all in one PID namespace; the person's prompt has one claude above it. A nested
# run whose parent exits (`nohup claude -p … &` in a Bash call that ends) is reparented and not seen
# (docs/KNOWN-GAPS.md)
_ANCESTORS_MAX = 64


def _is_claude(argv: list) -> bool:
    names = [a.rsplit("/", 1)[-1] for a in argv[:2]]
    return bool(names) and (names[0] == "claude" or (names[0].startswith("node") and names[1:] == ["claude"]))


def nested_claude(proc: str = "/proc") -> bool:
    """Whether a second claude process stands above this one: the client runs inside the Bash of another claude
    (Linux; False where there is no /proc, or when the chain cannot be read)."""
    count, pid = 0, os.getpid()
    for _ in range(_ANCESTORS_MAX):
        try:
            with open(f"{proc}/{pid}/cmdline", "rb") as f:
                argv = f.read(4096).decode("utf-8", "replace").split("\0")
            with open(f"{proc}/{pid}/status", encoding="utf-8", errors="replace") as f:
                ppid = next((int(line.split()[1]) for line in f if line.startswith("PPid:")), 0)
        except (OSError, ValueError, IndexError):
            return False
        count += _is_claude(argv)
        if count >= 2:
            return True
        if ppid <= 1:
            return False
        pid = ppid
    return False


def active() -> bool:
    """Whether this process serves a Cowork session."""
    return entrypoint() in ENTRYPOINTS


def typed_sdk(payload: dict) -> bool:
    """Whether a prompt of the mod's origin `sdk` is the person's own prompt in a Cowork task (#139): typed_parts."""
    return typed_parts(payload) is not None


# the blocks the desktop app adds to the person's message in a Cowork task (#140, read in app.asar): after the text a
# note that waited (drainPendingNotifications), the widget hint (appendWidgetContextHint) and a file left out of the
# upload list (leftOutNote), each after an empty line; before the text of a first message the pending reminders, one
# per line, and an empty line (consumePendingSystemReminder). The Cowork server puts its time zone block before each
# message too, joined with one line break (#139)
_TAG_RE = re.compile(r"</?(?:system-reminder|widget_context_hint)\b", re.I)
_TAILS = ("system-reminder", "widget_context_hint")


def split_added(prompt: str) -> tuple | None:
    """(lead, the person's text, tail): the blocks the desktop app put before and after the text, cut exactly. None
    when a tag of these blocks stays in the text: a tag in a block, a block that is not in its place, or one in another
    case. Text in or between the blocks is never the person's (a note's text can come from a model)."""
    # by index, and each part sliced once: a prompt with many blocks costs no copy per block (Gate A)
    begin = _lead_end(prompt)
    end = len(prompt)
    while True:
        tag = next((t for t in _TAILS if prompt.endswith(f"</{t}>", begin, end)), None)
        start = prompt.rfind(f"\n\n<{tag}>", begin, end) if tag else -1
        if start < 0 or _TAG_RE.search(prompt, start + len(tag) + 4, end - len(tag) - 3):
            break
        end = start
    if _TAG_RE.search(prompt, begin, end):
        return None
    return prompt[:begin], prompt[begin:end], prompt[end:]


_OPEN, _CLOSE = "<system-reminder>", "</system-reminder>"
# the time zone block that the Cowork server puts before each message (#139); Claude Code 2.1.335 matches the same text
_TIME_ZONE_BLOCK = re.compile(r"<system-reminder>The user's timezone is [A-Za-z0-9/_+-]{1,64} \(UTC[+-]\d{2}:\d{2}\)\."
                              r"(?: Message sent at [A-Za-z]{3} \d{4}-\d{2}-\d{2} \d{2}:\d{2} local time\.)?"
                              r"</system-reminder>")


def _lead_end(prompt: str) -> int:
    """Where the person's text starts: after the reminder blocks before it, or 0 when the prompt does not start with
    them exactly. The desktop app puts the pending reminders of a first message there, one per line, then an empty
    line. The Cowork server puts its time zone block before every message (#139), and Claude Code joins it to the text
    with one line break; a note before it (a first message) ends with one line break or an empty line. Only the time
    zone block may stand before the text with one line break: a note's text can come from a model, and a close tag in
    it must not make a line of it the person's (Gate B)."""
    pos = 0
    while prompt.startswith(_OPEN, pos):
        close = prompt.find(_CLOSE, pos + len(_OPEN))
        if close < 0 or _TAG_RE.search(prompt, pos + len(_OPEN), close):
            return 0
        time_zone = _TIME_ZONE_BLOCK.fullmatch(prompt, pos, close + len(_CLOSE)) is not None
        pos = close + len(_CLOSE)
        sep = 2 if prompt.startswith("\n\n", pos) else 1 if prompt.startswith("\n", pos) else 0
        if not sep:
            return 0
        pos += sep
        if prompt.startswith(_OPEN, pos) and (sep == 1 or _TIME_ZONE_BLOCK.match(prompt, pos)):
            continue
        return pos if sep == 2 or time_zone else 0
    return 0


def typed_parts(payload: dict) -> tuple | None:
    """(lead, text, tail) of the person's own prompt in a Cowork task (#139), with the blocks the desktop app added cut
    off (split_added, #140); None for any other prompt. The desktop app sends the person's message with no origin, and
    Claude Code 2.1.334 names such a prompt of a non-interactive session `sdk`; a machine turn keeps its own kind
    (task-notification, scheduled-trigger, plugin, peer, unclassified). Only the task entry point counts: the trigger
    entry point starts from a schedule, and `claude -p` or an SDK host has another one. The prompt must pass the
    person's other checks too, as it came and without the blocks: the mod sends no source and no agent id (a
    subagent's prompt raises no prompt.submit), so the text decides: no peer wrapper, no text of a fired task."""
    from . import settings
    prompt = payload.get("prompt")
    if payload.get("origin") != "sdk" or os.environ.get("CLAUDE_CODE_ENTRYPOINT") != ENTRYPOINT \
            or not isinstance(prompt, str):
        return None
    parts = split_added(prompt)
    # blocks alone hold no text of the person (Gate B)
    if parts is None or (not parts[1].strip() and (parts[0] or parts[2])) or not settings.typed_by_the_person(payload) \
            or not settings.typed_by_the_person({**payload, "prompt": parts[1]}):
        return None
    return parts


def person_parts(payload: dict) -> tuple | None:
    """(lead, text, tail) of a prompt the person typed: for the origin composer or bridge the whole prompt, or in a
    Cowork task its cut parts (split_added), and None there when the cut fails or leaves no text; the cut parts of
    the person's prompt of the origin sdk in a Cowork task (typed_parts); None for any other prompt. In a Cowork
    task a later message has the origin human in the transcript, and Claude Code 2.1.335 gives the mod the kind
    composer for it, with the server's blocks before the text (#139, measured with claude -p)."""
    prompt = payload.get("prompt")
    if payload.get("origin") in ("composer", "bridge") and isinstance(prompt, str):
        entry = entrypoint()
        if entry not in ENTRYPOINTS:
            return "", prompt, ""
        from . import settings
        if settings.nested_program(payload) is not None:
            # a claude -p of the AI in the task (nested_claude) can send its message with the origin human, which the
            # mod gets as composer: its sref login and its read commands are not the person's (C22)
            return None
        if entry != ENTRYPOINT:
            # a scheduled task's session (remote_cowork_trigger, not measured): no block is cut there, so a prompt with
            # a block has no text of the person's (as for sdk, Gate B); one with none (the routed /maisecrets NAME) is
            return None if _TAG_RE.search(prompt) else ("", prompt, "")
        parts = split_added(prompt)
        # a block that is not in its place, or blocks alone: nothing of it is the person's text, as for sdk (a note
        # after the text can come from a model, Gate B)
        return parts if parts is not None and parts[1].strip() else None
    return typed_parts(payload)


def names_off(cfg) -> bool:
    """Whether names are off in this Cowork task: Cowork, and no name source set. Measured on 0.9.22: the name service
    on the person's computer (127.0.0.1) is not reachable from the VM, and a gateway in Cowork is a claude.ai
    connector, not an MCP server of the VM's configuration, so `ner gateway NAME` cannot name it."""
    if not active():
        return False
    conf = cfg.get("remote_detector") if isinstance(cfg, dict) else None
    return not (isinstance(conf, dict) and conf.get("url"))


# why names are off in Cowork, for the person (the status) and for the model (the session start)
NAMES_WHY = ("a name service on your computer is not reachable from Cowork, and a gateway name service needs a "
             "gateway login in this task first (maisecrets: sref login URL, where the gateway offers a device login)")


# what the model gets in place of a command the hook answered: the answer only, never the typed command (it can carry
# a name or a value), and no `maisecrets:` at the start, so the prompt hook reads no command in it
_SHOW = ("The person ran a maisecrets command, and maisecrets carried it out. Show the person this answer exactly as "
         "it is, in a code block, and add nothing:\n\n")
# the request for an answer that maisecrets wrote as Markdown (it starts with MARKDOWN_LEAD): the app shows its link
# as a link and its steps as a list. A plain answer keeps the code block: Markdown would join its lines into one
# paragraph
_SHOW_MD = ("The person ran a maisecrets command, and maisecrets carried it out. Show the person this answer exactly "
            "as it is, as Markdown (not in a code block), and add nothing:\n\n")
MARKDOWN_LEAD = "**maisecrets:"


# the request when the answer could not be checked: nothing of the answer goes to the model
UNCHECKED = (_SHOW + "maisecrets: the command was carried out, but its answer could not be checked, so it is not "
             "shown here.")


def _masked_request(payload: dict, answer: str, added: tuple = ("", "")) -> str | None:
    """The request to show `answer`: its commands in their Cowork form (forms.cowork), then each value masked as in
    any prompt the mod passes on. A placeholder in the answer reaches the prompt hook as plain brackets, so it never
    counts as one the person typed (C4). `added`: the blocks the desktop app put before and after the person's text
    (split_added), which go on to the model around the request, masked with it; when the rewrite leaves that text to the
    prompt hook, the request goes without them. None when the rewrite was not possible (no valid session, the rewrite
    off)."""
    from . import forms, hooks
    from .placeholder import CLOSE, OPEN
    lead, tail = added
    show = _SHOW_MD if answer.startswith(MARKDOWN_LEAD) else _SHOW
    text = (lead + show + forms.cowork(answer) + tail).replace(OPEN, "[").replace(CLOSE, "]")
    masked = hooks.rewrite_prompt({**payload, "prompt": text, "origin": None})
    if isinstance(masked.get("text"), str):
        return masked["text"]
    session = payload.get("session_id")
    # {} from a rewrite that ran: no value in the text. {} before it ran: unknown, so nothing of it is sent
    ran = (isinstance(session, str) and hooks._SESSION_ID_RE.fullmatch(session) is not None
           and hooks.load_config().get("rewrite_prompts", True))
    if masked == {} and ran and (lead or tail):
        # a block can make the rewrite leave the text to the prompt hook ({} for a <task-notification> or an @mention,
        # Gate B), and {} then says nothing of the answer: the text goes as it is only when the rules and the store
        # find no value in it (as masked_output checks), else the request goes without the blocks
        from .demo import _has_value
        return _masked_request(payload, answer) if _has_value(text, hooks.load_config()) else text
    return text if masked == {} and ran else None


def show_answer(payload: dict, answer: str, added: tuple = ("", "")) -> dict:
    """The mod's answer in Cowork for a command the prompt hook answered: the prompt becomes a request to show the
    answer, with each value in it masked (_masked_request), between the blocks the desktop app added (`added`). When
    the rewrite was not possible, the request is a fixed line without them, also on any error (a lock that timed out,
    a store that cannot be read)."""
    try:
        text = _masked_request(payload, answer, added)
    except Exception:  # noqa: BLE001 - the answer cannot be checked: the fixed line instead
        text = None
    return {"text": text if text is not None else UNCHECKED}


# the output in a demo answer when it could not be checked: nothing of it
OUTPUT_UNCHECKED = "maisecrets: the command was carried out, but its output could not be checked, so it is not shown."


def masked_output(payload: dict, output: str) -> str:
    """A command's output for the demo answer in Cowork (demo.cowork_own), which enters the transcript: masked as in
    show_answer, or OUTPUT_UNCHECKED when the rewrite was not possible. No prompt hook reads a demo answer, so a text
    the rewrite left to that hook (an @mention) is shown only when the rules and the store find no value in it. The
    caller keeps the demo's own step out of this rewrite (demo._INSIDE). Any error (a lock that timed out, a store
    that cannot be read) gives OUTPUT_UNCHECKED."""
    try:
        text = _masked_request(payload, output)
        show = next((s for s in (_SHOW, _SHOW_MD) if text is not None and text.startswith(s)), None)
        if show is None:
            return OUTPUT_UNCHECKED
        text = text[len(show):]
        from . import hooks
        from .demo import _has_value
        if _has_value(text, hooks.load_config()):
            return OUTPUT_UNCHECKED
        return text
    except Exception:  # noqa: BLE001 - the output cannot be checked: it is not shown
        return OUTPUT_UNCHECKED
