"""The second net for a tool result (claude-mod/maisecrets-mod.mjs, `session.append` on the door `tool-result`).

In Claude Code a PostToolUse hook that fails does not withhold the output, and a failed command takes the
PostToolUseFailure path, whose answer cannot replace it. The mod sees each row before the client stores and sends it.

The mod decides from positive evidence only. The PostToolUse hook leaves a receipt for each result it checked
(note_receipts): a file `<id>.json` in RECEIPTS of the maisecrets home, written after its answer, with the SHA-256 of
the texts the stored row may hold (row_digests: the output as Claude Code renders it for Bash, Read and an MCP tool),
bound by an HMAC-SHA256 (the key of 32 random bytes in the maisecrets home, mode 600) to the session, the call's
tool_use_id and the time. The mod gets the key and the folder once from `hooks/dispatch.py mod-result` (the request
`{"net_key": true}`) and passes a row unscanned only when a receipt of that call verifies and one of its digests
equals the digest of the row's texts. Any other row goes to mask_result (`hooks/dispatch.py mod-result`). The hook
writes nothing into its answer for the mod: the mod registers no classic hook, so Claude Code in an organization
passes over none of its hooks (#112).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat

from .placeholder import KEY_RE

KEY_NAME = "second_net.key"  # in the maisecrets home: a Read tool or a Bash command that names it is refused (C8)
_KEY_HEX = re.compile(r"[0-9a-f]{64}")
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
RECEIPTS = "net-receipts"     # in the maisecrets home: one receipt per checked tool result
RECEIPT_AGE_S = 300          # older receipts go at the next write; the mod takes none older than RECEIPT_USE_S
RECEIPT_USE_S = 120
RECEIPTS_MAX = 400
_SESSION = re.compile(r"[A-Za-z0-9_-]{1,128}")
_TOOL = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_KEY = re.compile("\u27e6(" + KEY_RE + ")(?::[^\u27e7\n]{0,80})?\u27e7")
_AGENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
# the reasons the mod's band names (claude-mod WHY); another reason sends none, so an older mod (a third word of at
# most 32 characters) reads every marker (Gate A of #176)
_WHY = frozenset({"timeout", "busy", "rate_limited", "refused", "network", "unavailable", "answer"})
# The mod waits RESULT_MS (20 s) for mask_result (claude-mod/maisecrets-mod.mjs). Inside it the name check of a tool
# result gets the window of a hook (remote_layer.tool_deadline: 10 s of the 16 s window, #105): without one, all
# pieces of a long text shared the wait of one piece and the text ended `partial` after the first. 16 s leaves 4 s for
# the Python start, the masking and the answer; the store calls end a second before the window (vault.hook_deadline)
WINDOW_S = 16.0


def band() -> dict | None:
    """The rest of the name check of this process's result for the mod's band (#105, B11): {"share", "mode"}, and
    "cause" when the source could not be asked (ner_health.CAUSES, #132), or None. Never a text of the result."""
    from . import remote_layer
    b = remote_layer.NER_DOWN.get("band")
    if not b:
        return None
    out = {"share": int(b[0]), "mode": str(b[1])}
    if len(b) > 2 and b[2]:
        out["cause"] = str(b[2])
    elif out == {"share": 0, "mode": "rules"}:
        # the reason of a service that works but did not answer this result (timeout, busy …): the band names it
        # (#176). Only for a result with no checked part that went to the AI with the rules; a cause goes first: it
        # is a state of the session, and its own line names it
        why = str(remote_layer.NER_DOWN.get("why") or "")
        if why in _WHY:
            out["why"] = why
    return out


def checked() -> bool:
    """The name service checked this process's result (#132: the mod's down state ends). Read only when no band is
    set: a rest goes first."""
    from . import remote_layer
    return remote_layer.NER_DOWN.get("checked") is True


def _rest() -> str:
    """` rest SHARE MODE[ CAUSE | why:REASON]` for the marker when the name check left a rest, ` rest ok` when the
    service checked the result, else ""."""
    try:
        b = band()
        if not b:
            return " rest ok" if checked() else ""
    except Exception:  # noqa: BLE001 - no band; the marker stands
        return ""
    return f" rest {b['share']} {b['mode']}" + (f" {b['cause']}" if "cause" in b else
                                                  f" why:{b['why']}" if "why" in b else "")


def _make_key(path, replace: bool) -> None:
    """A new key file, mode 600, written whole before it gets its name: a hook that reads at the same moment finds no
    file or a whole one. Without ``replace`` an existing key stays (of two first hooks at once, the first one wins)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{KEY_NAME}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, (secrets.token_hex(32) + "\n").encode("ascii"))
    finally:
        os.close(fd)
    try:
        if replace:
            os.replace(tmp, path)
        else:
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass
            except OSError:              # a file system without hard links
                if not os.path.lexists(path):
                    os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _read_key(path) -> str:
    """The text of the key file: no link followed, no wait on a FIFO or a device (O_NONBLOCK), a regular file only. A
    key file that others may read gets mode 600 again."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("the key of the second net is no regular file")
        if os.name == "posix" and st.st_mode & 0o077:
            os.fchmod(fd, 0o600)
        return os.read(fd, 256).decode("ascii", "replace").strip()
    finally:
        os.close(fd)


def _key_path():
    from .home import HOME, _check_home
    _check_home()
    return HOME / KEY_NAME


def new_net_key() -> bytes:
    """A new key in place of the old one: the mod asks for it at each session start (mod-result, {"net_key": "new"}),
    so a key that leaked into a session's output is worth nothing in the next one. A hook that marks with the old key
    at that moment gives a marker that counts as none: the mod masks that result and asks for the key again."""
    _make_key(_key_path(), replace=True)
    return net_key()


def net_key() -> bytes:
    """The key of the marker: 32 random bytes in the maisecrets home (KEY_NAME, mode 600), made at the first use and
    anew at each start of the mod (new_net_key). A damaged key file is made anew (the mod then asks for the key again:
    a marker with the old key counts as none). Raises when the key can neither be read nor made: the hook then writes
    no marker, and the mod masks the result. The key goes to no log and no answer of a hook: only to the mod, on stdout
    of mod-result. A command of the agent that names it is refused (shell_commands, "the key of the second net"), and
    the result hook masks it wherever it stands in a tool result (hide_key)."""
    path = _key_path()
    for replace in (False, True):
        try:
            text = _read_key(path)
        except FileNotFoundError:
            _make_key(path, replace=False)
            text = _read_key(path)
        if _KEY_HEX.fullmatch(text):
            return bytes.fromhex(text)
        if not replace:
            _make_key(path, replace=True)
    raise ValueError("second net key")


KEY_WITHHELD = "[maisecrets: the key of its second net, withheld]"


def key_forms() -> list[str]:
    """The spellings of the current key that a tool result could show: hex (either case: the replace ignores case),
    base64 and base64url without padding. Read only when the file exists, never made here; [] on any failure."""
    try:
        path = _key_path()
        if not os.path.lexists(path):
            return []
        text = _read_key(path)
    except Exception:  # noqa: BLE001 - no key: nothing to hide
        return []
    if not _KEY_HEX.fullmatch(text):
        return []
    raw = bytes.fromhex(text)
    return [text, base64.b64encode(raw).decode("ascii").rstrip("="),
            base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")]


def hide_key(text: str, forms: list[str]) -> tuple[str, list[str]]:
    """``text`` with each spelling of the key (key_forms) replaced by KEY_WITHHELD, and the spellings it held (for the
    transcript scrub, as a stored value's). The hex is matched in any case."""
    found = []
    for form in forms:
        # base64 with its padding, if any
        rx = re.compile(re.escape(form), re.IGNORECASE) if form == forms[0] else re.compile(re.escape(form) + "=*")
        if rx.search(text):
            found.extend(dict.fromkeys(m.group(0) for m in rx.finditer(text)))
            text = rx.sub(KEY_WITHHELD, text)
    return text, found


def hide_counted(text: str, forms: list[str], hit: dict, values: list) -> str:
    """hide_key for hooks.post_tool: each spelling found counts as a hit and goes to the transcript scrub."""
    text, found = hide_key(text, forms)
    hit["n"] += len(found)
    values.extend(found)
    return text


def row_digest(texts: list) -> str:
    """The first 32 hex digits of the SHA-256 of a row's texts: their number, then each text, NUL between them. The mod
    computes the same over the texts of a stored tool_result (claude-mod/maisecrets-mod.mjs, rowDigest)."""
    joined = "\0".join([str(len(texts)), *texts])
    return hashlib.sha256(joined.encode("utf-8", "surrogatepass")).hexdigest()[:32]


_NO_OUTPUT = "(Bash completed with no output)"


def _text_blocks(blocks) -> list | None:
    if isinstance(blocks, list) and blocks and all(isinstance(b, dict) and b.get("type") == "text"
                                                    and isinstance(b.get("text"), str) for b in blocks):
        return [b["text"] for b in blocks]
    return None


def row_texts(tool: str, output) -> list:
    """The texts that Claude Code stores in the tool_result row for this output, one list for each form it may take.
    Measured on Claude Code 2.1.332 (harness bash_echo, read_env, mcp_rehydrate): an MCP tool's row holds the text
    blocks as they are, Bash's row the stdout, Read's row the file's lines numbered from startLine with a tab. Any other
    tool or shape gives no form: no receipt, and the mod scans the row."""
    if isinstance(output, str):
        return [[output]]
    texts = _text_blocks(output)
    if texts is not None:
        return [texts]
    if not isinstance(output, dict):
        return []
    if tool.startswith("mcp__"):
        texts = _text_blocks(output.get("content"))
        return [texts] if texts is not None else []
    if tool == "Bash":
        out, err = output.get("stdout"), output.get("stderr")
        if not isinstance(out, str) or not isinstance(err, str) or output.get("isImage") or output.get("interrupted"):
            return []
        if not out and not err:
            return [[_NO_OUTPUT]]
        if not err:
            return [[out]]
        return [[f"{out}\n{err}" if out else err]]
    if tool == "Read" and output.get("type") == "text" and isinstance(output.get("file"), dict):
        f = output["file"]
        content, start = f.get("content"), f.get("startLine", 1)
        if not isinstance(content, str) or not isinstance(start, int) or isinstance(start, bool):
            return []
        return [["\n".join(f"{start + n}\t{line}" for n, line in enumerate(content.split("\n")))]]
    return []


def receipt_mac(key: bytes, r: dict) -> str:
    """The proof of a receipt: the first 32 hex digits of HMAC-SHA256 over its fields, one line each. The mod computes
    the same (claude-mod/maisecrets-mod.mjs, receiptMac)."""
    text = "\n".join(("receipt", "1", r["session"], r["id"], str(r["at"]), r["kind"], r["rest"],
                      "1" if r["sref"] else "0", r["tool"], ",".join(r["digests"])))
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def receipt_dir():
    from .home import HOME, _check_home
    _check_home()
    return HOME / RECEIPTS


def make_receipt(key: bytes, payload: dict, answer: dict, at: int):
    """The receipt of a PostToolUse answer, or None: a Codex answer (a decision), a block, a call without a well-formed
    id or session, or an output whose stored form is not known gets none, and the mod scans that row."""
    if not isinstance(answer, dict) or "decision" in answer or answer.get("continue") is False:
        return None
    call, session, tool = payload.get("tool_use_id"), payload.get("session_id"), payload.get("tool_name")
    if not (isinstance(call, str) and _CALL_ID.fullmatch(call) and isinstance(session, str)
            and _SESSION.fullmatch(session) and isinstance(tool, str) and _TOOL.fullmatch(tool)):
        return None
    hso = answer.get("hookSpecificOutput") or {}
    if not isinstance(hso, dict):
        return None
    out = next((k for k in ("updatedToolOutput", "updatedMCPToolOutput") if k in hso), None)
    output = hso[out] if out else payload.get("tool_response")
    digests = sorted({row_digest(t) for t in row_texts(tool, output)})
    if not digests:
        return None
    raw = payload.get("tool_response")
    try:
        sref = "⟦sref:" in (raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False))
    except (TypeError, ValueError):
        sref = False
    r = {"v": 1, "session": session, "id": call, "at": int(at), "kind": "masked" if out else "checked",
         "rest": _rest()[len(" rest "):], "sref": sref, "tool": tool, "digests": digests}
    r["mac"] = receipt_mac(key, r)
    return r


def write_receipt(r: dict) -> None:
    """The receipt as `<id>.json` (mode 600, written whole before it gets its name, no link followed), and the old ones
    out. Raises on a failure: then the mod scans the row."""
    folder = receipt_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(folder)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError("the receipt folder is no folder")
    if os.name == "posix":
        if st.st_uid != os.getuid():
            raise OSError("the receipt folder is not the person's own")
        if st.st_mode & 0o077:
            os.chmod(folder, 0o700)
    tmp = folder / f".{r['id']}.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, json.dumps(r, separators=(",", ":")).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, folder / f"{r['id']}.json")
    _prune(folder, r["at"])


def _prune(folder, now: float) -> None:
    try:
        entries = []
        for e in os.scandir(folder):
            try:
                entries.append((e.stat(follow_symlinks=False).st_mtime, e.path))
            except OSError:
                pass
        entries.sort()
        old = [p for m, p in entries if now - m > RECEIPT_AGE_S]
        old += [p for m, p in entries[:max(0, len(entries) - RECEIPTS_MAX)] if p not in old]
        for p in old:
            try:
                os.unlink(p)
            except OSError:
                pass
    except OSError:
        pass


def note_receipts(hooks_module) -> None:
    """The PostToolUse hook leaves a receipt for the mod after its answer (make_receipt, write_receipt): only for the
    answer that the handler writes in its own thread, written and flushed before the receipt. The watchdog's answer
    (another thread) gets none, so the watchdog does no file work before its exit (hooks.py), and a crash's answer
    comes after the handler raised and gets none. The receipt names the output of that
    answer by its digests, so a row the client built from anything else (an answer it dropped as too late, another
    hook's output) does not match it. Only a Claude Code payload gets one (Codex has no mod). The key is read when the
    payload comes, before the handler runs: no key, no receipt. Nothing goes into the answer itself."""
    import threading
    import time
    state = {"payload": None, "done": False, "key": None, "thread": None}
    handler = hooks_module.post_tool

    def watched(payload, *args, **kwargs):
        if isinstance(payload, dict) and payload.get("tool_response") is not None \
                and hooks_module.client_of(payload) == "claude":
            try:
                state["key"] = net_key()
                state["payload"] = payload
                state["thread"] = threading.current_thread()
            except Exception:  # noqa: BLE001 - no key: no receipt, and the mod scans the result
                state["payload"] = None
        try:
            return handler(payload, *args, **kwargs)     # its answer goes out through _out, here or after the return
        except BaseException:
            state["payload"] = None                      # the crash's answer gets no receipt
            raise
    setattr(hooks_module, "post_tool", watched)
    write = hooks_module._out

    def out(obj):
        write(obj)
        payload = state["payload"]
        if payload is None or state["done"] or threading.current_thread() is not state["thread"]:
            return
        state["done"] = True
        try:
            r = make_receipt(state["key"], payload, obj, time.time())
            if r is not None:
                write_receipt(r)
        except Exception:  # noqa: BLE001 - no receipt: the mod scans the result
            pass
    hooks_module._out = out


def _keys(text: str) -> set:
    return {m.group(1) for m in _KEY.finditer(text)}


def mask_result(payload: dict) -> dict:
    """_mask_result, with the ner.log lines of this call marked as the second net's (#176), for this call only."""
    from . import ner_setup
    ner_setup.VIA["v"] = "net"
    try:
        return _mask_result(payload)
    finally:
        ner_setup.VIA["v"] = ""


def _mask_result(payload: dict) -> dict:
    """The texts of a result that no tool-result hook of maisecrets marked, masked as hooks.post_tool masks them, with
    the note on unchecked names that post_tool's hook adds. Answers {"texts": [...], "changed": bool, "note": str},
    the texts in the same order, or {"withheld": True} when the name setting withholds an unchecked result. Raises on
    any failure: the mod then withholds the result. Writes no row: hooks.log counts hook runs, and this is none."""
    texts = payload.get("texts")
    if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
        raise ValueError("texts")
    session = payload.get("session_id") if isinstance(payload.get("session_id"), str) else None
    from . import detect, hooks, mcp_servers
    from .home import regions_from_config
    from .placeholder import REFERENCES
    from .sources import PLUGIN_SOURCES
    from .tool_withhold import with_unchecked_names
    from .vault import load_config
    detect.use_regions(regions_from_config)
    detect.use_sources(PLUGIN_SOURCES)
    detect.use_references(REFERENCES)
    mcp_servers.use_client("claude")
    # the shape of a Claude Code payload (prompt_id): the answer is Claude's updatedToolOutput. No file path, so a
    # value in a test file is masked here, where post_tool may keep it as a fixture
    tool = str(payload.get("tool_name") or "tool")[:80]
    hook_payload = {"hook_event_name": "PostToolUse", "prompt_id": "mod", "session_id": session,
                    "cwd": str(payload.get("cwd") or ""), "tool_name": tool, "tool_input": {},
                    "tool_response": list(texts)}
    from .vault import hook_deadline
    hook_deadline(WINDOW_S)
    from .remote_layer import NER_DOWN
    NER_DOWN["band"] = None               # the band of this result only
    NER_DOWN["checked"] = False
    try:                                  # the window holds until the answer: the store calls of the scrub too
        out = hooks.post_tool(hook_payload)
        out = with_unchecked_names(hook_payload, out if isinstance(out, dict) else {}, False, load_config)
        hso = out.get("hookSpecificOutput") or {}
        new = hso.get("updatedToolOutput")
        note = hso.get("additionalContext") if isinstance(hso.get("additionalContext"), str) else ""
        rest = band()                     # the mod's band: the share and the mode, no text (#105, B11)
        extra = {"rest": rest} if rest else ({"checked": True} if checked() else {})
        if new is None:
            return {"texts": texts, "changed": False, "note": note, **extra}
        if isinstance(new, str):
            return {"withheld": True, **extra}     # with_unchecked_names withheld it: one text in place of the result
        if not isinstance(new, list) or len(new) != len(texts) or not all(isinstance(t, str) for t in new):
            raise ValueError("answer")
        _scrub_later(texts, new, session, payload.get("agent_id"))
        return {"texts": new, "changed": new != texts, "note": note, **extra}
    finally:
        hook_deadline(None)


def _scrub_later(texts: list, new: list, session: str | None, agent) -> None:
    """The client keeps the tool's own record of the result (toolUseResult) as the tool made it, and writes the row
    after this answer: a detached child masks the values of the new placeholders in the transcript of this session,
    found by its id, and for a subagent's result in that subagent's transcript (<session>/subagents/agent-<id>.jsonl).
    The values come from the store by the keys the masking put in. Never raises."""
    try:
        from .vault import Vault, load_config
        cfg = load_config()
        if not cfg.get("scrub_transcript", True):
            return
        keys = set().union(*(_keys(t) for t in new)) - set().union(*(_keys(t) for t in texts))
        vault = Vault(cfg)
        values = [v for v in (vault.backend.get(k) for k in sorted(keys)) if v]
        from .hooks import GZIP_HELD, _SESSION_ID_RE, _scrub_transcript_later, held_forms
        # a text withheld for its gzip (#119): its lines, as the tool gave them
        values += held_forms([t for t, n in zip(texts, new) if n == GZIP_HELD and t != GZIP_HELD])
        if not values:
            return
        _scrub_transcript_later("", values, [], session=session)
        if isinstance(agent, str) and _AGENT.fullmatch(agent) and session and _SESSION_ID_RE.fullmatch(session):
            from pathlib import Path
            base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"
            name = agent if agent.startswith("agent-") else "agent-" + agent
            for path in base.glob(f"*/{session}/subagents/{name}.jsonl"):
                _scrub_transcript_later(str(path), values, [])
    except Exception:  # noqa: BLE001 - the answer stands; the scrub is the transcript's, not the model's
        pass
