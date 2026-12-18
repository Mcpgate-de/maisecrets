"""The cleanup after the old vault references (removed in #215; Sensitive References replaced them).

maisecrets wrote a `Client-Vault` header into the client's config, or in Codex one `http_headers_helper` line, for an
MCP server that supported them, and kept one key per server in the store. At a session start `clean` takes back what
maisecrets itself put there. KEYS is the record of it and the last file that goes, so a step that fails (a locked
config, a store that does not answer) is tried again at the next start. A header or a helper line of someone else stays.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time
from pathlib import Path

from . import codex_layers, codex_servers, mcp_servers
from .state_files import DIR, _bounded, _read_or_raise
from .vault import HOME, _lock_for, atomic_write

HEADER = "client-vault"               # in lower case: a header name has no case
_HEADER_RE = re.compile(r"v=1, kid=:(?P<kid>[A-Za-z0-9+/]{43}=):")
KEYS = DIR / "keys.json"              # profile -> origin -> {"kid", …}
COPIES = DIR / "old-config-copies.json"     # profile -> the path of the config copy that its next start deletes
HELPER_KEY = "http_headers_helper"
HELPER_FILE = HOME / "bin" / "codex-vault-helper.py"
HELPER_STATE = DIR / "codex-helper.json"
# the helper first: HELPER_STATE leads a later start to it when its delete fails
FILES = (HELPER_FILE, DIR / "notes.json", DIR / "sent.json", DIR / "pending.json", DIR / "states.json",
         DIR / "codex-helper-runs.json", HELPER_STATE)
LOCK_STALE = 10.0                     # the client's own rule for the lock of its config file
BUDGET = 5.0                          # seconds for the waits on the config and our files, and again for the store


def clean(backend) -> str | None:
    """One line for the person when this start changed the client's config, else None. Costs one look into the folder
    when there is nothing to clean. Raises nothing that a later start could not repair."""
    try:
        here = set(os.listdir(DIR))
    except OSError:
        return None
    others = {f.name for f in FILES[1:]}
    if not here & {KEYS.name, COPIES.name, *others} or not mcp_servers._may_change_config():
        return None
    deadline = time.monotonic() + BUDGET
    who = mcp_servers.profile()
    if COPIES.name in here:
        with contextlib.suppress(OSError, RuntimeError):
            _drop_copy(who, deadline)               # first, and whatever a later step does: it holds credentials
    known = _read_or_raise(KEYS, deadline)
    mine = known.get(who)
    if not here & others and (who not in known if known else KEYS.name not in here):
        return None                                 # only the record of another profile is left, for its own start
    done, note = True, None
    if isinstance(mine, dict):
        try:
            note = _clean_config(who, _kids(mine), deadline)
        except (OSError, ValueError, RuntimeError):
            done = False
        done = _forget_keys(backend, known, time.monotonic() + BUDGET) and done     # a busy config takes none of it
    done = _delete_files() and done
    if done and isinstance(mine, dict) and not mcp_servers.is_codex():
        # an older maisecrets that started meanwhile may have written the header again, with the same key
        try:
            done = not _take_out(_json_config(mcp_servers.claude_json())[0], _kids(mine))
        except (OSError, ValueError):
            done = False
    if done:
        with contextlib.suppress(OSError, RuntimeError):
            _settle(who, mine, deadline)
    return note


def _kids(mine: dict) -> set:
    recs = [r for r in mine.values() if isinstance(r, dict)]
    return {r[f] for r in recs for f in ("kid", "rotating") if isinstance(r.get(f), str)}


def _settle(who: str, mine: object, deadline: float) -> None:
    """KEYS without this profile. An entry that an older maisecrets changed meanwhile stays, for the next start."""
    with _bounded(_lock_for(DIR / ".lock"), deadline):
        data = _read_or_raise(KEYS, deadline)
        if who in data and data[who] == mine:
            del data[who]
            if data:
                atomic_write(KEYS, json.dumps(data, indent=1))
        if not data:
            KEYS.unlink(missing_ok=True)


def _forget_keys(backend, known: dict, deadline: float) -> bool:
    """The key of each server leaves the store, also the one of another profile: nothing uses a key any more."""
    try:
        with _bounded(_lock_for(HOME / ".lock"), deadline):
            for who, recs in known.items():
                for origin in recs if isinstance(recs, dict) else ():
                    if time.monotonic() > deadline:
                        return False                # one slow answer at most runs past it; the next start goes on
                    backend.delete("_maisecrets_vref_" + hashlib.sha256(f"{who}\0{origin}".encode()).hexdigest()[:24])
    except (OSError, RuntimeError):
        return False
    return True


def _delete_files() -> bool:
    try:
        for f in FILES:
            f.unlink(missing_ok=True)
    except OSError:
        return False
    with contextlib.suppress(OSError):
        os.rmdir(DIR / "codex-helper-runs.json.lock")
    return True


def _note_copy(who: str, backup: Path, deadline: float) -> None:
    """The record of a config copy, written before the copy is: a start that dies later leaves no copy unknown."""
    with _bounded(_lock_for(DIR / ".lock"), deadline):
        atomic_write(COPIES, json.dumps({**_read_or_raise(COPIES, deadline), who: str(backup)}, indent=1))


def _drop_copy(who: str, deadline: float) -> None:
    """The copy holds each server's credentials, so it stays until the next start of its profile only. Only a name that
    maisecrets gives is deleted."""
    with _bounded(_lock_for(DIR / ".lock"), deadline):
        data = _read_or_raise(COPIES, deadline)
        path = data.pop(who, None)
        if isinstance(path, str) and (path.endswith(".maisecrets-backup") or Path(path) == _codex_backup()):
            Path(path).unlink(missing_ok=True)
        if data:
            atomic_write(COPIES, json.dumps(data, indent=1))
        else:
            COPIES.unlink(missing_ok=True)


# ------------------------------------------------------- the client's config --
def _clean_config(who: str, kids: set, deadline: float) -> str | None:
    """The line for the person. Raises when the config is not there, or cannot be read, parsed or locked now."""
    codex = mcp_servers.is_codex()
    removed, left, path, backup = _codex_lines(who, deadline) if codex else _claude_headers(who, kids, deadline)
    if not removed and backup.is_file():
        _note_copy(who, backup, deadline)           # one that an older maisecrets made
    what = "Client-Vault helper line" if codex else "Client-Vault header"
    parts = []
    if removed:
        parts.append(f"maisecrets took its old {what} out of {len(removed)} MCP server(s) in {path}: the vault "
                     "references it served are gone, and Sensitive References replaced them. A copy of the config "
                     f"stays until the next start: {backup}.")
    if left:
        parts.append(f"maisecrets could not take its old {what} out of {len(left)} MCP server(s) in {path}. It does "
                     f"nothing any more; you can delete the {HELPER_KEY} line that names {HELPER_FILE.name}.")
    return " ".join(parts) or None


_BOM = "\ufeff"


def _json_config(path: Path) -> tuple[dict, str]:
    """The config and the byte order mark it starts with, if any."""
    text = path.read_bytes().decode("utf-8")
    bom = _BOM if text.startswith(_BOM) else ""
    data = json.loads(text[len(bom):])
    return data if isinstance(data, dict) else {}, bom


def _json_text(data: dict) -> str:
    """`data` as the client writes it. Half of a surrogate pair (a text cut inside an emoji) has no UTF-8 form: it
    stays the escape that it was."""
    return re.sub("[\ud800-\udfff]", lambda m: f"\\u{ord(m[0]):04x}", json.dumps(data, indent=2, ensure_ascii=False))


def _claude_headers(who: str, kids: set, deadline: float) -> tuple[list, list, Path, Path]:
    """Takes each header with one of these kids out of the user-scope servers: under the client's own lock, with a copy
    first, and nothing else changes. The lock and the copy lie beside the path as the client names it."""
    path = mcp_servers.claude_json()
    backup = path.with_name(path.name + ".maisecrets-backup")
    real = path.resolve()           # a link stays a link: every step works on this one target
    if not real.is_file():
        raise OSError("the config is not there now")
    _drop_temp(str(real))
    if not _take_out(_json_config(real)[0], kids):
        return [], [], path, backup
    with _FolderLock(path.with_name(path.name + ".lock"), deadline):
        if mcp_servers.claude_json() != path or path.resolve() != real:
            raise OSError("the client uses another config file now")
        data, bom = _json_config(real)
        removed = _take_out(data, kids)
        if removed:
            _copy_and_replace(who, real, backup, bom + _json_text(data), deadline)
    return removed, [], path, backup


def _take_out(data: dict, kids: set) -> list:
    """The names of the servers whose header of ours went out of `data`."""
    removed = []
    servers = data.get("mcpServers")
    for name, spec in servers.items() if isinstance(servers, dict) else ():
        headers = spec.get("headers") if isinstance(spec, dict) else None
        for h in list(headers) if isinstance(headers, dict) else ():
            m = _HEADER_RE.fullmatch(headers[h]) if h.lower() == HEADER and isinstance(headers[h], str) else None
            if m and m["kid"] in kids:
                del headers[h]
                removed += [name] if name not in removed else []
        if name in removed and not headers:
            del spec["headers"]
    return removed


class _FolderLock:
    """A lock that is a folder, as Claude Code takes one for its config. One younger than LOCK_STALE is waited for, an
    older one is taken over. TimeoutError at the deadline."""

    def __init__(self, folder: Path, deadline: float) -> None:
        self.dir, self.deadline = folder, deadline

    def __enter__(self):
        while True:
            try:
                os.mkdir(self.dir, 0o700)
                self.ino = os.stat(self.dir).st_ino
                return self
            except FileExistsError:
                try:
                    if time.time() - os.stat(self.dir).st_mtime > LOCK_STALE:
                        os.rmdir(self.dir)
                        continue
                except FileNotFoundError:
                    continue                    # it went away: try again
                except OSError:
                    pass                        # a stale one that cannot be removed: the deadline ends the wait
                if time.monotonic() > self.deadline:
                    raise TimeoutError("the config lock is busy") from None
                time.sleep(0.05)

    def __exit__(self, *exc) -> None:
        with contextlib.suppress(OSError):
            if os.stat(self.dir).st_ino == self.ino:     # another process took it over as stale: it is theirs
                os.rmdir(self.dir)


def _copy_and_replace(who: str, real: Path, backup: Path, text: str, deadline: float, unchanged=lambda: True) -> bool:
    """The copy, then the new text. A config that could not be replaced needs no copy: it goes at once, or each start
    would make it again (Gate B of #215)."""
    _note_copy(who, backup, deadline)
    try:
        mcp_servers._backup(real, backup)
        if _replace(str(real), text, unchanged):
            return True
    except Exception:
        _drop(backup)
        raise
    _drop(backup)
    return False


def _drop(path) -> None:
    with contextlib.suppress(OSError):
        os.unlink(path)


def _drop_temp(real: str) -> None:
    """The temporary file of a start that died before its rename goes, also when nothing is left to take out. One
    younger than LOCK_STALE may belong to a start that runs now."""
    tmp = f"{real}.maisecrets.tmp"
    with contextlib.suppress(OSError):
        if time.time() - os.lstat(tmp).st_mtime > LOCK_STALE:
            os.unlink(tmp)


def _replace(real: str, text: str, unchanged=lambda: True) -> bool:
    """A temporary file in the same folder, renamed over `real` with its mode; not when `unchanged` says no right
    before the rename. The name is fixed (each caller holds the config lock): a start that died before its rename left
    the config as it was, so the next one comes here again and takes the rest of it away."""
    tmp = f"{real}.maisecrets.tmp"
    mode = os.stat(real).st_mode & 0o777
    with contextlib.suppress(OSError):
        os.unlink(tmp)                          # left by a process that died; never written through
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if not unchanged():
            return False
        os.replace(tmp, real)
        return True
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


# ---------------------------------------------------------------- Codex --
def _codex_backup() -> Path:
    return DIR / f"codex-config-{hashlib.sha256(codex_servers.profile().encode()).hexdigest()[:12]}.toml.backup"


def _codex_lines(who: str, deadline: float) -> tuple[list, list, Path, Path]:
    """Takes our helper line out of each entry of the user's config.toml. Codex takes no lock on that file, so the text
    is compared again right before the rename; only a write in the instant between the two is lost. A file in a git
    work tree is never written, and a line that cannot go alone stays: their names come back as the second list."""
    path, backup = Path(codex_servers.profile()), _codex_backup()
    for _attempt in range(2):
        if not path.is_file():
            raise OSError("the config is not there now")
        repo = in_a_repository(str(codex_servers.config_path()))
        if not repo:                    # a file in a git work tree is never touched, its temporary file neither
            _drop_temp(str(path))
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        data = _toml(text)
        if data is None:
            raise ValueError("config.toml does not parse")
        servers = data.get("mcp_servers")
        ours = [n for n, spec in servers.items() if isinstance(spec, dict) and is_ours(spec.get(HELPER_KEY))] \
            if isinstance(servers, dict) else []
        if not ours or repo:
            return [], ours, path, backup
        new, removed = text, []
        for name in ours:
            step = without_line(new, name)
            if step is not None:
                new = step
                removed.append(name)
        left = [n for n in ours if n not in removed]
        if not removed:
            return [], left, path, backup
        with _FolderLock(path.with_name(path.name + ".maisecrets.lock"), deadline):
            if path.read_bytes() == raw:
                if _copy_and_replace(who, path, backup, new, deadline, lambda: path.read_bytes() == raw):
                    return removed, left, path, backup
    raise OSError("Codex writes its config now")


_TAIL = " 2>/dev/null || echo '{}'"


def is_ours(value: object) -> bool:
    """A helper line this maisecrets home wrote: exactly its command, with any Python. A command that only names our
    files (a wrapper of the person's) is not ours."""
    import shlex
    if not isinstance(value, str) or not value.endswith(_TAIL):
        return False
    try:
        parts = shlex.split(value[:-len(_TAIL)])
    except ValueError:
        return False
    return len(parts) == 7 and parts[1:4] == ["-I", str(HELPER_FILE), str(HELPER_STATE)] \
        and os.path.realpath(parts[4]) == os.path.realpath(str(codex_servers.codex_home())) \
        and " ".join(shlex.quote(p) for p in parts) + _TAIL == value


def _toml(text: str) -> dict | None:
    toml = codex_layers._toml()
    try:
        return toml.loads(text) if toml else None
    except (ValueError, RecursionError):
        return None


def _table_re(name: str) -> re.Pattern:
    """The table header `[mcp_servers.<name>]` in its bare, basic-quoted or literal-quoted key form."""
    basic = "".join("\\" + ch if ch in '"\\' else f"\\u{ord(ch):04X}" if ord(ch) < 0x20 or ord(ch) == 0x7F else ch
                    for ch in name)
    forms = [re.escape(f'"{basic}"'), re.escape(f"'{name}'")]
    if re.fullmatch(r"[A-Za-z0-9_-]+", name):
        forms.append(re.escape(name))
    return re.compile(r"[ \t]*\[[ \t]*mcp_servers[ \t]*\.[ \t]*(?:" + "|".join(forms) + r")[ \t]*\][ \t]*(?:#.*)?")


def without_line(text: str, name: str) -> str | None:
    """text without our helper line of entry `name`, or None when that is not one line of its own: the parse before and
    after must differ in exactly that key."""
    want = _toml(text)
    if want is None:
        return None
    value = want["mcp_servers"][name].pop(HELPER_KEY)
    lines = text.splitlines(keepends=True)
    heads = [i for i, ln in enumerate(lines) if _table_re(name).fullmatch(ln.rstrip("\r\n"))]
    if len(heads) != 1:
        return None
    for i in range(heads[0] + 1, len(lines)):
        m = re.fullmatch(r"[ \t]*http_headers_helper[ \t]*=[ \t]*(\".*\")[ \t]*", lines[i].rstrip("\r\n"))
        if m and (_toml("v = " + m.group(1)) or {}).get("v") == value:
            new = "".join(lines[:i] + lines[i + 1:])
            return new if _toml(new) == want else None
    return None


def in_a_repository(path: str) -> bool:
    """The file, as named or as its link target, lies in a git work tree: a repository carries it."""
    return any(os.path.lexists(os.path.join(d, ".git"))
               for start in (os.path.abspath(path), os.path.realpath(path))
               for d in map(str, Path(start).parents))
