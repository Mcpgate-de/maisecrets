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
KEYS = DIR / "keys.json"              # profile -> origin -> {"kid", …}, or {"backup": path} once only the copy is left
HELPER_KEY = "http_headers_helper"
HELPER_FILE = HOME / "bin" / "codex-vault-helper.py"
HELPER_STATE = DIR / "codex-helper.json"
# the helper first: HELPER_STATE leads a later start to it when its delete fails
FILES = (HELPER_FILE, DIR / "notes.json", DIR / "sent.json", DIR / "pending.json", DIR / "states.json",
         DIR / "codex-helper-runs.json", HELPER_STATE)
LOCK_STALE = 10.0                     # the client's own rule for the lock of its config file
BUDGET = 5.0                          # seconds for every wait of one start together


def clean(backend) -> str | None:
    """One line for the person when this start changed the client's config, else None. Costs one look into the folder
    when there is nothing to clean. Raises nothing that a later start could not repair."""
    try:
        here = set(os.listdir(DIR))
    except OSError:
        return None
    if not here & {KEYS.name, *(f.name for f in FILES[1:])} or not mcp_servers._may_change_config():
        return None
    deadline = time.monotonic() + BUDGET
    known = _read_or_raise(KEYS, deadline)
    who = mcp_servers.profile()
    mine = known.get(who)
    done, note, backup = True, None, None
    if isinstance(mine, dict):
        if "backup" in mine:
            done = _drop_backup(mine["backup"])         # the copy stayed for one start
        else:
            try:
                note, backup = _clean_config(_kids(mine), deadline)
            except (OSError, ValueError, RuntimeError):
                done = False
            done = _forget_keys(backend, known, deadline) and done
    done = _delete_files() and done
    if done:
        with contextlib.suppress(OSError, RuntimeError):
            _settle(who, mine, backup, deadline)
    return note


def _kids(mine: dict) -> set:
    recs = [r for r in mine.values() if isinstance(r, dict)]
    return {r[f] for r in recs for f in ("kid", "rotating") if isinstance(r.get(f), str)}


def _settle(who: str, mine: object, backup: str | None, deadline: float) -> None:
    """KEYS without this profile, or with the path of the config copy for the next start. An entry that an older
    maisecrets changed meanwhile stays, for the next start."""
    with _bounded(_lock_for(DIR / ".lock"), deadline):
        data = _read_or_raise(KEYS, deadline)
        if who in data and data[who] == mine:
            del data[who]
            if backup:
                data[who] = {"backup": backup}
            if data:
                atomic_write(KEYS, json.dumps(data, indent=1))
        if not data:
            KEYS.unlink(missing_ok=True)


def _forget_keys(backend, known: dict, deadline: float) -> bool:
    """The key of each server leaves the store, also the one of another profile: nothing uses a key any more."""
    try:
        with _bounded(_lock_for(HOME / ".lock"), deadline):
            for who, recs in known.items():
                for origin in recs if isinstance(recs, dict) and "backup" not in recs else ():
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


def _drop_backup(path: object) -> bool:
    """The copy holds each server's credentials, so it stays for one start only. KEYS names it; only a name that
    maisecrets gives is deleted."""
    if isinstance(path, str) and (path.endswith(".maisecrets-backup") or Path(path) == _codex_backup()):
        try:
            Path(path).unlink(missing_ok=True)
        except OSError:
            return False
    return True


# ------------------------------------------------------- the client's config --
def _clean_config(kids: set, deadline: float) -> tuple[str | None, str | None]:
    """(the line for the person, the path of the copy, also one of an earlier start). Raises when the config cannot
    be read, parsed or locked now."""
    codex = mcp_servers.is_codex()
    removed, left, path, backup = _codex_lines(deadline) if codex else _claude_headers(kids, deadline)
    kept = str(backup) if backup.is_file() else None
    what = "Client-Vault helper line" if codex else "Client-Vault header"
    parts = []
    if removed:
        parts.append(f"maisecrets took its old {what} out of {len(removed)} MCP server(s) in {path}: the vault "
                     "references it served are gone, and Sensitive References replaced them. A copy of the config "
                     f"stays until the next start: {backup}.")
    if left:
        parts.append(f"maisecrets could not take its old {what} out of {len(left)} MCP server(s) in {path}. It does "
                     f"nothing any more; you can delete the {HELPER_KEY} line that names {HELPER_FILE.name}.")
    return " ".join(parts) or None, kept


def _json_config(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _claude_headers(kids: set, deadline: float) -> tuple[list, list, Path, Path]:
    """Takes each header with one of these kids out of the user-scope servers: under the client's own lock, with a copy
    first, and nothing else changes. The lock and the copy lie beside the path as the client names it."""
    path = mcp_servers.claude_json()
    backup = path.with_name(path.name + ".maisecrets-backup")
    if not path.is_file() or not _take_out(_json_config(path), kids):
        return [], [], path, backup
    with _FolderLock(path.with_name(path.name + ".lock"), deadline):
        if mcp_servers.claude_json() != path:
            raise OSError("the client uses another config file now")
        data = _json_config(path)
        removed = _take_out(data, kids)
        if removed:
            mcp_servers._backup(path, backup)
            # a link stays a link: the rename goes over its target
            _replace(str(path.resolve()), json.dumps(data, indent=2, ensure_ascii=False))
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


def _replace(real: str, text: str, unchanged=lambda: True) -> bool:
    """A temporary file in the same folder, renamed over `real` with its mode; not when `unchanged` says no right
    before the rename."""
    tmp = f"{real}.maisecrets.{os.getpid()}.tmp"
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


def _codex_lines(deadline: float) -> tuple[list, list, Path, Path]:
    """Takes our helper line out of each entry of the user's config.toml. Codex takes no lock on that file, so the text
    is compared again right before the rename. A file in a git work tree is never written, and a line that cannot go
    alone stays: their names come back as the second list."""
    path, backup = Path(codex_servers.profile()), _codex_backup()
    for _attempt in range(2):
        if not path.is_file():
            return [], [], path, backup
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        data = _toml(text)
        if data is None:
            raise ValueError("config.toml does not parse")
        servers = data.get("mcp_servers")
        ours = [n for n, spec in servers.items() if isinstance(spec, dict) and is_ours(spec.get(HELPER_KEY))] \
            if isinstance(servers, dict) else []
        if not ours or in_a_repository(str(codex_servers.config_path())):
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
                mcp_servers._backup(path, backup)
                if _replace(str(path), new, lambda: path.read_bytes() == raw):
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
