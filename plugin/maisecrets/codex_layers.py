"""Whether something other than the user's own config.toml can decide a Codex MCP server: a project layer of the
session folder, a profile in the file, or a profile file beside it. Each question errs toward yes. Standard library
only; Python 3.11 or later (tomllib)."""
from __future__ import annotations

import os
import stat

MAX_FILE = 4 * 1024 * 1024            # a config file larger than this is not read: no header


def _toml():
    try:
        import tomllib
    except ImportError:               # Python before 3.11
        return None
    return tomllib


def load(path: str) -> dict | None:
    """The parsed TOML file, or None when it is missing, no regular file, too large, unreadable or not TOML. The open
    does not block: a FIFO at the path would hold the helper past the deadline of Codex (Gate A and Gate B review)."""
    toml = _toml()
    if toml is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            with os.fdopen(fd, "rb", closefd=False) as f:
                raw = f.read(MAX_FILE + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_FILE:
            return None
        data = toml.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


_SERVER_KEYS = ("mcp_servers", "non_prefixed_mcp_tool_names")


def _mentions_servers(node: object, depth: int = 0) -> bool:
    """Any key `mcp_servers` at any depth: a project layer can also carry servers inside a profile table. The feature
    `non_prefixed_mcp_tool_names` changes the tool names of servers, so it counts the same (Fable review)."""
    if depth > 64:
        return True
    if isinstance(node, dict):
        return any(k in _SERVER_KEYS or _mentions_servers(v, depth + 1) for k, v in node.items())
    if isinstance(node, list):
        return any(_mentions_servers(v, depth + 1) for v in node)
    return False


def _ancestors(folder: str) -> list[str]:
    out: list[str] = []
    for start in (os.path.abspath(folder), os.path.realpath(folder)):
        d = start
        while True:
            if d not in out:
                out.append(d)
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
    return out


def _is_codex_home(dot: str, codex_home: str) -> bool:
    return os.path.abspath(dot) == os.path.abspath(codex_home) or os.path.realpath(dot) == os.path.realpath(codex_home)


def project_brings_servers(folder: object, codex_home: str) -> bool:
    """True when a project layer of this session folder has an `mcp_servers` table, when such a file cannot be read
    or parsed, or when the folder is unknown. Codex reads `<dir>/.codex/config.toml` from the project root down to the
    folder; this looks from the folder up to the file system root, which is the same set or more. The `.codex`
    folder that is the user's CODEX_HOME is the user layer, not a project layer (Codex skips it too); it is compared
    as given and resolved, because a linked config.toml says nothing about where CODEX_HOME is (Gate B review)."""
    if not isinstance(folder, str) or not folder or not os.path.isabs(folder) or _toml() is None:
        return True
    for d in _ancestors(folder):
        dot = os.path.join(d, ".codex")
        if _is_codex_home(dot, codex_home):
            continue
        path = os.path.join(dot, "config.toml")
        if not os.path.lexists(path):
            continue
        data = load(path)
        if data is None or _mentions_servers(data):
            return True
    return False


def user_entry_is_plain(data: dict | None, name: str, url: str) -> bool:
    """The user's config has this entry with this URL as its own, and no profile of the user can replace it: a top
    level `profile` key, or `mcp_servers` inside `profiles`, could give the entry another URL."""
    if not isinstance(data, dict) or "profile" in data or _mentions_servers(data.get("profiles")):
        return False
    servers = data.get("mcp_servers")
    spec = servers.get(name) if isinstance(servers, dict) else None
    return isinstance(spec, dict) and spec.get("url") == url and "command" not in spec


def profile_files_bring_servers(codex_home: str) -> bool:
    """A profile file `<CODEX_HOME>/<name>.config.toml` (selected with --profile) that has servers, or that does not
    parse."""
    try:
        names = os.listdir(codex_home)
    except OSError:
        return True
    for n in names:
        if n.endswith(".config.toml"):
            data = load(os.path.join(codex_home, n))
            if data is None or _mentions_servers(data):
                return True
    return False
