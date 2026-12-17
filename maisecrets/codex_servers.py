"""The MCP servers of a Codex user (codex-cli 0.162.0): the user's config.toml, the folder a session began in,
and the user entry behind a tool name.

- The PostToolUse payload names the tool only (`mcp__<server>__<tool>`), with no server, URL or scope. The server is
  found by Codex's own name rule; a project layer with servers, or a name that two entries could make, names none.
- A repository's `.codex/config.toml` merges deeply over the user's file and can give a user entry another URL
  (codex_layers.py).

Needs tomllib (Python 3.11+); without it, and on Windows, no server is named.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from . import codex_layers
from .vault import _DEFAULT_HOME, HOME, _lock_for, atomic_write


def available() -> bool:
    """The server of a Codex tool name can be told: tomllib exists, and this is not Windows (not measured there)."""
    return os.name != "nt" and codex_layers._toml() is not None


def codex_home() -> Path:
    """CODEX_HOME as Codex takes it, not resolved: a linked config.toml says nothing about where the folder is."""
    base = os.environ.get("CODEX_HOME")
    return Path(os.path.abspath(os.path.expanduser(base))) if base else Path.home() / ".codex"


def config_path() -> Path:
    """The user layer of Codex: the only file maisecrets changes."""
    return codex_home() / "config.toml"


def profile() -> str:
    return os.path.realpath(str(config_path()))


def _origin_ok(url: object) -> bool:
    from .mcp_servers import origin_of
    return bool(origin_of(url))


def config_or_raise() -> dict:
    """The user's config.toml, {} when it is absent or no TOML; one that cannot be read raises OSError (#201)."""
    data = codex_layers.load(profile())
    if data is None and available() and os.path.exists(profile()):
        Path(profile()).read_bytes()
    return data or {}


def user_servers(data: dict | None = None) -> dict[str, str]:
    """name -> URL of each user entry with an https URL (streamable HTTP, not switched off)."""
    if data is None:
        data = codex_layers.load(profile()) or {}
    servers = data.get("mcp_servers")
    if not isinstance(servers, dict):
        return {}
    return {name: spec["url"] for name, spec in servers.items()
            if isinstance(name, str) and isinstance(spec, dict) and "command" not in spec
            and spec.get("enabled", True) is not False and _origin_ok(spec.get("url"))}


SESSIONS = HOME / "vault-refs" / "codex-sessions.json"   # session id -> {"cwd", "t"}: the folder a session began in
SESSION_TTL = 7 * 24 * 3600


def note_session(payload: dict) -> None:
    """At SessionStart: the folder of the session. Codex fixes the server URLs from the project layers of this folder;
    a later turn in another folder keeps them (Gate B review)."""
    session, cwd = payload.get("session_id"), payload.get("cwd")
    if isinstance(session, str) and session and isinstance(cwd, str) and cwd:
        # what Codex merged at this start: a project layer or a profile file with servers. A layer the agent deletes
        # later does not change the URLs of this session, so the record keeps the answer of the start (Fable review)
        home = str(codex_home())
        moved = codex_layers.project_brings_servers(cwd, home) or codex_layers.profile_files_bring_servers(home)
        _first_folder(session, cwd, moved)


def _session_folder(session: str) -> str | None:
    """The folder recorded at the SessionStart of this session, when the start saw no project layer or profile file
    with servers; else None. Only SessionStart records one: a result without it notes nothing, also when the record
    failed or expired (Gate A and Gate B review, round 2), and a record without the answer of the start counts as
    one that saw servers."""
    try:
        data = json.loads(SESSIONS.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    rec = data.get(session) if isinstance(data, dict) else None
    if not isinstance(rec, dict) or not isinstance(rec.get("cwd"), str) or rec.get("moved") is not False:
        return None
    return rec["cwd"]


def _first_folder(session: str, cwd: str, moved: bool = True) -> str | None:
    """The first folder recorded for this session; this cwd when there is none yet. None when the file is damaged.
    A later SessionStart of the same session (a resume, a new Codex process that merges the layers again) can only
    raise `moved`, never lower it, and so can a start in another folder (Fable review of !94)."""
    SESSIONS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)     # a first start: the folder is not there yet
    with _lock_for(SESSIONS.parent / ".lock"):
        try:
            data = json.loads(SESSIONS.read_text(encoding="utf-8"))
        except FileNotFoundError:
            data = {}
        except (OSError, ValueError, RecursionError):
            return None
        data = data if isinstance(data, dict) else {}
        rec = data.get(session)
        now = time.time()
        data = {k: v for k, v in data.items() if isinstance(v, dict) and isinstance(v.get("t"), (int, float))
                and now - v["t"] < SESSION_TTL}
        if isinstance(rec, dict) and isinstance(rec.get("cwd"), str):
            raised = rec.get("moved") is not False or bool(moved) or rec["cwd"] != cwd
            data[session] = {"cwd": rec["cwd"], "t": now, "moved": raised}
            atomic_write(SESSIONS, json.dumps(data, indent=1))
            return rec["cwd"]
        data[session] = {"cwd": cwd, "t": now, "moved": bool(moved)}
        atomic_write(SESSIONS, json.dumps(data, indent=1))
        return cwd


def plugin_server_names(home: Path | None = None) -> list[str] | None:
    """The names of the MCP servers of the installed Codex plugins (`plugins/cache/<market>/<plugin>/<version>`): they
    share the tool names of user entries. Every place Codex reads (codex-rs 0.162.0: the manifests `.codex-plugin/`,
    `.claude-plugin/`, `.cursor-plugin/plugin.json` and a root `plugin.json`; `mcpServers` inline or as a path; the
    files `.mcp.json` and `mcp.json`) is read, more is no harm. None when one cannot be read (then no tool name is
    trusted; Gate A and Gate B review, round 2)."""
    base = (home or codex_home()) / "plugins" / "cache"
    names: list[str] = []
    try:
        versions = [v for m in base.iterdir() if m.is_dir() for p in m.iterdir() if p.is_dir()
                    for v in p.iterdir() if v.is_dir()]
    except FileNotFoundError:
        return names
    except OSError:
        return None

    def read(f: Path):
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            raise LookupError(str(f)) from None

    def servers_of(data: object, mcp_file: bool) -> dict:
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if servers is None and mcp_file and isinstance(data, dict):
            servers = {k: s for k, s in data.items() if isinstance(s, dict)}
        return servers if isinstance(servers, dict) else {}

    try:
        for v in versions:
            root = os.path.realpath(v)
            files = [v / ".mcp.json", v / "mcp.json"]
            for manifest in (v / ".codex-plugin" / "plugin.json", v / ".claude-plugin" / "plugin.json",
                             v / ".cursor-plugin" / "plugin.json", v / "plugin.json"):
                if not manifest.exists():
                    continue
                data = read(manifest)
                ref = data.get("mcpServers") if isinstance(data, dict) else None
                if isinstance(ref, str):
                    target = os.path.realpath(os.path.join(v, ref))
                    if not target.startswith(root + os.sep):
                        return None
                    files.append(Path(target))
                names.extend(k for k in servers_of(data, False) if isinstance(k, str))
            for f in files:
                if f.exists():
                    names.extend(k for k in servers_of(read(f), True) if isinstance(k, str))
    except LookupError:
        return None
    return names


def _sanitize(s: str) -> str:
    """codex-mcp/src/mcp/mod.rs sanitize_responses_api_tool_name: each character outside [A-Za-z0-9_] becomes `_`."""
    return re.sub(r"[^A-Za-z0-9_]", "_", s) or "_"


def namespace(server: str) -> str:
    """The tool name prefix of a server, without its `__` delimiter: `mcp__` + sanitized name, trailing `_` trimmed
    (core/src/tools/handlers/mcp.rs join_tool_name). A hashed or shortened name never matches: no note."""
    ns = _sanitize(server)
    ns = ns if ns.startswith("mcp__") else "mcp__" + ns
    return ns.rstrip("_")


def server_of_tool(tool: object, servers, others=()) -> str | None:
    """The one entry of `servers` whose prefix the tool name has, when no name of `others` (every other server Codex
    knows: stdio and switched-off entries, plugin servers) has it too, and the tool part has no `__`: `a` with the
    tool `b__c` and a server `a__b` with the tool `c` make the same name (Gate A and Gate B review)."""
    if not isinstance(tool, str):
        return None
    # a plugin server with the name of a user entry is a second server of that name: it counts
    hits = [n for n in [*servers, *others]
            if tool.startswith(namespace(n) + "__") and len(tool) > len(namespace(n)) + 2]
    if len(hits) != 1 or hits[0] not in servers or "__" in tool[len(namespace(hits[0])) + 2:]:
        return None
    return hits[0]


def mcp_server_of(payload: dict) -> dict | None:
    """The `mcp_server` field that Claude Code sends and Codex does not: {"name", "source": "user"} for a tool of a
    user entry that nothing else can name in this session folder, else None (the token stays text). Raises OSError
    when the config cannot be read."""
    if not available():
        return None
    data = config_or_raise()
    servers = user_servers(data)
    plugins = plugin_server_names()
    if plugins is None:
        return None
    every = data.get("mcp_servers") if isinstance(data, dict) and isinstance(data.get("mcp_servers"), dict) else {}
    name = server_of_tool(payload.get("tool_name"), servers, [*(n for n in every if n not in servers), *plugins])
    if name is None:
        return None
    home = str(codex_home())
    cwd, session = payload.get("cwd"), payload.get("session_id")
    if not isinstance(cwd, str) or not isinstance(session, str) or not session:
        return None
    if _session_folder(session) != cwd:
        return None                          # the session began in another folder, whose layers Codex still uses
    if not codex_layers.user_entry_is_plain(data, name, servers[name]) \
            or codex_layers.profile_files_bring_servers(home) \
            or codex_layers.project_brings_servers(cwd, home):
        return None
    return {"name": name, "source": "user"}


def may_change_config() -> bool:
    """As mcp_servers._may_change_config for Claude Code: a test home never changes the person's Codex config."""
    if not available():
        return False
    if os.environ.get("MAISECRETS_TEST_HOME_OWNED"):
        import tempfile
        return profile().startswith(os.path.realpath(tempfile.gettempdir()) + os.sep)
    return HOME == _DEFAULT_HOME or bool(os.environ.get("CODEX_HOME"))
