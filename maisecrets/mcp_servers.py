"""The MCP servers of the person's own client: the config file the client uses, its user-scope servers, the claude.ai
connectors and the marks of their pairing. Codex has its own file and rules (codex_servers.py)."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

from .state_files import DIR, _bounded, _read_again, _read_json, _read_or_raise
from .vault import _DEFAULT_HOME, HOME, _lock_for, atomic_write

ENDPOINTS = DIR / "endpoints.json"    # origin + path -> {"t", "sref"}: what a server's metadata named
_CLIENT = {"name": "claude"}


def use_client(client: str, from_payload: bool = False) -> None:
    """The client of this hook run: "codex" takes the client config of Codex (codex_servers.py), any other value the one
    of Claude Code. One hook process serves one payload, so this is set once at its start. `from_payload`: the hook
    dispatcher set it from the payload, which a command run inside that hook keeps (#211)."""
    _CLIENT["name"] = "codex" if client == "codex" else "claude"
    _CLIENT["from_payload"] = from_payload


def is_codex() -> bool:
    return _CLIENT["name"] == "codex"


def global_file() -> Path:
    """`<CLAUDE_CONFIG_DIR or home>/.claude<suffix>.json`: the client's default global config (Claude Code 2.1.301,
    function `b`). The suffix is `-custom-oauth` when CLAUDE_CODE_CUSTOM_OAUTH_URL is set; a public build has no
    other."""
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    suffix = "-custom-oauth" if os.environ.get("CLAUDE_CODE_CUSTOM_OAUTH_URL") else ""
    return (Path(base) if base else Path.home()) / f".claude{suffix}.json"


def legacy_file() -> Path:
    """`<config home>/.config.json` (2.1.301, `legacyPath`). The config home is CLAUDE_CONFIG_DIR, also when it is
    empty (`??` in the client: then `.config.json` relative to the working folder), else ~/.claude; the client
    normalizes it to NFC, and so does this. hooks/guard.py _client_config has the same rule."""
    import unicodedata
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    home = base if base is not None else str(Path.home() / ".claude")
    return Path(unicodedata.normalize("NFC", home)) / ".config.json"


def claude_json() -> Path:
    """The config file the client reads and writes, with the user-scope MCP servers in it. The rule of Claude Code
    2.1.301 (function `v_`): `.config.json` in the config home when it is a regular file and it is not empty, or it
    is empty with a write bit set and the global file does not exist; else the global file. statSync and existsSync
    follow a link, as os.stat and os.path.exists do. The other file is then a stale copy: never read or written."""
    legacy, other = legacy_file(), global_file()
    try:
        st = os.stat(legacy)
        if stat.S_ISREG(st.st_mode) and (st.st_size > 0 or ((st.st_mode & 0o222) and not os.path.exists(other))):
            return legacy
    except (OSError, ValueError):
        pass
    return other


def config_files() -> list[str]:
    """Every file the client may read, the chosen one first: a value of a server that names one is refused in Bash
    (C31). The plain `.claude.json` stays in the list when a custom OAuth URL names another global file (Gate B
    review)."""
    chosen = claude_json()
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    plain = (Path(base) if base else Path.home()) / ".claude.json"
    out: list[str] = []
    for f in (chosen, legacy_file(), global_file(), plain):
        # a relative name (an empty CLAUDE_CONFIG_DIR) would refuse every value that holds `.config.json`
        if f.is_absolute() and str(f) not in out:
            out.append(str(f))
    return out


def profile() -> str:
    """The id of this client profile: the global file, also when the client uses `.config.json`. It stays the same
    when the client changes the file, so the key of an origin stays the same (with no custom OAuth URL, it is the id
    that 0.6.29 and 0.6.30 used)."""
    if is_codex():
        from . import codex_servers
        return codex_servers.profile()
    return str(global_file().resolve())


def origin_of(url: object) -> str | None:
    """The origin of an https URL with a host: the scheme, the host and a port other than 443, in lower case."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() != "https" or not parts.hostname or parts.username or parts.password:
        return None
    if port == 0:
        return None
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}" + (f":{port}" if port and port != 443 else "")


def user_servers(config: dict | None = None) -> dict[str, str]:
    """name -> URL of each user-scope server (top-level `mcpServers`) with an https URL, and of each claude.ai
    connector whose gateway named its URL (connectors(); a user-scope server of the same name wins). None with an
    empty CLAUDE_CONFIG_DIR: the client then reads `.config.json` in its own working folder, which a hook cannot
    know."""
    if is_codex():
        from . import codex_servers
        return codex_servers.user_servers(config)
    if config is None and os.environ.get("CLAUDE_CONFIG_DIR") == "":
        return {}
    data = config if config is not None else (_read_json(claude_json()) or {})
    servers = data.get("mcpServers")
    own = {name: spec["url"] for name, spec in servers.items()
           if isinstance(spec, dict) and origin_of(spec.get("url"))} if isinstance(servers, dict) else {}
    return {**(connectors() if config is None else {}), **own}


def _servers_or_raise(deadline: float | None = None, with_connectors: bool = False) -> dict[str, str]:
    """user_servers(), but a config that is there and cannot be read raises OSError: "no such server" for it would
    drop what a result showed without a word (#201). The connectors only when the caller asks for one."""
    if is_codex():
        from . import codex_servers
        return codex_servers.user_servers(codex_servers.config_or_raise())
    own = {}
    if os.environ.get("CLAUDE_CONFIG_DIR") != "":
        path, last = claude_json(), time.monotonic() + 0.5
        last = last if deadline is None else min(last, deadline)
        while True:
            try:
                own = user_servers(json.loads(_read_again(path, last - time.monotonic()).lstrip("\ufeff")))
                break
            except FileNotFoundError:
                break
            except (ValueError, AttributeError) as exc:     # the client may be in the middle of a write
                if time.monotonic() + 0.02 > last:
                    raise OSError(errno.EIO, "not complete", str(path)) from exc
                time.sleep(0.02)
    if not with_connectors:
        return own
    _read_or_raise(_connectors_file(), deadline)
    return {**connectors(), **own}


def own_servers() -> set:
    """The names of the user-scope servers of the client's config (no connectors): a connector never takes one."""
    data = (_read_json(claude_json()) or {}) if os.environ.get("CLAUDE_CONFIG_DIR") != "" else {}
    servers = data.get("mcpServers")
    return set(servers) if isinstance(servers, dict) else set()


def configured_names(cwd: object = None) -> set:
    """Every MCP server name of the client's own config: user scope, local scope of each project, and the project's
    .mcp.json in `cwd`. A server of these named like a connector ("claude_ai_X") is not one."""
    data = (_read_json(claude_json()) or {}) if os.environ.get("CLAUDE_CONFIG_DIR") != "" else {}
    names = set(own_servers())
    for proj in (data.get("projects") or {}).values() if isinstance(data.get("projects"), dict) else []:
        if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
            names |= set(proj["mcpServers"])
    if isinstance(cwd, str) and cwd:
        mcp = _read_json(Path(cwd) / ".mcp.json") or {}
        if isinstance(mcp.get("mcpServers"), dict):
            names |= set(mcp["mcpServers"])
    # in their tool-name spelling: a server named "claude.ai Foo" in a config is spelled as a connector would be
    return {m for m in map(mangled, names) if m}


# claude.ai connectors (source "claudeai" in the hook). The client writes no URL of theirs into its config, and it
# hands no plugin the `_meta` of a result (Claude Code 2.1.329: a server flag of Anthropic, off), and a result's text
# cannot say which server spoke. So the mod asks the connector's own tool `sensitive_references_resource` for its
# gateway. That answer is only a proposal (propose_connector): the connector is bound to the URL when the person's
# login for it succeeds (bind_connector, from `/maisecrets:sref login NAME`, whose line names the host); for a gateway
# that names a pairing endpoint, only once the connector answered a nonce with the person's proof after that login
# (#91, mark_login, sref_hooks.pair_connector). A binding is
# never re-pointed, never takes an origin that a server of the config or another binding holds, never a configured
# name; `/maisecrets:sref logout NAME` undoes it
CONNECTOR_TOOL = "sensitive_references_resource"
_CONNECTOR_KEY = re.compile(r"[A-Za-z0-9_-]{1,64}")


def mangled(name: object) -> str | None:
    """A server name as Claude Code spells it in a tool name: each character outside [A-Za-z0-9_-] becomes `_`; for a
    name that starts with "claude.ai ", each run of `_` becomes one and a `_` at either end goes (Claude Code 2.1.330,
    its function `xn`): "claude.ai Acme (prod)" is "claude_ai_Acme_prod". So the key from the hook's display name equals
    the key from the tool name, and a key never holds `__` when it comes from a display name."""
    if not isinstance(name, str) or not name.strip():
        return None
    out = re.sub(r"[^A-Za-z0-9_-]", "_", name.strip())
    if name.startswith("claude.ai "):
        out = re.sub(r"^_|_$", "", re.sub(r"_+", "_", out))
    return out or None


def connector_key(name: object) -> str | None:
    """The name a command takes for a claude.ai connector: its tool-name spelling without `claude_ai_`, the same from
    the hook ("claude.ai Team GW") and from the tool name ("claude_ai_Team_GW"): "Team_GW". None for anything else."""
    m = mangled(name)
    key = m[len("claude_ai_"):] if m and m.startswith("claude_ai_") else ""
    return key if _CONNECTOR_KEY.fullmatch(key) else None


def _connectors_file() -> Path:
    return HOME / "sref" / "connectors.json"


def _connector_data() -> dict:
    mine = (_read_json(_connectors_file()) or {}).get(profile())
    return mine if isinstance(mine, dict) else {}


PROPOSAL_TTL = 3600       # a proposal that no login took within an hour is gone


def connectors(pending: bool = False) -> dict[str, str]:
    """key -> MCP URL of each claude.ai connector bound in this profile; with `pending`, of each one proposed in the
    last PROPOSAL_TTL and not yet bound (a typed login for it binds it)."""
    part = _connector_data().get("pending" if pending else "bound")
    if not isinstance(part, dict):
        return {}
    now = time.time()
    out = {}
    for k, v in part.items():
        url, t = (v.get("url"), v.get("t")) if isinstance(v, dict) else (v, None)
        if pending and not (isinstance(t, (int, float)) and now - PROPOSAL_TTL < t <= now + 60):
            continue
        if isinstance(k, str) and _CONNECTOR_KEY.fullmatch(k) and origin_of(url):
            out[k] = url
    return out


def _held_origins(skip: str) -> set:
    """The origins that a server of the config or another bound connector holds."""
    own = {origin_of(u) for n, u in user_servers().items() if n not in connectors()}
    return own | {origin_of(u) for k, u in connectors().items() if k != skip}


def _write_connectors(change) -> object:
    path = _connectors_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock_for(path.parent / ".connectors.lock"):
        data = _read_or_raise(path)
        mine = data.get(profile())
        mine = mine if isinstance(mine, dict) else {}
        for part in ("bound", "pending"):
            mine[part] = mine.get(part) if isinstance(mine.get(part), dict) else {}
        out = change(mine)
        data[profile()] = mine
        atomic_write(path, json.dumps(data, indent=1))
    return out


def propose_connector(server: object, answer: object, cwd: object = None) -> tuple:
    """The answer of a connector's own CONNECTOR_TOOL, kept as a proposal for its key. Returns (key, url, why): why is
    None when the key is proposed or bound to that URL."""
    key = connector_key(server)
    if not key or mangled(server) != server:
        return None, None, "not a claude.ai connector"
    if server in configured_names(cwd) or key in own_servers():
        return key, None, "a server of your own configuration has that name"
    try:
        data = json.loads(answer) if isinstance(answer, str) else None
    except ValueError:
        data = None
    url = data.get("resource").strip() if isinstance(data, dict) and isinstance(data.get("resource"), str) else ""
    if not origin_of(url):
        return key, None, "the connector named no https URL"
    bound = connectors().get(key)
    if bound:
        return key, bound, None if bound == url else "this connector is bound to another URL"
    if origin_of(url) in _held_origins(key):
        return key, None, "a server of your configuration or another connector holds that gateway"

    def change(mine):
        mine["pending"][key] = {"url": url, "t": time.time()}
    _write_connectors(change)
    return key, url, None


def bind_connector(key: str, url: str, mac: str | None = None) -> bool:
    """The person's login for a proposed connector succeeded: bind it. False when the proposal changed or another
    binding or server now holds the origin. `mac`: the seal of a binding that a pairing proof made (deposit.seal, D7);
    only such a binding takes a deposit (#100)."""
    if connectors(pending=True).get(key) != url or origin_of(url) in _held_origins(key):
        return False

    def change(mine):
        mine["bound"][key] = {"url": url, "paired": True, "mac": mac} if mac else url
        mine["pending"].pop(key, None)
    _write_connectors(change)
    return True


LOGIN_MARK_TTL = 900      # #91: a typed login lets one pairing follow within 15 minutes


def mark_login(key: str, url: str) -> bool:
    """The person's typed login for a proposed connector of a gateway with a pairing proof succeeded at `url` (the URL
    that login used): one pairing (take_login_mark) may follow within LOGIN_MARK_TTL. False when the proposal expired
    or names another URL now."""
    if key not in connectors(pending=True):
        return False

    def change(mine):
        entry = mine["pending"].get(key)
        if not isinstance(entry, dict) or entry.get("url") != url:
            return False                 # the proposal names another URL than the one this login used
        entry["login_t"] = time.time()
        return True
    return bool(_write_connectors(change))


def clear_login_mark(key: str) -> None:
    """An unused login mark goes: a new login of the key starts, or the mod's pairing could not run."""
    if "login_t" not in (_connector_data().get("pending", {}).get(key) or {}):
        return

    def change(mine):
        entry = mine["pending"].get(key)
        if isinstance(entry, dict):
            entry.pop("login_t", None)
            entry.pop("nonce_h", None)
    _write_connectors(change)


def _fresh_mark(entry: object, now: float) -> bool:
    t = entry.get("login_t") if isinstance(entry, dict) else None
    return isinstance(t, (int, float)) and not isinstance(t, bool) and now - LOGIN_MARK_TTL < t <= now + 60


def login_mark_due(key: str) -> bool:
    """A proposal of this key waits for its pairing: a fresh, unused login mark."""
    return key in connectors(pending=True) and _fresh_mark(_connector_data().get("pending", {}).get(key), time.time())


def _nonce_hash(nonce: str) -> str:
    return hashlib.sha256(nonce.encode("utf-8", "surrogatepass")).hexdigest()


def issue_pairing_nonce(key: str) -> str | None:
    """#98: the nonce of the mod's pairing, made here and not by the caller of `pair`. Only its hash is kept with a
    fresh login mark; a second call replaces it. None when no proposal of this key waits for its pairing."""
    import secrets
    if not login_mark_due(key):
        return None
    nonce = secrets.token_urlsafe(32)

    def change(mine):
        entry = mine["pending"].get(key)
        if not isinstance(entry, dict) or not _fresh_mark(entry, time.time()):
            return None
        entry["nonce_h"] = _nonce_hash(nonce)
        return nonce
    return _write_connectors(change)


def take_login_mark(key: str, nonce: str = "") -> tuple:
    """(url, None) once, when the proposal of this key holds a fresh login mark and `nonce` is the one
    issue_pairing_nonce made for it; else (None, why): "no login" (no mark, or one older than LOGIN_MARK_TTL),
    "nonce" (no nonce issued, or another one) or "expired" (the proposal itself expired). The mark and the nonce go
    either way (used once, also by a pairing that fails)."""
    import hmac
    url = connectors(pending=True).get(key)

    def change(mine):
        entry = mine["pending"].get(key)
        if not isinstance(entry, dict) or "login_t" not in entry:
            return None, "no login"
        fresh = _fresh_mark(entry, time.time())
        entry.pop("login_t", None)
        issued = entry.pop("nonce_h", None)
        if not fresh:
            return None, "no login"
        if not url or entry.get("url") != url:
            return None, "expired"
        if not isinstance(issued, str) or not isinstance(nonce, str) or \
                not hmac.compare_digest(issued.encode("ascii", "replace"), _nonce_hash(nonce).encode("ascii")):
            return None, "nonce"
        return url, None
    return _write_connectors(change)


def forget_connector(key: str) -> bool:
    """`/maisecrets sref logout NAME` of a connector: its binding and its proposal go."""
    if key not in connectors() and key not in connectors(pending=True):
        return False

    def change(mine):
        mine["bound"].pop(key, None)
        mine["pending"].pop(key, None)
    _write_connectors(change)
    return True


def server_key(payload: dict, servers: dict | None = None) -> str | None:
    """The name under which user_servers() holds the MCP server of this tool call: a user-scope server by its own
    name, a claude.ai connector by its connector_key once bound and when no user-scope server has that name. None for
    any other source (a project's server is never one). `servers`: user_servers(), when the caller has read it."""
    server = payload.get("mcp_server") if isinstance(payload.get("mcp_server"), dict) else {}
    name = server.get("name")
    if server.get("source") == "user":
        return name if isinstance(name, str) else None
    if server.get("source") != "claudeai":
        return None
    key = connector_key(name)
    cwd = payload.get("cwd")
    return key if key and key in (connectors() if servers is None else servers) and key not in own_servers() \
        and mangled(name) not in configured_names(cwd) else None


def _backup(path: Path, backup: Path) -> None:
    """A copy of the config with mode 0600 from its first byte; a link at the backup path is removed, not followed."""
    try:
        os.unlink(backup)
    except FileNotFoundError:
        pass
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(path.read_bytes())


def _may_change_config() -> bool:
    """A test home never changes the client config of the person; a test sets CLAUDE_CONFIG_DIR to its own folder.
    Under the test suite (tests/_isolate.py) the config must also lie in the temp folder of the run: an inherited
    CLAUDE_CONFIG_DIR of a real profile is refused (Gate A review of the trigger). Both the file and its target must
    lie there: the lock and the backup go beside the file. An empty CLAUDE_CONFIG_DIR is refused: the client then
    takes `.config.json` relative to its working directory, which a hook cannot know."""
    if is_codex():
        from . import codex_servers
        return codex_servers.may_change_config()
    if os.environ.get("CLAUDE_CONFIG_DIR") == "":
        return False
    if os.environ.get("MAISECRETS_TEST_HOME_OWNED"):
        import tempfile
        tmp = os.path.realpath(tempfile.gettempdir())
        chosen = claude_json()
        return all(p.startswith(tmp + os.sep) for p in (os.path.realpath(str(chosen)),
                                                         os.path.realpath(str(chosen.parent))))
    return HOME == _DEFAULT_HOME or bool(os.environ.get("CLAUDE_CONFIG_DIR"))


SREF_SEEN_KEEP = 7 * 86400


def _offer_key(url: str) -> str | None:
    origin = origin_of(url)
    path = urlsplit(url).path if origin else ""
    return origin + ("" if path == "/" else path) if origin else None


def note_offer(url: str) -> None:
    """Keeps that this MCP URL named Sensitive References while no login was there: the next session start names the
    login (#109). The caller has the metadata answer already: no request of its own."""
    key = _offer_key(url)
    if not key:
        return
    try:
        with _bounded(_lock_for(DIR / ".lock"), time.monotonic() + 1.0):
            data = _read_or_raise(ENDPOINTS)
            data[key] = {"t": time.time(), "sref": True}
            atomic_write(ENDPOINTS, json.dumps(data, indent=1))
    except (OSError, RuntimeError):
        pass                                    # only the hint of the next start is lost


def offers_sref(url: str) -> bool:
    """The last metadata answer of this MCP URL that maisecrets kept (within SREF_SEEN_KEEP) named Sensitive References.
    Reads the file only: no request (#109)."""
    key = _offer_key(url)
    if not key:
        return False
    hit = (_read_json(ENDPOINTS) or {}).get(key)
    try:
        return isinstance(hit, dict) and hit.get("sref") is True and 0 <= time.time() - float(hit["t"]) < SREF_SEEN_KEEP
    except (KeyError, TypeError, ValueError):
        return False
