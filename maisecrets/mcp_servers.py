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
    host = parts.hostname.lower().rstrip(".")      # "gw.example." is the host "gw.example" (#234)
    if not host:
        return None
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
    return {**connectors(deadline=deadline), **own}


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
# never re-pointed, never takes an origin that another binding holds, never a configured name. An origin that a
# server of the config holds only for the same MCP URL (#234), and only by a pairing proof with that server's login;
# `/maisecrets:sref logout NAME` undoes it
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


def connectors(pending: bool = False, deadline: float | None = None) -> dict[str, str]:
    """key -> MCP URL of each claude.ai connector bound in this profile; with `pending`, of each one proposed in the
    last PROPOSAL_TTL and not yet bound (a typed login for it binds it). A binding counts only while the login of its
    origin is the one it was bound with (its generation, sref_client.login_gen, #234): a deleted login, or one of
    another account, ends it here, with no write of the file. `deadline` (time.monotonic): the store read for the
    generation ends then; a read that does not end in time counts no binding."""
    part = _connector_data().get("pending" if pending else "bound")
    if not isinstance(part, dict):
        return {}
    now = time.time()
    out = {}
    gens: dict = {}
    for k, v in part.items():
        url, t = (v.get("url"), v.get("t")) if isinstance(v, dict) else (v, None)
        if pending and not (isinstance(t, (int, float)) and now - PROPOSAL_TTL < t <= now + 60):
            continue
        if not (isinstance(k, str) and _CONNECTOR_KEY.fullmatch(k) and origin_of(url)):
            continue
        if not pending:
            gen = v.get("gen") if isinstance(v, dict) else None
            if not (isinstance(gen, str) and gen):
                continue                    # a binding from before generations: no store read for it
            if origin_of(url) not in gens:
                gens[origin_of(url)] = login_gen(origin_of(url), deadline=deadline)
            if gen != gens[origin_of(url)]:
                continue
        out[k] = url
    return out


def login_gen(origin: str | None, assign: bool = False, deadline: float | None = None) -> str | None:
    """The generation of the login of `origin` in this computer's store, or None (no login, or a store that does not
    answer: then no binding counts). `assign`: read the store, not the memo of this process, and give a login from
    before generations one now."""
    if not origin:
        return None
    try:
        from .vault import load_config, make_backend
        from . import sref_client
        return sref_client.login_gen(make_backend(load_config()), origin, assign, deadline)
    except (OSError, RuntimeError, ValueError, KeyError, AttributeError, ImportError):
        return None


def _bindings(data: dict, origin: str):
    """(profile, key, generation) of each binding on `origin` in the connectors data, in every profile."""
    for prof, mine in data.items():
        bound = mine.get("bound") if isinstance(mine, dict) else None
        for k, v in (bound.items() if isinstance(bound, dict) else []):
            if origin_of(v.get("url") if isinstance(v, dict) else v) == origin:
                yield prof, k, (v.get("gen") if isinstance(v, dict) else None)


def live_bindings_at(origin: str, gen: str | None) -> list:
    """(profile, key) of each binding on `origin`, in every profile, that the login of generation `gen` holds."""
    if not gen:
        return []
    return sorted((p, k) for p, k, g in _bindings(_read_json(_connectors_file()) or {}, origin) if g == gen)


_URL_ODD = re.compile(r"[\x00-\x20\x7f#]")


def same_mcp_url(a: object, b: object) -> bool:
    """Two MCP URLs name one server: the same origin (origin_of), the same path as sref_client.discover reads it
    ("/" alone is none; "/mcp/" is not "/mcp", discovery asks another metadata document for it) and the same query
    (discovery ignores it; the client sends it to the server). Whitespace around a URL (also a CR or LF at its end)
    is stripped first, as origin_of strips it; a URL with a fragment, an empty "?", or a space or a control character
    inside matches none."""
    if not (isinstance(a, str) and isinstance(b, str)) or not origin_of(a) or origin_of(a) != origin_of(b):
        return False
    a, b = a.strip(), b.strip()
    pa, pb = urlsplit(a), urlsplit(b)
    if any(_URL_ODD.search(x) or ("?" in x and not p.query) for x, p in ((a, pa), (b, pb))):
        return False
    return (pa.path if pa.path != "/" else "", pa.query) == (pb.path if pb.path != "/" else "", pb.query)


def config_servers() -> dict[str, str]:
    """name -> URL of each server of the client's config (no connector)."""
    bound = connectors()
    return {n: u for n, u in user_servers().items() if n not in bound}


def config_servers_at(origin: object, config: dict | None = None) -> dict[str, str]:
    """name -> URL of each server of the client's config (no connector) on this origin. `config`: config_servers(),
    when the caller read it once for many servers (the status)."""
    config = config_servers() if config is None else config
    return {n: u for n, u in config.items() if origin and origin_of(u) == origin}


def config_server_of(url: object, config: dict | None = None) -> str | None:
    """The name of the server of the client's config with this very MCP URL (same_mcp_url): a connector of the same
    gateway uses its login (#234). None when there is none."""
    return next((n for n, u in sorted(config_servers_at(origin_of(url), config).items()) if same_mcp_url(u, url)),
                None)


def login_holder(url: object) -> str | None:
    """The server of the client's config whose login serves the gateway of `url`: the one with this very MCP URL
    (config_server_of), else the first by name on its origin; None when there is none."""
    return config_server_of(url) or next(iter(sorted(config_servers_at(origin_of(url)))), None)


def login_name(key: str) -> str:
    """The name a login command takes for the bound connector `key`: the server of the config that holds its
    gateway (#234, its login serves the connector), else the key itself."""
    return login_holder(connectors().get(key)) or key


def held_reason(key: str, url: str) -> str | None:
    """Why the connector `key` may not take the origin of `url`: another bound connector holds it, or a server of
    the config holds it under another MCP URL. None when the origin is free or a server of the config has this very
    URL: then the connector pairs with that server's login and never logs in itself (#234)."""
    origin = origin_of(url)
    if any(origin_of(u) == origin for k, u in connectors().items() if k != key):
        return "another connector holds that gateway"
    holder = login_holder(url)
    if holder and not config_server_of(url):
        return (f"its address is not the one of {holder}, the server of your configuration at that gateway, and "
                "maisecrets keeps one login for each gateway")
    return None


def refused_connectors() -> dict[str, str]:
    """key -> MCP URL of each connector that named, in the last PROPOSAL_TTL, another address of a gateway that a
    server of the config holds (#234): `sref status` names it."""
    part = _connector_data().get("refused")
    now = time.time()
    out = {}
    for k, v in (part.items() if isinstance(part, dict) else []):
        if isinstance(v, dict) and isinstance(v.get("t"), (int, float)) and now - PROPOSAL_TTL < v["t"] <= now + 60 \
                and isinstance(k, str) and _CONNECTOR_KEY.fullmatch(k) and origin_of(v.get("url")):
            out[k] = v["url"]
    return out


def _prune_refused(data: dict) -> None:
    """Under the lock: a refusal older than PROPOSAL_TTL goes, in every profile (refused_connectors no longer reads
    it)."""
    now = time.time()
    for mine in data.values():
        part = mine.get("refused") if isinstance(mine, dict) else None
        if isinstance(part, dict):
            for k in [k for k, v in part.items() if not (isinstance(v, dict) and isinstance(v.get("t"), (int, float))
                                                         and now - PROPOSAL_TTL < v["t"] <= now + 60)]:
                del part[k]


def _write_connectors(change) -> object:
    path = _connectors_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock_for(path.parent / ".connectors.lock"):
        data = _read_or_raise(path)
        mine = data.get(profile())
        mine = mine if isinstance(mine, dict) else {}
        _prune_refused(data)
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
    held = held_reason(key, url)
    if held:
        if login_holder(url) and held != "another connector holds that gateway":
            def refuse(mine):
                part = mine.get("refused") if isinstance(mine.get("refused"), dict) else {}
                part[key] = {"url": url, "t": time.time()}
                mine["refused"] = part
                mine["pending"].pop(key, None)       # the connector names this address now, not the older one
            _write_connectors(refuse)
        return key, None, held

    def change(mine):
        mine["pending"][key] = {"url": url, "t": time.time()}
        if isinstance(mine.get("refused"), dict):
            mine["refused"].pop(key, None)
    _write_connectors(change)
    return key, url, None


def bind_connector(key: str, url: str, mac: str | None = None, gen: str | None = None) -> bool:
    """The person's login for a proposed connector succeeded: bind it. False when the proposal changed or another
    binding or a server of another URL now holds the origin (held_reason); a server of the config with this URL
    lets only a binding with a pairing proof through (#234). `mac`: the seal of a binding that a pairing proof made
    (deposit.seal, D7); only such a binding takes a deposit (#100). `gen`: the generation of the login that the
    proof was made with (read before it); a login that changed since then binds nothing (#234)."""
    if connectors(pending=True).get(key) != url or held_reason(key, url) or (config_server_of(url) and not mac):
        return False
    now = login_gen(origin_of(url), assign=True)
    if not now or (gen is not None and gen != now):
        return False            # no login of the origin, or another one than the proof's: nothing to bind to
    gen = now

    def change(mine):
        mine["bound"][key] = {"url": url, "gen": gen, **({"paired": True, "mac": mac} if mac else {})}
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
    """`/maisecrets sref logout NAME` of a connector: its binding (also one that no longer counts) and its proposal
    go."""
    if key not in (_connector_data().get("bound") or {}) and key not in connectors(pending=True):
        return False

    def change(mine):
        mine["bound"].pop(key, None)
        mine["pending"].pop(key, None)
    _write_connectors(change)
    return True


def unbind_at(origin: str, gen: str | None = None) -> list:
    """Cleanup only, never needed for safety (connectors() already ends them): the bindings on `origin` that the login
    of generation `gen` does not hold go, in every profile (all of them when `gen` is None). Proposals stay. Returns
    (profile, key) of the ones that went; a file that cannot be changed now changes nothing (#234)."""
    path = _connectors_file()
    try:
        if not path.exists():
            return []
        with _lock_for(path.parent / ".connectors.lock"):
            data = _read_or_raise(path)
            gone = sorted((p, k) for p, k, g in _bindings(data, origin) if not gen or g != gen)
            for p, k in gone:
                del data[p]["bound"][k]
            if gone:
                atomic_write(path, json.dumps(data, indent=1))
        return gone
    except (OSError, RuntimeError, ValueError, KeyError, AttributeError, TypeError):
        return []


def forget_connectors_at(origin: str) -> list:
    """Cleanup after a logout of `origin`: the proposals of this profile on it, and every binding on it, go. Returns
    the keys of this profile that went; errors change nothing (the bindings no longer count anyway, #234)."""
    gone = sorted(k for k, u in connectors(pending=True).items() if origin_of(u) == origin)
    try:
        if gone:
            def change(mine):
                for k in gone:
                    mine["pending"].pop(k, None)
            _write_connectors(change)
    except (OSError, RuntimeError, ValueError, AttributeError):
        pass
    unbind_at(origin)
    return gone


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
