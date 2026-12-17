"""Vault references (docs/PROTOCOL.md section 4): a token that an MCP server minted gets its value from that server.

An MCP server may replace a value in its tool result with a token of the server range, `⟦EMAIL_1⟧` or
`⟦EMAIL_1:display⟧` (no `c`; PROTOCOL.md section 1). When the model later writes that token into a Write,
Edit, MultiEdit, NotebookEdit or Bash call, the hook asks the server for the value and puts it in; the model
sees only the token. The server gives a value only to a key that this vault announced:

- K: 32 random bytes per MCP origin and client profile, kept in the store with no placeholder.
- The announcement: a static `Client-Vault: v=1, kid=:<base64 SHA-256(K)>:` header on the user-scope entry of
  that server in the client's config. The client sends it on its OAuth token request, where the server binds
  the kid to the person who logged in.
- The resolve: the endpoint that the server names in its protected resource metadata (RFC 9728), called with
  `Authorization: Bearer <K>`. All values, or one error for the whole batch.

The hook notes a token only from a result of an `mcp__*` tool whose server entry is user scope (`source: user`),
keyed by the origin of that entry's URL. A token that was never noted stays text. Standard library only.
"""
from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import errno
import json
import os
import re
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

from .vault import _DEFAULT_HOME, HOME, LockTimeout, _lock_for, atomic_write, is_store_timeout

OPEN, CLOSE = "⟦", "⟧"
# the server range: no `c`, a counter from 1 (PROTOCOL.md section 1); the display part is for humans only
SERVER_REF_RE = re.compile(rf"{OPEN}(?P<type>[A-Z][A-Z0-9_]{{0,39}}?)_(?P<n>[1-9]\d{{0,8}})"
                           rf"(?::(?P<display>[^{OPEN}{CLOSE}]{{0,80}}))?{CLOSE}")
_SERVER_KEY_RE = re.compile(r"[A-Z][A-Z0-9_]{0,39}?_[1-9]\d{0,8}")
HEADER = "Client-Vault"
_HEADER_RE = re.compile(r"v=1, kid=:(?P<kid>[A-Za-z0-9+/]{43}=):")
# an ISO 8601 time as the server may send it; anything else is never shown (a server must not put text before the AI)
_TIME_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)")
MAX_REFS = 100
MAX_REQUEST_BYTES = 64 * 1024
MAX_ANSWER_BYTES = 1024 * 1024
METADATA_TTL = 3600                   # an answer of the metadata endpoint, either way, is kept this long
CONNECT_TIMEOUT = 2.0
SOCKET_TIMEOUT = 4.0
BUDGET = 5.5                          # both requests together, inside the hook's 7 s watchdog
MAX_NOTES_PER_ORIGIN = 5000
LOCK_STALE = 10.0                     # the client's own lock rule for its config file

DIR = HOME / "vault-refs"
NOTES = DIR / "notes.json"            # profile -> origin -> key -> {"type", "seen", "display", "sessions": by MCP URL}
SENT = DIR / "sent.json"              # profile -> origin -> key -> time: server keys the model sent in a call
RELEASED = DIR / "released.json"      # session -> [{"name", "t"}]: the values a server gave, kept in the store 1 h
NOTE_TTL = 24 * 3600                  # a token seen longer ago than this stays text
CLOCK_STEP = 60                       # seconds a sighting may lie ahead: a time service moved the clock back a little
RELEASE_WINDOW = 3600                 # a value a server gave is hunted in tool output this long after the session's
#                                       last tool output, as a stored one
RELEASE_CAP = 86400                   # and never longer than this after it was given, as the note of a reference
MAX_SESSIONS_PER_NOTE = 20
KEYS = DIR / "keys.json"              # profile -> origin -> {"kid", "created", "entries": [[name, url]]}; never K
DISCOVERY_BUDGET = 4.0                # the one metadata request of the post-tool hook (watchdog 16 s, lock wait 5 s)
# the whole work of the post-tool hook here: every lock wait, the metadata request and the header write. Each lock
# waited up to its own 6 s before, one after the other: more than 16 s in the worst case, and then the watchdog
# withheld the output of the tool (L1, 2026-10-16). The rest of the hook (the redaction) keeps the other 8 s
NOTE_BUDGET = 8.0
SENT_BUDGET = 2.0       # the tokens of a call, before it runs (note_sent): the pre-tool watchdog ends at 7 s
ENDPOINTS = DIR / "endpoints.json"    # origin + path -> {"endpoint", "t"}
# profile -> origin -> MCP URL -> key -> {"seen", "sessions", "display", "conflict"}: the first sightings of an entry
# that is not set up, kept only to give the note its first time when the entry is set up later (#202). Never resolved,
# never a reason to deny
PENDING = DIR / "pending.json"


def _net_errors() -> tuple:
    """The errors of one request. http.client and ssl are imported only when a request runs: every hook call
    imports this module, and the two cost about 20 ms (hook time without a user-scope server stays as it was)."""
    import http.client
    import ssl
    return (OSError, http.client.HTTPException, ssl.SSLError)


class Refused(Exception):
    """No value: the reason names keys, the origin and the status, never a value."""


# ------------------------------------------------------------------ tokens --
def find(text: str) -> list[tuple[str, int, int]]:
    """(key, start, end) for every token of the server range in text."""
    return [(f"{m.group('type')}_{m.group('n')}", m.start(), m.end()) for m in SERVER_REF_RE.finditer(text)]


def is_server_key(key: str) -> bool:
    return bool(_SERVER_KEY_RE.fullmatch(key))


def _now_iso(t: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


# ---------------------------------------------------------- client config --
_CLIENT = {"name": "claude"}


def use_client(client: str, from_payload: bool = False) -> None:
    """The client of this hook run: "codex" takes the client config of Codex (codex_vault.py), any other value the one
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
    """Every file the client may read, the chosen one first: a Bash value that names one is refused (C27). The plain
    `.claude.json` stays in the list when a custom OAuth URL names another global file (Gate B review)."""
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
        from . import codex_vault
        return codex_vault.profile()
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


def _read_json(path: Path) -> dict | None:
    """For a look only. None: absent, damaged, or not readable now."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_again(path: Path, seconds: float, deadline: float | None = None) -> str:
    """The text of a file; a file that is there and cannot be read (Windows refuses a file that another process
    holds) is tried again for these seconds, never past the deadline."""
    last = time.monotonic() + seconds
    last = last if deadline is None else min(last, deadline)
    while True:
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except OSError:
            if time.monotonic() + 0.02 > last:
                raise
            time.sleep(0.02)


def _read_or_raise(path: Path, deadline: float | None = None) -> dict:
    """The file's data, {} only for a file that is absent (or damaged: the data is gone). A file that cannot be read
    now still holds its data: {} before a write would overwrite it (a lost first sighting let an old token get
    another person's value, #201), and {} for the values to mask would show them. After 0.5 s of tries, or at the
    deadline, the error goes to the caller."""
    try:
        data = json.loads(_read_again(path, 0.5, deadline))
    except (FileNotFoundError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def user_servers(config: dict | None = None) -> dict[str, str]:
    """name -> URL of each user-scope server (top-level `mcpServers`) with an https URL, and of each claude.ai
    connector whose gateway named its URL (connectors(); a user-scope server of the same name wins). None with an
    empty CLAUDE_CONFIG_DIR: the client then reads `.config.json` in its own working folder, which a hook cannot
    know."""
    if is_codex():
        from . import codex_vault
        return codex_vault.user_servers(config)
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
        from . import codex_vault
        return codex_vault.user_servers(codex_vault.config_or_raise())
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


# ------------------------------------------------------------------- the key --
@contextlib.contextmanager
def _bounded(lock, deadline: float | None):
    """`with lock`, with a wait that ends at the deadline (time.monotonic) of the step at the latest: the lock's own
    wait (6 s) is longer than the budget of a hook step. A lock this process holds already is entered at once.
    Raises LockTimeout as the lock does. Without a deadline, the lock as it is."""
    if deadline is None or lock.held_here():
        with lock:
            yield lock
        return
    # the wait of this call only, as an argument: a shared attribute was overwritten by a second waiter
    lock.enter(max(0.0, min(type(lock).LOCK_DEADLINE, deadline - time.monotonic())))
    try:
        yield lock
    finally:
        lock.__exit__(None, None, None)


def _own_lock(deadline: float | None = None):
    return _bounded(_lock_for(DIR / ".lock"), deadline)


def _store_lock(deadline: float | None):
    """The lock of the store (vault.py, `HOME/.lock`), taken first with the bounded wait: the store's own take of the
    same lock object is then a re-entry. Without a deadline nothing is taken here."""
    if deadline is None:
        return contextlib.nullcontext()
    return _bounded(_lock_for(HOME / ".lock"), deadline)


def _store_name(origin: str) -> str:
    return "_maisecrets_vref_" + hashlib.sha256(f"{profile()}\0{origin}".encode()).hexdigest()[:24]


def kid_of(k: bytes) -> str:
    return base64.b64encode(hashlib.sha256(k).digest()).decode()


def header_value(k: bytes) -> str:
    return f"v=1, kid=:{kid_of(k)}:"


def bearer_of(k: bytes) -> str:
    return base64.urlsafe_b64encode(k).decode().rstrip("=")


def _key(backend, origin: str, create: bool, deadline: float | None = None) -> bytes | None:
    with _store_lock(deadline):
        return _key_locked(backend, origin, create)


def _key_locked(backend, origin: str, create: bool) -> bytes | None:
    raw = backend.get(_store_name(origin))
    if raw:
        try:
            k = bytes.fromhex(raw.strip())
            if len(k) == 32:
                return k
        except ValueError:
            pass
    if not create:
        return None
    import secrets
    k = secrets.token_bytes(32)
    backend.put(_store_name(origin), k.hex(), label="maisecrets vault reference key",
                comment="maisecrets: the key that gets values back from a server; not a placeholder value.")
    return k


def _mine(path: Path) -> dict:
    """The part of this profile in a file of the vault-refs folder; {} when the file or its shape is damaged."""
    mine = (_read_json(path) or {}).get(profile())
    return mine if isinstance(mine, dict) else {}


def _known_keys() -> dict:
    return _mine(KEYS)


def _known_keys_or_raise(deadline: float | None = None) -> dict:
    """For a change of the client's config: no keys there means that each header of ours goes."""
    mine = _read_or_raise(KEYS, deadline).get(profile())
    return mine if isinstance(mine, dict) else {}


def _enabled(known: dict | None = None) -> dict[str, list[tuple[str, str]]]:
    """origin -> the entries (name, URL) of this profile whose server sent a token and named a vault endpoint: only
    they get the header. A renamed entry, or one with another URL, is another entry (Gate A review of the trigger)."""
    out: dict[str, list[tuple[str, str]]] = {}
    for origin, rec in (_known_keys() if known is None else known).items():
        if isinstance(rec, dict) and isinstance(rec.get("entries"), list):
            out[origin] = [(e[0], e[1]) for e in rec["entries"]
                           if isinstance(e, list) and len(e) == 2 and all(isinstance(x, str) for x in e)]
    return out


def _is_enabled(name: str, url: str) -> bool:
    return (name, url) in _enabled().get(origin_of(url) or "", [])


def _remember_key(origin: str, kid: str, entry: tuple[str, str] | None = None, deadline: float | None = None) -> None:
    with _own_lock(deadline):
        data = _read_or_raise(KEYS, deadline)
        mine = data.setdefault(profile(), {})
        rec = mine.get(origin)
        changed = False
        if not isinstance(rec, dict) or rec.get("kid") != kid:
            rec = mine[origin] = {"kid": kid, "created": _now_iso(), "entries": []}
            changed = True
        if not isinstance(rec.get("entries"), list):
            rec["entries"], changed = [], True
        if entry and list(entry) not in rec["entries"]:
            rec["entries"].append(list(entry))
            changed = True
        if changed:
            atomic_write(KEYS, json.dumps(data, indent=1))


# ------------------------------------------------------ the header write --
class _ConfigLock:
    """The client's own lock on its config: a `<file>.lock` folder. A lock younger than 10 s is waited for; an older
    one is stale and taken over."""

    def __init__(self, path: Path, wait: float = 5.0) -> None:
        self.dir = path.with_name(path.name + ".lock")
        self.wait = wait

    def __enter__(self):
        deadline = time.time() + self.wait
        while True:
            try:
                os.mkdir(self.dir, 0o700)
                self.ino = os.stat(self.dir).st_ino
                return self
            except FileExistsError:
                try:
                    age = time.time() - os.stat(self.dir).st_mtime
                except OSError:
                    continue                    # it went away: try again
                if age > LOCK_STALE:
                    try:
                        os.rmdir(self.dir)
                    except OSError:
                        pass
                    continue
                if time.time() > deadline:
                    raise TimeoutError("the client holds its config lock")
                time.sleep(0.05)

    def __exit__(self, *exc) -> None:
        try:
            if os.stat(self.dir).st_ino == self.ino:     # another process took it over as stale: it is theirs
                os.rmdir(self.dir)
        except OSError:
            pass


def _write_config(path: Path, data: dict) -> None:
    """A temporary file in the same folder, renamed over the original; the mode of the original stays."""
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = 0o600
    tmp = path.with_name(f"{path.name}.maisecrets.{os.getpid()}.tmp")
    try:
        os.unlink(tmp)                          # left by a process that died; never written through
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=2, ensure_ascii=False))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _backup(path: Path, backup: Path) -> None:
    """A copy of the config with mode 0600 from its first byte; a link at the backup path is removed, not followed."""
    try:
        os.unlink(backup)
    except FileNotFoundError:
        pass
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(path.read_bytes())


def _header_key(headers: dict) -> str | None:
    return next((h for h in headers if isinstance(h, str) and h.lower() == HEADER.lower()), None)


def _kid_in(value: object) -> str | None:
    m = _HEADER_RE.fullmatch(value) if isinstance(value, str) else None
    return m.group("kid") if m else None


def _may_change_config() -> bool:
    """A test home never changes the client config of the person; a test sets CLAUDE_CONFIG_DIR to its own folder.
    Under the test suite (tests/_isolate.py) the config must also lie in the temp folder of the run: an inherited
    CLAUDE_CONFIG_DIR of a real profile is refused (Gate A review of the trigger). Both the file and its target must
    lie there: the lock and the backup go beside the file. An empty CLAUDE_CONFIG_DIR is refused: the client then
    takes `.config.json` relative to its working directory, which a hook cannot know."""
    if is_codex():
        from . import codex_vault
        return codex_vault.may_change_config()
    if os.environ.get("CLAUDE_CONFIG_DIR") == "":
        return False
    if os.environ.get("MAISECRETS_TEST_HOME_OWNED"):
        import tempfile
        tmp = os.path.realpath(tempfile.gettempdir())
        chosen = claude_json()
        return all(p.startswith(tmp + os.sep) for p in (os.path.realpath(str(chosen)),
                                                         os.path.realpath(str(chosen.parent))))
    return HOME == _DEFAULT_HOME or bool(os.environ.get("CLAUDE_CONFIG_DIR"))


def ensure_headers(cfg: dict, backend) -> str | None:
    """At session start (Claude Code). Nothing new: a header goes on an entry only after its server sent a token and
    named a vault endpoint (enable). Here the header of such an entry is put back when the client lost it, and a header
    of ours (a kid this profile made) goes from an entry that no longer qualifies (another URL, plain http, a removed
    server) and from every entry with `client_header` false; a header someone else wrote stays there. No network
    request. Returns one line for the session-start message, or None."""
    if not _may_change_config():
        return None
    # a key the server no longer accepts (quarantined or revoked) is never used again: a new one, and its header below
    renewed: list[str] = []
    if cfg.get("client_header", True) is not False:
        try:
            renewed = rotate_lost(backend, time.monotonic() + BUDGET)
        except Exception:  # noqa: BLE001 - a store backend has its own errors; the header repair below still runs
            renewed = []                        # tried again at the next start; the header repair below still runs
    added, removed, path, backup = _apply_config(cfg, backend)
    parts = []
    if renewed:
        hosts = ", ".join(urlsplit(o).hostname or o for o in renewed)
        # Codex keeps its helper line, so no notice follows there: the step goes here
        step = f". {reconnect_step('')}".rstrip(".") if is_codex() else ""
        parts.append(f"maisecrets: {hosts} no longer accepted the key of this computer (quarantined or revoked), so "
                     f"maisecrets made a new key{step}")
    told = set(renewed)
    if added:
        # a header that a busy client lock kept from the post-tool hook: its notice comes now (Gate B review)
        parts.extend(_notice(n).rstrip(".") for n in added)
        told |= {o for o, entries in _enabled().items() if any(n in added for n, _u in entries)}
    for origin in told:
        _mark_told(origin, "header")            # the line above tells it: no session-start hint for it
    if removed:
        parts.append(f"maisecrets removed its {HEADER} {'helper' if is_codex() else 'header'} from {len(removed)} "
                     f"MCP server(s) in {path}")
    if not parts:
        return None
    return "; ".join(parts) + (f" (a backup of the config is kept until the next start: {backup.name}. To turn "
                               "this off: /maisecrets settings client_header off.)")


def _apply_config(cfg: dict, backend, lock_wait: float = 5.0,
                  deadline: float | None = None) -> tuple[list[str], list[str], Path, Path]:
    """The headers of the client config as they should be: ours on each enabled URL, none of ours elsewhere. Only
    `mcpServers.<name>.headers` changes, under the client's own lock, with a backup first; a file that is not valid JSON
    is not touched. Returns (added, removed, path, backup)."""
    if is_codex():
        return _apply_codex_config(cfg, backend, lock_wait, deadline)
    # the path as the client names it: its lock is `<that path>.lock` (proper-lockfile with an explicit lockfilePath,
    # 2.1.301), also when the file is a link; the backup lies beside it, not beside a link's target (a dotfiles folder)
    path = claude_json()
    backup = path.with_name(path.name + ".maisecrets-backup")
    first = _read_json(path) if path.is_file() else None
    if first is None:
        return [], [], path, backup
    keys: dict[str, bytes] = {}
    known = _known_keys_or_raise(deadline)
    urls = _enabled(known) if cfg.get("client_header", True) is not False else {}
    for origin in urls:
        k = _key(backend, origin, create=False, deadline=deadline)
        if k is not None:
            keys[origin] = k
    ours = {v.get("kid") for v in known.values() if isinstance(v, dict)} | {kid_of(k) for k in keys.values()}
    if _apply_headers(copy.deepcopy(first), keys, urls, ours) == ([], []):
        # nothing to change: no lock, and the backup of the last change goes (it holds every server's credentials).
        # A backup that 0.6.29 or 0.6.30 left beside a link's target or beside a global file the client does not use
        # stays: maisecrets cannot prove it wrote a file of that name there (Gate A review, round 2)
        try:
            backup.unlink()
        except OSError:
            pass
        return [], [], path, backup
    if deadline is not None:
        lock_wait = max(0.0, min(lock_wait, deadline - time.monotonic()))
    with _ConfigLock(path, wait=lock_wait):
        # the client may have changed its file between the choice and the lock (a new .config.json): then nothing is
        # written now, and the next start writes the file the client uses then (Gate A and Gate B review)
        if claude_json() != path or not path.is_file():
            return [], [], path, backup
        data = _read_json(path)
        if data is None:
            return [], [], path, backup
        added, removed = _apply_headers(data, keys, urls, ours)
        if added or removed:
            _backup(path, backup)
            _write_config(path.resolve(), data)     # a link stays a link: the rename goes over its target
    return added, removed, path, backup


def _apply_codex_config(cfg: dict, backend, lock_wait: float,
                        deadline: float | None = None) -> tuple[list[str], list[str], Path, Path]:
    """Codex: one `http_headers_helper` line on each enabled user entry, and the helper's state file
    (codex_vault.py: a static header there would go to any URL a repository names for the entry)."""
    from . import codex_vault
    wanted: dict[str, tuple[str, str]] = {}
    if cfg.get("client_header", True) is not False:
        for origin, entries in _enabled(_known_keys_or_raise(deadline)).items():
            k = _key(backend, origin, create=False, deadline=deadline)
            if k is None:
                continue
            for name, url in entries:
                wanted[name] = (url, header_value(k))
        if wanted:
            codex_vault.place_helper()
    if deadline is not None:
        lock_wait = max(0.0, min(lock_wait, deadline - time.monotonic()))   # the post-tool budget (L1)
    return codex_vault.apply_config(wanted, lock_wait=lock_wait)


def enable(cfg: dict, backend, name: str, url: str, deadline: float | None = None) -> str | None:
    """The server of this user-scope entry sent a token and named a vault endpoint: a key for its origin, and the
    header on this entry only. Returns the notice for the person once, when the header was added, or None."""
    if not _may_change_config() or cfg.get("client_header", True) is False:
        return None
    origin = origin_of(url)
    if not origin:
        return None
    # one step under maisecrets' own lock: two calls at once made two keys, and the header could name the one the store
    # lost (Fable review, round 3)
    with _own_lock(deadline):
        k = _key(backend, origin, create=True, deadline=deadline)
        _remember_key(origin, kid_of(k), (name, url))
    try:
        # a short wait inside the post-tool hook: a busy client lock leaves the write to the next session start
        added, _removed, _path, _backup_path = _apply_config(cfg, backend, lock_wait=1.0, deadline=deadline)
    except TimeoutError:
        return None
    if name not in added:
        return None
    try:
        _mark_told(origin, "header", deadline)      # the notice tells it: no session-start hint for it again
    except (LockTimeout, OSError):
        pass
    return _notice(name)


def _notice(name: str) -> str:
    if is_codex():
        from . import codex_vault
        return codex_vault.notice(name)
    # measured on Claude Code 2.1.302: `/mcp reconnect <name>` reads the entry again, its headers included, and every
    # later request carries the new header; no restart is needed
    return (f"maisecrets: the MCP server {_say_name(name)} supports {HEADER}, and maisecrets wrote its header into "
            f"the client config. {reconnect_step(name)} Then maisecrets puts this server's values into your local "
            "files and commands; the AI still sees only placeholders. To turn it off: /maisecrets settings "
            "client_header off. More: README, section \"Vault references\".")


def reconnect_step(name: str) -> str:
    """The one step after a header write: what makes the client send the new header."""
    if is_codex():
        return "Start Codex again (a new codex run sends it)."
    return f"Type /mcp reconnect {_say_name(name)} (or start Claude Code again)."


_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _say_name(name: object, fallback: str = "<server name>") -> str:
    """A server name as the texts show it: the name of the entry when it is a plain name, else the fallback. The name
    comes from the person's own config, but a deny reason goes to the model, so only a plain name goes there."""
    return name if isinstance(name, str) and _NAME_RE.fullmatch(name) else fallback


def _apply_headers(data: dict, keys: dict, urls: dict, ours: set) -> tuple[list[str], list[str]]:
    """Change the headers in data (the parsed config) in place; returns (added, removed) server names."""
    added: list[str] = []
    removed: list[str] = []
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            headers = spec.get("headers")
            if headers is not None and not isinstance(headers, dict):
                continue                       # a shape we do not know: left as it is
            have = _header_key(headers or {})
            origin = origin_of(spec.get("url"))
            want = header_value(keys[origin]) if origin in keys and (name, spec.get("url")) in urls.get(origin, ()) \
                else None
            if want is None:
                if have and _kid_in(headers[have]) in ours:
                    del headers[have]
                    if not headers:
                        del spec["headers"]
                    removed.append(name)
                continue
            if have == HEADER and headers[have] == want:
                continue
            headers = spec.setdefault("headers", {})
            if have:
                del headers[have]
            headers[HEADER] = want
            added.append(name)
    return added, removed


# --------------------------------------------------------------- the notes --
def _off(cfg: dict | None) -> bool:
    return cfg is not None and cfg.get("client_header", True) is False


def _plain_brackets(s: str) -> str:
    """s with the JSON escapes of the two brackets read: a server that parses JSON text gets the token. Other
    encodings (base64, a split token) are not read."""
    return re.sub(r"\\u27e([67])", lambda m: OPEN if m[1] == "6" else CLOSE, s, flags=re.I) if "\\u27" in s else s


def _tokens(node, found: dict) -> dict:
    """key -> (type, the display parts) of each server-range token in the strings of node, added to found."""
    if isinstance(node, str):
        for m in SERVER_REF_RE.finditer(_plain_brackets(node)):
            found.setdefault(f"{m.group('type')}_{m.group('n')}", (m.group("type"), set()))[1].add(
                m.group("display") or "")
    elif isinstance(node, (list, dict)):
        for x in [*node, *node.values()] if isinstance(node, dict) else node:
            _tokens(x, found)
    return found


def _part(data: dict, key: str) -> dict:
    """data[key], a new dict when it is absent or damaged."""
    if not isinstance(data.get(key), dict):
        data[key] = {}
    return data[key]


def _mark_sent(origin: str, asked, now: float, deadline: float | None) -> dict:
    """Records the keys the model sent to this origin; returns every key it sent there in the last NOTE_TTL. Under
    the lock."""
    sent_all = _read_or_raise(SENT, deadline)
    sent = _part(_part(sent_all, profile()), origin)
    stale = [k for k, t in sent.items() if not (isinstance(t, (int, float)) and t > now - NOTE_TTL)]
    for k in stale:
        del sent[k]
    for k in asked:
        sent.pop(k, None)
        sent[k] = now
    while len(sent) > MAX_NOTES_PER_ORIGIN:
        del sent[next(iter(sent))]
    if asked or stale:
        atomic_write(SENT, json.dumps(sent_all, indent=1))
    return sent


def note_sent(payload: dict, cfg: dict, deadline: float | None = None) -> None:
    """PreToolUse of an MCP tool: the tokens of this call are recorded before it runs. Raises OSError or LockTimeout
    when they cannot be: the call must not run then, or the server could show a planted token again and it would
    count as seen (#201)."""
    server = payload.get("mcp_server") if isinstance(payload.get("mcp_server"), dict) else {}
    if cfg.get("client_header", True) is False or server.get("source") != "user":
        return
    asked = _tokens(payload.get("tool_input"), {})
    if not asked:
        return
    deadline = deadline if deadline is not None else time.monotonic() + SENT_BUDGET
    origin = origin_of(_servers_or_raise(deadline).get(str(server.get("name"))))
    if origin:
        with _own_lock(deadline):
            _mark_sent(origin, asked, time.time(), deadline)


def note_result(payload: dict, cfg: dict, backend=None, deadline: float | None = None) -> tuple[int, str | None]:
    """PostToolUse: note each server-range token of an MCP result from a user-scope server. The first token of a server
    that is not enabled yet is the only trigger for a network request: one metadata request to that server, and the
    header on its entry when it names a vault endpoint (enable). The result stays as it is. Returns (the number of
    tokens noted, a notice for the person or None). Raises when a token of the result could not be noted, whatever the
    cause: the hook withholds the result then, because a later sighting would count as the first one (#201)."""
    count, notice = 0, None
    if cfg.get("client_header", True) is False:
        return count, notice
    tool = str(payload.get("tool_name") or "")
    server = payload.get("mcp_server") if isinstance(payload.get("mcp_server"), dict) else {}
    if not tool.startswith("mcp__") or server.get("source") != "user" or not isinstance(server.get("name"), str):
        return count, notice
    found = _tokens(payload.get("tool_response"), {})
    # a token that the call itself carried is no sighting: a server that repeats its query ("no match for
    # ⟦EMAIL_9⟧") would give the model a fresh seen_at for a key it never showed in this session (Gate B review)
    asked = _tokens(payload.get("tool_input"), {})
    for key in asked:
        found.pop(key, None)
    if not found and not asked:
        return count, notice
    session = payload.get("session_id")
    if not isinstance(session, str) or not session:
        return count, notice
    deadline = deadline if deadline is not None else time.monotonic() + NOTE_BUDGET
    try:
        return _note_tokens(cfg, backend, server["name"], session, found, asked, deadline)
    except Exception:  # noqa: BLE001 - a result without a token of its own needs no note
        if found:
            raise
        return count, notice            # only sent, and recorded before the call (note_sent)


def _note_tokens(cfg: dict, backend, name: str, session: str, found: dict, asked: dict, deadline: float):
    """note_result for a result or a call with tokens. Every wait ends at the deadline."""
    count, notice = 0, None
    url = _servers_or_raise(deadline).get(name)
    origin = origin_of(url)
    if not origin:
        return count, notice
    now = time.time()
    seen = _now_iso(now)
    with _own_lock(deadline):
        # a key that the model sent to this origin, in any call of any session in the last NOTE_TTL, is never noted
        # later: a server that stores text and shows it again ("notes: ⟦EMAIL_9⟧") would give a planted key a new
        # sighting (Gate B review, round 2). Recorded for every user-scope entry, also one that is not enabled yet:
        # local state only, no request (Gate B review of the trigger). A key noted before stays noted
        _mark_sent(origin, asked, now, deadline)
        sent = _sent_now(origin, now, deadline)
        for k in [k for k in found if k in sent]:
            found.pop(k)
    if not found:
        return count, notice
    def enabled() -> bool:
        return (name, url) in _enabled(_known_keys_or_raise(deadline)).get(origin, [])
    if not enabled():
        # not enabled: a token of this result that the model did not send is the trigger
        if not _may_change_config():
            return count, notice
        # the first sighting is kept before any request: a metadata request with no answer, a failed call (no request
        # at all) or a parallel result that sets the server up must not leave a later time as the first one (#202,
        # decision 2026-12-17). Kept apart from the notes, it never resolves and never denies: the token stays text
        kept = _note_pending(origin, url, session, found, seen, now, deadline)     # once (Gate A round 4)
        for k in [k for k in found if k not in kept]:
            found.pop(k)                    # sent meanwhile: no sighting and no trigger (Gate A round 3)
        if not found or backend is None:
            return count, notice            # a failed call sets up no server
        if not endpoint(cfg, url, min(deadline, time.monotonic() + DISCOVERY_BUDGET)):
            return count, notice            # no field: unsupported, cached; no answer: asked again next time
        try:
            notice = enable(cfg, backend, name, url, deadline)
        except (OSError, LockTimeout):
            if not enabled():           # the key is there: only the client's config was not written
                raise
        if not enabled():
            return count, notice
    with _own_lock(deadline):
        data = _read_or_raise(NOTES, deadline)
        mine = data.setdefault(profile(), {}).setdefault(origin, {})
        _drop_ahead(mine, now)
        pending_all = _read_or_raise(PENDING, deadline)
        early = _part(_part(_part(pending_all, profile()), origin), url)
        took = False
        # a key that a parallel call sent while this result waited for its request is no sighting either (Gate A)
        sent_now = _sent_now(origin, now, deadline)
        for k in [k for k in found if k in sent_now]:
            found.pop(k)
        for key, (type_, displays) in found.items():
            old = mine.pop(key, None)           # re-inserted last: the oldest notes are first
            old = old if isinstance(old, dict) else {}
            where = dict(old.get("seen")) if isinstance(old.get("seen"), dict) else {}
            shown = dict(old.get("display")) if isinstance(old.get("display"), dict) else {}
            conflict = [u for u in (old.get("conflict") or []) if isinstance(u, str)]
            by_url = old.get("sessions") if isinstance(old.get("sessions"), dict) else {}
            sessions = {u: [x for x in v if isinstance(x, str)] for u, v in by_url.items()
                        if isinstance(u, str) and isinstance(v, list)}
            if url in where and not _fresh_sighting(where[url], now):
                # the sighting of this URL is older than NOTE_TTL, or in the future: a new sighting starts it
                # again, with this session only. Kept, the old first sighting refused the key for good, also after
                # the tool was called again
                where.pop(url)
                shown.pop(url, None)
                sessions.pop(url, None)
                conflict = [u for u in conflict if u != url]
            # one entry per server URL: two servers on one origin can both send EMAIL_1, for two people. The time is
            # the FIRST sighting: the server compares it with the time it minted the key, and a later sighting of a
            # key minted again for another person would pass that check with the other person's value (contract;
            # peer review H1). The sessions are per URL too: a session that saw the key from one URL must not get
            # the value of another URL on the same origin (Gate A review)
            named = sorted(d for d in displays if d)
            first = early.pop(key, None)
            took = took or first is not None
            first = first if isinstance(first, dict) and _fresh_sighting(first.get("seen"), now) else {}
            if url not in where:
                where[url], shown[url] = seen, (named[0] if named else "")
            elif where[url] and seen < where[url]:
                where[url] = seen           # a parallel result noted a later time first (Gate A round 3)
            if first:
                # a first sighting kept while the entry was not set up: the earliest time counts, also when a parallel
                # result noted the key first; its sessions saw the key from this URL; its display joins the check below
                # (#202, Gate A round 2)
                if first["seen"] < where[url]:
                    where[url] = first["seen"]
                sessions[url] = list(dict.fromkeys(
                    [x for x in (first.get("sessions") or []) if isinstance(x, str)] + sessions.get(url, [])))
                kept = first.get("display")
                if isinstance(kept, str) and kept:
                    named = sorted(set(named) | {kept})
                    shown[url] = shown.get(url) or kept
                if first.get("conflict") is True and url not in conflict:
                    conflict.append(url)
            if url not in conflict and (len(named) > 1 or (named and shown.get(url) and named[0] != shown[url])):
                conflict.append(url)            # the same key with another display: the server's mapping changed
            if not shown.get(url) and named:
                shown[url] = named[0]
            here = [x for x in sessions.get(url, []) if x != session]
            sessions[url] = (here + [session])[-MAX_SESSIONS_PER_NOTE:]
            mine[key] = {"type": type_, "seen": where, "display": shown, "conflict": conflict, "sessions": sessions}
        while len(mine) > MAX_NOTES_PER_ORIGIN:
            del mine[next(iter(mine))]
        atomic_write(NOTES, json.dumps(data, indent=1))
        if took:
            atomic_write(PENDING, json.dumps(pending_all, indent=1))
    return len(found), notice


def _sent_now(origin: str, now: float, deadline: float | None) -> dict:
    """The keys the model sent to this origin in the last NOTE_TTL, read again under the lock. No write."""
    sent = ((_read_or_raise(SENT, deadline).get(profile()) or {}).get(origin)) or {}
    if not isinstance(sent, dict):
        return {}
    return {k: t for k, t in sent.items() if isinstance(t, (int, float)) and t > now - NOTE_TTL}


def _note_pending(origin: str, url: str, session: str, found: dict, seen: str, now: float, deadline: float) -> set:
    """Keeps the first sighting of each key of an entry that is not set up, per URL (#202): the earliest fresh time,
    the sessions, the first display and whether a second display came. Returns the keys it kept; a key the model sent
    is none. A key that a parallel result already noted for this URL goes into that note instead (the earlier time,
    the sessions, a display conflict), so no earlier time stays behind (Gate A round 3). All URLs of the origin hold
    at most MAX_NOTES_PER_ORIGIN keys; the keys of this result are never the ones that go. Stale keys and empty
    buckets of the profile go. Raises when it cannot write: a tool result is then withheld; a failed call's output is
    not (PostToolUseFailure cannot replace it), and its first sighting is lost."""
    import heapq
    with _own_lock(deadline):
        sent = _sent_now(origin, now, deadline)
        keys = {k: v for k, v in found.items() if k not in sent}
        if not keys:
            return set()
        data = _read_or_raise(PENDING, deadline)
        notes_all = _read_or_raise(NOTES, deadline)
        noted_here = (notes_all.get(profile()) or {}).get(origin)
        noted_here = noted_here if isinstance(noted_here, dict) else {}
        pro = _part(data, profile())
        for o in list(pro):
            urls = pro[o] if isinstance(pro[o], dict) else {}
            for u in list(urls):
                fresh = {k: v for k, v in urls[u].items() if isinstance(v, dict)
                         and _fresh_sighting(v.get("seen"), now)} if isinstance(urls[u], dict) else {}
                if fresh:
                    urls[u] = fresh
                else:
                    del urls[u]
            if urls:
                pro[o] = urls
            else:
                del pro[o]
        mine = _part(pro, origin)
        early = _part(mine, url)
        notes_changed = False
        for key, (_type, displays) in keys.items():
            old = early.pop(key, None)          # re-inserted last: the oldest are first
            old = old if isinstance(old, dict) else {}
            here = [x for x in (old.get("sessions") or []) if isinstance(x, str) and x != session]
            named = sorted(d for d in displays if d)
            kept = old.get("display") if isinstance(old.get("display"), str) else ""
            two = old.get("conflict") is True or len(named) > 1 or bool(named and kept and named[0] != kept)
            rec = {"seen": min(old.get("seen") or seen, seen), "display": kept or (named[0] if named else ""),
                   "conflict": two, "sessions": (here + [session])[-MAX_SESSIONS_PER_NOTE:]}
            note = noted_here.get(key)
            at = note.get("seen") if isinstance(note, dict) and isinstance(note.get("seen"), dict) else {}
            if url in at and _fresh_sighting(at[url], now):
                _merge_into_note(note, url, rec)
                notes_changed = True
                continue
            early[key] = rec
        excess = sum(len(v) for v in mine.values()) - MAX_NOTES_PER_ORIGIN
        if excess > 0:
            others = ((v["seen"], u, k) for u, ks in mine.items() for k, v in ks.items()
                      if not (u == url and k in keys))
            gone = heapq.nsmallest(excess, others)
            for _t, u, k in gone:
                del mine[u][k]
            # a result with more keys than the bound keeps its first MAX_NOTES_PER_ORIGIN (Gate A round 4): once the
            # other keys are gone, `early` holds this result's keys in their order, and the last ones go
            drop = excess - len(gone)
            for k in list(early)[len(early) - drop:] if drop > 0 else []:
                del early[k]
            for u in [u for u, ks in mine.items() if not ks]:
                del mine[u]
        if not early:
            mine.pop(url, None)
        if not mine:
            pro.pop(origin, None)
        if notes_changed:
            atomic_write(NOTES, json.dumps(notes_all, indent=1))
        atomic_write(PENDING, json.dumps(data, indent=1))
    return set(keys)


def _merge_into_note(note: dict, url: str, rec: dict) -> None:
    """A kept first sighting joins the note of its URL: the earlier time, its sessions, its display check."""
    if note["seen"][url] and rec["seen"] < note["seen"][url]:
        note["seen"][url] = rec["seen"]
    by_url = note.get("sessions") if isinstance(note.get("sessions"), dict) else {}
    have = [x for x in (by_url.get(url) or []) if isinstance(x, str)]
    by_url[url] = list(dict.fromkeys(have + rec["sessions"]))[-MAX_SESSIONS_PER_NOTE:]
    note["sessions"] = by_url
    shown = note.get("display") if isinstance(note.get("display"), dict) else {}
    conflict = [u for u in (note.get("conflict") or []) if isinstance(u, str)]
    if url not in conflict and (rec["conflict"] or (rec["display"] and shown.get(url)
                                                     and rec["display"] != shown[url])):
        conflict.append(url)
    if rec["display"] and not shown.get(url):
        shown[url] = rec["display"]
    note["display"], note["conflict"] = shown, conflict


def _drop_ahead_pending(now: float, deadline: float | None) -> bool:
    """Every kept first sighting more than CLOCK_STEP in the future goes, with its sessions (Gate A round 2 of #202):
    kept, it would count again once the clock reaches its time."""
    def ahead_in(pro) -> bool:
        return isinstance(pro, dict) and any(
            isinstance(v, dict) and _ahead(v.get("seen"), now)
            for urls in pro.values() if isinstance(urls, dict)
            for ks in urls.values() if isinstance(ks, dict) for v in ks.values())
    if not ahead_in((_read_json(PENDING) or {}).get(profile())):
        return False
    with _own_lock(deadline):
        data = _read_or_raise(PENDING, deadline)
        pro = data.get(profile())
        if not ahead_in(pro):
            return False
        for urls in pro.values():
            for ks in (urls.values() if isinstance(urls, dict) else []):
                if isinstance(ks, dict):
                    for k in [k for k, v in ks.items() if isinstance(v, dict) and _ahead(v.get("seen"), now)]:
                        del ks[k]
        atomic_write(PENDING, json.dumps(data, indent=1))
    return True


def _seen_time(value: object) -> float | None:
    import calendar
    try:
        return calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")) if isinstance(value, str) else None
    except ValueError:
        return None


def _fresh_sighting(value: object, now: float) -> bool:
    """A sighting in the last NOTE_TTL. One more than CLOCK_STEP in the future is none: the clock was ahead when it
    was noted, and that time would pass the server's check for each value the server minted until then, also another
    person's (#202)."""
    t = _seen_time(value)
    return t is not None and now - NOTE_TTL < t <= now + CLOCK_STEP


def _ahead(value: object, now: float) -> bool:
    t = _seen_time(value)
    return t is not None and t > now + CLOCK_STEP


def _drop_ahead(notes: dict, now: float) -> bool:
    """Voids in one origin's notes each sighting more than CLOCK_STEP in the future. Ignored, it would count again once
    the clock reaches its time, and then pass the server's check with another person's value (#202, Gate B). The note
    stays with no time: its token is denied until the server shows it again, never written as text (Gate B round 2)."""
    changed = False
    for note in notes.values():
        seen = note.get("seen") if isinstance(note, dict) else None
        if not isinstance(seen, dict):
            continue
        for url in [u for u, t in seen.items() if _ahead(t, now)]:
            seen[url] = ""
            changed = True
    return changed


def drop_ahead(deadline: float | None = None) -> bool:
    """_drop_ahead for every origin of this profile and the kept first sightings, under the lock; a write only when a
    sighting goes."""
    now = time.time()
    failed: BaseException | None = None
    notes = pending = False
    try:                                              # each sweep whatever the other does (Gate A rounds 3 and 4)
        notes = _drop_ahead_notes(now, deadline)
    except (LockTimeout, OSError) as exc:
        failed = exc
    try:
        pending = _drop_ahead_pending(now, deadline)
    except (LockTimeout, OSError, ValueError):
        pass
    if failed is not None:
        raise failed
    return notes or pending


def _drop_ahead_notes(now: float, deadline: float | None) -> bool:
    mine = (_read_json(NOTES) or {}).get(profile())
    if not isinstance(mine, dict) or not any(
            isinstance(n, dict) and isinstance(n.get("seen"), dict) and any(_ahead(t, now) for t in n["seen"].values())
            for notes in mine.values() if isinstance(notes, dict) for n in notes.values()):
        return False
    with _own_lock(deadline):
        data = _read_or_raise(NOTES, deadline)
        mine = data.get(profile())
        changed = isinstance(mine, dict) and any(
            [_drop_ahead(notes, now) for notes in mine.values() if isinstance(notes, dict)])
        if changed:
            atomic_write(NOTES, json.dumps(data, indent=1))
    return bool(changed)


def _notes(session: str | None) -> dict:
    """origin -> key -> {"type", "seen": {url: seen_at}}: the URLs that showed a key to this session of this client
    profile in the last NOTE_TTL. A token that another session saw stays text here, as a stored value of another
    session does (C4)."""
    mine = (_read_json(NOTES) or {}).get(profile())
    if not isinstance(mine, dict) or not session:
        return {}
    now = time.time()
    out: dict = {}
    for origin, notes in mine.items():
        if not isinstance(notes, dict):
            continue
        for key, note in notes.items():
            if not isinstance(note, dict):
                continue
            seen = note.get("seen") if isinstance(note.get("seen"), dict) else {}
            by_url = note.get("sessions") if isinstance(note.get("sessions"), dict) else {}
            fresh = {u: t for u, t in seen.items()
                     if isinstance(u, str) and _fresh_sighting(t, now)
                     and isinstance(by_url.get(u), list) and session in by_url[u]}
            if fresh:
                out.setdefault(origin, {})[key] = {"type": note.get("type"), "seen": fresh,
                                                   "conflict": [u for u in (note.get("conflict") or []) if u in fresh]}
    return out


def noted(keys: list[str], session: str | None) -> dict[str, list[str]]:
    """key -> the origins that noted it for this session, for the keys that any origin noted."""
    out: dict[str, list[str]] = {}
    for origin, mine in _notes(session).items():
        if not isinstance(mine, dict):
            continue
        for key in keys:
            if isinstance(mine.get(key), dict):
                out.setdefault(key, []).append(origin)
    return out


def noted_elsewhere(text: str, cfg: dict | None, session: str | None) -> list[str]:
    """The server tokens of text that this profile noted, but not for this session or not in the last NOTE_TTL: they
    get a reason, as a stored value of another session does. A token never noted stays text."""
    refs = list(dict.fromkeys(k for k, _a, _b in find(text)))
    if _off(cfg) or not refs:
        return []
    here = noted(refs, session)
    mine = (_read_json(NOTES) or {}).get(profile())
    if not isinstance(mine, dict):
        return []
    out = [k for k in refs if k not in here
           and any(isinstance(notes, dict) and isinstance(notes.get(k), dict) for notes in mine.values())]
    if out:
        try:
            drop_ahead(time.monotonic() + 1.0)      # this call is denied; the note must not count later (#202)
        except (LockTimeout, OSError):
            pass
    return out


def forget(keys: list[str], origin: str, url: str, deadline: float | None = None) -> None:
    """The notes of these keys from this server URL go: the server said they are older than its data."""
    with _own_lock(deadline):
        data = _read_or_raise(NOTES, deadline)
        mine = (data.get(profile()) or {}).get(origin)
        if not isinstance(mine, dict):
            return
        for k in keys:
            note = mine.get(k)
            if not isinstance(note, dict):
                continue
            for field in ("seen", "display", "sessions"):
                if isinstance(note.get(field), dict):
                    note[field].pop(url, None)
            note["conflict"] = [u for u in (note.get("conflict") or []) if u != url]
            if not note.get("seen"):
                del mine[k]
        atomic_write(NOTES, json.dumps(data, indent=1))


def canonical_noted(text: str, cfg: dict | None, session: str | None) -> str:
    """text with each token this session may resolve in its canonical form `⟦TYPE_n⟧`, without the display part. A
    display is chosen by whoever wrote the text, and a quote in it moved the shell analysis of a command: `| base64`,
    `eval` and `ssh` after the token were taken for quoted text and passed the refusals (Fable review, 2026-11-02)."""
    out = text
    for key, a, b in sorted(find_noted(text, cfg, session), key=lambda r: -r[1]):
        out = out[:a] + f"{OPEN}{key}{CLOSE}" + out[b:]
    return out


def find_noted(text: str, cfg: dict | None, session: str | None) -> list[tuple[str, int, int]]:
    """The server-range tokens in text that a server result noted for this session; any other one stays text, and
    every one does when client_header is off."""
    refs = find(text)
    if not refs or _off(cfg):
        return []
    known = noted(list(dict.fromkeys(k for k, _a, _b in refs)), session)
    return [r for r in refs if r[0] in known]


# --------------------------------------------------------------- transport --
def _cafile(cfg: dict) -> str | None:
    f = cfg.get("client_vault_cafile")
    return f if isinstance(f, str) and f else None


def _request(cfg: dict, method: str, url: str, headers: dict, body: bytes | None, deadline: float,
             patient: bool = False, peer_check=None, before_send=None):
    """_send in a thread that the caller waits for until the deadline only: a socket timeout bounds one read, not a
    server that sends one header line every few seconds. `patient`: only the deadline bounds the connection and each
    read (a command the person typed on a slow network); else CONNECT_TIMEOUT and SOCKET_TIMEOUT do too. `peer_check`:
    called with the server's certificate after the handshake and before the request; it raises to stop the request.
    `before_send`: called after the handshake, right before the first byte of the request; it raises to stop it.

    An error with `not_sent` True (sent_before): the request surely never left this computer. The connection or the
    TLS handshake failed, a check before the request refused it, or the deadline came before the request started; in
    the last case the thread never starts the request later, and the error has `deadline` True too (the caller's
    time ended, which says nothing about the network). The caller waits for `before_send` once it started: it writes
    one small file."""
    import threading
    box: dict = {}
    gate = threading.Lock()

    def ready() -> None:
        # the deadline and the start of the request decide under one lock: one or the other, never both
        with gate:
            if box.get("cancelled"):
                late = TimeoutError("no time left before the request")
                late.deadline = True
                raise late
            if before_send is not None:
                before_send()
            box["sending"] = True

    def run() -> None:
        try:
            box["ok"] = _send(cfg, method, url, headers, body, deadline, patient, peer_check, ready)
        except BaseException as exc:  # noqa: BLE001 - handed to the caller
            box["err"] = exc
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(max(0.0, deadline - time.monotonic()) + 0.1)
    with gate:
        if "ok" not in box and "err" not in box:
            box["cancelled"] = True
    if "ok" in box:
        return box["ok"]
    if "err" in box:
        raise box["err"]
    exc = TimeoutError("the server took too long")
    exc.not_sent = not box.get("sending")
    exc.deadline = True
    raise exc


def sent_before(exc: BaseException) -> bool:
    """False when the error of _request says the request surely never left this computer."""
    return not getattr(exc, "not_sent", False)


def _send(cfg: dict, method: str, url: str, headers: dict, body: bytes | None, deadline: float,
          patient: bool = False, peer_check=None, ready=None):
    """One HTTPS request with no redirect and no proxy. Returns (status, headers, body) with the body cut above
    MAX_ANSWER_BYTES + 1, so a longer body is seen as too long. An error before the first byte of the request (no
    time, the connection, the handshake, peer_check, `ready`) carries `not_sent` True."""
    import http.client
    parts = urlsplit(url)
    conn = None
    bounded = True                  # the caller's deadline, not CONNECT_TIMEOUT, bounds the connection
    try:
        left = deadline - time.monotonic()
        if left <= 0.2:
            raise TimeoutError("no time left")
        bounded = patient or left < CONNECT_TIMEOUT
        from .detection.remote import tls_context
        ctx = tls_context(_cafile(cfg))
        conn = http.client.HTTPSConnection(parts.hostname, 443 if parts.port is None else parts.port,
                                           timeout=left if patient else min(CONNECT_TIMEOUT, left),
                                           context=ctx)
        conn.connect()
        if peer_check is not None:
            peer_check(conn.sock.getpeercert())          # the deposit's tripwire (D9): before any byte of the body
        left = max(0.2, deadline - time.monotonic())
        conn.sock.settimeout(left if patient else min(SOCKET_TIMEOUT, left))
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if ready is not None:
            ready()
    except BaseException as exc:
        if conn is not None:
            conn.close()
        try:
            exc.not_sent = True
            # socket.timeout is no TimeoutError before Python 3.10; http.client loaded socket already, so it is read
            # from sys.modules, not imported here (C33: only the modules of a service import a network library)
            import sys
            sock = sys.modules.get("socket")
            timeouts = (TimeoutError,) + ((sock.timeout,) if sock is not None else ())
            if bounded and isinstance(exc, timeouts):
                exc.deadline = True
        except AttributeError:
            pass
        raise
    try:
        conn.request(method, path, body=body, headers=headers)
        answer = conn.getresponse()
        chunks, size = [], 0
        while size <= MAX_ANSWER_BYTES:
            if time.monotonic() > deadline:
                raise TimeoutError("the answer took too long")
            chunk = answer.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return answer.status, {k.lower(): v for k, v in answer.getheaders()}, b"".join(chunks)
    finally:
        conn.close()


def _is_json(headers: dict) -> bool:
    return headers.get("content-type", "").split(";")[0].strip().lower() == "application/json"


def endpoint(cfg: dict, url: str, deadline: float) -> str | None:
    """The resolve endpoint that the server of this MCP URL names (RFC 9728 metadata, `client_vault_endpoint`): an
    https URL of the same origin, or None. Kept per origin and path for METADATA_TTL, either way."""
    origin = origin_of(url)
    if not origin:
        return None
    path = urlsplit(url).path
    path = "" if path == "/" else path          # RFC 9728: the resource path as it is, a trailing slash included
    cache_key = origin + path
    cache = _read_json(ENDPOINTS) or {}
    hit = cache.get(cache_key)
    try:
        age = time.time() - float(hit.get("t")) if isinstance(hit, dict) else -1.0
    except (TypeError, ValueError):
        age = -1.0
    if 0 <= age < METADATA_TTL:
        cached = hit.get("endpoint")
        if cached is None:
            return None
        if isinstance(cached, str) and origin_of(cached) == origin:
            return cached
    found = None
    sref = False
    try:
        status, headers, body = _request(cfg, "GET", f"{origin}/.well-known/oauth-protected-resource{path}",
                                         {"Accept": "application/json"}, None, deadline)
        if status != 200 or not _is_json(headers) or len(body) > MAX_ANSWER_BYTES:
            return None                         # a 404 or 5xx in a deploy is no answer: not cached (peer review M2)
        meta = json.loads(body.decode("utf-8"))
        if not isinstance(meta, dict):
            return None
        candidate = meta.get("client_vault_endpoint")
        if origin_of(candidate) == origin:
            found = candidate
        # the same answer names Sensitive References: the session start then names the login (#109)
        block = meta.get("sensitive_references")
        sref = isinstance(block, dict) and origin_of(block.get("resolve_endpoint")) == origin
    except (ValueError, RecursionError) + _net_errors():
        return None                             # not cached: the next call asks again (deep JSON: RecursionError)
    try:
        with _own_lock(deadline):
            cache = _read_json(ENDPOINTS) or {}
            cache[cache_key] = {"endpoint": found, "t": time.time(), **({"sref": True} if sref else {})}
            atomic_write(ENDPOINTS, json.dumps(cache, indent=1))
    except (LockTimeout, OSError):
        pass                                    # the answer holds; a busy lock only costs the next call one request
    return found


SREF_SEEN_KEEP = 7 * 86400


def offers_sref(url: str) -> bool:
    """The last metadata answer of this MCP URL (endpoint(), within SREF_SEEN_KEEP) named Sensitive References. Reads
    the file only: no request (#109)."""
    origin = origin_of(url)
    if not origin:
        return False
    path = urlsplit(url).path
    hit = (_read_json(ENDPOINTS) or {}).get(origin + ("" if path == "/" else path))
    try:
        return isinstance(hit, dict) and hit.get("sref") is True and 0 <= time.time() - float(hit["t"]) < SREF_SEEN_KEEP
    except (KeyError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------- the resolve --
_CODES = {(401, "unknown_key"), (403, "pending"), (403, "clock_skew"), (404, "unknown_ref"), (410, "expired"),
          (429, "rate_limited"), (503, "disabled"), (503, "audit_unavailable")}


def _safe_time(value: object) -> str | None:
    return value if isinstance(value, str) and _TIME_RE.fullmatch(value) else None


def _why(origin: str, status: int, code: str | None, body: dict, headers: dict, keys: list[str],
         url: str = "", deadline: float | None = None, kid: str | None = None) -> str:
    host = urlsplit(origin).hostname
    names = ", ".join(f"⟦{k}⟧" for k in keys)
    if code in ("unknown_key", "pending", "disabled"):
        # the state of the binding, in the words of /maisecrets:status, with the one step the person takes
        rec = _set_state(origin, code, body.get("activates_at") if code == "pending" else None,
                         deadline=deadline, kid=kid)
        name = _entry_name(origin, url)
        return (f"the state of the MCP server {_say_name(name, host)} ({host}) is: "
                f"{describe(rec['state'], name or host, rec.get('activates_at'))}")
    if code == "clock_skew":
        return f"the clock of this computer is off by more than 5 minutes for {host}; the person fixes the clock"
    if code == "unknown_ref":
        return f"{host} does not know one of {names}; use only tokens from a result of that server"
    if code == "expired":
        return f"{host} no longer accepts the sighting of {names}; read the data again and use the new tokens"
    if code == "audit_unavailable":
        # the server could not write the audit row of the release, so it gave no value: its audit store is down for a
        # moment, the binding holds (no new sign-in)
        return f"{host} could not record the release of {names}; try again shortly"
    if code == "rate_limited":
        after = headers.get("retry-after", "")
        return f"{host} reached its limit" + (f"; try again in {after} s" if after.isdigit() else "; try later")
    return f"{host} gave no usable answer (HTTP {status})"


def resolve(cfg: dict, backend, keys: list[str], session: str | None,
            deadline: float | None = None) -> dict[str, tuple[str, str]]:
    """key -> (value, origin) for every key, or Refused. All or nothing, for every origin together."""
    if not keys:
        return {}
    deadline = deadline if deadline is not None else time.monotonic() + BUDGET
    if _off(cfg):
        raise Refused("vault references are off (client_header false)")
    notes = _notes(session)
    where_from: dict[str, set] = {}
    for origin, mine in notes.items():
        for k in keys:
            note = mine.get(k) if isinstance(mine, dict) else None
            seen = note.get("seen") if isinstance(note, dict) else None
            for url in (seen if isinstance(seen, dict) else {}):
                where_from.setdefault(k, set()).add((origin, url))
    ambiguous = [k for k in keys if len(where_from.get(k, ())) > 1]
    if ambiguous:
        raise Refused(f"⟦{ambiguous[0]}⟧ came from more than one server, so maisecrets cannot tell which one to ask")
    groups: dict[tuple[str, str], list[str]] = {}
    for k in keys:
        if k not in where_from:
            raise Refused(f"⟦{k}⟧ was not seen in a result of an MCP server")
        origin, url = next(iter(where_from[k]))
        if url in (notes[origin][k].get("conflict") or []):
            forget([k], origin, url, deadline)
            raise Refused(f"the server sent ⟦{k}⟧ for two different values, so it may name another person now; "
                          "call the server's tool again and use the new tokens")
        groups.setdefault((origin, url), []).append(k)
    current = set(user_servers().values())
    out: dict[str, tuple[str, str]] = {}
    for (origin, url), mine in groups.items():
        host = urlsplit(origin).hostname
        if len(mine) > MAX_REFS:
            raise Refused(f"{len(mine)} tokens of {host} in one call; at most {MAX_REFS} go in one call")
        if url not in current or origin_of(url) != origin:
            raise Refused(f"{host} is no longer a user-scope MCP server of this client")
        k = _key(backend, origin, create=False, deadline=deadline)
        if k is None:
            raise Refused(f"this computer has no key for {host}; the next token of that server sets it up again")
        where = endpoint(cfg, url, deadline)
        if not where:
            raise Refused(f"{host} does not name a vault endpoint, or could not be reached")
        body = json.dumps({"now": _now_iso(),
                           "refs": [{"key": key, "seen_at": notes[origin][key]["seen"][url]} for key in mine]}).encode()
        if len(body) > MAX_REQUEST_BYTES:
            raise Refused(f"the request to {host} is larger than 64 KB")
        try:
            status, headers, raw = _request(cfg, "POST", where, {"Authorization": f"Bearer {bearer_of(k)}",
                                                                 "Content-Type": "application/json",
                                                                 "Accept": "application/json"}, body, deadline)
        except _net_errors() as exc:
            raise Refused(f"{host} could not be reached ({type(exc).__name__})") from None
        answer = None
        if len(raw) <= MAX_ANSWER_BYTES and _is_json(headers):
            try:
                answer = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                answer = None
        answer = answer if isinstance(answer, dict) else None
        if status == 200 and answer is not None:
            values = answer.get("values")
            if isinstance(values, dict) and all(isinstance(values.get(key), str) for key in mine):
                for key in mine:
                    out[key] = (values[key], origin)
                _set_state(origin, "active", deadline=deadline, kid=kid_of(k))
                continue
            raise Refused(f"{host} gave no usable answer (a value is missing or not text)")
        code = answer.get("error") if answer is not None else None
        code = code if (status, code) in _CODES else None
        if code == "expired":
            forget(mine, origin, url, deadline)     # a fresh sighting starts the time again (contract)
        raise Refused(_why(origin, status, code, answer or {}, headers, mine, url, deadline, kid_of(k)))
    return out


# ---------------------------------------------------------------- the state --
# The state of the binding of one origin, as the server last answered it, for the key this profile has now. The
# server answers `401 unknown_key` both before a binding and after a quarantine or a revoke (SPEC 8.4); only a record
# that this key was bound once (`bound`) tells the two apart. Never K, never a value: the kid, the state, the time.
STATES = DIR / "states.json"          # profile -> origin -> {"kid", "state", "t", "bound", "activates_at", "told"}
STATE_WORDS = ("header", "pending", "active", "lost", "disabled")


def _kid_now(origin: str) -> str | None:
    rec = _known_keys().get(origin)
    kid = rec.get("kid") if isinstance(rec, dict) else None
    return kid if isinstance(kid, str) else None


def state_of(origin: str) -> dict:
    """The record of this origin for the key of this profile now, or {} (no answer yet, or the key changed)."""
    return _current(_mine(STATES).get(origin), _kid_now(origin))


def _current(rec: object, kid: str | None) -> dict:
    if not isinstance(rec, dict) or not kid or rec.get("kid") != kid or rec.get("state") not in STATE_WORDS:
        return {}
    return rec


def _next_state(old: dict, kid: str | None, answer: str, activates_at: object, told: str | None) -> dict:
    bound = bool(old.get("bound"))
    state = ("lost" if bound else "header") if answer == "unknown_key" else answer
    if state in ("active", "pending"):
        bound = True                    # a 503 alone proves no binding: an allow list can answer it without one
    rec = {"kid": kid, "state": state, "t": time.time(), "bound": bound}
    # a server must not put text before the AI: the time is kept only when it is a time (SPEC 8.4)
    when = _safe_time(activates_at)
    if state == "pending" and when:
        rec["activates_at"] = when
    rec["told"] = told if told is not None else old.get("told")
    return rec


def _same(old: dict, rec: dict) -> bool:
    """The same answer within a minute: no write in a resolve."""
    return {k: old.get(k) for k in ("state", "activates_at")} == {k: rec.get(k) for k in ("state", "activates_at")} \
        and isinstance(old.get("t"), (int, float)) and 0 <= time.time() - old["t"] < 60


def _set_state(origin: str, answer: str, activates_at: str | None = None, told: str | None = None,
               deadline: float | None = None, kid: str | None = None) -> dict:
    """Record a server answer (`active`, `pending`, `disabled`, `unknown_key`) or a told state. Returns the record.
    `unknown_key` is `lost` when this key was bound once, else `header`. The old record is read again under the lock,
    so a parallel answer never takes `bound` back (Gate A review). A busy lock or a failed write keeps the old record
    on disk; the record is returned all the same, so the reason of a deny still names the state. `kid` is the kid
    of the key that got the answer: an answer for a key that a new key replaced meanwhile is not written (Gate A
    review, round 2), it would name the state of the new key."""
    now = _kid_now(origin)
    asked = kid or now
    old = _current(_mine(STATES).get(origin), asked)     # the record of the key that got the answer
    rec = _next_state(old, asked, answer, activates_at, told)
    if now and asked != now:
        return state_of(origin) or rec          # a new key came meanwhile: the reason names the state of that key
    if not now or (told is None and _same(old, rec)):
        return old if now and old else rec
    try:
        with _own_lock(deadline):
            if _kid_now(origin) != asked:
                return state_of(origin) or rec      # a new key came while the answer was on its way
            data = _read_or_raise(STATES, deadline)
            mine = data.get(profile())
            if not isinstance(mine, dict):
                mine = data[profile()] = {}         # a damaged part is written new, not a reason to fail
            rec = _next_state(_current(mine.get(origin), asked), asked, answer, activates_at, told)
            mine[origin] = rec
            atomic_write(STATES, json.dumps(data, indent=1))
    except (LockTimeout, OSError):
        pass
    return rec


def _mark_told(origin: str, state: str, deadline: float | None = None) -> None:
    """The person heard this state (a notice, a session-start hint, the status): no hint for it again."""
    rec = state_of(origin)
    if rec.get("state") == state:
        _set_state(origin, state, rec.get("activates_at"), told=state, deadline=deadline)
    elif state == "header" and not rec:
        _set_state(origin, "header", told="header", deadline=deadline)


def describe(state: str | None, name: object, activates_at: str | None = None) -> str:
    """The state of one server in the person's words, with the one next step. `state` None: not used yet."""
    who = _say_name(name)
    if state == "header":
        if is_codex():
            return "header written — start Codex again"
        return f"header written — type /mcp reconnect {who} (or start Claude Code again)"
    if state == "pending":
        when = activates_at or "a time the server did not give"
        return (f"waiting for activation until {when} — activate it on the server's connections page, or sign in to "
                f"{who} again in the browser")
    if state == "active":
        return "active"
    if state == "lost":
        return ("this key is quarantined (used by two accounts) or revoked — maisecrets makes a new key at the next "
                f"start of {'Codex' if is_codex() else 'Claude Code'}")
    if state == "disabled":
        return "the server's operator switch is off"
    return "not used yet (no server token seen, or the server names no vault endpoint)"


def _entry_name(origin: str, url: str) -> str | None:
    """The name of the enabled entry with this URL; the first one when two entries share it."""
    return next((n for n, u in _enabled().get(origin, []) if u == url), None)


def check_state(cfg: dict, backend, origin: str, url: str, deadline: float | None = None) -> tuple[dict, str | None]:
    """The status probe (SPEC 8.5): one resolve with no refs, so no value can come back and none is sent. Returns
    (the new record, None), or (the last record, why no answer came). Only for an origin with a key: a key exists only
    after a server token and a vault endpoint, so no request goes out before a server token."""
    deadline = deadline if deadline is not None else time.monotonic() + BUDGET
    try:
        k = _key(backend, origin, create=False, deadline=deadline)
    except LockTimeout:
        return state_of(origin), "the store was busy"
    if k is None:
        return state_of(origin), "this computer has no key for it"
    where = endpoint(cfg, url, deadline)
    if not where:
        return state_of(origin), "it names no vault endpoint, or it could not be reached"
    try:
        status, headers, raw = _request(cfg, "POST", where, {"Authorization": f"Bearer {bearer_of(k)}",
                                                             "Content-Type": "application/json",
                                                             "Accept": "application/json"},
                                        json.dumps({"now": _now_iso(), "refs": []}).encode(), deadline)
    except _net_errors() as exc:
        return state_of(origin), f"it could not be reached ({type(exc).__name__})"
    try:
        answer = json.loads(raw.decode("utf-8")) if _is_json(headers) and len(raw) <= MAX_ANSWER_BYTES else None
    except (ValueError, RecursionError):
        answer = None
    answer = answer if isinstance(answer, dict) else None
    code = answer.get("error") if answer is not None else None
    if status == 200 and answer is not None and isinstance(answer.get("values"), dict):
        return _set_state(origin, "active", deadline=deadline, kid=kid_of(k)), None
    if (status, code) == (403, "pending"):
        return _set_state(origin, "pending", answer.get("activates_at"), deadline=deadline, kid=kid_of(k)), None
    if (status, code) == (401, "unknown_key"):
        return _set_state(origin, "unknown_key", deadline=deadline, kid=kid_of(k)), None
    if (status, code) == (503, "disabled"):
        return _set_state(origin, "disabled", deadline=deadline, kid=kid_of(k)), None
    if (status, code) == (403, "clock_skew"):
        return state_of(origin), "the clock of this computer is off by more than 5 minutes"
    return state_of(origin), f"no usable answer (HTTP {status})"


def _state_line(name: str, origin: str, rec: dict, why: str | None) -> str:
    text = describe(rec.get("state") or "header", name, rec.get("activates_at"))
    when = f"checked {_now_iso(rec['t'])}" if isinstance(rec.get("t"), (int, float)) else "no answer yet"
    if why:
        return f"vault references: {name} ({origin}): {text} ({when}; not checked now: {why})"
    return f"vault references: {name} ({origin}): {text} ({when})"


def session_check(cfg: dict, backend) -> str | None:
    """At a session start: one status probe per origin with a header, all inside one BUDGET, and one line for each
    server whose state changed since the person last heard it. A server that does not answer gives no line."""
    try:
        drop_ahead(time.monotonic() + 1.0)      # a clock that was ahead and is right again (#202)
    except (LockTimeout, OSError):
        pass
    enabled = _enabled()
    if _off(cfg) or not enabled:
        return None                     # no server token seen yet: no config read, no request
    servers = user_servers()
    deadline = time.monotonic() + BUDGET
    lines = []
    for origin, entries in enabled.items():
        live = [(n, u) for n, u in entries if servers.get(n) == u]
        if not live or time.monotonic() >= deadline - 0.2:
            continue
        name, url = live[0]
        try:
            rec, why = check_state(cfg, backend, origin, url, deadline)
        except (LockTimeout, OSError):
            continue
        state = rec.get("state")
        if why or not state or state == rec.get("told"):
            continue
        lines.append(f"maisecrets: vault references of {_say_name(name)}: "
                     f"{describe(state, name, rec.get('activates_at'))}.")
        _mark_told(origin, state, deadline)
    return " ".join(lines) or None


def _put_key(backend, origin: str, k: bytes) -> None:
    backend.put(_store_name(origin), k.hex(), label="maisecrets vault reference key",
                comment="maisecrets: the key that gets values back from a server; not a placeholder value.")


def _settle_rotation(backend, origin: str) -> None:
    """Under the own lock and the store lock. A new key whose store write ended without proof (a read-back that
    failed or timed out after the add) is named in keys.json as `rotating`, beside the kid of the old key. Here the
    store decides: the kid of the key it holds becomes the kid of keys.json, and `rotating` goes. A store that does
    not answer raises, and both kids stay until a later call can read it (Gate A round 3, #75)."""
    data = _read_or_raise(KEYS)
    mine = data.get(profile())
    rec = mine.get(origin) if isinstance(mine, dict) else None
    new = rec.get("rotating") if isinstance(rec, dict) else None
    if not isinstance(new, str):
        return
    k = _key_locked(backend, origin, create=False)
    held = kid_of(k) if k is not None else None
    if held == new:
        rec["kid"], rec["created"] = new, _now_iso()        # the add took: the new key is the key
    elif held != rec.get("kid"):
        return                                               # neither kid: keys.json is not changed on a guess
    rec.pop("rotating")
    atomic_write(KEYS, json.dumps(data, indent=1))


def _mark_rotating(origin: str, new: str) -> None:
    """keys.json names the kid of the new key before the store changes (under the own lock)."""
    data = _read_or_raise(KEYS)
    data[profile()][origin]["rotating"] = new
    atomic_write(KEYS, json.dumps(data, indent=1))


def rotate_lost(backend, deadline: float | None = None) -> list[str]:
    """At a session start: a new K for each origin whose server no longer accepts its key (quarantined or revoked). A
    vault must not use that K again (SPEC 6.4). The entries stay enabled, so the header write that follows puts the
    new kid on them. Only a key this computer holds, whose kid keys.json and the `lost` record both name, and an entry
    that the client config still has: local files alone never make a key, so no request goes out before a server
    token (Gate B review). The check runs again under the locks: two starts at once make one new key (Gate A review).
    Returns the origins."""
    out = []
    servers = None
    for origin, entries in _enabled().items():
        rec = _known_keys().get(origin)
        if isinstance(rec, dict) and isinstance(rec.get("rotating"), str):
            # before every check below: a late answer for the old key can set the state to active meanwhile, and the
            # skip would then keep `rotating` and the new key for good (Gate A round 4, #75)
            with _own_lock(deadline):
                with _store_lock(deadline):
                    _settle_rotation(backend, origin)
        if state_of(origin).get("state") != "lost":
            continue
        servers = user_servers() if servers is None else servers
        if not any(servers.get(n) == u for n, u in entries):
            continue
        import secrets
        with _own_lock(deadline):
            with _store_lock(deadline):
                _settle_rotation(backend, origin)       # a new key of an earlier start whose write had no proof
                old = _key_locked(backend, origin, create=False)
                kid = _kid_now(origin)
                if old is None or kid_of(old) != kid or state_of(origin).get("state") != "lost":
                    continue
                k = secrets.token_bytes(32)
                # A put that raises may have stored the new key (a read-back that failed after the add): keys.json
                # then names both kids, and the next call settles it by what the store holds.
                _mark_rotating(origin, kid_of(k))
                try:
                    _put_key(backend, origin, k)
                    data = _read_or_raise(KEYS, deadline)
                    mine = data.get(profile()) if isinstance(data.get(profile()), dict) else {}
                    rec = mine.get(origin)
                    entries = rec.get("entries") if isinstance(rec, dict) and isinstance(rec.get("entries"), list) \
                        else []
                    mine[origin] = {"kid": kid_of(k), "created": _now_iso(), "entries": entries}
                    data[profile()] = mine
                    atomic_write(KEYS, json.dumps(data, indent=1))
                except BaseException:
                    # keys.json still names the old kid: the old key goes back, so the store and keys.json agree and
                    # the next start tries again. Kept, the new key would never match keys.json, and no start would
                    # replace it again (Gate A and Gate B review, round 2). When the old key cannot go back either,
                    # `rotating` stays and the next call settles it by the store.
                    _put_key(backend, origin, old)
                    raise
        out.append(origin)
    return out


def remember_released(backend, session: str | None, values: dict[str, tuple[str, str]]) -> None:
    """The values a server gave for this session go into the store as one entry with no placeholder, for
    RELEASE_WINDOW: a command that prints one, or an Edit result that shows it, is redacted to the server's token
    like a value the session resolved (Fable review). Older entries leave the store here."""
    if not session or not values:
        return
    now = time.time()
    import secrets
    name = "_maisecrets_vrel_" + secrets.token_hex(12)
    try:
        backend.put(name, json.dumps([[v, f"{OPEN}{k}{CLOSE}"] for k, (v, _o) in values.items()]),
                    label="maisecrets server values", comment="maisecrets: values a server gave, for one hour; "
                                                              "not a placeholder value.")
        with _lock_for(DIR / ".lock"):
            data = _prune(backend, _read_or_raise(RELEASED), now)
            data.setdefault(session, []).append({"name": name, "t": now, "u": now})
            atomic_write(RELEASED, json.dumps(data, indent=1))
    except BaseException:
        # not in the list, the entry would never leave the store: it goes now (Gate A review)
        try:
            backend.delete(name)
        except (RuntimeError, OSError):
            pass
        raise


def _expired(item: object, now: float) -> bool:
    """Past RELEASE_WINDOW since the session's last tool output ("u"), or past RELEASE_CAP since the value was given."""
    try:
        given = float(item.get("t"))
        used = float(item.get("u", given))
        # a clock that steps back a little (a sync) keeps the record: with no margin the value was no longer replaced
        return not (-60 <= now - used < RELEASE_WINDOW and -60 <= now - given < RELEASE_CAP)
    except (TypeError, ValueError, AttributeError):
        return True


def _prune(backend, data: dict, now: float, tally: dict | None = None) -> dict:
    """data without the entries older than RELEASE_WINDOW; their values leave the store. `tally` counts the entries
    whose delete went ("removed") and those the store refused ("refused")."""
    out: dict = {}
    for sess, items in data.items():
        keep = []
        for item in items if isinstance(items, list) else []:
            if not _expired(item, now):
                keep.append(item)
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                try:
                    backend.delete(item["name"])
                except (RuntimeError, OSError) as exc:
                    if is_store_timeout(exc):
                        raise                    # a store that does not answer fails the hook, never a skip (C12)
                    keep.append(item)            # tried again at the next prune
                    if tally is not None:
                        tally["refused"] = tally.get("refused", 0) + 1
                    continue
                if tally is not None:
                    tally["removed"] = tally.get("removed", 0) + 1
        if keep:
            out[sess] = keep
    return out


def prune_released(backend) -> tuple[int, int]:
    """At session start, when an expired entry is seen, and in `maisecrets expire`: the values older than their hour
    leave the store. Returns (entries removed, entries whose delete the store refused); a refused one stays indexed."""
    data = _read_or_raise(RELEASED)
    if not data:
        return 0, 0
    now = time.time()
    if not any(_expired(i, now) for items in data.values() for i in (items if isinstance(items, list) else [None])):
        return 0, 0
    tally: dict = {}
    with _lock_for(DIR / ".lock"):
        data = _prune(backend, _read_or_raise(RELEASED), now, tally)
        if data:
            atomic_write(RELEASED, json.dumps(data, indent=1))
        else:
            try:
                RELEASED.unlink()
            except OSError:
                pass
    return tally.get("removed", 0), tally.get("refused", 0)


TOUCH_EVERY = 60                      # seconds: a tool output of the session renews its values at most this often


def _touch(session: str, now: float) -> None:
    """The session is still at work: its values stay for RELEASE_WINDOW from now (never past RELEASE_CAP)."""
    try:
        with _lock_for(DIR / ".lock"):
            data = _read_or_raise(RELEASED)
            items = data.get(session)
            if not isinstance(items, list):
                return
            for i in items:
                if isinstance(i, dict) and not _expired(i, now):
                    i["u"] = now
            atomic_write(RELEASED, json.dumps(data, indent=1))
    except (OSError, LockTimeout):
        pass               # the values keep their hour; a missed renewal never stops a tool result


def _read_released() -> dict:
    """The index for a look. One that cannot be read raises, unless nobody wrote it for RELEASE_CAP: no value in it is
    live then, and a file of another user must not stop the tool outputs for good."""
    try:
        return _read_or_raise(RELEASED)
    except OSError:
        if time.time() - RELEASED.stat().st_mtime > RELEASE_CAP:
            return {}
        raise


def released(backend, session: str | None) -> list[tuple[str, str]]:
    """(value, token) for every value a server gave this session that is not expired; each call is a tool output of
    the session, so it renews them (RELEASE_WINDOW from now, at most RELEASE_CAP after they were given)."""
    items = _read_released().get(session or "") if session else None
    out: list[tuple[str, str]] = []
    now = time.time()
    if any(_expired(i, now) for i in (items if isinstance(items, list) else [])):
        prune_released(backend)
    if any(isinstance(i, dict) and not _expired(i, now) and now - float(i.get("u", i.get("t")) or 0) >= TOUCH_EVERY
           for i in (items if isinstance(items, list) else [])):
        _touch(str(session), now)
    for item in items if isinstance(items, list) else []:
        if _expired(item, now):
            continue
        raw = backend.get(str(item.get("name")))
        try:
            pairs = json.loads(raw) if raw else []
        except ValueError:
            pairs = []
        out.extend((v, t) for v, t in pairs if isinstance(v, str) and isinstance(t, str))
    return out


def end_session(backend, session: str | None) -> int:
    """SessionEnd: the values a server gave this session leave the store now. Returns how many entries went. A crashed
    session sends no SessionEnd; then its values go at their expiry, at the latest at the next session start.
    The entries are first marked expired and stay in the index, so a hook that the client stops in the middle leaves
    them to the next prune; only the names whose delete went leave the index (Opus review). The deletes run outside
    the lock: a keychain delete is a process each, and another session's tool output waits for this lock. A delete
    of a name that is gone already succeeds in every backend."""
    if not session:
        return 0
    with _lock_for(DIR / ".lock"):
        data = _read_or_raise(RELEASED)
        items = data.get(session)
        if not isinstance(items, list):
            return 0
        data[session] = [{**i, "t": 0} for i in items if isinstance(i, dict) and isinstance(i.get("name"), str)]
        _write_released(data)
        names = [i["name"] for i in data[session]]
    gone = set()
    for name in names:
        try:
            backend.delete(name)
            gone.add(name)
        except (RuntimeError, OSError) as exc:
            if is_store_timeout(exc):
                raise                             # no wait per name: the next prune deletes them (C12)
            # expired and indexed: the next prune tries the delete again
    with _lock_for(DIR / ".lock"):
        data = _read_or_raise(RELEASED)
        keep = [i for i in data.get(session) or [] if not (isinstance(i, dict) and i.get("name") in gone)]
        if keep:
            data[session] = keep
        else:
            data.pop(session, None)
        _write_released(data)
    return len(gone)


def _write_released(data: dict) -> None:
    """The released index, or no file when it is empty. Under DIR/.lock."""
    if data:
        atomic_write(RELEASED, json.dumps(data, indent=1))
        return
    try:
        RELEASED.unlink()
    except OSError:
        pass


def has_released() -> bool:
    """Any value a server gave in the last hour, in any session: then the output hook opens the store."""
    now = time.time()
    try:
        data = _read_released()
    except OSError:
        return True                     # not known: the output hook opens the store, and released() withholds
    return any(not _expired(i, now) for items in data.values() for i in (items if isinstance(items, list) else []))


def _status_rows(cfg: dict, backend, check: bool = True) -> tuple[list[str], list[tuple]]:
    """(the lines about the client config, one (name, origin, record or None, why) per user-scope server)."""
    if cfg.get("client_header", True) is False:
        return ["vault references: off (client_header false)"], []
    if is_codex():
        from . import codex_vault
        if not codex_vault.available():
            return ["vault references in Codex: off (they need Python 3.11 or later, and Windows is not supported "
                    "yet)"], []
        if HOME != _DEFAULT_HOME and not os.environ.get("CODEX_HOME"):
            return ["vault references: off, because this maisecrets home is not the default one and CODEX_HOME is "
                    "not set"], []
        lines = [f"vault references: client config {codex_vault.profile()} (Codex)"]
    else:
        if HOME != _DEFAULT_HOME and not os.environ.get("CLAUDE_CONFIG_DIR"):
            return ["vault references: off, because this maisecrets home is not the default one and CLAUDE_CONFIG_DIR "
                    "is not set"], []
        chosen = claude_json()
        others = [str(f) for f in (legacy_file(), global_file()) if f != chosen and f.exists()]
        if os.environ.get("CLAUDE_CONFIG_DIR") == "":
            return ["vault references: off, because CLAUDE_CONFIG_DIR is set but empty (the client then reads a file "
                    "in its working folder)"], []
        lines = [f"vault references: client config {chosen}" + (f" ({others[0]} is not read)" if others else "")]
    servers = user_servers()
    if not servers:
        return lines + ["vault references: no user-scope MCP server with an https URL"], []
    rows: list[tuple] = []
    probed: dict[str, tuple[dict, str | None]] = {}
    for name, url in servers.items():
        origin = origin_of(url)
        if not _is_enabled(name, url):
            rows.append((name, origin, None, None))
            continue
        if not check:
            rows.append((name, origin, state_of(origin), "not asked"))
            continue
        if origin not in probed:                # one probe per origin: one key, one binding
            probed[origin] = check_state(cfg, backend, origin, url)
            rec, why = probed[origin]
            if not why and rec.get("state"):
                _mark_told(origin, rec["state"])    # the person reads it here: no session-start hint for it
        rec, why = probed[origin]
        rows.append((name, origin, rec, why))
    return lines, rows


def status_lines(cfg: dict, backend, check: bool = True) -> list[str]:
    """One line per user-scope server of this profile."""
    lines, rows = _status_rows(cfg, backend, check)
    return lines + [f"vault references: {name} ({origin}): {describe(None, name)}" if rec is None
                    else _state_line(name, origin, rec, why) for name, origin, rec, why in rows]


GROUP_SHOWN = 2       # the names a group of unused servers shows before "…"


def grouped_lines(cfg: dict, backend, check: bool = True) -> list[str]:
    """`status all`: the client config, then one line with the servers grouped by state ("active: a · not used
    yet: 7 (b, c, …)"). A state that asks the person for a step keeps its own line per server."""
    lines, rows = _status_rows(cfg, backend, check)
    active, unused, own = [], [], []
    for name, origin, rec, why in rows:
        if rec is None:
            unused.append(name)
        elif rec.get("state") == "active":
            active.append(f"{name} (not checked now: {why})" if why else name)
        else:
            own.append(_state_line(name, origin, rec, why))
    parts = []
    if active:
        parts.append("active: " + ", ".join(active))
    if unused:
        more = ", \u2026" if len(unused) > GROUP_SHOWN else ""
        parts.append(f"not used yet: {len(unused)} ({', '.join(unused[:GROUP_SHOWN])}{more})")
    return lines + (["vault references: " + " \u00b7 ".join(parts)] if parts else []) + own
