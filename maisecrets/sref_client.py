"""Sensitive References: the resolver client of maisecrets (ai-gateway docs/security/sensitive-references-1576/
16-resolver-client-contract.md, profiles oauth-resolver-1, local-file-1, process-1 and display-1).

A gateway that writes canonical references (`⟦sref:<kind>:<id>⟧`, optionally with a display part) into tool results
resolves them for a client of its own: maisecrets logs in once (OAuth 2.1, PKCE S256, a loopback redirect, the
person consents in the browser), keeps the token in the store, and asks for the values when the model writes a
reference into a file or a command. The model sees only the reference.

- Discovery: `GET /.well-known/oauth-protected-resource[<path>]` names `sensitive_references.resolve_endpoint`,
  its scope and its sink profiles; the authorization server's metadata names the authorize, token and register
  endpoints.
- Resolve: `POST <resolve_endpoint>` with `Authorization: Bearer srefr_…`, the references, the sink type
  (`local_file` with the file's path, or `process` with the command's name) and gets all values or one error with
  counts. A refused batch is shown as counts; the client never retries one reference at a time.
- The token: `srefr_…` for one hour, a refresh token for 30 days that rotates on each use. Both live in the store,
  under one entry per gateway origin; never in a file of the plugin, never in a log.

An error message holds fixed text, the HTTP status, validated counts and the gateway's host name, which the person
configured in the MCP URL; never a string the gateway or the browser sent, as one could carry a value or an id.

Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import platform
import re
import secrets
import time
from urllib.parse import urlencode, urlsplit

from .mcp_servers import origin_of
from .server_net import Refused, _is_json, _net_errors, _request, sent_before

OPEN, CLOSE = "⟦", "⟧"
# the canonical form, with the optional display part a gateway may add (it is for the model; the resolver reads the id).
# The gateway's contract (pii_display.SREF_TOKEN_RE): a display of 1 to 256 characters, colons allowed (an IPv6
# address), no bracket and no line break
SREF_RE = re.compile(rf"{OPEN}sref:(?P<kind>[A-Za-z0-9_-]{{1,32}}):(?P<id>[A-Za-z0-9_-]{{20,128}})"
                     rf"(?::(?P<display>[^{OPEN}{CLOSE}\r\n\u2028\u2029]{{1,256}}))?{CLOSE}")
SCOPE = "sensitive-references.resolve"
SINKS = {"local_file": "local-file-1", "process": "process-1", "display": "display-1"}
# the sink type of each profile name a server may list; "mcpgate-process-1" is the name before Concept 0.7
_PROFILE_TYPES = {"local-file-1": "local_file", "process-1": "process", "mcpgate-process-1": "process",
                  "display-1": "display"}
MAX_REFS = 100
# the id of the audit event the gateway wrote for a release (RESOLVER-PROFILE 12.4, SC-28): opaque, only this charset
AUDIT_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
MAX_REQUEST_BYTES = 64 * 1024
BUDGET = 8.0
# a command the person typed (sref login, sref status): no hook watchdog waits, and a slow mobile network needed more
# than 8 s for the two documents (field report, 2026-11-19). Each try gets this budget; one more try after a timeout
# or no connection
TYPED_BUDGET = 30.0
TYPED_TRIES = 2
# the last good discovery of an MCP URL stands in for a timeout or no connection this long
LAST_GOOD_KEEP = 7 * 86400
_STORE_PREFIX = "_maisecrets_sref_"
# #134: the device authorization grant (RFC 8628)
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def find(text: str) -> list:
    """(reference, canonical, start, end) for each reference in the text; canonical drops the display part."""
    return [(m.group(0), f"{OPEN}sref:{m.group('kind')}:{m.group('id')}{CLOSE}", m.start(), m.end())
            for m in SREF_RE.finditer(text)]


# why the last discover() of this process found no resolver: "timeout", "network" (no connection), "http" (an
# answer other than 200 JSON), "json" (a body that is no JSON object), "absent" (a document that was read and names
# none), "issuer" (login metadata that names another issuer or none), or "" when it found one;
# "status": the HTTP status of the last answer read (None before one came), "named": the
# gateway's document named a resolver, so a later failure is a failed discovery and no server without references
DISCOVERY: dict = {"why": "", "status": None, "named": False}


def _prefetch(cfg: dict, url: str, deadline: float, patient: bool):
    """GET `url` in a thread now, so that its round trip overlaps the request before it (#134: in the Cowork VM each
    HTTPS request takes about 1.3 s, most of it the TLS handshake through the VM's proxy). The returned function
    waits until `deadline` at most and gives what _get_json gives, with its cause copied into DISCOVERY."""
    import threading
    rec: dict = {"why": "", "status": None}
    box: list = []

    def run() -> None:
        try:
            box.append((_get_json(cfg, url, deadline, patient, rec), None))
        except BaseException as exc:  # noqa: BLE001 - raised again in the caller's thread, as without the thread
            box.append((None, exc))
    t = threading.Thread(target=run, name="maisecrets-discovery", daemon=True)
    t.start()

    def result() -> dict | None:
        t.join(max(0.0, deadline - time.monotonic()) + 0.2)
        if not box:
            DISCOVERY.update(why="timeout", error="TimeoutError")
            return None
        if box[0][1] is not None:
            raise box[0][1]
        for k in ("why", "cert", "cert_issuer", "error"):
            if k in rec:
                DISCOVERY[k] = rec[k]
        if rec.get("status") is not None:     # no answer: the status of the first document stays, as in a row
            DISCOVERY["status"] = rec["status"]
        return box[0][0]
    return result


def _get_json(cfg: dict, url: str, deadline: float, patient: bool = False, rec: dict | None = None) -> dict | None:
    """GET a JSON object; a failure names its cause in `rec` (DISCOVERY when None)."""
    rec = DISCOVERY if rec is None else rec
    try:
        status, headers, body = _request(cfg, "GET", url, {"Accept": "application/json"}, None, deadline,
                                         **({"patient": True} if patient else {}))
    except _net_errors() as exc:
        import socket
        # socket.timeout is no TimeoutError before Python 3.10
        rec["why"] = "timeout" if isinstance(exc, (TimeoutError, socket.timeout)) else "network"
        # a certificate the handshake refused: no outage that passes by itself (#133). The error's class name only
        # (fixed text of Python), so "no connection" says which failure it was
        rec["cert"] = isinstance(exc, _cert_error())
        # #183: only an issuer this computer does not know is fixed by a CA; an expired certificate or one for another
        # name is not
        rec["cert_issuer"] = rec["cert"] and getattr(exc, "verify_code", None) in UNKNOWN_ISSUER_CODES
        rec["error"] = type(exc).__name__
        return None
    rec["status"] = status
    if status != 200 or not _is_json(headers):
        rec["why"] = "http"
        return None
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError, UnicodeError):
        rec["why"] = "json"
        return None
    if not isinstance(data, dict):
        rec["why"] = "json"
        return None
    return data


_SCOPE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def login_scope(resolve_scope: str, process_scope: object, windows: bool | None = None,
                display_scope: object = None) -> str:
    """The scopes a login asks for: the resolve scope, and the gateway's process scope on top where maisecrets masks
    command output (macOS and Linux: Bash on Windows gets no server value, C31). Without it the gateway refuses the
    process sink (mcpgate 2.0.3815: 403 insufficient_scope), and a file still gets its value."""
    windows = platform.system() == "Windows" if windows is None else windows   # the same test as the Bash refusal
    scopes = [resolve_scope]
    if isinstance(process_scope, str) and _SCOPE_RE.fullmatch(process_scope) and process_scope != resolve_scope \
            and not windows:
        scopes.append(process_scope)
    # the screen of Claude Code with mods (show_values, #30): a click shows one reference's value, never to the AI
    if isinstance(display_scope, str) and _SCOPE_RE.fullmatch(display_scope) and display_scope not in scopes:
        scopes.append(display_scope)
    return " ".join(scopes)


def discover(cfg: dict, mcp_url: str, deadline: float | None = None, patient: bool = False,
             parallel: bool = False) -> dict | None:
    """The resolver of the gateway behind an MCP URL: {"origin", "resolve", "scope", "sinks", "authorize", "token",
    "register"}, or None when the gateway names none. Every endpoint must be https on the same origin. `patient`:
    only the deadline bounds each request (server_net._request). `parallel`: both documents are asked for at once
    (one round trip; the second request goes out also when the first names no resolver)."""
    deadline = deadline if deadline is not None else time.monotonic() + BUDGET
    DISCOVERY.update(why="", status=None, named=False, cert=False, cert_issuer=False, error="")
    origin = origin_of(mcp_url)
    if not origin:
        DISCOVERY["why"] = "absent"
        return None
    path = urlsplit(mcp_url).path
    path = "" if path == "/" else path
    auth_url = f"{origin}/.well-known/oauth-authorization-server"
    pending = _prefetch(cfg, auth_url, deadline, patient) if parallel else None
    meta = _get_json(cfg, f"{origin}/.well-known/oauth-protected-resource{path}", deadline, patient)
    if meta is None:
        return None                                   # DISCOVERY names why
    block = meta.get("sensitive_references")
    if not isinstance(block, dict) or origin_of(block.get("resolve_endpoint")) != origin:
        DISCOVERY["why"] = "absent"
        return None
    DISCOVERY["named"] = True
    auth = pending() if pending else _get_json(cfg, auth_url, deadline, patient)
    if auth is None:
        return None
    ends = {k: auth.get(f"{k}_endpoint") for k in ("authorization", "token", "registration")}
    if any(origin_of(v) != origin for v in ends.values()):
        DISCOVERY["why"] = "absent"
        return None
    # RFC 8414 section 3.3 and the resolver profile 9.1 (#216): metadata of another issuer is not used
    issuer, methods = auth.get("issuer"), auth.get("code_challenge_methods_supported")
    if not _issuer_of(issuer, origin):
        DISCOVERY["why"] = "issuer"
        return None
    # #134: the device login (RFC 8628) for a client without a browser or a loopback, such as the Cowork VM: only an
    # endpoint on this origin, and only when the metadata lists its grant type
    grants = auth.get("grant_types_supported")
    device = auth.get("device_authorization_endpoint")
    device = device if (origin_of(device) == origin and isinstance(grants, list) and DEVICE_GRANT in grants) else None
    sinks = block.get("sink_profiles")
    sinks = [x for x in sinks if isinstance(x, str)] if isinstance(sinks, list) else []
    # the sink type of each listed profile: from the sinks map (Concept 0.7), else from the names this client knows
    table = block.get("sinks") if isinstance(block.get("sinks"), dict) else {}
    types = sorted({(table[x].get("sink_type") if isinstance(table.get(x), dict) else None) or _PROFILE_TYPES.get(x)
                    for x in sinks} - {None})
    # the scope a sink needs on top of the resolve scope: sinks.<profile>.scopes (Concept 0.7), else the named fields
    resolve_scope = block.get("resolve_scope") or SCOPE
    extra: dict = {}
    for x in sinks:
        entry = table.get(x)
        if isinstance(entry, dict) and isinstance(entry.get("scopes"), list):
            more = [c for c in entry["scopes"] if isinstance(c, str) and c != resolve_scope]
            if len(more) == 1:
                extra.setdefault(entry.get("sink_type"), more[0])
    process_scope = block.get("process_scope") if isinstance(block.get("process_scope"), str) else extra.get("process")
    display_scope = block.get("display_scope") if isinstance(block.get("display_scope"), str) else extra.get("display")
    # the gateway's name detection (ai-gateway #1819): its endpoint on the same origin, its own scope. One login asks
    # for every scope the gateway offers, so setting the gateway as the name source needs no second consent. Text
    # goes to that endpoint only while /maisecrets ner gateway names this origin (remote_layer.from_config, #33)
    ner = None
    ner_scope = block.get("ner_scope")
    if origin_of(block.get("ner_endpoint")) == origin and isinstance(ner_scope, str) and _SCOPE_RE.fullmatch(ner_scope):
        size = block.get("ner_max_chars")
        ner = {"endpoint": block["ner_endpoint"], "scope": ner_scope,
               "max_chars": size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 20000}
        # its load and the person's quota, read with the same token (counts no quota)
        if origin_of(block.get("ner_status_endpoint")) == origin:
            ner["status"] = block["ner_status_endpoint"]
        # #105, ai-gateway #2141: the gateway admits a long text in pieces, and its own wait per request
        from .ner_gateway import deadline_ms_of, parallel_of, takes_pieces
        ner["pieces"] = takes_pieces(block.get("ner_pieces"))
        ner["deadline_ms"] = deadline_ms_of(block.get("ner_deadline_ms"))
        ner["parallel"] = parallel_of(block.get("ner_parallel"))
    scope = login_scope(resolve_scope, process_scope, display_scope=display_scope)
    if ner and ner["scope"] not in scope.split():
        scope += " " + ner["scope"]
    # #100: the deposit of a value for a claude.ai connector (D1): its own scope, asked for only where the gateway
    # names usable deposit fields
    from . import deposit
    dep = deposit.fields(block, origin)
    if dep and dep["deposit_scope"] not in scope.split():
        scope += " " + dep["deposit_scope"]
    reuse = block.get("refresh_reuse_interval")
    return {"origin": origin, "resolve": block["resolve_endpoint"], "ner": ner, "deposit": dep,
            "scope": scope,
            # ai-gateway #1933: the seconds in which a refresh token the gateway just replaced gets the same pair once
            # more; None when the gateway names no window
            "reuse": reuse if isinstance(reuse, int) and not isinstance(reuse, bool) and reuse > 0 else None,
            "process_scope": process_scope if isinstance(process_scope, str) else None,
            "display_scope": display_scope if isinstance(display_scope, str) else None,
            "sinks": sinks, "sink_types": types,
            # #91: the endpoint that answers a nonce with the proof of the token's user; None when the gateway names
            # none. A named one that is no https URL on this origin is None too, with `pairing_invalid`: then no
            # proposed claude.ai connector is bound at all (never the fallback to the typed login)
            "pairing": block["pairing_endpoint"] if origin_of(block.get("pairing_endpoint")) == origin else None,
            "pairing_invalid": "pairing_endpoint" in block and origin_of(block.get("pairing_endpoint")) != origin,
            "authorize": ends["authorization"], "token": ends["token"], "register": ends["registration"],
            "device": device,
            # the path of the MCP URL that named all this: a login belongs to one MCP server (_check_server, #218)
            "path": path,
            "token_check": block["token_check_endpoint"]
            if origin_of(block.get("token_check_endpoint")) == origin else None,
            # the issuer the login answer must name (RFC 9207), and whether the gateway announces that it always does
            "issuer": issuer, "iss_always": auth.get("authorization_response_iss_parameter_supported") is True,
            "s256": isinstance(methods, list) and "S256" in methods}


def _issuer_of(issuer: object, origin: str) -> bool:
    """Whether `issuer` is this origin as an issuer identifier: no path, query or fragment. Another spelling of the
    same origin (a slash at its end, which some server libraries write) is the same server; the answer of the browser
    must then repeat it character by character (_answer_ok)."""
    if not isinstance(issuer, str) or origin_of(issuer) != origin:
        return False
    parts = urlsplit(issuer)
    return parts.path in ("", "/") and not parts.query and not parts.fragment


def _answer_ok(params: dict, found: dict) -> bool:
    """Whether the browser's answer comes from the gateway this login was started for (RFC 9207, #216): a server that
    sent the browser on to another gateway would else get that gateway's code. `params` as parse_qs gives them: a name
    that stands twice is refused, since a redirect address may carry an `iss` of its own."""
    if any(len(v) != 1 for v in params.values()):
        return False
    iss = params.get("iss")
    return iss[0] == found.get("issuer") if iss else not found.get("iss_always")


def _same_origin(found: object, origin: str | None) -> bool:
    """A discovery record that discover() could have returned for this origin: every endpoint https on it."""
    if not origin or not isinstance(found, dict) or found.get("origin") != origin \
            or not isinstance(found.get("scope"), str) or not isinstance(found.get("sinks"), list):
        return False
    if not _issuer_of(found.get("issuer"), origin):
        return False                                  # also a record of a version before #216: it names no issuer
    ends = [found.get(k) for k in ("resolve", "authorize", "token", "register")]
    if found.get("pairing") is not None:
        ends.append(found["pairing"])
    ner = found.get("ner")
    if ner is not None:
        if not isinstance(ner, dict):
            return False
        ends += [ner.get("endpoint")] + ([ner["status"]] if "status" in ner else [])
    dep = found.get("deposit")
    if dep is not None:
        if not isinstance(dep, dict):
            return False
        ends.append(dep.get("deposit_endpoint"))
    if found.get("device") is not None:
        ends.append(found["device"])                  # #134
    return all(origin_of(e) == origin for e in ends)


def _seconds(budgets: list) -> str:
    """"30 s, twice", "30 s" or "30 s and 4 s": the budget of each try."""
    words = [f"{b:.0f} s" for b in budgets]
    if len(words) == 2 and words[0] == words[1]:
        return f"{words[0]}, twice"
    return " and ".join(words)


NO_TIME = "not checked: no time left"
# OpenSSL verify codes of an issuer this computer does not trust: unable to get the issuer (2), a self-signed leaf (18),
# a self-signed certificate in the chain (19), no local issuer (20), the leaf alone cannot be verified (21)
UNKNOWN_ISSUER_CODES = (2, 18, 19, 20, 21)


def discover_typed(cfg: dict, mcp_url: str, budget: float = TYPED_BUDGET, tries: int = TYPED_TRIES,
                   end: float | None = None, keep: float = LAST_GOOD_KEEP, parallel: bool = False) -> tuple:
    """discover() for a command the person typed: (found, note). Each try gets `budget` seconds (never past `end`,
    the end of the command's whole discovery), and a timeout or no connection gets one more try. When every try
    failed that way, the last good discovery of this MCP URL (ner_gateway's cache, younger than `keep`) stands in,
    checked again as discover() checks a fresh one; `note` then says so. A failure that is no timeout and no lost
    connection (no document, an HTTP error, a broken answer) never uses it. found None: `note` names the failure for
    a timeout or no connection, else it is "" and DISCOVERY names why. `end` is hard: with less than 1 s left
    before it, no request goes out, and the note is NO_TIME. A login with a record from the cache still runs the
    whole OAuth flow against its endpoints."""
    from . import ner_gateway
    budgets: list = []
    for _ in range(max(1, tries)):
        left = budget if end is None else min(budget, end - time.monotonic())
        if left < 1.0:
            if budgets:
                break                              # no time left for one more try
            DISCOVERY.update(why="", status=None, named=False, cert=False, cert_issuer=False, error="")
            return None, NO_TIME
        budgets.append(left)
        found = discover(cfg, mcp_url, time.monotonic() + left, True, **({"parallel": True} if parallel else {}))
        if found:
            ner_gateway._keep(found["origin"], found, mcp_url)
            if found.get("pairing"):
                note_pairing(found["origin"])
            return found, ""
        if DISCOVERY.get("why") not in ("timeout", "network"):
            return None, ""
    origin = origin_of(mcp_url)
    old = ner_gateway.last_good(origin, mcp_url, keep) if origin else None
    timeout = DISCOVERY.get("why") == "timeout"
    if old and _same_origin(old[0], origin):
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(old[1]))
        return old[0], (f"the gateway {'did not answer in time' if timeout else 'could not be reached'}; maisecrets "
                        f"used the discovery from {when}")
    if timeout:
        return None, f"the gateway did not answer within {_seconds(budgets)}"
    if DISCOVERY.get("cert") and not DISCOVERY.get("cert_issuer"):
        return None, ("this computer refused the gateway's certificate (it is not valid, for example expired or made "
                      "for another name)")
    if DISCOVERY.get("cert"):
        return None, ("this computer refused the gateway's certificate (a proxy that inspects TLS, or a missing "
                      "certificate authority)")
    error = DISCOVERY.get("error") or ""
    error = f" ({error})" if re.fullmatch(r"[A-Za-z]{1,64}", error) else ""
    return None, "no connection to the gateway" + error + (", twice" if len(budgets) == 2 else "")


# #91: the origins whose live discovery named a pairing endpoint once. A later binding there without a proof is
# refused, so a gateway that drops the endpoint (or an answer that hides it) does not bring back the typed-login rule.
# The origin and a time only, in maisecrets' home (no store entry)
def _pairing_path():
    from .vault import HOME
    return HOME / "sref-pairing.json"


def note_pairing(origin: str) -> None:
    """Record that the gateway at this origin gives a pairing proof. Never raises."""
    from .vault import HOME, LockTimeout, _lock_for, atomic_write
    if pairing_seen(origin):
        return
    try:
        with _lock_for(HOME / ".sref-pairing.lock"):
            try:
                data = json.loads(_pairing_path().read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            data = data if isinstance(data, dict) else {}
            data.setdefault(origin, time.time())
            atomic_write(_pairing_path(), json.dumps(data))
    except (OSError, LockTimeout):
        pass


def pairing_seen(origin: str) -> bool:
    """A live discovery of this origin named a pairing endpoint once."""
    try:
        data = json.loads(_pairing_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and origin in data


WRONG_ISSUER = "does not name this server as its issuer, so it is not used; tell the team that runs it"


def no_resolver(host: "str | None") -> str:
    """Why the last discover() gives no resolver at `host`, for a message."""
    if DISCOVERY.get("why") == "issuer":
        return f"{host} answered, but its login metadata {WRONG_ISSUER}"
    return f"{host} offers no resolver for references"


def discovery_failed() -> bool:
    """The last discover() found no resolver because of a failure, not because the server offers none: no answer, a
    server error, a redirect, a broken document, or any failure after the gateway named a resolver. A 4xx answer or a
    page that is no JSON is an MCP server without the document (most servers), so it offers none."""
    why = DISCOVERY.get("why")
    if not why or (why == "absent" and not DISCOVERY.get("named")):
        return False
    if DISCOVERY.get("named") or why in ("timeout", "network", "json", "issuer"):
        return True
    status = DISCOVERY.get("status")
    # a redirect is no answer of a server without references: the discovery does not follow it, so it failed
    return why == "http" and isinstance(status, int) and (status >= 500 or 300 <= status < 400)


# ---------------------------------------------------------------- the token in the store --
def _entry(origin: str) -> str:
    return _STORE_PREFIX + hashlib.sha256(origin.encode()).hexdigest()[:16]


def _load(backend, origin: str, deadline: float | None = None) -> dict:
    """The login record of `origin`. `deadline`: the read ends then, or the store raises its timeout (#76)."""
    from .vault import store_deadline
    try:
        with store_deadline(deadline):
            raw = backend.get(_entry(origin))
        data = json.loads(raw) if raw else {}
    except (ValueError, TypeError, AttributeError):
        data = {}
    return data if isinstance(data, dict) else {}


# Lock order, everywhere: the refresh lock (state_files.DIR/.sref-refresh.lock) first, then the store lock (HOME/.lock).
# The store lock guards every write of a login record: the jsonfile and encrypted-file stores rewrite the whole file,
# so a Vault write that read the file before a renewal stored its pair would put the spent token back.
STORE_WAIT = 30.0          # a Vault write holds it for moments; a rotated pair must never be dropped for it


def _store_lock(wait: float = STORE_WAIT):
    from .vault import HOME, _lock_for
    return _lock_for(HOME / ".lock").held(wait)


def _keep(backend, origin: str, data: dict, wait: float = STORE_WAIT) -> None:
    _GEN_MEMO.clear()
    with _store_lock(wait):
        backend.put(_entry(origin), json.dumps(data), label=f"maisecrets resolver login {origin}")


def _refresh_lock_held(wait: float):
    """The refresh lock for a login or a logout: they wait for a running refresh (at most `wait` seconds), so a
    refresh never restores a login that was just logged out, or overwrites a new one. When the wait ends, they go on
    without it: the refresh then finds another record than it read and drops its result (_refresh_locked)."""
    import contextlib
    from .vault import LockTimeout, _lock_for
    from .state_files import DIR

    @contextlib.contextmanager
    def held():
        lock = _lock_for(DIR / ".sref-refresh.lock")
        try:
            lock.enter(wait)
            entered = True
        except (LockTimeout, OSError):
            entered = False
        try:
            yield entered
        finally:
            if entered:
                lock.__exit__(None, None, None)
    return held()


def forget(backend, origin: str, wait: float | None = None, store_wait: float = STORE_WAIT) -> None:
    """Log out of one gateway: the tokens and the client id go, after a refresh that runs. `wait` and `store_wait`:
    the longest lock waits (a step in Cowork has a few seconds; the store lock raises LockTimeout after it)."""
    refused = None
    with _refresh_lock_held(LOCK_WAIT if wait is None else wait), _store_lock(store_wait):
        for entry in (_entry(origin), _DEVICE_PREFIX + hashlib.sha256(origin.encode()).hexdigest()[:16]):
            try:
                backend.delete(entry)       # the login, and a device login that waits for the consent (#134)
            except (KeyError, AttributeError):
                pass
            except RuntimeError as exc:     # a store that refused: the other entry goes all the same (#153)
                from .vault import is_store_timeout
                if is_store_timeout(exc):
                    raise                   # a store that does not answer is no refusal: no second wait
                refused = refused or exc
    from .mcp_servers import unbind_at
    unbind_at(origin)       # #234: cleanup only; without the login no binding of the origin counts
    _GEN_MEMO.clear()
    if refused is not None:
        raise refused


_GEN_MEMO: dict = {}      # (store home, origin) -> generation, for this process; a write of a login clears it


def _known_account(hint: object) -> bool:
    """An account hint that names one account: a masked one ("ope\u2026@example.com", "\u2022", "***") can name
    two accounts of one gateway, so it counts as unknown (#234)."""
    return isinstance(hint, str) and bool(hint) and not any(m in hint for m in ("\u2022", "\u2026", "***"))


def login_gen(backend, origin: str, assign: bool = False, deadline: float | None = None) -> str | None:
    """The generation of the login of `origin` (#234): a random id that a new login gets, and one of another account
    or of no account hint; a renewal and a login of the same named account keep it. A claude.ai connector's binding
    names the generation it was bound with and counts only while the login has it. None without a login. `assign`:
    a login from before the field gets one now, under the locks, so that a connector can bind to it. `deadline`
    (time.monotonic): the store read ends then and raises the store's timeout. The answer is kept for this process
    (_GEN_MEMO), and `assign` reads past it; a write or a delete of a login in this process clears it."""
    from .vault import HOME
    memo = (str(HOME), origin)
    if not assign and memo in _GEN_MEMO:
        return _GEN_MEMO[memo]
    rec = _load(backend, origin, deadline)
    gen = rec.get("gen") if rec.get("refresh") else None
    gen = gen if isinstance(gen, str) and gen else None
    if gen or not (assign and rec.get("refresh")):
        _GEN_MEMO[memo] = gen
        return gen
    with _refresh_lock_held(LOCK_WAIT) as entered, _store_lock():
        rec = _load(backend, origin)
        if not entered or not rec.get("refresh"):
            return None
        if not (isinstance(rec.get("gen"), str) and rec["gen"]):
            rec["gen"] = secrets.token_hex(16)
            _keep(backend, origin, rec)
        return rec["gen"]


def logged_in(backend, origin: str) -> bool:
    return bool(_load(backend, origin).get("refresh"))


# ---------------------------------------------------------------- login --
def pkce() -> tuple:
    """(verifier, S256 challenge)."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _unsent(exc: BaseException) -> bool:
    """The request surely never reached the gateway: no connection, no address, no route, a handshake that failed or
    timed out, a certificate refused in it, a deadline before the first byte of the request (server_net.sent_before).
    Anything else (a timeout or a connection that broke after the request started) may have reached it."""
    return isinstance(exc, (ConnectionRefusedError, _gaierror(), _cert_error())) or not sent_before(exc)


def register(cfg: dict, found: dict, redirect: str | None, deadline: float, patient: bool = False) -> str:
    """A client id from the gateway's registration endpoint (RFC 7591) for this loopback redirect, or for the device
    login when `redirect` is None (no redirect, the device grant). `patient` (a typed login): only the deadline bounds
    the request, and a request that surely never reached the gateway is sent once more inside the same deadline."""
    meta = ({"redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
             "response_types": ["code"]} if redirect is not None else
            {"grant_types": [DEVICE_GRANT, "refresh_token"], "response_types": []})
    body = json.dumps({"client_name": "maisecrets resolver", **meta,
                       "token_endpoint_auth_method": "none", "scope": found["scope"]}).encode()
    for attempt in (0, 1):
        try:
            status, headers, raw = _request(cfg, "POST", found["register"],
                                            {"Content-Type": "application/json", "Accept": "application/json"},
                                            body, deadline, **({"patient": True} if patient else {}))
            break
        except _net_errors() as exc:
            if patient and attempt == 0 and _unsent(exc) and deadline - time.monotonic() > 0.5:
                continue
            raise Refused(f"the gateway could not be reached ({type(exc).__name__})") from None
    try:
        client_id = json.loads(raw.decode("utf-8")).get("client_id") if _is_json(headers) else None
    except (ValueError, RecursionError, AttributeError):
        client_id = None
    if status not in (200, 201) or not isinstance(client_id, str) or not client_id:
        err = Refused(f"the gateway did not register the resolver (HTTP {status})")
        err.scope_refused = _error_code(headers, raw) == "invalid_scope"
        raise err
    return client_id


def _error_code(headers, raw: bytes):
    """The `error` of a JSON error answer, or None."""
    try:
        data = json.loads(raw.decode("utf-8")) if _is_json(headers) else None
    except (ValueError, RecursionError, UnicodeDecodeError):
        return None
    return data.get("error") if isinstance(data, dict) else None


_OAUTH_PARAMS = frozenset({"response_type", "client_id", "redirect_uri", "scope", "code_challenge",
                           "code_challenge_method", "state", "resource"})


def authorize_url(found: dict, client_id: str, redirect: str, challenge: str, state: str) -> str:
    from urllib.parse import parse_qsl, urlunsplit
    parts = urlsplit(found["authorize"])
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in _OAUTH_PARAMS] + list({
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect, "scope": found["scope"],
        "code_challenge": challenge, "code_challenge_method": "S256", "state": state,
        "resource": found["origin"]}.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _gaierror():
    import socket
    return socket.gaierror


def _cert_error():
    import ssl
    return ssl.SSLCertVerificationError


def _token(cfg: dict, found: dict, form: dict, deadline: float, patient: bool = False, before_send=None) -> dict:
    try:
        status, headers, raw = _request(cfg, "POST", found["token"],
                                        {"Content-Type": "application/x-www-form-urlencoded",
                                         "Accept": "application/json"}, urlencode(form).encode(), deadline,
                                        **({"patient": True} if patient else {}),
                                        **({"before_send": before_send} if before_send else {}))
    except _net_errors() as exc:
        late = getattr(exc, "deadline", False) and not sent_before(exc)
        err = Refused("no time was left for the request in this call; the next call sends it" if late else
                      f"the gateway could not be reached ({type(exc).__name__})")
        err.unsent = _unsent(exc)
        # #133: the network, not the caller's deadline and not a refused certificate (that does not pass by itself)
        err.unreachable = not getattr(exc, "deadline", False) and not isinstance(exc, _cert_error())
        raise err from None
    try:
        data = json.loads(raw.decode("utf-8")) if _is_json(headers) else None
    except (ValueError, RecursionError):
        data = None
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("access_token"), str) \
            or not isinstance(data.get("refresh_token"), str):
        code = data.get("error") if isinstance(data, dict) else None
        if code == "invalid_grant" and status == 400:
            raise _Revoked(f"the gateway no longer accepts the login (HTTP {status}); send /maisecrets sref login "
                           "again (with the server's name when more than one offers references)")
        err = Refused(f"the gateway gave no token (HTTP {status}"
                      f"{', ' + code if code in _TOKEN_ERRORS else ''}); send /maisecrets sref login again")
        err.scope_refused = code == "invalid_scope"
        raise err
    return data


def finish_login(cfg: dict, backend, found: dict, client_id: str, redirect: str, code: str, verifier: str,
                 deadline: float | None = None, patient: bool = False) -> None:
    """The code from the loopback redirect, exchanged for the tokens, which go into the store. `patient` (a typed
    login): only the deadline bounds the request. The code is good for one use: the exchange is sent once more only
    when the first request surely never reached the gateway, never after a lost answer."""
    deadline = deadline if deadline is not None else time.monotonic() + BUDGET
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": client_id,
            "code_verifier": verifier}
    try:
        data = _token(cfg, found, form, deadline, patient)
    except Refused as exc:
        if not (patient and getattr(exc, "unsent", False) and deadline - time.monotonic() > 0.5):
            raise
        data = _token(cfg, found, form, deadline, patient)
    _store_login(backend, found, client_id, data)


def _store_login(backend, found: dict, client_id: str, data: dict, wait: float | None = None,
                 store_wait: float = STORE_WAIT, device_code: str | None = None) -> None:
    """The token pair of a login into the store. The pair and the end of the "login ended" mark in one section under
    the refresh lock: a renewal that ends a login marks it under the same lock, so a newer "ended" is never erased by
    an older login. `wait` and `store_wait`: the longest waits for the two locks (the device login in Cowork has a
    few seconds only). `device_code`: the code of a device login; the record names its digest (_spent_by_login)."""
    rec = {"client_id": client_id, "access": data["access_token"], "refresh": data["refresh_token"],
           "scope": _granted(data, found["scope"]), "account": _hint(data), "server": _server_of(found),
           "expires": time.time() + float(data.get("expires_in") or 3600)}
    if device_code is not None:
        rec["device"] = _code_digest(device_code)
    with _refresh_lock_held(LOCK_WAIT if wait is None else wait):
        old = _load(backend, found["origin"])
        # #234: the same named account keeps the generation, so its connector bindings stay; else they end
        same = old.get("refresh") and _known_account(old.get("account")) and old.get("account") == rec["account"]
        rec["gen"] = old["gen"] if same and isinstance(old.get("gen"), str) and old["gen"] else secrets.token_hex(16)
        _keep(backend, found["origin"], rec, store_wait)
        _clear_ended(found["origin"])
    from .mcp_servers import unbind_at
    unbind_at(found["origin"], rec["gen"])      # cleanup only: connectors() counts no binding of another generation


def _server_of(found: dict) -> list:
    """What a login belongs to: the path of the MCP URL it was made for, and a digest of every endpoint that gets one
    of its tokens."""
    ner, dep = found.get("ner") or {}, found.get("deposit") or {}
    ends = [found.get(k) for k in ("resolve", "token", "pairing", "token_check")]
    ends += [ner.get("endpoint"), ner.get("status"), dep.get("deposit_endpoint")]
    return [found.get("path"), hashlib.sha256(json.dumps(ends).encode()).hexdigest()[:16]]


def serves(backend, found: dict) -> bool:
    """Whether the stored login of the origin may serve this MCP server (_check_server), for /maisecrets sref status."""
    try:
        return _check_server(_load(backend, found["origin"]), found) is not None
    except Refused:
        return False


def _same_server(bound, found: dict) -> bool:
    """Whether a device record of the origin was made for this MCP server: its path, or the same endpoints. A record
    without the field (an older version) belongs to no server: its code is not asked for, its client not reused."""
    mine = _server_of(found)
    return isinstance(bound, list) and len(bound) == 2 and (
        (mine[0] is not None and bound[0] == mine[0]) or bound[1] == mine[1])


def _check_server(rec: dict, found: dict) -> bool:
    """A login serves the MCP server it was made for, and another MCP URL of the origin only when that one names the
    same endpoints: else a server of another tenant on one host could name its own and get the tokens (#218). Refused
    otherwise. True for the MCP URL of the login itself, also after its endpoints changed. A login of a version
    before this belongs to the first server that renews it."""
    bound, mine = rec.get("server"), _server_of(found)
    if not (isinstance(bound, list) and len(bound) == 2) or (mine[0] is not None and mine[0] == bound[0]):
        return True
    if mine[1] == bound[1]:
        return False
    raise _OtherServer(f"the login at {urlsplit(found['origin']).hostname} belongs to another MCP server of that host; "
                  "maisecrets keeps one login for each host, and /maisecrets sref login with the name of this server "
                  "replaces it")


def _hint(data: dict) -> str:
    """The account hint of a token (`account_hint`, Concept 0.7; a gateway may mask it), when the answer has one of
    a sane form; else "". Only shown: two accounts of one person resolve each other's references never (409 unknown)."""
    hint = data.get("account_hint")
    if not isinstance(hint, str) or not 1 <= len(hint) <= 256 or "@" not in hint and hint != "\u2026":
        return ""
    return "" if any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in hint) else hint


def account(backend, origin: str) -> str:
    """The account hint of the stored login (_hint), or "" (an older login, or a gateway without the hint)."""
    hint = _load(backend, origin).get("account")
    return hint if isinstance(hint, str) else ""


def _granted(data: dict, asked: str) -> str:
    """The scope a token response granted: its `scope`, or the one asked for when it names none (RFC 6749 5.1)."""
    got = data.get("scope")
    return got if isinstance(got, str) and got.strip() else asked


def allows(backend, found: dict) -> list:
    """What the login at this gateway allows, in words: files, commands, the screen. A login from before 0.9.0 kept
    no scope and allows files only, as its refresh tokens do (mcpgate 2.0.3815)."""
    scopes = str(_load(backend, found["origin"]).get("scope") or "").split()
    out = ["files"]
    if found.get("process_scope") and found["process_scope"] in scopes:
        out.append("commands")
    if found.get("display_scope") and found["display_scope"] in scopes:
        out.append("the screen")
    return out


def could_allow(found: dict) -> list:
    """What a new login at this gateway would allow on this computer."""
    scopes = found["scope"].split()
    return ["files"] + [w for w, k in (("commands", "process_scope"), ("the screen", "display_scope"))
                        if found.get(k) and found[k] in scopes]


class _Revoked(Refused):
    """The authorization server refused the refresh token for good (invalid_grant): the login is gone."""


class _OtherServer(Refused):
    """The login of the origin belongs to another MCP server there (_check_server): it is not used for this one."""


class Unreachable(Refused):
    """The refresh never reached the gateway (no network, no route, a failed handshake): the login stays, and the next
    call renews it. `since`: the wall time of the first such failure of this outage."""
    since: float | None = None


class StoreUnreadable(Refused):
    """The store of this computer cannot be read now (a locked keychain, a timeout): the login may well be there."""


def _load_or_refuse(backend, origin: str, deadline: float | None = None) -> dict:
    """_load, with a store that cannot be read as StoreUnreadable: never as "no login"."""
    from .vault import is_store_timeout
    try:
        return _load(backend, origin, deadline)
    except RuntimeError as exc:
        why = "did not answer in time" if is_store_timeout(exc) else "cannot be read now (a locked keychain?)"
        raise StoreUnreadable(f"the store of this computer {why} for the login; maisecrets tries again at the next "
                              "call") from None


# the codes of the contract that an answer may name; any other string from the gateway is never shown, as it could
# carry a value or a reference id (codex review, 2026-11-02)
_TOKEN_ERRORS = frozenset({"invalid_grant", "invalid_client", "invalid_request", "unsupported_grant_type",
                           "access_denied", "invalid_scope", "invalid_target"})
_REASONS = frozenset({"unknown", "revoked", "expired", "malformed", "not_issued"})
_FORBIDDEN = {"insufficient_scope": "the login lacks the resolve scope", "not_enabled": "the person is not allowed to "
              "resolve references", "ineligible_sink": "this sink is not allowed"}


def _digest(token: str | None) -> str | None:
    return hashlib.sha256(token.encode()).hexdigest() if token else None


def _fresh(rec: dict, stale: str | None, margin: float = 60.0) -> str | None:
    """The access token of the record while it holds `margin` seconds, and is not the one the gateway just refused.
    `stale` is the sha256 of that token (_digest): the renewing child gets the digest, never a token, on its stdin."""
    if rec.get("access") and _digest(rec["access"]) != stale and float(rec.get("expires") or 0) - time.time() > margin:
        return rec["access"]
    return None


# ---------------------------------------------------------------- the login that ended --
# A refresh token the gateway refused for good (invalid_grant) ends the login: the record goes, and the time it ended
# is kept here, so the warning of a name source can say "the gateway ended the login" instead of "not logged in".
# The origin and a time only, no token.
def _ended_path():
    from .vault import HOME
    return HOME / "sref-ended.json"


def _update_ended(origin: str, mark: bool, why: str = "revoked") -> None:
    """Mark or clear one origin, read and written under the lock of this file: two processes that change two
    origins at once keep both changes."""
    from .vault import HOME, LockTimeout, _lock_for, atomic_write
    try:
        with _lock_for(HOME / ".sref-ended.lock"):
            try:
                data = json.loads(_ended_path().read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            data = data if isinstance(data, dict) else {}
            if mark:
                data[origin] = {"at": time.time(), "why": why}
            elif data.pop(origin, None) is None:
                return
            atomic_write(_ended_path(), json.dumps(data))
    except (OSError, LockTimeout):
        pass


def _mark_ended(origin: str, why: str = "revoked") -> None:
    """why: "revoked" (the gateway refused the refresh token: invalid_grant) or "uncertain" (a renewal of this token
    did not finish, so it may be spent, and it is not sent again)."""
    _update_ended(origin, True, why)


def _clear_ended(origin: str) -> None:
    _update_ended(origin, False)


def ended_why(origin: str) -> str | None:
    """Why the login at this origin ended, while no login came since: "revoked" (the gateway refused the refresh
    token) or "uncertain" (a renewal did not finish); None when it did not end."""
    try:
        data = json.loads(_ended_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    entry = data.get(origin) if isinstance(data, dict) else None
    if entry is None:
        return None
    why = entry.get("why") if isinstance(entry, dict) else None      # a bare time: a mark of an older version
    return why if why in ("revoked", "uncertain") else "revoked"


def ended(origin: str) -> bool:
    """True when the login at this origin ended (ended_why) and no login came since."""
    return ended_why(origin) is not None


# ---------------------------------------------------------------- the gateway out of reach --
# #133: a refresh that never reached the gateway keeps the login; the status says since when the gateway cannot be
# reached. The origin and two times only. A failure more than OUTAGE_GAP s after the last one starts a new outage
OUTAGE_GAP = 900.0


def _unreachable_path():
    from .vault import HOME
    return HOME / "sref-unreachable.json"


def _read_unreachable() -> dict:
    try:
        data = json.loads(_unreachable_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _change_unreachable(origin: str, mark: bool) -> float | None:
    """Mark a failure (returns the start of this outage) or clear the origin, read and written under the lock of the
    file: two hooks at once keep both changes. Never raises."""
    from .vault import HOME, LockTimeout, _lock_for, atomic_write
    now = time.time()
    try:
        with _lock_for(HOME / ".sref-unreachable.lock"):
            data = _read_unreachable()
            if not mark:
                if data.pop(origin, None) is not None:
                    atomic_write(_unreachable_path(), json.dumps(data))
                return None
            got = data.get(origin) if isinstance(data.get(origin), dict) else {}
            since, last = got.get("since"), got.get("last")
            if not (isinstance(since, (int, float)) and isinstance(last, (int, float))
                    and 0 <= now - last <= OUTAGE_GAP):
                since = now
            data[origin] = {"since": since, "last": now}
            atomic_write(_unreachable_path(), json.dumps(data))
            return float(since)
    except (OSError, LockTimeout):
        return now if mark else None


def note_unreachable(origin: str) -> float:
    """Record a failure to reach the gateway at this origin; returns the start of this outage. Never raises."""
    return _change_unreachable(origin, True) or time.time()


def clear_unreachable(origin: str) -> None:
    """The gateway answered: the outage of this origin ends. Never raises."""
    if origin in _read_unreachable():
        _change_unreachable(origin, False)


def unreachable_since(origin: str) -> float | None:
    """The wall time since which the gateway at this origin cannot be reached, or None."""
    got = _read_unreachable().get(origin)
    since = got.get("since") if isinstance(got, dict) else None
    return float(since) if isinstance(since, (int, float)) and not isinstance(since, bool) else None


# ---------------------------------------------------------------- the refresh --
RENEW_BUDGET = 30.0        # the renewing child: its wait for the lock, then the token request
LOCK_WAIT = RENEW_BUDGET + 5.0
# the exit codes of the renewing child
_OK, _NO_LOGIN, _REVOKED, _FAILED, _BUSY, _UNREACHABLE, _STORE = 0, 2, 3, 4, 5, 6, 7
_renewals: list = []       # the children of this process, kept so that a poll reaps each


def _refresh_locked(cfg: dict, backend, found: dict, stale: str | None, deadline: float, margin: float = 60.0) -> str:
    """The refresh itself, under the refresh lock with a wait up to `deadline`: the record is read again under the
    lock, so a process that waited takes the pair another one just got, and two never present the same refresh token
    (#1743 H2). A refused refresh token is forgotten and marked as ended. Raises Refused, _Revoked or LockTimeout."""
    from .vault import _lock_for
    from .state_files import DIR
    host = urlsplit(found["origin"]).hostname
    lock = _lock_for(DIR / ".sref-refresh.lock")
    lock.enter(max(0.0, deadline - time.monotonic()))     # longer than the lock's own 6 s: a slow refresh
    try:
        rec = _load_or_refuse(backend, found["origin"])
        if not rec.get("refresh"):
            raise Refused(f"maisecrets is not logged in at {host}; the person runs /maisecrets sref login")
        own = _check_server(rec, found)
        got = _fresh(rec, stale, margin)
        if got:
            return got
        # A rotating refresh token: when the answer of a refresh is lost after the gateway rotated (a kill, a crash,
        # a broken connection), the new token is gone and the old one is spent. Where the gateway names a reuse
        # window (ai-gateway #1933), the spent token is sent ONCE more inside it and gets the same pair (_retry_at).
        # Else, or after that one retry, an unfinished refresh of this very token is never sent again (the gateway
        # would end the login without a word): the login is forgotten and marked as ended, and the person is told at
        # once to log in again.
        old = _digest(rec["refresh"])
        form = {"grant_type": "refresh_token", "refresh_token": rec["refresh"], "client_id": rec.get("client_id", "")}
        pending = _inflight_entry(found["origin"])
        if pending is not None and pending.get("old") == old and pending.get("sent") is False:
            # #133: the renewal that wrote it stopped before the first byte of its request (a kill while the computer
            # went to sleep, a handshake that never ended): the token never left, so it is no lost answer
            pending = None
        if pending is not None and pending.get("old") == old:
            sent_at = pending.get("at")
            retry = _retry_at(found, sent_at, pending.get("retried"), deadline)
            if retry is None and _retry_at(found, sent_at, pending.get("retried"), float("inf")) is not None:
                # the window is still open, only this caller's deadline is too short: the record stays, and a
                # renewal with time for it (the detached child) makes the one retry
                raise Refused(f"the renewal of the login at {host} needs a retry that does not fit this call")
            if retry is None:
                forget(backend, found["origin"])
                _mark_ended(found["origin"], "uncertain")
                _set_inflight(found["origin"], None)
                raise _Revoked(f"the last renewal of the login at {host} did not finish, so its token may be spent; "
                               "send /maisecrets sref login again")
            data = _retry(cfg, backend, found, form, old, sent_at, retry)
        else:
            sent_at = time.time()
            # #133: "not sent yet" first; the record says "sent" right before the first byte of the request (under
            # the lock of server_net._request, so a deadline and the send never both happen). A renewal killed before
            # that point (the computer went to sleep, no network) leaves a record that does not end the login
            _set_inflight(found["origin"], old, sent_at, sent=False)
            try:
                data = _token(cfg, found, form, deadline,
                              before_send=lambda: _set_inflight(found["origin"], old, sent_at))
            except _Revoked:
                forget(backend, found["origin"])
                _mark_ended(found["origin"])
                _set_inflight(found["origin"], None)
                raise
            except Refused as exc:
                # only a request that surely never reached the gateway leaves the token unspent. Any answer may come
                # after the gateway rotated (a 5xx, a cut or malformed 200, a 4xx), so the record stays for it
                if getattr(exc, "unsent", False) or not sent_before(exc):
                    _set_inflight(found["origin"], None)
                    if getattr(exc, "unreachable", False):
                        err = Unreachable(f"the gateway {host} cannot be reached now; the login stays, and "
                                          "maisecrets renews it at the next call")
                        err.since = note_unreachable(found["origin"])
                        raise err from None
                    raise
                retry = _retry_at(found, sent_at, False, deadline, lost=time.monotonic())
                if retry is None:
                    raise
                data = _retry(cfg, backend, found, form, old, sent_at, retry)
        # a login or a logout that did not wait for this refresh (its wait ended) changed the record: this result
        # belongs to a login that is gone, and it never overwrites the newer state
        # under the store lock: the record read again, the new pair stored and the in-flight record cleared, with no
        # Vault write in between that could put the spent token back (lock order: refresh, then store)
        with _store_lock():
            if _digest(_load(backend, found["origin"]).get("refresh")) != old:
                _set_inflight(found["origin"], None)
                raise Refused(f"the login at {host} changed while it was renewed; the new state stays")
            # the new pair goes into the store before the lock is released: no other process can read the spent
            # token once the gateway rotated it (the gateway ends a login whose spent refresh token comes back
            # outside its reuse window, or after the new access token was used)
            _keep(backend, found["origin"], {**rec, "access": data["access_token"], "refresh": data["refresh_token"],
                                             "scope": _granted(data, str(rec.get("scope") or SCOPE)),
                                             "account": _hint(data) or rec.get("account", ""),
                                             "server": _server_of(found) if own else rec["server"],
                                             "expires": time.time() + float(data.get("expires_in") or 3600)})
            _set_inflight(found["origin"], None)        # only after the new pair is in the store
        clear_unreachable(found["origin"])
        from . import older_versions
        older_versions.mark_run("refresh")      # versions.json: this version renewed a login (no value, never raises)
        return data["access_token"]
    finally:
        lock.__exit__(None, None, None)


# #87: the retry goes out no sooner than RETRY_AFTER s after the lost request went out AND after its failure was seen.
# A reuse while the gateway still runs the first renewal (about 0.3 s) revokes the family; a read ends after
# SOCKET_TIMEOUT (4 s), so a retry comes 7 s after the send at the earliest when no answer came at all. A gateway
# that takes longer than that for one renewal still sees the retry as a second use.
RETRY_AFTER = 3.0
RETRY_MIN = 3.0        # the least time the retry needs, inside the reuse window and inside the caller's deadline


def _retry_at(found: dict, sent_at: object, retried: object, deadline: float, lost: float | None = None):
    """(start, end) in monotonic time for the one retry of a lost refresh answer, or None when there is none: the
    gateway names no reuse window (or one too short for it), this token was retried once already, or the retry
    cannot start after RETRY_AFTER and still end, with RETRY_MIN s, 1 s before the window ends and inside
    `deadline`. `sent_at`: the wall time the lost request went out. `lost`: the monotonic time its failure was seen."""
    window = found.get("reuse")
    import math
    if retried or not isinstance(window, int) or isinstance(window, bool) \
            or not isinstance(sent_at, (int, float)) or isinstance(sent_at, bool) or not math.isfinite(sent_at):
        return None
    now_wall, now = time.time(), time.monotonic()
    if now_wall < sent_at - 1.0:
        return None                     # the wall clock went back: the age of the record is unknown
    start = now + max(0.0, sent_at + RETRY_AFTER - now_wall, (lost + RETRY_AFTER - now) if lost is not None else 0.0)
    end = min(deadline, now + (sent_at + window - 1.0 - now_wall))
    return (start, end) if end - start >= RETRY_MIN else None


def _retry(cfg: dict, backend, found: dict, form: dict, old: str, sent_at: float, when: tuple) -> dict:
    """The one retry of a refresh whose answer was lost, with the same refresh token, inside the gateway's reuse
    window: the gateway gives the same pair once more. The record says it was retried, so a token is never sent a
    third time. invalid_grant ends the login as before; any other failure keeps the record, and the next refresh
    ends the login (\"did not finish\")."""
    _set_inflight(found["origin"], old, sent_at, retried=True)
    time.sleep(max(0.0, when[0] - time.monotonic()))
    # the monotonic clock stops while the computer sleeps: the window is checked again by the wall clock
    if time.time() + RETRY_MIN > sent_at + found["reuse"] - 1.0:
        raise Refused(f"the reuse window of {urlsplit(found['origin']).hostname} ended before the retry")
    try:
        return _token(cfg, found, form, when[1])
    except _Revoked:
        forget(backend, found["origin"])
        _mark_ended(found["origin"])
        _set_inflight(found["origin"], None)
        raise
    except Refused as exc:
        if getattr(exc, "unsent", False) or not sent_before(exc):
            _set_inflight(found["origin"], old, sent_at)       # it never left: the one retry is still unused
            if getattr(exc, "unreachable", False):
                err = Unreachable(f"the gateway {urlsplit(found['origin']).hostname} cannot be reached now; the "
                                  "login stays, and maisecrets renews it at the next call")
                err.since = note_unreachable(found["origin"])
                raise err from None
        raise


def _inflight_path():
    from .vault import HOME
    return HOME / "sref-inflight.json"


def _inflight_entry(origin: str) -> dict | None:
    """The record of a refresh at this origin that was sent and did not finish: {"old": digest, "at": wall time,
    "retried": bool}, or None."""
    try:
        data = json.loads(_inflight_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    got = data.get(origin) if isinstance(data, dict) else None
    return got if isinstance(got, dict) and isinstance(got.get("old"), str) else None


def _inflight(origin: str) -> str | None:
    """The digest of the refresh token a refresh at this origin sent and did not finish, or None."""
    got = _inflight_entry(origin)
    return got["old"] if got else None


def _set_inflight(origin: str, old: str | None, at: float | None = None, retried: bool = False,
                  sent: bool = True) -> None:
    """Record (old: the digest of the refresh token, never the token) or clear the refresh in flight. Under the
    refresh lock. A record that cannot be written stops the refresh: without it a lost answer would go unnoticed.
    `sent` False: the request has not started yet (a record without the field counts as sent: an older version)."""
    from .vault import atomic_write
    path = _inflight_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, ValueError):
        data = {}
    data = data if isinstance(data, dict) else {}
    if old is None and origin not in data:
        return
    if old is None:
        data.pop(origin, None)
    else:
        data[origin] = {"old": old, "at": time.time() if at is None else at, **({"retried": True} if retried else {}),
                        **({} if sent else {"sent": False})}
    try:
        atomic_write(path, json.dumps(data))
    except OSError:
        if old is not None:
            raise Refused("the record of a renewal cannot be written; the token was not sent") from None


CHILD_LIFETIME = RENEW_BUDGET + 5.0


def _hard_cap(seconds: float) -> None:
    """End this process after `seconds`, whatever it waits for: SIGALRM (its default action ends the process) where
    there is one, else a watchdog thread that calls os._exit."""
    import os
    import signal
    if hasattr(signal, "alarm"):
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(max(1, int(seconds + 0.999)))
        return
    import threading
    t = threading.Timer(seconds, os._exit, (_FAILED,))
    t.daemon = True
    t.start()


_CHILD = ("import sys\nsys.path.insert(0, sys.argv[1])\nfrom maisecrets.sref_client import _renew_child\n"
          "sys.exit(_renew_child())\n")


def _renew_child() -> int:
    """The detached child of _access: {"cfg", "found", "stale"} on stdin (stale: a digest, no token), the refresh
    with its own budget, the new pair into the store, the exit code and one line of fixed text on stdout. A hard
    lifetime ends the child however it hangs (a lock, the network, a store that does not return): a child killed
    mid-refresh leaves its in-flight record, so the next refresh ends the login loudly instead of reusing the token."""
    import sys
    _hard_cap(CHILD_LIFETIME)
    try:
        job = json.loads(sys.stdin.read())
        cfg, found, stale = job["cfg"], job["found"], job.get("stale")
        from .vault import LockTimeout, make_backend
        try:
            # the store of the parent, by its kind: never the default of a cfg that names none
            backend = make_backend({"backend": job["backend"]})
            _refresh_locked(cfg, backend, found, stale, time.monotonic() + RENEW_BUDGET,
                            float(job.get("margin") or 60.0))
            code, why = _OK, ""
        except _Revoked as exc:
            code, why = _REVOKED, str(exc)
        except LockTimeout:
            code, why = _BUSY, ""
        except Unreachable as exc:
            code, why = _UNREACHABLE, str(exc)
        except StoreUnreadable as exc:
            code, why = _STORE, str(exc)
        except Refused as exc:
            code, why = (_NO_LOGIN if "not logged in" in str(exc) else _FAILED), str(exc)
    except Exception as exc:  # noqa: BLE001 - the parent names the failure by its code
        code, why = _FAILED, type(exc).__name__
    try:
        sys.stdout.write(why[:500])
        sys.stdout.flush()
    except (OSError, ValueError):
        pass                                   # the parent gave up and closed the pipe; the store has the pair
    return code


# the store kinds a child can open again by name (vault.make_backend); another backend refreshes in this process
_KINDS = {"JsonFileBackend": "jsonfile", "EncryptedFileBackend": "encrypted-file",
          "WindowsVaultBackend": "windows-vault", "KeychainBackend": "keychain"}


def _spawn(cfg: dict, found: dict, stale: str | None, kind: str, margin: float = 60.0):
    """The renewing child, detached: its own session (process group), so the end of the hook and the client's kill
    of the hook's group do not end the refresh it started; a refresh token the gateway rotated is always kept."""
    import os
    import subprocess
    import sys
    from pathlib import Path
    root = str(Path(__file__).resolve().parent.parent)
    flags: dict = {"start_new_session": True}
    if os.name == "nt":
        flags = {"creationflags": getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    proc = subprocess.Popen([sys.executable, "-I", "-c", _CHILD, root], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **flags)
    try:
        job = {"cfg": cfg, "found": found, "stale": stale, "backend": kind, "margin": margin}
        proc.stdin.write(json.dumps(job, default=str).encode())
        proc.stdin.close()
    except OSError:
        pass
    _renewals[:] = [p for p in _renewals if p.poll() is None] + [proc]
    return proc


RENEW_AHEAD = 900.0        # a token with less left than this is renewed early, in the background
_RENEW_EVERY = 30.0        # one early renewal per origin and this many seconds, however many hooks run


def renew_ahead(cfg: dict, backend, found: dict, margin: float = RENEW_AHEAD) -> bool:
    """At a calm moment (the session start, after a hook got its token): when the access token of a login has less
    than `margin` seconds left, a detached child renews it now, so that a renewal rarely falls into the short budget
    of a hook. Never waits. True when a child started."""
    try:
        rec = _load(backend, found["origin"])
        if not rec.get("refresh") or _fresh(rec, None, margin):
            return False
        kind = _KINDS.get(type(backend).__name__)
        if kind is None:
            return False
        if not _claim_renewal(found["origin"]):
            return False
        _spawn(cfg, found, None, kind, margin)
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def _claim_renewal(origin: str) -> bool:
    """True for one process per origin and _RENEW_EVERY seconds: the time of the last claim is read and written under
    a lock, so two hooks at once never both claim it. False when the lock is busy or the record cannot be written."""
    from .vault import HOME, LockTimeout, _lock_for, atomic_write
    mark = HOME / f".sref-renew-{_entry(origin)[-16:]}"
    lock = _lock_for(HOME / ".sref-renew.lock")
    try:
        with lock.held(0.5):            # a hook never waits long for an early renewal
            try:
                last = float(mark.read_text(encoding="utf-8") or 0)
            except (OSError, ValueError):
                last = 0.0
            if abs(time.time() - last) < _RENEW_EVERY:
                return False
            atomic_write(mark, repr(time.time()))
            return True
    except (OSError, LockTimeout):
        return False


_INLINE: dict = {}


def _inline_gate(origin: str):
    """The process-local lock of the inline renewal of one origin."""
    import threading
    return _INLINE.setdefault(origin, threading.Lock())


def _refresh_inline(cfg: dict, backend, found: dict, stale_d: str | None, deadline: float, host: str) -> str:
    """The refresh in a thread of this process, for when no child can start: the caller waits up to its deadline and
    never past CHILD_LIFETIME, whatever the store or the network do. A thread cannot be killed: one that hangs goes on
    in the background and ends with the process; its in-flight record makes the next refresh end the login loudly
    rather than reuse a token that may be spent."""
    import threading
    from .vault import LockTimeout
    end = min(deadline, time.monotonic() + CHILD_LIFETIME)
    box: dict = {}

    gate = _inline_gate(found["origin"])

    def run() -> None:
        # one refresh per origin in this process at a time, whatever the file lock does for threads
        if not gate.acquire(timeout=max(0.0, end - time.monotonic())):
            box["err"] = LockTimeout("an inline renewal of this origin runs")
            return
        try:
            box["ok"] = _refresh_locked(cfg, backend, found, stale_d, end)
        except BaseException as exc:  # noqa: BLE001 - handed to the caller
            box["err"] = exc
        finally:
            gate.release()
    t = threading.Thread(target=run, name="maisecrets-sref-refresh", daemon=True)
    t.start()
    t.join(max(0.0, end - time.monotonic()))
    if t.is_alive():
        raise Renewing(f"the login at {host} is being renewed (it takes longer than this call may wait)")
    if "err" in box:
        if isinstance(box["err"], LockTimeout):
            raise Refused(f"another session renews the login at {host} right now; try again") from None
        raise box["err"]
    return box["ok"]


class Renewing(Refused):
    """The refresh outlasted the caller's deadline; it goes on in a detached child, and the next call uses its pair."""


def _access(cfg: dict, backend, found: dict, deadline: float, stale: str | None = None) -> str:
    """An access token for the resolve. `stale` is a token the gateway answered 401 to. The refresh token rotates on
    each use, and a refresh that the caller abandons halfway loses the new token while the gateway already spent the
    old one: the next refresh then presents a spent token, and the gateway ends the login (field report, 0.9.15, a
    hook with a 2 s budget on a slow network). So the refresh runs in a detached child with its own budget
    (RENEW_BUDGET) under the refresh lock; the caller waits for it up to its own deadline and otherwise goes on
    without a token (Renewing), while the child keeps the new pair."""
    host = urlsplit(found["origin"]).hostname
    stale_d = _digest(stale)
    rec = _load_or_refuse(backend, found["origin"], deadline)
    if rec.get("refresh"):
        _check_server(rec, found)
    got = _fresh(rec, stale_d)
    if got:
        if not _fresh(rec, stale_d, RENEW_AHEAD):
            renew_ahead(cfg, backend, found)      # less than RENEW_AHEAD left: renewed now, in the background
        return got
    if not rec.get("refresh"):
        raise Refused(f"maisecrets is not logged in at {host}; the person runs /maisecrets sref login")
    try:
        kind = _KINDS.get(type(backend).__name__)
        if kind is None:
            raise ValueError("a store a child cannot open")
        proc = _spawn(cfg, found, stale_d, kind)
    except (OSError, ValueError):
        # no child can start: the refresh in this process, with the same hard cap
        return _refresh_inline(cfg, backend, found, stale_d, deadline, host)
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.02)
    code = proc.poll()
    if code is None:
        raise Renewing(f"the login at {host} is being renewed (the gateway answers slowly); the next call uses it")
    try:
        why = proc.stdout.read(500).decode("utf-8", "replace") if proc.stdout else ""
        if proc.stdout:
            proc.stdout.close()
    except (OSError, ValueError):
        why = ""
    if code == _OK:
        got = _fresh(_load_or_refuse(backend, found["origin"]), stale_d)
        if got:
            return got
        raise Refused(f"the gateway gave no token for {host}; try again")
    if code == _REVOKED:
        raise _Revoked(why or f"the gateway no longer accepts the login at {host}")
    if code == _BUSY:
        raise Refused(f"another session renews the login at {host} right now; try again")
    if code == _UNREACHABLE:
        err = Unreachable(why or f"the gateway {host} cannot be reached now; the login stays")
        err.since = unreachable_since(found["origin"])
        raise err
    if code == _STORE:
        raise StoreUnreadable(why or "the store of this computer cannot be read now")
    # a fixed text of this module (Refused), or the error's type name: never a string of the gateway
    raise Refused(why or f"the login at {host} could not be renewed")


# ---------------------------------------------------------------- resolve --
def _counts(reasons: object, batch: int) -> str:
    """The reasons of a refused batch, only the categories of the contract with a plausible count."""
    if not isinstance(reasons, dict):
        return ""
    parts = [f"{n} {k}" for k, n in sorted(reasons.items(), key=lambda kv: str(kv[0]))
             if k in _REASONS and type(n) is int and 0 < n <= batch]
    return ", ".join(parts)


def audit_id_of(answer: object) -> str | None:
    """The gateway's audit id of a resolve answer, or None: only a text of 1 to 128 characters of A-Z a-z 0-9 . _ -.
    An older gateway sends none; anything else is ignored, so the audit never carries a text the gateway chose."""
    got = answer.get("audit_id") if isinstance(answer, dict) else None
    return got if isinstance(got, str) and AUDIT_ID_RE.fullmatch(got) else None


class Resolved(dict):
    """canonical reference -> value, with `audit_id`: the gateway's audit id of this release, or None."""
    audit_id: str | None = None
def _post(cfg: dict, backend, found: dict, url: str, body: bytes | None, deadline: float,
          method: str = "POST") -> tuple:
    """(status, JSON object or {}) of a request with the person's access token; a 401 gets one refresh and one more
    try. Refused when the gateway cannot be reached."""
    kind = {"Content-Type": "application/json"} if body is not None else {}
    host = urlsplit(found["origin"]).hostname
    token = None
    status, answer = 0, {}
    for attempt in (0, 1):
        token = _access(cfg, backend, found, deadline, stale=token if attempt == 1 else None)
        try:
            status, headers, raw = _request(cfg, method, url, {"Authorization": f"Bearer {token}", **kind,
                                                               "Accept": "application/json"}, body, deadline)
        except _net_errors() as exc:
            raise Refused(f"{host} could not be reached ({type(exc).__name__})") from None
        try:
            answer = json.loads(raw.decode("utf-8")) if _is_json(headers) else None
        except (ValueError, RecursionError):
            answer = None
        answer = answer if isinstance(answer, dict) else {}
        if status == 401 and attempt == 0:
            continue                       # an access token that expired early: one refresh, then once again
        break
    return status, answer


# #91: a nonce of the mod (32 random bytes, base64url) and the proof the gateway derives from it for one user,
# base64url(HMAC-SHA256) without padding
NONCE_RE = re.compile(r"[A-Za-z0-9_-]{22,64}")
PROOF_RE = re.compile(r"[A-Za-z0-9_-]{43}")


# the gateway's reasons for no proof (ai-gateway 2.0.4024), from its pairing endpoint or the connector's tool: a fixed
# text each, never the gateway's own words
PAIRING_REFUSALS = {
    "DELEGATED_CALL": "the call came on someone else's behalf (a delegated call), and such a call gets no proof",
    "NOT_ENABLED": "your account there gets no pairing proof (a service account, or a person the gateway blocked)",
    "NOT_CONFIGURED": "the gateway has no pairing key set up yet; its administrator sets one up",
}


def pairing_proof(cfg: dict, backend, found: dict, nonce: str, deadline: float | None = None) -> str:
    """The proof the gateway gives the person's own login for this nonce (its `pairing_endpoint`), or Refused. The
    caller compares it with a connector's proof; neither is stored or printed."""
    deadline = deadline if deadline is not None else time.monotonic() + BUDGET
    host = urlsplit(found["origin"]).hostname
    if not found.get("pairing") or origin_of(found["pairing"]) != found["origin"]:
        raise Refused(f"{host} gives no pairing proof")
    if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
        raise Refused("the nonce has no valid form")
    status, answer = _post(cfg, backend, found, found["pairing"], json.dumps({"nonce": nonce}).encode(), deadline)
    if status == 200:
        proof = answer.get("proof")
        if isinstance(proof, str) and PROOF_RE.fullmatch(proof):
            return proof
        raise Refused(f"{host} gave no usable proof")
    if status == 400:
        raise Refused(f"{host} refused the nonce (HTTP 400)")
    if status == 401:
        raise Refused(f"the login at {host} is no longer valid (consent withdrawn or expired); "
                      "the person runs /maisecrets:sref login")
    code = answer.get("error_code") or answer.get("error")
    code = code.upper() if isinstance(code, str) else ""
    if code in PAIRING_REFUSALS:
        raise Refused(f"{host} gives no proof: {PAIRING_REFUSALS[code]}")
    if status == 503:
        raise Refused(f"{host} gives no proof: {PAIRING_REFUSALS['NOT_CONFIGURED']}")
    if status == 429:
        raise Refused(f"{host} gave too many proofs in a short time; try again in a minute")
    if status == 403:
        why = _FORBIDDEN.get(code.lower(), "forbidden")
        raise Refused(f"{host} refused the pairing ({why})")
    raise Refused(f"{host} gave no usable answer (HTTP {status})")


# the body of the login check: no reference, so the gateway resolves nothing; it checks the token before the body
_CHECK_BODY = json.dumps({"references": [], "sink_type": "local_file",
                          "destination": "maisecrets-login-check"}).encode()


def login_check(cfg: dict, backend, found: dict, deadline: float) -> str:
    """Whether the gateway still accepts the stored login, with the access token as _post gives it (a renewal only when
    it expired, or after a 401): its token check (ai-gateway #2337), or one resolve request without a reference where
    the gateway names none. "yes" for an answer past the token check (200; of a resolve also 400, 409, 413); "gone"
    when the gateway refused the refresh token (invalid_grant) or the token after a renewal (401); "unknown" for any
    other answer, also for a 403: the contract says to keep the login then and not to say "signed in" (#219);
    "other" when the login belongs to another MCP server of the origin (#218). It forgets nothing."""
    url, check = found.get("resolve"), found.get("token_check")
    if not isinstance(url, str) or origin_of(url) != found["origin"]:
        return "unknown"
    check = check if origin_of(check) == found["origin"] else None
    try:
        status, _answer = _post(cfg, backend, found, check, None, deadline, "GET") if check else \
            _post(cfg, backend, found, url, _CHECK_BODY, deadline)
    except _Revoked:
        return "gone"
    except _OtherServer:
        return "other"
    except (Refused, RuntimeError, OSError):
        return "unknown"
    if status == 401:
        return "gone"
    return "yes" if status in ((200,) if check else (200, 400, 409, 413)) else "unknown"


def resolve(cfg: dict, backend, found: dict, refs: list, sink_type: str, destination: str,
            deadline: float | None = None) -> dict:
    """canonical reference -> value for every reference, or Refused (with counts, never a value or an id). All or
    nothing. sink_type is "local_file" (destination: the file's path) or "process" (the command's name). The answer
    is a Resolved: its audit_id is the gateway's audit id of the release, when the gateway sent a valid one."""
    deadline = deadline if deadline is not None else time.monotonic() + BUDGET
    canon = list(dict.fromkeys(refs))
    if not canon:
        return Resolved()
    host = urlsplit(found["origin"]).hostname
    if sink_type not in SINKS:
        raise Refused("unknown sink type")
    offered = found.get("sink_types")
    if offered is None:   # a found record of an older client: the profile names it knows
        offered = [_PROFILE_TYPES.get(x) for x in found.get("sinks", [])]
    if sink_type not in offered:
        what = {"local_file": "a file", "process": "a command", "display": "the screen"}[sink_type]
        raise Refused(f"{host} does not resolve into {what}")
    if not isinstance(destination, str) or not 1 <= len(destination) <= 4096:
        raise Refused("the destination must be 1 to 4096 characters")
    if len(canon) > MAX_REFS:
        raise Refused(f"{len(canon)} references in one call; at most {MAX_REFS} go in one call")
    body = json.dumps({"references": canon, "sink_type": sink_type, "destination": destination}).encode()
    if len(body) > MAX_REQUEST_BYTES:
        raise Refused(f"the request to {host} is larger than 64 KB")
    status, answer = _post(cfg, backend, found, found.get("resolve"), body, deadline)
    if status == 200:
        values = answer.get("values")
        if isinstance(values, dict) and all(isinstance(values.get(r), str) for r in canon):
            out = Resolved((r, values[r]) for r in canon)
            gid = audit_id_of(answer)
            # an id that holds a released value is dropped: the audit never holds a value (C9), also when a gateway
            # sends one by mistake
            out.audit_id = None if gid is not None and any(v and v in gid for v in out.values()) else gid
            return out
        raise Refused(f"{host} gave no usable answer (a value is missing or not text)")
    code = answer.get("error")
    if status == 409 and code == "unresolvable":
        detail = _counts(answer.get("reasons"), len(canon))
        raise Refused(f"{host} resolved none of the {len(canon)} references"
                      + (f" ({detail})" if detail else "") + "; use only references from a current result")
    if status == 429:
        raise Refused(f"{host} reached the daily limit of resolved values; try again tomorrow")
    if status == 401:
        raise Refused(f"the login at {host} is no longer valid (consent withdrawn or expired); "
                      "the person runs /maisecrets sref login")
    if status == 403:
        if code == "insufficient_scope" and sink_type == "display":
            raise Refused(f"the login at {host} does not allow showing values on the screen; the person runs "
                          "/maisecrets sref login again and allows it on the consent page")
        if code == "insufficient_scope" and sink_type == "process":
            # mcpgate 2.0.3815: a command needs a login whose consent allowed it; a file still works
            raise Refused(f"the login at {host} does not allow real values in commands; the person runs "
                          "/maisecrets sref login again and allows commands on the consent page")
        why = _FORBIDDEN.get(code, "forbidden") if isinstance(code, str) else "forbidden"
        raise Refused(f"{host} refused the resolve ({why})")
    if status == 503 and code == "audit_unavailable":
        raise Refused(f"{host} could not write its audit record, so it released no value; try again")
    raise Refused(f"{host} gave no usable answer (HTTP {status})")


# the line of a login whose name scope the gateway refused: the login holds the other scopes
NER_NOT_GRANTED = ("maisecrets: the gateway did not grant its name service to this login; the other scopes are "
                   "granted, and names are checked by the rules alone if you choose this gateway as the name source.")


def login(cfg: dict, backend, found: dict, open_browser, wait: float = 300.0, budget: float = BUDGET,
          patient: bool = False, end: float | None = None) -> str:
    """The login with every scope of the discovery. When the gateway refuses a scope (invalid_scope: at the
    registration, in the browser or at the token exchange) and the login asked for the name scope, it runs once more
    without the name scope, and NER_NOT_GRANTED is returned; else "". A person who may not use the gateway's name
    service still logs in for the values."""
    try:
        _login_once(cfg, backend, found, open_browser, wait, budget, patient, end)
        return ""
    except Refused as exc:
        ner = found.get("ner")
        if not (getattr(exc, "scope_refused", False) and isinstance(ner, dict)
                and ner.get("scope") in found["scope"].split()):
            raise
    less = {**found, "scope": " ".join(w for w in found["scope"].split() if w != ner["scope"])}
    _login_once(cfg, backend, less, open_browser, wait, budget, patient, end)
    return NER_NOT_GRANTED


def _login_once(cfg: dict, backend, found: dict, open_browser, wait: float = 300.0, budget: float = BUDGET,
                patient: bool = False, end: float | None = None) -> None:
    """The whole login: a loopback listener on 127.0.0.1 (a free port), the registration for its redirect, the
    browser at the authorize URL (`open_browser(url)`), the code back from the redirect (its state must match), and
    the tokens into the store. The listener answers one request and closes. The registration and the token exchange
    get `budget` seconds each (`patient`: only that deadline bounds them). `end`: the whole login ends by then, so the
    wait for the browser leaves `budget` seconds for the token exchange."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs

    if not found.get("s256"):
        raise Refused("the gateway's login metadata does not list S256 (PKCE), which a login in the browser needs; "
                      "tell the team that runs it")
    box: dict = {}
    state = secrets.token_urlsafe(16)

    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        timeout = 5                       # a connection that sends nothing holds its own thread for 5 s, no more

        def log_message(self, *a) -> None:
            pass

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            params = parse_qs(parts.query, keep_blank_values=True)
            q = {k: v[0] for k, v in params.items()}
            # the state is of this login, the issuer is not: no code goes out, and the login ends
            mixed = parts.path == "/callback" and state in params.get("state", []) and not _answer_ok(params, found)
            ok = parts.path == "/callback" and q.get("state") == state and bool(q.get("code")) and not mixed
            if mixed:
                box["mixed"] = True
                done.set()
            elif ok:
                box.setdefault("code", q["code"])
                done.set()
            elif parts.path == "/callback" and q.get("state") == state and q.get("error") == "access_denied":
                box["denied"] = True
                done.set()
            elif parts.path == "/callback" and q.get("state") == state and q.get("error") == "invalid_scope":
                box["scope_refused"] = True
                done.set()
            page = (b"maisecrets: logged in. You can close this tab." if ok else
                    b"maisecrets: the login did not complete. Run it again.")
            self.send_response(200 if ok else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

    slots = threading.BoundedSemaphore(16)

    class Listener(ThreadingHTTPServer):
        daemon_threads = True

        def process_request(self, request, client_address):
            # at most 16 connections at once: one more is closed at once, and the listener stays open for the
            # browser's callback (many slow local connections cannot exhaust the threads; codex review, round 3)
            if not slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                slots.release()           # the thread did not start, so it cannot release the slot
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                slots.release()

    httpd = Listener(("127.0.0.1", 0), Handler)
    redirect = f"http://127.0.0.1:{httpd.server_address[1]}/callback"
    # until the callback of this login, the person's refusal or the time: another local process that sends wrong
    # requests, many of them, or a slow one, gets an error page or holds one thread, and the login goes on (codex
    # review, 2026-11-02, two rounds)
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    try:
        client_id = register(cfg, found, redirect, time.monotonic() + budget, patient)
        if end is not None:
            wait = min(wait, end - budget - time.monotonic())
        verifier, challenge = pkce()
        t.start()
        open_browser(authorize_url(found, client_id, redirect, challenge, state))
        done.wait(max(0.0, wait))
    finally:
        if t.is_alive():
            httpd.shutdown()
        httpd.server_close()
    if box.get("mixed"):
        raise Refused("the login did not complete: the answer in the browser did not come from this gateway. If you "
                      "allowed access on a page of another server, sign that device out there")
    if box.get("scope_refused") and "code" not in box:
        err = Refused("the login did not complete: the gateway refused a scope (invalid_scope)")
        err.scope_refused = True
        raise err
    if "code" not in box:
        raise Refused("the login did not complete: " + ("the person declined it" if box.get("denied") else
                                                         "no matching answer from the browser in time"))
    finish_login(cfg, backend, found, client_id, redirect, box["code"], verifier, time.monotonic() + budget, patient)


# ---------------------------------------------------------------- the device login (#134, RFC 8628) --
# A client with no browser and no loopback the browser can reach (the Cowork VM) logs in with a code: maisecrets asks
# the gateway for a device code, shows the person a short user code and the gateway's page, and the person gives the
# consent there, in any browser on any device. A background poller (start_device_poller, device_wait) asks the token
# endpoint at the gateway's interval until the consent came; a typed `sref login` asks once too. Each step is one or
# two requests, so it ends inside the short time of a command in Cowork. The pending grant lives in the store, under
# its own entry per gateway origin. In Cowork the answer goes to the model (cowork.show_answer), so of the gateway's
# strings only the user code and the page's origin and path are shown, each of a narrow shape.
_DEVICE_PREFIX = "_maisecrets_sref_device_"
# what the person types on the gateway's page: letters, digits and dashes only (RFC 8628 6.1 suggests 8 characters)
_USER_CODE_RE = re.compile(r"[A-Za-z0-9-]{4,12}")
# the path of the gateway's page: printable ASCII of a path only (no query, no fragment, no percent sign), short, and
# no empty, `.` or `..` segment (the answer goes to the model: room for a code word, not for a sentence)
_PAGE_PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,23}")
DEVICE_EXPIRES_MAX = 1800          # a code that claims more is held for this long only
DEVICE_INTERVAL = 5                # RFC 8628 3.2: the default poll interval
DEVICE_INTERVAL_MAX = 60           # ai-gateway: each slow_down adds 5 s, up to 60 s
DEVICE_INTERVAL_CAP = 300          # an interval the gateway gives is kept up to this; a longer one would outlast a code
DEVICE_RETRY_AFTER_MAX = 3600      # a Retry-After of the device endpoint is named up to this many seconds
# the longest wait for a lock in a step of the device login (the step has a few seconds only)
STEP_LOCK_WAIT = 0.5
# the time a step keeps after the answer of a one-time request (a device code, the tokens): two lock waits and the
# writes, so the answer is stored before the run ends; the request itself must end this long before the step
AFTER_ANSWER = 2 * STEP_LOCK_WAIT + 0.3
# the time a store write takes after its locks are held (a JSON file or a keychain entry)
STORE_WRITE_S = 0.3
# the one-time ask for the token goes out only with this much time left in the step: the request and AFTER_ANSWER
POLL_RESERVE = AFTER_ANSWER + 0.5
# answers of device_poll
DEVICE_DONE, DEVICE_WAIT, DEVICE_NONE, DEVICE_RETRY = "done", "wait", "none", "retry"


class DeviceUnavailable(Refused):
    """The gateway offers no device login (no `device_authorization_endpoint` in its metadata)."""


def _device_entry(origin: str) -> str:
    return _DEVICE_PREFIX + hashlib.sha256(origin.encode()).hexdigest()[:16]


def device_pending(backend, origin: str) -> dict:
    """The device login record of this origin: {"client_id", "reg_scope", "drop_ner"} of the registration, and while a
    code waits {"scope", "device_code", "user_code", "verify", "expires", "interval", "next"}; {} for none or one that
    does not parse. A store that cannot be read raises (the keychain, and the Credential Locker since #155)."""
    try:
        raw = backend.get(_device_entry(origin))
        data = json.loads(raw) if raw else {}
    except (ValueError, TypeError, AttributeError, KeyError):
        data = {}
    return data if isinstance(data, dict) else {}


def _code_digest(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()[:16]


def _spent_by_login(backend, origin: str, code: str) -> bool:
    """Whether the stored login of this origin came from this device code: the code is spent (#155)."""
    login = _load(backend, origin)
    return bool(login.get("refresh")) and login.get("device") == _code_digest(code)


def waiting(rec: dict, now: float | None = None) -> bool:
    """Whether the record holds a code that still waits for the consent."""
    now = time.time() if now is None else now
    exp = rec.get("expires")
    return isinstance(rec.get("device_code"), str) and isinstance(exp, (int, float)) and now < exp


_CODE_FIELDS = ("scope", "device_code", "user_code", "verify", "expires", "interval", "next")


def _device_keep(backend, origin: str, data: dict, wait: float = STORE_WAIT) -> None:
    with _store_lock(wait):
        backend.put(_device_entry(origin), json.dumps(data), label=f"maisecrets resolver device login {origin}")


def _device_update(backend, origin: str, code: str, changes: dict, wait: float = STORE_WAIT) -> bool:
    """Write `changes` into the record of this origin only while it still holds the device code `code`, read again
    under the store lock (two steps that ran at once must not bring back a code the other one ended). False when the
    record holds another code or none."""
    with _store_lock(wait):
        rec = device_pending(backend, origin)
        if rec.get("device_code") != code:
            return False
        backend.put(_device_entry(origin), json.dumps({**rec, **changes}),
                    label=f"maisecrets resolver device login {origin}")
        return True


def device_forget(backend, origin: str, keep_client: bool = False, wait: float = STORE_WAIT, code: str | None = None,
                  **marks) -> None:
    """Drop the code that waits at this origin. `keep_client`: the registration stays (a declined or an expired code:
    the next code needs no new client at the gateway), with `marks` added (drop_ner). Else the whole record goes.
    `code`: only while the record still holds this device code (a later step may have stored a new one).
    Raises the store's RuntimeError when it refuses the change (#155): the code may still be there."""
    with _store_lock(wait):
        rec = device_pending(backend, origin) if keep_client or code is not None else {}
        if code is not None and rec.get("device_code") != code:
            return
        rest = {k: v for k, v in rec.items() if k not in _CODE_FIELDS} if keep_client else {}
        try:
            if rest.get("client_id") or marks:
                backend.put(_device_entry(origin), json.dumps({**rest, **marks}),
                            label=f"maisecrets resolver device login {origin}")
            else:
                backend.delete(_device_entry(origin))
        except (KeyError, AttributeError):
            pass


def _device_end(backend, origin: str, why: str, wait: float, **kw) -> Refused:
    """device_forget, then the Refused that ends this login with `why`. A store that refused to drop the code is named
    in it (#155), never an exception in place of the answer; a store that did not answer is raised at once."""
    from .vault import LockTimeout, is_store_timeout
    try:
        device_forget(backend, origin, wait=wait, **kw)
    except LockTimeout:
        raise
    except (RuntimeError, OSError) as exc:
        if is_store_timeout(exc):
            raise
        return Refused(f"{why}; the store of this computer refused to drop the code, so it may still be named")
    return Refused(why)


def shown_page(url: object, origin: str, hidden: tuple = ()) -> str | None:
    """The gateway's page as maisecrets shows it: its origin and path, rebuilt, or None. The URL must be https on the
    gateway's origin, with no user part, no query and no fragment, a path of plain characters, and none of the
    `hidden` strings (the device code, the client id) in it: the answer in Cowork goes to the model."""
    # printable ASCII only, before the split: urlsplit drops a line break or a tab without a word
    if not isinstance(url, str) or len(url) > 512 or any(not 33 <= ord(c) < 127 for c in url) \
            or origin_of(url) != origin:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    path = parts.path or "/"
    if parts.query or parts.fragment or "?" in url or "#" in url or parts.username or parts.password \
            or not _PAGE_PATH_RE.fullmatch(path) \
            or any(seg in ("", ".", "..") for seg in path.split("/")[1:-1]) or path.split("/")[-1] in (".", ".."):
        return None
    # a short one (a client id of a few characters) as a whole path segment, a longer one anywhere in the path
    if any(isinstance(h, str) and h and (h in path if len(h) >= 4 else h in path.split("/")) for h in hidden):
        return None
    return origin + path


def _whole(value: object, default: int) -> int:
    """A whole number of the gateway of at least 1, or the default for anything else."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return default
    return value


def _post_form(cfg: dict, url: str, form: dict, deadline: float) -> tuple:
    """(status, the JSON object of the answer or {}, the Retry-After seconds or None) of one form POST; Refused when
    the gateway cannot be reached, with `unsent` True when the request surely never left this computer."""
    try:
        status, headers, raw = _request(cfg, "POST", url, {"Content-Type": "application/x-www-form-urlencoded",
                                                           "Accept": "application/json"},
                                        urlencode(form).encode(), deadline, patient=True)
    except _net_errors() as exc:
        err = Refused(f"the gateway could not be reached ({type(exc).__name__})")
        err.unsent = _unsent(exc)
        raise err from None
    try:
        data = json.loads(raw.decode("utf-8")) if _is_json(headers) else None
    except (ValueError, RecursionError, UnicodeDecodeError):
        data = None
    return status, data if isinstance(data, dict) else {}, _retry_after(headers)


def _retry_after(headers: object) -> int | None:
    """The whole seconds of a Retry-After header (RFC 9110 10.2.3, the number form only), 1 to
    DEVICE_RETRY_AFTER_MAX, or None."""
    try:
        raw = headers.get("retry-after") if hasattr(headers, "get") else None     # _request lowers the names
    except Exception:                                   # noqa: BLE001 - a header map of odd shape names no wait
        return None
    if not isinstance(raw, str) or not raw.strip().isdigit():
        return None
    return min(max(int(raw.strip()), 1), DEVICE_RETRY_AFTER_MAX)


def _no_time() -> Refused:
    err = Refused("no time was left for the next request in this step")
    err.again = True                    # nothing was spent: the same command goes on from here
    return err


def device_start(cfg: dict, backend, found: dict, deadline: float) -> dict:
    """Start a device login: a client id for the device grant (kept from an earlier registration at this origin whose
    scope covers this one, so a step that ran out of time needs one request less the next time), then a device code.
    Returns {"user_code", "verify", "expires"}; the pending grant goes into the store. DeviceUnavailable when the
    gateway offers no device login; Refused for any other failure (`again` True: no time was left, nothing spent)."""
    if not found.get("device"):
        raise DeviceUnavailable("the gateway offers no device login")
    origin = found["origin"]
    old = device_pending(backend, origin)
    if not _same_server(old.get("server"), found):
        old = {}        # the registration and the code of another MCP server of the host are not used (#218)
    reg = old.get("reg_scope")
    client_id = old.get("client_id") if isinstance(reg, str) and set(found["scope"].split()) <= set(reg.split()) \
        else None
    if not isinstance(client_id, str) or not client_id:
        if deadline - time.monotonic() < AFTER_ANSWER + 1.0:
            raise _no_time()
        client_id = register(cfg, found, None, deadline - AFTER_ANSWER, patient=True)
        old = {"client_id": client_id, "reg_scope": found["scope"], "server": _server_of(found)}
        _device_keep(backend, origin, old, STEP_LOCK_WAIT)
    if deadline - time.monotonic() < AFTER_ANSWER + 0.5:
        raise _no_time()
    status, data, retry = _post_form(cfg, found["device"], {"client_id": client_id, "scope": found["scope"],
                                                            "resource": origin}, deadline - AFTER_ANSWER)
    code, user = data.get("device_code"), data.get("user_code")
    ok = status == 200 and isinstance(code, str) and 16 <= len(code) <= 512 and isinstance(user, str) \
        and _USER_CODE_RE.fullmatch(user) is not None
    verify = shown_page(data.get("verification_uri"), origin, (code, client_id)) if ok else None
    if not ok or verify is None:
        # an OAuth error only in a 400 (invalid_client also in a 401): a proxy's 502 says nothing about the client
        error = data.get("error") if status == 400 or (status == 401 and data.get("error") == "invalid_client") \
            else None
        known = error in _TOKEN_ERRORS or error == "invalid_scope"
        why = f"the gateway gave no usable device code (HTTP {status}{', ' + error if known else ''})"
        # the next start registers again
        err = _device_end(backend, origin, why, STEP_LOCK_WAIT) if error in ("invalid_client", "unauthorized_client") \
            else Refused(why)
        err.scope_refused = error == "invalid_scope"
        # ai-gateway: 429 (too many codes) with Retry-After, 503 (its store is not available)
        err.busy = status in (429, 503)
        err.retry_after = retry if err.busy else None
        raise err
    expires = min(_whole(data.get("expires_in"), 600), DEVICE_EXPIRES_MAX)
    # a longer interval than the slow_down cap is kept, but never one that outlasts the code
    interval = min(_whole(data.get("interval"), DEVICE_INTERVAL), DEVICE_INTERVAL_CAP, max(1, expires // 2))
    now = time.time()
    _device_keep(backend, origin, {**{k: v for k, v in old.items() if k not in _CODE_FIELDS},
                                   "server": _server_of(found),
                                   "scope": found["scope"], "device_code": code, "user_code": user, "verify": verify,
                                   "expires": now + expires, "interval": interval, "next": now + interval},
                 STEP_LOCK_WAIT)
    return {"user_code": user, "verify": verify, "expires": expires}


def device_poll(cfg: dict, backend, found: dict, deadline: float) -> tuple:
    """Ask the token endpoint once whether the person gave the consent for the code that waits:
    (DEVICE_DONE, 0) with the tokens in the store; (DEVICE_WAIT, seconds) while the consent is not there or before the
    gateway's interval (that ask sends nothing), seconds 0 when no time was left in this step; (DEVICE_RETRY, the
    HTTP status) for an answer that is no OAuth answer (a proxy's 502, a 429): the code may still wait;
    (DEVICE_NONE, 0) without a code that waits for these scopes. Refused when the person declined, the code expired
    or the gateway refused it (the code is gone then), or when the gateway could not be reached (it still waits)."""
    from .vault import LockTimeout
    origin = found["origin"]
    rec = device_pending(backend, origin)
    if not _same_server(rec.get("server"), found):
        return DEVICE_NONE, 0       # the code of another MCP server of the host goes to no endpoint of this one (#218)
    code, client_id, scope = rec.get("device_code"), rec.get("client_id"), rec.get("scope")
    # the scope the code was asked for: this discovery's, or the same less the name scope (a gateway that refused it)
    if not isinstance(code, str) or not isinstance(client_id, str) or not isinstance(scope, str) \
            or not scope.split() or not set(scope.split()) <= set(found["scope"].split()):
        return DEVICE_NONE, 0
    if _spent_by_login(backend, origin, code):
        # #155: the login of this code is stored, and the store kept the spent code (it refused to drop it). The login
        # is the answer; the code is never asked again (invalid_grant) and never read as expired
        try:
            device_forget(backend, origin, wait=min(STEP_LOCK_WAIT, max(0.05, deadline - time.monotonic())),
                          code=code)
        except (RuntimeError, OSError):
            pass
        return DEVICE_DONE, 0
    now = time.time()
    if not waiting(rec, now):
        raise _device_end(backend, origin, "the code expired before the consent came", STEP_LOCK_WAIT,
                          keep_client=True, code=code)
    nxt = rec.get("next") if isinstance(rec.get("next"), (int, float)) else 0
    if now < nxt:
        return DEVICE_WAIT, int(nxt - now) + 1
    if deadline - time.monotonic() < POLL_RESERVE:
        return DEVICE_WAIT, 0
    interval = _whole(rec.get("interval"), DEVICE_INTERVAL)
    try:
        # the next ask waits the interval from now, also when this answer is lost (RFC 8628 3.5); and the store must be
        # writable before the one-time code is spent
        if not _device_update(backend, origin, code, {"next": now + interval}, STEP_LOCK_WAIT):
            return DEVICE_WAIT, 0                       # a parallel step ended this code meanwhile: ask nothing
    except LockTimeout:
        return DEVICE_WAIT, 0
    if deadline - time.monotonic() < AFTER_ANSWER + 0.5:
        # the lock wait took the time of the request: nothing was asked, so the next step may ask at once
        try:
            _device_update(backend, origin, code, {"next": nxt}, STEP_LOCK_WAIT)
        except LockTimeout:
            pass
        return DEVICE_WAIT, 0
    try:
        status, data, _retry = _post_form(cfg, found["token"], {"grant_type": DEVICE_GRANT, "device_code": code,
                                                                "client_id": client_id}, deadline - AFTER_ANSWER)
    except Refused as exc:
        if getattr(exc, "unsent", False):
            try:
                _device_update(backend, origin, code, {"next": nxt}, STEP_LOCK_WAIT)    # nothing asked: no interval
            except LockTimeout:
                pass
        raise
    if status == 200:
        # the gateway spent the code: whatever comes next, it is gone
        if not (isinstance(data.get("access_token"), str) and isinstance(data.get("refresh_token"), str)):
            raise _device_end(backend, origin, "the gateway gave no refresh token, which this login needs",
                              STEP_LOCK_WAIT, keep_client=True, code=code)
        try:
            _store_login(backend, {**found, "scope": scope}, client_id, data, STEP_LOCK_WAIT, STEP_LOCK_WAIT,
                         device_code=code)
        except LockTimeout:
            # the gateway spent the code, so this pair is the only one: wait once more with the rest of the step (less
            # the time of the write), split over the two locks; else the next step ends the code (invalid_grant)
            rest = (deadline - time.monotonic() - STORE_WRITE_S) / 2
            try:
                if rest < 0.1:
                    raise LockTimeout("no time left in this step")
                _store_login(backend, {**found, "scope": scope}, client_id, data, rest, rest, device_code=code)
            except LockTimeout:
                raise Refused("the store of this computer was busy, so the login could not be kept") from None
        try:
            # only the time left in the step: the parent ends the run soon after the deadline
            device_forget(backend, origin, wait=min(STEP_LOCK_WAIT, max(0.05, deadline - time.monotonic())),
                          code=code)
        except (RuntimeError, OSError):
            # a busy lock, a refused delete or no answer (#155): the login is kept, and only the spent code stays,
            # which the next ask ends (invalid_grant); never an error in place of a login that worked
            pass
        return DEVICE_DONE, 0
    # an OAuth answer is a 400 (RFC 8628 3.5, RFC 6749 5.2; invalid_client may be a 401); any other status is no
    # answer about the code (a proxy's 502 with an error field of its own), and the code still waits
    error = data.get("error") if status == 400 or (status == 401 and data.get("error") == "invalid_client") else None
    if error in ("authorization_pending", "slow_down"):
        if error == "slow_down":
            # RFC 8628 3.5: each slow_down adds 5 seconds; the gateway stops at 60 s, a longer interval it gave stays
            interval = max(interval, min(interval + 5, DEVICE_INTERVAL_MAX))
        # only into the same code: a parallel step may have ended it meanwhile (a login, a new code)
        _device_update(backend, origin, code, {"interval": interval, "next": time.time() + interval}, STEP_LOCK_WAIT)
        return DEVICE_WAIT, interval
    if error == "access_denied":
        raise _device_end(backend, origin, "you declined the consent", STEP_LOCK_WAIT, keep_client=True, code=code)
    if error == "expired_token":
        raise _device_end(backend, origin, "the code expired before the consent came", STEP_LOCK_WAIT,
                          keep_client=True, code=code)
    if error == "invalid_scope":
        # the person may not use a scope (the name service): the next code asks without it, as login() does
        err = _device_end(backend, origin, "the gateway refused a scope of this login (invalid_scope)", STEP_LOCK_WAIT,
                          keep_client=True, drop_ner=True, code=code)
        err.scope_refused = True
        raise err
    if error in _TOKEN_ERRORS:
        # only a refused client needs a new registration; after any other error (a spent or unknown code,
        # invalid_grant) the next code is asked with the same client
        raise _device_end(backend, origin, f"the gateway gave no token (HTTP {status}, {error})", STEP_LOCK_WAIT,
                          keep_client=error not in ("invalid_client", "unauthorized_client"), code=code)
    return DEVICE_RETRY, status


# the time of one ask of the background poller (device_wait): a request and its store writes, with room to spare
DEVICE_WAIT_STEP_S = 20.0
# how long the step waits for the poller's word that it holds the lock or that a live poller holds it, when the step
# has that time left (a slow start of Python in the VM)
POLLER_ACK_S = 2.0


def _code_waits(backend, found: dict, now: float) -> bool | None:
    """Whether the store holds a code for this gateway that still waits for the consent and that device_poll asks for
    (its scope is part of the scope of `found`). None when the store cannot be read now."""
    try:
        rec = device_pending(backend, found["origin"])
    except (RuntimeError, OSError):
        return None
    scope = rec.get("scope")
    return waiting(rec, now) and _same_server(rec.get("server"), found) and isinstance(scope, str) \
        and bool(scope.split()) \
        and set(scope.split()) <= set(found["scope"].split())


def _code_end(backend, found: dict, seen: dict, now: float) -> float:
    """The time until which the poller asks for the code in the store: its expiry plus one interval, and never more
    than DEVICE_EXPIRES_MAX after the poller first saw that code. 0 for no code or a store that cannot be read."""
    try:
        rec = device_pending(backend, found["origin"])
    except (RuntimeError, OSError):
        return 0.0
    code, exp = rec.get("device_code"), rec.get("expires")
    if not isinstance(code, str) or isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return 0.0
    first = seen.setdefault(_code_digest(code), now)
    return min(exp, first + DEVICE_EXPIRES_MAX) + min(_whole(rec.get("interval"), DEVICE_INTERVAL), DEVICE_INTERVAL_CAP)


def device_wait(cfg: dict, backend, found: dict, sleep=time.sleep, clock=time.time) -> str:
    """Ask at the gateway's interval whether the person gave the consent for the code that waits (device_poll), for
    the background poller of a Cowork task (cli.device_poller_main). Each round reads the code in the store again, so
    the poller adopts a code that a later typed step stored, and it asks until the end of the newest code (_code_end).
    DEVICE_DONE with the login stored; DEVICE_NONE when no code waits; "ended" when the code ended (declined, expired,
    refused) and no other code waits, or at the end of the code. An unreachable gateway, a busy store or a store
    error of a moment waits one interval and asks again. It never starts a code."""
    from .vault import LockTimeout
    seen: dict = {}
    stop = clock() + DEVICE_INTERVAL            # a store that cannot be read at the start: one more ask, no more
    while True:
        try:
            state, n = device_poll(cfg, backend, found, time.monotonic() + DEVICE_WAIT_STEP_S)
        except LockTimeout:
            state, n = DEVICE_WAIT, 0
        except Refused:
            state, n = "ended", 0
        except (RuntimeError, OSError):
            state, n = DEVICE_RETRY, 0          # the store refused a read or a write now: ask again
        if state == DEVICE_DONE:
            return state
        if state in ("ended", DEVICE_NONE):
            # the code in the store decides: an unreachable gateway leaves it, and a typed step may store a new one
            if _code_waits(backend, found, clock()) is False:
                return state
            state, n = DEVICE_RETRY, 0
        stop = max(stop, _code_end(backend, found, seen, clock()))
        if clock() >= stop:
            return "ended"
        if state == DEVICE_WAIT and n > 0:
            sleep(n)
        elif state == DEVICE_RETRY:
            sleep(DEVICE_INTERVAL)
        else:
            sleep(1)


def _poller_lock_path(origin: str):
    from .vault import HOME
    return HOME / f"sref-poller-{hashlib.sha256(origin.encode()).hexdigest()[:16]}.lock"


def poller_lock(origin: str):
    """The lock of the poller of this origin: an flock on a file in the maisecrets home, which the kernel frees when
    the process ends. The open file descriptor while this process holds it, None while another one holds it. Raises
    OSError or ImportError where no such lock is possible (no fcntl, no home)."""
    import fcntl
    import os
    fd = os.open(_poller_lock_path(origin), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except OSError:
        os.close(fd)
        raise
    return fd


def poller_alive(origin: str) -> bool:
    """Whether a live poller holds the lock of this origin."""
    import os
    try:
        fd = poller_lock(origin)
    except (OSError, ImportError):
        return False
    if fd is None:
        return True
    os.close(fd)
    return False


# the background poller of a device code in Cowork (cli.device_poller_main): it runs in its own session, so the end of
# the step's run does not end it; after its word on stdout it holds no pipe of the step
_POLLER = ("import sys; sys.path.insert(0, sys.argv[1]); from maisecrets import cli; "
           "sys.exit(cli.device_poller_main())")


# the background discovery of a Cowork login step whose own discovery ran out of time (cli.background_discovery_main)
DISCOVERY_BG_S = 20.0
_DISCOVERER = ("import sys; sys.path.insert(0, sys.argv[1]); from maisecrets import cli; "
               "sys.exit(cli.background_discovery_main())")


def start_background_discovery(mcp_url: str) -> bool:
    """Start one discovery of this MCP address in the background (a Python child in its own session, no pipe of the
    step kept): it keeps the record in the cache that the next login step reads. The address goes on stdin. True when
    the child started."""
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        child = subprocess.Popen([sys.executable, "-c", _DISCOVERER, root], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
                                 start_new_session=True, env={**os.environ, "PYTHONUTF8": "1"})
        child.stdin.write(mcp_url.encode("utf-8"))
        child.stdin.close()
    except (OSError, ValueError):
        return False
    return True


def start_device_poller(found: dict, wait: float = POLLER_ACK_S) -> bool:
    """Start the background poller for the code that waits at the origin of `found` (a Python child that runs
    device_wait). The record goes on stdin, never on the command line. True only when the child says within `wait`
    seconds that it holds the poller lock ("ok") or that a live poller holds it and asks for the code in the store
    ("held"); False otherwise: the answer then names the command to send again."""
    import os
    import select
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        child = subprocess.Popen([sys.executable, "-c", _POLLER, root], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
                                 start_new_session=True, env={**os.environ, "PYTHONUTF8": "1"})
        child.stdin.write(json.dumps(found).encode("utf-8"))
        child.stdin.close()
        try:
            ready, _, _ = select.select([child.stdout], [], [], max(0.0, wait))
            word = os.read(child.stdout.fileno(), 8) if ready else b""
        finally:
            child.stdout.close()
    except (OSError, ValueError, TypeError):
        return False
    return word in (b"ok", b"held")
