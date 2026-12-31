"""The gateway of /maisecrets sref login as the source of names for tool results (#33, ai-gateway #1819).

/maisecrets ner gateway URL sets the source: `remote_detector` gets {"gateway": <origin>, "url": <origin>,
"allow_network": true}. At each tool result, from_config() asks here for the gateway's name endpoint (its protected
resource metadata names `ner_endpoint`, `ner_scope`, `ner_max_chars`, and since #105 `ner_pieces`, `ner_deadline_ms`
and `ner_parallel`; kept for an hour in ner-gateway.json, never a token; /maisecrets sref uses an older record of
the same MCP URL when the gateway does not answer) and for an access token of the login (sref_client, refreshed
under its lock). The login must hold the name scope. One login asks for every scope the gateway offers
(sref_client.discover), so this source needs no second consent; a login of 0.9.24 or older, or one made while the
gateway offered no name detection, needs one new consent (NO_SCOPE). A typed prompt goes to this source too, as to
any source that is set (C30a: remote_layer.prompt_names); the rules' findings and the stored values go there as
filler, as for a tool result.
"""
from __future__ import annotations

import json
import time

from .vault import HOME

CACHE = HOME / "ner-gateway.json"
CACHE_S = 3600
# a request waits this long by default: the gateway's round trip and its own lookups (#1819: 5 s deadline there);
# the person's timeout_ms of this source wins. Measured: p95 600 ms with 8 sessions at once, and 2 of 45 requests
# over 2 s (README "Names from a service")
DEFAULT_TIMEOUT_MS = 3000
# #105, ai-gateway #2141 slice 4: `ner_pieces` true lets a text over max_chars go in pieces (each one counts against
# the person's quota); `ner_deadline_ms` is the gateway's longest time from the arrival of a request to its answer
# (a 504 at the latest; about 5,400 ms). A request then waits that plus DEADLINE_MARGIN_MS for the network, so the
# client sees the 504 and does not close the connection while the service still works for it. Any other value is
# ignored
DEADLINE_MS_MIN, DEADLINE_MS_MAX = 500, 60000
DEADLINE_MARGIN_MS = 500


def takes_pieces(v) -> bool:
    """Only a JSON true: a string "true" or a number is no switch."""
    return v is True


# #105: `ner_parallel` is how many requests of one person's text the gateway takes at once (its slots serve all
# persons together, so more than it says gives `busy` and spends the quota). No field, or any other value than an
# integer: 1, one piece after the other; never more than remote.PARALLEL_MAX
PARALLEL_DEFAULT = 1


def parallel_of(v) -> int:
    """The pieces of one text the gateway takes at once: an integer clamped to 1..PARALLEL_MAX, else 1 (a JSON true
    clamps to 1 as well)."""
    from .detection.remote import PARALLEL_MAX
    if isinstance(v, int):
        return max(1, min(PARALLEL_MAX, v))
    return PARALLEL_DEFAULT


def deadline_ms_of(v) -> int | None:
    """The gateway's wait for one request in ms: an integer in DEADLINE_MS_MIN..DEADLINE_MS_MAX, else None."""
    if isinstance(v, int) and not isinstance(v, bool) and DEADLINE_MS_MIN <= v <= DEADLINE_MS_MAX:
        return v
    return None
# the reason for a login without the name scope: it says why one new consent is needed
NO_SCOPE = ("the login lacks the name scope: a login of maisecrets 0.9.24 or older, or one made while the gateway "
            "offered no name detection, did not ask for it; the person runs /maisecrets sref login once more and "
            "gives one new consent")
# why the last detector() of this process gave none, as a cause of ner_health.CAUSES ("" when it gave one)
LAST = {"cause": ""}


def _enter(step: str) -> None:
    """The setup goes on to `step`: the step before it gets its time in LAST["ms"] (#207)."""
    now = time.monotonic()
    if LAST.get("step") and LAST.get("began") is not None:
        LAST.setdefault("ms", {})[LAST["step"]] = (now - LAST["began"]) * 1000
    LAST["step"], LAST["began"] = step, now


def slowest() -> str:
    """The step of the last setup that took the most time, the running one counted to now; "" without one. A step
    that ended the setup at once is not the one that used the time (Gate B of #207)."""
    times = dict(LAST.get("ms") or {})
    if LAST.get("step") and LAST.get("began") is not None:
        times[LAST["step"]] = (time.monotonic() - LAST["began"]) * 1000
    times.pop("ready", None)
    return max(times, key=times.get) if times else ""


def origin_of(conf) -> str:
    """The gateway origin the setting names, or ""."""
    return str(conf.get("gateway") or "") if isinstance(conf, dict) else ""


def _record(origin: str) -> dict | None:
    try:
        data = json.loads(CACHE.read_text(encoding="utf-8"))
        rec = data.get(origin) if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) and isinstance(rec.get("found"), dict) else None


def _cached(origin: str, url: str | None = None) -> dict | None:
    """The discovery of `origin` while it is fresh. With `url`: only a record of that MCP URL (or of an older version,
    which kept no URL)."""
    rec = _record(origin)
    if rec is None or url is not None and rec.get("url") not in (None, url):
        return None
    try:
        age = time.time() - float(rec.get("at") or 0)
    except (TypeError, ValueError):
        return None
    return rec["found"] if age < CACHE_S else None


def last_good(origin: str, url: str, keep: float) -> tuple | None:
    """(found, time) of the last successful discovery of this MCP URL when it is younger than `keep` seconds, else
    None. The caller checks the endpoints again (sref_client.discover_typed): the file is not proof."""
    rec = _record(origin)
    if rec is None or rec.get("url") != url:
        return None
    try:
        at = float(rec.get("at"))
    except (TypeError, ValueError):
        return None
    return (rec["found"], at) if 0 <= time.time() - at < keep else None


def _keep(origin: str, found: dict, url: str | None = None) -> None:
    try:
        data = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
        data = data if isinstance(data, dict) else {}
        data[origin] = {"at": time.time(), "found": found, **({"url": url} if url else {})}
        HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(data), encoding="utf-8")
    except (OSError, ValueError, TypeError):
        pass


def found_for(cfg: dict, origin: str, url: str, deadline: float) -> dict | None:
    """The discovery of the gateway at `url` (sref_client.discover), from the cache while it is fresh."""
    from . import sref_client
    got = _cached(origin, url)
    if got is not None and isinstance(got.get("ner"), dict) and not {"pieces", "parallel"} <= set(got["ner"]):
        got = None      # a record of a version before #105 knows no ner_pieces or ner_parallel: ask the gateway again
    if got is not None and "path" not in got:
        got = None      # nor one before #218 the path of its MCP URL: its login would read as another server's
    if got is None:
        got = sref_client.discover(cfg, url, deadline)
        if got:
            _keep(origin, got, url)
            sref_client.clear_unreachable(origin)       # the gateway answered (#133)
    return got


def status(cfg: dict, conf: dict) -> tuple:
    """(the status document of the gateway's name service, "") or (None, why there is none): GET ner_status_endpoint
    with the token of the login. Numbers only: the load of the service, whether the one client slot is free, and the
    person's quota in the current minute."""
    import json
    from . import sref_client
    from .vault import make_backend
    origin = origin_of(conf)
    deadline = time.monotonic() + 3.0
    found = found_for(cfg, origin, str(conf.get("gateway_url") or origin), deadline)
    if found and found.get("ner") and "status" not in found["ner"]:
        # a cache of a version before the status endpoint: ask the gateway again, not in an hour
        CACHE.unlink(missing_ok=True)
        found = found_for(cfg, origin, str(conf.get("gateway_url") or origin), deadline)
    url = ((found or {}).get("ner") or {}).get("status")
    if not url:
        return None, "the gateway names no status endpoint"
    try:
        token = sref_client._access(cfg, make_backend(cfg), found, deadline)
        code, headers, body = sref_client._request(cfg, "GET", url, {"Accept": "application/json",
                                                                    "Authorization": "Bearer " + token}, None, deadline)
    except sref_client.Refused as exc:
        return None, str(exc)
    except Exception as exc:  # noqa: BLE001 - the status is a help, never an error of the source
        return None, type(exc).__name__
    if code != 200:
        return None, f"the status endpoint answers HTTP {code}"
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeError):
        return None, "the status endpoint gives no answer it can read"
    return (doc, "") if isinstance(doc, dict) else (None, "the status endpoint gives no answer it can read")


def _int(v):
    # Infinity and 1e999 parse as JSON numbers; int() of them raises (Gate A)
    import math
    ok = isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0
    return int(v) if ok else None


def status_line(doc) -> str:
    """One line for /maisecrets ner from the status document."""
    if not isinstance(doc, dict):
        return "load: no load data"
    parts = []
    svc = doc.get("service") if isinstance(doc.get("service"), dict) else None
    if svc and _int(svc.get("workers")):
        share = svc.get("in_use_share")
        used = (f", {share * 100:.0f} % in use" if isinstance(share, (int, float)) and not isinstance(share, bool)
                and 0 <= share <= 1 else "")
        parts.append(f"{_int(svc['workers'])} workers{used}")
        if _int(svc.get("waiting_requests")) is not None:
            parts.append(f"{_int(svc['waiting_requests'])} waiting")
    path = doc.get("client_path") if isinstance(doc.get("client_path"), dict) else {}
    if path.get("free") is False:
        parts.append("the client slot is busy now (a text is answered busy)")
    q = doc.get("quota") if isinstance(doc.get("quota"), dict) else {}
    left, per = _int(q.get("requests_left")), _int(q.get("requests_per_minute"))
    cleft, cper = _int(q.get("chars_left")), _int(q.get("chars_per_minute"))
    if left is not None and per:
        parts.append(f"your quota this minute: {left} of {per} requests"
                     + (f", {cleft:,} of {cper:,} characters" if cleft is not None and cper else ""))
    return ("load: " + "; ".join(parts)) if parts else "load: no load data"


def detector(cfg: dict, conf: dict, make, deadline: float | None = None) -> tuple:
    """(RemoteDetector or None, why not). `make(url, token, max_chars, pieces=, deadline_ms=, parallel=)` builds the
    detector with the person's tuning and what the gateway announces.
    No login, no name endpoint or a login without the name scope: no detector, and the rules alone, with the reason.
    `deadline`: the end of the whole prompt wait (remote_layer.prompt_names); the discovery and the token take their
    time from it, and the request gets what is left. Without one (a tool result) they take up to 2 s."""
    from . import sref_client
    from .vault import make_backend
    origin = origin_of(conf)
    LAST.update(cause="", step="", began=None, ms={})
    _enter("discovery")             # the time of each step; a check that ran out of time names the slowest (#207)
    if deadline is None:
        deadline = time.monotonic() + 2.0
    found = found_for(cfg, origin, str(conf.get("gateway_url") or origin), deadline)
    if not found:
        # "offers no name detection" only for a discovery document that was read; a failed read has its own cause
        why = sref_client.DISCOVERY.get("why")
        LAST["cause"] = {"absent": "no_ner", "timeout": "slow", "network": "unreachable", "http": "no_answer"}.get(
            why, "other")
        if why == "network" and sref_client.DISCOVERY.get("cert"):
            LAST["cause"] = "no_answer"                   # a refused certificate does not pass by itself
        elif why == "network":
            sref_client.note_unreachable(origin)          # #133: no connection; the status says since when
        if LAST["cause"] != "no_ner":
            return None, f"the discovery of {origin} failed ({why or 'no usable answer'})"
    if not found or not found.get("ner"):
        LAST["cause"] = "no_ner"
        return None, f"{origin} names no name detection (the gateway's admin switch may be off)"
    backend = make_backend(cfg)
    _enter("login")
    try:
        rec = sref_client._load_or_refuse(backend, origin, deadline)
    except sref_client.StoreUnreadable as exc:
        # #76, #133: a locked keychain or a timeout is no "no login": the rules alone for now, and the next call
        # reads the store again
        LAST["cause"] = "store"
        return None, str(exc)
    if not rec.get("refresh"):
        from .ner_health import ended_cause
        LAST["cause"] = ended_cause(origin)
        return None, f"maisecrets is not logged in at {origin}; the person runs /maisecrets sref login"
    if found["ner"]["scope"] not in str(rec.get("scope") or "").split():
        LAST["cause"] = "no_scope"
        return None, NO_SCOPE
    _enter("token")
    try:
        token = sref_client._access(cfg, backend, found, deadline)
    except sref_client.Refused as exc:
        from .ner_health import ended_cause
        # a renewal that ended the login marked why before it raised: invalid_grant or a renewal that did not finish
        LAST["cause"] = ("slow" if isinstance(exc, sref_client.Renewing) else
                         "unreachable" if isinstance(exc, sref_client.Unreachable) else
                         "store" if isinstance(exc, sref_client.StoreUnreadable) else
                         (ended_cause(origin) if sref_client.ended(origin) else "login_ended")
                         if isinstance(exc, sref_client._Revoked) else
                         "no_login" if "not logged in" in str(exc) else "other")
        return None, str(exc)
    # the cached record is checked again: a file of an older version has no such field, one edited by hand no other
    ner = found["ner"]
    _enter("ready")
    return make(ner["endpoint"], token, int(ner.get("max_chars") or 20000), pieces=takes_pieces(ner.get("pieces")),
                deadline_ms=deadline_ms_of(ner.get("deadline_ms")), parallel=parallel_of(ner.get("parallel"))), ""
