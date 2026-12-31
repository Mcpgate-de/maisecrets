"""The remote detector in the plugin (setting `remote_detector`; docs/DETECTION.md, "A remote detector"). Off
unless the setting names a URL. Tool results here, and a typed prompt through the mod's rewrite in Claude Code
(hooks._prompt_names): a name never blocks a prompt.

One request per hook call. A tool result is many strings (a JSON result is walked leaf by leaf), and a request per
string let one call wait 1.6 s against a budget of 0.3 s in the NER experiment (docs/NER-EXPERIMENT.md, B5). So
before the walk, `prepare` scans each string with the rules, joins the strings into one text, asks the service once
within `timeout_ms`, and hands each string its spans back. The walk then takes the findings from here and scans
nothing twice.

A finding of the service is stored like any other, so its placeholder resolves, but it is weak (vault.is_weak): it is
masked where the model found it and never hunted in other texts. A false name such as "Build" then costs one mask.
"""
from __future__ import annotations

import bisect
import contextlib
import math
import re
import time
from dataclasses import replace

from .detection import remote

SEPARATOR = "\n\n"       # between the strings of one tool result: a line break ends a name for the model
# The wait for a tool result grows with its length (#1764): a fixed 300 ms let the service answer for almost no tool
# result above 2,000 characters on a laptop (ner.log of one day: 94 % of 2k to 10k went to the rules alone).
# wait = timeout_ms + SAFETY * rate * characters / 1000, at most max_timeout_ms. The rate (ms per 1,000 characters) is
# the one this computer showed in its last answers; until it has RATE_MIN of them, DEFAULT_RATE, measured on the
# reference host (docs/NER-EXPERIMENT.md, "The wait grows with the text").
DEFAULT_RATE = 60.0      # netcup RS 2000 G12 (AMD EPYC 9645, Zen 5), --cpus 4 --memory 1536m: 54 to 64, median 57
SAFETY = 1.5
MAX_TIMEOUT_MS = 3000    # the default cap; the setting may raise it to 5,000 (the hook's watchdog is 16 s)
# In a hook (#105, B8) a tool result waits from the start of the hook's watchdog: min(TOOL_WAIT_MAX_S, the larger of
# half the watchdog and the watchdog less TOOL_WORK_S), less a reserve for the work after the name check (the
# redaction, a store for each new name). The reserve is the time the rules' scan of this result took, at least
# RESERVE_MIN_S: the walk after the check goes over the same text. The watchdog must never fire because of the name
# check. With the 16 s of PostToolUse that is 10 s, and 6 s stay for that work: the whole hook without a name service
# took at most 1.0 s for 100,000 characters on an M-series laptop and 0.63 s on the reference host (AMD EPYC 9645),
# 2026-11-25, so a computer 6 times slower still fits. On a slower one the watchdog fires and the whole result is
# withheld (fail closed) instead of a rest. 8 s left 5 % of the results of 60,000 to 100,000 characters a rest against
# the gateway at the field peak (bench/ner/load.py on the reference host, 2026-11-25).
TOOL_WAIT_MAX_S = 10.0
TOOL_WORK_S = 6.0
RESERVE_MIN_S = 0.5
RATE_SAMPLES, RATE_MIN, RATE_MIN_CHARS = 40, 5, 500


def from_config(cfg: dict, fallback: bool = False, deadline: float | None = None) -> tuple:
    """(RemoteDetector or None, the reason it is not used, or ""). A setting it cannot use leaves the rules alone.
    fallback: the detector of the setting's `fallback` (/maisecrets ner fallback url URL), with the tuning keys of the
    setting itself. `deadline`: the end of a prompt's whole wait, which the gateway's discovery and token share."""
    conf = cfg.get("remote_detector") or {}
    if not isinstance(conf, dict) or not conf.get("url"):
        return None, ""
    if fallback:
        fb = conf.get("fallback")
        if not isinstance(fb, dict) or not fb.get("url"):
            return None, ""
        conf = {**{k: v for k, v in conf.items() if k not in ("url", "allow_network", "format", "mask", "fallback")},
                **fb}
    url = str(conf["url"])
    gateway = bool(conf.get("gateway")) and not fallback
    if gateway and conf.get("allow_network") is not True:
        return None, "the gateway is on the network, and this setting has no allow_network"
    if gateway:
        from .ner_gateway import DEFAULT_TIMEOUT_MS
    ms = conf.get("timeout_ms", DEFAULT_TIMEOUT_MS if gateway else 300)
    try:
        ms = float(ms) if isinstance(ms, (int, float)) and not isinstance(ms, bool) else math.nan
    except OverflowError:
        ms = math.inf
    if not math.isfinite(ms):
        return None, "timeout_ms is no number of milliseconds"
    # the filler costs names (21 of 2,482 on the V3 samples, docs/NER-EXPERIMENT.md "The remote path"), so a service
    # on this computer may read the rules' findings as they are; any other host always gets the filler
    mask = conf.get("mask") is not False or not remote.is_local(url)
    # the container maisecrets started proves its secret before each text (#1699); only `run.sh ner start` records one
    secret = _stored_secret(cfg, url) if remote.is_local(url) else ""
    if gateway:
        from . import ner_gateway

        def make(endpoint: str, token: str, max_chars: int, pieces: bool = False, deadline_ms: int | None = None,
                 parallel: int = 1):
            # one request waits the person's timeout_ms; without one, the gateway's own deadline plus a margin (it
            # answers 504 then, ai-gateway #2141), never above the hook's budget for a tool result; else 3,000 ms
            wait = (min(ms, 5000) if "timeout_ms" in conf or deadline_ms is None else
                    min(deadline_ms + ner_gateway.DEADLINE_MARGIN_MS, TOOL_WAIT_MAX_S * 1000))
            det = remote.RemoteDetector(
                endpoint, format="hf", classes=conf.get("classes"), min_score=conf.get("min_score"),
                timeout=wait / 1000, max_chars=min(int(conf.get("max_chars", max_chars)), max_chars),
                language=str(conf.get("language", "en")), allow_network=True, mask=True,
                ask_labels=conf.get("ask_labels") is True, private_http_only=True, token=token,
                cafile=str(cfg.get("client_vault_cafile") or ""),
                # a long text in pieces spends the person's quota of the minute at the gateway: only when the
                # gateway admits them (`ner_pieces`, ai-gateway #2141 slice 4); else a text over max_chars stays
                # too_long there. Its pieces go at once only as far as it says (`ner_parallel`, 1 without it)
                pieces=bool(pieces), parallel=parallel)
            det.gateway_deadline_ms = deadline_ms      # /maisecrets ner names it when timeout_ms replaces it
            return det
        try:
            return ner_gateway.detector(cfg, conf, make, deadline)
        except (ValueError, TypeError, AttributeError, OSError) as exc:
            return None, str(exc)
    try:
        return remote.RemoteDetector(
            url, format=str(conf.get("format", "hf")), model=str(conf.get("model", "")),
            classes=conf.get("classes"), min_score=conf.get("min_score"),
            # at most 5 s: the hook's watchdog is 16 s, and the rules' scan of a large result needs its share
            timeout=min(ms, 5000) / 1000, max_chars=int(conf.get("max_chars", 20000)),
            language=str(conf.get("language", "en")), allow_network=conf.get("allow_network") is True,
            mask=mask, ask_labels=conf.get("ask_labels") is True, private_http_only=True, secret=secret,
            # pieces only where the text stays on this computer (the url source and the fallback alike); a service
            # on the network may count each piece against a quota, as the gateway does
            pieces=remote.is_local(url),
            # a service on this computer takes PARALLEL_MAX pieces of one text at once (#105: a result of 100,000
            # characters in pieces one after the other does not fit the hook's wait)
            parallel=remote.PARALLEL_MAX if remote.is_local(url) else 1), ""
    except (ValueError, TypeError, AttributeError) as exc:
        return None, str(exc)


def _stored_secret(cfg: dict, url: str) -> str:
    """The secret `run.sh ner start` kept for this endpoint, or "" (a container started by hand: no check)."""
    from . import ner_secret
    ep = ner_secret.endpoint(url)
    # the store is asked only when `run.sh ner start` recorded a container here: a keychain read for each tool result
    # of every person who started the container by hand (or of none) would cost time for nothing
    if not ep or not ner_secret.container_of(ep):
        return ""
    from .vault import make_backend
    secret = ner_secret.secret_of(make_backend(cfg), ep)
    if not secret:
        # a container is recorded but its secret is gone or cannot be read: closed, not open. A fresh random secret
        # that no listener knows makes every proof fail, so no text goes out (codex review of #1699)
        import secrets
        return secrets.token_urlsafe(32)
    return secret


class Layer:
    """The findings of the strings of one tool result: the rules' (as `scan` gave them) and the service's."""

    def __init__(self, found: dict, status: remote.RemoteStatus, long: bool = False, at: dict | None = None,
                 cut: bool = False, held: dict | None = None):
        # long: the text went in more than one piece (#105). at: the offset of each string in the joined text. cut:
        # `unavailable: withhold` and a rest a service that takes pieces did not check (partial, or a text in pieces
        # whose first piece failed): the walk withholds the rest of each string (tool_withhold.cut, #105 B9). held:
        # the (start, end) of the stored values in each string, which a cut never splits
        self.found, self.status, self.long, self.at, self.cut = found, status, long, at or {}, cut
        self.held = held or {}
        self.whole = False       # a partial result withheld whole: a rest would touch a string of its shape
        # a long text whose pieces stopped at `rate_limited` (the person's quota of the minute is spent): as a
        # too_long text, the rules and the line, never cut or withheld for it (#105 review)
        self.quota = False
        self.asked = True        # False: no string to send, so no service was asked (#132: not "checked again")

    def matches(self, text: str, scan) -> list:
        got = self.found.get(text)
        return scan(text) if got is None else got

    def rest_of(self, text: str) -> int | None:
        """Where the unchecked rest of `text` starts (0: all of it), or None: no rest to withhold. A string the join
        did not hold is unchecked, unless it is blank (no name in it)."""
        if not self.cut or not text.strip():
            return None
        off = self.at.get(text)
        if off is None:
            return 0
        rest = self.status.checked_to - off if self.status.state == "partial" else 0
        return None if rest >= len(text) else max(0, rest)


def conf_of(cfg: dict) -> dict:
    conf = cfg.get("remote_detector")
    return conf if isinstance(conf, dict) else {}


def _number(v, default: float) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else default


def _rate_path():
    from .vault import HOME
    return HOME / "ner-rate.json"


def _samples() -> list:
    import json
    try:
        data = json.loads(_rate_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [s for s in data if isinstance(s, list) and len(s) == 2 and all(isinstance(x, (int, float)) for x in s)
            and s[0] >= RATE_MIN_CHARS and s[1] >= 0] if isinstance(data, list) else []


def rate() -> float:
    """ms per 1,000 characters on this computer: the 90th percentile of the last answers (a timeout counts with the
    time it waited, so a rate that was too low grows), or DEFAULT_RATE until there are RATE_MIN of them."""
    try:
        got = sorted(float(ms) * 1000 / float(chars) for chars, ms in _samples())
    except (ArithmeticError, ValueError):
        return DEFAULT_RATE      # a damaged file must not take the name service away (Fable review)
    if len(got) < RATE_MIN:
        return DEFAULT_RATE
    return got[min(len(got) - 1, int(len(got) * 0.9))]


def wait_ms(conf: dict, chars: int) -> float:
    """How long a tool result of `chars` characters waits for the service: timeout_ms plus its share, at most the
    cap (max_timeout_ms, 3,000 by default, never above 5,000), never below timeout_ms."""
    base = min(max(_number(conf.get("timeout_ms"), 300.0), 0.0), 5000.0)
    cap = min(max(_number(conf.get("max_timeout_ms"), MAX_TIMEOUT_MS), base), 5000.0)
    return min(cap, base + SAFETY * rate() * chars / 1000)


def note_rate(chars: int, status) -> None:
    """One sample of this computer's rate: an answer with its time, or a timeout with the time it waited."""
    if chars < RATE_MIN_CHARS or not (status.available or status.reason == "timeout") or status.ms <= 0:
        return
    import json
    from .vault import atomic_write
    try:
        samples = (_samples() + [[chars, round(status.ms, 1)]])[-RATE_SAMPLES:]
        atomic_write(_rate_path(), json.dumps(samples))
    except OSError:
        pass                 # the default rate and the old samples still give a wait


def tool_deadline(reserve_s: float) -> float | None:
    """The end of a tool result's wait for the name service in a hook: from the start of its watchdog,
    min(TOOL_WAIT_MAX_S, the larger of half the watchdog and the watchdog less TOOL_WORK_S), less `reserve_s` (at
    least RESERVE_MIN_S). None outside a hook."""
    from .vault import hook_window
    window = hook_window()
    if window is None:
        return None
    start, seconds = window
    return start + min(TOOL_WAIT_MAX_S, max(seconds / 2, seconds - TOOL_WORK_S)) - max(RESERVE_MIN_S, reserve_s)


def share(status) -> int:
    """The checked share of a `partial` status in whole percent, 1 to 99 (never 100 for a rest, never 0 for a check)."""
    total = getattr(status, "total", 0) or 0
    if total <= 0:
        return 0
    return max(1, min(99, int(100 * getattr(status, "checked_to", 0) / total)))


def prepare(*args, **kw) -> Layer | None:
    """_prepare, its time counted as the stage `names` of a hook (maisecrets/hook_stages.py, #120)."""
    from .hook_stages import timed
    with timed("names"):
        return _prepare(*args, **kw)


def _warm_connections() -> None:
    """The connection classes of the detector (and http.client), made before the clock of a request starts: since #129
    a hook process imports http.client only when a source is set, and its first request must not pay for it in its
    timeout, its rate sample or its log time (Gate B). A failure here is met again inside the request's guard. It runs
    inside the hook's watchdog; before #129 the same import ran at the start of the process, before the watchdog."""
    try:
        remote._define_connections()
    except BaseException:  # noqa: BLE001 - the request reports it, as ask() does
        pass


def _prepare(cfg: dict, strings: list, scan, protect=None, use_fallback: bool = True,
             kind: str = "tool", deadline: float | None = None, cache=None) -> Layer | None:
    """One request for all strings of a tool result. `scan(text)` gives the rules' findings of a string; `protect(text)`
    the (start, end) of the stored values in it, which go out as filler like the findings and take no name. None when
    no remote detector is set. A service that fails leaves each string with the rules' findings. When the service
    refuses the connection (not running) and the setting has a fallback, the fallback is asked once instead; a
    timeout, an HTTP error or a broken answer never switches (a busy laptop must not send text over the network).
    A prompt never goes to the fallback (use_fallback False). Each call adds a line to the NER log (ner_setup.log):
    time, source, kind, characters, names; never text. `deadline` (a prompt): one end for the setup of the source and
    the request; without it the request gets its own `timeout_ms` after the setup."""
    LAST_CONF["v"] = conf_of(cfg)
    from . import ner_gateway
    gw = bool(conf_of(cfg).get("gateway"))
    ner_gateway.LAST.update(step="", cause="", began=None, ms={})   # this call's own steps only (Gate A of #207)
    setup_began = time.monotonic()
    ner, why = from_config(cfg, deadline=deadline)
    setup_ms = (time.monotonic() - setup_began) * 1000
    # the setup ran out of time: the prompt's deadline passed while it ran, or the gateway's own wait of a tool result
    # (cause slow); never when the deadline had passed before it began. The step named is the one that used the most
    # time (Gate B of #207)
    began_in_time = deadline is None or setup_began < deadline
    passed = deadline is not None and time.monotonic() >= deadline
    setup_late = began_in_time and (passed or ner_gateway.LAST.get("cause") == "slow")
    late_step = ner_gateway.slowest() if gw and setup_late else ""
    if ner is None:
        if not why:
            return None                    # no source set: the rules alone, nothing to say
        # a source is set and cannot be asked (no login, no name scope, a discovery or a token that failed, a setting
        # it cannot use): the names are unchecked, as when the service gives no answer (Gate A of #33)
        from . import ner_setup
        found = {s: list(scan(s)) for s in dict.fromkeys(strings)}
        # a prompt whose wait ended during the discovery or the token: no answer in time, as for a slow service
        late = "timeout" if deadline is not None and time.monotonic() >= deadline else "setup"
        # the time the setup took, the step it stood in when the time ran out (only then), and the gateway's cause: a
        # 0 ms line told nothing about where the time went (#207)
        ner_setup.log("rules", kind, sum(len(s) for s in found), 0, why=late, ms=setup_ms, step=late_step,
                      cause=str(ner_gateway.LAST.get("cause") or "") if gw else "")
        return Layer(found, remote.RemoteStatus(state="unavailable", reason=late))
    from .detection.core import Match
    if any(s.strip() for s in strings):
        _warm_connections()              # only when a configured source may be asked (codex review)
    found: dict = {}
    pieces: list = []          # (text, offset in the joined text)
    at = 0
    scan_began = time.monotonic()
    # the short strings first (#105 review): the enums, MIME types, ids, urls and paths of a result's shape lie in
    # the first piece, so a rest is the end of a long text and a cut leaves the shape whole (tool_withhold.cut)
    for s in sorted(dict.fromkeys(strings), key=len):
        found[s] = list(scan(s))
        if s.strip():
            pieces.append((s, at))
            at += len(s) + len(SEPARATOR)
    if not pieces:
        empty = Layer(found, ner.status("ok"))
        empty.asked = False
        return empty
    joined = SEPARATOR.join(s for s, _ in pieces)
    from .detection.late_rules import LATE_IDS, ask_args, last
    # the private key parts go out as filler but keep no name out: they come after the answer, as before (#236)
    occupied = [(off + m.start, off + m.end) for s, off in pieces for m in found[s] if m.kind not in LATE_IDS]
    hidden = [(off + m.start, off + m.end) for s, off in pieces for m in found[s] if m.kind in LATE_IDS]
    # the stored values of each string: filler for the service, and no cut of a rest splits one (tool_withhold.cut)
    held = {s: list(protect(s) or ()) for s, _off in pieces} if protect is not None else {}
    occupied += [(off + a, off + b) for s, off in pieces for a, b in held.get(s, ())]
    # the share by length is the rate of the service on this computer; a gateway waits its own fixed time
    scaled = (kind == "tool" and conf_of(cfg).get("timeout_scales", True) is not False
              and not conf_of(cfg).get("gateway"))
    # more than one piece: the text with its escapes as characters is longer than the service takes (as ask() cuts)
    long = ner.pieces and len(joined) > ner.max_chars and len(remote.unescape_json(joined)[0]) > ner.max_chars
    if scaled:
        # the wait of one piece: each request of ask() waits at most this, a one-piece text as before 0.9.29
        ner.timeout = wait_ms(conf_of(cfg), min(len(joined), ner.max_chars)) / 1000
    if deadline is None and kind == "tool":
        # in a hook: the pieces of the text together end within the hook's budget (#105, B8); each still waits at
        # most its own wait, so a service that hangs holds a short result no longer than before
        deadline = tool_deadline(time.monotonic() - scan_began)
    asked_at = time.monotonic()
    asks = "prompt" if kind == "prompt" else "result"
    cached = {"cache": cache} if cache is not None and kind == "tool" else {}   # a detector of an older shape too
    occ, hide = ask_args(ner, occupied, hidden)   # `hide` only where ask() names it (else the call of the last release)
    spans, status = ner.ask(joined, occ, deadline if deadline is not None else asked_at + ner.timeout,
                            kind_for(cfg, ner, asks), **cached, **hide)
    if scaled:
        # a sample says how fast the service is: an answer of the whole text, or a timeout of a one-piece text that
        # its own wait ended. A timeout of the hook's budget or of a later piece says nothing of the rate, and nor
        # does a long text whose pieces went at once: its time is not the sum of its pieces (#105)
        budget = deadline is not None and deadline - asked_at < ner.timeout
        at_once = long and getattr(ner, "parallel", 1) > 1
        if (status.available and not at_once) or (not long and not budget and status.state == "unavailable"):
            if status.late:
                # the service refused at once what it cannot finish (#200): the sample is the whole wait. A few ms would
                # teach a fast service, a shorter wait and more refusals. No sample when the line cache answered a part:
                # the wait was for the whole text, the refusal for the few characters that were sent
                if status.late == len(joined):
                    note_rate(status.late, replace(status, ms=max(status.ms, ner.timeout * 1000)))
            else:
                note_rate(len(joined) - status.cached, status)
    source = "gateway" if conf_of(cfg).get("gateway") else ("local" if remote.is_local(ner.url) else "url")
    asked = ner
    # only a local service that nothing answers for (refused: not running) hands over: never a network primary, a
    # timeout, a name, TLS or a policy refusal (codex review of 0.8.7)
    if status.state == "unavailable" and status.reason == "refused" and use_fallback and source == "local":
        fb, _why = from_config(cfg, fallback=True)
        if fb is not None:
            occ, hide = ask_args(fb, occupied, hidden)
            spans, status = fb.ask(joined, occ, deadline if deadline is not None and kind == "tool" else
                                   time.monotonic() + fb.timeout, kind_for(cfg, fb, asks, fallback=True), **cached,
                                   **hide)
            source, asked = "fallback", fb
    from . import ner_setup
    partial = status.state == "partial"
    # a setup that used up the deadline left no time to ask: its own time and step, not the 0 ms of the ask (#207)
    no_time = setup_late and not status.available and not partial and status.ms < 1
    ner_setup.log(source if status.available or partial else "rules", kind, len(joined), len(spans),
                  why="" if status.available else (status.reason or status.state),
                  ms=setup_ms if no_time else status.ms, share=share(status) if partial else 0,
                  cached=status.cached, step=late_step if no_time else "",
                  # no answer: the setup's own time too, so a setup that took most of the wait shows (Gate B of #207)
                  setup=setup_ms if not status.available and not no_time else 0.0)
    starts = [off for _s, off in pieces]
    added: dict = {}
    # the allow list holds for the service's names as for the rules' findings: an exact value, never a part of one
    allowed = _allowed() if spans else frozenset()
    for a, b, type_, score in spans:
        i = bisect.bisect_right(starts, a) - 1
        if i >= 0:
            s, off = pieces[i]
            if b <= off + len(s) and s[a - off:b - off] not in allowed:   # a span over two strings: dropped
                added.setdefault(s, []).append(Match("remote:" + asked.format, type_, s[a - off:b - off], a - off,
                                                     b - off, score))
    for s, extra in added.items():
        parts = [m for m in found[s] if m.kind in LATE_IDS]
        found[s] = last(s, sorted([m for m in found[s] if m.kind not in LATE_IDS] + extra,
                                  key=lambda m: (m.start, m.end)), parts)
    # a prompt keeps the rules for its rest (C30: a name never blocks a prompt); a whole result whose short text got
    # no answer is withheld whole, as before (tool_withhold.with_unchecked_names). Only where the service could check
    # the text: a source without pieces (the gateway until ai-gateway #2141) keeps `too_long` as before 0.9.29, not
    # cut and not withheld, or each long result would be withheld whole
    # A long text whose first piece failed has no checked part: it is withheld whole like a short one
    # (tool_withhold.withheld knows the Read and Bash shapes); a cut of each string would replace the strings of the
    # shape too, and the client then sends the original (#105 review, BLOCKER)
    # A long text whose pieces stopped at `rate_limited` is a spent quota, not a service that failed: it keeps the
    # rules for its rest as a too_long text did before pieces, so a gateway that admits pieces does not withhold
    # each long result of a busy minute (#105 review, MEDIUM). ask() sends no further piece of that text
    quota = kind == "tool" and long and status.reason == "rate_limited"
    cut = (kind == "tool" and conf_of(cfg).get("unavailable") == "withhold" and status.state == "partial"
           and not quota)
    layer = Layer(found, status, long, {s: off for s, off in pieces}, cut, held)
    layer.quota = quota
    if cut and any(layer.rest_of(s) is not None and not _WORDS.search(s) for s, _off in pieces):
        # a rest would touch a string without white space (an enum, a MIME type, base64, a url, a path): its cut
        # breaks the shape, so the whole result is withheld instead (#105 review, HIGH)
        layer.cut, layer.whole = False, True
    return layer


_WORDS = re.compile(r"\s")

CACHE_DIR = "ner-cache"
_PRUNED = False
_CACHE_NAME = re.compile(r"[0-9a-f]{32}\.db(-journal)?")
CACHE_TTL = 86400.0


def cache_path(session: str):
    """The line cache file of a session: a hash of its id, so the file name tells nothing of the session."""
    import hashlib
    from .home import HOME
    return HOME / CACHE_DIR / (hashlib.sha256(session.encode("utf-8", "surrogatepass")).hexdigest()[:32] + ".db")


def session_cache(cfg: dict, session):
    """The line cache of this session (#192), or None: no session id, or `"line_cache": false` in the
    remote_detector setting. A new file removes the files of other sessions older than a day first (a session that
    crashed sends no SessionEnd)."""
    if not isinstance(session, str) or not session or conf_of(cfg).get("line_cache") is False:
        return None
    try:
        from .detection.line_cache import SqliteLineCache
        path = cache_path(session)
        global _PRUNED
        if not _PRUNED and not path.exists():
            _PRUNED = True                  # once per process: a session without a file lists the folder once
            prune_caches()
        return SqliteLineCache(path, ttl=CACHE_TTL)
    except Exception:  # noqa: BLE001 - no cache: the text goes whole, as before
        return None


def prune_caches(older_than: float = CACHE_TTL) -> int:
    """Removes the line cache files older than `older_than` seconds; the count removed."""
    from .home import HOME
    folder = HOME / CACHE_DIR
    removed = 0
    try:
        if folder.is_symlink() or not folder.is_dir():
            return 0                        # a link is followed nowhere: the cache only ever writes a real folder
        entries = list(folder.iterdir())
    except OSError:
        return 0
    now = time.time()
    for p in entries:
        try:
            if _CACHE_NAME.fullmatch(p.name) and now - p.lstat().st_mtime > older_than:
                p.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def drop_cache(session) -> bool:
    """The session ended: its line cache goes (hooks/dispatch.py session-end). False when a file of it stays."""
    if not isinstance(session, str) or not session:
        return True
    path = cache_path(session)
    if path.parent.is_symlink() or not path.parent.is_dir():
        return True                         # a link is followed nowhere: the cache only ever writes a real folder
    gone = True
    for p in (path, path.with_name(path.name + "-journal")):
        try:
            p.unlink()                      # a link is removed, never followed
        except FileNotFoundError:
            pass
        except OSError:
            gone = False
    prune_caches()                          # the files of sessions that ended without a SessionEnd
    return gone


def kind_for(cfg: dict, ner, kind: str, fallback: bool = False) -> str | None:
    """`kind` only for a service known to read it (#105 review): the gateway source and the container maisecrets
    started (it proves its secret). A url source, a container started by hand or a fallback without a secret gets no
    `kind`: a strict server of another make may refuse a field it does not know."""
    gateway = bool(conf_of(cfg).get("gateway")) and not fallback
    return kind if gateway or ner.proves else None


def _allowed() -> frozenset:
    """The exact values of the allow list (detect.allow_list); a list that cannot be read allows nothing."""
    from . import detect
    return detect.allow_list()[0]


PROMPT_TIMEOUT_MS = 1000    # a person waits for a prompt anyway; 300 ms left a long or a busy prompt to the rules
# a service on the network: its round trip comes on top (the gateway: p50 160 ms for 200 characters, p95 600 ms)
NETWORK_PROMPT_TIMEOUT_MS = 2000


# the longest wait of a prompt for the name service while a mask runs inside a fixed budget (capped_wait); None: no cap
WAIT_CAP_MS: dict = {"v": None}


@contextlib.contextmanager
def capped_wait(ms: float):
    """Each prompt_names inside this waits at most `ms` for the name service (the sref run in Cowork,
    prompt_commands._cowork_sref). A service that does not answer in time leaves the names to the rules, as for any
    prompt."""
    old = WAIT_CAP_MS["v"]
    WAIT_CAP_MS["v"] = ms
    try:
        yield
    finally:
        WAIT_CAP_MS["v"] = old


def prompt_names(cfg: dict, prompt: str, matches: list, protect_of, typed: bool = True) -> tuple:
    """(names, why) for a prompt the mod rewrites (Claude Code): the names the service of /maisecrets ner finds
    become placeholders like the rules' findings (`matches`), and nothing is blocked for a name. `why` is "" when the
    service answered or was not asked, else why it did not check the prompt (the reason or the state of its status:
    timeout, too_long, refused, unauthorized …): the prompt keeps the rules alone, and the person is told.
    Any source that is set reads a typed prompt, as it reads tool results (C30, C30a): the person chose it with
    /maisecrets ner. Only a machine policy's `"prompts": false` keeps prompts from it (home.load_config drops the
    key from the person's own file). A fallback never reads a prompt, and a prompt of a program never goes to a
    service on the network.
    The rules' findings and the stored values (`protect_of()`) go out as filler.
    A prompt waits up to `prompt_timeout_ms` (1,000 by default, 2,000 for a service on the network, at most 5,000).
    For a service on this computer it is never less than `timeout_ms`; for one on the network it is the whole wait,
    the gateway's discovery and token included (the gateway's `timeout_ms` of 3,000 is for tool results).
    `typed`: the person typed the prompt (the mod's origin composer or bridge); a
    prompt of a program (claude -p, the Agent SDK) never goes to a service on the network (Gate A of #33)."""
    conf = cfg.get("remote_detector")
    if not (isinstance(conf, dict) and conf.get("url")) or conf.get("prompts") is False:
        return [], ""
    local = remote.is_local(str(conf["url"])) and not conf.get("gateway")
    if not local and not typed:
        return [], ""
    default = PROMPT_TIMEOUT_MS if local else NETWORK_PROMPT_TIMEOUT_MS
    wait = conf.get("prompt_timeout_ms", default)
    if not isinstance(wait, (int, float)) or isinstance(wait, bool) or not 0 < wait <= 5000:
        wait = default
    own = conf.get("timeout_ms", 300)
    if local and isinstance(own, (int, float)) and not isinstance(own, bool) and own > wait:
        wait = own
    if WAIT_CAP_MS["v"] is not None:
        wait = min(wait, WAIT_CAP_MS["v"])
    _warm_connections()
    end = time.monotonic() + wait / 1000          # one end for the discovery, the token and the request
    # a service on this computer: the network stays shut for a prompt whatever the setting says, so a "localhost" that
    # resolves to another host is refused when it connects (codex review of 0.8.7)
    asked = {**conf, "timeout_ms": wait, **({"allow_network": False} if local else {})}
    layer = prepare({**cfg, "remote_detector": asked}, [prompt], lambda s: list(matches), protect_of(),
                    use_fallback=False, kind="prompt", deadline=end)
    if layer is None:
        return [], ""
    st = layer.status
    why = "" if st.available else (f"partial:{share(st)}:{st.reason}" if st.state == "partial"
                                   else (st.reason or st.state))
    return [m for m in layer.found.get(prompt, []) if m.kind.startswith("remote:")], why


UNCHECKED_NOTE = ("maisecrets: the names in this prompt were not checked by the name service ({why}); the rules "
                  "ran. /maisecrets ner shows the service. This note comes once per session.")
PARTIAL_NOTE = ("maisecrets: the name service checked {share} % of this prompt ({why} for the rest); the rules ran "
                "on all of it. /maisecrets ner shows the service. This note comes once per session.")
_WHY = {"timeout": "no answer in time", "too_long": "the prompt is longer than max_chars", "refused": "not running",
        "unauthorized": "it wants another bearer", "policy": "the address is not on this computer"}


def unchecked_note(session: str | None, why: str) -> str | None:
    """The note for a prompt whose names the service did not check (`why` from prompt_names), once per session: the
    record of the tool-result note, with its own key. None for a session that had it, or without a session."""
    from . import ner_setup
    from .vault import HOME
    if not (session and ner_setup.claim_down_note(HOME, f"{session}:prompt")):
        return None
    if why.startswith("partial:"):
        _p, pct, reason = (why.split(":", 2) + ["", ""])[:3]
        return PARTIAL_NOTE.format(share=pct, why=_WHY.get(reason, "no usable answer"))
    return UNCHECKED_NOTE.format(why=_WHY.get(why, "it gave no usable answer"))


def for_tool_result(cfg: dict, response, binary, strip, scan, protect_of, session: str | None = None):
    """prepare() for one tool result: its strings as the walk of hooks.post_tool sees them (`strip`: the hidden
    characters removed, or None), a key scanned too, a binary path left out. `protect_of()` gives the stored values,
    which go out as filler: a password stored with `put` has no shape, and the rules alone would let the service read
    it (codex review). `session`: the lines the service answered before in this session come from its line cache
    (session_cache, #192)."""
    leaves: list = []

    def collect(node, at: tuple = ()) -> None:
        if at in binary:
            return
        if isinstance(node, str):
            leaves.append(strip(node) if strip else node)
        elif isinstance(node, list):
            for i, x in enumerate(node):
                collect(x, at + (i,))
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    collect(k)          # a key is scanned too (the walk in hooks): one request covers it
                collect(v, at + (k,))
    collect(response)
    return prepare(cfg, leaves, scan, protect_of(), cache=session_cache(cfg, session))


_TOOL_WHY = {"timeout": "no answer in time", "too_long": "the text is longer than the service takes",
             "refused": "the service is not running", "unauthorized": "the service wants another bearer",
             "policy": "the address is not on this computer", "network": "the network failed",
             "http": "the service answered with an error", "busy": "the gateway was busy",
             "rate_limited": "the gateway's limit per minute was reached",
             "forbidden": "the login lacks the name scope",
             "not_enabled": "the gateway offers no name service",
             "unavailable": "the service is down",
             "setup": "the source cannot be asked; /maisecrets ner names the reason"}

# the person's screen, one line per tool result: the same words for every source (a missed name must not look like a
# clean result, and a name the AI writes must not look like one the AI made up)
_SCREEN_WHY = {"timeout": "did not answer in time", "too_long": "does not take a text this long",
               "refused": "is not running", "network": "could not be reached", "busy": "was busy",
               "rate_limited": "reached its limit per minute", "forbidden": "refused the login",
               "not_ours": "is not the container maisecrets started", "policy": "is at an address it may not use",
               "not_enabled": "is not switched on at the gateway", "unavailable": "is down",
               "setup": "cannot be asked; /maisecrets ner names the reason"}


def screen_line(why: str, withheld: bool, part: int = 0) -> str:
    """The line on the person's screen for a tool result whose names the service did not check, or (`part`, the
    checked share in percent of a `partial` status) did not check in full."""
    said = _SCREEN_WHY.get(why, "gave no usable answer")
    if part and withheld:
        return (f"⚠ names {part} % checked by the name service; for the rest it {said}, and maisecrets withheld the "
                "rest of this result from the AI. /maisecrets ner unavailable rules lets the rules alone mask it.")
    if part:
        return (f"⚠ names {part} % checked by the name service; for the rest it {said}, and the rules alone masked "
                "the rest of this result.")
    if withheld:
        return (f"⚠ maisecrets withheld this result from the AI: names not checked, the name service {said}. "
                "/maisecrets ner unavailable rules lets the rules alone mask it.")
    return f"⚠ names not checked: the name service {said}; the rules masked this result."


def unchecked_context(why: str, part: int = 0) -> str:
    """The note for the AI at each tool result whose names the service did not check. It says nothing of the person's
    screen: a line there comes once per session and cause, and not at all in a subagent or a headless run
    (ner_health), so the AI must not claim one. Without the note the AI told the person that names were masked
    (live test of #33)."""
    said = _TOOL_WHY.get(why, "no usable answer")
    if part:
        return (f"maisecrets: the name service checked only {part} % of this tool result ({said} for the rest); the "
                "rules alone masked the rest, so a person's name there may stand in clear text; do not say that the "
                "names in it were masked.")
    return (f"maisecrets: the name service did not check the names in this tool result ({said}); the rules alone "
            "masked it, so a person's name in it may stand in clear text; do not say that the names in it were "
            "masked.")


def cut_context(why: str, part: int = 0) -> str:
    """The note for the AI at a tool result whose unchecked rest the walk withheld (tool_withhold.cut)."""
    said = _TOOL_WHY.get(why, "no usable answer")
    checked = f"checked only {part} % of this tool result" if part else "did not check this tool result"
    return (f"maisecrets: the name service {checked} ({said}), and the person keeps an unchecked part from you "
            "(/maisecrets ner unavailable withhold). A line in the result names each withheld part. The tool ran and "
            "finished; to see a withheld part, fetch it again in a narrower form (sed -n with a line range, Read with "
            "offset and limit, the next page), which the name service then checks.")


def withhold_text(why: str) -> str:
    """What the AI reads in place of a withheld tool result."""
    said = _TOOL_WHY.get(why, "no usable answer")
    return (f"[maisecrets withheld this tool result: the name service gave no result ({said}), and the person chose "
            "to keep such a result from you (/maisecrets ner unavailable withhold). The tool ran and finished. Do NOT "
            "run it again to see the output; tell the user, who can check the result in their terminal.]")

# the setting of the source the last prepare() of this process asked (ner_health.clear compares it)
LAST_CONF: dict = {"v": None}

# the remote detector of the last tool result did not answer (set by hooks.post_tool, read by hint() of the same call)
NER_DOWN = {"v": False}


def note_result(layer) -> None:
    # a spent quota of a long text is named under the result, as a too_long text, not once per session (Layer.quota)
    NER_DOWN["v"] = layer is not None and layer.status.state == "unavailable" and not getattr(layer, "quota", False)
    # the names were not checked: the service gave no answer, or the text was longer than it takes; or (partial) the
    # service checked only a part of the text, `share` percent of it
    NER_DOWN["unchecked"] = layer is not None and layer.status.state in ("unavailable", "too_long", "partial")
    NER_DOWN["share"] = share(layer.status) if layer is not None and layer.status.state == "partial" else 0
    NER_DOWN["long"] = layer is not None and layer.long
    NER_DOWN["cut"] = 0          # the strings whose rest the walk withheld (tool_withhold.cut)
    NER_DOWN["whole"] = layer is not None and layer.whole
    NER_DOWN["quota"] = layer is not None and getattr(layer, "quota", False)
    NER_DOWN["state"] = layer.status.state if layer is not None else ""
    NER_DOWN["not_ours"] = layer is not None and layer.status.reason == "not_ours"
    NER_DOWN["why"] = (layer.status.reason or layer.status.state) if layer is not None else ""
    NER_DOWN["checked"] = False
    if layer is not None:
        from . import ner_setup
        NER_DOWN["fallback"] = ner_setup.LAST["source"] == "fallback"
        # the mod: names are checked again (#132). Only a service that was asked, and the source that is set: the
        # fallback checks names while that source stays down
        NER_DOWN["checked"] = layer.status.available and layer.asked and not NER_DOWN["fallback"]
        if layer.status.available:
            from . import ner_health
            # names were checked: the status no longer names a cause, and it may say "checked" for this source
            ner_health.clear(None if NER_DOWN["fallback"] else LAST_CONF.get("v"))
        elif layer.status.state == "partial" and not NER_DOWN["fallback"] and isinstance(LAST_CONF.get("v"), dict):
            from . import ner_health
            ner_health.answered(LAST_CONF["v"])      # it answered in part: no lasting load (#132)


def hint(payload: dict, codex: bool = False):
    """Once per session, when the service of /maisecrets ner did not answer: the person learns that names went
    unmasked by it. Not in a subagent: it has no conversation with the person. A line for the person, so only where a
    person sees it (settings.person_sees_hook_lines); elsewhere it is not claimed."""
    from . import ner_setup, settings
    from .vault import HOME
    if payload.get("agent_id") or not (NER_DOWN.get("fallback") or NER_DOWN["v"]):
        return None
    if not settings.person_sees_hook_lines(payload, codex):
        return None
    if NER_DOWN.pop("fallback", False):
        # the first tool result of the session that the fallback checked: where text goes now (akruse-7a, G)
        if ner_setup.claim_down_note(HOME, str(payload.get("session_id")) + ":fallback"):
            return ner_setup.FALLBACK_NOTE_CODEX if codex else ner_setup.FALLBACK_NOTE
    if not NER_DOWN["v"]:
        return None
    NER_DOWN["v"] = False
    # the reason in the note: "did not answer" sent the person looking for a stopped service that ran (2026-11-08)
    why = _TOOL_WHY.get(NER_DOWN.get("why") or "", "no usable answer")
    if NER_DOWN.pop("not_ours", False):
        note = ner_setup.NOT_OURS_NOTE_CODEX if codex else ner_setup.NOT_OURS_NOTE
    else:
        note = (ner_setup.DOWN_NOTE_CODEX if codex else ner_setup.DOWN_NOTE).format(why=why)
    return note if ner_setup.claim_down_note(HOME, payload.get("session_id")) else None
