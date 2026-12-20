"""The rules marked `late` (#236): the ordinary steps of core._scan_steps skip them, and each public entry point adds
the parts of their hits that no other hit covers as its last step, against its final findings: core.scan() after the
titles, core.findings() after the fields and the check of the fixtures, leaves.findings_by_leaf() per string after the
copies, the sentences and the spread. So no hit of another rule changes its span, rule or type. Detector.findings_with()
sends the name service the text with filler at the key parts too (keys(), ask()), reads its answer against the
findings without them, as before the rule, and adds the key parts after the answer (last()). The hook layer
(remote_layer.layer) does the same."""
from __future__ import annotations

import bisect
import contextlib
import contextvars

from .lazy_regex import LazyRx as _LazyRx
from .own_rules import OWN_RULES

LATE_IDS = frozenset(d["id"] for d in OWN_RULES if d.get("late"))
LATE_PASS = contextvars.ContextVar("maisecrets_late_pass", default=False)   # the late rules run, and only they
IN_SCAN = contextvars.ContextVar("maisecrets_in_scan", default=False)       # a scan() or findings() holds the step
_HINT_RE = _LazyRx(r"M[A-I][A-Za-z0-9+/]{58}|b3BlbnNzaC1rZXktdjE")         # the starts of private-key-der-base64


def hinted(text: str) -> bool:
    """Whether a late rule can fire in the text (a fast test before a scan)."""
    return bool(_HINT_RE.search(text))


@contextlib.contextmanager
def held():
    """A block whose scans add no late hits: the entry point around it adds them last (final)."""
    token = IN_SCAN.set(True)
    try:
        yield
    finally:
        IN_SCAN.reset(token)


def final(text: str, hits: list, channel: str, path: str, deadline=None) -> list:
    """The last step of an entry point: `added` with every late rule of the detector, under the deadline (past it,
    ScanIncomplete with `hits`). No late rule is a label rule, so the check of the fixtures (core.is_fixture) never
    takes a late part, and findings() runs it before this step."""
    from . import core
    token = core._deadline.set_for(deadline)
    try:
        return added(text, hits, None, None, channel, path)
    finally:
        core._deadline.reset(token)


def added(text: str, hits: list, enabled, rule_list, channel: str, path: str) -> list:
    """`hits` and each part of a hit of a `late` rule that no hit of `hits` covers (`enabled` and `rule_list` as for
    core.scan). A hit of `hits` keeps its span, rule and type; a scan cut by its deadline gives `hits`."""
    if not _HINT_RE.search(text):
        return hits
    from . import core
    if rule_list is not None:
        rule_list = [r for r in rule_list if r.id in LATE_IDS]
        on = None
    else:
        on = {r.id for r in core.rules() if r.id in LATE_IDS and (enabled is None or r.id in enabled
                                                                    or r.key in enabled)}
    if not (rule_list or on):
        return hits
    token = LATE_PASS.set(True)
    try:
        late = core._scan(text, on, rule_list=rule_list or None, channel="tool" if channel == "tool" else "prompt",
                          path=path or "")
    except core.ScanIncomplete:
        raise core.ScanIncomplete(list(hits)) from None
    finally:
        LATE_PASS.reset(token)
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, late)]
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def keys(text: str, hits: list, channel: str, path: str, deadline=None) -> list:
    """The key parts that final() adds to `hits`."""
    if not _HINT_RE.search(text):
        return []
    have = {(m.start, m.end, m.kind) for m in hits}
    return [m for m in final(text, hits, channel, path, deadline) if (m.start, m.end, m.kind) not in have]


def takes_hide(remote) -> bool:
    """Whether the ask() of `remote` names a `hide` parameter (RemoteDetector since #236). `**kwargs` does not count:
    such a detector may drop what it does not know and send the key. Read on each call (about 7 us, only for a text
    with key parts): an instance may carry its own ask(), so no answer holds for its class."""
    import inspect
    try:
        params = inspect.signature(remote.ask).parameters.values()
    except (TypeError, ValueError, AttributeError):
        return False
    return any(p.name == "hide" and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) for p in params)


def ask_args(remote, occupied: list, hidden: list) -> tuple:
    """(occupied, keyword arguments) for remote.ask(): the key parts as `hide` where ask() names it. Any other detector
    gets the call of the last release, with the same occupied spans, so its answer is as before; it then sees the key
    text, as before the rule. The key parts come after its answer (last())."""
    if hidden and takes_hide(remote):
        return occupied, {"hide": hidden}
    return occupied, {}


def ask(remote, text: str, hits: list, parts: list, deadline=None, **kw) -> tuple:
    """remote.ask() with the key parts as filler where ask() names `hide`; the answer is read against `hits` alone, as
    before the rule, so a name over a key keeps its span (ask_args)."""
    occupied, more = ask_args(remote, [(m.start, m.end) for m in hits], [(m.start, m.end) for m in parts])
    return remote.ask(text, occupied, deadline, **kw, **more)


def last(text: str, hits: list, parts: list) -> list:
    """`hits` and each part of `parts` that no hit of `hits` covers: the key parts after the name service."""
    from . import core
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in pieces(text, hits, parts)] if parts else []
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def pieces(text: str, hits: list, late: list) -> list:
    """(hit, start, end) for each part of a `late` hit that no hit of `hits` covers. White space and an escaped line
    break at the ends of a part are no part of it."""
    starts, ends = [], []
    for a, b in sorted((m.start, m.end) for m in hits):   # the covered runs: hits may overlap (export rows add)
        if starts and a <= ends[-1]:
            ends[-1] = max(ends[-1], b)
        else:
            starts.append(a)
            ends.append(b)
    out = []
    for m in late:
        pos, i = m.start, bisect.bisect_right(ends, m.start)
        parts = []
        while i < len(starts) and starts[i] < m.end:
            if starts[i] > pos:
                parts.append((pos, starts[i]))
            pos = max(pos, ends[i])
            i += 1
        if pos < m.end:
            parts.append((pos, m.end))
        for a, b in parts:
            while a < b and (text[a].isspace() or text.startswith(("\\n", "\\r"), a)):
                a += 1 if text[a].isspace() else 2
            while b > a and (text[b - 1].isspace() or text[b - 2:b] in ("\\n", "\\r")):
                b -= 1 if text[b - 1].isspace() else 2
            if b > a:
                out.append((m, a, b))
    return out
