"""A token inside a longer credential (#262): `password=abc.<token>.xyz`, `https://user:<token>!x@host`. The token rule
runs before the password and URL rules and takes the inner span first; the wider credential hit then overlapped it and
was dropped, so the rest of the password stayed in the clear. Each public entry point (core.scan, core.findings,
Detector.findings_with, leaves.findings_by_leaf) adds, as its last step, each part of the wider hit that no finding
covers: the text around a token is scanned once more, late rules included, with the token replaced by a neutral string
of the same length, and a hit of a credential rule there that holds the token and more is the wider hit. No finding
changes its span, rule or type. findings_with sends the parts to the name service as `hide`, as the key parts, where
its ask() names `hide`; any other service gets them as occupied spans."""
from __future__ import annotations

import bisect
import contextlib
import contextvars
import functools
import re
import time

from . import late_rules as _late

_MAXF = 64   # the caller's fields read back from a window's end: a field that starts before them gives no name there
_W = 200   # the characters read on each side of a token; a line start or end within _W more is taken in
# a shape rule that reads a value from the structure of a credential (a URL's user part, a connection string, a curl
# option); label and keyword rules read it after its label. Only these widen a token: no shape a neutral copy makes
CREDENTIAL_SHAPES = frozenset({"url-password-signs", "url-password-no-user", "ds-basic-auth", "curl-auth-user",
                               "curl-auth-header", "go-mysql-dsn-password", "odbc-braced-password",
                               "oracle-jdbc-thin-password", "nuget-config-password"})
# a word of a password, key, token or Authorization label, a curl user option, or a URL user part: a window without one
# holds no credential around its tokens, and is not scanned again (a URL path, the end of a sentence). _hint() adds the
# prefilter literal of each label of rules/labels/ and the password words of the keyword rules, in every language
_HINT_EN = (r"pass|pwd|\bpw|secret|token|auth|bearer|basic|cred|key|login|\bpin\b|sig|session|cookie|dsn|-u\b"
            r"|--user|://[^\s/?#@]*@")
_HINTS: list = []
_CAP = 8 * _W   # the longest run of joined windows; a longer run starts a new window that reads _W and more back
_GUARD = contextvars.ContextVar("maisecrets_enclosing", default=False)   # a scan of the step: no step of its own


def _hint():
    if not _HINTS:
        from pathlib import Path
        from . import core
        files = sorted((Path(__file__).parent / "rules" / "labels").glob("*.txt"))
        words = {line.split("\t", 1)[0].strip() for f in files for line in f.read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.startswith("#")}
        pw = [w for ws in core._PW_WORDS_OF.values() for w in ws]
        _HINTS.append(re.compile("(?i)" + "|".join([_HINT_EN, core._PASSWORD_LABEL_RE.pattern.replace("(?i)", "")]
                                                     + pw + [re.escape(w) for w in sorted(words) if w])))
    return _HINTS[0]


def merge(text: str, hits: list, parts: list) -> list:
    """`hits` and each part of `parts` (the step's, from key_parts) that no hit covers. No minimum length: the 16
    characters that late_rules.last() asks of a rest of auth-scheme-any-case are for the name service's cuts."""
    if not parts:
        return hits
    from . import core
    new = [core.Match(m.kind, m.type, text[a:b], a, b) for m, a, b in _late.pieces(text, hits, parts)]
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def _credential(kind: str) -> bool:
    from .registry import form_of
    return form_of(kind) != "shape" or kind in CREDENTIAL_SHAPES


def _candidate(m, text: str) -> bool:
    """A token hit that may lie inside a longer value: a shape rule's SECRET hit that is not alone on its line."""
    from .registry import form_of
    if m.type != "SECRET" or m.end <= m.start or form_of(m.kind) != "shape" or m.kind in CREDENTIAL_SHAPES:
        return False
    return not ((m.start == 0 or text[m.start - 1] in "\r\n") and (m.end == len(text) or text[m.end] in "\r\n"))


def _neutral(s: str) -> str:
    """s with each ASCII letter and digit rotated (13 and 5) and any other character as a digit: the same length, no
    prefix and no inner separator, as a random password of that length."""
    return "".join(chr((ord(c) - 97 + 13) % 26 + 97) if "a" <= c <= "z" else
                   chr((ord(c) - 65 + 13) % 26 + 65) if "A" <= c <= "Z" else
                   chr((ord(c) - 48 + 5) % 10 + 48) if "0" <= c <= "9" else "0123456789"[ord(c) % 10] for c in s)


def _todo(text: str, hits) -> list:
    """The token hits of `hits` that may lie inside a longer value, in order: none, and the step does nothing."""
    return sorted((m for m in hits or () if _candidate(m, text)), key=lambda m: (m.start, m.end))


def _hinted(text: str, fields=None, whole: bool = False) -> bool:
    """Whether the text or a field name holds a word of _hint(): else no window of it is scanned again (wide). `whole`:
    a text whose tokens are not yet neutral, where a / in a token can stand between `://` and `@`."""
    hint = _hint()   # the short field names first: the search of the text costs about 1 us per character
    return (any(hint.search(" ".join(map(str, f[2]))) for f in fields or ()) or bool(hint.search(text))
            or (whole and "://" in text and "@" in text))


def _late_now() -> None:
    from . import core
    until = core._deadline.current()
    if until is not None and time.monotonic() > until:
        raise core.ScanIncomplete([])


def wide(text: str, hits: list, rescan, lead: str = "", fields=None) -> list:
    """The wider credential hits around the token hits of `hits`, whole (Match, in text offsets). rescan(copy, fields)
    scans a copy of a window; `lead` (a label) goes before a window that starts the text; `fields`, (start, end, name)
    of the caller, reach the copy in its offsets. Past the deadline of the scan: ScanIncomplete."""
    from . import core
    todo = _todo(text, hits)
    if not todo:
        return []
    _late_now()
    n = len(text)
    windows: list = []
    for m in todo:
        a, b = max(0, m.start - _W), min(n, m.end + _W)
        ls = text.rfind("\n", max(0, a - _W), a)   # each search reads at most 2 * _W characters
        a = ls + 1 if ls >= 0 else a
        le = text.find("\n", b, min(n, b + _W))
        b = le if le >= 0 else b
        if windows and a <= windows[-1][1] and max(b, windows[-1][1]) - windows[-1][0] <= _CAP:
            windows[-1][1] = max(windows[-1][1], b)
            windows[-1][2].append(m)
        else:   # a new window; past _CAP it overlaps the last one, and the tokens of both are neutral in each
            windows.append([a, b, [m]])
    tstarts = [m.start for m in todo]
    fs = sorted(fields or (), key=lambda f: f[0])
    fstarts = [f[0] for f in fs]
    if len(windows) > 1 and 3 * sum(w[1] - w[0] for w in windows) > n:
        return _whole(text, todo, tstarts, windows, rescan, lead, fs, fstarts)
    out = []
    for a, b, toks in windows:   # a character is read again in at most two windows (_CAP)
        parts, pos, inner = [], a, []
        mine = {id(m) for m in toks}
        for m in todo[bisect.bisect_left(tstarts, a):bisect.bisect_left(tstarts, b)]:
            if m.start >= pos and m.end <= b:   # export rows may overlap a hit: the first one stands
                parts += [text[pos:m.start], _neutral(m.value)]
                pos = m.end
                if id(m) in mine:   # a hit there widens only a token of this window
                    inner.append(m)
        pre = lead if a == 0 else ""
        shift = a - len(pre)
        moved = _moved(fs, fstarts, a, b, shift)
        copy = pre + "".join(parts) + text[pos:b]
        if not _hinted(copy, moved):
            continue
        starts = [m.start for m in inner]
        for h in rescan(copy, moved):
            x, y = max(a, h.start + shift), min(b, h.end + shift)
            if h.type != "SECRET" or not _credential(h.kind):
                continue
            i = bisect.bisect_left(starts, x)   # the first token at or after x: it holds one only if this one fits
            # after `bearer` a DER body and its rest are the late auth rule's own case: it adds a long rest itself
            if i < len(inner) and inner[i].end <= y and y - x > inner[i].end - inner[i].start and not (
                    h.kind == _late.AUTH_ID and inner[i].kind == "private-key-der-base64"):
                out.append(core.Match(h.kind, h.type, text[x:y], x, y))
        _late_now()
    return out


def _moved(fs, fstarts, a, b, shift):
    last = bisect.bisect_left(fstarts, b)   # the fields that start before b, the last _MAXF of them: fixed cost
    return [(max(f[0], a) - shift, min(f[1], b) - shift, f[2]) for f in fs[max(0, last - _MAXF):last]
            if f[1] > a] or None


def _whole(text, todo, tstarts, windows, rescan, lead, fs, fstarts) -> list:
    """wide() where its windows cover more than a third of the text: one scan of a copy of the whole text, each token
    neutral (the same length: the offsets stay), costs less than the windows. A hit counts as in wide(): it holds a
    token and more, the window of that token has a word of _hint(), and it is clipped to that window."""
    from . import core
    parts, pos = [], 0
    for m in todo:
        if m.start >= pos:
            parts += [text[pos:m.start], _neutral(m.value)]
            pos = m.end
    body = "".join(parts) + text[pos:]
    hinted, home = [], {}
    for k, (a, b, toks) in enumerate(windows):
        pre = lead if a == 0 else ""
        hinted.append(_hinted(pre + body[a:b], _moved(fs, fstarts, a, b, a - len(pre))))
        home.update((id(m), k) for m in toks)
    if not any(hinted):
        return []
    shift = -len(lead)
    moved = [(f[0] - shift, f[1] - shift, f[2]) for f in fs] or None
    out = []
    for h in rescan(lead + body, moved):
        x, y = max(0, h.start + shift), h.end + shift
        if h.type != "SECRET" or not _credential(h.kind) or y <= x:
            continue
        i = bisect.bisect_left(tstarts, x)
        if i == len(todo) or todo[i].end > y or y - x <= todo[i].end - todo[i].start or (
                h.kind == _late.AUTH_ID and todo[i].kind == "private-key-der-base64"):
            continue
        k = home[id(todo[i])]
        if hinted[k]:
            x, y = max(x, windows[k][0]), min(y, windows[k][1])
            out.append(core.Match(h.kind, h.type, text[x:y], x, y))
    _late_now()
    return out


def parts(text: str, hits: list, wides: list) -> list:
    """Each part of the wider hits that no hit of `hits` covers, as findings of the wider hit's rule. A wider value
    that the allow list names adds nothing."""
    if not wides:
        return []
    from . import core
    wides = allowed_out(wides)
    kept, end = [], -1
    for w in sorted(wides, key=lambda w: (w.start, -w.end)):   # no two overlap: a later one starts after the last
        x = max(w.start, end)
        if w.end > x:
            kept.append(core.Match(w.kind, w.type, text[x:w.end], x, w.end))
            end = w.end
    # a part with no letter or digit is no part: a full stop beside a token is no value
    return [core.Match(m.kind, m.type, text[x:y], x, y) for m, x, y in _late.pieces(text, hits, kept)
            if any(c.isalnum() for c in text[x:y])]


def allowed_out(wides: list) -> list:
    """The wider hits whose value the allow list does not name."""
    if not wides:
        return wides
    from . import core
    allowed = core.allow_list()[0]
    return [w for w in wides if w.value not in allowed]


def added(text: str, hits: list, rescan, lead: str = "", fields=None) -> list:
    """`hits` and the parts of the wider hits around its token hits (wide, parts)."""
    new = parts(text, hits, wide(text, hits, rescan, lead, fields))
    return sorted(list(hits) + new, key=lambda m: (m.start, m.end)) if new else hits


def _outer() -> bool:
    return not (_late.IN_SCAN.get() or _GUARD.get())


@contextlib.contextmanager
def recorded(deadline):
    """For an entry point that this module wraps: with a deadline and no record yet, one record (timing.ScanTiming) for
    the entry point and the step, so a ScanIncomplete of the step carries the time of both. The entry point stays the
    first on it and counts the characters; the scans of the step are nested and count none."""
    from . import timing
    if deadline is None or timing.current() is not None:
        yield
        return
    token = timing._CURRENT.set(timing.ScanTiming())
    try:
        yield
    finally:
        timing._CURRENT.reset(token)


def _cut(findings, read=None):
    """The ScanIncomplete of a cut in the step: the findings of before, with the record of the scan."""
    from . import core, timing
    return timing.attach(core.ScanIncomplete(findings, "deadline", read))


def _guarded(deadline, step):
    """step() under the deadline, with no step of its own in its scans. Its scans add time to the record of the entry
    point (ScanTiming), but no characters: they are nested in it. A cut raises ScanIncomplete, as in the late steps."""
    from . import core
    token, guard = core._deadline.set_for(deadline), _GUARD.set(True)
    try:
        with core._timing.entry(False):
            return step()
    finally:
        _GUARD.reset(guard)
        core._deadline.reset(token)


def for_scan(fn):
    @functools.wraps(fn)
    def scan(text, enabled=None, channel="prompt", path="", rule_list=None, *, fields=None):
        outer = _outer()
        hits = fn(text, enabled, channel, path, rule_list, fields=fields)
        if not outer or not _todo(text, hits):
            return hits
        from . import core
        try:
            def rescan(t, f):   # the late rules too, but not the late steps that read the caller's fields again
                with _late.held():
                    got = fn(t, enabled, channel, path, rule_list, fields=f)
                return _late.added(t, got, enabled, rule_list, channel, path, _late.auth_spans(f))
            return _guarded(None, lambda: added(text, hits, rescan, fields=fields))
        except core.ScanIncomplete:
            raise _cut(list(hits)) from None
    return scan


def for_findings(fn):
    @functools.wraps(fn)
    def findings(text, channel="prompt", path="", *, fields=None, deadline=None):
        outer = _outer()
        with recorded(deadline if outer else None):
            hits = fn(text, channel, path, fields=fields, deadline=deadline)
            if not outer or not _todo(text, hits):
                return hits
            from . import core
            try:
                return _guarded(deadline, lambda: added(text, hits, _rescan(fn, channel, path, deadline),
                                                        fields=fields))
            except core.ScanIncomplete:
                raise _cut(list(hits)) from None
    return findings


def _rescan(findings, channel, path, deadline):
    """A scan of a copy for wide(): findings() with the late rules (late_rules.final), but without the late step that
    reads a span of the caller's fields at a line start once more (field_lines): the text read it already."""
    def rescan(t, f):
        with _late.held():
            got = findings(t, channel, path, fields=f, deadline=deadline)
        return _late.final(t, got, channel, path, deadline, _late.auth_spans(f))
    return rescan


def key_parts(detector, text: str, hits: list, channel: str, path: str, fields, deadline) -> list:
    """For Detector.findings_with: the parts that the step adds to `hits`, before the name service is asked, so they
    go out as filler (`hide`) and come after its answer, as the key parts (#236)."""
    if not _outer() or not _todo(text, hits):
        return []
    from . import core
    with recorded(deadline):   # findings_with keeps no record of its own for a deadline: the cut gets one here
        try:
            return _guarded(deadline, lambda: parts(text, hits, wide(
                text, hits, _rescan(detector.findings, channel, path, deadline), fields=fields)))
        except core.ScanIncomplete:   # the findings of before, the late rules' hits and key parts included
            raise _cut(list(hits)) from None


def for_leaves(fn):
    @functools.wraps(fn)
    def findings_by_leaf(detector, obj, channel="tool", layout="lines", *, numbers=False, label=None, **kwargs):
        outer = _outer()
        if callable(label):   # one call of the caller's label per path, for the layout and for this step
            label = _memo(label)
        with recorded(kwargs.get("deadline") if outer else None):
            found = fn(detector, obj, channel, layout, numbers=numbers, label=label, **kwargs)
            if not outer or not found:
                return found
            return _leaves_step(detector, obj, channel, layout, numbers, label, kwargs, found)
    return findings_by_leaf


def _memo(label):
    seen: dict = {}

    @functools.wraps(label)
    def once(path):
        if path not in seen:
            seen[path] = label(path)
        return seen[path]
    return once


def _leaves_step(detector, obj, channel, layout, numbers, label, kwargs, found) -> list:
    """Per string: the parts of the wider hits after its key (the label of the layout), then each wider value spread
    to the strings that hold it as a whole word, as the values of the other findings spread (leaves._spread)."""
    from . import core, leaves
    mine: dict = {}
    for leaf, m in found:
        if leaf is not None:
            mine.setdefault(id(leaf), (leaf, []))[1].append(m)
    pending = {k: v for k, v in mine.items() if any(_candidate(m, v[0].value) for m in v[1])}
    if not pending:
        return found
    deadline = kwargs.get("deadline")
    lab = leaves._label if label is None or layout != "lines" else leaves._caller_label(label)
    run = getattr(detector, "_run", None) or (lambda f, *a: f(*a))
    memo: list = []

    def every():   # each string of obj, with the leaf objects of `found`: only for a spread or a cut
        if not memo:   # a string by leaf_key: two strings can share a path (#290)
            from .field_lines import leaf_key
            ours = {leaf_key(leaf): leaf for leaf, _m in found if leaf is not None}
            memo.append([ours.get(leaf_key(x), x) for x in leaves.json_text(leaves._numbers_as_text(obj) if numbers
                                                                            else obj)[1]])
        return memo[0]
    out, sources = list(found), []

    def read():   # the strings whose findings are complete at a cut: none that the step or its spread may change
        return [x for x in every() if id(x) not in pending and leaves._keeps(x)]
    try:
        for key, (leaf, hits) in list(pending.items()):
            name = lab(leaf.path)
            lead = f"{name}: " if name else ""
            if not _hinted(lead + leaf.value, whole=True):
                del pending[key]
                continue
            ws = _guarded(deadline, lambda: run(wide, leaf.value, hits, lambda t, _f: detector.findings(
                t, channel=channel, **kwargs), lead))
            new = run(parts, leaf.value, hits, ws)
            out += [(leaf, m) for m in new]
            mine[key][1].extend(new)
            sources += [(leaf, w) for w in run(allowed_out, ws)]   # the detector's own allow list
            del pending[key]
    except core.ScanIncomplete:
        raise _cut(out, read()) from None
    if not sources:
        return out
    cut = None
    token = core._deadline.set_for(deadline)
    try:
        places = leaves._spread([], every(), sources, deadline)   # every place of a wider value as a whole word
    except core.ScanIncomplete as e:   # the places found before the cut count; read: the strings searched whole
        places, cut = e.findings, e
    finally:
        core._deadline.reset(token)
    at: dict = {}
    for leaf, m in places:
        at.setdefault(id(leaf), (leaf, []))[1].append(m)
    for key, (leaf, ms) in at.items():
        have = mine.get(key, (leaf, []))[1]
        new = [core.Match(m.kind, m.type, leaf.value[x:y], x, y) for m, x, y in _late.pieces(leaf.value, have, ms)
               if any(c.isalnum() for c in leaf.value[x:y])]   # as in parts()
        out += [(leaf, m) for m in new]
    if cut is not None:
        raise _cut(out, cut.read if cut.read is not None else read())
    return out
