"""The scan of the cleaned copy of a text (moved from core.py, no change of behaviour).

The tool channel also scans a copy of the text without terminal and encoding disguises (normalise.py), only around
its changed lines, and puts a hit of the copy on the original range. The names of core.py stay importable from there;
core.py imports this module, and each function here reads core.py at call time, so a patch of a core name still acts.
"""
from __future__ import annotations

import bisect
import contextlib


_WINDOW_BEFORE = 2048  # context a rule may read before a value: a label 200, a context word 80, an AWS key id up to
_WINDOW_AFTER = 512    # four lines of 400 before its secret (aws-secret-after-access-key); after it: a context word 40


def reuse(text: str, channel: str):
    """normalise.reuse(text) around an entry point in the tool channel: its late scans read the copies of its first
    scan (#67). Else, and in a copy of detect.py without its sibling modules, nothing."""
    if channel != "tool":
        return contextlib.nullcontext()
    try:
        from .normalise import reuse as _reuse
    except ImportError:
        return contextlib.nullcontext()
    return _reuse(text)


def _no_decode(text: str, stages) -> bool:
    """Whether the copy has every stage but decode: it is its own copy without decode, so without_decode would run the
    same stages again and give None (the late auth scan, late_rules, #67)."""
    from .normalise import _NO_DECODE, STAGES
    return stages is not None and type(text) is str and tuple(x for x in STAGES if x in stages) == _NO_DECODE


def _changed_windows_scan(text: str, norm, enabled, channel: str = "prompt", path: str = "", keep=None,
                          mapped=None) -> list:
    """The hits of the cleaned copy, scanned only around its changed lines: each changed line with the whole lines
    that hold the _WINDOW_BEFORE characters before it and the _WINDOW_AFTER characters after it, windows that touch
    merged. A line the stages left alone holds the hits the raw scan already has, and a rescan of the whole text
    doubled the time of a 70 KB tool result with one coloured line or one JWT."""
    from . import core
    copy, starts, ends = norm.text, norm.starts, norm.ends
    windows: list = []
    a = 0
    n = len(copy)
    while a <= n:
        b = copy.find("\n", a)
        b = n if b < 0 else b
        # the original range of this line, from after the previous line break to this one: deleted characters at
        # its edges and a line that only deleted characters held count as a change (Gate A, round 2)
        oa = ends[a - 1] if a > 0 else 0
        ob = starts[b] if b < n else len(text)
        if (ob - oa != b - a or text[oa:ob] != copy[a:b]) and (keep is None or keep(copy[a:b])):
            wa = copy.rfind("\n", 0, max(0, a - _WINDOW_BEFORE)) + 1 if a > _WINDOW_BEFORE else 0
            wb = copy.find("\n", min(n, b + _WINDOW_AFTER))
            wb = n if wb < 0 else wb
            if windows and wa <= windows[-1][1] + 1:
                windows[-1][1] = max(windows[-1][1], wb)
            else:
                windows.append([wa, wb])
        a = b + 1
    out = []
    fields, spans = mapped or (core.copy_fields(text, starts), core.copy_spans(text, starts))
    for wa, wb in windows:
        w = copy[wa:wb]
        with core.window_fields(w, fields, wa, wb), core.window_spans(w, spans, wa, wb):
            found = core._scan(w, enabled, _copy=True, channel=channel, path=path)
        for m in found:
            out.append(core.Match(m.kind, m.type, m.value, m.start + wa, m.end + wa, m.score, m.label))
    return out


def _scan_cleaned_copy(text: str, enabled, found: list, taken_starts: list, taken_ends: list,
                       channel: str = "prompt", path: str = "", stages=None) -> None:
    """The tool channel also scans a copy of the text without terminal and encoding disguises (ANSI codes, zero-width
    characters, HTML entities, fullwidth letters, base64 and hex runs: maisecrets/detection/normalise.py). A hit of the
    copy
    redacts its original range, hidden characters included. The raw text's own hits came first and keep their spans,
    except a part of a value that the copy sees whole: the whole replaces the part, or the rest reaches the model."""
    from . import core
    try:
        from .normalise import _LINE_END_RE, decodes, normalise, without_decode
    except ImportError:   # a copy of detect.py without its sibling modules: the raw scan alone
        return
    norm = normalise(text) if stages is None else normalise(text, stages)
    lined = _LINE_END_RE.search(norm.text) is not None
    if norm.text is text and not lined:
        return
    by_start = {f.start: f for f in found}   # the taken spans never overlap, so a start names one
    # the record fields and the fields= spans in the offsets of the copy, once for its window scan and its export
    starts = norm.starts or range(len(text) + 1)
    fields = core.copy_fields(text, starts)
    spans = core.copy_spans(text, starts)
    copy_hits = []
    if norm.text is not text:
        copy_hits = _changed_windows_scan(text, norm, enabled, channel, path, mapped=(fields, spans))
        copy_hits += core.copy_export_hits(norm.text, enabled, path, fields, spans)
    if lined:
        copy_hits += core.lined_table_hits(norm.text, enabled, channel, path, fields, spans)
    plain = without_decode(text, norm) if norm.text is not text and not _no_decode(text, stages) else None

    def hits():   # lazy: a deadline in the second scan keeps the hits of the first
        yield from ((norm, m) for m in copy_hits)
        if plain is not None:
            yield from ((plain, m) for m in _changed_windows_scan(text, plain, enabled, channel, path, keep=decodes))
    for n, m in hits():
        start, end = n.span(m.start, m.end)
        lo = bisect.bisect_left(taken_starts, start)
        if lo > 0 and taken_ends[lo - 1] > start:
            lo -= 1
        inside = [by_start[a] for a in taken_starts[lo:bisect.bisect_left(taken_starts, end)]]
        if inside:
            if all((f.start, f.end) == (start, end) for f in inside):
                for f in inside:   # the same span: the copy may read the label whole
                    if f.type == m.type and core.more_careful(m.label, f.label):
                        found[found.index(f)] = by_start[f.start] = core._replace(f, label=m.label)
                continue
            if not all(start <= f.start and f.end <= end for f in inside):
                continue
            for f in inside:
                found.remove(f)
                del by_start[f.start]
                i = bisect.bisect_left(taken_starts, f.start)
                del taken_starts[i], taken_ends[i]
        found.append(core.Match(m.kind, m.type, text[start:end], start, end, m.score, m.label))
        by_start[start] = found[-1]
        i = bisect.bisect_left(taken_starts, start)
        taken_starts.insert(i, start)
        taken_ends.insert(i, end)
