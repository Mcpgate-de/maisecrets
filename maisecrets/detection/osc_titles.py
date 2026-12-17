"""The text of a terminal window title in a tool result, scanned on its own (#213).

A window title (OSC 0, 1 or 2: ESC ] N ; TEXT BEL, or ESC and a backslash at its end) is part of the raw text the
model reads, but the cleaned copy removes each escape with its text. So a value that only the copy can read (an
address in HTML entities, a token split by a zero-width space) inside a title was found nowhere.

Kept in the copy, the title split a value around it and took context from its neighbours; appended after the copy, it
broke the ascending position map that a record scan needs (two designs that review refused). Here each title is a
text of its own: no context from the result around it, no match across its border. A value it finds keeps its own
place in the title (its offsets in the title moved by the title's start), so it is stored and masked as the same value
anywhere else; a hit of the whole text keeps its own place too. At most MAX_TITLES distinct titles of one text, each up
to MAX_CHARS characters.
"""
from __future__ import annotations

import bisect
import dataclasses

from . import deadline as _deadline
from .lazy_regex import LazyRx

MAX_TITLES = 64
MAX_CHARS = 512
_TERMINATOR = LazyRx(r"\x07|\x1b\\|\x9c|\x1b(?!\])|[\r\n]")
_TITLE_RE = LazyRx(r"\x1b\][012];([^\x07\x1b\r\n]{1,%d})(?:\x07|\x1b\\)" % MAX_CHARS)


def _cut_at_title_ends(text: str, hits: list) -> list:
    """A hit that starts in the text of a terminal command (OSC: ESC ] or the C1 form) and runs past its end took the
    terminator (BEL, ESC and a backslash, or the C1 ST): the store kept the value with it, and the bare value showed
    later (Gate B of #213). Such a hit ends with that text, for any OSC and any length. A hit that starts outside (a
    token split by a title) stays as it is."""
    if "\x1b]" not in text and "\x9d" not in text:
        return hits
    out, changed = [], False
    for h in hits:
        end = _payload_end(text, h.start)
        if end is not None and h.start < end < h.end:
            h, changed = dataclasses.replace(h, end=end, value=text[h.start:end]), True
        out.append(h)
    return out if changed else hits


def _payload_end(text: str, pos: int):
    """The end of the OSC text that `pos` lies in (the offset of its terminator), or None outside one."""
    opener = max(text.rfind("\x1b]", 0, pos), text.rfind("\x9d", 0, pos))
    if opener < 0:
        return None
    if _TERMINATOR.search(text, opener, pos):
        return None                                          # that command ended before pos
    m = _TERMINATOR.search(text, pos)
    return m.start() if m else None


def add(text: str, hits: list, scan_one) -> list:
    """hits and each value that the scan of a window title on its own finds (scan_one), at its own place in the title
    of `text`, where no hit lies yet; the hits stay as they are. Each distinct title text is scanned once, and
    MAX_TITLES counts distinct texts (a shell sets the same title at each prompt). A deadline that passes raises
    ScanIncomplete with the findings so far, in the offsets of `text` (never those of a title)."""
    extra: list = []
    hits = _cut_at_title_ends(text, hits)

    def so_far() -> list:
        return sorted(hits + extra, key=lambda m: (m.start, m.end)) if extra else hits
    # the hits sorted by start, with the largest end up to each: one look-up per value (titles do not overlap each
    # other, and the values of one title's scan do not overlap)
    starts, reach, top = [], [], -1
    for st, en in sorted((h.start, h.end) for h in hits):
        top = max(top, en)
        starts.append(st)
        reach.append(top)

    def free(a: int, b: int) -> bool:
        k = bisect.bisect_left(starts, b)                    # the hits that start before b
        return k == 0 or reach[k - 1] <= a
    seen: dict = {}
    try:
        for t in _TITLE_RE.finditer(text):
            title, base = t.group(1), t.start(1)
            if title not in seen:
                if len(seen) >= MAX_TITLES:
                    continue
                if seen and _deadline.passed():
                    raise _deadline.ScanIncomplete(so_far())
                seen[title] = scan_one(title)
            for m in seen[title]:
                a, b = base + m.start, base + m.end
                if free(a, b):                               # else a hit of the whole text is there already
                    extra.append(dataclasses.replace(m, start=a, end=b, value=text[a:b]))
    except _deadline.ScanIncomplete:
        raise _deadline.ScanIncomplete(so_far()) from None   # a cut title scan has the offsets of the title
    return so_far()
