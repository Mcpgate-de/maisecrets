"""The matches of a US address regex, tried only on the lines of its anchor (#129).

`_US_TWO_LINES_RE` and `_US_ONE_LINE_RE` (personal.py) start with digits after a look-behind, so `re` finds no start
literal and tries the whole pattern at each offset of the text. Each match ends with an anchor: `, ` a state code and
a ZIP code, or `APO|FPO|DPO AA|AE|AP` and a ZIP code. `finditer(rx, text, lines_before)` searches the anchors (one
search in C), takes the line of each anchor and the `lines_before` lines above it, joins regions that overlap, and runs
`rx.finditer(text, lo, hi)` on each region.

Why the matches are the same as those of `rx.finditer(text)`:
- B1, the anchor: `_ANCHOR_RE` matches each anchor of both patterns (`[A-Z]{2}` holds every state code, and
  `[AFD]PO A[AEP]` every military form). The patterns have no re.IGNORECASE, and `\\d` is the same class. An anchor
  that `finditer` skips overlaps one that it finds, and an anchor holds no newline, so its line is taken.
- B2, the lines: outside its look-behinds, a pattern can take a newline only at `\\r?\\n` of the two-line form, once,
  before the anchor. No other part takes `\\n`. So a match lies in the line of its anchor and, for the two-line form,
  the line before it.
- B3, the ends of a region: `lo` is the start of a line and `hi` is the `\\n` at the end of a line, or the end of the
  text. A look-behind, `(?<=^)` and the `\\b` in it see the real text before `lo` (`re` keeps the start of the string).
  At `hi` a part that takes a character fails in both scans (`\\n` matches no part but `\\r?\\n`, and a match that takes
  it ends on a later line, whose region joins this one), and the final `(?![\\w-])` succeeds in both. So each attempt
  inside a region gives the result of the whole scan.
- B4, the order: each match lies in one region; the regions do not overlap and come in order, and no match is empty.
A text shorter than MIN_TEXT takes `rx.finditer(text)` as before."""
from __future__ import annotations

from .lazy_regex import LazyRx

MIN_TEXT = 32768       # below it the anchor search costs about what it saves
_ANCHOR_RE = LazyRx(r", [A-Z]{2} \d{5}|[AFD]PO A[AEP] \d{5}")


def finditer(rx, text: str, lines_before: int):
    """The matches of `rx.finditer(text)`, for a pattern whose every match holds an anchor of _ANCHOR_RE on its last
    line and spans at most `lines_before` line ends."""
    if len(text) < MIN_TEXT:
        yield from rx.finditer(text)
        return
    regions, lo, hi = [], -1, -1
    for a in _ANCHOR_RE.finditer(text):
        s = a.start()
        if s < hi:
            continue                        # on the last line of the region: taken
        start = text.rfind("\n", 0, s) + 1
        for _ in range(lines_before):
            if start == 0:
                break
            start = text.rfind("\n", 0, start - 1) + 1
        end = text.find("\n", a.end())
        if end < 0:
            end = len(text)
        if start <= hi:
            hi = end                        # the regions overlap: one region
            continue
        if hi >= 0:
            regions.append((lo, hi))
        lo, hi = start, end
    if hi >= 0:
        regions.append((lo, hi))
    if sum(b - a for a, b in regions) > len(text) // 2:
        yield from rx.finditer(text)        # anchors on most lines: one scan of the whole text costs less
        return
    for a, b in regions:
        yield from rx.finditer(text, a, b)
