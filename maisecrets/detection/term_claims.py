"""A listed term that a rule found too (moved from core.py, no change of behaviour).

The rule keeps its type, the span grows to cover both, and the kind is the term's (C26). The names of core.py stay
importable from there; core.py imports this module, and each function here reads core.py at call time.
"""
from __future__ import annotations

import bisect
from typing import TYPE_CHECKING

from .lazy_regex import LazyRx as _LazyRx

if TYPE_CHECKING:
    from .core import Match


def _claim(m: Match, text: str, found: list, starts: list, ends: list) -> None:
    """A listed term (maisecrets/terms.py) that a rule found too, as an email address or a token-shaped case number:
    the rule keeps its type, the span grows to cover both, and the kind is the term's. So the store keeps the entity
    id, never the term, and the placeholder is never resolved (C26). Without this the rule's kind won, the store kept
    the term, and its placeholder was resolved into commands and files (codex review of block 2)."""
    from . import core
    hit = [f for f in found if f.start < m.end and m.start < f.end]
    if not hit:
        return                   # an allowed value holds the span: the person allowed exactly that text
    if any(_WORD_CHAR_RE.search(text, f.start, m.start) or _WORD_CHAR_RE.search(text, m.end, f.end) for f in hit):
        # a rule hit that holds more than the term (a password with a listed name in it) keeps its span and its
        # kind: the store keeps the value whole, and a later output with it is masked whole. As a term the rest of
        # the password went out in clear in each later output (#19). The parts of the term outside the taken
        # spans are its own hits
        _term_rest(m, text, found, starts, ends)
        return
    a, b = min([m.start] + [f.start for f in hit]), max([m.end] + [f.end for f in hit])
    for f in hit:
        found.remove(f)
        i = starts.index(f.start)
        del starts[i], ends[i]
    if any(x < b and a < y for x, y in zip(starts, ends)):
        found.extend(hit)        # the union would reach another taken span: leave the rules' hits as they were
        for f in hit:
            i = bisect.bisect_left(starts, f.start)
            starts.insert(i, f.start)
            ends.insert(i, f.end)
        return
    i = bisect.bisect_left(starts, a)
    starts.insert(i, a)
    ends.insert(i, b)
    # a term on exactly the digits keeps their label (#169)
    label = hit[0].label if len(hit) == 1 and (hit[0].start, hit[0].end) == (a, b) else None
    found.append(core.Match(m.kind, hit[0].type, text[a:b], a, b, label=label))


_WORD_CHAR_RE = _LazyRx(r"\w")


def _term_rest(m: Match, text: str, found: list, starts: list, ends: list) -> None:
    """The parts of a term outside every taken span, each a hit of the term when it holds a word character."""
    from . import core
    lo, hi = bisect.bisect_left(ends, m.start + 1), bisect.bisect_left(starts, m.end)
    pos, pieces = m.start, []
    for x, y in zip(starts[lo:hi], ends[lo:hi]):
        if x > pos:
            pieces.append((pos, min(x, m.end)))
        pos = max(pos, y)
    if pos < m.end:
        pieces.append((pos, m.end))
    for a, b in pieces:
        if _WORD_CHAR_RE.search(text, a, b):
            i = bisect.bisect_left(starts, a)
            starts.insert(i, a)
            ends.insert(i, b)
            found.append(core.Match(m.kind, m.type, text[a:b], a, b))
