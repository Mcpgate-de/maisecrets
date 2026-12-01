"""The matches of a label regex, tried only where a match can start (#129).

The personal-data pass runs regexes such as `(?i)(?<![a-z])(?:date of birth|dob|...)` over the whole text. A look-behind
or a case-insensitive first letter stops the start search of `re`, so its engine tries the whole pattern at each
offset. `finditer(rx, text)` gives the same matches: a regex in C finds each next place where one of the leading
literals of the pattern stands, and the pattern is tried only there, with `rx.match(text, place)`.

Why no match is lost:
- every match starts with one of the literals (`_leads`: a part that consumes nothing is skipped, a literal or a class
  of a few literals is taken, an alternative or an optional part gives each of its ways, anything else ends the
  literal; a literal cut short still starts each match);
- the finder searches a copy of the text in which each character stands for its group: the characters that `re`
  itself matches to each other under re.IGNORECASE (no str.lower(): its rules differ from those of `re` for some
  characters, and it can change the length). The copy has the offsets of the text, and its literals are the groups of
  the pattern's literals, so the finder finds each place where the pattern's literal can match, with or without the
  pattern's flags; a character that matches two groups sends the text back to `rx.finditer`;
- `rx.match(text, place)` is the attempt that `finditer` makes at that place: the look-behind sees the text before it;
- the places are tried in order, each one at or after the end of the last match, as `finditer` does; no match is empty.
A pattern without such literals, and a short text, take `rx.finditer(text)` as before."""
from __future__ import annotations

import re
import threading

MIN_TEXT = 32768       # below it the copy and the groups cost more than they save
MAX_CHARS = 512        # more distinct characters: the text runs as before (_folded)
_DENSE = 16            # more tries than one per this many characters: the rest runs in rx.finditer
_LIM, _LEN = 512, 3    # at most this many literals, each cut to this length: longer ones made the finder slower
# the caches of the process below grow with each new pattern and alphabet: they are bounded because only the fixed
# module regexes of the pass come here; do not route a user's or another dynamic regex through this module
_LEADS: dict = {}      # (pattern, flags) -> its leading literals or None; a cache of the process
_FINDERS: dict = {}    # (literals, the groups of their characters) -> the finder
_CANON: dict = {}      # alphabet -> its groups
_ANY_OF: dict = {}     # alphabet -> the alternation of its characters under re.IGNORECASE
_GROUP_OF: dict = {}   # (alphabet, character) -> its group; the case rules of this Python, the same for every text
_SLOT = threading.local()   # the last text of this thread and its copies: a scan in another thread has its own


def _parser():
    try:
        import re._constants as constants
        import re._parser as parser
    except ImportError:            # Python before 3.11
        import sre_constants as constants
        import sre_parse as parser
    return parser, constants


def _seq(items, C, reps) -> set | None:
    """The literal starts of a sequence: every string it matches starts with one of them. None: no literal start."""
    cur = {""}
    i = 0
    while i < len(items):
        if min(map(len, cur)) >= _LEN:
            return cur
        op, av = items[i]
        rest = list(items[i + 1:])
        if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
            i += 1                     # consumes nothing
            continue
        if op is C.LITERAL:
            cur = {c + chr(av) for c in cur}
            i += 1
            continue
        if op is C.IN and 0 < len(av) <= 6 and all(o is C.LITERAL for o, _ in av):
            cur = {c + chr(v) for c in cur for _, v in av}
            i += 1
            if len(cur) > _LIM:
                return _cut(cur)
            continue
        if op is C.SUBPATTERN:
            sub = _seq(list(av[-1]) + rest, C, reps)
        elif op is C.BRANCH:
            sub = set()
            for b in av[1]:
                s = _seq(list(b) + rest, C, reps)
                if s is None:
                    sub = None
                    break
                sub |= s
        elif op in reps:
            lo, hi, body = av[0], av[1], list(av[2])
            sub = _seq(body + rest, C, reps) if hi <= 1 else _seq(body, C, reps)
            if sub is not None and lo == 0:
                skip = _seq(rest, C, reps)
                sub = None if skip is None else sub | skip
        else:
            return cur if cur != {""} else None
        if not sub:
            return cur if cur != {""} else None
        new = {c + s for c in cur for s in sub}
        return new if len(new) <= _LIM else _cut(new)
    return cur if cur != {""} else None


def _cut(starts: set) -> set:
    """Shorter literals until at most _LIM remain: a shorter literal still starts each match."""
    k = max(map(len, starts))
    while len(starts) > _LIM and k > 1:
        k -= 1
        starts = {x[:k] for x in starts}
    return starts


def leads(pattern: str, flags: int) -> tuple | None:
    """The leading literals of a pattern (as written, at most _LEN characters), or None when a match can start with
    something else (an empty way, a class, a back reference) or the parser fails."""
    parser, C = _parser()
    reps = tuple(x for x in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)) if x is not None)
    try:
        starts = _seq(list(parser.parse(pattern, flags)), C, reps)
    except Exception:  # noqa: BLE001 - no literals: the pattern runs as before
        return None
    if not starts or "" in starts or len(starts) > _LIM:
        return None
    starts = {s[:_LEN] for s in starts}
    keep: list = []
    for s in sorted(starts, key=len):
        if not any(s.startswith(k) for k in keep):
            keep.append(s)
    return tuple(sorted(keep))


def _leads_of(rx):
    key = (rx.pattern, rx.flags)
    if key not in _LEADS:
        _LEADS[key] = leads(rx.pattern, rx.flags)
    return _LEADS[key]


_ASCII = frozenset(map(chr, range(0x20, 0x7F)))


def _canon(alphabet: frozenset) -> dict:
    """One character for each group of the alphabet that `re` matches to each other under re.IGNORECASE (S, s and
    the long s are one group). A group that is more than an equivalence only gives more places."""
    out = _CANON.get(alphabet)
    if out is None:
        out, done = {}, []
        for c in sorted(alphabet):
            for d in done:
                if re.fullmatch(re.escape(d), c, re.IGNORECASE) or re.fullmatch(re.escape(c), d, re.IGNORECASE):
                    out[c] = out[d]
                    break
            else:
                out[c] = c
            done.append(c)
        _CANON[alphabet] = out
    return out


_TWO = object()   # a character that re matches to two groups


def _group_of(alphabet: frozenset, canon: dict, x: str):
    """The group of the alphabet that `re` matches x to under re.IGNORECASE: a character, None for no group, _TWO."""
    key = (alphabet, x)
    got = _GROUP_OF.get(key)
    if got is not None:
        return got
    anyof = _ANY_OF.get(alphabet)
    if anyof is None:
        anyof = _ANY_OF[alphabet] = re.compile("|".join(re.escape(c) for c in sorted(alphabet)), re.IGNORECASE)
    # the alternation of the same literals first: it matches x exactly when one of them does. A character of no group
    # is not kept: only the case forms of the alphabet are, so the cache stays small (codex review)
    if not anyof.fullmatch(x):
        return None
    to = {canon[c] for c in alphabet if re.fullmatch(re.escape(c), x, re.IGNORECASE)}
    if not to:
        return None
    got = _GROUP_OF[key] = _TWO if len(to) > 1 else to.pop()
    return got


_MANY = frozenset()   # the mark of a text with more than MAX_CHARS distinct characters


def _distinct(text: str) -> frozenset:
    """The distinct characters of the text, or _MANY as soon as there are more than MAX_CHARS: the set is built in
    pieces of MAX_CHARS characters, so it never holds more than 2 * MAX_CHARS (codex review)."""
    seen: set = set()
    for i in range(0, len(text), MAX_CHARS):
        seen.update(text[i:i + MAX_CHARS])
        if len(seen) > MAX_CHARS:
            return _MANY
    return frozenset(seen)


def _folded(text: str, alphabet: frozenset):
    """The text with each character in place of the group of the alphabet that `re` matches it to under
    re.IGNORECASE, as (copy, canon); a character that matches none stays. The same length and offsets as the text.
    None when a character matches two groups (the copy cannot say which one), or when the text has more than
    MAX_CHARS distinct characters (a text in another script: the check of each character costs more than it saves)."""
    slot = _SLOT
    if getattr(slot, "text", None) is not text:
        slot.text, slot.cache = text, {}     # its own slot: the text index of a scan stays (tests/test_scan_context)
    cache = slot.cache
    key = ("fold", alphabet)
    if key not in cache:
        chars = cache.get("chars")
        if chars is None:
            chars = cache["chars"] = _distinct(text)
        if chars is _MANY:
            cache[key] = None
            return None
        for k in [k for k in cache if isinstance(k, tuple) and k[0] == "fold"]:
            del cache[k]                     # one copy at a time: each copy is as long as the text (Gate B)
        canon = _canon(alphabet)
        table: dict = {}
        for x in chars:
            to = _group_of(alphabet, canon, x)
            if to is _TWO:
                cache[key] = None
                return None
            if to is not None and to != x:
                table[ord(x)] = to
        cache[key] = (text.translate(table), canon)
    return cache[key]


def finditer(rx, text: str):
    """rx.finditer(text): the same matches in the same order."""
    if len(text) < MIN_TEXT:
        if getattr(_SLOT, "text", None) is not None:
            _SLOT.text, _SLOT.cache = None, {}   # a long text and its copies are not kept past a short one
        return rx.finditer(text)
    found = _leads_of(rx)
    folded = None if found is None else _folded(text, _ASCII | {c for s in found for c in s})
    if folded is None:
        return rx.finditer(text)
    copy, canon = folded
    key = (found, tuple(sorted(canon.items())))
    finder = _FINDERS.get(key)
    if finder is None:
        finder = _FINDERS[key] = re.compile("|".join(re.escape("".join(canon[c] for c in s))
                                                     for s in sorted(found, key=len, reverse=True)))
    return _at_places(rx, finder, text, copy)


def _at_places(rx, finder, text: str, copy: str):
    """The matches of rx at the places of the finder in order; after more tries than one per _DENSE characters the
    rest of the text runs in rx.finditer from the end of the last match (a literal on nearly every character: the C
    loop of re is faster there). The same matches: finditer would go on from that end too, and no match is empty."""
    pos, tries, budget = 0, 0, max(64, len(text) // _DENSE)
    search, match = finder.search, rx.match
    c = search(copy)
    while c is not None:
        p = c.start()
        tries += 1
        if tries > budget:
            yield from rx.finditer(text, pos)
            return
        m = match(text, p)
        if m is not None:
            yield m
            pos = m.end() if m.end() > p else p + 1
        c = search(copy, max(p + 1, pos))   # the next place at or after the end of the last match


def release() -> None:
    """Forget the text of this thread and its copies: the personal-data pass calls it at its end."""
    _SLOT.text, _SLOT.cache = None, {}
