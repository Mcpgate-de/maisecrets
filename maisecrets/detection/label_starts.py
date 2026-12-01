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

import hashlib
import re
import sys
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
_BY_GROUP: dict = {}   # alphabet -> its groups and their alternations under re.IGNORECASE (_group_finders)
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


def _seq(items, C, reps, room: int = 0, state=None) -> dict | None:
    """The literal starts of a sequence, each with the most characters that stand before it in a match: every string
    the sequence matches holds one of them at an offset from 0 to that number. None: no literal start. With `room`, a
    part of bounded width before the first literal (a class, a run of letters) is passed over, at most `room`
    characters in all; with 0 (the personal-data pass) a literal starts each match, at offset 0."""
    cur = {"": 0}
    i = 0
    while i < len(items):
        if min(map(len, cur)) >= _LEN:
            return cur
        op, av = items[i]
        rest = list(items[i + 1:])
        bare = list(cur) == [""]       # no literal yet: a part may still be passed over
        if room and (op is getattr(C, "FAILURE", None) or (op is C.ASSERT_NOT and not list(av[1]))):
            # (?!) never matches: this way holds no string (FAILURE from Python 3.11). With room 0 (leads) the way
            # ends the literals as before
            return {}
        if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
            i += 1                     # consumes nothing
            continue
        if op is C.LITERAL:
            cur = {c + chr(av): k for c, k in cur.items()}
            i += 1
            continue
        if op is C.IN and 0 < len(av) <= 6 and all(o is C.LITERAL for o, _ in av):
            cur = {c + chr(v): k for c, k in cur.items() for _, v in av}
            i += 1
            if len(cur) > _LIM:
                return _cut(cur)
            continue
        left = room - cur[""] if bare else 0
        sub = None
        if op is C.SUBPATTERN:
            sub = _seq(list(av[-1]) + rest, C, reps, left, state)
        elif op is C.BRANCH:
            sub = {}
            for b in av[1]:
                s = _seq(list(b) + rest, C, reps, left, state)
                if s is None:
                    sub = None
                    break
                _merge(sub, s)
        elif op in reps:
            lo, hi, body = av[0], av[1], list(av[2])
            sub = _seq(body + rest, C, reps, left, state) if hi <= 1 else _seq(body, C, reps, left, state)
            if sub is not None and lo == 0:
                skip = _seq(rest, C, reps, left, state)
                sub = None if skip is None else _merge(sub, skip)
        if sub is None:
            width = _width(op, av, state) if bare and left > 0 else None
            if width is not None and width <= left:
                cur = {"": cur[""] + width}     # passed over: the literal after it stands up to `width` further on
                i += 1
                continue
            return cur if not bare else None
        base = cur[""] if bare else 0
        new: dict = {}
        for c, kc in cur.items():
            for s, ks in sub.items():
                _merge(new, {c + s: max(kc, base + ks)})
        return new if len(new) <= _LIM else _cut(new)
    return cur if list(cur) != [""] else None


def _merge(into: dict, more: dict) -> dict:
    """The literals of both, each with the larger offset."""
    for s, k in more.items():
        if into.get(s, -1) < k:
            into[s] = k
    return into


def _width(op, av, state) -> int | None:
    """The most characters one part of a pattern can match, or None when it has no bound (or no parse state)."""
    if state is None:
        return None
    parser, _C = _parser()
    try:
        hi = parser.SubPattern(state, [(op, av)]).getwidth()[1]
    except Exception:  # noqa: BLE001 - not known: the part ends the literal
        return None
    return hi if hi < 1000 else None


def _cut(starts: dict) -> dict:
    """Shorter literals until at most _LIM remain: a shorter literal still starts each match (with the larger
    offset)."""
    k = max(map(len, starts))
    while len(starts) > _LIM and k > 1:
        k -= 1
        cut: dict = {}
        for x, off in starts.items():
            _merge(cut, {x[:k]: off})
        starts = cut
    return starts


def leads(pattern: str, flags: int) -> tuple | None:
    """The leading literals of a pattern (as written, at most _LEN characters), or None when a match can start with
    something else (an empty way, a class, a back reference) or the parser fails."""
    got = leads_near(pattern, flags, 0)
    return None if got is None else tuple(sorted(got))


def leads_near(pattern: str, flags: int, room: int) -> dict | None:
    """The literals of a pattern that stand at most `room` characters after the start of each match (a run of letters
    of bounded length or a class before them is passed over), each with its most offset: {literal: offset}. None when
    a match can hold no such literal, or the parser fails. With room 0 these are the leading literals (leads)."""
    parser, C = _parser()
    reps = tuple(x for x in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)) if x is not None)
    try:
        parsed = parser.parse(pattern, flags)
        starts = _seq(list(parsed), C, reps, room, getattr(parsed, "state", None))
    except Exception:  # noqa: BLE001 - no literals: the pattern runs as before
        return None
    if not starts or "" in starts or len(starts) > _LIM:
        return None
    cut: dict = {}
    for s, k in starts.items():
        _merge(cut, {s[:_LEN]: k})
    keep: dict = {}
    for s in sorted(cut, key=len):
        k = next((k for k in keep if s.startswith(k)), None)
        if k is None:
            keep[s] = cut[s]
        else:
            keep[k] = max(keep[k], cut[s])    # the shorter literal stands for both: the larger offset
    return dict(sorted(keep.items()))


def table_key(pattern: str, flags: int, room: int) -> str:
    """The key of a pattern in label_tables.LEADS."""
    return hashlib.sha256(f"{int(flags)}\n{room}\n{pattern}".encode("utf-8", "surrogatepass")).hexdigest()[:24]


def _tables():
    """The tables built ahead (label_tables.py), imported at the first long text: a short text never needs them. Only
    on an exact runtime (implementation, the whole Python version, Unicode data) on which the generator gave the same
    tables; elsewhere empty ones, so each entry is computed as before."""
    from . import label_tables
    import unicodedata
    if (sys.implementation.name, tuple(sys.version_info), unicodedata.unidata_version) in label_tables.RUNTIMES:
        return label_tables
    return _NO_TABLES


class _NO_TABLES:
    LEADS: dict = {}
    CANON: dict = {}


def _leads_of(rx, room: int = 0):
    key = (rx.pattern, rx.flags, room)
    if key not in _LEADS:
        if len(_LEADS) > 512:
            _LEADS.clear()    # the label rules of core take a pattern per set of label languages: kept bounded
        got = _tables().LEADS.get(table_key(rx.pattern, rx.flags, room), _MISSING)
        got = _LEADS[key] = leads_near(rx.pattern, rx.flags, room) if got is _MISSING else (
            None if got is None else dict(got))
        return got           # not read back: another thread may clear the cache in between (Gate B)
    return _LEADS.get(key)


_MISSING = object()


_ASCII = frozenset(map(chr, range(0x20, 0x7F)))


def _canon(alphabet: frozenset) -> dict:
    """One character for each group of the alphabet that `re` matches to each other under re.IGNORECASE (S, s and
    the long s are one group). A group that is more than an equivalence only gives more places. From the table built
    ahead when it holds the alphabet (the pairwise search cost 5 to 7 ms of each process, #129)."""
    out = _CANON.get(alphabet)
    if out is None:
        chars = "".join(sorted(alphabet))
        groups = _tables().CANON.get(chars)
        out = _CANON[alphabet] = dict(zip(chars, groups)) if groups is not None else _canon_computed(alphabet)
    return out


def _canon_computed(alphabet: frozenset) -> dict:
    """_canon by asking `re` for each pair of characters: the reference of the table."""
    out, done = {}, []
    for c in sorted(alphabet):
        for d in done:
            if re.fullmatch(re.escape(d), c, re.IGNORECASE) or re.fullmatch(re.escape(c), d, re.IGNORECASE):
                out[c] = out[d]
                break
        else:
            out[c] = c
        done.append(c)
    return out


_TWO = object()   # a character that re matches to two groups


def _group_of(alphabet: frozenset, canon: dict, x: str):
    """The group of the alphabet that `re` matches x to under re.IGNORECASE: a character, None for no group, _TWO.
    Two calls of `re` per character: one alternation of the groups in order and one in the reverse order. Each gives
    the first group that matches x, so both give the same group exactly when x matches one group only (each character
    asked against each letter of the alphabet cost about 3 ms of each process, #129)."""
    key = (alphabet, x)
    got = _GROUP_OF.get(key)
    if got is not None:
        return got
    groups, forward, backward = _group_finders(alphabet, canon)
    first = forward.fullmatch(x)
    if first is None:
        return None     # a character of no group is not kept: only the case forms of the alphabet are (codex review)
    last = backward.fullmatch(x)
    a = groups[first.lastindex - 1]
    got = _GROUP_OF[key] = a if last is not None and groups[len(groups) - last.lastindex] == a else _TWO
    return got


def _group_finders(alphabet: frozenset, canon: dict) -> tuple:
    """(the groups in order, their alternation in that order, and in the reverse order), each group one capture
    group of its characters."""
    got = _BY_GROUP.get(alphabet)
    if got is None:
        groups = sorted(set(canon.values()))
        members: dict = {}
        for c in sorted(alphabet):
            members.setdefault(canon[c], []).append(re.escape(c))

        def alternation(order):
            return re.compile("|".join("(" + "|".join(members[g]) + ")" for g in order), re.IGNORECASE)
        got = _BY_GROUP[alphabet] = (groups, alternation(groups), alternation(groups[::-1]))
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
    return finditer_near(rx, text, 0)


def finditer_near(rx, text: str, room: int, extra: frozenset = frozenset()):
    """rx.finditer(text): the same matches in the same order. With `room`, a match may start up to that many
    characters before its literal (leads_near): each start in that reach of a literal is tried, in order. `extra`:
    more characters for the alphabet of the copy, so that regexes with other literals share one copy of the text."""
    if len(text) < MIN_TEXT:
        if getattr(_SLOT, "text", None) is not None:
            _SLOT.text, _SLOT.cache = None, {}   # a long text and its copies are not kept past a short one
        return rx.finditer(text)
    found = _leads_of(rx, room)
    folded = None if found is None else _folded(text, _ASCII | extra | {c for s in found for c in s})
    if folded is None:
        return rx.finditer(text)
    copy, canon = folded
    key = (tuple(found.items()), tuple(sorted(canon.items())))
    got = _FINDERS.get(key)
    if got is None:
        if len(_FINDERS) > 512:
            _FINDERS.clear()
        offs: dict = {}
        for s, k in found.items():
            _merge(offs, {"".join(canon[c] for c in s): k})
        # in the copy a literal can be the start of a longer one: the finder takes the longer, so it carries the
        # larger offset of both
        offs = {s: max(k for t, k in offs.items() if s.startswith(t)) for s in offs}
        got = _FINDERS[key] = (re.compile(_trie(offs)), offs)
    finder, offs = got
    if not any(offs.values()):
        return _at_places(rx, finder, text, copy)
    return _near_places(rx, finder, offs, text, copy)


def _trie(words) -> str:
    """One regex of the literals as a tree (pass|passe|pw: p(?:ass(?:e)?|w)): it matches the same strings at the same
    places as their alternation, the longest one first, and `re` tries one branch per letter instead of each literal
    (two to three times faster on 1 MB with the 77 literals of a label rule)."""
    tree: dict = {}
    for w in words:
        node = tree
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = {}

    def emit(node: dict) -> str:
        alts = [re.escape(ch) + emit(sub) for ch, sub in sorted(node.items()) if ch]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        if "" in node:      # a literal ends here: the longer ones first, then this one
            return ("(?:" + body + ")" if len(alts) == 1 else body) + "?"
        return body
    return emit(tree)


def _near_places(rx, finder, offs: dict, text: str, copy: str):
    """The matches of rx at each start that lies in the reach of a literal place (from the place minus the offset of
    its literal to the place), in order, each at or after the end of the last match. A start in no reach cannot start
    a match (leads_near). After more tries than one per _DENSE characters the rest runs in rx.finditer."""
    most = max(offs.values())
    tries, budget = 0, max(64, len(text) // _DENSE)
    search, match = finder.search, rx.match
    near: list = []            # (place, first start of its reach) of the places from s to s + most, in order
    look, s = 0, 0             # where the finder goes on; the next start to try
    while True:
        if look is not None and look < s:
            look = s                 # a place before s reaches no start from s on: inside a long match (Gate B)
        while look is not None and look <= s + most:
            c = search(copy, look)
            if c is None:
                look = None
                break
            near.append((c.start(), c.start() - offs[c.group()]))
            look = c.start() + 1
        while near and near[0][0] < s:
            near.pop(0)              # its reach ends before s
        # a place the finder has not given yet stands at `look` or later: its reach starts at look - most or later
        later = None if look is None else look - most
        if not near:
            if later is None:
                return
            s = later                # not reached today (the finder always gives the next place); kept as a guard
            continue
        first = min(a for _p, a in near)
        if first > s:
            s = first if later is None else min(first, later)
            continue
        tries += 1
        if tries > budget:
            yield from rx.finditer(text, s)
            return
        m = match(text, s)
        if m is None:
            s += 1
            continue
        yield m
        s = m.end() if m.end() > s else s + 1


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
