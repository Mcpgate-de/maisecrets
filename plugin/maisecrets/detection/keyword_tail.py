"""The vendored keyword rules of detect-secrets and the curl rules of betterleaks, matched in linear time (core.py
builds them)."""
from __future__ import annotations

import array
import itertools
import re
import threading
from typing import TYPE_CHECKING

from .lazy_regex import LazyRx as _LazyRx

if TYPE_CHECKING:
    from .core import Rule


# the label tail of the vendored keyword rules: `<keyword>\w*` and then a separator. On `password=` and a long run of
# letters with no space, each keyword inside the run (pwd, key) took the rest of the run and gave it back one character
# at a time (the rule with a quote and a semicolon tried 50 more characters each time): quadratic, 320 KB took 10 s,
# also in 0.6.15. What follows `\w*` in these rules never starts with a word character (a quote, ], a space, a colon,
# =, or `[^\s]{0,50}?` that a shorter run can only reach less far with), so the regex matches only where `\w*` takes
# the whole run. _KeywordTail finds each keyword, jumps to the end of its word run with an index of the runs, and runs
# the rest of the regex once per run end: the same matches, in linear time. tests/test_scan_bounds.py compares it
# with the vendored regex on runs of 0 to 5000 characters
class _KeywordTail:
    r"""A vendored keyword regex `(<alternatives>)\w*<tail>` matched without backtracking into the word run."""
    __slots__ = ("pattern", "flags", "_prefix", "_alts", "_any", "_tail", "_heads", "_alone", "_cross", "_rx",
                 "_bounded", "_runs")

    def __init__(self, pattern: str, keywords_prefix: str, alts: list, flags: int) -> None:
        self.pattern, self.flags, self._prefix, self._alts = pattern, flags, keywords_prefix, alts
        self._any = self._tail = None
        self._heads: list = []
        self._alone: list = []
        self._bounded = None    # whether the keyword group has a bounded length (_shared_places), worked out once

    def _compile(self) -> None:
        if self._any is not None:
            return
        tail = self.pattern[len(self._prefix) + len("\\w*"):]
        any_ = re.compile(self._prefix, self.flags)
        groups = any_.groups
        # the alternatives that can match a character outside a word (mot de passe): only they can start inside a
        # word run and end past it. Every other one ends inside the run, at the run's end once \w* has run
        cross = [a for a in self._alts if _CROSS_CHARS_RE.search(_LOOKAROUND_RE.sub("", a))]
        self._rx = re.compile(self.pattern, self.flags)
        # a head per alternative (the others never match, keep the group numbers), compiled where the alternative
        # alone matches (a head holds all alternatives: 18 ms each, 3 s of a hook's first long text)
        self._alone = [re.compile("(?<!mai)(?:" + a + ")", self.flags) for a in self._alts]
        self._heads = [None] * len(self._alts)
        self._tail = re.compile("()" * groups + tail, self.flags)   # empty groups keep the numbers of backreferences
        self._cross = re.compile("(?<!mai)(?:" + "|".join(cross) + ")", self.flags) if cross else None
        self._runs = _run_labels(self._alts, self.flags)
        self._any = any_   # last: another thread takes a set _any for a complete rule

    def finditer(self, text: str):
        return self._finditer_on(text, text)

    def _finditer_on(self, text: str, view: str):
        """The matches in `view`, `text` or a copy of the same length that the key words read alike: the places shared
        by the keyword rules are those of `text`."""
        self._compile()
        runs = self._runs
        if not (runs and runs[3].search(view)) and _LONG_WORD_RUN_RE.search(view) is None:
            # no word run of 200 characters: the vendored regex backtracks at most that far per keyword, and its C
            # loop is faster than this one on ordinary lines
            places = _shared_places(text, (self._prefix, self.flags), self._any, self._has_bounded_width())
            if places is None:
                yield from self._rx.finditer(view)
                return
            # each match starts with the keyword group, so the regex runs only where the group matches. The six
            # keyword rules of detect-secrets share the group and its places (#129)
            pos = 0
            for p in places:
                if p < pos:
                    continue
                r = self._rx.match(view, p)
                if r is not None:
                    yield r
                    pos = r.end() if r.end() > p else p + 1
            return
        text = view
        tails: dict = {}
        word = _WORD_RUN_ANY_RE
        pos, n = 0, len(text)
        # the loop of long runs searches as before: places listed ahead would visit each keyword inside a run that
        # this loop jumps over in one step (Gate B of #129: 2 to 3 times slower on a run dense with keywords)
        while pos <= n:
            m = self._any.search(text, pos)
            if m is None:
                return
            p = m.start()
            w = word.match(text, m.end())
            u = runs[0].match(text, p) if runs and runs[3].match(text, p) else None   # a Thai label with a long run
            if u is None and (w is None or w.end() - m.end() < 200):
                # a short word run after the keyword: the vendored regex at p backtracks at most that far, and it is
                # the same regex. Only a keyword before a long run takes the loop below (codex verification of 0.6.16:
                # one long word made the whole text slow)
                r = self._rx.match(text, p)
                if r is not None:
                    yield r
                    pos = r.end() if r.end() > p else p + 1
                else:
                    pos = p + 1
                continue
            hit = None
            e = -1
            # the first alternative to match at p is the one the regex tries first: the search found it
            for h in itertools.chain((m,), (self._head(i).match(text, p) for i, alone in enumerate(self._alone)
                                            if alone.match(text, p) is not None)):
                if h is None:
                    continue
                q = h.end()
                w = word.match(text, q)
                e = w.end() if w is not None else q     # \w* takes the whole run after the keyword
                if e not in tails:
                    tails[e] = self._tail.match(text, e)
                t = tails[e]
                if t is not None:
                    hit = _HeadTail(text, h, t)
                    break
            if hit is None:
                pos = p + 1
                run = word.match(text, p)
                if run is not None and run.end() == e and e > pos:
                    # p starts a word run whose rest failed: a keyword later in the run that stays in it fails too.
                    # Only an alternative that leaves the run can start a match before its end
                    c = self._cross.search(text, pos, e + 256) if self._cross is not None else None
                    pos = c.start() if c is not None and c.start() < e else e
                if u is not None:
                    # the label took its whole run: a label later in the run ends there too, with the same \w* and
                    # tail, and fails. Only a label of bounded length may start a match in the run
                    r = runs[1].match(text, p)
                    if r is not None and r.end() == u.end() > pos:
                        c = runs[2].search(text, p + 1, u.end() + 256) if runs[2] is not None else None
                        pos = max(pos, c.start() if c is not None and c.start() < u.end() else u.end())
                continue
            yield hit
            pos = hit.end() if hit.end() > p else p + 1

    def _has_bounded_width(self) -> bool:
        """Whether every match of the keyword group has a bounded length (a Thai label ends in a run of any length).
        Kept on the instance: its life is that of the regex (_LabelSubset caches a bounded number of them)."""
        if self._bounded is None:
            try:
                import re._parser as parser
            except ImportError:            # Python before 3.11
                import sre_parse as parser
            try:
                self._bounded = parser.parse(self._prefix, self.flags).getwidth()[1] < 1000
            except Exception:  # noqa: BLE001 - not known: no places
                self._bounded = False
        return self._bounded

    def _head(self, i: int):
        head = self._heads[i]
        if head is None:
            head = self._heads[i] = re.compile("(?<!mai)(" + "|".join(a if j == i else "(?!)" + a
                                                                      for j, a in enumerate(self._alts)) + ")",
                                               self.flags)
        return head

    def search(self, text: str):
        return next(self.finditer(text), None)

    @property
    def groups(self) -> int:
        self._compile()
        return self._tail.groups


# a text of this length and longer shares the places of its keyword group between the rules; a shorter one (most
# lines of a text) runs the vendored regex as before: there the places cost more than they save
_SHARED_MIN = 4096
_SHARED = threading.local()     # per thread: the last text a keyword rule saw and its places
_DENSE = array.array("q")       # the mark of a text with too many places: no list is kept


def _shared_places(text: str, key: tuple, rx, bounded: bool):
    """The places of `rx` in `text` when a keyword rule saw this same text object before, else None (#129).

    The first rule on a text runs the vendored regex: a line that each rule cuts out anew is a new object, never seen
    again, and would only pay for its places. A text that the next rule gets again (a one-line text, the whole text)
    gets its places at that second rule, and each later rule reads them. One text per thread and the places of one
    keyword group are kept, by identity, until a keyword rule of the same thread sees another text (also after the
    scan: as the text index keeps its text), with at most one place per 8 characters; a subclass of str is never
    kept. A keyword group that can match a run of any length (a Thai label ends in a run of Thai letters) never takes
    the places: a search from each place would read the rest of the run again (codex review)."""
    slot = _SHARED
    if len(text) < _SHARED_MIN or type(text) is not str or not bounded:
        if getattr(slot, "text", None) is not None:
            slot.text, slot.key, slot.places = None, None, None   # a long text is not kept past the next short one
        return None
    if getattr(slot, "text", None) is not text or slot.key != key:
        slot.text, slot.key, slot.places = text, key, None
        return None
    if slot.places is None:
        # a text dense with keywords keeps no list: at most one place per 8 characters is listed, so the slot holds at
        # most as many bytes as the text has characters (codex review); the rules then run the vendored regex
        slot.places = _places(text, rx, len(text) // 8)
    return None if slot.places is _DENSE else slot.places


def _places(text: str, rx, most: int) -> array.array:
    """Each offset where `rx` matches in `text`, an overlapping one too; _DENSE as soon as there are more than
    `most`."""
    got, pos, n, search = array.array("q"), 0, len(text), rx.search
    while pos <= n:
        m = search(text, pos)
        if m is None:
            break
        if len(got) >= most or len(got) > (m.start() >> 3) + 64:
            return _DENSE     # also early: a text dense from its start gives up after a few places, not at its end
        got.append(m.start())
        pos = m.start() + 1
    return got


def _run_labels(alts: list, flags: int):
    r"""(the labels that end in a run of any length, the run, the other labels, such a label with a long run), or None:
    a Thai label ends in [\u0E00-\u0E7F]*, and the vendored regex gave its run back to \w* one letter at a time
    (quadratic). A long run is _RUN_GATE characters of the run, or _WORDS_GATE word characters in a row that start in
    it: with a shorter run the vendored regex reads a few characters at most. None when there is no such label, or
    the runs differ, or another label is longer than 200 characters."""
    widths = [_max_width(a, flags) for a in alts]
    long = [a for a, w in zip(alts, widths) if w >= 1000]
    ends = {_RUN_END_CLASS_RE.search(a) for a in long}
    if not long or None in ends or len({m.group(1) for m in ends}) != 1 or any(200 < w < 1000 for w in widths):
        return None
    run = ends.pop().group(1)
    # only a short label that can start with a letter of the run can start inside the run: the search for the others
    # read every place of the run and found nothing (Thai prose: 3 times the cost of the vendored regex, codex)
    starts = _run_letters(run, flags)
    short = [a for a, w in zip(alts, widths) if w < 1000 and _may_start_with(a, flags, starts)]
    heads = "|".join(a[:-len(run) - 1] for a in long)
    return (re.compile("(?<!mai)(?:" + "|".join(long) + ")", flags), re.compile(run + "+", flags),
            re.compile("(?<!mai)(?:" + "|".join(short) + ")", flags) if short else None,
            re.compile("(?<!mai)(?:%s)(?:%s{%d}|%s*?\\w{%d})" % (heads, run, _RUN_GATE, run, _WORDS_GATE), flags))


def _parser():
    try:
        import re._parser as parser
    except ImportError:            # Python before 3.11
        import sre_parse as parser
    return parser


def _run_letters(run: str, flags: int):
    """A test of one character against the run class: the regex engine decides, with its own case folds (the
    Kelvin sign is a k under re.IGNORECASE)."""
    return re.compile(run, flags).fullmatch


def _may_start_with(pattern: str, flags: int, letters) -> bool:
    """Whether a match of `pattern` may start with a character that `letters` accepts (True where not known)."""
    parser = _parser()
    try:
        return _first_meets(parser.parse(pattern, flags), letters, parser)
    except Exception:  # noqa: BLE001 - not known
        return True


def _first_meets(items, letters, parser) -> bool:
    for op, av in items:
        if op in (parser.AT, parser.ASSERT, parser.ASSERT_NOT):
            continue                       # reads no character
        if op is parser.LITERAL:
            return letters(chr(av)) is not None
        if op is parser.IN:
            for o, v in av:
                if o is parser.LITERAL and letters(chr(v)) is not None or o not in (parser.LITERAL, parser.RANGE):
                    return True
                if o is parser.RANGE and (v[1] - v[0] > 4096 or
                                          any(letters(chr(x)) is not None for x in range(v[0], v[1] + 1))):
                    return True
            return False
        if op is parser.SUBPATTERN:
            subs, empty = [av[-1]], av[-1].getwidth()[0] == 0
        elif op is parser.BRANCH:
            subs, empty = av[1], any(b.getwidth()[0] == 0 for b in av[1])
        elif op in (parser.MAX_REPEAT, parser.MIN_REPEAT, getattr(parser, "POSSESSIVE_REPEAT", None)):
            subs, empty = [av[2]], av[0] == 0 or av[2].getwidth()[0] == 0
        else:
            return True
        if any(_first_meets(s, letters, parser) for s in subs):
            return True
        if not empty:
            return False
    return True


def _max_width(pattern: str, flags: int) -> int:
    try:
        import re._parser as parser
    except ImportError:            # Python before 3.11
        import sre_parse as parser
    try:
        return parser.parse(pattern, flags).getwidth()[1]
    except Exception:  # noqa: BLE001 - not known: of any length
        return 1 << 30


class _HeadTail:
    """A match of _KeywordTail: the groups of the keyword from the head, the rest from the tail."""
    __slots__ = ("_text", "_h", "_t", "_n")

    def __init__(self, text: str, h, t) -> None:
        self._text, self._h, self._t, self._n = text, h, t, h.re.groups

    def group(self, i: int = 0):
        if i == 0:
            return self._text[self._h.start():self._t.end()]
        return self._h.group(i) if i <= self._n else self._t.group(i)

    def start(self, i: int = 0) -> int:
        if i == 0:
            return self._h.start()
        return self._h.start(i) if i <= self._n else self._t.start(i)

    def end(self, i: int = 0) -> int:
        if i == 0:
            return self._t.end()
        return self._h.end(i) if i <= self._n else self._t.end(i)

    def span(self, i: int = 0) -> tuple:
        return self.start(i), self.end(i)


_WORD_RUN_ANY_RE = _LazyRx(r"\w+")
_LONG_WORD_RUN_RE = _LazyRx(r"\w{200}")
_RUN_GATE, _WORDS_GATE = 16, 8   # a label with a run this long, or this many word characters, takes the loop
_RUN_END_CLASS_RE = _LazyRx(r"(\[[^\]]*\])\*\Z")
_LOOKAROUND_RE = _LazyRx(r"\(\?<?[=!][^()]*\)")
_CROSS_CHARS_RE = _LazyRx(r"[ .\[-]|\\[sWdbBSD]")   # a space, a dot, a class, a hyphen or a non-word escape


# the vendored rule ds-keyword-preceded-by-equal-comparison-signs-quotes-required starts with its opening quote:
# ([\'"`])<value>(\1)<tail>. A value opened by a backtick may hold backticks, so the regex read the rest of the
# quote run from each backtick of a line with a key word: `a`a`a… was quadratic (#246). A backtick opens a match only
# when the run after it holds a closing backtick that the tail follows; _QuoteFirst runs the vendored regex at those
# backticks only, and a copy without the backtick opener everywhere else: the same matches, in linear time
class _QuoteFirst:
    r"""A vendored keyword regex `([\'"`])<value>(\1)<tail>` matched in linear time."""
    __slots__ = ("pattern", "flags", "_parts")
    PREFIX = "([\\'\"`])"

    def __init__(self, pattern: str, flags: int) -> None:
        self.pattern, self.flags, self._parts = pattern, flags, None

    def _compile(self) -> tuple:
        if self._parts is None:
            p, f = self.pattern, self.flags
            self._parts = (re.compile(p, f), re.compile("([\\'\"])" + p[len(self.PREFIX):], f),
                           re.compile(p[p.index("(\\1)") + len("(\\1)"):], f),
                           _value_start(p, 0, f))   # one tuple: a thread takes it whole
        return self._parts

    def _openers(self, text: str, tail, first) -> list:
        """The backticks after which the run up to the next quote or \v holds a backtick that closes a value: not
        after a comma or a backtick, with the tail after it, and a value of one character at least."""
        ticks = [m.start() for m in _BACKTICK_RE.finditer(text)]
        ends = [m.start() for m in _RUN_END_RE.finditer(text)]
        run, j, last = [], 0, {}
        for c in ticks:   # the run of each backtick, with a cursor over the run ends
            while j < len(ends) and ends[j] < c:
                j += 1
            run.append(j)
            if c and text[c - 1] not in ",`" and tail.match(text, c + 1):
                last[j] = c
        return [o for o, r in zip(ticks, run) if last.get(r, -1) >= o + 2 and first.match(text, o + 1)]

    def finditer(self, text: str):
        rx, plain, tail, first = self._compile()
        openers = self._openers(text, tail, first) if "`" in text else []
        if not openers:
            yield from plain.finditer(text)
            return
        pos, i, ahead = 0, 0, _UNSEARCHED
        while pos <= len(text):
            while i < len(openers) and openers[i] < pos:
                i += 1
            if ahead is _UNSEARCHED or (ahead is not None and ahead.start() < pos):
                ahead = plain.search(text, pos)   # None stays: no match after pos, so none after a later one
            if ahead is not None and (i == len(openers) or ahead.start() < openers[i]):
                yield ahead
                pos = ahead.end()
                continue
            if i == len(openers):
                return
            m = rx.match(text, openers[i])
            if m is None:
                pos = openers[i] + 1
                continue
            yield m
            pos = m.end()

    def search(self, text: str):
        return next(self.finditer(text), None)

    @property
    def groups(self) -> int:
        return self._compile()[0].groups


_UNSEARCHED = object()
_BACKTICK_RE = _LazyRx("`")
_RUN_END_RE = _LazyRx("['\"\\v]")
_VALUE_START_RE = _LazyRx(r"\(\?=\[[^\]]*\]\)")
_TICK_OPENER = "([\\'\"`])"


def _value_start(pattern: str, opener: int, flags: int):
    """The lookahead on the first character of the value, right after the opening quote group at `opener`."""
    found = _VALUE_START_RE.match(pattern, opener + len(_TICK_OPENER) + 1)
    if found is None or pattern[opener + len(_TICK_OPENER)] != "(":
        raise ValueError("no lookahead right after the opening quote: " + pattern[opener:opener + 40])
    return re.compile(found.group(0), flags)


# betterleaks' two curl rules start with `\bcurl\b` and then `.*` (or `.*?`) over up to 5 more lines before the -H or
# -u part. RE2 runs that in linear time; Python's `re` scans the rest of the line again from each `curl`, and a line
# with many of them took O(n^2) (32K characters: 10 s, past the hook's time limit). Here the -H/-u part (the tail)
# is found on its own, and the nearest `curl` before it must stand within the same line breaks as the regex allows.
_CURL_HEADS = (r"\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})", r"\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})")
_CURL_PARTS: dict = {}


def _curl_parts(rule: Rule):
    """(curl regex, tail regex) of a curl rule whose regex starts with a known head; None for any other rule, and
    for a curl rule whose regex a sync changed (it then runs as it is: correct, only slower)."""
    if not rule.id.startswith("curl-"):
        return None
    key = (rule.id, rule.regex.pattern, rule.regex.flags)
    if key not in _CURL_PARTS and (rule.regex.flags or 0) & re.DOTALL:
        _CURL_PARTS[key] = None   # the split bounds the lines between curl and its flag; a dot over every line has none
    if key not in _CURL_PARTS:
        p = rule.regex.pattern
        flags = "(?i)" if p.startswith("(?i)") else ""
        body = p[len(flags):]
        head = next((h for h in _CURL_HEADS if body.startswith(h)), None)
        tail = body[len(head):] if head else ""
        if tail.endswith(r"(?:\s|\Z)"):
            # the space after a credential was part of the match, so finditer skipped a credential that started
            # right after it: `-u a:x --user b:y` lost b:y (Gate B of 0.6.15); a lookahead keeps it
            tail = tail[:-len(r"(?:\s|\Z)")] + r"(?=\s|\Z)"
        own = rule.regex.flags or 0
        _CURL_PARTS[key] = None if head is None else (re.compile(flags + r"\bcurl\b", own),
                                                      re.compile(flags + tail, own))
    return _CURL_PARTS[key]


class _IdleBackticks(_KeywordTail):
    r"""A vendored keyword rule `…([\'"`])<value>(\N);`: a value opened by a backtick read the rest of its quote run at
    each backtick, so `password: `a, `a, … was quadratic (#246). It runs on a copy of the text with a comma for each
    backtick that neither opens nor closes a value. The rule reads both the same way except as an opener or a closer
    (the key words have no comma or backtick), so the matches are the same, and no opener reads a run in vain."""
    __slots__ = ("_first",)

    def finditer(self, text: str):
        if not hasattr(self, "_first"):
            self._first = _value_start(self.pattern, self.pattern.rindex(_TICK_OPENER), self.flags)
        copy = _commas_for_idle_backticks(text, self._first)
        if copy is text:
            yield from super().finditer(text)
            return
        for m in self._finditer_on(text, copy):
            yield _OnText(text, m)


def _commas_for_idle_backticks(text: str, first) -> str:
    """`text` with a comma for each backtick that is no closer (a backtick with `;` after it, not after one of
    ,`'"\v) and no opener of a value up to a closer in the same run between ', " and \v. The text itself if none."""
    if "`" not in text:
        return text
    ticks = [m.start() for m in _BACKTICK_RE.finditer(text)]
    ends = [m.start() for m in _RUN_END_RE.finditer(text)]
    run, j, last, keep = [], 0, {}, set()
    for c in ticks:   # the run of each backtick, with a cursor over the run ends
        while j < len(ends) and ends[j] < c:
            j += 1
        run.append(j)
        if c and text[c - 1] not in ",`'\"\v" and text.startswith(";", c + 1):
            last[j] = c
            keep.add(c)
    for c, r in zip(ticks, run):
        if last.get(r, -1) >= c + 2 and first.match(text, c + 1):
            keep.add(c)
    if len(keep) == len(ticks):
        return text
    chars = list(text)
    for c in ticks:
        if c not in keep:
            chars[c] = ","
    return "".join(chars)


class _OnText:
    """A match on a copy of the same length, its groups read from the text."""
    __slots__ = ("_text", "_m")

    def __init__(self, text: str, m) -> None:
        self._text, self._m = text, m

    def group(self, i: int = 0):
        a, b = self._m.span(i)
        return None if a < 0 else self._text[a:b]

    def start(self, i: int = 0) -> int:
        return self._m.start(i)

    def end(self, i: int = 0) -> int:
        return self._m.end(i)

    def span(self, i: int = 0) -> tuple:
        return self._m.span(i)
