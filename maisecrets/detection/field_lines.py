"""A string with a line break that stands after its label starts a line there (#245): the last step of findings()
and findings_with() with fields= and of findings_by_leaf. It runs after the whole scan of before, which it never
changes. It reads each such string alone, as the gateway's second scan reads it: after a line break, and before what
follows it (a line break in a record; for fields= the text after the span, and nothing: a hit counts if both reads give
it). The rules that read a line start (a regex that anchors at one, the label and literal rules), the key/value and
bank-block readers of the personal step and the table rows of fields.md_key_value_hits read it. A string whose first
line holds only blanks starts a line already and is not read. A hit inside the string that overlaps no finding and is
no fixture (with fields= checked in the whole text) is added; in a record its value spreads to the other strings
(leaves._spread). A detector that wraps one (no _run) does not take the step in a record. Past the deadline the step
raises ScanIncomplete."""
from __future__ import annotations

import bisect
import contextvars
import re

from . import aside

# a rule that anchors at a line start: ^ in multi-line mode, or a lookbehind that reads a line break, read from the
# parsed pattern (\n, \x0a, [^\n], \s all count: Gate A of #245)
try:
    from re import _parser as _sre_parse   # Python 3.11 and newer
except ImportError:   # pragma: no cover - Python 3.9 and 3.10
    import sre_parse as _sre_parse

_ANCHORED: dict = {}
_BREAK = ("\n", "\r")
_BREAK_RE = re.compile(r"[\r\n]")
_LONE_CR = re.compile(r"\r(?!\n)")   # a CR with no LF right after it: "\r\r\n" reads as "\n\r\n" (#284)
_CR_LF = re.compile(r"\r(?=\n)")   # the CR of a CRLF: a blank in the second read (#311)
_BLANK_FIRST = re.compile(r"[ \t]*[\r\n]")
# the readers of the personal step that read a line start: key/value lines and a name above a bank block
_PERSONAL = ("kv-personal-field", "name-after-label")
# a cap on the characters read for fields= spans that nest: a span from each position to the end of the text would
# read the text once per span. Past it a span is not read (its findings of before stay)
_NESTED_READS = 2
_LAST: tuple = (None, None)   # (a rule list, _enabled() of it): one record reads it once per call, not per rule
_TAIL = 256   # the characters after a fields= span that its read sees (a lookahead, `$`, `\b`)


def _anchored(rx) -> bool:
    pattern, flags = getattr(rx, "pattern", None), getattr(rx, "flags", 0) or 0
    if not isinstance(pattern, str):
        return False
    try:
        tree = _sre_parse.parse(pattern, flags)
        return _reads_line_start(tree, bool(tree.state.flags & re.M))
    except Exception:   # a pattern the parser of this Python cannot read: read it on the string too
        return True


def _reads_line_start(items, multi: bool) -> bool:
    for op, av in items:
        name = str(op)
        if name == "AT" and str(av) == "AT_BEGINNING" and multi:
            return True
        if name in ("ASSERT", "ASSERT_NOT"):
            if av[0] < 0 and _reads_break(av[1], multi) or _reads_line_start(av[1], multi):
                return True
        elif name == "SUBPATTERN":
            if _reads_line_start(av[-1], (multi or bool(av[1] & re.M)) and not av[2] & re.M):
                return True
        elif name == "BRANCH":
            if any(_reads_line_start(alt, multi) for alt in av[1]):
                return True
        elif name.endswith("_REPEAT"):
            if _reads_line_start(av[2], multi):
                return True
        elif name == "ATOMIC_GROUP":
            if _reads_line_start(av, multi):
                return True
        elif name == "GROUPREF_EXISTS":
            if any(_reads_line_start(sub, multi) for sub in av[1:] if sub):
                return True
    return False


def _reads_break(items, multi: bool) -> bool:
    """Whether a lookbehind's body can tell a line break from the space after a label."""
    for op, av in items:
        name = str(op)
        if name in ("LITERAL", "NOT_LITERAL"):
            hit = av in (10, 32)
        elif name == "IN":
            hit = _holds(av, 10) != _holds(av, 32)
        elif name == "CATEGORY":
            hit = _holds([(op, av)], 10) != _holds([(op, av)], 32)
        elif name == "AT":
            hit = multi and str(av) in ("AT_BEGINNING", "AT_END")
        elif name == "ATOMIC_GROUP":
            hit = _reads_break(av, multi)
        elif name in ("SUBPATTERN", "ASSERT", "ASSERT_NOT") or name.endswith("_REPEAT"):
            hit = _reads_break(av[-1], multi)
        elif name == "BRANCH":
            hit = any(_reads_break(alt, multi) for alt in av[1])
        else:   # ANY (a dot holds no line break), a group reference: it can
            hit = True
        if hit:
            return True
    return False


_IN_CATEGORY = {"CATEGORY_SPACE": str.isspace, "CATEGORY_LINEBREAK": lambda c: c == "\n",
                "CATEGORY_DIGIT": str.isdigit, "CATEGORY_WORD": lambda c: c.isalnum() or c == "_"}


def _holds(items, code: int) -> bool:
    """Whether the class `items` (a parsed [...]) holds the character `code`."""
    c, neg, hit = chr(code), False, False
    for op, av in items:
        name = str(op)
        if name == "NEGATE":
            neg = True
        elif name == "LITERAL":
            hit = hit or av == code
        elif name == "RANGE":
            hit = hit or av[0] <= code <= av[1]
        elif name == "CATEGORY":
            cat = str(av).replace("_NOT_", "_")
            test = _IN_CATEGORY.get(cat)
            hit = hit or (test is None or test(c) != ("_NOT_" in str(av)))
    return hit != neg


def anchors(rx) -> bool:
    """Whether a rule's regex reads a line start; one parse per pattern and flags."""
    key = (getattr(rx, "pattern", None), getattr(rx, "flags", 0))
    a = _ANCHORED.get(key)
    if a is None:
        if len(_ANCHORED) > 8192:   # the rules of your own change with each reload: bounded
            _ANCHORED.clear()
        a = _ANCHORED[key] = _anchored(rx)
    return a


def _enabled() -> tuple:
    """(the rules that read a line start among the detector's rules now, the same with the personal readers): a rule of
    your own that its time budget took out during the scan is no longer among them."""
    from . import core
    from .key_values import KINDS
    from .value_checks import _LITERAL_IDS
    rules, last = core.rules(), _LAST
    if last[0] is rules:   # a retired rule gives the detector a new list: the same list, the same answer
        return last[1]
    ids = frozenset(r.id for r in rules if r.id in _LITERAL_IDS or anchors(r.regex))
    on = ids, ids.union(_PERSONAL, KINDS)
    globals()["_LAST"] = (rules, on)
    return on


# what the personal readers need in a string to find anything at its start: a key and its value on the first line
# (`SSN: …`, `SSN=…`, `[ssn] => …`), a bank block under a name, or a base64 or hex run first (its decoded text can
# start with a key). Without it the step skips them: they cost the most
_KEY_ON_FIRST_LINE = re.compile(r"[^\r\n]*?[:=]")
_BANK_WORD = re.compile(r"(?i)iban|konto|account")


def _on(part: str, on: tuple) -> frozenset:
    from .normalise import RUN_RE
    return on[1] if _KEY_ON_FIRST_LINE.match(part) or _BANK_WORD.search(part) or RUN_RE.match(part) else on[0]


def _alone(part: str, on: frozenset, channel: str, path: str, tail: str, fixtures=True, lone_cr=False) -> list:
    """The hits of the string alone, read as the gateway's second scan reads it: after a line break, and before `tail`
    (what follows it: a line break in a record; for fields= nothing, then the text after the span, see added()). The
    rules `on`, then the table rows (their label scan with every rule), without the fixtures of a pasted test. A hit
    outside the string is dropped. `fixtures=False`: the caller checks the fixtures in its own text. `lone_cr`: the
    read of #284, where a lone CR ends a line as an LF does and the CR of a CRLF is a blank (#311; _second: the same
    offsets; a CR at the end of the string is lone before the line break that a record adds after it). It is a second
    read: the read as the text is keeps its hits, as a rule of your own may take a CR inside a value (Codex Gate A of
    #284)."""
    from . import core
    from . import fields as _fields
    ch, w = "tool" if channel == "tool" else "prompt", "\n" + part + tail
    lf = _second("\n" + part, lone_cr) + _second(tail, lone_cr) if lone_cr and "\r" in w else w
    held = core._IN_SCAN.set(True)   # a scan inside a scan: no late step of its own
    spare = core.SPARE_READ.set(lone_cr == 2)   # #313: mode 2 is optional, its time has its own budget
    try:
        hits = core._scan(lf, on, channel=ch, path=path or "")
        if ch == "tool" and "|" in part:
            hits = _fields.md_key_value_hits(lf, hits, lambda t: core.scan(t, None, ch, ""))
    finally:
        core.SPARE_READ.reset(spare)
        core._IN_SCAN.reset(held)
    hits = [m for m in hits if not (fixtures and core.is_fixture(m, w, path))]
    return [core.Match(m.kind, m.type, _text_of(m, w, lf), m.start - 1, m.end - 1, m.score, m.label)
            for m in hits if 1 <= m.start and m.end <= len(part) + 1]


_LEAD_MAX = 1024   # the look-back for a label line (#314), a limit of this step: a longer one is not read
_LEAD = 3   # the mode of a hit after the label line: admitted after every other hit, unions too (_admit)


def _lead(line: str) -> str:
    """`line` (a field's label line: the text before its start on its line) where it is a key/value line of its own
    (`Kontakt: Details: `), else "" (#314)."""
    from .personal import _KV_LINE_RE
    s = line.rstrip(" \t")
    if not s or len(line) > _LEAD_MAX or "\n" in s or "\r" in s:
        return ""
    m = _KV_LINE_RE.match(s)
    return line if m and m.end() == len(s) else ""


def _after_lead(part: str, lead: str, channel: str, path: str, tail: str, fixtures=True) -> list:
    """_lead_read, and none where the deadline cuts it: the reads of before keep their hits (Gate A, round 3)."""
    from . import core
    try:
        return _lead_read(part, lead, channel, path, tail, fixtures)
    except core.ScanIncomplete:
        return []


def _lead_read(part: str, lead: str, channel: str, path: str, tail: str, fixtures=True) -> list:
    """#314: the key/value reader's hits in the string read after its label line `lead` and a line break, as the scan
    of before reads the string with a line break first: the label line and the string's first line are two key/value
    lines, a record. Only hits inside the string count. A CR reads as in the read of #311 (_second, the same offsets):
    a lone CR ends a line, the CR of a CRLF is a blank, so no value runs over a CR into the next line."""
    from . import core
    br = _BREAK_RE.search(part)
    if not _lead(part[:br.start() if br else len(part)]):   # no key/value line first: the label line stays alone
        return []
    ch, k = "tool" if channel == "tool" else "prompt", len(lead) + 1
    w = lead + "\n" + part + tail
    lf = _second(w)
    inner = core._IN_SCAN.set(True)   # as _alone: no late step of its own
    try:
        hits = core._scan(lf, frozenset(("kv-personal-field",)), channel=ch, path=path or "")
    finally:
        core._IN_SCAN.reset(inner)
    return [core.Match(m.kind, m.type, _text_of(m, w, lf), m.start - k, m.end - k, m.score, m.label) for m in hits
            if k <= m.start and m.end <= k + len(part) and not (fixtures and core.is_fixture(m, w, path))]


def _text_of(m, w: str, lf: str) -> str:
    """The value of a hit of the LF form `lf` in the string `w` (the same offsets): the slice of `w` where the value
    is a slice of `lf` in the hit; a value of its own (decoded, joined) as it is."""
    if lf is w:
        return m.value
    k = lf.find(m.value, m.start, m.end) if m.value else -1
    return w[k:k + len(m.value)] if k >= 0 else m.value


def _as_lf(m) -> str:
    return "\n" * (m.end() - m.start())


def _second(s: str, mode=2) -> str:
    """The text of a second read, with the same offsets: a lone CR is an LF (mode 1, #284); in mode 2 (#311) the CR of
    a CRLF is a blank before the LF too (`AUTH <value>\\r\\n`: the rule allows blanks before the line end, not a CR)."""
    if "\r" not in s:
        return s
    s = _LONE_CR.sub(_as_lf, s)
    return _CR_LF.sub(" ", s) if mode == 2 else s


def _modes(part: str) -> tuple:
    """The second reads a string takes: mode 1 where it holds a lone CR, mode 2 where it holds a CRLF (#311: one more
    read, so a rule that needs the CRLF after a line that a lone CR starts keeps its hit of mode 1)."""
    return tuple(n for n, rx in ((1, _LONE_CR), (2, _CR_LF)) if rx.search(part))


class _Taken:
    """The spans taken in a text of `size` characters: the findings of before (sorted once, with the furthest end up
    to each: one bisect) and the hits added since, as marked characters. The hits added never overlap each other, so
    each character is marked once, and a test reads only the characters of its span: linear in any order of the
    tests (a list with an insertion per hit grew with the square of the hits). `soft`: the findings of before that a
    longer hit may widen (#284); `spans` stay whole (the key parts of findings_with)."""

    def __init__(self, spans, size: int, soft=()) -> None:
        self.firm, self.soft = sorted(spans), sorted(soft, key=lambda m: (m.start, m.end))
        self.starts, self.reach = _reach(sorted(self.firm + [(m.start, m.end) for m in self.soft]))
        self.marked = bytearray(size)
        self.gone: set = set()   # the id() of each finding of before that a union replaced
        self._index = None

    def take(self, x: int, y: int) -> bool:
        """Whether (x, y) overlaps nothing taken; if so it is taken."""
        j = bisect.bisect_left(self.starts, max(y, x + 1))
        if j > 0 and self.reach[j - 1] > x or self.marked.find(1, x, y) >= 0:
            return False
        self.marked[x:y] = b"\x01" * (y - x)
        return True

    def holds(self, x: int, y: int):
        """The findings of before that (x, y) overlaps, when it holds each of them whole, reaches past them and
        touches no span that stays whole and no hit added (#284); else None. A hit that a finding covers in part adds
        nothing, as before: a rule that the step does not run may take that part in the string alone too."""
        if not self.soft or self.marked.find(1, x, y) >= 0:
            return None
        if self._index is None:   # only a hit that overlaps builds it: such hits are rare
            self._index = _reach(self.firm), _reach([(o.start, o.end) for o in self.soft])
        (fs, fr), (ss, sr) = self._index
        j = bisect.bisect_left(fs, max(y, x + 1))
        if j and fr[j - 1] > x:
            return None   # a span that stays whole
        # with the furthest end up to each start, three bisects reject a hit over a finding that starts before it or
        # ends after it, before any finding is listed (codex round 5: one finding around many short ones was quadratic)
        i, k = bisect.bisect_left(ss, x), bisect.bisect_left(ss, max(y, x + 1))
        if i and sr[i - 1] > x or k == i or sr[k - 1] > y:
            return None
        reach = x   # the first character of the hit that no finding covers
        for n in range(i, k):
            if self.soft[n].start > reach:
                break
            reach = max(reach, self.soft[n].end)
        return None if reach >= y else self.soft[i:k]

    def widen(self, m, ok=None):
        """A hit that take() refused and that holds() the findings it overlaps (#284): (start, end, those findings) of
        the union, which is taken and replaces them; else None. `ok()`: whether the string alone read by the rules
        of the hit and of those findings gives the hit too (_whole), asked last. The gateway's second scan took the
        union of both scans: a password that holds a card number or an IBAN was masked whole there."""
        group = self.holds(m.start, m.end)
        if group is None or ok is not None and not ok():
            return None
        self.marked[m.start:m.end] = b"\x01" * (m.end - m.start)
        self.gone.update(id(o) for o in group)
        return m.start, m.end, group


def _reach(spans) -> tuple:
    """(the starts, the furthest end up to each) of sorted spans: one bisect finds every span that overlaps."""
    starts, reach, top = [], [], -1
    for x, y in spans:
        top = max(top, y)
        starts.append(x)
        reach.append(top)
    return starts, reach


def _union(m, lo: int, hi: int, olds: list, text: str):
    """The finding of a union (#284): the text from lo to hi, with the rule and type of the longest SECRET among the
    hit and the findings it overlaps (the hit on a tie), else of the longest of them. The label rule that reads the
    line names the whole value, and a card number or an IBAN inside a password is no value of a person: the union is
    a SECRET and keeps the strictest handling."""
    from . import core
    every = [m] + olds
    pool = [o for o in every if o.type in core.SECRET_TYPES] or every
    lead = max(pool, key=lambda o: o.end - o.start)   # the first of equal length: the hit
    return core.Match(lead.kind, lead.type, text[lo:hi], lo, hi, lead.score, lead.label)


def leaf_key(leaf) -> tuple:
    """findings_by_leaf (#284): a string by its path and its place in the JSON text; a path alone is not one string
    (the keys 1 and "1", True and "true", None and "null" give the same path)."""
    return leaf.path, leaf.start


def replaced(found: list, new: list) -> list:
    """findings_by_leaf: `found` without the (leaf, match) that a union of record_union replaced (#284), a string known
    by leaf_key. A new match overlaps a finding of its string only as a union, which holds each finding it replaces
    whole. The new matches of a string never overlap each other (each is taken), so the one that starts last at or
    before a finding is the only one that can hold it: one bisect per finding."""
    mine: dict = {}
    for leaf, m in new:
        if leaf is not None:
            mine.setdefault(leaf_key(leaf), []).append((m.start, m.end))
    if not mine:
        return found
    for spans in mine.values():
        spans.sort()
    starts = {k: [x for x, _y in v] for k, v in mine.items()}

    def held(leaf, m) -> bool:
        spans = mine.get(leaf_key(leaf))
        if not spans:
            return False
        j = bisect.bisect_right(starts[leaf_key(leaf)], m.start) - 1
        return j >= 0 and m.end <= spans[j][1]
    return [(leaf, m) for leaf, m in found if leaf is None or not held(leaf, m)]


def _whole(part: str, on: frozenset, channel: str, path: str, tails, fixtures: bool, lone_cr=False) -> set:
    """(rule, start, end) of each hit of the string alone, as the gateway's second scan reads it, in each read of
    `tails` (#284), by the rules `on`: those of the step for the string and those of the findings of before in it. A
    hit of the step takes a union only where this read gives it too: there the rule of a finding it holds, which may
    rank before it (a part of the hit), did not take its place. Not every rule: that read cost a second scan of the
    string (Gate B, 1 MB: 14 s, base 1.9 s); a rule that found nothing in the string is left out. Read only for a
    string with a hit over findings of before."""
    out = None
    for tail in tails:
        got = {(m.kind, m.start, m.end) for m in _alone(part, on, channel, path, tail, fixtures, lone_cr)}
        out = got if out is None else out & got
    return out or set()


def _extra(part: str, on, channel: str, path: str, tail: str, fixtures: bool, got: list) -> list:
    """(hit, mode) of each second read of the string (_modes: a lone CR ends a line; #311 also the CR of a CRLF is a
    blank) that no read before gives (`got`, then the read of mode 1): candidates after every hit of those reads. Read
    only for a string with a CR."""
    if "\r" not in part:   # as _alone reads it: the string first, then its tail
        return []
    have, out = {(m.kind, m.start, m.end) for m in got}, []
    for mode in _modes(part):
        for m in _alone(part, on, channel, path, tail, fixtures, mode):
            if (m.kind, m.start, m.end) not in have:
                have.add((m.kind, m.start, m.end))
                out.append((m, mode))
    return out


def _cut(m, text: str):
    """A hit of a union up to a closing tag in it (`</code>` after a Redis value in HTML): the tag is markup, not
    a part of the value (Codex Gate A of #284). `</` with no tag name and `>` after it (`-xyz</9x!`) is a part of the
    value (#311). The hit as it is when it holds no tag."""
    from . import core
    k, end = text.find("</", m.start, m.end), min(len(text), m.end + _TAG_BLANKS)
    while k >= 0 and not _CLOSING_TAG.match(text, k, end):
        k = text.find("</", k + 2, m.end)
    return m if k < 0 else core.Match(m.kind, m.type, m.value, m.start, k, m.score, m.label)


def _cut_at_any(m, text: str):
    """The cut of 0.9.69: the hit up to the first `</` in it, or None when it holds none. The first pass of _admit cuts
    with it, so each union of 0.9.69 comes first (#311)."""
    from . import core
    k = text.find("</", m.start, m.end)
    return None if k < 0 else core.Match(m.kind, m.type, m.value, m.start, k, m.score, m.label)


# a closing tag: `</`, a tag name, blanks, `>`, read up to _TAG_BLANKS characters past the hit. A tag name holds no
# `<`, so the names of the `</` in one hit do not overlap: the matches of a hit read it once
_CLOSING_TAG = re.compile(r"</[A-Za-z][\w:.-]*[ \t]*>")
_TAG_BLANKS = 64


# where a value ends before a field that starts inside a hit: a separator, a quote or a bracket (#284)
_BOUND = re.compile(r"[\s,;&|\"'<>(){}\[\]]")


def _bound(m, group: list, text: str, starts: list):
    """A hit of a union up to the field that starts inside it (`starts`: the starts of the fields= spans, sorted): at
    the first separator after the findings it holds, else at the field's start; None when that leaves nothing past
    them. `requirepass <IBAN>-x,next=ok` with a field `ok` gives no union over `,next=ok` (codex round 4 of #284)."""
    from . import core
    i = bisect.bisect_right(starts, m.start)
    if i == len(starts) or starts[i] >= m.end:
        return m
    s = starts[i]
    reach = max((o.end for o in group if o.start < s), default=m.start)
    if reach >= s:
        return None
    k = _BOUND.search(text, reach, s)
    end = k.start() if k else s
    return core.Match(m.kind, m.type, m.value, m.start, end, m.score, m.label) if end > reach else None


def _held(hit, taken: _Taken, text: str, starts) -> tuple:
    """(the hit up to a field that starts inside it (_bound), the findings of before it holds) or (hit, None)."""
    group = taken.holds(hit.start, hit.end)
    if group and starts:
        hit = _bound(hit, group, text, starts)
        group = hit and taken.holds(hit.start, hit.end)
    return hit, group


def _admit(text: str, size: int, found: list, firm, items, whole: dict, on, channel: str, path: str, starts=()):
    """#284, on the finished result of an entry point (`found`: every step of the release before ran, the LF copy of
    #253 and the rest of a password around a token of #262 too): the hits of `items` ((a, string, its reads, hit in the
    offsets of `text`, lone)) that add to it. A hit of the read where a lone CR ends a line (lone) is added on free
    characters; a hit that holds each finding it overlaps whole and reaches past them, up to a closing tag (_cut) and a
    field that starts inside it (_bound), replaces them with their union where the string alone read by the rules of
    the step and of the findings in the string gives it too (_whole, cached in `whole`: one read per string and its
    findings' rules, not one per rule set of a union; Gate B round 5: 68K characters took 4.96 s, base 0.87 s). Each
    character of `found` stays masked: a union holds it whole. `firm`: spans that stay whole (the key parts of
    findings_with). Returns (the hits added and unions, the id() of the findings they replaced, how many of them the
    first pass gave: they come first).
    #311, in two passes: first each item as 0.9.69 admits it (its cut at the first `</`, the reads before mode 2);
    then, on characters still free only, a union widens up to a closing tag (_cut), an item with no union there tries
    that cut, and the hits of mode 2 come in. So each character that 0.9.69 masks stays masked (codex round 3).
    #314: a hit after the label line (_LEAD) comes in last of all, on free characters only."""
    taken, out, sets, inside = _Taken(firm, size, found), [], {}, None

    def ok(a, part, tails, m, lone) -> bool:
        nonlocal inside, firsts
        b = a + len(part)
        mode = a, b, tails, lone
        if mode not in sets:   # once per string and read: `whole` compares the string, a hit only its offsets here
            if inside is None:   # the findings in order of their start: one bisect finds those in a string
                inside = sorted(found, key=lambda o: (o.start, o.end))
                firsts = [o.start for o in inside]
            kinds = frozenset(o.kind for o in inside[bisect.bisect_left(firsts, a):bisect.bisect_left(firsts, b)]
                              if o.end <= b)
            key = part, tails, lone, kinds
            if key not in whole:
                whole[key] = _whole(part, _on(part, on) | key[3], channel, path, tails, False, lone)
            sets[mode] = whole[key]
        return (m.kind, m.start - a, m.end - a) in sets[mode]

    firsts, later, wide, last = None, [], [], []
    for item in items:
        a, part, tails, m, lone = item
        if lone == _LEAD:   # #314: last, on characters that every other hit left free
            last.append(item[3])
            continue
        if lone == 2:
            later.append(item)
            continue
        if lone and taken.take(m.start, m.end):
            out.append(m)
            continue
        hit, group = _held(_cut_at_any(m, text) or m, taken, text, starts)
        if not group:
            later.append(item)
        elif ok(*item):
            lo, hi, group = taken.widen(hit)
            wide.append((len(out), m, group, hi))
            out.append(_union(m, lo, hi, group, text))
    for i, m, group, hi in wide:
        hit = _cut(m, text)
        if starts and hit.end > hi:
            hit = _bound(hit, group, text, starts)
        if hit and hit.end > hi and taken.take(hi, hit.end):
            out[i] = _union(m, m.start, hit.end, group, text)
    first = len(out)
    for item in later:
        a, part, tails, m, lone = item
        if lone and taken.take(m.start, m.end):
            out.append(m)
            continue
        hit, group = _held(_cut(m, text), taken, text, starts)
        if group and ok(*item):
            out.append(_union(m, *taken.widen(hit), text))
    out += [m for m in last if taken.take(m.start, m.end)]
    return out, taken.gone, first


def before_tag(new: list) -> list:
    """(leaf, the part of a union before its first `</`) of each union in `new` that holds one: the value that 0.9.69
    found and spread (#311 widens a union past a `</` that starts no closing tag)."""
    from . import core
    out = []
    for leaf, m in new:
        k = leaf.value.find("</", m.start, m.end) if leaf is not None else -1
        if k > m.start:
            out.append((leaf, core.Match(m.kind, m.type, leaf.value[m.start:k], m.start, k, m.score, m.label)))
    return out


def _kept(text: str, path: str, taken: _Taken, todo: list, items=None) -> list:
    """The hits of the spans read (todo: (start, hits of the span alone)) that are no fixture and overlap nothing
    taken, in span order. The fixture check reads the whole text, as its scan does (a test marker before the span
    counts), after every read: a read alone replaces the text's index, which each check would build again. It runs to
    its end past the deadline too: a hit read and dropped there would leave a gap before a later finding (a key part),
    and its cost is one index of the text and one test per hit read. The fixture check of a hit in test code scans the
    hit: with no deadline (as core.findings), else past it that scan raises and drops every hit (Gate B round 7).
    `items` (#284): a todo entry of five (start, hits, hits of the read where a lone CR ends a line, string, reads)
    puts each hit that overlaps a finding, and each hit of that second read, there for _admit, which the entry point
    runs on its finished result."""
    from . import core
    from .deadline import _DEADLINE
    out, held = [], _DEADLINE.set(None)
    try:
        for a, found, *more in todo:
            for m, lone in [(m, False) for m in found] + list(more[0] if more else ()):   # lone: the mode of the read
                m = core.Match(m.kind, m.type, m.value, m.start + a, m.end + a, m.score, m.label)
                if core.is_fixture(m, text, path):
                    continue
                if not lone and taken.take(m.start, m.end):
                    out.append(m)
                elif items is not None and more:
                    items.append((a, more[1], more[2], m, lone))
    finally:
        _DEADLINE.reset(held)
    return out


def _starts_lines(text: str, spans) -> list:
    """The spans, each once and in order, whose string holds a line break and whose start no line break comes just
    before: one bisect each over the line breaks of the text, so nested spans cost linear time."""
    breaks = [m.start() for m in _BREAK_RE.finditer(text)]
    # the end of the last character that is no blank before each line break: a span whose first line holds only
    # blanks starts a line already (one pass over the text, not one per span)
    filled, at = [], 0
    for x in breaks:
        filled.append(at + len(text[at:x].rstrip(" \t")))
        at = x + 1
    out = []
    for a, b in sorted(set(spans)):
        i = bisect.bisect_left(breaks, a)
        if 0 < a < b <= len(text) and text[a - 1] != "\n" and i < len(breaks) and breaks[i] < b and filled[i] > a:
            out.append((a, b))
    return out


def _spans(text: str, fields) -> list:
    """The (start, end) of each fields= entry that is a span of the text, whatever its label: a field without a label
    that fields.checked keeps (items, a page cursor, a number) starts a line too."""
    out = []
    for sp in fields or ():
        try:
            a, b = sp[0], sp[1]
        except (TypeError, IndexError, KeyError):
            continue
        if all(isinstance(v, int) and not isinstance(v, bool) for v in (a, b)) and 0 <= a < b <= len(text):
            out.append((int(a), int(b)))   # an int subclass too, as fields.checked takes it
    return out


# a password alone on the first line of a field (#240): no code sign, path or address
_LONE_OFF = frozenset("\"'`()[]{}<>=,;/\\:@.")
_LONE_GLUE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.+/%#$!&*@~^")
_TOKEN = re.compile(r"\S+")
# a name of parts: words, short runs of letters in one case and numbers (Linux-x86_64, Fix-Bug1234, Win11Pro22H2); a
# hex number (0x80004005); a code of hex digits beside a word (WARN#E42a7)
_RUNS = re.compile(r"[A-Za-z]+|\d+")
_HEX_NUMBER = re.compile(r"0[xX][0-9a-fA-F]+")
_HEX_CODE = re.compile(r"(?=\D*\d)[0-9a-fA-F]{3,}")
_TECH = frozenset("linux macos darwin windows ubuntu debian alpine aarch amd arm armv riscv mips debug release beta "
                  "alpha stable nightly hotfix bugfix feature build".split())
_ALNUM_RUN = re.compile(r"[A-Za-z0-9]{12,}")
_SIGNS = re.compile(r"[^A-Za-z0-9]+")
_HUMP = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
# an id: a ticket key first (PBE-2738_Hotfix), a prefix of a type in small letters (cus_, pi_, prod_, price_1)
_ID_START = re.compile(r"[A-Z][A-Z0-9]{1,9}-\d|[a-z]{2,8}_[A-Za-z0-9]")
# tech names joined by | & ! (IPv6|IPv4, OAuth2&OIDC, IPv6!Only); a reference: a short word in capitals or with a
# capital first, then # and a code (PO#A12bC3d, RMA#7aB2c9) or another sign and 6 hex digits or more (Err!88E6DE68)
_JOINED = re.compile(r"[A-Za-z]{2,5}\d{0,2}(?:[|&!][A-Za-z]{2,5}\d{0,2})+"
                     r"|(?:[A-Z][a-z]{0,5}|[A-Z]{2,6})(?:#[A-Za-z0-9]+|[!$%&*|~][0-9A-Fa-f]{6,})")
# markup around a word (**Deploy1**, `x`, _x_, **Step7**!) and a run of URL encoding (%3D, Cache%20Login9)
_MARKUP = frozenset("*_~`")
_URL_CODE = re.compile(r"%[0-9A-Fa-f]{2}")
_LONE_HELD = contextvars.ContextVar("lone_held", default=False)
KIND = "lone-first-line"


def _word(run: str) -> bool:
    from . import core
    from .value_checks import english_words
    if run in (run.lower(), run.capitalize(), run.upper()) and run.lower() in english_words():
        return True   # a word of the list: one rare letter pair (update) is too much for reads_as_word
    return run.lower() in _TECH or core.reads_as_word(run)


def _humps(run: str) -> bool:
    """Words in camelCase (isReportsEnabled, UsersBuild, OrdersV): each hump a word of two letters or more or one
    capital letter, and one hump of four letters or more."""
    humps = _HUMP.findall(run)
    return ("".join(humps) == run and len(humps) >= 2 and any(len(h) >= 4 for h in humps)
            and all(len(h) == 1 and h.isupper() or len(h) >= 2 and _word(h) for h in humps))


def _letters_ok(run: str) -> bool:
    if len(run) <= 3:
        return run in (run.lower(), run.upper(), run.capitalize())
    return _word(run) or _humps(run)


def _part(part: str):
    """(letter runs, number of digit runs) of a part of a name, or None: each letter run words or a short run in one
    case. In a part with two numbers or more each run after a number starts with a capital letter, and one run has
    three letters or more: Win11Pro22H2 and v2Beta3, not Tr0ub4dor."""
    runs = _RUNS.findall(part)
    letters = [r for r in runs if r.isalpha()]
    digits = len(runs) - len(letters)
    if not all(_letters_ok(r) for r in letters):
        return None
    if digits >= 2 and not (any(len(r) >= 3 for r in letters)
                            and all(r[0].isupper() for i, r in enumerate(runs) if i and r.isalpha())):
        return None
    return letters, digits


def _named(v: str) -> bool:
    """A name of two parts or more between signs: a platform, a build, a release, a branch, a device, a commit subject
    or a diagnostic (Linux-x86_64, MacOS-arm64, v2024-RC1, FRITZ!Box-7590, C++17_Std, Done!Merged2PR,
    Error#0x80004005, WARN#E42a7). One part is a name with words in camelCase (isCronEnabled3?) or with two numbers
    and a word (Win11Pro22H2!, v2Beta3!); one word with one number and a sign stays a password (Sommer2024!)."""
    parts = [p for p in _SIGNS.split(v) if p]
    runs, numbers, codes = [], 0, 0
    for part in parts:
        if _HEX_NUMBER.fullmatch(part):
            continue
        got = _part(part)
        if got is None:
            if not _HEX_CODE.fullmatch(part):
                return False
            codes += 1   # a code of hex digits counts beside a word only
            continue
        runs += got[0]
        numbers = max(numbers, got[1])
    if codes and not any(len(r) >= 4 and _word(r) for r in runs):
        return False
    return len(parts) >= 2 or numbers >= 2 or any(len(r) > 3 and _humps(r) for r in runs)


def _b64_text(v: str) -> bool:
    """A run of 12 letters and digits or more whose base64 is printable text: a piece of an encoded value."""
    import base64
    import binascii
    for m in _ALNUM_RUN.finditer(v):
        run = m.group()[:len(m.group()) // 4 * 4]
        try:
            raw = base64.b64decode(run, validate=True)
        except (binascii.Error, ValueError):
            continue
        if all(32 <= c < 127 for c in raw):
            return True
    return False


def _lone_token(v: str) -> bool:
    """A first line that is a password by its form: 8 to 32 ASCII characters, small and capital letters, a digit and a
    sign other than - _ +; not a comment, a flag or a MIME boundary first, no `++`/`--` last; no ticket key or type
    prefix first, no name of parts and no piece of base64 text; then the evidence of chance of a value
    without a label, which also refuses a word, a placeholder and a value that names itself (#240)."""
    from . import core
    if not (v.isascii() and v.isprintable()) or v[0] in "-#" or v.endswith(("++", "--")):   # 8 to 32: lone_added
        return False
    if not (any(c.islower() for c in v) and any(c.isupper() for c in v) and any(c.isdigit() for c in v)):
        return False
    if all(c.isalnum() or c in "-_+" for c in v) or any(c in _LONE_OFF for c in v):
        return False   # letters, digits, - _ + only: an id of base64url (nanoid, a video id) or base64 has this form
    if v[0] in _MARKUP and v[-1] == v[0] or any(c * 2 in v for c in _MARKUP) or _URL_CODE.search(v):
        return False
    if _ID_START.match(v) or _JOINED.fullmatch(v) or _named(v) or _b64_text(v):
        return False
    return core.bare_value_is_a_credential(v)


def label_path(path) -> list:
    """The keys of a path that name a value: its strings that are no list index. leaves._label and label_keeps read
    the label from these."""
    return [p for p in path if isinstance(p, str) and not p.isdigit()]


def lone_keeps(lab):
    """A function of a leaf: its label in findings_by_leaf (`lab`, the caller's label too) names no secret."""
    return lambda leaf: label_keeps((lab(leaf.path),))


def lone_waits(lab):
    """A function of a leaf: the step of #240 reads it (record_lone), so it is not read to its end before that step."""
    wait, keeps = waits(lab), lone_keeps(lab)
    return lambda leaf: wait(leaf) and not keeps(leaf)


def spread_keeps(lab):
    """A function of a leaf: an exact spread (#240) masks nothing there, as its label keeps the value (label_keeps).
    The caller's label (findings_by_leaf(label=...)) decides alone; else the label of its path."""
    from .leaves import _label
    if lab is not _label:
        return lambda leaf: label_keeps((lab(leaf.path),))
    return lambda leaf: label_keeps(leaf.path)


def label_keeps(path) -> bool:
    """The label of `path` names no secret: a value under it stays text. The label is the one a field of findings()
    and a string of findings_by_leaf read (fields.named_key: no list index, also given as a string, and no wrapper
    such as `value`), and it names a cursor (also NextToken), a key of a file, an id after a word of a credential
    (api_key_id; a plain `id` or `request_id` names none), the time or state of a secret, or is a lone `key`."""
    from . import fields as fl
    if not isinstance(path, (tuple, list)):
        return False
    words = fl.label_words(fl.named_key(label_path(path)))
    return words == ["key"] or fl.names_no_secret(words) or fl.is_cursor(words, field=True)


def _label_kept(fields) -> set:
    """The spans of `fields` whose every label names no secret (label_keeps)."""
    keeps: dict = {}
    for sp in fields or ():
        try:
            a, b, path = sp[0], sp[1], (sp[2] if len(sp) > 2 else ())
        except (TypeError, IndexError, KeyError):
            continue
        if isinstance(a, int) and isinstance(b, int):
            keeps[(a, b)] = keeps.get((a, b), True) and label_keeps(path)
    return {k for k, v in keeps.items() if v}


def lone_added(text: str, hits: list, fields, channel: str, also=(), deadline=None, path: str = "") -> list:
    """`hits` and the password alone on the first line of each span of `fields` (#240): a span that does not start
    inside a token, whose first line after blanks is one token (a line break follows it inside the span), with a
    token after that line break inside the span. Added where it overlaps nothing taken (`hits`, `also`), unless the
    allow list holds the value or the rule id. The tool channel only: a typed prompt keeps its strict rules. In test
    code (the path or a test marker before it) a hit is a fixture, as the hit of a label rule is (core.is_fixture).
    Past the deadline (or the running scan's) it raises ScanIncomplete with `hits` and the new hits so far."""
    from . import core
    from . import text_index as ti
    spans = sorted(set(_spans(text, fields))) if channel == "tool" else ()
    if not spans or ti.is_test_path(path):   # in a test file each hit is a fixture: the path is read once
        return hits
    values, ids = core.allow_list()
    if core.switched_off(KIND, ids):
        return hits
    kept = _label_kept(fields)
    found, judged, known = [], set(), {}   # spans that share a first line judge its token once

    def cut():
        raise core.ScanIncomplete(_lone_merge(text, hits, also, found))
    index = _Index(text, deadline, cut)
    for n, (a, b) in enumerate(spans):
        if not n & 255 and core._deadline.passed(deadline):
            cut()
        if a and text[a - 1] in _LONE_GLUE or (a, b) in kept:
            continue   # a span that starts inside a token, or under a label that names no secret
        tok, after = index.tokens(a)   # the first token that ends after a, and the token after it
        brk = index.line_break(a)   # the first line break at or after a
        if after is None or brk is None:
            continue
        x, y = max(tok[0], a), tok[1]
        # the token ends inside the span, before the first line break, and a token follows that break in the span
        if not (8 <= y - x <= 32 and y <= brk < after[0] < b) or (x, y) in judged:
            continue   # the length first: no copy of a long first line per span
        judged.add((x, y))
        v = text[x:y]
        if v not in values and _lone_token(v):
            m = core.Match(KIND, "SECRET", v, x, y, 1.0, None)
            if not _fixture(m, text, known, lambda: core._deadline.passed(deadline) and cut()):
                found.append(m)
    return _lone_merge(text, hits, also, found)


class _Index:
    """The line breaks and the tokens of a text, found only as far as the spans ask, in pieces of 64 KB: past the
    deadline (checked at each piece) `cut` raises. A record string reads its first line and the token after it."""
    STEP = 65536

    def __init__(self, text: str, deadline, cut) -> None:
        self.text, self.deadline, self.cut = text, deadline, cut
        self.breaks: list = []
        self.toks: list = []
        self.ends: list = []
        self.at_break = self.at_tok = 0   # where the next search starts

    def _search(self, rx, pos: int):
        """The first match of rx at or after pos, searched piece by piece, the deadline checked before each piece."""
        from . import core
        while pos < len(self.text):
            if core._deadline.passed(self.deadline):
                self.cut()
            m = rx.search(self.text, pos, pos + self.STEP)
            if m:
                return m
            pos += self.STEP
        return None

    def line_break(self, a: int):
        while (not self.breaks or self.breaks[-1] < a) and self.at_break is not None:
            m = self._search(_BREAK_RE, max(self.at_break, a))
            self.at_break = m.end() if m else None
            if m:
                self.breaks.append(m.start())
        i = bisect.bisect_left(self.breaks, a)
        return self.breaks[i] if i < len(self.breaks) else None

    def _next_token(self) -> bool:
        if self.at_tok is None:
            return False
        m = self._search(_NOT_SPACE, self.at_tok)
        if not m:
            self.at_tok = None
            return False
        end = self._search(_SPACE, m.start())
        e = end.start() if end else len(self.text)
        self.toks.append((m.start(), e))
        self.ends.append(e)
        self.at_tok = e
        return True

    def tokens(self, a: int) -> tuple:
        while (not self.ends or self.ends[-1] <= a) and self._next_token():
            pass
        j = bisect.bisect_right(self.ends, a)
        if j >= len(self.toks):
            return None, None
        if j + 1 >= len(self.toks):
            self._next_token()
        return self.toks[j], (self.toks[j + 1] if j + 1 < len(self.toks) else None)


_NOT_SPACE = re.compile(r"\S")
_SPACE = re.compile(r"\s")


def _lf_before(text: str, lo: int, hi: int, late=None) -> int:
    """The last LF in text[lo:hi], or -1: pieces that double from 32 characters, so the search reads about the
    distance to that LF. late() checks the deadline per full piece."""
    size = 32
    while hi > lo:
        a = max(lo, hi - size)
        i = text.rfind("\n", a, hi)
        if i >= 0:
            return i
        hi = a
        if size >= _Index.STEP and late is not None and hi > lo:
            late()
        size = min(2 * size, _Index.STEP)
    return -1


_TOKEN = re.compile(r"\s*\S*")
_AT: dict = {}


def _at(rx):
    """`rx` (a line pattern of text_index) for a field start inside a line, which the window of the step of before
    read as the start of its text: the same pattern with no ^."""
    if rx.pattern not in _AT:
        _AT[rx.pattern] = re.compile(rx.pattern.replace("(?m)^", "(?m)", 1).replace("|^@@", "|@@", 1))
    return _AT[rx.pattern]


def _kinds(ti, text: str, p: int, lf: bool) -> tuple:
    """What the line that starts at `p` is: a diff file line, a test marker, a test method, a class line, a test class
    line. `lf`: p is a line start (an LF before it, or the text start); else a field start inside a line."""
    rxs = (ti._DIFF_FILE_RE, ti._TEST_MARKER_RE, ti._TEST_METHOD_RE, ti._CLASS_LINE_RE)
    out = tuple(bool((rx if lf else _at(rx)).match(text, p)) for rx in rxs)
    return out + (out[3] and bool(ti._TEST_CLASS_LINE_RE.match(text, p)),)


def _fixture(m, text: str, known=None, late=None) -> bool:
    """core.is_fixture for a hit of this step, which has no label rule (lone_added has checked the path): in test code
    it is a fixture. The step of before (0.9.66) read a hit in one of two ways by the state of an index: the whole text
    (core.is_fixture), or a window from the field start to the LF after the hit. Now a hit is a fixture only if both
    say so, whatever any index holds (#279): it never gets fewer findings than before. Both read LF lines (a CR is a
    part of the line). The grep line (`path:N:`, `path-N-`) is the line of the hit, from its line start; for the
    window from the field start when the field starts inside that line. The markers stand in the line of the hit and
    the 40 lines above it, inside the field, after the last diff file line above the line of the hit (one on the line
    of the hit does not count); for the window the field start starts a line. `known`, one dict per text and record
    fields (lone_added), holds the line above each line start, the kinds and the grep answer of each line start, and
    the line start of the last hit: each line is read once, and hits in the order of the text cost linear time
    (each character is searched at most twice). late() checks the deadline per full piece of a long search for an LF."""
    from . import text_index as ti
    known = {} if known is None else known
    start = m.start
    pos, line = known.get("L", (0, 0))   # the line start of the last hit
    if pos > start:
        pos, line = 0, 0
    i = _lf_before(text, pos, start, late)
    line = i + 1 if i >= 0 else line
    known["L"] = (start, line)

    def grep(p):
        if ("g", p) not in known:
            g = ti._GREP_PATH_RE.match(text, p)
            head = text[p:_TOKEN.match(text, p).end()]   # grep_context_path reads the first token: read to its end
            known["g", p] = ti.is_test_path(g.group(1) if g else ti.grep_context_path(head))
        return known["g", p]

    def kinds(p, lf=True):
        if ("k", p, lf) not in known:
            known["k", p, lf] = _kinds(ti, text, p, lf)
        return known["k", p, lf]

    f = ti.field_start(text, start)
    if f > line:   # the field starts inside the line of the hit: the whole text reads no marker of the field
        return grep(line) and (grep(f) or _in_test(kinds(f, False)))
    lines = [line]   # the line starts of the line of the hit and the 40 above it, nearest first
    for _ in range(ti._TEST_LOOKBACK_LINES):
        q = lines[-1]
        if not q:
            break
        if ("up", q) not in known:
            known["up", q] = _lf_before(text, 0, q - 1, late) + 1
        lines.append(known["up", q])
    top = lines[-1]
    if grep(line):
        return True   # both read the grep line from its line start
    inside = [kinds(q) for q in lines if q >= f]
    if not _in_test(*inside):
        return False
    if f <= top or text[f - 1] == "\n":
        return True   # the window starts at a line start: it reads what the whole text reads
    return _in_test(*inside, kinds(f, False))


def _in_test(*kinds) -> bool:
    """in_test_code over the kinds of the line of the hit and the lines above it, nearest first: a test marker after
    the last diff file line above the line of the hit, or a test method with no class nearer than a test class."""
    for n in range(1, len(kinds)):
        if kinds[n][0]:
            kinds = kinds[:n + 1]
            break
    if any(k[1] for k in kinds):
        return True
    # an indented `def test_…(self` counts when no class other than a test class stands nearer above it: a test method
    # in a diff hunk or a paste, but not `def test_connection(self)` in class Db (reviews, 2026-09-30)
    if not any(k[2] for k in kinds):
        return False
    cls = next((k for k in kinds if k[3]), None)
    return cls is None or cls[4]


def _lone_merge(text: str, hits: list, also, found: list) -> list:
    """`hits` and each of `found` that overlaps nothing taken (`hits`, `also`), in the order of the text."""
    if not found:
        return hits
    taken = _Taken([(m.start, m.end) for m in hits] + [(m.start, m.end) for m in also], len(text))
    new = [m for m in found if taken.take(m.start, m.end)]
    return sorted(hits + new, key=lambda m: (m.start, m.end)) if new else hits


def admitted(text: str, found: list, side, fields, channel: str, path: str, deadline, firm=()) -> list:
    """`found`, the finished result of the entry point, with the hits of #284 of the text (_admit, `firm` stays whole).
    Past the deadline it raises ScanIncomplete with `found`: a union holds what it replaces, so none is lost."""
    from . import core, enclosing, timing
    items = list(side.items.get(text, {}).values())
    if not items:
        return found
    token = core._deadline.set_for(deadline)
    try:
        with enclosing.recorded(deadline):
            try:
                new, gone, _first = _admit(text, len(text), found, [(m.start, m.end) for m in firm], items, {},
                                           _enabled(), channel, path, sorted({a for a, _b in _spans(text, fields)}))
            except core.ScanIncomplete:
                raise timing.attach(core.ScanIncomplete(list(found), "deadline")) from None
    finally:
        core._deadline.reset(token)
    return _in_order(found + new, gone) if new else found


def lone_after(text: str, found: list, fields, channel: str, keys: list, deadline, path: str = "",
               status=None, wide=()) -> list:
    """findings_with(): lone_added after the answer of the name service, with the key parts as taken. A ScanIncomplete
    carries the findings so far with the key parts (as after_keys), the rest of a password around a token (`wide`,
    #262) and the timing record. After a name service that timed out, or past the deadline, it adds nothing:
    findings_with() returns its Result, as without this step."""
    from . import core, timing
    if getattr(status, "reason", None) == "timeout" or core._deadline.passed(deadline):
        return found
    with timing.rules(text, deadline):
        try:
            return lone_added(text, found, fields, channel, keys, deadline, path)
        except core.ScanIncomplete as cut:
            cut.findings = core._enclosing.merge(text, core._late.last(text, cut.findings, keys), wide)
            raise


def record_lone(out: list, every: list, lab, channel: str, deadline=None, path: str = "") -> list:
    """findings_by_leaf (layout lines), after the step of #245 and its spread: the (leaf, match) of the password alone
    on the first line of each string after its label (lone_added), where no finding of that string lies. Past the
    deadline it raises ScanIncomplete with `out` and the new hits so far; its `read` holds the strings that this step
    does not read or read to their end."""
    from . import core
    from . import text_index as ti
    if ti.is_test_path(path):   # each hit would be a fixture; the path is read once for the record, not per string
        return []
    mine: dict = {}
    for leaf, m in out:
        if leaf is not None:
            mine.setdefault(id(leaf), []).append(m)
    waiting = lone_waits(lab)
    todo = [leaf for leaf in every if waiting(leaf)]
    new, seen = [], {}
    for i, leaf in enumerate(todo):
        try:   # lone_added checks the deadline at the string's first span
            if leaf.value not in seen:
                seen[leaf.value] = lone_added(leaf.value, [], [(0, len(leaf.value))], channel, (), deadline)
        except core.ScanIncomplete:   # also one of lone_added on its text: the cut is the record's, at this string
            left = {id(x) for x in todo[i:]}
            raise core.ScanIncomplete(out + new, "deadline", [x for x in every if id(x) not in left]) from None
        taken = _Taken([(m.start, m.end) for m in mine.get(id(leaf), [])], len(leaf.value) + 1)
        new += [(leaf, m) for m in seen[leaf.value] if taken.take(m.start, m.end)]
    return new


def added(text: str, hits: list, fields, channel: str = "tool", path: str = "", deadline=None, also=()) -> list:
    """The step of #245 (_lines_added), then the password alone on a field's first line (lone_added, #240). The hits
    of #284 go aside (aside._Side) for the entry point, which admits them after its last step."""
    side = aside._SIDE.get()
    items: list | None = [] if side is not None else None
    hits = _lines_added(text, hits, fields, channel, path, deadline, also, items)
    if items:
        side.put(text, items)
    return hits if _LONE_HELD.get() else lone_added(text, hits, fields, channel, also, deadline, path)


def _lines_added(text: str, hits: list, fields, channel: str = "tool", path: str = "", deadline=None,
                 also=(), items=None) -> list:
    """`hits` and each hit of a span of `fields` read alone that overlaps nothing taken (`hits` and `also`: the key
    parts of findings_with), for each span that holds a line break and starts inside a line. The span is read with the
    text after it (up to _TAIL characters) and with nothing after it; a hit counts only if both reads give it, so no
    match runs past the span or reads an end that the text does not have. A span apart from the ones before is always
    read; spans that nest are read up to twice the text's length and 4,096 characters more (their own characters).
    Past the deadline it raises ScanIncomplete with the hits so far. `items` (#284): it gets each hit that overlaps a
    finding and each hit of the read where a lone CR ends a line, for the entry point's admission (aside). Without
    `items` it reads no lone CR, as the release before."""
    from . import core
    spans = _starts_lines(text, _spans(text, fields))
    if not spans:
        return hits
    token = core._deadline.set_for(deadline)
    out, budget, seen, far, todo = list(hits), _NESTED_READS * len(text) + 4096, {}, 0, []
    taken = _Taken([(m.start, m.end) for m in hits] + [(m.start, m.end) for m in also], len(text))
    try:
        on = _enabled()
        for a, b in spans:
            if core._deadline.passed():
                raise core.ScanIncomplete([])
            if a < far:   # inside a span read before: the reads of nested spans have a cap, see _NESTED_READS
                budget -= b - a
                if budget < 0:
                    continue
            far = max(far, b)
            part, tail = text[a:b], text[b:b + _TAIL]
            if (part, tail) not in seen:
                got = _alone(part, _on(part, on), channel, path, "", fixtures=False)
                if got and tail:   # hits are rare: the read with the text after the span runs only where one is
                    full = {(m.kind, m.start, m.end) for m in _alone(part, _on(part, on), channel, path, tail, False)}
                    got = [m for m in got if (m.kind, m.start, m.end) in full]
                # #284: a lone CR ends a line, read only for the entry point's admission
                try:
                    extra = [] if items is None else _extra(part, _on(part, on), channel, path, "", False, got)
                    if extra and tail:
                        full = {(mode, m.kind, m.start, m.end) for mode in {md for _m, md in extra}
                                for m in _alone(part, _on(part, on), channel, path, tail, False, mode)}
                        extra = [(m, md) for m, md in extra if (md, m.kind, m.start, m.end) in full]
                except core.ScanIncomplete:   # #313: the hits of the first read are kept
                    todo.append((a, got))
                    raise
                seen[part, tail] = got, extra
            got, extra = seen[part, tail]
            todo.append((a, got, extra, part, ("", tail) if tail else ("",)))
            ls = max(text.rfind("\n", max(0, a - _LEAD_MAX - 1), a), text.rfind("\r", max(0, a - _LEAD_MAX - 1), a))
            lead = _lead(text[ls + 1:a]) if ls >= 0 or a <= _LEAD_MAX else ""
            if lead:   # #314: the label line is a key/value line of its own
                if (lead, part) not in seen:   # one read per field: the label line and the string, no tail
                    seen[lead, part] = [(m, _LEAD) for m in _after_lead(part, lead, channel, path, "", False)]
                if seen[lead, part]:   # admitted last, as the hits of #284 (aside)
                    todo.append((a, [], seen[lead, part], part, ()))
        out += _kept(text, path, taken, todo, items)
    except core.ScanIncomplete as cut:   # the spans read before the cut keep their hits; the cut read gives none
        out += _kept(text, path, taken, todo)
        raise core.ScanIncomplete(sorted(out, key=lambda m: (m.start, m.end)), cut.reason) from None
    finally:
        core._deadline.reset(token)
    return sorted(out, key=lambda m: (m.start, m.end)) if len(out) > len(hits) else hits


def _in_order(out: list, gone: set) -> list:
    """`out` in the order of the text, without the findings of before that a union replaced (#284)."""
    return sorted((m for m in out if id(m) not in gone), key=lambda m: (m.start, m.end))


def after_keys(text: str, found: list, keys: list, fields, channel: str, path: str, deadline) -> list:
    """findings_with(): the step of findings() after the key parts of the late rules, which it takes as taken: a hit of
    the step never splits a late finding. A ScanIncomplete carries the timing record."""
    from . import core, timing
    with timing.rules(text, deadline):   # as Detector.findings: its time, and the record on a ScanIncomplete
        try:
            return added(text, found, fields, channel, path, deadline, keys)
        except core.ScanIncomplete as e:   # the key parts were found before the cut: they stay (Gate B round 5)
            e.findings = core._late.last(text, e.findings, keys)
            raise


def waits(lab):
    """Whether record_added reads a leaf (findings_by_leaf, layout lines): until it ran, the leaf is not read whole."""
    return lambda leaf: bool(lab(leaf.path)) and any(c in leaf.value for c in _BREAK) \
        and not _BLANK_FIRST.match(leaf.value)


def record_added(found: list, every: list, lab, channel: str, kwargs: dict, later=None) -> list:
    """findings_by_leaf (layout lines): the new (leaf, match) of each string with a line break after its label read
    alone, where no finding of that string lies. Past the deadline it raises ScanIncomplete with `found` and the new
    hits so far; its `read` holds the strings read to their end. `later` (#284): it gets (leaf, hit, lone) for each
    hit that overlaps a finding and each hit of the read where a lone CR ends a line, for record_union on the finished
    result of findings_by_leaf."""
    from . import core
    mine: dict = {}
    for leaf, m in found:
        if leaf is not None:
            mine.setdefault(id(leaf), []).append(m)
    # a string whose first line is empty starts a line in the record already (the gateway's label-lines copy)
    wait = waits(lab)
    todo = [leaf for leaf in every if wait(leaf)]
    if not todo:
        return []
    token = core._deadline.set_for(kwargs.get("deadline"))
    new, seen, i = [], {}, 0
    try:
        on = _enabled()
        for i, leaf in enumerate(todo):
            if core._deadline.passed():
                raise core.ScanIncomplete([])
            if leaf.value not in seen:
                v, p = leaf.value, kwargs.get("path", "")
                got = _alone(v, _on(v, on), channel, p, "\n")
                try:
                    seen[v] = got, _extra(v, _on(v, on), channel, p, "\n", True, got)   # #284: a lone CR ends a line
                except core.ScanIncomplete as cut:   # #313: the hits of the first read are kept
                    seen[v] = got, cut
            got, extra = seen[leaf.value]
            lead = _lead(f"{lab(leaf.path)}: ")   # the label line as the scan of before writes it (leaves._lines)
            if lead and (lead, leaf.value) not in seen:   # #314: a key/value line of its own
                v, p = leaf.value, kwargs.get("path", "")
                seen[lead, v] = _after_lead(v, lead, channel, p, "\n")
            taken = _Taken([(m.start, m.end) for m in mine.get(id(leaf), [])], len(leaf.value) + 1)
            for m in got:
                if taken.take(m.start, m.end):
                    new.append((leaf, m))
                elif later is not None:
                    later.append((leaf, m, False))
            if isinstance(extra, core.ScanIncomplete):
                raise extra
            if later is not None:
                later += [(leaf, m, mode) for m, mode in extra]
                # #314: admitted last of all, into this string only (leaves._lead_last)
                later += [(leaf, m, _LEAD) for m in (seen[lead, leaf.value] if lead else ())]
    except core.ScanIncomplete as cut:
        left = {id(x) for x in todo[i:]}
        raise core.ScanIncomplete(found + new, cut.reason, [x for x in every if id(x) not in left]) from None
    finally:
        core._deadline.reset(token)
    return new


def record_union(out: list, later: list, ours: dict, channel: str, kwargs: dict, second=None) -> list:
    """findings_by_leaf (#284), on its finished result `out`: the (leaf, match) that the hits of `later` add (_admit
    per string, a string known by leaf_key; `ours`: the leaf of `out` for each key). Past the deadline it raises
    ScanIncomplete with the new pairs so far. `second` gets the pairs of the second pass of _admit (#313)."""
    from . import core
    mine: dict = {}
    for leaf, m in out:
        if leaf is not None:
            mine.setdefault(leaf_key(leaf), []).append(m)
    by_leaf: dict = {}
    for leaf, m, lone in later:
        k = leaf_key(leaf)
        by_leaf.setdefault(k, (ours.get(k, leaf), []))[1].append((m, lone))
    token = core._deadline.set_for(kwargs.get("deadline"))
    new, whole = [], {}
    try:
        on, path = _enabled(), kwargs.get("path", "")
        for p, (leaf, hits) in by_leaf.items():
            if core._deadline.passed():
                raise core.ScanIncomplete([])
            v = leaf.value
            items = [(0, v, ("\n",), m, lone) for m, lone in hits]
            got, _gone, first = _admit(v, len(v) + 1, mine.get(p, ()), (), items, whole, on, channel, path)
            new += [(leaf, m) for m in got]
            if second is not None:
                second += [(leaf, m) for m in got[first:]]
    except core.ScanIncomplete as cut:
        raise core.ScanIncomplete(new, cut.reason) from None
    finally:
        core._deadline.reset(token)
    return new


