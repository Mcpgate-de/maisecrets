"""The redaction of a tool result or a prompt (#260): one discovery on the text as it came, one union, one
replacement from right to left.

Before, the hook found values on the text, then found them again on text it had already changed: the rule hits were
replaced first, then the values this session resolved, then each stored value found by its fingerprint, each as a
global replace in the order of its candidates. A replacement could destroy the evidence for a later one: a rule hit
inside `AUTH <user> <password>` (one stored value) cut the value and the user stayed in clear, and a shorter stored
value replaced first cut a longer one that held it (`X` before `X/otherpiece`).

Now every place is found on the text as it came: each rule hit, each form of a resolved value, each short resolved
value and resolved full name, and each stored value found by its fingerprint, at every place it stands. The places
that overlap make one component, and each component is replaced once. A component that a rule hit reaches beyond its
stored values becomes one new value; a component of stored values only gets their placeholders, as before. Each rule
hit inside a component is stored as its own entry as well, so a later result that holds it alone is masked. A value
this result stores is then masked at its other places outside every component, as the fingerprint search of the
release before found it there."""
from __future__ import annotations

import bisect
import dataclasses
import json
import re
import time

from . import term_files, value_files, value_origin
from .tool_output import (_EXACT_MIN_LEN, _FINE_SPLIT_RE, _TOKEN_SPLIT_RE, _a_full_name, _candidates, _decoded,
                          _resolved_forms, _trusted_reference_spans)

_ALNUM = re.compile(r"[^\W_]")     # a letter or a digit
_WORD = re.compile(r"\w")
_BIG_COMPONENT = 64                # above this many places and hits, no per-hit union of the release before
_JOINED_MAX = 512                  # a joined value longer than this, and than twice its longest part, is split


@dataclasses.dataclass
class Place:
    """A stored value at one place of the text: its reference, the key to admit (a value found by its fingerprint),
    and whether a server gave it (a Sensitive Reference)."""
    start: int
    end: int
    ref: str
    key: str | None = None
    server: bool = False


class _Guard:
    """The kind and the id of each trusted reference (tool_output._trusted_reference_spans): sorted, disjoint, so
    one bisect tells whether a span touches one."""

    def __init__(self, text: str) -> None:
        self.spans = sorted(_trusted_reference_spans(text))
        self.starts = [a for a, _b in self.spans]

    def hits(self, a: int, b: int) -> bool:
        i = bisect.bisect_left(self.starts, b) - 1
        return i >= 0 and self.spans[i][1] > a

    def limit(self, a: int) -> int:
        """The end a span that starts at `a` must not pass to touch no trusted reference (`a` itself inside one)."""
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and self.spans[i][1] > a:
            return a
        return self.starts[i + 1] if i + 1 < len(self.starts) else 1 << 62


def occurrences(text: str, needles, limit=None) -> list:
    """(start, needle) for each place of each needle in `text`, in the order of the places; at a place where several
    start, the longest one that may stand there: `limit(start)` is the end a needle at that start must not pass (a
    trusted reference, a component), and a shorter needle takes the place of a longer one that passes it (codex
    review of #260, round 8). The needle is the object from `needles`, not a copy out of the text.

    A find per needle, the longest first, as the release before searched, is the floor (codex review of #260, round
    9: at fixed numbers of needles, 128 and 512, ff5d00f3 took up to 8.6 times the finds). Up to 8 needles the finds
    run alone. From 9 there are up to three ways: the finds; a walk through a tree of the needles' characters (_walk);
    and an automaton of Aho and Corasick over the reversed needles (_by_automaton), for at most
    as many needle characters as the text has and 65,536 more (its memory), which drops out when a limit makes it
    follow more than one link per character. Each way has an estimate (_NS_*, empirical): one scan of the text per
    needle for the finds; the places of the starts and the tree for the walk (both lower bounds); the nodes and one
    reading for the automaton. They are heuristics, measured on one machine and scaled by a speed measure taken once
    per process (_slowness). If the finds' estimate is below 1 ms, the finds run alone for 1 ms first. Each way runs
    alone for twice its estimate (and 1 ms), the lowest estimate first; if none has ended, the ways take turns, the
    finds for twice the CPU time of each other, the time doubled at each turn, and the first one that ends gives the
    result.
    Where an estimate holds, the search costs what that way costs. Where a text makes the estimates wrong (a prefix
    of each needle at each place for the walk, a long partial match or many places for the finds, a chain cut by a
    limit for the automaton), it costs at most 12 times the fastest way (4 for the weights, 3 for the doubling),
    plus twice the estimates of the ways that ran alone. The automaton reads the text once and builds one node per
    distinct needle start, so the search is linear in the text and the needles only when the automaton ends first.
    A pattern of the regular expression engine shaped as that tree took 1.8 s to build for 4,000 resolved values in
    each hook (round 6), and a table of starts tried each length at each place (round 7)."""
    needles = sorted({n for n in needles if n}, key=lambda n: (-len(n), n))
    if not needles or not text:
        return []
    if len(needles) <= 8 or _ONE_WAY == "finds":
        return _by_finds(text, needles, limit)
    slow = _slowness()
    finds = len(needles) * len(text) * _NS_FIND * slow
    finds_run = _finds_steps(text, needles, limit)
    if finds < _FINDS_ALONE and not _ONE_WAY:   # no other way pays its start (Gate B of #260, round 9)
        end = _clock() + 0.001 * slow           # but the estimate is a lower bound: a run of one character with 64
        try:                                    # needles took 1.7 s by the finds and 29 ms in turns (MR !980)
            while _clock() < end:
                next(finds_run)
        except StopIteration as done:
            return done.value
    chars = sum(map(len, needles))
    m = min(8, min(map(len, needles)))
    starts = len({n[:m] for n in needles})
    per_char = _NS_PATTERN * starts if starts <= _FEW_STARTS else _NS_LOOKUP
    # (run, weight in the turns, estimate in ns: a lower bound for the walk and the finds)
    runs = {"finds": (finds_run, 2, finds),
            "walk": (_walk_steps(text, needles, limit), 1, (len(text) * per_char + chars * _NS_TREE) * slow)}
    if chars <= len(text) + 65536:
        lex = sorted(needles)       # the nodes of the automaton: each needle less its common start with the one before
        nodes = len(lex[0]) + sum(len(b) - _common(a, b) for a, b in zip(lex, lex[1:]))
        runs["automaton"] = (_automaton_steps(text, needles, limit), 1,
                             (nodes * _NS_BUILD + len(text) * _NS_READ) * slow)
    if _ONE_WAY:
        runs = {k: v for k, v in runs.items() if k == _ONE_WAY}
    out = _first_to_end(list(runs.values()))
    return out if out is not None else _by_finds(text, needles, limit)


_ONE_WAY = None  # tests: "walk", "finds" or "automaton" alone
_FINDS_ALONE = 1e6  # ns: below this estimate the finds run alone for 1 ms first

# Empirical estimates in nanoseconds (CPython 3.15 on the reference machine): a find per character of the text per
# needle; the places of the starts per character of the text, by a pattern per distinct start or by a lookup; the
# tree of the walk per needle character; the automaton per node and per character read
_NS_FIND = 0.15
_NS_PATTERN = 1.5
_NS_LOOKUP = 80
_NS_TREE = 2
_NS_BUILD = 600
_NS_READ = 120


def _common(a: str, b: str) -> int:
    """The length of the common start of a and b: a binary search, each try in C."""
    lo, hi = 0, min(len(a), len(b))
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if b.startswith(a[:mid]):
            lo = mid
        else:
            hi = mid - 1
    return lo


_SLOW = None
_TIMER = None
_REFERENCE = 0.0005     # s for _work() on the reference machine (best of 5)


def _timer():
    """The CPU clock, or the wall clock where the CPU clock moves in steps of 1 ms or more (Windows: 15.6 ms; the
    GitHub Windows runner of MR !980 measured each way alone and each turn in such steps)."""
    global _TIMER
    if _TIMER is None:
        a = b = time.process_time()
        while b == a:
            b = time.process_time()
        _TIMER = time.process_time if b - a < 0.001 else time.perf_counter
    return _TIMER


def _work() -> float:
    """CPU time of a fixed piece of work: dictionary steps, slices and finds, as the ways do."""
    clock = _timer()
    t = clock()
    text, seen = "ab" * 512, {}
    for i in range(4096):
        seen[text[i & 511:(i & 511) + 3]] = text.find("ba", i & 1023)
    return clock() - t


def _slowness() -> float:
    """How many times slower this process runs than the reference machine of the _NS_* estimates, measured once
    (Gate B of #260, round 9: on a machine 3 times slower the estimates sent each way alone for too short a time)."""
    global _SLOW
    if _SLOW is None:
        _SLOW = min(16.0, max(0.5, min(_work() for _ in range(5)) / _REFERENCE))
    return _SLOW


def _clock() -> float:
    """The time the turns count (tests: a count of steps)."""
    return _timer()()


def _first_to_end(runs: list):
    """The result of the run that ends first. Each (run, weight, estimate in ns) runs alone for twice its estimate
    (and 1 ms), the lowest estimate first; then, if none has ended, each runs in turn for its weight times a share of
    CPU time, the share doubled at each turn. A run that ends with None drops out. None when all drop out."""
    slow = _slowness()
    turns = [(item, max(0.001 * slow, 2e-9 * item[2])) for item in sorted(runs, key=lambda item: item[2])]
    share = 0.0005 * slow
    while runs:
        for item, seconds in turns or [(each, share * each[1]) for each in runs]:
            if item not in runs:
                continue
            run = item[0]
            end = _clock() + seconds
            try:
                while _clock() < end:
                    next(run)
            except StopIteration as done:
                if done.value is not None:
                    return done.value
                runs.remove(item)
        if turns:
            turns = []
        else:
            share *= 2
    return None


def _by_finds(text: str, needles: list, limit=None) -> list:
    """occurrences() by a find per needle, the longest first."""
    return _to_end(_finds_steps(text, needles, limit))


def _to_end(run):
    while True:
        try:
            next(run)
        except StopIteration as done:
            return done.value


def _finds_steps(text: str, needles: list, limit=None):
    """_by_finds() in steps: it yields after each needle and every 64 places."""
    best: dict = {}
    for n in needles:
        at, k = text.find(n), 0
        while at >= 0:
            if at not in best and (limit is None or at + len(n) <= limit(at)):
                best[at] = n
            k += 1
            if not k & 63:
                yield
            at = text.find(n, at + 1)
        yield
    return sorted(best.items())


def _walk(text: str, needles: list, limit=None):
    return _to_end(_walk_steps(text, needles, limit))


def _walk_steps(text: str, needles: list, limit=None):
    """One way of occurrences() from 9 needles: a tree of the needles' characters in which each way without a branch
    is one literal, with the places in it where a needle ends. From each place whose first characters start a
    needle, the walk compares one literal per branch point (a literal it leaves halfway: a binary search over the
    ends in it). A place costs one step per branch point on the way of the longest prefix of a needle that the text
    follows there, also when no needle ends there; not one try per length of a needle with the same start (round 7:
    294 needles of one start and many lengths took 1.46 s), and not one step per needle that ends on the way (`a`,
    `aa`, `aaa` ...). In steps: it yields every 256 edges of the build, literals compared and places."""
    root: list = [None, {}]
    work = 0
    for n in needles:                               # a tree of literals, split where two needles part
        node, i = root, 0
        while i < len(n):
            work += 1
            if not work & 255:
                yield
            edge = node[1].get(n[i])
            if edge is None:
                node[1][n[i]] = [n[i:], [None, {}]]
                node, i = node[1][n[i]][1], len(n)
                break
            lit = edge[0]
            if n.startswith(lit, i):
                node, i = edge[1], i + len(lit)
                continue
            j, hi = 1, min(len(lit), len(n) - i)    # the common part: a binary search, each try in C
            while j < hi:
                mid = (j + hi + 1) // 2
                if n.startswith(lit[:mid], i):
                    j = mid
                else:
                    hi = mid - 1
            mid = [None, {lit[j]: [lit[j:], edge[1]]}]
            edge[0], edge[1] = lit[:j], mid
            node, i = mid, i + j
        node[0] = n                                 # the needle that ends here
    top: dict = {}
    todo = [(root[1], top)]                         # each way without a branch joined: (literal, ends, needles, next)
    while todo:
        src, dst = todo.pop()
        for ch, (lit, child) in src.items():
            parts, ends, names, size = [lit], [], [], len(lit)
            while True:
                if child[0] is not None:
                    ends.append(size)
                    names.append(child[0])
                if len(child[1]) != 1:
                    break
                (more, child), = child[1].values()
                parts.append(more)
                size += len(more)
            nxt: dict = {}
            dst[ch] = ("".join(parts), ends, names, nxt)
            todo.append((child[1], nxt))
            work += 1
            if not work & 255:
                yield
    m = min(8, min(map(len, needles)))
    firsts = {n[:m] for n in needles}
    out: list = []
    for p in _starts(text, firsts, m, True):
        if p < 0:                                   # 4,096 places without a start
            yield
            continue
        stop = len(text) if limit is None else min(len(text), limit(p))
        kids, at, best = top, p, None
        while at < stop:
            edge = kids.get(text[at])
            if edge is None:
                break
            lit, ends, names, kids = edge
            work += 1
            if not work & 255:
                yield
            whole = text.startswith(lit, at)
            if whole:
                k = len(ends)
            else:
                k, hi = 0, len(ends)                # the ends of the literal the text still follows
                while k < hi:
                    mid = (k + hi) // 2
                    if text.startswith(lit[:ends[mid]], at):
                        k = mid + 1
                    else:
                        hi = mid
            if k and at + ends[k - 1] > stop:       # and that end before the limit
                k = bisect.bisect_right(ends, stop - at, 0, k)
            if k:
                best = names[k - 1]
            if not whole:
                break
            at += len(lit)
        if best is not None:
            out.append((p, best))
        work += 1
        if not work & 255:
            yield
    return out


def _by_automaton(text: str, needles: list, limit=None):
    return _to_end(_automaton_steps(text, needles, limit))


def _automaton_steps(text: str, needles: list, limit=None):
    """occurrences() in one reading of the text, for any tree: the needles reversed in an automaton of Aho and
    Corasick, read over the text from its end. After a character, the state is the longest suffix of what was read
    that starts a reversed needle; its longest needle is the longest needle that starts at that place of the text,
    and the shorter ones follow by the links to the next shorter needle (for a limit). None when a limit makes it
    follow more links than one per character (and 4,096): a long chain of needles cut at most places (codex review
    of #260, round 9). In steps: it yields every 4,096 needle characters, 256 nodes and 1,024 characters read."""
    goto: list = [{}]
    term: list = [None]
    work = 0
    for n in needles:
        work += len(n)
        if work > 4096:
            work = 0
            yield
        node = 0
        for ch in reversed(n):
            nxt = goto[node].get(ch)
            if nxt is None:
                goto.append({})
                term.append(None)
                nxt = len(goto) - 1
                goto[node][ch] = nxt
            node = nxt
        term[node] = n
    fail = [0] * len(goto)
    link = [0] * len(goto)                          # the longest proper suffix that is a needle
    order = list(goto[0].values())
    for k, node in enumerate(order):                # breadth first: a node after every shorter one
        if not k & 255:
            yield
        for ch, child in goto[node].items():
            f = fail[node]
            while f and ch not in goto[f]:
                f = fail[f]
            back = goto[f].get(ch, 0) if node else 0
            fail[child] = back if back != child else 0
            link[child] = fail[child] if term[fail[child]] is not None else link[fail[child]]
            order.append(child)
    out: list = []
    room = len(text) + 4096
    state, last = 0, len(text) - 1
    for j in range(last, -1, -1):
        if not j & 1023:
            yield
        ch = text[j]
        while state and ch not in goto[state]:
            state = fail[state]
        state = goto[state].get(ch, 0)
        node = state if term[state] is not None else link[state]
        if not node:
            continue
        stop = len(text) if limit is None else limit(j)
        while node:
            if j + len(term[node]) <= stop:
                out.append((j, term[node]))
                break
            node = link[node]
            room -= 1
            if room < 0:
                return None
    out.reverse()
    return out


_FEW_STARTS = 48       # distinct first characters of the needles: up to here a pattern finds the places faster


def _starts(text: str, firsts: set, m: int, ticks: bool = False):
    """The places of `text` where one of `firsts` (each m characters) starts, in order. For a few of them the regular
    expression engine finds the places (1 MB: 0.01 s for 9, 0.07 s for 48); for more, a lookup at each place costs
    about the same for any number (0.08 s for 49 and 62). Gate B of #260, round 6: a lookup at each place made every
    long output slower. With `ticks`, the lookup also gives -1 every 4,096 places, so that a run in turns can stop."""
    if len(firsts) <= _FEW_STARTS:
        search = re.compile("|".join(sorted(map(re.escape, firsts)))).search
        found = search(text)
        while found is not None:
            yield found.start()
            found = search(text, found.start() + 1)
        return
    for p in range(len(text) - m + 1):
        if text[p:p + m] in firsts:
            yield p
        elif ticks and not p & 4095:
            yield -1


def forms_of(resolved: list | None) -> dict:
    """{form: reference} of the values this session resolved; a form of two values keeps the first one's."""
    by_form: dict = {}
    for value, ref in resolved or []:
        for form in _resolved_forms(value):
            by_form.setdefault(form, ref)
    return by_form


def _plain(refs: str, leaks) -> str:
    """`refs` with the display part taken out of each reference whose display shows a value of this text (`leaks`):
    the display of an IP grown over a server value showed the server value. The release before found such a value
    again in the display, after the replacement."""
    from .placeholder import CLOSE, OPEN, REF_RE
    if ":" not in refs:
        return refs

    def one(m):
        d = m.group("display") or m.group("ldisplay")
        if d and leaks(d):
            return f"{OPEN}{m.group('type')}_{m.group('key')}{CLOSE}" if m.group("type") else \
                f"<{m.group('ltype')}_{m.group('lkey')}>"
        return m.group(0)
    return REF_RE.sub(one, refs)


def _bounded(text: str, a: int, b: int, inside, letter) -> bool:
    """No `letter` next to text[a:b], or the one next to it lies in a span that is replaced too (the release before
    replaced that span first, and its placeholder ends in a bracket)."""
    return ((a == 0 or not letter.match(text, a - 1) or inside(a - 1))
            and (b == len(text) or not letter.match(text, b) or inside(b)))


class _Cover:
    """Whether a position lies in one of the given spans: sorted, joined, one bisect."""

    def __init__(self, spans) -> None:
        joined: list = []
        for a, b in sorted(spans):
            if joined and a <= joined[-1][1]:
                joined[-1][1] = max(joined[-1][1], b)
            else:
                joined.append([a, b])
        self.spans = joined
        self.starts = [a for a, _b in joined]

    def __call__(self, p: int) -> bool:
        i = bisect.bisect_right(self.starts, p) - 1
        return i >= 0 and p < self.spans[i][1]


def places(text: str, vault, resolved: list | None, prompt: bool = False, hits: list = ()) -> list:
    """Every place of `text` that holds a stored value, found on the text as it came (sorted by start). `hits`: the
    rule hits, which bound a short value or a name next to them as the release before did."""
    guard = _Guard(text)
    found: list = []
    by_form = forms_of(resolved)
    for at, form in occurrences(text, by_form, guard.limit if guard.spans else None):   # touches no trusted reference
        ref = by_form[form]
        found.append(Place(at, at + len(form), ref, None, ref.startswith("\u27e6sref:")))
    inside = _Cover([(m.start, m.end) for m in hits] + [(p.start, p.end) for p in found])
    for value, ref in resolved or []:
        if _a_full_name(value, ref):
            # a name of two words or more in any case, as whole words: `joachim demo` is the stored Joachim Demo (#39)
            for m in re.finditer(re.escape(value), text, re.IGNORECASE):
                if (m.group(0) != value and _bounded(text, m.start(), m.end(), inside, _WORD)
                        and not guard.hits(m.start(), m.end())):
                    found.append(Place(m.start(), m.end(), ref, None, ref.startswith("\u27e6sref:")))
        elif value and len(value) < 4:
            # under 4 characters only where no letter or digit stands next to it: a plain substring replace of `a`
            # broke every word of the output (Codex review, 2026-09-28)
            at = text.find(value)
            while at >= 0:
                end = at + len(value)
                if _bounded(text, at, end, inside, _ALNUM) and not guard.hits(at, end):
                    found.append(Place(at, end, ref, None, ref.startswith("\u27e6sref:")))
                at = text.find(value, at + 1)
    found += _fingerprint_places(text, vault, prompt, guard, found)
    found.sort(key=lambda p: (p.start, -p.end))
    return found


def _shown(text: str, resolved: list) -> str:
    """`text` with the places of the resolved values replaced by their references, the leftmost longest first: the
    text the fingerprint search of the release before read. Its line rule split a line at the first `:` or `=` after
    a resolved value that held one (Gate B of #260, round 10: `user:pw-…: <stored value with a space>`)."""
    parts, end = [], 0
    for p in sorted(resolved, key=lambda p: (p.start, -p.end)):
        if p.start >= end:
            parts += [text[end:p.start], p.ref]
            end = p.end
    return "".join(parts) + text[end:] if parts else text


# a run of a JSON string body: an escaped quote, backslash or slash, or a \uXXXX escape, stays in the run; any other
# escape (`\n`, `\t`) is taken whole, so no run starts at its letter; it and the token separators end a run. Each
# character starts at most one try, so the search is linear (#265)
_JSON_RUN = re.compile(r"((?:\\[\"\\/]|\\u[0-9a-fA-F]{4}|[^\s\"'`<>()\[\]{},;\\])+)|\\.?", re.DOTALL)


def _tokens(text: str) -> list:
    """The tokens whose candidates the fingerprint search tries: a value with spaces or quotes survives no tokenizer;
    the rest of a KEY=value line does, and a run of a JSON string body that holds an escaped quote (#265: the split at
    the quote cut `"v": "ab\\"cd"` in two, and the escaped copy of a value with a quote stayed in clear)."""
    tokens = list(_TOKEN_SPLIT_RE.split(text))
    if "\\" in text:
        tokens += [r for r in _JSON_RUN.findall(text) if '\\"' in r or "\\u0022" in r]
    for line in text.splitlines():
        line = line.strip()
        tokens.append(line)
        for sep in ("=", ":"):
            if sep in line:
                tokens.append(line.split(sep, 1)[1].strip())
    return tokens


def _short(s: str, folds) -> bool:
    """Too short for the search: under 8 characters, also in its case fold for a name of two words (`Al Groß` folds
    to the 8 characters of a stored `Al Gross`)."""
    return len(s) < _EXACT_MIN_LEN and not (folds and " " in s and len(s.casefold()) >= _EXACT_MIN_LEN)


_HEX = set("0123456789abcdefABCDEF")


def _percent_decoded(token: str) -> tuple:
    """(the bytes of `token` with each %XX decoded, in either case, and the start in the token of each byte, plus the
    end of the token): a value is then found in it with one find, and its place in the token read back."""
    out = bytearray()
    at: list = []
    i = 0
    while i < len(token):
        c = token[i]
        if c == "%" and i + 2 < len(token) and token[i + 1] in _HEX and token[i + 2] in _HEX:
            out.append(int(token[i + 1:i + 3], 16))
            at.append(i)
            i += 3
            continue
        for b in c.encode("utf-8", "surrogatepass"):
            out.append(b)
            at.append(i)
        i += 1
    at.append(len(token))
    return bytes(out), at


class _Encodings:
    """The encoded copies in one token, worked out once for the token and not once per candidate: a token of many
    pieces made the search quadratic (codex review of #260, round 5)."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.by_value: dict | None = None
        self.decoded: tuple = (b"", [0])

    def _build(self) -> None:
        token = self.token
        pieces = [token, token.rstrip(".,;:)")] + ([token.split("=", 1)[1]] if "=" in token else [])
        pieces += _FINE_SPLIT_RE.split(token)
        self.by_value = {}
        for p in sorted(set(pieces), key=len):      # the shortest JSON-escaped piece
            if "\\" in p:
                try:
                    self.by_value.setdefault(json.loads('"' + p + '"'), p)
                except ValueError:
                    pass
        for d in _decoded(token):
            self.by_value.setdefault(d, token.rstrip(".,;:)"))
        if "%" in token:
            self.decoded = _percent_decoded(token)

    def forms(self, cands: list) -> dict:
        """{candidate: the pieces of the token that are an encoded copy of it}: each percent-encoded one (Gate B of
        #260, round 4: `?u=<v>&next=%2Fp%2F<v encoded>`), the JSON-escaped one, or the whole token as base64 or hex.
        Never the whole token: a line is a token too, and a copy that no piece showed masked the whole line (Gate B,
        round 4). One search of the decoded token for all candidates: a find per candidate was quadratic in a path of
        many values (codex review of #265)."""
        if self.by_value is None:
            self._build()
        out: dict = {c: [] for c in cands}
        data, at = self.decoded
        if data and cands:
            # latin-1 maps each byte to one character, so a place in the string is a place in the bytes
            by_bytes = {c.encode("utf-8", "surrogatepass").decode("latin-1"): c for c in cands}
            for i, want in occurrences(data.decode("latin-1"), by_bytes):
                # the plain value too: it stands in the text, and is masked anyway
                out[by_bytes[want]].append(self.token[at[i]:at[i + len(want)]])
        for c in cands:
            enc = self.by_value.get(c)
            if enc is not None and enc != c:
                out[c].append(enc)
        return out


_LOOSE_QUOTE = re.compile(r'(?<![^\W_])"|"(?![^\W_])')     # a quote without a letter or digit on each side


def _plain_forms(cand: str, token: str) -> list:
    """The forms of a candidate that are searched as they are everywhere. A candidate with a quote that valid JSON
    could write as its own (at an edge, or next to a character that is no letter or digit) only as it stands in the
    token: `<v>"` decoded from `<v>\\"` took the closing quote of a later string `"<v>"` (codex review of #265). Where
    a backslash run before the candidate escapes its first quote, the form takes that run: `"<v>` stands in `\\"<v>`
    and took the opening quote of a later string `"<v>"` (Gate B of #265)."""
    if '"' not in cand or not _LOOSE_QUOTE.search(cand):
        return [cand]
    lead = len(cand) - len(cand.lstrip("\\"))
    out: dict = {}
    at = token.find(cand)
    while at >= 0:
        j = at
        while j > 0 and token[j - 1] == "\\":
            j -= 1
        out[token[j:at] + cand if (at - j) % 2 and cand[lead:lead + 1] == '"' else cand] = None
        at = token.find(cand, at + 1)
    return list(out)


def _fingerprint_places(text: str, vault, prompt: bool, guard: _Guard, resolved: list = ()) -> list:
    """The places of the live stored values found by the keyed fingerprint of each token (no value is read from the
    store): every place of each, not only the token it was found in. The tokens are those of the text as it came and
    of the text with the `resolved` places replaced (_shown); a candidate of the second is searched in the first."""
    if vault is None:
        return []
    live = vault.live_fingerprints(prompt)   # a typed prompt does not hunt a quiet entry (Entry.quiet)
    if not live:
        return []
    folds = vault.live_folds(prompt)
    shown = _shown(text, resolved)
    tokens = list(dict.fromkeys(_tokens(text) + (_tokens(shown) if shown != text else [])))
    raws: dict = {}
    seen: dict = {}            # candidate -> key: one fingerprint per candidate
    from .vault import Entry
    for token in tokens:
        if _short(token, folds):
            continue
        encodings = _Encodings(token)
        found: dict = {}
        for cand in dict.fromkeys(_candidates(token)):      # each candidate once per token
            if _short(cand, folds):
                continue
            if cand not in seen:
                key = live.get(vault.fingerprint(cand)) if len(cand) >= _EXACT_MIN_LEN else None
                if key is None and folds and " " in cand:
                    key = folds.get(vault.fold_fingerprint(cand))    # a stored name of two words, in another case
                seen[cand] = key
            key = seen[cand]
            if key is None:
                continue
            # the encoded copy (base64, hex, URL, JSON escape) of the value in this token, also when the plain value
            # stands in the same token or elsewhere (Gate B of #260, rounds 2 and 3); the plain value is searched
            # where it stands
            found[cand] = (key, Entry.from_meta(vault._index["entries"][key]).ref)
        for cand, encs in encodings.forms(list(found)).items():
            for enc in encs:
                raws.setdefault(enc, found[cand])
            # the plain value where it stands; one that is absent from the text is found nowhere, at no scan of its
            # own (codex review of #260, round 6: a scan per distinct value was quadratic in their number)
            for form in _plain_forms(cand, token):
                raws.setdefault(form, found[cand])
    out = []
    for at, raw in occurrences(text, raws, guard.limit if guard.spans else None):
        key, ref = raws[raw]
        out.append(Place(at, at + len(raw), ref, key))
    return out


def _import_rest(text: str, m, cover: list) -> list:
    """The parts of an import hit outside the stored spans `cover`, each a hit of the import when it holds a word
    character: an import only adds masking, and a stored value keeps its own placeholder, so one that resolves still
    resolves (as detect._term_rest for a span that a rule took)."""
    out, pos = [], m.start
    for a, b in sorted(cover) + [(m.end, m.end)]:
        words = [w.span() for w in _WORD.finditer(text, pos, min(a, m.end))]
        if words:
            # from its first to its last word character: the separators next to a stored value stay
            lo, hi = words[0][0], words[-1][1]
            out.append(dataclasses.replace(m, value=text[lo:hi], start=lo, end=hi))
        pos = max(pos, b)
    return out


def _dropped(text: str, m, inside: list) -> bool:
    """A rule hit inside a stored value: the value is masked whole by its own placeholder. A term that a stored value
    only equals stays a term (no word character between it and the edges of each value it is in): an address stored
    before the list named it kept its resolvable placeholder (Gate A, round 2)."""
    if not inside:
        return False
    return not (term_files.is_term_kind(m.kind) and not any(
        _WORD.search(text, a, m.start) or _WORD.search(text, m.end, b) for a, b in inside))


def _over_budget(m) -> bool:
    """Whether the note of a failed call counts the shown hit `m` that the store left without a key. Not a term and
    not an imported value: the budget applies to them too, but their list finds a repeat again, not only its format.
    Not a name a service gave that is never stored: the store never keeps it (Vault._reserve_many)."""
    from .detection.remote import is_never_stored_name
    return not (term_files.is_term_kind(m.kind) or value_files.is_import_kind(m.kind)
                or (m.type == "NAME" and m.kind.startswith("remote:") and is_never_stored_name(m.value)))


def _store_value(m) -> str:
    # a term goes into the store as its entity id (every spelling gets the entity's one placeholder, and the store
    # never holds the term); an imported value goes in as its import id and value id
    return (term_files.store_value(m.kind) if term_files.is_term_kind(m.kind)
            else value_files.store_value(m.kind) if value_files.is_import_kind(m.kind) else m.value)


def redact(text: str, matches: list, vault, session: str | None, resolved: list | None, *, prompt: bool = False,
           tool: bool = False, found_in: str = "", short_server: list = (), exact: bool = True,
           hit: dict | None = None, entries: list | None = None, values: list | None = None) -> tuple:
    """(text with each rule hit and each stored value replaced, the hits as they were replaced). `matches`: the rule
    hits (fixtures already out). `exact`: hunt the stored values too (resolved forms, fingerprints). `short_server`:
    (value, token) of the server values the exact redaction does not hunt; a rule hit that is one of them alone gets
    the token. Keys are minted in one vault transaction, under one budget for the result."""
    hit = {"n": 0} if hit is None else hit
    entries = [] if entries is None else entries
    values = [] if values is None else values
    seen = set(values)

    def add(v: str) -> None:       # a set beside the list: a membership test in the list was quadratic in the hits
        if v not in seen:
            seen.add(v)
            values.append(v)
    found = places(text, vault, resolved, prompt, matches) if exact and vault is not None else []
    by_start = [p.start for p in found]
    # the largest end of the places that start at or before each place, for the containment of a hit
    reach: list = []
    for p in found:
        reach.append(max(reach[-1], p.end) if reach else p.end)
    server_reach: list = []
    for p in found:
        server_reach.append(max(server_reach[-1] if server_reach else -1, p.end if p.server else -1))

    def within(m, ends) -> bool:
        i = bisect.bisect_right(by_start, m.start) - 1
        return i >= 0 and ends[i] >= m.end

    longest = max((p.end - p.start for p in found), default=0)

    def near(a: int, b: int) -> list:
        # the places that overlap [a, b): only those that start in [a - longest, b), found by bisect (a scan of every
        # place for each hit was quadratic, codex review of #260)
        lo, hi = bisect.bisect_left(by_start, a - longest), bisect.bisect_left(by_start, b)
        return [found[i] for i in range(lo, hi) if found[i].end > a]

    hits: list = []
    for m in matches:
        if found and value_files.is_import_kind(m.kind):
            cover = [(p.start, p.end) for p in near(m.start, m.end)]
            hits += _import_rest(text, m, cover) if cover else [m]
        else:
            hits.append(m)
    live = []
    for m in hits:
        inside = within(m, reach)
        if inside and term_files.is_term_kind(m.kind):
            inside = _dropped(text, m, [(p.start, p.end) for p in near(m.start, m.end)
                                        if p.start <= m.start and m.end <= p.end])
        live.append(not inside)
    tokens = dict(short_server)

    # a dropped hit lies inside a place: it never widens a component, and the place comes first at the same span
    items = sorted([(m.start, m.end, 0, i) for i, m in enumerate(hits)]
                   + [(p.start, p.end, 1, i) for i, p in enumerate(found)],
                   key=lambda x: (x[0], -x[1], not (x[2] or live[x[3]])))
    groups: list = []
    for item in items:
        end = item[1] if item[2] or live[item[3]] else item[0]
        if groups and item[0] < groups[-1][1]:
            groups[-1][1] = max(groups[-1][1], end)
            groups[-1][2].append(item)
        else:
            groups.append([item[0], end, [item]])

    pieces: list = []          # (start, end, text or the match whose entry goes there)
    shown: list = []           # the hits as replaced
    before: list = []          # the union of each hit with the values it overlaps, as the release before stored it
    inner: list = []           # each hit inside a shown one, stored as its own entry
    admit: list = []
    for a, b, members in groups:
        mine = [hits[i] for kind, i in ((x[2], x[3]) for x in members) if kind == 0 and live[i]]
        own = [found[i] for kind, i in ((x[2], x[3]) for x in members) if kind == 1]
        if not mine:
            outer = _outer(own)
            first: dict = {}
            for p in outer:          # two values with the same text at one place: the first one's reference
                first.setdefault((p.start, p.end), p.ref)
            refs = list(dict.fromkeys(first.values()))
            pieces.append((a, b, "".join(refs)))
            hit["n"] += 1
            admit += [p.key for p in outer if p.key and p.ref in refs]
            for v in [text[a:b]] + [text[p.start:p.end] for p in outer]:
                add(v)
            for kind, i in ((x[2], x[3]) for x in members):
                if kind == 0 and not within(hits[i], server_reach):
                    inner.append(hits[i])
            continue
        one = len(members) == 1
        if one and mine[0].value in tokens:
            # an unhunted server value (short, or a word) only at the place a rule found it
            pieces.append((a, b, tokens[mine[0].value]))
            hit["n"] += 1
            add(mine[0].value)
            continue
        if not one and b - a > max(_JOINED_MAX, 2 * max(x[1] - x[0] for x in members)):
            # a long chain of values and hits (Gate B of #260: one entry of 1,827 characters): each union of the
            # release before is a value of its own, and the rest of each place between them shows its reference
            us = _unions(text, mine, own)
            pos = a
            for lo, hi, u in [(u.start, u.end, u) for u in us] + [(b, b, None)]:
                if pos < lo:
                    outer = _outer([p for p in own if p.start < lo and pos < p.end])
                    first = {}
                    for p in outer:
                        first.setdefault((p.start, p.end), p.ref)
                    refs = list(dict.fromkeys(first.values()))
                    pieces.append((pos, lo, "".join(refs)))
                    hit["n"] += 1
                    admit += [p.key for p in outer if p.key and p.ref in refs]
                    add(text[pos:lo])
                if u is not None:
                    shown.append(u)
                    pieces.append((lo, hi, u))
                pos = max(pos, hi)
            for kind, i in ((x[2], x[3]) for x in members):
                if kind == 0 and not within(hits[i], server_reach):
                    inner.append(hits[i])
            continue
        if one:
            m = mine[0]
        else:
            terms = [x for x in mine if term_files.is_term_kind(x.kind)]
            first_hit = terms[0] if terms else mine[0]
            m = dataclasses.replace(first_hit, value=text[a:b], start=a, end=b)
            if len(members) <= _BIG_COMPONENT:
                before += _unions(text, mine, own)
            for kind, i in ((x[2], x[3]) for x in members):
                if kind == 0 and not within(hits[i], server_reach):
                    inner.append(hits[i])
        shown.append(m)
        pieces.append((a, b, m))
    stored, kept = _store(text, before, shown, inner, vault, session, tool, found_in)
    for a, b, own in _again(text, pieces, kept, prompt) if exact else ():
        outer = _outer(own)
        first = {}
        for p in outer:
            first.setdefault((p.start, p.end), p.ref)
        refs = list(dict.fromkeys(first.values()))
        pieces.append((a, b, "".join(refs)))
        hit["n"] += 1
        admit += [p.key for p in outer if p.key and p.ref in refs]
        add(text[a:b])
    unkeyed: set = set()
    for a, b, what in pieces:
        if not isinstance(what, str):
            e = stored.get(id(what))
            if e is not None:
                entries.append(e)
            elif vault is not None and _over_budget(what):
                unkeyed.add(what.value)     # masked as ⟦TYPE⟧ without a key; one value, as the store counts it
            hit["n"] += 1
            add(what.value)
    if unkeyed:
        hit["unkeyed"] = hit.get("unkeyed", 0) + len(unkeyed)       # each value once, not each place of it
    for m in inner:
        add(m.value)
    if admit and vault is not None:
        from .vault import Entry
        keys = list(dict.fromkeys(admit))
        entries.extend(Entry.from_meta(vault._index["entries"][k]) for k in keys)
        vault.admit_many(keys, session)
    # the values of this text only: a resolved form that is not in it is no reason to strip a display (Gate B of #260).
    # A resolved form that a longer value at the same place hides is in the text too (Gate B of #260, round 3)
    shown_values = {text[p.start:p.end]: True for p in found}
    hidden = {f: None for f in forms_of(resolved) if f not in shown_values} if found else {}
    by_len = sorted({len(v) for v in (*shown_values, *hidden) if len(v) >= 4})

    def of_text(piece: str) -> bool:
        if piece in shown_values:
            return True
        if piece in hidden:
            if hidden[piece] is None:            # one scan of the text per form, only for a form a display holds
                hidden[piece] = piece in text
            return hidden[piece]
        return False

    def leaks(d: str) -> bool:
        # a display that holds a value of this text: each piece of the display of a length some value has
        return any(of_text(d[i:i + n]) for n in by_len for i in range(len(d) - n + 1))

    parts: list = []
    at = len(text)
    for a, b, what in sorted(pieces, key=lambda x: x[0], reverse=True):
        if isinstance(what, str):
            ref = what
        else:
            e = stored.get(id(what))
            ref = e.ref if e is not None else f"\u27e6{what.type}\u27e7"
        ref = _plain(ref, leaks) if by_len else ref
        parts.append(text[b:at])
        parts.append(ref)
        at = a
    parts.append(text[:at])
    out = "".join(reversed(parts))
    return out, shown


def _outer(own: list) -> list:
    """The places that no other place of the list holds (a place of the same span is no other place). `own` is sorted
    by start, the longest first."""
    out = []
    end = end_before = ends_here = -1    # the largest end: of all so far, of the earlier starts, at this start
    start = None
    for p in own:
        if p.start != start:
            start, end_before, ends_here = p.start, end, -1
        if end_before < p.end and ends_here <= p.end:
            out.append(p)
        ends_here = max(ends_here, p.end)
        end = max(end, p.end)
    return out


def _unions(text: str, mine: list, own: list) -> list:
    """Each hit grown over the places it overlaps, joined where two overlap: the values the release before stored
    for these hits, so a later result that holds one of them alone is masked as before."""
    out: list = []
    for m in sorted(mine, key=lambda x: x.start):
        cover = [(p.start, p.end) for p in own if p.start < m.end and m.start < p.end]
        a = min([m.start] + [x for x, _ in cover])
        b = max([m.end] + [y for _, y in cover])
        if out and a < out[-1].end:
            last = out.pop()
            a, b = min(a, last.start), max(b, last.end)
            m = m if term_files.is_term_kind(m.kind) and not term_files.is_term_kind(last.kind) else last
        out.append(m if (a, b) == (m.start, m.end) else dataclasses.replace(m, value=text[a:b], start=a, end=b))
    return out


def _store(text: str, before: list, shown: list, inner: list, vault, session, tool: bool, found_in: str) -> tuple:
    """({id(match): entry} for the shown hits, [(value, entry)] of each plain value stored), in one put_many with
    one budget for the result: the shown values first, then the values the release before stored, then each hit
    inside a shown one. Above the budget a value is not stored (a shown one is masked as ⟦TYPE⟧ without a key)."""
    rows: list = []
    index: dict = {}
    owner: dict = {}
    for m in shown + before + inner:
        k = (_store_value(m), m.type, m.kind)
        if k not in index:
            index[k] = len(rows)
            rows.append(m)
        owner[id(m)] = index[k]
    if not rows or vault is None:
        return {}, []
    got = vault.put_many([(_store_value(m), m.type, m.kind) for m in rows], session=session, tool=tool,
                         found=value_origin.found(text, rows, found_in) if found_in else None)
    kept = [(m.value, got[j]) for j, m in enumerate(rows) if got[j] is not None and _store_value(m) == m.value]
    return {i: got[j] for i, j in owner.items()}, kept


def _again(text: str, pieces: list, kept: list, prompt: bool) -> list:
    """The other places of the values this result just stored, outside every component: (start, end, [entries]) of
    each, joined where they overlap. The release before stored the rule hits first and then found the new values
    again by their fingerprint, in the rest of the text: `token=<v>` and later `user <v>` masked both, and so did a
    base64, hex, URL-encoded or JSON-escaped copy of <v>. This search takes the same candidates of each token."""
    needles: dict = {}
    for value, e in kept:
        # as the fingerprint search: from 8 characters, a live entry, in a typed prompt not a quiet one
        if len(value) >= _EXACT_MIN_LEN and not e.weak and not (prompt and e.quiet):
            needles.setdefault(value, e)
    if not needles:
        return []
    taken = sorted((a, b) for a, b, _w in pieces)
    # the fingerprint search of the release before, on the text with the components replaced: each candidate of a
    # token outside every component (also base64, hex, URL-encoded or JSON-escaped, Gate B of #260) that is a value
    # stored here, and the raw form it has in the text. A stored `bluebird` alone masks no part of `bluebirdhouse`
    # (codex review of #260). Each component is one character here, which no tokenizer splits at; no place crosses it
    rest, at, n = [], 0, 0
    seg_rest, seg_text = [], []            # where each part outside the components starts, in rest_text and in text
    for a, b in taken:
        seg_rest.append(n)
        seg_text.append(at)
        part = text[at:a]
        rest += [part, "\0"]
        n += len(part) + 1
        at = max(at, b)                    # a piece inside the one before (the components never overlap)
    seg_rest.append(n)
    seg_text.append(at)
    rest.append(text[at:])
    rest_text = "".join(rest)
    # a stored name of two words is found in another case too (Vault.fold_of)
    folds = {v.casefold(): v for v, e in needles.items() if e.type == "NAME" and len(v.split()) >= 2}
    raws: dict = {}
    for token in _tokens(rest_text):
        if _short(token, folds):
            continue
        encodings = _Encodings(token)
        found = {}
        for cand in dict.fromkeys(_candidates(token)):
            v = cand if cand in needles else folds.get(cand.casefold()) if folds and " " in cand else None
            if v is not None:
                found[cand] = needles[v]
        # the encoded copy and the plain value, as above
        for cand, encs in encodings.forms(list(found)).items():
            for enc in encs:
                raws.setdefault(enc, found[cand])
            for form in _plain_forms(cand, token):
                raws.setdefault(form, found[cand])
    needles = raws
    if not needles:
        return []
    guard = _Guard(text)
    ends = [n - 1 for n in seg_rest[1:]] + [len(rest_text)]      # where each part ends: a component, or the end

    def limit(at: int) -> int:
        # the longest value that stays in its part of rest_text and touches no trusted reference: a longer value
        # across a component does not hide a shorter one at the same place, also one that holds a real "\0" (codex
        # review of #260, rounds 6 and 8)
        i = bisect.bisect_right(seg_rest, at) - 1
        if not guard.spans:
            return ends[i]
        here = seg_text[i] + at - seg_rest[i]
        return min(ends[i], at + guard.limit(here) - here)
    out: list = []
    found = []
    for at, v in occurrences(rest_text, needles, limit):    # a value absent outside the components costs no scan
        i = bisect.bisect_right(seg_rest, at) - 1
        found.append((seg_text[i] + at - seg_rest[i], v))
    for at, v in sorted(found, key=lambda x: (x[0], -len(x[1]))):
        end = at + len(v)
        if out and at < out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
            out[-1][2].append(Place(at, end, needles[v].ref, needles[v].key))
        else:
            out.append([at, end, [Place(at, end, needles[v].ref, needles[v].key)]])
    return out
