"""The findings of a JSON-shaped object in few scans, each finding placed in its string leaf.

A caller that holds a parsed response (a dict from an API) and wants the findings of each string in it can scan each
string apart after its key, or scan fewer texts. A call has a fixed cost of about 0.6 ms and a gateway response has
69 strings on average, so the calls are most of the time. This module scans one text per record (layout "lines": each
string on a line after its last key, as written) or one JSON text (layout "json", with the limits that docs/
DETECTION.md names), and gives each finding in the coordinates of its string:

    from maisecrets.detection.leaves import findings_by_leaf
    for leaf, m in findings_by_leaf(detector, response):
        leaf.path, m.start, m.end, m.type   # the path of the string (keys and list indices), the span in the string

In layout "json" the text is the one `json.dumps(obj, ensure_ascii=False)` writes, and a string that needs an escape
is mapped back character by character, so a span is always one of the string as the caller holds it. A finding that
starts in a key, a label or the structure belongs to no leaf (`leaf` is None); one that starts in a string and
runs past its end is cut at the end of the string.
"""
from __future__ import annotations

import bisect
import collections
import contextlib
import dataclasses
import functools
import json
import re

from . import normalise as _norm
from . import timing as _timing
from . import late_rules as _late
from .deadline import ScanIncomplete
from .prefilter import rules_for, with_response_rules
from .lazy_regex import LazyRx
from .normalise import one_gzip_pool
from .text_index import record_fields
from .wordlists import words as _words

# The level of the record guarantee: in layout "lines" a record finds every span that a scan of each field alone after
# its label finds. A caller can gate on it; it moves up each time a context window that crossed a field is closed.
# 1: negative contexts, the decode budget and the US address windows (0.8.17). 2: the street after its label (0.8.18).
# 3: a field over normalise.MAX_TEXT no longer stops the normalisation of its neighbours: the record is scanned whole
# and again in normalised parts under the limit (0.9.60, #196). 4: the scan of the cleaned copy (entities, zero-width)
# and the parent of an XML element keep the fields too (0.9.61, #198). 5: a terminal OSC escape that opens in one field
# and closes in a later one no longer takes the fields between them out of the cleaned copy (#199). 6: an unclosed vCard
# in one field ends with that field and folds no later field into it (#204).
# Not covered, by design: record context that marks a value as no person's or no secret (docs/DETECTION.md, the
# record guarantee): a Figma key in a Figma answer (#195), a street with a company, a placeholder or a public place
# around it, the VAT id after its company's address, single names in a form schema, a placeholder name pair, one
# gzip pool per object (#198)
RECORD_CONTEXT_PER_FIELD = 6

_SHORT = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}


@dataclasses.dataclass(frozen=True)
class Leaf:
    """A string of the object: its path (dict keys and list indices, outermost first), the string, and where it sits
    in the JSON text."""
    path: tuple
    value: str
    start: int
    end: int
    places: tuple   # the JSON offset of each character of value, and of its end, relative to start


# a character json.dumps writes as an escape; a string without one is written as it is (most strings of a response)
_NEEDS_ESCAPE = LazyRx(r'["\\\x00-\x1f]')


def _escape(s: str) -> tuple:
    if not _NEEDS_ESCAPE.search(s):
        return s, tuple(range(len(s) + 1))
    out, places, n = [], [], 0
    for ch in s:
        places.append(n)
        e = _SHORT.get(ch) or (f"\\u{ord(ch):04x}" if ord(ch) < 0x20 else ch)
        out.append(e)
        n += len(e)
    places.append(n)
    return "".join(out), tuple(places)


def json_text(obj) -> tuple:
    """`(text, leaves)`: the object as JSON text, as json.dumps(obj, ensure_ascii=False) writes it, and its strings.
    Raises TypeError for a value JSON cannot hold and ValueError for a cycle, as json.dumps does. The walk keeps its
    own stack, so a depth json.dumps writes does not end in a RecursionError here."""
    parts, leaves, n, seen = [], [], 0, set()
    # a stack of work: ("v", value, path) writes a value, ("s", text) writes text, ("x", id) leaves a container
    todo = [("v", obj, ())]
    while todo:
        job = todo.pop()
        if job[0] == "s":
            parts.append(job[1])
            n += len(job[1])
            continue
        if job[0] == "x":
            seen.discard(job[1])
            continue
        _, x, path = job
        if isinstance(x, str):
            value = str.__str__(x)   # the characters json.dumps writes, whatever a subclass does in __iter__
            written, places = _escape(value)
            leaves.append(Leaf(path, value, n + 1, n + 1 + len(written), places))
            parts.append('"' + written + '"')
            n += len(written) + 2
        elif x is None or isinstance(x, (bool, int, float)):
            w = json.dumps(x)
            parts.append(w)
            n += len(w)
        elif isinstance(x, (dict, list, tuple)):
            if id(x) in seen:
                raise ValueError("Circular reference detected")
            seen.add(id(x))
            items = []
            if isinstance(x, dict):
                for i, (k, v) in enumerate(x.items()):
                    if not isinstance(k, (str, int, float, bool)) and k is not None:
                        raise TypeError(f"keys must be str, int, float, bool or None, not {type(k).__name__}")
                    key = str.__str__(k) if isinstance(k, str) else json.dumps(k)
                    items.append(("s", (", " if i else "") + '"' + _escape(key)[0] + '": '))
                    items.append(("v", v, path + (key,)))
                opening, closing = "{", "}"
            else:
                for i, v in enumerate(x):
                    if i:
                        items.append(("s", ", "))
                    items.append(("v", v, path + (i,)))
                opening, closing = "[", "]"
            parts.append(opening)
            n += 1
            todo.append(("x", id(x)))
            todo.append(("s", closing))
            todo.extend(reversed(items))
        else:
            raise TypeError(f"Object of type {type(x).__name__} is not JSON serializable")
    return "".join(parts), leaves


def _back(places: tuple, offset: int, end: bool) -> int:
    """The character of the string at a JSON offset inside it: the last one that starts at or before it, or for an
    end the first one that starts at or after it."""
    lo, hi = 0, len(places) - 1
    while lo < hi:
        mid = (lo + hi + (0 if end else 1)) // 2
        if (places[mid] < offset) if end else (places[mid] <= offset):
            lo = mid + (1 if end else 0)
        else:
            hi = mid - (0 if end else 1)
    return lo


def records(leaves: list) -> list:
    """The strings grouped by record: each item of the outermost list on a string's path is a record of its own, and
    the strings that sit in no list are the record of the object itself. The order of the strings is kept."""
    groups: dict = {}
    for leaf in leaves:
        cut = next((i for i, part in enumerate(leaf.path) if isinstance(part, int)), None)
        groups.setdefault(() if cut is None else leaf.path[:cut + 1], []).append(leaf)
    return list(groups.values())


# a key with one of these is no label: it would end the label line or read as an assignment, a quote or a table cell
_NOT_IN_LABEL = frozenset(':=|"\'')
_LABEL_MAX = 64


# a parent whose name field names a person: its string is read after `<parent>_name` (author_name), a person label of
# the core (personal._COMPOUND_PERSON_KEY_RE), not after the weak `name`
_PERSON_PARENTS = _words("tables/person-parents-of-a-name")
_NAME_KEYS = {"name": "name", "displayname": "display_name", "display_name": "display_name", "fullname": "full_name",
              "full_name": "full_name"}


def _role_label(path: tuple) -> str:
    keys = [part for part in path if isinstance(part, str)]
    if keys and _snake(keys[-1]) in _PERSON_PARENTS:
        # a role key with a string: an API wrapper flattened the person to the display name (assignee: <name>, Jira
        # in a gateway). It reads as <role>.displayName does (#40)
        return f"{_singular(_snake(keys[-1]))}_name"
    if len(keys) < 2 or keys[-1].lower() not in _NAME_KEYS:
        return ""
    parent = _snake(keys[-2])
    if parent not in _PERSON_PARENTS:
        return ""
    return f"{_singular(parent)}_{_NAME_KEYS[keys[-1].lower()]}"


def _snake(key: str) -> str:
    """mergedBy and merged-by as merged_by: the role keys of _PERSON_PARENTS are snake case."""
    return re.sub(r"[-\s]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)).lower()


def _singular(role: str) -> str:
    return role[:-1] if role.endswith(("ees", "ers", "ors")) else role


def _label(path: tuple) -> str:
    """The label of a string: `<role>_name` for the name of a person's role (author.name -> author_name, a person
    label of the core), else the last key of the path, or "" when it can be none: a key that is empty, longer than 64
    characters, holds a line boundary of str.splitlines() (\\r, U+2028 …) or a control character, holds one of
    `: = | " '`, or names the cursor of a paged list (nextPageToken: the gateway gives no label there either)."""
    role = _role_label(path)
    if role:
        return role
    from .fields import named_key
    # a list index the caller gave as a string (phones.0 split at the dots) is no key: the key above it names the value,
    # as for an int index (Opus review of #1795)
    return _key_label(named_key([part for part in path if isinstance(part, str) and not part.isdigit()]))


# a response repeats its keys in each record: the label of a key is worked out once per process. 65,536 keys: a cache
# that a response with more distinct keys overruns made the large response of the linear test 18 times the small one
@functools.lru_cache(maxsize=65536)
def _key_label(last: str) -> str:
    if not last or len(last) > _LABEL_MAX or any(c in _NOT_IN_LABEL for c in last):
        return ""
    if last.splitlines() != [last] or any(ord(c) < 0x20 or 0x7f <= ord(c) < 0xa0 for c in last):
        return ""
    from .fields import is_cursor, label_words
    return "" if is_cursor(label_words(last), field=True) else last


def label(path: tuple) -> str:
    """The label that findings_by_leaf (layout "lines") writes before the string at `path`, or "" for none. Public
    since 0.8.16 for a caller that reports by label; `_label` stays an alias."""
    return _label(path)


def _segments(group: list, lab=None) -> list:
    """A record cut before each string that has no label: on its own line after another string, the last line of that
    string (`password:`) would read as its label, which neither string gives alone (codex review, 2026-11-02). A string
    that is empty or white space only is left out: it holds nothing to find, and its label line (`address: `) would take
    the next line as its value (gateway review, 2026-11-03); cutting the record there cost a scan per empty field."""
    lab = lab or _label
    out = []
    solo = False
    for leaf in group:
        if not leaf.value.strip():
            continue
        label = lab(leaf.path)
        # a label of the caller that cannot stand on a line of a record (label=) is scanned alone, as written
        alone = bool(label) and not _safe_label(label)
        if not out or not label or alone or solo:
            out.append([])
        out[-1].append(leaf)
        solo = alone
    return out


_OWN_LABEL_RE = LazyRx(r"\s{0,20}[\"'*`]{0,3}([^\W\d_][\w .-]{0,40}?)[\"'*`]{0,3}[ \t]{0,3}[:=]")


def _own_label(label: str, value: str) -> bool:
    """Whether a string under a password label starts with a password label of its own (`password: password: ...`): the
    rules read the second label as the value of the first, so the string is scanned alone too (#221)."""
    from .personal import _md_column, _password_column
    if not label or not _password_column(_md_column(label)):
        return False
    m = _OWN_LABEL_RE.match(value)
    return bool(m) and _password_column(_md_column(m.group(1)))


def _safe_label(label: str) -> bool:
    return _key_label(label) == label


def _caller_label(label):
    """The label function of findings_by_leaf(label=...): a str for each path, checked, and asked once per path (the
    segments and the scan text read the same label, Gate A #198)."""
    seen: dict = {}

    def lab(path):
        if path not in seen:
            got = label(path)
            if not isinstance(got, str):
                raise TypeError("label must return a str for each path")
            seen[path] = got
        return seen[path]
    return lab


def _response_order(detector, texts: list, kwargs: dict):
    """The rules that can fire somewhere in the texts of this response, in scan order (prefilter.rules_for), or None:
    only for a Detector of this package, without further arguments, and for two texts or more."""
    from . import core
    if kwargs or len(texts) < 2 or not isinstance(detector, core.Detector):
        return None
    joined = "\n".join(texts)
    order = detector._run(lambda: core._in_scan_order(core.rules()))
    return rules_for(order, joined, core._lower(joined))


def _lines(detector, obj, channel: str, prep, lab=None, **kwargs) -> list:
    lab = lab or _label
    out = []
    segments = []
    # a string a record already holds after the same label (Slack writes each message twice, in text and in blocks)
    # is scanned once: the record's findings of the first hold all a scan of that field alone finds
    # (RECORD_CONTEXT_PER_FIELD), and the copy gets them
    copies: list = []
    sentences: list = []
    extra: list = []
    every = json_text(obj)[1]
    for rec in records(every):
        prep.check()   # a deadline that passes while the records are built stops before the rules of the response
        joined = _inline_sentences(rec)
        sentences += joined
        rec = rec + [leaf for leaf, _nodes in joined]
        first: dict = {}
        for group in _segments(rec, lab):
            parts, placed, starts, n = [], [], [], 0
            for leaf in group:
                label = lab(leaf.path)
                seen = first.setdefault((label, leaf.value), leaf)
                if seen is not leaf:
                    copies.append((leaf, seen))
                    continue
                lead = f"{label}: " if label else ""
                placed.append((leaf, n + len(lead)))
                starts.append(n)
                parts.append(lead + leaf.value)
                n += len(lead) + len(leaf.value) + 1
            if parts:
                segments.append(("\n".join(parts), placed, starts))
                if n - 1 > _norm.MAX_TEXT:
                    # over the limit the segment is not normalised: scan it also cut into parts under the limit, so a
                    # large field does not take the normalisation from its neighbours (#196). The whole segment stays:
                    # a cut would lose the context of a neighbour (a key id before its secret, a first name)
                    extra += _under_limit(parts, placed)
                extra += [(leaf.value, [(leaf, 0)], [0]) for leaf, _at in placed
                          if _own_label(lab(leaf.path), leaf.value)]
    prep.check()
    order = _response_order(detector, [t for t, _p, _s in segments], {k: v for k, v in kwargs.items()
                                                                       if k != "deadline"})
    prep.done()
    try:
        out += _scan_segments(detector, segments, order, channel, kwargs)
    except ScanIncomplete as e:
        # the steps below only add findings: run them on the part, so a read string keeps every mask they give it. A
        # copy and a joined sentence are not read: their findings come from those steps, which saw only a part. A
        # string of a record over the limit is not read before its cut part ran
        cut = _after_scan(e.findings, copies, sentences, every)
        read = _without(e.read or [], extra, ())
        raise _timing.attach(ScanIncomplete(cut, e.reason, _read_whole(read, copies, sentences))) from None
    if extra:
        try:
            out = _merge(out, _scan_segments(detector, extra, order, channel, kwargs))
        except ScanIncomplete as e:
            cut = _after_scan(_merge(out, e.findings), copies, sentences, every)
            read = _without([leaf for _t, placed, _s in segments for leaf, _at in placed], extra, e.read or ())
            raise _timing.attach(ScanIncomplete(cut, e.reason, _read_whole(read, copies, sentences))) from None
    return _after_scan(out, copies, sentences, every), every


def _merge(whole: list, cut: list) -> list:
    """The findings of the whole scan with those of the cut, normalised scan of a record over the limit (#196). An
    exact copy is kept once (also a point, start == end). A finding of the cut scan that overlaps findings of the same
    type in the same string takes their place with the span of all of them, so one value gets one mask; findings of
    another type stay as they are, so no type is lost. The cost grows with the findings, not with their square: a log
    field with thousands of addresses is the shape of #196 (Gate B). Known limit: one finding as long as a large part
    of the string lets each overlap search walk back over all findings of its type in the string."""
    seen = {(id(leaf), m.start, m.end, m.type) for leaf, m in whole}
    out = list(whole)
    groups: dict = {}     # (leaf, type) -> the starts in order, their indices into out, and the longest span
    for i, (leaf, m) in enumerate(out):
        if leaf is not None:
            groups.setdefault((id(leaf), m.type), []).append((m.start, i))
    index = {}
    for key, pairs in groups.items():
        pairs.sort()
        longest = max(out[i][1].end - out[i][1].start for _s, i in pairs)
        index[key] = ([s for s, _i in pairs], [i for _s, i in pairs], longest)
    moved: dict = {}      # a finding that a union replaced -> the union, so a later finding still finds it (Gate B)
    for leaf, m in cut:
        if (id(leaf), m.start, m.end, m.type) in seen:
            continue
        seen.add((id(leaf), m.start, m.end, m.type))
        group = index.get((id(leaf), m.type)) if leaf is not None else None
        over = []
        if group is not None and m.end > m.start:
            starts, idx, longest = group
            k = bisect.bisect_left(starts, m.end) - 1
            while k >= 0 and starts[k] >= m.start - longest:   # a finding that starts before m.start - longest ends
                i = idx[k]                                     # before m.start
                while i in moved:
                    i = moved[i]
                if i not in over and out[i][1].start < m.end and out[i][1].end > m.start:
                    over.append(i)
                k -= 1
        if over:
            s = min([m.start] + [out[i][1].start for i in over])
            e = max([m.end] + [out[i][1].end for i in over])
            m = dataclasses.replace(m, start=s, end=e, value=leaf.value[s:e])
            for i in over:
                out[i] = None
                moved[i] = len(out)
        out.append((leaf, m))
    return [f for f in out if f is not None]


def _without(read, extra: list, done) -> list:
    """The read strings, without a string of a cut segment (`extra`) whose scan is not in `done`."""
    if not extra:
        return list(read)
    # a string may stand in two of them, in its cut part and alone (#221): read only when each one ran
    ran, cut = collections.Counter(id(leaf) for leaf in done), collections.Counter(
        id(leaf) for _t, placed, _s in extra for leaf, _at in placed)
    return [leaf for leaf in read if ran[id(leaf)] >= cut[id(leaf)]]


def _under_limit(parts: list, placed: list) -> list:
    """The parts of a segment over normalise.MAX_TEXT, cut into segments under it. A part over the limit alone is left
    out: its scan would not be normalised either, and the whole segment already scanned it as it is."""
    out, cur, at, starts, n = [], [], [], [], 0
    for part, (leaf, _at) in zip(parts, placed):
        if len(part) > _norm.MAX_TEXT:
            continue
        if cur and n + len(part) > _norm.MAX_TEXT:
            out.append(("\n".join(cur), at, starts))
            cur, at, starts, n = [], [], [], 0
        at.append((leaf, n + len(part) - len(leaf.value)))
        starts.append(n)
        cur.append(part)
        n += len(part) + 1
    if cur:
        out.append(("\n".join(cur), at, starts))
    return out


def _read_whole(read: list, copies: list, sentences: list) -> list:
    """The leaves of a cut scan whose findings are complete: read in a segment that ran to its end (in a record over
    the limit also in its cut part), not a copy (its findings come from the leaf it copies, after the scan), and not a
    joined sentence or one of its nodes unless the sentence was read too (the nodes get the sentence's findings after
    the scan)."""
    done = {id(leaf) for leaf in read}
    out = {id(leaf): leaf for leaf in read}
    for leaf, _seen in copies:
        out.pop(id(leaf), None)
    for sentence, nodes in sentences:
        if id(sentence) not in done:
            for node in nodes:
                out.pop(id(getattr(node, "leaf", node)), None)
        out.pop(id(sentence), None)
    return list(out.values())


def _after_scan(out: list, copies: list, sentences: list, every: list) -> list:
    if copies:
        by_leaf: dict = {}
        for leaf, m in out:
            if leaf is not None:
                by_leaf.setdefault(id(leaf), []).append(m)
        out += [(leaf, m) for leaf, seen in copies for m in by_leaf.get(id(seen), ())]
    if sentences:
        out = _sentence_findings(out, sentences)
    return _spread(out, every)


# a value spreads when it names one thing, the rule of the ai-gateway's propagation: a name or a user name of two
# words or more (one word, Wolf or Sommer, is also a word of other strings); any other value of 8 to 256 characters
# with a letter and a digit and none of the common shapes (a label rule takes any word after `password:`, and the word
# is in the code around it)
_SPREAD_MIN, _SPREAD_MAX = 8, 256
_RUN = LazyRx(r"[^\W_]+")
_WORD_TYPES = frozenset({"NAME", "USERNAME"})


# shapes a label rule takes after `password:` that are no secret and stand in other strings too: a date or a time, a
# host or file with a port or line, a dunder name, a ticket key, a version, a word with a version (gateway, Gate B)
_COMMON_SHAPE = LazyRx(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
                       r"|[\w.-]+:\d+|__\w+__|[A-Z][A-Z0-9]*-\d+|v?\d+(?:\.\d+)+[\w.+-]*|[A-Za-z]+[-_.]v?\d+(?:\.\d+)*")


def _spreads(value: str, kind: str) -> bool:
    if kind in _WORD_TYPES:
        return len(value.split()) >= 2 and len(value) <= _SPREAD_MAX
    return (_SPREAD_MIN <= len(value) <= _SPREAD_MAX and any(c.isalpha() for c in value)
            and any(c.isdigit() for c in value) and not value.startswith("@")
            and not _COMMON_SHAPE.fullmatch(value))


def _keeps(leaf) -> bool:
    """The string's label names no secret, so a value under it is kept where a scan of the field finds it (a cursor, the
    key of a file or a component, an id, the time or state of a secret, a revision, a lone `key`): no spread overrides
    that (fields.py; the gateway's spread put a Figma component key into meta.components.key, 2026-11-04)."""
    from . import fields
    words = fields.label_words(next((part for part in reversed(leaf.path) if isinstance(part, str)), ""))
    return (words == ["key"] or fields.names_no_secret(words) or fields.is_a_revision(words, leaf.value))


def _spread(out: list, every: list) -> list:
    """A value found in one string of the response is masked in the other strings that hold it as a whole word: Slack
    writes a message's value once in text, after its cue, and once in a bold or code element of its blocks, where no
    cue stands before it (gateway review, 2026-11-04)."""
    values: dict = {}
    for leaf, m in out:
        # without the marks of Slack's mrkdwn around it (*bold*, `code`): the blocks hold the value without them
        value = leaf.value[m.start:m.end].strip("*_~`") if leaf is not None else ""
        if _spreads(value, m.type):
            values.setdefault(value, m)
    if not values:
        return out
    taken: dict = {}
    for leaf, m in out:
        if leaf is not None:
            taken.setdefault(id(leaf), []).append((m.start, m.end))
    # a value that stands as a whole word holds each of its runs of letters and digits as a whole run of the string
    # ([^\W_] is str.isalnum): each string is searched only for the values whose rarest run it holds, not for all of
    # them. The rarest, not the longest: values that share their longest run (Shared7Run#1, Shared7Run#2 …) would
    # each be searched in every string (#227)
    order = {value: i for i, value in enumerate(values)}
    runs_of = {value: _RUN.findall(value) for value in values}
    count: dict = {}
    for runs in runs_of.values():
        for run in set(runs):
            count[run] = count.get(run, 0) + 1
    by_run: dict = {}
    loose = []
    for value, runs in runs_of.items():
        if runs:
            by_run.setdefault(min(runs, key=lambda r: (count[r], -len(r))), []).append(value)   # a tie: cost only
        else:
            loose.append(value)
    added = []
    for leaf in every:
        if _keeps(leaf):
            continue
        text = leaf.value
        here = set(_RUN.findall(text))      # a value at a whole word: each of its runs is a run of the string
        hits = {v for run in here for v in by_run.get(run, ()) if here.issuperset(runs_of[v])}
        if not hits and not loose:
            continue
        for value in sorted(hits.union(loose), key=order.__getitem__):
            m = values[value]
            at = text.find(value)
            while at >= 0:
                end = at + len(value)
                if not (at and text[at - 1].isalnum()) and not (end < len(text) and text[end].isalnum()) \
                        and not any(a < end and at < b for a, b in taken.get(id(leaf), ())):
                    taken.setdefault(id(leaf), []).append((at, end))
                    added.append((leaf, dataclasses.replace(m, start=at, end=end, value=value)))
                at = text.find(value, at + 1)
    return out + added


# the containers whose text nodes form one sentence: the paragraphs of Atlassian's document format
# (`"Das Passwort ist "` | a code node). Slack's rich text needs none: its message's text field holds the whole
# sentence, and a value found there is found in the blocks too (_spread)
_INLINE_LISTS = frozenset({"content"})


def _inline_sentences(rec: list) -> list:
    """(sentence, nodes) for each container of the record with two text nodes or more: the sentence is a Leaf of their
    joined text after the label of the first node, scanned beside the nodes, so a value in a node of its own gets the
    cue of the node before it. Each node is still scanned alone."""
    groups: dict = {}
    for leaf in rec:
        p = leaf.path
        if len(p) >= 3 and p[-1] == "text" and isinstance(p[-2], int) and p[-3] in _INLINE_LISTS:
            groups.setdefault(p[:-2], []).append(leaf)
    out = []
    for nodes in groups.values():
        if len(nodes) >= 2 and sum(1 for n in nodes if n.value.strip()) >= 2:
            out.append((Leaf(nodes[0].path, "".join(n.value for n in nodes), -1, -1, ()), nodes))
    return out


def _sentence_findings(out: list, sentences: list) -> list:
    """The findings of each sentence, cut into the nodes they cover; a node's own finding is not repeated."""
    ids = {id(leaf) for leaf, _nodes in sentences}
    kept = [(leaf, m) for leaf, m in out if leaf is None or id(leaf) not in ids]
    have = {(id(leaf), m.start, m.end, m.type) for leaf, m in kept if leaf is not None}
    by_leaf: dict = {}
    for leaf, m in out:
        if leaf is not None and id(leaf) in ids:
            by_leaf.setdefault(id(leaf), []).append(m)
    for sentence, nodes in sentences:
        for m in by_leaf.get(id(sentence), ()):
            at = 0
            for node in nodes:
                a, b = max(m.start, at), min(m.end, at + len(node.value))
                s, e = a - at, b - at
                if s < e and (id(node), s, e, m.type) not in have:
                    have.add((id(node), s, e, m.type))
                    kept.append((node, dataclasses.replace(m, start=s, end=e, value=node.value[s:e])))
                at += len(node.value)
    return kept


def _scan_segments(detector, segments: list, order, channel: str, kwargs: dict) -> list:
    out = []
    read: list = []
    rec = _timing.current()
    counts = _timing.outer(rec)     # findings_by_leaf is the outer entry: it counts the characters
    if counts:
        rec.add(chars_total=sum(len(t) for t, _p, _s in segments))
    for text, placed, starts in segments:
        # a negative context counts only inside its field (text_index.py), a string's start counts as a line start
        # (#94); the rules of the response (prefilter.py)
        values = [at for _leaf, at in placed]
        rules_cm = with_response_rules(text, order) if order else contextlib.nullcontext()
        try:
            with record_fields(text, starts, values), rules_cm:
                found = detector.findings(text, channel=channel, **kwargs)
        except ScanIncomplete as e:
            # past the deadline: the segments before, and this one's findings so far, placed in their strings; the
            # strings of the segments before are read whole
            raise ScanIncomplete(out + _placed(e.findings, placed), e.reason, read) from None
        out += _placed(found, placed)
        read += [leaf for leaf, _at in placed]
        if counts:
            rec.add(chars_scanned=len(text))
    return out


def _placed(found: list, placed: list) -> list:
    """(leaf, match) for the findings of one segment, the match in the offsets of its string."""
    out = []
    k = 0   # the findings come sorted by start and the strings in text order: one pass over both
    for m in sorted(found, key=lambda m: m.start):
        while k < len(placed) and placed[k][1] + len(placed[k][0].value) < m.start:
            k += 1
        hit = None
        for leaf, at in placed[k:k + 2]:
            end = at + len(leaf.value)
            # a span starts in a string; a point may also sit at its end, and an empty string owns its one point
            if at <= m.start < end or (m.end <= m.start and m.start == end):
                hit = (leaf, at)
                break
        if hit is None:
            out.append((None, m))
            continue
        leaf, at = hit
        s, e = m.start - at, min(m.end, at + len(leaf.value)) - at
        out.append((leaf, dataclasses.replace(m, start=s, end=max(s, e), value=leaf.value[s:max(s, e)])))
    return out


def findings_by_leaf(detector, obj, channel: str = "tool", layout: str = "lines", *, numbers: bool = False,
                     label=None, **kwargs) -> list:
    """The findings of the object's strings, as `(leaf, match)`: `match.start`, `match.end` and `match.value` are
    those of the string `leaf.value`. Further keyword arguments go to `detector.findings`.

    `numbers=True` also reads each integer of 13 to 19 digits as a string of its digits (the length of a card
    number): a card stored as a number is found in the same scans, and its leaf holds the digits. Without it a
    number is never a leaf, and a caller that scanned each long number apart paid one scan per number (a metric
    series of 2,680 epoch-ms timestamps passed a gateway's 10 s budget, 2026-11-11).

    layout "lines" (the default since 0.8.11): one scan per record (`records`), each string on a line of its own after
    its last key, as written (no JSON escape). layout "json": one scan of the JSON text; a string with a line break or
    a quote is read with its escapes there, so a value can run over a line end or lose its label (gateway check of
    0.8.10, 2026-11-02).

    `label` (since 0.9.61, layout "lines" only): a function of a string's path that gives the label to write before
    the string, "" for none, in place of `label(path)`. A caller that scans each string alone after a label of its
    own gets the same guarantee in one scan per record: each string's findings hold those of that string alone after
    the label (RECORD_CONTEXT_PER_FIELD). A label that cannot stand on a line of a record (more than 64 characters,
    a line break or a control character, one of `: = | " '`, a page cursor) is scanned alone, as written (ai-gateway
    #2596)."""
    if layout not in ("lines", "json"):
        raise ValueError("layout must be lines or json")
    if label is not None and layout != "lines":
        raise ValueError("label works with layout lines only")
    if label is not None and not callable(label):
        raise TypeError("label must be a function of the path")
    # one record of where the time went for all segments (#114); a ScanIncomplete raised in it carries it
    with _timing.entry(kwargs.get("deadline") is not None) as (rec, outer):
        # the work before the first scan checks the deadline too (#152), and its time is prepare_ms
        prep = _timing.Preparation(rec, kwargs.get("deadline"))
        prep.check()
        if numbers:
            obj = _numbers_as_text(obj)
        try:
            with _late.held():   # the late rules run last, per string (_late_last), also for a detector that wraps one
                found, every = _scan_layout(detector, obj, channel, layout, label, prep, rec, outer, kwargs)
        except ScanIncomplete as e:
            if e.read:   # a string is read whole only after its late step: none ran (#236)
                e.read = [x for x in e.read if not _late.hinted(x.value)]
            raise
        return _late_last(detector, found, every, channel, kwargs)


def _scan_layout(detector, obj, channel: str, layout: str, label, prep, rec, outer: bool, kwargs: dict) -> tuple:
    """(findings, the strings of the object) of findings_by_leaf, without the late rules."""
    if layout == "lines":
        # each record decodes on its own Budget; the gzip output of the object shares one (#116)
        with one_gzip_pool():
            return _lines(detector, obj, channel, prep, None if label is None else _caller_label(label), **kwargs)
    text, leaves = json_text(obj)
    prep.check()
    prep.done()
    if outer:
        rec.add(chars_total=len(text))
    try:
        found = detector.findings(text, channel=channel, **kwargs)
    except ScanIncomplete as e:
        # one scan: none read whole
        raise _timing.attach(ScanIncomplete(_json_placed(e.findings, leaves), e.reason, [])) from None
    if outer:
        rec.add(chars_scanned=len(text))
    return _json_placed(found, leaves), leaves


def _late_last(detector, found: list, every: list, channel: str, kwargs: dict) -> list:
    """The findings with the parts of the late rules' hits (late_rules.py) in each string that no finding of the
    string covers: the last step, after the copies, the sentences and the spread, so none of them meets a late hit
    (#236). A string the late scan did not reach by the deadline is not read (ScanIncomplete.read)."""
    mine: dict = {}
    for leaf, m in found:
        if leaf is not None:
            mine.setdefault(id(leaf), []).append(m)
    out = list(found)
    # under the detector's rules; a detector of the caller that wraps one has no _run: the active detector's rules
    run = getattr(detector, "_run", None) or (lambda fn, *a: fn(*a))
    for i, leaf in enumerate(every):
        if not _late.hinted(leaf.value):
            continue
        hits = mine.get(id(leaf), [])
        try:
            got = run(_late.final, leaf.value, hits, channel, kwargs.get("path", ""), kwargs.get("deadline"))
        except ScanIncomplete as e:
            read = every[:i] + [x for x in every[i + 1:] if not _late.hinted(x.value)]
            raise _timing.attach(ScanIncomplete(out, e.reason, read)) from None
        old = {id(m) for m in hits}
        out += [(leaf, m) for m in got if id(m) not in old]
    return out


def _long_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 10 ** 12 <= x < 10 ** 19


def _numbers_as_text(obj):
    """A copy of the object with each integer of 13 to 19 digits as the string of its digits; its dicts and lists are
    new (a tuple becomes a list), the rest is the same object. A container that comes twice is copied once (a cycle
    stays a cycle, and json_text refuses it as before). Its own stack, as json_text: no RecursionError."""
    copies: dict = {}
    todo: list = []

    def conv(x):
        if _long_int(x):
            return str(int(x))
        if not isinstance(x, (dict, list, tuple)):
            return x
        got = copies.get(id(x))
        if got is None:
            got = copies[id(x)] = {} if isinstance(x, dict) else []
            todo.append((x, got))
        return got

    root = conv(obj)
    while todo:
        src, dst = todo.pop()
        if isinstance(src, dict):
            for k, v in src.items():
                dst[k] = conv(v)
        else:
            dst.extend(conv(v) for v in src)
    return root         # a tuple becomes a list: json_text and the records read both alike


def _json_placed(found: list, leaves: list) -> list:
    """(leaf, match) for the findings of the JSON text, the match in the offsets of its string."""
    out, k = [], 0
    for m in sorted(found, key=lambda m: m.start):
        while k < len(leaves) and leaves[k].end < m.start:
            k += 1
        leaf = leaves[k] if k < len(leaves) and leaves[k].start <= m.start < max(leaves[k].end, leaves[k].start + 1) \
            else None
        if leaf is None or leaf.start == leaf.end:
            out.append((None, m))
            continue
        s = _back(leaf.places, m.start - leaf.start, end=False)
        e = s if m.end <= m.start else _back(leaf.places, min(m.end, leaf.end) - leaf.start, end=True)
        out.append((leaf, dataclasses.replace(m, start=s, end=e, value=leaf.value[s:e])))
    return out
