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
import time

from . import aside as _aside
from . import deadline as _deadline
from . import enclosing as _enclosing
from . import normalise as _norm
from . import timing as _timing
from . import late_rules as _late
from .deadline import ScanIncomplete
from .prefilter import rules_for, with_response_rules
from .lazy_regex import LazyRx
from .line_ends import _BOTH, Both, converted, lf_object, recovery
from .normalise import one_gzip_pool, read_again
from . import pem_matches as _pem
from .pem_matches import json_leaves
from .text_index import record_fields
from .wordlists import words as _words

# The level of the record guarantee: in layout "lines" a record finds every span that a scan of each field alone after
# its label finds. A caller can gate on it; it moves up each time a context window that crossed a field is closed.
# 1: negative contexts, the decode budget and the US address windows (0.8.17). 2: the street after its label (0.8.18).
# 3: a field over normalise.MAX_TEXT no longer stops the normalisation of its neighbours: the record is scanned whole
# and again in normalised parts under the limit (0.9.60, #196). 4: the scan of the cleaned copy (entities, zero-width)
# and the parent of an XML element keep the fields too (0.9.61, #198). 5: a terminal OSC escape that opens in one field
# and closes in a later one no longer takes the fields between them out of the cleaned copy (#199). 6: an unclosed vCard
# in one field ends with that field and folds no later field into it (#204). 7: a private key's match ends with the
# field it starts in and hides no finding of a later field (#252).
# Not covered, by design: record context that marks a value as no person's or no secret (docs/DETECTION.md, the
# record guarantee): a Figma key in a Figma answer (#195), a street with a company, a placeholder or a public place
# around it, the VAT id after its company's address, single names in a form schema, a placeholder name pair, one
# gzip pool per object (#198)
RECORD_CONTEXT_PER_FIELD = 7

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
    from .field_lines import label_path
    from .fields import named_key
    # a list index the caller gave as a string (phones.0 split at the dots) is no key: the key above it names the value,
    # as for an int index (Opus review of #1795)
    return _key_label(named_key(label_path(path)))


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


def _spread(out: list, every: list, source=None, deadline=None, exact: bool = False, keeps=None) -> list:
    """A value found in one string of the response is masked in the other strings that hold it as a whole word: Slack
    writes a message's value once in text, after its cue, and once in a bold or code element of its blocks, where no
    cue stands before it (gateway review, 2026-11-04). `source`: the findings whose values spread (default: all).
    `exact`: each value spreads as it was found, with its marks (#240: a sign is part of a password). `keeps`: the
    strings it masks nothing in (default _keeps)."""
    keeps = keeps or _keeps
    values: dict = {}
    for leaf, m in (out if source is None else source):
        # without the marks of Slack's mrkdwn around it (*bold*, `code`): the blocks hold the value without them
        value = (leaf.value[m.start:m.end] if exact else leaf.value[m.start:m.end].strip("*_~`")) \
            if leaf is not None else ""
        if _spreads(value, m.type):
            values.setdefault(value, m)
    if not values:
        return out
    taken: dict = {}
    for leaf, m in out:
        if leaf is not None:
            taken.setdefault(id(leaf), []).append((m.start, m.end))
    from .field_lines import _Taken   # one bisect per overlap test: a value 4,000 times in a string is linear (#245)
    if exact:
        return _spread_exact(out, every, values, taken, keeps, deadline)
    # a value that stands as a whole word holds each of its runs of letters and digits as a whole run of the string
    # ([^\W_] is str.isalnum): each string is searched only for the values whose rarest run it holds, not for all of
    # them. The rarest, not the longest: values that share their longest run (Shared7Run#1, Shared7Run#2 …) would
    # each be searched in every string (#227)
    order = {value: i for i, value in enumerate(values)}
    runs_of = {value: _RUN.findall(value) for value in values}
    set_of = {value: set(runs) for value, runs in runs_of.items()}
    count: dict = {}
    for runs in runs_of.values():
        for run in set(runs):
            count[run] = count.get(run, 0) + 1
    by_run: dict = {}
    loose = []
    key_of: dict = {}   # value -> (its finding, its rarest run, where that run first stands in it as a whole run)
    for value, runs in runs_of.items():
        if runs:
            key = min(runs, key=lambda r: (count[r], -len(r)))   # a tie: cost only
            by_run.setdefault(key, []).append(value)
            key_of[value] = values[value], key, next(r.start() for r in _RUN.finditer(value) if r.group() == key)
        else:
            key_of[value] = values[value], "", 0
            loose.append(value)
    added, done, steps, due = [], set(), 0, 512

    def late() -> bool:   # past the deadline: read holds the strings searched to their end (#245)
        if deadline is not None and time.monotonic() >= deadline:
            raise ScanIncomplete(out + added, "deadline", [x for x in every if id(x) in done or keeps(x)])
        return False

    def tick(weight: int = 1) -> None:   # each place tried, the failed ones too: no crowded run outruns the deadline
        nonlocal steps, due
        steps += weight
        if steps >= due:
            due = steps + 512
            late()
    for leaf in every:
        if keeps(leaf) or late():
            continue
        text = leaf.value
        count = collections.Counter(_RUN.findall(text))   # a value at a whole word: each of its runs is a run here
        weight = 1 + len(text) // 4096
        tick(weight)
        names = count.keys()
        hits = {v for run in names for v in by_run.get(run, ()) if names >= set_of[v]}
        if not hits and not loose:
            done.add(id(leaf))
            continue
        size, at_run, index = len(text), None, None
        # the places of its key run, not a search of the whole string per value; a run that stands in many places
        # (values that share it: Shared7Run#1 …) is searched as before, so no value costs more than one search.
        # Decided once per run and string (#245)
        slow = {run for run in names if run in by_run and (count[run] <= _FEW or count[run] * _SPARSE <= size)}
        ordered = sorted(hits.union(loose), key=order.__getitem__)
        if not slow and weight == 1:
            # a short string with no value at its key run: the loop of before, one search per value; the steps are
            # counted per 512 values, not per value (a Linux CI host paid 2.1 times that loop, MR !969)
            for i in range(0, len(ordered), 512):
                tick(len(ordered[i:i + 512]))
                for value in ordered[i:i + 512]:
                    at = text.find(value)
                    if at >= 0:
                        index = index or _Taken(taken.get(id(leaf), ()), size)
                        _place(added, leaf, key_of[value][0], value, text, index, _places(text, value, tick, at))
            done.add(id(leaf))
            continue
        index = _Taken(taken.get(id(leaf), ()), size)
        for value in ordered:
            m, key, k = key_of[value]
            by_key = key in slow
            steps += 1 if by_key else weight   # a search that finds nothing counts too, by the length it reads
            if steps >= due:
                due = steps + 512
                late()
            if by_key:
                if at_run is None:   # where each run stands: once per string, only where a value needs it
                    at_run = {}
                    for i, r in enumerate(_RUN.finditer(text)):
                        if not i & 4095:
                            tick(4096)
                        at_run.setdefault(r.group(), []).append(r.start())
                places = _at_key(text, value, at_run[key], k, tick)
            else:
                at = text.find(value)
                if at < 0:
                    continue
                places = _places(text, value, tick, at)
            _place(added, leaf, m, value, text, index, places)
        done.add(id(leaf))
    return out + added


# the key run's places are tried one by one in Python; str.find reads a string of 400,000 characters with no match in
# 12 µs: so only a key run with at most _FEW places, or one place in _SPARSE characters, is tried at its places (2,000
# strings of 448 characters with 64 places each: 4.2 s with 64, 0.40 s with 8, 0.35 s with one search per value)
_FEW, _SPARSE = 8, 2048


def _spread_exact(out: list, every: list, values: dict, taken: dict, keeps, deadline) -> list:
    """_spread(exact=True), #240: a value stands at a whole word, so its first run of letters and digits stands there as
    a whole run, at its offset in the value. One pass over the runs of a string finds the places of the first runs,
    and each value of that run and shape is looked up there: values that share their runs and differ only in their
    signs, or that each have their own first run, cost one lookup per place, not one search of the string each
    (codex, 2026-12-24: 2,000 strings took 1.79 s). A value has 8 to 32 characters (lone_added), so a run has a few
    shapes. The hits are placed in the order of _spread: value by value, each at its places from the left."""
    from .field_lines import _Taken
    by_order = list(values)
    order = {value: i for i, value in enumerate(by_order)}
    shapes: dict = {}   # first run -> {(its offset in the value, the value's length): {value}}
    for value in values:   # each value has a letter and a digit (field_lines._lone_token), so a first run
        r = _RUN.search(value)
        shapes.setdefault(r.group(), {}).setdefault((r.start(), len(value)), set()).add(value)
    added, done, steps, due = [], set(), 0, 512

    def late() -> None:   # read: the strings searched to their end, as in _spread (#245)
        if deadline is not None and deadline <= time.monotonic():
            raise ScanIncomplete(out + added, "deadline", [x for x in every if id(x) in done or keeps(x)])

    def tick(weight: int = 1) -> None:   # the clock once per 512 steps: the runs, the lookups and the places
        nonlocal steps, due
        steps += weight
        if steps >= due:
            due, _ = steps + 512, late()
    for leaf in every:
        if keeps(leaf):
            continue
        late()
        text, found = leaf.value, {}
        for m in _RUN.finditer(text):   # each run as a whole run
            tick()
            group = shapes.get(m.group())
            if group is None:
                continue
            p = m.start()
            for (k, n), vs in group.items():
                tick()
                v = text[p - k:p - k + n] if p >= k else ""
                if v in vs:
                    found.setdefault(order[v], []).append(p - k)
        if found:
            index = _Taken(taken.get(id(leaf), ()), len(text))
            for i in sorted(found):
                for at in found[i]:
                    tick()
                    _place(added, leaf, values[by_order[i]], by_order[i], text, index, (at,))
        done.add(id(leaf))
    return out + added


def _at_key(text: str, value: str, places: list, k: int, tick):
    for p in places:
        tick()
        if p >= k and text.startswith(value, p - k):
            yield p - k


def _place(added: list, leaf, m, value: str, text: str, index, places) -> None:
    """Adds the finding of `value` at each of `places` where it stands as a whole word and overlaps nothing taken."""
    for at in places:
        end = at + len(value)
        if not (at and text[at - 1].isalnum()) and not (end < len(text) and text[end].isalnum()) \
                and index.take(at, end):
            added.append((leaf, dataclasses.replace(m, start=at, end=end, value=value)))


def _places(text: str, value: str, tick, at: int):
    while at >= 0:
        tick()
        yield at
        at = text.find(value, at + 1)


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
                found = _next_kept(text, detector.findings(text, channel=channel, **kwargs), channel, kwargs)
        except ScanIncomplete as e:
            # past the deadline: the segments before, and this one's findings so far, placed in their strings; the
            # strings of the segments before are read whole
            raise ScanIncomplete(out + _placed(e.findings, placed), e.reason, read) from None
        out += _placed(found, placed)
        read += [leaf for leaf, _at in placed]
        if counts:
            rec.add(chars_scanned=len(text))
    return out


def _next_kept(text: str, found: list, channel: str, kwargs: dict) -> list:
    """The findings of a record text without a header alone in a field that next did not find (#252)."""
    from . import core
    ch = "tool" if channel == "tool" else "prompt"
    return _pem.next_kept(text, found, lambda: core._scan(text, channel=ch, path=kwargs.get("path") or ""))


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


@_aside.for_leaves   # after every step: the hits of #284
@_enclosing.for_leaves   # last: the rest of a password around a token (#262)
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
    # a string with a CR line end: the object as given, then its LF copy, whose hits only add (line_ends.py, #253)
    try:
        lf, changed = (obj, False) if _BOTH.get() else lf_object(obj, kwargs.get("deadline"))
    except ScanIncomplete:   # past the deadline before the first read: the path of the release before
        lf, changed = obj, False
    if not changed:
        return _by_leaf(detector, obj, channel, layout, numbers, label, kwargs)
    # one call of a caller's label per path for both reads: enclosing.for_leaves wraps it (#262)
    token = _BOTH.set(True)
    try:
        found = _by_leaf(detector, obj, channel, layout, numbers, label, kwargs)
        more = dict(kwargs)
        deadline = kwargs.get("deadline")
        try:   # the second read's preparation; cut, the first read stays as the release before returned it
            both = Both(obj, lf, lambda o: json_text(_numbers_as_text(o) if numbers else o)[1], deadline)
            both.keep(found)
            if layout == "json" and more.get("fields") is not None:   # the spans of the shorter JSON text of the copy
                more["fields"] = both.fields(more["fields"], deadline)
        except ScanIncomplete:
            return found
        try:
            lf_pairs = _by_leaf(detector, lf, channel, layout, numbers, label, more)
        except ScanIncomplete as e:   # the second read stopped: its pairs so far, put back and merged
            rec = recovery(deadline)
            e.findings = both.cut(found, converted(both.pairs, e.findings or [], rec), rec)
            e.read = both.read(e.read)
            raise
        except Exception:   # the second read only adds: its failure never takes the first read's hits away
            return found
        try:
            added = both.pairs(lf_pairs, deadline)
        except ScanIncomplete as e:   # the conversion stopped: its part holds the caller's leaves already
            rec = recovery(deadline)
            raise ScanIncomplete(both.cut(found, e.findings, rec), "deadline", []) from None
        return both.union(found, added, deadline)
    finally:
        _BOTH.reset(token)


def _by_leaf(detector, obj, channel: str, layout: str, numbers: bool, label, kwargs: dict) -> list:
    # one record of where the time went for all segments (#114); a ScanIncomplete raised in it carries it
    with _timing.entry(kwargs.get("deadline") is not None) as (rec, outer), contextlib.ExitStack() as pool:
        if layout == "lines":   # each record decodes on its own Budget; the gzip output of the object shares one (#116)
            pool.enter_context(one_gzip_pool())   # the last step reads it again from there (#245)
        # the work before the first scan checks the deadline too (#152), and its time is prepare_ms
        prep = _timing.Preparation(rec, kwargs.get("deadline"))
        counted_from = rec.chars_scanned if rec is not None else 0
        prep.check()
        given = obj   # the object of the caller: its hits of #284 wait under it (put_later)
        if numbers:
            obj = _numbers_as_text(obj)
        lab = _label if label is None else _caller_label(label)
        from .field_lines import waits
        run = getattr(detector, "_run", None)
        wait = waits(lab) if layout == "lines" and run else None   # a string the last step reads is not read whole yet
        try:
            with _late.held():   # the late rules run last, per string (_late_last), also for a detector that wraps one
                found, every, jtext = _scan_layout(detector, obj, channel, layout, lab, prep, rec, outer, kwargs)
        except ScanIncomplete as e:
            if e.read:   # a string is read whole only after its late step: none ran (#236)
                with _late.deadline(kwargs.get("deadline")):   # the hints make no copy past it (#258)
                    e.read = [x for x in e.read if not _late.leaf_hinted(x, channel)
                              and not (wait and wait(x))]
            raise
        try:
            try:
                found = _late_last(detector, found, every, channel, kwargs, _layout_place(jtext, lab))
            except ScanIncomplete as e:
                if e.read:   # a string of a key list waits for _key_lists (#256)
                    held = {id(x) for run in _key_runs(every) for x in run}
                    e.read = [x for x in e.read if id(x) not in held]
                raise
            found = _key_lists(detector, found, every, channel, kwargs)   # a key as a list of its lines (#256)
        except ScanIncomplete as e:
            if wait and e.read:
                e.read = [x for x in e.read if not wait(x)]
            raise
        if jtext is not None or run is None:   # a detector of your own that wraps one: no last step (#245)
            return found
        held = _hold_count(rec, outer, counted_from)   # a string is scanned to its end after the last step only
        later: list = []   # the hits of #284: findings_by_leaf admits them after its last step (aside.for_leaves)
        try:
            out = _added_last(run, found, every, lab, channel, kwargs, later)
        except ScanIncomplete as e:   # the step of #240 did not run: no string that it reads is read to its end
            from .field_lines import lone_waits
            waiting = lone_waits(lab)
            e.read = [x for x in e.read or () if not waiting(x)]
            raise
        res = _lone_last(run, out, every, lab, channel, kwargs.get("deadline"), kwargs.get("path", ""))
        _aside.put_later(given, later)
        if held:
            rec.add(chars_scanned=held)
        return res


def _hold_count(rec, outer: bool, counted_from: int) -> int:
    """The characters that the scan of the records counted as scanned, taken back until the last step ran."""
    if rec is None or not outer:
        return 0
    held, rec.chars_scanned = rec.chars_scanned - counted_from, counted_from
    return held


def _added_last(run, found: list, every: list, lab, channel: str, kwargs: dict, later=None) -> list:
    """A string with a line break after its label read alone, as at a line start; its new values spread (#245).
    `later` gets the hits of #284 for the admission of findings_by_leaf (admitted)."""
    from .field_lines import record_added
    read = None
    try:
        with read_again():
            new = run(record_added, found, every, lab, channel, kwargs, later)
    except ScanIncomplete as e:
        if len(e.findings) == len(found):
            raise _timing.attach(e) from None
        new, read = e.findings[len(found):], {id(x) for x in e.read}   # the new values spread before it raises
    out = found
    if new:
        try:
            out = _spread(found + new, every, new, kwargs.get("deadline"))
        except ScanIncomplete as e:
            e.read = [x for x in e.read if read is None or id(x) in read]
            raise _timing.attach(e) from None
    if read is not None:
        raise _timing.attach(ScanIncomplete(out, "deadline", [x for x in every if id(x) in read]))
    return out


def admitted(detector, obj, channel: str, numbers: bool, found: list, later: list, kwargs: dict) -> list:
    """#284, on the finished result `found` of findings_by_leaf (every step ran: the LF copy of #253 and the rest of a
    password around a token of #262 too): the hits of `later` that add to it (record_union), without the findings a
    union replaced; the new values spread as found (exact), into free characters only (_spread_exact: one lookup per
    place of a first run and shape of a value). A string is known by leaf_key. Past the deadline it raises
    ScanIncomplete with `found`, the unions so far and their spread; its `read` leaves out each string that a hit
    waits for or a spread may reach: one whose runs meet those of a hit (codex round 5). The hits after a label line
    (#314, field_lines._LEAD) come last of all, after every union and spread, into their own string only (_lead_last).
    """
    from .field_lines import _LEAD
    lead = [(leaf, m) for leaf, m, lone in later if lone == _LEAD]
    rest = [x for x in later if x[2] != _LEAD]
    out = _admitted(detector, obj, channel, numbers, found, rest, kwargs) if rest else found
    return _lead_last(out, lead) if lead else out


def _lead_last(out: list, lead: list) -> list:
    """#314: each hit after a label line that falls on characters of its string that `out` leaves free; it does not
    spread (a spread of these values could take a place before a value of before, and cost one shape per value)."""
    from .field_lines import _Taken, leaf_key
    taken: dict = {}
    for leaf, m in out:
        if leaf is not None:
            taken.setdefault(leaf_key(leaf), []).append((m.start, m.end))
    marks, add, leaves_of = {}, [], {leaf_key(leaf): leaf for leaf, _m in out if leaf is not None}
    for leaf, m in lead:
        k = leaf_key(leaf)
        if k not in marks:
            marks[k] = _Taken(taken.get(k, ()), len(leaf.value) + 1)
        if marks[k].take(m.start, m.end):
            add.append((leaves_of.get(k, leaf), m))
    return out + add


def _admitted(detector, obj, channel: str, numbers: bool, found: list, later: list, kwargs: dict) -> list:
    from .field_lines import before_tag, leaf_key, record_union, replaced
    deadline = kwargs.get("deadline")
    ours = {leaf_key(leaf): leaf for leaf, _m, _lone in later}   # one leaf per string: the spread knows it by it
    ours.update((leaf_key(leaf), leaf) for leaf, _m in found if leaf is not None)
    every = [ours.get(leaf_key(x), x) for x in json_text(_numbers_as_text(obj) if numbers else obj)[1]]
    run = getattr(detector, "_run", None) or (lambda f, *a: f(*a))
    second: list = []   # #313: the pairs of the second pass, which come in after the spread of the first
    with _enclosing.recorded(deadline):
        try:
            new = run(record_union, found, later, ours, channel, kwargs, second)
        except ScanIncomplete as e:
            waits = {leaf_key(leaf) for leaf, _m, _lone in later}
            runs = {r.group() for leaf, m, _lone in later for r in _RUN.finditer(leaf.value, m.start, m.end)}
            read = [x for x in every if leaf_key(x) not in waits and runs.isdisjoint(_RUN.findall(x.value))]
            raise _timing.attach(ScanIncomplete(replaced(found, e.findings) + e.findings, "deadline", read)) \
                from None
        if not new:
            return found
        out = replaced(found, new) + new
        # _spread_exact needs a run; a union widened past a `</` spreads its part before it too, as 0.9.69 (#311)
        source = [(leaf, m) for leaf, m in new + before_tag(new) if _RUN.search(leaf.value, m.start, m.end)]
        if not source:
            return out
        token = _deadline.set_for(deadline)
        try:
            res = _spread(out, every, source, deadline, True)
            if not second:
                return res
            # #313: a pair of the second pass of _admit (a CRLF read as a blank, a lone CR, a union to a tag) took its
            # characters before the spread and refused a copy of a value of the first pass. The spread runs again
            # without them taken, with them added after it; both results merge, so no character of either is lost
            late = {id(m) for _leaf, m in second}
            first = [(leaf, m) for leaf, m in new if id(m) not in late]
            out = replaced(found, first) + first
            try:
                ours = _spread(out, every, source, deadline, True) + second
            except ScanIncomplete:   # the result before is whole
                return res
            return _both_orders(res, ours)
        except ScanIncomplete as e:
            raise _timing.attach(e) from None
        finally:
            _deadline.reset(token)


def _both_orders(a: list, b: list) -> list:
    """admitted() (#313): the pairs of `a` and of `b`, a pair of `b` that `a` holds (the same match or the same span of
    its string) once; the spans of one string that overlap become one finding, their union (field_lines._union). Each
    character of either stays masked. One sort per string with a pair of `b` of its own."""
    from .field_lines import _union, leaf_key
    have = {id(m) for _leaf, m in a} | {(leaf_key(leaf), m.start, m.end) for leaf, m in a if leaf is not None}
    extra = [(leaf, m) for leaf, m in b if id(m) not in have and (leaf is None or
                                                                  (leaf_key(leaf), m.start, m.end) not in have)]
    if not extra:
        return a
    every, keys = a + extra, {leaf_key(leaf) for leaf, _m in extra if leaf is not None}
    by: dict = {}
    for i, (leaf, m) in enumerate(every):
        if leaf is not None and leaf_key(leaf) in keys:
            by.setdefault(leaf_key(leaf), []).append((m.start, i, leaf, m))
    gone, unions = set(), []
    for spans in by.values():
        spans.sort(key=lambda s: (s[0], s[1]))
        chain, hi = [], -1
        for s in spans + [None]:
            if chain and (s is None or s[3].start >= hi):
                if len(chain) > 1:
                    gone.update(c[1] for c in chain)
                    leaf = chain[0][2]
                    unions.append((leaf, _union(chain[0][3], chain[0][3].start, hi, [c[3] for c in chain[1:]],
                                                leaf.value)))
                chain = []
            if s is not None:
                hi = max(hi, s[3].end) if chain else s[3].end
                chain.append(s)
    return [p for i, p in enumerate(every) if i not in gone] + unions


def _lone_last(run, out: list, every: list, lab, channel: str, deadline, path: str = "") -> list:
    """#240, after the step of #245 and its spread: a password alone on a string's first line, spread as found
    (exact) only into free characters. Past the deadline it raises ScanIncomplete with `out` and the new hits so far,
    spread before it raises; `read` holds the strings read to their end, as for the step of #245."""
    from .field_lines import record_lone, spread_keeps
    read = None
    try:
        lone = run(record_lone, out, every, lab, channel, deadline, path)
    except ScanIncomplete as e:
        if len(e.findings) == len(out):
            raise _timing.attach(e) from None
        lone, read = e.findings[len(out):], {id(x) for x in e.read}
    res = out
    if lone:
        try:
            res = _spread(out + lone, every, lone, deadline, True, spread_keeps(lab))
        except ScanIncomplete as e:
            e.read = [x for x in e.read if read is None or id(x) in read]
            raise _timing.attach(e) from None
    if read is not None:
        raise _timing.attach(ScanIncomplete(res, "deadline", [x for x in every if id(x) in read]))
    return res


def _key_runs(every: list, deadline=None) -> list:
    """The runs of strings that write one private key as a list, one string per line: a string that is a private
    BEGIN line alone, then the strings after it in the same list, up to and with the first that holds an END line.
    Each string is looked at once; the deadline is checked every 256 strings. A deadline that passes here raises
    ScanIncomplete with no new finding, and the strings looked at that are in no run as read whole."""
    runs, i, n = [], 0, 0
    while i < len(every):
        n += 1
        if not n % 256 and _deadline.passed(deadline):
            raise _key_runs_stop(every, runs, i)
        if not _pem.header_alone(every[i].value):
            i += 1
            continue
        j = i
        while j + 1 < len(every) and _next_in_list(every[j], every[j + 1]) \
                and not _pem.header_alone(every[j + 1].value):
            j += 1
            n += 1
            if not n % 256 and _deadline.passed(deadline):
                raise _key_runs_stop(every, runs, i)
            if "-----END" in every[j].value:
                break
        if j > i:
            runs.append(every[i:j + 1])
        i = j + 1
    return runs


def _key_runs_stop(every: list, runs: list, i: int) -> ScanIncomplete:
    """The ScanIncomplete of a deadline in _key_runs before string i: no new finding; read whole are the strings
    before i that are in no run found so far."""
    held = {id(x) for run in runs for x in run}
    return ScanIncomplete([], "deadline", [x for x in every[:i] if id(x) not in held])


def _next_in_list(a, b) -> bool:
    """Whether string b is the item after string a in the same list."""
    pa, pb = a.path, b.path
    return (len(pa) == len(pb) and pa[:-1] == pb[:-1] and isinstance(pa[-1], int) and isinstance(pb[-1], int)
            and pb[-1] == pa[-1] + 1)


# the findings of a key in the joined text of a run: a key with its END line, and the body of one with none (a list cut
# at its end, a BEGIN line with no END item) that the base64 key rules read (Gate B of #256)
_KEY_KINDS = frozenset({"private-key", "private-key-base64", "private-key-der-base64"})


def _key_lists(detector, found: list, every: list, channel: str, kwargs: dict) -> list:
    """The findings with the private key of each run of _key_runs: the run's strings joined with line breaks are
    scanned as one text, and each finding of a key there (_KEY_KINDS) gives its part in each string that no
    finding of that string covers. Each string alone is a line of the key, which no scan of a string or a record
    reads as a key: the records of layout lines put each item of a list apart, and layout json ends a key with its
    string (#256).
    The deadline is checked before each run is joined; a deadline raises ScanIncomplete with the findings of the
    runs before, and as read whole every string that is in no run left."""
    dl = kwargs.get("deadline")
    try:
        runs = _key_runs(every, dl)
    except ScanIncomplete as e:
        raise _timing.attach(ScanIncomplete(found, e.reason, e.read)) from None
    if not runs:
        return found
    have: dict = {}
    for leaf, m in found:
        if leaf is not None:
            have.setdefault(id(leaf), []).append((m.start, m.end))
    out = list(found)
    for r, run in enumerate(runs):
        try:
            if _deadline.passed(dl):
                raise ScanIncomplete([], "deadline")
            text = "\n".join(x.value for x in run)
            got = sorted((m for m in detector.findings(text, channel=channel, **kwargs) if m.kind in _KEY_KINDS),
                         key=lambda m: m.start)
        except ScanIncomplete as e:
            later = {id(x) for rest in runs[r:] for x in rest}
            raise _timing.attach(ScanIncomplete(out, e.reason, [x for x in every if id(x) not in later])) from None
        k, at = 0, 0   # got[k] is the first finding that ends after the string at `at`: each string reads only its own
        for x in run:
            end = at + len(x.value)
            while k < len(got) and got[k].end <= at:
                k += 1
            cover = None
            for q in range(k, len(got)):
                m = got[q]
                if m.start >= end:
                    break
                if m.end <= at:
                    continue
                if cover is None:
                    cover = _merged(have.get(id(x), []))
                for s, e in _uncovered(max(m.start, at) - at, min(m.end, end) - at, cover):
                    out.append((x, dataclasses.replace(m, start=s, end=e, value=x.value[s:e])))
            at = end + 1
    return out


def _merged(spans: list) -> tuple:
    """The spans sorted and merged: (starts, ends) of disjoint spans in order."""
    starts, ends = [], []
    for s, e in sorted(spans):
        if ends and s <= ends[-1]:
            ends[-1] = max(ends[-1], e)
        else:
            starts.append(s)
            ends.append(e)
    return starts, ends


def _uncovered(a: int, b: int, cover: tuple) -> list:
    """The parts of [a, b) outside the merged spans `cover` (_merged): a binary search for the first span that ends
    after a, then only the spans that start before b."""
    starts, ends = cover
    out = []
    i = bisect.bisect_right(ends, a)
    while a < b and i < len(starts) and starts[i] < b:
        if starts[i] > a:
            out.append((a, starts[i]))
        a = max(a, ends[i])
        i += 1
    if a < b:
        out.append((a, b))
    return out


def _layout_place(jtext, lab):
    """A function of a string that gives a function of a part of it: (text, start, end) where the scan of the layout
    read that part. In layout "json" the JSON text, in layout "lines" the string's field after its label (a record
    scan reads a hit's context only inside its field, text_index.field_start). The late step checks the fixtures
    there (#243). The field is built once per string, at its first part that the check reads."""
    def for_leaf(leaf):
        if jtext is not None:
            return lambda m: (jtext, leaf.start + leaf.places[m.start], leaf.start + leaf.places[m.end])
        label = lab(leaf.path)
        lead = f"{label}: " if label else ""
        field: list = []

        def place(m):
            if not field:
                field.append(lead + leaf.value)
            return field[0], len(lead) + m.start, len(lead) + m.end
        return place
    return for_leaf


def _scan_layout(detector, obj, channel: str, layout: str, lab, prep, rec, outer: bool, kwargs: dict) -> tuple:
    """(findings, the strings of the object, the JSON text or None) of findings_by_leaf, without the late rules."""
    if layout == "lines":   # inside the gzip pool of findings_by_leaf
        return (*_lines(detector, obj, channel, prep, lab, **kwargs), None)
    text, leaves = json_text(obj)
    prep.check()
    prep.done()
    if outer:
        rec.add(chars_total=len(text))
    try:
        with json_leaves(text, [(x.start, x.end) for x in leaves]):   # a private key ends with its string (#252)
            found = _next_kept(text, detector.findings(text, channel=channel, **kwargs), channel, kwargs)
    except ScanIncomplete as e:
        # one scan: none read whole
        raise _timing.attach(ScanIncomplete(_json_placed(e.findings, leaves), e.reason, [])) from None
    if outer:
        rec.add(chars_scanned=len(text))
    return _json_placed(found, leaves), leaves, text


def _late_last(detector, found: list, every: list, channel: str, kwargs: dict, place=None) -> list:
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
    with _late.deadline(kwargs.get("deadline")):   # the hints and the read of a cut make no copy past it (#258)
        return _late_each(run, every, mine, out, channel, kwargs, place)


def _late_each(run, every: list, mine: dict, out: list, channel: str, kwargs: dict, place) -> list:
    for i, leaf in enumerate(every):
        # a string under an Authorization key reads as the value after that label (#243)
        auth = _late.field_spans(leaf.path, len(leaf.value))   # also a field named FORGEJO_PAT (#258)
        if not _late.hinted(leaf.value, auth, channel):
            continue
        hits = mine.get(id(leaf), [])
        try:
            where = None if place is None else place(leaf)
            got = run(_late.final, leaf.value, hits, channel, kwargs.get("path", ""), kwargs.get("deadline"), auth,
                      where)
        except ScanIncomplete as e:
            read = every[:i] + [x for x in every[i + 1:]
                                if not _late.leaf_hinted(x, channel)]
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
