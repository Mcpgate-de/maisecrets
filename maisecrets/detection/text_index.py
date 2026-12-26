"""The index of a text (its line breaks and the positions of a few patterns, one per thread) and the check whether a
hit stands in test code.

maisecrets/detection/core.py imports each name of this module, so `core.<name>` (and `detect.<name>`) is the same
object. A patch of one of these names on the core does not reach the functions of this module: patch this module."""
from __future__ import annotations

import bisect
import contextlib
import contextvars
import re
import threading

from . import registry as _registry
from .lazy_regex import LazyRx as _LazyRx


_NL_RE = _LazyRx("\n")
# the last text and its index (line breaks, lines, positions, literal hits), one per thread: scan() and is_fixture()
# ask about one text, and two scans in two threads must not read the index of each other's text
_TEXT_INDEX = threading.local()


def _text_index(text: str) -> dict:
    """The index of `text` in this thread, made at the first question about it."""
    t = _TEXT_INDEX
    if getattr(t, "text", None) is not text:
        t.text, t.cache = text, {"nl": [m.start() for m in _NL_RE.finditer(text)]}
    return t.cache


def _newlines(text: str) -> list:
    """The offsets of the line breaks of `text`, computed once per text. A search for the start or the end of a line
    at each keyword hit was one pass over the line, and a one-line text of 2 MB took 14.5 s (review of 3e5d53e,
    2026-09-30)."""
    return _text_index(text)["nl"]


def _line_start(text: str, pos: int) -> int:
    nl = _newlines(text)
    i = bisect.bisect_left(nl, pos)
    return nl[i - 1] + 1 if i else 0


def _line_end(text: str, pos: int) -> int:
    nl = _newlines(text)
    i = bisect.bisect_left(nl, pos)
    return nl[i] if i < len(nl) else len(text)


def _positions(text: str, name: str, rx: re.Pattern) -> list:
    """The start offsets of the matches of `rx` in `text`, computed once per text (see _newlines)."""
    cache = _text_index(text)
    if name not in cache:
        cache[name] = [m.start() for m in rx.finditer(text)]
    return cache[name]


# ------------------------------------------------------------- test fixtures --
# A label rule finds a value by its label alone, so a test password looks like a real one: `PASSWD = '<word>'` in the
# tests of the Python standard library (2026-09-29). In test code the value is a fixture, and a
# block or a placeholder there only stops the work. A token shape (glpat-, AKIA, a PEM key) and personal data stay
# hits in test code too: a real token or a copy of customer data in a test is a leak.
# The id prefixes of the label rules and of the keyword rules (the detect-secrets ones and maisecrets' own label rules
# with no `=` or `:`) live in maisecrets/detection/registry.py; a rule carries its form (Rule.form), a stored kind is
# read with
# registry.is_label. The names stay for the scripts and tests that read them.
LABEL_RULES = _registry.LABEL_PREFIXES
KEYWORD_RULES = _registry.KEYWORD_PREFIXES
_TEST_PATH_RE = _LazyRx(r"(?:^|[/\\])(?i:tests?|__tests__|spec|testdata|test_data|e2e)[/\\]"
                           r"|(?:^|[/\\]|[a-z])Tests?\.\w+$"
                           r"|(?:^|[/\\])(?:test_[^/\\]*|[^/\\]*_test\.\w+|[^/\\]*\.(?:test|spec)\.\w+|conftest\.py)$")
# is_test_path reads these in the file name alone: in the whole path each start read the rest of its part (#279)
_E2E_NAME_RE = _LazyRx(r"[._-]e2e[._-]")
# a file of real values even under tests/: an .env, a recorded HTTP cassette (review, 2026-09-29)
_REAL_VALUE_NAME_RE = _LazyRx(r"(?i)(?:\.env[^/\\]*|[^/\\]*\.env(?:\.[^/\\]*)?|[^/\\]*\.har|[^/\\]*\.har\.\w+)$")
_REAL_VALUE_DIR_RE = _LazyRx(r"(?i)(?:^|[/\\])(?:cassettes?|(?:__)?recordings?(?:__)?|recorded|tapes|vcr"
                             r"|__nock-fixtures__)[/\\]")
_TEST_MARKER_RE = _LazyRx(
    r"(?m)^(?:(?:async[ \t]+)?def[ \t]+test_?\w*[ \t]*\(|[ \t]*class[ \t]+Tests?(?:[A-Z_(:]|$)|[ \t]*@pytest\."
    r"|[ \t]*@Test\b|[ \t]*#\[test\]"
    r"|[ \t]*(?:import|from)[ \t]+(?:pytest|unittest)\b|[ \t]*func[ \t]+Test\w*\("
    r"|[ \t]*(?:describe|it|test|beforeEach)[ \t]*\()")
_TEST_METHOD_RE = _LazyRx(r"(?m)^[ \t+-]+(?:async[ \t]+)?def[ \t]+test_?\w*[ \t]*\([ \t]*self\b")
_CLASS_LINE_RE = _LazyRx(r"(?m)^[ \t+-]*class[ \t]+\w|^@@[^\n]*\bclass[ \t]+\w")
_TEST_CLASS_LINE_RE = _LazyRx(r"[ \t+-]*class[ \t]+Tests?(?:[A-Z_(:]|$)|@@[^\n]*\bclass[ \t]+Tests?(?:[A-Z_(:]|\b)")
# `assert` alone is no marker: production code asserts too (review, 2026-09-29). A diff starts a new file here
_DIFF_FILE_RE = _LazyRx(r"(?m)^(?:diff --git |\+\+\+ |--- a/)")
# grep -n: `path:N:` for a match, `path-N-` for a context line (-A, -B, -C; #172)
_GREP_PATH_RE = _LazyRx(r"((?:[A-Za-z]:)?[^\s:]+):\d+[:-]")
_GREP_CONTEXT_RE = _LazyRx(r"-\d+-")
_FILE_NAME_RE = _LazyRx(r"(?:^|[/\\])[^/\\]*[^/\\.-]\.[A-Za-z0-9]{1,8}$")
# the end of a part that _FILE_NAME_RE takes: it reads no character before these 10 (#279)
_FILE_END_RE = _LazyRx(r"[^/\\.-]\.[A-Za-z0-9]{1,8}$")


def grep_context_path(line: str) -> str:
    """The file of a grep context line (`path-N-text`): the one split at `-N-` whose part before it is a file name
    with an extension. No split, or more than one, gives "" (`test_config-1-password=`, `a.py-2-b.py-3-`)."""
    head = line[:len(line) - len(line.lstrip())]
    token = line[len(head):].split(None, 1)[0] if line.strip() else ""
    # one pass: each split reads only the 10 characters before it, not the part before it again (#279)
    paths = []
    for m in _GREP_CONTEXT_RE.finditer(token):
        if _FILE_END_RE.search(token, max(0, m.start() - 10), m.start()):
            paths.append(token[:m.start()])
            if len(paths) > 1:
                return ""
    return paths[0] if paths else ""
_TEST_LOOKBACK_LINES = 40
# The fields of a JSON record that leaves.findings_by_leaf scans as one text, as the start of each field's line: a
# negative context (a test marker, a company word on the line before) counts only inside the field of the hit, so the
# record finds what each field alone after its label finds (gateway review, 2026-11-03). Only that exact text object
_FIELDS: contextvars.ContextVar = contextvars.ContextVar("maisecrets_record_fields", default=None)


def field_start(text: str, pos: int) -> int:
    """The start of the field of a record scan that holds `pos`, or 0 outside a record scan."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return 0
    i = bisect.bisect_right(fields[1], pos) - 1
    return fields[1][i] if i >= 0 else 0


def field_end(text: str, pos: int) -> int:
    """The start of the next field of a record scan after `pos`, or len(text) outside a record scan."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return len(text)
    i = bisect.bisect_right(fields[1], pos)
    return fields[1][i] if i < len(fields[1]) else len(text)


def in_record(text: str) -> bool:
    """Whether `text` is the text of a record scan of findings_by_leaf (record_fields)."""
    fields = _FIELDS.get()
    return fields is not None and fields[0] is text


def value_starts(text: str) -> tuple:
    """The start of each field's string after its label in a record scan, or () outside one or when the caller gave
    none. A rule that anchors at a line start counts these too: a scan of the string alone starts there (#94)."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return ()
    return fields[2]


_SPACE_RE = _LazyRx(r"\s*")
_SPANS: contextvars.ContextVar = contextvars.ContextVar("maisecrets_field_spans", default=None)


@contextlib.contextmanager
def field_spans(text: str, spans: list):
    """In this block, spans_of(text) names the `fields=` spans of `text`, (start, end) pairs."""
    token = _SPANS.set((text, tuple(sorted(spans))))
    try:
        yield
    finally:
        _SPANS.reset(token)


def spans_of(text: str) -> tuple:
    """The `fields=` spans of `text`, or (). A rule that reads a table from a line start reads each span's text alone
    too, as a scan of that string alone would: a table that starts a field behind its label (#208, ai-gateway
    #2624). Cutting the whole text at span starts and ends broke tables a span did not own (Gate B of #208)."""
    spans = _SPANS.get()
    return spans[1] if spans is not None and spans[0] is text else ()


def field_cuts(text: str) -> list:
    """The positions strictly inside the text of a record scan where a field or its value starts, ascending; [] for
    any other text. A rule that reads each piece between two of them alone reads each field as a scan of its string
    would, and nothing across a field start (#232). Not the `fields=` spans: they only add (docs/DETECTION.md), and a
    span per cell inside a table must not cut the table."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return []
    return sorted(c for c in set(fields[1]) | set(fields[2]) if 0 < c < len(text))


def line_starts_inside(text: str) -> list:
    """The value starts of a record scan that no line break comes just before, ascending. A table or an export that
    starts a field starts its line there, as a scan of the string alone sees it (#208, ai-gateway #2624)."""
    return sorted(s for s in set(value_starts(text)) if 0 < s < len(text) and text[s - 1] != "\n")


def table_end(text: str, pos: int) -> int:
    """Where a table whose header is at `pos` must end: the start of the next field of a record scan, else the end of
    the text. A header in one field read the next field as
    its rows, a finding that no field alone gives (Gate A of #208). A table that has a row already may go on there:
    next_value()."""
    return field_end(text, pos) if in_record(text) else len(text)


def at_field_end(text: str, pos: int, end: int) -> bool:
    """Whether only white space stands between `pos` and `end`, the end of a field before another one."""
    return end < len(text) and _SPACE_RE.match(text, pos).end() >= end


def next_value(text: str, pos: int) -> int:
    """The start of the string after the one that holds `pos` in a record scan, or len(text). A table with a row of its
    own goes on there when that string starts with a row of the same shape: an export split over two fields (#220)."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text or len(fields[1]) != len(fields[2]):
        return len(text)
    i = bisect.bisect_right(fields[1], pos)
    return fields[2][i] if i < len(fields[2]) else len(text)


def previous_value(text: str, pos: int) -> tuple:
    """(start, end) of the string before the one that starts at `pos` in a record scan: from its start to the line
    start of the field at `pos`; (pos, pos) when `pos` starts no string or the first one. An export whose rows stand in
    the string before its header (#238)."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text or len(fields[1]) != len(fields[2]):
        return pos, pos
    i = bisect.bisect_left(fields[2], pos)
    if i < 1 or i >= len(fields[2]) or fields[2][i] != pos or fields[2][i - 1] >= fields[1][i]:
        return pos, pos
    return fields[2][i - 1], fields[1][i]


@contextlib.contextmanager
def record_fields(text: str, starts: list, values: list = ()):
    """In this block, field_start() knows the fields of `text` (the line start of each one, ascending) and
    value_starts() the start of each field's string after its label."""
    token = _FIELDS.set((text, tuple(starts), tuple(values)))
    try:
        yield
    finally:
        _FIELDS.reset(token)


def is_test_path(path: str) -> bool:
    if not path:
        return False
    name = path[max(path.rfind("/"), path.rfind("\\")) + 1:]
    if not (_TEST_PATH_RE.search(path) or _E2E_NAME_RE.search(name)):
        return False
    lf = path.rfind("\n", 0, len(path) - 1)   # a folder of real values counts with no LF after it but a last one
    return not (_REAL_VALUE_NAME_RE.match(name) or _REAL_VALUE_DIR_RE.search(path, lf + 1))


def in_test_code(text: str, start: int, path: str = "") -> bool:
    """Whether the hit at `start` sits in test code: the file is a test file, a grep line names one, or a test
    marker (`def test_`, `assert`, `describe(` …) stands in its line or in the 40 lines before it."""
    if is_test_path(path):
        return True
    line_start = _line_start(text, start)
    m = _GREP_PATH_RE.match(text, line_start)
    if m and is_test_path(m.group(1)):
        return True
    if not m:
        ctx = grep_context_path(text[line_start:_line_end(text, start)])
        if ctx and is_test_path(ctx):   # as a match line (KNOWN-GAPS: a tests folder above a config file)
            return True
    nl = _newlines(text)
    i = bisect.bisect_left(nl, line_start)       # the line of the hit is line i
    begin = nl[i - _TEST_LOOKBACK_LINES - 1] + 1 if i > _TEST_LOOKBACK_LINES else 0
    begin = max(begin, field_start(text, start))
    diffs = _positions(text, "diff", _DIFF_FILE_RE)
    j = bisect.bisect_left(diffs, line_start)
    if j and diffs[j - 1] >= begin:
        begin = diffs[j - 1]      # a marker of another file in the same diff does not count
    end = _line_end(text, start)
    markers = _positions(text, "marker", _TEST_MARKER_RE)
    k = bisect.bisect_left(markers, begin)
    if k < len(markers) and markers[k] < end:
        return True
    # an indented `def test_…(self` counts when no class other than a test class stands nearer above it: a test
    # method in a diff hunk or a paste, but not `def test_connection(self)` in class Db (reviews, 2026-09-30)
    defs = _positions(text, "defs", _TEST_METHOD_RE)
    k = bisect.bisect_left(defs, end) - 1
    if k < 0 or defs[k] < begin:
        return False
    classes = _positions(text, "classes", _CLASS_LINE_RE)
    c = bisect.bisect_left(classes, end) - 1   # the class nearest above the hit, also one after the method
    if c < 0 or classes[c] < begin:
        return True
    return bool(_TEST_CLASS_LINE_RE.match(text, classes[c]))


def copy_fields(text: str, starts) -> tuple | None:
    """The field starts and value starts of a record scan (record_fields) in the offsets of its cleaned copy,
    or None outside a record scan: a negative context counts only inside its field in the copy too (#198 L2)."""
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return None
    return ([bisect.bisect_left(starts, s) for s in fields[1]], [bisect.bisect_left(starts, s) for s in fields[2]])


def window_fields(w: str, fields, wa: int, wb: int):
    """The record fields of one window of the copy, for its scan; a window that starts inside a field starts it."""
    if fields is None:
        return contextlib.nullcontext()
    starts, values = fields
    inside = starts[bisect.bisect_right(starts, wa):bisect.bisect_left(starts, wb)]
    held = values[bisect.bisect_left(values, wa):bisect.bisect_left(values, wb)]
    return record_fields(w, [0] + [c - wa for c in inside], [c - wa for c in held])


def copy_spans(text: str, starts) -> list | None:
    """The fields= spans of `text` (spans_of) in the offsets of its cleaned copy, or None without any: a header that
    starts a field in the copy starts it there too (#232)."""
    spans = spans_of(text)
    return [(bisect.bisect_left(starts, a), bisect.bisect_left(starts, b)) for a, b in spans] if spans else None


def window_spans(w: str, spans, wa: int, wb: int):
    """The fields= spans of one window of the copy, cut to the window, for its scan."""
    if not spans:
        return contextlib.nullcontext()
    inside = [(max(a, wa) - wa, min(b, wb) - wa) for a, b in spans if a < wb and b > wa]
    return field_spans(w, [sp for sp in inside if sp[0] < sp[1]]) if inside else contextlib.nullcontext()
