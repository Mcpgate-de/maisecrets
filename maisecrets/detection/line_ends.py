"""A text with CR line ends is read as given, then in its LF form, whose hits only add (#253).

The rules end a line at `\\n`: `$` in multi-line mode, `[^\\n]`, the line index of text_index.py and the steps that
look for a line break. A `\\r\\n` line end left a `\\r` before each `\\n`, so `AUTH <value>\\r` was no line of its
own and a value after its label was cut or lost. Each entry point (core.scan, core.findings, Detector.findings_with,
leaves.findings_by_leaf) reads a text that has an LF form twice. The first read is the text as given: the path of the
release before, which checks the fields and keeps each hit (inside it, _BOTH keeps every nested scan on that path).
The second reads the LF form: the `\\r` of each `\\r\\n` is dropped, and in a text with no `\\n` each `\\r`
becomes `\\n`; a run of `\\r` before a `\\n` (`\\r\\r\\n` of a CRLF file through a text mode) and a lone `\\r` in a
text with `\\n` (a progress line) stay. Its hits are put back in the caller's text (a span that ends at a line end
leaves out its `\\r`, one over lines holds each line end whole). union() keeps each hit of the first read as it is
(a filter after the scan, such as is_fixture, sees the hits of the release before) and adds of a hit of the second
only the characters no hit covers yet, as hits of their own, when each hit it overlaps has its type; no AUTH before
a document name (a CR line end hid that from the rule's own exclusions). A text without such a `\\r` takes none of
this; with one, the cost is two reads and one sweep.
"""
from __future__ import annotations

import bisect
import contextvars
import dataclasses
import time

from .deadline import ScanIncomplete
from .lazy_regex import LazyRx as _LazyRx

_CRLF = _LazyRx(r"(?<!\r)\r\n")


class LineEnds:
    """The LF form of a text and the way back. `cut`: the offset of each dropped `\\r` in the text; `lf_at`: the offset
    in the LF text of the `\\n` that follows it."""
    __slots__ = ("text", "lf", "cut", "lf_at")

    def __init__(self, text: str) -> None:
        self.text = text
        self.cut = cut = []
        if "\n" not in text:
            self.lf = text.replace("\r", "\n")
        else:   # one CR before a LF; a run of them (CR CR LF of a CRLF file through a text mode) stays as before
            cut.extend(m.start() for m in _CRLF.finditer(text))
            self.lf = _CRLF.sub("\n", text) if cut else text
        self.lf_at = [c - i for i, c in enumerate(cut)]

    def into(self, pos: int) -> int:
        """The offset in the LF text of the offset `pos` of the text (a dropped `\\r` goes to its `\\n`)."""
        return pos - bisect.bisect_left(self.cut, pos)

    def start(self, j: int) -> int:
        """The offset in the text of a span start `j` of the LF text: a `\\n` that was `\\r\\n` starts at its `\\r`."""
        return j + bisect.bisect_left(self.lf_at, j)

    def end(self, j: int) -> int:
        """The offset in the text of a span end `j` (exclusive) of the LF text: after its last character."""
        return j + bisect.bisect_right(self.lf_at, j - 1)

    def fields(self, fields):
        """The `fields=` spans in the LF text; a span that holds only a dropped `\\r` is left out."""
        if fields is None:
            return None
        out = []
        for a, b, name in fields:
            a, b = self.into(a), self.into(b)
            if a < b:
                out.append((a, b, name))
        return out

    def match(self, m):
        """The match `m` of the LF text, in the text."""
        a = self.start(m.start)
        b = self.end(m.end) if m.end > m.start else a
        return m if (a, b) == (m.start, m.end) and m.value == self.text[a:b] else \
            dataclasses.replace(m, start=a, end=b, value=self.text[a:b])

    def matches(self, found: list, deadline=None) -> list:
        """Each match of the LF text in the text; past `deadline` a ScanIncomplete with those so far, put back."""
        out = []
        for n, m in enumerate(found):
            if deadline is not None and n % 256 == 255 and time.monotonic() > deadline:
                raise ScanIncomplete(out, "deadline")
            out.append(self.match(m))
        return out


def lf_form(text: str) -> str:
    """The LF form of the text, or the text itself when it has none."""
    return LineEnds(text).lf if "\r" in text else text


# set while an entry point reads a text both ways: a scan inside it (a record's text, a decoded run) is the path of
# the release before, so the first read is that path exactly and the second reads only the LF form
_BOTH = contextvars.ContextVar("maisecrets_lf_both", default=False)


def _ends(text):
    if not isinstance(text, str) or "\r" not in text or _BOTH.get():
        return None
    ends = LineEnds(text)
    return None if ends.lf is text else ends


# what an SMTP, IMAP or HTTP text writes after AUTH: a mechanism of the IANA SASL registry (and its GS2- family), a
# standard or a protocol version, in any case and before any signs. The rule leaves the bare mechanism alone; on the
# LF form a CR line end no longer hides the others, so they are no addition
_SASL = frozenset("""9798-M-DSA-SHA1 9798-M-ECDSA-SHA1 9798-M-RSA-SHA1-ENC 9798-U-DSA-SHA1 9798-U-ECDSA-SHA1
    9798-U-RSA-SHA1-ENC ANONYMOUS CRAM-MD5 DIGEST-MD5 EAP-AES128 EAP-AES128-PLUS ECDH-X25519-CHALLENGE
    ECDSA-NIST256P-CHALLENGE EXTERNAL GSS-SPNEGO GSSAPI KERBEROS_V4 KERBEROS_V5 LOGIN NMAS-SAMBA-AUTH NMAS_AUTHEN
    NMAS_LOGIN NTLM OAUTH10A OAUTHBEARER OPENID20 OTP PASSDSS-3DES-1 PLAIN SAML20 SCRAM-SHA-1 SCRAM-SHA-1-PLUS
    SCRAM-SHA-256 SCRAM-SHA-256-PLUS SCRAM-SHA-512 SCRAM-SHA-512-PLUS SCRAM-SHA3-512 SCRAM-SHA3-512-PLUS SECURID SKEY
    SPNEGO SPNEGO-PLUS SXOVER-PLUS X-OAUTH2 XOAUTH XOAUTH2""".split())
_DOC_AFTER_AUTH = _LazyRx(r"(?i)(?:GS2-[A-Z0-9]+(?:-PLUS)?|RFC-?[0-9]{3,5}|HTTP/[0-9](?:\.[0-9])?)")
_SIGNS = _LazyRx(r"[^\w\s]+$")


def _no_addition(m) -> bool:
    if m.kind != "label-redis-auth":
        return False
    word = _SIGNS.sub("", m.value)
    return word.upper() in _SASL or _DOC_AFTER_AUTH.fullmatch(word) is not None


_MIXED = object()


class _Late:
    """Counts the work of a merge and raises ScanIncomplete past the deadline, every 256 steps."""

    def __init__(self, deadline, found: list, parts: list) -> None:
        self.deadline, self.found, self.parts, self.n = deadline, found, parts, 0

    def step(self, k: int = 1) -> None:
        if self.deadline is None:
            return
        self.n += k
        if self.n >= 256:
            self.n = 0
            self.now()

    def now(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise ScanIncomplete(sorted(self.found + self.parts, key=lambda x: (x.start, x.end)), "deadline")


def _cover(hits: list, late: _Late) -> list:
    """The characters the hits cover, as sorted disjoint [start, end, type] lists; the type is _MIXED where hits of
    two types overlap or touch."""
    out: list = []
    for x in sorted(hits, key=lambda h: h.start):
        late.step()
        if x.end <= x.start:
            continue
        if out and x.start <= out[-1][1]:
            last = out[-1]
            last[1] = max(last[1], x.end)
            if last[2] is not x.type and last[2] != x.type:
                last[2] = _MIXED
        else:
            out.append([x.start, x.end, x.type])
    return out


def union(found: list, added: list, deadline=None) -> list:
    """`found` (the text as given) unchanged, and of each hit of `added` (its LF form, put back) the parts that no hit
    covers yet, when each hit it overlaps has its type (a value cut at a line end gets its rest; where hits of two
    types touch, nothing is added there). No hit of `found` is replaced or cut, so every filter after the scan (a
    fixture, the allow list) sees the hits of the release before; a part is a hit of its own and never overlaps
    another. One index over all types and one sweep, linear but for the sorts; the work is counted, and past
    `deadline` it raises ScanIncomplete with `found` and the parts so far."""
    if not added:
        return found
    parts: list = []
    late = _Late(deadline, found, parts)
    cover = _cover(found, late)
    starts = [c[0] for c in cover]
    # the next interval of another type than this one's (or mixed): a hit of one type checks one place, not each
    # interval it spans
    other = [len(cover)] * len(cover)
    for i in range(len(cover) - 2, -1, -1):
        late.step()
        t, u = cover[i][2], cover[i + 1][2]
        other[i] = i + 1 if (t is _MIXED or u is _MIXED or t != u) else other[i + 1]
    done = -1   # the parts reach this far: hits are taken in the order of their start
    for m in sorted(added, key=lambda x: (x.start, -x.end)):
        late.step()
        if m.end <= m.start or m.end <= done or _no_addition(m):
            continue
        i = bisect.bisect_right(starts, m.start) - 1
        if i < 0 or cover[i][1] <= m.start:
            i += 1   # the first interval that can overlap m
        if i < len(cover) and cover[i][0] < m.end:
            t = cover[i][2]
            if t is _MIXED or t != m.type or (other[i] < len(cover) and cover[other[i]][0] < m.end):
                continue
        at = max(m.start, done)
        j = max(bisect.bisect_right(starts, at) - 1, 0)
        while at < m.end:
            late.step()
            if j < len(cover) and cover[j][1] <= at:
                j += 1
                continue
            stop = cover[j][0] if j < len(cover) and cover[j][0] < m.end else m.end
            if stop > at and m.value[at - m.start:stop - m.start].strip():
                parts.append(m if (at, stop) == (m.start, m.end) else
                             dataclasses.replace(m, start=at, end=stop, value=m.value[at - m.start:stop - m.start]))
            if j >= len(cover) or cover[j][0] >= m.end:
                break
            at = max(at, cover[j][1])
            j += 1
        done = max(done, m.end)
    late.now()
    return sorted(found + parts, key=lambda x: (x.start, x.end)) if parts else found


_GRACE = 0.25   # seconds the work after a cut may take: it converts and merges hits found in time


def recovery(deadline):
    """The one absolute deadline of the work after a cut: from the cut, never before the caller's deadline."""
    return None if deadline is None else max(deadline, time.monotonic()) + _GRACE


def converted(convert, items: list, rec) -> list:
    """convert(items, rec), or the part it converted when `rec` passed."""
    try:
        return convert(items, rec)
    except ScanIncomplete as e:
        return e.findings


def union_cut(found: list, added: list, rec) -> list:
    """union() after a cut, within the recovery deadline `rec`: the hits so far."""
    try:
        return union(found, added, rec)
    except ScanIncomplete as e:
        return e.findings


def read_lf(text: str, fields, run, deadline=None):
    """For a text with a line end that has an LF form: `run(text, fields)` as given (the path of the release before:
    it checks the fields and keeps each hit), then `run(lf_text, lf_fields)`, whose hits are put back in the text and
    added by union(). None for any other text. A ScanIncomplete of the first read comes as it is; one of the second
    carries the hits of the first and those it added."""
    ends = _ends(text)
    if ends is None:
        return None
    token = _BOTH.set(True)
    try:
        found = run(text, fields)
        try:
            lf_found = run(ends.lf, ends.fields(fields))
        except ScanIncomplete as e:   # the second read stopped: its hits so far, put back and merged
            rec = recovery(deadline)
            e.findings = union_cut(found, converted(ends.matches, e.findings or [], rec), rec)
            raise
        except Exception:   # the second read only adds: its failure never takes the first read's hits away
            return found
        try:
            added = ends.matches(lf_found, deadline)
        except ScanIncomplete as e:   # the conversion stopped: its part is in the text already
            rec = recovery(deadline)
            raise ScanIncomplete(union_cut(found, e.findings, rec), "deadline") from None
        return union(found, added, deadline)   # a cut there carries the first read and the parts so far
    finally:
        _BOTH.reset(token)


def read_lf_with(text: str, fields, run, run_local, deadline=None):
    """read_lf for Detector.findings_with: `run(text, fields)` gives its Result as given (the remote detector and its
    status, also one of the caller's own); `run_local(lf_text, lf_fields)` reads the LF form with the rules only, and
    its hits are added by union()."""
    ends = _ends(text)
    if ends is None:
        return None
    token = _BOTH.set(True)
    try:
        res = run(text, fields)
        try:
            lf_found = run_local(ends.lf, ends.fields(fields)).findings
        except ScanIncomplete as e:
            rec = recovery(deadline)
            e.findings = union_cut(res.findings, converted(ends.matches, e.findings or [], rec), rec)
            raise
        except Exception:   # the second read only adds: the first read and its remote status stay
            return res
        try:
            added = ends.matches(lf_found, deadline)
        except ScanIncomplete as e:
            rec = recovery(deadline)
            raise ScanIncomplete(union_cut(res.findings, e.findings, rec), "deadline") from None
        return dataclasses.replace(res, findings=union(res.findings, added, deadline))
    finally:
        _BOTH.reset(token)


def _past(deadline, n: int) -> None:
    """Every 256 steps: a ScanIncomplete with no hit when `deadline` passed."""
    if deadline is not None and n % 256 == 255 and time.monotonic() > deadline:
        raise ScanIncomplete([], "deadline", [])


def lf_object(obj, deadline=None):
    """(a copy of the object with each string in its LF form, True) or (obj, False) when each string is its own LF
    form. Dict keys stay as they are. The walk has its own stack (no RecursionError); a container that comes
    twice is copied once. Past `deadline` a ScanIncomplete with no hit."""
    todo = [obj]
    seen = set()
    found = False
    n = 0
    while todo and not found:
        n += 1
        _past(deadline, n)
        x = todo.pop()
        if isinstance(x, str):
            found = "\r" in x and lf_form(x) is not x
        elif isinstance(x, (dict, list, tuple)) and id(x) not in seen:
            seen.add(id(x))
            todo.extend(x.values() if isinstance(x, dict) else x)
    if not found:
        return obj, False
    copies: dict = {}
    work: list = []

    def conv(x):
        if isinstance(x, str):
            return lf_form(x)
        if not isinstance(x, (dict, list, tuple)):
            return x
        got = copies.get(id(x))
        if got is None:
            got = copies[id(x)] = {} if isinstance(x, dict) else []
            work.append((x, got))
        return got

    root = conv(obj)
    while work:
        n += 1
        _past(deadline, n)
        src, dst = work.pop()
        if isinstance(src, dict):
            for k, v in src.items():
                dst[k] = conv(v)
        else:
            dst.extend(conv(v) for v in src)
    return root, True


class Both:
    """findings_by_leaf of an object with a string that has an LF form: the object as given, then its LF copy. A leaf
    of the copy is the leaf at the same place of the object's walk (json_text: the same order in both, whatever the
    keys), so each pair holds the caller's leaf, and a hit of the copy is put back in that leaf's string."""

    def __init__(self, obj, lf, walk, deadline=None) -> None:
        """Past `deadline` after a walk: a ScanIncomplete with no hit (the caller keeps the first read)."""
        self.raw = walk(obj)
        _past(deadline, 255)
        self.lf_leaves = walk(lf)
        _past(deadline, 255)
        self.starts = [x.start for x in self.raw]
        # by the start in the JSON text: unique per leaf, and an int (a Leaf hashes its places, as long as its string)
        self.at = {leaf.start: i for i, leaf in enumerate(self.lf_leaves)}
        self.ends: dict = {}
        self.own: dict = {}
        self.same: dict = {}

    def keep(self, pairs: list) -> None:
        """The leaves of the first read: a pair of the second holds the same leaf object."""
        index = {leaf.start: i for i, leaf in enumerate(self.raw)}
        for leaf, _m in pairs:
            if leaf is not None:
                i = index.get(leaf.start)
                if i is not None:
                    self.own.setdefault(i, leaf)

    def leaf(self, leaf):
        i = self.at.get(leaf.start) if leaf is not None else None
        if i is None:
            return None, None
        own = self.own.setdefault(i, self.raw[i])
        if self.is_same(i):
            return own, None
        ends = self.ends.get(i)
        if ends is None:
            ends = self.ends[i] = LineEnds(own.value)
        return own, ends

    def is_same(self, i: int) -> bool:
        """The string at place i has no LF form of its own; compared once (a lone CR keeps the length, so each
        compare read the whole string)."""
        same = self.same.get(i)
        if same is None:
            same = self.same[i] = self.raw[i].value == self.lf_leaves[i].value
        return same

    def pairs(self, pairs: list, deadline=None) -> list:
        """The pairs of the copy with the caller's leaves; past `deadline` a ScanIncomplete with those so far."""
        out = []
        for n, (leaf, m) in enumerate(pairs):
            if deadline is not None and n % 256 == 255 and time.monotonic() > deadline:
                raise ScanIncomplete(out, "deadline", [])
            own, ends = self.leaf(leaf)
            if own is not None:
                out.append((own, ends.match(m) if ends is not None else m))
        return out

    def union(self, found: list, added: list, deadline=None) -> list:
        """The pairs of `found` as they are, and per leaf the parts of `added` that union() lets in."""
        mine: dict = {}
        for n, (leaf, m) in enumerate(found):
            if deadline is not None and n % 256 == 255 and time.monotonic() > deadline:
                raise ScanIncomplete(found, "deadline", [])
            if leaf is not None:
                mine.setdefault(id(leaf), []).append(m)
        extra: dict = {}
        for n, (leaf, m) in enumerate(added):
            if deadline is not None and n % 256 == 255 and time.monotonic() > deadline:
                raise ScanIncomplete(found, "deadline", [])
            extra.setdefault(id(leaf), (leaf, []))[1].append(m)
        new: list = []
        pending = set(extra)
        for key, (leaf, ms) in extra.items():
            had = mine.get(key, [])
            have = {id(x) for x in had}
            try:
                kept = union(had, ms, deadline)
            except ScanIncomplete as e:   # past the deadline: every pair of the first read, the parts so far
                # read: each leaf whose additions are all in (both reads ran to their end)
                done = [x for x in (self.own.get(i, r) for i, r in enumerate(self.raw)) if id(x) not in pending]
                raise ScanIncomplete(found + new + [(leaf, m) for m in e.findings if id(m) not in have], "deadline",
                                     done) from None
            new += [(leaf, m) for m in kept if id(m) not in have]
            pending.discard(key)
        return found + new

    def cut(self, found: list, added: list, rec) -> list:
        """union() after a cut, within the recovery deadline `rec`: the pairs so far."""
        try:
            return self.union(found, added, rec)
        except ScanIncomplete as e:
            return e.findings

    def fields(self, fields, deadline=None):
        """The `fields=` spans of the JSON text of the object in the JSON text of the copy (layout json). One LineEnds
        per string; past `deadline` it raises ScanIncomplete (no pair yet)."""
        starts = self.starts

        def into(p):
            i = bisect.bisect_right(starts, p) - 1
            if i < 0:
                return p
            raw, lf = self.raw[i], self.lf_leaves[i]
            if p > raw.end:   # after the string: the copy is shorter by what the strings so far lost
                return p - (raw.end - lf.end)
            k = bisect.bisect_left(raw.places, p - raw.start)
            if not self.is_same(i):
                ends = self.ends.get(i)
                if ends is None:
                    ends = self.ends[i] = LineEnds(raw.value)
                k = ends.into(k)
            return lf.start + lf.places[min(k, len(lf.places) - 1)]
        out = []
        for n, (a, b, name) in enumerate(fields):
            if deadline is not None and n % 256 == 255 and time.monotonic() > deadline:
                raise ScanIncomplete([], "deadline", [])
            a, b = into(a), into(b)
            if a < b:
                out.append((a, b, name))
        return out

    def read(self, read):
        return read if not read else [x for x in (self.leaf(y)[0] for y in read) if x is not None]
