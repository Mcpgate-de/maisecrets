"""The match objects of scan() other than re.Match, and the matcher of the private-key rule (#252).

The vendored private-key regex ends a key body at the first KEY----- after it. After a key cut short (a BEGIN line,
no END line) that is the BEGIN line of the next key: the match took that header, and the next key's body was never
matched. pem_matches() yields the regex's matches, exactly as core judges them without this module (its
placeholder, drop and other checks, its token tail); in a record scan a match that runs past its field ends at that
field end and is judged on the whole match (_Judged). In the last step of each entry point (late_rules.added, in
findings_by_leaf for each string alone) the rule runs once more under adding(): pem_added() gives the pieces of
key material (_joined: past a match that ends on a next key's BEGIN line with key material after it, that key), cut
at the bounds of the regex's matches. core judges each part; late_rules keeps only what no finding covers. So the
findings hold every character they held without this module (codex B1 round 9: a split of a match let a piece
become a placeholder). Key material is checked by _material: a name, a hash, ids or prose after a header is none.
Moved out of core.py (its size limit)."""
from __future__ import annotations

import base64
import bisect
import contextlib
import contextvars
import dataclasses
import re

from .lazy_regex import LazyRx as _LazyRx
from .text_index import field_end as _field_end, in_record as _in_record
from .value_checks import looks_like_placeholder


class _Spanned:
    """A tail match whose group 0 starts earlier, at its `curl`."""
    __slots__ = ("_m", "_start", "_text")

    def __init__(self, m: re.Match, start: int, text: str) -> None:
        self._m, self._start, self._text = m, start, text

    def group(self, i: int = 0):
        return self._text[self._start:self._m.end()] if i == 0 else self._m.group(i)

    def start(self, i: int = 0) -> int:
        return self._start if i == 0 else self._m.start(i)

    def end(self, i: int = 0) -> int:
        return self._m.end(i)


class _Shifted:
    """A match object whose offsets are shifted into the enclosing text."""
    __slots__ = ("_m", "_off")

    def __init__(self, m: re.Match, off: int) -> None:
        self._m, self._off = m, off

    def group(self, i: int = 0):
        return self._m.group(i)

    def start(self, i: int = 0) -> int:
        return self._m.start(i) + self._off

    def end(self, i: int = 0) -> int:
        return self._m.end(i) + self._off


class _Span:
    """A match of a regex without groups, from `start` to `end` of the text."""
    __slots__ = ("_text", "_start", "_end")

    def __init__(self, text: str, start: int, end: int) -> None:
        self._text, self._start, self._end = text, start, end

    def group(self, i: int = 0):
        return self._text[self._start:self._end] if i == 0 else None

    def start(self, i: int = 0) -> int:
        return self._start

    def end(self, i: int = 0) -> int:
        return self._end


_BEGIN_RE = _LazyRx(r"(?i)-----BEGIN")
_WHOLE_KEY_RE = _LazyRx(r"(?s)-----BEGIN ([A-Z0-9 ]{0,40}?)PRIVATE KEY( BLOCK|)-----(?:(?!-----BEGIN).)*?"
                        r"-----END \1PRIVATE KEY\2-----")
# the shortest header: the regex may end one at its first PRIVATE KEY-----
_PRIVATE_RE = _LazyRx(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)?-----")
# a line break: escaped, &#10;, URL-encoded, and as HTML <br>, <p> or <div> (the end of an armor value or a short line)
_BREAK = r"\\+(?:[nrt]|u000[aAdD])|</?(?i:br|p|div)\s*/?>|&#(?:1[03]|x0?[aAdD]);|%0[aAdD]"
# one separator: a line break, and between key lines also any short tag (</td><td>, <span>) and a `|`. White space
# and `|` are one class, so a long run of them is one step. Runs are read token by token (_skip, _lead_end): a
# repeated group in one regex keeps state per repetition (325 MB for 1.6 million breaks)
_SEP_TOKEN_RE = _LazyRx(r"[\s|]+|\\+(?:[nrt]|u000[aAdD])|</?[A-Za-z]{1,4}\s*/?>|&#(?:1[03]|x0?[aAdD]);|%0[aAdD]")
_NARROW_TAG_RE = _LazyRx(r"</?(?i:br|p|div)\s*/?>")
# a line under 64 characters is a key line only before a line break, not before a space or a `|`: words and table
# cells are no key lines (a key joined with spaces has lines of 64 or more)
_EOL = rf"(?=[ \t]*(?:[\n\r]|{_BREAK}|$|-----|[\"']))"
_EOL_RE = _LazyRx(_EOL)
_HEADER_RE = _LazyRx(r"[A-Za-z][A-Za-z0-9-]{1,30}: ")   # an armor header line: Proc-Type:, Version:, Comment:
_VALUE_MAX = 1024   # characters of an armor value, without the line break after it
_BREAK_MAX = 64     # the longest line break read after a value of _VALUE_MAX
# the end of an armor value, by the kind of line break before its header; a real line break ends every kind
_VALUE_ENDS = {"lf": _LazyRx(r"[\n\r]"), "esc": _LazyRx(r"\\+(?:[nrt]|u000[aAdD])|[\n\r]"),
               "html": _LazyRx(r"</?(?i:br|p|div)\s*/?>|[\n\r]"), "ent": _LazyRx(r"&#(?:1[03]|x0?[aAdD]);|[\n\r]"),
               "pct": _LazyRx(r"%0[aAdD]|[\n\r]"), "pipe": _LazyRx(r" \| |[\n\r]"), "bar": _LazyRx(r"\||[\n\r]"),
               "": _LazyRx(rf"{_BREAK}| \| |\s")}   # no line break yet (a key joined with spaces): one word
_HEX = frozenset("0123456789abcdefABCDEF")
_OPENSSH = "b3BlbnNzaC1rZXktdjE"   # base64 of "openssh-key-v1"
_B64_RUN_RE = _LazyRx(r"[A-Za-z0-9+/=]+")
_KEY_CHAR_RE = _LazyRx(r"[A-Za-z0-9+/]")
_CHUNK_RE = _LazyRx(r"[A-Za-z0-9+/=]{1,64}")
_SHORT_RE = _LazyRx(r"=?[A-Za-z0-9+/]{1,7}={0,2}")   # a last short line, or the checksum line of a PGP block
_PAD_RE = _LazyRx(r"[A-Za-z0-9+/]{1,7}={1,2}")
_CRC_RE = _LazyRx(r"=[A-Za-z0-9+/]{4}(?![A-Za-z0-9+/=])")   # the checksum line of a PGP block
_GAP_MAX = 64       # separators between two key lines: a line break, an indent, tags; more ends the key
# the armor of an encrypted PEM key (RFC 1421): Proc-Type, then DEK-Info with the cipher and its IV in hex
_PROC_RE = _LazyRx(r"Proc-Type: 4,ENCRYPTED")
_DEK_RE = _LazyRx(r"DEK-Info: ([A-Z0-9-]{3,24}),([0-9A-Fa-f]{16,32})(?![0-9A-Za-z+/=])")
# the CBC ciphers of an encrypted PEM key (OpenSSL), by their block size: the IV is one block
_BLOCK16_RE = _LazyRx(r"(?:AES|CAMELLIA|ARIA)-(?:128|192|256)-CBC|SEED-CBC|SM4-CBC")
_BLOCK8_RE = _LazyRx(r"DES-(?:EDE3?-)?CBC|DESX-CBC|BF-CBC|CAST5?-CBC|IDEA-CBC|RC2-(?:40-|64-)?CBC")
# the public key algorithms of OpenPGP (RFC 9580 9.1): RSA, Elgamal, DSA, ECDH, ECDSA, EdDSA, X25519 to Ed448
_PGP_ALGOS = frozenset((1, 2, 3, 16, 17, 18, 19, 20, 22, 25, 26, 27, 28))
# the start of the PKCS#5 (1.2.840.113549.1.5) and PKCS#12 PBE (1.2.840.113549.1.12) OIDs
_PBE_OIDS = (bytes.fromhex("2a864886f70d0105"), bytes.fromhex("2a864886f70d010c"))
_TAIL_MAX = 128     # the token tail of core.py (no GitLab prefix)


def tail_end(text: str, end: int, m) -> int:
    """Where the token tail of core.py stops after a private-key match `m`: a match of next where next stops it, a
    match cut at its field end at that end, and a part of pem_added() before a `-----BEGIN` (#252): the tail takes a
    token glued to the END line, but never the BEGIN line of a next key, whose part the overlap step would then drop.
    The window holds a whole `-----BEGIN` that starts inside the tail."""
    if not isinstance(m, _Added):
        return end if isinstance(m, _Judged) else len(text)
    m = _BEGIN_RE.search(text, end, end + _TAIL_MAX + 10)
    return len(text) if m is None else m.start()


def _value_end(kind: str):
    """The regex that ends an armor value of this kind."""
    rx = _VALUE_ENDS.get(kind)
    if rx is None:
        rx = _LazyRx(rf"(?i:</?{re.escape(kind[4:])}\s*/?>)|[\n\r]")
        if len(_VALUE_ENDS) < 64:   # a few tag names are kept, not every name a text holds
            _VALUE_ENDS[kind] = rx
    return rx


def _kind(text: str, a: int, b: int) -> str:
    """The kind of the last line break in the run of separators text[a:b]: "" if the run holds only spaces. It
    copies no more than a block of the run."""
    j = b
    while j > a:
        blk = text[max(a, j - 4096):j]
        k = len(blk.rstrip(" \t\f\v"))
        if k:
            j = j - len(blk) + k
            break
        j -= len(blk)
    if j <= a:
        return ""
    r = text[max(a, j - 64):j]
    c = r[-1]
    if c in "\n\r":
        return "lf"
    if c == ">":   # <br>, <p>, <div>; another tag (</li><li>) is ended only by that tag
        at = r.rfind("<")   # -1 for a tag with more white space in it than the block read: no name
        return "html" if _NARROW_TAG_RE.fullmatch(r, at) else "tag:" + r[at:].strip("</>").strip().lower()
    if c == ";":
        return "ent"
    if c == "|":
        return "pipe" if r[-2:-1] in (" ", "\t") else "bar"   # " | " or a `|` without spaces
    if r[-3:-1] in ("%0",) and c in "aAdD":
        return "pct"
    return "esc" if "\\" in r[-6:] else ""


def _lead_end(text: str, pos: int, hi: int, memo: dict) -> int:
    """The end of the separators and armor header lines after a BEGIN line, not past hi (the end of the field in a
    record). An armor value runs to the next line break of the kind before its header (a real line break ends every
    kind), at most _VALUE_MAX characters. A run of separators is one step. memo holds the end for each (header start,
    kind) that a scan passed: an armor value can hold a later BEGIN line, and its scan stops where an earlier one
    went on. So all scans of one text read each line once: linear, and one memo entry per header line."""
    p, kind, seen = pos, "", []
    while p < hi:
        t = _SEP_TOKEN_RE.match(text, p, hi)
        if t is not None:
            last = prev = (p, p)
            while t is not None:
                prev, last = last, t.span()
                t = _SEP_TOKEN_RE.match(text, last[1], hi)
            kind = _kind(text, *last) or _kind(text, *prev)   # the last line break; spaces after it keep its kind
            p = last[1]
            if p >= hi:
                break
        if (p, kind) in memo:
            p = memo[p, kind]
            break
        h = _HEADER_RE.match(text, p, hi)
        if h is None:
            break
        seen.append((p, kind))
        e = _value_end(kind).search(text, h.end(), min(hi, h.end() + _VALUE_MAX + _BREAK_MAX))
        if e is None or e.start() > h.end() + _VALUE_MAX:
            if e is not None or h.end() + _VALUE_MAX < hi:
                break   # a value over the limit: no armor line
            p = hi
            break
        p = e.start()
    for k in seen:
        memo[k] = p
    return p


def _skip(text: str, p: int, hi: int, most: int = 0) -> int:
    """The end of the separators at p, read token by token (a repeated group in one regex keeps state per
    repetition); -1 if `most` is given and they run longer."""
    lim = min(hi, p + most) if most else hi
    t = _SEP_TOKEN_RE.match(text, p, lim)
    while t is not None:
        p = t.end()
        t = _SEP_TOKEN_RE.match(text, p, lim)
    if most and p == lim < hi and _SEP_TOKEN_RE.match(text, p, hi) is not None:
        return -1
    return p


def _ends(text: str, p: int, hi: int) -> bool:
    """After the separators at p: the end, a `-----` line or a quote."""
    p = _skip(text, p, hi)
    return p >= hi or text.startswith("-----", p, hi) or text[p] in "\"'"


def _after(text: str, p: int, hi: int) -> bool:
    """What may follow the last line of a key: the end, a `-----` line, a quote, or a last short line."""
    q = _skip(text, p, hi, _GAP_MAX)
    m = None if q < 0 else _SHORT_RE.match(text, q, hi)
    return _ends(text, p if m is None else m.end(), hi)


def _line(text: str, p: int, hi: int, rx=_B64_RUN_RE):
    """The next key line after at most _GAP_MAX separators, or None."""
    q = _skip(text, p, hi, _GAP_MAX)
    return None if q < 0 else rx.match(text, q, hi)


def _material(text: str, p: int, hi: int, block: int = 0) -> bool:
    """Key material at p, after the lead of a BEGIN line: base64 lines of 64 characters, or of 8 or more before a
    line break (not a space or a `|`), all of one width but the first and the last, no line the same as the one
    before. Read whole lines until 64 characters or more (at most 127): at least 40, not all hex digits, with an
    upper and a lower case letter and a digit, `+` or `/`; a "/" in no more than one of 12 characters (a path has
    more); two or more lines under 64 hold a "+" or "/" or start as DER or OpenSSH (ids do not); the first bytes are
    those of a key (_starts_a_key). After the armor of an encrypted PEM key (`block`, its cipher block size:
    _encrypted) these three (the "/" rule, the rule for lines under 64 and the start) do not apply when the body
    is whole blocks of the cipher (_whole_blocks) or, for a body cut short, its characters look like random bytes
    (_random), and it is no DER structure or list of padded lines (_cipher). Other armor (Version:, Comment:)
    changes no rule: a PGP body starts with its packet.
    A line that ends in `=` padding is the last one.
    Under 64 characters, only the end, a `-----` line, a quote or a last short line may follow. A second line the
    same as the first is no key either. So a hash, a name, a path, ids, a table or prose after a header in a
    document is no key body (#252)."""
    first = _line(text, p, hi)
    if first is not None:
        again = _line(text, first.end(), hi)
        if again is not None and again.group() == first.group():
            return False    # the first line again: a list of the same path or id, no key
    got, width, lead = "", 0, p
    while len(got) < 64:
        c = _line(text, p, hi, _CHUNK_RE)
        n = 0 if c is None else len(c.group())
        if n < 8 or (n < 64 and _EOL_RE.match(text, c.end(), hi) is None):
            break
        if width and (n != width and not _after(text, c.end(), hi) and not (n == 64 and len(got) == width)
                      or got.endswith(c.group()) or got.endswith("=")):
            break   # key lines have one width (the first may be short, the last is), no line repeats the one before,
            # and padding ends the body: a list of digests (sha256 in base64, 44 characters each) is none
        got, p, width = got + c.group(), c.end(), n if n == 64 else width or n
    return (len(got) >= 40 and not _HEX.issuperset(got) and any(x.isupper() for x in got)
            and any(x.islower() for x in got) and any(x.isdigit() or x in "+/" for x in got)
            and (block and (_random(got) or _whole_blocks(text, lead, hi, block)) and _cipher(text, got, lead, hi)
                 or got.count("/") * 12 <= len(got)
                 and (width >= 64 or len(got) == width or "+" in got or "/" in got or got.startswith(("M", _OPENSSH)))
                 and _starts_a_key(got))
            and (len(got) >= 64 or _after(text, p, hi)))


def _cipher(text: str, got: str, p: int, hi: int) -> bool:
    """Whether a body after encrypted armor (its lines at p, `got` its first characters) can be cipher text: no padded
    key line (_lines_end) with a padded line of the same length after it (a list of digests, each in its own
    padding), and no DER SEQUENCE (a length of the supported subset: _der_length) whose first inner element is a
    SEQUENCE or an INTEGER, that starts no key and runs into the last line (a certificate, a public key or an RSA
    public key, whole or cut; the last line may be a word after the body). Gate B M1 rounds 11 and 12."""
    end = _lines_end(text, p, hi)
    r = _line(text, p, end)
    while r is not None and not r.group().endswith("="):
        r = _line(text, r.end(), end)
    after = None if r is None else _line(text, r.end(), hi)
    if after is not None and len(after.group()) == len(r.group()) and after.group().endswith("="):
        return False
    b = _head(got)
    at = _der_length(b, 1) if b[:1] == b"\x30" else None
    if at is None or b[at:at + 1] not in (b"\x30", b"\x02") or _starts_a_key(got):
        return True
    size = int.from_bytes(b[2:at], "big") if b[1] & 0x80 else b[1]
    return at + size < _body_bytes(text, p, hi)[2]   # it ends before the last line: no DER document


def _head(got: str) -> bytes:
    """The bytes of the first 32 characters of `got`, or none if they are no base64."""
    head = got[:32]
    try:
        return base64.b64decode(head[:len(head) // 4 * 4], validate=True)
    except ValueError:
        return b""


def _starts_a_key(got: str) -> bool:
    """The first bytes of a private key body: "openssh-key-v1"; an OpenPGP secret key or secret subkey packet (tag 5
    or 7, in the old or the new packet format); or a DER SEQUENCE with a canonical length and then the version 0 or 1
    (PKCS#1, PKCS#8, SEC1) or the SEQUENCE of a PKCS#5 or PKCS#12 encryption algorithm (an encrypted PKCS#8 key).
    Ids, base64 of text or JSON (a JWT), digests, certificates and public keys are none (round 10, #252)."""
    if got.startswith(_OPENSSH):
        return True
    b = _head(got)
    if len(b) < 6:
        return False
    if b[0] & 0x80:
        return _pgp_secret(b)
    at = _der_length(b, 1) if b[0] == 0x30 else None
    if at is None:
        return False
    if b[at:at + 3] in (b"\x02\x01\x00", b"\x02\x01\x01"):
        return True
    inner = _der_length(b, at + 1) if b[at:at + 1] == b"\x30" else None
    return inner is not None and b[inner:inner + 1] == b"\x06" and b[inner + 2:inner + 10] in _PBE_OIDS


def _pgp_secret(b: bytes) -> bool:
    """An OpenPGP secret key or secret subkey packet (tag 5 or 7): the old format (0x94-0x97, 0x9C-0x9F) with a length
    of 1, 2 or 4 bytes, or the new one (0xC5, 0xC7) with a full length; then the version 3 to 6 and a known public key
    algorithm after the creation time (and the days of a version 3 key). Random bytes pass in about 1 of 30,000."""
    t = b[0]
    if 0x94 <= t <= 0x97 or 0x9C <= t <= 0x9F:
        if t & 3 == 3:
            return False   # an indeterminate length: no key packet
        i = 1 + (1, 2, 4)[t & 3]
    elif t in (0xC5, 0xC7):
        n = b[1]
        if 224 <= n < 255:
            return False   # a partial length: no key packet
        i = 2 if n < 192 else 3 if n < 224 else 6
    else:
        return False
    v = b[i] if i < len(b) else 0
    at = i + (7 if v == 3 else 5)
    return 3 <= v <= 6 and at < len(b) and b[at] in _PGP_ALGOS


def _der_length(b: bytes, i: int):
    """The index after the DER length at b[i], for the supported DER length subset: the short form, or a long form of
    1 to 3 bytes in its shortest form; None for any other (a 4-byte length, an indefinite or a padded one)."""
    if i >= len(b):
        return None
    if b[i] < 0x80:
        return i + 1
    k = b[i] - 0x80
    if not 1 <= k <= 3 or i + 1 + k > len(b) or b[i + 1] == 0 or k == 1 and b[i + 1] < 0x80:
        return None
    return i + 1 + k


def _random(got: str) -> bool:
    """Base64 of random bytes, as the body of an encrypted key: about 40 % capital letters, 40 % small letters and
    15 % digits; at least one sixth capital and small letters and one 24th digits. 64 characters of random bytes miss
    it in about 0.15 % (measured: 200,000 samples). Then only _whole_blocks can take the body; a body cut short that
    misses both stays clear. Words joined to ids (ConfigurationFileLocationServer2) have fewer capitals and
    digits."""
    n = len(got)
    return (sum(x.isupper() for x in got) * 6 >= n and sum(x.islower() for x in got) * 6 >= n
            and sum(x.isdigit() for x in got) * 24 >= n)


def _encrypted(text: str, at: int, lead: int) -> int:
    """The cipher block size of an encrypted PEM key whose armor runs from `at` (the end of its BEGIN line) to
    `lead`: Proc-Type: 4,ENCRYPTED first, then DEK-Info with a known CBC cipher and an IV of one block in hex (no
    base64 character after it); 0 for any other armor (codex HIGH round 11)."""
    p = _skip(text, at, lead, _GAP_MAX)
    m = None if p < 0 else _PROC_RE.match(text, p, lead)
    p = -1 if m is None else _skip(text, m.end(), lead, _GAP_MAX)
    d = None if p < 0 else _DEK_RE.match(text, p, lead)
    if d is None:
        return 0
    n = 16 if _BLOCK16_RE.fullmatch(d.group(1)) else 8 if _BLOCK8_RE.fullmatch(d.group(1)) else 0
    return n if len(d.group(2)) == 2 * n else 0


def _whole_blocks(text: str, p: int, hi: int, block: int) -> bool:
    """Whether the key lines at p (_lines_end) decode to whole blocks of the cipher: the body of an encrypted PEM
    key, read once for its lead (_material_at). _material needs 40 characters: two blocks or more."""
    n, size, _ = _body_bytes(text, p, hi)
    return n > 0 and n % 4 == 0 and size % block == 0   # no lines: a list that repeats a line (_lines_end)


def _body_bytes(text: str, p: int, hi: int):
    """The number of characters of the key lines at p (_lines_end), the bytes they decode to and the bytes of all
    lines but the last."""
    end, q, n, last = _lines_end(text, p, hi), p, 0, ""
    while True:
        r = _line(text, q, end)
        if r is None:
            break
        last, q, n = r.group(), r.end(), n + len(r.group())
    return n, n // 4 * 3 - (len(last) - len(last.rstrip("="))), (n - len(last)) // 4 * 3


def _lines_end(text: str, p: int, hi: int, pgp: bool = False) -> int:
    """The end of the key lines of a key cut short, at p after its lead: lines of 64 or more, or of 8 or more before a
    line break, of one width (the first may be short before a line of 64; a shorter line is the last one, a longer one
    ends the key before it), then a last short line (before the end, or before a line break after key lines) and
    the checksum line of a PGP block. A line that came before in these lines (A, A or A, B, A, B) makes them a list
    of paths or ids: no key lines at all, as a key repeats no line. The same rules as _material, for every line; at
    most _GAP_MAX separators between two lines. A line that ends in `=` padding is the last one. The checksum line
    (and a short last line that starts with `=`) follows only in a PGP block (`pgp`, codex MEDIUM round 11)."""
    end, width, first_end, seen, padded = p, 0, 0, set(), False
    while True:
        r = _line(text, end, hi)
        if r is None:
            break
        line, n = r.group(), len(r.group())
        if n < 8 or (n < 64 and _EOL_RE.match(text, r.end(), hi) is None) or not line.strip("="):
            break
        if line in seen:
            return p
        if width and n != width and not (n == 64 and end == first_end):   # a short first line, then lines of 64
            if n < width:
                end, padded = r.end(), line.endswith("=")   # the last line is shorter; a longer one ends the key
            break
        seen.add(line)
        end, width = r.end(), n if n == 64 else width or n
        first_end = first_end or end
        if line.endswith("="):
            padded = True
            break
    if not padded:
        end = _last_line(text, end, hi, width, pgp)
    c = _line(text, end, hi, _CRC_RE) if pgp else None
    return c.end() if c is not None and (_ends(text, c.end(), hi) or _EOL_RE.match(text, c.end(), hi)) else end


def _last_line(text: str, end: int, hi: int, width: int, pgp: bool = False) -> int:
    """The end of a last short line after `end`: one with padding, or one before the end or before a line break
    after key lines; else `end`. Only in a PGP block may it start with `=` (its checksum line)."""
    m = _line(text, end, hi, _PAD_RE)
    if m is not None:
        return m.end()
    m = _line(text, end, hi, _SHORT_RE)
    if m is None or "=" in m.group()[1:] or _B64_RUN_RE.match(text, m.end(), hi) is not None \
            or not pgp and m.group().startswith("="):
        return end
    return m.end() if _ends(text, m.end(), hi) or (width and _EOL_RE.match(text, m.end(), hi)) else end


def _material_at(text: str, at: int, lead: int, hi: int, memo: dict) -> bool:
    """_material at the lead of the header that ends at `at`, once per lead, cipher block and end: many headers
    share one lead (armor lines between them), and the first run there is read once (codex H1 round 9)."""
    block = _encrypted(text, at, lead)
    key = ("m", lead, hi, block)
    got = memo.get(key)
    if got is None:
        got = memo[key] = _material(text, lead, hi, block)
    return got


def _split(text: str, pieces: list, quote: int, at: int, end: int) -> None:
    """Ends the last piece after its last `"` and starts a piece there, up to `end`: the next JSON string, whose leaf
    then gets the key at `at`. If the text before the BEGIN line makes that piece a placeholder (example, your_key),
    it is a piece of its own, so the check drops it and not the key (Gate B round 3, #252)."""
    a = pieces[-1][1] = quote + 1
    if text[a:at].strip() and looks_like_placeholder(text[a:end]) and not looks_like_placeholder(text[at:end]):
        pieces.append([a, at])
        a = at
    pieces.append([a, end])


def _joined(rx, text: str, lo: int, hi: int):
    """The regex's matches in text[lo:hi], cut into pieces at the BEGIN line of a next private key that has key
    material after it. The regex ends a body cut short at the next key's BEGIN line: from that line a piece goes on
    to the end of the regex's match from there, or over that key's lines when the regex matches nothing there, so
    another finding before it (a password between the keys) keeps the next key masked. A BEGIN line inside a match
    starts a piece only after a `"` (its own JSON string, see _split). So a list of BEGIN lines stays one finding.
    The union of the pieces holds the union of the regex's matches. Each BEGIN line is tried once, and the leads
    share one memo (_lead_end): linear in the text, beside the regex's own matches. Yields (start, end) pairs."""
    pieces: list = []
    memo: dict = {}
    pos = lo
    quote, scanned = -1, lo     # the last `"` in the last piece, read up to `scanned`; -1: none
    for m in rx.finditer(text, lo, hi):
        if pieces and m.start() < pieces[-1][1]:
            # a match from a BEGIN line inside a piece that the piece did not take over: it joins the piece, or after
            # a `"` it starts one there (its own JSON string)
            last = pieces[-1]
            if m.end() <= last[1]:
                continue
            q = text.rfind('"', max(scanned, last[0]), m.start())
            quote, scanned = (q if q >= 0 else quote), max(scanned, m.start())
            if quote >= 0:
                _split(text, pieces, quote, m.start(), m.end())
                quote = -1
            else:
                last[1] = m.end()
        else:
            yield from ((a, e) for a, e in pieces if e > a)
            pieces = [[m.start(), m.end()]]
            quote = -1
        while True:
            last = pieces[-1]
            h = _PRIVATE_RE.search(text, max(pos, last[0] + 1), last[1])
            if h is None:
                break
            q = text.rfind('"', max(scanned, last[0]), h.start())
            quote, scanned = (q if q >= 0 else quote), max(scanned, h.start())
            pos = h.end()
            at_end = h.end() == last[1]
            if not (at_end or quote >= 0):
                continue
            lead = _lead_end(text, h.end(), hi, memo)
            if not _material_at(text, h.end(), lead, hi, memo):
                continue
            nxt = rx.match(text, h.start(), hi)
            if nxt is not None:
                end = max(nxt.end(), last[1]) if at_end else last[1]
            elif at_end:    # a key cut short after the match: its key lines, which the body rules no longer take
                end = _lines_end(text, lead, hi, "PGP" in h.group().upper())   # once per text: no match follows
            else:
                end = last[1]
            if quote >= 0:
                _split(text, pieces, quote, h.start(), end)
            else:   # its own piece: a placeholder word in the lines of a cut key B drops B, not the key before it
                pieces.append([h.start(), end])
                last[1] = h.start()
            quote = -1
            if nxt is None:     # then none from a later BEGIN line either: [\s\S-] takes any text
                break
    yield from ((a, e) for a, e in pieces if e > a)


class _Judged:
    """A match of the regex as next reads it, ended at `end` (its field end in a record scan). Its group 0 stays
    the whole match, so core judges it as next judges that match: a placeholder word in the cut never drops it."""
    __slots__ = ("_m", "_end")

    def __init__(self, m, end: int) -> None:
        self._m, self._end = m, end

    def group(self, i: int = 0):
        return self._m.group(i)

    def start(self, i: int = 0) -> int:
        return self._m.start(i)

    def end(self, i: int = 0) -> int:
        return self._end if i == 0 else self._m.end(i)


class _Added:
    """A part of a piece that pem_added() gives: text[start:end]."""
    __slots__ = ("_text", "_start", "_end")

    def __init__(self, text: str, start: int, end: int) -> None:
        self._text, self._start, self._end = text, start, end

    def group(self, i: int = 0):
        return self._text[self._start:self._end] if i == 0 else None

    def start(self, i: int = 0) -> int:
        return self._start

    def end(self, i: int = 0) -> int:
        return self._end


# the (start, end) of each string of the JSON text of findings_by_leaf in layout json (json_leaves)
_JSON: contextvars.ContextVar = contextvars.ContextVar("maisecrets_pem_json", default=None)


@contextlib.contextmanager
def json_leaves(text: str, spans: list):
    """In this block a scan of `text` reads each of these strings as a field of a record (#252)."""
    token = _JSON.set((text, [a for a, _ in spans], [e for _, e in spans]))
    try:
        yield
    finally:
        _JSON.reset(token)


def in_record(text: str) -> bool:
    """Whether `text` is the text of a record scan: layout lines (text_index), or layout json (json_leaves)."""
    j = _JSON.get()
    return j is not None and j[0] is text or _in_record(text)


def field_end(text: str, pos: int) -> int:
    """The end of the field at `pos` of a record scan: in layout json the end of its string, else the start of the
    next field (text_index.field_end)."""
    j = _JSON.get()
    if j is None or j[0] is not text:
        return _field_end(text, pos)
    starts, ends = j[1], j[2]
    i = bisect.bisect_right(starts, pos) - 1
    if i >= 0 and pos < ends[i]:
        return ends[i]
    return starts[i + 1] if i + 1 < len(starts) else len(text)


# set in the late step of late_rules.added: the private-key rule then gives its added parts (pem_added)
ADD: contextvars.ContextVar = contextvars.ContextVar("maisecrets_pem_add", default=False)


@contextlib.contextmanager
def adding():
    """In this block the private-key rule gives the parts of pem_added(), not the matches of next."""
    token = ADD.set(True)
    try:
        yield
    finally:
        ADD.reset(token)


# in this block pem_matches gives the matches of next as they are: the scan of next_kept
_NEXT: contextvars.ContextVar = contextvars.ContextVar("maisecrets_pem_next", default=False)
# id(text) -> (text, the context of its scan, the starts of its matches that end at a field end as a header alone)
_BARE: dict = {}


def pem_matches(text: str, base):
    """The private-key matches of next: `base`, the matches of core's own regex path, each as it is. In a record
    scan a match that runs past the field it starts in ends at that field end (_Judged), and so hides no finding of
    a later field: its findings_by_leaf part is the same, and core judges it by the whole match (#252). A match
    whose part up to that end is a header alone (_bare) is noted for next_kept."""
    if _NEXT.get():
        yield from base
        return
    rec = in_record(text)
    for m in base:
        if rec and m.end() > m.start():
            fe = field_end(text, m.start())
            if m.end() > fe:
                if _bare(text, m.start(), fe):
                    _note_bare(text, m.start())
                m = _Judged(m, fe)
        yield m


def _bare(text: str, a: int, fe: int) -> bool:
    """Whether text[a:fe] holds only private BEGIN lines, their armor lines, separators and then no letter, digit,
    `+` or `/` (a closing quote): no character of a key."""
    memo: dict = {}
    while a < fe:
        h = _PRIVATE_RE.match(text, a, fe)
        if h is None:
            return _KEY_CHAR_RE.search(text, a, fe) is None
        a = _skip(text, _lead_end(text, h.end(), fe, memo), fe)
    return True


def _note_bare(text: str, start: int) -> None:
    got = _BARE.get(id(text))
    if got is None or got[0] is not text:
        if len(_BARE) > 8:
            _BARE.clear()   # notes that no entry point read: a few texts are kept, not every one
        got = _BARE[id(text)] = (text, contextvars.copy_context(), set())
    got[2].add(start)


def next_kept(text: str, hits: list, scan) -> list:
    """`hits` without each private-key hit of a match that ends at its field end as a header alone where next gave
    no private-key hit: a header alone in a field is a finding only where next found it (in layout json next
    dropped such a match for a hit of another rule in a later string, codex MEDIUM round 11). `scan()`, run once in
    the context of the scan, under the matches of next, gives the hits of next; past the deadline all stay."""
    got = _BARE.pop(id(text), None)
    if got is None or got[0] is not text:
        return hits
    bare = {m.start for m in hits if m.kind == "private-key" and m.start in got[2]}
    if not bare:
        return hits

    def run():
        token = _NEXT.set(True)
        try:
            return scan()
        finally:
            _NEXT.reset(token)
    from .deadline import ScanIncomplete
    try:
        bare -= {m.start for m in got[1].run(run) if m.kind == "private-key"}
    except ScanIncomplete:
        return hits
    return [m for m in hits if not (m.kind == "private-key" and m.start in bare)] if bare else hits


def _check() -> None:
    """Past the deadline of the scan, ScanIncomplete: between the traversals of the regex in the last step."""
    from . import deadline
    if deadline.passed():
        raise deadline.ScanIncomplete([])


def pem_added(regex, text: str):
    """The pieces of _joined, cut at each start and end of the regex's matches, so the judgement of core reads the
    new part alone. A piece that is a whole match of the regex comes only as one whole key (BEGIN, its END, no BEGIN
    between: a PGP block on one line, Gate B case 759) or with key material after one of its BEGIN lines: in the same
    text core judged that match (a k8s Secret under a private header, Gate B L1 round 10), and in a string of
    findings_by_leaf next read the match only as a part of the record (a document whose string holds a header and
    prose). late_rules.added keeps only the parts that no finding covers and that are not in a match of the regex that a
    finding overlaps (taken_out, #252)."""
    rx = regex._for(text) if hasattr(regex, "_for") else regex
    whole = {m.span() for m in rx.finditer(text)}
    cuts = sorted({x for s in whole for x in s})
    _check()
    for a, e in _joined(rx, text, 0, len(text)):
        _check()   # _keyed reads each body: the deadline between the pieces (codex final confirm H1)
        if (a, e) in whole and not _keyed(text, a, e) and not _WHOLE_KEY_RE.fullmatch(text, a, e):
            continue   # a whole match with no key material in it: core judged it, or next did not read it alone
        i = bisect.bisect_right(cuts, a)
        while a < e:
            c = cuts[i] if i < len(cuts) and cuts[i] < e else e
            yield _Added(text, a, c)
            a, i = c, i + 1


def _keyed(text: str, a: int, e: int) -> bool:
    """Whether key material follows a private BEGIN line in text[a:e], read up to e. The pieces do not overlap, and
    the leads of one piece share a memo: each line is read once."""
    memo: dict = {}
    for h in _PRIVATE_RE.finditer(text, a, e):
        if _material_at(text, h.end(), _lead_end(text, h.end(), e, memo), e, memo):
            return True
    return False


def keyed_value(text: str, a: int, e: int) -> bool:
    """Whether text[a:e] holds key material after a private BEGIN line, or is the body of the last one that starts
    in the 160 characters before a (a piece of the late key pass): such a value is no placeholder, whatever word its
    base64 holds (#254). The look back is bounded, so a text of many pieces costs linear time."""
    if _keyed(text, a, e):
        return True
    head = None
    for head in _PRIVATE_RE.finditer(text, max(0, a - 160), a):
        pass
    return head is not None and _keyed(text, head.start(), e)


def header_alone(value: str) -> bool:
    """Whether the string is a private BEGIN line alone (blank characters around it): the first string of a key
    written as a list of its lines (leaves._key_runs, #256)."""
    if len(value) > 200:   # a BEGIN line has at most 140 characters: a long string costs no copy
        return False
    v = value.strip()
    return len(v) <= 140 and bool(_PRIVATE_RE.fullmatch(v))


_B64_TOKEN_RE = _LazyRx(r"[A-Za-z0-9+/]+=*")


def _key_body(text: str, a: int, e: int) -> bool:
    """Whether the whole key text[a:e] holds the body of a key that _material cannot read (its lines joined with
    spaces): the header of an encrypted PEM key, or base64 words after the last word with a colon that start a key
    (_starts_a_key), and then the checksum word of a PGP block. So the body after `Comment: GPGTools -
    https://gpgtools.org` is read; after `Version: GnuPG v2` its value words are no key start. A k8s Secret between
    the lines (FP document 851) starts no key."""
    words = text[text.index("-----", a + 5) + 5:text.rindex("-----END", a, e)].split()
    if "Proc-Type:" in words and "4,ENCRYPTED" in words:
        return True
    i = max((j for j, w in enumerate(words) if ":" in w), default=-1)
    body = words[i + 1:]   # after an armor value that ends in a word with a colon (a URL)
    if body and body[-1].startswith("=") and len(body[-1]) <= 5:
        body = body[:-1]    # the checksum line of a PGP block
    got = "".join(body)
    return len(got) >= 64 and all(_B64_TOKEN_RE.fullmatch(w) for w in body) and _starts_a_key(got)


def taken_out(regex, text: str, hits: list, parts: list, rule_id: str) -> list:
    """`parts` without each part inside a match of the regex that a hit of another rule overlaps: next took that
    finding first and dropped the match, and that decision stays (a block of ids with an AWS key id between BEGIN
    and END lines is no key). The BEGIN line of a key whose lines go on past the match stays (a key after a key cut
    short and a password line). A match that a private-key finding overlaps (a key glued to the END line of the one
    before) or that its own checks dropped still gives its later key. A whole match that is one whole key with no
    key material for _material stays only where its body starts a key (_key_body: lines joined with spaces) or where
    a private-key hit starts before it and runs into it: there core dropped it for that hit (Gate B case 759).
    Elsewhere core judged it, or next did not read it alone (a k8s Secret between a BEGIN and an END line, Gate B L1
    and FP document 851). A match that is one whole key with key material is never taken: its parts that no hit
    covers stay. In a string of findings_by_leaf core judged the match of the record, which started in an earlier
    string, not this one (an IBAN in an armor line or the IV: Gate B M2 round 12)."""
    rx = regex._for(text) if hasattr(regex, "_for") else regex

    def runs(of):   # the runs that the hits cover, in order
        rs, re_ = [], []
        for a, b in sorted((m.start, m.end) for m in of):
            if rs and a <= re_[-1]:
                re_[-1] = max(re_[-1], b)
            else:
                rs.append(a)
                re_.append(b)
        return rs, re_

    def hit(rs, re_, a, b):
        i = bisect.bisect_right(re_, a)
        return i < len(rs) and rs[i] < b
    ks, ke = runs([m for m in hits if m.kind == rule_id])
    spans = [m.span() for m in rx.finditer(text)]
    _check()

    def dropped(a):   # a private-key hit starts before the match and runs into it: core dropped the match for it
        i = bisect.bisect_right(ks, a) - 1
        return i >= 0 and ks[i] < a < ke[i]
    whole, keyed = set(), set()
    for a, b in spans:   # _keyed reads each body: the deadline between the matches (codex final confirm H1)
        _check()
        if not _WHOLE_KEY_RE.fullmatch(text, a, b):
            continue
        if _keyed(text, a, b):
            keyed.add(a)
        elif not dropped(a) and not _key_body(text, a, b):
            whole.add(a)
    _check()
    parts = [p for p in parts if p.start not in whole]
    hs, he = runs([m for m in hits if m.kind != rule_id])
    taken = [(a, b) for a, b in spans if hit(hs, he, a, b) and a not in keyed]
    if not taken:
        return parts
    starts = [a for a, _ in taken]
    goes_on = {p.start for p in parts}   # a part that ends where the next one starts: its key runs past the match
    out = []
    for p in parts:
        j = bisect.bisect_right(starts, p.start) - 1
        if not (j >= 0 and p.end <= taken[j][1]) or p.end == taken[j][1] and p.end in goes_on:
            out.append(p)
    return out


def as_matcher(rule, matcher: str):
    """The rule with matcher regex: core's own path of next for pem_matches."""
    key = (id(rule), matcher)
    got = _CLONES.get(key)
    if got is None or got[0] is not rule:
        if len(_CLONES) > 16:
            _CLONES.clear()
        got = _CLONES[key] = (rule, dataclasses.replace(rule, matcher=matcher))
    return got[1]


_CLONES: dict = {}
