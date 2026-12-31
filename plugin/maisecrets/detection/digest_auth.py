"""The response of an HTTP Digest credential (RFC 7616 3.4) after an Authorization or Proxy-Authorization label: the
rule auth-scheme-digest-response (#282). The response is a hash of the password, so it opens an offline guess of it; the
nonce, cnonce, opaque, uri and username stay text.

The list is read parameter by parameter from the word Digest (also folded: a line break and a blank after the word). A
parameter name is a token of RFC 9110 (username*, an extension name). A response inside a quoted value
(uri="/x?response=..") is no parameter, and the list is read to its end after the response: a label inside a later
quoted value starts no list. The list ends at the end of its header or field: a line break that continues no header,
the closing quote of the value that holds the header (JSON, a quoted string), or a text that starts no parameter (a
second label). A folded line continues the list only with a comma before or after the break, so an indented log line
`response=<hex>` after a list is no parameter of it.

A quote of a parameter has the backslashes of its level: none in a header line, one in a JSON value, three in JSON
inside JSON, seven one level deeper (LEVELS); one with fewer ends the field. At level L a run of n backslashes before a
quote is h escaped backslashes of the header and the quote's own L when n = h * (L + 1) + L: the quote closes the
value when h is even (`"a\\\\"` ends with a backslash) and is a quote inside the value when h is odd. A value that
never closes (a line break, the end of the text or the end of the field comes first) ends its list, and a list after a
label inside it is read: the text is broken, and a hit is the safe side. Linear in the text: a value reads past a
quote only when the quote has more backslashes than its own, so at most four values (LEVELS) read past one place.

The response is 32, 40, 64 or 128 hex digits: MD5, SHA-1, SHA-256 or SHA-512-256, SHA-512. SHA-1 is no algorithm of
RFC 7616, but some servers send it, and the list after the label leaves no other reading. A shorter, longer or not hex
value is none. The filter words-not-token of the Bearer value does not apply: a hash has no words."""
from __future__ import annotations

from .lazy_regex import LazyRx as _LazyRx
from .own_rules import AUTH_LABEL

# a continued header line: a line break and a blank, also escaped in JSON text and in JSON inside JSON
_BREAK = r"(?:\r?\n|(?:\\{1,3}r)?\\{1,3}n)(?:[ \t]|\\{1,3}t)+"
_DIGEST_RE = _LazyRx(r"(?<![\w-])(?ai:digest)(?:[ \t]*" + _BREAK + r"|[ \t]+)")
# the label right before the word Digest, and the quote that opens the value
_LABEL_END_RE = _LazyRx(AUTH_LABEL + r"(\\?)([\"'`])?\Z")
_LOOKBACK = 96   # the longest label with its blanks: HTTP_PROXY_AUTHORIZATION, a HAR "value" key
_PARAM_RE = _LazyRx(r"([A-Za-z0-9!#$%&*+.^_|~-]+)[ \t]*=[ \t]*")
_QUOTE_RE = _LazyRx(r"(\\*)\"")
# a token value; a single quote inside it only before a token character (UTF-8''name of username*), so the quote that
# closes an outer value is not part of it
_TOKEN_RE = _LazyRx(r"(?:[^\s,\"'`\\]+|'+(?=[^\s,\"'`\\]))*")
# a comma, or a continued header line with a comma before or after the break
_SEP_RE = _LazyRx(r"[ \t]*(?:,[ \t]*(?:" + _BREAK + r")?|" + _BREAK + r",[ \t]*)")
_HEX_RE = _LazyRx(r"[0-9A-Fa-f]+")
HEX_LENGTHS = frozenset((32, 40, 64, 128))
LEVELS = (0, 1, 3, 7)   # the backslashes of a quote: a header line, JSON, JSON in JSON, one level deeper


class _Hit:
    """A match object of the response: group 0 and group 1 are the value."""
    __slots__ = ("_a", "_b", "_text")

    def __init__(self, text: str, a: int, b: int) -> None:
        self._text, self._a, self._b = text, a, b

    def group(self, i: int = 0) -> str:
        return self._text[self._a:self._b]

    def start(self, i: int = 0) -> int:
        return self._a

    def end(self, i: int = 0) -> int:
        return self._b


def matches(text: str):
    """The response of each Digest list after a label in the text."""
    done = 0
    for d in _DIGEST_RE.finditer(text):
        if d.start() < done:
            continue   # inside the list before: a quoted value, never a parameter
        label = _LABEL_END_RE.search(text, max(0, d.start() - _LOOKBACK), d.start())
        if label is None:
            continue
        quote = label.group(2)
        # the backslashes of a parameter's quote: 2n+1 inside a value quoted with n, unknown in a header line
        level = 2 * len(label.group(1)) + 1 if quote == '"' else 0 if quote else None
        span, done = _response(text, d.end(), level, -1 if quote != '"' else len(label.group(1)))
        if span is not None:
            yield _Hit(text, *span)


def _response(text: str, i: int, level, outer: int) -> tuple:
    """((start, end) of the response or None, the end of what was read) for the list that starts at i."""
    found = None
    while True:
        p = _PARAM_RE.match(text, i)
        if p is None:
            return found, i
        j = p.end()
        q = _QUOTE_RE.match(text, j)
        if q is not None:
            n = len(q.group(1))
            if level is None and n > outer:
                level = n
            if n != level or n not in LEVELS:
                return found, j   # the end of the field (fewer backslashes) or no parameter
            a = q.end()
            b, closed = _closing(text, a, level)
            if not closed:
                return found, a   # a value that never closes: a list inside it is read
            end = b + level + 1
        else:
            a, b = j, _TOKEN_RE.match(text, j).end()
            end = b
        if found is None and p.group(1).lower() == "response" and b - a in HEX_LENGTHS \
                and _HEX_RE.fullmatch(text, a, b) is not None:
            found = (a, b)
        s = _SEP_RE.match(text, end)
        if s is None:
            return found, end
        i = s.end()


def _closing(text: str, a: int, level: int) -> tuple:
    """(the start of the closing quote's own backslashes, True) for the value opened at a, or (where the read stopped,
    False): a line break, the end of the text or a quote with fewer backslashes (the end of the field) comes first."""
    step = level + 1
    pos = a
    while True:
        j = text.find('"', pos)
        nl = text.find("\n", pos, len(text) if j < 0 else j)
        if nl >= 0:
            return nl, False
        if j < 0:
            return len(text), False
        k = j
        while k > a and text[k - 1] == "\\":
            k -= 1
        n = j - k
        if n < level:
            return k, False
        if (n - level) % step == 0 and (n - level) // step % 2 == 0:
            return j - level, True
        pos = j + 1
