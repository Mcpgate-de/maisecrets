"""Placeholder tokens: key plus optional display part.

Form: ``⟦TYPE_cN⟧`` or ``⟦TYPE_cN:display⟧`` (U+27E6 / U+27E7, mask character
U+2022). The brackets and the mask were chosen by measurement against real
parsers: ``<…>`` vanishes in HTML and is a shell
redirection, ``[…]`` is a Jira link and a regex class, ``***`` is a regex
quantifier. ``⟦…⟧`` with ``•`` survives CommonMark, HTML, XHTML, URL query,
regex and SQL LIKE, and models copy it character by character.

The ``c`` marks a client-minted reference; a gateway mints ``⟦TYPE_N⟧`` without
it and never mints the ``c`` range, so the two never collide. Resolution
matches the KEY only; the display part is for humans and the model may drop
or change it. The earlier ``<TYPE_cN>`` form is still recognised for
rehydration, but never minted.
"""
from __future__ import annotations

import re

from .lazy_regex import LazyRx as _LazyRx

OPEN, CLOSE, MASK = "\u27e6", "\u27e7", "\u2022"
KEY_RE = r"(?P<type>[A-Z][A-Z0-9_]{0,39}?)_(?P<key>c\d{1,9})"   # digits capped like the gateway; IPV6_c1 too
REF_RE = re.compile(
    rf"(?:{OPEN}{KEY_RE}(?::(?P<display>[^{OPEN}{CLOSE}]{{0,80}}))?{CLOSE})"
    rf"|(?:<(?P<ltype>[A-Z][A-Z_]*?)_(?P<lkey>c\d{{1,9}})(?::(?P<ldisplay>[^<>]{{0,80}}))?>)"
)


def make_ref(type_: str, n: int, display: str | None = None) -> str:
    key = f"{type_}_c{n}"
    return f"{OPEN}{key}:{display}{CLOSE}" if display else f"{OPEN}{key}{CLOSE}"


def _key(m: re.Match) -> str:
    if m.group("type"):
        return f"{m.group('type')}_{m.group('key')}"
    return f"{m.group('ltype')}_{m.group('lkey')}"


def key_of(ref: str) -> str | None:
    m = REF_RE.fullmatch(ref)
    return _key(m) if m else None


def find_refs(text: str) -> list[tuple[str, int, int]]:
    """Return (key, start, end) for every placeholder in text, new or legacy form."""
    return [(_key(m), m.start(), m.end()) for m in REF_RE.finditer(text)]


ENTITY_OF_TYPE = {"EMAIL": "email", "PHONE": "phone", "CARD": "credit_card", "IBAN": "iban",
                  "IP": "ip_address", "IPV6": "ip_address_v6", "NAME": "person"}
_FREEMAIL: frozenset[str] | None = None


def freemail_domains() -> frozenset[str]:
    global _FREEMAIL
    if _FREEMAIL is None:
        from pathlib import Path
        path = Path(__file__).resolve().parent / "rules" / "freemail_domains.txt"
        lines = path.read_text(encoding="utf-8").splitlines()
        _FREEMAIL = frozenset(line.strip().lower() for line in lines if line.strip())
    return _FREEMAIL


_CSI_RE = _LazyRx(r"\x1b\[[0-?]*[ -/]*[@-~]")


def display_for(type_: str, value: str, level: str = "standard") -> str | None:
    """The display part, rendered by the gateway's own rules (pii_display.py, vendored).

    Same transformation on both sides, so the gateway recognises our display as a
    display. SECRET and the country-specific identifiers get no display.
    """
    from . import pii_display
    entity = ENTITY_OF_TYPE.get(type_)
    if entity is None:
        return None
    value = _CSI_RE.sub("", value)      # a colour code inside a value (grep --color): the display without it
    if any(c in "\x07\x1b" or 128 <= ord(c) < 160 for c in value):
        return None                     # a terminal command stays in the value (#213): no display, never a live one
    if type_ == "IP" and ":" in value:
        entity = "ip_address_v6"
    shown = pii_display.display(value, entity, level, freemail_domains())
    return shown or None


# ------------------------------------------------------------------------------------------- the detector --
# What the detector must know of this form (detect.References): the bodies are the ones detect.py had.
_DETECTOR_PATTERNS = {   # compiled at first use: a hook imports this module on every call (tests/test_hook_start.py)
    "cell": f"{OPEN}[A-Z][A-Z_]*_c\\d+(?::[^{CLOSE}\n]*)?{CLOSE}",
    "key after open": r"[A-Z][A-Z_]*_c\d+",
    "legacy in value": r"<[A-Z][A-Z_]*_c\d+>",
    # a gateway's Sensitive Reference (sref_client.SREF_RE, kept here so a hook does not import the client)
    "sref": (f"{OPEN}sref:(?P<kind>[A-Za-z0-9_-]{{1,32}}):(?P<id>[A-Za-z0-9_-]{{20,128}})"
             f"(?::[^{OPEN}{CLOSE}\r\n\u2028\u2029]{{1,256}})?{CLOSE}"),
}
_COMPILED: dict = {}
# the canonical references a gateway gave this session (sref_hooks.trust sets them for one tool result): only these
# are skipped. A reference that a command or a file printed itself is text, and a secret in its id is a finding
TRUSTED: set = set()


def trusted(m) -> bool:
    return f"{OPEN}sref:{m.group('kind')}:{m.group('id')}{CLOSE}" in TRUSTED


def whole_references(text: str, matches: list) -> list:
    """A hit in the kind or the id of a reference that no gateway gave this session takes the whole reference, with
    its brackets: a cut one left `⟦sref:secret:` and a placeholder with no closing bracket (field case 2026-11-22, a
    claude.ai connector that was not bound yet). The id stays masked: a server can wrap a secret in a reference."""
    if "sref:" not in text or not matches:
        return matches
    from dataclasses import replace
    spans = [(m.start(), m.end("id"), m.end()) for m in _rx("sref").finditer(text) if not trusted(m)]
    if not spans:
        return matches
    out: list = []
    for h in sorted(matches, key=lambda x: x.start):
        for a, id_end, b in spans:
            if h.start < id_end and a < h.end and not str(h.kind).startswith(("term:", "import:")):
                s, e = min(h.start, a), max(h.end, b)
                h = replace(h, start=s, end=e, value=text[s:e])
        if out and h.start < out[-1].end:          # two hits in one reference: one value
            last = out[-1]
            s, e = last.start, max(last.end, h.end)
            out[-1] = replace(last, end=e, value=text[s:e])
            continue
        out.append(h)
    return out


def _rx(name: str) -> re.Pattern:
    if name not in _COMPILED:
        _COMPILED[name] = re.compile(_DETECTOR_PATTERNS[name])
    return _COMPILED[name]


class MaisecretsReferences:
    """The new form with its optional display part, and the old angle form, for the detector (detect.References)."""

    def names_a_key(self, low: str) -> bool:
        return low.startswith((OPEN, "<")) and "_c" in low

    def key_spans(self, text: str) -> list:
        spans: list = []
        if OPEN in text:
            for _k, a, b in find_refs(text):
                # the bracket and the key only: a display text inside a placeholder (`:Jan Kowalski`) is text
                colon = text.find(":", a, b)
                spans += [(a, colon if colon >= 0 else b - 1), (b - 1, b)]
        return spans

    def cell_spans(self, text: str, a: int, b: int) -> list:
        return [(m.start(), m.end()) for m in _rx("cell").finditer(text, a, b)]

    def inside(self, text: str, pos: int) -> bool:
        return text.rfind(OPEN, 0, pos) > text.rfind(CLOSE, 0, pos)

    def hit_is_a_reference(self, text: str, start: int, secret: str) -> bool:
        # a hit in the kind or the id of a gateway's reference: the id looked like a token, and the mask broke the
        # reference (field case 2026-11-08, a Gmail result through the gateway). Its display part is text that a
        # forged reference can fill with a value, so a hit there stays a finding
        o = text.rfind(OPEN, 0, start + 1)
        if o >= 0 and text.startswith(OPEN + "sref:", o):
            m = _rx("sref").match(text, o)
            if m and start < m.end("id") and trusted(m):
                return True
        # the key alone, and only where it ends as a key does: `⟦EMAIL_c1<address>⟧` starts like a key, and its
        # address went to the model unmasked (the gateway found the same gap in its scrubber, 2026-11-02)
        key = _rx("key after open").match(secret)
        if text[max(0, start - 1):start] in ("<", OPEN) and key and key.end() == len(secret) \
                and text[start + key.end():start + key.end() + 1] in (":", CLOSE, ">"):
            return True
        return OPEN in secret or _rx("legacy in value").search(secret) is not None

    def has_marks(self, value: str) -> bool:
        return OPEN in value or CLOSE in value


REFERENCES = MaisecretsReferences()

