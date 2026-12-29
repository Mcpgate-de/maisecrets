"""The hits of #284 put aside until an entry point (findings, findings_with, findings_by_leaf) has its finished result.

core and leaves import this module when the hooks load: it compiles no pattern and reads field_lines only when a call
collects hits (field_lines.admitted, leaves.admitted)."""

from __future__ import annotations

import contextvars
import dataclasses
import functools


class _Side:
    """The hits of #284 of one call of an entry point, put aside while every step of the release before runs: they
    enter none of them, also not the read of the LF copy (#253) or the rest of a password around a token (#262). The
    entry point admits them last, on its finished result (field_lines.admitted, leaves.admitted). `items`: per text,
    the hits of field_lines._lines_added (each once); `firm`: per text, the spans of findings_with that stay whole
    (None: it admits nothing); `later`: per object of findings_by_leaf, the hits of field_lines.record_added."""

    def __init__(self) -> None:
        self.items: dict = {}
        self.firm: dict = {}
        self.later: dict = {}

    def put(self, text: str, items: list) -> None:
        got = self.items.setdefault(text, {})
        for item in items:
            a, part, tails, m, lone = item
            got.setdefault((a, len(part), tails, m.kind, m.start, m.end, lone), item)


_SIDE = contextvars.ContextVar("maisecrets_284_side", default=None)


def _outermost(fields=True):
    """A new _Side for an entry point that no other one runs in (with `fields`), else None."""
    return _Side() if fields and _SIDE.get() is None else None


def for_findings(fn):
    """findings(): with fields, the hits of #284 are admitted after every step (field_lines.admitted)."""
    @functools.wraps(fn)
    def findings(text, channel="prompt", path="", *, fields=None, deadline=None):
        side = _outermost(fields)
        if side is None:
            return fn(text, channel, path, fields=fields, deadline=deadline)
        token = _SIDE.set(side)
        try:
            found = fn(text, channel, path, fields=fields, deadline=deadline)
        finally:
            _SIDE.reset(token)
        from .field_lines import admitted
        return admitted(text, found, side, fields, channel, path, deadline)
    return findings


def findings_with_side(detector, text: str, fields, again, channel: str, path: str, deadline):
    """findings_with(): the Result of again() with the hits of #284 admitted last, with the key parts and the rest of a
    password around a token as firm (keep_firm); None when another entry point collects them."""
    side = _outermost(fields)
    if side is None:
        return None
    token = _SIDE.set(side)
    try:
        res = again()
    finally:
        _SIDE.reset(token)
    firm = side.firm.get(text)
    if firm is None:
        return res
    from .field_lines import admitted
    return dataclasses.replace(res, findings=detector._run(admitted, text, res.findings, side, fields, channel, path,
                                                           deadline, firm))


def keep_firm(text: str, firm, status, deadline) -> None:
    """findings_with(): the spans that stay whole in the text's admission; after a name service that timed out, or
    past the deadline, none is admitted, as lone_after adds nothing then."""
    side = _SIDE.get()
    if side is not None:
        from . import core
        late = getattr(status, "reason", None) == "timeout" or core._deadline.passed(deadline)
        side.firm[text] = None if late else list(firm)


def for_leaves(fn):
    """findings_by_leaf(): the hits of #284 of its strings are admitted after every step (leaves.admitted)."""
    @functools.wraps(fn)
    def findings_by_leaf(detector, obj, channel="tool", layout="lines", *, numbers=False, label=None, **kwargs):
        side = _outermost()
        if side is None:
            return fn(detector, obj, channel, layout, numbers=numbers, label=label, **kwargs)
        token = _SIDE.set(side)
        try:
            found = fn(detector, obj, channel, layout, numbers=numbers, label=label, **kwargs)
        finally:
            _SIDE.reset(token)
        later = side.later.get(id(obj))
        if not later:
            return found
        from . import leaves
        return leaves.admitted(detector, obj, channel, numbers, found, later, kwargs)
    return findings_by_leaf


def put_later(obj, later: list) -> None:
    """findings_by_leaf: the hits of #284 of the first read of `obj` (field_lines.record_added), for for_leaves."""
    side = _SIDE.get()
    if side is not None and later:
        side.later.setdefault(id(obj), later)
