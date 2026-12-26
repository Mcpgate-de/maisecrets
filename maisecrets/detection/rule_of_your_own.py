"""user_rule, the stable way for a caller to make a rule of its own (moved from core.py, no change of
behaviour).

core.py imports this module, so core.user_rule and maisecrets.detection.user_rule stay the same function; it reads
core.py at call time.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .lazy_regex import LazyRx as _LazyRx

if TYPE_CHECKING:
    from .core import Rule


_USER_TYPE_RE = _LazyRx(r"[A-Z][A-Z0-9_]{0,40}")


def user_rule(id: str, type: str, pattern: str, keywords=(), secret_group: int = 0) -> Rule:
    """A rule of your own for Sources.user_rules: the stable way to make one (docs/DETECTION.md, "The API").

    `id` names the rule (it becomes `user:<id>`, so no rule of your own takes the name of a built-in one), `type` the
    placeholder type (SECRET, EMAIL, a name of your own in capitals), `pattern` a Python regex, `keywords` words of
    which one must be in the text before the regex runs (lower case, the cheap prefilter), and `secret_group` the
    group that holds the value (0: the whole match). A wrong argument raises ValueError. The Rule it returns is no
    stable type: its other fields belong to the detector and can change in any version."""
    from . import core
    if not isinstance(id, str) or not id or any(c.isspace() for c in id):
        raise ValueError("user_rule: id must be a word without spaces")
    if not isinstance(type, str) or not _USER_TYPE_RE.fullmatch(type):
        raise ValueError("user_rule: type must be capitals, digits and _ (SECRET, EMAIL, MY_TYPE)")
    try:
        groups = re.compile(pattern).groups
    except (re.error, TypeError) as e:
        raise ValueError(f"user_rule: the pattern does not compile ({e})") from None
    if not isinstance(secret_group, int) or isinstance(secret_group, bool) or not 0 <= secret_group <= groups:
        raise ValueError(f"user_rule: secret_group must be 0 to {groups}, the groups of the pattern")
    words = tuple(str(k).lower() for k in keywords)
    if any(not w for w in words):
        raise ValueError("user_rule: a keyword is empty")
    rid = id if id.startswith("user:") else "user:" + id
    return core.Rule(id=rid, type=type, regex=core._Lazy(pattern, 0), keywords=words, secret_group=secret_group)
