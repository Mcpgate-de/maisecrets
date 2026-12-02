"""Random provider tokens that the detector finds whole, for the tests that need a real-shaped token.

A random body can make a token that the detector drops by its body: a placeholder word at one end (fake, dummy,
example), or, before #138, "false" inside or "null" at the end (the global filter of the vendored rules). Each case
is about 1e-6 per token, so a test that draws a token at random fails by chance (#88: 11 real tokens of 12).
provider_token() draws until the detector finds the bare token whole with its provider rule in both channels.
"""
from __future__ import annotations

import secrets
import string
from typing import Callable

ALNUM = string.ascii_letters + string.digits

GITLAB_PAT = ("glp" + "at-", 20, "gitlab-pat")
GITHUB_PAT = ("gh" + "p_", 36, "github-pat")


def random_body(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def found_whole(token: str, rule: str) -> bool:
    """Whether the detector finds the bare token whole with the provider rule, in the prompt and in a tool result."""
    from maisecrets import detect
    return all(any(m.kind == rule and m.value == token for m in detect.scan(token, channel=channel))
               for channel in ("prompt", "tool"))


def provider_token(prefix: str, n: int, rule: str, body: Callable[[int], str] = random_body) -> str:
    """prefix + body(n), drawn again until found_whole(); after 100 draws the detector lost the rule, and the test
    fails with a sentence instead of a hang."""
    for _ in range(100):
        token = prefix + body(n)
        if found_whole(token, rule):
            return token
    raise AssertionError(f"the detector finds no bare {prefix} token with the rule {rule}")


def split_github_pat(lengths: tuple, part: Callable[[int], str] = random_body) -> list:
    """The parts of a GitHub token: "ghp_" + part(lengths[0]), then part(n) for each further length. The parts joined
    are a token that found_whole() finds; a test splits it by a slash or a dot."""
    for _ in range(100):
        parts = [GITHUB_PAT[0] + part(lengths[0])] + [part(n) for n in lengths[1:]]
        if found_whole("".join(parts), GITHUB_PAT[2]):
            return parts
    raise AssertionError("the detector finds no bare split GitHub token with the rule github-pat")


def gitlab_pat(n: int = 20, body: Callable[[int], str] = random_body) -> str:
    prefix, _, rule = GITLAB_PAT
    return provider_token(prefix, n, rule, body)


def github_pat(n: int = 36, body: Callable[[int], str] = random_body, prefix: str = GITHUB_PAT[0]) -> str:
    return provider_token(prefix, n, GITHUB_PAT[2], body)
