"""The corrections of Presidio's upstream patterns (core._load_presidio): each one applies only to the upstream text it
expects. Moved out of core.py, which the release tree limits in size."""
from __future__ import annotations

import re

from .value_checks import _IBAN_GROUP_SEP_UPSTREAM, PRESIDIO_GROUP_SEP

# the digits of a phone number after its +: a licence or passport pattern took them from the phone rule. A + right
# after a letter or a digit is a separator (EDIFACT segments), and a number after it stays a document number
PRESIDIO_NOT_AFTER_PLUS = {"us-license", "us-passport"}

# an IBAN after a subfield code of an MT940 bank statement export (`:86:...?31DE89...?32NAME`): Presidio's left
# boundary refuses a digit before the country code, so the counterparty IBAN reached the model. From a fork
# (danszymkowiak/maisecrets 8c943ee, Apache-2.0); the subfield code is `?` and two digits
_IBAN_LEFT = "(?<![A-Z0-9])"
PRESIDIO_LEFT_SUBFIELD = {"iban": "(?:(?<![A-Z0-9])|(?<=\\?[0-9]{2}))"}


# Presidio's card pattern takes the first digits 1, 3, 4, 5 and 6, so a Mastercard of the 2-series (2221 to 2720,
# issued since 2017) and a 15-digit JCB (2131) never reached the Luhn check. Benchmark V1, Mendeley: 681 such card
# numbers, all Luhn-valid, were covered only by chance, by the us-bank rule (2026-10-19). The first group takes those
# two ranges too; the correction applies only to the upstream text it expects.
_CARD_FIRST_UPSTREAM = r"((4\d{3})|(5[0-5]\d{2})|"
_AFTER_UUID = r"(?<![0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-)"
PRESIDIO_CARD_FIRST = {"credit-card": r"((4\d{3})|(5[0-5]\d{2})|(2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720))|(2131)|"}


# Presidio's IPv6 pattern refuses a colon before the address and a digit after a dot behind it, so `peer :<v6>`,
# `host=[x]:<v6>`, `<v6>.443` and `<v6>.53.1` (a port or a field after a dot, as tcpdump and some logs print it) left a
# routable address in the clear (ai-gateway #1764, comment 112503). A colon still may not follow a word character or
# another colon (`a:b::c` is no address after `a:`). Three dotted numbers behind it are an embedded IPv4, which the
# pattern IPv4_embedded takes whole: its prefix alone is no address (`::ffff:127.0.0.1`, as Node logs a client, gave
# the hit `::ffff:127` while the whole address is private; Opus review). The correction applies only to the upstream
# text it expects
_IPV6_LEFT_UPSTREAM, _IPV6_RIGHT_UPSTREAM = r"(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){7}", r"(?![\w:]|\.\d)"
_IPV6_LEFT = r"(?:(?<![\w:])|(?<=[^\w:]:)|(?<=^:))(?:(?:[0-9A-Fa-f]{1,4}:){7}"
_IPV4_UPSTREAM = r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]"
_IPV6_RIGHT = r"(?![\w:])(?!(?:\.\d{1,3}){3}(?!\d))"


def _label_consumed(regex: str) -> tuple[str, int]:
    """`(?<=LABEL)VALUE` as `(?i:LABEL)(VALUE)` and the number of the value group."""
    depth, i, in_class = 1, 4, False
    while depth:
        c = regex[i]
        if c == "\\":
            i += 1
        elif in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    label = regex[4:i - 1]   # Presidio matches with IGNORECASE: Claim number, CLAIM NUMBER
    return f"(?i:{label})({regex[i:]})", re.compile(label).groups + 1


def _presidio_regex(rec_id: str, regex: str) -> str:
    left = PRESIDIO_LEFT_SUBFIELD.get(rec_id)
    if left and regex.startswith(_IBAN_LEFT):
        regex = left + regex[len(_IBAN_LEFT):]
        sep = PRESIDIO_GROUP_SEP.get(rec_id)
        return regex.replace(_IBAN_GROUP_SEP_UPSTREAM, sep) if sep else regex
    first = PRESIDIO_CARD_FIRST.get(rec_id)
    if first and regex.count(_CARD_FIRST_UPSTREAM) == 1:
        # a Visa number of 19 digits (ISO/IEC 7812 allows 13, 16 and 19): Presidio's groups end at 17 digits, and
        # Mendeley's 2,081 such numbers (Luhn-valid, each after a card word) stayed in the clear (2026-10-20). It
        # keeps the rule's Luhn check and its card word: alone in a tool result the issuer check takes 16 digits only
        # never from the last group of a UUID: there the card pattern took its 12 hex digits and the first group of a
        # card right after it, Luhn refused that span, and the scan went on behind the card's start, so the card stayed
        # in the clear (ai-gateway #1764: "<UUID> 4508 …")
        return _AFTER_UUID + "(?:(?:" + regex.replace(_CARD_FIRST_UPSTREAM, first) + r")|\b4\d{18}\b)"
    if rec_id == "ip" and regex.startswith(_IPV4_UPSTREAM):
        # name@[<v4>] is the e-mail rule's address, which runs after this rule; any other @[ keeps the IP rule
        return r"(?!(?<=[\w.+-]@\[)(?:\d{1,3}\.){3}\d{1,3}\])" + regex
    if rec_id == "ip" and regex.startswith(_IPV6_LEFT_UPSTREAM) and regex.endswith(_IPV6_RIGHT_UPSTREAM):
        return _IPV6_LEFT + regex[len(_IPV6_LEFT_UPSTREAM):-len(_IPV6_RIGHT_UPSTREAM)] + _IPV6_RIGHT
    if rec_id in PRESIDIO_NOT_AFTER_PLUS:
        # a + after a letter or a digit is a field separator (EDIFACT: NAD+XX+<number>), not a phone number's
        return r"(?:(?<!\+)|(?<=[A-Za-z0-9]\+))(?:" + regex + ")"
    return regex
