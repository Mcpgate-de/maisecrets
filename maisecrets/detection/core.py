"""Deterministic detection of secrets and PII in text.

Three rule sources, one scanner:

1. **betterleaks** (`rules/betterleaks.toml`, vendored, MIT, version in
   `rules/BETTERLEAKS_VERSION`): about 400 secret shapes with keywords and
   filters. Consumed as data; no betterleaks binary. The filters are Expr
   expressions, read by `rule_filter.py`; a rule whose filter is a program
   that module cannot read is left out. Refresh with
   `scripts/sync_betterleaks.py vX.Y.Z`. betterleaks is the successor of
   gitleaks.
2a. **Own secret rules** (`rules/own_secret_rules.json`, patterns derived from
   gitleaks v8.30.1, MIT): generic-api-key, to which the label filters below
   are tuned, and the token forms the betterleaks rules miss.
2. **Presidio** (`rules/presidio.json`, derived from Microsoft Presidio's
   pattern recognizers, MIT, version in `rules/PRESIDIO_VERSION`): country
   and generic PII shapes with scores and context words. Regions are
   opt-in (`pii_regions`, default `generic` + `de`). Checksum validators for
   the generic and the German types are ported in `value_checks.py`; the others keep
   their pattern score and need a context word. Refresh with
   `scripts/sync_presidio.py`.
3. **detect-secrets** (`rules/detect_secrets.json`, derived from Yelp
   detect-secrets' KeywordDetector and BasicAuthDetector, Apache-2.0, version
   in `rules/DETECT_SECRETS_VERSION`): credentials recognised by position
   (`password = …`, `api_key: "…"`, `user:pass@host`). Their heuristic
   filters (templated, indirect, sequential, dollar-prefixed) are ported.
4. **Own rules** (`OWN_RULES` in `own_rules.py`): what none of the three covers. Email
   stays ours (a bounded regex; the unbounded one took 11 s on an 80 KB
   dotted run), phone with a country code, `Bearer …` outside curl,
   `?api_key=…` in a URL, full-length GitLab runner and deploy tokens.

One detector, shared by every hook and every direction. Two detectors with
slightly different rules is how a redaction leaks.
"""

from __future__ import annotations

import bisect
import contextlib
import contextvars
import functools
import hashlib
import json
import re
import sys
import threading
import time
import warnings
from dataclasses import dataclass, field, replace as _replace
from pathlib import Path

from . import checksums
from . import public_values as _pv
from .card_shape import _card_shaped
from .lazy_regex import LazyRx as _LazyRx
from .keyword_tail import _KeywordTail, _HeadTail  # noqa: F401
from .export_cells import _EXPORT_DELIMITERS, _csv_cells, _export_column, _not_a_cell_value
from .presidio_regex import PRESIDIO_NOT_AFTER_PLUS, PRESIDIO_LEFT_SUBFIELD, PRESIDIO_CARD_FIRST  # noqa: F401
from .presidio_regex import _label_consumed, _presidio_regex
from . import deadline as _deadline
from . import osc_titles as _titles
from . import label_starts as _label_starts
from . import timing as _timing
from .deadline import ScanIncomplete  # noqa: F401  the library's name: maisecrets.detection.ScanIncomplete
from . import registry as _registry
from . import fields as _fields
from . import regions as _regions
from .label_number import LabelNumbers as _LabelNumbers
from .prefilter import NONE as _NO_PREFIX, any_keyword as _any_keyword, lacks_prefix as _lacks_prefix  # noqa: F401
from .prefilter import lacks_required as _lacks_required, response_rules as _response_rules
from . import prefilter as _prefilter
from .prefilter import prefix_line  # noqa: F401  detect.prefix_line
from .vendored_patches import (BETTERLEAKS_PATCHES, BETTERLEAKS_GLOBAL_FILTER_PATCHES, _VENDORED_END,  # noqa: F401
                               _SENTENCE_END, _patched, _patched_global_filter)
# The value checks, the own rules and the text index live in modules of their own, so that each file stays readable.
# The core imports each of their names: `core.<name>` stays the same object. A patch must go to the module that
# defines it.
from .text_index import (  # noqa: F401
    _NL_RE, _TEXT_INDEX, _text_index, _newlines, _line_start, _line_end, _positions, LABEL_RULES, KEYWORD_RULES,
    _TEST_PATH_RE, _REAL_VALUE_FILE_RE, _TEST_MARKER_RE, _TEST_METHOD_RE, _CLASS_LINE_RE, _TEST_CLASS_LINE_RE,
    _DIFF_FILE_RE, _GREP_PATH_RE, _TEST_LOOKBACK_LINES, is_test_path, in_test_code, field_start,
)
from .own_rules import (  # noqa: F401
    _CJK, _CJK_RANGES, _NOT_CJK_WORD, _CJK_CHAR_RE, _has_cjk, _without_cjk, _is_cjk, _PW_COMPOUND, _SENTENCE_VALUE,
    OWN_RULES, FALLBACK_RULES,
)
from .company_numbers import COMPANY_NUMBER_TYPES, _free_company_numbers  # noqa: F401
from .value_checks import _NESTED_TYPE_RE
from .value_checks import (  # noqa: F401
    RESERVED_WORD_RULES, is_reserved_word, reserved_word_spellings, unquoted_reserved_word, _unquoted_reserved_word,
    _a_version, _a_dotted_date_time, _LABEL_WORDS_TAIL_RE, _bitlocker_key_ok,
    _re2_to_python, _POSIX_CLASSES, shannon_entropy, ENTROPY_BY_ALPHABET, ENTROPY_BY_ALPHABET_RULES, _B62, _ALPHABETS,
    alphabet_of, _base64_of_text, _entropy_ok, _luhn_ok, IBAN_LENGTH, _iban_ok, _RESOLVER_IPS, _public_ip,
    _IBAN_GROUP_SEP_UPSTREAM, PRESIDIO_GROUP_SEP, token_count, digit_label, more_careful,
    _de_tax_id_ok, _de_social_security_ok, _de_health_insurance_ok, _de_lanr_ok, _de_vat_id_ok, _B64_PEM_PRIVATE_RE,
    _OPENSSH_MAGIC, _pem_body_ok, _B64_LINE_RE, _B64_PEM_STARTS, _b64_needles, _PRIVATE_KEY_NEEDLES, _PEM_END_RE,
    _pem_ended, _base64_wrapped_end, _base64_pem_ok, _pem_banner, _us_ssn_ok, _DS_TEMPLATED, _DS_INDIRECT,
    _DS_REFERENCE, _FORMAT_ONLY_RE, _SHORT_WORDS, _CAMEL_RE, _LABEL_SHAPE, _NAME_LABEL_RE, _GENERIC_TYPE, _VERSION_RE,
    _PART_TEMPLATE_RE, _SHELL_EXPANSION_RE, _ANCHOR_OR_TAG_RE, _PATH_IN_VALUE_RE, _ESCAPED_TAIL_RE, _SUBSCRIPT_RE,
    _GLOB_RE, _NUMBER_RE, _PRIVATE_NAME_RE, _EMAIL_VALUE_RE, _UUID_RE, _FIXTURE_WORD, _LEET, _deleet, _FIXTURE_PARTS,
    _names_itself, _IDENT_WORDS, _short_word, _LOWER_WORDS_RE, _MARKER_RE, _LABEL_NOT_A_VALUE_RE, _label_value_ok,
    _PROSE_LAST, _VERSION_PART_RE, _ALGORITHM_PARTS, _prose_word, _EXAMPLE_PASSWORD_RE, _PW_WORD_EXAMPLES,
    _example_password, _COMPOUND_PROSE_RE, _MD_ESCAPE_RE, _WORD_NUMBER_ANY_RE, _TICKET_ID_RE, _RULE_SIGNS_RE,
    _DIGEST_PREFIX_RE, _WORDS_RUN_RE, _keylike, _hex_of_text, _prose_key_value_ok, _LIST_NOT_A_KEY_RE,
    _PATH_SEGMENT_RE, _WORD_PART_RE, _VOWEL_RE, _word_shaped, _apikey_value_ok, _WORDS_FILE, _WORDS, _PW_TRANSLATIONS,
    _EXTRA_WORDS, _word_set, _WORDS_OK, _COVER_CACHE, _cover, _WORD_RUN_RE, _wordlike, _charset,
    _LITERAL_PLACEHOLDER_RE, _DOTTED_RE, _CLOSED_TEMPLATE_RE, _CAMEL_SPLIT_RE, _norm_label, _PW_LAST, _PW_LAST_OF,
    _PASS_NEG_PREV, _LABEL_NEG_WORDS, _sequential, _MEASURE_VALUE_RE, _ABBREVIATION_RE, _PATH_REFERENCE_RE,
    _ISO_DURATION_RE, _WORD_NUMBER_RE, _random_evidence, _is_sign, _case_flips, _scripts_mix, _random_letters,
    _pw_strong_evidence, _LIT_WRAP, _LIT_LABEL, _LIT_QUOTED, _LIT_FORMS, _LIT_SQL, _LIT_PS, _LIT_NOTE, _LIT_ENV_ENTRY,
    _LIT_TF, _LIT_BOUND, _BACKSLASH_ESCAPE_RE, _ESCAPED_CHAR, _unquote, _read_quoted, _SECRET_TAIL_RE, _WEAK_TAIL_RE,
    _WEAK_NEG_WORDS, _OTP_WORDS, _OTP_SEED_RE, _alphabet_size, _norm_entropy, _REGEX_LIKE_RE, _looks_like_regex,
    _pw_words_of, _COMMON_PAIRS, _common_pairs, reads_as_word, english_words, _Literal, LITERAL_RULES, _LITERAL_IDS,
    _env_key_ok, _laravel_key_ok, _config_key_value_ok, _random_hex, _RESERVED_MAIL_DOMAINS, _RESERVED_MAIL_TLDS,
    _reserved_domain, _SERVICE_MAILBOXES, _SYSTEM_USERS, PLACEHOLDER_VALUES, PLACEHOLDER_PARTS, _TEMPLATE_NAME,
    _PARTS, _PLACEHOLDER_PART_RE, looks_like_placeholder, _ssh_algorithm_name, _mail_shaped_id,
)
from .encoded_mail import (  # noqa: F401
    _ENCODED_MAIL_CONTEXT_RE, _ENCODED_MAIL_TO_RE, _encoded_mail_expected, _MAIL_COLUMN_RE, _OWNER_WORDS, _url_userinfo,
    _url_password,
    _OWNER_PAIRS, _OWNER_TAILS, _FILE_EXTENSIONS, _names_a_mail_column,
)
from .wordlists import words as _words, word_tuple as _word_tuple

RULES_DIR = Path(__file__).resolve().parent / "rules"

CHANNELS = ("prompt", "tool")


@dataclass(frozen=True)
class Match:
    kind: str      # rule id, e.g. "gitlab-pat" or "email"
    type: str      # placeholder type: SECRET, EMAIL, IBAN, CARD, IP, PHONE
    value: str     # the exact text to replace
    start: int
    end: int
    # the score of a model finding (a remote detector, Detector.findings_with); a deterministic finding has none
    score: float | None = field(default=None, compare=False, repr=False)
    # digits after a keyword: "credential", "unknown" or "count" (value_checks.digit_label, #169)
    label: str | None = field(default=None, compare=False, repr=False)

    def __repr__(self) -> str:
        # never the value: a caller that logs a hit must not write the secret (issue #39)
        score = "" if self.score is None else f", score={self.score!r}"
        return (f"Match(kind={self.kind!r}, type={self.type!r}, start={self.start!r}, end={self.end!r}, "
                f"length={len(self.value)}, value=<hidden>{score})")


class _Lazy:
    """A regex compiled on first use. Rule loading then costs a dict, not 265 compilations.

    A pattern with the class of CJK letters (_CJK) also has a form without it, for a text that holds no CJK letter:
    there the class matches nothing, and both forms find the same. The class made the compilation 5 to 8 times
    slower: 26 ms in each hook process for four rules (e-mail, phone, the two passwords in a sentence)."""
    __slots__ = ("pattern", "flags", "_rx", "_plain", "_plain_rx")

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self.pattern, self.flags, self._rx, self._plain_rx = pattern, flags, None, None
        self._plain = _without_cjk(pattern) if isinstance(pattern, str) and _CJK in pattern else None

    def _get(self) -> re.Pattern[str]:
        if self._rx is None:
            self._rx = re.compile(self.pattern, self.flags)
        return self._rx

    def _for(self, text: str) -> re.Pattern[str]:
        if self._plain is None or _has_cjk(text):
            return self._get()
        if self._plain_rx is None:
            self._plain_rx = re.compile(self._plain, self.flags)
        return self._plain_rx

    def finditer(self, text: str):
        return self._for(text).finditer(text)

    def search(self, text: str):
        return self._for(text).search(text)

    @property
    def groups(self) -> int:
        return self._get().groups


@dataclass(frozen=True)
class Rule:
    """One rule of the detector. A caller makes one with user_rule() and reads the ones of Detector.rules(); it has no
    stable constructor. Of its fields only id, type, keywords and secret_group are promised; the others belong to the
    detector and can change in any version (docs/DETECTION.md, "The API")."""
    id: str
    type: str
    regex: _Lazy
    keywords: tuple[str, ...] = ()
    entropy: float = 0.0
    secret_group: int = 0
    allow_regexes: tuple[tuple[re.Pattern[str], str], ...] = ()   # (pattern, target: secret|match|line)
    stopwords: tuple[str, ...] = ()
    validator: str | None = None
    score: float = 1.0                 # presidio pattern score; 1.0 = shape alone is enough
    context: tuple[str, ...] = ()      # presidio context words; a nearby one lifts a weak score
    require_context: bool = False      # weak shape: accept only with a context word nearby
    whole_match: bool = False          # presidio: the entity is the whole match, never a sub-group
    quote_group: int = 0               # detect-secrets: group of the optional opening quote
    drop: object = None                # betterleaks: the rule's filter and the global one; True drops the finding
    key: str = ""                      # unique, from maisecrets/detection/registry.py: `<source>:<id>`; set by rules()
    form: str = ""                     # keyword | label | shape (registry.form_of); set by rules()
    matcher: str = ""                  # regex | lines | windowed | curl | list | literal | seed (registry.matcher_of)
    filters: frozenset | None = None   # the named checks after a hit (registry.filters_of); set by rules()
    region: str = "generic"            # the country of a regional or Presidio rule, set by its loader
    phase: int = 0                     # registry.PHASES: 1 the built-in rules, 3 the rules of your own; set by rules()
    prefix: tuple = _NO_PREFIX         # the literal every match starts with (prefilter.py); set by rules()
    need: tuple = ()                   # prefilter.required_literals; set by rules()


# ----------------------------------------------------- value checks that read the detector --
# The other value checks are in value_checks.py. These stay here: they ask the detector of the scan (_det,
# _references, active_regions), which this module holds.
_PASSWORD_LABEL_RE = _LazyRx(r"(?i)pass|pwd|kennwort|passwort|mot de passe|contrase|senha|wachtwoord|haslo|has\u0142o"
                             r"|secret|geheim")
_WORD_ENDS = ("s", "es", "ed", "d", "ing", "er", "ers", "ion", "ions", "ation", "ly", "able", "ment")


def _dictionary_word(v: str) -> bool:
    """An English word of the word list, also with a common ending (resolver, configured, encryption)."""
    w = v.lower()
    words = english_words()
    if not words:
        return False
    return w in words or any(w.endswith(e) and (w[:-len(e)] in words or w[:-len(e)] + "e" in words)
                             for e in _WORD_ENDS if len(w) - len(e) >= 3)


def _ds_value_ok(v: str, min_len: int = 8) -> bool:
    """Port of detect-secrets' heuristic filters for keyword hits."""
    v = v.strip()
    if len(v) < min_len or len(v) > 256:
        return False
    if _DS_TEMPLATED.match(v) or _DS_INDIRECT.match(v):
        return False
    if v.startswith("-----BEGIN"):
        # the armour of a PEM block after a label (`Закрытый ключ: -----BEGIN …`, `password: -----BEGIN …`): the
        # private-key rule takes the whole block, and the cut value took its first ten characters instead
        return False
    if _GENERIC_TYPE.search(v):
        return False   # a generic type: Option<String>, Secret<String>
    if _VERSION_RE.fullmatch(v):
        return False   # a version pin: tokenizers==0.20.3 (requirements.txt, renovate.json)
    if _PART_TEMPLATE_RE.search(v) and not any(c.isdigit() for c in _PART_TEMPLATE_RE.sub("", v)):
        return False   # a template with a name in it: mcp_{user}, {body['transfer_id']}
    if _SHELL_EXPANSION_RE.fullmatch(v) or _PATH_IN_VALUE_RE.search(v):
        return False   # ${REDIS_PASSWORD:?…} cut after its name, a YAML anchor, a command with a path
    if not any(c.isdigit() for c in v) and _DS_REFERENCE.fullmatch(_ESCAPED_TAIL_RE.sub("", v).rstrip("})],;")):
        return False   # process.env.NOTION_CLIENT_SECRET,\n in a JSON string
    if _SUBSCRIPT_RE.fullmatch(v) or _NESTED_TYPE_RE.fullmatch(v) or _NUMBER_RE.fullmatch(v) or _GLOB_RE.search(v):
        return False   # list[str], 1_234_567, chatgpt_access_token:* (the ai-gateway repository, 2026-09-29)
    if not any(c.isdigit() for c in v) and _DS_REFERENCE.fullmatch(v.rstrip("})],;")):
        return False   # a reference before a closing bracket: no-check}
    if _PRIVATE_NAME_RE.fullmatch(v):
        return False   # a private name: security_token_cleanup = _cleanup_tokens
    if _EMAIL_VALUE_RE.fullmatch(v):
        return False   # an address after a label (user_tokens:<address>): the e-mail rule decides, not a secret
    if _names_itself(v):
        return False   # a value that names itself a password, a secret, a token or a test is a fixture
    if re.match(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?(?![\w])|\$\$\{?[A-Z_][A-Z0-9_]*\}?(?![\w])", v):
        return False   # a shell variable: $PASSWORD, ${DB_PASSWORD}; $$NAME in docker compose (upper case only)
    if "(" in v or ")" in v or "`" in v or "|" in v:
        return False   # a call, an expression or markdown (`re.compile(r"…`, "`/maisecrets:report` |"), not a value
    if not any(c.isalnum() for c in v):
        return False
    if "***" in v or "\u2022\u2022" in v:
        return False   # a mask as a prompt echoes it: "Password: *******" (Python standard library, 2026-09-29)
    if _FORMAT_ONLY_RE.fullmatch(v):
        return False   # a format string: token_range = "%d,%d-%d,%d:" (Python standard library, 2026-09-29)
    if v.count(" ") >= 2:
        return False   # a sentence or an i18n label ("Add API key"), not a value
    if " " in v and not any(c.isdigit() for c in v):
        return False   # two words of prose ("bad payload"), not a value
    if not any(c.isdigit() for c in v) and (_DS_REFERENCE.fullmatch(v) or (
            v.rstrip(";").endswith("!") and "." in v and _DS_REFERENCE.fullmatch(v.rstrip(";")[:-1]))):
        return False   # a reference: NAME_OF_SECRET, self._password, os.environ[, opts.password! (TypeScript)
    if not any(c.isdigit() for c in v) and _short_word(v):
        return False   # a type, a keyword of code or a camelCase identifier, at any length (settings, tokenValue)
    low = v.lower().rstrip(";")
    if low in {"password", "changeme", "placeholder", "example", "none", "null", "true", "false", "redacted"}:
        return False
    # sequential strings (abcdef…, 123456…) and one repeated character (********, xxxxxxxx);
    # two distinct characters after a label are a value (`password:asasasas…`, field report,
    # 2026-09-27: `<= 2` dropped it as filler)
    if len(set(low)) <= 1:
        return False
    if all(ord(low[i + 1]) - ord(low[i]) == 1 for i in range(len(low) - 1)):
        return False
    if _references().names_a_key(low):
        return False   # a reference of the caller's form, not a value
    return True


def _word_value_ok(v: str, min_len: int = 8, prose_punct: bool = False) -> bool:
    """A value after a label with no `=` or `:` (a CLI flag, Redis AUTH, netrc): as _ds_value_ok, and not letters
    only. Docs write `--password argument`, `AUTH LOGIN`, `--password PASSWORD`; a password of letters alone after such
    a label stays a gap, as it is after the colon forms below 8 characters. A marker a log wrote (`[REDACTED]`,
    `<pw>`, `{password}`) and a Windows path (a backslash) are no value (round 2 of 0.6.15). With prose_punct (the CLI
    flag in a typed sentence) the punctuation after a word is no part of it: "give --password explicitly?" is a
    question (Gate B of 0.6.15); after AUTH or in a netrc, `Sommerurlaub!` stays a value."""
    w = v.strip()
    if _MARKER_RE.fullmatch(w) or w[:1] in "[{<" or "\\" in w:   # the flag regex ends a value at ]: [REDACTED
        return False
    if not _label_value_ok(w):
        return False
    core = w.rstrip(".,;:!?)") if prose_punct else w
    return _ds_value_ok(v, min_len=min_len) and not core.isalpha()


def _prose_value_ok(v: str) -> bool:
    """`my password is <value>`: no word of a sentence. A letter and a digit must be in it, and a capital or a
    symbol beyond - _ .: `incorrect`, `base64-encoded`, `hunter2`, `valid.\\n@param` (an escaped line break in
    generated docs) are prose; the shapes `Aa9#aA9a` and `aAA%aAA9A` are values."""
    v = v.strip()
    return (_word_value_ok(v) and not _LOWER_WORDS_RE.fullmatch(v) and "\\" not in v and not _prose_word(v)
            and any(c.isdigit() for c in v) and any(c.isalpha() for c in v))


def _sentence_value_ok(v: str) -> bool:
    """A value after a password word and a copula (label-password-after-word): as the prose rule, no example of a weak
    password, and no participle after a name ("Das Passwort ist SHA256-gehasht")."""
    v = v.strip()
    # a Markdown escape before a sign (\*, \$) is no escaped line break of generated docs (valid.\n): judge the sign
    return (_prose_value_ok(_MD_ESCAPE_RE.sub("", v)) and not _example_password(v)
            and not _COMPOUND_PROSE_RE.fullmatch(v))


def _spaced_value_ok(v: str) -> bool:
    """A value after a password word and only a space, an arrow, a dash or a parenthesis (label-password-after-space):
    as after a copula, it starts with a letter or a digit, and it is no run of English words, no id and no rule.
    "Passwort SHA256-Hash", "password iPhone15", "password (PBE-3403)", "Passwort #1-Fehler" and "Passwort (Länge≥12)"
    are prose; a passphrase of English words or a value that starts with a sign needs a `:` or a copula here."""
    v = v.strip()
    return (_sentence_value_ok(v) and v[:1].isalnum() and not _TICKET_ID_RE.fullmatch(v)
            and not _WORD_NUMBER_ANY_RE.fullmatch(v) and not _RULE_SIGNS_RE.search(v) and _wordlike(v) < 0.6)


def _list_value_ok(v: str) -> bool:
    """A value in a list after a secret label (label-secret-list): hex of 16 or more with a letter and a digit, or 16
    or more characters that _keylike takes and that are not word-shaped. A path, a password hash, a name with a
    scheme, an address, a typed id, a digest with its algorithm and a filler are no key. Cheap
    checks first: this runs on each value of a list before the filters of scan()."""
    v = v.strip()
    if len(v) < 16 or " " in v or _LIST_NOT_A_KEY_RE.fullmatch(v) or _DIGEST_PREFIX_RE.match(v):
        return False
    if _PATH_SEGMENT_RE.search(v):   # projects/p/secrets/db, secret/data/app, /run/secrets/x
        return False
    if shannon_entropy(v) < 2.5:
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", v):
        ok = any(c.isdigit() for c in v) and any(c.isalpha() for c in v)
    else:
        ok = _keylike(v) and not _word_shaped(v)
    return ok and _ds_value_ok(v, min_len=16)


def _pw_label(toks: list) -> bool:
    if not toks:
        return False
    last = toks[-1].rstrip("0123456789") or toks[-1]
    if last not in _pw_words(_det()):
        return False
    if last in ("pass", "pw") and len(toks) > 1 and toks[-2] in _PASS_NEG_PREV:
        return False
    return not any(t in _LABEL_NEG_WORDS for t in toks[:-1])


def _pw_literal_ok(v: str, channel: str = "prompt") -> bool:
    """A password value: 4 to 64 characters, no word after undoing leet (or a word with a number and a sign), not
    digits only, 3 distinct characters or more, no run such as abcd, no placeholder, no space, no dotted reference, no
    fixture word (testpass), no version."""
    if not 4 <= len(v) <= 64 or any(c.isspace() for c in v) or _charset(v) == "digits" or len(set(v)) < 3:
        return False
    if v.lower() in _PW_TRANSLATIONS and v in (v.lower(), v.capitalize(), v.upper()):
        return False   # the word for password in another language: a locale value (SeNhA stays a hit, as in 0.6.16)
    if _sequential(v.lower()) or _LITERAL_PLACEHOLDER_RE.search(v) or _DOTTED_RE.fullmatch(v) or _names_itself(v):
        return False
    if _CLOSED_TEMPLATE_RE.search(v) or _looks_like_regex(v):
        return False   # a template of a format string or a pattern: f'pwd = "{pw}"', "password: {password}"
    if _VERSION_RE.fullmatch(v):
        return False   # a version: v1.2.3-rc1 (undoing leet makes it letters)
    if _PATH_REFERENCE_RE.fullmatch(v):
        return False   # a path or a reference: /run/secrets/db, ./secrets/pw.txt, C:\\keys\\db.pw, vault:…, file:///…
    if _wordlike(_deleet(v)) < 0.3:
        if not _WORDS_OK[0] and v.isalpha():
            return False   # without a word list, a value of letters only may be any word
        if channel == "tool":
            return _random_evidence(v, tool=True)   # a false hit in a tool result masks a value, it blocks no prompt
        return _random_evidence(v)
    # a password made of a word, a number and a sign: Sommer2024!, Herbst2025#, Welcome1! (the form people choose).
    # A word with a number alone (Winter2023, postgres15) stays text here; the keyword rules judge it. So does a name
    # joined by _ - . (ABC_123_DEF) and a reference with : / or \ (b64:!!notbase64, vault:db/pw1!)
    return (len(v) >= 8 and any(c.isalpha() for c in v) and any(c.isdigit() for c in v)
            and any(not c.isalnum() and c not in "_-." for c in v) and not any(c in ":/\\" for c in v)
            and _ds_value_ok(v))


def _key_literal_ok(v: str, lo: int, hi: int, words: float, entropy: float) -> bool:
    """A key after a secret or a weak label: ASCII, no space, no placeholder, few word letters, a high normalised
    entropy, and detect-secrets' filters (templates, references, sequences)."""
    if _looks_like_regex(v):
        return False
    if not lo <= len(v) <= hi or not v.isascii() or any(c.isspace() for c in v) or _LITERAL_PLACEHOLDER_RE.search(v):
        return False   # a key is ASCII: a value with § or an umlaut is a split test value or a word
    return _norm_entropy(v) >= entropy and _ds_value_ok(v, 4) and _wordlike(_deleet(v)) < words


def _pw_words(d: "Detector") -> frozenset:
    """The password label words of the detector's languages; a scan with a rule list of its own, before the
    detector's rules loaded, needs them too."""
    words = d._pw_last_on
    if words is None:
        with d._load_lock:
            if d._pw_last_on is None:
                d._label_class.clear()
                d._pw_last_on = _pw_words_of(active_regions().languages)
            words = d._pw_last_on
    return words


def _label_class(label: str) -> tuple:
    """(password label, secret label, weak label, OTP label, last word) of a label, computed once per label: a list of
    70,000 words reads each word as the label of the next one."""
    cache = _det()._label_class
    got = cache.get(label)
    if got is None:
        toks = _norm_label(label)
        full = "_".join(toks)
        before = toks[:-1]
        # an AWS signature or the key id in a SigV4 scope is no secret value of its own
        # (the session token, x-amz-security-token, is a secret: the rule label-aws-session-token takes it)
        amz = (full.startswith("x_amz") and full != "x_amz_security_token") or bool(
            toks and toks[-1] in ("credential", "signature"))
        named = bool(full) and not amz
        other = any(t in _LABEL_NEG_WORDS or t in _WEAK_NEG_WORDS for t in before)
        secret = named and bool(_SECRET_TAIL_RE.search(full)) and not other
        weak = named and bool(_WEAK_TAIL_RE.search(full)) and not other
        otp = named and bool(set(toks) & _OTP_WORDS)
        got = (_pw_label(toks), secret, weak, otp, toks[-1] if toks else "")
        if len(cache) > 50000:
            cache.clear()
        cache[label] = got
    return got


def _judge_literal(label: str, v: str, quoted: bool = True, channel: str = "prompt") -> str:
    """The rule a label and its literal value fall under, or ""."""
    pw, secret, weak, otp, last = _label_class(label)
    if pw and _pw_literal_ok(v, channel) and (last.rstrip("0123456789") != "pass" or _pw_strong_evidence(v)):
        return "label-pw-literal"
    if secret and _key_literal_ok(v, 8, 200, 0.3, 0.8):
        return "label-secret-literal"
    if (quoted and weak and _key_literal_ok(v, 12, 300, 0.2, 0.85) and not (len(v) == 64 and _charset(v) == "hex")
            and not (last == "key" and _charset(v) == "hex")):
        return "label-weak-key"
    if otp and _OTP_SEED_RE.fullmatch(v) and _wordlike(v) < 0.3:
        return "label-otp-seed"
    return ""


def _literal_hits(text: str, channel: str = "prompt") -> list:
    """(rule id, start of the label, start and end of the value) of each label and literal value of `text`, computed
    once per text and configuration for all the rules that read them: the label words follow the detector's
    languages, and its reference form decides which values are keys."""
    cache = _text_index(text)
    d = _det()
    key = ("literal", channel, d, d._generation, _pw_words(d))
    if key not in cache:
        hits = []
        pos = 0
        while True:
            m = _LIT_QUOTED.search(text, pos)
            if m is None:
                break
            a = m.end()
            q = m.group(2)
            lq = text[m.start(1) - 1:m.start(1)]
            if "," in text[m.end(1):m.start(2)] and not (lq in ("'", '"') and text[m.end(1):m.end(1) + 1] == lq):
                pos = m.start(2)   # f(password, "…"): the next argument; ("password", "…") is a pair of label and value
                continue
            # PowerShell escapes with a backtick in double quotes, after a $ label only: $pw = "…`"…"
            tick = q == '"' and m.group(1).startswith("$")
            end, closed = _read_quoted(text, a, q, backtick=tick)
            raw = text[a:end]
            # past a literal that is a value
            pos = end + 1 if closed else max(end, a)
            if closed and re.match(r"[ \t]*\+", text[end + 1:end + 40]):
                continue   # a string that + continues is an expression
            rid = _judge_literal(m.group(1), _unquote(raw, q, True, tick), quoted=True, channel=channel)
            if rid:
                hits.append((rid, m.start(), a, end))
            else:
                pos = a   # a literal that is no value may be a label itself: f("password", "…"), or hold a JSON text
        for n, (rx, gl, gv) in enumerate(_LIT_FORMS):
            for m in rx.finditer(text):
                rid = _judge_literal(m.group(gl), m.group(gv), quoted=n != 0, channel=channel)
                if rid:
                    hits.append((rid, m.start(), m.start(gv), m.end(gv)))
        # the label words of these forms are rare in a long text: their regexes run only where one stands (#129)
        for n, rx in enumerate(_LIT_NOTE):
            for m in _near_form(rx, text) if n else rx.finditer(text):
                if _judge_literal(m.group(1), m.group(2), quoted=False, channel=channel) == "label-pw-literal":
                    hits.append(("label-pw-literal", m.start(), m.start(2), m.end(2)))
        for m in _LIT_ENV_ENTRY.finditer(text):
            q = m.group(2)
            end, closed = _read_quoted(text, m.end(), q)
            rid = closed and _judge_literal(m.group(1), _unquote(text[m.end():end], q, True, False), quoted=True,
                                            channel=channel)
            if rid:
                hits.append((rid, m.start(), m.end(), end))
        for m in _near_form(_LIT_TF, text):
            end, closed = _read_quoted(text, m.end(), '"')
            rid = closed and _judge_literal(m.group(1), _unquote(text[m.end():end], '"', True, False), quoted=True,
                                            channel=channel)
            if rid:
                hits.append((rid, m.start(), m.end(), end))
        for rx, backslash in ((_LIT_SQL, True), (_LIT_PS, False)):
            for m in _near_form(rx, text):
                q = m.group(1)
                tick = not backslash and q == '"'
                end, _closed = _read_quoted(text, m.end(), q, backslash=backslash, backtick=tick)
                if _pw_literal_ok(_unquote(text[m.end():end], q, backslash, tick), channel):
                    hits.append(("label-pw-literal", m.start(), m.end(), end))
        hits.sort(key=lambda h: h[2])
        cache[key] = hits   # the tool channel takes more values
    return cache[key]


def _literal_matches(rule_id: str, text: str, channel: str = "prompt"):
    for rid, a, s, e in _literal_hits(text, channel):
        if rid == rule_id:
            yield _Literal(text, a, s, e)


VALIDATORS = {
    "random_hex": _random_hex,
    "ds_value": _ds_value_ok,
    "apikey_value": _apikey_value_ok,
    "word_value": _word_value_ok,
    "flag_value": lambda v: _word_value_ok(v, prose_punct=True),
    "glued_value": lambda v: _word_value_ok(v, min_len=6),
    "prose_value": _prose_value_ok,
    # a "!" at the end belongs to the password ("My password is <value>! (don't judge)") only when the value is one
    # without it: "The password is Hunter2!" stays the example of a weak password
    "prose_value_bang": lambda v: _prose_value_ok(v) and _prose_value_ok(v.rstrip("!")),
    "sentence_value": _sentence_value_ok,
    "spaced_value": _spaced_value_ok,
    "prose_key_value": _prose_key_value_ok,
    "config_key_value": _config_key_value_ok,
    "laravel_key": _laravel_key_ok,
    "de_tax_id": _de_tax_id_ok,
    "de_social_security": _de_social_security_ok,
    "de_social_security_spaced": lambda v: _de_social_security_ok(v.replace("\u00a0", " ")),
    "de_health_insurance": _de_health_insurance_ok,
    "de_lanr": _de_lanr_ok,
    "de_bsnr": lambda v: len(v.strip()) == 9 and v.strip().isdigit() and v.strip() != "000000000",
    "de_vat_id": _de_vat_id_ok,
    "luhn": lambda v: _luhn_ok(re.sub(r"\D", "", v)),
    "bitlocker_key": _bitlocker_key_ok,
    "iban": _iban_ok,
    "public_ip": _public_ip,
    "not_placeholder": lambda v: v.lower() not in {"placeholder", "changeme", "redacted", "example"}
    and not v.startswith("<"),
    # an IP literal (name@[<ip>]) is masked when the IP is public, also for a system mailbox: the IP names the host
    "person_email": lambda v: (_public_ip(re.sub(r"(?i)^ipv6:", "", v[v.index("@[") + 2:-1])) if "@[" in v
                               else v.split("@", 1)[0].strip('"').lower() not in _SYSTEM_USERS
                               and not _reserved_domain(v) and not _ssh_algorithm_name(v) and not _mail_shaped_id(v)),
    # name%40firma.de in a URL query, a form body or an access log: the same address, percent-encoded
    "person_email_encoded": lambda v: VALIDATORS["person_email"](v.replace("%40", "@").replace("\\u0040", "@")),
    "us_ssn": _us_ssn_ok,
    # checksums.py: ports of Presidio validators that were missing, the German document number, Switzerland, Austria
    # and the crypto wallet secrets
    "de_document": checksums.de_document_ok,
    "de_tax_id_spaced": lambda v: _de_tax_id_ok(re.sub(r"[ \u00a0]", "", v)),
    "pl_pesel": checksums.pl_pesel_ok,
    "es_nif": checksums.es_nif_ok,
    "es_nie": checksums.es_nie_ok,
    "us_npi": checksums.us_npi_ok,
    "se_organisationsnummer": checksums.se_organisationsnummer_ok,
    "uk_vehicle_registration": checksums.uk_vehicle_registration_ok,
    "uk_nhs": checksums.uk_nhs_ok,
    "us_aba": checksums.us_aba_ok,
    "it_fiscal_code": checksums.it_fiscal_code_ok,
    "ch_ahv": checksums.ch_ahv_ok,
    "ch_uid": checksums.ch_uid_ok,
    "at_uid": checksums.at_uid_ok,
    "at_social_security": checksums.at_social_security_ok,
    "wif": checksums.wif_ok,
    "xprv": checksums.xprv_ok,
    "discord_bot_token": checksums.discord_bot_token_ok,
    "base64_pem": _base64_pem_ok,
    # a token of a short public prefix (cio, oy2, AVNS_) whose body reads as words is an identifier
    "token_not_words": lambda v: _wordlike(v[3:]) < 0.5,
}


# ------------------------------------------------------------- rule loading --
# betterleaks rules left out: a filter that is a program (let bindings; rule_filter.Unsupported) would run without
# it, and maisecrets' own label rules cover these shapes (ds-keyword, url-query-secret, the email rule)
BETTERLEAKS_SKIP_UNSUPPORTED = True


def _load_own_secret_rules() -> list[Rule]:
    """maisecrets' own secret rules (rules/own_secret_rules.json; patterns derived from gitleaks v8.30.1, MIT), with
    their entropy and allowlists: generic-api-key, to which the keyword window (_WINDOWED) and the label filters of
    scan() are tuned, and the token forms the betterleaks rules miss (etsy, jfrog, a bare Fly.io token, a labelled
    Atlassian token, a legacy Vault token, …). They run after betterleaks, so they only fill its gaps."""
    cfg = json.loads((RULES_DIR / "own_secret_rules.json").read_text(encoding="utf-8"))
    rules: list[Rule] = []
    for r in cfg["rules"]:
        allow: list[tuple[re.Pattern[str], str]] = []
        stop: list[str] = []
        for al in r.get("allowlists", []) or []:
            # as in gitleaks: no regexTarget means the secret, "match" the whole match, "line" the line
            target = al.get("regexTarget", "secret")
            for arx in al.get("regexes", []) or []:
                allow.append((_Lazy(_re2_to_python(arx)), target))
            stop += [s.lower() for s in al.get("stopwords", []) or []]
        rules.append(Rule(
            id=r["id"], type="SECRET", regex=_Lazy(_re2_to_python(r["regex"])),
            keywords=tuple(k.lower() for k in r.get("keywords", []) or ()),
            entropy=float(r.get("entropy", 0) or 0), secret_group=int(r.get("secretGroup", 0) or 0),
            allow_regexes=tuple(allow), stopwords=tuple(stop),
        ))
    return rules


def betterleaks_config() -> dict:
    """rules/betterleaks.json: the same rules as betterleaks.toml, for a Python without tomllib; a test keeps the two
    equal. The directory version ships it as betterleaks.part1.json, part2, … instead, each under the size the
    directory reads, with the literal keys of a filter as their sha256 (scripts/build_release_tree.py)."""
    whole = RULES_DIR / "betterleaks.json"
    if whole.is_file():
        return json.loads(whole.read_text(encoding="utf-8"))
    cfg: dict = {}
    n = 1
    while (RULES_DIR / f"betterleaks.part{n}.json").is_file():
        part = json.loads((RULES_DIR / f"betterleaks.part{n}.json").read_text(encoding="utf-8"))
        rules = cfg.get("rules", []) + part.pop("rules", [])
        cfg = {**part, **cfg, "rules": rules}
        n += 1
    if n == 1:
        raise FileNotFoundError(whole)
    return cfg


def _load_betterleaks() -> list[Rule]:
    """The vendored betterleaks rules (rules/betterleaks.json, synced by scripts/sync_betterleaks.py). A rule with
    skipReport is a component that betterleaks never reports alone (a client id beside its secret); a rule without a
    regex matches by file path only. Each filter, and the global one, is read by rule_filter; a filter that module
    cannot read leaves its rule out."""
    from . import rule_filter
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")   # "possible nested set" in some regexes
        cfg = betterleaks_config()
        global_drop = rule_filter.compile_filter(_patched_global_filter(cfg["filter"])) if cfg.get("filter") else None
        rules: list[Rule] = []
        # 379 filters are 45 different texts: each text is read once. A filter is a pure function of its text, so the
        # rules with the same text share it (the parse of every filter was two thirds of rules(), 2026-10-16)
        read: dict = {}
        for r in cfg.get("rules", []):
            if "regex" not in r or r.get("skipReport"):
                continue
            r = _patched(r)
            if r is None:
                continue
            own = None
            if r.get("filter"):
                if r["filter"] not in read:
                    try:
                        read[r["filter"]] = rule_filter.compile_filter(r["filter"])
                    except rule_filter.Unsupported:
                        read[r["filter"]] = None
                own = read[r["filter"]]
                if own is None and BETTERLEAKS_SKIP_UNSUPPORTED:
                    continue
            drop = _combine_drops(own, global_drop)
            rules.append(Rule(
                id=r["id"], type="SECRET", regex=_Lazy(_re2_to_python(r["regex"])),
                keywords=tuple(k.lower() for k in r.get("keywords", []) or ()),
                secret_group=int(r.get("secretGroup", 0) or 0), drop=drop,
            ))
    return rules


def _combine_drops(*drops):
    live = [d for d in drops if d is not None]
    if not live:
        return None
    return lambda env: any(d(env) for d in live)


# entity -> placeholder type (short, stable); anything else keeps its entity name
ENTITY_TYPE = {"EMAIL_ADDRESS": "EMAIL", "IBAN_CODE": "IBAN", "CREDIT_CARD": "CARD",
               "IP_ADDRESS": "IP", "PHONE_NUMBER": "PHONE"}
# covered by OWN_RULES with bounded regexes and validators, or not PII worth a placeholder. The German ID card and
# passport are REGIONAL_RULES: Presidio reads the 9th character as an ICAO check digit over the first 8, but the card
# prints the 9-character number without its check digit (it stands in the machine-readable zone only), so 37 of 40
# real-shaped numbers and the number of the official specimen card were missed (survey of other detectors, 0.6.19).
# de-handelsregister: a company's register number, public in the Handelsregister and no personal data
# uk-postcode: a postcode alone identifies no one (a fork's bench, 2026-10-12: every hit was a false alarm); a street
# address with its postcode is personal.py's
PRESIDIO_SKIP = {"email", "url", "date", "mac-address", "uuid", "phone", "de-id-card", "de-passport",
                 "crypto", "de-handelsregister", "uk-postcode"}
# 2.2.365 (rulespec.presidio_patches has the reasons): own label rules cover the member and the tax id; the claim
# and prior authorization ids took any number after the word (474 false alarms on Mendeley val, #17)
PRESIDIO_SKIP |= {"us-health-insurance-member-id", "us-provider-tax-id", "us-claim-number",
                  "us-prior-authorization-number"}
# validator id per presidio recognizer id; a recognizer with a validator we did not port
# keeps its pattern score and is treated as weak (context required)
PRESIDIO_VALIDATOR = {"iban": "iban", "credit-card": "luhn", "ip": "public_ip",
                      "de-tax-id": "de_tax_id", "de-social-security": "de_social_security",
                      "de-health-insurance": "de_health_insurance", "de-lanr": "de_lanr",
                      "de-bsnr": "de_bsnr", "de-vat-id": "de_vat_id", "us-ssn": "us_ssn",
                      # 0.6.19: with the context word alone a value with a wrong check digit was a hit
                      "pl-pesel": "pl_pesel", "es-nif": "es_nif", "es-nie": "es_nie", "nhs": "uk_nhs",
                      "aba-routing": "us_aba", "it-fiscal-code": "it_fiscal_code",
                      # 0.6.24, from a fork (danszymkowiak/maisecrets d72ea2b, Apache-2.0): Presidio's own checks
                      "us-npi": "us_npi", "se-organisationsnummer": "se_organisationsnummer",
                      "uk-vehicle-registration": "uk_vehicle_registration"}
# shapes that are plain digit runs: even with a valid checksum, ask for a context word. The validators ported in
# 0.6.19 keep the context word they needed before: a check digit alone passes one value in 10 to 26
PRESIDIO_ALWAYS_CONTEXT = {"de-tax-id", "de-tax-number", "de-bsnr", "de-lanr", "de-plz", "de-kfz",
                           "de-fuehrerschein", "nhs", "aba-routing", "medical-license", "pl-pesel", "es-nif",
                           "es-nie", "it-fiscal-code", "us-npi", "se-organisationsnummer",
                           "uk-vehicle-registration"}
# A card number that passes Luhn is masked in a tool result without a card word nearby (0.6.24). Measured on the four
# labelled PII datasets: +340 card numbers, +49 false alarms (41 of them identifiers of structured financial messages
# in Gretel), CredData +2 false alarms; docs/BENCHMARKS.md. A typed prompt keeps the card word: a block there costs
# more than a mask. A documented test card stays text (rules/public_test_values.txt). From a fork
# (danszymkowiak/maisecrets 795b411, d5807ea, Apache-2.0)
CARD_ALONE_IN_TOOL = _prefilter.CARD_ALONE_IN_TOOL
# a Presidio pattern with no boundary: PESEL's eleven digits matched inside a longer digit run
PRESIDIO_DIGIT_BOUNDED = {"pl-pesel"}
# Presidio runs the `regex` package; these patterns start with a look-behind of variable width over their label
# ("claim number: "), which Python's `re` refuses (their other patterns have none). The label becomes a consumed
# group before the value, and the hit is the value group (2.2.365: the scan raised on every text and the whole suite
# went red)
PRESIDIO_LABEL_CONSUMED = frozenset({"us-prescription-number", "us-referral-number"})
# 2.2.365 patterns that fired on developer text next to a common context word: a code in the shape of an ID number
# (PA123456 near "auth", A1B2C3 near "zip"). The labelled forms of the same recognizers stay
PRESIDIO_SKIP_PATTERNS = frozenset({"ca-postal-code#1", "us-claim-number#1", "us-prescription-number#2",
                                    "us-prior-authorization-number#1", "us-referral-number#1"})
# context words that are ordinary words of a developer: `dfa` (a state machine), `registration` (a sign-up)
PRESIDIO_CONTEXT_DROP = {"ph-passport": ("dfa",), "za-license-plate": ("registration",)}
# single patterns that need a context word although their recognizer does not: DE and nine digits that pass the
# checksum are also FIX tags and XML identifiers; a real VAT ID stands next to USt-IdNr or VAT. The spaced form
# (de-vat-id#1) has a low score and needs its word already
PRESIDIO_PATTERN_CONTEXT = {"de-vat-id#0"}
# card words the vendored recognizer lacks: its words are English, so a card number after "Karte" in a German bank
# statement reached the model. The number must still pass Luhn. A short word that means something else in a
# neighbour language (kort: short in Danish and Dutch) stays out
PRESIDIO_EXTRA_CONTEXT = {
    # the context words of Presidio's US recognizers joined as a key spells them (driverLicense, passport_no lowered:
    # driverlicense, passportnumber), and the names of the document in the EU label languages of id-number-after-label
    "us-license": ("driverlicense", "driverslicense", "driverlicence", "driverslicence",
                   "licensenumber", "licenseno", "licencenumber", "dlnumber", "dlno",
                   "führerschein", "fuehrerschein", "fahrerlaubnis", "fahrerlaubnisnummer",
                   "permis de conduire", "rijbewijs", "körkort", "korkort", "patente di guida", "conducir", "condução"),
    "us-passport": ("passportnumber", "passportno", "passportnum", "passportid", "reisepass", "passnummer",
                    "reisepassnummer", "passeport", "pasaporte", "passaporte", "passaporto", "paspoort", "paszport"),
    "us-itin": ("itinnumber", "taxpayerid", "taxid", "taxidnumber"),
    # 2026-10-19, Benchmark V1: a CSV or JSON key `steuer_id` over a valid tax id; the checksum still decides
    # and the display name of a column, with a space (Metabase: "Steuer ID", ai-gateway #1795, 2026-11-08)
    "de-tax-id": ("steuer_id", "steuer_identifikationsnummer", "steuer-identifikationsnummer", "steuer_idnr",
                  "steuer id", "steuer idnr"),
    "credit-card": ("karte", "kreditkarte", "kartennummer", "kartennr", "debitkarte", "bankkarte", "ec-karte",
                    "girocard", "carte", "cartes", "carta", "tarjeta", "creditcard", "kaart", "cart\u00e3o", "karta",
                    # 0.6.24, review: the PAN of a payment log, a camelCase key, and the Nordic and Polish words
                    "pan", "cardnumber", "ccnum", "ccnumber", "karty", "kortnummer", "kaartnummer", "korttinumero",
                    "kreditkort", "kortnr"),
}
# A bare run of 8 to 17 digits with "account" or "bank" nearby (us-bank) also takes the dates of a finance document,
# written YYYYMMDD: Benchmark V1, Gretel, 1,435 of its false alarms. A window of 30 characters before the number took
# 3,447, but lost 681 card and 251 account numbers that only this rule found (Mendeley, Nemotron), so first only the
# date went; the label window below came after the card fix (docs/BENCHMARKS.md, "Rule changes measured with
# Benchmark V1")
PRESIDIO_NO_DATE = frozenset({"us-bank"})
# The label of a us-bank number stands before it, on its own line, within 60 characters ("the account number associated
# with this loan is ..."). Presidio's window (80 before, 40 after, across lines) also took a bare number whose line
# named no account: Benchmark V1, Gretel, 1,920 of its false alarms (5,607 to 3,687). It costs 73 of 9,051 account
# numbers in Nemotron, mostly table rows whose label is the header line above. 30 characters lost 251 there; across
# lines took 948 false alarms back for 25. It needs the card fix: before it, 681 Mendeley card numbers were found only
# by this rule (docs/BENCHMARKS.md, "Rule changes measured with Benchmark V1")
PRESIDIO_LABEL_BEFORE = {"us-bank": 60}
# A driver license written in hyphenated groups (Wisconsin A123-4567-8901-23, Illinois A123-4567-8901): Presidio's
# pattern ends at a word boundary, so it took the letter and the first digits and left the rest in the clear
# (Benchmark V1, Gretel dev: 114 licenses with 11 of 15 characters unmasked). The hit takes up to four following
# groups of digits when the token ends there
PRESIDIO_HYPHEN_TAIL = frozenset({"us-license#0"})
_HYPHEN_DIGITS_TAIL_RE = _LazyRx(r"(?:-\d{1,5}){1,4}(?![\w-])")
# A us-bank match is the whole number or nothing: `\b[0-9]{8,17}\b` took the ten digits after the hyphen of an account
# number written 482-3917265104, and that shorter hit won the overlap against the label rule that had the whole number,
# so three digits reached the model. Benchmark V1, Nemotron: 2,197 account numbers found only in part. The same for the
# digits of a driver license after a letter prefix (CL-4882019): the label rule had the whole certificate number
PRESIDIO_WHOLE_DIGIT_RUN = frozenset({"us-bank", "us-license#1"})
# A DEA certificate number has no word boundary in Presidio's pattern: it matched two letters and seven digits inside a
# longer license number and left the letters before and the digits after in the clear (Benchmark V2, Nemotron dev: 121
# medical licenses found in part). A validated hit takes the whole token of letters and digits around it
PRESIDIO_WHOLE_TOKEN = frozenset({"medical-license"})
# Presidio tags every US/UK/IN/AU/… recognizer as language "en", so language is the wrong
# switch: an Indian PAN rule produced 290 false positives in one German transcript. The
# switch is the REGION, derived from the recognizer id; "generic" is always on.
REGION_OF_ID = {"nhs": "uk", "aba-routing": "us", "medical-license": "us"}
DEFAULT_PII_REGIONS = ("generic",)   # without a config: the rules of no country

# country rules of our own (0.6.19): forms Presidio has no pattern for, and Switzerland and Austria, which it has no
# rules for. The design follows a fork of this project (Apache-2.0, see NOTICE). Each rule names its region; a rule
# with require_context needs one of its context words within 80 characters before or 40 after the value.
_DE_TAX_ID_CONTEXT = _word_tuple("id-numbers/de-tax-id-context")
_DE_ID_CARD_CONTEXT = _word_tuple("id-numbers/de-id-card-context")
_DE_PASSPORT_CONTEXT = _word_tuple("id-numbers/de-passport-context")
_CH_AHV_CONTEXT = _word_tuple("id-numbers/ch-ahv-context")
_AT_SV_CONTEXT = _word_tuple("id-numbers/at-social-security-context")
_VAT_CONTEXT = _word_tuple("id-numbers/vat-id-context")
_DOC = "CFGHJKLMNPRTVWXYZ"
REGIONAL_RULES: list = [
    # the German ID card and passport: 9 characters as printed on the card, or 10 with the ICAO check digit as in the
    # machine-readable zone. BSI TR-03123-2 v1.8.2, 3.2.1, and the BMI sheet "Die Dokumentennummer in deutschen
    # Ausweisen und Pässen" (2023-11-01): the consonants C F G H J K L M N P R T V W X Y Z and the digits (0 only before
    # 2021-11), the first a letter since 2023-11 (the specimens of 2010, 2019 and 2021 start with one too)
    {"id": "de-id-card", "region": "de", "type": "DE_ID_CARD", "validator": "de_document",
     "context": _DE_ID_CARD_CONTEXT, "require_context": True,
     "regex": rf"(?<![A-Za-z0-9])[{_DOC}][{_DOC}0-9]{{8}}[0-9]?(?![A-Za-z0-9])"},
    {"id": "de-passport", "region": "de", "type": "DE_PASSPORT", "validator": "de_document",
     "context": _DE_PASSPORT_CONTEXT, "require_context": True,
     "regex": rf"(?<![A-Za-z0-9])[{_DOC}][{_DOC}0-9]{{8}}[0-9]?(?![A-Za-z0-9])"},
    # the Steuer-ID as the tax office prints it, 2-3-3-3 digits; the 11 digits in one run are Presidio's de-tax-id
    {"id": "de-tax-id-spaced", "region": "de", "type": "DE_TAX_ID", "validator": "de_tax_id_spaced",
     "context": _DE_TAX_ID_CONTEXT, "require_context": True,
     "regex": r"(?<![\d.,/-])(?<!\d[ \u00a0])[1-9][0-9][ \u00a0][0-9]{3}[ \u00a0][0-9]{3}[ \u00a0][0-9]{3}"
              r"(?![0-9]|[ \u00a0][0-9])"},
    # the Rentenversicherungsnummer as the SV-Ausweis prints it: 2, 6 (birth date), 1 letter, 3, with spaces; the run
    # without spaces is Presidio's de-social-security, which needs no context word in the same date-checked form
    {"id": "de-social-security-spaced", "region": "de", "type": "DE_SOCIAL_SECURITY",
     "validator": "de_social_security_spaced",
     "regex": r"(?<![\w.,/-])[0-9]{2}[ \u00a0](?:0[1-9]|[12][0-9]|3[01]|5[1-9]|[67][0-9]|8[01])(?:0[1-9]|1[0-2])"
              r"[0-9]{2}[ \u00a0][A-Z][ \u00a0][0-9]{3}(?![\w])"},
    # Switzerland: the AHV/AVS number with its dots stands alone; the 13 digits without them need a context word
    {"id": "ch-ahv", "region": "ch", "type": "CH_AHV", "validator": "ch_ahv", "context": _CH_AHV_CONTEXT,
     "regex": r"(?<![\d.])756\.[0-9]{4}\.[0-9]{4}\.[0-9]{2}(?![0-9]|\.[0-9])"},
    {"id": "ch-ahv-digits", "region": "ch", "type": "CH_AHV", "validator": "ch_ahv", "context": _CH_AHV_CONTEXT,
     "require_context": True, "regex": r"(?<![\d.])756[0-9]{10}(?![0-9]|\.[0-9])"},
    # a company number is public in its register: like the German VAT ID, only next to a word that names it
    {"id": "ch-uid", "region": "ch", "type": "CH_UID", "validator": "ch_uid", "context": _VAT_CONTEXT,
     "require_context": True,
     "regex": r"(?<![\w-])CHE[- ]?[0-9]{3}\.?[0-9]{3}\.?[0-9]{3}(?:[ ]?(?:MWST|TVA|IVA))?(?![\w]|[.,][0-9])"},
    # Austria
    {"id": "at-uid", "region": "at", "type": "AT_UID", "validator": "at_uid", "context": _VAT_CONTEXT,
     "require_context": True, "regex": r"(?<![\w-])ATU[ ]?[0-9]{8}(?![\w])"},
    {"id": "at-social-security", "region": "at", "type": "AT_SOCIAL_SECURITY", "validator": "at_social_security",
     "context": _AT_SV_CONTEXT, "require_context": True,
     "regex": r"(?<![\d.,/-])[1-9][0-9]{3}[ \u00a0]?(?:0[1-9]|[12][0-9]|3[01])(?:0[1-9]|1[0-2])[0-9]{2}(?![0-9])"},
]


def _load_regional(regions: tuple[str, ...] = DEFAULT_PII_REGIONS) -> list[Rule]:
    return [Rule(id=d["id"], type=d["type"], regex=_Lazy(d["regex"]), validator=d["validator"],
                 context=tuple(d.get("context", ())), require_context=d.get("require_context", False),
                 whole_match=True, region=d["region"])
            for d in REGIONAL_RULES if d["region"] in regions]


def presidio_region(rec_id: str) -> str:
    if rec_id in REGION_OF_ID:
        return REGION_OF_ID[rec_id]
    head = rec_id.split("-", 1)[0]
    return head if len(head) == 2 and rec_id.count("-") >= 1 else "generic"


def _load_presidio(regions: tuple[str, ...] = DEFAULT_PII_REGIONS) -> list[Rule]:
    data = json.loads((RULES_DIR / "presidio.json").read_text(encoding="utf-8"))
    out: list[Rule] = []
    for rec in data["recognizers"]:
        region = presidio_region(rec["id"])     # once, here: the rule carries it from now on
        if rec["id"] in PRESIDIO_SKIP or region not in regions:
            continue
        validator = PRESIDIO_VALIDATOR.get(rec["id"])
        weak = rec["id"] in PRESIDIO_ALWAYS_CONTEXT or (rec["validator"] and validator is None)
        for i, pat in enumerate(rec["patterns"]):
            rule_id = rec["id"] if len(rec["patterns"]) == 1 else f"{rec['id']}#{i}"
            if rule_id in PRESIDIO_SKIP_PATTERNS:
                continue
            regex, group = _re2_to_python(pat["regex"]), 0
            if rec["id"] in PRESIDIO_LABEL_CONSUMED and regex.startswith("(?<="):
                regex, group = _label_consumed(regex)
            out.append(Rule(
                id=rule_id,
                type=ENTITY_TYPE.get(rec["entity"], rec["entity"]),
                regex=_Lazy(rf"(?<!\d)(?:{regex})(?!\d)" if rec["id"] in PRESIDIO_DIGIT_BOUNDED
                            else _presidio_regex(rec["id"], regex)),
                validator=validator, score=float(pat["score"]), secret_group=group,
                context=tuple(c.lower() for c in rec.get("context", [])
                              if c.lower() not in PRESIDIO_CONTEXT_DROP.get(rec["id"], ()))
                + PRESIDIO_EXTRA_CONTEXT.get(rec["id"], ()),
                require_context=weak or rule_id in PRESIDIO_PATTERN_CONTEXT,
                whole_match=not group, region=region,
            ))
    return out


# detect-secrets' denylist is English (plus Spanish contraseña). The labels it lacks, English
# ones such as `pass:` and `token:` and those of other languages such as `passwort:`, come from
# rules/labels/<language>.txt for each active label language (maisecrets/detection/regions.py).
# The two keyword rules whose quote is optional, and the group of that quote. Their value class
# runs to the end of the line, spaces included, and the whole span was then judged: a password
# followed by "and" and an address was rejected as prose, so the password reached the model
# (field report, 2026-09-27). An unquoted value ends at the first whitespace; only a quoted one
# holds spaces. A cut value that is one capitalised word ("secret: Developers, Webhooks, …",
# "a secret: PostToolUse must …", both in this repository) is the start of a sentence.
_DS_QUOTE_GROUP = {"ds-keyword-colon": 3, "ds-keyword-equal-signs": 4}
# the end of the label in the vendored colon rules, and the same with up to three spaces, tabs,
# no-break or narrow no-break spaces before the colon
_COLON_AFTER_LABEL = "([]\\'\"]{0,2})?:"
_COLON_AFTER_LABEL_SPACED = "([]\\'\"]{0,2})?[ \\t\u00a0\u202f]{0,3}:"
# and with a backslash before each quote: a JSON object inside a string, as a log line, an HTTP body in a test or a
# tool output shows it (`{\"password\":\"<value>\"}`). The label's quotes were no closer, so no value was read
# (Samsung CredData, line by line: 62 such credentials missed, 2026-10-12). The backslash before the value's opening
# quote is skipped only before a quote; the one before its closing quote is cut in scan()
_COLON_AFTER_LABEL_ESCAPED = "((?:\\\\?[]'\"]){0,2})?[ \\t\u00a0\u202f]{0,3}:"
_ESCAPABLE_COLON_RULES = ("ds-keyword-colon", "ds-keyword-colon-quotes-required")   # group 2: the label's quote
_COLON_THEN_QUOTE = (":\\s*([\\'\"`]?)", ":(\\s*)([\\'\"`])")
_ESCAPED_QUOTE_SKIP = "(?:\\\\(?=[\"']))?"
_WHITESPACE_RE = _LazyRx(r"\s")
_CAPITALISED_WORD_RE = _LazyRx(r"(?:[A-Z][a-z]+)+")
# the stops of a sentence after an unquoted value (the regex never ends a value on a comma)
_SENTENCE_STOP = ".;"
# rules whose value check is cheap and refuses most candidates: it runs before the checks of the code around a value
_VALIDATE_FIRST = frozenset({"label-password-after-word", "label-password-after-space", "label-password-apposition",
                             "label-password-for-is", "label-password-use-as", "label-password-words-is"})


def _load_detect_secrets(languages: tuple[str, ...] = ("en",)) -> list[Rule]:
    data = json.loads((RULES_DIR / "detect_secrets.json").read_text(encoding="utf-8"))
    from .regions import load_labels
    labels = [lab for lang in languages for lab in load_labels(lang)]
    # Chinese and Japanese write the fullwidth colon (密码：<value>, パスワード：<value>; Linux-PAM's zh_CN prompt is
    # 密码：). Only with one of them on: the rules of every other language stay as they were
    cjk = any(lang in _NO_SPACE_LANGUAGES for lang in languages)
    # every denylist word contains one of these; each label adds its own literal
    kws = tuple(sorted({"key", "pass", "pwd", "secret", "contrase"} | {lab.prefilter for lab in labels}))
    denylist = "|".join(data["denylist"])
    out: list[Rule] = []
    for r in data["rules"]:
        flags = re.IGNORECASE if r.get("ignorecase") else 0
        rx = _keyword_regex(r["regex"], denylist, labels, flags, cjk)
        if labels:
            rx = _LabelSubset(rx, labels, lambda labs, r=r, flags=flags: _keyword_regex(r["regex"], denylist, labs,
                                                                                         flags, cjk))
        out.append(Rule(id=r["id"], type="SECRET", regex=rx,
                        keywords=() if r["id"] == "ds-basic-auth" else kws,
                        secret_group=int(r["group"]), validator="ds_value",
                        quote_group=_DS_QUOTE_GROUP.get(r["id"], 0)))
    return out


def _keyword_regex(vendored: str, denylist: str, labels: list, flags: int, cjk: bool):
    """The regex of a vendored keyword rule with the label words of `labels` beside its denylist."""
    # the product's own name carries "secret": `/maisecrets:shortcut` was stored as a secret
    # named "shortcut" (field report, 2026-09-27); "mai" + keyword is never a label
    keywords = "(?<!mai)(" + "|".join([denylist] + [lab.regex for lab in labels]) + ")"
    regex = vendored.replace("(" + denylist + ")", keywords, 1)
    # the vendored value group must start with a word character, so `$+4jJzBixvQD9#`,
    # `@f6a-VtyEOYr!` and `-NA#C-X-gb4T%` were never values (2026-09-27); any first character
    # a character a password starts with may start one (not {, [, (, \\, /, <: code and paths), and
    # _ds_value_ok refuses a shell variable ($VAR, ${VAR}) as before
    regex = regex.replace("(?=\\w+)", "(?=[\\w!#$%&*+\\-@^~?.])")
    # French typography puts a space (often a no-break space) before the colon, and people type
    # `password : x` in every language; the vendored colon rules allowed none, so
    # `mot de passe : <value>` and `password : <value>` were no hit (2026-09-28)
    regex = regex.replace(_COLON_AFTER_LABEL, _COLON_AFTER_LABEL_SPACED, 1)

    if _COLON_AFTER_LABEL_SPACED in regex:
        regex = regex.replace(_COLON_AFTER_LABEL_SPACED, _COLON_AFTER_LABEL_ESCAPED, 1)
        for q in _COLON_THEN_QUOTE:   # the skip goes right before the group of the opening quote
            at = q.rindex("([")
            regex = regex.replace(q, q[:at] + _ESCAPED_QUOTE_SKIP + q[at:], 1)
        if cjk:
            regex = regex.replace(_COLON_AFTER_LABEL_ESCAPED, _COLON_AFTER_LABEL_ESCAPED[:-1] + "[:\uff1a]", 1)
    if regex.startswith(keywords + "\\w*") and len(regex) > len(keywords) + 3:
        return _KeywordTail(regex, keywords, denylist.split("|") + [lab.regex for lab in labels], flags)
    return _Lazy(regex, flags)


class _LabelSubset:
    """A keyword rule with the label words of every label language, matched with only the labels whose prefilter
    literal the text holds (the denylist always). A label matches only where its literal is, and no label has a group
    of its own, so the matches and their groups are those of the whole regex. With 19 languages the whole alternation
    made the keyword rules a third slower on a 1 MB text (2026-10-25). `pattern` and `flags` are those of the whole
    regex, so the ruleset digest stays the same."""
    __slots__ = ("_full", "_labels", "_build", "_find", "_cache", "pattern", "flags")

    def __init__(self, full, labels: list, build) -> None:
        self._full, self._labels, self._build = full, labels, build
        self.pattern, self.flags = full.pattern, full.flags
        self._find = None
        self._cache: dict = {}

    def _for(self, text: str):
        if self._find is None:
            self._find = re.compile("|".join(re.escape(p) for p in sorted({lab.prefilter for lab in self._labels},
                                                                          key=len, reverse=True)))
        low = _lower(text)
        # overlapping literals (pass, passe): each literal is looked for on its own where the alternation found one
        found = frozenset(lab.prefilter for lab in self._labels if lab.prefilter in low) \
            if self._find.search(low) else frozenset()
        rx = self._cache.get(found)
        if rx is None:
            if len(self._cache) > 512:
                self._cache.clear()
            rx = self._cache[found] = self._build([lab for lab in self._labels if lab.prefilter in found])
        return rx

    def finditer(self, text: str):
        return self._for(text).finditer(text)

    def search(self, text: str):
        return self._for(text).search(text)

    @property
    def groups(self) -> int:
        # no label has a group: the regex of the denylist alone has the groups of the whole, and compiling the whole
        # (a head per alternative) took 6 s of a hook's first scan
        rx = self._cache.get(frozenset())
        if rx is None:
            rx = self._cache[frozenset()] = self._build([])
        return rx.groups


def _load_prefixes() -> list[Rule]:
    """Bare token prefixes newer than the vendored rulesets: maisecrets/detection/rules/prefixes.txt, one
    per line `id  PREFIX  REST` or `id  regex` (prefix_line), extended by pull request. The whole match is the
    secret. The release tree for the directory ships the same rules as prefixes.json (scripts/build_release_tree.py),
    which is read when it is there."""
    shipped = RULES_DIR / "prefixes.json"
    if shipped.is_file():
        return [Rule(id=d["id"], type="SECRET", regex=_Lazy(d["regex"]))
                for d in json.loads(shipped.read_text(encoding="utf-8"))]
    out: list[Rule] = []
    for line in (RULES_DIR / "prefixes.txt").read_text(encoding="utf-8").splitlines():
        rule = prefix_line(line)
        if rule:
            out.append(Rule(id=rule[0], type="SECRET", regex=_Lazy(rule[1])))
    return out


def _load_literal(languages: tuple[str, ...] = ("en",)) -> list[Rule]:
    # the label words of the languages belong to the detector's snapshot: rules() sets them, not each list built
    # here (rule_specs and explain_allowed build one too)
    return [Rule(id=d["id"], type="SECRET", regex=_Lazy(r"(?!)()"), secret_group=1, keywords=d["keywords"])
            for d in LITERAL_RULES]


def _own_regex(d: dict, languages: tuple) -> str:
    """The regex of an own rule. A rule with `languages` takes the words of the label languages that are on; with
    none of its languages on it never matches."""
    want = d.get("languages")
    if not want:
        return d["regex"]
    if want is not True:
        return d["regex"] if any(lang in languages for lang in want) else r"(?!)()"
    langs = ("en",) + tuple(lang for lang in languages if lang != "en")
    words = [w for lang in langs if lang not in _NO_SPACE_LANGUAGES for w in _PW_WORDS_OF.get(lang, ())]
    # Chinese and Japanese write no space between words, so a word before the password word (我的密码, 新しいパスワード)
    # is a word character: their words take an alternative of their own with no word start. With neither language on
    # it never matches, and the rule is the one of the other languages
    cjk_words = [w for lang in langs if lang in _NO_SPACE_LANGUAGES for w in _PW_WORDS_OF.get(lang, ())]
    # a copula joins only the words of its own language (Finnish "on" after salasana, never "password on GitLab16");
    # a language whose people write the English word (Italian: "password è") joins it to the English words
    pairs, cjk_pairs = [], []
    for lang in langs:
        copulas = sorted(_PW_COPULAS_OF.get(lang, ()), key=lambda c: (-len(c), c))
        if copulas:
            own = _PW_WORDS_OF.get(lang) or _PW_WORDS_OF["en"]
            if lang in _NO_SPACE_LANGUAGES:   # 密码是<value>, パスワードは <value>: a space after the copula or none
                cjk_pairs.append("(?:" + "|".join(own) + r")[ \t]*(?:" + "|".join(copulas)
                                 + r")(?:[ \t]*[:\uff1a][ \t]*|[ \t]*)")
                continue
            gap = r"[ \t]*" if lang == "th" else r"(?![\w-])[ \t]+"   # Thai writes no space between words
            pairs.append("(?:" + "|".join(own) + ")" + gap + "(?:" + "|".join(copulas) + ")")
    return (d["regex"].replace("{words}", "|".join(words)).replace("{pairs}", "|".join(pairs))
            .replace("{cjk_words}", "|".join(cjk_words) or "(?!)")
            .replace("{cjk_pairs}", "|".join(cjk_pairs) or "(?!)"))


# the words for "password" per label language (rules/labels/<language>.txt names the same words for the keyword
# rules), and the words that join it to its value in a sentence ("ist", "est", "är"). Only words that name a password
# and nothing else: `pass`, `pw` and `pin` start ordinary sentences ("boarding pass LH4821X", "PIN 4821 der SIM")
_PW_WORDS_OF = {
    "en": (r"password", r"passwd", r"passphrase"),
    "de": (r"passwort", r"kennwort"),
    "es": (r"contrase(?:ñ|n)a", r"clave[ \t]+de[ \t]+acceso"),
    "fr": (r"mot[ \t]+de[ \t]+passe",),
    "pt": (r"senha", r"palavra[ -]passe"),
    "nl": (r"wachtwoord",),
    "pl": (r"has(?:ł|l)o",),
    "tr": (r"(?:ş|s)ifre", r"parola"),
    "nb": (r"passord(?:et)?",),
    "sv": (r"l(?:ö|o)senord(?:et)?",),
    "da": (r"adgangskoden?", r"kodeord(?:et)?"),
    "fi": (r"salasana",),
    "cs": (r"heslo",),
    "ko": (r"비밀번호(?:는|가)?", r"패스워드(?:는|가)?", r"암호(?:는|가)?"),
    "th": (r"รหัสผ่าน",),
    "ru": (r"пароль",),
    "zh": (r"密[码碼]",),
    "ja": (r"パスワード",),
}
_PW_COPULAS_OF = {
    "en": ("is", "was"), "de": ("ist", "lautet", "war"), "es": ("es", "era"), "fr": ("est", "était"),
    "it": ("è",), "pt": ("é", "era"), "nl": ("is", "was"), "pl": ("to", "jest"), "nb": ("er", "var"),
    "sv": ("är", "var"), "da": ("er", "var"), "fi": ("on", "oli"), "cs": ("je",), "th": ("คือ",),
    # Russian has no copula in the present tense: это (this is) and был (was) stand in its place; "пароль: <value>" and
    # "пароль — <value>" are the colon rules and label-password-after-space. Chinese 是, 为 and 為; Japanese は
    "ru": ("это", "был"), "zh": ("是", "为", "為"), "ja": ("は",),
}
# the label languages that write no space between words (the CJK alternatives of _own_regex)
_NO_SPACE_LANGUAGES = frozenset({"zh", "ja"})
# the characters beyond printable ASCII of the label words and signs: the label rules and literal forms routed through
# label_starts share one copy of a long text (a copy per alphabet cost 20 ms on 1 MB)
_LABEL_CHARS = frozenset("\t\u2013\u2014\u2192").union(
    c for t in (_PW_WORDS_OF, _PW_COPULAS_OF) for ws in t.values() for w in ws for c in w if not c.isascii())


def _load_own(languages: tuple = ("en",)) -> list[Rule]:
    return [Rule(id=d["id"], type=d["type"], regex=_Lazy(_own_regex(d, languages)),
                 secret_group=d.get("secret_group", 0), validator=d.get("validator"),
                 context=tuple(d.get("context", ())), require_context=d.get("require_context", False))
            for d in OWN_RULES] + _load_prefixes()


def _user_rules() -> list[Rule]:
    """The rules of the person's folders (maisecrets/user_rules.py). A rule that fails a check is quarantined there;
    anything else that fails leaves them out, never the built-in rules."""
    try:
        return list(_sources().user_rules())
    except Exception:  # noqa: BLE001 - rules of your own are an addition; they never stop a hook
        return []


def _rule_sources(active) -> list:
    """(source, rules) of every rule list source, in the order of registry.BANDS."""
    own = _load_own(active.languages)
    n_own = len(OWN_RULES)
    return [
        ("own-secret", [r for r in own[:n_own] if r.type == "SECRET"]),
        ("prefixes", own[n_own:]),
        ("detect-secrets", _load_detect_secrets(active.languages)),
        ("betterleaks", _load_betterleaks()),
        ("own-json", _load_own_secret_rules()),
        ("fallback", [Rule(id=d["id"], type=d["type"], regex=_Lazy(d["regex"]), secret_group=d.get("secret_group", 0),
                           validator=d.get("validator")) for d in FALLBACK_RULES]),
        ("regional", _load_regional(active.regions)),
        ("presidio", _load_presidio(active.regions)),
        ("own-pii", [r for r in own[:n_own] if r.type != "SECRET"]),
        ("literal", _load_literal(active.languages)),
        ("user", _user_rules()),
    ]


def _ranked(active) -> list:
    """(priority, rule) of every rule, sorted by priority = (phase, band, seq) (maisecrets/detection/registry.py)."""
    from .registry import BANDS, PHASES, filters_of, form_of, key_of, matcher_of
    from .prefilter import leading_literal, required_literals
    rules_phase, user_phase = PHASES["rules"], PHASES["user"]
    out = []
    for source, rs in _rule_sources(active):
        phase, band = (user_phase if source == "user" else rules_phase), BANDS[source]
        for seq, r in enumerate(rs):
            object.__setattr__(r, "key", key_of(source, r.id))   # fields of the frozen rule, set once at load
            object.__setattr__(r, "form", form_of(r.id))
            object.__setattr__(r, "matcher", matcher_of(r.id, source))
            object.__setattr__(r, "filters", filters_of(r.id))
            object.__setattr__(r, "phase", phase)
            object.__setattr__(r, "prefix", leading_literal(r.regex, r.matcher, r.keywords, source))
            object.__setattr__(r, "need", required_literals(r, source))
            out.append(((phase, band, seq), r))
    out.sort(key=lambda x: x[0])
    return out


def rule_specs(active=None) -> list:
    """(spec, rule) for each rule of every source, sorted by priority (maisecrets/detection/registry.py). The allow
    list is not
    applied here: `maisecrets rules list` shows a switched-off rule too."""
    from . import registry
    active = active or active_regions()
    languages = ",".join(active.languages)
    source_of = {band: source for source, band in registry.BANDS.items()}
    upstream = _upstream_rules()
    patches = {"detect-secrets": registry.DETECT_SECRETS_PATCHES,
               "betterleaks": registry.betterleaks_patches(BETTERLEAKS_PATCHES, registry.patched_upstream(RULES_DIR)),
               "presidio": registry.presidio_patches(_this_module())}
    out = []
    for (_, band, seq), r in _ranked(active):    # the same rules, marked the same way, as rules() takes them
        source = source_of[band]
        out.append((registry.make(source, r.id, r.type, seq, region=r.region, channel=registry.CHANNEL[source],
                                  language=languages if source in ("detect-secrets", "literal") else "",
                                  upstream=upstream.get((source, r.id.split("#", 1)[0])),
                                  patches=_patches_of(source, r.id, patches)), r))
    return out


def pass_specs() -> list:
    """The specs of the passes outside the rule list (registry.pass_specs): the password export and the personal-data
    rules of maisecrets/detection/personal.py, when this copy of the detector has it."""
    try:
        from . import personal
    except ImportError:
        personal = None
    if personal is None:
        return _registry.pass_specs(EXPORT_RULE, "SECRET", (), frozenset(), {})
    p = personal
    return _registry.pass_specs(EXPORT_RULE, "SECRET", tuple(p.RULE_IDS), p.PROMPT_RULES, p.TYPES,
                                regions=p.REGIONS, needs=p.NEEDS)


def _patches_of(source: str, rule_id: str, patches: dict) -> tuple:
    if source == "detect-secrets":
        return tuple(p for p in patches["detect-secrets"] if p.rule_key in ("detect-secrets:*", "detect-secrets:"
                                                                              + rule_id))
    if source == "betterleaks":
        return patches["betterleaks"].get(rule_id, ())
    if source == "presidio":
        return patches["presidio"].get(rule_id.split("#", 1)[0], ()) + (
            patches["presidio"].get(rule_id, ()) if "#" in rule_id else ())
    return ()


def _this_module():
    return sys.modules[__name__]


def _upstream_rules() -> dict:
    """{(source, upstream id): registry.Upstream} of the vendored rule files, for rule_specs() only: no hook reads
    them."""
    from .registry import Upstream, canonical_sha256

    def version(name: str) -> str:
        try:
            return (RULES_DIR / name).read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    out = {}
    for source, file, key, ver, lic in (("betterleaks", "betterleaks.json", "rules", "BETTERLEAKS_VERSION",
                                         "LICENSE-betterleaks"),
                                        ("detect-secrets", "detect_secrets.json", "rules", "DETECT_SECRETS_VERSION",
                                         "LICENSE-detect-secrets"),
                                        ("presidio", "presidio.json", "recognizers", "PRESIDIO_VERSION",
                                         "LICENSE-presidio")):
        v = version(ver)
        cfg = betterleaks_config() if file == "betterleaks.json" else json.loads((RULES_DIR / file).read_text(
            encoding="utf-8"))
        for r in cfg[key]:
            if "id" in r:
                out[(source, r["id"])] = Upstream(source, v, r["id"], canonical_sha256(r), lic)
    return out


def allow_list() -> tuple[frozenset, frozenset]:
    """(exact values, rule ids) of the allow list of the detector, read once per detector."""
    d = _det()
    if d._allow is None:
        try:
            d._allow = d._sources_now().allow_list()
        except Exception:  # noqa: BLE001 - an allow list that cannot be read allows nothing
            d._allow = (frozenset(), frozenset())
    return d._allow


def rules() -> list[Rule]:
    """Every rule, sorted by its rank in maisecrets/detection/registry.py (priority). Own secret rules first (longer
    shapes win
    the span), then betterleaks and the own rules of
    own_secret_rules.json, the fallback and regional rules, then PII, then the literal rules, then the rules of your
    own. A scan runs the personal-data step (_personal_hits) before the rules of your own (_in_scan_order). A user rule
    never takes a span before a built-in rule: a NAME rule that took a part of an e-mail address left the rest of it in
    the clear (Opus review of block 1). A user rule runs in both channels. A rule id on the allow list is switched
    off. Each detector loads its own list once."""
    d = _det()
    rules_now = d._rules
    if rules_now is not None:
        return rules_now
    with d._load_lock:   # one load at a time: a second thread waits for the first one's snapshot
        if d._rules is None:
            active = active_regions()
            every = [r for _, r in _ranked(active)]
            off = allow_list()[1]
            if off:
                every = [r for r in every if not switched_off(r.id, off)]
            d._active = active
            d._loaded_for = (every, active.regions)
            d._label_class.clear()   # the password label words depend on the languages
            d._pw_last_on = _pw_words_of(active.languages)
            d._rules = every         # last: a set rule list marks a complete snapshot
        return d._rules


def _pii_regions_cached() -> tuple:
    """The regions of the loaded rules. A rule list that a slow rule of your own left changes them not."""
    d = _det()
    current = rules()
    if d._loaded_for[0] is not current:
        d._loaded_for = (current, (d._active or active_regions()).regions)   # a list a caller set: the reader
    return d._loaded_for[1]


def reset_rules() -> None:
    """Read every rule and the allow list again at the next scan of the detector (tests, and a CLI run after a
    change)."""
    d = _det()
    d._forget(allow=True, times=True)
    d._sources_now().reset()



# The time each rule of your own spent inside its regex in this process (seconds), and the characters it ran over.
# Only the regex counts, around each step of its finditer: the work on each hit is no time of the rule (Opus review,
# round 3: a correct rule with 170k hits was taken out by the wall time of its loop). The sum runs over every scan of
# the process, so a slow text split over many strings of one tool result adds up (same review).
# The detector keeps these sums (_regex_time, _regex_chars, _regex_rule) and the step that runs now (_running).
# A rule of your own may spend this long in its regex in one process (seconds, plus USER_RULE_BUDGET_PER_MB for each
# MB of text it ran over); a rule that spends more is left out from then on (maisecrets/user_rules.py, note_slow)
USER_RULE_BUDGET = 0.5
USER_RULE_BUDGET_PER_MB = 0.1


def slowest_user_rule():
    """(rule, seconds) of the rule of your own with the most time inside its regex in this process, the step that
    runs now included; None when no rule of your own ran."""
    best = None
    d = _det()
    with d._lock:
        running = list(d._running.values())
        times = dict(d._regex_time)
        rules_by_id = dict(d._regex_rule)
    now = time.perf_counter()
    for rule, since in running:
        times[rule.id] = times.get(rule.id, 0.0) + (now - since)
        rules_by_id[rule.id] = rule
    for rid, took in times.items():
        if best is None or took > best[1]:
            best = (rules_by_id[rid], took)
    return best


def _timed(rule: Rule, found, chars: int):
    """The matches of a rule of your own; the time inside its regex adds to the rule's sum for the process. Over the
    budget, the rule is left out of this process and, by the state file, of the next ones. The sums belong to the
    detector of the scan."""
    d = _det()
    times, chars_of, running, lock = d._regex_time, d._regex_chars, d._running, d._lock
    me = threading.get_ident()
    with lock:
        d._regex_rule[rule.id] = rule
        chars_of[rule.id] = chars_of.get(rule.id, 0) + chars
    try:
        while True:
            t = time.perf_counter()
            running[me] = (rule, t)
            try:
                m = next(found)
            except StopIteration:
                break
            finally:
                took = time.perf_counter() - t
                with lock:
                    running.pop(me, None)
                    times[rule.id] = times.get(rule.id, 0.0) + took
            yield m
    finally:
        with lock:
            took, ran_over = times.get(rule.id, 0.0), chars_of.get(rule.id, 0)
        if took > USER_RULE_BUDGET + USER_RULE_BUDGET_PER_MB * ran_over / 1e6:
            _too_slow(d, rule, took)


def _too_slow(d: "Detector", rule: Rule, spent: float) -> None:
    with d._load_lock:   # the rule list belongs to the load: a reset in another thread must not get it back
        if d._rules is not None:
            d._rules = [r for r in d._rules if r is not rule]
    try:
        d._sources_now().note_slow(rule, spent * 1000)
    except Exception:  # noqa: BLE001 - the rule is out of this process either way
        pass


def _term_matches(text: str) -> list:
    """The terms (maisecrets/terms.py): names, case numbers, customer names. A bad terms.txt raises
    terms.TermsError, a ConfigError: the hook fails closed. Without any list the terms module is never imported (it
    costs about 13 ms, and each hook call is a new process): maisecrets/term_files.py says whether one is there.
    The sources of the scan give them (Sources.term_matches)."""
    return _sources().term_matches(text)


TERM_RULE = "term"                 # the pass of the terms in maisecrets/detection/registry.py (phase "terms")
TERM_KEY = "terms:" + TERM_RULE    # its key; `enabled` takes either, or the kind `term:<id>` of one entity


def _term_hits(text: str, enabled, found: list, taken_starts: list, taken_ends: list, overlaps, take) -> None:
    """The terms pass (registry phase "terms"): after the rules of your own. A term that
    a rule found too (an email address, a token-shaped case number) claims the span (_claim)."""
    if enabled is not None and TERM_RULE not in enabled and TERM_KEY not in enabled and not any(
            str(k).startswith("term:") for k in enabled):
        return
    for m in sorted(_term_matches(text), key=lambda x: x.start):
        if not ((enabled is None or TERM_RULE in enabled or TERM_KEY in enabled or m.kind in enabled)
                and m.end > m.start):
            continue
        if not overlaps(m.start, m.end):
            take(m, True)
        else:
            _claim(m, text, found, taken_starts, taken_ends)


def _import_matches(text: str) -> list:
    """The imported values (maisecrets/values.py). A damaged import raises values.ValuesError, a ConfigError: the
    hook fails closed. Without any import the values module is never imported: maisecrets/value_files.py says
    whether one is there. The sources of the scan give them (Sources.import_matches)."""
    return _sources().import_matches(text)


IMPORT_RULE = "import"                 # the pass of the imported values in detection/registry.py (phase "imports")
IMPORT_KEY = "imports:" + IMPORT_RULE  # its key; `enabled` takes either, or the kind `import:<id>:<value id>`


def _import_hits(text: str, enabled, found: list, taken_starts: list, taken_ends: list, overlaps, take) -> None:
    """The imports pass (registry phase "imports"): after the terms. An import only adds
    masking: a span that a rule or a term took keeps its kind and its placeholder (a rule hit stays resolvable), and
    only the parts of the imported value outside every taken span are hits of the import (_term_rest)."""
    if enabled is not None and IMPORT_RULE not in enabled and IMPORT_KEY not in enabled and not any(
            str(k).startswith("import:") for k in enabled):
        return
    found_here = _import_matches(text)
    # a reference stays whole: an import hit inside its key would turn a resolvable reference into a masked one
    # (Gate B, round 1); a display text inside a reference is text, and an imported value in it is masked (round 2)
    refs: list = _references().key_spans(text) if found_here else []
    for m in sorted(found_here, key=lambda x: x.start):
        if not ((enabled is None or IMPORT_RULE in enabled or IMPORT_KEY in enabled or m.kind in enabled)
                and m.end > m.start):
            continue
        if refs and any(a < m.end and m.start < b for a, b in refs):
            continue
        if not overlaps(m.start, m.end):
            take(m, True)
        else:
            _term_rest(m, text, found, taken_starts, taken_ends)


def use_regions(given) -> None:
    """Where every later scan of this process takes its regions and label languages from: a regions.Active, a function
    that returns one (asked when the rules load: the first scan and each reset_rules(), as the config is read
    without it), or None for the config of this computer
    (home.regions_from_config). The hook entry of the plugin (hooks.main) gives its config reader here; a caller
    without a config gives the regions it wants. The rule list of other regions, and the rule ids taken from it, are
    dropped. It configures the default detector, which detect.scan() and the other functions of this module use; a
    Detector of its own takes its regions when it is made."""
    _DEFAULT._given_regions = given
    _DEFAULT._forget()   # the rules and the shape rules of the old list (is_fixture)


def active_regions():
    """The regions and label languages of the scans of the detector (maisecrets/detection/regions.py): what its caller
    gave,
    else the config of this computer."""
    given = _det()._given_regions
    if callable(given):
        given = given()
        _regions.check(given)   # a function's result as an Active given at once: ValueError for an unknown code
    if given is not None:
        return given
    try:
        from ..home import regions_from_config
    except Exception:  # noqa: BLE001 - no home.py (the standalone skill) or one that cannot load: no config, as before
        from . import regions
        return regions.resolve({})
    return regions_from_config()


class Sources:
    """What a scan takes besides its built-in rules: the rules of your own and the allow list, the term lists and the
    imported values. A caller gives one object for all of them (use_sources). This base has none of them; the
    plugin's readers of the home folder are maisecrets/sources.py, the default when no caller gives its own. The
    rules of your own and the allow list are asked once per rule load, the terms and the imports for each text."""

    def user_rules(self) -> list:
        """The rules of your own (Rule objects)."""
        return []

    def allow_list(self) -> tuple:
        """(values, rule ids) that the allow list lets through."""
        return frozenset(), frozenset()

    def term_matches(self, text: str) -> list:
        """The Match of each listed term in the text."""
        return []

    def import_matches(self, text: str) -> list:
        """The Match of each imported value in the text."""
        return []

    def note_slow(self, rule, ms: float) -> None:
        """A rule of your own took too long and is out of this process."""

    def reset(self) -> None:
        """Forget what was read; the next scan reads again (reset_rules)."""


NO_SOURCES = Sources()


def use_sources(given) -> None:
    """The sources of every later scan of this process: a Sources object, or None for the plugin's readers of the home
    folder (maisecrets/sources.py). What the old sources gave is dropped: the rule list, the allow list, and the time
    their rules of your own spent (a rule of the new sources with the same id starts at zero). Call it between scans,
    never while one runs in another thread: a running scan adds the time of an old rule to the old sums, which the
    new sources no longer read. It configures the default detector."""
    _DEFAULT._given_sources = given
    _DEFAULT._forget(allow=True, times=True)


def _sources() -> Sources:
    return _det()._sources_now()


def _plugin_sources() -> Sources:
    try:
        from ..sources import PLUGIN_SOURCES
    except ImportError:   # the standalone skill ships the detector without the plugin: no sources, as before
        return NO_SOURCES
    return PLUGIN_SOURCES


class References:
    """How the caller writes a reference into text, as far as a scan must know it: a reference is never a finding, and
    an import never cuts its key. Each method is one question a scan asks; this base knows no reference form. The
    plugin's form is maisecrets/placeholder.py (REFERENCES), the default when no caller gives its own
    (use_references)."""

    def names_a_key(self, low: str) -> bool:
        """A lower-case value after a label that is a reference key: no value."""
        return False

    def key_spans(self, text: str) -> list:
        """(start, end) of each part of a reference that an import hit must not cut."""
        return []

    def cell_spans(self, text: str, a: int, b: int) -> list:
        """(start, end) of each complete reference inside text[a:b], in order: no export cell value."""
        return []

    def inside(self, text: str, pos: int) -> bool:
        """Whether pos lies inside a reference that is open there."""
        return False

    def hit_is_a_reference(self, text: str, start: int, secret: str) -> bool:
        """Whether a hit at start with this secret is a reference or holds one."""
        return False

    def has_marks(self, value: str) -> bool:
        """Whether a personal-data value holds a mark of a reference."""
        return False


NO_REFERENCES = References()


def use_references(given) -> None:
    """The reference form of every later scan of the default detector: a References object, or None for the plugin's
    (maisecrets/placeholder.py). Call it between scans."""
    _DEFAULT._given_references = given
    _DEFAULT._generation += 1   # a cache of the label hits read the old form


def _references() -> References:
    given = _det()._given_references
    if given is not None:
        return given
    try:
        from ..placeholder import REFERENCES
    except ImportError:   # a copy of the detector without placeholder.py: no reference form
        return NO_REFERENCES
    return REFERENCES


class Host:
    """What a scan reads of the computer it runs on: the person's own user name (their home path is no personal
    data: the client names the working directory anyway) and the year (a birth date lies before it). A value left
    None is read from this computer at each use; a caller that wants a scan independent of the host gives both."""

    __slots__ = ("user", "year")

    def __init__(self, user: str | None = None, year: int | None = None):
        self.user, self.year = user, year

    def user_name(self) -> str:
        if self.user is not None:
            return self.user.lower()
        import getpass
        try:
            return getpass.getuser().lower()
        except Exception:  # noqa: BLE001 - no user name (a container without a passwd entry)
            return ""

    def this_year(self) -> int:
        return self.year if self.year is not None else time.gmtime().tm_year


THIS_COMPUTER = Host()


class Detector(_LabelNumbers):
    """A detector with its own configuration: the regions and label languages (a regions.Active, or a function that
    returns one, asked when the rules load: the first scan and each reset()), the sources (a Sources object) and
    the reference form (a References object).
    None takes the default of each: the config of this computer, the plugin's readers of the home folder, the
    plugin's placeholder form, each when it is there. `host` (a Host) says what a scan reads of its computer;
    None reads this computer's user name and year. A detector loads its rule list, its allow list and the caches
    that follow from them once, and keeps them for itself: two detectors in one process, also in two threads or one
    inside a scan of the other, never see each other's configuration. The functions of this module (scan, findings,
    rules, ...) use the detector of the scan that runs, else the default detector (use_regions, use_sources and
    use_references configure it)."""

    def __init__(self, regions=None, sources=None, references=None, host=None):
        if isinstance(regions, _regions.Active):
            _regions.check(regions)   # ValueError, as the entry point
        self.host = THIS_COMPUTER if host is None else host
        self._given_regions = regions
        self._given_sources = sources
        self._given_references = references
        self._generation = 0                # one more at each change of the configuration (_forget)
        self._rules = None                  # the rule list (rules())
        self._loaded_for = (None, ())       # the rule list and the regions it was loaded for
        self._allow = None                  # (exact values, rule ids) of the allow list
        self._shape_ids = None              # the ids of the shape rules of the list (is_fixture)
        self._order = (None, ())            # a rule list and its scan order (_in_scan_order)
        self._alphabet_orders = (None, {})  # prefilter.alphabet_order
        self._gate_words = (None, None)     # prefilter.gates: an order and its gate words
        self._label_class = {}              # the class of each label, under the label words of the languages
        self._pw_last_on = None             # the password label words of the languages (_pw_words)
        self._active = None                 # the regions and languages the rule list was loaded for
        self._regex_time = {}               # the time each rule of your own spent inside its regex (seconds),
        self._regex_chars = {}              # the characters it ran over,
        self._regex_rule = {}               # and the rule of each id
        self._running = {}                  # thread id -> (rule, perf_counter at the start) while a step runs
        self._lock = threading.Lock()       # the sums and the running steps of several threads
        self._load_lock = threading.RLock()  # one rule load at a time, and a reset not inside one

    def _forget(self, allow: bool = False, times: bool = False) -> None:
        with self._load_lock:
            self._generation += 1
            self._rules = None
            self._pw_last_on = None
            self._shape_ids = None
            if allow:
                self._allow = None
            if times:
                self._regex_time, self._regex_chars, self._regex_rule = {}, {}, {}

    def _sources_now(self) -> Sources:
        return _plugin_sources() if self._given_sources is None else self._given_sources

    def _run(self, fn, *args, **kwargs):
        token = _CURRENT.set(self)
        try:
            return fn(*args, **kwargs)
        finally:
            _CURRENT.reset(token)

    def activate(self) -> "_Activation":
        """A context manager: in its block, every scan of this thread (detect.scan and each function of this module,
        also from a caller such as a hook) uses this detector."""
        return _Activation(self)

    def scan(self, text: str, enabled: set[str] | None = None, channel: str = "prompt", path: str = "",
             rule_list: list[Rule] | None = None, *, fields=None) -> list[Match]:
        """The matches of the text under this detector's configuration (detect.scan). `fields`: see scan()."""
        if fields is None:   # the call of before: a caller may wrap detect.scan
            return self._run(scan, text, enabled, channel, path, rule_list)
        return self._run(scan, text, enabled, channel, path, rule_list, fields=fields)

    def findings(self, text: str, channel: str = "prompt", path: str = "", *, fields=None,
                 deadline=None) -> list[Match]:
        """The matches without the fixtures of a pasted test (detect.findings). `fields`: see scan(). `deadline`: a
        time.monotonic() value; past it the scan raises ScanIncomplete with the matches so far."""
        with _timing.rules(text, deadline):   # where the time went (#114)
            if fields is None and deadline is None:
                return self._run(findings, text, channel, path)
            return self._run(findings, text, channel, path, fields=fields, deadline=deadline)

    def findings_many(self, texts, channel: str = "prompt", *, workers=None, deadline=None) -> list:
        """findings() of each text (a str or a (text, fields) pair), in threads on a free-threaded Python: many.py."""
        from .many import findings_many
        return findings_many(self, texts, channel, workers=workers, deadline=deadline)

    def findings_with(self, text: str, channel: str = "prompt", path: str = "", *, fields=None, remote=None,
                      deadline: float | None = None):
        """findings(), then a remote detector (remote.RemoteDetector) for what the rules left: a Result with the
        findings and the RemoteStatus of this call. The service only adds a span where no finding lies; it never
        removes, narrows or retypes one, and a service that fails leaves the findings as they are. `deadline`: a
        time.monotonic() value that ends the rules (ScanIncomplete, as findings()) and the request earlier than its
        own timeout (one budget for several texts); for a long text the one end of all its pieces, each of which waits
        at most the detector's timeout."""
        from .remote import OFF, Result
        with _timing.counted(text) as done:   # where the time went (#114)
            found = self.findings(text, channel, path, fields=fields, deadline=deadline)
            if remote is None:
                return Result(found, done(len(text)) or OFF)
            spans, status = remote.ask(text, [(m.start, m.end) for m in found], deadline)
            done(getattr(status, "checked_to", 0))   # a remote of the caller may give its own status
        allowed = self.allow_list()[0] if spans else ()   # an exact value of the allow list, as for a rule
        extra = [Match("remote:" + remote.format, t, text[s:e], s, e, score) for s, e, t, score in spans
                 if text[s:e] not in allowed]
        return Result(sorted(found + extra, key=lambda m: (m.start, m.end)) if extra else found, status)

    def rules(self) -> list[Rule]:
        """The rule list of this detector, sorted by rank (detect.rules)."""
        return self._run(rules)

    def regions(self):
        """The regions and label languages this detector scans with (a regions.Active): those its rule list was
        loaded for. A function given as regions is asked when the rules load (the first scan, and after reset()), so
        a changed config takes effect at reset()."""
        self.rules()
        return self._active

    def allow_list(self) -> tuple:
        """(exact values, rule ids) of the allow list of this detector (detect.allow_list)."""
        return self._run(allow_list)

    def explain_allowed(self, value: str) -> str | None:
        """Why the allow list of this detector lets this value through, or None (detect.explain_allowed)."""
        return self._run(explain_allowed, value)

    def reset(self) -> None:
        """Read the rules and the allow list again at the next scan (detect.reset_rules)."""
        self._run(reset_rules)

    def slowest_user_rule(self):
        """(rule, seconds) of the rule of your own of this detector with the most time in its regex, or None."""
        return self._run(slowest_user_rule)


class _Activation:
    def __init__(self, detector: Detector):
        self._detector, self._tokens = detector, []

    def __enter__(self) -> Detector:
        self._tokens.append(_CURRENT.set(self._detector))
        return self._detector

    def __exit__(self, *exc) -> None:
        _CURRENT.reset(self._tokens.pop())


_CURRENT: contextvars.ContextVar = contextvars.ContextVar("maisecrets_detector", default=None)
_DEFAULT = Detector()   # the detector of the functions of this module; it reads nothing before its first scan


def _det() -> Detector:
    """The detector of the scan that runs in this thread (Detector.scan), else the default detector."""
    d = _CURRENT.get()
    return _DEFAULT if d is None else d


def switched_off(rule_id: str, ids: frozenset) -> bool:
    """A rule id on the allow list, also with the `#n` of one of several patterns of a Presidio rule."""
    return rule_id in ids or rule_id.split("#", 1)[0] in ids


def _pii_regions() -> tuple[str, ...]:
    return active_regions().regions


SECRET_TYPES = frozenset({"SECRET"})
# the placeholder values and looks_like_placeholder() are in value_checks.py


_PUBLIC_TEST_VALUES: list = []
# the check of an address with its @ as %40 (_encoded_mail_expected) is in encoded_mail.py
_DIGITS_ONLY_RE = _LazyRx(r"\+?[\d\s().-]+")


def is_public_test_value(value: str, kind: str) -> bool:
    """A value that vendor documentation publishes for tests, for one placeholder type (rules/public_test_values.txt):
    a payment test card is no CARD, the Stripe API reference key and the jwt.io example are no SECRET, a Twilio test
    number is no PHONE. The same digits under another type stay a hit: a bank account that happens to equal a test
    card is still a bank account (codex review). 18 of 21 false alarms of a public benchmark were such values
    (2026-10-11). The file holds full sha256 digests, never the values."""
    if not _PUBLIC_TEST_VALUES:
        entries = set()
        for line in (RULES_DIR / "public_test_values.txt").read_text(encoding="utf-8").splitlines():
            fields = line.split("#", 1)[0].split()
            if len(fields) == 2:   # digest and type; a malformed line must not break every scan
                entries.add((fields[1], fields[0]))
        _PUBLIC_TEST_VALUES.append(frozenset(entries))
    v = value.strip("\"'` ")
    if _DIGITS_ONLY_RE.fullmatch(v):
        v = re.sub(r"\D", "", v)
    return (kind, hashlib.sha256(v.encode("utf-8")).hexdigest()) in _PUBLIC_TEST_VALUES[0]


# ------------------------------------------------------------- test fixtures --
# in_test_code() and the patterns of test code are in text_index.py
def is_fixture(m: "Match", text: str, path: str = "") -> bool:
    """A label-rule hit in test code: not a secret the person typed (see LABEL_RULES). The first rule to claim a
    span wins, and the label rules run before the shape rules: `token = "<a JWT>"` got the kind of a label rule and
    was dropped with the fixtures (review, 2026-09-29). A value that a shape rule finds on its own stays a hit."""
    if not (m.type == "SECRET" and _registry.is_label(m.kind) and in_test_code(text, m.start, path)):
        return False
    return not scan(m.value, enabled=_shape_rule_ids())


def _shape_rule_ids() -> set:
    d = _det()
    if d._shape_ids is None:
        d._shape_ids = {r.id for r in rules() if (r.form or _registry.form_of(r.id)) == "shape"}
    return d._shape_ids


# ------------------------------------------------------------------ scanner --
_CTX_CACHE: dict[tuple[str, ...], re.Pattern[str]] = {}


def _has_context_word(window: str, context: tuple[str, ...]) -> bool:
    """A context word counts as a whole word: "ort" must not fire inside "report"."""
    if not context or not any(c in window for c in context):
        return False   # a word that is not in the window as a substring is not there as a whole word either
    rx = _CTX_CACHE.get(context)
    if rx is None:
        rx = re.compile(r"(?<![a-z0-9äöüß])(?:" + "|".join(re.escape(c) for c in context) + r")(?![a-z0-9äöüß])")
        _CTX_CACHE[context] = rx
    return rx.search(window) is not None


_LABEL_ONLY_RE = _LazyRx(r"[:=]\s*$")
# a line of code that ends in a colon is a condition, not a label: `if kind != "SECRET":` and
# `continue` on the next line was taken for a labelled secret (twice in this repository's own
# pre-commit check, 2026-09-27)
# Code syntax only: a comparison operator, or a line that opens a block with a keyword and has
# no space between the keyword and the rest of a sentence. "for the db, password:" and "if
# needed, passwort:" are labels in a sentence and must still take the next line (review,
# 2026-09-27: matching the bare words hid them).
_CODE_CONDITION_RE = _LazyRx(r"(?:==|!=|<=|>=|\bis not\b|^\s*(?:def|class)\s+\w+\s*[(:])")
# a keyword rule reads `if not token: <statement>` as label and value: the statement word went into the vault
# and every later text with that word was redacted, code included (field report, 2026-09-29). A statement
# keyword is never a value. A check of the whole line ("it opens a block") was tried and dropped: the colon
# of the label itself satisfied it, and `with password: <value>` went through (review, 2026-09-29)
_CODE_WORDS = frozenset({"break", "continue", "return", "pass", "raise", "throw", "yield", "await", "elif",
                         "else"})

# the word after a label in an error message or a log line: "pwd: expected bytes, got str" (Python standard library,
# 2026-09-29), "token: invalid", "password: required". None is a password anyone chooses
_MESSAGE_WORDS = _words("passwords/error-message-words")


def is_code_word(value: str) -> bool:
    """A statement keyword or a word of an error message: a keyword rule never takes it as a value."""
    w = value.strip().rstrip(";").lower()
    return w in _CODE_WORDS or w in _MESSAGE_WORDS


def code_words() -> frozenset:
    """The statement keywords and the words of error messages that a keyword rule never takes as a value."""
    return _CODE_WORDS | _MESSAGE_WORDS


# the index of a text (_text_index, _newlines, _line_start, _line_end, _positions) is in text_index.py
def _keyword_lines(text: str, low: list, keywords: tuple) -> list:
    """Per line of `text`, whether its lower-case form holds one of `keywords`. Computed once per text and keyword
    tuple: the seven keyword rules share one tuple, and with the label words of 19 languages the test of each word in
    each line by each rule cost a fifth of a 1 MB scan (release gate of 0.8.2)."""
    cache = _text_index(text)
    key = ("keyword lines", keywords)
    got = cache.get(key)
    if got is None:
        rx = _keyword_finder(keywords)
        got = cache[key] = [rx.search(line) is not None for line in low]
    return got


@functools.lru_cache(maxsize=32)
def _keyword_finder(keywords: tuple):
    return re.compile("|".join(re.escape(k) for k in sorted(keywords, key=len, reverse=True)))


def _split_lines(text: str) -> tuple:
    """The lines of `text` and of its lower-case form, split once per text: the seven keyword rules each split a
    megabyte again (review of 3e5d53e, 2026-09-30)."""
    cache = _text_index(text)
    if "lines" not in cache:
        cache["lines"] = (text.split("\n"), _lower(text).split("\n"))
    return cache["lines"]


_IDENT_RE = _LazyRx(r"[A-Za-z_][A-Za-z0-9_]*")
_LABEL_WINDOW = 200   # characters before a value in which its label is looked for


def _before_value(text: str, start: int) -> str:
    """The text of the value's line before it, at most _LABEL_WINDOW characters."""
    return text[max(_line_start(text, start), start - _LABEL_WINDOW):start]
_LABEL_TAIL_RE = _LazyRx(r"([A-Za-z_][\w.]*)\\?[\"']?\s*(?::=|=|:)\s*\\?[\"'`]?$")   # \" in JSON in a string
_OPERATOR_AFTER_RE = _LazyRx(r"[ \t]+[|&^*+][ \t]+[A-Za-z_(]")
_SELF_ATTR_RE = _LazyRx(r"(?:^|[\s,(])(?:self|this|cls)\.\w+$")


def value_is_code(text: str, start: int, end: int, secret: str) -> bool:
    """A keyword rule read `name = <expression>` in source code as label and value. Three forms, all measured in the
    Python standard library (2026-09-29): the same name on both sides (`authkey=authkey`), an unquoted name that an
    operator continues (`TOKEN_ENDS = TSPECIALS | WSP`), and an unquoted name given to an attribute of the object
    (`self.token = nextchar`). A quoted value, and `spring.datasource.password=<value>`, stay values."""
    v = secret.strip().strip("'\"`;,")
    before = _before_value(text, start)
    m = _LABEL_TAIL_RE.search(before)
    if not m:
        return False
    label = m.group(1)
    name = label.rsplit(".", 1)[-1].lower()
    if v.lower() == name or v.lower().startswith(name + "#"):
        return True   # also a documentation anchor: 'token': 'token#module-token'
    if before[-1:] in "'\"`" or not _IDENT_RE.fullmatch(v):
        return False
    if len(name) >= 3 and not any(c.isdigit() for c in v) and (v.lower().startswith(name) or v.lower().endswith(name)):
        return True   # a name made from the label: token = tokenizer, token = nexttoken
    if "=" in m.group(0) and _OPERATOR_AFTER_RE.match(text, end):
        return True   # an assignment only: `password: <value> | then log in` is prose
    return bool(_SELF_ATTR_RE.search(before[:m.start(1) + len(label)]))


# gitleaks' generic-api-key takes `key = "Europe/Dublin"`: words joined by `/` without a digit are a time zone or a
# path, never a key (Python standard library, 2026-09-29)
_WORD_PATH_RE = _LazyRx(r"[A-Z]?[a-z]+(?:_[A-Z]?[a-z]+)*(?:/[A-Z]?[a-z]+(?:_[A-Z]?[a-z]+)*)+")
# a signed number in code: `a = +4294967296`, `f(+12345678)`
_SECTION_BEFORE_RE = _LazyRx(r"(?i)(?:\bRFC[ -]?\d{3,5}|\bCore|\bsection|\bsec\.|\bchapter|\bKapitel|\bAbschnitt"
                                r"|\u00a7)[ ,:(]*\u00a7?[ ]*$")
# whole words of the label: TELEMETRY_OFFSET is no telephone (Codex review, 2026-09-30)
_PHONE_LABEL_RE = _LazyRx(r"(?i)phone|(?<![a-z])(?:telefon|mobil|handy(?!man)|fax|contact|kontakt|rufnummer|whatsapp"
                             r"|msisdn|festnetz|hotline|durchwahl)|(?<![a-z])(?:tel|cell|sms)(?![a-z])")
_NUMBER_BEFORE_RE = _LazyRx(r"(?:=\s+|[(\[]\s*|return\s+)$")   # not KEY=+49…, not a CSV column


def _phone_ok(text: str, start: int, secret: str) -> bool:
    """E.164 has at most 15 digits; a run of 0 and 1 is a binary number; a signed number without separators after
    `=`, `(` or `,` is a number in code (Python standard library, 2026-09-29)."""
    digits = re.sub(r"\D", "", secret)
    if len(digits) > 15 or set(digits) <= {"0", "1"}:
        return False
    if re.search(r"[ \-()]", secret) or not _NUMBER_BEFORE_RE.search(text, max(0, start - 8), start):
        return True
    # CONTACT_PHONE = +49… (Codex review), phone(+49…), [+49…] after a phone word (final review, 2026-09-30)
    return bool(_PHONE_LABEL_RE.search(_label_before(text, start)) or _PHONE_LABEL_RE.search(
        text, max(0, start - 24), start))


# gitleaks' generic-api-key starts with a lazy `[\w.-]{0,50}?` before its keyword, so the regex
# engine tries up to 50 prefixes at every position of the text: 80 % of a log scan's time
# (2026-09-27). Its keywords are found by a plain search first, and the rule is tried only at the
# places before each keyword where a match can start (_windowed).
_WINDOWED = {"generic-api-key": _LazyRx(r"(?i)access|auth|api|credential|creds|key|passw(?:or)?d|secret|token")}
# five more vendored rules have the lazy head of generic-api-key and run in the same windows around their keywords.
# Each was audited: every match holds one of its keywords within the window (atlassian's ATATT3 branch outside the
# head too). Only these built-in rules with the audited pattern (sha256[:16]) take the path: a rule of your own with
# the same head may name keywords that do not cover its alternatives, and a sync that changes a pattern falls back
# to the whole text until it is audited again (tests/test_scan_bounds.py)
_KEYWORD_WINDOW_RULES = dict(zip(
    ("atlassian-api-token.legacy", "jfrog-api-key", "jfrog-identity-token", "etsy-access-token",
     "codecov-access-token.legacy"),
    ("2861227e53a158b2", "902b233108826340", "026f657bf135316d", "b065c33ff07825e3", "01dfd9e4147b5cda")))
_KEYWORD_WINDOWS: dict = {}


def _keyword_window(rule: Rule):
    """The keyword search of an audited built-in rule with the lazy head of generic-api-key, or None."""
    audited = _KEYWORD_WINDOW_RULES.get(rule.id)
    if audited is None or rule.phase != 1 or not rule.keywords:
        return None
    key = (rule.id, rule.regex.pattern)
    kw = _KEYWORD_WINDOWS.get(key, False)
    if kw is False:
        kw = None
        if hashlib.sha256(rule.regex.pattern.encode("utf-8")).hexdigest()[:16] == audited:
            kw = re.compile("(?i)" + "|".join(re.escape(k) for k in rule.keywords))
        _KEYWORD_WINDOWS[key] = kw
    return kw


def _windowed(rule: Rule, kw: re.Pattern, text: str):
    """The matches of the rule's regex over the whole text, tried only where one can start: up to 50 characters before
    a keyword the search found (the lazy head `[\\w.-]{0,50}?`, on its line), and at the keyword. A keyword that
    overlaps a found one starts inside it, and a match from the found keyword's start takes it too: no match ends
    inside a keyword, as no keyword of these rules holds a character that ends a value (whitespace, quotes, `;`) or
    starts with the `n` or `r` of `\\n`, `\\r`. A new keyword list needs that check again. Each try matches on the whole
    text: a value after line breaks or a base64 value of any length ends where it ends there. A window to the end of
    the 9th line after the keyword took the whole rest of a line with no break (a base64 blob, a long token), about
    1 µs per character after its first keyword (#136)."""
    rx = rule.regex._for(text) if isinstance(rule.regex, _Lazy) else rule.regex
    last_end = tried = 0
    for k in kw.finditer(text):
        s = k.start()
        # the head holds no line break: a try on the line before ran the head to the break (Gate B, 8 to 26 times)
        line = text.rfind("\n", max(0, s - 50), s) + 1
        for p in range(max(s - 50, line, last_end, tried), s + 1):
            if p < last_end:
                continue
            m = rx.match(text, p)
            if m is not None:
                yield m
                last_end = m.end() if m.end() > p else p + 1
        tried = s + 1


_EMPTY_RE = _LazyRx("")
_WORD_RE_ANY = _LazyRx(r"[a-z]+")   # the words of a seed phrase, whatever stands between them
# the words that make 12 list words a seed phrase: the phrase's own names, and the labels of a secret (a phrase after
# "Password:" or "private key:" was text, Gate B of 0.6.19)
_SEED_CONTEXT_RE = _LazyRx(r"(?i)(?<![a-z])(?:seed|mnemonic|bip-?39|recovery|wallet|metamask|ledger|trezor|phrase"
                              r"|backup|secret|passphrase|password|passwort|kennwort|words|wörter|private|keys?"
                              r"|token|wiederherstellung)(?![a-z])")   # a whole word: not tokenization, keyboard


# the label rules whose every match holds a label word at most _LABEL_REACH characters after its start
# (label_starts.leads_near): on a long text they run only near those words (#129)
_AT_LABEL_WORDS = frozenset({
    "label-password-after-word", "label-password-after-space", "label-password-apposition", "label-secret-list",
    "label-prose-key", "label-prose-key-owned", "label-password-use-as", "label-password-words-is",
    "label-password-for-is", "label-prose-password", "label-aws-session-token", "label-php-define-key",
    "label-mysql-p", "label-redis-cli-a", "label-cli-password"})
_LABEL_REACH = 24
# from this length on: below it the first use in a process (the literals of each rule, the case groups of the alphabet,
# about 60 ms) costs more than the places save (a 70 KB text saves about 25 ms)
_LABEL_MIN_TEXT = 262144


def _near_label(rule: Rule, text: str, reach: int):
    """The matches of a rule of _AT_LABEL_WORDS on a long text, tried only near its label words; else None."""
    of = getattr(rule.regex, "_for", None)
    if rule.id not in _AT_LABEL_WORDS or of is None or len(text) < max(_LABEL_MIN_TEXT, _label_starts.MIN_TEXT):
        return None
    rx = of(text)
    return _label_starts.finditer_near(rx, text, reach, _LABEL_CHARS) if isinstance(rx, re.Pattern) else None


def _near_form(rx, text: str):
    """The matches of a literal form of _literal_hits, on a long text only where its leading literal stands."""
    return _label_starts.finditer_near(rx, text, 0, _LABEL_CHARS) if len(text) >= _LABEL_MIN_TEXT else rx.finditer(text)


def _matches(rule: Rule, text: str, channel: str = "prompt"):
    """detect-secrets keyword rules are line rules: run them per line, keep absolute offsets.

    A label that ends its line (``passwort:`` and the value on the next line, as a console
    or a chat renders it) is scanned together with the next non-empty line; only a hit whose
    value starts in that next line is taken from the pair (field report, 2026-09-26)."""
    matcher = rule.matcher or _registry.matcher_of(rule.id, "literal" if rule.id in _LITERAL_IDS else "")
    curl = _curl_parts(rule) if matcher == "curl" else None
    if curl is not None:
        yield from _curl_matches(curl, text)
        return
    if matcher == "list":
        yield from _list_matches(rule, text)
        return
    if matcher == "literal":
        yield from _literal_matches(rule.id, text, channel)
        return
    if matcher == "seed":
        for a, b, words in checksums.bip39_spans(text):
            # the context word stands outside the phrase: seed, phrase and wallet are words of the list
            if words < 15 and not (_SEED_CONTEXT_RE.search(text, max(0, min(a - 200, _line_start(text, a))), a)
                                   or _SEED_CONTEXT_RE.search(text, b, max(b, _line_end(text, b)))):
                continue
            yield _Spanned(_EMPTY_RE.match(text, b), a, text)
        return
    kw = _WINDOWED.get(rule.id) if matcher == "windowed" else _keyword_window(rule) if matcher == "regex" else None
    if kw is not None and len(text) > 4096:
        yield from _windowed(rule, kw, text)
        return
    near = _near_label(rule, text, _LABEL_REACH)
    if near is not None:
        yield from near
        return
    if matcher != "lines" or not _newlines(text):
        yield from rule.regex.finditer(text)
        return
    pos = 0
    lines, low = _split_lines(text)
    has = _keyword_lines(text, low, rule.keywords) if rule.keywords and len(low) == len(lines) else None
    for i, line in enumerate(lines):
        # the regex needs one of the rule's keywords in this line (every denylist word contains
        # one); skipping the other lines cut a history scan from 71 s to a fraction (2026-09-27)
        if has is not None and not has[i]:
            pos += len(line) + 1
            continue
        for m in rule.regex.finditer(line):
            yield _Shifted(m, pos)
        if _LABEL_ONLY_RE.search(line) and not _CODE_CONDITION_RE.search(line):
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines):
                pair = "\n".join(lines[i:j + 1])
                for m in rule.regex.finditer(pair):
                    g = rule.secret_group if 0 < rule.secret_group <= (rule.regex.groups or 0) else 0
                    if m.start(g) > len(line):
                        yield _Shifted(m, pos)
        pos += len(line) + 1


# betterleaks' two curl rules start with `\bcurl\b` and then `.*` (or `.*?`) over up to 5 more lines before the -H or
# -u part. RE2 runs that in linear time; Python's `re` scans the rest of the line again from each `curl`, and a line
# with many of them took O(n^2) (32K characters: 10 s, past the hook's time limit). Here the -H/-u part (the tail)
# is found on its own, and the nearest `curl` before it must stand within the same line breaks as the regex allows.
_CURL_HEADS = (r"\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})", r"\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})")
_CURL_PARTS: dict = {}


def _curl_parts(rule: Rule):
    """(curl regex, tail regex) of a curl rule whose regex starts with a known head; None for any other rule, and
    for a curl rule whose regex a sync changed (it then runs as it is: correct, only slower)."""
    if not rule.id.startswith("curl-"):
        return None
    key = (rule.id, rule.regex.pattern, rule.regex.flags)
    if key not in _CURL_PARTS and (rule.regex.flags or 0) & re.DOTALL:
        _CURL_PARTS[key] = None   # the split bounds the lines between curl and its flag; a dot over every line has none
    if key not in _CURL_PARTS:
        p = rule.regex.pattern
        flags = "(?i)" if p.startswith("(?i)") else ""
        body = p[len(flags):]
        head = next((h for h in _CURL_HEADS if body.startswith(h)), None)
        tail = body[len(head):] if head else ""
        if tail.endswith(r"(?:\s|\Z)"):
            # the space after a credential was part of the match, so finditer skipped a credential that started
            # right after it: `-u a:x --user b:y` lost b:y (Gate B of 0.6.15); a lookahead keeps it
            tail = tail[:-len(r"(?:\s|\Z)")] + r"(?=\s|\Z)"
        own = rule.regex.flags or 0
        _CURL_PARTS[key] = None if head is None else (re.compile(flags + r"\bcurl\b", own),
                                                      re.compile(flags + tail, own))
    return _CURL_PARTS[key]


def _curl_matches(parts, text: str):
    """The matches of a curl rule in linear time. A match takes each -H/-u part whose nearest `curl` before it is
    at most 5 line breaks away (`[\\r\\n]{1,2}` is one break, so a blank line counts once); its group 0 starts at
    that `curl`. The regex took only the first (-H, lazy) or the last (-u, greedy) part after one `curl`; this
    takes each one."""
    head, tail = parts
    starts: list[int] = []
    ends: list[int] = []
    for c in head.finditer(text):
        starts.append(c.start())
        ends.append(c.end())
    if not starts:
        return
    nl = _newlines(text)
    for t in tail.finditer(text):
        i = bisect.bisect_right(ends, t.start()) - 1
        if i < 0:
            continue
        lo, hi = bisect.bisect_left(nl, ends[i]), bisect.bisect_left(nl, t.start())
        if hi - lo > 10:
            continue
        breaks = run = 0
        for j in range(lo, hi):
            run = run + 1 if j > lo and nl[j] == nl[j - 1] + 1 else 1
            breaks += run % 2                    # two line feeds in a row are one `[\r\n]{1,2}`
        if breaks <= 5:
            yield _Spanned(t, starts[i], text)


# one quoted value of a list and what follows it: a comma (the next value) or the closing bracket. Up to two line
# breaks around it: a list written one value per line
_LIST_ITEM_RE = _LazyRx(r"[ \t]*(?:\r?\n[ \t]*){0,2}([\"'`])([^\"'`\\\n]{1,256})\1"
                           r"[ \t]*(?:\r?\n[ \t]*){0,2}(,|[\]})])")
# a key of an unquoted list in an .env line (label-env-key-list): base64 and the comma after it
_ENV_LIST_ITEM_RE = _LazyRx(r"()([A-Za-z0-9+/]{16,88}={0,2})(,|(?![A-Za-z0-9+/=]))")



def _list_matches(rule: Rule, text: str):
    """Each quoted value of the list that starts after a label of label-secret-list and that looks like a key
    (_list_value_ok), as group 2 of a match whose group 0 starts at the label. The values are checked here, before
    the filters of scan(): a list of 10,000 words cost each word the whole chain. The list ends at its closing
    bracket or at a value that is not a quoted string, at any length: a cut at 1 MB left the keys after it in the
    clear (codex Gate A of 0.6.16). A label inside a list already read is skipped, so each character is read once."""
    done = -1
    env = rule.id == "label-env-key-list"
    item_re, value_ok = (_ENV_LIST_ITEM_RE, _env_key_ok) if env else (_LIST_ITEM_RE, _list_value_ok)
    for lab in _near_label(rule, text, 0) or rule.regex.finditer(text):
        if lab.start() < done:
            continue
        pos = lab.end()
        while True:
            it = item_re.match(text, pos)
            if it is None:
                break
            if value_ok(it.group(2)):
                yield _Spanned(it, lab.start(), text)
            if it.group(3) != ",":
                break
            pos = it.end()
        done = pos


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


def _names_its_label(text: str, start: int, secret: str) -> bool:
    """`POSTGRES_PASSWORD: postgres`, `password: password`: the value is a word of its own label, a default. With
    one label on the line the whole line counts (`ALTER USER postgres WITH PASSWORD 'postgres'`); with more, only
    the label of the value: in `smtp.host=mail.contoso.de smtp.password=contoso` the word is another value
    (review, 2026-09-29)."""
    before = _before_value(text, start)
    m = _LABEL_TAIL_RE.search(before)
    # another label on the line, also one before the window: then only the value's own label counts (an earlier
    # smtp.user= label, 225 characters of prose, then the password label and a word of the prose; review of 3e5d53e)
    wide = text[max(_line_start(text, start), start - 1000):start]
    if m and (len(re.findall(r"[:=]", before[:m.start()])) > 0 or len(re.findall(r"[:=]", wide)) > 1):
        before = m.group(1)
    words = set(re.findall(r"[a-z]+", before.lower()))
    v = secret.strip("\"'` ").rstrip(".,;:!?")
    if v.lower() in words:
        return True   # also at the end of a sentence
    parts = [p.lower() for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", v)]
    return len(parts) >= 2 and "".join(parts) == v.lower() and set(parts) <= words   # token_data: TokenData


# lookarounds, not ^: search(text, pos) anchors ^ at the start of the text, never at pos (a file's line 19 passed)
# Four checks from a fork (danszymkowiak/maisecrets f2c9ee2, 24e0162, 3355cb8; Apache-2.0), measured on CredData
# again for 0.6.24 against the password-label rules of 0.6.16 and 0.6.17: the name of a constant with a dash and an
# underscore, a time or a ratio after a colon label, a number of seconds before the full stop of a sentence, and a
# keyword that opens a sentence in a markdown table cell
# the words of a name (each with a vowel, or DB) and a counter of one or two digits: PROD-DB-PASS_7, MY_SECRET_VALUE_1;
# a run of capitals without a vowel or with a longer suffix is a value (review of 0.6.24)
_CONSTANT_NAME_RE = _LazyRx(r"(?:[A-Z]*[AEIOUY][A-Z]*|DB)(?:[-_](?:[A-Z]*[AEIOUY][A-Z]*|DB))+_\d{1,2}")
_TIME_OR_RATIO_RE = _LazyRx(r"\d+:[a-z]+")
# a number and then `,name:number` fields: a log of timings after a field name such as secret_shape_scan (#92)
_NUMBER_LIST_RE = _LazyRx(r"\d+(?:\.\d+)?(?:,[A-Za-z_][\w.-]*:\d+(?:\.\d+)?)+")
# one entry of a census of records: `'token': 'bound=1234 unbound=5 plain=0 other=0 ready=no'`. The value starts a
# quoted string that holds these five fields in this order and nothing else: a count, not a value (#96). Any other
# word=digits list stays a value: `session: sid=<digits> expires=3600` (#101)
_CENSUS_ENTRY_RE = _LazyRx(r"bound=[0-9]{1,12} unbound=[0-9]{1,12} plain=[0-9]{1,12} other=[0-9]{1,12}"
                           r" ready=(?:yes|no)")
def _census_count(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - 2):start]
    quote = before if before in ("\\'", '\\"') else before[-1:]
    m = _CENSUS_ENTRY_RE.match(text, start) if quote in ("'", '"', "\\'", '\\"') else None
    return bool(m and text.startswith(quote, m.end()) and end <= m.end())


_SECRET_WORD_LABEL_RE = _LazyRx(r"(?i)(?<![\w.-])secret(?:s|os?|as?)?:")
# an article or a possessive, and at most one more word, right before the label: "Le secret:", "Notre grand secret:",
# "The secret:", "El secreto:". It starts the line or follows the end of a sentence; after `INFO `, `# ` or `| ` it is a
# key of a log, a comment or a table
_SENTENCE_DETERMINER = (r"(?P<det>the|a|an|my|our|your|his|her|their|this|that|its"
                        r"|le|la|les|un|une|mon|ma|mes|ton|ta|tes|son|sa|ses|notre|nos|votre|vos|leur|leurs"
                        r"|ce|cet|cette|du|des|el|los|las|una|mi|mis|tu|tus|su|sus|nuestro|nuestra|nuestros"
                        r"|nuestras|este|esta|ese|esa|o|os|as|um|uma|meu|minha|nosso|nossa|seu|sua)"
                        r"(?:[ \t]+[^\W\d_]{2,15})?[ \t]+")
_DETERMINER_AT_START_RE = _LazyRx(r"(?i)[ \t]*" + _SENTENCE_DETERMINER)
_DETERMINER_AFTER_SENTENCE_RE = _LazyRx(r"(?i)[.!?\u2026][ \t]+" + _SENTENCE_DETERMINER + r"$")
_STRUCTURED_LINE_RE = _LazyRx(r"[ \t]*(?:[#|*>\[\d-]|//|[A-Z]{3,}\b)")
# the sentence goes on after the word to its end: words, then . ! ? or ... (also after a space, as French writes it).
# A passphrase in a file has no full stop after it
_PROSE_GOES_ON_RE = _LazyRx(r"(?:,?[ \t]+[^\W\d_][^\W\d_'\u2019-]{0,30}){0,30}[ \t]?[.!?\u2026](?:\s|$)")


def _word_after_secret(text: str, label_start: int, secret: str, end: int) -> bool:
    """One word of a language in a sentence after an article, the word secret and a colon: the French sentence of
    the field report Mcpgate-de/maisecrets#26, and the same in English and Spanish. The article
    starts the line or follows the end of a sentence, and the sentence goes on after the word. A key of a file stays
    a weak password (#25): `secret: <word>` at the start of a line or under `- `, `app secret: <word>`, a word
    alone at the end of the line after `my secret:`, and a label after `INFO `, `# ` or `| `. The word list knows
    English words only, so this reads the letter pairs (reads_as_word). A word with a digit, a word after an
    identifier (client_secret:, SECRET_KEY:), letters with rare pairs, a run of two or three letters, a mix of cases
    and capitals alone stay a value; so does any word after a password label. The rule cuts an unquoted value at a
    space: in such a sentence its first word is no value either."""
    word = secret.rstrip(".!?\u2026")   # the rule takes the full stop of the sentence into the value
    if not _SECRET_WORD_LABEL_RE.match(text, label_start) or not (word != secret or _PROSE_GOES_ON_RE.match(text, end)):
        return False
    before = text[_line_start(text, label_start):label_start]
    if _STRUCTURED_LINE_RE.match(before):
        return False   # a comment, a list, a table, a quote, a log level or a time stamp: `INFO note. The secret: ...`
    det = ((len(before) <= 80 and _DETERMINER_AT_START_RE.fullmatch(before))
           or _DETERMINER_AFTER_SENTENCE_RE.search(before[-80:]))
    if not det or not det.group("det")[0].isupper():
        return False   # a sentence starts with a capital; a key of a file (`the secret: ...`) mostly does not
    # a run of two or three letters (abababab) has common pairs too, and no word of 8 letters is one
    return (len(set(word.lower())) >= 4 and reads_as_word(word)
            and (word.islower() or word[1:].islower()))
# a test result, not a password after the label `pass`: `--- PASS: TestUpload/large_file` (go test -v),
# `PASS: test_login` and `PASS: tests/test_api.py::test_get` in a merge request or a job log (gateway shadow,
# 2026-10-28). Only the bare word pass: a value after `password:` stays a value
_PASS_LABEL_RE = _LazyRx(r"(?i:(?<![\w-])pass)[ \t]*:[ \t]*$")
_TEST_NAME_RE = _LazyRx(r"(?:Test|Benchmark|Example|Fuzz)(?:[A-Z0-9_]\w*)?(?:/\S*)?|test_\w+"
                        r"|[\w./-]+\.py::\S+")
_PROSE_AFTER_RE = _LazyRx(r" (?:and|or|of|for|with|to|in|the|is|are|und|oder|der|die|das|mit|für|ist|sind)"
                             r"(?![^\W_])")


def _number_of(secret: str) -> str:
    """The value without its quotes and the full stop of a sentence: `TOKEN_TTL = 3600.`"""
    v = secret.strip("\"' ")
    return v[:-1] if v.endswith(".") else v


def _in_table_cell(text: str, start: int) -> bool:
    """The value at `start` sits in a row of a markdown table."""
    return text[_line_start(text, start):start].lstrip().startswith("|")


_MEASURE_LABEL_RE = _LazyRx(r"(?i)(?<![a-z])(?:ttl|timeout|expir\w*|lifetime|max|min|len|length|size|count|limit"
                               r"|port|age|seconds|minutes|hours|days|retries|interval|ms|budget|refresh|rotation|cost"
                               r"|price|quota|window|delay|offset|threshold|rate|bytes|exp|iat|nbf|at|counter|index"
                               r"|generation)(?![a-z])")
# a label that names a secret: a UUID after it is one (Postmark server token, Scaleway secret key, a uuid4 API key)
_SECRET_LABEL_RE = _LazyRx(r"(?i)(?:token|secret[_-]?key|secret|secret[_-]?value|api[_-]?key|apikey|access[_-]?key"
                              r"|auth[_-]?key|\w+[_-]key|password|passwd|pwd|passphrase)\\?[\"']?\s*(?::=|=>|[:=])\s*\\?[\"'`]?$")
_ELISION_RE = _LazyRx(r"(?:\.\.\.|\u2026)$")
def _names_no_secret(text: str, start: int, value: str = "") -> bool:
    """The label before the value names a cursor, a key that is an identifier, or the time or the state of a secret
    (fields.names_no_secret; gateway field report, 2026-10-29: in maisecrets mode a masked cursor could not be sent
    back, so paging broke)."""
    m = _LABEL_WORDS_TAIL_RE.search(text, max(_line_start(text, start), start - 80), start)
    if not m:
        return False
    label, words = m.group(2), _fields.label_words(m.group(2))
    if _fields.is_time_or_state(words) or _fields.is_an_id(words) or _fields.is_a_revision(words, value):
        return True
    # a cursor or an identifier key only in the spelling of an API: a quoted key or camelCase. GITHUB_SYNC_TOKEN= in an
    # env file and repo_sync_token: in a CI file name a credential (Fable review, 2026-10-30)
    api = bool(m.group(1)) or ("_" not in label and "-" not in label and label != label.upper()
                               and label != label.lower())
    return api and (_fields.is_cursor(words) or _fields.is_handle_key(words))


# a label that names a derived thing: secret_id, password_hash, token_type, hashed_secret. Anchored at the value: in
# `secret_name: x, password: <value>` the password stays a hit
_DERIVED_LABEL_RE = _LazyRx(
    r"(?i)(?:(?:secret|password|passwd|pwd|token|key)s?[_-]?(?:id|name|hash|hashed|len|length|path|file|arn|ref|url|uri"
    r"|version|type|policy|rules?|last(?:_\w+)?)|hashed_(?:secret|password|token)|(?:secret|password|token|key)Id"
    r"|(?:secret|password|token)Name)"
    r"\\?[\"']?\s*(?::=|=>|[:=])\s*\\?[\"'`]?$")

def _yyyymmdd(v: str) -> bool:
    """An 8-digit number in the shape of a date of the years 1900 to 2099: 20231015. On purpose the shape, not the
    calendar: 20230231 is no day, but next to "account" it reads as a date field, not as an account number."""
    return len(v) == 8 and v.isdigit() and v[:2] in ("19", "20") and "01" <= v[4:6] <= "12" and "01" <= v[6:] <= "31"


def _label_before(text: str, start: int) -> str:
    """The label of the value at `start`: `TTL_REFRESH_TOKEN` in `TTL_REFRESH_TOKEN = 15552000`."""
    m = _LABEL_TAIL_RE.search(_before_value(text, start))
    return m.group(1) if m else ""


def _pass_equals_user(whole: str, secret: str) -> bool:
    """`postgres:postgres@`, `curl -u admin:admin`: a password equal to the user name is a default."""
    sec = secret.strip("\"' ")
    if ":" in sec:    # curl-auth-user: the secret group is user:pass
        u, _, pw = sec.partition(":")
        return u != "" and u.strip("\"' ").lower() == pw.strip("\"' ").lower()
    w = whole.strip("\"' ")
    head = w.split("://", 1)[1] if "://" in w else w
    user = head.split(":", 1)[0].strip("\"' ").rsplit(" ", 1)[-1]
    return user != "" and user.lower() == sec.lower()


def _line_of(text: str, start: int, end: int) -> str:
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", end)
    return text[a: b if b >= 0 else len(text)]


# generic-api-key's first value branch ends at 150 characters; a longer value is a run of its base64 branch, where one
# of its 1,053 stop words of [a-z0-9+/] occurs by chance (16 of 33 random runs of 3,164 characters, #115). Words joined
# by + or / or in camel case are such a run too, and so is base64 of a PEM banner: there the stop words still apply
# (random runs: at most 0.08 words)
_STOPWORDS_UP_TO = {"generic-api-key": 150}


def _allowed(rule: Rule, text: str, m: re.Match, secret: str) -> bool:
    """True when an allowlist says this hit is fine (i.e. skip it)."""
    long_run = len(secret) > _STOPWORDS_UP_TO.get(rule.id, len(secret))
    if (rule.stopwords and any(s in secret.lower() for s in rule.stopwords)
            and (not long_run or _wordlike(secret) >= 0.5 or _pem_banner(secret))):
        return True
    whole = m.group(0)
    if long_run:
        # the label part only: `keyup` or `keyid` in a random run is chance too, and `[a-z0-9-]*?api…:jar:` is quadratic
        # on a long run of [a-z0-9-] (24,000 characters: 3.6 s, Gate B of #115)
        cut = whole.find(secret)
        whole = whole[:cut] if cut >= 0 else whole
    for rx, target in rule.allow_regexes:
        # "match" is the whole match: `keyboard = …`, `public_key: …`, `api_version = …` are allowed
        # by their label, which the secret alone never shows (false-positive corpus, 2026-09-27)
        if target == "line":
            probe = _line_of(text, m.start(), m.end())
        else:
            probe = whole if target == "match" else secret
        if rx.search(probe):
            return True
    return False


_TOKEN_CHAR_RE = _LazyRx(r"[A-Za-z0-9_\-]")
# GitLab's routable token: payload, ".", version (2 base36), ".", length (2) and CRC32 (7) in base36: 9 characters;
# the older form has one dot: payload, ".", 9 characters (lib/authn/token_field/generator/routable_token.rb)
_ROUTABLE_TAIL_RE = _LazyRx(r"\.(?:[0-9a-z]{2}\.)?[0-9a-z]{9}(?![0-9A-Za-z_-])")
_GITLAB_PREFIX_RE = _LazyRx(r"gl[a-z]+-")


def _lower(text: str) -> str:
    """Lower case for the prefilters and context words. The Turkish capital İ lowers to i plus a
    combining dot, so `ŞİFRE:` held no `ifre` (Codex review, 2026-09-28); the dot is dropped. The
    result is not the length of the input: never take an offset of the original into it."""
    return text.lower().replace("i\u0307", "i")


# X-Amz-Credential=AKIA…/20261008/eu-central-1/s3/aws4_request: the access key id names the key, it is not the
# secret half; a presigned URL carries it in the clear by design (corpus of 0.6.7: 142 such hits in tool output)
_SIGV4_CREDENTIAL_RE = _LazyRx(r"\b(?i:x-amz-credential|credential)(?:=|%3[Dd])$")
# and the scope that must follow it: /date/region/service/aws4_request, plain or percent-encoded. A bare
# Credential=AKIA… is no SigV4 scope and stays a hit (codex review of 0.6.8)
_SIGV4_SCOPE_RE = _LazyRx(r"(?:/|%2[Ff])\d{8}(?:/|%2[Ff])[a-z0-9-]+(?:/|%2[Ff])[a-z0-9-]+(?:/|%2[Ff])aws4_request"
                             r"(?=$|[\s&,;\"'#])")    # then a query or header separator: not aws4_requestX (codex)
# a whole reference or a whole date in the password place of a URL: redis://:%24%7BREDIS_PASSWORD%7D@…,
# redis://:2026-10-08@…; an encoded $ or { inside a real password stays a value (codex, Opus review of 0.6.8)
_URL_PASSWORD_NOT_A_VALUE_RE = _LazyRx(r"%24[A-Za-z_][A-Za-z0-9_]*|%24%7[Bb][A-Za-z_][A-Za-z0-9_]*%7[Dd]"
                                          r"|\d{4}-\d{2}-\d{2}")    # a time has a colon, which this rule never takes


def _url_password_not_a_value(v: str) -> bool:
    """A whole encoded reference, or a date the calendar has (2026-02-31 is a value: codex review of 0.6.8)."""
    if not _URL_PASSWORD_NOT_A_VALUE_RE.fullmatch(v):
        return False
    if v.startswith("%"):
        return True
    import datetime
    try:
        datetime.date.fromisoformat(v)
    except ValueError:
        return False
    return True


# PostgreSQL's tools take --password (-W) as a switch with no value (Gate B of 0.6.15)
_PG_TOOL_RE = _LazyRx(r"(?<![\w-])(?:psql|pg_dump|pg_dumpall|pg_restore|pg_basebackup|createdb|dropdb|createuser"
                         r"|dropuser|vacuumdb|reindexdb|clusterdb|pgbench)(?:\.exe)?(?![\w-])")


def _command_start(text: str, pos: int) -> int:
    """The start of the shell command that holds pos: after the last | ; & on its line (round 2 of 0.6.15)."""
    a = _line_start(text, pos)
    cut = max(text.rfind(c, a, pos) for c in "|;&")
    return cut + 1 if cut >= a else a


def _containers_are_no_label(rule_list) -> bool:
    """A key that names a list of records (headers, items) is no field label for the built-in rules (#160). A rule of
    your own may read such a word, so a scan with one keeps it. In the detector's ranked list they come last; a list
    that a caller gives is read whole."""
    if rule_list is not None:
        return not any(_runs_after_personal(r) for r in rule_list)
    rs = rules()
    return not (rs and _runs_after_personal(rs[-1]))


def scan(text: str, enabled: set[str] | None = None, channel: str = "prompt", path: str = "",
         rule_list: list[Rule] | None = None, *, fields=None) -> list[Match]:
    """Return non-overlapping matches, leftmost first; the first rule to claim a span wins. channel "tool" (a tool
    result or a file) takes a password after a password label without evidence of chance, and the cells of a
    password export (path: the file the text came from, if any). `rule_list` scans with those rules and the password
    export of a tool result, without the allow list and the sources (`maisecrets rules check`).
    `enabled` names rules by id or by key (maisecrets/detection/registry.py): an id that two rules share enables both,
    a key one
    of them. A text that is not a str (bytes, None) raises TypeError; a subclass of str is a str. `fields`, a list of
    (start, end, name) with a field path as name, adds what each field name says as a label before its value would
    (maisecrets/detection/fields.py); without it the scan is the one of before."""
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, not {type(text).__name__}")
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel {channel!r}; the known ones: prompt, tool")
    spans = _fields.checked(text, fields, _containers_are_no_label(rule_list)) if fields is not None else ()
    # the channel and the path travel as arguments: a nested scan (is_fixture) or a scan in another thread has its own
    from .text_index import field_spans
    # an export that starts a field starts a line (#208); without fields of its own the caller's spans hold
    with field_spans(text, [(s, e) for s, e, _n in spans]) if spans else contextlib.nullcontext():
        hits = _scan(text, enabled, rule_list=rule_list, channel="tool" if channel == "tool" else "prompt",
                     path=path or "")
    try:
        hits = _fields.added(text, hits, spans, lambda t: scan(t, enabled, channel, "", rule_list)) if spans else hits
        if channel == "tool" and rule_list is None and "|" in text:
            hits = _fields.md_key_value_hits(text, hits, lambda t: scan(t, enabled, channel, "", rule_list))
        if channel == "tool" and rule_list is None and ("\x1b]" in text or "\x9d" in text):   # titles alone (#213)
            hits = _titles.add(text, hits, lambda t: scan(t, enabled, channel, "", rule_list))
    except ScanIncomplete as cut:   # fields.added gives the hits of this text, also of the rows before (#203)
        raise ScanIncomplete(list(cut.findings if cut.findings is not None else hits)) from None
    return hits


# a label rule (LABEL_RULES): its header labels the cell, so a word in it is stored quiet and a fixture in test code
# is dropped, as after `password:`
EXPORT_RULE = "label-password-export"
EXPORT_KEY = "export:" + EXPORT_RULE    # its key in maisecrets/detection/registry.py: `enabled` takes either
# the file names of password exports: a browser's (Chrome, Edge, Firefox, Safari), Bitwarden, 1Password, LastPass,
# KeePass and KeePassXC, Dashlane, and any table whose name says passwords
_EXPORT_NAME_RE = _LazyRx(r"(?i)(?:passw|kennw|logins?\b|bitwarden|1password|lastpass|keepass|dashlane|enpass"
                             r"|nordpass|roboform)[^/\\]*\.(?:csv|tsv|txt)$")
def _outside_placeholders(text: str, a: int, b: int) -> list:
    """The parts of text[a:b] outside complete references (References.cell_spans), each trimmed: a reference is no
    value."""
    parts, pos = [], a
    for ra, rb in _references().cell_spans(text, a, b):
        parts.append((pos, ra))
        pos = rb
    parts.append((pos, b))
    out = []
    for pa, pb in parts:
        while pa < pb and text[pa] in " \t":
            pa += 1
        while pb > pa and text[pb - 1] in " \t":
            pb -= 1
        if pb > pa:
            out.append((pa, pb))
    return out


# a header row starts at the start of its line (code is indented) and each cell is a column name: up to four words,
# no brackets, operators or colons (a signature `def login(user, password):`, a call, a list line ending in a comma)
_HEADER_LINE_RE = _LazyRx(r" {0,40}[\"'\w]")
_HEADER_CELL_RE = _LazyRx(r"[ \t]*\"?[A-Za-z][\w.#/-]*(?: [\w.#/-]+){0,3}\"?[ \t]*")
_NAME_RE = _LazyRx(r"\"?[A-Za-z][\w.-]*\"?")
_EXPORT_HINT_RE = _LazyRx(r"pass|pwd|kennw|totp|otp|secret|apikey|api_key|private_?key|access_?token")


def _export_hits(text: str, low: str, path: str = "") -> list:
    """The values in the password, TOTP and secret columns of a password export: a table whose header row names a
    secret column and an entry column (url, username, name, title, ...), or a secret column alone when the file name
    is an export's (passwords.csv, bitwarden_export.csv, ...). No rule finds a bare password in a cell: an export read
    whole put every password in front of the model."""
    if not _EXPORT_HINT_RE.search(low):
        return []
    by_name = bool(path) and _EXPORT_NAME_RE.search(path) is not None
    out = []
    pos = 0
    n = len(text)
    from .text_index import at_field_end, line_starts_inside, next_value, table_end
    from .export_cells import goes_on, header_urls, row_urls
    from .personal import _password_cell
    more = 10000    # rows read past the field of their header, in all: each is read again for a header of its own
    inside = line_starts_inside(text)   # a field that starts inside a line starts a line too (#208)
    while pos < n:
        end = text.find("\n", pos)
        end = n if end < 0 else end
        k = bisect.bisect_right(inside, pos)
        cut = k < len(inside) and inside[k] < end
        if cut:
            end = inside[k]
        line = text[pos:end].lower()   # not low: a lowered text can be longer than the original (Turkish I)
        header = None
        if _EXPORT_HINT_RE.search(line) and _HEADER_LINE_RE.match(line):
            best = None
            indent = len(line) - len(line.lstrip(" "))      # an export quoted in a message or a list (#222)
            for delim in _EXPORT_DELIMITERS:
                if delim not in line:
                    continue
                cells, nxt = _csv_cells(text, pos + indent, delim)
                if indent and any(text[a:a + 1] == " " for a, _b in cells):
                    continue   # `    name, password, email`: the arguments of indented code
                if len(cells) < 2 or not all(_HEADER_CELL_RE.fullmatch(text[a:b]) and (
                        text[a - 1:a] == '"' or " " not in text[a:b].strip()) for a, b in cells):
                    continue   # each cell a column name, of several words only when quoted: code, SQL, prose and
                    # a test table are no header
                if len(cells) == 2 and not by_name and not all(_NAME_RE.fullmatch(text[a:b]) for a, b in cells):
                    continue   # two columns: names without a space (user_name,password), never `user, password`
                kinds = [_export_column(text[a:b]) for a, b in cells]
                if "SECRET" in kinds and ("ID" in kinds or by_name) and (best is None or len(cells) > len(best[1])):
                    best = (delim, cells, kinds, nxt, indent > 0)
            header = best
        if header is None:
            pos = end if cut else end + 1
            continue
        delim, cells, kinds, pos, indented = header
        secret_cols = [i for i, k in enumerate(kinds) if k == "SECRET"]
        width = len(cells)
        weak = width == 2 and not by_name
        at = cells[0][0]
        limit = table_end(text, at)   # the rows end with the field of the header (Gate A of #208)
        # `resume`: where the search for the next header goes on when the rows are extra findings only
        first, want, resume = None, None, -1
        text_mode = text.startswith("\r\n", pos) and text.startswith("\r\r\n", pos - 1)
        if text_mode:       # the header's line ends in CR CR LF: its rows do too
            resume, pos = pos, pos + 2
        while True:
            if resume >= 0 and more <= 0:
                break
            if pos >= limit or (text.startswith(("\n", "\r\n"), pos) and at_field_end(text, pos, limit)):
                # the table may go on in the next string of the record (#220). These rows only add findings: the
                # search for the next header goes on at the end of this field, so a table of its own there is read
                resume = pos if resume < 0 else resume
                at = next_value(text, at)
                if at >= n:
                    break
                row, _nxt = _csv_cells(text, at, delim, text_mode)
                if want is None:
                    want = row_urls(text, first) if first else header_urls(text, cells)
                if not goes_on(text, secret_cols, want, first is not None, row):
                    break
                pos, limit = at, table_end(text, at)
                want = want if first else None
            if text.startswith(("\n", "\r\n", "\r\r\n") if text_mode else ("\n", "\r\n"), pos):
                break   # an empty line ends the table
            row, nxt = _csv_cells(text, pos, delim, text_mode)
            if len(row) != width:
                break   # no longer a row of this table: an export's rows all have the header's width
            first = first or row
            more -= resume >= 0
            for i in secret_cols:
                if i < len(row):
                    a, b = row[i]
                    while a < b and text[a] in " \t":
                        a += 1
                    while b > a and text[b - 1] in " \t":
                        b -= 1
                    if b <= a or _not_a_cell_value(text[a:b]) or (weak and _WHITESPACE_RE.search(text, a, b)):
                        continue   # a two-column table is a weaker sign: a cell with a space there is prose
                    if indented and not _password_cell(text[a:b]):
                        continue   # so is a table behind spaces: it can be code
                    for pa, pb in _outside_placeholders(text, a, b):
                        out.append(Match(EXPORT_RULE, "SECRET", text[pa:pb], pa, pb))
            pos = nxt
        pos = pos if resume < 0 else resume
    return out


def _scan(text: str, enabled: set[str] | None = None, _copy: bool = False,
          rule_list: list[Rule] | None = None, channel: str = "prompt", path: str = "") -> list[Match]:
    """_copy: the text is the normaliser's cleaned copy of a tool result, which is not cleaned again."""
    lap = _timing.lap(_STEP_NAMES)   # the slowest step (#118); None without a record: no clock read
    try:
        return _scan_steps(text, enabled, _copy, rule_list, channel, path, lap)
    finally:
        if lap is not None:
            lap.close(time.monotonic())   # also when a deadline or an error ends the step
        _label_starts.release()   # a long text and its copy are not kept past the scan (#129)


def _scan_steps(text: str, enabled, _copy: bool, rule_list, channel: str, path: str, lap) -> list[Match]:
    if not text:
        return []
    low = _lower(text)
    found: list[Match] = []
    taken_starts: list[int] = []
    taken_ends: list[int] = []
    allowed = allow_list()[0] if rule_list is None else frozenset()
    allowed_spans: list[tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        """Whether [a, b) overlaps a span already taken. The spans never overlap each other, so only the two
        neighbours by start can; a scan over all of them was quadratic in the hits (review of b4a7c54)."""
        i = bisect.bisect_left(taken_starts, a)
        return (i > 0 and taken_ends[i - 1] > a) or (i < len(taken_starts) and taken_starts[i] < b)

    def take(m: Match, own: bool = False) -> None:
        """Take the span and report it, unless the allow list names the value exactly. An allowed value takes no span:
        a later rule whose hit is longer still reports it (an allowed domain let the whole e-mail address through;
        Opus review of block 1). A later hit inside an allowed value of a built-in rule is a part of that value and
        is not reported; an allowed hit of a rule of your own (`own`) reserves nothing."""
        if m.value in allowed:
            if not own:
                allowed_spans.append((m.start, m.end))
            return
        if any(a <= m.start and m.end <= b for a, b in allowed_spans):
            return
        i = bisect.bisect_left(taken_starts, m.start)
        taken_starts.insert(i, m.start)
        taken_ends.insert(i, m.end)
        found.append(m)
    if channel == "tool" and not _copy and (enabled is None or EXPORT_RULE in enabled or EXPORT_KEY in enabled):
        # first: a cell of a password export is a value as a whole, and no other rule claims a part of it
        if lap:
            lap("export", time.monotonic())
        for m in _export_hits(text, low, path):
            take(m)
        from .text_index import spans_of
        for a, b in spans_of(text):        # each fields= span alone, as a scan of its string (#208)
            seg = text[a:b]
            for m in _export_hits(seg, seg.lower(), ""):    # a field is no file: no path, as _fields.added
                if not overlaps(m.start + a, m.end + a):
                    take(_replace(m, start=m.start + a, end=m.end + a))
        if lap:
            lap(None, time.monotonic())
    until = _deadline.current()
    order = rule_list if rule_list is not None else (
        _response_rules(text) or _prefilter.alphabet_order(_det(), _in_scan_order(rules()), text, low))
    # a long text: every gate word in one pass (#129); a scan of chosen rules or of a caller's own list asks as before
    gates = None if enabled is not None or rule_list is not None or len(text) < _prefilter.GATES_MIN else \
        _prefilter.gates(_det(), _in_scan_order(rules()), text, low, until)
    # keyword -> whether the text holds it: the 652 keywords of the rules are 519 texts
    keywords_in: dict = {} if gates is None else gates.keywords
    for rule in order:
        if until is not None or lap:
            now = time.monotonic()
            if lap:
                lap(rule, now)
            if until is not None and now > until:
                raise ScanIncomplete(list(found))   # between rules: the hits so far, in this text's offsets
        if rule is _PERSONAL:
            # the personal data of 0.6.21 and the cleaned copy of the tool channel run after every built-in rule and
            # before the rules of your own: a rule of your own never takes a span that a built-in step would have
            # found (review of the rebase on 0.6.21: a user rule cut an address that the copy saw whole)
            _personal_hits(text, enabled, found, taken_starts, taken_ends, overlaps, channel)
            if until is not None and time.monotonic() > until:
                raise ScanIncomplete(list(found))   # before the copy is built (#203)
            if channel == "tool" and not _copy:
                try:
                    _scan_cleaned_copy(text, enabled, found, taken_starts, taken_ends, channel, path)
                except ScanIncomplete:
                    raise ScanIncomplete(list(found)) from None   # the copy's offsets are not this text's
            continue
        if rule is _TERMS:
            _term_hits(text, enabled, found, taken_starts, taken_ends, overlaps, take)
            continue
        if rule is _IMPORTS:
            _import_hits(text, enabled, found, taken_starts, taken_ends, overlaps, take)
            continue
        if enabled is not None and rule.id not in enabled and rule.key not in enabled:
            continue
        if rule.keywords and not _any_keyword(rule.keywords, low, keywords_in):
            continue
        if _lacks_prefix(rule.prefix, text, low) if gates is None else gates.lacks_prefix(rule.prefix, text, low):
            continue
        if _lacks_required(rule.need, text, low):
            continue
        # a rule that cannot fire without a context word need not run its regex without one
        alone = channel == "tool" and rule.id in CARD_ALONE_IN_TOOL
        if (rule.context and (rule.require_context or rule.score < 0.5) and not alone
                and not (_has_context_word(low, rule.context) if gates is None
                         else gates.has_context_word(rule.context, low, _has_context_word))):
            continue
        own = _runs_after_personal(rule)
        form = rule.form or _registry.form_of(rule.id)    # a rule list a caller built has no form set
        keyword = form == "keyword"
        filters = rule.filters if rule.filters is not None else _registry.filters_of(rule.id)
        hits = _matches(rule, text, channel)
        for m in (_timed(rule, hits, len(text)) if own and rule_list is None else hits):
            if until is not None and time.monotonic() > until:
                raise ScanIncomplete(list(found))     # per hit too: a slow References callback outran the rule checks
            ngroups = rule.regex.groups or 0
            if rule.whole_match:
                g = 0
            elif 0 < rule.secret_group <= ngroups:
                g = rule.secret_group
            else:
                g = next((i for i in range(1, ngroups + 1) if m.group(i)), 0)
            start, end = m.start(g), m.end(g)
            if end <= start:
                continue
            secret = m.group(g)
            if rule.id in PRESIDIO_HYPHEN_TAIL:
                tail = _HYPHEN_DIGITS_TAIL_RE.match(text, end)
                if tail:
                    end = tail.end()
                    secret = text[start:end]
            if "cjk-head" in filters and _is_cjk(secret[0]):
                # the address took the Japanese, Chinese or Korean words before it (\w holds their letters)
                k = next((i for i, ch in enumerate(secret) if not _is_cjk(ch)), len(secret))
                start += k
                secret = text[start:end]
                if not secret or secret[0] in "@.":
                    continue
            # scheme://user:<password>@host.example: a SECRET, no address (#39)
            userinfo = _url_userinfo(text, start + secret.find("@")) if "url-userinfo" in filters else None
            if "base64-wrapped-end" in filters:
                end = _base64_wrapped_end(text, start, end)   # the further lines of a wrapped value
                secret = text[start:end]
            if ("escaped-label-quote" in filters and "\\" in (m.group(2) or "")
                    and text[start - 2:start] not in ('\\"', "\\'")):
                # the label's quote is escaped: JSON inside a string, whose values are escaped strings. A value without
                # an escaped quote is code or a literal: `\"access_token\": finding[\"secret\"]` (19 hits in the
                # vendored rules file, Gate A of 0.6.15), an escaped null (Gate B)
                continue
            if secret.endswith("\\") and text[end:end + 1] in ("\"", "'") and "escaped-value-quote" in filters:
                secret, end = secret[:-1], end - 1   # {\"password\":\"<value>\"}: the backslash escapes the quote
            if ("escaped-label-quote" in filters and "\\" in (m.group(2) or "")
                    and not _label_value_ok(secret)):
                continue   # {\"passwordLastChanged\":\"2024-10-01T12:00:00Z\"}: the new escaped path, no password
            if rule.quote_group and not m.group(rule.quote_group):
                if secret and _is_cjk(secret[0]) and sum(map(_is_cjk, secret)) >= 2:
                    # 密码：至少8位（含1个大写字母）: a sentence in Chinese or Japanese after the label is a rule for
                    # the password, no value (a value of CJK letters alone is no password a person types)
                    continue
                if _has_cjk(secret) and not _is_cjk(secret[0]):
                    # 密码：<value>，请保密: Chinese and Japanese put no space after the value, so its end is the
                    # first CJK letter or fullwidth sign. A value that starts with one is cut by no rule here
                    k = next(i for i, ch in enumerate(secret) if _is_cjk(ch))
                    secret = secret[:k]
                    end = start + len(secret)
                cut = _WHITESPACE_RE.search(secret)
                if cut:
                    # the regex never ends a value on a comma; the cut keeps that rule
                    secret = secret[:cut.start()].rstrip(",")
                    end = start + len(secret)
                    if _CAPITALISED_WORD_RE.fullmatch(secret):
                        continue
            if keyword and _ANCHOR_OR_TAG_RE.fullmatch(secret.strip()):
                # a quoted scalar is never an anchor: the colon must stand right before it (review of b4a7c54)
                nxt = re.match(r"[ \t]+([^\s#]+)", text[end:end + 300])
                if nxt:
                    # password: &pw <value>, password: !vault <value>: the value follows the anchor or the tag
                    # (review of 3e5d53e: the value after it was never scanned); its quotes are no part of it
                    a, b = end + nxt.start(1), end + nxt.end(1)
                    if b - a >= 2 and text[a] == text[b - 1] and text[a] in "'\"":
                        a, b = a + 1, b - 1
                    start, end = a, b
                    secret = text[start:end]
                elif _before_value(text, start).rstrip(" \t").endswith(":"):
                    continue   # a YAML anchor or alias alone after a colon label: &gitlab_token_fields
            if rule.id in _VALIDATE_FIRST and not VALIDATORS[rule.validator](secret):
                continue   # a word after a password word in a sentence: the cheap check first (else 3x slower)
            if keyword and (is_code_word(secret) or value_is_code(text, start, end, secret)):
                continue
            if _unquoted_reserved_word(rule, text, start, secret):
                continue   # `const secret = readonly;` (#29)
            if "word-path" in filters and _WORD_PATH_RE.fullmatch(secret.strip("'\"")):
                continue
            if keyword and _names_its_label(text, start, secret):
                continue
            if (keyword and _LABEL_SHAPE.fullmatch(secret.strip())
                    and _NAME_LABEL_RE.fullmatch(secret.strip()) and "\n" in text[m.start():start]):
                continue   # the next line is a label of its own: `DB_PASSWORD=\nAPI_KEY=`, `Zugangsdaten:\nBenutzer:`
            if (keyword and _number_of(secret).isdigit()
                    and _MEASURE_LABEL_RE.search(_label_before(text, start))):
                continue   # a limit or a duration: TTL_REFRESH_TOKEN = 2592000, also at the end of a sentence
            if "constant-name" in filters and (_CONSTANT_NAME_RE.fullmatch(secret.strip("\"'`"))
                                               or _fields.content_digest(secret, text[max(0, start - 40):start])):
                continue   # the name of a constant, not its value: PROD-DB-PASS_7
            if "time-or-ratio" in filters and _TIME_OR_RATIO_RE.fullmatch(secret.strip("\"'`")):
                continue   # 0:default after `secret:`
            if "number-list" in filters and _NUMBER_LIST_RE.fullmatch(secret.strip("\"'`")):
                continue   # a list of timings after a field name such as secret_shape_scan, not one value
            if "census-count" in filters and _census_count(text, start, end):
                continue   # token bound=1234 unbound=5: the count of a family in a census, not a token
            if "token-count" in filters and token_count(text, start, secret):
                continue   # total_tokens: <digits>, the count of an LLM usage block (#164)
            if "word-after-secret" in filters and _word_after_secret(text, m.start(1), secret, end):
                continue   # a sentence: an article, secret, a colon and one ordinary word (#26)
            if ("test-result" in filters and _TEST_NAME_RE.fullmatch(secret.strip("\"'`"))
                    and _PASS_LABEL_RE.search(_before_value(text, start))):
                continue   # --- PASS: TestUpload
            if (keyword and secret.isalpha() and secret.islower() and _PROSE_AFTER_RE.match(text, end)
                    and _in_table_cell(text, start)):
                continue   # | token: counts and ... |: a sentence in a markdown table cell goes on after the word
            if "template-value" in filters and secret.startswith("{"):
                continue   # a template: ?token={body['transfer_id']}, ?token={SLACK_AUTO_TOKEN}
            if ("words-not-token" in filters and not any(c.isdigit() for c in secret)
                    and re.fullmatch(r"[A-Za-z]+(?:[_-][A-Za-z]+)+|[A-Z]?[a-z]+", secret)):
                continue   # words, not a token: Bearer test_access_token, the heading Basic Responsibilities
            if "derived-label" in filters and (
                    (_UUID_RE.fullmatch(secret.strip("\"'` ")) and rule.id != "label-prose-key"   # its words name a key
                     and not _SECRET_LABEL_RE.search(
                        text, max(_line_start(text, start), start - 60), start))
                    or (_ELISION_RE.search(secret) and len(secret.rstrip(".\u2026")) < 20)
                    or _names_no_secret(text, start, secret.strip("\"'` "))
                    or _DERIVED_LABEL_RE.search(text, max(_line_start(text, start), start - 60), start)
                    or _fields.file_digest(text, max(_line_start(text, start), start - 60), start, secret)
                    or _fields.figma_id(text, max(_line_start(text, start), start - 60), start, secret)):
                continue   # a UUID, an elided value (sk-...), a label of a derived thing (secret_id, nextPageToken)
                # or the digest of a file (secrets.tar.gz), or the key of a Figma file or component (#22)
            if "user-equals-password" in filters and _pass_equals_user(m.group(0), secret):
                continue
            if ("sigv4-scope" in filters
                    and _SIGV4_CREDENTIAL_RE.search(text, max(field_start(text, start), start - 24), start)
                    and _SIGV4_SCOPE_RE.match(text, end)):
                continue   # the key id in a SigV4 credential scope (a presigned URL, an Authorization header)
            if ("pg-password-switch" in filters and text[start - 1:start] not in "'\""
                    and _PG_TOOL_RE.search(text, _command_start(text, start), start)):
                continue   # `psql --password app_db`: a switch that asks for the password, then the database
            if "url-password-value" in filters and _url_password_not_a_value(secret):
                continue
            if "password-value" in filters and not _ds_value_ok(secret.strip("\"'")):
                continue
            if "encoded-mail-context" in filters and not _encoded_mail_expected(text, start, end):
                continue
            if "phone-shape" in filters and not _phone_ok(text, start, secret):
                continue
            if rule.type == "IP" and _SECTION_BEFORE_RE.search(text, max(field_start(text, start), start - 24), start):
                continue   # a section number: RFC 6749 4.1.2.1, OIDC Core 3.1.2.1, section 7.1.2.3
            if rule.id == "ip#2" and _a_version(text, start, end, secret):
                continue
            if rule.type == "IP" and _a_dotted_date_time(text, start, secret):
                continue   # ….2026.11.08.10.20: a date and time in a message id (#34)
            if overlaps(start, end):
                continue
            if rule.entropy and not _entropy_ok(rule, secret, channel):
                continue
            if rule.drop is not None and rule.drop({"secret": secret, "match": m.group(0), "path": "",
                                                    "line": text[_line_start(text, start):_line_end(text, end)]}):
                continue                     # the betterleaks filter of the rule, or the global one
            if rule.validator:
                try:
                    if (rule.validator == "ds_value" and 0 < start and text[start - 1] in ":="
                            and not _references().inside(text, start)):   # not inside a reference
                        # a value glued to its label, with no space after the colon, is typed on purpose: 6 characters
                        # count. With a space between them 8 stay the floor, against prose such as
                        # "password: string" (field report, 2026-09-27: a 7-letter password passed)
                        ok = _ds_value_ok(secret, min_len=6) and (len(secret.strip()) >= 8 or not _short_word(secret))
                    else:
                        ok = VALIDATORS[rule.validator](secret)
                except (ValueError, IndexError, TypeError):
                    ok = False   # a validator that cannot parse the value has not validated it
                if not ok:
                    continue
                bare = secret.strip("\"'")
                if rule.validator == "ds_value" and channel == "tool" and bare.isascii() and bare.isalpha() \
                        and _dictionary_word(bare) \
                        and not _PASSWORD_LABEL_RE.search(   # the label may end the line before (YAML)
                            text, min(m.start(), max(_line_start(text, start), start - 40)), start):
                    # an English word after a token or key label in a tool result is prose or code (a token named
                    # "response" in a doc); after a password or secret label it is a weak password (DB_PASSWORD in a
                    # .env), and a word the person types stays a hit in a prompt (maisecrets#25)
                    continue
            if rule.type == "SECRET" and "seed-phrase" not in filters and looks_like_placeholder(secret):
                # the checksum of a seed phrase is its proof; "example" and "sample" are words of the list
                continue
            labelled = rule.type == "SECRET" and form != "shape"
            # a seed phrase is compared in one form: its words with one space between them
            as_published = " ".join(_WORD_RE_ANY.findall(secret)) if "seed-phrase" in filters else secret
            if _pv.no_person_value(secret, rule.type) or is_public_test_value(as_published, rule.type) and not labelled:
                # a documented test card, key or number that a shape rule found. A published key that a label assigns
                # (PROD_PASSWORD=<the Stripe docs key>) is used as a credential and stays a hit: being public does not
                # make the same bytes no secret there (review of 0.6.12). The label rules run first, so no later rule
                # claims a span around a skipped key; a value of another type around a test card stays its own hit
                continue
            if rule.type == "SECRET" and len(secret) >= 16 and len(set(secret[-12:])) <= 1:
                continue   # a prefix and one repeated character: glpat-AAAAAAAAAAAAAAAAAAAA is a placeholder
            if alone and not _card_shaped(text, start, secret) and not _has_context_word(
                    _lower(text[max(0, start - 80):min(len(text), end + 40)]), rule.context):
                continue   # without a card word, only a number written as a card: groups and an issuer prefix
            if (rule.score < 1.0 or rule.require_context) and not alone:
                # presidio semantics: a weak shape passes only with a context WORD nearby
                # cut from the original text, then lowered: a lowered text is not the same length (the
                # Turkish İ lowers to two characters), so its offsets are not the original's
                window = _lower(text[max(0, start - 80):min(len(text), end + 40)])
                has_context = _has_context_word(window, rule.context)
                if rule.require_context and not has_context:
                    continue
                if rule.score < 0.5 and not has_context:
                    continue
                if rule.id in PRESIDIO_NO_DATE and _yyyymmdd(secret):
                    continue
                if rule.id in PRESIDIO_WHOLE_DIGIT_RUN and (
                        re.match(r"-[A-Za-z0-9]", text[end:end + 2])
                        or re.search(r"[A-Za-z0-9]-$", text[max(0, start - 2):start])):
                    continue
                if rule.id in PRESIDIO_WHOLE_TOKEN:
                    while start > 0 and text[start - 1].isascii() and text[start - 1].isalnum():
                        start -= 1
                    while end < len(text) and text[end].isascii() and text[end].isalnum():
                        end += 1
                    secret = text[start:end]
                label_window = PRESIDIO_LABEL_BEFORE.get(rule.id)
                if label_window:
                    line_start = text.rfind("\n", 0, start) + 1
                    if not _has_context_word(_lower(text[max(line_start, start - label_window):start]), rule.context):
                        continue
            if _allowed(rule, text, m, secret):
                continue
            # a reference is never a hit, alone or inside a larger span such as the user:pass of a curl command
            # around one (the README example was flagged, 2026-09-26)
            if _references().hit_is_a_reference(text, start, secret):
                continue
            if rule.type == "SECRET":
                # a fixed-length shape (betterleaks: glpat-[\w-]{20}) stops inside a longer token and
                # the tail would stay in the clear (4 chars of a 24-char token, 2026-09-26): the
                # value runs to the end of the token characters
                end2 = end
                gitlab = _GITLAB_PREFIX_RE.match(secret)
                while end2 < len(text) and end2 - end < (400 if gitlab else 128) and _TOKEN_CHAR_RE.match(text[end2]):
                    end2 += 1
                if gitlab and end2 - end > 128 and not _ROUTABLE_TAIL_RE.match(text, end2):
                    # the payload of a routable GitLab token runs up to 235 characters before its ".01.<id>" tail
                    # (routable_token.rb), past the 128; a run without that tail keeps the bound (0.6.20)
                    end2 = end + 128
                if end2 > end and _TOKEN_CHAR_RE.match(secret[-1]) and not overlaps(end, end2):
                    end = end2
                    secret = text[start:end]
                # a routable GitLab token ends in ".<version>.<id>" (glpat-...CA.01.0y0znlm9w): the token
                # characters stop at the dot, and the tail stayed in the clear (field report, 2026-10-06)
                tail = _ROUTABLE_TAIL_RE.match(text, end) if _GITLAB_PREFIX_RE.match(secret) else None
                if tail and not overlaps(end, tail.end()):
                    end = tail.end()
                    secret = text[start:end]
            if (keyword and len(secret) > 1 and secret[-1] in _SENTENCE_STOP
                    and (end >= len(text) or text[end].isspace())):
                # `password: <value>.` ends a sentence: the stop is no part of the value, or the store keeps a wrong
                # password (field report, 2026-10-16). A value that ends with a dot is written in quotes. The checks
                # above judged the value with its stop, as before: the cut moves the end of a hit, never makes one
                # one stop; two dots or more are an ellipsis and stay (tests/test_leak_direction.py: <value>!...)
                cut = len(secret) if secret.endswith("..") else len(secret) - 1
                end -= len(secret) - cut
                secret = secret[:cut]
            if rule.type == "PHONE":
                ext = _PHONE_EXTENSION_RE.match(text, end)
                if ext:
                    end = ext.end()
                    secret = text[start:end]
            if userinfo is not None:
                a, b = userinfo
                how = _url_password(text, a, text[a:b], enabled, rule_list is None)
                if how == "drop" or how == "secret" and overlaps(a, b):
                    continue
                if how == "secret":
                    take(Match("ds-basic-auth", "SECRET", text[a:b], a, b), own)
                    continue
            label = digit_label(text, start, secret) if keyword else None
            take(Match(rule.id, rule.type, secret, start, end, label=label), own)
    found.sort(key=lambda x: x.start)
    return found


_PERSONAL = object()             # the place of _personal_hits in the scan order
# the extension right after a phone number is part of it: (212) 555-0143x204, +1 212 555 0143 ext. 31. A phone hit
# that stopped before it left the extension in the clear (Benchmark V2, Gretel dev: 61 numbers found in part)
_PHONE_EXTENSION_RE = _LazyRx(r"(?i)[ ]?(?:x|ext\.?|extension)[ ]?\d{1,6}(?![\w.]?\d)")
_TERMS = object()                # the place of _term_hits: registry phase "terms", after the rules of your own
_IMPORTS = object()              # the place of _import_hits: registry phase "imports", after the terms
_STEP_NAMES = {_PERSONAL: "personal", _TERMS: "terms", _IMPORTS: "imports"}   # their names in ScanTiming.slowest_rule


_runs_after_personal = _registry.runs_after_personal


def _in_scan_order(every: list) -> tuple:
    """The rules of a list in scan order (registry.scan_order), kept per list: a scan pays for it once."""
    d = _det()
    if d._order[0] is not every:
        d._order = (every, _registry.scan_order(every, _PERSONAL, _TERMS, _IMPORTS))
    return d._order[1]


def _personal_steps(enabled, channel: str, kinds, kv_kinds) -> tuple:
    """Which sub-steps of _personal_hits run: (personal.hits, names_above_bank, key_values.hits). A step whose kinds
    `enabled` all turns off is not run: its hits were dropped after it (#59, the session audit spent 29 % there). The
    steps run whole: a key-value hit at a span of a personal hit is dropped, so key_values needs the other two."""
    def on(ks):
        return enabled is None or any(k in enabled or "personal:" + k in enabled for k in ks)
    kv = channel == "tool" and on(kv_kinds)
    bank = channel == "tool" and (kv or on(("name-after-label",)))
    return kv or bank or on(kinds), bank, kv


def _personal_hits(text: str, enabled, found: list, taken_starts: list, taken_ends: list, overlaps,
                   channel: str = "prompt") -> None:
    """Personal data after a label or in a fixed form (maisecrets/detection/personal.py), after every other rule: a
    span that
    another rule took stays its own, and a placeholder or a documentation value is no hit."""
    try:
        from . import personal
    except ImportError:   # a copy of detect.py without its sibling modules
        return
    allowed, off = allow_list()
    by_start, gone = None, set()
    company: list = []
    from . import key_values
    from .holder_line import company_follows, names_above_bank   # a name line above a bank block (#40)
    run, bank, kv = _personal_steps(enabled, channel, personal.RULE_IDS, key_values.KINDS)
    if not run:
        return
    every = personal.hits(text, channel, _pii_regions_cached(), company)
    if bank and ":" in text and "\n" in text and not _deadline.passed():   # each part checks the deadline (#203)
        every += [(s, e, "name-after-label", personal.NAME) for s, e in names_above_bank(text)]
    if kv and not _deadline.passed():   # a name, a password or an id number after a key in structured data (#43, #45)
        old = {h[:2] for h in every}
        every += [h for h in key_values.hits(text) if h[:2] not in old]
    every = sorted(every)
    # the decision belongs to an address rule that runs: a rule that `enabled` or the allow list turns off decides
    # nothing (Gate B of this change)
    company = [c for c in company if (enabled is None or c[4] in enabled or "personal:" + c[4] in enabled)
               and not (off and c[4] in off)]
    if company and not _deadline.passed():   # a cut step lacks a name that keeps the mask (#203)
        _free_company_numbers(text, found, taken_starts, taken_ends, company,
                              [(s, e) for s, e, _, t in every if t == personal.NAME])
    for start, end, kind, typ in every:   # no deadline check: it adds what the step found, also after a cut
        if enabled is not None and kind not in enabled and "personal:" + kind not in enabled:
            continue
        if typ == personal.PHONE:
            ext = _PHONE_EXTENSION_RE.match(text, end)
            if ext:
                end = ext.end()
        value = text[start:end]
        if value in allowed or (off and kind in off):
            continue   # the allow list holds for these rules too: an exact value, or `rule: <id>`
        if kind == "name-after-label" and company_follows(text, start, end):
            continue   # Kontoinhaber: Musterbau Schmidt GmbH: a legal form after the words names a company (#40)
        low = value.lower()
        if _references().has_marks(value) or "example" in low or low in personal.PLACEHOLDER_NAMES \
                or looks_like_placeholder(value) or is_public_test_value(value, typ) \
                or _pv.no_person_value(value, typ):
            continue
        if kind in personal.ONLY_WIDENS and not overlaps(start, end):
            continue   # a form that only completes a hit another rule made: alone it would mask company addresses
        if overlaps(start, end):
            # an address takes the postcode that a region rule found inside it (de-plz): the whole address is the
            # value. A phone number wrapped over two lines takes the first line that the phone rule found. A phone
            # number after a phone word takes a US licence or passport number that a document rule found in its
            # digits (`phone: 555 1234567` near a licence word lost all but its last seven digits, release gate of
            # 0.8.2). Any other hit keeps its span
            lo, hi = bisect.bisect_left(taken_starts, start), bisect.bisect_left(taken_starts, end)
            if (typ != personal.ADDRESS and kind not in ("phone-wrapped-line", "phone-after-phone-word")) \
                    or hi == lo or hi - lo > 32 or (lo > 0 and taken_ends[lo - 1] > start):
                continue
            if by_start is None:   # once per scan: a list scan per overlap was quadratic in the hits (review)
                by_start = {f.start: f for f in found}
            inside = [by_start[x] for x in taken_starts[lo:hi] if x in by_start]
            inside = [f for f in inside if f.end <= end and f.type not in SECRET_TYPES]
            if kind == "phone-after-phone-word":
                wider = all(f.type in PHONE_TAKES_DOCUMENT for f in inside)
            else:
                wider = typ == personal.ADDRESS or all(f.type == typ for f in inside)
            if not wider or not inside or hi - lo != len(inside):
                continue
            gone.update(id(f) for f in inside)   # removed from `found` once, after the loop
            for f in inside:
                by_start.pop(f.start, None)
                i = bisect.bisect_left(taken_starts, f.start)
                del taken_starts[i], taken_ends[i]
        found.append(Match(kind, typ, value, start, end))
        if by_start is not None:
            by_start[start] = found[-1]
        i = bisect.bisect_left(taken_starts, start)
        taken_starts.insert(i, start)
        taken_ends.insert(i, end)
    if gone:
        found[:] = [f for f in found if id(f) not in gone]


# the document numbers whose pattern is a plain digit run: a phone number after a phone word takes such a hit inside it
PHONE_TAKES_DOCUMENT = frozenset({"US_DRIVER_LICENSE", "US_PASSPORT"})


_WINDOW_BEFORE = 2048  # context a rule may read before a value: a label 200, a context word 80, an AWS key id up to
_WINDOW_AFTER = 512    # four lines of 400 before its secret (aws-secret-after-access-key); after it: a context word 40


def _changed_windows_scan(text: str, norm, enabled, channel: str = "prompt", path: str = "", keep=None) -> list:
    """The hits of the cleaned copy, scanned only around its changed lines: each changed line with the whole lines
    that hold the _WINDOW_BEFORE characters before it and the _WINDOW_AFTER characters after it, windows that touch
    merged. A line the stages left alone holds the hits the raw scan already has, and a rescan of the whole text
    doubled the time of a 70 KB tool result with one coloured line or one JWT."""
    copy, starts, ends = norm.text, norm.starts, norm.ends
    windows: list = []
    a = 0
    n = len(copy)
    while a <= n:
        b = copy.find("\n", a)
        b = n if b < 0 else b
        # the original range of this line, from after the previous line break to this one: deleted characters at
        # its edges and a line that only deleted characters held count as a change (Gate A, round 2)
        oa = ends[a - 1] if a > 0 else 0
        ob = starts[b] if b < n else len(text)
        if (ob - oa != b - a or text[oa:ob] != copy[a:b]) and (keep is None or keep(copy[a:b])):
            wa = copy.rfind("\n", 0, max(0, a - _WINDOW_BEFORE)) + 1 if a > _WINDOW_BEFORE else 0
            wb = copy.find("\n", min(n, b + _WINDOW_AFTER))
            wb = n if wb < 0 else wb
            if windows and wa <= windows[-1][1] + 1:
                windows[-1][1] = max(windows[-1][1], wb)
            else:
                windows.append([wa, wb])
        a = b + 1
    out = []
    fields = _copy_fields(text, starts)
    for wa, wb in windows:
        w = copy[wa:wb]
        with _window_fields(w, fields, wa, wb):
            found = _scan(w, enabled, _copy=True, channel=channel, path=path)
        for m in found:
            out.append(Match(m.kind, m.type, m.value, m.start + wa, m.end + wa, m.score, m.label))
    return out


def _copy_fields(text: str, starts) -> tuple | None:
    """The field starts and value starts of a record scan (text_index.record_fields) in the offsets of its cleaned copy,
    or None outside a record scan: a negative context counts only inside its field in the copy too (#198 L2)."""
    from .text_index import _FIELDS
    fields = _FIELDS.get()
    if fields is None or fields[0] is not text:
        return None
    return ([bisect.bisect_left(starts, s) for s in fields[1]], [bisect.bisect_left(starts, s) for s in fields[2]])


def _window_fields(w: str, fields, wa: int, wb: int):
    """The record fields of one window of the copy, for its scan; a window that starts inside a field starts it."""
    from .text_index import record_fields
    if fields is None:
        return contextlib.nullcontext()
    starts, values = fields
    inside = starts[bisect.bisect_right(starts, wa):bisect.bisect_left(starts, wb)]
    held = values[bisect.bisect_left(values, wa):bisect.bisect_left(values, wb)]
    return record_fields(w, [0] + [c - wa for c in inside], [c - wa for c in held])


def _scan_cleaned_copy(text: str, enabled, found: list, taken_starts: list, taken_ends: list,
                       channel: str = "prompt", path: str = "") -> None:
    """The tool channel also scans a copy of the text without terminal and encoding disguises (ANSI codes, zero-width
    characters, HTML entities, fullwidth letters, base64 and hex runs: maisecrets/detection/normalise.py). A hit of the
    copy
    redacts its original range, hidden characters included. The raw text's own hits came first and keep their spans,
    except a part of a value that the copy sees whole: the whole replaces the part, or the rest reaches the model."""
    try:
        from .normalise import decodes, normalise, without_decode
    except ImportError:   # a copy of detect.py without its sibling modules: the raw scan alone
        return
    norm = normalise(text)
    if norm.text is text:
        return
    by_start = {f.start: f for f in found}   # the taken spans never overlap, so a start names one
    copy_hits = _changed_windows_scan(text, norm, enabled, channel, path)
    if enabled is None or EXPORT_RULE in enabled or EXPORT_KEY in enabled:
        # a header in colour or in entities: the table is read whole in the copy, not only around changed lines
        copy_hits = _export_hits(norm.text, _lower(norm.text), path) + copy_hits
    plain = without_decode(text, norm)

    def hits():   # lazy: a deadline in the second scan keeps the hits of the first
        yield from ((norm, m) for m in copy_hits)
        if plain is not None:
            yield from ((plain, m) for m in _changed_windows_scan(text, plain, enabled, channel, path, keep=decodes))
    for n, m in hits():
        start, end = n.span(m.start, m.end)
        lo = bisect.bisect_left(taken_starts, start)
        if lo > 0 and taken_ends[lo - 1] > start:
            lo -= 1
        inside = [by_start[a] for a in taken_starts[lo:bisect.bisect_left(taken_starts, end)]]
        if inside:
            if all((f.start, f.end) == (start, end) for f in inside):
                for f in inside:   # the same span: the copy may read the label whole
                    if f.type == m.type and more_careful(m.label, f.label):
                        found[found.index(f)] = by_start[f.start] = _replace(f, label=m.label)
                continue
            if not all(start <= f.start and f.end <= end for f in inside):
                continue
            for f in inside:
                found.remove(f)
                del by_start[f.start]
                i = bisect.bisect_left(taken_starts, f.start)
                del taken_starts[i], taken_ends[i]
        found.append(Match(m.kind, m.type, text[start:end], start, end, m.score, m.label))
        by_start[start] = found[-1]
        i = bisect.bisect_left(taken_starts, start)
        taken_starts.insert(i, start)
        taken_ends.insert(i, end)


def _claim(m: Match, text: str, found: list, starts: list, ends: list) -> None:
    """A listed term (maisecrets/terms.py) that a rule found too, as an email address or a token-shaped case number:
    the rule keeps its type, the span grows to cover both, and the kind is the term's. So the store keeps the entity
    id, never the term, and the placeholder is never resolved (C26). Without this the rule's kind won, the store kept
    the term, and its placeholder was resolved into commands and files (codex review of block 2)."""
    hit = [f for f in found if f.start < m.end and m.start < f.end]
    if not hit:
        return                   # an allowed value holds the span: the person allowed exactly that text
    if any(_WORD_CHAR_RE.search(text, f.start, m.start) or _WORD_CHAR_RE.search(text, m.end, f.end) for f in hit):
        # a rule hit that holds more than the term (a password with a listed name in it) keeps its span and its
        # kind: the store keeps the value whole, and a later output with it is masked whole. As a term the rest of
        # the password went out in clear in each later output (#19). The parts of the term outside the taken
        # spans are its own hits
        _term_rest(m, text, found, starts, ends)
        return
    a, b = min([m.start] + [f.start for f in hit]), max([m.end] + [f.end for f in hit])
    for f in hit:
        found.remove(f)
        i = starts.index(f.start)
        del starts[i], ends[i]
    if any(x < b and a < y for x, y in zip(starts, ends)):
        found.extend(hit)        # the union would reach another taken span: leave the rules' hits as they were
        for f in hit:
            i = bisect.bisect_left(starts, f.start)
            starts.insert(i, f.start)
            ends.insert(i, f.end)
        return
    i = bisect.bisect_left(starts, a)
    starts.insert(i, a)
    ends.insert(i, b)
    # a term on exactly the digits keeps their label (#169)
    label = hit[0].label if len(hit) == 1 and (hit[0].start, hit[0].end) == (a, b) else None
    found.append(Match(m.kind, hit[0].type, text[a:b], a, b, label=label))


_WORD_CHAR_RE = _LazyRx(r"\w")


def _term_rest(m: Match, text: str, found: list, starts: list, ends: list) -> None:
    """The parts of a term outside every taken span, each a hit of the term when it holds a word character."""
    lo, hi = bisect.bisect_left(ends, m.start + 1), bisect.bisect_left(starts, m.end)
    pos, pieces = m.start, []
    for x, y in zip(starts[lo:hi], ends[lo:hi]):
        if x > pos:
            pieces.append((pos, min(x, m.end)))
        pos = max(pos, y)
    if pos < m.end:
        pieces.append((pos, m.end))
    for a, b in pieces:
        if _WORD_CHAR_RE.search(text, a, b):
            i = bisect.bisect_left(starts, a)
            starts.insert(i, a)
            ends.insert(i, b)
            found.append(Match(m.kind, m.type, text[a:b], a, b))


def contains_secret(text: str) -> bool:
    return any(m.type in SECRET_TYPES for m in scan(text))


# ------------------------------------------------------------------------------------------------- facade --
# What a module outside the detection core may use besides scan(), is_fixture(), Match, rules() and the other names
# without an underscore. The plugin (hooks, the value check, the rules of your own) called private names of this
# module; a test (tests/test_detection_boundary.py) now refuses such a use in the forms it names, so the core can
# change its inside without breaking a caller. Each name below is the private object itself or a function of the same
# steps: no behaviour moves.
LazyRx = _LazyRx            # a regex compiled at its first use
LazyRegex = _Lazy           # a compiled rule pattern with a time budget (the rules of your own)


_USER_TYPE_RE = _LazyRx(r"[A-Z][A-Z0-9_]{0,40}")


def user_rule(id: str, type: str, pattern: str, keywords=(), secret_group: int = 0) -> Rule:
    """A rule of your own for Sources.user_rules: the stable way to make one (docs/DETECTION.md, "The API").

    `id` names the rule (it becomes `user:<id>`, so no rule of your own takes the name of a built-in one), `type` the
    placeholder type (SECRET, EMAIL, a name of your own in capitals), `pattern` a Python regex, `keywords` words of
    which one must be in the text before the regex runs (lower case, the cheap prefilter), and `secret_group` the
    group that holds the value (0: the whole match). A wrong argument raises ValueError. The Rule it returns is no
    stable type: its other fields belong to the detector and can change in any version."""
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
    return Rule(id=rid, type=type, regex=_Lazy(pattern, 0), keywords=words, secret_group=secret_group)
re2_to_python = _re2_to_python   # a pattern in RE2 syntax, as Python's re reads it


def findings(text: str, channel: str = "prompt", path: str = "", *, fields=None, deadline=None) -> list[Match]:
    """The hits of scan() without the fixtures of a pasted test (is_fixture). The scan runs in the channel of the
    caller; is_fixture runs after it, and its own check of a value scans in the prompt channel, as before.
    `deadline`, a time.monotonic() value: past it the scan stops between rules and raises ScanIncomplete with the
    hits so far (maisecrets/detection/deadline.py)."""
    spans = _fields.checked(text, fields, _containers_are_no_label(None)) if fields is not None else ()
    token = _deadline.set_for(deadline)
    cut = None
    try:
        from .text_index import field_spans
        with field_spans(text, [(sp[0], sp[1]) for sp in spans]):   # an export that starts a field starts a line (#208)
            hits = scan(text, channel=channel, path=path)   # the call of before: a caller may wrap detect.scan
        if spans:
            hits = _fields.added(text, hits, spans, lambda t: scan(t, channel=channel, path=""), same_scan=not path)
    except ScanIncomplete as e:
        hits, cut = e.findings, e
    finally:
        _deadline.reset(token)      # the fixture check of each hit runs whole
    kept = [m for m in hits if not is_fixture(m, text, path)]
    if cut is not None:
        raise ScanIncomplete(kept, cut.reason)
    return kept


def explain_allowed(value: str) -> str | None:
    """Why the allow list lets this value through, or None. Only for a value no rule caught: the scan with every rule,
    without the allow list, shows whether the list took a hit out (`rule: <id>` or an exact value)."""
    values, ids = allow_list()
    if not values and not ids:
        return None
    if value in values or value.strip() in values:
        return "your allow list allows this exact value"
    every = [r for _, r in _ranked(active_regions())]
    for m in scan(value, rule_list=every):
        if m.value in values or m.value.strip() in values:
            return "your allow list allows this exact value"
        if switched_off(m.kind, ids):
            return f"your allow list switches off the rule {m.kind}"
    return None


def bare_value_is_a_credential(v: str) -> bool:
    """The evidence of chance that makes a value without a label a credential, after the caller's own checks of form
    (maisecrets/check_value.py): no value that names itself; a password literal; else entropy for its alphabet, no
    base64 of a text, no word, and no leetspeak word."""
    if _names_itself(v):
        return False
    if _pw_literal_ok(v):
        return True
    return (shannon_entropy(v) >= ENTROPY_BY_ALPHABET[alphabet_of(v)]
            and not _base64_of_text(v) and not reads_as_word(v)
            and _wordlike(_deleet(v)) < 0.3 and _ds_value_ok(v))
