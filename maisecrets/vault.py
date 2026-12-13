"""The local vault: put, get, list, expire.

Values live in a backend. Metadata (type, fingerprint, created, last used,
expiry, display) lives in an index file under ``~/.maisecrets/`` that never
holds a value. When an entry expires, the value is deleted and the metadata
stays as a record of what went through.

Backends:
  * ``JsonFileBackend`` -- Day-1 test mode. Plaintext JSON, mode 0600, under
    ``~/.maisecrets/``. Never in a project directory. Marked ``test_mode``.
  * ``KeychainBackend`` -- macOS ``security`` CLI, generic passwords under one
    service name, no ``synchronizable`` flag, so nothing reaches iCloud.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import platform
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from .lazy_regex import LazyRx
from .placeholder import display_for

# the home folder and the configuration live in home.py; these names stay importable from here
from .home import (  # noqa: F401
    CONFIG, CodedError, ConfigError, DEFAULT_CONFIG, HOME, LockTimeout, POLICY_PATHS, WrongHome, _CONFIG_CHOICES,
    _CONFIG_TYPES, _DEFAULT_HOME, _LOCKS, _Lock, _SAFETY_KEYS, _STRICTNESS, _check_home, _check_types,
    _keep_the_stricter, _lock_for, _looks_misspelled, _note_user_config, _old_region_key, _read_fallback,
    _within_default_home, atomic_write, load_config, read_text_retry, windows_user_mismatch
)
INDEX = HOME / "index.json"
# The keychain namespace is per service name, not per vault home. A second home
# (tests, the harness, a latency run) minted SECRET_c1 too and a cleanup deleted
# the real SECRET_c1 (2026-09-26). So every home other than the default gets its
# own service name.
SERVICE = "maisecrets" if HOME == _DEFAULT_HOME else "maisecrets@" + hashlib.sha256(str(HOME).encode()).hexdigest()[:8]


def describe_backend(backend) -> str:
    """One line for a human: which store; the maisecrets folder (values of a file store, index.json, config.json)
    once; how to change the store is in docs/HOW-IT-WORKS.md#status."""
    name = type(backend).__name__
    what = {
        "KeychainBackend": f"macOS login keychain, service '{SERVICE}' (Keychain Access shows the entries)",
        "WindowsVaultBackend": f"Windows Credential Locker, resource '{SERVICE}' (Settings > Credential Manager)",
        "EncryptedFileBackend": "encrypted file (openssl, with a key file)",
        "JsonFileBackend": "PLAINTEXT file (TEST MODE, not for real secrets)",
    }.get(name, name)
    return f"store: {what}; folder {HOME} · how to change it: docs/HOW-IT-WORKS.md#status"


def intro_line(backend, names: bool = True, codex: bool = False) -> str:
    """The first session start, for a person: what maisecrets does and where values stay. The
    paths, the backend switch and the file names are in /maisecrets status (UX review,
    2026-09-27: JSON and file paths at the first start told a non-developer to change a setting
    their IT owns)."""
    where = {
        "KeychainBackend": "in the macOS Keychain",
        "WindowsVaultBackend": "in the Windows Credential Locker",
        "EncryptedFileBackend": "in an encrypted file",
        "JsonFileBackend": "in a PLAIN TEXT test file (test mode, not for real secrets)",
    }.get(type(backend).__name__, "in the local store")
    # what it finds, what the AI then sees, and that plain text is known to the AI (UX research 2026-11-09: a name
    # in clear text read as a miss of maisecrets); without NER a name needs a label or the term list
    return (f"It replaces the passwords, keys and personal data it finds with a placeholder \u27e6\u2026\u27e7 "
            f"before the AI reads them, and the value stays on this computer, {where}. "
            "Text without a placeholder the AI reads as it is."
            + ("" if names else " It finds a name only after a label or on your term list. \U0001F4A1 To find names "
               "too, turn on NER" + (" (a local model, needs Docker; README, \"Names from a service\")." if codex else
                                     ": /maisecrets ner local (a local model, needs Docker).")))


FP_KEY_ENTRY = "_maisecrets_fpkey"   # backend key that holds the fingerprint key (32 random bytes, hex)


def fingerprint(value: str, key: bytes) -> str:
    """Keyed fingerprint. An unkeyed hash of a short value (a phone number, a PIN) can
    be reversed by trying every candidate against the index file; the key lives in the
    backend, so the index alone gives nothing to try against."""
    import hmac
    return hmac.new(key, value.encode(), "sha256").hexdigest()[:16]


@dataclass
class Entry:
    key: str            # EMAIL_c1
    type: str           # EMAIL
    kind: str           # pattern name that found it
    fingerprint: str
    display: str | None
    created: float
    last_used: float
    expires: float
    max_expires: float
    session: str | None = None          # the session that created the entry
    uses: int = 0
    purged: bool = False
    counters: dict = field(default_factory=dict)  # unused on entries; kept for schema stability
    sessions: list = field(default_factory=list)  # sessions allowed to resolve the entry (see Vault.get)
    # a word that only a label rule found (letters only): replaced where it was found, never hunted in other texts
    weak: bool = False
    # a word that a label rule took in a tool result or a file: hunted in later tool results, never in a typed prompt,
    # where it would block every prompt that uses the word (field report on 0.6.16). Only a new entry gets it
    quiet: bool = False
    # a name of two words or more: the fingerprint of its case-folded form, so `joachim demo` finds the stored
    # `Joachim Demo` (#39). None for any other value; a name stored before 0.9.4 gets it when it is stored again
    fold: str | None = None
    # the value was checked for an English word (Vault.weaken_word_hits, #23): a new entry is checked when it is stored
    wordcheck: bool = False
    # an own rule or an import found the value after a built-in rule stored it: the first kind stays, and the deposit
    # takes the entry only at a target's path (deposit.MARKS_STRICT)
    strict: bool = False
    # a new entry from a tool result: the tool whose result held the value and the key before it (#108). The prompt of
    # a call that gets the value names them; a value the person gives clears them, it is the person's own
    found_in: str | None = None
    found_at: str | None = None
    # no purged_at field: from_meta drops it, so the proof below can remove the filter and
    # the owning test sees the TypeError of the field report again

    @classmethod
    def from_meta(cls, meta: dict) -> "Entry":
        """An Entry from an index record, ignoring fields this version does not know. expire wrote
        `purged_at` into the index while Entry had no such field, so every read of an expired
        entry raised TypeError: /maisecrets status and list failed, and a value pasted again after
        it expired blocked the prompt (field report, 2026-09-27). A record written by a newer
        version must not break an older one either."""
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in meta.items() if k in names})

    @property
    def ref(self) -> str:
        from .placeholder import CLOSE, OPEN
        return f"{OPEN}{self.key}:{self.display}{CLOSE}" if self.display else f"{OPEN}{self.key}{CLOSE}"


# the default passwords of services and the words that follow a label in code and docs: hunting one of them in
# every later text redacted `docker ps` and blocked "add a postgres service" (review, 2026-09-29). Only these are
# weak: a random lower-case value such as xqzvbnmq is a secret wherever it shows up (Codex review, 2026-09-29)
DEFAULT_WORDS = frozenset({
    "postgres", "postgresql", "mysql", "mariadb", "redis", "mongo", "mongodb", "rabbitmq", "guest", "elastic",
    "kibana", "grafana", "minio", "minioadmin", "keycloak", "oracle", "admin", "administrator", "root", "user",
    "users", "test", "tester", "testing", "demo", "default", "secret", "password", "passwort", "changeme",
    "example", "sample", "docker", "ubuntu", "raspberry", "letmein", "welcome", "qwerty", "plaintext", "candidate",
    "unchanged", "sentinel", "credentials", "identifier", "whitespace", "previous", "lookahead", "encrypted",
    "forbidden", "refreshed", "temporary", "operator", "punctuation", "tokenizer", "nexttoken", "token", "tokens",
    "required", "optional", "database", "service", "server", "client", "local", "localhost", "development",
    "production", "staging", "mindestens", "unbedingt", "vergessen", "unbekannt", "abgelaufen", "erforderlich",
    "geheim", "kennwort",
    # the word for password in other languages, compared without accents (_folded): a list of label translations
    # in a tool result stored the word for password itself, and it was hunted in every later tool result
    # (field report, 2026-10-25)
    "senha", "heslo", "geslo", "lozinka", "sifre", "haslo", "parola", "parool", "salasana", "jelszo", "losenord",
    "passord", "adgangskode", "wachtwoord", "contrasena", "motdepasse", "sifra", "parole", "geheimnis"})


def _folded(value: str) -> str:
    """``value`` in lower case without accents: Contraseña gives contrasena, hasło gives haslo."""
    import unicodedata
    v = unicodedata.normalize("NFKD", value.strip().lower().replace("ł", "l").replace("ı", "i"))
    return "".join(c for c in v if not unicodedata.combining(c))


_DICT_PART_RE = LazyRx(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


def is_dictionary_word(value: str) -> bool:
    """Whether every part of a value (split at _ - . and at a change to capitals) is an English word of the word list
    or of the developer words of rules/term_stoplist.txt, also with a plural s. credential, response and
    passwordLastChanged are; ppsmohsyeeub, Wartungsfenster and Kx7QpZr9 are not. A label rule that took such a word in
    a tool result stores it weak (is_weak): one session masked a few ordinary words thousands of times a day in
    code and prose, and a codex review prompt with one of them was refused (field report, 2026-10-17)."""
    from .detect import english_words, reads_as_word
    v = value.strip()
    if not v or len(v) > 60 or not v.isascii() or not reads_as_word(v):
        return False
    words = english_words()
    if not words:
        return False   # no word list: hunt the value, as before
    from .terms import stoplist
    known = words | stoplist()
    parts = [w.lower() for p in re.split(r"[_.-]+", v) if p for w in _DICT_PART_RE.findall(p)]
    if not parts or "".join(parts) != re.sub(r"[_.-]+", "", v).lower():
        return False
    return all(len(w) >= 2 and _known_word(w, known) for w in parts)


# English endings and what the base word ends with before them (comparing: compare, specifically: specific). The
# list holds base words of 4 to 8 letters, and a hunted value has 8 letters or more: without the endings 25 of 28
# common prose words were no dictionary words, and a label rule's hit on one was hunted in every later tool result
# (field report, 2026-10-25)
_ENDINGS = (("ically", ("ic",)), ("ally", ("", "al")), ("ily", ("y",)), ("ly", ("", "le")), ("ies", ("y",)),
            ("ied", ("y",)), ("ier", ("y",)), ("ing", ("", "e")), ("ed", ("", "e")), ("ers", ("", "e")),
            ("er", ("", "e")), ("est", ("", "e")), ("es", ("",)), ("s", ("",)), ("ations", ("e", "")),
            ("ation", ("e", "")), ("ions", ("", "e")), ("ion", ("", "e")), ("ness", ("",)), ("ments", ("",)),
            ("ment", ("",)), ("ful", ("",)), ("less", ("",)), ("ity", ("", "e")), ("ive", ("", "e")),
            ("able", ("", "e")), ("ible", ("", "e")), ("al", ("",)),
            ("ential", ("ence", "ent")), ("ial", ("", "e", "y")), ("ance", ("", "e")), ("ence", ("", "e")),
            ("ant", ("", "e")), ("ent", ("", "e")), ("ise", ("", "y")), ("ize", ("", "y")), ("ised", ("", "y")),
            ("ized", ("", "y")), ("ising", ("", "y")), ("izing", ("", "y")))


def _known_word(w: str, known, depth: int = 2) -> bool:
    """Whether ``w`` is a word of ``known``, a word of it with an English ending (two at most: configurations), or
    two words of at least 4 letters each (benchmark: bench + mark)."""
    if w in known:
        return True
    if depth:
        for end, bases in _ENDINGS:
            if w.endswith(end) and len(w) - len(end) >= 3:
                stem = w[:-len(end)]
                if any(_known_word(stem + b, known, depth - 1) for b in bases):
                    return True
                # a doubled last consonant: running, stopped
                if len(stem) >= 4 and stem[-1] == stem[-2] and stem[-1] not in "aeiou" and stem[:-1] in known:
                    return True
    return any(w[:i] in known and w[i:] in known for i in range(4, len(w) - 3))


def code_word_spellings() -> list[str]:
    """The spellings of a code word (detect.code_words) that a keyword rule stored before 0.5.15. The vault finds a
    stored one by its fingerprint and reads no value (Vault.quiet_code_words)."""
    from .detect import code_words
    return [s for w in sorted(code_words()) for b in (w, w.capitalize(), w.upper()) for s in (b, b + ";")]


def reserved_word_spellings() -> list[str]:
    """The spellings of a reserved word that the two code rules stored before #29: the same spellings the detector
    skips now (detect.reserved_word_spellings), so a stored `Readonly` stays live. Found by fingerprint."""
    from .detect import reserved_word_spellings as spellings
    return spellings()


# the kinds of a value the person chose: stored by hand (`maisecrets put`), a term of a term list, an imported value
CHOSEN_KINDS = ("manual", "term:", "import:")


# the plugin's own name: never hunted, whoever stored it. Stored as a value (by hand, a label rule), it masked
# the plugin's own commands, paths and output in every session, and blocked the prompt that types the forget command
# to delete it (#53)
OWN_NAME = __name__.split(".")[0].lower()


# the loopback host names: on every computer, so never a secret, a user name or a person. An older version stored
# `localhost` as a user name, and one store masked it 1,892 times in 8 sessions (#172)
LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})


def loopback_spellings() -> list[str]:
    return sorted({s for n in LOOPBACK_NAMES
                   for s in (n, n.capitalize(), n.upper(), n[0].upper() + n[1:].replace("host", "Host"),
                             n.replace("host", "Host"))})


def _marks_strict() -> tuple:
    from .deposit import MARKS_STRICT
    return MARKS_STRICT


def own_name_spellings() -> list[str]:
    return [OWN_NAME, OWN_NAME.capitalize(), OWN_NAME.upper()]


def is_weak(kind: str, value: str, tool: bool = False) -> bool:
    """A value that only a label rule found and that is a known default word (DEFAULT_WORDS), or, in a tool result or
    a file (tool), an English word (is_dictionary_word); or a name or shape rule's hit that is an English word:
    replaced where it was found, never hunted in other texts. A word the person gives in a prompt after a label is a
    chosen password and stays hunted (is_quiet). The plugin's own name
    (OWN_NAME, any case) is weak before every other rule, whoever stored it (#53), and so is a loopback host name
    (LOOPBACK_NAMES, any case, #172). A gateway reference masked whole is
    not weak: a server can put a secret in its id. The exact replacement keeps a trusted reference whole
    (tool_output._replace_outside_references)."""
    from .registry import is_label
    if value.strip().lower() == OWN_NAME:
        return True    # the plugin's own name, even a chosen one (#53)
    if value.strip().lower() in LOOPBACK_NAMES:
        return True    # a loopback host name is on every computer: never a secret or a name (#172)
    if kind.startswith("remote:"):
        return True    # a model's finding (remote_layer.py): masked where it was found, never hunted
    if not is_label(kind):
        # a name or shape rule's hit that is an English or developer word: a resolved "Claude" masked "Claude Code"
        # and "Claudes" in every later tool result (#23). A value the person gives (manual), a term or an import is
        # chosen and stays hunted
        return not kind.startswith(CHOSEN_KINDS) and is_dictionary_word(value)
    if _folded(value) in DEFAULT_WORDS:
        return True
    return tool and is_dictionary_word(value)


def is_quiet(kind: str, value: str, tool: bool) -> bool:
    """A word of some language (detect.reads_as_word) that a label rule took in a tool result or a file: hunted in
    later tool results as before (a weak default word is not hunted at all, as in 0.6.16), never in a typed prompt.
    A word the person gives in a prompt stays hunted everywhere: a chosen word is a password there (review,
    2026-09-29). A random value that reads like a word (about 3 in 100 of 8 small letters) is then not looked for in
    a prompt that types it bare; it is still masked in every tool result. Only a new entry gets the mark."""
    from .detect import reads_as_word
    from .registry import is_label
    return tool and is_label(kind) and reads_as_word(value.strip())


# ---------------------------------------------------------------- backends --
def _file_store_lock():
    """The store lock (HOME/.lock, the lock of every Vault write) around each read-modify-write of a store that is one
    file: a writer that does not hold it (a login renewal, a released value, the name service's secret) would else
    write back a snapshot it read before another writer's change, a spent refresh token for one. Re-entrant for the
    thread that holds it, so the Vault's own writes go on as they are."""
    return _lock_for(HOME / ".lock")


class JsonFileBackend:
    test_mode = True

    def __init__(self) -> None:
        self.path = HOME / "vault.json"

    def _load(self, for_write: bool = False) -> dict:
        try:
            return json.loads(read_text_retry(self.path))
        except OSError:
            return {}
        except ValueError:
            if for_write:
                raise CodedError("vault store file unreadable; not overwritten", "store.file-read", "parse")
            return {}

    def _save(self, data: dict) -> None:
        atomic_write(self.path, json.dumps(data))

    def put(self, key: str, value: str, label: str | None = None, comment: str | None = None) -> None:
        with _file_store_lock():
            d = self._load(for_write=True)
            d[key] = value
            self._save(d)

    def put_many(self, rows: list) -> None:
        """put() for (key, value, label, comment) rows, in one hold of the store lock and one file write (#147)."""
        with _file_store_lock():
            d = self._load(for_write=True)
            d.update({row[0]: row[1] for row in rows})
            self._save(d)

    def get(self, key: str) -> str | None:
        return self._load().get(key)

    def delete(self, key: str) -> None:
        with _file_store_lock():
            d = self._load(for_write=True)
            d.pop(key, None)
            self._save(d)

    def keys(self) -> list[str]:
        return list(self._load())


def parse_keychain_dump(text: str, service: str) -> list[str]:
    """The account names of every item of ``service`` in a `security dump-keychain` listing
    (attributes only). An item starts at a `keychain:` line; inside it the attributes are
    alphabetical, so "acct" comes before "svce"."""
    out: list[str] = []
    acct = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("keychain:"):
            acct = None
        elif line.startswith('"acct"<blob>='):
            acct = line.split("=", 1)[1].strip('"')
        elif line.startswith('"svce"<blob>=') and line.split("=", 1)[1].strip('"') == service and acct:
            out.append(acct)
    return out


_TIMEOUT_CODES = {"keychain": "store.timeout-keychain", "openssl": "store.timeout-openssl",
                  "Credential Locker": "store.timeout-locker"}


_monotonic = time.monotonic        # the tests replace this module's `time` with a clock that has no monotonic
_STORE_END: dict = {"hook": None}
_STORE_LOCAL = threading.local()
STORE_MARGIN = 1.0                 # seconds before the watchdog: the hook still writes its own answer


def hook_deadline(seconds: float | None) -> None:
    """The hook's watchdog answers `seconds` from now (None: no hook runs). Every store call ends STORE_MARGIN
    before it, so a keychain that waits (a lock dialog, a busy securityd) fails this hook with its own reason
    instead of holding it to the watchdog (#76)."""
    _STORE_END["hook"] = None if seconds is None else _monotonic() + seconds - STORE_MARGIN
    _STORE_END["window"] = None if seconds is None else (_monotonic(), float(seconds))


def hook_window() -> tuple | None:
    """(the start of the hook's watchdog in time.monotonic(), its seconds), or None when no hook runs: the name
    check of a tool result takes its wait from it (remote_layer.tool_deadline, #105)."""
    return _STORE_END.get("window")


class store_deadline:
    """Within the block, the store calls of this thread end at `end` (time.monotonic) or earlier: a caller with a
    shorter budget than the hook (the token of a gateway). None leaves the limit as it is."""

    def __init__(self, end: float | None) -> None:
        self.end = end

    def __enter__(self) -> None:
        self.old = getattr(_STORE_LOCAL, "end", None)
        if self.end is not None:
            _STORE_LOCAL.end = self.end if self.old is None else min(self.old, self.end)

    def __exit__(self, *exc) -> None:
        _STORE_LOCAL.end = self.old


def store_time_left() -> float | None:
    """Seconds a store call may still take, or None without a limit."""
    ends = [e for e in (_STORE_END["hook"], getattr(_STORE_LOCAL, "end", None)) if e is not None]
    return min(ends) - _monotonic() if ends else None


def is_store_timeout(exc: BaseException) -> bool:
    return isinstance(exc, CodedError) and exc.incident_cause == "timeout"


def stops_a_hook(exc: BaseException) -> bool:
    """A store that did not answer, or a busy store lock (#147): the hook names it (timeout_reason)."""
    return is_store_timeout(exc) or isinstance(exc, LockTimeout)


def timeout_reason(exc: BaseException) -> str:
    """The fail-closed reason of a hook whose store did not answer in its time; it names no value."""
    code = getattr(exc, "incident_code", "")
    if isinstance(exc, LockTimeout):
        # "an internal error (LockTimeout)" left 16 parallel Codex runs without a cause (#147). No path: the
        # exception's text names the lock file
        return ("the store was busy: another maisecrets process held one of its locks longer than this hook may "
                "wait. That happens when many sessions or agents run in parallel on one computer. Run fewer at "
                "once, then try again.")
    store = {"store.timeout-keychain": "the macOS keychain", "store.timeout-openssl": "the encrypted store",
             "store.timeout-locker": "the Windows Credential Locker"}.get(code, "the store")
    return (f"{store} did not answer within the hook's time limit, so maisecrets could not read or store a value. "
            + ("If the computer asks to unlock the keychain, unlock it. " if code == "store.timeout-keychain" else "")
            + "Then try again.")


def _run_store(what: str, args: list[str], **kw) -> subprocess.CompletedProcess:
    """subprocess.run for a store call. A call that hits its timeout raised TimeoutExpired, which
    passed every `except RuntimeError` of the sweep, forget and wipe, and whose text lists the
    argv, the value included on the keychain's long-value path (CLI test agent, 2026-09-27).
    In a hook the timeout is never longer than the hook's time that is left (#76)."""
    left = store_time_left()
    if left is not None:
        if left <= 0.05:
            raise CodedError(f"{what} call not started: no time left",
                             _TIMEOUT_CODES.get(what, "store.timeout-keychain"), "timeout")
        kw["timeout"] = min(kw.get("timeout") or left, left)
    if not kw.get("capture_output"):
        # a store tool must never write to the hook's own stdout or stderr: the client reads the hook's answer there,
        # and a child that keeps them open holds the client (Gate A of 0.6.15)
        kw.setdefault("stdout", subprocess.PIPE)
        kw.setdefault("stderr", subprocess.PIPE)
    from .hook_stages import timed
    try:
        with timed("store"):                         # the stage of a hook's watchdog answer (#120)
            return subprocess.run(args, **kw)
    except subprocess.TimeoutExpired:
        raise CodedError(f"{what} call timed out", _TIMEOUT_CODES.get(what, "store.timeout-keychain"),
                         "timeout") from None


PARTS_PENDING = HOME / "keychain-parts"   # one marker file per put of a long value (Gate A round 2, #75)
PENDING_FRESH = 600.0       # seconds: a marker this young belongs to a put that may still run
_wall = time.time           # the tests replace this module's `time`


def _pending_mark(key: str, gen: str, stale: bool = False) -> Path:
    """A marker that parts of `key` (generation `gen`, "" for any) may stand without their head. A fresh marker is a
    put that runs: the sweep keeps its parts. A stale one is left for the sweep. One file per put, so one writer
    never clears the marker of another. Raises when the file cannot be written: parts without a marker would stay
    in the keychain for good (Gate A round 3, #75)."""
    import secrets as _secrets
    try:
        PARTS_PENDING.mkdir(mode=0o700, exist_ok=True)
        path = PARTS_PENDING / _secrets.token_hex(8)
        path.write_text(json.dumps({"key": key, "gen": gen}), encoding="utf-8")
        if stale:
            os.utime(path, (0, 0))
        return path
    except OSError:
        raise CodedError("keychain add refused: the marker of a long value cannot be written",
                         "store.keychain-add", "permission") from None


def _pending_stale(path: Path | None) -> None:
    """The put of this marker ended without its proof: its parts are for the next full sweep."""
    try:
        if path is not None:
            os.utime(path, (0, 0))
    except OSError:
        pass


def _pending_clear(path: Path | None) -> None:
    try:
        if path is not None:
            path.unlink()
    except OSError:
        pass


def _pending_marks() -> list[tuple[Path, str, str, bool]]:
    """(path, key, generation, fresh) of each marker. A damaged marker counts as stale and for every key."""
    out = []
    try:
        paths = list(PARTS_PENDING.iterdir())
    except OSError:
        return out
    for path in paths:
        try:
            fresh = _wall() - path.stat().st_mtime < PENDING_FRESH
            data = json.loads(path.read_text(encoding="utf-8"))
            out.append((path, str(data["key"]), str(data["gen"]), fresh))
        except (OSError, ValueError, TypeError, KeyError):
            out.append((path, "", "", False))
    return out


def _parts_pending() -> bool:
    """Whether a full sweep has orphan parts to look for: a marker of a put that ended without its proof, or one
    older than PENDING_FRESH (a process that was stopped)."""
    return any(not fresh for _p, _k, _g, fresh in _pending_marks())


class KeychainBackend:
    """macOS login keychain via the ``security`` CLI. No sync flag is set."""
    test_mode = False

    MAX_LINE = 3900   # `security -i` line limit is 4096 bytes; the rest would run as a command
    # A value longer than one line is split over items: each part on its own line of `security -i`, never on the
    # command line, where `ps` of any process shows it (#75). The add command has no other stdin form: `-w` last
    # prompts on the terminal (getpass: /dev/tty first, at most 128 characters), `-X` is hex on the command line.
    MAX_PARTS = 64    # about 160 KB of value; a longer one is refused, never put on the command line
    _PART_RE = LazyRx(r"\.part\d{1,3}\.[0-9a-f]{12}\Z")

    @staticmethod
    def _q(s: str) -> str:
        """Quote one argument for the `security -i` command reader (double quotes, backslash escapes)."""
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def _interactive(self, line: str) -> subprocess.CompletedProcess:
        # `security -i` reads commands from stdin, so the value never sits on a command line where
        # `ps` of any local user shows it during the call (review, 2026-09-26)
        return _run_store("keychain", ["security", "-i"], input=(line + "\n").encode("utf-8"),
                              capture_output=True, timeout=5)

    def _add_line(self, account: str, stored: str, label: str, comment: str | None) -> str:
        # `security -i` reads one command per line: a line break in a name, a label or a comment (a gateway origin)
        # would end the command and start another one (Gate A, #75)
        for arg in (account, stored, label, comment or ""):
            if any(c in arg for c in "\0\r\n"):
                raise CodedError("keychain add refused: a line break in a name, a label or a comment",
                                 "store.keychain-add", "shape")
        parts = ["add-generic-password", "-U", "-s", self._q(SERVICE), "-a", self._q(account),
                 "-l", self._q(label), "-D", self._q("maisecrets placeholder"), "-w", self._q(stored)]
        if comment:
            parts += ["-j", self._q(comment)]
        return " ".join(parts)

    def _add(self, line: str, account: str | None = None, stored: str | None = None) -> None:
        """One add through `security -i`. Its exit code is not proof: the interactive mode can exit 0 when its
        command failed (Gate A, #75). With `account`, the item is read back and must hold `stored`."""
        # no check=True: CalledProcessError prints the argument list, and an error text can reach
        # the model as a block reason (Codex review, 2026-09-26)
        r = self._interactive(line)
        if r.returncode != 0:
            raise CodedError(f"keychain add failed (rc {r.returncode})", "store.keychain-add", "rc", r.returncode)
        if account is not None and self._raw(account) != (0, stored):
            raise CodedError("keychain add failed (read-back differs)", "store.keychain-readback", "shape")

    @staticmethod
    def _part_name(key: str, i: int, gen: str) -> str:
        return f"{key}.part{i}.{gen}"

    def _raw(self, account: str) -> tuple[int, str]:
        r = _run_store(
            "keychain",
            ["security", "find-generic-password", "-s", SERVICE, "-a", account, "-w"],
            capture_output=True, text=True, timeout=5,
        )
        return r.returncode, (r.stdout.rstrip("\n") if r.returncode == 0 else "")

    def _read(self, account: str) -> tuple[int, str]:
        """_raw, but only rc 44 (no such item) reads as absent. Any other failed find (a locked or busy keychain) is
        raised: a caller that took it as absent made a new fingerprint key over the old one (Gate A round 2, #75)."""
        rc, raw = self._raw(account)
        if rc not in (0, 44):
            raise CodedError(f"keychain read failed (rc {rc})", "store.keychain-readback", "rc", rc)
        return rc, raw

    @staticmethod
    def _split_head(raw: str) -> tuple[int, str, str] | None:
        """(parts, generation, first part) of a head item `b64p:N:GEN:PART`, or None."""
        m = re.fullmatch(r"b64p:(\d{1,3}):([0-9a-f]{12}):([A-Za-z0-9+/=]*)", raw)
        return (int(m.group(1)), m.group(2), m.group(3)) if m else None

    def put(self, key: str, value: str, label: str | None = None, comment: str | None = None) -> None:
        # -l is the "Name" column in Keychain Access, -j the comment shown in the item's info.
        # The item's ACL trusts /usr/bin/security, the tool that created it, so ANY process of
        # this user that runs `security find-generic-password` reads the value without a dialog
        # (review 2026-09-26). The keychain protects the value at rest and from
        # other users, not from this user's other processes. The gates are in the hooks.
        # No synchronizable flag: the item never joins iCloud Keychain or the Passwords app.
        # the value is stored base64-encoded with a marker: `find-generic-password -w` prints a
        # non-ASCII value as hex, so an umlaut never came back equal (measured 2026-09-26)
        import base64
        label = label or f"maisecrets {key}"
        b64 = base64.b64encode(value.encode("utf-8")).decode("ascii")
        line = self._add_line(key, "b64:" + b64, label, comment)
        _rc, old = self._read(key)
        head = self._split_head(old)         # a long value it replaces: its parts go after the new head is proven
        gen = ""
        if len(line.encode("utf-8")) > self.MAX_LINE:
            # The parts first, the head last: the head names the parts by a digest of the whole, so a read sees the
            # old value or the new one, never a mix, and an add that stops halfway leaves the old value whole.
            gen = hashlib.sha256(b64.encode("ascii")).hexdigest()[:12]
            room = self.MAX_LINE - max(len(self._add_line(self._part_name(key, self.MAX_PARTS, gen), "",
                                                          f"maisecrets part of {key}", None).encode("utf-8")),
                                       len(self._add_line(key, f"b64p:{self.MAX_PARTS}:{gen}:", label,
                                                          comment).encode("utf-8")))
            room -= room % 4                 # each part is whole base64 groups
            n = -(-len(b64) // room) if room >= 512 else self.MAX_PARTS + 1
            if n > self.MAX_PARTS:
                # never the command line: refused, and the caller keeps the value out of the store
                raise CodedError("keychain add refused: the value is too long for the keychain's stdin form",
                                 "store.keychain-add", "shape")
            chunks = [b64[i * room:(i + 1) * room] for i in range(n)]
        # Each marker is written before the head changes, so a process stopped at any step leaves no part without a
        # marker, and a marker that cannot be written refuses the put before anything is written (Gate A round 3).
        # The marker of the old parts is stale at once: the sweep keeps the parts that the head still names.
        later = _pending_mark(key, head[1], stale=True) if head and head[1] != gen else None
        mark = None
        try:
            if not gen:
                # the read-back is the proof: a failed add keeps the old value whole
                self._add(line, key, "b64:" + b64)
            else:
                mark = _pending_mark(key, gen)   # a put that stops before its head leaves parts for the sweep
                for i in range(1, n):
                    name = self._part_name(key, i, gen)
                    self._add(self._add_line(name, chunks[i], f"maisecrets part of {key}", None), name, chunks[i])
                # the new value is proven before anything of the old one goes: the head names the parts by their
                # digest, and each part was read back
                head_line = f"b64p:{n}:{gen}:{chunks[0]}"
                self._add(self._add_line(key, head_line, label, comment), key, head_line)
        except BaseException:
            # The head add may have taken or not (a read-back that failed): a read gives the old value or the new
            # one, whole. The markers stay for the full sweep.
            _pending_stale(mark)
            raise
        _pending_clear(mark)
        if later is None:
            return
        # The new value is stored now. A part of the old one that does not go is left to the full sweep; it is never
        # a failed put, which the caller would read as "the old value stays" (Gate A round 2, #75).
        try:
            rc = self._delete_parts(key, head)
        except RuntimeError as exc:          # a timeout too: the next store call of the hook fails it closed
            from . import incidents
            incidents.note("store.expire", exc)
            return
        if rc == 0:
            _pending_clear(later)

    def _delete_parts(self, key: str, head: tuple[int, str, str]) -> int:
        """Delete the parts a head names; the return code of the first that refused, else 0."""
        for i in range(1, min(head[0], self.MAX_PARTS)):
            r = _run_store("keychain", ["security", "delete-generic-password", "-s", SERVICE, "-a",
                                        self._part_name(key, i, head[1])], capture_output=True, timeout=5)
            if r.returncode not in (0, 44):
                return r.returncode
        return 0

    def get(self, key: str) -> str | None:
        rc, raw = self._read(key)
        if rc != 0:
            return None
        import base64
        head = self._split_head(raw)
        if head is not None:
            n, gen, first = head
            chunks = [first]
            for i in range(1, n):
                rc, part = self._read(self._part_name(key, i, gen))
                if rc != 0 or not re.fullmatch(r"[A-Za-z0-9+/=]+", part):
                    return None
                chunks.append(part)
            raw = "b64:" + "".join(chunks)
            if hashlib.sha256(raw[4:].encode("ascii")).hexdigest()[:12] != gen:
                return None                  # a part of another value: never a mix
        if raw.startswith("b64:"):
            try:
                return base64.b64decode(raw[4:]).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return None
        return raw   # an entry written before 0.3.22

    def delete(self, key: str) -> None:
        # the parts of a long value first: a delete that stops halfway leaves a head that reads as nothing, and the
        # next sweep finds the head and its parts again
        rc, raw = self._raw(key)
        if rc not in (0, 44):
            # unknown whether the item has parts: deleting the head alone would hide them (Gate A, #75)
            raise RuntimeError(f"keychain delete failed (rc {rc})")
        head = self._split_head(raw) if rc == 0 else None
        rc = self._delete_parts(key, head) if head else 0
        if rc:
            raise RuntimeError(f"keychain delete failed (rc {rc})")
        r = _run_store(
            "keychain",
            ["security", "delete-generic-password", "-s", SERVICE, "-a", key],
            capture_output=True, timeout=5,
        )
        # rc 44: no such item, which is the wanted end state; anything else keeps the entry
        # unpurged so the next sweep tries again (review, 2026-09-26)
        if r.returncode not in (0, 44):
            raise RuntimeError(f"keychain delete failed (rc {r.returncode})")

    def keys(self) -> list[str]:
        """Every account of the service, from the attribute dump (no secrets are printed without
        -d), so a damaged index can be rebuilt and an orphan item found (review, 2026-09-26).
        The parts of a long value are no keys of their own."""
        r = _run_store("keychain", ["security", "dump-keychain"], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            # never an empty list: repair rebuilt the index from it and lost every entry (Gate A round 3, #75)
            raise CodedError(f"keychain dump failed (rc {r.returncode})", "store.expire", "rc", r.returncode)
        return [k for k in parse_keychain_dump(r.stdout, SERVICE) if not self._PART_RE.search(k)]

    def remove_orphan_parts(self) -> int:
        """Delete every part that no readable head names (a put that stopped between its parts and its head, a
        head deleted without its parts). A key whose head cannot be read keeps its parts and gets a marker, so the
        next full sweep looks again. The parts of a put that runs now (a fresh marker) stay. Returns the count."""
        r = _run_store("keychain", ["security", "dump-keychain"], capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise CodedError(f"keychain dump failed (rc {r.returncode})", "store.expire", "rc", r.returncode)
        # the markers after the dump: a put makes its marker before its first part, so each part in the dump has one
        marks = _pending_marks()
        running = {(k, g) for _p, k, g, fresh in marks if fresh}
        by_key: dict = {}
        for acct in parse_keychain_dump(r.stdout, SERVICE):
            m = self._PART_RE.search(acct)
            if m:
                by_key.setdefault(acct[:m.start()], []).append(acct)
        n = 0
        unread = set()
        for key, parts in by_key.items():
            rc, raw = self._raw(key)
            if rc not in (0, 44):
                unread.add(key)
                continue
            head = self._split_head(raw) if rc == 0 else None
            keep = {self._part_name(key, i, head[1]) for i in range(1, head[0])} if head else set()
            for part in parts:
                if part in keep or (key, part.rsplit(".", 1)[1]) in running:
                    continue
                d = _run_store("keychain", ["security", "delete-generic-password", "-s", SERVICE, "-a", part],
                               capture_output=True, timeout=5)
                if d.returncode not in (0, 44):
                    raise CodedError(f"keychain delete failed (rc {d.returncode})", "store.expire", "rc", d.returncode)
                n += d.returncode == 0
        for path, key, gen, fresh in marks:
            if not fresh and key not in unread:
                _pending_clear(path)
        for key in unread - {k for _p, k, _g, fresh in marks if not fresh}:
            _pending_mark(key, "", stale=True)
        return n

    def wipe(self) -> int:
        """Delete every item of the service, one call per item until none is left: the store is
        enumerated by deleting, so an item whose index entry is gone goes too. Raises when an
        item refuses to go (a locked keychain), so the caller never reports a wipe that did not
        happen."""
        n = 0
        for _ in range(10000):
            try:
                r = _run_store("keychain", ["security", "delete-generic-password", "-s", SERVICE],
                               capture_output=True, timeout=5)
            except RuntimeError as exc:      # a timeout: the items that went before it count too (#155)
                exc.deleted = n
                raise
            if r.returncode == 44:
                break
            if r.returncode != 0:
                err = RuntimeError(f"keychain delete failed (rc {r.returncode})")
                err.deleted = n              # the items that went before it count (#155)
                raise err
            n += 1
        return n


class EncryptedFileBackend:
    """Linux servers and anywhere without a keychain: values encrypted at rest with
    ``openssl enc`` (AES-256-CBC, PBKDF2) plus an HMAC-SHA256 tag, key in a 0600 file.

    The key file is ``~/.maisecrets/key`` or ``$MAISECRETS_KEY_FILE`` (a root-managed
    path on a server). Without the key the vault file is noise. This is not a
    hardware-backed store: a process running as the same user can read the key,
    exactly as it could read the keychain on a Mac.
    """
    test_mode = False

    def __init__(self) -> None:
        self.path = HOME / "vault.enc.json"
        self.key_file = Path(os.environ.get("MAISECRETS_KEY_FILE", HOME / "key"))

    def _key(self) -> bytes:
        if not self.key_file.exists():
            self.key_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(os.urandom(32).hex() + "\n")
        return self.key_file.read_bytes().strip()

    def _openssl(self, args: list[str], data: bytes) -> bytes:
        r = _run_store("openssl", ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-salt",
                            "-pass", f"file:{self.key_file}", *args], input=data, capture_output=True, timeout=5)
        if r.returncode != 0:
            raise CodedError("openssl failed: " + r.stderr.decode(errors="ignore")[:200], "store.openssl", "rc",
                             r.returncode)
        return r.stdout

    def _tag(self, blob: bytes) -> str:
        import hmac
        return hmac.new(hashlib.sha256(b"maisecrets-mac:" + self._key()).digest(), blob, "sha256").hexdigest()

    def _load(self, for_write: bool = False) -> dict:
        try:
            return json.loads(read_text_retry(self.path))
        except OSError:
            return {}
        except ValueError:
            # a damaged vault file must not be replaced by one with a single new entry: every
            # other value would be lost without a message (review, 2026-09-26)
            if for_write:
                raise CodedError("vault store file unreadable; not overwritten", "store.file-read", "parse")
            return {}

    def _save(self, data: dict) -> None:
        atomic_write(self.path, json.dumps(data))

    def keys(self) -> list[str]:
        return list(self._load())

    def wipe(self) -> int:
        n = len(self._load())
        for f in (self.path, self.key_file):
            try:
                f.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                # a file that stays holds the values: never count it as wiped
                raise RuntimeError(f"{f.name} not deleted ({type(exc).__name__})") from exc
        return n

    def put(self, key: str, value: str, label: str | None = None, comment: str | None = None) -> None:
        import base64
        self._key()
        blob = self._openssl([], value.encode())
        with _file_store_lock():
            d = self._load(for_write=True)
            d[key] = {"c": base64.b64encode(blob).decode(), "t": self._tag(blob)}
            self._save(d)

    def put_many(self, rows: list) -> None:
        """put() for (key, value, label, comment) rows: each openssl run before the store lock, then one hold of the
        lock and one file write (#147)."""
        import base64
        self._key()
        blobs = [(row[0], self._openssl([], row[1].encode())) for row in rows]
        with _file_store_lock():
            d = self._load(for_write=True)
            for key, blob in blobs:
                d[key] = {"c": base64.b64encode(blob).decode(), "t": self._tag(blob)}
            self._save(d)

    def get(self, key: str) -> str | None:
        import base64
        import hmac
        entry = self._load().get(key)
        if not entry:
            return None
        blob = base64.b64decode(entry["c"])
        if not hmac.compare_digest(self._tag(blob), entry.get("t", "")):
            return None   # tampered or foreign key: fail closed
        try:
            return self._openssl(["-d"], blob).decode()
        except RuntimeError as exc:
            if is_store_timeout(exc):
                raise                        # no answer is no "expired": the caller fails closed (Gate A)
            from . import incidents
            incidents.note("store.decrypt", exc)
            return None

    def delete(self, key: str) -> None:
        with _file_store_lock():
            d = self._load(for_write=True)
            d.pop(key, None)
            self._save(d)


class WindowsVaultBackend:
    """Windows: the per-user Credential Locker (``Windows.Security.Credentials.PasswordVault``),
    DPAPI-backed, reached through PowerShell. No module to install; the entries show up in
    Settings > Credential Manager under the resource name ``maisecrets``."""
    test_mode = False
    _PRELUDE = ("[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]"
                " | Out-Null; $v = New-Object Windows.Security.Credentials.PasswordVault; ")

    def _ps(self, script: str, stdin: str = "") -> subprocess.CompletedProcess:
        return _run_store("Credential Locker",
                          ["powershell", "-NoProfile", "-NonInteractive", "-Command", self._PRELUDE + script],
                          input=stdin, capture_output=True, text=True, timeout=15)

    def put(self, key: str, value: str, label: str | None = None, comment: str | None = None) -> None:
        # the value travels via stdin as base64, never as a command-line argument and never as
        # text the console code page could re-encode (review, 2026-09-26: Windows PowerShell 5.1
        # reads a redirected stdin in the OEM code page)
        import base64
        b64 = base64.b64encode(value.encode("utf-8")).decode("ascii")
        r = self._ps("$b = [Console]::In.ReadToEnd().Trim(); "
                     "$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)); "
                     f"try {{ $old = $v.Retrieve('{SERVICE}', '{key}'); $v.Remove($old) }} catch {{}}; "
                     f"$v.Add((New-Object Windows.Security.Credentials.PasswordCredential('{SERVICE}', '{key}', $p)))",
                     stdin=b64)
        if r.returncode != 0:
            raise CodedError(f"PasswordVault add failed (rc {r.returncode})", "store.locker-add", "rc", r.returncode)

    def get(self, key: str) -> str | None:
        import base64
        r = self._ps(f"try {{ $c = $v.Retrieve('{SERVICE}', '{key}'); $c.RetrievePassword(); "
                     "[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($c.Password))) } "
                     f"catch {{ {self._NOT_FOUND}exit 3 }}")
        if r.returncode == 44:
            return None
        if r.returncode != 0:
            # a failed read is never "absent", as on the keychain: a caller made a new fingerprint key over the old
            # one, and the output hook did not hunt a value this session resolved (#155)
            raise CodedError(f"Credential Locker read failed (rc {r.returncode})", "store.locker-read", "rc",
                             r.returncode)
        try:
            return base64.b64decode(r.stdout.strip()).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None

    # Exit 44 when an error or one it wraps is "Element not found" (HRESULT 0x80070490): no such item, the wanted end
    # state of a delete and an empty store for a listing. Any other error exits with its own code.
    _NOT_FOUND = ("$e = $_.Exception; while ($e) { if ($e.HResult -eq -2147023728) { exit 44 }; "
                  "$e = $e.InnerException }; ")

    def delete(self, key: str) -> None:
        # #153: an empty `catch {}` made a refused Remove look done, and forget dropped the index entry
        r = self._ps(f"try {{ $c = $v.Retrieve('{SERVICE}', '{key}') }} catch {{ {self._NOT_FOUND}exit 3 }}; "
                     f"try {{ $v.Remove($c) }} catch {{ {self._NOT_FOUND}exit 4 }}")
        if r.returncode not in (0, 44):
            raise CodedError(f"Credential Locker delete failed (rc {r.returncode})", "store.expire", "rc",
                             r.returncode)

    def keys(self) -> list[str]:
        r = self._ps(f"try {{ $l = $v.FindAllByResource('{SERVICE}') }} catch {{ {self._NOT_FOUND}exit 3 }}; "
                     "$l | ForEach-Object { $_.UserName }")
        if r.returncode == 44:
            return []
        if r.returncode != 0:
            # never an empty list: repair and wipe read it as a store with nothing left (#153)
            raise CodedError(f"Credential Locker list failed (rc {r.returncode})", "store.expire", "rc", r.returncode)
        return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]

    def get_many(self, keys: list[str]) -> dict[str, str]:
        """All values in one PowerShell start (each start costs hundreds of milliseconds; one
        per key on every tool result reached the watchdog; review, 2026-09-26)."""
        import base64
        if not keys:
            return {}
        # the key form of placeholder.KEY_RE (IPV6_c1 too: a type with a digit was skipped and read as absent, Gate B
        # of #155); any other string is no key of this store and never goes into the script
        wanted = ",".join("'" + k + "'" for k in keys if re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}?_c\d{1,9}", k))
        # an item that is not there is skipped; any other error stops the read (#155), as get does
        r = self._ps("foreach ($k in @(" + wanted + ")) { try { "
                     f"$c = $v.Retrieve('{SERVICE}', $k); $c.RetrievePassword(); "
                     "[Console]::Out.WriteLine($k + ' ' + "
                     "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($c.Password))) "
                     "} catch { $nf = $false; $e = $_.Exception; while ($e) { if ($e.HResult -eq -2147023728) "
                     "{ $nf = $true }; $e = $e.InnerException }; if (-not $nf) { exit 3 } } }")
        out: dict[str, str] = {}
        if r.returncode != 0:
            raise CodedError(f"Credential Locker read failed (rc {r.returncode})", "store.locker-read", "rc",
                             r.returncode)
        for ln in r.stdout.splitlines():
            k, _sp, b = ln.strip().partition(" ")
            try:
                out[k] = base64.b64decode(b).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                pass
        return out

    def wipe(self) -> int:
        """Delete every item of the resource. Raises when the listing or a delete fails, after the other items went,
        so the caller never reports a wipe that did not happen."""
        n, refused = 0, None
        for k in self.keys():
            try:
                self.delete(k)
                n += 1
            except RuntimeError as exc:
                if is_store_timeout(exc):
                    exc.deleted = n          # the items that went before it count (#155)
                    raise                    # a Locker that does not answer: never 15 s more per item
                refused = exc
        if refused is not None:
            refused.deleted = n
            raise refused
        return n


def make_backend(cfg: dict):
    """keychain on macOS; an openssl-encrypted file elsewhere; jsonfile only when asked (test mode)."""
    _check_home()
    backend = cfg.get("backend", "keychain")
    if backend == "jsonfile":
        return JsonFileBackend()
    if backend == "encrypted-file":
        return EncryptedFileBackend()
    if backend == "windows-vault":
        return WindowsVaultBackend()
    if platform.system() == "Darwin":
        return KeychainBackend()
    if platform.system() == "Windows":
        return WindowsVaultBackend()
    return EncryptedFileBackend()


def _mutating(fn):
    """Run the method as one read-modify-write under the vault lock."""
    import functools

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self._exclusive():
            return fn(self, *args, **kwargs)
    return wrapper


class _Mutation:
    def __init__(self, vault: "Vault") -> None:
        self.vault = vault

    def __enter__(self):
        self.vault._lock.__enter__()
        if self.vault._lock.depth == 1:
            try:
                self.vault._index = self.vault._load_index()
            except BaseException:
                # `with` calls __exit__ only after __enter__ returned: a damaged index kept the lock
                self.vault._lock.__exit__(None, None, None)
                raise
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if exc_type is None and self.vault._lock.depth == 1:
                self.vault._save_index()
        finally:
            self.vault._lock.__exit__(exc_type, exc, tb)


# ------------------------------------------------------------------- vault --
class Vault:
    def __init__(self, cfg: dict | None = None) -> None:
        self.cfg = cfg or load_config()
        self.last_refused = 0      # deletes the store refused in the last expire sweep
        self.backend = make_backend(self.cfg)
        self._lock = _lock_for(HOME / ".lock")
        self._index = self._load_index()

    def _exclusive(self):
        """Lock, re-read the index (another process may have written it), and save on exit:
        every mutation is a read-modify-write under the lock, so no update is lost."""
        return _Mutation(self)

    # index -----------------------------------------------------------------
    def _load_index(self) -> dict:
        if not INDEX.exists():
            return {"entries": {}, "counters": {}, "by_fingerprint": {}}
        try:
            data = json.loads(read_text_retry(INDEX))
        except ValueError as exc:
            # a damaged index must not become an empty one: the counters would restart and the
            # next put would overwrite SECRET_c1 in the store. The file stays in place, so every
            # later call raises too (moving it away made the guard last one call; review,
            # 2026-09-26). `maisecrets repair` rebuilds the counters from the store.
            from .notices import launcher
            raise CodedError(f"its list of stored values ({INDEX.name}) is damaged. Until it is repaired, nothing is "
                             f"stored or put into a command. To repair it, run {launcher()} repair in a terminal",
                             "store.index-read", "parse") from exc
        if not isinstance(data, dict) or "entries" not in data:
            raise CodedError("vault index has an unexpected shape", "store.index-shape", "shape")
        return data

    def _save_index(self) -> None:
        atomic_write(INDEX, json.dumps(self._index, indent=1))

    def _ttl_for(self, type_: str) -> int:
        ttls = self.cfg.get("ttl_seconds", {})
        return int(ttls.get(type_, ttls.get("default", 86400)))

    _fpkey_cache: bytes | None = None

    def fp_key(self) -> bytes:
        """The fingerprint key, created on first use and kept in the backend, never in the index."""
        if self._fpkey_cache is None:
            raw = self.backend.get(FP_KEY_ENTRY)
            if not raw:
                # made under the lock and read again there: two first runs of a new store each made a key, and the
                # fingerprints of one matched nothing in the other (Gate A of #147: put_many reads it before the lock)
                with self._lock:
                    raw = self.backend.get(FP_KEY_ENTRY)
                    if not raw:
                        raw = os.urandom(32).hex()
                        self.backend.put(FP_KEY_ENTRY, raw, label="maisecrets fingerprint key",
                                         comment="maisecrets: key for the fingerprints in index.json; not a "
                                                 "placeholder value.")
            self._fpkey_cache = bytes.fromhex(raw.strip())
        return self._fpkey_cache

    def fingerprint(self, value: str) -> str:
        return fingerprint(value, self.fp_key())

    def fold_fingerprint(self, value: str) -> str:
        """The fingerprint of the case-folded form of a name (Entry.fold); a separate input, never an exact one."""
        return fingerprint("\0casefold\0" + value.casefold(), self.fp_key())

    def fold_of(self, value: str, type_: str) -> str | None:
        """Entry.fold of a value: a NAME of two words or more only. A single word is matched exactly (#32)."""
        return self.fold_fingerprint(value) if type_ == "NAME" and len(value.split()) >= 2 else None

    def live_folds(self, prompt: bool = False) -> dict[str, str]:
        """fold fingerprint -> key for the live names of two words or more, as live_fingerprints filters them."""
        return {m["fold"]: k for k, m in self._index["entries"].items() if m.get("fold")
                and not m.get("purged") and not m.get("weak") and not (prompt and m.get("quiet"))}

    def live_fingerprints(self, prompt: bool = False) -> dict[str, str]:
        """fingerprint -> key for every entry whose value is still stored and may be hunted in any text. A weak entry
        is not: `DB_PASSWORD=postgres` stored `postgres`, and every later text with the word was redacted and every
        prompt with it blocked, in every session, for a day (review, 2026-09-29). In a typed prompt (prompt=True) a
        quiet entry is not hunted either (Entry.quiet)."""
        return {m["fingerprint"]: k for k, m in self._index["entries"].items()
                if not m.get("purged") and not m.get("weak") and not (prompt and m.get("quiet"))}

    def held_among(self, values) -> set | None:
        """Which of `values` this store holds or held: a live entry, or a purged one whose record is still kept
        (keep_purged_days). A weak entry (a word) does not count. Compared by the keyed fingerprint in this process;
        no stored value is read. Strictly read-only: None (not compared) when the fingerprint key or the key file of
        the encrypted store is missing, and no key or file is made (the encrypted store's _tag would make its key
        file). For the session audit of the secret-hygiene skill (THREAT-MODEL C17)."""
        held = {m["fingerprint"] for m in self._index["entries"].values()
                if m.get("fingerprint") and not m.get("weak") and not m.get("forgotten")}
        if not held:
            return set()
        key_file = getattr(self.backend, "key_file", None)
        if key_file is not None and not Path(key_file).exists():
            return None
        raw = self.backend.get(FP_KEY_ENTRY)
        if not raw:
            return None
        key = bytes.fromhex(raw.strip())
        return {v for v in values if fingerprint(v, key) in held}

    @_mutating
    def weaken_quiet_words(self) -> int:
        """Mark weak the live quiet entries (a label rule took them in a tool result) that are English words
        (is_dictionary_word) or default words (DEFAULT_WORDS). Before 0.6.38 such a word was hunted in every later
        tool result for a day. Reads the value of each such entry once; a store that refuses the read leaves it as it
        is. Returns the count."""
        todo = [k for k, m in self._index["entries"].items()
                if m.get("quiet") and not m.get("weak") and not m.get("purged")]
        n = 0
        for key in todo:
            try:
                value = self.backend.get(key)
            except RuntimeError as exc:
                if is_store_timeout(exc):
                    raise                    # a store that does not answer fails the hook, never a skip (Gate A)
                from . import incidents
                incidents.note("store.mark-weak", exc)
                continue
            if value is not None and (is_dictionary_word(value) or _folded(value) in DEFAULT_WORDS):
                self._index["entries"][key]["weak"] = True
                n += 1
        return n

    @_mutating
    def weaken_word_hits(self) -> int:
        """Mark weak the live entries of a name or shape rule whose value is an English word (is_weak, #23). Before
        0.9.7 such an entry was never weak, so "Claude" or "confidential" was hunted in every later text. Reads the
        value of each unchecked entry once and marks it checked ("wordcheck"); a store that refuses the read leaves
        it for the next start. Returns the count marked weak."""
        from .registry import is_label
        todo = [k for k, m in self._index["entries"].items()
                if not m.get("wordcheck") and not m.get("weak") and not m.get("purged")
                and not is_label(m.get("kind", "")) and not str(m.get("kind", "")).startswith(CHOSEN_KINDS)]
        n = 0
        for key in todo:
            try:
                value = self.backend.get(key)
            except RuntimeError as exc:
                if is_store_timeout(exc):
                    raise                    # a store that does not answer fails the hook, never a skip (Gate A)
                from . import incidents
                incidents.note("store.mark-weak", exc)
                continue
            meta = self._index["entries"][key]
            meta["wordcheck"] = True
            if value is not None and is_weak(meta.get("kind", ""), value):
                meta["weak"] = True
                n += 1
        return n

    @_mutating
    def mark_weak_entries(self) -> int:
        """Mark the weak entries a version before 0.5.15 stored without the mark (see Entry.weak). Reads the value of
        each unmarked label-rule entry once; a store that refuses the read leaves the entry unmarked for the next
        start. Returns the count marked weak."""
        from .registry import is_label
        todo = [k for k, m in self._index["entries"].items()
                if "weak" not in m and not m.get("purged") and is_label(m.get("kind", ""))]
        n = 0
        for key in todo:
            try:
                value = self.backend.get(key)
            except RuntimeError as exc:
                if is_store_timeout(exc):
                    raise                    # a store that does not answer fails the hook, never a skip (Gate A)
                from . import incidents
                incidents.note("store.mark-weak", exc)
                continue
            if value is None:
                continue
            weak = is_weak(self._index["entries"][key]["kind"], value)
            self._index["entries"][key]["weak"] = weak
            n += weak
        return n

    # api -------------------------------------------------------------------
    @_mutating
    def put(self, value: str, type_: str, kind: str, session: str | None = None,
            ttl: int | None = None) -> Entry:
        """Store a value; the same live value yields the same reference."""
        self.expire()
        fp = self.fingerprint(value)
        existing = self._index["by_fingerprint"].get(fp)
        if existing and not self._index["entries"][existing].get("purged"):
            e = Entry.from_meta(self._index["entries"][existing])
            if session and session not in e.sessions:
                e.sessions.append(session)
            e.quiet = False             # a value given outside a tool result: hunted in prompts again
            e.found_in = e.found_at = None
            e.fold = e.fold or self.fold_of(value, e.type)
            e.weak = e.weak and is_weak(kind, value)   # and in every text, unless it is a default word
            e.strict = e.strict or kind.startswith(_marks_strict())
            self._touch(e)
            return e
        e = self._put_new(value, type_, kind, session, ttl)
        self._save_index()
        return e

    def _new_entry(self, value: str, type_: str, kind: str, session: str | None, ttl: int | None,
                   tool: bool = False, found: tuple[str, str | None] | None = None) -> tuple["Entry", tuple]:
        """A new entry with the next key of its type, and the row for its store write (key, value, label, comment).
        The counter moves here; the entry is not in the index yet."""
        fp = self.fingerprint(value)
        n = self._index["counters"].get(type_, 0) + 1
        self._index["counters"][type_] = n
        key = f"{type_}_c{n}"
        now = time.time()
        ttl = min(ttl or self._ttl_for(type_), int(self.cfg.get("max_ttl_seconds", 30 * 86400)))
        e = Entry(key=key, type=type_, kind=kind, fingerprint=fp,
                  # a term (terms.py) stores its entity id, not the term: a display of that would mean nothing
                  display=None if kind.startswith(("term:", "import:")) else display_for(type_, value),
                  created=now, last_used=now,
                  expires=now + ttl, max_expires=now + int(self.cfg.get("max_ttl_seconds", 30 * 86400)),
                  session=session, uses=0, sessions=[session] if session else [],
                  weak=is_weak(kind, value, tool), quiet=is_quiet(kind, value, tool), fold=self.fold_of(value, type_),
                  wordcheck=True, found_in=found[0] if found else None, found_at=found[1] if found else None)
        created = time.strftime("%Y-%m-%d %H:%M", time.localtime(now))
        return e, (key, value, f"maisecrets {key} ({kind})",
                   f"maisecrets placeholder {e.ref}. type={type_} kind={kind} created={created} "
                   f"ttl={ttl}s fingerprint={fp}. Value is inserted only into the real call.")

    def _put_new(self, value: str, type_: str, kind: str, session: str | None, ttl: int | None,
                 tool: bool = False, found: tuple[str, str | None] | None = None) -> "Entry":
        e, row = self._new_entry(value, type_, kind, session, ttl, tool, found)
        self.backend.put(row[0], row[1], label=row[2], comment=row[3])
        self._index["entries"][e.key] = asdict(e)
        self._index["by_fingerprint"][e.fingerprint] = e.key
        return e

    def _seen_again(self, key: str, value: str, kind: str, session: str | None, tool: bool) -> "Entry":
        """A live entry that a text holds again: the session may use it, and its marks follow the new finding."""
        e = Entry.from_meta(self._index["entries"][key])
        self._merge_marks(e, value, kind, session, tool)
        # a tool result keeps the mark of an existing entry. An entry without one (stored by an older version,
        # or a mark an older process dropped) reads as quiet=False and stays hunted: its origin is unknown,
        # and only a new entry from a tool result is known to come from one (final codex review of 0.6.17)
        self._touch(e, save=False)
        return e

    def _merge_marks(self, e: "Entry", value: str, kind: str, session: str | None, tool: bool) -> None:
        """The marks of a new finding of the value of `e`: an existing entry, or a value twice in one text."""
        e.fold = e.fold or self.fold_of(value, e.type)
        if session and session not in e.sessions:
            e.sessions.append(session)
        if e.weak and e.kind.startswith("remote:") and not is_weak(kind, value, tool):
            e.weak = False      # a rule found the model's name too: evidence enough to hunt it
        e.strict = e.strict or kind.startswith(_marks_strict())
        if not tool:
            e.found_in = e.found_at = None
            e.quiet = False     # a value the person gives in a prompt is hunted in prompts again
            # a word a tool result stored weak is a chosen password once the person gives it (field report,
            # 2026-10-25: the weak words of the list grew from base words to words with endings)
            e.weak = e.weak and is_weak(kind, value)

    def put_many(self, items: list[tuple[str, str, str]], session: str | None = None,
                 tool: bool = False, found: list | None = None) -> list["Entry | None"]:
        """Store many values with one sweep and two holds of the store lock; a tool result with
        hundreds of addresses called put() per value and rewrote the growing index each time
        (measured: 1000 e-mails 8.7 s, above the watchdog; review, 2026-09-26). Above
        `max_new_entries_per_result` new values, the rest is not stored: None in the result,
        the caller masks the value without a key. `found`: (tool, key) per item, for a tool result (value_origin).

        The store writes run between the two holds, not under the lock (#147): one `security` call per value on a
        Mac, one openssl per value in the encrypted file, one PowerShell per value on Windows held the lock for
        seconds, and 16 parallel Codex runs met LockTimeout. Neither hold writes a new value; the first one still runs
        the sweep, whose deletes are store calls (expire). The first hold names each new entry in the index as
        pending (purged, so nothing hunts or resolves it) before its value is written; the second makes it live. A
        process stopped between them leaves pending entries, which the sweep deletes from the store after
        PENDING_FRESH. A value another process stored meanwhile keeps that process's key."""
        if items:
            self.fp_key()            # the fingerprint key's store read, before the lock
        # a caller that holds the lock would keep it through the writes (the lock is re-entrant): none does
        out, new, kinds = self._reserve_many(items, session, tool, found)
        if not new:
            return out
        written: set = set()
        failed: Exception | None = None
        rows = [row for _i, _e, row in new if row is not None]
        try:
            put_rows = getattr(self.backend, "put_many", None)
            if callable(put_rows):
                put_rows(rows)
                written = {row[0] for row in rows}
            else:
                for row in rows:
                    self.backend.put(row[0], row[1], label=row[2], comment=row[3])
                    written.add(row[0])
        except Exception as exc:  # noqa: BLE001 - raised again below, once the written entries are live
            failed = exc
        out = self._finish_many(out, new, written, session, tool, kinds)
        if failed is not None:
            raise failed
        return out

    @_mutating
    def _reserve_many(self, items: list, session: str | None, tool: bool,
                      found: list | None) -> tuple[list, list, dict]:
        """put_many under the lock, part one: the sweep, the known values, and a pending index entry per new value.
        Returns the result so far (None in the place of a new value), (place, entry, store row) per new value, and
        the kinds that found each new value."""
        self.expire()
        cap = int(self.cfg.get("max_new_entries_per_result", 100))
        out: list[Entry | None] = []
        mine: dict = {}             # fingerprint -> (entry, store row) of each new value of this call
        kinds: dict = {}            # key -> the kinds of every place of its value
        new: list = []
        dirty = False
        from .detection.remote import is_never_stored_name
        for i, (value, type_, kind) in enumerate(items):
            out.append(None)            # a new value's place is filled when its write is done (_finish_many)
            if type_ == "NAME" and kind.startswith("remote:") and is_never_stored_name(value):
                continue                # masked where it stands, never stored: a stored word is masked everywhere
            fp = self.fingerprint(value)
            existing = self._index["by_fingerprint"].get(fp)
            if existing and not self._index["entries"][existing].get("purged"):
                out[i] = self._seen_again(existing, value, kind, session, tool)
                dirty = True
                continue
            if fp in mine:              # the same value twice in one text: one entry, one write, the marks of both
                self._merge_marks(mine[fp][0], value, kind, session, tool)
                kinds[mine[fp][0].key].append(kind)
                new.append((i, mine[fp][0], None))
                continue
            if len(mine) >= cap:
                continue
            e, row = self._new_entry(value, type_, kind, session, None, tool, found[i] if found else None)
            # named before its value is written: a process stopped before the write ends leaves no store item that no
            # entry names. Purged until then, so nothing hunts or resolves it
            self._index["entries"][e.key] = dict(asdict(e), purged=True, pending=time.time())
            mine[fp] = (e, row)
            kinds[e.key] = [kind]
            new.append((i, e, row))
            dirty = True
        if dirty:
            self._save_index()
        return out, new, kinds

    @_mutating
    def _finish_many(self, out: list, new: list, written: set, session: str | None, tool: bool,
                     kinds: dict) -> list:
        """put_many under the lock, part two: each pending entry whose value is written becomes live. One that a
        forget, a wipe or a repair marked forgotten meanwhile, or whose entry is gone or holds another value, loses
        its store item again and gets no key; one whose value another process stored meanwhile gives way to that
        entry."""
        done: dict = {}
        for _i, e, row in new:
            if row is None:
                continue
            meta = self._index["entries"].get(e.key)
            if e.key not in written:
                done[e.key] = None      # not written: it stays pending, and the sweep deletes it later
                continue
            if meta is not None and meta.get("pending") and meta.get("forgotten") \
                    and meta.get("fingerprint") == e.fingerprint:
                # forgotten while it was written (forget or wipe left a tombstone): the item goes, then the entry
                done[e.key] = None
                if self._drop_item(e.key):
                    del self._index["entries"][e.key]
                continue
            if meta is None or not meta.get("pending") or meta.get("fingerprint") != e.fingerprint:
                # a forget or a wipe ran meanwhile, and after a wipe another value may hold this key: the item goes,
                # whoever wrote it last, so the key never resolves to the other value (Gate A of #147)
                done[e.key] = None
                self._drop_item(e.key)
                continue
            other = self._index["by_fingerprint"].get(e.fingerprint)
            if other and other != e.key and other in self._index["entries"] \
                    and not self._index["entries"][other].get("purged"):
                if self._drop_item(e.key):
                    del self._index["entries"][e.key]
                for kind in kinds.get(e.key) or [e.kind]:     # the marks of every place of the value
                    done[e.key] = self._seen_again(other, row[1], kind, session, tool)
                continue
            self._index["entries"][e.key] = asdict(e)
            self._index["by_fingerprint"][e.fingerprint] = e.key
            done[e.key] = e
        out = list(out)
        for i, e, _row in new:
            out[i] = done.get(e.key)
        self._save_index()
        return out

    def _drop_item(self, key: str) -> bool:
        """Delete a store item that no live entry will name; False when the store refused (the sweep tries again)."""
        try:
            self.backend.delete(key)
            return True
        except RuntimeError as exc:
            if is_store_timeout(exc):
                raise
            from . import incidents
            incidents.note("store.expire", exc)
            return False

    def origin(self, key: str) -> dict:
        """The index record of `key` (its found_in and found_at, #108), or an empty one; reads no value."""
        return dict(self._index["entries"].get(key) or {})

    def status(self, key: str, session: str | None = None) -> str:
        """ok | unknown | expired | no-session | foreign-session, without reading the value.

        A reference resolves only in a session that saw it come in: the session that
        created the entry, or one where a human typed the reference into a prompt
        (``admit``). Keys are counters, so a reference an agent never saw is guessable;
        without this rule an injected instruction could name ``SECRET_c1`` and have it
        resolved (review of the agent channel, 2026-09-26).
        """
        meta = self._index["entries"].get(key)
        if meta is None:
            return "unknown"
        if meta.get("purged") or meta["expires"] < time.time():
            return "expired"
        if session is None:
            return "no-session"
        # the creating session always counts; entries written before 0.3.0 have `session` but no
        # `sessions` list (a 0.2.0 entry was refused in its own session after the update, 2026-09-26)
        allowed = set(meta.get("sessions") or [])
        if meta.get("session"):
            allowed.add(meta["session"])
        if session not in allowed:
            return "foreign-session"
        return "ok"

    @_mutating
    def admit(self, key: str, session: str | None) -> None:
        """A human brought the reference into this session (it was in a prompt)."""
        meta = self._index["entries"].get(key)
        if meta is None or not session or session in meta.get("sessions", []):
            return
        meta.setdefault("sessions", []).append(session)
        self._save_index()

    def admit_many(self, keys, session: str | None) -> None:
        """admit() for every key one text brought in, in one hold of the lock and one index write; nothing at all
        when the session holds each key already. A hit in a tool result admitted its key alone, and each admit
        re-read and rewrote the whole index: five stored names in one result cost 1.6 s on Python 3.9 with 6,000
        values in the vault (measured 2026-10-12)."""
        keys = [k for k in dict.fromkeys(keys) if k in self._index["entries"]]
        if not session or all(session in (self._index["entries"][k].get("sessions") or []) for k in keys):
            return
        with self._exclusive():
            for key in keys:
                meta = self._index["entries"].get(key)
                if meta is not None and session not in meta.get("sessions", []):
                    meta.setdefault("sessions", []).append(session)

    @_mutating
    def get(self, key: str, session: str | None = None, human: bool = False) -> tuple[str | None, str]:
        """Return (value, status). ``human=True`` is the CLI path: no session rule."""
        self.expire()
        meta = self._index["entries"].get(key)
        if meta is None:
            return None, "unknown"
        # past its expiry but not purged: the store refused the delete, or the sweep cap left it
        # for the next call; the human path skips `status`, so it printed the value (suite
        # review, 2026-09-27)
        if meta.get("purged") or meta["expires"] < time.time():
            return None, "expired"
        if not human:
            st = self.status(key, session)
            if st != "ok":
                return None, st
        value = self.backend.get(key)
        if value is None:
            return None, "expired"
        e = Entry.from_meta(meta)
        self._touch(e)
        return value, "ok"

    # grants: one-time permission for a command to read one value ----------
    GRANT_TTL = 120
    GRANT_USES = 3      # the value is read once in the main shell before the command runs; a retry
                        # of the read itself is the only reason for a second use

    @_mutating
    def grant(self, key: str, session: str | None, tool: str, context: str) -> tuple[str | None, str]:
        """Mint a one-time grant for ``key`` after the session rule and the limiter passed.

        Returns (nonce, status). The Bash hook puts ``resolve KEY --grant NONCE`` into the
        command instead of the value, so the command the user approves and the transcript
        never carry the value. The limiter caps distinct keys per session and resolves per
        hour so many values cannot leave in one automated sweep.
        """
        st = self.status(key, session)
        if st != "ok":
            return None, st
        st = self._limit(key, session)
        if st != "ok":
            return None, st
        import secrets as _secrets
        nonce = _secrets.token_urlsafe(16)
        now = time.time()
        grants = self._index.setdefault("grants", {})
        for n in [n for n, g in grants.items() if g["expires"] < now or g.get("uses", 0) >= self.GRANT_USES]:
            del grants[n]
        grants[nonce] = {"key": key, "session": session, "expires": now + self.GRANT_TTL, "uses": 0}
        if not self._record(key, session, tool, context):
            del grants[nonce]
            return None, "audit log not writable"
        self._save_index()
        return nonce, "ok"

    @_mutating
    def redeem(self, key: str, nonce: str) -> tuple[str | None, str]:
        g = self._index.get("grants", {}).get(nonce)
        if g is None or g["key"] != key:
            return None, "no-grant"
        if g.get("used") or g.get("uses", 0) >= self.GRANT_USES:
            return None, "grant-used"
        if g["expires"] < time.time():
            return None, "grant-expired"
        g["uses"] = g.get("uses", 0) + 1
        self._save_index()
        return self.get(key, human=True)

    def _limit(self, key: str, session: str | None) -> str:
        now = time.time()
        rec = [r for r in self._index.get("resolves", []) if r["ts"] > now - 3600]
        self._index["resolves"] = rec
        per_session = int(self.cfg.get("max_keys_per_session", DEFAULT_CONFIG["max_keys_per_session"]))
        per_hour = int(self.cfg.get("max_resolves_per_hour", DEFAULT_CONFIG["max_resolves_per_hour"]))
        keys_in_session = {r["key"] for r in rec if r["session"] == session}
        if key not in keys_in_session and len(keys_in_session) >= per_session:
            return f"limit: {per_session} different placeholders in this session this hour (max_keys_per_session)"
        if len(rec) >= per_hour:
            return f"limit: {per_hour} uses in the last hour (max_resolves_per_hour)"
        return "ok"

    def _limit_all(self, keys: list[str], session: str | None) -> list[str]:
        """The limiter for every key of one call together: two new keys at a cap of one passed one by
        one, and the first was recorded before the second was refused (review, 2026-09-29)."""
        keys = list(dict.fromkeys(keys))     # one resolve per key, whatever the caller passes
        if not keys:
            return []                         # nothing to resolve is under every cap, also a lowered one
        failed = [f"{k} ({st})" for k in keys for st in [self._limit(k, session)] if st != "ok"]
        if failed:
            return failed
        now = time.time()
        rec = [r for r in self._index.get("resolves", []) if r["ts"] > now - 3600]
        per_session = int(self.cfg.get("max_keys_per_session", DEFAULT_CONFIG["max_keys_per_session"]))
        per_hour = int(self.cfg.get("max_resolves_per_hour", DEFAULT_CONFIG["max_resolves_per_hour"]))
        known = {r["key"] for r in rec if r["session"] == session}
        new = [k for k in dict.fromkeys(keys) if k not in known]
        if new and len(known) + len(new) > per_session:
            # a cap lowered below the keys already known: the first new key is over it (review round 4:
            # IndexError when the call named only known keys)
            return [f"{new[max(0, per_session - len(known))]} (limit: {per_session} different placeholders in this "
                    "session this hour (max_keys_per_session))"]
        if len(rec) + len(keys) > per_hour:
            return [f"{keys[per_hour - len(rec)]} (limit: {per_hour} uses in the last hour "
                    "(max_resolves_per_hour))"]
        return []

    def _record(self, key: str, session: str | None, tool: str, context: str, audit_id: str | None = None) -> bool:
        """One audit line per resolve. False when the line could not be written: the README
        promises the line, so a resolve without it does not happen (review, 2026-09-26). audit_id: the gateway's
        audit id of a Sensitive Reference's release, a sixth field only with the charset of
        sref_client.AUDIT_ID_RE."""
        now = time.time()
        self._index.setdefault("resolves", []).append({"ts": now, "session": session, "key": key})
        try:
            HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = HOME / "audit.log"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now))
                if "sref:" in context:
                    # a Sensitive Reference resolves for its user: the audit names its kind and 4 characters of its id
                    from .sref_client import SREF_RE
                    context = SREF_RE.sub(lambda m: f"⟦sref:{m.group('kind')}:{m.group('id')[:4]}…⟧", context)
                ctx = context.replace("\n", " ").replace("\t", " ")[:160]
                gid = ""
                if audit_id is not None:
                    from .sref_client import AUDIT_ID_RE
                    gid = f"\t{audit_id}" if isinstance(audit_id, str) and AUDIT_ID_RE.fullmatch(audit_id) else ""
                f.write(f"{stamp}\t{(session or '-')[:8]}\t{key}\t{tool}\t{ctx}{gid}\n")
            self._rotate_audit(path)
            return True
        except OSError:
            return False

    def _rotate_audit(self, path: Path) -> None:
        """Keep the newest `audit_max_lines` lines (retention; operator review, 2026-09-26)."""
        cap = int(self.cfg.get("audit_max_lines", 2000))
        try:
            if path.stat().st_size < cap * 120:
                return
            lines = path.read_text(encoding="utf-8").splitlines()
            if len(lines) > cap:
                atomic_write(path, "\n".join(lines[-cap:]) + "\n")
        except OSError:
            pass

    @_mutating
    def record_server(self, keys: list[str], session: str | None, tool: str, context: str,
                      audit_ids: dict | None = None) -> str:
        """Values a server gave (vault_refs.py), named `KEY@host`: the limiter for all of them together, then one
        audit line each. They have no entry, so the session rule of the store does not apply; vault_refs does it.
        audit_ids: `KEY@host` -> the gateway's audit id of its release (Sensitive References), written in its line."""
        failed = self._limit_all(keys, session)
        if failed:
            return failed[0]
        for key in dict.fromkeys(keys):
            if not self._record(key, session, tool, context, (audit_ids or {}).get(key)):
                return "audit log not writable"
        self._save_index()
        return "ok"

    @_mutating
    def record_resolve(self, key: str, session: str | None, tool: str, context: str) -> str:
        """For tools that need the value inline (MCP arguments): session rule + limiter + audit."""
        st = self.status(key, session)
        if st != "ok":
            return st
        st = self._limit(key, session)
        if st != "ok":
            return st
        if not self._record(key, session, tool, context):
            return "audit log not writable"
        self._save_index()
        return "ok"

    @_mutating
    def _touch(self, e: Entry, save: bool = True) -> None:
        now = time.time()
        e.last_used = now
        e.uses += 1
        if self.cfg.get("renew_on_use", True):
            e.expires = min(now + self._ttl_for(e.type), e.max_expires)
        self._index["entries"][e.key] = asdict(e)
        if save:
            self._save_index()

    def list(self) -> list[Entry]:
        self.expire()       # a forgotten tombstone (#147) is no value: it shows nowhere
        return [Entry.from_meta(m) for m in self._index["entries"].values() if not m.get("forgotten")]

    @_mutating
    def forget(self, key: str, route: str = "cli", typed: bool = False) -> str:
        """Delete one entry at the user's request: the value from the store and the metadata
        from the index, fingerprint included. "ok", "unknown", or "store" when the store refused
        (the entry then stays, so nothing looks deleted that is not). A deletion writes one
        events.log line with the route that asked for it; the next session start names it."""
        meta = self._index["entries"].get(key)
        if meta is None:
            from . import destinations
            self.destinations_kept = not destinations.forget([key])   # a record a failed forget left behind
            return "unknown"
        if meta.get("forgotten"):
            return "unknown" if self._drop_item(key) else "store"   # forgotten already; its writer may still run
        if meta.get("pending"):
            # its writer may still write the value (#147): the entry stays as a forgotten tombstone, so the writer
            # drops the item, or the sweep does after PENDING_FRESH when the writer stopped (Gate B)
            if not self._drop_item(key):
                return "store"
            self._index["entries"][key] = _tombstone(meta)
            self._save_index()
            from . import events
            events.record_weakening("forget", key, route, typed)
            from . import destinations
            self.destinations_kept = not destinations.forget([key])
            return "ok"
        if not meta.get("purged"):
            try:
                self.backend.delete(key)
            except RuntimeError:
                return "store"
        fp = meta.get("fingerprint")
        del self._index["entries"][key]
        if fp and self._index["by_fingerprint"].get(fp) == key:
            del self._index["by_fingerprint"][fp]
        self._save_index()
        from . import events
        events.record_weakening("forget", key, route, typed)   # the value is gone: a later text with it is not redacted
        from . import destinations
        # where a forgotten secret went is the person's to delete too; a record that could not be written is said
        self.destinations_kept = not destinations.forget([key])
        return "ok"

    @_mutating
    def expire(self, limit: int | None = 25) -> int:
        """Delete expired values; keep their metadata. Returns the count of values deleted;
        `last_refused` holds the count the store refused to delete.

        Runs on every put/get/list, so every hook call sweeps. A keychain
        delete costs ~10 ms (measured 2026-09-26), so a sweep is capped at
        `limit` deletes per call; the rest go on the next call. `limit=None`
        sweeps everything (SessionStart, `maisecrets expire`).
        """
        now = time.time()
        n = tried = 0
        self.last_refused = 0
        purged_now: list[str] = []
        gone: list[str] = []
        for key, meta in self._index["entries"].items():
            if limit is not None and tried >= limit:
                break
            if meta.get("pending") and now - float(meta["pending"]) > PENDING_FRESH:
                # a put_many that stopped between its store write and its second hold of the lock (#147)
                tried += 1
                if self._drop_item(key):
                    del meta["pending"]
                    meta["purged_at"] = now
                    purged_now.append(key)
                    n += 1
                    if meta.get("forgotten"):
                        gone.append(key)        # a forgotten entry keeps no metadata once its item is gone
                continue
            if not meta.get("purged") and meta["expires"] < now:
                tried += 1       # a refused delete costs time too, so it counts against the cap
                try:
                    self.backend.delete(key)
                except RuntimeError as exc:
                    if is_store_timeout(exc):
                        raise                # a store that does not answer fails the hook, never a skip (Gate A)
                    from . import incidents
                    incidents.note("store.expire", exc)
                    # one item that refuses to go (a locked keychain over SSH) must not block
                    # every hook; the entry stays unpurged and the next sweep tries again. It is
                    # not counted as purged: the value is still in the store.
                    self.last_refused += 1
                    continue
                meta["purged"] = True
                meta["purged_at"] = now
                purged_now.append(key)
                n += 1
        # metadata of a purged entry (masked display, session ids) is retention too: gone after
        # keep_purged_days; the fingerprint map goes with it (operator review, 2026-09-26)
        keep = int(self.cfg.get("keep_purged_days", 30)) * 86400
        for k in gone:
            del self._index["entries"][k]
        old = [k for k, m in self._index["entries"].items()
               if m.get("purged") and not m.get("pending")
               and now - float(m.get("purged_at") or m.get("expires") or now) > keep]
        for k in old:
            fp = self._index["entries"][k].get("fingerprint")
            del self._index["entries"][k]
            if fp and self._index["by_fingerprint"].get(fp) == k:
                del self._index["by_fingerprint"][fp]
        if n or old:
            self._save_index()
        if old or purged_now:
            from . import destinations
            # where a value went goes with the value: the list shows no purged entry (codex review of 0.6.7)
            destinations.forget(old + purged_now)
        if limit is None and hasattr(self.backend, "remove_orphan_parts") and _parts_pending():
            try:
                self.backend.remove_orphan_parts()   # a put of a long value that stopped before its head
            except RuntimeError as exc:
                if is_store_timeout(exc):
                    raise
                from . import incidents
                incidents.note("store.expire", exc)
        return n

    @_mutating
    @_mutating
    def quiet_code_words(self) -> list[str]:
        """Mark weak the statement keywords a keyword rule stored before 0.5.15. `if not token: <keyword>` stored the
        keyword, and maisecrets redacted it in every later text until the entry expired; the detector stores none
        now, but the old entries stayed (field report, 2026-09-29). A weak entry is not hunted in other texts, and
        its placeholder still resolves: nothing is deleted without the person (Codex review, 2026-09-29, of a
        version that deleted). The entries are found by fingerprint: no value is read. Returns the keys marked."""
        entries = self._index["entries"]
        from .detect import RESERVED_WORD_RULES

        def code_word_kind(kind: str) -> bool:
            return kind.startswith("ds-keyword")

        def reserved_word_kind(kind: str) -> bool:
            return kind in RESERVED_WORD_RULES

        if not any((code_word_kind(str(m.get("kind", ""))) or reserved_word_kind(str(m.get("kind", ""))))
                   and not m.get("purged") and not m.get("weak") for m in entries.values()):
            return []   # no fingerprint key is made for a store that has no such entry
        quieted = []
        # a statement keyword from a ds-keyword rule; a reserved word from each rule of RESERVED_WORD_RULES, which skip
        # it now. Another rule took it quoted, a string, and its entry stays hunted (#29)
        for word, kind_ok in [(w, code_word_kind) for w in code_word_spellings()] + [
                (w, reserved_word_kind) for w in reserved_word_spellings()]:
            key = self._index["by_fingerprint"].get(self.fingerprint(word))
            meta = entries.get(key) if key else None
            if not meta or meta.get("purged") or meta.get("weak") or not kind_ok(str(meta.get("kind", ""))):
                continue
            meta["weak"] = True
            quieted.append(key)
        return quieted

    @_mutating
    def weaken_own_name(self) -> list[str]:
        """Mark weak a live entry whose value is the plugin's own name (#53), whatever its kind, in three spellings
        (lower case, Capitalized, UPPER; a new entry in any spelling is weak through is_weak). Found by fingerprint:
        no value is read, and nothing is deleted (its placeholder still resolves). Runs once per store: a later
        entry is weak when it is stored. Returns the keys marked."""
        entries = self._index["entries"]
        if self._index.get("own_name_checked"):
            return []
        if not any(not m.get("purged") and not m.get("weak") for m in entries.values()):
            return []   # no fingerprint key is made for a store with no live entry
        marked = []
        for word in own_name_spellings():
            key = self._index["by_fingerprint"].get(self.fingerprint(word))
            meta = entries.get(key) if key else None
            if not meta or meta.get("purged") or meta.get("weak"):
                continue
            meta["weak"] = True
            marked.append(key)
        self._index["own_name_checked"] = True
        return marked

    def weaken_loopback_names(self) -> list[str]:
        """Mark weak a live entry whose value is a loopback host name (LOOPBACK_NAMES) in its usual spellings, whoever
        stored it, as weaken_own_name does for the plugin's name (#172): an older version stored `localhost` as a user
        name, and it was hunted in every later text. A new entry is weak through is_weak. Found by fingerprint with
        the stored key only: no value is read, no key is made, and nothing is deleted (the placeholder still
        resolves). Runs at each session start; the index is written only when an entry changes. Returns the keys."""
        if not any(not m.get("purged") and not m.get("weak") for m in self._index["entries"].values()):
            return []
        if self._fpkey_cache is not None:
            key = self._fpkey_cache
        else:
            key_file = getattr(self.backend, "key_file", None)
            if key_file is not None and not Path(key_file).exists():
                return []                # the encrypted store would make a new key file on its first read
            try:
                raw = (self.backend.get(FP_KEY_ENTRY) or "").strip()
            except RuntimeError as exc:
                if is_store_timeout(exc):
                    raise                # a store that does not answer fails the hook, never a skip
                from . import incidents
                incidents.note("store.mark-weak", exc)
                return []
            if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
                return []                # no key or a damaged one: no fingerprint can match, so nothing to mark
            key = bytes.fromhex(raw)
        wanted = {fingerprint(s, key) for s in loopback_spellings()}

        def found(index: dict) -> list:
            return [k for fp, k in index["by_fingerprint"].items() if fp in wanted
                    and not index["entries"].get(k, {}).get("purged") and not index["entries"].get(k, {}).get("weak")]
        if not found(self._index):
            return []                    # the usual case: no lock, no write
        return self._mark_weak(found)

    @_mutating
    def _mark_weak(self, found) -> list[str]:
        keys = [k for k in found(self._index) if k in self._index["entries"]]
        for k in keys:
            self._index["entries"][k]["weak"] = True
        return keys

    def repair(self) -> dict:
        """Rebuild a damaged index from the store: every stored value is deleted (nothing
        resolves), and the counters are set past every key seen so no new entry can overwrite
        an old value. Refused on a backend that cannot enumerate itself."""
        if not hasattr(self.backend, "keys"):
            raise RuntimeError("this store cannot be enumerated; repair is not possible here")
        keys = self.backend.keys()
        counters: dict[str, int] = {}

        def seen(type_: str, num: int) -> None:
            counters[type_] = max(counters.get(type_, 0), num)
        for key in keys:
            type_, sep, num = key.rpartition("_c")
            if sep and num.isdigit():
                seen(type_, int(num))
        # the store holds only live values: a key whose value expired lives on in the index and in
        # old transcripts. Counters from the store alone went back below it, and the next value got
        # the old key, so an old placeholder resolved to the new value (review, 2026-09-27). Every
        # key the index names, readable or not, and its own counters count too.
        try:
            raw = INDEX.read_text(encoding="utf-8", errors="replace")
        except OSError:
            raw = ""
        for type_, num in re.findall(r"\b([A-Z][A-Z0-9_]*)_c(\d+)\b", raw):
            seen(type_, int(num))
        try:
            old = json.loads(raw).get("counters", {})
            for type_, num in (old.items() if isinstance(old, dict) else []):
                if isinstance(type_, str) and isinstance(num, int):
                    seen(type_, num)
        except (ValueError, AttributeError):
            pass
        deleted = 0
        if hasattr(self.backend, "remove_orphan_parts"):
            deleted += self.backend.remove_orphan_parts()   # parts no head names (Gate A, #75)
        for key in keys:
            # the fingerprint key and the vault reference keys (vault_refs.py) are no values: a new key would unlink
            # every server
            if key != FP_KEY_ENTRY and not key.startswith(("_maisecrets_vref_", "_maisecrets_vrel_")):
                try:
                    self.backend.delete(key)
                    deleted += 1
                except RuntimeError:
                    pass
        idx = {"entries": _pending_tombstones().get("entries", {}), "counters": counters, "by_fingerprint": {}}
        atomic_write(INDEX, json.dumps(idx, indent=1))
        return {"keys_seen": len(keys), "deleted": deleted, "counters": counters}


def _outside_copies() -> list:
    """The copies of the client's config files that maisecrets made outside its folder: `<config>.maisecrets-backup`
    and `settings.json.bak-maisecrets-<time>`. Only where maisecrets may change that config (a test run touches its
    own temp config only); a link is removed as a link. Codex keeps its copy in vault-refs/."""
    import re as _re
    from . import vault_refs
    if vault_refs.is_codex() or not vault_refs._may_change_config():
        return []
    out = []
    config = vault_refs.claude_json()
    copy = config.with_name(config.name + ".maisecrets-backup")
    if copy.exists() or copy.is_symlink():
        out.append(copy)
    folder = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude"))
    try:
        names = os.listdir(folder)
    except OSError:
        names = []
    out += [folder / n for n in sorted(names) if _re.fullmatch(r"settings\.json\.bak-maisecrets-\d{8}-\d{6}", n)]
    return out


def _tombstone(meta: dict) -> dict:
    """A pending entry that a forget, a wipe or a repair took (#147): only what its writer and the sweep need to
    drop the item, nothing that says where or for whom the value was found."""
    return dict(meta, forgotten=True, display=None, kind="", session=None, sessions=[], fold=None, found_in=None,
                found_at=None, uses=0)


def _pending_tombstones() -> dict:
    """An index of only the entries whose value a put_many may still write (#147, pending for less than
    PENDING_FRESH), each a forgotten tombstone, and the counters: after a wipe or a repair its writer drops the item,
    or the sweep does when the writer stopped, and no new value gets a key that a writer still writes. Empty when
    nothing is written (or the index is unreadable)."""
    now = time.time()
    try:
        data = json.loads(read_text_retry(INDEX))
        entries = {k: _tombstone(m) for k, m in data["entries"].items()
                   if isinstance(m, dict) and m.get("pending") and now - float(m["pending"]) <= PENDING_FRESH}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}
    if not entries:
        return {}
    return {"entries": entries, "counters": dict(data.get("counters") or {}), "by_fingerprint": {}}


def wipe_everything(cfg: dict, run_dir: str | None = None) -> tuple[int, list[str]]:
    """Delete every stored value of this vault's service, the metadata, the logs and the waiting
    prompts: the offboarding step. Works without a readable index (a damaged index is the case
    where it is needed most). Returns (values deleted, problems); a problem means a value may
    still be in the store, and the caller must say so (review, 2026-09-26)."""
    backend = make_backend(cfg)
    problems: list[str] = []
    n = 0
    with _lock_for(HOME / ".lock"):
        # a file store raises OSError (a folder that is not writable), the platform stores
        # RuntimeError; either one is a problem to report, never a traceback (2026-09-27)
        timed_out = False
        try:
            n = backend.wipe() if hasattr(backend, "wipe") else 0
        except (RuntimeError, OSError) as exc:
            # a wipe that stopped halfway names the items it deleted before (#155); the pass below counts the rest
            done = getattr(exc, "deleted", 0)
            n = done if isinstance(done, int) and not isinstance(done, bool) and done > 0 else 0
            problems.append(f"store: {type(exc).__name__}")
            timed_out = is_store_timeout(exc)
        try:
            # a store that did not answer is not asked again, item by item (one timeout each, Gate B of #153)
            keys = backend.keys() if hasattr(backend, "keys") and not timed_out else []
        except (RuntimeError, OSError) as exc:
            keys = []
            problems.append(f"store items not listed: {type(exc).__name__}")   # a value may still be there
        for key in keys:
            try:
                backend.delete(key)
                n += 1
            except (RuntimeError, OSError) as exc:
                problems.append(f"store item {key} not deleted")
                if is_store_timeout(exc):
                    problems.append("the store did not answer; the other items were not tried")
                    break
        from . import destinations
        if not destinations.wipe():        # under its lock: a writer holding it would write the record back
            problems.append("destinations.json not deleted")
        from . import incidents
        incidents.clear(HOME)              # the incident record, its aside, lock and temp files, the markers
        # the names marked with {{…}} and the term index (terms.py); terms.txt is the person's list and stays
        # under the terms lock too (order: this lock, then the terms lock; a terms writer never takes this one): a
        # proposal or a mark written at the same time came back after the wipe (codex verification of block 2)
        def unlink(names: tuple) -> None:
            for name in names:
                try:
                    (HOME / name).unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    problems.append(f"{name} not deleted")
        # the index of the imports (values.py) is built again from them; the imports are the person's, as terms.txt
        in_flight = _pending_tombstones()
        unlink(("index.json", "audit.log", "events.log", "hooks.log", ".announced", ".values-cache"))
        if in_flight:
            # a tombstone keeps a key, a fingerprint and the counters: say so, never "wiped" (Gate B of #147)
            try:
                atomic_write(INDEX, json.dumps(in_flight, indent=1))
                problems.append(f"index.json: {len(in_flight['entries'])} value(s) were being written; their index "
                                "marks stay until the writer ends (at most 10 minutes). Run the wipe again then")
            except OSError:
                problems.append("index.json: the values still being written are not marked")
        term_files = ("terms.marked.json", ".terms-cache", "terms.suggested.txt")
        try:
            with _lock_for(HOME / ".terms.lock"):
                unlink(term_files)
        except LockTimeout:
            # another maisecrets process held the terms lock: say what is left and how to finish, never success
            problems.append(f"{', '.join(term_files)} not deleted (another maisecrets process held the terms lock; "
                            "run the wipe again)")
        # vault-refs: the server tokens seen and sent, the key ids and the endpoints (vault_refs.py); its keys
        # are in the store
        # the copies maisecrets made beside the client's own files: the config copy before a header change
        # (vault_refs) and the settings copies of /maisecrets:guard install. Both may hold tokens (#90)
        for f in _outside_copies():
            try:
                f.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                problems.append(f"{f.name} not deleted")
        # withheld: the notes on blocked MCP background results (withheld_results.py, #149); ner-cache: the line
        # caches of the name service (#192)
        dirs = [HOME / "pending", HOME / "withheld", HOME / "run", HOME / "vault-refs", HOME / "ner-cache"] + (
            [Path(run_dir)] if run_dir else [])
        for d in dirs:
            if d.is_dir() and not d.is_symlink():      # a linked folder is not ours to empty
                for f in d.iterdir():
                    try:
                        if f.name == "sealed" and f.is_dir() and not f.is_symlink():
                            # the ssh first-use FIFOs: mode 0300, readable only for the sweep
                            os.chmod(f, 0o700)
                            for g in f.iterdir():
                                g.unlink()
                            f.rmdir()
                        else:
                            f.unlink()
                    except OSError:
                        if f.name != ".lock":    # a list's lock held at this moment (#155) holds no value
                            problems.append(f"{f.name} not deleted")
    return n, problems
