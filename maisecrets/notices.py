"""What a person reads when the prompt hook blocks a prompt: the words of a block notice and the notice itself.
hooks.py imports every name again, so hooks.<name> is the same object."""
from __future__ import annotations

import platform

# one word per thing the AI does not get, for every text a person reads (the block notice, the ms:( check). By type
# first: a type of pii.national_id that is no ID of a person (a postal code, a licence plate, a VAT number) has its own
TYPE_WORDS = {"SECRET": ("secret", "secrets"), "EMAIL": ("e-mail address", "e-mail addresses"),
              "IBAN": ("IBAN", "IBANs"), "CARD": ("card number", "card numbers"),
              "PHONE": ("phone number", "phone numbers"), "IP": ("IP address", "IP addresses"),
              "NAME": ("name", "names"),
              "DE_PLZ": ("postal code", "postal codes"),
              "DE_KFZ": ("licence plate", "licence plates"),
              "UK_VEHICLE_REGISTRATION": ("licence plate", "licence plates"),
              "TR_LICENSE_PLATE": ("licence plate", "licence plates"),
              "IN_VEHICLE_REGISTRATION": ("licence plate", "licence plates"),
              "NG_VEHICLE_REGISTRATION": ("licence plate", "licence plates"),
              "DE_VAT_ID": ("VAT number", "VAT numbers"), "IT_VAT_CODE": ("VAT number", "VAT numbers"),
              "IN_GSTIN": ("VAT number", "VAT numbers"),
              "MEDICAL_LICENSE": ("medical licence number", "medical licence numbers")}
# then by the class of the type (maisecrets/detection/types.json): 13 classes, one word each
CLASS_WORDS = {"secret": ("secret", "secrets"), "pii.email": TYPE_WORDS["EMAIL"], "pii.phone": TYPE_WORDS["PHONE"],
               "pii.iban": TYPE_WORDS["IBAN"], "pii.card": TYPE_WORDS["CARD"], "pii.ip": TYPE_WORDS["IP"],
               "pii.name": TYPE_WORDS["NAME"], "pii.address": ("postal address", "postal addresses"),
               "pii.birth_date": ("date of birth", "dates of birth"), "pii.username": ("user name", "user names"),
               "pii.bank_account": ("bank account number", "bank account numbers"),
               "pii.tax_id": ("tax number", "tax numbers"),
               "pii.national_id": ("official ID number", "official ID numbers")}


def type_word(type_: str) -> str:
    """The word of a placeholder type with its article (`a secret`, `an e-mail address`); a type of a rule of your
    own, which no class names, as itself."""
    words = TYPE_WORDS.get(type_)
    if words is None:
        from .detection.vocabulary import TYPES
        words = CLASS_WORDS.get((TYPES.get(type_) or {}).get("class", ""))
    if words is None:
        return f"a value of the type {type_}"
    word = words[0]
    return ("an " if word[0] in "aeioAEIO" or word.startswith(("IBAN", "IP ")) else "a ") + word
STORE_NAMES = {"KeychainBackend": "the macOS Keychain", "WindowsVaultBackend": "the Windows Credential Locker",
               "EncryptedFileBackend": "an encrypted file in ~/.maisecrets",
               "JsonFileBackend": "a PLAIN TEXT test file"}
NOTICE_PREVIEW = 400


def _hours(seconds: int) -> str:
    if seconds % 86400 == 0 and seconds >= 86400:
        n = seconds // 86400
        return f"{n} day" + ("s" if n != 1 else "")
    n = max(1, round(seconds / 3600))
    return f"{n} hour" + ("s" if n != 1 else "")


def send_command() -> str:
    """The command that sends the blocked prompt: `/ms send` only when the person installed the shortcut
    (cli.install_shortcut; /ms is the same as /maisecrets), else `/maisecrets send`. The plugin ships no `/ms`: without
    the shortcut it is an unknown command."""
    import os
    from pathlib import Path
    commands = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "commands"
    try:
        from .cli import is_our_shortcut
        if is_our_shortcut((commands / "ms.md").read_text(encoding="utf-8")):
            return "/ms send"
    except (OSError, UnicodeDecodeError):
        pass
    return "/maisecrets send"


def launcher() -> str:
    """The absolute path of this plugin's launcher for this OS, for a line the person runs in a terminal (run.sh does
    not run in cmd or PowerShell)."""
    import os
    name = "run.cmd" if os.name == "nt" else "run.sh"
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks", name)


def _paste_key() -> str:
    return "⌘V" if platform.system() == "Darwin" else "Ctrl+V"


def _wrong_hit(entries: list, more: int, codex: bool) -> list[str]:
    """The line that names the command for a wrong hit: the key when exactly one value was stored, else KEY. No line
    when only a term or an import was found: not_a_secret refuses those."""
    keys = list(dict.fromkeys(e.key for e in entries if getattr(e, "key", None)
                              and not str(getattr(e, "kind", "")).startswith(("term:", "import:"))))
    if not keys and entries and not more:
        return []
    key = keys[0] if len(keys) == 1 and not more else "KEY"
    from .not_a_secret import TYPED      # the text form: it counts as typed in every client
    return ["", f"A wrong hit? {TYPED} {key}"]


def block_notice(entries: list, rewritten: str, copied: bool, codex: bool, cfg: dict, vault, more: int = 0,
                 report: str | None = None) -> list[str]:
    """What a person reads when a prompt is blocked, and nothing more: what kind of thing was found, that the AI did
    not get it, the next step first (/ms; Codex has none), then the paste key, and the command for a wrong hit. The
    clients show plain text, so the steps are two columns. `more` counts the values the store already held (no entry
    of their own). `report` names a blocked subagent's report or command notice: the person did not write it and
    passes it on, there is nothing to paste (the maintainer, 2026-11-16: the old text pulled the eye to the report
    command instead of /ms)."""
    kinds = {e.type for e in entries}
    # a value this session resolved matches without an entry of its own; it was stored as a secret
    secret = "SECRET" in kinds or not kinds
    personal = bool(kinds - {"SECRET"})
    a_secret = type_word("SECRET")      # the word the ms:( check uses for the same thing
    what = f"{a_secret} and personal data" if secret and personal else a_secret if secret else "personal data"
    send, paste = send_command(), _paste_key()
    width = max(len(paste), 0 if codex else len(send)) + 3
    if report:
        return [f"maisecrets kept {what} in {report} from the AI.", "",
                f"  {send:<{width}}pass the {report.split()[-1]} on with placeholders"]
    lines = [f"maisecrets kept {what} from the AI.", ""]
    if codex and copied:
        lines.append(f"  {paste:<{width}}paste the cleaned prompt, then send it")
    elif codex:
        lines += ["  Copy the cleaned prompt from here and send it:", "", "    " + rewritten]
    elif copied:
        lines += [f"  {send:<{width}}send the cleaned prompt now", f"  {paste:<{width}}paste it to edit it first"]
    else:
        lines += [f"  {send:<{width}}send the cleaned prompt now", "", "    " + rewritten]
    return lines + _wrong_hit(entries, more, codex)


def peer_notice(entries: list, sender: str) -> list[str]:
    """What the person reads when a message of another Claude session was blocked (the mod rewrites it where it runs):
    who sent it, that the model did not get it, and what helps. Nothing to paste: the person did not write it."""
    kinds = {e.type for e in entries}
    secret = "SECRET" in kinds or not kinds
    personal = bool(kinds - {"SECRET"})
    what = ("a secret and personal data" if secret and personal else "a secret" if secret else "personal data")
    return [f"maisecrets: a message from the Claude session {sender} held {what}. It was kept from the AI here, and "
            "the AI did not get the message.", "",
            "    The values are stored. Ask that session to send placeholders (⟦…⟧) instead of the values."]
