"""maisecrets command line: list, get, expire, scan, hook."""
from __future__ import annotations

import json
import re
import os
import sys
import time

from . import detect, links
from .hooks import NOTHING_WAITING, TWO_WAITING, main as hook_main
from .vault import ConfigError, Vault, load_config


def _age(ts: float) -> str:
    d = time.time() - ts
    if d < 3600:
        return f"{int(d // 60)}m"
    if d < 86400:
        return f"{int(d // 3600)}h"
    return f"{int(d // 86400)}d"


def cmd_list(args: list[str]) -> int:
    """What is stored, masked: the same view a person gets from /maisecrets list. No value.
    `list uses [n]`: the last uses of stored values (the same as `audit`)."""
    if args and args[0].lower() == "uses":
        return cmd_audit(args[1:], usage="usage: list uses [n]")
    if args:
        # `list bogus` showed the list with no word about the argument (UX test, 2026-11-17). The word is never
        # echoed: a placeholder resolved into it, and a cut of a value is no whole value the redactor finds (Gate A)
        print("maisecrets list: an unknown word follows the command; it takes uses [n]. Here is the list.\n")
    rc = _list_values()
    from .not_a_secret import list_lines
    allowed = list_lines()       # the values the person said are no secret: masked form and date (C22)
    if allowed:
        print("\n" + "\n".join(allowed))
    from . import value_files
    if value_files.present():
        from . import values
        try:
            _print_imports(values.rows())
        except values.ValuesError as exc:
            print(f"\nImported values: {exc}")
    return rc


def _list_values() -> int:
    v = Vault()
    rows = v.list()
    if not rows:
        print("Nothing is stored.")
        return 0
    live = [e for e in rows if not e.purged]
    print(f"{len(live)} value(s) stored, {len(rows) - len(live)} expired (only the masked form is kept).")
    print(f"{'placeholder':<14} {'type':<7} {'found by':<9} {'age':>5} {'uses':>4} {'expires in':>10}  shown as")
    from . import destinations
    shown_before = time.time() - destinations.NEW_SECONDS
    protect = v.cfg.get("secret_destinations", "observe") == "protect"
    for e in sorted(rows, key=lambda x: x.created):
        exp = "expired" if e.purged else f"{int(max(0, e.expires - time.time()) // 3600)}h"
        print(f"{e.key:<14} {e.type:<7} {_found_by(e.kind):<9} {_age(e.created):>5} {e.uses:>4} {exp:>10}  "
              f"{e.display or '-'}")
        if not e.purged:
            for line in _destination_lines(destinations.of(e.key), shown_before, protect):
                print(line)
    if v.backend.test_mode:
        from pathlib import Path as _P
        from .vault import HOME
        home = _P(HOME)
        try:
            shown = "~/" + home.relative_to(_P.home()).as_posix()   # under the user's home: ~/..., as a person types it
        except ValueError:
            shown = str(home)
        print(f"\nbackend: jsonfile (TEST MODE, plaintext under {shown})")
    from . import cowork
    if cowork.active():
        # Cowork has no terminal of the person, and each task starts with an empty store in a new VM
        print("\nTo delete one: /maisecrets forget <placeholder>. In Cowork each new task starts with an empty store.")
    else:
        print(f"\nTo delete one: /maisecrets forget <placeholder>. To delete everything, run in a terminal: "
              f"{_launcher()} wipe --yes")
    return 0


def _wipe_command() -> str:
    """The wipe command as a person pastes it into a terminal: the launcher path quoted for its shell (Gate A)."""
    if os.name == "nt":
        return f'& "{_launcher()}" wipe --yes'
    import shlex
    return shlex.quote(_launcher()) + " wipe --yes"


def _launcher() -> str:
    """The launcher a terminal runs: hooks/run.sh (run.cmd on Windows)."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hooks",
                        "run.cmd" if os.name == "nt" else "run.sh")


def _found_by(kind: str) -> str:
    """How a stored value was found, in the words of the ms:( check (maisecrets/verdict.py): the rule id meant
    nothing to the person."""
    if kind == "manual":
        return "you"
    for prefix, word in (("term:", "term"), ("import:", "import"), ("user:", "your-rule")):
        if kind.startswith(prefix):
            return word
    from .verdict import EXPORT_RULE, how_found
    return "label" if kind == EXPORT_RULE else how_found(kind)


def _destination_lines(rec: dict, shown_before: float, protect: bool = False) -> list[str]:
    """Where a secret was sent (secret_destinations). With observe a record, never a permission: the heading says
    so. With protect these hosts ask no more, and the heading says that. The count is coarse, and a local use is
    listed apart because nothing protects it."""
    from . import destinations
    seen = sorted(rec.get("seen", {}).values(), key=lambda d: -d.get("last", 0))
    network = [d for d in seen if d.get("kind") == "network"]
    local = [d for d in seen if d.get("kind") != "network"]
    width = max([len(d.get("label", "")) for d in seen] + [20])
    out = []

    def row(d: dict) -> str:
        new = "   new" if d.get("first", 0) > shown_before else ""
        return (f"      {destinations.clean_label(d.get('label', '?')):<{width}}  "
                f"{destinations.uses_text(d.get('uses', 0)):<6} "
                f"last {destinations.when_text(d.get('last', 0))}{new}")
    if network:
        out.append("    Sent to (protect asks before a host not listed, or one cut with ...)" if protect
                   else "    Sent to (a record only; it allows nothing)")
        out += [row(d) for d in network]
    if local:
        from . import cowork
        out.append("    Used in this Cowork task" if cowork.active() else "    Used on this computer")
        out += [row(d) for d in local]
    return out


_ROUTE = {"v": "cli"}


def cmd_forget(args: list[str]) -> int:
    if not args:
        print("usage: maisecrets forget <KEY> [KEY ...]   (keys as /maisecrets list shows them)", file=sys.stderr)
        return 2
    v, rc = Vault(), 0
    # keys as a person types them (events.forget_keys, #44)
    from . import events
    from .selftest import sessions_of_this_command
    for key in events.forget_keys(" ".join(args)):
        if key.lower() in ("all", "--all"):
            # `forget all` said "There is no all" (UX test, 2026-11-17)
            print("forget takes keys, not all. To delete every stored value: the [ forget all… ] button of the "
                  "/maisecrets panel, or in a terminal: " + _wipe_command())
            rc = 1
            continue
        # `forget secret_c1`: the case was the only fault (UX test, 2026-11-17). Looked up before Vault.forget, which
        # also clears a destination record: a key in the wrong case changes nothing. The index as it is: list() would
        # sweep expired entries
        # Only the key from the index is printed, never the given spelling: a placeholder can resolve into it (Gate A)
        same = [k for k in v._index["entries"] if k.lower() == key.lower() and k != key]
        if same and key not in v._index["entries"]:
            print(f"That key is not stored in this spelling (see /maisecrets list). Did you mean {same[0]}?")
            rc = 1
            continue
        # the person typed /maisecrets:forget with this key in the session that runs this command (the prompt hook
        # noted it; the client gives the command its session id): no start notice for it
        typed = _ROUTE["v"] == "slash command" and events.take_typed_forget(key, sessions_of_this_command())
        # a key is printed only when the index holds it: a typed key that is not stored can hold a resolved value (#82)
        stored = key in v._index["entries"]
        status = v.forget(key, route=_ROUTE["v"], typed=typed)
        if getattr(v, "destinations_kept", False):
            print((f"The destination record of {key}" if stored else "A destination record") +
                  " could not be deleted now; send the same /maisecrets forget later.")
        if status == "ok":
            print(f"Deleted {key}. A placeholder for it no longer works anywhere.")   # "ok": the index held it
        elif status == "unknown":
            # a fixed text: the given spelling is never printed (Gate A, 2026-11-17)
            print("That key is not stored (see /maisecrets list).")
            rc = 1
        else:
            print(f"The store refused to delete {key}; nothing was changed.")   # "store": the index holds it
            rc = 1
    return rc


def cmd_get(args: list[str]) -> int:
    if not args:
        print("usage: maisecrets get <KEY>", file=sys.stderr)
        return 2
    value, status = Vault().get(args[0], human=True)
    if status != "ok":
        print(f"{args[0]}: {status}", file=sys.stderr)
        return 1
    print(value)
    return 0


def cmd_resolve(args: list[str]) -> int:
    """Read one value under a one-time grant. The Bash hook writes this call into the command
    in place of the placeholder; nothing else has a valid nonce. Prints the value without a
    trailing newline so a command substitution gets it byte for byte."""
    if len(args) != 3 or args[1] != "--grant":
        print("usage: maisecrets resolve <KEY> --grant <NONCE>", file=sys.stderr)
        return 2
    value, status = Vault().redeem(args[0], args[2])
    if status != "ok":
        print(f"maisecrets resolve {args[0]}: {status}", file=sys.stderr)
        return 1
    sys.stdout.write(value)
    sys.stdout.flush()
    return 0


def cmd_audit(args: list[str], usage: str = "usage: audit [n]") -> int:
    """The last resolves: when, which session, which key, which tool, the command with its
    placeholders, and the gateway's audit id of a Sensitive Reference's release. Values are never
    written here. `usage`: the form the person typed (list uses)."""
    from .vault import HOME
    try:
        n = int(args[0]) if args else 20
    except ValueError:
        n = 0
    if n < 1 or len(args) > 1:
        # `audit -1` and `audit 5 6` showed other lines than asked, with no word (UX test, 2026-11-17)
        print(usage, file=sys.stderr)
        return 2
    path = HOME / "audit.log"
    if not path.exists():
        print("(no stored value was used yet)")
        return 0
    lines = path.read_text(encoding="utf-8").splitlines()[-n:]
    print("time                 session  placeholder    tool            command")
    for line in lines:
        parts = line.split("\t")
        if len(parts) in (5, 6):
            # a sixth field: the gateway's audit id of a Sensitive Reference's release, to find it in that audit
            # checked again here: a line of the file with any other sixth field shows without it
            from .sref_client import AUDIT_ID_RE
            gid = (f"  (gateway audit {parts[5]})" if len(parts) == 6 and AUDIT_ID_RE.fullmatch(parts[5])
                   else "")
            print(f"{parts[0]:<20} {parts[1]:<8} {parts[2]:<14} {parts[3][:15]:<15} {parts[4]}{gid}")
    return 0


def cmd_put(args: list[str]) -> int:
    """Store a value you choose (a password, a key without a known shape) and get a reference.

    The value comes from the clipboard (--clipboard) or from stdin, never from an
    argument: an argument lands in the shell history and in the transcript.
    """
    type_ = "SECRET"
    source = "stdin"
    words = False
    for a in args:
        if a in ("-c", "--clipboard"):
            source = "clipboard"
        elif a.startswith("--type="):
            type_ = a.split("=", 1)[1].upper()
        else:
            # `put mein passwort` stored the clipboard with no word about the words (UX test, 2026-11-17)
            words = True
    if source == "clipboard":
        from .hooks import _clipboard_read
        value = _clipboard_read()
    else:
        value = sys.stdin.read()
    value = value.strip()
    if not value:
        print("maisecrets: the clipboard is empty. Copy the value first, then run /maisecrets put again."
              if source == "clipboard" else "maisecrets: no value came on stdin; nothing was stored.", file=sys.stderr)
        return 2
    # a second put found the placeholder the first one copied, and stored it as a new secret (UX test, 2026-11-17).
    # Only placeholders and white space between them, by the parser of placeholder.py (Gate A, 2026-11-17)
    from .placeholder import REF_RE
    from .sref_client import SREF_RE
    # a comma or a semicolon between them too: a list of placeholders is no value (Gate A, 2026-11-17)
    rest = SREF_RE.sub("", REF_RE.sub("", value))
    if (REF_RE.search(value) or SREF_RE.search(value)) and not any(c.isalnum() for c in rest):
        where = "the clipboard holds" if source == "clipboard" else "the input holds"
        again = "Copy the real value first, then run /maisecrets put again" if source == "clipboard" else \
            "Pass the real value on stdin"
        print(f"maisecrets: {where} a placeholder, not a value. {again}. Nothing was stored.", file=sys.stderr)
        return 2
    if words:
        print("maisecrets put takes no words: the value comes from the clipboard only. The clipboard value is "
              "stored now." if source == "clipboard" else
              "maisecrets put takes no words: the value comes from stdin only. The value from stdin is stored now.")
    e = Vault().put(value, type_, "manual")
    from .hooks import _clipboard
    copied = _clipboard(e.ref)
    print(f"Stored. Its placeholder {e.ref} is in your clipboard: paste it where the value is needed." if copied
          else f"Stored. Its placeholder is {e.ref}: paste it where the value is needed.")
    from .tool_output import _EXACT_MIN_LEN, _RESOLVED_MIN_LEN
    # the floors of tool_output._resolved_forms and of the fingerprint search: a short value would mask ordinary words
    if len(value) < _RESOLVED_MIN_LEN:
        print(f"Note: the value has fewer than {_RESOLVED_MIN_LEN} characters. Stored-value matching masks it where "
              "its placeholder is used in a session, but only where no letter or digit stands next to it, and does "
              "not find it in other text, because so short a value would mask ordinary words. The rules can still "
              "find it after a label such as password=.")
    elif len(value) < _EXACT_MIN_LEN:
        print(f"Note: the value has fewer than {_EXACT_MIN_LEN} characters. Stored-value matching masks it where its "
              "placeholder is used in a session, but does not find it in other text, because so short a value would "
              "mask ordinary words. The rules can still find it after a label such as password=.")
    return 0


def cmd_report(args: list[str]) -> int:
    """`report` lists the last detections; `report last [note]` or `report <n> [note]` prepares a
    false-positive issue for one of them; `report bug <text>` and `report feature <text>` prepare
    one without an event; `report incident [code/cause | clear]` shows the incident record. It prints the
    text and a prefilled link, and the person opens the link and decides in GitHub's form: it opens no
    browser and runs no program (docs/DIAGNOSTICS.md, D1). Nothing in it is a value."""
    from . import events, incidents
    if any(a.lower() == "--create" for a in args):
        print("--create is gone: maisecrets files nothing itself. Open the link and decide in GitHub's form.")
    args = [a for a in args if a.lower() != "--create"]
    asked = incidents.form(args)
    if asked:
        return _report_incident(*asked)
    if args and args[0].lower() in ("bug", "feature"):
        # `report BUG text` showed the detection list (UX test, 2026-11-17)
        return _report_out(events, *events.generic_issue_parts(args[0].lower(), " ".join(args[1:])))
    evs = events.load(20)
    if args and args[0] not in ("last", *map(str, range(1, len(evs) + 1))):
        # `report bogus` showed the list with no word about the argument (UX test, 2026-11-17); never echoed (Gate A)
        print("maisecrets report: the first word is no form of this command; it takes last, a number of the list, "
              "bug TEXT, feature TEXT or incident. Here are the last detections.\n")
    if not evs:
        print("(no detection recorded yet)")
        return 0
    if not args or args[0] not in ("last", *map(str, range(1, len(evs) + 1))):
        print("n   time                 hook              client  hits")
        for i, e in enumerate(evs, 1):
            hits = ", ".join(f"{h['type']}/{h['kind']}" for h in e.get("hits", []))
            print(f"{i:<3} {e.get('ts', ''):<20} {e.get('hook', ''):<17} {e.get('client', ''):<7} {hits}")
        print("\n/maisecrets report last <why it is wrong> | /maisecrets report <n> <why> | /maisecrets report bug "
              "<text> | /maisecrets report feature <text> | /maisecrets report incident")
        return 0
    if args[0] == "last":
        # a removal of invisible characters is no detection to report as a false alarm; the list shows it. The
        # whole log is searched: twenty removals pushed a detection out of the last twenty (codex review)
        # a quarantined rule of your own (RULE) is no detection either
        real = [e for e in events.load(events.KEEP)
                if any(h.get("type") not in ("HIDDEN", "RULE") for h in e.get("hits", []))]
        if not real:
            print("(no detection recorded yet)")
            return 0
        ev = real[-1]
    else:
        ev = evs[int(args[0]) - 1]
        if not any(h.get("type") not in ("HIDDEN", "RULE") for h in ev.get("hits", [])):
            what = ("only left out a rule of your own (/maisecrets rules says why)"
                    if any(h.get("type") == "RULE" for h in ev.get("hits", []))
                    else "only removed invisible characters")
            print(f"that event {what}; there is no detection to report as a false alarm")
            return 0
    rc = _report_out(events, *events.issue_parts(ev, " ".join(args[1:])))
    _forget_the_false_positive(ev)
    return rc


TEST_DATA_URL = links.TEST_DATA_URL


def _forget_the_false_positive(ev: dict) -> None:
    """A false positive stays in the store after the report: its fingerprint redacts the same text in
    every later tool result and, since 0.5.8, blocks every prompt that holds it; a detector fix does
    not clean it up (field report, 2026-09-28). The report names the stored value and the command
    that deletes it, and deletes nothing itself: the events are shared by all sessions, so "last" can
    be another session's real value, and a model can run this command too (Codex review, 2026-09-28)."""
    # most false alarms are test data: the forms that are never a hit, for the next fixture (README)
    print(f"Test data that maisecrets leaves alone: {TEST_DATA_URL}")
    keys = list(dict.fromkeys(h.get("key") for h in ev.get("hits", []) if h.get("key")))
    if keys:
        print("If this is not a secret, delete its stored value so it is not masked or blocked again: "
              + " ".join(f"/maisecrets forget {k}" for k in keys))


def _under_codex() -> bool:
    """Whether a Codex shell runs this command (a CODEX_ variable, and not Claude Code's CLAUDECODE): Codex shows no
    answer to a typed maisecrets command yet, so a hint there names the terminal form (#206)."""
    return any(k.startswith("CODEX_") and k != "CODEX_HOME" for k in os.environ) and not os.environ.get("CLAUDECODE")


def _report_incident(kind: str, selector: str | None) -> int:
    """The incident report in a terminal. Only to a terminal: through a pipe (a model's Bash call) it prints one
    line, so the report does not end up in the model's context by accident. That is no check of a person: a model
    with a shell can get a pseudo-terminal (docs/DIAGNOSTICS.md, D3)."""
    from . import incidents
    if kind == "usage":
        print(incidents.USAGE)
        return 0
    if not sys.stdout.isatty():
        if _under_codex():
            print(f"maisecrets: the incident report is shown to a person only: run {incidents._launcher()} report "
                  "incident in a terminal of your own (Codex shows no answer to a typed maisecrets command yet).")
        else:
            print("maisecrets: the incident report is shown to a person only: type maisecrets: report incident "
                  "as your prompt in Claude Code, or run this command in a terminal.")
        return 0
    if kind == "clear":
        n = incidents.clear()
        print("the incident record is busy; try again" if n < 0 else f"cleared: {n} incident file(s)")
        return 0
    print(incidents.report_text(selector))
    return 0


def _report_out(events, title: str, body: str, label: str) -> int:
    url, broken = events.tracker_or_error()
    if url is None and not broken:
        print("reporting is turned off here (report_url is null in the policy or the config)")
        return 0
    # the text itself first: over ssh or Remote Control a link is the same copy problem as before
    print(f"Title: {title}\nLabel: {label}\n\n{body}\n")
    if broken:
        print(f"no link and no issue: the configuration cannot be read ({broken}). Copy the text above.")
        return 0
    url = events.link(title, body, label)
    print(("prefilled link: " if events.github_repo(url) else "tracker: ") + url)
    print("maisecrets sent nothing: open the link, check the text in the form, and decide there.")
    return 0


def cmd_expire(_: list[str]) -> int:
    """Both sweeps: the stored values past their expiry, and the values a server gave past their hour
    (released_values.prune_released). A delete the store refused, or a sweep that could not run (a store that does not
    answer, a busy lock: both RuntimeError), ends with 1; the other sweep runs all the same."""
    from . import released_values
    v = Vault()
    rc = 0
    try:
        n = v.expire(limit=None)
    except (OSError, RuntimeError) as exc:
        print(f"the sweep of the expired stored values stopped: {exc}. The next sweep tries again.", file=sys.stderr)
        rc, n = 1, None
    if n is not None:
        print(f"purged {n} expired value(s)")
    if n is not None and v.last_refused:
        print(f"{v.last_refused} expired value(s) are still in the store: the store refused the delete. "
              "The next sweep tries again.", file=sys.stderr)
        rc = 1
    try:
        removed, refused = released_values.prune_released(v.backend)
    except (OSError, RuntimeError) as exc:
        print(f"the sweep of the expired values a server gave stopped: {exc}. The next sweep tries again.",
              file=sys.stderr)
        return 1
    if removed:
        print(f"purged {removed} expired set(s) of values a server gave")
    if refused:
        print(f"{refused} expired set(s) of values a server gave are still in the store: the store refused the "
              "delete. The next sweep tries again.", file=sys.stderr)
        rc = 1
    return rc


def cmd_scan(args: list[str]) -> int:
    # bytes, decoded with replacement: the CI scan of the repo pipes every file in, a PNG among
    # them, and a strict decode crashed without output, which read as "nothing found" (2026-09-27)
    text = " ".join(args) if args else sys.stdin.buffer.read().decode("utf-8", errors="replace")
    for m in detect.scan(text):
        print(f"{m.type:<7} {m.kind:<18} at {m.start}-{m.end} (len {len(m.value)})")
    return 0


def cmd_rules(args: list[str]) -> int:
    """The rules of your own (maisecrets/rules_cli.py): show, check, test, init, import."""
    from . import rules_cli
    return rules_cli.main(args)


def cmd_values(args: list[str]) -> int:
    """Values from your own tools (maisecrets/values.py): `values import FILE` and `values` (the imports). Prints
    counts, ids and line numbers, never a value and never the file name: the output reaches the model when the agent
    runs it. No command removes an import: only the person's typed prompt does."""
    from . import values
    if not args or args[0] in ("list", "show"):
        _print_imports(values.rows(), always=True)
        return 0
    if args[0] == "import" and len(args) == 2:
        try:
            result = values.import_file(args[1])
        except ValueError as exc:
            print(f"maisecrets: the file is not imported: {exc}. Nothing was changed.")
            return 1
        print("maisecrets: " + values.summary(result))
        if result.added:
            print("From now on these values are masked in every prompt and tool result. Mask only: a placeholder of "
                  "an imported value is never put back into a command or a file.")
        return 0
    if args[0] in ("remove", "forget", "delete"):
        print("maisecrets: no command removes an import; only the person does, as their own prompt: "
              "/maisecrets forget import:ID (in Codex: maisecrets: forget import:ID).")
        return 1
    print("usage: maisecrets values [import FILE]", file=sys.stderr)
    return 2


def _print_imports(rows: list, always: bool = False) -> None:
    """The imports: id, count, types, age, origin. Never a value."""
    if not rows:
        if always:
            print("No values are imported. A tool of yours writes JSON lines ({\"value\": ..., \"type\": ...}); "
                  "/maisecrets settings value_files add FILE adds them.")
        return
    from .values import type_text
    print(f"\nImported values (mask only): {sum(r['count'] for r in rows)} in {len(rows)} import(s)")
    for r in rows:
        origin = {"file": "a value file", "run": "a command", "damaged": "DAMAGED"}.get(r["origin"], r["origin"])
        age = _age(r["at"]) if r["at"] else "?"
        print(f"  import:{r['id']} · {r['count']} value(s) ({type_text(r['types']) or '-'}) · {age} · from {origin}")
    print("  To remove one: type /maisecrets forget import:ID as your own prompt.")


def cmd_terms(args: list[str]) -> int:
    """The term lists (maisecrets/terms_cli.py): counts, and `suggest FILE`."""
    from . import terms_cli
    return terms_cli.main(args)


def cmd_config(_: list[str]) -> int:
    print(json.dumps(load_config(), indent=2))
    return 0


def cmd_settings(args: list[str]) -> int:
    """Show the settings a person decides, with their state: the table (`all`: the advanced ones too) or the card of
    one key. It changes nothing: a setting changes only from a prompt the person typed (maisecrets/settings.py) or
    a press in the /maisecrets panel (maisecrets/hub.py), never from a command the model runs."""
    from . import settings
    show_all = bool(args) and args[0].lower() in ("--all", "all") or "--all" in args
    rest = [a for a in args if a != "--all"]
    if rest and rest[0].lower() == "all":
        rest = rest[1:]
    codex = _client_now() == "codex"
    # KEY, KEY VALUE, or for the host list KEY add|remove HOST (field report on 0.6.6: the list's own form exited 1)
    folder = rest[0].lower() in ("rule_dirs", "clean_dirs", "value_files") if rest else False   # a path holds spaces
    list_form = (len(rest) >= 3 and (folder or rest[0].lower() == "ssh_autonomous_hosts")
                 and rest[1].lower() in ("add", "remove") and (len(rest) == 3 or folder))
    if rest and (len(rest) <= 2 or list_form) and rest[0].lower() in settings.TITLE:
        # after a typed change the prompt hook already wrote it: show the card with the new state
        print(settings.render(only=rest[0].lower(), codex=codex))
        return 0
    if rest and rest[0].lower() == "hints":
        print("\n".join(settings._hint_lines()))
        return 0
    if rest and rest[0].lower() in settings.TITLE:
        # `settings tips off extra` said "'tips' is no setting" (UX test, 2026-11-17): the fault is the extra word
        key = rest[0].lower()
        # a list takes add or remove and one entry (Gate A, 2026-11-17)
        # Codex has no slash commands: its own form, as settings.render gives it
        if key == "ssh_autonomous_hosts":
            form = "maisecrets: ssh autonomous|ask HOST" if codex else f"/maisecrets settings {key} add|remove HOST"
        else:
            tail = "add|remove FOLDER" if folder else "VALUE (one value)"
            form = f"maisecrets: set {key} {tail}" if codex else f"/maisecrets settings {key} {tail}"
        print(f"maisecrets settings: too many words. Nothing was changed. Send {form} as your own prompt.")
        return 1
    if rest:
        print(f"maisecrets settings: {rest[0]!r} is no setting this command shows.\n")
    print(settings.render(show_all=show_all, codex=codex))
    return 1 if rest else 0


def _client_now() -> str | None:
    """The client of the session that runs this command (claude, codex), or None outside a client session."""
    from . import selftest, status_verdict
    from .vault import HOME
    try:
        return status_verdict.client_of(HOME / "hooks.log", selftest.sessions_of_this_command())
    except Exception:  # noqa: BLE001 - without a client the Claude Code form is right enough
        return None


def cmd_status(args: list[str]) -> int:
    """The head line and one line per check (status_verdict.py), then one line of key facts. `status all`: then the
    longer facts of each check and what support needs: version, where the plugin runs from, which Python, which store,
    which settings come from a policy, and what the logs counted. `status test`: the self-test."""
    import platform
    from pathlib import Path as _P
    from .vault import HOME, describe_backend
    root = _P(__file__).resolve().parent.parent
    if args[:1] == ["test"]:
        from . import selftest
        print(selftest.command_text())
        return 0
    from . import detect, ner_setup, status_verdict as sv
    rep = sv.report(root)          # first: a configuration error prints alone
    checks, client = rep["checks"], rep["client"]
    print(sv.head_line(rep["version"], checks, client) + "\n")
    for line in sv.check_lines(checks, client):
        print(line)
    v = Vault()
    conf = v.cfg.get("remote_detector")
    probe = ner_setup.probe(conf) if isinstance(conf, dict) and conf.get("url") else None
    active = detect.active_regions()
    print("\n" + sv.summary_line(conf, probe, len(detect.rules()), active))
    if args[:1] != ["all"]:
        print(f"all details: {sv.form('status all', client)}")
        return 0
    print("\nDetails")
    for line in sv.detail_lines(checks):
        print(line)
    version = "?"
    try:
        version = json.loads((root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")).get("version", "?")
    except (OSError, ValueError):
        pass
    print(f"maisecrets {version} at {root} (free and open source, by mcpgate.de)")
    cfg_warning = load_config().get("config_warning")
    if cfg_warning:
        print(f"WARNING: {cfg_warning}")
    print(f"python {platform.python_version()} at {sys.executable}; {platform.system()} {platform.release()}")
    live = [e for e in v.list() if not e.purged]
    print(describe_backend(v.backend))
    kept = v.cfg.get("keep_purged_days")
    print(f"stored values: {len(live)}, {len(v.list()) - len(live)} expired (metadata kept {kept} days)")
    policy = v.cfg.get("policy_keys") or []
    print("settings from a machine policy: " + (", ".join(policy) if policy else "none"))
    from . import rehydration
    pol = {path: rehydration.policy(v.cfg, path) for path in rehydration.PATHS}
    what = {"automatic": "no ask of maisecrets; the client's permission rules decide",
            "confirm": "every call that gets a value asks first (Claude Code); Codex refuses it",
            "block": "no value goes into a tool call"}
    main = pol["bash"]
    other = [f"{path} {p}" for path, p in pol.items() if p != main]
    print(f"stored values in tool calls: {main} ({what[main]})" + (f"; except {', '.join(other)}" if other else ""))
    def version(name: str) -> str:
        return (detect.RULES_DIR / f"{name}_VERSION").read_text(encoding="utf-8").strip()
    print(f"rules: {len(detect.rules())} (betterleaks {version('BETTERLEAKS')}, presidio {version('PRESIDIO')}, "
          f"detect-secrets {version('DETECT_SECRETS')})")
    from . import user_rules
    own = user_rules.load()
    print(f"rules of your own: {len(own.rules)} from {sum(f.state == 'ok' for f in own.folders)} folder(s), "
          f"{sum(not q.kept for q in own.quarantined)} left out; /maisecrets rules shows them")
    from . import terms
    print(terms.summary())
    from . import value_files
    if value_files.present():
        from . import values
        print(values.summary_line())
    print(f"regions: {', '.join(active.regions)} ({active.source}); "
          f"label languages: {', '.join(active.languages)}")
    for name in ("events.log", "audit.log", "hooks.log"):
        p = HOME / name
        try:
            with open(p, "rb") as f:
                n = sum(1 for _ in f)
        except OSError:
            n = 0
        print(f"{name}: {n} lines")
    print(ner_setup.describe(conf))
    if probe:
        print("  " + probe[1])
        print("  " + ner_setup.counts_line())
    from . import incidents
    groups, damaged = incidents.load()
    markers = incidents.unfolded_markers()
    print(f"incidents: {len(groups)} group(s)" + (f", {len(markers)} not yet folded" if markers else "")
          + (", the record is damaged" if damaged else "")
          + "; maisecrets: report incident, typed as your prompt, shows them")
    return 0


def cmd_wipe(args: list[str]) -> int:
    """Delete every stored value, the metadata and the logs of this vault: offboarding."""
    if "--yes" not in args:
        print("maisecrets wipe deletes every stored value, the index, the audit, event and hook logs and the "
              "pending prompts of this user. Run `wipe --yes` to do it.")
        return 2
    from .hooks import _run_dir
    from .vault import wipe_everything
    try:
        run_dir = _run_dir()
    except (OSError, RuntimeError):
        run_dir = None
    n, problems = wipe_everything(load_config(), run_dir)
    print(f"wiped: {n} stored value(s), index, logs. The config file stays.")
    if problems:
        print("NOT complete: " + "; ".join(problems) + ". A value may still be in the store; check it by hand.")
        return 1
    return 0


# the marks of a shortcut of ours: the one of 0.9.22 and later, and the wrapper the shortcut of 0.9.21 and before ran
SHORTCUT_MARK = "maisecrets-shortcut"
SHORTCUT_MARKS = (SHORTCUT_MARK, "maisecrets/bin/ms.sh")


# the sha256 of each personal /ms text the shortcut of 0.9.21 and before wrote (from the history of this file; line
# ends as LF): only a file equal to one of them is upgraded, so an edit of the person stays theirs
OLD_SHORTCUT_SHA256 = frozenset({
    "bdaa15ee525f3508461a1e12981d434174d9a297f2d3e9dfa8b3c12b2f743e56",
    "c27ab46da4b8ac21709f23d930dc03c8eff390eb62285607c10812f0e006924e",
    "796abf4f2a085192bf283186f161094313f37b97d2d4ab875f96f954906b4e1a",
})


def _old_template(raw: bytes) -> bool:
    import hashlib
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() in OLD_SHORTCUT_SHA256


def is_our_shortcut(text: str) -> bool:
    return any(mark in text for mark in SHORTCUT_MARKS)


# the personal /ms in the terminal is the entry (commands/maisecrets.md), an alias of /maisecrets: /ms alone shows an
# overview (the mod opens the panel), /ms NAME runs the command of that name. It runs the single maisecrets commands
# by their names, which the model may start: an argument never goes on a shell line, and a blocked prompt is sent only
# by /ms send. With the mod, the mod runs /ms and /ms NAME itself and this file is not read
SHORTCUT_COMMAND = """---
description: "maisecrets: /ms NAME runs a maisecrets command, such as /ms status; /ms alone shows an overview"
argument-hint: "[status | list | term add NAME | forget KEY | send | ...]"
---

<!-- maisecrets-shortcut: written by /maisecrets shortcut -->

The arguments are: `$ARGUMENTS`

If there are no arguments, run the `maisecrets:status` command and show its output. Then tell the user, in one line,
that `/ms NAME` runs a maisecrets command and that `/ms send` sends a blocked prompt.

Otherwise the first word of the arguments names a maisecrets command. If it is one of {names}, run the
`maisecrets:` command of that name with the rest of the arguments, and do what it says. If it is `report` or `sref`,
only the user may start it: tell the user to send `/maisecrets:report` or `/maisecrets:sref` with the arguments,
then stop. Any
other word is no maisecrets command: tell the user so, then stop.
"""


def install_shortcut(name: str = "ms", only_if_absent: bool = False) -> "tuple[str, str] | None":
    """Write the personal `/ms` command (`~/.claude/commands/ms.md`), the entry in the terminal, the same as
    /maisecrets: `/ms status`, and `/ms` alone for an overview. It names the plugin's commands, never the plugin
    folder, which moves with every version. With ``only_if_absent`` an existing command file of that name is left
    alone (it may be the user's own). Returns (command file, "") or None when nothing was written. Field request,
    2026-09-26."""
    from pathlib import Path as _P
    commands = _P(os.environ.get("CLAUDE_CONFIG_DIR", _P.home() / ".claude")) / "commands"
    target = commands / f"{name}.md"
    if only_if_absent and target.exists():
        return None
    # a command file of that name that is not ours is the person's: it is never overwritten (nor a link)
    if target.is_symlink():
        return None
    if target.is_file():
        try:
            if not is_our_shortcut(target.read_text(encoding="utf-8")):
                return None
        except (OSError, UnicodeDecodeError):
            return None
    from .home import atomic_write
    atomic_write(target, _shortcut_text(), 0o644)
    return str(target), ""


def _shortcut_text() -> str:
    from . import prompt_commands
    names = ", ".join(f"`{n}`" for n in prompt_commands.COMMANDS if n not in ("report", "sref"))
    return SHORTCUT_COMMAND.replace("{names}", names)


def upgrade_shortcuts() -> list[str]:
    """A shortcut of 0.9.21 and before (it only sent the blocked prompt, through the wrapper) becomes the entry, under
    its own name; the wrapper goes when no shortcut uses it. Only a file that is equal to a text the shortcut wrote
    (OLD_SHORTCUT_SHA256), no link, and only for the store that installed it. The names of the files it rewrote."""
    from pathlib import Path as _P
    from .home import atomic_write
    from .vault import HOME
    done = []
    # only for the store that installed the shortcut: a session start with another maisecrets home (a test, the
    # harness against the person's own client) changes no command file of the person
    try:
        if (HOME / ".shortcut").read_text(encoding="utf-8").strip() != "installed":
            return done
    except (OSError, UnicodeDecodeError):
        return done
    commands = _P(os.environ.get("CLAUDE_CONFIG_DIR", _P.home() / ".claude")) / "commands"
    try:
        files = sorted(commands.glob("*.md"))
    except OSError:
        return done
    for p in files:
        try:
            if p.is_symlink() or not p.is_file() or not _old_template(p.read_bytes()):
                continue
            atomic_write(p, _shortcut_text(), 0o644)
            done.append(p.name)
        except OSError:
            continue
    wrapper = HOME / "bin" / "ms.sh"
    if done and wrapper.exists() and not _shortcuts_using_the_wrapper(commands):
        try:
            wrapper.unlink()
        except OSError:
            pass
    return done


def remove_shortcut(name: str = "ms") -> list[str]:
    """Undo install_shortcut: delete the command file (only when it is ours), the wrapper, and
    leave a marker so the next session start does not install it again."""
    from pathlib import Path as _P
    from .vault import HOME
    removed: list[str] = []
    commands = _P(os.environ.get("CLAUDE_CONFIG_DIR", _P.home() / ".claude")) / "commands"
    target = commands / f"{name}.md"
    try:
        if target.exists() and is_our_shortcut(target.read_text(encoding="utf-8")):
            target.unlink()
            removed.append(str(target))
    except OSError:
        pass
    wrapper = HOME / "bin" / "ms.sh"
    # the wrapper of 0.9.21 and before is shared: it stays while another shortcut of ours uses it (Gate A, 2026-11-17)
    if wrapper.exists() and not _shortcuts_using_the_wrapper(commands):
        wrapper.unlink()
        removed.append(str(wrapper))
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    (HOME / ".shortcut").write_text("removed\n", encoding="utf-8")
    return removed


def _shortcuts_using_the_wrapper(commands) -> list:
    """The command files of ours in the commands folder: each runs the shared wrapper."""
    # a file that cannot be read counts as one: on any doubt the wrapper stays (Gate A, 2026-11-17)
    found = []
    try:
        files = list(commands.glob("*.md"))
    except OSError:
        return [commands]
    for p in files:
        try:
            if "maisecrets/bin/ms.sh" in p.read_text(encoding="utf-8"):
                found.append(p)
        except (OSError, UnicodeDecodeError):
            found.append(p)
    return found


SHORTCUT_WORDS = ("install", "remove", "--remove", "status")
_SHORTCUT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,31}")
SHORTCUT_USAGE = ("usage: /maisecrets shortcut [install] [NAME] | remove [NAME] | status [NAME] (--remove is "
                  "remove). A NAME is one word of letters, digits and -, such as ms. Nothing was changed.")


def cmd_shortcut(args: list[str]) -> int:
    # `shortcut remove` installed a command named /remove, `status` one named /status (UX test, 2026-11-17)
    # by position: [WORD] [NAME]. A word anywhere else is no word of the command (Gate A: `shortcut foo status`
    # installed /foo, `shortcut remove install victim` removed /victim)
    first = args[0].lower() if args else ""
    what = first if first in SHORTCUT_WORDS else "install"
    rest = args[1:] if first in SHORTCUT_WORDS else list(args)
    if len(rest) > 1 or (rest and (rest[0].lower() in SHORTCUT_WORDS or not _SHORTCUT_NAME.fullmatch(rest[0]))):
        print(SHORTCUT_USAGE)
        return 2
    name = rest[0] if rest else "ms"
    if what in ("remove", "--remove"):
        removed = remove_shortcut(name)
        # the kind of each file, never its path: the path holds the given name, which can hold a resolved value (#82)
        kinds = ["the command file" if r.endswith(".md") else "the shared wrapper" for r in removed]
        print("removed: " + (" and ".join(kinds) if kinds else "nothing (no maisecrets shortcut found)"))
        print("The session start will not install it again; type /maisecrets shortcut to get it back.")
        return 0
    if what == "status":
        from pathlib import Path as _P
        target = _P(os.environ.get("CLAUDE_CONFIG_DIR", _P.home() / ".claude")) / "commands" / f"{name}.md"
        from .vault import HOME
        try:
            text = target.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            text = ""
        ours = is_our_shortcut(text)
        # no name and no path: the given name can hold a resolved value (Gate A, 2026-11-17). A shortcut of 0.9.21
        # and before needs its wrapper
        if ours and (SHORTCUT_MARK in text or (HOME / "bin" / "ms.sh").exists()):
            print("The shortcut is installed.")
        elif ours:
            print("The shortcut is incomplete: its wrapper is missing. Install it again: /maisecrets shortcut install "
                  "NAME")
        else:
            print("The shortcut is not installed. Install it: /maisecrets shortcut install NAME")
        return 0
    try:
        written = install_shortcut(name)
    except OSError:
        # the path holds the given name, which can hold a resolved value: a fixed line, never the error's path (#82)
        print("maisecrets could not write the shortcut into the commands folder of Claude Code. Nothing was "
              "installed.")
        return 1
    if written is None:
        # the name is never printed: it can hold a resolved value (#82)
        print("maisecrets: a command of your own has that name, so nothing was written. Pick another name: "
              "/maisecrets shortcut install NAME")
        return 1
    from .vault import HOME
    (HOME / ".shortcut").write_text("installed\n", encoding="utf-8")
    # the default name only; a given name is never printed, nor a path that holds it (#82)
    shown = "/ms" if name == "ms" else "the shortcut with the name you typed"
    print(f"Installed {shown}. Start a new session (or /reload-plugins) to use it.")
    return 0


GUARD_MARK = "maisecrets-guard.py"
# one command for the user settings and the managed settings: Claude Code runs an identical command
# once, and a machine where maisecrets never ran (no script) or has no python3 answers {} (review:
# two different registrations each waited for the heartbeat, and one of them refused)
GUARD_COMMAND = ('G="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/maisecrets-guard.py"; '
                 'if [ -f "$G" ] && command -v python3 >/dev/null 2>&1; then python3 "$G" || printf \'{}\'; '
                 "else printf '{}'; fi")
MANAGED_GUARD_COMMAND = GUARD_COMMAND
# the start wait (5 s), the answer wait of hooks/guard.py ANSWER_WAIT, and a margin
GUARD_TIMEOUTS = {"UserPromptSubmit": 15, "PreToolUse": 15, "PostToolUse": 25}


def _guard_paths() -> tuple:
    """The guard script and the settings file it is registered in, both under ~/.claude
    (CLAUDE_CONFIG_DIR when set): outside the plugin folder, which is what the guard watches."""
    from pathlib import Path as _P
    claude = _P(os.environ.get("CLAUDE_CONFIG_DIR", _P.home() / ".claude"))
    return claude / GUARD_MARK, claude / "settings.json"


# the command an older registration wrote: "<python>" "<dir>/maisecrets-guard.py"
_OLD_GUARD_COMMAND = re.compile(r'"[^"]*[/\\]python[0-9.]*" "[^"]*[/\\]maisecrets-guard\.py"')


def _is_our_hook(h) -> bool:
    """Our hook object and only ours: the exact command we register (or an older one of ours), not any
    command that happens to name the file (Codex review, 2026-09-29: a user's wrapper went with it)."""
    command = str(h.get("command", "")) if isinstance(h, dict) else ""
    return command == GUARD_COMMAND or bool(_OLD_GUARD_COMMAND.fullmatch(command))


def _is_guard(entry) -> bool:
    """An entry that holds our hook and nothing else."""
    hooks = entry.get("hooks") if isinstance(entry, dict) else None
    return bool(hooks) and all(_is_our_hook(h) for h in hooks)


def _without_guard(hooks: dict) -> dict:
    """The hooks block with our hook objects taken out; an entry keeps the user's own hooks beside ours,
    and an entry or event left empty is removed."""
    out = {}
    for event, entries in hooks.items():
        kept = []
        for e in entries if isinstance(entries, list) else []:
            inner = [h for h in (e.get("hooks") or []) if not _is_our_hook(h)] if isinstance(e, dict) else None
            if inner is None:
                kept.append(e)
            elif inner:
                kept.append({**e, "hooks": inner})
        if kept:
            out[event] = kept
    return out


# hook groups only Codex has a tool for: the guard watches Claude Code. apply_patch had one until #223; it is in the
# first matcher now, and the guard copies it there harmlessly (Claude Code has no tool of that name)
CODEX_ONLY_MATCHERS: set = set()      # apply_patch joined the first matcher (#223)
# hook groups the guard leaves alone: with maisecrets gone, a message to another session with a value is blocked by
# the receiving session's own prompt hook, and a guard that blocked every message would stop the sessions talking; a
# scheduled prompt fires into the guarded prompt hook of the same session (#123)
UNGUARDED_MATCHERS = {"SendMessage", "CronCreate|ScheduleWakeup"}


def _guard_entries() -> dict:
    """The entries the guard needs now: the plugin's own events and matchers, with GUARD_COMMAND."""
    from pathlib import Path as _P
    plugin_hooks = json.loads((_P(__file__).resolve().parent.parent / "hooks" / "hooks.json")
                              .read_text(encoding="utf-8"))["hooks"]
    hooks: dict = {}
    for event in ("UserPromptSubmit", "PreToolUse", "PostToolUse"):
        for entry in plugin_hooks.get(event, []):
            if entry.get("matcher") in CODEX_ONLY_MATCHERS | UNGUARDED_MATCHERS:
                continue
            new = {"hooks": [{"type": "command", "command": GUARD_COMMAND, "timeout": GUARD_TIMEOUTS[event]}]}
            hooks.setdefault(event, []).append({"matcher": entry["matcher"], **new} if entry.get("matcher") else new)
    return hooks


def managed_guard_settings() -> dict:
    return {"hooks": _guard_entries()}


def _read_settings(settings) -> dict:
    """The settings as an object; a file that is not JSON, or JSON that is no object, is refused."""
    if not settings.exists():
        return {}
    current = json.loads(settings.read_text(encoding="utf-8"))
    if not isinstance(current, dict) or not isinstance(current.get("hooks", {}), dict):
        raise ValueError("not a settings object")
    for entries in (current.get("hooks") or {}).values():
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ValueError("hooks of another shape")        # Claude Code refuses it too: not ours to fix
    return current


def _write_settings(settings, current: dict) -> None:
    """Write through a symlink (a dotfiles setup) and keep the file's mode (review: 0600 became 0644)."""
    import stat as _stat
    from pathlib import Path as _P
    from .vault import atomic_write
    target = _P(os.path.realpath(settings)) if settings.exists() or settings.is_symlink() else settings
    mode = _stat.S_IMODE(target.stat().st_mode) if target.exists() else 0o600
    atomic_write(target, json.dumps(current, indent=2) + "\n", mode=mode)


def place_guard_script() -> bool:
    """Copy hooks/guard.py beside the Claude Code settings when it is missing or differs. Never raises:
    the session start must not fail on it. True when the file was written."""
    import shutil
    from pathlib import Path as _P
    try:
        src = _P(__file__).resolve().parent.parent / "hooks" / "guard.py"
        script, _settings = _guard_paths()
        if script.exists() and script.read_bytes() == src.read_bytes():
            return False
        script.parent.mkdir(parents=True, exist_ok=True)
        tmp = script.with_name(script.name + ".tmp")
        shutil.copyfile(src, tmp)
        os.replace(tmp, script)
        return True
    except OSError:
        return False


def _active_account() -> str:
    """<organizationUuid>_<accountUuid> of the account this Claude Code runs as (the guard compares it)."""
    from .mcp_servers import claude_json
    path = claude_json()                        # the file the client uses, as the guard reads it
    try:
        acc = json.loads(path.read_text(encoding="utf-8")).get("oauthAccount") or {}
    except (OSError, ValueError, AttributeError):
        return ""
    if not isinstance(acc, dict):
        return ""                               # a config with another shape names no account (Gate B of #64)
    org, user = acc.get("organizationUuid"), acc.get("accountUuid")
    return f"{org}_{user}" if org and user else ""


def install_guard(expect: str = "synced", root: str = "", keep_mode: bool = False) -> list[str]:
    """Copy the guard next to the Claude Code settings and register it for the events and matchers
    maisecrets itself uses. The settings file is backed up first and changed only in its hooks."""
    import time as _t
    from .vault import HOME
    script, settings = _guard_paths()
    try:
        current = _read_settings(settings)
    except ValueError as exc:
        raise SystemExit(f"{settings} is not a valid settings file; fix it first, nothing was changed") from exc
    place_guard_script()
    done = [f"placed the guard at {script}"]
    wanted = _guard_entries()
    hooks = _without_guard(current.get("hooks") or {})
    ours = {e: [x for x in v if _is_guard(x)] for e, v in (current.get("hooks") or {}).items()}
    if {e: v for e, v in ours.items() if v} != wanted:
        if settings.exists():
            backup = settings.with_name(f"settings.json.bak-maisecrets-{_t.strftime('%Y%m%d-%H%M%S')}")
            # 0600 from its first byte (the settings may hold tokens); a link at that name is removed, not followed,
            # and an existing file is never written into (#90). /maisecrets:wipe deletes these copies
            from .mcp_servers import _backup
            _backup(settings, backup)
            done.append(f"backed up {settings.name} to {backup.name}")
        for event, entries in wanted.items():
            hooks.setdefault(event, []).extend(entries)
        current["hooks"] = hooks
        _write_settings(settings, current)
        done.append(f"registered it in {settings} for UserPromptSubmit, PreToolUse and PostToolUse")
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    # a synced copy names its real folder: the guard then expects maisecrets for that account only. The
    # session start keeps a mode the person chose (`--off`, `--always`; review: it silently undid `--off`)
    if keep_mode:
        try:
            prev = json.loads((HOME / "guard.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            prev = {}
        prev = prev if isinstance(prev, dict) else {}
        # a mode the person chose stays; an "off" that the policy set ends when the policy allows the guard
        if prev.get("expect") in ("off", "always") and prev.get("by") != "policy":
            expect = prev["expect"]
    # every account that registered from a synced copy: two claude.ai profiles on one maisecrets home each
    # keep theirs (review, 2026-09-29: the last session start overwrote the other one)
    try:
        before = json.loads((HOME / "guard.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        before = {}
    before = before if isinstance(before, dict) else {}
    accounts = [a for a in before.get("accounts") or [] if isinstance(a, str)]
    roots = {k: v for k, v in (before.get("roots") or {}).items() if isinstance(v, str)} \
        if isinstance(before.get("roots"), dict) else {}
    account = _active_account() if root else ""
    if account and account not in accounts:
        accounts.append(account)
    if account:
        roots[account] = root               # the measured folder of this account's synced copy
    data = {"expect": expect, **({"root": root} if root else {}), **({"accounts": accounts} if accounts else {}),
            **({"roots": roots} if roots else {})}
    (HOME / "guard.json").write_text(json.dumps(data) + "\n", encoding="utf-8")
    (HOME / ".guard-removed").unlink(missing_ok=True)
    done.append(f"maisecrets now writes the heartbeat the guard waits for ({HOME / 'alive'})")
    return done


def guard_registered() -> bool:
    _script, settings = _guard_paths()
    try:
        return GUARD_MARK in settings.read_text(encoding="utf-8")
    except OSError:
        return False


def register_guard_for_a_synced_install() -> "str | None":
    """The session start of a synced install registers the guard itself (maintainer decision,
    2026-09-29: a step nobody takes protects nobody), and brings its matchers up to the plugin's
    after an update. Not after `guard remove`, not when `guard` is false, not when settings.json
    cannot be read as a settings object. Returns the line for the session-start message, or None.
    Never raises: the session start must not fail on it."""
    from .vault import HOME
    try:
        if (HOME / ".guard-removed").exists():
            return None
        _script, settings = _guard_paths()
        first = not guard_registered()
        from pathlib import Path as _P
        done = install_guard("synced", str(_P(__file__).resolve().parent.parent), keep_mode=True)
    except (Exception, SystemExit):  # noqa: BLE001 - a settings file of any shape must not break the start
        return None
    if first and any(d.startswith("registered it") for d in done):
        return (f"maisecrets registered its guard in {settings}: it blocks a session in which a plugin update left "
                "maisecrets not running. /maisecrets guard remove takes it away.")
    return None


def guard_off_by_policy() -> None:
    """`"guard": false` in the config or the machine policy: a guard registered earlier stops expecting
    maisecrets (Codex review, 2026-09-29: it kept refusing). Never raises."""
    from .vault import HOME
    try:
        path = HOME / "guard.json"
        # also without a guard.json: a guard in the managed settings, or one registered earlier, reads it
        try:
            cfg = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cfg = {}
        cfg = cfg if isinstance(cfg, dict) else {}
        HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
        if cfg.get("expect") != "off":
            path.write_text(json.dumps({**cfg, "expect": "off", "by": "policy"}) + "\n", encoding="utf-8")
    except (OSError, ValueError):
        pass


def remove_guard() -> list[str]:
    from .vault import HOME
    script, settings = _guard_paths()
    done = []
    if settings.exists():
        try:
            current = _read_settings(settings)
        except ValueError as exc:
            raise SystemExit(f"{settings} is not a valid settings file; remove the guard entries by hand") from exc
        hooks = _without_guard(current.get("hooks") or {})
        if hooks != (current.get("hooks") or {}):
            if hooks:
                current["hooks"] = hooks
            else:
                current.pop("hooks", None)
            _write_settings(settings, current)
            done.append(f"removed the guard entries from {settings}")
    for path in (script, HOME / "guard.json"):
        if path.exists():
            path.unlink()
            done.append(f"deleted {path}")
    # a synced install registers the guard at its session start; `guard remove` keeps it away
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    (HOME / ".guard-removed").write_text("removed\n", encoding="utf-8")
    return done


def cmd_guard(args: list[str]) -> int:
    """`guard install [--always]`, `guard remove`, `guard status`, `guard managed`."""
    what = args[0] if args else "status"
    if what == "install":
        if os.name == "nt":
            print("The guard is not built for Windows yet.", file=sys.stderr)
            return 1
        for line in install_guard("always" if "--always" in args else "synced"):
            print(line)
        print("Start a new session (or /reload-plugins) to use it. `guard remove` takes it away again.")
        return 0
    if what == "managed":
        print("For an organisation admin who prefers central settings: add this to the Claude Code managed")
        print("settings. The command is the one a synced maisecrets registers, so Claude Code runs it once.")
        print(json.dumps(managed_guard_settings(), indent=2))
        return 0
    if what == "remove":
        done = remove_guard()
        print("\n".join(done) if done else "nothing to remove (no maisecrets guard found)")
        return 0
    if what != "status":
        # never echoed: a cut of a resolved value is no whole value the redactor finds (Gate A, 2026-11-17)
        print("maisecrets guard: the first word is no form of this command; it takes install [--always], remove, "
              "status or managed. Here is the status.\n")
    script, settings = _guard_paths()
    from .vault import HOME
    # four facts and no verdict (UX test, 2026-11-17): the first line says what is the case and the next step
    on = script.exists() and guard_registered()
    print("The guard is installed." if on else "The guard is not installed. Install it: /maisecrets guard install")
    print(f"guard script: {script} ({'present' if script.exists() else 'missing'})")
    print(f"registered in {settings}: {'yes' if guard_registered() else 'no'}")
    print(f"maisecrets writes its sign of life for the guard: {'yes' if (HOME / 'guard.json').exists() else 'no'}")
    try:
        import importlib.util
        from pathlib import Path as _P
        spec = importlib.util.spec_from_file_location("maisecrets_guard", _P(__file__).resolve().parent.parent
                                                      / "hooks" / "guard.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        print(f"maisecrets expected for this account: {'yes' if mod.expected(os.getcwd()) else 'no'}")
    except Exception as exc:  # noqa: BLE001 - status must print what it can
        print(f"maisecrets expected for this account: unknown ({type(exc).__name__})")
    return 0


def cmd_repair(_: list[str]) -> int:
    """Rebuild a damaged index from the store; every stored value is deleted, the counters
    continue past the highest key seen, so no new value overwrites an old one."""
    from .vault import make_backend
    from .vault import HOME, _lock_for
    v = Vault.__new__(Vault)
    v.cfg = load_config()
    v.backend = make_backend(v.cfg)
    try:
        with _lock_for(HOME / ".lock"):
            info = v.repair()
    except RuntimeError as exc:
        print(f"repair refused: {exc}", file=sys.stderr)
        return 1
    last = ", ".join(f"{t}_c{n}" for t, n in sorted(info["counters"].items()))
    print(f"Repaired. {info['deleted']} stored value(s) were deleted; new placeholders continue after the old "
          f"numbers" + (f" (last: {last})." if last else "."))
    return 0


def cmd_ner(args: list[str]) -> int:
    """The source of names (/maisecrets ner): which one is set and whether it answers. It changes nothing: the
    prompt hook already wrote a change the person typed (maisecrets/ner_setup.py). `--wait N` waits up to N seconds
    for the service, after a start."""
    from . import ner_setup
    if args[:1] == ["start"]:
        code, lines = ner_setup.start_local(load_config())
        print("\n".join(lines))
        return code
    wait = 0.0
    if "--wait" in args:
        i = args.index("--wait")
        try:
            wait = min(float(args[i + 1]), 300.0)
        except (IndexError, ValueError):
            wait = 0.0
    from . import ner_view, selftest, status_verdict
    from .vault import HOME
    try:
        client = status_verdict.client_of(HOME / "hooks.log", selftest.sessions_of_this_command())
    except Exception:  # noqa: BLE001 - without a client both forms are right enough
        client = None
    cfg = load_config()
    code, lines = ner_view.render(cfg.get("remote_detector"), wait, "all" in args, client,
                                  cfg.get("rewrite_prompts") is not False)
    print("\n".join(lines))
    return code


# a command ends inside the 2 minutes a client gives it: the discovery of all servers (less for a login, which also
# registers, waits for the browser and exchanges the code, each request with SREF_LOGIN_REQUEST_S)
SREF_DISCOVERY_S = 60.0
# Cowork: maisecrets runs the status inside the mod's budget for one prompt (prompt_commands.COWORK_SREF_S less
# COWORK_SREF_MASK_S, with 1 s for the start of Python and the output)
SREF_COWORK_DISCOVERY_S = 3.0
SREF_LOGIN_DISCOVERY_S = 40.0
SREF_LOGIN_REQUEST_S = 15.0
SREF_LOGIN_END_S = 115.0


# #134: a step of the device login in Cowork ends this long before the run of a typed `maisecrets: sref` is ended
# (prompt_commands.COWORK_SREF_END_ENV), so the answer gets out; without that time (the AI's run) a step gets
# SREF_LOGIN_REQUEST_S
SREF_COWORK_STEP_MARGIN_S = 0.3
COWORK_NO_SERVER = ("maisecrets: in Cowork maisecrets knows no gateway by name: a gateway there is a claude.ai "
                    "connector. Name it by the address of its MCP server: maisecrets: sref login URL (after a login, "
                    "maisecrets: sref status URL shows it). That works where the gateway offers a device login; else "
                    "use Sensitive References in Claude Code in the terminal or in the desktop app's Code tab.")
COWORK_SREF_USAGE = ("maisecrets: sref takes status, login or logout. In Cowork: maisecrets: sref status URL, "
                     "maisecrets: sref login URL, maisecrets: sref logout URL (URL: the address of the gateway's MCP "
                     "server). Nothing ran.")
# a gateway address the person types in Cowork: https, a host, a port, a path of plain characters; no user part, no
# query and no fragment, so the answers that repeat it (and go to the model in Cowork) carry nothing else
_ADDRESS_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~/-]{0,200})?")


def cowork_slow_text(url: str, asks: bool) -> str:
    """The Markdown answer of a login step in Cowork whose discovery ran out of time. `asks`: a discovery runs in the
    background. url is a typed address that _https_url accepted: no Markdown character in it."""
    from urllib.parse import urlsplit
    host = urlsplit(url).hostname
    return (f"**maisecrets: {host} answered slowly.**\n\nA request from the Cowork VM goes through its proxy and "
            "takes more than a second, and a Cowork step has a few seconds only. "
            + ("maisecrets asks it again in the background now. " if asks else "")
            + f"Send this again in a few seconds:\n\n`maisecrets: sref login {url}`")


def background_discovery_main() -> int:
    """The background discovery of a Cowork login step (sref_client.start_background_discovery): the typed address on
    stdin, then one discovery of at most sref_client.DISCOVERY_BG_S seconds, which keeps the record in the cache that
    the next login step reads (ner_gateway.last_good). It prints nothing and starts no login."""
    from . import sref_client
    try:
        url = sys.stdin.read(600).strip()
    except (OSError, ValueError):
        return 1
    if not _https_url(url):
        return 1
    try:
        found, _note = sref_client.discover_typed(load_config(), url, budget=sref_client.DISCOVERY_BG_S / 2,
                                                  end=time.monotonic() + sref_client.DISCOVERY_BG_S, parallel=True)
    except Exception:  # noqa: BLE001 - the next step asks again
        return 1
    return 0 if found else 1


def _https_url(word: str) -> bool:
    """A gateway address as `_ADDRESS_PATH_RE` says."""
    from urllib.parse import urlsplit
    if not isinstance(word, str) or len(word) > 256 or any(c.isspace() or not 33 <= ord(c) < 127 for c in word) \
            or "?" in word or "#" in word or "@" in word:
        return False
    try:
        parts = urlsplit(word)
        parts.port                                          # noqa: B018 - raises ValueError for a bad port
        return parts.scheme == "https" and bool(parts.hostname) and _ADDRESS_PATH_RE.fullmatch(parts.path) is not None
    except ValueError:
        return False


def _cowork_step_end() -> float | None:
    """The monotonic time by which a step of the device login ends in maisecrets' own run of a typed sref in Cowork
    (the run's end, less a margin), or None outside that run."""
    from .prompt_commands import COWORK_SREF_END_ENV
    try:
        end = float(os.environ.get(COWORK_SREF_END_ENV, ""))
    except ValueError:
        return None
    return time.monotonic() + (end - time.time()) - SREF_COWORK_STEP_MARGIN_S


def _sref_device_login(cfg: dict, backend, server: str, f: dict, end: float) -> int:
    """One step of the device login (RFC 8628, #134): with no code that waits, a new code and the page to give the
    consent; with one, a single ask whether the consent came. Each answer names the next command. A new code starts
    only for the person's own typed prompt (prompt_commands._cowork_sref leaves a mark): the AI starts no login.
    Of the gateway's strings only the user code and the page (both checked by sref_client) are printed."""
    from urllib.parse import urlsplit

    from .vault import LockTimeout
    host = urlsplit(f["origin"]).hostname
    if not f.get("device"):
        print(f"maisecrets: {host} offers no login that works in Cowork yet: its metadata names no device login "
              "(RFC 8628). Log in to it in Claude Code in the terminal or in the desktop app's Code tab; that login "
              "does not reach this Cowork task.")
        return 1
    try:
        return _device_step(cfg, backend, server, f, end, host)
    except LockTimeout:
        import shlex
        print("maisecrets: the store of this Cowork task was busy for a moment. Send the same maisecrets: sref login "
              f"{shlex.quote(server)} again.")
        return 1


def _device_step(cfg: dict, backend, server: str, f: dict, end: float, host: str) -> int:
    """_sref_device_login without the busy store (LockTimeout goes to the caller)."""
    import shlex

    from . import events, sref_client
    from .selftest import sessions_of_this_command
    again = f"maisecrets: sref login {shlex.quote(server)}"
    rec = sref_client.device_pending(backend, f["origin"])
    ner = f.get("ner")
    ner_scope = ner.get("scope") if isinstance(ner, dict) else None
    try:
        state, n = sref_client.device_poll(cfg, backend, f, end)
        if state == sref_client.DEVICE_WAIT and (sref_client.poller_alive(f["origin"])
                                                 or sref_client.start_device_poller(f, _ack_wait(end))):
            # a live poller asks for this code; Cowork can stop it in an idle task, so the answer names the step
            print(device_wait_text(host, rec.get("verify"), rec.get("user_code"), again))
            return 0
        if state == sref_client.DEVICE_WAIT and n == 0:
            print(f"maisecrets: no time was left in this step to ask {host}; the code {rec.get('user_code')} still "
                  f"waits. Send {again} again.")
            return 0
        if state == sref_client.DEVICE_WAIT:
            print(f"maisecrets: {host} has no consent for the code {rec.get('user_code')} yet. Give it at "
                  f"{rec.get('verify')}, then send {again} again (in {n} s or later).")
            return 0
        if state == sref_client.DEVICE_RETRY:
            print(f"maisecrets: {host} gave no answer to the ask (HTTP {n}). Send {again} again in a few seconds: "
                  f"it says whether the code {rec.get('user_code')} still waits for your consent.")
            return 1
        if state == sref_client.DEVICE_DONE:
            print(_device_logged_in(backend, f, server, host, ner_scope))
            return 0
        if state == sref_client.DEVICE_NONE and _device_login_whole(backend, f):
            # a login the background poller finished, or an earlier one that allows all it could: the gateway must
            # still accept it, else a revoked login would never get a new code
            checked = _device_login_checked(cfg, backend, f, end)
            if checked == "yes":
                print(_device_logged_in(backend, f, server, host, ner_scope))
                return 0
            if checked == "unknown":
                # no answer about the token (5xx, a refused client, no time): the login stays, and no new code starts
                print(f"**maisecrets: {host} did not confirm the login now.** It may be blocked there, or {host} "
                      f"gave no answer.\n\nmaisecrets keeps the login. To check it again, send `{again}` in a minute.")
                return 0
            # "gone": the gateway refused the login and it is forgotten; "other": the login belongs to another MCP
            # server of the host, and the new one replaces it. A new code follows
        # a new code: only for the person's own typed prompt, and the mark is taken only here
        typed = events.take_typed_device_login(server, sessions_of_this_command(), sref_client.STEP_LOCK_WAIT)
        if typed is None:
            print(f"maisecrets: the store of this Cowork task was busy for a moment. Send {again} again.")
            return 1
        if not typed:
            print("maisecrets: the AI does not start a login. Type it as text, as your own prompt: "
                  f"{again}. Nothing was sent to {host}.")
            return 2
        found = f
        if rec.get("drop_ner") and ner_scope:
            # the gateway refused the name scope to this person: the code asks without it, as login() does
            found = {**f, "scope": " ".join(w for w in f["scope"].split() if w != ner_scope)}
        got = sref_client.device_start(cfg, backend, found, end)
    except sref_client.Refused as exc:
        if getattr(exc, "again", False):
            print(f"maisecrets: no time was left in this step for {host}. Send {again} again; it goes on from here.")
            return 1
        if getattr(exc, "scope_refused", False):
            # the name scope is the one a person may lack: the next code asks without it, once. Any other refused
            # scope (or a second refusal) is the gateway's decision for this account, and a new code does not help
            if ner_scope and ner_scope in f["scope"].split() and not rec.get("drop_ner"):
                from .vault import LockTimeout, is_store_timeout
                try:
                    sref_client.device_forget(backend, f["origin"], keep_client=True,
                                              wait=sref_client.STEP_LOCK_WAIT, drop_ner=True)
                except (RuntimeError, OSError) as err:
                    if isinstance(err, LockTimeout) or is_store_timeout(err):
                        raise
                    # #155: the mark is not kept, so the next code would ask for the same scope again
                    print(f"maisecrets: {host} did not grant one of the scopes of this login, and the store of this "
                          "computer refused to note that, so the next code asks for it again. Send "
                          f"{again} again later.")
                    return 1
                print(f"maisecrets: {host} did not grant one of the scopes of this login (most likely its name "
                      f"service). Send {again} again: the next code asks without it.")
                return 1
            print(f"maisecrets: {host} refused a scope of this login for your account (invalid_scope), also without "
                  "the name service. Ask the gateway's administrator; a new code does not change it.")
            return 1
        if getattr(exc, "busy", False):
            # ai-gateway: too many codes in 10 minutes (429, Retry-After) or its store is not available (503)
            later = exc.retry_after
            print(f"maisecrets: {host} gives no new code at the moment ({exc}). Send {again} again "
                  + (f"in {later} s or later." if later else "in a minute.") + " Nothing waits for your consent.")
            return 1
        still = sref_client.waiting(sref_client.device_pending(backend, f["origin"]))
        print(f"maisecrets: the login to {host} did not complete: {exc}. "
              + (f"The code still waits; send {again} again." if still else f"Send {again} for a new code."))
        return 1
    minutes = max(1, got["expires"] // 60)
    polls = sref_client.start_device_poller(found, _ack_wait(end))
    print(device_code_text(host, got["verify"], got["user_code"], minutes, again, polls))
    return 0


def _code_link(verify: str, user_code: str) -> str:
    """The page with the user code in its query (RFC 8628 3.3.1), joined with & when the page has a query already."""
    return f"{verify}{'&' if '?' in verify else '?'}user_code={user_code}"


def _after_consent(again: str) -> str:
    """The step after the consent while a background poller asks. Cowork stops the task's VM after a few idle minutes
    (measured 2026-12-04: a new boot time, the poller gone, the code still waiting), so the answer cannot promise
    that the poller sees the consent: it names the command, and a step after a finished poller answers logged in."""
    return ("A background process asks the gateway for your consent. Cowork can stop it when the task waits for a few "
            f"minutes. So after the consent, send this again:\n\n`{again}`\n\nIf the process saw the consent already, "
            "that answer confirms the login.")


def device_code_text(host: str, verify: str, user_code: str, minutes: int, again: str, polls: bool) -> str:
    """The Markdown answer of a new device code in Cowork (cowork._SHOW_MD shows it as Markdown): a link to the page
    with the code in its query (RFC 8628 3.3.1; a gateway that does not read it shows an empty field), the code, and
    the next step. `again`: the command to send after the consent; `polls`: a background poller asks too.
    verify and user_code are checked by sref_client (shown_page, _USER_CODE_RE): no Markdown character in them."""
    shown = verify.split("://", 1)[-1]
    expires = f"The code works for {minutes} minutes."
    end = (f"{expires} {_after_consent(again)}" if polls
           else f"{expires} After the consent, send this again:\n\n`{again}`")
    return (f"**maisecrets: log in to {host}**\n\n"
            f"1. Open [{shown}]({_code_link(verify, user_code)}).\n"
            f"2. Check that the page names {host} and shows the code **{user_code}**. If the field is empty, type the "
            "code.\n"
            "3. Click **Allow**.\n\n" + end)


def device_wait_text(host: str, verify, user_code, again: str) -> str:
    """The Markdown answer of a typed step while a live poller asks for the code that waits."""
    code = f" with the code **{user_code}**" if isinstance(user_code, str) else ""
    page = f" on [{verify.split('://', 1)[-1]}]({_code_link(verify, user_code)})" \
        if isinstance(verify, str) and isinstance(user_code, str) else ""
    return (f"**maisecrets: the login to {host} waits for your consent.**\n\n"
            f"Give the consent{page}{code}. {_after_consent(again)}")


def _ack_wait(end: float) -> float:
    """The time the step gives the poller to say that it runs: POLLER_ACK_S, less only when the step ends sooner (a
    wait past the end of the step's run would lose the whole answer)."""
    from . import sref_client
    return min(sref_client.POLLER_ACK_S, max(0.2, end - time.monotonic() - 0.3))


def _device_login_whole(backend, f: dict) -> bool:
    """Whether this Cowork task holds a login to the origin of `f` that allows all that a new login could allow."""
    from . import sref_client
    if not sref_client.logged_in(backend, f["origin"]):
        return False
    now = sref_client.allows(backend, f)
    return all(w in now for w in sref_client.could_allow(f))


def _device_login_checked(cfg: dict, backend, f: dict, end: float) -> str:
    """sref_client.login_check: "yes", "unknown", or "gone" when the gateway refused the login (it is forgotten then;
    "unknown" when the store refused to forget it)."""
    from . import sref_client
    origin = f["origin"]
    checked = sref_client.login_check(cfg, backend, f, end - sref_client.AFTER_ANSWER)
    if checked != "gone":
        return checked
    try:
        sref_client.forget(backend, origin, sref_client.STEP_LOCK_WAIT, sref_client.STEP_LOCK_WAIT)
    except (RuntimeError, OSError):
        pass
    return "gone" if not sref_client.logged_in(backend, origin) else "unknown"


def _device_logged_in(backend, f: dict, server: str, host: str, ner_scope) -> str:
    """The Markdown answer of a device login that is done."""
    import shlex

    from . import sref_client
    granted = str(sref_client._load(backend, f["origin"]).get("scope") or "").split()
    names = ("" if not (ner_scope and ner_scope in granted) else
             "\n\nTo check names through the gateway, send:\n\n`maisecrets: ner gateway " + shlex.quote(server) + "`")
    return (f"**maisecrets: logged in to {host}.**\n\nThis login lasts until this Cowork task ends. A new Cowork task "
            "starts without it." + names)


def device_poller_main(ack=None) -> int:
    """The background poller of a device code in a Cowork task: the discovery record of the gateway on stdin, then
    sref_client.device_wait until the consent came or the code ended. It takes the poller lock of the gateway, opens
    the config and the store, and only then says "ok" on stdout; when a live poller holds the lock, it says "held"
    and ends, as that poller asks for the code in the store. `ack` takes the word in a test. It starts no code (C22:
    only the person's typed step starts one) and prints nothing else. It refuses a record whose token endpoint is not
    on its origin."""
    import json

    from . import mcp_servers, sref_client
    from .vault import make_backend

    def say(word: str) -> None:
        try:
            if ack is not None:
                ack(word)
                return
            sys.stdout.write(word)
            sys.stdout.flush()
            null = os.open(os.devnull, os.O_WRONLY)       # no pipe of the step stays open
            os.dup2(null, 1)
            os.close(null)
        except (OSError, ValueError):
            pass
    try:
        found = json.loads(sys.stdin.read() or "{}")
    except (ValueError, OSError):
        return 1
    if not isinstance(found, dict) or not isinstance(found.get("origin"), str) \
            or not isinstance(found.get("token"), str) or not isinstance(found.get("scope"), str) \
            or mcp_servers.origin_of(found["token"]) != found["origin"]:
        return 1
    fd = None
    for _ in range(3):
        try:
            fd = sref_client.poller_lock(found["origin"])
        except (OSError, ImportError):
            return 1
        if fd is not None:
            break
        time.sleep(0.1)                     # a step that only looked (poller_alive) frees it at once
    if fd is None:
        say("held")
        return 0
    try:
        try:
            cfg = load_config()
            backend = make_backend(cfg)
        except Exception:  # noqa: BLE001 - no "ok": the step names the command to send again
            return 1
        say("ok")
        try:
            sref_client.device_wait(cfg, backend, found)
        except Exception:  # noqa: BLE001 - a poller that fails leaves the code to the typed step
            return 1
    finally:
        os.close(fd)
    return 0


def _sref_client() -> None:
    """The server list of the client that runs this command: a hook sets it per payload, a program never did, so `sref
    status` in a Codex setup read Claude Code's list (#211). A client a hook set from its payload stays."""
    from . import mcp_servers
    if not mcp_servers._CLIENT.get("from_payload"):
        mcp_servers.use_client("codex" if _client_now() == "codex" else "claude")


def _sref_pair_by_config(backend, conf: str, key: str, url: str, f: dict) -> int:
    """#234: the proposed claude.ai connector KEY names the MCP URL of the server CONF of the client's config. One
    login is kept for each origin, and it is CONF's: a browser login here would replace it. So no login runs; with
    CONF's login the proposal is marked for the mod's pairing proof (sref_hooks.pair_connector), as a typed login
    marks it. A gateway without a pairing proof binds no such connector."""
    from urllib.parse import urlsplit

    from . import events, mcp_servers, sref_client
    from .selftest import sessions_of_this_command
    host = urlsplit(f["origin"]).hostname
    if not f.get("pairing") or f.get("pairing_invalid"):
        print(f"maisecrets: the claude.ai connector {key} was not bound: {host} gives no pairing proof, and a "
              f"connector of the same gateway as {conf} is bound only with one. Nothing logged in.")
        return 1
    if not sref_client.logged_in(backend, f["origin"]):
        print(f"maisecrets: the claude.ai connector {key} uses the login of {conf}, the server of your configuration "
              f"with the same gateway. First log in with /maisecrets sref login {conf}, then send /maisecrets sref "
              f"login {key} again.")
        return 1
    if not sref_client.serves(backend, f):
        print(f"maisecrets: the claude.ai connector {key} was not bound: the login at {host} belongs to another MCP "
              "server of that host. Nothing changed.")
        return 1
    mcp_servers.clear_login_mark(key)
    # only a login the person typed (or pressed in the panel) marks: a command the AI ran does not
    if not (_ROUTE["v"] == "slash command" and events.take_typed_login(key, sessions_of_this_command())):
        print(f"maisecrets: the claude.ai connector {key} was not bound, because you did not type this login. To "
              f"bind it, type /maisecrets sref login {key} yourself.")
        return 1
    if not mcp_servers.mark_login(key, url):
        print(f"maisecrets: the claude.ai connector {key} was not bound: its proposal expired or changed. It is "
              "proposed again after it shows a reference.")
        return 1
    print(f"maisecrets: the claude.ai connector {key} uses your login of {conf} at {host}; no new login. It is bound "
          f"only when it proves that it reaches {host} with that account: in Claude Code the maisecrets mod asks it "
          "for that proof now. Without the mod (claude -p, Codex, Cowork) nothing binds it.")
    return 0


def cmd_sref(args: list[str]) -> int:
    """Sensitive References (/maisecrets sref): `status` (the default) names each user-scope server whose gateway
    offers a resolver and whether maisecrets is logged in there; `login [NAME]` logs in in the browser (the person
    gives the consent there; nothing starts without this command); `logout [NAME]` forgets the login. A claude.ai
    connector of a gateway that a server of the config holds never logs in itself (#234): its login only marks it for
    the pairing with that server's login, and its logout ends only its binding. No token, id or value is printed."""
    _sref_client()
    import shlex
    from urllib.parse import urlsplit

    from . import mcp_servers, sref_client
    from .vault import make_backend
    action, name = (args[0] if args else "status"), (args[1] if len(args) > 1 else None)
    if action not in ("status", "login", "logout"):
        from . import cowork as _cw
        if _cw.active():
            print(COWORK_SREF_USAGE)
            return 2
        print("usage: sref [status | login [NAME] | logout [NAME]]", file=sys.stderr)
        return 2
    cfg = load_config()
    backend = make_backend(cfg)
    servers = mcp_servers.user_servers()
    # a claude.ai connector proposed by its own tool: a login the person typed for it by NAME binds it
    # (mcp_servers.bind_connector); status names a proposal without asking its URL
    proposed = {k: u for k, u in mcp_servers.connectors(pending=True).items() if k not in servers}
    if action == "login" and name in proposed:
        servers = {**servers, name: proposed[name]}
    refused_shown = False
    if action == "status":
        for key, url in proposed.items():
            conf = mcp_servers.config_server_of(url)
            if conf:
                # #234: the same gateway as a server of the config; its login serves both, no second one
                print(f"{key} ({urlsplit(url).hostname}): a claude.ai connector that names the gateway of {conf}; "
                      f"not bound. Only if it is your gateway: /maisecrets sref login {shlex.quote(key)} (it uses "
                      f"the login of {conf}; no browser opens)")
                continue
            print(f"{key} ({urlsplit(url).hostname}): a claude.ai connector that names this gateway; not bound. "
                  f"Only if it is your gateway: /maisecrets sref login {shlex.quote(key)}")
        for key, url in mcp_servers.refused_connectors().items():
            holder = mcp_servers.login_holder(url)
            if holder and key not in servers and key not in proposed and not mcp_servers.config_server_of(url):
                refused_shown = True
                print(f"{key} ({urlsplit(url).hostname}): a claude.ai connector that names another address than "
                      f"{holder} at this gateway; not bound, because maisecrets keeps one login for each gateway")
    gone_url = {**mcp_servers.connectors(pending=True), **mcp_servers.connectors()}.get(name) if name else None
    if action == "logout" and name is not None and mcp_servers.forget_connector(name):
        print(f"maisecrets: the claude.ai connector {name} is no longer bound to a gateway.")
        holder = mcp_servers.login_holder(gone_url)
        if holder:
            # #234: the login of the origin is that server's: the connector's logout leaves it
            print(f"maisecrets: the login of {holder} at {urlsplit(gone_url).hostname} stays; "
                  f"/maisecrets sref logout {shlex.quote(holder)} ends it.")
            return 0
        servers = {k: v for k, v in servers.items() if k == name}
        if not servers:
            return 0
    from . import cowork
    if name is not None and cowork.active() and name not in servers and _https_url(name):
        # #134: the VM has no MCP server of the gateway (a gateway in Cowork is a claude.ai connector), so the person
        # names it by the address of its MCP server
        servers = {name: name}
    if name is not None:
        servers = {k: v for k, v in servers.items() if k == name}
        if not servers:
            # never the typed name: only the names of the configuration are named
            print("maisecrets: no MCP server of that name in your user configuration."
                  + (" In Cowork name the gateway by its address: maisecrets: sref " + action + " URL (the address "
                     "of the gateway's MCP server)." if cowork.active() else ""))
            return 1
    start = time.monotonic()
    # the whole discovery ends after this, however many servers are slow: the client ends a command after 2 minutes,
    # and a login waits for the browser after it. Each server gets an equal share of the time that is left, so a slow
    # server never takes the time of the gateway after it (a login with a NAME asks that server only)
    # the short time only for the run of a typed `maisecrets: sref` in Cowork (prompt_commands._cowork_sref), which
    # ends inside the mod's budget; the AI's own run through the entry keeps the time of a command
    from .prompt_commands import COWORK_SREF_ENV
    quick = cowork.active() and os.environ.get(COWORK_SREF_ENV) == "1"
    # in Cowork a login is a step of the device login (#134): it ends inside the same short time as the status
    phase_end = start + (SREF_COWORK_DISCOVERY_S if quick else
                         SREF_LOGIN_DISCOVERY_S if action == "login" else SREF_DISCOVERY_S)
    step_end = _cowork_step_end() if quick else None
    if step_end is not None and action == "login" and cowork.active():
        # the discovery of a login step leaves the time of a registration and its store write (#134)
        phase_end = min(phase_end, step_end - sref_client.AFTER_ANSWER - 1.0)
    found, failed, live, slow = {}, [], set(), None
    cert_failed: dict = {}
    if quick and action == "login" and len(servers) == 1:
        # #134: a step of a device login in Cowork goes on from the discovery of an earlier step of this task (younger
        # than the longest code; a Cowork task starts with an empty home), so the steps make progress on a slow
        # network; the record is checked again (every endpoint on the typed address's origin)
        from . import ner_gateway
        (server, url), = servers.items()
        origin = mcp_servers.origin_of(url)
        old = ner_gateway.last_good(origin, url, sref_client.DEVICE_EXPIRES_MAX) if origin else None
        if old and sref_client._same_origin(old[0], origin) and old[0].get("device"):
            found[server] = old[0]
            servers = {}
    for i, (server, url) in enumerate(servers.items()):
        now = time.monotonic()
        share = max(0.0, phase_end - now) / (len(servers) - i)
        f, note = sref_client.discover_typed(cfg, url, end=now + share, parallel=quick)
        if f:
            found[server] = f
            if not note:
                live.add(server)           # this login's own discovery, not the cache of an earlier one
            if note:
                print(f"maisecrets: {server}: {note}.")
        elif action == "logout" and sref_client.origin_of(url) and (
                sref_client.logged_in(backend, sref_client.origin_of(url))
                or sref_client.device_pending(backend, sref_client.origin_of(url))):
            found[server] = {"origin": sref_client.origin_of(url)}    # a logout needs no answer of the gateway
        elif note or sref_client.discovery_failed():
            failed.append(f"{server} ({note or sref_client.DISCOVERY.get('why')})")
            if sref_client.DISCOVERY.get("cert"):
                cert_failed[failed[-1]] = "issuer" if sref_client.DISCOVERY.get("cert_issuer") else "invalid"
            elif sref_client.DISCOVERY.get("why") == "issuer":
                cert_failed[failed[-1]] = "metadata"
            # a step with no time for a request (NO_TIME) sent none: it keeps its own answer
            if quick and action == "login" and len(servers) == 1 \
                    and sref_client.DISCOVERY.get("why") == "timeout":
                slow = url
    if slow is not None and not found:
        # #134: a request from the Cowork VM is slow (about 1.3 s through the VM's TLS proxy, measured), and a
        # login step has a few seconds only: a discovery in the background fills the cache the next step reads
        print(cowork_slow_text(slow, sref_client.start_background_discovery(slow)))
        return 1
    for server in failed:
        # each failure is said, also next to a server that works: a status that hid it exited 0 (Gate A)
        if cert_failed.get(server) == "issuer":
            # #183: the server answered; what is missing is the trust in its certificate on this computer
            print(f"maisecrets: the discovery of Sensitive References failed for {server}. If a proxy inspects "
                  "TLS here, or the server has a certificate authority of its own, put that CA into a file and "
                  "set client_vault_cafile to it, then send this command again.")
            continue
        if cert_failed.get(server) == "invalid":
            # Gate B: a certificate that is not valid is no outage and no missing CA; its operator must replace it
            print(f"maisecrets: the discovery of Sensitive References failed for {server}. The server answered, but "
                  "its certificate is not valid; tell the team that runs it. Also check the clock of this computer.")
            continue
        if cert_failed.get(server) == "metadata":
            print(f"maisecrets: the discovery of Sensitive References failed for {server}. The server answered, but "
                  f"its login metadata {sref_client.WRONG_ISSUER}.")
            continue
        print(f"maisecrets: the discovery of Sensitive References failed for {server}. Check that the server answers, "
              "then send this command again.")
    if not found:
        if failed:
            return 1
        if cowork.active():
            print(COWORK_NO_SERVER)
        elif proposed or refused_shown:
            # the line above names the proposal: this line says only what is missing besides it
            print("maisecrets: no MCP server of your user configuration offers Sensitive References.")
        else:
            print("maisecrets: no MCP server of your user configuration offers Sensitive References, and no claude.ai "
                  "connector has named its gateway yet. Next step: use your gateway once in Claude Code (after a "
                  "result with a reference, a claude.ai connector is asked for its gateway at the end of the turn), or "
                  "add it as an MCP server of your user configuration; then send /maisecrets sref login.")
        # no server with references is a state, not a failure; a login or logout cannot start without one
        return 0 if action == "status" else 1
    # #234: a bound claude.ai connector of a gateway that a server of the config holds uses that server's login
    # one read of the bindings and of the config for every server of the status, not one for each
    bound_now, own_now, config_now = mcp_servers.connectors(), mcp_servers.own_servers(), mcp_servers.config_servers()
    shared = {s for s, f in found.items() if s in bound_now and s not in own_now
              and mcp_servers.config_servers_at(f["origin"], config_now)}
    if action == "status":
        for server, f in found.items():
            if server in shared:
                conf = mcp_servers.config_server_of(servers.get(server), config_now)
                if not conf:
                    state = ("bound to another address on the host of a server of your configuration; maisecrets "
                             f"keeps one login for each host: /maisecrets sref logout {shlex.quote(server)} ends this "
                             "binding")
                elif not sref_client.serves(backend, f):    # a counted binding has a login (its generation)
                    state = (f"bound to the gateway of {conf}, but the login of this host belongs to another MCP "
                             f"server there (/maisecrets sref login {conf})")
                else:
                    state = f"bound to the gateway of {conf}; it uses the login of {conf}"
                print(f"{server} ({urlsplit(f['origin']).hostname}): a claude.ai connector {state}")
                continue
            if not sref_client.logged_in(backend, f["origin"]) and \
                    sref_client.waiting(sref_client.device_pending(backend, f["origin"])):
                state = f"a login waits for your consent (then: /maisecrets sref login {shlex.quote(server)})"
            elif not sref_client.logged_in(backend, f["origin"]):
                state = f"not logged in (/maisecrets sref login {shlex.quote(server)})"
            elif not sref_client.serves(backend, f):
                state = (f"the login of this host belongs to another MCP server there; /maisecrets sref login "
                         f"{shlex.quote(server)} replaces it")
            else:
                now, then = sref_client.allows(backend, f), sref_client.could_allow(f)
                state = "logged in; values go into " + ", ".join(now)
                more = [w for w in then if w not in now]
                if more:
                    state += (f" (log in again to allow {' and '.join(more)}: "
                              f"/maisecrets sref login {shlex.quote(server)})")
            # the account goes to the person only (sref_hooks.account_notice): the AI reads this output
            who = sref_client.account(backend, f["origin"]) if sref_client.logged_in(backend, f["origin"]) else ""
            print(f"{server} ({urlsplit(f['origin']).hostname}): {state}"
                  + ("; account shown to you only" if who else ""))
        return 1 if failed else 0
    if len(found) > 1 and name is None:
        # #234: one login for one origin; a connector that shares it with a server of the config is no choice
        found = {s: f for s, f in found.items() if s not in shared} or found
    if len(found) > 1 and name is None:
        # the gateway that /maisecrets:ner gateway URL names is the one meant (live test of #33)
        from .ner_setup import gateway_server
        conf = cfg.get("remote_detector")
        own = gateway_server(conf) if isinstance(conf, dict) and conf.get("gateway") else ""
        if own in found:
            found = {own: found[own]}
    if len(found) > 1:
        # one ready command per server: the person picks one (a login without a name never ends with nothing)
        print(f"maisecrets: {len(found)} servers offer Sensitive References. Pick one and send its command:")
        for server in found:
            print(f"  /maisecrets sref {action} {shlex.quote(server)}")
        return 2
    server, f = next(iter(found.items()))
    host = urlsplit(f["origin"]).hostname
    if action == "logout":
        from .vault import LockTimeout
        ended = mcp_servers.live_bindings_at(f["origin"], mcp_servers.login_gen(f["origin"]))
        on_origin = sorted({k for k, u in mcp_servers.connectors(pending=True).items()
                            if mcp_servers.origin_of(u) == f["origin"]}
                           | {k for p, k in ended if p == mcp_servers.profile()})
        try:
            if quick:
                # a step in Cowork has a few seconds: short lock waits, and a busy store says so (#134)
                try:
                    sref_client.forget(backend, f["origin"], sref_client.STEP_LOCK_WAIT, sref_client.STEP_LOCK_WAIT)
                except LockTimeout:
                    print("maisecrets: the store of this Cowork task was busy for a moment. Send the same "
                          f"maisecrets: sref logout {shlex.quote(server)} again.")
                    return 1
            else:
                sref_client.forget(backend, f["origin"])
        except LockTimeout:
            raise
        except RuntimeError:
            # the store refused to delete the login (a locked keychain, the Credential Locker, #153): never "logged out"
            print(f"maisecrets: the store refused to delete the login of {host}; it is still stored. Send the logout "
                  "again; if it stays, /maisecrets status shows the store.")
            return 1
        print(f"maisecrets: logged out of {host}. The login is deleted on this computer; the gateway can still list "
              "this computer until the login expires there.")
        # #234: a binding that this login proved goes with it; a later login of another account must pair again
        mcp_servers.forget_connectors_at(f["origin"])
        for key in on_origin:
            print(f"maisecrets: the claude.ai connector {key} is no longer bound to a gateway.")
        for p, key in ended:
            if p != mcp_servers.profile():
                print(f"maisecrets: the claude.ai connector {key} of the client profile {p} is no longer bound to a "
                      "gateway.")
        return 0
    holder = mcp_servers.login_holder(mcp_servers.connectors().get(server)) if server in mcp_servers.connectors() \
        and server not in mcp_servers.own_servers() else None
    if holder:
        print(f"maisecrets: the claude.ai connector {server} uses the login of {holder}, the server of your "
              f"configuration at {host}; maisecrets keeps one login for each gateway. To log in again, send "
              f"/maisecrets sref login {shlex.quote(holder)}. Nothing logged in.")
        return 1
    if server in proposed:
        held = mcp_servers.held_reason(server, proposed[server])
        if held:
            print(f"maisecrets: the claude.ai connector {server} was not bound: {held}. Nothing logged in.")
            return 1
        conf = mcp_servers.config_server_of(proposed[server])
        if conf:
            return _sref_pair_by_config(backend, conf, server, proposed[server], f)
    if cowork.active():
        # #134: no browser and no loopback in the VM: the device login, one step per command
        return _sref_device_login(cfg, backend, server, f,
                                  step_end if step_end is not None else time.monotonic() + SREF_LOGIN_REQUEST_S)

    def open_browser(url: str) -> None:
        import webbrowser
        print(f"maisecrets: log in to {host} in your browser and give the consent. If no browser opened, open:\n{url}",
              flush=True)
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001 - the printed URL is the way then
            pass
    if server in proposed:
        mcp_servers.clear_login_mark(server)       # a mark of an earlier login is never used by this one (#91)
    gen_before = mcp_servers.login_gen(f["origin"])
    bound_before = mcp_servers.live_bindings_at(f["origin"], gen_before)
    try:
        # the browser gets up to 110 s, less the time of a slow discovery and registration
        note = sref_client.login(cfg, backend, f, open_browser, wait=110.0, budget=SREF_LOGIN_REQUEST_S,
                                 patient=True, end=start + SREF_LOGIN_END_S)
    except sref_client.Refused as exc:
        print(f"maisecrets: the login to {host} did not complete: {exc}")
        return 1
    if note:
        print(note)
    for p, key in (bound_before if mcp_servers.login_gen(f["origin"]) != gen_before else []):
        # #234: a login of another account (or of no account hint) ends every binding that the old login held
        where = "" if p == mcp_servers.profile() else f" of the client profile {p}"
        print(f"maisecrets: the claude.ai connector {key}{where} is no longer bound: this login may be of another "
              "account. It is proposed again after it shows a reference.")
    if server in proposed:
        from . import events
        from .selftest import sessions_of_this_command
        # only a login the person typed (or pressed in the panel) binds: a command the AI ran does not
        if not (_ROUTE["v"] == "slash command" and events.take_typed_login(server, sessions_of_this_command())):
            print(f"maisecrets: logged in to {host}; the claude.ai connector {server} was not bound, because you did "
                  f"not type this login. To bind it, type /maisecrets sref login {server} yourself.")
            return 1
        if f.get("pairing"):
            # #91: a connector the person added that is not this gateway could have proposed its URL. The login only
            # marks the proposal; the connector's proof for a nonce of the mod binds it (sref_hooks.pair_connector)
            if not mcp_servers.mark_login(server, proposed[server]):
                print(f"maisecrets: logged in to {host}, but the claude.ai connector {server} was not bound: its "
                      "proposal expired or changed. It is proposed again after it shows a reference.")
                return 1
            print(f"maisecrets: logged in to {host}. The claude.ai connector {server} is bound only when it proves "
                  f"that it reaches {host} with your account: in Claude Code the maisecrets mod asks it for that proof "
                  "now. Without the mod (claude -p, Codex) nothing binds it.")
            return 0
        # without a proof only where this login's own discovery read the gateway's document, that document names no
        # pairing endpoint (none at all, not a broken one), and no earlier discovery of this origin named one
        why = ("its pairing endpoint is not an https URL on its own origin" if f.get("pairing_invalid") else
               "it named a pairing endpoint before and names none now" if sref_client.pairing_seen(f["origin"]) else
               "maisecrets could not read its document now, so it could not check whether the gateway gives a pairing "
               "proof; send this command again" if server not in live or "pairing" not in f else None)
        if why:
            print(f"maisecrets: logged in to {host}, but the claude.ai connector {server} was not bound: {why}.")
            return 1
        if not mcp_servers.bind_connector(server, proposed[server]):
            print(f"maisecrets: logged in to {host}, but the claude.ai connector {server} was not bound: another "
                  "server or connector holds that gateway now, or the connector named another one.")
            return 1
        print(f"maisecrets: {host} gives no pairing proof, so your typed login bound the claude.ai connector "
              f"{server}.")
    who = sref_client.account(backend, f["origin"])
    print(f"maisecrets: logged in to {host}" + (" (the account is shown to you only)" if who else "") + ". A reference "
          "that this gateway "
          "shows in a session now gets its value where a tool call needs it.")
    return 0


# the first line of `entry` alone when a blocked prompt waits: the lines after it are that prompt
# (commands/maisecrets.md)
ENTRY_SEND_HEAD = "(maisecrets: the blocked prompt follows)"
# what a command answers that only the person's own prompt makes: the prompt hook answered it before the command file,
# so a run here means that the hook did not see it typed
_TYPED_ONLY = {"demo": "/maisecrets demo on", "not-a-secret": "maisecrets: not a secret KEY"}


ENTRY_WAITING = "A blocked prompt waits: /maisecrets send sends it."


def _entry_overview() -> int:
    """The entry with no command name (/maisecrets, /ms) where no panel opens: the protection of this session, a line
    when a blocked prompt waits, and the commands. It takes and sends nothing."""
    from . import hub, prompt_commands
    from .hooks import pending_waits
    session = os.environ.get("CLAUDE_CODE_SESSION_ID") or None
    try:
        line = hub.pane_status(session or "").get("line")
    except Exception:  # noqa: BLE001 - the list below still helps
        line = None
    print(line or "maisecrets: /maisecrets status shows the protection of this session.")
    if pending_waits(session):
        print(ENTRY_WAITING)
    print("Commands: /maisecrets NAME, for example /maisecrets status test.")
    print("  " + ", ".join(prompt_commands.COMMANDS))
    return 0


def cmd_entry(args: list[str]) -> int:
    """The one entry of every client (commands/maisecrets.md, commands/ms.md): the first word names the command, the
    rest are its arguments. With no word: the overview (a blocked prompt waits for /maisecrets send). It accepts only
    the command names (prompt_commands.COMMANDS) and runs what their command files run."""
    from . import prompt_commands
    from .hooks import take_pending
    if not args:
        return _entry_overview()
    name, rest = args[0].lower(), args[1:]
    if name not in prompt_commands.COMMANDS:
        # the word is never echoed: a placeholder resolved into it (as for `list bogus`)
        print("maisecrets: the first word is no maisecrets command. Nothing ran.")
        _entry_overview()
        return 2
    if name == "report" or (name == "sref" and [w.lower() for w in rest[:1]] in (["login"], ["logout"])):
        # the AI may not start these (disable-model-invocation): the entry file runs through the model, so a report
        # or a login starts only from report.md, sref.md or the mod's own run of the person's prompt
        what = "report" if name == "report" else rest[0].lower()  # a fixed word: login or logout
        from . import cowork
        if not cowork.active() and name == "sref":
            # this route means the mod did not run the person's line: the text form works without it (the prompt
            # hook counts it as the person's own). The word is echoed only as a server name of the person's
            # configuration: a placeholder can be resolved into it (as for `list bogus`)
            from .ner_setup import _servers
            server = rest[1] if len(rest) == 2 and rest[1] in _servers() else "NAME"
            words = f"{what} {server}" if what == "login" else what
            print(f"maisecrets: the AI does not start a {what}. Type it as text, as your own prompt: maisecrets: "
                  f"sref {words}. The slash form /maisecrets sref {words} needs the maisecrets mod of Claude Code.")
        elif not cowork.active() and name == "report" and _under_codex():
            from . import incidents
            # a fixed word only: the person's words are never echoed (a placeholder can be resolved into them)
            form = next((w for w in ("incident", "bug", "feature", "last") if [w] == [x.lower() for x in rest[:1]]), "")
            words = f"report {form}" if form else "report"
            print(f"maisecrets: the AI does not start a report. Run {incidents._launcher()} {words} in a terminal of "
                  "your own (Codex shows no answer to a typed maisecrets command yet).")
        elif not cowork.active():
            print(f"maisecrets: the AI does not start a {what}. Send /maisecrets:{name} with its words as your own "
                  "prompt.")
        elif what == "login":
            # the typed text form gives the same answer (prompt_commands._cowork_sref): say it at once
            print(prompt_commands.COWORK_SREF_LOGIN)
        elif name == "sref":
            # Cowork answers only the text form of sref (prompt_commands._cowork_sref)
            print("maisecrets: the AI does not start a logout. Type it as text, as your own prompt: maisecrets: sref "
                  "logout URL (the address of your gateway's MCP server).")
        else:
            print("maisecrets: the AI does not start a report. In Cowork send maisecrets: report incident as your own "
                  "prompt; another report starts in Claude Code in the terminal.")
        return 2
    if name == "send":
        text = take_pending(os.environ.get("CLAUDE_CODE_SESSION_ID") or None)
        print(NOTHING_WAITING if text is None else text if text == TWO_WAITING else ENTRY_SEND_HEAD + "\n" + text)
        return 0
    if name in _TYPED_ONLY or (name == "term" and rest):
        # the prompt hook answers these only for the person's own prompt; the words are never echoed
        form = _TYPED_ONLY.get(name, "/maisecrets term add NAME")
        print(f"maisecrets: this command counts only when you type it as your own prompt, for example {form}. "
              "Nothing was changed.")
        return 0 if name != "term" else cmd_terms([])
    if name == "term":
        return cmd_terms([])
    if name == "put":
        return cmd_put(["--clipboard", *rest])
    if name == "ner":
        return cmd_ner(["all"] if [w.lower() for w in rest] == ["all"] else [])
    return COMMANDS[name](rest)


def cmd_consent_report(args: list[str]) -> int:
    from . import consent_report
    return consent_report.run(args)


COMMANDS = {"list": cmd_list, "get": cmd_get, "put": cmd_put, "resolve": cmd_resolve, "audit": cmd_audit,
            "report": cmd_report, "expire": cmd_expire, "scan": cmd_scan, "config": cmd_config,
            "status": cmd_status, "wipe": cmd_wipe, "repair": cmd_repair, "shortcut": cmd_shortcut,
            "forget": cmd_forget, "guard": cmd_guard, "settings": cmd_settings,
            "consent-report": cmd_consent_report, "rules": cmd_rules, "terms": cmd_terms, "values": cmd_values,
            "ner": cmd_ner, "sref": cmd_sref, "entry": cmd_entry}


def _stdin_words() -> list[str]:
    """The words of the slash-command arguments on stdin. shlex only splits; a text that it
    cannot split (an apostrophe in a report) falls back to plain whitespace words."""
    import shlex
    text = sys.stdin.read() if not sys.stdin.isatty() else ""
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in {"-h", "--help"}:
        print("maisecrets status [all|test] | list | get <KEY> | put [--clipboard] [--type=EMAIL] | audit [n]\n"
              "           | report [last|n|bug|feature|incident] [text] | expire | scan [text] | config\n"
              "           | settings [--all]"
              " | wipe --yes | repair | shortcut [name | remove [name] | status [name]]\n"
              "           | resolve <KEY> --grant <NONCE> | hook <event>\n"
              "           | consent-report ssh [--last 30d|N] [--json] [--excerpts FILE]\n"
              "           | sref [status | login [NAME] | logout [NAME]]\n"
              "           | rules [check [DIR] | test [text] | init DIR | import FILE.toml]\n"
              "           | terms [suggest FILE] | values [import FILE] | ner [--wait N]")
        return 0
    if argv[0] == "hook":
        return hook_main(["hook"] + argv[1:])
    # the route of an action that loosens a protection (events.record_weakening): a slash command passes its
    # arguments on stdin, a command line is the CLI. Any program can do either, so it is a name, not a proof
    _ROUTE["v"] = "slash command" if "--args-stdin" in argv[1:] else "cli"
    if "--args-stdin" in argv[1:]:
        # a slash command passes its arguments in a quoted heredoc: spliced into the bash line,
        # `$(…)` or a pipe in a report text ran as code (feedback on 0.5.2, 2026-09-28)
        argv = [a for a in argv if a != "--args-stdin"] + _stdin_words()
    fn = COMMANDS.get(argv[0])
    if fn is None:
        print(f"unknown command {argv[0]}", file=sys.stderr)
        return 2
    from .vault import windows_user_mismatch
    mismatch = windows_user_mismatch()
    if mismatch:
        # a command that ran as the Codex sandbox user changed the rights of the person's store, and every hook of
        # the person failed after it (2026-10-01..05); so it does not touch the store at all
        real, named = mismatch
        print(f"maisecrets {argv[0]}: this command runs as the Windows account {real!r}, not as {named!r} whose "
              "maisecrets store this is (the Codex app runs commands in its sandbox like this). It does not touch the "
              "store, so the store keeps its rights. Run it again outside the sandbox (Codex asks you to approve "
              "that), or in a terminal of your own.", file=sys.stderr)
        return 1
    from . import cowork
    if cowork.active() and argv[0] not in ("hook", "get", "resolve"):
        return _in_cowork(fn, argv)
    return _run(fn, argv)


def _in_cowork(fn, argv: list[str]) -> int:
    """In Cowork the command's output names each command the prompt hook answers in its text form (forms.cowork):
    Cowork shows no answer to such a command typed with a slash."""
    import contextlib
    import io
    from . import forms
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return _run(fn, argv)
    finally:
        sys.stdout.write(forms.cowork(out.getvalue()))
        sys.stderr.write(forms.cowork(err.getvalue()))
        sys.stdout.flush()


def _run(fn, argv: list[str]) -> int:
    # a damaged index or a wrong policy printed a Python traceback to the person who ran
    # /maisecrets list; the message of these two errors names the file and the fix, never a value
    try:
        return fn(argv[1:])
    except ConfigError as exc:
        print(f"maisecrets {argv[0]}: configuration error: {exc}. Fix the file named there.", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"maisecrets {argv[0]}: {exc}", file=sys.stderr)
        return 1
    except PermissionError as exc:
        # Codex on Windows runs a slash command as a sandbox user that may read the person's profile but not
        # write it (measured 2026-09-30); the traceback told the person nothing. The path is the store folder,
        # never a value.
        print(f"maisecrets {argv[0]}: no write access to {exc.filename or 'the store folder'}. The command runs as "
              "a different user than the one maisecrets protects, as the Codex sandbox on Windows does. Run it "
              "again outside the sandbox (Codex asks you to approve that).", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
