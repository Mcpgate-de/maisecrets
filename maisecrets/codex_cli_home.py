"""#55: Codex removes every variable whose name holds SECRET from the environment of a command it runs, MAISECRETS_HOME
too. The hooks keep it, so a maisecrets command the agent runs in Codex would read the default store while the hooks
use the configured one. With a configured home, the Bash hook in Codex puts the home into a command that only reads
(status, status all, status test, list, audit) and allows it; a maisecrets command that changes something is refused
there, because it would act on the wrong store. The other views (settings, rules, term, ner, guard status) run as
before. Nothing changes for Claude Code, or with the default home."""
from __future__ import annotations

import os
import shlex

from .lazy_regex import LazyRx

# the read forms, with exactly the words their CLI entry takes (the typed forms of prompt_commands, reads only)
_READS = LazyRx(r"status(?: all| test)?|list(?: uses(?: [1-9][0-9]{0,3})?)?|audit(?: [1-9][0-9]{0,3})?")
# the other views, which change nothing: they run as before (the decision of #55 names the four forms above)
_VIEWS = LazyRx(r"rules|term|settings|ner(?: all)?|guard(?: status)?")
# the whole command: bash, the launcher (quoted or bare, no expansion), then plain words
_CALL = LazyRx(r"\A\s*bash[ \t]+(?:\"(?P<dq>[^\"\n$`\\]+)\"|'(?P<sq>[^'\n]+)'|(?P<bare>[^\s\"'$`\\;&|<>(){}*?\[\]]+))"
               r"(?P<words>(?:[ \t]+[A-Za-z0-9]+)*)[ \t]*\Z")
# a call of any maisecrets launcher with a word after it, at a place where a command starts
_ANY_CALL = LazyRx(r"(?:\A|[;&|(\n`]|\$\()\s*(?:(?:bash|sh)\s+)?[\"']?[^\s\"';&|<>]*hooks/run\.(?:sh|cmd)[\"']?"
                   r"[ \t]+[^\s;&|]")

_REASON = ("maisecrets: Codex removes every variable whose name holds SECRET from a command's environment, so this "
           "maisecrets command would use the default store, not the one this session's hooks use. The command did "
           "not run. In Codex, maisecrets sets the store only for status, list and audit, run exactly as "
           "bash \"{run}\" status (or status test, list, audit). For any other maisecrets command, tell the user to "
           "run it in a terminal with the same home setting as the hooks.")


def configured_home() -> str | None:
    """The home the hooks use when it is not the default one, else None. Absolute: a relative home names a folder
    from the hook's working folder, and the command may run in another one (Gate A)."""
    from . import home
    try:
        if home.HOME.resolve() == home._DEFAULT_HOME.resolve():
            return None
    except OSError:
        pass
    return os.path.abspath(str(home.HOME))


def _same_file(a: str, b: str) -> bool:
    # an absolute path only: a relative one names a file in the command's folder, not the hook's
    try:
        return os.path.isabs(a) and os.path.realpath(a) == os.path.realpath(b) and os.path.isfile(b)
    except (OSError, ValueError):
        return False


def decide(command: str, launcher: str) -> "tuple[str, str] | None":
    """("rewrite", the command with the home) for a read form of this plugin's launcher, ("deny", the reason) for any
    call of a maisecrets launcher that is no view, None when the command calls none or the home is the default one."""
    if not isinstance(command, str) or "run." not in command or not launcher.endswith("run.sh"):
        return None              # Windows (run.cmd): not covered, the old behaviour
    home = configured_home()
    if home is None:
        return None
    m = _CALL.match(command)
    if m:
        path = m.group("dq") or m.group("sq") or m.group("bare")
        words = " ".join(m.group("words").split())
        if _same_file(path, launcher) and _READS.fullmatch(words):
            return "rewrite", f"MAISECRETS_HOME={shlex.quote(home)} bash {shlex.quote(launcher)} {words}"
        if _VIEWS.fullmatch(words):
            return None
    if _ANY_CALL.search(command):
        return "deny", _REASON.format(run=launcher)
    return None
