"""#55: Codex's default shell environment policy removes every variable whose name holds SECRET from the environment
of a command it runs, MAISECRETS_HOME too. The hooks keep it, so a maisecrets command the agent runs in Codex would use
the default store while the hooks use the configured one. With a configured home, the Bash hook in Codex puts the home
into the inspection commands status, status all, status test, list and audit (list also drops expired values, as it
always does) and allows them; a maisecrets command that changes something is refused there, because it would act on
the wrong store. The other views (settings, rules, terms, ner, guard status) run as before, with the command's own
environment. Nothing changes for Claude Code, with the default home, or on Windows (run.cmd)."""
from __future__ import annotations

import os
import shlex

from .lazy_regex import LazyRx

# the inspection forms; a count as the CLI takes it (a positive integer, int() of the word)
_COUNT = r"(?: 0*[1-9][0-9]{0,5})?"
_READS = LazyRx(r"status(?: all| test)?|list(?: uses" + _COUNT + r")?|audit" + _COUNT)
# the other views, which change nothing: they run as before (the decision of #55 names the forms above). The CLI
# words, as prompt_commands.run_plan gives them (the prompt `term` is the CLI word `terms`)
_VIEWS = LazyRx(r"rules|terms|settings|ner(?: all)?|guard(?: status)?")
# the whole command: bash, the launcher (quoted or bare, no expansion), then plain words
_CALL = LazyRx(r"\A\s*bash[ \t]+(?:\"(?P<dq>[^\"\n$`\\]+)\"|'(?P<sq>[^'\n]+)'|(?P<bare>[^\s\"'$`\\;&|<>(){}*?\[\]]+))"
               r"(?P<words>(?:[ \t]+[A-Za-z0-9]+)*)[ \t]*\Z")
# a call of any maisecrets launcher with a word after it, at a place where a command starts; a quoted path may hold
# spaces (Application Support, a checkout folder with a space)
_ANY_CALL = LazyRx(r"(?:\A|[;&|(\n`]|\$\()\s*(?:(?:bash|sh)\s+)?"
                   r"(?:\"(?P<dq>[^\"\n]*hooks/run\.(?:sh|cmd))\"|'(?P<sq>[^'\n]*hooks/run\.(?:sh|cmd))'"
                   r"|(?P<bare>[^\s\"';&|<>]*hooks/run\.(?:sh|cmd)))"
                   r"[ \t]+[^\s;&|]")

# the other settings of the store that the CLI reads from its environment: a key file outside the home, the locale
_CARRIED = ("MAISECRETS_KEY_FILE", "MAISECRETS_LOCALE")

_REASON = ("maisecrets: Codex's default shell environment policy removes every variable whose name holds SECRET from a "
           "command's environment, so this maisecrets command would use the default store, not the one this "
           "session's hooks use. The command did not run. In Codex, maisecrets sets the store only for status, list "
           "and audit, run exactly as bash \"{run}\" status (or status test, list, audit). For any other maisecrets "
           "command, tell the user to run it in a terminal with the same home setting as the hooks.")


def configured_home() -> str | None:
    """The home the hooks use when it is not the default one, else None. Absolute, with each part as the hooks walk
    it: a relative home names a folder from the hook's working folder, and the command may run in another one; a
    lexical `..` after a linked folder would name another folder (Gate A, rounds 1 and 2)."""
    from . import home
    try:
        if home.HOME.resolve() == home._DEFAULT_HOME.resolve():
            return None
    except OSError:
        pass
    return str(home.HOME.absolute())


def _is_launcher(path: str, launcher: str) -> bool:
    """Whether `path` names a maisecrets launcher: this plugin's, or the hooks/run.sh of another maisecrets copy (its
    folder holds dispatch.py beside a maisecrets package). Another project's hooks/run.sh is none (Gate B of #55)."""
    try:
        real = os.path.realpath(path)
        if real == os.path.realpath(launcher):
            return True
        folder = os.path.dirname(real)
        return (os.path.isfile(os.path.join(folder, "dispatch.py"))
                and os.path.isfile(os.path.join(os.path.dirname(folder), "maisecrets", "__init__.py")))
    except (OSError, ValueError):
        return False


def _calls_a_launcher(command: str, launcher: str) -> bool:
    """A call of a maisecrets launcher with a word after it, where a command starts: not inside quotes or a comment,
    where it is text for another command (a commit message, a grep pattern)."""
    from .shell_commands import _shell_contexts
    ctx = None
    for m in _ANY_CALL.finditer(command):
        ctx = ctx or _shell_contexts(command)
        at = m.start("dq") - 1 if m.group("dq") else m.start("sq") - 1 if m.group("sq") else m.start("bare")
        if ctx[at] not in ("", "backtick"):
            continue
        if _is_launcher(m.group("dq") or m.group("sq") or m.group("bare"), launcher):
            return True
    return False


def _same_file(a: str, b: str) -> bool:
    # an absolute path only: a relative one names a file in the command's folder, not the hook's
    try:
        return os.path.isabs(a) and os.path.realpath(a) == os.path.realpath(b) and os.path.isfile(b)
    except (OSError, ValueError):
        return False


def decide(command: str, launcher: str) -> "tuple[str, str] | None":
    """("rewrite", the command with the home) for an inspection form of this plugin's launcher, ("deny", the reason)
    for any call of a maisecrets launcher that is no view, None when the command calls none, the home is the default
    one, or the launcher is run.cmd."""
    if not isinstance(command, str) or "run." not in command or not launcher.endswith("run.sh"):
        return None              # Windows (run.cmd): not covered, the old behaviour
    home = configured_home()
    if home is None:
        return None
    refused = ("deny", _REASON.format(run=launcher))
    m = _CALL.match(command)
    if m:
        path = m.group("dq") or m.group("sq") or m.group("bare")
        words = " ".join(m.group("words").split())
        if _same_file(path, launcher) and _READS.fullmatch(words):
            # Codex drops these too (their names hold SECRET); the CLI reads them as the hooks do (Gate B of #55)
            carried = "".join(f"{name}={shlex.quote(os.environ[name])} " for name in _CARRIED if os.environ.get(name))
            return "rewrite", f"MAISECRETS_HOME={shlex.quote(home)} {carried}bash {shlex.quote(launcher)} {words}"
        if _VIEWS.fullmatch(words):
            return None
    if _calls_a_launcher(command, launcher):
        return refused
    return None
