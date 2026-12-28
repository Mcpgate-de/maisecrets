"""C21 parts C and D and the joined pass, moved out of maisecrets/ssh_consent.py (a pure move, size limit).

Part C reads a sourced file of plain settings; part D finds text that its program keeps as data and the
closed list of parts that may stand beside such a route; the joined pass classifies the text with each
backslash-newline removed. The last part (#286, #287) finds a program that the parser does not show as its
command word and a zsh function table. _why_not_read names why a remote command is not a read. ssh_consent calls
these through thin wrappers, so its import of this module stays late."""
from __future__ import annotations

import os
import re
import shlex
import stat
from typing import Callable

from .ssh_consent import (  # noqa: F401
    Call,
    Parser,
    Verdict,
    _AWK_WORD,
    _GH_RUNS,
    _HARMLESS_REDIRECT,
    _HEAD_ASSIGN,
    _LINE_JOINED,
    _RANK,
    _READ_WORDS,
    _RUN_TEXT,
    _SENSITIVE,
    _SETS_NAMES,
    _SHELLS,
    _SLEEP_MAX,
    _TEXT_SAFE_CMDS,
    _TOKEN_RE,
    _awk_fields,
    _bare_dollar,
    _base,
    _cd_dirs,
    _classify,
    _dequote,
    _dynamic_word,
    _glob_ok,
    _globs_marked,
    _has_glob,
    _hooks,
    _marks,
    _part_text,
    _plain,
    _plain_env_file,
    _quoted_newlines_kept,
    _read_only,
    _runs_its_input,
    _su_code,
    _subst_placed,
    _substituted,
    _words_read,
    _work_dir,
    _writes_of,
)


def _in_substitution(command: str, ctxs: list[str], pos: int) -> bool:
    """True when a `$(` or a backtick (a possible substitution opener) comes before pos in the unquoted heredoc body
    that holds it: bash runs a substitution when it reads the body (Gate A round 10, H2: `cat <<EOF⏎$(ssh web9 ls)⏎EOF`
    was none on origin/next too). A conservative rule: the rest of the body counts as inside, since quotes, comments
    and `case x in x)` hide a `)` from a count (Gate B round 11, R11-1); so
    `$(printf '(') ssh` asks too (codex round 11, M1, not taken)."""
    a = pos
    while a > 0 and ctxs[a - 1] == "hdx":     # the parser marks such a body hdx (it holds `$(` or a backtick)
        a -= 1
    i = a
    while i < pos:
        if command[i] == "\\":
            i += 2
            continue
        if command[i] == "`" or command.startswith("$(", i):
            return True
        i += 1
    return False


def _data_mention(command: str, ctxs: list[str], pos: int, data_part: bool) -> bool:
    """pos stands in text that no command writes or runs (#231): a quoted word of a part that only prints data
    (data_part), or the body of a heredoc whose end is sure. A quoted argument of cp, ln, rm, tee or python -c is no
    data (Gate B of #231)."""
    cx = ctxs[pos]
    if cx in ("sq", "dq"):
        return data_part
    if cx in ("hd", "hdq"):
        from .shell_commands import heredoc_is_sure
        return heredoc_is_sure(command, ctxs, pos)
    return False


# #231 D: the options whose value a program sends or keeps as text, per program
_TEXT_OPTS = {"curl": re.compile(r"--data(?:-raw|-binary|-urlencode|-ascii)?|-d|--json"),
              "gh": re.compile(r"-b|--body|-t|--title|-f|--raw-field|-F|--field"),
              "glab": re.compile(r"-m|--message|-d|--description|-t|--title|-f|--raw-field|-F|--field"),
              "git": re.compile(r"-m|--message")}


_PY_STDIN_OPTS = {"-", "-u", "-I", "-B", "-E", "-s", "-S", "-q"}


def _python(cmd: str) -> bool:
    return bool(re.fullmatch(r"python(?:3(?:\.\d+)?)?", cmd))


def _sends_stdin(sg: dict) -> bool:
    """curl or gh sends what it reads on stdin as a request body: --data @-, --input -."""
    words = sg.get("words") or []
    cmd, rest = _base(sg.get("cmd", "")), " ".join(words[1:])
    if cmd == "curl":
        return bool(re.search(r"(?:^|\s)(?:--data(?:-raw|-binary|-urlencode|-ascii)?|-d|--json)[=\s]?@-(?:\s|$)", rest))
    if cmd in ("gh", "glab") and len(words) > 1 and words[1] not in _GH_RUNS:
        return bool(re.search(r"(?:^|\s)(?:--input|--body-file|-F|--field)[=\s](?:\w+=)?@?-(?:\s|$)", rest))
    return False


def _sent_on(segs: list[dict], k: int) -> bool:
    """The part k pipes its text through text filters into curl or gh, which send it as a request body."""
    chain, j = [], k
    while j + 1 < len(segs) and segs[j + 1].get("piped"):
        j += 1
        chain.append(segs[j])
    return bool(chain) and _sends_stdin(chain[-1]) and all(
        _base(x.get("cmd", "")) in _TEXT_SAFE_CMDS | {"jq"} and not x.get("heredoc") for x in chain[:-1])


_ENV_LIMIT = 256 * 1024                      # a sourced file larger than this asks (part C)


# why a sourced file asks when no line is named: its path, a failed open or read, no regular file, its size
_ENV_WHY = {-1: "its path is no literal absolute or ~ path", -2: "this hook cannot open or read it",
            -3: "it is no regular file", -4: f"it is larger than {_ENV_LIMIT // 1024} KiB, the limit of this check",
            -5: "this hook does not read a sourced file on Windows (the shell can see another file at that path)"}


# one setting: NAME=value or export NAME=value. The value is literal: 'single quoted' (no ' inside), "double quoted"
# with no $, backtick, backslash or ", or bare with no blank, quote, $, backtick, backslash, ; & | < > ( ). A blank and
# a # after the value start a comment (as in bash). A bare carriage return asks: bash keeps it in the value
_ENV_LINE = re.compile(r"[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)=('[^']*'|\"[^\"$`\\]*\"|"
                       r"[^\s'\"$`\\;&|<>()]*)(?:[ \t]+#[^\r]*|[ \t]*)")     # #292: one way to read the blanks


def _read_env_file(word: str) -> int:
    """#231 round 2 (#225): 0 when the file a line sources holds only blank lines, comments and plain settings (see
    _ENV_LINE) of names that change neither what ssh or git run nor where they look (CRITICAL_NAME); else the number
    of the first other line, or a negative code of _ENV_WHY. The file is read at the PreToolUse: a change between the
    check and the run is an accepted limit. It opens without waiting (a FIFO) and follows a symbolic link to a regular
    file only. It never returns a value from the file. On Windows it reads nothing (ssh_files.checks_here)."""
    from . import ssh_files
    from .inert_text import CRITICAL_NAME
    if not ssh_files.checks_here():
        return -5
    path = "~/" + word[6:] if word.startswith("$HOME/") else word
    if re.search(r"[$`*?\[{\\]", path):
        return -1
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        return -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return -2
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return -3
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(_ENV_LIMIT + 1)
    except OSError:
        return -2
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > _ENV_LIMIT:
        return -4
    for n, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
        if not line.strip(" \t") or line.lstrip(" \t").startswith("#"):
            continue
        m = _ENV_LINE.fullmatch(line)
        if not m or re.fullmatch(CRITICAL_NAME, m.group(1), re.I):
            return n
    return 0


def _sourced(sg: dict) -> int | None:
    """None for a part that sources no file; else _plain_env_file of the one file it sources."""
    words = sg.get("words") or []
    if _base(sg.get("cmd", "")) not in ("source", ".") or not words:
        return None
    return _plain_env_file(words[1]) if len(words) == 2 else -1


def _source_note(segs: list[dict]) -> str:
    for sg in segs:
        n = _sourced(sg)
        if n:
            words = sg.get("words") or []
            if len(words) != 2:
                return "; the line sources a file with arguments, and this hook reads only a file sourced alone"
            return (f"; the line sources {words[1]}, and "
                    + (_ENV_WHY.get(n, "this hook cannot read it") if n < 0 else f"its line {n} is no plain setting"))
    return ""


def _line_vars(command: str, before: int, ctxs: "list[str] | None" = None) -> dict[str, str]:
    """The names a part of the line before `before` sets once to a literal (D=/tmp/x), for a write target $D/x.md.
    Only the plain shell text counts: a heredoc body or a quoted word that holds `for … D` is text (round 3 replay)."""
    if ctxs is not None:
        command = "".join(c if cx == "" else " " for c, cx in zip(command, ctxs))
    out = {}
    for m in re.finditer(r"(?:^|[;&|\n](?![^\S\n]*\n)\s*)([A-Za-z_]\w*)=([^\s;&|$`'\"()<>\\]+)(?=\s*(?:[;&|\n]|$))",
                         command[:before]):
        name = m.group(1)
        if len(re.findall(r"(?<![\w$])" + name + r"=", command)) == 1 and not re.search(
                r"\b(?:read|for|declare|typeset|local|export|unset)\b[^;&|\n]*\b" + name + r"\b", command):
            out[name] = m.group(2)
    return out


def _expand_targets(command: str, before: int, wrote: list[str], ctxs: "list[str] | None" = None) -> list[str]:
    names = _line_vars(command, before, ctxs)
    return [re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: names.get(m.group(1), m.group(0)), w) for w in wrote]


def _closed_substitutions_only(command: str, ctxs: list[str], pos: int) -> bool:
    """The plain text before the heredoc at pos holds no ((, $[, {, [, backslash or backtick, and each ( opens a $(…)
    or a subshell at the start of a command that closes before the heredoc with no << in it (#231 round 2:
    git -C $D checkout $(git rev-parse HEAD); cat >; round 3 replay: (cd "$M" && python3 -m unittest …); git commit)."""
    k = pos
    while k > 0 and ctxs[k - 1] in ("hd", "hdq", "hdx"):
        k -= 1
    plain = "".join(c if cx == "" else " " for c, cx in zip(command[:k], ctxs[:k]))
    if re.search(r"\(\(|\$\[|[{}\[\]\\`]|\r", plain):
        return False
    depth = 0
    for i, c in enumerate(plain):
        if c == "(":
            j = i                            # #292: back over the blanks, not a search of plain[:i] per (
            while j and plain[j - 1] in " \t":
                j -= 1
            if plain[i - 1:i] != "$" and plain[j - 1:j] not in ("", ";", "&", "|", "(", "\n"):
                return False
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
        elif depth and plain.startswith("<<", i):
            return False
    return depth == 0


def _inert_text(command: str, segs: list[dict], ctxs: list[str], pos: int) -> bool:
    """#231 D (field data: 13 of 25 ssh questions in one day): the text at pos is data that its program never runs: the
    body of git commit -F -, text into a text file (cat, tee, echo, printf), a request body of curl or gh, a -k test
    filter, or a Python program on stdin that only edits files. A write target is never data. Not in a line that runs
    text it gets (gh issue view 1 | sh, $_, eval, a function or alias it defines): the text can come back as code."""
    if "$_" in command or re.search(r"\w\s*\(\s*\)\s*\{|(?:^|[\s;&|(])(?:function|alias)\s", command) or any(
            _dynamic_word(command, sg) or (_base(sg.get("cmd", "")) in _SHELLS | _RUN_TEXT | {"xargs", "parallel"}
                                           or _runs_its_input(sg)) and _sourced(sg) != 0 for sg in segs):
        return False
    ctx = ctxs[pos] if pos < len(ctxs) else ""
    if ctx in ("hd", "hdq"):
        if not _hooks().heredoc_is_sure(command, ctxs, pos) and not _closed_substitutions_only(command, ctxs, pos):
            return False
        a, b = pos, pos
        while a > 0 and ctxs[a - 1] in ("hd", "hdq"):
            a -= 1
        while b < len(ctxs) and ctxs[b] in ("hd", "hdq"):
            b += 1
        body = command[a:b]
        owner = None
        for sg in segs:
            if sg.get("heredoc") and sg["start"] < a:
                owner = sg
        words = (owner.get("words") or []) if owner else []
        if owner is None or sum(w.startswith("<<") for w in words) != 1 or any("<<<" in w for w in words) \
                or owner.get("env_split") or _HEAD_ASSIGN.match(command, owner["start"]):
            return False
        if ctx == "hd" and re.search(r"[`\\]|\$\(", body):
            return False
        k, cmd = segs.index(owner), _base(owner.get("cmd", ""))
        if not _line_holds(command, segs, ctxs, k):
            return False
        piped = k + 1 < len(segs) and bool(segs[k + 1].get("piped"))
        wrote = _expand_targets(command, owner["start"], [w for w in _writes_of(command, ctxs, owner)
                                                          if not w.startswith("<<")], ctxs)     # tee FILE <<'EOF'
        base = _work_dir(command, segs, ctxs, owner["start"])
        if base is None and (wrote or _python(cmd)):           # a later part that runs a file is off the line list
            return False
        if not _python(cmd) and _inert().critical_text(body):
            return False                         # a setting in any spelling, also as a JSON key (Gate B round 5)
        if cmd == "git":
            return not piped and not wrote and _git_sub(words) == "commit" and bool(re.search(
                r"(?:^|\s)(?:-F\s*-|--file[=\s]-)(?:\s|$)", " ".join(words[1:])))
        if cmd in ("cat", "tee"):
            if piped:
                return cmd == "cat" and not wrote and _sent_on(segs, k)
            return bool(wrote) and all(_inert().text_file(w, body, base) for w in wrote)
        if _python(cmd):
            if piped or ctx == "hd" and "$" in body or not all(
                    w in _PY_STDIN_OPTS for w in words[1:] if not w.startswith("<<") and w not in wrote
                    and not re.fullmatch(r"\d?>>?|&>>?", w)) or not all(_inert().text_file(w, "", base) for w in wrote):
                return False
            ok, files = _inert().python_only_edits(body, base)
            return ok
        return False
    seg = next((sg for sg in segs if sg["start"] <= pos < sg["end"]), None)
    if seg is None or ctx not in ("sq", "dq", "") or seg.get("env_split") or _HEAD_ASSIGN.match(command, seg["start"]):
        return False
    a, b = pos, pos
    while a > seg["start"] and ctxs[a - 1] == ctx and not (ctx == "" and command[a - 1].isspace()):
        a -= 1
    while b < seg["end"] and ctxs[b] == ctx and not (ctx == "" and command[b].isspace()):
        b += 1
    if ctx and b > a and command[b - 1] == command[a - 1]:
        b -= 1                               # the closing quote carries the context of the quoted text
    value = command[a:b]
    t = a - 1 if ctx else a
    while t > seg["start"] and ctxs[t - 1] == "" and not command[t - 1].isspace():
        t -= 1
    prefix = command[t:a - 1] if ctx else ""
    if re.search(r"[`]|\$\(", value) and ctx != "sq" or ctx == "" and re.search(r"[$'\"\\]", value):
        return False
    if _inert().critical_text(value):
        return False                             # a commit message, a request body: a setting in any spelling asks
    words, cmd, k = seg.get("words") or [], _base(seg.get("cmd", "")), segs.index(seg)
    if not _line_holds(command, segs, ctxs, k):
        return False
    if cmd in ("echo", "printf", "jq"):
        if cmd == "printf" and any(w.startswith("-v") for w in words[1:]):
            return False
        wrote = _expand_targets(command, seg["start"], _writes_of(command, ctxs, seg), ctxs)
        # each argument as a line of the file, \n as printf and echo -e write it: the check of a critical setting
        text = "\n".join(words[1:]).replace("\\n", "\n")
        if wrote:
            base = _work_dir(command, segs, ctxs, seg["start"])
            return not (k + 1 < len(segs) and segs[k + 1].get("piped")) and all(
                _inert().text_file(w, text, base) for w in wrote) and base is not None
        return _sent_on(segs, k)
    before = re.search(r"(?<!\S)(\S+)\s+$", command[seg["start"]:t])     # #292: from a word start only
    opt = prefix[:-1] if prefix.endswith("=") and prefix.startswith("-") else before.group(1) if before else ""
    data = value if not prefix or prefix.startswith("-") else prefix + value
    if opt == "-k" and (_python(cmd) and re.search(r"\s-m\s+(?:unittest|pytest)\b", command[seg["start"]:t])
                        or cmd in ("pytest", "py.test")):
        return True                          # pytest and unittest match the filter, they never run it
    rule = _TEXT_OPTS.get(cmd)
    if not rule or not rule.fullmatch(opt):
        return False
    if cmd == "git":
        return _git_sub(words) == "commit"             # git takes -m as text, also "@docs …" (Gate A round 2, M2)
    if re.match(r"[\w.-]*=?@", data):
        return False                                     # curl -d @file, gh -F body=@file: a file, not this text
    return cmd == "curl" or len(words) > 1 and words[1] not in _GH_RUNS


def _git_sub_at(words: list[str]) -> int:
    """The index of git's subcommand: after the program, each `-C DIR` and `--no-pager`; any other option ends it."""
    j = 1
    while j < len(words) and (words[j] == "--no-pager" or words[j] == "-C" and j + 1 < len(words)):
        j += 1 if words[j] == "--no-pager" else 2
    return j


def _git_sub(words: list[str]) -> str:
    j = _git_sub_at(words)
    return words[j] if j < len(words) else ""


def _inert():
    from . import inert_text
    return inert_text


# the other parts that a line with a route of part D may hold: parts that cannot make, move or link a path, start a
# program from a file or reach a remote (Gate B round 6, R6-1). Each local read takes only the options on its list, in
# any position (GNU tools take an option after an operand); none of them writes a file (Gate B round 7, R7-2: uniq
# IN OUT writes OUT and file -C writes a .mgc file;
# Gate A round 7, B5: neither is here)
_N = r"\d+"


_LINE_READS = {
    "cat": r"-[benstuvAET]+",
    "head": rf"-[nqvc]+|-{_N}|-[nc]{_N}|--lines={_N}|--bytes={_N}",
    "tail": rf"-[nqvc]+|-{_N}|-[nc]{_N}|--lines={_N}|--bytes={_N}",
    "grep": r"-[EFGPivwxcLlnhHoqsrRzZaIUT]+|-[ABCm]\d*|-[ef]|--colou?r(?:=\w+)?|--(?:include|exclude|exclude-dir)=\S+",
    "ls": r"-[A-Za-z1@]+",
    "wc": r"-[lwcmL]+",
    "stat": r"-[LFlqsrx]+|-[cf]",
    "diff": r"-[uqrNyiwBbaEtTs]+|-U\d+|--brief|--recursive|--unified(?:=\d+)?",
    "cmp": r"-[slb]+",
    "md5sum": r"-[bct]+|--check",
    "sha256sum": r"-[bct]+|--check",
    "shasum": r"-[bct]+|-a|--check",
    "du": rf"-[shcakmLxH]+|-d{_N}|-d|--max-depth={_N}",
    "df": r"-[hHklPiT]+",
    "cut": r"-[dfcbs]\S*|--complement",
    "tr": r"-[dscC]+",
    "pgrep": r"-[lfaxnoiu]+",
    "pwd": r"-[LP]",
    "true": r"(?!)",
    ":": r"(?!)",
}


_LINE_READS["egrep"] = _LINE_READS["fgrep"] = _LINE_READS["grep"]


# the one option whose next word is its value, even when it starts with a dash: git commit -m/-F. Each other word
# that is no option is an operand, so no other option needs a value list (Gate B round 8, R8-1: a shared -m value
# list let `git log -m --output=FILE` pass)
_COMMIT_VALUE = r"-[qasv]*[mF]"


# echo and printf are builtins: an option counts only before the first operand (printf '%s' -x prints -x)
_LINE_PRINTS = {"echo": r"-[neE]+", "printf": r"(?!)"}


# git: the subcommands and their options; only -C DIR and --no-pager before the subcommand (_git_sub_at)
_LINE_GIT = {
    "status": r"-[sbuz]+|--short|--branch|--porcelain(?:=v\d)?|--untracked-files(?:=\w+)?|-u\w+|--ignored",
    "log": rf"--oneline|-{_N}|-n(?:{_N})?|--stat|--graph|--decorate|--all|-p|"
           rf"--(?:format|pretty|since|until|author|grep)"
           rf"(?:=.*)?|--name-only|--name-status|--no-merges|--reverse|--max-count={_N}",
    "show": r"--stat|--name-only|--name-status|--(?:format|pretty)(?:=.*)?|--oneline|-s|--no-patch|-p",
    "diff": rf"--stat|--cached|--staged|--name-only|--name-status|-U{_N}|--unified={_N}|--shortstat|--numstat|--check|"
            r"-w|--word-diff",
    "rev-parse": r"--short(?:=\d+)?|--abbrev-ref|--show-toplevel|--git-dir|--verify|-q|--quiet",
    "add": r"-[Auv]+|--all|--update|--verbose",
    "commit": r"-[qasv]*[mF]?|--(?:quiet|all|amend|no-edit|signoff|allow-empty|verbose)|--message=.*|--file=.+",
}


# the redirects a listed part may carry: output and errors to /dev/null, errors to output, input from a text file
_LINE_REDIRECT_OK = re.compile(r"(?:(?:[12&]?>\s*/dev/null|2>&1)(?=[\s<>]|&>|$)|<\s*(?P<src>[^\s<>&|;()]+))")


def _wrapped(command: str, segs: list[dict], k: int) -> bool:
    """Words before the command of part k that the parser keeps out of it: env -C DIR, nohup, exec, sudo, time …
    (Gate B round 6, R6-2). The text of the part must start with its first word."""
    words = segs[k].get("words") or []
    return bool(words) and not command[segs[k]["start"]:].lstrip().startswith(words[0])


def _options_ok(words: list[str], allowed: str, leading_only: bool = False, takes_value: str = "") -> bool:
    """Each option word is on the allowed pattern; `--` ends the options. A word after an option in takes_value is its
    value. With leading_only, the first operand ends the options (a builtin: echo, printf)."""
    rule, skip = re.compile(allowed), False
    for w in words:
        if skip:
            skip = False
            continue
        if w == "--":
            return True
        if not w.startswith("-") or w == "-":
            if leading_only:
                return True
            continue
        if not rule.fullmatch(w):
            return False
        skip = bool(takes_value) and bool(re.fullmatch(takes_value, w))
    return True


def _line_part_ok(command: str, segs: list[dict], ctxs: list[str], k: int, route: int) -> bool:
    """Whether part k may stand beside a route of part D that starts at `route` (an allow list, Gate B rounds 6 and 7):
    a literal cd or pushd (`_work_dir` follows it), `set -a` or `set +a`, before the route the source of one file of
    plain settings (part C), echo or printf with no file, git add, commit, status, diff, log, show or rev-parse with the
    options on their list, or a local read with the options on its list. An assignment asks. No program from a path
    (./cat), no wrapper word, no /dev/tcp or /dev/udp, no substitution (`$(`, `$[`, backtick, `${`) outside single
    quotes, and no redirect but >/dev/null, 2>/dev/null, &>/dev/null, 2>&1 and <FILE of a text file
    (so `<(` and `>(` ask as redirects)."""
    sg = segs[k]
    words, cmd, text = sg.get("words") or [], _base(sg.get("cmd", "")), command[sg["start"]:sg["end"]]
    live = "".join(" " if ctxs[i] == "sq" else command[i] for i in range(sg["start"], sg["end"]))
    if _wrapped(command, segs, k) or re.search(r"[`]|\$[({\[]", live) or "/dev/tcp/" in text or "/dev/udp/" in text:
        return False                             # single quotes keep `$(` as text (codex on b4f373a9, M3)
    plain = _plain(command, ctxs, sg)
    for m in _LINE_REDIRECT_OK.finditer(plain):
        if m.group("src") and not _inert()._quiet_name(m.group("src")):
            return False
    if re.search(r"[<>]", _LINE_REDIRECT_OK.sub(" ", plain)):
        return False
    if not words:
        return False                             # an assignment: it may reach a later program (Gate B round 9)
    if words[0] != cmd:
        return False                             # ./cat, /bin/ls, ../ls: a program from a path, not the listed one
    args = words[1:]
    if cmd in ("cd", "pushd"):
        return True                              # `_work_dir` reads the folder
    if cmd in ("source", "."):
        return sg["start"] < route               # part C's check above reads the file; never a file the route wrote
    if cmd == "set":
        return args in (["-a"], ["+a"])
    if cmd in _LINE_PRINTS:
        return _options_ok(args, _LINE_PRINTS[cmd], leading_only=True)
    if cmd == "git":
        j = _git_sub_at(words) - 1
        return j < len(args) and args[j] in _LINE_GIT and _options_ok(
            args[j + 1:], _LINE_GIT[args[j]], takes_value=_COMMIT_VALUE if args[j] == "commit" else "")
    return cmd in _LINE_READS and _options_ok(args, _LINE_READS[cmd])


def _in_heredoc(command: str, ctxs: list[str], sg: dict) -> bool:
    """A part that the parser made of a heredoc body or of its closing word."""
    i = sg["start"]
    return i < len(ctxs) and ctxs[i] in ("hd", "hdq") or i >= 2 and command[i - 1] == "\n" and ctxs[i - 2] in (
        "hd", "hdq")


_TARGET_ASSIGN = re.compile(r"[ \t]*([A-Za-z_]\w*)=([^\s;&|$`'\"()<>\\*?\[\]{}~!#][^\s;&|$`'\"()<>\\*?\[\]{}~!]*)"
                            r"[ \t]*(?:;|&&|\n)")       # a # inside the value is text (D=sub#1; codex round 11, M2)


_FOLDER_NAME = re.compile(r"[a-z_][a-z0-9_]*|[A-Z]")   # out, D: no name the shell or a tool may read


def _target_assignment(command: str, segs: list[dict], ctxs: list[str], j: int, k: int) -> bool:
    """Part j is `NAME=literal` that sets a folder for a write target of the route at part k (#231 field form:
    `D=sub; cat > $D/a.md <<'EOF'`). All must hold: NAME is no critical name and
    is lower case or one upper-case letter (_FOLDER_NAME; Gate A round 12, M1); the line sets it once, in a part of its
    own that runs before the route and after no && or ||; the value has no substitution, quote, glob or `$`; no `set`
    part is on the line (set -a exports); and NAME occurs only as $NAME or ${NAME} in the write targets of the route."""
    sg = segs[j]
    if sg.get("words") or sg.get("piped") or j + 1 < len(segs) and segs[j + 1].get("piped") or sg["start"] >= segs[k][
            "start"] or any(_base(x.get("cmd", "")) == "set" for x in segs):
        return False
    m = _TARGET_ASSIGN.match(command, sg["start"])
    if not m or command[:sg["start"]].rstrip(" \t")[-1:] not in ("", ";", "\n"):
        return False
    name = m.group(1)
    if _inert().sets_critical(f"{name}={m.group(2)}") or not _FOLDER_NAME.fullmatch(name):
        return False                             # TMPDIR, SHLVL, DIR …: the shell or a tool may read them
    between = "".join(c if cx == "" else " " for c, cx in zip(command[m.end():segs[k]["start"]],
                                                              ctxs[m.end():segs[k]["start"]]))
    if re.search(r"[)}]", between):
        return False                             # (D=x); route: the subshell ends and D is gone
    word = r"(?<!\w)" + name + r"(?!\w)"
    targets = _writes_of(command, ctxs, segs[k])
    used = sum(len(re.findall(r"\$" + name + r"(?!\w)|\$\{" + name + r"\}", w)) for w in targets)
    return (used > 0                             # a second NAME=, NAME+= or export NAME is a use outside the targets
            and all(len(re.findall(word, w)) == len(re.findall(r"\$" + name + r"(?!\w)|\$\{" + name + r"\}", w))
                    for w in targets)
            and len(re.findall(word, command)) == 1 + used)


def _line_holds(command: str, segs: list[dict], ctxs: list[str], k: int) -> bool:
    """Every part of the line other than the route at part k (and the parts it pipes into, which the route checks)
    is on the list of `_line_part_ok` (Gate B round 6, R6-1)."""
    own = {k}
    while max(own) + 1 < len(segs) and segs[max(own) + 1].get("piped"):
        own.add(max(own) + 1)
    route = segs[k]["start"]
    return not _wrapped(command, segs, k) and all(j in own or _in_heredoc(command, ctxs, sg)
                                                  or _line_part_ok(command, segs, ctxs, j, route)
                                                  or _target_assignment(command, segs, ctxs, j, k)
                                                  for j, sg in enumerate(segs))


def _with_joined(command: str, parse: Parser, quiet_path: "Callable[[str], bool] | None") -> Verdict:
    """The verdict of the text, and of the text with each backslash-newline removed (_joined) when that one has a
    different kind, or a call with a different tool, host (with user and port) or kind (`ssh web1\\<newline>9`
    connects to web19; Gate A round 11, H1), or holds more ssh-family words (`python3 -c '…"ss\\<newline>h …"'`, code
    no rule reads): then the command asks (codex on b4f373a9, M5; Gate B round 10, R10-1), unless it asks already
    for the same hosts. Both texts pass the length limit."""
    verdict = _classify(command, parse, quiet_path)
    joined = _joined(command)
    if joined == command:
        return verdict
    if len(_TOKEN_RE.findall(joined)) > len(_TOKEN_RE.findall(command)) and _RANK[verdict.kind] < _RANK["unknown"]:
        return Verdict("unknown", [Call("ssh", "", "unknown", _GLUED_WHY)], _GLUED_WHY)   # a word joins into ssh
    other = _classify(joined, parse, quiet_path)
    if other.kind == verdict.kind and [(c.tool, c.host, c.kind) for c in other.calls] == [
            (c.tool, c.host, c.kind) for c in verdict.calls]:
        return verdict                           # the same calls: hosts with user and port, kinds (Gate A round 11, H1)
    if verdict.kind in ("write", "unknown") and verdict.hosts == other.hosts and _RANK[other.kind] <= _RANK[
            verdict.kind]:
        return verdict                           # it asks already, for the same hosts
    kind = "deny" if "deny" in (other.kind, verdict.kind) else "unknown"
    return Verdict(kind, [Call("ssh", "", kind, _GLUED_WHY)] + other.calls, _GLUED_WHY)


_GLUED_WHY = ("with each backslash and line break removed (conservative: the hook joins also where bash does not), "
              "the command starts another ssh call, host or kind")


_CONTINUED = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")


def _joined(command: str) -> str:
    """The text with each backslash-newline removed, in every context (Gate B round 10, R10-1). Bash removes the pair
    outside single quotes and joins the word (`ss\\<newline>h` is ssh); a later shell does it in the text it gets
    (`bash -c '…'`, `eval`, a heredoc into sh, a file it runs). A conservative pass: it also joins in single quotes
    and in comments, where bash does not. An even total number of consecutive backslashes keeps the newline."""
    return _CONTINUED.sub(lambda m: m.group(1), command) if "\\\n" in command else command


def _runs_args(code: str) -> bool:
    """The code of bash -c runs its arguments: "$@", or $1 as a command word (bash -c 'exec "$1"' _ ssh …). The text
    has one blank per run of blanks first: from each line break of a long run the search scanned the rest (#297)."""
    flat = re.sub(r"\s+", lambda m: "\n" if "\n" in m.group() else " ", code)
    return bool(re.search(r"\$\{?[@*]", flat) or _RUNS_ARG.search(flat))


_RUNS_ARG = re.compile(r"(?:^|[;&|(\n]|\b(?:exec|then|do|else|time|nohup|sudo|env|command))\s*\"?\$\{?[0-9]")


def _deny_lines(text: str) -> str | None:
    """_deny_hit for the airbag _deep (#289 round 4): the patterns of _DENY_NEEDS run on parts of the text that are
    linear in total. On the joined line, a long line of mkfs words and a device after a `;` took 20 ms at 8 KB: each
    word scanned the rest of its command. The dd pattern itself still scans its line from each dd word (#292)."""
    from .ssh_consent import _DENY, _DENY_NEEDS
    for name, rx in _DENY:
        need = _DENY_NEEDS.get(name)
        if need is None and rx.search(text) or need and any(map(rx.search, _deny_parts(text, need))):
            return name
    return None


def _deny_parts(text: str, need: str):
    """The texts where a pattern of _DENY_NEEDS can match. Its match has no ; | & and a line break only after its
    command word: so each line up to its last `need` (7 characters more keep the look-ahead of dd), and the last
    word of a line with the next line. Each word then finds its device or stops at the end of its line."""
    keep = len(need) + 7
    for part in re.split(r"[;|&]", text) if need in text else ():
        lines = part.split("\n")
        for i, line in enumerate(lines):
            if (cut := line.rfind(need)) >= 0:
                yield line[:cut + keep]
            if i + 1 < len(lines) and (cut := lines[i + 1].rfind(need)) >= 0:
                word = _LAST_WORD.search(line)
                yield line[word.start() if word else 0:] + "\n" + lines[i + 1][:cut + keep]


_LAST_WORD = re.compile(r"[\s(`=][^\s(`=]*$")


# #286: a program word the parser does not show as its command word: "$C" beside a quoted "$(…)" (the parser keeps
# its masked words when the real words do not split, so the word reads "QQQ), and the program of xargs, parallel,
# find -exec and of a launcher there (env, sudo, timeout …). Each part is read once; every ssh word of a line asks
# again about every part, so the answers stay per part (Gate A and B round 2: a rescan per word was cubic).
# A launcher: its options with a value, its words before the program
_WRAP = {"env": ({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}, 0),
         "genv": ({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}, 0),
         "sudo": ({"-u", "-g", "-h", "-p", "-C", "-U", "-T", "-r", "-t", "-D", "--user", "--group", "--host"}, 0),
         "doas": ({"-u", "-C"}, 0), "timeout": ({"-s", "--signal", "-k", "--kill-after"}, 1),
         "gtimeout": ({"-s", "--signal", "-k", "--kill-after"}, 1), "nice": ({"-n", "--adjustment"}, 0),
         "ionice": ({"-c", "-n", "-p", "--class", "--classdata"}, 0), "stdbuf": ({"-i", "-o", "-e"}, 0),
         "exec": ({"-a"}, 0), "time": ({"-f", "-o", "--format", "--output"}, 0), "caffeinate": ({"-t", "-w"}, 0),
         "command": (set(), 0), "builtin": (set(), 0), "nohup": (set(), 0), "chronic": (set(), 0),
         "setsid": (set(), 0), "chrt": (set(), 1), "taskset": (set(), 1), "flock": ({"-w", "-E", "--timeout"}, 1),
         "watch": ({"-n", "--interval", "-d"}, 0), "unbuffer": (set(), 0)}
_XARGS_VALUED = {"-I", "-n", "-L", "-P", "-d", "-E", "-s", "-a", "-j", "-S", "-R", "--delimiter", "--max-args",
                 "--max-lines", "--max-procs", "--arg-file", "--eof", "--max-chars", "--process-slot-var", "--jobs",
                 "--sshlogin", "--joblog", "--results", "--colsep", "--timeout", "--delay", "--tagstring", "--halt",
                 "--env", "--workdir", "--wd", "--basefile", "--bf", "--return", "--transferfile", "--tf",
                 "--sshloginfile", "--slf", "--memfree", "--load", "--nice", "--retries", "-N"}
_FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}
_BODY = ("hd", "hdq", "hdx")            # the parser's contexts of a heredoc body
_PART_SEEN: dict = {}                   # id of a part: (part, ctxs, command, [spans, hidden program or None])


def _part_info(command: str, sg: dict, ctxs: list[str]) -> list:
    got = _PART_SEEN.get(id(sg))
    if got and got[0] is sg and got[1] is ctxs and got[2] is command:
        return got[3]
    info = [_word_spans(command, sg, ctxs), None]
    if len(_PART_SEEN) > 128:
        _PART_SEEN.clear()
    _PART_SEEN[id(sg)] = (sg, ctxs, command, info)
    return info


def _word_spans(command: str, sg: dict, ctxs: list[str]) -> "list[tuple[int, int] | None]":
    """Where each of the parser's words of the part stands in the text: the masked tokens when the parser kept them
    (split also at a quoted newline, as the masked text keeps it), else the tokens whose quotes removed give the
    word; None for each word when neither fits (a joined line: the joined pass reads it, _with_joined)."""
    words = sg.get("words") or []
    a, b = sg["start"], sg["end"]
    for nl in (True, False):
        toks, start = [], None
        for i in range(a, b):
            ch = command[i]
            if ch.isspace() and (ctxs[i] == "" or nl and ch == "\n"):
                if start is not None:
                    toks.append((start, i))
                    start = None
            elif start is None:
                start = i
        if start is not None:
            toks.append((start, b))
        off = len(toks) - len(words)
        if off < 0:
            continue
        toks = toks[off:]
        if nl and all("".join(c if ctxs[j] == "" else "Q" for j, c in enumerate(command[s:e], s)) == w
                      for (s, e), w in zip(toks, words)):
            return toks
        if not nl and all(_dequote(command[s:e]) == _dequote(w) for (s, e), w in zip(toks, words)):
            return toks
    return [None] * len(words)


def _expands_at(command: str, ctxs: list[str], s: int) -> bool:
    """The word at s, read on past a $(…) whose parenthesis ended the part (at most 512 characters): its program name,
    after the last / outside $(…), double quotes skipped, starts with $ or a backtick. So "$C" and "$(which x)" do;
    "$(pwd)/x.sh", "$HOME/bin/tool" and '$tool' do not."""
    depth, ticks, last, i, end = 0, False, s - 1, s, min(len(command), s + 512)
    while i < end:
        ch, cx = command[i], ctxs[i]
        if cx == "" and not ticks and not depth and (ch.isspace() or ch in ";&|<>)"):
            break
        if cx in ("", "dq"):
            if ch == "`" and command[i - 1:i] != "\\":
                ticks = not ticks
            elif ch == "(" and (depth or command[i - 1:i] == "$"):
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
        if ch == "/" and not depth and not ticks:
            last = i
        i += 1
    k = last + 1
    while k < i and command[k] == '"':
        k += 1
    return k < i and command[k] in "$`"


def _cluster(w: str, valued: set) -> "tuple[str, bool]":
    """An option word as getopt reads it: the option that takes a value (or the word), and whether the value is glued
    on. -iu takes the next word for -u; -uroot holds it (#288)."""
    if w.startswith("--"):
        return w.split("=", 1)[0], "=" in w
    at = next((i for i in range(1, len(w)) if "-" + w[i] in valued), 0)
    return ("-" + w[at], at + 1 < len(w)) if at else (w, False)


def _launched_at(words: list[str], k: int, plain: Callable, memo: dict, getopt: bool = False,
                 splits: "set | None" = None) -> int:
    """The program after the launchers that start at k: env -u X sudo -u u timeout 5 "$C" gives the index of "$C".
    memo keeps the answer per launcher of the part: walks from each -exec overlap (env -u takes the next -exec as its
    value), and each launcher is walked once (Codex, final gate B1: quadratic). getopt (#288): an option cluster takes a
    value as getopt reads it (sudo -iu root), and env -S gives the word that holds its command line."""
    path = []
    while True:                                # each launcher moves k on by one word at least
        if k in memo or not 0 <= k < len(words) or _base(plain(k)) not in _WRAP:
            end = memo.get(k, k)
            for p in path:
                memo[p] = end
            return end
        path.append(k)
        name = _base(plain(k))
        valued, before = _WRAP[name]
        k += 1
        while k < len(words):
            w = plain(k)
            if w == "--":
                k += 1
                break
            if w.startswith("-") and len(w) > 1 and getopt:
                opt, glued = _cluster(w, valued)
                if name in ("env", "genv") and opt in ("-S", "--split-string"):
                    k += 0 if glued else 1
                    if splits is not None:
                        splits.add(k)         # the word that holds the command line of env -S
                    break
                k += 2 if opt in valued and not glued else 1
            elif w.startswith("-") and len(w) > 1:
                k += 2 if w in valued else 1
            elif name in ("env", "genv", "sudo", "doas") and re.match(r"[A-Za-z_]\w*=", w):
                k += 1
            else:
                break
        k += before


def _hidden_program(command: str, sg: dict, ctxs: list[str]) -> bool:
    """The part starts a program built at run time that its parser command word does not show (#286)."""
    info = _part_info(command, sg, ctxs)
    if info[1] is not None:
        return info[1]
    words, spans = sg.get("words") or [], info[0]
    if spans and spans[0] and ctxs[spans[0][0]] in _BODY:
        info[1] = False                       # heredoc text: the rules of heredocs read it
        return False
    # #288: the words before the parser's command word (wrappers it stripped, all of an env -S part), as written
    pre = _plain_tokens(command, ctxs, sg["start"], spans[0][0] if spans and spans[0] else sg["end"]) \
        if not words or spans[0] else []
    spans = pre + spans
    words = [_dequote(command[a:b]) for a, b in pre] + words

    def plain(j: int) -> str:                 # a masked word as written, its quotes removed
        return _dequote(command[spans[j][0]:spans[j][1]]) if "Q" in words[j] and spans[j] else words[j]

    n = len(pre)
    starts = [n] if len(words) > n else []
    name = _base(plain(n)) if len(words) > n else ""
    if name in ("xargs", "parallel"):
        k = n + 1
        while k < len(words) and (plain(k).startswith("-") or plain(k).isdigit() or plain(k) in ("{}", ":::")):
            k += 2 if plain(k) in _XARGS_VALUED else 1
        starts.append(k)
    if len(words) > n and (name == "find" or plain(n).startswith("-")):      # the parser starts a new part after \;
        starts += [j + 1 for j in range(n, len(words) - 1) if plain(j) in _FIND_RUNS]
    memo: dict = {}
    at = [_launched_at(words, k, plain, memo) for k in starts]
    first = next((j for j in range(n) if _base(words[j]) in _WRAP), -1)
    walks: dict = {}                          # #288: each launcher read with option clusters and env -S
    splits: set = set()
    more = [_launched_at(words, k, plain, walks, True, splits) for k in starts + [first] if k >= 0]

    def expands(j: int, glue: bool) -> bool:
        if not spans[j]:
            return words[j].lstrip('"').startswith(("$", "`"))
        return _expands_at(command, ctxs, spans[j][0] + (_split_glue(command, spans[j]) if glue else 0))

    info[1] = any(expands(j, False) for j in at if 0 <= j < len(words)) or any(
        expands(j, j in splits) for j in more if 0 <= j < len(words))
    return info[1]


_GLUED_SPLIT = re.compile(r"""["']?(?:-[A-Za-z]*S|--split-string=)""")


def _split_glue(command: str, span: "tuple[int, int]") -> int:
    """Where the command line of env -S"$C x" starts in its word (0 for any other word)."""
    m = _GLUED_SPLIT.match(command, span[0], span[1])
    return m.end() - span[0] if m and m.end() < span[1] else 0


def _plain_tokens(command: str, ctxs: list[str], a: int, b: int) -> "list[tuple[int, int]]":
    """The words of command[a:b], cut at whitespace outside quotes."""
    out, start = [], None
    for i in range(a, b):
        if command[i].isspace() and ctxs[i] == "":
            if start is not None:
                out.append((start, i))
            start = None
        elif start is None:
            start = i
    return out + [(start, b)] if start is not None else out


def _written_word(command: str, sg: dict, ctxs: list[str], k: int) -> str:
    """The parser's word k of the part as written, its quotes removed: \\ssh and "ssh" read ssh."""
    span = _part_info(command, sg, ctxs)[0][k]
    return _dequote(command[span[0]:span[1]]) if span else (sg.get("words") or [""])[k]


_RUNS_TEXT_LAST: dict = {}       # "last": (segs, ctxs, command, answer)


def _runs_text_parts(command: str, segs: list[dict], ctxs: list[str]) -> "tuple[bool, ...]":
    """For each part: its command word is built at run time (_dynamic_word with ctxs), or it is eval or fc."""
    last = _RUNS_TEXT_LAST.get("last")
    if last and last[0] is segs and last[1] is ctxs and last[2] is command:
        return last[3]
    out = tuple(_dynamic_word(command, sg, ctxs) or _base(sg.get("cmd", "")) in {"eval", "fc"} for sg in segs)
    _RUNS_TEXT_LAST["last"] = (segs, ctxs, command, out)
    return out


# #287: zsh defines a function or an alias through these tables: functions[ls]='…', functions+=( ls '…' ),
# ${functions[ls]::=…}, functions[${a[1]}]=…, read in the plain text (a quoted name is text); and a table name as an
# argument of a builtin that sets names (typeset -g "functions[ls]=…", set -A functions …, read -A functions)
_TABLES = r"(?:dis_)?(?:functions|aliases|galiases|saliases)"
_ZSH_TABLE = re.compile(r"(?:^|[\s;&|(){}])" + _TABLES + r"(?:\[(?:[^\[\]\n]|\[[^\[\]\n]*\])*\])?(?:\+|::?)?=")
_TABLE_WORD = re.compile(_TABLES + r"(?:\[.*\])?(?:\+?=.*)?", re.S)
_ZSH_LAST: dict = {}             # "last": (ctxs, command, answer)


def _zsh_table(command: str, ctxs: list[str], segs: list[dict]) -> bool:
    last = _ZSH_LAST.get("last")
    if last and last[0] is ctxs and last[1] is command:
        return last[2]
    hit = False
    if re.search(_TABLES, command):
        hit = bool(_ZSH_TABLE.search(command) and _ZSH_TABLE.search(
            "".join(ch if cx == "" else " " for ch, cx in zip(command, ctxs)))) or any(
            _base(sg.get("cmd", "")) in _SETS_NAMES | {"set"} and any(
                _TABLE_WORD.fullmatch(_written_word(command, sg, ctxs, k))
                for k in range(1, len(sg.get("words") or []))) for sg in segs)
    _ZSH_LAST["last"] = (ctxs, command, hit)
    return hit


_PLAIN_WORD = re.compile(r"[A-Za-z0-9._-]{1,32}")


def _why_not_read(remote: str, parse: Parser, tty: bool = False, local_dollar: bool = False,
                  root: bool = False, depth: int = 0) -> str:
    """The first reason _read_only gives no: for the person who approves, so the question names what to look at. The
    same checks in the same order; a command word that is no plain name is not shown."""
    if _AWK_WORD in remote:
        return f"the word {_AWK_WORD} (the hook's own stand-in for awk print)"
    if "\r" in remote:
        return "a carriage return (a CRLF line end; the remote shell keeps it in the word)"
    if _LINE_JOINED.search(remote):
        return "a backslash at the end of a line (the remote shell joins the two lines into one command)"
    substituted, why = _substituted(remote, parse, tty, local_dollar, root, depth)
    if substituted is None:
        return why
    remote = _awk_fields(_HARMLESS_REDIRECT.sub("", substituted), parse, local_dollar)
    segs, ctxs = _quoted_newlines_kept(parse, calls_only=False)(remote)
    unquoted = _marks(remote, segs, ctxs)
    if "$" in unquoted or "`" in remote or _bare_dollar(remote, ctxs):
        return "it uses $ or a backtick (a variable, or a command inside it)"
    if "<<" in unquoted:
        return "a heredoc or here-string (<<) in the remote command"
    marks = [c for c in "><()&[]{}~" if c in unquoted]
    if marks:
        return f"{' '.join(marks)} outside quotes (a redirect, a subshell, a pattern or a home path)"
    remote = _globs_marked(remote, unquoted)
    texts = [_part_text(remote, sg, ctxs) for sg in segs]
    if None in texts:
        return "a comment that does not follow a blank or holds a mark (csh and bash may read it in different ways)"
    try:
        words_of = [shlex.split(t or "") for t in texts]
    except ValueError:
        return "its quotes cannot be read"
    if not any(words_of):
        return "it has no command the hook can read"
    for sg, text, words, cwd in zip(segs, texts, words_of, _cd_dirs(remote, segs, words_of)):
        if not words:
            continue
        if not _subst_placed(words):
            return ("it uses $ or a backtick outside the arguments of echo (the output of a substitution would be a "
                    "command, a path or an option)")
        if any(_has_glob(w) for w in words) and (root or words[0] in ("sudo", "su", "doas")
                                                 or not all(_glob_ok(w) for w in words if _has_glob(w))):
            return ("* or ? outside quotes as root, or in another form than *.log, *.gz, *.log.gz at the end of a "
                    "literal absolute path or STEM* below /var/log, or where it can reach a sensitive name")
        code = None if root else _su_code(words, tty)
        if code is not None and "\\" in (text or ""):
            return "a backslash in the call of su -c"
        if code is None and any("\n" in w for w in words):
            return "a newline inside a quoted word (a csh or tcsh login shell runs the next line as a command)"
        if code is not None:
            if not _read_only(code, parse, False, local_dollar, root=True):
                return "in the code of su -c: " + _why_not_read(code, parse, False, local_dollar, root=True)
            continue
        plain_sudo = words[:1] == ["sudo"] and words[1:2] != ["-n"]
        if plain_sudo and tty and _words_read(words, bool(sg.get("piped"))):
            # only when the terminal is the one reason: a write or a sensitive path names its own (Gate B)
            return "sudo over ssh -t or -tt (with a terminal it can wait for a password until the call times out)"
        cmd = words[2] if words[:2] == ["sudo", "-n"] and len(words) > 2 else \
            words[1] if plain_sudo and len(words) > 1 else (words[0] if words else "")
        name = "awk" if cmd == _AWK_WORD else cmd if _PLAIN_WORD.fullmatch(cmd) else "a command"
        if cmd == "sudo" or cmd.startswith("-"):
            return "sudo with an option other than -n, or sudo twice"
        if _words_read(words, bool(sg.get("piped")), root=root, tty=tty, cwd=cwd):
            continue                         # #231: also a program with only its version option, off _READ_WORDS
        if not words or cmd not in _READ_WORDS:
            return name
        sensitive = next((w for w in words[1:] if w.startswith("/") and _SENSITIVE.search(w)), None)
        if cmd in ("awk", "gawk", "mawk", "sqlite3") and sensitive:
            return f"{name} of a sensitive path ({sensitive})"         # #231: the path, not the program, asks
        return _MODE_WHY.get("awk" if cmd in ("gawk", "mawk") else cmd, f"{name} with this option or path")
    return "the read list does not cover it"


# #141: the reason of a new read form that is not a read, named by its cause
_MODE_WHY = {"date": "date with an option or operand outside the display forms (one can set the clock or read a file)",
             "sleep": f"sleep longer than {_SLEEP_MAX} s or not one number",
             "true": "true with an operand or an option", "which": "which with an option, a path or no name",
             "command": "command without -v NAME (it runs the program)",
             "test": "test with more than one file test, or a path that is not literal or is sensitive",
             "dmesg": "dmesg with an operand, or an option that clears, sets the console, follows or reads a file, or "
                      "-H without -P",
             "printf": "printf with an option or a conversion other than %s (a number is evaluated, -v sets a name)",
             ":": ": with an operand (the shell expands it)",
             "set": "set with another option or an operand (fish lists or erases variables with it)",
             "[": "[ with more than one file test, a path that is not literal or is sensitive, or ] not last",
             "last": "last with -f, another option, or an operand that is no name",
             # #231
             "awk": "awk with an option other than -F, or a program that reads another file or the environment, "
                    "runs a command, or holds |, >>, or > in a statement with print or printf or next to a regex",
             "sqlite3": "sqlite3 with an option other than -readonly, without a read-only open or one SQL text, or "
                        "with a statement other than SELECT, a comment, or a function or table outside the plain "
                        "scalar and aggregate functions"}


_OPEN_QUOTE = {q: re.compile(q + r"((?:[^" + q + r"\\]|\\.)*)") for q in "\"'"}


def _quoted_strings(text: str) -> "list[tuple[str, str]]":
    """re.findall(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'', text) in linear time (#292: the search scanned the
    rest again from each quote that has no end, 0.6 s at 8 KB). Each later quote of its kind before the point where
    that scan stopped is escaped in it, so it fails the same way, and the search skips it."""
    out, k, ends = [], 0, {'"': 0, "'": 0}
    while k < len(text):
        q = text[k]
        if q in ends and k >= ends[q]:
            m = _OPEN_QUOTE[q].match(text, k)
            if text[m.end():m.end() + 1] == q:
                out.append((m.group(1), "") if q == '"' else ("", m.group(1)))
                k = m.end() + 1
                continue
            ends[q] = m.end()
        k += 1
    return out
