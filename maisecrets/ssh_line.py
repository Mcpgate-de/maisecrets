"""C21 parts C and D and the joined pass, moved out of maisecrets/ssh_consent.py (a pure move, size limit).

Part C reads a sourced file of plain settings; part D finds text that its program keeps as data and the
closed list of parts that may stand beside such a route; the joined pass classifies the text with each
backslash-newline removed. The last part (#286, #287) finds a program that the parser does not show as its
command word and a zsh function table. _why_not_read names why a remote command is not a read; _copy_call
reads the hosts of a copy call. ssh_consent calls these through thin wrappers, so its import of this module
stays late."""
from __future__ import annotations

import bisect
import os
import re
import shlex
import stat
from collections import Counter
from typing import Callable

from .ssh_consent import (  # noqa: F401
    SSH_CMDS,
    Call,
    Parser,
    Verdict,
    _ALIAS_RE,
    _AWK_WORD,
    _FIND_EXEC,
    _FIND_LAUNCHERS,
    _FIND_WORK,
    _GH_RUNS,
    _HARMLESS_REDIRECT,
    _HEAD_ASSIGN,
    _LAUNCHERS,
    _LINE_JOINED,
    _NESTED,
    _PerPass,
    _VIEW,
    _RANK,
    _READ_WORDS,
    _RUN_TEXT,
    _SENSITIVE,
    _SETS_NAMES,
    _SHELLS,
    _SLEEP_MAX,
    _STARTUP_FILE,
    _TEXT_SAFE_CMDS,
    _TOKEN_RE,
    _awk_fields,
    _bare_dollar,
    _base,
    _cd_dirs,
    _classify,
    classify,
    _dequote,
    _dynamic_word,
    _first_word,
    _free,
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
)


def _in_substitution(command: str, ctxs: list[str], pos: int) -> bool:
    """True when a `$(` or a backtick (a possible substitution opener) comes before pos in the unquoted heredoc body
    that holds it: bash runs a substitution when it reads the body (Gate A round 10, H2: `cat <<EOF⏎$(ssh web9 ls)⏎EOF`
    was none on origin/next too). A conservative rule: the rest of the body counts as inside, since quotes, comments
    and `case x in x)` hide a `)` from a count (Gate B round 11, R11-1); so
    `$(printf '(') ssh` asks too (codex round 11, M1, not taken). The parser marks such a body hdx (it holds `$(` or a
    backtick); the scan from its start is read once per body (#298), so pos only compares with its first opener."""
    return _first_opener(command, ctxs, pos) < pos


def _data_mention(command: str, ctxs: list[str], pos: int, data_part: bool) -> bool:
    """pos stands in text that no command writes or runs (#231): a quoted word of a part that only prints data
    (data_part), or the body of a heredoc whose end is sure. A quoted argument of cp, ln, rm, tee or python -c is no
    data (Gate B of #231)."""
    cx = ctxs[pos]
    if cx in ("sq", "dq"):
        return data_part
    if cx in ("hd", "hdq"):
        return _is_sure(command, ctxs, pos, "hd")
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


def _sent_on(command: str, ctxs: list[str], segs: list[dict], k: int) -> bool:
    """The part k pipes its text through text filters into curl or gh, which send it as a request body. From the
    pipe ends and the first part from each offset on that is no filter, once per line (round 2 of #298)."""
    end = _pipe_end(command, ctxs, segs, k)
    t = _tables(command, ctxs, segs)
    if "no_filter" not in t:
        nxt = [len(segs)] * (len(segs) + 1)
        for i in range(len(segs) - 1, -1, -1):
            x = segs[i]
            nxt[i] = nxt[i + 1] if _base(x.get("cmd", "")) in _TEXT_SAFE_CMDS | {"jq"} and not x.get("heredoc") else i
        t["no_filter"] = nxt
    return end > k and _sends_stdin(segs[end]) and t["no_filter"][k + 1] >= end


def _pipe_end(command: str, ctxs: list[str], segs: list[dict], k: int) -> int:
    """The last part of the pipe chain from part k: k, then each next part that is piped."""
    _pipe_facts(command, ctxs, segs, k)
    return _tables(command, ctxs, segs)["pipes"][1][k]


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
    try:
        path = os.path.expanduser(path)
    except ValueError:                       # a NUL or a lone surrogate in a ~user name
        return -2
    if not os.path.isabs(path):
        return -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, ValueError):            # ValueError: a NUL or a lone surrogate (a decoded \x00, \ud800)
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


# #298: each ssh-family word of a line read the line again (its write targets, its parts, its quoted run), so a line of
# 2000 mentions took 6.5 s and the 7 s watchdog came near. The tables below are built once per line and looked up per
# word; each holds its line, its contexts and its parts, so an id is never reused while its entry lives.
# A table that holds a nested verdict also holds its parser: the second view of classify() reads with another one.
# The caches drop the entry used least recently, so the nested lines of a call do not drop the table of the line
# itself (round 2: 0.96 s at 8 KB), and classify() empties them when it returns (_forget).
_LINE_SEEN = _PerPass("line")    # (ids of command, ctxs, parts, parser): (command, ctxs, parts, parser, tables)


def _seen(cache: dict, key):
    """The entry of key, now the one used last; None for none."""
    got = cache.pop(key, None)
    if got is not None:
        cache[key] = got
    return got


def _keep(cache: dict, key, value, limit: int) -> None:
    cache[key] = value
    if len(cache) > limit:
        del cache[next(iter(cache))]


def _forget() -> None:
    """Empty the caches of this module: classify() calls it when the top-level call returns."""
    for cache in (_LINE_SEEN, _CMD_SEEN, _WRITES_SEEN, _PART_SEEN, _RUNS_TEXT_LAST, _ZSH_LAST, _OSA_PASS, _SHELL_SEEN,
                  _WORDS_SEEN):
        cache.clear()
    _WALK[:] = [None, 0, {}]                 # the last word list keeps no words of the pass


def _tables(command: str, ctxs, segs=None, parse=None) -> dict:
    # with a parser a table holds classify() verdicts: one per depth and view (codex r7 of #299)
    key = (id(command), id(ctxs), id(segs), id(parse)) + ((_DEPTH[0], _VIEW[0], _sh_view()) if parse else ())
    got = _seen(_LINE_SEEN, key)
    if got and got[0] is command and got[1] is ctxs and got[2] is segs and got[3] is parse:
        return got[4]
    out: dict = {}
    _keep(_LINE_SEEN, key, (command, ctxs, segs, parse, out), 64)
    return out


def _runs_of(command: str, ctxs: list[str], key: str, same: Callable) -> "tuple[list[int], list[int]]":
    """For each offset i, where the run of offsets that `same(j, i)` joins starts (left) and ends (right): the walks of
    _inert_text and _starts_here, once per line (#298)."""
    t = _tables(command, ctxs)
    if key not in t:
        n = min(len(command), len(ctxs))
        left, right = list(range(n + 1)), list(range(1, n + 2))
        for i in range(1, n):
            if same(i - 1, i):
                left[i] = left[i - 1]
        for i in range(n - 1, -1, -1):
            right[i] = right[i + 1] if i + 1 < n and same(i + 1, i) else i + 1
        t[key] = (left, right)
    return t[key]


def _quote_run(command: str, ctxs: list[str], pos: int) -> "tuple[int, int]":
    """The run of offsets around pos in the context of pos, cut at a blank outside quotes (_inert_text's walk)."""
    left, right = _runs_of(command, ctxs, "quote", lambda j, i: ctxs[j] == ctxs[i] and not (
        ctxs[i] == "" and command[j].isspace()))
    return left[pos], (pos if ctxs[pos] == "" and command[pos].isspace() else right[pos])


def _body_runs(command: str, ctxs: list[str], kinds: tuple) -> "tuple[list[int], list[int]]":
    """The runs of offsets whose contexts are all in `kinds` (a heredoc body, a comment)."""
    return _runs_of(command, ctxs, "body" + "".join(kinds), lambda j, i: ctxs[j] in kinds and ctxs[i] in kinds)


def _body_start(command: str, ctxs: list[str], pos: int, kinds: tuple) -> int:
    """The first offset of the run of `kinds` contexts that ends at pos: the walk back of heredoc_is_sure."""
    if pos <= 0 or pos > min(len(ctxs), len(command)) or ctxs[pos - 1] not in kinds:
        return pos
    return _body_runs(command, ctxs, kinds)[0][pos - 1]


def _is_sure(command: str, ctxs: list[str], pos: int, kind: str) -> bool:
    """heredoc_is_sure or comment_is_sure, once per body: both read only the text before the body (#298). Each asks
    for a character of a class before the body; the first such offset is found once per line (round 2: a search from
    the start per body)."""
    from .shell_commands import _UNSURE_BEFORE_COMMENT, _UNSURE_BEFORE_HEREDOC
    k = _body_start(command, ctxs, pos, ("comment",) if kind == "comment" else _BODY)
    t = _tables(command, ctxs)
    if ("unsure", kind) not in t:
        if kind == "comment":
            m = _UNSURE_BEFORE_COMMENT.search(command)
            first = m.start() if m else len(command)
        else:                                # heredoc_is_sure reads only the plain text before the body
            first = next((m.start() for m in _UNSURE_BEFORE_HEREDOC.finditer(command)
                          if m.start() < len(ctxs) and ctxs[m.start()] == ""), len(command))
        t["unsure", kind] = "\r" not in command, first
    plain, first = t["unsure", kind]
    return plain and first >= k


_CMD_SEEN = _PerPass("cmd")      # id of a part: (part, its command name)


def _cmd_name(sg: dict) -> str:
    """The base name of the part's command word before a < or > (bash<<<'…'), once per part: the masked word of a
    heredoc body is as long as the body (#298)."""
    got = _seen(_CMD_SEEN, id(sg))
    if got and got[0] is sg:
        return got[1]
    name = _base(re.split(r"[<>]", sg.get("cmd", ""), maxsplit=1)[0])
    _keep(_CMD_SEEN, id(sg), (sg, name), _PARTS_KEPT)
    return name


# #304: the tables of a part hold this many parts: a line of 190 parts read each part twice once the table of 128
# dropped them (2.4 times the time per doubling from 4 to 8 KB). The pass ends them (_forget)
_PARTS_KEPT = 4096
def _owner(command: str, ctxs: list[str], segs: list[dict], pos: int) -> "dict | None":
    """The first part in the list that holds pos, from a table of the offsets (#298: a scan of the parts per word)."""
    t = _tables(command, ctxs, segs)
    own = t.get("own")
    if own is None:
        n = len(command)
        own, free = [None] * (n + 1), list(range(n + 3))
        for sg in segs:
            p, hi = max(sg["start"], 0), min(sg["end"], n + 1)
            while p < hi:
                if free[p] != p:
                    p = _free(free, p)
                    continue
                own[p], free[p] = sg, p + 1
                p += 1
        t["own"] = own
    return own[pos] if 0 <= pos < len(own) else next((sg for sg in segs if sg["start"] <= pos < sg["end"]), None)


def _index(command: str, ctxs: list[str], segs: list[dict], sg: dict) -> int:
    """segs.index(sg) from a table; two parts with the same offsets compare as the list does."""
    t = _tables(command, ctxs, segs)
    if "index" not in t:
        spans = {(x["start"], x["end"]) for x in segs}
        t["index"] = {id(x): j for j, x in reversed(list(enumerate(segs)))} if len(spans) == len(segs) else None
    return segs.index(sg) if t["index"] is None or id(sg) not in t["index"] else t["index"][id(sg)]


# a redirect that opens a file for writing, with or without a descriptor number: >, >>, >|, 1>, 2>>, 3>, &>, &>>, <>
# (Gate B round 7, R7-1: `(?<![<\d&])>` skipped 1>, 2>, 3> and &>, also on origin/next)
_WRITE_REDIRECT = re.compile(r"(?<![<>\d&])(?:\d+|&)?(?:<>|>>?\|?)")
_WRITES_SEEN = _PerPass("writes")    # id of a part: (part, ctxs, command, its write targets)


def _writes_of(command: str, ctxs: list[str], sg: dict) -> list[str]:
    """The files the part writes, with the quotes taken off: a redirect target, tee's arguments, -o FILE. Once per part
    (#298: once per ssh-family word of the part before)."""
    got = _seen(_WRITES_SEEN, id(sg))
    if got and got[0] is sg and got[1] is ctxs and got[2] is command:
        return list(got[3])
    text = command[sg["start"]:sg["end"]]
    plain = _HARMLESS_REDIRECT.sub(lambda h: " " * len(h.group(0)), _plain(command, ctxs, sg))
    out = []
    for r in list(re.finditer(_WRITE_REDIRECT, plain)) + list(re.finditer(r"(?:^|\s)-o(?=\s)", plain)):
        rest = text[r.end():].lstrip()
        if not rest and r.group(0).endswith(">") and command[sg["start"] + r.end():].startswith("|"):
            rest = command[sg["start"] + r.end() + 1:].lstrip()   # >|FILE: the parser ends the part at the |
        if rest[:1] == "&" and r.group(0).endswith(">"):
            rest = rest[1:].lstrip()                 # >&FILE, >& FILE write FILE; >&2 and >&- copy or close
            if re.match(r"(?:\d+|-)(?:[\s;&|)]|\Z)", rest):
                continue
        if rest[:1] in ("'", '"'):
            end = rest.find(rest[0], 1)
            out.append(rest[1:end] if end > 0 else rest[1:])
        elif rest:
            out.append(re.split(r"[\s;&|)]", rest, 1)[0])
    if _base(sg.get("cmd", "")) == "tee":
        out += [w for w in (sg.get("words") or [])[1:] if not w.startswith("-")]
    out = [w for w in out if w]
    _keep(_WRITES_SEEN, id(sg), (sg, ctxs, command, tuple(out)), _PARTS_KEPT)
    return list(out)


def _write_facts(command: str, ctxs: list[str], segs: list[dict], writers: list[dict]) -> "tuple[int, bool]":
    """For _write_runs: the last start of a part that runs a file the writers write (-1 for none), and whether they
    write a startup file. Once per writers (#298); a word then compares the start with its own place."""
    t = _tables(command, ctxs, segs)
    if "ran" not in t:
        ran: dict = {}                   # the base name of a file a part runs: the last start of such a part
        for sg in segs:
            if sg.get("cmd", "").startswith("QQQ"):
                continue
            words = sg.get("words") or []
            runs_args = _base(sg.get("cmd", "")) in _SHELLS or _base(sg.get("cmd", "")) in _RUN_TEXT
            for w in words if runs_args else words[:1]:
                ran[_base(w)] = max(ran.get(_base(w), -1), sg["start"])
        t["ran"] = ran
    def facts(parts: list[dict]) -> "tuple[int, bool]":
        wrote = [w for sg in parts for w in _writes_of(command, ctxs, sg)]
        return (max((t["ran"].get(_base(w), -1) for w in wrote), default=-1),
                any(_STARTUP_FILE.search(w) for w in wrote))

    if isinstance(writers, int):             # part k and its pipe chain: each part once, joined from the end
        _pipe_facts(command, ctxs, segs, writers)
        end = t["pipes"][1]
        todo, j = [], writers
        while ("chain", j) not in t:          # forward to the first part already read, or the end of the chain
            todo.append(j)
            if j >= end[j]:
                break
            j += 1
        for j in reversed(todo):
            own = facts([segs[j]])
            after = t.get(("chain", j + 1)) if j < end[j] else None
            t["chain", j] = (max(own[0], after[0]), own[1] or after[1]) if after else own
        return t["chain", writers]
    key = ("wrote",) + tuple(id(sg) for sg in writers)
    if key not in t:
        t[key] = facts(writers)
    return t[key]


def _pipe_facts(command: str, ctxs: list[str], segs: list[dict], k: int) -> "tuple[dict | None, dict | None]":
    """For the part k: the first part of its pipe chain that runs the text it gets, and the first piped part after it
    that does. From two tables of the line, once per part (#298)."""
    t = _tables(command, ctxs, segs)
    if "pipes" not in t:
        n = len(segs)
        runner, end = [None] * (n + 1), list(range(n))
        for i in range(n - 1, -1, -1):
            runner[i] = i if segs[i].get("piped") and _runs_its_input(segs[i]) else runner[i + 1]
            end[i] = end[i + 1] if i + 1 < n and segs[i + 1].get("piped") else i
        t["pipes"] = (runner, end, {})
    runner, end, memo = t["pipes"]
    if k not in memo:
        r = runner[k + 1]
        memo[k] = (segs[r] if r is not None and r <= end[k] else None, segs[r] if r is not None else None)
    return memo[k]


def _process_subst(command: str, ctxs: list[str], segs: list[dict], pos: int) -> bool:
    """The word stands in a <(…) that is open at pos, after a part that is a shell (bash <(echo 'ssh …'))."""
    t = _tables(command, ctxs, segs)
    if "procsub" not in t:
        t["procsub"] = ([m.start() for m in re.finditer(r"<\(", command)],
                        [i for i, c in enumerate(command) if c == ")"],
                        min((sg["start"] for sg in segs if _base(sg.get("cmd", "")) in _SHELLS | _RUN_TEXT),
                            default=len(command) + 1))
    openers, closes, shell = t["procsub"]
    j = bisect.bisect_right(openers, pos - 2) - 1           # command.rfind("<(", 0, pos)
    if j < 0:
        return False
    c = bisect.bisect_left(closes, openers[j])              # command.find(")", opener)
    return c < len(closes) and closes[c] > pos and shell < openers[j]


def _part_code(command: str, ctxs: list[str], segs: list[dict], seg: dict, cmd: str) -> "tuple[list[str], bool, bool]":
    """The codes of a nested shell or eval in the part (each reading on its own, #299), whether one runs its arguments,
    and whether the shell options were sure (#299 r10: yash -T x -c). Once per part (#298)."""
    from .ssh_consent import _shell_code
    t = _tables(command, ctxs, segs)
    key = ("code", id(seg))
    if key not in t:
        words = seg.get("words") or []
        codes = [" ".join(words[1:])] if cmd == "eval" else _shell_code(words, cmd)
        sure = cmd == "eval" or _shell_read(words, 0, len(words), cmd)[2]     # carried, not inferred (r11)
        t[key] = (codes, any(map(_runs_args, codes)), sure)
    return t[key]


def _view_code(command: str, ctxs: list[str], segs: list[dict], sh: tuple) -> "tuple[list[str], bool, bool]":
    """The codes of the shell words that _shell_words gives (#300), as _part_code gives them for a part (#299): the
    codes, True (the view runs its arguments) and whether the code is sure (bash $'-l'$'c' `echo ssh`: a code the
    shell builds at run time asks). Once per view, not per ssh word."""
    t = _tables(command, ctxs, segs)
    got = t.get(("view_code", id(sh)))
    if got is None or got[0] is not sh:
        code, _, sure, alt = _shell_read(sh[1], 0, len(sh[1]), sh[0])    # one read: _shell_code and sure (codex)
        got = t["view_code", id(sh)] = (sh, ([c for c in (code, alt) if c], True, sure))
    return got[1]


def _code_args(command: str, ctxs: list[str], segs: list[dict], seg: dict) -> list[str]:
    """The words after a code option (-c, --run, --) that hold a blank, in order, once per part (#298)."""
    from .ssh_consent import _CODE_OPTIONS
    t = _tables(command, ctxs, segs)
    key = ("code_args", id(seg))
    if key not in t:
        words = seg.get("words") or []
        t[key] = list(dict.fromkeys(words[j + 1] for j, w in enumerate(words[1:-1], 1)     # each code once (#299)
                                    if w in _CODE_OPTIONS and " " in words[j + 1] and words[j + 1] != command))
    return t[key]


def _writes_out(command: str, sg: dict) -> bool:
    """A > in the part outside the harmless redirects (2>&1, >/dev/null), once per part (round 2 of #298)."""
    t = _tables(command, None)
    got = t.get(("writes_out", id(sg)))
    if got is None or got[0] is not sg:
        got = t["writes_out", id(sg)] = (sg, ">" in _HARMLESS_REDIRECT.sub(" ", command[sg["start"]:sg["end"]]))
    return got[1]


def _heredoc_owner(command: str, ctxs: list[str], segs: list[dict], pos: int) -> "tuple[dict | None, int]":
    """The last part in the list with a heredoc that starts before pos, and the last start of a part that is a shell
    (-1 for none). From tables of the line (round 2 of #298: a scan of the parts per word of a heredoc body)."""
    t = _tables(command, ctxs, segs)
    if "hd_owner" not in t:
        found = sorted((sg["start"], j) for j, sg in enumerate(segs) if sg.get("heredoc"))
        best, most = [], -1                  # the largest list index among the first i+1 starts
        for _, j in found:
            most = max(most, j)
            best.append(most)
        t["hd_owner"] = ([s for s, _ in found], best, max(
            (sg["start"] for sg in segs if _base(sg.get("cmd", "")) in _SHELLS), default=-1))
    starts, best, shell_at = t["hd_owner"]
    i = bisect.bisect_left(starts, pos)
    return (segs[best[i - 1]] if i else None), shell_at


def _code_hit(command: str, ctxs: list[str], segs: list[dict], seg: dict, raw: str, parse: Parser) -> bool:
    """A code argument of the part holds raw and asks on its own. Once per part and word: a search of each code per
    mention was quadratic (round 2 of #298)."""
    from .ssh_consent import classify
    t = _tables(command, ctxs, segs, parse)
    key = ("code_hit", id(seg), raw)
    if key not in t:
        t[key] = any(raw in code and classify(code, parse).kind != "none"
                     for code in _code_args(command, ctxs, segs, seg))
    return t[key]


_NS_TASK = re.compile(r"NSTask|launchedTaskWith|NSWorkspace|launchApplication")
_DO_SCRIPT = re.compile(r"(?i)\bdo\s+(?:shell\s+)?script\b|doShellScript")


# #305: the index of an osascript part lives for the classify() pass, outside the 64 tables, so the nested lines that
# its strings classify cannot drop it between two mentions. _forget() empties it.
_OSA_PASS = _PerPass("osa")      # (id of a part, id of the parser): (part, parser, index)


_RUN_SCRIPT = re.compile(r"(?i)\b(?:do\s+(?:shell\s+)?|run\s+)script\b|doShellScript")
_SCRIPT_ESC = re.compile(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|.)", re.S)
_SCRIPT_JOIN = re.compile(r"\s*[&+]\s*")


def _script_unescape(m: "re.Match") -> str:
    e = m.group(1)
    return chr(int(e[1:], 16)) if len(e) > 1 else {"t": "\t", "n": "\n", "r": "\r"}.get(e, e)


def _script_codes(text: str, depth: int = 0) -> list:
    """#304: the strings of a script text as the shell gets them: each as written (\\" a quote), with the escapes of
    AppleScript and JavaScript read (\\t a tab), each run joined by & or +, each JavaScript template as written,
    and the strings in a string that runs a script (run script "do shell script \\"…\\""), two levels deep."""
    out, run, end = [], [], -1
    for s, e, _, c in _quoted_spans(text):
        u = _SCRIPT_ESC.sub(_script_unescape, c)
        out += [c.replace('\\"', '"')] + ([u] if u != c.replace('\\"', '"') else [])
        if run and _SCRIPT_JOIN.fullmatch(text, end, s):
            run.append(u)
        else:
            out += ["".join(run)] if len(run) > 1 else []
            run = [u]
        end = e
    out += ["".join(run)] if len(run) > 1 else []
    out += text.split("`")[1::2]             # ${…} stays: the shell reads it as a value it cannot know either
    if depth < 2:
        out += [d for c in dict.fromkeys(out) if _RUN_SCRIPT.search(c) and re.search("[\"'`]", c)
                for d in _script_codes(c, depth + 1)]
    return out


def _applescript_index(seg: dict, bodies: "list[str] | None" = None) -> list:
    """The words that start a program through Objective-C, the strings of a script that runs shell code (joined by NUL,
    with the string of each offset), the kind of each string, the answer of each spelling and whether a string runs an
    ssh-family call: once per part. bodies: the heredocs the part reads its script from (#304)."""
    words = (seg.get("words") or [""]) + (bodies or [])
    codes = list(dict.fromkeys(c for w in words[1:] for c in _script_codes(w))) \
        if any(_DO_SCRIPT.search(w) for w in words) else []
    owner, starts = [k for k, c in enumerate(codes) for _ in range(len(c) + 1)], [0]
    for c in codes:
        starts.append(starts[-1] + len(c) + 1)
    return [[w for w in words[1:] if _NS_TASK.search(w)], codes, "\0".join(codes), owner, starts, [None] * len(codes),
            {}, None]


def _applescript_read(index: list, raw: str, parse: Parser) -> str:
    """The answer for the spelling raw: one pass over the part, from string to string that holds raw."""
    from .ssh_consent import classify
    objc, codes, joined, owner, starts, kinds = index[:6]
    named = re.compile(r"[\"'](?:[\w./-]*/)?" + re.escape(raw) + r"[\"']")
    if any(named.search(w) for w in objc):
        return "objc"
    at = joined.find(raw)
    while at >= 0:                           # raw holds no NUL, so it ends in the string where it starts
        k = owner[at]
        if kinds[k] is None:
            kinds[k] = classify(codes[k], parse).kind
        if kinds[k] != "none":
            return "code"
        at = joined.find(raw, starts[k + 1])
    return ""


def _applescript_hit(command: str, ctxs: list[str], segs: list[dict], seg: dict, raw: str, parse: Parser) -> str:
    """For the word raw in an osascript part: "objc" when a word that starts a program through Objective-C names it in
    quotes, "code" when a string of a script that runs shell code holds it and asks on its own, else "". The words and
    strings of the part once per pass, each spelling of the word once per part: each mention read every string of the
    part again (#303: 1.1 s at 8 KB)."""
    index = _osa_index(command, ctxs, segs, seg, parse)
    seen = index[6]
    if raw not in seen:
        seen[raw] = _applescript_read(index, raw, parse)
    return seen[raw]


def _osa_index(command: str, ctxs: list[str], segs: list[dict], seg: dict, parse: Parser) -> list:
    key = (id(seg), id(parse))
    got = _OSA_PASS.get(key)
    if got is None or got[0] is not seg or got[1] is not parse:
        bodies = _osa_bodies(command, ctxs, segs).get(id(seg), []) if seg.get("heredoc") else []
        got = _OSA_PASS[key] = (seg, parse, _applescript_index(seg, bodies))
    return got[2]


def _osa_bodies(command: str, ctxs: list[str], segs: list[dict]) -> dict:
    """#304: the heredoc bodies of the line by the id of the part that owns each (_heredoc_owner), once per line."""
    t = _tables(command, ctxs, segs)
    if "osa_bodies" not in t:
        got: dict = {}
        i, n = 0, min(len(command), len(ctxs))
        while i < n:
            j = i
            while j < n and ctxs[j] in _BODY:
                j += 1
            if j > i:
                owner = _heredoc_owner(command, ctxs, segs, i)[0]
                if owner is not None:
                    got.setdefault(id(owner), []).append(command[i:j])
            i = j + 1
        t["osa_bodies"] = got
    return t["osa_bodies"]


def _applescript_runs(command: str, ctxs: list[str], segs: list[dict], seg: dict, parse: Parser) -> bool:
    """#304: a string of the osascript part, joined, nested or escaped as AppleScript or JXA builds it, starts an
    ssh-family call: also where no ssh word of the line shows it ("ss" & "h h reboot"). Each string once per part."""
    from .ssh_consent import _TOKEN_RE, classify
    index = _osa_index(command, ctxs, segs, seg, parse)
    if index[7] is None:
        codes, kinds = index[1], index[5]
        index[7] = False
        for k, code in enumerate(codes):
            if _TOKEN_RE.search(code):
                if kinds[k] is None:
                    kinds[k] = classify(code, parse).kind
                if kinds[k] != "none":
                    index[7] = True
                    break
    return index[7]


def _back_runs(command: str, rx: str) -> list[int]:
    """For each offset i, where the run of `rx` characters that ends at i starts (i for none), once per line."""
    t = _tables(command, None)
    if ("back", rx) not in t:
        arr = list(range(len(command) + 1))
        for m in re.finditer(rx, command):
            arr[m.start() + 1:m.end() + 1] = [m.start()] * (m.end() - m.start())
        t["back", rx] = arr
    return t["back", rx]


def _url_word(command: str, pos: int) -> bool:
    """`"://" in re.split(r"[\\s'\\"]", command[:pos])[-1]` from tables (#298: a split of the line per word)."""
    t = _tables(command, None)
    if "urls" not in t:
        t["urls"] = [m.start() for m in re.finditer("://", command)]
    j = bisect.bisect_right(t["urls"], pos - 3) - 1
    return j >= 0 and t["urls"][j] >= _back_runs(command, r"[^\s'\"]+")[pos]


def _option_value(command: str, pos: int) -> bool:
    """`re.search(r"(?:^|\\s)-{1,2}[\\w-]+=['\\"]?$", command[:pos])` read back from pos (#298)."""
    for e in (pos, pos - 1) if pos and command[pos - 1] == "\n" else (pos,):
        q = e - 1 if e and command[e - 1] in "'\"" else e
        if q < 1 or command[q - 1] != "=":
            continue
        r = _back_runs(command, r"[\w-]+")[q - 1]
        if q - 1 - r >= 2 and command[r] == "-" and (r == 0 or command[r - 1].isspace()):
            return True
    return False


def _in_message(command: str, s: int, pos: int) -> bool:
    """`re.search(r"(?:^|\\s)(?:-m|--message)[=\\s]*['\\"][^'\\"]*$", command[s:pos])` read back from pos (#298): the
    last quote before pos, the blanks and = before it, then the option as a word of its own."""
    t = _tables(command, None)
    if "quotes" not in t:
        last, out = -1, []
        for i, c in enumerate(command):
            out.append(last)
            if c in "'\"":
                last = i
        out.append(last)
        t["quotes"] = out
    qi = t["quotes"][pos] if pos <= len(command) else -1
    if qi < s:
        return False
    r = max(s, _back_runs(command, r"[=\s]+")[qi])
    return any(r - len(o) >= s and command.startswith(o, r - len(o)) and (
        r - len(o) == s or command[r - len(o) - 1].isspace()) for o in ("-m", "--message"))


def _open_at(command: str, ctxs: list[str], pos: int) -> bool:
    """pos stands inside $( ), <( ), >( ) or backticks: the output goes to the command around it. The state of the
    scan at each offset is a table of the line (#298: the scan from the start ran once per piped part)."""
    t = _tables(command, ctxs)
    if "open_at" not in t:
        out: list = []
        if len(ctxs) >= len(command):
            stack, ticks, opened = [], 0, 0      # opened: the count of $( <( >( on the stack
            for i, ch in enumerate(command):
                out.append(ticks % 2 == 1 or opened > 0)
                if ctxs[i] not in ("", "dq"):
                    continue
                if ch == "`" and (i == 0 or command[i - 1] != "\\"):
                    ticks += 1
                elif ch == "(":
                    stack.append(i > 0 and command[i - 1] in "$<>")
                    opened += stack[-1]
                elif ch == ")" and stack:
                    opened -= stack.pop()
            out.append(ticks % 2 == 1 or opened > 0)
        t["open_at"] = out
    if pos < len(t["open_at"]):
        return t["open_at"][pos]
    stack, ticks = [], 0                         # the scan before #298, for contexts shorter than the text
    for i in range(pos):
        if ctxs[i] not in ("", "dq"):
            continue
        ch = command[i]
        if ch == "`" and (i == 0 or command[i - 1] != "\\"):
            ticks += 1
        elif ch == "(":
            stack.append(i > 0 and command[i - 1] in "$<>")
        elif ch == ")" and stack:
            stack.pop()
    return ticks % 2 == 1 or any(stack)


def _first_opener(command: str, ctxs: list[str], pos: int) -> int:
    """_in_substitution's scan from the start of the hdx body: the first `$(` or backtick, once per body. The scan
    ends with the body (round 3: with only escaped openers, each body read the rest of the line); an opener after it
    is after pos too."""
    a = _body_start(command, ctxs, pos, ("hdx",))
    t = _tables(command, ctxs)
    if ("opener", a) not in t:
        inside = a < min(len(command), len(ctxs)) and ctxs[a] == "hdx"
        i, n, hit = a, (_body_runs(command, ctxs, ("hdx",))[1][a] if inside else a), len(command) + 1
        while i < n:                          # the scan of _in_substitution before #298, up to its first opener
            if command[i] == "\\":
                i += 2
                continue
            if command[i] == "`" or command.startswith("$(", i):
                hit = i
                break
            i += 1
        t["opener", a] = hit
    return t["opener", a]


def _program_option(command: str, s: int, pos: int) -> bool:
    """_PROGRAM_OPTION.search(command[s:pos]) read back from pos (#298: the search read the part up to each word):
    an option of the list as a whole word, then = or blanks, a quote, a path that ends in / or none."""
    return _option_ends(command, s, pos) or pos - 1 >= s and command[pos - 1] == "\n" and _option_ends(
        command, s, pos - 1)                 # `$` also matches before a last line break


# an option whose value is a program the command starts (rg --pre, sort --compress-program, git difftool --extcmd);
# _PROGRAM_OPTION is the rule as one pattern (moved from ssh_consent), _program_option reads it back from the word
_OPTIONS = (r"--(?:pre|hostname-bin|compress-prog\w*|use-compress-program|pager|extcmd|\w+-filter|exec|rsh|command|"
            r"editor|program|ssh)|-[xI]")
_OPTION_NAME = re.compile(_OPTIONS)
_PROGRAM_OPTION = re.compile(r"(?:^|\s)(?:" + _OPTIONS + r")(?:=|\s+)[\"']?(?:[\w.~-]*/)*$")


def _option_ends(command: str, s: int, end: int) -> bool:
    t = _tables(command, None)
    if "back" not in t:
        n = len(command)
        back = {}
        for name, rx in (("path", r"[\w.~/-]+"), ("blank", r"\s+"), ("word", r"\S+")):
            arr = list(range(n + 1))
            for m in re.finditer(rx, command):
                arr[m.start() + 1:m.end() + 1] = [m.start()] * (m.end() - m.start())
            back[name] = arr
        t["back"] = back
    back = t["back"]
    p = max(s, back["path"][end])
    if p < end and command[end - 1] != "/":
        return False
    q = p - 1 if p > s and command[p - 1] in "\"'" else p
    if q <= s:
        return False
    o = q - 1 if command[q - 1] == "=" else max(s, back["blank"][q]) if command[q - 1].isspace() else -1
    return o > s and bool(_OPTION_NAME.fullmatch(command, max(s, back["word"][o]), o))


def _evaluated(command: str, seg: "dict | None") -> bool:
    """The part evaluates a subscript, also in single quotes: zsh's ${(e)…}, printf -v or test -v with an array
    subscript, let 'a[$(…)]', declare -i 'n=a[$(…)]' (#16). Read only for a word after `$(` or a backtick (#298)."""
    own_part = command[seg["start"]:seg["end"]] if seg else command
    return bool("${(e)" in command or re.search(r"(?:^|[\s;&|(])(?:printf|test|\[\[?)\s+(?:-\w+\s+)*-v\b",
                                                re.sub(r"['\"]", "", own_part))
                or re.match(r"\s*(?:let|(?:declare|typeset|local|readonly)\s+(?:-\w+\s+)*-\w*i\w*)\b", own_part))


def _open_substitution(command: str, ctxs: list[str], pos: int, raw: str, parse: Parser) -> bool:
    """The word stands in a `$(…)` or backtick substitution that is open at pos and not in single quotes, and that
    substitution starts an ssh-family call or sets the word in an assignment before its command: "$(sh -c 'ssh …')",
    `TZ=… grep … environ` lb1 (Gate B round 11). An escaped \\$( or \\` in double quotes is text:
    "x=\\$(ssh web1 uptime)" runs nothing (field report, #16). #298: the openers, closers and backticks of the line are
    tables, and each substitution is read once per word form."""
    from .ssh_consent import classify
    t = _tables(command, None, None, parse)
    if "subst" not in t:
        t["subst"] = ([m.start() for m in re.finditer(r"\$\(", command)],
                      [i for i, c in enumerate(command) if c == "`"],
                      [i for i, c in enumerate(command) if c == ")"], {})
    dollars, ticks, closes, real = t["subst"]

    def rfind(x: int) -> int:               # max(command.rfind("$(", 0, x), command.rfind("`", 0, x))
        d, b = bisect.bisect_right(dollars, x - 2) - 1, bisect.bisect_right(ticks, x - 1) - 1
        return max(dollars[d] if d >= 0 else -1, ticks[b] if b >= 0 else -1)

    def unescaped(o: int) -> int:           # back over each opener after an odd run of backslashes
        path = []
        while o > 0 and o not in real:
            j = o
            while j and command[j - 1] == "\\":
                j -= 1
            if (o - j) % 2 == 0:
                real[o] = o
                break
            path.append(o)
            o = rfind(o)
        end = real.get(o, o)
        for p in path:
            real[p] = end
        return end

    opener = unescaped(rfind(pos))
    if opener < 0:
        return False
    if command[opener] == "$":
        c = bisect.bisect_left(closes, opener)
        if c < len(closes) and closes[c] < pos:
            return False                     # a ) between the opener and the word closes it
        c = bisect.bisect_left(closes, pos)
        close = closes[c] if c < len(closes) else -1
    else:
        if (bisect.bisect_left(ticks, pos) - bisect.bisect_right(ticks, opener)) % 2:
            return False                     # an odd count of backticks between them: closed
        c = bisect.bisect_left(ticks, pos)
        close = ticks[c] if c < len(ticks) else -1
    if ctxs[opener] == "sq":
        return False
    key = ("subst", opener, close, raw)
    if key not in t:
        inner = command[opener + (2 if command[opener] == "$" else 1):close if close > 0 else len(command)]
        inner_head = _HEAD_ASSIGN.match(inner)
        t[key] = bool(raw in inner and inner != command and (classify(inner, parse).kind != "none" or inner_head and raw
                                                             in inner[:inner_head.end()]))
    return t[key]


def _alias_starts(command: str, ctxs: list[str], segs: list[dict], pos: int, parse: Parser) -> bool:
    """An alias of the word that the same line starts (alias go=ssh; go host). The first word reads every alias in
    order, as each word did before #298; a later word looks up the one alias around it."""
    from .ssh_consent import _PROGRAM_WORDS, classify
    t = _tables(command, ctxs, segs, parse)
    if "alias" not in t:
        t["alias"] = [[a, None] for a in _ALIAS_RE.finditer(command)]
        t["alias_at"] = [a.start(2) for a, _ in t["alias"]]

    def hit(entry: list) -> bool:
        a = entry[0]
        if entry[1] is None:
            value = a.group(2).strip("\"'")
            entry[1] = (_first_word(value) in _PROGRAM_WORDS or classify(value, parse).kind != "none",)
        return a.start(2) <= pos < a.end(2) and entry[1][0] and any(
            _base(sg.get("cmd", "")) == a.group(1).lower() for sg in segs if sg["start"] >= a.end(2))

    if not t.get("alias_read"):
        for entry in t["alias"]:
            if hit(entry):
                return True
        t["alias_read"] = True
        return False
    j = bisect.bisect_right(t["alias_at"], pos) - 1
    return j >= 0 and hit(t["alias"][j])


def _runs_text_looped(command: str, segs: list[dict], ctxs: list[str], seg: dict, parse: Parser):
    """The first other part that runs text: None when its command word is built at run time, the loop words when a
    loop runs it, False for none. Each part is read once, in order (#298)."""
    from .ssh_consent import _loop_word
    t = _tables(command, ctxs, segs, parse)
    if "runs" not in t:
        # the first two parts whose answer is None or loop words: a word skips its own part, so one of them answers
        found = []
        for sg, runs in zip(segs, _runs_text_parts(command, segs, ctxs)):
            if runs:
                got = _loop_word(command, sg, parse) if _dynamic_word(command, sg) else None
                if got is None or got:
                    found.append((sg, got))
                    if len(found) == 2:
                        break
        t["runs"] = found
    return next((got for sg, got in t["runs"] if sg is not seg), False)


_VAR_SET = re.compile(r"(?:^|[;&|\n](?![^\S\n]*\n)\s*)([A-Za-z_]\w*)=([^\s;&|$`'\"()<>\\]+)(?=\s*(?:[;&|\n]|$))")
_DECLARES = re.compile(r"\b(?:read|for|declare|typeset|local|export|unset)\b")


def _line_vars(command: str, before: int, ctxs: "list[str] | None" = None) -> dict[str, str]:
    """The names a part of the line before `before` sets once to a literal (D=/tmp/x), for a write target $D/x.md.
    Only the plain shell text counts: a heredoc body or a quoted word that holds `for … D` is text (round 3 replay).
    #296: one index of the line, not two scans of it per name. The settings in the text up to `before` are the ones in
    the whole text that end there, and at most one more at its end (a value or blanks that reach `before`)."""
    t = _tables(command, ctxs)
    if "vars" not in t:
        text = "".join(c if cx == "" else " " for c, cx in zip(command, ctxs)) if ctxs is not None else command
        sets = list(_VAR_SET.finditer(text))
        declared: set = set()
        for part in re.split(r"[;&|\n]", text):
            kw = _DECLARES.search(part)
            if kw:
                declared.update(re.findall(r"\w+", part[kw.end():]))
        t["vars"] = (text, sets, [m.end() for m in sets], Counter(re.findall(r"(?<![\w$])([A-Za-z_]\w*)=", text)),
                     declared, [m.start() for m in re.finditer(r"[;&|\n]", text)])
    text, sets, ends, count, declared, seps = t["vars"]
    k = bisect.bisect_right(ends, before)
    found = sets[:k]
    done = ends[k - 1] if k else 0
    tail = max(0, min(before, len(text)))
    while tail and text[tail - 1].isspace():
        tail -= 1                            # text[:before].rstrip(), back from `before`
    j = bisect.bisect_left(seps, tail)
    sep = seps[j - 1] if j else -1           # the last ; & | or line break before it
    last = _VAR_SET.match(text, sep, before) if sep >= done and sep >= 0 else None if sep >= 0 or done else \
        _VAR_SET.match(text, 0, before)
    if last:
        found.append(last)
    out = {}
    for m in found:
        name = m.group(1)
        if count[name] == 1 and name not in declared:
            out[name] = m.group(2)
    return out


def _expand_targets(command: str, before: int, wrote: list[str], ctxs: "list[str] | None" = None) -> list[str]:
    names = _line_vars(command, before, ctxs) if wrote else {}      # no target: no names to read (#299)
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


def _sh_view() -> bool:
    from . import ssh_consent
    return ssh_consent._PASS.shell_view


def _inert_text(command: str, segs: list[dict], ctxs: list[str], pos: int) -> bool:
    """#231 D (field data: 13 of 25 ssh questions in one day): the text at pos is data that its program never runs: the
    body of git commit -F -, text into a text file (cat, tee, echo, printf), a request body of curl or gh, a -k test
    filter, or a Python program on stdin that only edits files. A write target is never data. Not in a line that runs
    text it gets (gh issue view 1 | sh, $_, eval, a function or alias it defines): the text can come back as code.
    #298: the answer depends on the run of text around pos, not on pos, so each run is read once per line."""
    t = _tables(command, ctxs, segs)
    if "inert_off" not in t:
        t["inert_off"] = bool("$_" in command or re.search(r"\w\s*\(\s*\)\s*\{|(?:^|[\s;&|(])(?:function|alias)\s",
                                                           command) or any(
            _dynamic_word(command, sg) or (_base(sg.get("cmd", "")) in _SHELLS | _RUN_TEXT | {"xargs", "parallel"}
                                           or _runs_its_input(sg)) and _sourced(sg) != 0 for sg in segs))
    if t["inert_off"]:
        return False
    ctx = ctxs[pos] if pos < len(ctxs) else ""
    if ctx in ("hd", "hdq"):
        left, right = _body_runs(command, ctxs, ("hd", "hdq"))
        key = ("inert_hd", left[pos], right[pos], ctx)
        if key not in t:
            t[key] = _inert_body(command, segs, ctxs, ctx, left[pos], right[pos])
        return t[key]
    seg = _owner(command, ctxs, segs, pos)
    if seg is None or ctx not in ("sq", "dq", ""):
        return False
    a, b = _quote_run(command, ctxs, pos)
    key = ("inert", id(seg), max(a, seg["start"]), min(b, seg["end"]), ctx)
    if key not in t:
        t[key] = _inert_word(command, segs, ctxs, seg, ctx, key[2], key[3])
    return t[key]


def _inert_body(command: str, segs: list[dict], ctxs: list[str], ctx: str, a: int, b: int) -> bool:
    """_inert_text for the heredoc body command[a:b]."""
    if not _is_sure(command, ctxs, a, "hd") and not _closed_substitutions_only(command, ctxs, a):
        return False
    body = command[a:b]
    owner = _heredoc_owner(command, ctxs, segs, a)[0]
    words = (owner.get("words") or []) if owner else []
    if owner is None or sum(w.startswith("<<") for w in words) != 1 or any("<<<" in w for w in words) \
            or owner.get("env_split") or _HEAD_ASSIGN.match(command, owner["start"]):
        return False
    if ctx == "hd" and re.search(r"[`\\]|\$\(", body):
        return False
    k, cmd = _index(command, ctxs, segs, owner), _base(owner.get("cmd", ""))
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
            return cmd == "cat" and not wrote and _sent_on(command, ctxs, segs, k)
        return bool(wrote) and all(_inert().text_file(w, body, base) for w in wrote)
    if _python(cmd):
        if piped or ctx == "hd" and "$" in body or not all(
                w in _PY_STDIN_OPTS for w in words[1:] if not w.startswith("<<") and w not in wrote
                and not re.fullmatch(r"\d?>>?|&>>?", w)) or not all(_inert().text_file(w, "", base) for w in wrote):
            return False
        ok, files = _inert().python_only_edits(body, base)
        return ok
    return False


def _inert_word(command: str, segs: list[dict], ctxs: list[str], seg: dict, ctx: str, a: int, b: int) -> bool:
    """_inert_text for the word or quoted run command[a:b] of the part seg."""
    if seg.get("env_split") or _HEAD_ASSIGN.match(command, seg["start"]):
        return False
    if ctx and b > a and command[b - 1] == command[a - 1]:
        b -= 1                               # the closing quote carries the context of the quoted text
    value = command[a:b]
    t = a - 1 if ctx else a
    while t > seg["start"] and ctxs[t - 1] == "" and not command[t - 1].isspace():
        t -= 1
    prefix = command[t:a - 1] if ctx else ""
    if ("value", ctx, value) not in _NESTED:     # a quoted text once, not once per ssh word in it (#299)
        _NESTED[("value", ctx, value)] = bool(re.search(r"[`]|\$\(", value) and ctx != "sq" or ctx == "" and re.search(
            r"[$'\"\\]", value)) or _inert().critical_text(value)
    if _NESTED[("value", ctx, value)]:
        return False                             # a commit message, a request body: a setting in any spelling asks
    words, cmd, k = seg.get("words") or [], _base(seg.get("cmd", "")), _index(command, ctxs, segs, seg)
    if not _line_holds(command, segs, ctxs, k):
        return False
    if cmd in ("echo", "printf", "jq"):
        tables = _tables(command, ctxs, segs)
        if ("echo", k) not in tables:            # #298: the same for each word of the part
            tables["echo", k] = _echo_inert(command, segs, ctxs, seg, cmd, k)
        return tables["echo", k]
    before = _last_word(command, seg["start"], t)     # #292: from a word start only
    opt = prefix[:-1] if prefix.endswith("=") and prefix.startswith("-") else before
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


def _echo_inert(command: str, segs: list[dict], ctxs: list[str], seg: dict, cmd: str, k: int) -> bool:
    """_inert_word for an argument of echo, printf or jq: the text of all arguments into the files the part writes."""
    words = seg.get("words") or []
    if cmd == "printf" and any(w.startswith("-v") for w in words[1:]):
        return False
    wrote = _expand_targets(command, seg["start"], _writes_of(command, ctxs, seg), ctxs)
    # each argument as a line of the file, \n as printf and echo -e write it: the check of a critical setting
    text = "\n".join(words[1:]).replace("\\n", "\n")
    if wrote:
        base = _work_dir(command, segs, ctxs, seg["start"])
        return not (k + 1 < len(segs) and segs[k + 1].get("piped")) and all(
            _inert().text_file(w, text, base) for w in wrote) and base is not None
    return _sent_on(command, ctxs, segs, k)


def _last_word(command: str, s: int, t: int) -> str:
    """`re.search(r"(?<!\\S)(\\S+)\\s+$", command[s:t])` read back from t (#298: the search read the part up to each
    word): the last word of the text, when blanks end it."""
    j = t
    while j > s and command[j - 1].isspace():
        j -= 1
    i = j
    while i > s and not command[i - 1].isspace():
        i -= 1
    return command[i:j] if s <= i < j < t else ""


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
    words, p = segs[k].get("words") or [], segs[k]["start"]
    while p < len(command) and command[p].isspace():
        p += 1                               # #298: past the blanks, not a copy of the rest of the line per part
    return bool(words) and not command.startswith(words[0], p)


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
    t = _tables(command, ctxs, segs)
    if "set_part" not in t:                  # #296: the tables of the line once, not a scan of it per part
        t["set_part"] = any(_base(x.get("cmd", "")) == "set" for x in segs)
        t["closers"] = [i for i, (c, cx) in enumerate(zip(command, ctxs)) if cx == "" and c in ")}"]
        t["names"] = Counter(re.findall(r"\w+", command))
    sg = segs[j]
    if sg.get("words") or sg.get("piped") or j + 1 < len(segs) and segs[j + 1].get("piped") or sg["start"] >= segs[k][
            "start"] or t["set_part"]:
        return False
    m = _TARGET_ASSIGN.match(command, sg["start"])
    p = sg["start"]
    while p and command[p - 1] in " \t":
        p -= 1
    if not m or command[p - 1:p] not in ("", ";", "\n"):
        return False
    name = m.group(1)
    if _inert().sets_critical(f"{name}={m.group(2)}") or not _FOLDER_NAME.fullmatch(name):
        return False                             # TMPDIR, SHLVL, DIR …: the shell or a tool may read them
    c = bisect.bisect_left(t["closers"], m.end())
    if c < len(t["closers"]) and t["closers"][c] < segs[k]["start"]:
        return False                             # (D=x); route: the subshell ends and D is gone
    if ("targets", k) not in t:
        # per name in the write targets of the route: $NAME and ${NAME}, and NAME as a whole word (re.findall of
        # (?<!\w)NAME(?!\w) per name before #296); bad: a name that a target holds as a word more often than as $NAME
        refs: Counter = Counter()
        bad = set()
        for w in _writes_of(command, ctxs, segs[k]):
            r = Counter(x or y for x, y in re.findall(r"\$(\w+)|\$\{(\w+)\}", w))
            n = Counter(re.findall(r"\w+", w))
            refs.update(r)
            bad.update(x for x in set(r) | set(n) if r[x] != n[x])
        t["targets", k] = (refs, bad)
    refs, bad = t["targets", k]
    used = refs[name]
    return (used > 0                             # a second NAME=, NAME+= or export NAME is a use outside the targets
            and name not in bad
            and t["names"][name] == 1 + used)


def _line_holds(command: str, segs: list[dict], ctxs: list[str], k: int) -> bool:
    """Every part of the line other than the route at part k (and the parts it pipes into, which the route checks)
    is on the list of `_line_part_ok` (Gate B round 6, R6-1). Once per route and line (#298)."""
    t = _tables(command, ctxs, segs)
    if ("holds", k) in t:
        return t["holds", k]

    def part_ok(j: int, before: bool) -> bool:   # _line_part_ok reads the route only as `start < route`
        if ("part_ok", j, before) not in t:
            t["part_ok", j, before] = _line_part_ok(command, segs, ctxs, j, segs[j]["start"] + (1 if before else 0))
        return t["part_ok", j, before]

    if "part_rest" not in t:                     # the parts that some route may not stand beside: read per route
        t["part_rest"] = [j for j, sg in enumerate(segs) if not (_in_heredoc(command, ctxs, sg) or part_ok(
            j, True) and part_ok(j, False))]
    last = _pipe_end(command, ctxs, segs, k)     # the route and the parts it pipes into: k to last
    route = segs[k]["start"]
    t["holds", k] = not _wrapped(command, segs, k) and all(k <= j <= last or part_ok(j, segs[j]["start"] < route)
                                                           or _target_assignment(command, segs, ctxs, j, k)
                                                           for j in t["part_rest"])
    return t["holds", k]


def _top_words(text: str, ctxs: list[str]) -> "list[tuple[int, int]] | None":
    """The words of a part as bash splits it, one walk: a space, tab or newline ends a word only outside quotes and
    $(…) (also a $(…) in double quotes), and not after a backslash (#299: the clauses of find are cut at these words,
    never inside code). None: a $(…) that does not close, so the words are not certain."""
    words, start, depth, i, n = [], None, 0, 0, len(text)
    while i < n:
        c, plain = text[i], ctxs[i] == ""
        if plain and depth == 0 and c in " \t\n":
            if start is not None:
                words.append((start, i))
                start = None
            i += 1
            continue
        if start is None:
            start = i
        if plain and c == "\\":
            i += 2
            continue
        if ctxs[i] in ("", "dq") and c == "(" and (depth or text[i - 1:i] == "$"):
            depth += 1
        elif ctxs[i] in ("", "dq") and c == ")" and depth:
            depth -= 1
        i += 1
    if start is not None:
        words.append((start, min(i, n)))
    return None if depth else words


def _find_clauses(text: str, ctxs: list[str], word: str, parse: Parser) -> bool:
    """A find -exec clause starts the word: its program is the word, or a shell or launcher whose clause starts it.
    The view of next (#299) finds the openers and the ends as next does, in the raw text; the new view reads whole
    words with their quotes removed: an end is ;, or + after {} (for -exec and -execdir only), and a part whose words
    are not certain asks. A clause with no end overlaps the next ones: when the clause spans this call reads pass 4
    times the part, the line asks (#295). No rest of the part is copied, and each scan for the word is charged too.
    The bound is on the spans charged in one call; the tests measure the growth of whole lines up to 8 KB."""
    budget = 4 * len(text)                   # charged clause spans of this call (one call for each view and word)
    _FIND_WORK[0] += len(text)
    clauses = _find_clause_list(text, ctxs)
    if clauses is None:
        return True
    for first, a, stop in clauses:
        program = _base(_bare(first))            # \ssh, s''sh, "ssh" and $'ssh' are ssh (Gate B on 26a62598)
        if program == word:
            return True
        if program in _SHELLS | _LAUNCHERS | {"eval"} and stop > a:
            budget -= stop - a                   # the scan for the word is work too
            _FIND_WORK[0] += stop - a
            if budget < 0:
                return True
            clause = text[a:stop].rstrip().rstrip("\\").rstrip()   # next ends the part before ;, after its \
            if word in clause and classify(clause, parse).kind != "none":
                return True
    return False


def _find_quoted_start(command: str, sg: dict, ctxs: list[str]) -> str:
    """The ssh-family program of a find clause whose name holds quotes or a backslash (find . -exec s''sh h \\;): the
    text shows no ssh word there, so the walk over the words does not reach it (Gate B on 26a62598)."""
    a, b = sg["start"], sg["end"]
    text = command[a:b]
    if not re.search(r"[\\'\"]", text):
        return ""
    # Gate B r7: no walk over the options of a launcher (sudo --user root, env -S '…', timeout --signal KILL 5): a
    # quoted word of a clause that is an ssh-family name, or starts with one and a space (sh -c 's''sh h'), asks.
    # One pass over the words of the part; a clause finds its first such word by a binary search.
    words = _top_words(text, ctxs[a:b]) or [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]
    hits: list[tuple[int, str]] = []
    for s, e in words:
        w = text[s:e]
        if not re.search(r"[\\'\"]", w):
            continue                         # a plain ssh word: the walk over the words reads it
        if re.search(r"\$'[^']*\\", w):
            hits.append((s, "ssh"))          # $'\x73sh': an escape this check does not decode asks (Gate B r6)
            continue
        name = _base(_bare(w).strip().split(None, 1)[0]) if _bare(w).strip() else ""
        if name in SSH_CMDS:
            hits.append((s, name))
    if not hits:
        return ""
    k = 0
    for first, p, stop in _find_clause_list(text, ctxs[a:b]) or []:     # the clauses come in order of their start
        while k < len(hits) and hits[k][0] < p:
            k += 1                           # one cursor over the hits for all clauses (codex r8)
        if _base(_bare(first)) in _TEXT_SAFE_CMDS:
            continue                         # find . -exec grep 'ssh' {} +: a data command starts nothing
        if k < len(hits) and hits[k][0] < stop:
            return hits[k][1]
    return ""


def _shell_code(words: list[str], shell: str = "") -> list[str]:
    """The code of `sh -c CODE`, `bash -euo pipefail -c CODE`, `fish -C CODE`, `--command=CODE` (_shell_read), and
    the code of the reading before r9, each a text of its own (codex r10)."""
    code, _, _, alt = _shell_read(words, 0, len(words), shell)
    return [c for c in (code, alt) if c]


# the options that take the next word, as letters of a short option and as long options (bash -o, zsh --emulate)
_OPT_VALUE = {"sh": ("oO", ("--rcfile", "--init-file", "--emulate", "--command", "--init-command")),
              "fish": ("cCdofpD", ("--command", "--init-command", "--debug", "--debug-output", "--features",
                                   "--profile", "--rcfile", "--init-file")),
              "env": ("uCPS", ("--unset", "--chdir", "--split-string")),
              "su": ("cCsgGwu", ("--command", "--session-command", "--shell", "--group", "--supp-group",
                                 "--whitelist-environment", "--user"))}
_OPT_FLAGS = {"sh": "abcefhiklmnprstuvxBCDEHP", "fish": "ilnvhPN",      # the letters without a value; ksh -T takes one
              "env": "i0v", "su": "lmpfPhV"}
# the long options without a value: any other long option makes the read uncertain (r11)
_OPT_LONGS = {"sh": ("--login", "--noprofile", "--norc", "--posix", "--restricted", "--verbose", "--version", "--help",
                     "--debugger", "--dump-strings", "--dump-po-strings", "--noediting", "--pretty-print",
                     "--protected", "--interactive", "--no-rcs", "--no-globalrcs", "--"),
              "fish": ("--login", "--interactive", "--no-execute", "--print-rusage-self", "--private", "--no-config",
                       "--version", "--help", "--"),
              "env": ("--ignore-environment", "--null", "--debug", "--help", "--version", "--"),
              "su": ("--login", "--preserve-environment", "--fast", "--pty", "--help", "--version", "--")}
_KSH = {"ksh", "mksh", "ksh93", "pdksh", "oksh"}      # run the first operand as code where no such file exists (r11)
_DYNAMIC = re.compile(r"[$`?*\[]")                     # a word the shell expands: not a plain literal (r11)
_NOT_PATH = re.compile(r"[\s;'\"$`|&<>()]")            # an operand that is code, not a plain path


_CODE_RUNNER = re.compile(r"(?<![\w.-])(?:bash|sh|zsh|dash|ksh|ksh93|fish|ash|mksh|yash|posh|csh|tcsh|env|su|runuser|"
                          r"eval|busybox|toybox)(?![\w.-])")


def _literal(word: str) -> bool:
    """The word is a plain literal after quote removal: no $, backtick or glob character (r11)."""
    return not _DYNAMIC.search(word)


def _code_sure(word: str) -> bool:
    """A code word whose text this reader sees: not one expansion as a whole ($X, ${X}, $(…), `…`); code text that
    only holds a $ (bash -c '$1 h' _ ssh) is read as code (r10, r11)."""
    return not (word[:1] == "`" or word[:2] == "$(" or word[:1] == "$" and not re.search(r"\s", word))


def _known(kind: str, name: str) -> bool:
    """An option of the program that this reader knows (r11: any other makes the read uncertain)."""
    if name.startswith("--"):
        return name in _OPT_LONGS[kind] or name in _OPT_VALUE[kind][1]
    return name == "-" or name in _OPT_FLAGS[kind] + _OPT_VALUE[kind][0]


def _options(words: list[str], k: int, hi: int, kind: str, stop_at_word: bool = True):
    """Each option of the program before words[k], once, with its value: (letter or long name, value, next index).
    A value letter takes the rest of its word (env -S'x', su -cx, fish -c'x': r10) or the next word; a value letter
    of sh takes no word that starts with - (bash -xo -c is no -o value). -- ends the options; a word that is no option
    ends them (stop_at_word), or is passed as ("", word) for su, whose user may stand before its options (r9)."""
    letters, longs = _OPT_VALUE[kind]
    shell = kind in ("sh", "fish")
    while k < hi:
        w = words[k]
        k += 1
        if w == "--":
            yield w, "", k
            return
        if w.startswith("--"):
            name, eq, val = w.partition("=")
            if not eq and name in longs and k < hi:
                val, k = words[k], k + 1
            yield name, val, k
        elif w == "-":
            yield w, None, k                 # a shell ends its options here; su - root and env - go on
        elif w[:1] in ("-+" if shell else "-") and len(w) > 1:
            for m in range(1, len(w)):
                ch = w[m]
                if ch not in letters:
                    yield ch, None, k
                    continue
                glued = kind in ("env", "su") or kind == "fish" and ch in "cC"   # fish -oc x: -o takes x (r9)
                val = w[m + 1:] if glued else ""
                if not val and k < hi and not (kind == "sh" and words[k].startswith("-")):
                    val, k = words[k], k + 1
                yield ch, val, k
                if glued:
                    break
        elif stop_at_word:
            yield "", None, k - 1
            return
        else:
            yield "", w, k


def _shell_read(words: list[str], at: int, hi: int, shell: str = "") -> "tuple[str, int, bool, str]":
    """(code, end, sure, alt) for the shell at words[at]: each option once (bash -euo pipefail -c, -oc pipefail CODE,
    +O, -c - CODE, -c -- CODE); a c in an option word marks code, the first word after the options is the code.
    fish: -c and -C take their code as a value and run each of them. sure is False where code can run and is not
    found: bash -c at the end, fish -c --, an option letter this reader does not know (ksh -T 0 takes a value), a
    word with $ as an option or as the code (r10). r11: certainty is carried, never inferred from a candidate: an
    option or option value that is no plain literal ($, backtick, glob) or a long option this reader does not know
    makes sure False. A Korn shell runs a first operand that is no plain path as code (ksh 'true; ssh h').
    alt: the code of the reading before r9, a candidate of its own."""
    kind = "fish" if shell == "fish" else "sh"
    has_c, parts, sure, k, glued = False, [], True, at + 1, False
    for name, val, k in _options(words, at + 1, hi, kind):
        if name in ("--command", "--init-command") or kind == "fish" and name in ("c", "C"):
            parts.append(val or "")
            sure = sure and val not in (None, "", "--", "-") and _code_sure(val)
            glued = glued or bool(val) and words[k - 1][:1] == "-" and words[k - 1] != val     # fish -co/dev/null
        elif name == "" and not has_c and _base(shell) in _KSH and _NOT_PATH.search(words[k]):
            return words[k], k + 1, _code_sure(words[k]), ""     # ksh 'CODE': ksh93 runs it as code (r11)
        elif name and not _known(kind, name) or name == "" and not has_c and not _literal(words[k]) or \
                name not in ("", "--", "-") and not _literal(words[k - 1]):
            return "", k, False, ""          # the exact read ends: fail closed
        has_c = has_c or name == "c" and kind == "sh"
        if name in ("", "--", "-"):
            break
    if parts:                                # the reading before r10 took the next word for a glued code
        return "\n".join(parts), k, sure, words[k] if glued and k < hi else ""
    code, end, sure = (words[k], k + 1, _code_sure(words[k])) if has_c and k < hi else ("", k, not has_c)
    j, alt = _older_walk(words, at, hi)      # the reading before r9 counts too: the stricter of both
    return code, end, sure, words[j] if alt and j < hi and words[j] != code else ""


_WALK = _PerPass("walk", lambda: [None, 0, {}])   # the words, hi and the walk ends of the last word list (r12)
_WALK_VISITS = [0]                           # the words the walk reads: a test counts them


def _older_walk(words: list[str], at: int, hi: int) -> "tuple[int, bool]":
    """The options of the reading before r9 (-o alone takes a value; bash -lc -okdir ssh h), also past --: the end
    and whether one held a c. The result of each start is kept for the word list, so a later shell inside the walk
    (sh -- -/sh -- ..., sh -- -o sh -- -o ...) reuses it: each word is read once per list (r12, was quadratic)."""
    if _WALK[0] is not words or _WALK[1] != hi:
        _WALK[:] = [words, hi, {}]
    memo, path, j = _WALK[2], [], at + 1
    while j < hi and j not in memo and words[j][:1] in "-+" and len(words[j]) > 1:
        _WALK_VISITS[0] += 1
        path.append(j)
        j += 2 if words[j] in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file") else 1
    end, alt = memo[j] if j in memo else (min(j, hi), False)
    for p in reversed(path):
        alt = alt or words[p][1] != "-" and "c" in words[p]
        memo[p] = (end, alt)
    return end, alt


def _run_codes(words: list[str], lo: int = 0, hi: "int | None" = None) -> "list[tuple[int, str | None]]":
    """(index, code) for each code that the decoded words[lo:hi] run: the code of a shell (also after xargs, busybox
    or sudo), of env -S in any spelling (-iS, -P path -S, --split-string=), of su and runuser (-c after the user,
    su -s /bin/sh root -c) and of eval. code None: a program that runs code here and whose code this reader cannot
    find, from index on. Each word is read once: a program's reader takes its options, their values and its code,
    and the walk goes on after them, so a word inside an option value is never read as a program (codex r9). su
    reads its options also after a word that follows the user (su root foo -c CODE: GNU getopt) up to the next
    program; no reader copies the words after it, so a line of su words reads in linear time (r10)."""
    hi = len(words) if hi is None else hi
    out, i = [], lo
    while i < hi:
        name = _base(words[i].lower())
        if not _literal(words[i]) and (i == lo or _base(words[i - 1].lower()) in _LAUNCHERS):
            out.append((i, None))            # $SH -c, `echo bash` -c, /bin/ba?h -c: a program not named (r10, r11)
        if name in _SHELLS:
            code, end, sure, alt = _shell_read(words, i, hi, name)
            out += [(i, c) for c in (code, alt) if c] + ([] if sure else [(i + 1, None)])
            i = max(end, i + 1)
            continue
        if name in ("env", "su", "runuser"):
            kind, code, user, end = "env" if name == "env" else "su", "", False, i + 1
            for opt, val, end in _options(words, i + 1, hi, kind, kind == "env"):
                if opt and not _known(kind, opt) or val and not (_literal(val) if opt == "" else _code_sure(val)):
                    out.append((end - 1, None))      # su root `echo -c` CODE, su root $X, env --unknown (r11)
                if opt in (("S", "--split-string") if kind == "env" else ("c", "C", "--command", "--session-command")):
                    if not val or kind == "su" and val[:1] in "-+":
                        out.append((end, None))      # su -c -- CODE: the shell reads -- as an option (r10)
                    code = val or code
                    if kind == "env":
                        break
                elif kind == "su" and opt == "--":       # su root -- -c CODE: the shell gets the words after the
                    sub, _, sure, alt = _shell_read(words, end - user, hi, "sh")     # user; runuser -u x -- sh -c:
                    out += [(i, c) for c in (sub, alt) if c] + ([] if sure else [(end, None)])   # the walk goes on
                    break
                elif kind == "su" and opt == "" and user and _base(val.lower()) in _SHELLS | {"env", "su", "eval",
                                                                                              "runuser"}:
                    end -= 1                 # runuser -u x sh -c CODE: the walk goes on at sh
                    break
                elif opt == "" or opt == "u" and kind == "su":
                    user = True              # env: the first word that is no option (env A=1 sh -c: walk on)
                    if kind == "env":
                        break
            if code and kind == "env" and end < hi:      # env -S 'sh -c' CODE: the split words, then the rest
                code += "".join(" " + shlex.quote(w) for w in words[end:hi])
                end = hi
            if code:
                out.append((i, code))
            i = max(end, i + 1)
            continue
        if name == "eval" and i + 1 < hi:
            out.append((i, " ".join(words[i + 1:hi])))
            break                            # the code holds every later word: an eval after it is read there
        i += 1
    return out


_ANSI_ONE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
             "\\": "\\", "'": "'", '"': '"', "?": "?"}
_ANSI_NUM = re.compile(r"[0-7]{1,3}|x[0-9A-Fa-f]{1,2}")
_HEX = frozenset("0123456789abcdefABCDEF")


def _bash_word(word: str) -> "str | None":
    """The word as the shell passes it on, $'…' decoded where bash and zsh agree ($'\\x2dc' and $'\\055c' are -c: Gate
    B on 47233824): the one-letter escapes of _ANSI_ONE, \\nnn, and \\xHH with no hex digit after it (ksh93 reads
    all of them). None for any other escape (\\x{2d}, \\-,
    \\c, \\u: Gate B on d7086f7a), a NUL or a byte over 0x7f, an expansion, $"…", an unclosed quote. The caller then
    keeps the word as written, whose $ makes it no plain literal, so the exact read asks."""
    out, i, n = [], 0, len(word)
    while i < n:
        c = word[i]
        if c == "\\":
            if i + 1 >= n:
                return None
            out.append("" if word[i + 1] == "\n" else word[i + 1])
            i += 2
        elif c == "'":
            j = word.find("'", i + 1)
            if j < 0:
                return None
            out.append(word[i + 1:j])
            i = j + 1
        elif c == '"':
            i += 1
            while i < n and word[i] != '"':
                if word[i] in "$`":
                    return None
                if word[i] == "\\" and word[i + 1:i + 2] in ('"', "\\", "\n"):
                    out.append("" if word[i + 1] == "\n" else word[i + 1])
                    i += 2
                else:
                    out.append(word[i])
                    i += 1
            if i >= n:
                return None
            i += 1
        elif c == "$" and word[i + 1:i + 2] == "'":
            i += 2
            while i < n and word[i] != "'":
                if word[i] != "\\":
                    out.append(word[i])
                    i += 1
                    continue
                e, m = word[i + 1:i + 2], _ANSI_NUM.match(word, i + 1)
                if e in _ANSI_ONE:
                    out.append(_ANSI_ONE[e])
                    i += 2
                elif m:
                    t = m.group(0)
                    v = int(t[1:], 16) if t[0] == "x" else int(t, 8)
                    if not 0 < v < 0x80 or t[0] == "x" and word[m.end():m.end() + 1] in _HEX:
                        return None          # ksh93 takes every hex digit: $'\x02d'c is -c there (Gate B r3)
                    out.append(chr(v))
                    i = m.end()
                else:
                    return None              # \x{2d} (bash 3.2: -), \- (zsh: -), \c, \u, \U: not in the table
            if i >= n:
                return None
            i += 1
        elif c in "$`":
            return None
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _unquote(word: str) -> str:
    """A shell word as the shell passes it on: '…' literal, "…" with its four escapes, $'…' with its escapes
    (\\x73, \\163, \\u0073), a backslash outside quotes. One walk (r9: the code that a clause runs, exactly)."""
    out, i, n = [], 0, len(word)
    while i < n:
        c = word[i]
        if c == "\\":
            out.append(word[i + 1:i + 2] if word[i + 1:i + 2] != "\n" else "")
            i += 2
        elif c == "'" or c == "$" and word[i + 1:i + 2] == "'":
            ansi, i = c == "$", i + (2 if c == "$" else 1)
            j = i
            while j < n and word[j] != "'":
                j += 2 if ansi and word[j] == "\\" else 1
            part = word[i:min(j, n)]
            if ansi:
                try:
                    part = part.encode("latin-1", "backslashreplace").decode("unicode_escape")
                except (UnicodeDecodeError, ValueError):
                    pass
            out.append(part)
            i = j + 1
        elif c == '"' or c == "$" and word[i + 1:i + 2] == '"':
            i += 2 if c == "$" else 1
            while i < n and word[i] != '"':
                if word[i] == "\\" and word[i + 1:i + 2] in ('"', "\\", "$", "`", "\n"):
                    out.append(word[i + 1] if word[i + 1] != "\n" else "")
                    i += 2
                else:
                    out.append(word[i])
                    i += 1
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _decode(word: str) -> str:
    """A shell word without its quotes, its backslashes and the $ of $'…' and $"…"; the case stays (Gate B r8)."""
    return _dequote(re.sub(r"\$(?=['\"])", "", word))


def _find_clause_code(command: str, sg: dict, ctxs: list[str], parse: Parser, deny_only: bool = False) -> \
        "Verdict | None":
    """The strictest verdict of the code that a find clause runs, where it is not none: sh -c 'true; s''sh h',
    env -S 'A=1 s''sh h', su - root -c '…', bash -c 'find . -exec s''sh h \\;'. The code is read as a command, at
    the next depth, not by its first word (r8); a deny in it stays a deny, and the search goes on after an unknown
    for a deny (r9). A program that runs code that _run_codes cannot find asks when a later word of its clause names
    the ssh family (fail closed, r9). deny_only: the line asks already, only a deny counts, so only a code that shows
    a deny pattern is read (r10). Its text counts against the nested budget of the line (codex r10); classify()
    keeps the verdict of a text per view and depth, so no memo of its own is needed (r10 probe)."""
    a, b = sg["start"], sg["end"]
    text = command[a:b]
    if _DEPTH[2] + len(text) > _DEPTH[3]:    # a spent budget: no words are read (codex r11), the line fails closed
        from .ssh_consent import _deep
        plain = _bare(text)                  # a program that runs code, or a family word: the refusal of r10
        v = _deep(text) if _TOKEN_RE.search(plain) or _CODE_RUNNER.search(plain) else None
        return v if v and (v.kind == "deny" or not deny_only) else None
    spans = _top_words(text, ctxs[a:b])
    clauses = _find_clause_list(text, ctxs[a:b]) if spans else None
    if not clauses:
        return None
    _DEPTH[2] += len(text)
    words = [_decode(text[s:e]) for s, e in spans]           # quotes removed, as r8 read them (stricter)
    exact = [_unquote(text[s:e]) for s, e in spans]          # as the shell passes them on
    best, k, seen = None, 0, set()
    for first, p, stop in clauses:
        while k < len(spans) and spans[k][0] < p:
            k += 1                           # one cursor over the words for all clauses
        lo = k
        while k < len(spans) and spans[k][0] < stop:
            k += 1
        hi = k - (k > lo and words[k - 1] in (";", "+", ""))      # the end word (\; is \ alone in one view)
        if _base(_bare(first)) in _TEXT_SAFE_CMDS:
            continue
        last = None                          # the last family word of the clause, found once (codex r10)
        for at, code in _run_codes(exact, lo, hi) + _run_codes(words, lo, hi):
            if code is None:
                if last is None:
                    last = next((j for j in range(hi - 1, lo - 1, -1) if _TOKEN_RE.search(words[j])), -1)
                v = Verdict("unknown", [], "") if not deny_only and last >= at else None
            elif code in seen or code == command or deny_only and not _deny_text(code, [None]):
                continue
            else:
                seen.add(code)
                v = classify(code, parse)
            if v and v.kind != "none" and (not best or _RANK[v.kind] > _RANK[best.kind]):
                best = v
                if v.kind == "deny":
                    return v
    return None if deny_only or not best else best


def _deny_text(command: str, memo: list) -> bool:
    """A deny pattern shows in the line with its quotes and backslashes removed, or in the line as the shell decodes
    it ($'\\x72m'), once per line (memo): only then can a nested text add a deny after an unknown, so only then is it
    read on (r9, codex r10)."""
    if memo[0] is None:
        memo[0] = bool(_deny_lines(_bare(command)) or "$'" in command and _deny_lines(_bare(_unquote(command))))
    return memo[0]


def _find_codes(command: str, segs: list[dict], ctxs: list[str]) -> list[str]:
    """The code that the line runs and that names find: the text in backticks (echo `find …`) and the code of a shell,
    env -S, su -c or eval (bash -lc "find . -exec s''sh h \\;"). The parser cuts $(…) into parts, not backticks or
    such code (r7, r8). Where a program runs code that the reader cannot find, each later word that names find is
    read as code (fail closed, r10). The text of each part counts against the nested budget (codex r10)."""
    from .ssh_consent import _FIND_WORD
    codes, i, n = [], 0, len(ctxs)
    while i < n:
        if ctxs[i] != "backtick":
            i += 1
            continue
        j = i
        while j < n and ctxs[j] == "backtick":
            j += 1
        inner = command[i:j].strip("`")
        if _FIND_WORD.search(inner):
            codes.append(inner)
        i = j
    for sg in segs:                          # bash -lc, xargs sh -c, busybox sh -c, env -S, su -c, eval (r8)
        a, b = sg["start"], sg["end"]
        key = ("find-codes", command, a, b, _VIEW[0], _sh_view())
        if key in _NESTED:                   # once per part and view (codex r10)
            codes += _NESTED[key]
            continue
        if _DEPTH[2] + b - a > _DEPTH[3]:     # a spent budget: no words are read; where the part can run a find
            first = re.match(r"\s*\S*", command[a:b]).end()       # code, classify() of the part fails closed
            codes += [command[a:b]] if _FIND_WORD.search(command, a + first, b) else []
            continue
        spans = _top_words(command[a:b], ctxs[a:b]) or []   # the words as written: the parser drops env -iS, sudo
        _DEPTH[2] += b - a
        _NESTED[key] = []
        for words in (sg.get("words") or [], [_unquote(command[a + s:a + e]) for s, e in spans],
                      [_decode(command[a + s:a + e]) for s, e in spans]):
            found = _run_codes(words)
            at = min((j for j, c in found if c is None), default=len(words))
            _NESTED[key] += [c for _, c in found if c and _FIND_WORD.search(c)] + [
                w for w in words[at:] if _FIND_WORD.search(w)]
        codes += _NESTED[key]
    return [c for c in dict.fromkeys(codes) if c != command]


def _bare(word: str) -> str:
    """A word without its quotes, backslashes and the $ of $'…' and $"…" (find . -exec $'ss'h h: Gate B r6)."""
    return _decode(word).lower()


def _find_clause_list(text: str, ctxs: list[str]) -> "list[tuple[str, int, int]] | None":
    """(the first word of a clause as written, its start, the end of the clause) for each clause of a find part, in
    the view that reads now (see _find_clauses); None where the new view cannot be sure of the words."""
    clauses: list[tuple[str, int, int]] = []
    if _VIEW[0] == "legacy":
        ends, k = [e.start() for e in _NEXT_END.finditer(text)], 0
        for m in _NEXT_OPENER.finditer(text):
            p = m.end()
            while k < len(ends) and ends[k] < p:     # a cursor over the sorted ends: the openers come in order
                k += 1
            clauses.append((_FIRST_WORD.match(text, p).group(0), p, ends[k] if k < len(ends) else len(text)))
    else:
        words = _top_words(text, ctxs)
        if words is None:
            return None
        vals = [_decode(text[a:b]) for a, b in words]      # $'-exec', $';' (codex r8)
        n = semi = any_end = len(words)
        to_semi, to_any = [n] * n, [n] * n       # the next end after each word, one walk from the back
        for i in range(n - 1, -1, -1):
            to_semi[i], to_any[i] = semi, any_end
            if vals[i] == ";":
                semi = any_end = i
            elif vals[i] == "+" and i and vals[i - 1] == "{}":
                any_end = i
        for i in range(n - 1):
            if vals[i] in _FIND_EXEC:
                e = to_semi[i] if vals[i] in ("-ok", "-okdir") else to_any[i]
                if i + 1 < e:
                    clauses.append((text[words[i + 1][0]:words[i + 1][1]], words[i + 1][0],
                                    words[e][0] if e < n else len(text)))
    return clauses


_NEXT_OPENER = re.compile(r"(?:^|\s)-(?:exec|execdir|ok|okdir)\s+")
_NEXT_END = re.compile(r"\s(?:\\;|';'|\";\"|;|\+)(?=\s|$)")
_FIRST_WORD = re.compile(r"\S*")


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


_RUNS_ARG = re.compile(r"(?:^|[;&|(\n]|\b(?:exec|then|do|else|time|nohup|sudo|env|command))\s*\"?\$\{?[0-9]"
                       r"|\b[A-Za-z_]\w*=\"?\$\{?[0-9]")     # cmd=$1; "$cmd" h: a copy of an argument (r9)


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
         "watch": ({"-n", "--interval", "-d"}, 0), "unbuffer": (set(), 0), "busybox": (set(), 0),
         "toybox": (set(), 0)}
_XARGS_VALUED = {"-I", "-n", "-L", "-P", "-d", "-E", "-s", "-a", "-j", "-S", "-R", "--delimiter", "--max-args",
                 "--max-lines", "--max-procs", "--arg-file", "--eof", "--max-chars", "--process-slot-var", "--jobs",
                 "--sshlogin", "--joblog", "--results", "--colsep", "--timeout", "--delay", "--tagstring", "--halt",
                 "--env", "--workdir", "--wd", "--basefile", "--bf", "--return", "--transferfile", "--tf",
                 "--sshloginfile", "--slf", "--memfree", "--load", "--nice", "--retries", "-N"}
_FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}
_BODY = ("hd", "hdq", "hdx")            # the parser's contexts of a heredoc body
_PART_SEEN = _PerPass("part")           # id of a part: (part, ctxs, command, [spans, hidden program or None])


def _part_info(command: str, sg: dict, ctxs: list[str]) -> list:
    got = _PART_SEEN.get(id(sg))
    if got and got[0] is sg and got[1] is ctxs and got[2] is command:
        return got[3]
    info = [_word_spans(command, sg, ctxs), None]
    if len(_PART_SEEN) > _PARTS_KEPT:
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


# #301, #294: a substitution in the place of the program (a= $(x), nice sudo $(x), $(x)=$(y)); a text test
_NAME_EQ = re.compile(r"[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=")
_RUN_WORD = re.compile(r"(?:\$(?=')|[\w.:@%+,/=\\'\"-])+")
_OPENS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{"}
_EXPANSION = re.compile(r"\$\w+|\$[@*#?$!-]|\$\{[^}]*\}|`[^`]*`")


_WORDS_SEEN = _PerPass("word_starts")  # ("closers" or "starts", command): its table, the 16 used last in this pass


def _closers(command: str) -> dict:
    """Each ) and the offset of the ( it closes, counted without quotes."""
    got = _seen(_WORDS_SEEN, ("closers", command))
    if got is None:
        got = _closers_scan(command)
        _keep(_WORDS_SEEN, ("closers", command), got, 16)
    return got


def _closers_scan(command: str) -> dict:
    stack, got = [], {}
    for i, c in enumerate(command):
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            got[i] = stack.pop()
    return got


def _word_starts(command: str) -> list:
    """For each p the start of the word that ends at p, in one pass; a (…) in it is part of it: $(x), a=(1 2)."""
    got = _seen(_WORDS_SEEN, ("starts", command))
    if got is None:
        got = _word_starts_scan(command)
        _keep(_WORDS_SEEN, ("starts", command), got, 16)
    return got


def _word_starts_scan(command: str) -> list:
    closers, got = _closers(command), [0] * (len(command) + 1)
    for p in range(1, len(command) + 1):
        c = command[p - 1]
        got[p] = p if c in " \t\n;&|(" else got[closers[p - 1]] if p - 1 in closers else got[p - 1]
    return got


def _word_start(command: str, p: int) -> int:
    """The start of the word that ends at p (_word_starts)."""
    return _word_starts(command)[p]


def _program_place(command: str, w: int, end: int) -> bool:
    """The word command[w:end] is the program, or a launcher's option that builds it: after the start, a line break,
    ; & | ( or an opening keyword, behind NAME=value words and launchers (_WRAP) with their options. It reads each
    word before w once and stops at the first that no such run can hold."""
    from .ssh_consent import _back, _command_position
    words, q = [command[w:end]], w
    while True:
        r = q
        while r and (command[r - 1] in " \t" or _back(command, r) != r):     # blanks and backslash-newlines
            r = r - 1 if command[r - 1] in " \t" else _back(command, r)
        if not r or command[r - 1] in "\n;&|(":
            break
        s = _word_start(command, r)
        t = _back(command, s)
        if t and command[t - 1] not in " \t\n;&|(":
            return False                     # }\⏎then is one word to bash
        word = command[s:r]
        if word in _OPENS and _command_position(command, s):
            break                            # then a+=1 sudo $(t) (round 3: the stop is needed)
        if not (_NAME_EQ.match(word) or _RUN_WORD.fullmatch(word)):
            return False
        words.append(word)
        q = s
    words.reverse()
    i = next((j for j, x in enumerate(words) if not _NAME_EQ.match(x)), len(words) - 1)
    return _launched_at(words, i, lambda j: _dequote(words[j].replace("$'", "'")), {}, True) == len(words) - 1


def _parser_program(command: str, segs: list[dict], k: int, opener: int) -> bool:
    """The parser shows the $( at opener as the command word of its part (it removed a='x y', 2>x, coproc, !, sudo):
    bash runs what it prints. Not a part that continues the words after a substitution ($(a) $(b)), nor a part with
    a backslash-newline, which the joined view reads."""
    sg = segs[k - 2] if k > 1 else {}
    s = sg.get("start", 0)
    if sg.get("end") != opener + 1 or sg.get("words") != ["$"] or "\\\n" in command[s:opener]:
        return False
    while s and command[s - 1] in " \t":
        s -= 1
    o = _closers(command).get(s - 1, 0) if s else 0
    return not (s and command[s - 1] == ")" and command[o - 1:o] == "$")


def _subst_program(command: str, p: int, opener: int) -> bool:
    """The $( at opener after the = at p - 1 stands in the program's place: a= $(t) (the blank ends the assignment),
    $(x)=$(t), env --split-string=$(t). Not x=$(t), an assignment."""
    if p < opener:
        return _program_place(command, opener, opener + 2)
    w = _word_start(command, p)
    return not _NAME_EQ.fullmatch(command, w, p) and _program_place(command, w, p)


def _built_code(command: str, sg: dict, ctxs: list[str], code: str) -> bool:
    """#300: the code word of sh -c starts with an expansion, or is $'…': bash -c "$(…)", bash -c "$C", bash -c $'…'.
    The parser shows such a body masked, or with its quotes removed, so its words do not say what runs."""
    words = sg.get("words") or []
    j = words.index(code) if code in words[:8] else -1
    span = _part_info(command, sg, ctxs)[0][j] if j >= 0 else None
    if not span or re.match(r"\"?(?:QQ|`)", code):
        return bool(re.match(r"\"?(?:QQ|`)", code))       # the parser masked it: a $'…' or a $(…) word
    a = span[0] + (command[span[0]] == '"')
    return a < span[1] and command[a] in "$`" and ctxs[a] in ("", "dq")


_SHELL_SEEN = _PerPass("shell_seen")    # id of a part list: (parts, command, {index: (owner index, answer)})


def _fragment(segs: list[dict], k: int) -> bool:
    """The part k may continue a shell's words after a substitution: an option (bash $(:) -c '…') or the word after
    an option glued to it (bash -c$(:) '…'); the parser starts a part there."""
    return k > 1 and (segs[k].get("cmd", "")[:1] in ("-", "+") or bool(
        re.fullmatch(r"-\w+\$", (segs[k - 2].get("words") or [""])[-1])))


def _shell_view(command: str, segs: list[dict], ctxs: list[str], k: int) -> tuple:
    """(the index of the shell part, _shell_words). A shell part and the parts that continue it after substitutions
    are read once together, and each of them gets that one answer (codex: once per part was quadratic)."""
    seen = _SHELL_SEEN.get(id(segs))
    if not seen or seen[0] is not segs or seen[1] is not command:
        if len(_SHELL_SEEN) > 8:
            _SHELL_SEEN.clear()
        seen = _SHELL_SEEN[id(segs)] = (segs, command, {})
    memo = seen[2]
    if k in memo:
        return memo[k]
    from .ssh_consent import _continues_args
    owner = k
    if _base(segs[k].get("cmd", "")) not in _SHELLS:
        outer = _continues_args(command, segs, k) if _fragment(segs, k) else None
        if outer is None or _base(outer.get("cmd", "")) not in _SHELLS:
            memo[k] = (k, None)
            return memo[k]
        if "ids" not in memo:
            memo["ids"] = {id(x): i for i, x in enumerate(segs)}
        owner = memo["ids"][id(outer)]
        if owner in memo:
            memo[k] = (k, None)              # not one of the parts read with that shell
            return memo[k]
    parts, j = [owner], owner + 2
    while j < len(segs) and _fragment(segs, j) and _continues_args(command, segs, j) is segs[owner]:
        parts.append(j)
        j += 2
    words: list = []
    for i in parts:
        pw = segs[i].get("words") or []
        spans = _part_info(command, segs[i], ctxs)[0] if any("$" in w for w in pw) else [None] * len(pw)
        opt = next((j for j, w in enumerate(pw) if j and w[:1] == "-"), 0)
        for j, w in enumerate(pw):
            if i != parts[-1] and j == len(pw) - 1 and w.endswith("$"):
                w = w[:-1]                   # the opener of the substitution
                if not w:
                    continue
            elif 0 < j < opt and i == owner and _EXPANSION.fullmatch(w):
                continue                     # bash $x -c '…', bash `:` -c '…': read as if empty
            elif spans[j] and "$'" in command[spans[j][0]:spans[j][1]]:
                raw = command[spans[j][0]:spans[j][1]]
                w = _bash_word(raw)          # $'-c', 's'$'sh …', $'\x2dc'
                if w is None:
                    w = raw                  # $'\u002dc': not decoded; its $ makes the read ask
            elif not spans[j] and w[:2] == "$-":
                w = w[1:]                    # $'-c' where no span is found (ssh\ h): read as the option
            words.append(w)
    got = (_base(words[0]), words) if words and (len(parts) > 1 or words != segs[owner].get("words")) else None
    for i in parts:
        memo[i] = (owner, got)
    if k not in memo:
        memo[k] = (k, None)
    return memo[k]


def _shell_words(command: str, segs: list[dict], ctxs: list[str], k: int) -> "tuple[str, list[str]] | None":
    """#300: the shell and its words as bash runs them, when the parser shows them otherwise: $'-c' is -c, and the part
    after an empty substitution continues the shell's words (bash $(:) -c '…'). None when nothing changes."""
    return _shell_view(command, segs, ctxs, k)[1]


_CODE_NAMES = re.compile(r"(?<![\w-])(?:sh|bash|zsh|dash|ksh|fish|ash|mksh|eval|su|runuser|env)(?![\w-])")
_MARK = {"$": "\ue000", "`": "\ue001"}    # a $ or ` that bash passes on as text: no part start for the parser
_SKIP_HEAD = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "(", ")", "coproc"}
_DYN, _OPEN = "\ue002", "\ue003"         # an expansion in the flat line; a $( or ` that nothing closes
_SSH_NAMES = "(?:" + "|".join(sorted(map(re.escape, SSH_CMDS), key=len, reverse=True)) + r")(?![\w-])"
_SSH_WORD = re.compile(r"(?<![\w.-])" + _SSH_NAMES)
_SSH_ANY = re.compile(_SSH_NAMES)            # no word start: fish -C'ssh …' after an open $( (Opus round 6)
_READERS = _SHELLS | {"eval", "su", "runuser", "env", "xargs", "parallel"}
_PARAM = re.compile(r"[#!]?(?:[A-Za-z_]\w*|\d+|[@*#?$!-])(?:\[[^\]]*\])?(?:[:/#%^,@+=?}-]|$)")   # ${…} bash reads


def _subst_end(command: str, i: int) -> int:
    """The offset after the ) or } that closes the ( or { at i; a bracket in quotes, in $'…' or in a comment counts
    not: $(: '('), $(echo $'\\''), $(: # it's). -1 when nothing closes it: the caller asks."""
    opener, closer, stack, q, n = command[i], ")" if command[i] == "(" else "}", [""], "", len(command)
    i += 1
    while i < n:                             # stack: the quote state outside each open bracket
        c = command[i]
        if q == "'":
            q = "" if c == "'" else q
        elif c == "\\":
            i += 1                           # \$( and \${ open nothing (Opus round 6)
        elif q == "$":                       # $'…': \' is a quote in it
            q = "" if c == "'" else q
        elif q == '"' and c == '"':
            q = ""
        elif c == "$" and command[i + 1:i + 2] == opener or c == "(" == opener and not q:   # bash: ${x:-{a} is {a
            stack.append(q)
            q = ""
            i += c == "$"
        elif c == closer and not q:
            q = stack.pop()
            if not stack:
                return i + 1
        elif c == "$" and command[i + 1:i + 2] == "'" and not q:
            q, i = "$", i + 1
        elif c == "#" and not q and command[i - 1] in " \t\n;&|(":
            j = command.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c in "'\"" and not q:
            q = c
        i += 1
    return -1


def _flatten(command: str) -> str:
    """The line with each expansion outside single quotes ($(…), $((…)), `…`, ${…}, $x) as the mark _DYN and $'…'
    read as '…': the words bash builds when each expansion is empty, with the place of each. One pass; quotes stay
    for the word split."""
    out, i, n, q = [], 0, len(command), ""
    while i < n:
        c, nxt = command[i], command[i + 1:i + 2]
        if q == "$" and c == "\\":
            out.append({"'": "'\\''", "\\": "\\"}.get(nxt, command[i:i + 2]))    # $'\'' is a literal quote
            i += 2
            continue
        if q in ("'", "$"):
            q = "" if c == "'" else q
        elif c == "\\":
            out.append(_MARK.get(nxt, nxt) if q and nxt in "$`" else command[i:i + 2])   # "\$(x)" passes $(x) on
            i += 2
            continue
        elif c == "$" and nxt == "'" and not q:
            q, i = "$", i + 2                # $'…' as '…' (an escape other than \' and \\ stays as written)
            out.append("'")
            continue
        elif c == "$" and nxt in ("(", "{") or c == "`":
            j = _subst_end(command, i + 1) if c == "$" else command.find("`", i + 1) + 1
            if j <= 0 or nxt == "{" and not _PARAM.match(command, i + 2, j):
                out.append(_OPEN)            # not closed, or a bad substitution (${y fish …}): the line asks
                break
            out.append(_DYN)
            i = j
            continue
        elif c == "$" and re.match(r"[\w@*#?$!-]", nxt):
            i += 2
            while (nxt.isalpha() or nxt == "_") and i < n and (command[i].isalnum() or command[i] == "_"):
                i += 1
            out.append(_DYN)
            continue
        elif c == "#" and not q and (not i or command[i - 1] in " \t\n;&|()"):
            j = command.find("\n", i)        # a comment starts only at a word start: sh -c a#b'; …' runs both
            i = n if j < 0 else j
            continue
        elif c == "'" and not q:
            q = "'"
        elif c == '"':
            q = "" if q == '"' else '"'
        out.append(c)
        i += 1
    return "".join(out)


def _codes_of(words: list[str], piped: bool, prev: list[str]) -> "tuple[list[str], str]":
    """The code a part runs in a nested shell, its words after quote removal: sh -c, eval, su -c, env -S and a
    here-string into a shell, behind launchers and xargs; and apart the text of echo or printf piped into it."""
    from .ssh_consent import _shell_code
    i = 0
    while i < len(words) and (words[i] in _SKIP_HEAD or _NAME_EQ.match(words[i]) or re.match(r"\d*[<>]|&>", words[i])):
        i += 2 if re.fullmatch(r"\d*(?:[<>]+|>&|<&|&>+)", words[i]) else 1
    if i < len(words) and _base(words[i]) in ("xargs", "parallel"):
        i += 1
        while i < len(words) and (words[i].startswith("-") or words[i].isdigit()):
            i += 2 if words[i] in _XARGS_VALUED else 1
    j = _launched_at(words, i, lambda m: words[m], {}, True)
    codes = []
    for m in range(i, min(j + 1, len(words))):        # env -S 'A=1 ssh …': the split string is a command line
        x = words[m]
        if x.startswith("--split-string") or re.match(r"-[A-Za-z]*S", x):
            rest = x.split("=", 1)[1] if x[1] == "-" and "=" in x else "" if x[1] == "-" else x[x.index("S") + 1:]
            tail, k = ([rest] if rest else []) + words[m + 1:], 0
            while tail[k:k + 2] == ["env", "-S"]:     # env -S env -S …: one level, not one per env (Opus round 5)
                k += 2
            codes.append(" ".join(tail[k:]))
            break
    w = words[j:]
    name = _base(w[0]) if w else ""
    if name == "eval":
        codes.append(" ".join(w[1:]))
    elif name in ("su", "runuser"):
        for m, x in enumerate(w[1:], 1):
            if x in ("-c", "--command") and m + 1 < len(w) or x.startswith("--command="):
                codes.append(w[m + 1] if x in ("-c", "--command") else x[10:])
                break
    elif name in _SHELLS:
        codes += [x[2:] for x in w[1:] if re.match(r"-[cC].", x) and not x.startswith("--")]
        codes += _shell_code(w, name)        # -euo pipefail, -c - CODE: the reader of #299
        main, end, _, _ = _shell_read(w, 0, len(w), name)
        if not main and end < len(w) and w[end][:1] == "-" and len(w[end]) > 1:
            codes.append(None)               # bash - -c CODE runs a file named -c: not read (as before the merge)
        codes += [w[m + 1] if x == "<<<" else x[3:] for m, x in enumerate(w)
                  if x.startswith("<<<") and (x != "<<<" or m + 1 < len(w))]
        if piped and prev and _base(prev[0]) in ("echo", "printf"):
            return codes, " ".join(prev[1:])      # printf %s 'ssh …': %s as a program with ssh asks too
    return codes, ""


def _flat_codes(command: str, parse: Callable) -> "list[str | None]":
    """#300: each code the line gives a nested shell, as bash reads it after quote removal (_codes_of) when each
    expansion is empty (_flatten), the text of echo or printf piped into a shell too. Each part is split once.
    None: a code the line does not show exactly (Gate B round 5): a $( that nothing closes, or an expansion before
    a shell or launcher and a later word with an ssh-family name in its text (sudo -u "$u" sh -c 's''sh h x': "$u"
    may be no word, an option or a value, so the place of each later word is not known)."""
    flat = _flatten(command)
    codes: list = [None] if _OPEN in flat and _SSH_ANY.search(re.sub(r"['\"\\]", "", command)) else []
    if not _CODE_NAMES.search(re.sub(r"['\"\\\ue002]", "", flat)):     # s''h -c is sh -c
        return codes
    prev: list = []
    for sg in parse(flat)[0]:
        try:
            words = [w.replace("\ue000", "$").replace("\ue001", "`")
                     for w in shlex.split(flat[sg["start"]:sg["end"]])]
        except ValueError:
            words = []                       # an open quote: the line asks for it elsewhere
        dyn = next((m for m, w in enumerate(words) if _DYN in w or not w), len(words))   # bash "" -c: ask too
        words = [w.replace(_DYN, "") for w in words]
        ssh = next((m for m, w in enumerate(words) if _SSH_WORD.search(w)), -1)
        if dyn < ssh and not _SSH_WORD.fullmatch(words[ssh]) and any(_base(w) in _READERS for w in words[:ssh]):
            codes.append(None)
        got, text = _codes_of(words, bool(sg.get("piped")), prev)
        codes += got + [text]
        prev = words
    return [c for c in codes if c is None or c.strip()]


def _nested_call(command: str, parse: Callable, classify: Callable, asks: bool = False) -> list:
    """The call for the codes of the nested shells of the line (_flat_codes): deny if one denies, else unknown if
    one starts an ssh-family program or cannot be read exactly: its host need not be the host of a call read
    already (Gate B rounds 4 and 5). classify reads each level once and asks at its depth cap (_NEST_MAX). After
    the line asks, only a code that shows a deny is read (#299 codex r10)."""
    from .ssh_consent import Call, _deny_text
    got: list = []
    for code in _flat_codes(command, parse):
        if (asks or got) and (code is None or not _deny_text(code, [None])):
            continue
        v = None if code is None else classify(code, parse)
        if v is not None and v.kind == "deny":
            return [Call("ssh", "", "deny", v.why)]
        if v is None or v.kind != "none":
            got = [Call("ssh", "", "unknown", "an ssh-family start in the code of a nested shell", "form")]
    return got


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

    def plain(j: int) -> str:                 # a masked word as written, its quotes removed; \sudo is sudo
        return _dequote(command[spans[j][0]:spans[j][1]]) if "Q" in words[j] and spans[j] else words[j].lstrip("\\")

    n = len(pre)
    def assigns(j: int) -> bool:              # a+=1, a[1]=x, the tail of a="$(t)": the parser keeps it as a word
        w = _word_start(command, spans[j][1]) if spans[j] else -1
        return bool(_NAME_EQ.match(plain(j)) or 0 <= w < spans[j][0] and not re.search(r"[$`]", plain(j))
                    and _NAME_EQ.match(command, w))

    while n < len(words) - 1 and assigns(n):
        n += 1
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


_RUNS_TEXT_LAST = _PerPass("runs_text")    # "last": (segs, ctxs, command, answer)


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
_ZSH_LAST = _PerPass("zsh")      # "last": (ctxs, command, answer)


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
    return [(c, "") if q == '"' else ("", c) for _, _, q, c in _quoted_spans(text)]


def _quoted_spans(text: str) -> "list[tuple[int, int, str, str]]":
    """The strings of _quoted_strings as (start, end after the closing quote, quote, content)."""
    out, k, ends = [], 0, {'"': 0, "'": 0}
    while k < len(text):
        q = text[k]
        if q in ends and k >= ends[q]:
            m = _OPEN_QUOTE[q].match(text, k)
            if text[m.end():m.end() + 1] == q:
                out.append((k, m.end() + 1, q, m.group(1)))
                k = m.end() + 1
                continue
            ends[q] = m.end()
        k += 1
    return out


from .ssh_consent import (  # noqa: E402
    _COPY_ARG, _COPY_PORT, _COPY_RETARGET, _DAEMON_RE, _HOST_RE, _SPEC_RE, _SSHFS_PROGRAM, _URI_RE, _USER_RE,
    _o_option, _one, _DEPTH)


def _copy_call(cmd: str, words: list[str]) -> "tuple[list[str], str]":
    """The host keys ([user@]host[:port]) of an scp/sftp/rsync/sshfs/ssh-copy-id call, or a reason it cannot be
    read. A URI host and a colon host are parsed apart, so scp://web1/ and scp://db1/ never share a key."""
    opt: dict = {}
    targets: list[str] = []
    i = 1
    while i < len(words):
        w = words[i]
        if w.startswith("--"):
            if cmd == "rsync" and w.startswith("--port"):
                if w.startswith("--port="):
                    opt.setdefault("ports", []).append(w.split("=", 1)[1])
                elif i + 1 < len(words):
                    opt.setdefault("ports", []).append(words[i + 1])
                    i += 1
            i += 1
            continue
        if w.startswith("-") and w != "-":
            flags = w[1:]
            for k, f in enumerate(flags):
                if f in _COPY_RETARGET.get(cmd, set()):
                    return [], f"the option -{f} sends the connection elsewhere or runs a program"
                if f in _COPY_ARG.get(cmd, set()):
                    val = flags[k + 1:] or (words[i + 1] if i + 1 < len(words) else "")
                    if f == "o":
                        for item in (val.split(",") if cmd == "sshfs" else [val]):
                            if cmd == "sshfs" and _SSHFS_PROGRAM.match(item.strip()):
                                return [], "an sshfs option runs another ssh program"
                            if cmd == "sshfs" and "=" not in item and " " not in item.strip():
                                continue     # an sshfs flag such as reconnect
                            why = _o_option(item, opt)
                            if why:
                                return [], why
                    if f == _COPY_PORT.get(cmd):
                        opt.setdefault("ports", []).append(val)
                    i += 1 if flags[k + 1:] else 2
                    break
            else:
                i += 1
            continue
        targets.append(w)
        i += 1
    if opt.get("fwd"):
        return [], f"the option {opt['fwd']} forwards or sends the environment"
    hosts = []
    for w in targets:
        if "[" in w and "]:" in w:
            return [], "a bracketed (IPv6) host this hook does not read"
        users, ports = list(opt.get("users", [])), list(opt.get("ports", []))
        m = _URI_RE.match(w)
        daemon = bool(m and w.startswith("rsync://")) or (cmd == "rsync" and bool(_DAEMON_RE.match(w)))
        if cmd == "rsync" and not daemon:
            ports = []                       # --port is the daemon's; host:path goes over ssh, port 22 (Gate B)
        if m:
            users.append(m.group(1) or "")
            ports.append(m.group(3) or "")
            host = m.group(2)
        elif cmd in ("sftp", "ssh-copy-id") and w is targets[-1] and not _SPEC_RE.match(w) and "/" not in w:
            u, _, host = w.rpartition("@")
            users.append(u)
        else:
            m = _SPEC_RE.match(w)
            if not m:
                continue                     # a local path
            users.append(m.group(1) or "")
            host = m.group(2)
        (user, two_users), (port, two_ports) = _one(users), _one(ports)
        if two_users or two_ports:
            return [], "two users or two ports for one connection"
        if not _HOST_RE.match(host) or (user and not _USER_RE.match(user)) or (port and not str(port).isdigit()):
            return [], "a host or user built at run time or with odd characters"
        hosts.append(f"{user + '@' if user else ''}{host}{':' + port if port else ''}")
    return hosts, ""
