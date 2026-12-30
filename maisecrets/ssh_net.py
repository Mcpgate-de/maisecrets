"""C21 (#304): the last net of a line. Where the reader of C21 gives none, read or write, a line asks (unknown) when it
holds an ssh-family start that the reader cannot read exactly. Each check reads the text once and is linear; none
reads the code, each only finds a form:

- a view of the line with every quote removed and every escape decoded (s''sh, $'\\x73sh', printf '\\163sh') shows an
  ssh-family word that the line does not show as written: a here-string, a pipe, a heredoc or su gives it to a shell;
- an expansion glued to a part of an ssh-family name ($(printf s)sh, ssh$x, ssh${x}), or a glob in a program word that
  matches one (/usr/bin/s[s]h);
- sudo -s or -i (--shell, --login) with code that names the ssh family;
- a variable that holds an ssh-family program and is expanded on the line (x=ssh; find . -exec sh -c "$x h" \\;);
- an osascript script that runs shell code where the reader of #304 does not read the script: behind a launcher or in
  quotes, from a pipe, a process substitution or a file, beside a second heredoc, over the length limit, or built with
  a variable, ¬, concat, join, fromCharCode, an octal escape or argv;
- a program word that can be an ssh-family name built at run time (#309): a brace expansion (s{s,}h), expansions
  joined to each other or to letters ($x$y, s${x:-s}h, $(echo ss)h), a ${…} that changes a value (${x/X/s}), a
  default that names the family (${y:-ssh}), an array that holds or joins to the name; also behind a launcher with
  option values (nice -n 5 s?h), in the code of sh -c or eval, and in a `…` (a JXA template: `s${"s"}h h`);
- text from a decoder (rev, base64 -d, tr, …) that a pipe or a process substitution gives to a shell, or a
  substitution in the program word that runs one ($(echo hss | rev) h).

A line that asks already and holds a deny pattern after its ANSI-C escapes are decoded ($'\\x72m -rf /') denies;
the text of a lone echo or printf is no command there."""
from __future__ import annotations

import fnmatch
import re

from .ssh_consent import MAX_READ, Call, Parser, Verdict, _RANK, _TOKEN_RE, _command_position

_NAMES = ("ssh", "autossh", "mosh", "scp", "sftp", "sshfs", "ssh-copy-id", "sshpass", "pssh", "rsync")
# a part of a name next to an expansion builds the name: two letters or more with an s in them, or a whole name
_PARTS = frozenset(n[i:j] for n in _NAMES for i in range(len(n)) for j in range(i + 2, len(n) + 1)
                   if "s" in n[i:j] or n[i:j] in _NAMES)
_ONE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
_ESC = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|0?([0-7]{1,3})|(.))", re.S)
_GLUED_OPTION = re.compile(r"(?:^|\s)-[A-Za-z]{1,4}$")
_EXPANSION = r"(?:\$\([^()]*\)|`[^`]*`|\$\{[^{}]*\}|\$[A-Za-z_]\w*(?!\w)|\$[0-9@*#?$!-])"
_GLUED_AFTER = re.compile(_EXPANSION + r"[\"']*([A-Za-z-]{2,11})(?![\w.-])")
_GLUED_BEFORE = re.compile(r"(?<![\w.$-])([A-Za-z-]{2,11})[\"']*(?=\$[({A-Za-z_0-9@*#?!-]|`)")
_GLOB_WORD = re.compile(r"(?:[+@!?*]\([^()\s]*\)|[^\s;&|()<>])+")
_GLOB = re.compile(r"[*?\[]|[+@!]\(")
_EXTGLOB = re.compile(r"[+@!?*]\([^()]*\)")               # ksh and bash extglob: s+(s)h, s@(s)h
_CLASS = re.compile(r"\[[!^]?\]?(?:\[:[a-z]+:\]|[^\]])*\]")  # s[^x]h, ss[[:alpha:]]: any one character
_GLOB_PART = re.compile(r"\[[^\]]*\]?|[*?]")
_LETTER = re.compile(r"[a-z]")
_LAUNCHER = re.compile(r"(?:^|[\s;&|(])(?:sudo|doas|env|exec|command|nice|nohup|time|xargs|-exec|-execdir|-ok|busybox)"
                       r"[ \t]+(?:-\S+[ \t]+)*$")
_SUDO = re.compile(r"(?<![\w.-])(?:sudo|doas)(?=[ \t])")
_WORD = re.compile(r"""(?:"(?:[^"\\]|\\.)*"|'[^']*'|\\.|[^\s"'\\;&|])+""")
_SUDO_VALUED = set("ugCDhpRrtTU")
_SPLIT = re.compile(r"[;&|\n`]|\$\(")
_SUDO_LONG_VALUED = {"--user", "--group", "--close-from", "--chdir", "--host", "--prompt", "--chroot", "--role",
                     "--type", "--command-timeout", "--other-user"}
_ASSIGN = re.compile(r"(?:^|(?<=[\s;&|(`]))(?:(?:export|local|declare|typeset|readonly)[ \t]+(?:-\w+[ \t]+)*)?"
                     r"([A-Za-z_]\w*)=")
_VALUE_END = re.compile(r"[\s;&|(`<>]")
_USE = re.compile(r"\$\{?([A-Za-z_]\w*)")
_OSA = re.compile(r"(?<![\w.-])osascript(?![\w.-])", re.I)
_OSA_LAUNCHED = re.compile(r"(?<![\w.-])(?:xargs|parallel|-exec|-execdir|-ok|-okdir)[ \t][^;&|\n]{0,256}?"
                           r"(?<![\w.-])osascript(?![\w.-])", re.I)
_MARK = re.compile(r"(?i)\bdo\s+(?:shell\s+)?script\b|\brun\s+script\b|doShellScript|doScript|NSTask|launchedTaskWith")
_UNREAD = re.compile(r"¬|\.concat\s*\(|\.join\s*\(|fromCharCode|\\[0-7]|\bargv\b"
                     r"|[\w)\]][ \t]*(?<![&>])&(?![&>])[ \t]*[\w(\"']|[\"')][ \t]*(?<![&>])&(?![&>])[ \t]*[\w(]"
                     r"|[\w)\]][ \t]*\+[ \t]*[\w(\"'`]|[\"'`)][ \t]*\+[ \t]*[\w(]")
_WHY = {"view": "an ssh-family word that shows only with its quotes removed or its escapes decoded",
        "glued": "an ssh-family name built at run time from an expansion and a part of the name",
        "glob": "a program word whose glob can match an ssh-family program",
        "sudo": "sudo -s or -i with code that names the ssh family",
        "var": "a variable that holds an ssh-family program, expanded on the line",
        "osa": "an AppleScript that runs shell code which this hook cannot read",
        "built": "a program name built at run time that can be an ssh-family program",
        "decoded": "decoded text that runs as a command"}


def _view(command: str) -> "tuple[str, list[int]]":
    """The line with every quote removed and every backslash escape decoded, and the index in the line of each of its
    characters. No quote state: an escape in single quotes is decoded too (printf, echo -e and osascript read it)."""
    out, at, i, n = [], [], 0, len(command)
    while i < n:
        c = command[i]
        if c == "$" and command[i + 1:i + 2] in ("'", '"'):
            i += 1                               # $'…' and $"…": the $ goes with the quotes
            continue
        if c in "'\"":
            if _GLUED_OPTION.search("".join(out[-6:])):
                out.append(" ")                  # su -c'…', fish -lC'…': the code starts a word
                at.append(i)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            m = _ESC.match(command, i)
            x, u, big, octal, one = m.groups()
            code = x or u or big
            if code or octal:
                v = int(code, 16) if code else int(octal, 8)
                out.append(chr(v) if 0 < v < 0x110000 and not 0xD800 <= v < 0xE000 else " ")
                at.append(i)
            else:
                out.append(_ONE.get(one, one))
                at.append(i)
            i = m.end()
            continue
        out.append(c)
        at.append(i)
        i += 1
    return "".join(out), at


def _hidden(command: str, view: str, at: list) -> "str | None":
    """The line with each ssh-family word that shows only in the view written out (s''sh as ssh'', $'\\x73sh' as
    $'ssh'), the quotes of the word moved after it so that each quote keeps its pair; None when there is none."""
    out, last = [], 0
    for m in _TOKEN_RE.finditer(view):
        a, b = m.span()
        s, e = at[a], at[b - 1]
        e = _ESC.match(command, e).end() if command[e] == "\\" else e + 1    # ss\x68: the whole escape
        raw = command[s:e]
        if raw != m.group(0) and s >= last:
            out += [command[last:s], m.group(0), "".join(ch for ch in raw if ch in "'\"")]
            last = e
    return "".join(out) + command[last:] if out else None


def _glued(command: str) -> bool:
    ticks: "list[int] | None" = None
    j = 0

    def opens(k: int) -> bool:               # a backtick after an even number of them opens a substitution
        nonlocal ticks, j
        if ticks is None:
            ticks = [i for i, ch in enumerate(command) if ch == "`" and command[i - 1:i] != "\\"]
        while j < len(ticks) and ticks[j] < k:   # k rises in a pass: one cursor per pass, no search
            j += 1
        return j % 2 == 0

    for m in _GLUED_AFTER.finditer(command):
        if m.group(1).lower() in _PARTS and (command[m.start()] != "`" or opens(m.start())):
            return True
    j = 0
    for m in _GLUED_BEFORE.finditer(command):
        if m.group(1).lower() in _PARTS and (command[m.end():m.end() + 1] != "`" or opens(m.end())):
            return True
    return False


def _glob(command: str) -> bool:
    for m in _GLOB_WORD.finditer(command):
        word = m.group(0)
        if not _GLOB.search(word) or "=" in word:
            continue                             # f=/opt/a*: a value, not a program
        base = word.rsplit("/", 1)[-1].replace('"', "").replace("'", "").lower()
        if not base or len(base) > 32 or not _GLOB.search(base) or not _LETTER.search(_GLOB_PART.sub("", base)):
            continue                             # *, [A-Z]*: no letter of a name, no ssh-family program
        wide = _CLASS.sub("?", _EXTGLOB.sub("*", base))
        if not any(fnmatch.fnmatchcase(n, base) or fnmatch.fnmatchcase(n, wide) for n in _NAMES):
            continue
        s = m.start()
        if _command_position(command, s, join=False) or _LAUNCHER.search(command, max(0, s - 64), s):
            return True
    return False


def _sudo(command: str) -> bool:
    """sudo -s or -i whose code names the ssh family as written. A name that shows only in the view is written out
    by _hidden before, and the line is read again."""
    done = 0                                     # one cursor: a word that a walk read is not walked again

    def take(pos: int) -> "int | None":          # the end of an option value; None where the walk stops
        nonlocal resume
        w = _WORD.search(command, pos)
        if not w or command[pos:w.start()].strip(" \t"):
            return None                          # no value in this command
        if _SPLIT.search(w.group(0)):            # 'a;b', "$(…)" or a quote that runs into the next command
            if resume is not None:
                return None                      # a second one: the walk began in quotes
            resume = w.start()                   # a sudo in the word is walked too
        return w.end()

    for m in _SUDO.finditer(command):
        if m.start() < done:
            continue
        pos, shell, ends, resume = m.end(), False, False, None
        while True:
            w = _WORD.search(command, pos)
            if not w or command[pos:w.start()].strip(" \t"):
                break                            # the end of the command: a newline, ; & |
            word, pos = w.group(0), w.end()
            if word == "--" and not ends:
                ends = True
                continue
            if ends or not word.startswith("-"):
                if shell and _TOKEN_RE.search(command, w.start(), w.end()):
                    return True
                pos = w.start()                  # sudo sudo -s …: the operand can be the next sudo
                break
            if word.startswith("--"):
                name = word.split("=", 1)[0]
                shell = shell or name in ("--shell", "--login")
                if name in _SUDO_LONG_VALUED and "=" not in word:
                    end = take(pos)
                    if end is None:
                        break
                    pos = end
                continue
            valued = next((k for k, ch in enumerate(word[1:], 1) if ch in _SUDO_VALUED), len(word))
            shell = shell or bool(set(word[1:valued]) & {"s", "i"})
            if valued == len(word) - 1:
                end = take(pos)
                if end is None:
                    break
                pos = end
        done = pos if resume is None else resume
    return False


def _var(command: str, view: str, at: list) -> bool:
    names, n, j = set(), len(view), 0
    for m in _ASSIGN.finditer(command):
        while j < n and at[j] < m.end():         # the matches rise: one cursor over the view, no search
            j += 1
        i = j
        while i < n and view[i] in " \t":
            i += 1
        e = _VALUE_END.search(view, i)           # the first word of the value; it ends before the next assignment
        word = view[i:e.start() if e else n].lower()     # İ.lower() is 2 characters: lower the word, not the view
        if any(word == p or word.endswith("/" + p) for p in _NAMES):
            names.add(m.group(1))
    return bool(names) and any(m.group(1) in names for m in _USE.finditer(command))


def _osa(command: str, view: str, parse: "Parser | None") -> bool:
    first = _OSA.search(view)
    if not first or not _MARK.search(command):
        return False
    if parse is None or len(command) > MAX_READ:
        return True
    if _OSA_LAUNCHED.search(view):
        return True                          # the argument of xargs or find -exec, also in nested code
    from .ssh_line import _cmd_name, _forget
    try:
        osa = [sg for sg in parse(command)[0] if _cmd_name(sg) == "osascript"]
    finally:
        _forget()                            # the pass has ended: its tables stay empty (#306)
    for sg in osa:                           # a script from stdin or a file; a heredoc beside another on its line
        s, heredoc = sg["start"], sg.get("heredoc")
        if not ("-e" in (sg.get("words") or []) or heredoc or "<<<" in command[s:sg["end"]]):
            return True
        if heredoc:
            end = command.find("\n", s)
            if command.count("<<", command.rfind("\n", 0, s) + 1, len(command) if end < 0 else end) > 1:
                return True
    return bool(osa) and bool(_UNREAD.search(command, osa[0]["start"]))


# #309: a word, a part of a word, the names of the forms that build a program, and the launchers with their options
# that take a value and their fixed operands (timeout 5, chrt 10)
_BUILT_WORD = re.compile(r"(?:\$\([^()`]*\)|`[^`]*`|\$\{[^{}]*\}|[^\s;&|()<>`])+")
_PIECE = re.compile(r"(\$\([^()`]*\)|`[^`]*`)|(\$\{[^{}]*\}|\$(?:[A-Za-z_]\w*|[0-9@*#?$!-]))"
                    r"|\{([^{}\s]{0,64})\}|(\[[!^]?\]?[^\]]{0,32}\]|[*?])|(.)", re.S)
_DOLLAR = re.compile(r"\$(?:\{[^{}]*\}|\([^()]*\)|[A-Za-z_]\w*|[0-9@*#?$!-])|`[^`]*`")
_ASSIGN_WORD = re.compile(r"[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=")
_ARRAY = re.compile(r"(?<![\w$])([A-Za-z_]\w*)=\(([^()]*)\)")
_SUBST_OP = re.compile(r"(?:[A-Za-z_]\w*|[0-9]+|[@*])(?:\[[^\]]*\])?(:?[-=+])(.*)", re.S)
_CHANGE_OP = re.compile(r"![A-Za-z_]|[A-Za-z_]\w*(?:\[[^\]]*\])?(?:/|#|%|,|\^|:[^-=+?])")
_SHELL_NAMES = frozenset(("sh", "bash", "zsh", "ksh", "ksh93", "dash", "ash", "mksh", "fish", "csh", "tcsh", "yash",
                          "posh", "oksh", "rbash", "busybox"))
# programs that decode or scramble text; tr only with a letter set (tr a-z n-za-m), not tr -d '\r'
_DECODERS = frozenset(("rev", "tr", "base64", "base32", "basenc", "xxd", "uudecode", "openssl", "gunzip", "zcat",
                       "bzcat", "xzcat", "unxz"))
_TR_LETTERS = re.compile(r"[ \t]+[^-\s;&|]*[A-Za-z]-[A-Za-z]")
_RUNS_C = re.compile(r"[^;&|\n]{0,64}?(?:^|[ \t])(?:-[A-Za-z]*c|--command)(?=[\s=]|$)")
_LONG_VALUED = _SUDO_LONG_VALUED | {"--signal", "--kill-after", "--unset", "--adjustment", "--class", "--classdata",
                                    "--input", "--output", "--error", "--replace", "--max-args", "--max-procs",
                                    "--delimiter", "--arg-file"}
_READER_WORD = re.compile(r"(?<![\w.-])(?:sh|bash|zsh|ksh|dash|ash|mksh|fish|csh|tcsh|yash|eval|su|runuser|source"
                          r"|osascript|xargs|parallel|ssh)(?![\w-])")
_LAUNCH = {"sudo": ("ugCDhpRrtTU", 0), "doas": ("uC", 0), "env": ("uCP", 0), "nice": ("n", 0), "ionice": ("cnp", 0),
           "timeout": ("sk", 1), "gtimeout": ("sk", 1), "chrt": ("", 1), "taskset": ("", 1), "stdbuf": ("ioe", 0),
           "nohup": ("", 0), "setsid": ("", 0), "exec": ("a", 0), "command": ("", 0), "builtin": ("", 0),
           "time": ("fo", 0), "xargs": ("IinPLdEsa", 0), "busybox": ("", 0), "eval": ("", 0), "watch": ("nd", 0),
           "caffeinate": ("tw", 0)}
_STAY = frozenset(("if", "then", "else", "elif", "do", "while", "until", "!", "{", "coproc"))
_FIND_RUNS = frozenset(("-exec", "-execdir", "-ok", "-okdir"))


def _fragments(piece: "re.Match") -> "list[str]":
    """The glob texts one part of a word can stand for: * for an expansion, each item of a brace expansion."""
    sub, exp, brace, glob, char = piece.groups()
    if sub or exp:
        return ["*"]
    if brace is not None:
        if "," in brace:
            return [_DOLLAR.sub("*", item).lower() for item in brace.split(",")]
        return ["*"] if ".." in brace else ["{" + _DOLLAR.sub("*", brace).lower() + "}"]   # {a..z}: a range
    if glob:
        return ["*" if glob == "*" else "?"]
    return [char.lower() if char.isalnum() or char in "-_." else "[" + char + "]"]


def _built(word: str, arrays: dict, tainted: set, depth: int = 0) -> bool:
    """Whether a program word, as the view writes it, can be an ssh-family name that the shell builds at run time.
    A lone $x or $(…) keeps its verdict (the reader reads it); two expansions, or one beside letters, can build any
    name, and a ${…} that changes a value or names a default is read for what it gives."""
    if not any(c in word for c in "${*?[`"):
        return False
    pieces = list(_PIECE.finditer(word))
    slash = max((k for k, p in enumerate(pieces) if p.group(5) == "/"), default=-1)
    pieces = pieces[slash + 1:]              # the last part of a path names the program
    exps = sum(1 for p in pieces if p.group(1) or p.group(2))
    if len(pieces) == 1 and exps == 1:
        text = pieces[0].group(0)
        inner = text[2:-1] if text.startswith("${") else ""
        name = re.match(r"\$\{?([A-Za-z_]\w*)", text)
        if name and name.group(1) in tainted:
            return True                      # x=$(echo hss | rev); $x h
        arr = re.fullmatch(r"([A-Za-z_]\w*)\[[^\]]*\]", inner)
        if arr:
            return arrays.get(arr.group(1), False)   # read once per array (_arrays)
        op = _SUBST_OP.fullmatch(inner)
        if op:
            rest = op.group(2)
            return depth < 2 and _built(rest, arrays, tainted, depth + 1) or rest.rsplit("/", 1)[-1].lower() in _NAMES
        return bool(_CHANGE_OP.match(inner))
    if not exps and not any(p.group(3) is not None or p.group(4) for p in pieces):
        return False
    if sum(1 for p in pieces if p.group(5) or p.group(4) and p.group(4) != "*") > 11:
        return False                         # more fixed characters than the longest name has
    pats = [""]
    for p in pieces:
        frags = _fragments(p)
        if len(pats) * len(frags) > 32:
            frags = ["*"]
        pats = [a if f == "*" and a.endswith("*") else a + f for a in pats for f in frags]   # ** is *: short
        # a pattern with more than 44 fixed characters (11 letters of at most 4 each) matches no name: drop it, so
        # each step costs at most 32 short patterns ({a}{a}{a}… grew each pattern, quadratic before; Gate B r1)
        pats = [a for a in pats if len(a) - a.count("*") <= 44]
        if not pats:
            return False
    for pat in pats:
        pat = re.sub(r"\*+", "*", pat)
        letters = sum(c.isalnum() for c in pat)
        if letters > 11 or not letters and exps < 2:
            continue                         # longer than any name, or no letter of one: *, [A-Z]*
        if any(fnmatch.fnmatchcase(n, pat) for n in _NAMES):
            return True
    return False


def _scan(text: str, arrays: dict, tainted: set, depth: int = 0) -> "tuple[str, bool]":
    """The form of #309 in the program words of text ("built", "decoded" or ""), and whether text runs a decoder.
    One pass over the words; the code of a $(…) or `…` that holds no other one is read once more."""
    state, valued, skip, pending, keep = "cmd", "", 0, False, False
    decoded = piped = feeds = runs = False
    prev, end = "", 0
    for m in _BUILT_WORD.finditer(text):
        gap, w, end = text[end:m.start()].strip(" \t"), m.group(0), m.end()
        if gap:
            if gap[-1] in "<>":
                continue                     # a redirect target
            piped = bool(re.fullmatch(r"\|&?\s*", gap))     # |⏎sh is a pipe too
            decoded = decoded and piped
            if ")" in gap:
                feeds = False
            if any(c in gap for c in ";&|(\n`"):
                feeds = feeds or gap.endswith("<(") and prev in _SHELL_NAMES | {"source", "."}
                state, pending, skip = "cmd", False, 0
            elif ")" in gap:
                state = "args"
        sub = False                          # a substitution that runs a decoder in the last part of the word
        for p in _PIECE.finditer(w) if "$(" in w or "`" in w else ():
            if p.group(5) == "/":
                sub = False                  # $(python3 -c …)/bin/x: the decoder gives a folder, not the program
            elif p.group(1) and depth < 3:
                why, dec = _scan(p.group(1)[2:-1] if p.group(1)[0] == "$" else p.group(1)[1:-1], arrays, tainted,
                                 depth + 1)
                if why:
                    return why, True
                sub = sub or dec
        if state == "args":
            if w in _FIND_RUNS:
                state = "cmd"
            continue
        if state == "launch":
            if pending or w.startswith("-") and len(w) > 1:
                pending = not pending and (len(w) == 2 and w[1] in valued or w in _LONG_VALUED)
                state = "cmd" if w == "--" else state
                continue
            if skip or _ASSIGN_WORD.match(w):
                skip -= skip > 0
                continue
        if state == "shell":
            if w.startswith("-") and len(w) > 1:
                state = "cmd" if w == "--command" or not w.startswith("--") and "c" in w[1:] else state
                continue
            if not keep:
                state = "args"
            continue
        if _ASSIGN_WORD.match(w):
            if sub:
                tainted.add(w.split("=", 1)[0].split("[", 1)[0].rstrip("+"))
            continue
        name = w.lstrip("\\").rsplit("/", 1)[-1].lower()
        if sub or _built(w, arrays, tainted):
            return ("decoded" if sub else "built"), True
        if name in _DECODERS and (name != "tr" or _TR_LETTERS.match(text, end)):
            runs = True
            if feeds:
                return "decoded", True
            decoded = True
        elif piped and decoded and name in _SHELL_NAMES | {"source", "."} and not _RUNS_C.match(text, end):
            return "decoded", True           # sh -c 'cat' runs its code, not the text of the pipe
        prev = name
        if name in _LAUNCH:
            state, (valued, skip), pending = "launch", _LAUNCH[name], False
        elif name in _SHELL_NAMES or name in ("su", "runuser"):
            state, keep = "shell", name in ("su", "runuser")
        elif name not in _STAY:
            state = "args"
    return "", runs


_HEREDOC = re.compile(r"(?<!<)<<-?[ \t]*([\w.-]+)")
_FEEDS = _SHELL_NAMES | {"su", "runuser", "source", "eval", "osascript", "expect"}


def _without_bodies(view: str) -> str:
    """The view without the text of each heredoc that no shell reads (cat > x.sh <<EOF): it is data. One cursor."""
    if "<<" not in view:
        return view
    out, pos, line_end = [], 0, -1
    for m in _HEREDOC.finditer(view):
        if m.start() < max(pos, line_end):
            continue                         # a second heredoc of the same line: its text is read as before
        head = view.rfind("\n", 0, m.start()) + 1
        line_end = view.find("\n", m.end())
        if line_end < 0:
            break
        words = re.split(r"[\s;&|()]+", view[head:m.start()])
        if "|" in view[m.end():line_end] or any(w.rsplit("/", 1)[-1] in _FEEDS for w in words):
            continue                         # sh <<EOF, cat <<EOF | sh: the text runs
        end = re.compile(r"^\t*" + re.escape(m.group(1)) + r"$", re.M).search(view, line_end + 1)
        stop = end.start() if end else len(view)
        out += [view[pos:line_end + 1]]
        pos = stop
    return "".join(out) + view[pos:]


def _quoted(command: str) -> "list[bool]":
    """Whether each character of the line stands in quotes ('…', "…", $'…'); a $(…) or `…` in double quotes is
    code again. One pass with a stack of the open contexts."""
    out, stack, i, n = [False] * len(command), [""], 0, len(command)
    while i < n:
        c, top, nxt = command[i], stack[-1], command[i + 1:i + 2]
        if top in ("'", "$'"):
            out[i] = True
            if c == "\\" and top == "$'":
                out[i + 1:i + 2] = [True] * len(nxt)
                i += 2
                continue
            if c == "'":
                stack.pop()
        elif top == '"':
            out[i] = True
            if c == "\\":
                out[i + 1:i + 2] = [True] * len(nxt)
                i += 2
                continue
            if c == '"':
                stack.pop()
            elif c == "$" and nxt == "(" or c == "`":
                stack.append(c)
                i += 1 + (c == "$")
                continue
        elif c == "\\":
            i += 2
            continue
        elif c in "'\"":
            stack.append(c)
        elif c == "$" and nxt == "'":
            stack.append("$'")
            i += 1
        elif c == "$" and nxt == "(" or c == "(" and top == "$":
            stack.append("$")
            i += 1 + (c == "$")
            continue
        elif c == ")" and top == "$" or c == "`" and top == "`":
            stack.pop()
        elif c == "`":
            stack.append("`")
        i += 1
    return out


def _arrays(view: str) -> dict:
    """Each array of the line (a=(s s h)) and whether it holds an ssh-family name or joins to one: once per array."""
    got = {}
    for m in _ARRAY.finditer(view) if "=(" in view else ():
        items = [i.rsplit("/", 1)[-1].lower() for i in m.group(2).split()]
        joined = "".join(items)[:16]
        got[m.group(1)] = any(i in _NAMES for i in items) or any(joined.startswith(n) for n in _NAMES)
    return got


def _built_or_decoded(command: str, view: str, at: list) -> str:
    inq = _quoted(command) if any(c in command for c in "'\"") else None
    if inq and not any(not inq[at[m.start()]] for m in _READER_WORD.finditer(view)):
        # no shell outside quotes reads quoted text: a quoted ; or | starts no command (git log --format='a; $x$y')
        view = "".join("_" if ch in ";&|\n()<>`" and inq[at[k]] else ch for k, ch in enumerate(view))
    view = _without_bodies(view)
    return _scan(view, _arrays(view), set())[0]


_RUNS_TEXT = re.compile(r"[|`]|\$\(|[<>]\(|<<|(?<![\w-])(?:eval|source|xargs|exec|parallel)(?![\w-])"
                        r"|(?<![\w.-])\.[ \t]|(?:^|\s)-[A-Za-z]*c(?![\w-])|--command")


def _unprinted(command: str) -> str:
    """The line without each lone echo or printf: its text is printed, not run. Only where nothing on the line can give
    text to a shell (a pipe, a substitution, eval, -c, a heredoc …) and below the length limit; else the line stays."""
    if len(command) > MAX_READ or _RUNS_TEXT.search(command):
        return command
    parts = re.split(r"(;|\n|&&|\|\|)", command)
    return "".join("" if k % 2 == 0 and re.match(r"\s*(?:echo|printf|print)\s", p)
                   and not re.search(r"[&<>]", p) else p for k, p in enumerate(parts))


def _deny_decoded(command: str) -> "str | None":
    from .ssh_line import _deny_lines
    flat = command.replace('"', "").replace("'", "").replace("\\", "")
    if _deny_lines(flat):
        return None                          # the plain text denies already where it may
    return _deny_lines(_view(_unprinted(command))[0])


def after(command: str, parse: Parser, verdict: Verdict, quiet_path=None, cwd: "str | None" = None,
          again: bool = True) -> Verdict:
    """The verdict of the line, or unknown where it is none, read or write and a form above holds an ssh-family start;
    deny where it asks and a decoded ANSI-C escape holds a deny pattern. A word that shows only in the view is written
    out, and the reader reads the line once more: the stricter verdict counts (echo s''sh stays data, sh<<<'s''sh h'
    asks; over the length limit the reader asks for the word). In that second reading such a word asks."""
    if verdict.kind == "unknown":
        if "$'" in command and "\\" in command:
            hit = _deny_decoded(command)
            if hit:
                why = f"the command matches {hit}"
                return Verdict("deny", [Call("ssh", "", "deny", why)] + verdict.calls, why)
        return verdict
    if _RANK[verdict.kind] > _RANK["unknown"]:
        return verdict
    view, at = _view(command)
    kind = ""
    repaired = _hidden(command, view, at)
    if repaired is not None:
        if not again:
            kind = "view"
        else:                                # over the length limit the reader asks for the written-out word
            from .ssh_consent import _classify_pass, _stricter
            second = after(repaired, parse, _classify_pass(repaired, parse, quiet_path, cwd), quiet_path, cwd, False)
            if _RANK[second.kind] > _RANK[verdict.kind]:     # the calls of the line stay, those of the word join
                seen = {(c.tool, c.host, c.kind) for c in verdict.calls}
                verdict = Verdict(second.kind, verdict.calls + [c for c in second.calls
                                                                if (c.tool, c.host, c.kind) not in seen], second.why)
            verdict = _stricter(verdict, second)
            if _RANK[verdict.kind] >= _RANK["unknown"]:
                return verdict
    kind = kind or ("glued" if _glued(command) else "glob" if _glob(command) else "sudo" if _sudo(command)
                    else "var" if _var(command, view, at) else "osa" if _osa(command, view, parse)
                    else _built_or_decoded(command, view, at))
    if not kind:
        return verdict
    why = _WHY[kind]
    return Verdict("unknown", verdict.calls + [Call("ssh", "", "unknown", why, "form")], why)
