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
  a variable, ¬, concat, join, fromCharCode, an octal escape or argv.

A line that asks already and holds a deny pattern after its ANSI-C escapes are decoded ($'\\x72m -rf /') denies."""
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
        "osa": "an AppleScript that runs shell code which this hook cannot read"}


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


def _deny_decoded(command: str) -> "str | None":
    from .ssh_line import _deny_lines
    flat = command.replace('"', "").replace("'", "").replace("\\", "")
    if _deny_lines(flat):
        return None                          # the plain text denies already where it may
    return _deny_lines(_view(command)[0])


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
                    else "var" if _var(command, view, at) else "osa" if _osa(command, view, parse) else "")
    if not kind:
        return verdict
    why = _WHY[kind]
    return Verdict("unknown", verdict.calls + [Call("ssh", "", "unknown", why, "form")], why)
