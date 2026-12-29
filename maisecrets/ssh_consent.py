"""Which ssh-family calls a shell command makes, and of what kind (opt-in: config `ssh_consent: true`).

An agent with the user's SSH keys can run any command on any host it reaches. Claude Code's own
`permissions.ask: ["Bash(ssh:*)"]` matches only the start of a command, so `cd x && ssh …`, `bash -c
"ssh …"` and `timeout 30 ssh …` pass it (Mcpgate-de/maisecrets#8). This module decides, for one
command line, whether it starts ssh and what the remote side does:

- ``none``: no ssh-family call.
- ``read``: every call runs a remote command from an allowlist of named commands with named options and
  literal absolute paths that name no sensitive file: host metadata, and since #117 the reads of a file, a log, a
  container or a git repository. It runs without a question; C2 masks its output as it masks every output.
- ``write``: any other remote command, a login shell, a copy (scp, sftp, rsync), local data on
  stdin. It needs the person's consent for its host.
- ``unknown``: the command names ssh where this module cannot read the call (a wrapper it does not
  know, a command word built at run time, a nested shell, an option that changes the target). It is
  treated like a write that no approval covers.
- ``deny``: a short list of destructive remote commands. Always refused; an airbag, not the model:
  destructive shell has unlimited spellings.

The module imports nothing of maisecrets: the caller passes its shell parser, so the ssh part can
leave as its own plugin later (issue #8). A hook sees only the command text: a script file, an alias
or a variable that holds "ssh" and is set elsewhere is not seen (docs/THREAT-MODEL.md C21).
"""
from __future__ import annotations

import dataclasses
import fnmatch
import functools
import os
import re
import shlex
import threading
from dataclasses import dataclass, field
from typing import Callable

def _hooks():
    from . import hooks              # the caller's module; imported late, since hooks imports this one
    return hooks


# the parser of the caller: (command) -> (segments, contexts), as maisecrets.hooks._segments reads them
Parser = Callable[[str], "tuple[list[dict], list[str]]"]

SSH_CMDS = {"ssh", "autossh", "mosh", "scp", "sftp", "sshfs", "ssh-copy-id", "rsync"}
# #281: the words for which "start ssh as its own command" is the advice (Call.cat "form")
_FORM_WORDS = {"ssh", "autossh", "scp", "sftp", "ssh-copy-id"}

# a mention of ssh that this module must have read as a call, or the command is not understood.
# `.ssh/` paths are not a call (the lookbehind skips `~/.ssh`), except the config that retargets a host.
_TOKEN_RE = re.compile(
    r"(?:(?<=\\[nt])|(?<![\w.]))(?:ssh|autossh|mosh|scp|sftp|sshfs|ssh-copy-id|sshpass|pssh|parallel-ssh|pscp|"
    r"pssh\.\w+|tsh|kitten|rsync)(?![\w-])"
    r"|ssh://|rsync://|GIT_SSH|sshCommand|RSYNC_RSH|DOCKER_HOST|\.ssh/+(?:\./+)*config\b",
    re.I)                                    # SSH is ssh on macOS (APFS) and in PowerShell (opus round 3)
# a command line longer than this is not read at all when it names ssh: it asks (on Codex it is refused). Every
# pattern below is linear or bounded, but the shell parser and a few lazy patterns are not; the client's 10 s
# timeout lets a command run, so the answer must come first (opus round 3: 80 KB took 12 s)
MAX_READ = 8192

# ssh options that take an argument (ssh(1)); the first word that is no option is the host
_SSH_ARG_OPTS = set("BbcDEeFIiJLlmOoPpQRSWw")
# options that send the connection elsewhere than the host on the command line, or run a local command
_RETARGET_FLAGS = set("JWSOFMP")       # -P: a tag that selects a Match block of the user's config
_RETARGET_O = re.compile(r"^(?:proxyjump|proxycommand|hostname|remotecommand|controlpath|controlmaster|"
                         r"localcommand|permitlocalcommand|match|include|knownhostscommand|"
                         r"canonicalizehostname|canonicaldomains|tag)\b", re.I)
# commands whose quoted arguments are data, never run: a mention of ssh there is no call (`grep "ssh" log`)
_DATA_CMDS = {"grep", "egrep", "fgrep", "rg", "ag", "echo", "printf", "cut", "tr", "wc", "sort", "uniq", "head",
              "tail", "diff", "test", "[", "pgrep", "pkill"}
# the data commands with no option that starts a program; only in these is a quoted mention text. Not rg (--pre), ag
# (--pager) or sort (--compress-program): a list of such options was never complete (codex review of 0.6.7)
_TEXT_SAFE_CMDS = _DATA_CMDS - {"rg", "ag", "sort"}
# stderr or all output to /dev/null, or stderr to stdout: no file is written
_HARMLESS_REDIRECT = re.compile(r"(?<!\s)\s*(?:[12]?>\s*/dev/null|2>&1|&>\s*/dev/null)(?=\s|$|;|\|)")
# the timeout a macOS agent builds without timeout(1): perl -e 'alarm N; exec @ARGV' CMD ARGS
_PERL_ALARM = re.compile(r"^alarm\s+\d+\s*;\s*exec\s+@ARGV\s*;?$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# destructive remote commands, refused even with consent; each spelled loosely on purpose
# a command word (at the start, after a separator or a wrapper), never part of a file name or an option value
_CMD_POS = r"(?:^|[\s;|&(`=])"


def _deny_word(word: str, rest: str) -> "re.Pattern[str]":
    """#292: the search of _CMD_POS + word + \\s + rest in linear time. It reads from the first word of each simple
    command only, since a later word's rest is a part of the first one's, and from a word before a line break."""
    at = r"(?:^|(?<=[\s;|&(`=]))" + word
    return re.compile(r"(?:^|(?<=[\n;|&]))(?:(?!" + at + r"\s)[^\n;|&])*" + at + r"\s" + rest + "|" + at + r"\n" + rest)


_DENY = [
    # the command word, then a device anywhere in the same simple command (options may take arguments: -t ext4)
    ("mkfs", _deny_word(r"mkfs(?:\.\w+)?", r"[^\n;|&]*?/dev/")),
    ("wipefs", _deny_word("wipefs", r"[^\n;|&]*?/dev/")),
    # /dev/null and the like are no device: `dd if=/dev/vda of=/dev/null` is a read benchmark (corpus, 2026-10-07)
    ("dd to a device", _deny_word("dd", r"[^\n;|&]*\bof=/dev/(?!(?:null|zero|stdout|stderr)\b)")),
    ("rm -rf /", re.compile(_CMD_POS + r"rm\s+(?:-[\w-]+\s+)*(?:/|/\*|--no-preserve-root)(?:\s|$|;)")),
    ("a fork bomb", re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
]

# read: commands that print metadata about the host. The reads of content (cat, grep, docker logs, docker exec of a
# read, ...) are in _words_read below (#117); a process list stays off. Each command: its allowed options, and how its
# other words are checked ("none", "paths", "systemctl").
_READ: dict[str, tuple[set[str], str]] = {
    "uptime": ({"-s"}, "none"),           # #231 (field data): -s prints the boot time
    "whoami": (set(), "none"),
    "id": (set(), "none"),
    "nproc": (set(), "none"),
    "hostname": ({"-f", "-s", "-I", "-i"}, "none"),
    "uname": ({"-a", "-r", "-s", "-n", "-m", "-v", "-o"}, "none"),
    "df": (set(), "any"),                 # #231 (field data): df prints usage, never content; no option writes
    "free": ({"-h", "-m", "-g", "-k", "-b", "-t", "-w"}, "none"),
    "w": ({"-h", "-s"}, "none"),
    "who": ({"-b", "-r", "-q", "-H"}, "none"),
    "ls": ({"-l", "-a", "-A", "-h", "-t", "-r", "-S", "-1", "-d", "-la", "-lh", "-lah", "-alh", "-ltr", "-lt"},
           "paths"),
    "wc": ({"-l", "-c", "-w", "-m"}, "paths"),
    "du": ({"-s", "-h", "-sh", "-c"}, "paths"),
    "systemctl": ({"--no-pager"}, "systemctl"),
    # #141 (field data): the clock, a wait, a no-op, a program lookup and a line of fixed text
    "date": (set(), "date"),
    "sleep": (set(), "seconds"),
    "true": (set(), "none"),
    "which": ({"-a"}, "names"),
    "command": (set(), "lookup"),
    "echo": (set(), "text"),
    # #141 (field data): the kernel log with options that print, and printf of fixed text
    "dmesg": (set(), "dmesg"),
    "printf": (set(), "printf"),
    # #126 (field data): whether a file is there, `test -f PATH`
    "test": (set(), "filetest"),
    # #141 (field data): the no-op, the error options of a script, `[ -f PATH ]`
    ":": (set(), "none"),
    "set": (set(), "shellopts"),
    "[": (set(), "bracket"),
    # #231 round 3 (field data): the login and reboot records, `last -x -n 6 reboot shutdown`
    "last": (set(), "last"),
}
# last: options that only print, and names (a user, reboot, shutdown, a tty). Not -f FILE (reads another file)
_LAST_FLAGS = re.compile(r"^-[xFwiaRd]+$|^-\d+$")
_FILE_TESTS = {"-e", "-f", "-d", "-r", "-s", "-x", "-L", "-h"}
# not `set -u` alone: fish lists its variables with it, $history too
_SET_FORMS = (["-e"], ["-eu"], ["-o", "pipefail"], ["-euo", "pipefail"])
# `[ -f PATH ]` with its two brackets as words of their own; the brackets pass the mark check only in this part
_BRACKET_TEST = re.compile(r"\[[ \t]+-[efdrsxLh][ \t]+[A-Za-z0-9._/+@-]+[ \t]+\]")
# a comment the shells read alike: after a blank, without a quote, a backslash or a `!` (csh history)
# no `%`: cmd.exe, where `#` is no comment, expands %VAR% (Gate B of !927)
_COMMENT_TEXT = re.compile(r"[A-Za-z0-9 \t._,:/=+@-]*")
_PROGRAM_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_DATE_OPTS = re.compile(r"-[uR]+|-I(?:date|hours|minutes|seconds|ns)?|--utc|--universal|--rfc-email|"
                        r"--iso-8601(?:=(?:date|hours|minutes|seconds|ns))?|--rfc-3339=(?:date|seconds|ns)")
_DATE_FORMAT = re.compile(r"\+[%A-Za-z0-9 :_./,()=+-]*")
# dmesg: options that only print. Not -c/-C (clear), -n/-D/-E (console), -w/-W (follow), -F (a file), -S; -H starts a
# pager on a terminal, so only with -P or --nopager
_DMESG_FLAGS = re.compile(r"^-[TPxkutedrH]+$")
_DMESG_LONG = {"--ctime", "--nopager", "--decode", "--kernel", "--userspace", "--notime", "--reltime", "--show-delta",
               "--raw", "--human"}
_DMESG_LEVEL = re.compile(r"^[a-z]+(?:,[a-z]+)*$")
# printf: only %s and %%; a numeric conversion makes ksh and zsh evaluate its argument (`x=5` assigns)
_PRINTF_FORMAT = re.compile(r"(?:[^%]|%[s%])*")
_SLEEP_MAX = 300                             # a wait that ends: netstat -c, which never ends, stays off too
_SYSTEMCTL_VERBS = {"is-active", "is-enabled", "is-failed", "list-units", "list-timers"}
_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._/+@-]*$")
# #141 (field data): the four /proc files cat may print; exact strings, every other /proc path stays sensitive
_PROC_READS = {"/proc/loadavg", "/proc/meminfo", "/proc/cpuinfo", "/proc/uptime", "/proc/version"}   # version: #231
# a read of these prints a credential or a device; the output does reach the model
_SENSITIVE = re.compile(r"^/(?:proc|dev|sys|root|run/secrets)(?:/|$)|/etc/(?:g?shadow|sudoers|ssl/private)|"
                        r"(?:^|/)\.(?:ssh|aws|kube|docker|gnupg|netrc|pgpass|git-credentials|npmrc|pypirc)(?:/|$)|"
                        r"(?:^|/)\.env(?:\.[\w-]+)?$|(?:^|/)id_[\w-]+$|\.(?:pem|key|p12|pfx|jks|kdbx)$|"
                        # #117 (plan review): files that hold a credential under a name the rule above missed
                        r"(?:^|/)ssh_host_[\w-]*key$|^/etc/(?:kubernetes|rancher|wireguard|mysql|environment)(?:/|$)|"
                        r"^/var/lib/docker(?:/|$)|(?:^|/)\.(?:my\.cnf|[\w-]*history|config|local/share)(?:/|$)|"
                        r"\.keytab$|(?:^|/)auth\.json$|(?:^|/)\.(?:s3cfg|boto|msmtprc|fetchmailrc|Xauthority|azure)(?:/|$)|"
                        r"^/etc/(?:redis|openvpn|gitlab|grafana|netplan|NetworkManager)(?:/|$)|"
                        r"^/var/lib/(?:sss|cloud)(?:/|$)|(?:^|/)g?shadow|(?:^|/)\.?msmtprc$|"
                        r"(?:^|/)\.git/config$|wp-config\.php$|"
                        r"(?:secret|credential|password|passwd|token|private)", re.I)


@dataclass
class Call:
    tool: str
    host: str          # the approval key: [user@]alias[:port], as written
    kind: str          # read | write | unknown | deny
    why: str
    cat: str = ""      # #281: a stable category of an unknown reason for consent_lessons; "" for none


class _Why(str):
    """#281: a reason of _starts_here with its Call.cat, "form" (ssh itself starts unread) unless named; a plain str
    reason has "" and fails tests/test_ssh_consent (every unread reason names its category)."""
    cat = ""

    def __new__(cls, text: str, cat: str = "form") -> "_Why":
        obj = super().__new__(cls, text)
        obj.cat = cat
        return obj


@dataclass
class Verdict:
    kind: str                                   # none | read | write | unknown | deny
    calls: list[Call] = field(default_factory=list)
    why: str = ""

    @property
    def hosts(self) -> list[str]:
        return sorted({c.host for c in self.calls if c.host})

    @property
    def cat(self) -> str:
        """The category of the call whose reason the verdict gives (#281); "" when it has none."""
        same = [c for c in self.calls if c.kind == self.kind]
        return next((c.cat for c in same if c.why == self.why), same[0].cat if len(same) == 1 else "")


_RANK = {"none": 0, "read": 1, "write": 2, "unknown": 3, "deny": 4}


# the text a pattern of _DENY cannot match without. The pattern runs only on a text that holds it: each command word
# of a long command made the dd pattern scan the rest of the command, 0.4 s for `dd dd dd ...` at the cap of 8192
# characters, longer than 2 s on a loaded machine (2026-10-16)
_DENY_NEEDS = {"mkfs": "/dev/", "wipefs": "/dev/", "dd to a device": "of=/dev/"}


def _deny_hit(text: str) -> str | None:
    for name, rx in _DENY:
        if _DENY_NEEDS.get(name, "") in text and rx.search(text):
            return name
    return None


# #231 (field data, `zgrep … /var/log/apt/history.log*`): a `*` or `?` outside quotes stands in the words as these
# characters, so only a check that knows them (_glob_ok) passes such a word
_GLOB_MARK = {"*": "\x01", "?": "\x02"}
# the names a pattern may reach in a directory the name rule passes: fnmatch against the last part of the pattern, and
# each completion of a name the literal part begins (`pass*` → password, `ssh_host_*` → ssh_host_rsa_key) is put
# through _SENSITIVE (Gate B)
_GLOB_SENSITIVE_NAMES = ("shadow", "gshadow", "sudoers", "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa",
                         "authorized_keys", "known_hosts", "credentials", "secrets", "token", "auth.json",
                         "config.json", "wp-config.php", "master.key", "private.key", "server.key", ".env", ".netrc",
                         ".pgpass", ".git-credentials", "password", "passwd", "htpasswd", "private", "secret",
                         "credential", "kubernetes", "rancher", "wireguard", "mysql", "environment", "redis", "openvpn",
                         "gitlab", "grafana", "netplan", "NetworkManager", "sss", "cloud", "docker", "msmtprc",
                         "ssh_host_rsa_key", "ssh_host_ed25519_key", "x.pem", "x.key", "x.p12", "x.pfx", "x.jks",
                         "x.kdbx", "x.keytab", "x.ovpn")
# Gate B: only `*`, as a literal stem and a trailing `*`, or a `*` and a suffix of this list (`*.log`, `app-*.log.gz`)
_GLOB_SUFFIXES = (".log", ".gz", ".log.gz")
_GLOB_LAST = re.compile(r"([A-Za-z0-9_+@-][A-Za-z0-9._+@-]*)?\x01((?:\.[A-Za-z0-9]+)*)")


def _has_glob(word: str) -> bool:
    return "\x01" in word or "\x02" in word


def _glob_ok(p: str) -> bool:
    """#231: a pattern a read may name: a literal absolute directory the name rule passes, then one last part: below
    /var/log/ a literal stem of at least three characters and a trailing `*`, anywhere a stem (also none) with `*` and
    a suffix of _GLOB_SUFFIXES. No `?` (the regex has no place for it), no pattern in a directory part, and no
    sensitive name whose first three or more characters the stem ends with (or whose last three or more the suffix
    starts with). A pattern that matches no file stays a literal word, which the read does not find."""
    d, _, last = p.rpartition("/")
    if not p.startswith("/") or not d or _has_glob(d) or not _path_ok(d):
        return False
    m = _GLOB_LAST.fullmatch(last)
    if not m:
        return False
    stem, suffix = m.group(1) or "", m.group(2)
    if suffix and suffix not in _GLOB_SUFFIXES or not suffix and (len(stem) < 3 or not p.startswith("/var/log/")):
        return False                         # `tls*`, `site*` elsewhere reach key files (Gate B)
    if any(fnmatch.fnmatchcase(name, stem + "*" + suffix) for name in _GLOB_SENSITIVE_NAMES):
        return False
    low_stem, low_suffix = stem.lower(), suffix.lower()
    fillers = {"", "x"} | {
        name[k:] for name in _GLOB_SENSITIVE_NAMES for k in range(3, len(name) + 1)
        if low_stem.endswith(name[:k].lower())} | {
        name[:k] for name in _GLOB_SENSITIVE_NAMES for k in range(len(name) - 2)
        if low_suffix and low_suffix.startswith(name[k:].lower())}
    return not any(_SENSITIVE.search(d + "/" + stem + f + suffix) for f in fillers)


def _globs_marked(remote: str, unquoted: str) -> str:
    """The remote text with each `*` and `?` outside quotes as its mark (same length: the offsets hold)."""
    return "".join(_GLOB_MARK.get(ch, ch) if u in _GLOB_MARK else ch for ch, u in zip(remote, unquoted))


def _path_ok(p: str) -> bool:
    if _has_glob(p):
        return _glob_ok(p)
    # no empty or "." part either: /etc//shadow and //proc/1/environ are the same files, and the name rule reads text
    # (Gate A of #117)
    parts = p.split("/")[1:]
    return bool(_PATH_RE.match(p)) and not {"..", ".", ""} & set(parts[:-1] + ([parts[-1]] if parts[-1] else [])) \
        and not _SENSITIVE.search(p)


def _unquoted(remote: str, ctxs: list[str]) -> str:
    """The text outside quotes; `&&` is a separator like `;` (each part is checked), a lone `&` is not."""
    return "".join(ch if ctx == "" else " " for ch, ctx in zip(remote, ctxs)).replace("&&", "  ")


def _part_text(remote: str, sg: dict, ctxs: list[str]) -> "str | None":
    """#141: the text of one part without the comment at its end; None for a comment that does not follow a blank or
    that holds another mark (csh ends a word at `#`, and its history reads `!` before the comment)."""
    end = next((k for k in range(sg["start"], sg["end"]) if ctxs[k] == "comment"), sg["end"])
    note = remote[end + 1:sg["end"]]
    if end < sg["end"] and not ((end == 0 or remote[end - 1] in " \t\n") and _COMMENT_TEXT.fullmatch(note)
                                and not any(_SENSITIVE.search(w) for w in note.split())):
        return None             # a shell with no comments (cmd.exe) would read its words as arguments (Gate B)
    return remote[sg["start"]:end]


def _marks(remote: str, segs: list[dict], ctxs: list[str]) -> str:
    """The text outside quotes, the brackets of a part `[ -f PATH ]` blanked: there they are words, no pattern."""
    chars = list(_unquoted(remote, ctxs))
    for sg in segs:
        if _BRACKET_TEST.fullmatch((_part_text(remote, sg, ctxs) or "").strip(" \t")):
            for k in range(sg["start"], sg["end"]):
                if chars[k] in "[]":
                    chars[k] = " "
    return "".join(chars)


def _cd_dirs(remote: str, segs: list[dict], words_of: list[list[str]]) -> "list[str | None]":
    """#141: the directory of each part after the one `cd /ABS` of the line, for the parts joined to it by `&&` (and
    the pipes after them): they run only when the cd worked. After `;`, `||`, `&` or a newline a failed cd leaves the
    old directory, so the chain ends there. None: a relative path keeps the ask."""
    dirs: "list[str | None]" = [None] * len(segs)
    cds = [k for k, w in enumerate(words_of) if w[:1] == ["cd"]]
    if len(cds) != 1:
        return dirs
    k = cds[0]
    before = remote[segs[k - 1]["end"]:segs[k]["start"]].strip(" \t") if k else ""
    # `a || cd /x && b` runs b in the old directory when a works; the cd part itself passes the rule of cd or asks
    if len(words_of[k]) != 2 or before not in ("", ";", "\n", "&&"):
        return dirs
    for j in range(k + 1, len(segs)):
        sep = remote[segs[j - 1]["end"]:segs[j]["start"]].strip(" \t")
        if sep != "&&" and (sep != "|" or j == k + 1):
            break
        dirs[j] = words_of[k][1]
    return dirs


def _at(p: str, cwd: "str | None") -> str:
    """A relative path as the shell finds it below cwd; any other word as it is."""
    return cwd.rstrip("/") + "/" + p if cwd and not p.startswith(("/", "-")) else p


def _awk_fields(remote: str, parse: Parser, local_dollar: bool) -> str:
    """The remote text with each top-level `awk '{print $N}'` replaced by _AWK_WORD (#126). Not when the local
    command line has a `$` outside single quotes: there the local shell can expand it before ssh sends the text."""
    if local_dollar or "awk" not in remote:
        return remote
    ctxs = parse(remote)[1]
    for m in reversed(list(_AWK_PRINT.finditer(remote))):
        if ctxs[m.start()] == "":
            remote = remote[:m.start()] + "| " + _AWK_WORD + remote[m.end():]
    return remote


_SU = {"su", "/bin/su", "/usr/bin/su"}


def _su_code(words: list[str], tty: bool) -> "str | None":
    """The code of `sudo -n su - root -c CODE` (also plain sudo without a terminal, `/bin/su`, `-l`, no user): root's
    shell runs it. None for any other form (#126)."""
    if words[:2] == ["sudo", "-n"]:
        rest = words[2:]
    elif not tty and words[:1] == ["sudo"]:          # plain sudo only without a terminal, as in _words_read
        rest = words[1:]
    else:
        return None
    if not rest or rest[0] not in _SU:
        return None
    a = rest[1:]
    if a[:1] in (["-"], ["-l"], ["--login"]):
        a = a[1:]
    if a[:1] == ["root"]:
        a = a[1:]
    if len(a) != 2 or a[0] != "-c":
        return None
    return a[1]


_KEEP_NL = "\x00"                            # bash cannot pass a NUL in a word, so no command holds one


_QUOTED = ("sq", "dq", "ansi")


_PLAIN_CALL_WORD = re.compile(r"(?:^|[\s/=])(?:" + "|".join(sorted(map(re.escape, SSH_CMDS), key=len, reverse=True))
                              + r")\s", re.I)


def _shlex_reads(text: str) -> bool:
    try:
        shlex.split(text)
    except ValueError:
        return False
    return True


class _PassState(threading.local):
    """#306: the state of one classify() pass, one per thread: a classification in another thread has its own, and
    the nested calls of a pass (in its thread) share it."""
    def __init__(self) -> None:
        self.env: "dict[str, int] | None" = None   # the verdict per sourced file; None outside a pass
        self.cwd: "str | None" = None               # the folder the command starts in
        self.shell_view = False                     # #288: the code word of sh -c read over its line breaks
        self.tables = _Tables()


class _Tables(dict):
    def __missing__(self, name: str):
        got = self[name] = _TABLE_KINDS[name]()
        return got


_TABLE_KINDS: "dict[str, Callable]" = {}
_PASS = _PassState()


class _PerPass:
    """A table of the pass by its name: each thread reads its own (#306)."""
    __slots__ = ("name",)
    __hash__ = None  # type: ignore[assignment]

    def __init__(self, name: str, make: Callable = dict) -> None:
        self.name = name
        _TABLE_KINDS[name] = make

    def __getitem__(self, k):
        return _PASS.tables[self.name][k]

    def __setitem__(self, k, v):
        _PASS.tables[self.name][k] = v

    def __delitem__(self, k):
        del _PASS.tables[self.name][k]

    def __contains__(self, k):
        return k in _PASS.tables[self.name]

    def __iter__(self):
        return iter(_PASS.tables[self.name])

    def __len__(self):
        return len(_PASS.tables[self.name])

    def __eq__(self, other):
        return _PASS.tables[self.name] == other

    def __repr__(self):
        return repr(_PASS.tables[self.name])

    def get(self, k, d=None):
        return _PASS.tables[self.name].get(k, d)

    def pop(self, k, *d):
        return _PASS.tables[self.name].pop(k, *d)

    def clear(self):
        _PASS.tables[self.name].clear()

    def values(self):
        return _PASS.tables[self.name].values()


_VIEW = _PerPass("view", lambda: ["new"])   # #299: "legacy" while _read reads a text with the parts of next
_CODE_WORDS = 64             # at most this many option words between a shell and its code word


def _seg_at(segs: list[dict], pos: int, seen: dict, name: str) -> "dict | None":
    """The part that holds pos. The callers ask for positions that never go back, so a cursor per name (seen) walks
    the parts once: the parser returns them in order and apart."""
    k = seen.get(name, 0)
    while k < len(segs) and segs[k]["end"] <= pos:
        k += 1
    seen[name] = k
    return segs[k] if k < len(segs) and segs[k]["start"] <= pos else None


def _code_word_at(text: str, ctxs: list[str], segs: list[dict], q: int, seen: dict) -> bool:
    """#288: the quote at q stands in the code word of a shell (sh -c '…', also behind xargs or find -exec), in any of
    its quoted pieces ('a⏎b''⏎c', "cd $D"'⏎…'). The word starts are read once (seen); the parser ends a part at each
    quoted line break, so a part holds one such quote."""
    if "ws" not in seen:                     # the start of the word around each position, as the shell cuts words
        ws, cur = [], 0
        for i, (ch, cx) in enumerate(zip(text, ctxs)):
            if cx == "" and (ch.isspace() or ch in ";&|<>()"):
                cur = i + 1
            ws.append(cur)
        seen["ws"] = ws
    start = seen["ws"][q]
    if seen.get("last", (-1,))[0] == start:  # the quoted pieces of one word share its start: read the word once
        return seen["last"][1]
    sg = _seg_at(segs, start, seen, "word")
    if not sg:
        seen["last"] = (start, False)
        return False
    plain = "".join(ch if cx == "" else "Q" for ch, cx in zip(text[sg["start"]:start], ctxs[sg["start"]:start]))
    words = plain.split()
    at = max((k for k, w in enumerate(words) if _base(w).lstrip("=") in _SHELLS), default=-1)
    seen["last"] = (start, at >= 0 and len(words) - at <= _CODE_WORDS + 1 and
                    "\x00" in _shell_code(words[at:] + ["\x00"], _base(words[at]))
                    or "osascript" in map(_base, words[-_CODE_WORDS - 1:]))     # each word of a script (#304)
    return seen["last"][1]


def _opens_in_a_call(text: str, ctxs: list[str], sg: "dict | None", q: int) -> bool:
    """Whether the quote at q opens in an ssh-family call (also behind `perl -e 'alarm N; exec @ARGV'`, as classify
    reads it), after the call's word, which must stand outside quotes as the parser reads them."""
    if not sg:
        return False
    if sg.get("cmd", "").lower().lstrip("=") not in SSH_CMDS | {"perl"}:
        return False                         # perl: classify reads the call only behind its alarm form
    plain = "".join(ch if cx == "" else "Q" for ch, cx in zip(text[sg["start"]:q], ctxs[sg["start"]:q]))
    return bool(_PLAIN_CALL_WORD.search(plain))


def _quoted_newlines_kept(parse: Parser, calls_only: bool) -> Parser:
    """#141: the caller's parser cuts a segment at a newline inside quotes, so `ssh h 'uptime⏎df -h'` lost its
    closing quote. This one keeps such a newline inside its word: the remote shell then reads it as `;`, each line a
    part of its own. A text that holds a NUL keeps the old cut (and its refusal).
    calls_only (the local command line): only a quote that opens in an ssh-family call. A quote the parser misreads
    (`)#'` is a comment to bash) must not join the lines of other commands into one word, where an ssh start no
    longer shows (Gate B). The remote text keeps every quoted newline: a word with a newline is no read there."""
    parse = getattr(parse, "raw", parse)

    def kept(text: str):
        segs, ctxs = parse(text)
        if _KEEP_NL in text or "\n" not in text:
            return segs, ctxs
        spots: list[int] = []
        seen: dict = {}
        i, n = 0, len(text)
        while i < n:
            if ctxs[i] not in _QUOTED:
                i += 1
                continue
            j = i
            while j < n and ctxs[j] == ctxs[i]:
                j += 1
            lines = [k for k in range(i, j) if text[k] == "\n"]
            q = i if ctxs[i] == "ansi" else i - 1    # the opening quote: `$'` is ansi, `'` and `"` are plain
            if lines and (not calls_only or _opens_in_a_call(text, ctxs, _seg_at(segs, q, seen, "quote"), q)):
                spots += lines
            elif lines and _PASS.shell_view and _code_word_at(text, ctxs, segs, q, seen):
                spots += lines
                _SHELL_SPOTS[0] += 1
            i = j
        if not spots:
            return segs, ctxs
        chars = list(text)
        for i in spots:
            chars[i] = _KEEP_NL
        segs = parse("".join(chars))[0]          # same length: the offsets hold for the text with its newlines
        k = 0                                    # parts and spots both in order: one walk (Gate A of #304)
        for sg in segs:
            sg["words"] = [w.replace(_KEEP_NL, "\n") for w in sg.get("words") or []]
            while k < len(spots) and spots[k] < sg["start"]:
                k += 1
            sg["joined"] = k < len(spots) and spots[k] < sg["end"]
        return segs, ctxs                        # "text" masks it to Q; a "cmd" with it names no program either

    kept.raw = parse                             # type: ignore[attr-defined]
    return kept


# a backslash before a newline joins two lines into one command, and a CR stays in the word; shlex reads both in
# another way (#141)
_LINE_JOINED = re.compile(r"\\\n")

# #231 (field data): a `$(…)` or backtick substitution whose whole inner command is a read stands in the checks as this
# word; it may only be an argument of echo, so its output is printed and never a command, a path or an option
_SUBST_WORD = "__maisecrets_substitution__"
_SUBST_DEPTH = 3


def _subst_end(text: str, i: int) -> int:
    """The index of the `)` that closes the `$(` whose `(` is at i - 1; -1 when the text holds a backtick, an
    arithmetic form or no closing parenthesis inside (the hook reads only the plain form)."""
    depth, k, n = 1, i, len(text)
    while k < n:
        c = text[k]
        if c == "\\":
            k += 2
            continue
        if c == "'":
            k = text.find("'", k + 1)
            if k < 0:
                return -1
        elif c == '"':
            k += 1
            while k < n and text[k] != '"':
                if text[k] == "\\":
                    k += 1
                elif text[k] == "`" or text.startswith("$(", k):
                    return -1                # a substitution inside a quoted word inside a substitution: not read
                k += 1
            if k >= n:
                return -1
        elif c == "`":
            return -1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return -1


def _substituted(remote: str, parse: Parser, tty: bool, local_dollar: bool, root: bool,
                 depth: int) -> "tuple[str | None, str]":
    """#231: the remote text with each top-level `$(…)` and backtick substitution replaced by _SUBST_WORD, when its
    whole inner command is a read by the same rules (to _SUBST_DEPTH levels). (None, reason) when one is not."""
    if "$(" not in remote and "`" not in remote:
        return remote, ""
    if _SUBST_WORD in remote:
        return None, f"the word {_SUBST_WORD} (the hook's own stand-in for a substitution)"
    if local_dollar:
        return None, "it uses $ or a backtick (a variable, or a command inside it)"
    out, k, n, dq = [], 0, len(remote), False
    while k < n:
        c = remote[k]
        if c == "\\":
            out.append(remote[k:k + 2])
            k += 2
            continue
        if c == "'" and not dq:
            end = remote.find("'", k + 1)
            if end < 0:
                return None, "its quotes cannot be read"
            out.append(remote[k:end + 1])
            k = end + 1
            continue
        if c == '"':
            dq = not dq
        if c == "$" and remote.startswith("$(", k) or c == "`":
            if remote.startswith("$((", k):
                return None, "it uses an arithmetic expansion $((...))"
            start = k + (2 if c == "$" else 1)
            end = _subst_end(remote, start) if c == "$" else remote.find("`", start)
            inner = remote[start:end] if end >= 0 else ""
            if end < 0 or c == "`" and "\\" in inner:
                return None, "a substitution the hook cannot read"
            if depth >= _SUBST_DEPTH:
                return None, f"a substitution nested deeper than {_SUBST_DEPTH} levels"
            if not _read_only(inner, parse, tty, local_dollar, root, depth + 1):
                return None, "in the substitution: " + _why_not_read(inner, parse, tty, local_dollar, root, depth + 1)
            out.append(_SUBST_WORD)
            k = end + 1
            continue
        out.append(c)
        k += 1
    return "".join(out), ""


def _subst_placed(words: list[str]) -> bool:
    """A part with a substitution: only `echo` with it in its arguments (#231 field form `echo "… $(uname -r) …"`)."""
    return words[0] == "echo" if any(_SUBST_WORD in w for w in words) else True


def _bare_dollar(remote: str, ctxs: list[str]) -> bool:
    """Whether a `$` expands: any `$` but `\\$` inside double quotes, which bash and fish print as it is (#231, field
    form `dpkg-query -f="\\${Version}"`). A word that keeps it is no path (_PATH_RE), so csh, which expands it, reads
    no other file."""
    for i, ch in enumerate(remote):
        if ch != "$":
            continue
        slashes = 0
        while i - 1 - slashes >= 0 and remote[i - 1 - slashes] == "\\":
            slashes += 1
        if not (ctxs[i] == "dq" and slashes % 2 == 1):
            return True
    return False


def _read_only(remote: str, parse: Parser, tty: bool = False, local_dollar: bool = False, root: bool = False,
               depth: int = 0) -> bool:
    """Whether every part of a remote command line is on the read list: no expansion, no redirection,
    no subshell; named options only; literal absolute paths that are not sensitive (#117: also the reads of content,
    since C2 masks the output with or without a yes). #126: the code of `sudo -n su - root -c "…"` is read as a
    command line of its own, each part a read under root. #141: a plain newline separates parts like `;`. #231: a
    substitution whose inner command is a read, as an argument of echo."""
    if _AWK_WORD in remote:
        return False                         # the stand-in word is a program name the host may have (Gate B)
    if "\r" in remote:
        return False                         # a backslash-newline leaves a newline in a word: refused below
    remote = _substituted(remote, parse, tty, local_dollar, root, depth)[0]
    if remote is None:
        return False
    remote = _awk_fields(_HARMLESS_REDIRECT.sub("", remote), parse, local_dollar)
    segs, ctxs = _quoted_newlines_kept(parse, calls_only=False)(remote)
    unquoted = _marks(remote, segs, ctxs)
    if any(c in unquoted for c in "><()&`$[]{}~") or "`" in remote or _bare_dollar(remote, ctxs):
        return False
    remote = _globs_marked(remote, unquoted)
    texts = [_part_text(remote, sg, ctxs) for sg in segs]
    if None in texts:
        return False                         # a comment the shells may read in different ways
    try:
        words_of = [shlex.split(t or "") for t in texts]
    except ValueError:
        return False
    if not any(words_of):
        return False
    for sg, text, words, cwd in zip(segs, texts, words_of, _cd_dirs(remote, segs, words_of)):
        if not words:
            continue                         # a line that is only a comment
        if not _subst_placed(words):
            return False                     # the output of a substitution would be a command, a path or an option
        if any(_has_glob(w) for w in words) and (root or words[0] in ("sudo", "su", "doas")
                                                 or not all(_glob_ok(w) for w in words if _has_glob(w))):
            return False                     # a pattern that can reach a file the name rule does not see
        code = None if root else _su_code(words, tty)      # one level: no su inside the code of su
        if code is None and any("\n" in w for w in words):
            return False                     # csh and tcsh end a quote at the newline and run the next line (Gate B)
        if code is not None:
            if "\\" in (text or "") or not _read_only(code, parse, False, local_dollar, root=True):
                return False                 # a backslash: the two shells unquote it in different ways (Gate B)
            continue
        if not _words_read(words, bool(sg.get("piped")), root=root, tty=tty, cwd=cwd):
            return False             # a path, an assignment, a wrapper or another command
    return True


def _args_ok(cmd: str, args: list[str], opts: set[str], mode: str, cwd: "str | None" = None) -> bool:
    if mode == "lookup":                     # command -v NAME only: `command NAME` runs NAME
        return args[:1] == ["-v"] and len(args) > 1 and all(_PROGRAM_NAME_RE.fullmatch(a) for a in args[1:])
    if mode in ("text", "any"):              # any text to stdout; a redirect, a pipe, $ or a backtick is judged before
        return True
    if mode == "printf":                     # the same, with a format of text, %s and %% only
        return bool(args) and not args[0].startswith("-") and bool(_PRINTF_FORMAT.fullmatch(args[0]))
    if mode == "dmesg":
        return _dmesg_ok(args)
    if mode == "last":                       # -x -n N -F -w -i and names; a time (-s, -t, -p) or -f FILE asks
        k = 0
        while k < len(args):
            a = args[k]
            if a == "-n" and k + 1 < len(args) and args[k + 1].isdigit():
                k += 1
            elif not (_LAST_FLAGS.fullmatch(a) or re.fullmatch(r"-n\d+", a) or _PROGRAM_NAME_RE.fullmatch(a)):
                return False
            k += 1
        return True
    if mode == "date":                       # options, then at most a +FORMAT: a time operand sets the clock
        k = 0
        while k < len(args) and _DATE_OPTS.fullmatch(args[k]):
            k += 1
        return len(args) - k <= 1 and all(_DATE_FORMAT.fullmatch(a) for a in args[k:])
    if mode == "bracket":                    # `[ -f PATH ]`: the file test, then `]` as the last word
        return len(args) == 3 and args[2] == "]" and _args_ok("test", args[:2], opts, "filetest", cwd)
    if mode == "shellopts":                  # the error options of a script: they only end the line earlier
        return args in _SET_FORMS
    if mode == "filetest":                   # one operator and one literal path
        return len(args) == 2 and args[0] in _FILE_TESTS and _path_ok(_at(args[1], cwd))
    if mode == "seconds":
        m = re.fullmatch(r"([0-9]*\.[0-9]+|[0-9]+)([sm]?)", args[0]) if len(args) == 1 else None    # #292
        return bool(m) and float(m.group(1)) * (60 if m.group(2) == "m" else 1) <= _SLEEP_MAX
    rest: list[str] = []
    for a in args:
        if a in opts:                        # a named option, also BSD style without a dash
            continue
        if a.startswith("-") and a != "-":
            return False
        rest.append(a)
    if mode == "none":
        return not rest
    if mode == "paths":
        return all(_path_ok(_at(p, cwd)) for p in rest)
    if mode == "systemctl":
        return bool(rest) and rest[0] in _SYSTEMCTL_VERBS and all(_UNIT_RE.match(u) for u in rest[1:])
    if mode == "names":
        return bool(rest) and all(_PROGRAM_NAME_RE.fullmatch(r) for r in rest)
    return False


def _dmesg_ok(args: list[str]) -> bool:
    human = nopager = False
    k = 0
    while k < len(args):
        a = args[k]
        if _DMESG_FLAGS.fullmatch(a):
            human, nopager = human or "H" in a, nopager or "P" in a
        elif a in _DMESG_LONG:
            human, nopager = human or a == "--human", nopager or a == "--nopager"
        elif a == "-l" and k + 1 < len(args) and _DMESG_LEVEL.fullmatch(args[k + 1]):
            k += 1
        elif not (a.startswith("--level=") and _DMESG_LEVEL.fullmatch(a[8:]) or
                  a.startswith("-l") and _DMESG_LEVEL.fullmatch(a[2:])):
            return False
        k += 1
    return nopager or not human


# #117: the reads of content an ops agent runs. The old reason to keep them off (the output can carry a credential)
# does not hold for the ask: C2 masks the output with or without a yes, and the person approves the command, not its
# output. What still keeps a command off: it can change the host, run a program or write a file, or it names a
# sensitive path (_SENSITIVE), or it reads below a path the rule did not see (grep -r). Options are exact strings:
# getopt_long takes a prefix (--out for --output), so no prefix and no option outside these sets passes.
_NUM = re.compile(r"^[+-]?\d+[kKmMbB]?$")
_FILE_FLAGS = {
    "cat": re.compile(r"^-[nbsAETvet]+$"),
    "head": re.compile(r"^-(?:\d+|[qv])$"),
    "tail": re.compile(r"^-(?:\d+|[qv])$"),
    "md5sum": re.compile(r"^-[bt]$"), "sha1sum": re.compile(r"^-[bt]$"), "sha256sum": re.compile(r"^-[bt]$"),
    "sha512sum": re.compile(r"^-[bt]$"),
    "stat": re.compile(r"^-[Lt]+$"),
}
# options that take the next word (or the rest of the same word) as their value, per command
_FILE_VALUED = {"head": {"-n": _NUM, "-c": _NUM}, "tail": {"-n": _NUM, "-c": _NUM},
                "stat": {"-c": re.compile(r"^[^\n]*$"), "--format": re.compile(r"^[^\n]*$")}}
_GREP_FLAGS = re.compile(r"^-[iIvnclLhHwxFEGPosqZ]+$")
_GREP_VALUED = re.compile(r"^-[iIvnclLhHwxFEGPosq]*([ABCm])(\d*)$")
_GREP_LONG = {"--ignore-case", "--line-number", "--count", "--fixed-strings", "--extended-regexp",
              "--invert-match", "--word-regexp", "--line-regexp", "--only-matching", "--no-filename",
              "--with-filename", "--files-with-matches", "--files-without-match", "--color=never", "--quiet",
              "--silent", "--no-messages", "--perl-regexp", "--basic-regexp"}
# filters in a pipe: no file word at all, so they read only the pipe (no sort -o, no uniq IN OUT), and only after a pipe
_FILTERS = {
    "sort": re.compile(r"^(?:-[bdfghinrsuMV]+|-k[\w.,]+|-t.|--(?:numeric-sort|reverse|unique|ignore-case|"
                       r"human-numeric-sort|version-sort|general-numeric-sort|ignore-leading-blanks|stable))$"),
    "uniq": re.compile(r"^(?:-[cdiu]+|-[fsw]\d+|--(?:count|repeated|unique|ignore-case))$"),
    "cut": re.compile(r"^(?:-[fcb][\d,-]+|-d.|-s|--complement)$"),
    "tr": re.compile(r"^(?:-[dscC]+|[^-/].*)$"),
}
_FIND_ARG = {"-name", "-iname", "-path", "-ipath", "-wholename", "-type", "-maxdepth", "-mindepth", "-mtime", "-mmin",
             "-atime", "-amin", "-ctime", "-cmin", "-size", "-user", "-group", "-perm", "-regex", "-iregex",
             "-printf", "-newer"}
_FIND_FLAG = {"-print", "-print0", "-prune", "-o", "-a", "-or", "-and", "-not", "!", "-empty", "-xdev", "-mount",
              "-ls", "-depth", "-true", "-false", "-readable", "-writable", "-executable"}
_FIND_DATE = re.compile(r"[0-9A-Za-z][0-9A-Za-z :.,+-]{0,63}")     # no TZ="…", no @epoch
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")      # a container or a compose service
_DOCKER_PS = ({"-a", "--all", "-q", "--quiet", "-s", "--size", "-l", "--latest", "--services"},
              {"-n", "--last", "-f", "--filter", "--format"})
_DOCKER_LOGS = ({"-t", "--timestamps", "--no-color", "--no-log-prefix"},
                {"--tail", "-n", "--since", "--until"})
# #141 (field data): docker images and docker image ls with display options and at most one reference; docker stats only
# with --no-stream (without it, it never ends)
_DOCKER_IMAGES = ({"-a", "--all", "-q", "--quiet", "--digests", "--no-trunc"}, {"-f", "--filter", "--format"})
_DOCKER_STATS = ({"-a", "--all", "--no-trunc", "--no-stream"}, {"--format"})
_IMAGE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
_IMAGE_FIELDS = {"ID", "Repository", "Tag", "Digest", "CreatedSince", "CreatedAt", "Size", "SharedSize", "UniqueSize",
                 "VirtualSize", "Containers"}
_STATS_FIELDS = {"Container", "Name", "ID", "CPUPerc", "MemUsage", "MemPerc", "NetIO", "BlockIO", "PIDs"}
_DOCKER_EXEC = ({"-i", "-t", "-it", "-ti", "-T", "--interactive", "--tty", "--no-TTY"}, {"-w", "--workdir"})
# #231 (field data): `docker volume ls` and `docker network ls` (-f is a filter there), `docker version` and `docker
# info` (-f is the format there), each with a template of named fields only
_DOCKER_LS = ({"-q", "--quiet"}, {"-f", "--filter", "--format"})
_DOCKER_ABOUT = (set(), {"-f", "--format"})
_DOCKER_FIELDS = {"volume": {"Name", "Driver", "Scope", "Mountpoint", "Size"},
                  "network": {"ID", "Name", "Driver", "Scope", "IPv6", "Internal", "CreatedAt"},
                  "version": {"Client", "Server"},
                  "info": {"ServerVersion", "Containers", "ContainersRunning", "ContainersStopped", "Images", "Driver",
                           "OperatingSystem", "OSType", "Architecture", "KernelVersion", "NCPU", "MemTotal", "Name",
                           "DockerRootDir"}}
# docker inspect prints the environment of a container (Config.Env) unless a template names only these fields
_INSPECT_ROOTS = {"State", "Name", "Id", "Image", "Created", "RestartCount", "Platform", "NetworkSettings", "Mounts"}
# docker ps --format: not .Labels (a basic-auth hash sits there) and not .Command (a command line)
_PS_FIELDS = {"ID", "Image", "Names", "Status", "State", "Ports", "CreatedAt", "RunningFor", "Size", "Networks"}
# git log without a patch, rev-parse, and show of a file at a revision (REV:path). No diff, no status: a diff runs
# the textconv or external diff program the host's git configuration names, and status writes .git/index and runs
# fsmonitor (Gate A of #117)
_GIT_SUBS = {"log", "show", "rev-parse"}
_GIT_FLAGS = {"--oneline", "--name-only", "--name-status", "--graph", "--decorate", "--all", "--no-color", "-i",
              "--abbrev-ref", "--show-toplevel", "--is-inside-work-tree", "--verify", "--no-patch", "--first-parent",
              "--reverse", "--merges", "--no-merges", "-q", "--quiet"}
_GIT_EQ = ("--format=", "--pretty=", "--since=", "--until=", "--after=", "--before=", "--author=", "--grep=",
           "--max-count=", "--abbrev=", "--short=", "--date=")
_GIT_WORD = re.compile(r"^[A-Za-z0-9._/@:^+-]+$")
# the command words _words_read reads; a word outside it is named in the question as it is
_READ_WORDS = set(_READ) | set(_FILE_FLAGS) | {"grep", "egrep", "fgrep", "zgrep", "zegrep", "zfgrep", "cd", "find",
                                               "docker", "git"} | \
    set(_FILTERS) | {"ss", "netstat", "iptables", "nft", "readlink", "sed", "__awk_print_fields__", "dpkg-query",
                                                "awk", "gawk", "mawk", "sqlite3"}


def _valued(args: list[str], k: int, opt: str) -> "tuple[str | None, int]":
    """The value of option args[k] (`-n 5`, `-n5`, `--tail=5`) and the index after it; None when there is none."""
    a = args[k]
    if a == opt:
        return (args[k + 1], k + 2) if k + 1 < len(args) else (None, k + 1)
    if opt.startswith("--") and a.startswith(opt + "="):
        return a[len(opt) + 1:], k + 1
    if not opt.startswith("--") and a.startswith(opt) and len(a) > len(opt):
        return a[len(opt):], k + 1
    return None, k + 1


def _file_ok(p: str, root: bool) -> bool:
    """A file a content read may name, also under sudo: any path that _SENSITIVE does not name. The maintainer's
    decision of 2026-11-29 (#117): reading is always fine, because C2 masks the output; a path that only root reads
    passes the same name rule."""
    return _path_ok(p)


def _file_reader_ok(cmd: str, args: list[str], piped: bool, root: bool = False, cwd: "str | None" = None) -> bool:
    """cat, head, tail, a checksum, stat: named options, then literal non-sensitive absolute paths. With no path the
    command reads the pipe before it, and only then is it a read (not the local stdin that ssh forwards)."""
    flags, valued = _FILE_FLAGS[cmd], _FILE_VALUED.get(cmd, {})
    files, k = [], 0
    while k < len(args):
        a = args[k]
        if a == "--":
            files += args[k + 1:]
            break
        if a.startswith("-") and a != "-":
            if flags.fullmatch(a):
                k += 1
                continue
            opt = next((o for o in valued if a == o or a.startswith(o + ("=" if o.startswith("--") else ""))
                        and len(a) > len(o)), None)
            if opt is None:
                return False         # tail -f, an abbreviation, any option outside the set
            val, k = _valued(args, k, opt)
            if val is None or not valued[opt].match(val):
                return False
            continue
        files.append(a)
        k += 1
    if cmd == "stat" and not files:
        return False
    content = cmd in ("cat", "head", "tail")
    return all(_file_ok(_at(p, cwd), root and content) or cmd == "cat" and p in _PROC_READS for p in files) \
        if files else piped


def _grep_ok(args: list[str], piped: bool, root: bool = False, cwd: "str | None" = None) -> bool:
    """grep with named options and a pattern: the files are literal non-sensitive absolute paths; never -r, -R, -d or
    -f (a recursive read reaches files below a path the sensitive rule saw only by name)."""
    pattern_given, free, k = False, [], 0
    while k < len(args):
        a = args[k]
        if a == "--":
            free += args[k + 1:]
            break
        if a.startswith("-") and a != "-":
            if _GREP_FLAGS.fullmatch(a) or a in _GREP_LONG:
                k += 1
                continue
            m = _GREP_VALUED.fullmatch(a)
            if m:
                if m.group(2):
                    k += 1
                elif k + 1 < len(args) and args[k + 1].isdigit():
                    k += 2
                else:
                    return False
                continue
            if a == "-e" and k + 1 < len(args):
                pattern_given, k = True, k + 2
                continue
            if a.startswith("-e") and len(a) > 2:
                pattern_given, k = True, k + 1
                continue
            return False
        free.append(a)
        k += 1
    files = free if pattern_given else free[1:]
    if not pattern_given and not free:
        return False
    return all(_file_ok(_at(p, cwd), root) for p in files) if files else piped


def _find_ok(args: list[str]) -> bool:
    """find with literal start paths and predicates that test and print names; no action that runs, deletes or writes
    (-exec, -ok, -delete, -fprint, -fls). It prints names, not the content of a file."""
    k, starts = 0, []
    while k < len(args) and not args[k].startswith("-") and args[k] != "!":
        starts.append(args[k])
        k += 1
    if not starts or not all(_path_ok(p) for p in starts):
        return False
    while k < len(args):
        a = args[k]
        if a in _FIND_FLAG:
            k += 1
        elif a in _FIND_ARG and k + 1 < len(args):
            if a == "-newer" and not _path_ok(args[k + 1]):
                return False
            k += 2
        elif a == "-newermt" and k + 1 < len(args) and _FIND_DATE.fullmatch(args[k + 1]):
            k += 2                           # #141: mtime against a literal date only (field form)
        else:
            return False
    return True


def _opts_then(args: list[str], spec: "tuple[set[str], set[str]]",
               seen: "list[tuple[str, str | None]] | None" = None) -> "list[str] | None":
    """Named flags and valued options of a docker verb, up to the first free word; the free words, or None. Each
    option goes into `seen` as (option, value), a flag with the value None."""
    flags, valued = spec
    k = 0
    while k < len(args) and args[k].startswith("-"):
        a = args[k]
        if a in flags:
            k += 1
            if seen is not None:
                seen.append((a, None))
            continue
        opt = next((o for o in valued if a == o or a.startswith(o + "=")), None)
        if opt is None:
            return None
        val, k = _valued(args, k, opt)
        if opt == "-f" and a.startswith("-f="):
            val = val[1:]                    # docker's flag parser reads -f=x as the value x (Gate A)
        if val is None or opt in ("-w", "--workdir") and not _path_ok(val):
            return None
        if seen is not None:
            seen.append((opt, val))
    return args[k:]


def _opts_anywhere(args: list[str], spec: "tuple[set[str], set[str]]") -> "list[str] | None":
    """The same for a verb whose options may follow its free words (docker logs NAME --tail 50), read one word at a
    time as docker's flag parser does: `--` ends the options at any place, short flags combine (-tn 50, -n50), a flag
    takes =true or =false. Never for a verb whose free words run a program (exec, run)."""
    flags, valued = spec
    free: list[str] = []
    k = 0
    while k < len(args):
        a = args[k]
        if a == "--":
            return free + args[k + 1:]
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name in flags and (not eq or val in ("true", "false")):
                k += 1
            elif name in valued:
                if not eq and k + 1 >= len(args):
                    return None
                k += 1 if eq else 2
            else:
                return None
            continue
        if a.startswith("-") and a != "-":
            letters, n = a[1:], 0
            while n < len(letters):
                flag = "-" + letters[n]
                if flag in flags:
                    n += 1
                    continue
                if flag not in valued:
                    return None
                if n + 1 == len(letters):        # the value is the next word
                    if k + 1 >= len(args):
                        return None
                    k += 1
                break                            # the rest of the word is the value
            k += 1
            continue
        free.append(a)
        k += 1
    return free


def _inspect_ok(args: list[str]) -> bool:
    template, names, k = None, [], 0
    while k < len(args):
        a = args[k]
        if a in ("-f", "--format") or a.startswith("--format="):
            template, k = _valued(args, k, "--format" if a.startswith("--format") else "-f")
        elif a.startswith("-"):
            return False
        else:
            names.append(a)
            k += 1
    return bool(template) and bool(names) and all(_NAME_RE.match(n) for n in names) and _template_ok(template)


# a template prints only named fields: {{.Root.Field}} or {{json .Root}}, nothing else in braces ({{json .}},
# {{printf "%v" .}}, {{index . "Config"}} and {{range .}} print the environment; plan review of #117)
_TEMPLATE = re.compile(r"(?:\{\{\s*(?:json\s+)?\.(\w+)(?:\.\w+)*\s*\}\}|[^{}])*")
_TEMPLATE_FIELD = re.compile(r"\{\{\s*(?:json\s+)?\.(\w+)")


def _template_ok(template: str, roots: "set[str] | None" = None) -> bool:
    if not _TEMPLATE.fullmatch(template):
        return False
    found = _TEMPLATE_FIELD.findall(template)
    return bool(found) and all(r in (roots or _INSPECT_ROOTS) for r in found)


def _docker_ok(args: list[str], piped: bool, root: bool = False) -> bool:
    """docker ps, logs, inspect with a narrow template, and exec of a read command; also through docker compose.
    Docker access is root on the host, but the program that runs is the read: exec runs only a command this list
    reads, never a shell or an interpreter, with no -e, -u or --privileged."""
    compose = args[:1] == ["compose"]
    if compose:
        args = args[1:]
    if not args or args[0].startswith("-"):
        return False                 # docker -H, --context, compose -f: another daemon or file
    verb, rest = args[0], args[1:]
    if verb == "ps":
        if _opts_then(rest, _DOCKER_PS) != []:
            return False
        fmt = [rest[i + 1] for i, a in enumerate(rest[:-1]) if a == "--format"] + \
            [a.split("=", 1)[1] for a in rest if a.startswith("--format=")]
        return all(_template_ok(f, _PS_FIELDS) for f in fmt)
    if verb == "logs":                       # #141: options after the name too (docker logs web --tail 50)
        free = _opts_anywhere(rest, _DOCKER_LOGS)
        return free is not None and (len(free) == 1 or compose) and all(_NAME_RE.match(n) for n in free)
    if verb == "inspect" and not compose:
        return _inspect_ok(rest)
    if not compose and (verb == "images" or verb == "image" and rest[:1] == ["ls"] or verb == "stats"):
        stats, seen = verb == "stats", []
        free = _opts_then(rest[1:] if verb == "image" else rest, _DOCKER_STATS if stats else _DOCKER_IMAGES, seen)
        if free is None or stats and ("--no-stream", None) not in seen:
            return False
        names = all(_NAME_RE.match(n) for n in free) if stats else len(free) <= 1 and all(map(_IMAGE_REF.match, free))
        return names and all(_template_ok(v, _STATS_FIELDS if stats else _IMAGE_FIELDS)
                             for o, v in seen if o == "--format")
    if not compose and (verb in ("volume", "network") and rest[:1] == ["ls"] or verb in ("version", "info")):
        listing = verb in ("volume", "network")
        seen: "list[tuple[str, str | None]]" = []
        free = _opts_then(rest[1:] if listing else rest, _DOCKER_LS if listing else _DOCKER_ABOUT, seen)
        return free == [] and all(_template_ok(v, _DOCKER_FIELDS[verb]) for o, v in seen if o in ("--format", "-f")
                                  and not (listing and o == "-f"))
    if verb == "exec":
        free = _opts_then(rest, _DOCKER_EXEC)
        if not free or len(free) < 2 or not _NAME_RE.match(free[0]) or free[1] in ("docker", "sudo"):
            return False
        return _words_read(free[1:], False, root)
    return False


def _git_ok(args: list[str]) -> bool:
    """git log, rev-parse and show REV:path, with -C PATH: named options, and revisions and paths that name no
    sensitive file (HEAD:.env counts as .env). No -c, --output, a patch, a diff or status."""
    k, repo = 0, ""
    while k < len(args) and args[k].startswith("-"):
        if args[k] == "-C" and k + 1 < len(args) and _path_ok(args[k + 1]):
            repo = args[k + 1]
            k += 2
        elif args[k] == "--no-pager":
            k += 1
        else:
            return False
    if k >= len(args) or args[k] not in _GIT_SUBS:
        return False
    sub, rest, k, paths = args[k], args[k + 1:], 0, False
    if sub == "show" and not (repo and rest and all(":" in a and not a.startswith("-") and
                                                    _path_ok(repo.rstrip("/") + "/" + a.split(":", 1)[1].lstrip("/"))
                                                    for a in rest)):
        # git show of a commit prints its diff (textconv); only a file at a revision, under -C, whose whole path the
        # name rule sees: -C /etc show HEAD:shadow is /etc/shadow (etckeeper; Gate B of #117)
        return False
    while k < len(rest):
        a = rest[k]
        if a == "--" and not paths:
            paths = True
        elif a.startswith("-") and not paths:
            if a in _GIT_FLAGS or re.fullmatch(r"-\d+|-n\d+", a) or a.startswith(_GIT_EQ) and "%G" not in a:
                pass
            elif a == "-n" and k + 1 < len(rest) and rest[k + 1].isdigit():
                k += 1
            else:
                return False
        elif not _GIT_WORD.match(a) or ".." in re.split(r"[/:]", a) or _SENSITIVE.search(a.replace(":", "/")):
            return False
        k += 1
    return True


# #126: the socket and firewall reads of an ops agent (field examples, 0.9.36). Only the flags that print: no ss -K
# (kills sockets), -D (writes a file), -F or -N; no netstat -c (never ends); iptables -S or -L -n and nothing that
# changes a rule (-Z zeroes counters); nft list only (nft -f runs a file; nft reads `;` in one word as a new command)
_SOCKET_FLAGS = {"ss": re.compile(r"^-[lntupsa]+$"), "netstat": re.compile(r"^-[lntupa]+$")}
_IPT_TABLES = {"filter"}             # a list of nat, raw or mangle can load kernel modules (Gate B)
_IPT_CHAIN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")
_NFT_WORD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")      # no option after list (nft list ruleset -f x)
_READLINK_FLAGS = re.compile(r"^-[femnqsvz]+$")
# sed -n 'N,Mp': print a range of lines, and since #231 `sed Nd` or `sed N,Md` (_SED_DELETE); no other sed script
# (w, e, s///e write or run)
_SED_PRINT = re.compile(r"^\d{1,9}(?:,\d{1,9})?p$")
_SED_DELETE = re.compile(r"^\d{1,9}(?:,\d{1,9})?d$")        # #231 (field data): `sed 1d` drops a header line
# awk that only prints fields, as a filter right after a pipe: '{print $4}' or "{print \$4}" in the remote text, where
# the remote shell expands nothing. It stands in the checks as this word, which no host runs
_AWK_WORD = "__awk_print_fields__"
_AWK_PRINT = re.compile(r"(?<!\|)\|[ \t]*awk[ \t]+(?:'\{[ \t]*print[ \t]+\$\d{1,3}(?:[ \t]*,[ \t]*\$\d{1,3})*[ \t]*\}'|"
                        r"\"\{[ \t]*print[ \t]+\\\$\d{1,3}(?:[ \t]*,[ \t]*\\\$\d{1,3})*[ \t]*\}\")(?=[\s|;&]|$)")


def _iptables_ok(args: list[str]) -> bool:
    actions, chains, k = 0, 0, 0
    if any("L" in a for a in args if re.fullmatch(r"-[SLnvx]+", a)) and \
            not any("n" in a for a in args if re.fullmatch(r"-[SLnvx]+", a)):
        return False                     # -L only with -n, as the field example: no name lookups
    while k < len(args):
        a = args[k]
        if a == "-t" and k + 1 < len(args) and args[k + 1] in _IPT_TABLES:
            k += 2
            continue
        if a == "--line-numbers":
            k += 1
            continue
        if re.fullmatch(r"-[SLnvx]+", a):
            actions += sum(a.count(c) for c in "SL")
            k += 1
            continue
        if _IPT_CHAIN.fullmatch(a) and actions and not chains:
            chains, k = 1, k + 1             # the chain to list, also after -t filter
            continue
        return False
    return actions == 1


def _nft_ok(args: list[str]) -> bool:
    k = 0
    while k < len(args) and re.fullmatch(r"-[anstj]+", args[k]):
        k += 1
    rest = args[k:]
    return len(rest) >= 2 and rest[0] == "list" and len(rest) <= 5 and all(_NFT_WORD.fullmatch(w) for w in rest[1:])


def _readlink_ok(args: list[str]) -> bool:
    files = [a for a in args if not _READLINK_FLAGS.fullmatch(a)]
    return bool(files) and all(_file_ok(p, False) for p in files)


def _sed_ok(args: list[str], piped: bool, cwd: "str | None" = None) -> bool:
    if args and _SED_DELETE.fullmatch(args[0]):
        return all(_file_ok(_at(p, cwd), False) for p in args[1:]) if args[1:] else piped
    if len(args) < 2 or args[0] != "-n" or not _SED_PRINT.fullmatch(args[1]):
        return False
    files = args[2:]
    return all(_file_ok(_at(p, cwd), False) for p in files) if files else piped


# #231 (field data): `dpkg-query -W -f=FORMAT PACKAGE`, the version of an installed package
_DPKG_PACKAGE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}$")


# #231 (field data): awk with a program that only matches and prints to stdout. No option but -F with a value (-f reads
# a program file, -i inplace writes, -v and gawk's -e/-E/-l/--load take code or a library). Gate B: no word that reads
# another file or the environment or runs a program (ARGV, ARGC, ENVIRON, PROCINFO, system, getline, close, fflush),
# no @ form (@load, @include, an indirect call), no `|` and no `>>`. A `>` is a comparison only in a statement without
# print or printf (`NR > 1 { print }`), and only where the program has no regex, so strings are read for sure
_AWK_WORDS = re.compile(r"@|\|")
_AWK_OUTPUT = re.compile(r"\bprintf?\b")
# Gate B round 2 (gawk `SYMTAB["ARG" "V"]` reaches ARGV): the names a program may use are an allow-list. A name with an
# upper-case letter is a built-in variable of this list; a lower-case name is a keyword, a function of this list
# (only these take a `(`), or a user variable; never getline, system, close, fflush or a function definition
_AWK_NAMES = {"BEGIN", "END", "NR", "NF", "FNR", "FS", "OFS", "RS", "ORS"}
_AWK_FUNCTIONS = {"length", "substr", "index", "split", "tolower", "toupper", "match", "sub", "gsub", "sprintf", "int"}
_AWK_REFUSED = {"getline", "system", "close", "fflush", "function", "func"}


def _awk_names_ok(text: str) -> bool:
    for m in re.finditer(r"(?<!\w)([A-Za-z_]\w*)(\s*\()?", text):      # also after `$` ($SYMTAB; Gate B)
        name, call = m.group(1), m.group(2)
        if name in _AWK_REFUSED or call and name not in _AWK_FUNCTIONS:
            return False
        if name not in _AWK_NAMES and not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            return False
    return True


def _awk_strings_out(program: str) -> "str | None":
    """The program with each "..." string as a stand-in; None for an unclosed string."""
    plain, k = [], 0
    while k < len(program):
        if program[k] == '"':
            end = k + 1
            while end < len(program) and program[end] != '"':
                end += 2 if program[end] == "\\" else 1
            if end >= len(program):
                return None
            plain.append(" s ")
            k = end + 1
            continue
        plain.append(program[k])
        k += 1
    return "".join(plain)


def _awk_program_ok(program: str) -> bool:
    if _AWK_WORDS.search(program):
        return False
    if "/" in program:
        # a regex can hold a quote, a brace or a `;`: the strings and statements are not sure, so every name counts
        return ">" not in program and _awk_names_ok(program)
    plain = _awk_strings_out(program)
    if plain is None or not _awk_names_ok(plain):
        return False
    return not any(">" in st and _AWK_OUTPUT.search(st) for st in re.split(r"[{};\n]", plain))


def _awk_ok(args: list[str], piped: bool, root: bool = False, cwd: "str | None" = None) -> bool:
    k = 0
    while k < len(args) and args[k].startswith("-") and args[k] != "-":
        a = args[k]
        if a == "-F" and k + 1 < len(args) and not args[k + 1].startswith("-"):
            k += 2
        elif a.startswith("-F") and len(a) > 2 and a[2] != "-":
            k += 1
        else:
            return False                     # also `--`: the program would follow, but no field form needs it
    if k >= len(args):
        return False
    program, files = args[k], args[k + 1:]
    if not _awk_program_ok(program):
        return False
    return all(_file_ok(_at(p, cwd), root) for p in files) if files else piped


# #231 (field data): sqlite3 on a database opened read-only (-readonly, or a file: URI with mode=ro), with no other
# option, and one SQL text as an argument. The SQL is an allow-list (Gate B): one or more statements, each SELECT or
# WITH … SELECT, calling only the scalar and aggregate functions of _SQLITE_FUNCTIONS; no comment, no word of a write
# or of the shell's file tables (fsdir, zipfile, sqlar, sqlite_dbpage), so no table-valued or file function
_SQLITE_URI = re.compile(r"file:(/[A-Za-z0-9._/+@-]*)\?mode=ro")
_SQLITE_FUNCTIONS = {"count", "sum", "avg", "min", "max", "total", "group_concat", "length", "lower", "upper", "substr",
                     "trim", "ltrim", "rtrim", "coalesce", "ifnull", "nullif", "abs", "round", "date", "time",
                     "datetime", "julianday", "strftime", "unixepoch", "typeof", "instr", "hex", "cast"}
_SQLITE_PAREN_WORDS = {"in", "exists", "as", "over", "filter", "and", "or", "not", "on", "from", "select", "when",
                       "then", "else", "where", "by", "join", "having", "is", "like", "between", "distinct", "all",
                       "union"}
_SQLITE_WRITE = re.compile(r"\b(?:create|insert|update|delete|replace|drop|alter|attach|detach|vacuum|pragma|reindex|"
                           r"analyze|begin|commit|rollback|savepoint|release|fsdir|zipfile|sqlar\w*|sqlite_dbpage|"
                           r"readfile|writefile|edit|load_extension|shell_\w*|fts3_tokenizer|recursive|pragma_\w*|sqlite_dbdata|"
                           r"generate_series|json_each|json_tree)\b", re.I)


# #231 (field data): the database of an app in a named docker volume; the name rule keeps /var/lib/docker sensitive for
# every other read (a container's config.v2.json holds its environment)
_DOCKER_VOLUME_DB = re.compile(r"/var/lib/docker/volumes/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/_data/"
                               r"(?:[A-Za-z0-9_.-]{1,128}/){0,3}[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}\.(?:sqlite3?|db)")


def _sql_select_only(sql: str) -> bool:
    if "/*" in sql or "--" in sql or "\n" in sql:
        return False
    # string literals and quoted names leave the text as a stand-in; an unclosed quote asks
    plain, k = [], 0
    while k < len(sql):
        c = sql[k]
        if c in "'\"`[":
            close = "]" if c == "[" else c
            end = sql.find(close, k + 1)
            while end >= 0 and close != "]" and sql[end + 1:end + 2] == close:
                end = sql.find(close, end + 2)
            if end < 0:
                return False
            plain.append(" q ")
            k = end + 1
            continue
        plain.append(c)
        k += 1
    text = "".join(plain)
    if _SQLITE_WRITE.search(text):
        return False
    statements = [st.strip() for st in text.split(";") if st.strip()]
    if not statements or not all(re.match(r"(?i)(?:select|with)\b", st) for st in statements):
        return False
    return all(name.lower() in _SQLITE_FUNCTIONS | _SQLITE_PAREN_WORDS
               for name in re.findall(r"(?<!\w)(?:(?![A-Za-z_])\w)*([A-Za-z_]\w*)\s*\(", text))    # #292: once a word


def _sqlite_ok(args: list[str], root: bool = False, cwd: "str | None" = None) -> bool:
    readonly = args[:1] in (["-readonly"], ["--readonly"])
    rest = args[1:] if readonly else args
    if len(rest) != 2 or rest[0].startswith("-"):
        return False                         # no SQL: it reads stdin, the local one ssh forwards; no other option
    db, sql = rest
    uri = _SQLITE_URI.fullmatch(db)
    if not uri and not readonly:
        return False
    path = _at(uri.group(1) if uri else db, cwd)
    return (_file_ok(path, root) or bool(_DOCKER_VOLUME_DB.fullmatch(path))) and _sql_select_only(sql)


def _dpkg_query_ok(args: list[str]) -> bool:
    if not args or args[0] not in ("-W", "--show"):
        return False
    rest = args[1:]
    if rest and (rest[0].startswith("-f=") or rest[0].startswith("--showformat=")) and "\n" not in rest[0]:
        rest = rest[1:]
    return all(_DPKG_PACKAGE.fullmatch(a) for a in rest)


# #231 (field data, `gitlab-runner --version`): a program of this list with only its version option prints its version.
# An allow-list (Gate B): an unknown program may take the word as anything (`rm version`, `deploy.sh --version`), and
# `-V` means the version only where named. No shell, interpreter, wrapper, build tool or package runner
_VERSION_PROGRAMS = {"gitlab-runner": {"--version"}, "git": {"--version"}, "docker": {"--version"},
                     "containerd": {"--version"}, "runc": {"--version"}, "nginx": {"-V"}, "curl": {"--version", "-V"},
                     "rsync": {"--version"}, "systemctl": {"--version"}, "psql": {"--version", "-V"},
                     "redis-server": {"--version", "-v"}, "gzip": {"--version", "-V"}}


def _version_only(cmd: str, arg: str) -> bool:
    return arg in _VERSION_PROGRAMS.get(cmd, ())


def _words_read(words: list[str], piped: bool, root: bool = False, tty: bool = False,
                cwd: "str | None" = None) -> bool:
    """Whether one simple remote command only reads: a command of the read list, behind `sudo -n` or `sudo` at most.
    Plain sudo is a read only when ssh gets no terminal (-t, -tt, RequestTTY): with one it can wait for a password
    until the call times out; without one it fails at once. Under sudo git asks; the other reads take it as they are
    (the maintainer's decision of 2026-11-29, #117)."""
    if words[:2] == ["sudo", "-n"]:
        root, words, cwd = True, words[2:], None     # sudoers can set the directory of the command (runcwd)
    elif words[:1] == ["sudo"] and not tty:
        root, words, cwd = True, words[1:], None
    if not words or words[0] == "sudo":
        return False
    cmd, args = words[0], words[1:]
    if len(args) == 1 and not root and _version_only(cmd, args[0]):
        return True
    if cmd in _READ:
        opts, mode = _READ[cmd]
        return _args_ok(cmd, args, opts, mode, cwd)
    if cmd in _FILE_FLAGS:
        return _file_reader_ok(cmd, args, piped, root, cwd)
    if cmd in ("grep", "egrep", "fgrep", "zgrep", "zegrep", "zfgrep"):     # z: #231 (field data), compressed logs
        if cmd[0] == "z" and any(_has_glob(a) and not a.startswith("/var/log/") for a in args):
            return False             # zgrep before gzip 1.12 writes files from crafted names (CVE-2022-1271)
        return _grep_ok(args, piped, root, cwd)
    if cmd in _FILTERS:
        return piped and all(_FILTERS[cmd].fullmatch(a) for a in args)
    if cmd == "cd":
        return len(args) == 1 and _path_ok(args[0])
    if cmd == "find":
        return _find_ok(args)
    if cmd == "docker":
        return _docker_ok(args, piped, root)
    if cmd == "git":
        return not root and _git_ok(args)          # under sudo git reads any file of a repository of root
    if cmd in _SOCKET_FLAGS:
        return all(_SOCKET_FLAGS[cmd].fullmatch(a) for a in args)
    if cmd == "iptables":
        return _iptables_ok(args)
    if cmd == "nft":
        return _nft_ok(args)
    if cmd == "readlink":
        return _readlink_ok(args)
    if cmd == "sed":
        return _sed_ok(args, piped, cwd)
    if cmd == _AWK_WORD:
        return piped and not args
    if cmd == "dpkg-query":
        return _dpkg_query_ok(args)
    if cmd in ("awk", "gawk", "mawk"):
        return _awk_ok(args, piped, root, cwd)
    if cmd == "sqlite3":
        return _sqlite_ok(args, root, cwd)
    return False


# a port forward, a tunnel, the agent or X11 forwarded, an environment sent: state on the other side
_FORWARD_FLAGS = set("LRDwAXY")         # -E, a log file appended on this side, asks each time (#130)
_FORWARD_O = re.compile(r"^(?:localforward|remoteforward|dynamicforward|tunnel|tunneldevice|forwardagent|forwardx11|"
                        r"forwardx11trusted|setenv|sendenv|streamlocalbindunlink)$", re.I)
# ssh_config(5) reads "Name value" and "Name=value" with blanks around both; a leading blank hid HostName (Gate B)
_O_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$", re.S)
# #130: options that load a local library or name a local program, and the files ssh appends a host key to. A
# known-hosts file outside ~/.ssh and /etc/ssh, or not named known_hosts, turns a host key line into a line of ~/.bashrc
# or of a directory a shell sources (~/.bashrc.d/x.sh)
_LOCAL_CODE_O = re.compile(r"^(?:pkcs11provider|smartcarddevice|securitykeyprovider|xauthlocation)$", re.I)
_KNOWN_HOSTS_O = re.compile(r"^(?:userknownhostsfile|globalknownhostsfile)$", re.I)
_KNOWN_HOSTS_FILE = re.compile(r"^(?:~/\.ssh|/etc/ssh)/(?:ssh_)?known_hosts[A-Za-z0-9_-]{0,32}$")


def _known_hosts_ok(value: str) -> bool:
    try:
        files = shlex.split(value)
    except ValueError:
        return False
    files = [re.sub(r"^\$(?:HOME|\{HOME\})/", "~/", f) for f in files]     # HOME itself: _line_change
    return bool(files) and all(f == "/dev/null" or f.lower() == "none" or _KNOWN_HOSTS_FILE.match(f) for f in files)


def _o_option(val: str, opt: dict) -> str:
    """One -o Name=value: a reason when it sends the connection elsewhere or cannot be read; the user, port or a
    forward into opt. Users and ports are lists: OpenSSH takes the first value, and two different ones are unknown."""
    m = _O_RE.match(val)
    if not m:
        return "an option -o that cannot be read"     # never the value: it reaches the ask and the report
    name, value = m.group(1), m.group(2).strip()
    if _RETARGET_O.match(name):
        return f"the option -o {name} changes the target or runs a command"
    plain_value = value.strip("\"'").lower()
    if _LOCAL_CODE_O.match(name) and not (plain_value == "none" and name.lower() != "xauthlocation"
                                          or name.lower() == "securitykeyprovider" and plain_value == "internal"):
        return f"the option -o {name} loads a library or starts a program on this computer"
    if _KNOWN_HOSTS_O.match(name) and not _known_hosts_ok(value):
        return f"the option -o {name} names a file other than a known_hosts file; ssh can write into it"
    low = name.lower()
    if low == "user":
        opt.setdefault("users", []).append(value)
    elif low == "port":
        opt.setdefault("ports", []).append(value)
    elif low == "requesttty" and value.strip("\"'").lower() in ("yes", "force", "true"):
        opt["tty"] = True
    elif _FORWARD_O.match(name):
        opt["fwd"] = f"-o {name}"
    return ""


def _one(values: list[str]) -> "tuple[str, bool]":
    """The single user or port that several sources name, and whether they disagree."""
    vals = [v for v in values if v]
    return (vals[0] if vals else ""), len(set(vals)) > 1


def _ssh_options(words: list[str], i: int, opt: dict) -> "tuple[int, str]":
    """Read ssh options from words[i] on; returns the index of the first other word, or a reason when an
    option sends the connection elsewhere. OpenSSH reads options after the host too (`ssh h -p 2222 cmd`)."""
    while i < len(words) and words[i].startswith("-") and words[i] != "-":
        w = words[i]
        if w == "--":
            return i + 1, ""
        flags = w[1:]
        for k, f in enumerate(flags):
            if f in _RETARGET_FLAGS:
                return i, f"the option -{f} sends the connection elsewhere"
            if f == "I":
                return i, "the option -I loads a library on this computer"
            if f == "E":
                return i, "the option -E appends to a file on this computer"     # ~/.bashrc (Gate A of #130)
            if f in _FORWARD_FLAGS:
                opt["fwd"] = f"-{f}"
            if f == "t":
                opt["tty"] = True            # a terminal on the remote side: plain sudo may wait for a password
            if f in _SSH_ARG_OPTS:
                val = flags[k + 1:] or (words[i + 1] if i + 1 < len(words) else "")
                if f == "o":
                    why = _o_option(val, opt)
                    if why:
                        return i, why
                if f == "l":
                    opt.setdefault("users", []).append(val)
                if f == "p":
                    opt.setdefault("ports", []).append(val)
                i += 1 if flags[k + 1:] else 2
                break
        else:
            i += 1
    return i, ""


# local redirections that change nothing on either side; stripped only when the raw text has them unquoted, so a
# quoted ">" that ssh hands to the remote shell stays part of the remote command (codex review of the repair)
_HARMLESS_WORDS = {"2>&1", "1>&2", ">&2", ">/dev/null", "1>/dev/null", "2>/dev/null", "&>/dev/null", "</dev/null"}


def _strip_harmless(words: list[str], unquoted: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        if w in _HARMLESS_WORDS and w in unquoted.replace(" ", ""):
            i += 1
            continue
        if w in (">", "2>", "1>", "&>", "<") and i + 1 < len(words) and words[i + 1] == "/dev/null" \
                and re.search(re.escape(w) + r"\s*/dev/null", unquoted):
            i += 2
            continue
        out.append(w)
        i += 1
    return out


def _ssh_call(words: list[str], fed: bool, parse: Parser, unquoted: str = "", local_dollar: bool = True) -> Call:
    words = _strip_harmless(words, unquoted)
    opt: dict = {}
    i, why = _ssh_options(words, 1, opt)
    if why:
        return Call("ssh", "", "unknown", why, "none")
    if i >= len(words):
        return Call("ssh", "", "unknown", "no host", "none")
    dest = words[i]
    if words[i - 1] != "--":
        # OpenSSH reads options after the host too, unless -- ended them before the host (Gate B round 2)
        i, why = _ssh_options(words, i + 1, opt)
        if why:
            return Call("ssh", "", "unknown", why, "none")
    else:
        i += 1
    i -= 1                                   # words[i + 1:] is the remote command below
    if any("\n" in w for w in words[:i + 1]):
        return Call("ssh", "", "unknown", "a newline in an ssh option or in the host", "none")    # #141, Gate B
    users, ports = list(opt.get("users", [])), list(opt.get("ports", []))
    if dest.startswith("ssh://"):
        m = re.match(r"^ssh://(?:([^@/]+)@)?([^:/]+)(?::(\d+))?/?$", dest)
        if not m:
            return Call("ssh", "", "unknown", "an ssh:// target this hook cannot read", "none")
        users.append(m.group(1) or "")
        ports.append(m.group(3) or "")
        dest = m.group(2)
    elif "@" in dest:
        u, dest = dest.rsplit("@", 1)
        users.append(u)
    (user, two_users), (port, two_ports) = _one(users), _one(ports)
    if two_users or two_ports:
        return Call("ssh", "", "unknown", "two users or two ports for one connection; ssh takes the first one",
                    "none")
    if not _HOST_RE.match(dest) or (user and not _USER_RE.match(user)) or (port and not port.isdigit()):
        return Call("ssh", "", "unknown", "a host or user built at run time or with odd characters", "form")
    host = f"{user + '@' if user else ''}{dest}{':' + port if port else ''}"
    if opt.get("fwd"):
        return Call("ssh", host, "write", f"the option {opt['fwd']} forwards a port, a tunnel, the agent or X11, or "
                                          "sends the environment")
    remote = " ".join(words[i + 1:])
    if not remote.strip():
        return Call("ssh", host, "write", "an interactive login")
    hit = _deny_hit(remote.replace('"', "").replace("'", ""))
    if hit:
        return Call("ssh", host, "deny", f"the remote command matches {hit}")
    if fed:
        return Call("ssh", host, "write", "local data goes to the remote command on stdin")
    tty = bool(opt.get("tty"))
    if _read_only(remote, parse, tty, local_dollar):
        return Call("ssh", host, "read", "a read-only remote command")
    return Call("ssh", host, "write", f"not on the read list: {_why_not_read(remote, parse, tty, local_dollar)}")


def _before_comment(command: str, ctxs: list[str], sg: dict, parse: Parser) -> "list[str] | None":
    """#141 (field data, `ssh lb1 uptime # note`): the words of a part before a comment the local shell drops, where
    the parser is sure of the comment; None when the part has none."""
    cut = next((k for k in range(sg["start"], sg["end"]) if ctxs[k] == "comment"), None)
    if cut is None or not _hooks().comment_is_sure(command, ctxs, cut):
        return None
    parts = parse(command[sg["start"]:cut])[0]
    return parts[0].get("words") or None if len(parts) == 1 else None


def _prints_only(words: list[str], unquoted: str) -> bool:
    """#141 (field data): `ssh -G HOST` prints the configuration ssh would use, and `ssh -V` its version; neither
    connects. Not with -F, -o or any other word: another configuration file or option is read."""
    words = _strip_harmless(words, unquoted)
    if words[1:] == ["-V"]:
        return True
    if len(words) != 3 or words[1] != "-G":
        return False
    user, _, host = words[2].rpartition("@")
    return bool(_HOST_RE.match(host)) and (not user or bool(_USER_RE.match(user)))


# options that take an argument, per copy tool; the ones that send the connection elsewhere or run a program
_COPY_ARG = {"scp": set("cDFiJloPSX"), "sftp": set("BbcDFiJloPRSs"), "sshfs": set("opF"), "ssh-copy-id": set("iFJop"),
             "rsync": set()}
# rsync's daemon syntax: `::` right after [user@]host, not inside the remote path (codex review of the repair)
_DAEMON_RE = re.compile(r"^(?:[^@/:]+@)?[A-Za-z0-9][A-Za-z0-9._-]*::")
# local commands that only read: a mention of ~/.ssh in any other command, or a redirect into it, asks
_READ_LOCAL = {"cat", "less", "more", "head", "tail", "ls", "grep", "egrep", "fgrep", "rg", "stat", "wc", "file",
               "diff", "cmp", "md5sum", "sha256sum", "shasum", "du", "df"}
# find only reads without an action that runs, deletes or writes (#231 round 2: du -sh ~/.ssh asked)
_FIND_ACTS = re.compile(r"(?:^|\s)-(?:exec|execdir|ok|okdir|delete|fprint\w*|fls)(?:\s|$)")
def _mosh_program(word: str) -> bool:
    """mosh --ssh/--server/--client, also abbreviated: mosh's Getopt::Long takes --se=… for --server (Gate B)."""
    name = word.split("=")[0].lstrip("-")
    return word.startswith("-") and len(name) >= 2 and not word.startswith(("-p", "-a", "-n")) \
        and any(o.startswith(name) for o in ("server", "client", "ssh"))


_MOSH_ARG = {"-p", "--port", "--predict", "--family", "--bind-server", "--experimental-remote-ip"}
# sshfs passes ssh options in a comma list and can run another ssh program
_SSHFS_PROGRAM = re.compile(r"^(?:ssh_command|ssh_protocol|sftp_server|directport|passive|slave)\b", re.I)
_COPY_RETARGET = {"scp": set("JFS"), "sftp": set("JFSDs"), "sshfs": set("F"), "ssh-copy-id": set("JF"), "rsync": set()}
_COPY_PORT = {"scp": "P", "sftp": "P", "sshfs": "p", "ssh-copy-id": "p"}
_URI_RE = re.compile(r"^(?:scp|sftp|rsync|ssh)://(?:([^@/:]+)@)?([^@/:]+)(?::(\d+))?(?:/.*)?$")
_SPEC_RE = re.compile(r"^(?:([^@/:]+)@)?([A-Za-z0-9][A-Za-z0-9._-]*):{1,2}(?!//)")


# The mention rule (#15): an ssh-family word asks only where the shell starts it as a program. C21 reads the command
# line the agent sends, not what a program in it does: python, node, a script or make that starts ssh is outside it,
# and so is a word built at run time ("s" "sh"). An unknown program that gets the word as an argument of its own is
# taken for one that may start it (gcloud compute ssh, uv run ssh); only the commands that search, show or look up
# are known to start nothing.
_PROGRAM_WORDS = SSH_CMDS | {"sshpass", "pssh", "parallel-ssh", "pscp", "tsh", "kitten"}
_CONFIG_WORD_RE = re.compile(r"GIT_SSH|sshCommand|RSYNC_RSH|DOCKER_HOST", re.I)
# an assignment of DOCKER_HOST whose written value starts with a scheme that starts no ssh: a socket, a named pipe or
# tcp (field case #230: export DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock). This reads the visible
# assignment only. A set DOCKER_HOST wins over DOCKER_CONTEXT and the current context in the docker CLI; a later
# assignment, docker -H or a context of its own is another word of the command and is read on its own. A variable after
# the scheme names a path or a port, never a scheme; anything else (ssh://, a variable as the value) still asks
_LOCAL_DOCKER_HOST = re.compile(r"=[\"']?(?:unix|npipe|tcp)://", re.I)
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ksh93", "fish", "ash", "mksh", "yash", "posh", "csh", "tcsh"}
# a program that starts the program named in its arguments (sudo and doas the parser strips itself)
_LAUNCHERS = {"env", "xargs", "timeout", "nohup", "exec", "nice", "ionice", "chrt", "setsid", "stdbuf", "command",
              "builtin", "time", "watch", "caffeinate", "flock", "sshpass", "script", "tmux", "screen", "parallel",
              "su", "runuser", "unbuffer", "torsocks", "proxychains", "proxychains4", "tsocks", "strace", "nsenter",
              "chroot", "firejail", "unshare", "systemd-run", "expect", "sudo", "doas", "pkexec", "open", "xterm",
              "gtimeout", "hyperfine", "entr", "sg", "nix-shell", "gnome-terminal", "konsole", "alacritty", "wezterm",
              "kitty", "ssh-agent", "rlwrap", "noglob", "coproc", "xvfb-run", "tsp", "nq", "pueue", "arch",
              "dotenv", "taskset", "valgrind", "gdb", "lldb", "perf", "ltrace", "heaptrack", "numactl"}
# session commands of a terminal multiplexer: they attach or list, and start no program (tmux attach -t ssh)
_SESSION_ONLY = {"attach", "a", "attach-session", "kill-session", "ls", "list-sessions", "has-session", "-r", "-x",
                 "-ls", "-list", "-d"}
_CONTAINER_EXEC = {"docker", "podman", "nerdctl", "kubectl", "lxc"}
# commands that search, show, list or look up: an ssh word as their argument is data (grep ssh README.md, which ssh)
_LOOKS_UP = {"cd", "ls", "cat", "less", "more", "head", "tail", "which", "whereis", "type", "hash", "man", "info",
             "apropos", "tldr", "file", "stat", "ps", "pgrep", "pkill", "killall", "lsof", "git", "gh", "glab", "pip",
             "pip3", "brew", "apt", "apt-get", "apk", "dnf", "yum", "port", "npm", "pnpm", "yarn", "cargo", "rustup",
             "find", "locate", "mdfind", "jq", "yq", "diff", "cp", "mv", "rm", "touch", "mkdir", "chmod", "chown",
             "ln", "tar", "zip", "unzip", "sed", "systemctl", "service", "ufw", "vim", "vi", "nano", "emacs", "code",
             "subl", "helm", "tree", "fd", "ansible-doc", "pytest", "du", "strings", "shasum", "sha256sum",
             "md5sum", "md5", "otool", "ldd", "nm", "codesign", "xattr", "lipo", "basename", "dirname", "realpath",
             "readlink"} | _CONTAINER_EXEC
# interpreters: their code is outside C21 (docs/THREAT-MODEL.md), so a word in it is no start this check reads
_INTERPRETERS = {"python", "python3", "node", "nodejs", "ruby", "perl", "php", "lua", "rscript", "julia", "deno", "bun",
                 "awk", "gawk", "osascript", "java", "groovy", "tclsh", "pwsh"}
# a verb before the word that names something to manage, not a program to start: systemctl restart ssh, npm i ssh
_MANAGE_VERBS = {"install", "add", "i", "view", "show", "info", "logs", "log", "status", "restart", "stop", "start",
                 "reload", "enable", "disable", "get", "describe", "delete", "rm", "tag", "allow", "deny", "remove",
                 "uninstall", "search", "list", "ls", "inspect", "pull", "top", "kill", "test", "upgrade"}
# a verb after which the next word is the program to run, also past its flags: uv run --no-sync ssh, gcloud compute
_RUN_VERBS = {"run", "exec", "x", "compute", "enter", "shell", "dlx"}
# options after which a quoted word is code that the command runs (sg docker -c '…', nix-shell --run "…")
_CODE_OPTIONS = {"-c", "--run", "--command", "-e", "--exec", "-x", "--"}
_FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}
_ALIAS_RE = re.compile(r"(?:^|[\s;&|(])alias\s+([\w.-]+)=(\"[^\"]*\"|'[^']*'|[^\s;&|)]*)")
_HEAD_ASSIGN = re.compile(r"\s*(?:[A-Za-z_]\w*=(?:\"[^\"]*\"|'[^']*'|[^\s;&|)]*)\s+)+")
_ONE_ASSIGN = re.compile(r"([A-Za-z_]\w*)=(\"[^\"]*\"|'[^']*'|[^\s;&|)]*)")
# #141: variables that no program runs as a command and whose value is data: Python's module path (code Python
# imports is outside C21, as python -c is), the hash seed, the locale, the time zone, the colour switch, the store of
# maisecrets. A program, a library, a shell's startup file or an option set (PATH, PAGER, LD_PRELOAD, BASH_ENV,
# NODE_OPTIONS, PYTHONSTARTUP …) and any name not here keep the ask
_DATA_VARS = {"PYTHONPATH", "PYTHONHASHSEED", "LC_ALL", "LANG", "TZ", "NO_COLOR", "MAISECRETS_HOME"}
_PLAIN_PATH = re.compile(r"[A-Za-z0-9._:@+,=-]*/[A-Za-z0-9._/:@+,=-]*")     # #292: at the first /


def _data_path(command: str, head: "re.Match", pos: int, cmd: str) -> bool:
    """The word at pos sits in a path, the value of one of _DATA_VARS before the command: a plain path with no $,
    no backtick and no space (PYTHONPATH=/Users/u/ms-ssh python3 …, field ask of 2026-12-02). Only before Python or a
    command that prints or searches, in a line of this one command (the caller), and not when the line names the
    variable again: there the value can become a command (TZ=/usr/bin/ssh bash -c '$TZ …', find -exec bash, busybox
    sh, perl's $ENV{TZ}, cat /proc/self/environ | … | xargs; Gate B rounds 7, 9 and 10)."""
    if not (re.fullmatch(r"python3?(?:\.\d+)?", cmd) or cmd in _LOOP_DATA - {"sed"}):
        return False
    for a in _ONE_ASSIGN.finditer(command, head.start(), head.end()):
        if a.start(2) <= pos < a.end(2):
            value = a.group(2)
            if value[:1] in "\"'":
                value = value[1:-1]
            # not a path to a program of the family (TZ=/usr/bin/ssh find … -exec bash -c '"${!1}" …' x T"Z" builds the
            # name; Gate B round 8): a path whose last part only holds the word (ms-ssh) is data
            return a.group(1) in _DATA_VARS and bool(_PLAIN_PATH.fullmatch(value)) and \
                len(re.findall(r"(?<!\w)" + a.group(1) + r"(?!\w)", command)) == 1 and \
                not any(_base(p) in _PROGRAM_WORDS | {"slogin"} for p in value.split(":"))
    return False


# a part that runs text it did not write itself: a word the shell builds at run time, the last argument, history,
# eval; a shell or source that runs a file or its input
_RUN_TEXT = {"eval", "fc", "source", "."}
# a file a shell, git or direnv reads as settings or runs later: ~/.bashrc, .envrc, .git/hooks/pre-commit
_STARTUP_FILE = re.compile(r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|"
                           r"zlogin|zlogout|kshrc|mkshrc|envrc|tmux\.conf|gitconfig|config/git/|git/(?:config|hooks/)|"
                           r"config/fish/)")
# git -c keys whose value is a program git runs (codex, review of #15: git -c color.ui=never commit asked)
_GIT_PROGRAM_KEY = re.compile(r"(?i)^(?:alias\.|core\.(?:editor|pager|hookspath|fsmonitor|sshcommand|askpass)|"
                              r"sequence\.editor|gpg\.|credential\.|.*\.(?:command|cmd|textconv|clean|smudge|process|"
                              r"driver|program|helper|tool)(?:=|$))")
_GH_RUNS = {"codespace", "extension", "alias"}
# programs that connect to an scp://, sftp:// or ssh:// URL themselves (git over ssh is outside C21)
_URL_CLIENTS = {"curl", "docker", "podman", "nerdctl", "lftp", "rclone", "duplicity", "restic", "borg", "kubectl",
                "helm", "ansible", "ansible-playbook", "virsh", "ncftp", "gio", "open", "xdg-open"}


def _base(word: str) -> str:
    return word.rsplit("/", 1)[-1].lower()


def _first_word(value: str) -> str:
    words = value.strip("\"'").split()
    return _base(words[0]) if words else ""


def _plain(command: str, ctxs: list[str], sg: dict) -> str:
    span = zip(command[sg["start"]:sg["end"]], ctxs[sg["start"]:sg["end"]])
    return "".join(ch if cx == "" else " " for ch, cx in span)


def _git_runs(words: list[str]) -> bool:
    """git runs a program from its parsed words: -c before the subcommand (it can set an ssh command), rebase --exec,
    filter-branch, bisect run, submodule foreach, difftool --extcmd, a `!` alias. The words of a message (commit -m
    "feat(ssh)!: …") are not looked at (codex and Opus, review of #15)."""
    ws, k = words[1:], 0
    while k < len(ws) and ws[k].startswith("-"):
        if ws[k] == "-c" and k + 1 < len(ws) and _GIT_PROGRAM_KEY.match(ws[k + 1]):
            return True
        k += 2 if ws[k] in ("-C", "--git-dir", "--work-tree", "--namespace") else 1
    sub, rest = (ws[k], ws[k + 1:]) if k < len(ws) else ("", [])
    return sub == "filter-branch" or sub == "rebase" and any(w in ("--exec", "-x") or w.startswith("--exec=")
                                                              for w in rest) \
        or sub == "bisect" and rest[:1] == ["run"] or sub == "submodule" and "foreach" in rest \
        or sub == "difftool" and any(w.startswith("--extcmd") for w in rest) \
        or sub == "config" and any(w.startswith("!") or _GIT_PROGRAM_KEY.match(w) for w in rest)


def _runs_its_input(sg: dict) -> bool:
    """A part that runs the text piped into it: a shell, source or eval; xargs whose program is a shell or a launcher;
    parallel with no program of its own (it runs each line). Not `xargs -0 echo`."""
    name = _base(sg.get("cmd", ""))
    if name in _SHELLS | _RUN_TEXT | {"crontab", "at", "batch"}:
        return True                          # crontab - and at run the text later (Opus, review of #15)
    if name not in ("xargs", "parallel"):
        return False
    program = _program_of(sg)
    return program in _SHELLS | _RUN_TEXT | _LAUNCHERS or name == "parallel" and not program


def _program_of(sg: dict) -> str:
    """The program xargs or parallel starts: the first word that is no option, no option value and no number
    (xargs --max-args 1 -0 sh -c; codex, review of #15)."""
    words, k = sg.get("words") or [], 1
    while k < len(words):
        w = words[k]
        if w in ("-I", "-n", "-L", "-P", "-d", "-E", "-s", "-a", "-j", "-S", "-R", "--delimiter", "--max-args",
                 "--max-lines", "--max-procs", "--arg-file", "--eof", "--max-chars", "--process-slot-var", "--jobs",
                 "--sshlogin", "--joblog", "--results", "--colsep", "--timeout", "--delay", "--tagstring"):
            k += 2                           # xargs --delimiter '\n' sh -c (codex, round 9)
        elif w.startswith("-") or w.isdigit() or w == "{}" or w == ":::":
            k += 1
        else:
            return _base(w)
    return ""


def _launched(words: list[str], word: str) -> str:
    """The program a launcher starts, when it can be told: the first word that is no option, no number, no path and no
    value of a two-letter option (watch -n 1 pgrep -af ssh: pgrep). "" when the word itself comes first (flock
    /var/lock/x ssh) or when a two-letter option may take the program as its value (screen -S cat ssh)."""
    for j, w in enumerate(words[1:], 1):
        if w.startswith("-") or w.isdigit() or "/" in w:
            continue
        if _base(w) == word:
            return ""
        prev = words[j - 1]
        return "" if len(prev) == 2 and prev.startswith("-") else _base(w)
    return ""


def _find_runs(command: str, seg: dict, ctxs: list[str], word: str, parse: Parser) -> bool:
    a, b = seg["start"], seg["end"]
    key = ("find", command, a, b, word, _PASS.shell_view, _VIEW[0], id(getattr(parse, "raw", parse)), _DEPTH[0])
    if key not in _NESTED:                       # once per part, word, view and depth
        _NESTED[key] = _find_clauses(command[a:b], ctxs[a:b], word, parse)
    return _NESTED[key]


_FIND_WORK = [0]                                 # the characters the find walk read, for the test of #299
_FIND_LAUNCHERS = _LAUNCHERS | {"busybox", "toybox"}     # busybox find, busybox xargs find (#299)
_FIND_NAMES = {"find", "gfind"}


def _write_runs(command: str, ctxs: list[str], segs: list[dict], writers: "list[dict] | int", after: int,
                raw: str) -> str:
    """The word goes into a file a later part runs, or into a startup file (the writers: the part itself, a tee it is
    piped into, the command that owns its heredoc; an int k: part k and the parts it pipes into). The facts once per
    writers (#298)."""
    last_run, startup = _write_facts(command, ctxs, segs, writers)
    if last_run > after:
        return _Why(f"'{raw}' written to a file that a later part runs")
    if startup:
        return _Why(f"'{raw}' written into a startup file, which a shell or a tool runs later", "startup")
    return ""


def _continues_args(command: str, segs: list[dict], k: int) -> dict | None:
    """The part k is the rest of an outer command's arguments after a command substitution, which the parser takes for
    a new command (echo $(date) ssh). It returns the outer part, or None. Not after an assignment (x=$(date) ssh web1
    starts ssh) and not after a substitution in the command word ($(which ssh) web1). #289: a walk back over the
    substitutions (echo $(a) $(b) … ssh), one table and one answer per part for one classify() call; a recursion of
    one level per substitution was a RecursionError from 1000 of them, and each level read all parts again."""
    hit = _WALKS.get(id(segs))
    if not hit or hit[0] is not segs or hit[1] != command:
        n = len(command)
        first: list = [None] * (n + 2)       # the first part that an opener at this offset continues
        # #297: each blank run and each offset once (a part skipped all later blanks: quadratic for a run of lines)
        free, run = list(range(n + 3)), (0, -1)              # the next offset with no part; the last blank run
        for i, sg in enumerate(segs):
            if not run[0] <= sg["end"] <= run[1]:
                run = (sg["end"], _BLANKS.match(command, sg["end"]).end())
            p, hi = sg["start"] + 1, min(max(sg["end"] + 1, run[1]), n + 1)
            while p <= hi:
                if free[p] != p:
                    p = _free(free, p)
                    continue
                first[p], free[p] = i, p + 1
                p += 1
        hit = (segs, command, first, {})
        if _PASS.env is not None:            # kept only inside classify(), which clears it
            _WALKS[id(segs)] = hit
    first, memo, path, k0 = hit[2], hit[3], [], k
    while k not in memo:
        o = _outer_at(command, segs, k, first)
        if o is None or o < 0 or o >= k:     # o > k: parts out of order, no walk (a recursion without end before)
            memo[k] = o if o in (k, _DYN) else None
            break
        path.append((k, o))                  # echo $(date) and $(whoami) ssh: back to the first part
        k = o
    for j, o in reversed(path):
        memo[j] = o if memo[o] is None else memo[o]
    # _DYN: the outer command word is a substitution ($(x) echo $(y) ssh: x prints the program); no outer part
    return None if memo[k0] is None or memo[k0] == _DYN else segs[memo[k0]]


_DYN, _KW, _BLANKS = -1, ("then", "do", "else"), re.compile(r"\s*")


def _free(free: list, p: int) -> int:
    root = p
    while free[root] != root:
        root = free[root]
    while free[p] != root:
        free[p], p = root, free[p]
    return root


def _outer_at(command: str, segs: list[dict], k: int, first: list) -> "int | None":
    """One step of _continues_args: the index of the part whose arguments the part k continues, None, or _DYN when
    the substitution before the part k is a command word (after a line break, ;, &, |, (, then, do, else, sudo)."""

    j = segs[k]["start"] if k > 0 else 0
    while j and command[j - 1] in " \t":
        j -= 1
    if k <= 0 or not j or command[j - 1] != ")":
        return None                          # echo $(date)⏎ssh web1: the newline ends echo (codex, review round 4)
    opener = segs[k - 1]["start"] - 2
    if opener < 0 or command[opener:opener + 2] != "$(":
        return None
    from .ssh_line import _parser_program, _program_place, _subst_program
    if _parser_program(command, segs, k, opener):
        return _DYN                          # a='x y' sudo $(t), 2>x nice $(t) (#301)
    p, joined = opener, False
    while p and command[p - 1].isspace():    # \f \v … are no blank to bash: _dynamic_word asks for such a word
        if command[p - 1] == "\n":
            b = p - 1
            while b and command[b - 1] == "\\":
                b -= 1
            if (p - 1 - b) % 2 == 0:
                return _DYN                  # a line break ends the command as ; does (#291: echo a⏎$(true) ssh …)
            p, joined = p - 1, True          # a backslash continues the line: both are blank
        p -= 1
    if p and command[p - 1] == "=":
        # x=$(date) ssh web1: an assignment, then the command. a= \⏎ $(t): bash joins a= $(t), so the views differ, ask
        if _subst_program(command, p, opener):
            return _DYN                      # a= $(t), $(x)=$(t): $(t) is the program (#301, #294)
        return first[opener] if joined else None
    if not p or command[p - 1] in ";&|(" or p < opener and _program_place(command, opener, opener + 2):
        return _DYN                          # nice sudo $(t), \sudo $(t), a=$(t)b $(u) (#301)
    b = p - next((len(w) for w in _KW if command.endswith(w, 0, p)), 0)
    q = _back(command, b)
    if b < p < opener and (not q or command[q - 1] in " \t\n;&|()") and _command_position(command, b):
        return _DYN                          # then, do, else as a command word (not sudo, }else, echo then)
    if b < p < opener and not joined and (not b or command[b - 1] in " \t\n;&|()") and _command_position(
            command, b, False):
        return _DYN                          # }\⏎else $(a): bash reads }else; eeb4fd55 read a line break, and asked
    if b == p:
        return first[opener]
    w = p                                    # echo then, todo, }else, then$(a): the walk stops there, as before; sudo
    while w and command[w - 1] not in " \t\n;&|()":      # runs its arguments: no part continues it (Gate B H1)
        w -= 1
    if p < opener and command[w:p] in _LAUNCHERS and _command_position(command, w):
        return _DYN
    # fido\⏎$(a): the part of the word, as before #289; the joined text (fido$(a)) stops, so the two views differ, ask
    return first[opener] if joined else None


def _command_position(command: str, b: int, join: bool = True) -> bool:
    """A text test, not a parse: the word at b follows the start, a line break, ; & | ( ), or a chain of }, fi, done,
    esac that itself follows one of them (if { x; } then, if { (x) } then; not echo } then)."""
    while True:
        q = _back(command, b) if join else b
        while q and command[q - 1] in " \t":
            q = _back(command, q - 1) if join else q - 1
        if not q or command[q - 1] in "\n;&|()":
            return True
        w = next((w for w in ("}", "fi", "done", "esac") if command.endswith(w, 0, q)), "")
        if not w:
            return False                     # echo then: no command word
        b = q - len(w)                       # a } of a group, or fi, done, esac before it: a command word itself?
        q = _back(command, b) if join else b
        if q and command[q - 1] not in " \t\n;&|()":
            return False                     # }}, fifi, done}, }\⏎}: one word to bash, no closer


def _back(command: str, q: int) -> int:
    """q moved back over each backslash-newline before it: bash removes the pair (}\\⏎then is }then). An even run of
    backslashes keeps the line break."""
    while q > 1 and command[q - 1] == "\n" and command[q - 2] == "\\":
        b = q - 2
        while b and command[b - 1] == "\\":
            b -= 1
        if (q - 1 - b) % 2 == 0:
            break
        q -= 2
    return q


def _container_program(words: list[str]) -> str | None:
    at = _container_program_at(words)
    return None if at is None else (words[at] if at >= 0 else "")


def _container_program_at(words: list[str]) -> int | None:
    """The index of the program in words, -1 when an option may hide it, None when this is no exec, run, debug or
    unshare. The index, not the name: docker exec c1 sh -c '…' sh names sh twice (Opus, review round 6)."""
    verb = next((j for j, w in enumerate(words[1:], 1) if w in ("exec", "run", "debug", "unshare")
                 and "--" not in words[1:j]), None)
    if verb is None:
        return None
    rest = words[verb + 1:]
    if words[verb] == "unshare":
        return -1 if not rest or rest[0].startswith("-") else verb + 1
    seen = 0
    for j, w in enumerate(rest):
        if w == "--":                        # kubectl exec pod -- ssh: only a -- before the program (Opus, round 7)
            return verb + 2 + j if j + 1 < len(rest) else -1
        if w.startswith("-"):
            return -1
        seen += 1
        if seen == 2:
            return verb + 1 + j
    return -1


def _quiet_continuation(command: str, segs: list[dict], k: int, data_only, ctxs=None) -> bool:
    """The part k only continues the arguments of a text command that shows them: echo $(date) ssh. Not when the outer
    command is find, git or a container client (find $(pwd) -exec ssh …), nor when the line pipes or writes the
    text on (echo $(true) ssh web1 | sh; Opus, review round 4). Once per part, not once per word in it (r6)."""
    key = ("quiet", command, k, len(segs), _VIEW[0], _PASS.shell_view, data_only.__code__, ctxs is None)  # each test
    if key not in _NESTED:
        _NESTED[key] = _quiet_part(command, segs, k, data_only, ctxs)
    return _NESTED[key]


def _quiet_part(command: str, segs: list[dict], k: int, data_only, ctxs=None) -> bool:
    outer = _continues_args(command, segs, k)
    if outer is None or _base(outer.get("cmd", "")) not in _TEXT_SAFE_CMDS or not data_only(outer) or ctxs and \
            _dynamic_word(command, outer, ctxs):
        return False                         # env -S $x echo $(t) ssh: x names the program (#301)
    if _writes_out(command, segs[k]):
        return False
    # piped on into a program that only shows or saves the text: echo $(date) ssh web1 | tee log (#16). Not into a
    # shell, and not into a file that a startup file names or a later part runs
    j = k
    while j + 1 < len(segs) and segs[j + 1].get("piped"):
        j += 1
        nxt = segs[j]
        name = _base(nxt.get("cmd", ""))
        if name not in _TEXT_SAFE_CMDS | {"tee", "cat", "less", "more"} or _runs_its_input(nxt) or \
                _writes_out(command, nxt):
            return False                     # | cat > run.sh; bash run.sh writes a file the line runs (codex)
        files = [w for w in (nxt.get("words") or [])[1:] if not w.startswith("-")] if name == "tee" else []
        if any(_STARTUP_FILE.search(w) or "$" in w for w in files) or {_base(w) for w in files} & {
                _base(w) for x in segs if x["start"] > nxt["start"] for w in (x.get("words") or [])}:
            return False
    return True


def _dynamic_word(command: str, sg: dict, ctxs: "list[str] | None" = None) -> bool:
    """The part's command word is built at run time: $x, ${…}, $_, `…`, $(…) (the parser's command word). With ctxs
    also a program the parser word does not show (#286, ssh_line._hidden_program)."""
    if _built_word(sg.get("cmd", "")):
        return True
    return ctxs is not None and _hidden_program(command, sg, ctxs)


_BUILT = _PerPass("built")                      # command word: built at run time, for one pass of this thread


def _built_word(cmd: str) -> bool:
    """One scan per command word, not one per ssh word (bash -c$(:) 'echo ssh ssh …' was quadratic, round 6)."""
    got = _BUILT.get(cmd)
    if got is None:
        got = _BUILT[cmd] = _built_scan(cmd)
    return got


def _built_scan(cmd: str) -> bool:
    return bool(re.match(r"\"*[$`]|.*?[^\S \t\n]", cmd))     # \v$(x), else\u3000: \v is no blank to bash


# #141: `for s in bash zsh; do $s FILE; done` builds its command word from a list of literal words (field ask of
# 2026-12-02). One loop head for the name, after a separator; the list holds plain words only (no $, glob or quote).
# The loop words it reads: a shell. Its code from one plain word cannot build a name; an interpreter's can
# (perl -e exec+lc+S.S.H, the proof run of round 13)
_LOOP_WORDS = set(_SHELLS)
# names the shell sets itself, so $NAME is no longer the plain value of the line: $_ is the last argument of the part
# before (_=x; … echo "ssh …"; $s -c "$_"; Gate B round 7), the others change with cd, read, getopts or the clock
_SHELL_SETS = re.compile(r"_|PWD|OLDPWD|REPLY|OPTARG|OPTIND|LINENO|RANDOM|SRANDOM|SECONDS|EPOCH\w*|HISTCMD|PPID|"
                         r"BASH\w*|ZSH\w*|match|MATCH|argv|status|pipestatus")
# a line with more mentions of the family is not read for a loop: the base classifier answers it at the first one
_LOOP_MENTIONS = 8
# The other parts such a line may hold: commands that print, search or count and start nothing
_LOOP_DATA = {"echo", "printf", "grep", "egrep", "fgrep", "sed", "head", "tail", "cat", "wc", "ls", "cut", "true", ":"}
# a sed script that only prints: an address (a /regex/, a line number, $) or a range, then p (no e, w, r, s///e)
_SED_PRINT = re.compile(r"(?:(?:/(?:[^/\\\n]|\\.)*/|\d+|\$)(?:,(?:/(?:[^/\\\n]|\\.)*/|[+~]?\d+|\$))?)?p")


def _sed_prints(args: list[str]) -> bool:
    """sed's arguments name only scripts of _SED_PRINT, the options -n -E -r -s, and files; no -i, no -f."""
    scripts, files, k = [], [], 0
    while k < len(args):
        a = args[k]
        if a == "-e" and k + 1 < len(args):
            scripts.append(args[k + 1])
            k += 2
            continue
        if a in ("-n", "-E", "-r", "-s", "--quiet", "--silent"):
            pass
        elif a.startswith("-"):
            return False
        else:
            files.append(a)
        k += 1
    if not scripts:
        scripts, files = files[:1], files[1:]
    return bool(scripts) and all(_SED_PRINT.fullmatch(s) for s in scripts)


_LOOP_HEAD = re.compile(r"(?:(?:^|[;&|(){]|\b(?:do|then|else))\s*|\n[^\S\n]*)for[ \t]+([A-Za-z_]\w*)[ \t]+in"
                        r"((?:[ \t]+[A-Za-z0-9][A-Za-z0-9._+-]*){1,8})[ \t]*[;\n]\s*do(?=\s)")


def _loop_word(command: str, sg: dict, parse: Parser) -> "str | None":
    """For a part whose command word is $VAR of a loop over literal words: why the loop starts an ssh-family program
    ("" when it starts none). None when the line is not this closed form: then the word stays a command word built at
    run time and asks (_loop_passes)."""
    word = re.match(r"\"?\$\{?([A-Za-z_]\w*)", sg.get("cmd", ""))
    return _loop_passes(command, word.group(1), parse) if word else None


@functools.lru_cache(maxsize=64)
def _loop_passes(command: str, var: str, parse: Parser) -> "str | None":
    """The loop of var, read once per line however many parts and mentions it has. The closed form: before the loop
    only NAME=value; with plain values; each other part prints, searches or counts; the parts that run $VAR take only
    plain words. Then each pass runs a loop word with plain arguments, and the line shows every word the passes run;
    only the loop words themselves can start a program the line does not show. Their reason, or "" when none does.
    None when the line is not this form."""
    if var not in _LOOP_VARS or len(_TOKEN_RE.findall(command)) > _LOOP_MENTIONS:
        return None                          # each mention costs the rest of _starts_here (Gate B round 5: 36 s)
    head = next((h for h in _LOOP_HEAD.finditer(command) if h.group(1) == var), None)
    if head is None:
        return None
    segs, ctxs = parse(command)
    plain = "".join(ch if cx == "" else " " for ch, cx in zip(command, ctxs))
    # a backtick or a parenthesis outside quotes runs text the parts below do not show: `…`, $(…), <(…), zsh =(…) and
    # glob qualifiers (*(e:'…':)), a subshell (Gate B round 4: $s =(printf '\163…') in zsh)
    if "`" in command or "(" in plain or ")" in plain:
        return None
    if re.search(r"\|&?(?:\s|\\\n)*\{", plain):
        return None                          # a pipe into a group: echo … | {⏎$s⏎} (Gate B round 10)
    if "slogin" in command.lower():
        return None                          # ssh on macOS, which the family words do not name: perl -e qx/slogin/
    # before the loop only NAME=value; statements with a plain value, run in this shell and always (not in a subshell,
    # in the background or after && or ||: Gate A round 4). They are the only other variables the line may read
    # ($D/a.sh in the field line)
    before = command[:command.rfind("for", 0, head.start(1))]
    if not re.fullmatch(r"(?:\s*[A-Za-z_]\w*=[A-Za-z0-9._/:@+,=-]*\s*;)*\s*", before):
        return None
    literal = set()
    for a in re.finditer(r"([A-Za-z_]\w*)=([A-Za-z0-9._/:@+,=-]*)", before):
        if _risky_name(a.group(1)) or _TOKEN_RE.search(a.group(2)) or _SHELL_SETS.fullmatch(a.group(1)):
            return None                      # IFS=x, PATH=/x, a value that names the family
        literal.add(a.group(1))
    # every $ the shell expands (not in single quotes) reads the loop's variable or such a plain one. Anything else ($1,
    # $@, $(…), ${!q}, a variable set at run time: printf -v C …, one from the environment) keeps the ask
    for r in re.finditer(r"\$(\{?)([A-Za-z_]\w*)?(\}?)", command):
        if ctxs[r.start()] != "sq" and (r.group(2) != var and r.group(2) not in literal or
                                        bool(r.group(1)) != bool(r.group(3))):
            return None                      # ${s::=ssh}, ${D:=…} assign in zsh and bash (Gate B round 7)
    # the parts that run $VAR take only plain words, the variables above alone or before a path ($D/a.sh, the field
    # line), and a redirect to /dev/null or 2>&1: no code (-c "…"), no quotes, no glued text, no here-string. Text
    # joined there builds the program (bash -c "s$A …" with A=sh, $s"h" with s=ss; Gate B rounds 2 and 4). Every other
    # part is a data command, a keyword or an assignment before the loop
    for sg in segs:
        raw = command[sg["start"]:sg["end"]]
        cmd = sg.get("cmd", "")
        toks = raw.split()
        while toks and toks[0] in ("do", "then", "else", "{", "!"):
            toks = toks[1:]
        if re.match(r"\"?\$\{?" + re.escape(var) + r"(?!\w)", cmd):
            if re.search(r"\|&?(?:\s|\\\n)*\Z", plain[:sg["start"]]):
                # the text piped into a pass is not shown to this reading. Read from the text: the parser drops the
                # pipe flag of `… |⏎$s` and `… |\⏎⏎$s` (Gate B rounds 8 and 9)
                return None
            args = _HARMLESS_REDIRECT.sub(" ", raw).split()
            while args and args[0] in ("do", "then", "else", "{", "!"):
                args = args[1:]
            first = args[2] if args[:1] == ["command"] and args[1:2] in (["-v"], ["-V"]) else args[0] if args else ""
            if not first.lstrip('"').startswith("$"):
                return None                  # a wrapper or a prefix before it: nohup $s, env X=… $s, sudo $s
            for t in args:
                if not re.fullmatch(r"[\w./:@+,=%-]+|(\"?)\$\{?[A-Za-z_]\w*\}?(?:/[\w./:@+,=%-]*)?\1", t):
                    return None
        elif sg["start"] <= head.start(1) < sg["end"] or not sg.get("words") and (
                raw.strip() in ("}", "done", "{") or sg["end"] <= len(before)):
            pass
        elif cmd not in _LOOP_DATA or toks[:1] != [cmd] or \
                cmd == "printf" and any(w.startswith("-v") for w in sg["words"][1:]) or \
                cmd == "sed" and not _sed_prints(sg["words"][1:]) or ">" in _HARMLESS_REDIRECT.sub(" ", "".join(
                    ch if cx == "" else " " for ch, cx in zip(raw, ctxs[sg["start"]:sg["end"]]))):
            # another program; a prefix (s=ssh : keeps s in a POSIX shell; Gate B round 3) or a wrapper; printf -v
            # and -vNAME, which set a variable; a sed that runs or writes; a write to a file, which a pass can run
            # (echo s$A lb1 > x.sh; $s x.sh with A=sh)
            return None
    # each loop word a shell, which runs only what its plain arguments name (the field line: bash zsh sh dash). Not a
    # launcher, eval or a word of the family, and no builtin that changes the next pass: hash -p /usr/bin/slogin bash,
    # read s, declare (Gate A round 7, Gate B round 5). A plain word of the family in the arguments of $VAR asks on
    # its own: it stands in the part that builds its command word
    return "" if set(head.group(2).split()) <= _LOOP_WORDS else None


def _moved(name: str) -> Callable:
    """A wrapper for a function that lives in ssh_line (moved for the size limit); imported late, since ssh_line
    imports this module."""
    def call(*args, **kwargs):
        from . import ssh_line
        return getattr(ssh_line, name)(*args, **kwargs)
    call.__name__ = name
    return call


_data_mention = _moved("_data_mention")
_hidden_program = _moved("_hidden_program")
_runs_text_parts = _moved("_runs_text_parts")
_written_word = _moved("_written_word")
_zsh_table = _moved("_zsh_table")
_expand_targets = _moved("_expand_targets")
_in_substitution = _moved("_in_substitution")
_inert_text = _moved("_inert_text")
_read_env_file = _moved("_read_env_file")
_source_note = _moved("_source_note")
_with_joined = _moved("_with_joined")
_top_words = _moved("_top_words")
_find_clauses = _moved("_find_clauses")
_find_quoted_start = _moved("_find_quoted_start")
_why_not_read = _moved("_why_not_read")
_copy_call = _moved("_copy_call")
_bare = _moved("_bare")
_find_codes = _moved("_find_codes")
_shell_code = _moved("_shell_code")             # one reader of the options of a shell (r9)
_shell_read = _moved("_shell_read")
_deny_text = _moved("_deny_text")
_find_clause_code = _moved("_find_clause_code")
_quoted_strings = _moved("_quoted_strings")
_writes_of = _moved("_writes_of")
_write_facts = _moved("_write_facts")
_owner = _moved("_owner")
_index = _moved("_index")
_is_sure = _moved("_is_sure")
_runs_text_looped = _moved("_runs_text_looped")
_program_option = _moved("_program_option")
_alias_starts = _moved("_alias_starts")
_evaluated = _moved("_evaluated")
_open_substitution = _moved("_open_substitution")
_cmd_name = _moved("_cmd_name")
_pipe_facts = _moved("_pipe_facts")
_process_subst = _moved("_process_subst")
_part_code = _moved("_part_code")
_code_hit = _moved("_code_hit")
_applescript_hit = _moved("_applescript_hit")
_applescript_runs = _moved("_applescript_runs")
_url_word = _moved("_url_word")
_option_value = _moved("_option_value")
_in_message = _moved("_in_message")
_open_at = _moved("_open_at")
_forget = _moved("_forget")
_writes_out = _moved("_writes_out")
_heredoc_owner = _moved("_heredoc_owner")


def _starts_here(command: str, segs: list[dict], ctxs: list[str], m: "re.Match", parse: Parser, fed: bool,
                 piped_on, data_only) -> str:
    """Why the word at m starts an ssh-family program, or "" when it is a mention that starts nothing."""
    pos, raw = m.start(), m.group(0)
    word = raw.lower()
    ctx = ctxs[pos] if pos < len(ctxs) else ""
    seg = _owner(command, ctxs, segs, pos)
    cmd = _cmd_name(seg) if seg else ""     # bash<<<'…' (Opus, round 9)
    words = (seg.get("words") or []) if seg else []
    if _CONFIG_WORD_RE.match(raw):
        if seg and data_only(seg) and cmd in _TEXT_SAFE_CMDS and ctx != "hd" and not (
                cmd == "printf" and any(w.startswith("-v") for w in words[1:])):
            return ""                        # grep sshCommand docs: a search, not a setting; printf -v sets (#230)
        writes = {"--unset", "--unset-all", "--add", "--replace-all", "--rename-section", "--remove-section", "--edit",
                  "-e", "set", "unset"}
        if cmd == "git" and "config" in words[1:3] and not writes & set(words) and (
                {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin"} & set(words)
                or len([w for w in words[words.index("config") + 1:] if not w.startswith("-")]) == 1):
            return ""                        # git config --get core.sshCommand: a read (codex, review round 4)
        if word == "docker_host" and _LOCAL_DOCKER_HOST.match(command, m.end()) and command[pos - 1:pos] != "{":
            return ""                        # DOCKER_HOST=unix://…: docker starts ssh only for ssh:// (#230)
        return _Why(f"'{raw}' sets the command that ssh or git runs", "transport")
    if ctx in ("hd", "hdq", "hdx"):
        if not _is_sure(command, ctxs, pos, "hd"):
            return _Why(f"'{raw}' in a heredoc whose end this hook cannot be sure of", "none")
        if ctx == "hdx" and _in_substitution(command, ctxs, pos):
            return _Why(f"'{raw}' after a possible substitution opener in an unquoted heredoc (conservative)", "none")
        owner, shell_at = _heredoc_owner(command, ctxs, segs, pos)
        name = _base(re.split(r"[<>]", owner.get("cmd", ""), maxsplit=1)[0]) if owner else ""
        if fed and name in SSH_CMDS:
            return ""                        # the remote commands of a call read above
        if name in _SHELLS | _RUN_TEXT | {"xargs", "parallel", "at", "batch"} or owner and piped_on(owner) and \
                shell_at > owner["start"]:
            return _Why(f"'{raw}' in the heredoc of a shell")
        if name == "osascript" and _applescript_hit(command, ctxs, segs, owner, raw, parse):
            return _Why(f"'{raw}' in the shell code of an AppleScript", "none")     # osascript <<'EOF' (#304)
        if owner:                            # cat > run.sh <<'EOF' … EOF; bash run.sh (Opus, review of #15)
            return _write_runs(command, ctxs, segs, [owner], pos, raw)
        return ""                            # the text of another program: python, cat, git commit -F -
    if ctx == "comment":
        return "" if _is_sure(command, ctxs, pos, "comment") else \
            _Why(f"'{raw}' in a comment whose end this hook cannot be sure of", "none")
    # 1. a command substitution starts it, also in double quotes, in zsh's ${(e)…} and in a -v array subscript
    before = re.sub(r"[\s\"']", "", command[max(0, pos - 16):pos])
    zsh_e = _NESTED.get(("zsh-e", command))
    if zsh_e is None:                        # once per text, not a scan of the text per word (codex r7)
        zsh_e = _NESTED[("zsh-e", command)] = "${(e)" in command
    if not zsh_e:
        before = re.sub(r"\\[`$]", "", before)        # "use \`ssh\` config": an escaped backtick is text
    before = before.replace("\\", "")
    if word in _PROGRAM_WORDS and before.endswith(("$(", "`")) and (ctx != "sq" or _evaluated(command, seg)):
        return _Why(f"'{raw}' in a command substitution")   # 'Use `ssh` …' in single quotes is text (codex, round 7)
    if _open_substitution(command, ctxs, pos, raw, parse):
        # a data path in a substitution: the line runs what it prints (`TZ=… grep … environ` lb1; Gate B round 11)
        return _Why(f"'{raw}' in a command substitution")
    if word not in _PROGRAM_WORDS and word != "ssh://":
        return ""                            # rsync:// is rsync's own protocol; .ssh/config: the ~/.ssh rules
    pathed = pos > 0 and command[pos - 1] == "/"
    if pathed and command[m.end():m.end() + 1] not in ("", " ", "\t", "\n", ";", "&", "|", ")", "'", '"'):
        return ""                            # /etc/ssh/sshd_config, /var/log/ssh.log: a path, not the program
    if pathed and _url_word(command, pos):
        return ""                            # curl with a URL whose path ends in /docs/ssh (codex, review round 4)
    if command[m.end():m.end() + 3] == "://" or word == "ssh://":
        # 4. a URL a program connects to itself (curl scp://, docker -H ssh://), as an argument of its own; in git, sed,
        # or a data value (url=ssh://…) it is text
        own = pos == 0 or command[pos - 1] in " \t\n" or command[pos - 1] in "\"'" and (
            pos == 1 or command[pos - 2] in " \t\n=") or _option_value(command, pos)
        return _Why(f"'{raw}' URL for {cmd}", "none") if seg and own and cmd in _URL_CLIENTS else ""
    k = _index(command, ctxs, segs, seg) if seg else -1
    if seg and _quiet_continuation(command, segs, k, data_only):
        return ""                            # echo $(date) ssh: an argument of a command that shows text
    # 2. another part runs text: a command word built at run time, $_, fc, eval (also in a function the line calls).
    # The line names the word, and no parser can tell which text that part runs (S=ssh; $S, x=$(echo …); $x, … ; $_)
    looped = _runs_text_looped(command, segs, ctxs, seg, parse)
    if looped is None:
        return _Why(f"'{raw}' in a line that runs a command word it builds at run time")
    if looped:
        return _Why(f"'{raw}' in a line whose loop runs a command word ({looped})")
    # #141: every word of the loop put in, the line starts nothing
    if _zsh_table(command, ctxs, segs):
        return _Why(f"'{raw}' in a line that defines a zsh function or alias through its table")     # #287
    if not seg:
        return _Why(f"'{raw}' where this hook cannot read the call")
    if _dynamic_word(command, seg, ctxs):            # each part is read once (ssh_line._part_info)
        return _Why(f"'{raw}' in a command word built at run time")
    first = _written_word(command, seg, ctxs, 0) if words else ""
    if words and first != words[0] and _base(first) == word:
        return _Why(f"'{raw}' started as a program this hook cannot read")     # "ssh", \ssh beside "$(…)" (#286)
    if seg.get("env_split"):
        return _Why(f"'{raw}' in the command env -S builds")             # env -S 'ssh host' (codex, round 8)
    if cmd in _SHELLS | _RUN_TEXT | {"at", "batch", "xargs", "parallel"} and \
            command.find("<<<", seg["start"], pos) >= 0:
        return _Why(f"'{raw}' in a here-string a shell runs")            # bash <<< 'ssh …' (Opus, round 8)
    if cmd == "trap":
        code = next((w for w in words[1:] if not w.startswith("-")), "")
        if raw in code and classify(code, parse).kind != "none":
            return _Why(f"'{raw}' in the code of a trap")                  # trap 'ssh …' EXIT (Opus, round 8)
        if raw in code:
            return ""                        # classify() read the code as its own call
    if cmd == "git" and _in_message(command, seg["start"], pos):
        return ""                            # the commit message names it (codex, round 8)
    if re.compile(r"\s*command\s+-[vV]\b").match(command, seg["start"], seg["end"]):
        return ""                            # command -v ssh: a lookup
    # a search program that xargs or parallel runs takes the word as its argument: xargs -I{} grep ssh {}. Only
    # there: tmux new -s cat ssh … starts ssh (Opus, review of #15)
    searched = cmd in ("xargs", "parallel") and _program_of(seg) in _DATA_CMDS | _LOOKS_UP \
        or cmd in _LAUNCHERS and _launched(words, word) in _DATA_CMDS | _LOOKS_UP
    if words and (_base(words[0]) == word or _base(words[0]).startswith(word + ".")):
        return _Why(f"'{raw}' started as a program this hook cannot read")
    # 5. a variable before the command or an option names the program: BROWSER="ssh web1" gh …, rg --pre ssh
    head = _HEAD_ASSIGN.match(command, seg["start"])
    if head and pos < head.end() and not (len(segs) == 1 and _data_path(command, head, pos, cmd)):
        return _Why(f"'{raw}' in a variable the command reads as a program")
    if _program_option(command, seg["start"], pos):
        return _Why(f"'{raw}' as the program of an option", "none")
    session_name = cmd in ("tmux", "screen") and (set(words[1:2]) & _SESSION_ONLY or bool(re.search(
        r"(?:^|\s)-[sStn]\s+['\"]?$", command[seg["start"]:pos])))   # this word names the session, not another one
    if cmd in _LAUNCHERS and not searched and not session_name:
        return _Why(f"'{raw}' started by {cmd}")
    if (cmd == "find" or _VIEW[0] == "new" and cmd in _FIND_LAUNCHERS and "find" in map(_base, words[1:])) \
            and _find_runs(command, seg, ctxs, word, parse):       # xargs -I{} find {} -exec … (Opus, #299)
        return _Why(f"'{raw}' started by find")     # not find . -exec grep ssh {} + (codex, round 9)
    program = _container_program(words) if cmd in _CONTAINER_EXEC else None
    if program == "":
        return _Why(f"'{raw}' started in a container", "none")     # an option hides which program starts
    if program is not None and _base(program) not in _DATA_CMDS | _LOOKS_UP:
        # the inner command read as a command line: docker exec c1 sh -c 'ssh …' asks, compose exec web pytest -k
        # ssh does not (Opus, review round 5)
        start = _container_program_at(words)
        inner = " ".join(shlex.quote(w) for w in words[start:])
        if raw in inner and classify(inner, parse).kind != "none":
            return _Why(f"'{raw}' started in a container", "none")
    if cmd == "git" and _git_runs(words):
        return _Why(f"'{raw}' in a git command that runs a program", "transport")
    if cmd in ("gh", "glab") and len(words) > 1 and words[1] in _GH_RUNS:
        # 6. gh codespace ssh, gh alias set x '!…'
        return _Why(f"'{raw}' in a {cmd} command that runs a program", "none")
    osa = _applescript_hit(command, ctxs, segs, seg, raw, parse) if cmd == "osascript" else ""
    if osa == "objc":
        return _Why(f"'{raw}' in a program that an AppleScript starts through Objective-C", "none")   # $.NSTask (#16)
    if osa:
        # AppleScript or JXA hands shell code on; every string of the script can be that code (set c to "ssh …")
        return _Why(f"'{raw}' in the shell code of an AppleScript", "none")
    sh = _moved("_shell_words")(command, segs, ctxs, k) if seg else None
    cmd, words = sh or (cmd, words)
    if cmd in _SHELLS | {"eval"}:
        from .ssh_line import _built_code, _view_code
        # each reading on its own (#299); the shell words as bash runs them (#300), once per shell view, where
        # runs_args is always true
        codes, runs_args, sure = _view_code(command, ctxs, segs, sh) if sh else \
            _part_code(command, ctxs, segs, seg, cmd)
        if not sure:                                                       # yash -T x -c (r10)
            return _Why(f"'{raw}' in a {cmd} command whose code this hook cannot read")
        if any(raw in c and classify(c, parse).kind != "none" for c in codes):
            return _Why(f"'{raw}' in the code of a nested shell")
        if any(raw not in c and _built_code(command, seg, ctxs, c) for c in codes):
            return _Why(f"'{raw}' in shell code this hook cannot read")     # bash -c $'…', bash -c "$(…)" (#300)
        code = any(raw in c for c in codes) or not codes
        if not code and cmd != "eval" and not runs_args:
            return ""                        # bash -c 'printf %s "$1"' _ ssh: $1 is printed (codex, round 4)
        if not code and cmd != "eval":
            return _Why(f"'{raw}' in the arguments a nested shell runs")   # bash -c 'exec "$@"' _ ssh … (Opus, round 5)
    elif cmd not in _DATA_CMDS | _LOOKS_UP | _INTERPRETERS:
        # quoted code that another program runs: sg docker -c '…', nix-shell --run "…", op run -- '…'. A word with no
        # space is a name, not code (tox -e ssh); an interpreter's code is outside C21 (python3 -c 'ssh = 1')
        if _code_hit(command, ctxs, segs, seg, raw, parse):
            return _Why(f"'{raw}' in the code that {cmd} runs")
    # 3. a shell runs the text: a pipe into it, a file this line wrote, a process substitution it reads
    chained, runner = _pipe_facts(command, ctxs, segs, k)
    if chained:
        return _Why(f"'{raw}' piped into {_base(chained.get('cmd', ''))}")
    if runner:
        return _Why(f"'{raw}' in a line that pipes text into {_base(runner.get('cmd', ''))}")
    why = _write_runs(command, ctxs, segs, k, seg["start"], raw)     # echo 'alias …' | tee -a ~/.zshrc
    if why:
        return why                           # 7. a file a later part runs, or a startup file (~/.bashrc)
    if _process_subst(command, ctxs, segs, pos):
        return _Why(f"'{raw}' in a process substitution that a shell runs")
    # an unknown program that gets the word as an argument of its own: a launcher not on the list (uv run ssh, op run --
    # ssh) or a subcommand (gcloud compute ssh, vagrant ssh). Not after an option, whose value it
    # can be (pytest -k ssh), and not for a command that searches, shows or looks up (Opus, review of #15)
    q = 1 if ctx in ("sq", "dq") else 0      # 'ssh' as a word of its own is the same argument (codex, review of #15)
    left = pos - q
    while q == 0 and left > 0 and command[left - 1] not in " \t\n{(;&|'\"":
        left -= 1                            # /usr/bin/ssh: the start of the path is the start of the word
    alone = (left <= 0 or command[left - 1] in " \t\n{(") and (q == 0 or command[pos - 1] in "'\"") and \
        (m.end() + q >= len(command) or command[m.end() + q] in " \t\n;&|)}") and \
        (q == 0 or command[m.end():m.end() + 1] in ("'", '"'))
    runs_package = cmd in ("npm", "pnpm", "yarn") and len(words) > 1 and words[1] in ("exec", "x", "dlx")
    if alone and (cmd not in _DATA_CMDS | _LOOKS_UP | _INTERPRETERS or runs_package) and not searched:
        k_word = next((j for j, w in enumerate(words) if _base(w) == word), -1)
        before_word = [w.lower() for w in words[1:k_word]] if k_word > 0 else []
        prev = words[k_word - 1] if k_word > 0 else ""
        # uv run --no-sync ssh: the run verb's flags; uv run pytest -k ssh: pytest's option (Opus, review round 3)
        run_at = max((j for j, w in enumerate(before_word) if w in _RUN_VERBS), default=-1)
        direct_run = run_at >= 0 and all(w.startswith("-") for w in before_word[run_at + 1:])
        rest = words[k_word + 1:] if k_word > 0 else []
        plain = [w for w in rest if not w.startswith("-")]
        call_after = prev not in ("-C", "-o", "-f") and (len(plain) >= 2 and bool(_HOST_RE.match(plain[0])) or any(
            "@" in w for w in rest) or any(
            w in ("-p", "-i", "-o", "-l", "-T", "-t", "-N", "-L", "-R", "-D", "-J", "-A") for w in rest))
        after_option = len(prev) == 2 and prev.startswith("-") and prev != "--" and not direct_run and not call_after
        managed = set(before_word) & _MANAGE_VERBS and prev != "--"     # pueue add -- ssh runs it
        # a path that names a program directory (/usr/bin/ssh, ./bin/ssh) is the program: taskset -c 0 /usr/bin/ssh,
        # direnv exec . /usr/bin/ssh. Any other path is data: go build ./cmd/ssh, uv run pytest tests/ssh (codex and
        # Opus, review round 6)
        path_only = pathed and prev != "--" and not re.search(r"(?:^|/)s?bin/$", command[left:pos]) and (
            not direct_run or cmd == "go" and not plain or prev.startswith("--") and len(prev) > 2)
        # go run ./cmd/ssh builds a package and --files src/ssh is an option value; uv run ./tools/ssh web1 starts it
        # (#16, codex)
        if cmd == "nix" and prev in ("-c", "--command"):
            after_option = False             # nix develop -c ssh, nix shell pkgs -c ssh (codex, review round 4)
        if k_word > 0 and not after_option and not managed and not path_only:
            return _Why(f"'{raw}' as an argument of {cmd}, which can start it", "none")
    if _alias_starts(command, ctxs, segs, pos, parse):     # alias go=ssh; go host
        return _Why(f"'{raw}' in an alias that the line starts")
    return ""


# #126: `for h in web1 web2; do … ssh … $h …; done`, the whole command, each word a host name as written
_LOOP_RE = re.compile(r"\A\s*for[ \t]+([A-Za-z_]\w{0,31})[ \t]+in((?:[ \t]+[A-Za-z0-9][A-Za-z0-9._-]*){1,32})[ \t]*"
                      r"[;\n]\s*do(?=\s)(.*)[;\n][^\S\n]*done\s*\Z", re.S)      # #292: [^\S\n], linear
# the loop variable: plain names only. A special name gives another value back (bash: RANDOM, LINENO, SECONDS;
# zsh: path ties PATH; Gate A of #126)
_LOOP_VARS = {"h", "host", "hn", "srv", "server", "node", "target", "machine", "box", "m", "s", "i", "ip", "vm", "x"}
# the body runs only these: each pass is read alone, so no part may change the next one (PATH=, hash, cd, a function;
# a list of such forms was not complete: `! PATH=…`, `{ …; }`, `printf -vPATH`; Gate B round 2)
_LOOP_BODY_WORDS = {"echo", "ssh", "timeout"}
# timeout [-s SIG] [-k N] [--foreground] N ssh: the word after the duration is ssh itself, not ./ssh or env … ssh
_LOOP_TIMEOUT = re.compile(r"\s*timeout(?:[ \t]+(?:-[sk][ \t]+[A-Za-z0-9.]+|--foreground|--preserve-status|-v))*"
                           r"[ \t]+\d+(?:\.\d+)?[smhd]?[ \t]+ssh[ \t]")


def _fixed_host_loop(command: str, parse: Parser) -> "list[str] | None":
    """The commands a loop over a fixed list of host names runs, one per word, with $VAR put in as bash puts it in:
    outside quotes and in double quotes, not in single quotes. None when the command is not this form, or when the body
    runs anything but echo and ssh, has another $ outside single quotes, redirects, or has $VAR where this cannot put
    it in. Then the command is read as it is, and a host from $VAR asks (#126)."""
    m = _LOOP_RE.match(command)
    if not m:
        return None
    var, hosts, start = m.group(1), m.group(2).split(), m.start(3)
    if var not in _LOOP_VARS:
        return None
    body = m.group(3)
    ctxs = parse(command)[1]
    if any(ctxs[:start]) or any(ctxs[m.end(3):]):
        return None                          # the head, `do` and `done` outside quotes and comments
    body_ctx = ctxs[start:m.end(3)]
    plain = "".join(ch if cx == "" else " " for ch, cx in zip(body, body_ctx))
    segs = parse(body)[0]
    for sg in segs:
        first = body[sg["start"]:sg["end"]].split(None, 1)[:1]
        if not first or first[0] not in _LOOP_BODY_WORDS or first == ["timeout"] and not _LOOP_TIMEOUT.match(
                body[sg["start"]:sg["end"]]):
            return None                      # another program, an assignment, `!`, `{`, a nested loop
    if "(" in plain:
        return None                          # echo () (…) redefines echo for the next pass (Gate B round 3)
    refs = list(re.finditer(r"\$(?:" + var + r"(?!\w)|\{" + var + r"\})", body))
    # #296: each text from slices joined once, the size counted first (a copy of the body per reference and host)
    cuts = [0] + [i for r in refs for i in r.span()] + [len(body)]
    rest = "".join(body[a:b] if i % 2 == 0 else " " * (b - a) for i, (a, b) in enumerate(zip(cuts, cuts[1:])))
    if any(ch in "$`" and cx != "sq" for ch, cx in zip(rest, body_ctx)):
        return None                          # $((PATH=1)), ${X:=…}, $(…): a $ outside quotes that is not $VAR
    if re.search(r"[<>]", _HARMLESS_REDIRECT.sub(" ", plain)):
        return None                          # echo … > FILE can replace a program the next pass starts
    put: list[tuple[int, int]] = []
    for r in refs:
        cx = body_ctx[r.start()]
        j = r.start()
        while j and body[j - 1] == "\\":
            j -= 1
        if cx == "sq":
            continue                         # '…$h…': no expansion; the remote shell gets the text
        if cx not in ("", "dq") or (r.start() - j) % 2:
            return None                      # a heredoc, a backtick, $'…', an escaped \$h
        put.append((r.start(), r.end()))
    parts = [body[a:b] for a, b in zip([0] + [b for _, b in put], [a for a, _ in put] + [len(body)])]
    if sum(map(len, parts)) * len(hosts) + sum(map(len, hosts)) * len(put) > MAX_READ:
        return None
    return [host.join(parts) for host in hosts]


# #130: a read runs without a question and a window lets a write run, so neither may change what runs on this side.
# The program is ssh by its name or from a system directory; the variables set for it are only these
_SYSTEM_PROGRAM = re.compile(r"^(?:(?:/usr(?:/local)?|/opt/homebrew)?/s?bin/)?[a-z][a-z0-9-]*$", re.I)
_SAFE_ENV = re.compile(r"^(?:LANG|LANGUAGE|LC_[A-Z]+|TERM|TZ|COLUMNS|LINES|NO_COLOR|DISPLAY|SSH_AUTH_SOCK|"
                       r"AUTOSSH_(?:GATETIME|POLL|FIRST_POLL|PORT|MAXSTART|MAXLIFETIME)|RSYNC_PASSWORD)$")
# a variable set elsewhere in the line that ssh, the C library, libcrypto, the resolver, the shell's lookup or a wrapper
# C21 reads (perl -e alarm, sudo -A) reads; the zsh arrays tied to one and the command tables of zsh and bash
# (functions[ssh]=, BASH_CMDS[ssh]=). Exact names: REMOTE_PATH=, LOCAL_FILE=, USER= asked for no reason (Gate B)
_REACHES_SSH = re.compile(r"^(?:PATH|FPATH|CDPATH|MANPATH|path|fpath|cdpath|manpath|module_path|functions|aliases|"
                          r"galiases|saliases|commands|builtins|options|nameddirs|dis_\w+|BASH_\w+|EXECIGNORE|HOME|"
                          r"SHELL|IFS|ZDOTDIR|TMPDIR|XAUTHORITY|HOSTALIASES|LOCALDOMAIN|RES_OPTIONS|LD_\w+|DYLD_\w+|"
                          r"GCONV_PATH|NLSPATH|LOCPATH|GLIBC_TUNABLES|SSH_ASKPASS\w*|SSH_SK_\w+|SSH_PKCS11_HELPER|"
                          r"SSH_KEYSIGN\w*|AUTOSSH_PATH|RSYNC_RSH|RSYNC_CONNECT_PROG|OPENSSL_CONF|OPENSSL_ENGINES|"
                          r"OPENSSL_MODULES|KRB5_CONFIG|GSS_MECH_CONFIG|P11_KIT_\w+|PERL5OPT|PERL5LIB|PERLLIB|"
                          r"SUDO_ASKPASS)$")
# an expansion or arithmetic that sets a variable: ${PATH:=/x}, ${PATH=/x}, ((PATH=1)), $((PATH=1)), exec {PATH}>
# (Gate A); read where the local shell expands it, not in single quotes (Gate B)
_EXPANSION_SET = re.compile(r"\$\{(\w+):?[=]|\(\((?:(?!\(\()[^)])*?\b([A-Za-z_]\w*)\s*[-+*/%]?=(?!=)|\{(\w+)\}[<>]")
# a launcher option whose value is the next word: env -u ssh, exec -a ssh, timeout -s ssh (Gates A and B)
_LAUNCHER_VALUED = {"env": {"-u", "--unset", "-C", "--chdir"}, "exec": {"-a"},
                    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-D", "-R", "-U"},
                    "doas": {"-u", "-C"}, "timeout": {"-s", "-k", "--signal", "--kill-after"}, "nice": {"-n"},
                    "gtimeout": {"-s", "-k", "--signal", "--kill-after"}}
# a trap on these runs only when the shell ends or gets a signal from outside; any other (DEBUG, RETURN, ERR, USR1 that
# the line sends itself) can run before a call
_LATE_SIGNALS = {"EXIT", "0", "INT", "TERM", "HUP", "QUIT"}
# an assignment before one of these lasts after it in POSIX mode; before any other command it is set for that one only
_SPECIAL_BUILTINS = {":", ".", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set",
                     "shift", "source", "times", "trap", "unset"}
# a local file a shell runs later: a startup file (_STARTUP_FILE, also ~/.bashrc.d/), the system ones, the home
# directory as a copy target (scp web1:/tmp/.bashrc ~/)
_SYSTEM_STARTUP = re.compile(r"^/etc/(?:profile|bash\.bashrc|bashrc|zshenv|zprofile|zshrc|zlogin|zlogout|environment)"
                             r"(?:$|\.d/)")
_HOME_DIR = re.compile(r"^(?:~|\$HOME|\$\{HOME\})(?:/\.?)?/?$")
# the word after a redirect operator: it ends at the next operator, so a line of > stays linear (the 8 KB timing test)
_TARGET_WORD = re.compile(r"""(?:"[^"]*"|'[^']*'|\\.|[^\s"'\\;&|<>()])+""")
_HOME_PATH = re.compile(r"^(?:/System/Volumes/Data)?(?:/Users/[^/]+|/home/[^/]+|/root|/var/root)/")
# a file a tool runs later at any path, not only in a home directory: direnv, git (Gate B)
_PROJECT_STARTUP = re.compile(r"(?:^|/)(?:\.envrc|\.gitconfig|\.git/(?:config|hooks/))")
_ASSIGN = re.compile(r"^([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=")
_SHELL_WORD = re.compile(r"""(?:"(?:[^"\\]|\\.)*"|'[^']*'|\\.|[^\s"'\\;&|])+""")
_KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "(", "time", "-p"}
# builtins that set a variable by its name, and the ones that change any later command (an alias, a library builtin,
# a file of the shell's own code)
_SETS_NAMES = {"export", "declare", "typeset", "local", "readonly", "read", "mapfile", "readarray", "getopts", "for",
               "select", "printf", "print", "integer", "float"}
_CHANGES_COMMANDS = {"alias", "hash", "enable", "source", ".", "eval", "fc", "emulate", "functions", "autoload"}
# the ordinary forms of these that change no program: eval "$(ssh-agent -s)" sets the agent socket, hash -r forgets
_HARMLESS_CHANGE = re.compile(r"\A\s*(?:eval\s+(\"?)\$\(\s*ssh-agent(?:\s+-[sc])?\s*\)\1|hash\s+-r)"
                              r"(?=\s*(?:\Z|[;&|\n]))")
_COPIES_FILE = {"cp", "mv", "ln", "install", "tee", "dd", "rsync", "scp", "sftp", "ditto", "gcp", "gln"}
_FUNCTION_DEF = re.compile(r"(?:^|[\s;&|(){}])(?:function\s+[^\s;&|(){}]+|[^\s;&|(){}<>=$`]+\s*\(\s*\))")


def _dequote(word: str) -> str:
    return re.sub(r"[\"'\\]", "", word)


def _start_cat(cmd: str) -> str:
    """#281: the category of a call whose program or line changed (PATH=, a variable, RSYNC_RSH=): the ssh form helps
    only where ssh itself starts; rsync with another program is its own remote shell (Codex review round 3, M1)."""
    cmd = cmd.lower()
    return "form" if cmd in _FORM_WORDS else "rsync-shell" if cmd == "rsync" else "none"


def _ssh_dir_cat(rest: str) -> str:
    """#281: "ssh-dir" where the path is certain to be under ~/.ssh (a path component exactly .ssh), else "none": a
    name such as report.sshlog or .sshrc still asks, with no advice that is false (Codex review round 3, M2)."""
    word = re.match(r"[^\s'\";|&<>()]*", rest).group(0)
    parts = word.lower().split("/")
    return "ssh-dir" if ".ssh" in parts[:-1] or parts[-1:] == [".ssh"] else "none"


def _program_change(text: str, cmd: str, program: str) -> str:
    """Why the program of an ssh-family call is not the system one, or runs with a variable that changes what it loads
    (PATH=, LD_PRELOAD=, SSH_ASKPASS=, env -P); "" when neither."""
    if not _SYSTEM_PROGRAM.match(program):
        return f"a program {_base(program)} from a directory that is not a system directory"
    env, prev, launcher = False, "", ""
    for tok in _SHELL_WORD.findall(text):
        w = _dequote(tok)
        m = _ASSIGN.match(w)
        if m and not _SAFE_ENV.match(m.group(1)):
            return f"the variable {m.group(1)} set for {cmd}"
        if not m and _base(w).lstrip("=") == cmd and prev not in _LAUNCHER_VALUED.get(launcher, ()):
            return ""                        # not SSH_AUTH_SOCK=/run/x/ssh, not env -u ssh (Gates A and B)
        launcher = _base(w) if _base(w) in _LAUNCHER_VALUED else launcher
        prev = w
        env = env or _base(w) == "env"
        if env and re.match(r"^-[A-Za-z]*P", w):
            return "env -P, which looks up the program in other directories"
    return ""


def _risky_name(name: str) -> bool:
    """A variable that ssh, its libraries or the shell's command lookup read (a name list, not every variable: TS=,
    LOG=, N= asked for no reason; Gate A). A zsh array tied to one (path) counts."""
    return not _SAFE_ENV.match(name) and bool(_REACHES_SSH.match(name))


# the part is one assignment whose value is the call: OUT=$(ssh web1 uptime), export OUT=`ssh …` (no other word first:
# PATH=/x OUT=$(ssh …) sets PATH before the call runs; Gate A)
_VALUE_OF_CALL = re.compile(r"\A\s*(?:(?:export|local|declare|typeset|readonly)\s+(?:-[a-mo-zA-Z]+\s+)*)?"
                            r"[A-Za-z_]\w*=\"?(?:\$\(|`)\s*\Z")


def _inside_value(command: str, sg: dict, span: "tuple[int, int]") -> bool:
    """The call at span runs inside the command substitution of the part sg (OUT=$(ssh web1 uptime)): the part sets its
    variable after the call ended, so it cannot change that call."""
    return span[0] >= sg["start"] and bool(_VALUE_OF_CALL.match(command[sg["start"]:span[0]]))


# #231 B: a PATH entry that is a literal directory: absolute, ~/… outside quotes, $HOME/… or ${HOME}/…
_PATH_DIR = re.compile(r"(?:/|~/|\$HOME/|\$\{HOME\}/)[\w.@+%/-]*\Z")
_PATH_SELF = ("$PATH", "${PATH}")
# programs an ssh-family call starts through PATH besides the call's own words: git and rsync start ssh, ssh-copy-id
# runs shell tools, mosh starts mosh-client
_PATH_PROGRAMS = {"ssh", "scp", "sftp", "rsync", "git", "mosh", "mosh-client", "autossh", "sshpass", "ssh-copy-id",
                  "ssh-keygen", "ssh-add", "sh", "bash", "zsh", "sed", "mktemp", "cat", "grep", "env", "timeout",
                  "nice", "sudo", "doas", "nohup", "setsid", "stdbuf", "xargs"}
# a command that puts programs into a directory on its own (pip into a venv's bin): with one, a new entry asks
# (#292: in linear time. A word after a `/` or at a word start; `apt … install` from the first such word only)
_INSTALL_WORD = r"(?:^|(?<=[\s;&|(/]))(?:bun|deno|cabal|stack|apt-get|apt|dnf|yum|zypper|port|make)\s"
_INSTALLS = re.compile(r"(?:^|(?<=[\s;&|(/]))(?:pip[0-9.]*|pipx|uv|npm|pnpm|yarn|cargo|brew|virtualenv|gem|"
                       r"conda|mamba|micromamba|pixi|poetry|pdm|hatch|rye|pipenv|nix|nix-env|asdf|mise|"
                       r"pacman\s+-S\w*|cpanm|cpan|dotnet\s+tool\s+install|"
                       r"python[0-9.]*\s+-m\s+(?:pip|venv|virtualenv|ensurepip)|go\s+(?:install|get))(?=[\s;&|)]|\Z)"
                       r"|\A(?:(?!" + _INSTALL_WORD + r")[\s\S])*" + _INSTALL_WORD
                       + r"(?:[\s\S]*\s)?install(?=[\s;&|)]|\Z)")


def _path_dirs(tok: str) -> "list[str] | None":
    """The new directories of PATH=…, PATH+=… or export PATH=… when every new entry is a literal directory and the rest
    is exactly $PATH (#231 B2); None for any other form."""
    name, _eq, value = tok.partition("=")
    if "'" in value or "\\" in value or "`" in value:
        return None
    quoted = '"' in value
    if quoted:
        if not (len(value) >= 2 and value[0] == value[-1] == '"' and value.count('"') == 2):
            return None
        value = value[1:-1]
    parts = value.split(":")
    if name.endswith("+"):
        if parts[:1] != [""] or len(parts) < 2:
            return None                       # PATH+=:/dir appends to the old value
        new = parts[1:]
    else:
        if len(parts) < 2 or (parts[0] in _PATH_SELF) == (parts[-1] in _PATH_SELF):
            return None                       # $PATH exactly once, first or last
        new = parts[1:] if parts[0] in _PATH_SELF else parts[:-1]
    home = os.environ.get("HOME") or ""
    out = []
    for e in new:
        if not e or not _PATH_DIR.match(e) or ".." in e.split("/") or (quoted and e.startswith("~")) \
                or any(x in e for x in _PATH_SELF):
            return None
        if e.startswith("~/"):
            e = home + e[1:]
        elif e.startswith("$HOME/"):
            e = home + e[5:]
        elif e.startswith("${HOME}/"):
            e = home + e[7:]
        if not e.startswith("/"):
            return None                       # no HOME to put in
        out.append(os.path.normpath(e))
    return out


def _path_judge(command: str, segs: list[dict], spans: "list[tuple[int, int]]") -> "Callable[[str], bool]":
    """A judge of one PATH assignment token (#231 B): True when it changes no program that the line's ssh-family calls
    start. Every new directory exists and holds no file named like a word of those calls, a program that git, rsync
    or ssh-copy-id starts, or a first word of a ProxyCommand, LocalCommand, KnownHostsCommand or Match exec
    (ssh_files); the line names none of them or a parent anywhere else, and runs no installer."""
    def judge(tok: str) -> bool:
        dirs = _path_dirs(_dequote_name(tok))
        if not dirs or _INSTALLS.search(_dequote(command)):
            return False
        from . import ssh_files
        runs = ssh_files.config_programs()
        if runs is None:
            return False
        progs = set(_PATH_PROGRAMS) | {_base(w) for w in runs}
        for sg in segs:
            if any(a <= sg["start"] < b for a, b in spans):
                for w in sg.get("words") or []:
                    progs.update(_base(x) for x in w.split() if re.fullmatch(r"[\w.+-]+", _base(x)))
        for d in dirs:
            if not os.path.isdir(d):
                return False                  # made by the line itself, then filled
            for n in progs:
                f = os.path.join(d, n)
                if os.path.islink(f) or (os.path.lexists(f) and os.access(f, os.X_OK)):
                    return False
        return not _names_dir(command, tok, dirs)
    return judge


def _dequote_name(tok: str) -> str:
    """NAME=… with the quotes of the value kept and quotes around the whole word removed ("PATH=x" is PATH=x)."""
    if tok[:1] in "\"'" and tok[-1:] == tok[:1] and tok.count(tok[0]) == 2:
        return tok[1:-1]
    return tok


def _names_dir(command: str, tok: str, dirs: list[str]) -> bool:
    """The line names one of dirs, a parent of one, or a path inside one, outside the assignment tok (#231 B4); a
    relative path counts when its first part is a part of a directory (bin/ssh, .venvs/x)."""
    home = os.environ.get("HOME") or ""
    comps = {c for d in dirs for c in d.split("/") if c}
    skipped = False
    for w in _SHELL_WORD.findall(command):
        if w == tok and not skipped:
            skipped = True
            continue
        w = re.sub(r"^\d*[<>&|]+", "", _dequote(w))
        for piece in re.split(r"[=:,]", w):
            if not piece or piece in _PATH_SELF:
                continue
            piece = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|\Z)", home, piece)
            if piece.startswith("/"):
                q = os.path.normpath(piece)
                if any(q == d or d.startswith(q.rstrip("/") + "/") or q.startswith(d + "/") for d in dirs):
                    return True
            else:
                first = re.sub(r"^(?:\./)+", "", piece).split("/", 1)[0]
                if first == ".." or (first in comps and ("/" in piece or first == piece)):
                    return True
    return False


def _line_change(command: str, segs: list[dict], ctxs: list[str], spans: "list[tuple[int, int]]") -> str:
    """Why another part of the line can change which program an ssh call starts or what it loads: a variable it sets
    (PATH=, export LD_PRELOAD=, read PATH), an alias, a hash, a function, a sourced file; "" when none does."""
    plain = "".join(ch if cx == "" else " " for ch, cx in zip(command, ctxs))
    if _FUNCTION_DEF.search(plain):
        return "a function defined in the same command"
    judge = _path_judge(command, segs, spans)
    for sg in segs:
        why = _part_change(command, sg, ctxs, judge)
        # a variable set from the output of the call (REMOTE_PATH=$(ssh …)) changes no call inside it
        if why and not all(_inside_value(command, sg, sp) for sp in spans):
            return why
    return ""


def _local_startup(target: str) -> bool:
    """A local path that a shell runs later: ~/.bashrc, ~/.bashrc.d/x.sh, /etc/profile, the home directory as a copy
    target. Not .profile-report, and not host:path (Gate B)."""
    if ":" in target:
        return False
    target = re.sub(r"/+", "/", target.replace("\\", ""))      # //Users/me/.bashrc, ~/.bash\rc (Gate B)
    if _SYSTEM_STARTUP.match(target):
        return True
    if target.startswith("/") and not _HOME_PATH.match(target) and "/.." not in target \
            and not _PROJECT_STARTUP.search(target):
        return False                         # /tmp/backup/.bashrc is a copy, no startup file (Gate B)
    m = _STARTUP_FILE.search(target)
    rest = target[m.end():] if m else ""
    return bool(m) and (m.group(0).endswith("/") or rest == "" or rest.startswith(".d/"))


def _copy_change(cmd: str, words: list[str]) -> str:
    """Why a copy writes a local file that runs later: onto a program named ssh, into a startup file, or into the home
    directory with names the host chooses (scp -r, rsync -a, a source named .bashrc). The target is each argument of
    tee, of= of dd, else the last word that is no option and no redirect (scp web1:x ~/.bashrc 2>/dev/null; Gate B)."""
    plain = [w for w in words[1:] if not w.startswith("-") and not re.match(r"^\d*[<>&]", w) and w != "/dev/null"]
    targets = plain if cmd == "tee" else [w[3:] for w in plain if w.startswith("of=")] if cmd == "dd" else plain[-1:]
    for t in targets:
        if ":" not in t and _base(t) in SSH_CMDS:
            return f"{cmd} of a file onto a program named {_base(t)}"     # cp /tmp/x /usr/local/bin/ssh (Gate B)
        if _local_startup(t):
            return f"{cmd} into a startup file, which a shell runs later"    # scp web1:/tmp/x ~/.bashrc (Gate B)
    if cmd in ("scp", "rsync", "sftp") and targets and _HOME_DIR.match(targets[-1]) and (
            any(re.match(r"^-[A-Za-z]*[ra]", w) or w in ("--recursive", "--archive") for w in words[1:])
            or any(_local_startup("~/" + _base(s.rstrip("/"))) for s in plain[:-1])):
        return f"{cmd} into the home directory with names the host chooses"     # scp web1:/tmp/.bashrc ~/ (Gate B)
    return ""


def _set_names(cmd: str, words: list[str]) -> list[str]:
    """The names a builtin sets: the -v name of printf and print, the words before a redirect of read and its kin, every
    argument of export and its kin, the variable of for."""
    args = words[1:2] if cmd in ("for", "select") else words[1:]
    names: list[str] = []
    k = 0
    while k < len(args):
        w = args[k]
        if cmd in ("printf", "print"):
            if w == "-v" and k + 1 < len(args):
                names.append(args[k + 1])
            elif w.startswith("-v") and len(w) > 2:
                names.append(w[2:])
        elif cmd in ("read", "mapfile", "readarray", "getopts") and re.match(r"^\d*[<>]", w):
            break                            # read -r a b <<< "$OUT" (Gate B)
        elif not w.startswith(("-", "+")):
            names.append(w)
        k += 1
    return names


def _part_change(command: str, sg: dict, ctxs: list[str], judge: "Callable[[str], bool] | None" = None) -> str:
    """Why the part sg can change a later ssh call: a variable it sets, an alias, a hash, a sourced file."""
    cmd = sg.get("cmd", "").lower()
    if _dynamic_word(command, sg, ctxs):
        return "a command word built at run time in the same command"
    risky, after_op = "", False
    for tok in _SHELL_WORD.findall(command[sg["start"]:sg["end"]]):
        w = _dequote(tok)
        if after_op or w in _KEYWORDS or re.match(r"^\d*[<>]", w):
            after_op = bool(re.fullmatch(r"\d*(?:[<>]+|>&|<&|&>+)", w))     # PATH=/x > /dev/null: its target
            continue                         # 2>/dev/null PATH=/x (Gate B)
        m = _ASSIGN.match(w)
        if not m:
            if _base(w) not in _SPECIAL_BUILTINS:
                risky = ""                   # IFS=… read, PATH=/x true: set for that command only (Gate B)
            break
        if m.group(1) == "PATH" and judge and judge(tok):
            continue                         # #231 F3: a literal directory before $PATH that holds no program
        risky = risky or (m.group(1) if _risky_name(m.group(1)) else "")
    if risky:
        return f"the variable {risky} set in the same command"
    text = command[sg["start"]:sg["end"]]
    expanded = "".join(ch if cx not in ("sq", "hdq", "comment") else " "
                       for ch, cx in zip(text, ctxs[sg["start"]:sg["end"]]))
    for m in _EXPANSION_SET.finditer(expanded):
        name = m.group(1) or m.group(2) or m.group(3)
        if _risky_name(name):
            return f"the variable {name} set in an expansion in the same command"
    words = sg.get("words") or []
    if re.match(r"\s*select\s", text) and words and _risky_name(words[0]):
        return f"the variable {words[0]} set in the same command"      # the parser drops the keyword (Gate A)
    if cmd in _CHANGES_COMMANDS and not _HARMLESS_CHANGE.match(command[sg["start"]:]):
        return f"{cmd} in the same command, which can change the program ssh is"
    trap_args = words[2:] if words[1:2] == ["--"] else words[1:]       # trap -- 'code' DEBUG (Gate A)
    # the line can send a signal itself (kill -INT $$), then only EXIT is late (Gate B); trap "" PIPE runs nothing
    sends = cmd == "trap" and re.search(r"(?:^|(?<=[\s;&|(/]))(?:kill|pkill|killall)\s",
                                        _dequote(command))     # \kill, /bin/kill; read for a trap only (#288)
    late = {"EXIT", "0"} if sends else _LATE_SIGNALS
    if cmd == "trap" and len(trap_args) > 1 and trap_args[0] not in ("", "-") and not trap_args[0].startswith("-") \
            and any(re.sub(r"^SIG", "", s.upper()) not in late for s in trap_args[1:]):
        return "a trap that can run before a call (DEBUG, RETURN, ERR or a signal the line sends)"
    if cmd in _COPIES_FILE:
        why = _copy_change(cmd, words)
        if why:
            return why
    if cmd == "let":
        for w in words[1:]:
            m = re.match(r"^([A-Za-z_]\w*)\s*[-+*/%]?=", w)
            if m and _risky_name(m.group(1)):
                return f"the variable {m.group(1)} set in the same command"
        return ""
    if cmd not in _SETS_NAMES:
        return ""
    if any(re.match(r"^-[A-Za-z]*n", w) for w in words[1:]) and cmd in ("declare", "typeset", "local"):
        return f"{cmd} -n, a name that stands for another variable"
    names = _set_names(cmd, words)
    if any(ch in n.split("=", 1)[0] for n in names for ch in "$`{"):
        return f"{cmd} of a variable whose name is built at run time"     # export {PATH,X}=… (Gate B)
    exports = cmd == "export" or (cmd in ("declare", "typeset") and any(re.fullmatch(r"-[a-z]*x[a-z]*", w)
                                                                         for w in words[1:]))
    raw = [t for t in _SHELL_WORD.findall(text) if _ASSIGN.match(_dequote(t))]
    for n in names:
        m = _ASSIGN.match(n) or re.match(r"^([A-Za-z_]\w*)$", n)
        if m and m.group(1) == "PATH" and exports and judge and any(_dequote(t) == n and judge(t) for t in raw):
            continue                         # #231 F3: export PATH=~/.venvs/x/bin:$PATH
        if m and _risky_name(m.group(1)):
            return f"the variable {m.group(1)} set in the same command"
    return ""


# a path below ~/.ssh as written: `.ssh/` and plain path characters, ended by no glob, variable or escape (#231)
_SSH_REST = re.compile(r"\.ssh/+([\w.@+%/-]*)(?![*?\[{$`\\\w])", re.I)


def _ssh_rest(command: str, pos: int) -> str:
    """The part of a ~/.ssh path after `.ssh/` at pos, with `//` and `./` folded; "" when it is no such path."""
    m = _SSH_REST.match(command, pos)
    if not m:
        return ""
    return "/".join(p for p in m.group(1).split("/") if p not in ("", "."))


# a part that can start ssh after the check, with no ssh word in the line: git and rsync over ssh, a build or a script,
# a nested shell (Gate B of #231: a same-line write and then git push lost its question)
_LATER_SSH = {"git", "rsync", "scp", "sftp", "mosh", "ansible", "ansible-playbook", "make", "sh", "bash", "zsh", "dash",
              "ksh", "fish", "eval", "source", ".", "xargs", "env", "sudo", "doas", "npm", "npx", "pnpm", "yarn",
              "just", "task", "docker", "podman", "terraform", "vagrant", "fab", "exec", "nohup", "timeout"}


def _may_start_ssh(segs: list[dict]) -> bool:
    """The line has a part that can start ssh later: a program of _LATER_SSH, a script by its path, a *.sh."""
    for sg in segs:
        cmd = (sg.get("cmd") or "").lower()
        if _base(cmd) in _LATER_SSH or "/" in cmd or cmd.endswith(".sh"):
            return True
    return False


def _plain_env_file(word: str) -> int:
    env = _PASS.env                          # the verdict per sourced file, for one classify() call
    if env is not None:
        if word not in env:
            env[word] = _read_env_file(word)
        return env[word]
    return _read_env_file(word)


def _work_dir(command: str, segs: list[dict], ctxs: list[str], before: int) -> "str | None":
    """The folder that a part at `before` works in: the start folder, then each cd or pushd of a literal path before it
    (a $NAME that the line sets once to a literal counts). None when a cd before it cannot be read: a variable, cd -,
    popd, or a cd inside a subshell (Gate B round 5, R5-3: a target resolves at hook time from this folder)."""
    d = _PASS.cwd or os.getcwd()
    for sg in segs:
        if sg["start"] >= before:
            break
        cmd = _base(sg.get("cmd", ""))
        if cmd not in ("cd", "pushd", "popd", "chdir"):
            continue
        words = [w for j, w in enumerate(sg.get("words") or []) if not (j == 1 and w == "--")]   # cd -- DIR
        if cmd == "popd" or len(words) > 2 or re.search(r"\(\s*\Z", command[:sg["start"]]):
            return None
        arg = _expand_targets(command, sg["start"], words[1:2] or ["~"], ctxs)[0]
        if not arg or arg == "-" or re.search(r"[$`*?\[{\\]", arg):
            return None
        try:
            d = os.path.normpath(os.path.join(d, os.path.expanduser(arg)))
        except ValueError:                   # a NUL or a lone surrogate in a ~user name: the folder is unknown
            return None
    return d


def classify(command: str, parse: Parser, quiet_path: "Callable[[str], bool] | None" = None,
             cwd: "str | None" = None) -> Verdict:
    """quiet_path (#231): whether a path below ~/.ssh decides nothing about where ssh connects (ssh_files.quiet_path);
    None keeps every mention of ~/.ssh a question. cwd: the folder the command starts in (the hook payload's cwd; the
    hook's own folder when None), against which a write target is resolved. A sourced file is read once per spelling
    of its path in one call (Gate A round 4, M2)."""
    if _PASS.env is not None:
        return _classify_pass(command, parse, quiet_path, cwd)
    from .ssh_net import after                   # #304: the last net of the line
    return after(command, parse, _classify_pass(command, parse, quiet_path, cwd), quiet_path, cwd)


def _classify_pass(command: str, parse: Parser, quiet_path: "Callable[[str], bool] | None" = None,
                   cwd: "str | None" = None) -> Verdict:
    p = _PASS                                    # #306: this thread's pass; another thread's call has its own
    if p.env is not None:                        # a loop of the same command classifies its parts with the same cache
        # the depth is in the key: deeper, a text may reach the nesting limit (Codex on d5863fc2)
        key = (command, p.shell_view, id(quiet_path), id(_root(parse)), _DEPTH[0])   # the verdict of both views
        if key not in _NESTED:                   # #288: a nested script is read once per call, not once per mention
            if _DEPTH[0] >= _NEST_MAX:           # eval eval … ssh: one level per eval (RecursionError before)
                return _deep(command)
            _DEPTH[2] += len(command)            # the nested text of one call: twice its line (codex r9)
            if _DEPTH[2] > _DEPTH[3]:
                return _deep(command)
            _DEPTH[0] += 1
            try:
                _NESTED[key] = _read(command, parse, quiet_path)
            finally:
                _DEPTH[0] -= 1
        v = _NESTED[key]
        return Verdict(v.kind, [dataclasses.replace(c) for c in v.calls], v.why)
    p.env, p.cwd, _DEPTH[:] = {}, cwd, [0, 0, 0, _NEST_BYTES * len(command) + MAX_READ // 2]
    try:
        try:
            verdict = _read(command, parse, quiet_path)
        except RecursionError:                   # fail closed (#289): asks, not the hook's internal error
            return _deep(command)
        if "\n" not in command or len(command) > MAX_READ:
            return verdict                       # over MAX_READ: the length verdict of the first view stands
        # #288: the second view keeps the line breaks of a sh -c code word; the stricter of both views counts, so
        # the reading of the line as before never gets weaker
        p.shell_view, _SHELL_SPOTS[0] = True, 0
        try:
            _quoted_newlines_kept(parse, calls_only=True)(command)      # each view with its own parser (_read)
            if not _SHELL_SPOTS[0]:
                return verdict
            second = _read(command, parse, quiet_path)
        except RecursionError:                   # fail closed
            second = _deep(command)
        return _stricter(verdict, second)
    finally:
        p.env, p.cwd, p.shell_view = None, None, False
        _NESTED.clear()
        _WALKS.clear()
        _forget()
        _BUILT.clear()


def _deep(command: str = "") -> Verdict:
    """unknown for a text too deep to read; a deny pattern anywhere in the line, or in the line with each
    backslash-newline removed (_with_joined reads it), still denies (the airbag)."""
    from .ssh_line import _deny_lines, _joined, _unquote
    hit = next(filter(None, (_deny_lines(t.replace('"', "").replace("'", "").replace("\\", ""))
                             for t in dict.fromkeys((command, _joined(command), _unquote(command))))), None)
    if hit:
        return Verdict("deny", [Call("ssh", "", "deny", f"the command matches {hit}")], f"the command matches {hit}")
    return Verdict("unknown", [Call("ssh", "", "unknown", _DEEP_WHY, "form")], _DEEP_WHY)


_ESCAPED_OP = re.compile(r"\\[;&|()<>]")
_SPLIT_BUDGET = 4 * MAX_READ                     # the text that the second view of #299 reads in one classify() call


def _read(command: str, parse: Parser, quiet_path: "Callable[[str], bool] | None") -> Verdict:
    """Each text, nested or not, comes here (#299). The view with the parts of next always runs in full, as next reads
    the text. The new view (\\; as a word character, a find that a launcher starts, the ends of a find clause as whole
    words) runs after it only where it can make the verdict stricter, within a budget of text per classify() call;
    past the budget it asks. The stricter verdict counts, so a deny of the first view always stays."""
    root = _root(parse)
    split = getattr(root, "split", None)
    if split is None:
        return _with_joined(command, parse, quiet_path)       # another parser: one view, the new one
    old = _VIEW[0]
    try:
        _VIEW[0] = "legacy"
        verdict = _with_joined(command, split, quiet_path)
        if verdict.kind == "deny" or verdict.kind == "unknown" and not _deny_text(command, [None]) or \
                len(command) > MAX_READ or not _new_view_reads(command, root):
            return verdict                   # after an unknown the new view runs only to find a deny (codex r9)
        _DEPTH[1] += len(command)
        if _DEPTH[1] > _SPLIT_BUDGET:            # each admitted text holds a family word (_new_view_reads)
            why = "a line whose new view holds more text than this hook reads"     # the budget of the new view
            return _stricter(verdict, Verdict("unknown", [Call("ssh", "", "unknown", why, "length")], why))
        _VIEW[0] = "new"
        return _stricter(verdict, _with_joined(command, root, quiet_path))
    finally:
        _VIEW[0] = old


def _root(parse: Parser) -> Parser:
    """The parser of this module that reads \\; as a word character (its split view gives the parts of next)."""
    raw = getattr(parse, "raw", parse)
    return getattr(raw, "same_as", raw)


def _new_view_reads(command: str, root: Parser) -> bool:
    """The new view can differ from the view of next only for an escaped operator outside quotes or a find, and only
    where an ssh-family word shows, with its quotes removed (s''sh)."""
    if not _TOKEN_RE.search(command) and not _TOKEN_RE.search(_bare(command)) and not re.search(r"\$'[^']*\\",
                                                                                                    command):
        return False
    if _FIND_WORD.search(command):
        return True
    if not _ESCAPED_OP.search(command):
        return False
    ctxs = root.contexts(command)                # in quotes both parsers mask it: the same parts
    return any(ctxs[m.start(1)] == "" for m in re.finditer(r"(?<!\\)(?:\\\\)*\\([;&|()<>])", command))


_FIND_WORD = re.compile(r"f[\\'\"]*i[\\'\"]*n[\\'\"]*d")


def _stricter(verdict: Verdict, second: Verdict) -> Verdict:
    """#288: the stricter of the two views. A host approval covers write, never unknown, so unknown ranks above write
    here; two writes ask for the hosts of both. The first view wins a tie."""
    if _RANK[second.kind] > _RANK[verdict.kind]:
        return second
    if verdict.kind == second.kind == "write" and not set(second.hosts) <= set(verdict.hosts):
        seen = {(c.tool, c.host, c.kind) for c in verdict.calls}
        return Verdict("write", verdict.calls + [c for c in second.calls if (c.tool, c.host, c.kind) not in seen],
                       verdict.why)
    return verdict


_NESTED = _PerPass("nested")                     # the verdict of a nested text, for one classify() call
_WALKS = _PerPass("walks")                       # the walks of _continues_args per parts list, for one classify() call
_SHELL_SPOTS = _PerPass("spots", lambda: [0])    # the line breaks the second view keeps that the first does not
# nesting now; the text of #299 reads; nested text, its budget
_DEPTH = _PerPass("depth", lambda: [0, 0, 0, MAX_READ])
_NEST_MAX = 32
_NEST_BYTES = 2                                  # nested text per byte of a line, and 4 KB, then it asks (r9)
_DEEP_WHY = f"a command nested more than {_NEST_MAX} levels deep, or too deep to read"


def _classify(command: str, parse: Parser, quiet_path: "Callable[[str], bool] | None" = None) -> Verdict:
    parse = _quoted_newlines_kept(parse, calls_only=True)
    if len(command) <= MAX_READ and _TOKEN_RE.search(command):
        unrolled = _fixed_host_loop(command, parse)
        if unrolled is not None:
            if _DEPTH[0] == 0:                   # the line's own loop: its passes are held to MAX_READ (#298)
                _DEPTH[3] += sum(map(len, unrolled))
            loop_calls =[c for text in unrolled for c in classify(text, parse).calls]
            if not loop_calls:
                return Verdict("none")
            worst = max(loop_calls, key=lambda c: _RANK[c.kind])
            return Verdict(worst.kind, loop_calls, worst.why)
    if len(command) > MAX_READ:
        low = command.lower()
        if _TOKEN_RE.search(command) or ".ss" in low or _TOKEN_RE.search(_bare(command)) or re.search(
                r"\$'[^']*\\", command):     # s''sh and $'\x73sh' fail closed too (codex r7)
            return Verdict("unknown", [Call("ssh", "", "unknown", f"a command over {MAX_READ} characters that names "
                                                               "ssh; maisecrets does not read it", "length")],
                           f"a command over {MAX_READ} characters that names ssh")
        return Verdict("none")
    segs, ctxs = parse(command)
    calls: list[Call] = []
    spans: list[tuple[int, int]] = []
    quiet: list[tuple[int, int]] = []        # ssh -G HOST and ssh -V: they print and connect nowhere
    for sg in segs:
        if sg.get("joined") and _PLAIN_CALL_WORD.search(sg.get("text", "") + " ") \
                and not _shlex_reads(command[sg["start"]:sg["end"]]):
            # lines joined, yet its words come from the masked text: a call there is not read (#141, Gate B round 2:
            # `perl -e 'alarm 5; exec @ARGV' ssh lb1 '⏎ssh lb2 'touch /tmp/p'⏎'` was none; lb1 runs the second ssh)
            calls.append(Call("ssh", "", "unknown", "an ssh-family call whose quotes this hook cannot read", "form"))
            spans.append((sg["start"], sg["end"]))
            continue
        words = _before_comment(command, ctxs, sg, parse) or sg.get("words") or []
        cmd = sg.get("cmd", "").lower()      # SSH, Scp: the same program on a case-insensitive file system
        cmd = cmd[1:] if cmd.startswith("=") else cmd     # zsh =ssh is the path of ssh (Gate B of #130)
        if cmd == "perl" and len(words) > 3 and words[1] == "-e" and _PERL_ALARM.match(words[2].strip()):
            words = words[3:]
            cmd = words[0].rsplit("/", 1)[-1]
        if cmd not in SSH_CMDS:
            continue
        if re.match(r"\s*command\s+-[vV]\b", command[sg["start"]:sg["end"]]):
            continue                         # command -v ssh: a lookup, the program does not start
        if _quiet_continuation(command, segs, segs.index(sg), lambda o: o.get("cmd") in _DATA_CMDS and ">" not in
                               _HARMLESS_REDIRECT.sub(" ", _plain(command, ctxs, o)), ctxs):
            continue                         # echo $(date) ssh: an argument of echo, not a command
        text = command[sg["start"]:sg["end"]]
        local = _program_change(text, cmd, words[0] if words else "")
        if local:
            calls.append(Call(cmd, "", "unknown", local, _start_cat(cmd)))
            spans.append((sg["start"], sg["end"]))
            continue
        # stdin from the local side: a pipe into ssh, a redirect, a here-string or a heredoc
        masked = "".join(ch if ctx == "" else " " for ch, ctx in
                         zip(text, ctxs[sg["start"]:sg["end"]]))
        fed = bool(sg.get("piped") or sg.get("heredoc")
                   or re.search(r"(?<![<>&\d])<(?!\(|\s*/dev/null\b)", masked))
        # #292: \S[^\s=]*= reads a word at its first = only (\S+= read A==b two ways each, 2^n)
        if re.match(r"\s*(?:\S[^\s=]*=\S*\s+)*(?:sudo|doas)\b[^;|&]*\s-(?:u|-user|i|s|-login|-shell)\b", masked):
            # another user's ssh config and keys: its aliases are not this user's (Gate B of #8)
            calls.append(Call(cmd, "", "unknown", "ssh as another local user, with that user's ssh config", "none"))
            spans.append((sg["start"], sg["end"]))
            continue
        if cmd == "ssh" and not fed and _prints_only(words, masked) \
                and not re.match(r"\s*(?:\S[^\s=]*=\S*\s+)*(?:sudo|doas)\b", masked):     # root's config (Gate B)
            spans.append((sg["start"], sg["end"]))
            quiet.append((sg["start"], sg["end"]))
            continue                         # ssh -G HOST, ssh -V: no connection (#141); after the other-user rule
        if cmd == "autossh":
            # -M is autossh's monitor port, not ssh's -M (Gate B: `autossh -M 0` asked every time)
            words = [w for k, w in enumerate(words) if not (w.startswith("-M") or (k and words[k - 1] == "-M"))]
        # a `$` or a backtick the local shell expands (outside single quotes) may change the remote text after this
        # check (#126; the backtick since #231: its output goes into the remote text)
        local_dollar = any(ch in "$`" and cx != "sq" for ch, cx in zip(text, ctxs[sg["start"]:sg["end"]]))
        if cmd == "ssh":
            call = _ssh_call(words, fed, parse, masked, local_dollar)
        elif cmd == "autossh":
            # a connection that restarts itself, for tunnels: always a write, its host as ssh reads it
            call = _ssh_call(words, fed, parse, masked, local_dollar)
            call.tool = cmd
            if call.kind == "read":
                call.kind, call.why = "write", "autossh keeps a connection and its tunnels open"
        elif cmd == "mosh" and any(_mosh_program(w) for w in words):
            call = Call(cmd, "", "unknown", "mosh with its own ssh, server or client program", "none")
        elif cmd == "mosh":
            # -p/--port is mosh's UDP port, not part of the host; skip the arguments of options (codex review)
            dest, k = "", 1
            while k < len(words):
                w = words[k]
                if w == "--":
                    k += 1
                    continue
                if w in _MOSH_ARG:
                    k += 2
                    continue
                if w.startswith("-"):
                    k += 1
                    continue
                dest = w
                break
            user, _, bare = dest.rpartition("@")
            ok = bool(dest) and _HOST_RE.match(bare) and (not user or _USER_RE.match(user))
            call = Call(cmd, dest if ok else "", "write" if ok else "unknown", "an interactive login", "none")
        else:
            if cmd == "rsync" and (any(w in ("-e", "--rsh") or w.startswith("--rsh=") or re.match(r"^-[A-Za-z]*e", w)
                                       for w in words) or "RSYNC_RSH" in text):
                call = Call(cmd, "", "unknown", "rsync with its own remote shell", "rsync-shell")
            elif cmd == "sftp" and (fed or any(re.match(r"^-[46AaCfNpqrv]*b", w) for w in words[1:])):
                # sftp's batch commands come from this side, and `!cmd` runs a local shell (Gate A of #130)
                call = Call(cmd, "", "unknown", "sftp commands from a file or stdin, which can run a local command",
                            "none")
            else:
                hosts, why = _copy_call(cmd, words)
                spans.append((sg["start"], sg["end"]))
                if why:
                    calls.append(Call(cmd, "", "unknown", why, "none"))
                elif hosts:
                    calls.extend(Call(cmd, h, "write", "a copy to or from the host") for h in hosts)
                elif cmd != "rsync" or any("[" in w and "]:" in w for w in words):
                    calls.append(Call(cmd, "", "unknown", "a host this hook cannot read", "none"))
                continue                         # rsync with no host is a local copy
        calls.append(call)
        spans.append((sg["start"], sg["end"]))
    # every mention of ssh outside a call read above: a wrapper this hook does not know (sshpass,
    # setsid, flock …), a word built at run time ($(which ssh), S=ssh; $S), a nested shell, git's ssh
    def writes(sg: dict) -> bool:
        text = command[sg["start"]:sg["end"]]
        unq = "".join(ch if cx == "" else " " for ch, cx in zip(text, ctxs[sg["start"]:sg["end"]]))
        if ">" in _HARMLESS_REDIRECT.sub(" ", unq):
            return True
        # a write with no redirect: sort -o FILE (also in a cluster, -uo FILE), uniq IN OUT (Gate B of #224)
        args = (sg.get("words") or [])[1:]
        if sg.get("cmd") == "sort":
            return any(w.startswith("--o") or (w[:1] == "-" and w[1:2] != "-" and "o" in w[1:]) for w in args)
        return sg.get("cmd") == "uniq" and len([w for w in args if not w.startswith("-") or w == "-"]) >= 2

    chain: list = []                         # #298: conn, run per part, one pass from the end, not a walk per part

    def piped_on(sg: dict) -> bool:
        # the output reaches a program that may run it (echo … | bash); a text command that receives it and writes no
        # file runs nothing (grep … | sort -u, #224). Not rg (--pre) or ag (--pager); sort only with short options, as
        # --compress-program starts a program on the data. Fail closed (Gate B of #224): a receiver after `|(` or a
        # line break, whose pipe mark the parser drops, counts by the `|` before it; a receiver with env -S is no text
        # command; a chain inside a substitution gives its output to the command around it
        if not chain:
            conn, run = [False] * (len(segs) + 1), [False] * (len(segs) + 1)
            for k in range(len(segs) - 1, 0, -1):
                r = segs[k]
                gap = command[segs[k - 1]["end"]:r["start"]]
                conn[k] = bool(r.get("piped") or re.search(r"(?<!\|)\|(?!\|)", gap))
                text_only = not r.get("env_split") and (r.get("cmd") in _TEXT_SAFE_CMDS or (
                    r.get("cmd") == "sort" and not any(w.startswith("--") for w in (r.get("words") or [])[1:])))
                run[k] = conn[k] and (not text_only or writes(r) or run[k + 1])   # a receiver here or later runs it
            chain.extend((conn, run))
        k = _index(command, ctxs, segs, sg) + 1
        return chain[1][k] or k < len(segs) and chain[0][k] and _open_at(command, ctxs, sg["start"])

    def data_only(sg: dict) -> bool:
        return sg.get("cmd") in _DATA_CMDS and not piped_on(sg) and not writes(sg)

    # the airbag: when a command names an ssh-family call, every part of it that is not plain data is checked,
    # quotes removed (`echo '… mkfs …'` alone is data; `echo … | bash` is not). A narrower scan of "remote fields"
    # missed forms twice (Gate B rounds 1 and 2); the patterns match a command word on a device
    if _TOKEN_RE.search(command):
        for sg in (segs or [{"start": 0, "end": len(command), "cmd": ""}]):
            if data_only(sg):
                continue
            hit = _deny_hit(command[sg["start"]:sg["end"]].replace('"', "").replace("'", "").replace("\\", ""))
            if hit:
                calls.append(Call("ssh", "", "deny", f"the command matches {hit}"))
                break
    # a change that can reach ~/.ssh (its config retargets every alias): a mention of .ss… outside an ssh, autossh or
    # mosh call is allowed only in a command that only reads, and no redirect may point into it. A list of writers
    # was never complete (rsync, tar -C, patch …; codex review of the repair), so the reads are listed instead
    for m in re.finditer(r"(?<![\w-])\.ss", command, re.I):
        sg = _owner(command, ctxs, segs, m.start())
        if sg and sg.get("cmd", "").lower() in ("ssh", "autossh", "mosh") and any(a <= m.start() < b for a, b in spans):
            continue                         # an option value (-i ~/.ssh/key) or a path on the remote side
        if _inert_text(command, segs, ctxs, m.start()):
            continue                         # #231 D: text that its program keeps as data (field data)
        if quiet_path and not calls and not _TOKEN_RE.search(command) and not _may_start_ssh(segs) \
                and _data_mention(command, ctxs, m.start(), bool(sg) and data_only(sg)) \
                and quiet_path(_ssh_rest(command, m.start())):
            continue                         # #231 F5: a key file name as text in a heredoc
        if not sg or sg.get("cmd", "").lower() not in _READ_LOCAL and not (
                sg.get("cmd") == "find" and not _FIND_ACTS.search(command[sg["start"]:sg["end"]])):
            calls.append(Call("ssh", "", "unknown", "a command that can change ~/.ssh, where ssh looks up hosts"
                              + _source_note(segs), _ssh_dir_cat(command[m.start():])))
            break
    flat = command.replace('"', "").replace("'", "").replace("\\", "")
    written = [t for t in re.findall(r"(?:\d?>>?|&>>?|>\|)[ \t]*([^\s]+)", flat) if ".ss" in t.lower()]
    if written:
        calls.append(Call("ssh", "", "unknown", "a write into ~/.ssh, which decides where ssh connects",
                          "ssh-dir" if any(_ssh_dir_cat(t) == "ssh-dir" for t in written) else "none"))
    # a redirect of this shell: the operator outside quotes (one in the quoted remote command writes on the host), the
    # target with its quotes removed ("$HOME/.bashrc", ~/".bashrc"; Gates A and B)
    targets = []
    for m in re.finditer(r"(?:\d?>>?|&>>?|>\|)[ \t]*", command):
        word = _TARGET_WORD.match(command, m.end()) if ctxs[m.start()] == "" else None
        if word:
            targets.append(word.group(0).replace('"', "").replace("'", ""))
    if calls and any(_local_startup(t) for t in targets):
        # ssh web1 cat x > ~/.bashrc: a window covers the write, and a shell runs the file later (Gate A of #130)
        calls.append(Call("ssh", "", "unknown", "a write into a startup file, which a shell runs later", "startup"))
    # trap 'ssh web1 uptime' EXIT runs the call when the shell exits: the trap's code gets the verdict of that call, so
    # a read-only command runs without a question (#16). The code is the first word that is no option
    for sg in segs:
        if _base(sg.get("cmd", "")) != "trap":
            continue                         # #288: the other parts are read only for a trap (quadratic before)
        # eval "$(trap -p EXIT | sed …)" runs a changed copy of the trap's code (Opus)
        runs_text = any(x is not sg and (_dynamic_word(command, x)
                                         or _base(x.get("cmd", "")) in _SHELLS | {"eval", "fc"}
                                         or _base(x.get("cmd", "")) == "trap" and "-p" in (x.get("words") or []))
                        for x in segs)
        if _base(sg.get("cmd", "")) == "trap" and not runs_text and not any(a <= sg["start"] < b for a, b in spans):
            code = next((w for w in (sg.get("words") or [])[1:] if not w.startswith("-")), "")
            inner = classify(code, parse) if _TOKEN_RE.search(code) and code != command else None
            if inner and inner.kind in ("read", "write"):
                calls.extend(inner.calls)
                spans.append((sg["start"], sg["end"]))
    # #130: after the trap calls, which the same line can change too (PATH=/x; trap 'ssh …' EXIT; Gate B)
    if quiet:
        changed = _line_change(command, segs, ctxs, spans)
        if changed:                          # PATH=/x; ssh -V starts another program
            calls.append(Call("ssh", "", "unknown", changed, "form"))
    if any(c.kind in ("read", "write") for c in calls):
        changed = _line_change(command, segs, ctxs, spans)
        for c in calls:
            if changed and c.kind in ("read", "write"):
                c.kind, c.why, c.cat = "unknown", changed, _start_cat(c.tool)
    fed_by_heredoc = any(c.kind != "unknown" for c in calls) and any(
        sg.get("heredoc") and sg.get("cmd") in SSH_CMDS for sg in segs)
    for m in _TOKEN_RE.finditer(command):
        if any(a <= m.start() < b for a, b in spans):
            continue                         # a call read above
        if _inert_text(command, segs, ctxs, m.start()):
            continue                         # #231 D: a commit message, a request body, a text file (field data)
        why = _starts_here(command, segs, ctxs, m, parse, fed_by_heredoc, piped_on, data_only)
        if why:
            # #281: the ssh form helps where ssh itself starts unread (_Why "form"); not for a transport setting
            calls.append(Call(m.group(0), "", "unknown", why + _source_note(segs),
                              getattr(why, "cat", "") if m.group(0).lower() in _FORM_WORDS else "transport"))
            break
    if not any(c.kind in ("unknown", "deny") for c in calls):
        for sg in segs:                      # "ss" & "h h reboot", run script "…" (#304)
            if _cmd_name(sg) == "osascript" and _applescript_runs(command, ctxs, segs, sg, parse):
                calls.append(Call("ssh", "", "unknown", "an ssh-family start in the shell code of an AppleScript",
                                  "none"))
                break
    asks = any(_RANK[c.kind] >= _RANK["unknown"] for c in calls)
    for sg in segs:                          # find . -exec s''sh h: no ssh word shows; also after a read of its own
        words = sg.get("words") or []
        cmd = _base(_bare(sg.get("cmd", ""))).lstrip("$")             # $'find', gfind (r7)
        if cmd in _FIND_NAMES or _VIEW[0] == "new" and cmd in _FIND_LAUNCHERS and any(
                _base(_bare(w)) in _FIND_NAMES for w in words[1:]):
            name = "" if asks else _find_quoted_start(command, sg, ctxs)
            if name:
                calls.append(Call(name, "", "unknown", f"'{name}' started by find, its name in quotes", "form"))
                asks = True
            v = _find_clause_code(command, sg, ctxs, parse, asks)   # sh -c 'true; s''sh h' (r8)
            if v and v.kind == "deny":       # a deny in the code stays (r9)
                calls += [c for c in v.calls if c.kind == "deny"][:1] or [Call("ssh", "", "deny", v.why)]
                break
            if v:
                calls.append(Call("ssh", "", "unknown", "an ssh-family start in code that find runs", "form"))
                asks = True
    if not any(c.kind == "deny" for c in calls):
        for code in _find_codes(command, segs, ctxs):
            if asks and not _deny_text(code, [None]):
                continue                     # after an unknown, only a code that shows a deny is read (codex r10)
            v = classify(code, parse)
            if v.kind == "deny":
                calls += [c for c in v.calls if c.kind == "deny"][:1] or [Call("ssh", "", "deny", v.why)]
                break
            if _RANK[v.kind] >= _RANK["unknown"] and not asks:
                calls.append(Call("ssh", "", "unknown", "an ssh-family start by a find in code that the line runs",
                                  "form"))
                asks = True
    # fish -C'…', sh -c 's''sh …', su -c, env -S: the code of a nested shell after quote removal (codex round 7, #300)
    if all(c.kind != "deny" for c in calls):
        calls += _moved("_nested_call")(command, parse, classify, asks)
    if not calls:
        for sg in segs:                      # fish -C'ssh …' in $(…): the reader above keeps $(…) as one mark (r7)
            words = sg.get("words") or []
            if _base(sg.get("cmd", "")) in _SHELLS:
                glued = [w[2:] for w in words[1:] if re.match(r"-[cC].", w) and not w.startswith("--")]
                if any(classify(code, parse).kind != "none" for code in glued):
                    calls.append(Call("ssh", "", "unknown", "an ssh-family start in the code of a nested shell",
                                      "form"))
                    break
    if not calls:
        return Verdict("none")
    worst = max(calls, key=lambda c: _RANK[c.kind])
    return Verdict(worst.kind, calls, worst.why)
