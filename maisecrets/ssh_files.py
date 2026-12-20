"""The files that decide where ssh connects, checked at every Bash command (#231, ssh_consent).

The person's `~/.ssh/config`, every file its `Include` lines name, and a system `ssh_config` that the person can
write (the one of the ssh on PATH, such as a Homebrew prefix) decide which host an alias reaches and which local
program ssh runs. A command can change them in a form the line does not show (a path built from parts, a program that
writes them), and a later ssh start reads them, also one that git push or rsync makes.

So maisecrets keeps one baseline per user: for each file its path, size, mtime, ctime, a hash of its content, and a
salted digest per Host or Match block and directive that decides the target or runs a program. In plain text it keeps
the paths, the Host and Match labels, the first program word of each command directive, the Include and ControlPath
patterns (fingerprint() lists them); no directive value and no other line of a file.
Before each Bash command it compares the files with the baseline; a difference asks (Claude Code) or refuses
(Codex), with a reason that names the file, the directive kinds and the Host patterns, never a directive's value.

The baseline moves only by commit: the PreToolUse that asked stores the fingerprint it saw under the tool_use_id, and
the PostToolUse or PostToolUseFailure of that id commits it (never the state of the files at that time, which the
command may have changed). On Codex the refusal names a sentence with a one-time code that commits the fingerprint of
that refusal. The baseline is made only at the start of a top-level session that is no compaction; until it exists,
the rules of ssh_consent.classify alone hold.

On Windows the check does not run (checks_here): the shell (Git Bash, WSL) and the hook can see different homes,
paths and ssh_config files. There ssh_consent acts as before #231: a change of the files is not reported, and nothing
of this module lets a command pass without a question.

Limit: a program that runs as the user can write the baseline file too; the hook refuses commands that name the
maisecrets home.
"""
from __future__ import annotations

import errno
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import time

from .vault import HOME, _lock_for, atomic_write, read_text_retry

STORE = "ssh-files.json"
MAX_FILES = 64                       # files and Include results together; more counts as changed
MAX_BYTES = 1 << 20                  # a larger file is hashed, but its blocks are not read
PENDING_SECONDS = 3600               # a call that asked and never reported back
CODE_SECONDS = 10 * 60
# a file whose times lie this close to the moment the check read it may change again in the same clock tick with the
# same size: its times then repeat, so the check reads it again (CI on Linux, coarse file times; as git's racy index)
RACY_NS = 2 * 10 ** 9


_META_FIELDS = ("size", "mtime_ns", "ctime_ns", "seen_ns", "ino", "dev", "real")


def _now() -> int:
    return time.time_ns()
# the directives whose change moves an alias to another host or runs a local program; Match exec is a criterion
DIRECTIVES = ("proxycommand", "proxyjump", "hostname", "localcommand", "knownhostscommand", "include",
              "identityagent")
_NAMES = {"proxycommand": "ProxyCommand", "proxyjump": "ProxyJump", "hostname": "HostName",
          "localcommand": "LocalCommand", "knownhostscommand": "KnownHostsCommand", "include": "Include",
          "identityagent": "IdentityAgent", "match exec": "Match exec"}
# the directives whose first word is a program the shell finds through PATH
RUNS = ("proxycommand", "localcommand", "knownhostscommand", "match exec")
GRANT_RE = re.compile(r"\A\s*maisecrets:\s*accept\s+ssh\s+files\s+(\d{6})\s*\Z", re.I)
SENTENCE_RE = re.compile(r"maisecrets:\s*accept\s+ssh\s+files|accept\s+ssh\s+files\s+\d{6}", re.I)


def checks_here() -> bool:
    """False on Windows: the shell that runs the command (Git Bash, WSL) and this hook can see a different home, other
    paths and another ssh_config, and NTFS gives other file times. There the files are not checked, no baseline is
    made, and every rule that lets a command pass because of the files is off."""
    return os.name != "nt"


def home() -> str:
    """The person's home directory as ssh reads it. MAISECRETS_SSH_HOME counts only in a test process that
    tests/_isolate.py set up (its marker equals the vault home), so a settings file cannot point the check elsewhere."""
    test = os.environ.get("MAISECRETS_SSH_HOME")
    mark = os.environ.get("MAISECRETS_TEST_HOME_OWNED")
    if test and mark and mark == os.environ.get("MAISECRETS_HOME"):
        return test
    return os.path.expanduser("~")


def user_config() -> str:
    return os.path.join(home(), ".ssh", "config")


def system_configs() -> list[str]:
    """The system ssh_config files that the person can write: the one at the prefix of the ssh on PATH, as found and
    with links resolved (Homebrew links bin/ssh into its Cellar, and its ssh reads <prefix>/etc/ssh/ssh_config), and
    /etc/ssh/ssh_config. A file the person cannot write is out of reach of the agent and is not checked."""
    cands = []
    ssh = shutil.which("ssh")
    if ssh:
        for p in (ssh, os.path.realpath(ssh)):
            cands.append(os.path.join(os.path.dirname(os.path.dirname(p)), "etc", "ssh", "ssh_config"))
    cands.append("/etc/ssh/ssh_config")
    out = []
    for c in dict.fromkeys(cands):
        if os.path.lexists(c):
            if os.access(c, os.W_OK):
                out.append(c)
        elif os.path.isdir(os.path.dirname(c)) and os.access(os.path.dirname(c), os.W_OK):
            out.append(c)            # it can be made: its absence is part of the fingerprint
    return out


def display(path: str) -> str:
    h = home().rstrip("/") + "/"
    return "~/" + path[len(h):] if path.startswith(h) else path


def _words(rest: str) -> list[str]:
    """The arguments of a config line: blanks separate, double quotes group (ssh's own rule)."""
    out, cur, quoted = [], "", False
    for ch in rest:
        if ch == '"':
            quoted = not quoted
        elif ch in " \t" and not quoted:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_META = re.compile(r"[;&|`\n]|\$\(")


def _program(words: list[str], depth: int = 0) -> str | None:
    """The program a ProxyCommand, LocalCommand, KnownHostsCommand or Match exec starts through PATH, past exec,
    command, nohup, env and `sh -c 'code'`; None when it cannot be told (a shell with a script or code the check cannot
    split, a list of commands)."""
    k = 0
    while k < len(words):
        w = words[k]
        b = os.path.basename(w)
        if b in ("exec", "command", "nohup"):
            k += 1
            while k < len(words) and words[k].startswith("-"):
                k += 1
            continue
        if b == "env":
            k += 1
            while k < len(words) and (words[k].startswith("-") or "=" in words[k]):
                if words[k].startswith("-S") or words[k] == "--split-string":
                    import shlex                         # env -S 'nc %h %p': its value is the command (Gate B r2)
                    glued = words[k][2:] if words[k].startswith("-S") else ""
                    joined = " ".join(([glued] if glued else []) + words[k + 1:])
                    try:
                        parts = shlex.split(joined)
                        inner = shlex.split(parts[0]) + parts[1:]
                    except (ValueError, IndexError):
                        return None
                    if _META.search(joined) or depth >= 3:
                        return None
                    return _program(inner, depth + 1)
                k += 1
            continue
        if b in _SHELLS:
            rest = words[k + 1:]
            for j, o in enumerate(rest):
                if o.startswith("-") and not o.startswith("--") and "c" in o[1:] and j + 1 < len(rest) and depth < 3:
                    import shlex
                    try:
                        code = shlex.split(" ".join(rest[j + 1:]))[0] if rest[j + 1][:1] == "'" else rest[j + 1]
                        if _META.search(code):
                            return None
                        return _program(shlex.split(code), depth + 1)
                    except (ValueError, IndexError):
                        return None
                if not o.startswith("-"):
                    return None
            return None
        return w
    return None


def _parse(text: str):
    """(block label, directive, value) for each directive of DIRECTIVES and each Match exec; the Include patterns; the
    ControlPath patterns."""
    label = ""
    found: list[tuple[str, str, str]] = []
    includes: list[str] = []
    controls: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z]+)\s*(?:=\s*|\s+)(.*)\Z", line)
        if not m:
            continue
        key, rest = m.group(1).lower(), m.group(2).strip()
        if key in ("host", "match"):
            words = _words(rest)
            if key == "match":
                crit = []
                k = 0
                while k < len(words):
                    if words[k].lower() == "exec" and k + 1 < len(words):
                        found.append((f"Match {' '.join(crit) or '(exec)'}", "match exec", words[k + 1]))
                        k += 2
                        continue
                    crit.append(words[k])
                    k += 1
                label = "Match " + " ".join(w for w in crit)
            else:
                label = "Host " + " ".join(words)
            continue
        if key == "controlpath":
            controls.extend(_words(rest)[:1])
        if key in DIRECTIVES:
            found.append((label or "(top)", key, rest))
            if key == "include":
                includes.extend(_words(rest))
    return found, includes, controls


def _expand(pattern: str, base: str) -> str:
    if pattern.startswith("~"):
        pattern = home() + pattern[1:]
    elif not pattern.startswith("/"):
        pattern = os.path.join(base, pattern)
    return os.path.normpath(pattern)


def _digest(salt: str, value: str) -> str:
    return hashlib.sha256(f"{salt}\0{value}".encode()).hexdigest()[:32]


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read(MAX_BYTES + 1)


MAX_DEPTH = 16                       # ssh's own limit of nested Includes (READCONF_MAX_DEPTH)
# the kinds of limit, in words the model may read (no file name)
_LIMITS = {"loop": "an Include loop", "depth": f"Includes nested deeper than {MAX_DEPTH} levels",
           "files": f"more than {MAX_FILES} files", "size": f"a file larger than {MAX_BYTES >> 20} MiB"}


def fingerprint(salt: str, previous: dict | None = None) -> dict:
    """The files as they are now. A file whose size, mtime, ctime, inode, device and real path equal its entry in
    `previous`, with times more than RACY_NS before that read, takes that entry (no read); an inode of 0 (unknown, as
    some file systems give it) never does. A file included twice is read once. An Include loop (a file that includes
    itself through the chain of open Includes, as ssh sees it), nesting deeper than ssh's limit, more than MAX_FILES
    files and a file over MAX_BYTES set `limit` (the kind) and `limit_text` (with the file, for the person): a new limit
    counts as changed.

    What the result keeps in plain text: the path of each file, its size, mtime and ctime, the Host and Match labels of
    its blocks (as keys of `blocks`), the first program word of each ProxyCommand, LocalCommand, KnownHostsCommand and
    Match exec (`runs`), its Include patterns as expanded paths (`includes`, `patterns`) and its ControlPath patterns
    (`controls`). Every directive value is kept only as a salted digest, and the rest of a file only as its sha256."""
    prev_files = (previous or {}).get("files") or {}
    files: dict[str, dict] = {}
    real_of: dict[str, str] = {}
    patterns: list[str] = []
    listings: dict[str, str] = {}
    listing_racy: dict[str, dict] = {}
    listing_hashes: dict[str, dict] = {}
    lim = {"kind": "", "text": ""}

    def limit(kind: str, text: str) -> None:
        if not lim["kind"]:
            lim["kind"], lim["text"] = kind, text

    def visit(path: str, base: str, chain: tuple, depth: int) -> None:
        if path in files:
            if real_of.get(path) in chain:
                limit("loop", f"an Include loop through {display(path)}")
            return                                       # included twice, no loop: read once
        if depth > MAX_DEPTH:
            limit("depth", f"Includes nested deeper than {MAX_DEPTH} levels at {display(path)}")
            return
        if len(files) >= MAX_FILES:
            limit("files", f"more than {MAX_FILES} files")
            return
        try:
            st = os.stat(path)
        except FileNotFoundError:
            files[path] = {"absent": True}
            return
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:
                limit("loop", f"a link loop at {display(path)}")
            files[path] = {"unreadable": True}
            return
        if not stat.S_ISREG(st.st_mode):
            files[path] = {"unreadable": True}
            return
        real = os.path.realpath(path)      # a second name of an open file loops at its next Include (first check)
        real_of[path] = real
        old = prev_files.get(path) or {}
        same_id = st.st_ino != 0 and (old.get("ino"), old.get("dev"), old.get("real")) == (st.st_ino, st.st_dev, real)
        if old.get("size") == st.st_size and old.get("mtime_ns") == st.st_mtime_ns \
                and old.get("ctime_ns") == st.st_ctime_ns and "sha256" in old and same_id \
                and max(st.st_mtime_ns, st.st_ctime_ns) < old.get("seen_ns", 0) - RACY_NS:  # touch -d resets no ctime
            entry = old
        else:
            seen = _now()
            try:
                data = _read(path)
            except OSError:
                files[path] = {"unreadable": True}
                return
            entry = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "seen_ns": seen,
                     "ino": st.st_ino, "dev": st.st_dev, "real": real,             # a link repointed (Gate B round 13)
                     "sha256": hashlib.sha256(data).hexdigest(), "blocks": {}, "includes": [], "runs": [],
                     "controls": []}
            if len(data) > MAX_BYTES:
                entry["big"] = True
            else:
                found, includes, controls = _parse(data.decode("utf-8", "replace"))
                for lab, key, value in found:
                    k = f"{lab}\0{key}"
                    entry["blocks"][k] = _digest(salt, entry["blocks"].get(k, "") + value)
                    if key in RUNS:
                        prog = None if _META.search(value) else _program(_words(value))
                        if prog is None:
                            entry["runs_unknown"] = True
                        else:
                            entry["runs"].append(prog)
                entry["includes"] = [_expand(p, base) for p in includes]
                entry["controls"] = [_expand(p, base) for p in controls]
        if entry.get("big"):
            limit("size", f"{display(path)} is larger than {MAX_BYTES >> 20} MiB, so its Includes were not read")
        files[path] = entry
        for pat in entry.get("includes", []):
            patterns.append(pat)
            if glob.has_magic(pat):
                import itertools
                hits = sorted(itertools.islice(glob.iglob(pat), MAX_FILES + 1))
                if len(hits) > MAX_FILES:
                    limit("files", f"more than {MAX_FILES} files match the Include {display(pat)}")
                    hits = hits[:MAX_FILES]
                    listings[pat], listing_hashes[pat], listing_racy[pat] = _listing(
                        pat, (previous or {}).get("listing_racy", {}).get(pat))
            else:
                hits = [pat]
            for h in hits:
                visit(h, base, chain + (real,), depth + 1)

    roots = [(user_config(), os.path.join(home(), ".ssh"))] + [(sc, os.path.dirname(sc)) for sc in system_configs()]
    for path, base in roots:
        visit(path, base, (), 1)
    return {"files": files, "patterns": sorted(set(patterns)), "roots": [p for p, _b in roots],
            "limit": lim["kind"], "limit_text": lim["text"], "listings": listings,
            "listing_racy": listing_racy, "listing_hashes": listing_hashes}


MAX_LISTING = 10000


RACY_BUDGET = 8 << 20                # the bytes a listing reads of its files in the racy window, in total


def _listing(pat: str, checked: dict | None = None) -> tuple[str, dict, dict]:
    """A digest of every name an Include glob matches past the file limit, with its size and times (no read): a change
    to a file the check did not read still asks (Gate B round 2). A file whose times lie within RACY_NS of the listing,
    or that `checked` (the racy files of the stored listing) names, is hashed as well, as git does for a racy index
    entry: a same-tick edit with the same size repeats the times (Gate B round 13). Returns the digest, every such hash
    (to compare with `checked`) and the hashes of the files in the window now (to store); past RACY_BUDGET bytes a
    file counts as changed ("?")."""
    import itertools
    h = hashlib.sha256()
    now, budget, hashes, racy = _now(), RACY_BUDGET, {}, {}
    names = sorted(itertools.islice(glob.iglob(pat), MAX_LISTING + 1))
    for name in names[:MAX_LISTING]:
        try:
            st = os.stat(name)
            h.update(f"{name}\0{st.st_size}\0{st.st_mtime_ns}\0{st.st_ctime_ns}\0{st.st_ino}\n".encode())
        except OSError:
            h.update(f"{name}\0?\n".encode())
            continue
        in_window = max(st.st_mtime_ns, st.st_ctime_ns) >= now - RACY_NS or not st.st_ino   # 0: identity unknown
        if in_window or name in (checked or {}):
            if stat.S_ISREG(st.st_mode) and st.st_size <= min(budget, MAX_BYTES):
                budget -= st.st_size
                try:
                    hashes[name] = hashlib.sha256(_read(name)).hexdigest()
                except OSError:
                    hashes[name] = "?"
            else:
                hashes[name] = "?"
            if in_window:
                racy[name] = hashes[name]
    if len(names) > MAX_LISTING:
        h.update(b"more")
    return h.hexdigest(), hashes, racy


def _same(a: dict | None, b: dict | None) -> bool:
    a, b = a or {"absent": True}, b or {"absent": True}
    if a.get("absent") or b.get("absent"):
        return bool(a.get("absent")) and bool(b.get("absent"))
    if a.get("unreadable") or b.get("unreadable"):
        return bool(a.get("unreadable")) and bool(b.get("unreadable"))   # unreadable then and now: unchanged
    return a.get("sha256") == b.get("sha256")


def changes(base: dict, cur: dict, hosts: bool = True) -> list[str]:
    """What changed from the baseline, one phrase per file; [] when nothing did. With hosts=False (a refusal the
    model reads) no Host pattern and no Include file is named. A limit that the baseline holds too (the person
    accepted it) is no change by itself."""
    out = []
    if cur.get("limit") and (cur.get("limit"), cur.get("limit_text")) != (base.get("limit"), base.get("limit_text")):
        out.append(("the files that decide where ssh connects hit a limit of the check: "
                    + (cur.get("limit_text") or "") if hosts else
                    f"the files that decide where ssh connects hit a limit of the check ({_LIMITS[cur['limit']]})"))
    bl, cl = base.get("listings") or {}, cur.get("listings") or {}
    br, cr = base.get("listing_racy") or {}, cur.get("listing_hashes") or {}
    for pat in sorted(set(bl) | set(cl)):
        if bl.get(pat) != cl.get(pat) or any(
                v == "?" or (cr.get(pat) or {}).get(n) != v for n, v in (br.get(pat) or {}).items()):
            out.append(f"the files that the Include {display(pat)} names changed past the limit of the check" if hosts
                       else "the files that an Include pattern names changed past the limit of the check")
    roots = set(cur.get("roots") or []) | set(base.get("roots") or [])
    bf, cf = base.get("files") or {}, cur.get("files") or {}
    for path in sorted(set(bf) | set(cf)):
        b, c = bf.get(path), cf.get(path)
        if _same(b, c):
            continue
        name = display(path) if hosts or path in roots else "an Include file"
        if not b or b.get("absent"):
            out.append(f"{name} is new")
            continue
        if not c or c.get("absent"):
            out.append(f"{name} is gone")
            continue
        if c.get("unreadable"):
            out.append(f"{name} can no longer be read")
            continue
        if b.get("unreadable"):
            out.append(f"{name} can be read again and may differ")
            continue
        bb, cb = b.get("blocks") or {}, c.get("blocks") or {}
        moved = sorted(k for k in set(bb) | set(cb) if bb.get(k) != cb.get(k))
        if not moved:
            out.append(f"{name} changed, but no {', '.join(_NAMES[d] for d in DIRECTIVES)} or Match exec")
            continue
        parts = []
        for k in moved:
            label, key = k.split("\0", 1)
            how = "added" if k not in bb else "removed" if k not in cb else "changed"
            parts.append(f"{label}: {_NAMES.get(key, key)} {how}" if hosts else f"{_NAMES.get(key, key)} {how}")
        parts = list(dict.fromkeys(parts))
        out.append(f"{name} changed ({'; '.join(parts[:6])}{'; …' if len(parts) > 6 else ''})")
    return list(dict.fromkeys(out))


def _path():
    return HOME / STORE


def _load() -> dict:
    try:
        data = json.loads(read_text_retry(_path()))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save(data: dict) -> None:
    atomic_write(_path(), json.dumps(data, sort_keys=True))


def baseline() -> dict | None:
    b = _load().get("baseline")
    return b if isinstance(b, dict) and isinstance(b.get("salt"), str) and isinstance(b.get("files"), dict) else None


def note_session_start(payload: dict) -> bool:
    """SessionStart: make the baseline when there is none, only at the start of a top-level session that is no
    compaction (an agent can bring one about) and no nested client (an agent can start one). True when made."""
    if payload.get("source") == "compact" or not checks_here():
        return False
    if baseline() is not None:
        return False
    from .file_reads import nested_client
    if nested_client():
        return False
    salt = secrets.token_hex(16)
    fp = fingerprint(salt)
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        if isinstance(data.get("baseline"), dict):
            return False
        data["baseline"] = {"salt": salt, **fp, "limit": "", "limit_text": ""}   # never accept a limit silently
        _save(data)
    return True


def _refresh_meta(cur: dict) -> None:
    """The files equal the baseline, but some have a new size, mtime, ctime or read time with the same content (touch,
    or a read in the racy window, RACY_NS): the baseline takes their new entries, so the next command reads them no
    more. Only an entry whose sha256 still equals the stored one is taken; nothing else moves."""
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        base = data.get("baseline")
        if not isinstance(base, dict) or not isinstance(base.get("files"), dict):
            return
        moved = False
        for path, c in (cur.get("files") or {}).items():
            b = base["files"].get(path) or {}
            if "sha256" in c and b.get("sha256") == c["sha256"] and any(
                    b.get(f) != c.get(f) for f in _META_FIELDS):
                base["files"][path] = c
                moved = True
        if base.get("listings") == cur.get("listings") and base.get("listing_racy") != cur.get("listing_racy"):
            base["listing_racy"] = cur.get("listing_racy") or {}      # the racy files checked: equal content
            moved = True
        if moved:
            _save(data)


def check() -> tuple[dict, list[str], list[str]] | None:
    """None when there is no baseline (the rules of classify alone hold) or the files equal it; else (the current
    fingerprint, the changes for the person, the changes without Host patterns and Include file names)."""
    base = baseline() if checks_here() else None
    if base is None:
        return None
    cur = fingerprint(base["salt"], base)
    found = changes(base, cur)
    if not found:
        if any("sha256" in c and any(c.get(f) != (base["files"].get(p) or {}).get(f)
                                     for f in _META_FIELDS)
               for p, c in cur["files"].items()) or (cur.get("listing_racy") or {}) != (base.get("listing_racy") or {}):
            _refresh_meta(cur)
        return None
    return cur, found, changes(base, cur, hosts=False)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _commit_fp(data: dict, fp: dict) -> None:
    """The fingerprint the person accepted is the baseline, a limit too (it then asks again only when it changes)."""
    base = data.get("baseline") or {}
    data["baseline"] = {"salt": base.get("salt") or secrets.token_hex(16), "files": fp.get("files") or {},
                        "patterns": fp.get("patterns") or [], "roots": fp.get("roots") or [],
                        "limit": fp.get("limit") or "", "limit_text": fp.get("limit_text") or "",
                        "listings": fp.get("listings") or {}, "listing_racy": fp.get("listing_racy") or {}}


def pend(call: str, fp: dict) -> None:
    """The PreToolUse that asked about a change: the fingerprint it named waits for the call to run."""
    now = time.time()
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        pending = {k: v for k, v in (data.get("pending") or {}).items()
                   if isinstance(v, dict) and v.get("until", 0) > now}
        pending[_h(call)] = {"fp": fp, "until": now + PENDING_SECONDS}
        data["pending"] = pending
        _save(data)


def commit(call: str) -> bool:
    """PostToolUse or PostToolUseFailure of a call that asked: its fingerprint becomes the baseline. A call that
    asked nothing, or whose question the person declined (no Post), commits nothing."""
    data = _load()
    rec = (data.get("pending") or {}).get(_h(call))
    if not isinstance(rec, dict):
        return False
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        rec = (data.get("pending") or {}).pop(_h(call), None)
        if not isinstance(rec, dict) or rec.get("until", 0) <= time.time() or not isinstance(rec.get("fp"), dict):
            _save(data)
            return False
        _commit_fp(data, rec["fp"])
        _save(data)
    return True


def new_code(session: str, fp: dict, seen: list[str]) -> str:
    """Codex: a code for the sentence that accepts the files this refusal named; six digits, ten minutes, one use.
    `seen` is what changed, with Host patterns: the reply to the sentence shows it to the person."""
    code = f"{secrets.randbelow(10 ** 6):06d}"
    now = time.time()
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        codes = {k: v for k, v in (data.get("codes") or {}).items() if isinstance(v, dict) and v.get("until", 0) > now}
        codes[_h(f"{session}|{code}")] = {"session": _h(session), "fp": fp, "seen": list(seen),
                                          "until": now + CODE_SECONDS}
        data["codes"] = codes
        _save(data)
    return code


def grant_by_code(session: str, code: str) -> list[str] | None:
    """The person typed the sentence with the code of a refusal of this session: its fingerprint is the baseline.
    The changes it accepted, for the reply the person reads; None when the code is not valid."""
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        rec = (data.get("codes") or {}).pop(_h(f"{session}|{code}"), None)
        ok = isinstance(rec, dict) and rec.get("until", 0) > time.time() and isinstance(rec.get("fp"), dict)
        if ok:
            _commit_fp(data, rec["fp"])
        _save(data)
    return [str(x) for x in rec.get("seen") or []] if ok else None


def drop_codes(session: str) -> None:
    """A prompt that is not the sentence ends the open codes of its session."""
    data = _load()
    mine = _h(session)
    if not any(isinstance(v, dict) and v.get("session") == mine for v in (data.get("codes") or {}).values()):
        return
    with _lock_for(HOME / ".ssh-files.lock"):
        data = _load()
        data["codes"] = {k: v for k, v in (data.get("codes") or {}).items()
                         if not (isinstance(v, dict) and v.get("session") == mine)}
        _save(data)


# a key file by its name: id_*, *.pub, *.pem, *.key; never a file ssh or sshd reads for where or how to connect
_KEY_NAME = re.compile(r"(?:id_[\w.@+-]*|[\w.@+-]+\.(?:pub|pem|key))", re.I)
_NEVER_QUIET = re.compile(r"(?:authorized_keys|known_hosts|rc\Z|environment\Z|config)", re.I)


def quiet_path(rest: str) -> bool:
    """A path below ~/.ssh (the part after `.ssh/`) whose mention as text data may go without a question (#231 F5):
    there is a baseline, its last part is a key file name, no part names a config, and it is no file or folder of the
    baseline, matches no Include pattern and no ControlPath (a socket ssh would use). Compared without case, as on
    APFS. Without a baseline nothing is quiet (C21 as before)."""
    base = baseline() if checks_here() else None
    if base is None or not rest:
        return False
    parts = rest.split("/")
    if ".." in parts or re.search(r"[*?\[{$`\\%]", rest):
        return False
    if not _KEY_NAME.fullmatch(parts[-1]) or any(_NEVER_QUIET.match(p) for p in parts):
        return False
    target = os.path.normpath(os.path.join(home(), ".ssh", rest)).lower()
    files = base.get("files") or {}
    pats = [os.path.normpath(p).lower() for p in base.get("patterns") or []]
    # a ControlPath as a glob: %C is a hex hash, every other token any text
    controls = [re.sub(r"%.", "*", os.path.normpath(c).replace("%C", "[0-9a-f]")).lower()
                for e in files.values() for c in e.get("controls", [])]
    for p in [os.path.normpath(p).lower() for p in files] + pats + controls:
        if target == p or p.startswith(target + "/") or target.startswith(p + "/"):
            return False
    import fnmatch
    return not any(fnmatch.fnmatchcase(target, p) for p in pats + controls)


def ssh_reads(path: str) -> bool:
    """A path that ssh reads or runs: a file or folder of the baseline, a match of its Include patterns, or a file in a
    PATH folder (~/.local/bin/ssh). A write there is never text data (Gate B round 2, R2-4). On Windows every path
    counts (checks_here)."""
    import fnmatch
    if not checks_here():
        return True
    target = os.path.normpath(os.path.join(os.getcwd(), os.path.expanduser(path))).lower()
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d and os.path.normpath(os.path.expanduser(d)).lower() == os.path.dirname(target):
            return True
    base = baseline()
    if base is None:
        return False
    names = [os.path.normpath(p).lower() for p in list(base.get("files") or {}) + list(base.get("patterns") or [])]
    return any(target == n or target.startswith(n + "/") or os.path.dirname(n) == os.path.dirname(target) and
               glob.has_magic(n) or fnmatch.fnmatchcase(target, n) for n in names)


def config_programs() -> "set[str] | None":
    """The programs that ProxyCommand, LocalCommand, KnownHostsCommand and Match exec start through PATH in the files
    as they are now (ssh runs them with $SHELL -c); None when the files cannot all be read or a program cannot be told
    (a shell with a script, a list of commands), and on Windows (checks_here)."""
    if not checks_here():
        return None
    fp = fingerprint(secrets.token_hex(4))
    if fp.get("limit") or any(e.get("unreadable") or e.get("runs_unknown") for e in fp["files"].values()):
        return None
    return {w for e in fp["files"].values() for w in e.get("runs", [])}
