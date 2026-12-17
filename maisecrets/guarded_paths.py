"""Whether a path names what the hooks guard: the maisecrets home and the value run directory (by any spelling, link
or file identity) and an ssh config. hooks.py imports every name again, so hooks.<name> is
the same object."""
from __future__ import annotations

import os
import platform

from .shell_commands import _protected_dirs


def _is_ssh_config_path(path: str, cwd: str) -> bool:
    if not path:
        return False
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    try:
        real = os.path.realpath(p)
    except OSError:
        real = p
    home_ssh = os.path.realpath(os.path.join(os.path.expanduser("~"), ".ssh"))
    if platform.system() in ("Darwin", "Windows"):
        # a case-insensitive file system: ~/.SSH/config is ~/.ssh/config (opus round 3)
        real, home_ssh = os.path.normcase(real).casefold(), os.path.normcase(home_ssh).casefold()
    return real == home_ssh or real.startswith(home_ssh + os.sep)


def _identity(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def _abs(path: str, cwd: str) -> str:
    p = os.path.expanduser(path.strip())
    return os.path.realpath(p if os.path.isabs(p) else os.path.join(cwd or os.getcwd(), p))


def _touches_store(path: str, cwd: str = "", contains: bool = False) -> bool:
    """Whether the path lies in a protected directory, compared by file identity (device and inode) of the
    path and each of its parents: on a case-insensitive file system another spelling is the same directory
    (Codex review, 2026-09-28). With ``contains``, a protected directory below the path counts too: a
    recursive Grep over a parent reads the store."""
    if not isinstance(path, str) or not path.strip():
        return False
    real = _abs(path, cwd)
    protected = [d for d in _protected_dirs() if os.path.isdir(d)]
    ids = {_identity(d) for d in protected} - {None}
    probe = real
    while True:
        if _identity(probe) in ids or any(probe == d for d in protected):
            return True
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    if _hardlinked_into(real, protected):
        return True
    if contains and os.path.isdir(real):
        me = _identity(real)
        for d in protected:
            q = d
            while True:
                if _identity(q) == me:
                    return True
                parent = os.path.dirname(q)
                if parent == q:
                    break
                q = parent
    return False


def _hardlinked_into(real: str, protected: list[str]) -> bool:
    """A second name of a store file outside the store (`ln`) has no protected parent: the
    file's own identity decides (invariant I3, 2026-09-28). Only a file with more than one
    link is compared, so an ordinary read costs one stat."""
    try:
        st = os.stat(real)
    except OSError:
        return False
    if st.st_nlink < 2 or not os.path.isfile(real):
        return False
    me = (st.st_dev, st.st_ino)
    for d in protected:
        for top, dirs, files in os.walk(d):
            if top.count(os.sep) - d.count(os.sep) >= 2:
                dirs[:] = []
            for name in files:
                if _identity(os.path.join(top, name)) == me:
                    return True
    return False


def _in_the_home(path: str, cwd: str) -> bool:
    """A path under the maisecrets home or the value run directory, by any spelling or link."""
    from .vault import HOME
    if not path:
        return False
    try:
        expanded = os.path.expanduser(path)
        if expanded and not os.path.isabs(expanded) and cwd:
            expanded = os.path.join(cwd, expanded)   # the client's cwd, not the hook's
        real = os.path.realpath(expanded)
        home = os.path.realpath(str(HOME))
        if platform.system() in ("Darwin", "Windows"):   # case-insensitive file systems (APFS, NTFS)
            real, home = real.lower(), home.lower()
        inside = real == home or real.startswith(home + os.sep)
        # the run directory and a hard link are known by identity only (invariant I3, 2026-09-28)
        inside = inside or _touches_store(path, cwd)
        # the guard script outside the plugin folder: an agent that rewrites it switches the guard off
        guard = os.path.join(os.environ.get("CLAUDE_CONFIG_DIR", os.path.join(os.path.expanduser("~"), ".claude")),
                             "maisecrets-guard.py")
        inside = inside or os.path.realpath(expanded) == os.path.realpath(guard)
    except (OSError, ValueError):
        inside = False
    return inside or ".maisecrets" in path.lower() or "maisecrets-guard.py" in path.lower()


def _uri_path(v: str) -> str:
    """The local path of a `file:` URI (`file:///p`, `file://localhost/p`, percent-encoded), else the string.
    An MCP file server takes a URI where a path is expected; `file:///…/vault.json` passed the path check
    (invariant I3, 2026-09-28)."""
    if v[:5].lower() != "file:":
        return v
    from urllib.parse import urlparse
    from urllib.request import url2pathname
    u = urlparse(v)
    if u.netloc not in ("", "localhost"):
        return v
    # url2pathname decodes and, on Windows, turns `/C:/Users/…` into `C:\\Users\\…`: an unquoted
    # `/C:/…` named no store on the Windows runner (2026-09-28)
    return url2pathname(u.path)
