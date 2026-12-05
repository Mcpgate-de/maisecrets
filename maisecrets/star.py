"""The line to star maisecrets on GitHub, and the star itself (#163).

Claude Code with mods draws one dim line under the first answer of a session that shows a value with a lock:
`🔒 = kept from Claude by maisecrets · ★ Star on GitHub`, and the /maisecrets panel has the same button. A click stars
the repository with the person's own GitHub CLI (`gh api --hostname github.com -X PUT user/starred/...`), so no
browser opens; a PUT only adds a star. Without gh, or when it fails, the click opens the repository page in the
browser instead (as ccswap does). Nothing goes to GitHub before a click: the line shows when the setting `star` is on
and no star was given from here. After a star, or the page that opened, the line and the button never show again;
when the page did not open either, they stay.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import time
import webbrowser

from .home import HOME, LockTimeout, _lock_for, atomic_write

REPO = "Mcpgate-de/maisecrets"
URL = f"https://github.com/{REPO}"
_STATE = HOME / "star.json"
_LOCK = HOME / ".star.lock"
_GH_SECONDS = 15
# gh gets only what it needs to find the person's stored github.com login and to reach the network: no token and no
# host from the environment of the client (one would star with another account, or send the PUT to another server)
_GH_ENV_KEEP = ("PATH", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT",
                "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
                "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "GH_CONFIG_DIR",
                "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY",
                "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")


def given() -> bool:
    """A click gave the star, or opened the page: the line does not show again."""
    return _noted() is not None


def ready() -> bool:
    """No star was given from here: the panel's button shows (also with the line off)."""
    return not given()


def shows(cfg: dict) -> bool:
    """Whether the mod draws the line: the setting is on, and the star is ready."""
    return cfg.get("star", True) is not False and ready()


def _gh_put(gh: str) -> bool:
    env = {k: v for k, v in os.environ.items() if k in _GH_ENV_KEEP}
    try:
        done = subprocess.run([gh, "api", "--hostname", "github.com", "-X", "PUT", f"user/starred/{REPO}"],
                              capture_output=True, timeout=_GH_SECONDS, stdin=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _noted() -> str | None:
    try:
        state = json.loads(_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    how = state.get("how") if isinstance(state, dict) else None
    return how if how in ("starred", "opened") else None


@contextlib.contextmanager
def _quiet_stdout():
    """The browser child inherits standard output, and a browser that prints ("Opening in existing browser
    session.") would break the JSON answer of dispatch.py: its output goes to standard error meanwhile."""
    try:
        import sys
        sys.stdout.flush()
        saved = os.dup(1)
    except (OSError, ValueError):
        yield
        return
    try:
        os.dup2(2, 1)
        yield
    finally:
        os.dup2(saved, 1)
        os.close(saved)


def give(open_page=webbrowser.open) -> str:
    """Star the repository with gh; if that fails, open its page. "starred", "opened", "failed" (the page did not
    open either: the line stays), or "busy" (another click runs now). One action at a time, also across sessions: a
    later click finds the note and calls nothing."""
    try:
        with _lock_for(_LOCK):
            noted = _noted()
            if noted:
                return noted
            gh = shutil.which("gh")
            how = "starred" if gh and _gh_put(gh) else "opened"
            if how == "opened":
                try:
                    with _quiet_stdout():
                        how = "opened" if open_page(URL) else "failed"
                except Exception:  # noqa: BLE001 - no browser: the answer names the URL
                    how = "failed"
            if how != "failed":
                atomic_write(_STATE, json.dumps({"how": how, "when": time.strftime("%Y-%m-%d")}) + "\n")
            return how
    except LockTimeout:
        return "busy"
    except OSError:
        return "failed"


def answer_text(how: str) -> str:
    """The toast after a click."""
    if how == "starred":
        return f"Thank you: you starred {REPO} on GitHub."
    if how == "opened":
        return f"The gh command could not star it, so the page of maisecrets opened: {URL}"
    if how == "busy":
        return "Another click is starring maisecrets now."
    return f"Could not star it here. The page of maisecrets: {URL}"
