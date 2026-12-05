"""The line to star maisecrets on GitHub, and the star itself (#163).

Claude Code with mods draws one dim line under the first answer of a session that shows a value with a lock:
`🔒 = kept from Claude by maisecrets · ★ Star on GitHub`. A click stars the repository with the person's own GitHub CLI
(`gh api -X PUT user/starred/...`), so no browser opens. Nothing goes to GitHub before a click: the line shows only
when the setting `star` is on, no star was given from here, and `gh` is on PATH (a local look). After a click the line
never shows again: a star that worked, or, when `gh` failed, the repository page that opened instead.
The button `★ Star on GitHub` in the /maisecrets panel does the same by hand.
"""
from __future__ import annotations

import json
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


def given() -> bool:
    """A click gave the star, or opened the page: the line does not show again."""
    try:
        state = json.loads(_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(state, dict) and state.get("how") in ("starred", "opened")


def ready() -> bool:
    """No star was given from here, and gh is on PATH: the panel's button shows (also with the line off)."""
    return not given() and shutil.which("gh") is not None


def shows(cfg: dict) -> bool:
    """Whether the mod draws the line: the setting is on, and the star is ready."""
    return cfg.get("star", True) is not False and ready()


def _note(how: str) -> None:
    try:
        with _lock_for(_LOCK):
            atomic_write(_STATE, json.dumps({"how": how, "when": time.strftime("%Y-%m-%d")}) + "\n")
    except (OSError, LockTimeout):
        pass     # the line may show once more; the star itself happened


def give(open_page=webbrowser.open) -> str:
    """Star the repository with gh; if that fails, open its page. Returns "starred" or "opened"."""
    gh = shutil.which("gh")
    how = "opened"
    if gh:
        try:
            done = subprocess.run([gh, "api", "-X", "PUT", f"user/starred/{REPO}"], capture_output=True,
                                  timeout=_GH_SECONDS, stdin=subprocess.DEVNULL)
            how = "starred" if done.returncode == 0 else how
        except (OSError, subprocess.SubprocessError):
            pass
    if how == "opened":
        try:
            open_page(URL)
        except Exception:  # noqa: BLE001 - no browser: the answer names the URL
            pass
    _note(how)
    return how


def answer_text(how: str) -> str:
    """The toast after a click."""
    if how == "starred":
        return f"Thank you: you starred {REPO} on GitHub."
    return f"Could not star with the gh command. The page of maisecrets: {URL}"
