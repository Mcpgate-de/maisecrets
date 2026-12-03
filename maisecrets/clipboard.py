"""The clipboard of the operating system: the hooks copy the cleaned prompt into it, and /maisecrets:put reads a
value from it. Moved from hooks.py (release file size limit); hooks.<name> stays the same object."""
from __future__ import annotations

import os
import platform
import subprocess

from . import incidents

# a clipboard tool that hangs must not eat the hook's watchdog; the tests raise it, because under a loaded test run
# the fake pbcopy (a shell script) took longer than 3 s and a put saw no clipboard (2026-10-01)
_CLIPBOARD_TIMEOUT = float(os.environ.get("MAISECRETS_CLIPBOARD_TIMEOUT") or 3)


def _clipboard(text: str) -> bool:
    try:
        sysname = platform.system()
        data = text.encode()
        if sysname == "Darwin":
            cmd = ["pbcopy"]
        elif sysname == "Windows":
            # clip.exe reads UTF-8 bytes in the console code page, and each bracket of ⟦KEY⟧
            # became three characters. It takes UTF-16 as Unicode; with a byte order mark it keeps
            # the mark in the clipboard (windows-latest, 2026-09-27), so none is sent
            cmd, data = ["clip"], text.encode("utf-16-le")
        else:
            cmd = ["xclip", "-selection", "clipboard"]
        # xclip stays in the background to serve the selection: with the hook's stdout and stderr it held the
        # client's pipe open after the hook ended (Gate A of 0.6.15). A child of the hook never gets those streams
        subprocess.run(cmd, input=data, check=True, timeout=_CLIPBOARD_TIMEOUT,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        # a missing tool and an SSH session are normal (a headless Linux, a remote shell): no incident
        if not isinstance(exc, FileNotFoundError) and not any(
                os.environ.get(k) for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
            incidents.note("prompt.clipboard", exc)
        return False


def _clipboard_read() -> str:
    try:
        sysname = platform.system()
        if sysname == "Darwin":
            cmd = ["pbpaste"]
        elif sysname == "Windows":
            # PowerShell writes in the console code page unless told otherwise; the value is read
            # as UTF-8 so a character outside that page survives. [Text.Encoding]::UTF8 writes a
            # byte order mark first (windows-latest, 2026-09-27); this encoder does not
            cmd = ["powershell", "-NoProfile", "-Command",
                   "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; Get-Clipboard -Raw"]
        else:
            cmd = ["xclip", "-selection", "clipboard", "-o"]
        return subprocess.run(cmd, capture_output=True, timeout=_CLIPBOARD_TIMEOUT, check=True).stdout.decode(
            "utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""
