"""Retries for the upstream fetches of the scheduled format jobs (#307).

format_watch, format_watch_publish, format_intake and coverage_drift each failed for a day on one busy answer (an
HTTP 504, an HTTP 429) and were green the next day. A fetch here tries again after HTTP 429, any 5xx and a broken or
timed-out connection; a 4xx other than 429 is the answer and fails at once. It waits what Retry-After says (whole
seconds or an HTTP date), else 5 s and then 10 s, at most TRIES tries and WAIT_TOTAL s of waits per fetch. A
Retry-After that asks for longer than the waits left fails at once: an early try would only meet the same limit.

    call(fn, what)   fn() with retries; `what` names the fetch in the line printed before each wait
    git(cmd, what)   a `git fetch` command with retries, for the answers git prints for the same cases
"""
from __future__ import annotations

import datetime
import email.utils
import http.client
import re
import socket
import subprocess
import sys
import time
import urllib.error

TRIES = 3
WAIT_TOTAL = 120   # seconds of all waits of one fetch
BACKOFF = 5   # seconds of the first wait without Retry-After; it doubles per try

# what git prints for a rate limit, a 5xx or a broken connection (curl and the smart HTTP protocol)
GIT_TRANSIENT = re.compile(
    r"returned error: (?:429|5\d\d)\b|\bHTTP (?:429|5\d\d)\b|Could not resolve host|Failed to connect|"
    r"Connection (?:timed out|reset|refused)|Operation timed out|early EOF|remote end hung up|unexpected disconnect|"
    r"SSL_ERROR|SSL_read|gnutls|TLS connect error|Recv failure|Empty reply from server")
GIT_REFUSED = re.compile(r"returned error: 4(?!29)\d\d\b|\bHTTP 4(?!29)\d\d\b")   # the answer, not a busy server


def transient(exc: BaseException) -> bool:
    """Whether another try can change the answer: HTTP 429 or 5xx, or a connection that broke or timed out."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429 or 500 <= exc.code <= 599
    if isinstance(exc, subprocess.CalledProcessError):
        err = exc.stderr or ""
        return not GIT_REFUSED.search(err) and bool(GIT_TRANSIENT.search(err))
    return isinstance(exc, (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError,
                            http.client.HTTPException))


def retry_after(exc: BaseException) -> float | None:
    """The seconds that a Retry-After header asks for, or None (no header, or a value that is no number or date)."""
    headers = getattr(exc, "headers", None) or {}
    given = (headers.get("Retry-After") or "").strip()
    if re.fullmatch(r"[0-9]{1,9}", given):
        return float(given)
    try:
        when = email.utils.parsedate_to_datetime(given)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None or when.tzinfo is None:
        return None
    return max(0.0, (when - datetime.datetime.now(datetime.timezone.utc)).total_seconds())


def call(fn, what: str, tries: int = TRIES, wait_total: float = WAIT_TOTAL):
    """fn() until it returns, a failure that is no transient one, or the tries or the waits run out."""
    waited = 0.0
    for attempt in range(tries):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - transient() decides; every other failure is raised as it is
            asked = retry_after(exc)
            wait = asked if asked is not None else BACKOFF * 2 ** attempt
            if not transient(exc) or attempt + 1 >= tries or waited + wait > wait_total:
                raise
            print(f"{what}: {describe(exc)}; try {attempt + 2} of {tries} in {wait:g} s", file=sys.stderr)
            time.sleep(wait)
            waited += wait
    raise AssertionError("unreachable")


def describe(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, subprocess.CalledProcessError):
        return f"exit code {exc.returncode}"
    return type(exc).__name__


def git(cmd: list, what: str | None = None) -> subprocess.CompletedProcess:
    """A git fetch with retries: its error output still reaches the job log, then decides whether to try again."""
    def once():
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.stderr:
            sys.stderr.write(p.stderr)
        if p.returncode:
            raise subprocess.CalledProcessError(p.returncode, cmd, p.stdout, p.stderr)
        return p
    return call(once, what or " ".join(str(c) for c in cmd[:5]))
