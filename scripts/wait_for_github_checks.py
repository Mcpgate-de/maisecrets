#!/usr/bin/env python3
"""Wait until the GitHub Actions matrix on the public mirror is green for one commit.

The release job runs after the mirror job pushed the tested SHA to github.com, so
the Actions workflow (windows-latest, macos-latest) is running or done.
The repository is public: the check-runs API needs no token (60 requests per hour
per address; a 403 is treated as "wait longer").

Usage: wait_for_github_checks.py <sha> [--repo owner/name] [--timeout-min 20]
Exit 0 when every check run concluded with success, 1 on failure or timeout.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request


def _main_moved(sha: str) -> bool:
    import subprocess
    try:
        out = subprocess.run(["git", "ls-remote", "--quiet", "origin", "refs/heads/main"],
                             capture_output=True, text=True, timeout=30).stdout.split()
        return bool(out) and out[0] != sha
    except (OSError, subprocess.SubprocessError):
        return False


# a job that GitHub never gave a runner (runner_id 0, no step) in the first attempt of its run: the workflow
# rerun-no-runner.yml runs it once more, and the wait follows that attempt for at most this long (#122)
RERUN_GRACE_S = 300


def _job(repo: str, job_id) -> dict | None:
    """The job behind a check run (the same id): its attempt, runner and steps. None when GitHub does not answer now
    (a 403 or 429 of the rate limit of 60 requests an hour, a network error): the wait asks again within its grace."""
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/actions/jobs/{job_id}",
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": "maisecrets-ci"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def runner_miss(job: dict) -> bool:
    """The first attempt of a job that never got a runner: it ran no step and tested nothing."""
    return (job.get("run_attempt") == 1 and job.get("conclusion") not in ("success", "skipped")
            and not job.get("runner_id") and not job.get("steps"))


# The API allows 60 unauthenticated requests an hour per address, and every pipeline of the runner shares one address:
# four merge request pipelines that polled every 20 s used it up, and each wait then saw only "403" (2026-11-30, #122).
# A run that GitHub has (queued or in progress) takes 10 minutes or more, so the wait asks every PENDING_POLL s: four
# waits at once then ask 48 times an hour, below the 60 (at 150 s it would be 96). A 403 or 429 waits until the reset
# that GitHub names, plus a jitter, so the pipelines do not all ask at the same second. A conditional request
# (If-None-Match) does not help here: an unauthenticated 304 still counts (X-RateLimit-Remaining 59, 58, 57 for one 200
# and two 304 of `curl -H "If-None-Match: <etag>" https://api.github.com/repos/<repo>/commits/<sha>/check-runs`).
PENDING_POLL = 300
LIMIT_JITTER = 30


def _limit_wait(headers, now: float) -> float:
    """Seconds until the API answers again after a 403 or 429: Retry-After, else X-RateLimit-Reset when no request is
    left, counted from GitHub's own Date (the runner's clock can differ), else 60. A reset that is not ahead: 60."""
    after = headers.get("Retry-After")
    if after is not None:
        try:
            return max(1.0, float(after))
        except (TypeError, ValueError):
            pass
    reset = headers.get("X-RateLimit-Reset")
    if headers.get("X-RateLimit-Remaining") == "0" and reset:
        try:
            base = now
            if headers.get("Date"):
                from email.utils import parsedate_to_datetime
                base = parsedate_to_datetime(headers.get("Date")).timestamp()
            ahead = float(reset) - base
            if ahead > 0:
                return max(1.0, ahead)
        except (TypeError, ValueError, OverflowError):
            pass
    return 60.0


def _nap(seconds: float, deadline: float) -> None:
    """Sleep `seconds`, but wake 1 s before the deadline for a last look; a look in that last second ends the wait."""
    left = deadline - time.time()
    time.sleep(min(seconds, left - 1.0) if left > 1.0 else max(0.0, left))


def wait(sha: str, repo: str, timeout_min: float, superseded=None, poll: float = 30,
         superseded_note: str = "superseded", job_of=None) -> tuple[int, list]:
    """Poll the check runs of one commit until all are done. Return (rc, the newest run per name).

    rc 0: every check run concluded with success (or skipped), or `superseded()` said the SHA no
    longer matters. rc 1: a check run failed, or the timeout. The release job and the merge request
    job (scripts/github_matrix.py) share this loop.
    """
    url = f"https://api.github.com/repos/{repo}/commits/{sha}/check-runs"
    deadline = time.time() + timeout_min * 60
    job_of = job_of or (lambda job_id: _job(repo, job_id))
    missed: dict = {}      # check-run id of a runner miss (or not yet known) -> when the wait saw it
    confirmed: dict = {}   # check-run id -> whether its job is a first attempt without a runner (once GitHub said)
    while time.time() < deadline:
        if superseded is not None and superseded(sha):
            print(superseded_note)
            return 0, []
        try:
            # unauthenticated on purpose: no credential is read from the machine (the plugin
            # directory's scan treats that as a finding), and 60 requests per hour cover a wait
            headers = {"Accept": "application/vnd.github+json", "User-Agent": "maisecrets-release"}
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                import random
                pause = _limit_wait(e.headers or {}, time.time()) + random.uniform(0, LIMIT_JITTER)
                print(f"github {e.code} (the rate limit of this address); asking again in {pause:.0f} s")
                _nap(pause, deadline)
            else:
                print(f"github {e.code}; waiting")
                _nap(60, deadline)
            continue
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            # a DNS failure, a slow API or a half answer are "wait longer", not a red release
            print(f"github unreachable ({type(e).__name__}); waiting")
            _nap(60, deadline)
            continue
        runs = data.get("check_runs", [])
        if not runs:
            print("no check runs yet for this commit; waiting")
            # a run that does not show in minutes is not sooner seen by asking every 20 s
            _nap(max(poll, 60), deadline)
            continue
        # one commit can have two runs of a check: a second push of the same commit starts a new run, and the
        # workflow's concurrency rule cancels the first. The newest run per name decides; a cancelled run that a
        # newer one replaced is no failure (release of 0.6.6, 2026-10-07: red on a cancelled run, green beside it)
        newest: dict = {}
        for c in runs:
            if c["name"] not in newest or c.get("id", 0) > newest[c["name"]].get("id", 0):
                newest[c["name"]] = c
        runs = list(newest.values())
        pending = [c["name"] for c in runs if c["status"] != "completed"]
        failed = [c["name"] for c in runs
                  if c["status"] == "completed" and c["conclusion"] not in ("success", "skipped")]
        if failed:
            bad = [c for c in runs if c["name"] in failed]
            # every failure is a first attempt that got no runner: its run starts again once (rerun-no-runner.yml);
            # wait for the newer check run of the same name, at most RERUN_GRACE_S. A test that failed, a second
            # miss or a grace that ran out is the failure as before. A job that GitHub does not show now (the rate
            # limit) is asked again within the same grace
            # a check run without an id names no job to read: it is no miss
            for c in bad:
                if c.get("id") is not None and not confirmed.get(c["id"]):
                    job = job_of(c["id"])
                    if job is not None:
                        confirmed[c["id"]] = runner_miss(job)
            if all(c.get("id") is not None and confirmed.get(c["id"], True) for c in bad):
                now = time.time()
                for c in bad:
                    missed.setdefault(c["id"], now)
                # the grace holds also when the miss comes near the end of the wait
                deadline = max(deadline, min(missed[c["id"]] for c in bad) + RERUN_GRACE_S + max(poll, 60))
                if now - min(missed[c["id"]] for c in bad) < RERUN_GRACE_S:
                    print("no runner for", ", ".join(failed), "(not acquired); waiting for its second attempt")
                    # each look here can cost a job request too: not more than one a minute
                    _nap(max(poll, 60), deadline)
                    continue
            print("GitHub Actions failed for", sha[:7], ":", ", ".join(failed))
            return 1, runs
        if not pending:
            print("GitHub Actions green for", sha[:7], ":", ", ".join(c["name"] for c in runs))
            return 0, runs
        print("waiting for", ", ".join(pending))
        # a run that GitHub has takes minutes: no need to ask more than every PENDING_POLL s
        _nap(max(poll, PENDING_POLL), deadline)
    print("timeout waiting for GitHub Actions on", sha[:7])
    return 1, []


def main(argv: list[str]) -> int:
    sha = argv[1]
    repo = "Mcpgate-de/maisecrets"
    timeout_min = 20.0
    for i, a in enumerate(argv):
        if a == "--repo":
            repo = argv[i + 1]
        if a == "--timeout-min":
            timeout_min = float(argv[i + 1])
    # the mirror pushes the branch tip; when main moved on, this SHA was never the tip on
    # GitHub, no check runs will ever appear, and the newer pipeline gates its own SHA.
    # Looked up at call time, so a test can replace _main_moved.
    rc, _runs = wait(sha, repo, timeout_min, superseded=lambda s: _main_moved(s),
                     superseded_note="main moved on; this SHA is superseded and the newer pipeline releases")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
