#!/usr/bin/env python3
"""A test job on main that a merge request pipeline already passed on the same git tree does not run again.

A merge into main from next often has exactly the tree of the last merge request head into next. Its pipeline then
ran unit, unit_python39, the belief replay and both harnesses on the same files a second time: 12 of 26 main
pipelines, 821 runner minutes in 14 days (issue #122).

Subcommands:

  record          The last line of a test job. In a merge request pipeline it writes ci-tested/<job>.json (job,
                  commit, tree, pipeline); the job keeps it as an artifact, so the file exists only when every line
                  before it passed. Elsewhere it writes nothing.
  check JOB...    The job reuse_mr_result on main. It writes reuse.json (an artifact, never a variable: a pipeline
                  or project variable outranks a dotenv variable and could forge the decision) with the jobs whose
                  result it can reuse, this pipeline's id and the source pipeline.
  reused JOB      The first line of a test job: exit 0 when reuse.json of this pipeline names JOB, else exit 1. A
                  missing, odd or foreign file is exit 1, and the job runs its tests.

A job is reused only when all of these hold, else it runs its tests:
  - a commit C in the recent history of HEAD has exactly the git tree of HEAD (the same files and the same
    .gitlab-ci.yml, so the same job script and the versions it pins; the images, the unpinned packages and the date
    can differ, so the pass must be recent), and C is not HEAD;
  - GitLab names the last pipeline of C: green, on C, on the ref refs/merge-requests/<iid>/head, started less than
    MAX_AGE_DAYS before now;
  - the latest successful pipeline of that ref kept ci-tested/<job>.json of that job, and the file names the job,
    C, the tree and that pipeline.
Every answer that is missing, odd or late is no reuse. The job token reads the two endpoints this needs (a commit,
and a job artifact by ref) in its own project; no other credential is used.

    python3 scripts/ci_reuse.py check unit unit_python39 beliefs_can_fail_replay harness_claude harness_codex
    python3 scripts/ci_reuse.py check --commit <sha> JOB...   (a dry run: GITLAB_DRY_RUN_TOKEN, a personal token,
                                                              reads the job list instead of the artifact)
The decision does not read the variables a forged answer would need: the API address and the project are fixed, the
commit and the tree come from the checkout, and the decision travels as an artifact of this pipeline, not as a dotenv
variable (a pipeline variable outranks one).
"""
from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RECORD_DIR = "ci-tested"
DECISION = "reuse.json"
API = "https://gitlab.com/api/v4"
PROJECT = "Sprinterli%2Fmaisecrets"
HISTORY = 50
# the same tree is the same code, but the images, the apt and npm packages and the date move on: a pass older than
# this is run again
MAX_AGE_DAYS = 7
_SHA = re.compile(r"[0-9a-f]{40}")
_MR_REF = re.compile(r"refs/merge-requests/(\d+)/head")


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


# ---- pure parts (unit tested) ---------------------------------------------------------------------

def same_tree_commits(log: str, head: str) -> list[str]:
    """The commits of `git log --format='%H %T'` output whose tree is the tree of `head` (the first line), newest
    first, without head itself."""
    rows = [ln.split() for ln in log.splitlines() if ln.strip()]
    if not rows or rows[0][0] != head or len(rows[0]) != 2:
        return []
    tree = rows[0][1]
    return [r[0] for r in rows[1:] if len(r) == 2 and r[1] == tree and r[0] != head and _SHA.fullmatch(r[0])]


def mr_pipeline(commit: dict, sha: str, now: float) -> dict | None:
    """The last pipeline of a commit when it is a green merge request pipeline on that very commit, started less than
    MAX_AGE_DAYS before `now`."""
    p = (commit or {}).get("last_pipeline") or {}
    if p.get("status") != "success" or p.get("sha") != sha or not isinstance(p.get("id"), int):
        return None
    if not _MR_REF.fullmatch(str(p.get("ref", ""))):
        return None
    try:
        started = datetime.datetime.fromisoformat(str(p.get("created_at", "")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
    if not 0 <= now - started <= MAX_AGE_DAYS * 86400:
        return None
    return p


def record_matches(record: dict, job: str, sha: str, tree: str, pipeline_id: int) -> bool:
    return (isinstance(record, dict) and record.get("job") == job and record.get("sha") == sha
            and record.get("tree") == tree and record.get("pipeline") == pipeline_id)


# ---- GitLab ---------------------------------------------------------------------------------------

_DRY_RUN = False


def _api(path: str, raw: bool = False):
    if _DRY_RUN:
        headers = {"PRIVATE-TOKEN": os.environ["GITLAB_DRY_RUN_TOKEN"]}
    else:
        headers = {"JOB-TOKEN": os.environ["CI_JOB_TOKEN"]}
    req = urllib.request.Request(f"{API}/projects/{PROJECT}/{path}", headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read(200_000)
    return body if raw else json.loads(body)


def _record_from_artifact(job: str, ref: str) -> dict:
    q = urllib.parse.quote(ref, safe="")
    return json.loads(_api(f"jobs/artifacts/{q}/raw/{RECORD_DIR}/{job}.json?job={urllib.parse.quote(job)}", raw=True))


def _record_from_job_list(job: str, pipeline: dict, tree: str) -> dict:
    """The dry run: past pipelines kept no record, so the job list of the pipeline stands in for it."""
    jobs = _api(f"pipelines/{pipeline['id']}/jobs?per_page=100")
    if any(j.get("name") == job and j.get("status") == "success" for j in jobs):
        return {"job": job, "sha": pipeline["sha"], "tree": tree, "pipeline": pipeline["id"]}
    return {}


def reusable(jobs: list[str], head: str, log: str, now: float, dry_run: bool = False) -> tuple[list[str], str]:
    """(the jobs whose result is reused, the pipeline that passed them). One merge request pipeline serves all."""
    tree = log.split("\n", 1)[0].split()[1] if log.strip() else ""
    for sha in same_tree_commits(log, head):
        try:
            pipeline = mr_pipeline(_api(f"repository/commits/{sha}"), sha, now)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            print(f"no answer for commit {sha[:12]}: {type(e).__name__} {e}")
            continue
        if pipeline is None:
            print(f"commit {sha[:12]} has the tree, but its last pipeline is no green merge request pipeline of the "
                  f"last {MAX_AGE_DAYS} days")
            continue
        got = []
        for job in jobs:
            try:
                rec = (_record_from_job_list(job, pipeline, tree) if dry_run
                       else _record_from_artifact(job, pipeline["ref"]))
            except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
                print(f"{job}: no record in {pipeline['ref']} ({type(e).__name__} {e}): it runs")
                continue
            if record_matches(rec, job, sha, tree, pipeline["id"]):
                got.append(job)
            else:
                print(f"{job}: the record of {pipeline['ref']} is not this tree and pipeline: it runs")
        if got:
            return got, pipeline.get("web_url") or str(pipeline["id"])
    return [], ""


# ---- subcommands ----------------------------------------------------------------------------------

# A job that replays beliefs is a pass of the tree only when its replay ran every belief of its kind. In a merge
# request into next the replay runs the beliefs the change can touch (scripts/replay_select.py); main must never
# reuse such a partial run. The replay writes its scope (replay_can_fail.py --scope-file); without that file, or
# with another commit or kind in it, the job records nothing.
SCOPE_OF_JOB = {"beliefs_can_fail_replay": ("replay-scope-python.json", "python"),
                "harness_claude": ("replay-scope-mod.json", "mod")}


def full_replay(job: str, sha: str, root: str = ".") -> tuple[bool, str]:
    """(True, "") when ``job`` needs no replay scope or its replay ran every belief on ``sha``; else (False, why)."""
    if job not in SCOPE_OF_JOB:
        return True, ""
    name, kind = SCOPE_OF_JOB[job]
    try:
        with open(os.path.join(root, name), encoding="utf-8") as fh:
            scope = json.load(fh)
    except (OSError, ValueError) as exc:
        return False, f"no replay scope {name} ({type(exc).__name__})"
    if not isinstance(scope, dict) or scope.get("kind") != kind or scope.get("sha") != sha:
        return False, f"the replay scope {name} is not of this job and commit"
    if scope.get("full") is not True:
        return False, f"the replay ran {scope.get('beliefs')} of {scope.get('of')} beliefs, not every one"
    return True, ""


def cmd_record() -> int:
    if os.environ.get("CI_PIPELINE_SOURCE") != "merge_request_event":
        return 0
    job, sha = os.environ["CI_JOB_NAME"], _git("rev-parse", "HEAD")
    full, why = full_replay(job, sha)
    if not full:
        print(f"not recorded: {job}: {why}; main runs this job again")
        return 0
    rec = {"job": job, "sha": sha, "tree": _git("rev-parse", f"{sha}^{{tree}}"),
           "pipeline": int(os.environ["CI_PIPELINE_ID"])}
    os.makedirs(RECORD_DIR, exist_ok=True)
    with open(os.path.join(RECORD_DIR, f"{job}.json"), "w", encoding="utf-8") as f:
        json.dump(rec, f)
    print(f"recorded: {job} passed on tree {rec['tree'][:12]} (commit {sha[:12]})")
    return 0


def cmd_check(args: list[str]) -> int:
    global _DRY_RUN
    if args[:1] == ["--commit"]:
        head, args, _DRY_RUN = args[1], args[2:], True
    else:
        head = _git("rev-parse", "HEAD")
    log = _git("log", f"--max-count={HISTORY}", "--format=%H %T", head)
    # the age of a pass counts to now; a dry run on an old commit counts to that commit's time
    now = float(_git("log", "-1", "--format=%ct", head)) if _DRY_RUN else time.time()
    jobs, source = reusable(args, head, log, now, dry_run=_DRY_RUN)
    if _DRY_RUN:
        print(f"{head[:12]}: reuse {' '.join(jobs) or 'nothing'} {source}")
        return 0
    with open(DECISION, "w", encoding="utf-8") as f:
        json.dump({"pipeline": os.environ.get("CI_PIPELINE_ID", ""), "commit": head, "jobs": jobs, "from": source}, f)
    print(f"reused from {source}: {' '.join(jobs)}" if jobs else "no reuse: every test job runs")
    return 0


def checkout_head(git_dir: str = ".git") -> str:
    """The commit of the checkout. The python images have no git before the job installs it, and the runner checks
    out a detached HEAD, so .git/HEAD holds the commit itself; anything else is no commit."""
    with open(os.path.join(git_dir, "HEAD"), encoding="utf-8") as f:
        head = f.read().strip()
    return head if _SHA.fullmatch(head) else ""


def is_reused(decision: dict, job: str, pipeline_id: str, head: str) -> bool:
    return (isinstance(decision, dict) and bool(pipeline_id) and decision.get("pipeline") == pipeline_id
            and decision.get("commit") == head and isinstance(decision.get("jobs"), list) and job in decision["jobs"])


def cmd_reused(job: str) -> int:
    try:
        with open(DECISION, encoding="utf-8") as f:
            decision = json.load(f)
        head = checkout_head()
    except (OSError, ValueError):
        return 1
    if not is_reused(decision, job, os.environ.get("CI_PIPELINE_ID", ""), head):
        return 1
    print(f"{job} passed on this git tree in {decision.get('from')}; not run again")
    return 0


def main(argv: list[str]) -> int:
    if argv[1:2] == ["record"]:
        return cmd_record()
    if argv[1:2] == ["reused"] and len(argv) == 3:
        return cmd_reused(argv[2])
    if argv[1:2] == ["check"] and len(argv) > 2:
        return cmd_check(argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
