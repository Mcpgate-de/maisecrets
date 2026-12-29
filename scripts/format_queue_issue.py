#!/usr/bin/env python3
"""The Monday format queue as one issue per week (#307).

    python3 scripts/format_queue_issue.py [--intake DIR] [--drift FILE] [--drafts DIR] [--dry-run]

On Mondays format_intake (scripts/format_intake.py --hand-over) and coverage_drift (scripts/coverage_drift.py --queue,
then scripts/draft_format_rules.py) write their queues as artifacts. Until #307 each turned red on an item, every
Monday, and the queue stayed an artifact nobody opened. This script, the job format_queue_publish, reads only those
artifacts and opens or updates ONE issue for the ISO week of the pipeline (CI_PIPELINE_CREATED_AT, else now), titled
"Format intake: week 2026-W53":

- the gaps first: new catalog rules that maisecrets misses even after a label;
- then the candidates: new catalog rules it finds only after a label;
- then the intake items: new and changed entries of the format lists, open format reports, changelog posts;
- the sources and catalogs that were not read, the drafted prefix rules (format-drafts/), and the job artifacts.

An issue opens only for a gap, a candidate, an intake item or a source not read; the drafts alone open none (they
are drafted for every rule found only after a label, also the ones decided long ago). No duplicate: the issue of the
week is found by its title among all issues, open or closed, and its description is replaced. The POST is sent once
(#308): after a 429, a 5xx or a broken connection the server may have made the issue. The script reads the issue list
a few times; when the issue shows, it is updated, else the run is red and names the retry of the job that repairs it.

The drafts do not go into a merge request: a line of prefixes-draft.txt is the long form of
maisecrets/detection/rules/prefixes.txt and is not committable as it is. Each needs its class template in
tests/test_catalog_prefixes.py, a check against the rule ids already in prefixes.txt, the FP bank, CredData and the
gate (docs/DETECTION-COVERAGE.md, CONTRIBUTING.md); a person or an agent takes them from the issue.

The token is FORMAT_WATCH_TOKEN, as in scripts/sort_format_watch.py --publish, whose GitLab requests (and their waits
after a 429, a 5xx or a broken read) this script uses. It exits 0 when the issue is filed or nothing is to file, and 1
on its own failure: an artifact that is no queue as the jobs write it, or a request that fails. Every upstream text
goes into the issue as inline code, so it cannot mention a person, reference an issue, start a quick action or link
anywhere; a URL is a link only on the host of its own source (GitHub for a report, the feed's host for a post), and
loses its userinfo, query and fragment. The description is built from whole rows within its budget, so a cut never
splits a code span or a fence.
"""
from __future__ import annotations

import argparse
import datetime
import functools
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import _fetch_retry  # noqa: E402
import format_intake as fi  # noqa: E402
import sort_format_watch as sfw  # noqa: E402

MAX_LINES = 300   # lines per section; the rest is in the artifact
MAX_FILE = 5_000_000   # bytes of one artifact file
MAX_DESCRIPTION = 900_000   # characters; GitLab takes up to 1,048,576
RESERVE = 2_000   # characters kept for the closing lines
WINDOW = 600   # seconds after which no request waits to try again
SHOW_WAITS = (5, 10, 20)   # seconds before each new read of the list after a POST with no answer
JOB_URL = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[\w.-]+(?:/[\w.-]+)*/-/jobs/[0-9]+")
ITEM_URL = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[\w.~%+=&?#:,-]*)*")   # no @: no mention in a link
INTAKE_KINDS = (("watch-new", "new entries of the format lists"), ("watch-changed", "changed entries of the format "
                "lists"), ("report", "open format reports"), ("feed", "changelog posts about token formats"))


class Unreadable(Exception):
    """An artifact that is no queue as the jobs write it."""


class Unknown(Exception):
    """A POST with no answer whose issue did not show in the list: whether it exists is not known."""


def week_title(day: datetime.date) -> str:
    year, week, _ = day.isocalendar()
    return f"Format intake: week {year}-W{week:02d}"


def pipeline_day(created: str | None) -> datetime.date:
    """The UTC day the pipeline was created (CI_PIPELINE_CREATED_AT), so a publisher that runs late files the
    queue under the week the producers ran in; now when the value is absent, no ISO time or no UTC day."""
    try:
        when = datetime.datetime.fromisoformat((created or "").strip().replace("Z", "+00:00"))
        if when.tzinfo is not None:
            when = when.astimezone(datetime.timezone.utc)
    except (ValueError, OverflowError):   # OverflowError: a time zone moves it past year 1 or 9999 (#308)
        return datetime.datetime.now(datetime.timezone.utc).date()
    return when.date()


def code(value) -> str:
    """Upstream text as inline code on one line: no mention, reference or quick action, no way out of the span."""
    text = re.sub(r"\s+", " ", str(value)).strip().replace("`", "'")[:200]
    return f"`{text}`" if text else "`(empty)`"


def read(path: Path) -> str | None:
    """The text of an artifact file, None when it is absent."""
    if not os.path.lexists(path):
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
        raise Unreadable(f"{path} is no regular file of at most {MAX_FILE} bytes")
    return path.read_text(encoding="utf-8")


def _strings(values, n: int, where: str) -> list:
    if not isinstance(values, list) or not all(isinstance(v, list) and len(v) == n and all(isinstance(x, str)
                                                                                            for x in v)
                                               for v in values):
        raise Unreadable(f"{where}: no list of {n} strings each")
    return values


def load_intake(d: Path) -> dict | None:
    """{items, job_url, unread} of format-intake/, or None without a queue."""
    text = read(d / "queue.jsonl")
    if text is None:
        return None
    items = []
    # json.dumps escapes \n only, so a line ends at \n: splitlines() would also cut at U+2028 inside a title
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError as e:
            raise Unreadable(f"queue.jsonl line {n}: {type(e).__name__}") from None
        if not isinstance(item, dict) or not all(isinstance(item.get(k, ""), str)
                                                 for k in ("kind", "source", "item", "url", "date")):
            raise Unreadable(f"queue.jsonl line {n}: no item")
        items.append(item)
    meta = json.loads(read(d / "source.json") or "{}")
    if not isinstance(meta, dict) or not isinstance(meta.get("job_url", ""), str) \
            or not isinstance(meta.get("unread", []), list) \
            or not all(isinstance(p, str) for p in meta.get("unread", [])):
        raise Unreadable("source.json: no job URL and list of sources")
    return {"items": items, "job_url": meta.get("job_url", ""), "unread": list(meta.get("unread", []))}


def load_drift(f: Path) -> dict | None:
    """{gaps, candidates, unread, job_url} of coverage_drift --queue, or None without one."""
    text = read(f)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError as e:
        raise Unreadable(f"{f.name}: {type(e).__name__}") from None
    if not isinstance(data, dict) or not isinstance(data.get("job_url", ""), str) \
            or not isinstance(data.get("unread", {}), dict) \
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.get("unread", {}).items()):
        raise Unreadable(f"{f.name}: no drift queue")
    return {"gaps": _strings(data.get("gaps", []), 2, "gaps"),
            "candidates": _strings(data.get("candidates", []), 2, "candidates"),
            "unread": data.get("unread", {}), "job_url": data.get("job_url", "")}


def load_drafts(d: Path) -> list:
    text = read(d / "prefixes-draft.txt")
    return [line for line in (text or "").split("\n") if line.strip()]


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def trusted_hosts(item: dict) -> set:
    """The hosts on which an item's URL may be a link: GitHub for a report, the host of its own feed for a post."""
    if item.get("kind") == "report":
        return {"github.com"}
    if item.get("kind") == "feed":
        return {host for name, host in _feed_hosts() if name == item.get("source")} - {""}
    return set()


@functools.lru_cache(maxsize=1)
def _feed_hosts() -> tuple:
    """(name, host) of each feed of docs/format-feeds.txt, the list in this checkout, not in an artifact."""
    return tuple((name, _host(url)) for name, url in fi.load_feeds(fi.FEEDS.read_text(encoding="utf-8")))


def bare(url: str) -> str:
    """The URL without its userinfo, query and fragment: they can hold a credential or a tracking id (#308)."""
    # urlsplit deletes tab, CR and LF anywhere and C0 controls and spaces at the ends before it reads the authority
    url = re.split(r"[?#]", re.sub(r"[\t\r\n]", "", url).strip("".join(map(chr, range(33)))).strip(), maxsplit=1)[0]
    return re.sub(r"^((?:[A-Za-z][A-Za-z0-9+.-]*:)?//)[^/]*@", r"\1", url)


def url_text(item: dict) -> str:
    url = bare(item.get("url", ""))
    if not url:
        return ""
    if ITEM_URL.fullmatch(url) and _host(url) in trusted_hosts(item):
        return f" {url}"
    return f" {code(url)}"


def _artifact(job_url: str) -> str:
    server = os.environ.get("CI_SERVER_HOST", "gitlab.com").lower()
    ok = JOB_URL.fullmatch(job_url or "") and _host(job_url) == server
    return f"{job_url}/artifacts/browse" if ok else ""


class Text:
    """The description, built from whole rows and blocks within MAX_DESCRIPTION: what does not fit is counted."""

    def __init__(self) -> None:
        self.lines, self.size, self.cut = [], 0, 0

    def fits(self, lines: list) -> bool:
        return self.size + sum(len(x) + 1 for x in lines) <= MAX_DESCRIPTION - RESERVE

    def add(self, *lines: str) -> None:
        """A heading or a sentence of the script: always kept."""
        self.lines += lines
        self.size += sum(len(x) + 1 for x in lines)

    def rows(self, rows: list, artifact: str) -> None:
        """Upstream rows, each whole or not at all: at most MAX_LINES, the rest named."""
        kept = 0
        for row in rows[:MAX_LINES]:
            if not self.fits([row]):
                break
            self.add(row)
            kept += 1
        if len(rows) > kept:
            self.cut += len(rows) - kept
            self.add(f"- and {len(rows) - kept} more in the artifact of {artifact}")

    def block(self, lines: list, count: int) -> bool:
        """A fenced block, whole or not at all."""
        if self.fits(lines):
            self.add(*lines)
            return True
        self.cut += count
        return False


def description(intake: dict | None, drift: dict | None, drafts: list, pipeline_url: str = "") -> str | None:
    """The issue text, or None when there is nothing for a person."""
    gaps = (drift or {}).get("gaps", [])
    candidates = (drift or {}).get("candidates", [])
    items = (intake or {}).get("items", [])
    unread = [f"- catalog {code(c)}: 0 rules read at {code(commit)}; its layout changed"
              for c, commit in sorted((drift or {}).get("unread", {}).items())]
    unread += [f"- intake source {code(p)}" for p in (intake or {}).get("unread", [])]
    if not (gaps or candidates or items or unread):
        return None
    t = Text()
    t.add("The weekly format queue (scripts/format_queue_issue.py). Work it from the top: a gap first, then a "
          "candidate, then the intake (docs/DETECTION-COVERAGE.md, loops 2 and 3). Close the issue when the week's "
          "queue is worked; the next Monday opens the next week's issue.", "")
    if pipeline_url and ITEM_URL.fullmatch(pipeline_url):
        t.block([f"Pipeline: {pipeline_url}", ""], 0)
    t.add(f"## Gaps: new catalog rules that maisecrets misses even after a label ({len(gaps)})", "")
    t.rows([f"- {code(c)} {code(r)}" for c, r in gaps] or ["- none"], "coverage_drift")
    t.add("", f"## Candidates: new catalog rules found only after a label ({len(candidates)})", "")
    t.rows([f"- {code(c)} {code(r)}" for c, r in candidates] or ["- none"], "coverage_drift")
    t.add("", f"## Intake ({len(items)})", "")
    if intake is None:
        t.add("- format_intake wrote no queue: see its job", "")
    for kind, head in INTAKE_KINDS + tuple((k, k) for k in sorted({i.get("kind", "") for i in items}
                                                                       - {k for k, _ in INTAKE_KINDS})):
        rows = [i for i in items if i.get("kind", "") == kind]
        if not rows:
            continue
        if kind in dict(INTAKE_KINDS):
            t.add(f"### {head} ({len(rows)})", "")
        elif not t.block([f"### {code(kind)} ({len(rows)})", ""], len(rows)):   # upstream text: within the budget
            continue
        t.rows([f"- {code(i.get('source', ''))}: {code(i.get('item', ''))}" + url_text(i)
                + (f", {code(i['date'])}" if i.get("date") else "") for i in rows], "format_intake")
        t.add("")
    if unread:
        t.add(f"## Not read ({len(unread)})", "")
        t.rows(unread, "the jobs")
        t.add("")
    if drafts:
        shown = drafts[:MAX_LINES]
        t.add(f"## Drafted prefix rules ({len(drafts)})", "",
              "scripts/draft_format_rules.py drafts one for every catalog rule found only after a label, new or "
              "not. A draft is not committable as it is: it needs its class template in "
              "tests/test_catalog_prefixes.py (templates-draft.txt holds it), a check against the ids already in "
              "prefixes.txt, the FP bank, CredData and the gate. No job opens a merge request for them.", "")
        if t.block(sfw.fenced("\n".join(shown)), len(drafts)):
            if len(drafts) > len(shown):
                t.cut += len(drafts) - len(shown)
                t.add(f"- and {len(drafts) - len(shown)} more in format-drafts/prefixes-draft.txt")
        else:
            t.add("- the drafts do not fit here: see format-drafts/prefixes-draft.txt")
        t.add("")
    links = [(name, _artifact(src.get("job_url", ""))) for name, src in (("format_intake", intake or {}),
                                                                          ("coverage_drift", drift or {}))]
    links = [(n, u) for n, u in links if u]
    if links:
        t.block(["## Artifacts", "", *[f"- {n}: {u}" for n, u in links], ""], 0)
    if t.cut:
        t.add(f"… {t.cut} more items cut: the rest is in the artifacts", "")
    t.add("Written by scripts/format_queue_issue.py; it never holds an example value.")
    return "\n".join(t.lines) + "\n"


def _ambiguous(e: BaseException) -> bool:
    """A POST failure after which the issue may exist: a 429, a 5xx or a broken connection (GitLab can make the issue
    and still answer 429, #308; another 4xx is refused)."""
    return _fetch_retry.transient(e)


def file_issue(title: str, text: str) -> str:
    """Open the issue of the week, or replace the description of the one that exists (open first, else closed). A POST
    with no answer is never sent again: the list is read again until the issue shows, else Unknown."""
    def find() -> list:
        known = sfw.Issues()
        return known.titled(title, "opened") or known.titled(title, "closed")

    def update(mine: list, how: str) -> str:
        sfw._api("PUT", f"/issues/{mine[0]['iid']}", {"description": text})
        return f"issue {how}: #{mine[0]['iid']} {title}"

    mine = find()
    if mine:
        return update(mine, "updated")
    try:
        made = sfw._request("POST", "/issues", {"title": title, "description": text, "labels": sfw.LABEL},
                            once=True)[0]
        return f"issue opened: #{made['iid']} {title}"
    except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
        if not _ambiguous(e):
            raise
        print(f"opening the issue got no answer ({_fetch_retry.describe(e)}): reading the issue list again")
    why, mine = "the issue did not show", []
    try:
        for wait in SHOW_WAITS:
            time.sleep(wait)
            mine = find()
            if mine:
                return update(mine, "opened (its POST got no answer) and updated")
    except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError, RuntimeError) as e:
        # ValueError: an answer that is no JSON; RuntimeError: a list that pages without end
        what = f"issue #{mine[0]['iid']} shows, but updating its text" if mine else "reading the list again"
        why = f"{what} failed ({_fetch_retry.describe(e)})"
    # a later pipeline has no queue of this week; a retry of this job reads the same artifacts and week (#308)
    raise Unknown(f"the POST of {title!r} got no answer and {why}: outcome unknown. Retry this job "
                  f"({os.environ.get('CI_JOB_URL') or 'format_queue_publish of this pipeline'}) before its "
                  "artifacts expire: it replaces the text of the issue if the POST made it, else opens it")


def main(argv: list) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--intake", type=Path, default=Path("format-intake"))
    ap.add_argument("--drift", type=Path, default=Path("coverage-drift-queue.json"))
    ap.add_argument("--drafts", type=Path, default=Path("format-drafts"))
    ap.add_argument("--dry-run", action="store_true", help="print the issue, send nothing")
    a = ap.parse_args(argv)
    try:
        intake, drift, drafts = load_intake(a.intake), load_drift(a.drift), load_drafts(a.drafts)
    except (Unreadable, ValueError, UnicodeDecodeError) as e:
        print(f"the queue is no queue as the jobs write it: {e}; nothing filed")
        return 1
    text = description(intake, drift, drafts, os.environ.get("CI_PIPELINE_URL", ""))
    title = week_title(pipeline_day(os.environ.get("CI_PIPELINE_CREATED_AT")))
    if text is None:
        print("nothing in the format queue this week: no issue")
        return 0
    if a.dry_run:
        print(f"{title}\n\n{text}")
        return 0
    sfw._deadline = time.monotonic() + WINDOW
    try:
        print(file_issue(title, text))
    except Unknown as e:
        print(e)
        return 1
    finally:
        sfw._deadline = None
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
