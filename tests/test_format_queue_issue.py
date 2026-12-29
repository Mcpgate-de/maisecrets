"""scripts/format_queue_issue.py: the Monday format queue as one issue per ISO week (#307).

Run: python3 -m unittest tests.test_format_queue_issue -v
No network: a fake GitLab answers the issue list and records each write. No value of a token anywhere.
"""
from __future__ import annotations

import datetime
import email.message
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import format_intake as fi  # noqa: E402
import format_queue_issue as fq  # noqa: E402
import sort_format_watch as sfw  # noqa: E402

JOB = "https://gitlab.example.com/group/project/-/jobs/123"


def RSS(title):
    return ('<?xml version="1.0"?><rss version="2.0"><channel><item><title>' + title + "</title>"
            "<link>https://example.com/a</link><pubDate>Mon, 21 Dec 2026 10:00:00 GMT</pubDate></item>"
            "</channel></rss>").encode("utf-8")


def intake(items=None, unread=None, job_url=JOB):
    return {"items": items if items is not None else [
        {"kind": "watch-new", "source": "gitleaks", "item": "acme-key", "url": "", "date": "2026-12-28"},
        {"kind": "feed", "source": "acme-blog", "item": "New API key format", "url": "https://example.com/p",
         "date": "2026-12-20"}], "unread": unread or [], "job_url": job_url}


def drift(gaps=(("gitleaks", "gap-rule"),), candidates=(("noseyparker", "np.cand.1"),), unread=None):
    return {"gaps": [list(g) for g in gaps], "candidates": [list(c) for c in candidates], "unread": unread or {},
            "job_url": JOB}


class FakeGitLab:
    """The issue list ({title, state, iid}) and the writes; `post_fails` makes the first POSTs raise these errors,
    `made_anyway` makes the issue although its POST failed (a 5xx after the server made it); it shows in the list only
    after `shows_after` list reads past the POST (a list that lags behind the write)."""

    def __init__(self, issues=(), post_fails=(), made_anyway=False, shows_after=0):
        self.issues, self.writes = [dict(i) for i in issues], []
        self.post_fails, self.made_anyway, self.shows_after = list(post_fails), made_anyway, shows_after
        self.hidden, self.post_once = None, []

    def request(self, method, path, data=None, deadline=None, once=False):
        if method == "POST":
            self.post_once.append(once)
        if method == "GET":
            if self.hidden is not None:
                if self.shows_after <= 0:
                    self.issues.append(self.hidden)
                    self.hidden = None
                self.shows_after -= 1
            return list(self.issues), {"X-Next-Page": ""}
        self.writes.append((method, path, data))
        if method == "POST":
            if self.post_fails:
                failure = self.post_fails.pop(0)
                if self.made_anyway:
                    self.hidden = {"title": data["title"], "state": "opened", "iid": 41}
                raise failure
            iid = 40 + len(self.issues)
            self.issues.append({"title": data["title"], "state": "opened", "iid": iid})
            return {"iid": iid}, {}
        return {}, {}


def error(code):
    return urllib.error.HTTPError("https://gitlab.example.com/x", code, "x", email.message.Message(), None)


class TextTests(unittest.TestCase):
    def test_the_title_names_the_iso_week(self):
        self.assertEqual(fq.week_title(datetime.date(2026, 12, 28)), "Format intake: week 2026-W53")
        self.assertEqual(fq.week_title(datetime.date(2027, 1, 4)), "Format intake: week 2027-W01")
        self.assertEqual(fq.week_title(datetime.date(2026, 12, 31)), fq.week_title(datetime.date(2027, 1, 3)))

    def test_the_week_is_the_week_of_the_pipeline(self):
        self.assertEqual(fq.pipeline_day("2026-12-28T23:59:00Z"), datetime.date(2026, 12, 28))
        self.assertEqual(fq.pipeline_day("2026-12-28T23:30:00-02:00"), datetime.date(2026, 12, 29))
        today = datetime.datetime.now(datetime.timezone.utc).date()
        for given in (None, "", "not a time"):
            self.assertEqual(fq.pipeline_day(given), today)
        files = {"queue.jsonl": json.dumps(intake()["items"][0]) + "\n"}
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                Path(tmp, name).write_text(text, encoding="utf-8")
            gl = FakeGitLab()
            with mock.patch.object(sfw, "_request", gl.request), redirect_stdout(io.StringIO()), \
                    mock.patch.dict(fq.os.environ, {"CI_PIPELINE_CREATED_AT": "2020-03-02T05:00:00Z"}):
                self.assertEqual(fq.main(["--intake", tmp, "--drift", str(Path(tmp, "none.json")),
                                          "--drafts", tmp]), 0)
        self.assertEqual(gl.writes[0][2]["title"], "Format intake: week 2020-W10", "a late publisher keeps the week")

    def test_a_cut_keeps_every_code_span_and_fence_whole(self):
        long = "`x` [a](https://evil.example) " * 40
        items = [{"kind": "feed", "source": f"s{i}`", "item": long, "url": "", "date": ""} for i in range(250)]
        drafts = [f"rule-{i}  ```{long}" for i in range(250)]
        for budget in (3_000, 9_000, 30_000, 120_000):
            with self.subTest(budget=budget), mock.patch.object(fq, "MAX_DESCRIPTION", budget), \
                    mock.patch.object(fq, "RESERVE", 1_000):
                text = fq.description(intake(items=items), drift(gaps=[("g", long)] * 250), drafts)
                self.assertLessEqual(len(text), budget)
                self.assertIn("more items cut", text)
                fences = [line for line in text.splitlines() if line.strip().startswith("```")]
                self.assertEqual(len(fences) % 2, 0, "a fence is whole or absent")
                inside = False
                for line in text.splitlines():
                    if line.strip().startswith("```"):
                        inside = not inside
                        continue
                    if not inside:
                        self.assertEqual(line.count("`") % 2, 0, line)
                        self.assertNotIn("](https://evil.example)", line.replace("`", "\x00").split("\x00")[0])

    def test_a_url_is_a_link_only_on_the_host_of_its_source(self):
        items = [{"kind": "feed", "source": "github-changelog", "item": "a", "url": "https://github.blog/changelog/x"},
                 {"kind": "feed", "source": "github-changelog", "item": "b", "url": "https://evil.example/x"},
                 {"kind": "report", "source": "github-issue", "item": "c",
                  "url": "https://github.com/Mcpgate-de/maisecrets/issues/1"},
                 {"kind": "report", "source": "github-issue", "item": "d", "url": "https://github.com.evil.example/1"},
                 {"kind": "watch-new", "source": "gitleaks", "item": "e", "url": "https://github.com/x"}]
        text = fq.description(intake(items=items), None, [])
        self.assertIn(" https://github.blog/changelog/x", text)
        self.assertIn(" https://github.com/Mcpgate-de/maisecrets/issues/1", text)
        for url in ("https://evil.example/x", "https://github.com.evil.example/1", "https://github.com/x"):
            self.assertIn(f"`{url}`", text)

    def test_a_title_with_a_line_or_paragraph_separator_reaches_the_issue_whole(self):
        title = "New\u2028API key\u2029format"
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(fi, "watch_items", return_value=[]), redirect_stdout(io.StringIO()), \
                    mock.patch.object(fi, "_get", side_effect=lambda url: b"[]" if "issues" in url else RSS(title)):
                self.assertEqual(fi.main(["--out", tmp, "--hand-over", "--days", "100000"]), 0)
            got = fq.load_intake(Path(tmp))
        self.assertEqual([i["item"] for i in got["items"]][:1], [title])
        self.assertIn("`New API key format`", fq.description(got, None, []))

    def test_gaps_come_first_then_candidates_then_the_intake(self):
        with mock.patch.dict(fq.os.environ, {"CI_SERVER_HOST": "gitlab.example.com"}):
            text = fq.description(intake(), drift(), ["acme-key  acme_(?:x)[a-z]{8}"])
        at = [text.index(s) for s in ("## Gaps", "gap-rule", "## Candidates", "np.cand.1", "## Intake (2)",
                                      "acme-key", "New API key format", "## Drafted prefix rules (1)",
                                      "## Artifacts")]
        self.assertEqual(at, sorted(at))
        self.assertIn(f"{JOB}/artifacts/browse", text)
        self.assertIn("https://example.com/p", text)

    def test_nothing_for_a_person_files_nothing(self):
        self.assertIsNone(fq.description(None, None, []))
        self.assertIsNone(fq.description(intake(items=[]), drift(gaps=(), candidates=()), ["a  b"]),
                          "the drafts alone open no issue: they are drafted every week")
        self.assertIsNotNone(fq.description(intake(items=[], unread=["feed acme: HTTPError"]), None, []),
                             "a source not read is for a person")
        self.assertIsNotNone(fq.description(None, drift(gaps=(), candidates=(), unread={"gitlab": "abc"}), []))

    def test_upstream_text_cannot_mention_reference_or_act(self):
        bad = "`@someone /close #12 ![x](https://evil.example)`\n/label ~x"
        text = fq.description(intake(items=[{"kind": "feed", "source": bad, "item": bad,
                                             "url": "https://example.com/@someone", "date": "x"}]),
                              drift(gaps=[(bad, bad)]), [])
        for line in text.splitlines():
            self.assertFalse(line.startswith("/"), line)
            for token in ("@someone", "#12", "/close"):
                if token in line:   # only inside an inline code span
                    spans = line.split("`")
                    self.assertTrue(all(token not in s for s in spans[0::2]), line)
        self.assertIn("`https://example.com/@someone`", text, "a URL of an untrusted host is code, no link")
        with mock.patch.dict(fq.os.environ, {"CI_SERVER_HOST": "gitlab.com"}):
            for job_url in ("https://evil.example/x", "https://evil.example/g/p/-/jobs/1"):   # the CI server only
                self.assertNotIn("artifacts/browse", fq.description(intake(job_url=job_url), None, []))
            self.assertIn("https://gitlab.com/g/p/-/jobs/1/artifacts/browse",
                          fq.description(intake(job_url="https://gitlab.com/g/p/-/jobs/1"), None, []))

    def test_a_long_section_is_cut_and_names_the_rest(self):
        many = [("gitleaks", f"r{i}") for i in range(fq.MAX_LINES + 7)]
        text = fq.description(None, drift(gaps=many), [])
        self.assertIn("- and 7 more in the artifact of coverage_drift", text)
        self.assertNotIn(f"`r{fq.MAX_LINES}`", text)

    def test_the_cut_total_adds_every_section(self):
        gaps = [("gitleaks", f"g{i}") for i in range(fq.MAX_LINES + 1)]
        candidates = [("gitleaks", f"c{i}") for i in range(fq.MAX_LINES + 2)]
        self.assertIn("… 3 more items cut", fq.description(None, drift(gaps=gaps, candidates=candidates), []))

    def test_the_cut_total_counts_every_omitted_draft(self):
        """#308 point 6: the drafts past MAX_LINES, and all drafts when the block does not fit."""
        drafts = [f"rule-{i}  x" for i in range(fq.MAX_LINES + 5)]
        self.assertIn("… 5 more items cut", fq.description(intake(), None, drafts))
        with mock.patch.object(fq, "MAX_DESCRIPTION", 3_000), mock.patch.object(fq, "RESERVE", 1_000):
            text = fq.description(intake(), None, ["x" * 60] * 400)
        self.assertIn("the drafts do not fit here", text)
        self.assertIn("… 400 more items cut", text)

    def test_a_url_loses_its_userinfo_query_and_fragment(self):
        user, word = "us" + "er", "pa" + "55"   # from parts: no credential shape in the tree
        items = [{"kind": "feed", "source": "github-changelog", "item": "a",
                  "url": f"https://{user}:{word}" + "@github.blog/changelog/x?sig=abc123#frag"},
                 {"kind": "feed", "source": "acme", "item": "b", "url": f"https://{user}@evil.example/y?k=v#f"},
                 {"kind": "report", "source": "github-issue", "item": "c", "url": "https://github.com/o/r/issues/2#x"}]
        text = fq.description(intake(items=items), None, [])
        self.assertIn(" https://github.blog/changelog/x\n", text, "a link on the feed's host, cut")
        self.assertIn("`https://evil.example/y`", text)
        self.assertIn(" https://github.com/o/r/issues/2\n", text)
        for gone in (user, word, "sig=", "abc123", "frag", "k=v", "#x"):
            self.assertNotIn(gone, text)
        self.assertEqual(fq.bare("//a:b@host.example/p?q"), "//host.example/p")
        self.assertEqual(fq.bare("https://host.example:8443/p/q"), "https://host.example:8443/p/q")
        for lead in (" ", "\t", "\n", "\u00a0", "\x00", "\x01", "\x1f", "\x01 \u00a0"):   # urlsplit/code() drop these
            self.assertEqual(fq.bare(f"{lead}https://{user}:{word}@host.example/p"), "https://host.example/p")
        for odd in (f"ht\ttps://{user}:{word}@host.example/p", f"https:/\t/{user}:{word}@host.example/p",
                    f"https:/\n/{user}:{word}@host.example/p", f"https://{user}:{word}\r@host.example/p"):
            self.assertEqual(fq.bare(odd), "https://host.example/p", "urlsplit drops tab, CR and LF")
        self.assertEqual(fq.bare("https://host.example/a//b@c"), "https://host.example/a//b@c", "an @ in the path")
        self.assertEqual(fq.bare("releases//build@v1/file"), "releases//build@v1/file", "no authority: no userinfo")

    def test_a_port_on_a_trusted_host_keeps_the_link(self):
        items = [{"kind": "report", "source": "github-issue", "item": "a", "url": "https://github.com:443/o/r/issues/3"},
                 {"kind": "feed", "source": "github-changelog", "item": "b", "url": "https://github.blog:8443/c/y"}]
        text = fq.description(intake(items=items), None, [])
        self.assertIn(" https://github.com:443/o/r/issues/3\n", text)
        self.assertIn(" https://github.blog:8443/c/y\n", text)

    def test_a_url_that_is_no_plain_url_is_code_on_a_trusted_host_too(self):
        items = [{"kind": "report", "source": "github-issue", "item": "a", "url": "https://github.com/o/r/issues/(4)"}]
        self.assertIn("`https://github.com/o/r/issues/(4)`", fq.description(intake(items=items), None, []))

    def test_a_feed_url_is_a_link_only_on_the_host_of_its_own_feed(self):
        items = [{"kind": "feed", "source": "github-changelog", "item": "a", "url": "https://vercel.com/changelog/z"}]
        self.assertIn("`https://vercel.com/changelog/z`", fq.description(intake(items=items), None, []),
                      "the host of another feed is no link for this one")

    def test_the_heading_of_an_unknown_kind_is_code(self):
        items = [{"kind": "@all /close", "source": "s", "item": "a", "url": "", "date": ""}]
        self.assertIn("### `@all /close` (1)", fq.description(intake(items=items), None, []))

    def test_upstream_text_outside_the_rows_stays_within_the_budget(self):
        """#308 point 3: the heading of an unknown kind, the artifact job URL and the pipeline line."""
        kinds = [{"kind": f"k{i:02d}" + "x" * 150, "source": "src", "item": "a", "url": "", "date": ""}
                 for i in range(50)]
        long_job = "https://gitlab.example.com/" + "a" * 5_000 + "/-/jobs/1"
        long_pipeline = "https://gitlab.example.com/" + "p" * 5_000
        with mock.patch.object(fq, "MAX_DESCRIPTION", 3_000), mock.patch.object(fq, "RESERVE", 1_000), \
                mock.patch.dict(fq.os.environ, {"CI_SERVER_HOST": "gitlab.example.com"}):
            text = fq.description(intake(items=kinds, job_url=long_job), None, [], long_pipeline)
        self.assertLessEqual(len(text), 3_000)
        self.assertNotIn(long_job, text)
        self.assertNotIn(long_pipeline, text)
        shown = sum(line.startswith("- `src`") for line in text.splitlines())
        self.assertLess(shown, 50)
        self.assertIn(f"… {50 - shown} more items cut", text)
        with mock.patch.dict(fq.os.environ, {"CI_SERVER_HOST": "gitlab.example.com"}):
            text = fq.description(intake(job_url=JOB), None, [], "https://gitlab.example.com/g/p/-/pipelines/7")
        self.assertIn("Pipeline: https://gitlab.example.com/g/p/-/pipelines/7", text)
        self.assertIn(f"- format_intake: {JOB}/artifacts/browse", text)

    def test_a_time_past_the_first_or_last_utc_day_is_now(self):
        today = datetime.datetime.now(datetime.timezone.utc).date()
        for given in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:00:00-02:00"):
            with self.subTest(given=given):
                self.assertEqual(fq.pipeline_day(given), today)


class FileTests(unittest.TestCase):
    TITLE = "Format intake: week 2026-W53"

    def file(self, gitlab):
        with mock.patch.object(sfw, "_request", gitlab.request), redirect_stdout(io.StringIO()):
            return fq.file_issue(self.TITLE, "text")

    def test_a_new_week_opens_one_issue(self):
        gl = FakeGitLab([{"title": "Format intake: week 2026-W52", "state": "closed", "iid": 3}])
        self.file(gl)
        self.assertEqual([(m, p, d["title"]) for m, p, d in gl.writes], [("POST", "/issues", self.TITLE)])

    def test_the_issue_of_the_week_is_updated_not_doubled(self):
        for state in ("opened", "closed"):
            with self.subTest(state=state):
                gl = FakeGitLab([{"title": self.TITLE, "state": state, "iid": 9}])
                self.file(gl)
                self.assertEqual(gl.writes, [("PUT", "/issues/9", {"description": "text"})])
        gl = FakeGitLab([{"title": self.TITLE, "state": "closed", "iid": 8},
                         {"title": self.TITLE, "state": "opened", "iid": 9}])
        self.file(gl)
        self.assertEqual(gl.writes, [("PUT", "/issues/9", {"description": "text"})], "the open one first")

    def test_a_similar_title_is_another_issue(self):
        gl = FakeGitLab([{"title": self.TITLE + " (old)", "state": "opened", "iid": 9},
                         {"title": "format intake: week 2026-W53", "state": "opened", "iid": 10}])
        self.file(gl)
        self.assertEqual([m for m, _p, _d in gl.writes], ["POST"])

    def test_a_post_with_no_answer_is_never_sent_again(self):
        for failure in (error(504), error(500), error(429), urllib.error.URLError("reset"), TimeoutError("read")):
            for shows_after in (0, 1, 2):
                with self.subTest(failure=failure, shows_after=shows_after):
                    gl = FakeGitLab(post_fails=[failure], made_anyway=True, shows_after=shows_after)
                    sleeps = []
                    with mock.patch.object(fq.time, "sleep", sleeps.append):
                        self.file(gl)
                    self.assertEqual([m for m, _p, _d in gl.writes], ["POST", "PUT"], "the server made it")
                    self.assertEqual(len(sleeps), shows_after + 1)

    def test_a_post_with_no_answer_whose_issue_never_shows_is_red_not_doubled(self):
        gl = FakeGitLab(post_fails=[error(504)], made_anyway=True, shows_after=99)
        sleeps = []
        with mock.patch.object(fq.time, "sleep", sleeps.append), self.assertRaises(fq.Unknown):
            self.file(gl)
        self.assertEqual(([m for m, _p, _d in gl.writes], sleeps), (["POST"], list(fq.SHOW_WAITS)))
        gl = FakeGitLab(post_fails=[error(504)], made_anyway=True, shows_after=99)
        with mock.patch.object(sfw, "_request", gl.request), mock.patch.object(fq.time, "sleep", sleeps.append), \
                redirect_stdout(io.StringIO()) as out, mock.patch.object(fq, "load_intake", lambda d: intake()), \
                mock.patch.object(fq, "load_drift", lambda f: None), mock.patch.object(fq, "load_drafts", lambda d: []):
            self.assertEqual(fq.main([]), 1)
        self.assertIn("outcome unknown", out.getvalue())

    def test_a_refused_post_fails_at_once(self):
        for code in (400, 403, 422):
            with self.subTest(code=code):
                gl = FakeGitLab(post_fails=[error(code)])
                with self.assertRaises(urllib.error.HTTPError):
                    self.file(gl)
                self.assertEqual(len(gl.writes), 1)

    def test_the_post_is_sent_once_and_a_429_reads_the_list_again(self):
        """#308: GitLab can make the issue and answer 429; _request must not send the POST again."""
        gl = FakeGitLab()
        self.file(gl)
        self.assertEqual(gl.post_once, [True])
        gl = FakeGitLab(post_fails=[error(429)], made_anyway=False, shows_after=0)
        sleeps = []
        with mock.patch.object(fq.time, "sleep", sleeps.append), self.assertRaises(fq.Unknown):
            self.file(gl)
        self.assertEqual(([m for m, _p, _d in gl.writes], sleeps), (["POST"], list(fq.SHOW_WAITS)))

    def test_a_failed_read_or_update_after_a_post_with_no_answer_names_the_retry(self):
        """Gate A on #308: a timeout on the list or the PUT after a 429 escaped as a traceback without the retry."""
        def failing(method_to_fail, exc):
            gl = FakeGitLab(post_fails=[error(429)], made_anyway=True, shows_after=0)
            real = gl.request

            def request(method, path, data=None, deadline=None, once=False):
                if method == method_to_fail and gl.writes and gl.writes[0][0] == "POST":
                    raise exc
                return real(method, path, data, deadline, once)
            gl.request = request
            return gl
        for method, exc, what in (("GET", TimeoutError("read"), "reading the list again failed (TimeoutError)"),
                                  ("GET", json.JSONDecodeError("x", "", 0), "failed (JSONDecodeError)"),
                                  ("GET", RuntimeError("pages"), "failed (RuntimeError)"),
                                  ("PUT", TimeoutError("read"), "issue #41 shows, but updating its text failed")):
            with self.subTest(method=method, exc=exc):
                gl = failing(method, exc)
                with mock.patch.object(fq.time, "sleep", lambda s: None), mock.patch.dict(
                        fq.os.environ, {"CI_JOB_URL": JOB}), self.assertRaises(fq.Unknown) as caught:
                    self.file(gl)
                self.assertIn(what, str(caught.exception))
                self.assertIn(f"Retry this job ({JOB})", str(caught.exception))
                self.assertEqual([m for m, _p, _d in gl.writes][:1], ["POST"])
                self.assertEqual([m for m, _p, _d in gl.writes].count("POST"), 1)

    def test_an_unknown_outcome_names_the_retry_that_repairs_it(self):
        """#308 point 5: a later pipeline has no queue of this week; a retry of the job finds the issue."""
        gl = FakeGitLab(post_fails=[error(504)], made_anyway=True, shows_after=99)
        with mock.patch.object(fq.time, "sleep", lambda s: None), mock.patch.dict(
                fq.os.environ, {"CI_JOB_URL": JOB}), self.assertRaises(fq.Unknown) as caught:
            self.file(gl)
        self.assertIn(f"Retry this job ({JOB})", str(caught.exception))
        gl.shows_after = 0   # the retry, in the same pipeline: the same title, and the list now shows the issue
        self.file(gl)
        self.assertEqual([m for m, _p, _d in gl.writes], ["POST", "PUT"])


class MainTests(unittest.TestCase):
    def run_main(self, files, gitlab=None):
        gitlab = gitlab or FakeGitLab()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name, text in files.items():
                (base / name).parent.mkdir(parents=True, exist_ok=True)
                (base / name).write_text(text, encoding="utf-8")
            with mock.patch.object(sfw, "_request", gitlab.request), redirect_stdout(io.StringIO()) as out, \
                    mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": "test-token-not-real"}):
                code = fq.main(["--intake", str(base / "format-intake"), "--drift", str(base / "drift.json"),
                                "--drafts", str(base / "format-drafts")])
        return code, gitlab.writes, out.getvalue()

    def test_the_artifacts_of_both_jobs_become_one_issue(self):
        files = {"format-intake/queue.jsonl": "".join(json.dumps(i) + "\n" for i in intake()["items"]),
                 "format-intake/source.json": json.dumps({"job_url": JOB, "unread": []}),
                 "drift.json": json.dumps(drift()), "format-drafts/prefixes-draft.txt": "acme-key  acme_[a-z]{8}\n"}
        code, writes, _ = self.run_main(files)
        self.assertEqual((code, [(m, d["title"][:19]) for m, _p, d in writes]), (0, [("POST", "Format intake: week")]))
        text = writes[0][2]["description"]
        self.assertIn("gap-rule", text)
        self.assertIn("acme_[a-z]{8}", text)

    def test_no_artifact_files_nothing_and_stays_green(self):
        self.assertEqual(self.run_main({})[:2], (0, []))

    def test_one_job_without_a_queue_files_the_other(self):
        code, writes, _ = self.run_main({"drift.json": json.dumps(drift())})
        self.assertEqual((code, len(writes)), (0, 1))
        self.assertIn("format_intake wrote no queue", writes[0][2]["description"])

    def test_an_artifact_that_is_no_queue_is_red_and_files_nothing(self):
        for files in ({"drift.json": "{not json"}, {"drift.json": json.dumps({"gaps": [["a"]]})},
                      {"drift.json": json.dumps({"gaps": "x"})}, {"format-intake/queue.jsonl": "[1]\n"},
                      {"format-intake/queue.jsonl": "", "format-intake/source.json": json.dumps({"unread": [1]})},
                      {"format-intake/queue.jsonl": "", "format-intake/source.json": json.dumps({"unread": 5})}):
            with self.subTest(files=files):
                self.assertEqual(self.run_main(files)[:2], (1, []))

    def test_a_pipeline_time_past_year_one_files_under_this_week(self):
        files = {"drift.json": json.dumps(drift())}
        with mock.patch.dict(fq.os.environ, {"CI_PIPELINE_CREATED_AT": "0001-01-01T00:00:00+01:00"}):
            code, writes, _ = self.run_main(files)
        today = datetime.datetime.now(datetime.timezone.utc).date()
        self.assertEqual((code, writes[0][2]["title"]), (0, fq.week_title(today)))

    def test_a_link_is_no_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp, "real.json")
            real.write_text(json.dumps(drift()), encoding="utf-8")
            Path(tmp, "drift.json").symlink_to(real)
            with self.assertRaises(fq.Unreadable):
                fq.load_drift(Path(tmp, "drift.json"))


@unittest.skipUnless(shutil.which("sh"), "no POSIX shell")
class JobTests(unittest.TestCase):
    """#308 point 8: format_queue_publish stops before the script when neither producer wrote a queue."""

    @staticmethod
    def guard() -> str:
        ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
        job = ci[ci.index("\nformat_queue_publish:\n"):]
        job = job[:job.index("\n\n")]
        steps, cur = [], None
        for line in job[job.index("  script:\n"):].splitlines()[1:]:
            if line.startswith("    - "):
                cur = [line[6:].strip()]
                steps.append(cur)
            elif cur is not None and line.startswith("      ") and not line.strip().startswith("#"):
                cur.append(line.strip())
        return [" ".join(s) for s in steps]

    def run_guard(self, make) -> str:
        steps = self.guard()
        self.assertTrue(steps[-1].startswith('FORMAT_WATCH_TOKEN="$RENOVATE_TOKEN" python3 scripts/format_queue_issue'))
        with tempfile.TemporaryDirectory() as tmp:
            make(Path(tmp))
            p = subprocess.run(["sh", "-e", "-c", "\n".join(steps[:-1]) + "\necho SCRIPT"],
                               cwd=tmp, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_no_queue_stops_before_the_script(self):
        for make in (lambda d: None, lambda d: (d / "format-drafts").mkdir()):
            with self.subTest(make=make):
                out = self.run_guard(make)
                self.assertIn("no format queue in this pipeline", out)
                self.assertNotIn("SCRIPT", out)

    def test_a_draft_file_runs_the_script(self):
        """The script checks a draft (size, UTF-8, link) and is red on a bad one, as on the base (Gate A on #308)."""
        def draft_file(d):
            (d / "format-drafts").mkdir()
            (d / "format-drafts" / "prefixes-draft.txt").write_bytes(b"\xff\n")

        def link(d):
            (d / "format-drafts").mkdir()
            (d / "format-drafts" / "prefixes-draft.txt").symlink_to(d / "absent")

        def directory(d):
            (d / "format-drafts" / "prefixes-draft.txt").mkdir(parents=True)
        for make in (draft_file, link, directory):
            with self.subTest(make=make):
                self.assertIn("SCRIPT", self.run_guard(make))

    def test_either_queue_or_a_link_in_its_place_runs_the_script(self):
        def intake_queue(d):
            (d / "format-intake").mkdir()
            (d / "format-intake" / "queue.jsonl").write_text("", encoding="utf-8")
        for make in (intake_queue, lambda d: (d / "coverage-drift-queue.json").write_text("{}", encoding="utf-8"),
                     lambda d: (d / "coverage-drift-queue.json").symlink_to(d / "absent"),
                     lambda d: ((d / "format-intake").mkdir(), (d / "format-intake" / "queue.jsonl").symlink_to(
                         d / "absent"))):
            with self.subTest(make=make):
                self.assertIn("SCRIPT", self.run_guard(make), "the script decides; a link there is red in it")


if __name__ == "__main__":
    unittest.main()
