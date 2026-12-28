"""scripts/format_queue_issue.py: the Monday format queue as one issue per ISO week (#307).

Run: python3 -m unittest tests.test_format_queue_issue -v
No network: a fake GitLab answers the issue list and records each write. No value of a token anywhere.
"""
from __future__ import annotations

import datetime
import email.message
import io
import json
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
        self.hidden = None

    def request(self, method, path, data=None, deadline=None):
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
        for failure in (error(504), error(500), urllib.error.URLError("reset"), TimeoutError("read")):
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

    def test_a_refused_or_rate_limited_post_fails_at_once(self):
        for code in (400, 403, 429):
            with self.subTest(code=code):
                gl = FakeGitLab(post_fails=[error(code)])
                with self.assertRaises(urllib.error.HTTPError):
                    self.file(gl)
                self.assertEqual(len(gl.writes), 1)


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
                      {"format-intake/queue.jsonl": "", "format-intake/source.json": json.dumps({"unread": [1]})}):
            with self.subTest(files=files):
                self.assertEqual(self.run_main(files)[:2], (1, []))

    def test_a_link_is_no_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp, "real.json")
            real.write_text(json.dumps(drift()), encoding="utf-8")
            Path(tmp, "drift.json").symlink_to(real)
            with self.assertRaises(fq.Unreadable):
                fq.load_drift(Path(tmp, "drift.json"))


if __name__ == "__main__":
    unittest.main()
