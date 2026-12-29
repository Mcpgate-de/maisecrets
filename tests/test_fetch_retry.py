"""scripts/_fetch_retry.py: the upstream fetches of the scheduled format jobs try again after a busy answer (#307).

Run: python3 -m unittest tests.test_fetch_retry -v
No network: a fake urlopen answers, a fake sleep records the waits.
"""
from __future__ import annotations

import datetime
import email.message
import email.utils
import http.client
import io
import socket
import subprocess
import sys
import unittest
import urllib.error
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import _fetch_retry as fr  # noqa: E402
import sort_format_watch as sfw  # noqa: E402
import watch_formats as wf  # noqa: E402


def http_error(code, retry_after=None):
    head = email.message.Message()
    if retry_after is not None:
        head["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://example.com/x", code, "busy", head, None)


class Body(io.BytesIO):
    headers = {"X-Next-Page": ""}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def opener(*failures, body=b"ok"):
    """A fake urlopen: raises each failure given (an HTTP code or an exception), then answers `body`."""
    todo, sent = list(failures), []

    def urlopen(req, timeout=None):
        sent.append(req)
        if todo:
            f = todo.pop(0)
            raise http_error(f) if isinstance(f, int) else f
        return Body(body)
    return urlopen, sent


class GetTests(unittest.TestCase):
    """watch_formats._get, which format_watch, format_intake and the Go sources of the probe read through."""

    def get(self, *failures):
        urlopen, sent = opener(*failures)
        sleeps = []
        with mock.patch.object(wf.urllib.request, "urlopen", urlopen), \
                mock.patch.object(fr.time, "sleep", sleeps.append), redirect_stderr(io.StringIO()):
            try:
                got = wf._get("https://example.com/feed")
            except Exception as e:  # noqa: BLE001 - the test reads what was raised
                got = e
        return got, len(sent), sleeps

    def test_a_429_then_200_passes(self):
        self.assertEqual(self.get(429), (b"ok", 2, [5]))

    def test_a_504_three_times_fails_after_three_tries(self):
        got, sent, sleeps = self.get(504, 504, 504)
        self.assertEqual((getattr(got, "code", None), sent, sleeps), (504, 3, [5, 10]))

    def test_a_404_fails_at_once(self):
        for code in (400, 401, 403, 404, 410, 422):
            with self.subTest(code=code):
                got, sent, sleeps = self.get(code)
                self.assertEqual((getattr(got, "code", None), sent, sleeps), (code, 1, []))

    def test_each_5xx_and_a_broken_connection_is_tried_again(self):
        for failure in (500, 502, 503, 504, 599, urllib.error.URLError("refused"), socket.timeout("read"),
                        TimeoutError("read"), ConnectionResetError("reset"), http.client.RemoteDisconnected("gone"),
                        http.client.IncompleteRead(b"")):
            with self.subTest(failure=failure):
                self.assertEqual(self.get(failure)[:2], (b"ok", 2))

    def test_another_failure_is_raised_at_once(self):
        for failure in (ValueError("bad"), PermissionError("no")):
            with self.subTest(failure=failure):
                got, sent, _ = self.get(failure)
                self.assertEqual((type(got), sent), (type(failure), 1))


class WaitTests(unittest.TestCase):
    def run_call(self, *failures, tries=fr.TRIES):
        todo, calls, sleeps = list(failures), [], []

        def fn():
            calls.append(1)
            if todo:
                raise todo.pop(0)
            return "done"
        with mock.patch.object(fr.time, "sleep", sleeps.append), redirect_stderr(io.StringIO()):
            try:
                got = fr.call(fn, "test", tries=tries)
            except Exception as e:  # noqa: BLE001
                got = e
        return got, len(calls), sleeps

    def test_retry_after_is_honoured(self):
        self.assertEqual(self.run_call(http_error(429, "7")), ("done", 2, [7.0]))
        self.assertEqual(self.run_call(http_error(503, "0")), ("done", 2, [0.0]))
        future = email.utils.format_datetime(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=30), usegmt=True)
        got, calls, sleeps = self.run_call(http_error(429, future))
        self.assertEqual((got, calls), ("done", 2))
        self.assertTrue(25 <= sleeps[0] <= 31, sleeps)

    def test_a_retry_after_past_the_waits_left_fails_at_once(self):
        got, calls, sleeps = self.run_call(http_error(429, "121"))
        self.assertEqual((getattr(got, "code", None), calls, sleeps), (429, 1, []))
        got, calls, sleeps = self.run_call(http_error(429, "100"), http_error(429, "30"))
        self.assertEqual((getattr(got, "code", None), calls, sleeps), (429, 2, [100.0]), "120 s of waits at most")

    def test_a_retry_after_that_is_no_number_or_date_falls_back(self):
        for given in ("soon", "-3", "1e3", "inf", "", "Wed, 21 Oct 2026 07:28:00 -0000"):   # -0000: no zone
            with self.subTest(given=given):
                self.assertEqual(self.run_call(http_error(429, given))[2], [5])

    def test_a_retry_after_of_more_than_nine_digits_falls_back(self):
        """#308: ten digits are no wait anybody means; the default wait, not a wait of years or a failure."""
        self.assertIsNone(fr.retry_after(http_error(429, "1234567890")))
        self.assertEqual(self.run_call(http_error(429, "1234567890")), ("done", 2, [5]))
        self.assertEqual(fr.retry_after(http_error(429, "000000009")), 9.0, "nine digits are a number")

    def test_a_retry_after_date_in_the_past_asks_for_no_wait(self):
        self.assertEqual(self.run_call(http_error(503, "Wed, 21 Oct 2026 07:28:00 GMT")), ("done", 2, [0.0]))

    def test_the_waits_stay_within_their_total(self):
        got, calls, sleeps = self.run_call(*[http_error(503, "60")] * 10, tries=10)
        self.assertEqual((calls, sum(sleeps)), (3, 120.0))


class GitTests(unittest.TestCase):
    def git(self, *answers):
        todo, runs, sleeps = list(answers), [], []

        def run(cmd, **kw):
            runs.append(cmd)
            code, err = todo.pop(0) if todo else (0, "")
            return subprocess.CompletedProcess(cmd, code, "", err)
        with mock.patch.object(fr.subprocess, "run", run), mock.patch.object(fr.time, "sleep", sleeps.append), \
                redirect_stderr(io.StringIO()):
            try:
                got = fr.git(["git", "fetch", "origin", "HEAD"]).returncode
            except subprocess.CalledProcessError as e:
                got = e
        return got, len(runs), sleeps

    def test_a_busy_or_broken_fetch_is_tried_again(self):
        for err in ("fatal: unable to access 'https://example.com/r.git/': The requested URL returned error: 504",
                    "error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429",
                    "fatal: unable to access 'https://example.com/r.git/': Could not resolve host: example.com",
                    "fatal: the remote end hung up unexpectedly\nfatal: early EOF"):
            with self.subTest(err=err):
                self.assertEqual(self.git((128, err)), (0, 2, [5]))

    def test_a_refused_fetch_fails_at_once(self):
        for err in ("fatal: unable to access 'https://example.com/r.git/': The requested URL returned error: 404",
                    "fatal: couldn't find remote ref deadbeef", "error: RPC failed; HTTP 403 curl 22 early EOF"):
            with self.subTest(err=err):
                got, runs, sleeps = self.git((128, err))
                self.assertEqual((type(got), runs, sleeps), (subprocess.CalledProcessError, 1, []))

    def test_a_fetch_that_stays_busy_fails_after_three_tries(self):
        err = "The requested URL returned error: 503"
        got, runs, sleeps = self.git((128, err), (128, err), (128, err))
        self.assertEqual((type(got), runs, sleeps), (subprocess.CalledProcessError, 3, [5, 10]))

    def test_the_catalog_fetches_go_through_the_retry(self):
        import coverage_drift as cd
        for mod in (cd, sfw):
            with self.subTest(mod=mod.__name__):
                fetched = []
                with mock.patch.object(mod.subprocess, "run", lambda *a, **k: None), \
                        mock.patch.object(mod._fetch_retry, "git", lambda cmd, what=None: fetched.append(cmd)), \
                        mock.patch.object(Path, "mkdir", lambda *a, **k: None):
                    if mod is cd:
                        mod.fetch(Path("/nonexistent-catalogs"))
                    else:
                        mod.fetch(Path("/nonexistent-catalogs"), {"gitleaks"})
                self.assertTrue(fetched and all(c[3] == "fetch" for c in fetched))


class PublishReadTests(unittest.TestCase):
    """sort_format_watch._request: a read tries again after a 504 and a broken connection, a write does not."""

    def call(self, method, *failures, once=False):
        urlopen, sent = opener(*failures, body=b'[{"iid": 1}]')
        now = [1000.0]

        def sleep(s):
            now[0] += s
        with mock.patch.object(sfw.urllib.request, "urlopen", urlopen), mock.patch.object(sfw.time, "sleep", sleep), \
                mock.patch.object(sfw.time, "monotonic", lambda: now[0]), \
                mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": "test-token-not-real"}):
            try:
                got = sfw._request(method, "/issues?state=all", None if method == "GET" else {"x": 1},
                                   once=once)[0]
            except Exception as e:  # noqa: BLE001
                got = e
        return got, len(sent)

    def test_a_read_tries_again_after_a_504_and_a_broken_connection(self):
        for failure in (500, 504, urllib.error.URLError("refused"), ConnectionResetError("reset"), socket.timeout()):
            with self.subTest(failure=failure):
                self.assertEqual(self.call("GET", failure), ([{"iid": 1}], 2))

    def test_a_write_does_not_try_again_after_a_504_or_a_broken_connection(self):
        for failure in (504, urllib.error.URLError("refused"), ConnectionResetError("reset")):
            with self.subTest(failure=failure):
                got, sent = self.call("POST", failure)
                self.assertEqual((isinstance(got, Exception), sent), (True, 1))

    def test_a_single_send_request_is_never_sent_again(self):
        """#308: GitLab can make the issue and still answer 429; with once=True no answer sends it again."""
        self.assertEqual(self.call("POST", 429), ([{"iid": 1}], 2), "without once a 429 is waited out")
        for method in ("POST", "GET"):
            for failure in (429, 503, urllib.error.URLError("refused")):
                with self.subTest(method=method, failure=failure):
                    got, sent = self.call(method, failure, once=True)
                    self.assertEqual((isinstance(got, Exception), sent), (True, 1))
        self.assertEqual(self.call("POST", once=True), ([{"iid": 1}], 1))


if __name__ == "__main__":
    unittest.main()
