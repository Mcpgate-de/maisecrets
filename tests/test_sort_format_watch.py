"""scripts/sort_format_watch.py: the daily format watch sorts its entries and asks a person only where it must (#161).

Run: python3 -m unittest tests.test_sort_format_watch -v
No network and no catalog clone: the probe results here are synthetic, and no row holds an example value.
"""
from __future__ import annotations

import email.message
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sort_format_watch as sfw  # noqa: E402
import watch_formats as wf  # noqa: E402


def row(rule="r", examples=3, found=True, built=False, bare=None, draft=None):
    return {"rule": rule, "examples": examples, "bare": found if bare is None else bare, "found": found,
            "rx": "acme_[a-z0-9]{32}", "built": built, "draft": draft}


def kinds(rows):
    return {(r["source"], r["id"]): r["kind"] for r in rows}


def gitlab(issues, calls=None, writes=True, next_header=True):
    """A fake _request over a list of issues ({title, state, iid, labels}): a list request gives a page of them with
    GitLab's X-Next-Page (empty on the last page; no header with next_header=False), a title search (the form before
    #280) the issues of any label whose title holds the term; POST and PUT are recorded."""
    from urllib.parse import parse_qs, urlparse

    def request(method, path, data=None, deadline=None):
        if calls is not None:
            calls.append((method, path, data))
        if method == "GET" and path.startswith("/issues?"):
            q = parse_qs(urlparse(path).query)
            state = q.get("state", ["all"])[0]
            got = [i for i in issues if state == "all" or i["state"] == state]
            if "search" in q:
                return [i for i in got if q["search"][0] in i["title"]][:100], {}
            assert "labels" not in q, "the list holds the issues of any label"
            page, per = int(q.get("page", ["1"])[0]), int(q.get("per_page", ["20"])[0])
            more = len(got) > page * per
            return got[(page - 1) * per:page * per], ({"X-Next-Page": str(page + 1) if more else ""}
                                                       if next_header else {})
        if method == "GET":
            return [], {}
        if not writes:
            raise AssertionError("no issue may open or change")
        return ({"iid": 7} if method == "POST" else {}), {}
    return request


class SortTests(unittest.TestCase):
    def test_each_entry_gets_the_kind_its_probe_gives(self):
        items = [("github", "acme_api_key", "new"), ("nuclei", "acme", "new"),
                 ("betterleaks", "acme-main-only", "new"), ("betterleaks", "acme-key", "changed"),
                 ("trufflehog", "acme", "new"), ("noseyparker", "np.acme.1", "new"), ("gitleaks", "acme-gone", "new")]
        probed = {("betterleaks", "acme-key"): [row()], ("trufflehog", "acme"): [row(found=False)],
                  ("noseyparker", "np.acme.1"): [row(examples=0, found=False)]}
        rows = sfw.sort_entries(items, {"acme-key"}, probed)
        self.assertIn("GitHub publishes the name, not the pattern", rows[0]["why"])   # the issue says why
        got = kinds(rows)
        self.assertEqual(got, {
            ("github", "acme_api_key"): "ask",          # names only
            ("nuclei", "acme"): "ask",                  # no probe here
            ("betterleaks", "acme-main-only"): "renovate",
            ("betterleaks", "acme-key"): "found",
            ("trufflehog", "acme"): "ask",              # a gap
            ("noseyparker", "np.acme.1"): "ask",        # no example and no regex
            ("gitleaks", "acme-gone"): "ask",           # not in the clone
        })

    def test_a_vendored_betterleaks_rule_is_probed_not_left_to_renovate(self):
        items = [("betterleaks", "acme-key", "changed")]
        self.assertEqual(kinds(sfw.sort_entries(items, {"acme-key"}, {("betterleaks", "acme-key"):
                                                                       [row(found=False)]})),
                         {("betterleaks", "acme-key"): "ask"})

    def test_built_tokens_count_only_when_each_regex_is_found(self):
        items = [("veles", "acme", "new")]
        both = {("veles", "acme"): [row("acme#0.0", built=True), row("acme#0.1", built=True)]}
        one = {("veles", "acme"): [row("acme#0.0", built=True), row("acme#0.1", found=False, built=True)]}
        self.assertEqual(kinds(sfw.sort_entries(items, set(), both))[("veles", "acme")], "found")
        self.assertEqual(kinds(sfw.sort_entries(items, set(), one))[("veles", "acme")], "ask")

    def test_found_only_after_a_label_with_no_regex_to_judge_asks(self):
        items = [("trufflehog", "acme", "new")]
        no_rx = {("trufflehog", "acme"): [dict(row(bare=False), rx=None)]}
        rows = sfw.sort_entries(items, set(), no_rx)
        self.assertEqual(rows[0]["kind"], "ask")
        self.assertIn("no regex", rows[0]["why"])

    def test_found_only_after_a_label_asks_when_a_prefix_rule_could_find_it_alone(self):
        items = [("trufflehog", "acme", "new")]
        drafted = {("trufflehog", "acme"): [row(bare=False, draft="trufflehog-acme  acme_...")]}
        undrafted = {("trufflehog", "acme"): [row(bare=False)]}
        self.assertEqual(kinds(sfw.sort_entries(items, set(), drafted))[("trufflehog", "acme")], "ask")
        self.assertEqual(kinds(sfw.sort_entries(items, set(), undrafted))[("trufflehog", "acme")], "found")

    def test_one_catalog_example_found_is_enough(self):
        items = [("trufflehog", "acme", "new")]
        probed = {("trufflehog", "acme"): [row("acme"), row("acme/v2", found=False)]}
        self.assertEqual(kinds(sfw.sort_entries(items, set(), probed))[("trufflehog", "acme")], "found")

    def test_a_trufflehog_version_folder_belongs_to_its_detector(self):
        self.assertTrue(sfw.matches("trufflehog", "acme", "acme/v2"))
        self.assertFalse(sfw.matches("trufflehog", "acme", "acmecorp"))
        self.assertFalse(sfw.matches("gitleaks", "acme", "acme/v2"))

    def test_an_entry_new_and_changed_is_sorted_once(self):
        self.assertEqual(sfw.entries({"veles": ["a"]}, {"veles": ["a", "b"]}),
                         [("veles", "a", "new"), ("veles", "b", "changed")])


class MoreSortTests(unittest.TestCase):
    def test_a_regex_that_built_no_token_is_not_found(self):
        items = [("veles", "acme", "new")]
        probed = {("veles", "acme"): [row("acme#0", built=True), row("acme#1", examples=0, found=False, built=True)]}
        self.assertEqual(kinds(sfw.sort_entries(items, set(), probed))[("veles", "acme")], "ask")

    def test_a_probe_that_failed_is_asked(self):
        items = [("veles", "acme", "changed")]
        probed = {("veles", "acme"): [dict(row(examples=0, found=False), error="HTTPError")]}
        rows = sfw.sort_entries(items, set(), probed)
        self.assertEqual(rows[0]["kind"], "ask")
        self.assertIn("the probe failed (HTTPError)", rows[0]["why"])

    def test_a_changed_github_entry_asks_nothing_and_enters_the_snapshot(self):
        rows = sfw.sort_entries([("github", "acme_key", "changed"), ("github", "new_key", "new")], set(), {})
        self.assertEqual(kinds(rows), {("github", "acme_key"): "known", ("github", "new_key"): "ask"})
        snap, _ = sfw.snapshot_after("[github]\n\n", "", {"github": {"acme_key": "a" * 12, "new_key": "b" * 12}},
                                     rows)
        self.assertEqual(wf.load(snap)["github"], ["acme_key"])

    def test_two_unusual_ids_get_two_titles_and_a_line_break_stays_out_of_the_snapshot(self):
        a, b = sfw.issue_title({"source": "x", "id": "a b"}), sfw.issue_title({"source": "x", "id": "c d"})
        self.assertNotEqual(a, b)
        rows = [{"source": "veles", "id": "e\nf", "kind": "found"}]
        snap, _ = sfw.snapshot_after("[veles]\nold\n\n", "", {"veles": {"e\nf": "a" * 12}}, rows)
        self.assertEqual(wf.load(snap)["veles"], ["old"])
        self.assertFalse(sfw.decidable({"id": "[x]", "why": "a gap"}), "a close could not take it")
        body = sfw.issue_body({"source": "veles", "id": "[x]", "change": "new", "why": "a gap", "rules": []})
        self.assertIn("A closed issue does not take this entry", body)

    def test_an_id_with_other_characters_and_a_regex_stay_in_their_place(self):
        self.assertEqual(sfw.safe("acme/v2"), "acme/v2")
        self.assertEqual(sfw.safe("acme#0"), "acme#0", "a built rule keeps its name")
        self.assertNotIn("/close", sfw.issue_title({"source": "x", "id": "a\n/close"}))
        r = {"source": "trufflehog", "id": "acme", "change": "new", "kind": "ask", "why": "a gap",
             "rules": [dict(row(found=False), rx="a\n/label ~x\n```", rule="x\n/close")]}
        body = sfw.issue_body(r)
        self.assertNotIn("\n/label", body)
        self.assertNotIn("\n/close", body)
        self.assertIn("````", body)


class QuietDayTests(unittest.TestCase):
    def test_a_quiet_day_leaves_the_out_dir_for_ci(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                mock.patch.object(sfw.wf, "fetch_all", return_value={"veles": {}}), \
                mock.patch.object(sfw.wf, "diff_against_snapshot", return_value=({}, {})):
            out = Path(tmp, "format-watch")
            self.assertEqual(sfw.main(["--out", str(out)]), 0)
            self.assertTrue(out.is_dir(), "CI writes base.sha into it on every day")


class SnapshotTests(unittest.TestCase):
    """The snapshot takes an entry only when the probe settled it; an entry for a person stays news."""

    SNAP = "[veles]\nold\nmoved\n\n"
    FPS = "[veles]\nold\taaaaaaaaaaaa\nmoved\tbbbbbbbbbbbb\n\n"
    CURRENT = {"veles": {"old": "aaaaaaaaaaaa", "moved": "cccccccccccc", "found": "dddddddddddd",
                         "gap": "eeeeeeeeeeee", "renovated": "ffffffffffff"}}

    def rows(self, moved_kind):
        return [{"source": "veles", "id": "found", "kind": "found"}, {"source": "veles", "id": "gap", "kind": "ask"},
                {"source": "veles", "id": "renovated", "kind": "renovate"},
                {"source": "veles", "id": "moved", "kind": moved_kind}]

    def test_an_entry_for_a_person_never_enters_the_snapshot(self):
        snap, fps = sfw.snapshot_after(self.SNAP, self.FPS, self.CURRENT, self.rows("ask"))
        news, changed = wf.new_entries(wf.load(snap), self.CURRENT), wf.changed_entries(wf.load_fp(fps), self.CURRENT)
        self.assertEqual(news, {"veles": ["gap"]})            # the next run names the gap again
        self.assertEqual(changed, {"veles": ["moved"]})       # and the changed entry, with its old fingerprint
        self.assertIn("found", wf.load(snap)["veles"])
        self.assertIn("renovated", wf.load(snap)["veles"])

    def test_a_settled_change_takes_the_new_fingerprint(self):
        snap, fps = sfw.snapshot_after(self.SNAP, self.FPS, self.CURRENT, self.rows("found"))
        self.assertEqual(wf.changed_entries(wf.load_fp(fps), self.CURRENT), {})
        self.assertEqual(wf.new_entries(wf.load(snap), self.CURRENT), {"veles": ["gap"]})


class GoRegexTests(unittest.TestCase):
    def test_the_last_literal_of_each_compile_call_is_the_regex(self):
        src = ('var (\n\tkeyPat = regexp.MustCompile(detectors.PrefixRegex([]string{"acme"}) + '
               '`\\b(acme_[a-z0-9]{32})\\b`)\n\tidPat = regexp.MustCompile(`\\b([0-9]{8})\\b`)\n)\n')
        self.assertEqual(sfw.go_regexes(src), [r"\b(acme_[a-z0-9]{32})\b", r"\b([0-9]{8})\b"])

    def test_the_trivy_helpers_put_the_literal_into_a_group(self):
        src = '\t\tRegex: MustCompileWithoutWordPrefix(`?P<secret>acme_[0-9a-zA-Z]{36}`),\n'
        self.assertEqual(sfw.go_regexes(src), ["(?P<secret>acme_[0-9a-zA-Z]{36})"])

    def test_a_call_without_a_literal_regex_gives_none(self):
        src = ('var keyPat = regexp.MustCompile(common.EmailPattern)\n'
               'var other = regexp.MustCompile(detectors.PrefixRegex([]string{"docker"}) + common.EmailPattern)\n'
               'var mine = regexp.MustCompile(`\\b(acme_[a-z]{8})\\b`)\n')
        self.assertEqual(sfw.go_regexes(src), [r"\b(acme_[a-z]{8})\b"])

    def test_a_built_token_is_the_whole_match_or_the_secret_group(self):
        for rx, want in ((r"(?i)(CLOJARS_)[a-z0-9]{20}", r"\A(?i:clojars_)[a-z0-9]{20}\Z"),
                         (r"shp(ss|at)_[a-f0-9]{32}", r"\Ashp(ss|at)_[a-f0-9]{32}\Z"),
                         (r"key=(?P<secret>[a-z]{16})", r"\A[a-z]{16}\Z")):
            ex = sfw.built_examples(rx, "acme")
            self.assertTrue(ex, rx)
            for e in ex:
                self.assertRegex(e["secret"], want)

    def test_catalog_examples_get_the_go_regex_that_matches_each(self):
        ex = [{"text": "x", "secret": "acme_" + "a" * 32}, {"text": "y", "secret": "acme_" + "b" * 32}]
        rules = [{"rule": "acme", "pos": ex, "rx": None}, {"rule": "kept", "pos": ex, "rx": "given"}]
        sfw.attach_go_regex(rules, [r"\b([0-9]{8})\b", r"\b(acme_[a-z]{32})\b"])
        self.assertEqual(rules[0]["rx"], r"\b(acme_[a-z]{32})\b")
        self.assertEqual(rules[1]["rx"], "given")
        part = [{"rule": "acme", "pos": ex, "rx": None}]
        sfw.attach_go_regex(part, [r"([a-z]{32})", r"\b(acme_[a-z]{32})\b"])
        self.assertEqual(part[0]["rx"], r"\b(acme_[a-z]{32})\b", "a regex that reports a part is not the regex")
        none = [{"rule": "acme", "pos": ex, "rx": None}]
        sfw.attach_go_regex(none, [r"\b([0-9]{8})\b"])
        self.assertIsNone(none[0]["rx"], "a regex that misses an example is not the entry's regex")

    def test_a_built_token_is_the_part_the_regex_reports(self):
        ex = sfw.built_examples(r"\b(acme_[a-z0-9]{32})\b", "acme")
        self.assertTrue(ex)
        for e in ex:
            self.assertRegex(e["secret"], r"\Aacme_[a-z0-9]{32}\Z")


class PublishTests(unittest.TestCase):
    """The second job: one issue per entry for a person, once; red only on the day it opens one."""

    def test_an_issue_opens_once_and_only_for_an_entry_for_a_person(self):
        rows = [{"source": "veles", "id": "acme", "change": "new", "kind": "ask", "why": "a gap", "rules": []},
                {"source": "veles", "id": "kept", "change": "new", "kind": "ask", "why": "a gap", "rules": []},
                {"source": "veles", "id": "fine", "change": "new", "kind": "found", "why": "found", "rules": []}]
        calls = []
        api = gitlab([{"title": "format watch: veles kept needs a look (no fingerprint)", "state": "opened",
                       "iid": 1}], calls)
        with mock.patch.object(sfw, "_request", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 1)
        posted = [d["title"] for m, _, d in calls if m == "POST"]
        self.assertEqual(posted, ["format watch: veles acme needs a look (no fingerprint)"])

    def test_publish_is_quiet_without_a_sorted_entry_and_red_when_it_opens_an_issue(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                mock.patch.object(sfw, "ROOT", Path(tmp)):
            self.assertEqual(sfw.publish(Path(tmp)), 0)
            Path(tmp, "sorted.json").write_text(json.dumps([{"source": "veles", "id": "acme", "change": "new",
                                                             "kind": "ask", "why": "a gap", "rules": []}]))
            quiet = mock.patch.object(sfw, "decided", return_value=[])
            with quiet, mock.patch.object(sfw, "open_mr", return_value=True), \
                    mock.patch.object(sfw, "open_issues", return_value=1):
                self.assertEqual(sfw.publish(Path(tmp)), sfw.ASK)
            with quiet, mock.patch.object(sfw, "open_mr", return_value=True), \
                    mock.patch.object(sfw, "open_issues", return_value=0):
                self.assertEqual(sfw.publish(Path(tmp)), 0)
            with quiet, mock.patch.object(sfw, "open_mr", return_value=False), \
                    mock.patch.object(sfw, "open_issues", return_value=0):
                self.assertEqual(sfw.publish(Path(tmp)), 1, "a merge request that cannot merge turns it red")

    def test_an_open_issue_of_an_earlier_version_is_updated_not_doubled(self):
        rows = [{"source": "veles", "id": "acme", "change": "changed", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "222222222222"}]
        calls = []
        api = gitlab([{"title": "format watch: veles acme needs a look (111111111111)", "state": "opened", "iid": 5}],
                     calls)
        with mock.patch.object(sfw, "_request", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 0)
        self.assertFalse([c for c in calls if c[0] == "POST"], "no second issue")
        put = [c for c in calls if c[0] == "PUT"]
        self.assertEqual(put[0][1], "/issues/5")
        self.assertEqual(put[0][2]["title"], "format watch: veles acme needs a look (222222222222)")

    def test_a_closed_issue_of_an_entry_a_close_cannot_take_is_not_opened_again(self):
        rows = [{"source": "veles", "id": "acme", "change": "new", "kind": "ask",
                 "why": "the probe failed (HTTPError)", "rules": [], "fp": "eeeeeeeeeeee"}]
        api = gitlab([{"title": "format watch: veles acme needs a look (eeeeeeeeeeee)", "state": "closed", "iid": 2}],
                     writes=False)
        with mock.patch.object(sfw, "_request", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 0)

    def test_many_entries_for_a_person_get_one_issue(self):
        rows = [{"source": "github", "id": f"acme_{i}", "change": "new", "kind": "ask", "why": "a name",
                 "rules": []} for i in range(sfw.MAX_ISSUES + 1)]
        calls = []
        with mock.patch.object(sfw, "_request", gitlab([], calls)), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 1)
        self.assertEqual([d["title"] for m, _, d in calls if m == "POST"], ["format watch: many entries need a look"])
        self.assertEqual([d["labels"] for m, _, d in calls if m == "POST"], [sfw.LABEL], "a later run must find it")
        calls = []
        more = rows + [dict(rows[0], id="acme_more")]
        api2 = gitlab([{"title": "format watch: many entries need a look", "state": "opened", "iid": 4}], calls)
        with mock.patch.object(sfw, "_request", api2), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(more), 0, "a second day with another count opens no second issue")
        self.assertEqual([p for m, p, _ in calls if m == "PUT"], ["/issues/4"])

    def test_an_entry_whose_issue_a_person_closed_goes_into_the_snapshot(self):
        rows = [{"source": "veles", "id": "acme", "change": "new", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "aaaaaaaaaaaa"},
                {"source": "veles", "id": "open", "change": "new", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "dddddddddddd"},
                {"source": "veles", "id": "old", "change": "changed", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "cccccccccccc"},
                {"source": "veles", "id": "flaky", "change": "new", "kind": "ask",
                 "why": "the probe failed (HTTPError)", "rules": [], "fp": "eeeeeeeeeeee"}]
        api = gitlab([{"title": "format watch: veles acme needs a look (aaaaaaaaaaaa)", "state": "closed", "iid": 1},
                      # a probe that failed is no question a person decided
                      {"title": "format watch: veles flaky needs a look (eeeeeeeeeeee)", "state": "closed", "iid": 2},
                      # an issue of an earlier version of the entry decides nothing
                      {"title": "format watch: veles old needs a look (bbbbbbbbbbbb)", "state": "closed", "iid": 3},
                      {"title": "format watch: veles open needs a look (dddddddddddd)", "state": "opened", "iid": 4}])
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            docs = Path(tmp, "docs")
            docs.mkdir()
            docs.joinpath("format-watch.txt").write_text("[veles]\nold\n\n")
            docs.joinpath("format-watch-fp.txt").write_text("[veles]\nold\tbbbbbbbbbbbb\n\n")
            out = Path(tmp, "out")
            out.mkdir()
            out.joinpath("sorted.json").write_text(json.dumps(rows))
            seen = {}
            with mock.patch.object(sfw, "ROOT", Path(tmp)), mock.patch.object(sfw, "_request", api), \
                    mock.patch.object(sfw, "open_issues", return_value=0), \
                    mock.patch.object(sfw, "open_mr", side_effect=lambda r: seen.update(rows=r) or True):
                self.assertEqual(sfw.publish(out), 0)
            self.assertEqual(wf.load(docs.joinpath("format-watch.txt").read_text())["veles"], ["acme", "old"])
            self.assertEqual(wf.load_fp(docs.joinpath("format-watch-fp.txt").read_text())["veles"]["acme"],
                             "aaaaaaaaaaaa")
            self.assertEqual({r["id"]: r["kind"] for r in seen["rows"]},
                             {"acme": "known", "open": "ask", "old": "ask", "flaky": "ask"})
            self.assertEqual(wf.load_fp(docs.joinpath("format-watch-fp.txt").read_text())["veles"]["old"],
                             "bbbbbbbbbbbb", "a closed issue of the old version takes no later change")

    def test_publish_takes_no_snapshot_that_is_a_link_or_no_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                mock.patch.object(sfw, "ROOT", Path(tmp)):   # a broken check writes into the temp dir, not docs/
            Path(tmp, "docs").mkdir()
            Path(tmp, "sorted.json").write_text(json.dumps([{"source": "veles", "id": "a", "change": "new",
                                                             "kind": "found", "why": "found", "rules": []}]))
            target = Path(tmp, "elsewhere")
            target.write_text("[veles]\na\n\n")   # a snapshot that parses: only the link refuses it
            Path(tmp, "format-watch.txt").symlink_to(target)
            with mock.patch.object(sfw, "open_mr") as mr:
                self.assertEqual(sfw.publish(Path(tmp)), 1)
                mr.assert_not_called()
            Path(tmp, "format-watch.txt").unlink()
            Path(tmp, "format-watch.txt").write_text("not a snapshot\n")
            with mock.patch.object(sfw, "open_mr") as mr:
                self.assertEqual(sfw.publish(Path(tmp)), 1)
                mr.assert_not_called()

    def test_a_failed_push_prints_no_token_and_turns_red(self):
        token = "test-token-for-the-push"
        calls = []

        def run(cmd, **kw):
            calls.append((cmd, kw))
            if "status" in cmd:
                return mock.Mock(stdout=" M docs/format-watch.txt\n", returncode=0)
            return mock.Mock(returncode=128 if "push" in cmd else 0, stdout="", stderr="")
        rows = [{"source": "veles", "id": "a", "change": "new", "kind": "found", "why": "found", "rules": []}]
        out = io.StringIO()
        with mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": token, "GIT_CONFIG_COUNT": "1",
                                              "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}), \
                mock.patch.object(sfw.subprocess, "run", run), mock.patch.object(sfw, "_api", return_value=[]), \
                redirect_stdout(out):
            self.assertFalse(sfw.open_mr(rows))
        push = next(c for c in calls if "push" in c[0])
        self.assertFalse(any(token in part for part in push[0]), "the token is not on the command line")
        env = push[1]["env"]
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "safe.directory", "the runner's own entry stays")
        n = int(env["GIT_CONFIG_COUNT"]) - 1
        self.assertEqual(env[f"GIT_CONFIG_KEY_{n}"], "http.extraHeader")
        import base64
        self.assertEqual(base64.b64decode(env[f"GIT_CONFIG_VALUE_{n}"].split("Basic ", 1)[1]).decode(),
                         f"oauth2:{token}", "the header carries the token")
        self.assertNotIn(token, out.getvalue())

    def test_an_earlier_merge_request_still_open_turns_red(self):
        def run(cmd, **kw):
            return mock.Mock(stdout=" M docs/format-watch.txt\n", returncode=0)
        with mock.patch.object(sfw.subprocess, "run", run), redirect_stdout(io.StringIO()), \
                mock.patch.object(sfw, "_api", return_value=[{"iid": 3, "source_branch": "chore/format-watch-x"}]):
            self.assertFalse(sfw.open_mr([]))


class ReportTests(unittest.TestCase):
    def test_the_issue_names_the_rule_the_regex_and_the_draft(self):
        r = {"source": "trufflehog", "id": "acme", "change": "new", "kind": "ask", "why": "a gap",
             "rules": [dict(row(found=False), draft="trufflehog-acme  acme_(?:...)")]}
        body = sfw.issue_body(r)
        self.assertIn("pkg/detectors/acme", body)
        self.assertIn("acme_[a-z0-9]{32}", body)
        self.assertIn("trufflehog-acme  acme_(?:...)", body)
        self.assertEqual(sfw.issue_title(r), "format watch: trufflehog acme needs a look (no fingerprint)")
        self.assertEqual(sfw.issue_title(dict(r, fp="abcdef012345")),
                         "format watch: trufflehog acme needs a look (abcdef012345)")


def ask_row(i, fp="aaaaaaaaaaaa", why="a gap"):
    return {"source": "veles", "id": f"acme{i}", "change": "new", "kind": "ask", "why": why, "rules": [], "fp": fp}


class Before280:
    """The matching of the watch before #280 (844865db), frozen: a title search per question. The reference that the
    one list read must decide as."""

    def __init__(self, api):
        self._api = api

    def _issues(self, title, state):
        found = self._api("GET", f"/issues?state={state}&in=title&per_page=100&search=" + urllib.parse.quote(title))
        return [i for i in found or [] if i["title"] == title]

    def decided(self, rows):
        return [r for r in rows if r["kind"] == "ask" and r.get("fp") and sfw.decidable(r)
                and not self._issues(sfw.issue_title(r), "opened") and self._issues(sfw.issue_title(r), "closed")]

    def open_issues(self, rows):
        _api, _issues = self._api, self._issues
        ask = [r for r in rows if r["kind"] == "ask"]
        if len(ask) > sfw.MAX_ISSUES:
            title = "format watch: many entries need a look"
            body = ["The format watch could not settle these entries; most likely an upstream list was regenerated. "
                    "Look at the list, then take the entries with `python3 scripts/watch_formats.py update` or open "
                    "an issue for the ones that need a rule.", ""]
            body += [f"- {r['source']} `{sfw.safe(r['id'])}` ({r['change']}): {r['why']}" for r in ask]
            kept = _issues(title, "opened")
            if kept:
                _api("PUT", f"/issues/{kept[0]['iid']}", {"description": "\n".join(body) + "\n"})
                return 0
            _api("POST", "/issues", {"title": title, "description": "\n".join(body) + "\n", "labels": "format-watch"})
            return 1
        opened = 0
        for row in ask:
            title = sfw.issue_title(row)
            if _issues(title, "opened"):
                continue
            if not sfw.decidable(row) and _issues(title, "closed"):
                continue
            stem = title.rsplit(" (", 1)[0]
            older = [i for i in _api("GET", "/issues?state=opened&in=title&per_page=100&search="
                                     + urllib.parse.quote(stem)) or [] if i["title"].rsplit(" (", 1)[0] == stem]
            if older:
                _api("PUT", f"/issues/{older[0]['iid']}", {"title": title, "description": sfw.issue_body(row)})
                continue
            _api("POST", "/issues", {"title": title, "description": sfw.issue_body(row), "labels": "format-watch"})
            opened += 1
        return opened


def answers(*codes, retry_after="2", sent=None):
    """A fake urlopen: an HTTPError for each code given, then a JSON answer; each request goes into `sent`."""
    todo = list(codes)

    class Answer(io.BytesIO):
        headers = {"X-Next-Page": ""}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout=None):
        sent.append(req)
        if todo:
            head = email.message.Message()
            if retry_after is not None:
                head["Retry-After"] = retry_after
            raise urllib.error.HTTPError(req.full_url, todo.pop(0), "busy", head, io.BytesIO(b""))
        return Answer(b'[{"iid": 1}]')
    return urlopen


class Clock:
    """time.monotonic and time.sleep of a test: a sleep moves the clock."""

    def __init__(self):
        self.now, self.sleeps = 1000.0, []

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s


def labelled(title, state, iid, label=True):
    return {"title": title, "state": state, "iid": iid, "labels": [sfw.LABEL] if label else []}


class IssueReadTests(unittest.TestCase):
    """#280: the watch reads its issues once per step, not with a search per row, and waits out a rate limit within
    one bound."""

    def steps(self, rows, issues, new=True, threshold=None):
        """decided() and then open_issues() on the rows not decided, as publish() runs them: (the requests, the
        decided ids, the number opened)."""
        calls = []
        fake = gitlab(issues, calls)
        with mock.patch.object(sfw, "MAX_ISSUES", threshold or sfw.MAX_ISSUES), redirect_stdout(io.StringIO()):
            if new:
                with mock.patch.object(sfw, "_request", fake):
                    took = sfw.decided(rows, sfw.Issues())
                    opened = sfw.open_issues([r for r in rows if r not in took], sfw.Issues())
            else:
                old = Before280(lambda m, p, d=None: fake(m, p, d)[0])
                took = old.decided(rows)
                opened = old.open_issues([r for r in rows if r not in took])
        return calls, [r["id"] for r in took], opened

    def test_the_requests_do_not_grow_with_the_rows(self):
        # 250 issues of earlier runs: three list pages per step, whether 5 or 200 rows ask
        issues = [labelled(f"format watch: veles old{i} needs a look (bbbbbbbbbbbb)", "closed", i) for i in range(250)]
        for threshold, name in ((None, "production"), (10 ** 6, "one issue per row")):
            gets = {}
            for n in (5, 200):
                calls, _, opened = self.steps([ask_row(i) for i in range(n)], issues, threshold=threshold)
                gets[n] = sum(1 for c in calls if c[0] == "GET")
            with self.subTest(name):
                self.assertEqual(gets, {5: 6, 200: 6})

    def test_an_issue_the_run_opened_is_seen_by_a_later_row(self):
        calls, _, opened = self.steps([ask_row(1), ask_row(1)], [])
        self.assertEqual((opened, sum(1 for c in calls if c[0] == "POST")), (1, 1), "the same entry twice: one issue")
        older = sfw.issue_title(ask_row(1)).replace("aaaaaaaaaaaa", "bbbbbbbbbbbb")
        calls, _, opened = self.steps([ask_row(1), ask_row(1)], [labelled(older, "opened", 5)])
        self.assertEqual((opened, [c[1] for c in calls if c[0] != "GET"]), (0, ["/issues/5"]),
                         "a renamed issue is the entry's issue for the next row")

    def test_the_decisions_and_writes_are_those_of_the_search_per_row(self):
        title = sfw.issue_title(ask_row(1))
        other = title.replace("aaaaaaaaaaaa", "bbbbbbbbbbbb")
        third = title.replace("aaaaaaaaaaaa", "cccccccccccc")
        failed = ask_row(1, why="the probe failed (HTTPError)")
        many = "format watch: many entries need a look"
        cases = {
            "none": ([], [ask_row(1)]),
            "open": ([("opened", title, True)], [ask_row(1)]),
            "closed": ([("closed", title, True)], [ask_row(1)]),
            "open and closed": ([("opened", title, True), ("closed", title, True)], [ask_row(1)]),
            "closed, of another fingerprint": ([("closed", other, True)], [ask_row(1)]),
            "open, of another fingerprint": ([("opened", other, True)], [ask_row(1)]),
            "open, of two other fingerprints": ([("opened", other, True), ("opened", third, True)], [ask_row(1)]),
            "closed and open of other fingerprints": ([("closed", title, True), ("opened", other, True)],
                                                      [ask_row(1)]),
            "unlabelled open": ([("opened", title, False)], [ask_row(1)]),
            "unlabelled closed": ([("closed", title, False)], [ask_row(1)]),
            "unlabelled closed, failed probe": ([("closed", title, False)], [failed]),
            "unlabelled open, of another fingerprint": ([("opened", other, False)], [ask_row(1)]),
            "unlabelled open list of many": ([("opened", many, False)], [ask_row(i) for i in range(8)]),
            "closed list of many": ([("closed", many, True)], [ask_row(i) for i in range(8)]),
            "closed, failed probe": ([("closed", title, True)], [failed]),
        }
        for name, (have, rows) in cases.items():
            issues = [labelled(t, st, 10 + i, lab) for i, (st, t, lab) in enumerate(have)]
            with self.subTest(name):
                new = self.steps(rows, [dict(i) for i in issues])
                old = self.steps(rows, [dict(i) for i in issues], new=False)
                self.assertEqual(new[1:], old[1:])
                self.assertEqual([c for c in new[0] if c[0] != "GET"], [c for c in old[0] if c[0] != "GET"])

    def pages(self, n, next_header=True, repeat=False):
        calls = []
        fake = gitlab([labelled(f"t{i}", "opened", i) for i in range(n)], calls, next_header=next_header)
        if repeat:
            def fake(method, path, data=None, deadline=None, inner=fake):
                if len(calls) > 20:
                    raise AssertionError("the list did not stop")
                return inner(method, path, data, deadline)[0], {"X-Next-Page": "1"}
        with mock.patch.object(sfw, "_request", fake):
            got = sfw.Issues().all()
        return len(got), sum(1 for c in calls if c[0] == "GET")

    def test_the_list_follows_the_next_page_header(self):
        self.assertEqual([self.pages(n) for n in (0, 99, 100, 101, 200, 250)],
                         [(0, 1), (99, 1), (100, 1), (101, 2), (200, 2), (250, 3)])
        # without the header a full page may have a successor: one more request, an empty page
        self.assertEqual([self.pages(n, next_header=False) for n in (99, 100, 200)], [(99, 1), (100, 2), (200, 3)])

    def test_a_short_page_with_a_successor_and_an_empty_last_page_are_read(self):
        pages = {1: ([labelled("a", "opened", 1)] * 50, "2"), 2: ([labelled("b", "opened", 2)] * 50, "3"),
                 3: ([], "")}
        asked = []

        def fake(method, path, data=None, deadline=None):
            page = int(path.rsplit("page=", 1)[1])
            asked.append(page)
            body, nxt = pages[page]
            return body, {"X-Next-Page": nxt}
        with mock.patch.object(sfw, "_request", fake):
            self.assertEqual(len(sfw.Issues().all()), 100)
        self.assertEqual(asked, [1, 2, 3])

    def test_a_next_page_that_is_no_number_ends_the_list(self):
        for nxt in ("x", "\u00b2", "-1", "2.0"):
            with self.subTest(nxt=nxt), mock.patch.object(
                    sfw, "_request", lambda *a, **k: ([labelled("a", "opened", 1)] * 100, {"X-Next-Page": nxt})):
                self.assertEqual(len(sfw.Issues().all()), 100)

    def test_a_list_that_repeats_a_page_fails(self):
        with self.assertRaises(RuntimeError):
            self.pages(150, repeat=True)

    def call(self, method, codes, retry_after="2", deadline=None, clock=None):
        self.sent, clock = [], clock or Clock()
        with mock.patch.object(sfw.urllib.request, "urlopen", answers(*codes, retry_after=retry_after,
                                                                      sent=self.sent)), \
                mock.patch.object(sfw.time, "sleep", clock.sleep), \
                mock.patch.object(sfw.time, "monotonic", clock.monotonic), \
                mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": "test-token-not-real"}):
            got = sfw._api(method, "/issues?state=all", {"x": 1} if method != "GET" else None, deadline=deadline)
        return got, clock.sleeps

    def test_a_rate_limit_is_waited_out(self):
        got, sleeps = self.call("GET", [429])
        self.assertEqual((got, sleeps, len(self.sent)), ([{"iid": 1}], [2], 2))
        got, sleeps = self.call("GET", [503, 502], retry_after=None)
        self.assertEqual((got, sleeps), ([{"iid": 1}], [5, 10]))
        got, sleeps = self.call("POST", [429])
        self.assertEqual((got, len(self.sent)), ([{"iid": 1}], 2), "a write that the limit refused is sent again")

    def test_a_retry_after_that_is_no_number_of_seconds_falls_back(self):
        # a date in the past asks for no wait; a date with no zone (-0000) is no date to wait for
        for given, wait in (("NaN", 5), ("-3", 5), ("soon", 5), ("1e3", 5), ("Wed, 21 Oct 2026 07:28:00 GMT", 0),
                            ("Wed, 21 Oct 2026 07:28:00 -0000", 5), ("0", 0), ("7", 7), (" 9 ", 9), ("inf", 5)):
            with self.subTest(given=given):
                self.assertEqual(self.call("GET", [429], retry_after=given)[1], [wait])

    def test_a_retry_after_past_the_waits_left_fails_at_once(self):
        for given in ("121", "99999999"):
            with self.subTest(given=given), self.assertRaises(urllib.error.HTTPError):
                self.call("GET", [429], retry_after=given)
            self.assertEqual(len(self.sent), 1, "no early try: it would meet the same limit")

    def test_a_lasting_rate_limit_fails_within_its_bound(self):
        for retry_after, tries in (("2", sfw.TRIES), ("60", 3)):
            with self.subTest(retry_after=retry_after), self.assertRaises(urllib.error.HTTPError) as cm:
                self.call("GET", [429] * 10, retry_after=retry_after)
            self.assertEqual(cm.exception.code, 429)
            self.assertEqual(len(self.sent), tries)
        with self.assertRaises(urllib.error.HTTPError):   # no wait past the caller's deadline
            self.call("GET", [429] * 10, retry_after="30", deadline=1000.0 + 45)
        self.assertEqual(len(self.sent), 2)

    def test_other_errors_and_a_busy_write_fail_at_once(self):
        for method, code in (("GET", 404), ("POST", 503), ("PUT", 502)):
            with self.subTest(method=method, code=code), self.assertRaises(urllib.error.HTTPError):
                self.call(method, [code])
            self.assertEqual(len(self.sent), 1, "no second try: the server may have made the issue")

    def merge(self, *codes, retry_after="60"):
        """open_mr's merge step after the push, with the PUT answering `codes` and then 200: (result, clock, PUTs)."""
        clock, self.sent = Clock(), []
        urlopen = answers(*codes, retry_after=retry_after, sent=self.sent)

        def run(cmd, **kw):
            return mock.Mock(returncode=0, stdout=" M docs/format-watch.txt\n" if "status" in cmd else "")
        api = sfw._api

        def fake_api(method, path, data=None, deadline=None):
            if method == "GET":
                return []
            if method == "POST":
                return {"iid": 3}
            return api(method, path, data, deadline)
        with mock.patch.object(sfw.subprocess, "run", run), mock.patch.object(sfw, "_api", fake_api), \
                mock.patch.object(sfw.urllib.request, "urlopen", urlopen), \
                mock.patch.object(sfw.time, "sleep", clock.sleep), \
                mock.patch.object(sfw.time, "monotonic", clock.monotonic), \
                mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": "test-token-not-real"}), \
                redirect_stdout(io.StringIO()):
            try:
                result = sfw.open_mr([])
            except urllib.error.HTTPError as e:
                result = e.code
        return result, clock, len(self.sent)

    def test_the_merge_step_has_one_deadline(self):
        result, clock, puts = self.merge(*[405] * 100)
        self.assertEqual(result, False)
        self.assertLessEqual(sum(clock.sleeps), sfw.MERGE_WINDOW)
        self.assertEqual((len(clock.sleeps), puts), (sfw.MERGE_WINDOW // 10, sfw.MERGE_WINDOW // 10 + 1))
        result, clock, puts = self.merge(405, 422)
        self.assertEqual((result, clock.sleeps, puts), (True, [10, 10], 3), "a pipeline that comes is waited for")
        result, clock, puts = self.merge(*[429] * 100)
        self.assertEqual(result, False, "a rate limit that outlasts the waits stops trying, not a new round of waits")
        self.assertLessEqual(sum(clock.sleeps), sfw.WAIT_TOTAL)
        self.assertLessEqual(puts, sfw.TRIES)
        result, clock, puts = self.merge(502, 503)
        self.assertEqual((result, clock.sleeps, puts), (True, [10, 10], 3), "the same PUT again after a busy server")
        result, clock, puts = self.merge(500, 504)
        self.assertEqual((result, clock.sleeps, puts), (True, [10, 10], 3), "a 500 and a 504 are a busy server too")
        for code in (401, 403, 404, 406, 409):
            with self.subTest(code=code):
                result, clock, puts = self.merge(code)
                self.assertEqual((result, clock.sleeps, puts), (False, [], 1), "waiting changes nothing")

    def test_the_merge_step_ends_at_the_deadline_of_publish(self):
        clock = Clock()
        with mock.patch.object(sfw, "_deadline", clock.now + 35):
            self.sent = []
            result, clock, puts = self.merge(*[405] * 100)
        self.assertEqual((result, clock.sleeps), (False, [10, 10, 10]))

    def test_an_endless_list_stops_at_the_page_cap(self):
        calls = []

        def fake(method, path, data=None, deadline=None):
            calls.append(path)
            if len(calls) > sfw.PAGES + 5:
                raise AssertionError("the list did not stop at its cap")
            page = int(path.rsplit("page=", 1)[1])
            return [labelled(f"t{page}", "opened", page)] * 100, {"X-Next-Page": str(page + 1)}
        with mock.patch.object(sfw, "_request", fake), self.assertRaises(RuntimeError):
            sfw.Issues().all()
        self.assertEqual(len(calls), sfw.PAGES)

    def test_no_request_waits_past_the_deadline_of_publish(self):
        for retry_after, sleeps in (("60", []), ("10", [10, 10])):
            clock = Clock()
            with self.subTest(retry_after=retry_after), mock.patch.object(sfw, "_deadline", clock.now + 25), \
                    self.assertRaises(urllib.error.HTTPError):
                self.call("GET", [429] * 10, retry_after=retry_after, clock=clock)
            self.assertEqual(clock.sleeps, sleeps)

    def publish(self, merge_code):
        """publish() of one ask row whose snapshot changed, with the merge PUT answering `merge_code` each time:
        (exit code, the GET paths, the issues it opened)."""
        calls, clock = [], Clock()

        def fake(method, path, data=None, deadline=None):
            calls.append((method, path))
            if method == "GET":
                return [], {"X-Next-Page": ""}
            if method == "PUT" and "/merge" in path:
                raise urllib.error.HTTPError(path, merge_code, "busy", email.message.Message(), io.BytesIO(b""))
            return {"iid": 3}, {}

        def run(cmd, **kw):
            return mock.Mock(returncode=0, stdout=" M docs/format-watch.txt\n" if "status" in cmd else "")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "docs").mkdir()
            Path(tmp, "docs", "format-watch.txt").write_text("")
            Path(tmp, "docs", "format-watch-fp.txt").write_text("")
            Path(tmp, "sorted.json").write_text(json.dumps([ask_row(1)]))
            with mock.patch.object(sfw, "ROOT", Path(tmp)), mock.patch.object(sfw, "_request", fake), \
                    mock.patch.object(sfw.subprocess, "run", run), mock.patch.object(sfw.time, "sleep", clock.sleep), \
                    mock.patch.object(sfw.time, "monotonic", clock.monotonic), redirect_stdout(io.StringIO()), \
                    mock.patch.dict(sfw.os.environ, {"FORMAT_WATCH_TOKEN": "test-token-not-real"}):
                code = sfw.publish(Path(tmp))
        issues = [p for m, p in calls if m == "POST" and p == "/issues"]
        return code, [p for m, p in calls if m == "GET"], issues

    def test_a_merge_step_that_gives_up_still_opens_the_issues(self):
        for merge_code in (429, 405):
            with self.subTest(merge_code=merge_code):
                code, _, issues = self.publish(merge_code)
                self.assertEqual((code, len(issues)), (1, 1), "red as before, and the issue of the entry opens")

    def test_publish_reads_the_issue_list_again_before_it_opens_issues(self):
        _, gets, _ = self.publish(405)
        self.assertEqual([g for g in gets if g.startswith("/issues?")],
                         ["/issues?state=all&per_page=100&page=1"] * 2)


if __name__ == "__main__":
    unittest.main()
