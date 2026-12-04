"""scripts/sort_format_watch.py: the daily format watch sorts its entries and asks a person only where it must (#161).

Run: python3 -m unittest tests.test_sort_format_watch -v
No network and no catalog clone: the probe results here are synthetic, and no row holds an example value.
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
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

        def api(method, path, data=None):
            calls.append((method, path, data))
            if method == "GET":
                return [{"title": "format watch: veles kept needs a look (no fingerprint)"}] if "kept" in path else []
            return {"iid": 7}
        with mock.patch.object(sfw, "_api", api), redirect_stdout(io.StringIO()):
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

        def api(method, path, data=None):
            calls.append((method, path, data))
            if method == "GET" and "222222222222" not in path:
                return [{"title": "format watch: veles acme needs a look (111111111111)", "iid": 5}]
            return [] if method == "GET" else {"iid": 6}
        with mock.patch.object(sfw, "_api", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 0)
        self.assertFalse([c for c in calls if c[0] == "POST"], "no second issue")
        put = [c for c in calls if c[0] == "PUT"]
        self.assertEqual(put[0][1], "/issues/5")
        self.assertEqual(put[0][2]["title"], "format watch: veles acme needs a look (222222222222)")

    def test_a_closed_issue_of_an_entry_a_close_cannot_take_is_not_opened_again(self):
        rows = [{"source": "veles", "id": "acme", "change": "new", "kind": "ask",
                 "why": "the probe failed (HTTPError)", "rules": [], "fp": "eeeeeeeeeeee"}]

        def api(method, path, data=None):
            if method == "GET" and "state=closed" in path:
                return [{"title": "format watch: veles acme needs a look (eeeeeeeeeeee)"}]
            if method == "GET":
                return []
            raise AssertionError("no issue may open")
        with mock.patch.object(sfw, "_api", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 0)

    def test_many_entries_for_a_person_get_one_issue(self):
        rows = [{"source": "github", "id": f"acme_{i}", "change": "new", "kind": "ask", "why": "a name",
                 "rules": []} for i in range(sfw.MAX_ISSUES + 1)]
        posted = []

        def api(method, path, data=None):
            if method == "POST":
                posted.append(data["title"])
                return {"iid": 9}
            return []
        with mock.patch.object(sfw, "_api", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 1)
        self.assertEqual(posted, ["format watch: many entries need a look"])
        put = []

        def api2(method, path, data=None):
            if method == "PUT":
                put.append(path)
            return [{"title": "format watch: many entries need a look", "iid": 4}] if method == "GET" else {}
        more = rows + [dict(rows[0], id="acme_more")]
        with mock.patch.object(sfw, "_api", api2), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(more), 0, "a second day with another count opens no second issue")
        self.assertEqual(put, ["/issues/4"])

    def test_an_entry_whose_issue_a_person_closed_goes_into_the_snapshot(self):
        rows = [{"source": "veles", "id": "acme", "change": "new", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "aaaaaaaaaaaa"},
                {"source": "veles", "id": "open", "change": "new", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "dddddddddddd"},
                {"source": "veles", "id": "old", "change": "changed", "kind": "ask", "why": "a gap", "rules": [],
                 "fp": "cccccccccccc"},
                {"source": "veles", "id": "flaky", "change": "new", "kind": "ask",
                 "why": "the probe failed (HTTPError)", "rules": [], "fp": "eeeeeeeeeeee"}]

        def api(method, path, data=None):
            if "acme" in path and "aaaaaaaaaaaa" in path and "state=closed" in path:
                return [{"title": "format watch: veles acme needs a look (aaaaaaaaaaaa)"}]
            if "flaky" in path and "state=closed" in path:   # a probe that failed is no question a person decided
                return [{"title": "format watch: veles flaky needs a look (eeeeeeeeeeee)"}]
            if "old" in path and "state=closed" in path:   # an issue of an earlier version of the entry decides nothing
                return [{"title": "format watch: veles old needs a look (bbbbbbbbbbbb)"}]
            if "open" in path and "state=opened" in path:
                return [{"title": "format watch: veles open needs a look (dddddddddddd)"}]
            return []
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            docs = Path(tmp, "docs")
            docs.mkdir()
            docs.joinpath("format-watch.txt").write_text("[veles]\nold\n\n")
            docs.joinpath("format-watch-fp.txt").write_text("[veles]\nold\tbbbbbbbbbbbb\n\n")
            out = Path(tmp, "out")
            out.mkdir()
            out.joinpath("sorted.json").write_text(json.dumps(rows))
            seen = {}
            with mock.patch.object(sfw, "ROOT", Path(tmp)), mock.patch.object(sfw, "_api", api), \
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


if __name__ == "__main__":
    unittest.main()
