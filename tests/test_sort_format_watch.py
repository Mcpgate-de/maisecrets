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
                return [{"title": "format watch: veles kept needs a look"}] if "kept" in path else []
            return {"iid": 7}
        with mock.patch.object(sfw, "_api", api), redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.open_issues(rows), 1)
        posted = [d["title"] for m, _, d in calls if m == "POST"]
        self.assertEqual(posted, ["format watch: veles acme needs a look"])

    def test_publish_is_quiet_without_a_sorted_entry_and_red_when_it_opens_an_issue(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            self.assertEqual(sfw.publish(Path(tmp)), 0)
            Path(tmp, "sorted.json").write_text(json.dumps([{"source": "veles", "id": "acme", "change": "new",
                                                             "kind": "ask", "why": "a gap", "rules": []}]))
            with mock.patch.object(sfw, "open_mr"), mock.patch.object(sfw, "open_issues", return_value=1):
                self.assertEqual(sfw.publish(Path(tmp)), sfw.ASK)
            with mock.patch.object(sfw, "open_mr"), mock.patch.object(sfw, "open_issues", return_value=0):
                self.assertEqual(sfw.publish(Path(tmp)), 0)


class ReportTests(unittest.TestCase):
    def test_the_issue_names_the_rule_the_regex_and_the_draft(self):
        r = {"source": "trufflehog", "id": "acme", "change": "new", "kind": "ask", "why": "a gap",
             "rules": [dict(row(found=False), draft="trufflehog-acme  acme_(?:...)")]}
        body = sfw.issue_body(r)
        self.assertIn("pkg/detectors/acme", body)
        self.assertIn("acme_[a-z0-9]{32}", body)
        self.assertIn("trufflehog-acme  acme_(?:...)", body)
        self.assertEqual(sfw.issue_title(r), "format watch: trufflehog acme needs a look")


if __name__ == "__main__":
    unittest.main()
