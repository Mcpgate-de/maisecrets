"""Benchmark V1 (docs/BENCHMARK-V1.md): the case format, the marks of the bank and the span metric."""
from __future__ import annotations

import collections
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp home, also for the git commands of the checkout test

from bench import cases, score  # noqa: E402


def case(text, spans, **kw):
    return {"id": "t", "text": text, "channel": "tool", "context": "prose", "spans": spans, "split": "dev",
            "source": {"name": "test"}, **kw}


class MarkTests(unittest.TestCase):
    def test_the_marks_give_the_offsets_and_leave_the_text(self):
        text, spans = cases.unmark("key: «ab§cd» and «x»")
        self.assertEqual(text, "key: abcd and x")
        self.assertEqual([text[s:e] for s, e in spans], ["abcd", "x"])

    def test_a_broken_mark_is_an_error(self):
        for raw in ("«a", "a»", "««a»»"):
            with self.subTest(raw=raw), self.assertRaises(cases.CaseError):
                cases.unmark(raw)

    def test_a_bank_case_needs_one_class_per_mark(self):
        with self.assertRaises(cases.CaseError):
            cases.bank_case(case("«a» «b»", [{"class": "pii.email"}]), "x")
        with self.assertRaises(cases.CaseError):
            cases.bank_case(case("«a»", [{"class": "pii.unknown"}]), "x")
        c = cases.bank_case(case("mail «a@b»", [{"class": "pii.email"}]), "x")
        self.assertEqual(c["spans"][0]["start"], 5)

    def test_the_split_of_a_record_is_fixed_and_about_60_20_20(self):
        # golden values: a rewrite that moves records between splits fails here, not only one that breaks 60/20/20
        golden = {("nemotron", "us:1"): "dev", ("bank", "x"): "holdout", ("catalogs", "np.aws.1"): "dev",
                  ("gretel", "test:7"): "val", ("piilo", "42"): "dev"}
        self.assertEqual({k: cases.split_of(*k) for k in golden}, golden)
        counts = {s: 0 for s in cases.SPLITS}
        for i in range(10000):
            counts[cases.split_of("src", str(i))] += 1
        self.assertTrue(5700 < counts["dev"] < 6300 and 1700 < counts["val"] < 2300, counts)

    def test_the_bank_files_load(self):
        bank = ROOT / "bench" / "bank"
        loaded = cases.load_bank(bank)
        self.assertGreater(len(loaded), 0)
        for c in loaded:
            self.assertNotIn(cases.SPLIT_MARK, c["text"])
            self.assertNotIn(cases.OPEN, c["text"])
            self.assertNotIn(cases.CLOSE, c["text"])

    def test_the_bank_files_are_what_the_templates_give(self):
        sys.path.insert(0, str(ROOT / "bench" / "bank"))
        import make_bank
        built = make_bank.build()
        on_disk = {p.relative_to(ROOT / "bench" / "bank").as_posix(): p.read_text(encoding="utf-8")
                   for p in sorted((ROOT / "bench" / "bank").rglob("*.jsonl"))}
        self.assertEqual(sorted(built), sorted(on_disk))
        for name in built:
            with self.subTest(name=name):
                self.assertEqual(built[name], on_disk[name])

    def test_every_value_with_a_checksum_in_the_bank_passes_it(self):
        # 2026-10-19: the first generator wrote German tax ids that failed the IdNr rules, so a correct detector was
        # scored as missing them
        sys.path.insert(0, str(ROOT / "scripts"))
        import measure_datasets as md
        from maisecrets.detection.core import _de_tax_id_ok
        check = {"pii.tax_id": _de_tax_id_ok, "pii.iban": lambda v: md.iban_ok(v.replace(" ", "")),
                 "pii.card": md.luhn_ok}
        n = 0
        for c in cases.load_bank(ROOT / "bench" / "bank"):
            for sp in c["spans"]:
                if sp["class"] in check:
                    n += 1
                    with self.subTest(case=c["id"], cls=sp["class"]):
                        self.assertTrue(check[sp["class"]](c["text"][sp["start"]:sp["end"]]))
        self.assertGreaterEqual(n, 12)

    def test_two_cases_with_one_id_are_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            line = json.dumps(case("«a@b»", [{"class": "pii.email"}]))
            Path(d, "a.jsonl").write_text(line + "\n" + line + "\n", encoding="utf-8")
            with self.assertRaises(cases.CaseError):
                cases.load_bank(Path(d))


class SpanMetricTests(unittest.TestCase):
    URL = "https://x.example/" + "a" * 186     # 204 characters, as the Teams webhook of 0.6.38

    def test_a_webhook_masked_17_of_204_is_partial_not_found(self):
        c = case(f"hook: {self.URL}", [{"class": "secret.webhook", "start": 6, "end": 210}])
        sc = score.score_case(c, [(6 + 50, 6 + 67, "secret")], ("secret.",))
        self.assertEqual(sc["spans"][0]["outcome"], "partial")
        self.assertEqual(sc["spans"][0]["covered"], 17)
        sc = score.score_case(c, [(6, 210, "secret")], ("secret.",))
        self.assertEqual(sc["spans"][0]["outcome"], "full")

    def test_two_findings_that_together_cover_the_span_are_full(self):
        c = case("v=abcdefgh", [{"class": "secret.generic", "start": 2, "end": 10}])
        sc = score.score_case(c, [(2, 6, "secret"), (6, 10, "secret")], ("secret.",))
        self.assertEqual(sc["spans"][0]["outcome"], "full")

    def test_an_alt_range_counts_as_full(self):
        c = case('k="abcdef"', [{"class": "secret.generic", "start": 2, "end": 10, "alt": [[3, 9]]}])
        sc = score.score_case(c, [(3, 9, "secret")], ("secret.",))
        self.assertEqual(sc["spans"][0]["outcome"], "full")

    def test_a_span_outside_the_scope_is_neither_missed_nor_a_false_positive(self):
        c = case("a@example.com key", [{"class": "pii.email", "start": 0, "end": 13}])
        sc = score.score_case(c, [(0, 13, "secret")], ("secret.",))
        self.assertEqual((sc["spans"], sc["fp"]), ([], 0))

    def test_a_finding_on_no_span_is_a_false_positive(self):
        c = case("plain words here", [])
        sc = score.score_case(c, [(0, 5, "secret")], ("secret.",))
        self.assertEqual((sc["fp"], sc["negative"]), (1, True))

    def test_masking_the_label_is_not_too_wide_but_the_next_line_is(self):
        text = "pass" + "word: hunter2xyz\nnext line of ordinary text here"
        c = case(text, [{"class": "secret.password", "start": 10, "end": 20}])
        self.assertEqual(score.score_case(c, [(0, 20, "secret")], ("secret.",))["too_wide"], 0)
        self.assertEqual(score.score_case(c, [(10, len(text), "secret")], ("secret.",))["too_wide"], 1)

    def test_the_family_of_the_finding_is_reported_not_scored(self):
        c = case("a@example.com", [{"class": "pii.email", "start": 0, "end": 13}])
        sc = score.score_case(c, [(0, 13, "secret")], ("pii.",))
        self.assertEqual((sc["spans"][0]["outcome"], sc["spans"][0]["family_right"]), ("full", False))

    def test_aggregate_counts_strict_and_lenient_recall_and_fp_density(self):
        res = []
        for i in range(40):
            c = case("x" * 20, [{"class": "secret.token", "start": 0, "end": 20}])
            f = [(0, 20, "secret")] if i < 30 else [(0, 5, "secret")] if i < 35 else []
            res.append((c, score.score_case(c, f, ("secret.",))))
        neg = case("y" * 10, [])
        res.append((neg, score.score_case(neg, [(0, 3, "secret")], ("secret.",))))
        m = score.aggregate(res)
        self.assertEqual((m["secret.token"]["full"], m["secret.token"]["partial"], m["secret.token"]["missed"]),
                         (30, 5, 5))
        self.assertEqual(m["secret.token"]["recall_strict"], 0.75)
        self.assertEqual(m["secret.token"]["recall_lenient"], 0.875)
        self.assertEqual(m["all"]["fp"], 1)
        self.assertEqual(m["all"]["precision"], round(35 / 36, 4))
        self.assertEqual(m["all"]["fp_per_1000_negative"], 1000.0)

    def test_precision_and_f1_are_per_family(self):
        # codex Gate A: a scanner that finds every secret and no personal data had the overall F1 in both rows
        res = []
        for i in range(30):
            sec = case("x" * 10, [{"class": "secret.token", "start": 0, "end": 10}])
            res.append((sec, score.score_case(sec, [(0, 10, "secret")], ("secret.", "pii."))))
            per = case("y" * 10, [{"class": "pii.email", "start": 0, "end": 10}])
            res.append((per, score.score_case(per, [], ("secret.", "pii."))))
        m = score.aggregate(res)
        self.assertEqual((m["secret"]["precision"], m["secret"]["f1"]), (1.0, 1.0))
        self.assertEqual(m["pii"]["recall_strict"], 0.0)
        self.assertEqual(m["all"]["f1"], round(2 * 1.0 * 0.5 / 1.5, 4))

    def test_f1_is_zero_when_nothing_is_found_whole(self):
        res = []
        for _ in range(30):
            c = case("z" * 6, [{"class": "secret.token", "start": 0, "end": 6}])
            res.append((c, score.score_case(c, [(0, 1, "secret")], ("secret.",))))
        m = score.aggregate(res)
        self.assertEqual((m["all"]["precision"], m["all"]["recall_strict"], m["all"]["f1"]), (1.0, 0.0, 0.0))

    def test_a_wide_finding_over_a_neutral_span_is_a_false_positive(self):
        text = "w" * 100
        c = case(text, [{"class": "pii.other", "start": 10, "end": 20, "neutral": True}])
        self.assertEqual(score.score_case(c, [(10, 20, "pii.name")], ("pii.",))["fp"], 0)
        self.assertEqual(score.score_case(c, [(0, 100, "pii.name")], ("pii.",))["fp"], 1)

    def test_family_right_needs_the_right_family_to_cover_the_span(self):
        c = case("a@example.com", [{"class": "pii.email", "start": 0, "end": 13}])
        sc = score.score_case(c, [(0, 13, "secret"), (0, 2, "pii.email")], ("pii.",))
        self.assertEqual((sc["spans"][0]["outcome"], sc["spans"][0]["family_right"]), ("full", False))

    def test_prose_before_the_label_is_not_the_label(self):
        text = "x" * 60 + " key: " + "v" * 10
        start = len(text) - 10
        c = case(text, [{"class": "secret.generic", "start": start, "end": len(text)}])
        self.assertEqual(score.score_case(c, [(start - 6, len(text), "secret")], ("secret.",))["too_wide"], 0)
        self.assertEqual(score.score_case(c, [(0, len(text), "secret")], ("secret.",))["too_wide"], 1)

    def test_a_class_with_few_spans_gives_no_rate(self):
        c = case("x" * 5, [{"class": "pii.iban", "start": 0, "end": 5}])
        m = score.aggregate([(c, score.score_case(c, [(0, 5, "pii")], ("pii.",)))])
        self.assertTrue(m["pii.iban"]["too_few"])
        self.assertNotIn("recall_strict", m["pii.iban"])


class RoundTwoTests(unittest.TestCase):
    """codex Gate A, round 2 on the benchmark."""

    def test_an_alt_range_makes_the_span_full_but_not_its_core_covered(self):
        c = case("k" * 10, [{"class": "secret.generic", "start": 0, "end": 10, "core": [0, 4], "alt": [[6, 10]]}])
        sc = score.score_case(c, [(6, 10, "secret")], ("secret.",))
        self.assertEqual((sc["spans"][0]["outcome"], sc["spans"][0]["covered"]), ("full", 0))

    def test_an_empty_or_outside_core_or_alt_range_is_an_error(self):
        for extra in ({"alt": [[3, 3]]}, {"core": [0, 0]}, {"alt": [[0, 9]]}, {"core": [True, 2]}):
            with self.subTest(extra=extra), self.assertRaises(cases.CaseError):
                cases.bank_case(case("x «abcd» y", [{"class": "secret.generic", **extra}]), "x")
        cases.bank_case(case("x «abcd» y", [{"class": "secret.generic", "core": [3, 5], "alt": [[2, 6]]}]), "x")

    def test_a_case_path_must_stay_below_its_folder(self):
        for bad in ("/etc/x", "../x", "a/../../x", "c:/x", "\\\\host\\x", ""):
            with self.subTest(path=bad), self.assertRaises(cases.CaseError):
                cases.bank_case(case("«a@b»", [{"class": "pii.email"}], path=bad), "x")
        self.assertTrue(cases.safe_path("tests/fixtures/app.env"))

    def test_the_case_hash_changes_with_the_text_not_only_the_id(self):
        sys.path.insert(0, str(ROOT / "bench"))
        import run
        a = [case("one", [])]
        b = [case("two", [])]
        self.assertNotEqual(run.cases_hash(a), run.cases_hash(b))
        self.assertEqual(run.cases_hash(a), run.cases_hash([case("one", [])]))

    def test_a_worker_that_hangs_ends_with_an_error(self):
        from bench.adapters import _proc
        with self.assertRaises(_proc.AdapterError):
            _proc.run([sys.executable, "-c", "import time; time.sleep(30)"], "slow", env=dict(os.environ),
                      cwd=str(ROOT), timeout=1)


class RoundThreeTests(unittest.TestCase):
    """codex Gate A, round 3 on the benchmark."""

    def test_the_order_of_overlapping_spans_does_not_move_a_finding_between_families(self):
        sec = {"class": "secret.token", "start": 0, "end": 20}
        per = {"class": "pii.email", "start": 10, "end": 30}
        for f in ((15, 16), (2, 12), (18, 29)):
            a = score.score_case(case("q" * 30, [sec, per]), [(*f, "secret")], ("secret.", "pii."))
            b = score.score_case(case("q" * 30, [per, sec]), [(*f, "secret")], ("secret.", "pii."))
            with self.subTest(finding=f):
                self.assertEqual(a["on_target"], b["on_target"])
        self.assertEqual(score.score_case(case("q" * 30, [sec, per]), [(18, 29, "secret")],
                                          ("secret.", "pii."))["on_target"], {"pii": 1})

    def test_the_catalog_source_needs_all_six_catalogs(self):
        from bench import sources
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "gitleaks"))
            with self.assertRaises(SystemExit):
                next(iter(sources.catalog_cases(Path(d))))

    def test_a_result_from_a_modified_tree_is_refused_in_a_report(self):
        sys.path.insert(0, str(ROOT / "bench"))
        import report
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "r.json")
            p.write_text(json.dumps({"bench_dirty": True, "scanner": {"scanner": "x", "scope": []}, "source": "bank",
                                     "split": "dev", "cases": 0, "metrics": {}}), encoding="utf-8")
            self.assertEqual(report.main([str(p)]), 2)

    def test_a_pinned_version_or_commit_that_does_not_match_is_an_error(self):
        from bench.adapters import _proc
        got = _proc.identity(sys.executable, "pip")
        self.assertIsNone(got["commit"])
        with self.assertRaises(_proc.AdapterError):
            _proc.identity(sys.executable, "pip", version="0.0.1")
        with self.assertRaises(_proc.AdapterError):
            _proc.identity(sys.executable, "pip", commit="0" * 40)


class RoundFourTests(unittest.TestCase):
    def test_a_case_with_only_scoped_out_or_neutral_spans_is_a_negative_case(self):
        for sp in ({"class": "pii.email", "start": 0, "end": 5}, {"class": "secret.token", "start": 0, "end": 5,
                                                                  "neutral": True}):
            c = case("a" * 5 + " " + "b" * 20, [sp])
            m = score.aggregate([(c, score.score_case(c, [(8, 20, "secret")], ("secret.",)))])
            with self.subTest(span=sp):
                self.assertEqual((m["all"]["negative_cases"], m["all"]["fp_per_1000_negative"]), (1, 1000.0))

    def test_a_run_without_a_readable_commit_ends(self):
        sys.path.insert(0, str(ROOT / "bench"))
        import run
        with mock.patch.dict(os.environ, {"GIT_DIR": "/definitely/not/a/repository"}):
            self.assertRegex(run._commit(), r"^[0-9a-f]{40}$")     # GIT_DIR of a caller is ignored
        with mock.patch.object(run, "ROOT", Path(tempfile.mkdtemp())), self.assertRaises(SystemExit):
            run._commit()

    def test_allow_dirty_never_lets_an_unknown_state_through(self):
        sys.path.insert(0, str(ROOT / "bench"))
        import report
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "r.json")
            base = {"bench_commit": "a" * 40, "source": "bank", "split": "dev", "cases": 0, "metrics": {}}
            for extra, want in (({"bench_dirty": None, "scanner": {"scanner": "x", "scope": []}}, 2),
                                ({"bench_dirty": False, "scanner": {"scanner": "maisecrets", "scope": []}}, 2),
                                ({"bench_dirty": False, "scanner": {"scanner": "x", "scope": [], "dirty": None}}, 2),
                                ({"bench_dirty": True, "scanner": {"scanner": "x", "scope": []}}, 0)):
                p.write_text(json.dumps({**base, **extra}), encoding="utf-8")
                with self.subTest(extra=extra), contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(report.main(["--allow-dirty", str(p)]), want)

    def test_a_maisecrets_copy_without_git_has_an_unknown_state(self):
        from bench.adapters import maisecrets
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".claude-plugin").mkdir()
            Path(d, ".claude-plugin", "plugin.json").write_text('{"version": "0.0.1"}', encoding="utf-8")
            desc = maisecrets.describe(Path(d), "de")
        self.assertEqual((desc["commit"], desc["dirty"]), (None, None))

    def test_an_untracked_file_in_the_maisecrets_checkout_makes_it_dirty(self):
        from bench.adapters import maisecrets
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".claude-plugin").mkdir()
            Path(d, ".claude-plugin", "plugin.json").write_text('{"version": "0.0.1"}', encoding="utf-8")
            for cmd in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com",
                                                        "commit", "-q", "-m", "x"]):
                subprocess.run(["git", "-C", d, *cmd], check=True, env=env, capture_output=True)
            self.assertIs(maisecrets.describe(Path(d), "de")["dirty"], False)
            Path(d, "maisecrets.py").write_text("x = 1\n", encoding="utf-8")
            self.assertIs(maisecrets.describe(Path(d), "de")["dirty"], True)

    def test_a_reproduced_result_matches_only_in_cases_and_counts_never_in_date_or_time(self):
        sys.path.insert(0, str(ROOT / "bench"))
        import verify_result
        base = {"cases_sha256": "a", "metrics": {"all": {"fp": 1}}, "v3": {"all": {"fp": 1}},
                "per_case": {"c1": ["full"]}, "date": "2026-11-02", "timing": {"total_s": 9.0},
                "scanner": {"commit": "x"}}
        other = {**base, "date": "2027-01-01", "timing": {"total_s": 1.0}, "scanner": {"commit": "y"}}
        self.assertEqual(verify_result.compare(other, base), [])
        for part in ("cases_sha256", "metrics", "v3", "per_case"):    # named here, not read from the script
            with self.subTest(part=part):
                self.assertEqual(verify_result.compare({**base, part: "changed"}, base), [part])
                self.assertEqual(verify_result.compare({k: v for k, v in base.items() if k != part}, base), [part])

    def test_the_version_is_the_release_tag_or_the_newest_tag_and_the_commit_not_the_manifest(self):
        # next keeps an old manifest version until a release writes it on main: 0.8.12 was reported as "0.7.2"
        from bench.adapters import maisecrets
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com"]

        def git(d, *cmd):
            return subprocess.run(["git", "-C", d, *cmd], check=True, env=env, capture_output=True,
                                  text=True).stdout.strip()
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".claude-plugin").mkdir()
            Path(d, ".claude-plugin", "plugin.json").write_text('{"version": "0.0.1"}', encoding="utf-8")
            git(d, "init", "-q")
            git(d, "add", ".")
            git(d, *who, "commit", "-q", "-m", "a")
            self.assertEqual(maisecrets.describe(Path(d), "de")["version"], "0.0.1", "no tag: the manifest")
            git(d, "tag", "v0.9.2")
            git(d, "tag", "v0.10.1")     # sorted as versions, not as text
            self.assertEqual(maisecrets.describe(Path(d), "de")["version"], "0.10.1")
            git(d, *who, "commit", "-q", "--allow-empty", "-m", "b")
            head = git(d, "rev-parse", "HEAD")
            self.assertEqual(maisecrets.describe(Path(d), "de")["version"], f"0.10.1+{head[:8]}")

    def test_a_result_without_a_commit_or_a_dirty_flag_is_refused(self):
        sys.path.insert(0, str(ROOT / "bench"))
        import report
        with tempfile.TemporaryDirectory() as d:
            for extra in ({"bench_commit": ""}, {"bench_commit": "a" * 40}):
                p = Path(d, "r.json")
                p.write_text(json.dumps({**extra, "scanner": {"scanner": "x", "scope": []}, "source": "bank",
                                         "split": "dev", "cases": 0, "metrics": {}}), encoding="utf-8")
                with self.subTest(extra=extra):
                    self.assertEqual(report.main([str(p)]), 2)


class AdapterOutputTests(unittest.TestCase):
    def test_a_missing_result_or_a_finding_outside_the_text_is_an_error(self):
        from bench.adapters import _proc
        cs = [case("abc", []), case("def", [])]
        with self.assertRaises(_proc.AdapterError):
            _proc.check("x", cs, [[]])
        with self.assertRaises(_proc.AdapterError):
            _proc.check("x", cs, [[[0, 9, "secret", "r"]], []])
        self.assertEqual(_proc.check("x", cs, [[[0, 2, "secret", "r"]], []]), [[(0, 2, "secret", "r")], []])


class AdapterInventoryTests(unittest.TestCase):
    """Each foreign scanner is pinned (a requirements file with every distribution at an exact version or commit) and
    maps its findings only to classes of Benchmark V1 (docs/BENCHMARK-V2.md, reproducible scanner configurations)."""

    def test_every_foreign_adapter_has_a_pinned_requirements_file(self):
        import importlib
        from bench import run
        for name in run.ADAPTERS:
            # maisecrets_ner is maisecrets plus the NER experiment's layer: its environments are pinned per backend
            # (NerLayerTests)
            # ai_gateway is a consumer measured from its own checkout at a commit (bench/adapters/ai_gateway.py)
            # maisecrets_remote is maisecrets plus a running service (examples/ner_service.py): no package of its own
            if name in ("maisecrets", "maisecrets_ner", "maisecrets_remote", "ai_gateway"):
                continue
            with self.subTest(adapter=name):
                mod = importlib.import_module(f"bench.adapters.{name}")
                for attr in ("NAME", "SCOPE", "describe", "scan"):
                    self.assertTrue(hasattr(mod, attr), attr)
                req = ROOT / "bench" / "adapters" / "requirements" / f"{mod.NAME}.txt"
                lines = [ln for ln in req.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
                self.assertTrue(lines)
                for ln in lines:
                    self.assertRegex(ln, r"==|@ (git\+)?https://", f"{req.name}: {ln} is not pinned")

    def test_presidio_maps_only_to_benchmark_classes(self):
        import re
        from bench import cases
        from bench.adapters import presidio
        named = set(re.findall(r'"(pii\.[a-z_]+)"', presidio._WORKER))
        self.assertTrue(named)
        self.assertLessEqual(named, set(cases.CLASSES))


class ReproducibilityTests(unittest.TestCase):
    """Benchmark V2 writes its environment and a CSV of the report next to the results (docs/BENCHMARK-V2.md)."""

    def test_the_manifest_names_the_trees_the_datasets_and_each_scanner_python(self):
        from bench import manifest
        m = manifest.manifest(ROOT, {"BENCH_PYTHON": sys.executable})
        self.assertEqual(sorted(m), ["benchmark", "catalogs", "datasets", "date", "maisecrets", "platform",
                                     "scanners"])
        self.assertIn("privy", m["datasets"])
        self.assertEqual(m["scanners"]["maisecrets"]["python"], sys.executable)
        self.assertIsInstance(m["benchmark"]["dirty"], (bool, type(None)))

    def test_the_csv_holds_one_row_per_claimed_group(self):
        import csv
        import tempfile
        from bench import report
        run = {"source": "bank", "split": "dev", "every": 1, "cases": 2, "cases_sha256": "x", "bench_commit": "y",
               "scanner": {"scanner": "s", "version": "1", "scope": ["pii."]}, "timing": {"median_ms": 1.0},
               "metrics": {"all": {}, "pii": {"spans": 3, "full": 2}, "pii.email": {"spans": 3, "full": 2},
                           "secret": {"spans": 1}}}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.csv"
            report.write_csv([run], str(out))
            rows = list(csv.DictReader(out.open(encoding="utf-8")))
        self.assertEqual([r["group"] for r in rows], ["pii", "pii.email"])
        self.assertEqual(rows[0]["full"], "2")


class CompareBenchTests(unittest.TestCase):
    """scripts/compare_bench.py lists what a reviewer must explain (docs/REGRESSION-POLICY.md)."""

    def run_compare(self, base: dict, new: dict, fp_base=None, fp_new=None) -> list:
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import compare_bench
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a", Path(d) / "b"
            for p, metrics, fp in ((a, base, fp_base), (b, new, fp_new)):
                p.mkdir()
                (p / "gretel-val-maisecrets.json").write_text(json.dumps({"metrics": metrics}), encoding="utf-8")
                if fp is not None:
                    (p / "fpbank-7trees.json").write_text(json.dumps(
                        {"trees": {"t": {"rules": {f"tests|X|{r}": [n, n] for r, n in fp.items()}}}}),
                        encoding="utf-8")
            return compare_bench.compare(a, b)

    def test_a_loss_on_val_a_new_partial_and_a_new_bank_hit_are_findings(self):
        base = {"all": {"fp": 100}, "pii.name": {"spans": 1000, "full": 500, "partial": 10}}
        new = {"all": {"fp": 100}, "pii.name": {"spans": 1000, "full": 490, "partial": 11}}
        found = self.run_compare(base, new, {"email": 3}, {"email": 4})
        self.assertEqual(len(found), 3, found)

    def test_a_result_file_in_place_of_its_directory_is_refused_not_compared_as_empty(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import compare_bench
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a"
            a.mkdir()
            f = a / "gretel-val-maisecrets.json"
            f.write_text(json.dumps({"metrics": {"all": {"fp": 1}}}), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(2, compare_bench.main([str(f), str(f)]))
                self.assertEqual(2, compare_bench.main([str(a), d]))
                self.assertEqual(0, compare_bench.main([str(a), str(a)]))
            self.assertIn("0 finding(s)", out.getvalue())

    def test_runs_on_different_cases_are_not_compared(self):
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import compare_bench
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a", Path(d) / "b"
            for p, h, full in ((a, "x" * 64, 500), (b, "y" * 64, 100)):
                p.mkdir()
                (p / "gretel-val-maisecrets.json").write_text(json.dumps(
                    {"cases_sha256": h, "metrics": {"pii.name": {"spans": 1000, "full": full}}}), encoding="utf-8")
            found = compare_bench.compare(a, b)
        self.assertEqual(len(found), 1, found)
        self.assertIn("the cases differ", found[0])

    def test_small_changes_inside_the_lines_are_no_finding(self):
        base = {"all": {"fp": 1000}, "pii.name": {"spans": 1000, "full": 500, "partial": 10}}
        new = {"all": {"fp": 1005}, "pii.name": {"spans": 1000, "full": 503, "partial": 9}}
        self.assertEqual(self.run_compare(base, new, {"email": 3}, {"email": 3}), [])

    def test_any_whole_span_lost_on_val_is_a_finding(self):
        # the releases 0.6.41 to 0.7.0 lost none, so the line is 0 (docs/REGRESSION-POLICY.md)
        base = {"all": {"fp": 1000}, "pii.name": {"spans": 1000, "full": 500}}
        new = {"all": {"fp": 1000}, "pii.name": {"spans": 1000, "full": 499}}
        self.assertEqual(len(self.run_compare(base, new)), 1)

    def test_a_span_that_got_worse_is_a_finding_and_missed_to_partial_is_none(self):
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import compare_bench
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a", Path(d) / "b"
            for p, outcomes in ((a, {"c1": ["full", "missed"], "c2": ["missed"]}),
                                (b, {"c1": ["partial", "missed"], "c2": ["partial", "fp"]})):
                p.mkdir()
                metrics = {"all": {"fp": 0}, "pii.name": {"spans": 3, "full": 1, "partial": 0}}
                (p / "gretel-dev-maisecrets.json").write_text(json.dumps(
                    {"metrics": metrics, "per_case": outcomes}), encoding="utf-8")
            found = compare_bench.compare(a, b)
        self.assertEqual(found, ["gretel-dev-maisecrets.json: 1 spans got worse (whole to partial or missed, "
                                 "partial to missed)"])

    def test_a_span_made_worse_on_purpose_is_no_finding_only_with_a_reason_and_a_commit(self):
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import compare_bench
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a", Path(d) / "b"
            for p, outcomes in ((a, {"c1": ["full", "full"]}), (b, {"c1": ["full", "missed"]})):
                p.mkdir()
                (p / "gretel-dev-maisecrets.json").write_text(json.dumps(
                    {"metrics": {"all": {"fp": 0}}, "per_case": outcomes}), encoding="utf-8")
            exc = Path(d) / "exceptions.json"
            entry = {"file": "gretel-dev-maisecrets.json", "case": "c1", "span": 1, "reason": "a company name",
                     "commit": "abc1234"}
            exc.write_text(json.dumps({"exceptions": [entry]}), encoding="utf-8")
            self.assertEqual(compare_bench.compare(a, b, exc), [])
            exc.write_text(json.dumps({"exceptions": [dict(entry, reason="")]}), encoding="utf-8")
            found = compare_bench.compare(a, b, exc)
            self.assertEqual(len(found), 2, found)   # the empty reason, and the span it did not excuse
            self.assertIn("no reason or no commit", found[0])
            exc.write_text(json.dumps({"exceptions": [dict(entry, span=0)]}), encoding="utf-8")
            self.assertEqual(len(compare_bench.compare(a, b, exc)), 1)   # another span: still a finding

    def test_runs_that_scored_other_spans_of_the_same_cases_are_not_compared(self):
        # another scope drops the first span: paired by position, missed -> full would read as a gain, silently
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import compare_bench
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a", Path(d) / "b"
            for p, outcomes in ((a, {"c1": ["missed", "full"], "c2": ["full"]}),
                                (b, {"c1": ["full"], "c2": ["full"]})):
                p.mkdir()
                metrics = {"all": {"fp": 0}, "pii.name": {"spans": 3, "full": 2}}
                (p / "gretel-dev-maisecrets.json").write_text(json.dumps(
                    {"cases_sha256": "x" * 64, "metrics": metrics, "per_case": outcomes}), encoding="utf-8")
            found = compare_bench.compare(a, b)
        self.assertEqual(found, ["gretel-dev-maisecrets.json: 1 cases scored a different number of spans, "
                                 "not compared"])



class TracesSourceTests(unittest.TestCase):
    """bench/traces.py makes the protocol traces at run time: the same cases on every run, each span on its value."""

    def test_the_cases_are_the_same_on_every_run_and_each_span_holds_a_value(self):
        from bench import sources, traces
        a, b = list(traces.generate(count=200)), list(traces.generate(count=200))
        self.assertEqual(a, b)
        self.assertIn("traces", sources.SOURCES)
        spans = [(c, s) for c in a for s in c["spans"]]
        self.assertGreater(len(spans), 200, "the premise: the cases have spans")
        for c, s in spans:
            v = c["text"][s["start"]:s["end"]]
            self.assertTrue(v and v == v.strip() and s["class"] in cases.CLASSES, c["id"])

    def test_every_format_and_both_decision_splits_are_there(self):
        from bench import traces
        cs = list(traces.generate())
        self.assertEqual({t for c in cs for t in c["tags"]}, {f"format:{n}" for n, _ in traces.FORMATS})
        self.assertGreater(sum(c["split"] == "val" for c in cs), 400)


class HoldoutV2Tests(unittest.TestCase):
    """bench/holdout_v2.py: a checked template set, a seeded rendering, one seal, and no run without it. The template
    here is a fixture of this test, not a holdout template."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hv2-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.tpl = self.tmp / "tpl"
        (self.tpl / "templates").mkdir(parents=True)
        (self.tpl / "ATTESTATION.json").write_text(json.dumps(
            {"author_role": "test fixture", "date": "2026-10-20", "seen_miss_lists": False}), encoding="utf-8")
        (self.tpl / "generators.py").write_text(
            "def digits(rnd, n=6):\n    return ''.join(rnd.choice('0123456789') for _ in range(n))\n"
            "GENERATORS = {'digits': digits}\n", encoding="utf-8")
        self.template({"id": "t1", "class": "pii.national_id", "channel": "tool", "context": "prose",
                       "spec": "ssa-ssn", "text": "number {value} here", "value": {"generator": "digits"},
                       "count": 3})
        self.template({"id": "n1", "class": "pii.national_id", "channel": "tool", "context": "prose",
                       "spec": "negative-text", "text": "build 1234 done", "count": 1})
        self.seed = b"fixture seed"
        self.manifest = self.tmp / "holdout-v2.manifest"

    def template(self, t: dict) -> None:
        (self.tpl / "templates" / f"{t['id']}.json").write_text(json.dumps(t), encoding="utf-8")

    def test_the_rendering_is_the_same_for_the_same_seed_and_each_span_holds_its_value(self):
        from bench import holdout_v2
        _att, ts, gens = holdout_v2.load(self.tpl)
        a, b = holdout_v2.render(ts, gens, self.seed), holdout_v2.render(ts, gens, self.seed)
        self.assertEqual(a, b)
        self.assertNotEqual(a, holdout_v2.render(ts, gens, b"another seed"))
        self.assertEqual(len(a), 4)
        for c in a:
            for s in c["spans"]:
                self.assertTrue(c["text"][s["start"]:s["end"]].isdigit())

    def test_an_attestation_that_saw_the_misses_or_an_unknown_spec_is_refused(self):
        from bench import holdout_v2
        (self.tpl / "ATTESTATION.json").write_text(json.dumps(
            {"author_role": "x", "date": "2026-10-20", "seen_miss_lists": True}), encoding="utf-8")
        with self.assertRaises(holdout_v2.HoldoutError):
            holdout_v2.load(self.tpl)
        (self.tpl / "ATTESTATION.json").write_text(json.dumps(
            {"author_role": "x", "date": "2026-10-20", "seen_miss_lists": False}), encoding="utf-8")
        holdout_v2.load(self.tpl)
        self.template({"id": "t2", "class": "pii.email", "channel": "tool", "context": "prose", "spec": "made-up",
                       "text": "x {value}", "value": {"generator": "digits"}, "count": 1})
        with self.assertRaises(holdout_v2.HoldoutError):
            holdout_v2.load(self.tpl)

    def test_a_seal_happens_once_and_a_changed_case_file_is_refused(self):
        from bench import holdout_v2
        out = self.tmp / "cases"
        _att, ts, gens = holdout_v2.load(self.tpl)
        holdout_v2.write(holdout_v2.render(ts, gens, self.seed), out)
        with self.assertRaises(holdout_v2.HoldoutError):
            holdout_v2.verify(out, self.manifest)          # no manifest yet: no run
        m = holdout_v2.seal(self.tpl, self.seed, out, self.manifest)
        self.assertEqual((m["cases"], m["negative_cases"]), (4, 1))
        self.assertEqual(len(holdout_v2.verify(out, self.manifest)), 4)
        with self.assertRaises(holdout_v2.HoldoutError):
            holdout_v2.seal(self.tpl, self.seed, out, self.manifest)
        f = out / holdout_v2.CASES_FILE
        f.write_text(f.read_text(encoding="utf-8").replace("here", "there"), encoding="utf-8")
        with self.assertRaises(holdout_v2.HoldoutError):
            holdout_v2.verify(out, self.manifest)

    def test_a_seal_refuses_cases_that_the_templates_and_the_seed_do_not_render(self):
        from bench import holdout_v2
        out = self.tmp / "cases"
        _att, ts, gens = holdout_v2.load(self.tpl)
        holdout_v2.write(holdout_v2.render(ts, gens, b"another seed"), out)
        with self.assertRaises(holdout_v2.HoldoutError):
            holdout_v2.seal(self.tpl, self.seed, out, self.manifest)

    def test_run_refuses_holdout_v2_without_the_release_candidate_flag_and_on_a_feature_branch(self):
        r = subprocess.run([sys.executable, str(ROOT / "bench" / "run.py"), "--source", "holdout-v2", "--holdout",
                            str(self.tmp)], capture_output=True, text=True, timeout=120, cwd=ROOT)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--release-candidate", r.stdout + r.stderr)
        from bench import run
        repo = self.tmp / "repo"
        repo.mkdir()
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
        for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
            subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)
        with self.assertRaises(SystemExit) as e:
            run.release_candidate(repo)
        self.assertIn("release candidate", str(e.exception))
        subprocess.run(["git", "-C", str(repo), "tag", "v9.9.9"], check=True, env=env, capture_output=True)
        self.assertTrue(run.release_candidate(repo))


class ReleaseCompareTests(unittest.TestCase):
    """scripts/release_compare.py: both releases per source and split, the change, gains and regressions by class."""

    def test_the_report_names_the_change_the_gain_and_the_regression(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import release_compare
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a", Path(d) / "b"
            for p, full, partial, fp in ((a, 100, 5, 10), (b, 120, 7, 10)):
                p.mkdir()
                metrics = {"all": {"full": full, "partial": partial, "fp": fp, "f1": 0.5},
                           "pii.name": {"spans": 200, "full": full, "partial": partial}}
                (p / "gretel-val-maisecrets.json").write_text(json.dumps(
                    {"metrics": metrics, "timing": {"median_ms": 1.0}}), encoding="utf-8")
            text = release_compare.report(a, b, "v1", "v2")
        self.assertIn("| full | 100 | 120 | +20 |", text)
        self.assertIn("gretel-val: pii.name full 100 → 120", text.split("## Largest gains")[1].split("##")[0])
        self.assertIn("gretel-val: pii.name partial 5 → 7", text.split("## Largest regressions")[1].split("##")[0])
        self.assertIn("partial spans 5 -> 7", text.split("compare_bench.py")[1])


class HistoryTests(unittest.TestCase):
    """bench/history.py: two runs on the same cases side by side, and runs on other cases left out."""

    def test_the_change_per_class_and_group_and_no_comparison_of_other_cases(self):
        from bench import history
        with tempfile.TemporaryDirectory() as d:
            for side, full, sha in (("a", 10, "x" * 64), ("b", 25, "x" * 64)):
                p = Path(d) / side
                p.mkdir()
                metrics = {"pii": {"spans": 40, "full": full, "missed": 40 - full, "fp": 1, "precision": 0.9},
                           "pii.name": {"spans": 40, "full": full, "missed": 40 - full}}
                for name, h in (("nemotron-all-maisecrets.json", sha), ("gretel-all-maisecrets.json", side * 64)):
                    (p / name).write_text(json.dumps({
                        "scanner": {"version": side}, "cases_sha256": h, "source": name.split("-")[0], "split": "all",
                        "every": 1, "cases": 4, "metrics": metrics}), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                history.main([str(Path(d) / "a"), str(Path(d) / "b")])
        text = out.getvalue()
        self.assertIn("| pii.name | 40 | 10 → 25 (+15) |", text)
        self.assertIn("| names | 40 | 10 → 25 (+15) |", text)
        self.assertIn("gretel-all-maisecrets.json\n\nThe cases differ", text)
        self.assertEqual(1, text.count("## nemotron"))


class NerLayerTests(unittest.TestCase):
    """The PERSON layer of the NER experiment (docs/NER-EXPERIMENT.md): it only adds, and it reads every part."""

    @staticmethod
    def worker():
        sys.path.insert(0, str(ROOT / "bench" / "ner"))
        import person_worker
        return person_worker

    def test_the_chunks_cover_the_text_in_order_and_none_is_too_long(self):
        w = self.worker()
        text = ("word " * 450 + "\n") + "short line\n" + ("x, " * 500)
        chunks = w._chunks(text)
        self.assertEqual(0, chunks[0][0])
        self.assertTrue(all(a < b <= c for (a, b), (c, _) in zip(chunks, chunks[1:])))
        self.assertTrue(all(len(w.TOKEN.findall(text[a:b])) <= w.GLINER_WORDS for a, b in chunks))
        self.assertEqual(len(w.TOKEN.findall(text)), sum(len(w.TOKEN.findall(text[a:b])) for a, b in chunks))

    def test_a_span_on_a_deterministic_finding_is_dropped_and_named(self):
        w = self.worker()
        text = "Ann Lee met Bo Kim at the office"
        # 0-7 lies on the finding; 11-18 starts with a space; 12-14 lies on a kept span; 25-26 is only a space
        keep, conflicts = w.disjoint(text, [(0, 7, 0.9), (11, 18, 0.8), (12, 14, 0.7), (25, 26, 0.5), (19, 21, 0.4)],
                                     [[0, 3, "pii.email"]])
        self.assertEqual([[12, 18, 0.8], [19, 21, 0.4]], keep)
        self.assertEqual(["pii.email"], conflicts)

    def test_the_spacy_backend_keeps_the_person_label_of_english_and_german_models(self):
        w = self.worker()
        ents = [types.SimpleNamespace(start_char=0, end_char=7, label_="PER"),
                types.SimpleNamespace(start_char=12, end_char=18, label_="PERSON"),
                types.SimpleNamespace(start_char=22, end_char=26, label_="LOC")]
        nlp = mock.MagicMock(side_effect=lambda text: types.SimpleNamespace(ents=ents), meta={"version": "0"})
        fake = types.SimpleNamespace(load=lambda *a, **k: nlp, __version__="0")
        with mock.patch.dict(sys.modules, {"spacy": fake}):
            find, _info = w.load("spacy:de_core_news_md")
        self.assertEqual([(0, 7, 1.0), (12, 18, 1.0)], find("Ann Lee met Bo Kim in Rome"))

    def test_both_environments_of_the_layer_are_pinned(self):
        for env in ("ner-spacy", "ner-gliner"):
            req = ROOT / "bench" / "adapters" / "requirements" / f"{env}.txt"
            lines = [ln for ln in req.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
            self.assertGreater(len(lines), 10, env)
            for ln in lines:
                self.assertRegex(ln, r"==|@ (git\+)?https://\S+#sha256=", f"{req.name}: {ln} is not pinned")

    def test_each_false_positive_family_fixed_before_reading(self):
        sys.path.insert(0, str(ROOT / "bench" / "ner"))
        import analyze
        from bench import funnel
        from maisecrets.detection import personal
        rows = [("| Full Name | Ann Lee |", "Ann Lee", "record field"),
                ("ref usr_42 sent", "usr_42", "technical identifier"),
                ("paid to Acme Bank yesterday", "Acme Bank", "company word"),
                ("It rained. Later it", "Later", "one word at a sentence start"),
                ("ask the Customer Manager now", "Customer Manager", "role or title words"),
                ("we met Ann Lee there", "Ann Lee", "rest")]
        for text, value, fam in rows:
            with self.subTest(fam=fam):
                s = text.index(value)
                self.assertEqual(fam, analyze.family(funnel, personal, text, s, s + len(value)))

    def test_the_layer_keeps_every_deterministic_finding_as_it_is(self):
        from bench.adapters import maisecrets_ner as ner
        cases = [{"id": "a", "text": "Ann Lee met Bo Kim"}, {"id": "b", "text": "nothing here"}]
        det_found = [[(0, 7, "pii.name", "rule")], []]
        out = json.dumps({"add": [[12, 18, 0.9]], "conflicts": []}) + "\n" + json.dumps({"add": [], "conflicts": []})

        def fake_run(cmd, name, env, cwd, timeout=0):
            Path(cmd[4]).write_text(out + "\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"times_s": [0.1, 0.1], "load_s": 1}), "")
        with mock.patch.object(ner.det, "scan", return_value=(det_found, {"times_s": [0.2, 0.2]})), \
                mock.patch.object(ner._proc, "run", side_effect=fake_run), \
                mock.patch.dict(os.environ, {"BENCH_NER_PYTHON": "py", "BENCH_NER": "spacy:m"}):
            found, timing = ner.scan(cases, Path("."))
        self.assertEqual([(0, 7, "pii.name", "rule"), (12, 18, "pii.name", "ner:person")], found[0])
        self.assertEqual([], found[1])
        self.assertEqual([0.30000000000000004, 0.30000000000000004], timing["times_s"])


class SecretSourceTests(unittest.TestCase):
    """bench/sources.py on the secret datasets: the dataset's kind of secret gives the class, and a loader's split,
    channel, context and path reach the case."""

    def test_a_secret_label_maps_to_its_class_per_dataset(self):
        from bench import sources
        self.assertEqual(sources.secret_class("aparte", "token"), "secret.token")
        self.assertEqual(sources.secret_class("llmredactor", "pem_private_key"), "secret.private_key")
        self.assertEqual(sources.secret_class("llmredactor", "aws_secret_key"), "secret.generic")
        self.assertEqual(sources.secret_class("credsweeper", "password"), "secret.password")
        self.assertEqual(sources.secret_class("nemotron", "api_key"), "secret.generic")   # unchanged for the old ones
        for name in ("aparte", "llmredactor", "credsweeper"):
            self.assertIn(name, sources.SOURCES)

    def test_a_loader_gives_split_channel_context_and_path_to_the_case(self):
        from bench import sources
        value = "value" + "-seven-k"
        text = f"key {value} and a hostname"
        at, host = text.index(value), text.index("hostname")
        samples = [{"id": "s1", "lang": "en", "split": "holdout", "channel": "prompt", "context": "json",
                    "path": "conf/app.json", "tags": [], "text": text,
                    "spans": [{"start": at, "end": at + len(value), "label": "bearer_token"},
                              {"start": host, "end": host + 8, "label": "hostname"}]},
                   {"id": "s2", "lang": "en", "tags": [], "text": "nothing", "spans": []}]
        md = sources._measure_datasets()
        with mock.patch.object(md, "load", return_value=iter(samples)):
            got = list(sources.dataset_cases("llmredactor", Path("."), collections.Counter()))
        first, second = got
        self.assertEqual((first["split"], first["channel"], first["context"], first["path"]),
                         ("holdout", "prompt", "json", "conf/app.json"))
        self.assertEqual([(s["class"], s.get("neutral", False)) for s in first["spans"]],
                         [("secret.token", False), ("pii.other", True)])
        self.assertEqual((second["split"], second["channel"], second["context"], second["path"]),
                         (cases.split_of("llmredactor", "s2"), "tool", "doc", None))
        self.assertEqual(first["source"]["licence"], "MIT")


class BenchmarkV3Tests(unittest.TestCase):
    """bench/v3.py: precision counts a false positive only where the source labels its class (docs/BENCHMARK-V3.md)."""

    def test_the_committed_scope_is_the_one_the_label_mapping_gives(self):
        from bench import v3
        committed = json.loads((ROOT / "bench" / "v3_scope.json").read_text(encoding="utf-8"))
        self.assertEqual(json.loads(json.dumps(v3.inventory())), committed)
        self.assertNotIn("pii.email", committed["privy"]["scored"])
        self.assertNotIn("pii.iban", committed["privy"]["scored"])      # reached only by retyping
        self.assertIn("pii.name", committed["privy"]["scored"])

    def test_a_false_positive_counts_only_in_a_class_and_shape_the_source_labels(self):
        from bench import v3
        scope = v3.inventory()
        ssn = "-".join(("536", "22", "8726"))
        self.assertFalse(v3.scored("privy", scope, "pii.email", "a@example.com"))
        self.assertFalse(v3.scored("privy", scope, "pii.national_id", ssn))
        self.assertFalse(v3.scored("privy", scope, "pii.national_id", "SSN: " + ssn))   # a span with its label
        self.assertTrue(v3.scored("privy", scope, "pii.national_id", "1" + ssn.replace("-", "") + "9"))
        self.assertTrue(v3.scored("privy", scope, "pii.national_id", "X1234567"))
        self.assertTrue(v3.scored("privy", scope, "secret.token", "abc"))      # Privy labels passwords: secrets count
        self.assertFalse(v3.scored("mendeley", scope, "secret.token", "abc"))  # Mendeley labels no secret
        self.assertTrue(v3.scored("bank", scope, "pii.email", "a@example.com"))  # written here: every class

    def test_the_v3_sample_does_not_follow_the_split_and_the_old_one_does(self):
        # V1 and V2 took sha256(id) % 50 and the split takes the same hash % 10: every old sample was `dev` alone
        from bench import run
        old, new = collections.Counter(), collections.Counter()
        for i in range(20000):
            split = cases.split_of("nemotron", str(i))
            old[split] += run.in_sample(f"nemotron/{i}", 50)
            new[split] += run.in_sample(f"nemotron/{i}", 50, "v3/")
        self.assertEqual(0, old["val"] + old["holdout"])
        self.assertGreater(old["dev"], 0)
        self.assertGreater(new["val"], 0)
        self.assertGreater(new["holdout"], 0)

    def test_the_public_holdout_split_of_a_dataset_is_no_run_of_the_private_holdout(self):
        # `--split holdout` on a dataset wrote to the holdout log and dropped the outcomes per case (2026-10-21)
        from bench import run, sources
        c = {"id": "nemotron/1", "text": "mail a@example.org", "channel": "tool", "context": "doc", "path": None,
             "spans": [{"start": 5, "end": 18, "class": "pii.email"}], "split": "holdout", "source": {"name": "x"}}
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "log.md"
            log.write_text("", encoding="utf-8")
            with mock.patch.object(sources, "load", return_value=iter([c])), \
                    mock.patch.object(run, "HOLDOUT_LOG", log), \
                    mock.patch("bench.adapters.detect_secrets.scan", return_value=([[]], {"times_s": [0.0]})), \
                    mock.patch("bench.adapters.detect_secrets.describe", return_value={"scanner": "x"}), \
                    contextlib.redirect_stdout(io.StringIO()):
                run.main(["--scanner", "detect_secrets", "--source", "nemotron", "--split", "holdout",
                          "--out", str(Path(d) / "r.json")])
            out = json.loads((Path(d) / "r.json").read_text(encoding="utf-8"))
            self.assertIn("per_case", out)
            self.assertIn("v3", out)
            self.assertEqual("", log.read_text(encoding="utf-8"))

    def test_a_sample_without_a_salt_gets_no_v3_block_and_no_v3_report(self):
        # an unsalted sample of 1 in 25 follows the split hash, so it is no V3 sample (codex Gate A, 2026-10-22)
        from bench import report_v3, run, sources
        c = {"id": "nemotron/1", "text": "mail a@example.org", "channel": "tool", "context": "doc", "path": None,
             "spans": [{"start": 5, "end": 18, "class": "pii.email"}], "split": "val", "source": {"name": "x"}}
        with tempfile.TemporaryDirectory() as d:
            for name, salt in (("plain", []), ("salted", ["--sample-salt", "v3/"])):
                with mock.patch.object(sources, "load", return_value=iter([c])), \
                        mock.patch.object(run, "in_sample", return_value=True), \
                        mock.patch("bench.adapters.detect_secrets.scan", return_value=([[]], {"times_s": [0.0]})), \
                        mock.patch("bench.adapters.detect_secrets.describe", return_value={"scanner": "x"}), \
                        contextlib.redirect_stdout(io.StringIO()):
                    run.main(["--scanner", "detect_secrets", "--source", "nemotron", "--split", "val", "--every",
                              "25", *salt, "--out", str(Path(d) / f"{name}.json")])
            self.assertNotIn("v3", json.loads((Path(d) / "plain.json").read_text(encoding="utf-8")))
            self.assertIn("v3", json.loads((Path(d) / "salted.json").read_text(encoding="utf-8")))
            # an older result with a v3 block and no salt is left out of the report
            old = json.loads((Path(d) / "salted.json").read_text(encoding="utf-8"))
            old.pop("sample_salt")
            (Path(d) / "salted.json").write_text(json.dumps(old), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                report_v3.main([d])
            self.assertIn("Left out", buf.getvalue())
            self.assertNotIn("## nemotron", buf.getvalue())

    def test_the_gateway_adapter_refuses_a_checkout_with_an_untracked_file(self):
        from bench.adapters import ai_gateway
        with tempfile.TemporaryDirectory() as d:
            git = ["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.com"]
            subprocess.run(["git", "init", "-q", d], check=True)
            (Path(d) / "a.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(git + ["add", "a.py"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "a"], check=True)
            self.assertFalse(ai_gateway._dirty(d))
            (Path(d) / "b.py").write_text("y = 2\n", encoding="utf-8")
            self.assertTrue(ai_gateway._dirty(d))

    def test_the_v3_block_splits_the_false_positives_and_keeps_the_hits(self):
        from bench import v3
        text = "mail a@example.com and name Ann Lee"
        sc = {"on_target": {"pii": 1}, "fp_found": [(5, 18, "pii.email"), (28, 35, "pii.name")]}
        m = v3.metrics("privy", [({"text": text}, sc)])
        self.assertEqual({"on_target": 1, "fp": 1, "out_of_scope": {"pii.email": 1}, "precision": 0.5}, m["pii"])
        self.assertEqual(1, m["all"]["fp"])


@unittest.skipUnless(hasattr(__import__("socket"), "AF_UNIX"), "the experiment's service uses a Unix socket")
class NerHookLayerTests(unittest.TestCase):
    """bench/ner/hook_layer.py: the deterministic findings first and unchanged; the layer only adds, and every failure
    of its service leaves the deterministic result."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "bench" / "ner"))
        import hook_layer
        self.hl = hook_layer
        self.addCleanup(hook_layer.uninstall)
        self.dir = tempfile.mkdtemp(prefix="ms-ner-sock-")
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)
        self.sock = os.path.join(self.dir, "s")
        self.text = "token " + "glpat-" + "Q7w8E9r0T1y2U3i4O5p6" + " sent by Ann Lee today"
        self.det = [(m.start, m.end, m.type) for m in self.hl._ORIGINAL(self.text, channel="tool")]

    def serve(self, answer: bytes, delay: float = 0.0):
        import socket
        import threading
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.sock)
        srv.listen(1)
        self.addCleanup(srv.close)

        def once():
            conn, _ = srv.accept()
            with conn:
                conn.recv(65536)
                __import__("time").sleep(delay)
                try:
                    conn.sendall(answer)
                except OSError:
                    pass
        threading.Thread(target=once, daemon=True).start()

    def scan(self):
        return [(m.start, m.end, m.type) for m in self.hl.layered_scan(self.text, channel="tool")]

    def test_the_layer_adds_only_where_no_finding_lies(self):
        s = self.text.index("Ann")
        on_token = [self.det[0][0], self.det[0][1], 0.9]
        self.serve(json.dumps({"add": [on_token, [s, s + 7, 0.9]]}).encode() + b"\n")
        self.hl.install(self.sock, budget_ms=2000)
        got = self.scan()
        self.assertEqual(self.det, [g for g in got if g[2] != "NAME"])
        self.assertIn((s, s + 7, "NAME"), got)

    def test_a_slow_dead_or_garbled_service_leaves_the_deterministic_result(self):
        self.hl.install(self.sock, budget_ms=200)
        self.assertEqual(self.det, self.scan())                      # no service at all
        self.serve(b'{"add": [[1, 2, 0.5]]}\n', delay=1.0)           # slower than the budget
        self.assertEqual(self.det, self.scan())
        self.assertGreaterEqual(self.hl.STATE["timeouts"] + self.hl.STATE["errors"], 2)

    def test_all_scans_of_one_hook_call_share_one_budget_without_the_callers_help(self):
        # install() wraps the hook entry points; a caller that never calls begin_call() still gets one budget per call
        # (codex Gate A, 2026-10-22: the experiment called it by hand, so the real hook would wait per scan)
        import types
        core = self.hl.core
        hooks = types.SimpleNamespace(post_tool=lambda p: [core.scan(p, channel="tool") for _ in range(4)])
        import socket
        import threading
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)        # accepts every request and never answers
        srv.bind(self.sock)
        srv.listen(8)
        held: list = []
        self.addCleanup(lambda: [c.close() for c in held] and None)
        self.addCleanup(srv.close)

        def hold():
            while True:
                try:
                    held.append(srv.accept()[0])
                except OSError:
                    return
        threading.Thread(target=hold, daemon=True).start()
        self.hl.install(self.sock, budget_ms=300, hooks=hooks)
        t = time.monotonic()
        hooks.post_tool(self.text)
        self.assertLess(time.monotonic() - t, 0.7)                     # four budgets would be 1.2 s
        self.assertEqual(4, self.hl.STATE["timeouts"])                  # each scan waited, none was refused
        self.assertNotIn("call_deadline", self.hl.STATE)               # the budget ends with the call

    def test_the_hook_experiment_fails_on_each_broken_promise(self):
        import hook_experiment
        ok = {"identical_to_off": 3, "of": 3, "off_placeholders_kept": True, "more_deterministic_hits_left_than_off": 0}
        report = {"inactive_byte_identical": True, **{k: dict(ok) for k in ("on", "slow", "dies", "nonsense")}}
        self.assertEqual([], hook_experiment.violations(report))
        for key, field, bad in (("inactive", "inactive_byte_identical", False), ("on", "off_placeholders_kept", False),
                                ("dies", "more_deterministic_hits_left_than_off", 1),
                                ("slow", "identical_to_off", 2), ("nonsense", "identical_to_off", 2)):
            with self.subTest(key=key, field=field):
                broken = json.loads(json.dumps(report))
                (broken if key == "inactive" else broken[key])[field] = bad
                self.assertEqual(1, len(hook_experiment.violations(broken)))

    def test_installed_and_switched_off_it_answers_as_without_it(self):
        self.hl.install(self.sock, budget_ms=200, active=False)
        self.assertEqual(self.det, self.scan())
        self.assertEqual(0, self.hl.STATE["asked"])


class FunnelTests(unittest.TestCase):
    """bench/funnel.py: each missed span gets one bucket by the text around it, and each bucket one category."""

    def test_each_bucket_and_its_category(self):
        from bench import funnel
        from maisecrets.detection import personal
        name, street = "Dana " + "Okafor", "12 Oak " + "Street"
        rows = [("Address: " + street, street, "pii.address", "label-same", "A+B"),
                ("| Full Name | " + name + " |", name, "pii.name", "record-field", "C"),
                ("Dear " + name + ",", name, "pii.name", "person-cue", "A+B"),
                ("We met " + name + " today.", name, "pii.name", "prose", "D"),
                ("He lives at " + street + ".", street, "pii.address", "prose", "A+B"),
                ("the pass is hunter2 now", "hunter2", "secret.password", "prose", "D"),
                ("Ref: " + street, street, "pii.address", "label-other", "F"),
                ("Name: John Doe", "John Doe", "pii.name", "placeholder", "E")]
        for text, value, cls, bucket, cat in rows:
            with self.subTest(bucket=bucket, cls=cls):
                s = text.index(value)
                got = funnel.bucket(personal, text, {"start": s, "end": s + len(value), "class": cls})
                self.assertEqual((bucket, cat), (got, funnel.category(cls, got)))


if __name__ == "__main__":
    unittest.main()
