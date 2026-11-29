"""The detection core as a package (maisecrets/detection/): a small API in __all__, the old names of maisecrets.* as the
same module objects, the rule data next to the core, and a library caller that imports nothing of the plugin.

Run: python3 -m unittest tests.test_detection_package -v
"""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect, detection  # noqa: E402

API = {"Active", "Detector", "Host", "Match", "NO_REFERENCES", "NO_SOURCES", "References", "Rule", "ScanIncomplete",
       "ScanTiming", "Sources", "THIS_COMPUTER", "TYPES", "resolve_regions", "scan_timing", "user_rule"}
# maisecrets.<old name> -> the module of the package it is
OLD_NAMES = {"detect": "core", "checksums": "checksums", "lazy_regex": "lazy_regex", "normalise": "normalise",
             "regions": "regions", "registry": "registry", "rulespec": "rulespec", "rule_filter": "rule_filter",
             "personal": "personal"}


def fresh(code: str, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "CODEX"))}
    return subprocess.run([sys.executable, "-I", "-c", "import sys\nsys.path.insert(0, sys.argv[1])\n" + code,
                           str(ROOT), *args], capture_output=True, text=True, env=env, timeout=120)


class ApiTests(unittest.TestCase):
    def test_the_api_is_the_names_of_all_and_each_is_there(self):
        self.assertEqual(set(detection.__all__), API)
        for name in API:
            with self.subTest(name):
                self.assertTrue(hasattr(detection, name))
        self.assertIs(detection.Detector, detect.Detector)
        self.assertIs(detection.Active, sys.modules["maisecrets.detection.regions"].Active)

    def test_a_star_import_gives_the_api_only(self):
        ns: dict = {}
        exec("from maisecrets.detection import *", ns)
        self.assertEqual({k for k in ns if not k.startswith("__")}, API)

    def test_a_library_caller_imports_the_package_and_nothing_of_the_plugin(self):
        r = fresh('''
import json
from maisecrets.detection import Active, Detector, Host, NO_REFERENCES, NO_SOURCES
d = Detector(regions=Active(regions=("generic", "us"), languages=("en",), source="lib"),
             sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="lib", year=2030))
kinds = [m.kind for m in d.findings(sys.argv[2], channel="tool")]
print(json.dumps([kinds, sorted(m for m in sys.modules if m.startswith("maisecrets"))]))
''', "SSN: " + "-".join(("536", "22", "8726")))
        self.assertEqual(r.returncode, 0, r.stderr)
        kinds, mods = json.loads(r.stdout)
        self.assertEqual(kinds, ["us-ssn#2"], "the premise: the scan ran")
        outside = [m for m in mods if m not in ("maisecrets", "maisecrets.detection")
                   and not m.startswith("maisecrets.detection.")]
        self.assertEqual(outside, [], "a library caller loads no module of the plugin and no old name")


class UserRuleTests(unittest.TestCase):
    """user_rule is the stable way to a rule of your own (docs/DETECTION.md, "The API"); LazyRegex is gone since 0.8."""

    def test_the_signature_is_the_promised_one(self):
        import inspect
        params = inspect.signature(detection.user_rule).parameters
        self.assertEqual([(n, p.default) for n, p in params.items()],
                         [("id", inspect.Parameter.empty), ("type", inspect.Parameter.empty),
                          ("pattern", inspect.Parameter.empty), ("keywords", ()), ("secret_group", 0)])
        self.assertEqual([f.name for f in __import__("dataclasses").fields(detection.Match)][:5],
                         ["kind", "type", "value", "start", "end"])

    def test_a_rule_of_your_own_finds_its_group_in_a_detector(self):
        class Mine(detection.Sources):
            def user_rules(self):
                return [detection.user_rule("order-ref", "SECRET", r"ORD-(\d{6})", keywords=("ord-",),
                                            secret_group=1)]
        d = detection.Detector(regions=detection.Active(regions=("generic",), languages=("en",), source="t"),
                               sources=Mine(), references=detection.NO_REFERENCES,
                               host=detection.Host(user="t", year=2026))
        hits = [(m.kind, m.value) for m in d.findings("ref ORD-" + "123456 done", channel="tool")]
        self.assertEqual(hits, [("user:order-ref", "123456")])

    def test_a_wrong_argument_raises_value_error(self):
        for kw in ({"id": "a b", "type": "SECRET", "pattern": "x"}, {"id": "a", "type": "secret", "pattern": "x"},
                   {"id": "a", "type": "SECRET", "pattern": "("},
                   {"id": "a", "type": "SECRET", "pattern": "x", "secret_group": 1},
                   {"id": "a", "type": "SECRET", "pattern": "x", "keywords": ("",)}):
            with self.subTest(kw=kw):
                with self.assertRaises(ValueError):
                    detection.user_rule(**kw)

    def test_lazy_regex_is_no_longer_a_name_of_the_package(self):
        # deprecated in 0.7.0, removed in 0.8 (docs/DETECTION.md, "The API"); the core keeps the class for itself
        with self.assertRaises(AttributeError):
            detection.LazyRegex  # noqa: B018
        with self.assertRaises(ImportError):
            exec("from maisecrets.detection import LazyRegex", {})


class TextTypeTests(unittest.TestCase):
    """scan and findings take a str and raise TypeError for anything else (docs/DETECTION.md, "The API")."""

    def setUp(self):
        self.d = detection.Detector(regions=detection.Active(regions=("generic",), languages=("en",), source="t"),
                                    sources=detection.NO_SOURCES, references=detection.NO_REFERENCES,
                                    host=detection.Host(user="t", year=2026))

    def test_a_text_that_is_not_a_str_raises_type_error(self):
        # None, b"" and 0 gave [] before 0.8, bytes and int raised whatever the first regex raised
        for text in (None, b"", b"mail: a@b.example", bytearray(b"x"), 0, 5, ["x"]):
            for call in (self.d.scan, self.d.findings, detect.scan, detect.findings):
                with self.subTest(text=type(text).__name__, call=call.__qualname__):
                    with self.assertRaisesRegex(TypeError, "text must be a str, not " + type(text).__name__):
                        call(text)

    def test_a_subclass_of_str_is_scanned_like_its_str(self):
        class Text(str):
            pass
        text = "token glpat-" + "AbCdEfGhIjKlMnOpQrSt done"
        want = [(m.kind, m.start, m.end, m.value) for m in self.d.findings(text)]
        self.assertEqual(len(want), 1, "the premise: the token is found")
        self.assertEqual([(m.kind, m.start, m.end, m.value) for m in self.d.findings(Text(text))], want)
        self.assertEqual([(m.kind, m.start, m.end, m.value) for m in self.d.scan(Text(text))], want)



class MatchReprTests(unittest.TestCase):
    """repr() and str() of a hit name its type, rule, offsets and length, never its value: a caller that logs a hit
    must not write the secret (issue #39). The value stays an attribute."""

    def test_the_repr_and_the_str_of_a_hit_hide_the_value(self):
        d = detection.Detector(regions=detection.Active(regions=("generic",), languages=("en",), source="t"),
                               sources=detection.NO_SOURCES, references=detection.NO_REFERENCES,
                               host=detection.Host(user="t", year=2026))
        token = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
        (m,) = d.findings("token " + token + " done")
        self.assertEqual(m.value, token, "the premise: the token is found, and the value is still an attribute")
        for shown in (repr(m), str(m), f"{m}", repr([m])):
            with self.subTest(shown=shown[:30]):
                self.assertNotIn(token, shown)
                self.assertNotIn(token[6:], shown)
        self.assertEqual(repr(m), f"Match(kind={m.kind!r}, type='SECRET', start=6, end={6 + len(token)}, "
                                  f"length={len(token)}, value=<hidden>)")

    def test_a_score_shows_and_two_hits_still_compare_by_their_fields(self):
        a = detection.Match("remote:hf", "NAME", "Dana " + "Okafor", 0, 11, 0.9)
        self.assertIn("score=0.9", repr(a))
        self.assertNotIn("Okafor", repr(a))
        self.assertEqual(a, detection.Match("remote:hf", "NAME", "Dana " + "Okafor", 0, 11))



class UnknownCodeTests(unittest.TestCase):
    """A region, a label language or a channel the library does not know raises ValueError with the known codes,
    as the JSON entry point refuses them (issue #39: a language code went into a file path unchecked)."""

    @staticmethod
    def detector(regions=("generic",), languages=("en",)):
        return detection.Detector(regions=detection.Active(regions=regions, languages=languages, source="t"),
                                  sources=detection.NO_SOURCES, references=detection.NO_REFERENCES,
                                  host=detection.Host(user="t", year=2026))

    def test_an_unknown_label_language_raises_value_error_with_the_known_ones(self):
        for code in ("xx", "../labels/de", "de.txt", "DE", "", "en/../de"):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "known ones: cs, da, de, en"):
                self.detector(languages=("en", code))
            with self.subTest(code=code, call="load_labels"), self.assertRaises(ValueError):
                detection.regions.load_labels(code)

    def test_an_unknown_region_raises_value_error_with_the_known_ones(self):
        for code in ("zz", "gb", "DE", "", "../de"):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "unknown region .* known ones: at, "):
                self.detector(regions=("generic", code))

    def test_the_library_and_the_entry_point_take_the_same_regions_and_languages(self):
        from maisecrets.detection import contract
        for code in sorted(contract.known_regions()):
            with self.subTest(region=code):
                self.detector(regions=("generic", code))
        for code in detection.regions.label_languages_available():
            with self.subTest(language=code):
                self.detector(languages=("en", code))
        for field, code in (("regions", "zz"), ("languages", "xx")):
            request = {"contract": contract.CONTRACT, "text": "x", "channel": "tool", "regions": ["generic"],
                       "languages": ["en"]}
            request[field] = request[field] + [code]
            with self.subTest(field=field), self.assertRaises(contract.RequestError):
                contract.parse(json.dumps(request).encode())

    def test_a_config_and_a_system_locale_without_rules_never_raise_and_their_codes_are_left_out(self):
        # review of the branch: Detector(regions=resolve(cfg)) raised for is_IS, `eu` or a typo, which the plugin's
        # config path ignored before; resolve() leaves those codes out and says so in `source`
        for cfg, locale, want in (({"regions": ["auto"]}, "is_IS", ("generic",)),
                                  ({"regions": ["auto", "eu", "dee"]}, "de_DE", ("generic", "de")),
                                  ({"regions": ["generic", "zz", "us"]}, "C", ("generic", "us"))):
            with self.subTest(cfg=cfg, locale=locale):
                active = detection.resolve_regions(cfg, locale=locale)
                self.assertEqual(active.regions, want)
                d = detection.Detector(regions=active, sources=detection.NO_SOURCES,
                                       references=detection.NO_REFERENCES, host=detection.Host(user="t", year=2026))
                self.assertEqual(d.findings("hello"), [])
        self.assertIn("eu has no rules", detection.resolve_regions({"regions": ["eu"]}, locale="C").source)

    def test_a_function_that_gives_an_unknown_code_raises_at_the_rule_load(self):
        for regions, languages in ((("generic", "eu"), ("en",)), (("generic",), ("en", "xx"))):
            d = detection.Detector(regions=lambda r=regions, g=languages: detection.Active(r, g, "f"),
                                   sources=detection.NO_SOURCES, references=detection.NO_REFERENCES,
                                   host=detection.Host(user="t", year=2026))
            with self.subTest(regions=regions, languages=languages), self.assertRaisesRegex(ValueError, "unknown"):
                d.findings("hello")
        good = detection.Detector(regions=lambda: detection.Active(("generic", "de"), ("en", "de"), "f"),
                                  sources=detection.NO_SOURCES, references=detection.NO_REFERENCES,
                                  host=detection.Host(user="t", year=2026))
        self.assertEqual(good.findings("hello"), [])

    def test_an_unknown_channel_raises_value_error(self):
        d = self.detector()
        for call in (d.scan, d.findings, d.findings_with, detect.scan, detect.findings):
            for channel in ("bogus", "Tool", "", None):
                with self.subTest(call=call.__qualname__, channel=channel):
                    with self.assertRaisesRegex(ValueError, "unknown channel .* prompt, tool"):
                        call("hello", channel=channel)
        for channel in ("prompt", "tool"):
            self.assertEqual(d.findings("hello", channel=channel), [])


class OldNamesTests(unittest.TestCase):
    def test_each_old_name_is_the_module_of_the_package(self):
        import importlib
        for old, new in OLD_NAMES.items():
            with self.subTest(old):
                self.assertIs(importlib.import_module(f"maisecrets.{old}"),
                              importlib.import_module(f"maisecrets.detection.{new}"))

    def test_a_patch_through_the_old_name_reaches_the_core(self):
        text = "SSN: " + "-".join(("536", "22", "8726"))
        d = detection.Detector(regions=detection.Active(regions=("generic", "us"), languages=("en",), source="t"),
                               sources=detection.NO_SOURCES)
        self.assertEqual([m.kind for m in d.scan(text, channel="tool")], ["us-ssn#2"], "the premise")
        off = detection.Detector(regions=detection.Active(regions=("generic", "us"), languages=("en",), source="t"),
                                 sources=detection.NO_SOURCES)
        with mock.patch.object(detect, "allow_list", return_value=(frozenset(), frozenset({"us-ssn"}))):
            self.assertEqual([m.kind for m in off.scan(text, channel="tool")], [])

    def test_each_old_name_imports_first_in_a_fresh_process(self):
        for old, new in OLD_NAMES.items():
            with self.subTest(old):
                r = fresh(f"import maisecrets.{old}\n"
                          f"assert sys.modules['maisecrets.{old}'] is sys.modules['maisecrets.detection.{new}']\n")
                self.assertEqual(r.returncode, 0, r.stderr)
        for new in set(OLD_NAMES.values()):
            with self.subTest(new):
                r = fresh(f"import maisecrets.detection.{new}\n")
                self.assertEqual(r.returncode, 0, r.stderr)


class DataTests(unittest.TestCase):
    def test_the_rule_data_lies_next_to_the_core(self):
        self.assertEqual(detect.RULES_DIR, ROOT / "maisecrets" / "detection" / "rules")
        for name in ("betterleaks.json", "detect_secrets.json", "presidio.json", "own_secret_rules.json",
                     "prefixes.txt", "words_en.txt", "bip39_english.txt", "public_test_values.txt"):
            with self.subTest(name):
                self.assertTrue((detect.RULES_DIR / name).is_file())
        self.assertTrue(list((detect.RULES_DIR / "labels").glob("*.txt")))

    def test_the_plugin_keeps_only_its_own_two_files(self):
        self.assertEqual(sorted(p.name for p in (ROOT / "maisecrets" / "rules").iterdir()),
                         ["freemail_domains.txt", "term_stoplist.txt"])
        from maisecrets import placeholder, terms
        self.assertTrue(terms.stoplist(), "terms.py reads its stop list from maisecrets/rules")
        self.assertIn("gmail.com", placeholder.freemail_domains(), "placeholder.py reads its list from there")


if __name__ == "__main__":
    unittest.main()
