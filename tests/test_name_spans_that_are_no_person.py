"""A name span of the name service that has no shape of a person is dropped: a span with a digit or an initial and
acronyms (#93), a technical acronym alone ("NER"), an observability product (#93), a greeting phrase (#95). The rule
is `remote.is_no_person`, which a caller that applies the spans itself (the gateway) asks too, and the remote path
applies it to every NAME span.
Real names of the same texts stay names. The names here are invented.

Run: python3 -m unittest tests.test_name_spans_that_are_no_person -v
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import remote as rm  # noqa: E402
from test_remote_detector import Service  # noqa: E402


class SpanRuleTests(unittest.TestCase):
    def test_a_digit_an_initial_with_acronyms_or_an_observability_product_is_no_person(self):
        for span in ("G. PII", "D8", "(D8)", "A1 B2", "Loki", "B. MCP", "C. API", " A. API ", "X. API SQL",
                     "Prometheus", "Mimir", "Kibana", "Windmill", "Metabase", "Grafana Loki", "PR42"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_no_person(span))
                self.assertTrue(rm.is_no_person_in(f"see {span} here", 4, 4 + len(span)))

    def test_a_programming_language_or_build_tool_alone_is_no_person(self):
        # "Kotlin" in a Kotlin repository was masked as a name (field report, 0.9.35). None of these words is a gold
        # person span of its own in Nemotron test or Gretel (the list acts on a span of the word alone)
        for span in ("Kotlin", "kotlin", "KOTLIN", "JavaScript", "TypeScript", "Golang", "Gradle", "Android",
                     "Python", "PYTHON", "Java", "Rust", "rust"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_no_person(span))
        # Swift alone is a gold person span 3 times; Rust stands in gold names only inside a longer name, such as a
        # double surname: those stay names
        for span in ("Swift", "Kotlin Brakel", "Lena Brakel-Rust", "Rust-Brakel", "Jonte Rust", "Rust Brakel",
                     "Python Brakel", "Java Brakel"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span), "a name, or a full name with the word, stays a name")

    def test_a_name_of_the_same_shapes_stays_a_name(self):
        # an initial and a surname, an all-caps name, a short name, an initial and a long caps word
        for span in ("Mara Feldkamp", "Jonte Brakel", "JONAS WEBER", "Li", "G. Feldkamp", "G. FELDKAMP", "G. VOSKA",
                     "G. PIIX Y", "G PII", "Jaeger"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_a_class_name_an_import_line_imports_is_no_person_but_a_joined_name_in_prose_stays(self):
        # #172: class names in an import line were masked as names; Gate A: the shape alone also took joined names
        for text, word in (("from .jira_oauth import JiraOAuthHandler", "JiraOAuthHandler"),
                           ("from .oauth import (NotionOAuthHandler, GitLabOAuthHandler)", "GitLabOAuthHandler"),
                           ("from .oauth import Base as B, JiraOAuthHandler", "JiraOAuthHandler"),
                           ("import { getElementById } from './dom'", "getElementById"),
                           ("x = 1\n    import JiraOAuthHandler", "JiraOAuthHandler")):
            with self.subTest(text=text):
                at = text.index(word)
                self.assertTrue(rm.is_no_person_in(text, at, at + len(word)))
        for text, word in (("Dr. DeLaCruz called.", "DeLaCruz"), ("Thanks, MackenzieMcDonald", "MackenzieMcDonald"),
                           ("import McDonald", "McDonald"), ("Please import the file of JoDeLaCruz", "JoDeLaCruz"),
                           ("import the contacts of MaryJaneWatson into the CRM", "MaryJaneWatson"),
                           ("import data from JoDeLaCruz today", "JoDeLaCruz"),
                           ("import MaryJaneWatson's notes now", "MaryJaneWatson"),
                           ("JiraOAuthHandler", "JiraOAuthHandler")):
            with self.subTest(text=text):
                at = text.index(word)
                self.assertFalse(rm.is_no_person_in(text, at, at + len(word)))
                self.assertFalse(rm.is_no_person(word))

    def test_a_short_caps_surname_after_an_initial_or_a_name_with_a_digit_stays_a_name(self):
        # Gate B: a form or a label writes an initial and a surname of 2 to 4 capitals; a name runs into a user name's
        # digit or a footnote mark, and the remote path widens the span over it. Tempo and Jaeger are surnames
        for span in ("J. LEE", "T. KOCH", "M. KIM LEE", "A. API LEE", "Feldkamp2", "Feldkamp¹",
                     "Mara Feldkamp2", "Team7", "Ola7", "Li2", "Wu1", "B. RAU", "Tempo", "Jaeger"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_a_technical_acronym_alone_is_no_person(self):
        # "NER" alone was masked as a person in a Cowork session (0.9.22): a word of ACRONYMS is never a surname
        for span in ("NER", " NER ", "MCP", "PII", "API"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_no_person(span))
                self.assertTrue(rm.is_no_person_in(f"the {span} service", 4, 4 + len(span)))

    def test_a_common_word_alone_in_capitals_is_no_person(self):
        # "NEUTRAL" was masked as a person name (live probe, 2026-11-22)
        for span in ("NEUTRAL", " NEUTRAL ", "WARNING", "TODO"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_no_person(span))
                self.assertTrue(rm.is_no_person_in(f"the {span} label", 4, 4 + len(span)))
        # in title case, or next to another word, the service's answer stands
        for span in ("Neutral", "NEUTRAL WEBER"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_an_acronym_word_not_in_capitals_stays_a_name(self):
        # "Ner" and "Api" are given names: only the capitals make the word an acronym
        for span in ("Ner", "ner", "Api", " Mcp "):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_a_short_mixed_case_acronym_is_no_person(self):
        # #315: a word of 4 or 5 letters with at least 3 capitals and a small letter; 0 of 143,639 gold names
        for span in ("SSoT", "(SSoT)", " DBaaS ", "MFAs", "APIs", "SSoT.", "[SSoT]", "( SSoT )", "E\u0301TSa"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_no_person(span))

    def test_a_dropped_acronym_holds_its_place_so_no_wider_span_takes_an_address(self):
        # Gate A round 3 of #315: with the acronym dropped, the wider NAME took the place and the ADDRESS that
        # reaches past it was refused: its last letters stayed visible. Every character base masks stays masked.
        import time
        text = "SSoT River Lane"
        spans = [(0, 4, "NAME", 0.9), (0, 10, "NAME", 0.9), (5, 15, "ADDRESS", 0.9)]
        kept = rm._Keeper(text, []).add(spans, time.monotonic() + 30)
        self.assertEqual(kept, [(5, 15, "ADDRESS", 0.9)])

    def test_a_name_with_one_or_two_capitals_or_a_longer_word_stays_a_name(self):
        # 2 capitals ("SaaS", "OAuth", a name with a capital inside) is the shape of 19 gold names: not dropped
        # Gate B: a surname in capitals after a small prefix (genealogy, passenger lists, forms)
        for span in ("McRae", "DeVos", "LeBlanc", "Sass", "SAAS", "McKAYs", "ABCdef", "SSo T", "SaaS", "OAuth",
                     "ABC\u2170", "GRO\u00df", "PREU\u00df", "GRO\u00dfE", "MU\u00f1OZ", "JOS\u00e9",
                     "McKAY", "LeROY", "DuPRE", "h\u00c1RA", "(McKAY)"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_a_short_name_that_is_no_acronym_stays_a_name(self):
        for span in ("Lee", "Kim", "Nera", "NER Lee", "Lee NER", "Neri"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_a_greeting_phrase_is_no_person(self):
        for span in ("Hallo Ihr Lieben", "Ihr Lieben", "Hallo zusammen", "Liebe alle", "Hallo Ihr Lieben,",
                     "hallo Leute", "Hi Team", "Hi Guys", "Hello everyone", "Hey folks", "Hi all", "Hello people"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_greeting_phrase(span))
                self.assertTrue(rm.is_no_person(span))

    def test_guys_and_folks_alone_are_no_person_but_guy_is_a_name(self):
        # field report 2026-11-27: "Hi Guys" in a prompt; the name service marked "Guys" alone, and the mod showed it
        # as a stored name. The plural addresses a group and is never one person
        for span in ("Guys", "guys", "Folks"):
            with self.subTest(span=span):
                self.assertTrue(rm.is_no_person(span))
        for span in ("Guy", "Guy Example"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_no_person(span))

    def test_a_greeting_with_a_name_or_an_address_word_alone_stays(self):
        for span in ("Hallo Anke", "Liebe Frau Feldkamp", "Ihr", "Sie", "Du", "Ihr Feldkamp", "Du Bois",
                     "alle zusammen"):
            with self.subTest(span=span):
                self.assertFalse(rm.is_greeting_phrase(span))
                self.assertFalse(rm.is_no_person(span))


class RemotePathTests(unittest.TestCase):
    """The eight texts of #93: the service marks every span below as a person; only the names stay."""

    def _kept(self, text: str, words: tuple) -> list:
        def answer(t):
            out = []
            for word in words:
                at = t.find(word)
                out.append({"entity_group": "PER", "start": at, "end": at + len(word), "score": 0.95, "word": word})
            return out
        svc = Service(answer=answer)
        self.addCleanup(svc.close)
        spans, status = rm.RemoteDetector(svc.url).ask(text, [])
        self.assertEqual(status.state, "ok")
        return [text[s:e] for s, e, _t, _sc in spans]

    def test_the_texts_without_a_person_stay_clear(self):
        for text, word in (("| G. PII outbound | CHOICE_REQUIRED |", "G. PII"),
                           ("We chose option (D8) for the release.", "D8"),
                           ("The logs are in Loki for six days.", "Loki"),
                           ("See B. MCP and C. API in the table.", "B. MCP"),
                           ("Hallo Ihr Lieben, wie geht es euch?", "Hallo Ihr Lieben")):
            with self.subTest(text=text):
                self.assertEqual(self._kept(text, (word,)), [])

    def test_a_technical_acronym_alone_stays_clear(self):
        for text, word in (("Is the NER service on?", "NER"), ("Which NER model runs?", "NER")):
            with self.subTest(text=text):
                self.assertEqual(self._kept(text, (word,)), [])

    def test_a_product_word_after_a_title_is_a_surname(self):
        # Gate B of the follow-up to #142: "Rust" is a surname too; a title right before it shows the person. A
        # greeting does not ("Hi Claude" is how people talk to the assistant)
        for text, word in (("Mr Rust called about the invoice.", "Rust"), ("Mr. Java called.", "Java"),
                           ("Herr Rust hat angerufen.", "Rust"), ("Frau Python ruft morgen an.", "Python"),
                           ("Ask Dr. Kotlin first.", "Kotlin"), ("Mrs Jenkins will sign it.", "Jenkins"),
                           ("Bitte an Herrn Rust senden.", "Rust"), ("Hr. Rust kommt.", "Rust"),
                           ("Fr. Rust kommt.", "Rust"), ("Prof. Rust liest.", "Rust"),
                           ("Herr Prof. Rust liest.", "Rust"), ("Herr Dr. med. Rust operiert.", "Rust"),
                           ("Frau Dipl.-Ing. Rust plant.", "Rust")):
            with self.subTest(text=text):
                self.assertEqual(self._kept(text, (word,)), [word])
        for text, word in (("Hi Claude, the build is green.", "Claude"), ("Hallo Rust ist schnell.", "Rust"),
                           ("Rust 1.83 is out, said Mr Brakel.", "Rust"), ("MR Python job", "Python"),
                           ("Ms A1 B2 is the plan.", "A1 B2")):     # only a product word: a code stays no person
            with self.subTest(text=text):
                self.assertNotIn(word, self._kept(text, (word,)))

    def test_a_class_name_in_an_import_line_stays_clear_and_a_joined_name_in_prose_stays(self):
        text = "from .jira_oauth import JiraOAuthHandler\n"
        self.assertEqual(self._kept(text, ("JiraOAuthHandler",)), [])
        for text, word in (("Dr. DeLaCruz called.", "DeLaCruz"), ("Ask MackenzieMcDonald today.", "MackenzieMcDonald"),
                           ("import the contacts of MaryJaneWatson today", "MaryJaneWatson")):
            with self.subTest(text=text):
                self.assertEqual(self._kept(text, (word,)), [word])

    def test_a_programming_language_in_a_tool_result_stays_clear(self):
        for text, word in (("BUILD SUCCESSFUL: Kotlin 2.0.21, 14 files", "Kotlin"),
                           ("The app is written in Kotlin.", "Kotlin")):
            with self.subTest(text=text):
                self.assertEqual(self._kept(text, (word,)), [])

    def test_the_names_stay_names(self):
        for text, word in (("Thanks, Mara Feldkamp", "Mara Feldkamp"),
                           ("Kontakt: Jonte Brakel", "Jonte Brakel"),
                           ("PAYEE: JONAS WEBER\nIBAN: SEE ABOVE", "JONAS WEBER"),
                           ("Hi Li, the build is green.", "Li"),
                           ("Hallo Anke, wie geht es dir?", "Hallo Anke"),
                           ("Paket fuer Herrn Feldkamp¹ ist da.", "Feldkamp¹"),
                           ("Gruss, Mara Feldkamp2 aus Hamburg", "Mara Feldkamp2")):
            with self.subTest(text=text):
                self.assertEqual(self._kept(text, (word,)), [word])


if __name__ == "__main__":
    unittest.main()
