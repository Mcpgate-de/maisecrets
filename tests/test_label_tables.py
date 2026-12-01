"""The tables of label_starts are built ahead and equal the ones a process would build (#129).

Run: python3 -m unittest tests.test_label_tables -v
maisecrets/detection/label_tables.py holds the leading literals of each fixed regex that label_starts serves and the
case groups of each alphabet they use (scripts/gen_label_tables.py writes it). A hook process scans one text, so it
built these tables again in each process: about 11 ms of the first scan of a text of 32 KB and more. The references:
label_starts.leads_near and label_starts._canon_computed on this Python, and the group of each character as the pass
computed it before (each letter of the alphabet asked with re.fullmatch).
"""
from __future__ import annotations

import os
import re
import sys
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import gen_label_tables  # noqa: E402
from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host  # noqa: E402
from maisecrets.detection import label_starts, label_tables  # noqa: E402


def group_before(alphabet: frozenset, canon: dict, x: str):
    """label_starts._group_of as it was before #129 (each letter of the alphabet asked): the reference."""
    anyof = re.compile("|".join(re.escape(c) for c in sorted(alphabet)), re.IGNORECASE)
    if not anyof.fullmatch(x):
        return None
    to = {canon[c] for c in alphabet if re.fullmatch(re.escape(c), x, re.IGNORECASE)}
    if not to:
        return None
    return label_starts._TWO if len(to) > 1 else to.pop()


def fresh() -> None:
    for cache in (label_starts._LEADS, label_starts._CANON, label_starts._BY_GROUP, label_starts._GROUP_OF,
                  label_starts._FINDERS):
        cache.clear()
    label_starts.release()


class LabelTableTests(unittest.TestCase):
    def test_the_module_is_what_the_patterns_give_on_this_python(self):
        have = (ROOT / "maisecrets" / "detection" / "label_tables.py").read_text(encoding="utf-8")
        self.assertEqual(have, gen_label_tables.render(), "stale: run scripts/gen_label_tables.py")

    def test_each_entry_equals_the_computed_one(self):
        self.assertGreater(len(label_tables.LEADS), 20)
        for rx, room, extra in gen_label_tables.regexes():
            with self.subTest(pattern=rx.pattern[:60]):
                key = label_starts.table_key(rx.pattern, rx.flags, room)
                want = label_starts.leads_near(rx.pattern, rx.flags, room)
                self.assertEqual(label_tables.LEADS[key], None if want is None else tuple(want.items()))
        for chars, groups in label_tables.CANON.items():
            computed = label_starts._canon_computed(frozenset(chars))
            self.assertEqual(groups, "".join(computed[c] for c in chars))

    def test_the_group_of_each_character_is_the_one_computed_before(self):
        # every alphabet of the table, every code point (surrogates too), searched in C: the letters of the alphabet
        # (the old oracle) decide where a group can match; there the group must be the one the old loop gives
        every = "".join(map(chr, range(0x110000)))
        # a character without a case form matches a letter under re.IGNORECASE only when it is that letter: the
        # alternations need asking only on the letters' hits and on the characters with a case form (Gate B: asking
        # them on every code point took 2 minutes)
        cased = {c for c in every if c.lower() != c or c.upper() != c or c.casefold() != c}
        for chars in label_tables.CANON:
            alphabet = frozenset(chars)
            canon = label_starts._canon_computed(alphabet)
            anyof = re.compile("|".join(re.escape(c) for c in sorted(alphabet)), re.IGNORECASE)
            _groups, forward, backward = label_starts._group_finders(alphabet, canon)
            hits = [m.start() for m in anyof.finditer(every)]
            some = "".join(sorted(cased | set(map(chr, hits))))
            for finder in (forward, backward):
                self.assertEqual({m.group() for m in finder.finditer(some)}, set(map(chr, hits)))
            fresh()
            for cp in hits:
                x = chr(cp)
                got, want = label_starts._group_of(alphabet, canon, x), group_before(alphabet, canon, x)
                if got != want:
                    self.fail(f"U+{cp:04X}: {got!r} != {want!r}")

    def test_a_character_of_two_groups_sends_the_text_back(self):
        # a table from another runtime could split a case group: the character then matches two groups, and the text
        # must run in rx.finditer (no copy), never with a wrong copy (Gate B)
        alphabet = label_starts._ASCII | frozenset("\u017f")
        split = dict(label_starts._canon_computed(alphabet))
        split["d"] = "d"
        split["D"] = "D"
        fresh()
        self.assertIs(label_starts._group_of(alphabet, split, "D"), label_starts._TWO)
        fresh()
        rx = re.compile(r"(?i)(?<![a-z])(?:date of birth|dob)\b")
        text = "DATE OF BIRTH x Dob y date of birth " * 2000
        chars = "".join(sorted(alphabet))
        groups = "".join(split[c] for c in chars)
        tables = unittest.mock.Mock(LEADS={}, CANON={chars: groups})
        with unittest.mock.patch.object(label_starts, "_tables", lambda: tables), \
                unittest.mock.patch.object(label_starts, "_ASCII", alphabet):
            got = [m.span() for m in label_starts.finditer(rx, text)]
        fresh()
        self.assertEqual(got, [m.span() for m in rx.finditer(text)])

    def test_each_listed_runtime_has_the_form_of_the_key(self):
        # a key of another form than the entries would stop the gain on every runtime with no red test (Gate B)
        import unicodedata
        here = (sys.implementation.name, tuple(sys.version_info), unicodedata.unidata_version)
        shape = [type(x).__name__ for x in here[1]]
        self.assertGreater(len(label_tables.RUNTIMES), 5)
        for entry in label_tables.RUNTIMES:
            self.assertEqual((type(entry[0]), len(entry[1]), type(entry[2])), (str, len(here[1]), str), entry)
            self.assertEqual([type(x).__name__ for x in entry[1]], shape, entry)

    def test_the_tables_serve_only_a_checked_runtime(self):
        # a runtime the list does not hold computes every entry: another patch release, implementation or Unicode
        import unicodedata
        here = (sys.implementation.name, tuple(sys.version_info), unicodedata.unidata_version)
        with unittest.mock.patch.object(label_tables, "RUNTIMES", (here,)):
            self.assertIs(label_starts._tables(), label_tables)
        other = (here[0], here[1][:2] + (here[1][2] + 1,) + here[1][3:], here[2])
        early = (here[0], here[1][:3] + ("candidate", 2), here[2])      # a release candidate of the same version
        for runtime in ((), (other,), (("pypy",) + here[1:],), (here[:2] + ("0.0.0",),)):
            with unittest.mock.patch.object(label_tables, "RUNTIMES", runtime):
                self.assertEqual(label_starts._tables().LEADS, {}, runtime)
        with unittest.mock.patch.object(label_tables, "RUNTIMES", (here,)), \
                unittest.mock.patch.object(sys, "version_info", early[1]):
            self.assertEqual(label_starts._tables().LEADS, {}, "a release candidate takes the tables of the release")
        for runtime in ((),):
            with unittest.mock.patch.object(label_tables, "RUNTIMES", runtime):
                self.assertEqual(label_starts._tables().LEADS, {}, runtime)
                self.assertEqual(label_starts._tables().CANON, {}, runtime)
        if here not in label_tables.RUNTIMES:
            print(f"\nnote: {here} is not in label_tables.RUNTIMES: it computes the tables (the byte check above still"
                  " compares them on this runtime)")

    def test_the_first_scan_of_a_long_text_builds_no_table(self):
        line = "deploy the build, date of birth: 1970-01-0\u0031, Phone +49 30 1234567, Stra\u00dfe 5 "
        text = (line + line.upper()) * 300      # the upper case finds its places only through the case groups
        self.assertGreaterEqual(len(text), label_starts.MIN_TEXT)
        det = Detector(regions=Active(regions=("generic", "de", "us"), languages=("en", "de"), source="test"),
                       sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="test", year=2026))
        det.findings("x", channel="tool")
        fresh()
        # the table path on every runtime, also on a patch release that label_tables.RUNTIMES does not list (the byte
        # check above compares the tables on this runtime)
        import unicodedata
        here = (sys.implementation.name, tuple(sys.version_info), unicodedata.unidata_version)
        with unittest.mock.patch.object(label_starts, "_canon_computed", side_effect=AssertionError("canon")), \
                unittest.mock.patch.object(label_starts, "leads_near", side_effect=AssertionError("leads")), \
                unittest.mock.patch.object(label_tables, "RUNTIMES", (here,)):
            got = det.findings(text, channel="tool")
        read = dict(label_starts._LEADS)    # the literals the scan read from the table, as the table holds them
        self.assertTrue(any(read.values()), "the scan read no literals")
        for (pattern, flags, room), lits in read.items():
            entry = label_tables.LEADS[label_starts.table_key(pattern, flags, room)]
            self.assertEqual(lits, None if entry is None else dict(entry), pattern[:40])
        fresh()
        with unittest.mock.patch.object(label_starts, "_tables", lambda: unittest.mock.Mock(LEADS={}, CANON={})):
            want = det.findings(text, channel="tool")
        fresh()
        self.assertEqual(got, want)
        self.assertTrue(got, "the premise: the scan finds something")

    def test_an_alphabet_or_pattern_outside_the_table_is_computed(self):
        fresh()
        rx = re.compile(r"(?i)(?<![a-z])z\u014bq\w+")      # a letter that no alphabet of the table holds
        text = "z\u014aqabc " * 5000
        leads, canon = [], []
        real_leads, real_canon = label_starts.leads_near, label_starts._canon_computed
        with unittest.mock.patch.object(label_starts, "leads_near", lambda *a: leads.append(1) or real_leads(*a)), \
                unittest.mock.patch.object(label_starts, "_canon_computed",
                                           lambda a: canon.append(1) or real_canon(a)):
            got = [m.span() for m in label_starts.finditer(rx, text)]
        self.assertEqual(got, [m.span() for m in rx.finditer(text)])
        self.assertEqual((len(leads), len(canon)), (1, 1), "the pattern and its alphabet were not computed")
        self.assertIsNotNone(label_starts._LEADS[(rx.pattern, rx.flags, 0)], "the computed literals were not kept")
        fresh()


if __name__ == "__main__":
    unittest.main()
