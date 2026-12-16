"""The cleaned copy keeps the fields of a record apart (#204).

An unclosed vCard in one field folded the indented continuation lines of every later field into it, so an address
there lost its first characters from the finding.

Synthetic values only. Run: python3 -m unittest tests.test_cleaned_copy_fields -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

STREET = "Gro" + "&szlig;" + "e Lindenstra" + "&szlig;" + "e 5, 10115 Berlin"
ESC, BEL = "\x1b", "\x07"


def spans_at(obj, key):
    return sorted((m.start, m.end) for leaf, m in leaves.findings_by_leaf(Detector(), obj)
                  if leaf is not None and leaf.path == (key,) and m.type == "ADDRESS")


class VcardTests(unittest.TestCase):
    def test_an_unclosed_card_in_one_field_folds_no_later_field(self):
        value = STREET + "\n Tel 030 1234567"
        alone = spans_at({"address": value}, "address")
        self.assertTrue(alone, "premise: the field alone gives the address")
        rec = {"title": "card\nBEGIN:VCARD\nFN:Test", "address": value}
        self.assertEqual(spans_at(rec, "address"), alone, "the same span as the field alone")



if __name__ == "__main__":
    unittest.main()
