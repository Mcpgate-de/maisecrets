"""An OSC escape (a terminal title, ESC ] ... BEL) that opens in one field of a record and closes in a later one
must not remove the fields between them from the cleaned copy (#199). The detector removes an OSC within one line only;
the record scan writes each field on its own line."""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402
from maisecrets.detection.normalise import _ANSI_RE  # noqa: E402

ESC, BEL = "\x1b", "\x07"
# a street with an entity: only the cleaned copy reads it whole
STREET = "Gro&szlig;e Lindenstra&szlig;e 5, 10115 Berlin"


def found_at(obj, path):
    """(type, the text of the finding in its field) for each finding on the field at path."""
    return {(m.type, obj[path[0]][m.start:m.end]) for leaf, m in leaves.findings_by_leaf(Detector(), obj)
            if leaf is not None and leaf.path == path}


class RecordOscTests(unittest.TestCase):
    def test_an_osc_across_fields_keeps_the_fields_between(self):
        alone = {f for f in found_at({"address": STREET}, ("address",)) if f[0] == "ADDRESS"}
        self.assertTrue(alone, "premise: the field alone gives the address")
        rec = {"title": ESC + "]0;build log", "address": STREET, "end": BEL + "done"}
        self.assertLessEqual(alone, found_at(rec, ("address",)), "the same address, at the same place in its field")

    def test_an_osc_title_on_one_line_still_goes(self):
        self.assertEqual(_ANSI_RE.sub("", ESC + "]0;my title" + BEL + "Lindenallee 4"), "Lindenallee 4")
        self.assertEqual(_ANSI_RE.sub("", ESC + "]8;;https://example.com" + ESC + "\\link" + ESC + "]8;;" + ESC + "\\"),
                         "link")

    def test_an_osc_does_not_cross_a_line_break(self):
        text = ESC + "]0;open\nkeep me\n" + BEL + "end"
        self.assertIn("keep me", _ANSI_RE.sub("", text))
        self.assertIn("keep me", _ANSI_RE.sub("", text.replace("\n", "\r")))


if __name__ == "__main__":
    unittest.main()
