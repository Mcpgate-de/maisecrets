"""A differential fuzz of the record scan: each labelled target string next to each neighbour field, in both orders,
scanned as one record (leaves.findings_by_leaf) and alone after its label. A finding of the string alone that the
record does not cover is a loss. The documented exclusions (docs/DETECTION.md, the record guarantee) are the only
losses allowed, and record_fuzz_expected.json lists each one: a new loss fails, and a listed loss that is gone fails
too, so the list stays the truth (#193, #198). An AI gateway that drops its own per-string scan tests the same cases.
Synthetic values, built from parts (record_fuzz_cases.py).

Regenerate the list after a deliberate change: python3 tests/test_record_fuzz.py --write"""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

import record_fuzz_cases as cases  # noqa: E402
from maisecrets.detection import Detector, leaves as L  # noqa: E402

EXPECTED = HERE / "record_fuzz_expected.json"


def _alone(detector, path, value) -> set:
    label = L.label(path)
    lead = f"{label}: " if label else ""
    return {(m.start - len(lead), m.end - len(lead), m.type)
            for m in detector.findings(lead + value, channel="tool") if m.start >= len(lead)}


def losses(detector) -> tuple:
    """(targets with a finding alone, the losses as sorted rows [target, neighbour, order, kind, type])."""
    out, positive = set(), 0
    for i, (lab, value) in enumerate(cases.TARGETS):
        alone = _alone(detector, (lab,), value)
        if not alone:
            continue
        positive += 1
        for j, (nl, nv) in enumerate(cases.NEIGH):
            if nl == lab:
                nl += "_x"
            for order, obj in (("before", {nl: nv, lab: value}), ("after", {lab: value, nl: nv})):
                got = {(m.start, m.end, m.type) for leaf, m in L.findings_by_leaf(detector, obj)
                       if leaf is not None and leaf.path == (lab,)}
                for s, e, t in alone:
                    if not any(a <= s and b >= e for a, b, _t in got):
                        out.add((i, j, order, "lost", t))
                    elif not any(a <= s and b >= e and u == t for a, b, u in got):
                        out.add((i, j, order, "type", t))
    return positive, sorted(list(r) for r in out)


class RecordFuzzTests(unittest.TestCase):
    def test_a_record_loses_only_the_listed_findings(self):
        positive, got = losses(Detector())
        self.assertGreaterEqual(positive, 60, "premise: most targets have a finding alone")
        self.assertGreaterEqual(len(cases.NEIGH), 126, "premise: the neighbour list is whole")
        want = json.loads(EXPECTED.read_text(encoding="utf-8"))["losses"]
        new = [r for r in got if r not in want]
        gone = [r for r in want if r not in got]

        def show(rows):
            return "\n".join(f"  {cases.TARGETS[i][0]}={cases.TARGETS[i][1][:30]!r} | {cases.NEIGH[j][0]}="
                             f"{cases.NEIGH[j][1][:30]!r} | {o} {k} {t}" for i, j, o, k, t in rows[:40])
        self.assertEqual(new, [], "a record loses a finding the string alone keeps:\n" + show(new))
        self.assertEqual(gone, [], "a listed loss is gone; regenerate the list (--write):\n" + show(gone))


if __name__ == "__main__":
    if "--write" in sys.argv:
        positive, rows = losses(Detector())
        EXPECTED.write_text(json.dumps({"targets_with_a_finding": positive, "losses": rows}, indent=0) + "\n",
                            encoding="utf-8")
        print(f"{len(rows)} losses of {positive} targets written to {os.path.relpath(EXPECTED)}")
    else:
        unittest.main()
