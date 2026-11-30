"""docs/ADMIN.md states no count that a belief or scenario merge request changes (derived_counts.py, #122)."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import derived_counts  # noqa: E402


class DerivedCountsTests(unittest.TestCase):
    def test_the_old_count_lines_are_refused(self):
        old = ("python3 harness/run.py                 # 86 scenarios against a fake upstream\n"
               "python3 harness/codex.py [--real]      # 20 scenarios through codex exec (five need --real)\n"
               "python3 scripts/replay_can_fail.py     # 703 proofs: each path of the 22 invariant beliefs\n")
        self.assertEqual(len(derived_counts.stated_counts(old)), 3)

    def test_a_count_in_another_order_or_form_is_refused_too(self):
        for line in ("python3 harness/run.py   # scenarios: 86", "python3 harness/codex.py  # runs 20 test scenarios",
                     "python3 scripts/replay_can_fail.py  # there are 22 invariant beliefs",
                     "python3 scripts/replay_can_fail.py  # 703 Proofs", "python harness/run.py # 86 scenarios",
                     "    python3 harness/run.py   # 86 scenarios", "python3 -u harness/run.py # 86 scenarios",
                     "- `python3 harness/run.py` # 86 scenarios"):
            with self.subTest(line=line):
                self.assertEqual(derived_counts.stated_counts(line), [line])

    def test_a_command_line_without_a_count_passes(self):
        text = ("python3 harness/run.py   # the Claude Code scenarios against a fake upstream\n"
                "python3 -m unittest discover -s tests -v               # about 30 seconds\n")
        self.assertEqual(derived_counts.stated_counts(text), [])

    def test_the_tree_passes_and_prints_each_count(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "derived_counts.py")], capture_output=True,
                           text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.count("[ok ]"), 3, r.stdout)


if __name__ == "__main__":
    unittest.main()
