"""The release size check fails over the limit and only warns near it (scripts/check_release_sizes.py, #122)."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_release_sizes as sizes  # noqa: E402

LIMIT = sizes.tree.FILE_BYTES


class ReleaseSizeTests(unittest.TestCase):
    def check(self, rows):
        with mock.patch.object(sizes, "_shipped_sizes", lambda commit: rows):
            return sizes.too_big(), sizes.near_limit()

    def test_a_file_near_the_limit_is_a_warning_and_no_failure(self):
        big, near = self.check([("a.py", LIMIT - 40), ("b.py", LIMIT - 4_999), ("c.py", LIMIT - 5_000), ("d.py", 10)])
        self.assertEqual(big, [])
        self.assertEqual([n.split()[0] for n in near], ["a.py", "b.py"])
        self.assertIn("40 bytes left", near[0])

    def test_a_file_at_or_over_the_limit_fails_and_gets_no_warning(self):
        big, near = self.check([("a.py", LIMIT), ("b.py", LIMIT + 1)])
        self.assertEqual([b.split()[0] for b in big], ["a.py", "b.py"])
        self.assertEqual(near, [])

    def test_the_script_exits_0_on_the_tree_with_its_warnings(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "check_release_sizes.py")], capture_output=True,
                           text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("over the release file limit", r.stdout)


if __name__ == "__main__":
    unittest.main()
