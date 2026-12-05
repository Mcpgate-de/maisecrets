"""The line endings of the plugin's files stay what the plugin directory validated.

The directory refuses a .gitattributes rule that sets line endings (text, eol, crlf) without eol=lf: installed files
could then differ from the validated ones ("A line-ending rule in .gitattributes", 2026-12-05). A batch file keeps CRLF
with -text: its bytes are stored as they are, CRLF in the repository, and every checkout and download gets them.

Run: python3 -m unittest tests.test_gitattributes -v
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def rules() -> list:
    out = []
    for line in (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines():
        parts = line.split("#", 1)[0].split()
        if parts:
            out.append((parts[0], parts[1:]))
    return out


class GitattributesTests(unittest.TestCase):
    def test_no_rule_sets_line_endings_other_than_lf(self):
        for pattern, attrs in rules():
            sets = [a for a in attrs if a in ("text", "crlf", "text=auto") or a.startswith(("eol=", "text="))]
            with self.subTest(pattern=pattern):
                if sets:
                    self.assertIn("eol=lf", attrs, f"{pattern} sets line endings without eol=lf: {sets}")

    def test_a_batch_file_keeps_its_crlf_bytes(self):
        self.assertIn(("hooks/run.cmd", ["-text"]), rules())
        data = (ROOT / "hooks" / "run.cmd").read_bytes()
        self.assertGreater(data.count(b"\r\n"), 10, "the premise: the file has lines")
        self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), "a line of hooks/run.cmd ends in LF alone")


if __name__ == "__main__":
    unittest.main()
