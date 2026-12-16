"""Each test starts with the Claude Code client of vault_refs, whatever an earlier test left (#205).

The hook dispatcher sets the client of each payload in a process global; a test that sent a Codex payload left
"codex", and a later test that called the hooks past the dispatcher read Codex's server list. tests/_isolate.py
sets the client back before each test. The two tests run in this order (unittest sorts them by name).

Run: python3 -m unittest tests.test_client_starts_fresh -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import vault_refs  # noqa: E402


class ClientStartsFreshTests(unittest.TestCase):
    def test_a_leaves_the_codex_client(self):
        vault_refs.use_client("codex")
        self.assertTrue(vault_refs.is_codex(), "premise: the client is Codex now")

    def test_b_starts_with_the_claude_code_client(self):
        self.assertFalse(vault_refs.is_codex(), "the test before left Codex; this one starts with Claude Code")


if __name__ == "__main__":
    unittest.main()
