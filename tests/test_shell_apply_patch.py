"""Codex: an apply_patch heredoc sent through the shell with a placeholder is refused and names the apply_patch tool
(#180).

The Bash hook's rewrite hid the heredoc from Codex, which then ran apply_patch as a shell command: on Linux there is
none (exit 127, no file). The apply_patch tool takes the placeholder on every platform. A heredoc with no placeholder,
Claude Code, and another command with a placeholder keep their way. Synthetic values.

Run: python3 -m unittest tests.test_shell_apply_patch -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks  # noqa: E402
from maisecrets.vault import Vault, load_config  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402

OPEN, CLOSE = chr(0x27E6), chr(0x27E7)


def patch(line: str) -> str:
    return f"apply_patch <<EOF\n*** Begin Patch\n*** Add File: notes.txt\n+{line}\n*** End Patch\nEOF\n"


class ShellApplyPatchTests(unittest.TestCase):
    def setUp(self):
        hooks._live_cache.clear()
        self.ref = OPEN + Vault(load_config()).put("patch-probe-value-7781", "SECRET", "test", session="S1").key + CLOSE

    def pre(self, command: str, client: dict) -> dict:
        hooks._live_cache.clear()
        return hooks.pre_tool({"tool_name": "Bash", "tool_input": {"command": command}, "session_id": "S1",
                               "tool_use_id": "t180", **client})

    def test_codex_refuses_a_shell_patch_with_a_placeholder_and_names_the_tool(self):
        for command in (patch(self.ref), "cd sub && " + patch(self.ref), "cd 'my dir' && " + patch(self.ref),
                        'cd "my dir" && ' + patch(self.ref), "cd my\\ dir && " + patch(self.ref),
                        "cd -- sub && " + patch(self.ref), patch(self.ref).replace("apply_patch", "applypatch", 1)):
            with self.subTest(command=command[:20]):
                out = self.pre(command, CODEX)
                spec = out.get("hookSpecificOutput", {})
                self.assertEqual(spec.get("permissionDecision"), "deny", out)
                self.assertIn("apply_patch tool", spec.get("permissionDecisionReason", ""))

    def test_a_long_escaped_folder_is_read_at_once(self):
        # Gate B: (?:\\.|\S)+ backtracked exponentially on `cd ` and many escaped characters with no patch after
        import time
        t = time.monotonic()
        self.pre("cd " + "\\a" * 40 + " x " + self.ref, CODEX)
        self.assertLess(time.monotonic() - t, 2.0)

    def test_other_forms_keep_their_way(self):
        self.assertNotEqual(self.pre(patch("hello"), CODEX).get("hookSpecificOutput", {}).get("permissionDecision"),
                            "deny", "no placeholder: Codex intercepts the heredoc itself")
        other = self.pre("printf %s " + self.ref + " > notes.txt", CODEX)
        claude = self.pre(patch(self.ref), CLAUDE)
        if os.name == "nt":
            # Codex on Windows gets no value in Bash at all (C27): its own refusal, never the patch one
            self.assertNotIn("apply_patch tool", str(other))
            return
        self.assertIn("updatedInput", other.get("hookSpecificOutput", {}), "another command is rewritten as before")
        # Claude Code has no apply_patch: its heredoc gets the value through the rewrite, as any command
        self.assertIn("updatedInput", claude.get("hookSpecificOutput", {}), claude)
        self.assertNotIn("apply_patch tool", str(claude))


if __name__ == "__main__":
    unittest.main()
