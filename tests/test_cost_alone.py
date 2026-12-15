"""Cost bounds in CPU seconds. Load from the other test files raises the CPU time of a call too, so
scripts/run_tests_parallel.py runs this file after the others, alone (RUN_ALONE)."""
from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
Path(os.environ["MAISECRETS_HOME"]).mkdir(parents=True, exist_ok=True)
Path(os.environ["MAISECRETS_HOME"], "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import hooks  # noqa: E402
from maisecrets.vault import Vault  # noqa: E402
import _hygiene  # noqa: E402


def tearDownModule():  # noqa: N802 - unittest hook
    _hygiene.assert_pristine()


class CostTests(unittest.TestCase):
    def test_post_tool_over_a_megabyte_with_25_resolved_keys_stays_far_below_the_watchdog(self):
        """The cost is counted: one keyed fingerprint per distinct candidate, however often a token
        repeats. A wall-clock bound of 5 s held on any machine and failed on a busy runner at the same
        code (suite review, 2026-09-27); the count is the same everywhere. The time bound reads the
        CPU time of the process: half the watchdog (#174)."""
        from unittest import mock
        v = Vault()
        keys = []
        for i in range(25):
            e = v.put(f"resolved-value-{i:02d}-QzT9xW", "SECRET", "manual", session="S1")
            self.assertEqual(v.record_resolve(e.key, "S1", "mcp__x__y", "{}"), "ok")
            keys.append(e)
        filler = ("lorem ipsum dolor sit amet " * 40 + "\n") * 950
        text = filler + " ".join(f"token {e.key}=resolved-value-{i:02d}-QzT9xW" for i, e in enumerate(keys))
        self.assertGreater(len(text), 1_000_000)
        calls = {"n": 0}
        real = Vault.fingerprint

        def counted(self, value):
            calls["n"] += 1
            return real(self, value)
        started, cpu = time.monotonic(), time.process_time()
        with mock.patch.object(Vault, "fingerprint", counted):
            out = hooks.post_tool({"tool_name": "Bash", "session_id": "S1", "prompt_id": "p",
                                   "tool_response": {"stdout": text}})
        took, work = time.monotonic() - started, time.process_time() - cpu
        # 105 fingerprints for this text (measured 2026-09-27); without the dedupe 1 106
        self.assertLess(calls["n"], 500, "a repeated token or line was fingerprinted again")
        # #174: the bound is the CPU time of this process, not the wall clock. Alone on a GitHub runner the call took
        # 2.0 to 2.8 s (Windows) and 2.2 to 3.2 s (macOS). Beside the other test files the CPU time reached 8.0 to
        # 8.7 s on Windows at unchanged code (#197), so this file runs alone
        watchdog = hooks.WATCHDOG_SECONDS["post-tool"]
        self.assertLess(work, watchdog / 2, f"post-tool worked {work:.1f}s (wall {took:.1f}s) on 1 MB; the "
                                            f"watchdog fires at {watchdog} s")
        redacted = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
        self.assertNotIn("QzT9xW", redacted)


if __name__ == "__main__":
    unittest.main()
