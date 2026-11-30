"""harness/_settle.py: a turn of the pty harnesses ends when its thing exists and the client was quiet after that, and
never later than the old fixed wait (#122). A fake clock: no client, no sleep."""
import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir

spec = importlib.util.spec_from_file_location("_harness_settle", ROOT / "harness" / "_settle.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


class SettleTests(unittest.TestCase):
    def assertEnds(self, got, want):
        """The result, and the time within the 0.1 s steps of the pump."""
        self.assertEqual(got[0], want[0], got)
        self.assertAlmostEqual(got[1], want[1], delta=0.25, msg=got)

    def settle(self, output_at=(), ready_at=None, end_at=None, limit=10.0, quiet=2.0):
        """`output_at`: times at which the terminal gives bytes; `ready_at`: from when ready() is true; `end_at`: from
        when the client is gone. Returns (result, the time settle returned)."""
        now = [0.0]

        def pump(secs):
            if end_at is not None and now[0] >= end_at:
                return None
            t0 = now[0]
            now[0] += secs
            return any(t0 <= t < now[0] for t in output_at)
        with mock.patch.object(H.time, "time", lambda: now[0]):
            got = H.settle(pump, limit, lambda: ready_at is not None and now[0] >= ready_at, quiet)
        return got, round(now[0], 1)

    def test_the_quiet_counts_from_the_moment_the_thing_exists(self):
        # the terminal was quiet long before the request: the turn still waits its quiet after the request
        self.assertEnds(self.settle(ready_at=5.0), (True, 7.0))

    def test_output_after_the_thing_starts_the_quiet_again(self):
        self.assertEnds(self.settle(output_at=(1.0, 5.5, 6.0), ready_at=5.0), (True, 8.1))

    def test_a_turn_that_never_ends_waits_the_old_limit(self):
        self.assertEnds(self.settle(ready_at=None, limit=12.0), (False, 12.0))
        self.assertEnds(self.settle(output_at=[t / 10 for t in range(0, 200, 5)], ready_at=1.0), (False, 10.0))

    def test_a_client_that_ended_ends_the_wait(self):
        self.assertEnds(self.settle(ready_at=None, end_at=3.0), (False, 3.0))


if __name__ == "__main__":
    unittest.main()
