"""tests/_timing.py measures what it claims: a quadratic call fails assert_linear, a linear call passes, and a call
that is fast only on the same text object a second time (a cache by identity, as the text index of the scan) is
measured as a first call, at both sizes.

The tests with a scripted clock pin the numbers of the policy: the factor 16, the slack, the least of the small
batches and of the two large calls, the untimed calls, the batch size, and the hang and wall limits with their
bounds. They replace the clock of tests/_timing.py, so no machine time decides them (#293).

Run: python3 -m unittest tests.test_timing_helper -v
"""
from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _timing  # noqa: E402
from _timing import assert_linear, cpu_best, cpu_per_call  # noqa: E402

WARM, SMALL, BIG = 64, 1000, 8000   # the sizes assert_linear makes for n = BIG
ORDER = [WARM, BIG, SMALL, BIG, SMALL, BIG, SMALL]


class _Clock:
    """Stands in for the module `time` of tests/_timing.py. Only the scripted calls move it."""

    def __init__(self):
        self.cpu = self.wall = 0.0

    def process_time(self) -> float:
        return self.cpu

    def perf_counter(self) -> float:
        return self.wall


class _Script:
    """A call that takes scripted time. `costs` maps a size to a list of costs, one for each call in turn, or to one
    cost for every call. A cost is CPU seconds, or (CPU seconds, wall seconds). A call past the end of a list raises."""

    def __init__(self, clock: _Clock, costs: dict):
        self.clock, self.costs, self.calls = clock, costs, []

    def __call__(self, size) -> None:
        self.calls.append(size)
        cost = self.costs[size]
        if isinstance(cost, list):
            cost = cost[self.calls.count(size) - 1]
        cpu, wall = cost if isinstance(cost, tuple) else (cost, 0.0)
        self.clock.cpu += cpu
        self.clock.wall += wall


def scripted(small, big, *, warm=0.0, big_first=0.0, **limits):
    """assert_linear on a scripted call: `small` are the costs of the three small batches (each over the batch time,
    so one call each), `big` the costs of the two timed large calls. Returns (result, the sizes in call order)."""
    clock = _Clock()
    small, big = list(small), list(big)
    small += [small[-1]] * (5 - len(small))   # the two extra turns over the bound repeat the last cost
    big += [big[-1]] * (4 - len(big))
    script = _Script(clock, {WARM: [warm], SMALL: small, BIG: [big_first, *big]})
    case = unittest.TestCase()
    with mock.patch.object(_timing, "time", clock):
        try:
            result = assert_linear(case, script, lambda k: k, BIG, **limits)
        except AssertionError:
            return None, script.calls
    return result, script.calls


def direct(fn, costs, **kw):
    """fn(script) on a scripted call of size 1. Returns (result, number of calls)."""
    clock = _Clock()
    script = _Script(clock, {1: costs})
    with mock.patch.object(_timing, "time", clock):
        result = fn(script, 1, **kw)
    return result, len(script.calls)


class ScriptedAssertLinearTests(unittest.TestCase):
    S = 0.0625   # 16 times S is 1.0

    def passes(self, small, big, **kw):
        result, calls = scripted(small, big, **kw)
        self.assertEqual(calls, ORDER)
        self.assertIsNotNone(result, f"small {small}, big {big}, {kw}: failed")
        return result

    def fails(self, small, big, **kw):
        result, _calls = scripted(small, big, **kw)
        self.assertIsNone(result, f"small {small}, big {big}, {kw}: passed")

    def test_the_calls_come_in_turns_after_one_warm_up_and_one_untimed_large_call(self):
        self.assertEqual(self.passes([0.25, 0.0625, 0.125], [0.75, 0.5]), (0.0625, 0.5))

    def test_the_factor_is_16(self):
        s = [self.S] * 3
        self.passes(s, [15.9 * self.S] * 2, slack=0)
        self.fails(s, [16.1 * self.S] * 2, slack=0)
        self.fails(s, [16 * self.S] * 2, slack=0)   # the bound itself fails: big < 16 * small + slack

    def test_the_slack_is_0_05_by_default_and_the_argument_replaces_it(self):
        s = [self.S] * 3
        self.assertEqual(_timing.SLACK, 0.05)
        self.passes(s, [1 + 1 / 32] * 2)
        self.passes(s, [1 + 1 / 32] * 2, slack=0.05)
        self.fails(s, [1 + 1 / 16] * 2)
        self.fails(s, [1 + 1 / 16] * 2, slack=0.05)
        self.passes(s, [1.125] * 2, slack=0.25)
        self.fails(s, [1 + 1 / 32] * 2, slack=0)

    def test_small_is_the_least_of_its_three_batches(self):
        for small in ([0.0625, 0.25, 0.25], [0.25, 0.0625, 0.25], [0.25, 0.25, 0.0625]):
            with self.subTest(small=small):
                self.fails(small, [2.0, 2.0])
                self.assertEqual(self.passes(small, [1.0, 1.0])[0], 0.0625)

    def test_big_is_the_least_of_its_two_timed_calls(self):
        for big in ([2.0, 0.5], [0.5, 2.0]):
            with self.subTest(big=big):
                self.assertEqual(self.passes([self.S] * 3, big), (self.S, 0.5))
        self.fails([self.S] * 3, [2.0, 2.0])

    def test_over_the_bound_two_more_rounds_run_and_a_wave_that_passes_clears(self):
        # #293: a wave of load met the large input in the first two turns only
        result, calls = scripted([self.S] * 5, [2.0, 2.0, 2.0, 0.5])
        self.assertEqual(calls, ORDER + [SMALL, BIG, SMALL, BIG])
        self.assertEqual(result, (self.S, 0.5))
        result, calls = scripted([self.S] * 4, [2.0, 2.0, 0.5])
        self.assertEqual(calls, ORDER + [SMALL, BIG])
        self.assertEqual(result, (self.S, 0.5))

    def test_a_call_over_the_bound_in_every_round_fails_by_the_growth_bound(self):
        # Gate A: 2 s is 32 times, under the hang limit, so only the growth bound rejects it
        result, calls = scripted([self.S] * 5, [2.0] * 4)
        self.assertIsNone(result)
        self.assertEqual(calls, ORDER + [SMALL, BIG, SMALL, BIG])

    def test_a_round_does_not_pass_a_quadratic_call_on_a_slow_small_input_or_on_the_slack(self):
        # Gate A: the small batches read 0.1 s (a clean 0.0625 s), the large 6 s, then a clean 4 s (64 times): the
        # round judges 4 s against 16 times its own small input, 1.6 s, and fails
        self.assertIsNone(scripted([0.1] * 5, [6.0, 6.0, 4.0, 4.0], hang=10.0)[0])
        # a slower small sample in a round does not raise the bound
        self.assertIsNone(scripted([self.S] * 3 + [0.1, 0.1], [2.0, 2.0, 1.5, 1.5])[0])

    def test_a_round_never_judges_against_a_small_sample_larger_than_before(self):
        # Gate A round 2: an 18-times call (1.125 s on 62.5 ms) fails the first turns; a retry small sample 18.75 %
        # slower must not raise the bound to 1.1875 s
        self.assertIsNone(scripted([self.S] * 3 + [0.07421875] * 2, [1.125] * 4)[0])

    def test_a_round_has_no_slack(self):
        # 1 + 1/32 s on 62.5 ms fits only with the slack; the first turns fail it at 2 s, the rounds do not pass it
        self.assertIsNone(scripted([self.S] * 5, [2.0, 2.0, 1 + 1 / 32, 1 + 1 / 32])[0])
        self.assertIsNotNone(scripted([self.S] * 5, [2.0, 2.0, 0.7, 0.7])[0])

    def test_a_round_is_stricter_than_the_first_turns(self):
        # Gate A round 3: an 18-times call (1.125 s) with every small sample 15 % slow (71.9 ms) and a clean large call
        # in the round: 16 times would pass it, 12 times does not
        self.assertIsNone(scripted([0.071875] * 5, [1.26, 1.26, 1.125, 1.125])[0])
        self.assertIsNone(scripted([self.S] * 5, [2.0, 2.0, 0.76, 0.76])[0])

    def test_a_round_refuses_a_large_call_that_reads_as_no_time(self):
        # Gate A round 3: a coarse clock read a 64-times call as 0 s in the round
        self.assertIsNone(scripted([self.S] * 5, [2.0, 2.0, 0.0, 0.0])[0])
        self.assertIsNone(scripted([self.S] * 5, [2.0, 2.0, 0.24, 0.24])[0])
        self.assertIsNotNone(scripted([self.S] * 5, [2.0, 2.0, 0.25, 0.25])[0])

    def test_a_round_takes_a_faster_small_sample(self):
        # Gate A round 3: 0.125 s small first, then 0.0625 s in the round: the bound is 12 times 0.0625 s
        self.assertIsNone(scripted([0.125] * 3 + [0.0625] * 2, [2.5, 2.5, 1.4, 1.4])[0])
        # Gate B round 3: the round's own slower sample does not raise the bound (12 times 62.5 ms is 0.75 s), and
        # its faster sample lowers it (12 times 55 ms is 0.66 s)
        self.assertIsNone(scripted([self.S] * 3 + [0.07421875] * 2, [2.0, 2.0, 0.85, 0.85])[0])
        self.assertIsNone(scripted([self.S] * 3 + [0.055] * 2, [2.0, 2.0, 0.7, 0.7])[0])

    def test_a_round_call_that_waits_fails_the_wall_limit(self):
        result, _calls = scripted([self.S] * 5, [2.0, 2.0, (0.5, 8.0)])
        self.assertIsNone(result)

    def test_a_retry_never_overturns_the_hang_limit(self):
        # Gate A: both large calls over 3 s fail at once; no round runs
        result, calls = scripted([0.18] * 5, [3.125, 3.125, 2.875, 2.875])
        self.assertIsNone(result)
        self.assertEqual(calls, ORDER)

    def test_the_warm_up_and_the_first_large_call_are_not_counted(self):
        self.passes([self.S] * 3, [0.5, 0.5], warm=100.0)
        self.passes([self.S] * 3, [0.5, 0.5], big_first=100.0)

    def test_the_hang_limit_is_3_s_and_the_bound_fails(self):
        small = [0.25] * 3   # 16 times is 4 s: the growth passes
        self.passes(small, [2.9375] * 2)
        self.fails(small, [3.0] * 2)
        self.passes(small, [2.0625] * 2, hang=2.125)
        self.fails(small, [2.0] * 2, hang=2.0)

    def test_the_wall_limit_is_7_s_for_each_call_and_the_bound_fails(self):
        s = [self.S] * 3
        # every call waits 6.9375 s: the slowest call counts, not the sum
        self.passes([(self.S, 6.9375)] * 3, [(0.5, 6.9375)] * 2, warm=(0.0, 6.9375), big_first=(0.0, 6.9375))
        self.fails(s, [0.5, 0.5], warm=(0.0, 7.0))
        self.fails(s, [0.5, 0.5], big_first=(0.0, 7.0))
        for i in range(3):
            with self.subTest(small_call=i):
                waits = list(s)
                waits[i] = (self.S, 7.0)
                self.fails(waits, [0.5, 0.5])
        for i in range(2):
            with self.subTest(big_call=i):
                waits = [0.5, 0.5]
                waits[i] = (0.5, 7.0)
                self.fails(s, waits)
        self.passes(s, [0.5, 0.5], warm=(0.0, 19.9375), wall=20.0)
        self.fails(s, [0.5, 0.5], warm=(0.0, 20.0), wall=20.0)

    def test_a_text_is_copied_before_each_call(self):
        clock, made, seen = _Clock(), {}, []

        def make(k):
            made[k] = "ab" * k
            return made[k]

        def run(text):
            seen.append(text is made[len(text) // 2])
            clock.cpu += self.S if len(text) // 2 == SMALL else 0.5

        with mock.patch.object(_timing, "time", clock):
            assert_linear(self, run, make, BIG)
        self.assertEqual(seen, [False] * len(ORDER))


class ScriptedPartsTests(unittest.TestCase):
    def test_cpu_best_takes_the_least_of_its_runs(self):
        self.assertEqual(direct(cpu_best, [0.5, 0.25, 0.75]), (0.25, 3))
        self.assertEqual(direct(cpu_best, [0.25, 0.75, 0.5], runs=3), (0.25, 3))
        self.assertEqual(direct(cpu_best, [0.75, 0.5], runs=2), (0.5, 2))

    def test_cpu_per_call_takes_the_least_of_its_batches_per_call(self):
        self.assertEqual(direct(cpu_per_call, [0.5, 0.25, 0.75]), (0.25, 3))
        self.assertEqual(direct(cpu_per_call, [0.25, 0.75, 0.5]), (0.25, 3))
        self.assertEqual(direct(cpu_per_call, [0.75, 0.5, 0.25]), (0.25, 3))
        self.assertEqual(direct(cpu_per_call, [0.75, 0.5], runs=2), (0.5, 2))

    def test_cpu_per_call_grows_the_batch_four_times_until_it_takes_the_batch_time(self):
        # 1 call (0.0625 s), 4 calls (0.25 s), 16 calls (1.0 s): the time of one call, from the batch of 16
        self.assertEqual(direct(cpu_per_call, 0.0625, runs=1, batch=0.5), (0.0625, 21))
        self.assertEqual(direct(cpu_per_call, 0.0625, runs=2, batch=0.5), (0.0625, 37))
        # the second batch of 16 calls is faster: its time per call counts, not its sum
        self.assertEqual(direct(cpu_per_call, [0.0625] * 21 + [0.03125] * 16, runs=2, batch=0.5), (0.03125, 37))
        # a batch of exactly the batch time ends the growth
        self.assertEqual(direct(cpu_per_call, 0.125, runs=1, batch=0.5), (0.125, 5))

    def test_cpu_per_call_takes_0_05_s_as_the_batch_time_by_default(self):
        self.assertEqual(direct(cpu_per_call, 0.013, runs=1)[1], 5)    # 4 calls take 0.052 s
        self.assertEqual(direct(cpu_per_call, 0.012, runs=1)[1], 21)   # 4 calls take 0.048 s

    def test_cpu_per_call_stops_at_256_calls_by_default(self):
        self.assertEqual(direct(cpu_per_call, 0.0, runs=1), (0.0, 1 + 4 + 16 + 64 + 256))
        self.assertEqual(direct(cpu_per_call, 0.0, runs=1, most=16), (0.0, 1 + 4 + 16))


def linear(text: str) -> int:
    return sum(1 for ch in text if ch == "a")


def quadratic(text: str) -> int:
    n = 0
    for i in range(0, len(text), 8):
        n += text.count("a", i)
    return n


class _Last:
    """Does the work of `fn` the first time it sees a text object, nothing when it sees the same object again: a cache
    by identity, as the index of the last text in maisecrets/detection/text_index.py."""

    def __init__(self, fn):
        self.fn, self.last = fn, None

    def __call__(self, text: str) -> int:
        if text is self.last:
            return 0
        self.last = text
        return self.fn(text)


class AssertLinearTests(unittest.TestCase):
    def test_a_linear_call_passes(self):
        assert_linear(self, linear, lambda n: "ab" * (n // 2), 400_000)

    def test_a_quadratic_call_fails(self):
        with self.assertRaises(AssertionError):
            assert_linear(self, quadratic, lambda n: "ab" * (n // 2), 160_000)

    def test_a_cache_of_the_last_text_does_not_hide_a_quadratic_first_call(self):
        with self.assertRaises(AssertionError):
            assert_linear(self, _Last(quadratic), lambda n: "ab" * (n // 2), 160_000)

    def test_a_cache_of_the_last_text_does_not_fail_a_linear_call(self):
        # the small size called again and again in a batch hit the cache and read about nothing, the large size did
        # not: a linear scan then read 80 times for 8 times the text (test_scan_bounds, 2026-11-02)
        assert_linear(self, _Last(linear), lambda n: "ab" * (n // 2), 12_000_000)


if __name__ == "__main__":
    unittest.main()
