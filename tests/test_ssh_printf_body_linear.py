"""#302: C21 reads a `bash -c` body that printf makes in a command substitution in linear time. On origin/next
4d455388 the quoted printf argument of `bash -c "$(printf %s 'ssh h ls;...')"` took 3.3 s of CPU at 8 KB, `'ssh ssh
...'` 6.6 s, and `bash -c 'printf %s "$1"' _ ssh ssh ...` 0.8 s: four times the time for twice the text, because C21
read the line again for each ssh word. The tables of #298 (`ssh_line._tables`, one build per line) made all three
linear. This test keeps them so. The sizes stay below MAX_READ (8192), so the reader reads them in full. Synthetic
text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

# the slack of the growth checks: the quadratic reader cost 3.3 s at the large size, the linear one 0.05 s
SLACK = 0.02

# (name, the line for n repeats, n for the large size)
SHAPES = (
    ("commands", lambda n: "bash -c \"$(printf %s '" + "ssh h ls;" * n + "')\"", 900),
    ("ssh_words", lambda n: "bash -c \"$(printf %s 'ssh " + "ssh " * n + "')\"", 2000),
    ("arguments", lambda n: "bash -c 'printf %s \"$1\"' _" + " ssh" * n, 2000),
)


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


class PrintfBodyIsLinear(unittest.TestCase):
    def test_the_large_sizes_stay_below_max_read(self):
        for name, make, n in SHAPES:
            with self.subTest(name):
                self.assertLess(len(make(n)), ssh_consent.MAX_READ)

    def test_a_printf_body_in_a_substitution_is_read_in_linear_time(self):
        for name, make, n in SHAPES:
            with self.subTest(name):
                assert_linear(self, kind, make, n, slack=SLACK)


if __name__ == "__main__":
    unittest.main()
