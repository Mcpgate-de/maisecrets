"""#297: a long run of line breaks and blanks, in quotes or in a sh -c script, grows linearly in C21. Each part skipped
all later blanks to find the next word (16.8 s for 8 KB on a88db597, past the 10 s hook limit, so the line passed
unchecked); a search from each line break scanned the rest of the run. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402
from maisecrets.ssh_line import _runs_args  # noqa: E402

SHAPES = (lambda u, k: "echo '" + u * k + "' ; ssh web1 uptime",
          lambda u, k: "echo '" + u * k + "'; for s in sh bash; do $s /tmp/a; done; grep 'ssh x' f",
          lambda u, k: "bash -c 'true" + u * k + "x' _ ssh web1")


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


class BlankRunTests(unittest.TestCase):
    def test_a_run_of_line_breaks_grows_linearly(self):
        cases = [(shape, "\n\v") for shape in SHAPES] + [(SHAPES[0], u) for u in ("\n ", "\r\n", "\n\f", "\n\t")]
        for shape, unit in cases:
            with self.subTest(shape(unit, 1)[:20], unit=unit):
                assert_linear(self, kind, lambda n: shape(unit, n // 2), 8000)

    def test_the_searches_from_each_line_break_grow_linearly(self):
        # a search that may start at each line break of the run and then skips blanks: quadratic, below the cost of a
        # whole classify() at 8 KB. Checked alone at 32 KB
        assert_linear(self, lambda s: list(ssh_consent._LOOP_HEAD.finditer(s)), lambda n: "x" + "\n " * (n // 2), 32000)
        parts = {}

        def walk(s):                                         # the walk table of each part (no classify(): no cache)
            segs = parts.get(s)
            if segs is None:                                 # parse only on a miss: no parse in a timed sample
                segs = parts[s] = parse(s)[0]
            return ssh_consent._continues_args(s, segs, len(segs) - 1)
        for s in (SHAPES[0]("\n ", 4000), SHAPES[0]("\n ", 32000)):
            walk(s)                                          # the parse is not measured
        assert_linear(self, walk, lambda n: SHAPES[0]("\n ", n // 2), 64000)
        assert_linear(self, _runs_args, lambda n: "true" + "\n\v" * (n // 2) + "x $1", 32000)
        self.assertEqual([m.group(1) for m in ssh_consent._LOOP_HEAD.finditer("a\n \n\tfor s in x y; do $s; done")],
                         ["s"])
        self.assertTrue(_runs_args("true\n \v\n exec \"$1\""))
        self.assertTrue(_runs_args("true \n\n \"$2\" h"))
        self.assertFalse(_runs_args("true\n \v\n printf %s \"$1\""))

    def test_a_run_of_line_continuations_before_a_keyword_grows_linearly(self):
        # the walk steps over each backslash-newline before then and over each } of the chain once (_back)
        for unit in (" \\\n", "} \\\n", "}\\\n", "\\\n\\\n "):
            with self.subTest(unit=unit):
                assert_linear(self, kind, lambda n, u=unit: "true; " + u * (n // len(u)) + "then $(t) echo $(u) ssh h",
                              8000)

    def test_the_verdicts_stay(self):
        # as on a88db597 at 1 KB: the quoted run is data; the loop runs a word the line builds; ssh is an argument of
        # the script, which can start it
        self.assertEqual(kind(SHAPES[0]("\n ", 500)), "read")
        self.assertEqual(kind(SHAPES[1]("\n\v", 500)), "unknown")
        self.assertEqual(kind(SHAPES[2]("\n\v", 500)), "unknown")
        self.assertEqual(kind("true" + "\n \t" * 500 + "for s in sh bash; do $s /tmp/a; done; grep 'ssh x' f"),
                         "unknown")


if __name__ == "__main__":
    unittest.main()
