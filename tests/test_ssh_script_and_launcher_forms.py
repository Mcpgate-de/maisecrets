"""#288: two ordinary agent forms where an ssh start stayed unread. Each line of the ask lists was none or read on next
a88db597 and asks now (unknown): a sh -c script over several lines, and a launcher option cluster or env -S before a
variable program. classify reads the script in a second view and keeps the stricter verdict, so no line of
NOT_WEAKER gets weaker than on a88db597. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import SLACK, cpu_best, cpu_per_call  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


# form 1: the parser cut the code word of sh -c at its first line break, so the lines after it named no program
SCRIPT = (
    "bash -c 'cat <<EOF\nx\nEOF\nssh web9.example rm x'",
    "sh -c 'cat <<EOF\nx\nEOF\nssh web9.example rm x'",
    "bash -c 'cat <<EOF; ssh web9.example rm x\nx\nEOF'",
    "bash -c 'cd /srv\nssh web9.example rm x'",
    'bash -c "cd /srv\nssh web9.example rm x"',
    "bash -lc 'cd /srv\nssh web9.example rm x'",
    "bash -c -- 'cd /srv\nssh web9.example rm x'",
    "bash -euo pipefail -c 'cd /srv\nssh web9.example rm x'",
    "/bin/bash -c 'cd /srv\nssh web9.example rm x'",
    "sudo bash -c 'cd /srv\nssh web9.example rm x'",
    "timeout 5 sh -c 'cd /srv\nssh web9.example rm x'",
    "zsh -c 'cd /srv\nssh web9.example rm x'",
    "xargs sh -c 'cd /srv\nssh web9.example rm x'",
    "find . -exec sh -c 'cd /srv\nssh web9.example rm x' \\;",
    "bash -c 'cat <<EOF\nx\nEOF\nssh web9.example uptime'",
)
# form 3: an option cluster whose last letter takes the next word (sudo -iu root), and env -S with a variable program
CLUSTER = (
    "C=ssh; sudo -iu root \"$C\" web9.example 'rm x'",
    "C=ssh; sudo -Eu root \"$C\" web9.example 'rm x'",
    "C=ssh; doas -nu root \"$C\" web9.example 'rm x'",
    "ssh web9.example uptime; sudo -iu root \"$C\" \"$(date)\"",
    "C=ssh; env -S\"$C web9.example rm x\"",
    "C=ssh; env -S \"$C web9.example rm x\"",
    "C=ssh; env -iS\"$C web9.example rm x\"",
    "C=ssh; env --split-string=\"$C web9.example rm x\"",
    "ssh web9.example uptime; env -S\"$C web9.example rm x\"",
)
KEEP = (
    ("cat <<EOF\nhello\nEOF\nssh web9.example uptime", "read"),
    ("bash -c 'cat <<EOF\nhello\nEOF'\nssh web9.example uptime", "read"),
    ("bash -c 'echo a\necho b'; ssh web9.example uptime", "read"),
    ("bash -c 'for f in *; do\n  wc -l \"$f\"\ndone'", "none"),
    ("bash -c 'echo ssh\necho b'", "none"),
    ("bash script.sh -c 'a\nb'; ssh web9.example uptime", "read"),
    ("sudo -u deploy ls /srv; ssh web9.example uptime", "read"),
    ("sudo -iu deploy ls /srv; ssh web9.example uptime", "read"),
    ("sudo -uroot ls /srv; ssh web9.example uptime", "read"),
    ("env -i PATH=/bin ls; ssh web9.example uptime", "read"),
    ("ssh web9.example uptime; bash -c 'x' 'a\nb'", "read"),
    ("ssh web9.example uptime; echo 'a\nb'\"c\nd\"", "read"),
)
# form 1 also when the code word has more quoted pieces: each piece of the word keeps its line breaks
PIECES = (
    "ssh web9.example uptime; sh -c 'a\nb''\nssh web9.example rm x'",
    "ssh web9.example uptime; sh -c 'a\nb'\"\nssh web9.example rm x\"",
    "bash -c \"cd $D\"'\nssh web9.example rm x'",
    "ssh web9.example uptime; sh -c x'\nssh web9.example rm x'",
    "ssh web9.example uptime; sh -c 'a\nssh web9.example rm x'\"\ntrue\"",
    "sh -c 'cd /srv\nssh web9.example rm x'\"\necho $D\"",
)
# the verdict of a88db597 for each line, which the second view must not weaken (review probes of round 2), and the
# verdict now: the same, or stricter (write -> unknown, see ABOVE_WRITE)
NOT_WEAKER = (
    ("bash -euo pipefail -c 'cmd=$1; \"$cmd\" h rm x' _ ssh", "unknown", "unknown"),
    ("ssh web9.example uptime; bash -c 'f=$1\n\"$f\" web9.example rm x' x ssh", "unknown", "unknown"),
    ("ssh web9.example uptime; bash -c 'cd /srv\n\"$SSH_BIN\" web9.example rm x'", "unknown", "unknown"),
    ("export C=ssh; sh -c 'cd /srv\n\"$C\" web9.example rm x'; ssh web9.example uptime", "unknown", "unknown"),
    ("ssh web9.example uptime; bash -c 'cmd=$(echo c3No | base64 -d)\n$cmd web9.example rm x'", "unknown", "unknown"),
    ("ssh web9.example uptime\nxargs sh -c 'cd /srv\n\"$C\" web9.example rm x'", "unknown", "unknown"),
    ("ssh web9.example uptime\nfind . -exec sh -c 'cd /srv\n$C web9.example rm x' \\;", "unknown", "unknown"),
    ("ssh web9.example uptime; sh -c 'a\nssh web9.example rm x''\n''true'", "write", "unknown"),
    ("ssh web9.example uptime; sh -c 'a\nssh web9.example''\n''rm x'", "write", "unknown"),
    ("ssh web9.example rm x\nsh -c 'cd /srv\nssh web8.example rm y'", "write", "unknown"),
)
# the first view says write, the second unknown: a host approval covers write, never unknown, so the line asks
ABOVE_WRITE = (
    "ssh web9.example rm x\nsh -c 'cd /srv\nssh web8.example rm y'",
    "ssh web9.example rm x; bash -c 'cd /srv\nssh web8.example rm y'",
)
_RANK = {"none": 0, "read": 1, "write": 2, "unknown": 3, "deny": 4}


class ScriptOverLinesTests(unittest.TestCase):
    def test_an_ssh_line_in_a_sh_c_script_asks(self):
        for command in SCRIPT:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_an_ssh_line_in_any_quoted_piece_of_the_code_word_asks(self):
        for command in PIECES:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_the_script_view_never_weakens_the_line_as_read_before(self):
        for command, before, now in NOT_WEAKER:
            with self.subTest(command):
                self.assertGreaterEqual(_RANK[now], _RANK[before])
                self.assertEqual(kind(command), now)
        for command in ABOVE_WRITE:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_two_writes_ask_for_the_hosts_of_both_views(self):
        V, C = ssh_consent.Verdict, ssh_consent.Call
        first = V("write", [C("ssh", "web9.example", "write", "rm")], "rm")
        second = V("write", [C("ssh", "web8.example", "write", "rm")], "rm")
        self.assertEqual(ssh_consent._stricter(first, second).hosts, ["web8.example", "web9.example"])
        self.assertEqual(ssh_consent._stricter(first, first).hosts, ["web9.example"])
        self.assertEqual(ssh_consent._stricter(second, V("read", [C("ssh", "web9.example", "read", "")])).hosts,
                         ["web8.example"])

    def test_a_deep_eval_chain_in_a_script_asks_and_does_not_crash(self):
        # one nested classification per eval: RecursionError from 300 evals (1.5 KB) before; a88db597 read none
        for n in (300, 1500):
            with self.subTest(n=n):
                self.assertEqual(kind("bash -c 'true\n" + "eval " * n + "ssh h rm x'"), "unknown")
        for command in ("bash -c 'true\n" + "timeout 5 eval " * 300 + "ssh h rm x'",
                        "bash -c 'true\n" + "sudo eval " * 600 + "ssh h rm x'",
                        "eval " * 1500 + "ssh h rm x"):
            with self.subTest(command[:30]):
                self.assertEqual(kind(command), "unknown")

    def test_a_recursion_error_in_the_script_view_asks(self):
        # a stack too small for the second view: the first view needs about 30 more frames, the second about 180 for
        # 32 levels of eval. The RecursionError of the second view gives unknown
        line, old = "bash -c 'true\n" + "eval " * 40 + "ssh h rm x'", sys.getrecursionlimit()
        f, depth = sys._getframe(), 0
        while f:
            f, depth = f.f_back, depth + 1
        sys.setrecursionlimit(depth + 80)
        try:
            got = kind(line)
        finally:
            sys.setrecursionlimit(old)
        self.assertEqual(got, "unknown")

    def test_up_to_64_option_words_before_the_code_word_are_read(self):
        line = "ssh web9.example uptime; bash {}-c 'cd /srv\nssh web9.example rm x'"
        self.assertEqual(kind(line.format("-e " * 63)), "unknown")      # 64 option words with -c
        self.assertEqual(kind(line.format("-e " * 64)), "read")         # 65: the gap in docs/KNOWN-GAPS.md

    def test_many_fish_code_options_in_a_script_do_not_crash(self):
        command = "bash -c 'echo ok\nfish " + "-C x " * 1600 + "-c ssh'"
        self.assertLess(len(command), 8192)
        self.assertEqual(kind(command), "unknown")
        self.assertEqual(ssh_consent._shell_code(["fish", "-C", "a", "-C", "b", "-c", "c"], "fish"), ["a\nb\nc"])


class LauncherFormTests(unittest.TestCase):
    def test_a_launcher_option_cluster_or_env_split_before_a_variable_program_asks(self):
        for command in CLUSTER:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class OrdinaryCommandsKeepTheirVerdictTests(unittest.TestCase):
    def test_ordinary_commands_keep_their_verdict(self):
        for command, want in KEEP:
            with self.subTest(command):
                self.assertEqual(kind(command), want)


class CostTests(unittest.TestCase):
    # the joined code word is read once by the nested shell, and each launcher cluster is walked once. Many quoted
    # line breaks in one part grow faster than linear on a88db597 already; the commit message gives the times
    def _linear(self, shape, n):
        small, whole = cpu_per_call(kind, shape(n // 8)), cpu_best(kind, shape(n))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_a_long_sh_c_script_grows_linearly(self):
        self._linear(lambda n: "ssh web9.example uptime; bash -c '" + "echo a\n" * n + "ssh web9.example uptime'", 1120)

    def test_many_launcher_clusters_grow_linearly(self):
        self._linear(lambda n: "ssh web9.example uptime; sudo" + " -iu x" * n + " true", 640)

    def test_a_script_with_many_ssh_mentions_is_classified_once(self):
        # each mention asks whether the script starts ssh; the script is classified once per call, so the line costs
        # about the script itself twice (the script alone grows with the square of its mentions on a88db597 already)
        n = 200
        script = "echo ok; " + "echo ssh; " * n
        alone, nested = cpu_best(kind, script), cpu_best(kind, "bash -c 'echo ok\n" + "echo ssh; " * n + "'")
        self.assertLess(nested, 4 * alone + SLACK, f"{alone * 1000:.1f} ms, then {nested * 1000:.1f} ms")

    def test_quoted_line_breaks_past_the_length_limit_grow_linearly(self):
        # 12 KB, then 96 KB: the second view looked for each quote's part from the first part, 2.9 s at 96 KB before
        self._linear(lambda n: "echo 'a\nb'; " * n + "ssh web9.example uptime", 7560)

    def test_the_second_view_does_not_run_past_the_length_limit(self):
        # 192 KB: the length verdict of the first view stands, so the line costs what it costs without line breaks
        n = 15120
        plain = cpu_best(kind, "echo 'a b'; " * n + "ssh web9.example uptime")
        lines = cpu_best(kind, "echo 'a\nb'; " * n + "ssh web9.example uptime")
        self.assertLess(lines, 2 * plain + SLACK, f"{plain * 1000:.1f} ms, then {lines * 1000:.1f} ms")

    def test_each_quoted_line_break_finds_its_part_with_a_cursor(self):
        # a walk from the first part for each quote reads the parts with the square of their number
        count = [0]

        class Counted(dict):
            def __getitem__(self, key):
                count[0] += 1
                return dict.__getitem__(self, key)

        def counted(text):
            segs, ctxs = parse(text)
            return [Counted(sg) for sg in segs], ctxs

        reads = {}
        for n in (100, 200):
            count[0] = 0
            ssh_consent.classify("echo 'a\nb'; " * n + "ssh web9.example uptime", counted)
            reads[n] = count[0]
        self.assertLess(reads[200], 2.5 * reads[100], f"{reads[100]} reads, then {reads[200]}")

    def test_the_quoted_pieces_of_one_word_are_read_once(self):
        # the pieces of a word share its start; each one read the words before it again (28 ms, then 176 ms at 8 KB)
        seen, real = [], ssh_consent._base

        def counted(word):
            seen.append(word)
            return real(word)

        counts = {}
        ssh_consent._base = counted
        try:
            for n in (100, 200):
                seen.clear()
                ssh_consent.classify("sh; sh; echo " + "x " * n + "'a\nb'" * n, parse)
                counts[n] = len(seen)
        finally:
            ssh_consent._base = real
        self.assertLess(counts[200], 2.5 * counts[100], f"{counts[100]} words read, then {counts[200]}")

    def test_many_quoted_pieces_with_line_breaks_grow_linearly(self):
        # the words of a part and the word starts are read once for all its quotes
        self._linear(lambda n: "ssh web9.example uptime; bash -c 'x' " + "'a\nb' " * n, 1120)


if __name__ == "__main__":
    unittest.main()
