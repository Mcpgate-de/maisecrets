"""#289: a long chain of command substitutions before ssh (echo $(a) $(a) … ssh h uptime). The walk back over the
substitutions was a recursion of one level per substitution: a RecursionError from about 1000 of them (6 KB), which the
hook turned into "an internal error". It is a walk now, and a RecursionError that is left gives unknown with a reason.
Synthetic text, classified only, never run."""
import os
import random
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import SLACK, assert_linear, cpu_best, cpu_per_call  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.ssh_line import _deny_lines  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


def _assert_valid_bash(case, line):
    # bash -n proves the line is valid bash; on Windows "bash" can be the WSL launcher, so only POSIX checks
    if os.name != "nt" and shutil.which("bash"):
        case.assertEqual(subprocess.run(["bash", "-n"], input=line, text=True).returncode, 0)


class SubstitutionChainTests(unittest.TestCase):
    def test_a_long_substitution_chain_keeps_its_verdict_and_does_not_crash(self):
        # none at 800 substitutions (4 KB) on d528841c, RecursionError at 1200 and 1600: ssh is an argument of echo
        for n in (800, 1200, 1600):
            with self.subTest(n=n):
                self.assertEqual(kind("echo " + "$(a) " * n + "ssh h uptime"), "none")
        for command, want in (("echo " + "$(a) b " * 1150 + "ssh h uptime", "none"),     # words between
                              ("echo " + "$(a) \\\n" * 1100 + "ssh h uptime", "none"),   # joined lines
                              ("echo " + "$(a) " * 1600 + "ssh h uptime | sh", "unknown"),
                              ("echo " + "$(a) " * 1600 + "\nssh h rm x", "unknown")):
            with self.subTest(command[-20:]):
                self.assertLess(len(command), ssh_consent.MAX_READ)
                self.assertEqual(kind(command), want)

    def test_a_substitution_chain_in_a_sh_c_script_is_read(self):
        # the script view: a RecursionError there gave unknown on d528841c; 4 KB of the same script gave none
        self.assertEqual(kind("bash -c 'true\necho " + "$(a) " * 1600 + "ssh h uptime'"), "none")
        self.assertEqual(kind("bash -c 'true\necho " + "$(a) " * 1600 + "ssh h uptime | sh'"), "unknown")

    def test_the_walk_reads_each_part_a_bounded_number_of_times(self):
        # each step of the recursion looked for its outer part from the first part: the reads grew with the square
        count = [0]

        class Counted(dict):
            def __getitem__(self, key):
                count[0] += 1
                return dict.__getitem__(self, key)

        def counted(text):
            segs, ctxs = parse(text)
            return [Counted(sg) for sg in segs], ctxs

        reads = {}
        for n in (300, 600):
            count[0] = 0
            ssh_consent.classify("echo " + "$(a) " * n + "ssh h uptime", counted)
            reads[n] = count[0]
        self.assertLess(reads[600], 2.5 * reads[300], f"{reads[300]} reads, then {reads[600]}")

    def test_each_ssh_word_of_a_chain_shares_the_steps_of_the_walk(self):
        # echo $(a) ssh $(a) ssh …: each ssh word walked back to echo; 112 s at 8 KB on d528841c
        steps, real = [0], ssh_consent._outer_at

        def counted(*args):
            steps[0] += 1
            return real(*args)

        ssh_consent._outer_at = counted
        try:
            got = kind("echo " + "$(a) ssh " * 200 + "ssh h uptime")
        finally:
            ssh_consent._outer_at = real
        self.assertEqual(got, "none")
        self.assertTrue(200 <= steps[0] < 3 * 200, f"{steps[0]} steps")
        self.assertEqual(ssh_consent._WALKS, {})     # the walks of one call hold its parts; the call ends them

    def test_a_substitution_chain_grows_linearly(self):
        small, whole = (cpu_per_call(kind, "echo " + "$(a) " * 200 + "ssh h uptime"),
                        cpu_best(kind, "echo " + "$(a) " * 1600 + "ssh h uptime"))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_a_recursion_error_in_the_first_view_asks_or_denies(self):
        # a RecursionError inside the first view (a line with no line break has no second view, and no nesting, so
        # not the _NEST_MAX path): unknown with a reason, not the hook's internal error; a deny pattern still denies
        real = ssh_consent._fixed_host_loop

        def deep(*args):
            raise RecursionError("maximum recursion depth exceeded")

        ssh_consent._fixed_host_loop = deep
        try:
            plain = ssh_consent.classify("ssh h rm x", parse)
            denied = ssh_consent.classify("ssh h mkfs /dev/sda", parse)
        finally:
            ssh_consent._fixed_host_loop = real
        self.assertEqual((plain.kind, plain.why), ("unknown", ssh_consent._DEEP_WHY))
        self.assertEqual(denied.kind, "deny")
        self.assertEqual(kind("ssh h mkfs /dev/sda"), "deny")      # the same as without the error

    def test_a_recursion_error_denies_a_deny_of_the_joined_line_and_of_the_script_view(self):
        def raises(*args):
            raise RecursionError("maximum recursion depth exceeded")

        real_loop, real_joined = ssh_consent._fixed_host_loop, ssh_consent._with_joined
        ssh_consent._fixed_host_loop = raises
        try:
            # the deny shows only with the backslash-newline removed, as _with_joined reads the line
            joined = ssh_consent.classify("ssh h mk\\\nfs /dev/sda", parse)
        finally:
            ssh_consent._fixed_host_loop = real_loop

        def second_view_raises(*args):
            if ssh_consent._PASS.shell_view:
                raise RecursionError("maximum recursion depth exceeded")
            return real_joined(*args)

        line = "echo 'mkfs /dev/sda'; bash -c 'true\nssh h uptime'"
        first = kind(line)                                    # the echo text is data: no deny without the error
        ssh_consent._with_joined = second_view_raises
        try:
            script = ssh_consent.classify(line, parse)
        finally:
            ssh_consent._with_joined = real_joined
        self.assertEqual(joined.kind, "deny")
        self.assertNotEqual(first, "deny")
        self.assertEqual(script.kind, "deny")

    def test_the_airbag_reads_the_joined_line_in_linear_time_as_the_deny_patterns_do(self):
        # each mkfs word of the joined line scanned the rest of its command: 20 ms at 8 KB on 38f615e5
        for make in (lambda n: "ssh h true; " + "mk\\\nfs " * (n // 8) + "; /dev/example",
                     lambda n: "ssh h true /dev/x " + "mk\\\nfs " * (n // 8),
                     lambda n: "ssh h true; " + "mkfs " * (n // 5) + "; /dev/example",    # 40 ms on c17d58d3
                     lambda n: "ssh h true " + "mkfs " * (n // 5) + "\n/dev/example"):
            with self.subTest(make(16)):
                assert_linear(self, ssh_consent._deep, make, 32000)
        self.assertEqual(ssh_consent._deep("ssh h mk\\\nfs /dev/sda").kind, "deny")
        # the same name as _deny_hit: a line break after the command word, a ; | & between, the dd look-ahead
        rows = ["mkfs\n/dev/sda", "x=mkfs.ext4\n/dev/sda", "a\nmkfs -t\n/dev/sda", "mkfs a; /dev/sda",
                "dd if=/dev/zero of=/dev/null", "dd of=/dev/stdoutx", "dd of=/dev/stderr\nx", "wipefs a|/dev/sda"]
        rnd, words = random.Random(289), ("mkfs", "mkfs.ext4", "wipefs", "dd", "rm -rf", "/", "/dev/", "of=/dev/",
                                         "null", "sda", "x", " ", "\n", ";", "|", "&", "=", "(", "`", "\t", ".")
        rows += ["".join(rnd.choice(words) for _ in range(rnd.randint(1, 24))) for _ in range(3000)]
        for text in rows:
            self.assertEqual(_deny_lines(text), ssh_consent._deny_hit(text), repr(text))

    def test_a_substitution_as_command_word_is_no_quiet_outer_command(self):
        # $(x) echo $(y) ssh …: x prints the program and the rest are its arguments. unknown on next a88db597 and
        # 1f84abea with a line break, none on c17d58d3; the ; and the continued forms were none on next and ask now
        for line in ("true a\n$(true) echo $(true) ssh h uptime", "true a\n$(true) echo $(true) ssh h rm -r x",
                     "true a\n$(b) printf %s $(c) ssh h rm -r x", "ls\n$(x) echo $(y) scp a h:/etc/b",
                     "true a; $(true) echo $(true) ssh h uptime", "true a\n \\\n$(true) echo $(true) ssh h rm -r x",
                     "true a; \\\n$(true) echo $(true) ssh h rm -r x", "$(true) echo $(true) ssh h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        # an assignment, then the command: echo runs and ssh is its argument (none on every tree)
        self.assertEqual(kind("true a\nx=$(true) echo $(true) ssh h rm -r x"), "none")
        # each command position: the walk gives no outer part (Gate B: a removal of & | then do else from the check
        # kept each verdict, as the parser ends the part there; only ( changed one)
        for line in ("echo a && $(t) echo $(u) ssh h rm -r x", "echo a & $(t) echo $(u) ssh h rm -r x",
                     "echo a | $(t) echo $(u) ssh h rm -r x", "($(t) echo $(u) ssh h rm -r x)",
                     "if true; then $(t) echo $(u) ssh h rm -r x; fi",
                     "while true; do $(t) echo $(u) ssh h rm -r x; done",
                     "if true; then true; else $(t) echo $(u) ssh h rm -r x; fi",
                     # bash takes then after ) and } (Gate B of eeb4fd55: none there), and after a line break
                     "if (true) then $(t) echo $(u) ssh h uptime; fi",
                     "if { true; } then $(t) echo $(u) ssh h uptime; fi", "if a\nthen $(t) echo $(u) ssh h uptime"):
            with self.subTest(line):
                segs = parse(line)[0]
                k = next(i for i, sg in enumerate(segs) if "ssh" in line[sg["start"]:sg["end"]])
                self.assertIsNone(ssh_consent._continues_args(line, segs, k))
                self.assertEqual(kind(line), "unknown")
        # then, do and else only as a command word with a blank after it: todo and sudo, an argument then and then$(a)
        # stop the walk there, as on c17d58d3 (38f615e5 gave read for each: a false ask, and below a weaker verdict)
        for word in ("todo", "sudo", "pseudo", "elsewhere"):
            with self.subTest(word):
                self.assertEqual(kind(f"echo {word} $(a) echo $(b) ssh h uptime"), "none")
        for line in ("echo do $(a) printf %s $(a) ssh -i ~/.ssh/key h uptime",
                     "true; else$(a) echo $(a) ssh -i ~/.ssh/key h uptime",
                     "true; }else $(a) echo $(a) ssh -i ~/.ssh/key h uptime",    # }else is one word, no }
                     "echo } then $(a) echo $(a) ssh -i ~/.ssh/key h uptime",    # } is an argument of echo
                     # \v and \f are no blank to bash: \v$(true) is a word built at run time (eeb4fd55: write, read)
                     "true\n\v$(true) echo $(true) ssh h uptime _ ssh -i ~/.ssh/key h uptime",
                     "true;\f$(true) echo $(true) ssh -i ~/.ssh/key h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")

    def test_a_keyword_that_is_no_command_word_leaves_the_second_echo_as_the_outer_part(self):
        # }else is one word and the } of `echo } then` is an argument: the walk stops, ssh continues the second echo
        # (a _DYN there would give no outer part; Gate A of e8ace194)
        for line in ("true; }else $(a) echo $(a) ssh -i ~/.ssh/key h uptime",
                     "echo } then $(a) echo $(a) ssh -i ~/.ssh/key h uptime"):
            with self.subTest(line):
                segs = parse(line)[0]
                k = next(i for i, sg in enumerate(segs) if sg.get("cmd") == "ssh")
                outer = ssh_consent._continues_args(line, segs, k)
                self.assertEqual((outer or {}).get("cmd"), "echo")
                self.assertEqual(outer["start"], line.index(" echo $(a) ssh"))

    def test_a_group_that_ends_after_a_subshell_or_a_continued_line_is_a_command_position(self):
        # each line is valid bash (bash -n reads it and runs nothing); then follows the } of a group
        for line in ("if { (true) } then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "if { true; \\\n} then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "if { if a; then b; fi } then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "while { a && b; } do $(t) echo $(u) ssh h rm -rf /srv; done"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                segs = parse(line)[0]
                k = next(i for i, sg in enumerate(segs) if sg.get("cmd") == "ssh")
                self.assertIsNone(ssh_consent._continues_args(line, segs, k))
                self.assertEqual(kind(line), "unknown")

    def test_a_word_bash_does_not_split_and_a_group_end_keep_the_ask(self):
        # Gate B of e8ace194, each row lower on eeb4fd55 or e8ace194: \f \v \xa0 \u3000 \r are no blank to bash, so
        # they belong to the command word (B1, B2); sudo ends in do and runs its arguments (H1); a } after ) or fi
        # ends a group (H2)
        for line in ("true;\x0c $(true) echo $(true) ssh -i ~/.ssh/key h uptime",
                     "true; x\xa0 $(a) echo $(b) ssh h uptime", "true; \u3000x $(a) echo $(b) ssh h uptime",
                     "true; }\t\\\nelse\u3000\\\n$(a) echo $(b) ssh h uptime",
                     "while { a; } \\\n  \\\n do\x0b \\\n $(t) echo $(u) ssh h; done",
                     "sudo $(printf 'env -u') echo $(true) ssh h rm -rf /srv",
                     "if { (true) } then $(printf 'env -u') echo $(true) ssh h rm -rf /srv; fi",
                     "if { if a; then b; fi } then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "sudo$(a) echo $(b) ssh -i ~/.ssh/key h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        # the command word as the parser gives it: a quote before $, and white space that bash keeps in the word
        for cmd, built in (('"$x', True), ("\u3000x", True), ("x\x85", True), ("x", False), ('"x', False)):
            with self.subTest(cmd=cmd):
                self.assertEqual(ssh_consent._dynamic_word("", {"cmd": cmd}), built)
        # sudo as an argument, and a } that is a word of echo: the walk stops as before
        for line in ("echo sudo $(a) echo $(b) ssh h uptime", "echo } } then $(a) echo $(b) ssh h uptime",
                     "echo a; echo fi } then $(a) echo $(b) ssh h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "none")

    def test_a_backslash_newline_before_a_substitution_asks_as_on_next(self):
        # bash removes \⏎. a88db597 found the part of the word before \⏎$( (fido\⏎ hid the do of fido), the joined
        # text stops at fido, the two views differ and the line asks; since c17d58d3 both views stopped (none). And
        # }\⏎else: bash reads }else, eeb4fd55 read a line break there and asked; the walk keeps that ask
        for line in ("fido\t\\\n$(printf 'env -u') echo $(true) ssh h rm -rf /srv",
                     "fido\\\n$(printf 'env -u') echo $(true) ssh h rm -rf /srv",
                     "\\then\\\n$(printf 'env -u') echo $(true) ssh h rm -rf /srv",
                     "a}then \\\n $(printf 'env -u') echo $(true) ssh h rm -rf /srv",
                     "if a; then b; \\then\\\n$(t) echo $(u) ssh h uptime; fi",
                     "echo }\\\nthen\\\n$(t) ssh h uptime", "echo } \\\n then \\\n $(t) ssh h uptime",
                     "true; }\\\nelse $(a) echo $(b) ssh h uptime", "while { a; }\\\ndo $(t) echo $(u) ssh h; done",
                     "(a)\xa0 \\\n then $(t) echo $(u) ssh h", "echo a}\f \\\n then $(t) echo $(u) ssh h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        # with \⏎ before $(: then as a command word is a substitution command word (no outer part); a then glued to a
        # } or after echo is no command word, and the walk takes the part of the word. echo then: bash prints it (as
        # a88db597 and c17d58d3; eeb4fd55 read a line break in \⏎ and asked)
        for line, outer, want in (("if a; then \\\n $(t) echo $(u) ssh h uptime; fi", False, "unknown"),
                                  ("if { a; }\\\nthen \\\n $(t) echo $(u) ssh h uptime; fi", True, "unknown"),
                                  ("echo \\\nthen \\\n $(t) echo $(u) ssh h uptime", True, "none")):
            with self.subTest(line):
                segs = parse(line)[0]
                k = next(i for i, sg in enumerate(segs) if sg.get("cmd") == "ssh")
                self.assertEqual(ssh_consent._continues_args(line, segs, k) is not None, outer)
                self.assertEqual(kind(line), want)
        self.assertEqual(ssh_consent._back("a}\\\nthen", 4), 2)
        self.assertEqual(ssh_consent._back("a\\\\\nthen", 4), 4)         # two backslashes: the line break stays

    def test_a_glued_closer_and_a_continued_assignment_ask_as_on_next(self):
        # Gate B of 2ef7243b. B1: }}, fifi, done}, }\⏎} are one word to bash, no closer of a group: then after them is
        # no command word. B2: a= \⏎ $(t) is a= $(t) to bash, so $(t) is the command word; the views differ and ask
        for line in ("x; }} then\\\n $(t)echo $(u) ssh h rm -rf /srv",
                     "x; fifi then \\\n $(t) echo $(u) ssh h rm -rf /srv",
                     "x; done} then \\\n $(t) echo $(u) ssh h rm -rf /srv",
                     "a= \\\n $(printf 'env -u') echo $(true) ssh h rm -rf /srv",
                     "}a=\\\n\\\n\\\n $(t) echo $(u) ssh h uptime"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        for line in ("x; fifi then $(t) echo $(u) ssh h rm -rf /srv", "x; done} then $(t) echo $(u) ssh h rm -rf /srv"):
            with self.subTest(line):
                segs = parse(line)[0]
                k = next(i for i, sg in enumerate(segs) if sg.get("cmd") == "ssh")
                self.assertIsNotNone(ssh_consent._continues_args(line, segs, k))
        self.assertEqual(kind("x=$(date) ssh web1 uptime"), "read")
        self.assertFalse(ssh_consent._command_position("x; }\\\n} then", 8))      # }\⏎} is }} to bash
        self.assertTrue(ssh_consent._command_position("x; }\\\n} then", 8, False))

    def test_each_closer_and_separator_of_a_command_position_counts(self):
        # each line is valid bash (bash -n); a closer esac or done, a tab before then, a ) glued to then, and a
        # launcher after ( make the substitution the command word
        for line in ("if { case a in b) c;; esac } then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "if { while a; do b; done } then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "if { a; }\tthen $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "if (a)then $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "if (a)then \\\n $(t) echo $(u) ssh h rm -rf /srv; fi",
                     "(sudo $(t) echo $(u) ssh h rm -rf /srv)"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                segs = parse(line)[0]
                k = next(i for i, sg in enumerate(segs) if sg.get("cmd") == "ssh")
                self.assertIsNone(ssh_consent._continues_args(line, segs, k))
                self.assertEqual(kind(line), "unknown")
        self.assertTrue(ssh_consent._dynamic_word("", {"cmd": "x\r"}))      # \r is no blank to bash

    def test_a_line_break_before_a_substitution_ends_the_command_as_semicolon_does(self):
        # #291: the blank run before $( skipped the line break, so `$(true) ssh …` on a new line was an argument of
        # echo (none on 1f84abea); with ; it asked
        for tail in ("$(true) ssh h rm -r x", "$(true) scp x h:/etc/y", "$(true) ssh -R 80:x:80 h"):
            for head in ("echo a", "printf a"):
                with self.subTest(head + " " + tail):
                    semi = kind(head + "; " + tail)
                    self.assertNotEqual(semi, "none")
                    self.assertEqual(kind(head + "\n" + tail), semi)
                    self.assertEqual(kind(head + "\n  " + tail), semi)
                    self.assertEqual(kind(head + "\n \\\n" + tail), semi)            # a continued blank line
                    # a backslash continues the line: the same words as with a blank
                    self.assertEqual(kind(head + " \\\n" + tail), kind(head + " " + tail))

    def test_the_walk_table_edges(self):
        # the walk itself, not a verdict. `echo $(a)$(b) ssh`: the opener of $(b) follows the part `a` (end + 1)
        def walk(line, k):
            segs = parse(line)[0]
            got = ssh_consent._continues_args(line, segs, k)
            return None if got is None else segs.index(got)
        self.assertEqual(walk("echo $(a)$(b) ssh h", 4), 1)
        # `echo a))$(b) ssh`: no part ends right before the opener; the part that starts at the opener is no outer part
        self.assertIsNone(walk("echo a))$(b) ssh h", 3))
        # `echo $(a) $(b) ssh`: back to the first part, echo, not the nearer ` $`
        self.assertEqual(walk("echo $(a) $(b) ssh h", 4), 0)
        # a continued line before a command-word substitution is blank: the walk goes on to the ; and gives no outer
        # part (without the skip it gave the `$` part; the verdict is the same, as that part is no text command)
        for sep in ("; \\\n", "\n \\\n"):
            with self.subTest(sep=sep):
                self.assertIsNone(walk("true a" + sep + "$(true) echo $(true) ssh h", 5))
        # parts out of order: the outer part of ssh comes after it in the list. No walk and no outer part (38f615e5
        # gave the later part; no line reached it)
        line = "echo $(a) ssh h"
        segs = parse(line)[0]
        self.assertEqual(len(segs), 3)
        mixed = [dict(segs[0], start=len(line), end=len(line)), segs[1], segs[2], segs[0]]
        self.assertIsNone(ssh_consent._continues_args(line, mixed, 2))


if __name__ == "__main__":
    unittest.main()
