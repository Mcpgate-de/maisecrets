"""#298 and #296: C21 reads the mentions of ssh in a line, a loop over a host list and the assignments before a write
target in linear time. Before, each mention read the part or the line up to it again (`echo ssh ssh … ; ssh h uptime`
took 6.5 s at 8 KB), a loop built each pass with a copy of the body per reference and host, and each part looked up
its assignments with a scan of the line. Synthetic text, classified only, never run."""
import gc
import os
import random
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent, ssh_line  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

HOSTS = " ".join(f"w{i}" for i in range(32))
SHAPES = {    # name: (the command for n, n of the large case, the verdict)
    "mention": (lambda n: "echo " + "ssh " * n + "; ssh h uptime", 2000, "read"),
    "single quotes": (lambda n: "echo '" + "ssh " * n + "'; ssh h uptime", 2000, "read"),
    "double quotes": (lambda n: "echo \"" + "ssh " * n + "\" > notes.txt; ssh h uptime", 2000, "read"),
    "redirects": (lambda n: "echo " + "ssh " * n + "> a > b; ssh h uptime", 2000, "read"),
    "grep": (lambda n: "grep " + "ssh " * n + "x.txt; ssh h uptime", 2000, "read"),
    "parts": (lambda n: "echo ssh; " * n + "ssh h uptime", 800, "read"),
    "written parts": (lambda n: "echo ssh > a; " * n + "ssh h uptime", 580, "read"),
    "heredoc": (lambda n: "cat > x.txt <<'EOF'\n" + "ssh " * n + "\nEOF\nssh h uptime", 2000, "read"),
    "unquoted heredoc": (lambda n: "cat > x.txt <<EOF\n" + "ssh " * n + "$(date)\nEOF\nssh h uptime", 2000, None),
    "nested shell": (lambda n: "bash -c 'echo " + "ssh " * n + "'; ssh h uptime", 2000, "read"),
    "xargs": (lambda n: "xargs grep " + "ssh " * n + "; ssh h uptime", 2000, "read"),
    "substitution": (lambda n: "echo $(echo " + "ssh " * n + "); ssh h uptime", 2000, "read"),
    "git message": (lambda n: "git commit -m 'x " + "ssh " * n + "'; ssh h uptime", 2000, "read"),
    "paths": (lambda n: "echo " + "a/ssh " * n + "; ssh h uptime", 1300, "read"),
    "pipe chain": (lambda n: "echo ssh " + "| grep x " * n + "; ssh h uptime", 800, None),
    "parts with .ssh": (lambda n: "cat .ssh/x; " * n + "ssh h uptime", 640, None),
    "a quoted word into a long pipe": (lambda n: "echo 'ssh h' " + "|cat " * n + "; ssh h uptime", 1600, None),
    "an alias": (lambda n: "alias go=ssh; echo " + "ssh " * n + "; go h", 2000, None),
    "assignments and words": (lambda n: "".join(f"d{i}=a; " for i in range(n)) + "echo " + "ssh " * (4 * n) + "> "
                              + "".join(f"$d{i}/" for i in range(n)) + "x.txt", 256, None),
    "loop": (lambda n: "for h in " + HOSTS + "; do ssh $h echo " + "$h" * n + "; done", 3900, None),
    # round 2: a long command name with many arguments, code options, comments, a pipe chain, a substitution beside
    # many words, heredoc bodies
    "a long command name": (lambda n: "x" * (4 * n) + " a" * (2 * n) + "; grep ssh x.txt", 1000, "none"),
    "words in code options": (lambda n: "foo " + "-c 'a b' " * n + "'t ssh t' " * n, 420, None),
    "comments": (lambda n: "# ssh\n" * n + "ssh h uptime", 1300, "read"),
    "a pipe of echoes": (lambda n: "echo ssh | " * n + "cat", 740, None),
    "a substitution and words": (lambda n: "echo $(echo ssh i) " + "ssh " * n, 2000, None),
    "heredoc bodies": (lambda n: "cat <<E\nssh\nE\n" * n + "ssh h uptime", 580, "read"),
    # round 3: bodies the parser marks hdx for an escaped opener only; the search for an opener read the rest of the
    # line from each body
    "bodies with escaped openers": (lambda n: "cat <<EOF\nssh \\$(x)\nEOF\n" * n + "ssh h uptime", 370, "read"),
    "assignments": (lambda n: "".join(f"d{i}=a; " for i in range(n)) + "cat > " + "".join(f"$d{i}/" for i in range(n))
                    + "x.md <<'EOF'\nssh h uptime\nEOF", 512, "none"),
    "assignments of an echo": (lambda n: "".join(f"d{i}=a; " for i in range(n)) + "echo 'ssh h' > "
                               + "".join(f"$d{i}/" for i in range(n)) + "x.txt", 512, "none"),
}


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


class MentionsLinear(unittest.TestCase):
    def test_each_shape_is_read_in_linear_time(self):
        for name, (make, n, verdict) in SHAPES.items():
            with self.subTest(name):
                if verdict:
                    self.assertEqual(kind(make(64)), verdict)
                assert_linear(self, kind, make, n)

    def passes(self, n):
        """The build of the passes of a loop alone, on a body longer than classify reads, with the parse of each text
        done before the clock starts: the parser itself is not linear at 64 KB."""
        parsed: dict = {}

        def cached(text):
            if text not in parsed:
                parsed[text] = parse(text)
            return parsed[text]

        # in the full suite the large case once read 5.5 ms, then 120 ms; alone it passed 5 of 5 runs. A collection
        # walks every live object of the suite, and this check is about the build only: the collector waits
        gc.disable()
        try:
            assert_linear(self, lambda c: ssh_consent._fixed_host_loop(c, cached),
                          lambda n: "for h in " + HOSTS + "; do ssh $h echo " + "$h" * n + "; done", n, slack=0.01)
        finally:
            gc.enable()

    def test_the_passes_of_a_loop_are_built_in_linear_time(self):
        # classify reads 8 KB at most, and the loop then cost 12 ms, then 188 ms for 8 times the input: each
        # reference copied the body once, and once per host
        self.passes(16000)

    def test_the_references_of_a_long_loop_are_read_in_linear_time(self):
        # the count of the backslashes before each reference copied the body up to it: 4 GB of copies at 128 KB
        self.passes(64000)

    def test_a_loop_over_the_host_list_still_reads_each_pass(self):
        self.assertEqual(kind("for h in w1 w2; do ssh $h uptime; done"), "read")
        self.assertEqual(kind("for h in w1 w2; do ssh $h 'rm -rf /'; done"), "deny")
        self.assertEqual(kind("for h in w1 w2; do ssh \\$h uptime; done"), "unknown")


def _per_word(lookup):
    """A run of the mention loop on one lookup: the parts of the line, then the lookup for each word ssh. The parse is
    done before the clock starts (the parser itself is not linear at 64 KB); each run gets new tables of the line, as
    the text is a new object. The lookups run as inside one classify() call: a nested classify() then keeps the
    tables of the line, as it does there."""
    parsed: dict = {}

    def run(command):
        if command not in parsed:
            parsed[command] = parse(command)
        segs, ctxs = parsed[command]
        ssh_consent._ENV_CACHE = {}
        try:
            for pos in [m.start() for m in re.finditer(r"(?<![\w-])ssh\b", command)]:
                lookup(command, segs, ctxs, pos)
        finally:
            ssh_consent._ENV_CACHE = None
            ssh_consent._NESTED.clear()
    return run


def _owned(command, segs, ctxs, pos):
    return ssh_line._owner(command, ctxs, segs, pos)


def _piped(command, segs, ctxs, pos):
    k = ssh_line._index(command, ctxs, segs, _owned(command, segs, ctxs, pos))
    return ssh_line._pipe_facts(command, ctxs, segs, k), ssh_line._write_facts(command, ctxs, segs, k)


# classify reads 8 KB at most, and a lookup that copies or searches the line per word in C code costs some 20 ms
# there: below the slack of the growth check. So each lookup is also called per word on a longer line
LOOKUPS = {    # name: (the line for n, n of the large case, the lookup per word)
    "owner part": (lambda n: "echo ssh; " * n, 8000, _owned),
    "part index": (lambda n: "echo ssh; " * n, 16000,
                   lambda c, segs, ctxs, p: ssh_line._index(c, ctxs, segs, _owned(c, segs, ctxs, p))),
    "command name": (lambda n: "cat <<'EOF'\n" + "ssh " * n + "\nEOF\n", 16000,
                     lambda c, segs, ctxs, p: ssh_line._cmd_name(_owned(c, segs, ctxs, p))),
    "write targets": (lambda n: "echo " + "ssh " * n + "> a", 3000,
                      lambda c, segs, ctxs, p: ssh_line._writes_of(c, ctxs, segs[0])),
    "pipe facts": (lambda n: "echo ssh " + "| ssh h cat " * n, 4000, lambda c, segs, ctxs, p: _piped(c, segs, ctxs, p)),
    "code options": (lambda n: "foo -c 'a b' " + "ssh " * n, 8000,
                     lambda c, segs, ctxs, p: ssh_line._code_args(c, ctxs, segs, segs[0])),
    "words in code options": (lambda n: "foo " + "-c 'a b' " * n + "'t ssh t' " * n, 4000,
                              lambda c, segs, ctxs, p: ssh_line._code_hit(c, ctxs, segs, segs[0], "ssh", parse)),
    "comments": (lambda n: "# ssh\n" * n, 8000, lambda c, segs, ctxs, p: ssh_line._is_sure(c, ctxs, p, "comment")),
    "heredoc bodies": (lambda n: "cat <<E\nssh\nE\n" * n, 2000,
                       lambda c, segs, ctxs, p: ssh_line._is_sure(c, ctxs, p, "hd")),
    "openers of bodies": (lambda n: "cat <<EOF\nssh \\$(x)\nEOF\n" * n, 2000,
                          lambda c, segs, ctxs, p: ssh_line._in_substitution(c, ctxs, p)),
    "data in heredoc bodies": (lambda n: "cat <<E\nssh\nE\n" * n, 2000,
                               lambda c, segs, ctxs, p: ssh_line._data_mention(c, ctxs, p, False)),
    "inert heredoc bodies": (lambda n: "cat <<'E'\nssh\nE\n" * n, 2000,
                             lambda c, segs, ctxs, p: ssh_line._inert_text(c, segs, ctxs, p)),
    "a pipe into curl": (lambda n: "echo ssh | " * n + "curl -d @- x", 4000,
                         lambda c, segs, ctxs, p: ssh_line._sent_on(c, ctxs, segs, ssh_line._index(
                             c, ctxs, segs, _owned(c, segs, ctxs, p)))),
    "routes in a pipe": (lambda n: "echo ssh | " * n + "cat", 2000,
                         lambda c, segs, ctxs, p: ssh_line._line_holds(c, segs, ctxs, ssh_line._index(
                             c, ctxs, segs, _owned(c, segs, ctxs, p)))),
    "url word": (lambda n: "echo " + "a/ssh " * n, 4000, lambda c, segs, ctxs, p: ssh_line._url_word(c, p)),
    "option value": (lambda n: "curl " + "--a=ssh " * n, 12000, lambda c, segs, ctxs, p: ssh_line._option_value(c, p)),
    "git message": (lambda n: "git commit -m 'x " + "ssh " * n + "'", 12000,
                    lambda c, segs, ctxs, p: ssh_line._in_message(c, 0, p)),
    "last word": (lambda n: "curl " + "ssh " * n, 12000, lambda c, segs, ctxs, p: ssh_line._last_word(c, 0, p)),
    "parts that run text": (lambda n: "echo ssh; " * n, 8000,
                            lambda c, segs, ctxs, p: ssh_line._runs_text_looped(c, segs, ctxs, _owned(c, segs, ctxs, p),
                                                                                parse)),
    "heredoc body": (lambda n: "cat > x.txt <<'EOF'\n" + "ssh " * n + "\nEOF\n", 16000,
                     lambda c, segs, ctxs, p: ssh_line._inert_text(c, segs, ctxs, p)),
    "echo arguments": (lambda n: "echo " + "ssh " * n + "> x.txt", 8000,
                       lambda c, segs, ctxs, p: ssh_line._inert_text(c, segs, ctxs, p)),
    "substitution": (lambda n: "echo $(echo " + "ssh " * n + ")", 16000,
                     lambda c, segs, ctxs, p: ssh_line._open_substitution(c, ctxs, p, "ssh", parse)),
    "wrapper word": (lambda n: "echo ssh; " * n, 32000,
                     lambda c, segs, ctxs, p: ssh_line._wrapped(c, segs, ssh_line._index(c, ctxs, segs,
                                                                                        _owned(c, segs, ctxs, p)))),
    "route of a long pipe": (lambda n: "echo 'ssh h' " + "|cat " * n, 16000,
                             lambda c, segs, ctxs, p: ssh_line._line_holds(c, segs, ctxs, 0)),
}


class TablesKeepTheVerdicts(unittest.TestCase):
    """The tables and caches of #298 give the verdicts of the scans they replaced (Gate B of #298: each case below
    was weaker under a mutant of its table), and stay bounded."""

    def test_an_alias_set_after_a_mention_still_starts_ssh(self):
        self.assertEqual(kind("echo ssh; alias go=ssh; go h uptime"), "unknown")
        self.assertEqual(kind("alias go=ssh; go h uptime"), "unknown")

    def test_a_dynamic_command_after_an_eval_of_ssh_text_asks(self):
        self.assertEqual(kind("eval \"echo ssh\"; $X h"), "unknown")
        self.assertEqual(kind("eval echo ssh; $X"), "unknown")

    def test_a_loop_whose_passes_together_pass_the_limit_asks(self):
        # each pass is short, the four passes together are longer than MAX_READ: the loop is not read pass by pass
        long_body = "for h in a b c d; do ssh $h echo " + "x " * 1500 + "; done"
        self.assertLess(len(long_body), ssh_consent.MAX_READ)
        self.assertIsNone(ssh_consent._fixed_host_loop(long_body, parse))
        self.assertEqual(kind(long_body), "unknown")
        self.assertEqual(kind("for h in a b c d; do ssh $h echo " + "x " * 900 + "; done"), "read")

    def test_the_caches_stay_bounded_and_are_empty_after_a_call(self):
        command = "echo " + " ".join(f"$(echo ssh {i})" for i in range(300)) + "; ssh h uptime"
        self.assertLess(len(command), ssh_consent.MAX_READ)
        seen = []
        real = ssh_line._tables

        def watch(*args, **kwargs):
            seen.append((len(ssh_line._LINE_SEEN), len(ssh_line._CMD_SEEN), len(ssh_line._WRITES_SEEN)))
            return real(*args, **kwargs)

        ssh_line._tables = watch
        try:
            kind(command)
        finally:
            ssh_line._tables = real
        self.assertLessEqual(max(s[0] for s in seen), 64)
        self.assertLessEqual(max(s[1] for s in seen), 256)
        self.assertLessEqual(max(s[2] for s in seen), 128)
        self.assertEqual((ssh_line._LINE_SEEN, ssh_line._CMD_SEEN, ssh_line._WRITES_SEEN), ({}, {}, {}))

    def test_the_table_used_last_stays_when_other_lines_come(self):
        # each round uses the outer table again, as the outer line of a call does between its nested lines
        self.addCleanup(ssh_line._forget)
        ssh_line._forget()
        line = "echo ssh"
        outer = ssh_line._tables(line, None)
        for i in range(200):
            ssh_line._tables(f"echo {i}", None)
            self.assertIs(ssh_line._tables(line, None), outer)
        self.assertLessEqual(len(ssh_line._LINE_SEEN), 64)

    def test_the_cache_drops_the_entry_used_least_recently(self):
        self.addCleanup(ssh_line._forget)
        ssh_line._forget()
        line, others = "echo ssh", [f"echo {i}" for i in range(64)]
        ssh_line._tables(line, None)
        for text in others:                  # 65 entries: the limit is 64, so the oldest (the outer table) goes
            ssh_line._tables(text, None)
        self.assertNotIn(line, [v[0] for v in ssh_line._LINE_SEEN.values()])
        ssh_line._forget()
        outer = ssh_line._tables(line, None)
        for text in others[:63]:             # the limit: the outer table and 63 others
            ssh_line._tables(text, None)
        self.assertIs(ssh_line._tables(line, None), outer)     # a use: now others[0] is the oldest
        ssh_line._tables("echo new", None)
        held = [v[0] for v in ssh_line._LINE_SEEN.values()]
        self.assertEqual(len(held), 64)
        self.assertNotIn(others[0], held)
        self.assertIn(others[1], held)
        self.assertIs(ssh_line._tables(line, None), outer)

    def test_a_write_of_the_continued_arguments_still_asks(self):
        # echo $(date) ssh …: the part after the substitution continues the echo; its redirect writes the text
        self.assertEqual(kind("echo $(date) ssh > f"), "unknown")
        self.assertEqual(kind("echo $(date) ssh web1 uptime > log"), "write")
        self.assertEqual(kind("echo $(date) ssh h rm -rf x > f"), "write")

    def test_a_heredoc_body_belongs_to_the_last_heredoc_before_it(self):
        self.assertEqual(kind("tee a.md <<'E'\nssh\nE\nsh <<'F'\nssh\nF"), "unknown")
        self.assertEqual(kind("sh <<'E'; cat <<F\nssh h rm x\nE\nssh\nF"), "none")


class LookupsLinear(unittest.TestCase):
    def test_each_lookup_per_word_is_linear(self):
        for name, (make, n, lookup) in LOOKUPS.items():
            with self.subTest(name):
                assert_linear(self, _per_word(lookup), make, n, slack=0.01)


class ReadBack(unittest.TestCase):
    """Each check that read the text up to a word with a pattern now reads back from the word through tables of the
    line. Random text over the characters the patterns test gives the same answer as the pattern."""

    def test_the_url_word_and_the_option_value_equal_the_patterns(self):
        pieces = ["-", "--", "-m", "--message", "-a_b", "=", " ", "\t", "\n", "'", "\"", "a", "://", ":/", "/", "x_",
                  "é", "ssh"]
        rnd = random.Random(2981)
        for _ in range(30000):               # 3347 url words, 127 option values, 64 messages are True
            command = "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 10)))
            s = rnd.randint(0, len(command))
            pos = rnd.randint(s, len(command))
            self.assertEqual(ssh_line._url_word(command, pos),
                             "://" in re.split(r"[\s'\"]", command[:pos])[-1], (command, pos))
            self.assertEqual(ssh_line._option_value(command, pos),
                             bool(re.search(r"(?:^|\s)-{1,2}[\w-]+=['\"]?$", command[:pos])), (command, pos))
            self.assertEqual(ssh_line._in_message(command, s, pos), bool(re.search(
                r"(?:^|\s)(?:-m|--message)[=\s]*['\"][^'\"]*$", command[s:pos])), (command, s, pos))
            last = re.search(r"(?<!\S)(\S+)\s+$", command[s:pos])
            self.assertEqual(ssh_line._last_word(command, s, pos), last.group(1) if last else "", (command, s, pos))

    def test_the_program_option_equals_the_pattern(self):
        """_program_option(command, s, pos) reads back from pos; the pattern before #298 searched command[s:pos]."""
        pieces = ["--exec", "--pre", "-x", "-I", "--a-filter", "--compress-prog9", "--execx", "x-I", "=", " ", "  ",
                  "\t", "\n", "'", "\"", "a", "/", ".", "~", "-", "ssh", "b/", "é"]
        rnd = random.Random(298)
        for _ in range(20000):               # 77 are True
            command = "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 12)))
            s = rnd.randint(0, len(command))
            pos = rnd.randint(s, len(command))
            want = bool(ssh_line._PROGRAM_OPTION.search(command[s:pos]))
            self.assertEqual(ssh_line._program_option(command, s, pos), want, (command, s, pos))


if __name__ == "__main__":
    unittest.main()
