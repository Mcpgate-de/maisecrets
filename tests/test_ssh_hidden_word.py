"""#286 and #287: a program word that the parser does not show as its command word, and a zsh function or alias table.
Each line of the ask lists was none or read on next 4afc28a0 and asks now (unknown). The lines are conservative: some
name a program that the shell runs (a variable program, a \\ssh), some only a table that zsh can run later
(dis_functions, aliases on the same line); the hook asks in both cases. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import SLACK, cpu_best, cpu_per_call  # noqa: E402
from maisecrets import ssh_consent, ssh_line  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


# #286: the quoted "$(…)" makes the parser fall back to its masked words, so the command word "$C" reads "QQQ
HIDDEN_WORD = (
    'C=ssh; "$C" web9.example "$(echo rm x)"',
    'C=ssh; `echo $C` web9.example "$(echo rm x)"',
    'C=ssh; timeout 5 "$C" web9.example "$(echo rm x)"',
    'C=ssh; nohup "$C" web9.example "$(echo rm x)"',
    'C=ssh; chrt 1 "$C" web9.example "$(echo rm x)"',
    'C=ssh; taskset 1 "$C" web9.example "$(echo rm x)"',
    'C=ssh; "$C" \\\nweb9.example "$(echo rm x)"',          # a joined line: the joined pass reads it
    '"$CMD" -o ssh "$(date)"',                               # the word in the arguments of the hidden word
    '"ssh" web9.example "$(echo rm x)"',
    # a backslash before the name: the parser keeps \ssh as its word
    '\\ssh web9.example "$(echo rm x)"',
    'ssh web9.example uptime; \\ssh web9.example "$(echo rm x)"',
    'env \\ssh web9.example "$(echo rm x)"',
    'command \\ssh web9.example "$(echo rm x)"',
    '\\scp web9.example:x "$(echo y)"',
)
# #286: the program of xargs, parallel or find -exec is a variable, also behind a launcher there
LAUNCHED_WORD = (
    "C=ssh; echo web9.example | xargs -I{} \"$C\" {} 'rm x'",
    "C=ssh; echo web9.example | xargs -I{} $C {} 'rm x'",
    "C=ssh; echo web9.example | parallel \"$C\" {} 'rm x'",
    "C=ssh; find . -exec \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec $C web9.example 'rm x' \\;",
    "C=ssh; find . -exec \"$C\" web9.example 'rm x' {} +",
    "C=ssh; find . -execdir \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec env \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec sudo \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec nohup \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec timeout 5 \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . -exec grep x {} \\; -exec \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . \"-exec\" \"$C\" web9.example 'rm x' \\;",
    "C=ssh; find . \"-execdir\" \"$C\" web9.example 'rm x' \\;",
    "C=ssh; parallel --halt now,fail=1 \"$C\" {} 'rm x' ::: web9.example",
    "C=ssh; parallel --env PATH \"$C\" {} 'rm x' ::: web9.example",
    "C=ssh; parallel --workdir /tmp \"$C\" {} 'rm x' ::: web9.example",
    "C=ssh; find . -ok \"$C\" web9.example \\;",
    "C=ssh; xargs -n1 \"$C\" < hosts",
    "C=ssh; xargs -P 4 env A=1 sudo -u x nice -n 5 timeout 5 \"$C\" web9.example",
    "C=ssh; find . -exec env env env env env \"$C\" web9.example \\;",
    # a launcher the parser does not strip, at the start of the part
    "C=ssh; setsid \"$C\" web9.example 'rm x'",
    "C=ssh; flock /tmp/l \"$C\" web9.example 'rm x'",
    "C=ssh; watch -n 5 \"$C\" web9.example 'rm x'",
    "C=ssh; chrt 1 \"$C\" web9.example 'rm x'",
)
# #287: zsh defines a function or an alias through its parameter tables
ZSH_TABLE = (
    "functions[ls]='ssh web9.example rm x'; ls",
    "functions+=( ls 'ssh web9.example rm x' ); ls",
    'functions[ls]="ssh web9.example rm x"; ls',
    "functions=( ls 'ssh web9.example rm x' ); ls",
    "typeset -A functions; functions[ls]='ssh web9.example rm x'; ls",
    "dis_functions[ls]='ssh web9.example rm x'; ls",
    "aliases[ls]='ssh web9.example rm x'; ls",
    "galiases[ls]='ssh web9.example rm x'; ls",
    ": ${functions[ls]::='ssh web9.example rm x'}; ls",
    "a=(mytest); functions[${a[1]}]='ssh web9.example rm x'; mytest",
    'typeset -g "functions[ls]=ssh web9.example rm x"; ls',
    "set -A functions ls 'ssh web9.example rm x'; ls",
    "read -A functions <<< 'ls ssh'; ls",
)
# ordinary commands keep their verdicts: a quoted substitution with a literal command word, find -exec grep, xargs cat,
# a program path whose last part is a fixed name, a $ in single quotes
KEEP = (
    ('echo "$(date)"; ssh web9.example uptime', "read"),
    ('git log --format="%h $(date)"; ssh web9.example uptime', "read"),
    ("find . -exec grep \"$PAT\" {} \\; ; ssh web9.example uptime", "read"),
    ("ls | xargs -I{} cat {}; ssh web9.example uptime", "read"),
    ('ls | xargs -I{} grep "$X" {}; ssh web9.example uptime', "read"),
    ("find . -name '*.py' -exec grep -l ssh {} \\;", "none"),
    ('grep -rn "functions[ls]" src; ssh web9.example uptime', "read"),
    ("echo aliases; ssh web9.example uptime", "read"),
    ('grep -n " functions[ls]=" notes.md; echo ssh', "none"),     # a quoted table name is text
    ('"$HOME/bin/tool" "$(date)"; echo done', "none"),
    ("command -v ssh", "none"),                                    # the parser shows the word: no hidden program
    ('"$HOME/bin/tool" "$(date)"; ssh web9.example uptime', "read"),
    ("'$tool' \"$(date)\"; ssh web9.example uptime", "read"),
    ("echo input | xargs '$tool'; ssh web9.example uptime", "read"),
    ('"$(pwd)/x.sh" "$(date)"; ssh web9.example uptime', "read"),
    ('"$(git rev-parse --show-toplevel)/scripts/x.sh"; ssh web9.example uptime', "read"),
    ('"$(dirname "$0")/run.sh"; ssh web9.example uptime', "read"),
    ('"$(npm bin)/eslint" .; ssh web9.example uptime', "read"),
    ('ls | xargs "$(npm bin)/eslint"; ssh web9.example uptime', "read"),
    ('git commit -m "$(cat msg)"; ssh web9.example uptime', "read"),
    ("find . -exec grep -n x {} \\; -exec wc -l {} \\; ; ssh web9.example uptime", "read"),
    # the text of a quoted heredoc is no program (Gate B round 2 fuzz: round 1 asked)
    ("cat <<'EOF'\n$(date) ssh\nEOF\nssh web9.example 'df -h'", "read"),
    ("cat <<'EOF'\n\"$C\" x\nEOF\nssh web9.example uptime", "read"),
    ("cat <<'EOF'\n\"ssh\" x \"$(date)\"\nEOF\nssh web9.example uptime", "read"),
)


class HiddenCommandWordTests(unittest.TestCase):
    def test_a_variable_command_word_beside_a_quoted_substitution_asks(self):
        for command in HIDDEN_WORD:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_variable_program_of_xargs_parallel_or_find_asks(self):
        for command in LAUNCHED_WORD:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")

    def test_a_read_beside_a_hidden_variable_command_word_asks(self):
        # the same hidden word changes a read that the line holds: it is no read any more
        for command in ('ssh web9.example uptime; "$C" "$(date)"', 'ssh web9.example uptime; ls | xargs "$C"',
                        "ssh web9.example uptime; find . -exec \"$C\" {} \\;",
                        'ssh web9.example uptime; ls | xargs "$(which tool)"',
                        'ssh web9.example uptime; ls | xargs "$(command -v /opt/tool)"'):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class ZshTableTests(unittest.TestCase):
    def test_a_function_or_alias_from_a_zsh_table_asks(self):
        for command in ZSH_TABLE:
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")


class DataTextBesideAHiddenProgramTests(unittest.TestCase):
    def test_text_kept_as_data_asks_in_a_line_that_can_run_it(self):
        # #231 D keeps a request body, a test filter and a commit message as data; a line that defines a function
        # from a table or runs a variable program can run that text
        body = "curl -s -d 'ssh web9.example rm x' https://api.example.com/notes; "
        for command in (body + 'ls | xargs "$C"', body + 'functions[ls]="$(cat body)"; ls',
                        body + 'C=x; "$C" "$(date)"', "pytest -k 'ssh' tests; ls | xargs \"$C\"",
                        "git commit -m 'ssh web9.example rm x'; functions[ls]=\"$(git log -1 --format=%B)\"; ls",
                        "git commit -m 'ssh web9.example rm x'; C=x; find . -exec \"$C\" {} \\;"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")
        for command in (body + 'echo "$(date)"', 'pytest -k ssh tests; echo "$(date)"',
                        "git commit -m 'ssh web9.example rm x'; echo \"$(date)\""):
            with self.subTest(command):
                self.assertEqual(kind(command), "none")


class OrdinaryCommandsKeepTheirVerdictTests(unittest.TestCase):
    def test_ordinary_commands_keep_their_verdict(self):
        for command, want in KEEP:
            with self.subTest(command):
                self.assertEqual(kind(command), want)


class EachPartIsReadOnceTests(unittest.TestCase):
    # Gate A and B, round 2: each ssh word of a line asked again about every part, and each -exec program of a part
    # split the part again; a find line of 8 KB took 219 s against 20 s on 4afc28a0
    def test_the_words_of_a_part_are_split_once(self):
        calls = []
        real = ssh_line._word_spans

        def counted(command, sg, ctxs):
            calls.append(sg["start"])
            return real(command, sg, ctxs)

        ssh_line._word_spans = counted
        try:
            for n in (8, 64):
                calls.clear()
                command = 'find . ' + ' -exec "a"' * n + ' -exec "grep"' + " ssh" * n + ' "$(date)" \\;'
                kind(command[:1] + command[1:])
                with self.subTest(n=n):
                    self.assertIn(0, calls, "the find part was not read")
                    # once in each view: the line ends with \;, so classify reads it with \; as a word and as an end
                    self.assertLessEqual(len(calls), 2 * len(set(calls)), "a part was split again")
                    self.assertLessEqual(calls.count(0), 2, "a part was split again")
        finally:
            ssh_line._word_spans = real

    @staticmethod
    def _launchers(n):
        # env -u takes the next -exec as its value, so the walks from the -exec programs overlap (Codex, final gate B1)
        return "ssh web9.example uptime; find ." + " -exec env -u" * n + " X true \\;"

    def test_each_launcher_of_a_part_is_walked_once(self):
        seen = []
        real = ssh_line._base

        def counted(word):
            seen.append(word)
            return real(word)

        counts = {}
        ssh_line._base = counted
        try:
            for n in (100, 200):
                seen.clear()
                command = self._launchers(n)
                self.assertEqual(kind(command[:1] + command[1:]), "read")
                counts[n] = len(seen)
        finally:
            ssh_line._base = real
        self.assertLess(counts[200], 2.5 * counts[100], f"{counts[100]} words read, then {counts[200]}")

    def test_an_ssh_read_beside_many_find_launchers_grows_linearly(self):
        n = 600
        small, whole = cpu_per_call(kind, self._launchers(n // 8)), cpu_best(kind, self._launchers(n))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")

    def test_an_ssh_read_beside_many_find_programs_grows_linearly(self):
        def shape(n):
            return 'ssh web9.example uptime; find . ' + ' -exec "a"' * n + ' "$(date)" \\;'

        n = 800
        small, whole = cpu_per_call(kind, shape(n // 8)), cpu_best(kind, shape(n))
        self.assertLess(whole, 16 * small + SLACK, f"{small * 1000:.1f} ms, then {whole * 1000:.1f} ms")


if __name__ == "__main__":
    unittest.main()
