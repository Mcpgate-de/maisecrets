"""#295: a find line with many -exec clauses and no end. Each clause ran to the end of the line, so each was a new text
for classify(), and the cost grew with the square of the line: 4.9 s of CPU for 900 clauses (8,119 characters) on
next ef0df385. The client stops the hook after 10 s and lets the command pass. Synthetic text, classified only, never
run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent, ssh_line  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


# (the repeated clause, the count for a line just below the read limit of 8,192 characters)
SHAPES = (
    ("-exec sh ", 900),
    ("-execdir sh ", 640),
    ("-exec sh -c ", 640),
    ("-exec env sh ", 600),
)

# lines with a few clauses: the verdicts of next ef0df385
FEW = (
    ("find . -exec sh -exec sh ssh h uptime", "unknown"),
    ("find . -exec sh -exec sh -exec sh -exec sh ssh h uptime", "unknown"),
    ("find . -exec sh -c 'ssh h uptime' \\;", "unknown"),
    ("find . -execdir sh -c 'scp a h:b' {} +", "unknown"),
    ("find . -exec env ssh h \\; -print", "unknown"),
    ("find . -exec ssh h uptime \\;", "unknown"),
    ("find . -exec grep ssh {} +", "none"),
    ("find . -name x -exec sh -c 'echo ssh' \\;", "none"),
)


class FindExecClausesTests(unittest.TestCase):
    def test_a_find_line_with_many_exec_clauses_reads_in_linear_time(self):
        for unit, n in SHAPES:
            def make(count, unit=unit):
                return "find . " + unit * count + "ssh h uptime"

            with self.subTest(unit=unit):
                self.assertLess(len(make(n)), ssh_consent.MAX_READ)
                assert_linear(self, kind, make, n)
                self.assertEqual(kind(make(n)), "unknown")

    def test_the_clauses_read_are_at_most_4_times_the_part(self):
        read = []
        real = ssh_consent.classify

        def counted(command, *args, **kw):
            read.append(len(command))
            return real(command, *args, **kw)

        line = "find . " + "-exec sh " * 900 + "ssh h uptime"
        ssh_consent.classify = ssh_line.classify = counted     # the walk lives in ssh_line (Gate B on 81f3a516)
        try:
            self.assertEqual(ssh_consent.classify(line[:1] + line[1:], parse).kind, "unknown")
        finally:
            ssh_consent.classify = ssh_line.classify = real
        self.assertGreater(sum(read[1:]), len(line))       # the clauses were read: a count of 0 proves nothing
        self.assertLessEqual(sum(read[1:]), 8 * len(line), f"{len(read) - 1} clauses read")   # 4x, in each view

    def test_a_find_line_with_few_exec_clauses_keeps_its_verdict(self):
        for command, want in FEW:
            with self.subTest(command=command):
                self.assertEqual(kind(command), want)

    def test_up_to_7_clauses_with_no_end_keep_the_verdict_of_next(self):
        # the budget is 4 times the part, not less: 7 clauses read 4 times less than 8 of them (Gate B, MEDIUM)
        for n in range(2, 8):
            with self.subTest(n=n):
                self.assertEqual(kind("find . " + "-exec sh -c 'echo ssh' " * n), "none")

    def test_a_deny_stays_a_deny_when_the_budget_is_spent(self):
        many = "-exec sh " * 900
        self.assertEqual(kind("ssh web1 'rm -rf /'; find . " + many + "ssh h uptime"), "deny")
        self.assertEqual(kind("find . " + many + "ssh h 'rm -rf /'"), "deny")


# #299: the parser ends a part at the ; of \;, so the clause after it was a part with the command word -exec, and a
# nested shell there started ssh with no question (find . -exec true \; -exec sh -c 'ssh h reboot' \;)
ENDS = ("\\;", "';'", '";"', "{} +")      # find ends -exec at + only after {}, and -ok and -okdir never at +
LATER = ("ssh h reboot", "scp a h:/etc/b", "rsync a h:/etc/b", "sh -c 'ssh h reboot'", "bash -c 'scp a h:/etc/b'",
         "sh -c 'rsync a h:/b'", "env ssh h reboot")
DENY = ("ssh h 'rm -rf /'", "sh -c \"ssh h 'rm -rf /'\"")


# a find word between the clauses (Gate B of #299, blocker 1: the part after \; started with -name, not -exec)
BETWEEN = ("", "-name y ", "-o ", "-a ", ", ", "-not -name y ", "! ", "-type f ", "-print ", "-true ", "-prune -o ",
           "-maxdepth 1 ", "-newer x ", "-path '*' -o ")


class FindLaterClauseTests(unittest.TestCase):
    def test_a_later_clause_after_a_find_word_asks(self):
        for end, flag in (("\\;", "-okdir"), ("{} +", "-execdir")):
            for word in BETWEEN:
                for program in ("sh -c 'ssh h reboot'", "bash -c 'scp a h:/etc/b'", "env sh -c 'ssh h reboot'",
                                "sudo sh -c 'ssh h reboot'", "xargs sh -c 'ssh h reboot'", "ssh h reboot"):
                    command = f"find . -exec true {end} {word}{flag} {program} {end}"
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "unknown")

    def test_a_later_clause_asks_after_each_end(self):
        for end in ENDS:
            for flag in ("-exec", "-execdir") if "+" in end else ("-exec", "-execdir", "-ok", "-okdir"):
                for program in LATER:
                    for before in (f"-exec true {end} ", f"-exec true {end} -name y -execdir echo x {end} "):
                        command = f"find . {before}{flag} {program} {end}"
                        with self.subTest(command=command):
                            self.assertEqual(kind(command), "unknown")
                for program in DENY:
                    command = f"find . -exec true {end} -exec echo x {end} -exec {program} {end}"
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "deny")

    def test_a_semicolon_or_plus_in_the_quoted_code_does_not_end_the_clause(self):
        # Codex, Gate A of #299: the ; in the code ended the clause, and the code read as an open quote
        for body in ("bash -lc 'ssh h rm -r x ; true'", "bash -c 'true ; ssh h reboot'", "sh -c 'a + b; ssh h'",
                     'bash -lc "ssh h; true"', "bash -ic 'ssh h reboot'", "bash -xc 'ssh h reboot'",
                     "bash -ec 'ssh h reboot'", "bash -euxc 'ssh h reboot'"):
            for command in (f"find . -exec {body} \\;", f"find . -exec {body} +",
                            f"find . -exec true \\; -a -exec {body} \\;",
                            f"find . -exec true ';' -name y -okdir {body} ';'"):
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")

    def test_a_plus_ends_a_clause_only_after_braces(self):
        # Codex on d5863fc2: find ends -exec at + only after {}; else + is an argument and the clause goes on
        for command in ("find . -exec sh -c 'shift 2; \"$@\"' _ x + ssh h reboot \\;",
                        "find . -exec sh -c 'shift 2; \"$@\"' _ x + scp a h:b \\;",
                        "find . -exec env x + ssh h reboot \\;", "find . -exec env + sh -c 'ssh h reboot' \\;"):
            with self.subTest(command=command):
                self.assertEqual(kind(command), "unknown")

    def test_a_quoted_find_program_asks_after_a_read_of_the_line(self):
        # codex on 81f3a516: a read of its own (ssh h uptime) hid the check of a quoted find program
        for pre in ("ssh h uptime; ", "ssh h uptime && ", "ls; ssh h df; "):
            for clause in ("-exec \\ssh h reboot \\;", "-exec s''sh h reboot \\;", "-execdir 's'sh h reboot {} +",
                           "-exec $'ssh' h reboot \\;"):
                command = f"{pre}find . {clause}"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")

    def test_an_ansi_c_or_locale_quoted_find_program_asks(self):
        # Gate B on 81f3a516: $'ss'h kept its $ after the quotes were removed, so find started it unseen
        for name in ("$'ss'h", "$'ssh'", '$"ssh"', "$'s'sh", "$'\\x73sh'", "$'\\163sh'", "s$'sh'"):
            for pre in ("find . -exec", "find . -execdir", "xargs find . -exec", "busybox find . -exec"):
                command = f"{pre} {name} h reboot \\;"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")
        self.assertEqual(kind("find . -execdir $'ss'h h 'rm -rf /' \\;"), "unknown")
        self.assertEqual(kind("find . -exec $'grep' x {} +"), "none")

    def test_a_launcher_in_a_find_clause_shows_a_quoted_name(self):
        # Gate B on 81f3a516: env s''sh h reboot asks (write), find . -exec env s''sh h reboot \; asked nothing
        for launcher in ("env", "env A=1", "command", "sudo", "sudo -u r", "nice", "nice -n 5", "nohup", "timeout 5"):
            for name in ("s''sh", "\\ssh", '"ssh"', "$'ssh'"):
                command = f"find . -exec {launcher} {name} h reboot \\;"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")
        self.assertEqual(kind("find . -exec env 'grep' x {} +"), "none")

    def test_a_program_name_with_quotes_or_backslashes_is_read(self):
        # Gate B on 26a62598 (also on next): find . -exec \ssh h reboot \; asked nothing
        for name in ("\\ssh", "s''sh", '"ssh"', "'ssh'", "ss\\h", '\\s"s"h'):
            for flag, end in (("-exec", "\\;"), ("-execdir", "\\;"), ("-ok", "\\;"), ("-okdir", "';'"),
                              ("-exec", "{} +"), ("-execdir", "{} +")):
                for command in (f"find . {flag} {name} h reboot {end}",
                                f"xargs find . -exec true \\; {flag} {name} h reboot {end}"):
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "unknown")
        for flag, end in (("-exec", "\\;"), ("-execdir", "\\;"), ("-ok", "\\;"), ("-okdir", "';'"),
                          ("-exec", "{} +"), ("-execdir", "{} +")):     # the name does not enter (codex r8)
            command = f"find . -name y {flag} \\sh -c 'ssh h reboot' {end}"
            with self.subTest(command=command):
                self.assertEqual(kind(command), "unknown")
        self.assertEqual(kind("bash -c 'find . -exec \\ssh h reboot \\;'"), "unknown")
        self.assertEqual(kind("find . -exec \\grep ssh {} +"), "none")

    def test_an_ok_clause_ends_only_at_a_semicolon(self):
        # codex on 26a62598: find ends -ok and -okdir at ; only, so + {} is an argument there
        for flag in ("-ok", "-okdir"):
            command = f"find . {flag} sh -c 'shift 2; \"$@\"' _ {{}} + ssh h reboot \\;"
            with self.subTest(command=command):
                self.assertEqual(kind(command), "unknown")

    def test_a_quoted_brace_before_plus_ends_the_clause(self):
        # codex on 26a62598: the words are compared without their quotes: '{}' + and "{}" + end the clause
        for braces in ("'{}'", '"{}"', "{}", "\\{\\}"):
            command = f"find . -exec sh -c 'shift 2; \"$@\"' _ {braces} + ssh h reboot \\;"
            with self.subTest(command=command):
                self.assertEqual(kind(command), "none")

    def test_a_clause_stops_at_its_end(self):
        # the words after the end of a clause are not in its code (the verdicts of next ef0df385)
        for command in ("find . -exec sh -c 'echo x' {} + -name ssh",
                        "find . -exec sh -c 'echo x' {} ';' -exec grep ssh {} +",
                        "find . -exec env true \\; -o -exec sh -c 'echo ssh' \\;"):
            with self.subTest(command=command):
                self.assertEqual(kind(command), "none")

    def test_an_escaped_blank_or_end_is_part_of_a_word(self):
        # a\ \; is one word for find: the clause goes on to the next \;
        self.assertEqual(kind("find . -exec env a\\ \\; sh -c 'ssh h reboot' \\;"), "unknown")

    def test_an_opener_in_quotes_is_read_as_next_reads_it(self):
        # never weaker than next: next found -exec also in a quoted word (Gate B probe line)
        self.assertEqual(kind("> \" -exec ssh h reboot \" find . -name x"), "unknown")

    def test_the_words_of_a_find_part_are_whole_words(self):
        # a blank in quotes, in $(…) or after a backslash ends no word
        for text, words in (("a $(b ; c) d", ["a", "$(b ; c)", "d"]),
                            ("a $(b $(c ;) +) d", ["a", "$(b $(c ;) +)", "d"]),
                            ("a 'b ;' c\\ ; d", ["a", "'b ;'", "c\\ ;", "d"]), ("a (b c)", ["a", "(b", "c)"])):
            with self.subTest(text=text):
                spans = ssh_consent._top_words(text, parse.contexts(text))
                self.assertEqual([text[a:b] for a, b in spans], words)
        for text in ("a $(b c", "a \"$(b c\" d"):    # a $( that does not close: the words are not certain
            with self.subTest(text=text):
                self.assertIsNone(ssh_consent._top_words(text, parse.contexts(text)))
        self.assertEqual(kind('find . -exec grep ssh {} + -name "$(true"'), "unknown")

    def test_each_word_of_the_family_is_read_on_its_own(self):
        # the clauses of a part are read once per word, not once for the part: grep scp does not hide sh -c 'ssh …'
        self.assertEqual(kind("find . -exec grep scp {} \\; -exec sh -c 'ssh h reboot' \\;"), "unknown")

    def test_a_later_clause_that_starts_no_ssh_asks_nothing(self):
        for command in ("find . -exec true \\; -exec sh -c 'echo ssh' \\;",
                        "find . -exec true \\; -exec sh -c 'echo ssh' {} +"):
            with self.subTest(command=command):
                self.assertEqual(kind(command), "none")


class EscapedOperatorTests(unittest.TestCase):
    # Gate B of #299, blocker 2: bash reads \; \& \| as a character of a word, so sh -c '…' \; runs sh with $0=';'.
    # The parser split there, and the code word of the shell was masked
    def test_a_nested_shell_before_an_escaped_operator_asks(self):
        for program in ("sh -c 'ssh h reboot'", "bash -c 'ssh h reboot'", "bash -lc 'ssh h reboot'",
                        "env sh -c 'ssh h reboot'", "sudo sh -c 'ssh h reboot'", "eval 'ssh h reboot'"):
            for end in ("\\;", "\\&", "\\|"):
                for command in (f"{program} {end}", f"true; {program} {end}", f"{program} {end} x"):
                    with self.subTest(command=command):
                        self.assertEqual(kind(command), "unknown")

    def test_the_parts_of_next_stay_a_view(self):
        # read with the escape as a word character only, these ask nothing; the stricter view keeps the ask of next
        for op in ";&|()":       # the verdicts of next ef0df385
            for command, want in ((f"echo x \\{op} sh -c 'ssh h reboot'", "unknown"),
                                  (f"ls \\{op} ssh h reboot", "write")):
                with self.subTest(command=command):
                    self.assertEqual(kind(command), want)

    def test_an_escaped_redirection_before_an_ampersand_is_a_word(self):
        # Codex on d5863fc2: in \>& the > is a character of a word, so & ends the part
        for text, parts in (("echo a \\>& ls", 2), ("echo a \\<& ls", 2), ("echo a >&2", 1), ("ls 2>&1", 1),
                            ("echo a \\\\>&2", 1)):
            with self.subTest(text=text):
                self.assertEqual(len(parse(text)[0]), parts)

    def test_both_parsers_give_the_same_parts_for_a_text_with_no_escape(self):
        # so the new view skips such a text unless it holds a find (_new_view_reads)
        for text in ("echo a; ssh h reboot", "ls | grep x && ssh h", "find . -exec ssh h ';' -print",
                     "bash -c 'a \\; b'", "echo 'x;y' & ls", "(cd /srv) || ssh h"):
            with self.subTest(text=text):
                self.assertEqual([s["text"] for s in parse(text)[0]], [s["text"] for s in parse.split(text)[0]])

    def test_a_nested_view_reads_the_parts_of_next_too(self):
        # Gate B on d5863fc2: the #288 view and a nested code word were read with the new parts only
        for shell in ("bash -c", "sh -c", "sudo bash -c", "eval"):
            for code in ("echo a\necho x \\; ssh h reboot", "true\nls \\& ssh h reboot",
                         "echo a\nxargs -I{} find {} -exec true \\; -exec ssh h reboot \\;",
                         "echo a\nxargs -I{} find {} -exec true \\; -exec scp a h:b \\;"):
                command = f"{shell} '{code}'"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")
        for op in ";&|":     # the #288 view of the line itself, with the parts of next: bash -c is a part there
            command = f"echo x \\{op} bash -c 'cd /srv\nssh h rm x'"
            with self.subTest(command=command):
                self.assertEqual(kind(command), "unknown")

    def test_the_new_view_runs_only_where_it_can_ask_more(self):
        # Gate B on 26a62598: the view of next runs in full; the new view, after it, only for an escaped operator
        # outside quotes or a find, and not when next asks already (_DEPTH[1] counts the text the new view reads)
        for line, want, read in (("echo a \\; echo ssh", "none", True), ("ssh h 'rm -rf /' ; echo a \\; echo ssh",
                                 "deny", False), ("ssh h reboot ; find . -exec ssh h \\;", "unknown", False),
                                 ("echo 'a \\;' ssh", "none", False), ("echo ssh ; ls", "none", False),
                                 ("echo ssh ; find .", "none", True), ("echo a \\; echo x", "none", False),
                                 ("echo a \\; echo s''sh", "none", True)):
            with self.subTest(line=line):
                self.assertEqual(kind(line), want)
                self.assertEqual(ssh_consent._DEPTH[1], len(line) if read else 0)

    def test_a_deny_of_next_stays_when_the_budget_of_the_new_view_is_spent(self):
        budget = ssh_consent._SPLIT_BUDGET
        ssh_consent._SPLIT_BUDGET = 1
        try:
            self.assertEqual(kind("ssh h 'rm -rf /' ; echo a \\; echo ssh"), "deny")
            self.assertEqual(kind("ssh h reboot ; echo a \\; echo ssh"), "unknown")    # write, and a spent budget
        finally:
            ssh_consent._SPLIT_BUDGET = budget

    def test_the_escape_after_an_even_run_of_backslashes_ends_the_part(self):
        # bash: \\; is a backslash and an end; \; is a semicolon in a word
        self.assertEqual(len(parse("echo a\\\\; ssh h reboot")[0]), 2)
        self.assertEqual(len(parse("echo a\\; ssh h reboot")[0]), 1)
        self.assertEqual(len(parse.split("echo a\\; ssh h reboot")[0]), 2)

    def test_the_second_view_asks_when_its_budget_is_spent(self):
        line = "echo a \\; echo ssh"
        self.assertEqual(kind(line), "none")
        budget = ssh_consent._SPLIT_BUDGET
        ssh_consent._SPLIT_BUDGET = 1
        try:
            self.assertEqual(kind(line), "unknown")
            self.assertEqual(kind("echo a \\; echo x"), "none")       # no ssh word: no question
            self.assertEqual(kind("echo 'a \\;' echo ssh"), "none")   # the escape in quotes: no second view
            # codex on 81f3a516: a family word that shows only without its quotes is held to the budget too
            self.assertEqual(kind("echo a \\; echo s''sh"), "unknown")
            self.assertEqual(kind("ssh h 'rm -rf /' ; echo a \\; echo s''sh"), "deny")
            self.assertEqual(ssh_consent._DEPTH[1], 0)                 # next denies: the new view did not run
        finally:
            ssh_consent._SPLIT_BUDGET = budget
        self.assertEqual(kind("echo a \\; echo s''sh"), "none")


    def test_a_nested_text_has_the_same_verdict_at_each_depth(self):
        # Codex on d5863fc2: the nested cache had no depth; deep, a text reaches the nesting limit
        # (next: "A ; B" asked nothing, B alone asked: the deep B reused the verdict of the shallow A)
        a = "find . -exec env " * 6 + "sh -c 'echo ssh'"
        b = "find . -exec env " * 8 + a                  # the same texts as a, deeper: it reaches the limit
        self.assertEqual((kind(a), kind(b)), ("none", "unknown"))
        for command in (f"{a} ; {b}", f"{b} ; {a}"):
            with self.subTest(first=command[:20]):
                self.assertEqual(kind(command), "unknown")

    def test_each_code_of_a_program_is_read(self):
        # the codes of a part are read once each (#299: xargs find with 300 -c clauses); a later one still counts
        self.assertEqual(kind("foo -c 'echo ssh' -c 'ssh h reboot'"), "unknown")
        self.assertEqual(kind("foo -c 'ssh h reboot' -c 'echo ssh'"), "unknown")


class FindWalkWorkTests(unittest.TestCase):
    # Codex on d5863fc2: each clause copied the rest of the line before it looked for the end, and that work did not
    # count against the budget: 400 x "-exec true \; " copied 1,120,400 characters
    def work(self, line: str) -> float:
        ssh_consent._FIND_WORK[0] = 0
        kind(line)
        return ssh_consent._FIND_WORK[0] / len(line)

    def test_the_find_walk_reads_each_character_a_bounded_number_of_times(self):
        for unit in ("-exec true \\; ", "-exec sh -c 'echo x' \\; ", "-exec true ", "-exec sh -c 'echo x' ",
                     "-exec sh -c 'echo x' {} + ", "-ok sh -c 'echo x' '{}' + "):
            for n, line in ((n, line) for n in (50, 200)     # 200 units stay below the read limit of 8,192 characters
                            # the word before the clauses: no clause holds it, so no nested read ends the walk (r10)
                            for line in ("find . " + unit * n + "ssh h uptime", "find . -name ssh " + unit * n)):
                with self.subTest(unit=unit, n=n, line=line[:20]):
                    work = self.work(line)
                    self.assertGreaterEqual(work, 1)       # the walk read the part (a count of 0 proves nothing)
                    self.assertLess(work, 8)               # 4 times the part for the budget, and the walk itself

    def test_the_shapes_of_gate_b_read_in_linear_time(self):
        # Gate B on 26a62598: 11/30/86/266 ms at 1/2/4/8 KB (next 2/4/9/19): the new view ran after next asked
        for pre in ("find . ", "xargs find . "):
            for unit in ("-exec grep ssh {} \\; ", "-exec env echo ssh \\; ", "-name ssh -exec env echo x \\; ",
                         "-exec env A={i} echo ssh \\; "):
                def make(count, unit=unit, pre=pre):
                    return pre + "".join(unit.replace("{i}", str(i)) for i in range(count))

                n = 8000 // len(make(1))
                with self.subTest(pre=pre, unit=unit):
                    self.assertLess(len(make(n)), ssh_consent.MAX_READ)
                    assert_linear(self, kind, make, n)

    def test_many_family_words_in_one_part_read_in_linear_time(self):
        # Gate B on 81f3a516: echo \; "ssh" "ssh" … > f took 9.6 s at 8 KB (next 44 ms): each word built the text of
        # the part again; codex: each -exec grep ssh {} + scanned the text before it for a substitution
        for pre, unit, suf in (("echo \\; ", '"ssh" ', " > f"), ("echo \\; ", "ssh ", " > f"),
                               ("printf \\| ", '"ssh" ', " > f"), ("jq \\( ", '"ssh" ', " > f"),
                               ("echo \\& ", '"ssh" ', " > f"), ("echo \\; ", '"ssh" ', ""),
                               ("echo a \\; ", "echo ssh \\; ", ""), ("find . ", "-exec grep ssh {} + ", ""),
                               ("xargs find . ", "-exec grep ssh {} + ", ""),
                               ("find . \\; ", "-exec grep ssh {} + ", ""),
                               ("echo $(true) ", "ssh ", ""), ("alias x=y; echo ", "ssh ", ""),
                               ("xargs find . ", "-c 'echo ssh' ", ""), ("", "echo ssh > f; ", "")):
            def make(count, pre=pre, unit=unit, suf=suf):
                return pre + unit * count + suf

            n = (8000 - len(pre) - len(suf)) // len(unit)
            with self.subTest(pre=pre, unit=unit, suf=suf):
                assert_linear(self, kind, make, n)

    def test_each_legacy_clause_ends_at_the_first_end_after_it(self):
        text = "find . -exec a {} \\; -exec b {} + -exec c \\;"
        view = ssh_line._VIEW[0]
        ssh_line._VIEW[0] = "legacy"
        try:
            clauses = ssh_line._find_clause_list(text, [""] * len(text))
        finally:
            ssh_line._VIEW[0] = view
        self.assertEqual([(w, text[p:e].strip()) for w, p, e in clauses], [("a", "a {}"), ("b", "b {}"), ("c", "c")])

    def test_a_written_file_asks_only_when_a_later_part_runs_it(self):
        for line in ("echo ssh > run.sh; bash run.sh", "echo 'ssh h' > run.sh; ./run.sh"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")
        for line in ("bash run.sh; echo ssh > run.sh", "./run.sh; echo 'ssh h' > run.sh"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "none")
        # Opus r8: the index keeps the last part that runs a name; with the first, this line gave none
        self.assertEqual(kind("bash run.sh; echo ssh > run.sh; bash run.sh"), "unknown")

    def test_the_files_a_part_writes_are_read_once_for_the_part(self):
        calls = []
        real = ssh_line._writes_of               # since #298 _write_facts reads them, once per writers

        def counted(*args):
            calls.append(args[2]["start"])
            return real(*args)

        ssh_line._writes_of = counted
        try:
            self.assertEqual(kind("echo \\; " + '"ssh" ' * 200 + "> f"), "write")
        finally:
            ssh_line._writes_of = real
        self.assertTrue(calls)
        self.assertLess(len(calls), 20, "once for each writer and view, not once for each word")

    def test_the_code_options_of_a_part_are_read_once_for_the_part(self):
        codes = []
        real = ssh_consent.classify

        def counted(text, *args, **kw):
            codes.append(text)
            return real(text, *args, **kw)

        ssh_consent.classify = counted
        try:
            self.assertEqual(real("xargs find . " + "-c 'echo ssh' " * 100, parse).kind, "none")
        finally:
            ssh_consent.classify = real
        self.assertTrue(codes.count("echo ssh"))
        self.assertLess(codes.count("echo ssh"), 20, "once for each part and view, not once for each word")

    def test_repeated_plus_clauses_reach_the_new_view(self):
        line = "find . " + "-exec grep ssh {} + " * 100
        self.assertEqual(kind(line), "none")
        self.assertEqual(ssh_consent._DEPTH[1], len(line))        # the new view read it


class FindUnderALauncherTests(unittest.TestCase):
    # Gate B on d5863fc2 (also on next): the clauses of a find that xargs or another launcher starts were not read
    LAUNCHERS = ("xargs ", "xargs -I{} ", "xargs -0 ", "parallel ", "nice ", "timeout 5 ", "nohup ", "env X=1 ",
                 "sudo ", "sudo -u r ", "command ", "exec ")

    def test_a_clause_of_a_launched_find_asks(self):
        for pre in self.LAUNCHERS:
            for clauses in ("-exec ssh h reboot \\;", "-exec bash -lc 'ssh h reboot' \\;",
                            "-exec true \\; -exec bash -lc 'ssh h rm -r x ; true' \\;",
                            "-name y -exec sh -c 'ssh h' {} +"):
                command = f"{pre}find {{}} {clauses}"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")

    def test_a_find_that_busybox_starts_asks(self):
        for pre in ("busybox ", "busybox xargs ", "xargs busybox ", "toybox "):
            for clauses in ("-exec ssh h reboot \\;", "-exec true \\; -exec bash -lc 'ssh h reboot' \\;"):
                command = f"{pre}find . {clauses}"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "unknown")

    def test_a_launched_find_that_starts_no_ssh_asks_nothing(self):
        for pre in self.LAUNCHERS:
            for clauses in ("-exec grep ssh {} +", "-name ssh", "-name x -exec grep -e ssh {} \\;"):
                command = f"{pre}find . {clauses}"
                with self.subTest(command=command):
                    self.assertEqual(kind(command), "none")


# Gate B r7 on 19d4c8c7: a walk over the options of a launcher stopped at an option it did not know (sudo --user
# root s''sh h) and gave none. A quoted word of a clause that is an ssh-family name, or starts with one and a space,
# asks, whatever stands before it.
class FindQuotedWordTests(unittest.TestCase):
    LAUNCHERS = ("sudo --user root", "timeout --signal KILL 5", "env --chdir /tmp", "env 'A=1 B'", "env A='1 2'",
                 'sudo "-u" r', "chroot /", "flock /tmp/l", "taskset -c 0-3", "sg grp", "open -a Terminal")

    def test_a_launcher_option_does_not_hide_a_quoted_name(self):
        for launcher in self.LAUNCHERS:
            for name in ("s''sh", "$'\\x73sh'", "s''cp"):
                line = f"find . -exec {launcher} {name} h reboot \\;"
                with self.subTest(line=line):
                    self.assertEqual(kind(line), "unknown")
            with self.subTest(launcher=launcher):
                self.assertEqual(kind(f"ssh h uptime; find . -exec {launcher} s''sh h reboot \\;"), "unknown")
                self.assertEqual(kind(f"find . -exec {launcher} ls \\;"), "none")

    def test_the_reader_alone_asks_for_a_quoted_name(self):
        # ssh_net (#304) also asks for these lines; without it, the find rule of the reader must still ask
        from unittest import mock
        from maisecrets import ssh_net
        with mock.patch.object(ssh_net, "after", lambda command, parse, verdict, *a, **k: verdict):
            for launcher in self.LAUNCHERS:
                for name in ("s''sh", "s''cp", "$'\\x73sh'"):
                    line = f"find . -exec {launcher} {name} h reboot \\;"
                    with self.subTest(line=line):
                        self.assertEqual(kind(line), "unknown")
                with self.subTest(launcher=launcher):
                    self.assertEqual(kind(f"ssh h uptime; find . -exec {launcher} s''sh h reboot \\;"), "unknown")
                    self.assertEqual(kind(f"find . -exec {launcher} ls \\;"), "none")
            # the find rule itself asks, not a later rule of the reader (#309, Gate A of !1039)
            line = "find . -exec sudo --user root s''sh h reboot \\;"
            whys = [c.why for c in ssh_consent.classify(line, parse).calls]
            self.assertIn("'ssh' started by find, its name in quotes", whys)

    def test_quoted_code_in_a_clause_asks(self):
        for line in ("find . -exec env -S 's''sh h reboot' \\;", "find . -exec sh -c 's''sh h reboot' \\;",
                     "find . -exec bash -c $'\\x73sh h reboot' \\;", "bash -c 'find . -exec s''sh h reboot \\;'",
                     "bash -c \"find . -exec s''sh h reboot \\;\"", "bash -c 'find . -exec \"s\"sh h reboot \\;'"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_a_quoted_data_word_stays_none(self):
        for line in ("find . -exec grep 'ssh' {} +", "find . -name 'ssh' -exec rm {} \\;",
                     "find . -exec env A='1 2' grep x {} +", "find . -exec sh -c 'echo ssh' \\;",
                     "echo `find . -name x`", "bash -c 'find . -name x'", "find . -exec ls ssh \\;",
                     "find . -exec chmod 600 ssh \\;"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "none")

    def test_a_find_in_backticks_asks_as_in_a_substitution(self):
        for find in ("find . -exec s''sh h reboot \\;", "find . -exec sudo --user root s''sh h reboot \\;"):
            for line in (f"echo `{find}`", f"x=`{find}`", f"`{find}`", f"echo $({find})",
                         f"ssh h uptime; echo `{find}`", f'ssh h uptime; bash -c "{find}"'):
                with self.subTest(line=line):
                    self.assertEqual(kind(line), "unknown")

    def test_a_quoted_or_gnu_find_name_is_find(self):
        for line in ("$'find' . -exec s''sh h reboot \\;", "gfind . -exec s''sh h reboot \\;",
                     "'find' . -exec s''sh h reboot \\;"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_a_long_line_with_a_dequoted_family_name_asks(self):
        pad = "x" * (ssh_consent.MAX_READ + 10)
        self.assertEqual(kind(pad + " s''sh h reboot"), "unknown")
        self.assertEqual(kind(pad + " $'\\x73sh' h reboot"), "unknown")
        self.assertEqual(kind(pad), "none")

    def test_many_quoted_words_in_clauses_read_in_linear_time(self):
        for pre, unit, suf in (("find . ", "-exec sudo --user root 'ls' x \\; ", ""),
                               ("find . ", "-exec grep 'ssh' {} + ", ""),
                               ("echo `find . ", "-exec sudo --user root 'ls' x \\; ", "`"),
                               ("bash -c \"find . ", "-exec env -S 'ls x' \\; ", "\"")):
            def make(count, pre=pre, unit=unit, suf=suf):
                return pre + unit * count + suf

            n = (8000 - len(pre) - len(suf)) // len(unit)
            with self.subTest(pre=pre, unit=unit):
                assert_linear(self, kind, make, n)


# Gate B and codex r8 on 404a52ff: the code that a clause runs is read as a command at the next depth, not by its
# first word: sh -c 'true; s''sh h reboot' asked nothing, while its plain twin asked.
class FindClauseCodeTests(unittest.TestCase):
    def test_the_code_of_a_clause_is_read_as_a_command(self):
        lines = [f"find . -exec sh -c '{pre}s''sh h reboot' \\;" for pre in ("true; ", "x=1 ", "exec ", "cd / && ")]
        lines += ["find . -exec sh -c '( s''sh h reboot )' \\;",
                  "find . -exec sh -c 'for f; do s''sh h reboot; done' \\;",
                  "find . -exec env -S 'A=1 s''sh h reboot' \\;", "find . -exec env -S 'true; s''sh h reboot' \\;",
                  "find . -exec su -c 'true; s''sh h reboot' \\;", "find . -exec bash -ec 'true; s''sh h reboot' \\;",
                  "find . -exec xargs sh -c 'true; s''sh h' \\;", "find . -exec busybox sh -c 'true; s''sh h' \\;",
                  "find . -exec eval 'true; s''sh h' \\;",
                  "find . -exec bash -c 'find . -exec s''sh h reboot \\;' \\;",
                  "find . -exec bash -o pipefail -c 'find . -exec s\"s\"h h reboot \\;' \\;",
                  "find . -exec bash --rcfile x -c 'true; s''sh h' \\;"]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_a_find_in_the_code_of_a_line_is_read(self):
        for line in ("xargs sh -c 'find . -exec s''sh h reboot \\;'", "busybox sh -c 'find . -exec s''sh h reboot \\;'",
                     "eval 'find . -exec s''sh h reboot \\;'", "bash -lc 'find . -exec s''sh h reboot \\;'",
                     "env -S 'find . -exec s''sh h reboot \\;'", "su -c 'find . -exec s''sh h reboot \\;'"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_a_quoted_predicate_or_end_is_decoded(self):
        for line in ("find . $'-exec' s''sh h reboot \\;", "find . $\"-exec\" s''sh h reboot \\;",
                     "find . -exec s''sh h reboot ';' -name x", "find . -exec s''sh h reboot $';' -name x"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_code_that_starts_nothing_stays_none(self):
        for line in ("find . -exec sh -c 'echo ssh' \\;", "find . -exec sh -c 'grep ssh \"$1\"' _ {} \\;",
                     "find . -exec grep 'sh -c ssh' {} +", "find . -name x -exec sh -c 'true; echo s''sh' \\;",
                     "bash -lc 'find . -name x'", "eval 'find . -name x'"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "none")

    def test_many_clauses_with_code_read_in_linear_time(self):
        # codex r9: each clause holds its own code ({i}), so the cache of a code does not hide the cost
        for pre, unit in (("find . ", "-exec sh -c 'true; echo {i}' \\; "),
                          ("find . ", "-exec sh -c 'echo {i}' {{}} + "), ("find . ", "-exec env -S 'A={i} ls' \\; "),
                          ("find . ", "-exec eval true{i} \\; "),
                          ("find . -exec ", "sh -c x{i} "), ("find . -exec ", "eval "),
                          ("find . ", "-exec su - root -c 'echo {i}' \\; "),
                          ("find . ", "-exec bash -euo pipefail -c 'echo {i}' \\; "),
                          ("find . -exec env ", "-u env "), ("find . -exec bash ", "-o env "),
                          ("find . -exec su ", "-s env ")):
            def make(count, pre=pre, unit=unit):
                return pre + "".join(unit.format(i=i) for i in range(count)) + "\\;"

            n = (8000 - len(pre) - 2) // len(unit.format(i=999))
            with self.subTest(pre=pre, unit=unit):
                assert_linear(self, kind, make, n)


# Gate B and codex r9 on c9d92034: one reader per program reads each option and its value once; a list of options
# that take a value missed -euo pipefail after it had -o pipefail. The code that reaches classify() is exact.
class ArgumentReaderTests(unittest.TestCase):
    CASES = (
        (["bash", "-euo", "pipefail", "-c", "C"], ["C"]),
        (["bash", "-eo", "pipefail", "-c", "C"], ["C"]),
        (["bash", "-Eo", "pipefail", "-c", "C"], ["C"]),
        (["bash", "-oc", "pipefail", "C"], ["C", "pipefail"]),     # the reading before r9: a candidate of its own
        (["bash", "+O", "extglob", "-c", "C"], ["C"]),
        (["bash", "+o", "posix", "-c", "C"], ["C"]),
        (["bash", "+Oo", "extglob", "posix", "-c", "C"], ["C"]),     # only this reader reads a combined + form
        (["bash", "-xo", "-c", "C"], ["C"]),                       # -o takes no word that starts with -
        (["bash", "--rcfile", "f", "-c", "C"], ["C"]),
        (["bash", "-c", "--", "C"], ["C"]),
        (["bash", "-c", "-", "C"], ["C", "-"]), (["bash", "-c", "-", "-x"], ["-x", "-"]),
        (["bash", "-o", "-c", "C"], ["C"]),                        # -o takes no word that starts with -
        (["zsh", "--emulate", "sh", "-c", "C"], ["C"]),
        (["fish", "-C", "A", "-c", "B"], ["A\nB"]), (["fish", "-ic", "C"], ["C"]),
        (["tcsh", "-c", "C"], ["C"]), (["csh", "-fc", "C"], ["C"]), (["yash", "-c", "C"], ["C"]),
        (["posh", "-c", "C"], ["C"]),
        (["env", "-iS", "C"], ["C"]), (["env", "-vS", "C"], ["C"]), (["env", "-SC"], ["C"]),
        (["env", "-P", "/usr/bin", "-S", "C"], ["C"]), (["env", "--split-string=C"], ["C"]),
        (["env", "--split-string", "C"], ["C"]), (["env", "-S", "sh -c", "x y"], ["sh -c 'x y'"]),
        (["env", "A=1", "sh", "-c", "C"], ["C"]),
        (["su", "-", "root", "-c", "C"], ["C"]), (["su", "-s", "/bin/sh", "root", "-c", "C"], ["C"]),
        (["sudo", "su", "-", "root", "-c", "C"], ["C"]), (["su", "--command=C"], ["C"]), (["su", "-lc", "C"], ["C"]),
        (["su", "--", "root", "-c", "C"], ["C"]), (["runuser", "-u", "x", "--", "sh", "-c", "C"], ["C"]),
        (["su", "root", "--", "-c", "C"], ["C"]),
        # r10: su reads its options after a word that follows the user (GNU getopt), up to the next program
        (["su", "root", "foo", "-c", "C"], ["C"]), (["runuser", "root", "foo", "--command=C"], ["C"]),
        (["su", "-", "root", "foo", "--command", "C"], ["C"]), (["runuser", "-u", "x", "sh", "-c", "C"], ["C"]),
        (["su", "r", "p0", "su", "r", "p1", "-c", "C"], ["C"]), (["runuser", "-u", "x", "env", "-S", "C"], ["C"]),
        # r10: no value, an option letter this reader does not know, a word with $: fail closed (None)
        (["su", "root", "-c"], [None]), (["env", "-S"], [None]),
        (["su", "root", "-c", "--", "C"], [None, "--"]),         # su hands -c -- C to the shell, which runs C
        (["ksh", "-T", "0", "-c", "C"], [None]),
        (["fish", "-Oi", "x", "-c", "C"], [None]), (["bash", "$OPTS", "-c", "C"], [None]),
        (["bash", "-c", "$X", "C"], ["$X", None]), (["fish", "-c", "$X", "C"], ["$X", None]),
        (["$SH", "-c", "C"], [None]), (["sudo", "$SH", "-c", "C"], [None]),
        # r10: fish -c takes the rest of its word
        (["fish", "-cC"], ["C"]), (["fish", "-lcC"], ["C"]), (["fish", "-CC"], ["C"]),
        (["xargs", "sh", "-c", "C"], ["C"]), (["busybox", "sh", "-c", "C"], ["C"]), (["eval", "a", "b"], ["a b"]),
        (["bash", "-c"], [None]), (["fish", "-c", "--", "x"], ["--", None]),
        # a word in an option value is no program (codex r9): env -u sh, su -s bash
        (["env", "-u", "sh", "-c", "C"], [None]),      # r11: env has no -c, an unknown option is no certain read
(["su", "-s", "bash", "-c", "C"], ["C"]),
        (["env", "-u", "env", "-u", "env", "ls"], []),
    )

    def test_each_program_delivers_its_exact_code(self):
        for words, want in self.CASES:
            with self.subTest(words=words):
                self.assertEqual([c for _, c in ssh_line._run_codes(words)], want)

    def test_the_shell_code_of_a_line_without_find_is_read(self):
        # Opus r9: bash -euo pipefail -c 'ssh h reboot' asked nothing on every earlier tree
        for line in ("bash -euo pipefail -c 'ssh h reboot'", "bash -eo pipefail -c 'ssh h reboot'",
                     "bash -oc pipefail 'ssh h reboot'"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")
        self.assertEqual(kind("bash -euo pipefail -c 'echo hi'"), "none")

    def test_the_exact_code_reaches_the_child(self):
        seen, real = [], ssh_line.classify

        def record(code, p, *a, **k):
            seen.append(code)
            return real(code, p, *a, **k)

        ssh_line.classify = record
        try:
            for line, code in (("find . -exec sh -c \"true; s''sh h\" \\;", "true; s''sh h"),
                               ("find . -exec env -iS 'A=1 ls' \\;", "A=1 ls"),
                               ("find . -exec su - root -c 'echo $HOME' \\;", "echo $HOME"),
                               ("find . -exec bash -c \"echo \\\"\\$HOME\\\"; s''sh h\" \\;",
                                "echo \"$HOME\"; s''sh h")):
                seen.clear()
                with self.subTest(line=line):
                    real(line, parse)
                    self.assertIn(code, seen)
        finally:
            ssh_line.classify = real


class ClauseCodeVerdictTests(unittest.TestCase):
    H = 's""sh h reboot'

    def test_the_lines_of_gate_b_r9_ask(self):
        h = self.H
        for line in (f"bash -euo pipefail -c 'find . -exec {h} \\;'",
                     f"printf x | bash -euo pipefail -c 'find . -exec {h} \\;'",
                     f"find . -exec bash -eo pipefail -c 'find . -exec {h} \\;' \\;",
                     f"find . -exec bash -euo pipefail -c 'true; {h}' \\;",
                     f"find . -exec sudo bash -eo pipefail -c 'true; {h}' \\;",
                     f"find . -exec bash -oc pipefail 'true; {h}' \\;", f"find . -exec bash -c - 'true; {h}' \\;",
                     f"find . -exec su - root -c 'true; {h}' \\;", f"find . -exec sudo su - root -c 'true; {h}' \\;",
                     f"find . -exec su -s /bin/sh root -c 'true; {h}' \\;", f"su - root -c 'find . -exec {h} \\;'",
                     f"find . -exec env -iS 'A=1 {h}' \\;", f"find . -exec env -vS 'true; {h}' \\;",
                     f"find . -exec env -P /usr/bin -S 'true; {h}' \\;", f"env -iS 'find . -exec {h} \\;'",
                     f"find . -exec tcsh -c 'true; {h}' \\;", f"find . -exec fish -c -- 'true; {h}' \\;",
                     f"find . -exec runuser -u x -- sh -c 'true; {h}' \\;",
                     f"find . -exec su -- root -c 'true; {h}' \\;",
                     "bash -lc -okdir ssh h reboot \";\""):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_a_deny_in_the_code_stays_a_deny(self):
        # codex r9: the code's deny became an unknown in the merge; it is looked for also after an unknown
        for line in ("find . -exec sh -c \"true; s''sh h 'rm -rf /'\" \\;",
                     "find . -exec env -iS \"s''sh h 'rm -rf /'\" \\;",
                     "ssh h reboot; find . -exec sh -c \"true; s''sh h 'rm -rf /'\" \\;",
                     "find . -exec s''sh h reboot \\; -exec sh -c \"true; s''sh h 'rm -rf /'\" \\;"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "deny")

    def test_a_launcher_whose_code_is_not_found_asks(self):
        # fail closed (r9): fish -c -- hands -- to fish as its code; a later word that names ssh asks. The ssh word
        # is plain, so no check of a quoted name asks first (codex r10)
        self.assertEqual(kind("find . -exec fish -c -- ssh h \\;"), "unknown")
        self.assertEqual(kind("find . -exec fish -c -- echo h \\;"), "none")

    def test_code_that_starts_nothing_stays_none(self):
        for line in ("find . -exec bash -euo pipefail -c 'echo ssh' \\;", "find . -exec env -iS 'grep x' {} +",
                     "find . -exec su - root -c ls \\;", "find . -exec env -u env -u env ls \\;",
                     "find . -exec tcsh -c 'echo hi' \\;", "su - root -c 'find . -name x'"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "none")


# Gate B and codex r10 on 7b0bf886
class ReaderR10Tests(unittest.TestCase):
    FN = 'find . -exec s""sh h reboot \\;'

    def test_the_lines_of_gate_b_r10_ask(self):
        fn = self.FN
        for line in (f"find . -exec su root foo -c '{fn}' \\;", f"find . -exec su root -s /bin/sh foo -c '{fn}' \\;",
                     f"find . -exec su - root foo --command='{fn}' \\;", f"find . -exec runuser root foo -c '{fn}' \\;",
                     f"find . -exec ksh -T 0 -c '{fn}' \\;", f"ksh -T 0 -c '{fn}'",
                     f"find . -exec mksh -T /dev/tty2 -c '{fn}' \\;", f"find . -exec fish -c'{fn}' {{}} \\;",
                     f"find . -exec fish -lc'{fn}' {{}} \\;", f"find . -exec fish -C'{fn}' {{}} \\;",
                     f"find . -exec bash -c \"$X\" '{fn}' \\;", f"find . -exec bash \"$OPTS\" -c '{fn}' \\;",
                     f"find . -exec $SH -c '{fn}' \\;", f"find . -exec fish -Oi x -c '{fn}' \\;",
                     # su passes -c -- CODE to the shell, which runs CODE
                     f"find . -exec su root --command -- '{fn}' \\;", f"find . -exec su - root -c -- '{fn}' \\;",
                     # gave unknown on base: an option this reader does not know, at the top level too
                     "yash -T x -c 'true; ssh h reboot'", "csh -R x -c 'true; ssh h reboot'",
                     "fish -oc 'true; ssh h reboot'", "find . -exec fish -co/dev/null 'true; ssh h reboot' \\;"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")
        for line in ("find . -exec ksh -T 0 -c 'echo hi' \\;", "find . -exec fish -c'echo hi' {} \\;",
                     "find . -exec su root foo -c ls \\;", "ksh -T 0 -c 'echo hi'", "bash -c 'printf %s \"$1\"' _ ssh",
                     "find . -exec cp ssh x fish -c -- x \\;"):     # the family word stands before the code
            with self.subTest(line=line):
                self.assertEqual(kind(line), "none")

    def test_the_older_reading_of_a_shell_counts_outside_find(self):
        # r10 probe: fish -co 'CODE' reads o as the code; the reading before r10 takes the next word, and it counts
        for line in ("fish -co 'ssh h reboot'", "fish -lco 'ssh h reboot'", "echo x | fish -co 'ssh h'",
                     "fish -oc x 'ssh h'", "fish -dc x 'ssh h'"):     # fish -oc x: -o takes x, -c the next word
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_a_backslash_ssh_that_find_starts_asks(self):
        # #303 builder: none on next, and 35 s of CPU for the repeated form at 7.7 KB
        for line in ("find . -exec \\ssh h reboot \\;", "find . " + "-exec \\ssh " * 700):
            with self.subTest(line=line[:30]):
                self.assertEqual(kind(line), "unknown")

    def test_after_an_ask_a_find_code_with_a_deny_is_still_read(self):
        # r10 probe: after the first unknown, the find code that a later shell or eval runs is read for a deny
        for line in ("find . -exec s''sh h \\; ; bash -lc \"find . -exec s''sh h 'rm -rf /' \\;\"",
                     "find . -exec s''sh h \\; ; eval \"find . -exec s''sh h 'rm -rf /' \\;\""):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "deny")

    def test_a_deny_that_only_the_decoded_code_shows_stays_a_deny(self):
        # codex r10: after an unknown, the check for a deny read the line without its quotes, not as the shell decodes
        # it ($'\x72m'); each code is checked as it is decoded
        for line in ("ssh h reboot; find . -exec sh -c $'true; s\\x73h h \\x27rm -rf /\\x27' \\;",
                     "find . -exec s''sh h \\; -exec sh -c $'true; s\\x73h h \\x27rm -rf /\\x27' \\;",
                     "ssh h reboot; bash -c $'find . -exec sh -c \"true; s\\x73h h \\x27\\x72m -rf /\\x27\" \\\\;'"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "deny")

    def test_a_deny_at_the_nesting_limit_stays_a_deny(self):
        saved = (ssh_consent._PASS.env, list(ssh_consent._DEPTH))
        ssh_consent._PASS.env = {}
        try:
            deep = []
            for text in ("ssh h 'rm -rf /'", "ssh h $'\\x72m -rf /'"):
                ssh_consent._DEPTH[:] = [ssh_consent._NEST_MAX, 0, 0, 10 ** 6]
                deep.append(ssh_consent.classify(text, parse).kind)
        finally:
            ssh_consent._PASS.env, ssh_consent._DEPTH[:] = saved
            ssh_consent._NESTED.clear()
        self.assertEqual(deep, ["deny", "deny"])

    def test_the_text_of_a_find_part_counts_against_the_nested_budget(self):
        # codex r10: the reader's work on a part counts, not only the texts it hands to classify()
        line = "find . -exec sh -c 'echo x' \\; -exec bash -c 'echo y' \\;"
        segs, ctxs = parse(line)
        saved = (ssh_consent._PASS.env, list(ssh_consent._DEPTH))
        ssh_consent._PASS.env = {}
        try:
            spent = []
            for read in (lambda: ssh_line._find_clause_code(line, segs[0], ctxs, parse, True),
                         lambda: ssh_line._find_codes(line, segs, ctxs)):
                ssh_consent._NESTED.clear()
                ssh_consent._DEPTH[:] = [0, 0, 0, 10 ** 6]
                read()
                spent.append(ssh_consent._DEPTH[2])
        finally:
            ssh_consent._PASS.env, ssh_consent._DEPTH[:] = saved
            ssh_consent._NESTED.clear()
        self.assertEqual(spent, [len(line), len(line)])

    def test_after_an_unknown_only_a_code_with_a_deny_pattern_is_read(self):
        # r9 and codex r10: after the line asks, a code is read only where it can still add a deny
        ask = "find . -exec s''sh h \\; ; "
        for line in (ask + "find . " + "".join(f"-exec sh -c 'echo {i}' \\; " for i in range(40)),
                     ask + "".join(f"bash -c 'find . -name {i}'; " for i in range(40))):
            with self.subTest(line=line[:40]):
                verdict, (reads, chars) = NestedBudgetTests.read_bytes(self, line)
                self.assertEqual(verdict, "unknown")
                self.assertLess(reads, 10)
                # codex r11: count the characters read, not the calls: the line itself, and no nested code of it
                self.assertLess(chars, len(line) + 100)

    def test_a_line_of_su_words_copies_no_words(self):
        # Opus r10: each su copied the words after it into a code, and the walk went on in them: 2.2 s at 8 KB
        for words in (["find", ".", "-exec"] + ["su", "r", "p"] * 600, ["echo"] + ["su", "r", "p"] * 600 + ["find"],
                      ["su", "--"] * 900, ["runuser", "-u", "x", "--"] * 400):
            with self.subTest(words=words[:4]):
                self.assertLessEqual(sum(len(c) for _, c in ssh_line._run_codes(words) if c), len(" ".join(words)))

    def test_the_family_words_of_a_clause_are_searched_once(self):
        # codex r10: each code that the reader cannot find searched the rest of its clause for a family word
        real = ssh_line._TOKEN_RE
        # the second line: a clause searches its own words, not the words of the line before it (r10 probe)
        for line, want in (("find . -exec " + "fish -c -- " * 300 + "ssh h \\;", "unknown"),
                           ("find . -name ssh " + "-exec fish -c -- x \\; " * 300, "none")):
            calls = [0]

            class Counted:
                def search(self, text, calls=calls):
                    calls[0] += 1
                    return real.search(text)
            ssh_line._TOKEN_RE = Counted()
            try:
                verdict = kind(line)
            finally:
                ssh_line._TOKEN_RE = real
            with self.subTest(line=line[:30]):
                self.assertEqual(verdict, want)
                self.assertGreater(calls[0], 0)
                self.assertLessEqual(calls[0], 2 * len(line.split()))

    def test_the_su_and_fallback_shapes_read_in_linear_time(self):
        for pre, unit, suf in (("find . -exec ", "su r p{i} ", "\\;"), ("echo ", "su r p{i} ", "find ."),
                               ("find . -exec ", "fish -c -- {i} ", "ssh h \\;"),
                               ("find . -exec ", "ksh -T {i} ", "\\;"),
                               ("ksh -T 0 -c ", "'find {i}' ", ""), ("find . -exec ", "su r -- {i} ", "\\;"),
                               ("find . ", "-exec \\ssh ", "")):     # #303 builder: 35 s of CPU on next at 7.7 KB
            def make(count, pre=pre, unit=unit, suf=suf):
                return pre + "".join(unit.format(i=i) for i in range(count)) + suf

            n = (8000 - len(pre) - len(suf)) // len(unit.format(i=999))
            with self.subTest(pre=pre, unit=unit):
                self.assertLess(len(make(n)), ssh_consent.MAX_READ)
                assert_linear(self, kind, make, n)


class NestedBudgetTests(unittest.TestCase):
    def read_bytes(self, line):
        real, stat = ssh_consent._read, [0, 0]

        def counted(command, p, q):
            stat[0] += 1
            stat[1] += len(command)
            return real(command, p, q)

        ssh_consent._read = counted
        try:
            verdict = kind(line)
        finally:
            ssh_consent._read = real
        return verdict, stat

    def test_nested_text_stays_within_twice_the_line(self):
        # codex r9: 32 levels, each with almost all of the text above it, read 33 times the line (eval find . -exec)
        for line, want in (("eval find . -exec " * 400 + "s''sh h reboot \\;", "unknown"),
                           ("eval eval find . -exec sh -c " * 250 + "'s\"\"sh h reboot' \\;", "unknown"),
                           ("find . " + "".join(f"-exec sh -c 'true; echo {i}' \\; " for i in range(250)), "none"),
                           ("find . " + "".join(f"-exec bash -c 'find . -name {i}' \\; " for i in range(200)),
                            "none")):
            with self.subTest(line=line[:40]):
                verdict, (reads, size) = self.read_bytes(line)
                self.assertEqual(verdict, want)
                self.assertLessEqual(size, 4 * len(line) + ssh_consent.MAX_READ // 2)
                self.assertLessEqual(reads, 300)

    def test_a_spent_budget_asks_and_still_denies(self):
        pad = "x" * 5000
        saved = ssh_consent._NEST_BYTES
        ssh_consent._NEST_BYTES = 0
        try:
            self.assertEqual(kind(f"find . -exec sh -c \"true; echo {pad}\" \\;"), "unknown")    # the refusal (r10)
            self.assertEqual(kind(f"find . -exec sh -c \"true; s''sh h reboot; echo {pad}\" \\;"), "unknown")
            self.assertEqual(kind(f"find . -exec sh -c \"true; s''sh h 'rm -rf /'; echo {pad}\" \\;"), "deny")
        finally:
            ssh_consent._NEST_BYTES = saved
        self.assertEqual(kind(f"find . -exec sh -c \"true; echo {pad}\" \\;"), "none")


class NestedCacheDepthTests(unittest.TestCase):
    def test_a_substitution_is_read_again_at_another_depth(self):
        # codex r7: the cache of a substitution kept a classify() verdict without the depth; at the nesting limit
        # classify asks, so the same substitution must not reuse the answer of a lower depth
        command = "echo $(echo ssh)"
        segs, ctxs = parse(command)
        pos = command.rindex("ssh")
        saved = (ssh_consent._PASS.env, list(ssh_consent._DEPTH))
        ssh_consent._PASS.env = {}
        try:
            ssh_consent._DEPTH[:] = [0, 0, 0, 10 ** 6]     # a nested text budget that is not spent
            low = ssh_line._open_substitution(command, ctxs, pos, "ssh", parse)
            ssh_consent._DEPTH[0] = ssh_consent._NEST_MAX
            deep = ssh_line._open_substitution(command, ctxs, pos, "ssh", parse)
        finally:
            ssh_consent._PASS.env, ssh_consent._DEPTH[:] = saved
            ssh_consent._NESTED.clear()
        self.assertFalse(low)
        self.assertTrue(deep)


FN = 'find . -exec s""sh h reboot \\;'


class CarriedCertaintyTests(unittest.TestCase):
    """r11: a program, option or option value that is no plain literal, or an option the reader does not know, makes
    the read uncertain; an uncertain read asks where an ssh-family word follows. Korn shells run a first operand that
    is no plain path as code."""

    def test_the_lines_of_gate_b_r11_ask(self):
        # Opus r11: r19 asked on each; real bash 3.2 and ksh 93u+ ran the code (e''cho RAN)
        for line in (f"find . -exec /bin/ba?h -c '{FN}' \\;", f"find . -exec /bin/b[a]sh -c '{FN}' \\;",
                     f"find . -exec /bin/b*sh -c '{FN}' \\;", f"find . -exec `echo bash` -c '{FN}' \\;",
                     f"find . -exec sudo `echo bash` -c '{FN}' \\;", f"find . -exec bash `echo -x` -c '{FN}' \\;",
                     f"find . -exec bash -c `echo x` '{FN}' \\;", f"find . -exec su root `echo -c` '{FN}' \\;",
                     f"find . -exec su root $X '{FN}' \\;", f"find . -exec ksh '{FN}' \\;",
                     f"find . -exec ksh -C '{FN}' \\;", f"find . -exec ksh -l -C '{FN}' \\;",
                     f"find . -exec ksh93 '{FN}' \\;", f"find . -exec /bin/ksh -x '{FN}' {{}} \\;",
                     "find . -exec ksh 'true; ssh h reboot' \\;", "ksh 'true; ssh h reboot'",
                     "ksh -C 'true; ssh h reboot'", "find . -exec bash --frobnicate -c 'ssh h' \\;",
                     "find . -exec bash -o $X -c 'ssh h' \\;", "find . -exec `which ssh` h \\;"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")

    def test_certain_lines_stay_none(self):
        for line in ("find . -exec ksh run.sh \\;", "find . -exec bash --norc -c 'echo x' \\;",
                     "find . -exec ksh -C 'echo x' \\;", "find . -exec /bin/ba?h -c 'echo x' \\;",
                     "ksh ./run.sh", "bash -c '$1 x' _ ls"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "none")

    def test_the_reader_carries_the_certainty(self):
        for words, sure in ((["bash", "-c", "$X", "C"], False), (["bash", "-c", "$1 h", "C"], True),
                            (["bash", "--frobnicate", "-c", "C"], False), (["bash", "--norc", "-c", "C"], True),
                            (["bash", "-o", "$X", "-c", "C"], False), (["bash", "`echo -x`", "-c", "C"], False),
                            (["ksh", "true; C"], True), (["ksh", "run.sh"], True), (["ksh", "$X"], False)):
            with self.subTest(words=words):
                self.assertEqual(ssh_line._shell_read(words, 0, len(words), words[0])[2], sure)
        self.assertEqual(ssh_line._shell_read(["ksh", "true; C"], 0, 2, "ksh")[0], "true; C")
        self.assertEqual(ssh_line._shell_read(["bash", "true; C"], 0, 2, "bash")[0], "")
        # the candidates do not stand for certainty: _part_code carries sure as _shell_read gives it (codex r11)
        line = "bash -c $X ssh"
        segs, ctxs = parse(line)
        self.assertFalse(ssh_line._part_code(line, ctxs, segs, segs[0], "bash")[2])

    def test_the_family_word_in_the_program_itself_counts(self):
        # Opus r11 M1: the unread program is the first word that can name the family (last >= at)
        self.assertEqual([c for _, c in ssh_line._run_codes(["`which", "ssh`", "h"])], [None])
        self.assertEqual(kind("find . -exec `which ssh` h \\;"), "unknown")
        # the family word is in the unread program word and nowhere after it: the search starts at that word
        for line in ("find . -exec /usr/bin/ssh* h reboot \\;", "find . -exec ssh? h reboot \\;"):
            with self.subTest(line=line):
                self.assertEqual(kind(line), "unknown")
        self.assertEqual(ssh_line._run_codes(["/usr/bin/ssh*", "h"]), [(0, None)])

    def test_a_spent_budget_reads_no_words(self):
        # codex r11: after the nested budget is spent, the readers extract nothing; the line still fails closed
        line = "find . -exec sh -c 'echo x' \\; -exec bash -c 's\"\"sh h' \\; ; bash -lc 'find . -exec sh {} \\;'"
        segs, ctxs = parse(line)
        read, real = [0], ssh_line._top_words

        def counted(text, cx):
            read[0] += len(text)
            return real(text, cx)
        saved = (ssh_consent._PASS.env, list(ssh_consent._DEPTH))
        ssh_consent._PASS.env, ssh_line._top_words = {}, counted
        try:
            ssh_consent._NESTED.clear()
            ssh_consent._DEPTH[:] = [0, 0, 100, 100]
            clause = ssh_line._find_clause_code(line, segs[0], ctxs, parse)
            codes = ssh_line._find_codes(line, segs, ctxs)
            spent = ssh_consent._DEPTH[2]
        finally:
            ssh_line._top_words = real
            ssh_consent._PASS.env, ssh_consent._DEPTH[:] = saved
            ssh_consent._NESTED.clear()
        self.assertEqual(read[0], 0)
        self.assertEqual(spent, 100)
        self.assertEqual(clause.kind, "unknown")
        self.assertTrue(codes)

    def test_the_readers_read_each_word_a_bounded_number_of_times(self):
        # codex r11 (static): later option words could restart a scan of the rest; measured linear, and pinned here
        for pre, unit in (("find . -exec ", "bash -- -x "), ("find . -exec ", "sh -o x "), ("", "bash -- -x "),
                          ("find . ", "-exec bash -- -x "), ("find . -exec ", "bash -o "),
                          ("find . -exec ", "su -- bash -- "), ("find . -exec ", "env -S bash ")):
            def make(count, pre=pre, unit=unit):
                return pre + unit * count

            n = (8000 - len(pre)) // len(unit)
            with self.subTest(pre=pre, unit=unit):
                self.assertLess(len(make(n)), ssh_consent.MAX_READ)
                assert_linear(self, kind, make, n)
            words = make(n).split()
            visits, real = [0], ssh_line._options

            def counted(ws, k, hi, *a, **kw):
                for item in real(ws, k, hi, *a, **kw):
                    visits[0] += 1
                    yield item
            ssh_line._options = counted
            try:
                ssh_line._run_codes(words)
            finally:
                ssh_line._options = real
            with self.subTest(pre=pre, unit=unit, count="visits"):
                self.assertLessEqual(visits[0], 2 * len(words))

    def test_the_older_reading_reads_each_word_once_per_list(self):
        # the walk still goes past --, as base reads it: sh -- -c CODE asks
        self.assertEqual(kind("sh -- -c 'true; ssh h reboot'"), "unknown")
        # Opus and codex r12: the walk of the reading before r9 goes past --, and each later -/sh (or sh after an
        # -o) restarted it to the end of the line (quadratic); the walk ends of a word list are now kept
        for pre, unit in (("find . -exec sh -- ", "-/sh -- "), ("sh -- ", "-/sh -- "), ("echo ", "sh -- -o ")):
            def make(count, pre=pre, unit=unit):
                return pre + unit * count + "x"

            n = (8000 - len(pre)) // len(unit)
            with self.subTest(pre=pre, unit=unit):
                assert_linear(self, kind, make, n)
            ssh_line._WALK_VISITS[0] = 0
            kind(make(n))
            visits = ssh_line._WALK_VISITS[0]
            with self.subTest(pre=pre, unit=unit, count="walk"):
                self.assertLess(visits, 8 * len(make(n).split()))     # 3 word lists; quadratic: >3 million


if __name__ == "__main__":
    unittest.main()
