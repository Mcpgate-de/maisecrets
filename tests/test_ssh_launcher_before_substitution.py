"""#301, #294, #300: a substitution that stands in the place of the program, and a -c body the hook cannot read.

#301: a= $(x) (a blank ends the assignment), a=$(t)echo $(x) (one word to bash, two parts to the parser) and a sudo
behind a launcher, a backslash or a path (nice sudo $(x), \\sudo $(x), /usr/bin/sudo $(x)) make $(x) the program. The
walk took the arguments after it for the arguments of echo: none. #294: $(x)=$(t), `x`=$(t), ${x}=$(t) are no
assignment, and env --split-string=$(x) builds the command. #300: bash -c $'…' and bash -c "$(…)" run code that the
parser shows only masked. Each line gave none on 4d455388 and asks now. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402
from test_ssh_substitution_chain import _assert_valid_bash  # noqa: E402


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


TAIL = " echo $(true) ssh h rm -rf /srv"


def ssh_line_end(text: str) -> int:
    """The end of the $( or ${ at the start of text (ssh_line._subst_end)."""
    from maisecrets import ssh_line
    return ssh_line._subst_end(text, 1)


class LauncherBeforeSubstitutionTests(unittest.TestCase):
    def test_an_assignment_before_a_substitution_leaves_it_the_program(self):
        for line in ("a= $(printf 'env -u')" + TAIL,                       # #301, Opus Gate B on #289
                     "a=$(true)echo $(printf 'env -u') x ssh h rm -rf /srv",
                     "a=1 b= $(printf 'env -u')" + TAIL,
                     "x=$(echo) $(printf 'env -u')" + TAIL,
                     "a=$(true) $(printf 'env -u')" + TAIL,
                     "true; a= $(t)" + TAIL,
                     "if true; then a= $(t)" + TAIL + "; fi"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_launcher_before_a_substitution_leaves_it_the_program(self):
        # #289 fixed the plain sudo $(…) only; each launcher of the list, and sudo as \\sudo, 'sudo', a path, reach it
        for head in ("nice sudo", "time sudo", "env sudo", "\\sudo", "/usr/bin/sudo", "'sudo'", '"sudo"',
                     "nohup sudo", "timeout 5 sudo", "stdbuf -oL sudo", "command sudo", "exec sudo", "busybox sudo",
                     "toybox sudo", "nice -n 5 sudo -u root", "env A=1 sudo", "sudo -u root env -u X nice",
                     "nice \\\n sudo"):
            line = head + " $(printf 'env -u')" + TAIL
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_word_before_the_equals_sign_that_is_no_name_is_no_assignment(self):
        # #294: bash runs $(x)=$(t) as a command word built at run time; env --split-string= builds the command
        for line in ("$(x)=$(true) echo $(true) ssh h rm -r x", "`x`=$(true) echo $(true) ssh h rm -r x",
                     "${x}=$(true) echo $(true) ssh h rm -r x", "env --split-string=$(b) echo $(c) ssh h rm -r x",
                     "true; $(x)=$(true) echo $(true) ssh h rm -r x"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_c_body_the_parser_shows_masked_asks(self):
        # #300, Opus Gate B on #299: an ANSI-C body and a body built by a substitution run code nobody read
        for line in ("bash -c $'sh -c \\'ssh h reboot\\''", "bash -c \"$(printf %s 'ssh h reboot')\"",
                     "sh -c \"$(echo ssh h reboot)\"", "bash -lc $'ssh h \\'rm -rf /srv\\''",
                     "bash -c \"$x\" _ ssh h reboot", "bash -c `printf ssh`",
                     # Gate B on #299: the flag and the body as bash reads them, after quote removal
                     "sh -c 's''sh h reboot'", "bash $'-c' 'ssh h reboot'", "bash $(:) -c 'ssh h reboot'",
                     "bash -c s\"sh\"' h reboot'", "bash $'-lc' $'ssh h reboot'", "true; sh -c 's''cp' a h:/b",
                     # a read before it, and both forms at once: each view still reaches the nested write
                     "ssh h uptime; bash $'-c' 'ssh h reboot'", "ssh h uptime; bash $(:) -c 'ssh h reboot'",
                     "bash $'-c' 's''sh h reboot'", "bash $(:) -c 's''sh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_the_forms_that_stay(self):
        # an argument of echo stays an argument; an assignment glued to its substitution is still an assignment
        for line, want in (("echo a= $(x) echo $(y) ssh h uptime", "none"),
                           ("echo sudo $(a) echo $(b) ssh h uptime", "none"),
                           ("nice echo $(a) ssh h uptime", "none"),
                           ("true a\nx=$(true) echo $(true) ssh h rm -r x", "none"),
                           ("echo then $(a) echo $(b) ssh h uptime", "none"),
                           ("echo x=$(date) ssh h uptime", "read"),
                           ("x=$(date) ssh h uptime", "read"),
                           ("bash -c 'printf %s \"$1\"' _ ssh", "none"),
                           ("bash -c 'echo hi' ssh", "none"),
                           ("bash -c \"echo $HOME\" _ ssh", "none"),          # a body that only starts plain
                           # the joined view only adds a question; next asked here, and so does this branch
                           ("bash $(:) -c 'printf %s \"$1\"' _ ssh", "unknown"),
                           ("bash $'-c' 'echo hi' ssh", "unknown"),
                           ("sh -c 'e''cho hi'", "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_an_assignment_the_parser_keeps_as_a_word_leaves_the_program_built(self):
        # round 2, Opus Gate B on b740e8e1: a+=1, a[1]=x and the tail of a="$(t)" are assignments to bash, not to the
        # parser; behind \⏎ the joined view asked on next, and this branch gave write (144 lines weaker)
        for pre in ("a+=1", "a[1]=x", 'a="$(t)"', "a=(1 2)", "a+=1 b[2]+=y"):
            for mid in (" sudo \\\n ", " sudo ", " nice sudo ", " ", " \\\n ", " \\sudo \\\n ", " \\sudo "):
                line = pre + mid + "$(printf 'env -u')" + TAIL
                with self.subTest(line):
                    _assert_valid_bash(self, line)
                    self.assertEqual(kind(line), "unknown")
        # a="$(t)"$x is one assignment to bash too, but a tail with an expansion keeps the question of next
        for line in ('a="$(t)"$x echo $(true) ssh h rm -rf /srv', 'a="$(t)"\\\n$x echo $(true) ssh h rm -rf /srv',
                     'a="$(t)"`t` echo $(true) ssh h rm -rf /srv'):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_nested_write_after_a_read_still_asks(self):
        # round 2: the quote-removal reading ran only for a line with no call; a read before it hid the write
        for line in ("ssh h uptime; sh -c 's''sh h reboot'", "ssh h uptime && bash -c 's''sh h reboot'",
                     "ssh h ls; eval 's''sh h reboot'", "ssh h ls; busybox sh -c 's''sh h reboot'",
                     "ssh h uptime\nsh -c 's'$'sh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        self.assertEqual(kind("ssh h uptime; sh -c 'e''cho hi'"), "read")
        self.assertEqual(kind("ssh h uptime; bash -c 'ssh h uptime'"), "unknown")     # as on 4d455388

    def test_the_shell_words_after_quote_removal(self):
        # round 2: each form gave none on 4d455388 and on b740e8e1
        for line in ("bash `:` -c 'ssh h reboot'", "bash $x -c 'ssh h reboot'", "bash -c$(:) 'ssh h reboot'",
                     "bash -c 's'$'sh h reboot'", "bash $'-c' ssh\\ h\\ reboot", "busybox sh -c 's''sh h reboot'",
                     "toybox sh -c 's''sh h reboot'", "eval 's''sh h reboot'", "xargs sh -c 's''sh h reboot'",
                     "xargs -n 1 sh -c 's''sh h reboot'", "sudo -u root sh -c 's''sh h reboot'",
                     "bash $(:) -x $(:) -c 's''sh h reboot'", "bash ${x} -c 'ssh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        for line, want in (("bash $x -c 'echo hi'", "none"), ("xargs sh -c 'e''cho hi'", "none"),
                           ("eval 'e''cho ssh'", "none"), ("bash -c$(:) 'echo hi'", "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_more_heads_before_a_substitution(self):
        # round 2: the parser removes these heads and shows $ as the command word; env -S $x builds the program
        for line in ("a='x y' sudo $(t)" + TAIL, "env A='x y' sudo $(t)" + TAIL, "2>/dev/null nice sudo $(t)" + TAIL,
                     "<x nice sudo $(t)" + TAIL, "case a in x) nice sudo $(t)" + TAIL + ";; esac",
                     "coproc nice sudo $(t)" + TAIL, "if true; then ! sudo $(t)" + TAIL + "; fi",
                     "$'nice' sudo $(t)" + TAIL, "env -S $x" + TAIL, "env -S `t`" + TAIL,
                     "env --split-string=`t`" + TAIL, "true && sudo $(t)" + TAIL):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        for line, want in (("echo $(a) $(b) ssh h uptime", "none"), ("echo $(a) $(b) $(c) ssh h uptime", "none"),
                           ("echo sudo $(t) echo $(u) ssh h uptime", "none"), ("env -S 'echo x'" + TAIL, "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_each_opening_keyword_ends_the_walk(self):
        # behind \⏎ the walk reads the words before $(…) itself (the parser view does not decide there)
        x = "nice sudo \\\n $(t)" + TAIL
        for line in ("if " + x + "; then :; fi", "while " + x + "; do :; done", "until " + x + "; do :; done",
                     "if a; then " + x + "; fi", "while a; do " + x + "; done", "if a; then :; else " + x + "; fi",
                     "if a; then :; elif " + x + "; then :; fi", "! " + x, "{ " + x + "; }"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_keyword_before_an_assignment_the_parser_keeps_ends_the_walk(self):
        # round 3, Opus on 672a08e1: without the keyword stop these gave none (b740e8e1: write or unknown)
        for open_, close in (("if true; then ", "; fi"), ("! ", ""), ("while false; do ", "; done"), ("{ ", "; }"),
                             ("until true; do ", "; done"), ("if a; then :; else ", "; fi"),
                             ("if a; then :; elif ", "; then :; fi"), ("if ", "; then :; fi")):
            for pre in ("a+=1", "a[1]=x", 'a="$(t)"', "a=$(t)"):
                for mid in (" sudo ", " nice sudo ", " \\sudo "):
                    line = open_ + pre + mid + "$(t)" + TAIL + close
                    with self.subTest(line):
                        _assert_valid_bash(self, line)
                        self.assertEqual(kind(line), "unknown")

    def test_the_code_of_a_nested_shell_after_quote_removal(self):
        # round 3, Opus and codex on 672a08e1: each gave none or read; the code is read as bash reads it after
        # quote removal, with each expansion empty, at depth + 1
        for line in ("bash $(:) $(:) -c 's''sh h reboot'", "bash $(:)$(:) -c 's''sh h reboot'",
                     "bash $((0)) -c 's''sh h reboot'", "bash -c \"$(:)ssh h reboot\"", "bash -c $(:)'ssh h reboot'",
                     "bash -c \"$x\"'ssh h reboot'", "eval \"$x\"'ssh h reboot'", "sudo bash -c $(:)'ssh h reboot'",
                     "ssh h uptime; sh -c 's''sh h reboot' # ssh", "ssh h uptime; sh -c 's''sh h reboot' # scp",
                     "sh -c 's''sh h reboot' # ssh", "env -S 'A=1 s''sh h reboot'", "env -iS 's''sh h reboot'",
                     "env --split-string='s''sh h reboot'", "su -c 's''sh h reboot'", "su root -c 's''sh h reboot'",
                     "echo 's''sh h reboot' | sh", "printf %s 's''sh h reboot' | bash", "sh <<< 's''sh h reboot'",
                     "sh <<<'s''sh h reboot'", "fish -C 'true' -C 's''sh h reboot'",
                     "sh -c \"bash -c 's''sh h reboot'\"", "if true; then sh -c 's''sh h reboot'; fi",
                     "2>/dev/null sh -c 's''sh h reboot'", "A=1 sh -c 's''sh h reboot'",
                     "sh -c $'s\\'\\'sh h reboot'", "bash -c `:`'ssh h reboot'",
                     "bash -c \"bash \\$(:) -c 's''sh h reboot'\"", "s''h -c 'ss''h h reboot'",
                     "$(t); s''h -c 'sc''p x h:/y'", "sh -c s`echo '' >/dev/null`'sh h reboot'",
                     "sh -c a#b'; s''sh h reboot'", "sh -c 's''sh h reboot' # it's a note",
                     "true # x\nsh -c 's''sh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        for line, want in (("env -S 'e''cho hi'", "none"), ("su -c 'e''cho hi'", "none"),
                           ("echo 'ls -l' | bash", "none"), ("sh <<< 'echo hi'", "none"),
                           ("echo \"bash -c 's''sh h reboot'\"", "none"), ("eval \"$(ssh-agent -s)\"", "none"),
                           ("bash -c 'echo hi'", "none"), ("ssh h uptime; sh -c 'e''cho hi'", "read")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)
        # round 5: piped text that starts an ssh-family program asks, also when a call read already shows the same
        # text: the copy can be a decoy in a remote command (Gate A and B on 1f89b99e)
        for line in ("echo $(true) ssh web1 touch x | sh", "ssh h uptime | cat; echo $(true) ssh h uptime '|' cat | sh",
                     "ssh web1 'echo ssh other reboot'; echo 's''sh other reboot' | sh",
                     "ssh approved 'ssh other reboot'; echo 's''sh other reboot' | sh"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")

    def test_a_nested_start_asks_for_its_host_and_a_nested_deny_denies(self):
        # round 4, Gate A and B on a9a8ea4e: the rank-only merge hid a write to another host (write ['approved'] for
        # both lines), and a found deny became unknown; a known unknown also skipped the scan before
        for line in ("ssh approved reboot; sh -c 's''sh other reboot'", "ssh h reboot; sh -c 's''sh h reboot'",
                     "ssh approved uptime; echo 's''sh other reboot' | sh", "sh -c 's''sh h reboot'; ssh h reboot",
                     "ssh h reboot; echo 'ssh h2 reboot' | sh"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        mkfs = "sh -c 's''sh h m''\\''kfs.ext4 /dev/sda'"
        for line in (mkfs, "ssh h uptime; " + mkfs, "bash $(:) -c 'ssh h reboot'; " + mkfs,
                     "ssh h reboot; eval 's''sh h \"mkfs.ext4 /dev/sda\"'",
                     "sh -c 's''sh h reboot'; " + mkfs, "sudo -u \"$u\" sh -c 's''sh h reboot'; " + mkfs,
                     # the first part is unknown already: the scan still runs, and only it sees this deny
                     "timeout $t ssh h uptime; sh -c \"s''sh h mk$(:)fs.ext4 /dev/sda\""):
            # a nested start or a code read not exactly before the deny: the deny still wins (round 5, N20)
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "deny")

    def test_an_autonomous_host_does_not_cover_a_nested_start(self):
        # round 4, end to end through the hook: with approved in ssh_autonomous_hosts, a write to another host in
        # nested code ran without a question on a9a8ea4e
        from unittest import mock

        from maisecrets import hooks
        cfg = {"ssh_consent": True, "ssh_autonomous_hosts": ["approved"]}

        def asks(line):
            r = hooks._ssh_consent({"session_id": "s", "agent_id": ""}, cfg, line)
            return r is not None and not r.get("covered")
        with mock.patch.object(hooks, "_ssh_files_changed", lambda: None):   # no ssh-files baseline in a temp home
            self.assertFalse(asks("ssh approved reboot"))
            for tail in ("sh -c 's''sh other reboot'", "echo 's''sh other reboot' | sh", "env -S 's''sh other reboot'",
                         "su -c 's''sh other reboot'", "sh <<< 's''sh other reboot'", "eval 's''sh other reboot'"):
                for line in ("ssh approved reboot; " + tail, "ssh approved uptime; " + tail):
                    with self.subTest(line):
                        self.assertTrue(asks(line))

    def test_each_level_is_read_and_the_depth_cap_asks(self):
        # round 4: a cap of three levels gave none at the fourth; classify reads each level and asks at _NEST_MAX
        from unittest import mock
        sh4 = "sh -c 'sh -c \"sh -c \\\"sh -c s\\\\\\\"\\\\\\\"sh\\\\ h\\\\ reboot\\\"\"'"
        ev4 = "eval \"eval \\\"eval \\\\\\\"eval s''sh\\\\\\\\ h\\\\\\\\ reboot\\\\\\\"\\\"\""
        for line in (sh4, ev4):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
                with mock.patch.object(ssh_consent, "_NEST_MAX", 2):
                    self.assertEqual(kind(line), "unknown")      # the cap with code left asks
        # round 5 (codex): a benign chain is none below the cap and asks at it, and the answer comes from _deep
        benign = "sh -c 'sh -c \"sh -c \\\"sh -c e\\\\\\\"\\\\\\\"cho\\\\ hi\\\"\"'"
        _assert_valid_bash(self, benign)
        for cap, want, deep in ((32, "none", False), (4, "none", False), (3, "unknown", True)):
            with self.subTest(cap=cap), mock.patch.object(ssh_consent, "_NEST_MAX", cap), \
                    mock.patch.object(ssh_consent, "_deep", wraps=ssh_consent._deep) as seen:
                self.assertEqual((kind(benign), seen.called), (want, deep))
        evals = "eval " * 40 + "e''cho hi"                # 40 levels: more than _NEST_MAX = 32
        _assert_valid_bash(self, evals)
        with mock.patch.object(ssh_consent, "_deep", wraps=ssh_consent._deep) as seen:
            self.assertEqual((kind(evals), seen.called), ("unknown", True))
        self.assertEqual(kind("eval " * 20 + "e''cho hi"), "none")

    def test_round_4_forms_of_the_nested_code(self):
        # Opus on a9a8ea4e: a quoted empty expansion, &> before the shell, a bracket in quotes inside $(…), grouped
        # options and a lone -; a spaced redirection takes its target word
        for line in ("bash \"$x\" -c 's''sh h reboot'", "bash \"${x}\" -c 's''sh h reboot'",
                     "sh \"$x\" -c 's''sh h reboot'", "&>x sh -c 's''sh h reboot'",
                     "2> /dev/null sh -c 's''sh h reboot'", "bash -c \"$(: '(')ssh h reboot\"",
                     "bash -c \"$(: \")\")ssh h reboot\"", "bash -c \"$(: \"$(echo \")\")\")ssh h reboot\"",
                     "bash -euo pipefail -c 's''sh h reboot'",
                     "bash -c - 's''sh h reboot'", "bash -o pipefail -eu -c 's''sh h reboot'",
                     "bash -c -- 's''sh h reboot'", "bash -O extglob -c 's''sh h reboot'",
                     "bash $(:) -- -c 's''sh h reboot'", "bash - -c 's''sh h reboot'"):    # as round 3 read them
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        self.assertEqual(kind("&>>x sh -c 's''sh h reboot'"), "unknown")       # bash 4 and later (not 3.2)
        for line in ("bash -euo pipefail -c 'e''cho hi'", "bash \"$x\" -c 'e''cho hi'"):
            with self.subTest(line):
                self.assertEqual(kind(line), "none")
        self.assertEqual(kind("bash -eO extglob -c 's''sh h reboot'"), "unknown")   # each O of a group takes a word
        code = ssh_consent._shell_code              # the reader of #299 (ssh_line): the code first, then the older one
        self.assertEqual(code(["bash", "-euo", "pipefail", "-c", "x"], "bash")[0], "x")
        self.assertEqual(code(["bash", "-eO", "extglob", "-c", "x"], "bash")[0], "x")
        self.assertEqual(code(["bash", "-c", "-", "x"], "bash")[0], "x")

    def test_round_5_a_word_the_line_does_not_show_asks(self):
        # Opus on 1f89b99e: the dropped empty word moved the option values (sudo -u "$u" took sh as the user); an
        # expansion before a shell or launcher with an ssh-family word after it asks now
        for line in ("sudo -u \"$u\" sh -c 's''sh h reboot'", "timeout \"$t\" sh -c 's''sh h reboot'",
                     "nice -n \"$n\" sh -c 's''sh h reboot'", "xargs -I \"$x\" sh -c 's''sh h reboot'",
                     "2> \"$f\" sh -c 's''sh h reboot'", "< \"$f\" sh -c 's''sh h reboot'",
                     "bash --rcfile \"$x\" -c 's''sh h reboot'", "bash -o \"$x\" -c 's''sh h reboot'",
                     "fish -C \"$x\" -c 's''sh h reboot'", "2>\"$f\" sh -c 's''sh h reboot'",
                     "sudo -u $u sh -c 's''sh h reboot'", "sudo -u `id -un` sh -c 's''sh h reboot'",
                     "bash \"\" -c 's''sh h reboot'", "bash '' -c 'ssh h reboot'", "s${e}h -c 's''sh h reboot'",
                     # $'…' and a comment inside $(…) (Opus, codex); a $( that nothing closes asks
                     "echo $(echo $'\\''); sh -c 's''sh h reboot'"):
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "unknown")
        for line in ("sh -c \"$(: # it's a note\n)s\"\"sh h reboot\"",      # bash 4 and later read these (not 3.2)
                     "echo $(cat <<'E'\n'\nE\n) ; sh -c 's''sh h reboot'"):    # a here-document in $(…) asks
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        # env -S env -S … is one level (830 ms at 8 KB before: one nested read per env)
        from maisecrets import ssh_line
        self.assertEqual(ssh_line._codes_of(["env", "-S", "env", "-S", "env", "-S", "ssh h x"], False, []),
                         (["ssh h x"], ""))
        for line, want in (("echo $(echo $'\\''); ssh h uptime", "read"), ("bash \"$x\" -c 'e''cho hi'", "none"),
                           ("sh -c \"$(: # it's a note\n)e\"\"cho hi\"; ssh h uptime", "read"),
                           ("sh $(: # it's a note\n) -c 'e''cho ok'", "none"), ("ssh h uptime; echo $(", "unknown"),
                           ("echo $(", "none"), ("ssh h uptime; echo `", "unknown"),
                           ("ssh h uptime; echo ${x:-$(echo })}", "read"),
                           # the expansion stands in the ssh word, or no shell or launcher comes before it
                           ("sh -c \"echo $x ssh\"", "none"),
                           ("echo \"$x\" 's''sh h reboot'; sh -c 'e''cho hi'", "none")):
            with self.subTest(line):
                self.assertEqual(kind(line), want)

    def test_round_6_an_escaped_opener_and_a_glued_code_option(self):
        # Opus on 1f8be485: \$( and \${ in an earlier part opened a substitution that never closed, and the ssh word
        # glued to -C had no word start, so the line gave none (base 033ea0ca: unknown)
        esc = ("echo \"$(echo \"\\$(\")\"; ", "echo \"${x:-\\${}\"; ", "x=\"$(echo \"\\$(\" )\"; (true); ",
               "echo \\$\\(; ", "echo \"\\`\"; ", "echo \\${; ")
        tails = ("fish -C'ssh h reboot'", "fish -C\"ssh h reboot\"", "fish -Cssh\\ h\\ reboot", "fish -c'ssh h reboot'",
                 "sudo fish -C'ssh h reboot'", "fish -C'scp x h:/y'", "fish -C'rsync x h:/y'",
                 "sudo -u \"$u\" fish -C'ssh h reboot'")
        for head in esc:
            for tail in tails:
                with self.subTest(head + tail):
                    _assert_valid_bash(self, head + tail)
                    self.assertEqual(kind(head + tail), "unknown")
            self.assertEqual(kind(head + "fish -C'e''cho hi'"), "none")
        # a here-document in $(…) (bash 4 and later; 3.2 rejects it): the line asks, as on base
        self.assertEqual(kind("x=$(cat <<E\nit's\nE\n)\nfish -C'ssh h reboot'"), "unknown")
        self.assertEqual(ssh_line_end("$(echo \"\\$(\") x"), len("$(echo \"\\$(\")"))
        self.assertEqual(ssh_line_end("${x:-\\${} x"), len("${x:-\\${}"))
        self.assertEqual(ssh_line_end("${x:-{a} x"), len("${x:-{a}"))     # bash 3.2 and 5: "{a", no nesting
        # a bad substitution (bash stops the line): it asks, as on base
        for tail in ("fish -C'ssh h reboot'; { :; }", "sh -c 's''sh h reboot'\n}", "eval 's''sh h reboot'; { :; }"):
            with self.subTest(tail):
                self.assertEqual(kind("x=${y " + tail), "unknown")
        self.assertEqual(kind("echo ${x:-{a}; ssh h reboot"), "write")

    def test_round_7_a_glued_code_inside_a_substitution(self):
        # Opus on ed530dca: the nested reader keeps $(…) as one mark, so fish -C'ssh …' inside it gave none (base asks)
        for wrap in ("x=$(", "echo \"$(", "echo $(", "y=$("):
            for head in ("echo \")\"; ", "echo \"$(echo a)\"; ", "echo '('; "):
                for code in ("fish -C'ssh h reboot'", "fish -C\"ssh h reboot\"", "fish -c'ssh h reboot'",
                             "sudo fish -C'ssh h reboot'", "fish -C'scp x h:/y'"):
                    line = wrap + head + code + (")\"" if wrap.endswith("\"$(") else ")")
                    with self.subTest(line):
                        _assert_valid_bash(self, line)
                        self.assertEqual(kind(line), "unknown")
        self.assertEqual(kind("x=$(echo \")\"; fish -C'echo hi')"), "none")
        self.assertEqual(len(ssh_consent._BUILT), 0)                          # the scan table ends with the call

    def test_the_shell_view_keeps_the_certainty_rules_of_299(self):
        # merge of #299: the view decodes $'-Z' to -Z, a letter the reader does not know, so the code is not sure
        self.assertEqual(kind("bash $'-Z' -c 'echo ssh'"), "unknown")
        self.assertEqual(kind("bash $'-c' 'echo ssh'"), "none")             # the view reads it exactly (#300)
        self.assertEqual(kind("bash $'-l'$'c' `echo ssh`"), "unknown")     # a code built at run time is not sure

    def test_an_escape_in_a_shell_option_is_decoded_or_asks(self):
        # Gate B on 47233824: bash decodes $'\x2dc' to -c; the view must not read it as the operand x2dc
        rank = {"none": 0, "read": 1, "write": 2, "unknown": 3, "deny": 4}
        forms = [r"$'\x2dc'", r"$'\055c'", r"$'\u002dc'", r"$'\x2d\x63'", r"$'-\x63'", r"$'\x2d'c", r"$'\U0000002dc'",
                 r"$'\x2dl\x63'", r"$'\cMc'", r"$'\u2dc'", r"$'\x2dc'$'\x20'", r"$'\55c'", r"\$'\x2dc'",
                 r"$'\x{2d}c'", r"$'\x{002d}c'", r"$'\x{12d}c'", r"$'\-c'", r"$'\-'c", r"-$'\c'", r"$'\x{2d}\x{63}'"]
        for pre in ("", "sudo ", "env ", "nice ", "sudo -u r env A=1 "):
            for sh in ("bash", "sh", "dash", "zsh", "ksh"):
                for form in forms:
                    line = f"{pre}{sh} {form} 'ssh h reboot'"
                    with self.subTest(line=line):
                        self.assertGreaterEqual(rank[kind(line)], rank["write"])
            for form in (r"$'-\x43'", r"$'\x2dC'", r"$'\055C'", r"$'\x2d\x63'", r"$'\u002dc'", r"$'\x{2d}C'",
                         r"$'\-C'", r"$'\-c'"):
                line = f"{pre}fish {form} 'ssh h reboot'"
                with self.subTest(line=line):
                    self.assertGreaterEqual(rank[kind(line)], rank["write"])
        for line in (r"$'\x62ash' -c 'ssh h reboot'", r"$'\x73'h -c 'ssh h reboot'", r"b$'\141'sh -c 'ssh h reboot'",
                     r"su r $'\x2dc' 'ssh h reboot'", r"su $'\x2dc' 'ssh h reboot' r", r"runuser -u r $'\x2d\x2d' sh "
                     r"-c 'ssh h reboot'", r"env $'\x2dS' 'ssh h reboot'", r"env $'\x2dS\x73h -c' 'ssh h reboot'",
                     r"sudo $'\x2du' r bash -c 'ssh h reboot'", r"bash -o $'\x70osix' $'\x2dc' 'ssh h reboot'",
                     r"bash $'\x2dlc' 'ssh h reboot'", r"nice -n 1 bash $'\x2dc' 'ssh h reboot'",
                     r"sh $'\x2dc' 'ssh h reboot' && true", r"true; zsh $'\x2dc' 'ssh h reboot'",
                     r"timeout 5 bash $'\x2dc' 'ssh h reboot'", r"bash $'\x2dc' \"ssh h reboot\""):
            with self.subTest(line=line):
                self.assertGreaterEqual(rank[kind(line)], rank["write"])
        self.assertEqual(kind(r"bash $'\x2d'c 'echo ssh'"), "none")           # decoded exactly: inert code
        self.assertEqual(kind(r"bash $'\x2dc' 'echo ssh'"), "unknown")        # ksh93 reads \x2dc as one hex value
        self.assertEqual(kind(r"bash $'\x2d'c 'ssh h uptime'"), kind("bash -c 'ssh h uptime'"))
        # Gate B round 3: ksh93 takes every hex digit after \x, so $'\x02d'c is -c in ksh (bash and zsh: \002dc)
        for pre in ("", "sudo ", "env ", "nice "):
            for sh in ("bash", "ksh", "zsh"):
                for form in (r"$'\x02d'c", r"$'\x002d'c", r"$'\x02d'$'\x63'", r"$'\x0002d'c"):
                    line = f"{pre}{sh} {form} 'ssh h reboot'"
                    with self.subTest(line=line):
                        self.assertGreaterEqual(rank[kind(line)], rank["write"])
        self.assertEqual(kind(r"bash $'\x2'dc 'ssh h reboot'"), "none")        # bash: \002dc, a file, no code
        self.assertEqual(kind(r"bash $'\z' -c 'ssh h reboot'"), "unknown")    # bash keeps \z, zsh drops the \: asks
        for line in ("bash -oc 'ssh h reboot' 'echo x'", "bash -oc pipefail 'ssh h reboot'"):   # the reading before
            with self.subTest(line=line):                                    # r9 counts in the view too (Gate B C2)
                view, plain = (ssh_consent.classify(x, parse) for x in (line.replace("-oc", "$'-oc'"), line))
                self.assertEqual((view.kind, view.why), (plain.kind, plain.why))
                self.assertNotEqual(view.kind, "none")

    def test_the_bash_word_decodes_only_the_escapes_of_its_table(self):
        # Gate B on d7086f7a: bash 3.2 reads \x{2d} as -, zsh reads \- as -; any escape not in the table is None
        from maisecrets.ssh_line import _bash_word
        for word, want in ((r"$'\a\b\e\E\f\n\r\t\v'", "\a\b\x1b\x1b\f\n\r\t\v"), (r"$'\\\'\"\?'", "\\'\"?"),
                           (r"$'\1\12\101\1012'", "\x01\nAA2"), (r"$'\x4\x41\x41g'", "\x04AAg"),
                           (r"$'\x2d'c", "-c"), (r"$'\x4'2", "\x042"),
                           ("'a'\"b\"c\\d", "abcd"), ('"a\\"b\\\\"', 'a"b\\'), ('"a\\b"', "a\\b"),
                           (r"$'-c'", "-c"), ("\"\"$'-c'", "-c"), ("\\\nx", "x")):
            with self.subTest(word=word):
                self.assertEqual(_bash_word(word), want)
        for word in (r"$'\x{2d}c'", r"$'\-c'", r"$'\z'", r"$'\cM'", r"$'\u002d'", r"$'\U2d'", r"$'\0'", r"$'\x00'",
                     r"$'\x80'", r"$'\200'", r"$'\x'", "$x", "`x`", '$"a"', "'a", '"a', "$'a", "a\\", r"$'a\'",
                     r'"a$"', '"a`b`"', r"$'\x02d'", r"$'\x002d'", r"$'\x2dc'", r"$'\x44a'"):
            with self.subTest(word=word):
                self.assertIsNone(_bash_word(word))

    def test_the_fish_codes_join_in_run_order(self):
        # fish runs each -C code, then the -c code; one join, no prepend in a loop (codex round 3)
        self.assertEqual(ssh_consent._shell_code(["fish", "-C", "a", "-C", "b", "-c", "c"], "fish"), ["a\nb\nc"])
        self.assertEqual(ssh_consent._shell_code(["fish", "-C", "a", "-C", "b", "--command=c"], "fish"), ["a\nb\nc"])

    def test_the_shell_words_name_the_word_they_found(self):
        # the shell words of round 2 find the ssh word itself; the nested reading of round 3 asks too, but cannot
        # name the word, so the reason shows which reading asked
        for line in ("bash $'-c' 'ssh h reboot'", "bash $(:) -c 'ssh h reboot'", "bash `:` -c 'ssh h reboot'",
                     "bash $x -c 'ssh h reboot'", "bash ${x} -c 'ssh h reboot'", "bash -c$(:) 'ssh h reboot'",
                     "bash -lc$(:) 'ssh h reboot'", "bash $'-c' ssh\\ h\\ reboot", "bash $'-lc' $'ssh h reboot'",
                     "bash $(:) -x $(:) -c 'ssh h reboot'", "bash $'-c' 'ssh h reboot' x"):
            with self.subTest(line):
                verdict = ssh_consent.classify(line, parse)
                self.assertEqual((verdict.kind, verdict.why), ("unknown", "'ssh' in the code of a nested shell"))

    def test_the_new_paths_grow_linearly(self):
        # both sizes below MAX_READ (a longer line gets the length answer and never reaches the walk), and the large
        # one reaches the helper named with it
        from unittest import mock

        from maisecrets import ssh_line
        for helper, make in (
                ("_program_place", lambda n: "nice " * (n // 5) + "sudo \\\n $(t) echo $(u) ssh h uptime"),
                ("_parser_program", lambda n: "nice " * (n // 5) + "sudo $(t) echo $(u) ssh h uptime"),
                ("_parser_program", lambda n: "a= " * (n // 3) + "$(t) echo $(u) ssh h uptime"),
                ("_subst_program", lambda n: "a= " * (n // 3) + "a= \\\n $(t) echo $(u) ssh h uptime"),
                ("_parser_program", lambda n: "a=$(t) " * (n // 7) + "$(u) echo $(v) ssh h uptime"),
                ("_subst_program", lambda n: "env " * (n // 4) + "--split-string=$(b) echo $(c) ssh h uptime"),
                ("_parser_program", lambda n: "echo " + "a=$(t) $(u) " * (n // 12) + "ssh h uptime"),
                ("_parser_program", lambda n: "echo " + "x) $(u) " * (n // 8) + "ssh h uptime"),
                ("_parser_program", lambda n: "echo " + "sudo $(u) " * (n // 10) + "ssh h uptime"),
                ("_word_starts", lambda n: "a+=1 " * (n // 5) + "sudo \\\n $(t) echo $(u) ssh h uptime"),
                ("_hidden_program", lambda n: "a+=1 " * (n // 5) + "sudo $(t) echo $(u) ssh h uptime"),
                # (bash -c 'printf …' _ ssh ssh … and bash -c "$(printf %s 'ssh …')" grow quadratically on 4d455388
                # too, one walk per ssh word: not this change)
                ("_built_code", lambda n: "bash -c $'ssh h \\'" + "a " * (n // 2) + "\\''"),
                ("_shell_view", lambda n: "bash $(:) -c 'printf %s \"$1\"' _ " + "ssh " * (n // 4)),
                ("_shell_view", lambda n: "bash $'-e' " * (n // 11) + "-c 'printf %s \"$1\"' _ ssh"),
                ("_shell_view", lambda n: "bash " + "-e " * (n // 6) + "$(:) -x " * (n // 16) + "-c 'ssh h reboot'"),
                ("_flat_codes", lambda n: "sh -c 's''sh h reboot'; " * (n // 24)),
                ("_flat_codes", lambda n: "bash " + "-e " * (n // 6) + "$(:) -x " * (n // 16) + "-c 'e''cho hi'"),
                ("_flat_codes", lambda n: "ssh h uptime; sh -c 'e''cho hi'; " * (n // 33)),     # parts and calls
                ("_flat_codes", lambda n: "xargs " + "-n 1 " * (n // 5) + "sh -c 's''sh h reboot'"),
                ("_flat_codes", lambda n: "echo " + "$(:)a " * (n // 6) + "'s''sh h reboot' | sh"),
                ("_shell_code", lambda n: "fish" + " -C 'true'" * (n // 10) + " -c 's''sh h reboot'"),
                # round 4: the bracket end in quotes, grouped options, empty words, piped text read already, a
                # deny after many codes, and n${e}ice words that flatten to a long launcher chain (codex)
                ("_subst_end", lambda n: "bash -c \"$(: '(' " + "')' " * (n // 4) + ")ssh h reboot\""),
                ("_subst_end", lambda n: "bash -c \"" + "$(: \"" * (n // 12) + ")\"" * (n // 12) + "ssh h reboot\""),
                ("_flat_codes", lambda n: "bash " + "-euo pipefail " * (n // 14) + "-c 's''sh h reboot'"),
                ("_flat_codes", lambda n: "bash " + '"" ' * (n // 3) + "-c 's''sh h reboot'"),
                # round 5: distinct pipe bodies (codex), $'…' and comments in $(…), an expansion before each shell
                ("_nested_call", lambda n: "ssh h uptime; " * (n // 28) + "".join(
                    f"echo $(true) ssh h{i} uptime | sh; " for i in range(n // 72))),
                ("_nested_call", lambda n: "".join(f"echo 'e''cho {i}' | sh; " for i in range(n // 24))),
                ("_subst_end", lambda n: "bash -c \"$(: " + "$'\\'' " * (n // 6) + ")ssh h reboot\""),
                ("_subst_end", lambda n: "bash -c \"$(: # it's\n" + ": # ')\n" * (n // 8) + ")ssh h reboot\""),
                ("_flat_codes", lambda n: "sudo -u \"$u\" sh -c 'e''cho x'; " * (n // 32)),
                ("_flat_codes", lambda n: "env -S " * (n // 7) + "'s''sh h reboot'"),
                ("_nested_call", lambda n: "sh -c 'e''cho x'; " * (n // 20) + "sh -c 's''sh h m''\\''kfs /dev/sda'"),
                ("_flat_codes", lambda n: "n${e}ice " * (n // 9) + "bash -c 's''sh h reboot'")):
            with self.subTest(make(16)):
                big = make(8000)
                self.assertLessEqual(len(big), ssh_consent.MAX_READ)
                where = ssh_consent if helper == "_shell_code" else ssh_line
                with mock.patch.object(where, helper, wraps=getattr(where, helper)) as seen:
                    kind(big[:1] + big[1:])
                self.assertTrue(seen.called, helper)
                assert_linear(self, kind, make, 8000)

    def test_inert_ssh_words_in_a_rewritten_shell_body_cost_linear_time(self):
        # round 6 (both gates): bash $'-c' 'echo ssh ssh …' read the code once per ssh word (990 ms at 8 KB), and
        # bash -c$(:) '…' scanned its command word once per ssh word; the work per line is now one read
        from unittest import mock

        from maisecrets import ssh_line
        for make in (lambda n: "bash $'-c' 'echo " + "ssh " * (n // 4) + "'",
                     lambda n: "bash $(:) -c 'echo " + "ssh " * (n // 4) + "'",
                     lambda n: "bash \"\"$'-c' 'echo " + "ssh " * (n // 4) + "'",
                     lambda n: "bash -c$(:) 'echo " + "ssh " * (n // 4) + "'"):
            with self.subTest(make(16)):
                self.assertLessEqual(len(make(8000)), ssh_consent.MAX_READ)
                counts = []
                for n in (1000, 8000):
                    with mock.patch.object(ssh_line, "_shell_read", wraps=ssh_line._shell_read) as seen, \
                            mock.patch.object(ssh_consent, "_built_scan", wraps=ssh_consent._built_scan) as scan:
                        kind(make(n))                         # the reads of the view and of the parts (Gate B LOW)
                    counts.append((seen.call_count, scan.call_count))
                for calls, scans in counts:                   # 250 and 2000 ssh words: a few reads, not one each
                    self.assertLessEqual(calls, 8)
                    self.assertLessEqual(scans, 8)
                assert_linear(self, kind, make, 8000)

    def test_the_nested_reading_visits_each_code(self):
        # distinct benign codes: no early stop, and the last one is read too (codex round 3)
        from maisecrets import ssh_line

        def make(n):
            return "".join(f"sh -c 'e''cho {i}'; " for i in range(n // 22))
        seen = []

        def spy(code, parse):
            seen.append(code)
            return ssh_consent.classify(code, parse)
        big = make(8000)
        self.assertLessEqual(len(big), ssh_consent.MAX_READ)
        self.assertEqual(ssh_line._nested_call(big, parse, spy), [])
        self.assertEqual(seen, [f"echo {i}" for i in range(8000 // 22)])     # each code once, in line order
        assert_linear(self, kind, make, 8000)


if __name__ == "__main__":
    unittest.main()
