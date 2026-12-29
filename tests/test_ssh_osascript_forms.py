"""#304: C21 reads the shell code of an osascript script in the forms AppleScript and JXA build it: several lines of one
-e argument, a heredoc or a here-string, strings joined with & or +, an escape such as \\t, a JavaScript template, and
a nested run script. Each form ran a write ssh and gave none; now it asks (unknown). Text that does not run ssh stays
none, and each new path reads in linear time. Synthetic text, classified only, never run."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent, ssh_line  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

B = "\\"
WHY = "'ssh' in the shell code of an AppleScript"
BUILT = "an ssh-family start in the shell code of an AppleScript"


def verdict(command: str):
    return ssh_consent.classify(command, parse)


def kind(command: str) -> str:
    return verdict(command).kind


class OsascriptForms(unittest.TestCase):
    def assertAsks(self, command: str, why: str = WHY):
        v = verdict(command)
        self.assertEqual((v.kind, v.why), ("unknown", why), command)

    def test_several_scripts_in_the_lines_of_one_argument(self):
        self.assertAsks("osascript -e 'do shell script \"echo hi\"\ndo shell script \"ssh h1 reboot\"'")
        self.assertAsks("osascript -e \"tell app \\\"Finder\\\"\nend tell\ndo shell script \\\"ssh h1 reboot\\\"\"")
        self.assertEqual(kind("osascript -e 'do shell script \"echo hi\"\ndo shell script \"echo ssh\"'"), "none")

    def test_a_script_in_a_heredoc_or_a_here_string(self):
        for command in ("osascript <<'EOF'\ndo shell script \"ssh h1 reboot\"\nEOF",
                        "osascript <<EOF\ndo shell script \"ssh h1 reboot\"\nEOF",
                        "osascript - <<-EOF\n\tdo shell script \"ssh h1 reboot\"\n\tEOF",
                        "osascript -l JavaScript <<'EOF'\napp.doShellScript(\"ssh h1 reboot\")\nEOF",
                        "osascript <<< 'do shell script \"ssh h1 reboot\"'"):
            with self.subTest(command):
                self.assertAsks(command)
        self.assertEqual(kind("osascript <<'EOF'\ndo shell script \"echo ssh\"\nEOF"), "none")
        # a call read before the script does not hide it: the stricter verdict counts
        self.assertAsks("ssh h0 uptime; osascript <<'EOF'\ndo shell script \"ssh h2 reboot\"\nEOF")

    def test_strings_joined_into_an_ssh_call(self):
        self.assertAsks("osascript -e 'do shell script \"ss\" & \"h h1 reboot\"'", BUILT)
        self.assertAsks("osascript -l JavaScript -e 'app.doShellScript(\"ss\" + \"h h1 reboot\")'", BUILT)
        self.assertAsks("osascript <<'EOF'\ndo shell script \"ss\" & \"h h1 reboot\"\nEOF", BUILT)
        # a read call of the same line does not hide the joined one
        self.assertAsks("ssh h0 uptime; osascript -e 'do shell script \"ss\" & \"h h1 reboot\"'", BUILT)
        self.assertEqual(kind("osascript -e 'display dialog \"ss\" & \"h h1 reboot\"'"), "none")    # no shell code
        # strings that the script does not join stay apart: it runs `h h1 reboot`
        self.assertEqual(kind("osascript -e 'set a to \"ss\"\ndo shell script \"h h1 reboot\"'"), "none")

    def test_a_javascript_template(self):
        self.assertAsks("osascript -l JavaScript -e 'app.doShellScript(`ssh h1 reboot`)'")
        self.assertAsks("osascript -l JavaScript -e 'var h = \"h1\"; app.doShellScript(`ssh ${h} reboot`)'")
        self.assertEqual(kind("osascript -l JavaScript -e 'app.doShellScript(`echo ssh`)'"), "none")

    def test_a_quoted_word_in_a_shell_string_is_the_shells(self):
        # the shell gets `echo 'ssh h1 reboot'` and prints it: the inner quotes are no script string
        self.assertEqual(kind("osascript <<'EOF'\ndo shell script \"echo 'ssh h1 reboot'\"\nEOF"), "none")

    def test_each_string_is_classified_once_and_only_one_that_names_ssh(self):
        command = ("osascript -e 'do shell script \"true\"'" + " -e '\"echo ssh\"'" * 50 + " -e '\"echo hi\"'" * 50
                   + " ssh")
        classified = []
        real = ssh_consent.classify

        def counted(text, *args, **kwargs):
            if sys._getframe(1).f_code.co_name in ("_applescript_read", "_applescript_runs"):
                classified.append(text)
            return real(text, *args, **kwargs)

        with mock.patch.object(ssh_consent, "classify", counted):
            self.assertEqual(kind(command), "none")
        self.assertEqual(classified, ["echo ssh"])

    def test_a_nested_run_script(self):
        self.assertAsks("osascript -e 'run script \"do shell script " + B + "\"ssh h1 reboot" + B + "\"\"'")
        # two levels: run script "run script \"do shell script \\\"ssh …\\\"\""
        self.assertAsks("osascript -e 'run script \"run script " + B + "\"do shell script " + B * 3 + "\"ssh h1 reboot"
                        + B * 3 + "\"" + B + "\"\"'")
        self.assertEqual(kind("osascript -e 'run script \"do shell script " + B + "\"echo ssh" + B + "\"\"'"), "none")

    def test_an_escape_in_a_script_string(self):
        self.assertAsks("osascript -e 'do shell script \"ssh" + B + "th1 reboot\"'")     # \t: a tab after ssh
        self.assertAsks("osascript -e 'do shell script \"ssh\th1 reboot\"'")             # a tab as written
        self.assertAsks("osascript -e 'do shell script \"true" + B + "nssh h1 reboot\"'")
        self.assertAsks("osascript <<'EOF'\ndo shell script \"ssh" + B + "th1 reboot\"\nEOF")
        self.assertEqual(kind("osascript -e 'do shell script \"echo ssh" + B + "tx\"'"), "none")

    def test_a_decoded_nul_or_surrogate_in_a_path_is_no_crash(self):
        # Gate A: \x00 and \ud800 decode to a path that os.open and realpath refuse with ValueError
        for e in ("x00", "ud800", "udc00"):
            for line, want in (("osascript -e 'do shell script \"source /tmp/a" + B + e + "b; echo ssh\"'", "none"),
                               ("osascript -e 'do shell script \"echo ssh > notes" + B + e + ".md\"'", "none"),
                               ("osascript -e 'do shell script \"cd /tmp/d" + B + e + " && echo ssh > n.md\"'",
                                "none"),
                               ("osascript -e 'do shell script \"source /tmp/a" + B + e + "b; ssh h1 ls\"'",
                                "unknown")):
                with self.subTest(line=line):
                    self.assertEqual(kind(line), want)

    def test_a_decoded_nul_or_surrogate_in_a_user_name_is_no_crash(self):
        # Gate A: expanduser("~a\x00b") raises ValueError, "~a\ud800" UnicodeEncodeError (the user name lookup)
        for e, ch in (("x00", "\x00"), ("ud800", "\ud800"), ("udc00", "\udc00")):
            for code, in_script, alone in (("source ~a{}b/x; ssh h1 ls", "unknown", "unknown"),
                                           ("source ~a{}b/x; echo ssh", "none", "none"),
                                           ("echo ssh > ~a{}/x.md", "none", "none"),
                                           ("cd ~a{}; echo ssh > n.md", "none", "none"),
                                           ("cd ~a{}; ssh h1 ls", "unknown", "read")):
                for line, want in (("osascript -e 'do shell script \"" + code.format(B + e) + "\"'", in_script),
                                   (code.format(ch), alone)):     # alone: base raised here too
                    with self.subTest(line=line):
                        self.assertEqual(kind(line), want)

    def test_a_path_with_quotes_before_osascript_is_no_script_string(self):
        # #306 (b): the program is a file below /tmp/"ssh h1 rm x"/; the string in its path is no script, and the
        # last word ssh is an argument the script does not read. Read with the program word, it would ask
        self.assertEqual(kind("'/tmp/\"ssh h1 rm x\"/osascript' -e 'do shell script \"true\"' ssh"), "none")


SHAPES = {    # name: (the command for n, n of the large case, the verdict); each large case stays below MAX_READ
    "lines of one argument": (lambda n: "osascript -e '" + "do shell script \"echo ssh\"\n" * n + "'", 300, "none"),
    "a heredoc": (lambda n: "osascript <<'EOF'\n" + "do shell script \"echo ssh\"\n" * n + "EOF", 300, "none"),
    "many heredocs": (lambda n: "osascript <<'E'\ndo shell script \"echo ssh\"\nE\n" * n + "true", 180, "none"),
    "a long join": (lambda n: "osascript -e 'do shell script " + "\"echo ssh\" & \" b; \" & " * n + "\"x\"'", 350,
                    "none"),
    "templates": (lambda n: "osascript -l JavaScript -e '" + "app.doShellScript(`echo ssh ${x}`); " * n + "'", 220,
                  "none"),
    "nested run scripts": (lambda n: "osascript" + (" -e 'run script \"do shell script " + B + "\"echo ssh" + B
                                                    + "\"\"'") * n, 170, "none"),
    "escapes": (lambda n: "osascript -e 'do shell script \"" + ("echo ssh" + B + "t" + B + "n") * n + "\"'", 335,
                "none"),
    # the string as written and unescaped, each read twice (classify, _find_codes): past the nested budget of #299
    "escapes past the budget": (lambda n: "osascript -e 'do shell script \"" + ("echo ssh" + B + "t" + B + "n") * n
                                + "\"'", 670, "unknown"),
    "separate commands": (lambda n: "osascript -e 'do shell script \"echo ssh\"' ssh; " * n + "true", 170, "none"),
    # Gate A: each part against each kept line break (2.5 times per doubling)
    "line breaks after many parts": (lambda n: "true; " * n + "osascript -e 'set a to 1" + "\n" * n + "return a'",
                                     1100, "none"),
}


class OsascriptFormsLinear(unittest.TestCase):
    def test_each_new_path_reads_in_linear_time(self):
        for name, (make, n, want) in SHAPES.items():
            with self.subTest(name):
                self.assertLessEqual(len(make(n)), ssh_consent.MAX_READ)
                self.assertEqual(kind(make(n)), want)
                assert_linear(self, kind, make, n)

    def test_the_kept_line_breaks_mark_their_parts_in_linear_time(self):
        # Gate A: each part was tested against each kept line break; past MAX_READ classify() reads no second view,
        # so the reader itself takes the long text here
        kept = ssh_consent._quoted_newlines_kept(parse, calls_only=True)

        def make(n):
            return "true; " * n + "osascript -e 'set a to 1" + "\n" * n + "return a'"

        ssh_consent._PASS.shell_view = True
        try:
            self.assertEqual([sg.get("joined") for sg in kept(make(64))[0]], [False] * 64 + [True])
            assert_linear(self, kept, make, 8000)
        finally:
            ssh_consent._PASS.shell_view = False
            ssh_consent._SHELL_SPOTS[0] = 0

    def test_each_part_of_a_long_line_is_read_once(self):
        # #304: 190 parts; the tables of a part kept 128 and dropped them, so each part was read again (2.4 times the
        # time per doubling from 4 to 8 KB, also before #304)
        unit = "osascript -e 'do shell script \"echo ssh\"'; "
        command = unit * 190 + "true"
        calls = []
        real = ssh_line._word_spans

        def counted(*args):
            calls.append((args[0], args[1]["start"]))       # a nested line ("echo ssh") has parts of its own
            return real(*args)

        with mock.patch.object(ssh_line, "_word_spans", counted):
            self.assertEqual(kind(command), "none")
        self.assertEqual(len(calls), len(set(calls)), "a part was read twice in one pass")
        # each part once, from the blank after its `;`: 190 osascript parts and the closing `true`
        self.assertEqual(sorted(s for c, s in calls if c == command), [0] + [k * len(unit) - 1 for k in range(1, 191)])


if __name__ == "__main__":
    unittest.main()
