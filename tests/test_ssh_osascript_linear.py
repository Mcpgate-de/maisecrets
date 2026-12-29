"""#303: C21 reads an osascript line with many ssh words in linear time. Before, each word read every string of the
part again and classified each string that held it (`osascript -e 'do shell script "echo ssh"' ssh ssh …` took 6 s at
8 KB, near the 7 s watchdog). Now the words and strings of a part are read once per pass, and each spelling of the
word once per part (#305 counts it). Synthetic text, classified only, never run."""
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

ECHO = " -e 'do shell script \"echo ssh\"'"


def spelling(i: int) -> str:
    """The i-th way to write parallel-ssh in upper and lower case. The token pattern ignores case, so each one is
    another spelling of the word (#305: pssh.a0, pssh.a1 … all read as pssh, one spelling)."""
    letters = "".join(ch.upper() if (i >> j) & 1 else ch for j, ch in enumerate("parallelssh"))
    return letters[:8] + "-" + letters[8:]


SHAPES = {    # name: (the command for n, n of the large case, the verdict); each large case stays below MAX_READ
    "words after the script": (lambda n: "osascript" + ECHO + " ssh" * n, 2000, "none"),
    "many scripts": (lambda n: "osascript" + ECHO * n, 240, "none"),
    "many scripts, then a write": (lambda n: "osascript" + ECHO * n + "; ssh h0 rm -f /tmp/x", 240, "write"),
    "many scripts, then one that runs ssh": (lambda n: "osascript" + ECHO * n
                                             + " -e 'do shell script \"ssh h1 true\"'", 240, "unknown"),
    "many words in one string": (lambda n: "osascript -e 'do shell script \"echo" + " ssh" * n + "\"'", 2000, "none"),
    "words in each string": (lambda n: "osascript" + " -e 'do shell script \"echo ssh ssh ssh ssh ssh\"'" * n, 160,
                             "none"),
    "lines of one script": (lambda n: "osascript -e '" + "do shell script \"echo ssh\"\n" * n + "'", 300, "none"),
    "JavaScript": (lambda n: "osascript -l JavaScript -e '" + "app.doShellScript(\"echo ssh\"); " * n + "'", 250,
                   "none"),
    "strings beside the script": (lambda n: "osascript -e 'do shell script \"true\"' -e '" + "\"echo ssh\" " * n + "'",
                                  700, "none"),
    "variables": (lambda n: "osascript" + "".join(f" -e 'set c{i} to \"echo ssh\"'" for i in range(n))
                  + " -e 'do shell script c0'", 260, "none"),
    "log lines": (lambda n: "osascript -e 'do shell script \"true\"'" + " -e 'log \"echo ssh\"'" * n, 340, "none"),
    "single quotes in double quotes": (lambda n: "osascript" + " -e \"do shell script 'echo ssh'\"" * n, 240, "none"),
    "escaped quotes": (lambda n: "osascript -e 'do shell script \"" + "echo \\\"ssh\\\"; " * n + "\"'", 500, "none"),
    "in bash -c": (lambda n: "bash -c \"osascript" + " -e 'do shell script \\\"echo ssh\\\"'" * n + "\"", 220, "none"),
    "Objective-C": (lambda n: "osascript -l JavaScript -e 'app.doShellScript(\"true\"); $.NSTask'"
                    + " -e '\"echo ssh\"'" * n, 450, "none"),
    "many spellings": (lambda n: "osascript -e 'do shell script \"true\"' -e '"
                       + "".join(f"\"echo {spelling(i)}\" " for i in range(n)) + "'", 400, "none"),
}


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


def spellings(command: str) -> set:
    return set(ssh_consent._TOKEN_RE.findall(command))


class OsascriptLinear(unittest.TestCase):
    def test_each_shape_is_read_in_linear_time(self):
        for name, (make, n, verdict) in SHAPES.items():
            with self.subTest(name):
                self.assertLessEqual(len(make(n)), ssh_consent.MAX_READ)
                self.assertEqual(kind(make(64)), verdict)
                self.assertEqual(kind(make(n)), verdict)
                assert_linear(self, kind, make, n)

    def test_the_many_spellings_are_distinct(self):
        make, n, _ = SHAPES["many spellings"]
        self.assertEqual(len(spellings(make(n))), n)

    def test_a_script_still_asks_for_the_ssh_it_runs(self):
        for command in (
                "osascript -e 'do shell script \"echo ssh\"' -e 'do shell script \"ssh h1 true\"'",
                # each part reads its own strings
                "osascript -e 'do shell script \"echo ssh\"'; osascript -e 'do shell script \"ssh h1 true\"'",
                # each spelling of the word reads the strings again: scp is in the second string only
                "osascript -e 'do shell script \"echo ssh\"' -e 'do shell script \"scp a h1:b\"'",
                "osascript -l JavaScript -e '$.NSTask.launchedTaskWithLaunchPathArguments(\"/usr/bin/ssh\", [\"h1\"])'",
                "osascript -e 'do shell script \"echo ssh\"' -l JavaScript -e '$.NSTask' -e '\"/usr/bin/scp\"' scp"):
            with self.subTest(command):
                self.assertEqual(kind(command), "unknown")
                self.assertIn("AppleScript", ssh_consent.classify(command, parse).why)

    def test_a_string_with_no_script_that_runs_it_is_text(self):
        self.assertEqual(kind("osascript -e 'display dialog \"ssh h1 uptime\"' ssh"), "none")

    def test_a_word_across_two_strings_is_in_neither(self):
        # "…echo s" and "cp" end and start next to each other; the first scp is in no string, so ssh asks
        v = ssh_consent.classify("osascript -e 'log scp' -e 'do shell script \"ssh h1 true; echo s\"' -e '\"cp\"'",
                                 parse)
        self.assertEqual(v.kind, "unknown")
        self.assertEqual(v.why, "'ssh' in the shell code of an AppleScript")

    def test_a_program_through_objective_c_comes_before_the_shell_code(self):
        # both start /usr/bin/ssh; the Objective-C start names the program, so its reason stands
        command = ("osascript -l JavaScript -e 'app.doShellScript(\"/usr/bin/ssh h1 true\"); "
                   "$.NSTask.launchedTaskWithLaunchPathArguments(\"/usr/bin/ssh\", [\"h1\"])'")
        v = ssh_consent.classify(command, parse)
        self.assertEqual(v.kind, "unknown")
        self.assertEqual(v.why, "'ssh' in a program that an AppleScript starts through Objective-C")

    def test_an_escaped_quote_in_a_script_string_is_a_quote(self):
        # AppleScript hands the shell `echo "; ssh h1 true; echo "`: one echo, no ssh
        self.assertEqual(kind("osascript -e 'do shell script \"echo \\\"; ssh h1 true; echo \\\"\"'"), "none")
        self.assertEqual(kind("osascript -e 'do shell script \"echo \\\"x\\\"; ssh h1 rm -f /tmp/x\"'"), "unknown")


class OsascriptWork(unittest.TestCase):
    """#305: the work of the osascript block, counted. A check of the time missed a lost memo of a spelling (0.13 s
    against 0.05 s at 8 KB) and an index that the nested lines dropped from the shared tables."""

    def count(self, command: str) -> dict:
        got = {"hit": 0, "index": 0, "read": [], "classified": []}
        hit, index, read = ssh_line._applescript_hit, ssh_line._applescript_index, ssh_line._applescript_read
        classify = ssh_consent.classify

        def on_classify(text, *args, **kwargs):
            if sys._getframe(1).f_code.co_name == "_applescript_read":
                got["classified"].append(text)
            return classify(text, *args, **kwargs)

        def on_hit(*args):
            got["hit"] += 1
            return hit(*args)

        def on_index(*args):
            got["index"] += 1
            return index(*args)

        def on_read(part, raw, p):
            got["read"].append(raw)
            return read(part, raw, p)

        with mock.patch.object(ssh_line, "_applescript_hit", on_hit), \
                mock.patch.object(ssh_line, "_applescript_index", on_index), \
                mock.patch.object(ssh_line, "_applescript_read", on_read), \
                mock.patch.object(ssh_consent, "classify", on_classify):
            got["kind"] = kind(command)
        self.assertEqual(ssh_line._OSA_PASS, {})     # the pass ends, and its indexes go
        return got

    def test_each_string_is_classified_once_and_a_hit_ends_the_read(self):
        for command, verdict, classified in (
                # scp finds the string that ssh classified: its kind is kept
                ("osascript -e 'do shell script \"true\"' -e '\"echo ssh scp\"' ssh scp", "none", ["echo ssh scp"]),
                # the first string runs ssh: the read of ssh ends there
                ("osascript -e 'do shell script \"ssh h1 true\"' -e '\"echo ssh\"'", "unknown", ["ssh h1 true"])):
            with self.subTest(command):
                got = self.count(command)
                self.assertEqual(got["kind"], verdict)
                self.assertEqual(got["classified"], classified)

    def test_each_part_is_read_once_and_each_spelling_once_per_part(self):
        for name, (make, n, verdict) in SHAPES.items():
            with self.subTest(name):
                command = make(n)
                got = self.count(command)
                self.assertEqual(got["kind"], verdict)
                self.assertGreater(got["hit"], 0)
                views = 2 if "\n" in command else 1
                self.assertLessEqual(got["index"], command.count("osascript") * views)
                self.assertLessEqual(len(got["read"]), got["index"] * len(spellings(command)))

    def test_many_mentions_read_one_spelling_once(self):
        got = self.count("osascript" + ECHO + " ssh" * 500)
        self.assertGreaterEqual(got["hit"], 500)
        self.assertEqual((got["index"], got["read"]), (1, ["ssh"]))

    def test_many_spellings_read_each_spelling_once(self):
        make, n, _ = SHAPES["many spellings"]
        got = self.count(make(n))
        self.assertEqual(got["index"], 1)
        self.assertEqual(sorted(got["read"]), sorted(spellings(make(n))))

    def test_the_index_of_a_part_lives_while_nested_lines_are_read(self):
        # each string is a nested line with tables of its own: more than the 64 that the shared table keeps
        command = ("osascript -e 'do shell script \"true\"' -e '" + "".join(f"\"echo ssh {i}\" " for i in range(100))
                   + "' ssh ssh ssh")
        got = self.count(command)
        self.assertEqual(got["kind"], "none")
        self.assertEqual((got["index"], got["read"]), (1, ["ssh"]))


if __name__ == "__main__":
    unittest.main()
