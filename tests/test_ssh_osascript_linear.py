"""#303: C21 reads an osascript line with many ssh words in linear time. Before, each word read every string of the
part again and classified each string that held it (`osascript -e 'do shell script "echo ssh"' ssh ssh …` took 6 s at
8 KB, near the 7 s watchdog). Now the words and strings of a part are read once per line, and each spelling of the
word once per part. Synthetic text, classified only, never run."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

ECHO = " -e 'do shell script \"echo ssh\"'"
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
                       + "".join(f"\"echo pssh.a{i}\" " for i in range(n)) + "'", 420, "none"),
}


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


class OsascriptLinear(unittest.TestCase):
    def test_each_shape_is_read_in_linear_time(self):
        for name, (make, n, verdict) in SHAPES.items():
            with self.subTest(name):
                self.assertLessEqual(len(make(n)), ssh_consent.MAX_READ)
                self.assertEqual(kind(make(64)), verdict)
                assert_linear(self, kind, make, n)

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


if __name__ == "__main__":
    unittest.main()
