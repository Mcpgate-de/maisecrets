"""#292: the patterns of C21 read a command in linear time. The client's 10 s timeout lets a command run, and a pattern
holds the GIL, so the hook's watchdog cannot answer first: a slow pattern fails open. The rm pattern of the deny list
was exponential (`-{1,2}[\\w-]+` read each `--a` two ways: 26 options took 12 s); the dd, mkfs and wipefs patterns, the
installer pattern, the loop patterns and the expansion pattern scanned the rest of the text again from each candidate
(quadratic, 0.1 to 0.3 s at the cap of 8192 characters); the line pattern of a sourced file read a run of blanks after a
comment in two ways (quadratic in the file, up to 256 KB). Synthetic text, classified only, never run."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent, ssh_files  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402

# the slack of the growth checks: a quadratic pattern costs 0.1 to 0.3 s at the cap, the rest of classify 0.02 s
SLACK = 0.02


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


def cpu_once(command: str) -> float:
    """The CPU time of the first call: a second call of the same text can come from a cache."""
    t = time.process_time()
    kind(command)
    return time.process_time() - t


class LinearPatterns(unittest.TestCase):
    def grows_linearly(self, make, n):
        assert_linear(self, kind, make, n, slack=SLACK)

    def test_rm_options_are_read_in_linear_time(self):
        # 22 options took 0.9 s of CPU (doubles per option), so the bound comes first: the growth check calls n = 64
        self.assertLess(cpu_once("ssh web1 rm " + "--a " * 22 + "x"), 0.25)
        self.grows_linearly(lambda n: "ssh web1 rm " + "--a " * n + "x", 2000)

    def test_settings_before_ssh_are_read_in_linear_time(self):
        # the sudo check read each `LC_ALL==C` two ways: 22 of them took 0.6 s (doubles per setting)
        self.assertLess(cpu_once("LC_ALL==C " * 22 + "ssh web1 uptime"), 0.25)
        self.assertLess(cpu_once("LC_ALL==C " * 22 + "ssh -V"), 0.25)
        self.grows_linearly(lambda n: "LC_ALL==C " * n + "ssh web1 uptime", 800)
        self.assertEqual(kind("LC_ALL==C sudo -u bob ssh web1 uptime"), "unknown")

    def test_dd_mkfs_and_wipefs_scan_one_simple_command_once(self):
        self.grows_linearly(lambda n: "ssh web1 echo '" + "dd " * n + "of=/dev/null'", 2600)
        self.grows_linearly(lambda n: "ssh web1 echo '/dev/ " + "mkfs " * n + "'", 1600)
        self.grows_linearly(lambda n: "ssh web1 echo '/dev/ " + "wipefs " * n + "'", 1160)

    def test_the_deny_list_denies_as_before(self):
        for command in ("ssh web1 rm -rf /", "ssh web1 rm --no-preserve-root -rf /", "ssh web1 'rm -r -f --a /*'",
                        "ssh web1 dd if=/dev/zero of=/dev/sda", "ssh web1 'dd bs=1M dd of=/dev/sda'",
                        "ssh web1 'mkfs.ext4 -t ext4 /dev/sdb'", "ssh web1 'wipefs -a /dev/sdb'",
                        "ssh web1 'echo dd x; dd\nof=/dev/sda'", "ssh web1 'rm -rf /;ls'",
                        # a later word before a line break: the second branch of _deny_word
                        "ssh web1 'dd x dd\nof=/dev/sda'", "ssh web1 'mkfs x mkfs.ext4\n/dev/sdb'",
                        "ssh web1 'wipefs x wipefs\n/dev/sdb'"):
            with self.subTest(command):
                self.assertEqual(kind(command), "deny")
        for command in ("ssh web1 dd if=/dev/vda of=/dev/null", "ssh web1 'rm -r /x'", "ssh web1 'rm ---- x'",
                        "ssh web1 'dd x; of=/dev/sda'", "ssh web1 'mkfs.ext4 x; ls /dev/'"):
            with self.subTest(command):
                self.assertNotEqual(kind(command), "deny")

    def test_an_installer_word_is_found_in_linear_time(self):
        self.grows_linearly(lambda n: "PATH=/usr/bin:$PATH; ssh web1 echo \"" + "(" * n + "\"", 8000)
        self.grows_linearly(lambda n: "PATH=/usr/bin:$PATH; ssh web1 echo '" + "apt " * n + "'", 2000)

    def test_a_loop_is_read_in_linear_time(self):
        self.grows_linearly(lambda n: "for h in a b; do ssh $h uptime; done" + "\n" * n + "x", 8000)
        self.grows_linearly(lambda n: "echo '" + "\n" * n + "'; for s in sh bash; do $s /tmp/a; done; grep 'ssh x' f",
                            8000)

    def test_an_expansion_that_sets_a_variable_is_found_in_linear_time(self):
        self.grows_linearly(lambda n: "echo \"" + "((" * n + "\"; ssh web1 uptime", 4000)

    def test_the_strings_of_an_applescript_are_found_in_linear_time(self):
        self.grows_linearly(lambda n: "osascript -e '\"" + "\\\"" * n + "' -e 'do shell script \"ssh web1 uptime\"'",
                            4000)

    def test_the_function_names_of_a_query_are_found_in_linear_time(self):
        self.grows_linearly(lambda n: "ssh web1 \"sqlite3 -readonly /srv/a.db 'select " + "a" * n + "'\"", 8000)

    def test_a_trap_that_sends_a_signal_is_found_in_linear_time(self):
        self.grows_linearly(lambda n: "trap 'echo " + ";" * n + "' EXIT; ssh web1 uptime", 8000)

    def test_text_for_a_file_or_a_request_is_read_in_linear_time(self):
        self.grows_linearly(lambda n: "\n" * n + "echo 'ssh web1' > notes.md", 8000)
        self.grows_linearly(lambda n: "( " * n + "cat > notes.md <<'EOF'\nssh web1\nEOF", 4000)
        self.grows_linearly(lambda n: "curl " + "a" * n + " -d 'ssh web1 uptime'", 8000)

    def test_a_number_a_path_and_shell_code_are_read_in_linear_time(self):
        self.grows_linearly(lambda n: "ssh web1 sleep " + "0" * n + "x", 8000)          # 1.9 s at the cap before
        self.grows_linearly(lambda n: "PYTHONPATH=" + "a/" * n + "ms-ssh! python3 x.py", 4000)
        self.grows_linearly(lambda n: "bash -c 'true" + "\n" * n + "x' _ ssh web1", 8000)

    @unittest.skipUnless(ssh_files.checks_here(), "the hook reads no sourced file on Windows")
    def test_a_sourced_file_is_read_in_linear_time(self):
        home = tempfile.mkdtemp(prefix="ms-292-")
        self.addCleanup(shutil.rmtree, home, True)
        paths = {}

        def make(n):
            if n not in paths:
                paths[n] = os.path.join(home, f"blanks{n}.env")
                with open(paths[n], "w", newline="") as f:
                    f.write("A=b #" + " " * n + "\r\n")
            return f"source {paths[n]}; cat > notes.md <<'EOF'\nDOCKER_HOST is data\nEOF"     # as test_ssh_files

        assert_linear(self, kind, make, 24000, slack=SLACK)


if __name__ == "__main__":
    unittest.main()
