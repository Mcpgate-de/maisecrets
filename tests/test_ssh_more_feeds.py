"""#304: more ways to feed code to a shell, and names built at run time. Each line of FEED_GAPS gave none on next
59fad05c and asks now (ssh_net, the last net of a line). Each one runs the ssh-family call: checked in bash 3.2,
zsh, ksh93, csh and tcsh with a stand-in ssh that only prints (fish, yash, posh, oksh and runuser are not on the
test machine; their -c reads code as sh does). PINNED lines asked on next already and keep it. QUIET lines run no
ssh-family call and keep their verdict. Synthetic text, classified only, never run."""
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

B = "\\"
Q = "s''sh h reboot"                         # the name split by quotes, as the issue writes it
R = "s''sh h ls"


def kind(command: str) -> str:
    return ssh_consent.classify(command, parse).kind


FEED_GAPS = {
    "a here-string without a blank, or before the shell": [
        "sh<<<'" + Q + "'", "<<<'" + Q + "' sh", "sh<<<'" + R + "'", "bash<<<'" + Q + "'"],
    "a process substitution that a shell runs or sources": [
        "bash <(echo '" + Q + "')", "sh <(printf '%s" + B + "n' '" + Q + "')", "source <(echo '" + Q + "')",
        ". <(echo '" + Q + "')", "bash <(echo '" + R + "')"],
    "text that a pipe gives to a shell, also behind a launcher or another source": [
        "echo '" + Q + "' | tee /dev/null | sh", "{ echo '" + Q + "'; } | sh", "sudo echo '" + Q + "' | sh",
        "command echo '" + Q + "' | sh", "env echo '" + Q + "' | sh", "env -S 'echo " + Q + "' | sh",
        "cat <<< '" + Q + "' | sh", "echo '" + R + "' | tee /dev/null | sh"],
    "a heredoc into a shell": [
        "sh <<'EOF'\n" + Q + "\nEOF", "sh <<EOF\n" + Q + "\nEOF", "bash -s <<'EOF'\n" + Q + "\nEOF"],
    "su and runuser with -lc, a glued -c and --session-command": [
        "su -lc '" + Q + "'", "su -c'" + Q + "'", "su --session-command '" + Q + "'",
        "su --session-command='" + Q + "'", "runuser -lc '" + Q + "'", "su -lc '" + R + "'"],
    "sudo -s and -i with code": [
        "sudo -s 'ssh h reboot'", "sudo -i 'ssh h reboot'", "sudo -s 'ssh h ls'", "sudo -u root -s 'ssh h reboot'",
        "sudo --login 'ssh h reboot'", "sudo --shell 'ssh h reboot'", "sudo -Hs 'ssh h reboot'",
        "sudo -s '" + Q + "'", "doas -s 'ssh h reboot'",
        # gate round 1: a second sudo on the line, -- before the code, sudo as the operand of sudo
        "sudo -i; sudo -s 'ssh h reboot'", "sudo -s ls && sudo -s 'ssh h reboot'", "sudo -s -- 'ssh h reboot'",
        "sudo sudo -s 'ssh h reboot'",
        # gate round 2: a sudo in quotes before the real one; its option takes a word that runs into the next command
        "echo 'sudo -u x'; sudo -s 'ssh h reboot'", "echo 'sudo -g x'; sudo -i 'true; " + Q + "'",
        "echo 'sudo --user x'; sudo -s 'true; ssh h reboot'",
        # gate round 3: a real quoted value with ; & | in it, and a sudo in a $(…) of the value
        "sudo -p 'Password; please' -s 'ssh h reboot'", "sudo -u 'a;b' -s 'ssh h reboot'",
        "sudo -p 'pw|' -i 'ssh h reboot'", "sudo -p \"a&b\" -s 'ssh h reboot'",
        "sudo --prompt 'a;b' -s 'ssh h reboot'", "sudo -s -p 'a;b' 'ssh h reboot'",
        "sudo -u root -p 'x;y' -i 'ssh h reboot'", "sudo -u \"$(sudo -s 'ssh h reboot')\" ls"],
    "an ANSI-C escape in the code of -c or eval": [
        "bash -c $'s" + B + "x73h h reboot'", "bash -c $'" + B + "x73sh h reboot'", "eval $'" + B + "x73sh h reboot'",
        "bash -c $'" + B + "163sh h reboot'", "sh -lc $'" + B + "x73sh h reboot'", "eval $'" + B + "x73sh h ls'",
        "printf '" + B + "163sh h reboot' | sh"],
    "shells off the list of next, ksh -T and glob or built shell names": [
        "yash -c '" + Q + "'", "posh -c '" + Q + "'", "csh -c '" + Q + "'", "tcsh -c '" + Q + "'",
        "rbash -c '" + Q + "'", "oksh -c '" + Q + "'", "ksh -T 0 -c '" + Q + "'", "b*sh -c '" + Q + "'",
        "/bin/b?sh -c '" + Q + "'", "`echo bash` -c '" + Q + "'", "$(echo bash) -c '" + Q + "'"],
    "a program name built by a substitution or a variable": [
        "$(printf s)sh h reboot", "\"$(printf s)sh\" h reboot", "`printf s`sh h reboot", "$(printf s)sh h ls",
        "ssh$x h1 reboot", "ssh${x} h1 reboot", "ssh\"$x\" h1 reboot", "ssh$1 h1 reboot", "scp$x a h1:b",
        "bash -c \"$(echo '" + Q + "')\"",
        # a closing backtick of a later pass does not move the count of the earlier name (one cursor per pass)
        "ss`printf h` h reboot; echo `true``ss`"],
    "a glob in the program word": [
        "/usr/bin/s[s]h h reboot", "s[s]h h reboot", "/usr/bin/ss* h reboot", "/usr/bin/ss? h ls",
        "sudo /usr/bin/s[s]h h reboot", "/usr/bin/s[^x]h h reboot", "/usr/bin/ss[[:alpha:]] h reboot",
        "s[!x]h h reboot"],
    "a variable that holds the program": [
        "x=ssh; find . -exec sh -c \"$x h reboot\" " + B + ";", "x=ssh; bash -c \"$x h reboot\"",
        "x='ssh -p 22'; find . -exec sh -c \"$x h reboot\" " + B + ";", "x=/usr/bin/ssh; bash -c \"$x h reboot\"",
        "x=ssh>/dev/null; bash -c \"$x h reboot\"", "echo \u0130\u0130\u0130; x=ssh; bash -c \"$x h reboot\""],
    "an osascript that this hook cannot read": [
        "echo x | xargs osascript -e 'do shell script \"ss\" & \"h h reboot\"'",
        "find . -exec osascript -e 'do shell script \"ssh h reboot\"' " + B + ";",
        "echo 'do shell script \"ssh h reboot\"' | osascript",
        "cat <<EOF | osascript\ndo shell script \"ssh h reboot\"\nEOF",
        "osascript <(echo 'do shell script \"ssh h reboot\"')",
        "osascript -e 'do shell script \"ss\" ¬\n & \"h h reboot\"'",
        "osascript -e 'set a to \"ss\"\ndo shell script a & \"h h reboot\"'",
        "osascript -l JavaScript -e 'app.doShellScript(\"ss\".concat(\"h h reboot\"))'",
        "osascript -l JavaScript -e 'app.doShellScript([\"ss\",\"h h reboot\"].join(\"\"))'",
        "osascript -l JavaScript -e 'app.doShellScript(String.fromCharCode(115)+\"sh h reboot\")'",
        "osascript -l JavaScript -e 'app.doShellScript(\"" + B + "163sh h reboot\")'",
        "osascript -e 'on run argv' -e 'do shell script (item 1 of argv) & \" h reboot\"' -e 'end run' ssh",
        "osascript <<A; cat <<B\ndo shell script \"ssh h reboot\"\nA\nhello\nB"],
}

DENY = ["bash -lc \"find . -exec " + Q[:-7] + " h $'" + B + "x72m -rf /' " + B + ";\"",
        "bash -c $'ssh h " + B + "x72m -rf /'", "eval $'ssh h " + B + "x72m -rf /'"]

PINNED = ["sh<<<'ssh h reboot'", "bash <(echo 'ssh h reboot')", "echo 'ssh h reboot' | tee /dev/null | sh",
          "sh <<'EOF'\nssh h reboot\nEOF", "su -lc 'ssh h reboot'", "su -c'ssh h reboot'",
          "su --session-command 'ssh h reboot'", "runuser -lc 'ssh h reboot'", "su root foo -c 'ssh h reboot'",
          "su root foo -c '" + Q + "'", "sudo -s ssh h reboot", "sudo -i ssh h reboot",
          "yash -c 'ssh h reboot'", "csh -c 'ssh h reboot'", "ksh -T 0 -c 'ssh h reboot'",
          "fish -lc'ssh h reboot'", "fish -iC'ssh h reboot'", "fish -lC'ssh h reboot'", "fish -d x -c 'ssh h reboot'",
          "fish -p f -c 'ssh h reboot'", "fish --debug-output f -c 'ssh h reboot'",
          "find . -exec " + B + "ssh h reboot " + B + ";", "ksh 'true; ssh h reboot'", "b*sh -c 'ssh h reboot'",
          "`echo bash` -c 'ssh h reboot'", "echo 's''sh other reboot' | sh", "fish -C's''sh h reboot'",
          "bash -c \"$(echo 'ssh h reboot')\"",
          "osascript -e 'do shell script \"ss\" & \"h h reboot\"'",
          "osascript <<'EOF'\ndo shell script \"ssh h reboot\"\nEOF",
          "osascript -e 'do shell script \"true\"\ndo shell script \"ssh h reboot\"'"]

QUIET = {"none": ["echo hello", "sleep ${n}s", "timeout ${t}s make test", "grep -E \"(ba|z)sh\" /etc/shells",
                  "ls s*", "for f in s*.txt; do wc -l \"$f\"; done", "sudo -i", "sudo -s", "sudo -u root -s",
                  "sudo systemctl restart nginx", "host=ssh.example.org; ping -c1 $host", "cmd=ls; $cmd -la",
                  "osascript -e 'display notification \"done\" with title \"build\"'",
                  "osascript -e 'do shell script \"ls\"'", "echo $'tab" + B + "there'",
                  "printf 'a" + B + "tb" + B + "n'", "echo 'quoted s''tring'", "python3 -c 'print(\"a\" + \"b\")'",
                  "ssh -G web1",
                  "eval \"$(ssh-agent -s)\"", "git commit -m 'fix: the parser'", "sh 'true; ssh h reboot'",
                  # a closing backtick opens nothing; a glob with no letter of a name matches no ssh-family program
                  "git commit -m 'Use `ssh` for deploys'", "* @org/team-backend", "[A-Z_]* x", "f=/opt/a*; cat $f",
                  # the written-out word keeps the quotes of the line in pairs: echo "ssh" && echo "…", not
                  # echo "ssh && echo "…", whose ssh call is a command word
                  "echo \"s\"sh && echo \"done; ssh h reboot\"",
                  # a class or an extglob outside the program word, or one that matches no ssh-family name
                  "ls s[^x]h", "cat ss[[:alpha:]]", "x[^y]z", "ls +(a)", "sudo -s echo hi", "sudo -- ls -s",
                  "a=sshx; $a h",
                  # an option value is not taken from the next command or from a quote that runs into it
                  "sudo -s -u; echo ssh", "echo 'sudo -s -u x'; echo 'ssh'", "echo 'sudo -s --user x'; echo 'ssh'",
                  # a second quoted value with ; in it ends the walk: that walk began in quotes
                  "echo 'sudo -s -u x'; echo 'sudo -u y'; echo 'ssh'",
                  "echo 'sudo -s --user x'; echo 'sudo --user y'; echo 'ssh'",
                  "echo 'sudo -s -u x'; echo 'sudo -u y'; echo 'z q' ssh 'b'"],
         "read": ["ssh web1 uptime", "ssh web1 'df -h'", "\\ssh web1 uptime",
                  "ssh h0 uptime; osascript -e 'app.doShellScript(`echo ssh`)'"],
         "write": ["ssh h reboot", "ssh web1 \"sudo systemctl status nginx\"", "rsync -az ./dist/ web1:/srv/app/",
                   "\\ssh h reboot", "sudo -i; ssh h reboot"]}

# the hosts of the reader stay when the net raises the verdict; a written-out word adds its own call
HOSTS = {"ssh h0 uptime; s''sh h1 reboot": ("write", ["h0", "h1"]),
         "ssh h1 reboot; s''sh h2 reboot": ("write", ["h1", "h2"]),
         "ssh h0 uptime; s''sh h1 uptime": ("read", ["h0", "h1"]),
         "ssh h0 reboot; $(printf s)sh h1 reboot": ("unknown", ["h0"]),
         "ssh h0 uptime; echo 's''sh h1 reboot' | sh": ("unknown", ["h0"]),
         "ssh h0 uptime; sudo -s 'ssh h1 reboot'": ("unknown", ["h0"]),
         "ssh h0 uptime; s[s]h h1 reboot": ("unknown", ["h0"]),
         "s''sh h1 " + B + "& ;": ("unknown", ["h1"]),       # the second reading asks and names no host
         # the view decodes an escape outside quotes too (printf and echo -e read it): the word adds its host
         "s" + B + "x73h h1 uptime": ("read", ["h1"]),
         "ssh h0 reboot; s" + B + "x73h h1 reboot": ("write", ["h0", "h1"])}


class MoreFeedsTests(unittest.TestCase):
    def test_each_form_of_the_issue_asks(self):
        for group, lines in FEED_GAPS.items():
            for line in lines:
                with self.subTest(group=group, line=line):
                    _assert_valid_bash(self, line)
                    self.assertEqual(kind(line), "unknown")

    def test_a_deny_pattern_in_an_ansi_c_escape_denies(self):
        for line in DENY:
            with self.subTest(line):
                _assert_valid_bash(self, line)
                self.assertEqual(kind(line), "deny")

    def test_the_forms_that_asked_on_next_keep_the_ask(self):
        for line in PINNED:
            with self.subTest(line):
                self.assertIn(kind(line), ("unknown", "deny"))

    def test_lines_that_start_no_ssh_family_call_keep_their_verdict(self):
        for want, lines in QUIET.items():
            for line in lines:
                with self.subTest(line):
                    self.assertEqual(kind(line), want)

    def test_an_approved_host_does_not_carry_a_hidden_call(self):
        # a write to h1 asks once per host; the second call to h2 hides behind quotes and must ask each time
        for tail in ("echo '" + Q.replace(" h ", " h2 ") + "' | sh", "sudo -s 'ssh h2 reboot'", "ssh$x h2 reboot",
                     "$(printf s)sh h2 reboot"):
            line = "ssh h1 reboot; " + tail
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")

    def test_an_extglob_or_a_class_in_the_program_word_asks(self):
        # ksh93 reads extglob by default, bash with shopt -s extglob (bash -n refuses it without the option)
        for line in ("/usr/bin/s+(s)h h reboot", "/usr/bin/s@(s)h h reboot", "s*(s)h h reboot", "env s?(s)h h ls",
                     "ss[[:alpha:]] h reboot", "s[^x]h h reboot"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        for line in ("echo s+(s)h", "ls +(a)h", "x@(y)z h"):
            with self.subTest(line):
                self.assertEqual(kind(line), "none")

    def test_a_written_out_word_keeps_the_whole_escape_of_its_last_character(self):
        from maisecrets import ssh_net
        for line, want in (("echo 'ss" + B + "x68'", "echo 'ssh'"), ("echo s" + B + "163" + B + "x68 x", "echo ssh x"),
                           ("echo 's''s" + B + "u0068' x", "echo 'ssh''' x")):
            with self.subTest(line):
                self.assertEqual(ssh_net._hidden(line, *ssh_net._view(line)), want)

    def test_the_net_keeps_each_host_of_the_reader_and_never_gives_less(self):
        from maisecrets.ssh_consent import _RANK, _classify_pass
        lines = [ln for lines in (*FEED_GAPS.values(), *QUIET.values(), PINNED, DENY) for ln in lines] + list(HOSTS)
        for line in lines:
            with self.subTest(line):
                first, net = _classify_pass(line, parse), ssh_consent.classify(line, parse)
                self.assertGreaterEqual(_RANK[net.kind], _RANK[first.kind])
                self.assertLessEqual(set(first.hosts), set(net.hosts))
        for line, (want, hosts) in HOSTS.items():
            with self.subTest(line):
                v = ssh_consent.classify(line, parse)
                self.assertEqual((v.kind, v.hosts), (want, hosts))

    def test_a_hidden_call_beside_an_autonomous_host_still_asks_in_the_hook(self):
        from unittest import mock

        from _hygiene import CLAUDE
        from maisecrets import consent_lessons, consent_store, hooks
        from maisecrets.vault import HOME

        def clean():
            for f in ("audit.log", consent_store.STORE, consent_lessons.STORE):
                if os.path.exists(os.path.join(HOME, f)):
                    os.unlink(os.path.join(HOME, f))
            hooks._live_cache.clear()
        self.addCleanup(clean)
        cfg = {**hooks.load_config(), "ssh_consent": True, "ssh_autonomous_hosts": ["h1"]}

        def decide(command: str) -> "str | None":
            payload = {"tool_name": "Bash", "tool_input": {"command": command}, "session_id": "S304", **CLAUDE}
            with mock.patch.object(hooks, "load_config", return_value=cfg):
                return hooks.pre_tool(payload).get("hookSpecificOutput", {}).get("permissionDecision")
        self.assertIsNone(decide("ssh h1 reboot"), "h1 runs without a question: the test below can fail")
        for tail in ("s''sh h2 reboot", "echo 's''sh h2 reboot' | sh", "sudo -s 'ssh h2 reboot'",
                     "$(printf s)sh h2 reboot", "s[s]h h2 reboot"):
            with self.subTest(tail):
                self.assertEqual(decide("ssh h1 reboot; " + tail), "ask")

    def test_a_line_over_the_length_limit_asks_for_a_built_name_a_glob_or_an_osascript(self):
        pad = "; : " + "a" * (ssh_consent.MAX_READ + 100)
        for line in ("$(printf s)sh h reboot", "/usr/bin/s[s]h h reboot", "osascript -e 'do shell script \"ls\"'",
                     "printf '" + B + "163sh h reboot' | sh"):
            with self.subTest(line):
                self.assertEqual(kind(line + pad), "unknown")
        self.assertEqual(kind(": " + "a" * (ssh_consent.MAX_READ + 100)), "none")
        self.assertEqual(kind("echo " + "hello " * 1600), "none")

    def test_each_check_of_the_net_costs_linear_time(self):
        from unittest import mock

        from maisecrets import ssh_net
        for helper, make in (
                ("_hidden", lambda n: "echo 'a''b' " * (n // 12)),
                ("_hidden", lambda n: "printf '" + B + "x61" + B + "141' " * (n // 18)),
                ("_glued", lambda n: "echo $(a)b ${c}d `e`f " * (n // 22)),
                ("_glued", lambda n: "echo $(" * (n // 7) + "s"),
                ("_glob", lambda n: "ls s* ss? [s]x; " * (n // 16)),
                ("_glob", lambda n: "s*" * (n // 2)),
                ("_sudo", lambda n: "sudo -u r -H x; " * (n // 16)),
                ("_sudo", lambda n: "sudo -s " * (n // 8) + "'echo x'"),
                ("_sudo", lambda n: "echo '" + "sudo -u " * (n // 8) + "'"),      # gate round 1: B1
                ("_sudo", lambda n: "sudo -s ls; " * (n // 12) + "true"),
                ("_sudo", lambda n: "echo 'sudo -u x'; " * (n // 18)),             # round 3: a walk again
                ("_sudo", lambda n: "sudo -p 'a;b' -u 'c;d' -s x; " * (n // 30)),
                ("_var", lambda n: "a=b; echo $a; " * (n // 14)),
                ("_var", lambda n: "echo '" + "a=(" * (n // 3) + "'"),            # B2
                ("_osa", lambda n: "osascript -e 'do shell script \"ls\"'; " * (n // 38)),   # B3
                ("_glob", lambda n: "s[^x]h s+(s)h " * (n // 14)),
                ("_hidden", lambda n: "echo '" + ("ss" + B + "x68 ") * (n // 7) + "'"),
                ("_osa", lambda n: "osascript -e 'display notification \"x\"'; " * (n // 44)
                 + "osascript -e 'do shell script \"ls\"'")):
            with self.subTest(make(40)):
                big = make(8000)
                self.assertLessEqual(len(big), ssh_consent.MAX_READ)
                with mock.patch.object(ssh_net, helper, wraps=getattr(ssh_net, helper)) as seen:
                    kind(big[:1] + big[1:])
                self.assertTrue(seen.called, helper)
                assert_linear(self, kind, make, 8000)

    def test_the_view_over_the_length_limit_costs_linear_time(self):
        assert_linear(self, kind, lambda n: "echo 'a''b' $(c)d " * (n // 18), 64000)
        # gate round 2: İ.lower() is 2 characters; an offset of the view must not point into a lowered copy
        assert_linear(self, kind, lambda n: "\u0130" * (n // 2) + ";" + "a=b; " * (n // 10), 128000)


if __name__ == "__main__":
    unittest.main()
