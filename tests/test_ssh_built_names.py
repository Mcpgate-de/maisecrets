"""#309: an ssh-family name that the shell builds at run time. Each line of BUILT gave none on next 5f0871d2 and asks
now (ssh_net, the last net of a line): a brace expansion, expansions joined to each other or to letters, a ${…} that
changes a value or names a default, an array that a line joins, a decoder whose output runs, and a glob behind a
launcher with an option value. Each one runs the ssh-family call in bash, zsh and ksh (Gate B of !1039, a stand-in ssh
that only prints). DATA lines run no ssh-family call and keep the verdict they had on next. Synthetic text,
classified only, never run."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401

from _timing import assert_linear  # noqa: E402
from maisecrets import ssh_consent, ssh_net  # noqa: E402
from maisecrets.shell_commands import _parse_for_consent as parse  # noqa: E402
from test_ssh_substitution_chain import _assert_valid_bash  # noqa: E402

B = "\\"
PAD = "; : " + "a" * (ssh_consent.MAX_READ + 100)


def verdict(command: str):
    return ssh_consent.classify(command, parse)


def kind(command: str) -> str:
    return verdict(command).kind


BUILT = {
    "a brace expansion": ["s{s,}h h reboot", "{s,}sh h reboot", "s{s,x}h h reboot", "{ssh,h,reboot}",
                          "sc{p,x} a h:b", "bash -c 's{s,}h h reboot'", "x=$(s{s,}h h reboot)"],
    "one letter beside an expansion": ["s${x:-s}h h reboot", "$(echo ss)h h reboot", "s$(echo s)h h reboot",
                                       "`echo ss`h h reboot", "s$x h reboot", "${x}h h reboot", "r${x}c a h:b"],
    "expansions joined, a changed value, a default, an array": [
        "$x$y h reboot", "\"$x\"\"$y\" h reboot", "${x/X/s} h reboot", "${x//X/s} h reboot", "${x#X} h reboot",
        "${x:1} h reboot", "${y:-ssh} h reboot", "${y:=/usr/bin/ssh} h reboot",
        "a=(s s h); IFS=; \"${a[*]}\" h reboot", "IFS=; a=(s s h); ${a[*]} h reboot",
        "c=(ssh -p 22); \"${c[@]}\" h reboot", "x=$(echo hss | rev); $x h reboot"],
    "a decoder whose output runs": [
        "echo hss | rev | sh", "echo c3No | base64 -d | sh", "echo c3No | base64 --decode | bash",
        "echo hss | rev | sudo sh", "echo tti | tr a-z ra-z | sh", "$(echo hss | rev) h reboot",
        "`echo hss | rev` h reboot", "eval \"$(echo hss | rev) h reboot\"", "bash <(echo 'hss h' | rev)",
        "source <(echo c3No | base64 -d)"],
    "a launcher with an argument before the program": [
        "nice -n 5 s?h h reboot", "timeout 5 s?h h reboot", "sudo -u root s{s,}h h reboot",
        "env -u X s{s,}h h reboot", "timeout -s KILL 5 $x$y h reboot", "find . -exec s{s,}h h reboot " + B + ";",
        "xargs -n 1 s{s,}h h"],
    "a heredoc that a shell reads": ["sh <<'EOF'\ns{s,}h h reboot\nEOF", "cat <<EOF | sh\n$x$y h reboot\nEOF",
                                     "bash <<EOF\necho hss | rev | sh\nEOF"],
}

DATA = {"none": ["echo s{s,}h", "ls {a,b}.txt", "mkdir -p x/{a,b}", "printf '%s' ss", "echo $(echo ss)h",
                 "echo hss | rev", "echo c3No | base64 -d", "echo ls | sh", "nice -n 5 ls", "$x h reboot",
                 "\"$x\" h reboot", "${x} h reboot", "$cmd -la", "cmd=ls; $cmd -la", "\"$@\"", "$EDITOR file",
                 "$SHELL -c ls", "${CC:-cc} -o x x.c", "${SHELL:-/bin/sh} -c ls", "$PYTHON -m pip install x",
                 "for f in a b; do $f; done", "timeout ${t}s make test", "sleep ${n}s", "* @org/team-backend",
                 "[A-Z_]* x", "$(git rev-parse --show-toplevel)/scripts/run.sh", "$(python3 -c 'print(1)')/bin/x",
                 "./${name}.sh", "${VENV}/bin/python -m x", "find . | sed 's/a/b/' | xargs rm",
                 "cat x | sed 's/a/b/' | sort", "a=(ls -la); \"${a[@]}\"", "echo {s,}sh", "echo ${#x}",
                 "find . -exec {} " + B + ";", "xargs -I {} {} x",
                 "grep ssh file", "cat > x.sh <<'EOF'\n${SSH:-ssh} h reboot\n$a$b x\nEOF",
                 "cat <<EOF\ns{s,}h h\nEOF\necho done"],
        "unknown": ["x=ssh; echo $x", "echo ${x:-s}sh"]}


class BuiltNameTests(unittest.TestCase):
    def test_each_built_name_and_each_decoder_asks(self):
        for group, lines in BUILT.items():
            for line in lines:
                with self.subTest(group=group, line=line):
                    _assert_valid_bash(self, line)
                    self.assertEqual(kind(line), "unknown")

    def test_each_form_asks_over_the_length_limit(self):
        for lines in BUILT.values():
            for line in lines:
                with self.subTest(line):
                    self.assertEqual(kind(line + PAD), "unknown")
        self.assertEqual(kind("echo s{s,}h" + PAD), "none")

    def test_data_keeps_its_verdict(self):
        for want, lines in DATA.items():
            for line in lines:
                with self.subTest(line):
                    self.assertEqual(kind(line), want)

    def test_the_reason_names_the_form(self):
        self.assertEqual(verdict("s{s,}h h reboot").why, ssh_net._WHY["built"])
        self.assertEqual(verdict("echo hss | rev | sh").why, ssh_net._WHY["decoded"])
        v = verdict("ssh h0 uptime; $x$y h1 reboot")
        self.assertEqual((v.kind, v.hosts), ("unknown", ["h0"]))

    def test_a_javascript_template_that_builds_the_program_asks(self):
        for line in ("osascript -l JavaScript -e 'app.doShellScript(`s${\"s\"}h h reboot`)'",
                     "osascript -l JavaScript -e 'var a=\"ss\"; app.doShellScript(`${a}h h reboot`)'"):
            with self.subTest(line):
                self.assertEqual(kind(line), "unknown")
        self.assertEqual(kind("osascript -l JavaScript -e 'app.doShellScript(`echo ssh ${x}`)'"), "none")

    def test_a_printed_deny_pattern_does_not_deny(self):
        asks = "sudo -s 'ssh h reboot'" + PAD + "; "
        self.assertEqual(kind(asks + "echo $'" + B + "x72m -rf /'"), "unknown")
        self.assertEqual(kind(asks + "printf '%s' $'" + B + "x72m -rf /'"), "unknown")
        for tail in ("echo $'" + B + "x72m -rf /' | sh", "eval $'" + B + "x72m -rf /'",
                     "echo x; eval $'" + B + "x72m -rf /'"):
            with self.subTest(tail):
                self.assertEqual(kind(asks + tail), "deny")


class BuiltNameLinear(unittest.TestCase):
    def test_each_new_path_reads_in_linear_time(self):
        for make in (lambda n: "x{a,b}y z; " * (n // 11),
                     lambda n: "echo $(echo a | rev); " * (n // 22),
                     lambda n: "nice -n 5 l?s; " * (n // 15),
                     lambda n: "a=(x y); ${a[*]} q; " * (n // 20),
                     lambda n: "echo a | rev | cat; " * (n // 20),
                     lambda n: "x" + "[" * n,
                     lambda n: "x" + "{a," * (n // 3),
                     lambda n: "x${" * (n // 3),
                     lambda n: "x$(" * (n // 3),
                     lambda n: "`" * n,
                     lambda n: "$a" * (n // 2) + "x" * 12,
                     lambda n: "x{a,b}{c,d}{e,f}" * (n // 16),
                     lambda n: "rev | " * (n // 6) + "cat",
                     lambda n: "echo $(rev $(rev `rev`)); " * (n // 26),
                     lambda n: "cat <<E\nx{a,b}\nE\n" * (n // 18),
                     lambda n: "cat <<E\n" * (n // 8),
                     lambda n: "cat <<E <<F\n" * (n // 12),
                     lambda n: "sh <<E " * (n // 7) + "\nx",
                     lambda n: "cat <<E " * (n // 8) + "\nx",
                     lambda n: "q" + "{a,b}$x" * (n // 7),
                     lambda n: "q" + "?" * (n - 1)):
            with self.subTest(make(40)):
                big = make(8000)
                self.assertLessEqual(len(big), ssh_consent.MAX_READ)
                with mock.patch.object(ssh_net, "_scan", wraps=ssh_net._scan) as seen:
                    kind(big[:1] + big[1:])
                self.assertTrue(seen.called)
                assert_linear(self, kind, make, 8000)

    def test_the_new_path_over_the_length_limit_costs_linear_time(self):
        assert_linear(self, kind, lambda n: "x{a,b}y $(echo a | rev) z; " * (n // 28), 64000)


if __name__ == "__main__":
    unittest.main()
