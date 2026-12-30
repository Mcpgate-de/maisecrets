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
        "xargs -n 1 s{s,}h h", "sudo --user root s{s,}h h reboot", "sudo --user=root s{s,}h h reboot",
        "timeout --signal KILL 5 s{s,}h h reboot", "timeout --signal=KILL 5 s{s,}h h reboot"],
    "round 2: a pipe before a line break, a changed case or an indirect name, a path, a long name": [
        "echo hss | rev |\nsh", "${x,,} h reboot", "${x^^} h reboot", "${!x} h reboot", "./s{s,}h h reboot",
        "/opt/x/s{s,}h h reboot", "ss{h,x}-copy-id h", "bash -c 'true; s{s,}h h reboot'"],
    "round 3: a substitution in double quotes, an escaped quote in $'…', a reserved word": [
        "echo \"$(true; s{s,}h h reboot)\"", "echo $'a" + B + "'b'; s{s,}h h reboot", "if s{s,}h h reboot; then :; fi",
        "git log --format='a; b' && sudo bash -c 'true; s{s,}h h reboot'"],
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
                 "cat <<EOF\ns{s,}h h\nEOF\necho done",
                 # round 2 (Gate B r1): a quoted ; starts no command; a program that only edits text is no decoder;
                 # sh -c runs its code, not the text of the pipe; a ; ends the pipe; one expansion without a letter
                 "git log --format='subject; $x$y'", "python3 -c 'print(\"subject; $x$y\")'",
                 "git commit -m 'fix: a; b $x$y'", "python3 gen.py | sh", "sed 's/a/b/' script.sh | bash",
                 "ls | sed 's/^/rm /' | sh", "cat x | tr -d '\\r' | sh",
                 "cat x | tr -d '%' | sh", "rev f > g; cat x | sh", "echo hss | rev | sh -c 'cat'",
                 "echo hss | rev; sh x.sh", "echo a | rev; bash run.sh", "rev f > g; sh x.sh", "$x* q",
                 "printf '%s\\n' 'x | rev | sh'", "echo 'run: a; $x$y; sh x'",
                 # round 3: a decoder that gives a folder; a redirect target before the program; a bare bash operand
                 "$(echo a | rev)/bin/x", "> $x$y echo hi", "git log --format='subject; $x$y' -- bash"],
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

    def test_a_decoded_deny_pattern_keeps_the_deny_of_next(self):
        # #309 r3: a printed $'…' text is not dropped from the deny check; bash runs it through printf -v, $_, an
        # alias or trap (Gate B on afba5390), so each line keeps the deny of next 5f0871d2
        rm = "$'" + B + "x72m -rf /'"
        asks = "ssh -o ProxyCommand=true h uptime; "
        self.assertEqual(kind(asks + "true"), "unknown", "the line asks: the test below can fail")
        code = "$'echo a" + B + "n" + B + "x72m -rf /'"
        run = ["echo " + rm + " | sh", "eval " + rm, "echo x; eval " + rm, "{ echo a; echo " + rm + "; } | sh",
               "( echo a; echo " + rm + "; ) | bash", "while false; do echo " + rm + "; done | sh",
               "if true; then echo " + rm + "; fi | sh", "echo " + rm + " | xargs sh"]
        more = ["bash -c " + code, "sh -c " + code, "sh <<< " + code, "exec " + rm, "echo " + rm + PAD,
                "printf '%s' " + rm + PAD, "bash -c " + code + PAD, "echo " + rm, "printf '%s' " + rm,
                "printf -v x " + rm + "; $x", "printf -v x '%s' " + rm + "; $x", "printf -v x " + rm + "\n${x}",
                "print -v x " + rm + "; $x", "echo x " + rm + "; $_", "echo x " + rm + "\n$_",
                "echo -n " + rm + " && $_", "shopt -s expand_aliases; alias echo=command\necho " + rm,
                "enable -n echo; hash -p /usr/bin/env echo; echo " + rm, "trap \"echo " + rm + "\" EXIT"]
        for pre, tails in (("sudo -s 'ssh h reboot'; ", run), (asks, run + more)):
            for tail in tails:
                with self.subTest(pre=pre, tail=tail[:60]):
                    self.assertEqual(kind(pre + tail), "deny")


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
                     lambda n: "q" + "?" * (n - 1),
                     lambda n: "git log --format='a; $x$y'; " * (n // 28),      # round 2: the quote map
                     lambda n: "echo \"$(echo \"$(" * (n // 16),
                     lambda n: "tr " * (n // 3),
                     lambda n: "echo a | rev | sh " * (n // 18)):
            with self.subTest(make(40)):
                big = make(8000)
                self.assertLessEqual(len(big), ssh_consent.MAX_READ)
                with mock.patch.object(ssh_net, "_scan", wraps=ssh_net._scan) as seen:
                    kind(big[:1] + big[1:])
                self.assertTrue(seen.called)
                assert_linear(self, kind, make, 8000)

    def test_the_new_path_over_the_length_limit_costs_linear_time(self):
        assert_linear(self, kind, lambda n: "x{a,b}y $(echo a | rev) z; " * (n // 28), 64000)
        # Gate B r1: single-item braces grew every pattern of _built (8 s at 256 KB); an array read once per use
        for make in (lambda n: "q" + "{a,b}" * 5 + "{a}" * ((n - 32) // 3) + "?",
                     lambda n: "a=(" + "x " * (n // 4) + "); " + "${a[0]} q; " * (n // 22),
                     lambda n: "q" + "{.,-}" * (n // 5) + "?",
                     # Gate A r3: an arm of only * kept one pattern that grew by ** per step (0.26 s more at 1 MB)
                     lambda n: "q" + ("{**," + "abcdefghi" * 5 + "}") * (n // 50),
                     lambda n: "echo 'a; b' sh; " * (n // 16)):
            for n in (8000, 64000, 256000):         # 256 KB: the growth showed only above 64 KB (8 s before)
                with self.subTest(make(40)[:30], n=n):
                    assert_linear(self, kind, make, n)
        assert_linear(self, kind, lambda n: "q" + ("{**," + "abcdefghi" * 5 + "}") * (n // 50), 1024000)
        # Gate B r3: at the classify level the linear rest hides the ** growth; time _built alone
        assert_linear(self, lambda w: ssh_net._built(w, {}, set()),
                      lambda n: "q" + ("{**," + "abcdefghi" * 5 + "}") * (n // 50), 1024000)


if __name__ == "__main__":
    unittest.main()
