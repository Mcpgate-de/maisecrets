"""An agent that starts `codex exec` while Codex does not run the maisecrets hooks gets a refusal that names the step.

Field case (#145, 2026-12-04): after a Codex update a review run with `codex exec` ended with exit code 0, the line
"hook: UserPromptSubmit Blocked" and no review. The trust the person gave the hooks no longer matched, and no hook of
maisecrets ran to say so. In Claude Code the maisecrets PreToolUse hook sees the command first; it reads the same
trust check as /maisecrets status (codex_trust.status_lines) and refuses the run with the step in /hooks.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _hygiene import CLAUDE  # noqa: E402
from maisecrets import codex_servers, codex_trust, hooks, status_verdict  # noqa: E402
from test_codex_trust import FIXTURE_DECLARATION, write_fixture  # noqa: E402

KEY = "maisecrets@fxm:hooks/hooks.json:user_prompt_submit:0:0"


class CodexRunCommandTests(unittest.TestCase):
    def test_the_commands_that_start_a_codex_run_with_no_person(self):
        for command in ("codex exec 'review the diff'", "codex e -", "codex review --base main",
                        "codex exec review --uncommitted", "codex -m gpt-5.5 exec 'x'",
                        "codex -c model_reasoning_effort=high exec - < brief.md",
                        "/opt/homebrew/bin/codex exec 'x'", "cd /tmp && codex exec 'x' > out.txt 2>&1",
                        "timeout 600 codex exec 'x'", "bash -lc 'codex exec x'", "timeout 600 bash -c \"codex e -\"",
                        "CODEX_HOME=/tmp/h codex exec 'x'", "nohup env -i codex review &", "(codex exec x)",
                        # the review skill's form, and the shell forms of Gate B
                        "codex exec --sandbox read-only --color never \\\n  --output-last-message o.md -C . - \\\n"
                        "  < brief.md > events.log 2>&1", "command codex exec -",
                        "if true; then codex exec x; fi", "for f in a b; do codex exec \"$f\"; done", "! codex exec x",
                        "{ codex exec x; }", "out=$(codex exec x)", "gtimeout -k 5 600 codex exec x",
                        "time -p codex exec x", "env -u FOO codex exec x", "xargs codex exec", "exec codex exec x",
                        "codex \\\nexec x", "bash -l -c 'codex exec x'", "codex exec x | tee out.txt"):
            with self.subTest(command=command):
                self.assertTrue(codex_trust.runs_codex_exec(command))

    def test_a_mention_or_another_codex_command_is_no_run(self):
        for command in ("git commit -m 'fix the codex exec brief'", "echo 'codex exec'", "codex --version",
                        "codex plugin add maisecrets@maisecrets", "ls codex-exec-logs", "grep -rn codex_exec src",
                        "cat <<'EOF' > notes.md\ncodex exec runs the review\nEOF", "mycodex exec x",
                        "echo 'codex exec'", "grep -rn 'codex review' src", "git log --grep 'codex review'",
                        "git commit -m \"fix: bash -lc 'codex exec x' is seen\"", "codex exec --help",
                        "codex review -h", "codex exec --version", "bash -lc 'codex exec --help'",
                        "codex --version; echo review", "codex login status && make e",
                        "codex --version; echo \"ran codex review $(date)\"", "~/codex/bin/tool review \"$(cat b)\"",
                        "command -v zsh\necho 'then run codex exec by hand'",
                        "echo hi # codex exec by hand", "cat > b.md <<EOF\nrun codex exec $x\nEOF",
                        # round 4: Claude Code's own commit and PR forms (the parser is unsure at $( and a backtick)
                        "git commit -m \"$(cat <<'EOF'\nfix: the codex review found a miss\nEOF\n)\"",
                        "gh pr create --title t --body \"$(cat <<'EOF'\nGate A: codex review, no findings\nEOF\n)\"",
                        "git commit -m \"fix: `codex exec` hint\"", "git commit -m \"docs: codex review $(date +%F)\"",
                        "git log --grep='codex review' | head; echo $(date)"):
            with self.subTest(command=command):
                self.assertFalse(codex_trust.runs_codex_exec(command))


    def test_a_shell_text_in_double_quotes_is_read_past_a_single_quote(self):
        self.assertTrue(codex_trust.runs_codex_exec("bash -c \"echo 'hi'; codex exec x\""))

    def test_an_unquoted_mention_counts_as_a_run(self):
        # the rule is wide on purpose (three review rounds of exact shell forms each found a new miss); such a line is
        # refused only while Codex skips the hooks, and the refusal says to quote the words
        for command in ("echo codex exec", "grep -rn codex review src", "echo do codex exec"):
            with self.subTest(command=command):
                self.assertTrue(codex_trust.runs_codex_exec(command))

    def test_more_shell_forms_of_gate_b_round_3(self):
        for command in ("bash -euo pipefail -c 'codex exec x'", "bash --login -c 'codex exec x'",
                        "timeout -s KILL 600 codex exec x", "xargs -n 1 codex exec",
                        "case $x in a) codex exec x;; esac",
                        "</dev/null codex exec x", "npx -y @openai/codex@latest exec x", "sudo codex exec x",
                        "codex exec \"$(cat brief.md)\"", "cd /r && codex exec - < $(pwd)/brief.md",
                        "X=1 timeout 600 codex exec \"$(cat b)\"",
                        # round 5: a run after a first command on a line with $( or a backtick
                        "git diff > d; codex exec \"$(cat d)\"", "BRIEF=$(cat brief.md)\ncodex exec \"$BRIEF\"",
                        "cd \"$(git rev-parse --show-toplevel)\" && codex exec x", "echo \"$(cat b)\" | codex exec -",
                        "for f in $(ls); do codex exec \"$f\"; done", "out=$(codex exec x)",
                        "nohup codex exec \"$(cat b)\" > out 2>&1 &", "echo start; codex exec x; echo `date`",
                        "codex -c 'a|b' exec \"$(cat b)\"", "bash -lc \"codex exec \\\"$(cat b)\\\"\"",
                        "# review\ncodex exec \"$(cat b)\"",
                        "sh -c \"x\\\\\" ; bash -c 'codex exec y'",
                        # round 6: a substitution in a shell's "…" text before the run; a quoted newline before the verb
                        "bash -c \"cd $(pwd) && codex exec x\"", "bash -c \"echo `date`; codex exec x\"",
                        "codex -c \"a\nb\" exec x", "bash -c \"cd $(dirname $(which x)) && codex exec x\"",
                        "bash -c \"echo $( (echo a) ) && codex exec x\""):
            with self.subTest(command=command):
                self.assertTrue(codex_trust.runs_codex_exec(command))

    def test_a_long_command_is_read_in_linear_time(self):
        # Gate B: options with no exec backtracked exponentially, and an unsure line with many separators was slow
        import time
        for command in ("codex " + " ".join(f"-o{i}" for i in range(60)), "timeout " + "-k " * 40 + "z codex",
                        "a=do " * 16000 + "codex", "env " + "A=1 " * 16000 + "codex",
                        "codex " * 20000, "ls " + "codex/ " * 10000, "sh " * 20000 + "codex",
                        "codex; " + "sh -a " * 10000, "a=" * 20000 + "$(x) codex",
                        "x=$(y) " + "a=a=" * 20000 + " codex",
                        "echo `date` codex " + "&a" * 40000, "x=$(date); codex " + ";a" * 40000):
            with self.subTest(command=command[:30]):
                start = time.process_time()
                codex_trust.runs_codex_exec(command)
                self.assertLess(time.process_time() - start, 1.0)


class CodexRunRefusalTests(unittest.TestCase):
    def setUp(self):
        try:
            import tomllib  # noqa: F401
        except ImportError:
            self.skipTest("tomllib is Python 3.11+")
        self.home = Path(tempfile.mkdtemp(prefix="maisecrets-codex-home-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.root = self.home / "plugins" / "cache" / "fxm" / "maisecrets" / "1.0.0"
        write_fixture(self.root)
        # the fixture hook has no onFailure: the status needs no codex version, and none is asked
        patcher = mock.patch.object(codex_trust, "codex_version", return_value=(0, 174, 0))
        patcher.start()
        self.addCleanup(patcher.stop)

    def config(self, trusted_hash: str | None) -> None:
        text = '[plugins."maisecrets@fxm"]\nenabled = true\n'
        if trusted_hash:
            contents = codex_trust.content_hash(self.root, windows=os.name == "nt")
            text += f'[hooks.state."{KEY}"]\ntrusted_hash = "{trusted_hash}"\ntrusted_content_hash = "{contents}"\n'
        (self.home / "config.toml").write_text(text, encoding="utf-8")

    def refusal(self, command: str = "codex exec 'review the diff'") -> str | None:
        return codex_trust.exec_refusal(command, self.root, self.home)

    def test_untrusted_hooks_refuse_the_run_and_name_the_step(self):
        self.config(None)
        why = self.refusal()
        self.assertIsNotNone(why)
        self.assertIn("did not run", why)
        self.assertIn("/hooks", why)
        self.assertIn("1 of 1 not trusted", why)

    def test_a_trust_for_other_contents_refuses_the_run(self):
        self.config(FIXTURE_DECLARATION)
        (self.root / "added.txt").write_text("a file the trust did not cover", encoding="utf-8")
        self.assertIn("other contents", self.refusal() or "")

    @unittest.skipIf(os.name == "nt", "the fixture declaration hash is the posix one")
    def test_trusted_hooks_let_the_run_start(self):
        self.config(FIXTURE_DECLARATION)
        self.assertIsNone(self.refusal())

    def test_a_codex_without_maisecrets_is_not_refused(self):
        empty = Path(tempfile.mkdtemp(prefix="maisecrets-codex-none-"))
        self.addCleanup(shutil.rmtree, empty, True)
        self.assertIsNone(codex_trust.exec_refusal("codex exec 'x'", ROOT, empty))

    def test_a_plugin_codex_does_not_run_is_not_refused(self):
        # Gate A: a cache folder stays when the person turns the plugin off, and /hooks then lists nothing to trust
        for text in ('[plugins."maisecrets@fxm"]\nenabled = false\n', "model = \"x\"\n"):
            with self.subTest(config=text):
                (self.home / "config.toml").write_text(text, encoding="utf-8")
                self.assertIsNone(self.refusal())

    def test_a_codex_home_given_on_the_command_line_is_the_one_checked(self):
        self.config(None)
        other = Path(tempfile.mkdtemp(prefix="maisecrets-codex-other-"))
        self.addCleanup(shutil.rmtree, other, True)
        self.assertIsNone(codex_trust.exec_refusal("codex exec 'x'", ROOT, other))
        self.assertIsNotNone(codex_trust.exec_refusal(f"CODEX_HOME={self.home.as_posix()} codex exec 'x'", ROOT, other))

    def test_a_codex_home_in_quotes_is_read_and_a_computed_one_is_unknown(self):
        self.config(None)
        other = Path(tempfile.mkdtemp(prefix="maisecrets-codex-other-"))
        self.addCleanup(shutil.rmtree, other, True)
        home = self.home.as_posix()             # Git Bash on Windows reads a backslash as an escape
        for command in (f'CODEX_HOME="{home}" codex exec x', f"CODEX_HOME='{home}' codex exec x",
                        f"export CODEX_HOME={home}; codex exec x", f"codex exec a; CODEX_HOME={home} codex e b"):
            with self.subTest(command=command):
                self.assertIsNotNone(codex_trust.exec_refusal(command, ROOT, other))
        self.assertIsNone(codex_trust.exec_refusal("CODEX_HOME=$H codex exec x", ROOT, self.home))

    @unittest.skipIf(os.name == "nt", "the fixture declaration hash is the posix one")
    def test_a_newer_untrusted_folder_of_a_removed_plugin_does_not_refuse_a_trusted_live_one(self):
        # round 3: the witness the enabled filter needs; the stale folder alone would be refused
        self.config(FIXTURE_DECLARATION)
        stale = self.home / "plugins" / "cache" / "old" / "maisecrets" / "9.9.9"
        write_fixture(stale)
        later = (self.root / "hooks" / "hooks.json").stat().st_mtime + 100
        os.utime(stale, (later, later))
        os.utime(stale / "hooks" / "hooks.json", (later, later))
        self.assertIsNone(codex_trust.exec_refusal("codex exec x", ROOT, self.home))

    def test_a_codex_home_named_in_data_does_not_change_the_home_checked(self):
        self.config(None)
        other = Path(tempfile.mkdtemp(prefix="maisecrets-codex-other-"))
        self.addCleanup(shutil.rmtree, other, True)
        for command in (f'codex exec "why does CODEX_HOME={other} not work"',
                        f"git commit -m 'CODEX_HOME={other} is read' && codex exec x"):
            with self.subTest(command=command):
                self.assertIsNotNone(codex_trust.exec_refusal(command, ROOT, self.home))

    def test_the_refusal_says_how_to_write_a_mention(self):
        self.config(None)
        self.assertIn("put them in quotes", self.refusal() or "")

    def test_a_newer_folder_of_a_removed_plugin_does_not_hide_the_live_one(self):
        # Gate B: the newest cache folder by time belonged to a marketplace Codex no longer runs
        self.config(None)
        stale = self.home / "plugins" / "cache" / "old" / "maisecrets" / "9.9.9"
        write_fixture(stale)
        later = (self.root / "hooks" / "hooks.json").stat().st_mtime + 100
        os.utime(stale / "hooks" / "hooks.json", (later, later))
        os.utime(stale, (later, later))
        self.assertIsNotNone(codex_trust.exec_refusal("codex exec x", ROOT, self.home))

    def test_a_check_that_fails_lets_the_command_start(self):
        self.config(None)
        for target, name in ((status_verdict, "codex_verdict"), (codex_trust, "_plugin_id")):
            with self.subTest(name=name), mock.patch.object(target, name, side_effect=TypeError("a list")):
                self.assertIsNone(self.refusal())

    def test_a_command_that_starts_no_codex_run_reads_no_trust(self):
        self.config(None)
        with mock.patch("maisecrets.status_verdict.codex_verdict") as verdict:
            self.assertIsNone(self.refusal("codex --version"))
        verdict.assert_not_called()

    def test_the_pre_tool_hook_refuses_the_run(self):
        self.config(None)
        payload = {"tool_name": "Bash", "tool_input": {"command": "codex exec 'review the diff'"},
                   "session_id": "S1", **CLAUDE}
        with mock.patch.object(codex_servers, "codex_home", return_value=self.home), \
                mock.patch.object(status_verdict, "codex_verdict", return_value=status_verdict.Check(
                    "FAIL", "codex", "hooks not trusted", None, "codex hooks: 1 of 1 not trusted")) as verdict:
            out = hooks.pre_tool(payload)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("1 of 1 not trusted", out["permissionDecisionReason"])
        self.assertEqual(verdict.call_args.args[1], self.home)


if __name__ == "__main__":
    unittest.main()
