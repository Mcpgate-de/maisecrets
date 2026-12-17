"""#55: Codex removes every variable whose name holds SECRET from a command's environment, MAISECRETS_HOME too, so a
maisecrets command the agent runs in Codex read the default store while the hooks used the configured one. With a
configured home, the Bash hook in Codex now puts the home into status, list and audit and allows them, and refuses
a maisecrets command there that changes something; the other views run as before. Claude Code and the default home
are unchanged."""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _hygiene import CLAUDE  # noqa: E402
from maisecrets import codex_cli_home, hooks  # noqa: E402

CODEX = {"turn_id": "t1", "model": "gpt-5.5"}
RUN = hooks._run_sh()
HOME_VAR = "MAISECRETS_HOME"


def _pre(command: str, client: dict) -> dict:
    payload = {"tool_name": "Bash", "tool_input": {"command": command}, "session_id": "S55", **client}
    return hooks.pre_tool(payload).get("hookSpecificOutput") or {}


class CodexCliHomeTests(unittest.TestCase):
    READS = ("status", "status all", "status test", "list", "list uses", "list uses 20", "audit", "audit 50")

    def test_the_premise_the_test_home_is_not_the_default(self):
        self.assertEqual(codex_cli_home.configured_home(), os.environ[HOME_VAR])

    def test_a_read_form_gets_the_home_and_runs_without_a_question(self):
        for words in self.READS:
            for form in (f'bash "{RUN}" {words}', f"bash '{RUN}' {words}", f"bash {RUN} {words}  "):
                with self.subTest(form=form):
                    out = _pre(form, CODEX)
                    self.assertEqual(out.get("permissionDecision"), "allow")
                    self.assertEqual(out["updatedInput"]["command"],
                                     f"{HOME_VAR}={shlex.quote(os.environ[HOME_VAR])} bash {shlex.quote(RUN)} {words}")

    def test_the_rewritten_command_reads_the_configured_home_without_the_variable(self):
        # Codex's filter: the command's environment has no variable whose name holds SECRET
        out = _pre(f'bash "{RUN}" list', CODEX)
        env = {k: v for k, v in os.environ.items() if "SECRET" not in k}
        probe = out["updatedInput"]["command"].replace(f"bash {shlex.quote(RUN)} list",
                                                       f"{shlex.quote(sys.executable)} -c "
                                                       "'import os; print(os.environ.get(\"" + HOME_VAR + "\"))'")
        got = subprocess.run(["bash", "-c", probe], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(got.stdout.strip(), os.environ[HOME_VAR])

    def test_any_other_maisecrets_command_in_codex_is_refused_with_the_reason(self):
        for command in (f'bash "{RUN}" settings show_values always', f'bash "{RUN}" forget SECRET_c1',
                        f'bash "{RUN}" wipe --yes',
                        f'bash "{RUN}" status --json', f'bash "{RUN}" list | head', f'cd /tmp && bash "{RUN}" status',
                        f'bash "{RUN}" list --args-stdin <<\'MAISECRETS_ARGS_END\'\nuses\nMAISECRETS_ARGS_END',
                        f'bash "{RUN}" status; bash "{RUN}" status', f'"{RUN}" status', f'sh "{RUN}" audit',
                        f'bash "{RUN}" ner start', f'bash "{RUN}" term add Example', f'bash "{RUN}" guard remove',
                        f'bash "{RUN}" sref login https://gw.example.com',
                        # another launcher at a path of the same shape is no read form of this plugin: never allowed
                        'bash "/tmp/other/hooks/run.sh" status', "bash /tmp/other/hooks/run.sh list"):
            with self.subTest(command=command):
                out = _pre(command, CODEX)
                self.assertEqual(out.get("permissionDecision"), "deny")
                self.assertIn("removes every variable whose name holds SECRET", out["permissionDecisionReason"])

    def test_a_view_that_changes_nothing_runs_as_before(self):
        for words in ("settings", "rules", "term", "ner", "ner all", "guard", "guard status"):
            with self.subTest(words=words):
                self.assertIsNone(codex_cli_home.decide(f'bash "{RUN}" {words}', RUN))
                self.assertNotEqual(_pre(f'bash "{RUN}" {words}', CODEX).get("permissionDecision"), "deny")

    def test_a_mention_of_the_launcher_is_no_call(self):
        for command in (f'cat "{RUN}"', f"grep -n status {RUN}", f"echo {RUN} status", f"ls -l {RUN}",
                        "git diff hooks/run.sh"):
            with self.subTest(command=command):
                self.assertIsNone(codex_cli_home.decide(command, RUN))
                self.assertNotEqual(_pre(command, CODEX).get("permissionDecision"), "deny")

    def test_claude_code_is_unchanged(self):
        for command in (f'bash "{RUN}" status', f'bash "{RUN}" settings'):
            with self.subTest(command=command):
                out = _pre(command, CLAUDE)
                self.assertNotIn("removes every variable", str(out))
                self.assertNotIn(HOME_VAR, str(out.get("updatedInput", "")))

    def test_a_home_with_a_space_or_a_quote_stays_one_word(self):
        odd = "/tmp/ms home/it's"
        with mock.patch.object(codex_cli_home, "configured_home", return_value=odd):
            kind, command = codex_cli_home.decide(f'bash "{RUN}" status', RUN)
        self.assertEqual(kind, "rewrite")
        self.assertEqual(shlex.split(command), [f"{HOME_VAR}={odd}", "bash", RUN, "status"])

    def test_the_default_home_is_no_configured_home(self):
        from maisecrets import home
        with mock.patch.object(home, "HOME", home._DEFAULT_HOME):
            self.assertIsNone(codex_cli_home.configured_home())

    def test_the_default_home_changes_nothing_in_codex(self):
        with mock.patch.object(codex_cli_home, "configured_home", return_value=None):
            for command in (f'bash "{RUN}" status', f'bash "{RUN}" settings'):
                with self.subTest(command=command):
                    self.assertIsNone(codex_cli_home.decide(command, RUN))
                    out = _pre(command, CODEX)
                    self.assertNotIn("removes every variable", str(out))
                    self.assertNotIn(HOME_VAR, str(out.get("updatedInput", "")))


if __name__ == "__main__":
    unittest.main()
