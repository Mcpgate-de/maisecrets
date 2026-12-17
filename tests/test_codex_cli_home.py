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
import tempfile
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

    def test_the_rewritten_command_reads_the_configured_store_through_the_real_launcher(self):
        # two stores: the configured one holds an audit line with a marker, the default one (a temp HOME) none. The
        # command runs with Codex's filter: no variable whose name holds SECRET in its environment
        with tempfile.TemporaryDirectory() as tmp:
            configured, user = Path(tmp) / "configured home", Path(tmp) / "user"
            for folder in (configured, user / ".maisecrets"):
                folder.mkdir(parents=True)
                (folder / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')
            (configured / "audit.log").write_text("2026-12-17T00:00:00Z\tS55\tSECRET_c55\tBash\techo marker-55\n")
            env = {k: v for k, v in os.environ.items() if "SECRET" not in k}
            env["HOME"] = str(user)
            with mock.patch.object(codex_cli_home, "configured_home", return_value=str(configured)):
                kind, command = codex_cli_home.decide(f'bash "{RUN}" audit', RUN)
            self.assertEqual(kind, "rewrite")
            runs = {}
            for name, line in (("rewritten", command), ("as typed", f'bash "{RUN}" audit')):
                runs[name] = subprocess.run(["bash", "-c", line], env=env, capture_output=True, text=True,
                                            timeout=60)
                self.assertEqual(runs[name].returncode, 0, runs[name].stderr)
            self.assertIn("marker-55", runs["rewritten"].stdout)
            self.assertNotIn("marker-55", runs["as typed"].stdout, "the premise: without the home it reads another")

    def test_a_relative_home_is_given_as_an_absolute_path(self):
        from maisecrets import home
        with mock.patch.object(home, "HOME", Path("rel-home-55")):
            self.assertEqual(codex_cli_home.configured_home(), os.path.abspath("rel-home-55"))

    def test_a_count_takes_the_numbers_the_cli_takes(self):
        for words, kind in (("audit 1", "rewrite"), ("audit 9999", "rewrite"), ("list uses 1", "rewrite"),
                            ("audit 0", "deny"), ("audit 10000", "deny"), ("list uses 0", "deny"),
                            ("audit 07", "deny")):
            with self.subTest(words=words):
                self.assertEqual(codex_cli_home.decide(f'bash "{RUN}" {words}', RUN)[0], kind)

    def test_a_relative_launcher_path_is_never_allowed(self):
        # a relative path names a file in the command's folder; from the plugin folder it would name this launcher
        old = os.getcwd()
        os.chdir(Path(RUN).parent.parent)
        try:
            self.assertTrue(os.path.samefile("hooks/run.sh", RUN), "the premise")
            for command in ("bash hooks/run.sh status", "bash ./hooks/run.sh list"):
                with self.subTest(command=command):
                    self.assertEqual(codex_cli_home.decide(command, RUN)[0], "deny")
        finally:
            os.chdir(old)

    def test_the_windows_launcher_is_not_covered(self):
        cmd = str(Path(RUN).with_name("run.cmd"))
        for words in ("status", "settings", "forget SECRET_c1"):
            with self.subTest(words=words):
                self.assertIsNone(codex_cli_home.decide(f'& "{cmd}" {words}', cmd))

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

    COMPARED = ("status", "settings", "forget SECRET_c1", "wipe --yes")

    def test_claude_code_is_unchanged(self):
        # the new step never runs for Claude Code: a call of it fails the test
        with mock.patch.object(codex_cli_home, "decide", side_effect=AssertionError("called for Claude Code")):
            for words in self.COMPARED:
                with self.subTest(words=words):
                    out = _pre(f'bash "{RUN}" {words}', CLAUDE)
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
        # the whole hook output with the default home equals the output with the new step taken out
        for words in self.COMPARED:
            with self.subTest(words=words):
                with mock.patch.object(codex_cli_home, "configured_home", return_value=None):
                    self.assertIsNone(codex_cli_home.decide(f'bash "{RUN}" {words}', RUN))
                    got = _pre(f'bash "{RUN}" {words}', CODEX)
                with mock.patch.object(codex_cli_home, "decide", return_value=None):
                    base = _pre(f'bash "{RUN}" {words}', CODEX)
                self.assertEqual(got, base)


if __name__ == "__main__":
    unittest.main()
