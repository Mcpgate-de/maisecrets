"""#55: Codex removes every variable whose name holds SECRET from a command's environment, MAISECRETS_HOME too, so a
maisecrets command the agent runs in Codex read the default store while the hooks used the configured one. With a
configured home, the Bash hook in Codex now puts the home into status, list and audit and allows them, and refuses
a maisecrets command there that changes something; the other views run as before. Claude Code, the default home
and Windows (run.cmd) are unchanged."""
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


def _copy(root: str, maisecrets: bool) -> str:
    """A launcher at <root>/hooks/run.sh; with `maisecrets`, beside dispatch.py and a maisecrets package, as in a
    second copy of this plugin."""
    Path(root, "hooks").mkdir(parents=True, exist_ok=True)
    Path(root, "hooks", "run.sh").write_text("#!/bin/sh\n")
    if maisecrets:
        Path(root, "hooks", "dispatch.py").write_text("")
        Path(root, "maisecrets").mkdir(exist_ok=True)
        Path(root, "maisecrets", "__init__.py").write_text("")
    return str(Path(root, "hooks", "run.sh"))


_COPIES = tempfile.mkdtemp(prefix="ms55-")
OTHER = _copy(os.path.join(_COPIES, "other"), True)
SPACED = _copy(os.path.join(_COPIES, "Application Support", "x"), True)
FOREIGN = _copy(os.path.join(_COPIES, "proj"), False)          # another project's hooks/run.sh
POSIX = RUN.endswith("run.sh")


def _pre(command: str, client: dict) -> dict:
    payload = {"tool_name": "Bash", "tool_input": {"command": command}, "session_id": "S55", **client}
    return hooks.pre_tool(payload)


def _decision(command: str, client: dict) -> dict:
    return _pre(command, client).get("hookSpecificOutput") or {}


@unittest.skipUnless(POSIX, "the launcher run.sh; Windows keeps the old behaviour (WindowsTests)")
class CodexCliHomeTests(unittest.TestCase):
    READS = ("status", "status all", "status test", "list", "list uses", "list uses 20", "audit", "audit 50")

    def setUp(self):
        # the settings the rewrite carries are unset unless a test sets them (_isolate sets a locale)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in codex_cli_home._CARRIED:
            os.environ.pop(name, None)

    def test_the_premise_the_test_home_is_not_the_default(self):
        self.assertTrue(os.path.samefile(codex_cli_home.configured_home(), os.environ[HOME_VAR]))

    def test_a_read_form_gets_the_home_and_runs_without_a_question(self):
        home = codex_cli_home.configured_home()
        for words in self.READS:
            for form in (f'bash "{RUN}" {words}', f"bash '{RUN}' {words}", f"bash {RUN} {words}  "):
                with self.subTest(form=form):
                    out = _decision(form, CODEX)
                    self.assertEqual(out.get("permissionDecision"), "allow")
                    self.assertEqual(out["updatedInput"]["command"],
                                     f"{HOME_VAR}={shlex.quote(home)} bash {shlex.quote(RUN)} {words}")

    def test_the_rewritten_command_reads_the_configured_store_through_the_real_launcher(self):
        # two stores, each with its own marker in its audit log: the configured one, and the default one under a temp
        # HOME. The child gets only PATH and HOME: Codex's filter takes every variable whose name holds SECRET, and no
        # BASH_ENV or other start file of the developer may choose a home for it
        with tempfile.TemporaryDirectory() as tmp:
            configured, user = Path(tmp) / "configured home", Path(tmp) / "user"
            for folder, marker in ((configured, "marker-configured"), (user / ".maisecrets", "marker-default")):
                folder.mkdir(parents=True)
                (folder / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')
                (folder / "audit.log").write_text(f"2026-12-17T00:00:00Z\tS55\tSECRET_c55\tBash\techo {marker}\n")
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(user)}
            with mock.patch.object(codex_cli_home, "configured_home", return_value=str(configured)):
                kind, command = codex_cli_home.decide(f'bash "{RUN}" audit', RUN)
            self.assertEqual(kind, "rewrite")
            for line, mine, other in ((command, "marker-configured", "marker-default"),
                                      (f'bash "{RUN}" audit', "marker-default", "marker-configured")):
                with self.subTest(line=line):
                    got = subprocess.run(["bash", "-c", line], env=env, capture_output=True, text=True, timeout=60)
                    self.assertEqual(got.returncode, 0, got.stderr)
                    self.assertIn(mine, got.stdout)
                    self.assertNotIn(other, got.stdout)

    def test_a_relative_home_is_given_as_an_absolute_path(self):
        from maisecrets import home
        with mock.patch.object(home, "HOME", Path("rel-home-55")):
            self.assertEqual(codex_cli_home.configured_home(), os.path.join(os.getcwd(), "rel-home-55"))

    def test_a_home_with_a_linked_folder_and_dots_names_the_folder_the_hooks_use(self):
        # a lexical `..` after a linked folder names another folder than the one the file system walks (Gate A)
        from maisecrets import home
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "real" / "sub").mkdir(parents=True)
            (base / "real" / "store").mkdir()
            (base / "store").mkdir()
            os.symlink(base / "real" / "sub", base / "link")
            hooked = base / "link" / ".." / "store"
            with mock.patch.object(home, "HOME", hooked):
                got = codex_cli_home.configured_home()
            self.assertTrue(os.path.samefile(got, base / "real" / "store"))
            self.assertFalse(os.path.samefile(os.path.abspath(str(hooked)), got), "the premise: abspath differs")

    def test_a_home_with_a_space_or_a_quote_stays_one_word(self):
        odd = "/tmp/ms home/it's"
        with mock.patch.object(codex_cli_home, "configured_home", return_value=odd):
            kind, command = codex_cli_home.decide(f'bash "{RUN}" status', RUN)
        self.assertEqual(kind, "rewrite")
        self.assertEqual(shlex.split(command), [f"{HOME_VAR}={odd}", "bash", RUN, "status"])

    def test_the_key_file_and_the_locale_go_with_the_home(self):
        # Gate B M3: Codex drops every name that holds SECRET; the CLI reads these two as the hooks do
        extra = {"MAISECRETS_KEY_FILE": "/etc/ms keys/k'1", "MAISECRETS_LOCALE": "de"}
        with mock.patch.object(codex_cli_home, "configured_home", return_value="/tmp/h"), \
                mock.patch.dict(os.environ, extra):
            kind, command = codex_cli_home.decide(f'bash "{RUN}" list', RUN)
        self.assertEqual(kind, "rewrite")
        self.assertEqual(shlex.split(command), [f"{HOME_VAR}=/tmp/h", "MAISECRETS_KEY_FILE=/etc/ms keys/k'1",
                                                "MAISECRETS_LOCALE=de", "bash", RUN, "list"])

    def test_the_default_home_is_no_configured_home(self):
        from maisecrets import home
        with mock.patch.object(home, "HOME", home._DEFAULT_HOME):
            self.assertIsNone(codex_cli_home.configured_home())

    def test_a_count_takes_the_numbers_the_cli_takes(self):
        # cli.cmd_audit: int() of the word, at least 1
        for words, kind in (("audit 1", "rewrite"), ("audit 9999", "rewrite"), ("audit 10000", "rewrite"),
                            ("audit 07", "rewrite"), ("list uses 1", "rewrite"),
                            ("audit 0", "deny"), ("audit 00", "deny"), ("list uses 0", "deny"), ("audit -1", "deny"),
                            ("audit 5 6", "deny")):
            with self.subTest(words=words):
                self.assertEqual(codex_cli_home.decide(f'bash "{RUN}" {words}', RUN)[0], kind)

    def test_a_relative_launcher_path_is_never_allowed(self):
        # a relative path names a file in the command's folder; from the plugin folder it would name this launcher
        old = os.getcwd()
        os.chdir(Path(RUN).parent.parent)
        try:
            self.assertTrue(os.path.samefile("hooks/run.sh", RUN), "the premise")
            for command in ("bash hooks/run.sh status", "bash ./hooks/run.sh list", "bash 'hooks/run.sh' audit"):
                with self.subTest(command=command):
                    self.assertEqual(codex_cli_home.decide(command, RUN)[0], "deny")
        finally:
            os.chdir(old)

    def test_any_other_maisecrets_command_in_codex_is_refused_with_the_reason(self):
        for command in (f'bash "{RUN}" settings show_values always', f'bash "{RUN}" forget SECRET_c1',
                        f'bash "{RUN}" wipe --yes',
                        f'bash "{RUN}" status --json', f'bash "{RUN}" list | head', f'cd /tmp && bash "{RUN}" status',
                        f'bash "{RUN}" list --args-stdin <<\'MAISECRETS_ARGS_END\'\nuses\nMAISECRETS_ARGS_END',
                        f'bash "{RUN}" status; bash "{RUN}" status', f'"{RUN}" status', f'sh "{RUN}" audit',
                        f'bash "{RUN}" ner start', f'bash "{RUN}" terms add Example', f'bash "{RUN}" guard remove',
                        f'bash "{RUN}" sref login https://gw.example.com',
                        # the launcher of another maisecrets copy is no read form of this plugin: never allowed
                        f'bash "{OTHER}" status', f"bash {OTHER} list",
                        # a quoted path with a space, alone and in a longer line (Gate A round 2)
                        f'bash "{SPACED}" forget SECRET_c1', f'cd /tmp && bash "{SPACED}" wipe --yes',
                        f"bash '{SPACED}' forget SECRET_c1"):
            with self.subTest(command=command):
                out = _decision(command, CODEX)
                self.assertEqual(out.get("permissionDecision"), "deny")
                self.assertIn("removes every variable whose name holds SECRET", out["permissionDecisionReason"])

    def test_a_relative_path_to_this_launcher_is_refused_too(self):
        # from the plugin's own folder, hooks/run.sh is this launcher (the case CI met)
        here = os.getcwd()
        os.chdir(os.path.dirname(os.path.dirname(RUN)))
        self.addCleanup(os.chdir, here)
        for command in ("bash hooks/run.sh forget SECRET_c1", "./hooks/run.sh wipe --yes"):
            with self.subTest(command=command):
                self.assertEqual(_decision(command, CODEX).get("permissionDecision"), "deny")

    def test_a_view_that_changes_nothing_runs_as_before(self):
        # the CLI words of the views (prompt_commands.run_plan: the prompt `term` runs `terms`)
        for words in ("settings", "rules", "terms", "ner", "ner all", "guard", "guard status"):
            with self.subTest(words=words):
                self.assertIsNone(codex_cli_home.decide(f'bash "{RUN}" {words}', RUN))
                self.assertNotEqual(_decision(f'bash "{RUN}" {words}', CODEX).get("permissionDecision"), "deny")

    def test_a_mention_of_the_launcher_or_another_script_is_no_call(self):
        # a relative hooks/run.sh names the file in the folder the command runs in: here another project's folder
        # (from this repository's root it is this plugin's launcher, which the refusal test covers)
        here = os.getcwd()
        os.chdir(os.path.dirname(os.path.dirname(FOREIGN)))
        self.addCleanup(os.chdir, here)
        for command in (f'cat "{RUN}"', f"grep -n status {RUN}", f"echo {RUN} status", f"ls -l {RUN}",
                        "git diff hooks/run.sh", "bash run.sh deploy", "bash ./scripts/run.sh build",
                        # another project's hooks/run.sh, and the launcher as text in quotes (Gate B)
                        f"bash {FOREIGN} build", f"bash {FOREIGN} deploy", "bash .githooks/run.sh lint",
                        "bash hooks/run.sh build", "./hooks/run.sh test", "make && hooks/run.sh ci",
                        f'git commit -m "docs: run it; {RUN} status shows it"', f"grep -E 'a|{RUN} status' README.md",
                        f'echo "({RUN} list)"'):
            with self.subTest(command=command):
                self.assertIsNone(codex_cli_home.decide(command, RUN))
                self.assertNotEqual(_decision(command, CODEX).get("permissionDecision"), "deny")

    COMPARED = ("status", "settings", "forget SECRET_c1", "wipe --yes")

    def test_claude_code_is_unchanged(self):
        # the new step never runs for Claude Code: a call of it fails the test
        with mock.patch.object(codex_cli_home, "decide", side_effect=AssertionError("called for Claude Code")):
            for words in self.COMPARED:
                with self.subTest(words=words):
                    out = _pre(f'bash "{RUN}" {words}', CLAUDE)
                    self.assertNotIn(HOME_VAR, str(out))

    def test_the_default_home_changes_nothing_in_codex(self):
        # the whole hook output with the default home equals the output with the new step taken out (both pass the
        # same call in _pre_bash: a change around it is not seen here)
        for words in self.COMPARED:
            with self.subTest(words=words):
                with mock.patch.object(codex_cli_home, "configured_home", return_value=None):
                    self.assertIsNone(codex_cli_home.decide(f'bash "{RUN}" {words}', RUN))
                    got = _pre(f'bash "{RUN}" {words}', CODEX)
                with mock.patch.object(codex_cli_home, "decide", return_value=None):
                    base = _pre(f'bash "{RUN}" {words}', CODEX)
                self.assertEqual(got, base)


class WindowsTests(unittest.TestCase):
    def test_the_windows_launcher_is_not_covered(self):
        cmd = str(Path(RUN).with_name("run.cmd"))
        for words in ("status", "settings", "forget SECRET_c1"):
            with self.subTest(words=words):
                self.assertIsNone(codex_cli_home.decide(f'& "{cmd}" {words}', cmd))


if __name__ == "__main__":
    unittest.main()
