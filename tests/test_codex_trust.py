"""Codex runs a plugin hook only while the trust the person gave it still matches the hook.

Codex keeps `trusted_hash` per hook in config.toml and compares it with a hash of the hook as it is now
(codex-rs hooks/src/engine/discovery.rs, hook_hash). A different hash makes the hook "Modified", and a modified
hook does not run, with no message, until the person trusts it again; the ChatGPT app has no screen for that. The
hash covers the command text of the platform (commandWindows on Windows), the timeout, the matcher and the
statusMessage. The
recomputation (maisecrets/codex_trust.py) matched the hashes in two real config.toml files (macOS and Windows,
2026-09-30) and the hash Codex 0.164.0-alpha.4 gave for a fixture plugin (2026-10-19).

From Codex 0.164 on, the trust also covers the contents of the plugin folder (`trusted_content_hash`,
openai/codex#54619): each maisecrets update asks again, and a file the plugin writes into its own folder switches
its hooks off at once (measured: the next prompt with a token reached the model). /maisecrets:status says which.

So a change to a command or a matcher in hooks/hooks.json switches maisecrets off for every Codex user before 0.164.
If the change is meant, update the hashes here and say in the CHANGELOG that Codex users must trust the hooks again.
The statusMessage of each hook (0.8) is such a change: the hashes below pin the commands, matchers and timeouts
without it, and Codex users approve the hooks once for the version that brings it.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from maisecrets import codex_trust

ROOT = Path(__file__).resolve().parent.parent
# events Codex does not have: it skips them and loads the others (PostToolUseFailure, measured with codex-cli 0.159.2:
# harness/codex.py passed with it in hooks.json), so they carry no trust
NOT_IN_CODEX = {"PostToolUseFailure"}

# the hashes Codex stored when people trusted the hooks of 0.5.16 to 0.5.23 (posix) and 0.5.15 to 0.5.23 (windows)
TRUSTED = {
    "posix": {
        "session_start": "sha256:192782bd8413e5789b44fe8980e1170ce3bc76606dd1163ad8db243154c22447",
        "user_prompt_submit": "sha256:db3cb30fdc83870f43e5452b1abca1ddd76833eb0637c3ee44ee3cea6baf0626",
        "pre_tool_use": "sha256:6b1daad7c27b49db322e7fadcf59993a29e8c38ba6a691e300616719b73ba6e6",
        "post_tool_use": "sha256:da89673d4eba379ff9959005f328f139f446bc5ce2af4b1aada695bae906bc3d",
    },
    "windows": {
        "session_start": "sha256:5c887c5fb89ef7438e8c3b8b8aa61ad7f6a58d474d59e0aacfba6d01e16229e7",
        "user_prompt_submit": "sha256:0ce6f3cc3c1893e7ef41d95931a6fbad9ef960afdef7f8647a71316ed02e689e",
        "pre_tool_use": "sha256:0faee6bbf9d8d04cc2a426b28bded5badcda126dddfe189c0c9f8e97a38b22ad",
        "post_tool_use": "sha256:752908c82411d878240a3044702b5508118d7e9cb29028632a18ed8693031505",
    },
}

# a fixture plugin and the two hashes codex-cli 0.164.0-alpha.4 gave for it in hooks/list (currentHash
# "<declaration>/<contents>", 2026-10-19): upper case sorts first, bytecode is left out, an empty file counts
FIXTURE = {
    ".claude-plugin/marketplace.json": json.dumps({"name": "fxm", "owner": {"name": "t"}, "plugins": [
        {"name": "fx", "source": "./", "description": "fixture", "version": "1.0.0"}]}),
    ".codex-plugin/plugin.json": json.dumps({"name": "fx", "version": "1.0.0", "description": "fixture"}),
    "hooks/hooks.json": json.dumps({"hooks": {"UserPromptSubmit": [
        {"hooks": [{"type": "command", "command": "true", "timeout": 5}]}]}}),
    "B.txt": "upper\n",
    "a/b.txt": "nested\n",
    "a/__pycache__/c.pyc": "excluded\n",
    "empty": "",
}
FIXTURE_DECLARATION = "sha256:e730d6c05679736eaccc5349f8aa92ec34ebd81c0a29da55459ab65ebced4952"
FIXTURE_CONTENTS = "sha256:da1aaf212af5a401d5f881a2064ae182309936af54f0fd6069ce23e2eee3d477"
# the same fixture on windows-latest, codex-cli 0.164.0-alpha.4 (harness/codex_trust_probe.py, 2026-10-19): Codex
# spells the relative paths with "\\" there
FIXTURE_CONTENTS_WINDOWS = "sha256:d0f73e3e4b2efac73ea2f649f0ae78db7c431c45c6e5250241ccf5ed248dd74b"
# the fixture hook with "statusMessage": "fixture checks the prompt", as codex-cli 0.164.0 gave it in hooks/list
# (2026-10-25): the message is part of the declaration
FIXTURE_STATUS = "fixture checks the prompt"
FIXTURE_DECLARATION_WITH_STATUS = "sha256:83d7f545053b1aed0efd9310af7bc57f2986db92d86cd1e8cc30a6d4131b5ab1"
# the fixture hook with "onFailure": "block": codex-cli 0.173.0-alpha.4 gave this hash in hooks/list (2026-11-23), and
# codex-cli 0.171.0 gave FIXTURE_DECLARATION, because it ignores the field
FIXTURE_DECLARATION_WITH_ON_FAILURE = "sha256:0d818bcbd1310b425c2e47a88101d1a295b8d315f5b90c82ccedad5a235a5ba1"

# Claude Code 2.1.330 and Codex 0.173 and newer block the prompt and the tool call when a hook with
# "onFailure": "block" cannot start, crashes or runs past its timeout (openai/codex#62831; measured on 2.1.330 and
# 0.173.0-alpha.4, 2026-11-23; the harness scenario plugin_folder_moved holds it in Claude Code). Codex refuses the
# field on SessionEnd and drops that hook, and on SessionStart a failure would stop the session, so those two keep the
# default (continue).
BLOCK_ON_FAILURE = {"UserPromptSubmit", "PreToolUse", "PostToolUse"}

# hook groups added after the trust above: Codex treats each as a new hook that needs its own trust, while the groups
# above keep theirs (an added group changes no hash of another). apply_patch by its own name (0.6.40): Codex
# 0.163.0-alpha on Windows maps it to no alias of the first group (field report, 2026-10-19). A group of its own and
# not a change of the first matcher: that would make the whole PreToolUse hook "Modified" on Codex 0.163 and older, and
# it would protect no tool until the person trusts it again. Where Codex maps apply_patch to Write or Edit, both groups
# run on it (measured on codex-cli 0.163.0, macOS: two equal rewrites, two audit lines).
ADDED_GROUPS = {("PreToolUse", "apply_patch"), ("PreToolUse", "SendMessage"),
                ("PreToolUse", "CronCreate|ScheduleWakeup")}


def codex_hashes(platform: str) -> dict:
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
    out = {}
    for event, groups in hooks.items():
        # SessionEnd only cleans up: /maisecrets:status does not count its trust (codex_trust.EVENTS)
        if event in NOT_IN_CODEX or event not in codex_trust.EVENTS:
            continue
        for g in groups:
            if (event, g.get("matcher")) in ADDED_GROUPS:
                continue
            # without the statusMessage and onFailure (Codex 0.172 and older ignore it): the commands, matchers and
            # timeouts stay the ones people trusted
            handler = {k: v for k, v in g["hooks"][0].items() if k not in ("statusMessage", "onFailure")}
            out[codex_trust.EVENTS[event]] = codex_trust.declaration_hash(event, g, handler, platform == "windows")
    return out


def write_fixture(root: Path) -> None:
    for name, text in FIXTURE.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(text)


class CodexTrustTests(unittest.TestCase):
    def test_an_added_group_is_still_in_hooks_json(self):
        hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
        groups = {(e, g.get("matcher")) for e, gs in hooks.items() for g in gs}
        self.assertLessEqual(ADDED_GROUPS, groups, "an added group named here is gone from hooks.json")

    def test_the_hook_commands_keep_the_trust_codex_users_gave(self):
        for platform, want in TRUSTED.items():
            with self.subTest(platform):
                self.assertEqual(codex_hashes(platform), want,
                                 "a hook command changed: every Codex user's maisecrets hooks stop running until "
                                 "they trust them again (see the docstring)")

    def test_the_recipe_gives_the_hashes_codex_gave_for_the_fixture(self):
        root = Path(tempfile.mkdtemp(prefix="maisecrets-codex-fixture-"))
        self.addCleanup(shutil.rmtree, root, True)
        write_fixture(root)
        group = json.loads(FIXTURE["hooks/hooks.json"])["hooks"]["UserPromptSubmit"][0]
        self.assertEqual(codex_trust.declaration_hash("UserPromptSubmit", group, group["hooks"][0], False),
                         FIXTURE_DECLARATION)
        self.assertEqual(codex_trust.content_hash(root, windows=False), FIXTURE_CONTENTS)
        self.assertEqual(codex_trust.declaration_hash("UserPromptSubmit", group,
                                                      {**group["hooks"][0], "statusMessage": FIXTURE_STATUS}, False),
                         FIXTURE_DECLARATION_WITH_STATUS)
        self.assertEqual(codex_trust.content_hash(root, windows=True), FIXTURE_CONTENTS_WINDOWS)
        self.assertEqual(codex_trust.content_hash(root),
                         FIXTURE_CONTENTS_WINDOWS if os.name == "nt" else FIXTURE_CONTENTS)

    def test_a_python_without_tomllib_says_unknown(self):
        # runs on every Python: the 3.9 and 3.10 the plugin supports have no tomllib
        home = Path(tempfile.mkdtemp(prefix="maisecrets-codex-home-"))
        self.addCleanup(shutil.rmtree, home, True)
        root = home / "plugins" / "cache" / "fxm" / "fx" / "1.0.0"
        write_fixture(root)
        with mock.patch.object(codex_trust, "_load_toml", return_value=None):
            self.assertEqual(codex_trust.status_lines(root, home),
                             ["codex hooks: unknown (needs Python 3.11 or newer to read Codex's config.toml)"])


class CodexBlocksOnFailureTests(unittest.TestCase):
    """A maisecrets hook that cannot start, crashes or times out blocks the prompt and the tool call (Claude Code
    2.1.330, Codex 0.173), and in Codex the result too."""

    def test_the_protecting_hooks_block_on_failure_and_the_others_do_not(self):
        hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
        self.assertLessEqual(BLOCK_ON_FAILURE, set(hooks))
        for event, groups in hooks.items():
            for g in groups:
                for h in g["hooks"]:
                    with self.subTest(event=event, matcher=g.get("matcher")):
                        self.assertFalse(h.get("async"), "Codex refuses onFailure on an async hook and drops it")
                        if event in BLOCK_ON_FAILURE:
                            self.assertEqual(h.get("onFailure"), "block",
                                             "without it Codex lets the call through when the hook fails")
                        else:
                            self.assertNotIn("onFailure", h)

    def test_the_recipe_gives_the_hash_codex_gave_with_on_failure(self):
        group = json.loads(FIXTURE["hooks/hooks.json"])["hooks"]["UserPromptSubmit"][0]
        self.assertEqual(codex_trust.declaration_hash("UserPromptSubmit", group,
                                                      {**group["hooks"][0], "onFailure": "block"}, False),
                         FIXTURE_DECLARATION_WITH_ON_FAILURE)


class CodexTrustStatusTests(unittest.TestCase):
    """/maisecrets:status reads Codex's config.toml and says whether Codex runs the hooks of this folder."""

    def setUp(self):
        try:
            import tomllib  # noqa: F401
        except ImportError:
            self.skipTest("tomllib is Python 3.11+")
        self.home = Path(tempfile.mkdtemp(prefix="maisecrets-codex-home-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.root = self.home / "plugins" / "cache" / "fxm" / "fx" / "1.0.0"
        write_fixture(self.root)

    def config(self, state: dict | None, extra: str = "") -> None:
        text = '[plugins."fx@fxm"]\nenabled = true\n' + extra
        for key, entry in (state or {}).items():
            text += f'[hooks.state."{key}"]\n' + "".join(f'{k} = "{v}"\n' for k, v in entry.items())
        (self.home / "config.toml").write_text(text, encoding="utf-8")

    def lines(self) -> str:
        return "\n".join(codex_trust.status_lines(self.root, self.home, windows=False))

    KEY = "fx@fxm:hooks/hooks.json:user_prompt_submit:0:0"

    def test_trusted_for_these_contents(self):
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION,
                                "trusted_content_hash": codex_trust.content_hash(self.root, windows=False)}})
        self.assertEqual(self.lines(), "codex hooks: trusted (1 of 1)")

    def on_failure_fixture(self) -> str:
        fx = json.loads(FIXTURE["hooks/hooks.json"])
        fx["hooks"]["UserPromptSubmit"][0]["hooks"][0]["onFailure"] = "block"
        (self.root / "hooks" / "hooks.json").write_text(json.dumps(fx), encoding="utf-8")
        return codex_trust.content_hash(self.root, windows=False)

    def lines_for(self, version: tuple | None) -> str:
        with mock.patch.object(codex_trust, "codex_version", return_value=version):
            return self.lines()

    def test_a_hook_with_on_failure_is_trusted_only_by_the_hash_of_the_installed_codex(self):
        contents = self.on_failure_fixture()
        for version, good, bad in (((0, 171, 0), FIXTURE_DECLARATION, FIXTURE_DECLARATION_WITH_ON_FAILURE),
                                   ((0, 172, 9), FIXTURE_DECLARATION, FIXTURE_DECLARATION_WITH_ON_FAILURE),
                                   ((0, 173, 0), FIXTURE_DECLARATION_WITH_ON_FAILURE, FIXTURE_DECLARATION),
                                   ((0, 174, 0), FIXTURE_DECLARATION_WITH_ON_FAILURE, FIXTURE_DECLARATION)):
            with self.subTest(version=version):
                self.config({self.KEY: {"trusted_hash": good, "trusted_content_hash": contents}})
                self.assertEqual(self.lines_for(version), "codex hooks: trusted (1 of 1)")
                self.config({self.KEY: {"trusted_hash": bad, "trusted_content_hash": contents}})
                self.assertIn("1 of 1 not trusted", self.lines_for(version))

    def test_a_trust_from_codex_0_171_is_not_trusted_on_codex_0_173(self):
        # the field case of #145: Codex 0.173.0 blocked every prompt with no reason, while status said "trusted"
        contents = self.on_failure_fixture()
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION, "trusted_content_hash": contents}})
        lines = self.lines_for((0, 173, 0))
        self.assertNotIn("codex hooks: trusted", lines)
        self.assertIn("WARNING", lines)
        self.assertIn("start codex in a terminal", lines)
        self.assertIn("/hooks", lines)

    def test_an_unknown_codex_version_is_trust_unknown_and_never_trusted(self):
        contents = self.on_failure_fixture()
        for trusted in (FIXTURE_DECLARATION, FIXTURE_DECLARATION_WITH_ON_FAILURE):
            with self.subTest(trusted=trusted):
                self.config({self.KEY: {"trusted_hash": trusted, "trusted_content_hash": contents}})
                lines = self.lines_for(None)
                self.assertNotIn("codex hooks: trusted", lines)
                self.assertIn("codex hooks: trust unknown", lines)
                self.assertIn("/hooks", lines)

    def test_an_unknown_codex_version_still_names_changed_contents(self):
        contents = self.on_failure_fixture()
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION, "trusted_content_hash": contents}})
        (self.root / "B.txt").write_text("changed")
        self.assertIn("WARNING", self.lines_for(None))
        self.assertIn("trusted for other contents", self.lines_for(None))
        self.config({self.KEY: {"trusted_hash": "sha256:" + "0" * 64, "trusted_content_hash": contents}})
        self.assertIn("1 of 1 not trusted", self.lines_for(None))

    def test_a_hook_without_on_failure_needs_no_codex_version(self):
        # both hash forms are the same then, so status does not start codex
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION,
                                "trusted_content_hash": codex_trust.content_hash(self.root, windows=False)}})
        with mock.patch.object(codex_trust, "codex_version", side_effect=AssertionError("started codex")):
            self.assertEqual(self.lines(), "codex hooks: trusted (1 of 1)")

    def test_the_codex_on_path_decides_the_status(self):
        stub_codex(self, self.home, "0.173.0", 0)
        contents = self.on_failure_fixture()
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION, "trusted_content_hash": contents}})
        self.assertIn("1 of 1 not trusted", self.lines())

    def test_unknown_wins_over_a_hook_that_needs_no_version(self):
        fx = json.loads(FIXTURE["hooks/hooks.json"])
        fx["hooks"]["SessionStart"] = [{"hooks": [{"type": "command", "command": "true", "timeout": 5}]}]
        fx["hooks"]["UserPromptSubmit"][0]["hooks"][0]["onFailure"] = "block"
        (self.root / "hooks" / "hooks.json").write_text(json.dumps(fx), encoding="utf-8")
        contents = codex_trust.content_hash(self.root, windows=False)
        start = codex_trust.declaration_hash("SessionStart", fx["hooks"]["SessionStart"][0],
                                             fx["hooks"]["SessionStart"][0]["hooks"][0], False)
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION_WITH_ON_FAILURE, "trusted_content_hash": contents},
                     "fx@fxm:hooks/hooks.json:session_start:0:0": {"trusted_hash": start,
                                                                   "trusted_content_hash": contents}})
        self.assertIn("codex hooks: trust unknown", self.lines_for(None))
        self.assertEqual(self.lines_for((0, 173, 0)), "codex hooks: trusted (2 of 2)")

    def test_the_status_verdict_of_trust_unknown_is_a_warning_and_not_ok(self):
        from maisecrets import status_verdict
        self.on_failure_fixture()
        # codex_verdict reads the folder as this platform's Codex spells it ("\\" on Windows)
        contents = codex_trust.content_hash(self.root)
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION_WITH_ON_FAILURE, "trusted_content_hash": contents}})
        with mock.patch.object(codex_trust, "codex_version", return_value=None):
            check = status_verdict.codex_verdict(self.root, self.home)
        self.assertEqual((check.state, check.fact), ("warn", "trust unknown"))
        with mock.patch.object(codex_trust, "codex_version", return_value=(0, 171, 0)):
            check = status_verdict.codex_verdict(self.root, self.home)
        self.assertEqual(check.state, "FAIL")

    def test_a_file_written_into_the_folder_is_a_change_codex_skips_the_hooks_for(self):
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION,
                                "trusted_content_hash": codex_trust.content_hash(self.root, windows=False)}})
        (self.root / "hooks" / "last-start.txt").write_text("x")
        self.assertIn("trusted for other contents", self.lines())
        self.assertIn("open /hooks", self.lines())

    def test_bytecode_is_no_change(self):
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION,
                                "trusted_content_hash": codex_trust.content_hash(self.root, windows=False)}})
        (self.root / "hooks" / "__pycache__").mkdir()
        (self.root / "hooks" / "__pycache__" / "x.cpython-312.pyc").write_text("x")
        self.assertEqual(self.lines(), "codex hooks: trusted (1 of 1)")

    def test_no_trust_and_another_declaration_are_not_trusted(self):
        self.config(None)
        self.assertIn("1 of 1 not trusted", self.lines())
        self.config({self.KEY: {"trusted_hash": "sha256:" + "0" * 64}})
        self.assertIn("1 of 1 not trusted", self.lines())

    def test_on_windows_the_contents_are_checked_with_its_own_spelling(self):
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION,
                                "trusted_content_hash": FIXTURE_CONTENTS_WINDOWS}})
        lines = "\n".join(codex_trust.status_lines(self.root, self.home, windows=True))
        self.assertEqual(lines, "codex hooks: trusted (1 of 1)")
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION, "trusted_content_hash": FIXTURE_CONTENTS}})
        self.assertIn("trusted for other contents",
                      "\n".join(codex_trust.status_lines(self.root, self.home, windows=True)))

    def test_an_old_approval_is_trusted_until_codex_pins_it(self):
        self.config({self.KEY: {"trusted_hash": FIXTURE_DECLARATION}})
        self.assertIn("an approval from before Codex 0.164", self.lines())
        # Codex 0.164 pinned it to the contents of its first run (.hook-trust, named by config.toml and plugin id;
        # the name matched the file codex-cli 0.164.0-alpha.4 wrote, 2026-10-19)
        import hashlib
        import struct
        h = hashlib.sha256()
        for part in (os.fsencode(os.path.realpath(self.home / "config.toml")), b"fx@fxm"):
            h.update(struct.pack("<Q", len(part)) + part)
        (self.home / ".hook-trust").mkdir()
        (self.home / ".hook-trust" / h.hexdigest()).write_text(codex_trust.content_hash(self.root, windows=False))
        self.assertEqual(self.lines(), "codex hooks: trusted (1 of 1)")
        (self.root / "B.txt").write_text("changed")
        self.assertIn("trusted for other contents", self.lines())

    def test_another_maisecrets_install_is_named(self):
        self.root = self.home / "plugins" / "cache" / "maisecrets" / "maisecrets" / "0.6.40"
        write_fixture(self.root)
        self.config(None, '[plugins."maisecrets@old"]\nenabled = true\n[plugins."maisecrets@maisecrets"]\n'
                          'enabled = true\n')
        self.assertIn("another maisecrets is installed too (maisecrets@old)", self.lines())

    def test_a_folder_codex_did_not_install_gets_no_line(self):
        self.config(None)
        self.assertEqual(codex_trust.status_lines(ROOT, self.home), [])


def stub_codex(test: unittest.TestCase, home: Path, version: str, code: int, wait: float = 0) -> None:
    """A codex on a PATH of its own that prints `codex-cli <version>` and exits with <code>, after <wait> s."""
    bindir = home / "bin"
    bindir.mkdir(exist_ok=True)
    if os.name == "nt":
        stub = bindir / "codex.cmd"
        # cmd.exe finds ping only on PATH, and PATH holds only the stub
        pause = f'"%SystemRoot%\\System32\\ping.exe" -n {int(wait) + 1} 127.0.0.1 >NUL\r\n' if wait else ""
        stub.write_text(f"@echo off\r\n{pause}echo codex-cli {version}\r\nexit /b {code}\r\n", encoding="utf-8")
    else:
        stub = bindir / "codex"
        pause = f"/bin/sleep {wait}\n" if wait else ""         # PATH holds only the stub
        stub.write_text(f'#!/bin/sh\n[ "$1" = "--version" ] || exit 9\n{pause}echo "codex-cli {version}"\n'
                        f"exit {code}\n", encoding="utf-8")
        stub.chmod(0o755)
    patcher = mock.patch.dict(os.environ, {"PATH": str(bindir)})
    patcher.start()
    test.addCleanup(patcher.stop)


class CodexVersionTests(unittest.TestCase):
    """The version of the codex on PATH, which decides the hash form from 0.173 on (#145). No tomllib needed."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="maisecrets-codex-bin-"))
        self.addCleanup(shutil.rmtree, self.home, True)

    def test_the_version_is_read_from_codex_version_output(self):
        for out, want in (("codex-cli 0.173.0\n", (0, 173, 0)), ("codex-cli 0.173.0-alpha.4\n", (0, 173, 0)),
                          ("codex-cli 0.173.0-alpha.2\n", (0, 173, 0)), ("codex-cli 0.173.0-alpha.1\n", None),
                          ("codex-cli 0.174.0-alpha.1", (0, 174, 0)), ("codex-cli 0.171.0", (0, 171, 0)),
                          ("", None), ("something else", None)):
            with self.subTest(out=out):
                self.assertEqual(codex_trust._parse_version(out), want)

    def test_codex_version_asks_the_codex_on_path(self):
        stub_codex(self, self.home, "0.173.0", 0)
        self.assertEqual(codex_trust.codex_version(), (0, 173, 0))

    def test_a_codex_that_fails_or_hangs_is_unknown(self):
        stub_codex(self, self.home, "0.173.0", 1)
        self.assertIsNone(codex_trust.codex_version())
        stub_codex(self, self.home, "0.173.0", 0, wait=5)
        import time
        began = time.monotonic()
        with mock.patch.object(codex_trust, "VERSION_TIMEOUT", 0.3):
            self.assertIsNone(codex_trust.codex_version())
        self.assertLess(time.monotonic() - began, 3)

    @unittest.skipIf(os.name == "nt", "a POSIX shell stub")
    def test_output_that_is_not_utf8_is_read_and_not_raised(self):
        stub_codex(self, self.home, "0.173.0", 0)
        stub = self.home / "bin" / "codex"
        stub.write_text("#!/bin/sh\nprintf 'codex-cli 0.173.0 \\377\\n'\n", encoding="utf-8")
        self.assertEqual(codex_trust.codex_version(), (0, 173, 0))

    def test_the_timeout_leaves_room_in_the_prompt_hook_watchdog(self):
        # the status runs in the prompt hook, whose watchdog answers after 7 s (hooks.WATCHDOG_SECONDS)
        self.assertLessEqual(codex_trust.VERSION_TIMEOUT, 1.0)

    def test_a_codex_in_the_current_folder_is_not_started(self):
        stub_codex(self, self.home, "0.173.0", 0)
        found = shutil.which("codex")
        self.assertIsNotNone(found)
        old = os.getcwd()
        os.chdir(os.path.dirname(found))
        self.addCleanup(os.chdir, old)
        with mock.patch("subprocess.Popen", side_effect=AssertionError("started a codex from the current folder")):
            self.assertIsNone(codex_trust.codex_version())
        if os.name != "nt":            # a link in the current folder to a codex elsewhere counts as here
            elsewhere = self.home / "elsewhere"
            elsewhere.mkdir()
            os.replace(found, elsewhere / "codex")
            os.symlink(elsewhere / "codex", found)
            with mock.patch("subprocess.Popen", side_effect=AssertionError("followed a link in the current folder")):
                self.assertIsNone(codex_trust.codex_version())

    def test_no_writable_temp_folder_is_unknown_and_not_an_error(self):
        stub_codex(self, self.home, "0.173.0", 0)
        with mock.patch("tempfile.TemporaryFile", side_effect=FileNotFoundError("no temp folder")):
            self.assertIsNone(codex_trust.codex_version())

    def test_codex_version_is_none_without_a_codex(self):
        with mock.patch("shutil.which", return_value=None):
            self.assertIsNone(codex_trust.codex_version())
        with mock.patch("shutil.which", return_value="/x/codex"), \
                mock.patch("subprocess.Popen", side_effect=OSError("no")):
            self.assertIsNone(codex_trust.codex_version())


if __name__ == "__main__":
    unittest.main()
