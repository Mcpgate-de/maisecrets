"""maisecrets reads the MCP servers from the config file that the client itself uses (maisecrets/mcp_servers.py).

Claude Code 2.1.301 (function `v_`) uses `<config home>/.config.json` when it is a regular file and not empty, or
when it is empty with a write bit set and the global file does not exist; else `<CLAUDE_CONFIG_DIR or home>/
.claude<suffix>.json`. On a machine with both files, the other one is a stale copy: maisecrets must never read a URL
from it.

Run: python3 -m unittest tests.test_client_config_path -v
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import mcp_servers  # noqa: E402

STALE_URL = "https://stale.example/mcp"
FRESH_URL = "https://fresh.example/mcp"


def _guard_module():
    spec = importlib.util.spec_from_file_location("maisecrets_guard_under_test", ROOT / "hooks" / "guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Choice(unittest.TestCase):
    """Which file is the client config: each clause of the client's condition."""

    def setUp(self) -> None:
        self.profile = Path(tempfile.mkdtemp(prefix="client-config-"))
        env = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.profile)})
        env.start()
        self.addCleanup(env.stop)

    def client_config(self, servers: dict, **more) -> Path:
        path = self.profile / ".claude.json"
        path.write_text(json.dumps({**more, "mcpServers": servers}, indent=2))
        return path

    def legacy(self, servers: dict | None = None, raw: str | None = None) -> Path:
        path = self.profile / ".config.json"
        path.write_text(raw if raw is not None else json.dumps({"mcpServers": servers or {}}, indent=2))
        return path

    def assertChosen(self, name: str) -> None:
        self.assertEqual(mcp_servers.claude_json(), self.profile / name)
        self.assertEqual(Path(_guard_module()._client_config()), self.profile / name, "the guard has the same rule")

    def test_without_config_json_the_global_file_is_used(self):
        self.client_config({"a": {"url": FRESH_URL}})
        self.assertChosen(".claude.json")

    def test_a_non_empty_config_json_wins_over_an_existing_claude_json(self):
        self.client_config({"a": {"url": STALE_URL}})
        self.legacy({"a": {"url": FRESH_URL}})
        self.assertChosen(".config.json")
        self.assertEqual(mcp_servers.user_servers(), {"a": FRESH_URL})

    def test_an_empty_writable_config_json_wins_only_when_the_global_file_is_missing(self):
        path = self.legacy(raw="")
        os.chmod(path, 0o600)
        self.assertChosen(".config.json")
        self.client_config({"a": {"url": FRESH_URL}})
        self.assertChosen(".claude.json")

    def test_an_empty_config_json_without_a_write_bit_is_not_used(self):
        path = self.legacy(raw="")
        os.chmod(path, 0o444)
        self.addCleanup(os.chmod, path, 0o600)
        if os.name == "nt":
            self.skipTest("Windows reports the write bits from the read-only attribute only")
        self.assertChosen(".claude.json")

    def test_a_folder_named_config_json_is_not_used(self):
        (self.profile / ".config.json").mkdir()
        self.client_config({"a": {"url": FRESH_URL}})
        self.assertChosen(".claude.json")

    @unittest.skipIf(os.name == "nt", "a symbolic link needs a privilege on Windows")
    def test_a_link_is_followed_as_the_client_follows_it(self):
        target = self.profile / "dotfiles.json"
        target.write_text(json.dumps({"mcpServers": {"a": {"url": FRESH_URL}}}))
        (self.profile / ".config.json").symlink_to(target)
        self.client_config({"a": {"url": STALE_URL}})
        self.assertChosen(".config.json")
        (self.profile / ".config.json").unlink()
        (self.profile / ".config.json").symlink_to(self.profile / "missing.json")
        self.assertChosen(".claude.json")

    def test_a_custom_oauth_url_names_another_global_file(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_CUSTOM_OAUTH_URL": "https://login.example"}):
            self.assertChosen(".claude-custom-oauth.json")
            self.legacy({"a": {"url": FRESH_URL}})
            self.assertChosen(".config.json")

    def test_without_claude_config_dir_the_config_home_is_dot_claude(self):
        home = Path(tempfile.mkdtemp(prefix="client-config-home-"))
        env = {k: v for k, v in os.environ.items() if k != "CLAUDE_CONFIG_DIR"}
        env.update(HOME=str(home), USERPROFILE=str(home))
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(mcp_servers.claude_json(), home / ".claude.json")
            (home / ".claude").mkdir()
            (home / ".claude" / ".config.json").write_text("{}")
            self.assertEqual(mcp_servers.claude_json(), home / ".claude" / ".config.json")
            self.assertEqual(Path(_guard_module()._client_config()), home / ".claude" / ".config.json")

    def test_the_profile_id_does_not_change_with_the_chosen_file(self):
        self.client_config({"a": {"url": FRESH_URL}})
        before = mcp_servers.profile()
        self.legacy({"a": {"url": FRESH_URL}})
        self.assertEqual(mcp_servers.profile(), before, "the key of an origin stays the same")

    def test_an_empty_claude_config_dir_changes_nothing(self):
        # outside the suite's own guard, with the default home: only the empty value refuses (a check, no write)
        env = {k: v for k, v in os.environ.items() if k != "MAISECRETS_TEST_HOME_OWNED"}
        env["CLAUDE_CONFIG_DIR"] = ""
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(mcp_servers, "HOME", mcp_servers._DEFAULT_HOME):
            self.assertFalse(mcp_servers._may_change_config())
            self.assertEqual(mcp_servers.legacy_file(), Path(".config.json"), "relative, as `??` in the client")
            self.assertEqual(Path(_guard_module()._client_config()).name, ".config.json"
                             if (Path.cwd() / ".config.json").is_file() else ".claude.json")
            self.assertEqual(mcp_servers.user_servers(), {}, "no server is read from a file the hook cannot know")

    def test_the_config_home_is_normalized_to_nfc_as_the_client_does(self):
        import unicodedata
        nfd = unicodedata.normalize("NFD", str(self.profile / "Pr\u00f6file"))
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": nfd}):
            want = unicodedata.normalize("NFC", nfd)
            self.assertEqual(str(mcp_servers.legacy_file()), os.path.join(want, ".config.json"))
            self.assertEqual(str(mcp_servers.global_file()), os.path.join(nfd, ".claude.json"), "keeps the spelling")
            g, seen, real_stat = _guard_module(), [], os.stat
            with mock.patch.object(g.os, "stat", side_effect=lambda p: seen.append(p) or real_stat(p)):
                g._client_config()
            self.assertEqual(seen, [os.path.join(want, ".config.json")], "the guard looks at the NFC name too")

    def test_an_empty_writable_config_json_beside_a_broken_global_link_is_used(self):
        if os.name == "nt":
            self.skipTest("a symbolic link needs a privilege on Windows")
        path = self.legacy(raw="")
        os.chmod(path, 0o600)
        (self.profile / ".claude.json").symlink_to(self.profile / "missing.json")
        self.assertChosen(".config.json")

    def test_a_global_file_that_is_a_folder_still_counts_as_existing(self):
        path = self.legacy(raw="")
        os.chmod(path, 0o600)
        (self.profile / ".claude.json").mkdir()
        self.assertChosen(".claude.json")

    def test_the_account_of_the_install_check_comes_from_the_chosen_file(self):
        from maisecrets import cli
        self.client_config({}, oauthAccount={"organizationUuid": "org-stale", "accountUuid": "acc-stale"})
        self.assertEqual(cli._active_account(), "org-stale_acc-stale")
        self.legacy(raw=json.dumps({"oauthAccount": {"organizationUuid": "org-new", "accountUuid": "acc-new"}}))
        self.assertEqual(cli._active_account(), "org-new_acc-new")
        self.assertEqual(_guard_module()._account(), "org-new_acc-new")


if __name__ == "__main__":
    unittest.main()
