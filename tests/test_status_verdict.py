"""The verdict on top of /maisecrets:status (maisecrets/status_verdict.py): each line ok, warn or FAIL, from temp
fakes of hooks.log, the marketplace copies of Claude Code and Codex, the store and the incident record.
Never the real paths.

Run: python3 -m unittest tests.test_status_verdict -v
"""
from __future__ import annotations

import calendar
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import cli, incidents, status_verdict as sv  # noqa: E402

HOME = Path(os.environ["MAISECRETS_HOME"])
SESSION = "abcdef12-3456-7890"


def st(c) -> tuple[str, str]:
    """(state, all of the check's text): the fact, the next command and the longer detail."""
    return c.state, " | ".join(x for x in (c.fact, c.next and "Next: " + c.next, c.detail) if x)


def stamp(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t))


def plugin(folder: Path, version: str, codex: bool = False) -> Path:
    d = folder / (".codex-plugin" if codex else ".claude-plugin")
    d.mkdir(parents=True, exist_ok=True)
    (d / "plugin.json").write_text(json.dumps({"name": "maisecrets", "version": version}))
    return folder


def marketplace(checkout: Path, version: str) -> None:
    plugin(checkout, version)
    plugin(checkout, version, codex=True)
    (checkout / ".claude-plugin" / "marketplace.json").write_text(json.dumps(
        {"name": "maisecrets", "plugins": [{"name": "maisecrets", "source": "./", "version": "0.0.1"}]}))


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.claude = self.tmp / "claude"
        self.codex = self.tmp / "codex"


class HooksLineTests(_Tmp):
    def log(self, rows) -> Path:
        p = self.tmp / "hooks.log"
        p.write_text("".join(f"{stamp(t)}\t{ev}\tclaude\t{sess}\tBash\tpass\t5ms\tok\n" for t, ev, sess in rows))
        return p

    def test_ok_when_the_tool_call_hook_of_this_session_just_ran(self):
        now = time.time()
        log = self.log([(now - 180, "user-prompt", SESSION), (now - 2, "pre-tool", SESSION)])
        state, text = st(sv.hooks_verdict(log, SESSION, now))
        self.assertEqual(state, "ok")
        self.assertIn("ran (prompt 3 min ago, tool call 2 s ago)", text)
        self.assertNotIn("result", text.split(" | ")[0], "the short fact names only the hooks that ran")
        self.assertIn("the tool-result hook not yet", text)

    def test_fail_when_no_hook_of_this_session_ran(self):
        now = time.time()
        log = self.log([(now - 2, "pre-tool", "otherses")])
        state, text = st(sv.hooks_verdict(log, SESSION, now))
        self.assertEqual(state, "FAIL")
        self.assertIn("a new session", text)

    def test_warn_when_this_command_has_no_tool_call_hook(self):
        now = time.time()
        log = self.log([(now - 900, "user-prompt", SESSION), (now - 900, "pre-tool", SESSION)])
        state, text = st(sv.hooks_verdict(log, SESSION, now))
        self.assertEqual(state, "warn")
        self.assertIn("Next:", text)

    def test_fail_when_only_the_tool_call_hook_ran(self):
        # the session's prompts (/maisecrets:status itself, in Claude Code) fired UserPromptSubmit: no row is a failure
        now = time.time()
        state, text = st(sv.hooks_verdict(self.log([(now - 5, "pre-tool", SESSION)]), SESSION, now))
        self.assertEqual(state, "FAIL")
        self.assertIn("the prompt hook did not run", text)
        self.assertIn("the tool-call hook 5 s ago", text)

    def test_two_sessions_with_the_same_first_characters_are_told_apart(self):
        # Codex thread ids (UUIDv7) share their first characters for about a minute
        now = time.time()
        other = SESSION[:8] + "-other-thread"
        log = self.log([(now - 5, "user-prompt", other), (now - 2, "pre-tool", other)])
        self.assertEqual(sv.hooks_verdict(log, SESSION, now)[0], "FAIL")

    def test_the_session_whose_tool_call_hook_just_ran_is_this_one(self):
        # Claude Code started from a Codex shell inherits CODEX_THREAD_ID; the hooks ran under the Claude session
        now = time.time()
        log = self.log([(now - 60, "user-prompt", SESSION), (now - 2, "pre-tool", SESSION),
                        (now - 3000, "user-prompt", "outer-codex-thread"),
                        (now - 3000, "pre-tool", "outer-codex-thread")])
        self.assertEqual(sv.hooks_verdict(log, ["outer-codex-thread", SESSION], now)[0], "ok")
        self.assertEqual(sv.hooks_verdict(log, [SESSION, "outer-codex-thread"], now)[0], "ok")

    def test_warn_outside_a_session(self):
        now = time.time()
        state, text = st(sv.hooks_verdict(self.log([(now - 5, "pre-tool", "x")]), None, now))
        self.assertEqual(state, "warn")
        self.assertIn("Next:", text)


class ResultHookTests(_Tmp):
    """#151: the head line claims the protection of tool results only after the tool-result hook ran in the session."""

    def log(self, rows) -> Path:
        """rows: (time, event, tool, decision) of this session."""
        p = self.tmp / "hooks.log"
        p.write_text("".join(f"{stamp(t)}\t{ev}\tclaude\t{SESSION}\t{tool}\t{dec}\t5ms\tok\n"
                             for t, ev, tool, dec in rows))
        return p

    def head(self, check) -> str:
        return sv.head_line("9.9.9", [check], "claude")

    def verdict(self, *earlier, now=None):
        """A session with a prompt, the given earlier rows, and this command's tool call 1 s ago."""
        now = time.time() if now is None else now
        rows = [(now - 900, "user-prompt", "-", "pass"), *earlier, (now - 1, "pre-tool", "Bash", "pass")]
        return sv.hooks_verdict(self.log(rows), SESSION, now, client="claude")

    @staticmethod
    def broken(now) -> list:
        """Rows that show a missing result hook: three Bash or MCP calls let through, from two prompts, each followed
        by two later calls (a Read and this command), all older than RECENT."""
        return [(now - 800, "pre-tool", "mcp__demo__t", "pass"), (now - 700, "pre-tool", "Bash", "pass"),
                (now - 500, "user-prompt", "-", "pass"), (now - 400, "pre-tool", "Bash", "context"),
                (now - 300, "pre-tool", "Read", "pass")]

    def test_a_hooks_check_that_raises_claims_nothing(self):
        # the status command's own hooks check: _guarded gives it UNKNOWN_NOTE only under the name "hooks"
        with mock.patch.object(sv, "hooks_verdict", side_effect=RuntimeError("boom")):
            out = sv.report(ROOT)
        hooks = [c for c in out["checks"] if c.name == "hooks"]
        self.assertEqual([(c.state, c.note) for c in hooks], [("warn", sv.UNKNOWN_NOTE)])
        self.assertNotIn("protects", sv.head_line("9.9.9", out["checks"], "claude"))

    def test_a_prompt_row_alone_with_names_off_keeps_the_names_limit(self):
        hooks = sv.Check("ok", "hooks", "ran", None, None, sv.TOOLS_PENDING)
        names = sv.Check("warn", "names", "off", None, None)
        head = sv.head_line("9.9.9", [hooks, names], "claude")
        self.assertIn("protects prompts; tool calls and results not checked yet; names are not checked", head)

    def test_the_first_status_of_a_session_is_ok_and_claims_no_protection_of_results(self):
        check = self.verdict()
        self.assertEqual(check.state, "ok", "a working session must not look broken before its first result")
        head = self.head(check)
        self.assertNotIn("protects this session", head)
        self.assertIn("\U0001F512", head)
        self.assertIn("tool results not checked yet", head)
        self.assertIn("The tool-result hook runs first after this command",
                      "\n".join(sv.check_lines([check], "claude")))

    def test_earlier_tool_calls_from_two_prompts_with_no_result_hook_are_incomplete(self):
        now = time.time()
        check = self.verdict(*self.broken(now), now=now)
        self.assertEqual((check.state, check.fact), ("warn", "no result hook"))
        self.assertIn("3 earlier tool calls of this session, from more than one prompt", check.detail)
        head = self.head(check)
        self.assertIn("protection incomplete", head)
        self.assertNotIn("protects", head)
        self.assertNotIn("\U0001F512", head)
        # hooks that run at the same time append their rows out of order
        shuffled = self.verdict(*reversed(self.broken(now)), now=now)
        self.assertEqual((shuffled.state, shuffled.fact), ("warn", "no result hook"))

    def test_a_result_row_of_either_kind_makes_it_protected(self):
        now = time.time()
        for event in ("post-tool", "post-tool-failure"):
            check = self.verdict(*self.broken(now), (now - 699, event, "Bash", "pass"), now=now)
            self.assertEqual((check.state, check.note), ("ok", None), event)
            self.assertIn("protects this session \u00b7 all checks ok", self.head(check), event)

    def test_calls_that_cannot_show_a_missing_result_hook_do_not_count(self):
        # each case changes one row of broken(): then fewer than three calls, or one prompt, are left
        now = time.time()

        def changed(index, row=None):
            rows = self.broken(now)
            if row is None:
                del rows[index]
            else:
                rows[index] = row
            return rows
        cases = {
            "denied by the hook": changed(1, (now - 700, "pre-tool", "Bash", "deny")),
            "blocked by the hook": changed(1, (now - 700, "pre-tool", "Bash", "block")),
            # maisecrets' own ask is logged "ask" (before 0.9.65 "rewrite"); the person may refuse it
            "a maisecrets ask": changed(1, (now - 700, "pre-tool", "Bash", "ask")),
            "a rewritten call, or an ask of a version before 0.9.65": changed(1, (now - 700, "pre-tool", "Bash",
                                                                                   "rewrite")),
            "a tool whose result hook a client may skip": changed(1, (now - 700, "pre-tool", "apply_patch", "pass")),
            "another tool": changed(1, (now - 700, "pre-tool", "SendMessage", "pass")),
            "two calls only, two refused asks": changed(1),
            "all in one prompt, a turn ended at an ask": changed(2),
            # a slow call beside this one, a subagent's: its result is still to come
            "younger than RECENT": self.broken(now)[:3] + [(now - sv.RECENT + 30, "pre-tool", "Bash", "pass"),
                                                            (now - sv.RECENT + 40, "pre-tool", "Read", "pass")],
            # the last call had only this command after it: the person may have refused it
            "no other call after the last one": changed(4),
            # a later call in the same second is no proof that it ended
            "followed only within its second": changed(4, (now - 400, "pre-tool", "Read", "pass")),
        }
        for name, rows in cases.items():
            check = self.verdict(*rows, now=now)
            self.assertEqual((check.state, check.note), ("ok", sv.RESULT_PENDING), name)
        self.assertEqual(self.verdict(*self.broken(now), now=now).state, "warn", "premise: the unchanged rows warn")

    def test_another_session_s_calls_do_not_count(self):
        now = time.time()
        p = self.log([(now - 900, "user-prompt", "-", "pass"), (now - 1, "pre-tool", "Bash", "pass")])
        with open(p, "a", encoding="utf-8") as f:
            for at, ev, tool, dec in self.broken(now):
                f.write(f"{stamp(at)}\t{ev}\tclaude\tother-session\t{tool}\t{dec}\t5ms\tok\n")
        self.assertEqual(sv.hooks_verdict(p, SESSION, now).state, "ok")

    def test_the_names_and_mod_head_lines_keep_the_result_caveat(self):
        check = self.verdict()
        names = sv.Check("warn", "names", "x", None, None)
        mod = sv.Check("warn", "mod", "did not run", None, None)
        self.assertIn("names are not checked; tool results not checked yet",
                      sv.head_line("9.9.9", [check, names], "claude"))
        self.assertIn("mod off: no lock or click; tool results not checked yet",
                      sv.head_line("9.9.9", [check, mod], "claude"))


class ModLineTests(_Tmp):
    """The mod of Claude Code (status_verdict.mod_verdict): a `mod` row in hooks.log, which the mod's prompt check and
    its ask at the session start write (note_mod), tells that it runs in this session."""

    log = HooksLineTests.log

    def test_claude_code_with_a_prompt_and_no_mod_row_says_the_mod_is_off_and_names_the_text_form(self):
        now = time.time()
        log = self.log([(now - 60, "user-prompt", SESSION), (now - 2, "pre-tool", SESSION),
                        (now - 30, sv.MOD_EVENT, "other-session-with-the-mod")])
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "cli"}):
            check = sv.mod_verdict(log, [SESSION], "claude")
        self.assertEqual((check.state, check.name, check.fact), ("warn", "mod", "did not run"))
        self.assertIn("no lock or click on values and references", check.note)
        self.assertIn("maisecrets: sref login NAME", check.note, "the text form, which runs without the mod")
        head = sv.head_line("9.9.9", [check], "claude")
        self.assertIn("protects this session; mod off: no lock or click", head)
        self.assertIn("maisecrets: sref login NAME", "\n".join(sv.check_lines([check], "claude")))

    def test_a_mod_row_of_this_session_or_no_prompt_yet_gives_no_line(self):
        now = time.time()
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "cli"}):
            with_mod = self.log([(now - 60, "user-prompt", SESSION), (now - 61, sv.MOD_EVENT, SESSION)])
            self.assertIsNone(sv.mod_verdict(with_mod, [SESSION], "claude"))
            no_prompt = self.log([(now - 2, "pre-tool", SESSION)])
            self.assertIsNone(sv.mod_verdict(no_prompt, [SESSION], "claude"), "nothing to compare yet")

    def test_codex_cowork_and_no_session_get_no_line(self):
        now = time.time()
        log = self.log([(now - 60, "user-prompt", SESSION), (now - 2, "pre-tool", SESSION)])
        self.assertIsNone(sv.mod_verdict(log, [SESSION], "codex"), "Codex has no mod")
        self.assertIsNone(sv.mod_verdict(log, [], None), "outside a session")
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"}):
            self.assertIsNone(sv.mod_verdict(log, [SESSION], "claude"), "Cowork: the mod draws nothing there")

    def test_a_mod_row_is_no_hook_run(self):
        now = time.time()
        log = self.log([(now - 2, sv.MOD_EVENT, SESSION)])
        check = sv.hooks_verdict(log, SESSION, now)
        self.assertEqual((check.state, check.fact), ("FAIL", "no hook ran"), "the mod ran, no hook did")
        log = self.log([(now - 9, "user-prompt", SESSION), (now - 2, sv.MOD_EVENT, SESSION)])
        self.assertEqual(set(sv.last_runs(log, SESSION)), {"user-prompt"})
        self.assertEqual(set(sv.last_runs(log, SESSION, mod=True)), {sv.MOD_EVENT})

    def test_note_mod_writes_the_row_the_check_reads(self):
        log = HOME / "hooks.log"
        old = log.read_bytes() if log.exists() else None
        self.addCleanup(lambda: log.write_bytes(old) if old is not None else log.unlink(missing_ok=True))
        sv.note_mod({"session_id": SESSION + "-note"})
        self.assertIn(sv.MOD_EVENT, sv.last_runs(log, SESSION + "-note", mod=True))
        self.assertEqual(sv.last_runs(log, SESSION + "-note"), {})

    def test_the_mod_entries_of_the_launcher_write_the_row(self):
        import subprocess
        log = HOME / "hooks.log"
        old = log.read_bytes() if log.exists() else None
        self.addCleanup(lambda: log.write_bytes(old) if old is not None else log.unlink(missing_ok=True))
        values, prompt = "mod" + "-values", "mod" + "-prompt"   # the test's environment keeps its temp home
        for entry, payload, rows in (
                (values, {"session_id": SESSION + "-start", "keys": [], "refs": []}, 1),
                (values, {"session_id": SESSION + "-draw", "keys": ["SECRET" + "_c1"]}, 0),
                (prompt, {"session_id": SESSION + "-prompt", "prompt": "a plain question", "origin": "composer",
                          "cwd": str(self.tmp)}, 1)):
            with self.subTest(entry=entry, payload=payload):
                r = subprocess.run([sys.executable, str(ROOT / "hooks" / "dispatch.py"), entry],
                                   input=json.dumps(payload), capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(len(sv.last_runs(log, payload["session_id"], mod=True)), rows,
                                 "the ask at the session start writes it, a drawing does not")


class HooksWatchTests(_Tmp):
    """The mod's hooks watch and its second net ask hooks.log whether a hook ran since a moment
    (status_verdict.ran_since, hooks_watch): a row of the event, this session, at or after that second."""

    log = HooksLineTests.log

    def test_a_row_of_the_event_since_the_moment_counts_and_an_older_or_other_one_does_not(self):
        now = time.time()
        log = self.log([(now - 60, "user-prompt", SESSION), (now, "post-tool", SESSION),
                        (now, "user-prompt", "another-session"), (now, sv.MOD_EVENT, SESSION)])
        self.assertTrue(sv.ran_since(log, SESSION, "post-tool", now))
        self.assertTrue(sv.ran_since(log, SESSION, "user-prompt", now - 60.4), "the same second counts")
        self.assertFalse(sv.ran_since(log, SESSION, "user-prompt", now - 5), "only an older row")
        self.assertFalse(sv.ran_since(log, SESSION, sv.MOD_EVENT, now - 5), "a mod row is no hook run")
        self.assertFalse(sv.ran_since(log, "", "post-tool", 0), "no session")
        self.assertFalse(sv.ran_since(self.tmp / "absent.log", SESSION, "post-tool", 0), "no log")

    def test_the_watch_answers_from_this_homes_log_and_nothing_in_cowork(self):
        log = HOME / "hooks.log"
        old = log.read_bytes() if log.exists() else None
        self.addCleanup(lambda: log.write_bytes(old) if old is not None else log.unlink(missing_ok=True))
        now = time.time()
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "cli"}):
            self.assertEqual(sv.hooks_watch({"session_id": SESSION + "-w", "since": now}), {"ran": False})
            with open(log, "a", encoding="utf-8") as f:
                f.write(f"{stamp(now)}\tuser-prompt\tclaude\t{SESSION}-w\t-\tpass\t9ms\tok\n")
            self.assertEqual(sv.hooks_watch({"session_id": SESSION + "-w", "since": now}), {"ran": True})
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"}):
            self.assertEqual(sv.hooks_watch({"session_id": SESSION + "-x", "since": now}), {"ran": None})


class VersionLineTests(_Tmp):
    def claude_install(self, installed: str, newest: str | None, auto: bool | None = True) -> Path:
        root = plugin(self.claude / "plugins" / "cache" / "maisecrets" / "maisecrets" / installed, installed)
        if newest:
            checkout = self.claude / "plugins" / "marketplaces" / "maisecrets"
            marketplace(checkout, newest)
            entry = {"installLocation": str(checkout), "lastUpdated": "2026-11-15T10:00:00.000Z"}
            if auto is not None:
                entry["autoUpdate"] = auto
            (self.claude / "plugins" / "known_marketplaces.json").write_text(json.dumps({"maisecrets": entry}))
        return root

    def codex_install(self, installed: str, newest: str | None) -> Path:
        root = plugin(self.codex / "plugins" / "cache" / "maisecrets" / "maisecrets" / installed, installed,
                      codex=True)
        if newest:
            marketplace(self.codex / ".tmp" / "marketplaces" / "maisecrets", newest)
        return root

    def verdict(self, root: Path) -> tuple[str, str]:
        return st(sv.version_verdict(sv.newest(root, self.claude, self.codex)))

    def test_claude_code_warns_with_the_update_command_when_the_copy_is_newer(self):
        state, text = self.verdict(self.claude_install("0.9.10", "0.9.11"))
        self.assertEqual(state, "warn")
        self.assertIn("0.9.11", text)
        self.assertIn("claude plugin update maisecrets@maisecrets", text)

    def test_ok_when_the_copy_holds_the_same_version(self):
        state, text = self.verdict(self.claude_install("0.9.11", "0.9.11"))
        self.assertEqual(state, "ok")
        self.assertIn("2026-11-15 10:00", text)

    def test_an_old_copy_without_auto_update_is_no_ok_with_the_way_to_fresh_it(self):
        # 2026-11-24: Claude Code said "0.9.22, the newest" from a copy of 11-22; 0.9.26 was out
        fetched = calendar.timegm((2026, 11, 15, 10, 0, 0, 0, 0, 0))
        root = self.claude_install("0.9.11", "0.9.11", auto=None)        # no autoUpdate key: Claude Code's default
        info = sv.newest(root, self.claude, self.codex)
        state, text = st(sv.version_verdict(info, now=fetched + 9 * 86400))
        self.assertEqual(state, "warn")
        self.assertIn("copy 9 days old", text)
        self.assertIn("claude plugin marketplace update maisecrets", text)
        self.assertIn("auto-update", text)
        self.assertEqual(sv.version_verdict(info, now=fetched + 2 * 86400).state, "ok", "a fresh copy: ok")
        root = self.claude_install("0.9.11", "0.9.11", auto=True)
        self.assertEqual(sv.version_verdict(sv.newest(root, self.claude, self.codex), now=fetched + 9 * 86400).state,
                         "ok", "auto-update on: Claude Code keeps the copy fresh")

    def test_newest_unknown_without_a_copy_is_no_ok(self):
        state, text = self.verdict(self.claude_install("0.9.11", None))
        self.assertEqual(state, "warn")
        self.assertIn("newest unknown", text)

    def test_a_checkout_is_newest_unknown(self):
        state, text = self.verdict(plugin(self.tmp / "src", "0.9.11"))
        self.assertEqual(state, "warn")
        self.assertIn("newest unknown", text)

    def test_an_unreadable_or_pre_release_installed_version_is_no_ok(self):
        for inst in ("?", "0.9.0-rc1"):
            info = {"installed": inst, "newest": "0.9.1", "kind": "claude", "market": "m", "fetched": None,
                    "where": "Claude Code"}
            self.assertEqual(sv.version_verdict(info)[0], "warn", inst)

    def test_codex_warns_with_its_own_command(self):
        state, text = self.verdict(self.codex_install("0.9.10", "0.9.12"))
        self.assertEqual(state, "warn")
        self.assertIn("codex plugin add maisecrets@maisecrets", text)

    def test_a_marketplace_entry_that_points_elsewhere_gives_no_version(self):
        root = self.codex_install("0.9.10", "0.9.12")
        mkt = self.codex / ".tmp" / "marketplaces" / "maisecrets" / ".claude-plugin" / "marketplace.json"
        mkt.write_text(json.dumps({"plugins": [{"name": "maisecrets", "source": {"source": "url", "url": "x"}}]}))
        self.assertIn("newest unknown", self.verdict(root)[1])

    def test_a_source_outside_the_checkout_is_not_read(self):
        root = self.claude_install("0.9.10", "0.9.12")
        plugin(self.tmp / "elsewhere", "9.9.9")
        mkt = self.claude / "plugins" / "marketplaces" / "maisecrets" / ".claude-plugin" / "marketplace.json"
        mkt.write_text(json.dumps({"plugins": [{"name": "maisecrets", "source": "../../../../elsewhere"}]}))
        self.assertIn("newest unknown", self.verdict(root)[1])

    def test_the_session_start_note_names_the_newer_version_only(self):
        self.assertIn("0.9.11", sv.newer_version_note(self.claude_install("0.9.10", "0.9.11"), self.claude,
                                                      self.codex))
        shutil.rmtree(self.claude)
        self.assertIsNone(sv.newer_version_note(self.claude_install("0.9.11", "0.9.11"), self.claude, self.codex))


class CodexLineTests(_Tmp):
    def test_not_applicable_without_a_codex_install(self):
        self.assertEqual(sv.codex_verdict(self.tmp / "src", self.codex)[0], "n/a")

    def test_fail_when_the_hooks_are_not_trusted(self):
        root = self.codex / "plugins" / "cache" / "maisecrets" / "maisecrets" / "0.9.12"
        shutil.copytree(ROOT / "hooks", root / "hooks")
        plugin(root, "0.9.12", codex=True)
        (self.codex / "config.toml").write_text('[plugins."maisecrets@maisecrets"]\nenabled = true\n')
        lines = ["WARNING: maisecrets does not protect Codex now: codex hooks: 3 of 8 not trusted: open /hooks"]
        with mock.patch("maisecrets.codex_trust.status_lines", return_value=lines):
            state, text = st(sv.codex_verdict(self.tmp / "src", self.codex))
        self.assertEqual(state, "FAIL")
        self.assertIn("Next: trust them in /hooks", text)

    def test_ok_when_trusted(self):
        root = self.codex / "plugins" / "cache" / "maisecrets" / "maisecrets" / "0.9.12"
        (root / "hooks").mkdir(parents=True)
        (root / "hooks" / "hooks.json").write_text("{}")
        with mock.patch("maisecrets.codex_trust.status_lines", return_value=["codex hooks: trusted (8 of 8)"]):
            self.assertEqual(sv.codex_verdict(root, self.codex)[0], "ok")

    TRUSTED = ["codex hooks: trusted (8 of 8)"]
    UNTRUSTED = ["WARNING: maisecrets does not protect Codex now: codex hooks: 3 of 8 not trusted: open /hooks"]

    def folders(self, *names_and_ages):
        """Version folders in the Codex cache, each with its own mtime (the sort key is the version folder's)."""
        out, now = [], time.time()
        for rel, age in names_and_ages:
            root = self.codex / "plugins" / "cache" / rel
            shutil.copytree(ROOT / "hooks", root / "hooks")
            plugin(root, root.name, codex=True)
            os.utime(root, (now - age,) * 2)
            out.append(root)
        return out

    def read_by(self, root, lines):
        with mock.patch("maisecrets.codex_trust.status_lines", return_value=lines) as read:
            state = sv.codex_verdict(root, self.codex)[0]
        return state, read.call_args[0][0]

    @unittest.skipUnless(importlib.util.find_spec("tomllib"), "tomllib is Python 3.11+")
    def test_the_line_reads_the_enabled_folder_not_a_newer_stale_one(self):
        stale, live = self.folders(("old/maisecrets/0.9.13", 0), ("maisecrets/maisecrets/0.9.12", 600))
        (self.codex / "config.toml").write_text('[plugins."maisecrets@maisecrets"]\nenabled = true\n')
        self.assertEqual(self.read_by(self.tmp / "src", self.TRUSTED), ("ok", live))

    @unittest.skipUnless(importlib.util.find_spec("tomllib"), "tomllib is Python 3.11+")
    def test_of_two_enabled_folders_the_line_reads_the_newer_one(self):
        # an entry with no enabled key counts as enabled; the older folder sorts last by name
        newer, older = self.folders(("a/maisecrets/0.9.13", 0), ("b/maisecrets/0.9.14", 600))
        (self.codex / "config.toml").write_text('[plugins."maisecrets@a"]\n[plugins."maisecrets@b"]\nenabled = true\n')
        self.assertEqual(self.read_by(self.tmp / "src", self.TRUSTED), ("ok", newer))

    def test_with_no_enabled_folder_the_line_still_reads_the_newest_and_fails(self):
        # the newer folder sorts first by path and version; the disabled entry is on the older folder
        older, newer = self.folders(("b/maisecrets/0.9.13", 600), ("a/maisecrets/0.9.12", 0))
        self.assertEqual(self.read_by(self.tmp / "src", self.UNTRUSTED), ("FAIL", newer))
        (self.codex / "config.toml").write_text('[plugins."maisecrets@b"]\nenabled = false\n')
        self.assertEqual(self.read_by(self.tmp / "src", self.UNTRUSTED), ("FAIL", newer))

    def test_a_disabled_installed_root_is_still_read(self):
        root, newer = self.folders(("maisecrets/maisecrets/0.9.12", 600), ("other/maisecrets/0.9.13", 0))
        (self.codex / "config.toml").write_text('[plugins."maisecrets@maisecrets"]\nenabled = false\n')
        self.assertEqual(self.read_by(root, self.UNTRUSTED), ("FAIL", root))

    @unittest.skipUnless(importlib.util.find_spec("tomllib"), "tomllib is Python 3.11+")
    def test_an_enabled_installed_root_wins_over_a_newer_enabled_folder(self):
        root, newer = self.folders(("maisecrets/maisecrets/0.9.12", 600), ("other/maisecrets/0.9.13", 0))
        (self.codex / "config.toml").write_text(
            '[plugins."maisecrets@maisecrets"]\nenabled = true\n[plugins."maisecrets@other"]\nenabled = true\n')
        self.assertEqual(self.read_by(root, self.TRUSTED), ("ok", root))


class StoreLineTests(unittest.TestCase):
    def setUp(self):
        HOME.mkdir(parents=True, exist_ok=True)
        (HOME / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')
        # an empty store of its own: the line counts the values, and a module before this one may have left some (#65)
        for name in ("index.json", "vault.json"):
            path = HOME / name
            if path.exists():
                kept = path.read_bytes()
                self.addCleanup(path.write_bytes, kept)
                path.unlink()

    def test_the_test_store_answers_and_says_test_mode(self):
        state, text = st(sv.store_verdict())
        self.assertEqual(state, "warn")
        self.assertIn("test file, 0 values | Next: set backend in config.json", text)

    def test_ok_for_a_real_store_that_answers(self):
        with mock.patch("maisecrets.vault.JsonFileBackend.test_mode", False):
            self.assertEqual(sv.store_verdict()[0], "ok")

    def test_fail_when_the_store_does_not_answer(self):
        with mock.patch("maisecrets.vault.JsonFileBackend.get", side_effect=OSError("locked")):
            state, text = st(sv.store_verdict())
        self.assertEqual(state, "FAIL")
        self.assertIn("Next:", text)


class IncidentLineTests(unittest.TestCase):
    def setUp(self):
        HOME.mkdir(parents=True, exist_ok=True)
        incidents.clear(HOME)
        self.addCleanup(lambda: incidents.clear(HOME))

    def test_ok_without_incidents(self):
        self.assertEqual(sv.incidents_verdict()[0], "ok")

    def test_warn_with_the_report_command_and_what_it_means(self):
        today = time.strftime("%Y-%m-%d")
        (HOME / "incidents.json").write_text(json.dumps({"version": 1, "groups": {"store.lock/lock": {
            "code": "store.lock", "cause": "lock", "class": "fail-closed", "event": "UserPromptSubmit",
            "tool_class": "-", "client": "claude", "days": [today], "count": 3, "plugin_version": "0.9.12"}}}))
        state, text = st(sv.incidents_verdict())
        self.assertEqual(state, "warn")
        self.assertIn("maisecrets: report incident", text)
        self.assertIn("3 in 30 days", text)
        self.assertIn("3 times maisecrets refused a call", text)


def check(state: str, name: str, fact: str = "x", nxt: str | None = None) -> sv.Check:
    return sv.Check(state, name, fact, nxt, None)


OK6 = [check("ok", n) for n in sv.NAMES]


class HeadLineTests(unittest.TestCase):
    def test_all_ok_is_protected_with_all_checks_ok(self):
        self.assertEqual(sv.head_line("0.9.13", OK6, "claude"),
                         "\U0001F512 maisecrets 0.9.13 protects this session \u00b7 all checks ok")

    def test_warns_are_counted_as_notes(self):
        checks = OK6[:4] + [check("warn", "incidents", nxt="/maisecrets:report incident"),
                            check("warn", "self-test", nxt="/maisecrets:status test")]
        self.assertEqual(sv.head_line("0.9.13", checks, "claude"),
                         "\U0001F512 maisecrets 0.9.13 protects this session \u00b7 2 notes")

    def test_a_fail_opens_the_lock(self):
        checks = [check("FAIL", "hooks", nxt="a")] + OK6[1:4] + [check("warn", "incidents", nxt="b"), OK6[5]]
        head = sv.head_line("0.9.13", checks, "codex")
        self.assertEqual(head, "\u26a0\ufe0f maisecrets 0.9.13 is NOT protecting this session \u00b7 1 failure")
        self.assertNotIn("\U0001F512", head)

    def test_outside_a_session_no_lock_and_no_claim(self):
        for checks in (OK6, [check("warn", "hooks", nxt="a")] + OK6[1:], [check("FAIL", "store", nxt="a")] + OK6[1:]):
            head = sv.head_line("0.9.13", checks, None)
            self.assertTrue(head.startswith("maisecrets 0.9.13 \u00b7 status outside a client session"), head)
            self.assertNotIn("protect", head)
            self.assertNotIn("\U0001F512", head)
            self.assertNotIn("\u26a0\ufe0f", head)


class CheckLineTests(_Tmp):
    """Realistic facts: every state of every check, built by the verdict functions, fits in 80 columns."""

    def all_checks(self) -> list:
        now = time.time()
        log = self.tmp / "hooks.log"
        rows = [(now - 3599, "user-prompt"), (now - 59, "pre-tool"), (now - 86399, "post-tool")]
        log.write_text("".join(f"{stamp(t)}\t{ev}\tclaude\t{SESSION}\tBash\tpass\t5ms\tok\n" for t, ev in rows))
        out = [sv.hooks_verdict(log, SESSION, now, client=c) for c in (None, "claude", "codex")]
        out += [sv.hooks_verdict(self.tmp / "none.log", s, now, client=c) for s in (SESSION, None)
                for c in (None, "claude", "codex")]
        log2 = self.tmp / "h2.log"
        log2.write_text(f"{stamp(now - 5)}\tpre-tool\tclaude\t{SESSION}\tBash\tpass\t5ms\tok\n")
        out.append(sv.hooks_verdict(log2, SESSION, now))
        log2.write_text(f"{stamp(now - 900)}\tuser-prompt\tclaude\t{SESSION}\tBash\tpass\t5ms\tok\n"
                        f"{stamp(now - 900)}\tpre-tool\tclaude\t{SESSION}\tBash\tpass\t5ms\tok\n")
        out.append(sv.hooks_verdict(log2, SESSION, now))
        rows = [(now - 900, "user-prompt", "Bash"), *[(at, ev, tool) for at, ev, tool, _d
                                                        in ResultHookTests.broken(now)], (now - 5, "pre-tool", "Bash")]
        log2.write_text("".join(f"{stamp(t)}\t{ev}\tclaude\t{SESSION}\t{tool}\tpass\t5ms\tok\n"
                                for t, ev, tool in rows))
        out += [sv.hooks_verdict(log2, SESSION, now, client=c) for c in (None, "claude", "codex")]  # #151
        for kind in ("claude", "codex", "synced", "other"):
            for inst, new in (("0.9.13", "0.9.13"), ("0.9.12", "0.9.13"), ("0.9.13", None), ("0.10.0-rc1", "0.9.13")):
                out.append(sv.version_verdict({"installed": inst, "newest": new, "kind": kind, "market": "maisecrets",
                                               "fetched": "2026-11-15T10:00:00.000Z", "where": "Claude Code"}))
                out.append(sv.version_verdict({"installed": inst, "newest": new, "kind": kind, "market": "maisecrets",
                                               "fetched": "2026-11-15T10:00:00.000Z", "where": "Claude Code",
                                               "auto": False}, now=time.time() + 999 * 86400))
        lines = ["WARNING: maisecrets does not protect Codex now: codex hooks: 3 of 8 not trusted: open /hooks"]
        with mock.patch("maisecrets.codex_trust.status_lines", return_value=lines):
            out.append(sv.codex_verdict(ROOT, self.codex))
        with mock.patch("maisecrets.vault.JsonFileBackend.get", side_effect=TimeoutError("slow")):
            out.append(sv.store_verdict())
        out.append(sv.store_verdict())
        out.append(sv.Check("ok", "store", "Windows Credential Locker, 9999 values", None, None))
        out.append(sv.Check("warn", "incidents", "9999 in 30 days", "/maisecrets:report incident", None))
        return out

    def test_no_check_line_over_80_characters(self):
        from maisecrets import selftest
        checks = self.all_checks()
        with mock.patch.object(selftest, "load", return_value={}):
            checks.append(selftest.verdict(sessions=[SESSION]))
        texts = {"tool": 1.0, "prompt": None, "leak": None}
        for res in ({"tool": 1.0}, {"prompt": 1.0}, {"leak": 1.0}, {"tool": 1.0, "prompt": 2.0}):
            with mock.patch.object(selftest, "load", return_value={"result": {**texts, **res}}):
                for c in (None, "claude", "codex"):
                    checks.append(selftest.verdict(now=86000.0, sessions=[SESSION], client=c))
        with mock.patch.object(selftest, "load", return_value={"result": {**texts, "tool": 1.0, "prompt": 2.0,
                                                                          "session": "other", "version": "0"}}):
            checks.append(selftest.verdict(now=86000.0 * 3, sessions=[SESSION], version="0.9.13"))
        self.assertIn("warn", {c.state for c in checks})
        self.assertIn("FAIL", {c.state for c in checks})
        for client in (None, "claude", "codex"):
            lines = sv.check_lines(checks, client)
            for line in lines:
                with self.subTest(line=line):
                    self.assertLessEqual(len(line), 80)
            arrows = {line.index("\u2192") for line in lines if "\u2192" in line}
            self.assertEqual(arrows, {sv.NAME_COL + 4 + sv.FACT_COL + 2}, "every arrow in one column")
        for c in checks:
            if c.state in ("warn", "FAIL"):
                self.assertLessEqual(len(c.fact), sv.FACT_COL, c)

    def test_marks_and_the_arrow_for_warn_and_fail_only(self):
        lines = sv.check_lines([check("ok", "hooks", "ran"), check("warn", "version", "a", "x"),
                                check("FAIL", "store", "b", "y"), check("n/a", "codex", "not installed")], "claude")
        self.assertEqual([ln[1] for ln in lines], ["\u2713", "!", "\u2717", "\u2013"])
        self.assertEqual(lines[0], " \u2713 hooks       ran")
        self.assertEqual(lines[1], " ! version     " + "a".ljust(sv.FACT_COL) + "  \u2192  x")
        self.assertNotIn("\u2192", lines[3])

    def test_codex_gets_the_typed_form(self):
        c = check("warn", "self-test", "not run", "/maisecrets:status test")
        self.assertTrue(sv.check_lines([c], "codex")[0].endswith("\u2192  maisecrets: status test"))
        self.assertTrue(sv.check_lines([c], "claude")[0].endswith("\u2192  /maisecrets:status test"))
        self.assertEqual(sv.form("status all", None), "/maisecrets status all (Codex: maisecrets: status all)")
        self.assertEqual(sv.form("status all", "codex"), "maisecrets: status all")


class StatusOutputTests(unittest.TestCase):
    def run_status(self, args: list, servers: int = 0) -> list[str]:
        buf = io.StringIO()
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        if servers:
            Path(tmp, "claude").mkdir()
            Path(tmp, "claude", ".claude.json").write_text(json.dumps({"mcpServers": {
                f"srv{i}": {"type": "http", "url": f"https://mcp{i}.example.com/mcp"} for i in range(servers)}}))
        # the client folders are temp fakes: never the real ones
        with redirect_stdout(buf), mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": tmp + "/claude",
                                                                "CODEX_HOME": tmp + "/codex"}):
            cli.cmd_status(args)
        return buf.getvalue().splitlines()

    def test_the_default_is_a_head_six_check_lines_and_one_line_of_facts(self):
        out = self.run_status([])
        self.assertTrue(out[0].startswith("maisecrets ") or out[0][:1] in ("\U0001F512", "\u26a0"), out[0])
        self.assertEqual(out[1], "")
        checks = out[2:8]
        self.assertEqual([ln.split()[1] for ln in checks], list(sv.NAMES))
        for line in checks:
            mark = line.split()[0]
            self.assertIn(mark, sv.MARK.values())
            self.assertEqual("\u2192" in line, mark in ("!", "\u2717"), line)
        self.assertEqual(out[8], "")
        self.assertRegex(out[9], r"^names: .+ \u00b7 rules: \d+ \u00b7 regions?: .+ \u00b7 \d+ label languages?$")
        self.assertTrue(out[10].startswith("all details: /maisecrets status all"))
        self.assertEqual(len(out), 11, "the default shows no details")
        self.assertNotIn("Details", out)

    def test_a_claude_code_session_without_the_mod_gets_the_mod_line_and_says_it_in_the_head(self):
        log = HOME / "hooks.log"
        old = log.read_bytes() if log.exists() else None
        self.addCleanup(lambda: log.write_bytes(old) if old is not None else log.unlink(missing_ok=True))
        now = time.time()
        sess = "0b6f1c2e-0000-4000-8000-00000000mod1"
        log.write_text("".join(f"{stamp(now - d)}\t{ev}\tclaude\t{sess}\tBash\tpass\t5ms\tok\n"
                               for d, ev in ((30, "user-prompt"), (1, "pre-tool"))))
        env = {"CLAUDE_CODE_SESSION_ID": sess, "CLAUDE_CODE_ENTRYPOINT": "cli"}
        with mock.patch.dict(os.environ, env):
            os.environ.pop("CODEX_THREAD_ID", None)
            out = self.run_status([])
        self.assertIn("mod off: no lock or click", out[0])
        mod = [i for i, ln in enumerate(out) if ln.split()[:2] == ["!", "mod"]]
        self.assertEqual(len(mod), 1, out)
        self.assertIn("did not run", out[mod[0]])
        self.assertIn("maisecrets: sref login NAME", " ".join(" ".join(out[mod[0] + 1:mod[0] + 4]).split()))
        sv.note_mod({"session_id": sess})              # the mod asked in this session: no line
        with mock.patch.dict(os.environ, env):
            os.environ.pop("CODEX_THREAD_ID", None)
            out = self.run_status([])
        self.assertFalse(any(ln.split()[:2] == ["!", "mod"] for ln in out), out)
        self.assertNotIn("mod off", out[0])

    def test_all_shows_the_checks_then_the_details(self):
        out = self.run_status(["all"], servers=8)
        self.assertEqual([ln.split()[1] for ln in out[2:8]], list(sv.NAMES))
        details = out[out.index("Details"):]
        self.assertTrue(any(ln.startswith("maisecrets ") for ln in details))
        self.assertTrue(any(ln.startswith("hooks: ") for ln in details), "the longer fact of a check")
        self.assertFalse(any("vault reference" in ln for ln in details), "removed in #215")
        self.assertFalse(any(ln.startswith("all details:") for ln in out))


class CoworkNotesTests(unittest.TestCase):
    """In Cowork each task runs in a new VM: the settings hold for one task, and no name service is reachable there.
    The short status says both, with a step only where one exists; outside Cowork nothing changes."""

    def run_status(self, env: dict, cfg: dict | None = None) -> list[str]:
        from maisecrets import home
        buf = io.StringIO()
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        base = {k: v for k, v in os.environ.items() if k != "CLAUDE_CODE_ENTRYPOINT"}
        loaded = {**home.load_config(), **(cfg or {})}
        with redirect_stdout(buf), mock.patch.dict(os.environ, {**base, "CLAUDE_CONFIG_DIR": tmp + "/claude",
                                                                "CODEX_HOME": tmp + "/codex", **env}, clear=True), \
                mock.patch.object(home, "load_config", return_value=loaded):
            cli.main(["status"])
        return buf.getvalue().splitlines()

    def test_in_cowork_the_settings_note_holds_for_this_task_and_has_no_step(self):
        out = self.run_status({"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"})
        row = [ln for ln in out if ln.startswith(" ! settings ")]
        self.assertEqual(row, [" ! settings    this task only"])
        at = out.index(row[0])
        self.assertEqual(out[at + 1], " " * (sv.NAME_COL + 4) + "a new Cowork task starts with the defaults")

    def test_in_cowork_the_task_start_note_says_no_message_before_the_first_tool_call_was_rewritten(self):
        # #158: before the AI's first tool call a message passed unseen (2026-12-04) or was blocked (2026-12-08)
        out = self.run_status({"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"})
        row = [ln for ln in out if ln.startswith(" ! task start ")]
        self.assertEqual(row, [" ! task start  not rewritten"])
        note = " ".join(ln.strip() for ln in out[out.index(row[0]) + 1:out.index(row[0]) + 4])
        self.assertIn("before the AI's first tool call: blocked or not seen, never rewritten;", note)
        self.assertIn("the task title follows such a message", note)

    def test_a_lock_in_cowork_never_covers_the_messages_before_the_first_tool_call(self):
        ok = sv.Check("ok", "hooks", "ran", None, None)
        start = sv.Check("warn", sv.TASK_START, "not seen", None, None)
        settings = sv.Check("warn", "settings", "this task only", None, None)
        plain = sv.head_line("9.9.99", [ok], "claude")
        self.assertTrue(plain.startswith("\U0001F512"), "premise: a checked session gets the lock")
        self.assertNotIn("first tool call", plain)
        line = sv.head_line("9.9.99", [ok, start, settings], "claude")
        self.assertTrue(line.startswith("\U0001F512 maisecrets 9.9.99, from the first tool call, protects"), line)
        self.assertLessEqual(len(line), sv.WIDTH, line)      # Gate A: the plain lock line of a Cowork task fits
        failed = sv.head_line("9.9.99", [sv.Check("FAIL", "hooks", "did not run", "x", None), start], "claude")
        self.assertNotIn("first tool call", failed)   # no lock, no claim to narrow

    def test_a_codex_session_with_an_inherited_cowork_entry_point_gets_no_task_start_note(self):
        # Gate A round 3: the note is a claim about a Claude Code task in Cowork
        self.assertEqual([c for c in self._notes("codex") if c.name == sv.TASK_START], [])
        self.assertTrue([c for c in self._notes("claude") if c.name == sv.TASK_START], "premise: Claude Code gets it")

    def _notes(self, client):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"}):
            return sv.cowork_notes(client)

    def test_only_the_measured_cowork_entry_point_gets_the_task_start_note(self):
        # Gate A: cowork.active() also guesses a remote worker that names itself sdk-cli; the note is a claim about
        # Cowork, so it needs the entry point Cowork's VM sets (measured 2026-11-21)
        out = self.run_status({"CLAUDE_CODE_ENTRYPOINT": "sdk-cli", "CLAUDE_CODE_REMOTE": "1",
                               "CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE": "x"})
        self.assertTrue(any(ln.startswith(" ! settings ") for ln in out), "premise: the guess takes it for Cowork")
        self.assertFalse(any(ln.startswith(" ! task start ") for ln in out), out)

    def test_in_cowork_names_off_say_why_and_name_the_term_step(self):
        out = self.run_status({"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"})
        row = [ln for ln in out if ln.startswith(" ! names ")]
        self.assertEqual(row, [" ! names       " + "off in this task".ljust(sv.FACT_COL)
                               + "  \u2192  maisecrets: term add NAME"])
        why = " ".join(ln.strip() for ln in out[out.index(row[0]) + 1:out.index(row[0]) + 4])
        self.assertIn("not reachable from Cowork", why)
        self.assertIn("gateway name service needs a gateway login in this task first", why)
        notes = 2 + sum(ln.startswith(" ! ") for ln in out if not ln.startswith((" ! settings", " ! names")))
        self.assertIn(f"{notes} notes", out[0])
        for line in out:
            self.assertLessEqual(len(line), sv.WIDTH, line)

    def test_in_cowork_a_name_source_that_is_set_gets_no_names_off_note(self):
        out = self.run_status({"CLAUDE_CODE_ENTRYPOINT": "remote_cowork"},
                              {"remote_detector": {"url": "https://ner.example.com/ner", "format": "hf"}})
        self.assertFalse(any("off in this task" in ln for ln in out), out)
        self.assertTrue(any(ln.startswith(" ! settings ") for ln in out))

    def test_outside_cowork_no_task_note_and_no_names_note(self):
        for entry in ("cli", "claude-desktop"):
            with self.subTest(entry):
                out = self.run_status({"CLAUDE_CODE_ENTRYPOINT": entry})
                self.assertFalse(any(ln.startswith((" ! settings", " ! names", " ! task start")) for ln in out), out)
                self.assertFalse(any("Cowork" in ln for ln in out), out)


if __name__ == "__main__":
    unittest.main()
