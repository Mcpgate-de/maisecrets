"""#123: a text that nobody typed reaches the model with placeholders, so an unattended session goes on; a typed
prompt with the same value is still blocked.

On 2026-11-29 an unattended session lost 21 scheduled prompts and 2 reports of background agents: the prompt hook
blocked each one and waited for /maisecrets send, which nobody typed. Two routes now (maisecrets/not_typed.py):

- a notification of the client: the mod sends it with the client's origin `task-notification`, and Python masks it
  (hooks.rewrite_prompt). The real client is measured in the harness scenario subagent_report_blocked_when_off.
- a scheduled prompt (CronCreate, ScheduleWakeup): the client gives the model its own copy of the fired prompt, so the
  PreToolUse hook masks the value when the model schedules it. Harness: scheduled_prompt_masked(_no_mod).

Run: python3 -m unittest tests.test_not_typed -v
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks, notification_pass  # noqa: E402
from maisecrets.vault import HOME, Vault  # noqa: E402

OPEN = "⟦"
SESSION = "S1"
CLAUDE = {"prompt_id": "p1", "session_id": SESSION, "transcript_path": "", "cwd": "/tmp"}
TOKEN = "glp" + "at-" + "Q7rT2vX9kM4nP8sW3yZ6"           # synthetic, the shape of a GitLab token
QUIET = "Kz7-quiet-" + "group-4417"                       # synthetic, no shape: found only as a stored value


def report(result: str) -> str:
    """A subagent's report as the client sends it, which proves itself against no transcript here."""
    return ("<task-notification>\n<task-id>a8k2m4q7x</task-id>\n<tool-use-id>toolu_01Fx</tool-use-id>\n"
            "<status>completed</status>\n<summary>Agent \"check the merge request\" completed</summary>\n"
            f"<result>{result}</result>\n</task-notification>")


def _clean() -> None:
    for name in ("index.json", "vault.json", "audit.log", "events.log", "hooks.log"):
        Path(HOME, name).unlink(missing_ok=True)
    shutil.rmtree(notification_pass._dir(), True)
    hooks._live_cache.clear()


def tearDownModule():  # noqa: N802 - unittest hook
    _clean()
    import _hygiene
    _hygiene.assert_pristine()


class Base(unittest.TestCase):
    def setUp(self):
        Path(HOME, "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True}))
        _clean()
        self.addCleanup(_clean)
        import _hygiene
        _hygiene.patch(self, hooks, "_clipboard", lambda text: True)
        _hygiene.patch(self, hooks, "_scrub_transcript_later", lambda *a, **kw: None)

    def tickets(self) -> list:
        d = notification_pass._dir()
        return sorted(os.listdir(d)) if d.is_dir() else []

    def assertPasses(self, prompt: str) -> dict:  # noqa: N802 - unittest style
        out = hooks.user_prompt(dict(CLAUDE, prompt=prompt))
        self.assertNotEqual(out.get("decision"), "block", out.get("reason"))
        return out


class NotificationTests(Base):
    def rewrite(self, prompt: str, origin: str = "task-notification") -> dict:
        return hooks.rewrite_prompt(dict(CLAUDE, prompt=prompt, origin=origin))

    def test_a_report_with_a_value_enters_with_a_placeholder_and_the_hook_lets_it_through(self):
        text = report(f"the token is {TOKEN}")
        out = self.rewrite(text)
        self.assertNotIn(TOKEN, out["text"])
        self.assertIn(OPEN + "SECRET_c", out["text"])
        self.assertEqual(out["count"], 1)
        key = re.search(OPEN + r"(SECRET_c\d+)", out["text"]).group(1)
        self.assertEqual(Vault().get(key, session=SESSION)[0], TOKEN)
        hooks._live_cache.clear()
        passed = self.assertPasses(out["text"])
        # the model learns what the placeholder is (the primer)
        self.assertIn("placeholder", passed["hookSpecificOutput"]["additionalContext"])

    def test_the_ticket_is_for_the_masked_text_only(self):
        text = report(f"the token is {TOKEN}")
        out = self.rewrite(text)
        self.assertEqual(self.tickets(), [notification_pass._name(SESSION, out["text"])])

    def test_a_clean_notification_goes_on_as_it_came_with_its_ticket(self):
        text = report("All 12 fixtures sorted.")
        self.assertEqual(self.rewrite(text), {})
        self.assertEqual(self.tickets(), [notification_pass._name(SESSION, text)])

    def test_a_stored_value_without_a_shape_is_masked_too(self):
        Vault().put(QUIET, "SECRET", "manual", session=SESSION)
        hooks._live_cache.clear()
        out = self.rewrite(report(f"the group is {QUIET}"))
        self.assertNotIn(QUIET, out["text"])
        self.assertIn(OPEN + "SECRET_c", out["text"])

    def test_the_same_text_typed_by_the_person_is_not_rewritten_and_the_hook_blocks_it(self):
        text = report(f"the token is {TOKEN}")
        for origin in ("composer", "bridge", "sdk", "peer", "scheduled-trigger", None):
            self.assertEqual(self.rewrite(text, origin), {}, origin)
        self.assertEqual(self.tickets(), [])
        self.assertEqual(hooks.user_prompt(dict(CLAUDE, prompt=text))["decision"], "block")

    def test_a_notification_with_hidden_characters_goes_on_as_it_came(self):
        text = report(f"the token is {TOKEN} \U000e0041\U000e0042")
        self.assertEqual(self.rewrite(text), {})
        self.assertEqual(hooks.user_prompt(dict(CLAUDE, prompt=text))["decision"], "block")

    def test_a_proven_report_goes_on_as_it_came(self):
        text = report(f"the token is {TOKEN}")
        with mock.patch.object(hooks, "agent_report", return_value=True) as proof:
            self.assertEqual(self.rewrite(text), {})
        self.assertTrue(proof.called)
        self.assertEqual(self.tickets(), [notification_pass._name(SESSION, text)])

    def test_with_the_report_pass_off_a_proven_report_is_masked(self):
        Path(HOME, "config.json").write_text(json.dumps({"backend": "jsonfile", "allow_plaintext_store": True,
                                                         "pass_agent_reports": False}))
        with mock.patch.object(hooks, "agent_report", return_value=True):
            out = self.rewrite(report(f"the token is {TOKEN}"))
        self.assertNotIn(TOKEN, out["text"])


class ScheduledPromptTests(Base):
    def schedule(self, tool: str, tool_input: dict) -> dict:
        return hooks.pre_tool({"tool_name": tool, "tool_input": tool_input, "session_id": SESSION, "prompt_id": "p1",
                               "hook_event_name": "PreToolUse"})

    def test_a_value_in_a_scheduled_prompt_fires_as_a_placeholder(self):
        for tool, extra in (("CronCreate", {"cron": "*/30 * * * *", "recurring": True}),
                            ("ScheduleWakeup", {"delaySeconds": 600, "reason": "next check"})):
            prompt = f"check the pipeline of the merge request with {TOKEN}"
            hso = self.schedule(tool, {**extra, "prompt": prompt})["hookSpecificOutput"]
            fired = hso["updatedInput"]["prompt"]
            self.assertNotIn(TOKEN, fired, tool)
            self.assertIn(OPEN + "SECRET_c", fired, tool)
            self.assertEqual({k: v for k, v in hso["updatedInput"].items() if k != "prompt"}, extra, tool)
            self.assertIn("scheduled prompt holds placeholders", hso["additionalContext"])
            self.assertNotIn("permissionDecision", hso)    # the normal permission rules apply
            hooks._live_cache.clear()
            # the client fires it later as a prompt: the hook lets it through, and the raw text it blocks
            self.assertPasses(fired)
            self.assertEqual(hooks.user_prompt(dict(CLAUDE, prompt=prompt))["decision"], "block")

    def test_a_stored_value_in_a_scheduled_prompt_is_masked(self):
        Vault().put(QUIET, "SECRET", "manual", session=SESSION)
        hooks._live_cache.clear()
        fired = self.schedule("CronCreate", {"cron": "0 * * * *", "prompt": f"look at {QUIET}"})
        self.assertNotIn(QUIET, fired["hookSpecificOutput"]["updatedInput"]["prompt"])

    def test_a_placeholder_of_another_session_is_refused_and_never_admitted(self):
        # the fired prompt admits each reference it names, as a typed one (C4; Gate A of #123)
        e = Vault().put(QUIET, "SECRET", "manual", session="S2")
        hooks._live_cache.clear()
        ref = f"{OPEN}{e.key}\u27e7"
        self.assertEqual(Vault().status(e.key, SESSION), "foreign-session", "premise")
        out = self.schedule("CronCreate", {"cron": "0 * * * *", "prompt": f"use {ref} in the check"})
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn(e.key, out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual(Vault().status(e.key, SESSION), "foreign-session")
        # a placeholder of this session is left as it is
        own = Vault().put("Mn4-own-" + "session-value-21", "SECRET", "manual", session=SESSION)
        hooks._live_cache.clear()
        out = self.schedule("CronCreate", {"cron": "0 * * * *", "prompt": f"use {OPEN}{own.key}\u27e7 now"})
        self.assertNotEqual(out.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")

    def test_a_scheduled_prompt_without_a_value_is_left_alone(self):
        self.assertEqual(self.schedule("CronCreate", {"cron": "0 * * * *", "prompt": "check the pipeline"}), {})
        self.assertEqual(self.schedule("CronCreate", {"cron": "0 * * * *"}), {})
        self.assertEqual(self.schedule("ScheduleWakeup", {"stop": True}), {})


class HooksJsonTests(unittest.TestCase):
    def test_the_prompt_hook_s_tool_group_covers_both_scheduling_tools(self):
        groups = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
        matchers = [re.compile(f"^(?:{g['matcher']})$") for g in groups if g.get("matcher")]
        for tool in ("CronCreate", "ScheduleWakeup"):
            self.assertTrue(any(m.match(tool) for m in matchers), tool)


if __name__ == "__main__":
    unittest.main()
