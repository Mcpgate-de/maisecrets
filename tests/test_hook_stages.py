"""#120: a watchdog answer and its incident record name the slowest stage with its time, the marker comes first and
carries the version of the copy that timed out, and the answer names a report command that works as typed.

Run: python3 -m unittest tests.test_hook_stages -v
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect, hook_stages, hooks, incidents, remote_layer  # noqa: E402

HOME = Path(os.environ["MAISECRETS_HOME"])
CLAUDE = {"prompt_id": "p1", "session_id": "S1", "transcript_path": "", "cwd": "/tmp"}
SECRET = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"     # synthetic, the shape of a GitHub token


class StageClockTests(unittest.TestCase):
    def setUp(self):
        hook_stages.begin(time.perf_counter() - 0.05)

    def tearDown(self):
        hook_stages.begin(None)

    def test_an_inner_stage_is_not_counted_twice(self):
        with hook_stages.timed("store"):
            time.sleep(0.05)
            with hook_stages.timed("lock"):
                time.sleep(0.5)
        spent = hook_stages.snapshot()
        self.assertGreaterEqual(spent["lock"], 0.5)
        # counted twice, the store would hold its own 0.05 s plus all of the lock's time, so more than the lock. Against
        # the lock's own time, not a bound in seconds: 0.173 and 0.162 s against 0.15 failed on loaded macOS runners
        # (#122), where every sleep overshoots
        self.assertLess(spent["store"], spent["lock"], "the lock's time is not the store's")
        self.assertGreaterEqual(spent["store"], 0.05, "the store keeps its own time")
        self.assertGreaterEqual(spent["start"], 0.05)

    def test_a_stage_that_still_runs_counts_up_to_the_watchdog(self):
        with hook_stages.timed("store"):
            with hook_stages.timed("lock"):
                time.sleep(0.3)
                stage, ds, total = hook_stages.slowest()
        self.assertEqual(stage, "lock")
        self.assertGreaterEqual(ds, 3)
        self.assertGreaterEqual(total, ds)

    def test_the_start_before_the_watchdog_is_not_the_slowest_stage_in_it(self):
        hook_stages.begin(time.perf_counter() - 3.0)
        with hook_stages.timed("lock"):
            time.sleep(0.1)
        self.assertEqual(hook_stages.slowest()[0], "lock")
        why = hook_stages.timeout_why(7, *hook_stages.slowest())
        self.assertIn("went to the wait for the lock", why)
        self.assertIn("Before it, 3.0 s went to the start of maisecrets", why)

    def test_the_name_service_counts_as_its_own_stage(self):
        with mock.patch.object(remote_layer, "_prepare", lambda *a, **k: time.sleep(0.25)):
            remote_layer.prepare({}, ["text"], lambda s: [])
        self.assertEqual(hook_stages.slowest()[0], "names")

    def test_the_version_is_read_at_the_start(self):
        with mock.patch("maisecrets.events.plugin_version", return_value="0.9.34"):
            hook_stages.read_version()
        with mock.patch("maisecrets.events.plugin_version", return_value="?"):   # an update replaced the folder
            self.assertEqual(hook_stages.version(), "0.9.34")

    def test_a_reader_between_two_lines_of_timed_sees_a_whole_state(self):
        # the SIGALRM handler can run at any line of timed(): each state it can read counts the 0.2 s once
        seen = []
        real = hook_stages._STATE

        class Spy(dict):
            def __setitem__(self, k, v):
                super().__setitem__(k, v)
                seen.append(hook_stages.snapshot())
        spy = Spy(real)
        with mock.patch.object(hook_stages, "_STATE", spy):
            with hook_stages.timed("store"):
                with hook_stages.timed("lock"):
                    time.sleep(0.2)
        slept = seen[-1]["lock"]
        self.assertGreaterEqual(slept, 0.2)
        for spent in seen:     # counted twice it is 2 x slept; a slow runner stretches the sleep, not the ratio
            self.assertLess(spent["lock"] + spent["store"], 1.5 * slept, spent)

    def test_a_thread_beside_the_hook_counts_nothing(self):
        import threading

        def side():
            with hook_stages.timed("lock"):
                time.sleep(0.2)
        t = threading.Thread(target=side)
        t.start()
        t.join()
        self.assertEqual(hook_stages.snapshot()["lock"], 0.0)


class RecordTests(unittest.TestCase):
    def setUp(self):
        HOME.mkdir(parents=True, exist_ok=True)
        incidents.clear(HOME)
        self.addCleanup(lambda: incidents.clear(HOME))

    def test_the_marker_carries_the_stage_and_the_version_of_the_copy_that_timed_out(self):
        incidents.write_marker("hook.user-prompt.watchdog", ("lock", 68, 72), "0.9.34")
        self.assertEqual(incidents.unfolded_markers(HOME), ["hook.user-prompt.watchdog"])
        with mock.patch("maisecrets.events.plugin_version", return_value="0.9.22"):    # an old session folds it
            incidents.flush()
        g = incidents.load()[0]["hook.user-prompt.watchdog/timeout"]
        self.assertEqual((g["stage"], g["stage_ds"], g["total_ds"], g["plugin_version"]), ("lock", 68, 72, "0.9.34"))
        body = incidents.issue(g)[1]
        self.assertIn("- slowest stage of the last occurrence: lock · 6.8 s of 7.2 s", body)
        self.assertIn("- plugin version: 0.9.34 (of the last occurrence; for a watchdog, the copy that timed out)",
                      body)

    def test_the_newest_marker_gives_the_group_its_stage_and_version(self):
        old = HOME / (incidents.MARKER_PREFIX + "hook.user-prompt.watchdog~store~50~70~0.9.22")
        new = HOME / (incidents.MARKER_PREFIX + "hook.user-prompt.watchdog~lock~26~29~0.9.34")
        for p, age in ((new, 0), (old, 3600)):       # the newer one first, so the listing order alone is not enough
            os.mkdir(p)
            t = time.time() - age
            os.utime(p, (t, t))
        incidents.flush()
        g = incidents.load()[0]["hook.user-prompt.watchdog/timeout"]
        self.assertEqual(g["count"], 2)
        self.assertEqual((g["stage"], g["plugin_version"]), ("lock", "0.9.34"))

    def test_a_marker_outside_the_closed_form_is_not_counted(self):
        for name in ("hook.user-prompt.watchdog~disk~68~72~0.9.34", "hook.user-prompt.watchdog~lock~68~72~x",
                     "store.lock~lock~68~72~0.9.34", "hook.payload~lock~1~2~0.9.34",
                     "hook.user-prompt.watchdog~lock~99999~72~0.9.34"):
            with self.subTest(name=name):
                os.mkdir(HOME / (incidents.MARKER_PREFIX + name))
                self.assertEqual(incidents.unfolded_markers(HOME), [])
                incidents.flush()
                self.assertEqual(incidents.load()[0], {})
                os.rmdir(HOME / (incidents.MARKER_PREFIX + name))

    def test_a_group_with_a_stage_outside_its_form_is_dropped(self):
        g = incidents.add({}, {"code": "hook.user-prompt.watchdog", "cause": "timeout", "class": "fail-closed",
                               "event": "UserPromptSubmit", "stage": "lock", "stage_ds": 3, "total_ds": 4})
        good = next(iter(g.values()))
        self.assertIsNotNone(incidents.valid_group(good))
        for bad in ({"stage": "disk"}, {"stage_ds": -1}, {"total_ds": True}, {"stage": None},
                    {"stage": None, "stage_ds": None, "total_ds": None}):
            with self.subTest(bad=bad):
                self.assertIsNone(incidents.valid_group(dict(good, **bad)))


WRAPPER = ("import sys, time; _BEGAN = time.perf_counter(); sys.path.insert(0, sys.argv[1]); "
           "from maisecrets import hooks; hooks.WATCHDOG_SECONDS['user-prompt'] = float(sys.argv[2]); "
           "hooks._clipboard = lambda *a, **k: False; "  # a blocked prompt copies its text: no real pbcopy
           "sys.exit(hooks.main(['hook', 'user-prompt']))")


@unittest.skipIf(os.name == "nt", "flock and FIFOs are measured on POSIX")
class WatchdogProcessTests(unittest.TestCase):
    """The hook as a process: a stage that waits, the watchdog's answer and the marker it leaves."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="maisecrets-stages-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        (self.home / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

    def run_hook(self, payload: dict, watchdog: float = 3.0) -> dict:
        # 3 s: on a loaded runner the start and the other work must stay short against the stage that waits (CI, 8
        # replay jobs at once); the lock's own limit (6 s) is longer
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "CODEX_"))}
        env.update({"MAISECRETS_HOME": str(self.home), "PYTHONDONTWRITEBYTECODE": "1"})
        r = subprocess.run([sys.executable, "-c", WRAPPER, str(ROOT), str(watchdog)], input=json.dumps(payload),
                           capture_output=True, text=True, env=env, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def marker(self) -> str:
        for _ in range(40):                          # the watchdog's thread makes it right after the answer
            names = [n for n in os.listdir(self.home) if n.startswith(incidents.MARKER_PREFIX)]
            if names:
                return names[0][len(incidents.MARKER_PREFIX):]
            time.sleep(0.05)
        self.fail("no marker")

    def test_a_held_store_lock_is_named_in_the_answer_and_in_the_marker(self):
        fd = os.open(self.home / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        import fcntl                                 # POSIX only: the class is skipped on Windows
        fcntl.flock(fd, fcntl.LOCK_EX)
        out = self.run_hook(dict(CLAUDE, prompt=f"token {SECRET}"))
        self.assertEqual(out["decision"], "block")
        self.assertIn("went to the wait for the lock of the maisecrets store.", out["reason"])
        self.assertRegex(self.marker(), r"\Ahook\.user-prompt\.watchdog~lock~\d{1,4}~\d{1,4}~\d+\.\d+\.\d+\Z")

    def test_a_locked_transcript_does_not_hold_the_hook(self):
        # since #187 the hook hands its values to the watcher first and does not wait on a busy transcript, so a held
        # lock no longer ends in the watchdog
        tr = self.home / "t.jsonl"
        tr.write_text('{"type":"user"}\n')
        fd = os.open(tr, os.O_RDWR)
        self.addCleanup(os.close, fd)
        import fcntl                                 # POSIX only: the class is skipped on Windows
        fcntl.flock(fd, fcntl.LOCK_EX)
        out = self.run_hook(dict(CLAUDE, prompt=f"token {SECRET}", transcript_path=str(tr)))
        self.assertEqual("block", out["decision"])
        self.assertNotIn("took longer", out["reason"])
        self.assertNotIn("went to the session transcript.", out["reason"])

    def test_a_stalled_heartbeat_does_not_keep_the_marker_out(self):
        # a FIFO with no reader stands in for a stalled disk at the heartbeat; the marker came after it and never came
        sys.path.insert(0, str(ROOT / "hooks"))
        import guard
        (self.home / "guard.json").write_text('{"expect": "always"}')
        alive = self.home / "alive"
        alive.mkdir()
        name = guard.heartbeat_name("S1", "user-prompt", "p1")
        for n in (name, name + ".s"):
            os.mkfifo(alive / n)
        with mock.patch.dict(os.environ, {"MAISECRETS_TEST_FAULT": "user-prompt-slow",
                                          "MAISECRETS_TEST_HOME_OWNED": str(self.home)}):
            out = self.run_hook(dict(CLAUDE, prompt="hello"), 0.5)
        self.assertIn("took longer", out["reason"])
        self.assertTrue(self.marker().startswith("hook.user-prompt.watchdog~"))


NOTICE = ("<task-notification>\n<task-id>b7k2m9q4x</task-id>\n<status>completed</status>\n"
          "<summary>Agent \"sort the fixtures\" completed</summary>\n<result>All 12 fixtures sorted.</result>\n"
          "</task-notification>")


@unittest.skipIf(os.name == "nt", "the watchdog's real exit is measured on POSIX")
class NotificationPassTests(unittest.TestCase):
    """The maintainer's decision of 2026-11-29: a notification of the client that runs out of time passes with the
    rules alone; a typed prompt, also one that starts with the same tag, stays blocked."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="maisecrets-notice-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        (self.home / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

    def mark(self, session: str, text: str) -> None:
        from maisecrets import home, notification_pass
        with mock.patch.object(home, "HOME", self.home):
            notification_pass.mark(session, [text])

    def run_hook(self, prompt: str) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "CODEX_"))}
        env.update({"MAISECRETS_HOME": str(self.home), "PYTHONDONTWRITEBYTECODE": "1",
                    "MAISECRETS_TEST_FAULT": "user-prompt-slow", "MAISECRETS_TEST_HOME_OWNED": str(self.home)})
        # 2.5 s: the early check must finish before the watchdog also on a loaded runner
        r = subprocess.run([sys.executable, "-c", WRAPPER, str(ROOT), "2.5"],
                           input=json.dumps(dict(CLAUDE, prompt=prompt)), capture_output=True, text=True, env=env,
                           timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_a_clean_notification_of_the_client_passes_with_the_note(self):
        self.mark("S1", NOTICE)
        out = self.run_hook(NOTICE)
        self.assertNotIn("decision", out)
        self.assertIn("so names in it were not checked", out["hookSpecificOutput"]["additionalContext"])
        self.assertTrue(self.marker_written(), "the timeout is still recorded")

    def marker_written(self) -> bool:
        for _ in range(40):
            if any(n.startswith(incidents.MARKER_PREFIX) for n in os.listdir(self.home)):
                return True
            time.sleep(0.05)
        return False

    def test_a_typed_prompt_with_the_same_tag_stays_blocked(self):
        out = self.run_hook(NOTICE)                  # no ticket: the person typed or pasted it
        self.assertEqual(out["decision"], "block")
        self.assertIn("took longer", out["reason"])

    def test_a_notification_with_a_rule_hit_stays_blocked(self):
        text = NOTICE.replace("All 12 fixtures sorted.", f"token {SECRET}")
        self.mark("S1", text)
        self.assertEqual(self.run_hook(text)["decision"], "block")

    def test_a_ticket_counts_once_and_only_in_its_session(self):
        self.mark("S2", NOTICE)
        self.assertEqual(self.run_hook(NOTICE)["decision"], "block", "a ticket of another session")
        self.mark("S1", NOTICE)
        self.assertNotIn("decision", self.run_hook(NOTICE))
        self.assertEqual(self.run_hook(NOTICE)["decision"], "block", "the ticket is used")

    def test_an_old_ticket_counts_nothing(self):
        from maisecrets import home, notification_pass
        self.mark("S1", NOTICE)
        old = time.time() - notification_pass.TTL - 5
        with mock.patch.object(home, "HOME", self.home):
            p = notification_pass._dir() / notification_pass._name("S1", NOTICE)
        os.utime(p, (old, old))
        with mock.patch.object(home, "HOME", self.home):
            self.assertFalse(notification_pass.take("S1", NOTICE))


class NotificationTicketTests(unittest.TestCase):
    """Only the mod's call with the client's origin leaves a ticket."""

    def tickets(self) -> list:
        from maisecrets import notification_pass
        d = notification_pass._dir()
        return sorted(os.listdir(d)) if d.is_dir() else []

    def setUp(self):
        from maisecrets import notification_pass
        shutil.rmtree(notification_pass._dir(), True)

    def test_the_rewrite_path_marks_only_the_client_s_notification(self):
        # a person's or a program's text gets no ticket; the client's notification that goes on as it came gets one
        # (#123: the mod asks the rewrite for every notification, so its old ticket call went)
        from maisecrets import notification_pass
        for origin in ("composer", "bridge", "sdk", None, "peer", "scheduled-trigger"):
            hooks.rewrite_prompt(dict(CLAUDE, prompt=NOTICE, origin=origin))
        self.assertEqual(self.tickets(), [])
        self.assertEqual(hooks.rewrite_prompt(dict(CLAUDE, prompt=NOTICE, origin="task-notification")), {})
        self.assertEqual(self.tickets(), [notification_pass._name("S1", NOTICE)])

    def test_the_mod_s_ticket_call_marks_only_the_client_s_notification(self):
        from maisecrets import notification_pass
        for origin in ("composer", "bridge", "sdk", None):
            self.assertEqual(hooks.rewrite_prompt(dict(CLAUDE, prompt=NOTICE, origin=origin, ticket_only=True)), {})
        self.assertEqual(hooks.rewrite_prompt(dict(CLAUDE, prompt="no tag", origin="task-notification",
                                                   ticket_only=True)), {})
        self.assertEqual(self.tickets(), [])
        self.assertEqual(hooks.rewrite_prompt(dict(CLAUDE, prompt=NOTICE, origin="task-notification",
                                                   ticket_only=True)), {})
        self.assertEqual(self.tickets(), [notification_pass._name("S1", NOTICE)])

    def test_a_rewritten_notification_gets_one_ticket_for_the_text_the_hook_sees(self):
        # the text as it came holds the value the rewrite took out: it must not keep a ticket of its own (Gate A)
        from maisecrets import notification_pass, withheld_results
        with mock.patch.object(withheld_results, "rewrite", return_value={"text": "MASKED", "count": 1}):
            hooks.rewrite_prompt(dict(CLAUDE, prompt=NOTICE, origin="task-notification"))
        self.assertEqual(self.tickets(), [notification_pass._name("S1", "MASKED")])

    def test_the_hook_scans_a_ticketed_notification_once(self):
        from maisecrets import notification_pass, withheld_results
        notification_pass.mark("S1", [NOTICE])
        with mock.patch.object(withheld_results, "hits", wraps=withheld_results.hits) as scans:
            hooks.user_prompt(dict(CLAUDE, prompt=NOTICE))
        self.assertEqual(scans.call_count, 1)
        self.assertEqual(notification_pass._VERDICT["v"], "clean", "the one scan is the early one")


class PrepareTests(unittest.TestCase):
    """The verdict prepare() leaves for the watchdog, case by case (Gate B of the notification pass)."""
    setUp = NotificationTicketTests.setUp
    tickets = NotificationTicketTests.tickets

    def verdict(self, payload: dict, **patches) -> str | None:
        from maisecrets import notification_pass, vault
        notification_pass.mark(payload.get("session_id") or "S1", [payload["prompt"]])
        notification_pass.prepare(payload, vault.load_config)
        return notification_pass._VERDICT["v"]

    def test_a_clean_ticketed_notification_is_clean(self):
        self.assertEqual(self.verdict(dict(CLAUDE, prompt=NOTICE)), "clean")

    def test_a_subagent_s_prompt_and_codex_get_no_verdict(self):
        self.assertIsNone(self.verdict(dict(CLAUDE, prompt=NOTICE, agent_id="a1")))
        self.assertIsNone(self.verdict({"turn_id": "t1", "model": "m", "session_id": "S1", "transcript_path": "",
                                        "cwd": "/tmp", "prompt": NOTICE}))

    def test_a_session_in_the_demo_or_a_damaged_demo_gets_no_verdict(self):
        from maisecrets import demo
        with mock.patch.object(demo, "active", return_value=True):
            self.assertIsNone(self.verdict(dict(CLAUDE, prompt=NOTICE)))
        with mock.patch.object(demo, "damaged", return_value=True):
            self.assertIsNone(self.verdict(dict(CLAUDE, prompt=NOTICE)))

    def test_a_stored_value_is_a_hit(self):
        with mock.patch.object(hooks, "_has_live", return_value=True), \
                mock.patch.object(hooks, "_resolved_values", return_value=[]), \
                mock.patch.object(hooks, "_exact_spans", return_value=[(10, 20)]):
            self.assertEqual(self.verdict(dict(CLAUDE, prompt=NOTICE)), "hit")

    def test_the_store_check_reads_the_values_this_session_resolved(self):
        # a resolved value is found only through `resolved`, with the session (Gate B, re-review)
        got = []
        with mock.patch.object(hooks, "_has_live", return_value=True), \
                mock.patch.object(hooks, "_resolved_values",
                                  return_value=[("resolved-value-1", "REF"), ("short", "R")]), \
                mock.patch.object(hooks, "_exact_spans", side_effect=lambda *a, **k: got.append((a, k)) or []):
            self.assertEqual(self.verdict(dict(CLAUDE, prompt=NOTICE)), "clean")
        (args, kw), = got
        self.assertEqual((args[0], args[2], args[3], kw),
                         (NOTICE, "S1", [("resolved-value-1", "REF")], {"prompt": True}))

    def test_a_store_that_fails_leaves_no_verdict(self):
        with mock.patch.object(hooks, "_has_live", return_value=True), \
                mock.patch.object(hooks, "Vault", side_effect=RuntimeError("store")):
            self.assertIsNone(self.verdict(dict(CLAUDE, prompt=NOTICE)))

    def test_only_the_prompt_hook_passes(self):
        from maisecrets import notification_pass
        self.assertEqual(self.verdict(dict(CLAUDE, prompt=NOTICE)), "clean")
        for event in ("pre-tool", "post-tool", "post-tool-failure"):
            self.assertIsNone(notification_pass.timeout_answer(event))
        self.assertIsNotNone(notification_pass.timeout_answer("user-prompt"))

    def test_the_client_origin_without_the_tag_is_left_alone(self):
        out = hooks.rewrite_prompt(dict(CLAUDE, prompt=f"token {SECRET}", origin="task-notification"))
        self.assertEqual(out, {})
        self.assertEqual(self.tickets(), [])


class ReportCommandTests(unittest.TestCase):
    """The command a fail-closed answer names runs, exactly as named, as the person's prompt (#120)."""

    def named(self, reason: str) -> str:
        m = re.search(r"[Tt]ype (.+?) as your prompt", reason)
        self.assertIsNotNone(m, reason)
        return m.group(1)

    def answers_with_the_report(self, command: str) -> None:
        out = hooks.user_prompt(dict(CLAUDE, prompt=command))
        self.assertEqual(out["decision"], "block")
        self.assertTrue(out["reason"].startswith("maisecrets: your incident report"), out["reason"])
        # with the mod: the mod shows the report itself (a drop), or leaves the prompt to the prompt hook ({})
        mod = hooks.rewrite_prompt(dict(CLAUDE, prompt=command, origin="composer"))
        self.assertTrue(mod == {} or mod.get("drop", "").startswith("maisecrets: your incident report"), mod)

    def test_the_prompt_answer_names_a_command_that_works(self):
        reason = hooks._fail_closed("user-prompt", CLAUDE, hook_stages.timeout_why(7, "lock", 68, 72))["reason"]
        self.assertNotIn("/maisecrets report incident", reason)
        self.answers_with_the_report(self.named(reason))

    def test_the_tool_answers_name_a_command_that_works(self):
        for event in ("pre-tool", "post-tool-failure"):
            with self.subTest(event=event):
                obj = hooks._fail_closed(event, dict(CLAUDE, tool_name="Bash"), "it took longer than 7s.")
                self.answers_with_the_report(self.named(json.dumps(obj)))


class MainTests(unittest.TestCase):
    def test_the_watchdog_answer_of_main_names_a_stage(self):
        buf = io.StringIO()

        def slow(payload):
            detect.scan("hello")
            return {}
        def slow_scan(*a, **k):                      # not timed itself: main() must time the detection core
            time.sleep(0.6)
            return []
        with mock.patch.object(hooks.sys, "stdin", io.StringIO(json.dumps(dict(CLAUDE, prompt="hello")))), \
                mock.patch.object(hooks.sys, "stdout", buf), mock.patch.object(hooks.os, "_exit", lambda c: None), \
                mock.patch.object(detect, "scan", slow_scan), \
                mock.patch.dict(hooks.HANDLERS, {"user-prompt": slow}), \
                mock.patch.dict(hooks.WATCHDOG_SECONDS, {"user-prompt": 0.3}):
            hooks.main(["hook", "user-prompt"])
        self.assertIn("went to the detection rules.", json.loads(buf.getvalue())["reason"])
        incidents.clear(HOME)


if __name__ == "__main__":
    unittest.main()
