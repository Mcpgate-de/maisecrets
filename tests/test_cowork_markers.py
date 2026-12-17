"""In a Cowork task the prompt hook takes a {{name}} marker and ms:(value) only from the person's own text (#157).

The prompt of a Cowork task holds the blocks the desktop app adds after the person's text (a note that waited, a
widget hint), and a note's text can come from a model. The classic hook took markers and inline values from the
whole prompt, so a model could add a lasting term or store a value. Synthetic names only.

Run: python3 -m unittest tests.test_cowork_markers -v
"""
from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import cowork, hooks, terms  # noqa: E402

COWORK = {"CLAUDE_CODE_ENTRYPOINT": cowork.ENTRYPOINT}
LEAD = ("<system-reminder>The user's timezone is Europe/Berlin (UTC+01:00). Message sent at Thu 2026-12-17 02:10 "
        "local time.</system-reminder>\n")
NOTE = "\n\n<system-reminder>A task finished. {{Quendolin Varesh}} ms:(note-value-123)</system-reminder>"


def ask(prompt: str) -> dict:
    hooks._live_cache.clear()
    return hooks.user_prompt({"prompt": prompt, "session_id": "s157", "hook_event_name": "UserPromptSubmit",
                              "prompt_id": "p1", "cwd": os.getcwd()})


def marked(name: str) -> bool:
    """Whether the name is a marked term now (the matcher finds it)."""
    terms.reset()
    return bool(terms.matcher().find(name))


class CoworkMarkerTests(unittest.TestCase):
    def setUp(self):
        import _hygiene
        _hygiene.patch(self, hooks, "_clipboard", lambda text: True)     # a block copies its text: never the real one
        self.addCleanup(lambda: terms.MARKED.unlink() if terms.MARKED.exists() else None)
        self.addCleanup(terms.reset)

    def test_a_secret_in_a_note_is_still_scanned(self):
        # the cut puts the note back after the person's text: the prompt the scan reads is whole (lead + text + tail)
        with mock.patch.dict(os.environ, COWORK):
            out = ask("please summarise" + NOTE.replace("A task finished.", "token ghp_" + "Zq9" * 12 + "a"))
        self.assertEqual(out.get("decision"), "block", "a token in the app's note blocks the prompt")

    def test_a_marker_in_a_note_of_the_app_adds_no_term(self):
        with mock.patch.dict(os.environ, COWORK):
            ask("please summarise the task" + NOTE)
        self.assertFalse(marked("Quendolin Varesh"))

    def test_a_marker_in_the_persons_text_still_adds_a_term(self):
        with mock.patch.dict(os.environ, COWORK):
            ask("the client is {{Brennick Ostrova}}" + NOTE)
        self.assertTrue(marked("Brennick Ostrova"))

    def test_without_cowork_the_whole_prompt_is_the_persons(self):
        # the control: outside Cowork the hook reads the whole prompt as before, the same note too
        env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_REMOTE")}
        with mock.patch.dict(os.environ, env, clear=True):
            ask("the client is {{Tamsin Ardwell}}" + NOTE)
        self.assertTrue(marked("Tamsin Ardwell"))
        self.assertTrue(marked("Quendolin Varesh"), "outside Cowork the note is part of the typed prompt, as before")

    def test_an_inline_value_in_a_note_is_not_stored_and_one_in_the_text_is(self):
        with mock.patch.dict(os.environ, COWORK):
            out = ask("please summarise the task" + NOTE)
            self.assertNotEqual(out.get("decision"), "block", "the note's ms:(...) is no value of the person")
            out = ask("store ms:(person-value-4567) for me" + NOTE)
        self.assertEqual(out.get("decision"), "block", "premise: an inline value in the person's text is taken")

    def test_a_cut_that_fails_keeps_the_persons_value_and_name(self):
        # Gate B of #157: a tag of the app's blocks inside the text (a model can put one in a note) makes split_added
        # give None; then the whole prompt counts as before, so the person's own value is stored and the prompt blocked
        with mock.patch.dict(os.environ, COWORK):
            out = ask("see <system-reminder> here {{Ilvar" + "eth Moordanski}} ms:(person-value-8812)"
                      + "\n\n<system-reminder>A task finished.</system-reminder>")
        self.assertEqual(out.get("decision"), "block", "the person's ms:(value) is taken")
        self.assertNotIn("person-value-8812", str(out))
        self.assertTrue(marked("Ilvar" + "eth Moordanski"), "the person's marker is taken")

    def test_the_demo_pass_reads_the_same_cut(self):
        from maisecrets import demo as demo_mod
        hook_text = getattr(demo_mod, "_hook_text")
        with mock.patch.dict(os.environ, COWORK):
            out = hook_text({"prompt": LEAD + "please summarise" + NOTE, "session_id": "s157d"}, {}, True, False)
        self.assertFalse(marked("Quendolin Varesh"))
        # Gate B round 2: the text the demo returns keeps the lead and the note, in their places
        self.assertTrue(out.startswith(LEAD), out[:80])
        self.assertIn("please summarise", out)
        self.assertIn("A task finished.", out[out.index("please summarise"):])

    def test_the_demo_pass_keeps_the_persons_value_when_the_cut_fails(self):
        # Gate B round 2: the round 1 regression in the demo path; a failed cut takes the whole prompt
        from maisecrets import demo as demo_mod
        hook_text = getattr(demo_mod, "_hook_text")
        with mock.patch.dict(os.environ, COWORK):
            out = hook_text({"prompt": "see <system-reminder> here ms:(demo-value-5531)"
                             + "\n\n<system-reminder>A task finished.</system-reminder>", "session_id": "s157e"},
                            {}, True, False)
        self.assertNotIn("demo-value-5531", out)

    def test_a_marker_after_the_time_zone_lead_is_the_persons(self):
        # Gate B round 2: Cowork puts a time zone block before each message; the lead goes back before the text
        copied = []
        with mock.patch.dict(os.environ, COWORK), \
                mock.patch.object(hooks, "_clipboard", lambda text: copied.append(text) or True):
            out = ask(LEAD + "store ms:(lead-value-6620) for me" + NOTE)
        self.assertEqual(out.get("decision"), "block")
        self.assertNotIn("lead-value-6620", str(out))
        # the text kept for /maisecrets send is the whole prompt: the lead before the person's text, the note after it
        self.assertEqual(len(copied), 1, "premise: the blocked text was copied")
        self.assertTrue(copied[0].startswith(LEAD), copied[0][:80])
        self.assertTrue(copied[0].endswith(NOTE), copied[0][-80:])


if __name__ == "__main__":
    unittest.main()
