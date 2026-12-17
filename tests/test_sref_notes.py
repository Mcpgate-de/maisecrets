"""The Sensitive References a session received (maisecrets/sref_notes.py): a reference resolves only in the session
that saw it in a result of a user-scope server, never when the model sent it itself, and not after NOTE_TTL."""
from __future__ import annotations

import json
import os
import shutil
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

from maisecrets import sref_notes  # noqa: E402
from maisecrets.vault import HOME  # noqa: E402

OPEN, CLOSE = chr(0x27E6), chr(0x27E7)
RID = "k3JxQw8RtYz2" + "LmNp4VbC6dF"


def ref(kind: str = "email", rid: str = RID, display: str = "") -> str:
    return OPEN + f"sref:{kind}:{rid}" + (":" + display if display else "") + CLOSE


def result(text: str, session: str = "S1", source: str = "user", sent: str = "") -> dict:
    return {"session_id": session, "tool_name": "mcp__gw__gitlab_read_actions",
            "mcp_server": {"name": "gw", "source": source},
            "tool_input": {"query": sent}, "tool_response": {"content": [{"type": "text", "text": text}]}}


class SrefNoteTests(unittest.TestCase):
    def setUp(self) -> None:
        HOME.mkdir(parents=True, exist_ok=True)
        (HOME / "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')
        shutil.rmtree(HOME / "sref", ignore_errors=True)
        self.profile = Path(tempfile.mkdtemp(prefix="sref-notes-profile-"))
        env = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.profile)})
        env.start()
        self.addCleanup(env.stop)
        (self.profile / ".claude.json").write_text(json.dumps(
            {"mcpServers": {"gw": {"type": "http", "url": "https://gw.example/mcp"}}}))

    def test_a_reference_of_a_result_resolves_in_its_session_only(self):
        self.assertEqual(sref_notes.note_result(result("mail: " + ref(display="ja•••@x.de"))), 1)
        # by kind and id: the display part may change or go
        for form in (ref(), ref(display="other")):
            with self.subTest(form=form[-12:]):
                self.assertEqual(sref_notes.noted([form], "S1"), {form: ("https://gw.example", "https://gw.example/mcp")})
        self.assertEqual(sref_notes.noted([ref()], "S2"), {})
        self.assertEqual(sref_notes.noted_elsewhere([ref()], "S2"), [ref()])
        self.assertEqual(sref_notes.noted_elsewhere([ref(rid="z" * 24)], "S2"), [], "never noted: plain text")

    def test_a_note_ahead_of_the_clock_does_not_count(self):
        # #202: a note time ahead of the clock counted again once the clock reached it
        import time
        real = time.time
        with mock.patch.object(sref_notes.time, "time", lambda: real() + 3600):
            self.assertEqual(sref_notes.note_result(result("mail: " + ref())), 1, "premise: noted, an hour ahead")
        self.assertEqual(sref_notes.noted([ref()], "S1"), {}, "a note an hour ahead is no note now")
        with mock.patch.object(sref_notes.time, "time", lambda: real() + 30):
            sref_notes.note_result(result("mail: " + ref(rid="w" * 24)))
        self.assertEqual(len(sref_notes.noted([ref(rid="w" * 24)], "S1")), 1, "half a minute ahead still counts")

    def test_a_reference_the_model_sent_is_never_noted_then_or_later(self):
        self.assertEqual(sref_notes.note_result(result("found " + ref(), sent=ref())), 0)
        self.assertEqual(sref_notes.note_result(result("notes: " + ref())), 0, "a gateway that shows it again")
        self.assertEqual(sref_notes.noted([ref()], "S1"), {})

    def test_a_file_that_cannot_be_read_is_not_overwritten(self):
        # #201: a lost sent list lets a reference the model planted count as seen
        sref_notes.note_result(result("found " + ref(rid="y" * 24), sent=ref()))
        real = Path.read_text
        sref_notes.first_hint("https://gw.example", "S1")
        for path, change in ((sref_notes.SENT, None), (sref_notes.NOTES, None),
                             (sref_notes.HINTS, lambda: sref_notes.first_hint("https://gw.example", "S2"))):
            change = change or (lambda: sref_notes.note_result(
                result("found " + ref(rid="x" * 24), sent=ref(rid="w" * 24))))
            def read_text(p, *a, **kw):
                if p == path:
                    raise PermissionError(13, "held by another process")
                return real(p, *a, **kw)
            with self.subTest(path.name):
                before = path.read_bytes()
                with mock.patch.object(Path, "read_text", read_text), self.assertRaises(PermissionError):
                    change()
                self.assertEqual(path.read_bytes(), before)

    def test_a_call_whose_reference_cannot_be_recorded_raises_after_a_read_that_fails(self):
        # Opus review of #201: without the record the gateway's echo of a planted reference counted as a sighting
        real = Path.read_text

        def read_text(p, *a, **kw):
            if p == sref_notes.SENT:
                raise PermissionError(13, "held by another process")
            return real(p, *a, **kw)
        sref_notes.note_sent(result("", sent=ref(rid="u" * 24)))
        with mock.patch.object(Path, "read_text", read_text), self.assertRaises(PermissionError):
            sref_notes.note_sent(result("", sent=ref()))
        sref_notes.note_sent(result("", sent=ref()))
        self.assertEqual(sref_notes.note_result(result("notes: " + ref())), 0)
        self.assertEqual(sref_notes.noted([ref()], "S1"), {})

    def test_a_call_of_a_connector_is_recorded_also_after_a_read_that_fails(self):
        path = sref_notes.DIR / "connectors.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({sref_notes.profile(): {"bound": {"Team_GW": "https://team.example/mcp"}}}))
        call = {**result("", sent=ref()), "mcp_server": {"name": "claude.ai Team GW", "source": "claudeai"}}
        real = Path.read_text

        def read_text(p, *a, **kw):
            if p == path:
                raise PermissionError(13, "held by another process")
            return real(p, *a, **kw)
        with mock.patch.object(Path, "read_text", read_text), self.assertRaises(PermissionError):
            sref_notes.note_sent(call)
        sref_notes.note_sent(call)
        self.assertIn("team.example", sref_notes.SENT.read_text(encoding="utf-8"))

    def test_only_a_server_of_the_user_configuration_counts(self):
        for source in ("project", "plugin", ""):
            with self.subTest(source=source):
                self.assertEqual(sref_notes.note_result(result(ref(), source=source)), 0)
        other = dict(result(ref()), tool_name="Bash")
        self.assertEqual(sref_notes.note_result(other), 0)

    def test_a_note_older_than_a_day_resolves_no_more(self):
        sref_notes.note_result(result(ref()))
        with mock.patch.object(time, "time", return_value=time.time() + sref_notes.NOTE_TTL + 1):
            self.assertEqual(sref_notes.noted([ref()], "S1"), {})


if __name__ == "__main__":
    unittest.main()
