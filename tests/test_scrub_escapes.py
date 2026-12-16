"""The transcript scrub finds a value that a record spells with a JSON escape the client does not use (#188).

JSON allows other spellings of the same text: an optional escape of an ASCII letter (`\\u0061`), upper-case hex
(`\\u00FC`), an escaped slash (`\\/`). Such a content string decodes to the stored value, so the scrub must mask it:
whole escapes, the same byte length, each line still valid JSON. Synthetic values only.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.json_lines import has_odd_escape  # noqa: E402
from maisecrets.transcript_scrub import _scrub_pass  # noqa: E402

WORD = "Kardamom-Ast7"
UMLAUT = "Grüßwort-Test"
SLASHED = "pfad/Kardamom9"


def record(raw_content: str) -> str:
    """One user record whose content string is written as given (raw JSON text inside the quotes)."""
    return '{"type": "user", "message": {"role": "user", "content": "' + raw_content + '"}}\n'


class ScrubEscapesTests(unittest.TestCase):
    def scrub(self, text: str, values: list[str]) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.jsonl")
            Path(path).write_bytes(text.encode("utf-8"))
            _scrub_pass(path, values, [], tail_waits=False)
            out = Path(path).read_bytes()
            self.assertEqual(len(out), len(text.encode("utf-8")), "the same byte length")
            return out.decode("utf-8").splitlines()

    def content(self, line: str) -> str:
        return json.loads(line)["message"]["content"]

    def test_an_escaped_ascii_letter_is_masked(self):
        raw = "note: K\\u0061rdamom-Ast7 end"
        self.assertIn(WORD, self.content(record(raw)), "premise: the line decodes to the value")
        # the raw span of the value is 18 bytes: K, the six of the escape, and 11 more; each goes to one star
        self.assertEqual(self.scrub(record(raw), [WORD])[0], record("note: " + "*" * 18 + " end").rstrip("\n"))

    def test_raw_characters_of_several_bytes_before_the_value_keep_their_place(self):
        raw = "Grüße € \U0001F600 K\\u0061rdamom-Ast7 änd"
        self.assertEqual(self.scrub(record(raw), [WORD])[0],
                         record("Grüße € \U0001F600 " + "*" * 18 + " änd").rstrip("\n"))

    def test_the_escape_json_dumps_writes_itself_is_not_unusual(self):
        self.assertEqual(json.dumps("\x7f"), '"\\u007f"', "premise")
        self.assertFalse(has_odd_escape(b'"a\\u007fb"'))
        self.assertTrue(has_odd_escape(b'"a\\u007Fb"'), "in capitals it is")

    def test_a_backslash_at_the_end_of_a_string_does_not_stop_the_scrub(self):
        raw = "K\\u0061rdamom-Ast7 \\\\"
        got = self.content(self.scrub(record(raw), [WORD])[0])
        self.assertEqual(got, "*" * 18 + " \\")

    def test_upper_case_hex_is_masked(self):
        raw = "Gr\\u00FC\\u00DFwort-Test"
        self.assertEqual(UMLAUT, self.content(record(raw)), "premise")
        self.assertNotIn(UMLAUT, self.content(self.scrub(record(raw), [UMLAUT])[0]))

    def test_an_escaped_slash_is_masked(self):
        raw = "see pfad\\/Kardamom9"
        self.assertIn(SLASHED, self.content(record(raw)), "premise")
        self.assertNotIn(SLASHED, self.content(self.scrub(record(raw), [SLASHED])[0]))

    def test_a_mask_takes_whole_escapes_and_keeps_the_rest(self):
        raw = "a \\u00e4 K\\u0061rdamom-Ast7 \\ud83d\\ude00 b"
        got = self.content(self.scrub(record(raw), [WORD])[0])
        self.assertEqual(got[:4], "a ä ")
        self.assertTrue(got.endswith(" \U0001F600 b"))
        self.assertNotIn("Kardamom", got)
        self.assertEqual(set(got[4:-4]), {"*"})

    def test_an_escaped_backslash_before_u_is_text_not_an_escape(self):
        # `\\u0061` in the raw line is a backslash and the text u0061: the content does not hold the value
        raw = "K\\\\u0061rdamom-Ast7"
        self.assertNotIn(WORD, self.content(record(raw)), "premise: no value in the decoded content")
        self.assertEqual(self.scrub(record(raw), [WORD])[0], record(raw).rstrip("\n"))

    def test_a_tool_name_in_an_unusual_escape_keeps_its_bytes(self):
        line = ('{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "R\\u0065ad",'
                ' "input": {"file_path": "R\\u0065ad.txt"}}]}}\n')
        out = self.scrub(line, ["Read"])[0]
        self.assertIn('"name": "R\\u0065ad"', out, "the client's structure keeps its bytes, its escape too")
        got = json.loads(out)["message"]["content"][0]
        self.assertNotIn("Read", got["input"]["file_path"])

    def test_a_value_with_a_character_outside_the_bmp_in_a_capital_escape_pair_is_masked(self):
        value = "Kardamom\U0001F600Ast"
        raw = "x Kardamom\\uD83D\\uDE00Ast y"
        self.assertIn(value, self.content(record(raw)), "premise: the pair decodes to the value")
        got = self.content(self.scrub(record(raw), [value])[0])
        self.assertNotIn(value, got)
        self.assertEqual((got[:2], got[-2:]), ("x ", " y"))

    def test_only_an_escape_json_dumps_never_writes_counts(self):
        # each case as raw JSON text: True only where the backslash before it is not itself escaped
        cases = {b'"K\\u0061r"': True, b'"K\\\\u0061r"': False, b'"a\\/b"': True, b'"a\\\\/b"': False,
                 b'"\\u00FC"': True, b'"\\u00fc"': False, b'"\\\\\\u0061"': True, b'"\\u001b[1m"': False,
                 b'"\\n plain"': False}
        self.assertEqual({k: has_odd_escape(k) for k in cases}, cases)

    def test_a_value_with_a_backslash_is_looked_for_in_the_decoded_text(self):
        # Gate B HIGH-1: the decoded needles left out every form with a backslash, so this value had none
        value = "Kard\\amom9"
        raw = "x K\\u0061rd\\\\amom9 y"
        self.assertIn(value, self.content(record(raw)), "premise")
        self.assertNotIn(value, self.content(self.scrub(record(raw), [value])[0]))

    def test_a_line_break_written_as_a_unicode_escape_is_masked(self):
        # Gate B HIGH-2: json.dumps writes \\n, never \\u000a; a value of two lines kept its place
        value = "Karda\nmom9-Zeile"
        for esc in ("\\u000a", "\\u000A"):
            with self.subTest(esc):
                raw = "Karda" + esc + "mom9-Zeile"
                self.assertEqual(value, self.content(record(raw)), "premise")
                self.assertNotIn(value, self.content(self.scrub(record(raw), [value])[0]))

    def test_an_escape_beside_raw_characters_of_several_bytes_is_masked(self):
        # Gate B MEDIUM-3: json.dumps writes a string all escaped or all raw, never both
        raw = "Gr\\u00fcßwort-Test"
        self.assertEqual(UMLAUT, self.content(record(raw)), "premise")
        self.assertNotIn(UMLAUT, self.content(self.scrub(record(raw), [UMLAUT])[0]))

    def test_ordinary_lines_of_the_client_do_not_go_to_the_decoder(self):
        # Gate B round 2: an ANSI escape beside a check mark, and a Windows path beside an umlaut, are lines Claude
        # Code writes every day; the decoder read each of them, 22 to 30 times the time of a pass
        for raw in (b'"\\u001b[32m\xe2\x9c\x93 ok\\u001b[0m"', b'"C:\\\\dev\\\\utils\\\\f\xc3\xbcr.txt"',
                    b'"\xc3\xa4 \\n \\t \\"q\\""'):
            with self.subTest(raw):
                self.assertFalse(has_odd_escape(raw))
        self.assertTrue(has_odd_escape('"Gr\\u00fc\u00dfe"'.encode("utf-8")), "an escape from U+0080 beside raw")

    def test_a_value_that_reads_as_escape_text_gives_no_short_needle(self):
        # Gate B round 2: the value \u0041 (six characters) decoded to the needle A and masked each A of the line
        value = "\\u0041"
        raw = "\\/ AN APPLE A DAY"
        self.assertEqual(self.scrub(record(raw), [value])[0], record(raw).rstrip("\n"))

    def test_a_shorter_value_masked_first_does_not_hide_a_longer_one(self):
        # Gate B MEDIUM-4: the byte pass masked the shorter value, and the decoded pass read the masked text
        longer = "Ast7-Zimt9"
        raw = "K\\u0061rdamom-Ast7-Zimt9"
        got = self.content(self.scrub(record(raw), [WORD, longer])[0])
        self.assertEqual(set(got), {"*"})

    def test_two_values_in_one_string_both_go(self):
        raw = "K\\u0061rdamom-Ast7 and pfad\\/Kardamom9"
        got = self.content(self.scrub(record(raw), [WORD, SLASHED])[0])
        self.assertNotIn(WORD, got)
        self.assertNotIn(SLASHED, got)


if __name__ == "__main__":
    unittest.main()
