"""The transcript scrub masks a value in the content of a record, never in its structure (#187).

A stored value that is an ordinary word (`Read`) was masked in every byte of the transcript: in the tool
definitions of the request shape that Claude Code writes for a subagent too. The client built the next request
from it, and the API refused the tool `****` (400 tools.N.custom.name). Each test here writes such a record with
a synthetic value and runs the real scrub on a temp file.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks  # noqa: E402
from maisecrets.json_lines import content_spans  # noqa: E402

SHAPE = {"type": "api-request-shape", "sessionId": "s1", "agentId": "a1", "shapeHash": "h1",
         "shape": {"system": [{"type": "text", "text": "Read the rules."}],
                   "tools": [{"name": "Read", "description": "Reads a file from the local filesystem.",
                              "input_schema": {"type": "object", "properties": {"file_path": {"type": "string"}},
                                               "required": ["file_path"]}},
                             {"name": "Bash", "description": "Runs a command."}]}}
CALL = {"type": "assistant", "uuid": "u1", "message": {"role": "assistant", "content": [
    {"type": "tool_use", "id": "toolu_01", "name": "Read", "input": {"file_path": "/tmp/Read.txt"}}]}}
NAME_FIRST = {"message": {"content": [{"name": "Read", "id": "toolu_02", "type": "tool_use", "input": {}}]}}
REFERENCE = {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "toolu_03", "content": [
    {"type": "tool_reference", "tool_name": "Read"}]}]}}
CODEX = {"type": "response_item", "payload": {"type": "function_call", "name": "Read", "call_id": "call_1",
                                              "arguments": json.dumps({"cmd": "Read it"})}}
TEXT = {"type": "user", "message": {"role": "user", "content": "Read the note: the word Read twice."}}
RESULT = {"type": "user", "toolUseResult": {"user": {"name": "Read", "title": "Read"}}}


class ScrubKeepsTheStructureTests(unittest.TestCase):
    def scrub(self, records: list, values: list[str], raw: str = "") -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.jsonl")
            text = "".join(json.dumps(r) + "\n" for r in records) + raw
            Path(path).write_text(text, encoding="utf-8")
            before = os.stat(path)
            hooks._scrub_transcript(path, values, [])
            after = os.stat(path)
            self.assertEqual((before.st_ino, before.st_size), (after.st_ino, after.st_size))
            return Path(path).read_text(encoding="utf-8").splitlines()

    def test_a_value_equal_to_a_tool_name_keeps_the_tool_definition_and_the_call(self):
        shape, call, name_first, ref, codex = (json.loads(x) for x in self.scrub(
            [SHAPE, CALL, NAME_FIRST, REFERENCE, CODEX], ["Read"]))
        self.assertEqual(["Read", "Bash"], [t["name"] for t in shape["shape"]["tools"]])
        self.assertEqual("Reads a file from the local filesystem.", shape["shape"]["tools"][0]["description"])
        self.assertEqual("**** the rules.", shape["shape"]["system"][0]["text"])   # the content around it: masked
        part = call["message"]["content"][0]
        self.assertEqual(("tool_use", "toolu_01", "Read"), (part["type"], part["id"], part["name"]))
        self.assertEqual("/tmp/****.txt", part["input"]["file_path"])
        self.assertEqual("Read", name_first["message"]["content"][0]["name"])        # the type after the name
        self.assertEqual("Read", ref["message"]["content"][0]["content"][0]["tool_name"])
        self.assertEqual("Read", codex["payload"]["name"])
        self.assertEqual({"cmd": "**** it"}, json.loads(codex["payload"]["arguments"]))

    def test_the_value_in_content_is_masked_and_a_name_that_is_no_tool_too(self):
        text, result = (json.loads(x) for x in self.scrub([TEXT, RESULT], ["Read"]))
        self.assertEqual("**** the note: the word **** twice.", text["message"]["content"])
        self.assertEqual({"name": "****", "title": "****"}, result["toolUseResult"]["user"])

    def test_a_value_equal_to_a_key_a_kind_or_a_role_keeps_them(self):
        lines = self.scrub([CALL, TEXT], ["content", "assistant", "tool_use", "toolu_01", "file_path", "user"])
        call, text = (json.loads(x) for x in lines)
        self.assertEqual(CALL, call)
        self.assertEqual("user", text["type"])
        self.assertEqual("user", text["message"]["role"])

    def test_a_key_an_id_or_a_name_of_another_shape_is_content_and_masked(self):
        mail = "ann.lee@example.org"
        rec = {"type": "user", "toolUseResult": {"members": {mail: {"role": "admin"}}, "id": mail,
                                                  "part": {"type": "tool_use", "name": mail + " tool"}}}
        out = self.scrub([rec], [mail])[0]
        self.assertNotIn(mail, out)
        got = json.loads(out)["toolUseResult"]
        self.assertEqual(["*" * len(mail)], list(got["members"]))
        self.assertEqual("*" * len(mail), got["id"])
        self.assertEqual("*" * len(mail) + " tool", got["part"]["name"])

    def test_a_line_that_is_no_json_and_a_line_longer_than_a_read_are_masked(self):
        long = {"type": "user", "message": {"content": "x" * (3 << 20) + " Read"}}
        lines = self.scrub([long], ["Read"], raw="plain Read line\n")
        self.assertTrue(json.loads(lines[0])["message"]["content"].endswith(" ****"))
        self.assertEqual("plain **** line", lines[1])

    def test_content_spans_leave_out_every_key(self):
        line = json.dumps(CALL).encode()
        for a, b in content_spans(line):
            self.assertNotEqual(b":", line[b + 1:b + 2], line[a:b])


if __name__ == "__main__":
    unittest.main()
