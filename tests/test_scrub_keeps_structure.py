"""The transcript scrub masks a value in the content of a record, never in its structure (#187).

A stored value that is an ordinary word (the name of the file tool) was masked in every byte of the transcript: in
the tool definitions of the request shape that Claude Code writes for a subagent too. The client built the next
request from it, and the API refused the tool `****` (400 tools.N.custom.name). Each test here writes such a record
with a synthetic value and runs the real scrub on a temp file. The record shapes come from Claude Code 2.1.341
transcripts (the paths that hold a tool's name, measured; no value taken from them).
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

TOOL = "Read"
SCHEMA = {"type": "object", "properties": {"file_path": {"type": "string", "description": "Read this path"},
                                           "user-name": {"type": "string", "enum": ["Read", "x"]}},
          "required": ["file_path", "user-name"]}
SHAPE = {"type": "api-request-shape", "sessionId": "s1", "agentId": "a1", "shapeHash": "h1",
         "shape": {"system": [{"type": "text", "text": "Read the rules."}],
                   "tools": [{"name": TOOL, "description": "Reads a file from the local filesystem.",
                              "input_schema": SCHEMA},
                             {"name": "Bash", "description": "Runs a command."}]}}
CALL = {"type": "assistant", "uuid": "u1", "parentUuid": "u0", "sessionId": "s1", "message": {
    "role": "assistant", "content": [
        {"type": "thinking", "thinking": "Read it", "signature": "EqQB" + TOOL + "AbCd" * 5 + "+/"},
        {"type": "tool_use", "id": "toolu_01", "name": TOOL, "input": {"file_path": "/tmp/Read.txt"}}]}}
NAME_FIRST = {"message": {"content": [{"name": TOOL, "id": "toolu_02", "type": "tool_use", "input": {}}]}}
REFERENCE = {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "toolu_03", "content": [
    {"type": "tool_reference", "tool_name": TOOL}]}]}}
CODEX = {"type": "response_item", "payload": {"type": "function_call", "name": TOOL, "call_id": "call_1",
                                              "arguments": json.dumps({"cmd": "Read it"})}}
DELTA = {"type": "attachment", "attachment": {"type": "deferred_tools_delta", "addedNames": [TOOL, "Bash"],
                                              "addedLines": [TOOL], "removedNames": [TOOL]}}
RECORD = {"type": "attachment", "attachment": {"type": "deferred_tools_record", "entries": [
    {"name": TOOL, "description": "Read files", "input_schema": SCHEMA}]}}
SNAPSHOT = {"type": "attachment", "attachment": {"type": "prompt_snapshot", "tools": [
    {"name": TOOL, "schema": {"name": TOOL, "input_schema": SCHEMA}}]}}
USED = {"type": "tools-used", "tools": [TOOL, "Bash"], "sessionId": "s1"}
ADDITION = {"type": "api-request-blob", "hash": "b1", "message": {"role": "user", "content": [
    {"type": "tool_addition", "tool": {"type": "custom", "definition": {"name": TOOL, "input_schema": SCHEMA}}}]}}
COMPACT = {"type": "system", "compactMetadata": {"preCompactDiscoveredTools": [TOOL]}}
TEXT = {"type": "user", "message": {"role": "user", "content": "Read the note: the word Read twice."}}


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

    def test_a_value_equal_to_a_tool_name_keeps_each_place_that_names_the_tool(self):
        lines = self.scrub([SHAPE, CALL, NAME_FIRST, REFERENCE, CODEX, DELTA, RECORD, SNAPSHOT, USED, ADDITION,
                            COMPACT], [TOOL])
        shape, call, name_first, ref, codex, delta, record, snap, used, addition, compact = map(json.loads, lines)
        self.assertEqual([TOOL, "Bash"], [t["name"] for t in shape["shape"]["tools"]])
        self.assertEqual(TOOL, call["message"]["content"][1]["name"])
        self.assertEqual(TOOL, name_first["message"]["content"][0]["name"])          # the type after the name
        self.assertEqual(TOOL, ref["message"]["content"][0]["content"][0]["tool_name"])
        self.assertEqual(TOOL, codex["payload"]["name"])
        self.assertEqual(([TOOL, "Bash"], [TOOL], [TOOL]), (delta["attachment"]["addedNames"],
                                                            delta["attachment"]["addedLines"],
                                                            delta["attachment"]["removedNames"]))
        self.assertEqual(TOOL, record["attachment"]["entries"][0]["name"])
        self.assertEqual((TOOL, TOOL), (snap["attachment"]["tools"][0]["name"],
                                        snap["attachment"]["tools"][0]["schema"]["name"]))
        self.assertEqual([TOOL, "Bash"], used["tools"])
        self.assertEqual(TOOL, addition["message"]["content"][0]["tool"]["definition"]["name"])
        self.assertEqual([TOOL], compact["compactMetadata"]["preCompactDiscoveredTools"])

    def test_the_content_around_a_tool_name_is_masked(self):
        shape, call, codex, record, text = map(json.loads, self.scrub([SHAPE, CALL, CODEX, RECORD, TEXT], [TOOL]))
        self.assertEqual("**** the rules.", shape["shape"]["system"][0]["text"])
        self.assertEqual("****s a file from the local filesystem.", shape["shape"]["tools"][0]["description"])
        self.assertEqual("/tmp/****.txt", call["message"]["content"][1]["input"]["file_path"])
        self.assertEqual("**** it", call["message"]["content"][0]["thinking"])
        self.assertEqual({"cmd": "**** it"}, json.loads(codex["payload"]["arguments"]))
        self.assertEqual("**** files", record["attachment"]["entries"][0]["description"])
        self.assertEqual("**** the note: the word **** twice.", text["message"]["content"])
        other = {"type": "attachment", "attachment": {"type": "note", "person": {"name": TOOL}}}
        self.assertEqual({"name": "****"}, json.loads(self.scrub([other], [TOOL])[0])["attachment"]["person"])

    def test_a_schema_keeps_its_keys_types_and_required_fields_and_masks_its_text(self):
        for rec in (SHAPE, RECORD, ADDITION):
            out = json.dumps(rec)
            got = self.scrub([rec], ["user", "file_path", "string", "object", TOOL])[0]
            schema = json.loads(got)
            for key in ("shape", "attachment", "message"):
                schema = schema.get(key, schema) if isinstance(schema, dict) else schema
            text = json.dumps(json.loads(got))
            self.assertIn('"user-name": {"type": "string"', text, out[:40])
            self.assertIn('"required": ["file_path", "user-name"]', text, out[:40])
            self.assertIn('"enum": ["****", "x"]', text, out[:40])
            self.assertIn('"description": "**** this path"', text, out[:40])

    def test_a_signature_and_the_ids_kinds_and_roles_keep_their_bytes(self):
        values = ["assistant", "tool_use", "toolu_01", "thinking", "Read", "u0", "s1"]
        call, text = map(json.loads, self.scrub([CALL, TEXT], values))
        self.assertEqual(CALL["message"]["content"][0]["signature"], call["message"]["content"][0]["signature"])
        self.assertEqual(("assistant", "u1", "u0", "s1"), (call["type"], call["uuid"], call["parentUuid"],
                                                           call["sessionId"]))
        self.assertEqual(("thinking", "tool_use", "toolu_01"),
                         (call["message"]["content"][0]["type"], call["message"]["content"][1]["type"],
                          call["message"]["content"][1]["id"]))
        self.assertEqual(("user", "user"), (text["type"], text["message"]["role"]))

    def test_the_data_of_a_tool_is_content_its_keys_ids_and_names_too(self):
        mark = "Zq7Wx9" + "Lm4Np2Rs8T"     # assembled: the repository scan reads a literal after a label
        rec = {"type": "user", "toolUseResult": {"structuredContent": {"rows": [
            {"id": mark, "hash": mark, "name": mark, "type": "tool_use"}], "users": {mark: {}}}},
            "message": {"content": [{"type": "tool_use", "id": "toolu_9", "name": "Bash",
                                     "input": {"id": mark, "sessionId": mark, mark: 1}}]}}
        out = self.scrub([rec], [mark])[0]
        self.assertNotIn(mark, out)
        self.assertEqual("Bash", json.loads(out)["message"]["content"][0]["name"])

    def test_a_key_an_id_or_a_name_of_another_shape_is_content_and_masked(self):
        mail = "ann.lee@example.org"
        rec = {"type": "user", "members": {mail: {"role": "admin"}}, "id": mail,
               "part": {"type": "tool_use", "name": mail + " tool"}}
        out = self.scrub([rec], [mail])[0]
        self.assertNotIn(mail, out)
        got = json.loads(out)
        self.assertEqual(["*" * len(mail)], list(got["members"]))
        self.assertEqual("*" * len(mail), got["id"])

    def test_a_line_that_is_no_valid_json_is_masked_everywhere(self):
        raw = ("plain Read line\n[info] the Read line\n" + '{"a": "b"} trailing Read\n' + '{"a": Read, "b": "x"}\n'
               + '{"type": "user", "text": "cut Read\n' + '{"name": "Read", "type": "tool_use"\n')
        lines = self.scrub([], [TOOL], raw=raw)
        self.assertEqual(6, len(lines))
        for line in lines:
            self.assertNotIn(TOOL, line)

    def test_a_line_longer_than_a_read_is_masked(self):
        long = {"type": "user", "message": {"content": "x" * (3 << 20) + " Read"}}
        self.assertTrue(json.loads(self.scrub([long], [TOOL])[0])["message"]["content"].endswith(" ****"))

    def test_content_spans_leave_out_the_keys_outside_the_data_of_a_tool(self):
        line = json.dumps({k: v for k, v in CALL.items()} | {"extra": {"x": "y"}}).encode()
        spans = content_spans(line)
        self.assertTrue(spans)
        for a, b in spans:
            if line[b + 1:b + 2] == b":":
                self.assertEqual(b"file_path", line[a:b])   # the one key in a tool's input
        self.assertIsNone(content_spans(b'{"a": "b"} x'))
        self.assertIsNone(content_spans(b'{"a": "b"'))


if __name__ == "__main__":
    unittest.main()
