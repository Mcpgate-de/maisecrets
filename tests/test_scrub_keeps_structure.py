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
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import hooks  # noqa: E402
from maisecrets.json_lines import content_spans  # noqa: E402
from maisecrets import transcript_scrub as ts  # noqa: E402
from maisecrets.transcript_scrub import _scrub_pass  # noqa: E402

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
NAME_FIRST = {"message": {"content": [{"name": TOOL, "id": "toolu_02", "type": "tool_use", "input": {}}]},
              "type": "assistant"}      # the kinds after the name, as Claude Code writes the record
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
    def scrub(self, records: list, values: list[str], raw: str = "", tail_waits: bool = False) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.jsonl")
            text = "".join(json.dumps(r) + "\n" for r in records) + raw
            Path(path).write_text(text, encoding="utf-8")
            before = os.stat(path)
            _scrub_pass(path, values, [], tail_waits=tail_waits)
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
        part = {"type": "assistant", "message": {"content": [{"type": "text", "name": TOOL, "text": "x"}]}}
        self.assertEqual("****", json.loads(self.scrub([part], [TOOL])[0])["message"]["content"][0]["name"])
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

    def test_content_spans_give_the_keys_of_a_tool_input_and_of_an_unknown_part_only(self):
        line = json.dumps(dict(CALL, extra={"x": "y"})).encode()
        keys = [line[a:b] for a, b in content_spans(line) if line[b + 1:b + 2] == b":"]
        self.assertEqual([b"file_path", b"x"], keys)

    def test_an_unknown_part_of_a_record_is_content_whatever_its_field_names(self):
        mark = "Wq8" + "Lm4Np2Rs8TzX"
        recs = [{"type": "attachment", "attachment": {"type": "file", "file": {
                    "id": mark, "data": mark + "AbCdEfGhIjKl", mark: 1, "entries": [{"name": mark}]}}},
                {"type": "file-history-snapshot", "snapshot": {"trackedFileBackups": {mark: {"backupFileName": "x"}}}}]
        for line in self.scrub(recs, [mark]):
            self.assertNotIn(mark, line)

    def test_a_schema_keyword_value_is_content_also_as_an_object(self):
        mark = "Wq8" + "Lm4Np2Rs8TzX"
        schema = {"type": "object", "properties": {"a": {"enum": [{"name": mark, mark: True}],
                                                         "default": {"type": mark}}}}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        self.assertNotIn(mark, self.scrub([rec], [mark])[0])

    def test_codex_names_and_a_local_reference_keep_their_bytes(self):
        call = {"type": "response_item", "payload": {"type": "function_call", "namespace": TOOL, "name": TOOL,
                                                     "call_id": "c1", "arguments": "{}"}}
        out = {"type": "response_item", "payload": {"type": "function_call_output", "name": TOOL,
                                                    "call_id": "c1", "output": "Read done"}}
        ref = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": {
            "$defs": {TOOL: {"type": "string"}}, "properties": {"a": {"$ref": "#/$defs/" + TOOL}}}}]}}
        call2, out2, ref2 = map(json.loads, self.scrub([call, out, ref], [TOOL]))
        self.assertEqual((TOOL, TOOL), (call2["payload"]["namespace"], call2["payload"]["name"]))
        self.assertEqual((TOOL, "**** done"), (out2["payload"]["name"], out2["payload"]["output"]))
        schema = ref2["shape"]["tools"][0]["input_schema"]
        self.assertEqual(("#/$defs/" + TOOL, [TOOL]), (schema["properties"]["a"]["$ref"], list(schema["$defs"])))

    def test_an_escaped_key_is_read_as_the_client_reads_it(self):
        raw = ('{"message": {"content": [{"type": "tool_use", "id": "t1", "na\\u006de": "Read", "input": {}}]},'
               ' "type": "user"}\n')
        self.assertEqual(TOOL, json.loads(self.scrub([], [TOOL], raw=raw)[0])["message"]["content"][0]["name"])

    def test_a_mask_never_cuts_an_escape(self):
        raw = '{"type": "user", "message": {"content": "\\ud83d\\ude00 d83d"}}\n'
        line = self.scrub([], ["d83d"], raw=raw)[0]
        self.assertEqual("\U0001F600 ****", json.loads(line)["message"]["content"])

    def test_an_open_last_record_waits_in_the_window_and_is_masked_at_its_end(self):
        done = json.dumps({"type": "user", "message": {"content": "a Read"}})
        tail = '{"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Read",'
        lines = self.scrub([], [TOOL], raw=done + "\n" + tail, tail_waits=True)
        self.assertIn("a ****", lines[0])
        self.assertTrue(lines[1].endswith('"name": "Read",'), lines[1])
        self.assertEqual("a ****", json.loads(self.scrub([], [TOOL], raw=done, tail_waits=True)[0])
                         ["message"]["content"])
        self.assertNotIn(TOOL, self.scrub([], [TOOL], raw='{"content": "Read')[0], "a tail that never ends")

    def test_a_key_with_a_lone_surrogate_does_not_stop_the_scrub(self):
        raw = ('{"type": "assistant", "extra": {"\\ud800": "a Read"}, "message": {"content": [{"type": "tool_use",'
               ' "id": "t1", "name": "Read", "input": {"x": "c Read"}}]}}\n'
               + json.dumps({"type": "user", "message": {"content": "b Read"}}) + "\n")
        lines = self.scrub([], [TOOL], raw=raw)
        first = json.loads(lines[0])
        self.assertEqual((TOOL, "c ****"), (first["message"]["content"][0]["name"],
                                            first["message"]["content"][0]["input"]["x"]), "the line keeps its spans")
        self.assertEqual("a ****", first["extra"]["\ud800"])
        self.assertEqual("b ****", json.loads(lines[1])["message"]["content"])

    def test_a_structural_path_in_a_part_of_another_kind_is_content(self):
        mark = "Wq8" + "Lm4Np2Rs8TzX"
        file_part = {"type": "attachment", "attachment": {"type": "file", "entries": [{"name": TOOL}],
                                                          "tools": [{"name": TOOL}], "addedNames": [TOOL]}}
        text = {"type": "assistant", "message": {"content": [{"type": "text", "text": "x",
                                                              "signature": mark + "AbCdEfGh"}]}}
        late = {"attachment": {"entries": [{"name": TOOL}]}, "type": "attachment"}     # no kind of the attachment
        array_key = {"type": "assistant", "message": {"content": {"[]": {"type": "tool_use", "name": TOOL}}}}
        lines = self.scrub([file_part, text, late, array_key], [TOOL, mark])
        for line in lines:
            self.assertNotIn(TOOL, line)
        self.assertNotIn(mark, lines[1])

    def test_a_codex_tool_search_output_keeps_its_tool_definitions(self):
        rec = {"type": "response_item", "payload": {"type": "tool_search_output", "call_id": "c2", "status": "ok",
               "tools": [{"type": "function", "name": TOOL, "description": "Read a file",
                          "parameters": {"type": "object", "properties": {TOOL: {"type": "string"}}}}]}}
        tool = json.loads(self.scrub([rec], [TOOL])[0])["payload"]["tools"][0]
        self.assertEqual((TOOL, "**** a file", [TOOL]),
                         (tool["name"], tool["description"], list(tool["parameters"]["properties"])))

    def test_an_all_digit_value_keeps_a_tool_name_and_is_masked_in_the_output(self):
        digits = "31415926"
        call = {"type": "response_item", "payload": {"type": "function_call", "name": digits, "call_id": "c3",
                                                     "arguments": "{}"}}
        out = {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c3",
                                                    "output": "id " + digits}}
        call2, out2 = map(json.loads, self.scrub([call, out], [digits]))
        self.assertEqual((digits, "id ********"), (call2["payload"]["name"], out2["payload"]["output"]))

    def test_a_property_named_like_a_keyword_is_a_schema(self):
        schema = {"type": "object", "$defs": {TOOL: {"type": "string"}},
                  "properties": {"default": {"$ref": "#/$defs/" + TOOL}, "enum": {"type": "string"}},
                  "x-extra": {"name": TOOL}}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        out = json.loads(self.scrub([rec], [TOOL])[0])["shape"]["tools"][0]["input_schema"]
        self.assertEqual("#/$defs/" + TOOL, out["properties"]["default"]["$ref"])
        self.assertEqual("string", out["properties"]["enum"]["type"])

    def test_a_saved_request_keeps_its_links_to_the_blobs(self):
        link = "Rd" + "Read" + "0f3a"
        req = {"type": "api-request", "id": link, "base": link, "tail": [link]}
        blob = {"type": "api-request-blob", "hash": link, "message": {"role": "user", "content": "x Read"}}
        req2, blob2 = map(json.loads, self.scrub([req, blob], [TOOL]))
        self.assertEqual((link, link, [link], link), (req2["id"], req2["base"], req2["tail"], blob2["hash"]))
        other = {"type": "user", "id": link, "tail": [link]}
        self.assertNotIn(TOOL, self.scrub([other], [TOOL])[0])

    def test_a_string_without_its_end_is_no_valid_json(self):
        for raw in (b'{"uuid":"Read\t}', b'{"uuid":"x"}\x0b', b'{"uuid":\x0c"x"}'):
            self.assertIsNone(content_spans(raw), raw)
        self.assertNotIn(TOOL, self.scrub([], [TOOL], raw='{"uuid":"Read\t}\n')[0])

    def test_the_watcher_waits_for_an_open_record_after_a_hit(self):
        import subprocess
        import time
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            head = json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n"
            tail = '{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",'
            path.write_text(head + tail, encoding="utf-8")
            child = hooks._scrub_transcript_later(str(path), [TOOL], [], seconds=4.0)
            self.assertIsInstance(child, subprocess.Popen)
            deadline = time.time() + 3
            while time.time() < deadline and "a Read" in path.read_text(encoding="utf-8"):
                time.sleep(0.05)
            time.sleep(0.5)
            self.assertTrue(path.read_text(encoding="utf-8").endswith(tail), "the open record waits")
            with open(path, "a", encoding="utf-8") as f:
                f.write(' "input": {"x": "c Read"}}]}}\n')
            child.wait(timeout=10)
            last = json.loads(path.read_text(encoding="utf-8").splitlines()[1])["message"]["content"][0]
            self.assertEqual((TOOL, "c ****"), (last["name"], last["input"]["x"]))

    def test_the_inline_pass_leaves_an_open_record_for_the_watcher(self):
        tail = '{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(tail, encoding="utf-8")
            hooks._scrub_transcript(str(path), [TOOL], [])
            self.assertEqual(tail, path.read_text(encoding="utf-8"))

    def test_a_second_pass_keeps_what_the_first_one_kept(self):
        rec = {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": TOOL,
                                                             "input": {TOOL: 1, "****": 2}}]}}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            _scrub_pass(str(path), [TOOL], [])
            _scrub_pass(str(path), [TOOL], [])
            line = path.read_text(encoding="utf-8")
            self.assertEqual(TOOL, json.loads(line)["message"]["content"][0]["name"])
            self.assertEqual(2, line.count('"****": '))

    def test_a_record_of_another_kind_and_a_text_part_keep_no_id(self):
        mark = "Wq8" + "Lm4Np2Rs8TzX"
        recs = [{"type": "unknown", "uuid": mark, mark: 0},
                {"type": "assistant", "message": {"content": [{"type": "text", "id": mark, "text": "x"}]}}]
        for line in self.scrub(recs, [mark]):
            self.assertNotIn(mark, line)

    def test_a_codex_tool_group_keeps_its_names(self):
        rec = {"type": "response_item", "payload": {"type": "tool_search_output", "execution": "client",
               "tools": [{"type": "namespace", "name": "calendar", "description": "Read events", "tools": [
                   {"type": "function", "name": TOOL, "description": "Read one", "parameters": {}}]}]}}
        out = json.loads(self.scrub([rec], [TOOL, "client"])[0])["payload"]
        inner = out["tools"][0]["tools"][0]
        self.assertEqual(("client", TOOL, "**** one", "**** events"),
                         (out["execution"], inner["name"], inner["description"], out["tools"][0]["description"]))

    def test_a_value_written_as_a_number_is_masked_and_the_record_stays_valid(self):
        rec = {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Bash",
                                                             "input": {"amount": -9876.54, "list": [1, -9876.54]}}]}}
        line = self.scrub([rec], ["-9876.54"])[0]
        self.assertNotIn("9876", line)
        self.assertEqual({"amount": 0, "list": [1, 0]}, json.loads(line)["message"]["content"][0]["input"])

    def test_a_reference_with_an_escaped_space_and_a_required_entry_of_a_composed_schema(self):
        schema = {"type": "object", "$defs": {TOOL + " file": {"type": "string"}},
                  "properties": {TOOL: {"$ref": "#/$defs/Read%20file"}}, "allOf": [{"required": [TOOL]}]}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        out = json.loads(self.scrub([rec], [TOOL])[0])["shape"]["tools"][0]["input_schema"]
        self.assertEqual(("#/$defs/Read%20file", [TOOL]),
                         (out["properties"][TOOL]["$ref"], out["allOf"][0]["required"]))

    def test_a_constant_that_is_no_json_makes_the_line_invalid(self):
        for c in ("NaN", "Infinity", "-Infinity"):
            self.assertIsNone(content_spans(('{"type": "tools-used", "tools": [%s, "Read"]}' % c).encode()), c)

    def test_the_kinds_decide_whatever_their_order_and_never_from_the_wrong_owner(self):
        after = {"attachment": {"entries": [{"name": TOOL}], "type": "deferred_tools_record"}, "type": "attachment"}
        self.assertEqual(TOOL, json.loads(self.scrub([after], [TOOL])[0])["attachment"]["entries"][0]["name"])
        wrong_owner = {"type": "user", "payload": {"type": "tool_search_output", "tools": [{"name": TOOL}],
                                                   "namespace": TOOL, "encrypted_content": "ReadAlphaBetaGamma"}}
        self.assertNotIn(TOOL, self.scrub([wrong_owner], [TOOL])[0])
        twice = '{"type": "api-request-shape", "shape": {"tools": [{"name": "Read"}]}, "type": "user"}\n'
        self.assertIsNone(content_spans(twice.encode()))
        self.assertNotIn(TOOL, self.scrub([], [TOOL], raw=twice)[0])

    def test_schema_text_is_content_wherever_it_stands(self):
        schema = {"type": "object", "properties": {"required": {"type": "string", "description": "Read"},
                                                   "type": {"type": "string", "title": "Read"}},
                  "x-extra": {"name": TOOL, "type": TOOL}}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        out = json.loads(self.scrub([rec], [TOOL])[0])["shape"]["tools"][0]["input_schema"]
        self.assertEqual(("****", "****"), (out["properties"]["required"]["description"],
                                            out["properties"]["type"]["title"]))
        self.assertEqual({"name": "****", "type": "****"}, out["x-extra"])

    def test_a_schema_keeps_its_required_entries_and_patterns_and_masks_its_text(self):
        # a masked pattern is an invalid regex, and two masked required entries a schema the API refuses (round 7)
        schema = {"type": "object", "required": [TOOL, "Bash"], "description": "a Read tool",
                  "properties": {"p": {"type": "string", "pattern": "^Read$", "enum": ["Read"]}}}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        out = json.loads(self.scrub([rec], [TOOL, "Bash"])[0])["shape"]["tools"][0]["input_schema"]
        self.assertEqual(([TOOL, "Bash"], "^Read$", ["****"], "a **** tool"),
                         (out["required"], out["properties"]["p"]["pattern"], out["properties"]["p"]["enum"],
                          out["description"]))

    def test_a_long_property_name_keeps_its_bytes_in_the_map_and_in_required(self):
        name = TOOL + "_" + "x" * 200
        schema = {"type": "object", "properties": {name: {"type": "string"}}, "required": [name]}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        out = json.loads(self.scrub([rec], [TOOL])[0])["shape"]["tools"][0]["input_schema"]
        self.assertEqual(([name], [name]), (list(out["properties"]), out["required"]))

    def test_the_line_end_wait_gives_the_size_or_none(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_bytes(b'{"a": 1}\n')
            self.assertEqual(9, ts._wait_for_line_end(str(path), 0.3))
            path.write_bytes(b'{"a": 1}\n{"b"')
            self.assertIsNone(ts._wait_for_line_end(str(path), 0.3))

    def test_the_line_end_is_read_at_the_offset_measured_not_at_a_newer_end(self):
        import io
        from unittest import mock
        grown = b'{"a": 1}\n{"b": 2}\n'                # the client ended the line between the two seeks

        class Late(io.BytesIO):
            def seek(self, pos, whence=0):
                if whence == os.SEEK_END and pos == 0:
                    super().seek(0, os.SEEK_END)
                    return 12                           # measured inside the second line
                return super().seek(pos, whence)

        with mock.patch("builtins.open", lambda *a, **k: Late(grown)):
            self.assertIsNone(ts._wait_for_line_end("t.jsonl", 0.3), "12 is no line end")

    def test_a_started_watcher_is_recorded_for_its_transcript(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text("{}\n", encoding="utf-8")
            self.addCleanup(ts._HANDED.discard, str(path))
            child = hooks._scrub_transcript_later(str(path), [TOOL], [], seconds=0.2)
            self.assertIn(str(path), ts._HANDED)
            child.wait(timeout=15)

    def test_a_server_tool_search_keeps_the_tool_names_it_found(self):
        rec = {"type": "assistant", "message": {"content": [{"type": "tool_search_tool_result", "tool_use_id": "s1",
                                                             "content": {"type": "tool_search_tool_search_result",
                                                                         "tool_references": [
                                                                             {"type": "tool_reference",
                                                                              "tool_name": TOOL}],
                                                                         "note": "a Read"}}]}}
        c = json.loads(self.scrub([rec], [TOOL])[0])["message"]["content"][0]["content"]
        self.assertEqual((TOOL, "a ****"), (c["tool_references"][0]["tool_name"], c["note"]))

    def test_a_hook_leaves_a_long_line_to_the_watcher(self):
        from unittest import mock
        rec = json.dumps({"type": "user", "message": {"content": "a Read " + "x" * 400}}) + "\n"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(rec, encoding="utf-8")
            with mock.patch.object(ts, "INLINE_LINE_BYTES", 100):
                hooks._scrub_transcript(str(path), [TOOL], [])
                self.assertEqual(rec, path.read_text(encoding="utf-8"), "the hook skips it")
                _scrub_pass(str(path), [TOOL], [])                   # the watcher has no time limit
            self.assertIn("a ****", path.read_text(encoding="utf-8"))

    def test_a_key_twice_keeps_nothing_below_it(self):
        raw = ('{"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": {"properties": '
               '{"a****": {"type": "Read value"}, "a****": {"type": "string"}}}}]}}\n')
        line = self.scrub([], [TOOL], raw=raw)[0]
        self.assertNotIn("Read value", line)
        self.assertIn('"name": "Bash"', line)

    def test_codex_keeps_an_inline_picture_and_masks_the_text_beside_it(self):
        import base64
        raw = b"\x89PNG\r\n\x1a\n" + b"\x00" + base64.b64decode(TOOL) + b"IEND\xaeB`\x82"
        url = "data:image/png;base64," + base64.b64encode(raw).decode()
        self.assertIn(TOOL, url)
        rec = {"type": "response_item", "payload": {"type": "message", "role": "user", "content": [
            {"type": "input_image", "image_url": url}, {"type": "input_text", "text": "a Read"},
            {"type": "input_image", "image_url": "https://example.com/Read.png"}]}}
        out = json.loads(self.scrub([rec], [TOOL])[0])["payload"]["content"]
        self.assertEqual((url, "a ****", "https://example.com/****.png"),
                         (out[0]["image_url"], out[1]["text"], out[2]["image_url"]))
        call = {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": [
            {"type": "input_image", "image_url": url}, {"type": "input_text", "text": "b Read"}]}}
        out = json.loads(self.scrub([call], [TOOL])[0])["payload"]["output"]
        self.assertEqual((url, "b ****"), (out[0]["image_url"], out[1]["text"]))
        other = {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "c1", "output": [
            {"type": "input_image", "image_url": "data:text/plain;base64,ReadABCDEFGHIJKL"},
            {"type": "input_image", "image_url": url[:-4] + "AAAA"},
            {"type": "input_text", "text": "x", "Read": 1}]}}
        out = json.loads(self.scrub([other], [TOOL])[0])["payload"]["output"]
        self.assertEqual(("data:text/plain;base64,****ABCDEFGHIJKL", ["type", "text", "****"]),
                         (out[0]["image_url"], list(out[2])))
        self.assertNotIn(TOOL, out[1]["image_url"], "a body that is no whole image is content")

    def test_the_inline_pass_stops_between_two_lines_when_its_time_ends(self):
        from unittest import mock
        lines = [json.dumps({"type": "user", "message": {"content": f"{i} Read"}}) + "\n" for i in range(3)]
        clock = iter([0.0, 0.0, 0.0] + [100.0] * 50)      # the deadline, the block, the first line; then late
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text("".join(lines), encoding="utf-8")
            with mock.patch("time.monotonic", side_effect=lambda: next(clock)):
                hooks._scrub_transcript(str(path), [TOOL], [])
            out = path.read_text(encoding="utf-8").splitlines(keepends=True)
            self.assertEqual(("0 ****", lines[1], lines[2]),
                             (json.loads(out[0])["message"]["content"], out[1], out[2]))

    @unittest.skipIf(sys.platform == "win32", "flock is POSIX only")
    def test_the_inline_pass_never_waits_on_a_busy_transcript(self):
        import fcntl
        import threading
        import time
        rec = json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(rec, encoding="utf-8")
            ts._HANDED.add(str(path))                      # the caller started its watcher
            self.addCleanup(ts._HANDED.discard, str(path))
            with open(path, "rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                started = time.monotonic()
                t = threading.Thread(target=hooks._scrub_transcript, args=(str(path), [TOOL], []), daemon=True)
                t.start()
                t.join(timeout=2.0)                       # a pass that waits on the lock must not hang the suite
                self.assertFalse(t.is_alive(), "the hook waited on the watcher's lock")
                self.assertLess(time.monotonic() - started, 1.0)
                self.assertEqual(rec, path.read_text(encoding="utf-8"), "the watcher scrubs it, not the hook")

    def test_the_last_pass_reads_only_up_to_the_line_end_it_waited_for(self):
        done = json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n"
        started = '{"type": "attachment", "attachment": {"type": "deferred_tools_delta", "addedNames": ["Read'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(done + started, encoding="utf-8")
            _scrub_pass(str(path), [TOOL], [], False, upto=len(done.encode()))
            text = path.read_text(encoding="utf-8")
            self.assertEqual(("a ****", started), (json.loads(text.splitlines()[0])["message"]["content"],
                                                   text.splitlines()[1]))

    def test_the_watchers_last_pass_stops_at_the_line_end_it_measured(self):
        # #189: a mutation that dropped `upto` in the watcher stayed green, the test above calls _scrub_pass itself.
        # The client starts a record after the line end was measured: the last pass leaves it whole
        done = json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n"
        started = '{"type": "attachment", "attachment": {"type": "deferred_tools_delta", "addedNames": ["Read'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(done, encoding="utf-8")
            measure = ts._wait_for_line_end

            def measured_then_written(p, seconds=5.0):
                end = measure(p, 0.3)
                with open(p, "a", encoding="utf-8") as f:
                    f.write(started)                       # the client goes on writing after the check
                return end
            with mock.patch.object(ts, "_wait_for_line_end", measured_then_written):
                ts._last_pass(str(path), [TOOL], [])
            text = path.read_text(encoding="utf-8")
            self.assertEqual(("a ****", started), (json.loads(text.splitlines()[0])["message"]["content"],
                                                   text.splitlines()[1]))

    @unittest.skipIf(sys.platform == "win32", "flock is POSIX only")
    def test_a_hook_whose_watcher_did_not_start_waits_for_the_lock_within_its_time(self):
        import fcntl
        import threading
        rec = json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(rec, encoding="utf-8")
            held = open(path, "rb")
            fcntl.flock(held, fcntl.LOCK_EX)
            threading.Timer(0.4, held.close).start()       # the other pass ends
            hooks._scrub_transcript(str(path), [TOOL], [])
            self.assertIn("a ****", path.read_text(encoding="utf-8"))

    def test_every_caller_starts_the_watcher_before_its_own_pass(self):
        # the pass in the hook may stop at its time; the values must already be with the watcher (round 7)
        import re
        root = Path(__file__).resolve().parent.parent / "maisecrets"
        seen = 0
        for f in sorted(root.glob("*.py")):
            lines = f.read_text(encoding="utf-8").splitlines()
            for i, line in enumerate(lines):
                if re.search(r"\b_scrub_transcript\(", line) and "def " not in line:
                    seen += 1
                    self.assertTrue(any("_scrub_transcript_later(" in x for x in lines[max(0, i - 4):i]),
                                    f"{f.name}:{i + 1} scrubs before it hands its values to the watcher")
        self.assertGreaterEqual(seen, 9)

    def test_redacted_thinking_keeps_its_data_and_another_part_does_not(self):
        blob = "ReadAlphaBetaGamma"
        rec = {"type": "assistant", "message": {"content": [{"type": "redacted_thinking", "data": blob},
                                                            {"type": "text", "text": "x", "data": blob}]}}
        parts = json.loads(self.scrub([rec], [TOOL])[0])["message"]["content"]
        self.assertEqual((blob, "****AlphaBetaGamma"), (parts[0]["data"], parts[1]["data"]))

    def test_the_watcher_masks_an_open_record_at_the_end_of_its_window(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text('{"type": "user", "message": {"content": "b Read', encoding="utf-8")
            child = hooks._scrub_transcript_later(str(path), [TOOL], [], seconds=1.0)
            child.wait(timeout=15)
            self.assertNotIn(TOOL, path.read_text(encoding="utf-8"))

    def test_the_last_pass_lets_the_client_finish_the_record(self):
        import time
        tail = '{"type": "attachment", "attachment": {"type": "deferred_tools_delta", "addedNames": ["Read",'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(tail, encoding="utf-8")
            child = hooks._scrub_transcript_later(str(path), [TOOL], [], seconds=0.5)
            time.sleep(1.5)                                    # the window is over, the last pass waits
            with open(path, "a", encoding="utf-8") as f:
                f.write(' "Bash"], "note": "a Read"}}\n')
            child.wait(timeout=15)
            rec = json.loads(path.read_text(encoding="utf-8"))["attachment"]
            self.assertEqual(([TOOL, "Bash"], "a ****"), (rec["addedNames"], rec["note"]))

    def test_a_grown_file_is_read_from_the_open_line_on(self):
        import time
        tail = '{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", '
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n" + tail,
                            encoding="utf-8")
            child = hooks._scrub_transcript_later(str(path), [TOOL], [], seconds=4.0)
            deadline = time.time() + 3
            while time.time() < deadline and "a Read" in path.read_text(encoding="utf-8"):
                time.sleep(0.05)
            with open(path, "a", encoding="utf-8") as f:
                f.write('"name": "Read", "input": {"x": "c Read"}}]}}\n')     # the name after the old end
            deadline = time.time() + 2.5
            while time.time() < deadline and "c Read" in path.read_text(encoding="utf-8"):
                time.sleep(0.05)
            self.assertIsNone(child.poll(), "checked inside the window, not by the last pass")
            last = json.loads(path.read_text(encoding="utf-8").splitlines()[1])["message"]["content"][0]
            self.assertEqual((TOOL, "c ****"), (last["name"], last["input"]["x"]))
            child.wait(timeout=15)

    def test_round_six_places(self):
        mark = "Wq8" + "Lm4Np2Rs8TzX"
        schema = {"type": "object", mark: {"type": "string"}, "properties": {"a": {"type": "string"}}}
        recs = [{"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema,
                                                                   mark: 1}]}},
                {"type": "user", "message": {"content": [{"type": "other_tool_result", "tool_use_id": mark}]}},
                {"type": "attachment", "attachment": {"type": "mcp_instructions_delta", "addedLines": [mark]}}]
        for line in self.scrub(recs, [mark]):
            self.assertNotIn(mark, line)
        blob = "iVBORw0KGgo" + TOOL + "AbCdEfGh"
        nested = {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": blob}},
            {"type": "text", "text": "a Read"}]}]}}
        inner = json.loads(self.scrub([nested], [TOOL])[0])["message"]["content"][0]["content"]
        self.assertEqual((blob, "a ****"), (inner[0]["source"]["data"], inner[1]["text"]))
        enc = "EncAbCdEfGhIjKl" + TOOL + "Zz"
        search = {"type": "assistant", "message": {"content": [
            {"type": "web_search_tool_result", "tool_use_id": "s1", "content": [
                {"type": "web_search_result", "url": "https://example.com", "encrypted_content": enc}]},
            {"type": "text", "text": "x", "citations": [{"type": "web_search_result_location",
                                                          "encrypted_index": enc, "cited_text": "a Read"}]}]}}
        parts = json.loads(self.scrub([search], [TOOL])[0])["message"]["content"]
        self.assertEqual((enc, enc, "a ****"), (parts[0]["content"][0]["encrypted_content"],
                                                parts[1]["citations"][0]["encrypted_index"],
                                                parts[1]["citations"][0]["cited_text"]))

    def test_codex_keeps_the_names_of_a_compacted_history(self):
        rec = {"type": "compacted", "payload": {"message": "summary of Read", "replacement_history": [
            {"type": "function_call", "name": TOOL, "call_id": "c1", "arguments": "{\"p\": \"Read\"}"},
            {"type": "function_call_output", "call_id": "c1", "output": "Read done"}]}}
        out = json.loads(self.scrub([rec], [TOOL])[0])["payload"]
        hist = out["replacement_history"]
        self.assertEqual((TOOL, "c1", "{\"p\": \"****\"}", "**** done", "summary of ****"),
                         (hist[0]["name"], hist[0]["call_id"], hist[0]["arguments"], hist[1]["output"],
                          out["message"]))

    def test_the_inline_pass_ends_at_its_time_and_leaves_the_rest_to_the_watcher(self):
        from unittest import mock
        from maisecrets import transcript_scrub as ts
        rec = json.dumps({"type": "user", "message": {"content": "a Read"}}) + "\n"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(rec, encoding="utf-8")
            with mock.patch.object(ts, "INLINE_SECONDS", -1.0):
                hooks._scrub_transcript(str(path), [TOOL], [])
            self.assertEqual(rec, path.read_text(encoding="utf-8"), "a hook never waits past its time")
            hooks._scrub_transcript(str(path), [TOOL], [])
            self.assertIn("a ****", path.read_text(encoding="utf-8"))

    def test_a_kept_name_spelled_with_an_escape_does_not_hide_the_value_in_the_content(self):
        raw = ('{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "R\\u0065ad",'
               ' "input": {"x": "c Read"}}]}}\n')
        part = json.loads(self.scrub([], [TOOL], raw=raw)[0])["message"]["content"][0]
        self.assertEqual((TOOL, "c ****"), (part["name"], part["input"]["x"]))

    def test_two_keys_that_mask_alike_keep_the_tool_name_in_the_next_pass(self):
        rec = {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": TOOL,
                                                             "input": {"k Read": 1, "k Bash": 2, "Read_a": 3,
                                                                       "****_a": 4}}]}}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "t.jsonl")
            path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            for _ in range(2):
                _scrub_pass(str(path), [TOOL, "Bash"], [])
            line = path.read_text(encoding="utf-8")
            self.assertEqual(TOOL, json.loads(line)["message"]["content"][0]["name"])
            self.assertEqual(2, line.count('"k ****"'))

    def test_a_gate_keeps_a_place_only_for_its_own_kind(self):
        blob = "ReadAlphaBetaGamma"
        recs = [{"type": "progress", "message": {"role": "user", "content": [
                    {"type": "tool_use", "id": "t9", "name": TOOL, "input": {}}]}},
                {"type": "response_item", "payload": {"type": "message", "name": TOOL, "namespace": TOOL,
                                                      "tools": [{"name": TOOL}]}},
                {"type": "user", "message": {"content": [{"type": "image", "source": {"type": "url",
                                                                                      "data": blob}}]}}]
        for line in self.scrub(recs, [TOOL]):
            self.assertNotIn(TOOL, line)
        image = {"type": "user", "message": {"content": [{"type": "image", "source": {"type": "base64",
                                                                                      "media_type": "image/png",
                                                                                      "data": blob}}]}}
        self.assertEqual(blob, json.loads(self.scrub([image], [TOOL])[0])["message"]["content"][0]["source"]["data"])

    def test_a_number_in_an_array_counts_as_an_element(self):
        rec = {"type": "tools-used", "tools": [3, None, TOOL]}
        self.assertEqual([3, None, TOOL], json.loads(self.scrub([rec], [TOOL])[0])["tools"])

    def test_a_list_of_types_and_a_key_beyond_ascii_keep_their_bytes(self):
        schema = {"type": "object", "properties": {"Größe": {"type": [TOOL, "null"], "description": "Read"}}}
        rec = {"type": "api-request-shape", "shape": {"tools": [{"name": "Bash", "input_schema": schema}]}}
        line = self.scrub([], [TOOL], raw=json.dumps(rec, ensure_ascii=False) + "\n")[0]
        prop = json.loads(line)["shape"]["tools"][0]["input_schema"]["properties"]["Größe"]
        self.assertEqual(([TOOL, "null"], "****"), (prop["type"], prop["description"]))

    def test_invalid_json_gives_no_spans(self):
        for bad in (b'{"a": "b"} x', b'{"a": "b"', b'{"id" "w"}', b'{"id": "w",}', b'{"id": "w"}{}',
                    b'{"a": "\\q"}', b'[1 2]', b'{"a": tru}',
                    b'{"a":: "b"}', b'[1,,2]', b'["a" "b"]'):
            self.assertIsNone(content_spans(bad), bad)
        self.assertIsNotNone(content_spans(b'{"a": [1, -2.5e3, true, null, {}], "b": "\\u00e9"}'))


if __name__ == "__main__":
    unittest.main()
