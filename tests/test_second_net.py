"""The second net of the mod in Python (maisecrets/second_net.py): the receipt of the PostToolUse hook, its key, and
mask_result's note on names that the name service did not check.

Run: python3 -m unittest tests.test_second_net -v
"""
from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import second_net  # noqa: E402
# each module that binds HOME at its import, loaded before a test here points HOME elsewhere: one that a hook first
# imported inside that window kept a temp home for the rest of the process (#137: the allow list of test_hub)
for _name in ("demo", "events", "hub", "ner_health", "not_a_secret", "older_versions", "settings", "star",
              "status_verdict", "term_files", "terms", "user_rules", "value_files", "values", "vault"):
    __import__("maisecrets." + _name)
from maisecrets.hooks import client_of  # noqa: E402


KEY = bytes(range(32))          # a synthetic key of the receipts; the real one lies in the home (net_key)
CALL = "toolu_01Synthetic"      # a tool_use_id of the form Claude Code gives
SESSION = "sess-synthetic"


def setUpModule():
    # no band of a result that another test module checked in this process (#105, B11)
    from maisecrets import remote_layer
    remote_layer.NER_DOWN["band"] = None


PH = "⟦" + "SECRET" + "_c1" + "⟧"     # a placeholder built at run time


class ReceiptTests(unittest.TestCase):
    """The receipt of the PostToolUse hook (make_receipt): what the mod needs to pass a stored row unscanned."""

    def payload(self, response="x", tool="Bash", call=CALL, session=SESSION):
        return {"tool_response": response, "tool_name": tool, "tool_use_id": call, "session_id": session}

    def test_the_vectors(self):
        # the fixed vectors of tests/mod.test.ts (PY_ROW, PY_MAC): the mod's WebCrypto code gives the same
        self.assertEqual(second_net.row_digest(["out x end"]), "30a9addfbbb2646dc554d3dcd0d28cc3")
        r = {"v": 1, "session": "sess-v", "id": "toolu_01Synthetic", "at": 1000, "kind": "checked", "rest": "",
             "sref": False, "tool": "Bash", "digests": ["30a9addfbbb2646dc554d3dcd0d28cc3"]}
        self.assertEqual(second_net.receipt_mac(KEY, r), "da159d885972f2e16d3f60cd06d78d59")

    def test_the_row_forms_measured_on_claude_code(self):
        # harness bash_echo, read_env, mcp_rehydrate on Claude Code 2.1.332: the stored row for each output
        self.assertEqual(second_net.row_texts("Bash", {"stdout": "TOKEN=a", "stderr": "", "interrupted": False,
                                                       "isImage": False}), [["TOKEN=a"]])
        self.assertEqual(second_net.row_texts("Read", {"type": "text", "file": {"content": "A\nB\n", "startLine": 1,
                                                                                "filePath": "/p"}}),
                         [["1\tA\n2\tB\n3\t"]])
        self.assertEqual(second_net.row_texts("Read", {"type": "text", "file": {"content": "C", "startLine": 7}}),
                         [["7\tC"]])
        self.assertEqual(second_net.row_texts("Bash", {"stdout": "a", "stderr": "b"}), [["a\nb"]])
        self.assertEqual(second_net.row_texts("Bash", {"stdout": "", "stderr": "b"}), [["b"]])
        self.assertEqual(second_net.row_texts("mcp__s__t", [{"type": "text", "text": "Echo: a"}]), [["Echo: a"]])
        self.assertEqual(second_net.row_texts("mcp__s__t", {"content": [{"type": "text", "text": "a"}]}), [["a"]])
        # a form the receipt does not know gives none: the mod scans that row
        for tool, out in (("Grep", {"mode": "content", "content": "x"}),
                          ("Bash", {"stdout": "a", "stderr": "b", "interrupted": True}),
                          ("mcp__s__t", [{"type": "image", "data": "AA"}]), ("Read", {"type": "image"})):
            with self.subTest(tool=tool):
                self.assertEqual(second_net.row_texts(tool, out), [])

    def test_a_receipt_binds_the_key_the_session_the_call_the_time_and_the_digests(self):
        r = second_net.make_receipt(KEY, self.payload(), {}, 1000.5)
        self.assertEqual({k: r[k] for k in ("v", "session", "id", "at", "kind", "rest", "sref", "tool")},
                         {"v": 1, "session": SESSION, "id": CALL, "at": 1000, "kind": "checked", "rest": "",
                          "sref": False, "tool": "Bash"})
        self.assertEqual(r["digests"], [second_net.row_digest(["x"])])
        self.assertEqual(r["mac"], second_net.receipt_mac(KEY, r))
        for field, value in (("session", "other"), ("id", "toolu_01Other"), ("at", 1001), ("kind", "masked"),
                             ("rest", "70 rules"), ("sref", True), ("tool", "Read"), ("digests", ["0" * 32])):
            with self.subTest(field=field):
                self.assertNotEqual(second_net.receipt_mac(KEY, {**r, field: value}), r["mac"])
        self.assertNotEqual(second_net.receipt_mac(bytes(32), r), r["mac"])
        self.assertNotIn(KEY.hex()[:32], repr(r))

    def test_a_masked_receipt_names_the_output_the_hook_made_not_the_raw_one(self):
        answer = {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                         "updatedToolOutput": {"stdout": "a " + PH, "stderr": ""}}}
        r = second_net.make_receipt(KEY, self.payload({"stdout": "a TOKENWORD", "stderr": ""}), answer, 1000)
        self.assertEqual(r["kind"], "masked")
        self.assertEqual(r["digests"], [second_net.row_digest(["a " + PH])])
        self.assertNotIn(second_net.row_digest(["a TOKENWORD"]), r["digests"])

    def test_no_receipt_for_a_codex_answer_a_block_a_bad_id_or_an_unknown_form(self):
        self.assertIsNone(second_net.make_receipt(KEY, self.payload(), {"decision": "block", "reason": "r"}, 1))
        self.assertIsNone(second_net.make_receipt(KEY, self.payload(), {"continue": False}, 1))
        for call in (None, "", 7, "toolu_1\nchecked", "x" * 129, "toolu 1"):
            with self.subTest(call=call):
                self.assertIsNone(second_net.make_receipt(KEY, self.payload(call=call), {}, 1))
        self.assertIsNone(second_net.make_receipt(KEY, self.payload(session="a\nb"), {}, 1))
        self.assertIsNone(second_net.make_receipt(KEY, self.payload(response={"mode": "x"}, tool="Grep"), {}, 1))

    def test_the_receipt_carries_the_rest_of_the_name_check_and_a_reference_of_the_raw_result(self):
        # #105, B11: the mod's band reads the share and the mode, no text; #91: a reference the hook masked whole
        from maisecrets import remote_layer
        with mock.patch.dict(remote_layer.NER_DOWN, {"band": (70, "rules")}):
            self.assertEqual(second_net.make_receipt(KEY, self.payload(), {}, 1)["rest"], "70 rules")
        with mock.patch.dict(remote_layer.NER_DOWN, {"band": None, "checked": False}):
            self.assertEqual(second_net.make_receipt(KEY, self.payload(), {}, 1)["rest"], "")
        # #132: the cause of a source that cannot be asked, for the mod's state line; "ok" when the service checked
        with mock.patch.dict(remote_layer.NER_DOWN, {"band": (0, "rules", "login_ended")}):
            self.assertEqual(second_net.make_receipt(KEY, self.payload(), {}, 1)["rest"], "0 rules login_ended")
        with mock.patch.dict(remote_layer.NER_DOWN, {"band": None, "checked": True}):
            self.assertEqual(second_net.make_receipt(KEY, self.payload(), {}, 1)["rest"], "ok")
        raw = [{"type": "text", "text": "key: ⟦" + "sref:secret:abc" + "⟧"}]
        answer = {"hookSpecificOutput": {"updatedMCPToolOutput": [{"type": "text", "text": "key: [masked whole]"}]}}
        r = second_net.make_receipt(KEY, self.payload(raw, tool="mcp__claude_ai_GW__read"), answer, 1)
        self.assertTrue(r["sref"])
        self.assertEqual(r["digests"], [second_net.row_digest(["key: [masked whole]"])])


class NoteReceiptsTests(unittest.TestCase):
    """note_receipts: the PostToolUse hook writes the receipt after its answer, only for the handler's timely one."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.home = Path(tempfile.mkdtemp(prefix="ms-receipts-"))
        patcher = mock.patch("maisecrets.home.HOME", self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        import shutil
        self.addCleanup(shutil.rmtree, self.home, True)
        self.dir = self.home / second_net.RECEIPTS

    def hooks(self, raise_=False, watchdog=False, answer=None):
        import threading
        test = self

        class Hooks:
            seen: list = []
            order: list = []
            client_of = staticmethod(client_of)

            @staticmethod
            def _out(obj):
                Hooks.seen.append(obj)
                Hooks.order.append(("answer", (test.dir / f"{CALL}.json").exists()))

            @staticmethod
            def post_tool(payload):
                if raise_:
                    raise RuntimeError("crash")
                if watchdog:                       # the thread watchdog answers, not the handler
                    t = threading.Thread(target=lambda: Hooks._out(answer or {}))
                    t.start()
                    t.join()
                    return {}
                Hooks._out({})
                return {}
        return Hooks

    def payload(self, **more):
        return {"tool_response": {"stdout": "x", "stderr": ""}, "tool_name": "Bash", "tool_use_id": CALL,
                "session_id": SESSION, "prompt_id": "p", **more}

    def test_the_receipt_comes_after_the_answer_and_the_answer_is_unchanged(self):
        import json
        with mock.patch.object(second_net, "net_key", return_value=KEY):
            h = self.hooks()
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertEqual(h.seen, [{}], "nothing for the mod goes into the answer")
        self.assertEqual(h.order, [("answer", False)], "the answer is written before the receipt")
        r = json.loads((self.dir / f"{CALL}.json").read_text())
        self.assertEqual(r["mac"], second_net.receipt_mac(KEY, r))
        self.assertEqual(r["digests"], [second_net.row_digest(["x"])])
        if os.name == "posix":
            self.assertEqual(os.stat(self.dir / f"{CALL}.json").st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(self.dir).st_mode & 0o777, 0o700)

    def test_a_crash_s_answer_leaves_no_receipt(self):
        with mock.patch.object(second_net, "net_key", return_value=KEY):
            crash = self.hooks(raise_=True)
            second_net.note_receipts(crash)
            with self.assertRaises(RuntimeError):
                crash.post_tool(self.payload())
            crash._out({})                         # the crash answer, after the handler raised
        self.assertFalse(self.dir.exists())

    def test_the_watchdog_s_answer_gets_no_receipt(self):
        # the thread watchdog answers while the handler runs: it writes no file before its exit (a stalled home must
        # not keep the hook past the client's timeout), and the mod scans the withheld text
        withheld = {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                           "updatedToolOutput": {"stdout": "[withheld]", "stderr": ""}}}
        with mock.patch.object(second_net, "net_key", return_value=KEY):
            h = self.hooks(watchdog=True, answer=withheld)
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertEqual(h.seen, [withheld])
        self.assertFalse(self.dir.exists())

    def test_no_key_means_no_receipt(self):
        with mock.patch.object(second_net, "net_key", side_effect=OSError("no home")):
            h = self.hooks()
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertEqual(h.seen, [{}])
        self.assertFalse(self.dir.exists())

    def test_the_key_is_read_before_the_handler_runs_never_at_the_answer(self):
        # the watchdog's answer and a crash's do no key work: the key is read once, when the payload comes
        calls = []
        seen_by_handler = []

        def key():
            calls.append(1)
            return KEY
        with mock.patch.object(second_net, "net_key", side_effect=key):
            h = self.hooks()
            inner = h.post_tool

            def handler(payload):
                seen_by_handler.append(len(calls))
                with mock.patch.object(second_net, "net_key", side_effect=AssertionError("key work at the answer")):
                    return inner(payload)
            h.post_tool = staticmethod(handler)
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertEqual(seen_by_handler, [1], "the key was read before the handler ran")
        self.assertEqual(len(calls), 1)
        self.assertTrue((self.dir / f"{CALL}.json").exists())

    def test_a_codex_payload_gets_no_receipt_and_reads_no_key(self):
        # Codex has no mod: no receipt file, and no key made for it
        asked = []
        with mock.patch.object(second_net, "net_key", side_effect=lambda: asked.append(1) or KEY):
            h = self.hooks()
            second_net.note_receipts(h)
            payload = self.payload(turn_id="t1", model="gpt")
            del payload["prompt_id"]
            h.post_tool(payload)
        self.assertEqual(h.seen, [{}])
        self.assertEqual(asked, [], "no key is read or made for a Codex payload")
        self.assertFalse(self.dir.exists())

    def test_a_receipt_folder_that_others_may_open_gets_mode_700_and_a_link_there_is_refused(self):
        if os.name != "posix":
            self.skipTest("modes and links of POSIX")
        self.dir.mkdir(mode=0o777)
        os.chmod(self.dir, 0o777)
        with mock.patch.object(second_net, "net_key", return_value=KEY):
            h = self.hooks()
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertEqual(os.stat(self.dir).st_mode & 0o777, 0o700)
        import shutil
        import tempfile
        shutil.rmtree(self.dir)
        elsewhere = tempfile.mkdtemp(prefix="ms-receipts-elsewhere-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        os.symlink(elsewhere, self.dir)
        with mock.patch.object(second_net, "net_key", return_value=KEY):
            h = self.hooks()
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertEqual(os.listdir(elsewhere), [], "no receipt through a link")

    def test_old_receipts_go_at_the_next_write(self):
        import time
        self.dir.mkdir(mode=0o700, parents=True)
        old = self.dir / "toolu_old.json"
        old.write_text("{}")
        past = time.time() - second_net.RECEIPT_AGE_S - 5
        os.utime(old, (past, past))
        with mock.patch.object(second_net, "net_key", return_value=KEY):
            h = self.hooks()
            second_net.note_receipts(h)
            h.post_tool(self.payload())
        self.assertFalse(old.exists())
        self.assertTrue((self.dir / f"{CALL}.json").exists())


class KeyTests(unittest.TestCase):
    """net_key: 32 random bytes in the maisecrets home, mode 600, made at the first use, never in a log."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.home = Path(tempfile.mkdtemp(prefix="ms-net-key-"))
        patcher = mock.patch("maisecrets.home.HOME", self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        import shutil
        self.addCleanup(shutil.rmtree, self.home, True)
        self.path = self.home / second_net.KEY_NAME

    def test_the_first_use_makes_the_key_with_mode_600_and_later_uses_read_the_same(self):
        key = second_net.net_key()
        self.assertEqual(len(key), 32)
        self.assertTrue(self.path.is_file())
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(second_net.net_key(), key)
        self.assertEqual([p.name for p in self.home.iterdir()], [second_net.KEY_NAME], "no temp file stays")

    def test_two_homes_get_two_keys(self):
        first = second_net.net_key()
        self.path.unlink()
        self.assertNotEqual(second_net.net_key(), first, "a new key is random, not derived")

    @unittest.skipUnless(os.name == "posix", "file modes")
    def test_a_key_file_that_others_may_read_gets_mode_600_again(self):
        second_net.net_key()
        os.chmod(self.path, 0o644)
        second_net.net_key()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_a_damaged_key_file_is_made_anew(self):
        self.home.mkdir(exist_ok=True)
        self.path.write_text("not a key\n", encoding="ascii")
        key = second_net.net_key()
        self.assertEqual(len(key), 32)
        self.assertEqual(self.path.read_text(encoding="ascii").strip(), key.hex())

    @unittest.skipUnless(os.name == "posix", "symbolic links")
    def test_a_link_in_place_of_the_key_file_is_not_followed(self):
        self.home.mkdir(exist_ok=True)
        target = self.home / "elsewhere"
        target.write_text("ab" * 32 + "\n", encoding="ascii")
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            second_net.net_key()

    def test_the_key_goes_into_no_answer_of_a_hook_and_no_receipt(self):
        # the hook writes the MAC only; mod-result gives the key on stdout to the mod alone. That no log holds it is
        # checked where real hooks write their logs: test_cli_matrix (the dispatcher) and the harness (hooks.log, the
        # client's debug log, every request body)
        key = second_net.net_key()
        seen = []

        class Hooks:
            client_of = staticmethod(client_of)

            @staticmethod
            def _out(obj):
                seen.append(obj)

            @staticmethod
            def post_tool(payload):
                Hooks._out({})
                return {}
        second_net.note_receipts(Hooks)
        Hooks.post_tool({"tool_response": "x", "tool_name": "Bash", "tool_use_id": CALL, "session_id": SESSION,
                         "prompt_id": "p"})
        receipt = (self.home / second_net.RECEIPTS / f"{CALL}.json").read_text()
        self.assertIn('"mac"', receipt)
        for text in (repr(seen), receipt):
            self.assertNotIn(key.hex(), text)
            self.assertNotIn(key.hex()[:32], text)

    def test_a_new_key_replaces_the_old_one(self):
        # the mod asks for a new key at each session start: a key that leaked into the last session counts no more
        old = second_net.net_key()
        new = second_net.new_net_key()
        self.assertNotEqual(new, old)
        self.assertEqual(second_net.net_key(), new)
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs")
    def test_a_fifo_in_place_of_the_key_file_is_refused_at_once(self):
        # O_NONBLOCK: the open does not wait for a writer; S_ISREG: only a regular file is a key
        self.home.mkdir(exist_ok=True)
        os.mkfifo(self.path)
        import time
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            second_net.net_key()
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual(second_net.key_forms(), [])

    def test_the_result_hook_masks_the_key_in_each_spelling(self):
        import base64
        key = second_net.net_key()
        forms = second_net.key_forms()
        self.assertEqual(forms[0], key.hex())
        for shown in (key.hex(), key.hex().upper(), base64.b64encode(key).decode(),
                      base64.urlsafe_b64encode(key).decode().rstrip("=")):
            with self.subTest(shown=shown[:6]):
                text, found = second_net.hide_key(f"key: {shown} end", forms)
                self.assertEqual(text, f"key: {second_net.KEY_WITHHELD} end")
                self.assertTrue(found)
        self.assertEqual(second_net.hide_key("nothing here", forms), ("nothing here", []))

    def test_post_tool_masks_the_key_of_the_home_in_a_tool_result(self):
        # the route of a command that read the key anyway (an evasion of the refusal, C22): the model never sees it
        from maisecrets import hooks
        key = second_net.net_key().hex()
        out = hooks.post_tool({"tool_name": "Bash", "session_id": "S1", "prompt_id": "p",
                               "tool_input": {"command": "x"},
                               "tool_response": {"stdout": f"{key}\n", "stderr": key.upper()}})
        text = repr(out)
        self.assertNotIn(key, text.lower())
        self.assertIn(second_net.KEY_WITHHELD, out["hookSpecificOutput"]["updatedToolOutput"]["stdout"])


class MaskResultTests(unittest.TestCase):
    def test_the_note_on_unchecked_names_goes_with_the_result(self):
        def add_note(payload, result, codex, load_config):
            return {**result, "hookSpecificOutput": {"hookEventName": "PostToolUse",
                                                     "additionalContext": "names: not checked"}}
        from maisecrets import remote_layer
        # a band of an earlier result in this process is not this result's (#105, B11)
        with mock.patch("maisecrets.tool_withhold.with_unchecked_names", add_note), \
                mock.patch.dict(remote_layer.NER_DOWN, {"band": (49, "rules")}):
            out = second_net.mask_result({"session_id": "S1", "tool_name": "Bash", "texts": ["nothing here"]})
        self.assertEqual(out, {"texts": ["nothing here"], "changed": False, "note": "names: not checked"})

    def test_a_result_the_name_setting_withholds_is_withheld(self):
        def withhold(payload, result, codex, load_config):
            return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": "[withheld]"}}
        with mock.patch("maisecrets.tool_withhold.with_unchecked_names", withhold):
            out = second_net.mask_result({"session_id": "S1", "tool_name": "Bash", "texts": ["a", "b"]})
        self.assertEqual(out, {"withheld": True})


if __name__ == "__main__":
    unittest.main()
