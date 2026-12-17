"""The tool channel also looks through terminal and encoding disguises: an ANSI colour code or a zero-width character
inside a token, HTML entities, fullwidth letters, and a base64 or hex run that encodes text with a value in it. A hit
redacts the original span, hidden characters included; a value inside a decoded run takes the whole run. A typed
prompt keeps its decisions.

Adapted from a public fork of maisecrets (Apache-2.0, see NOTICE).

Run: python3 -m unittest tests.test_tool_channel_normaliser -v
Every value is built at run time from parts, so no literal sits in the tree and the tree scan stays clean.
"""
from __future__ import annotations

import base64
import gzip
import json
import os
import random
import string
import sys
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect, normalise  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402

RNG = random.Random(4)
TOKEN = "gh" + "p_" + "".join(RNG.choice(string.ascii_letters + string.digits) for _ in range(36))
PASSWORD = "Qz8" + "".join(RNG.choice(string.ascii_letters + string.digits) for _ in range(13))
ZW = "​"
ESC = "\x1b"


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def spans(text: str, channel: str = "tool") -> list[tuple[str, str]]:
    return [(m.type, text[m.start:m.end]) for m in detect.scan(text, channel=channel)]


class DisguiseTests(unittest.TestCase):
    def test_each_disguise_hides_a_token_from_the_raw_scan_but_not_from_the_tool_channel(self):
        cases = {
            "zero-width": TOKEN[:10] + ZW + TOKEN[10:],
            "ansi": TOKEN[:10] + ESC + "[31m" + TOKEN[10:] + ESC + "[0m",
            "entity": "".join("&#%d;" % ord(c) if i < 4 else c for i, c in enumerate(TOKEN)),
            "fullwidth": "".join(chr(ord(c) + 0xFEE0) for c in TOKEN),
            "hex": TOKEN.encode().hex(),
            "zero-width as an entity": TOKEN[:12] + "&#8203;" + TOKEN[12:],
            "soft hyphen as an entity": TOKEN[:12] + "&shy;" + TOKEN[12:],
            "ansi as an entity": TOKEN[:12] + "&#27;[1m" + TOKEN[12:],
        }
        for name, disguised in cases.items():
            with self.subTest(name=name):
                text = f"token {disguised} end"
                self.assertEqual(spans(text, "prompt"), [], "a typed prompt keeps its decision")
                got = spans(text)
                self.assertEqual(len(got), 1, got)
                self.assertEqual(got[0][0], "SECRET")
                # the span is the original text: the hidden characters go with the value
                self.assertTrue(got[0][1].startswith(disguised[:4]), name)
                self.assertNotIn(got[0][1], ("token", "end"))
                self.assertIn(got[0][1].rstrip(ESC + "[0m"), disguised)

    def test_a_value_in_a_base64_run_takes_the_whole_run(self):
        for name, plain in (("url", f"postgres://app:{PASSWORD}@db.example.com/app"),
                            ("label", f"password={PASSWORD}\nuser=app\n")):
            with self.subTest(name=name):
                run = b64(plain)
                text = f"data:\n  config: {run}\n"
                self.assertEqual(spans(text, "prompt"), [])
                self.assertEqual(spans(text), [("SECRET", run)])

    def test_gzip_inside_base64_is_opened(self):
        run = base64.b64encode(gzip.compress(f"password={PASSWORD}\n".encode())).decode()
        self.assertEqual(spans(f"blob: {run}"), [("SECRET", run)])

    def test_a_disguised_value_far_down_a_long_output_is_found(self):
        lines = [f"10:00:{i % 60:02d} INFO request {i} ok" for i in range(2000)]
        lines[1500] = f"10:25:00 INFO token {TOKEN[:12]}{ZW}{TOKEN[12:]}"
        got = spans("\n".join(lines))
        self.assertEqual([t for t, _ in got], ["SECRET"])

    def test_a_context_word_lines_away_still_counts_for_a_disguised_value(self):
        # a card number needs a card word within 80 characters; the word stands two short lines above (Gate A)
        body = "4929" + "".join(RNG.choice(string.digits) for _ in range(11))
        total = 0
        for i, ch in enumerate(reversed(body)):
            d = int(ch)
            if i % 2 == 0:
                d = d * 2 - 9 if d * 2 > 9 else d * 2
            total += d
        card = body + str((10 - total % 10) % 10)
        grouped = " ".join(card[i:i + 4] for i in range(0, 16, 4))
        disguised = grouped[:6] + ESC + "[31m" + grouped[6:] + ESC + "[0m"
        text = "card\nx\n" + disguised + "\n"
        self.assertEqual(spans("card\nx\n" + grouped + "\n"), [("CARD", grouped)], "the raw text")
        self.assertEqual([t for t, _ in spans(text)], ["CARD"])
        # a line that held only ANSI codes pushed the word out of reach of the raw scan (Gate A, round 2)
        for gap in ("card\n" + (ESC + "[31m") * 20 + "\n", "card " + (ESC + "[31m") * 20 + "\n"):
            with self.subTest(gap=len(gap)):
                self.assertEqual([t for t, _ in spans(gap + grouped + "\n")], ["CARD"])

    def test_a_rule_that_reads_lines_back_still_sees_its_label(self):
        # an AWS secret may follow its key id four lines of up to 400 characters later (Gate A, round 3)
        key_id = "AK" + "IA" + "".join(RNG.choice(string.ascii_uppercase + "234567") for _ in range(16))
        secret = "".join(RNG.choice(string.ascii_letters + string.digits + "/+") for _ in range(40))
        gap = ("x" * 380 + "\n") * 3   # longer than the old 512 characters of context, within the rule's reach
        plain = key_id + "\n" + gap + secret + "\n"
        disguised = key_id + "\n" + gap + secret[:20] + ZW + secret[20:] + "\n"
        want = [k for k, _ in spans(plain)]
        self.assertEqual(len(want), 2, want)
        self.assertEqual([k for k, _ in spans(disguised)], want)

    def test_text_without_a_value_stays_text(self):
        cases = {
            "encoded prose": "note: " + b64("the retry timeout of the client is 200 ms, see the docs"),
            "html": "<p>Tom &amp; Jerry &quot;quoted&quot; caf&eacute; &#169; 2026</p>\n" * 20,
            "coloured test run": (ESC + "[32mPASSED" + ESC + "[0m tests/test_auth.py::test_token_refresh\n") * 30,
            "zero-width prose": f"Bitte{ZW} lies{ZW} die Doku zum Retry.",
            "hex of prose": "payload " + "a short note about the retry timeout".encode().hex(),
            "fullwidth word": "".join(chr(ord(c) + 0xFEE0) for c in "Note: test only"),
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertEqual(spans(text), [])

    def test_the_raw_hits_keep_their_spans(self):
        text = f"a {TOKEN} b {TOKEN[:10]}{ZW}{TOKEN[10:]} c"
        got = detect.scan(text, channel="tool")
        self.assertEqual([(m.start, m.end) for m in got],
                         [(2, 2 + len(TOKEN)), (5 + len(TOKEN), 5 + 2 * len(TOKEN) + 1)])


    def test_a_base64_service_account_key_right_after_key_equals_is_decoded_and_masked(self):
        """#113: an unquoted .env line KEY=<base64 of a service-account JSON> stayed in clear text. The run after
        `KEY=` never started (the "=" before it was refused), so the JSON was never decoded; generic-api-key took
        the value only by chance: its stop words match a long base64 run (21 of 40 seeds of this shape, 29 of 39
        generated RSA keys). With seed 101 the old pattern leaves every form below in clear text."""
        sa = service_account_json(random.Random(101))
        value = b64(sa)
        self.assertGreater(len(value), 3000, "the real shape: more than 3000 base64 characters")
        for prefix in ("KEY=", "KEY:=", "export KEY=", "GCP_KMS_CREDENTIALS=", "X="):
            with self.subTest(prefix=prefix):
                text = prefix + value + "\n"
                self.assertIn('"service_account"', normalise.normalise(text, ("decode",)).text,
                              "the run after the = is decoded")
                got = spans(text)
                self.assertEqual([t for t, v in got], ["SECRET"], [t for t, v in got])
                self.assertEqual(got[0][1], value, "the whole run is masked")

    def test_a_base64_key_after_many_env_tokens_is_still_decoded(self):
        """#113: each KEY=<token> line of an .env file is a run now. A token decodes to bytes that are no text; it must
        not spend the budget, or the base64 key after 64 such lines stays encoded."""
        value = b64(service_account_json(random.Random(101)))
        r = random.Random(7)
        alphabet = string.ascii_letters + string.digits
        tokens = [f"SVC_{i}_TOKEN=" + "".join(r.choice(alphabet) for _ in range(40))
                  for i in range(normalise.MAX_CANDIDATES + 6)]
        text = "\n".join(tokens + ["GCP_KMS_CREDENTIALS=" + value]) + "\n"
        self.assertIn('"service_account"', normalise.normalise(text, ("decode",)).text)
        self.assertIn(("SECRET", value), spans(text))

    def test_a_disguised_label_before_base64_keeps_its_mask(self):
        """#113, Gate B: in colour, with a zero-width character or with an entity for "=", only the cleaned copy shows
        AUTH=<base64>. The decode stage replaces the run there with its text, and the rule that took the encoding no
        longer matches. A copy without the decode stage keeps the value masked."""
        value = b64(f"svc-user:{PASSWORD}")
        forms = {"ansi": "AUTH=" + ESC + "[0m" + value + ESC + "[0m\n", "zero-width": "AUTH=" + ZW + value + "\n",
                 "entity": "AUTH&#61;" + value + "\n"}
        for name, text in forms.items():
            with self.subTest(form=name):
                a = text.index(value)
                covered = set()
                for f in detect.scan(text, channel="tool"):
                    covered |= set(range(f.start, f.end))
                self.assertTrue(all(i in covered for i in range(a, a + len(value.rstrip("=")))), name)

    def test_an_ordinary_key_equals_line_gets_no_new_finding(self):
        """The run after `KEY=` decodes only what is base64 of text; ordinary values stay text (#113)."""
        values = ("true", "8080", "production", "https://example.com/api/v1/items", "/var/lib/app/data",
                  "Europe/Berlin", "com_example_feature_flag_enabled", "0123456789abcdef0123456789abcdef",
                  "550e8400-e29b-41d4-a716-446655440000", b64("hello world, this is a plain sentence"))
        for v in values:
            for form in ("APP_SETTING={v}", "export APP_SETTING={v}", "APP_SETTING:={v}"):
                with self.subTest(form=form, value=v):
                    self.assertEqual(spans(form.format(v=v)), [])


def service_account_json(r: random.Random) -> str:
    """A service-account key file of the real key set, with a generated PKCS#8 body of a 2048-bit RSA key's size."""
    dashes, kind = "-" * 5, "PRIVATE KEY"
    body = base64.b64encode(b"\x30\x82\x04\xbc" + bytes(r.randrange(256) for _ in range(1212))).decode()
    pem = "".join([dashes, "BEGIN ", kind, dashes, "\n", "\n".join(body[i:i + 64] for i in range(0, len(body), 64)),
                   "\n", dashes, "END ", kind, dashes, "\n"])
    project = "test-project-" + "".join(r.choice(string.digits) for _ in range(6))
    email = f"svc-test@{project}.iam.gserviceaccount.com"
    fields = {"type": "service" + "_account", "project_id": project,
              "private_key_id": "".join(r.choice("0123456789abcdef") for _ in range(40)), "private" + "_key": pem,
              "client_email": email, "client_id": "".join(r.choice(string.digits) for _ in range(21)),
              "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": "https://oauth2.googleapis.com/token",
              "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
              "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/" + email.replace("@", "%40")}
    import json
    return json.dumps(fields, indent=2) + "\n"


class RecordGzipPoolTests(unittest.TestCase):
    """#116: a record scan (leaves.findings_by_leaf) decodes each record with its own Budget, so a gzip run in base64
    expanded to MAX_DECODED in each record (100 records of 140 characters: 5.5 s of CPU, KEY=<run>: 10.4 s). The gzip
    output above GZIP_OWN per encoded character now comes from one pool per call; plain base64 shares nothing."""

    BOMB = base64.b64encode(gzip.compress(b"a" * 70000)).decode()

    def setUp(self):
        from maisecrets.detection import Active, Detector
        self.detector = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="pool test"))

    def _inflated(self, obj) -> tuple:
        """The bytes every gzip inflate of one record scan made (also those of a broken stream or a refused output),
        the number of inflates, and the findings."""
        got = []
        real = normalise._inflate

        def spy(*a):
            out = real(*a)
            got.append(out[1])
            return out
        with mock.patch.object(normalise, "_inflate", spy):
            found = leaves.findings_by_leaf(self.detector, obj, channel="tool")
        return sum(got), len(got), found

    def test_a_record_scan_inflates_its_gzip_runs_from_one_pool(self):
        alone, _n, _f = self._inflated({"f": self.BOMB})
        self.assertGreaterEqual(alone, 60000, "premise: one text inflates the run to its own MAX_DECODED")
        for form in ("{}", "KEY={}", "KEY=" + ESC + "[0m{}" + ESC + "[0m"):
            with self.subTest(form=form):
                obj = [{"f": form.format(self.BOMB)} for _ in range(100)]
                total, calls, _found = self._inflated(obj)
                # once per record: the second copy of a coloured line (decodes) does not inflate the run again
                self.assertEqual(calls, 100, "premise: each record opens its run once")
                chars = sum(len(r["f"]) for r in obj)
                self.assertLessEqual(total, 65_536 + 4 * chars, "the stated bound, in numbers")
        with normalise.one_gzip_pool():   # a nested pool: the outer one holds
            with normalise.one_gzip_pool():
                normalise.normalise(self.BOMB + " " + self.BOMB, ("decode",))
            self.assertLess(len(normalise.normalise(self.BOMB, ("decode",)).text), 10_000,
                            "the inner pool did not refill the outer one")

    def test_a_run_whose_output_is_refused_does_not_inflate(self):
        """63 text runs take the candidates of a record; the gzip run then takes the last for its bytes, and the take
        of its output would refuse it. The inflate must not run, or each record inflates without paying the pool. The
        count is zlib's own output, not the charge the code reports."""
        texts = " ".join([b64("abcdefghijklmnopqr")] * (normalise.MAX_CANDIDATES - 1))
        cases = {"refused": [{"f": texts + " " + self.BOMB} for _ in range(100)],
                 "plain": [{"f": self.BOMB} for _ in range(100)]}
        real = normalise.zlib.decompressobj
        for name, obj in cases.items():
            made = []

            class Counted:
                def __init__(self, *a):
                    self._d = real(*a)

                def decompress(self, *a):
                    got = self._d.decompress(*a)
                    made.append(len(got))
                    return got

                def __getattr__(self, attr):
                    return getattr(self._d, attr)
            with self.subTest(case=name), mock.patch.object(normalise.zlib, "decompressobj", Counted):
                leaves.findings_by_leaf(self.detector, obj, channel="tool")
                if name == "plain":
                    self.assertGreater(sum(made), 60_000, "premise: the counter sees the inflate")
                self.assertLessEqual(sum(made), 65_536 + 4 * sum(len(r["f"]) for r in obj))

    def test_an_earlier_gzip_string_of_a_tool_result_hides_no_later_gzip_key_in_the_hook(self):
        """The result hook scans each string with its own budget and no shared pool (Gate B, round 2): a pool there let
        one ordinary gzip blob of 332 characters hide a compressed token in a later string of the same result. The
        hook cost of many gzip strings is #119."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 7) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gzip.compress((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gzip.compress(b"0" * 76000)).decode()
        self.assertGreater(len(log) // len(key), normalise.GZIP_OWN, "premise: the log compresses more than 4:1")
        payload = {"session_id": "s-gzip-hook", "hook_event_name": "PostToolUse", "tool_name": "mcp__x__list",
                   "tool_use_id": "t-gzip-hook", "tool_input": {}, "tool_response": {"items": [blob, key]}}
        out = json.dumps(hooks.post_tool(payload))
        self.assertIn("updatedToolOutput", out, "the key string is masked")
        self.assertNotIn(key[:40], out)

    def test_a_gzip_run_with_a_broken_trailer_pays_the_pool(self):
        """zlib checks the trailer after the inflate: a run whose check fails did the work and must pay for it, or each
        record inflates up to MAX_DECODED again (#116, Gate A)."""
        raw = bytearray(gzip.compress(b"a" * 60000))
        raw[-8] ^= 0xFF   # the CRC-32 of the trailer
        run = base64.b64encode(bytes(raw)).decode()
        self.assertIsNone(normalise.decode_run(run), "premise: the broken run decodes to nothing")
        with normalise.one_gzip_pool():
            normalise.normalise(run, ("decode",))
            left = normalise._POOL.get()[0]
        self.assertLessEqual(left, normalise.MAX_DECODED - (60000 - normalise.GZIP_OWN * len(run)))
        broken = base64.b64encode(bytes(gzip.compress(b"x")[:10]) + b"\xff" * 22).decode()   # breaks in its first block
        with normalise.one_gzip_pool():
            normalise.normalise(broken, ("decode",))
            self.assertGreaterEqual(normalise._POOL.get()[0], normalise.MAX_DECODED - (normalise._PIECE + 1) * 1032,
                                    "a stream that breaks at once pays one piece, not the whole pool")

    def test_a_record_that_empties_the_pool_keeps_no_key_of_a_later_record_from_being_decoded(self):
        """An attacker who writes the first records spends the whole pool. A key in a later record is still decoded:
        plain base64 takes nothing from the pool, and a gzip key inflates to less than GZIP_OWN per encoded
        character."""
        sa = service_account_json(random.Random(101))
        plain = b64(sa)
        zipped = base64.b64encode(gzip.compress(sa.encode())).decode()
        bombs = [{"f": "KEY=" + self.BOMB} for _ in range(20)]
        with normalise.one_gzip_pool():   # the outer pool holds, so the test can read it after the bombs
            leaves.findings_by_leaf(self.detector, bombs, channel="tool")
            self.assertLess(normalise._POOL.get()[0], 100, "premise: the bombs spend the pool")
            # the decode itself: a rule can take the encoded run by chance (generic-api-key, #113), and the bytes of
            # gzip.compress differ between zlib builds, so the mask alone does not show that the run was decoded
            for run in (zipped, plain):
                self.assertIn('"service_account"', normalise.normalise("GCP_KMS_CREDENTIALS=" + run, ("decode",)).text)
            found = leaves.findings_by_leaf(
                self.detector, [{"env": "GCP_KMS_CREDENTIALS=" + zipped}, {"env": "GCP_KMS_CREDENTIALS=" + plain}],
                channel="tool")
        masked = {leaf.value[m.start:m.end] for leaf, m in found if leaf is not None and m.type == "SECRET"}
        self.assertIn(zipped, masked, "the gzip key after a spent pool")
        self.assertIn(plain, masked, "the base64 key after a spent pool")


class GzipMembersTests(unittest.TestCase):
    """#214: a base64 run of several gzip members (cat a.gz b.gz, BGZF blocks). Only the first member is inflated, as
    before; anything after it that starts like a gzip member counts as a cut, so the result hook withholds the text
    (#119), never passes it in part. Inflating each member was tried and refused (Gate A, codex): a binary later
    member hid a value of the first, and a broken later member inflated without paying the pool."""

    TOKEN = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 23) % 36] for i in range(36))

    def _cuts(self, raw: bytes, size: int = 1_048_576) -> int:
        with normalise.one_gzip_pool(size):
            normalise.normalise("K=" + base64.b64encode(raw).decode(), ("decode",))
            return normalise.pool_cuts()

    def test_a_further_member_is_a_cut_also_far_below_the_cap(self):
        raw = gzip.compress(b"first member\n") + gzip.compress(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        self.assertEqual(self._cuts(raw), 1)
        self.assertEqual(self._cuts(gzip.compress(b"one member\n")), 0, "premise: one member is no cut")
        self.assertEqual(self._cuts(gzip.compress(b"one member\n") + b"trailing junk"), 1,
                         "bytes after the member that no inflate reads (Gate B)")
        self.assertEqual(self._cuts(gzip.compress(b"one\n") + b"\x1f\x8b" + b"\x00" * 30), 1, "a broken member too")

    def test_the_result_hook_withholds_a_text_whose_value_is_in_a_later_member(self):
        from maisecrets import hooks
        raw = gzip.compress(b"first member\n") + gzip.compress(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        run = base64.b64encode(raw).decode()
        out = hooks.post_tool({"session_id": "s-members", "hook_event_name": "PostToolUse", "tool_name": "mcp__x__list",
                               "tool_use_id": "t-members", "tool_input": {}, "tool_response": {"items": ["K=" + run]}})
        self.assertEqual(out["hookSpecificOutput"]["updatedToolOutput"]["items"], [hooks.GZIP_HELD])

    def test_zero_padding_between_members_hides_no_member(self):
        # Gate A (codex) round 2: gzip readers skip zero bytes between members
        second = gzip.compress(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        for pad in (b"\x00", b"\x00" * 10):
            with self.subTest(len(pad)):
                self.assertEqual(self._cuts(gzip.compress(b"first\n") + pad + second), 1)
        self.assertEqual(self._cuts(gzip.compress(b"first\n") + b"\x00" * 10), 0, "padding alone")
        self.assertEqual(self._cuts(gzip.compress(b"first\n") + b"\x00\x00junk"), 1, "padding and junk")

    def test_a_plain_value_after_the_member_is_a_cut(self):
        # Gate B (Opus): a gzip prefix of about 20 bytes hid a value that `base64 -d` shows in clear
        raw = gzip.compress(b"hello") + f"\nGITHUB_TOKEN={self.TOKEN}\n".encode()
        self.assertEqual(self._cuts(raw), 1)

    def test_a_gzip_run_past_the_texts_candidates_is_a_cut(self):
        # Gate B (Opus): after 63 other runs no candidate is left and the gzip run was skipped with no cut
        runs = " ".join(base64.b64encode(f"plain text number {i:02d} of the list".encode()).decode() for i in range(63))
        zipped = base64.b64encode(gzip.compress(f"GITHUB_TOKEN={self.TOKEN}\n".encode())).decode()
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise(runs + " K=" + zipped, ("decode",))
            self.assertEqual(normalise.pool_cuts(), 1)

    def test_a_first_member_past_the_texts_own_limit_is_a_cut(self):
        # Gate A (codex) round 2: the text's own limit ended the inflate with a fresh pool; the second member was
        # never seen. Any inflate a limit ends is a cut now
        raw = gzip.compress(b"a" * 70000) + gzip.compress(f"GITHUB_TOKEN={self.TOKEN}\n".encode())
        self.assertEqual(self._cuts(raw), 1)
        self.assertEqual(self._cuts(gzip.compress(b"a" * 70000)), 1, "one member past the limit too")
        self.assertEqual(self._cuts(gzip.compress(b"a" * 60000)), 0, "premise: under the limit no cut")

    def test_a_value_in_the_first_member_is_found_whatever_follows(self):
        # Gate A (codex) H1: a binary second member hid the value when the members were joined
        raw = gzip.compress(f"GITHUB_TOKEN={self.TOKEN}\n".encode()) + gzip.compress(b"\xff\xfe")
        run = base64.b64encode(raw).decode()
        self.assertIn(self.TOKEN, normalise.normalise("K=" + run, ("decode",)).text)
        self.assertTrue(any(m.type == "SECRET" for m in detect.scan("K=" + run, channel="tool")))


class ResultGzipPoolTests(unittest.TestCase):
    """#119: the result hook scans each string of a tool result inside one gzip pool of hooks.GZIP_POOL bytes. While
    it lasts each string decodes as alone; a string whose gzip the spent pool cuts short is withheld, never read in
    part (the fail-open case of #116 Gate B round 2). A string whose gzip is more than its own limit (MAX_DECODED) is
    withheld too (Gate A of #214), so the bombs here stay under it."""

    BOMB = base64.b64encode(gzip.compress(b"a" * 60000)).decode()

    @staticmethod
    def _payload(items: list) -> dict:
        return {"session_id": "s-gzip-pool", "hook_event_name": "PostToolUse", "tool_name": "mcp__x__list",
                "tool_use_id": "t-gzip-pool", "tool_input": {}, "tool_response": {"items": items}}

    @staticmethod
    def _items(out: dict) -> list:
        return out["hookSpecificOutput"]["updatedToolOutput"]["items"]

    def test_many_gzip_bombs_cost_one_pool_and_the_strings_past_it_are_withheld(self):
        from maisecrets import hooks
        items = ["KEY=" + self.BOMB for _ in range(100)]
        inflated = []
        real = normalise._inflate

        def spy(*a):
            got = real(*a)
            inflated.append(got[1])
            return got
        with mock.patch.object(normalise, "_inflate", spy):
            out = hooks.post_tool(self._payload(items))
        self.assertLessEqual(sum(inflated), hooks.GZIP_POOL + normalise.GZIP_OWN * len(self.BOMB) * 100,
                             "the whole result inflates one pool and each run's own part")
        held = [s for s in self._items(out) if s == hooks.GZIP_HELD]
        self.assertGreater(len(held), 50, "the strings past the pool are withheld")
        self.assertLess(len(held), 100, "the strings inside the pool are read as before")

    def test_a_key_after_a_spent_pool_is_withheld_not_shown(self):
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 11) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gzip.compress((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gzip.compress(b"0" * 76000)).decode()
        self.assertGreater(len(log) // len(key), normalise.GZIP_OWN, "premise: the log compresses more than 4:1")
        out = hooks.post_tool(self._payload([blob] * 18 + [key]))   # 18 x 64 KB: more than 1 MB, less than 2 MB
        self.assertEqual(self._items(out)[-1], hooks.GZIP_HELD)
        self.assertNotIn(key[:40], json.dumps(out))

    def test_a_key_after_gzip_inside_the_pool_is_masked(self):
        """Eight blobs of 64 KB (512 KB) stay inside the pool of 1 MB: the key after them is decoded and masked, not
        withheld (a pool of 64 KB, the record scan's, would withhold it)."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 13) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gzip.compress((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gzip.compress(b"0" * 76000)).decode()
        out = hooks.post_tool(self._payload([blob] * 8 + [key]))
        last = self._items(out)[-1]
        self.assertNotEqual(last, hooks.GZIP_HELD)
        self.assertNotEqual(last, key, "the key string is masked")
        self.assertNotIn(key[:40], json.dumps(out))

    def test_the_pool_closes_on_an_error_inside_it(self):
        """Gate A M1: the pool of a result ends with the hook call, also when a step inside it raises."""
        from maisecrets import hooks, remote_layer
        with mock.patch.object(remote_layer, "note_result", side_effect=RuntimeError("inside")):
            with self.assertRaises(RuntimeError):
                hooks.post_tool(self._payload(["x"]))
        self.assertIsNone(normalise._POOL.get())

    def test_a_gzip_run_that_ends_at_the_cap_is_no_cut(self):
        """Gate A M2: a stream whose whole output fits its cap exactly is read whole and counts no cut; one byte more
        is a cut."""
        def run_of(n: int) -> str:
            return base64.b64encode(gzip.compress(b"a" * n, mtime=0)).decode()
        n = next(n for n in range(64, 4096) if normalise.GZIP_OWN * len(run_of(n)) == n)
        for size, cuts in ((n, 0), (n + 1, 1)):
            with self.subTest(size=size), normalise.one_gzip_pool(0):
                run = run_of(size)
                normalise.normalise("K=" + run, ("decode",))
                if size == n + 1:
                    self.assertEqual(normalise.GZIP_OWN * len(run), n, "premise: the same cap")
                self.assertEqual(normalise.pool_cuts(), cuts)

    def test_codex_rollout_loses_the_gzip_of_a_withheld_text(self):
        """Gate A H1: Codex wrote the raw result into its rollout; the gzip run of a withheld text is scrubbed there."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 17) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gzip.compress((log + f"GITHUB_TOKEN={token}\n").encode())).decode()
        blob = base64.b64encode(gzip.compress(b"0" * 76000)).decode()
        payload = {**self._payload([blob] * 18 + [key]), "turn_id": "t1", "model": "m", "cwd": "/tmp",
                   "transcript_path": "/tmp/none.jsonl"}
        payload.pop("hook_event_name")
        with mock.patch.object(hooks, "_scrub_transcript") as now, \
                mock.patch.object(hooks, "_scrub_transcript_later") as later:
            out = hooks.post_tool(payload)
        self.assertEqual(out.get("decision"), "block", "premise: a Codex answer")
        self.assertIn(key, now.call_args.args[1])
        self.assertIn(key, later.call_args.args[1])

    def test_codex_rollout_loses_a_plain_value_beside_the_withheld_gzip(self):
        """Gate B H1: the rules read a withheld text only in part, so its lines go from the rollout, not only its gzip
        run: a plain token beside the run went from it before the pool too."""
        from maisecrets import hooks
        token = "gh" + "p_" + "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(i * 19) % 36] for i in range(36))
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gzip.compress(log.encode())).decode()
        text = f"GITHUB_TOKEN={token}\n{key}\nok"
        blob = base64.b64encode(gzip.compress(b"0" * 76000)).decode()
        payload = {**self._payload([blob] * 18 + [text]), "turn_id": "t1", "model": "m", "cwd": "/tmp",
                   "transcript_path": "/tmp/none.jsonl"}
        payload.pop("hook_event_name")
        with mock.patch.object(hooks, "_scrub_transcript") as now, mock.patch.object(hooks, "_scrub_transcript_later"):
            hooks.post_tool(payload)
        scrubbed = now.call_args.args[1]
        self.assertIn(f"GITHUB_TOKEN={token}", scrubbed)
        self.assertIn(key, scrubbed)
        self.assertNotIn("ok", scrubbed, "a short line stays")

    def test_the_person_sees_that_a_text_was_withheld(self):
        from maisecrets import hooks
        blob = base64.b64encode(gzip.compress(b"0" * 76000)).decode()
        log = "".join(f"2026-11-29 10:{i % 60:02d}:00 INFO request served in 12 ms\n" for i in range(220))
        key = base64.b64encode(gzip.compress(log.encode())).decode()
        out = hooks.post_tool(self._payload([blob] * 18 + [key]))
        self.assertEqual(self._items(out)[-1], hooks.GZIP_HELD, "premise")
        self.assertIn("withheld", out.get("systemMessage", ""))

    def test_the_second_net_scrubs_the_lines_of_a_withheld_text(self):
        """Gate B M2: the mod's second net masks the client's own record of the result; a withheld text goes too."""
        from maisecrets import hooks, second_net
        line = "GITHUB_TOKEN=" + "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"
        with mock.patch.object(hooks, "_scrub_transcript_later") as later:
            second_net._scrub_later([line + "\nok", "x"], [hooks.GZIP_HELD, "x"], "S1", None)
        self.assertIn(line, later.call_args.args[1])

    def test_a_truncated_stream_is_a_cut(self):
        """A stream that ends early is the first line of base64 wrapped at 76 or 64 columns: the other lines hold the
        rest, which no inflate reads, so it is a cut (Gate B round 2 of #214; #119 took it for none)."""
        text = "".join(f"line {i} of the log\n" for i in range(200)) + "GITHUB_TOKEN=" + GzipMembersTests.TOKEN + "\n"
        wrapped = base64.encodebytes(gzip.compress(text.encode())).decode()          # 76 columns
        self.assertGreater(wrapped.count("\n"), 2, "premise: wrapped into several lines")
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise("K=" + wrapped, ("decode",))
            self.assertGreaterEqual(normalise.pool_cuts(), 1)
        run = base64.b64encode(gzip.compress(os.urandom(3000), mtime=0)).decode()[:76]
        with normalise.one_gzip_pool(1_048_576):
            normalise.normalise("K=" + run, ("decode",))
            self.assertEqual(normalise.pool_cuts(), 1)

    def test_every_gzip_run_past_a_bound_is_a_cut(self):
        """Gate B round 2 of #214: a gzip run after 64 other runs (the budget stops looking), one after a spent
        decoded budget and one over the length bound are cuts, not passed unread, in base64 and in hex. Gzip inside a
        decoded run is no cut (round 3: a Helm release secret, base64 of base64 gzip, would be withheld whole)."""
        zipped = base64.b64encode(gzip.compress(f"GITHUB_TOKEN={GzipMembersTests.TOKEN}\n".encode())).decode()

        def cuts(text: str) -> int:
            with normalise.one_gzip_pool(1_048_576):
                normalise.normalise(text, ("decode",))
                return normalise.pool_cuts()
        for n in (63, 64, 100):
            with self.subTest(runs=n):
                runs = " ".join(base64.b64encode(f"plain text number {i:03d} of a list".encode()).decode()
                                for i in range(n))
                self.assertEqual(cuts(runs + " K=" + zipped), 1)
        # the decoded budget is left with less than the gzip run's own bytes: the run is refused before it inflates
        texts = " ".join(base64.b64encode(("x" * 11990 + f"{i:010d}").encode()).decode() for i in range(5))
        raw = base64.b64encode(gzip.compress(os.urandom(7000), mtime=0)).decode()
        self.assertEqual(cuts(texts + " K=" + raw), 1)
        big = base64.b64encode(gzip.compress(os.urandom(13000), mtime=0)).decode()
        self.assertGreater(len(big), normalise.MAX_RUN, "premise: over the length bound")
        self.assertEqual(cuts("K=" + big), 1)
        # hex, lower and upper case (Gate B round 3, M4)
        hexed = gzip.compress(f"GITHUB_TOKEN={GzipMembersTests.TOKEN}\n".encode()).hex()
        for h in (hexed, hexed.upper()):
            with self.subTest(hex=h[:4]):
                runs = " ".join(base64.b64encode(f"plain text number {i:03d} of a list".encode()).decode()
                                for i in range(70))
                self.assertEqual(cuts(runs + " K=" + h), 1)
        bighex = gzip.compress(os.urandom(9000), mtime=0).hex()
        self.assertGreater(len(bighex), normalise.MAX_RUN, "premise: over the length bound")
        self.assertEqual(cuts("K=" + bighex), 1)
        self.assertEqual(cuts("K=" + bighex.upper()), 1)
        inner = base64.b64encode(("data=" + zipped).encode()).decode()
        self.assertEqual(cuts("K=" + inner), 0, "gzip inside a decoded run: no cut, as before (documented)")
        self.assertEqual(cuts("K=" + zipped), 0, "premise: a lone gzip run is read in full")

    def test_a_result_inside_the_pool_is_unchanged(self):
        from maisecrets import hooks
        small = base64.b64encode(gzip.compress(b"plain log line without a value\n" * 40)).decode()
        self.assertEqual(hooks.post_tool(self._payload([small, "x"])), {})


class NormaliseTests(unittest.TestCase):
    def test_a_run_starts_after_one_equals_that_follows_a_name(self):
        """#113: KEY=<run> and KEY:=<run> start a run. The padding at a run's end, a run after "==", a run after an
        "=" at the text start and a run after "+=" or "/=" stay as before. Two runs joined by one "=" now decode the
        second run: the first is a name to the pattern, as in KEY=<run>."""
        body = base64.b64encode(bytes(range(42))).decode()
        padded = base64.b64encode(bytes(range(40))).decode()
        self.assertTrue(padded.endswith("=="))

        def runs(text):
            return [m.group(0) for m in normalise.RUN_RE.finditer(text)]
        self.assertEqual(runs("KEY=" + body), [body])
        self.assertEqual(runs("KEY:=" + body), [body])
        self.assertEqual(runs("export KEY=" + body + "\nNEXT=1"), [body])
        self.assertEqual(runs(padded), [padded], "the padding stays part of the run")
        self.assertEqual(runs("KEY=" + padded + " x"), [padded])
        self.assertEqual(runs(body + "=" + body), [body])
        for text in ("X==" + body, "=" + body, "==" + body, "a+=" + body, "/=" + body, "-=" + body):
            with self.subTest(text=text[:4]):
                self.assertEqual(runs(text), [])

    def test_a_run_of_no_text_gives_back_its_budget_and_a_gzip_run_keeps_its_charge(self):
        """#113: base64 bytes that are no text give back the candidate and the bytes they took. A gzip run keeps both,
        also when its inflate is refused, so the gzip work stays bounded."""
        r = random.Random(17)
        noise = base64.b64encode(b"\x00\xff" + bytes(r.randrange(256) for _ in range(4000))).decode()
        budget = normalise.Budget()
        self.assertIsNone(normalise.decode_run(noise, budget=budget))
        self.assertEqual((budget.candidates, budget.decoded), (normalise.MAX_CANDIDATES, normalise.MAX_DECODED))
        # more bytes of noise than MAX_DECODED, then a text run: the text run is still decoded
        runs = [base64.b64encode(bytes(r.randrange(256) for _ in range(4000))).decode() for _ in range(20)]
        out = normalise.normalise(" ".join(runs + [b64(f"password={PASSWORD}")]), ("decode",)).text
        self.assertIn(f"password={PASSWORD}", out)
        bomb = base64.b64encode(gzip.compress(bytes(r.randrange(256) for _ in range(2000)))).decode()
        budget = normalise.Budget()
        self.assertIsNone(normalise.decode_run(bomb, budget=budget))
        self.assertLess(budget.candidates, normalise.MAX_CANDIDATES, "a gzip run keeps its charge")
        budget.candidates = 1   # the run takes the last candidate, so the inflate is refused
        self.assertIsNone(normalise.decode_run(bomb, budget=budget))
        self.assertEqual(budget.candidates, 0, "a refused inflate gives nothing back")

    def test_an_unchanged_text_is_the_same_object(self):
        text = "plain ascii text with no disguise"
        self.assertIs(normalise.normalise(text).text, text)

    def test_the_map_leads_back_to_the_original_range(self):
        text = "ab" + ESC + "[1mcd" + ZW + "ef &amp; g"
        n = normalise.normalise(text)
        self.assertEqual(n.text, "abcdef & g")
        a = n.text.index("cd")
        self.assertEqual(text[slice(*n.span(a, a + 4))], "cd" + ZW + "ef")
        amp = n.text.index("&")
        self.assertEqual(text[slice(*n.span(amp, amp + 1))], "&amp;")

    def test_the_decode_stage_is_bounded(self):
        big = "x " * (normalise.MAX_TEXT // 2 + 1) + b64(f"password={PASSWORD}")
        self.assertIs(normalise.normalise(big, ("decode",)).text, big)
        coloured = ESC + "[1m" + big   # every stage stops at MAX_TEXT: a second scan of 1 MB costs seconds
        self.assertIs(normalise.normalise(coloured).text, coloured)
        long_run = b64("a" * (normalise.MAX_RUN))
        self.assertIsNone(normalise.decode_run(long_run))
        self.assertIsNone(normalise.decode_run(b64("short")))
        mixed = "abcdefghij+/klmnopqrstuv-_wxyz0123"
        self.assertIsNone(normalise.decode_run(mixed), "two alphabets mixed is no encoding")

    def test_the_decode_budget_stops_at_its_candidates_and_bytes(self):
        runs = [b64(f"note number {i:03d} of the retry docs") for i in range(normalise.MAX_CANDIDATES + 5)]
        out = normalise.normalise("\n".join(runs), ("decode",)).text.split("\n")
        decoded = sum(1 for line in out if line.startswith("note number"))
        self.assertEqual(decoded, normalise.MAX_CANDIDATES)
        chunk = "w" * 3000
        big = [b64(chunk + str(i)) for i in range(normalise.MAX_DECODED // 3000 + 5)]
        out = normalise.normalise("\n".join(big), ("decode",)).text.split("\n")
        self.assertLessEqual(sum(len(line) for line in out if line.startswith("w")), normalise.MAX_DECODED)
        self.assertTrue(any(not line.startswith("w") for line in out), "the bytes budget ends the decoding")

    def test_a_busy_machine_decodes_the_same(self):
        """The copy must not depend on time. Under load, a time slice of 20 ms ran out before a run was decoded, and
        a base64 key in quoted lines kept only its first line masked (1 of 503,860 fingerprint lines, 2026-10-15).
        A clock that jumps one second per reading stands for a process that the machine sets aside."""
        r = random.Random(41)
        dashes, kind = "-" * 5, "RSA PRIVATE KEY"
        body = base64.b64encode(b"\x30\x82" + bytes(r.randrange(256) for _ in range(1190))).decode()
        pem = "".join([dashes, "BEGIN ", kind, dashes, "\n", "\n".join(body[i:i + 64] for i in range(0, len(body), 64)),
                       "\n", dashes, "END ", kind, dashes, "\n"])
        key = b64(pem)
        quoted = "KEY = (\n" + "".join(f'    "{key[i:i + 64]}"\n' for i in range(0, len(key), 64)) + ")\n"
        texts = {
            "base64 key in quoted lines": quoted,
            "base64 config": f"data:\n  config: {b64(f'password={PASSWORD}')}\n",
            "gzip in base64": "blob: " + base64.b64encode(gzip.compress(f"password={PASSWORD}\n".encode())).decode(),
            "hex token": f"token {TOKEN.encode().hex()} end",
        }
        calm = {name: spans(text) for name, text in texts.items()}
        clock = [0.0]

        def jumping():
            clock[0] += 1.0
            return clock[0]
        with mock.patch("time.perf_counter", jumping), mock.patch("time.monotonic", jumping), \
                mock.patch("time.time", jumping):
            busy = {name: spans(text) for name, text in texts.items()}
        for name in texts:
            with self.subTest(name=name):
                self.assertTrue(calm[name], "the calm scan finds the value")
                self.assertEqual(busy[name], calm[name])
        self.assertEqual([t for t, v in calm["base64 key in quoted lines"]], ["SECRET"])
        self.assertGreater(len(calm["base64 key in quoted lines"][0][1]), 2000, "the whole key, not its first line")

    def test_an_unknown_stage_is_refused(self):
        with self.assertRaises(ValueError):
            normalise.normalise("x", ("unwrap",))


if __name__ == "__main__":
    unittest.main()
