"""#282: after an Authorization or Proxy-Authorization label, the scheme words Token (Django REST framework, several
SaaS APIs) and OAuth (Transifex and other providers whose token_type is "OAuth") read in any case as Bearer and Basic
do: auth-scheme-any-case masks the value after them with the same value class, minimum length and filter. Digest
carries a list of key=value pairs (RFC 7616); auth-scheme-digest-response (digest_auth.py) masks the response
parameter of the list and reads no lone value after the word. With no label, all of these words are prose. The label
also counts with an HTTP_ prefix and as a quoted name before a comma (a header pair, a HAR or Postman entry). No
character that next masks after Bearer or Basic is lost (NoLossTests, tests/data/auth_282_next.json)."""
from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import detect, hooks  # noqa: E402
from maisecrets.detection import late_rules, leaves, remote  # noqa: E402
import _auth_282_corpus  # noqa: E402
import _auth_scheme_corpus  # noqa: E402
from _hygiene import CLAUDE  # noqa: E402

RULE = "auth-scheme-any-case"
DIGEST_RULE = "auth-scheme-digest-response"
# synthetic, self-naming values, built from parts (scan_tree)
VALUE = "tok" + "entest" + "9f3a7c1e5b" * 3
OAUTH_VALUE = "1/" + "oauthtest" + "7c1e5b9f3a" * 3
WORDS = ("Token", "token", "TOKEN", "tOkEn", "OAuth", "oauth", "OAUTH")
HEADERS = ("Authorization: {s} {t}", "Authorization: {s} {t}\nnext line", "Authorization: '{s} {t}'",
           '{{"authorization": "{s} {t}"}}', '{{\\"authorization\\": \\"{s} {t}\\"}}', "Authorization:\t{s}\t{t}",
           "curl -H 'Authorization: {s} {t}' https://example.invalid/x", "> Authorization: {s} {t}",
           "Proxy-Authorization: {s} {t}", "headers['Authorization'] = '{s} {t}'", "{{'Authorization': '{s} {t}'}}",
           "AUTHORIZATION={s} {t}", "GET /x HTTP/1.1\\r\\nAuthorization: {s} {t}\\r\\n")
# a Digest credential (RFC 7616 3.4): response is the digest of the password, the nonce and the request
DIGEST_MD5 = "6629fae4" + "9393a053" + "97450978" + "507c4ef1"
DIGEST_SHA256 = "753927fa" * 8
DIGEST = ('{s} username="Mufasa", realm="http-auth@example.org", uri="/dir/index.html", algorithm=MD5, '
          'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, '
          'cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, response="{r}", '
          'opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"')


def spans(text: str, channel: str, **kw) -> list:
    return [(m.start, m.end, m.kind) for m in detect.findings(text, channel=channel, **kw)]


def covers(found, a: int, b: int) -> bool:
    """Whether the spans (start, end, ...) cover each character of [a, b), joined where they touch."""
    return any(x <= a and b <= y for x, y in _auth_282_corpus.runs(g[:2] for g in found))


def run_hook(event: str, payload: dict) -> dict:
    hooks._live_cache.clear()
    buf = io.StringIO()
    with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), redirect_stdout(buf):
        rc = hooks.main(["hook", event])
    assert rc == 0, rc
    return json.loads(buf.getvalue()) if buf.getvalue() else {}


class TokenAndOAuthSchemeTests(unittest.TestCase):

    def test_a_value_after_token_or_oauth_in_any_case_after_the_label_is_one_hit(self):
        for v in (VALUE, OAUTH_VALUE):
            for f in HEADERS:
                for s in WORDS:
                    text = f.format(s=s, t=v)
                    at = text.index(v)
                    for channel in ("tool", "prompt"):
                        with self.subTest(text=text, channel=channel):
                            got = spans(text, channel)
                            want = (at, at + len(v))
                            self.assertEqual([g[:2] for g in got], [want])
                            if got[0][2] != "curl-auth-header":   # curl -H: the rule of next takes it first
                                self.assertIn(got[0][2], (RULE, "label-prose-key"))

    def test_the_rule_itself_reads_token_and_oauth_in_any_case(self):
        # label-prose-key of next takes `Authorization: Token <value>` in a header line; the late rule alone must
        # read it too (the JSON value, the escaped JSON value, an assignment are no prose label)
        rule = [r for r in detect.rules() if r.id == RULE]
        for s in WORDS:
            for f in HEADERS:
                text = f.format(s=s, t=VALUE)
                at = text.index(VALUE)
                with self.subTest(text=text):
                    self.assertEqual([(m.start, m.end) for m in detect.scan(text, channel="tool", rule_list=rule)],
                                     [(at, at + len(VALUE))])

    def test_every_entry_point_reads_a_field_named_authorization(self):
        for s in WORDS:
            text = s + " " + VALUE
            at = text.index(VALUE)
            want = [(at, len(text))]
            for path in (("authorization",), ("headers", "Proxy-Authorization"), ("h", 0, "AUTHORIZATION")):
                f = [(0, len(text), path)]
                obj: object = text
                for part in reversed(path):
                    obj = [obj] if isinstance(part, int) else {part: obj}
                with self.subTest(text=text, path=path):
                    self.assertEqual([(m.start, m.end) for m in detect.scan(text, channel="tool", fields=f)], want)
                    self.assertEqual([(m.start, m.end) for m in detect.findings(text, channel="tool", fields=f)],
                                     want)
                    self.assertEqual([(m.start, m.end) for m in detect.findings(text, channel="prompt", fields=f)],
                                     want)
                    got = detect.Detector().findings_with(text, "tool", fields=f)
                    self.assertEqual([(m.start, m.end) for m in got.findings], want)
                    for layout in ("lines", "json"):
                        got = leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout=layout)
                        self.assertEqual([(m.start, m.end) for _leaf, m in got], want, layout)

    def test_a_scheme_word_later_in_an_authorization_field_reads_as_bearer(self):
        # label-prose-key of next reads `token <value>` first; the late rule reads the part alone too
        rule = [r for r in detect.rules() if r.id == RULE]
        for s in ("token", "OAuth", "TOKEN"):
            text = "x " + s + " " + VALUE
            at = text.index(VALUE)
            f = [(0, len(text), ("authorization",))]
            with self.subTest(s=s):
                self.assertEqual([g[:2] for g in spans(text, "tool", fields=f)], [(at, len(text))])
                self.assertEqual([(m.start, m.end) for m in detect.scan(text, channel="tool", fields=f,
                                                                         rule_list=rule)], [(at, len(text))])

    def test_the_hook_masks_the_value_in_a_command_output_and_a_tool_result(self):
        responses = {
            "Bash": {"stdout": "> GET /api HTTP/1.1\n> Authorization: Token " + VALUE + "\n", "stderr": "",
                     "interrupted": False, "isImage": False},
            "mcp__srv__get": json.dumps({"request": {"headers": {"Authorization": "OAuth " + OAUTH_VALUE}}}),
        }
        for tool, response in responses.items():
            with self.subTest(tool=tool):
                payload = {"tool_name": tool, "session_id": "S1", "tool_input": {"command": "x"},
                           "tool_response": response, "transcript_path": "", **CLAUDE}
                answer = json.dumps(run_hook("post-tool", payload))
                self.assertNotIn(VALUE, answer)
                self.assertNotIn(OAUTH_VALUE, answer)
                self.assertIn("Token \\u27e6SECRET_c" if tool == "Bash" else "OAuth \\u27e6SECRET_c", answer)

    def test_every_gate_value_after_token_or_oauth_reads_as_after_the_exact_word_bearer(self):
        # the precision guard of #243: the same value class, minimum length and filter. Each value that a review
        # named (names, paths, versions, words) gives the span that auth-scheme gives after Bearer, and nothing else
        # (the rule alone against auth-scheme alone; in the full findings the rule adds no span beyond them)
        mine = [r for r in detect.rules() if r.id == RULE]
        exact = [r for r in detect.rules() if r.id == "auth-scheme"]
        for v in _auth_scheme_corpus.VALUES:
            for f in ("Authorization: {s} {t}", '{{"authorization": "{s} {t}"}}'):
                base = f.format(s="Bearer", t=v)
                want = [(m.start - 6, m.end - 6) for m in detect.scan(base, channel="tool", rule_list=exact)]
                for s in ("Token", "token", "OAuth", "OAUTH"):
                    text = f.format(s=s, t=v)
                    shift = len(s)
                    with self.subTest(text=text):
                        got = [(m.start - shift, m.end - shift)
                               for m in detect.scan(text, channel="tool", rule_list=mine)]
                        self.assertEqual(got, want)
                        full = [(m.start - shift, m.end - shift) for m in detect.findings(text, channel="tool")
                                if m.kind == RULE]
                        self.assertLessEqual(set(full), set(want))

    def test_prose_and_a_line_with_no_label_give_no_hit_of_the_rule(self):
        no_label = ("Token based auth", "Token: none", "Token expired " + VALUE, "token " + VALUE, "OAuth " + VALUE,
                    "the token " + VALUE + " is old", "2026-12-26 INFO Token " + VALUE + " refreshed",
                    "Authorization-Type: Token " + VALUE, "x-authorization: OAuth " + VALUE,
                    "preauthorization: token " + VALUE, "Token " + VALUE + " (no authorization header)")
        labelled = ("Authorization: Token expired", "Authorization: Token based auth",
                    "Authorization: Token authentication-is-required", "Authorization: Token <your-token-here>",
                    "Authorization: Token ${API_TOKEN}", "Authorization: OAuth {access_token}",
                    "Authorization: Token none", "Authorization: OAuth access-token-goes-here",
                    "Authorization: Token " + "x" * 15)
        for text in no_label + labelled:
            for channel in ("tool", "prompt"):
                with self.subTest(text=text, channel=channel):
                    self.assertNotIn(RULE, [g[2] for g in spans(text, channel)])
        for text in labelled:
            with self.subTest(text=text):
                self.assertEqual(spans(text, "tool"), [])

    def test_an_oauth_one_list_is_no_value_after_the_word(self):
        # OAuth 1.0 (RFC 5849 3.5.1) puts oauth_name="value" pairs after the word. The value class holds the
        # underscore, so the rule refuses a parameter name with an equals sign after it; the rules of next read the
        # pairs as before. After a label in the text, and as the value of an Authorization field (codex round 1, L1)
        for s in ("OAuth", "oauth", "Token"):
            for cred in (s + ' oauth_consumer_key="ck", oauth_signature_method="HMAC-SHA1"',
                         s + " oauth_consumer_key=ck,oauth_nonce=n", s + ' OAUTH_consumer_key = "ck"'):
                for text in ("Authorization: " + cred, json.dumps({"Authorization": cred})):
                    with self.subTest(text=text):
                        self.assertNotIn(RULE, [g[2] for g in spans(text, "tool")])
                f = [(0, len(cred), ("headers", "Authorization"))]
                with self.subTest(field=cred):
                    self.assertNotIn(RULE, [g[2] for g in spans(cred, "tool", fields=f)])
                    for layout in ("lines", "json"):
                        got = leaves.findings_by_leaf(detect.Detector(), {"Authorization": cred}, "tool",
                                                      layout=layout)
                        self.assertNotIn(RULE, [m.kind for _leaf, m in got], layout)

    def test_an_opaque_value_that_starts_with_oauth_is_masked(self):
        # codex round 1, H3: only an OAuth 1.0 parameter (a name and an equals sign) is no value; an opaque token
        # with the prefix oauth_ is masked as after Bearer, also with base64 padding
        for v in ("oauth_" + VALUE, "oauth_" + VALUE + "==", "OAUTH_" + VALUE + "=", "oauth_" + "Ab12Cd34Ef56Gh78="):
            for s in ("Token", "OAuth", "oauth"):
                for text in ("Authorization: " + s + " " + v, json.dumps({"authorization": s + " " + v})):
                    at = text.index(v)
                    with self.subTest(text=text):
                        self.assertTrue(covers(spans(text, "tool"), at, at + len(v)))
                cred = s + " " + v
                f = [(0, len(cred), ("authorization",))]
                with self.subTest(field=cred):
                    self.assertTrue(covers(spans(cred, "tool", fields=f), len(s) + 1, len(cred)))

    def test_a_bearer_value_inside_a_token_or_oauth_field_is_still_masked(self):
        # codex round 1, H2: the Token and OAuth parts of a field are found apart from the Bearer and Basic parts,
        # so a Token or OAuth match never hides a Bearer match inside it
        for head in ("OAuth oauth_testprefix/", "Token oauth_x/", "token abc/", "OAuth x "):
            for b in ("bearer", "Bearer", "BASIC"):
                text = head + b + " " + VALUE
                at = text.index(VALUE)
                f = [(0, len(text), ("authorization",))]
                with self.subTest(text=text):
                    self.assertTrue(covers(spans(text, "tool", fields=f), at, len(text)))
                    self.assertTrue(covers(spans(text, "prompt", fields=f), at, len(text)))
                    for layout in ("lines", "json"):
                        got = leaves.findings_by_leaf(detect.Detector(), {"authorization": text}, "tool",
                                                      layout=layout)
                        self.assertTrue(covers([(m.start, m.end) for _leaf, m in got], at, len(text)), layout)

    def test_a_json_escaped_slash_inside_the_value_is_masked_with_it(self):
        # codex round 1, M1: JSON may write a slash as \/; the value goes on after it, in the raw JSON text, in JSON
        # inside JSON and in the decoded field
        for s in ("Token", "OAuth", "oauth", "Bearer", "bearer"):
            raw = '{"authorization": "' + s + " " + VALUE + '\\/testtail1234"}'
            inner = json.dumps(raw)
            for text, v in ((raw, VALUE + "\\/testtail1234"), (inner, VALUE + "\\\\/testtail1234")):
                at = text.index(v)
                for channel in ("tool", "prompt"):
                    with self.subTest(text=text, channel=channel):
                        self.assertTrue(covers(spans(text, channel), at, at + len(v)))
            value = json.loads(raw)["authorization"]
            at = value.index(VALUE)
            for layout in ("lines", "json"):
                got = leaves.findings_by_leaf(detect.Detector(), json.loads(raw), "tool", layout=layout)
                with self.subTest(s=s, layout=layout):
                    self.assertTrue(covers([(m.start, m.end) for _leaf, m in got], at, len(value)))
            f = [(raw.index(s), len(raw) - 2, ("authorization",))]
            with self.subTest(s=s, fields=True):
                self.assertTrue(covers(spans(raw, "tool", fields=f), raw.index(VALUE), len(raw) - 2))

    def test_the_value_after_a_next_label_inside_a_value_is_masked(self):
        # codex round 2, H1: a value took the start of the next label (`<value>/Authorization`), finditer went on after
        # it and the value of that header stayed in the clear. Each match is now tried from its own label
        # (late_rules.overlapping), also where a caller joins the headers with ; , = or nothing, and in a long text.
        # A line break before the label is tested raw only: escaped in JSON, a label after it reads as on next (#243)
        pad = "Ein Satz ohne Wert. " * 400
        second = "tok" + "entest2" + "7c1e5b9f3a" * 3
        for first in ("Token", "OAuth", "oauth", "bearer", "Basic"):
            for sep in ("/", "\\/", "\\\\/", "=", ";", ",", " ", "/ ", "\n", "\\n"):
                for label in ("Authorization: bearer ", "Proxy-Authorization: Bearer ", "HTTP_AUTHORIZATION=basic "):
                    raw = "Authorization: " + first + " " + VALUE + sep + label + second
                    wrapped = (json.dumps({"h": raw}), json.dumps(json.dumps({"h": raw})))
                    for text in (raw, pad + raw + pad) + (() if sep in ("\n", "\\n") else wrapped):
                        for channel in ("tool", "prompt"):
                            with self.subTest(text=text, channel=channel):
                                got = spans(text, channel)
                                for v in (VALUE, second):
                                    at = text.index(v)
                                    self.assertTrue(covers(got, at, at + len(v)), v)

    def test_a_header_pair_a_har_entry_and_a_cgi_name_read_as_a_label(self):
        # Opus round 1, H1: a quoted name with its value after a comma (setRequestHeader, a header list of Sentry, a
        # HAR or Postman entry) and the CGI name HTTP_AUTHORIZATION (Django request.META)
        frames = ("xhr.setRequestHeader('Authorization', '{s} {t}');",
                  'conn.setRequestProperty("Authorization", "{s} {t}");',
                  '[["Authorization", "{s} {t}"], ["Host", "x"]]',
                  "[('authorization', '{s} {t}')]", '{{"name": "Authorization", "value": "{s} {t}"}}',
                  '{{"name":"authorization","value":"{s} {t}"}}', "{{'name': 'Authorization', 'value': '{s} {t}'}}",
                  '{{"key": "Authorization", "value": "{s} {t}", "type": "text"}}',
                  '{{\\"name\\": \\"Authorization\\", \\"value\\": \\"{s} {t}\\"}}',
                  '{{"HTTP_AUTHORIZATION": "{s} {t}"}}', "{{'HTTP_AUTHORIZATION': '{s} {t}', 'HTTP_HOST': 'x'}}",
                  '{{"HTTP_PROXY_AUTHORIZATION": "{s} {t}"}}')
        for s in ("Token", "OAuth", "bearer"):
            for f in frames:
                text = f.format(s=s, t=VALUE)
                at = text.index(VALUE)
                for channel in ("tool", "prompt"):
                    with self.subTest(text=text, channel=channel):
                        self.assertTrue(covers(spans(text, channel), at, at + len(VALUE)))
        for name in ("HTTP_AUTHORIZATION", "http_proxy_authorization"):
            obj = {"META": {name: "Token " + VALUE}}
            for layout in ("lines", "json"):
                got = leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout=layout)
                with self.subTest(name=name, layout=layout):
                    self.assertTrue(covers([(m.start, m.end) for _leaf, m in got], 6, 6 + len(VALUE)))
        for text in ('["Authorization", "Token based authentication-is-on"]', "setRequestHeader('Authorization', tok)",
                     '{"name": "Authorization", "value": "Token ${API_TOKEN}"}', '"Authorization", "Token", "' + VALUE
                     + '"', '{"name": "Authorization", "note": "Token ' + VALUE + '"}', "XHTTP_AUTHORIZATION=Token x",
                     '"Authorization", "Basic usage of the key is documented"'):
            with self.subTest(text=text):
                self.assertNotIn(RULE, [g[2] for g in spans(text, "tool")])

    def test_a_rails_token_list_keeps_its_value_masked_by_the_rules_of_next(self):
        # ActionController::HttpAuthentication::Token: `Token token="<value>", nonce="..."`; `token=` is shorter
        # than the minimum, so the rule takes nothing, and the value stays masked as before
        text = 'Authorization: Token token="' + VALUE + '", nonce="def"'
        at = text.index(VALUE)
        got = spans(text, "tool")
        self.assertNotIn(RULE, [g[2] for g in got])
        self.assertIn((at, at + len(VALUE)), [g[:2] for g in got])

    def test_an_auth_scheme_word_oauth_before_a_stand_in_is_no_person(self):
        stand_in = "\u27e6SECRET_c1\u27e7"
        self.assertTrue(remote.is_auth_scheme_before_stand_in("OAuth " + stand_in, 0, 5))
        # codex round 1, L2: the check reads no header, as for Token since #243: a bare name OAuth right before the
        # stand-in of a credential is no person (docs/KNOWN-GAPS.md). A name after a title, a span of two words and
        # a word before any other stand-in stay a name
        self.assertFalse(remote.is_auth_scheme_before_stand_in("OAuth was here", 0, 5))
        self.assertFalse(remote.is_auth_scheme_before_stand_in("Mr OAuth " + stand_in, 3, 8))
        self.assertFalse(remote.is_auth_scheme_before_stand_in("Anna OAuth " + stand_in, 0, 10))
        self.assertFalse(remote.is_auth_scheme_before_stand_in("OAuth \u27e6EMAIL_c1\u27e7", 0, 5))
        self.assertFalse(remote.is_auth_scheme_before_stand_in("OAuth \u27e6NAME_c2\u27e7", 0, 5))

    def test_the_late_hint_of_a_field_reads_the_new_words(self):
        for s in ("token", "OAUTH", "Digest"):
            self.assertTrue(late_rules.hinted(s + " " + VALUE, True), s)


class DigestTests(unittest.TestCase):
    """Digest (RFC 7616): the response is the digest of the password, the nonce and the request. With the nonce,
    the realm and the user in the same header it allows an offline guess of the password, so it is masked. A lone
    value after the word is no Digest credential: the rule does not read it (a known token shape is still masked by
    its own rule). The rule is auth-scheme-digest-response; auth-scheme-any-case reads no Digest list."""

    def test_the_response_of_a_digest_header_is_masked_in_any_case(self):
        for r in (DIGEST_MD5, DIGEST_SHA256, DIGEST_MD5.upper()):
            for s in ("Digest", "digest", "DIGEST"):
                cred = DIGEST.format(s=s, r=r)
                for text in ("Authorization: " + cred, "Proxy-Authorization: " + cred + "\nnext",
                             json.dumps({"authorization": cred}), json.dumps(json.dumps({"Authorization": cred})),
                             "HTTP_AUTHORIZATION=" + cred, "GET / HTTP/1.1\\r\\nAuthorization: " + cred + "\\r\\n"):
                    at = text.index(r)
                    for channel in ("tool", "prompt"):
                        with self.subTest(text=text[:40], r=r, channel=channel):   # the user name: rules of next
                            got = spans(text, channel)
                            self.assertEqual([g for g in got if g[2] == DIGEST_RULE or g[1] > at],
                                             [(at, at + len(r), DIGEST_RULE)])
                            self.assertNotIn(RULE, [g[2] for g in got])

    def test_only_a_parameter_of_the_list_is_the_response(self):
        # codex round 1, H4: a response= inside a quoted value (uri, nonce, an escaped quote) is no parameter; the
        # parameter after it is the response. nonce, cnonce and opaque stay text
        other = "a1b2c3d4" * 4
        for head in ('uri="/x?response=' + other + '"', 'nonce="response=' + other + '"',
                     'uri="/a\\"response=' + other + '\\"b"', 'opaque="x, response=' + other + ', y"',
                     'cnonce="' + other + '"', 'nonce="' + other + '"'):
            cred = 'Digest username="u", ' + head + ', qop=auth, response="' + DIGEST_MD5 + '"'
            for text in ("Authorization: " + cred, json.dumps({"authorization": cred})):
                at = text.index(DIGEST_MD5)
                with self.subTest(text=text):
                    got = [g for g in spans(text, "tool") if g[2] == DIGEST_RULE]
                    self.assertEqual(got, [(at, at + len(DIGEST_MD5), DIGEST_RULE)])

    def test_the_list_ends_at_its_header_or_field(self):
        # codex round 1, H1: the list never reads into the next field or header. The Bearer value of the next field
        # keeps its span, and a response= in another field is no response
        resp = "response=" + DIGEST_MD5
        bearer = "bearer " + VALUE
        for text in ('{"Authorization": "Digest username=test", "Proxy-Authorization": "' + bearer + '", "message": "'
                     + resp + '"}', "Authorization: Digest username=test\nProxy-Authorization: " + bearer + "\nx: "
                     + resp, 'Authorization: Digest username="u" Authorization: ' + bearer + ", " + resp,
                     "{'Authorization': 'Digest username=u', 'x': '" + resp + "'}",
                     'Authorization: Digest a="Authorization: Digest ' + resp + '"', "Authorization: Digest x\n" + resp,
                     'Authorization: Digest username="u",\nresponse="' + DIGEST_MD5 + '"'):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text, channel=channel):
                    got = spans(text, channel)
                    self.assertNotIn(DIGEST_RULE, [g[2] for g in got])
                    if VALUE in text:
                        at = text.index(VALUE)
                        self.assertTrue(covers(got, at, at + len(VALUE)))

    def test_a_long_or_continued_list_gives_its_response(self):
        # codex round 1, M2: no window; a header line continued with a line break and a blank (also escaped in JSON)
        # and a comma before or after the break (round 2, M2); a fold right after the word (Opus round 2, F3)
        for head in ('uri="/' + "a" * 420 + '", ', 'nonce="' + "n" * 5000 + '", ', "a=b, " * 300,
                     'username="u",\r\n  nonce="n",\r\n  ', 'username="u",\n\tnonce="n",\n ', 'username="u"\r\n ,',
                     '\n username="u", ', '\r\n\tusername="u", ', '\n '):
            cred = "Digest " + head + 'response="' + DIGEST_MD5 + '"'
            for text in ("Authorization: " + cred, json.dumps({"authorization": cred}),
                         json.dumps(json.dumps({"authorization": cred}))):
                at = text.index(DIGEST_MD5)
                with self.subTest(text=text[:60]):
                    got = [g for g in spans(text, "tool") if g[2] == DIGEST_RULE]
                    self.assertEqual(got, [(at, at + len(DIGEST_MD5), DIGEST_RULE)])

    def test_an_extended_or_extension_parameter_name_is_a_parameter(self):
        # codex round 2, H2: a parameter name is a token of RFC 9110, username* (RFC 7616 3.4) and an extension name
        for head in ("username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, ", 'x.ext="1", a*b=2, ', "realm=r, x~y=z, "):
            cred = "Digest " + head + 'response="' + DIGEST_MD5 + '"'
            for text in self._levels(cred):
                at = text.index(DIGEST_MD5)
                with self.subTest(text=text):
                    got = [g for g in spans(text, "tool") if g[2] == DIGEST_RULE]
                    self.assertEqual(got, [(at, at + len(DIGEST_MD5), DIGEST_RULE)])

    def test_a_quote_after_an_even_run_of_escaped_backslashes_closes_the_value(self):
        # codex round 2, H3: `"a\\"` is a value that ends with a backslash; `"a\"` holds a quote and goes on. Each
        # level (a header line, JSON, JSON in JSON) writes them with its own backslashes (json.dumps)
        bs = "\\"
        other = "a1b2c3d4" * 4
        for head in ('username="u' + bs * 2 + '", ', 'uri="/x' + bs * 2 + '", ', 'username="a' + bs + '"b' + bs * 2
                     + '", ', 'username="' + bs * 4 + '", ', 'nonce="a' + bs + '", response=' + other + '", '):
            cred = "Digest " + head + 'response="' + DIGEST_MD5 + '"'
            for text in self._levels(cred):
                at = text.index(DIGEST_MD5)
                with self.subTest(text=text):
                    got = [g for g in spans(text, "tool") if g[2] == DIGEST_RULE]
                    self.assertEqual(got, [(at, at + len(DIGEST_MD5), DIGEST_RULE)])

    def test_a_label_in_a_quoted_value_after_the_response_starts_no_list(self):
        # codex round 2, M1: the list is read to its end after the response; a label in a later uri, nonce or opaque
        # is inside the list
        other = "a1b2c3d4" * 4
        for name in ("uri", "nonce", "opaque"):
            cred = ('Digest username="u", response="' + DIGEST_MD5 + '", ' + name + '="/x?Authorization: Digest '
                    'response=' + other + '"')
            for text in self._levels(cred):
                at = text.index(DIGEST_MD5)
                with self.subTest(text=text):
                    got = [g for g in spans(text, "tool") if g[2] == DIGEST_RULE]
                    self.assertEqual(got, [(at, at + len(DIGEST_MD5), DIGEST_RULE)])

    def test_an_indented_line_after_a_list_is_no_parameter_without_a_comma(self):
        # codex round 2, M2: an indented log line `response=<a checksum or a git SHA>` after a list continues it only
        # with a comma before or after the break (a list of RFC 7616 is comma-separated)
        for h in (DIGEST_MD5, "9f3a7c1e" * 5):
            for text in ('Authorization: Digest username="u"\n  response=' + h,
                         'Authorization: Digest username="u"\r\n\tresponse=' + h):
                with self.subTest(text=text):
                    self.assertNotIn(DIGEST_RULE, [g[2] for g in spans(text, "tool")])
            text = 'Authorization: Digest username="u",\n  response=' + h
            self.assertEqual([g for g in spans(text, "tool") if g[2] == DIGEST_RULE],
                             [(text.index(h), len(text), DIGEST_RULE)])

    def test_a_list_inside_a_value_that_never_closes_gives_its_response(self):
        # codex round 2, H4: a value that never closes ends its list; the text is broken, so a label and a list inside
        # that value are read, and the response there is masked (the safe side)
        label = "Author" + "ization: "
        for cred in ('Digest username="bob ' + label + "Digest response=" + DIGEST_MD5,
                     'Digest realm="r", nonce="n ' + label + "Digest username=u, response=" + DIGEST_MD5):
            for text in self._levels(cred):
                at = text.index(DIGEST_MD5)
                with self.subTest(text=text):
                    got = [g for g in spans(text, "tool") if g[2] == DIGEST_RULE]
                    self.assertEqual(got, [(at, at + len(DIGEST_MD5), DIGEST_RULE)])

    @staticmethod
    def _levels(cred: str) -> tuple:
        return ("Authorization: " + cred, json.dumps({"authorization": cred}),
                json.dumps(json.dumps({"Authorization": cred})))

    def test_a_hex_response_of_a_digest_length_is_masked_and_no_other(self):
        # codex round 1, M3: 32, 40, 64 or 128 hex digits, letters only too; no prose filter. 40 (SHA-1) is no
        # algorithm of RFC 7616, but some servers send it, and the list leaves no other reading of it
        for n in range(30, 131):
            for r in (("abcdefab" * 17)[:n], (DIGEST_MD5 * 5)[:n], ("0123456789" * 13)[:n]):
                text = 'Authorization: Digest username="u", response="' + r + '"'
                at = text.index(r)
                want = [(at, at + n, DIGEST_RULE)] if n in (32, 40, 64, 128) else []
                with self.subTest(n=n, r=r[:8]):
                    rule = [x for x in detect.rules() if x.id == DIGEST_RULE]
                    self.assertEqual([(m.start, m.end, m.kind) for m in detect.scan(text, channel="tool",
                                                                                   rule_list=rule)], want)
                    self.assertEqual([g for g in spans(text, "tool") if g[2] == DIGEST_RULE], want)
        text = 'Authorization: Digest username="u", response="' + DIGEST_MD5[:-1] + 'g"'
        self.assertNotIn(DIGEST_RULE, [g[2] for g in spans(text, "tool")])

    def test_the_response_of_a_digest_field_is_masked_at_every_entry_point(self):
        cred = DIGEST.format(s="Digest", r=DIGEST_MD5)
        at = cred.index(DIGEST_MD5)
        want = [(at, at + len(DIGEST_MD5))]
        f = [(0, len(cred), ("headers", "Authorization"))]

        def mine(ms):
            return [(m.start, m.end) for m in ms if m.kind == DIGEST_RULE]
        self.assertEqual(mine(detect.findings(cred, channel="tool", fields=f)), want)
        self.assertEqual(mine(detect.findings(cred, channel="prompt", fields=f)), want)
        self.assertEqual(mine(detect.Detector().findings_with(cred, "tool", fields=f).findings), want)
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(detect.Detector(), {"Authorization": cred}, "tool", layout=layout)
            self.assertEqual(mine(m for _leaf, m in got), want, layout)

    def test_a_lone_value_after_digest_and_a_digest_list_with_no_label_give_no_hit_of_the_rule(self):
        cred = DIGEST.format(s="Digest", r=DIGEST_MD5)
        for text in ("Authorization: Digest " + VALUE, "Authorization: Digest " + DIGEST_MD5, cred,
                     "WWW-Authenticate: " + cred, "Authorization: Digest authentication",
                     'Authorization: Digest username="u", response="short"',
                     'Authorization: Digest username="u", response="' + "zq9f3a7c1e5b" * 3 + '"',
                     'Authorization: Digest username="u", xresponse="' + DIGEST_MD5 + '"',
                     "Authorization: none\nWWW-Authenticate: " + cred, "authorization required, " + cred):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:60], channel=channel):
                    kinds = [g[2] for g in spans(text, channel)]
                    self.assertNotIn(RULE, kinds)
                    self.assertNotIn(DIGEST_RULE, kinds)

    def test_the_digest_list_scans_in_linear_time(self):
        # each list is read once, and a list read is not read again from inside it: long lists, many labels on one
        # line, labels inside quoted values, many lines, a run of blanks after the word
        from _timing import assert_linear
        scan = lambda t: detect.findings(t, channel="tool")   # noqa: E731
        resp = ', response="' + DIGEST_MD5 + '"'
        assert_linear(self, scan, lambda n: "Authorization: Digest " + "a=b, " * (n // 5) + "response=x", 64000)
        assert_linear(self, scan, lambda n: ("Authorization: Digest response=x " * (n // 33 + 1))[:n], 64000)
        assert_linear(self, scan, lambda n: ('Authorization: Digest a="' * (n // 25 + 1))[:n] + resp, 64000)
        assert_linear(self, scan, lambda n: 'Authorization: Digest a="' + "\\\\\\" * (n // 3) + '"' + resp, 64000)
        line = "Authorization: Digest " + DIGEST.format(s="", r=DIGEST_MD5)[:300] + "\n"
        assert_linear(self, scan, lambda n: (line * (n // len(line) + 1))[:n], 64000)
        assert_linear(self, scan, lambda n: "Authorization: Digest" + " " * n + "response=" + DIGEST_MD5, 64000)
        # codex round 2, H4: values that never close, with more backslashes in each list, and a long tail: a value
        # that does not close is read once, and the next list starts after it
        from maisecrets.detection import digest_auth

        def growing(n):
            heads, k, size = [], 0, 0
            while size < n // 2:
                heads.append("Authorization: Digest a=" + "\\" * (k % 12) + '"x ' + "\\" * k + " ")
                size += len(heads[-1])
                k += 1
            return "".join(heads) + "y" * (n - size)
        assert_linear(self, lambda t: list(digest_auth.matches(t)), growing, 64000)
        assert_linear(self, scan, growing, 64000)
        # a value that never closes, then lists whose quotes have 1, 3 and 7 backslashes: each value reads past the
        # quotes of the next, and a list inside it is read again (at most four values read past one place)
        label = "Author" + "ization: "
        unit = "".join(label + "Digest a=" + "\\" * k + '"x ' for k in (0, 1, 3, 7))
        chain = lambda n: (unit * (n // len(unit) + 1))[:n]   # noqa: E731
        assert_linear(self, lambda t: list(digest_auth.matches(t)), chain, 64000)
        assert_linear(self, scan, chain, 64000)
        assert_linear(self, scan, lambda n: ('Authorization: Digest a="x ' * (n // 27 + 1))[:n], 64000)

    def test_the_search_from_each_label_scans_in_linear_time(self):
        # codex round 2, H1: each match of auth-scheme-any-case is tried from its own label (late_rules.overlapping);
        # values that run into the next label, and one long value, are read again at most once
        from _timing import assert_linear
        scan = lambda t: detect.findings(t, channel="tool")   # noqa: E731
        label = "Author" + "ization: "
        for word in ("Token ", "bearer "):
            unit = label + word + "v1w2x3y4z5" * 4 + "/"
            assert_linear(self, scan, lambda n: (unit * (n // len(unit) + 1))[:n], 64000)
            assert_linear(self, scan, lambda n: label + word + "v" * n, 64000)

    def test_a_response_is_a_label_hit_that_starts_no_second_scan_of_the_text(self):
        # a shape hit beside other text starts the token step of #262 (enclosing.py): a scan of the window around it
        # again, or of the whole text where the windows cover a third of it. A response is the value after its label,
        # never a token inside a longer password: a label rule, as auth-scheme-any-case, and no second scan
        from maisecrets.detection import core, enclosing, registry
        self.assertEqual(registry.form_of(DIGEST_RULE), "label")
        line = 'Authorization: Digest username="u", response="' + DIGEST_MD5 + '", nonce="n"\n'
        text = line * 200
        found = detect.findings(text, channel="tool")
        self.assertEqual(sum(m.kind == DIGEST_RULE for m in found), 200)
        self.assertEqual(enclosing._todo(text, found), [])
        with mock.patch.object(core, "_scan", wraps=core._scan) as scans:
            detect.findings(text, channel="tool")
        self.assertEqual(scans.call_count, 2, "the scan and the late pass, no rescan of the token step")

    def test_a_lone_value_after_digest_with_a_token_shape_is_masked_by_its_shape(self):
        tok = "gh" + "p_" + "Dg282" + "a1B2c3D4e5" * 3 + "z"
        text = "Authorization: Digest " + tok
        at = text.index(tok)
        self.assertEqual([g[:2] for g in spans(text, "tool")], [(at, len(text))])


class NoLossTests(unittest.TestCase):
    """Each character that next (b2021045) masks after Bearer or Basic stays masked: the corpus of tests/
    _auth_282_corpus.py (the frames of #243 and #282 and the probes of both reviews of round 1), in both channels and
    as the value of an Authorization field at three entry points. The tree may mask more, never less."""

    def test_the_tree_covers_every_character_that_next_covers(self):
        with open(_auth_282_corpus.SNAPSHOT) as f:
            snap = json.load(f)
        self.assertEqual(snap["corpus_sha256"], _auth_282_corpus.corpus_digest(), "the corpus changed: write the "
                         "snapshot again (tests/_auth_282_corpus.py)")
        self.assertTrue(snap["commit"].startswith(_auth_282_corpus.BASE))
        tree = _auth_282_corpus.covered(detect, leaves)
        self.assertEqual(sorted(tree), sorted(snap["cases"]))
        self.assertGreater(sum(bool(v) for v in snap["cases"].values()), 200)   # the base masks most inputs
        for key, runs in snap["cases"].items():
            for a, b in runs:
                with self.subTest(key=key, run=(a, b)):
                    self.assertTrue(any(x <= a and b <= y for x, y in tree[key]), tree[key])


if __name__ == "__main__":
    unittest.main()
