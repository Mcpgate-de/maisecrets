"""Fields of an API answer that a label rule read as a secret (gateway field report, 2026-10-29): a paging cursor or
a file key after a label with `token` or `key` in it, a time or a state after a label with a secret word, and a
version in four parts read as an address. Each class keeps its true hits: a credential label still masks.

Run: python3 -m unittest tests.test_api_answer_fields -v
Every value is generated at run time from a seeded generator, so no literal sits in the tree.
"""
from __future__ import annotations

import base64
import json
import os
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402

RNG = random.Random(29)
B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def opaque() -> list:
    """Three shapes of an opaque handle: hex, base62 and base64url; the same three on each call, and each one a hit
    after `api_key: ` (the premise of every test below that expects a hit)."""
    rng = random.Random(30)
    return ["".join(rng.choice("0123456789abcdef") for _ in range(40)),
            "".join(rng.choice(B62) for _ in range(22)),
            base64.urlsafe_b64encode(bytes(rng.getrandbits(8) for _ in range(32))).decode().rstrip("=")]


def kinds_after(label: str, value: str) -> set:
    text = f"{label}: {value}"
    return {m.kind for m in detect.scan(text, channel="tool") if m.end > len(label) + 2}


class CursorAndFileKeyTests(unittest.TestCase):
    def test_the_values_are_hits_after_a_credential_label(self):
        for value in opaque():
            with self.subTest(shape=len(value)):
                self.assertTrue(kinds_after("api_key", value))

    def test_a_cursor_or_a_file_key_is_no_secret(self):
        for label in ("nextPageToken", "pageToken", "syncToken", "purchaseToken",
                      "nextSequenceToken", "NextContinuationToken", "cursorToken", "paginationToken",
                      "APIContinuationToken", "continueToken", "rewriteToken", '"next_page_token"', "fileKey",
                      '"file_key"',
                      '"node_key"'):
            for value in opaque():
                with self.subTest(label=label, shape=len(value)):
                    self.assertEqual(kinds_after(label, value), set())

    def test_a_credential_label_still_masks(self):
        for label in ("token", "secret", "api_key", "apiKey", "access_token", "secret_key", "private_key",
                      "client_secret", "auth_token", "refresh_token", "session_token", "PrevAuthToken",
                      "nextAuthToken", "profile_key", "private_file_key", "token_candidate", "password_update",
                      "secret_at", "api_key_on", "purchaseAccessToken", "assetAuthToken", "syncRefreshToken",
                      "nextAuthToken", "NextToken", "GITHUB_SYNC_TOKEN", "repo_sync_token", "CDN_ASSET_TOKEN",
                      "PAGE_TOKEN", "file_key", "Key rotated", "Secret updated", "Primary key"):
            for value in opaque()[1:]:    # a hex value also needs the entropy floor of its alphabet
                with self.subTest(label=label, shape=len(value)):
                    self.assertTrue(kinds_after(label, value))


class FieldsArgumentTests(unittest.TestCase):
    """A host that passes the field name with `fields=` (the gateway) gets the same answer as with a label prefix."""

    def test_a_cursor_a_file_key_a_time_and_a_version_given_as_fields_are_no_finding(self):
        det = detect.Detector()
        for name, value in (("file_key", opaque()[1]), ("purchaseToken", opaque()[2]), ("NextToken", opaque()[1]),
                            ("lastPasswordChangeDateTime", "2026-10-28T09:14:03Z")):
            with self.subTest(name=name):
                self.assertEqual(det.findings(value, channel="tool", fields=[(0, len(value), (name,))]), [])

    def test_a_field_takes_no_hit_of_the_bare_value_away(self):
        # docs/DETECTION.md: fields= adds hits and never takes one away, so a version under a field `version` that the
        # bare value reads as an address stays a hit; a host puts the label before the value for that
        det = detect.Detector()
        value = ".".join(str(n) for n in (85, 214, 17, 3))
        self.assertTrue(det.findings(value, channel="tool", fields=[(0, len(value), ("version",))]))
        self.assertEqual([m for m in detect.scan(f"version: {value}", channel="tool") if m.type == "IP"], [])

    def test_a_credential_given_as_a_field_is_found(self):
        det = detect.Detector()
        value = opaque()[1]
        self.assertTrue(det.findings(value, channel="tool", fields=[(0, len(value), ("api_key",))]))


class FieldLabelTests(unittest.TestCase):
    def test_the_label_of_a_field_follows_its_words(self):
        from maisecrets.detection import fields
        for name, label in ((("customer", "telefon"), "telefon"), (("contacts", 3), "contacts"), (("items", 3), ""),
                            (("key",), ""),
                            (("data", "nextPageToken"), ""), (("file", "purchaseToken"), ""),
                            (("PrevAuthToken",), "PrevAuthToken"), (("token",), "token"), (("a:b",), "")):
            with self.subTest(name=name):
                got = fields.checked("v", [(0, 1, name)])
                self.assertEqual(got[0][2] if got else "", label)

    def test_a_credential_under_a_bare_token_field_is_found(self):
        det = detect.Detector()
        value = "".join(RNG.choice("0123456789abcdef") for _ in range(64))
        self.assertEqual(detect.scan(value, channel="tool"), [], "the premise: the bare value is no hit")
        self.assertTrue(det.findings(value, channel="tool", fields=[(0, len(value), ("token",))]))

    def test_findings_with_a_whole_text_field_is_the_two_scan_result(self):
        det = detect.Detector()
        for name, value in (("api_key", opaque()[1]), ("telefon", "0171 4829173"), ("version", "4.2.17.3")):
            with self.subTest(name=name):
                spans = [(0, len(value), (name,))]
                one = det.findings(value, channel="tool", fields=spans)
                from maisecrets.detection import fields
                two = fields.added(value, detect.scan(value, channel="tool"), fields.checked(value, spans),
                                   lambda t: detect.scan(t, channel="tool"))
                self.assertEqual([(m.kind, m.start, m.end) for m in one], [(m.kind, m.start, m.end) for m in two])

    def test_a_field_over_the_whole_text_scans_once(self):
        from maisecrets.detection import fields
        calls = []

        def scan(t):
            calls.append(t)
            return detect.scan(t, channel="tool")
        value = opaque()[1]
        hits = detect.scan(value, channel="tool")
        out = fields.added(value, hits, fields.checked(value, [(0, len(value), ("api_key",))]), scan, same_scan=True)
        self.assertEqual(calls, [f"api_key: {value}"])
        self.assertTrue(out)


class TimeAndStateTests(unittest.TestCase):
    def test_a_time_or_a_state_after_a_secret_word_is_no_value(self):
        for label in ("lastPasswordChangeDateTime", "passwordExpiresAt", "token_expires_at", "secretCreatedAt",
                      "password_set", "token_last_used_at", "secret_updated_on", "password-change-date",
                      "token-expiration-time", "secret-created-at", "token_state",
                      "token-revoked", "key_not_before", "keyValidUntil", "APIKeyCreatedAt",
                      "privateKeyMetadataId", "accessReviewId", "authenticationContextId", "vppTokenAppleId"):
            for value in ("2026-10-28T09:14:03Z", "2026-10-28", "DisableStrongPassword"):
                with self.subTest(label=label, value=value):
                    self.assertEqual(kinds_after(label, value), set())

    def test_a_password_in_the_shape_of_a_date_stays_a_hit(self):
        for label in ("password", "PASSWORD", "db_password"):
            with self.subTest(label=label):
                self.assertTrue(kinds_after(label, "1990-05-23"))

    def test_a_time_or_a_state_in_json_text_is_no_value(self):
        digits = lambda n: "".join(RNG.choice("0123456789") for _ in range(n))  # noqa: E731
        n10, n18, stamp = digits(10), "6" + digits(17), "2026" + "1028T091403Z"
        for key, value in (("password_set", f'"{n10}"'), ("password_status", f'"{n18}"'),
                           ("lastPasswordChangeDateTime", f'"{stamp}"'), ("password_last_changed", n10)):
            text = f'  "{key}": {value}'    # the last line of an object in pretty-printed JSON
            with self.subTest(key=key):
                self.assertEqual([m.kind for m in detect.scan(text, channel="tool")], [])

    def test_a_date_that_is_no_day_stays_a_value(self):
        for value in ("2026-99-99", "2026-02-30"):
            with self.subTest(value=value):
                self.assertTrue(kinds_after("api_key", value))

    def test_a_url_after_a_plural_secret_word_is_no_value(self):
        url = "https://api.github.com/app/installations/1/access_tokens"
        self.assertTrue(kinds_after("access_tokens", url))    # the premise: the bare plural label takes the URL
        self.assertEqual(kinds_after("access_tokens_url", url), set())

    def test_a_password_after_its_label_stays_a_hit(self):
        value = "".join(RNG.choice(B62) for _ in range(14)) + "!7"
        for label in ("password", "secret", "db_password"):
            with self.subTest(label=label):
                self.assertTrue(kinds_after(label, value))


class RevisionTests(unittest.TestCase):
    """A commit, a digest or a checksum after a label whose last word names it and whose words name no credential
    (gateway report, 2026-10-30: in `ARG MAISECRETS_COMMIT=<sha>` the word secrets inside the product name made the
    label a secret label)."""
    LABELS = ("MAISECRETS_COMMIT", "maisecrets-sha", "deploy_sha", "imageDigest", "BUILD_REVISION", "file-checksum")
    CREDENTIAL_LABELS = ("SECRET_SHA", "key_rev", "token_sha", "SECRETS_COMMIT", "password_revision", "apiKeyDigest",
                         "MYSECRET_SHA", "APIKEY_DIGEST", "passwordhash_revision", "github_token_rev",
                         "ACCESS_SHA", "access_digest", "accessRevision", "passphrase_sha")

    @staticmethod
    def hex_of(n: int, upper: bool = False) -> str:
        rng = random.Random(31 + n)
        v = "".join(rng.choice("0123456789abcdef") for _ in range(n))
        return v.upper() if upper else v

    def values(self) -> list:
        mixed = "".join(c.upper() if i % 2 else c for i, c in enumerate(self.hex_of(40)))
        return [self.hex_of(n) for n in (7, 40, 64)] + [self.hex_of(40, upper=True), mixed, "sha256:" + self.hex_of(64),
                                                        "SHA256:" + self.hex_of(64, upper=True)]

    def test_the_values_are_hits_after_a_credential_label(self):
        for value in [self.hex_of(40), self.hex_of(64), self.hex_of(40, upper=True)]:
            with self.subTest(n=len(value)):
                self.assertTrue(kinds_after("api_key", value))
                self.assertTrue(detect.scan(f"ARG VAULT_SECRET={value}\n", channel="tool"))

    def test_a_revision_after_its_label_is_no_secret(self):
        for label in self.LABELS:
            for value in self.values():
                with self.subTest(label=label, n=len(value)):
                    self.assertEqual(kinds_after(label, value), set())
                    self.assertEqual(detect.scan(f"ARG {label}={value}\n", channel="tool"), [])
                    self.assertEqual(detect.scan(f'{{"{label}": "{value}"}}', channel="tool"), [])

    def test_a_label_with_a_credential_word_stays_a_credential(self):
        for label in self.CREDENTIAL_LABELS:
            for value in (self.hex_of(40), self.hex_of(64)):
                with self.subTest(label=label, n=len(value)):
                    self.assertTrue(detect.scan(f"ARG {label}={value}\n", channel="tool"))

    def test_a_hashicorp_password_under_a_revision_label_stays_a_hit(self):
        value = self.hex_of(16)
        for label in ("password_revision", "passwordhash_revision"):
            with self.subTest(label=label):
                self.assertTrue(detect.scan(f'{label} = "{value}"\n', channel="tool", path="main.tf",
                                            enabled={"hashicorp-tf-password"}))

    def test_the_revision_check_reads_the_value(self):
        from maisecrets.detection import fields
        words = fields.label_words("MAISECRETS_COMMIT")
        for value in (self.hex_of(7), self.hex_of(64), self.hex_of(40, upper=True), "sha256:" + self.hex_of(64)):
            self.assertTrue(fields.is_a_revision(words, value), len(value))
        for value in (self.hex_of(6), self.hex_of(65), opaque()[1], self.hex_of(20) + "G"):
            self.assertFalse(fields.is_a_revision(words, value), len(value))


class VersionQuadTests(unittest.TestCase):
    def ips(self, text: str) -> list:
        return [text[m.start:m.end] for m in detect.scan(text, channel="tool") if m.type == "IP"]

    def test_a_version_in_four_parts_is_no_address(self):
        for text in ("version: 1.3.0.0", "AssemblyVersion 4.2.17.3", "Upgrade MyPkg to 1.3.0.0",
                     "os_version: 4.12.0.1", "versionName: 4.12.0.1", '"product_version": "5.2.17.3"',
                     "packages/mypkg/1.3.0.0/mypkg.1.3.0.0.nupkg", "build 5.2.17.3", "lib.5.2.17.3.dll",
                     "see 5.2.17.3.nupkg", "nuget/metadata/mypkg/5.2.17.3.json"):
            with self.subTest(text=text):
                self.assertEqual(self.ips(text), [])

    def test_an_address_stays_a_hit(self):
        a = ".".join(str(n) for n in (85, 214, RNG.randrange(1, 250), RNG.randrange(1, 250)))
        for text in (f"client {a} blocked", f"from {a}.", f"ip: {a}", f"host {a}, port 22", f"lower: {a}",
                     f"connect v {a}", f"from {a}.Next request", f"server.{a}", f"conversion: {a}"):
            with self.subTest(text=text):
                self.assertEqual(self.ips(text), [a])
        b = ".".join(str(n) for n in (9, 8, 7, 0))
        for text in (f"ip: {b}", f"client {b} blocked", f"allow_ips: {b}", f"from {b} port 22", f"SSH to {b}",
                     f"Observed {b}", f"endpoint={b}", f"conversion: {b}"):
            with self.subTest(text=text):
                self.assertEqual(self.ips(text), [b])
        for text in (f"Your profile was updated. The IPv4 address is {a}.", f"Install done, connect from {a} now",
                     f"We updated the login made from the IP address {a}"):
            with self.subTest(text=text):
                self.assertEqual(self.ips(text), [a])


class UserAgentVersionTests(unittest.TestCase):
    """#128: a browser version in a User-Agent (`Chrome/<four numbers>`) read as an IPv4 address. Each number here is
    a routable address, so the premise checks that it is a hit in another place."""
    def ips(self, text: str) -> list:
        return [text[m.start:m.end] for m in detect.scan(text, channel="tool") if m.type == "IP"]

    def setUp(self):
        rng = random.Random(128)
        self.v = ".".join(str(n) for n in (rng.randrange(130, 190), 0, rng.randrange(100, 250), rng.randrange(1, 250)))
        self.client = ".".join(str(n) for n in (85, 214, rng.randrange(1, 250), rng.randrange(1, 250)))
        self.server = ".".join(str(n) for n in (91, 198, rng.randrange(1, 250), rng.randrange(1, 250)))
        for ip in (self.v, self.client, self.server):
            self.assertEqual(self.ips(f"client {ip} blocked"), [ip])

    def test_the_versions_in_an_access_log_line_stay_text_and_its_addresses_are_masked(self):
        v = self.v
        ua = (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v} "
              f"Safari/537.36 Edg/{v}")
        line = (f'{self.client} - - [30/Nov/2026:10:00:00 +0100] "GET /index.html HTTP/1.1" 200 512 "-" "{ua}" '
                f'{self.server}\n')
        self.assertEqual(self.ips(line), [self.client, self.server])
        self.assertEqual(self.ips(f"User-Agent: {ua}"), [])

    def test_each_product_token_takes_the_version(self):
        for token in ("Chrome", "Chromium", "HeadlessChrome", "CriOS", "Edg", "EdgA", "EdgiOS", "Edge", "Firefox",
                      "FxiOS", "Focus", "Safari", "Version", "AppleWebKit", "Gecko", "Mobile", "Trident", "Presto",
                      "OPR", "OPT", "Opera", "YaBrowser", "SamsungBrowser", "UCBrowser", "Vivaldi", "Silk", "Electron",
                      "Thunderbird", "SeaMonkey", "Brave", "DuckDuckGo", "Ddg"):
            with self.subTest(token=token):
                self.assertEqual(self.ips(f"Mozilla/5.0 (X11; Linux x86_64) {token}/{self.v} Safari/537.36"), [])
                self.assertEqual(self.ips(f"user_agent={token}/{self.v}"), [])
                self.assertEqual(self.ips(f"upstream={token}/{self.v}"), [self.v])

    def test_a_product_name_outside_a_user_agent_keeps_the_address(self):
        a = self.v
        for text in (f"upstream=Edge/{a}", f"route Mobile/{a} up", f'{{"backend": "Version/{a}"}}',
                     f"C:\\Edge/{a}", f"proxy Safari/{a} via Chrome/{a}",
                     f'ua="Mozilla/5.0 (X11; Linux x86_64) Safari/537.36" upstream=Edge/{a}',
                     f'{{"user_agent": "Mozilla/5.0 (X11)", "backend": "Version/{a}"}}',
                     f'"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0" via=Chrome/{a}',
                     f"the user agent field shows Mobile/{a} as the route",
                     f"Mozilla/5.0 (X11)\nroute Mobile/{a}",
                     f"User-Agent: Mozilla/5.0 (X11) Firefox/120.0 upstream=Edge/{a}",
                     f"{{'user_agent': 'Mozilla/5.0 (X11) Safari/537.36', 'backend': 'Version/{a}'}}"):
            with self.subTest(text=text):
                self.assertEqual(set(self.ips(text)), {a})

    def test_each_user_agent_marker_opens_the_context(self):
        v = self.v
        for text in (f"User-Agent: Edge/{v}", f"USER_AGENT=Edge/{v}", f'"userAgent": "Edge/{v}"',
                     f"Opera/9.80 (X11; Linux x86_64) Presto/2.12.388 Version/{v}",
                     f"Mozilla/5.0 (Windows NT 10.0) Edge/{v}"):
            with self.subTest(text=text):
                self.assertEqual(self.ips(text), [])

    def test_an_address_after_a_label_or_in_a_path_stays_a_hit(self):
        a = self.v
        for text in (f"ip/{a}", f"host/{a}", f"addr/{a} up", f"from {a}", f"X-Forwarded-For: {a}",
                     f"http://{a}/index.html", f"GET /chrome/{a}", f"/srv/Chrome/{a}", f"MyChrome/{a}",
                     f"chrome/{a}", f"Chrome-{a}", f"x.Chrome/{a}", f"edge router Edge {a}"):
            # also after a User-Agent, quoted or unquoted (a W3C log line: the fields after it stand in its context)
            for before in ("", '"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0" ',
                           "Mozilla/5.0+(X11;+Linux+x86_64)+Firefox/120.0 200 0 "):
                with self.subTest(text=before + text):
                    self.assertEqual(self.ips(before + text), [a])
        self.assertEqual(self.ips(f"X-Forwarded-For: {self.client}, {self.server}"), [self.client, self.server])


class TokenCountTests(unittest.TestCase):
    """#164 (ai-gateway#2376): the token count of an LLM usage block is a count, no secret. A label that ends in the
    plural `tokens` (total_tokens, inputTokens, tokens) and a value of digits only; a gateway reads a JSON number of
    7 to 19 digits as text under its field path. The singular `token` keeps a digit-only value (a numeric code)."""

    COUNT = "4821" + "3977"           # 8 digits that are no run (a run is plain anyway)

    def test_a_digit_count_after_a_tokens_label_is_no_secret(self):
        from maisecrets.detection import NO_SOURCES, Detector, leaves
        det = Detector(sources=NO_SOURCES)
        for label in ("total_tokens", "input_tokens", "prompt_tokens", "completion_tokens", "cache_read_tokens",
                      "cache_creation_input_tokens", "reasoning_tokens", "outputTokens", "totalTokens", "tokens"):
            for text in (f"{label}: {self.COUNT}", f'"{label}": {self.COUNT}', f"{label}={self.COUNT}",
                         f'{{"usage": {{"{label}": {self.COUNT}, "model": "m"}}}}'):
                with self.subTest(text=text):
                    self.assertEqual([m.kind for m in det.scan(text, channel="tool")], [])
            with self.subTest(leaf=label):
                self.assertEqual(leaves.findings_by_leaf(det, {label: self.COUNT}, channel="tool"), [])

    def test_each_rule_path_and_each_place_in_a_record(self):
        from maisecrets.detection import NO_SOURCES, Detector
        det = Detector(sources=NO_SOURCES)
        c = self.COUNT
        for text in (f'{{"usage":{{"total_tokens":{c}}}}}', f'{{"usage":{{"total_tokens":{c},"x":1}}}}',
                     f'{{"usage":{{"x":1,"total_tokens":{c}}}}}', f'total_tokens = "{c}"', f"total_tokens: '{c}'",
                     f"total_tokens: `{c}`", f'"output_tokens" = "{c}"', f"usage:\n  total_tokens: {c}\n",
                     f"total_tokens => '{c}'", f"'total_tokens' => \"{c}\""):
            with self.subTest(text=text):
                self.assertEqual([m.kind for m in det.scan(text, channel="tool")], [])

    def test_a_value_that_is_no_count_stays_a_secret(self):
        from maisecrets.detection import NO_SOURCES, Detector
        det = Detector(sources=NO_SOURCES)
        # the premise: the singular label keeps a digit-only value, and a mixed value after a tokens label stays
        self.assertIn("SECRET", [m.type for m in det.scan(f"token: {self.COUNT}", channel="tool")])
        mixed = "k8" + "Qz4" + "Lm2" + "Vx7" + "Pw9"
        self.assertIn("SECRET", [m.type for m in det.scan(f"total_tokens: {mixed}", channel="tool")])
        self.assertIn("SECRET", [m.type for m in det.scan(f"api_token: {self.COUNT}", channel="tool")])
        # a credential word before tokens: refresh_tokens and access_tokens hold tokens, not a count (Gate A of
        # #164); the filter never takes such a hit away, and digits of another script are no count
        from maisecrets.detection.value_checks import token_count
        for label in ("refresh_tokens", "access_tokens", "auth_tokens", "apiTokens", "session-tokens", "api tokens",
                      "access tokens", "my api tokens", "token"):
            text = f"{label}: {self.COUNT}"
            with self.subTest(label=label):
                self.assertFalse(token_count(text, len(text) - len(self.COUNT), self.COUNT))
        text = f"total_tokens: {self.COUNT}"
        self.assertTrue(token_count(text, len(text) - len(self.COUNT), self.COUNT), "the premise")
        # a label on the line before, 20 digits and more, and a label the window cut are no count (Gate B of #164)
        for text, value in ((f"total_tokens:\n{self.COUNT}", self.COUNT),
                            (f"total_tokens: {self.COUNT * 3}", self.COUNT * 3),
                            ("refresh_" + "total_" * 12 + f"tokens: {self.COUNT}", self.COUNT)):
            with self.subTest(text=text[:30]):
                self.assertFalse(token_count(text, len(text) - len(value), value))
        for text in (f"total_tokens => '{self.COUNT}'", f"'total_tokens' => \"{self.COUNT}\"",
                     f"input tokens: {self.COUNT}"):
            with self.subTest(text=text):
                self.assertTrue(token_count(text, len(text) - len(self.COUNT) - (1 if text.endswith(("'", '"')) else 0),
                                            self.COUNT))
        arabic = "".join(chr(0x0660 + int(d)) for d in self.COUNT)
        self.assertFalse(token_count(f"total_tokens: {arabic}", len("total_tokens: "), arabic))

    def test_a_path_before_a_bare_tokens_label_is_read_like_a_joined_label(self):
        """#168: `access.tokens` and `access/tokens` (a record scan with dotted paths) read like `access_tokens`; the
        count part of a path stays a count (`usage.total_tokens`), and a bare `tokens` stays a count."""
        from maisecrets.detection import NO_SOURCES, Detector
        det = Detector(sources=NO_SOURCES)
        c = self.COUNT
        # a credential path, and a label the search cannot read from its head (Gate A of #168: the search retried
        # at a bare `tokens` after a sign no label holds, and /access tokens passed in clear)
        for label in ("access.tokens", "access/tokens", "usage.access.tokens", "data/api.tokens", "auth.tokens",
                      "/access tokens", "auth//access tokens", "\u00e9quipe.api tokens", "x." * 40 + "tokens"):
            with self.subTest(label=label):
                self.assertEqual([m.type for m in det.scan(f"{label}: {c}", channel="tool")], ["SECRET"])
        for label in ("usage.total_tokens", "usage/input_tokens", "response.usage.output_tokens", "tokens",
                      "usage.total.tokens", "usage.tokens", "/total_tokens", "usage_tokens"):
            with self.subTest(label=label):
                self.assertEqual([m.kind for m in det.scan(f"{label}: {c}", channel="tool")], [])
        # the premise of each count label: without the count exception it is a finding
        from unittest import mock
        with mock.patch("maisecrets.detection.core.token_count", lambda *a: False):
            for label in ("usage.total_tokens", "usage/input_tokens", "response.usage.output_tokens", "tokens",
                          "usage.total.tokens", "usage.tokens", "/total_tokens", "usage_tokens"):
                with self.subTest(premise=label):
                    self.assertEqual([m.type for m in det.scan(f"{label}: {c}", channel="tool")], ["SECRET"])

    def test_a_bare_tokens_after_a_sign_or_in_mixed_case_is_no_count(self):
        """Gate B of #168: a bare `tokens` joined to a word by a sign is no count, a record on one line names the key
        above it, and the count exception keeps its three spellings (ToKeNs: was masked in 0.9.51)."""
        from maisecrets.detection import NO_SOURCES, Detector
        det = Detector(sources=NO_SOURCES)
        c = self.COUNT
        for text in (f"ToKeNs: {c}", f"tOkEnS: {c}", f"total_ToKeNs: {c}", f"access::tokens = {c}",
                     f"$access->tokens = {c}", f"oauth:tokens: {c}", f"(access).tokens: {c}", f"access+tokens: {c}",
                     f"access|tokens: {c}", f'{{"access":{{"tokens":{c}}}}}', f'{{"access": {{"tokens": "{c}"}}}}',
                     f"{{'api_auth': {{'tokens': {c}}}}}"):
            with self.subTest(text=text):
                self.assertEqual([m.type for m in det.scan(text, channel="tool")], ["SECRET"])
        counts = (f'{{"usage":{{"tokens":{c}}}}}', f'{{"tokens": {c}}}', f"[tokens: {c}]",
                  f'{{"stats": {{"tokens": {c}}}}}', f"x, tokens: {c}", f"  tokens: {c}",
                  f'{{"user": {{"tokens": {c}}}}}', f"session.tokens: {c}")
        for text in counts:
            with self.subTest(text=text):
                self.assertEqual([m.kind for m in det.scan(text, channel="tool")], [])
        from unittest import mock
        with mock.patch("maisecrets.detection.core.token_count", lambda *a: False):
            for text in counts:
                with self.subTest(premise=text):
                    self.assertEqual([m.type for m in det.scan(text, channel="tool")], ["SECRET"])
        # a quote before a path sign, and a joined scope word (Gate B round 2)
        for text, label in ((f'"access".tokens: {c}', "unknown"), (f"'access'.tokens: {c}", "unknown"),
                            (f"session_tokens: {c}", "credential"), (f"password.tokens: {c}", "credential")):
            with self.subTest(text=text):
                self.assertEqual([(m.type, m.label) for m in det.scan(text, channel="tool")], [("SECRET", label)])

    def test_a_nested_record_and_a_field_path_keep_the_key_above_a_bare_tokens(self):
        """#168: the record scan and `fields=` name the key above a bare `tokens`: {"access": {"tokens": N}} masks
        (Gate A: the record scan cut the path to `tokens`), {"usage": {"tokens": N}} stays a count."""
        from maisecrets.detection import NO_SOURCES, Detector, leaves
        det = Detector(sources=NO_SOURCES)
        c = self.COUNT
        self.assertEqual([m.type for _, m in leaves.findings_by_leaf(det, {"access": {"tokens": c}}, channel="tool")],
                         ["SECRET"])
        self.assertEqual(leaves.findings_by_leaf(det, {"usage": {"tokens": c}}, channel="tool"), [])
        self.assertEqual([m.label for m in det.findings(c, channel="tool", fields=[(0, len(c), ("access", "tokens"))])],
                         ["credential"])
        self.assertEqual(det.findings(c, channel="tool", fields=[(0, len(c), ("usage", "tokens"))]), [])
        # Gate B: the key above a wrapper (`value`) and a key above that names no credential (cell, data, a cursor)
        self.assertEqual([m.label for _, m in leaves.findings_by_leaf(det, {"access": {"tokens": {"value": c}}},
                                                                      channel="tool")], ["credential"])
        self.assertEqual([m.label for m in det.findings(c, channel="tool",
                                                        fields=[(0, len(c), ("access", "tokens", "value"))])],
                         ["credential"])
        for obj in ({"usage": {"tokens": {"value": c}}}, {"tokens": {"value": c}}, {"cell": {"tokens": c}},
                    {"data": {"tokens": c}}, {"stats": {"tokens": c}}, {"nextPageToken": {"tokens": c}}):
            with self.subTest(obj=str(obj)):
                self.assertEqual(leaves.findings_by_leaf(det, obj, channel="tool"), [])
        self.assertEqual([m.label for _, m in leaves.findings_by_leaf(det, {"password": {"ToKeNs": c}},
                                                                      channel="tool")], ["credential"])
        self.assertEqual(leaves.findings_by_leaf(det, {"user": {"tokens": c}}, channel="tool"), [])
        for name in (("data", "tokens"), ("stats", "tokens"), ("usage", "tokens", "value"), ("user", "tokens")):
            with self.subTest(name=name):
                self.assertEqual(det.findings(c, channel="tool", fields=[(0, len(c), name)]), [])


class DigitLabelTests(unittest.TestCase):
    """#169 (ai-gateway #2424): a keyword finding of digits says what its label is, so a host can copy a credential
    finding into other texts and keep an unknown count label to its own field."""

    COUNT = "4821" + "3977"

    def labels(self, text):
        from maisecrets.detection import NO_SOURCES, Detector
        return [(m.type, m.label) for m in Detector(sources=NO_SOURCES).scan(text, channel="tool")]

    def test_a_label_that_starts_with_tokens_and_a_signed_number_171(self):
        """#171: tokens_used and tokensTotal are counts in both scans (they were "credential"); a label that starts
        with tokens and goes on in another word keeps the finding; a sign before the digits keeps the label."""
        import time
        from maisecrets.detection import NO_SOURCES, Detector, leaves
        det = Detector(sources=NO_SOURCES)
        c = self.COUNT
        for label in ("tokens_used", "tokens_total", "tokensUsed", "TOKENS_USED"):
            with self.subTest(label=label):
                self.assertEqual(self.labels(f"{label}: {c}"), [])
                self.assertEqual(leaves.findings_by_leaf(det, {label: c}, channel="tool"), [])
        # Gate A: a joined rest, a path before the label and a credential key above keep the finding as before
        for text, label in ((f"tokens_secret: {c}", "credential"),
                            (f"access_tokens_used: {c}", "credential"), (f"tokenssecret: {c}", "credential"),
                            (f"TOKENSSecret: {c}", "credential"), (f"tokensfoo: {c}", "credential"),
                            (f"access.tokens_used: {c}", "credential"), (f"usage.tokens_used: {c}", "credential"),
                            (f"tokens_remaining:\n{c}", "count"),     # #175: remaining is a count word
                            (f"tokens_used:\n{c}", "count"),     # the next line: a finding, the label says count
                            # Gate B: a word or a sign before the label, a credential noun after tokens, other cases,
                            # a YAML or TOML parent that names a credential
                            (f"access tokens_used: {c}", "credential"), (f"access:tokens_used: {c}", "credential"),
                            (f"API Tokens_Used: {c}", "credential"), (f'"access" tokens_used: {c}', "credential"),
                            (f"(access)tokens_used: {c}", "credential"), (f"tokens_pin: {c}", "credential"),
                            (f"tokens_used_pin: {c}", "credential"), (f"TokensUsed: {c}", "credential"),
                            (f"ToKeNs_used: {c}", "count"), (f"access:\n  tokens_used: {c}", "credential"),
                            (f"[access]\ntokens_used = {c}", "credential"),
                            (f"password, tokens_used: {c}", "credential"),
                            (f"access:\r\n  tokens_used: {c}", "credential"),
                            (f"[github.auth]\ntokens_used = {c}", "credential"),
                            ('{"access": {"tokens_used": ' + c + '}}', "credential"),
                            (f"password: -{c}", "credential"), (f"password: +{c}", "credential")):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [("SECRET", label)])
        self.assertEqual([m.label for _, m in leaves.findings_by_leaf(det, {"password": "-" + c}, channel="tool")],
                         ["credential"])
        self.assertEqual([m.label for _, m in leaves.findings_by_leaf(det, {"access": {"tokens_used": c}},
                                                                      channel="tool")], ["credential"])
        for text in (f"usage:\n  tokens_used: {c}", f"[usage]\ntokens_used = {c}", f"user:\n  tokens_used: {c}",
                     f'{{"a": 1, "tokens_used": {c}}}', f'["x", {{"b": "y", "tokens_used": {c}}}]',
                     f'({{"tokens_used": {c}}})',
                     f'{{"usage": {{"tokens_used": {c}}}}}'):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [])
        # the sign is for the label only: a signed number after a count label is still found (no count exception)
        self.assertEqual([m.type for m in det.scan(f"total_tokens: -{c}", channel="tool")], ["SECRET"])
        # a near miss of the label rule ends at once (Gate A: a nested repeat took 331 ms per line)
        text = "\n".join("tokens" + "abcdefghijklmnopqrstu" + f"{i}: {c}" for i in range(200))
        began = time.perf_counter()
        det.scan(text, channel="tool")
        self.assertLess(time.perf_counter() - began, 5.0)

    def test_remaining_and_limit_are_count_words_175(self):
        """#175: remaining_tokens and tokens_remaining (a rate limit's rest) and tokensLimit are counts in both scans; a
        credential word next to them keeps the finding. The header form x-ratelimit-remaining-tokens stays "unknown":
        neither x nor ratelimit is a count word."""
        from maisecrets.detection import NO_SOURCES, Detector, leaves
        det = Detector(sources=NO_SOURCES)
        c = self.COUNT
        for label in ("remaining_tokens", "tokens_remaining", "tokensRemaining", "tokensLimit"):
            with self.subTest(label=label):
                self.assertEqual(self.labels(f"{label}: {c}"), [])
                self.assertEqual(leaves.findings_by_leaf(det, {label: c}, channel="tool"), [])
        for text, label in ((f"access_remaining_tokens: {c}", "credential"),
                            (f"tokens_remaining_pin: {c}", "credential"),
                            ('{"api_key": {"tokens_remaining": ' + c + '}}', "credential"),
                            (f"x-ratelimit-remaining-tokens: {c}", "unknown")):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [("SECRET", label)])
        # the premise: without the count exception the label is a finding
        from unittest import mock
        with mock.patch("maisecrets.detection.core.token_count", lambda *a: False):
            self.assertEqual([m.type for m in det.scan(f"remaining_tokens: {c}", channel="tool")], ["SECRET"])
        # a joined count label reads no key above it, as total_tokens under a credential key (0.9.53)
        self.assertEqual(self.labels('{"api_key": {"remaining_tokens": ' + c + '}}'), [])

    def test_a_key_on_the_line_directly_above_a_bare_tokens_names_it_170(self):
        """#170: a bare `tokens` (as tokens_used in #171) whose line directly above is a YAML key, a TOML table or a
        JSON key that opens an object takes that key: a credential key makes the digits a credential."""
        c = self.COUNT
        for text in (f"access:\n  tokens: {c}", f"[access]\ntokens = {c}", f"  [access]\ntokens_used = {c}",
                     f'{{\n "access": {{\n  "tokens": {c}\n }}\n}}', f"access:\r\n  tokens: {c}",
                     f'"api": {{\n  "tokens_used": {c}', f"[github.auth]\ntokens = {c}",
                     # Gate B: JSON with CRLF, a key line with trailing spaces past 200 characters, a long line
                     # that ends in a JSON key that opens an object
                     f'{{\r\n "access": {{\r\n  "tokens": {c}', "access:" + " " * 250 + f"\n  tokens_used: {c}",
                     "x" * 300 + f' "access": {{\n"tokens": {c}',
                     # a YAML list item, a TOML array table and a quoted or dotted table name (#170, the rest of it)
                     f"- access:\n    tokens: {c}", f"[[access]]\ntokens = {c}", f'["access"]\ntokens = {c}',
                     f'[server."access"]\ntokens_used = {c}', f"  - api_key:\n      tokens: {c}"):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [("SECRET", "credential")])
        for text in (f"- usage:\n    tokens: {c}", f"[[usage]]\ntokens = {c}", f'["stats"]\ntokens = {c}',
                     # Gate A: a YAML list item's sibling is no child; a dot inside a quoted table name is no path dot
                     f"- access:\n  tokens: {c}", f'["usage.access"]\ntokens = {c}'):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [], "a count scope or a sibling stays a count")
        self.assertEqual(self.labels(f'["api_key.v2"]\ntokens = {c}'), [("SECRET", "credential")])
        # Gate B: whitespace inside the brackets and around dots, single quotes, a quoted list key, CRLF
        for text in (f'[ "api_key.v2" ]\ntokens = {c}', f'[server . "api_key.v2"]\ntokens = {c}',
                     f'[ server."access" ]\ntokens = {c}', f"['access']\ntokens = {c}",
                     f'- "access":\n   tokens: {c}', f"- access:\n   tokens: {c}", f"[[access]]\r\ntokens = {c}"):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [("SECRET", "credential")])
        # a quoted dot keeps the count scope; a bare name with a space, an INI section or unpaired brackets is no table
        for text in (f'[ "usage.access" ]\ntokens = {c}', f'[server. "usage.access"]\ntokens = {c}',
                     f"['usage.access']\ntokens = {c}", f"[API Usage]\ntokens = {c}", f"[auth service]\ntokens = {c}",
                     f"[[access]\ntokens = {c}", f"[access]]\ntokens = {c}"):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [])
        from maisecrets.detection.value_checks import _parent_key
        for text, key in ((f"- usage:\n    tokens: {c}", "usage"), (f"[[usage]]\ntokens = {c}", "usage"),
                          (f'["stats"]\ntokens = {c}', "stats"), (f'[server."api_key.v2"]\ntokens = {c}', "api_key.v2"),
                          (f"- access:\n  tokens: {c}", None)):
            with self.subTest(parent=text):
                self.assertEqual(_parent_key(text, text.index("\n") + 1), key)
        # a count scope, a plain object, a nested count table and a key line longer than a key line stay counts;
        # #175: `token`, the singular, names no credential above a usage block
        for text in (f"usage:\n  tokens: {c}", f"[usage]\ntokens = {c}", f'{{\n "usage": {{\n  "tokens": {c}\n }}\n}}',
                     f"{{\n  \"tokens\": {c}\n}}", f"[access]\n  [usage]\ntokens = {c}", f"user:\n  tokens: {c}",
                     '{"token": {"tokens_used": ' + c + '}}', f"tokens: {c}"):
            with self.subTest(text=text[:40]):
                self.assertEqual(self.labels(text), [])
        # the known limit: a sibling between the key and the label hides the key (#170 stays open for it)
        self.assertEqual(self.labels(f"access:\n  name: x\n  tokens: {c}"), [])
        # a label on the line before the value: the key above that label names it too
        self.assertEqual(self.labels(f"access:\n  tokens:\n    {c}"), [("SECRET", "credential")])

    def test_a_credential_label_and_an_unknown_label_differ(self):
        c = self.COUNT
        for text in (f"access_tokens: {c}", f"auth_tokens: {c}", f"session-tokens: {c}", f"access.tokens: {c}",
                     f"password: {c}", f"api_token: {c}", f"token: {c}", f'{{"secret": "{c}"}}'):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [("SECRET", "credential")])
        # the last text is found in a decoded copy (&quot;): the label must survive the copy and the merge; the
        # case and a line break the keyword rule takes do not make a count label a credential (Gate A)
        for text in (f"estimated_tokens: {c}", f"measured_tokens: {c}", f'{{"billed_tokens": {c}}}',
                     f"estimated_ToKeNs: {c}", f"estimated_tokens:\n {c}", f"{{&quot;estimated_tokens&quot;: {c}}}"):
            with self.subTest(text=text):
                self.assertEqual(self.labels(text), [("SECRET", "unknown")])
        # a long line before a whole label: the window cuts other text, not the label
        self.assertEqual(self.labels("x" * 90 + f" password: {c}"), [("SECRET", "credential")])

    def test_the_same_span_in_the_text_and_in_its_clean_copy_keeps_the_careful_label(self):
        """Gate A: the text reads `access` and `X_tokens` apart (a zero-width space), the clean copy reads
        accessX_tokens, a credential; both find the same digits, and the merge keeps the credential."""
        from maisecrets.detection import NO_SOURCES, Detector
        from maisecrets.detection import core
        c = self.COUNT
        text = f"access\u200bX_tokens: {c}"
        start = text.index(c)
        self.assertEqual(core.digit_label(text, start, c), "unknown", "the premise: the text alone")
        clean = text.replace("\u200b", "")
        self.assertEqual(core.digit_label(clean, clean.index(c), c), "credential", "the premise: the copy")
        self.assertEqual(self.labels(text), [("SECRET", "credential")])
        self.assertEqual([m.start for m in Detector(sources=NO_SOURCES).scan(text, channel="tool")], [start])

    def test_a_term_that_claims_the_digits_keeps_their_label(self):
        from maisecrets.detection import Detector, Match, Sources
        c = self.COUNT

        class Terms(Sources):
            def term_matches(self, text):
                i = text.find(c)
                return [Match("term:t1", "SECRET", c, i, i + len(c))] if i >= 0 else []

        found = Detector(sources=Terms()).scan(f"password: {c}", channel="tool")
        self.assertEqual([(m.kind, m.label) for m in found], [("term:t1", "credential")])

    def test_no_word_is_a_count_word_and_a_credential_word(self):
        from maisecrets.detection import value_checks
        self.assertGreater(len(value_checks._TOKEN_CREDENTIAL_WORDS), 10, "the premise: the table is read")
        self.assertEqual(set(value_checks._TOKEN_CREDENTIAL_WORDS) & set(value_checks._TOKEN_COUNT_WORDS), set())

    def test_a_value_that_is_not_only_digits_has_no_label(self):
        mixed = "k8" + "Qz4" + "Lm2" + "Vx7" + "Pw9"
        self.assertEqual(self.labels(f"api_key: {mixed}"), [("SECRET", None)])
        self.assertEqual(self.labels(f"estimated_tokens: {mixed}"), [("SECRET", None)])

    def test_the_label_reaches_the_response_of_the_contract(self):
        from maisecrets.detection import NO_SOURCES, Detector, contract
        det = Detector(sources=NO_SOURCES)
        for text, label in ((f"access_tokens: {self.COUNT}", "credential"),
                            (f"estimated_tokens: {self.COUNT}", "unknown")):
            with self.subTest(text=text):
                rows = [contract.finding(m) for m in det.scan(text, channel="tool")]
                self.assertEqual([r["provenance"].get("label") for r in rows], [label])
                request = {"contract": contract.CONTRACT, "text": text, "regions": [], "languages": [],
                           "channel": "tool"}
                answer = contract.detect(contract.parse(json.dumps(request).encode()))
                self.assertEqual([f["provenance"].get("label") for f in answer["findings"]], [label])


if __name__ == "__main__":
    unittest.main()
