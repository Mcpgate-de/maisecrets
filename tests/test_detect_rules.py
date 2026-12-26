"""The detector (detect.py): rule loaders, validators, placeholders, context words, the scanner's
overlap and extension rules, the label on the next line, the keyword window, and two corpora.

Run: python3 -m unittest tests.test_detect_rules -v
Every token is generated at run time from a seeded alphabet, so no literal sits in the tree and
the repository's own secret scan stays clean.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import string
import sys
import re
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one
# never the real store and never the keychain: the jsonfile backend in the temp home
Path(_isolate.HOME).mkdir(parents=True, exist_ok=True)
Path(_isolate.HOME, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import checksums, detect, hooks  # noqa: E402
import _auth_scheme_corpus  # noqa: E402

AN = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
_R = random.Random(11)


def rnd(n: int, alphabet: str = AN, r: random.Random = _R) -> str:
    return "".join(r.choice(alphabet) for _ in range(n))


def scan(text: str, **kw) -> list[detect.Match]:
    """detect.scan with every `§` removed first. A `§` splits a credential keyword in this file,
    so the CI scan of the tree (`no_secrets_in_tree`) does not take the corpus for secrets."""
    return detect.scan(text.replace("§", ""), **kw)


def _mixed(n: int, seed: int) -> str:
    """A value that reads like a password: a capital first, then letters in both cases with a digit
    in every third place. Generated here: a fixed literal of this shape in the file was read as a
    shipped credential by the Anthropic directory (2026-09-27)."""
    r = random.Random(seed)
    out = []
    for i in range(n):
        if i == 0:
            out.append(r.choice(string.ascii_uppercase))
        elif i % 3 == 2:
            out.append(r.choice("23456789"))
        else:
            out.append(r.choice(string.ascii_letters.replace("l", "").replace("O", "")))
    return "".join(out)


PW12, PW16, PW18, PW11 = _mixed(12, 1), _mixed(16, 2), _mixed(18, 3), _mixed(11, 4)
# a pass phrase with a space, and one with a symbol, in the place of two well-known passwords
PHRASE, SYMBOL = _mixed(7, 5).lower() + " " + _mixed(6, 6).lower(), _mixed(9, 7) + "&" + "3"


def kinds(text: str, **kw) -> list[tuple[str, str]]:
    return [(m.kind, m.value) for m in scan(text, **kw)]


def luhn_complete(body: str) -> str:
    """Append the Luhn check digit (independent of detect._luhn_ok)."""
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:            # these are doubled once the check digit is appended
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return body + str((10 - total % 10) % 10)


def iban_complete(cc: str, bban: str) -> str:
    """Compute the ISO 13616 check digits (independent of detect._iban_ok)."""
    num = "".join(str(int(c, 36)) for c in bban + cc + "00")
    return f"{cc}{98 - int(num) % 97:02d}{bban}"


def tax_id_check(first10: str) -> str:
    """ISO 7064 MOD 11,10 check digit (independent of detect._de_tax_id_ok)."""
    p = 10
    for ch in first10:
        s = (int(ch) + p) % 10
        p = ((s if s else 10) * 2) % 11
    return str((11 - p) % 10)


# ------------------------------------------------------------------ loaders --
class RuleLoaderTests(unittest.TestCase):
    def test_betterleaks_rules_are_secret_rules_with_their_filters(self):
        rules = detect._load_betterleaks()
        self.assertGreater(len(rules), 350)
        self.assertEqual({r.type for r in rules}, {"SECRET"})
        self.assertEqual(len({r.id for r in rules}), len(rules))
        self.assertTrue(all(r.drop is not None for r in rules), "the global filter applies to every rule")
        for r in rules:
            with self.subTest(rule=r.id):
                r.regex.search("")

    def test_generic_api_key_keeps_its_gitleaks_form_with_its_allowlists(self):
        rules = detect._load_own_secret_rules()
        self.assertEqual(rules[0].id, "generic-api-key")
        loaded = {r.id for r in detect._load_betterleaks()}
        self.assertFalse({r.id for r in rules} & loaded, "an own rule never shares an id with betterleaks")
        by_id = {r.id: r for r in rules}
        generic = by_id["generic-api-key"]
        self.assertEqual(generic.entropy, 3.5)
        self.assertIn("token", generic.keywords)
        self.assertTrue(all(k == k.lower() for r in rules for k in r.keywords))
        self.assertTrue(all(s == s.lower() for s in generic.stopwords))
        self.assertIn("line", {t for _, t in generic.allow_regexes})
        # RE2 flags and anchors are rewritten for Python: every regex compiles
        for r in rules:
            with self.subTest(rule=r.id):
                r.regex.search("")

    def test_re2_flags_move_to_the_front_and_z_becomes_Z(self):
        self.assertEqual(detect._re2_to_python(r"abc(?i)def\z"), r"(?i)abcdef\Z")
        self.assertEqual(detect._re2_to_python(r"plain"), "plain")

    def test_presidio_regions_are_opt_in(self):
        generic = {r.id.split("#")[0] for r in detect._load_presidio(("generic",))}
        with_de = {r.id.split("#")[0] for r in detect._load_presidio(("generic", "de"))}
        with_us = {r.id.split("#")[0] for r in detect._load_presidio(("generic", "us"))}
        self.assertIn("iban", generic)
        self.assertFalse(any(i.startswith("de-") for i in generic))
        self.assertIn("de-tax-id", with_de)
        self.assertIn("aba-routing", with_us)
        self.assertNotIn("aba-routing", with_de)
        self.assertFalse(generic & detect.PRESIDIO_SKIP)

    def test_presidio_region_is_derived_from_the_recognizer_id(self):
        for rec, region in [("de-tax-id", "de"), ("us-ssn", "us"), ("nhs", "uk"), ("aba-routing", "us"),
                            ("iban", "generic"), ("credit-card", "generic"), ("abc-x", "generic")]:
            with self.subTest(rec=rec):
                self.assertEqual(detect.presidio_region(rec), region)

    def test_presidio_rules_carry_type_validator_and_weakness(self):
        rules = {r.id: r for r in detect._load_presidio(("generic", "de"))}
        self.assertEqual((rules["iban"].type, rules["iban"].validator, rules["iban"].require_context),
                         ("IBAN", "iban", False))
        self.assertEqual(rules["credit-card"].type, "CARD")
        self.assertTrue(rules["de-tax-id"].require_context)            # a plain digit run
        self.assertTrue(rules["de-fuehrerschein"].score < 1.0)
        self.assertIn("de-social-security#0", rules)                   # several patterns: numbered ids
        self.assertIn("de-social-security#1", rules)
        self.assertNotIn("de-id-card#0", rules)                        # REGIONAL_RULES: no check digit printed
        self.assertTrue(all(r.whole_match for r in rules.values()))
        self.assertTrue(all(c == c.lower() for r in rules.values() for c in r.context))

    def test_detect_secrets_rules_know_the_german_labels(self):
        rules = detect._load_detect_secrets()
        self.assertTrue(all(r.validator == "ds_value" and r.type == "SECRET" for r in rules))
        basic = [r for r in rules if r.id == "ds-basic-auth"][0]
        self.assertEqual(basic.keywords, ())
        self.assertNotIn("kennw", detect._load_detect_secrets(("en",))[0].keywords)
        colon = [r for r in detect._load_detect_secrets(("en", "de")) if r.id == "ds-keyword-colon"][0]
        self.assertIn("kennw", colon.keywords)
        from maisecrets.regions import load_labels
        for lab in load_labels("de"):
            self.assertIn(lab.regex, colon.regex.pattern)

    def test_prefix_rules_skip_comments_and_blank_lines(self):
        rules = detect._load_prefixes()
        ids = [r.id for r in rules]
        self.assertIn("gitlab-runner-token", ids)
        self.assertFalse(any(i.startswith("#") for i in ids))
        text = (detect.RULES_DIR / "prefixes.txt").read_text(encoding="utf-8")
        live = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(len(rules), len(live))

    def test_rule_order_is_own_secrets_then_detect_secrets_betterleaks_presidio_then_own_pii(self):
        ids = [r.id for r in detect.rules()]
        pos = {i: n for n, i in enumerate(ids)}
        self.assertLess(pos["url-query-secret"], pos["ds-keyword-colon"])
        self.assertLess(pos["ds-keyword-colon"], pos["generic-api-key"])
        self.assertLess(pos["generic-api-key"], pos["iban"])
        self.assertLess(pos["iban"], pos["email"])
        n = len(detect.LITERAL_RULES)   # the label and literal rules run last: they take only what no rule took
        self.assertEqual(ids[-n:], [d["id"] for d in detect.LITERAL_RULES])
        self.assertEqual(ids[-n - 4:-n], ["email", "iban-lowercase", "email-percent-encoded", "phone"])
        self.assertIs(detect.rules(), detect.rules())

    def test_a_broken_config_falls_back_to_the_default_regions(self):
        # the tests pin MAISECRETS_LOCALE=de_DE (tests/_isolate.py), so "auto" is de
        with mock.patch("maisecrets.home.load_config", side_effect=RuntimeError("broken")):
            self.assertEqual(detect._pii_regions(), ("generic", "de"))
        with mock.patch("maisecrets.home.load_config", return_value={"regions": ["us"]}):
            self.assertEqual(detect._pii_regions(), ("generic", "us"))
        with mock.patch("maisecrets.home.load_config", return_value={"regions": []}):
            self.assertEqual(detect._pii_regions(), ("generic",))

    def test_shannon_entropy(self):
        self.assertEqual(detect.shannon_entropy(""), 0.0)
        self.assertEqual(detect.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(detect.shannon_entropy("abab"), 1.0)
        self.assertAlmostEqual(detect.shannon_entropy("abcd"), 2.0)


# --------------------------------------------------------------- validators --
class ValidatorTests(unittest.TestCase):
    def test_luhn_accepts_every_completed_number_and_refuses_a_changed_check_digit(self):
        r = random.Random(1)
        for _ in range(300):
            body = rnd(r.randint(11, 18), string.digits, r)
            good = luhn_complete(body)
            bad = good[:-1] + str((int(good[-1]) + r.randint(1, 9)) % 10)
            with self.subTest(good=good):
                self.assertTrue(detect._luhn_ok(good))
                self.assertFalse(detect._luhn_ok(bad))
        self.assertTrue(detect.VALIDATORS["luhn"](" ".join(["4111"] + ["1111"] * 3)))

    def test_iban_checksum_length_and_case(self):
        r = random.Random(2)
        for _ in range(200):
            bban = rnd(r.randint(11, 30), string.digits + string.ascii_uppercase, r)
            good = iban_complete(r.choice(["DE", "GB", "FR", "NL"]), bban)
            with self.subTest(good=good):
                self.assertTrue(detect._iban_ok(good))
                # lower case holds only with the country's length: a lower-case hex digest passes mod 97 too
                self.assertEqual(detect._iban_ok(good.lower()), detect.IBAN_LENGTH[good[:2]] == len(good))
                spaced = " ".join(good[i:i + 4] for i in range(0, len(good), 4))
                self.assertTrue(detect._iban_ok(spaced))
                self.assertFalse(detect._iban_ok(good[:2] + f"{(int(good[2:4]) + 1) % 100:02d}" + good[4:]))
        self.assertTrue(detect._iban_ok(" ".join(["DE89", "3704", "0044", "0532", "0130", "00"])))
        self.assertFalse(detect._iban_ok(iban_complete("DE", "1234567890")))     # 14 characters
        self.assertFalse(detect._iban_ok(iban_complete("DE", "1" * 31)))         # 35 characters

    def test_public_ip(self):
        for ip, ok in [("93.184.216.34", True), ("172.15.0.1", True), ("172.32.0.1", True), ("193.168.1.1", True),
                       ("10.1.2.3", False), ("127.0.0.1", False), ("0.0.0.0", False), ("192.168.0.1", False),
                       ("172.16.0.1", False), ("172.31.255.255", False), ("169.254.1.1", False),
                       ("256.1.1.1", False), ("1.2.3.4/24", False), ("1.2.3", False),
                       ("2a00:1450:4001::200e", True), ("::1", False), ("::", False),
                       ("fe80::1", False), ("fc00::1", False), ("fd12:3456::1", False), ("0:0:0:0::0", False),
                       ("2a00:1450", False), ("zz::zz:zz", False),
                       # no address of a person: documentation ranges, shared, reserved, broadcast, multicast and
                       # the public resolvers (the standard library's docs and tests held 666, 2026-09-29)
                       ("192.0.2.1", False), ("198.51.100.7", False), ("203.0.113.9", False), ("2001:db8::1", False),
                       ("100.64.1.1", False), ("240.0.0.1", False), ("255.255.255.255", False), ("224.0.0.251", False),
                       ("ff02::1", False), ("8.8.8.8", False), ("1.1.1.1", False), ("2606:4700:4700::1111", False)]:
            with self.subTest(ip=ip):
                self.assertEqual(detect._public_ip(ip), ok)

    def test_an_ipv4_inside_a_teredo_or_nat64_address_decides(self):
        # ai-gateway #1764: Teredo (2001::/32 is no global range) carried a public IPv4 past the mask, and a private
        # IPv4 inside the NAT64 prefix 64:ff9b::/96 was flagged although no route leads there
        import ipaddress
        public, private = ipaddress.IPv4Address("93.184." + "216.34"), ipaddress.IPv4Address("192.168.1.1")

        def teredo(v4):     # RFC 4380: the client address is stored with each bit flipped
            return str(ipaddress.IPv6Address((0x20010000 << 96) | (int(v4) ^ 0xFFFFFFFF)))

        def nat64(v4):
            return str(ipaddress.IPv6Address((int(ipaddress.IPv6Address("64:ff9b::")) | int(v4))))
        for ip, ok in [(teredo(public), True), (teredo(private), False),
                       ("2001:0:4136:e378:8000:63bf:3fff:fdd2", False),   # RFC 4380's example carries 192.0.2.45
                       (nat64(public), True), (nat64(private), False)]:
            with self.subTest(ip=ip):
                self.assertEqual(detect._public_ip(ip), ok)

    def test_an_ipv6_address_after_a_colon_or_before_a_dotted_port_is_found(self):
        addr = "2a01:4f8:" + "c17:1a2b::7"          # a routable range, a made-up host
        for text in (f"peer :{addr} refused", f"host=[x]:{addr} down", f"{addr}.443", f"peer {addr}.53 closed",
                     f"{addr}.53.1", f"[{addr}]:443"):
            with self.subTest(text=text):
                hits = [(m.type, text[m.start:m.end]) for m in detect.scan(text, channel="tool")]
                self.assertIn(("IP", addr), hits)
        # still text: an address glued to a word before its colon, and code
        for text in (f"x:{addr}", "std::vector<int> v;", "ns::Foo::bar()", "at 12:30:45",
                     "remoteAddress: '::ffff:127.0.0.1'", "client ::ffff:10.1.2.3 connected",
                     "[::ffff:10.0.0.5]:8080", "from ::FFFF:172.17.0.1 port 5000"):
            with self.subTest(text=text):
                self.assertEqual([m for m in detect.scan(text, channel="tool") if m.type == "IP"], [])
        # three dotted numbers behind it are an embedded IPv4: the whole address is one hit, not its first part
        embedded = "64:ff9b::" + "93.184.216.34"
        self.assertEqual([embedded[m.start:m.end] for m in detect.scan(embedded, channel="tool")], [embedded])

    def test_a_dotted_date_and_time_after_a_year_is_no_address(self):
        # a Received header: the date and time in the message id gave an IP hit (#34, field case 2026-11-08)
        stamp = "11.08" + ".10.20"
        for text in ("Received: by mx.example.com with SMTPS id a0b1c2d3e4f5.48.2026." + stamp + "\n",
                     "id 1999." + stamp + ".x"):
            with self.subTest(text=text[-24:]):
                self.assertEqual([m for m in detect.scan(text, channel="tool") if m.type == "IP"], [])
        # the same shape stays an address without the year before it, or when a part is no month, day, hour or minute
        for text in (f"from {stamp} port 22", f"at 2026-{stamp}", "release 2026." + "13.08" + ".10.20",
                     "build 2026." + "11.08" + ".25.20", "x 12026." + stamp):
            with self.subTest(text=text):
                self.assertEqual(len([m for m in detect.scan(text, channel="tool") if m.type == "IP"]), 1)

    def test_german_tax_id(self):
        self.assertTrue(detect._de_tax_id_ok("86095742719"))
        for bad in ("86095742710", "06095742719", "8609574271", "8609574271x", "11112345671"):
            with self.subTest(bad=bad):
                self.assertFalse(detect._de_tax_id_ok(bad))
        # the frequency rule: no digit more than three times in the first ten
        self.assertFalse(any(detect._de_tax_id_ok("1111234567" + str(c)) for c in range(10)))
        # a leading zero is refused although the check digit is right
        lead0 = "0609574271"
        self.assertFalse(detect._de_tax_id_ok(lead0 + tax_id_check(lead0)))
        self.assertTrue(detect._de_tax_id_ok("8609574271" + tax_id_check("8609574271")))

    def test_german_social_security_number(self):
        for good in ("65170839J003", "65 170839 J 003", "65170839j003"):
            self.assertTrue(detect._de_social_security_ok(good), good)
        for bad in ("65170839J004", "65170839J00", "651708393003", "65321339J003", "65170039J003",
                    "65171339J003"):
            with self.subTest(bad=bad):
                self.assertFalse(detect._de_social_security_ok(bad))
        # day + 50 (a second number for the same date) is a valid day; day 32 and month 13 are not,
        # whatever the check digit
        self.assertTrue(any(detect._de_social_security_ok(f"65510839J00{c}") for c in range(10)))
        self.assertTrue(any(detect._de_social_security_ok(f"65810839J00{c}") for c in range(10)))
        for invalid in ("653208", "651713", "658208", "651700"):
            with self.subTest(invalid=invalid):
                self.assertFalse(any(detect._de_social_security_ok(f"{invalid}39J00{c}") for c in range(10)))

    def test_icao_check_digit_and_the_german_document_number(self):
        # ICAO Doc 9303 Part 3 4.9: weights 7 3 1, A to Z count 10 to 35, < counts 0
        icao = checksums.icao_check_digit
        self.assertEqual(icao("".join(["L898", "902C"])), 3)        # the ICAO specimen passport number
        self.assertEqual(icao("".join(["L898", "902C<<"])), 3)
        with self.assertRaises(ValueError):
            icao("L898-902C")
        ok = checksums.de_document_ok
        body = "".join(["L898", "902C3"])
        self.assertTrue(ok(body))                                   # 9 characters as printed: no check digit
        self.assertTrue(ok(body.lower()))
        self.assertTrue(ok(body + str(icao(body))))                 # 10 as in the machine-readable zone
        self.assertFalse(ok(body + str((icao(body) + 1) % 10)))
        self.assertFalse(ok(body[:-1]))
        # BSI TR-03123-2 3.2.1: never A, B, D, E, I, O, Q, S or U
        for letter in "ABDEIOQSU":
            with self.subTest(letter=letter):
                self.assertFalse(ok("L8989" + letter + "2C3"))

    def test_german_health_insurance_number(self):
        self.assertTrue(detect._de_health_insurance_ok("A123456780"))
        self.assertTrue(detect._de_health_insurance_ok("a123456780"))
        for bad in ("A123456781", "1123456780", "A12345678", "AB23456780"):
            with self.subTest(bad=bad):
                self.assertFalse(detect._de_health_insurance_ok(bad))

    def test_german_lanr_bsnr_and_vat_id(self):
        # LANR 123456|6|01: 1*4+2*9+3*4+4*9+5*4+6*9 = 144, check (10 - 4) % 10 = 6
        self.assertTrue(detect._de_lanr_ok("123456601"))
        for bad in ("123456701", "12345660", "12345660x"):
            self.assertFalse(detect._de_lanr_ok(bad), bad)
        bsnr = detect.VALIDATORS["de_bsnr"]
        self.assertTrue(bsnr("123456789"))
        self.assertFalse(bsnr("000000000"))
        self.assertFalse(bsnr("12345678"))
        for good in ("DE123456789", "de 123.456.789", "DE-123-456-789"):
            self.assertTrue(detect._de_vat_id_ok(good), good)
        for bad in ("AT123456789", "DE12345678", "DE1234567890", "DE12345678X"):
            self.assertFalse(detect._de_vat_id_ok(bad), bad)

    def test_ds_value_filters(self):
        ok = [PW11, PHRASE, SYMBOL, "a" * 7 + "B9"]
        rejected = {
            "short": PW11[:7], "long": PW11[:3] * 90, "jinja": "{{ vault_password }}", "shell": "${DB_PASSWORD}",
            "angle": "<your password>", "percent": "%DB_PASSWORD%", "dollar": "$DB_PASSWORD",
            "call": "get_secret(name)", "index": "settings[key]", "paren": "value)1234567", "backtick": "`abc1234567`",
            "pipe": "abc | 1234567", "no alnum": "!@#$%^&*-+", "sentence": "my key 12",
            "two words": "bad payload", "identifier": "NAME_OF_SECRET", "word": "placeholder", "word 8": "ChangeMe",
            "repeated": "aaaaaaaaaa", "sequential letters": "abcdefghij", "sequential digits": "123456789",
            "own placeholder": "⟦secret_c1⟧xx", "legacy placeholder": "<SECRET_c12>",
        }
        for v in ok:
            self.assertTrue(detect._ds_value_ok(v), v)
        for why, v in rejected.items():
            with self.subTest(why=why):
                self.assertFalse(detect._ds_value_ok(v))

    def test_not_placeholder_and_person_email(self):
        np = detect.VALIDATORS["not_placeholder"]
        self.assertTrue(np(PW12))
        self.assertFalse(np("PLACEHOLDER"))
        self.assertFalse(np("<token>"))
        pe = detect.VALIDATORS["person_email"]
        self.assertTrue(pe("anna@acme.de"))
        for system in ("git@github.com", "noreply@acme.de", "Root@host.de", "mailer-daemon@x.org"):
            self.assertFalse(pe(system), system)

    def test_an_ssh_algorithm_name_is_no_person_email(self):
        # ssh -Q kex, sshd_config and ssh -vvv print name@domain (RFC 4251): the agent could not see which
        # algorithms a server offers (field report, 2026-10-27)
        pe = detect.VALIDATORS["person_email"]
        for name in ("sntrup761x25519-sha512@openssh.com", "curve25519-sha256@libssh.org",
                     "chacha20-poly1305@openssh.com", "umac-128-etm@openssh.com", "zlib@openssh.com",
                     "aes256-ctr@lysator.liu.se"):
            self.assertFalse(pe(name), name)
        # a person on such a domain has a short name with no dash and no digit; another domain stays an address
        for person in ("maintainer@openssh.com", "dev@libssh.org", "curve25519-sha256@acme.de"):
            self.assertTrue(pe(person), person)

    def test_a_validator_that_cannot_parse_its_value_rejects_the_hit(self):
        def boom(_v):
            raise ValueError("unparseable")
        with mock.patch.dict(detect.VALIDATORS, {"iban": boom}):
            self.assertEqual(kinds("IBAN " + " ".join(["DE89", "3704", "0044", "0532", "0130", "00"])), [])


# ------------------------------------------------------------- placeholders --
class PlaceholderValueTests(unittest.TestCase):
    def test_every_placeholder_value_is_recognised_in_quotes_too(self):
        for v in detect.PLACEHOLDER_VALUES:
            for form in (v, v.upper(), f'"{v}"', f"'{v}'", f"`{v}` "):
                self.assertTrue(detect.looks_like_placeholder(form), form)

    def test_placeholder_parts_and_template_names(self):
        for v in ("your_token_1234", "my-dummy-key-99", "EXAMPLEKEY123", "abc_fake123456", "PORTKEY_API_KEY",
                  "<redacted-by-ops>", "xxxxxxxx1234", "tok0000000000EXAMPLE"):
            self.assertTrue(detect.looks_like_placeholder(v), v)
        for v in (PW12, "ABC_123_DEF", PW11, "PORTKEY"):
            self.assertFalse(detect.looks_like_placeholder(v), v)

    def test_a_placeholder_word_inside_a_random_token_is_chance_not_a_placeholder(self):
        # a random GitHub token holds fAKe or DuMmy in its body about once in 20,000; it was let
        # through as a placeholder (windows-latest, 2026-09-27)
        for word in ("fAKe", "DuMmy", "SaMPle", "eXaMpLe", "BoGuS"):
            with self.subTest(word):
                token = "ghp_" + (rnd(8) + "Q" + word + "7" + rnd(40))[:36]
                self.assertFalse(detect.looks_like_placeholder(token), token)
                self.assertEqual([v for _, v in kinds(f"GITHUB_TOKEN={token}")], [token])
                self.assertEqual(kinds(f"see {token} here"), [("github-pat", token)])

    def test_a_secret_shaped_placeholder_is_never_a_hit(self):
        # the key of the AWS documentation, decoded at run time: the directory scanner joins string
        # pieces and read "AKIA" + "…" + "EXAMPLE" as a literal credential (2026-09-27)
        aws_doc = bytes.fromhex("414b4941494f53464f444e4e374558414d504c45").decode()
        for text in (f"id {aws_doc}", "password = changeme", "password = YOUR_DB_PASSWORD",
                     'api_key = "your_api_key_here_123"', "token: dummy-" + rnd(20)):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_span_that_holds_our_placeholder_is_never_a_hit(self):
        for text in ("password = ⟦SECRET_c1⟧", "curl -u app:⟦SECRET_c1⟧ https://example.org",
                     "password = <SECRET_c2>", "https://user:<SECRET_c3>@example.org/x",
                     "Authorization: Bearer ⟦SECRET_c4⟧", "api_key: ⟦SECRET_c5:ab•••⟧", "secret: ⟦SECRET_c6⟧"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_legacy_placeholder_inside_a_longer_value_is_not_a_hit(self):
        self.assertEqual(kinds("password = pre<SECRET_c7>post9"), [])


# ------------------------------------------------------------ context words --
class ContextWordTests(unittest.TestCase):
    def test_a_context_word_counts_only_as_a_whole_word(self):
        self.assertEqual(kinds("Ort: 10115"), [("de-plz", "10115")])
        self.assertEqual(kinds("PLZ 10115"), [("de-plz", "10115")])
        self.assertEqual(kinds("Report 10115"), [])
        self.assertEqual(kinds("Sportort 10115"), [])
        self.assertEqual(kinds("Ortsname 10115"), [])
        self.assertFalse(detect._has_context_word("anything", ()))

    def test_a_digit_run_needs_its_context_word_near_the_value(self):
        tax = "86095742719"
        self.assertEqual(kinds(f"Steuer-ID: {tax}"), [("de-tax-id", tax)])
        self.assertEqual(kinds(f"{tax} ist meine Steuer-ID"), [("de-tax-id", tax)])
        self.assertEqual(kinds(tax), [])
        # the word is in the text, but more than 80 characters before the value
        self.assertEqual(kinds("Steuer-ID bitte. " + "x " * 60 + tax), [])

    def test_a_weak_card_shape_needs_a_context_word_near_it(self):
        card = " ".join(["4929", "1844", "0817", "2239"])   # synthetic, not in rules/public_test_values.txt
        self.assertFalse(detect.is_public_test_value(card, "CARD"))
        self.assertEqual(kinds(f"card {card}"), [("credit-card", card)])
        self.assertEqual(kinds(card), [])
        self.assertEqual(kinds("card " + "x " * 60 + card), [])
        self.assertEqual(kinds("visa " + card[:-1] + "2"), [])       # context, but not a Luhn number

    def test_german_identifiers_with_their_context(self):
        for text, kind, value in [("Rentenversicherungsnummer 65170839J003", "de-social-security#0", "65170839J003"),
                                  ("Personalausweis L898902C3", "de-id-card", "L898902C3"),
                                  ("Reisepass L898902C3", "de-passport", "L898902C3"),
                                  ("Krankenversichertennummer A123456780", "de-health-insurance", "A123456780"),
                                  ("LANR 123456601", "de-lanr", "123456601"),
                                  ("USt-IdNr DE123456789", "de-vat-id#0", "DE123456789")]:
            with self.subTest(kind=kind):
                self.assertEqual(kinds(text), [(kind, value)])
        self.assertEqual(kinds("kvnr A123456781"), [])                 # wrong check digit


# ------------------------------------------------------------ scanner rules --
class ScanRuleTests(unittest.TestCase):
    GLPAT = "glpat-" + rnd(20)

    def test_contains_secret_asks_for_a_secret_type_only(self):
        self.assertTrue(detect.contains_secret(f"token {self.GLPAT}"))
        self.assertFalse(detect.contains_secret("mail anna.berg@acme.de and IBAN "
                                                + " ".join(["DE89", "3704", "0044", "0532", "0130", "00"])))
        self.assertFalse(detect.contains_secret(""))

    def test_enabled_limits_the_rules(self):
        text = f"token {self.GLPAT} mail anna.berg@acme.de"
        self.assertEqual({k for k, _ in kinds(text)}, {"gitlab-pat", "email"})
        self.assertEqual(kinds(text, enabled={"gitlab-pat"}), [("gitlab-pat", self.GLPAT)])
        self.assertEqual(kinds(text, enabled={"email"}), [("email", "anna.berg@acme.de")])
        self.assertEqual(kinds(text, enabled=set()), [])
        self.assertEqual(detect.scan(""), [])

    def test_a_url_password_with_no_user_is_a_secret(self):
        pw = rnd(14, AN)
        self.assertEqual(kinds(f"REDIS_URL=redis://:{pw}@cache.example.org:6379/0"), [("url-password-no-user", pw)])
        self.assertEqual(kinds(f"rediss://:{pw}@cache.internal:6380"), [("url-password-no-user", pw)])
        # an encoded $ or { inside a real password stays a value, and so does a half reference or an impossible
        # date (codex, Opus review of 0.6.8)
        for enc in (pw[:4] + "%24" + pw[4:], pw[:4] + "%7B" + pw[4:], "%24%7BREDIS_PASS", "%24REDIS_PASS%7D",
                    "2026-99-08", "2026-10-08T99", "2026-02-31", "2026-04-31", "2025-02-29", "0000-01-01"):
            with self.subTest(enc=enc):
                self.assertEqual(kinds(f"redis://:{enc}@cache:6379"), [("url-password-no-user", enc)])
        # a reference, a default word, a short value and a port stay text
        for text in ("redis://:${REDIS_PASSWORD}@redis:6379", "redis://:changeme@localhost", "redis://:pw@localhost",
                     "see https://:443@x", "redis://:%24%7BREDIS_PASSWORD%7D@localhost", "redis://:2026-10-08@x",
                     "redis://:%24REDIS_PASSWORD@localhost", "redis://:2024-02-29@x"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])
        self.assertEqual(kinds(f"postgres://app:{pw}@db.example.org/app"), [("ds-basic-auth", pw)],
                         "with a user the detect-secrets rule keeps the span")

    def test_a_url_password_before_a_host_with_a_dot_is_a_secret_and_no_address(self):
        # issue #39: where ds-basic-auth refused the value, the e-mail rule took <password>@host.with.dot as an address;
        # the password of a URL is a SECRET over the password alone, whatever the host
        for pw in ("geheim" + "123", "S3cr3t" + "!x", "Pass" + "w0rd"):
            for host in ("host.with.dot", "db.shop-test.de:5432"):
                text = f"db: postgres://admin:{pw}@{host}/app"
                with self.subTest(pw=pw, host=host):
                    self.assertEqual(kinds(text), [("ds-basic-auth", pw)])
                    self.assertEqual(kinds(text, channel="tool"), [("ds-basic-auth", pw)])
        # a placeholder, a password equal to the user and a documented host (the address there was no hit either)
        # stay text, as ds-basic-auth leaves them; a URL with a user and no password keeps its address
        for text in ("https://user:secret@host.with.dot/", "https://user:changeme@host.with.dot/",
                     "amqp://guest:guest@mq.shop-test.de/", "https://user:" + "pa" + "ss@example.com/path",
                     "https://app:x@api.example.net/"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])
        mail = "dana.okafor" + "@mailbox-test.net"
        self.assertEqual(kinds("ftp://" + mail + "/pub"), [("email", mail)])
        self.assertEqual(kinds("mail " + mail + " or http://example.org"), [("email", mail)])
        # a password under 6 characters, or with ds-basic-auth off, keeps the EMAIL hit it had before 0.9.4 (review of
        # the branch: the short password of a URL stayed in clear)
        short = "jx" + "ne"
        for text, at in (("https://admin:" + short + "@corp.demo-firma.de/", short + "@corp.demo-firma.de"),
                         ("scheme://user:" + "pa" + "ss@host.with.dot/", "pa" + "ss@host.with.dot")):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [("email", at)])
        long_pw = "geheim" + "123"
        self.assertEqual(kinds("https://admin:" + long_pw + "@corp.demo-firma.de/", enabled={"email"}),
                         [("email", long_pw + "@corp.demo-firma.de")])

    def test_an_address_with_a_sign_or_digits_glued_to_its_end_is_found_and_they_stay_outside(self):
        # gateway shadow comparison (#39 follow-up): an underscore, a run of hyphens, a phone number without its space
        # and a CJK letter after the last label dropped the whole address
        mail = "jo.demo" + "@demo-firma.de"
        for text, want in ((mail + "0151 2345678", mail), (mail + "-----", mail), ("_" + mail + "_", "_" + mail),
                           (mail + "- weiter", mail), ("Mail: " + mail + "_alt", mail), (mail + "まで", mail)):
            with self.subTest(text=text):
                self.assertEqual([(k, v) for k, v in kinds(text) if k == "email"], [("email", want)])

    def test_a_host_label_that_goes_on_or_a_glued_letter_ends_no_address(self):
        # 2026-09-26: the alphabetic last label must not end inside a label (a login at a host: user@host.dev-box is no
        # address at host.dev), and 0.6.24: a Latin, Cyrillic or Greek letter glued to the address ends nothing
        for text in ("build" + "@web-01.prod-2", "deploy" + "@host.dev-box", "user" + "@mail.server2",
                     "user" + "@host.de0151x", "jo.demo" + "@demo-firma.de\u00e9", "jo.demo" + "@demo-firma.de\u0436a",
                     "lodash" + "@4.17.21"):
            with self.subTest(text=text):
                self.assertEqual([k for k, _ in kinds(text) if k == "email"], [])

    def test_the_key_id_in_a_sigv4_credential_scope_is_not_a_secret(self):
        kid = "AKIA" + rnd(16, string.ascii_uppercase + "234567")       # base32, as the aws-access-token rule reads it
        scope = f"{kid}%2F20261008%2Feu-central-1%2Fs3%2Faws4_request"
        for text in (f"https://b.s3.amazonaws.com/k?X-Amz-Credential={scope}&X-Amz-Signature=" + "9f3c" * 16,
                     f"https://b.s3.amazonaws.com/k?x-amz-algorithm=AWS4&X-Amz-Credential%3D{scope}",
                     f"https://b.s3.amazonaws.com/k?x-amz-credential={scope}&x-amz-signature=" + "9f3c" * 16,
                     f"Authorization: AWS4-HMAC-SHA256 Credential={kid}/20261008/eu-central-1/s3/aws4_request"):
            with self.subTest(text=text[:40]):
                self.assertEqual(kinds(text), [])
        # the same id anywhere else stays a hit: it shows where the secret half is (and the premise of the cases)
        # a bare Credential= with no date/region/service/aws4_request scope is no SigV4 scope (codex review of 0.6.8)
        for text in (f"aws_access_key_id = {kid}", f"export AWS_ACCESS_KEY_ID={kid}", f"id {kid} in a note",
                     f"Credential={kid}", f"Credential={kid} and more", f"X-Amz-Credential={kid}&x=1",
                     f"Credential={kid}/20261008/eu-central-1/s3/aws4_requestX",
                     f"Credential={kid}/20261008/eu-central-1/s3/aws4_request_extra",
                     *(f"Credential={kid}/20261008/eu-central-1/s3/aws4_request{tail}"
                       for tail in (".x", ":x", "%41", "/x", "%2Fx"))):
            with self.subTest(text=text[:40]):
                self.assertEqual(kinds(text), [("aws-access-token", kid)])

    def test_the_first_rule_to_claim_a_span_wins(self):
        ghp = "ghp_" + rnd(36)
        # detect-secrets runs before betterleaks: the keyword rule claims the span of the github token
        self.assertEqual(kinds(f"password = {ghp}"), [("ds-keyword-equal-signs", ghp)])
        self.assertEqual(kinds(f"password = {ghp}", enabled={"github-pat"}), [("github-pat", ghp)])

    def test_results_are_leftmost_first_and_never_overlap(self):
        r = random.Random(4)
        pieces = [lambda: "glpat-" + rnd(20, AN, r), lambda: "ghp_" + rnd(36, AN, r),
                  lambda: f"password = {rnd(14, AN, r)}", lambda: "anna.berg@acme.de", lambda: "93.184.216.34",
                  lambda: "IBAN " + iban_complete("DE", rnd(18, string.digits, r)), lambda: "+49 170 1234567",
                  lambda: "Bearer " + rnd(24, AN, r), lambda: "https://x.org/?token=" + rnd(16, AN, r),
                  lambda: "plain words", lambda: "\n"]
        for _ in range(40):
            text = " ".join(r.choice(pieces)() for _ in range(12))
            ms = detect.scan(text)
            with self.subTest(text=text[:80]):
                self.assertEqual([m.start for m in ms], sorted(m.start for m in ms))
                for a, b in zip(ms, ms[1:]):
                    self.assertLessEqual(a.end, b.start)
                for m in ms:
                    self.assertEqual(text[m.start:m.end], m.value)
                self.assertGreaterEqual(len(ms), 1)

    def test_a_fixed_length_shape_runs_to_the_end_of_the_token_up_to_128_more(self):
        self.assertEqual(kinds(f"x {self.GLPAT}-tail_9 y"), [("gitlab-pat", self.GLPAT + "-tail_9")])
        self.assertEqual(kinds(f"x {self.GLPAT}.rest"), [("gitlab-pat", self.GLPAT)])
        long = self.GLPAT + "Q" * 200
        self.assertEqual([len(v) for _, v in kinds(f"x {long} y")], [len(self.GLPAT) + 128])

    def test_a_label_takes_the_next_non_empty_line(self):
        v = PW12
        for text in ("passwort:\n" + v, "passwort:\n\n\n" + v, "password =\n" + v, "Secret:\r\n" + v):
            with self.subTest(text=text):
                self.assertIn(v, [val for _, val in kinds(text)])
        self.assertEqual(kinds("passwort:\n\n\n"), [])                  # a label at the end of the text

    def test_a_hit_from_the_label_pair_starts_in_the_next_line(self):
        # the pair would read "abc:\n<value>" as one value; only a hit that starts after the label counts
        for text in ("pass§word: abc:\n" + PW11, "sec§ret: xy1:\n\n" + PW12,
                     "pass§word: \"abc:\n" + PW11 + "\""):
            with self.subTest(text=text):
                self.assertFalse([v for _, v in kinds(text) if "\n" in v])

    def test_code_that_ends_in_a_colon_does_not_take_the_next_line(self):
        v = PW11 + "1"
        for code in ('if kind != "SECRET":\n    ' + v, "class Secret:\n    " + v, "def secret():\n    " + v,
                     "if value is not secret:\n    " + v, "if n >= min_secret:\n    " + v,
                     "while pwd <= secret:\n    " + v, 'elif mode == "secret":\n    ' + v):
            with self.subTest(code=code[:24]):
                self.assertEqual(kinds(code), [])
        for text in ("for the db, password:\n" + v, "if needed, passwort:\n" + v, "while you wait, secret:\n" + v,
                     "is it the password:\n" + v, "class notes, secret:\n" + v):
            with self.subTest(text=text[:24]):
                self.assertEqual(kinds(text), [("ds-keyword-colon", v)])

    def test_german_labels(self):
        v = PW12
        for label in ("passwort", "Passwort", "KENNWORT", "geheimnis", "Schlüssel", "schluessel", "Zugangsdaten",
                      "db_passwort"):
            for sep in (": ", " = ", ":\n"):
                with self.subTest(label=label, sep=sep):
                    self.assertIn(v, [val for _, val in kinds(label + sep + v)])
        # the product's own name holds "secret" and is never a detect-secrets label
        self.assertEqual([k for k, _ in kinds("maisecrets: " + v) if k.startswith("ds-")], [])
        self.assertEqual(kinds("/maisecrets:shortcut"), [])


# ------------------------------------------------------------ keyword window --
class KeywordWindowTests(unittest.TestCase):
    """_windowed must find exactly what the regex finds over the whole text."""

    rule = next(r for r in detect.rules() if r.id == "generic-api-key")
    kw = detect._WINDOWED["generic-api-key"]
    WORDS = ["the", "api", "key", "token", "password", "secret", "auth", "access", "credential", "value", "=", ":",
             "=>", ",", "'", '"', "\n", "\r\n", "\n\n", "\r\n\r\n", "   ", "\t", "x" * 45, "a.b-c_d" * 8, "keyboard",
             "monkey", "api_version", "==", ";"]

    def _text(self, r: random.Random, target: int) -> str:
        out, n = [], 0
        while n < target:
            if r.random() < 0.15:
                # a keyword, up to 3 whitespace, a separator, up to 5 whitespace, a value
                ws = [" ", "\t", "\n", "\r\n", "'"]
                sep = "".join(r.choice(ws) for _ in range(r.randint(0, 3))) + r.choice(["=", ":", "=>", ","])
                sep += "".join(r.choice(ws) for _ in range(r.randint(0, 5)))
                t = r.choice(["password", "token", "api_key", "secret"]) + sep + rnd(r.randint(10, 40), AN, r)
            elif r.random() < 0.2:
                t = rnd(r.randint(8, 40), "abcdefXYZ0123456789+/=-_.", r)
            else:
                t = r.choice(self.WORDS)
            out.append(t + r.choice([" ", "", "\n", "-"]))
            n += len(out[-1])
        return "".join(out)[:target]

    def _spans(self, it):
        return [(m.start(), m.end(), m.start(1), m.end(1)) for m in it]

    def test_the_window_finds_what_the_whole_text_regex_finds(self):
        r = random.Random(9)
        for i in range(120):
            text = self._text(r, r.choice([300, 4095, 4096, 4097, 4600]))
            with self.subTest(i=i):
                self.assertEqual(self._spans(detect._windowed(self.rule, self.kw, text)),
                                 self._spans(self.rule.regex.finditer(text)))

    def test_a_value_up_to_eight_line_breaks_after_its_keyword(self):
        value = PW18
        filler = "filler text. " * 400
        for before in range(4):
            for after in range(6):
                sep = "\n" * before + ":" + "\n" * after
                text = filler + "password" + sep + value + "\n" + "y" * 50
                with self.subTest(before=before, after=after):
                    self.assertEqual(self._spans(detect._windowed(self.rule, self.kw, text)),
                                     self._spans(self.rule.regex.finditer(text)))

    def test_scan_gives_the_same_hits_with_and_without_the_window(self):
        r = random.Random(10)
        for i in range(25):
            text = self._text(r, r.choice([4097, 5000]))
            windowed = kinds(text, enabled={"generic-api-key"})
            with mock.patch.dict(detect._WINDOWED, clear=True):
                whole = kinds(text, enabled={"generic-api-key"})
            with self.subTest(i=i):
                self.assertEqual(windowed, whole)


# --------------------------------------------------------- label value ends --
class LabelValueTests(unittest.TestCase):
    """What a detect-secrets keyword rule takes as the value after `password:` / `api_key=`."""

    MAIL = "anna.berg@acme.de"

    def test_an_unquoted_value_ends_at_the_first_whitespace(self):
        pw = "wwdwewrw" + "rwrwrwwr"   # assembled: a literal after pw = is a password to the repo scan
        for text, expected in [
            (f"password:{pw} and {self.MAIL}", [("SECRET", pw), ("EMAIL", self.MAIL)]),
            (f"password:{pw} {self.MAIL}", [("SECRET", pw), ("EMAIL", self.MAIL)]),
            ("pass§wort: Sommer2026! bitte", [("SECRET", "Sommer2026!")]),
            ("api§_key=abc§123XYZdef extra words", [("SECRET", "abc" + "123XYZdef")]),
            ("pass§word = " + PW11 + ", user = bob", [("SECRET", PW11)]),
            ("pass§wort:\nSommer2026! bitte schnell", [("SECRET", "Sommer2026!")]),
        ]:
            with self.subTest(text=text):
                self.assertEqual([(m.type, m.value) for m in scan(text)], expected)

    def test_a_quoted_value_keeps_its_spaces(self):
        self.assertEqual(kinds('pass§word: "correct horse9"'), [("ds-keyword-colon", "correct horse9")])
        self.assertEqual(kinds("pass§word = 'correct horse9'"), [("ds-keyword-equal-signs", "correct horse9")])
        # the unquoted form ends at the space ("correct" alone is then too short for a value)
        self.assertFalse([v for _, v in kinds("pass§word: correct horse9") if " " in v])
        # a quoted phrase is judged whole, never cut at its first space
        cut = [v for _, v in kinds('pass§word: "correct horse battery"') if v in ("correct", "correct horse")]
        self.assertFalse(cut)

    def test_a_short_value_glued_to_its_label_counts(self):
        # field report, 2026-09-27: a 7-letter password glued to "pass:" passed; 8 characters were the floor
        for text, value in (("pass§:" + PW11[:7], PW11[:7]), ("pass§word=" + PW11[:6], PW11[:6]),
                            ("a@b.c pass§:" + PW11[:7].lower(), PW11[:7].lower())):
            with self.subTest(text=text):
                self.assertEqual([v for _, v in kinds(text)], [value])
        # with a space between them the floor of the keyword rules stays 8: "password: string" is prose in API docs.
        # A value that is no word is a password at 4 characters and more (label-pw-literal, 0.6.16)
        self.assertEqual(kinds("pass§word: string"), [])
        self.assertEqual([k for k, _ in kinds("pass§word: " + PW11[:7])], ["label-pw-literal"])
        self.assertEqual([x for x in kinds("pass§:" + PW11[:5]) if x[0] != "label-pw-literal"], [],
                         "5 characters are too few for a keyword rule in any case")
        # a colon inside our own placeholder is no label
        self.assertEqual(kinds("api§_key: ⟦SECRET_c5:ab•••⟧"), [])
        # a type, a keyword or a camelCase name glued to a label is code, not a value (final review, 2026-09-28)
        for text in ("pass§word:string", "{pass§word:string, tok§en:number}", "pass§word:boolean", "sec§ret=config",
                     "api§_key=apiKey", "auth§_token=Bearer"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_prose_after_a_label_is_still_not_a_value(self):
        for text in ("secret: very important", "api_key: Add API key", '"api_key_label": "Add API key"',
                     "the token expired yesterday"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_capitalised_word_that_starts_a_sentence_is_not_a_value(self):
        # both lines are in this repository (harness/run.py, the rotation reference)
        for text in ("# the model reads a file that holds a sec§ret: PostToolUse must redact it",
                     "- Webhook signing sec§ret: Developers, Webhooks, the endpoint, Roll sec§ret."):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])
        # at the end of the line nothing was cut: one word is still the value
        self.assertEqual(kinds("pass§wort: Sommerwiese"), [("ds-keyword-colon", "Sommerwiese")])

    def test_code_after_a_colon_is_not_a_value(self):
        # `if not token: continue` stored the statement word, and every later text with it was redacted,
        # this repository's own code included (field report, 2026-09-29)
        for text in ("        if not tok§en: continue", "            if not sec§ret: continue",
                     "    if tok§en is None: return", "while not pass§word: break", "if not api§_key: raise",
                     "except Error as sec§ret: pass", "pass§word: continue"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_reserved_word_after_a_secret_label_is_not_a_value(self):
        # Mcpgate-de/maisecrets#29: a reserved word of TypeScript or SQL after a secret name in source code was taken
        # for a secret, stored, and masked in every later file that holds the word
        for text in ("const sec§ret = readonly;", "let pass§word = function;", "const api§Key = abstract;",
                     "pass§word: DISTINCT", "const sec§ret = INTERVAL;", "pass§word: interval",
                     "api§_key=unsigned", "sec§ret = nullptr;", "tok§en = None", "pass§word: excluded"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_value_that_only_holds_a_reserved_word_stays_a_value(self):
        # #29 is narrow: the whole value, as code writes it. A strong value, a reserved word inside a longer value and
        # a reserved word in another case stay values
        for value in (PW12, "readonly" + PW11[:5], PW11[:4] + "function", "Readonly", "Function"):
            for form in ("const sec§ret = {v};", "pass§word: {v}"):
                with self.subTest(form=form, value=value):
                    self.assertIn(value, [m.value for m in scan(form.format(v=value))])

    def test_a_line_that_starts_like_code_still_carries_its_value(self):
        # a check of the whole line ("it opens a block") skipped every one of these (review, 2026-09-29)
        v = "Xk9" + "mQ2vLp8r"
        for text in ("with pass§word: {v}", "for staging use pass§word: {v}", "if you need it, pass§word: {v}",
                     "try pass§word: {v}", "else pass§word: {v}", "while testing, api§_key: {v}",
                     "if env == 'prod': pass§word = '{v}'", "        if not tok§en: {v}"):
            with self.subTest(text=text):
                self.assertIn(v, [m.value for m in scan(text.format(v=v))])

    def test_one_lowercase_word_before_more_prose_stays_a_value(self):
        # "Sec§rets: connectors and plugins" is prose, but a lowercase value can be a random password
        # ("To§ken: abbabaabab, thanks", tests/detection_matrix.py) and a real word ("password:<word> and
        # <address>" leaked once as prose, 2026-09-27). Without a dictionary the two cannot be told apart:
        # the false positive is the cheaper error (decision, 2026-09-29). A word before the label makes it a
        # sentence (#26, below)
        self.assertEqual(kinds("Sec§rets: connectors and plugins"), [("ds-keyword-colon", "connectors")])
        self.assertEqual(kinds("pass§word: hunter2hunter2 please"), [("ds-keyword-colon", "hunter2hunter2")])

    def test_one_word_of_a_language_after_the_word_secret_is_prose(self):
        # field report Mcpgate-de/maisecrets#26: a French word after "secret:" was masked; English and Spanish too.
        # An article with a capital at the start of the line or after a full stop, and the sentence ends after the word
        for text in ("Le sec§ret: travailler un peu chaque jour.", "The sec§ret: patience.",
                     "El sec§reto: paciencia y trabajo.", "Mon sec§ret: Chocolat !",
                     "Notre grand sec§ret: travailler, toujours.", "Le sec§ret: persévérance.",
                     "Voilà. Le sec§ret: travailler dur.", "The" + " " * 45 + "sec§ret: patience."):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])

    def test_a_secret_label_keeps_a_value_that_is_no_word(self):
        # a key of a file (#25): no article, a small article, no end of a sentence after the word (a passphrase); a
        # log level, a time stamp, a comment sign or a word before the article, also before an earlier full stop or
        # a semicolon; then in a sentence: a digit, an identifier as label, letters with rare pairs, a run of two
        # letters, a mix of cases, capitals alone
        for text, value in (("sec§ret: travailler", "travailler"), ("- sec§ret: travailler", "travailler"),
                            ("Sec§ret: Travailler", "Travailler"), ("app sec§ret: travailler", "travailler"),
                            ("my sec§ret: travailler", "travailler"), ("my sec§ret: travailler # note", "travailler"),
                            ("INFO my sec§ret: travailler and more", "travailler"),
                            ("# my sec§ret: travailler and more", "travailler"),
                            ("the sec§ret: travailler un peu.", "travailler"),
                            ("My sec§ret: travailler", "travailler"), ("My sec§ret: travailler # note", "travailler"),
                            ("app The sec§ret: travailler and more.", "travailler"),
                            ("The sec§ret: travailler encore", "travailler"),
                            ("2026-11-13 10:00 note. The sec§ret: travailler encore.", "travailler"),
                            ("[INFO] note. The sec§ret: travailler encore.", "travailler"),
                            ("app.log note; The sec§ret: travailler encore.", "travailler"),
                            ("INFO note. The sec§ret: travailler and more.", "travailler"),
                            ("# note. The sec§ret: travailler and more.", "travailler"),
                            ("The sec§ret: Xk9mPq2vRa and more.", "Xk9mPq2vRa"),
                            ("The client_sec§ret: chocolat and more.", "chocolat"),
                            ("The SEC§RET_KEY: patience and more.", "patience"),
                            ("The sec§retariat: travailler and more.", "travailler"),
                            ("The sec§ret: chOColAtiNe and more.", "chOColAtiNe"),
                            ("The sec§ret: abababab and more.", "abababab"),
                            ("The sec§ret: mnbvcxyzlk and more.", "mnbvcxyzlk"),
                            ("The sec§ret: hjklhjklhj and more.", "hjklhjklhj"),
                            ("The sec§ret: CHOCOLATINE and more.", "CHOCOLATINE")):
            with self.subTest(text=text):
                self.assertIn(("ds-keyword-colon", value), kinds(text))

    def test_two_distinct_characters_are_a_value(self):
        for text, value in [("pass§word:asasasasasasaasasasa", "asasasasasasaasasasa"),
                            ("pass§wort: abababab12", "abababab12")]:
            with self.subTest(text=text):
                self.assertEqual([m.value for m in scan(text)], [value])

    def test_one_repeated_character_is_filler(self):
        for text in ("password: ********", "password: xxxxxxxx", "secret: ........", "password: aaaaaaaaaa",
                     "pass§wort: ZZZZZZZZZZZZ"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])


class OwnRuleAllowlistTests(unittest.TestCase):
    """In the own secret rules, as in gitleaks, regexTarget "match" means the whole match; the default is the secret."""

    V = PW16

    def test_a_match_allowlist_sees_the_label(self):
        for label in ("keyboard = ", "public_key: ", "api_version = ", "csrf_token: ", "key_alias: ", "access_id: ",
                      "author = "):
            with self.subTest(label=label):
                self.assertEqual(kinds(label + self.V), [])

    def test_the_same_value_after_a_credential_label_is_still_a_hit(self):
        for label in ("api_token = ", "access_token: ", "auth_key = "):
            with self.subTest(label=label):
                self.assertEqual([v for _, v in kinds(label + self.V)], [self.V])

    def test_a_secret_allowlist_still_sees_only_the_secret(self):
        self.assertEqual(kinds("api§_key = abcdefghijKLMNOPq"), [])       # letters only: `^[a-zA-Z_.-]+$`

    def test_a_stop_word_by_chance_in_a_long_random_value_does_not_drop_it(self):
        """#115: generic-api-key dropped a long random value when one of its stop words (`crud`, `hash`, `love`)
        occurred in it by chance: about half of the runs of 3,164 base64 characters. Such a run is no word."""
        stop = detect._load_own_secret_rules()[0].stopwords
        values = []
        for seed in range(40):
            r = random.Random(seed)
            v = base64.b64encode(bytes(r.randrange(256) for _ in range(2373))).decode()
            if v[0].isalnum() and any(s in v.lower() for s in stop):
                values.append(v)
        self.assertGreaterEqual(len(values), 10, "the premise: random runs that hold a stop word by chance")
        for v in values:
            for text in ("KEY=" + v + "\n", "export SVC_KEY=" + v):
                with self.subTest(form=text[:8], length=len(v)):
                    got = [m for m in scan(text, channel="tool") if m.kind == "generic-api-key"]
                    self.assertEqual([(m.start, m.end) for m in got], [(text.index(v), text.index(v) + len(v))])

    def test_a_long_value_of_words_still_meets_the_stop_words(self):
        """#115, Gate B: words joined by + or / or in camel case match the base64 branch over 150 characters too. They
        are no random run, so a stop word still drops them, as before."""
        words = ("how to configure the authentication service for a production cluster with single sign on and "
                 "multi factor login for every user of the company network today").split()
        r = random.Random(5)
        for name, v in {"plus": "+".join(words), "slash": "/".join(w + str(r.randrange(10)) for w in words),
                        "camel": "".join(w.capitalize() for w in words + words[:5]) + "V2"}.items():
            self.assertGreater(len(v), 150, name)
            self.assertTrue(any(s in v.lower() for s in detect._load_own_secret_rules()[0].stopwords), name)
            with mock.patch.object(detect, "_wordlike", lambda _v: 0.0):   # the premise: only the stop words drop it
                self.assertEqual(kinds("KEY=" + v + "\n", channel="tool"), [("generic-api-key", v)], name)
            with self.subTest(form=name):
                self.assertEqual(kinds("KEY=" + v + "\n", channel="tool"), [])
                self.assertEqual(kinds("KEY=" + v + "\n", channel="prompt"), [])

    def test_base64_of_a_pem_banner_still_meets_the_stop_words(self):
        """#115, CI of MR 731: base64 of a PEM banner without key material is no random run. Its header gives a stop
        word (`crud`), and it stays text as on the base; a banner with a key in it is the PEM rules' hit."""
        stop = detect._load_own_secret_rules()[0].stopwords
        dashes = "-" * 5
        values = []
        for i in range(5):
            prose = f"note {i}: not key material, only a banner in a document " * 6
            banner = "".join([dashes, "BEGIN PRIVATE KEY", dashes, "\n", prose, "\n",
                              dashes, "END PRIVATE KEY", dashes])
            values.append(base64.b64encode(banner.encode()).decode())
        self.assertTrue(all(len(v) > 150 and any(s in v.lower() for s in stop) for v in values),
                        "the premise: a long banner run that holds a stop word")
        for v in values:
            with self.subTest(length=len(v)):
                with mock.patch.object(detect, "_pem_banner", lambda _v: False):   # premise: else a hit
                    self.assertEqual(kinds("KEY=" + v + "\n", channel="prompt"), [("generic-api-key", v)])
                self.assertEqual(kinds("KEY=" + v + "\n", channel="prompt"), [])

    def test_a_base64_pem_key_is_no_banner(self):
        """#115: only a header without key material is a banner; a run with a key body keeps generic-api-key's hit."""
        dashes, r = "-" * 5, random.Random(4)
        body = base64.b64encode(b"\x30\x82\x04\xbc" + bytes(r.randrange(256) for _ in range(1212))).decode()
        lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        key = "".join([dashes, "BEGIN PRIVATE KEY", dashes, "\n", lines, "\n", dashes, "END PRIVATE KEY", dashes, "\n"])
        banner = key.replace(lines, "not key material, only a banner in a document " * 6)
        self.assertFalse(detect._pem_banner(base64.b64encode(key.encode()).decode()))
        self.assertTrue(detect._pem_banner(base64.b64encode(banner.encode()).decode()))
        head, foot = dashes + "BEGIN PRIVATE KEY" + dashes, dashes + "END PRIVATE KEY" + dashes
        pgp = dashes + "BEGIN PGP PRIVATE KEY BLOCK" + dashes
        forms = {   # Gate B: forms that _base64_pem_ok does not read; a key body in them is no prose
            "one line": head + body + foot, "spaces": head + " " + lines.replace("\n", " ") + " " + foot,
            "escaped": head + "\\n" + lines.replace("\n", "\\n") + "\\n" + foot,
            "indented": head + "\n  " + lines.replace("\n", "\n  ") + "\n" + foot,
            "header space": head + " \n" + lines + "\n" + foot,
            "pgp after a certificate": banner.replace("PRIVATE KEY", "CERTIFICATE").replace(
                "not key material, only a banner in a document " * 6, lines) + "\n" + pgp + "\n\n" + lines}
        # Gate B rounds 5 and 6: a PGP key with words in its Comment header, in forms the PEM rules do not read
        r2 = random.Random(9)
        pbody = "lQ" + "".join(r2.choice(string.ascii_letters + string.digits + "+/") for _ in range(1600))
        pkey = (pgp + "\nVersion: GnuPG v2\nComment: backup key for the laptop of the build server\n\n"
                + "\n".join(pbody[i:i + 64] for i in range(0, len(pbody), 64)) + "\n"
                + dashes + "END PGP PRIVATE KEY BLOCK" + dashes + "\n")
        forms.update({"pgp spaced": pkey.replace("\n", " "), "pgp escaped": pkey.replace("\n", "\\n"),
                      "pgp one line": pkey.replace("\n", ""), "pgp indented": pkey.replace("Version", "  Version")})
        for name, form in forms.items():
            with self.subTest(form=name):
                self.assertFalse(detect._pem_banner(base64.b64encode(form.encode()).decode()))
        notes = "release -----NOTES-----\nthe backup job of the build server runs at night\n-----\n" + lines
        self.assertFalse(detect._pem_banner(base64.b64encode(notes.encode()).decode()), "no PEM header: no banner")
        short = key.replace(lines, "a short banner of this document")   # the END line falls inside the head
        self.assertTrue(detect._pem_banner(base64.b64encode(short.encode()).decode()))
        self.assertFalse(detect._pem_banner(base64.b64encode(bytes(r.randrange(256) for _ in range(900))).decode()))

    def test_base64_of_a_token_or_a_json_key_is_masked_in_a_prompt(self):
        """#115, Gate B round 4: base64 of text that is a secret (a token, a key file in JSON) has no decoder in the
        prompt channel. A stop word in it by chance must not drop it there."""
        stop = detect._load_own_secret_rules()[0].stopwords
        values = []
        for seed in range(60):
            r = random.Random(seed)
            token = rnd(r.choice((600, 1800)), AN, r)
            doc = json.dumps({"type": "service_account", "client_id": rnd(21, "0123456789", r),
                              "private_key_id": rnd(40, HEX, r), "token": token})
            for raw in (token, doc):
                v = base64.b64encode(raw.encode()).decode()
                if v[0].isalnum() and any(s in v.lower() for s in stop):
                    values.append(v)
        self.assertGreaterEqual(len(values), 20, "the premise: base64 of a secret text that holds a stop word")
        for v in values:
            with self.subTest(length=len(v)):
                self.assertIn(("generic-api-key", v), kinds("KEY=" + v + "\n", channel="prompt"))

    def test_a_label_word_by_chance_in_a_long_random_value_does_not_drop_it(self):
        """#115, Gate B: the allow regexes of the whole match (`key_id`, `keyup`, `api_version`) read only the label of
        a long run; inside a random run such a word is chance, as a stop word is."""
        for word in ("keyup", "keyid", "keyword", "apiversion", "primarykey"):
            v = "A" + rnd(200, AN, random.Random(len(word))) + word + rnd(200, AN, random.Random(1))
            with self.subTest(word=word):
                self.assertEqual(kinds("KEY=" + v + "\n", channel="tool"), [("generic-api-key", v)])
        for label in ("keyboard = ", "public_key: ", "key_id = "):   # the label itself still allows a long value
            v = "A" + rnd(400, AN, random.Random(2))
            with self.subTest(label=label):
                self.assertEqual(kinds(label + v, channel="tool"), [])

    def test_another_rule_keeps_its_stop_words_at_any_length(self):
        """The bound is generic-api-key's only: a rule of rules.d keeps the gitleaks semantics (#115, Gate B)."""
        v = "crud" + rnd(300, AN + "+/", random.Random(9))
        m = re.match(r"(.*)", v)
        for rid, dropped in (("generic-api-key", False), ("user:my-rule", True)):
            rule = detect.Rule(id=rid, type="SECRET", regex=detect._Lazy("(.*)"), stopwords=("crud",))
            with self.subTest(rule=rid):
                self.assertEqual(detect._allowed(rule, v, m, v), dropped)

    def test_a_stop_word_still_drops_a_value_of_up_to_150_characters(self):
        """gitleaks' stop words keep their effect where the value can be a placeholder of words (#115). A bare
        KEY= is no label of the detect-secrets keyword rules, so generic-api-key alone decides here."""
        for n, hit in ((150, False), (151, True)):
            v = "Acrud" + rnd(n - 5, AN + "+/", random.Random(n))
            self.assertEqual(len(v), n)
            with self.subTest(length=n):
                self.assertEqual(kinds("KEY=" + v + "\n", channel="tool"), [("generic-api-key", v)] if hit else [])

    def test_a_random_base64_value_that_starts_with_a_slash_or_a_plus_is_masked(self):
        """#125: the base64 branch of generic-api-key started with [a-z0-9]; a random run that starts with / or + (1 in
        32) stayed text after KEY=. Right after = or : it may start with / or + when 15 characters follow and the
        value holds a capital and a small letter: keys of 12 bytes and more."""
        ran = 0
        for nbytes in (12, 16, 24, 30, 32, 120, 600, 2373):
            for seed in range(3):
                r = random.Random(nbytes * 10 + seed)
                body = base64.b64encode(bytes(r.randrange(256) for _ in range(nbytes))).decode()[1:]
                if not kinds("KEY=A" + body + "\n", channel="tool"):
                    continue          # a stop word in a short value by chance (#115); not the case under test
                ran += 1
                for first in "/+":
                    v = first + body
                    for text in ("KEY=" + v + "\n", "export SVC_KEY=" + v, "auth_token:" + v + "\n"):
                        for channel in ("prompt", "tool"):
                            with self.subTest(length=len(v), first=first, form=text[:6], channel=channel):
                                # after auth_token: the keyword rule of detect-secrets may take it first; whole
                                got = [(m.start, m.end) for m in scan(text, channel=channel) if m.type == "SECRET"]
                                self.assertEqual(got, [(text.index(v), text.index(v) + len(v))])
        self.assertGreaterEqual(ran, 20, "the premise: most seeds give a hit with a letter first")

    def test_a_short_value_or_a_path_that_starts_with_a_slash_stays_text(self):
        """#125: a / or + starts the value only with 15 characters after it, a capital and a small letter in it, and
        only right after = or :; a path or a route with a hex id after a label stays text (Gate A of #125)."""
        tail = "Qa7" + rnd(57, AN, random.Random(1251))
        self.assertEqual(kinds("KEY=/" + tail[:14] + "\n", channel="tool"), [])         # 15 characters in all
        self.assertIn(("generic-api-key", "/" + tail[:15]), kinds("KEY=/" + tail[:15] + "\n", channel="tool"))
        self.assertEqual(kinds("KEY= /" + tail + "\n", channel="tool"), [])             # not right after the =
        for case, v in (("no capital", tail.lower()), ("no small letter", tail.upper())):
            with self.subTest(case=case):
                self.assertIn(("generic-api-key", "A" + v[1:]), kinds("KEY=A" + v[1:] + "\n", channel="tool"))
                self.assertEqual(kinds("KEY=/" + v[1:] + "\n", channel="tool"), [])
        hexid = hashlib.sha256(b"route").hexdigest()
        for text in ("SECRET_PATH=/var/lib/secrets/token", "secret_key=/tmp/tmpa8f3kq0z/key",
                     "TOKEN_DIR=/run/secrets/app/token", "api_key=/Users/someone/Library/Keys/Default",
                     "auth:/v1/projects/1234567890/secrets/abcdef/versions/latest",
                     "KEY=/dev/disk/by/uuid/" + hexid[:36], "api_key=/v1/keys/" + hexid,
                     "KEY=/lorem/ipsum/dolor/sit/amet/consectetur/adipiscing/elit",
                     # mixed case with digits (Gate B round 2 of #125)
                     "KEY=/de/Phase6/Vocabulary/Trainer", "api_key=/S3/Bucket7/Prefix/Obj",
                     "auth:/eu/Acme/Prod/Db2Secret", "KEY=/IMG4711/Holiday2023/Rome",
                     "S3_KEY=/Invoices/2024/Nov/Inv4711", "s3_object_key:/Logs/App2/Prod/Today",
                     "export BACKUP_KEY=/Backups/Db2/Weekly/Full7"):
            for channel in ("prompt", "tool"):
                with self.subTest(text=text, channel=channel):
                    self.assertNotIn("generic-api-key", [k for k, _v in kinds(text, channel=channel)])

    def test_a_placeholder_word_after_a_slash_in_a_long_base64_run_is_chance(self):
        """#125: in a base64 run of more than 150 characters, / and + are letters, so /fake or +dummy inside it is
        chance (about 1 in 10,000 runs of 3,164 characters) and no placeholder; a short value keeps the rule."""
        for nbytes in (120, 2373):
            r = random.Random(nbytes)
            v = base64.b64encode(bytes(r.randrange(256) for _ in range(nbytes))).decode()
            v = "A" + v[1:]
            for word in ("/fake", "+dummy", "/example", "+sample", "/placeholder"):
                w = v[:40] + word + v[40 + len(word):]
                self.assertEqual(len(w), len(v))
                self.assertFalse(detect.looks_like_placeholder(w), word)
                for channel in ("prompt", "tool"):
                    with self.subTest(length=len(w), word=word, channel=channel):
                        self.assertIn(("generic-api-key", w), kinds("KEY=" + w + "\n", channel=channel))
        short = "A" + rnd(60, AN, random.Random(3)) + "/fake" + rnd(60, AN, random.Random(4))
        self.assertLessEqual(len(short), 150)
        self.assertTrue(detect.looks_like_placeholder(short))
        dashed = "A" + rnd(100, AN, random.Random(5)) + "-fake" + rnd(100, AN, random.Random(6))   # no base64 run
        self.assertTrue(detect.looks_like_placeholder(dashed))
        mixed = "A" + rnd(100, AN, random.Random(9)) + "-" + rnd(20, AN, random.Random(10)) + "/fake" + rnd(80)
        self.assertTrue(detect.looks_like_placeholder(mixed))        # - and / together: no base64 run
        exact = "A" + rnd(140, AN, random.Random(7)) + "/fake" + rnd(5, AN, random.Random(8))   # 151 characters
        self.assertEqual(len(exact), 151)
        self.assertFalse(detect.looks_like_placeholder(exact))
        self.assertTrue(detect.looks_like_placeholder(exact[:150]))


# ----------------------------------------------------------------- corpora --
def _provider_tokens() -> dict[str, str]:
    r = random.Random(3)
    begin, end = "-----BEGIN " + "RSA PRIVATE KEY-----", "-----END " + "RSA PRIVATE KEY-----"
    return {
        "github-pat": "ghp_" + rnd(36, AN, r),
        "github-fine-grained-pat": "github_pat_" + rnd(82, AN + "_", r),
        "gitlab-pat": "glpat-" + rnd(20, AN, r),
        "slack-bot-token": "xoxb-" + rnd(11, string.digits, r) + "-" + rnd(12, string.digits, r) + "-" + rnd(24, AN, r),
        "stripe-access-token": "sk_" + "live_" + rnd(24, AN, r),
        "anthropic-api-key": "sk-ant-" + "api03-" + rnd(93, AN + "_-", r) + "AA",
        "gcp-api-key": "AI" + "za" + rnd(35, AN + "_-", r),
        "npm-access-token": "npm_" + rnd(36, string.ascii_lowercase + string.digits, r),
        "sendgrid-api-token": "SG." + rnd(22, AN, r) + "." + rnd(43, AN, r),
        "digitalocean-pat": "dop_" + "v1_" + rnd(64, HEX, r),
        "shopify-access-token": "shpat_" + rnd(32, HEX, r),
        "pypi-upload-token": "pypi-" + base64.b64encode(b"\x02\x01\x08pypi.org")[:15].decode() + rnd(60, AN + "_-", r),
        "openai-api-key": "sk-" + "proj-" + rnd(58, AN + "_-", r) + "T3Blbk" + "FJ" + rnd(58, AN + "_-", r),
        "huggingface-access-token": "hf_" + rnd(34, string.ascii_letters, r),
        "gitlab-runner-token": "glrt-" + rnd(26, AN, r),
        "gitlab-deploy-token-any": "gldt-" + rnd(24, AN, r),
        "webhook-signing-secret": "whsec_" + rnd(32, AN, r),
        "cloudflare-user-api-token": "cfut_" + rnd(40, AN, r),
        "private-key": begin + "\n" + rnd(64, AN + "+/", r) + "\n" + rnd(64, AN + "+/", r) + "\n" + end,
        "aws-access-token": "AKIA" + rnd(16, string.ascii_uppercase + "234567", r),
    }


class TruePositiveCorpusTests(unittest.TestCase):
    def test_every_provider_shape_is_found_with_its_exact_value(self):
        for kind, token in _provider_tokens().items():
            for text in (f"here: {token} done", f"{token}\n", f'"{token}"'):
                with self.subTest(kind=kind, text=text[:20]):
                    self.assertEqual(kinds(text), [(kind, token)])

    def test_positional_credentials(self):
        v = PW12
        akid = "AKIA" + rnd(16, string.ascii_uppercase + "234567")
        aws_secret = rnd(40, AN + "/+")
        for text, expected in [
            (f"curl https://deploy:{v}@example.org/x", [("ds-basic-auth", v)]),
            (f"GET https://example.org/cb?api_key={v}&x=1", [("url-query-secret", v)]),
            (f"Authorization: Bearer {v}{v}", [("auth-scheme", v + v)]),
            (f"password = {v}", [("ds-keyword-equal-signs", v)]),
            (f'"api_key": "{v}"', [("ds-keyword-colon", v)]),
            (f"id {akid}\nsecret {aws_secret}\n",
             [("aws-access-token", akid), ("aws-secret-after-access-key", aws_secret)]),
        ]:
            with self.subTest(text=text[:30]):
                got = kinds(text)
                self.assertEqual(sorted(got), sorted(expected))

    def test_pii_shapes(self):
        card = luhn_complete("492918440817223")   # synthetic, not in rules/public_test_values.txt
        iban = iban_complete("DE", "370400440532013000")
        for text, expected in [("mail anna.berg@acme.de now", [("email", "anna.berg@acme.de")]),
                               ("call +49 170 1234567", [("phone", "+49 170 1234567")]),
                               (f"card {card}", [("credit-card", card)]), (f"IBAN {iban}", [("iban", iban)]),
                               ("from 93.184.216.34", [("ip#2", "93.184.216.34")])]:
            with self.subTest(text=text):
                self.assertEqual(kinds(text), expected)


class FalsePositiveCorpusTests(unittest.TestCase):
    CODE = [
        "def check_password(password: str) -> bool:\n    return len(password) >= 12\n",
        "if kind != \"SECRET\":\n    continue\n",
        "password = getpass.getpass()\n",
        "secret = load_secret(name)\n",
        "token = request.headers.get(\"Authorization\")\n",
        "password: ${DB_PASSWORD}\n",
        "password: {{ vault_db_password }}\n",
        "password = \"<your password here>\"\n",
        "PASSWORD_MIN_LENGTH = 12\n",
        "class PasswordResetForm(forms.Form):\n    pass\n",
        "    if not password:\n        raise ValueError(\"password required\")\n",
        "self.pass§word = pass§word\n",
        "def login(user, password=None):\n",
        "token = token.strip()\n",
        "secret_key = os.getenv(\"SECRET_KEY\")\n",
        "password: str = Field(default=None)\n",
        "\"password\": \"\",\n",
        "export PASSWORD=$PASSWORD\n",
        "password = args.password or prompt_password()\n",
        "api_key = request.args.get('api_key')\n",
        "api_key = kwargs['api_key']\n",
        "secret = secrets.token_hex(32)\n",
        "if api_key is None:\n    return\n",
        "assert to" "ken == other_token\n",   # split: as a source literal the \\n reads as part of the value
        "| password | the account password |\n",
        "password_hash = bcrypt.hashpw(password, salt)\n",
        "PASSWORD = env.str(\"PASSWORD\")\n",
        "api§_key = API§_KEY\n",
        "api§_key = abcdefghijKLMNOPq\n",
        "password=\"$DB_PASS\"\n",
    ]
    # dotted references and identifiers that end in `:`, `;` or `[` (found by this corpus, 2026-09-27)
    REFERENCES = [
        "if pass§word == confirm_pass§word:\n    save(user)\n",
        "while pass§word != expected_pass§word:\n    retry()\n",
        "pass§word = os.environ[\"DB_PASS§WORD\"]\n",
        "api§_key = settings.API§_KEY\n",
        "pass§word = self._pass§word\n",
        "const api§Key = process.env.API§_KEY;\n",
        "db_pass§word = config.database.pass§word\n",
        "pass§wort = eingabe.pass§wort\n",
    ]
    PROSE = [
        "The API key goes into the settings page; the password is never stored.",
        "Das Passwort wird nie gespeichert, der Schlüssel liegt im Tresor.",
        "Run `/maisecrets:report` | then send",
        "The /maisecrets:shortcut command installs /ms.",
        "localhost 127.0.0.1 and 10.0.0.1 and 192.168.1.10 and fe80::1",
        "Order 1234 5678 costs 12.50 EUR, room 101 at 3pm",
        "Version lodash@4.17.21 and actions/checkout@v4.1.1 and python@3.14",
        "Mail git@github.com or noreply@example.org",
    ]

    # lines of the Python standard library that the detector took for secrets, IP addresses of a person or phone
    # numbers (measured over 36.6 MB, 2026-09-29): a name on the right side, a message word, a format string, a
    # time zone, a mask, a documentation anchor, a number in code, documentation and multicast addresses
    STANDARD_LIBRARY = [
        "            proxy = ProxyType(to§ken, serializer, manager=manager, auth§key=auth§key,\n",
        "                    self.to§ken = nextchar\n",
        "        self.username, self.pass§word = credentials\n",
        "TOK§EN_ENDS = TSPECIALS | WSP\n",
        "            raise TypeError(\"pw§d: expected bytes, got %s\" % type(pw§d).__name__)\n",
        "        expected_msg = \"pw§d: expected bytes, got str\"\n",
        "log.error(\"to§ken: invalid signature for %s\", user)\n",
        "        token_range = \"%d,%d-%d,%d:\" % (to§ken.start + to§ken.end)\n",
        "        k§ey = \"Europe/Dublin\"\n",
        "        self.assertEqual('Pass§word: *******\\x08 \\x08', mock_output.getvalue())\n",
        "    'pw§d': 'pw§d#module-pw§d',\n",
        "            a = +4294967296  # 1 << 32\n",
        "        testcommon(\"%+34d\", big, \"  +123456789012345678901234567890\")\n",
        "        self.assertEqual(format(1234, \"+b\"), \"+10011010010\")\n",
        ">>> ExtendedContext.quantize(Decimal('+35236450.6'), Decimal('1e-2'))\n",
        "        testcommon(\"%0+34d\", big, \"+000123456789012345678901234567890\")\n",
        "    >>> ipaddress.ip_address('192.0.2.1')\n",
        "    >>> ipaddress.ip_address('2001:db8::1')\n",
        "    nameserver 8.8.8.8\n    nameserver 1.1.1.1\n",
        "    mcast = ('224.0.0.251', 5353)\n",
        "    BROADCAST = '255.255.255.255'\n",
        "    width = \"+0123 4567 89\"\n",                                       # no country code starts with 0
    ]

    def test_each_value_shape_of_normal_work_is_refused_on_its_own(self):
        # one shape per check of _ds_value_ok, so that no check hides behind another (mutation probes, 2026-09-29)
        for v in ("Option<String>", "testpass1", "Passw0rd!", "0.20.3", "mcp_{user}",
                  "{body['transfer_id']}", "_cleanup", "max.muster@firma-xyz.de", "list[str]", "1_234_567",
                  "session_key:*", "logs/*.txt", "no-check}", "settings", "tokenValue", "redacted;",
                  "Configuration["):
            with self.subTest(v=v):
                self.assertFalse(detect._ds_value_ok(v), v)
        for v in ("Kx7Qp2Zr9Lm4Wn", "4CX!DkQ1ya*UT-Ci$", "*-n65R!DzNSnrLY%T$", "Sommerwiese", "Sommer2026!"):
            with self.subTest(v=v):
                self.assertTrue(detect._ds_value_ok(v), v)

    def test_a_nested_type_annotation_after_a_label_is_no_secret(self):
        # #172: a label rule took the type cut at its comma, and the stored value was hunted in every later result
        for v in ("List[Dict[str", "list[tuple[str", "typing.Optional[List[Any"):
            with self.subTest(v=v):
                self.assertFalse(detect._ds_value_ok(v), v)
        for text in ("def load(secret: List[Dict[str, Any]]) -> None:\n", "    tokens: list[tuple[str, str]] = []\n",
                     "    api_key: Optional[Dict[str, str]] = None\n"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text), [])
        tok = "Kx7Qp2" + "Zr9Lm4Wn"
        self.assertEqual([m.value for m in scan(f"secret: {tok}")], [tok])
        # Gate A of #172: a password with brackets and digits stays a secret after a label, in both channels
        for tok in ("Qx7m[Za[" + "F4r9", "A\u00e97[F4r9" + "]]", "Kx7[Qp[" + "Zr9"):
            for label in ("secret", "token", "api_key"):
                for channel in ("tool", "prompt"):
                    with self.subTest(tok=tok, label=label, channel=channel):
                        self.assertEqual([m.value for m in scan(f"{label}: {tok}\n", channel=channel)], [tok])
        # Gate B of #172: a password of letters and brackets with no digit stays a secret too, for every rule
        for tok in ("Xkq[Zrw[" + "FmtpLs", "Correct[Horse[" + "Battery", "Hq_vZ[Kp[" + "WmRtx", "List[Dict[" + "Zrwq"):
            for line in (f"secret: {tok}", f"token: {tok}", f"api_key: {tok}", f"export API_TOKEN={tok}",
                         f"mytool --password {tok}"):
                for channel in ("tool", "prompt"):
                    with self.subTest(line=line, channel=channel):
                        self.assertEqual([m.value for m in scan(line + "\n", channel=channel)], [tok])
        tok = "Xkq[Zrw[" + "Fmtp"
        for channel in ("tool", "prompt"):
            with self.subTest(channel=channel):
                self.assertTrue(scan(f"mytool --password {tok}]\n", channel=channel))

    def test_the_label_decides_only_right_before_the_value(self):
        tok = "Kx7Qp2" + "Zr9Lm4Wn"
        # a derived label earlier on the line does not hide the password after it
        self.assertEqual([m.value for m in scan(f"secret_name: prod, pass§word: {tok}")], [tok])
        self.assertEqual(kinds("secret_name: \"prod/db/password\""), [])
        # a default equal to its label, also at the end of a sentence
        self.assertEqual(kinds("the compose file sets POSTGRES_PASS§WORD: postgres."), [])
        # an address after a label is personal data, not a secret
        self.assertEqual([m.type for m in scan("GET user_tok§ens:max.muster@firma-xyz.de")], ["EMAIL"])
        # a prefix and one repeated character is a placeholder, a random tail is not
        self.assertEqual(kinds("tok§en: glpat-" + "A" * 20), [])
        self.assertEqual(kinds("glrt-" + "A" * 40), [])          # a prefix rule without an entropy floor
        self.assertEqual(kinds("cfut_" + "x" * 40), [])
        self.assertEqual([m.type for m in scan("glpat-" + "Q7w8E9r0T1y2U3i4O5p6")], ["SECRET"])

    def test_lines_of_the_standard_library_are_not_a_hit(self):
        self._check(self.STANDARD_LIBRARY)

    def test_the_code_rules_keep_every_value_a_person_types(self):
        # each rule of the standard-library group has a neighbour that must stay a hit, whichever rule finds it
        tok = "Q7w8E9r0T1y2U3i4"
        for text, expected in [
                (f"self.pass§word = \"{tok}\"", [("SECRET", tok)]),           # quoted: a value
                (f"spring.datasource.pass§word={tok}", [("SECRET", tok)]),    # not an object attribute
                (f"db.pass§word = {tok}", [("SECRET", tok)]),
                (f"pass§word: {tok} | then log in", [("SECRET", tok)]),            # a pipe in prose
                ("pass§word: Sommerwiese", [("SECRET", "Sommerwiese")]),           # a word, not a message word
                ("call +49 170 1234567", [("PHONE", "+49 170 1234567")]),
                ("my number is +4915112345678", [("PHONE", "+4915112345678")]),              # no separators, prose
                ("from 93.184.216.34", [("IP", "93.184.216.34")])]:
            with self.subTest(text=text):
                self.assertEqual([(m.type, m.value) for m in scan(text)], expected)
        # generic-api-key takes a random value after a label too and hid a broken keyword rule: the keyword rules alone
        keyword = {r.id for r in detect.rules() if r.id.startswith("ds-keyword")}
        for text in (f"self.pass§word = \"{tok}\"", f"spring.datasource.pass§word={tok}", f"db.pass§word = {tok}",
                     f"pass§word: {tok} | then log in"):
            with self.subTest(text=text, rules="keyword"):
                self.assertEqual([m.value for m in scan(text, enabled=keyword)], [tok])

    def _generated(self) -> list[str]:
        r = random.Random(6)
        out = []
        for i in range(20):
            out.append("commit " + hashlib.sha1(str(i).encode()).hexdigest() + " fixes the parser")
            out.append("git show " + hashlib.sha1(str(i).encode()).hexdigest()[:12])
            out.append("sha256: " + hashlib.sha256(str(i).encode()).hexdigest())
            out.append("request id " + str(uuid.UUID(int=r.getrandbits(128))))
            words = " ".join(r.choice(["the", "report", "is", "ready", "and", "plain", "text"]) for _ in range(12))
            out.append("data: " + base64.b64encode(words.encode()).decode())
            out.append(f"see https://docs.example.org/guide/{r.randint(1, 99)}?lang=de&page={r.randint(1, 9)}#setup")
        return out

    def _notices(self) -> list[str]:
        entries = [SimpleNamespace(type="SECRET", ref="⟦SECRET_c1⟧"),
                   SimpleNamespace(type="EMAIL", ref="⟦EMAIL_c1:ma•••@•••.de⟧"),
                   SimpleNamespace(type="PHONE", ref="⟦PHONE_c2:+49••••••67⟧")]
        for e in entries:                              # the key of each reference, for the wrong-hit line
            e.key, e.kind = e.ref[1:-1].split(":")[0], "k"
        vault = SimpleNamespace(backend=SimpleNamespace())
        out = []
        for found in (entries, entries[:1]):           # KEY, and the one key by name
            for copied in (True, False):
                for codex in (True, False):
                    for cfg in ({}, {"report_url": "https://example.org/report", "renew_on_use": False,
                                     "ttl_seconds": {"default": 3600, "EMAIL": 600}}):
                        out.append("\n".join(hooks.block_notice(found, "use ⟦SECRET_c1⟧ and ⟦EMAIL_c1:ma•••@•••.de⟧",
                                                                copied, codex, cfg, vault)))
        out += ["\n".join(hooks.block_notice(entries, "x", False, False, {}, vault, report=r))
                for r in ("a subagent's report", "a background command's notice")]
        out.append("\n".join(hooks.peer_notice(entries, "review-2")))
        return out

    def _check(self, texts):
        for text in texts:
            with self.subTest(text=text[:60]):
                self.assertEqual(kinds(text), [])

    def test_code_with_credential_names_is_not_a_hit(self):
        self._check(self.CODE)

    def test_references_to_a_credential_are_not_a_hit(self):
        self._check(self.REFERENCES)

    def test_prose_and_non_personal_addresses_are_not_a_hit(self):
        self._check(self.PROSE)

    def test_hashes_uuids_base64_and_urls_are_not_a_hit(self):
        self._check(self._generated())

    def test_the_plugins_own_notices_are_not_a_hit(self):
        notices = self._notices()
        # the first line of every notice since 0.4.2; the check guards the notices themselves
        self.assertTrue(all(re.search(r"kept .*from the AI", n) for n in notices), notices[:1])
        self._check(notices)

    def test_a_test_result_after_pass_is_no_password(self):
        # go test -v, pytest and a summary in a merge request: the bare word pass before a test name is a result
        # (gateway shadow, 2026-10-28). Each line was a password hit before
        for text in ("--- PASS: TestDownloadArtifactsParallel", "- PASS: TestUpload/large_file",
                     "PASS: TestShadowCount", "pass: BenchmarkScan", "PASS: test_login_redirects",
                     "PASS: tests/test_api.py::test_get_user", "--- PASS: FuzzParse/seed#3"):
            with self.subTest(text=text):
                self.assertEqual([m.kind for m in scan(text, channel="tool")], [])
        # a password after the same label, and a test name after a password label, stay values
        pw = _mixed(14, 41)
        for text, value in ((f"PASS: {pw}", pw), ("pass§word: TestUpload9Xk", "TestUpload9Xk")):
            with self.subTest(text=text):
                self.assertEqual([m.value for m in scan(text, channel="tool")], [value])

    def test_a_word_after_an_auth_scheme_is_no_token(self):
        # a heading such as Basic Responsibilities is no credential; a token after the scheme stays one
        for text in ("Basic Responsibilities", "## Basic Configuration", "Bearer Authentication"):
            with self.subTest(text=text):
                self.assertEqual([m.kind for m in scan(text, channel="tool")], [])
        token = rnd(24) + "9"
        self.assertEqual([m.value for m in scan(f"Authorization: Bearer {token}")], [token])

    def test_a_calendar_or_message_id_is_no_person_email(self):
        # calendar_list_events: rooms, shared calendars and the iCalUID of an event; the Message-ID of a Gmail
        # message. One finding per room, event and message, none of them a person (gateway shadow, 2026-10-28)
        pe = detect.VALIDATORS["person_email"]
        uid = rnd(26, "0123456789abcdefghijklmnopqrstuv")
        at = "@"
        for addr in ("c_188a2b3c4d5e6f" + at + "resource.calendar.google.com",
                     rnd(26, "0123456789abcdef") + at + "group.calendar.google.com",
                     uid + at + "google.com", uid + "_20261028T090000Z" + at + "google.com",
                     "CAF" + rnd(30) + at + "mail.gmail.com"):
            with self.subTest(addr=addr):
                self.assertFalse(pe(addr))
        # a person at google.com and at gmail.com stays an address
        for addr in ("jane.roe" + at + "google.com", "jane.roe" + at + "gmail.com", "jroe" + at + "google.com"):
            with self.subTest(addr=addr):
                self.assertTrue(pe(addr))

    def test_a_whatsapp_group_id_is_no_email_but_a_contact_id_stays(self):
        # GitHub #39: the group ids of a WhatsApp routine were masked as addresses and blocked it every 5 minutes
        at = "@"
        group = "1203630" + rnd(11, "0123456789") + at + "g.us"
        for text in (f"send to group {group} now", '{"chatId": "' + group + '", "type": "group"}'):
            for channel in ("prompt", "tool"):
                with self.subTest(text=text, channel=channel):
                    self.assertEqual([m.type for m in scan(text, channel=channel)], [])
        # the old group id holds the creator's phone number; a contact id is a phone number; a name at g.us
        # a short number and other digits than ASCII at g.us stay addresses too (Gate A)
        for addr in ("4917012" + rnd(5, "0123456789") + "-1600000000" + at + "g.us",
                     "4917012" + rnd(5, "0123456789") + at + "s.whatsapp.net",
                     "4917012" + rnd(5, "0123456789") + at + "c.us", "jane.roe" + at + "g.us",
                     "12345" + at + "g.us", "\u0661\u0662\u0660\u0663\u0666\u0663" * 3 + at + "g.us",
                     "491701" + rnd(9, "0123456789") + at + "g.us"):     # 15 digits: a full phone number (Gate B)
            text = f"contact {addr} now"
            for channel in ("prompt", "tool"):
                with self.subTest(addr=addr, channel=channel):
                    self.assertEqual([(m.type, text[m.start:m.end]) for m in scan(text, channel=channel)],
                                     [("EMAIL", addr)])


if __name__ == "__main__":
    unittest.main()


class BetterleaksJsonTests(unittest.TestCase):
    """The detector reads betterleaks.json, because tomllib is Python 3.11+ and the stock python3 of
    macOS is 3.9. The JSON must hold exactly the rules of the vendored betterleaks.toml."""

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib is Python 3.11+")
    def test_the_json_rules_equal_the_vendored_toml(self):
        import tomllib
        rules = Path(__file__).resolve().parent.parent / "maisecrets" / "detection" / "rules"
        self.assertEqual(json.loads((rules / "betterleaks.json").read_text(encoding="utf-8")),
                         tomllib.loads((rules / "betterleaks.toml").read_text(encoding="utf-8")),
                         "run scripts/sync_betterleaks.py: it writes both")



def spans(text: str, **kw) -> list[tuple]:
    return [(m.start, m.end, m.type, m.kind) for m in detect.findings(text, **kw)]


class AuthSchemeAnyCaseTests(unittest.TestCase):
    """#243: an HTTP auth scheme word is case-insensitive (RFC 9110 11.1). auth-scheme keeps `Bearer` and `Basic` as
    before; after an Authorization label, the late rule auth-scheme-any-case reads bearer, BASIC and the other cases
    exactly as auth-scheme reads the exact word: the same value class, length and filter, and the same fixture check.
    It adds only where no other hit is. With no label, Digest, Token and Negotiate are no scheme of either rule: a
    docker digest, a hash and a VIN followed the first two in the false-alarm bank, and the NTLM messages 1 and 2 after
    Negotiate hold no secret. After a label, Token and OAuth read as bearer, and Digest gives its response= (#282)."""
    TOK = "T243" + "9f3a7c1e5b" * 4
    FRAMES = ("{s} {t}", "{s} {t}\nnext line", "Authorization: {s} {t}", "Authorization: '{s} {t}'",
              '{{"authorization": "{s} {t}"}}', "{s}\t{t}", "[{s} {t}]", "({s} {t})",
              "headers: {{Authorization: {s} {t}}}")

    # an Authorization label before the scheme word: the end of the text, the end of a line, a quoted header, a JSON
    # value (also escaped), a tab, a value before a bracket, an assignment, curl -H
    HEADERS = ("Authorization: {s} {t}", "Authorization: {s} {t}\nnext line", "Authorization: '{s} {t}'",
               '{{"authorization": "{s} {t}"}}', '{{\\"authorization\\": \\"{s} {t}\\"}}',
               "Authorization:\t{s}\t{t}", "headers: {{Authorization: {s} {t}}}",
               "curl -H 'authorization: {s} {t}' https://example.invalid/x", "Proxy-Authorization: {s} {t}",
               "headers['Authorization'] = '{s} {t}'", "AUTHORIZATION={s} {t}")
    # no Authorization label: the start of the text or of a quoted value, another key, a sentence (round 3)
    NO_LABEL = ("{s} {t}", "{s} {t}\nnext line", "'{s} {t}'", '{{"auth": "{s} {t}"}}', '{{"header": "{s} {t}"}}',
                "{s}\t{t}", "the bearer {t} here", "[{s} {t}]", "({s} {t})", "x={s} {t};", "a {s} {t}",
                "Authorization-Type: {s} {t}", "authorizations: {s} {t}", "preauthorization: {s} {t}",
                "authorizationStatus: {s} {t}",
                # the word authorization elsewhere in the text: the late pass runs, and only the label counts
                "{s} {t} (no authorization header)", "'{s} {t}' is no authorization")
    # every value that a review of #243 named (rounds 1 to 5): tests/_auth_scheme_corpus.py
    GATE_VALUES = _auth_scheme_corpus.VALUES
    # the scheme word in another case, and the exact word whose reading it must give
    CASES = _auth_scheme_corpus.CASES

    def _same_as_the_exact_word(self, frames, values, channels=("tool",), path=""):
        # auth-scheme-any-case finds a value after the word in another case where auth-scheme (next) finds it after the
        # exact word, with the same span, and nowhere else. Where another rule of next already finds the value in
        # the other case (curl-auth-header), that hit stays, and covers the span (no kind change against next)
        for other, exact in self.CASES:
            for f in frames:
                for v in values:
                    for channel in channels:
                        a, b = f.format(s=exact, t=v), f.format(s=other, t=v)
                        want = [(m.start, m.end) for m in detect.findings(a, channel=channel, path=path)
                                if m.kind == "auth-scheme"]
                        got = detect.findings(b, channel=channel, path=path)
                        new = [(m.start, m.end) for m in got if m.kind == "auth-scheme-any-case"]
                        others = [(m.start, m.end) for m in got if m.kind != "auth-scheme-any-case"]
                        with self.subTest(text=b, channel=channel, path=path):
                            self.assertTrue(set(new) <= set(want), (new, want))
                            for x in want:
                                self.assertTrue(x in new or any(s0 <= x[0] and x[1] <= e0 for s0, e0 in others),
                                                (x, new, others))

    def test_every_gate_value_after_a_scheme_word_in_any_case_reads_as_after_the_exact_word(self):
        self._same_as_the_exact_word(("Authorization: {s} {t}", '{{"authorization": "{s} {t}"}}'), self.GATE_VALUES)

    def test_every_gate_value_reads_as_the_exact_word_did_on_the_base(self):
        # the spans of auth-scheme on origin/next 2fccc846 (tests/data/auth_scheme_any_case_base.json): a change in
        # this tree that moves the exact word and the other case together cannot hide (Gate A round 5)
        c = _auth_scheme_corpus
        with open(c.SNAPSHOT, encoding="utf-8") as f:
            base = json.load(f)
        self.assertEqual(base["corpus_sha256"], c.corpus_digest(), "the corpus changed: write the snapshot again")
        self.assertTrue(base["commit"].startswith(c.BASE))
        self.assertGreater(sum(bool(v) for v in base["cases"].values()), 1000)
        for fi, f in enumerate(c.FRAMES):
            for other, exact in c.CASES:
                for vi, v in enumerate(c.VALUES):
                    for ch in ("tool", "prompt"):
                        want = [tuple(x) for x in base["cases"][f"{fi}|{exact}|{vi}|{ch}"]]
                        text = f.format(s=other, t=v)
                        got = detect.findings(text, channel=ch)
                        new = [(m.start, m.end) for m in got if m.kind == "auth-scheme-any-case"]
                        others = [(m.start, m.end) for m in got if m.kind != "auth-scheme-any-case"]
                        with self.subTest(text=text, channel=ch):
                            self.assertTrue(set(new) <= set(want), (new, want))
                            for x in want:
                                self.assertTrue(x in new or any(a <= x[0] and x[1] <= b for a, b in others),
                                                (x, new, others))

    def test_every_field_case_gives_the_full_span_list_of_the_base_at_every_entry_point(self):
        # Gate A round 9: the spans of auth-scheme on origin/next 2fccc846 for each field text
        # (tests/data/auth_scheme_field_base.json), also a scheme word inside the value of an earlier one, which the
        # base does not read again (`Basic <value>/Bearer <stand-in>` gives one hit). The exact words and the other
        # case give that full list at each entry point. One known gain: in layout json the base does not read a scheme
        # word after an escaped line break or tab (`\nBearer`, `Bearer\t<value>`); the tree reads it there as the base
        # does in layout lines (Gate B round 7)
        from maisecrets.detection import leaves
        c = _auth_scheme_corpus
        with open(c.FIELD_SNAPSHOT, encoding="utf-8") as f:
            base = json.load(f)
        self.assertEqual(base["corpus_sha256"], c.field_digest(), "the field texts changed: write the snapshot again")
        self.assertTrue(base["commit"].startswith(c.BASE))
        self.assertEqual(base["cases"]["17"]["scan"], [[6, 57]])
        # a second gain (#282): token is a scheme word in a field, so in layout json, where no rule of the base reads
        # `Bearer token <value>`, the value after token is one hit (in layout lines label-prose-key takes it first)
        token_case = c.FIELD_TEXTS.index("{Be} token {T}")
        gains = 0
        for i in range(len(c.FIELD_TEXTS)):
            want = dict(base["cases"][str(i)])
            self.assertTrue(all(x in want["lines"] for x in want["json"]))
            gains += want["json"] != want["lines"]
            want["json"] = want["lines"]
            if i == token_case:
                self.assertEqual(want["json"], [])
                want["json"] = [[13, 13 + len(c.TOK)]]
            for words in (c.FIELD_EXACT,) + c.FIELD_CASES:
                text = c.field_text(i, words)
                with self.subTest(text=text):
                    self.assertEqual(c.four(detect, leaves, text), want)
        self.assertEqual(gains, 6)

    def test_every_header_frame_reads_as_with_the_exact_word(self):
        values = (self.TOK, "GoToApi" + "V2ByIdForUI", "authentication-is-enabled", "test_access_token",
                  base64.b64encode(b"a:" + b"a" * 20).decode(), self.TOK + "\u00e9")
        self._same_as_the_exact_word(self.HEADERS, values, channels=("tool", "prompt"))

    def test_in_test_code_the_fixture_check_reads_both_alike(self):
        self._same_as_the_exact_word(("Authorization: {s} {t}",), (self.TOK, "my-test-token-for-the-login-page"),
                                     path="tests/test_login.py")

    def test_a_scheme_word_in_test_code_is_a_fixture_in_any_case(self):
        # Gate B round 4: next drops the auth-scheme hit in test code; the late rule must not add it back, for the
        # exact word and for another case, at findings and at findings_with (the gateway's scan of one string)
        for s in ("Bearer", "Basic", "bearer", "BASIC"):
            for path, pre in (("tests/test_api.py", ""), ("spec/api_spec.rb", ""), ("src/test/ApiTest.java", ""),
                              ("", "def test_login():\n    h = ")):
                text = pre + "'Authorization: " + s + " " + self.TOK + "'"
                with self.subTest(text=text, path=path):
                    self.assertEqual(spans(text, channel="tool", path=path), [])
                    self.assertEqual(detect.Detector().findings_with(text, "tool", path).findings, [])

    def test_the_value_after_a_scheme_word_in_any_case_is_one_hit(self):
        for s in ("bearer", "BEARER", "bEaReR", "basic", "BASIC"):
            for f in self.HEADERS:
                text = f.format(s=s, t=self.TOK)
                for channel in ("tool", "prompt"):
                    with self.subTest(text=text, channel=channel):
                        # curl-auth-header found the curl form on next already and keeps it
                        rule = "curl-auth-header" if text.startswith("curl") else "auth-scheme-any-case"
                        self.assertEqual(kinds(text, channel=channel), [(rule, self.TOK)])

    def test_every_entry_point_reads_a_field_path_alike(self):
        # Gate A round 4: one answer for a path at core.scan, core.findings, Detector.findings_with and
        # findings_by_leaf. The last str part names the value: authorization.value and authorization.id are other
        # fields, a list index after or before it changes nothing
        from maisecrets.detection import leaves
        text = "bearer " + self.TOK
        at = text.index(self.TOK)
        matrix = ((("authorization",), True), (("headers", "authorization"), True), (("authorization", 0), True),
                  (("headers", 0, "AUTHORIZATION"), True), (("h", "Proxy-Authorization"), True),
                  (("h", "proxyAuthorization"), True), (("h", "proxy_authorization"), True),
                  (("authorization", "value"), False), (("authorization", "number"), False),
                  (("authorization", "id"), False), (("headers", "auth"), False), (("authorizations",), False),
                  (("preauthorization",), False), (("authorizationStatus",), False),
                  # Gate A round 5: the whole name in any case, nothing before or after it
                  (("aUtHoRiZaTiOn",), True), (("h", "pRoXy-AuThOrIzAtIoN"), True), (("-authorization",), False),
                  (("authorization_",), False), (("authorization.",), False), (("x-authorization",), False))
        for path, hit in matrix:
            want = [(at, len(text), "auth-scheme-any-case")] if hit else []
            obj: object = text
            for part in reversed(path):
                obj = [obj] if isinstance(part, int) else {part: obj}
            with self.subTest(path=path):
                f = [(0, len(text), path)]
                self.assertEqual([(m.start, m.end, m.kind) for m in detect.scan(text, channel="tool", fields=f)], want)
                self.assertEqual([(m.start, m.end, m.kind) for m in detect.findings(text, channel="tool", fields=f)],
                                 want)
                got = detect.Detector().findings_with(text, "tool", fields=f)
                self.assertEqual([(m.start, m.end, m.kind) for m in got.findings], want)
                for layout in ("lines", "json"):
                    got = leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout=layout)
                    self.assertEqual([(m.start, m.end, m.kind) for _leaf, m in got], want, layout)
        # the gateway's scan of one string: its key as a label before the text, and the field after it; one hit
        gw = "authorization: " + text
        self.assertEqual(spans(gw, channel="tool", fields=[(15, len(gw), ("upload_headers", "authorization"))]),
                         [(15 + at, len(gw), "SECRET", "auth-scheme-any-case")])

    def _four(self, text, fields):
        # (start, end) of auth-scheme or auth-scheme-any-case at core.scan, core.findings, findings_with and, for one
        # field over the whole text, findings_by_leaf in both layouts
        from maisecrets.detection import leaves
        ids = ("auth-scheme", "auth-scheme-any-case")
        out = {"scan": [(m.start, m.end) for m in detect.scan(text, channel="tool", fields=fields) if m.kind in ids],
               "findings": [(m.start, m.end) for m in detect.findings(text, channel="tool", fields=fields)
                            if m.kind in ids],
               "findings_with": [(m.start, m.end) for m in detect.Detector().findings_with(
                   text, "tool", fields=fields).findings if m.kind in ids]}
        if len(fields) == 1 and fields[0][:2] == (0, len(text)):
            for layout in ("lines", "json"):
                out[layout] = [(m.start, m.end) for _leaf, m in leaves.findings_by_leaf(
                    detect.Detector(), {"authorization": text}, "tool", layout=layout) if m.kind in ids]
        return out

    def test_a_disguised_value_in_a_field_reads_as_the_exact_word_at_every_entry_point(self):
        # Gate A round 6, HIGH 1: a zero-width character inside the value of an Authorization field. The field is
        # scanned as `authorization: <value>` by the ordinary scan, with its copy without disguises and its offsets
        zw = "\u200b"
        v = self.TOK[:8] + zw + self.TOK[8:]
        for exact, other in (("Bearer", "bearer"), ("Basic", "BASIC")):
            a, b = exact + " " + v, other + " " + v
            want = self._four(a, [(0, len(a), ("authorization",))])
            with self.subTest(scheme=other):
                self.assertEqual(want["scan"], [(7 if exact == "Bearer" else 6, len(a))])
                self.assertEqual(self._four(b, [(0, len(b), ("authorization",))]), want)

    def test_a_zero_width_character_before_the_scheme_word_reads_as_the_exact_word_in_both_channels(self):
        # Gate B round 6, L2: in the prompt channel no copy without disguises is read; auth-scheme finds the value
        # after a zero-width character before `Bearer`, and the other case after the label does the same
        for z in ("\u200b", "\u200b\u200b", "\ufeff", " \u2060"):
            for ch in ("prompt", "tool"):
                for frame, field in (("Authorization: " + z + "{s} {t}", False), (z + "{s} {t}", True)):
                    a, b = frame.format(s="Bearer", t=self.TOK), frame.format(s="bearer", t=self.TOK)
                    fa = [(0, len(a), ("authorization",))] if field else None
                    fb = [(0, len(b), ("authorization",))] if field else None
                    want = [(m.start, m.end) for m in detect.findings(a, channel=ch, fields=fa)
                            if m.kind == "auth-scheme"]
                    with self.subTest(text=b, channel=ch):
                        self.assertEqual(len(want), 1)
                        self.assertEqual([(m.start, m.end) for m in detect.findings(b, channel=ch, fields=fb)
                                          if m.kind == "auth-scheme-any-case"], want)

    def test_a_nested_field_in_the_blanks_before_the_value_takes_nothing_from_it(self):
        # Gate A round 6, HIGH 2: a short field inside the leading blanks of a longer one
        for exact, other in (("Bearer", "bearer"), ("Basic", "basic")):
            a, b = "    " + exact + " " + self.TOK, "    " + other + " " + self.TOK
            f = [(0, len(a), ("authorization",)), (1, 2, ("authorization",))]
            want = self._four(a, f)
            with self.subTest(scheme=other):
                self.assertEqual(want["scan"], [(len(a) - len(self.TOK), len(a))])
                self.assertEqual(self._four(b, f), want)

    def test_a_disguised_label_or_scheme_word_reads_as_the_exact_word_does(self):
        # Gate A round 5: the tool channel reads a copy without zero-width characters for the ordinary rules; the
        # late rule reads the same copy. The exact word gives auth-scheme there, the other case the same span
        zw = "\u200b"
        for label, other, exact in (("Authori" + zw + "zation", "bearer", "Bearer"),
                                    ("Authorization", "bear" + zw + "er", "Bear" + zw + "er"),
                                    ("Authori" + zw + "zation", "bas" + zw + "ic", "Bas" + zw + "ic")):
            a, b = label + ": " + exact + " " + self.TOK, label + ": " + other + " " + self.TOK
            want = [(m.start, m.end) for m in detect.findings(a, channel="tool") if m.kind == "auth-scheme"]
            with self.subTest(text=b):
                self.assertEqual(len(want), 1)
                self.assertEqual([(m.start, m.end) for m in detect.findings(b, channel="tool")
                                  if m.kind == "auth-scheme-any-case"], want)
        # in the value of an Authorization field too
        v = "bear" + zw + "er " + self.TOK
        self.assertEqual([(m.end, m.kind) for m in detect.findings(v, channel="tool",
                                                                    fields=[(0, len(v), ("authorization",))])],
                         [(len(v), "auth-scheme-any-case")])

    def test_a_der_body_keeps_its_hit_and_a_long_rest_of_the_value_is_added(self):
        # Gate A round 5: next finds the DER body after `bearer` (private-key-der-base64) and nothing of the rest; the
        # whole value after `Bearer` is one auth-scheme hit. The DER hit stays (a whole span would change its kind on
        # next's input). A rest of 16 characters and more is a hit of the new rule; a shorter rest (abcd) is no value
        # to store on its own (Gate B round 5, M1), and next leaves it in the clear too
        raw = bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))
        der = base64.b64encode(raw).decode()
        for rest, more in (("abcd", False), ("T2439f3a7c1e5b9f3a7c", True)):
            value = der + rest
            with self.subTest(rest=rest):
                self.assertEqual(spans("Authorization: Bearer " + value, channel="tool"),
                                 [(22, 22 + len(value), "SECRET", "auth-scheme")])
                want = [(22, 86, "SECRET", "private-key-der-base64")]
                if more:
                    want.append((86, 22 + len(value), "SECRET", "auth-scheme-any-case"))
                self.assertEqual(spans("Authorization: bearer " + value, channel="tool"), want)

    def test_any_run_of_blanks_after_the_label_counts_in_linear_time(self):
        # Gate A round 5: 17 blanks were past the old limit of 16; the exact word has no limit there
        for n in (0, 16, 17, 3000):
            for blank in (" ", "\t"):
                text = "Authorization:" + blank * n + "bearer " + self.TOK
                with self.subTest(n=n, blank=repr(blank)):
                    self.assertEqual(kinds(text, channel="tool"), [("auth-scheme-any-case", self.TOK)])
        from _timing import assert_linear
        for make in (lambda n: "authorization" + " " * n + "x", lambda n: "authorization:" + " " * n + "x",
                     lambda n: "Authorization: " * (n // 15 + 1)):
            assert_linear(self, lambda t: detect.findings(t, channel="tool"), make, 64000)

    def test_a_header_name_that_ends_in_authorization_is_no_label(self):
        # Gate A round 5: a token character of RFC 9110 before the word makes another header name
        for c in "!#$%&*+.^_|~-x'`":
            text = "X" + c + "Authorization: bearer " + self.TOK
            with self.subTest(text=text):
                self.assertNotIn("auth-scheme-any-case", [k for k, _v in kinds(text, channel="tool")])
        for text in ("'Authorization': 'bearer " + self.TOK + "'", "`Authorization: bearer " + self.TOK + "`",
                     'h = {"Authorization": "bearer ' + self.TOK + '"}', "(Authorization: bearer " + self.TOK + ")",
                     "h = {'Authorization': 'bearer " + self.TOK + "'}",
                     "x = `Authorization: bearer " + self.TOK + "`"):
            with self.subTest(text=text):
                self.assertEqual(kinds(text, channel="tool"), [("auth-scheme-any-case", self.TOK)])

    def test_a_field_that_ends_inside_the_value_gives_one_hit(self):
        # Gate A round 5: the label in the text and a field that ends one character early found the value twice
        text = "Authorization: bearer " + self.TOK
        for end in (len(text) - 1, len(text), len(text) - 5):
            with self.subTest(end=end):
                self.assertEqual(spans(text, channel="tool", fields=[(15, end, ("authorization",))]),
                                 [(22, len(text), "SECRET", "auth-scheme-any-case")])

    def test_many_authorization_fields_over_one_value_take_linear_time(self):
        # Gate A round 5 and 6: identical fields over one string are scanned once, and disjoint fields (the strings of
        # a response, as the gateway passes them) once each. Overlapping distinct fields are not bounded here: the
        # ordinary field step of next already scans each field once. This test times the late step alone
        from _timing import assert_linear
        from maisecrets.detection import late_rules
        zw = "\u200b"

        def same(n, scheme="bearer "):
            text = " " * 8 + scheme + (self.TOK * (n // len(self.TOK) + 1))[:n]
            return text, [(0, len(text))] * (n // 64 + 1)

        def disjoint(n, scheme="bearer "):
            one = scheme + self.TOK
            text = "\n".join([one] * (n // len(one) + 1))
            return text, [(i * (len(one) + 1), i * (len(one) + 1) + len(one)) for i in range(n // len(one) + 1)]
        hidden = "bear" + zw + "er "
        text, f = same(400)
        self.assertEqual(len(late_rules.auth_fields(text, f, "tool")), 1)
        self.assertEqual(len(late_rules.added(text, [], None, None, "tool", "", f)), 1)
        text, f = disjoint(4000, hidden)
        self.assertEqual(len(late_rules.added(text, [], None, None, "tool", "", f)), len(f))
        for make in (same, disjoint, lambda n: same(n, hidden), lambda n: disjoint(n, hidden)):
            assert_linear(self, lambda x: late_rules.added(x[0], [], None, None, "tool", "", x[1]), make, 64000)

    def test_a_full_stop_after_a_token_that_a_shape_rule_took_is_no_hit(self):
        # Gate B round 5, M1: after `bearer` a shape rule takes the token (as on next), and the late rule added the
        # full stop after it as a SECRET of its own. A part with no letter or digit is no part; the shape hit stays
        tok = "ghp_" + ("T243" + "9f3a7c1e5b" * 4)[:36]
        for rest in (".", "." * 20):
            text = "Authorization: bearer " + tok + rest
            with self.subTest(rest=rest):
                got = spans(text, channel="tool")
                self.assertEqual([(a, b) for a, b, _t, _k in got], [(22, 22 + len(tok))])
                self.assertNotEqual(got[0][3], "auth-scheme-any-case")   # the shape rule's kind, as on next

    def test_a_string_of_an_object_keeps_the_fixture_reading_of_its_layout(self):
        # Gate B round 5, M2: in findings_by_leaf a marker at the start of a string stands after its key in the
        # layout, and next keeps the hit after `Bearer` there; the other case keeps it too. A test path drops both
        from maisecrets.detection import leaves
        # Gate A round 6: a marker after a line break inside the string starts a line of the layout too; next drops
        # the exact word there as a fixture in layout lines, and the other case reads the layout as the exact word does
        for layout in ("lines", "json"):
            for head in ("", "a\n", "a\n\n"):
                def leaf(s, layout=layout, head=head):
                    obj = {"src": head + "def test_x():\n    h = 'Authorization: " + s + " " + self.TOK + "'"}
                    return [(m.start, m.end, m.kind) for _leaf, m in
                            leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout=layout)]
                with self.subTest(layout=layout, head=head):
                    want = leaf("Bearer")
                    if layout == "lines" and head:
                        self.assertEqual(want, [])
                    self.assertEqual(leaf("bearer"), [(x, y, "auth-scheme-any-case") for x, y, _k in want])
        for path, kept in (("src/app.py", True), ("", True), ("tests/test_app.py", False)):
            for layout in ("lines", "json"):
                for exact, other in (("Bearer", "bearer"), ("Basic", "BASIC")):
                    def got(s, layout=layout, path=path):
                        obj = {"src": "def test_x():\n    h = 'Authorization: " + s + " " + self.TOK + "'\n"}
                        return [(m.start, m.end, m.kind) for _leaf, m in
                                leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout=layout, path=path)]
                    with self.subTest(path=path, layout=layout, scheme=other):
                        want = got(exact)
                        self.assertEqual(len(want), 1 if kept else 0)
                        self.assertEqual(got(other), [(a, b, "auth-scheme-any-case") for a, b, _k in want])

    def test_many_late_hits_in_one_labelled_string_take_linear_time(self):
        # Gate A round 7: the late step of findings_by_leaf built the string's field after its label once per late
        # hit for the check of the fixtures. It builds it once per string
        from _timing import assert_linear
        from maisecrets.detection import leaves
        line = "Authorization: bearer " + self.TOK

        def make(n):
            return {"h": "\n".join([line] * (n // (len(line) + 1) + 1))}
        obj = make(4000)
        got = leaves.findings_by_leaf(detect.Detector(), obj, "tool", layout="lines")
        self.assertEqual(len(got), 4000 // (len(line) + 1) + 1)
        self.assertEqual({m.kind for _leaf, m in got}, {"auth-scheme-any-case"})
        leaf = leaves.json_text(obj)[1][0]
        place = leaves._layout_place(None, leaves._label)(leaf)
        a, b = (detect.Match("auth-scheme-any-case", "SECRET", self.TOK, x, x + 44) for x in (22, 89))
        self.assertIs(place(a)[0], place(b)[0])
        self.assertEqual(place(a)[1:], (len("h: ") + 22, len("h: ") + 66))
        assert_linear(self, lambda o: leaves.findings_by_leaf(detect.Detector(), o, "tool", layout="lines"), make,
                      64000)

    def test_a_label_or_scheme_word_outside_ascii_is_no_label_at_any_entry_point(self):
        # Gate A round 7: a dotless i, a capital I with a dot or a long s matched the label or the scheme word in
        # Unicode case; next gives no hit for them, also with the exact word (Baſic), and a field name compares in
        # ASCII case. The rule reads ASCII case only, in the text, in a field and in a key of findings_by_leaf
        from maisecrets.detection import late_rules, leaves
        dotless, dotted, long_s = "\u0131", "\u0130", "\u017f"
        labels = ("Author" + dotless + "zation", "Author" + dotted + "zation", "AUTHOR" + dotted + "ZATION")
        schemes = ("ba" + long_s + "ic", "Ba" + long_s + "ic", "baS" + dotted + "c")
        # the plain word later in the text starts the late pass, so the label of the rule decides
        texts = [lab + ": bearer " + self.TOK + end for lab in labels for end in ("", " (no authorization)")] + \
                ["Authorization: " + sch + " " + self.TOK for sch in schemes]
        fields = [(lab, "bearer " + self.TOK) for lab in labels] + \
                 [("authorization", sch + " " + self.TOK) for sch in schemes]
        for ch in ("prompt", "tool"):
            for text in texts:
                with self.subTest(text=text, channel=ch):
                    self.assertEqual(kinds(text, channel=ch), [])
                    self.assertEqual([m.kind for m in detect.scan(text, channel=ch)], [])
                    self.assertEqual([m.kind for m in detect.Detector().findings_with(text, ch).findings], [])
                    for layout in ("lines", "json"):
                        self.assertEqual(leaves.findings_by_leaf(detect.Detector(), {"x": text}, ch, layout=layout),
                                         [])
            for name, value in fields:
                f = [(0, len(value), (name,))]
                with self.subTest(name=name, value=value, channel=ch):
                    self.assertEqual(late_rules.auth_field((name,)), name == "authorization")
                    self.assertEqual(kinds(value, channel=ch, fields=f), [])
                    self.assertEqual([m.kind for m in detect.scan(value, channel=ch, fields=f)], [])
                    self.assertEqual([m.kind for m in detect.Detector().findings_with(value, ch, fields=f).findings],
                                     [])
                    for layout in ("lines", "json"):
                        self.assertEqual(leaves.findings_by_leaf(detect.Detector(), {name: value}, ch, layout=layout),
                                         [])

    def test_findings_with_adds_a_der_key_part_under_the_detector_of_the_call(self):
        # Gate A round 7: findings_with adds its key parts under its own detector (round 6, Gate B M1). For the DER
        # key part this is a change against next for a custom detector: next read the active detector. The detector
        # of the call decides; with the default detector both read alike
        der = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))).decode()
        text = "key " + der

        # Gate B round 8: the same for an allow list that holds the DER value itself
        class Off(detect.Sources):
            def allow_list(self):
                return frozenset(), frozenset({"private-key-der-base64"})

        class Value(detect.Sources):
            def allow_list(self):
                return frozenset({der}), frozenset()
        for off in (Off, Value):
            for active in (False, True):
                for call in (False, True):
                    a = detect.Detector(sources=off()) if active else detect.Detector()
                    c = detect.Detector(sources=off()) if call else detect.Detector()
                    with self.subTest(off=off.__name__, active_off=active, call_off=call), a.activate():
                        self.assertEqual([(m.kind, m.start, m.end) for m in c.findings_with(text, "tool").findings],
                                         [] if call else [("private-key-der-base64", 4, 4 + len(der))])

    def test_a_label_after_an_escaped_line_break_of_json_text_counts(self):
        # Gate B round 7: a raw HTTP request inside a JSON tool result; json.dumps writes its line breaks as \r\n, and
        # the letter before the label is the n of the escape
        for exact, other in (("Bearer", "bearer"), ("Basic", "BASIC")):
            for raw in ("GET / HTTP/1.1\r\nHost: h\r\nAuthorization: {s} {t}\r\n\r\n", "line1\nauthorization: {s} {t}",
                        "a\tAuthorization: {s} {t}"):
                a = json.dumps({"raw": raw.format(s=exact, t=self.TOK)})
                b = json.dumps({"raw": raw.format(s=other, t=self.TOK)})
                for ch in ("prompt", "tool"):
                    want = [(m.start, m.end) for m in detect.findings(a, channel=ch) if m.kind == "auth-scheme"]
                    with self.subTest(text=b, channel=ch):
                        self.assertEqual(len(want), 1)
                        self.assertEqual([(m.start, m.end) for m in detect.findings(b, channel=ch)
                                          if m.kind == "auth-scheme-any-case"], want)
        # Gate A round 8: an escaped backslash before n, r or t is no line break; an odd run of backslashes is
        # (the plain word at the end starts the late pass, so the label of the rule decides, not the hint)
        for raw, hit in (("a\\nAuthorization: {s} {t}", False), ("a\\tAuthorization: {s} {t}", False),
                         ("a\\\nAuthorization: {s} {t}", True), ("a\\\\\nAuthorization: {s} {t}", True),
                         ("a\\\\nAuthorization: {s} {t}", False),
                         ("a\\nAuthorization: {s} {t} (no authorization)", False),
                         ("a\\\\nAuthorization: {s} {t} (no authorization)", False)):
            a = json.dumps({"raw": raw.format(s="Bearer", t=self.TOK)})
            b = json.dumps({"raw": raw.format(s="bearer", t=self.TOK)})
            want = [(m.start, m.end) for m in detect.findings(a, channel="tool") if m.kind == "auth-scheme"]
            with self.subTest(text=b):
                self.assertEqual(len(want), 1)
                self.assertEqual([(m.start, m.end) for m in detect.findings(b, channel="tool")
                                  if m.kind == "auth-scheme-any-case"], want if hit else [])
        # an escape is no label start for another word: `\nX-Authorization` stays another header
        text = json.dumps({"raw": "a\nX-Authorization: bearer " + self.TOK})
        self.assertNotIn("auth-scheme-any-case", [m.kind for m in detect.findings(text, channel="tool")])

    def test_a_scheme_word_anywhere_in_an_authorization_field_reads_as_the_exact_word(self):
        # Gate B round 7: the field name is the evidence, and auth-scheme reads the exact word anywhere in the value;
        # the other case reads alike, after a line break, a no-break space or other text, and not inside a word
        # Gate A round 8: a scheme word in the run after another one (basic bearer, basic /bearer)
        for head in ("\n", "\r\n", "\u00a0", "prefix text\n", "x=", "a ", "xx", "-", "_", "\u200b", "basic ",
                     "basic /", "Basic ", "BEARER /", "x basic ", "bearer ", "bearer x,"):
            for exact, other in (("Bearer", "bearer"), ("Basic", "bAsIc")):
                a, b = head + exact + " " + self.TOK, head + other + " " + self.TOK
                want = self._four(a, [(0, len(a), ("authorization",))])
                with self.subTest(head=repr(head), scheme=other):
                    self.assertEqual(self._four(b, [(0, len(b), ("authorization",))]), want)
                    self.assertEqual(bool(want["scan"]), head not in ("xx", "-", "_"))
        # many scheme words in one field, also one run with a scheme word inside it: one read of each part
        from _timing import assert_linear
        from maisecrets.detection import late_rules
        def make(n, unit):
            text = (unit * (n // len(unit) + 1))[:n]
            return text, [(0, len(text))]
        # Gate A round 10: a zero-width character in each value, read in the copy without disguises
        zw = "bearer " + self.TOK[:8] + "\u200b" + self.TOK[8:] + "\n"
        # Gate B round 11: blanks written as entities; the run after a part of the copy ends at a blank of the copy
        ents = tuple("bearer" + e + self.TOK + e for e in ("&#32;", "&#9;", "&#x20;"))
        for unit in ("bearer " + self.TOK + "\n", "bearer /", "basic bearer " + self.TOK + "\n", "basic /", zw) + ents:
            assert_linear(self, lambda x: late_rules.added(x[0], [], None, None, "tool", "", x[1]),
                          lambda n, unit=unit: make(n, unit), 64000)
        for unit in ("bearer " + self.TOK + "\n", "basic bearer " + self.TOK + "\n"):
            text, f = make(len(unit) * 80, unit)
            with self.subTest(unit=unit):
                got = late_rules.added(text, [], None, None, "tool", "", f)
                self.assertEqual([(m.start, m.end) for m in got],
                                 [(i * len(unit) + len(unit) - 45, i * len(unit) + len(unit) - 1) for i in range(80)])

    def test_the_parts_of_a_field_are_in_order_and_each_once(self):
        # Codex round 11: the raw parts and the parts of the copy without disguises merge in one pass; a part that
        # both find is one part, and a part that only the copy finds keeps its place before a later raw part
        from maisecrets.detection import late_rules
        zw = self.TOK[:8] + "\u200b" + self.TOK[8:]
        text = "x bearer " + zw + "\nbearer " + self.TOK + "\u200b"
        got = late_rules._scheme_parts(text, 0, len(text), "tool")
        self.assertEqual(got, sorted(set(got)))
        self.assertEqual([x for x, _y in got], [2, text.index("\nbearer") + 1])
        # Codex round 12: for one start the longer run stays (the raw run holds the trailing zero-width character)
        self.assertEqual(got, [(2, 2 + len("bearer ") + len(zw)), (text.index("\nbearer") + 1, len(text))])

    def test_a_name_service_hit_leaves_no_short_part_of_the_value(self):
        # Gate A round 6: the name service took the value from its second character; the late part before it was
        # one character long. A part needs the rule's minimum length (16) after the name service too
        text = "Authorization: bearer " + self.TOK

        class Remote:
            format = "hf"

            def __init__(self, a):
                self.a = a

            def ask(self, _text, _occupied, _deadline):
                return [(self.a, len(text), "NAME", 0.9)], "ok"
        for rest, kept in ((1, False), (15, False), (16, True)):
            got = detect.Detector().findings_with(text, "tool", remote=Remote(22 + rest)).findings
            with self.subTest(rest=rest):
                self.assertEqual([(m.start, m.end) for m in got if m.kind == "auth-scheme-any-case"],
                                 [(22, 22 + rest)] if kept else [])
                self.assertEqual([(m.start, m.end) for m in got if m.kind.startswith("remote:")],
                                 [(22 + rest, len(text))])

    def test_the_allow_list_switches_the_rule_off_with_auth_scheme(self):
        # Gate B round 5, L1: an allow list that switches auth-scheme off switches the other case off too
        class Off(detect.Sources):
            def allow_list(self):
                return frozenset(), frozenset({"auth-scheme"})
        d = detect.Detector(sources=Off())
        for s in ("Bearer", "bearer", "BASIC"):
            text = "Authorization: " + s + " " + self.TOK
            with self.subTest(text=text):
                self.assertEqual([m.kind for m in d.findings(text, "tool")], [])
                # Gate B round 6, M1: findings_with adds its key parts under this detector's allow list too
                self.assertEqual([m.kind for m in d.findings_with(text, "tool").findings], [])
                f = [(0, len(text), ("authorization",))]
                self.assertEqual([m.kind for m in d.findings_with(text, "tool", fields=f).findings], [])
        # Gate B round 6, L4: the reason names the rule that the person listed
        with d.activate():
            self.assertEqual(detect.explain_allowed("Authorization: bearer " + self.TOK),
                             "your allow list switches off the rule auth-scheme")
        self.assertTrue(detect.switched_off("auth-scheme-any-case", frozenset({"auth-scheme"})))
        self.assertFalse(detect.switched_off("auth-scheme", frozenset({"auth-scheme-any-case"})))

    def test_the_late_hint_needs_the_word_authorization(self):
        from maisecrets.detection import late_rules
        for text, hinted in (("Authorization: x", True), ("proxy-authorization: x", True), ('"authorization"', True),
                             ("preauthorization: x", False), ("authorizationStatus: x", False),
                             ("authorization_url: x", False), ("basic " + self.TOK, False)):
            with self.subTest(text=text):
                self.assertEqual(late_rules.hinted(text), hinted)
        self.assertTrue(late_rules.hinted("basic " + self.TOK, True))   # the value of an Authorization field

    def test_prose_after_a_scheme_word_with_no_label_is_no_hit(self):
        # also where the word authorization stands later in the text and the late pass runs
        for v in self.GATE_VALUES:
            for s in ("bearer", "basic", "BASIC", "Bearer token", "bearer token"):
                for text in (s + " " + v, s + " " + v + " (no authorization header)"):
                    with self.subTest(text=text):
                        self.assertNotIn("auth-scheme-any-case", [k for k, _v in kinds(text, channel="tool")])
        for text in ("bearer tokens are short-lived", "Basic authentication-is-enabled", "token exchange",
                     "the token authentication.", "Digest authentication"):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text, channel=channel):
                    self.assertEqual(kinds(text, channel=channel), [])

    def test_bearer_and_basic_keep_their_span_rule_and_type(self):
        # the hit of auth-scheme on next: the same start, end, type and rule, also with fields= and beside a new hit
        for s in ("Bearer", "Basic"):
            for f in self.FRAMES:
                text = f.format(s=s, t=self.TOK)
                at = text.index(self.TOK)
                want = [(at, at + len(self.TOK), "SECRET", "auth-scheme")]
                with self.subTest(text=text):
                    self.assertEqual(spans(text, channel="tool"), want)
                    self.assertEqual(spans(text, channel="tool", fields=[(0, len(text), ("headers", "auth"))]), want)
        # a scheme word in another case before an exact one takes nothing from it (Gate A, B1)
        text = "basic documentation/Basic " + self.TOK
        at = text.index(self.TOK)
        self.assertEqual(spans(text), [(at, at + len(self.TOK), "SECRET", "auth-scheme")])
        both = "Authorization: bearer " + self.TOK + " and Bearer " + self.TOK
        self.assertEqual(spans(both), [(22, 22 + len(self.TOK), "SECRET", "auth-scheme-any-case"),
                                       (both.rindex(self.TOK), len(both), "SECRET", "auth-scheme")])

    def test_a_scheme_word_in_another_case_counts_only_where_a_header_puts_it(self):
        # with no Authorization label, bearer and basic are words, also at the start of a text (round 3); Bearer and
        # Basic as before
        for f in self.NO_LABEL:
            for s in ("bearer", "BASIC", "bearer token"):
                text = f.format(s=s, t=self.TOK)
                with self.subTest(text=text):   # label-prose-key finds `bearer token <value>` as on next
                    for channel in ("tool", "prompt"):
                        self.assertNotIn("auth-scheme-any-case", [k for k, _v in kinds(text, channel=channel)])

    def test_the_new_rule_never_takes_the_span_or_type_of_an_earlier_hit(self):
        # Gate A, H1: a rule of your own after the built-in rules keeps its type
        mine = detect.user_rule("t243", "CUSTOM", "T243[a-z0-9]+")
        built = [r for r in detect.rules() if r.id in ("auth-scheme", "auth-scheme-any-case")]
        self.assertEqual(len(built), 2)
        for s in ("basic", "BEARER"):
            text = "Authorization: " + s + " " + self.TOK
            at = text.index(self.TOK)
            with self.subTest(text=text):
                got = [(m.start, m.end, m.type) for m in detect.scan(text, rule_list=built + [mine])]
                self.assertEqual(got, [(at, at + len(self.TOK), "CUSTOM")])

    def test_the_late_rule_scans_in_linear_time(self):
        # a guard for the rule on every text: long values and many header lines
        from _timing import assert_linear
        assert_linear(self, lambda t: detect.findings(t, channel="tool"),
                      lambda n: "Authorization: basic Ab" + "c" * n + "1x", 64000)
        assert_linear(self, lambda t: detect.findings(t, channel="tool"),
                      lambda n: "Authorization: bearer abc" + "1" * n + "X", 64000)
        line = "Authorization: basic Ab" + "c" * 40 + "1x\n"
        assert_linear(self, lambda t: detect.findings(t, channel="tool"),
                      lambda n: (line * (n // len(line) + 1))[:n], 64000)

    def test_a_lone_value_after_digest_negotiate_and_token_with_no_label_are_no_scheme_of_the_rules(self):
        # #282: Token after a label and the response= of a Digest list are read (tests/test_auth_token_scheme.py)
        for text in ("FROM golang@sha256 digest public.ecr.aws/docker/library/golang",
                     "token 1HGBH41JXMN109186", "Authorization: Negotiate " + "TlRMTVNTUAAB" + "AAAAB4IIog" * 3,
                     "Authorization: Digest " + self.TOK):
            with self.subTest(text=text):
                got = [k for k, _v in kinds(text, channel="tool")]
                self.assertNotIn("auth-scheme", got)
                self.assertNotIn("auth-scheme-any-case", got)
