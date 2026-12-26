"""The key body rule of #236 only adds, ends a key where its structure ends, and scans in linear time.

Round 3 of the review: with password field metadata, a key hit replaced the hit of the password ([0,76) became
[0,64), 12 characters clear), because the key hits were taken before the fields. Now the outermost scan() or
findings() adds the key parts as its last step (maisecrets/detection/late_rules.py). Each test compares the full
(start, end, rule, type) tuples of a scan without that step (the base) and with it: every base tuple stays, and each
new tuple is a key part that overlaps no other hit.

Every key here is built at run time from parts (seeded random bytes in the structure of a key), or made by ssh-keygen
in a temp dir when it is on the PATH. No literal key or password sits in the tree.

Run: python3 -m unittest tests.test_private_key_body_add_only -v
"""
from __future__ import annotations

import base64
import collections
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_private_key_body import (  # noqa: E402  (its import of _isolate comes first)
    B64, DASHES, ED25519, RSA, V0, all_masked, lines_of, oid, secret_hits, seq, synthetic, tlv,
)
from _timing import assert_linear  # noqa: E402

from maisecrets import detect  # noqa: E402
from maisecrets.detection import Active, Detector, Host, NO_REFERENCES, Sources, core, late_rules, user_rule  # noqa: E402,E501
from maisecrets.detection.leaves import findings_by_leaf  # noqa: E402

RULE = "private-key-der-base64"
SUFFIX = "!Kx7" + "mQ2vLp9a"   # 12 characters after a key body inside a password


def rnd(r: random.Random, n: int) -> bytes:
    return bytes(r.getrandbits(8) for _ in range(n))


def ed(r: random.Random, n: int = 32) -> bytes:
    """An Ed25519 PKCS#8 structure around n random bytes (32: 48 bytes, one line of 64 base64 characters)."""
    return seq(V0, seq(oid(ED25519)), tlv(0x04, tlv(0x04, rnd(r, n))))


def ssh_str(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def openssh(r: random.Random, private_len: int = 136) -> bytes:
    """An openssh-key-v1 structure from parts: no cipher, one Ed25519 public key, a private block of random bytes.
    With 136 bytes it has the 234 bytes (312 base64 characters) of a real Ed25519 key."""
    public = ssh_str(b"ssh-ed25519") + ssh_str(rnd(r, 32))
    return (b"openssh-key-v1\0" + ssh_str(b"none") + ssh_str(b"none") + ssh_str(b"") + (1).to_bytes(4, "big")
            + ssh_str(public) + ssh_str(rnd(r, private_len)))


def wrap(raw: bytes, width: int) -> list:
    s = base64.b64encode(raw).decode()
    return [s[i:i + width] for i in range(0, len(s), width)]


def tuples(found) -> list:
    return [(m.start, m.end, m.kind, m.type) for m in found]


def _no_late(text, hits, *_args):
    return hits


def base_and_head(run):
    """(base, head): the tuples of run() without the last step of late_rules, and with it."""
    head = tuples(run())
    with mock.patch.object(late_rules, "added", _no_late):
        base = tuples(run())
    return base, head


def chars(text: str, part: str) -> set:
    a = text.index(part)
    return {i for i in range(a, a + len(part)) if not text[i].isspace()}


def masked(text: str) -> set:
    return {i for m in detect.findings(text, channel="tool") if m.type == "SECRET" for i in range(m.start, m.end)}


class OnlyAddTests(unittest.TestCase):
    def assert_adds(self, run) -> list:
        """Every base tuple is still there, unchanged; each new tuple is a part of a key that overlaps no other."""
        base, head = base_and_head(run)
        self.assertEqual(collections.Counter(base) - collections.Counter(head), collections.Counter(),
                         "a base tuple changed or went")
        new = sorted((collections.Counter(head) - collections.Counter(base)).elements())
        for t in new:
            self.assertEqual(t[2:], (RULE, "SECRET"))
        others = sorted(base) + new
        if base == sorted(base):
            self.assertEqual(head, sorted(head), "the hits come in order")
        for t in new:
            self.assertFalse(any(o != t and o[0] < t[1] and t[0] < o[1] for o in others), f"{t} overlaps a hit")
        return new

    def test_a_key_body_inside_a_longer_password_keeps_the_password_hit(self):
        """Gate A round 2, B1: the base masked [10,86); the key rule took [10,74) and the suffix went clear."""
        body = base64.b64encode(ed(random.Random(400))).decode()
        for text in (f'password="{body}{SUFFIX}"\n', f"password={body}:{SUFFIX[1:]}\n",
                     f'{{"password": "x{body}"}}', f"token: {body}{SUFFIX[1:]}\n"):
            for channel in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=channel):
                    self.assertEqual(self.assert_adds(lambda: detect.findings(text, channel=channel)), [])
                    self.assert_adds(lambda: detect.scan(text, channel=channel))

    def test_a_value_with_password_field_metadata_keeps_its_hit(self):
        """Gate A round 3, B1: a value whose field name says password. The base hit is the value whole."""
        body = base64.b64encode(ed(random.Random(400))).decode()
        for value in (body + SUFFIX, body, "x" + body):
            for name in (("password",), ("db", "password"), ("users", "0", "pass")):
                fields = [(0, len(value), name)]
                for run in (lambda: detect.findings(value, channel="tool", fields=fields),
                            lambda: detect.scan(value, channel="tool", fields=fields)):
                    with self.subTest(n=len(value), name=name):
                        base, head = base_and_head(run)
                        self.assertEqual(head, base)
                        self.assertTrue(any(a == 0 and b >= len(value) for a, b, _k, _t in base), base)

    def test_a_field_after_other_text_keeps_its_hit_and_the_key_adds_the_rest(self):
        body = base64.b64encode(ed(random.Random(401))).decode()
        rsa = "\n".join(lines_of(synthetic(random.Random(402))["rsa-pkcs8"]))
        text = f"{body}{SUFFIX}\n{rsa}\n"
        fields = [(0, len(body) + len(SUFFIX), ("password",))]
        new = self.assert_adds(lambda: detect.findings(text, channel="tool", fields=fields))
        self.assertEqual([(a, b) for a, b, _k, _t in new], [(text.index(rsa), text.index(rsa) + len(rsa))])

    def test_a_rule_of_your_own_keeps_its_hit(self):
        rsa = lines_of(synthetic(random.Random(403))["rsa-pkcs8"])
        rule = user_rule("deploy-key-head", "SECRET", r"(MII[A-Za-z0-9+/]{20})", keywords=("mii",), secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), sources=Given(),
                       references=NO_REFERENCES, host=Host(user="t", year=2026))
        text = "\n".join(rsa) + "\n"
        new = self.assert_adds(lambda: det.findings(text, channel="tool"))
        base, _head = base_and_head(lambda: det.findings(text, channel="tool"))
        mine = [t for t in base if t[2] == "user:deploy-key-head"]
        self.assertEqual([t[0] for t in mine], [0])
        self.assertEqual([(a, b) for a, b, _k, _t in new], [(mine[0][1], len(text) - 1)])

    def test_a_rule_of_your_own_inside_a_key_leaves_two_parts_without_line_breaks(self):
        rsa = lines_of(synthetic(random.Random(409))["rsa-pkcs8"])
        rule = user_rule("line-two", "SECRET", "(" + rsa[1][:30].replace("+", "[+]") + ")", secret_group=1)

        class Given(Sources):
            def user_rules(self):
                return [rule]
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), sources=Given(),
                       references=NO_REFERENCES, host=Host(user="t", year=2026))
        text = "\n".join(rsa) + "\n"
        new = self.assert_adds(lambda: det.findings(text, channel="tool"))
        base, _head = base_and_head(lambda: det.findings(text, channel="tool"))
        mine = [t for t in base if t[2] == "user:line-two"]
        self.assertEqual([t[0] for t in mine], [len(rsa[0]) + 1])
        self.assertEqual([(a, b) for a, b, _k, _t in new], [(0, len(rsa[0])), (mine[0][1] + 1, len(text) - 1)]
                         if text[mine[0][1]] == "\n" else [(0, len(rsa[0])), (mine[0][1], len(text) - 1)])

    def test_an_escaped_line_break_at_the_ends_of_a_part_is_no_part_of_it(self):
        """A key in a JSON string, a rule of your own on its second line: the parts before and after it start and end
        at base64, not at the `\\n` escape."""
        rsa = lines_of(synthetic(random.Random(411))["rsa-pkcs8"])
        rule = user_rule("line-two", "SECRET", "(" + re.escape(rsa[1]) + ")", secret_group=1)   # the whole line

        class Given(Sources):
            def user_rules(self):
                return [rule]
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), sources=Given(),
                       references=NO_REFERENCES, host=Host(user="t", year=2026))
        text = '{"k": "' + "\\n".join(rsa) + '"}'
        new = self.assert_adds(lambda: det.findings(text, channel="tool"))
        self.assertGreaterEqual(len(new), 2)
        for a, b, _k, _t in new:
            with self.subTest(part=(a, b)):
                self.assertNotIn(text[a], "\\")
                self.assertNotEqual(text[b - 2:b], "\\n")
        self.assertTrue(all_masked(text, "\\n".join(rsa)))

    def test_overlapping_hits_cover_a_key_part_together(self):
        """Hits may overlap (the rows of a password export add): [0,100) covers [50,60) also with [10,20) inside."""
        Hit = collections.namedtuple("Hit", "start end")
        text = "A" * 120
        self.assertEqual(late_rules.pieces(text, [Hit(0, 100), Hit(10, 20)], [Hit(50, 60)]), [])
        got = late_rules.pieces(text, [Hit(10, 20), Hit(0, 100)], [Hit(90, 110)])
        self.assertEqual([(a, b) for _m, a, b in got], [(100, 110)])

    def test_a_scan_of_other_rules_adds_no_key_part(self):
        body = "\n".join(lines_of(synthetic(random.Random(410))["rsa-pkcs8"]))
        self.assertEqual([m for m in detect.scan(body, enabled={"generic-api-key"}, channel="tool") if m.kind == RULE],
                         [])
        self.assertTrue([m for m in detect.scan(body, enabled={RULE}, channel="tool") if m.kind == RULE])

    def test_a_short_rest_of_a_key_is_masked(self):
        """Gate A round 3, M1: the keyword rule takes a line, and the 4 characters of the key after it are masked."""
        der = seq(V0, seq(oid(ED25519)), tlv(0x04, tlv(0x04, rnd(random.Random(407), 34))))
        lines = wrap(der, 64)
        self.assertEqual(len(lines[-1]), 4)
        text = "secret: " + "\n".join(lines) + "\nnext\n"
        new = self.assert_adds(lambda: detect.findings(text, channel="tool"))
        a = text.index("\n" + lines[-1] + "\n") + 1
        self.assertIn((a, a + 4, RULE, "SECRET"), new)
        lines60 = wrap(ed(random.Random(408)), 60)
        self.assertEqual(len(lines60[-1]), 4)
        for text in ("X_PRIVATE_KEY=" + "\n".join(lines60) + "\nN=1\n", 'X_PRIVATE_KEY="' + "\n".join(lines60) + '"\n'):
            with self.subTest(text=text[:16]):
                self.assertTrue(all_masked(text, "\n".join(lines60)))



class BaseSnapshotTests(unittest.TestCase):
    """The real base: the tuples of origin/next at 118622a1, before the rule (tests/data/private_key_body_base.json,
    written by tests/_key_body_corpus.py from a `git archive` of the base). Gate A round 4, L1: a base made by turning
    the late step off in this tree could not see that a key hit in one string of a record stopped the spread of a
    password to its copy (B1)."""

    @classmethod
    def setUpClass(cls):
        import _key_body_corpus as corpus
        with open(corpus.SNAPSHOT) as f:
            snap = json.load(f)
        cls.base_ref = snap["base"]
        cls.base = snap["cases"]
        cls.head = corpus.tuples()

    def test_the_corpus_digest_sees_the_field_order_and_the_detector_config(self):
        """Gate A round 3, M2: the order of a record's fields changes what a scan reads, and so does the config."""
        import _key_body_corpus as corpus
        digest = corpus.corpus_digest()

        def flip(x):
            if isinstance(x, dict):
                return {k: flip(x[k]) for k in reversed(list(x))}
            return [flip(v) for v in x] if isinstance(x, list) else x
        objs = corpus.objects()
        with mock.patch.object(corpus, "objects", lambda: {k: flip(v) for k, v in objs.items()}):
            self.assertNotEqual(corpus.corpus_digest(), digest)
        real = corpus.config
        with mock.patch.object(corpus, "config", lambda det: {**real(det), "regions": ["generic"]}):
            self.assertNotEqual(corpus.corpus_digest(), digest)
        self.assertEqual(corpus.corpus_digest(), digest)

    def test_the_snapshot_is_of_the_base_and_of_this_corpus(self):
        """Gate A round 2, M2: the commit, the archive and the corpus inputs are checked, not only the case names."""
        import _key_body_corpus as corpus
        with open(corpus.SNAPSHOT) as f:
            snap = json.load(f)
        self.assertEqual(self.base_ref, "118622a1")
        self.assertTrue(snap["commit"].startswith("118622a1") and len(snap["commit"]) == 40)
        self.assertEqual(snap["corpus_sha256"], corpus.corpus_digest(), "the corpus changed: write the snapshot again")
        self.assertEqual(sorted(self.base), sorted(self.head))
        # Gate A round 4, L1: the cases per entry, so a run that drops out shows (with remote: 6 texts, 5 answers,
        # 3 field forms, 2 channels, 2 detectors; layer: 5 answers, 2 channels, 2 detectors)
        self.assertEqual(collections.Counter(k.rsplit("|", 1)[1] for k in self.base),
                         {"findings": 352, "with": 352, "with remote": 360, "leaf json": 40, "leaf label": 40,
                          "leaf lines": 40, "layer": 20, "wrapper leaf json": 20, "wrapper leaf lines": 20})
        # Gate A round 5, L1: the field names reach findings_with() with a service: some pair of cases differs
        changed = [k for k in self.base if " password value|" in k
                   and self.base[k] != self.base[k.replace(" password value|", "|")]]
        self.assertTrue(changed)
        self.assertEqual([t for rows in self.base.values() for t in rows if t[3] == RULE], [],
                         "a snapshot with the new rule is no base")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if not shutil.which("git") or subprocess.run(["git", "-C", root, "cat-file", "-e", snap["commit"]],
                                                     capture_output=True).returncode:
            self.skipTest("the base commit is not in this checkout: its archive is not checked")
        self.assertEqual(corpus.archive(root, snap["commit"])[1], snap["archive_sha256"])

    def test_every_base_tuple_stays_and_each_new_tuple_is_a_key_part(self):
        for case, base in self.base.items():
            head = self.head[case]
            with self.subTest(case=case):
                gone = collections.Counter(map(tuple, base)) - collections.Counter(map(tuple, head))
                self.assertEqual(gone, collections.Counter(), "a base tuple changed or went")
                new = collections.Counter(map(tuple, head)) - collections.Counter(map(tuple, base))
                self.assertEqual([t for t in new if t[3] != RULE], [])

    def test_the_corpus_gives_key_parts_through_every_entry_point(self):
        added = collections.Counter()
        for case, base in self.base.items():
            new = collections.Counter(map(tuple, self.head[case])) - collections.Counter(map(tuple, base))
            added[case.rsplit("|", 1)[1]] += sum(new.values())
        for entry in ("findings", "with", "leaf lines", "leaf json", "leaf label", "wrapper leaf lines",
                      "wrapper leaf json", "with remote", "layer"):
            with self.subTest(entry=entry):
                self.assertGreaterEqual(added[entry], 10 if entry.startswith(("wrapper", "layer")) else 20)

    def test_a_password_repeated_in_a_record_keeps_its_spread(self):
        """B1: the second string of the password keeps the hit of the first, in both channels and layouts."""
        for ch in ("tool", "prompt"):
            for lay in ("leaf lines", "leaf label", "wrapper leaf lines"):
                case = f"plain|repeat pw|{ch}|{lay}"
                with self.subTest(case=case):
                    note = [t for t in self.base[case] if t[0] == "items/0/note"]
                    self.assertTrue(note)
                    self.assertEqual([t for t in self.head[case] if t[0] == "items/0/note"], note)

class StructureEndTests(unittest.TestCase):
    def test_the_short_last_line_of_an_openssh_key_is_masked(self):
        """A 312-character Ed25519 body at 76 columns ends in a line of 8 characters."""
        lines = wrap(openssh(random.Random(410)), 76)
        self.assertEqual(len(lines[-1]), 8)
        text = "x\n" + "\n".join(lines) + "\nnext\n"
        got = masked(text)
        self.assertLessEqual(chars(text, "\n".join(lines)), got)
        self.assertNotIn(text.index("next"), got)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is not on the PATH")
    def test_a_generated_openssh_key_is_masked_whole(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "k")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tester@example.com", "-f", f],
                           check=True, capture_output=True, timeout=60)
            flat = "".join(ln for ln in Path(f).read_text().splitlines() if not ln.startswith("-----"))
        for width in (64, 70, 76):
            lines = [flat[i:i + width] for i in range(0, len(flat), width)]
            for text in ("x\n" + "\n".join(lines) + "\nnext\n", "SSH_KEY=" + "\n".join(lines) + "\nnext\n"):
                with self.subTest(width=width, text=text[:4]):
                    got = masked(text)
                    self.assertLessEqual(chars(text, "\n".join(lines)), got)
                    self.assertNotIn(text.index("next"), got)

    def test_a_body_cut_inside_a_line_masks_the_cut_line(self):
        rsa = lines_of(synthetic(random.Random(411))["rsa-pkcs8"])
        part = "\n".join([rsa[0], rsa[1], rsa[2][:32]])
        text = part + "\n"
        self.assertLessEqual(chars(text, part), masked(text))
        short = "\n".join([rsa[0], rsa[1], rsa[2][:4]])   # 4 characters: the next word, not a cut line
        self.assertNotIn(len(short) - 1, masked(short + "\n"))

    def test_a_block_without_an_end_line_masks_its_body_and_not_the_next_text(self):
        keys = synthetic(random.Random(412))
        for kind, der in (("ed25519", ed(random.Random(413))), ("rsa", keys["rsa-pkcs8"])):
            body = "\n".join(lines_of(der))
            text = f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{body}\nDONE\n"
            with self.subTest(kind=kind):
                got = masked(text)
                self.assertLessEqual(chars(text, body), got)
                self.assertNotIn(text.index("DONE"), got)

    def test_a_key_body_after_another_banner_is_masked(self):
        body = "\n".join(lines_of(synthetic(random.Random(414))["rsa-pkcs8"]))
        for banner in ("CERTIFICATE", "KEY", "EC PARAMETERS"):
            text = f"{DASHES}BEGIN {banner}{DASHES}\n{body}\n{DASHES}END {banner}{DASHES}\n"
            with self.subTest(banner=banner):
                self.assertLessEqual(chars(text, body), masked(text))

    def test_a_padded_last_line_is_masked_at_its_own_offsets(self):
        for n, pad in ((97, "=="), (98, "=")):
            der = seq(V0, seq(oid(RSA), b"\x05\x00"), tlv(0x04, rnd(random.Random(n), n - 22)))
            lines = wrap(der, 64)
            with self.subTest(bytes=len(der)):
                self.assertEqual(len(lines[-1]), 4)
                self.assertTrue(lines[-1].endswith(pad) and not lines[-1].endswith(pad + "="))
                text = "\n".join(lines) + "\nNEXT\n"
                last = text.index("\n" + lines[-1] + "\n") + 1
                self.assertLessEqual(set(range(last, last + 4)), masked(text))
                self.assertNotIn(text.index("NEXT"), masked(text))

    def test_a_last_line_with_text_after_it_gives_its_base64_up_to_the_key_end(self):
        """Gate B round 3, M1: `<body> # k`, a field after the body, base64 glued to the last line."""
        keys = synthetic(random.Random(415))
        for kind, der in (("rsa", keys["rsa-pkcs8"]), ("ed25519 at 60", ed(random.Random(416)))):
            lines = lines_of(der, 60 if kind.endswith("60") else 64)
            body = "\n".join(lines)
            for after in (" # k", '" password="x"', "Zm9v", ",next"):
                text = body + after + "\nN=1\n"
                with self.subTest(kind=kind, after=after):
                    got = masked(text)
                    self.assertLessEqual(chars(text, body), got)
                    found = [m for m in detect.findings(text, channel="tool") if m.kind == RULE]
                    self.assertEqual(max(m.end for m in found), len(body))


    def test_a_padded_last_line_with_text_after_it_is_masked_whole(self):
        """Gate A round 4, H1: the run after the last full line took no `=`, so a padded last line followed by a
        comment or a field stayed clear (EC SEC1, OpenSSH, PKCS#1 at 60, 64 and 76 columns). Gate A round 2: the same
        for an OpenSSH head whose length cannot be read (the width walk, H2), and PKCS#1 bodies padded on purpose (L1:
        the synthetic one is a multiple of 3 bytes and fell out)."""
        from maisecrets.detection import value_checks
        r = random.Random(439)
        keys = synthetic(random.Random(417))

        def pkcs1(left: int) -> bytes:   # a PKCS#1 body of 1,000 bytes and more whose length leaves `left` over 3
            return next(der for der in (seq(V0, tlv(0x02, b"\x00" + rnd(r, 256)), tlv(0x02, b"\x01\x00\x01"),
                                            rnd(r, rest)) for rest in range(900, 906)) if len(der) % 3 == left)
        forms = {"ec": keys["ec-sec1"], "rsa-pkcs1 =": pkcs1(2), "rsa-pkcs1 ==": pkcs1(1),
                 "openssh": openssh(random.Random(418), 137), "openssh 2": openssh(random.Random(419), 138),
                 "openssh, no length": keys["openssh"]}
        self.assertEqual({k: len(der) % 3 > 0 for k, der in forms.items()}, dict.fromkeys(forms, True))
        self.assertEqual(len(base64.b64encode(forms["rsa-pkcs1 ="]).decode().rstrip("=")) % 4, 3)
        self.assertEqual(len(base64.b64encode(forms["rsa-pkcs1 =="]).decode().rstrip("=")) % 4, 2)
        self.assertIsNone(value_checks._openssh_total(forms["openssh, no length"]))
        self.assertIsNotNone(value_checks._openssh_total(forms["openssh"]))
        for kind, der in forms.items():
            for width in (60, 64, 76):
                lines = lines_of(der, width)
                self.assertTrue(lines[-1].endswith("="))
                for sep in ("\n", "\\n"):
                    body = sep.join(lines)
                    for after in (" # k", '" password="x"', ",next", "; done"):
                        text = "K=" + body + after + sep + "N=1" + sep
                        with self.subTest(kind=kind, width=width, sep=sep, after=after):
                            self.assertLessEqual(chars(text, body), masked(text))
                            ends = [m.end for m in detect.findings(text, channel="tool") if m.kind == RULE]
                            self.assertEqual(max(ends), text.index(body) + len(body))


def value_checks_total(lines: list):
    from maisecrets.detection import value_checks
    return value_checks._openssh_total(base64.b64decode("".join(lines)))


class LineEndTests(unittest.TestCase):
    """Gate B round 3: what may stand at the end of a key line."""

    def test_a_blank_at_the_end_of_a_key_line_does_not_end_the_key(self):
        """H1: a space or a tab after a line stopped the walk (one space after line 3 left 1,368 of 1,624 characters
        clear). One middle line, every line, CRLF, for each key type."""
        keys = {k: lines_of(der) for k, der in synthetic(random.Random(451)).items()}
        keys = {k: v for k, v in keys.items() if len(v) >= 3}   # an Ed25519 key is one line
        self.assertGreaterEqual(set(keys), {"rsa-pkcs8", "rsa-pkcs1", "ec-sec1", "openssh"})
        for kind, lines in keys.items():
            forms = {"middle space": "\n".join(x + (" " if i == 2 else "") for i, x in enumerate(lines)),
                     "every tab": "\n".join(x + "\t" for x in lines),
                     "crlf blank": "\r\n".join(x + " " for x in lines)}
            for form, body in forms.items():
                text = "KEY=\n" + body + "\nN=1\n"
                with self.subTest(kind=kind, form=form):
                    self.assertEqual(chars(text, body) - masked(text), set())

    def test_a_key_line_with_text_after_it_is_masked_and_ends_the_key(self):
        """L3: the lookahead of the next-line pattern ended a key before a line that held text after its base64, so
        `<line> # note` stayed clear. The line is part of the key; the text after it ends the key there."""
        for kind in ("rsa-pkcs8", "ec-sec1", "openssh"):
            lines = lines_of(synthetic(random.Random(417))[kind])
            for k in (2, 3):
                head = "\n".join(lines[:k])
                text = head + " # note\n" + "\n".join(lines[k:]) + "\nN=1\n"
                with self.subTest(kind=kind, k=k):
                    self.assertEqual([(m.start, m.end) for m in detect.findings(text, channel="tool")
                                      if m.kind == RULE], [(0, len(head))])

    def test_base64_with_text_after_it_is_no_cut_line(self):
        """Gate B round 4, M1: in the DER walk a cut last line ends its line, a string or a field; base64 that text
        follows (`QUJD... xyz`) stays text, and a cut line that ends its line is taken."""
        head = "\n".join(lines_of(synthetic(random.Random(452))["rsa-pkcs8"])[:4])
        run = "QUJD" + "REVG" + "R0hJ" + "SktM" + "TU5P"
        for after, taken in ((run + " xyz", False), (run + ": x", False), (run, True), (run + '"', True)):
            text = head + "\n" + after + "\n"
            with self.subTest(after=after):
                self.assertEqual(max(m.end for m in detect.findings(text, channel="tool") if m.kind == RULE),
                                 len(head) + (1 + len(run) if taken else 0))

    def test_a_short_word_after_a_cut_key_is_no_key_line(self):
        """A line after a cut key that does not end it is a key line only when it looks like base64: 16 characters and
        more with a digit, + or /, and both cases (Gate A round 4, M1: `ConfigurationFile: abc` added 18 characters).
        The DER walk and the width walk of an OpenSSH head with no length."""
        words = ("Thanks a lot", "Thanks", "Bye\tnow", "ConfigurationFile: abc", "CongratulationsOnSuccess!",
                 "AuthenticationProviderSettings", "AuthenticationProviderSettings.", "UNTERSCHRIFTSBERECHTIGUNG",
                 "configurationfileswithoutcase", "VerbindungsaufbauFehlgeschlagen (Zeile 3)",
                 "configurationFileLoaded = true", "initializeApplicationContext(args)",
                 "/usr/local/share/applications/foo.desktop", "0123456789abcdef" * 2 + "  file.tar",
                 "0123456789abcdef" * 2, "0123456789ABCDEF" * 2,   # a hash alone on its line: one case, no key
                 "1234567890123456", "12345678901234567890+/")   # a number: no letter (Gate A round 5)
        rsa = lines_of(synthetic(random.Random(452))["rsa-pkcs8"])[:4]
        ssh = lines_of(synthetic(random.Random(417))["openssh"])
        self.assertIsNone(value_checks_total(ssh))
        for kind, lines in (("der", rsa), ("openssh", ssh[:-1])):
            head = "\n".join(lines)
            for after in words:
                text = head + "\n" + after + "\n"
                with self.subTest(kind=kind, after=after):
                    self.assertEqual(max(m.end for m in detect.findings(text, channel="tool") if m.kind == RULE),
                                     len(head))
            cut = "Zm9v" + "YmFy" + "K3xq" + "/9Tz" + "Qw"   # 18 characters of base64 with digits, + and /
            text = head + "\n" + cut + "\n"
            with self.subTest(kind=kind, after="a cut base64 line"):
                found = [m for m in detect.findings(text, channel="tool") if m.kind == RULE]
                self.assertEqual(max(m.end for m in found), len(head) + 1 + len(cut) if kind == "der" else len(head))


class LateStepTests(unittest.TestCase):
    """Gate B round 4 (C-L1): the parts of the late step that no test held."""

    def test_the_parts_of_many_key_hits_between_many_hits_cost_linear_time(self):
        """Each key hit starts its walk at the first covered run that can reach it (bisect), not at the first run."""
        Hit = collections.namedtuple("Hit", "start end")

        def make(n):
            return "A" * (20 * n), [Hit(20 * i, 20 * i + 8) for i in range(n)], [Hit(20 * i + 4, 20 * i + 16)
                                                                                for i in range(n)]
        assert_linear(self, lambda a: late_rules.pieces(*a), make, 16000)

    def test_a_deadline_in_the_late_step_keeps_every_older_finding(self):
        body = "\n".join(lines_of(synthetic(random.Random(430))["rsa-pkcs8"]))
        text = f"password: {SUFFIX}Q1\n{body}\n"
        real = core._scan

        def cut_late(*a, **k):
            if late_rules.LATE_PASS.get():
                raise core.ScanIncomplete([])
            return real(*a, **k)
        before = tuples(detect.findings(text, channel="tool"))
        before = [t for t in before if t[2] != RULE]
        self.assertTrue(before)
        with mock.patch.object(core, "_scan", cut_late):
            with self.assertRaises(core.ScanIncomplete) as got:
                detect.findings(text, channel="tool")
            self.assertEqual(tuples(got.exception.findings), before)
            with self.assertRaises(core.ScanIncomplete) as got:
                findings_by_leaf(Detector(regions=Active(regions=("generic",), languages=("en",), source="t"),
                                          references=NO_REFERENCES, host=Host(user="t", year=2026)),
                                 {"password": SUFFIX + "Q1", "key": body}, "tool")
            self.assertTrue([m for leaf, m in got.exception.findings if leaf.path == ("password",)])
            self.assertEqual([leaf.path for leaf in got.exception.read], [("password",)])

    def test_the_late_step_runs_under_the_deadline_of_the_call(self):
        body = "\n".join(lines_of(synthetic(random.Random(432))["rsa-pkcs8"])) + "\n"
        real, seen = core._scan, []
        until = time.monotonic() + 600

        def note(*a, **k):
            if late_rules.LATE_PASS.get():
                seen.append(core._deadline.current())
            return real(*a, **k)
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), references=NO_REFERENCES,
                       host=Host(user="t", year=2026))
        with mock.patch.object(core, "_scan", note):
            det.findings(body, "tool", deadline=until)
            det.findings_with(body, "tool", deadline=until)
            findings_by_leaf(det, {"key": body}, "tool", deadline=until)
        self.assertEqual(seen, [until] * 3)

    def test_the_name_service_never_sees_a_key(self):
        """Gate A round 2, B1: findings_with() gives the key parts to the service as findings, so the text that goes
        out holds filler there (docs/DETECTION.md). The test reads the request body itself."""
        from maisecrets.detection import remote as rm
        rsa = lines_of(synthetic(random.Random(433))["rsa-pkcs8"])
        one = base64.b64encode(ed(random.Random(438))).decode()
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), references=NO_REFERENCES,
                       host=Host(user="t", year=2026))
        for name, text, key in (("body", "\n".join(rsa) + "\n", rsa), ("env", f"X_PRIVATE_KEY_PEM={one}\nN=1\n", [one]),
                                ("json", '{"k": "' + "\\n".join(rsa) + '"}', rsa)):
            sent = []
            svc = rm.RemoteDetector("http://127.0.0.1:9/", timeout=5)

            def request(body, deadline, gate=None, skip=None):
                sent.append(json.loads(body)["inputs"])
                return b"[]"
            svc._request = request
            with self.subTest(name=name):
                found = det.findings_with(text, "tool", remote=svc).findings
                self.assertTrue(sent)
                out = "".join(sent)
                self.assertEqual([line for line in key if line[8:40] in out], [])
                self.assertTrue([m for m in found if m.kind == RULE] or name == "env")
                if name == "body":
                    self.assertEqual(sent[0][:len(rsa[0])], rm.FILLER * len(rsa[0]))

    def test_a_name_over_a_key_keeps_its_span_and_the_request_holds_no_key(self):
        """Gate A round 3, B1: the answer is read against the findings without the key parts, as on the base, so a name
        the service gives over a key keeps its whole span; the key parts fill only the rest. The request still holds
        filler at each key part. findings_with() and the hook layer, with overlapping, adjacent, disjoint and inner
        names, in both channels. The base tuples are in the snapshot (BaseSnapshotTests); here the request text."""
        import _key_body_corpus as corpus
        det = corpus._detectors()["plain"]
        r, rsa, ec, one, tok, dashes = corpus._parts()
        lines = rsa + [one]
        for ch in ("tool", "prompt"):
            for kind in corpus.ANSWERS:
                sent = []
                for name, text in corpus.remote_texts().items():
                    found = det.findings_with(text, ch, remote=corpus.service(kind, sent)).findings
                    names = [m for m in found if m.kind == "remote:hf"]
                    keys = [m for m in found if m.kind == RULE]
                    with self.subTest(ch=ch, kind=kind, name=name):
                        self.assertEqual([(m.start, m.end) for m in found], sorted((m.start, m.end) for m in found))
                        mids = [text.index(line) + 32 for line in lines if line in text]
                        self.assertTrue(mids)
                        self.assertEqual([x for x in mids if not any(m.start <= x < m.end for m in found)], [])
                        self.assertFalse([(k, n) for k in keys for n in names if k.start < n.end and n.start < k.end])
                        if kind != "inside" and name in ("name then key line", "name then body", "json"):
                            self.assertTrue(names)   # in env and pem a rule's finding holds the names, as on the base
                rows = corpus.layer_rows(det, kind, ch, sent)
                with self.subTest(ch=ch, kind=kind, entry="layer"):
                    self.assertTrue([x for x in rows if x[3] == RULE])
                    self.assertFalse([(k, n) for k in rows if k[3] == RULE for n in rows if n[3] == "remote:hf"
                                      and n[0] == k[0] and k[1] < n[2] and n[1] < k[2]])
                    self.assertEqual(len(sent), len(corpus.remote_texts()) + 1)
                    self.assertEqual([line for line in lines for t in sent if line[8:40] in t], [])
        text = corpus.remote_texts()["name then key line"]
        found = det.findings_with(text, "tool", remote=corpus.service("overlap", [])).findings
        self.assertEqual([(m.start, m.end, m.kind) for m in found],
                         [(0, len(corpus.NAME_A) + 1 + 25, "remote:hf"),
                          (len(corpus.NAME_A) + 1 + 25, len(corpus.NAME_A) + 1 + len(one), RULE)])

    def test_a_text_with_a_hidden_key_skips_the_line_cache(self):
        """The line cache sends lines with the occupied spans only: a text with a hidden key part goes whole, with the
        filler, and the cache answers none of its lines (RemoteDetector.ask, `hide`)."""
        import _key_body_corpus as corpus
        from maisecrets.detection.line_cache import MemoryLineCache
        r, rsa, ec, one, tok, dashes = corpus._parts()
        text = corpus.NAME_A + " wrote\n" + "\n".join(rsa) + "\nthanks " + corpus.NAME_B + "\n"
        a = text.index(rsa[0])
        hide = [(a, a + len("\n".join(rsa)))]
        cache, sent = MemoryLineCache(), []
        svc = corpus.service("disjoint", sent)
        for _ in range(2):
            spans, status = svc.ask(text, [], None, None, cache=cache, hide=hide)
            self.assertEqual(status.state, "ok")
            self.assertEqual(len(spans), 2)
        self.assertEqual(len(sent), 2)
        self.assertEqual([line for line in rsa for t in sent if line[8:40] in t], [])

    def test_the_key_parts_of_a_text_are_only_key_parts(self):
        """late_rules.keys() gives what final() adds and nothing of the findings it was given."""
        r, rsa, ec, one, tok, dashes = __import__("_key_body_corpus")._parts()
        text = 'api_key = "' + tok + '"\n' + "\n".join(rsa) + "\n"
        with late_rules.held():
            found = detect.findings(text, channel="tool")
        self.assertTrue(found)
        parts = late_rules.keys(text, found, "tool", "")
        self.assertTrue(parts)
        self.assertEqual({m.kind for m in parts}, {RULE})

    def test_a_detector_with_the_older_ask_gets_the_call_of_the_last_release(self):
        """Gate A round 4, H1: a subclass of RemoteDetector with the ask() of 118622a1 (no `hide`) raised TypeError on a
        key text. Only an ask() that names `hide` gets it; any other gets the call of the last release."""
        import _key_body_corpus as corpus
        from maisecrets import remote_layer as layer
        from maisecrets.detection import remote as rm
        sent = []

        class Older(rm.RemoteDetector):
            def ask(self, text, occupied, deadline=None, kind=None, cache=None):
                return super().ask(text, occupied, deadline, kind, cache)
        old = Older("http://127.0.0.1:9/", timeout=30)
        old._request = corpus.service("all", sent)._request
        self.assertFalse(late_rules.takes_hide(old))
        self.assertTrue(late_rules.takes_hide(corpus.service("all", [])))
        # Gate A round 5, H1: **kwargs is no `hide`: such a detector may drop what it does not know and send the key
        self.assertFalse(late_rules.takes_hide(type("Any", (), {"ask": lambda self, *a, **k: None})()))
        self.assertTrue(late_rules.takes_hide(type("Named", (), {"ask": lambda self, t, o, hide=(): None})()))
        self.assertTrue(late_rules.takes_hide(type("Only", (), {"ask": lambda self, t, o, *, hide=(): None})()))
        self.assertFalse(late_rules.takes_hide(type("Star", (), {"ask": lambda self, t, o, *hide: None})()))
        self.assertFalse(late_rules.takes_hide(object()))
        # Gate A round 5, H2: the older one gets the call of 118622a1, so each row of the base stays and only key
        # parts are new (findings_with and the hook layer); it sees the key text, as on the base (a documented limit)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "private_key_body_base.json")) as f:
            base = json.load(f)["cases"]
        det = corpus._detectors()["plain"]
        texts = corpus.remote_texts()
        for kind in corpus.ANSWERS:
            older = Older("http://127.0.0.1:9/", timeout=30)
            older._request = corpus.service(kind, sent)._request
            rows = {}
            for name, text in texts.items():
                found = det.findings_with(text, "tool", remote=older).findings
                rows[f"plain|remote {name} {kind}|tool|with remote"] = sorted(
                    ["", m.start, m.end, m.kind, m.type] for m in found)
            with mock.patch.object(layer, "from_config", lambda *a, **k: (older, "")):
                lay = layer._prepare({"remote_detector": {"url": "http://127.0.0.1:9/"}}, list(texts.values()),
                                     lambda t: det.findings(t, "tool"), kind="tool")
            self.assertTrue(lay.status.available)
            rows[f"plain|layer {kind}|tool|layer"] = sorted(
                [tn, m.start, m.end, m.kind, m.type] for tn, t in texts.items() for m in lay.found[t])
            for case, got in rows.items():
                with self.subTest(case=case):
                    self.assertEqual([t for t in base[case] if t not in got], [])
                    self.assertLessEqual({t[3] for t in got if t not in base[case]}, {RULE})
            self.assertTrue([t for got in rows.values() for t in got if t[3] == RULE])

    def test_a_remote_of_the_caller_gets_the_call_of_the_last_release(self):
        """Gate A round 5, H1/H2: a detector of the caller that is no RemoteDetector and names no `hide` gets the
        occupied spans of the last release, with no key part, so a name over a key keeps the span it answered. The key
        parts come after its answer (it sees the key text, as before the rule: a documented limit)."""
        import _key_body_corpus as corpus
        seen = []

        class Own:
            format = "hf"

            def ask(self, text, occupied, deadline=None, **options):
                seen.append(list(occupied))
                from maisecrets.detection.remote import RemoteStatus
                a = text.index(corpus.NAME_A)
                return [(a, a + 40, "PER", 0.99)], RemoteStatus(state="ok")
        det = corpus._detectors()["plain"]
        text = corpus.remote_texts()["name then key line"]
        found = det.findings_with(text, "tool", remote=Own()).findings
        keys = [(m.start, m.end) for m in found if m.kind == RULE]
        a = text.index(corpus.NAME_A)
        self.assertTrue(keys)
        self.assertEqual(len(seen), 1)
        self.assertEqual([o for o in seen[0] for k in keys if o[0] < k[1] and k[0] < o[1]], [])
        self.assertIn((a, a + 40), [(m.start, m.end) for m in found if m.kind == "remote:hf"])

    def test_a_wrapper_with_kwargs_gets_the_call_and_the_answer_of_the_last_release(self):
        """Gate A and Gate B round 5, H1: two wrappers of the caller with **kwargs (one forwards only the positional
        arguments, one kind and cache by name) send the key if they get the key parts as `hide`. They get no `hide`
        and the occupied spans of 118622a1, so each row of the base stays and only key parts are new."""
        import _key_body_corpus as corpus

        given = []   # the keyword names each wrapper got: never `hide` (Gate A round 6, L1)

        class KwIgnores:
            format = "hf"

            def __init__(self, inner):
                self.inner = inner

            def ask(self, text, occupied, deadline=None, **kw):
                given.append(set(kw))
                return self.inner.ask(text, occupied, deadline)

        class KwKindOnly(KwIgnores):
            def ask(self, text, occupied, deadline=None, kind=None, cache=None, **_ignored):
                given.append(set(_ignored))
                return self.inner.ask(text, occupied, deadline, kind, cache)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "private_key_body_base.json")) as f:
            base = json.load(f)["cases"]
        det = corpus._detectors()["plain"]
        added = 0
        for wrap in (KwIgnores, KwKindOnly):
            self.assertFalse(late_rules.takes_hide(wrap(None)))
            for kind in corpus.ANSWERS:
                for name, text in corpus.remote_texts().items():
                    remote = wrap(corpus.service(kind, []))
                    remote.format = corpus.service(kind, []).format
                    got = sorted(["", m.start, m.end, m.kind, m.type]
                                 for m in det.findings_with(text, "tool", remote=remote).findings)
                    case = f"plain|remote {name} {kind}|tool|with remote"
                    with self.subTest(wrap=wrap.__name__, case=case):
                        self.assertEqual([t for t in base[case] if t not in got], [])
                        self.assertLessEqual({t[3] for t in got if t not in base[case]}, {RULE})
                    added += sum(1 for t in got if t[3] == RULE)
        self.assertTrue(added)
        self.assertTrue(given)
        self.assertEqual([k for k in given if "hide" in k], [])

    def test_an_instance_with_its_own_ask_changes_nothing_for_the_next_detector(self):
        """Gate A round 6, H1: an instance of RemoteDetector whose own ask() takes **kwargs and drops them gets the
        call of the last release (it sees the key, a documented limit). The next plain RemoteDetector still gets the
        key parts as `hide`: its request holds filler at the key. A cache by class made it send the key."""
        import _key_body_corpus as corpus
        det = corpus._detectors()["plain"]
        r, rsa, ec, one, tok, dashes = corpus._parts()
        text = corpus.remote_texts()["name then key line"]
        from maisecrets.detection import remote as rm

        class Fresh(rm.RemoteDetector):   # a class no other test asked: an answer kept per class shows here
            pass
        first, second = [], []
        wrapped, plain = Fresh("http://127.0.0.1:9/", timeout=30), Fresh("http://127.0.0.1:9/", timeout=30)
        wrapped._request = corpus.service("all", first)._request
        plain._request = corpus.service("all", second)._request
        inner = wrapped.ask
        wrapped.ask = lambda text, occupied, deadline=None, **kw: inner(text, occupied, deadline)
        det.findings_with(text, "tool", remote=wrapped)
        det.findings_with(text, "tool", remote=plain)
        self.assertTrue(first and second)
        k = text.index(one)   # the whole key: the first request holds it, the second only filler (codex round 7)
        self.assertEqual(first[0][k:k + len(one)], one)
        self.assertEqual(second[0][k:k + len(one)], rm.FILLER * len(one))

    def test_the_fallback_service_never_sees_a_key(self):
        """Gate B round 4, L2: the primary service refuses the connection, the fallback gets the text; its request holds
        filler at each key part, as the primary's would."""
        import _key_body_corpus as corpus
        from maisecrets import remote_layer as layer
        sent = []
        primary = corpus.service("all", [])

        def refuse(body, deadline, gate=None, skip=None):
            raise ConnectionRefusedError
        primary._request = refuse
        second = corpus.service("all", sent)
        det = corpus._detectors()["plain"]
        r, rsa, ec, one, tok, dashes = corpus._parts()
        texts = corpus.remote_texts()
        with mock.patch.object(layer, "from_config", lambda cfg, fallback=False, deadline=None:
                               (second if fallback else primary, "")):
            lay = layer._prepare({"remote_detector": {"url": "http://127.0.0.1:9/"}}, list(texts.values()),
                                 lambda t: det.findings(t, "tool"), kind="tool")
        self.assertEqual(len(sent), 1)
        self.assertTrue(lay.status.available)
        self.assertEqual([line for line in rsa + [one] for t in sent if line[8:40] in t], [])

    def test_a_late_label_rule_goes_through_the_check_of_the_fixtures(self):
        """The late label rules are auth-scheme-any-case (#243) and auth-scheme-digest-response (#282), and final()
        checks their parts as findings() checks the other hits: in test code a hit of them is dropped, as one of
        auth-scheme."""
        from maisecrets.detection import registry
        self.assertTrue(late_rules.LATE_IDS)
        self.assertEqual(sorted(r for r in late_rules.LATE_IDS if registry.is_label(r)),
                         ["auth-scheme-any-case", "auth-scheme-digest-response"])
        for text, kind in (("'Authorization: bearer " + "T243" + "9f3a7c1e5b" * 4 + "'", "auth-scheme-any-case"),
                           ('\'Authorization: Digest username="u", response="' + "9f3a7c1e" * 4 + '"\'',
                            "auth-scheme-digest-response")):
            with self.subTest(kind=kind):
                self.assertEqual(Detector().findings(text, "tool", "tests/test_api.py"), [])
                self.assertEqual([m.kind for m in Detector().findings(text, "tool", "src/api.py")], [kind])

    def test_a_record_scan_covers_a_key_with_the_hits_of_its_own_string_only(self):
        """A password in another string at the same offsets as the first line of the key does not cover that line."""
        body = "\n".join(lines_of(synthetic(random.Random(436))["rsa-pkcs8"]))
        tok = "Kx7" + "mQ2v" + "Lp9a" * 3   # its hit [0,19) lies at the offsets of the key's first line
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), references=NO_REFERENCES,
                       host=Host(user="t", year=2026))
        for layout in ("lines", "json"):
            found = findings_by_leaf(det, {"password": tok, "blob": body}, "tool", layout=layout)
            with self.subTest(layout=layout):
                self.assertTrue([m for leaf, m in found if leaf.path == ("password",) and m.start == 0])
                mine = {i for leaf, m in found if leaf.path == ("blob",) for i in range(m.start, m.end)}
                self.assertEqual({i for i, c in enumerate(body) if not c.isspace()} - mine, set())

    def test_a_record_cut_by_the_deadline_reads_no_string_whose_key_parts_did_not_run(self):
        """Gate A round 2, H1: the scan of the second record passes the deadline; the first record's key string is
        not read (its late step did not run), its other string is."""
        one = base64.b64encode(ed(random.Random(440))).decode()
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), references=NO_REFERENCES,
                       host=Host(user="t", year=2026))
        real, calls = det.findings, []

        def second_cut(text, *a, **k):
            calls.append(text)
            if len(calls) == 2:
                raise core.ScanIncomplete([])
            return real(text, *a, **k)
        obj = [{"text": "X_PRIVATE_KEY_PEM=" + one, "name": "plain words"}, {"text": "the second record"}]
        with mock.patch.object(det, "findings", second_cut):
            with self.assertRaises(core.ScanIncomplete) as got:
                findings_by_leaf(det, obj, "tool")
        self.assertEqual(len(calls), 2)
        self.assertEqual([leaf.path for leaf in got.exception.read], [(0, "name")])

    def test_a_late_step_cut_by_the_deadline_reads_no_later_key_string(self):
        """Gate B round 3, L2: the late step of the first key string passes the deadline. No key string is read, the
        later one neither; the plain strings are."""
        rsa = lines_of(synthetic(random.Random(453))["rsa-pkcs8"])
        one = base64.b64encode(ed(random.Random(454))).decode()
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), references=NO_REFERENCES,
                       host=Host(user="t", year=2026))
        obj = {"a": "plain one", "k1": "\n".join(rsa), "b": "plain two", "k2": "X_PRIVATE_KEY_PEM=" + one,
               "c": "plain three"}
        real = core._scan

        def cut(*a, **k):
            if late_rules.LATE_PASS.get():
                raise core.ScanIncomplete([], "deadline")
            return real(*a, **k)
        for layout in ("lines", "json"):
            with self.subTest(layout=layout), mock.patch.object(core, "_scan", cut):
                with self.assertRaises(core.ScanIncomplete) as got:
                    findings_by_leaf(det, obj, "tool", layout=layout)
                read = sorted(leaf.path for leaf in got.exception.read)
                self.assertEqual(read, [("a",), ("b",), ("c",)])

    def test_a_detector_that_wraps_one_gets_the_key_parts_last(self):
        """Gate B round 2, H1: a caller's detector with findings() only. A password in a record keeps its spread."""
        import _key_body_corpus as corpus
        one = base64.b64encode(ed(random.Random(441))).decode()
        pw = one + SUFFIX[:15]
        det = Detector(regions=Active(regions=("generic",), languages=("en",), source="t"), references=NO_REFERENCES,
                       host=Host(user="t", year=2026))
        obj = {"items": [{"password": pw, "note": pw}]}
        rows = sorted((leaf.path, m.start, m.end, m.kind) for leaf, m in findings_by_leaf(det, obj, "tool"))
        wrapped = sorted((leaf.path, m.start, m.end, m.kind)
                         for leaf, m in findings_by_leaf(corpus.Wrapper(det), obj, "tool"))
        self.assertEqual(wrapped, rows)
        self.assertEqual([r[1:3] for r in rows if r[0][-1] == "note"], [(0, len(pw))])

    def test_the_fixture_check_scans_with_no_key_parts(self):
        """Gate B round 2, M1: a label rule's hit in test code is a fixture unless a shape rule finds its value; the
        key rule is no such shape rule there (core.is_fixture)."""
        rsa = lines_of(synthetic(random.Random(442))["rsa-pkcs8"])
        text = f'secret = "{rsa[0]}"\n'
        with mock.patch.object(late_rules, "added", _no_late):
            base = tuples(detect.findings(text, channel="tool", path="tests/test_keys.py"))
        head = tuples(detect.findings(text, channel="tool", path="tests/test_keys.py"))
        self.assertEqual([t for t in head if t[2] != RULE], base)

    def test_a_rule_list_scan_runs_the_key_rule_only_when_the_list_holds_it(self):
        body = "\n".join(lines_of(synthetic(random.Random(431))["rsa-pkcs8"])) + "\n"
        key = [r for r in detect.rules() if r.id == RULE]
        other = [r for r in detect.rules() if r.id == "generic-api-key"]
        self.assertEqual(len(key), 1)
        real, lists = core._scan, []

        def note(*a, **k):
            if late_rules.LATE_PASS.get():
                lists.append([r.id for r in k.get("rule_list") or ()])
            return real(*a, **k)
        with mock.patch.object(core, "_scan", note):
            detect.scan(body, rule_list=key + other, channel="tool")
        self.assertEqual(lists, [[RULE]])   # the late step runs the late rules of the list, and no other
        found = detect.scan(body, rule_list=key, channel="tool")
        self.assertEqual([(m.start, m.end, m.kind) for m in found], [(0, len(body) - 1, RULE)])
        self.assertEqual([m for m in detect.scan(body, rule_list=other, channel="tool") if m.kind == RULE], [])

class NameStartTests(unittest.TestCase):
    def test_a_key_body_right_after_a_name_and_an_equals_sign_is_masked(self):
        """Gate B round 3, H1: the env and printenv shape of #236. 1560 of 1624 characters were clear."""
        keys = synthetic(random.Random(420))
        forms = {"rsa": keys["rsa-pkcs8"], "rsa-pkcs1": keys["rsa-pkcs1"], "ec": keys["ec-sec1"],
                 "openssh": openssh(random.Random(421)), "ed25519": ed(random.Random(422))}
        for kind, der in forms.items():
            body = "\n".join(lines_of(der, 70 if kind == "openssh" else 64))
            for name in ("JWT_SIGNING_KEY=", "export APP_KEY=", "key=", "TLS_KEY=", "SSH_KEY=", "k:"):
                text = f"{name}{body}\nN=1\n"
                with self.subTest(kind=kind, name=name):
                    self.assertTrue(all_masked(text, body))
                    self.assertNotIn(text.index("N=1"), masked(text))


def head_claiming(size: int, chars_: int = 64) -> str:
    """The first base64 characters of a PKCS#8 RSA key whose lengths claim `size` bytes."""
    n = size.to_bytes(3, "big")
    der = b"\x30\x83" + n + V0 + seq(oid(RSA), b"\x05\x00") + b"\x04\x83" + n
    need = -(-chars_ * 3 // 4)
    return base64.b64encode(der + rnd(random.Random(430), need - len(der) + 3)).decode()[:chars_]


def b64_count(text: str, m) -> int:
    return sum(1 for ch in text[m.start:m.end] if ch.isalnum() or ch in "+/=")


class CapTests(unittest.TestCase):
    """Gate A round 3, M3: one key holds at most 16,384 base64 characters on every path."""

    def key_hits(self, text: str) -> list:
        return [m for m in detect.scan(text, enabled={RULE}, channel="tool")]

    def test_lines_after_a_structure_that_claims_16_mb_hold_at_most_16_kb(self):
        r = random.Random(431)
        for width in (64, 70):
            rest = "\n".join("".join(r.choice(B64) for _ in range(width)) for _ in range(400))
            text = head_claiming(0xFFFFF0, width) + "\n" + rest + "\n"
            with self.subTest(width=width):
                found = self.key_hits(text)
                self.assertTrue(found)
                self.assertLessEqual(max(b64_count(text, m) for m in found), 16384)
                self.assertGreater(max(b64_count(text, m) for m in found), 16384 - width)

    def test_one_line_that_claims_16_mb_holds_at_most_16_kb(self):
        text = head_claiming(0xFFFFF0, 20064) + "\n"
        found = self.key_hits(text)
        self.assertEqual([(m.start, m.end) for m in found], [(0, 16384)])

    def test_a_long_line_is_read_in_bounded_slices(self):
        """Gate A round 4, M2: the bound holds for what the rule reads, not only for the span it gives. The rule's
        match is the 60 characters of a key start, and the structure check decodes at most 400 characters."""
        from maisecrets.detection import value_checks
        real_head, real_end, heads, matches = value_checks._b64_head, core._der_key_end, [], []

        def head(v):
            heads.append(len(v))
            return real_head(v)

        def end(text, start, stop):
            matches.append(stop - start)
            return real_end(text, start, stop)
        r = random.Random(434)
        for text in (head_claiming(0xFFFFF0, 20064) + "\n",
                     "\n".join(wrap(b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, 15000), 20000)) + "\n"):
            heads.clear()
            matches.clear()
            with mock.patch.object(value_checks, "_b64_head", head), mock.patch.object(core, "_der_key_end", end):
                found = self.key_hits(text)
            with self.subTest(n=len(text)):
                self.assertTrue(found)
                self.assertLessEqual(max(m.end - m.start for m in found), 16384 + 2)
                self.assertEqual(set(matches), {60})
                self.assertLessEqual(max(heads), 400)

    def test_an_openssh_head_with_no_length_ends_on_its_padded_last_line(self):
        """The width walk: a short last line that ends on padding is the end of the key, also under 16 characters,
        and a full line that ends on padding is the last one."""
        r = random.Random(435)
        for n in range(700, 760):
            raw = b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, n)
            lines = wrap(raw, 64)
            if lines[-1].endswith("==") and 4 <= len(lines[-1]) < 16:
                break
        body = "\n".join(lines)
        text = body + "\n" + "Zm9vYmFy" * 8 + "\nN=1\n"
        found = self.key_hits(text)
        self.assertEqual([(m.start, m.end) for m in found], [(0, len(body))])
        full = wrap(b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, 76), 64)
        self.assertEqual([len(ln) for ln in full], [64, 64])
        self.assertTrue(full[1].endswith("="))
        text = "\n".join(full) + "\n" + "Zm9vYmFy" * 8 + "\nN=1\n"
        self.assertEqual([(m.start, m.end) for m in self.key_hits(text)], [(0, 129)])

    def test_each_further_line_and_each_decode_is_bounded(self):
        """Gate A round 2, M1: a line after a key is read to at most 16,385 base64 characters (one past the cap of
        16,384) and 2 padding characters; the structure is decoded from at most 400 characters of a DER head and 2,000
        of an OpenSSH head."""
        from maisecrets.detection import value_checks
        real_decode, decoded, read = value_checks._b64.b64decode, [], []

        def decode(s, *a, **k):
            if sys._getframe(1).f_code.co_name in ("_b64_head", "_lines_head"):
                decoded.append((sys._getframe(1).f_code.co_name, len(s)))
            return real_decode(s, *a, **k)

        class Seen:
            def __init__(self, rx):
                self.rx = rx

            def match(self, text, pos=0):
                m = self.rx.match(text, pos)
                if m:
                    read.append(len(m.group(2)))   # the base64 run of the line and its padding
                return m
        r = random.Random(443)
        rsa = next(ls for ls in (lines_of(seq(V0, seq(oid(RSA), b"\x05\x00"), tlv(0x04, rnd(r, n))), 64)
                                 for n in range(1180, 1240)) if len(ls[-1]) == 4 and not ls[-1].endswith("="))
        glued = "\n".join(rsa) + "".join(r.choice(B64) for _ in range(100000)) + "\nN=1\n"
        ssh = "\n".join(wrap(b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, 15000), 64)) + "\n"
        for name, text, most in (("glued", glued, 400), ("openssh", ssh, 2000)):
            decoded.clear()
            read.clear()
            with mock.patch.object(value_checks._b64, "b64decode", decode), \
                    mock.patch.object(value_checks, "_KEY_NEXT_RE", Seen(value_checks._KEY_NEXT_RE)):
                found = self.key_hits(text)
            with self.subTest(name=name):
                self.assertTrue(found)
                self.assertLessEqual(max(n for _f, n in decoded), most)
                self.assertLessEqual(max(read), 16385 + 2)   # 16,385 base64 characters and 2 of padding
                if name == "glued":
                    self.assertEqual(max(read), 16385)
        self.assertEqual([(m.start, m.end) for m in self.key_hits(glued)], [(0, len("\n".join(rsa)))])

    def test_the_width_walk_takes_a_last_line_with_text_after_it_as_it_takes_a_last_line(self):
        """An OpenSSH head whose length cannot be read: a last line with a comment after it is taken when it ends on
        padding or has 16 characters and more, and is no wider than the lines before it (Gate A round 2, H2)."""
        from maisecrets.detection import value_checks
        r = random.Random(444)
        lines = next(ls for ls in (wrap(b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, n), 64) for n in range(700, 800))
                     if 16 <= len(ls[-1]) < 64 and not ls[-1].endswith("="))
        self.assertIsNone(value_checks._openssh_total(base64.b64decode("".join(lines))))
        body = "\n".join(lines)
        found = self.key_hits(body + " # k\nN=1\n")
        self.assertEqual(max(m.end for m in found), len(body))
        short = next(ls for ls in (wrap(b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, n), 64) for n in range(700, 800))
                     if 4 <= len(ls[-1]) < 16 and not ls[-1].endswith("="))
        alone = max(m.end for m in self.key_hits("\n".join(short) + "\nN=1\n"))
        with_text = max(m.end for m in self.key_hits("\n".join(short) + " # k\nN=1\n"))
        self.assertEqual((alone, with_text), (len("\n".join(short[:-1])),) * 2)
        extra = "".join(r.choice(B64) for _ in range(80 - len(lines[-1])))
        wide = "\n".join(lines[:-1] + [lines[-1] + extra])
        found = self.key_hits(wide + " # k\nN=1\n")
        self.assertEqual(max(m.end for m in found), len("\n".join(lines[:-1])))

    def test_an_openssh_head_with_no_length_holds_at_most_16_kb(self):
        """Fields that claim more than a key has: the line width ends the body."""
        r = random.Random(432)
        raw = b"openssh-key-v1\0" + b"\xff" * 4 + rnd(r, 15000)
        for width in (64, 70, 20000):
            lines = wrap(raw, width)
            text = "\n".join(lines) + "\n"
            with self.subTest(width=width):
                found = self.key_hits(text)
                self.assertTrue(found)
                self.assertLessEqual(max(b64_count(text, m) for m in found), 16384)


    def test_an_openssh_head_with_no_length_takes_no_short_word_after_it(self):
        raw = b"openssh-key-v1\0" + b"\xff" * 4 + rnd(random.Random(433), 600)
        body = "\n".join(wrap(raw, 64)[:-1])
        for word in ("DEBUG", "done", "NEXTLINE"):
            text = body + "\n" + word + "\n"
            with self.subTest(word=word):
                found = self.key_hits(text)
                self.assertTrue(found)
                self.assertEqual(max(m.end for m in found), len(body))


class LinearTests(unittest.TestCase):
    """Each input took quadratic time before the walked body was skipped: 16,000 lines took 56 s and 83 s."""

    def run_scan(self, text: str):
        return detect.scan(text, enabled={RULE}, channel="tool")

    def test_lines_that_each_start_a_key_claiming_16_mb_scan_in_linear_time(self):
        line = head_claiming(0xFFFFF0) + "\n"
        self.assertTrue(secret_hits(line * 3))
        assert_linear(self, self.run_scan, lambda n: line * (n // len(line) + 1), 4000 * 65)

    def test_lines_inside_the_bound_of_one_key_scan_in_linear_time(self):
        """Fewer lines than one key may take (16 KB): each match inside a walked body is skipped, not walked again."""
        line = head_claiming(0xFFFFF0) + "\n"
        assert_linear(self, self.run_scan, lambda n: line * (n // len(line) + 1), 250 * 65)

    def test_each_line_of_a_run_is_walked_once(self):
        """A match inside a body walked before is skipped: the walks read the text once, not once per line. Without the
        skip each of the 4,000 lines walked up to 16 KB (about 250 times the text)."""
        from maisecrets.detection import core
        walked = []
        real = core._der_key_end

        def counted(text, start, end):
            out = real(text, start, end)
            walked.append(0 if out is None else out - start)
            return out
        text = (head_claiming(0xFFFFF0) + "\n") * 4000
        with mock.patch.object(core, "_der_key_end", counted):
            self.assertTrue(self.run_scan(text))
        self.assertLessEqual(sum(walked), len(text))

    def test_lines_that_each_start_an_openssh_key_scan_in_linear_time(self):
        line = wrap(openssh(random.Random(433)), 70)[0] + "\n"
        self.assertTrue(secret_hits(line * 3))
        assert_linear(self, self.run_scan, lambda n: line * (n // len(line) + 1), 4000 * 71)

    def test_many_key_parts_between_many_hits_are_added_in_linear_time(self):
        """The last step: each key after a password label leaves a part to add."""
        rsa = "\n".join(lines_of(synthetic(random.Random(434))["rsa-pkcs8"]))
        block = "secret: " + rsa + "\n"
        self.assertTrue(any(m.kind == RULE for m in detect.findings(block * 2, channel="tool")))
        assert_linear(self, lambda t: detect.findings(t, channel="tool"),
                      lambda n: block * (n // len(block) + 1), 160 * len(block), wall=20.0)


if __name__ == "__main__":
    unittest.main()
