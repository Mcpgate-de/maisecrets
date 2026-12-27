"""A token inside a longer password or URL credential (#262): the token rule took its span first, the wider password hit
was dropped, and the rest of the password stayed in the clear (`password=abc.<token>.xyz`: abc. and .xyz).

Run: python3 -m unittest tests.test_token_inside_a_password -v
Each token is generated at run time from its rule in rules/prefixes.txt, seeded by the rule id; no value sits in the
tree. The step only adds (maisecrets/detection/enclosing.py): each finding of before keeps its span, rule and type.
"""
from __future__ import annotations

import os
import collections
import random
import re
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
from _timing import assert_linear  # noqa: E402

import measure_catalog_coverage as mcc  # noqa: E402
from maisecrets import detect  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402

# a composite password, a URL credential, a quoted value: the token is a part of each value; in quotes a comma, an @,
# an &, a colon or a blank inside the value does not end it; a scheme word in any case (a late rule) reads the value;
# a label in another language counts as the English one
TEMPLATES = ("password=abc.{t}.xyz", "password={t}!xyz", "password=abc.{t}", "https://user:{t}!xyz@example.com",
             'db_password: "x!{t}#y"', "PASSWORD='{t}~q'", '{{"password": "abc.{t}.xyz"}}',
             "postgres://app" + ":k.{t}.9@db.example.com:5432/app", 'password="{t},xyz"', 'password="{t}@xyz"',
             'password="{t}&xyz"', 'password="a:{t}"', 'password="{t} xyz"', "authorization: bearer abc.{t}.xyz",
             "wachtwoord: abc.{t}.xyz", "пароль: abc.{t}.xyz",
             # labels that only rules/labels/ knows (no keyword rule's password word)
             "klienthemlighet: abc.{t}.xyz", "トークン: abc.{t}.xyz", "inloggegevens: abc.{t}.xyz")
NEUTRAL = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def families() -> list:
    """(rule id, token) for each rule of prefixes.txt whose generated token the rule finds whole."""
    out = []
    for line in (detect.RULES_DIR / "prefixes.txt").read_text(encoding="utf-8").splitlines():
        rule = detect.prefix_line(line)
        if not rule:
            continue
        parts = line.split(None, 2)
        short = len(parts) == 3 and re.fullmatch(r"[A-Za-z0-9_.:/-]{4,}", parts[1])
        tok = mcc.new_secret(re.escape(parts[1]) + parts[2] if short else rule[1], random.Random(rule[0]))
        if tok and (rule[0], tok) in [(m.kind, m.value) for m in detect.scan(tok, channel="tool")]:
            out.append((rule[0], tok))
    return out


def masked(found, text: str = "") -> set:
    """The masked characters; with `text`, without white space (a blank between two parts carries no value)."""
    return {i for m in found for i in range(m.start, m.end) if not (text and text[i].isspace())}


def runner_token() -> str:
    return "gl" + "rt-" + "Ab3dE5gH7jK9mN1pQ3sT5vX"


class _Recorder:
    """A name service that records what it was sent as filler (occupied and hide) and answers nothing."""
    format = "hf"

    def __init__(self, hide: bool):
        self.calls = []
        if not hide:
            self.ask = self._ask_old

    def ask(self, text, occupied, deadline=None, kind=None, cache=None, hide=()):
        self.calls.append((text, list(occupied), list(hide)))
        from maisecrets.detection.remote import RemoteStatus
        i = text.find("Ada")   # it answers one name, where no filler lies
        spans = [(i, i + 3, "NAME", 0.9)] if i >= 0 else []
        return spans, RemoteStatus(format="hf", state="ok", checked_to=len(text), total=len(text))

    def _ask_old(self, text, occupied, deadline=None, kind=None, cache=None):
        return _Recorder.ask(self, text, occupied, deadline, kind, cache)


class TokenInsideAPasswordTests(unittest.TestCase):
    def test_the_issue_cases_mask_the_whole_password(self):
        toks = (runner_token(), "wh" + "sec_" + "Zq4Rt6Yu8Io0Pa2Sd4Fg6Hj8Kl",
                "cf" + "ut_" + "Mn2Bv4Cx6Za8Sd0Fg2Hj4Kl6Qw8Er0Ty2")
        for tok in toks:
            for text, value in ((f"password=abc.{tok}.xyz", f"abc.{tok}.xyz"), (f"password={tok}!xyz", f"{tok}!xyz"),
                                (f"https://user:{tok}!xyz@example.com", f"{tok}!xyz"),
                                (f'password="{tok},xyz"', f"{tok},xyz"), (f'password="a:{tok}"', f"a:{tok}"),
                                (f"Authorization: bEaReR abc.{tok}.xyz", f"abc.{tok}.xyz"),
                                (f"curl -H 'authorization: basic a.{tok}'", f"a.{tok}")):
                a = text.index(value)
                for ch in ("tool", "prompt"):
                    with self.subTest(text=text[:16], channel=ch):
                        got = detect.scan(text, channel=ch)
                        self.assertEqual(masked(got), set(range(a, a + len(value))))
                        self.assertEqual(masked(detect.findings(text, ch)), set(range(a, a + len(value))))
                        # the token keeps its own hit: the step only adds
                        at = text.index(tok)
                        self.assertTrue(any(m.start == at and m.value.startswith(tok) for m in got))

    def test_every_prefix_family_masks_a_superset_of_a_neutral_value(self):
        fams = families()
        self.assertGreater(len(fams), 390)
        bad, compared, skipped, whole = [], 0, collections.Counter(), 0
        for rule_id, tok in fams:
            rng = random.Random("neutral " + rule_id)
            for tpl in TEMPLATES:
                text = tpl.format(t=tok)
                plain = tpl.format(t="".join(rng.choice(NEUTRAL) for _ in tok))
                for ch in ("tool", "prompt"):
                    got = detect.scan(text, channel=ch)
                    if rule_id not in [m.kind for m in got]:
                        skipped[tpl, ch] += 1
                        continue
                    compared += 1
                    want = masked(detect.scan(plain, channel=ch), text)   # the same offsets: blanks of the text
                    a = tpl.index("{t}")
                    whole += set(range(a, a + len(tok))) <= want
                    lost = want - masked(got, text)
                    if lost:
                        bad.append((rule_id, tpl, ch, len(lost)))
        # a template is left out only where the token's own rule does not fire in it: a / : or @ in the token ends the
        # URL's user part, or the prefix rule reads no token there
        # URL's user part, or the prefix rule reads no token there: at most 10 families per template, the same in both
        # channels, and each other case is compared
        for tpl in TEMPLATES:
            self.assertEqual(skipped[tpl, "tool"], skipped[tpl, "prompt"], tpl)
            self.assertLessEqual(skipped[tpl, "tool"], 10, tpl)
        self.assertEqual(compared, len(fams) * len(TEMPLATES) * 2 - sum(skipped.values()))
        # the neutral value is masked whole in nearly every case: the comparison is not empty
        self.assertGreater(whole, compared * 0.97)
        self.assertFalse(bad, f"{len({b[0] for b in bad})} of {len(fams)} families leave a part in the clear: "
                              f"{bad[:5]}")

    def test_each_entry_point_masks_the_whole_password(self):
        tok = runner_token()
        value = f"abc.{tok}.xyz"
        whole = set(range(len(value)))
        det = detect.Detector()
        for ch in ("tool", "prompt"):
            with self.subTest(channel=ch):
                text = "password=" + value
                body = set(range(9, len(text)))
                self.assertEqual(masked(detect.findings(text, ch)), body)
                self.assertEqual(masked(det.findings(text, ch)), body)
                self.assertEqual(masked(det.findings_with(text, ch).findings), body)
                self.assertEqual(masked(detect.scan(value, channel=ch, fields=[(0, len(value), ("password",))])), whole)
                self.assertEqual(masked(detect.findings(value, ch, fields=[(0, len(value), ("password",))])), whole)
                self.assertEqual(masked(det.findings_with(value, ch, fields=[(0, len(value), ("password",))]).findings),
                                 whole)
                for layout in ("lines", "json"):
                    got = leaves.findings_by_leaf(det, {"db": {"password": value}}, ch, layout=layout)
                    self.assertEqual(masked(m for _leaf, m in got), whole, layout)

    def test_the_name_service_never_sees_the_rest_of_the_password(self):
        tok = runner_token()
        det = detect.Detector()
        # a rest of 3 characters after `bearer`: the step keeps it, as findings() does (no minimum of 16 there)
        for text, value in ((f"password=abc.{tok}.xyz and Ada", f"abc.{tok}.xyz"),
                            (f"authorization: bearer ab.{tok} and Ada", f"ab.{tok}")):
            a = text.index(value)
            body = set(range(a, a + len(value)))
            for hide in (True, False, None):
                for ch in ("tool", "prompt"):
                    with self.subTest(text=text[:12], hide=hide, channel=ch):
                        remote = None if hide is None else _Recorder(hide)
                        got = det.findings_with(text, ch, remote=remote).findings
                        self.assertEqual(masked(got) - set(range(len(text) - 3, len(text))), body)
                        self.assertEqual(masked(got), masked(detect.findings(text, ch)) | (
                            set(range(len(text) - 3, len(text))) if remote else set()))
                        if remote is None:
                            continue
                        self.assertEqual(len(remote.calls), 1)
                        _sent, occupied, hidden = remote.calls[0]
                        filler = {i for a, b in occupied + hidden for i in range(a, b)}
                        self.assertTrue(body <= filler, (occupied, hidden))

    def test_a_finding_of_before_keeps_its_span_rule_and_type(self):
        tok = runner_token()
        for text in (f"password=abc.{tok}.xyz", f"https://user:{tok}!xyz@example.com"):
            a = text.index(tok)
            for ch in ("tool", "prompt"):
                before = [m for m in detect.scan(text, channel=ch) if m.kind == "gitlab-runner-token"]
                self.assertEqual([(m.type, m.start) for m in before], [("SECRET", a)])
                b = before[0].end
                self.assertEqual(b, a + len(tok) + (4 if ".xyz" in text else 0))   # the rule takes .xyz too
                got = [(m.kind, m.type, m.start, m.end) for m in detect.findings(text, ch)]
                self.assertIn(("gitlab-runner-token", "SECRET", a, b), got)

    def test_a_token_without_a_wider_credential_adds_nothing(self):
        # an address around a token is no credential: only a credential rule's hit around it adds its parts
        tok = runner_token()
        for text in (f"password={tok}", f"see {tok}!", f"the runner {tok}.xyz is gone", f'token: "{tok}"',
                     f"https://example.com/x/{tok}/y", f"{tok}!xyz", f"login mail.{tok}@demo-firma.de"):
            for ch in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=ch):
                    got = detect.scan(text, channel=ch)
                    self.assertEqual([m.kind for m in got], ["gitlab-runner-token"])

    def test_a_shape_that_the_neutral_copy_makes_adds_nothing(self):
        from maisecrets.detection import Sources

        class Mine(Sources):
            def user_rules(self):
                return [detect.user_rule("build-tag", "SECRET", r"BUILD-[A-Z0-9]{8}"),
                        detect.user_rule("long-path", "SECRET", r"\b[A-Za-z0-9]{15}/[a-z]+")]
        det = detect.Detector(sources=Mine())
        # a key word: the window is scanned again; the copy reads 15 letters and digits before /docs
        text = "deploy key BUILD-" + "Q4X2Z3E6" + "N/docs"
        got = det.findings(text, "tool")
        self.assertEqual([m.kind for m in got], ["user:build-tag"])

    def test_an_allowed_wider_value_stays_text(self):
        from maisecrets.detection import Sources
        tok = runner_token()
        value = f"abc.{tok}.xyz"

        class Allow(Sources):
            def allow_list(self):
                return frozenset({value}), frozenset()
        det = detect.Detector(sources=Allow())
        got = det.findings("password=" + value, "tool")
        self.assertEqual([m.kind for m in got], ["gitlab-runner-token"])
        for layout in ("lines", "json"):   # and it does not spread to another string that holds it
            got = leaves.findings_by_leaf(det, {"password": value, "other": value}, "tool", layout=layout)
            self.assertEqual(sorted((leaf.path, m.kind) for leaf, m in got),
                             [(("other",), "gitlab-runner-token"), (("password",), "gitlab-runner-token")], layout)

    def test_a_wider_value_spreads_to_the_strings_that_hold_it(self):
        tok = runner_token()
        value = f"abc.{tok}!x9"
        det = detect.Detector()
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(det, {"password": value, "other": value}, "tool", layout=layout)
            for path in (("password",), ("other",)):
                with self.subTest(layout=layout, path=path):
                    self.assertEqual(masked(m for leaf, m in got if leaf.path == path), set(range(len(value))))

    def test_a_wider_value_spreads_to_a_string_with_the_same_path(self):
        # #290: the keys 1 and "1" (True and "true", None and "null") give one path; the spread knew a string by its
        # path, searched the password twice and skipped the note: abc. and !x9 stayed in clear there
        value = f"abc.{runner_token()}!x9"
        pw, note = "password=" + value, "note " + value + " end"
        whole = set(range(5, 5 + len(value)))
        det = detect.Detector()
        for a, b in ((1, "1"), ("1", 1), (True, "true"), ("true", True), (None, "null"), ("null", None), ("x", "y")):
            for first in ("pw", "note"):
                obj = {a: pw, b: note} if first == "pw" else {a: note, b: pw}
                for layout in ("lines", "json"):
                    got = leaves.findings_by_leaf(det, obj, "tool", layout=layout)
                    with self.subTest(keys=(a, b), first=first, layout=layout):
                        self.assertEqual(masked(m for leaf, m in got if leaf is not None and leaf.value == note),
                                         whole)

    def test_a_string_gets_no_part_outside_the_wider_hit_that_holds_the_token(self):
        # a value with two tokens: only the rest of the one inside `token=` is added, nothing of the label before
        tok = runner_token()
        value = f"Authorization: Basic {tok} Done. token=_old{tok} next"
        rest = value.index("_old")
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                got = [(m.kind, m.start, m.end) for _leaf, m in
                       leaves.findings_by_leaf(detect.Detector(), {"a": value}, "tool", layout=layout)]
                self.assertEqual(sorted(got), sorted([("auth-scheme", 21, 21 + len(tok)),
                                                      ("ds-keyword-equal-signs", rest, rest + 4),
                                                      ("gitlab-runner-token", rest + 4, rest + 4 + len(tok))]))

    def test_the_parts_of_a_field_carry_the_rule_of_the_field_label(self):
        # the copy is read with the caller's field name before it, once: the part is a hit of the label rule
        tok = runner_token()
        value = f"abc.{tok}"
        f = [(0, len(value), ("password",))]
        for got in (detect.scan(value, channel="tool", fields=f), detect.findings(value, "tool", fields=f),
                    detect.Detector().findings_with(value, "tool", fields=f).findings):
            self.assertEqual([(m.kind, m.start, m.end) for m in got],
                             [("ds-keyword-colon", 0, 4), ("gitlab-runner-token", 4, len(value))])

    def test_findings_by_leaf_asks_the_label_once_and_passes_only_the_callers_arguments(self):
        tok = runner_token()
        asked = []

        def label(path):
            asked.append(path)
            return "password"
        got = leaves.findings_by_leaf(detect.Detector(), {"a": f"abc.{tok}.xyz", "b": "plain"}, "tool", label=label)
        self.assertEqual(sorted(asked), [("a",), ("b",)])
        self.assertEqual(masked(m for leaf, m in got if leaf.path == ("a",)), set(range(len(tok) + 8)))

        class Narrow:   # a detector of the caller that takes no deadline
            def findings(self, text, channel):
                return detect.findings(text, channel)
        got = leaves.findings_by_leaf(Narrow(), {"password": f"abc.{tok}.xyz"}, "tool")
        self.assertEqual(masked(m for _leaf, m in got), set(range(len(tok) + 8)))

    def test_a_deadline_in_the_step_raises_with_the_findings_of_before(self):
        from unittest import mock
        from maisecrets.detection import enclosing
        tok = runner_token()
        text = f"password=abc.{tok}.xyz"
        before = [(m.kind, m.start, m.end) for m in detect.findings(text, "tool")
                  if m.kind == "gitlab-runner-token"]
        late = mock.Mock(monotonic=lambda: float("inf"))   # the step's clock: its deadline has passed
        with mock.patch.object(enclosing, "time", late):
            with self.assertRaises(detect.ScanIncomplete) as cut:
                detect.findings(text, "tool", deadline=time.monotonic() + 60)
            self.assertEqual([(m.kind, m.start, m.end) for m in cut.exception.findings], before)
            with self.assertRaises(detect.ScanIncomplete) as cut:
                leaves.findings_by_leaf(detect.Detector(), {"password": f"abc.{tok}.xyz", "n": "x"}, "tool",
                                        deadline=time.monotonic() + 60)
            self.assertEqual([m.kind for _leaf, m in cut.exception.findings], ["gitlab-runner-token"])
            self.assertNotIn(("password",), [x.path for x in cut.exception.read])
            for ch in ("tool", "prompt"):   # findings_with: the findings of before, the late rules' hits too
                with self.assertRaises(detect.ScanIncomplete) as cut:
                    detect.Detector().findings_with(text, ch, deadline=time.monotonic() + 60)
                self.assertEqual([(m.kind, m.start, m.end) for m in cut.exception.findings], before, ch)
                self.assertIsNotNone(cut.exception.timing, ch)
            with self.assertRaises(detect.ScanIncomplete) as cut:
                detect.Detector().findings(text, "tool", deadline=time.monotonic() + 60)
            self.assertIsNotNone(cut.exception.timing)
            # without a deadline nothing is cut
            self.assertEqual(masked(detect.findings(text, "tool")), set(range(9, len(text))))

    def test_many_tokens_close_together_give_what_each_one_gives_alone(self):
        # windows that cover most of the text: one scan of the whole copy (enclosing._whole), the same parts as one
        # window for each token; a token far from any label word adds nothing
        from unittest import mock
        from maisecrets.detection import enclosing
        tok = runner_token()
        pairs = [f"password=a{i}.{tok}.b{i}" for i in range(40)] + [f"x.{tok}.y"]
        text = " ".join(pairs)
        for ch in ("tool", "prompt"):
            with self.subTest(channel=ch):
                with mock.patch.object(enclosing, "_whole", wraps=enclosing._whole) as whole:
                    got = masked(detect.findings(text, ch))
                self.assertTrue(whole.called)
                pos = 0
                for p in pairs:
                    a = text.index(p, pos)
                    pos = a + len(p)
                    alone = {a + k for k in masked(detect.findings(p, ch))}
                    self.assertEqual(got & set(range(a, pos)), alone, p[:12])

    def test_a_name_beside_the_rest_of_the_password_stays_masked(self):
        # the service widens a name to its word and drops one that touches an occupied span (RemoteDetector._keep):
        # the rest goes out as hide, where ask() names it, so `-Ada` beside the rest keeps its name
        from maisecrets.detection.remote import RemoteDetector, RemoteStatus

        class Keeper(RemoteDetector):
            format = "hf"

            def __init__(self):
                pass

            def ask(self, text, occupied, deadline=None, kind=None, cache=None, hide=()):
                i = text.find("Ada Lovelace")
                spans = RemoteDetector._keep(text, [(i, i + 12, "NAME", 0.99)] if i >= 0 else [], list(occupied),
                                             float("inf"))
                return spans, RemoteStatus(format="hf", state="ok", checked_to=len(text), total=len(text))
        tok = runner_token()
        for text in (f"password: abc.{tok}.x%-Ada Lovelace was here", f"password=abc.{tok}!-Ada Lovelace was here"):
            j = text.index("Lovelace")
            for ch in ("tool", "prompt"):
                with self.subTest(text=text[:10], channel=ch):
                    got = detect.Detector().findings_with(text, ch, remote=Keeper()).findings
                    self.assertTrue(set(range(j, j + 8)) <= masked(got))
                    self.assertTrue(masked(detect.findings(text, ch)) <= masked(got))

    def test_a_cut_in_the_scan_of_the_copy_gives_no_offset_of_the_copy(self):
        from maisecrets.detection import core, enclosing
        tok = runner_token()

        class Cut(detect.Detector):   # the scan of the copy stops with a hit at the copy's offsets
            def findings(self, text, channel="prompt", path="", *, fields=None, deadline=None):
                if enclosing._GUARD.get():
                    raise detect.ScanIncomplete([core.Match("x", "SECRET", text[0:4], 0, 4)])
                return super().findings(text, channel, path, fields=fields, deadline=deadline)
        text = "some prefix line here\n" + f"password=abc.{tok}.xyz"
        with self.assertRaises(detect.ScanIncomplete) as cut:
            Cut().findings_with(text, "tool")
        self.assertEqual([(m.kind, m.start) for m in cut.exception.findings],
                         [("gitlab-runner-token", text.index(tok))])

    def test_after_bearer_a_der_body_keeps_its_own_minimum_for_the_rest(self):
        # the late auth rule's case: a rest of 4 characters beside a DER body stays text, as on next (#243)
        import base64
        der = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + bytes(range(32))).decode()
        text = "Authorization: bearer " + der + "abcd"
        self.assertEqual([m.kind for m in detect.findings(text, "tool")], ["private-key-der-base64"])

    def test_a_part_holds_a_letter_or_digit_and_the_label_stays_text(self):
        # a full stop or a slash beside a token is no value; a phone number inside a password is no token hit to widen,
        # and the label before the value is never masked
        tok = runner_token()
        det = detect.Detector()
        for text in (f'pass=!{tok}~" }}', f"AUTHORIZATION: BASIC /{tok}^PPSdn next",
                     f"password=+49 170 1234567.{tok}!x"):
            for ch in ("tool", "prompt"):
                with self.subTest(text=text[:12], channel=ch):
                    got = list(detect.findings(text, ch)) + [m for _l, m in
                                                             leaves.findings_by_leaf(det, {"password": text}, ch)]
                    self.assertTrue(all(any(c.isalnum() for c in text[m.start:m.end]) for m in got),
                                    [text[m.start:m.end] for m in got if len(m.value) < 3])
                    label = len(text.split("=")[0]) + 1 if "=" in text[:9] else 0
                    # in the text the label is text; in a string under the key password the whole string is the value
                    self.assertFalse([m for m in detect.findings(text, ch) if m.start < label], text[:label])

    def test_a_hit_that_is_no_secret_keeps_its_text_in_the_copy(self):
        # a phone number is no token: its blank stays in the copy and ends the password value, as on next
        tok = runner_token()
        text = f"password=+49 170 1234567.{tok}!x"
        a = text.index(tok)
        for ch in ("tool", "prompt"):
            with self.subTest(channel=ch):
                self.assertEqual([(m.start, m.end, m.kind) for m in detect.findings(text, ch)],
                                 [(9, 24, "phone"), (a, a + len(tok), "gitlab-runner-token")])

    def test_a_rest_after_a_scheme_word_in_a_string_is_masked(self):
        tok = runner_token()
        text = f"authorization: bearer {tok}+ZW9&page=2"
        got = leaves.findings_by_leaf(detect.Detector(), {"password": text}, "tool")
        a = text.index("+ZW9")
        self.assertTrue(set(range(a, a + 4)) <= masked(m for _l, m in got))

    def test_a_cut_in_the_spread_keeps_each_place_it_found(self):
        # the spread stops after its first place: that place is in the findings, and each string named as read has
        # all its parts
        from unittest import mock
        tok = runner_token()
        value = f"abc.{tok}!x9"
        real = leaves._spread

        def first_only(out, every, source=None, deadline=None):
            got = real(out, every, source, deadline)
            if out:   # a spread of the layout itself: only the spread of the wider values (out = []) stops
                return got
            other = [(leaf, m) for leaf, m in got if leaf.path != ("password",)]   # a place in another string
            self.assertTrue(other)
            raise detect.ScanIncomplete(other[:1], "deadline", [other[0][0]])
        obj = {"password": value, "a": value, "b": value}
        with mock.patch.object(leaves, "_spread", first_only):
            with self.assertRaises(detect.ScanIncomplete) as cut:
                leaves.findings_by_leaf(detect.Detector(), obj, "tool", deadline=time.monotonic() + 60)
        e = cut.exception
        self.assertEqual(len(e.read), 1)
        self.assertNotEqual(e.read[0].path, ("password",))
        for leaf in e.read + [x for x, _m in e.findings if x.path == ("password",)]:
            self.assertEqual(masked(m for x, m in e.findings if x.path == leaf.path), set(range(len(value))), leaf.path)
        self.assertIsNotNone(e.timing)

    def test_the_cost_grows_linearly(self):
        tok = runner_token()
        # one long line of glued tokens in passwords, and many lines of them
        assert_linear(self, lambda t: detect.scan(t, channel="tool"),
                      lambda n: " ".join(f"pw{i}=a.{tok}.b" for i in range(n)), 1600)
        assert_linear(self, lambda t: detect.findings(t, "tool"),
                      lambda n: "\n".join(f"password=a.{tok}!{i}" for i in range(n)), 1600)
        assert_linear(self, lambda t: detect.scan(t, channel="prompt"),
                      lambda n: "x!" + "!".join(tok for _ in range(n)), 800)

    def test_the_step_alone_grows_linearly(self):
        # the step without the rule pass: a long line of token hits, a wider hit for each in the copy, many fields
        from maisecrets.detection import enclosing
        tok = runner_token()

        def make(n):
            unit = f"p=a.{tok}.b"
            step = len(unit) + 1
            text = " ".join(unit for _ in range(n))
            hits = [detect.Match("gitlab-runner-token", "SECRET", tok, i * step + 4, i * step + 4 + len(tok))
                    for i in range(n)]
            fields = [(i * step, i * step + len(unit), ("password",)) for i in range(n)]

            def rescan(copy, _fields):   # the wider hit of each token in the copy
                return [detect.Match("ds-keyword-equal-signs", "SECRET", copy[j + 2:j + len(unit)], j + 2,
                                     j + len(unit)) for j in (m.start() for m in re.finditer("p=", copy))
                        if j + len(unit) <= len(copy)]
            return text, hits, rescan, fields
        assert_linear(self, lambda args: enclosing.added(args[0], args[1], args[2], fields=args[3]), make, 4000)

        # the copies that the step scans hold at most twice the text, for tokens close together (one copy of the whole
        # text) and far apart (a window for each): a scan of a copy then costs at most what the first scan cost twice
        for gap in (1, 120, 500, 1700):
            text = (" " * gap).join(f"p=a.{tok}.b" for _ in range(300))
            hits = [m for m in (detect.Match("gitlab-runner-token", "SECRET", tok, x.start(), x.end())
                                for x in re.finditer(re.escape(tok), text))]
            read = []
            enclosing.added(text, hits, lambda copy, _f: read.append(len(copy)) or [])
            with self.subTest(gap=gap):
                self.assertLessEqual(sum(read), 2 * len(text))

        def nested(n):   # disjoint windows, and n fields that all reach past every one: each reads a fixed number
            unit = f"p=a.{tok}.b"
            step = len(unit) + 500
            text = (" " * 500).join(unit for _ in range(n))
            hits = [detect.Match("gitlab-runner-token", "SECRET", tok, i * step + 4, i * step + 4 + len(tok))
                    for i in range(n)]
            _t, _h, rescan, _f = make(1)
            return text, hits, rescan, [(i * step, len(text), ("password",)) for i in range(n)]
        assert_linear(self, lambda args: enclosing.added(args[0], args[1], args[2], fields=args[3]), nested, 4000)


if __name__ == "__main__":
    unittest.main()
