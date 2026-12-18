"""maisecrets/detection/leaves.py: one scan of an object's JSON text, each finding placed in its string.

The JSON text is the one json.dumps writes; a span comes back in the coordinates of the string the caller holds, also
when the string needs escapes; a finding in a key belongs to no string. The values are built from parts or are
placeholders of their own, so the repository scan finds no value.

Run: python3 -m unittest tests.test_detection_leaves -v
"""
from __future__ import annotations

import json
import os
import random
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host  # noqa: E402
from maisecrets.detection import leaves as L  # noqa: E402

D = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="leaves-test"),
             sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="", year=2026))
MAIL = "lena.weber" + "@" + "nordwerk.internal"
TOKEN = "glpat-" + "Xk2mQ9vR4tL8wZ1pB7nC"


class JsonTextTests(unittest.TestCase):
    def test_the_text_is_the_one_json_dumps_writes(self):
        rng = random.Random(7)
        chars = 'ab"\\\n\t\x00\x1fü€ 𝄞'
        for _ in range(500):
            s = "".join(rng.choice(chars) for _ in range(rng.randint(0, 10)))
            obj = {"k" + s: [s, {"n": 1, "f": 2.5, "b": True, "z": None, "s": s}], "t": (s,)}
            text, leaves = L.json_text(obj)
            self.assertEqual(text, json.dumps(obj, ensure_ascii=False))
            self.assertEqual([x.value for x in leaves], [s, s, s])
            self.assertEqual([x.path for x in leaves], [("k" + s, 0), ("k" + s, 1, "s"), ("t", 0)])

    def test_each_character_maps_to_its_place(self):
        text, leaves = L.json_text({"a": 'x"y\\z\nü\x01'})
        leaf = leaves[0]
        for i, ch in enumerate(leaf.value):
            part = text[leaf.start + leaf.places[i]:leaf.start + leaf.places[i + 1]]
            self.assertEqual(json.loads('"' + part + '"'), ch)

    def test_a_str_subclass_is_written_as_json_dumps_writes_it(self):
        class Odd(str):
            def __iter__(self):
                return iter("changed")

            def __str__(self):
                return "changed"
        obj = {Odd("key"): Odd("original")}
        text, leaves = L.json_text(obj)
        self.assertEqual(text, json.dumps(obj, ensure_ascii=False))
        self.assertEqual((leaves[0].path, leaves[0].value), (("key",), "original"))

    def test_a_depth_json_dumps_writes_is_written(self):
        obj = "deep"
        for _ in range(900):
            obj = [obj]
        try:
            want = json.dumps(obj, ensure_ascii=False)
        except RecursionError:
            self.skipTest("this interpreter's json.dumps stops before 900")
        text, leaves = L.json_text(obj)
        self.assertEqual(text, want)
        self.assertEqual(len(leaves[0].path), 900)
        deeper = "deep"
        for _ in range(20000):
            deeper = [deeper]
        self.assertEqual(L.json_text(deeper)[1][0].value, "deep")

    def test_what_json_cannot_hold_raises_as_json_does(self):
        with self.assertRaises(TypeError):
            L.json_text({"a": b"bytes"})
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            L.json_text(loop)


class FindingsByLeafTests(unittest.TestCase):
    def test_a_span_is_one_of_the_string_the_caller_holds(self):
        obj = {"items": [{"author": {"email": MAIL}}, {"note": 'he said "hi"\n\tthe token ' + TOKEN}]}
        found = L.findings_by_leaf(D, obj)
        placed = [(leaf.path, m.type, leaf.value[m.start:m.end]) for leaf, m in found if leaf]
        self.assertIn((("items", 0, "author", "email"), "EMAIL", MAIL), placed)
        self.assertIn((("items", 1, "note"), "SECRET", TOKEN), [(p, t, v) for p, t, v in placed if t == "SECRET"])
        for leaf, m in found:
            if leaf:
                self.assertEqual(m.value, leaf.value[m.start:m.end])

    def test_it_finds_what_a_scan_of_each_string_after_its_key_finds(self):
        obj = {"user": {"email": MAIL, "phone": "+49 171 4829" + "173"}, "token": TOKEN, "title": "Release 2026.11"}
        one = sorted((leaf.path[-1], m.type, m.start, m.end) for leaf, m in L.findings_by_leaf(D, obj) if leaf)
        each = []
        for path, value in (("email", MAIL), ("phone", obj["user"]["phone"]), ("token", TOKEN),
                            ("title", obj["title"])):
            lead = len(path) + 2
            each += [(path, m.type, m.start - lead, m.end - lead)
                     for m in D.findings(f"{path}: {value}", channel="tool") if m.start >= lead]
        self.assertTrue(one, "the premise: something is found")
        self.assertEqual(one, sorted(each))

    def test_a_point_inside_an_escape_stays_a_point(self):
        import dataclasses

        @dataclasses.dataclass(frozen=True)
        class M:
            start: int
            end: int
            type: str
            value: str

        class Det:
            def findings(self, text, channel, **kw):
                at = text.index('\\"') + 1   # between the backslash and the quote of the escape
                return [M(at, at, "X", "")]
        (leaf, m), = L.findings_by_leaf(Det(), {"a": 'x"y'}, layout="json")
        self.assertEqual((m.start, m.end, m.value), (1, 1, ""))

    def test_a_record_can_add_a_finding_that_a_string_alone_does_not_give(self):
        # documented, not a defect: one scan sees the strings around a string (personal.py, the JSON record rules)
        first, last = "Ada" + "eze", "Hun" + "ter"
        found = {leaf.path[-1] for leaf, m in L.findings_by_leaf(D, {"last_name": last, "first_name": first}) if leaf}
        alone = {k for k, v in (("last_name", last), ("first_name", first))
                 if [m for m in D.findings(f"{k}: {v}", channel="tool") if m.start > len(k)]}
        self.assertLess(alone, found)
        self.assertIn("last_name", found - alone)

    def test_a_finding_in_a_key_belongs_to_no_string(self):
        found = L.findings_by_leaf(D, {MAIL: "x"})
        self.assertTrue(found, "the premise: the address in the key is found")
        self.assertTrue(all(leaf is None for leaf, _ in found))


def _oracle(obj) -> list:
    """What the gateway's shadow finds: each string scanned alone after its last key (its own rule, not L._label: the
    shapes below have plain keys)."""
    out = []
    for leaf in L.json_text(obj)[1]:
        key = next((part for part in reversed(leaf.path) if isinstance(part, str)), "")
        lead = f"{key}: " if key else ""
        out += [(leaf.path, m.type, m.start - len(lead), m.end - len(lead))
                for m in D.findings(lead + leaf.value, channel="tool") if m.start >= len(lead)]
    return sorted(out)


def _got(obj, layout: str) -> list:
    return sorted((leaf.path, m.type, m.start, m.end) for leaf, m in L.findings_by_leaf(D, obj, layout=layout) if leaf)


class LinesLayoutTests(unittest.TestCase):
    """The shapes the gateway's check of 0.8.10 found (2026-11-02): in the JSON text a line break is two characters and
    a quote gets a backslash, and a record next to another gave it context. The layout "lines" finds what each string
    alone after its key finds. The values are synthetic."""
    SHAPES = {
        "a line break ends an address": {"body": "Hallo,\nbitte an meine Adresse: Hauptstraße 5, 10115 Berlin\n"
                                                 "Danke und Gruß\nTeam"},
        "JSON inside a string keeps its label": {"body": 'payload: {"username": "jdoe84", "role": "dev"}'},
        "a record gives no context to the next": [{"note": "Steuer-ID folgt im nächsten Feld"},
                                                  {"value": "860957" + "42719"}],
        # a Figma file key under file_key: after "file_key: " a key, in the JSON text not (gateway suite, 2026-11-02)
        "a key name is read as the label of its value": {"meta": {"components": [
            {"file_key": "qwert" + "7" + "yuiopas" + "42" + "dfghjkl", "name": "Button"}]}},
    }

    def test_the_json_layout_differs_on_these_shapes(self):
        for name, obj in self.SHAPES.items():
            with self.subTest(name):
                self.assertNotEqual(_got(obj, "json"), _oracle(obj), "the premise")

    def test_the_lines_layout_finds_what_each_string_after_its_key_finds(self):
        table = {"description": "| Büro | Straße | PLZ |\n|---|---|---|\n| Nord | Hafenweg 2 | 20457 |\n"
                                "| Süd | Bahnweg 9 | 80331 |"}
        for name, obj in {**self.SHAPES, "a markdown table": table}.items():
            with self.subTest(name):
                self.assertEqual(_got(obj, "lines"), _oracle(obj))
        self.assertTrue(_oracle(self.SHAPES["a line break ends an address"]), "the premise: an address is found")

    def test_one_call_per_record(self):
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []
        L.findings_by_leaf(Det(), {"ok": "yes", "items": [{"a": "1", "b": {"c": ["2", "3"]}}, {"a": "4"}]})
        self.assertEqual(calls, ["ok: yes", "a: 1\nc: 2\nc: 3", "a: 4"])

    def test_a_key_that_could_change_the_label_line_is_no_label(self):
        want = {"email": "email", "file_key": "file_key", "Straße": "Straße", "a b": "a b",
                "x\rpassword": "", "x\u2028password": "", "x\u0085password": "", "x\x0bpassword": "", "x\npassword": "",
                "x:password": "", "x=password": "", "x|password": "", 'x"password': "", "x'password": "",
                "nextPageToken": "", "page_token": "", "k" * 65: "", "": ""}
        for key, label in want.items():
            with self.subTest(n=len(key)):
                self.assertEqual(L._label(("a", key)), label)

    def test_points_at_the_end_of_a_string_and_in_an_empty_string_keep_their_string(self):
        import dataclasses

        @dataclasses.dataclass(frozen=True)
        class M:
            start: int
            end: int
            type: str
            value: str

        class Det:
            def __init__(self, at):
                self.at = at

            def findings(self, text, channel, **kw):
                return [M(self.at(text), self.at(text), "X", "")]
        (leaf, m), = L.findings_by_leaf(Det(lambda t: t.index("abc") + 3), {"a": "abc", "b": "def"})
        self.assertEqual((leaf.value, m.start, m.end), ("abc", 3, 3))
        found = L.findings_by_leaf(Det(lambda t: 0), [["y", "z"]])   # no labels: one scan for each string
        self.assertEqual([(leaf.value, m.start) for leaf, m in found], [("y", 0), ("z", 0)])
        # an empty string is not scanned: it holds nothing to find (the detector returns nothing for an empty text)
        self.assertEqual(L.findings_by_leaf(Det(lambda t: len(t)), {"a": ""}), [])
        self.assertEqual(D.findings("", channel="tool"), [])

    def test_placing_the_findings_grows_linearly(self):
        from _timing import assert_linear
        import dataclasses

        @dataclasses.dataclass(frozen=True)
        class M:
            start: int
            end: int
            type: str
            value: str

        class Det:
            def findings(self, text, channel, **kw):
                found, at = [], 0
                for line in text.split("\n"):
                    found.append(M(at + 3, at + 4, "X", ""))
                    at += len(line) + 1
                return found
        assert_linear(self, lambda obj: L.findings_by_leaf(Det(), obj), lambda n: {f"k{i}": "abcd" for i in range(n)},
                      16_000)

    def test_a_line_of_one_string_never_labels_a_string_without_a_label(self):
        v = "Zq8v" + "Lm2p" + "R7xw" + "Kd4n"   # built from parts: the repository scan reads literals
        for obj in ({"a": "prefix\npassword:", "": v}, {"a": "password:", "": v},
                    {"a": "prefix\npassword:", "nextPageToken": v}, {"a": "password:", "x=y": v}):
            with self.subTest(keys=list(obj)):
                self.assertEqual([x for x in _got(obj, "lines") if x[1] == "SECRET"], [])
        self.assertTrue([x for x in _got({"a": "x", "password": v}, "lines") if x[1] == "SECRET"],
                        "the premise: the value is a secret after its own label")

    def test_the_scan_texts_carry_no_unsafe_label(self):
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []
        L.findings_by_leaf(Det(), {"email": "a", "x\rpassword": "b", "x=password": "c", "nextPageToken": "d"})
        self.assertEqual(calls, ["email: a", "b", "c", "d"])

    def test_the_name_of_a_persons_role_is_read_after_its_role(self):
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []
        L.findings_by_leaf(Det(), {"author": {"name": "a"}, "reviewers": [{"name": "b"}],
                                   "fields": {"assignee": {"displayName": "c"}}, "project": {"name": "d"}})
        # the object's own strings are one record; the item of the list "reviewers" is a record of its own
        self.assertEqual(calls, ["author_name: a\nassignee_display_name: c\nname: d", "reviewer_name: b"])

    def test_a_surname_that_is_a_word_is_found_under_a_role_and_a_team_is_not(self):
        name = "Nora" + " " + "Baker"
        self.assertEqual([m.type for _l, m in L.findings_by_leaf(D, {"name": name})], [], "the premise: weak label")
        for obj in ({"author": {"name": name}}, {"reviewers": [{"name": name}]},
                    {"fields": {"reporter": {"displayName": name}}}, {"merge_user": {"name": name}}):
            with self.subTest(obj=list(obj)):
                self.assertEqual([m.type for _l, m in L.findings_by_leaf(D, obj)], ["NAME"])
        for team in ("Deleted User", "Platform Team", "Human Resources", "Plattform Mannschaft", "GitLab Bot"):
            with self.subTest(team=team):
                self.assertEqual([m for _l, m in L.findings_by_leaf(D, {"author": {"name": team}})], [])

    def test_a_role_key_with_a_string_reads_as_the_name_of_that_role(self):
        # #40: an API wrapper flattens the person to its display name (Jira in a gateway: assignee: <name>)
        two, one = "Dana Okafor", "Dana"
        for key in ("assignee", "reporter", "creator", "approver", "requester", "committer", "organizer"):
            for name in (two, one):
                with self.subTest(key=key, words=name.count(" ") + 1):
                    got = L.findings_by_leaf(D, {"issues": [{"key": "PBE-1", key: name}]})
                    self.assertEqual([(m.type, m.value) for _l, m in got], [("NAME", name)])
        for key in ("assignees", "authors", "reporters", "creators", "approvers", "requesters", "committers",
                    "organizers", "mergedBy", "approvedBy", "mergeUser"):
            with self.subTest(key=key):
                got = L.findings_by_leaf(D, {key: [two, one]} if key.endswith("s") else {key: two})
                want = [("NAME", two), ("NAME", one)] if key.endswith("s") else [("NAME", two)]
                self.assertEqual([(m.type, m.value) for _l, m in got], want)
        self.assertEqual((L.label(("assignee",)), L.label(("assignees", 0)), L.label(("issues", 0, "reporter")),
                          L.label(("authors", 0)), L.label(("mergedBy",)), L.label(("closedBy", "displayName"))),
                         ("assignee_name", "assignee_name", "reporter_name", "author_name", "merged_by_name",
                          "closed_by_display_name"))

    def test_one_word_is_a_name_under_a_role_and_not_under_a_weak_key(self):
        one = "Dana"
        for obj in ({"assignee": {"displayName": one}}, {"author": {"name": one}}, {"full_name": one}):
            with self.subTest(obj=list(obj)):
                self.assertEqual([(m.type, m.value) for _l, m in L.findings_by_leaf(D, obj)], [("NAME", one)])
        for obj in ({"name": one}, {"displayName": one}, {"owner": one}, {"customer_name": one}, {"user": one}):
            with self.subTest(obj=list(obj)):
                self.assertEqual([m for _l, m in L.findings_by_leaf(D, obj)], [])

    def test_a_state_a_team_a_product_or_a_bot_under_a_role_key_is_no_person(self):
        for value in ("Deleted User", "Platform Team", "Unassigned", "Backend", "DevOps", "Platform", "Jira",
                      "Jenkins", "Dependabot", "Renovate", "Mobile-Team", "Ehemalig", "Anonymous", "Inc", "Nginx"):
            with self.subTest(value=value):
                self.assertEqual([m for _l, m in L.findings_by_leaf(D, {"assignee": value})], [])

    def test_label_is_the_label_the_scan_text_carries(self):
        obj = {"author": {"name": "x"}, "a:b": "y", "token": "z", "nextPageToken": "w"}
        got = {leaf.path: L.label(leaf.path) for leaf in L.json_text(obj)[1]}
        self.assertEqual(got, {("author", "name"): "author_name", ("a:b",): "", ("token",): "token",
                               ("nextPageToken",): ""})
        self.assertEqual([L._label(p) for p in got], list(got.values()))

    def test_an_empty_string_does_not_take_the_next_line_as_its_value(self):
        # `address: ` alone on its line read the next line as its value, and the span started in the next label, in no
        # string (gateway review, 2026-11-03); empty or white space only, in a dict and in a list
        street = "Linden" + "weg 14, 10115 Berlin"
        for obj, path in (({"address": "", "note": street}, ("note",)),
                          ({"items": [{"address": " ", "contact": street}]}, ("items", 0, "contact"))):
            with self.subTest(obj=list(obj)):
                found = L.findings_by_leaf(D, obj)
                self.assertTrue(found, "premise: the address is found")
                self.assertEqual({leaf.path if leaf else None for leaf, _m in found}, {path})

    def test_empty_strings_neither_cut_a_record_nor_cost_a_scan(self):
        # real responses carry many empty fields (description: "", subtype: ""): one scan per record, not per field
        # (gateway review, 2026-11-03: 1,614 scans instead of 45 for a Slack-shaped response)
        calls = []

        class Counting:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return D.findings(text, channel=channel, **kw)
        obj = {"items": [{"first_name": "Svet" + "lana", "description": "", "last_name": "Kowal" + "czyk",
                          "subtype": " ", "note": "x"} for _ in range(5)]}
        found = L.findings_by_leaf(Counting(), obj)
        self.assertEqual(len(calls), 5)
        self.assertTrue(all("description" not in t and "subtype" not in t for t in calls))
        self.assertIn("NAME", {m.type for leaf, m in found if leaf and leaf.path[-1] == "last_name"})

    def test_an_unknown_layout_is_refused(self):
        with self.assertRaises(ValueError):
            L.findings_by_leaf(D, {}, layout="xml")


class RecordCopyTests(unittest.TestCase):
    """A string that its record already holds after the same label is scanned once, and the copy gets the findings of
    the first (Slack writes each message twice, in text and in blocks)."""

    PW = "Qz" + "7!vRk2" + "pLm9"
    TOKEN = "a8f3" + "K9zQx2" + "Lm7vPwR4tY"
    # a password of letters: no other string takes it by the spread of a found value (InlineNodeTests), so only the
    # copy path gives it to the copy
    LETTERS = "Zqxv" + "bnml" + "kw"

    def _msg(self, text):
        return {"messages": [{"text": text, "user": "U01", "blocks": [{"type": "section", "text": text}]},
                             {"text": "no secret here", "blocks": [{"text": "no secret here"}]}]}

    def test_a_copy_gets_the_findings_of_the_first(self):
        text = "deploy note, password: " + self.LETTERS
        found = L.findings_by_leaf(D, self._msg(text))
        by_path: dict = {}
        for leaf, m in found:
            if leaf is not None:
                by_path.setdefault(leaf.path, set()).add((m.start, m.end, m.type))
        first = by_path.get(("messages", 0, "text"), set())
        self.assertTrue(first, "premise: the message has findings")
        self.assertEqual(by_path.get(("messages", 0, "blocks", 0, "text")), first)

    def test_a_copy_finds_what_the_field_alone_finds(self):
        # the per-field oracle of the record scan holds for a copy too
        text = "password: " + self.LETTERS
        alone = {(m.start - 6, m.end - 6) for m in D.findings("text: " + text, channel="tool")}
        copy = {(m.start, m.end) for leaf, m in L.findings_by_leaf(D, self._msg(text))
                if leaf is not None and leaf.path == ("messages", 0, "blocks", 0, "text")}
        self.assertTrue(alone, "premise: the field alone has a finding")
        self.assertLessEqual(alone, copy)

    def test_a_copy_under_another_label_is_scanned_as_its_own(self):
        obj = {"a": {"note": "token=" + self.TOKEN, "comment": "token=" + self.TOKEN}}
        paths = {leaf.path for leaf, _m in L.findings_by_leaf(D, obj) if leaf is not None}
        self.assertEqual(paths, {("a", "note"), ("a", "comment")})


class InlineNodeTests(unittest.TestCase):
    """A value in its own inline node after a cue node (maisecrets#24): Slack writes the message once in text, where
    the cue stands before the value, and once in the elements of its blocks; Atlassian's document format has only the
    nodes of a paragraph."""

    PW = "Qz" + "7!vRk2" + "pLm9"

    def _paths(self, obj):
        return {(leaf.path, m.start, m.end) for leaf, m in L.findings_by_leaf(D, obj) if leaf is not None}

    def test_a_slack_value_in_a_bold_element_is_found_from_the_text_field(self):
        section = [{"type": "text", "text": "Passwort: "}, {"type": "text", "text": self.PW, "style": {"bold": True}}]
        obj = {"messages": [{"text": "Passwort: *" + self.PW + "*",
                             "blocks": [{"type": "rich_text",
                                         "elements": [{"type": "rich_text_section", "elements": section}]}]}]}
        node = ("messages", 0, "blocks", 0, "elements", 0, "elements", 1, "text")
        self.assertIn((node, 0, len(self.PW)), self._paths(obj))

    def test_an_adf_value_in_a_code_node_gets_the_cue_of_the_node_before(self):
        para = [{"type": "text", "text": "Das Passwort ist "},
                {"type": "text", "text": self.PW, "marks": [{"type": "code"}]}]
        obj = {"fields": {"description": {"type": "doc", "content": [{"type": "paragraph", "content": para}]}}}
        node = ("fields", "description", "content", 0, "content", 1, "text")
        self.assertIn((node, 0, len(self.PW)), self._paths(obj))

    def test_a_one_word_name_does_not_spread(self):
        # Wolf after Herr is a surname in its message; in the next messages it is an animal and a word
        obj = {"messages": [{"text": "Hallo Herr Wolf, danke"}, {"text": "Ein Wolf lief durch den Wald"},
                            {"text": "Wolf"}]}
        found = {leaf.path[1] for leaf, m in L.findings_by_leaf(D, obj) if leaf is not None and m.type == "NAME"}
        self.assertEqual(found, {0})

    def test_a_spread_keeps_a_field_whose_label_names_no_secret(self):
        # a cursor, the key of a component, a lone key and the time of a secret keep their value, as a scan of the
        # field alone does; the ai-gateway's spread once masked a Figma component key in meta.components.key
        obj = {"a": {"password": self.PW, "note": "the value " + self.PW, "component_key": self.PW, "key": self.PW,
                     "nextPageToken": self.PW, "token_expires_at": self.PW}}
        found = {leaf.path[-1] for leaf, _m in L.findings_by_leaf(D, obj) if leaf is not None}
        self.assertEqual(found, {"password", "note"})

    def test_a_word_after_a_password_label_does_not_spread(self):
        # a label rule takes any word after password:, and that word is in the code around it
        word = "call" + "back"    # no reserved word of a language (#29)
        obj = {"content": "db:\n  password: " + word + "\n  host: " + word + "\n", "title": "Field " + word + " check"}
        found = [(leaf.path, m.start) for leaf, m in L.findings_by_leaf(D, obj) if leaf is not None]
        self.assertTrue(found, "premise: the word after the label is a finding")
        self.assertEqual({p for p, _s in found}, {("content",)})
        self.assertEqual(len(found), 1)

    def test_a_common_shape_after_a_password_label_does_not_spread(self):
        # a date, a host with its port, a ticket key and a version after a password label stand in other strings too
        checked = 0
        for value in ("2026" + "-11-04", "localhost" + ":8080", "ABCD" + "-1234", "release" + "-2026.11"):
            obj = {"content": "password: " + value, "title": "Planned for " + value + " today"}
            found = {leaf.path for leaf, _m in L.findings_by_leaf(D, obj) if leaf is not None}
            if ("content",) in found:
                checked += 1
            self.assertNotIn(("title",), found, value[:4])
        self.assertGreater(checked, 0, "premise: a label rule takes one of the shapes")

    def test_a_spread_value_marks_whole_words_only(self):
        obj = {"a": {"password": self.PW, "note": "x" + self.PW + " and " + self.PW + "y and " + self.PW + "."}}
        notes = sorted((s, e) for p, s, e in self._paths(obj) if p == ("a", "note"))
        at = len("x" + self.PW + " and " + self.PW + "y and ")
        self.assertEqual(notes, [(at, at + len(self.PW))])


class SpreadIndexTests(unittest.TestCase):
    """_spread searches a string only for the values whose rarest run it holds (#227): values that share their longest
    run (a generated list: Shared7Run#1!q, Shared7Run#2!q …) were each searched in every string."""

    @staticmethod
    def _found(values: list, notes: list):
        import dataclasses

        @dataclasses.dataclass
        class M:
            start: int
            end: int
            type: str
            value: str

        own = [L.Leaf(path=(i, "password"), value=v, start=0, end=0, places=()) for i, v in enumerate(values)]
        other = [L.Leaf(path=(i, "note"), value=t, start=0, end=0, places=()) for i, t in enumerate(notes)]
        out = [(leaf, M(0, len(leaf.value), "SECRET", leaf.value)) for leaf in own]
        return L._spread(out, own + other)[len(out):], other

    def test_values_that_share_their_longest_run_are_each_found_in_another_string(self):
        values = ["Shared7Run" + "#" + str(i) + "!q" for i in range(50)]
        added, other = self._found(values, ["see " + values[7] + " and " + values[41] + ".", "Shared7Run alone"])
        self.assertEqual(sorted(m.value for leaf, m in added if leaf is other[0]), sorted([values[7], values[41]]))
        self.assertFalse([m for leaf, m in added if leaf is other[1]], "a shared run alone is no value")

    def test_the_cost_grows_in_line_with_values_that_share_their_longest_run(self):
        # the distinct run stands first, second or last: an index by a fixed place passes one of them only (Gate A)
        n = 12_000
        shapes = (lambda i: "Shared7Run#" + str(i) + "!q", lambda i: str(i) + "x#Shared7Run!q",
                  lambda i: "Shared7Run#Other8Run#" + str(i) + "!q")
        for shape in shapes:
            values = [shape(i) for i in range(n)]
            with self.subTest(values[1]):
                t = time.perf_counter()
                added, _other = self._found(values, ["x " + v for v in values[:n // 2]])
                self.assertLess(time.perf_counter() - t, 5.0)     # measured: 0.07 s; with the longest run: 28 s
                self.assertEqual(len(added), n // 2)

    def test_a_rare_short_run_that_many_strings_hold_costs_no_search_of_each(self):
        # Gate B of #227: a digit run unique among the values stands in almost every string of numbers; a value is
        # searched only where all of its runs stand
        n = 12_000
        values = ["P" + str(i // 2) + "LongToken#" + str(i) + "!q" for i in range(n)]
        row = " ".join(str(k) for k in range(n))
        t = time.perf_counter()
        added, _other = self._found(values, [row] * 20)
        self.assertLess(time.perf_counter() - t, 1.5)     # measured: 0.1 s; with the rarest run alone: 3.5 s
        self.assertEqual(added, [])

if __name__ == "__main__":
    unittest.main()


def _luhn_number(head: str, seed: int) -> int:
    """A 16-digit number with a valid Luhn check digit, built at run time: the shape of a card, no documented one."""
    rng = random.Random(seed)
    body = head + "".join(rng.choice("0123456789") for _ in range(15 - len(head)))
    total = sum((d * 2 - 9 if d * 2 > 9 else d * 2) if i % 2 == 0 else d
                for i, d in enumerate(int(c) for c in reversed(body)))
    return int(body + str((10 - total % 10) % 10))


class NumbersTests(unittest.TestCase):
    """findings_by_leaf(numbers=True): an integer of 13 to 19 digits is a leaf of its digits (a card stored as a
    number), found in the same scans; a series of epoch-ms timestamps gives no finding (ai-gateway #1822)."""

    def test_a_card_stored_as_a_number_is_found_with_its_path(self):
        card = _luhn_number("4", 3)
        obj = {"payment": {"card": card, "at": 1794412200000}, "n": [1, 2.5, True]}
        for layout in ("lines", "json"):
            with self.subTest(layout=layout):
                got = L.findings_by_leaf(D, obj, layout=layout, numbers=True)
                self.assertEqual([(leaf.path, m.value) for leaf, m in got], [(("payment", "card"), str(card))])
                before = L.findings_by_leaf(D, obj, layout=layout)
                self.assertEqual([leaf for leaf, _m in before if leaf], [], "without numbers no number is a leaf")

    def test_a_series_of_timestamps_gives_no_finding(self):
        points = [[1794412200000 + 15000 * i, i % 7] for i in range(500)]
        obj = {"series": [{"labels": {"app": "shop"}, "values": points}]}
        self.assertEqual(L.findings_by_leaf(D, obj, numbers=True), [])

    def test_only_integers_of_13_to_19_digits_become_text(self):
        shared = [10 ** 12, 10 ** 19, 10 ** 12 - 1, -(10 ** 15), True, 4.5e15, "x"]
        obj = {"a": shared, "b": shared, "t": (10 ** 18,)}
        copy = L._numbers_as_text(obj)
        self.assertEqual(copy["a"], [str(10 ** 12), 10 ** 19, 10 ** 12 - 1, -(10 ** 15), True, 4.5e15, "x"])
        self.assertIs(copy["a"], copy["b"], "a container that comes twice is copied once")
        self.assertEqual(copy["t"], [str(10 ** 18)])
        self.assertEqual(obj["a"][0], 10 ** 12, "the caller's object stays as it was")
        loop: list = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            L.findings_by_leaf(D, {"loop": loop}, layout="json", numbers=True)


class NameAboveBankBlockInALeafTests(unittest.TestCase):
    # #94: a Slack message that starts with the account holder's name, then the bank block. The record scan writes the
    # string after its label, so the name stood at no line start; a scan of the text alone found it. Invented name
    HOLDER = "Lotte Brandeis"
    IBAN = "DE89" + "370400440532013000"

    def kinds(self, obj) -> list:
        return sorted((leaf.path, m.type, m.value) for leaf, m in L.findings_by_leaf(D, obj) if leaf is not None)

    def test_a_name_on_the_first_line_of_a_string_above_a_bank_block_is_found(self):
        for nl in ("\n", "\r\n"):
            text = f"{self.HOLDER}{nl}Bank: Beispielbank{nl}IBAN: {self.IBAN}" + ("\r\n" if nl == "\r\n" else "")
            alone = sorted((m.type, m.value) for m in D.findings(text, channel="tool"))
            self.assertIn(("NAME", self.HOLDER), alone)
            for obj, path in (({"text": text}, ("text",)), ({"messages": [{"text": text}]}, ("messages", 0, "text")),
                              ({"user": "U1", "ts": "1.5", "text": text}, ("text",))):
                with self.subTest(nl=repr(nl), obj=list(obj)):
                    found = self.kinds(obj)
                    self.assertIn((path, "NAME", self.HOLDER), found)
                    self.assertIn((path, "IBAN", self.IBAN), found)

    def test_a_holder_name_that_only_the_cleaned_copy_reads_is_found(self):
        # #198: the copy's windows got the field starts but needed the value starts too: the name stands after its
        # label, at no line start, and with a zero-width space or a soft hyphen only the copy reads it
        first, last = self.HOLDER.split(" ", 1)
        for holder in (first[:3] + "​" + first[3:] + " " + last, first + " " + last[:3] + "&shy;" + last[3:]):
            text = f"{holder}\nBank: Beispielbank\nIBAN: {self.IBAN}"
            with self.subTest(holder=repr(holder)):
                alone = [(m.start, m.end) for m in D.findings(text, channel="tool") if m.type == "NAME"]
                self.assertTrue(alone, "premise: the string alone gives the name")
                got = [(m.start, m.end) for leaf, m in L.findings_by_leaf(D, {"text": text})
                       if leaf is not None and m.type == "NAME"]
                self.assertEqual(got, alone)

    def test_each_window_of_the_cleaned_copy_gets_only_its_own_value_starts(self):
        # #198, Gate B: two changed windows far apart in one record; a value start of the first window shifted into the
        # second fell outside its text
        first, last = self.HOLDER.split(" ", 1)
        block = f"{first[:3]}​{first[3:]} {last}\nBank: Beispielbank\nIBAN: {self.IBAN}"
        obj = {"a": block, **{f"pad{i}": "Lorem ipsum dolor sit amet, consectetur " * 2 for i in range(60)},
               "b": "Notiz\n" + block}
        lead = "b: "
        alone = [(m.start - len(lead), m.end - len(lead)) for m in D.findings(lead + obj["b"], channel="tool")
                 if m.type == "NAME"]
        self.assertTrue(alone, "premise: the string alone gives the name")
        got = [(m.start, m.end) for leaf, m in L.findings_by_leaf(D, obj)
               if leaf is not None and leaf.path == ("b",) and m.type == "NAME"]
        self.assertEqual(got, alone)

    def test_a_string_at_a_line_start_gives_its_name_once(self):
        from maisecrets.detection.holder_line import names_above_bank
        from maisecrets.detection.text_index import record_fields
        text = f"{self.HOLDER}\nBank: Beispielbank\nIBAN: {self.IBAN}\nnote: x"
        end = text.index("\nnote")
        with record_fields(text, [0, end + 1], [0, end + 7]):
            self.assertEqual([(0, len(self.HOLDER))], names_above_bank(text))

    def test_a_heading_or_a_block_in_the_next_field_gives_no_name(self):
        heading = f"Bankverbindung\nBank: Beispielbank\nIBAN: {self.IBAN}"
        self.assertEqual([], [f for f in self.kinds({"text": heading}) if f[1] == "NAME"])
        # the bank block must stand in the same string: the next field's label is no line of it
        for obj in ({"title": self.HOLDER, "iban": self.IBAN}, {"title": self.HOLDER + "\n", "iban": self.IBAN},
                    {"title": self.HOLDER, "note": f"IBAN: {self.IBAN}"},
                    {"text": "Hallo\n" + self.HOLDER, "iban": self.IBAN}):
            with self.subTest(obj=list(obj)):
                self.assertEqual([], [f for f in self.kinds(obj) if f[1] == "NAME"])


class LargeNeighbourTests(unittest.TestCase):
    """#196: a record segment over normalise.MAX_TEXT is not normalised; a large field must not take that from its
    neighbours. A token split by a zero-width space is found only after normalisation."""

    TOKEN = "ghp_" + "Zq8mWt3vKx7Lp2Rn" + "Hs5cYb9Jd4Fg6Tk1Ue0A"
    SPLIT = TOKEN[:10] + "​" + TOKEN[10:]

    def found(self, obj) -> list:
        return [(leaf.path, m.type) for leaf, m in L.findings_by_leaf(Detector(), obj)]

    def test_a_split_token_is_found_next_to_a_field_over_the_limit(self):
        from maisecrets.detection.normalise import MAX_TEXT
        big = "word " * (MAX_TEXT // 5 + 1)
        self.assertEqual(self.found({"value": self.SPLIT}), [(("value",), "SECRET")])   # the premise: alone
        for obj in ({"value": self.SPLIT, "body": big}, {"body": big, "value": self.SPLIT}):
            with self.subTest(first=list(obj)[0]):
                self.assertEqual(self.found(obj), [(("value",), "SECRET")])

    def test_two_fields_that_together_pass_the_limit_each_keep_it(self):
        from maisecrets.detection.normalise import MAX_TEXT
        half = "word " * (MAX_TEXT // 10 + 1)
        obj = {"a": half, "value": self.SPLIT, "b": half}
        self.assertGreater(sum(len(v) for v in obj.values()), MAX_TEXT)
        self.assertEqual(self.found(obj), [(("value",), "SECRET")])

    def test_a_record_over_the_limit_keeps_the_context_of_a_neighbour_at_the_cut(self):
        # Gate A: a cut at the limit took the first name from the last name (and a key id from its secret); the whole
        # record is still scanned, the cut parts only add the findings of normalisation
        from maisecrets.detection.normalise import MAX_TEXT
        first, last = "Ada" + "eze", "Hun" + "ter"
        small = {"last_name": last, "first_name": first}
        self.assertIn(("last_name",), {p for p, _t in self.found(small)})   # the premise: the pair gives the last name
        pad = "word " * MAX_TEXT
        pad = pad[:MAX_TEXT - len("a: ") - 1 - len("last_name: " + last)]
        obj = {"a": pad, "last_name": last, "first_name": first, "value": self.SPLIT}
        found = self.found(obj)
        self.assertIn(("last_name",), {p for p, _t in found})
        self.assertIn((("value",), "SECRET"), found)
        self.assertEqual(len(found), len(set((p, t) for p, t in found)), "each finding once")

    def big(self) -> str:
        from maisecrets.detection.normalise import MAX_TEXT
        return "word " * (MAX_TEXT // 5 + 1)

    def test_a_cut_scan_counts_a_string_of_a_large_record_read_only_after_its_cut_part_ran(self):
        # past a deadline the gateway shows the read strings with their masks: a string scanned whole but not yet in
        # its normalised part may miss the split token, so it is not read (Gate B)
        from maisecrets.detection.deadline import ScanIncomplete

        class Stop(Detector):
            def __init__(self, k):
                super().__init__()
                self.k, self.n = k, 0

            def findings(self, text, **kw):
                self.n += 1
                if self.n == self.k:
                    raise ScanIncomplete([], "deadline")
                return super().findings(text, **kw)

        obj = [{"body": self.big(), "value": self.SPLIT}, {"other": "small text"}]
        read = {}
        for k in (1, 2, 3):
            with self.assertRaises(ScanIncomplete) as cm:
                L.findings_by_leaf(Stop(k), obj)
            read[k] = sorted(leaf.path for leaf in cm.exception.read)
        self.assertEqual(read[1], [])                                    # the first whole record was cut
        self.assertEqual(read[2], [(0, "body")])                         # value waits for its cut part
        self.assertEqual(read[3], [(0, "body"), (1, "other")])           # the cut part of the record was cut
        self.assertEqual([(leaf.path, m.type) for leaf, m in L.findings_by_leaf(Stop(4), obj)],
                         [((0, "value"), "SECRET")])

    def test_a_value_found_by_both_scans_gets_one_mask(self):
        # Gate B: the whole scan found +49 151 2345 (up to the zero-width space), the cut scan the whole number
        phone = "+49 151 2345​6789"
        alone = self.found({"phone": phone})
        self.assertEqual(len(alone), 1)                                  # the premise: alone, one finding
        found = [(leaf.path, m.start, m.end) for leaf, m in L.findings_by_leaf(Detector(), {"body": self.big(),
                                                                                            "phone": phone})]
        spans = [(s, e) for p, s, e in found if p == ("phone",)]
        self.assertEqual(len(spans), 1, found)
        (_leaf, m), = L.findings_by_leaf(Detector(), {"phone": phone})
        self.assertEqual(spans, [(m.start, m.end)])

    def test_the_merge_keeps_one_copy_of_a_finding_both_scans_give(self):
        import dataclasses

        @dataclasses.dataclass(frozen=True)
        class M:
            start: int
            end: int
            type: str
            value: str

        leaf = L.Leaf(path=("a",), value="abcdef", start=0, end=0, places=())
        point, span = M(3, 3, "X", ""), M(1, 4, "Y", "bcd")
        self.assertEqual(L._merge([(leaf, point), (leaf, span)], [(leaf, point), (leaf, span)]),
                         [(leaf, point), (leaf, span)])
        joined = L._merge([(leaf, M(0, 2, "Y", "ab"))], [(leaf, M(1, 5, "Y", "bcde"))])
        self.assertEqual([(m.start, m.end, m.value) for _l, m in joined], [(0, 5, "abcde")])
        # Gate B: a union of two types took the type of the cut finding (SECRET became PHONE); now each type stays
        mixed = L._merge([(leaf, M(0, 6, "SECRET", "abcdef"))], [(leaf, M(1, 4, "PHONE", "bcd"))])
        self.assertEqual(sorted((m.type, m.start, m.end) for _l, m in mixed), [("PHONE", 1, 4), ("SECRET", 0, 6)])
        # findings that only touch are two values
        touch = L._merge([(leaf, M(0, 2, "Y", "ab"))], [(leaf, M(2, 4, "Y", "cd"))])
        self.assertEqual(len(touch), 2)
        # Gate B round 3: a second cut finding inside the same whole finding joins the union, not the replaced one
        long_leaf = L.Leaf(path=("a",), value="x" * 40, start=0, end=0, places=())
        for whole, cuts, want in ((M(0, 30, "S", ""), [M(0, 10, "S", ""), M(15, 30, "S", "")], [(0, 30)]),
                                  (M(0, 20, "S", ""), [M(0, 10, "S", ""), M(15, 25, "S", "")], [(0, 25)])):
            got = L._merge([(long_leaf, whole)], [(long_leaf, c) for c in cuts])
            self.assertEqual(sorted((m.start, m.end) for _l, m in got), want)

    def test_the_merge_of_many_findings_on_one_string_is_not_quadratic(self):
        # Gate B: 24,659 addresses in one log field took 79 s in a merge that compared each finding with each
        import dataclasses
        import time

        @dataclasses.dataclass(frozen=True)
        class M:
            start: int
            end: int
            type: str
            value: str

        n = 20_000
        leaf = L.Leaf(path=("log",), value="x" * (n * 10), start=0, end=0, places=())
        whole = [(leaf, M(i * 10, i * 10 + 5, "EMAIL", "x" * 5)) for i in range(n)]
        cut = [(leaf, M(i * 10 + 2, i * 10 + 7, "EMAIL", "x" * 5)) for i in range(n)]
        t = time.perf_counter()
        got = L._merge(whole, cut)
        self.assertLess(time.perf_counter() - t, 5.0)       # quadratic: minutes; linear: well under a second
        self.assertEqual(len(got), n)
        self.assertEqual({(m.start % 10, m.end % 10) for _l, m in got}, {(0, 7)})

    def test_a_field_over_the_limit_is_scanned_once(self):
        # Gate B: a part over the limit alone is not normalised in a cut scan either; the whole scan covers it
        texts = []

        class Count(Detector):
            def findings(self, text, **kw):
                texts.append(len(text))
                return super().findings(text, **kw)

        L.findings_by_leaf(Count(), {"body": self.big(), "value": self.SPLIT})
        self.assertEqual(len(texts), 2, texts)                           # the whole record, then value alone
        self.assertLess(texts[1], 100)

    def test_a_cut_part_stays_at_or_under_the_limit(self):
        from maisecrets.detection.normalise import MAX_TEXT
        half = MAX_TEXT // 2
        for joined, want in ((MAX_TEXT, 1), (MAX_TEXT + 1, 2)):        # two parts and the newline between them
            parts = ["a: " + "x" * (half - 3), "b: " + "y" * (joined - half - 1 - 3)]
            self.assertEqual(len("\n".join(parts)), joined)               # the premise
            placed = [(L.Leaf(path=(p[0],), value=p[3:], start=0, end=0, places=()), 3) for p in parts]
            cut = L._under_limit(parts, placed)
            with self.subTest(joined=joined):
                self.assertEqual(len(cut), want)
                for text, at, starts in cut:
                    self.assertLessEqual(len(text), MAX_TEXT)
                    for (leaf, pos), start in zip(at, starts):
                        self.assertEqual(text[pos:pos + len(leaf.value)], leaf.value)
                        self.assertEqual(text[start:pos], leaf.path[0] + ": ")


def _luhn(head: str) -> str:
    """A card number made at run time: head and its Luhn check digit."""
    total = 0
    for i, ch in enumerate(reversed(head)):
        x = int(ch)
        if i % 2 == 0:
            x = x * 2 - 9 if x * 2 > 9 else x * 2
        total += x
    return head + str((10 - total % 10) % 10)


def _last_key(path) -> str:
    return next((part for part in reversed(path) if isinstance(part, str)), "")


class CallerLabelTests(unittest.TestCase):
    """findings_by_leaf(label=...): a caller that scans each string alone after a label of its own gets the same
    findings in one scan per record (ai-gateway #2596: a second scan per string under the last key cost about 89 % of
    the masking time). The values are synthetic."""
    CARD = _luhn("4532" + "0151" + "1283" + "036")

    def shapes(self):
        return {
            "a card under a wrapper key below id": {"id": {"value": self.CARD}},
            "values below a parent key": {"notes": {"values": ["Freigabe am Montag", "Mail an " + MAIL]}},
            "records of a list": [{"phone": {"number": "Rückruf heute"}}, {"token": TOKEN}],
            "a token under a wrapper key": {"access": {"value": TOKEN}},
        }

    def test_the_premise_the_label_of_the_library_drops_a_card_that_the_last_key_keeps(self):
        obj = {"id": {"value": self.CARD}}
        self.assertEqual([], [m for leaf, m in L.findings_by_leaf(D, obj) if leaf])
        self.assertEqual(["CARD"], [m.type for m in D.findings("value: " + self.CARD, channel="tool")])

    def test_each_string_gets_what_it_gets_alone_after_the_callers_label(self):
        for name, obj in self.shapes().items():
            with self.subTest(name):
                got = sorted((leaf.path, m.type, m.start, m.end)
                             for leaf, m in L.findings_by_leaf(D, obj, label=_last_key) if leaf)
                self.assertEqual(got, _oracle(obj))
        self.assertTrue(all(_oracle(o) for o in self.shapes().values()), "the premise: each shape has a finding")

    def test_one_call_per_record_with_the_callers_labels(self):
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []
        L.findings_by_leaf(Det(), {"ok": {"value": "yes"}, "items": [{"a": "1", "b": {"c": ["2", "3"]}}]},
                           label=lambda p: _last_key(p).upper())
        self.assertEqual(calls, ["VALUE: yes", "A: 1\nC: 2\nC: 3"])

    def test_a_label_that_cannot_stand_on_a_record_line_is_scanned_alone_as_written(self):
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []
        L.findings_by_leaf(Det(), [{"a": "1", "x:y": "2", "b": "3"}], label=_last_key)
        self.assertEqual(calls, ["a: 1", "x:y: 2", "b: 3"])

    def test_a_wrong_label_argument_is_refused(self):
        with self.assertRaises(TypeError):
            L.findings_by_leaf(D, {"a": "b"}, label="value")
        with self.assertRaises(TypeError):
            L.findings_by_leaf(D, {"a": "b"}, label=lambda p: None)
        with self.assertRaises(ValueError):
            L.findings_by_leaf(D, {"a": "b"}, layout="json", label=_last_key)

    def test_without_label_nothing_changes(self):
        for obj in self.shapes().values():
            self.assertEqual(L.findings_by_leaf(D, obj), L.findings_by_leaf(D, obj, label=None))
        # and the default writes the library's labels (Gate A #198: the comparison above holds for any default)
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []
        L.findings_by_leaf(Det(), {"id": {"value": "yes"}, "items": [{"a": "1"}]}, label=None)
        self.assertEqual(calls, ["id: yes", "a: 1"])

    def test_a_label_object_that_is_false_still_gives_the_labels(self):
        # Gate A #198: a callable whose bool is False was dropped for the library's labels, with no error
        calls = []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []

        class Label:
            def __bool__(self):
                return False

            def __call__(self, path):
                return "custom"
        L.findings_by_leaf(Det(), {"a": "one"}, label=Label())
        self.assertEqual(calls, ["custom: one"])

    def test_the_label_function_is_asked_once_per_string(self):
        # Gate A #198: the segments and the scan text asked it twice, and a label that changes split them apart
        asked, calls = [], []

        class Det:
            def findings(self, text, channel, **kw):
                calls.append(text)
                return []

        def label(path):
            asked.append(path)
            return "XYZW"[len(asked) - 1]
        L.findings_by_leaf(Det(), {"a": "one", "b": "two"}, label=label)
        self.assertEqual(asked, [("a",), ("b",)])
        self.assertEqual(calls, ["X: one\nY: two"])
