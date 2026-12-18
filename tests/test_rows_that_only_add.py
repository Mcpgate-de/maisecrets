"""The rows of a table in the next string, and after CR CR LF, only add findings (Gate B of #220 and #221).

Run: python3 -m unittest tests.test_rows_that_only_add -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

FIRST = "Aa1" + "#bQz!x"
A, B = "Xy7%" + "synth", "Kq47" + "!zzW"
P, Q = "Kp7%" + "synth" + "0047!Zx", "Bb2" + "#bQz!y"
OWN = "title,username,password\nshop,u1," + FIRST
WITH_URL = "url,username,password\nhttps://a.example.net,u1," + FIRST


class Base(unittest.TestCase):
    d = Detector()

    def secrets(self, obj, key: str) -> list:
        return [obj[key][m.start:m.end] for leaf, m in leaves.findings_by_leaf(self.d, obj)
                if leaf is not None and leaf.path == (key,) and m.type == "SECRET"]


class UnionTests(Base):
    def test_a_row_takes_no_part_of_a_password_that_another_rule_found(self):
        for sep in (",", ";"):
            table = ("username,password\nu1," + FIRST).replace(",", sep)
            for first in (table, table.split("\n")[0]):
                for key in ("password", "api_key", "client_secret", "db_password"):
                    with self.subTest(sep=sep, key=key, rows=first.count("\n")):
                        self.assertEqual(self.secrets({"notes": first, key: A + sep + B}, key), [A + sep + B])

    def test_the_same_deeper_in_the_string(self):
        second = "u2," + Q + "\npassword: " + A + "," + B
        got = self.secrets({"notes": "username,password\nu1," + FIRST, "b": second}, "b")
        self.assertIn(A + "," + B, got)

    def test_the_same_after_cr_cr_lf(self):
        t = "username,password\r\r\npassword: " + A + "," + B
        self.assertIn(A + "," + B, [t[m.start:m.end] for m in self.d.findings(t, "tool")])

    def test_a_row_inside_a_finding_leaves_it_as_it_is(self):
        from maisecrets.detection.core import Match
        from maisecrets.detection.export_cells import add_rows
        t = "0123456789"
        found = [Match("label", "SECRET", t[0:8], 0, 8)]
        add_rows(t, [Match("row", "SECRET", t[2:5], 2, 5)], found)
        self.assertEqual([(f.kind, f.start, f.end) for f in found], [("label", 0, 8)])

    def test_a_value_of_another_type_that_crosses_the_cell_keeps_its_type(self):
        from maisecrets.detection.core import Match
        from maisecrets.detection.export_cells import add_rows
        t = "0123456789abcdefghij"
        found = [Match("email", "EMAIL", t[5:15], 5, 15)]
        add_rows(t, [Match("row", "SECRET", t[10:20], 10, 20)], found)
        self.assertEqual([(f.type, f.start, f.end) for f in found], [("EMAIL", 5, 15)])

    def test_a_row_over_values_of_another_type_leaves_them_their_type(self):
        obj = {"a": "title,username,password\nshop,u1," + FIRST,
               "b": "contacts,u,al.one@mailbox.org b.two@mailbox.org\nshop,u," + Q}
        got = [(m.type, obj["b"][m.start:m.end]) for leaf, m in leaves.findings_by_leaf(self.d, obj)
               if leaf and leaf.path == ("b",)]
        self.assertEqual([t for t, _v in got], ["EMAIL", "EMAIL", "SECRET"])

    def test_a_password_part_beside_an_address_is_masked_with_it(self):
        # #228 item 2: a row that only adds and holds a rest beside a value of another type (Kq7( before an address)
        # masks the cell whole; the rest went out in the clear before. A cell of addresses alone keeps their type
        mail, clear, own = "bob" + "@corp-mail.net", "Zr4" + "%tWq9!ab", "Wq8%" + "other55!Lm"
        cell = "Kq7(" + mail
        text = ("url,username,password\r\r\nhttps://b.example.net,carol," + clear + "\r\r\nhttps://a.example.net,alice,"
                + cell + "\r\r\n")
        at = text.index(cell)
        self.assertEqual([(m.type, text[m.start:m.end]) for m in self.d.findings(text, "tool")
                          if m.start < at + len(cell) and at < m.end], [("SECRET", cell)])
        obj = {"a": "url,username,password\nhttps://b.example.net,carol," + clear,
               "b": "https://c.example.net,dan," + own + "\nhttps://a.example.net,alice," + cell}
        at = obj["b"].index(cell)
        got = [(m.type, obj["b"][m.start:m.end]) for leaf, m in leaves.findings_by_leaf(self.d, obj)
               if leaf and leaf.path == ("b",) and m.start < at + len(cell) and at < m.end]
        self.assertEqual(got, [("SECRET", cell)])
        # a rest after the address, and a rest between two addresses
        for cell in (mail + "#Zq9", "Kq7(" + mail + "#" + "eve" + "@corp-mail.net"):
            text = ("url,username,password\r\r\nhttps://b.example.net,carol," + clear
                    + "\r\r\nhttps://a.example.net,alice," + cell + "\r\r\n")
            at = text.index(cell)
            self.assertEqual([(m.type, text[m.start:m.end]) for m in self.d.findings(text, "tool")
                              if m.start < at + len(cell) and at < m.end], [("SECRET", cell)], cell)
        # behind spaces: a cell that reads as a password is masked whole too
        text = "    url,username,password\n    https://a.example.net,alice,\"" + mail + "!Kq7\"\n"
        at = text.index(mail)
        self.assertEqual([(m.type, text[m.start:m.end]) for m in self.d.findings(text, "tool")
                          if m.start < at + len(mail) and at < m.end], [("SECRET", mail + "!Kq7")])

    def test_an_allowed_value_in_a_row_stays(self):
        from unittest import mock
        from maisecrets.detection import core
        obj = {"a": OWN, "b": "db,u2," + Q + "\nweb,u3," + P}
        with mock.patch.object(core, "allow_list", return_value=(frozenset({Q}), frozenset())):
            self.assertEqual(self.secrets(obj, "b"), [P])

    def test_a_row_that_cuts_a_finding_takes_its_place_with_both(self):
        from maisecrets.detection.core import Match
        from maisecrets.detection.export_cells import add_rows
        t = "0123456789abcdef"

        def m(a, b, kind="x"):
            return Match(kind, "SECRET", t[a:b], a, b)
        found = [m(0, 4), m(6, 9), m(12, 14)]
        add_rows(t, [m(3, 7), m(12, 13), m(10, 11)], found)
        self.assertEqual([(f.start, f.end, f.value) for f in found],
                         [(0, 9, t[0:9]), (10, 11, t[10:11]), (12, 14, t[12:14])])


class FirstRowTests(Base):
    def test_any_of_the_first_rows_shows_the_table(self):
        later = "\nweb,u3," + P
        for first in ("db,u2,", "db,u2,correct" + "horse", "db,u2,48201957", 'db,u2,"my ' + Q + '"',
                      "password,u2," + Q):
            with self.subTest(first):
                self.assertIn(P, self.secrets({"a": OWN, "b": first + later}, "b"))

    def test_a_title_named_password_is_no_header(self):
        self.assertEqual(self.secrets({"a": OWN, "b": "password,u2," + Q}, "b"), [Q])
        self.assertEqual(self.secrets({"a": OWN.replace(",", " | "), "b": "password | u2 | " + Q}, "b"), [Q])

    def test_a_url_cell_may_be_empty_or_a_host(self):
        for first in (",u2," + Q, "b.example.net,u2," + Q, "b.example.net/login,u2," + Q):
            with self.subTest(first):
                self.assertEqual(self.secrets({"a": WITH_URL, "b": first}, "b"), [Q])
        bare = WITH_URL.replace("https://a.example.net", "")
        self.assertEqual(self.secrets({"a": bare, "b": "https://b.example.net,u2," + Q}, "b"), [Q])

    def test_a_url_column_with_other_text_is_no_row(self):
        self.assertEqual(self.secrets({"a": WITH_URL, "b": "two words,u2,release208"}, "b"), [])
        self.assertEqual(self.secrets({"a": OWN, "b": "db,https://b.example.net,release208"}, "b"), [])

    def test_a_url_column_whose_own_rows_hold_names_takes_names_in_the_next_string(self):
        own = "url,username,password\nrouter,u1," + FIRST
        self.assertEqual(self.secrets({"a": own, "b": "switch,u2," + Q}, "b"), [Q])
        self.assertEqual(self.secrets({"a": WITH_URL, "b": "switch,u2," + Q}, "b"), [])

    def test_a_table_with_a_space_after_the_comma(self):
        self.assertEqual(self.secrets({"a": OWN.replace(",", ", "), "b": "db, u2, " + Q}, "b"), [Q])
        self.assertEqual(self.secrets({"a": OWN, "b": "well, then, release208"}, "b"), [])

    def test_a_bar_row_with_an_empty_password_first(self):
        table = "| service | password |\n|---|---|\n| a | " + FIRST + " |"
        self.assertIn(P, self.secrets({"a": table, "b": "| b |  |\n| c | " + P + " |\n| d | 7391ab!X |"}, "b"))

    def test_a_row_far_below_shows_nothing(self):
        for sep in (",", " | "):
            rows = [("x", "y", "one two three")] * 25 + [("web", "u3", "release208")]
            second = "\n".join(sep.join(r) for r in rows)
            with self.subTest(sep):
                self.assertEqual(self.secrets({"a": OWN.replace(",", sep), "b": second}, "b"), [])


class LineEndTests(Base):
    def test_a_tab_pair_with_each_line_end(self):
        for end in ("\n", "\r\n", "\n\r", "\r\r\n", "\r"):
            t = "notes" + end + "password\t" + Q + end + "done"
            with self.subTest(end=end):
                self.assertEqual([t[m.start:m.end] for m in self.d.findings(t, "tool")], [Q])


    def test_a_bar_table_with_each_line_end(self):
        for end in ("\n", "\r\n", "\n\r", "\r\r\n"):
            t = end.join(["| site | password |", "|---|---|", "| a | " + Q + " |", "| b | " + P + " |"]) + end
            with self.subTest(end=end):
                self.assertEqual(sorted(t[m.start:m.end] for m in self.d.findings(t, "tool")), sorted([Q, P]))

    def test_a_bar_table_with_a_separator_under_its_first_row_is_a_table_of_its_own(self):
        a = "| site | password |\n|---|---|\n| a | " + FIRST + " |"
        self.assertEqual(self.secrets({"a": a, "b": "| name | note |\n|---|---|\n| x | " + Q + " |"}, "b"), [])


class CostTests(Base):
    def test_every_row_after_cr_cr_lf_is_read(self):
        rows = "".join("https://s.example.net,u," + P + "\r\r\n" for _ in range(12000))
        self.assertEqual(len(self.d.findings("url,username,password\r\r\n" + rows, "tool")), 12000)

    def test_long_rows_before_many_headers_cost_in_line(self):
        pad = "lorem ipsum " * 600
        shapes = {
            "export": lambda n: {f"k{i}": f"https://a.example.net,u,{P},{pad}\nurl,username,password,notes"
                                 for i in range(n)},
            "export, each header another": lambda n: {f"k{i}": f"a{i},u,{P},{pad}\ntitle{i},username,password,notes"
                                                      for i in range(n)},
            "bars": lambda n: {f"k{i}": f"s | {P} | {pad}\nservice | password | notes" for i in range(n)}}
        for name, make in shapes.items():
            with self.subTest(name):
                self.assertLess(self.read(make(80)), 2.6 * self.read(make(40)))

    def read(self, obj) -> int:
        """The characters that the rules read for rows past the field of their header."""
        from unittest import mock
        from maisecrets.detection import export_cells
        spent: list = []
        real = export_cells.Budget.spend

        def spend(self, n):
            spent.append(n)
            return real(self, n)
        with mock.patch.object(export_cells.Budget, "spend", spend):
            leaves.findings_by_leaf(self.d, obj)
        self.assertGreater(sum(spent), 0)
        return sum(spent)

    def test_a_row_is_read_once_for_each_shape_of_a_table(self):
        pad = "lorem ipsum " * 600
        for name, make in (("export", lambda i: f"https://a.example.net,u,{P},{pad}\nurl,username,password,notes"),
                           ("bars", lambda i: f"s | {P} | {pad}\nservice | password | notes")):
            obj = {f"k{i}": make(i) for i in range(30)}
            with self.subTest(name):
                self.assertLess(self.read(obj), 4 * sum(map(len, obj.values())))     # 8 times without it

    def test_no_row_is_added_when_the_budget_is_spent(self):
        from unittest import mock
        from maisecrets.detection import export_cells
        real = export_cells.Budget.__init__

        def small(self, text):
            real(self, text)
            self.left = 300
        for table in (WITH_URL, "| site | password |\n|---|---|\n| a | " + FIRST + " |"):
            # each row its own value: a value found once is masked wherever it stands
            rows = "\n".join((f"https://b{i}.example.net,u{i},{Q}{i:02d}" if "," in table else f"| b{i} | {Q}{i:02d} |")
                              for i in range(40))
            with self.subTest(table[:4]), mock.patch.object(export_cells.Budget, "__init__", small):
                got = self.secrets({"a": table, "b": rows}, "b")
                self.assertTrue(0 < len(got) < 20, len(got))

    def test_nothing_is_read_past_the_budget(self):
        from maisecrets.detection import export_cells
        b = export_cells.Budget("")
        self.assertFalse(b.read_before(5, ("x",)))
        self.assertTrue(b.read_before(5, ("x",)))
        self.assertFalse(b.read_before(5, ("y",)))
        b.spend(100_000)
        self.assertTrue(b.read_before(6, ("x",)))



class TermKindTests(unittest.TestCase):
    """A row that only adds keeps the kind of a term of the person (C26) on the same span, so the store keeps the
    entity id and the placeholder is never resolved; a row that holds more than a term keeps its own kind, as
    core._claim does (#19): the store keeps the value whole (#228, item 3)."""

    TEXT = "https://a.example.net,alice," + "Tr0ub4" + "dorXq!9\n"

    def _after(self, ttype: str, s: int, e: int) -> list:
        from maisecrets.detection import Match
        from maisecrets.detection.export_cells import add_rows
        t = self.TEXT
        a, b = t.index("Tr0"), len(t) - 1
        found = [Match("term:e1", ttype, t[s:e], s, e)]
        add_rows(t, [Match("export", "SECRET", t[a:b], a, b)], found)
        return [(m.kind, m.type, m.start, m.end) for m in found]

    def test_a_term_on_the_same_span_keeps_its_kind_and_its_type(self):
        a, b = self.TEXT.index("Tr0"), len(self.TEXT) - 1
        for ttype in ("SECRET", "NAME"):
            with self.subTest(ttype):
                self.assertEqual(self._after(ttype, a, b), [("term:e1", ttype, a, b)])

    def test_a_row_that_holds_more_than_a_secret_term_keeps_the_value_whole(self):
        a, b = self.TEXT.index("Tr0"), len(self.TEXT) - 1
        self.assertEqual(self._after("SECRET", a, a + 6), [("export", "SECRET", a, b)])


class KeyLineUnderAHeaderTests(unittest.TestCase):
    """`user_name,password` and then `password: X,Y`: the key rule takes X and the export row takes Y, and both are
    masked (#228, MEDIUM-3 of the 0.9.64 review said only Y; measured on 0.9.64 and 0.9.65: both)."""

    def test_both_values_of_a_key_line_under_an_export_header_are_masked(self):
        x, y = "Kq7" + "#vLm2!pz", "Zr4" + "%tWq9!ab"
        d = Detector()
        for name, text in (("comma", "user_name,password\npassword: " + x + "," + y + "\n"),
                           ("space", "user_name,password\npassword: " + x + ", " + y + "\n"),
                           ("after a row", "user_name,password\nbob,Aa1#bbbbQ!z\npassword: " + x + "," + y + "\n")):
            with self.subTest(name):
                got = [text[m.start:m.end] for m in d.findings(text, "tool")]
                self.assertTrue(any(x in g for g in got), got)
                self.assertTrue(any(y in g for g in got), got)

if __name__ == "__main__":
    unittest.main()
