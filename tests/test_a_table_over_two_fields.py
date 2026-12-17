"""Tables and labels that a record scan lost at the edge of a string (#220, #221, ai-gateway #2624).

Run: python3 -m unittest tests.test_a_table_over_two_fields -v
"""
from __future__ import annotations

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

PW = "Kp7%" + "synth" + "004711" + "!Zx"          # built at run time: no secret shape in the tree


def cell(i: int, at: int) -> str:
    return PW if i == at else f"Aa{i:05d}#bQz!x"


def export(sep: str = ",", n: int = 8, at: int = 5) -> list:
    return [sep.join(("url", "username", "password")) + "\n"] + [
        sep.join((f"https://site{i}.example.net/login", f"user{i}", cell(i, at))) + "\n" for i in range(n)]


def table(n: int = 8, at: int = 5) -> list:
    return ["| service | password |\n", "|---|---|\n"] + [f"| svc{i} | {cell(i, at)} |\n" for i in range(n)]


class Base(unittest.TestCase):
    d = Detector()

    def secrets(self, obj, key: str) -> list:
        """The strings masked as SECRET in obj[key]."""
        return [obj[key][m.start:m.end] for leaf, m in leaves.findings_by_leaf(self.d, obj)
                if leaf is not None and leaf.path == (key,) and m.type == "SECRET"]


class SplitTests(Base):
    def test_an_export_or_a_table_goes_on_in_the_next_field(self):
        # 0.9.63 found the second part of the split export, 0.9.64 did not (#220)
        for name, rows, cut in (("csv", export(), 3), ("tab", export("\t"), 3), ("semicolon", export(";"), 3),
                                ("one row first", export(), 2), ("markdown", table(), 4)):
            for lead in ("Export follows:\n\n", ""):
                for keys in (("notes", "description"), ("description", "notes")):
                    for end in ("", "\n", "\r\n\n"):
                        with self.subTest(name, lead=bool(lead), first=keys[0], end=end):
                            obj = {"title": "Issue 3.", keys[0]: (lead + "".join(rows[:cut])).rstrip("\n") + end,
                                   keys[1]: "".join(rows[cut:])}
                            got = self.secrets(obj, keys[1])
                            self.assertIn(PW, got)
                            self.assertEqual(len(got), len(rows) - cut, "each row of the second part once")

    def test_over_three_fields(self):
        rows = export()
        obj = {"a": "".join(rows[:3]), "b": "".join(rows[3:5]), "c": "".join(rows[5:])}
        self.assertEqual((len(self.secrets(obj, "b")), PW in self.secrets(obj, "c")), (2, True))

    def test_the_next_field_is_no_row_when_its_text_has_another_shape(self):
        rows = export()
        first = "".join(rows[:3])
        for text in ("We tried this, then that, and failed2day", "Bob, Anna, release208", "build,release208",
                     "one,two,three release208", "a line\nhttps://x.example.net,user,release208x"):
            with self.subTest(text):
                self.assertEqual(self.secrets({"notes": first, "description": text}, "description"), [])
        md = "".join(table()[:4])
        for text in ("see a | release208", "| a | b | release208 |", "text release208"):
            with self.subTest(text):
                self.assertEqual(self.secrets({"notes": md, "description": text}, "description"), [])

    def test_a_header_without_a_row_takes_no_row_of_the_next_field(self):
        for first, second in (("url,username,password\n", "build,job,release208\n"),
                              ("service\tpassword", "build\trelease208"),
                              ("| service | password |\n|---|---|", "| build | release208 |")):
            with self.subTest(first):
                self.assertEqual(self.secrets({"a": first, "b": second}, "b"), [])

    def test_a_field_between_the_two_parts_ends_the_table(self):
        rows = export()
        obj = {"a": "".join(rows[:3]), "state": "open", "b": "build,job,release208\n"}
        self.assertEqual(self.secrets(obj, "b"), [])

    def test_the_cost_grows_with_the_number_of_fields(self):
        def cost(n: int) -> float:
            obj = {"k0": "".join(export()[:3])}
            obj.update({f"k{i}": f"https://s{i}.example.net,u{i},Aa{i:05d}#bQz!x" for i in range(1, n)})
            t = time.process_time()
            leaves.findings_by_leaf(self.d, obj)
            return time.process_time() - t
        cost(100)
        small, large = cost(1000), cost(4000)
        self.assertLess(large, 7 * small, f"{large:.2f} s for 4000 fields, {small:.2f} s for 1000")


class FieldStartTests(Base):
    KV = ["| key | value |", "|---|---|", "| user | alice |", f"| password | {PW} |", ""]

    def test_a_key_value_table_at_a_field_start_with_each_line_end(self):
        for nl in ("\n", "\r\n", "\r"):
            for lead in ("", "\n", "The login:\n\n"):
                with self.subTest(nl=repr(nl), lead=lead):
                    self.assertEqual(self.secrets({"notes": lead + nl.join(self.KV)}, "notes"), [PW])
            with self.subTest(nl=repr(nl), plain=True):
                text = nl.join(self.KV)
                self.assertEqual([text[m.start:m.end] for m in self.d.findings(text, "tool")], [PW])

    def test_a_column_table_with_a_carriage_return_alone(self):
        text = "".join(table()).replace("\n", "\r")
        self.assertIn(PW, self.secrets({"notes": text}, "notes"))

    def test_a_password_label_in_the_text_of_a_password_field(self):
        for text in (f"password: {PW}\nuser: alice\n", f"Passwort: {PW}\r\nnext line\r\n", f"**Password:** {PW}",
                     f'"password": "{PW}"'):
            for key in ("password", "db_password"):
                with self.subTest(text[:9], key=key):
                    self.assertEqual(self.secrets({key: text, "t": "One line."}, key), [PW])

    def test_the_second_scan_runs_only_for_a_repeated_password_label(self):
        for label, value, own in (("password", "password: x", True), ("password", "user: x", False),
                                  ("notes", "password: x", False), ("", "password: x", False),
                                  ("password", "hunter", False)):
            with self.subTest(label=label, value=value):
                self.assertEqual(leaves._own_label(label, value), own)


if __name__ == "__main__":
    unittest.main()
