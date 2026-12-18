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

    def test_an_indented_export_goes_on_in_the_next_field(self):
        # the rows of the second part carry the spaces of the header: 0.9.65 read them as no row (#228)
        for pad in ("  ", "    ", "\t"):
            with self.subTest(pad=repr(pad)):
                rows = [pad + r for r in export()]
                obj = {"title": "Issue 3.", "notes": "".join(rows[:3]).rstrip("\n"), "description": "".join(rows[3:])}
                got = self.secrets(obj, "description")
                self.assertIn(PW, got)
                self.assertEqual(len(got), len(rows) - 3, "each row of the second part once")

    def test_spaces_before_the_next_field_alone_make_no_row(self):
        # a header with no spaces before it goes on only with rows that have none (#228)
        rows = export()
        obj = {"title": "Issue 3.", "notes": "".join(rows[:3]).rstrip("\n"),
               "description": "".join("    " + r for r in rows[3:])}
        self.assertEqual(self.secrets(obj, "description"), [])

    def test_an_indent_must_match_the_header_exactly(self):
        # Gate A of #228: the indent comes from the header's own line, not from the text before it (the label of a
        # field, a quote of the first cell), and the check of a row and its reading start at the same place
        tab, pw2 = "\t", "Wq8%" + "other55!Lm"     # the second field's own value: _spread copies a shared one
        for name, first, second in (
                ("tsv, an empty first column goes on", "name\tusername\tpassword\nfoo\talice\t" + PW,
                 tab + "bob" + tab + pw2),
                ("quoted header behind spaces", '  "username","password"\n  "alice","' + PW + '"',
                 '  "bob","' + pw2 + '"'),
                ("quoted header behind a tab", '\t"username","password"\n\t"alice","' + PW + '"',
                 '\t"bob","' + pw2 + '"'),
                ("a quoted first cell with a comma", "  username,password\n  alice," + PW,
                 '  "Roe, Ann",' + pw2)):
            with self.subTest(name):
                obj = {"title": "Issue 3.", "notes": first, "description": second}
                self.assertIn(pw2, self.secrets(obj, "description"))
        for head, row in (("  ", "    "), ("    ", "  "), (tab, "  "), ("  ", tab), (tab, tab + tab)):
            with self.subTest(head=repr(head), row=repr(row)):     # an indented header takes a row of another indent
                obj = {"title": "Issue 3.", "notes": head + "username,password\n" + head + "alice," + PW,
                       "description": row + "bob," + pw2}
                self.assertIn(pw2, self.secrets(obj, "description"))
        for pad in (" ", "  ", tab):     # a header with no indent takes no indented row
            with self.subTest(pad=repr(pad)):
                obj = {"title": "Issue 3.", "notes": "username,password\nalice," + PW,
                       "description": pad + "bob," + pw2}
                self.assertEqual(self.secrets(obj, "description"), [])
        obj = {"title": "Issue 3.", "notes": "username,password\nalice," + PW, "description": "bob," + pw2}
        self.assertIn(pw2, self.secrets(obj, "description"), "the control: with no indent it goes on")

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

    def test_a_header_without_a_row_takes_no_weak_row_of_the_next_field(self):
        for first, second in (("url,username,password\n", "build,job,release208\n"),
                              ("title,username,password\n", "build,job,release208\n"),
                              ("title,username,password\n", "2.0.1,2.0.2,2.0.3\n"),
                              ("service\tpassword", "build\trelease208")):
            with self.subTest(first):
                self.assertEqual(self.secrets({"a": first, "b": second}, "b"), [])

    def test_a_header_alone_goes_on_with_a_clear_password(self):
        # 0.9.63 found these
        for sep in (",", ";", "\t", " | "):
            for head, row in ((("title", "username", "password"), ("shop", "alice", PW)),
                              (("url", "username", "password"), ("https://a.example.net", "alice", "longword" * 2))):
                if sep in " | \t" and "longword" in row[2]:
                    continue        # bars and tabs take a cell only when it has a letter and a digit
                with self.subTest(sep=sep, url=head[0]):
                    self.assertEqual(self.secrets({"a": sep.join(head), "b": sep.join(row)}, "b"), [row[2]])

    def test_a_table_of_its_own_in_the_next_field_is_read_by_its_own_header(self):
        # Gate B of #220: its header was taken for a row, and the columns of the first table were read
        def rows(*cells, sep):
            return "\n".join(sep.join(c) for c in cells)
        for sep in (",", ";", "\t", " | "):
            first = rows(("url", "username", "password"), ("https://a.example.net", "u1", "Aa1#bQz!x"), sep=sep)
            second = rows(("title", "password", "username"), ("db", PW, "root1"), ("web", "Bb2#bQz!y", "admin1"),
                          sep=sep)
            with self.subTest(sep=sep):
                self.assertEqual(self.secrets({"a": first, "b": second}, "b"), [PW, "Bb2#bQz!y"])
        spaced = "url,username,password\nhttps://b.example.net,u2,correct horse battery 3"
        first = "url,username,password\nhttps://a.example.net,u1,Aa1#bQz!x"
        self.assertEqual(self.secrets({"a": first, "b": spaced}, "b"), ["correct horse battery 3"])
        md = "| service | password |\n|---|---|\n| a | Aa1#bQz!x |"
        other = f"| password | service |\n|---|---|\n| {PW} | svc1a |"
        self.assertEqual(self.secrets({"a": md, "b": other}, "b"), [PW])

    def test_a_harmless_list_of_the_same_width_is_no_row(self):
        for head in ("url,username,password\nhttps://a.example.net,u1,Aa1#bQz!x",
                     "title,username,password\nshop,u1,Aa1#bQz!x"):
            for text in ("bug,ui,backend", "https://maps.example.net/@53.5,9.9,12z", "2026-01-01,2026-02-01,2026-03-01",
                         "1.2.3,1.2.4,1.3.0", "f(a,b,c)", "date,build,status\n2026-01-01,77,passed"):
                with self.subTest(head[:5], text=text):
                    self.assertEqual(self.secrets({"a": head, "b": text}, "b"), [])
        for text in ("backend,urgent", "color:red;margin:0"):
            self.assertEqual(self.secrets({"a": "username,password\nu1,Aa1#bQz!x", "b": text}, "b"), [])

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


class ContinuationTests(Base):
    """codex review of #220: what the first row of the next string may look like."""
    OWN = "title,username,password\nshop,u1,Aa1#bQz!x"
    WITH_URL = "url,username,password\nhttps://a.example.net,u1,Aa1#bQz!x"

    def test_a_row_that_fits_does_not_take_the_place_of_the_next_header(self):
        # the first row of b fits the table of a (two times by its shape), and the header after it stands in b too
        for sep in (",", "\t", " | "):
            first = self.OWN.replace(",", sep)
            second = "\n".join(sep.join(c) for c in (("db", "u2", "Cc3#bQz!z"), ("title", "password", "username"),
                                                     ("web", PW, "root1x")))
            with self.subTest(sep=sep):
                self.assertIn(PW, self.secrets({"a": first, "b": second}, "b"))

    def test_a_bar_or_tab_row_that_fits_does_not_take_the_place_of_the_next_header(self):
        for sep in ("\t", " | "):
            first = "| " + self.OWN.replace(",", sep).replace("\n", " |\n| ") + " |" if sep == " | " else \
                self.OWN.replace(",", sep)
            rows = (("db", "u2", "Cc3#bQz!z"), ("title", "password", "username"), ("web", PW, "root1x"))
            second = "\n".join(("| " + sep.join(c) + " |") if sep == " | " else sep.join(c) for c in rows)
            with self.subTest(sep=sep):
                self.assertIn(PW, self.secrets({"a": first, "b": second}, "b"))

    def test_a_header_with_another_secret_column_is_no_row(self):
        for sep in (",", "\t", " | "):
            head = ("title", "password", "version" + "2")
            second = "\n".join(sep.join(c) for c in (head, ("db", PW, "backend7")))
            with self.subTest(sep=sep):
                self.assertEqual(self.secrets({"a": self.OWN.replace(",", sep), "b": second}, "b"), [PW])

    def test_an_empty_cell_is_no_leading_space(self):
        for sep in (",", ";", "\t"):
            for row in (("https://b.example.net", "", "longlongword"), ("https://b.example.net", "u2", "longlongword")):
                with self.subTest(sep=sep, row=row):
                    self.assertEqual(self.secrets({"a": self.WITH_URL.replace(",", sep), "b": sep.join(row)}, "b"),
                                     ["longlongword"])

    def test_a_date_or_a_version_beside_a_url_is_no_password(self):
        for cell in ("2026-03-01", "1.20.13", "v2.10.4"):
            with self.subTest(cell):
                self.assertEqual(self.secrets({"a": self.WITH_URL, "b": "https://b.example.net,u2," + cell}, "b"), [])

    def test_a_later_row_keeps_the_rule_of_its_own_table(self):
        got = self.secrets({"a": self.OWN, "b": "db,u2," + PW + "\nweb,u3,my words here"}, "b")
        self.assertEqual(got, [PW, "my words here"])

    def test_only_the_string_right_after_the_table_goes_on(self):
        row = "db,u2," + PW
        self.assertEqual(self.secrets({"a": self.OWN, "b": row}, "b"), [PW])
        self.assertEqual(self.secrets({"a": self.OWN, "state": "done", "b": row}, "b"), [])

    def test_a_row_end_of_cr_cr_lf_in_an_lf_export_ends_the_table_as_before(self):
        t = self.OWN + "\r\r\ntitle,password,username\ndb," + PW + ",root1"
        self.assertEqual([t[m.start:m.end] for m in self.d.findings(t, "tool")], ["Aa1#bQz!x", PW])

    def test_the_cost_grows_in_line_with_the_input(self):
        shapes = {
            "spaces after a bar table": lambda n: "service | password\r" + " " * n * 4,
            "many secret columns": lambda n: {"a": "title" + ",password" * n + "\n", "b": "x" + ",x" * n},
            "a long URL before many fields": lambda n: {
                "a": self.WITH_URL.replace("example.net", "example.net/" + "a" * 20 * n),
                **{f"k{i}": "https://b.example.net,u2,Bb2#bQz!y" for i in range(n // 4)}},
        }

        def cost(o) -> float:
            began = time.process_time()
            self.d.findings(o, "tool") if isinstance(o, str) else leaves.findings_by_leaf(self.d, o)
            return time.process_time() - began
        for name, make in shapes.items():
            with self.subTest(name):
                cost(make(100))
                small, large = min(cost(make(2000)) for _ in range(3)), min(cost(make(8000)) for _ in range(3))
                self.assertLess(large, 9 * small + 0.05)       # 4 in line, 16 in square


class LineEndTests(Base):
    def test_no_line_end_hides_a_table(self):
        # Gate B of #221: CR CR LF (a CRLF file through a text mode) and LF CR lost each table for a while
        bars = "".join(table()).replace("| ", "", 1)
        for name, text in (("markdown", "".join(table())), ("bars", bars), ("tab", "".join(export("\t"))),
                           ("csv", "".join(export()))):
            for nl in ("\n", "\r\n", "\r", "\r\r\n", "\n\r"):
                if nl == "\n\r" and name == "csv":
                    continue                        # the export rule takes CR after LF for a cell, as before
                with self.subTest(name, nl=repr(nl)):
                    t = text.replace("\n", nl)
                    self.assertIn(PW, [t[m.start:m.end] for m in self.d.findings(t, "tool")])

    def test_a_progress_line_inside_a_table_keeps_the_rows_after_it(self):
        t = "service | password\nsvc0 | Aa1#bQz!x\n50%\rsvc1 | Bb2#bQz!y\nsvc2 | " + PW + "\n"
        self.assertIn(PW, [t[m.start:m.end] for m in self.d.findings(t, "tool")])


    def test_a_run_of_carriage_returns_costs_time_in_line_with_its_length(self):
        # an open run in the line-end pattern took 49 s for 200000 of them
        text = "| a | b |\n|---|---|\n" + "\r" * 100000
        began = time.process_time()
        self.d.findings(text, "tool")
        self.assertLess(time.process_time() - began, 3)


class DeadlineTests(Base):
    def test_a_string_with_two_more_scans_is_read_only_after_both(self):
        # Gate B of #221: a cut part and the scan alone both held the string, and the first one counted for both
        class Leaf:
            pass
        a, b = Leaf(), Leaf()
        extra = [("", [(a, 0), (b, 0)], [0]), ("", [(a, 0)], [0])]
        self.assertEqual(leaves._without([a, b], extra, [a, b]), [b])
        self.assertEqual(leaves._without([a, b], extra, [a, b, a]), [a, b])
        self.assertEqual(leaves._without([a, b], [], ()), [a, b])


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
