"""An export whose header starts with spaces, and a name and its value with a tab between (#222, ai-gateway #2624).

Run: python3 -m unittest tests.test_an_indented_export_and_a_tab_pair -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets.detection import Detector, leaves  # noqa: E402

PW = "Kp7%" + "synth" + "004711" + "!Zx"          # built at run time: no secret shape in the tree


class Base(unittest.TestCase):
    d = Detector()

    def found(self, text: str) -> list:
        return [text[m.start:m.end] for m in self.d.findings(text, "tool") if m.type == "SECRET"]



class CopyTests(Base):
    """A header in colour or in entities is read in the normalised copy; its rows that only add (behind spaces, or in
    CR CR LF) must reach the result from there too (#228: no test failed when the copy dropped them)."""

    def test_rows_of_a_coloured_or_encoded_header_that_only_add_are_found(self):
        bold, off = "\x1b[1m", "\x1b[0m"
        for name, text in (
                ("colour, behind spaces", "Export:\n\n" + bold + "    url,username,password" + off +
                 "\n    https://a.example.net,alice," + PW + "\n"),
                ("colour, CR CR LF", bold + "url,username,password" + off + "\r\r\nhttps://a.example.net,alice," +
                 PW + "\r\r\n"),
                ("entities, behind spaces", "Export:\n\n    url&#44;username&#44;password\n"
                 "    https://a.example.net&#44;alice&#44;" + PW + "\n")):
            with self.subTest(name):
                self.assertIn(PW, self.found(text))


class IndentedHeaderTests(Base):
    def test_an_export_behind_spaces_is_found(self):
        for pad in ("  ", "    ", " " * 12, "\t", "\t\t", "  \t"):    # a tab too (#228)
            for sep in (",", ";", "\t")[:3 - ("\t" in pad)]:   # a tab before a tab table is an empty column
                for cols in (("url", "username", "password"), ("username", "password")):
                    row = ("https://a.example.net", "alice", PW)[-len(cols):]
                    with self.subTest(pad=len(pad), sep=sep, cols=len(cols)):
                        self.assertEqual(self.found(f"Export:\n\n{pad}{sep.join(cols)}\n{pad}{sep.join(row)}\n"), [PW])

    def test_a_tab_before_a_tsv_header_is_an_empty_column(self):
        # Gate A of #228: in a tab-separated table a leading tab is a column; the header has three cells, the row two
        self.assertEqual(self.found("\tusername\tpassword\nalice\t" + "version" + "2026\n"), [])

    def test_a_quoted_first_cell_with_a_comma_behind_spaces_is_one_cell(self):
        for row_pad in ("  ", "    ", "\t"):      # the header's indent, a deeper one, a tab (Gate B of #228)
            with self.subTest(row_pad=repr(row_pad)):
                self.assertIn(PW, self.found('Export:\n\n  username,password\n' + row_pad + '"Roe, Ann",' + PW + "\n"))

    def test_a_quoted_header_behind_spaces_is_found(self):
        text = '  "url","username","password"\n  "https://a.example.net","alice","' + PW + '"\n'
        self.assertEqual(self.found(text), [PW])

    def test_indented_code_is_no_export(self):
        for text in ("def f(\n    name, password, email\n):\n    alice7, bob77x9, carol8\n",
                     "func f() {\n\tuser,password := a, b\n\treturn\n}\n",
                     "\tuser, password, host\n\troot1, " + "Xy7k" + "q2m9" + ", db3.example.net\n",
                     "    user, password, host\n    root1, secret2x, db3host\n",
                     # a value that reads as a password: the space after each comma, not the value, marks code
                     "    user, password, host\n    root1, " + "Xy7k" + "q2m9" + ", db3.example.net\n",
                     "  name, password, email\n  root1, " + "Tr0ub" + "4dor3x" + ", db3.example.net\n"):
            with self.subTest(text[:20]):
                self.assertEqual(self.found(text), [])

    def test_an_indented_header_takes_no_part_of_a_password_another_rule_found(self):
        a, b = "hunter" + "2abc", "letmein" + "99"
        text = "  user_name,password\npassword: " + a + "," + b
        self.assertEqual(self.found(text), [a + "," + b])

    def test_a_real_header_after_an_indented_one_is_read(self):
        pw = "correct" + "horse"
        self.assertEqual(self.found("  user_name,password\nuser_name,password\nalice," + pw), [pw])


class TabPairTests(Base):
    def test_a_value_after_a_secret_name_and_a_tab_is_found(self):
        for name in ("secret", "Password", "api_token", "db_password", "  secret"):
            with self.subTest(name):
                self.assertEqual(self.found(f"{name}\t{PW}\nother\tvalue\n"), [PW])
        rec = {"note": f"secret\t{PW}\nother\tvalue"}
        self.assertEqual([m.type for leaf, m in leaves.findings_by_leaf(self.d, rec) if leaf], ["SECRET"])

    def test_a_listing_is_no_secret(self):
        for value in ("varchar(255)", "character varying(60)", "char(60) not null", "numeric(10,2)", "text", "1234567",
                      "Opaque", "true", "string", "2026-12-01", "<redacted>", "********", "varchar2", "uint32",
                      "int128", "String64", "utf8mb4", "int[]", "2026-11-20T08:12:44Z", "sha256", "argon2id",
                      "SHA-256", "AES-256-GCM", "HMAC-SHA256", "OAuth2", "TLSv1.2", "Ed25519", "base64",
                      "localhost:5432", "min=12,max=64", "min:12", "0xDEADBEEF", "a-z0-9"):
            with self.subTest(value):
                self.assertEqual(self.found(f"username\tcolumn\npassword\t{value}\ntoken\t{value}\n"), [])

    def test_three_cells_are_no_pair(self):
        self.assertEqual(self.found("token\tusage77x\tcount9\n"), [])


if __name__ == "__main__":
    unittest.main()
