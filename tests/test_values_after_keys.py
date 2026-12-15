"""#45: a password and an id number after a key in structured data (Privy, the Benchmark V3 sample): a JSON field, an
SQL comparison, an HTML table row and an XML element. The values are built at run time, so the tree holds no shape of
a real one."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import _isolate  # noqa: E402,F401

from maisecrets.detection import core, key_values  # noqa: E402

PW = "Qx7" + "m"          # four characters with a digit, as Privy writes them
ID = "k" + "4817"


def kinds(text: str) -> list:
    return [(m.kind, text[m.start:m.end]) for m in core.scan(text, channel="tool")]


class PasswordAfterAKeyTests(unittest.TestCase):
    def test_each_form_and_each_password_key(self):
        for text in (f"<tr><th>key_store_password</th><td>{PW}</td></tr>",
                     f'<root><key__store__password type="str">{PW}</key__store__password></root>',
                     f'{{"keypassword": "{PW}", "api-version": "2"}}',
                     f"WHEN \"keypassword\"<>'{PW}' THEN 'less'",
                     f"<tr><th>current-password</th><td>{PW}</td></tr>"):
            with self.subTest(text=text):
                self.assertIn(("password-after-key", PW), kinds(text))
        # key=value: an older rule takes it first, and the value is masked all the same
        self.assertIn(PW, [v for _, v in kinds(f"db_pwd={PW}\n")])

    def test_a_state_a_reference_a_rule_and_a_hash_stay_text(self):
        for text in ('{"password": "required"}', '{"password": "${DB_PASSWORD}"}', '{"password_policy": "min8"}',
                     '{"passwordHash": "x7Fq2"}', '{"reset_password": "/reset/4kq"}', '{"password": "abcdef"}',
                     '<tr><th>password</th><td>***</td></tr>', '{"show_password": "false"}',
                     '{"password": "1234"}', '{"password": "4711"}', '{"password": "hidden"}',
                     '{"password": "/tmp/pw1"}', '{"password": "%PW1%"}', '{"password": "{pw1}"}',
                     '{"password": "x://y1"}'):
            with self.subTest(text=text):
                self.assertNotIn("password-after-key", [k for k, _ in kinds(text)])

    def test_a_password_in_the_element_of_a_thing_is_a_password(self):
        # the parent filter is for ids: <profile> and <service> hold passwords too (Gate A)
        for parent in ("profile", "service", "application"):
            with self.subTest(parent=parent):
                text = f"<{parent}><key_store_password>{PW}9</key_store_password></{parent}>"
                self.assertIn(("password-after-key", PW + "9"), kinds(text))

    def test_a_literal_joined_into_an_expression_stays_text(self):
        for text in (f'key_store_password = "{PW}#q" + suffix', f"key_store_password = '{PW}#q' || :tail"):
            with self.subTest(text=text):
                self.assertNotIn("password-after-key", [k for k, _ in kinds(text)])

    def test_the_prompt_channel_is_unchanged(self):
        text = f"<tr><th>key_store_password</th><td>{PW}</td></tr>"
        self.assertNotIn("password-after-key", [m.kind for m in core.scan(text, channel="prompt")])


class IdNumberAfterAKeyTests(unittest.TestCase):
    def test_each_form_and_each_id_key(self):
        for text in (f'<driver-license type="str">{ID}</driver-license>',
                     f"<tr><th>driver&#x27;s-license</th><td>{ID}</td></tr>",
                     f'{{"driver_license": "{ID}", "contact-email": "x"}}',
                     f"WHEN \"national-identity\"='{ID}' OR",
                     f"<tr><th>identity_document_number</th><td>{ID}</td></tr>",
                     f'<national__identity type="str">{ID}</national__identity>',
                     f'{{"passport-number": "{ID}"}}',
                     f'<taxpayeridentificationnumber type="str">{ID}</taxpayeridentificationnumber>'):
            with self.subTest(text=text):
                self.assertIn(("id-number-after-label", ID), kinds(text))

    def test_a_date_a_specimen_a_word_and_a_thing_stay_text(self):
        for text in ('{"driver_license": "true"}', '{"passport": "0000"}', '{"passport": "' + "12-03-" + '2024"}',
                     f"<product><passport>{ID}</passport></product>", '{"tax_id": "none"}', '{"passport": "2024"}'):
            with self.subTest(text=text):
                self.assertNotIn("id-number-after-label", [k for k, _ in kinds(text)])


class BusinessNumberTests(unittest.TestCase):
    """A document or id number of an invoice, an order or a journal is no person's id (Gate A); in a record that
    names a person it is."""

    def test_an_invoice_an_order_and_a_journal_stay_text(self):
        for text in ("<Invoice><DocumentNumber>INV-2024-0042</DocumentNumber></Invoice>",
                     '{"documentNumber": "GJ-10023"}', "<tr><th>ID Number</th><td>ORD-1234-55</td></tr>",
                     "<identityDocument>ID-PROC-0042</identityDocument>"):
            with self.subTest(text=text):
                self.assertNotIn("id-number-after-label", [k for k, _ in kinds(text)])

    def test_an_invoice_with_a_customer_name_and_an_address_stays_text(self):
        # a word of a person near the key is no evidence (Gate A, round 2)
        for text in ('{"customerName": "ACME GmbH", "billToAddressLine1": "x", "documentNumber": "INV-2024-0042"}',
                     "<Invoice><Name>ACME</Name><DocumentNumber>INV-2024-0042</DocumentNumber></Invoice>",
                     '{"hostname": "web1", "username": "ci", "idNumber": "ORD-1234-55"}'):
            with self.subTest(text=text):
                self.assertNotIn("id-number-after-label", [k for k, _ in kinds(text)])

    def test_in_a_persons_element_or_next_to_a_persons_document_type_the_generic_key_is_an_id(self):
        for text in (f"<person><documentNumber>{ID}</documentNumber></person>",
                     f"<passenger><idNumber>{ID}</idNumber></passenger>",
                     f'{{"documentType": "passport", "documentNumber": "{ID}"}}',
                     f'{{"documentNumber": "{ID}", "document_type": "ID card"}}'):
            with self.subTest(text=text):
                self.assertIn(("id-number-after-label", ID), kinds(text))


class StreetAfterAKeyTests(unittest.TestCase):
    # Cloakroom 1.4.0 rules.py:134-138 reads the street line under these keys; 0.9.10 did not
    def test_a_street_line_under_a_street_key(self):
        for text in ('{"street": "12 Branston Lane"}', '{"address_line1": "19 Elm Grove"}',
                     "address_line_1: 19 Elm Grove",
                     '{"addressLine1": "58 Orchard Terrace"}', '{"billing_street": "42 Mill Lane"}',
                     '{"street": "Hauptstraße 5"}', '{"address1": "19 Elm Grove"}',
                     '{"shipping_street": "19 Elm Grove"}',
                     '{"order": {"shipping_address": {"address1": "150 Elgin Street"}}}',
                     # #198: a floor and the real city Springfield are no placeholder or business record; 742
                     # Evergreen Terrace stays the placeholder address
                     '{"street": "12 Branston Lane", "address_line2": "2nd floor", "city": "Leeds"}',
                     '{"street": "58 Orchard Terrace", "city": "Springfield", "state": "IL"}'):
            with self.subTest(text=text):
                self.assertIn("address-after-key", [k for k, _v in kinds(text)])

    def test_a_contact_with_a_company_keeps_its_home_street(self):
        # Gate B round 3: a Microsoft Graph contact; companyName hid the street of homeAddress, which base masked
        from maisecrets.detection import Detector, leaves
        obj = {"givenName": "Jane", "surname": "Roe", "companyName": "Contoso",
               "homeAddress": {"street": "12 Branston Lane", "city": "Leeds", "postalCode": "LS1 4AP"}}
        got = [m.type for leaf, m in leaves.findings_by_leaf(Detector(), obj)
               if leaf and leaf.path == ("homeAddress", "street")]
        self.assertEqual(got, ["ADDRESS"])

    def test_a_word_in_another_field_of_a_record_keeps_the_street(self):
        # #198, Gate B: in a record scan a business or placeholder word in a note or in code counted for the street of
        # a person; another field now counts only by its key or with a placeholder as its whole value
        from maisecrets.detection import Detector, leaves
        det = Detector()

        def street(obj):
            return [m.type for leaf, m in leaves.findings_by_leaf(det, obj) if leaf and leaf.path == ("street",)]
        found = [{"note": "parcel tested and sealed"}, {"comment": "left a testimonial"}, {"note": "Bank"},
                 {"code": "def test_x(self):\n    pass"}, {"path": "tests/test_x.py"}, {"note": "University"},
                 {"line2": "Suite 4"},
                 # Gate B round 2: a place key with a neutral value, a department, a person's employer or office, and
                 # an ordinary word that a placeholder pattern matched as a whole value
                 {"location": "Berlin"}, {"org": "Engineering"}, {"site": "EU"}, {"office": "Remote"},
                 {"employer": "Globex"}, {"source": "Testimonial"}, {"stage": "Testing"}, {"plan": "Sample"},
                 {"status": "test"}, {"first_name": "Jane", "last_name": "Roe", "location": "Berlin"},
                 # Gate B round 3: a camelCase company key in a person's contact, a merchant of a purchase, a place word
                 # as a surname, a real place name as a whole value, a sign more than 300 characters away; and a shop
                 # name without a legal form, masked on purpose (a surname reads the same)
                 {"companyName": "Contoso"}, {"merchant": "Berlin"}, {"merchantName": "Contoso"},
                 {"name": "Jane Park"}, {"display_name": "Dr. Jane Park"}, {"name": "Holger Bank"},
                 {"note": "Nowhere"}, {"name": "Downtown Store"}]
        text = [{"company": "Branston Ltd"}, {"venue": "Hotel Adlon"}, {"city": "Anytown"},
                {"company_name": "Acme Inc."}, {"city": "Musterstadt"},
                # Gate B round 2: a business record whose name, category or type says so (a CRM organization, a
                # Shopify location, a Google Places result)
                {"name": "Acme Inc", "domain": "acme.example"}, {"merchant": "Branston Ltd"},
                {"name": "Acme GmbH", "type": "organization"}, {"name": "Joe's Diner", "category": "restaurant"},
                {"category": "Bank"}, {"display_name": "Acme Corp"}, {"location": "Hotel Adlon"}]
        for extra in found + text:
            for obj in ({"street": "12 Branston Lane", **extra}, {**extra, "street": "12 Branston Lane"}):
                with self.subTest(obj=obj):
                    want = ["ADDRESS"] if extra in found else []
                    self.assertEqual(street(obj), want)
        # a field whose key and sign stand more than 300 characters before the street
        self.assertEqual(street({"category": "Bank " + "x" * 400, "street": "12 Branston Lane"}), ["ADDRESS"])
        # Gate B round 4: a legal form the rule before #198 did not know ends a person's name (Roe SE); a sign after the
        # end of the window counts no more than one cut by it (Banking read as Bank, SEYMOUR as SE)
        for name in ("Roe SE", "Max Co.", "ROE SE"):
            with self.subTest(name=name):
                self.assertEqual(street({"name": name, "street": "12 Branston Lane", "city": "Leeds"}), ["ADDRESS"])
        for pad in range(180, 320):
            for value in ("Banking", "x" * 40 + " Bank"):
                obj = {"street": "12 Branston Lane", "category": " " * pad + value}
                with self.subTest(pad=pad, value=value):
                    sign_at = len("street: 12 Branston Lane\ncategory: ") + pad + value.index("Bank") + 4
                    want = [] if value.endswith("Bank") and sign_at <= len("street: ") + 16 + 300 else ["ADDRESS"]
                    self.assertEqual(street(obj), want)

    def test_no_street_line_or_a_business_record_stays_text(self):
        for text in ('{"street": "main"}', '{"street": "Elm Grove"}', "street: 100 users online",
                     '{"street_name": "Elm Grove"}', '{"company": "Acme Inc", "street": "42 Mill Lane"}',
                     '{"warehouse": "north", "street": "42 Mill Lane"}', '{"line1": "42 Mill Lane"}',
                     '{"street": "see 12 Branston Lane"}', '{"street": "Musterstraße 123", "city": "Musterstadt"}',
                     '{"address_line1": "123 Main St", "city": "Anytown"}', '{"street": "1600 Amphitheatre Parkway"}',
                     '{"venue": {"street": "747 Howard Street"}}', 'address1: "100 Main Street Suite 400"',
                     '{"billing_street": "123 Test Street"}'):
            with self.subTest(text=text):
                self.assertNotIn("address-after-key", [k for k, _v in kinds(text)])


class KeyFoldingTests(unittest.TestCase):
    def test_a_key_without_case_separators_and_apostrophes(self):
        for key in ("driver&#x27;s-license", "Driver's License", "driver&apos;s_license", "DRIVING-LICENCE"):
            with self.subTest(key=key):
                self.assertIn(key_values.fold(key), ("driverslicense", "drivinglicense"))
        self.assertTrue(key_values.password_key("key__store__password"))
        self.assertFalse(key_values.password_key("password_policy"))
        self.assertFalse(key_values.password_key("password_hash"))


if __name__ == "__main__":
    unittest.main()
