"""The postcode and the VAT ID of a company's address follow the company decision of the address rules, apart from
core.py, which the plugin directory reads only up to 200,000 bytes per file. core._personal_hits calls
_free_company_numbers after the address rules."""
from __future__ import annotations

import bisect

from .lazy_regex import LazyRx as _LazyRx

# between a company's address and its VAT ID: separators, the country, and a VAT label (USt-IdNr., VAT ID, UID, also
# the recipient's: Ihre, Kunden-) with at most one line break. Any other text (a second address, a name, the sender's
# label: Unsere, meine; a value, a blank line) ends the company's block
_SEP = r"[ \t,;|·\"'()]{0,6}(?:\r?\n[ \t,;|·\"'()]{0,6})?"
_VAT_GAP_RE = _LazyRx(r"(?i)" + _SEP + r"(?:(?:deutschland|germany)" + _SEP + r")?"
                         r"(?:(?:(?:ihre|your|kunden|customer|recipient|client|empfänger)[ _-]?)?"
                         r"(?:ust|vat|umsatzsteuer|uid|mwst)(?:[ ._-]?(?:id|identifikationsnummer|identification"
                         r"|nummer|number|no|nr)\.?){0,2}[\"']?[ ]?[:#=]?" + _SEP + r")?")
_COMPANY_REACH = 800
_CUSTOMER_VALUE_RE = _LazyRx(r"(?i)(?<![\w-])(?:kunde|customer)[\"']?[ \t]{0,3}[:=][ \t\"']{0,3}$")
COMPANY_NUMBER_TYPES = frozenset({"DE_PLZ", "DE_VAT_ID"})


def _free_company_numbers(text: str, found: list, taken_starts: list, taken_ends: list, company: list,
                          names: list) -> None:
    """The postcode and the VAT ID follow the company decision of the address rules. An address rule leaves an address
    as text when a word of a company or a public place stands near it; personal._company_window keeps the addresses
    whose holder is a company: a legal form (GmbH, AG, Ltd, Inc) ends the company's name right before the address.
    Its postcode (de-plz) and a German VAT ID right after it are no personal data either. Masked alone, they left
    the street of the same address in the clear, and that half mask protected nothing (field report, 2026-10-16: an
    invoice to a GmbH). Each entry of `company` is (lo, legal form, address start, address end, address rule).
    A name of a person (a personal NAME hit) in the paragraph up to 160 characters before the legal form, or between
    it and the value, keeps the value masked (tests/test_company_address_window.py); a NAME hit that ends right
    before the legal form is the company's name (Kunde: Beispiel GmbH). A sole trader has no legal form,
    so the postcode and the VAT ID of a sole trader stay masked."""
    drop = set()
    company = sorted(company, key=lambda c: c[2])
    starts = [c[2] for c in company]
    for f in found:
        if f.type not in COMPANY_NUMBER_TYPES:
            continue
        # an address rule's window and value are bounded (a line back of at most 160 characters, a value of at most
        # a few hundred), so only the addresses that start near the value can hold it: a text of many company
        # addresses stays linear. An address beyond this reach keeps its postcode masked, never the other way
        i = bisect.bisect_left(starts, f.start - _COMPANY_REACH)
        j = bisect.bisect_right(starts, f.start + 1)
        for lo, form, a, b, _ in company[i:j]:
            if f.type == "DE_PLZ":
                if not (a <= f.start and f.end <= b):
                    continue
            elif not (b <= f.start and _VAT_GAP_RE.fullmatch(text, b, f.start)):
                continue
            para = text.rfind("\n\n", max(0, form - 160), form)
            g = max(0, form - 160) if para < 0 else para
            k = bisect.bisect_left(names, (g,))
            # a name that ends right before the legal form, as the value of a customer key, is the company's own
            # (Kunde: Beispiel GmbH)
            while k < len(names) and names[k][0] < f.end and not text[names[k][1]:form].strip(" \t") \
                    and _CUSTOMER_VALUE_RE.search(text, max(0, names[k][0] - 16), names[k][0]):
                k += 1
            if not (k < len(names) and names[k][0] < f.end):
                drop.add(id(f))
            break
    if not drop:
        return
    for f in found:
        if id(f) in drop:
            i = bisect.bisect_left(taken_starts, f.start)
            del taken_starts[i], taken_ends[i]
    found[:] = [f for f in found if id(f) not in drop]
