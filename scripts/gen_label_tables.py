#!/usr/bin/env python3
"""Write maisecrets/detection/label_tables.py: the tables that label_starts built in each process, built once here.

    python3 scripts/gen_label_tables.py          # write the module
    python3 scripts/gen_label_tables.py --check  # exit 1 when the module differs from what the patterns give

A hook process scans one text. On a text of 32 KB and more, label_starts parsed the leading literals of each regex of
the personal-data pass and grouped the characters of each alphabet by case (pairwise, with re.fullmatch): about 11 ms
of the first scan, again in each process (#129). The module holds both for the regexes of the personal-data pass and
the four literal forms of the rule loop: their literals (keyed by a hash of flags, pattern and reach) and the case
groups of each alphabet they use. A pattern or an alphabet that the module does not hold (the label rules of core,
whose patterns follow the label languages, on a text of 256 KB and more) is computed as before.
tests/test_label_tables.py runs the same check and compares each entry with the computed one."""
from __future__ import annotations

import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from maisecrets.detection import core, id_labels, label_starts, personal, phone_forms, value_checks  # noqa: E402

OUT = ROOT / "maisecrets" / "detection" / "label_tables.py"
# the exact runtimes (implementation, the whole sys.version_info, Unicode data) on which `--check` gave this same
# module: label_starts uses the tables only on these and computes them elsewhere (a patch release or a release
# candidate can change the parser of `re`). Add a runtime only after `--check` passed on it (2026-12-01: each one
# below; 3.9.25, 3.10.22, 3.12.16 and 3.13.18 are the python:*-slim images)
RUNTIMES = tuple(("cpython", version + ("final", 0), unicode) for version, unicode in (
    ((3, 9, 6), "13.0.0"), ((3, 9, 25), "13.0.0"), ((3, 10, 22), "13.0.0"), ((3, 11, 17), "14.0.0"),
    ((3, 12, 16), "15.0.0"), ((3, 13, 18), "15.1.0"), ((3, 14, 8), "16.0.0"), ((3, 15, 0), "17.0.0")))


def regexes() -> list:
    """(regex, reach, extra characters of the alphabet) of each fixed regex that label_starts serves: every
    module-level regex of the personal-data pass with leading literals, and the literal forms of the rule loop."""
    out = []
    for mod in (personal, id_labels, phone_forms):
        for _name, rx in sorted(vars(mod).items()):
            for r in rx if isinstance(rx, tuple) else (rx,):
                if hasattr(r, "finditer") and isinstance(getattr(r, "pattern", None), str) and not isinstance(r, type):
                    if label_starts.leads(r.pattern, r.flags) is not None:
                        out.append((r, 0, frozenset()))
    for r in (value_checks._LIT_NOTE[1], value_checks._LIT_TF, value_checks._LIT_SQL, value_checks._LIT_PS):
        out.append((r, 0, core._LABEL_CHARS))
    return out


def wanted() -> tuple:
    """({key: ((literal, offset), ...) or None}, {alphabet: its case groups}) as label_starts computes them."""
    leads, canon = {}, {}
    for rx, room, extra in regexes():
        found = label_starts.leads_near(rx.pattern, rx.flags, room)
        leads[label_starts.table_key(rx.pattern, rx.flags, room)] = None if found is None else tuple(found.items())
        if found is not None:
            alphabet = label_starts._ASCII | extra | {c for s in found for c in s}
            got = label_starts._canon_computed(alphabet)
            canon["".join(sorted(alphabet))] = "".join(got[c] for c in sorted(alphabet))
    return dict(sorted(leads.items())), dict(sorted(canon.items()))


def _width(s: str) -> int:
    """The columns of s: a wide character (CJK) takes two, as the line check counts them."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def _packed(items: list, indent: str) -> list:
    """The reprs of items, joined by ", " into lines of at most 116 characters (the same text on every Python)."""
    lines, cur = [], ""
    for r in map(repr, items):
        if cur and _width(indent + cur + r) + 2 > 116:
            lines.append(indent + cur + ",")
            cur = r
        else:
            cur = cur + ", " + r if cur else r
    return lines + ([indent + cur + ","] if cur else [])


def _string(s: str, indent: str) -> list:
    """A long string as parts of 40 characters in parentheses."""
    return [indent + "("] + [indent + "    " + repr(s[i:i + 40]) for i in range(0, len(s), 40)] + [indent + "),"]


def render() -> str:
    leads, canon = wanted()
    lines = ['"""The tables of label_starts, built ahead by scripts/gen_label_tables.py: do not edit (#129).',
             "", "LEADS: the literals of each fixed regex and their reach, keyed by label_starts.table_key.",
             "CANON: for each alphabet (its characters in order), the group of each character under re.IGNORECASE.",
             'tests/test_label_tables.py compares each entry with the computed one."""', "",
             "# the exact runtimes on which the generator gave this module; elsewhere the tables are computed",
             "RUNTIMES = ("] + _packed(list(RUNTIMES), "    ") + [")", "", "LEADS = {"]
    for k, v in leads.items():
        if v is None:
            lines.append(f"    {k!r}: None,")
        else:
            lines += [f"    {k!r}: ("] + _packed(list(v), "        ") + ["    ),"]
    lines += ["}", "", "CANON = {"]
    for k, v in canon.items():
        lines += ["    # an alphabet and the group of each of its characters"] + _string(k, "    ")[:-1] + \
            ["    ): ("] + [ln for ln in _string(v, "    ")[1:]]
    lines += ["}", ""]
    return "\n".join(lines)


def main(argv: list) -> int:
    text = render()
    if "--check" in argv:
        have = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if have != text:
            print(f"{OUT.relative_to(ROOT)} is stale: run scripts/gen_label_tables.py")
            return 1
        print("label tables: up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
