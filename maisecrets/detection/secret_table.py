"""The values under a secret column of a table whose cells a bar or a tab separates, for personal.py (moved here:
personal.py is at the size limit of the release tree)."""
from __future__ import annotations

import re

from .lazy_regex import LazyRx as _LazyRx

# a header that names a secret besides a password (_password_column): a secret, a token, a passcode, a PIN. The
# columns of a table separated by bars or tabs, with or without the separator row of Markdown (field case, 2026-11-08:
# | Account | Passwort | with a password on each row; `Account | Password` and tab tables stayed in the clear)
_SECRET_COL_RE = _LazyRx(r"(?:(?!(?:hash|hashed|encrypted|enc|crypt|crypted|salted|salt|is|has)_)[a-z0-9]{1,16}_){0,2}"
                         r"(?:secret|token|passcode|kenncode|zugangscode)")
_PIN_COL_RE = _LazyRx(r"(?:[a-z0-9]{1,16}_)?pin(?:_?code|_?nummer|_?number)?")
_TABLE_HEAD_RE = _LazyRx(r"[^\W\d_][\w.-]{0,30}(?: [\w.-]{1,30}){0,3}")
_MD_SEP_RE = _LazyRx(r"[ \t]*(?:\|[ \t]*)?:?-{3,}:?(?:[ \t]*\|[ \t]*:?-{3,}:?)*[ \t]*(?:\|[ \t]*)?")
_LINE_END_RE = _LazyRx(r"\r\n|\n|\r")
_MD_SEP_LOOSE_RE = _LazyRx(r"[ \t]*\|?(?:[ \t]*:?-+:?[ \t]*\|)+(?:[ \t]*:?-+:?[ \t]*)?")
_IDENTIFIER_RE = _LazyRx(r"[A-Z][A-Z0-9_]*")


def _secret_column(name: str) -> str:
    """"password" for a column of passwords, secrets or tokens, "pin" for one of PINs, "" for any other."""
    from .personal import _fold, _password_column
    folded = _fold(re.sub(r"_{2,}", "_", name))
    if _password_column(name) or _SECRET_COL_RE.fullmatch(folded):
        return "password"
    return "pin" if _PIN_COL_RE.fullmatch(folded) else ""


def _pin_cell(v: str) -> bool:
    """4 to 8 digits, no placeholder (0000, 1234) and no year."""
    from .personal import _placeholder_digits
    return v.isascii() and v.isdigit() and 4 <= len(v) <= 8 and not _placeholder_digits(v) \
        and not (len(v) == 4 and v[:2] in ("19", "20"))


def _row_cells(line: str, sep: str) -> list:
    if sep == "|":
        from .personal import _md_cells
        return _md_cells(line)
    out, a = [], 0
    for part in line.split("\t"):
        out.append((a, a + len(part)))
        a += len(part) + 1
    return out


def _table_lines(text: str) -> tuple:
    """The lines of a text without their ends (LF, CRLF, or CR alone: old Mac tools, #221) and the start of each, with
    one more start at the end. A line is also cut where a field starts inside it: a table that starts a field starts its
    line (#208). One cursor over the sorted starts (a scan of every start per line was quadratic, Gate A of #208)."""
    from .text_index import line_starts_inside
    lines, pos, at, k = [], [], 0, 0
    inside = line_starts_inside(text)
    ends = [(m.start(), m.end()) for m in _LINE_END_RE.finditer(text)] + [(len(text), len(text) + 1)]
    for end, nxt in ends:
        a = at
        while k < len(inside) and inside[k] < end:
            if inside[k] > a:
                lines.append(text[a:inside[k]])
                pos.append(a)
                a = inside[k]
            k += 1
        lines.append(text[a:end])
        pos.append(a)
        at = nxt
    return lines, pos + [at]


class _Rows:
    """Walks the rows of one table: they end with the field of the header, and go on in the next field only after a row
    of their own (#208, #220)."""

    def __init__(self, text: str, lines: list, pos: list, header: int):
        from .text_index import table_end
        self._text, self._lines, self._pos, self._at = text, lines, pos, pos[header]
        self._end = table_end(text, self._at)

    def line(self, li: int, rows: int) -> int:
        """The line to read at `li` after `rows` rows, or -1 at the end of the table."""
        from .text_index import next_value, table_end
        last = len(self._pos) - 1
        blank = li
        while blank < last and self._pos[blank] < self._end and not self._lines[blank].strip():
            blank += 1
        if blank < last and self._pos[blank] >= self._end:      # line breaks at the end of the field
            li = blank
        if li < last and self._pos[li] >= self._end:
            self._at = next_value(self._text, self._at)
            if not rows or self._at >= len(self._text):
                return -1
            self._end = table_end(self._text, self._at)
            while li < last and self._pos[li] < self._at:      # the label before the string
                li += 1
            # prose with a bar is no row: there a row of bars starts with one, or the cells stand between tabs
            if li < last and not self._lines[li].lstrip(" ").startswith("|") and "\t" not in self._lines[li]:
                return -1
        return li if li < last else -1


def secret_table_hits(text: str) -> list:
    """The values under a secret column of a table whose cells a bar or a tab separates. The header row is column names
    only; each row has the header's number of cells, and an empty line or another shape ends the table."""
    from .personal import _CSV_ROWS, _md_column, _password_cell
    out = []
    lines, pos = _table_lines(text)
    li = 0
    while li < len(lines) - 1:
        hdr = lines[li]
        sep = "|" if "|" in hdr else "\t" if "\t" in hdr else ""
        hdr_line = li
        li += 1
        if not sep or len(hdr) > 2000:
            continue
        head = [hdr[a:b].strip().strip("*`").strip() for a, b in _row_cells(hdr, sep)]
        kinds = [_secret_column(_md_column(h)) for h in head]
        if len(head) < 2 or not any(kinds) or not all(_TABLE_HEAD_RE.fullmatch(h) for h in head):
            continue
        if sep == "|" and _MD_SEP_LOOSE_RE.fullmatch(lines[li]):
            li += 1
        rows = 0
        walk = _Rows(text, lines, pos, hdr_line)
        while rows < _CSV_ROWS:
            nxt = walk.line(li, rows)
            if nxt < 0:
                break
            li, line = nxt, lines[nxt]
            cells = _row_cells(line, sep) if line.strip() and sep in line else []
            if len(cells) != len(head):
                break
            for (a, b), kind in zip(cells, kinds):
                v = line[a:b].strip().strip("*`")
                if kind and v and (_pin_cell(v) if kind == "pin" else
                                   _password_cell(v) and not _IDENTIFIER_RE.fullmatch(v)):
                    s0 = pos[li] + a + line[a:b].index(v)
                    out.append((s0, s0 + len(v), "secret-under-password-column", "SECRET"))
            li += 1
            rows += 1
    return out


def md_table_hits(text: str) -> list:
    """The personal data and the passwords of the Markdown tables of a text, by their column or field names."""
    from .personal import _CSV_ROWS, _STRONG_COLS, _WEAK_COLS, _grid_hits, _md_cells, _md_column, _password_column
    out = []
    lines, pos = _table_lines(text)
    li = 0
    while li < len(lines) - 2:
        hdr = lines[li]
        if "|" not in hdr or len(hdr) > 2000 or len(lines[li + 1]) > 2000 \
                or not _MD_SEP_RE.fullmatch(lines[li + 1]):
            li += 1
            continue
        names = [_md_column(hdr[a:b]) for a, b in _md_cells(hdr)]
        hdr_line = li
        walk = _Rows(text, lines, pos, hdr_line)
        li += 2
        rows: list = []
        while len(rows) < _CSV_ROWS:
            nxt = walk.line(li, len(rows))
            if nxt < 0 or "|" not in lines[nxt] or not lines[nxt].strip():
                break
            li = nxt
            rows.append([(pos[li] + a, pos[li] + b) for a, b in _md_cells(lines[li])])
            li += 1
        # a date alone names no person in a table of releases (| Name | Birthday | Version |): a name or an id
        out += _grid_hits(text, names, rows, "md-table-personal-column", strip="*`")
        # a table of fields and values (| Passenger Name | … |, one field per row) is one record: the first cell of
        # each row is the field name, the second its value, judged by the same policy (the header row may be a field)
        if len(names) == 2:
            head = [(pos[hdr_line] + a, pos[hdr_line] + b) for a, b in _md_cells(hdr)]
            kv = [r for r in [head] + rows if len(r) == 2]
            fields = [_md_column(text[r[0][0]:r[0][1]].strip("*` ")) for r in kv]
            if sum(f in _STRONG_COLS or f in _WEAK_COLS for f in fields) >= 2 or any(map(_password_column, fields)):
                out += _grid_hits(text, fields, [[r[1] for r in kv]], "md-table-personal-column", strip="*`")
    return out
