"""The cells of a password export (core._export_hits): the kind of a header cell, the cells of a CSV row, and the
values a cell holds instead of a password. Moved out of core.py, which the release tree limits in size."""
from __future__ import annotations

from .lazy_regex import LazyRx as _LazyRx
from .wordlists import words as _words

# a header names what its cells hold by its words (camelCase, _ - . and spaces split them): the last word, or the
# last two together. A flag (is_secret, has_password) holds no value; `token` alone is often an NLP column
_HEADER_WORD_RE = _LazyRx(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_EXPORT_SECRET_WORDS = _words("passwords/export-secret-columns")
_EXPORT_SECRET_PAIRS = _words("passwords/export-secret-column-pairs")
_EXPORT_ID_WORDS = _words("passwords/export-login-columns")
_EXPORT_DELIMITERS = (",", ";", "\t")


def _header_words(cell: str) -> list:
    return [w.lower() for w in _HEADER_WORD_RE.findall(cell.strip().strip("\"'"))]


def _export_column(cell: str) -> str:
    """SECRET for a header whose cells are passwords, TOTP seeds or keys; ID for one that names an entry or its
    login; "" for any other."""
    w = _header_words(cell)
    if not w or w[0] in ("is", "has"):
        return ""
    if w[-1] in _EXPORT_SECRET_WORDS or "".join(w[-2:]) in _EXPORT_SECRET_PAIRS:
        return "SECRET"
    if w[-1] in _EXPORT_ID_WORDS or "".join(w[-2:]) in _EXPORT_ID_WORDS:
        return "ID"
    return ""


_CELL_MAX = 8192   # a quote that no quote closes within this many characters opens no cell: the cell ends its line


def _csv_cells(text: str, pos: int, delim: str, text_mode: bool = False):
    """The cells of the CSV row that starts at pos, as (start, end) of each cell's content (its quotes excluded), and
    the start of the next row. A quoted cell may hold the delimiter, a doubled quote and a line break. `text_mode`:
    CR CR LF is one line end (a CRLF file written through a text mode)."""
    cells = []
    n = len(text)
    i = pos
    while True:
        q = -1
        if i < n and text[i] == '"':
            j = i + 1
            limit = min(n, i + _CELL_MAX)
            while True:
                q = text.find('"', j, limit)
                if q < 0 or not text.startswith('""', q):
                    break
                j = q + 2
            if q >= 0 and q + 1 < n and text[q + 1] not in delim + "\r\n":
                q = -1   # no cell ends so: the quote opened no cell, and the cell ends its line
        if q >= 0:
            cells.append((i + 1, q))
            i = q + 1
        else:
            j = i
            while j < n and text[j] not in delim + "\r\n":
                j += 1
            cells.append((i, j))
            i = j
        if i < n and text[i] == delim:
            i += 1
            continue
        if text_mode and text.startswith("\r\r\n", i):
            i += 2
        elif i < n and text[i] == "\r":
            i += 1
        if i < n and text[i] == "\n":
            i += 1
        return cells, i


# what a cell of a schema, a form or a masked export holds instead of a password
_NOT_A_CELL_VALUE = _words("passwords/not-a-password-cell")


def _not_a_cell_value(v: str) -> bool:
    low = v.strip().lower()
    return low in _NOT_A_CELL_VALUE or (len(set(low)) == 1 and low[0] in "*\u2022x#.")


def three_kinds(v: str) -> bool:
    """Lower case, upper case, digits and signs: three of them at least, as `release208` or `2.0.1` does not have."""
    return sum((any(c.islower() for c in v), any(c.isupper() for c in v), any(c.isdigit() for c in v),
                any(not c.isalnum() for c in v))) >= 3


_URL_COLUMN_RE = _LazyRx(r"(?i)(?:.*[_ -])?(?:ur[il]s?|website|web ?site)|login_?ur[il]")
_URL_CELL_RE = _LazyRx(r"(?i)[a-z][a-z0-9+.-]{1,20}://\S+")


_DATE_OR_VERSION_RE = _LazyRx(r"v?\d{1,4}(?:[-./]\d{1,4}){1,3}")


def header_urls(text: str, header: list) -> list:
    """For each column of a header, whether its name says that it holds a URL."""
    return [bool(_URL_COLUMN_RE.fullmatch(text[a:b].strip())) for a, b in header]


def row_urls(text: str, row: list) -> list:
    """For each cell of a row, whether it is a URL."""
    return [bool(_URL_CELL_RE.fullmatch(text[a:b])) for a, b in row]


def goes_on(text: str, secrets: list, want: list, has_row: bool, row: list) -> bool:
    """Whether `row`, the first one of the next string of a record, can belong to a table (#220) with these secret
    columns and URLs in the columns of `want` (row_urls of its first row, or header_urls when it has none yet:
    `has_row`). No cell starts with a space, no other column names a secret (a header of its own), a URL stands exactly
    where `want` has one, and the secret cell reads as a password, or a URL speaks for the row. With no row of its own
    the header needs more: a URL, or a value of three kinds of characters. A list of the same width whose cell reads
    as a password (a tag such as release208) still counts: nothing tells it from a row."""
    if len(row) != len(want) or any(a < b and text[a] in " \t" for a, b in row):
        return False
    if any(i not in secrets and _export_column(text[a:b]) == "SECRET" for i, (a, b) in enumerate(row)):
        return False
    if row_urls(text, row) != want:
        return False
    from .personal import _password_cell
    has_url = any(want)
    for i in secrets:
        v = text[row[i][0]:row[i][1]]
        if _password_cell(v) and (has_row or has_url or three_kinds(v)):
            return True
        if has_url and len(v) >= 6 and not any(c.isspace() for c in v) and not _DATE_OR_VERSION_RE.fullmatch(v):
            return True
    return False
