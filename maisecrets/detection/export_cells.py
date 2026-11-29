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


def _csv_cells(text: str, pos: int, delim: str):
    """The cells of the CSV row that starts at pos, as (start, end) of each cell's content (its quotes excluded), and
    the start of the next row. A quoted cell may hold the delimiter, a doubled quote and a line break."""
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
        if i < n and text[i] == "\r":
            i += 1
        if i < n and text[i] == "\n":
            i += 1
        return cells, i


# what a cell of a schema, a form or a masked export holds instead of a password
_NOT_A_CELL_VALUE = _words("passwords/not-a-password-cell")


def _not_a_cell_value(v: str) -> bool:
    low = v.strip().lower()
    return low in _NOT_A_CELL_VALUE or (len(set(low)) == 1 and low[0] in "*\u2022x#.")
