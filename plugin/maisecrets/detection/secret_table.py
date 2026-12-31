"""The values under a secret column of a table whose cells a bar or a tab separates, for personal.py (moved here:
personal.py is at the size limit of the release tree)."""
from __future__ import annotations

import bisect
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
# LF, CRLF, CR alone (old Mac tools), LF CR, and CR CR LF (a CRLF file written through a text mode); no other line end
# of Unicode. Bounded: an open run was quadratic in a text of carriage returns
_LINE_END_RE = _LazyRx(r"\r{0,3}\n(?:\r(?!\n))?|\r")
_MD_SEP_LOOSE_RE = _LazyRx(r"[ \t]*(?:\|[ \t]*)?(?::?-+:?[ \t]*\|[ \t]*)+(?::?-+:?[ \t]*)?")
_IDENTIFIER_RE = _LazyRx(r"[A-Z][A-Z0-9_]*")
# a tab pair holds a password only with a sign of one: a time stamp, an algorithm (sha256, AES-256-GCM), host:port,
# min=12,max=64 and a color have none (Gate B of #222)
_PAIR_SIGN_RE = _LazyRx(r"[!@$%^&*()+?~<>\[\]{}|;'\"\\]|(?<=.)#")


# `secret<TAB>value`: one name and one value on a line, with no header (#222)
_TAB_PAIR_RE = _LazyRx(r" {0,8}([A-Za-z][\w.-]{0,40}(?: [\w.-]{1,30}){0,3}) {0,8}\t([^\t\r\n]{4,200})")
# the type of a column in the listing of a database table or a schema: `password<TAB>varchar(255)`
_COLUMN_TYPE_RE = _LazyRx(r"(?i)[a-z]+(?: [a-z]+)?\d{0,3}(?: ?\(\d{1,5}(?:, ?\d{1,5})?\))(?:\[\])?(?: (?:not )?null)?"
                          r"|(?:u?int|float|varchar|nvarchar|string|bytes|utf|utf8mb|latin|char|decimal|numeric|bigint"
                          r"|serial|timestamp|text|blob|real|double|uuid|bit)\d{0,3}(?:\[\])?")


def _pair_hits(text: str) -> list:
    """The value of each tab pair or Markdown bar pair whose name is a password, a secret or a token. A value must
    read as a password: a count, a word and the type of a column do not."""
    from .personal import _md_column
    out = []
    lines, starts = _table_lines(text, _LINE_END_RE) if "\t" in text or "|" in text else ((), ())

    def bar_row(k: int) -> bool:
        return 0 <= k < len(lines) and lines[k].lstrip(" ").startswith("|")
    for k, (line, at) in enumerate(zip(lines, starts)):
        m = _TAB_PAIR_RE.fullmatch(line) if "\t" in line else None
        if m is None:
            if bar_row(k) and not bar_row(k - 1) and not bar_row(k + 1):
                out += _bar_pair(line, at)   # a row alone: never a row of a table, with or without its header
            continue
        v = m[2].strip()
        if v and _secret_column(_md_column(m[1])) == "password" and _cell_ok(v, "password") \
                and not _COLUMN_TYPE_RE.fullmatch(v) and _PAIR_SIGN_RE.search(v):
            a = at + m.start(2) + m[2].index(v)
            out.append((a, a + len(v), "secret-under-password-column", "SECRET"))
    return out


def _bar_pair(line: str, at: int) -> list:
    """`| Password | value |` (#239): a Markdown row of two cells, a name and its value, alone on its lines (the
    caller sees to that: a row of a table of types or fields is no pair) and with no header. The closing bar may be
    missing and a bar in the value escaped. Bold, italics or backticks around the name or the value are formatting
    when they open and close it alike; a mark on one side only is part of the value, as in a tab pair. The value needs
    what a tab pair needs, or, with no sign, lower and upper case and a digit with no run of three letters of one case
    (Release2025, OAuth2Token)."""
    from .personal import _md_cells, _md_column
    cells = _md_cells(line)
    if len(cells) != 2 or len(line) > 400:
        return []
    name = _unwrap(line, *cells[0])
    if _secret_column(_md_column(line[name[0]:name[1]])) != "password":
        return []
    a, b = _unwrap(line, *cells[1])
    v = line[a:b]
    plain = v.replace("\\|", "")   # an escaped bar is part of the value: it is masked with it
    if not 4 <= len(plain) <= 200 or not _cell_ok(plain, "password") or _COLUMN_TYPE_RE.fullmatch(plain):
        return []
    if not _PAIR_SIGN_RE.search(plain) and not (any(c.islower() for c in plain) and any(c.isupper() for c in plain)
                                                 and any(c.isdigit() for c in plain)
                                                 and not _ONE_CASE_RUN_RE.fullmatch(plain)
                                                 and not _ALGORITHM_RE.fullmatch(plain)):
        return []
    return [(at + a, at + b, "secret-under-password-column", "SECRET")]


# with no sign, a run of three letters of one case reads as a word of a name or a type (Release2025, OAuth2Token,
# UInt8Array, Ubuntu22.04, UUIDv4): a random password of letters and digits changes case more often
_ONE_CASE_RUN_RE = _LazyRx(r".*(?:[a-z]{3}|[A-Z]{3}).*")
# with no sign, the name of a hash, cipher or checksum is no password (Sha256, Ed25519, Aes256, Blake2b, #277)
_ALGORITHM_RE = _LazyRx(r"(?i)(?:sha|aes|ed|rsa|ecdsa|blake|argon|scrypt|bcrypt|md|crc|xxh)\d+(?:id|[bcdis])?\d*")


def _unwrap(line: str, a: int, b: int) -> tuple:
    """(start, end) of a cell's text without its spaces and without a pair of `**`, `__`, `*`, `_` or backticks that
    opens and closes it alike."""
    while a < b and line[a] in " \t":
        a += 1
    while b > a and line[b - 1] in " \t":
        b -= 1
    for mark in ("**", "__", "`", "*", "_"):
        n = len(mark)
        if b - a > 2 * n and line.startswith(mark, a) and line.endswith(mark, a, b):
            return a + n, b - n
    return a, b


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


def _table_lines(text: str, rx=None, cut: bool = True) -> tuple:
    """The lines of a text and the start of each, with one more start at the end: cut at each line feed, or at the
    line ends of `rx`. With `cut` a line also ends where a field starts inside it: a table that starts a field starts
    its line (#208). One cursor over the sorted starts: a scan of every start per line was quadratic (#208)."""
    from .text_index import line_starts_inside
    lines, pos, at, k = [], [], 0, 0
    inside = line_starts_inside(text) if cut else []
    if rx is None:
        ends = []
        e = text.find("\n")
        while e >= 0:
            ends.append((e, e + 1))
            e = text.find("\n", e + 1)
    else:
        ends = [m.span() for m in rx.finditer(text)]
    for end, nxt in ends + [(len(text), len(text) + 1)]:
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


def _both_readings(text: str, read, cut_first: bool) -> list:
    """The findings of `read` over the lines of a text, and those of the same text with every kind of line end and
    each field start as a line start. The second reading only adds: what the plain one finds stays (Gate B of #221)."""
    from .text_index import line_starts_inside
    out = read(*_table_lines(text, None, cut_first))
    if "\r" in text or (not cut_first and line_starts_inside(text)):
        seen = set(out)
        out += [h for h in read(*_table_lines(text, _LINE_END_RE)) if h not in seen]
    return out


def secret_table_hits(text: str) -> list:
    """The values under a secret column of a table whose cells a bar or a tab separates. The header row is column names
    only; each row has the header's number of cells, and an empty line or another shape ends the table."""
    out = _both_readings(text, lambda lines, pos: _secret_tables(text, lines, pos), True)
    seen = set(out)
    return out + [h for h in _pair_hits(text) if h not in seen]


def _secret_tables(text: str, lines: list, pos: list) -> list:
    from .personal import _CSV_ROWS, _md_column
    from .export_cells import _LOOK_AHEAD, Budget, three_kinds
    from .text_index import at_field_end, next_value, table_end
    out = []
    budget = Budget(text)       # for the rows past the field of their header

    def row_hits(li: int) -> "list | None":
        """The hits of line `li` as a row of the table, or None when it is none."""
        line = lines[li]
        cells = _row_cells(line, sep) if line.strip() and sep in line else []
        if len(cells) != len(head):
            return None
        hits = []
        for (a, b), kind in zip(cells, kinds):
            v = line[a:b].strip().strip("*`")
            if kind and v and _cell_ok(v, kind):
                s0 = pos[li] + a + line[a:b].index(v)
                hits.append((s0, s0 + len(v), "secret-under-password-column", "SECRET"))
        return hits

    def _own_header(k: int) -> bool:
        """Line `k` names a secret column where this table has none: a header of its own."""
        cells = _row_cells(lines[k], sep)
        return any(not kind and _secret_column(_md_column(lines[k][a:b].strip().strip("*`").strip()))
                   for (a, b), kind in zip(cells, kinds))

    li = 0
    while li < len(lines) - 1:
        hdr = lines[li]
        sep = "|" if "|" in hdr else "\t" if "\t" in hdr else ""
        at = pos[li]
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
        limit = table_end(text, at)   # the rows end with the field of the header (Gate A of #208)
        while li < len(lines) and rows < _CSV_ROWS and pos[li] < limit:
            hits = row_hits(li)
            if hits is None:
                break
            out += hits
            li += 1
            rows += 1
        # the table may go on in the next string of the record (#220): those rows only add findings, and the search for
        # the next header goes on where this field ends. A header without a row needs a clear password there
        k = li
        shape = (sep, tuple(kinds))
        while k < len(lines) and (pos[k] >= limit or at_field_end(text, pos[k], limit)):
            at = next_value(text, at)
            k = bisect.bisect_left(pos, at, k)
            if at >= len(text) or k >= len(lines) or not _goes_on(lines, k, hdr, sep):
                break
            limit = table_end(text, at)
            shown = False       # one of the first rows there reads as a row with a password
            for j in range(k, min(k + _LOOK_AHEAD, len(lines))):
                found = row_hits(j) if pos[j] < limit and budget.left > 0 else None
                budget.spend(len(lines[j]))
                if found is None or (j == k and _own_header(k) and not any(
                        three_kinds(text[s:e]) for s, e, _k, _t in found)):
                    break
                shown = bool(found) and (rows > 0 or any(three_kinds(text[s:e]) for s, e, _k, _t in found))
                if shown:
                    break
            if not shown:
                break
            rows = rows or 1
            while k < len(lines) and pos[k] < limit and not budget.read_before(k, shape):
                hits = row_hits(k)
                budget.spend(len(lines[k]))
                if hits is None:
                    break
                out += hits
                k += 1
    return out


def _goes_on(lines: list, k: int, hdr: str, sep: str) -> bool:
    """Line `k`, the first one of the next string, can be a row of the table of `hdr`: no header of its own (a
    separator row below it), and a bar at its start when the header has one (prose with a bar is no row)."""
    if sep != "|":
        return True
    if k + 1 < len(lines) and _MD_SEP_LOOSE_RE.fullmatch(lines[k + 1]):
        return False
    return lines[k].lstrip().startswith("|") or not hdr.lstrip().startswith("|")


def _cell_ok(v: str, kind: str) -> bool:
    from .personal import _password_cell
    return _pin_cell(v) if kind == "pin" else _password_cell(v) and not _IDENTIFIER_RE.fullmatch(v)


def md_table_hits(text: str) -> list:
    """The personal data and the passwords of the Markdown tables of a text, by their column or field names."""
    return _both_readings(text, lambda lines, pos: _md_tables(text, lines, pos), False)


def _md_tables(text: str, lines: list, pos: list) -> list:
    from .personal import _CSV_ROWS, _STRONG_COLS, _WEAK_COLS, _grid_hits, _md_cells, _md_column, _password_column
    out = []
    li = 0
    while li < len(lines) - 2:
        hdr = lines[li]
        if "|" not in hdr or len(hdr) > 2000 or len(lines[li + 1]) > 2000 \
                or not _MD_SEP_RE.fullmatch(lines[li + 1]):
            li += 1
            continue
        names = [_md_column(hdr[a:b]) for a, b in _md_cells(hdr)]
        hdr_line = li
        li += 2
        rows: list = []
        while li < len(lines) and len(rows) < _CSV_ROWS and "|" in lines[li] and lines[li].strip():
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
