"""A password export (core._export_hits): its rows, the kind of a header cell, the cells of a CSV row, and the
values a cell holds instead of a password. Moved out of core.py, which the release tree limits in size."""
from __future__ import annotations

import bisect

from .lazy_regex import LazyRx as _LazyRx
from .wordlists import words as _words

# SQL around a two-column header in the read with odd line ends as LF only: `SELECT` on the line before it and a clause
# word with a space after it on the line after it (#275)
_SQL_BEFORE_RE = _LazyRx(r"(?i)\bselect[ \t]*\n\Z")
_SQL_AFTER_RE = _LazyRx(r"(?i)[ \t]*(?:from|where|into|join)[ \t]+\w")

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


def export_hits(text: str, low: str, path: str, extra: list, sql: bool = False) -> list:
    """The values in the password, TOTP and secret columns of a password export: a table whose header row names a
    secret column and an entry column (url, username, name, title, ...), or a secret column alone when the file name
    is an export's (passwords.csv, bitwarden_export.csv, ...). No rule finds a bare password in a cell: an export read
    whole put every password in front of the model. The rows that only add findings (#220, #221) go to `extra`: they
    take no span from another rule (add_rows)."""
    from .core import (EXPORT_RULE, Match, _EXPORT_HINT_RE, _EXPORT_NAME_RE, _HEADER_CELL_RE, _HEADER_LINE_RE, _NAME_RE,
                       _WHITESPACE_RE, _outside_placeholders)
    if not _EXPORT_HINT_RE.search(low):
        return []
    by_name = bool(path) and _EXPORT_NAME_RE.search(path) is not None
    out = []
    pos = 0
    n = len(text)
    from .text_index import at_field_end, line_starts_inside, next_value, previous_value, table_end
    from .personal import _password_cell
    rows = Rows(text)
    inside = line_starts_inside(text)   # a field that starts inside a line starts a line too (#208)
    while pos < n:
        end = text.find("\n", pos)
        end = n if end < 0 else end
        k = bisect.bisect_right(inside, pos)
        cut = k < len(inside) and inside[k] < end
        if cut:
            end = inside[k]
        line = text[pos:end].lower()   # not low: a lowered text can be longer than the original (Turkish I)
        header = None
        if _EXPORT_HINT_RE.search(line) and _HEADER_LINE_RE.match(line):
            best = None
            for delim in _EXPORT_DELIMITERS:
                if delim not in line:
                    continue
                # an export quoted in a message or a list (#222); a tab too, but not before a tab table: a column
                indent = len(line) - len(line.lstrip(" " if delim == "\t" else " \t"))
                cells, nxt = _csv_cells(text, pos + indent, delim)
                if indent and any(text[a:a + 1] == " " for a, _b in cells):
                    continue   # `    name, password, email`: the arguments of indented code
                if len(cells) < 2 or not all(_HEADER_CELL_RE.fullmatch(text[a:b]) and (
                        text[a - 1:a] == '"' or " " not in text[a:b].strip()) for a, b in cells):
                    continue   # each cell a column name, of several words only when quoted: code, SQL, prose and
                    # a test table are no header
                if len(cells) == 2 and not by_name and not all(_NAME_RE.fullmatch(text[a:b]) for a, b in cells):
                    continue   # two columns: names without a space (user_name,password), never `user, password`
                if sql and len(cells) == 2 and not by_name and _SQL_BEFORE_RE.search(text, max(0, pos - 16), pos) \
                        and _SQL_AFTER_RE.match(text, nxt):
                    continue   # `SELECT username,password FROM users,accounts` over lines: a projection (#275)
                kinds = [_export_column(text[a:b]) for a, b in cells]
                if "SECRET" in kinds and ("ID" in kinds or by_name) and (best is None or len(cells) > len(best[1])):
                    best = (delim, cells, kinds, nxt, indent)
            header = best
        if header is None:
            pos = end if cut else end + 1
            continue
        line_at = pos
        delim, cells, kinds, pos, indented = header
        secret_cols = [i for i, k in enumerate(kinds) if k == "SECRET"]
        width = len(cells)
        weak = width == 2 and not by_name
        at = cells[0][0]
        limit = table_end(text, at)   # the rows end with the field of the header (Gate A of #208)
        # `resume`: where the search for the next header goes on when the rows are extra findings only
        resume = -1
        table = rows.table(cells, secret_cols, delim, text[line_at:line_at + indented])
        text_mode = text.startswith("\r\n", pos) and text.startswith("\r\r\n", pos - 1)

        def secrets_of(row: list, dest: list) -> None:
            """The values of the secret cells of `row` into `dest`."""
            for i in secret_cols:
                if i < len(row):
                    a, b = row[i]
                    while a < b and text[a] in " \t":
                        a += 1
                    while b > a and text[b - 1] in " \t":
                        b -= 1
                    if b <= a or _not_a_cell_value(text[a:b]) or (weak and _WHITESPACE_RE.search(text, a, b)):
                        continue   # a two-column table is a weaker sign: a cell with a space there is prose
                    if indented and not _password_cell(text[a:b]):
                        continue   # so is a table behind spaces: it can be code
                    for pa, pb in _outside_placeholders(text, a, b):
                        dest.append(Match(EXPORT_RULE, "SECRET", text[pa:pb], pa, pb))

        # a header that starts its string may have its rows in the string before (#238): only rows there, each of the
        # header's width and one that shows a password; they only add findings
        before_at, before_end = previous_value(text, line_at)
        for row in table.rows_before(before_at, before_end, text_mode):
            secrets_of(row, extra)
        if text_mode:       # the header's line ends in CR CR LF: its rows do too
            resume, pos = pos, pos + 2
        elif indented:      # a table behind spaces can be code or a quote: its rows only add, and a header of its own
            resume = pos    # in the next lines is read (Gate A of #222)
        while True:
            if pos >= limit or (text.startswith(("\n", "\r\n"), pos) and at_field_end(text, pos, limit)):
                # the table may go on in the next string of the record (#220). These rows only add findings: the
                # search for the next header goes on at the end of this field, so a table of its own there is read
                resume = pos if resume < 0 else resume
                at = next_value(text, at)
                if at >= n:
                    break
                pos, limit = at, table_end(text, at)
                if not table.goes_on(pos, limit, text_mode):
                    break
            if text.startswith(("\n", "\r\n"), pos):
                break   # an empty line ends the table (in CR CR LF too: its cells are one empty cell)
            if resume >= 0 and table.read_before(pos):
                break
            row, nxt = _csv_cells(text, table.row_start(pos), delim, text_mode)
            if len(row) != width:
                break   # no longer a row of this table: an export's rows all have the header's width
            table.add(row)
            if resume >= 0:
                rows.spend(nxt - pos)
            secrets_of(row, out if resume < 0 else extra)
            pos = nxt
        pos = pos if resume < 0 else resume
    return out


_HOST_CELL_RE = _LazyRx(r"(?i)[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[:/]\S*)?")
_LOOK_AHEAD = 20        # the rows of the next string that may show that a table goes on there


class Budget:
    """What a scan may read again for the rows that only add findings: characters, in line with the text, so a long
    row costs what it holds; and each row once for each shape of a table."""

    def __init__(self, text: str) -> None:
        self.left, self.seen = 100_000 + 8 * len(text), set()

    def spend(self, n: int) -> None:
        self.left -= n + 1

    def read_before(self, at: int, shape: tuple) -> bool:
        """Whether a table of this shape read the row at `at`, or nothing is left; else the row is noted."""
        if self.left <= 0 or (at, shape) in self.seen:
            return True
        self.seen.add((at, shape))
        return False


class Rows(Budget):
    """The rows of the password exports of one text (core._export_hits)."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.text = text

    def table(self, header: list, secrets: list, delim: str, indent: str = "") -> "Table":
        return Table(self, header, secrets, delim, indent)


class Table:
    """What the header and the rows of one export say about a row in the next string of the record (#220)."""

    def __init__(self, rows: Rows, header: list, secrets: list, delim: str, indent: str = "") -> None:
        text = rows.text
        self.rows, self.text, self.secrets, self.delim = rows, text, secrets, delim
        self.secret_set = frozenset(secrets)
        self.width = len(header)
        self.urls = {i for i, (a, b) in enumerate(header) if _URL_COLUMN_RE.fullmatch(text[a:b].strip())}
        self.free: set = set()          # columns whose own cells are no URL, whatever the header says
        self.spaced = any(text[a:a + 1] == " " for a, _b in header[1:])
        self.indent = indent    # the spaces before the header's line: its rows have them too, here and further on
        self.has_row = False
        self.shape = (delim, self.width, tuple(secrets))

    def row_start(self, pos: int) -> int:
        """Where the cells of the row at `pos` start: after its indent when the header has one (deeper, shallower or of
        tabs, as a quote or a list writes it; before a tab table spaces only), so the check of a row and its reading
        see the same cells, and a quoted first cell is read as quoted (Gates A and B of #228). A header with no indent
        reads its rows from the line start."""
        if not self.indent:
            return pos
        pad = " " if self.delim == "\t" else " \t"
        while pos < len(self.text) and self.text[pos] in pad:
            pos += 1
        return pos

    def read_before(self, at: int) -> bool:
        return self.rows.read_before(at, self.shape)

    def add(self, row: list) -> None:
        self.has_row = True
        for i, (a, b) in enumerate(row):
            if _URL_CELL_RE.match(self.text, a, b):
                self.urls.add(i)
            elif i in self.urls and not self._fits_url(a, b):
                self.free.add(i)
        self.spaced = self.spaced or any(self.text[a:a + 1] == " " for a, _b in row[1:])

    def _fits_url(self, a: int, b: int) -> bool:
        return a >= b or any(rx.fullmatch(self.text[a:b].strip()) for rx in (_URL_CELL_RE, _HOST_CELL_RE))

    def goes_on(self, at: int, limit: int, text_mode: bool) -> bool:
        """Whether the string at `at` starts with rows of this table: one of its first rows shows it, and the first is
        no header of its own."""
        from .text_index import at_field_end
        pos = at
        for k in range(_LOOK_AHEAD):
            if self.rows.left <= 0 or pos >= limit or self.text[pos] in "\r\n" or at_field_end(self.text, pos, limit):
                return False
            row, nxt = _csv_cells(self.text, self.row_start(pos), self.delim, text_mode)
            self.rows.spend(nxt - pos)
            if len(row) != self.width or (not k and self._own_header(row)):
                return False
            if self._shows(row):
                return True
            pos = nxt
        return False

    def rows_before(self, at: int, end: int, text_mode: bool) -> list:
        """The rows of this table in text[at:end], the string before the header's (#238), or [] unless that string
        holds rows only: each of the header's width, no header of its own, and one of them shows the table (_shows,
        with no row of the header's own yet: a URL or a value of three kinds). Each string is read so once at most, by
        the header that starts the next one; the rows share the budget of the rows past a field. When the budget is
        spent before the string's end, nothing is read: a part of the rows would read as all of them."""
        rows, pos, shown = [], at, False
        while pos < end:
            if self.text[pos] in "\r\n":
                return rows if shown and not self.text[pos:end].strip() else []
            row, nxt = _csv_cells(self.text, self.row_start(pos), self.delim, text_mode)
            self.rows.spend(nxt - pos)
            if self.rows.left < 0 or len(row) != self.width or row[-1][1] > end or self._a_header(row):
                return []   # past the budget, no row of this table, or a header of an export of its own
            shown = shown or self._shows(row)
            rows.append(row)
            pos = nxt
        return rows if shown else []

    def _a_header(self, row: list) -> bool:
        """Whether the row is the header of an export, whatever its secret column: each cell a column name, one of
        them a password's, a secret's or a token's."""
        from .core import _HEADER_CELL_RE
        from .personal import _md_column
        from .secret_table import _secret_column
        cells = [self.text[a:b].strip() for a, b in row]
        return all(_HEADER_CELL_RE.fullmatch(c) for c in cells) and any(
            _export_column(c) == "SECRET" or _secret_column(_md_column(c)) == "password" for c in cells)

    def _own_header(self, row: list) -> bool:
        cells = [self.text[a:b].strip() for a, b in row]
        return any(i not in self.secret_set and _export_column(c) == "SECRET" for i, c in enumerate(cells)) \
            and not any(three_kinds(cells[i]) for i in self.secrets)     # a title can be `password` too

    def _shows(self, row: list) -> bool:
        """Whether this row can belong to the table: no cell starts with a space unless the table writes so, a URL
        stands only where the table has one, a column of URLs holds a URL, a host or nothing, and the secret cell reads
        as a password, or a URL speaks for the row. With no row of its own the header needs more: a URL, or a value of
        three kinds of characters. A list of the same width whose cell reads as a password (a tag such as release208)
        still counts: nothing tells it from a row."""
        text = self.text
        if not self.spaced and any(a < b and text[a] in " \t" for a, b in row):
            return False
        has_url = False
        for i, (a, b) in enumerate(row):
            url = _URL_CELL_RE.match(text, a + (text[a:a + 1] == " "), b) is not None
            if url and i not in self.urls or (i in self.urls and i not in self.free and not self._fits_url(a, b)):
                return False
            has_url = has_url or url
        from .personal import _password_cell
        for i in self.secrets:
            v = text[row[i][0]:row[i][1]].strip()
            if _password_cell(v) and (self.has_row or has_url or three_kinds(v)):
                return True
            if has_url and len(v) >= 6 and not any(c.isspace() for c in v) and not _DATE_OR_VERSION_RE.fullmatch(v):
                return True
        return False


def add_rows(text: str, extra: list, found: list) -> None:
    """Add the findings of rows that only add (#220, #221): one inside a finding is there already, and one that cuts
    others takes their place with the span of all of them, so no part of a value that another rule found comes back
    into the clear (Gate B of #220)."""
    import bisect
    from dataclasses import replace
    found.sort(key=lambda m: m.start)
    starts = [m.start for m in found]
    for m in sorted(extra, key=lambda m: m.start):
        lo = bisect.bisect_left(starts, m.start)
        if lo and found[lo - 1].end > m.start:      # the findings never overlap each other
            lo -= 1
        hi = bisect.bisect_left(starts, m.end)
        over = found[lo:hi]
        if any(f.start <= m.start and m.end <= f.end for f in over):
            continue    # inside a finding
        if any(f.type != "SECRET" for f in over):
            # a value of another type keeps its type when it is all the cell holds (addresses and spaces); with a rest
            # beside it (Kq7( before an address) the cell is a password and is masked whole, or the rest reaches the
            # model (#228). One that only cuts the cell keeps its type. A SECRET that crosses the cell merges (#229)
            if any(f.type != "SECRET" and not (m.start <= f.start and f.end <= m.end) for f in over):
                continue
            rest, at = [], m.start
            for f in over:
                rest.append(text[at:f.start])   # a SECRET that crosses the cell slices to "" outside it
                at = f.end
            if not "".join(rest + [text[at:m.end]]).strip():
                continue
        a, b = min([m.start] + [f.start for f in over]), max([m.end] + [f.end for f in over])
        found[lo:hi] = [replace(m, value=text[a:b], start=a, end=b)]
        starts[lo:hi] = [a]



def span_export_hits(text: str, extra: list, sql: bool = False):
    """The export hits of each fields= span of `text` (text_index.spans_of) read alone, in the offsets of `text`; the
    rows that only add findings go to `extra`. A field is no file: no path, as _fields.added. Of spans with one start
    only the longest is read: it holds every row of the shorter ones. All reads together take at most what the rows of
    a table past its field may take (Budget): identical or nested spans cost no more than the text."""
    from dataclasses import replace
    from .text_index import spans_of
    longest: dict = {}
    for a, b in spans_of(text):
        longest[a] = max(b, longest.get(a, b))
    budget = Budget(text)
    for a, b in sorted(longest.items()):
        if budget.left < b - a:
            break
        budget.spend(b - a)
        seg = text[a:b]
        more: list = []
        yield from (replace(m, start=m.start + a, end=m.end + a) for m in export_hits(seg, seg.lower(), "", more, sql))
        extra += [replace(m, start=m.start + a, end=m.end + a) for m in more]


def copy_export_hits(c: str, enabled, path: str, fields, spans, sql: bool = False) -> list:
    """The export hits of a cleaned copy `c` (core._scan_cleaned_copy), read whole and not only around changed lines: a
    header in colour or in entities; a header that starts a field there starts a line (#210). The rows that only add
    come last."""
    from .core import EXPORT_KEY, EXPORT_RULE, _lower
    from .text_index import field_spans, window_fields
    if not (enabled is None or EXPORT_RULE in enabled or EXPORT_KEY in enabled):
        return []
    extra: list = []
    with window_fields(c, fields, 0, len(c)):
        hits = export_hits(c, _lower(c), path, extra, sql)
    if spans:   # each fields= span of the copy alone, as in the raw scan: a header only the copy shows (#210)
        with field_spans(c, spans):
            hits += list(span_export_hits(c, extra, sql))
    return hits + extra


# the table readers of a copy with odd line ends as LF (#275)
_LINED_RULES = ("secret-under-password-column", "md-table-personal-column", "csv-personal-column")
# an odd line end, with a line end directly before or after it: one line end, not a blank line (`\x0c\n`, `\n\u2028`)
_LINED_RE = _LazyRx("\r?\n[\x0b\x0c\x85\u2028\u2029]|[\x0b\x0c\x85\u2028\u2029]\r?\n|[\x0b\x0c\x85\u2028\u2029]")


def lined_table_hits(c: str, enabled, channel: str, path: str, fields, spans) -> list:
    """VT, FF, NEL, U+2028 and U+2029 end a line for a renderer, not for the rules: the export and the table readers
    alone, and no other rule, read the whole copy `c` with each as LF, so a table with such line ends is read whole.
    The copy has the length of `c`; its hits only add (#275)."""
    from .core import _scan
    from .text_index import window_fields, window_spans
    lc = _LINED_RE.sub(lambda m: "\r" * (len(m.group()) - 1) + "\n", c)   # the same length: CRLF for a pair
    want = [k for k in _LINED_RULES if enabled is None or k in enabled or "personal:" + k in enabled]
    hits = copy_export_hits(lc, enabled, path, fields, spans, sql=True)
    if want:
        with window_fields(lc, fields, 0, len(lc)), window_spans(lc, spans, 0, len(lc)):
            hits += _scan(lc, set(want), _copy=True, channel=channel, path=path)
    return hits
