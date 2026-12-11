"""Byte-level helpers for the JSON lines of a transcript (moved out of hooks.py, which is near its size limit)."""
from __future__ import annotations

import json
import re


def _json_string_spans(line: bytes) -> list[tuple[int, int]]:
    """The byte spans of the string contents in one JSON line, escapes skipped."""
    spans, i, n = [], 0, len(line)
    while i < n:
        if line[i] == 0x22:                       # a quote opens a string
            j = i + 1
            while j < n and line[j] != 0x22:
                j += 2 if line[j] == 0x5C else 1  # a backslash escapes the next byte
            spans.append((i + 1, min(j, n)))
            i = j + 1
        else:
            i += 1
    return spans


def _mask_digits_in_spans(buf: bytearray, line: bytes, start: int, spans, digits: list[bytes]) -> int:
    """Mask each all-digit value inside the given string spans of one line where no other digit stands next to it
    and it is no part of a \\u escape; `start` is the line's offset in `buf`."""
    hits = 0
    for a, b in spans:
        for d in digits:
            k = line.find(d, a, b)
            while k >= 0:
                before = line[k - 1:k]
                after = line[k + len(d):k + len(d) + 1]
                esc = line.rfind(b"\\u", max(a, k - 5), k)
                if not before.isdigit() and not after.isdigit() and not (esc >= 0 and k - esc <= 5):
                    buf[start + k:start + k + len(d)] = b"*" * len(d)
                    hits += 1
                k = line.find(d, k + len(d), b)
    return hits


def _mask_digits_in_strings(data: bytes, digits: list[bytes]) -> tuple[bytes, int]:
    """Mask a value that is only digits where it sits inside a JSON string and no other digit stands next
    to it. A JSON number, a longer digit run and the four hex digits of a \\u escape stay untouched.
    Plain replacement skipped every all-digit value, so a detected tax ID stayed in the transcript
    (external review, 2026-09-28)."""
    buf, hits = bytearray(data), 0
    start = 0
    while start < len(buf):
        end = buf.find(b"\n", start)
        end = len(buf) if end < 0 else end
        line = bytes(buf[start:end])
        if any(d in line for d in digits):
            hits += _mask_digits_in_spans(buf, line, start, _json_string_spans(line), digits)
        start = end + 1
    return bytes(buf), hits


# ---------------------------------------------------------------- the structure of a record (#187) --
# A stored word that was the name of a tool was masked in the tool definitions the client keeps in the transcript,
# the client built its next request from them, and the API refused the tool `****`. So the scrub masks a value only
# in the content of a record. Each line is decoded whole first (a key twice makes it no valid record), the decoded
# record says which of its places are the client's structure (_classify, with the kind of the record and of each
# part known, whatever the order of the keys), and only then are the bytes of each string sorted. The places were
# measured in Claude Code 2.1.341 and Codex 0.175 transcripts; every other place is content, its keys too.

# one JSON string (its inner bytes in group 1, the closing quote in group 2), or one sign
_TOKEN_RE = re.compile(rb'"((?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*)("?)|[{}\[\]:,]')
_ESCAPE_RE = re.compile(rb"\\u[0-9a-fA-F]{4}|\\.")
_BLANK = b" \t\r\n"                                           # the white space of JSON

_ID = re.compile(r"[A-Za-z0-9_./:-]{1,128}")
_TOOL_NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")             # the API's own pattern for a tool name
_ENCODED = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_REF = re.compile(r"#(?:/(?:[A-Za-z0-9_.$~-]|%[0-9A-Fa-f]{2})+)*")   # a local JSON Schema reference (RFC 6901)
_KEY = re.compile(r"[A-Za-z_$][A-Za-z0-9_]{0,63}")

_TOOL_KINDS = frozenset(("tool_use", "server_tool_use", "mcp_tool_use", "function_call", "custom_tool_call",
                         "local_shell_call", "function_call_output", "custom_tool_call_output"))
_TOP_IDS = ("type", "subtype", "uuid", "parentUuid", "logicalParentUuid", "sessionId", "agentId", "requestId",
            "promptId", "timestamp", "version", "shapeHash")
_RECORD_KINDS = frozenset(("user", "assistant", "attachment", "system", "api-request", "api-request-blob",
                           "api-request-shape", "tools-used", "response_item"))
_NAME_LISTS = ("addedNames", "addedLines", "removedNames", "readdedNames", "replacedNames", "wireHiddenNames",
               "surfacedNames", "loadedBeforeSummaryNames", "toolsUsedDelta")
_TOOL_ATTACHMENTS = frozenset(("deferred_tools_delta", "deferred_tools_record", "queued_command",
                               "mcp_instructions_delta", "agent_listing_delta"))
# JSON Schema: a map of named subschemas, one subschema, a list of subschemas
_SCHEMA_MAPS = frozenset(("properties", "patternProperties", "$defs", "definitions", "dependentSchemas"))
_SCHEMA_ONE = frozenset(("items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames",
                         "unevaluatedItems", "unevaluatedProperties", "additionalItems"))
_SCHEMA_LIST = frozenset(("anyOf", "oneOf", "allOf", "prefixItems", "items"))
# the subschemas that apply to the same instance as their parent (its properties count for their `required`)
_SAME_PLACE = frozenset(("anyOf", "oneOf", "allOf", "not", "if", "then", "else"))


class _Keep:
    """The places of one record that keep their bytes: the paths of string values, and of keys."""

    def __init__(self):
        self.values: set = set()
        self.keys: set = set()

    def keys_of(self, path: tuple, obj, names_only: bool = True) -> None:
        if isinstance(obj, dict):
            self.keys.update(path + (k,) for k in obj if not names_only or _KEY.fullmatch(k))

    def value(self, path: tuple, obj, key, shape) -> None:
        v = obj.get(key) if isinstance(obj, dict) else None
        if isinstance(v, str) and shape.fullmatch(v):
            self.values.add(path + (key,))

    def each(self, path: tuple, items, shape) -> None:
        if isinstance(items, list):
            self.values.update(path + (i,) for i, v in enumerate(items) if isinstance(v, str) and shape.fullmatch(v))


def _tool(k: _Keep, p: tuple, d) -> None:
    """A tool definition: its fields, name and type; its schema; its description is content."""
    if not isinstance(d, dict):
        return
    k.keys_of(p, d)
    k.value(p, d, "name", _TOOL_NAME)
    k.value(p, d, "type", _ID)
    for key in ("input_schema", "parameters", "schema"):
        if isinstance(d.get(key), dict):
            (_tool if key == "schema" and "name" in d[key] else _schema)(k, p + (key,), d[key])
    if d.get("type") == "namespace" and isinstance(d.get("tools"), list):     # a Codex group of tools
        for i, sub in enumerate(d["tools"]):
            _tool(k, p + ("tools", i), sub)


def _schema(k: _Keep, p: tuple, s, outer: frozenset = frozenset()) -> None:
    """A JSON Schema node: its keywords, types, formats, local references, and the required entries that name one of
    its properties (or of the node it applies with: `outer`) keep their bytes; the value of every other keyword
    (description, enum, default, ...) is content."""
    if not isinstance(s, dict):
        return
    k.keys_of(p, s, names_only=False)
    t = s.get("type")
    if isinstance(t, list):
        k.each(p + ("type",), t, _ID)
    else:
        k.value(p, s, "type", _ID)
    k.value(p, s, "format", _ID)
    k.value(p, s, "$ref", _REF)
    props = outer | frozenset(s["properties"] if isinstance(s.get("properties"), dict) else ())
    if isinstance(s.get("required"), list):
        k.values.update(p + ("required", i) for i, v in enumerate(s["required"]) if isinstance(v, str) and v in props)
    for key, v in s.items():
        if key in _SCHEMA_MAPS and isinstance(v, dict):
            k.keys_of(p + (key,), v, names_only=False)
            for name, sub in v.items():
                _schema(k, p + (key, name), sub)
        elif key in _SCHEMA_ONE and isinstance(v, dict):
            _schema(k, p + (key,), v, props if key in _SAME_PLACE else frozenset())
        elif key in _SCHEMA_LIST and isinstance(v, list):
            for i, sub in enumerate(v):
                _schema(k, p + (key, i), sub, props if key in _SAME_PLACE else frozenset())


def _part(k: _Keep, p: tuple, part) -> None:
    """One part of a message's content, by its kind."""
    if not isinstance(part, dict):
        return
    k.keys_of(p, part)
    kind = part.get("type")
    k.value(p, part, "type", _ID)
    if isinstance(kind, str) and kind.endswith("tool_result"):
        k.value(p, part, "tool_use_id", _ID)
    if kind in _TOOL_KINDS:
        k.value(p, part, "id", _ID)
        k.value(p, part, "name", _TOOL_NAME)
    elif kind == "thinking":
        k.value(p, part, "signature", _ENCODED)
    elif kind == "redacted_thinking":
        k.value(p, part, "data", _ENCODED)
    elif kind in ("image", "document") and isinstance(part.get("source"), dict):
        src = part["source"]
        k.keys_of(p + ("source",), src)
        k.value(p + ("source",), src, "type", _ID)
        k.value(p + ("source",), src, "media_type", _ID)
        if src.get("type") == "base64":
            k.value(p + ("source",), src, "data", _ENCODED)
    elif kind == "tool_result" and isinstance(part.get("content"), list):
        for i, inner in enumerate(part["content"]):
            if isinstance(inner, dict):
                q = p + ("content", i)
                k.keys_of(q, inner)
                k.value(q, inner, "type", _ID)
                if inner.get("type") == "tool_reference":
                    k.value(q, inner, "tool_name", _TOOL_NAME)
    elif kind in ("tool_addition", "tool_removal") and isinstance(part.get("tool"), dict):
        tool = part["tool"]
        k.keys_of(p + ("tool",), tool)
        k.value(p + ("tool",), tool, "type", _ID)
        k.value(p + ("tool",), tool, "name", _TOOL_NAME)
        if kind == "tool_addition":
            _tool(k, p + ("tool", "definition"), tool.get("definition"))


def _message(k: _Keep, p: tuple, m) -> None:
    if not isinstance(m, dict):
        return
    k.keys_of(p, m)
    for key in ("role", "model", "id", "type", "stop_reason"):
        k.value(p, m, key, _ID)
    if isinstance(m.get("content"), list):
        for i, part in enumerate(m["content"]):
            _part(k, p + ("content", i), part)


def _attachment(k: _Keep, p: tuple, a) -> None:
    if not isinstance(a, dict):
        return
    k.keys_of(p, a)
    k.value(p, a, "type", _ID)
    kind = a.get("type")
    if kind == "deferred_tools_record" and isinstance(a.get("entries"), list):
        for i, d in enumerate(a["entries"]):
            _tool(k, p + ("entries", i), d)
    if kind == "prompt_snapshot" and isinstance(a.get("tools"), list):
        for i, t in enumerate(a["tools"]):
            if isinstance(t, dict):
                k.keys_of(p + ("tools", i), t)
                k.value(p + ("tools", i), t, "name", _TOOL_NAME)
                _tool(k, p + ("tools", i, "schema"), t.get("schema"))
    if kind in _TOOL_ATTACHMENTS:
        for key in _NAME_LISTS:
            k.each(p + (key,), a.get(key), _TOOL_NAME)
        if isinstance(a.get("surfacedDefinitions"), list):
            for i, s in enumerate(a["surfacedDefinitions"]):
                if isinstance(s, dict):
                    q = p + ("surfacedDefinitions", i)
                    k.keys_of(q, s)
                    k.value(q, s, "name", _TOOL_NAME)
                    _tool(k, q + ("definition",), s.get("definition"))


def _payload(k: _Keep, p: tuple, pl) -> None:
    """A Codex rollout item."""
    if not isinstance(pl, dict):
        return
    k.keys_of(p, pl)
    for key in ("type", "role", "id", "call_id", "status"):
        k.value(p, pl, key, _ID)
    kind = pl.get("type")
    if isinstance(pl.get("content"), list):
        for i, c in enumerate(pl["content"]):
            if isinstance(c, dict):
                k.keys_of(p + ("content", i), c)
                k.value(p + ("content", i), c, "type", _ID)
    if kind in ("reasoning", "compaction"):
        k.value(p, pl, "encrypted_content", _ENCODED)
    if kind in _TOOL_KINDS:
        k.value(p, pl, "name", _TOOL_NAME)
        k.value(p, pl, "namespace", _TOOL_NAME)
    if kind in ("tool_search_call", "tool_search_output"):
        k.value(p, pl, "execution", _ID)
    if kind == "tool_search_output" and isinstance(pl.get("tools"), list):
        for i, d in enumerate(pl["tools"]):
            _tool(k, p + ("tools", i), d)


def _classify(rec) -> _Keep:
    """The places of a decoded record that are the client's structure, by the kind of the record and its parts."""
    k = _Keep()
    if not isinstance(rec, dict) or rec.get("type") not in _RECORD_KINDS:
        return k                                     # a record of another kind is content, its keys and ids too
    k.keys_of((), rec)
    for key in _TOP_IDS:
        k.value((), rec, key, _ID)
    kind = rec.get("type")
    if kind in ("user", "assistant", "api-request-blob"):
        _message(k, ("message",), rec.get("message"))
    if kind in ("api-request-blob", "api-request-shape"):
        k.value((), rec, "hash", _ID)
    if kind == "api-request":
        for key in ("id", "base"):
            k.value((), rec, key, _ID)
        k.each(("tail",), rec.get("tail"), _ID)
    if kind == "api-request-shape" and isinstance(rec.get("shape"), dict):
        shape = rec["shape"]
        k.keys_of(("shape",), shape)
        if isinstance(shape.get("system"), list):
            for i, s in enumerate(shape["system"]):
                k.keys_of(("shape", "system", i), s)
                k.value(("shape", "system", i), s, "type", _ID)
        if isinstance(shape.get("tools"), list):
            for i, d in enumerate(shape["tools"]):
                _tool(k, ("shape", "tools", i), d)
    if kind == "attachment":
        _attachment(k, ("attachment",), rec.get("attachment"))
    if kind == "tools-used":
        k.each(("tools",), rec.get("tools"), _TOOL_NAME)
    if kind == "system" and isinstance(rec.get("compactMetadata"), dict):
        k.keys_of(("compactMetadata",), rec["compactMetadata"])
        k.each(("compactMetadata", "preCompactDiscoveredTools"),
               rec["compactMetadata"].get("preCompactDiscoveredTools"), _TOOL_NAME)
    if kind == "response_item":
        _payload(k, ("payload",), rec.get("payload"))
    return k


def _no_twice(pairs):
    d = {}
    for key, v in pairs:
        # two kinds in one record: no structure is trusted. A key of masks only is the scrub's own work (two masked
        # keys of one length); the next pass must not take that line for a broken one and mask its structure
        if key in d and key.strip("*"):
            raise ValueError("a key twice")
        d[key] = v
    return d


def _no_constant(name: str):
    raise ValueError(f"{name} is no JSON")


def _text(raw: bytes) -> str:
    """A key as the client reads it: escapes decoded (`na\\u006de` is `name`); the line was valid JSON already."""
    if b"\\" not in raw:
        return raw.decode("utf-8", "surrogatepass")
    return json.loads(b'"' + raw + b'"')


def content_spans(line: bytes, numbers: list | None = None) -> list[tuple[int, int]] | None:
    """The byte spans of the strings in one JSON line that are content, or None when the line is no valid JSON
    object or array, or has a key twice in one object (the caller then masks everywhere). The client's structure
    keeps its bytes only at the places _classify names for the decoded record; every other string is content.
    The spans of its numbers go into `numbers` when it is a list."""
    if not line.lstrip(_BLANK).startswith((b"{", b"[")):
        return None
    try:
        rec = json.loads(line, object_pairs_hook=_no_twice, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return None
    keep = _classify(rec)
    spans: list[tuple[int, int]] = []
    stack: list[list] = []        # [is object, path, current key or last index]
    want_key = False
    end = 0
    for m in _TOKEN_RE.finditer(line):
        top = stack[-1] if stack else None
        gap = line[end:m.start()]
        literal = gap.strip(_BLANK)
        if literal:
            if top is not None and not top[0]:
                top[2] += 1                                    # a number or a literal is an element too
            if numbers is not None and literal[:1] in b"-0123456789":
                a = end + len(gap) - len(gap.lstrip(_BLANK))
                numbers.append((a, a + len(literal)))
        end = m.end()
        t = m.group()
        if t[:1] == b'"':
            if top is None or not m.group(2):
                return None
            span = (m.start(1), m.end(1))
            if want_key:
                top[2] = _text(m.group(1))
                if top[1] + (top[2],) not in keep.keys:
                    spans.append(span)
                want_key = False
                continue
            if not top[0]:
                top[2] += 1
            if top[1] + (top[2],) not in keep.values:
                spans.append(span)
        elif t in (b"{", b"["):
            if top is None:
                path = ()
            else:
                if not top[0]:
                    top[2] += 1
                path = top[1] + (top[2],)
            stack.append([t == b"{", path, None if t == b"{" else -1])
            want_key = t == b"{"
        elif t in (b"}", b"]"):
            if not stack:
                return None
            stack.pop()
            want_key = False
        elif t == b",":
            want_key = bool(top and top[0])
    return sorted(spans)


def _safe_spans(line: bytes, numbers: list | None = None) -> list[tuple[int, int]] | None:
    try:
        return content_spans(line, numbers)
    except Exception:  # noqa: BLE001 - a line the reader cannot follow is masked everywhere, never left alone
        return None


def _mask_segment(seg: bytes, forms: list[bytes]) -> tuple[bytes, int]:
    """Mask each form in one string's inner bytes, but never a part of an escape: `\\ud83d` stays valid JSON when a
    value is `d83d`. A form that holds whole escapes (its escaped form) is masked."""
    if b"\\" not in seg:
        n_all = 0
        for f in forms:
            n = seg.count(f)
            if n:
                n_all += n
                seg = seg.replace(f, b"*" * len(f))
        return seg, n_all
    inside = bytearray(len(seg) + 1)     # 1 inside an escape, where an occurrence may not start or end
    for e in _ESCAPE_RE.finditer(seg):
        inside[e.start() + 1:e.end()] = b"\x01" * (e.end() - e.start() - 1)
    buf, hits = bytearray(seg), 0
    for f in forms:
        k = buf.find(f)
        while k >= 0:
            if not inside[k] and not inside[k + len(f)]:
                buf[k:k + len(f)] = b"*" * len(f)
                hits += 1
                k = buf.find(f, k + len(f))
            else:
                k = buf.find(f, k + 1)
    return bytes(buf), hits


def mask_in_content(line: bytes, forms: list[bytes]) -> tuple[bytes, int]:
    """Mask each form (longest first, as given) with `*` of the same length, only in the content of one JSON line
    (content_spans); a line that is no valid JSON is masked wherever a form stands."""
    numbers: list = []
    spans = _safe_spans(line, numbers)
    if spans is None:                     # no valid JSON: every occurrence, as plain bytes
        hits = 0
        for f in forms:
            n = line.count(f)
            if n:
                hits += n
                line = line.replace(f, b"*" * len(f))
        return line, hits
    buf, hits = bytearray(line), 0
    for a, b in spans:
        seg = line[a:b]
        if not any(f in seg for f in forms):
            continue
        new, n = _mask_segment(seg, forms)
        if n:
            hits += n
            buf[a:b] = new
    for a, b in numbers:                  # a value written as a JSON number: a 0 of the same width keeps it valid
        if any(f in line[a:b] for f in forms):
            buf[a:b] = b"0" + b" " * (b - a - 1)
            hits += 1
    return bytes(buf), hits


def mask_digits_in_content(line: bytes, digits: list[bytes]) -> tuple[bytes, int]:
    """The all-digit values of one line, masked in its content only (content_spans) with the digit rule of
    _mask_digits_in_strings; a line that is no valid JSON takes that rule on all its strings."""
    spans = _safe_spans(line)
    if spans is None:
        return _mask_digits_in_strings(line, digits)
    buf = bytearray(line)
    hits = _mask_digits_in_spans(buf, line, 0, spans, digits)
    return bytes(buf), hits
