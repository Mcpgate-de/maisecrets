"""Byte-level helpers for the JSON lines of a transcript (moved out of hooks.py, which is near its size limit)."""
from __future__ import annotations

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
            for a, b in _json_string_spans(line):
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
        start = end + 1
    return bytes(buf), hits




# ---------------------------------------------------------------- the structure of a record (#187) --
# A stored word that was the name of a tool was masked in the tool definitions the client keeps in the transcript,
# the client built its next request from them, and the API refused the tool `****`. So the scrub masks a value only
# in the content of a record. The client's own structure keeps its bytes, and only at the paths listed here, as
# measured in Claude Code 2.1.341 and Codex 0.175 transcripts; every other place is content, its keys too.

# one JSON string with valid escapes only (its inner bytes in group 1, the closing quote in group 2), or one sign
_TOKEN_RE = re.compile(rb'"((?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*)("?)|[{}\[\]:,]')
_LITERAL_RE = re.compile(rb"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null")
_ESCAPE_RE = re.compile(rb"\\u[0-9a-fA-F]{4}|\\.")

_ID_SHAPE = re.compile(rb"[A-Za-z0-9_./:-]{1,128}")
_TOOL_NAME_SHAPE = re.compile(rb"[A-Za-z0-9_-]{1,128}")     # the API's own pattern for a tool name
_ENCODED_SHAPE = re.compile(rb"[A-Za-z0-9+/=_-]{16,}")
_REF_SHAPE = re.compile(rb"#(?:/[A-Za-z0-9_.$~-]+)*")         # a local JSON Schema reference
_KEY_SHAPE = re.compile(rb"[A-Za-z_$][A-Za-z0-9_]{0,63}")

_TOOL_KINDS = frozenset((b"tool_use", b"server_tool_use", b"mcp_tool_use", b"tool_reference", b"function_call",
                         b"custom_tool_call", b"local_shell_call", b"function_call_output", b"custom_tool_call_output"))
_A = b"[]"   # an element of an array, in a path


def _paths(*paths: str) -> frozenset:
    return frozenset(tuple(_A if p == "[]" else p.encode() for p in path.split(".")) if path else ()
                     for path in paths)


# the objects of the client whose keys are its own (a key of a name's shape keeps its bytes there)
_OWN_OBJECTS = _paths("", "message", "message.content.[]", "message.content.[].content.[]",
                      "message.content.[].source", "message.content.[].tool", "shape", "shape.system.[]",
                      "attachment", "attachment.tools.[]", "attachment.surfacedDefinitions.[]", "compactMetadata",
                      "payload", "payload.content.[]")
# the roots of a tool definition: inside, the keys keep their bytes, and so do names, types, required fields, $ref
_DEFINITIONS = _paths("shape.tools", "attachment.entries", "attachment.tools.[].schema",
                      "attachment.surfacedDefinitions.[].definition", "message.content.[].tool.definition")
# in a definition: the value of a schema keyword is the tool's data, all content
_SCHEMA_VALUES = frozenset((b"enum", b"default", b"const", b"examples", b"description", b"title"))
# the values of the client's structure, by their shape
_IDS = _paths("type", "subtype", "uuid", "parentUuid", "logicalParentUuid", "sessionId", "agentId", "requestId",
              "promptId", "timestamp", "version", "hash", "shapeHash",
              "message.role", "message.model", "message.id", "message.type", "message.stop_reason",
              "message.content.[].type", "message.content.[].id", "message.content.[].tool_use_id",
              "message.content.[].content.[].type", "message.content.[].content.[].tool_use_id",
              "message.content.[].source.type", "message.content.[].source.media_type",
              "message.content.[].tool.type", "shape.system.[].type", "attachment.type",
              "payload.type", "payload.role", "payload.id", "payload.call_id", "payload.status",
              "payload.content.[].type")
_ENCODED = _paths("message.content.[].signature", "message.content.[].source.data", "payload.encrypted_content")
# a tool's name, kept only in an object of a tool kind (decided when the object closes)
_NAMES_OF_A_KIND = _paths("message.content.[].name", "message.content.[].content.[].tool_name", "payload.name")
# a tool's name, always
_NAMES = _paths("tools.[]", "attachment.tools.[].name", "attachment.surfacedDefinitions.[].name",
                "compactMetadata.preCompactDiscoveredTools.[]", "payload.namespace",
                *(f"attachment.{k}.[]" for k in ("addedNames", "addedLines", "removedNames", "readdedNames",
                                                  "replacedNames", "wireHiddenNames", "surfacedNames",
                                                  "loadedBeforeSummaryNames", "toolsUsedDelta")))
_OWN, _DEFINITION, _CONTENT = 0, 1, 2
# the containers on the way to a listed path are the client's too (the array `message.content`, ...)
_ON_THE_WAY = frozenset(p[:i] for group in (_OWN_OBJECTS, _DEFINITIONS, _IDS, _ENCODED, _NAMES_OF_A_KIND, _NAMES)
                        for p in group for i in range(len(p)))


def _key(raw: bytes) -> bytes:
    """A key as the client reads it: escapes decoded (`na\\u006de` is `name`)."""
    if b"\\" not in raw:
        return raw
    import json
    return json.loads(b'"' + raw + b'"').encode("utf-8")


def _child_mode(mode: int, path: tuple, key) -> int:
    if mode == _CONTENT:
        return _CONTENT
    if mode == _DEFINITION:
        return _CONTENT if key in _SCHEMA_VALUES else _DEFINITION
    if path in _DEFINITIONS:
        return _DEFINITION
    return _OWN if path in _OWN_OBJECTS or path in _ON_THE_WAY else _CONTENT


def _kept(mode: int, path: tuple, key, text: bytes) -> str:
    """'' (content), 'kept', or 'kind' (a tool's name, kept when its object is of a tool kind)."""
    if mode == _DEFINITION:
        if key in (b"name", b"tool_name", b"type", b"format") and _ID_SHAPE.fullmatch(text):
            return "kept"
        if key == b"$ref" and _REF_SHAPE.fullmatch(text):
            return "kept"
        # an entry of `required` or of a list of types
        return "kept" if path[-2:-1] in ((b"required",), (b"type",)) and _ID_SHAPE.fullmatch(text) else ""
    if mode != _OWN:
        return ""
    if path in _IDS and _ID_SHAPE.fullmatch(text) or path in _ENCODED and _ENCODED_SHAPE.fullmatch(text):
        return "kept"
    if path in _NAMES and _TOOL_NAME_SHAPE.fullmatch(text):
        return "kept"
    return "kind" if path in _NAMES_OF_A_KIND and _TOOL_NAME_SHAPE.fullmatch(text) else ""


def content_spans(line: bytes) -> list[tuple[int, int]] | None:
    """The byte spans of the strings in one JSON line that are content, or None when the line is no valid JSON
    object or array (the caller then masks everywhere). The client's structure keeps its bytes only at the paths
    above (_OWN_OBJECTS, _DEFINITIONS, _IDS, _ENCODED, _NAMES, _NAMES_OF_A_KIND), each value by its shape; every
    other string is content, a key outside the client's own objects too."""
    if not line.lstrip().startswith((b"{", b"[")):
        return None
    spans: list[tuple[int, int]] = []
    stack: list[list] = []          # [is object, path, mode, type, kind name spans, current key]
    state = "value"                  # value, value_or_end, key_or_end, key, colon, after, done
    end = 0

    def literal_ok(gap: bytes) -> bool:
        return bool(_LITERAL_RE.fullmatch(gap))

    for m in _TOKEN_RE.finditer(line):
        gap = line[end:m.start()].strip()
        if gap:
            if state not in ("value", "value_or_end") or not stack or not literal_ok(gap):
                return None
            state = "after"
        end = m.end()
        t = m.group()
        top = stack[-1] if stack else None
        if state == "done":
            return None
        if t[:1] == b'"':
            if not m.group(2):
                return None                                    # an open string or an escape JSON does not know
            text, span = m.group(1), (m.start(1), m.end(1))
            if top is None:
                return None
            if state in ("key", "key_or_end"):
                key = _key(text)
                top[5] = key
                own = top[2] == _OWN and top[1] in _OWN_OBJECTS and _KEY_SHAPE.fullmatch(key)
                if not (top[2] == _DEFINITION or own):
                    spans.append(span)
                state = "colon"
                continue
            if state not in ("value", "value_or_end"):
                return None
            key = top[5] if top[0] else _A
            path = top[1] + (key,)
            kept = _kept(top[2], path, key, text)
            if kept == "kind":
                top[4].append(span)
            elif not kept:
                spans.append(span)
            if top[0] and key == b"type" and kept:
                top[3] = text
            state = "after"
        elif t in (b"{", b"["):
            if state not in ("value", "value_or_end"):
                return None
            if top is None:
                path, mode = (), _OWN
            else:
                key = top[5] if top[0] else _A
                path = top[1] + (key,)
                mode = _child_mode(top[2], path, key)
            stack.append([t == b"{", path, mode, None, [], None])
            state = "key_or_end" if t == b"{" else "value_or_end"
        elif t in (b"}", b"]"):
            if top is None or top[0] != (t == b"}"):
                return None
            if state not in ("after", "key_or_end" if t == b"}" else "value_or_end"):
                return None
            done = stack.pop()
            if done[4] and done[3] not in _TOOL_KINDS:
                spans.extend(done[4])
            state = "after" if stack else "done"
        elif t == b":":
            if state != "colon":
                return None
            state = "value"
        elif t == b",":
            if state != "after" or top is None:
                return None
            state = "key" if top[0] else "value"
    if state != "done" or line[end:].strip():
        return None                                            # an open record, or bytes after the record
    return sorted(spans)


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
    starts = bytearray(len(seg) + 1)     # 1 where an occurrence may start or end: not inside an escape
    for i in range(len(seg) + 1):
        starts[i] = 1
    for e in _ESCAPE_RE.finditer(seg):
        for i in range(e.start() + 1, e.end()):
            starts[i] = 0
    buf, hits = bytearray(seg), 0
    for f in forms:
        k = bytes(buf).find(f)
        while k >= 0:
            if starts[k] and starts[k + len(f)]:
                buf[k:k + len(f)] = b"*" * len(f)
                hits += 1
                k = bytes(buf).find(f, k + len(f))
            else:
                k = bytes(buf).find(f, k + 1)
    return bytes(buf), hits


def mask_in_content(line: bytes, forms: list[bytes]) -> tuple[bytes, int]:
    """Mask each form (longest first, as given) with `*` of the same length, only in the content of one JSON line
    (content_spans); a line that is no valid JSON is masked wherever a form stands."""
    spans = content_spans(line)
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
    return bytes(buf), hits
