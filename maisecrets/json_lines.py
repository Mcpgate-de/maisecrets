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


# one JSON string (its inner bytes in group 1, the closing quote in group 2) or one sign of the structure
_TOKEN_RE = re.compile(rb'"([^"\\]*(?:\\.[^"\\]*)*)("?)|[{}\[\]:,]', re.S)
# what may stand between two tokens of valid JSON: a number or a literal
_GAP_RE = re.compile(rb"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null")
# below these keys stand the data of a tool (its input, its output): all of it is content, keys and ids too (#187)
_DATA_KEYS = frozenset((b"input", b"toolUseResult", b"mcpMeta", b"structuredContent", b"output", b"result",
                        b"arguments"))
# the tool definitions the client writes and sends again: a request shape, a prompt snapshot, a deferred tool
_DEFINITION_KEYS = frozenset((b"tools", b"input_schema", b"inputSchema", b"definition", b"schema", b"entries",
                              b"surfacedDefinitions"))
# in a definition only these stay; its description, title, enum and default are content
_DEFINITION_KEEP = frozenset((b"name", b"tool_name", b"type", b"required", b"$ref", b"format", b"tools"))
# lists of tool names in the client's own records (deferred tools, the tools used, a compaction)
_NAME_LISTS = frozenset((b"addedNames", b"addedLines", b"removedNames", b"readdedNames", b"replacedNames",
                         b"wireHiddenNames", b"surfacedNames", b"loadedBeforeSummaryNames",
                         b"preCompactDiscoveredTools", b"toolsUsedDelta"))
# the values the client reads as structure, never as text: ids, kinds, roles, hashes, times
_STRUCTURE_KEYS = frozenset((b"id", b"tool_use_id", b"call_id", b"type", b"subtype", b"role", b"uuid", b"parentUuid",
                             b"logicalParentUuid", b"sessionId", b"agentId", b"requestId", b"promptId", b"hash",
                             b"shapeHash", b"model", b"version", b"timestamp", b"media_type", b"stop_reason"))
# a signature or an encoded body that goes back to the API: a word in its letters is chance
_ENCODED_KEYS = frozenset((b"signature", b"encrypted_content", b"data"))
# the shapes of what the clients write as structure; a key, an id or a name of another shape is content
_KEY_SHAPE = re.compile(rb"[A-Za-z_$][A-Za-z0-9_]{0,63}")
_ID_SHAPE = re.compile(rb"[A-Za-z0-9_./:-]{1,128}")
_TOOL_NAME_SHAPE = re.compile(rb"[A-Za-z0-9_-]{1,128}")     # the API's own pattern for a tool name
_ENCODED_SHAPE = re.compile(rb"[A-Za-z0-9+/=_-]{16,}")
# the kinds of a part that calls or names a tool: its "name" or "tool_name" is the tool's, and the API checks it
_TOOL_KINDS = frozenset((b"tool_use", b"server_tool_use", b"mcp_tool_use", b"tool_reference", b"function_call",
                         b"custom_tool_call", b"local_shell_call"))
_STRUCTURE, _DATA, _DEFINITION = 0, 1, 2


def content_spans(line: bytes) -> list[tuple[int, int]] | None:
    """The byte spans of the strings in one JSON line that are content, or None when the line is no valid JSON
    object or array (then the caller masks everywhere). Below a data key (_DATA_KEYS: a tool's input and output)
    every string is content, its keys too. Elsewhere these keep their bytes: a key of a name's shape, the value of a
    structural key of an id's shape, an encoded signature, a tool's name in a part of a tool kind or in a list of
    tool names, and in a tool definition its keys, names, types and required fields. A mask there broke the request
    the client builds again from the transcript: a stored word that was a tool's name made the tool `****`, and the
    API refused it (#187)."""
    if not line.lstrip().startswith((b"{", b"[")):
        return None
    spans: list[tuple[int, int]] = []
    stack: list[list] = []          # [is object, its own key, mode, its type, its name spans]
    expect_key, key, end = False, None, 0
    for m in _TOKEN_RE.finditer(line):
        gap = line[end:m.start()].strip()
        if gap and not _GAP_RE.fullmatch(gap):
            return None
        end = m.end()
        t = m.group()
        top = stack[-1] if stack else None
        if top is None and t not in (b"{", b"["):
            return None                           # a token outside the record
        if t[:1] == b'"':
            text, span = m.group(1), (m.start(1), m.end(1))
            mode = top[2]
            if top[0] and expect_key:
                key, expect_key = text, False
                if mode == _DATA or (mode == _STRUCTURE and not _KEY_SHAPE.fullmatch(text)):
                    spans.append(span)
                continue
            k = key if top[0] else top[1]
            if mode == _DATA:
                spans.append(span)
            elif mode == _DEFINITION:
                if not (k in _DEFINITION_KEEP and _ID_SHAPE.fullmatch(text)):
                    spans.append(span)
            elif not top[0]:
                if not (k in _NAME_LISTS and _TOOL_NAME_SHAPE.fullmatch(text)):
                    spans.append(span)
            elif k in _STRUCTURE_KEYS and _ID_SHAPE.fullmatch(text):
                if k == b"type":
                    top[3] = text
            elif k in _ENCODED_KEYS and _ENCODED_SHAPE.fullmatch(text):
                pass
            elif k in (b"name", b"tool_name") and _TOOL_NAME_SHAPE.fullmatch(text):
                top[4].append(span)               # decided when the object closes: by its type
            else:
                spans.append(span)
        elif t in (b"{", b"["):
            if top is None:
                mode, k = _STRUCTURE, None
            else:
                k = key if top[0] else top[1]
                mode = top[2]
                if mode == _STRUCTURE and top[0] and k in _DATA_KEYS:
                    mode = _DATA
                elif mode == _STRUCTURE and top[0] and k in _DEFINITION_KEYS:
                    mode = _DEFINITION
            stack.append([t == b"{", k, mode, None, []])
            expect_key, key = t == b"{", None
        elif t in (b"}", b"]"):
            if not stack or stack[-1][0] != (t == b"}"):
                return None
            done = stack.pop()
            if done[4] and done[3] not in _TOOL_KINDS:
                spans.extend(done[4])
            expect_key, key = False, None
        elif t == b",":
            expect_key = bool(top is not None and top[0])
    if stack or line[end:].strip():
        return None                               # an open record or string, or bytes after the record
    return sorted(spans)


def mask_in_content(line: bytes, forms: list[bytes]) -> tuple[bytes, int]:
    """Mask each form (longest first, as given) with `*` of the same length, only in the content of one JSON line
    (content_spans); a line that is no JSON is masked wherever a form stands."""
    spans = content_spans(line)
    if spans is None:
        spans = [(0, len(line))]
    buf, hits = bytearray(line), 0
    for a, b in spans:
        seg = line[a:b]
        n_seg = 0
        for f in forms:
            n = seg.count(f)
            if n:
                n_seg += n
                seg = seg.replace(f, b"*" * len(f))
        if n_seg:
            hits += n_seg
            buf[a:b] = seg
    return bytes(buf), hits
