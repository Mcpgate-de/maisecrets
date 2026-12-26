"""The corpus of the base comparison of #282: Bearer and Basic after an Authorization label, from the tests of #243
and the probes of the two reviews of #282 (codex and Opus, round 1), and the characters that the base masks there.
The base is origin/next at b2021045, before Token, OAuth and the Digest response.

tests/data/auth_282_next.json holds, for each input of inputs(), the runs of characters that any finding of the base
covers, with the commit, the SHA-256 of its `git archive` and the SHA-256 of the inputs. tests/test_auth_token_scheme
.NoLossTests compares the tree with it: the tree covers each character that the base covers (no coverage lost). The
snapshot holds offsets only, no value.

Print the snapshot (the script makes the `git archive` of b2021045 itself, in a temp dir, and checks the commit):
    python3 tests/_auth_282_corpus.py <repository> > snapshot.json
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "b2021045"
SNAPSHOT = os.path.join(HERE, "data", "auth_282_next.json")
# synthetic, self-naming values, built from parts (scan_tree)
V = "tok" + "entest" + "9f3a7c1e5b" * 3
VS = "tok" + "en/test+" + "9f3a7c1e5b" * 2 + "=="
H = "6629fae4" + "9393a053" + "97450978" + "507c4ef1"
WORDS = ("Bearer", "basic", "BEARER")
# the frames of the tests of #282 and the probes of the reviews; {s} the scheme word, {v} the value, {h} a hex run
FRAMES = (
    "Authorization: {s} {v}", "Authorization: {s} {v}\nnext line", "Authorization: '{s} {v}'",
    '{{"authorization": "{s} {v}"}}', '{{\\"authorization\\": \\"{s} {v}\\"}}', "Authorization:\t{s}\t{v}",
    "curl -H 'Authorization: {s} {v}' https://example.invalid/x", "> Authorization: {s} {v}",
    "Proxy-Authorization: {s} {v}", "headers['Authorization'] = '{s} {v}'", "{{'Authorization': '{s} {v}'}}",
    "AUTHORIZATION={s} {v}", "GET /x HTTP/1.1\\r\\nAuthorization: {s} {v}\\r\\n",
    "Authorization : {s} {v}", "headers:\n  authorization: \"{s} {v}\"\n", '{{"AuThOrIzAtIoN":"{s} {v}"}}',
    "HTTP_AUTHORIZATION={s} {v}", '{{"HTTP_AUTHORIZATION": "{s} {v}"}}', "'Authorization' => '{s} {v}'",
    "xhr.setRequestHeader('Authorization', '{s} {v}');", 'conn.setRequestProperty("Authorization", "{s} {v}");',
    'req.Header.Set("Authorization", "{s} {v}")', '{{"name": "Authorization", "value": "{s} {v}"}}',
    '[["Authorization", "{s} {v}"]]', '{{"key": "Authorization", "value": "{s} {v}", "type": "text"}}',
    "requests.get(u, headers=dict(Authorization='{s} {v}'))", "proxy_set_header Authorization \"{s} {v}\";",
    "The Authorization header is {s} {v}", "Authorization: {s}\n {v}", '{{"authorization": "{s} token {v}"}}',
    '{{"authorization": "OAuth {v}\\/testtail1234 {s} {v}"}}', '{{"authorization": "{s} {v}\\/testtail1234"}}',
    '{{"Authorization": "Digest username=test", "Proxy-Authorization": "{s} {v}", "message": "response={h}"}}',
    "Authorization: OAuth oauth_" + "testprefix/{s} {v}", 'Authorization: Digest username="u", {s} {v}',
    "Authorization: Token x, {s} {v}", '{{"authorization": "Token oauth_{v}", "x": "{s} {v}"}}',
    "$headers = @{{ Authorization = '{s} {v}' }}", "wget --header='Authorization: {s} {v}' https://x.invalid",
) + tuple(
    # codex round 2, H1: a value that runs into the next label (a slash, an escaped slash, an equals sign, as a caller
    # joins headers) must not take that label; the Bearer value after it keeps its span
    first + "{v}" + sep + "Authorization: {s} {v}"
    for first in ("Authorization: Token ", "Authorization: OAuth ", "Authorization: {s} ")
    for sep in ("/", "\\/", "\\\\/", "=", ";", ",", "", " ", "/ ", "\n")
) + (
    '{{"authorization": "Token {v}\\/Authorization: {s} {v}"}}',
    '{{"h": "Authorization: {s} {v}\\/Authorization: {s} {v}"}}',
    '{{\\"h\\": \\"Authorization: Token {v}\\\\/Authorization: {s} {v}\\"}}',
    "Authorization: Token {v}/HTTP_AUTHORIZATION={s} {v}",
    "Authorization: Token {v}/Proxy-Authorization: {s} {v}", "Authorization: OAuth oauth_x/{s} {v}",
)
# the values of an Authorization field (fields= and findings_by_leaf): the field texts of #243 and #282
FIELDS = ("{s} {v}", "x {s} {v}", "{s} token {v}", "OAuth oauth_testprefix/{s} {v}", "Token oauth_x/{s} {v}",
          "basic /{s} {v}", "{s} {v}/{s} {vs}", "Digest username=test, {s} {v}",
          "{s} authentication-is-enabled {s} {v}", "{s} {v}\\/testtail1234",
          'Digest username="u", response="{h}", {s} {v}', "OAuth x {s} {v}")


def inputs() -> list:
    """(key, text, channel, field) for each input: field True scans the text as the value of an Authorization field
    (findings with fields=, and findings_by_leaf in both layouts)."""
    out = []
    for fi, f in enumerate(FRAMES):
        for s in WORDS:
            text = f.format(s=s, v=V, h=H)
            out += [(f"t{fi}|{s}|{ch}", text, ch, False) for ch in ("tool", "prompt")]
    for fi, f in enumerate(FIELDS):
        for s in WORDS:
            out.append((f"f{fi}|{s}", f.format(s=s, v=V, vs=VS, h=H), "tool", True))
    return out


def corpus_digest() -> str:
    return hashlib.sha256(json.dumps(inputs(), ensure_ascii=True).encode()).hexdigest()


def runs(spans) -> list:
    """The covered runs [[start, end], ...] of (start, end) spans, merged where they touch."""
    out: list = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def covered(detect, leaves) -> dict:
    """key -> the runs that the findings of the tree cover; a field input per entry point (fields=, lines, json)."""
    out = {}
    for key, text, ch, field in inputs():
        if not field:
            out[key] = runs((m.start, m.end) for m in detect.findings(text, channel=ch))
            continue
        f = [(0, len(text), ("headers", "Authorization"))]
        out[key + "|fields"] = runs((m.start, m.end) for m in detect.findings(text, channel=ch, fields=f))
        for layout in ("lines", "json"):
            got = leaves.findings_by_leaf(detect.Detector(), {"authorization": text}, ch, layout=layout)
            out[key + "|" + layout] = runs((m.start, m.end) for _leaf, m in got)
    return out


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    from _auth_scheme_corpus import archive   # noqa: E402
    import _isolate  # noqa: F401,E402  first: a temp vault home, never the real one
    repo = os.path.abspath(sys.argv[1])
    commit, digest, data = archive(repo, BASE)
    assert commit.startswith(BASE), commit
    tree = tempfile.mkdtemp(prefix="auth-282-base-")
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            tar.extractall(tree)
        sys.path.insert(0, tree)
        import maisecrets
        assert os.path.dirname(os.path.abspath(maisecrets.__file__)) == os.path.join(tree, "maisecrets"), maisecrets
        from maisecrets.detection import own_rules
        assert not [d for d in own_rules.OWN_RULES if d["id"] == "auth-scheme-digest-response"], "the tree is no base"
        from maisecrets import detect
        from maisecrets.detection import leaves
        cases = covered(detect, leaves)
    finally:
        shutil.rmtree(tree, ignore_errors=True)
    json.dump({"base": BASE, "commit": commit, "archive_sha256": digest, "corpus_sha256": corpus_digest(),
               "cases": cases}, sys.stdout, sort_keys=True, separators=(",", ":"))
    sys.stdout.write("\n")
