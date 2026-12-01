"""without_decode reads the state of the full run just before its decode stage, instead of a second run of the other
stages (#129). decode is the last stage of STAGES, and no stage before it reads anything but its input, so that state
is the second run's result. This file compares the two on a large corpus: the copy (text, offset maps, spans) and the
findings of a whole scan in the tool channel.

Run: python3 -m unittest tests.test_normalise_once -v
Every value is built at run time from parts, so no literal sits in the tree and the tree scan stays clean.
"""
from __future__ import annotations

import base64
import os
import random
import string
import sys
import unittest
import unittest.mock
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402
from maisecrets.detection import leaves  # noqa: E402
from maisecrets.detection import normalise as N  # noqa: E402

RNG = random.Random(129)
ESC = "\x1b"
ZW = "​"
PIECE = 20_000


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(RNG.choice(alphabet) for _ in range(n))


def old_without_decode(text: str, full):
    """without_decode before #129: a second run of every stage but decode."""
    plain = N.normalise(text, tuple(s for s in N.STAGES if s != "decode"))
    return None if plain.text is text or plain.text == full.text else plain


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _wide(s: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s)


def synthetic() -> dict:
    """Texts that each stage changes, alone and mixed; one that only decode changes and one that nothing changes."""
    pw = "Qz8" + _rand(13)
    tok = "gh" + "p_" + _rand(36)
    run = _b64(f"password={pw}")
    hexrun = f"db_password={pw}".encode().hex()
    vcard = "BEGIN:VCARD\nVERSION:3.0\nFN:Test Person\nNOTE:a long note that goes on\n  and on\nEND:VCARD\n"
    t = {
        "nothing": "an ordinary line of text\nand a second one with KEY=value\n",
        "only decode": f"line one\nAUTH={run}\nline three\n",
        "only decode hex": f"blob {hexrun} end\n",
        "ansi": f"token: {tok[:10]}{ESC}[31m{tok[10:]}{ESC}[0m\n",
        "invisible": f"token: {tok[:8]}{ZW}{tok[8:]}\nsoft­hyphen\n",
        "entity": f"AUTH&#61;{run}\nx &amp; y &#27;[1mbold&#x1b;[0m\n",
        "fullwidth": "pass" + "word: " + _wide(pw) + "\n",
        "emphasis": f"**Password:** {pw}\n__Name:__ Test Person\n**Role**: reviewer\n",
        "unfold": vcard,
        "ansi before base64": f"AUTH={ESC}[0m{run}{ESC}[0m\n",
        "zero-width before base64": f"AUTH={ZW}{run}\n",
        "mix": (f"{ESC}[1m**Tok" + f"en:**{ESC}[0m {tok[:5]}{ZW}{tok[5:]} &lt;x&gt; " + _wide("abc") +
                f"\nKEY={run}\nhex {hexrun}\n" + vcard),
        "mix only decode changes after": f"{ESC}[32mPASSED{ESC}[0m\nKEY={_b64('user=x ' + 'password=' + pw)}\n",
        "too long": ESC + "[1m" + "a" * (N.MAX_TEXT + 1),
        "empty": "",
    }
    # many small runs in one text, so the decode budget stops part way
    t["budget"] = " ".join(_b64(f"note number {i} {_rand(20)}") for i in range(N.MAX_CANDIDATES + 20)) + ZW + "\n"
    # random mixes: each a few disguises and runs, in random order
    parts = [lambda: f"{ESC}[3{RNG.randrange(8)}m", lambda: ZW, lambda: "&amp;", lambda: "&#61;", lambda: _wide("Ab1"),
             lambda: "**Secret:** ", lambda: "KEY=" + _b64("password=" + _rand(14)), lambda: "\n",
             lambda: _b64("token " + _rand(30)), lambda: ("api_" + "key=" + _rand(18)).encode().hex(),
             lambda: " plain words ", lambda: f"{ESC}[0m"]
    for i in range(60):
        t[f"random mix {i}"] = "".join(RNG.choice(parts)() for _ in range(RNG.randrange(3, 14))) + "\n"
    return t


def corpus() -> list:
    """(name, text) of the false-positive corpora, the bench bank, the docs in pieces and the synthetic texts."""
    import fp_corpus
    import fp_corpus_forms
    import fp_corpus_pii
    out = []
    for mod in (fp_corpus, fp_corpus_forms, fp_corpus_pii):
        for attr in dir(mod):
            rows = getattr(mod, attr)
            if attr.isupper() and isinstance(rows, list):
                for i, row in enumerate(rows):
                    if isinstance(row, tuple) and len(row) > 1 and isinstance(row[1], str):
                        out.append((f"{mod.__name__}.{attr}[{i}]", row[1].replace("§", "")))
    sys.path.insert(0, str(ROOT))
    from bench.cases import load_bank
    for case in load_bank(ROOT / "bench" / "bank"):
        out.append((f"bank {case['id']}", case["text"]))
    for f in sorted([ROOT / "README.md"] + list((ROOT / "docs").rglob("*"))):
        if f.is_file() and f.suffix in (".md", ".txt", ".json"):
            text = f.read_text(encoding="utf-8")
            for a in range(0, len(text), PIECE):
                out.append((f"{f.name}@{a}", text[a:a + PIECE]))
    out += [(f"synthetic {k}", v) for k, v in synthetic().items()]
    return out


CORPUS = corpus()


class WithoutDecodeTests(unittest.TestCase):
    def assertSameCopy(self, name, new, old):
        self.assertEqual(new is None, old is None, name)
        if new is None:
            return
        self.assertEqual(new.text, old.text, name)
        self.assertEqual(new.starts, old.starts, name)
        self.assertEqual(new.ends, old.ends, name)
        n = len(new.text)
        pairs = [(0, n), (0, 1), (n - 1, n)] + [tuple(sorted(RNG.sample(range(n + 1), 2))) for _ in range(50)]
        for a, b in pairs:
            if 0 <= a < b <= n:
                self.assertEqual(new.span(a, b), old.span(a, b), (name, a, b))

    def test_the_copy_equals_a_second_run_without_decode(self):
        seen = {"plain": 0, "decode changed": 0}
        for name, text in CORPUS:
            full = N.normalise(text)
            new, old = N.without_decode(text, full), old_without_decode(text, full)
            self.assertSameCopy(name, new, old)
            if new is not None:
                seen["plain"] += 1
                if new.text != full.text:
                    seen["decode changed"] += 1
        # not vacuous: the corpus reaches the copy that differs from the full one
        self.assertGreater(seen["plain"], 30, seen)
        self.assertGreater(seen["decode changed"], 30, seen)

    def test_the_none_cases(self):
        t = synthetic()
        for k in ("nothing", "only decode", "only decode hex", "too long", "empty", "ansi"):
            with self.subTest(text=k):
                full = N.normalise(t[k])
                self.assertIsNone(N.without_decode(t[k], full))
        for k in ("ansi before base64", "zero-width before base64", "entity", "mix"):
            with self.subTest(text=k):
                self.assertIsNotNone(N.without_decode(t[k], N.normalise(t[k])))

    def test_a_full_copy_of_other_stages_or_another_text_falls_back(self):
        """A Normalised of a run without some stage, or of another text, holds no usable state: the old run decides."""
        t = synthetic()
        for k in ("mix", "ansi before base64", "entity"):
            text = t[k]
            for stages in (("decode",), ("ansi", "decode"), N.STAGES):
                with self.subTest(text=k, stages=stages):
                    full = N.normalise(text, stages)
                    self.assertSameCopy(k, N.without_decode(text, full), old_without_decode(text, full))
            # an equal text that is not the same object, and another text: each takes the second run
            for other in ("".join(list(text)), t["ansi"], t["only decode"], t["random mix 0"]):
                full = N.normalise(other)
                self.assertSameCopy(k, N.without_decode(text, full), old_without_decode(text, full))

    def test_a_changed_copy_leaves_the_saved_state_alone(self):
        # codex review of #129: the copy gave the saved offset lists themselves, so a caller that changed one changed
        # the next copy of the same full run
        t = synthetic()
        for k in ("ansi before base64", "entity", "mix"):
            with self.subTest(text=k):
                full = N.normalise(t[k])
                first = N.without_decode(t[k], full)
                if first.starts:
                    first.starts[0], first.ends[0] = -1, -1
                self.assertSameCopy(k, N.without_decode(t[k], full), old_without_decode(t[k], full))

    def test_the_copy_runs_no_stage_again(self):
        # codex review of #129: the tests above pass with the second run too; this one fails with it
        t = synthetic()
        for k in ("ansi before base64", "entity", "mix"):
            with self.subTest(text=k):
                full = N.normalise(t[k])
                want = old_without_decode(t[k], full)
                with unittest.mock.patch.object(N, "normalise", side_effect=AssertionError("a second run")):
                    got = N.without_decode(t[k], full)
                self.assertSameCopy(k, got, want)
                self.assertIsNone(full.before_decode, "the state is handed over once")

    def test_a_run_without_decode_keeps_no_state(self):
        # codex review of #129: the second run kept the source text in a slot that nobody reads
        t = synthetic()
        no_decode = tuple(st for st in N.STAGES if st != "decode")
        for k in ("ansi before base64", "mix"):
            with self.subTest(text=k):
                self.assertIsNone(N.normalise(t[k], no_decode).before_decode)
                full = N.normalise(t[k])
                full.before_decode = None                       # the fallback: a second run
                copy = N.without_decode(t[k], full)
                self.assertIsNotNone(copy)
                self.assertIsNone(copy.before_decode)

    def test_a_str_subclass_runs_the_stages_again(self):
        class Text(str):
            pass
        t = synthetic()
        for k in ("ansi before base64", "mix"):
            text = Text(t[k])
            full = N.normalise(text)
            self.assertIsNone(full.before_decode, "a subclass keeps no state")
            self.assertSameCopy(k, N.without_decode(text, full), old_without_decode(text, full))

    def test_a_whole_scan_finds_the_same(self):
        def hits(text):
            return [(m.kind, m.type, m.value, m.start, m.end) for m in detect.findings(text, channel="tool")]
        scanned = 0
        for name, text in CORPUS:
            if len(text) > N.MAX_TEXT or N.normalise(text).text is text:
                continue   # the cleaned copy returns before without_decode
            scanned += 1
            new = hits(text)
            with mock.patch.object(N, "without_decode", old_without_decode):
                old = hits(text)
            self.assertEqual(new, old, name)
        self.assertGreater(scanned, 5)

    def test_a_record_scan_finds_the_same(self):
        from maisecrets.detection import Active, Detector
        det = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="normalise once"))
        t = synthetic()
        obj = {"a": t["ansi before base64"], "b": [t["mix"], t["entity"]], "c": {"d": t["zero-width before base64"]},
               "e": t["only decode"]}

        def hits():
            return [(repr(leaf), m.kind, m.type, m.value, m.start, m.end)
                    for leaf, m in leaves.findings_by_leaf(det, obj, channel="tool")]
        new = hits()
        with mock.patch.object(N, "without_decode", old_without_decode):
            old = hits()
        self.assertEqual(new, old)
        self.assertTrue(new)


if __name__ == "__main__":
    unittest.main()
