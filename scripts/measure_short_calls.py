"""Measure many short calls of findings(), the shape of a mail list's header values (#160).

    python3 scripts/measure_short_calls.py [--messages 25] [--runs 5] [--profile]

A gateway calls findings("value: <header value>", fields=[(7, end, path)]) once per header value. The script builds
a synthetic list (names and addresses at example.com, subjects, dates, message ids), and prints the median time of:
each value as one call with fields=, the same without fields=, and one call over all values joined by blank lines
(a lower bound for a batch, not the same findings). --added counts the values where fields= adds a finding: since
#160 the label `headers` is no label, so this count is 0 by design; compare with a base revision for the old label.
--profile prints the top functions of one run by own time. The store is a fresh temp directory, removed at the end;
nothing but times and counts is printed.
"""
from __future__ import annotations

import argparse
import atexit
import os
import shutil
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FIRST = ["Anna", "Ben", "Clara", "David", "Eva", "Felix", "Greta", "Hannes", "Ida", "Jonas"]
LAST = ["Muster", "Beispiel", "Probe", "Testmann", "Vorlage"]
WORDS = ["Angebot", "Termin", "Rechnung", "Projekt", "Update", "Frage", "Bericht", "Planung", "Freigabe", "Notiz"]


def header_values(messages: int) -> list[str]:
    rnd = random.Random(7)
    out = []
    for i in range(messages):
        def person():
            f, n = rnd.choice(FIRST), rnd.choice(LAST)
            return f"{f} {n} <{f.lower()}.{n.lower()}@example.com>"
        out += [person(), person(), f"{rnd.choice(WORDS)} {rnd.choice(WORDS)} {i}",
                f"Thu, {1 + i % 28} Dec 2026 {i % 24:02d}:{i % 60:02d}:00 +0100",
                f"<msg-{i:04d}.{rnd.getrandbits(32):08x}@mail.example.com>",
                "text/html; charset=UTF-8", "1.0", "quoted-printable",
                f"by mx.example.com with SMTP id t{i}; Thu, {1 + i % 28} Dec 2026",
                person(), f"{rnd.choice(WORDS)} {i}", "<list.example.com>", "bulk", "auto-generated",
                f"Re: {rnd.choice(WORDS)} {i}"]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--messages", type=int, default=25)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--profile", action="store_true")
    ap.add_argument("--added", action="store_true", help="count the findings that only the fields= scan adds")
    a = ap.parse_args(argv)
    home = tempfile.mkdtemp(prefix="ms-short-")
    atexit.register(shutil.rmtree, home, True)   # the temp home goes when the run ends
    Path(home, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')
    os.environ["MAISECRETS_HOME"] = home
    sys.path.insert(0, str(ROOT))
    from maisecrets.detection import core

    values = header_values(a.messages)
    calls = []
    for i, v in enumerate(values):
        key = "value: " + v
        calls.append((key, [(7, len(key), ("payload", "headers", i, "value"))]))
    joined = "\n\n".join(values)

    def each(with_fields: bool):
        return [core.findings(k, channel="tool", fields=f if with_fields else None) for k, f in calls]

    def one():
        return core.findings(joined, channel="tool")

    each(True)   # warm up: rules, caches
    rows = []
    for name, fn in (("one call per value, fields=", lambda: each(True)),
                     ("one call per value, no fields", lambda: each(False)),
                     ("one call over all values joined", one)):
        times = []
        for _ in range(a.runs):
            t = time.perf_counter()
            fn()
            times.append(time.perf_counter() - t)
        rows.append((name, statistics.median(times)))
    print(f"{len(values)} values, {sum(len(v) for v in values):,} characters, {a.runs} runs, median:")
    for name, t in rows:
        print(f"  {name:34} {t * 1000:9.1f} ms  ({t * 1e6 / len(values):7.1f} us per value)")
    hits = sum(len(x) for x in each(True))
    print(f"  findings with fields=: {hits}")
    if a.added:   # the findings that the scan of "<label>: <value>" adds to the scan of the text alone
        from collections import Counter
        added, kinds = 0, Counter()
        for w, wo in zip(each(True), each(False)):
            plain = {(m.type, m.start, m.end) for m in wo}
            new = [m for m in w if (m.type, m.start, m.end) not in plain]
            added += bool(new)
            kinds.update(m.type for m in new)
        print(f"  values where fields= adds a finding: {added} of {len(values)}; types: {dict(kinds) or 'none'}")
    if a.profile:
        import cProfile
        import pstats
        pr = cProfile.Profile()
        pr.enable()
        each(True)
        pr.disable()
        pstats.Stats(pr).sort_stats("tottime").print_stats(20)
    return 0


if __name__ == "__main__":
    sys.exit(main())
