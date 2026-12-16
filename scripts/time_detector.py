#!/usr/bin/env python3
"""The CPU time of one checkout's detector on fixed texts, for the release gate.

    python3 -I scripts/time_detector.py CHECKOUT TEXT_FILE
    python3 -I scripts/time_detector.py --prompt-pair BASE CANDIDATE TEXT_FILE [PAIRS N]

The first form prints one JSON line: {"tool_1mb": s, "one_line": s}, each CPU time of this process
(time.process_time), the median of five runs after a warm-up. `one_line` is 62 KB of the text as one JSON line with
a field label over its content, the shape of a model request that stopped at a gateway's deadline (ai-gateway
#1832). CPU time counts this process only, so another program on the machine changes it less than the wall clock;
the gate still measures base and candidate in turns and reports the load average. TEXT_FILE is the same file for
both checkouts, so they scan the same characters.

The second form times a short prompt in ms. One prompt takes less than 1 ms, and on the reference host the CPU time
of the same code moved by up to 42 % between processes a few minutes apart, while the load stayed at 1 (most likely
the cache and the memory of the processor, which it shares with other machines). The median of 3 rounds of one block
of 200 prompts in each process gave ratios up to 1.38 between equal code. So two worker processes, one for each
checkout, load once and then run PAIRS blocks of N prompts in turns, and the ratio is the median of candidate/base
over the pairs: a slow phase meets both blocks of a pair. Equal code gave 0.94 to 1.04 in 12 runs of 9 s.

Standard library only; no home folder is read.
"""
from __future__ import annotations

import json
import statistics
import subprocess
import sys
import time

PROMPT = "please check the deploy, it fails since this morning with a timeout on the build step " * 3


PAIRS, N = 20, 500


def _detector(checkout: str):
    sys.path.insert(0, checkout)
    from maisecrets.detection import NO_REFERENCES, NO_SOURCES, Active, Detector, Host
    from maisecrets.detection.regions import resolve
    languages = resolve({"regions": ["de", "us"]}, locale="C").languages   # each checkout's own default
    return Detector(regions=Active(regions=("generic", "de", "us"), languages=languages, source="time"),
                    sources=NO_SOURCES, references=NO_REFERENCES, host=Host(user="time", year=2026))


def _prompt_worker(checkout: str, text_file: str) -> int:
    """Reads a count per line and answers the CPU ms per prompt of that many prompts."""
    det = _detector(checkout)
    det.findings(open(text_file, encoding="utf-8").read()[:20000], channel="tool", path="")
    for _ in range(200):
        det.findings(PROMPT, channel="prompt", path="")
    print("ready", flush=True)
    for line in sys.stdin:
        n = int(line)
        t0 = time.process_time()
        for _ in range(n):
            det.findings(PROMPT, channel="prompt", path="")
        print((time.process_time() - t0) / n * 1000, flush=True)
    return 0


def prompt_pair(base: str, cand: str, text_file: str, pairs: int = PAIRS, n: int = N) -> dict:
    """The short prompt of both checkouts in turns: {"base": ms, "candidate": ms, "ratio": median of the pairs}."""
    procs = [subprocess.Popen([sys.executable, "-I", __file__, "--prompt-worker", c, text_file],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for c in (base, cand)]
    try:
        for p in procs:
            if p.stdout.readline().strip() != "ready":
                raise SystemExit("a prompt worker did not start")

        def block(p) -> float:
            p.stdin.write(f"{n}\n")
            p.stdin.flush()
            return float(p.stdout.readline())
        b, c = [], []
        for i in range(pairs):   # who goes first changes each pair
            if i % 2:
                c.append(block(procs[1]))
                b.append(block(procs[0]))
            else:
                b.append(block(procs[0]))
                c.append(block(procs[1]))
    finally:
        for p in procs:
            p.stdin.close()
            p.wait()
    return {"base": round(statistics.median(b), 4), "candidate": round(statistics.median(c), 4),
            "ratio": round(statistics.median(x / y for x, y in zip(c, b)), 4)}


def main(argv: list[str]) -> int:
    if argv[:1] == ["--prompt-worker"]:
        return _prompt_worker(*argv[1:])
    if argv[:1] == ["--prompt-pair"]:
        base, cand, text_file, *size = argv[1:]
        print(json.dumps(prompt_pair(base, cand, text_file, *map(int, size))))
        return 0
    checkout, text_file = argv
    det = _detector(checkout)
    text = open(text_file, encoding="utf-8").read()
    det.findings(text[:20000], channel="tool", path="")   # loads and compiles the rules: not part of a scan
    runs = []
    for _ in range(5):
        t0 = time.process_time()
        det.findings(text, channel="tool", path="")
        runs.append(time.process_time() - t0)
    head, content = '{"messages": [{"role": "system", "content": "x"}, {"role": "user", "content": ', \
        json.dumps(text[:60_000])
    doc = head + content + "}]}"
    fields = [(len(head) + 1, len(head) + len(content) - 1, ("messages", 1, "content"))]
    det.findings(doc, channel="prompt", fields=fields)
    one = []
    for _ in range(5):
        t0 = time.process_time()
        det.findings(doc, channel="prompt", fields=fields)
        one.append(time.process_time() - t0)
    print(json.dumps({"tool_1mb": round(statistics.median(runs), 3), "one_line": round(statistics.median(one), 3)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
