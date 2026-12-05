"""One shared Detector gives each text the same findings from many threads as from one call each (#162).

A host on a free-threaded Python (3.14t) can run findings() of independent texts in parallel threads over one
Detector; the gateway measured 6 to 7.5 times the throughput on 8 cores. That is safe only when no lazy state of the
detector or of a module is handed out half built while another thread builds it. The race would show on a cold
process, so each run is a fresh process: one scans the corpus serially, the others scan it from 8 threads at once
(each thread in its own order, all starting together), and every thread's findings must equal the serial ones, text by
text (rule, type, span). On a build with the GIL the threads still interleave (switch interval 1 us), so the test runs
there too; on a free-threaded build it is the real proof.

The same proof runs for findings_by_leaf over JSON objects (the gateway's shapes and a mail list with header values),
with long numbers read as text and a third of the objects with a far deadline.

What it catches: state that two scans share while they run (a shared hit list failed every run, 2026-12-04). What
it does not catch reliably (it scans with findings() on the tool channel, a third of the texts with a field and a
far deadline): a lazy cache that is published before it is filled, when filling takes microseconds (such
a mutation of the public test values passed three runs). A cache is therefore built whole and stored in one step.

The corpus is the synthetic gateway corpus (bench/gatewaygen.py) and a few texts with synthetic secrets, built at run
time. The store is a temp home (tests/_isolate.py), never the real one. No value is printed or compared, only spans.

Run: python3 -m unittest tests.test_one_detector_many_threads -v      (and with python3.14t)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FREE = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
# a free-threaded build: the real proof, 8 threads in 3 fresh processes (a race of a lazy start shows in some of them).
# With the GIL the threads only interleave; a light run is enough there. The full form under the GIL ran 325 to 442 s on
# the Windows runner and its switch interval of 1 us starved the timeouts of test files beside it (!829)
THREADS = 8 if FREE else 4
COLD_RUNS = 3 if FREE else 1

CHILD = r'''
import json, os, random, string, sys, threading
sys.path.insert(0, sys.argv[1])
from bench import gatewaygen as G
from maisecrets.detection import Active, Detector, Host, NO_SOURCES

from maisecrets.detection.leaves import findings_by_leaf
from maisecrets.detection.deadline import ScanIncomplete
r = random.Random(162)
tok = lambda n: "".join(r.choice(string.ascii_letters + string.digits) for _ in range(n))

def corpus():
    texts = [c["text"] for c in G.generate(40)]
    texts += [f"ghp_{tok(36)} and the deploy key", f"password = {tok(18)}!", f"token: glpat-{tok(20)}",
              f"IBAN DE89 3704 0044 0532 0130 00 for invoice {tok(6)}", "a text with no value at all"]
    return texts

def objects():
    # the gateway's shapes as objects, and a mail list whose header values carry a label of their own
    objs = [json.loads(c["text"]) for c in G.generate(40)]
    objs.append({"messages": [{"payload": {"headers": [{"name": "From", "value": f"ops{i}@example.org"},
                                                        {"name": "X-Token", "value": f"glpat-{tok(20)}"}]},
                               "snippet": f"password: {tok(14)}!", "size": 4111111111111111 + i} for i in range(12)]})
    objs.append({"a": "no value at all", "n": [1, 2, 3]})
    # a card stored as a number (numbers=True reads it), and an object whose deadline has passed (ScanIncomplete;
    # it stops before the first rule, so it compares no partial findings, only that no thread takes another's deadline)
    objs.append({"payment": {"card_number": card(), "holder_ref": tok(8)}})
    objs.append({"late": True, "note": f"password: {tok(14)}!"})
    return objs

def card():
    digits = [4, 9] + [r.randrange(10) for _ in range(13)]
    total = sum(d if i % 2 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return int("".join(map(str, digits)) + str(-total % 10))

def found(det, item):
    # every third item also with a far deadline (and a text with a field over all of it): the deadline= and fields=
    # paths; an object is read with its long numbers as text
    third = len(json.dumps(item)) % 3 == 0
    if MODE == "leaf":
        late = isinstance(item, dict) and item.get("late")
        extra = {"deadline": 0.0} if late else {"deadline": 1e12} if third else {}
        try:
            return [[list(leaf.path), m.kind, m.type, m.start, m.end]
                    for leaf, m in findings_by_leaf(det, item, channel="tool", numbers=True, **extra)]
        except ScanIncomplete as e:
            return [["incomplete", e.reason, len(e.findings), len(e.read or [])]]
    extra = {"fields": [(0, len(item), ("record", "password"))], "deadline": 1e12} if third else {}
    return [[m.kind, m.type, m.start, m.end] for m in det.findings(item, channel="tool", **extra)]

MODE = sys.argv[5]
texts = objects() if MODE == "leaf" else corpus()
det = Detector(regions=Active(regions=("generic", "de"), languages=("en", "de"), source="test"),
               sources=NO_SOURCES, host=Host(user="", year=None))
if sys.argv[2] == "serial":
    print(json.dumps([found(det, t) for t in texts]))
    sys.exit(0)
n = int(sys.argv[3])
sys.setswitchinterval(float(sys.argv[4]))
start, out, errors = threading.Barrier(n), [None] * n, []
def run(k):
    try:
        order = list(range(len(texts)))
        random.Random(k).shuffle(order)
        start.wait(timeout=120)
        got = [None] * len(texts)
        for i in order:
            got[i] = found(det, texts[i])
        out[k] = got
    except BaseException as e:
        errors.append(repr(e))
threads = [threading.Thread(target=run, args=(k,)) for k in range(n)]
for t in threads:
    t.start()
for t in threads:
    t.join(timeout=600)
gil = getattr(sys, "_is_gil_enabled", lambda: True)()
print(json.dumps({"errors": errors, "alive": sum(t.is_alive() for t in threads), "out": out, "gil": gil}))
'''


def _child(*args) -> str:
    home = tempfile.mkdtemp(prefix="ms-threads-")
    Path(home, "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}', encoding="utf-8")
    env = dict(os.environ, MAISECRETS_HOME=home, PYTHONHASHSEED="0")
    try:
        r = subprocess.run([sys.executable, "-c", CHILD, str(ROOT), *args], capture_output=True, text=True, env=env,
                           timeout=900)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    if r.returncode != 0:
        raise AssertionError(f"the child exited {r.returncode}: {r.stderr[-2000:]}")
    return r.stdout


class OneDetectorManyThreadsTests(unittest.TestCase):
    def test_each_thread_finds_in_each_text_what_one_call_finds(self):
        self._same_from_threads("text")

    def test_each_thread_finds_in_each_object_what_one_findings_by_leaf_finds(self):
        self._same_from_threads("leaf")

    def _same_from_threads(self, mode):
        serial = json.loads(_child("serial", "0", "0", mode))
        self.assertGreater(sum(map(len, serial)), 100, "the corpus must give findings to compare")
        if mode == "leaf":   # the premises: a card read from a number, and a scan stopped by its deadline
            self.assertIn("CARD", [f[2] for found in serial for f in found])
            self.assertIn("incomplete", [f[0] for found in serial for f in found])
        for run in range(COLD_RUNS):
            got = json.loads(_child("threads", str(THREADS), "1e-6" if FREE else "1e-4", mode))
            self.assertEqual(got["errors"], [], f"run {run}: a thread raised")
            self.assertEqual(got["alive"], 0, f"run {run}: a thread did not end")
            self.assertEqual(len(got["out"]), THREADS)
            if FREE:   # a free-threaded build: the import kept the GIL off
                self.assertFalse(got["gil"], "importing maisecrets switched the GIL on")
            for k, texts in enumerate(got["out"]):
                for i, (mine, one) in enumerate(zip(texts, serial)):
                    self.assertEqual(mine, one, f"{mode} run {run}, thread {k}, item {i}: other findings than one call")


if __name__ == "__main__":
    unittest.main()
