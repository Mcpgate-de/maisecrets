"""What a hook process pays before its first scan. Each hook call is a new process, so the import of maisecrets.hooks
is paid on every event. A module-level regex is compiled at its first use (detect._LazyRx): the import compiled 165
regexes before (24.5 ms in the profile of 2026-10-16, scripts/profile_hook.py) and most texts need few of them.

Run: python3 -m unittest tests.test_hook_start -v
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one

from maisecrets import detect  # noqa: E402

# a new process counts the compilations of the import; the compiler of re is wrapped before anything is loaded
_COUNT = r"""
import sys
sys.path.insert(0, sys.argv[1])
try:
    from re import _compiler as sre
except ImportError:
    import sre_compile as sre
orig, seen = sre.compile, []

def counting(*a, **k):
    # only the compilations that maisecrets asks for: the standard library's own differ by version (Gate B review:
    # 31 on Python 3.9, 33 on 3.11, about 15 on 3.14)
    f = sys._getframe(1)
    while f is not None and f.f_globals.get("__name__", "").split(".")[0] in ("re", "sre_compile", "sre_parse"):
        f = f.f_back
    if f is not None and f.f_globals.get("__name__", "").startswith("maisecrets"):
        seen.append(f.f_globals["__name__"])
    return orig(*a, **k)

sre.compile = counting
import maisecrets.hooks  # noqa: F401
print(len(seen))
"""

# the module-level names of detect and hooks that hold a compiled pattern, also inside a tuple, list or dict
_EAGER = r"""
import re, sys
sys.path.insert(0, sys.argv[1])
from maisecrets import detect, hooks

def patterns(value, depth=0):
    if isinstance(value, re.Pattern):
        yield value
    elif depth < 3 and isinstance(value, (tuple, list, set, frozenset)):
        for x in value:
            yield from patterns(x, depth + 1)
    elif depth < 3 and isinstance(value, dict):
        for x in value.values():
            yield from patterns(x, depth + 1)
print(sorted(m.__name__ + "." + k for m in (detect, hooks) for k, v in vars(m).items()
             if any(True for _ in patterns(v))))
"""


class ImportCompilesLittleTests(unittest.TestCase):
    def test_the_import_of_the_hooks_compiles_at_most_15_regexes_of_maisecrets(self):
        r = subprocess.run([sys.executable, "-c", _COUNT, str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLessEqual(int(r.stdout), 12, "a module-level re.compile in detect.py or hooks.py: use _LazyRx")

    def test_every_module_level_regex_of_detect_and_hooks_is_lazy(self):
        # also a pattern inside a module-level tuple, list or dict (Gate A review: _LIT_FORMS and _WINDOWED). In a new
        # process right after the import: the caches that the scans fill later hold compiled patterns on purpose
        r = subprocess.run([sys.executable, "-c", _EAGER, str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "[]")


# the network modules a hook process loads at its start: urllib.request, http.client, ssl and the email parser cost
# about 10 ms of each hook call (#129); a hook loads them only when a source is set and it asks or prepares it
_NETWORK = r"""
import sys
sys.path.insert(0, sys.argv[1])
import maisecrets.hooks, maisecrets.settings, maisecrets.remote_layer  # noqa: E401,F401
print(" ".join(m for m in ("http.client", "urllib.request", "ssl", "email.parser") if m in sys.modules))
"""


class ImportLoadsNoNetworkModuleTests(unittest.TestCase):
    def test_the_import_of_the_hooks_loads_no_network_module(self):
        r = subprocess.run([sys.executable, "-c", _NETWORK, str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout.strip(), "", "a module-level import of a network module is back")

    def test_the_connection_classes_are_made_at_their_first_use_and_a_patch_wins(self):
        import http.client
        import unittest.mock
        from maisecrets.detection import remote
        pinned = remote._PinnedConnection
        self.assertTrue(issubclass(pinned, http.client.HTTPConnection))
        self.assertIs(remote._conn("_PinnedConnection"), pinned)
        self.assertTrue(issubclass(remote._conn("_UnixConnection"), http.client.HTTPConnection))
        stand_in = type("StandIn", (), {})
        with unittest.mock.patch.object(remote, "_PinnedConnection", stand_in):
            self.assertIs(remote._conn("_PinnedConnection"), stand_in)
        with unittest.mock.patch.object(remote, "_PinnedConnection", None):
            self.assertIsNone(remote._conn("_PinnedConnection"), "a patch to None wins too")
        self.assertIs(remote._conn("_PinnedConnection"), pinned)
        with self.assertRaises(AttributeError):
            remote._NoSuchConnection  # noqa: B018
        import pickle
        self.assertIs(pickle.loads(pickle.dumps(pinned)), pinned)

    def test_first_probes_in_threads_build_one_opener(self):
        import threading
        import time
        import unittest.mock
        from maisecrets import ner_setup
        saved = list(ner_setup._OPENERS)
        self.addCleanup(lambda: (ner_setup._OPENERS.clear(), ner_setup._OPENERS.extend(saved)))
        ner_setup._OPENERS.clear()
        made, real = [], ner_setup._new_opener

        def slow():
            time.sleep(0.05)
            made.append(1)
            return real()
        from concurrent.futures import ThreadPoolExecutor
        gate = threading.Barrier(6)

        def first(_i):
            gate.wait()
            return ner_setup._opener()
        with unittest.mock.patch.object(ner_setup, "_new_opener", slow), ThreadPoolExecutor(6) as pool:
            seen = list(pool.map(first, range(6)))       # a failed worker raises here
        self.assertEqual(len(seen), 6)
        self.assertEqual(len(made), 1)
        self.assertEqual(len({id(o) for o in seen}), 1)
        import urllib.request
        redirect = [h for h in seen[0].handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertEqual(len(redirect), 1)
        self.assertIsNone(redirect[0].redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1:9/x"))
        # a proxy of the environment would come in through the default ProxyHandler: the opener has the empty one
        with unittest.mock.patch.object(urllib.request, "getproxies", lambda: {"http": "http://192.0.2.1:3128"}):
            opener = ner_setup._new_opener()
        proxies = [h.proxies for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
        self.assertEqual(proxies, [], "the probe goes through a proxy")

    def test_first_requests_in_threads_and_a_patch_before_the_first_use_get_one_class(self):
        # Gates of #129: two first requests made two classes, and a patch before the first use left a new class behind
        r = subprocess.run([sys.executable, "-c", _FIRST_USE, str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout.split(), ["True", "1", "True"])


_FIRST_USE = r"""
import sys, threading, unittest.mock
sys.path.insert(0, sys.argv[1])
from maisecrets.detection import remote
assert "http.client" not in sys.modules
patcher = unittest.mock.patch.object(remote, "_UnixConnection", object)
patcher.start()
original = patcher.temp_original           # the class the patch found: the first use
patcher.stop()
# after the patch the module gives that same class, by name and through _conn
print(remote._UnixConnection is original and remote._conn("_UnixConnection") is original)
remote._CONNECTIONS.clear()            # the first use again, with a wide window: each maker sleeps
make = remote._connection_classes
remote._connection_classes = lambda: (__import__("time").sleep(0.05), make())[1]
from concurrent.futures import ThreadPoolExecutor
gate = threading.Barrier(8)

def first(_i):
    gate.wait()
    return remote._conn("_PinnedConnection")
with ThreadPoolExecutor(8) as pool:
    seen = list(pool.map(first, range(8)))   # a failed worker raises here
assert len(seen) == 8
print(len(set(map(id, seen))), remote._PinnedConnection is seen[0])
"""


class LazyRxTests(unittest.TestCase):
    def test_it_acts_as_the_pattern_and_compiles_once(self):
        from unittest import mock
        calls = []
        real = re.compile

        def counting(*a):
            calls.append(a)
            return real(*a)
        with mock.patch.object(re, "compile", counting):
            self.check_pattern()
        self.assertEqual(len(calls), 1, "one compilation")

    def check_pattern(self):
        rx = detect._LazyRx(r"(?P<w>[a-z]+)(\d)", re.I)
        self.assertEqual(rx.pattern, r"(?P<w>[a-z]+)(\d)")
        self.assertNotIn("_rx", vars(rx), "the source is read without a compilation")
        self.assertEqual(rx.search("-- Ab1 --").span(), (3, 6))
        compiled = vars(rx)["_rx"]
        self.assertEqual(rx.flags, compiled.flags)
        self.assertEqual((rx.groups, rx.groupindex), (2, {"w": 1}))
        self.assertEqual([m.group() for m in rx.finditer("a1 b2")], ["a1", "b2"])
        self.assertEqual(rx.sub("x", "a1 b2"), "x x")
        self.assertEqual(rx.match("c3").group("w"), "c")
        self.assertIsNone(rx.fullmatch("c3d"))
        self.assertEqual(rx.findall("a1"), [("a", "1")])
        self.assertEqual(rx.split("a1 b2"), ["", "a", "1", " ", "b", "2", ""])
        self.assertIs(vars(rx)["_rx"], compiled)


class KeywordGateTests(unittest.TestCase):
    """detect._scan runs a rule with keywords only when the text holds one of them. A keyword search runs over the
    whole text, and the 652 keywords of the rules are 519 texts: each is searched once per text."""

    class Counting(str):
        def __new__(cls, text: str, log: list):
            obj = super().__new__(cls, text)
            obj.log = log
            return obj

        def __contains__(self, k) -> bool:
            self.log.append(k)
            return super().__contains__(k)

    def test_the_gate_says_what_any_says_and_searches_each_keyword_once(self):
        log: list = []
        low = self.Counting("the password of the db and a token", log)
        known: dict = {}
        cases = [("api_key", "secret"), ("token",), ("secret", "password"), ("api_key", "token"), ("secret",),
                 ("x-api", "api_key")]
        for kws in cases:
            self.assertEqual(detect._any_keyword(kws, low, known), any(k in str(low) for k in kws), kws)
        self.assertEqual(sorted(log), sorted({"api_key", "secret", "token", "password", "x-api"}))

    def test_a_scan_searches_each_keyword_once(self):
        log: list = []
        real = detect._any_keyword

        def spy(keywords, low, known):
            before = set(known)
            out = real(keywords, low, known)
            log.extend(k for k in known if k not in before)
            return out
        from unittest import mock
        with mock.patch.object(detect, "_any_keyword", spy):
            detect.scan("deploy the service with a token and the api key for the build " * 20, channel="tool")
        self.assertTrue(log)
        self.assertEqual(len(log), len(set(log)))


if __name__ == "__main__":
    unittest.main()
