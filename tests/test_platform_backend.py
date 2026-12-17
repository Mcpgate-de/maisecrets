"""Round trip on the native backend of THIS machine (keychain, Credential Locker, encrypted file).

Runs in CI on the macOS and Windows runners of GitHub and on the Linux runner of GitLab. Uses its
own vault home so it never touches a developer's real store (the service name is derived from the
home path).
"""
import os
import secrets
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402  first: a temp vault home, never the real one

from maisecrets import vault  # noqa: E402


@unittest.skipUnless(os.environ.get("MAISECRETS_NATIVE_BACKEND_TEST") == "1" or os.environ.get("CI"),
                     "touches the real store of this user; set MAISECRETS_NATIVE_BACKEND_TEST=1")
class PlatformBackendTests(unittest.TestCase):
    def setUp(self):
        # this test uses the real store on purpose: the keychain of macOS lives in the home the run started with, not in
        # the temp home of tests/_isolate.py (#212)
        from unittest import mock
        env = mock.patch.dict(os.environ, {"HOME": _isolate.REAL_HOME, "USERPROFILE": _isolate.REAL_HOME}
                              if os.name == "nt" else {"HOME": _isolate.REAL_HOME})
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        # the fingerprint key is a store item too; without this every run left one behind
        try:
            vault.Vault({"backend": "keychain"}).backend.delete(vault.FP_KEY_ENTRY)
        except Exception:  # noqa: BLE001
            pass

    def test_native_backend_round_trip(self):
        v = vault.Vault({"backend": "keychain"})   # resolves to the platform default
        name = type(v.backend).__name__
        value = "glpat-" + "PlatformSmoke0123456789ab"
        e = v.put(value, "SECRET", "gitlab-pat")
        self.assertEqual(v.get(e.key, human=True), (value, "ok"), name)
        v._index["entries"][e.key]["expires"] = 0
        v._save_index()
        self.assertEqual(v.get(e.key, human=True), (None, "expired"), name)
        self.assertIsNone(v.backend.get(e.key), name)
        # a value with an umlaut and a quote comes back equal (the keychain printed hex before)
        e2 = v.put("pässwörd'\"" + "Q9z-2026", "SECRET", "manual")
        self.assertEqual(v.get(e2.key, human=True)[0], "pässwörd'\"" + "Q9z-2026", name)
        v.backend.delete(e2.key)
        print(f"native backend on {sys.platform}: {name} ok")


# the HRESULT of "Element not found" (0x80070490): the store reads only this code as "no such item"
NOT_FOUND = "0x80070490"


@unittest.skipUnless(sys.platform == "win32" and os.environ.get("MAISECRETS_LOCKER_CODES_TEST") == "1",
                     "a real Credential Locker: its Windows step in GitHub sets MAISECRETS_LOCKER_CODES_TEST=1")
class LockerCodesTests(unittest.TestCase):
    """#155: the codes a real Credential Locker gives for an item that is not there. The store code reads only
    "Element not found" as absent (exit 44 of its scripts); any other code makes a read, a delete or a listing fail.
    Synthetic item names under the resource of this temp home, beside a synthetic item that is there (the usual
    case: the store holds other items), each deleted at the end."""

    def setUp(self):
        self.b = vault.WindowsVaultBackend()
        self.key, self.other = (f"SECRET_c{900000000 + secrets.randbelow(10 ** 8)}" for _ in range(2))
        self.addCleanup(self._drop, self.key)
        self.addCleanup(self._drop, self.other)
        # one synthetic item that is there, as in a store in use
        self.b.put(self.other, "locker-probe-" + secrets.token_hex(8))

    def _drop(self, key):
        try:
            self.b.delete(key)
        except Exception:  # noqa: BLE001 - the cleanup of a test that failed
            pass

    def codes(self, script: str) -> str:
        """The HRESULT of each exception in the chain of `script`'s error, or "no error"."""
        r = self.b._ps("try { " + script + " } catch { $e = $_.Exception; $h = @(); while ($e) { "
                       "$h += ('0x{0:X8}' -f $e.HResult); $e = $e.InnerException }; "
                       "[Console]::Out.Write($h -join ' '); exit 0 }; [Console]::Out.Write('no error')")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_a_missing_item_gives_element_not_found(self):
        res, key = vault.SERVICE, self.key
        # a resource with no item at all: the listing of an empty store
        empty = f"{res}-empty-{secrets.token_hex(4)}"
        seen = {
            "Retrieve of a missing item": self.codes(f"$v.Retrieve('{res}', '{key}') | Out-Null"),
            "FindAllByResource of an empty resource": self.codes(f"$v.FindAllByResource('{empty}') | Out-Null"),
            # recorded, not checked: the store reaches Remove only after a Retrieve that worked (an item another
            # process removed in between); a credential that was never added is the nearest a test can get
            "Remove of an item never added": self.codes(
                f"$v.Remove((New-Object Windows.Security.Credentials.PasswordCredential('{res}', '{key}', 'x')))"),
        }
        # an annotation: the public API of the run serves it without a token (#155 records the observed codes)
        print("::notice title=Credential Locker codes::" + "; ".join(f"{k}: {v}" for k, v in seen.items()),
              flush=True)
        for call in ("Retrieve of a missing item", "FindAllByResource of an empty resource"):
            self.assertIn(NOT_FOUND, seen[call].split(), f"{call}: {seen[call]}")

    def test_the_store_reads_a_missing_item_as_absent(self):
        self.assertIsNone(self.b.get(self.key))
        self.assertEqual(self.b.get_many([self.key, self.other]).keys(), {self.other})
        self.b.delete(self.key)                      # the wanted end state: no error
        self.assertIn(self.other, self.b.keys())
        self.assertNotIn(self.key, self.b.keys())

    def test_a_synthetic_value_round_trips_and_goes(self):
        value = "locker-probe-" + secrets.token_hex(8)
        self.b.put(self.key, value)
        self.assertEqual(self.b.get(self.key), value)
        self.assertEqual(self.b.get_many([self.key]), {self.key: value})
        self.assertIn(self.key, self.b.keys())
        self.b.delete(self.key)
        self.assertIsNone(self.b.get(self.key))
        self.assertNotIn(self.key, self.b.keys())
        self.assertIn(self.other, self.b.keys(), "only its own item went")

if __name__ == "__main__":
    unittest.main()
