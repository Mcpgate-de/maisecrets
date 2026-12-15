"""scripts/_cpus.py: the worker counts of the replay, the unit runner and the tree scan follow the CPU quota of the
cgroup, not the CPUs of the host (#122: 8 on the runner, a quota of 7, and six jobs at once)."""
import importlib.util
import inspect
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir
sys.path.insert(0, str(ROOT / "scripts"))
import _cpus  # noqa: E402


def _load(name):
    """A script as a module. scan_tree sets its own temp home in os.environ at import: the environment is put back, or
    every later test of a single-process run (unittest discover) runs in that home and fails the hygiene check."""
    spec = importlib.util.spec_from_file_location(f"_cpus_test_{name}", ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ):
        spec.loader.exec_module(module)
    return module


class QuotaTests(unittest.TestCase):
    def tree(self, self_cgroup, files):
        """A fake /sys/fs/cgroup and /proc/self/cgroup: `files` maps a path under the root to its text."""
        d = Path(tempfile.mkdtemp(prefix="maisecrets-cpus-"))
        self.addCleanup(shutil.rmtree, d, True)
        root = d / "cgroup"
        root.mkdir()
        for rel, text in files.items():
            f = root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text + "\n")
        sc = d / "self"
        if self_cgroup is not None:
            sc.write_text(self_cgroup + "\n")
        return {"root": str(root), "self_cgroup": str(sc)}

    def test_v2_in_a_private_namespace_reads_the_root_and_rounds_up(self):
        for text, want in (("700000 100000", 7), ("150000 100000", 2), ("10000 100000", 1)):
            with self.subTest(text=text):
                self.assertEqual(_cpus.quota(**self.tree("0::/", {"cpu.max": text})), want)

    def test_v2_takes_the_smallest_quota_of_the_process_cgroup_and_its_parents(self):
        files = {"cpu.max": "max 100000", "job/cpu.max": "700000 100000", "job/step/cpu.max": "max 100000"}
        self.assertEqual(_cpus.quota(**self.tree("0::/job/step", files)), 7)
        files["job/step/cpu.max"] = "300000 100000"
        self.assertEqual(_cpus.quota(**self.tree("0::/job/step", files)), 3)

    def test_no_quota_or_an_odd_file_is_none(self):
        for text in ("max 100000", "", "x y", "0 100000", "-1 100000", "700000"):
            with self.subTest(text=text):
                self.assertIsNone(_cpus.quota(**self.tree("0::/", {"cpu.max": text})))
        self.assertIsNone(_cpus.quota(**self.tree("0::/", {})))

    def test_v1_in_a_cpu_or_a_combined_mount_and_its_parents(self):
        for mount in ("cpu", "cpu,cpuacct"):
            with self.subTest(mount=mount):
                files = {f"{mount}/docker/abc/cpu.cfs_quota_us": "300000",
                         f"{mount}/docker/abc/cpu.cfs_period_us": "100000",
                         f"{mount}/cpu.cfs_quota_us": "-1", f"{mount}/cpu.cfs_period_us": "100000"}
                self.assertEqual(_cpus.quota(**self.tree(f"4:{mount}:/docker/abc", files)), 3)
        self.assertIsNone(_cpus.quota(**self.tree("4:cpu,cpuacct:/", {
            "cpu,cpuacct/cpu.cfs_quota_us": "-1", "cpu,cpuacct/cpu.cfs_period_us": "100000"})))

    def test_without_proc_self_cgroup_the_root_file_counts(self):
        self.assertEqual(_cpus.quota(**self.tree(None, {"cpu.max": "200000 100000"})), 2)

    def test_usable_is_the_smallest_of_host_affinity_and_quota(self):
        affinity = (mock.patch.object(os, "sched_getaffinity", return_value=set(range(8)))
                    if hasattr(os, "sched_getaffinity") else mock.patch.dict({}))
        with mock.patch.object(os, "cpu_count", return_value=8), affinity:
            self.assertEqual(_cpus.usable(**self.tree("0::/", {"cpu.max": "700000 100000"})), 7)
            self.assertEqual(_cpus.usable(**self.tree("0::/", {"cpu.max": "max 100000"})), 8)
            self.assertEqual(_cpus.usable(**self.tree("0::/", {"cpu.max": "2000000 100000"})), 8)
        if hasattr(os, "sched_getaffinity"):
            # the CPUs this process may run on count too
            with mock.patch.object(os, "cpu_count", return_value=8), \
                    mock.patch.object(os, "sched_getaffinity", return_value={0, 1, 2}):
                self.assertEqual(_cpus.usable(**self.tree("0::/", {})), 3)
        with mock.patch.object(os, "cpu_count", return_value=None):
            self.assertGreaterEqual(_cpus.usable(**self.tree(None, {})), 1)


class RealPathTests(unittest.TestCase):
    def test_the_defaults_name_the_cgroup_mount_and_the_cgroup_of_this_process(self):
        sig = inspect.signature(_cpus.quota).parameters
        self.assertEqual((sig["root"].default, sig["self_cgroup"].default), ("/sys/fs/cgroup", "/proc/self/cgroup"))


class DefaultTests(unittest.TestCase):
    """Each script's default is the usable count; an explicit value keeps its precedence."""

    def test_the_defaults_take_the_usable_count_and_an_explicit_value_wins(self):
        rtp, scan = _load("run_tests_parallel"), _load("scan_tree")
        with mock.patch.object(_cpus, "usable", return_value=5):
            self.assertEqual(rtp.workers(0), 5)
            self.assertEqual(rtp.workers(4), 4)
            self.assertEqual(scan.workers(), 5)
        with mock.patch.object(_cpus, "usable", return_value=20):
            self.assertEqual(scan.workers(), 8)
        try:
            import tomllib  # noqa: F401  the replay needs Python 3.11+
        except ImportError:
            return
        replay = _load("replay_can_fail")
        with mock.patch.object(_cpus, "usable", return_value=5), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAISECRETS_REPLAY_JOBS", None)
            self.assertEqual(replay.default_jobs(), 5)
            os.environ["MAISECRETS_REPLAY_JOBS"] = "2"
            self.assertEqual(replay.default_jobs(), 2)
        with mock.patch.object(_cpus, "usable", return_value=20), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAISECRETS_REPLAY_JOBS", None)
            self.assertEqual(replay.default_jobs(), 8)


if __name__ == "__main__":
    unittest.main()
