"""The CPUs this process may use: the CPU quota of its cgroup, the CPUs it may run on, and the CPUs of the host.

In a CI container os.cpu_count() names the CPUs of the host (8 on the runner), not the quota of the job
(cpu.max "700000 100000", 7 CPUs). A worker count from os.cpu_count() then asks for more CPUs than the job
has (#122). The quota is the smallest one on the path of this process's cgroup, its own and each parent's,
in cgroup v2 and in v1 (a "cpu" or "cpu,cpuacct" mount). No cgroup, no quota: the host's CPUs.
"""
from __future__ import annotations

import math
import os

CGROUP_ROOT = "/sys/fs/cgroup"
SELF_CGROUP = "/proc/self/cgroup"


def _read(path: str) -> str:
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip()
    except (OSError, ValueError):
        return ""


def _cpus_of(quota_text: str, period_text: str) -> float | None:
    try:
        q_us, p_us = int(quota_text), int(period_text)
    except ValueError:
        return None
    return q_us / p_us if q_us > 0 and p_us > 0 else None


def _chain(base: str, rel: str) -> list[str]:
    """The directory of the cgroup `rel` under `base` and each parent up to `base`, as far as they exist. In a
    private cgroup namespace `rel` is "/" and the chain is `base` alone."""
    parts = [p for p in rel.strip("/").split("/") if p and p != ".."]
    dirs = [os.path.join(base, *parts[:i]) for i in range(len(parts), -1, -1)]
    return [d for d in dirs if os.path.isdir(d)] or [base]


def quota(root: str = CGROUP_ROOT, self_cgroup: str = SELF_CGROUP) -> int | None:
    """The smallest quota on the cgroup path of this process in whole CPUs, rounded up; None without one."""
    lines = _read(self_cgroup).splitlines()
    found: list[float] = []
    for line in lines:
        hid, _, rest = line.partition(":")
        controllers, _, rel = rest.partition(":")
        if hid == "0" and controllers == "":                      # cgroup v2
            for d in _chain(root, rel):
                parts = _read(os.path.join(d, "cpu.max")).split()
                if len(parts) == 2:
                    c = _cpus_of(parts[0], parts[1])
                    if c:
                        found.append(c)
        elif "cpu" in controllers.split(","):                     # cgroup v1
            for mount in (os.path.join(root, controllers), os.path.join(root, "cpu"),
                          os.path.join(root, "cpu,cpuacct")):
                if not os.path.isdir(mount):
                    continue
                for d in _chain(mount, rel):
                    c = _cpus_of(_read(os.path.join(d, "cpu.cfs_quota_us")),
                                 _read(os.path.join(d, "cpu.cfs_period_us")))
                    if c:
                        found.append(c)
                break
    if not lines:
        # no /proc/self/cgroup (another system): the root files alone
        parts = _read(os.path.join(root, "cpu.max")).split()
        if len(parts) == 2:
            c = _cpus_of(parts[0], parts[1])
            if c:
                found.append(c)
    return max(1, math.ceil(min(found))) if found else None


def usable(**paths: str) -> int:
    """The smallest of the host's CPUs, the CPUs this process may run on, and the quota; at least 1."""
    n = os.cpu_count() or 1
    if hasattr(os, "sched_getaffinity"):
        n = min(n, len(os.sched_getaffinity(0)) or n)
    q = quota(**paths)
    return max(1, min(n, q) if q else n)
