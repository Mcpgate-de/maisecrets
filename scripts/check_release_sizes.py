#!/usr/bin/env python3
"""Every file the release tree ships is under its size limit (build_release_tree.FILE_BYTES), measured on a commit.

The test of the release tree finds a file over the limit only in CI, minutes after a push (hooks.py, MR !467); this
is the same check in under a second, for the pre-push hook. The release tree splits betterleaks.json, so it is left
out here, as are the files it does not ship.

A file with less than MARGIN bytes left gets a warning, not a failure: core.py and hooks.py were 40 and about 979 bytes
under the limit, and 4 refactor commits in 14 days were made only for the limit (#122). The warning comes at the push
before the one that fails, so a split can be planned.

Usage: python3 scripts/check_release_sizes.py [COMMIT]   (default HEAD; exit 1 names each file over the limit)
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_release_tree as tree  # noqa: E402


MARGIN = 5_000


def _shipped_sizes(commit: str) -> list[tuple[str, int]]:
    rows = subprocess.run(["git", "ls-tree", "-r", "-l", commit], capture_output=True, text=True, check=True,
                          cwd=ROOT).stdout.splitlines()
    out = []
    for row in rows:
        meta, path = row.split("\t", 1)
        if not path.startswith(tree.RUNTIME) or path in tree.NOT_SHIPPED or path == tree.BETTERLEAKS_JSON:
            continue
        size = meta.split()[3]
        if size != "-":
            out.append((path, int(size)))
    return out


def too_big(commit: str = "HEAD") -> list[str]:
    return [f"{path} ({size} bytes, limit {tree.FILE_BYTES})" for path, size in _shipped_sizes(commit)
            if size >= tree.FILE_BYTES]


def near_limit(commit: str = "HEAD", margin: int = MARGIN) -> list[str]:
    return [f"{path} ({tree.FILE_BYTES - size} bytes left of {tree.FILE_BYTES})"
            for path, size in _shipped_sizes(commit) if tree.FILE_BYTES - margin < size < tree.FILE_BYTES]


if __name__ == "__main__":
    commit = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
    for line in near_limit(commit):
        print("warning: near the release file limit:", line)
    big = too_big(commit)
    for line in big:
        print("over the release file limit:", line)
    sys.exit(1 if big else 0)
