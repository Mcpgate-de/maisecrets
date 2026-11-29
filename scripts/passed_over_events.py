#!/usr/bin/env python3
"""Read from the newest local Claude Code binary which mod hooks it passes over for a plugin the person installed,
where an organization manages Claude Code (the built-in cc-plugin-sec-default), and compare them with the list that
tests/registrations.test.ts checks the mod against (#112).

Exit 0: the same lists, or no binary on this computer (nothing to compare). Exit 1: the lists differ, or the code
that makes the note was not found (a new client may have moved it): read it by hand (CLAUDE.md, watch list).

Usage: python3 scripts/passed_over_events.py [BINARY]
"""
from __future__ import annotations

import mmap
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = ROOT / "tests" / "registrations.test.ts"
NOTE = b'type:"hooks-passed-over"'
ARRAY = re.compile(rb'Object\.freeze\(\[((?:"[A-Za-z0-9_.-]+",?)+)\]\)')


def newest_binary() -> Path | None:
    folder = Path.home() / ".local" / "share" / "claude" / "versions"
    if not folder.is_dir():
        return None

    def version(p: Path):
        return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", p.name))
    files = [p for p in folder.iterdir() if p.is_file() and re.fullmatch(r"\d+\.\d+\.\d+", p.name)]
    return max(files, key=version) if files else None


def lists_in(binary: Path) -> tuple[list[str], list[str]] | None:
    """The events and the session.append doors that the note code names, or None when it is not found."""
    with open(binary, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        at = m.find(NOTE)
        if at < 0:
            return None
        start = max(0, at - 4000)
        region = m[start:at]
    events = doors = None
    for found in ARRAY.finditer(region):
        names = [x.decode() for x in re.findall(rb'"([^"]+)"', found.group(1))]
        if "session.compact" in names:
            events = names
        elif "hook-context" in names:
            doors = names
    return (events, doors) if events and doors else None


def lists_in_test() -> tuple[list[str], list[str]]:
    text = TEST.read_text()
    events = re.search(r"PASSED_OVER = \[([^\]]*)\]", text)
    doors = re.search(r"PASSED_OVER_DOORS = \[([^\]]*)\]", text)
    return re.findall(r"'([^']+)'", events.group(1)), re.findall(r"'([^']+)'", doors.group(1))


def main(argv: list[str]) -> int:
    binary = Path(argv[1]) if len(argv) > 1 else newest_binary()
    if binary is None or not binary.is_file():
        print("passed_over_events: no Claude Code binary on this computer; nothing to compare")
        return 0
    got = lists_in(binary)
    if got is None:
        print(f"passed_over_events: {binary}: the code of the note was not found; read it by hand (CLAUDE.md)")
        return 1
    want = lists_in_test()
    names = ("events", "session.append doors")
    bad = False
    for name, have, need in zip(names, got, want):
        if sorted(have) != sorted(need):
            bad = True
            print(f"passed_over_events: {binary.name}: the {name} differ from tests/registrations.test.ts")
            print(f"  only in the binary: {sorted(set(have) - set(need))}")
            print(f"  only in the test:   {sorted(set(need) - set(have))}")
    if not bad:
        print(f"passed_over_events: {binary.name}: the same {len(got[0])} events and {len(got[1])} doors as the test")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
