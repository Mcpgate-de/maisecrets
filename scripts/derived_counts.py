#!/usr/bin/env python3
"""Count the scenarios and the beliefs, and refuse a doc line that states one of these counts.

The first public review found the test count wrong in two files and the scenario count wrong
in one; each had been true once. A number in prose inherits the reference point of whoever
typed it.

The docs no longer state the number of tests (2026-11-08), and no longer the numbers of scenarios and beliefs
(#122): nearly every merge request changed one of them, so two merge requests in parallel collided on that line and
each rebase ran the whole pipeline again (13 rebases and 932 runner minutes in 14 days). This script prints each count
and fails when docs/ADMIN.md states one of them again on its command lines, or when a count is 0 (the parser no
longer finds the entries). The beliefs themselves are checked by scripts/replay_can_fail.py and
tests/test_beliefs_well_formed.py.

    python3 scripts/derived_counts.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def count_scenarios(path: str, marker: str) -> int:
    """Top-level entries of the SCENARIOS dict: four spaces, a name, an opening brace."""
    text = (ROOT / path).read_text(encoding="utf-8")
    return len(re.findall(marker, text, re.M))


# a command line of docs/ADMIN.md that runs the scenarios or the beliefs
COMMAND = re.compile(r"^[\s>*-]*`?(?:\S*python[0-9.]*\s+(?:-\S+\s+)*)?\S*(?:harness/run\.py|harness/codex\.py|"
                     r"replay_can_fail\.py)\b")
COUNTED = re.compile(r"scenario|proof|belief|invariant", re.I)


def stated_counts(text: str) -> list[str]:
    """Each such command line whose comment holds a number and a word of what it counts, in any order."""
    out = []
    for line in text.splitlines():
        if COMMAND.match(line) and "#" in line:
            comment = line.split("#", 1)[1]
            if re.search(r"\d", comment) and COUNTED.search(comment):
                out.append(line)
    return out


def main() -> int:
    counts = [
        ("Claude scenarios (harness/run.py)", count_scenarios("harness/run.py", r'^    "[a-z_]+": \{$')),
        ("Codex scenarios (harness/codex.py)", count_scenarios("harness/codex.py", r'^    "[a-z_]+": \{$')),
        ("beliefs (beliefs/*.toml)", len(list((ROOT / "beliefs").glob("*.toml")))),
    ]
    rc = 0
    for name, measured in counts:
        ok = measured > 0
        rc |= not ok
        print(f"[{'ok ' if ok else 'BAD'}] {name}: {measured}")
    for line in stated_counts((ROOT / "docs" / "ADMIN.md").read_text(encoding="utf-8")):
        rc = 1
        print(f"[BAD] docs/ADMIN.md states a count that each such merge request changes: {line.strip()}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
