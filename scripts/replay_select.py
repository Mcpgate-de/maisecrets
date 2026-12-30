#!/usr/bin/env python3
"""Which beliefs a merge request into next replays (the selection M1+, #122).

A belief is replayed when the change touches a file the belief names:

- a mutated file of the belief (its `[proof]` files),
- a runner test file of the belief,
- its own file beliefs/<name>.toml,
- a mutated file of another belief of its control, of either runner (#310): the tests of a control often read code
  of each other's files (!1036 changed ssh_net.py, and a C21 belief that mutates ssh_line.py went red on main only);
  52 of the 89 beliefs of C21 replayed in 1.0 minute. Two limits, both on this rule alone: the controls of
  CONTROLS_NOT_EXPANDED (C1: 223 beliefs, a replay of about 90 minutes) are not expanded, and a file that beliefs of
  more than MAX_CONTROLS_PER_FILE controls mutate (C1 counted) expands no control (maisecrets/hooks.py: about 460
  more beliefs). The log names each such file.

Every belief is replayed when the change touches the replay itself or its job (ALL_FILES), or a file under tests/
that is no test module (not tests/test_*.py, not *.test.ts): a shared test helper or test data. A test module that
another test file imports counts as a runner test file of the beliefs of that file too. Which test imports
or reads such a file the source does not say for sure (an import by a string, a relative import, a file a helper
reads, a deleted helper), and in the 50 merge requests before 2026-11-30 one changed such a file (tests/_isolate.py,
which nearly every test imports). A belief of the mod (runners tests/*.test.ts, run by `claude plugin test`, which
runs every *.test.ts at once) is replayed when the change touches claude-mod/ or a *.test.ts file, its own file, or
a mutated file of another belief of its control (the control rule above, with its limits).

What the selection lets through: a test that loses its bite through a change in another file, for example a new
guard earlier in another module. The full replay catches it on main, which a release needs, and every night on next
(the schedule nightly-replay). In the 6 weeks before 2026-11-30 each of the 7 beliefs that lost their bite was in a
merge request that changed its mutated file (#122).

A partial replay is no pass of the tree: scripts/ci_reuse.py records a replay job only when the replay ran every
belief of its kind (the scope file, replay_can_fail.py --scope-file).
"""
from __future__ import annotations

import ast
import subprocess
from pathlib import Path

# a change of one of these runs every belief: the replay, its test runner, this selection and the job definition
ALL_FILES = frozenset({
    "scripts/replay_can_fail.py",
    "scripts/_run_tests_json.py",
    "scripts/replay_select.py",
    ".gitlab-ci.yml",
})

# a changed mutated file selects every belief of its control (#310), except C1: 223 beliefs, about 90 minutes
CONTROLS_NOT_EXPANDED = frozenset({"C1"})
# a file that beliefs of more than this many controls mutate (C1 counted) expands none: maisecrets/hooks.py would add
# about 460 beliefs, about 35 minutes per merge request
MAX_CONTROLS_PER_FILE = 5


def changed_files(base: str, root: Path) -> list[str]:
    """The paths that differ between ``base`` and HEAD, both sides of a rename. Raises on any git failure: the caller
    then replays every belief."""
    out = subprocess.run(["git", "diff", "--name-only", "--no-renames", base, "HEAD"], cwd=root,
                         capture_output=True, text=True, check=True, timeout=120).stdout
    return [line for line in out.splitlines() if line]


def is_test_module(path: str) -> bool:
    name = path.rpartition("/")[2]
    return path.startswith("tests/") and (name.endswith(".test.ts") or (name.startswith("test_")
                                                                         and name.endswith(".py")))


def importers(root: Path) -> dict[str, frozenset[str]]:
    """For each test module (tests/test_*.py) that another file under tests/ imports (`import test_x`,
    `from test_x import ...`, `from tests.test_x import ...`): the files that import it, also through another one. Its
    tests run inside those files: 14 test modules were imported so on 2026-11-30 (test_deposit imports
    test_sref_client: a change of test_sref_client selected 3 of the 67 beliefs whose tests run its code, Gate B).
    Read once per run."""
    key = str(root)
    if key not in _IMPORTERS:
        _IMPORTERS[key] = _importers(root)
    return _IMPORTERS[key]


_IMPORTERS: dict[str, dict[str, frozenset[str]]] = {}


def _importers(root: Path) -> dict[str, frozenset[str]]:
    tests = root / "tests"
    direct: dict[str, set[str]] = {}
    for path in tests.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        except (OSError, SyntaxError, ValueError):
            continue
        rel = path.relative_to(root).as_posix()
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for name in names:
                for part in name.split("."):
                    target = f"tests/{part}.py"
                    if part.startswith("test_") and target != rel and (tests / f"{part}.py").is_file():
                        direct.setdefault(target, set()).add(rel)
    out = {}
    for module in direct:
        seen: set[str] = set()
        todo = [module]
        while todo:
            for f in direct.get(todo.pop(), ()):
                if f not in seen:
                    seen.add(f)
                    todo.append(f)
        out[module] = frozenset(seen)
    return out


def _is_mod(belief: dict) -> bool:
    return any(t.partition("::")[0].endswith(".test.ts") for t in belief["runner"])


def reasons(belief: dict, changed: set[str], root: Path) -> list[str]:
    """Why ``belief`` is replayed for the changed paths; empty when it is not."""
    why = []
    own = f"beliefs/{belief['belief']}.toml"
    if own in changed:
        why.append(f"its file {own} changed")
    proofs = belief["proof"] if isinstance(belief["proof"], list) else [belief["proof"]]
    for f in sorted({p["file"] for p in proofs} & changed):
        why.append(f"its mutated file {f} changed")
    runners = sorted({t.partition("::")[0] for t in belief["runner"]})
    if _is_mod(belief):
        mod = sorted(p for p in changed if p.startswith("claude-mod/") or p.endswith(".test.ts"))
        if mod:
            why.append(f"the mod or its tests changed ({mod[0]}{' and more' if len(mod) > 1 else ''})")
        return why
    for f in sorted(set(runners) & changed):
        why.append(f"its runner test file {f} changed")
    for f in sorted(changed):
        for r in sorted(set(runners) & importers(root).get(f, frozenset())):
            why.append(f"the test module {f} changed, which its runner test file {r} imports")
    return why


def _proof_files(belief: dict) -> set[str]:
    """The mutated files of a belief. A malformed proof (test_beliefs_well_formed refuses it) gives no file, so a
    belief of the other runner cannot stop the selection of this runner."""
    proof = belief.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    return {p["file"] for p in proofs if isinstance(p, dict) and isinstance(p.get("file"), str)}


def _control(belief: dict) -> str | None:
    """The control of a belief when it is a string; a belief with none or another type (only a test builds one:
    tests/test_harness_rule.py) touches no control and is selected by its own files alone."""
    control = belief.get("control")
    return control if isinstance(control, str) and control else None


def controls_by_file(population: list[dict], changed: set[str]) -> dict[str, set[str]]:
    """For each changed file: the controls of the beliefs whose mutated file it is (C1 included)."""
    out: dict[str, set[str]] = {}
    for b in population:
        control = _control(b)
        for f in _proof_files(b) & changed:
            out.setdefault(f, set())
            if control is not None:
                out[f].add(control)
    return out


def capped(population: list[dict], changed: set[str]) -> list[str]:
    """One log line for each changed file that expands no control: it is the mutated file of more than
    MAX_CONTROLS_PER_FILE controls."""
    return [f"{f} is the mutated file of {len(c)} controls (more than {MAX_CONTROLS_PER_FILE}): no control expansion"
            for f, c in sorted(controls_by_file(population, changed).items()) if len(c) > MAX_CONTROLS_PER_FILE]


def touched_controls(population: list[dict], changed: set[str]) -> dict[str, str]:
    """For each control (outside CONTROLS_NOT_EXPANDED) of which a belief's mutated file changed, when that file is
    the mutated file of at most MAX_CONTROLS_PER_FILE controls: that file and the belief, for the log."""
    counts = {f: len(c) for f, c in controls_by_file(population, changed).items()}
    out: dict[str, str] = {}
    for b in sorted(population, key=lambda b: str(b.get("belief"))):
        control = _control(b)
        if control is None or control in CONTROLS_NOT_EXPANDED:
            continue
        for f in sorted(_proof_files(b) & changed):
            if counts[f] <= MAX_CONTROLS_PER_FILE:
                out.setdefault(control, f"{f}, the mutated file of {b.get('belief')}")
    return out


def select(beliefs: list[dict], changed: list[str], root: Path,
           population: list[dict] | None = None) -> tuple[list[dict], dict[str, list[str]], str]:
    """(the beliefs to replay, the reasons by belief, the reason for every belief or ""). Every belief when the change
    touches ALL_FILES or a file under tests/ that is no test module. ``population`` (default: ``beliefs``) holds every
    belief whose mutated file can touch a control; the replay passes the Python and the mod beliefs both."""
    ch = set(changed)
    every = sorted(ch & ALL_FILES)
    if every:
        return list(beliefs), {}, f"{every[0]} changed (the replay or its job)"
    shared = sorted(p for p in ch if p.startswith("tests/") and not is_test_module(p))
    if shared:
        return list(beliefs), {}, f"{shared[0]} changed (a test helper or test data: any test may use it)"
    why = {b["belief"]: reasons(b, ch, root) for b in beliefs}
    controls = touched_controls(beliefs if population is None else population, ch)
    for b in beliefs:
        control = _control(b)
        if control in controls and not _proof_files(b) & ch:
            why[b["belief"]].append(f"its control {control} is touched: {controls[control]} changed")
    return [b for b in beliefs if why[b["belief"]]], {k: v for k, v in why.items() if v}, ""
