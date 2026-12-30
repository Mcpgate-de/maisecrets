"""The rule that starts the two harness jobs (.harness_when_changed in .gitlab-ci.yml, #272): the rules of
.tested_when_changed, but under tests/ only the files that the harness jobs read. A unit test alone does not start
them. This test reads every file the two jobs run (harness/, the scripts of their script lines and what those import,
the runtime the harness starts, the mod's tests that `claude plugin test` runs) and fails when one of them reads a
tests/ path that the rule does not name. A read it cannot name (a "tests" path built at run time) needs tests/**/*.

Run: python3 -m unittest tests.test_harness_rule -v
"""
from __future__ import annotations

import ast
import re
import shlex
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import mr_scope as S  # noqa: E402

try:
    import tomllib
except ImportError:  # Python 3.9
    tomllib = None

JOBS = ("harness_claude", "harness_codex")
EVERY_FILE = "tests/**/*"
# the folders whose modules a scanned file imports by a bare name (the sys.path entries of the harness and the scripts)
IMPORT_DIRS = ("harness", "scripts")
# the code the harness starts: the hooks and the runtime they import (neither reads tests/ today)
RUNTIME = ("maisecrets", "hooks")
MOD_TEST = re.compile(r"\.(ts|mts|cts|tsx|js|mjs|cjs|jsx)$")
# a tests/ path at the start of a string or after a "/" (f"{ROOT}/tests/x.json"), not inside a name (unit_tests/)
NAMED = re.compile(r"(?<![\w.-])tests/[\w.*{}/,-]+")
# Reads that cannot change the verdict of a harness job for a tests/ file outside the rule, each with its reason. An
# entry the scan no longer finds fails, so the list cannot outlive its reason.
NO_VERDICT = {
    ("scripts/replay_select.py", EVERY_FILE):
        "importers() reads every tests/*.py to select Python beliefs; for a belief of the mod reasons() returns before "
        "it, and a changed test helper selects every belief, whose mod tests (*.test.ts) do not read it",
    ("maisecrets/home.py", "tests/_isolate.py"):
        "the text of the WrongHome error, no read",
}


def _docstrings(tree: ast.AST) -> set[int]:
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                out.add(id(first.value))
    return out


def _parts(node: ast.AST) -> list[ast.AST]:
    """The operands of a path built with / (ROOT / "tests" / "x.json") or a join (os.path.join(R, "tests", "x"))."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _parts(node.left) + _parts(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("join", "joinpath"):
        return ([node.func.value] if node.func.attr == "joinpath" else []) + list(node.args)
    return [node]


def python_reads(path: Path) -> tuple[set[str], set[str]]:
    return python_reads_of(path.read_text(encoding="utf-8"), str(path))


def python_reads_of(text: str, name: str = "<code>") -> tuple[set[str], set[str]]:
    """(the tests/ paths or globs the code names, the modules it imports). A "tests" string that is not followed by
    literal names in a path is a read the source cannot name: tests/**/*. Docstrings are prose, not reads."""
    tree = ast.parse(text, name)
    skip = _docstrings(tree)
    reads, modules, used = set(), set(), set()
    inner = {id(c) for n in ast.walk(tree) if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div)
             for c in (n.left, n.right) if isinstance(c, ast.BinOp) and isinstance(c.op, ast.Div)}
    for node in ast.walk(tree):
        parts = _parts(node) if id(node) not in inner else [node]
        if len(parts) > 1:
            for i, p in enumerate(parts):
                if isinstance(p, ast.Constant) and p.value == "tests":
                    rest = []
                    for q in parts[i + 1:]:
                        if not (isinstance(q, ast.Constant) and isinstance(q.value, str)):
                            rest = None
                            break
                        rest.append(q.value)
                    reads.add("/".join(["tests"] + rest) if rest else EVERY_FILE)
                    used.add(id(p))
        if isinstance(node, ast.Import):
            modules |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            modules.add(node.module)
            modules |= {f"{node.module}.{a.name}" for a in node.names}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip | used:
            if node.value.strip("/") == "tests":
                reads.add(EVERY_FILE)
            reads |= {m.rstrip(".,") for m in NAMED.findall(node.value)}
    return reads, modules


def module_files(name: str, importer: Path) -> list[Path]:
    """The files of the repository that an import of ``name`` loads: tests.x, a module beside the importer or in a
    folder on the harness's sys.path. Packages of the runtime count through RUNTIME."""
    if name == "tests":
        return [ROOT / "tests"]
    if name.startswith("tests."):
        # `from tests.test_x import NAME` also lists tests.test_x.NAME: the longest prefix that is a module counts
        parts = name.split(".")
        for i in range(len(parts), 1, -1):
            if (ROOT / ("/".join(parts[:i]) + ".py")).is_file():
                return [ROOT / ("/".join(parts[:i]) + ".py")]
        return [ROOT / "tests" / (parts[1] + ".py")]
    first = name.split(".")[0]
    out = []
    for folder in {importer.parent, *(ROOT / d for d in IMPORT_DIRS)}:
        if (folder / f"{first}.py").is_file():
            out.append(folder / f"{first}.py")
    return out


def _uncommented(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(re.sub(r"(^|\s)//.*$", "", line) for line in text.splitlines())


def mod_reads(path: Path) -> set[str]:
    """The tests/ paths a test of the mod imports or names: its relative imports, resolved, and any tests/ string."""
    code = _uncommented(path.read_text(encoding="utf-8"))
    reads = set(NAMED.findall(code))
    specs = re.findall(r"""(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\(|new\s+URL\s*\()\s*['"`]([^'"`]+)['"`]""",
                       code)
    for spec in specs:
        if spec.startswith("."):
            target = (path.parent / spec).resolve()
            try:
                rel = target.relative_to(ROOT).as_posix()
            except ValueError:
                continue
            if rel == "tests" or rel.startswith("tests/"):
                reads.add(rel if target.suffix else EVERY_FILE)
    if re.search(r"""['"`]\.?/?tests/?['"`]""", code):
        reads.add(EVERY_FILE)
    return reads


def job_script(job: dict) -> list[str]:
    out = []
    for line in job["script"]:
        out += [x for x in str(line).splitlines() if x.strip()]
    return out


def mod_tests() -> list[Path]:
    """What `claude plugin test` runs and the modules beside it: every JS or TS file under tests/."""
    return sorted(p for p in (ROOT / "tests").rglob("*") if p.is_file() and MOD_TEST.search(p.name))


def reads_of_the_jobs(doc: dict) -> dict[str, set[str]]:
    """Each tests/ path or glob the two jobs read, with the files that read it."""
    found: dict[str, set[str]] = {}

    def add(read: str, by: str) -> None:
        found.setdefault(read, set()).add(by)

    todo: list[Path] = sorted((ROOT / "harness").rglob("*.py"))
    for folder in RUNTIME:
        todo += sorted((ROOT / folder).rglob("*.py"))
    for name in JOBS:
        for line in job_script(doc[name]):
            for read in NAMED.findall(line):
                add(read, f".gitlab-ci.yml {name}")
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                words = line.split()
            todo += [ROOT / w for w in words if w.endswith(".py") and (ROOT / w).is_file()]
            if "claude plugin test" in line:
                for p in mod_tests():
                    add(p.relative_to(ROOT).as_posix(), f".gitlab-ci.yml {name}: claude plugin test")
                    todo.append(p)
    # the replay of the mod's beliefs (replay_can_fail.py --mod): their runner test files and mutated files
    if tomllib is not None:
        for f in sorted((ROOT / "beliefs").glob("*.toml")):
            belief = tomllib.loads(f.read_text(encoding="utf-8"))
            runners = {t.partition("::")[0] for t in belief.get("runner", [])}
            if not any(r.endswith(".test.ts") for r in runners):
                continue
            proofs = belief["proof"] if isinstance(belief["proof"], list) else [belief["proof"]]
            for p in runners | {x["file"] for x in proofs}:
                if p.startswith("tests/"):
                    add(p, f.relative_to(ROOT).as_posix())
    seen: set[Path] = set()
    while todo:
        path = todo.pop()
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith("tests/"):
            add(rel, "scanned")
        if path.suffix == ".py":
            reads, modules = python_reads(path)
            for m in sorted(modules):
                for f in module_files(m, path):
                    if f.is_dir():
                        add(EVERY_FILE, rel)
                    else:
                        if f.relative_to(ROOT).parts[0] == "tests":
                            add(f.relative_to(ROOT).as_posix(), rel)
                        todo.append(f)
        else:
            reads = mod_reads(path)
        for read in reads:
            add(read, rel)
    return found


def covered(read: str, globs: list[str]) -> bool:
    if read == EVERY_FILE or "*" in read or "{" in read:
        return read in globs
    return any(S.glob_match(g, read) for g in globs)


class HarnessRuleTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            import yaml
        except ImportError:
            raise unittest.SkipTest("PyYAML is not installed (CI installs PyYAML)")
        cls.doc = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        cls.rules = cls.doc[".harness_when_changed"]["rules"]
        tests_rules = [r for r in cls.rules if any(str(g).startswith("tests/") for g in r.get("changes", []))]
        assert len(tests_rules) == 1, tests_rules
        cls.globs = list(tests_rules[0]["changes"])

    def test_both_harness_jobs_take_the_harness_rule(self):
        for name in JOBS:
            self.assertEqual(self.doc[name].get("extends"), ".harness_when_changed", name)
            self.assertNotIn("rules", self.doc[name], name)

    def test_only_the_tests_part_differs_from_tested_when_changed(self):
        # the tag, schedule, baseline, release and fallback rules and every path outside tests/ are those of the
        # other long jobs (YAML aliases): only the list of tests/ paths is narrower
        tested = self.doc[".tested_when_changed"]["rules"]
        self.assertEqual(len(tested), len(self.rules))
        differ = [i for i, (a, b) in enumerate(zip(tested, self.rules)) if a != b]
        self.assertEqual(len(differ), 1, differ)
        i = differ[0]
        self.assertEqual(tested[i], {"if": self.rules[i]["if"], "changes": [EVERY_FILE]})
        self.assertEqual(set(self.rules[i]), {"if", "changes"})
        self.assertTrue(all(g.startswith("tests/") for g in self.globs), self.globs)
        outside = [r for r in self.rules if "changes" in r and r is not self.rules[i]]
        self.assertEqual(len(outside), 1)
        self.assertFalse([g for g in outside[0]["changes"] if g.startswith("tests/")])
        self.assertIn(".gitlab-ci.yml", outside[0]["changes"])
        self.assertIn("harness/**/*", outside[0]["changes"])

    def test_the_scan_finds_the_known_reads(self):
        # a scan that finds nothing would pass any rule
        found = reads_of_the_jobs(self.doc)
        self.assertIn("harness/inventory.py", found.get("tests/client_tools.json", set()))
        self.assertIn("harness/codex_trust_probe.py", found.get("tests/test_codex_trust.py", set()))
        self.assertIn("tests/mod.test.ts", found)
        reads, _ = python_reads(ROOT / "harness" / "inventory.py")
        self.assertEqual(reads, {"tests/client_tools.json"})

    def test_the_scan_names_each_form_of_a_read(self):
        cases = {
            'R / "tests" / "data" / "a.json"': {"tests/data/a.json"},
            'os.path.join(R, "tests", "client_payloads", "x.json")': {"tests/client_payloads/x.json"},
            'R / "tests" / name': {EVERY_FILE},
            'sys.path.insert(0, str(R / "tests"))': {EVERY_FILE},
            'glob.glob("tests/*.json")': {"tests/*.json"},
            'open(f"{R}/tests/fp_corpus.py")': {"tests/fp_corpus.py"},
            'x = "tests"': {EVERY_FILE},
            '"""Reads tests/_isolate.py in prose only."""': set(),
            'y = "unit tests run elsewhere"': set(),
        }
        for code, want in cases.items():
            with self.subTest(code=code):
                self.assertEqual(python_reads_of(code + "\n")[0], want)
        mods = python_reads_of("from tests.test_codex_trust import FIXTURE\nimport inventory\n")[1]
        self.assertIn("tests.test_codex_trust", mods)
        self.assertEqual(module_files("tests.test_codex_trust", ROOT / "harness" / "x.py"),
                         [ROOT / "tests" / "test_codex_trust.py"])
        self.assertEqual(module_files("inventory", ROOT / "harness" / "run.py"), [ROOT / "harness" / "inventory.py"])
        self.assertFalse(covered(EVERY_FILE, ["tests/client_tools.json"]))
        self.assertFalse(covered("tests/test_x.py", self.globs))

    def test_every_tests_path_the_harness_jobs_read_starts_them(self):
        found = reads_of_the_jobs(self.doc)
        missing = {}
        for read, by in sorted(found.items()):
            by = sorted(b for b in by if (b, read) not in NO_VERDICT)
            if by and not covered(read, self.globs):
                missing[read] = by
        self.assertEqual(missing, {}, "add these paths to .harness_when_changed in .gitlab-ci.yml")
        stale = [k for k in NO_VERDICT if k[0] not in found.get(k[1], set())]
        self.assertEqual(stale, [], "the scan no longer finds these reads: drop them from NO_VERDICT")

    def test_every_pattern_names_a_file(self):
        files = [p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("*") if p.is_file()]
        for g in self.globs:
            self.assertTrue(any(S.glob_match(g, f) for f in files), g)

    def test_tests_holds_regular_files_only(self):
        # harness_codex hashes the plugin folder that Codex copied from this checkout, tests/ included, and a symlink
        # makes the hash raise (maisecrets/codex_trust.py content_hash): the one way a tests/ file outside the rule
        # could change that job, so a merge request that adds one goes red in the unit suite
        odd = [p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("*")
               if p.is_symlink() or not (p.is_file() or p.is_dir())]
        self.assertEqual(odd, [])


if __name__ == "__main__":
    unittest.main()
