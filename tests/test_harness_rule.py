"""The rule that starts the two harness jobs (.harness_when_changed in .gitlab-ci.yml, #272): the rules of
.tested_when_changed, but in a merge request into next a change of unit test modules alone (tests/**/test_*.py,
except tests/test_codex_trust.py) does not start them. Only there does harness_claude replay a selection of the mod's
beliefs (scripts/replay_select.py); every other merge request keeps tests/**/* and replays all of them.

The test holds three things:

- For every pipeline but a merge request into next, the rules equal those of .tested_when_changed. For a merge
  request into next, one changes list equals that list with tests/**/* replaced by the harness patterns.
- The tests/ patterns leave out exactly the test modules (checked on every file under tests/ and on synthetic names),
  and every path for which scripts/replay_select.py replays every belief, the mod's included, starts the harness.
- No file that the two jobs run reads a tests/ path that the rule does not name. The scan reads harness/, the files
  of the job script lines and what their Python imports, the runtime the harness starts (maisecrets/, hooks/,
  claude-mod/, skills/, commands/, the shell and cmd entry points and the scripts they name), the mod's tests that
  `claude plugin test` runs and the local JS/TS modules they import, and the beliefs of the mod.

What the scan sees: a tests/ path written in the code as a literal, a + of literals, an f-string whose parts are
literals or constants, a path built with / or join from literals, a Python import, a JS/TS import, a shell or cmd
file named by a static path. A "tests" path that goes on with a computed part counts as tests/**/*. What it does not
see: a path built at run time from data (a name read from a file, an argument or the environment, or a string the
code assembles in a variable first and joins later), a script that a shell file names through a variable.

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
import replay_select as RS  # noqa: E402

try:
    import tomllib
except ImportError:  # Python 3.9
    tomllib = None

JOBS = ("harness_claude", "harness_codex")
INTO_NEXT = '$CI_MERGE_REQUEST_TARGET_BRANCH_NAME == "next"'
EVERY_FILE = "tests/**/*"
# the only test module that a harness file reads (harness/codex_trust_probe.py imports it)
READ_TEST_MODULE = "tests/test_codex_trust.py"
# the folders whose modules a scanned file imports by a bare name (the sys.path entries of the harness and the scripts)
IMPORT_DIRS = ("harness", "scripts")
# the code the harness starts: the hooks, their entry points, the runtime, the mod, the commands and the skills
RUNTIME = ("maisecrets", "hooks", "claude-mod", "skills", "commands")
JS = re.compile(r"\.(ts|mts|cts|tsx|js|mjs|cjs|jsx)$")
# files the scan reads as text: shell and cmd entry points, manifests, prompts
TEXT = re.compile(r"\.(sh|cmd|bat|ps1|json|toml|md|txt)$|^[^.]+$")
SHELL = (".sh", ".cmd", ".bat", ".ps1")
# a tests/ path at the start of a string or after a "/" (f"{ROOT}/tests/x.json"), not inside a name (unit_tests/)
NAMED = re.compile(r"(?<![\w.-])tests/[\w.*{}/,-]+")
# Reads that cannot change the verdict of a harness job for a tests/ file outside the rule, each with its reason. An
# entry the scan no longer finds, or one the rule covers anyway, fails: the list cannot outlive its reason.
NO_VERDICT = {
    ("scripts/replay_select.py", EVERY_FILE):
        "importers() reads every tests/*.py to select Python beliefs; for a belief of the mod reasons() returns before "
        "it, and a changed helper or data file selects every belief and starts the harness (its own tests/ pattern)",
    ("maisecrets/detection/rules/own_secret_rules.json", "tests/test_rule_filter.py"):
        "prose in the _source field of the rule file (the test that checks the rules), no read",
    ("maisecrets/detection/rules/words/README.md", "tests/test_word_lists.py"):
        "prose in the README of the word lists (the test that checks them), no read",
}
# synthetic names beside the tree: each edge of the "not test_*.py" pattern
SYNTHETIC = ("tests/_isolate.py", "tests/pem_cases.py", "tests/data/x.json", "tests/sub/test_x.py", "tests/test_x.py",
             "tests/test_x.json", "tests/t.py", "tests/te.py", "tests/tests.py", "tests/test.py", "tests/.hidden",
             "tests/test_.py", "tests/test_py", "tests/test_y", "tests/test_", "tests/test_x.pyc", "tests/x.test.ts",
             "tests/sub/x.mjs", "tests/test_x.py/inner", "tests/sub/.test_x.py", "tests/test_x.ts", READ_TEST_MODULE)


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
    # each string expression whole: a literal, a + of literals, an f-string; its computed parts become a HOLE
    parts_of = {id(c) for n in ast.walk(tree) if _is_string_join(n) for c in ast.iter_child_nodes(n)}
    parts_of |= {id(c) for n in ast.walk(tree) if isinstance(n, ast.FormattedValue) for c in ast.walk(n)}
    for node in ast.walk(tree):
        if id(node) in parts_of or id(node) in skip | used:
            continue
        if (isinstance(node, ast.Constant) and isinstance(node.value, str)) or _is_string_join(node):
            reads |= string_reads(_render(node))
    return reads, modules


HOLE = "\x00"


def _is_string_join(node: ast.AST) -> bool:
    return isinstance(node, ast.JoinedStr) or (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add))


def _render(node: ast.AST) -> str:
    """The text of a string expression: literals as they are, a constant in an f-string as its text, every computed
    part as HOLE."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _render(node.left) + _render(node.right)
    if isinstance(node, ast.JoinedStr):
        return "".join(_render(v) for v in node.values)
    if isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Constant) and node.conversion == -1 \
            and node.format_spec is None:
        return str(node.value.value)
    return HOLE


def string_reads(text: str) -> set[str]:
    """The tests/ paths a string names. A tests/ path that goes on with a computed part, or the bare folder, is
    tests/**/*."""
    out = set()
    if text.strip("/") == "tests":
        out.add(EVERY_FILE)
    for m in re.finditer(r"(?<![\w.-])tests(/[\w.*{}/,-]*)?", text):
        if text[m.end():m.end() + 1] == HOLE:
            out.add(EVERY_FILE)
        elif m.group(1) and len(m.group(1)) > 1:
            out.add(("tests" + m.group(1)).rstrip(".,"))
    return out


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


def js_reads_of(text: str, path: Path) -> tuple[set[str], set[Path]]:
    """(the tests/ paths a JS or TS module names or imports, the local modules it imports): its relative imports,
    resolved, and any tests/ string outside comments."""
    code = _uncommented(text)
    reads, local = set(NAMED.findall(code)), set()
    specs = re.findall(r"""(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\(|new\s+URL\s*\()\s*['"`]([^'"`]+)['"`]""",
                       code)
    for spec in specs:
        if not spec.startswith("."):
            continue
        target = (path.parent / spec).resolve()
        try:
            rel = target.relative_to(ROOT).as_posix()
        except ValueError:
            continue
        if rel == "tests" or (rel.startswith("tests/") and not target.suffix):
            reads.add(EVERY_FILE)
        elif rel.startswith("tests/"):
            reads.add(rel)
        if target.is_file():
            local.add(target)
    if re.search(r"""['"`]\.?/?tests/?['"`]""", code):
        reads.add(EVERY_FILE)
    return reads, local


def text_reads_of(text: str, shell: bool = True) -> set[str]:
    """The tests/ paths a shell or cmd entry point, a manifest or a prompt names, outside # and REM comment lines. In
    a shell or cmd file a bare tests folder (`cd tests`, "tests/") is tests/**/*; in prose the word is no path."""
    lines = [x for x in text.splitlines() if not re.match(r"\s*(#|::|@?rem\b)", x, re.I)]
    code = "\n".join(lines)
    reads = {m.rstrip(".,") for m in NAMED.findall(code)}
    if shell and re.search(r"""(?<![\w.-])tests/?(?=["'\s]|$)""", code, re.M):
        reads.add(EVERY_FILE)
    return reads


def shell_refs(text: str, path: Path) -> set[Path]:
    """The repository files a shell or cmd file runs or sources by a static name: "$HERE/dispatch.py",
    "$ROOT/hooks/run.sh", "%HERE%dispatch.py", `. ./lib.sh`. A name built from data is not seen."""
    out = set()
    lines = [x for x in text.splitlines() if not re.match(r"\s*(#|::|@?rem\b)", x, re.I)]
    for m in re.finditer(r"""(?:\$\{?\w+\}?/|%~dp0|%\w+%)?([\w./-]*[\w-]\.(?:sh|bash|cmd|bat|ps1|py|mjs|js))\b""",
                         "\n".join(lines)):
        for base in (path.parent, ROOT):
            target = (base / m.group(1)).resolve()
            if target.is_file() and ROOT in target.parents:
                out.add(target)
    return out


def job_script(job: dict) -> list[str]:
    out = []
    for line in job["script"]:
        out += [x for x in str(line).splitlines() if x.strip()]
    return out


def mod_tests() -> list[Path]:
    """What `claude plugin test` runs and the modules beside it: every JS or TS file under tests/."""
    return sorted(p for p in (ROOT / "tests").rglob("*") if p.is_file() and JS.search(p.name))


def reads_of_the_jobs(doc: dict, root_files: dict[str, str] | None = None) -> dict[str, set[str]]:
    """Each tests/ path or glob the two jobs read, with the files that read it. ``root_files`` replaces the text of
    files by their path (a test of the scan)."""
    found: dict[str, set[str]] = {}
    root_files = root_files or {}

    def add(read: str, by: str) -> None:
        found.setdefault(read, set()).add(by)

    def text(path: Path) -> str:
        rel = path.relative_to(ROOT).as_posix()
        return root_files[rel] if rel in root_files else path.read_text(encoding="utf-8", errors="replace")

    todo: list[Path] = sorted((ROOT / "harness").rglob("*.py"))
    for folder in RUNTIME:
        todo += sorted(p for p in (ROOT / folder).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    for name in JOBS:
        for line in job_script(doc[name]):
            for read in NAMED.findall(line):
                add(read, f".gitlab-ci.yml {name}")
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                words = line.split()
            todo += [ROOT / w for w in words if re.search(r"\.(py|sh|cmd|ps1|mjs|js)$", w) and (ROOT / w).is_file()]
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
                todo.append(ROOT / p)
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
            try:
                reads, modules = python_reads_of(text(path), str(path))
            except SyntaxError:
                reads, modules = text_reads_of(text(path)) | {EVERY_FILE}, set()
            for m in sorted(modules):
                for f in module_files(m, path):
                    if f.is_dir():
                        add(EVERY_FILE, rel)
                    else:
                        if f.relative_to(ROOT).parts[0] == "tests":
                            add(f.relative_to(ROOT).as_posix(), rel)
                        todo.append(f)
        elif JS.search(path.name):
            reads, local = js_reads_of(text(path), path)
            todo += sorted(local)
        elif TEXT.search(path.name):
            shell = path.suffix in SHELL or not path.suffix
            reads = text_reads_of(text(path), shell=shell)
            if shell:
                todo += sorted(shell_refs(text(path), path))
        else:
            reads = set()   # binary files (assets) name no path
        for read in reads:
            add(read, rel)
    return found


def covered(read: str, globs: list[str]) -> bool:
    if read == EVERY_FILE or "*" in read or "{" in read:
        return read in globs
    return any(S.glob_match(g, read) for g in globs)


def is_test_module(path: str) -> bool:
    name = path.rpartition("/")[2]
    return name.startswith("test_") and name.endswith(".py")


def candidates() -> list[str]:
    tree = [p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("*") if p.is_file()]
    return sorted(set(tree) | set(SYNTHETIC))


class HarnessRuleTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            import yaml
        except ImportError:
            raise unittest.SkipTest("PyYAML is not installed (CI installs PyYAML)")
        cls.doc = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
        cls.rules = cls.doc[".harness_when_changed"]["rules"]
        cls.tested = cls.doc[".tested_when_changed"]["rules"]
        into_next = [r for r in cls.rules if INTO_NEXT in r.get("if", "")]
        assert len(into_next) == 2 and "changes" in into_next[0], into_next
        cls.next_rules = into_next
        cls.globs = list(into_next[0]["changes"])
        cls.tests_globs = [g for g in cls.globs if g.startswith("tests/")]
        cls.found = reads_of_the_jobs(cls.doc)   # one scan of the tree (seconds), shared

    def test_both_harness_jobs_take_the_harness_rule(self):
        for name in JOBS:
            self.assertEqual(self.doc[name].get("extends"), ".harness_when_changed", name)
            self.assertNotIn("rules", self.doc[name], name)

    def test_without_the_next_rules_the_rules_are_those_of_tested_when_changed(self):
        # every pipeline but a merge request into next: tag, schedule, baseline, release, hotfix into main, main
        rest = [r for r in self.rules if r not in self.next_rules]
        self.assertEqual(rest, self.tested)

    def test_into_next_only_the_tests_patterns_differ(self):
        base = [r for r in self.tested if "changes" in r]
        self.assertEqual(len(base), 1)
        base = base[0]
        clause, never = self.next_rules
        self.assertEqual(clause["if"], base["if"] + " && " + INTO_NEXT)
        self.assertEqual(set(clause), {"if", "changes"})
        i = base["changes"].index(EVERY_FILE)
        self.assertEqual(clause["changes"], base["changes"][:i] + self.tests_globs + base["changes"][i + 1:])
        self.assertEqual(never, {"if": clause["if"], "when": "never"})
        # both come right before the rule of the other merge requests, after the tag, schedule and release rules
        at = self.rules.index(clause)
        self.assertEqual(self.rules[at + 1], never)
        self.assertEqual(self.rules[at + 2], base)
        self.assertNotIn(EVERY_FILE, self.globs)
        # one more pattern than .tested_when_changed: GitLab counts a clause of more than 50,000 path-pattern pairs as
        # matched, so this clause gets there with fewer changed paths and then STARTS the harness (the safe side)
        self.assertEqual(len(self.globs), len(base["changes"]) + 1)

    def test_the_jobs_start_as_tested_when_changed_except_test_modules_into_next(self):
        from tests.test_mr_scope import _if

        def starts(rules, env, paths):
            for rule in rules:
                if "if" in rule and not _if(rule["if"], env):
                    continue
                if "changes" in rule and not any(S.glob_match(g, p) for g in rule["changes"] for p in paths):
                    continue
                return rule.get("when", "on_success") != "never"
            return False

        mr = "merge_request_event"
        envs = {
            "into next": {"CI_PIPELINE_SOURCE": mr, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "next",
                          "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "fix/x"},
            "into main": {"CI_PIPELINE_SOURCE": mr, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
                          "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "fix/x"},
            "into another branch": {"CI_PIPELINE_SOURCE": mr, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "release-codex",
                                    "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "fix/x"},
            "the release": {"CI_PIPELINE_SOURCE": mr, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
                            "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "next"},
            "a baseline": {"CI_PIPELINE_SOURCE": mr, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "next",
                           "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "chore/baseline-0.9.70"},
            "main": {"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BRANCH": "main"},
            "a tag": {"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_TAG": "v1.2.3"},
            "nightly": {"CI_PIPELINE_SOURCE": "schedule", "MAISECRETS_SCHEDULE": "nightly-replay",
                        "NIGHTLY_REPLAY": "true"},
        }
        sets = [[p] for p in candidates()] + [["docs/USING.md"], ["maisecrets/hooks.py"], [".gitlab-ci.yml"],
                                              ["tests/test_x.py", "docs/USING.md"], ["tests/test_x.py", "hooks/run.sh"]]
        wrong = []
        for name, env in envs.items():
            for paths in sets:
                # into next the test modules do not count; everywhere else every path counts as before
                if name == "into next":
                    paths_that_count = [p for p in paths if not is_test_module(p) or p == READ_TEST_MODULE]
                else:
                    paths_that_count = paths
                want = starts(self.tested, env, paths_that_count)
                if starts(self.rules, env, paths) != want:
                    wrong.append((name, paths))
        self.assertEqual(wrong, [])

    def test_the_tests_patterns_leave_out_only_the_test_modules(self):
        cands = candidates()
        self.assertGreater(len(cands), 300)
        wrong = {}
        for p in cands:
            want = not is_test_module(p) or p == READ_TEST_MODULE
            got = any(S.glob_match(g, p) for g in self.tests_globs)
            if got != want:
                wrong[p] = got
        self.assertEqual(wrong, {})

    def test_every_path_that_replays_every_belief_starts_the_harness(self):
        # replay_select replays every belief, the 39 of the mod too, for a test helper or test data and for the files
        # of the replay: harness_claude must run for each of them
        belief = {"belief": "x", "runner": ["tests/mod.test.ts::t"], "proof": {"file": "claude-mod/maisecrets-mod.mjs"}}
        every = [p for p in candidates() + sorted(RS.ALL_FILES) if RS.select([belief], [p], ROOT)[2]]
        self.assertIn("tests/_isolate.py", every)
        self.assertIn(".gitlab-ci.yml", every)
        self.assertEqual([p for p in every if not any(S.glob_match(g, p) for g in self.globs)], [])

    def test_the_scan_finds_the_known_reads(self):
        # a scan that finds nothing would pass any rule
        found = self.found
        self.assertIn("harness/inventory.py", found.get("tests/client_tools.json", set()))
        self.assertIn("harness/codex_trust_probe.py", found.get(READ_TEST_MODULE, set()))
        self.assertIn("tests/mod.test.ts", found)
        reads, _ = python_reads(ROOT / "harness" / "inventory.py")
        self.assertEqual(reads, {"tests/client_tools.json"})

    def test_the_scan_follows_the_mod_and_the_entry_points(self):
        # a tests/ read in the mod that a test imports, or in a hook entry point, reaches the result
        mod = "claude-mod/maisecrets-mod.mjs"
        reads, local = js_reads_of("import { register } from '../claude-mod/maisecrets-mod.mjs'\n",
                                   ROOT / "tests" / "registrations.test.ts")
        self.assertEqual((reads, local), (set(), {ROOT / mod}))
        extra = "tests/test_hub.py"
        found = reads_of_the_jobs(self.doc, {mod: (ROOT / mod).read_text(encoding="utf-8")
                                             + f"\nconst X = '{extra}'\n"})
        self.assertIn(mod, found.get(extra, set()))
        self.assertEqual(text_reads_of('#!/bin/sh\n# tests/a.py\nexec python3 "$D/tests/test_b.py"\n'),
                         {"tests/test_b.py"})
        self.assertEqual(text_reads_of("@echo off\r\ncd tests\r\n"), {EVERY_FILE})
        self.assertEqual(text_reads_of("the unit tests run in CI\n", shell=False), set())
        # the scripts a shell or cmd file runs by a static name are scanned too
        self.assertIn(ROOT / "hooks" / "run.sh", shell_refs('exec bash "$ROOT/hooks/run.sh" pending\n',
                                                            ROOT / "hooks" / "ms.sh"))
        self.assertIn(ROOT / "hooks" / "dispatch.py", shell_refs('  py -3 "%HERE%dispatch.py" %*\r\n',
                                                                 ROOT / "hooks" / "run.cmd"))
        self.assertEqual(shell_refs('# exec "$ROOT/hooks/run.sh"\nexec "$X/$NAME.sh"\n', ROOT / "hooks" / "ms.sh"),
                         set())
        # the hook entry points are among the scanned files: a tests/ read added to one turns the scan red
        entry = sorted(p for p in (ROOT / "hooks").iterdir() if p.suffix in SHELL)
        self.assertTrue(entry)
        rel = entry[0].relative_to(ROOT).as_posix()
        found = reads_of_the_jobs(self.doc, {rel: entry[0].read_text(encoding="utf-8") + '\npython3 tests/test_x.py\n'})
        self.assertIn(rel, found.get("tests/test_x.py", set()))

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
            'p = "tests/test_" + "guard.py"': {"tests/test_guard.py"},
            "p = f\"tests/test_{'guard'}.py\"": {"tests/test_guard.py"},
            'p = R + "/tests/" + "test_guard.py"': {"tests/test_guard.py"},
            'p = "tests/test_" + name + ".py"': {EVERY_FILE},
            'p = f"tests/test_{name}.py"': {EVERY_FILE},
            'p = f"{n} unit tests ran"': set(),
            'p = 1 + 2': set(),
        }
        for code, want in cases.items():
            with self.subTest(code=code):
                self.assertEqual(python_reads_of(code + "\n")[0], want)
        mods = python_reads_of("from tests.test_codex_trust import FIXTURE\nimport inventory\n")[1]
        self.assertIn("tests.test_codex_trust", mods)
        self.assertEqual(module_files("tests.test_codex_trust", ROOT / "harness" / "x.py"),
                         [ROOT / READ_TEST_MODULE])
        self.assertEqual(module_files("inventory", ROOT / "harness" / "run.py"), [ROOT / "harness" / "inventory.py"])
        self.assertFalse(covered(EVERY_FILE, self.globs))
        self.assertFalse(covered("tests/test_x.py", self.globs))

    def test_every_tests_path_the_harness_jobs_read_starts_them(self):
        found = self.found
        missing = {}
        for read, by in sorted(found.items()):
            by = sorted(b for b in by if (b, read) not in NO_VERDICT)
            if by and not covered(read, self.globs):
                missing[read] = by
        self.assertEqual(missing, {}, "add these paths to .harness_when_changed in .gitlab-ci.yml")
        stale = [k for k in NO_VERDICT if k[0] not in found.get(k[1], set()) or covered(k[1], self.globs)]
        self.assertEqual(stale, [], "drop these from NO_VERDICT: the scan no longer finds them, or the rule names them")

    def test_every_pattern_names_a_file(self):
        files = [p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("*") if p.is_file()]
        for g in self.tests_globs:
            self.assertTrue(any(S.glob_match(g, f) for f in files), g)

    def test_tests_holds_regular_files_only(self):
        # harness_codex hashes the plugin folder that Codex copied from this checkout, tests/ included, and a symlink
        # makes the hash raise (maisecrets/codex_trust.py content_hash): the one way a test module could change that
        # job, so a merge request that adds one goes red in the unit suite
        odd = [p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("*")
               if p.is_symlink() or not (p.is_file() or p.is_dir())]
        self.assertEqual(odd, [])


if __name__ == "__main__":
    unittest.main()
