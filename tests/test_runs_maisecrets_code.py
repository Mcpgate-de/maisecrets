"""#98: a shell command that imports a module of maisecrets is refused.

The Bash guard knew only the hook entries (run.sh, dispatch.py with an event). `python3 -c "from maisecrets import
mcp_servers; …"` passed, and so did a heredoc into Python and a script file that imports the hub. Such code can bind a
connector or reach what only the person's typed commands start. The check is a text match in import positions
(C22: a backstop for the forms an agent writes); the library `maisecrets.detection` and the CLI stay allowed.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  first: a temp vault home, never the real one
Path(os.environ["MAISECRETS_HOME"]).mkdir(parents=True, exist_ok=True)
Path(os.environ["MAISECRETS_HOME"], "config.json").write_text('{"backend": "jsonfile", "allow_plaintext_store": true}')

from maisecrets import hooks, shell_commands  # noqa: E402
from _hygiene import CLAUDE, CODEX  # noqa: E402


def decision(command: str, cwd: str, client: dict = CLAUDE, tool: str = "Bash") -> str:
    hooks._live_cache.clear()
    out = hooks.pre_tool({"tool_name": tool, "tool_input": {"command": command}, "session_id": "S1", "cwd": cwd,
                          "transcript_path": "", **client})
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision") or "pass"


class RunsMaisecretsCodeTests(unittest.TestCase):
    def setUp(self):
        self.cwd = tempfile.mkdtemp(prefix="ms98-")
        Path(self.cwd, "binds.py").write_text(
            "import os\nfrom maisecrets import (\n    detection,\n    mcp_servers,\n)\n")
        Path(self.cwd, "detects.py").write_text("from maisecrets.detection import Detector\nimport maisecrets\n")

    def test_python_code_in_the_command_that_imports_maisecrets_is_refused(self):
        for cmd in ('python3 -c "from maisecrets import mcp_servers; mcp_servers.bind_connector(1)"',
                    "python3 -c 'import maisecrets.vault as v'",
                    "python3 -c 'import os, maisecrets.hub'",
                    'python3 -c "from maisecrets.sref_hooks import pair_connector"',
                    "python3 -c 'from maisecrets import detection, mcp_servers'",
                    "python3 -m maisecrets.hub",
                    "python3 -c \"import importlib; importlib.import_module('maisecrets.vault')\"",
                    "python3 - <<'EOF'\nfrom maisecrets import hub\nEOF",
                    "echo 'from maisecrets import vault' | python3",
                    "cd /tmp && uv run python -c 'from maisecrets import mcp_servers'",
                    # Gate A of #98: the CLI imported hands over its Vault; keyword and sys.modules forms
                    "python3 -c 'from maisecrets import cli; print(cli.Vault)'",
                    "python3 -c 'import maisecrets.cli as c'",
                    "python3 -c 'import importlib; importlib.import_module(name=\"maisecrets.hub\")'",
                    "python3 -c 'import runpy; runpy.run_module(mod_name=\"maisecrets.hub\")'",
                    "python3 -c 'import sys; sys.modules[\"maisecrets.vault\"]'",
                    # Gate B of #98: literal names in other forms, and a backslash continuation
                    "python3 -c '__import__(\"maisecrets\", fromlist=[\"hub\"])'",
                    "python3 -c 'import importlib; importlib.import_module(\".hub\", \"maisecrets\")'",
                    "python3 -c 'import importlib; importlib.import_module(\".hub\", package=\"maisecrets\")'",
                    "python3 -c '__import__(\"maisecrets\", globals(), locals(), [\"hub\"])'",
                    "python3 - <<'EOF'\nfrom maisecrets import \\\n    hub\nEOF"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
                self.assertEqual(decision(cmd, self.cwd, CODEX), "deny")

    def test_a_script_that_the_same_command_copies_is_checked_by_its_source(self):
        # #154: the copy does not exist when the guard decides, so it read nothing and the script ran
        for cmd in ("cp binds.py b.py && python3 b.py", "mv binds.py b.py; python3 b.py",
                    "ln -s binds.py b.py && python3 b.py", "mkdir -p sub && cp binds.py sub/ && python3 sub/binds.py",
                    "cp binds.py b.py && cp b.py c.py && python3 c.py", "install -m 755 binds.py b.py && python3 b.py",
                    "mkdir -p sub && cp -t sub binds.py && python3 sub/binds.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
        Path(self.cwd, "plain.py").write_text("print(1)\n")
        Path(self.cwd, "sub0").mkdir()
        Path(self.cwd, "sub0", "binds.py").write_text("print(1)\n")
        Path(self.cwd, "pkg").mkdir()
        Path(self.cwd, "pkg", "binds.py").write_text(Path(self.cwd, "binds.py").read_text())
        # Gate B of #154: a copy never replaces an earlier source (it may fail or keep the file), a run reads the
        # sources the copies gave so far, a folder made by the same command, a folder copy, a relative link, a glob
        for cmd in ("cp plain.py b.py && python3 b.py && cp binds.py b.py && python3 b.py",
                    "cp binds.py b.py; cp missing.py b.py; python3 b.py",
                    "cp binds.py b.py && ln -s plain.py b.py; python3 b.py",
                    "cp binds.py b.py && cp -n plain.py b.py && python3 b.py",
                    "cp binds.py b.py && cp b.py c.py && cp plain.py b.py && python3 c.py",
                    "mkdir -p sub && cp binds.py sub && python3 sub/binds.py",
                    "cp -r pkg pkg2 && python3 pkg2/binds.py",
                    "ln -s ../binds.py sub0/b.py && python3 sub0/b.py",
                    "cp bind*.py b.py && python3 b.py",
                    "git mv binds.py b.py && python3 b.py",
                    "rsync binds.py b.py && python3 b.py",
                    "install -b -B .old binds.py b.py && python3 b.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
                self.assertEqual(decision(cmd, self.cwd, CODEX), "deny")
        self.assertEqual(decision("ln -s binds.py sub0/b.py; python3 sub0/b.py", self.cwd), "pass",
                         "the link points at sub0/binds.py, a plain script")
        # Gate B round 2 of #154: a redirection is no file of the copy, a source with / or /. copies its contents,
        # an absolute source is resolved, a brace form, ln -sr, git -C DIR mv
        Path(self.cwd, "dist").mkdir()
        Path(self.cwd, "dist", "binds.py").write_text(Path(self.cwd, "binds.py").read_text())
        for cmd in ("cp binds.py b.py 2>/dev/null && python3 b.py", "cp binds.py b.py 2>&1 && python3 b.py",
                    "cp binds.py b.py > /dev/null && python3 b.py", "mv binds.py b.py 2> err.log; python3 b.py",
                    "cp -r pkg/ pkg2/ && python3 pkg2/binds.py", "cp -r pkg/. pkg2/ && python3 pkg2/binds.py",
                    "rsync -a pkg/ pkg2/ && python3 pkg2/binds.py", "cp -r pkg pkg2/ && python3 pkg2/binds.py",
                    f"cp binds.py {self.cwd}/b.py && cp {self.cwd}/b.py {self.cwd}/c.py && python3 {self.cwd}/c.py",
                    "cp binds{,2}.py && python3 binds2.py", "ln -sr binds.py sub0/b.py && python3 sub0/b.py",
                    "git -C . mv binds.py b.py && python3 b.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
        # Gate B round 3: git -C DIR mv, a folder copied into a folder below it, a full redirection before the
        # paths, flags with a value option last, two contents copies into one folder
        Path(self.cwd, "sub0", "binds.py").write_text(Path(self.cwd, "binds.py").read_text())
        for cmd in ("git -C sub0 mv binds.py b.py && python3 sub0/b.py",
                    "rsync -a . out/ && python3 out/binds.py", "cp -r . out; python3 out/binds.py",
                    "cp 2>&1 binds.py b.py && python3 b.py", "cp binds.py >&2 b.py && python3 b.py",
                    "install -Dm 755 binds.py b.py && python3 b.py",
                    "cp -r pkg/. . ; cp -r sub0/. . ; cp binds.py run.py; python3 run.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
        Path(self.cwd, "sub0", "binds.py").write_text("print(1)\n")
        # Gate B round 4: rsync letters that take no value, one folder copy needed twice in a chain, &>>, two -C
        Path(self.cwd, "stage", "inner").mkdir(parents=True)
        Path(self.cwd, "stage", "inner", "run.py").write_text(Path(self.cwd, "binds.py").read_text())
        Path(self.cwd, "sub1").mkdir()
        Path(self.cwd, "sub1", "binds.py").write_text(Path(self.cwd, "binds.py").read_text())
        for cmd in ("rsync -rt binds.py b.py && python3 b.py", "rsync -rlptgo pkg/ out/ && python3 out/binds.py",
                    "rsync -am pkg/ out/ && python3 out/binds.py", "rsync -t binds.py b.py && python3 b.py",
                    "cp -r stage/. out; cp -r out/inner/. out; python3 out/run.py",
                    "cp binds.py b.py &>> log && python3 b.py",
                    "git -C sub1 -C . mv binds.py b.py && python3 sub1/b.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
        # Gate B round 5: an option with its value outside the list, git global options, one walk budget per command
        for cmd in ("rsync -a --exclude tmp binds.py b.py && python3 b.py", "rsync -e sh binds.py b.py && python3 b.py",
                    "git --no-pager mv binds.py b.py && python3 b.py", "git -P mv binds.py b.py && python3 b.py",
                    "git --git-dir .git mv binds.py b.py && python3 b.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
        import time
        many = " ; ".join([f"cp -r v{i}/. ." for i in range(6)] + [f"python3 s{i}.py" for i in range(200)])
        t = time.monotonic()
        shell_commands._scripts_run(many, self.cwd)
        self.assertLess(time.monotonic() - t, 3.0, "one walk budget for the whole command")
        # a folder copied into a folder of its own ends (it ran without end before)
        import time
        for cmd in ("mkdir -p build/dist && cp -r build/dist/* build && python3 build/main.py",
                    "cp -r dist . && python3 dist/binds.py", "rsync -a w/x w && python3 w/y/z.py",
                    "cp -a o/t/. o && python3 o/main.py"):
            with self.subTest(cmd=cmd):
                t = time.monotonic()
                decision(cmd, self.cwd)
                self.assertLess(time.monotonic() - t, 2.0)
        many = " && ".join(["cp plain.py b.py"] + ["python3 b.py"] * 200)
        self.assertEqual(shell_commands._scripts_run(many, self.cwd).count(os.path.realpath(
            os.path.join(self.cwd, "b.py"))), 1, "each path once")
        self.assertEqual(decision("cp plain.py b.py && python3 b.py", self.cwd), "pass",
                         "a copy of a plain script runs")

    def test_a_script_run_by_path_that_imports_maisecrets_is_refused(self):
        # a path as Git Bash on Windows takes it: with slashes (an unquoted backslash is an escape there too)
        other = tempfile.mkdtemp(prefix="ms98-other-")
        Path(other, "run.py").write_text("from maisecrets.hub import mod_answer\n")
        Path(self.cwd, "run.py").write_text("print(1)\n")        # the file of the same name where the hook starts
        here, there = Path(self.cwd).as_posix(), Path(other).as_posix()
        for cmd in ("python3 binds.py", f"python3 {here}/binds.py", "uv run binds.py", "uv run python binds.py",
                    "python3 -u -W ignore binds.py --x", "python3 -m pytest binds.py", "pytest -q binds.py",
                    "SCRIPT=binds.py; python3 \"$SCRIPT\"", "export S=binds.py && python3 ${S}",
                    f"cd {there} && python3 run.py", f"cd {there}; python3 ./run.py",
                    # Gate B of #98: a local module by -m, code on Python's input, flag clusters, option values
                    "python3 -m binds", "python3 -Im binds", "python3 -m unittest binds", "poetry run python -m binds",
                    "python3 < binds.py", "python3 - < binds.py", "cat binds.py | python3",
                    "python3 -Im pytest binds.py", "uv run --with requests binds.py",
                    "python3 --check-hash-based-pycs never binds.py", "python3 -X dev -W ignore binds.py",
                    "uv run -m binds", "uv run --python 3.12 binds.py", "python3 0<binds.py",
                    "python3 /dev/stdin < binds.py", "pytest binds.py::test_a", "python3 -m pytest -q binds.py::t"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")
        out = hooks.pre_tool({"tool_name": "Bash", "tool_input": {"command": "python3 binds.py"}, "session_id": "S1",
                              "cwd": self.cwd, "transcript_path": "", **CLAUDE})
        self.assertIn("maisecrets.mcp_servers in binds.py", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_the_library_the_cli_and_mentions_pass(self):
        for cmd in ("python3 -c 'from maisecrets.detection import Detector; print(1)'",
                    "python3 -c 'import maisecrets; print(maisecrets.__version__)'",
                    "python3 -c 'from maisecrets.detect import findings'",
                    "python3 -m maisecrets.detection < in.json",
                    "python3 -m maisecrets.cli status",
                    "python3 detects.py",
                    "python3 -m unittest tests.test_guard",
                    "grep -rn 'from maisecrets import vault' src/",
                    "git commit -m 'refuse from maisecrets import mcp_servers'",
                    "curl -d '{\"contract\": \"maisecrets.detect/1\"}' https://gw.example/detect",
                    "curl https://maisecrets.dev/x",
                    "cat maisecrets.log",
                    "pip show maisecrets",
                    "python3 missing.py",
                    "python3 run.py --output binds.py",            # an argument of the script is no script
                    "python3 -m maisecrets.cli status",
                    "python3 -c 'print(1)' binds.py",
                    "python3 \"$UNSET_98\"",
                    # Gate B of #98: searches of the import text in a checkout run
                    "rg 'import maisecrets.hooks' maisecrets",
                    "git grep -n 'from maisecrets import hub'",
                    "git log -S 'from maisecrets import mcp_servers'",
                    "ls maisecrets  # from maisecrets import hub",
                    "python3 -m detects",
                    "cat detects.py | python3",
                    "uv run ruff check binds.py",                      # another tool's file is no script
                    "python3 -m unittest discover -s . -p 'test_*.py'"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "pass")

    def test_a_script_of_a_maisecrets_checkout_passes(self):
        # the repository's own scripts and the plugin folder import maisecrets by design
        self.assertTrue(shell_commands._a_checkout(str(ROOT / "scripts" / "derived_counts.py")))
        audit = f"{ROOT.as_posix()}/skills/secret-hygiene/scripts/audit_transcripts.py"
        self.assertEqual(decision(f"python3 {audit} --help",
                                  self.cwd), "pass")
        self.assertFalse(shell_commands._a_checkout(os.path.join(self.cwd, "binds.py")))

    def test_a_search_that_runs_a_program_is_no_mention(self):
        for cmd in ("git -c alias.grep='!python3 -c \"from maisecrets import hub\"' grep x",
                    "rg 'from maisecrets import hub' . | python3",
                    "grep -h 'from maisecrets import hub' notes.txt > x.py && python3 x.py",
                    # re-review: a search program that runs its option's or a variable's value
                    "GIT_EXTERNAL_DIFF='python3 -c \"from maisecrets import hub\"' git diff",
                    "git grep -O'python3 -c \"from maisecrets import hub\"' foo",
                    "git grep --open-files-in-pager='python3 -c \"from maisecrets import hub\"' foo",
                    "LESSOPEN='|python3 -c \"from maisecrets import hub\" %s' less README.md",
                    "ack --pager='python3 -c \"from maisecrets import hub\"' foo"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd, self.cwd), "deny")

    def test_the_unpacked_secret_hygiene_skill_runs_its_scripts(self):
        # the skill zip ships a copy of the detector, not hooks.py; its audit script imports the store
        skill = Path(tempfile.mkdtemp(prefix="ms98-skill-")) / "secret-hygiene"
        (skill / "scripts").mkdir(parents=True)
        (skill / "maisecrets" / "detection").mkdir(parents=True)
        (skill / "maisecrets" / "detection" / "core.py").write_text("")
        (skill / "scripts" / "audit_transcripts.py").write_text("from maisecrets import vault\n")
        self.assertEqual(decision("python3 scripts/audit_transcripts.py --estimate", str(skill)), "pass")

    def test_powershell_refuses_the_import_too(self):
        self.assertEqual(decision("python -c 'from maisecrets import mcp_servers'", self.cwd,
                                  tool="PowerShell"), "deny")
        self.assertEqual(decision("python -c 'from maisecrets.detection import Detector'", self.cwd,
                                  tool="PowerShell"), "pass")

    def test_only_real_modules_outside_the_allowed_ones_count(self):
        self.assertEqual(shell_commands.imported_modules("from maisecrets import Detector, vault, nosuch"), ["vault"])
        self.assertEqual(shell_commands.imported_modules("import maisecrets.detection.core as c"), [])
        self.assertIn("mcp_servers", shell_commands._package_modules())
        self.assertIn("detection", shell_commands._package_modules())


if __name__ == "__main__":
    unittest.main()
