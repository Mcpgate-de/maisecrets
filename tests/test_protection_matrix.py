"""#159: docs/PROTECTION-MATRIX.md states only what a test can show. The status of each cell is held here, so a status
changes only together with this test (Gate B of #159: a check of the form alone let every flip to "proven" pass).
Besides: each status is built from the status words, each harness scenario a cell names exists in the harness of its
client and is no known gap, a proven cell names a test and its versions, and every code name of a proof stands in
backticks, so the check sees it.

Run: python3 -m unittest tests.test_protection_matrix -v
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "PROTECTION-MATRIX.md"
CLI = "Claude Code CLI with the mod (Claude Code 2.1.287 and later)"
NO_MOD = "Claude Code CLI with the rewrite off, or without the mod"
COWORK = "Cowork (Claude desktop app, Claude Code in a Linux VM)"
CODEX = "Codex CLI"
EXPECTED = {
    CLI: {
        "F1": "proven", "F2": "not proven", "F3": "proven", "F4": "proven", "F5": "proven",
        "F6": "not proven (level U)", "F7": "known unprotected (by design, the default)", "F8": "proven",
        "F9": "not proven towards the model; known unprotected towards the vendor", "F10": "not proven",
        "F11": "not proven (the notice is proven)", "F12": "not proven (the model requests are proven)",
        "F13": "not proven",
    },
    NO_MOD: {
        "F1": "proven (blocked, not rewritten)", "F4": "known unprotected", "F5": "known unprotected",
        "F6": "not proven (level U)",
    },
    "Claude desktop app, Code tab": {"all": "not proven"},
    COWORK: {
        "F1": "not enforceable by the plugin; known unprotected", "F2": "not proven (observed)",
        "F3": "not proven (observed)", "F4": "not proven (observed)", "F5": "not proven", "F6": "not proven",
        "F7": "not proven", "F8": "not proven",
        "F9": "not proven towards the model (observed); known unprotected towards the vendor", "F10": "not proven",
        "F11": "not proven", "F12": "known unprotected", "F13": "not proven",
    },
    CODEX: {"F1": "proven (blocked, no rewrite in Codex)", "F3": "proven", "F4": "proven"},
    "Codex in the ChatGPT desktop app": {"all": "not proven"},
}
WORDS = ("proven", "known unprotected", "not enforceable by the plugin", "not proven", "not applicable")
STATUS_RE = re.compile(r"(?:%s)(?: towards the (?:model|vendor))?(?: \([^()]+\))?" % "|".join(
    sorted(map(re.escape, WORDS), key=len, reverse=True)))
KNOWN_GAPS = {"post_tool_crash_without_mod"}     # scenarios that show a leak: never the proof of "proven"


def _scenarios(path: Path) -> set:
    src = path.read_text(encoding="utf-8")
    at = src.index("SCENARIOS = {")
    return set(re.findall(r'^ {4}"([a-z0-9_]+)":', src[at:], re.M))


CLAUDE = _scenarios(ROOT / "harness" / "run.py")
CODEX_SCENARIOS = _scenarios(ROOT / "harness" / "codex.py")
SCREENS = {p.name for p in (ROOT / "harness").glob("*screen.py")}


def _tables(text: str) -> dict:
    """{heading: {flow: (status, proof, versions)}} of each `## ` section whose table has five columns."""
    out, section = {}, None
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:]
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if section and line.startswith("| ") and len(cells) == 5 and cells[0] not in ("Flow", "---"):
            m = re.match(r"(F(?:[1-9]|1[0-3])\b|all$)", cells[0])
            out.setdefault(section, {})[m.group(1) if m else cells[0]] = (cells[1], cells[2], cells[3])
    return out


def _named(proof: str) -> list:
    """(pool, name) of each scenario a proof names: H `x`, S `x.py`, `harness/codex.py` `x`."""
    out = []
    for kind, names in re.findall(r"(?<![\w-])(H|S|`harness/codex\.py`)((?:,? ?`[a-z0-9_.]+`)+)", proof):
        pool = "screens" if kind == "S" else "codex" if "codex" in kind else "claude"
        out += [(pool, n) for n in re.findall(r"`([a-z0-9_.]+)`", names)]
    return out


def problems(text: str) -> list:
    """What is wrong with the matrix text; [] when it is sound."""
    found = []
    tables = _tables(text)
    if {c: set(rows) for c, rows in tables.items()} != {c: set(rows) for c, rows in EXPECTED.items()}:
        found.append("the clients or the flows of a table changed")
    pools = {"claude": CLAUDE, "codex": CODEX_SCENARIOS, "screens": SCREENS}
    for client, rows in tables.items():
        allowed = {"codex"} if client == CODEX else {"claude", "screens"}
        for flow, (status, proof, versions) in rows.items():
            where = f"{client} / {flow}"
            if EXPECTED.get(client, {}).get(flow) != status:
                found.append(f"{where}: status {status!r}")
            parts = [p.strip() for p in status.split(";")]
            if not all(STATUS_RE.fullmatch(p) for p in parts):
                found.append(f"{where}: no status word in {status!r}")
            named = _named(proof)
            for pool, name in named:
                if pool not in allowed or name not in pools[pool]:
                    found.append(f"{where}: {name} is no scenario of this client's harness")
            plain = set(re.findall(r"(?<![`\w./-])([a-z0-9]+(?:_[a-z0-9]+)+)(?![`\w])", proof))
            if plain:
                found.append(f"{where}: a code name without backticks: {sorted(plain)}")
            if parts[0].startswith("proven"):
                if not named:
                    found.append(f"{where}: proven with no named test")
                if KNOWN_GAPS & {n for _p, n in named}:
                    found.append(f"{where}: proven by a known gap")
                if not versions:
                    found.append(f"{where}: proven with no versions")
    return found


class ProtectionMatrixTests(unittest.TestCase):
    TEXT = MATRIX.read_text(encoding="utf-8")

    def test_the_matrix_is_sound(self):
        tables = _tables(self.TEXT)
        self.assertGreaterEqual(sum(len(r) for r in tables.values()), 30, "premise: the tables are read")
        self.assertGreaterEqual(sum(len(_named(p)) for rows in tables.values() for _s, p, _v in rows.values()), 30,
                                "premise: the cells name the harness scenarios")
        self.assertEqual(problems(self.TEXT), [])

    def test_the_check_sees_each_kind_of_wrong_matrix(self):
        # Gate A and Gate B of #159: edits that a check of the form alone let pass
        cases = {
            "a bare unknown name": ("`subagent_report_passes`: with", "`subagent_report_passes`, no_such_one_x: with"),
            "a bare known name": ("H `prompt_secret`, `slash_command_secret`, `slash_after",
                                  "H `prompt_secret`, slash_command_secret, `slash_after"),
            "an unknown backticked name": ("H `bash_echo`,", "H `no_such_scenario`, `bash_echo`,"),
            "a status that is no status word": ("| F11 names | not proven (the notice",
                                                "| F11 names | provenance unknown (the notice"),
            "a heading changed": ("## Codex CLI\n", "### Codex CLI\n"),
            "the Cowork gap softened": ("| not enforceable by the plugin; known unprotected |", "| not proven |"),
            "a row with no flow": ("| F13 other requests | not proven | no test |", "| other | not proven | no test |"),
            "a known unprotected cell made proven": (
                "| F7 subagent report | known unprotected (by design, the default)", "| F7 subagent report | proven"),
            "a Cowork cell made proven": ("| F2 prompt after it | not proven (observed)",
                                          "| F2 prompt after it | proven"),
            "a Claude scenario in a Codex cell": ("`harness/codex.py` `bash_echo` | CX-0.171",
                                                  "`harness/codex.py` `read_env` | CX-0.171"),
            "a known gap as proof": ("| F4 tool output when the hook crashes | known unprotected |",
                                     "| F4 tool output when the hook crashes | proven |"),
            "a row deleted": ("| F2 prompt | not proven | the same hook", "| X2 prompt | not proven | the same hook"),
            "a proven cell with no versions": ("`code_mode_rehydrate` | H-2.1.339 |", "`code_mode_rehydrate` | |"),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.TEXT.count(old), 1, "premise: the edit applies once")
                self.assertNotEqual(problems(self.TEXT.replace(old, new)), [])


if __name__ == "__main__":
    unittest.main()
