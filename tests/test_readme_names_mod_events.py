"""The README names every event the mod hooks (the plugin directory refuses an unexplained one).

The directory's validation step asks the README to say what a mod hook does when the hook's event is also the
name of a call (0.9.36: `ui.close`, after #112 removed the hook it named before). It names one such hook per
version, the first in the file, so a hook stays unexplained until the one before it goes. This test asks for all.
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir

ROOT = Path(__file__).resolve().parent.parent
MOD = ROOT / "claude-mod" / "maisecrets-mod.mjs"
README = ROOT / "README.md"
DIRECTORY_README = ROOT / "docs" / "DIRECTORY-README.md"
SECTION = "## What the Claude Code mod does"

ON_RE = re.compile(r"\bon\(\s*'([a-z]+(?:\.[a-zA-Z]+)+)'")


def mod_events(text: str) -> set[str]:
    return set(ON_RE.findall(text))


def section(text: str) -> str:
    start = text.index(SECTION) + len(SECTION)
    end = text.find("\n## ", start)
    return text[start:] if end < 0 else text[start:end]


def unnamed(mod: str, readme: str) -> list[str]:
    body = section(readme)
    return sorted(e for e in mod_events(mod) if f"`{e}`" not in body)


class ReadmeNamesModEvents(unittest.TestCase):
    def test_every_hooked_event_is_named_in_the_mod_section(self):
        mod = MOD.read_text(encoding="utf-8")
        events = mod_events(mod)
        self.assertGreaterEqual(len(events), 8, events)          # the population: the mod's real registrations
        self.assertIn("ui.close", events)
        self.assertEqual(unnamed(mod, README.read_text(encoding="utf-8")), [],
                         f'name each event in backticks under "{SECTION}" and say what its hook does')

    def test_the_directory_readme_gives_each_event_that_is_also_a_call_a_row_of_its_own(self):
        # the release tree ships docs/DIRECTORY-README.md as its README (scripts/build_release_tree.py): the directory
        # reads that file. 0.9.37 named ui.close only in a shared row, and the validation step failed again
        mod = MOD.read_text(encoding="utf-8")
        table = DIRECTORY_README.read_text(encoding="utf-8")
        rows = [r.split("|")[1] for r in table.splitlines() if r.startswith("| `")]
        calls = {e for e in mod_events(mod) if re.search(r"\$\." + re.escape(e) + r"\(", mod)}
        self.assertIn("ui.close", calls)                       # the population: the event the directory flagged
        missing = sorted(e for e in mod_events(mod) if not any(f"`{e}`" in r for r in rows))
        self.assertEqual(missing, [], "name each event of the mod in the hook table of docs/DIRECTORY-README.md")
        shared = sorted(e for e in calls if not any(r.strip() == f"`{e}`" for r in rows))
        self.assertEqual(shared, [], "an event that is also the name of a call needs a row of its own")

    def test_an_event_named_only_outside_the_section_counts_as_unnamed(self):
        mod = "on('ui.close', f)\non('tool.call', g)\n"
        readme = f"# x\n`ui.close` here\n{SECTION}\n\n- `tool.call` refuses\n## Next\n`ui.close`\n"
        self.assertEqual(unnamed(mod, readme), ["ui.close"])


if __name__ == "__main__":
    unittest.main()
