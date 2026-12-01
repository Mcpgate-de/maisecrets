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

    def test_an_event_named_only_outside_the_section_counts_as_unnamed(self):
        mod = "on('ui.close', f)\non('tool.call', g)\n"
        readme = f"# x\n`ui.close` here\n{SECTION}\n\n- `tool.call` refuses\n## Next\n`ui.close`\n"
        self.assertEqual(unnamed(mod, readme), ["ui.close"])


if __name__ == "__main__":
    unittest.main()
