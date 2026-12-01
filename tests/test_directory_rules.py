"""The rules of the Claude plugin directory that a hook command must keep (pre-submission checklist).

The directory refused the 0.5.15 update: "Spell the program by name (node server.js, ${CLAUDE_PLUGIN_ROOT}/bin/x)
instead of computing it", for every hook (2026-09-30). The PowerShell part of each hook called `& $r`, a program
held in a variable. A hook command names each program it runs by its full path from ${CLAUDE_PLUGIN_ROOT}, or as a
plain command word, and runs no package launcher.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHERS = re.compile(r"(?<![\w-])(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run|uv\s+run)(?![\w-])")


def commands() -> list[tuple[str, str, str]]:
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
    out = []
    for event, entries in hooks.items():
        for entry in entries:
            for h in entry.get("hooks", []):
                for key in ("command", "commandWindows"):
                    if h.get(key):
                        out.append((event, key, h[key]))
    return out


class HookCommandTests(unittest.TestCase):
    def test_every_program_is_named_not_computed(self):
        for event, key, cmd in commands():
            with self.subTest(event=event, key=key):
                # a call operator or an exec of a variable computes the program
                self.assertNotRegex(cmd, r"&\s*\$", "PowerShell calls a program held in a variable")
                self.assertNotRegex(cmd, r"(?m)(?:^|[;&|{]\s*)\$[\w:]+\s+(?!=)",
                                    "a shell runs a program held in a variable (an assignment $x = … is none)")
                for call in re.findall(r"&\s*(\"[^\"]*\"|'[^']*'|\S+)", cmd):
                    with self.subTest(call=call):
                        self.assertTrue(call.strip("\"'").startswith("${CLAUDE_PLUGIN_ROOT}/"), call)

    def test_every_path_starts_at_the_plugin_root(self):
        for event, key, cmd in commands():
            with self.subTest(event=event, key=key):
                for path in re.findall(r"[\"']([^\"']*/hooks/[^\"']*)[\"']", cmd):
                    self.assertTrue(path.startswith("${CLAUDE_PLUGIN_ROOT}/"), path)

    def test_no_package_launcher(self):
        for event, key, cmd in commands():
            with self.subTest(event=event, key=key):
                self.assertIsNone(LAUNCHERS.search(cmd))


# The directory refused the tree of !731 (#115): "Code the directory may not be able to read —
# maisecrets/detection/core.py". The only new thing there was `import base64` and a b64decode in _pem_banner.
ENCODING_MODULES = {"base64", "binascii", "codecs", "zlib", "gzip", "bz2", "lzma", "marshal", "pickle"}
DECODE_CALLS = {"b64decode", "urlsafe_b64decode", "standard_b64decode", "b32decode", "b16decode", "b85decode",
                "a85decode", "decodebytes", "a2b_base64", "a2b_hex", "unhexlify", "decompress", "decompressobj",
                "decode", "fromhex"}
RUN_CALLS = {"exec", "eval", "compile", "__import__"}


def decode_sites(path: Path) -> list[str]:
    """The imports of an encoding module and the calls of a decode or run function in one source file."""
    import ast
    out = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            out += [f"{node.lineno}: import {a.name}" for a in node.names if a.name.split(".")[0] in ENCODING_MODULES]
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in ENCODING_MODULES:
            out.append(f"{node.lineno}: from {node.module} import")
        elif isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in DECODE_CALLS | {"exec", "eval"}:
                out.append(f"{node.lineno}: .{f.attr}()")
            elif isinstance(f, ast.Name) and f.id in DECODE_CALLS | RUN_CALLS:
                out.append(f"{node.lineno}: {f.id}()")
    return out


class EncodedCodeTests(unittest.TestCase):
    def test_the_detection_core_decodes_nothing(self):
        """core.py is the largest file the directory reads. A decode there is a refusal; a check that needs the
        bytes of a base64 run uses value_checks (_b64_head), whose decode the directory accepted before !731."""
        self.assertEqual(decode_sites(ROOT / "maisecrets" / "detection" / "core.py"), [])

    def test_the_finder_sees_a_decode(self):
        """The premise: decode_sites finds each form, so an empty list above is no blind spot."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.py"
            p.write_text("import base64\nfrom zlib import decompress\nbase64.b64decode(s).decode('utf-8')\n"
                         "exec(c)\nbinascii.a2b_base64(s)\nb64decode(s)\nbuiltins.exec(c)\n", encoding="utf-8")
            self.assertEqual(len(decode_sites(p)), 8, decode_sites(p))


if __name__ == "__main__":
    unittest.main()
