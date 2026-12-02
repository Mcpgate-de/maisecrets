"""Whether Codex runs the hooks of this plugin folder, read from Codex's own config (read only).

Codex runs a plugin hook only while the trust the person gave it matches the hook. Per hook it keeps, in config.toml,
`[hooks.state."<plugin id>:hooks/hooks.json:<event>:<group>:<handler>"]`:
- `trusted_hash`: the hook's declaration (event, matcher, command, timeout, from 0.173 on `onFailure`; codex-rs
  hooks/src/engine/discovery.rs). Only the form of the installed Codex counts (#145: a trust from 0.171 made
  0.173.0 block every prompt with no reason);
- `trusted_content_hash`, from Codex 0.164 on: the contents of the whole plugin folder
  (hooks/src/engine/plugin_fingerprint.rs, openai/codex#54619). A new maisecrets version is a new folder, so Codex
  asks again after each update, and until then it lets every prompt and tool call through (measured with
  codex-cli 0.164.0-alpha.4, 2026-10-19).
No hook can say that it does not run, so /maisecrets status says it. Both hashes are recomputed here; the values
Codex itself gave for a fixture plugin pin the recipe (tests/test_codex_trust.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
from pathlib import Path

EVENTS = {"SessionStart": "session_start", "UserPromptSubmit": "user_prompt_submit",
          "PreToolUse": "pre_tool_use", "PostToolUse": "post_tool_use"}
# the protecting events only: SessionEnd deletes the values a server gave, and an untrusted one protects nothing less
_SKIPPED = ("__pycache__", ".venv")
# the first Codex whose declaration hash holds onFailure (openai/codex#62831; 0.173.0-alpha.4 measured 2026-11-23, the
# field in alpha.2 and newer per the release notes). Codex publishes alpha prereleases only; another suffix (-beta,
# -rc) counts as its release
ON_FAILURE_IN_HASH = (0, 173, 0)
_VERSION_RE = re.compile(r"codex-cli (\d+)\.(\d+)\.(\d+)(?:-alpha\.(\d+))?")
# the status runs in the prompt hook, inside its 7 s watchdog: `codex --version` took 0.07 s (npm install, 2026-12-02)
VERSION_TIMEOUT = 1.0


def _parse_version(out: str) -> tuple | None:
    m = _VERSION_RE.search(out or "")
    if not m:
        return None
    version = tuple(int(x) for x in m.group(1, 2, 3))
    if version == ON_FAILURE_IN_HASH and m.group(4) is not None and int(m.group(4)) < 2:
        return None                    # 0.173.0-alpha.0 and .1: before #62831
    return version


def _in_current_folder(path: str) -> bool:
    try:
        here = os.path.realpath(os.getcwd())
    except OSError:                    # a removed current folder
        return False
    # the folder of the found name, not of its target: a link planted here still counts as here
    return os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(path)))) == os.path.normcase(here)


def codex_version() -> tuple | None:
    """The version of the codex on PATH, or None. The hook payload names no version, and status runs in Claude
    Code too, so it asks the binary. A missing, slow or odd binary is unknown, and so is one in the current folder
    (shutil.which looks there on Windows, and on POSIX when PATH holds "." or an empty entry)."""
    path = shutil.which("codex")
    if not path or _in_current_folder(path):
        return None
    # a file, not a pipe: a grandchild that holds the output open (the npm wrapper's binary, a .cmd's child) would
    # keep a pipe read waiting past the kill; on Windows that ran 5 s in a 1 s timeout (CI, 2026-12-02)
    try:
        out = tempfile.TemporaryFile()
    except OSError:                    # no writable temp folder: unknown, and the rest of the status still runs
        return None
    with out:
        try:
            proc = subprocess.Popen([path, "--version"], stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.DEVNULL)
        except (OSError, ValueError):
            return None
        try:
            code = proc.wait(timeout=VERSION_TIMEOUT)
        except subprocess.SubprocessError:
            proc.kill()
            try:
                proc.wait(timeout=VERSION_TIMEOUT)    # the direct child only; a kill may not end one stuck in I/O
            except subprocess.SubprocessError:
                pass
            return None
        if code != 0:
            return None
        out.seek(0)
        return _parse_version(out.read(4096).decode("utf-8", "replace"))


def declaration_hash(event: str, group: dict, handler: dict, windows: bool) -> str:
    command = (handler.get("commandWindows") or handler["command"]) if windows else handler["command"]
    hook = {"type": "command", "command": command, "timeout": handler.get("timeout", 600), "async": False}
    if handler.get("statusMessage") is not None:
        hook["statusMessage"] = handler["statusMessage"]   # part of the declaration (codex-rs config/hook_config.rs)
    if handler.get("onFailure") is not None:
        hook["onFailure"] = handler["onFailure"]   # part of it from Codex 0.173 on (openai/codex#62831)
    identity = {"event_name": EVENTS[event], "hooks": [hook]}
    if group.get("matcher") is not None:
        identity["matcher"] = group["matcher"]
    blob = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def content_hash(root: Path, windows: bool | None = None) -> str:
    """The plugin folder as Codex fingerprints it: depth first in byte order of the names, without bytecode,
    virtual environments and package metadata. A symlink makes Codex fail the check, and this raises."""
    h = hashlib.sha256(b"codex-plugin-bundle-v1")
    pending = [root]
    while pending:
        path = pending.pop()
        rel = "" if path == root else path.relative_to(root).as_posix()
        name = path.name if rel else ""
        if name in _SKIPPED or name.endswith(".pyc") or name.endswith(".egg-info"):
            continue
        if (os.name == "nt") if windows is None else windows:
            rel = rel.replace("/", "\\")       # as Codex spells it there (measured, windows-latest, 2026-10-19)
        encoded = rel.encode("utf-8", "surrogateescape")
        h.update(struct.pack("<Q", len(encoded)))
        h.update(encoded)
        mode = os.lstat(path).st_mode
        if stat.S_ISDIR(mode):
            h.update(b"directory")
            pending.extend(sorted(path.iterdir(), key=lambda p: os.fsencode(p.name), reverse=True))
        elif stat.S_ISREG(mode):
            data = path.read_bytes()
            h.update(b"file")
            h.update(struct.pack("<Q", len(data)))
            h.update(data)
        else:
            raise OSError(f"Codex does not fingerprint {rel}: not a file or a folder")
    return "sha256:" + h.hexdigest()


def _plugin_id(root: Path, codex_home: Path) -> str | None:
    """<plugin>@<marketplace> for a folder Codex installed: <codex home>/plugins/cache/<marketplace>/<plugin>/<v>."""
    try:
        parts = root.resolve().relative_to((codex_home / "plugins" / "cache").resolve()).parts
    except (OSError, ValueError):
        return None
    return f"{parts[1]}@{parts[0]}" if len(parts) == 3 else None


def _legacy_baseline(codex_home: Path, plugin_id: str) -> str | None:
    """The contents an approval from before Codex 0.164 is pinned to, at its first run on 0.164 or newer
    (hooks/src/engine/plugin_trust.rs, legacy_trust_path: the real path of config.toml and the plugin id)."""
    config = os.path.realpath(codex_home / "config.toml")
    h = hashlib.sha256()
    for part in (os.fsencode(config), plugin_id.encode("utf-8")):
        h.update(struct.pack("<Q", len(part)))
        h.update(part)
    try:
        return (Path(config).parent / ".hook-trust" / h.hexdigest()).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _load_toml(path: Path) -> dict | None:
    try:
        import tomllib
    except ImportError:              # Python 3.10 and older
        return None
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, ValueError):
        return None


def status_lines(root: Path, codex_home: Path, windows: bool | None = None) -> list[str]:
    """The lines /maisecrets status prints for Codex; none for a folder Codex did not install."""
    windows = os.name == "nt" if windows is None else windows
    plugin_id = _plugin_id(root, codex_home)
    if plugin_id is None:
        return []
    cfg = _load_toml(codex_home / "config.toml")
    if cfg is None:
        return ["codex hooks: unknown (needs Python 3.11 or newer to read Codex's config.toml)"]
    out = []
    others = sorted(k for k, v in (cfg.get("plugins") or {}).items()
                    if k.startswith("maisecrets@") and k != plugin_id and (v or {}).get("enabled", True))
    if others:
        out.append(f"codex: another maisecrets is installed too ({', '.join(others)}): remove it with "
                   f"codex plugin remove, so that one version runs the hooks")
    try:
        hooks = json.loads((root / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
        current = content_hash(root, windows)
    except (OSError, ValueError, KeyError) as e:
        return out + [f"codex hooks: unknown ({type(e).__name__})"]
    state = (cfg.get("hooks") or {}).get("state") or {}
    baseline = _legacy_baseline(codex_home, plugin_id)
    untrusted = unknown = changed = old = total = 0
    version: list = []                 # read once, and only when a hook has onFailure
    for event, groups in hooks.items():
        if event not in EVENTS:
            continue
        for gi, group in enumerate(groups):
            for hi, handler in enumerate(group.get("hooks", [])):
                total += 1
                entry = state.get(f"{plugin_id}:hooks/hooks.json:{EVENTS[event]}:{gi}:{hi}") or {}
                if handler.get("onFailure") is not None:
                    if not version:
                        version.append(codex_version())
                    if version[0] is not None and version[0] < ON_FAILURE_IN_HASH:   # 0.172 and older ignore it
                        handler = {k: v for k, v in handler.items() if k != "onFailure"}
                if handler.get("onFailure") is not None and version[0] is None:
                    # either form may be the one Codex checks: never "trusted", and never "not trusted"
                    without = {k: v for k, v in handler.items() if k != "onFailure"}
                    if entry.get("trusted_hash") not in (declaration_hash(event, group, handler, windows),
                                                         declaration_hash(event, group, without, windows)):
                        untrusted += 1
                        continue
                    unknown += 1
                elif entry.get("trusted_hash") != declaration_hash(event, group, handler, windows):
                    untrusted += 1
                    continue
                if entry.get("trusted_content_hash") is None and baseline is None:
                    old += 1
                elif (entry.get("trusted_content_hash") or baseline) != current:
                    changed += 1
    step = "start codex in a terminal, open /hooks and trust the maisecrets entries"
    fix = (f"{step}; until then Codex 0.172 and older let prompts and tool calls through, and Codex 0.173 and newer "
           f"can block every prompt with no reason")
    warn = "WARNING: maisecrets does not protect Codex now: "
    if untrusted:
        out.append(f"{warn}codex hooks: {untrusted} of {total} not trusted: {fix}")
    elif changed:
        out.append(f"{warn}codex hooks: trusted for other contents of this folder (an update, or a changed file), "
                   f"so Codex 0.164 and newer skip them: {fix}")
    elif unknown:
        out.append(f"codex hooks: trust unknown (no codex on PATH gave a version this check knows, and from 0.173 on "
                   f"the version decides which trust counts): if Codex blocks every prompt with no reason, {step}")
    elif old:
        out.append("codex hooks: trusted (an approval from before Codex 0.164: after the next maisecrets update, "
                   "Codex 0.164 and newer ask again in /hooks)")
    else:
        out.append(f"codex hooks: trusted ({total} of {total})")
    return out
