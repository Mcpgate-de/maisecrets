"""The mod hooks only events that the plugin directory's validation step lets pass.

From 0.9.36 to 0.9.38 the directory refused the mod with a blocking finding: "The directory couldn't confirm that the
mod leaves a permission decision with the user", at the `tool.check` hook that read the verdict of `next(e)`. Its fix
text: a hook on a permission check passes the check on as the literal `return next(e)` with its own event, or answers
with a fixed `deny` or `ask`. The mod now reads a refusal at `tool.call` and has no `tool.check` hook.

The directory also gives a note (not blocking) for a hook on an event that is also the name of a call (0.9.35:
`session.compact`; 0.9.36 to 0.9.38: `ui.close`).

Each event the mod hooks is in ALLOWED, with the reason. A permission-check event may be hooked only in the literal
pass-on form; an event that is a call only with its reason in NOTE_ONLY.
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  first: no client environment, a temp home and temp dir

ROOT = Path(__file__).resolve().parent.parent
MOD = ROOT / "claude-mod" / "maisecrets-mod.mjs"
TYPES = ROOT / ".claude-plugin" / "types" / "claude-code" / "index.d.ts"

ON_RE = re.compile(r"\bon\(\s*'([a-z]+(?:\.[a-zA-Z]+)+)'")

# the events the mod may hook, each explained in README.md and docs/DIRECTORY-README.md
ALLOWED = {
    "session.start": "asks Python for the key of the result hooks' proof line",
    "ui.render": "draws the values with a lock, the panel and the line above the prompt",
    "ui.close": "notes that the person closed the panel (a note of the directory only: NOTE_ONLY)",
    "turn.step": "the demo answers each model step",
    "tool.call": "refuses a call with the pairing nonce, notes the references a result used and a hook's refusal",
    "tool.run": "notes that a call runs (passes it on with next(e)): its error is never taken for a refusal",
    "turn.complete": "refreshes the status line and offers a gateway login",
    "command.run": "the /maisecrets menu and the commands typed as /maisecrets:NAME",
    "session.append": "masks a tool result no receipt fits (door tool-result only, #112)",
    "prompt.submit": "replaces values in the prompt with placeholders: the core of the mod",
}

# the events on which a hook can make or change a permission decision. The directory's checker blocks a hook there
# unless it passes the check on literally (PASS_ON) or answers a fixed deny or ask
PERMISSION_EVENTS = frozenset({"tool.check", "tool.judge", "classic.PreToolUse", "classic.PermissionRequest"})
PASS_ON = re.compile(
    r"\bon\(\s*'(?P<event>[a-zA-Z.]+)'\s*,\s*(?:\{[^{}]*\}\s*,\s*)?"
    r"\(\$, e, next\)\s*=>\s*(?:next\(e\)|\{\s*return next\(e\)\s*\})\s*\)(?!\s*\.catch)")

# a hook on an event that is also a call: the directory gives a note, not blocking. Each one here with its reason
NOTE_ONLY = {
    "ui.close": "0.9.36 to 0.9.38 note only; the panel needs to know the person's close",
}

# a call a mod makes that the engine raises as an event of the same name (OpEventOf in the types of Claude Code 2.1.333)
OP_EVENTS = frozenset("""
model.complete model.classify model.fork audio.play audio.speak mcp.call mcp.connect session.cwd session.root
session.model session.turns session.id session.messages session.repo session.surface session.surfaces
session.authorize session.identity session.usage session.version session.info session.machine session.redact
session.waitUntil turn.abort prompt.read prompt.paint tool.list tool.register command.list command.register
config.list agent.list agent.limits agent.register agent.call ui.toast ui.status ui.log ui.notice ui.invalidate
ui.open ui.close ui.panes ui.place theme.set theme.clear ui.selection ui.copy ui.view ui.notify ui.cancelNotify
ui.blit fs.read fs.write fs.remove fs.rename fs.copy fs.list fs.exists fs.stat fs.ancestors store.get store.set
store.delete store.keys state.get state.set clock.now clock.sleep clock.after clock.every http.fetch process.run
process.spawn process.hookEnv settings.read env.get env.set wasm.compile
""".split())


def mod_events(text: str) -> set:
    return set(ON_RE.findall(text))


def code(text: str) -> str:
    """The module text without its comments (a // comment to the end of its line, a /* */ block)."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"(?m)(^|[^:'\"`\\])//.*$", r"\1", text)


def unreadable(text: str) -> list:
    """What refused() cannot judge: an on( it does not read, or a permission event named in another spelling."""
    body = code(text)
    out = []
    if len(re.findall(r"\bon\(", body)) != len(ON_RE.findall(body)):
        out.append("an on( registration that is not on('event', ...)")
    for event in sorted(PERMISSION_EVENTS):
        if len(re.findall(re.escape(event), body)) != len(re.findall(r"\bon\(\s*'" + re.escape(event) + "'", body)):
            out.append(f"{event} named outside an on('{event}', ...) registration")
    return out


def refused(text: str) -> list:
    """The hooks of a module text that the directory may block or note, or that have no reason in ALLOWED."""
    passed_on = [m.group("event") for m in PASS_ON.finditer(text)]
    bad = set()
    for m in ON_RE.finditer(text):
        event = m.group(1)
        if event in PERMISSION_EVENTS:
            # each registration of the event must be the literal pass-on form
            if passed_on.count(event) < len(re.findall(r"\bon\(\s*'" + re.escape(event) + "'", text)):
                bad.add(event)
        elif event not in ALLOWED or (event in OP_EVENTS and event not in NOTE_ONLY):
            bad.add(event)
    return sorted(bad)


class ModHooksDirectory(unittest.TestCase):
    def test_the_mod_hooks_only_allowed_events(self):
        text = MOD.read_text(encoding="utf-8")
        events = mod_events(text)
        self.assertGreaterEqual(len(events), 8, events)          # the population: the mod's real registrations
        self.assertIn("prompt.submit", events)
        self.assertEqual(refused(text), [], "a hook the plugin directory may refuse, or with no reason in ALLOWED")
        self.assertEqual(unreadable(text), [], "register each hook as on('event', ...) so this test can read it")

    def test_the_lists_agree(self):
        self.assertEqual(sorted(set(ALLOWED) & PERMISSION_EVENTS), [])
        self.assertEqual(sorted(set(NOTE_ONLY) - set(ALLOWED)), [])
        self.assertEqual(sorted((set(ALLOWED) & OP_EVENTS) - set(NOTE_ONLY)), [])
        self.assertTrue(all(reason.strip() for reason in [*ALLOWED.values(), *NOTE_ONLY.values()]))

    def test_a_permission_check_hook_that_reads_the_verdict_is_refused(self):
        # the hook of 0.9.36 to 0.9.38 that the directory blocked
        verdict = ("  on('tool.check', async ($, e, next) => {\n    const r = await next(e)\n"
                   "    try { if (r?.decision === 'deny') await noteDenied($, e?.tool_use_id) } catch { }\n"
                   "    return r\n  })\n")
        self.assertEqual(refused(verdict), ["tool.check"])
        self.assertEqual(refused("on('tool.check', async ($, e, next) => next(e))\n"), ["tool.check"])
        self.assertEqual(refused("on('tool.check', ($, e, next) => { note(e); return next(e) })\n"), ["tool.check"])
        self.assertEqual(refused("on('tool.judge', ($, ev, next) => next(ev))\n"), ["tool.judge"])
        self.assertEqual(refused("on('classic.PreToolUse', ($, e, next) => next({ ...e }))\n"), ["classic.PreToolUse"])
        # one literal form does not cover a second registration that reads the verdict
        self.assertEqual(refused("on('tool.check', ($, e, next) => next(e))\n" + verdict), ["tool.check"])

    def test_another_spelling_is_unreadable(self):
        self.assertEqual(unreadable('on("tool.check", ($, e, next) => next(e))\n')[0],
                         "an on( registration that is not on('event', ...)")
        self.assertEqual(unreadable("const EV = 'tool.check'\nfunction f(on) { on(EV, g) }\n"),
                         ["an on( registration that is not on('event', ...)",
                          "tool.check named outside an on('tool.check', ...) registration"])
        self.assertEqual(unreadable("const hook = on; hook('tool.judge', g)\n"),
                         ["tool.judge named outside an on('tool.judge', ...) registration"])
        self.assertEqual(refused("on('tool.check', ($, e, next) => next(e)).catch(() => ({ decision: 'allow' }))\n"),
                         ["tool.check"])
        # a comment may name them
        self.assertEqual(unreadable("// no tool.check hook: on(x) in a comment\non('tool.call', f)\n"), [])

    def test_the_literal_pass_on_form_passes(self):
        self.assertEqual(refused("on('tool.check', ($, e, next) => next(e))\n"), [])
        self.assertEqual(refused("on('tool.check', { tool: 'Bash' }, ($, e, next) => { return next(e) })\n"), [])

    def test_other_refused_hooks(self):
        self.assertEqual(refused("on('session.compact', g)\non('http.fetch', f)\non('turn.start', h)\n"),
                         ["http.fetch", "session.compact", "turn.start"])

    @unittest.skipUnless(TYPES.is_file(), "no types of the running client (claude plugin test . lays them)")
    def test_the_call_list_covers_the_types_of_the_running_client(self):
        text = TYPES.read_text(encoding="utf-8")
        start = text.index("export type OpEventOf = {")
        end = text.index("\n  };", start)
        names = set(re.findall(r"^      '([a-z]+\.[a-zA-Z]+)'", text[start:end], re.M))
        self.assertGreater(len(names), 50, "the OpEventOf block was not found")
        self.assertEqual(sorted(names - OP_EVENTS), [], "a new call event: add it to OP_EVENTS")


if __name__ == "__main__":
    unittest.main()
