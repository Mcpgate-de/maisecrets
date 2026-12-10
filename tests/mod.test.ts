// The mod's own logic (claude-mod/maisecrets-mod.mjs), run by `claude plugin test` with no session and no
// Python: $.process.run is stubbed. The rule under test: only a well-formed answer from the
// plugin's launcher changes the prompt; every other outcome passes it on unchanged, so the
// settings hook decides it (harness: prompt_secret_rewrite_off shows that hook blocks it).
import { expect, test } from 'claude-code/testing'

const TYPED = 'check TOKENWORD in CI'
const REWRITTEN = 'check ⟦SECRET_c1⟧ in CI'

const clock = { t: 1_000_000 }

function common(on, run) {
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  // the mod reads no environment variable (the directory review flagged the read next to a program start)
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', () => ({ value: undefined }))
  on('process.run', run)
  // Claude Code's own answer to a prompt: the text that arrived
  on('prompt.submit', ($, e) => ({ text: e.text }))
}

async function submit($, kind = 'composer') {
  return $.prompt.submit({ text: TYPED, wait: false, origin: { kind } })
}

test('a well-formed answer replaces the prompt', async ($, on) => {
  let seen
  common(on, ($, e) => {
    seen = e
    return { value: { exitCode: 0, stderr: '',
                      stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }
  })
  const r = await submit($)
  expect(r.text).toBe(REWRITTEN)
  // the plugin's own dispatch.py, by python3 first, fixed text, with the prompt and the session on stdin
  expect(seen.argv).toEqual(['python3', 'hooks/dispatch.py', 'mod-prompt'])
  expect(typeof seen.init.cwd).toBe('string')        // the plugin folder: the command line is fixed text
  expect(seen.init.env).toEqual({ PYTHONUTF8: '1' })  // set over the environment, which stays
  expect(seen.init.timeoutMs > 0 && seen.init.timeoutMs <= 8000).toBe(true)
  expect(JSON.parse(seen.init.stdin)).toEqual({ prompt: TYPED, session_id: 'sess-1', cwd: '/work', origin: 'composer' })
})

test('a drop from the launcher drops the prompt: the demo answers it, and nothing is sent (maisecrets/demo.py)',
  async ($, on) => {
    const DEMO = 'maisecrets demo: nothing was sent to the AI. It masks 1 secret. /maisecrets:demo off to send again'
    common(on, () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', drop: DEMO }) } }))
    const r = await submit($)
    expect(r.drop).toBe(DEMO)
    expect(r.text).toBeUndefined()
  })

test('a drop that is no string leaves the prompt to the settings hook', async ($, on) => {
  common(on, () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', drop: 1 }) } }))
  expect((await submit($)).text).toBe(TYPED)
})

test('no rewrite from the launcher leaves the prompt unchanged', async ($, on) => {
  common(on, () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt' }) } }))
  expect((await submit($)).text).toBe(TYPED)
})

test('a failed launcher leaves the prompt unchanged, even with a well-formed answer', async ($, on) => {
  common(on, () => ({ value: { exitCode: 1, stderr: 'boom',
                               stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }))
  expect((await submit($)).text).toBe(TYPED)
})

test('a launcher that cannot start leaves the prompt unchanged', async ($, on) => {
  common(on, () => ({ deny: 'cannot start' }))
  expect((await submit($)).text).toBe(TYPED)
})

test('output that is no JSON leaves the prompt unchanged', async ($, on) => {
  common(on, () => ({ value: { exitCode: 0, stderr: '', stdout: 'maisecrets needs Python 3.9' } }))
  expect((await submit($)).text).toBe(TYPED)
})

test('an answer from something else leaves the prompt unchanged', async ($, on) => {
  common(on, () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ text: REWRITTEN }) } }))
  expect((await submit($)).text).toBe(TYPED)
})

test('a text that is no string leaves the prompt unchanged', async ($, on) => {
  common(on, () => ({ value: { exitCode: 0, stderr: '',
                               stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: { a: 1 } }) } }))
  expect((await submit($)).text).toBe(TYPED)
})

test('a person\'s prompt from Remote Control and from claude -p is rewritten too', async ($, on) => {
  common(on, () => ({ value: { exitCode: 0, stderr: '',
                               stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }))
  expect((await submit($, 'bridge')).text).toBe(REWRITTEN)
  expect((await submit($, 'sdk')).text).toBe(REWRITTEN)
})

test('a prompt that is not a person\'s goes on unchanged and the launcher does not run', async ($, on) => {
  let runs = 0
  common(on, () => {
    runs += 1
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN }) } }
  })
  // a message of another session too: the client gives the model its own copy, so a rewrite left the value in it
  // and hid it from the settings hook, which blocks it when it sees it unchanged (0.7.4, measured 2026-10-22)
  for (const kind of ['task-notification', 'channel', 'scheduled-trigger', 'unclassified', 'peer', 'peer-send-message']) {
    expect((await submit($, kind)).text).toBe(TYPED)
  }
  // a fired scheduled task asks Python once, to record its text (#123); its answer changes nothing
  expect(runs).toBe(1)
})

test('a fired scheduled task records its text and goes on as it came (#123)', async ($, on) => {
  const sent = []
  common(on, ($, e) => {
    sent.push(JSON.parse(e.init.stdin))
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN }) } }
  })
  const r = await submit($, 'scheduled-trigger')
  expect(r.text).toBe(TYPED)
  expect(sent).toEqual([{ prompt: TYPED, session_id: 'sess-1', cwd: '/work', origin: 'scheduled-trigger' }])
})

// #107: the result of an MCP task, sent by the client as a notification: Python masks it when it proves itself
const MCP_TASK = '<task-notification>\n<task-id>kbzci8ntb</task-id>\n<status>completed</status>\n' +
  '<summary>MCP task kbzci8ntb (slow/lookup) completed.</summary>\n<result>\ntoken TOKENWORD\n</result>\n' +
  '</task-notification>'
const MCP_MASKED = MCP_TASK.replace('TOKENWORD', '⟦SECRET_' + 'c1⟧')

test('an MCP task\'s result from the client goes to Python, and its answer replaces it', async ($, on) => {
  let seen
  common(on, ($, e) => {
    seen = e
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt',
      text: MCP_MASKED, count: 1 }) } }
  })
  const r = await $.prompt.submit({ text: MCP_TASK, wait: false, origin: { kind: 'task-notification' } })
  expect(r.text).toBe(MCP_MASKED)
  expect(JSON.parse(seen.init.stdin)).toEqual({ prompt: MCP_TASK, session_id: 'sess-1', cwd: '/work',
                                                 origin: 'task-notification' })
})

test('an MCP task\'s result that Python does not rewrite goes on unchanged to the settings hook', async ($, on) => {
  const answers = [{ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt' }) } },
    { value: { exitCode: 1, stderr: 'boom', stdout: '' } }, { deny: 'cannot start' }]
  let i = 0
  common(on, () => answers[Math.min(i, answers.length - 1)])
  for (; i < answers.length; i += 1) {
    const r = await $.prompt.submit({ text: MCP_TASK, wait: false, origin: { kind: 'task-notification' } })
    expect(r.text).toBe(MCP_TASK)
  }
})

test('the same text from another origin than the client\'s notification does not take the MCP task path',
  async ($, on) => {
    let runs = 0
    common(on, () => {
      runs += 1
      return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: 'x' }) } }
    })
    for (const kind of ['channel', 'peer', 'scheduled-trigger', 'unclassified']) {
      expect((await $.prompt.submit({ text: MCP_TASK, wait: false, origin: { kind } })).text).toBe(MCP_TASK)
    }
    expect(runs).toBe(1)      // the scheduled task's record (#123), whose answer is not used
  })

test('a subagent\'s report from the client goes to Python, and its masked text replaces it (#123)',
  async ($, on) => {
    let runs = 0
    let seen
    const report = '<task-notification>\n<task-id>a1</task-id>\n<tool-use-id>toolu_1</tool-use-id>\n' +
      '<status>completed</status>\n<summary>Agent "read the fixture" completed</summary>\n' +
      '<result>token TOKENWORD</result>\n</task-notification>'
    const masked = report.replace('TOKENWORD', '⟦SECRET_' + 'c1⟧')
    common(on, ($, e) => {
      runs += 1
      seen = e
      return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: masked,
                                                                          count: 1 }) } }
    })
    const r = await $.prompt.submit({ text: report, wait: false, origin: { kind: 'task-notification' } })
    expect(r.text).toBe(masked)
    expect(runs).toBe(1)
    // one call: the rewrite, which also leaves the ticket (#120); no call of its own for the ticket
    expect(JSON.parse(seen.init.stdin)).toEqual({ prompt: report, session_id: 'sess-1', cwd: '/work',
                                                  origin: 'task-notification' })
  })

test('a notification whose rewrite gets no answer still leaves the #120 ticket; an empty answer asks once',
  async ($, on) => {
    const report = '<task-notification>\n<task-id>a1</task-id>\n<status>completed</status>\n' +
      '<summary>Agent "read the fixture" completed</summary>\n<result>done</result>\n</task-notification>'
    let sent = []
    let fail = true
    common(on, ($, e) => {
      const ask = JSON.parse(e.init.stdin)
      sent.push(ask)
      if (fail && ask.ticket_only !== true) return { value: { exitCode: 1, stderr: 'boom', stdout: '' } }
      return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt' }) } }
    })
    expect((await $.prompt.submit({ text: report, wait: false, origin: { kind: 'task-notification' } })).text)
      .toBe(report)
    expect(sent.filter((x) => x.ticket_only === true).length).toBe(1)
    sent = []
    fail = false
    await $.prompt.submit({ text: report, wait: false, origin: { kind: 'task-notification' } })
    expect(sent.length).toBe(1)
    expect(sent[0].ticket_only).toBeUndefined()
  })

test('a report that Python leaves alone goes on unchanged to the settings hook (#123)', async ($, on) => {
  const report = '<task-notification>\n<task-id>a1</task-id>\n<status>completed</status>\n' +
    '<summary>Agent "read the fixture" completed</summary>\n<result>done</result>\n</task-notification>'
  const answers = [{ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt' }) } },
    { value: { exitCode: 1, stderr: 'boom', stdout: '' } }, { deny: 'cannot start' }]
  let i = 0
  common(on, () => answers[Math.min(i, answers.length - 1)])
  for (; i < answers.length; i += 1) {
    const r = await $.prompt.submit({ text: report, wait: false, origin: { kind: 'task-notification' } })
    expect(r.text).toBe(report)
  }
})

test('a report text with a person\'s or a program\'s origin does not take the notification path (#120, #123)',
  async ($, on) => {
    const sent = []
    common(on, ($, e) => {
      sent.push(JSON.parse(e.init.stdin))
      return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt' }) } }
    })
    const report = '<task-notification>\n<task-id>a1</task-id>\n<status>completed</status>\n' +
      '<summary>Agent "read the fixture" completed</summary>\n<result>done</result>\n</task-notification>'
    for (const kind of ['composer', 'bridge', 'sdk', 'channel', 'peer', 'scheduled-trigger', 'unclassified']) {
      await $.prompt.submit({ text: report, wait: false, origin: { kind } })
    }
    // a person's prompt takes its own path to Python (the rewrite, with its own origin); the others none
    expect(sent.every((x) => x.origin !== 'task-notification' && x.ticket_only === undefined)).toBe(true)
    expect(sent.map((x) => x.origin)).toEqual(['composer', 'bridge', 'sdk', 'scheduled-trigger'])
    await $.prompt.submit({ text: report, wait: false, origin: { kind: 'task-notification' } })
    expect(sent.at(-1)).toEqual({ prompt: report, session_id: 'sess-1', cwd: '/work', origin: 'task-notification' })
  })

const CHECKS = ['ms:(TOKENWORD)', '  Ms:(TOKENWORD', 'MS:(a)b)', '\nms:(x', 'ms: (TOKENWORD)', 'ms：（TOKENWORD）']

function checkSetup(on, run) {
  let downstream = 0
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', () => ({ value: undefined }))
  on('process.run', run)
  on('prompt.submit', ($, e) => { downstream += 1; return { text: e.text } })
  return () => downstream
}

test('a check ms:(…) is dropped with the verdict and never passed on', async ($, on) => {
  const sent = checkSetup(on, () => ({ value: { exitCode: 0, stderr: '',
    stdout: JSON.stringify({ maisecrets: 'mod-prompt', drop: 'VERDICT' }) } }))
  for (const text of CHECKS) {
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe('VERDICT')
  }
  expect(sent()).toBe(0)
})

test('a check without a verdict is dropped all the same: no launcher, a failed one, or a rewrite', async ($, on) => {
  let n = 0
  const answers = [
    () => ({ deny: 'cannot start' }),
    () => ({ value: { exitCode: 1, stderr: 'boom', stdout: '' } }),
    () => ({ value: { exitCode: 0, stderr: '', stdout: 'not json' } }),
    () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN }) } }),
  ]
  const sent = checkSetup(on, () => answers[Math.min(Math.floor(n++ / 3), answers.length - 1)]())
  for (let i = 0; i < 4; i++) {
    const r = await $.prompt.submit({ text: 'ms:(TOKENWORD)', wait: false, origin: { kind: 'composer' } })
    expect(typeof r.drop).toBe('string')
    expect(r.text).toBe(undefined)
  }
  expect(sent()).toBe(0)
})

test('a check that is no person\'s goes on to the settings hook, and plain "ms:" is an ordinary prompt', async ($, on) => {
  let runs = 0
  common(on, () => {
    runs += 1
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN }) } }
  })
  expect((await $.prompt.submit({ text: 'ms:(TOKENWORD)', wait: false, origin: { kind: 'peer' } })).text)
    .toBe('ms:(TOKENWORD)')
  expect(runs).toBe(0)
  expect((await $.prompt.submit({ text: 'ms: see (TOKENWORD)', wait: false, origin: { kind: 'composer' } })).text)
    .toBe(REWRITTEN)
})

test('a check whose session cannot be read is dropped too', async ($, on) => {
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => { throw new Error('no session') })
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', () => ({ value: undefined }))
  on('process.run', () => { throw new Error('the launcher broke the handler') })
  on('prompt.submit', ($, e) => ({ text: e.text }))
  const r = await $.prompt.submit({ text: 'ms:(TOKENWORD)', wait: false, origin: { kind: 'composer' } })
  expect(typeof r.drop).toBe('string')
})

test('the tip of the answer is shown once next to the line of the rewrite', async ($, on) => {
  const logs = []
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', ($, e) => { logs.push(JSON.stringify(e)); return { value: undefined } })
  on('process.run', () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify(
    { maisecrets: 'mod-prompt', text: REWRITTEN, count: 1, tip: 'Tip: check a value first with ms:(…)' }) } }))
  on('prompt.submit', ($, e) => ({ text: e.text }))
  expect((await submit($)).text).toBe(REWRITTEN)
  expect(logs.length).toBe(2)
  expect(logs[1]).toContain('ms:(')
})

test('an answer with count 0 passes the prompt on as typed and shows only its note', async ($, on) => {
  // the name service did not check the prompt (hooks.UNCHECKED_NOTE): no "masked 0 value(s)" line
  const logs = []
  let downstream = 0
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', ($, e) => { logs.push(JSON.stringify(e)); return { value: undefined } })
  on('process.run', () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify(
    { maisecrets: 'mod-prompt', text: TYPED, count: 0, tip: 'maisecrets: the names in this prompt were not checked' }) } }))
  on('prompt.submit', ($, e) => { downstream += 1; return { text: e.text } })
  expect((await submit($)).text).toBe(TYPED)
  expect(downstream).toBe(1)
  expect(logs.length).toBe(1)
  expect(logs[0]).toContain('not checked')
})

test('a failure after the prompt was passed on drops it and sends nothing a second time', async ($, on) => {
  let downstream = 0
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  // the mod reads no environment variable (the directory review flagged the read next to a program start)
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', () => ({ value: undefined }))
  on('process.run', () => ({ value: { exitCode: 0, stderr: '',
                                      stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }))
  on('prompt.submit', () => {
    downstream += 1
    throw new Error('the client failed after the rewrite')
  })
  const r = await submit($)
  expect(downstream).toBe(1)
  expect(typeof r.drop).toBe('string')
})

test('a Python that starts and fails hands on to the next one, in a fixed order', async ($, on) => {
  // Windows: python3 is often a store stub that starts and exits 9009; py -3 is the launcher that works
  const argvs = []
  common(on, ($, e) => {
    argvs.push(e.argv.join(' '))
    if (e.argv[0] === 'python3') return { value: { exitCode: 9009, stderr: '', stdout: '' } }
    return { value: { exitCode: 0, stderr: '',
                      stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }
  })
  expect((await submit($)).text).toBe(REWRITTEN)
  expect(argvs).toEqual(['python3 hooks/dispatch.py mod-prompt', 'py -3 hooks/dispatch.py mod-prompt'])
})

test('a Python that cannot start hands on to the next one', async ($, on) => {
  const argvs = []
  common(on, ($, e) => {
    argvs.push(e.argv[0])
    if (e.argv[0] !== 'python') return { deny: 'cannot start' }
    return { value: { exitCode: 0, stderr: '',
                      stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }
  })
  expect((await submit($)).text).toBe(REWRITTEN)
  expect(argvs).toEqual(['python3', 'py', 'python'])
})

test('when no Python answers, all three are tried once and the prompt goes on unchanged', async ($, on) => {
  let runs = 0
  common(on, () => {
    runs += 1
    return { value: { exitCode: 3, stderr: '', stdout: '' } }     // 3: dispatch.py on a Python older than 3.9
  })
  expect((await submit($)).text).toBe(TYPED)
  expect(runs).toBe(3)
})

test('all tries share one budget of 8 s: each gets what is left', async ($, on) => {
  const timeouts = []
  common(on, ($, e) => {
    timeouts.push(e.init.timeoutMs)
    clock.t += 3000                                  // each failed try takes 3 s
    return { value: { exitCode: 9009, stderr: '', stdout: '' } }
  })
  expect((await submit($)).text).toBe(TYPED)
  expect(timeouts).toEqual([8000, 5000, 2000])
})

test('no try starts after the budget is spent', async ($, on) => {
  const timeouts = []
  common(on, ($, e) => {
    timeouts.push(e.init.timeoutMs)
    clock.t += 5000                                  // two tries spend the budget: the third does not start
    return { value: { exitCode: 9009, stderr: '', stdout: '' } }
  })
  expect((await submit($)).text).toBe(TYPED)
  expect(timeouts).toEqual([8000, 3000])
})

test('a timeout ends the search: no second Python runs the rewrite again', async ($, on) => {
  let runs = 0
  common(on, () => {
    runs += 1
    clock.t += 8000                                  // the whole budget, then the call rejects
    return { deny: 'timed out' }
  })
  expect((await submit($)).text).toBe(TYPED)
  expect(runs).toBe(1)
})


test("a slash command's line goes on unchanged, without a launcher call: the settings hook decides it (#44)", async ($, on) => {
  let calls = 0
  common(on, () => {
    calls += 1
    return { value: { exitCode: 0, stderr: '',
                      stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN, count: 1 }) } }
  })
  // Claude Code throws away a prompt.submit change of a slash command's line and sends the line as typed: a rewrite
  // here made the hook see a placeholder while the value went to the model
  for (const text of ['/plugin:skill TOKENWORD', '/review TOKENWORD', '  /x', '/a.b-c:d-e TOKENWORD',
                      '/plugin:dir:cmd TOKENWORD', '/übersetzen TOKENWORD', '\n/x TOKENWORD']) {
    expect((await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })).text).toBe(text)
  }
  expect(calls).toBe(0)
  // a slash inside the text is no command
  expect((await $.prompt.submit({ text: 'see a/b TOKENWORD', wait: false, origin: { kind: 'composer' } })).text)
    .toBe(REWRITTEN)
})

// ---- the demo (maisecrets/demo.py): the masked prompt enters, and the mod answers each model step without a request
const DEMO_LINE = 'Demo mode: nothing was sent to the AI. /clear to switch it off.'

function demoWorld(on, opts: { demo?: boolean | null, sent?: number[], asked?: string[], idThrows?: boolean,
  logged?: string[] } = {}) {
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => {
    if (opts.idThrows) throw new Error('no session')
    return { value: 'sess-demo' }
  })
  on('session.cwd', () => ({ value: '/work' }))
  on('ui.log', ($, e) => { opts.logged?.push(e.text); return { value: undefined } })
  on('env.set', ($, e) => { (opts as any).env?.push([e.name, e.value]); return { value: {} } })
  // the mod reads no environment variable (the directory review flagged the read next to a program start): each
  // read is counted, also one that a try/catch of the mod would hide
  on('env.get', ($, e) => { (opts as any).envReads?.push(e.name); return { value: undefined } })
  on('process.run', ($, e) => {
    opts.asked?.push(e.argv[2])
    if (e.argv[2] === 'mod-demo') {
      if (opts.demo === null || opts.demo === undefined) return { value: { exitCode: 1, stdout: '', stderr: '' } }
      return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-demo', demo: opts.demo,
                                                                           ...(opts as any).demoExtra }) } }
    }
    const on = (opts as any).inDemo ?? true
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', text: REWRITTEN,
                                                                         count: 1, demo: on, inDemo: on,
                                                                         ...(opts as any).promptExtra }) } }
  })
  on('prompt.submit', ($, e) => ({ text: e.text }))
  // the engine's request: the bottom of the chain, counted
  on('turn.step', async function * ($, e) {
    opts.sent?.push(e.index)
    yield { kind: 'text', index: 0, text: 'FROM-THE-MODEL' }
    return { turnId: e.turnId, index: e.index, answer: 'FROM-THE-MODEL', toolUses: [], stopReason: 'end_turn',
             usage: null }
  })
}

async function step($, index = 0, agentId?: string) {
  const s = $.turn.step({ turnId: 'turn-1', index, model: 'm', messageCount: 1, ...(agentId ? { agentId } : {}) })
  const chunks: any[] = []
  let result: any
  for (;;) {
    const n = await s.next()
    if (n.done) { result = n.value; break }
    chunks.push(n.value)
  }
  return { chunks, result }
}

test('a demo prompt enters with its masked text, and no model step sends a request', async ($, on) => {
  const sent: number[] = []
  const asked: string[] = []
  const logged: string[] = []
  demoWorld(on, { sent, asked, logged })
  const r = await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  expect(r.text).toBe(REWRITTEN)
  expect(logged).toEqual([])                  // no "masked … before the prompt was sent": nothing is sent
  for (const [i, agent] of [[0, undefined], [1, 'agent-7']] as const) {
    const { chunks, result } = await step($, i, agent)
    expect(result.answer).toBe(DEMO_LINE)
    expect(result.stopReason).toBe('end_turn')
    expect(result.toolUses).toEqual([])
    expect(chunks.some(c => c.kind === 'text' && c.text === DEMO_LINE)).toBe(true)
  }
  expect(sent).toEqual([])
  expect(asked).toEqual(['mod-prompt'])        // the prompt's answer said inDemo: no second question
})

test('in Cowork the first demo step answers with the text Python gave for the prompt, once, and sends nothing', async ($, on) => {
  const sent: number[] = []
  const SHOW = 'What the AI would have got:\n\nmasked\n\nDemo mode: nothing was sent to the AI. Start a new task to switch it off.'
  demoWorld(on, { sent, promptExtra: { show: SHOW } } as any)
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  const first = await step($)
  expect(first.result.answer).toBe(SHOW)
  expect(first.chunks.some(c => c.kind === 'text' && c.text === SHOW)).toBe(true)
  expect((await step($, 1)).result.answer).toBe(DEMO_LINE)     // used once
  expect(sent).toEqual([])
})

test('in Cowork a demo answer Python gave for an earlier prompt is never shown for a later one', async ($, on) => {
  // the prompt hook may block a prompt the mod passed on: then no step takes its answer, and the next prompt's step
  // must not show it
  const sent: number[] = []
  const OLD = 'What the AI would have got:\n\nold\n\nDemo mode: nothing was sent to the AI. Start a new task to switch it off.'
  const opts: any = { sent, promptExtra: { show: OLD } }
  demoWorld(on, opts)
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  opts.promptExtra = {}
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  expect((await step($)).result.answer).toBe(DEMO_LINE)
  expect(sent).toEqual([])
})

test('a session the mod has not seen asks at the step: in the demo no request goes out', async ($, on) => {
  const sent: number[] = []
  demoWorld(on, { demo: true, sent })
  expect((await step($)).result.answer).toBe(DEMO_LINE)
  expect(sent).toEqual([])
})

test('a session that is not in the demo sends as before', async ($, on) => {
  const sent: number[] = []
  demoWorld(on, { demo: false, sent })
  expect((await step($)).result.answer).toBe('FROM-THE-MODEL')
  expect(sent).toEqual([0])
})

test('a hook that fails answers the step itself unless the session is known not to be in the demo', async ($, on) => {
  const sent: number[] = []
  demoWorld(on, { demo: true, sent, idThrows: true })
  expect((await step($)).result.answer).toBe(DEMO_LINE)
  expect(sent).toEqual([])
})

test('only the demo command makes the next step ask again; an ordinary slash prompt keeps what is known', async ($, on) => {
  const sent: number[] = []
  const asked: string[] = []
  const opts = { demo: false as boolean | null, sent, asked }
  demoWorld(on, opts)
  expect((await step($)).result.answer).toBe('FROM-THE-MODEL')       // asked once: not in the demo, kept
  await $.prompt.submit({ text: '/maisecrets:status', wait: false, origin: { kind: 'composer' } })
  expect((await step($, 1)).result.answer).toBe('FROM-THE-MODEL')
  expect(asked.filter(a => a === 'mod-demo').length).toBe(1)          // the slash prompt kept the known false
  opts.demo = true
  await $.prompt.submit({ text: '/maisecrets:demo on', wait: false, origin: { kind: 'composer' } })
  expect((await step($, 2)).result.answer).toBe(DEMO_LINE)           // the demo command: asked again
  expect(sent).toEqual([0, 1])
})

test('no answer from Python after a slash prompt answers the step itself (fail closed)', async ($, on) => {
  const sent: number[] = []
  demoWorld(on, { demo: null, sent })
  await $.prompt.submit({ text: '/maisecrets:demo on', wait: false, origin: { kind: 'composer' } })
  expect((await step($)).result.answer).toBe(DEMO_LINE)
  expect(sent).toEqual([])
})

test('a compaction in the demo is the client\'s own: the mod has no hook on it (#112)', async ($, on) => {
  demoWorld(on, { demo: true })
  let compacted = 0
  on('session.compact', () => { compacted++; return { messages: [{ role: 'user', text: 'summary', toolUses: [] }] } })
  await $.session.compact({ trigger: 'manual', messages: [{ role: 'user', text: 'hi', toolUses: [] }] } as any)
  expect(compacted).toBe(1)
})

test('a demo prompt switches the next-prompt guess of the client off, once per process', async ($, on) => {
  const env: any[] = []
  const opts: any = { env }
  demoWorld(on, opts)
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  expect(env).toEqual([['CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION', 'false']])
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  expect(env.length).toBe(1)                  // once per process
})

test('a prompt out of the demo switches the next-prompt guess back on, only after the demo switched it off', async ($, on) => {
  const env: any[] = []
  const envReads: string[] = []
  const opts: any = { env, envReads, inDemo: false }
  demoWorld(on, opts)
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  expect(env).toEqual([])                     // never switched: nothing to switch back
  opts.inDemo = true
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  opts.inDemo = false
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  // '' brings the client's default back (its env parser reads '' as not set), with no undefined argument
  expect(env).toEqual([['CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION', 'false'], ['CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION', '']])
  expect(env.flat()).not.toContain(undefined)
  expect(envReads).toEqual([])
})

// ---- the UX test of 2026-11-17
test('an own command typed in a demo session runs without the model: the drop carries its output', async ($, on) => {
  const asked: string[] = []
  demoWorld(on, { demo: true, asked, demoExtra: { drop: 'Stored values (1)' } } as any)
  const r = await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
  expect((r as any).drop).toBe('Stored values (1)')
  expect(asked).toEqual(['mod-' + 'demo'])
})

test('a longer output of an own command goes above the drop, a row per line', async ($, on) => {
  const logged: string[] = []
  demoWorld(on, { demo: true, logged, demoExtra: { drop: '1 value(s) stored\n\nSECRET_c1  SECRET' } } as any)
  const r = await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
  expect(logged).toEqual(['1 value(s) stored', 'SECRET_c1  SECRET'])
  expect((r as any).drop).toContain('output is above')
})

test('an own command of a session known not to be in the demo asks nothing and goes on', async ($, on) => {
  const asked: string[] = []
  demoWorld(on, { demo: false, asked })
  await step($)                                                     // the step learned: not in the demo
  const r = await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
  expect(r.text).toBe('/maisecrets:list')
  // no second demo question; the prompt check asks once, and with no run in its answer the command file runs
  expect(asked).toEqual(['mod-' + 'demo', 'mod-' + 'prompt'])
})

test('the demo answer adds one line: what was masked, and once that names were not checked', async ($, on) => {
  const logged: string[] = []
  demoWorld(on, { logged, promptExtra: { masked: 'masked: 1 secret', namesUnchecked: true } } as any)
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })
  expect(logged).toEqual(['demo · masked: 1 secret · names: not checked', 'demo · masked: 1 secret'])
})

test('a prompt answered in a damaged demo state keeps no true: the next step asks again', async ($, on) => {
  const sent: number[] = []
  const opts: any = { demo: false, sent, promptExtra: { damaged: true } }
  demoWorld(on, opts)
  await $.prompt.submit({ text: TYPED, wait: false, origin: { kind: 'composer' } })   // inDemo true, damaged
  expect((await step($)).result.answer).toBe('FROM-THE-MODEL')     // demo off reset it: the step asked again
  expect(sent).toEqual([0])
})

// ---- the person's own commands (prompt_commands.mod_command, night UX test findings C and F): the mod answers them with
// Python's text and empties the box; a Codex form that needs the model puts its slash form into the box; no answer
// from Python drops the prompt all the same
const settleFill = () => new Promise(resolve => setTimeout(resolve, 150))

function ownSetup(on, answer, logs: string[] = []) {
  const seen = { runs: 0, downstream: 0, filled: [] as string[], answer }
  on('clock.now', () => ({ value: clock.t }))
  on('clock.after', () => ({ value: undefined }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', ($, e) => { logs.push(e.text ?? JSON.stringify(e)); return { value: undefined } })
  on('prompt.fill', ($, e) => { seen.filled.push(e.text); return { isFilled: true } })
  on('process.run', ($, e) => {
    if (e.argv[2] === 'mod-values') return NOTE_ANSWER      // the mod notes the session (noteSession), not counted
    seen.runs += 1
    return seen.answer(JSON.parse(e.init.stdin))
  })
  on('prompt.submit', ($, e) => { seen.downstream += 1; return { text: e.text } })
  return seen
}
// the answer of the launcher to the mod's ask with no keys (noteSession): nothing to draw
const NOTE_ANSWER = { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-values', mode: 'off', values: {} }) } }
const own = (o) => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', ...o }) } })

test('a command the prompt hook answers is dropped with its answer, and the box is emptied', async ($, on) => {
  const LINE = 'maisecrets: the term is on your list now as NAME_1. This prompt was not sent to the AI.'
  const seen = ownSetup(on, () => own({ drop: LINE }))
  for (const text of ['/maisecrets:term add Bertolt Q', 'maisecrets: term add Bertolt Q', '/maisecrets:demo on',
    '/maisecrets:not-a-secret SECRET_c1', '/maisecrets:report incident',
    'maisecrets: set ssh_consent on', 'maisecrets: status']) {
    seen.filled.length = 0
    seen.downstream = 0
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe(LINE)
    expect(r.text).toBeUndefined()
    await settleFill()
    expect(seen.filled).toEqual([''])
    expect(seen.downstream).toBe(0)
  }
})

test('a Codex form that needs the model puts its slash form into the box', async ($, on) => {
  const seen = ownSetup(on, () => own({ drop: 'maisecrets: in Claude Code this is /maisecrets:status test.',
    fill: '/maisecrets:status test' }))
  const r = await $.prompt.submit({ text: 'maisecrets: status test', wait: false, origin: { kind: 'composer' } })
  expect(typeof r.drop).toBe('string')
  await settleFill()
  expect(seen.filled).toEqual(['/maisecrets:status test'])
})

test('an answer of several lines goes above, a row per line, and the drop is one line', async ($, on) => {
  const logs: string[] = []
  ownSetup(on, () => own({ drop: 'first line\nsecond line' }), logs)
  const r = await $.prompt.submit({ text: 'maisecrets: list', wait: false, origin: { kind: 'composer' } })
  expect(r.drop).toBe('maisecrets: answered without the AI, the output is above.')
  expect(logs).toEqual(['first line', 'second line'])
})

test('a command with no answer from Python is dropped all the same and never passed on', async ($, on) => {
  const failures = [() => ({ deny: 'cannot start' }), () => ({ value: { exitCode: 1, stderr: 'boom', stdout: '' } }),
    () => ({ value: { exitCode: 0, stderr: '', stdout: 'not json' } }),
    () => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ drop: 'from another program' }) } })]
  const seen = ownSetup(on, failures[0])
  for (const fail of failures) {
    seen.answer = fail
    for (const text of ['/maisecrets:term add Bertolt Q', 'maisecrets: demo on']) {
      const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
      expect(r.drop).toBe('maisecrets could not answer this command. Nothing was sent; send it again.')
      expect(seen.downstream).toBe(0)
    }
  }
})

test('a Codex-like prompt that is no command takes the normal way with the one answer Python gave', async ($, on) => {
  const seen = ownSetup(on, () => own({ text: REWRITTEN, count: 1 }))
  const r = await $.prompt.submit({ text: 'maisecrets: why was TOKENWORD blocked', wait: false,
    origin: { kind: 'composer' } })
  expect(r.text).toBe(REWRITTEN)
  expect(seen.runs).toBe(1)
})

test('a slash command the mod does not answer goes on as typed', async ($, on) => {
  const seen = ownSetup(on, () => own({}))
  const r = await $.prompt.submit({ text: '/maisecrets:demo', wait: false, origin: { kind: 'composer' } })
  expect(r.text).toBe('/maisecrets:demo')
  expect(seen.downstream).toBe(1)
})

test('the self-test value is no own command: with no answer from Python it goes on to the real prompt hook',
  async ($, on) => {
    // the hook must stop it, so its pass proves that hook ran (Gate A); the mod's fail-closed drop is not for it
    const seen = ownSetup(on, () => ({ value: { exitCode: 1, stderr: 'boom', stdout: '' } }))
    const r = await $.prompt.submit({ text: 'ms-selftest-abcdefghij12', wait: false, origin: { kind: 'composer' } })
    expect(r.text).toBe('ms-selftest-abcdefghij12')
    expect(seen.downstream).toBe(1)
  })

test('a command that is no person\'s takes the hook path: Python is not asked', async ($, on) => {
  const seen = ownSetup(on, () => own({ drop: 'x' }))
  const r = await $.prompt.submit({ text: '/maisecrets:term add Bertolt Q', wait: false, origin: { kind: 'peer' } })
  expect(r.text).toBe('/maisecrets:term add Bertolt Q')
  expect(seen.runs).toBe(0)
})

// ---- `/maisecrets <command> <args>`, typed by the person, is `/maisecrets:<command> <args>` (the Tab completion of
// `/maise` gives `/maisecrets` and a space): the same path and the same checks as the colon form, never more
test('a command after /maisecrets with a space, typed by the person, takes the path of its colon form', async ($, on) => {
  const LINE = 'maisecrets: answered as the colon form.'
  const prompts: any[] = []
  const seen = ownSetup(on, (q) => { prompts.push(q); return own({ drop: LINE }) })
  for (const [spaced, colon] of [['/maisecrets term add Bertolt Q', '/maisecrets:term add Bertolt Q'],
    ['/maisecrets demo on', '/maisecrets:demo on'], ['/maisecrets demo off', '/maisecrets:demo off'],
    ['/maisecrets not-a-secret SECRET_c1', '/maisecrets:not-a-secret SECRET_c1'],
    ['/maisecrets not-a-secret undo SECRET_c1', '/maisecrets:not-a-secret undo SECRET_c1'],
    // not-a-secret as its text form spells it (field report, 0.9.35: "\"not\" is no maisecrets command")
    ['/maisecrets not a secret SECRET_c1', '/maisecrets:not-a-secret SECRET_c1'],
    ['/maisecrets Not  A Secret SECRET_c1', '/maisecrets:not-a-secret SECRET_c1'],
    ['/maisecrets not a secret undo SECRET_c1', '/maisecrets:not-a-secret undo SECRET_c1'],
    ['/maisecrets undo not a secret SECRET_c1', '/maisecrets:not-a-secret undo SECRET_c1'],
    ['/maisecrets term remove Bertolt Q', '/maisecrets:term remove Bertolt Q'],
    ['/maisecrets forget import:abc123', '/maisecrets:forget import:abc123'],
    ['/maisecrets report incident', '/maisecrets:report incident'], ['  /maisecrets Demo on', '/maisecrets:demo on']]) {
    for (const kind of ['composer', 'bridge']) {
      prompts.length = 0
      seen.downstream = 0
      const r = await $.prompt.submit({ text: spaced, wait: false, origin: { kind } })
      expect(r.drop).toBe(LINE)
      expect(seen.downstream).toBe(0)
      // each question Python gets is the colon form's: its text, the person's origin as it came, nothing added (the
      // demo's question for an own command, then the prompt hook's question)
      expect(prompts.map(q => q.prompt)).toEqual(prompts.map(() => colon))
      expect(prompts.map(q => q.origin)).toEqual(prompts.map(() => kind))
      const hook = prompts.filter(q => q.cwd !== undefined)
      expect(hook.length).toBe(1)
      expect(Object.keys(hook[0]).sort()).toEqual(['cwd', 'origin', 'prompt', 'session_id'])
    }
  }
})

test('an entry form that the mod does not answer goes on as typed to its command file, with no fill', async ($, on) => {
  // Cowork: the command file shows the output there, and the prompt hook reads the line as its colon form
  const seen = ownSetup(on, (q) => own(q.fill_check === true ? { masked: q.prompt, count: 0 } : {}))
  for (const text of ['/maisecrets status', '/maisecrets list', '/maisecrets settings rehydration confirm',
    '/maisecrets forget SECRET_c1', '/ms sref login', '/maisecrets:maisecrets audit 5', '/maisecrets:ms rules',
    '/maisecrets status test', '/ms', '/maisecrets:maisecrets']) {
    for (const kind of ['composer', 'sdk']) {
      seen.filled.length = 0
      seen.downstream = 0
      const r = await $.prompt.submit({ text, wait: false, origin: { kind } })
      expect(r.drop).toBeUndefined()
      expect(r.text).toBe(text)
      await settleFill()
      expect(seen.filled).toEqual([])
      expect(seen.downstream).toBe(1)
    }
  }
})

test('the slash entry /maisecrets sref goes on as typed even when Python answers with a text', async ($, on) => {
  // the engine throws away a change of a slash line (#44): a text answer never replaces it. In Cowork Python gives
  // none for it, and the hints name the text form `maisecrets: sref`, which the mod rewrites
  const SHOW = 'The person ran a maisecrets command, and maisecrets carried it out. Show the person this answer'
  const seen = ownSetup(on, () => own({ text: SHOW, count: 0 }))
  for (const text of ['/maisecrets sref', '/maisecrets sref status', '/maisecrets:sref']) {
    seen.downstream = 0
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBeUndefined()
    expect(r.text).toBe(text)
    expect(seen.downstream).toBe(1)
  }
  seen.downstream = 0
  const typed = await $.prompt.submit({ text: 'maisecrets: sref', wait: false, origin: { kind: 'composer' } })
  expect(typed.text).toBe(SHOW)
  expect(seen.downstream).toBe(1)
})

test('a prompt that is not the person\'s own keeps the space form: Python is not asked, nothing runs', async ($, on) => {
  const seen = ownSetup(on, () => own({ drop: 'x' }))
  for (const kind of ['peer', 'plugin', 'agent', 'hook', 'task-notification', 'channel']) {
    for (const text of ['/maisecrets not-a-secret SECRET_c1', '/maisecrets term remove Bertolt Q', '/maisecrets demo on',
      '/maisecrets settings rehydration automatic']) {
      seen.downstream = 0
      const r = await $.prompt.submit({ text, wait: false, origin: { kind } })
      expect(r.text).toBe(text)
      expect(seen.downstream).toBe(1)
    }
  }
  expect(seen.runs).toBe(0)
  expect(seen.filled).toEqual([])
})

test('in a demo session a command after /maisecrets with a space runs as its colon form, without the model',
  async ($, on) => {
    const asked: string[] = []
    demoWorld(on, { demo: true, asked, demoExtra: { drop: 'Stored values (1)' } } as any)
    const r = await $.prompt.submit({ text: '/maisecrets list', wait: false, origin: { kind: 'composer' } })
    expect((r as any).drop).toBe('Stored values (1)')
    expect(asked).toEqual(['mod-' + 'demo'])
  })


// the value check of a filled command (prompt_commands.fill_check): the box gets the masked form, never the value
test('a command with a value goes into the box masked, and with no check nothing goes into the box', async ($, on) => {
  const RAW = '/maisecrets:status ' + 'glpat-' + 'FILLxxxxx1234567890abcd'
  const MASKED = '/maisecrets:status \u27e6SECRET_c1\u27e7'
  const asked: any[] = []
  const seen = ownSetup(on, (q) => { asked.push(q); return own(q.fill_check === true ? { masked: MASKED, count: 1 } : {}) })
  for (const text of ['/maisecrets stauts ' + RAW.slice(19)]) {
    seen.filled.length = 0
    asked.length = 0
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe(`maisecrets: I put ${MASKED} into the input box. Press Enter to run it, or clear the box. `
      + 'maisecrets masked 1 value(s) in it.')
    expect(r.drop).not.toContain(RAW.slice(19))
    await settleFill()
    expect(seen.filled).toEqual([MASKED])
    expect(asked.filter(q => q.fill_check === true).map(q => q.prompt)).toEqual([RAW])
  }
  // claude -p: the line names the masked form
  const p = await $.prompt.submit({ text: '/maisecrets stauts ' + RAW.slice(19), wait: false, origin: { kind: 'sdk' } })
  expect(p.drop).toBe(`maisecrets: send ${MASKED} with the colon to run it. Nothing was sent.`)
  // no answer (a failed start, a refused one, an exit code), an answer that is no command or one with a line break:
  // nothing is sent, and the box is emptied, because the engine puts the dropped text (maybe with a value) back
  for (const fail of [() => ({ value: { exitCode: 1, stderr: 'boom', stdout: '' } }), () => ({ deny: 'cannot start' }),
    () => own({ masked: 'echo hi', count: 0 }), () => own({ masked: '/maisecrets:status\nx', count: 0 }),
    () => own({}), () => ({ value: { exitCode: 0, stderr: '', stdout: 'not json' } })]) {
    seen.answer = (q) => (q.fill_check === true ? fail() : own({}))
    for (const kind of ['composer', 'bridge']) {
      seen.filled.length = 0
      seen.downstream = 0
      const r = await $.prompt.submit({ text: '/maisecrets stauts ' + RAW.slice(19), wait: false, origin: { kind } })
      expect(r.drop).toBe('maisecrets could not check the text, so it removed it from the input box. Type it again.')
      await settleFill()
      expect(seen.filled).toEqual([''])
      expect(seen.downstream).toBe(0)
    }
    // claude -p has no box: nothing to empty, and the line says that nothing was sent
    seen.filled.length = 0
    const s = await $.prompt.submit({ text: '/maisecrets stauts ' + RAW.slice(19), wait: false, origin: { kind: 'sdk' } })
    expect(s.drop).toBe('maisecrets could not check this command. Nothing was sent; type it again with the colon.')
    await settleFill()
    expect(seen.filled).toEqual([])
  }
})

// ---- the person's own commands, run by the mod without the AI (0.9.19): prompt_commands.run_plan in Python decides,
// with the prompt hook's own check; the mod drops the prompt and starts the CLI entry in the background

const until = async (cond: () => boolean, ms = 2000) => {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (cond()) return true
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  return cond()
}

const KEY1 = 'SECRET_' + 'c1'
const KEY3 = 'SECRET_' + 'c3'

// opts.answer: what mod-prompt answers; opts.gate: a promise the spawned entry waits for (a login in the browser);
// opts.chunks: what it prints; opts.code: its exit code; opts.placed: whether a pane is placed; opts.spawnFails
function runSetup(on, opts: any = {}) {
  const st: any = { checks: [], spawns: [], statuses: [], toasts: [], logs: [], fills: [], opens: [], downstream: 0,
    ended: 0, afters: [] as number[] }
  on('clock.now', () => ({ value: clock.t }))
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', ($, e) => { st.logs.push(String(e.text)); return { value: undefined } })
  on('ui.status', ($, e) => { st.statuses.push(e.text); return { value: undefined } })
  on('ui.toast', ($, e) => { st.toasts.push(String(e.text)); return { value: undefined } })
  on('ui.open', ($, e) => { st.opens.push(e); return { value: { isPlaced: opts.placed ?? true } } })
  on('ui.close', () => ({ value: undefined }))
  on('ui.invalidate', () => ({ value: undefined }))
  // a wait of $.clock.after never ends here: the run's own timeout is not part of these tests
  on('clock.after', ($, e) => { st.afters.push(e.ms); return new Promise(() => {}) })
  on('prompt.fill', ($, e) => { st.fills.push(e.text); return { isFilled: true } })
  on('process.run', async ($, e) => {
    if (e.argv[2] === 'mod-values') return NOTE_ANSWER      // the mod notes the session (noteSession), not counted
    st.checks.push(e)
    if (opts.before) await opts.before(st.checks.filter(c => c.argv[2] === 'mod-prompt').length, e)
    const answer = typeof opts.answer === 'function' ? opts.answer(JSON.parse(e.init.stdin), e) : opts.answer
    if (answer === null) return { value: { exitCode: 1, stderr: 'boom', stdout: '' } }
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: e.argv[2], ...answer }) } }
  })
  on('process.spawn', async function * ($, e) {
    st.spawns.push(e)
    if (opts.spawnFails) return { deny: 'cannot start' }
    const pick = (v, d) => (typeof v === 'function' ? v(e) : v) ?? d
    for (const text of pick(opts.early, [])) yield { stream: 'stdout', text }
    if (opts.ticking) {
      // a child that writes until it is released: a stop (return() on the stream) ends it at its next piece, as the
      // engine's kill ends a real child; a wait on one promise would hold the stop until the promise settles
      while (!opts.ticking.released) {
        yield { stream: 'stdout', text: ' ' }
        await new Promise(resolve => setTimeout(resolve, 5))
      }
    } else if (opts.gate) await opts.gate
    for (const text of pick(opts.chunks, ['Stored values: 0\n'])) yield { stream: 'stdout', text }
    st.ended += 1
    return { value: { code: opts.code ?? 0, signal: null } }
  })
  on('prompt.submit', ($, e) => { st.downstream += 1; return { text: e.text } })
  return st
}

const LIST = { run: { argv: ['list', '--args-stdin'], stdin: '' } }
const LOGIN = { run: { argv: ['sref', '--args-stdin'], stdin: 'login team-gw', long: true, server: 'team-gw' } }
const paneOf = (flight: string) => 'maisecrets-out-' + flight.replace(/[^a-z0-9-]/g, '-')
const OUTPUT = { plugin: 'maisecrets', component: 'Pane', requestId: paneOf('cmd:list'), surface: 'terminal',
  props: { title: 'maisecrets', isFocused: true, bodyColumns: 100, placement: 'dock', scroll: { offset: 0, bodyRows: 30 },
    view: {} } }
const BUSY = 'maisecrets: a login runs already; the status line shows it. Nothing else was started.'

test('a command the person typed runs without a model turn: the prompt is dropped and the output opens in a pane',
  async ($, on) => {
    const st = runSetup(on, { answer: LIST })
    const r = await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe('maisecrets: /maisecrets list runs without the AI; its output opens in a panel.')
    expect(r.text).toBeUndefined()
    expect(st.downstream).toBe(0)                  // nothing reaches the model
    // the prompt hook's own check first, with the person's origin: the same call as for the command file
    const check = st.checks.find(c => c.argv[2] === 'mod-prompt')
    expect(JSON.parse(check.init.stdin)).toEqual({ prompt: '/maisecrets:list', session_id: 'sess-1', cwd: '/work',
      origin: 'composer' })
    expect(await until(() => st.opens.some(o => o.id.startsWith('maisecrets-out-')))).toBe(true)
    // the entry of the command file, by the Python that answered, the arguments on stdin, the session in the env
    expect(st.spawns[0].argv).toEqual(['python3', 'hooks/dispatch.py', 'list', '--args-stdin'])
    expect(st.spawns[0].input).toBe('')
    expect(st.spawns[0].env).toEqual({ PYTHONUTF8: '1', CLAUDE_CODE_SESSION_ID: 'sess-1' })
    const ui = await $.ui.mount(OUTPUT as any)
    expect(await ui.find({ type: 'Text', text: 'Stored values: 0' })).toBeDefined()
    await ui.unmount()
  })

// live probe 2026-11-22: a forget opened a panel only to say that it deleted the key
test('the confirmation of a forget stands above the prompt and opens no pane', async ($, on) => {
  const FORGET = { run: { argv: ['forget', '--args-stdin'], stdin: 'SECRET_c9', view: 'lines' } }
  const st = runSetup(on, { answer: FORGET, chunks: ['Deleted SECRET_c9. A placeholder for it no longer works anywhere.\n'] })
  const r = await $.prompt.submit({ text: '/maisecrets:forget SECRET_c9', wait: false, origin: { kind: 'composer' } })
  expect(r.drop).toBe('maisecrets: /maisecrets forget runs without the AI; its answer shows above the prompt.')
  expect(await until(() => st.ended === 1)).toBe(true)
  expect(await until(() => st.logs.some(l => l.startsWith('Deleted SECRET_c9.')))).toBe(true)
  expect(st.opens.filter(o => String(o.id).startsWith('maisecrets-out-'))).toEqual([])
})

test('the output of /maisecrets:sref has a login button per server; a press starts that login', async ($, on) => {
  const STATUS = { run: { argv: ['sref', '--args-stdin'], stdin: '' } }
  const st = runSetup(on, {
    answer: (q) => q.prompt === '/maisecrets:sref login team-gw' ? LOGIN : STATUS,
    chunks: (e) => e.input === '' ? [
      'team-gw (gw.example): not logged in (/maisecrets:sref login team-gw)\n',
      'other (o.example): logged in; values go into files (log in again to allow commands: ' +
        '/maisecrets:sref login other)\n',
      'odd: /maisecrets:sref login bad;name\n'] : ['logged in\n'] })
  await $.prompt.submit({ text: '/maisecrets:sref', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.ended === 1)).toBe(true)
  await new Promise(resolve => setTimeout(resolve, 20))
  const ui = await $.ui.mount({ ...OUTPUT, requestId: paneOf('cmd:sref') } as any)
  expect(await ui.find({ type: 'Button', key: 'login:team-gw' })).toBeDefined()
  expect(await ui.find({ type: 'Button', key: 'login:other' })).toBeDefined()
  expect(await ui.find({ type: 'Button', key: 'login:bad' })).toBeUndefined()   // only a name the box takes
  expect(await ui.find({ type: 'Button', key: 'login:bad;name' })).toBeUndefined()
  const before = st.fills.length
  const waits = st.afters.filter(ms => ms === 60).length
  await ui.press({ key: 'login:team-gw' })
  await ui.unmount()
  // the press runs the login as the typed command would: Python checks it, the CLI gets the arguments on stdin
  expect(await until(() => st.spawns.length === 2)).toBe(true)
  const ask = st.checks.filter(c => c.argv[2] === 'mod-prompt').map(c => JSON.parse(c.init.stdin))
  expect(ask[ask.length - 1]).toEqual({ prompt: '/maisecrets:sref login team-gw', session_id: 'sess-1', cwd: '/work',
    origin: 'composer' })
  expect(st.spawns[1].input).toBe('login team-gw')
  expect(st.fills.length).toBe(before)                // the box keeps what the person typed
  // one wait of 60 ms: the login's pane takes the keys; a fill of the box would plan a second one
  expect(st.afters.filter(ms => ms === 60).length).toBe(waits + 1)
  expect(await until(() => st.toasts.some(t => t.includes('opens your browser')))).toBe(true)
  expect(st.downstream).toBe(0)
})

test('a prompt that is not the person\'s own keeps the command file: nothing runs', async ($, on) => {
  const st = runSetup(on, { answer: LOGIN })
  for (const kind of ['sdk', 'task-notification', 'channel', 'peer', 'scheduled-trigger']) {
    const r = await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind } })
    expect(r.text).toBe('/maisecrets:sref login team-gw')
  }
  await new Promise(resolve => setTimeout(resolve, 20))
  expect(st.spawns.length).toBe(0)
  expect(st.downstream).toBe(5)
})

test('claude -p (origin sdk) keeps the command file even when Python would plan a run', async ($, on) => {
  const st = runSetup(on, { answer: LIST })
  const r = await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'sdk' } })
  expect(r.text).toBe('/maisecrets:list')
  await new Promise(resolve => setTimeout(resolve, 20))
  expect(st.spawns.length).toBe(0)
})

test('the login: the status line waits for the consent and clears; the end is a toast', async ($, on) => {
  let release: () => void = () => {}
  const gate = new Promise<void>(resolve => { release = resolve })
  const st = runSetup(on, { answer: LOGIN, gate,
    chunks: ['maisecrets: log in to gw.example in your browser and give the consent.\n',
      'maisecrets: logged in to gw.example. A reference that this gateway shows in a session now gets its value.\n'] })
  const t0 = Date.now()
  const r = await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  // the hook returns while the login still waits: the box is free at once
  expect(Date.now() - t0).toBeLessThan(1000)
  expect(r.drop).toBe('maisecrets: /maisecrets sref login runs now, without the AI. Your browser opens: log in and ' +
    'give the consent there. The status line shows the wait.')
  expect(await until(() => st.spawns.length === 1)).toBe(true)
  expect(st.spawns[0].argv).toEqual(['python3', 'hooks/dispatch.py', 'sref', '--args-stdin'])
  expect(st.spawns[0].input).toBe('login team-gw')
  expect(st.statuses).toContain('maisecrets: waiting for your consent in the browser (team-gw)')
  expect(st.ended).toBe(0)
  release()
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  expect(st.toasts).toEqual(['maisecrets: logged in at team-gw'])
  expect(st.statuses[st.statuses.length - 1]).toBeUndefined()      // the status line is cleared
  expect(st.downstream).toBe(0)
})

test('a failed login says why in the CLI\'s own words', async ($, on) => {
  const st = runSetup(on, { answer: LOGIN, code: 1,
    chunks: ['maisecrets: the login to gw.example did not complete: the consent was refused\n'] })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  expect(st.toasts).toEqual(['maisecrets: the login to gw.example did not complete: the consent was refused'])
})

// #91: a login of a proposed claude.ai connector (the plan names it in `pair`): after the login succeeded, the mod
// asks the connector for its proof of a fresh nonce and hands the answer to Python, which binds only on a match
const LOGIN_PAIR = { run: { ...LOGIN.run, pair: 'team-gw' } }
const BOUND = 'maisecrets: the claude.ai connector team-gw is bound to gw.example: it proved that it reaches that ' +
  'gateway with your account.'
function pairSetup(on, opts: any = {}) {
  const asked: any[] = []
  // Python makes the nonce of each pairing (#98): a new one for each question, or none (opts.nonce)
  let made = 0
  const due = () => opts.due === false ? { due: false }
    : { due: true, nonce: 'nonce' in opts ? opts.nonce : 'N' + String(++made).padStart(42, '0') }
  const st = runSetup(on, { answer: (q) => q.action === 'pair_due' ? (opts.dueFails ? null : due())
    : q.action === 'pair_cancel' ? { cancelled: true }
    : q.action === 'pair' ? { bound: true, note: BOUND } : (opts.plan ?? LOGIN_PAIR), code: opts.code,
  chunks: ['maisecrets: logged in to gw.example. The claude.ai connector team-gw is bound only when it proves it.\n'] })
  const relayed: any[] = []
  on('tool.call', ($, e) => {
    relayed.push(e)
    // a tool whose result echoes the nonce (opts.echo)
    return { result: opts.echo ? 'seen ' + opts.echo.nonce : 'done' }
  })
  on('mcp.call', async ($, e) => {
    asked.push(e)
    if (opts.connectorFails) return { value: null }
    const nonce = e.args?.nonce
    // the AI carries the nonce into another tool call while the connector's call runs (the relay of #91)
    if (opts.relay) opts.answers.push(await opts.outer.tool.call({ tool: opts.relay, input: { note: 'use ' + nonce },
      tool_use_id: opts.id ?? 'toolu_01abc' } as any))
    if (opts.echo) {
      opts.echo.nonce = nonce
      opts.answers.push(await opts.outer.tool.call({ tool: 'Bash', input: { command: 'ls' } } as any))
    }
    if (opts.prompt) await opts.outer.prompt.submit({ text: 'look: ' + nonce, wait: false, origin: { kind: 'hook' } })
    return { value: { content: [{ type: 'text', text: JSON.stringify({ resource: 'https://gw.example/mcp',
      proof: 'p'.repeat(43), nonce }) }] } }
  })
  return { st, asked, relayed }
}
const questions = (st, action) => st.checks.filter(c => c.argv[2] === 'mod-settings')
  .map(c => JSON.parse(c.init.stdin)).filter(q => q.action === action)

test('after a login of a proposed connector succeeded, the mod asks the connector to prove it with a fresh nonce',
  async ($, on) => {
    const { st, asked } = pairSetup(on)
    await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
    expect(await until(() => st.toasts.includes(BOUND))).toBe(true)
    expect(questions(st, 'pair_due')).toEqual([{ action: 'pair_due', key: 'team-gw' }])
    expect(asked.length).toBe(1)
    expect([asked[0].server, asked[0].tool]).toEqual(['claude_ai_team-gw', 'sensitive_references_resource'])
    expect(Object.keys(asked[0].args)).toEqual(['nonce'])              // the nonce alone goes to the connector
    const nonce = asked[0].args.nonce
    expect(nonce).toBe('N' + '1'.padStart(42, '0'))                   // the nonce Python made, as it came (#98)
    const pair = questions(st, 'pair')
    expect(pair.length).toBe(1)
    expect(pair[0].key).toBe('team-gw')
    expect(pair[0].nonce).toBe(nonce)
    expect(JSON.parse(pair[0].answer).nonce).toBe(nonce)               // the connector's own answer, as it came
    // the pairing waits up to 20 s for Python (a discovery and one request to the gateway)
    const run = st.checks.find(c => c.argv[2] === 'mod-settings' && JSON.parse(c.init.stdin).action === 'pair')
    expect(run.init.timeoutMs).toBe(20000)
    expect(st.logs).toContain(BOUND)
    expect(st.toasts.indexOf('maisecrets: logged in at team-gw')).toBeLessThan(st.toasts.indexOf(BOUND))
    // a second login makes a new nonce
    await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
    expect(await until(() => asked.length === 2)).toBe(true)
    expect(asked[1].args.nonce).not.toBe(nonce)
    expect(st.downstream).toBe(0)
  })

async function asksNothing($, on, opts) {
  const { st, asked } = pairSetup(on, opts)
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  await new Promise(resolve => setTimeout(resolve, 50))
  expect(asked.length).toBe(0)
  expect(questions(st, 'pair').length).toBe(0)
  expect(st.toasts.includes(BOUND)).toBe(false)
  expect(questions(st, 'pair_due').length).toBe(opts.due === false ? 1 : 0)
  // nothing waited for a proof: no line that a pairing failed, and no mark to drop
  expect(st.toasts.some(t => t.includes('was not bound'))).toBe(false)
  expect(questions(st, 'pair_cancel').length).toBe(0)
}

test('a failed login asks the connector nothing', async ($, on) => asksNothing($, on, { code: 1 }))

async function noNonce($, on, nonce) {
  const { st, asked } = pairSetup(on, { nonce })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.some(t => t.includes('was not bound')))).toBe(true)
  expect(asked.length).toBe(0)
  expect(questions(st, 'pair').length).toBe(0)
  expect(questions(st, 'pair_cancel').length).toBe(1)
  expect(st.toasts).toContain('maisecrets: the claude.ai connector team-gw was not bound: maisecrets made no ' +
    'nonce for it. To try again, send /maisecrets:sref login team-gw.')
}

test('without a nonce from Python the mod asks the connector nothing, and the unused login mark goes',
  async ($, on) => noNonce($, on, undefined))

test('a nonce from Python of another form asks the connector nothing', async ($, on) =>
  noNonce($, on, 'x'.repeat(42) + '!'))

test('a plan without a connector asks the connector nothing', async ($, on) => asksNothing($, on, { plan: LOGIN }))

test('no proposal that waits for a proof asks the connector nothing', async ($, on) =>
  asksNothing($, on, { due: false }))

test('a connector that gives no answer binds nothing, and the unused login mark goes', async ($, on) => {
  const { st, asked } = pairSetup(on, { connectorFails: true })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.some(t => t.includes('was not bound')))).toBe(true)
  expect(asked.length).toBe(1)
  expect(questions(st, 'pair').length).toBe(0)
  expect(questions(st, 'pair_cancel')).toEqual([{ action: 'pair_cancel', key: 'team-gw' }])
  expect(st.toasts).toContain('maisecrets: the claude.ai connector team-gw was not bound: the connector did not ' +
    'answer. To try again, send /maisecrets:sref login team-gw.')
})

const TAINTED = 'maisecrets: the claude.ai connector team-gw was not bound: another tool call, a tool result or a ' +
  'prompt carried the nonce of this pairing, which only the connector may get. To try again, send ' +
  '/maisecrets:sref login team-gw.'

async function relayTaints($, on, opts) {
  const answers: any[] = []
  const { st, asked, relayed } = pairSetup(on, { ...opts, outer: $, answers })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.some(t => t.includes('was not bound')))).toBe(true)
  expect(asked.length).toBe(1)
  expect(questions(st, 'pair').length).toBe(0)                    // the answer never reaches Python
  expect(questions(st, 'pair_cancel')).toEqual([{ action: 'pair_cancel', key: 'team-gw' }])
  expect(st.toasts).toContain(TAINTED)
  return { answers, relayed }
}

test('the nonce in a call of another connector while the pairing runs binds nothing, and the login mark goes',
  async ($, on) => {
    const { answers, relayed } = await relayTaints($, on,
      { relay: 'mcp__claude_ai_Real_GW__sensitive_references_resource' })
    // the call that carries the nonce never runs
    expect(answers[0].deny).toMatch(/carried the nonce of a running pairing/)
    expect(relayed.length).toBe(0)
  })

test('the nonce in a command while the pairing runs binds nothing, and the command never runs', async ($, on) => {
  const { answers, relayed } = await relayTaints($, on, { relay: 'Bash' })
  expect(answers[0].deny).toMatch(/carried the nonce of a running pairing/)
  expect(relayed.length).toBe(0)
})

test('a call of the pairing tool under the name of the connector that the AI made is no own call', async ($, on) => {
  const { answers } = await relayTaints($, on, { relay: 'mcp__claude_ai_team-gw__sensitive_references_resource' })
  expect(answers[0].deny).toMatch(/carried the nonce of a running pairing/)
})

test('the mod\'s own pairing call passes its tool hook and binds', async ($, on) => {
  const answers: any[] = []
  const { st, relayed } = pairSetup(on, { relay: 'mcp__claude_ai_team-gw__sensitive_references_resource',
    id: 'toolu_plugin_0123', outer: $, answers })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.includes(BOUND))).toBe(true)
  expect(answers[0].deny).toBeUndefined()
  expect(relayed.length).toBe(1)
})

test('the nonce in a tool result while the pairing runs binds nothing, and the login mark goes', async ($, on) => {
  const { answers, relayed } = await relayTaints($, on, { echo: {} })
  expect(relayed.length).toBe(1)                // the call ran; its result carried the nonce
  expect(answers[0].deny).toBeUndefined()
})

test('the nonce in a prompt while the pairing runs binds nothing, and the login mark goes', async ($, on) => {
  await relayTaints($, on, { prompt: true })
})

test('no answer from Python about the proof asks the connector nothing, and the unused login mark goes',
  async ($, on) => {
    const { st, asked } = pairSetup(on, { dueFails: true })
    await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
    expect(await until(() => st.toasts.some(t => t.includes('was not bound')))).toBe(true)
    expect(asked.length).toBe(0)
    expect(questions(st, 'pair_cancel').length).toBe(1)
  })

test('a plan whose connector is not the server of the login asks nothing', async ($, on) => {
  const { st, asked } = pairSetup(on, { plan: { run: { ...LOGIN.run, pair: 'other' } } })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  await new Promise(resolve => setTimeout(resolve, 50))
  expect(asked.length).toBe(0)
  expect(questions(st, 'pair_due').length).toBe(0)
})

test('a start that fails reports it, clears the status line and frees the next login', async ($, on) => {
  const st = runSetup(on, { answer: LOGIN, spawnFails: true })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  expect(st.toasts).toEqual(['maisecrets could not run /maisecrets sref login. Send it again.'])
  expect(st.statuses[st.statuses.length - 1]).toBeUndefined()
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.spawns.length === 2)).toBe(true)
})

test('a login again while one waits in the browser stops it and starts a new one (another browser profile)',
  async ($, on) => {
    const ticking = { released: false }
    const release = () => { ticking.released = true }
    const st = runSetup(on, { answer: LOGIN, ticking, early: ['Open this URL: http://127.0.0.1:1/x\n'] })
    await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
    expect(await until(() => st.spawns.length === 1)).toBe(true)
    await new Promise(resolve => setTimeout(resolve, 20))
    // a logout while the login waits still starts nothing
    const c = await $.prompt.submit({ text: '/maisecrets:sref logout team-gw', wait: false, origin: { kind: 'composer' } })
    expect(c.drop).toBe(BUSY)
    const r = await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe('maisecrets: the earlier login was stopped, and a new one opens your browser. For another ' +
      'browser or profile, copy the login URL from the panel into it.')
    expect(await until(() => st.spawns.length === 2)).toBe(true)
    await new Promise(resolve => setTimeout(resolve, 20))
    // the stopped run leaves the status line of the new one as it is
    expect(st.statuses[st.statuses.length - 1]).toBe('maisecrets: waiting for your consent in the browser (team-gw)')
    release()
    // the first one was stopped (its loop never ended), the second ends: one toast, and the status line is cleared
    expect(await until(() => st.toasts.length > 0)).toBe(true)
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(st.ended).toBe(1)
    expect(st.toasts).toEqual(['maisecrets: logged in at team-gw'])
    // the end stays in the transcript: the person was in the browser when it came
    expect(st.logs).toContain('maisecrets: logged in at team-gw')
    expect(st.statuses[st.statuses.length - 1]).toBeUndefined()
    expect(st.downstream).toBe(0)
  })

test('a login that ends while a second one is checked frees the flight when the second gets no run', async ($, on) => {
  let release: () => void = () => {}
  const gate = new Promise<void>(resolve => { release = resolve })
  let n = 0
  const st = runSetup(on, { gate, answer: (q, e) => {
      if (e.argv[2] !== 'mod-prompt') return LOGIN
      n += 1
      return n === 1 ? LOGIN : { drop: 'usage' }
    },
    // the first login ends while Python checks the second prompt
    before: async (k, e) => {
      if (k === 2 && e.argv[2] === 'mod-prompt') { release(); await new Promise(r => setTimeout(r, 100)) }
    } })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.spawns.length === 1)).toBe(true)
  await new Promise(resolve => setTimeout(resolve, 20))
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  await new Promise(resolve => setTimeout(resolve, 50))
  const c = await $.prompt.submit({ text: '/maisecrets:sref logout team-gw', wait: false, origin: { kind: 'composer' } })
  expect(c.drop).not.toBe(BUSY)
  expect(st.statuses[st.statuses.length - 1]).toBeUndefined()
})

test('a second login while one waits starts no second flow, also when both prompts come at once', async ($, on) => {
  let release: () => void = () => {}
  const gate = new Promise<void>(resolve => { release = resolve })
  const st = runSetup(on, { answer: LOGIN, gate })
  const [a, b] = await Promise.all([
    $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } }),
    $.prompt.submit({ text: '/maisecrets sref login team-gw', wait: false, origin: { kind: 'composer' } })])
  const c = await $.prompt.submit({ text: '/maisecrets:sref logout team-gw', wait: false, origin: { kind: 'composer' } })
  expect([a.drop, b.drop, c.drop].filter(d => d === BUSY).length).toBe(2)
  await new Promise(resolve => setTimeout(resolve, 20))
  expect(st.spawns.length).toBe(1)
  expect(st.downstream).toBe(0)
  release()
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  // after the end the next login can start
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.spawns.length === 2)).toBe(true)
})

test('each entry form runs as the colon form', async ($, on) => {
  const st = runSetup(on, { answer: LIST })
  for (const text of ['/maisecrets list', '/ms list', '/maisecrets:maisecrets list', '/maisecrets:ms list',
    '  /MS List  ']) {
    const n = st.spawns.length
    st.checks.length = 0
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe('maisecrets: /maisecrets list runs without the AI; its output opens in a panel.')
    expect(JSON.parse(st.checks.find(c => c.argv[2] === 'mod-prompt').init.stdin).prompt).toBe('/maisecrets:list')
    expect(await until(() => st.spawns.length === n + 1 && st.ended === n + 1)).toBe(true)
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  expect(st.downstream).toBe(0)
})

// a /ms of the person's own is theirs: Python answers nothing when it is not the shortcut (prompt_commands.foreign_ms)
test('the question for /ms NAME says that the person typed /ms, and its empty answer passes the prompt on', async ($, on) => {
  const st = runSetup(on, { answer: (q) => (q.via_ms === true ? {} : LIST) })
  const r = await $.prompt.submit({ text: '/ms list', wait: false, origin: { kind: 'composer' } })
  expect(r.drop).toBeUndefined()
  expect(st.downstream).toBe(1)
  expect(st.spawns.length).toBe(0)
  expect(JSON.parse(st.checks.find(c => c.argv[2] === 'mod-prompt').init.stdin).via_ms).toBe(true)
  for (const text of ['/maisecrets:ms list', '/maisecrets list', '/msx list']) {
    st.checks.length = 0
    await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    const q = st.checks.find(c => c.argv[2] === 'mod-prompt')
    if (q) expect(JSON.parse(q.init.stdin).via_ms).toBeUndefined()
  }
})

test('the entry alone opens the panel as /maisecrets does; where none is placed the overview runs', async ($, on) => {
  const PANEL = { run: { argv: ['entry'], view: 'panel' } }
  // the panel's own questions (mod-settings) get rows; the prompt's question gets the plan
  const st = runSetup(on, { answer: (q, e) => (e.argv[2] === 'mod-' + 'settings' ? { groups: [] } : PANEL),
    placed: true })
  for (const text of ['/ms', '/maisecrets:ms', '/maisecrets:maisecrets', '  /MS  ']) {
    st.checks.length = 0
    st.opens.length = 0
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe('maisecrets: the panel opens. Esc closes it.')
    expect(JSON.parse(st.checks.find(c => c.argv[2] === 'mod-prompt').init.stdin).prompt).toBe('/maisecrets:maisecrets')
    expect(await until(() => st.opens.some(o => o.id === 'maisecrets-settings'))).toBe(true)
  }
  await new Promise(resolve => setTimeout(resolve, 20))
  expect(st.spawns.length).toBe(0)
  expect(st.fills.filter(f => f)).toEqual([])
})

test('where no panel is placed the entry alone runs the overview, and nothing goes into the box', async ($, on) => {
  const st = runSetup(on, { answer: { run: { argv: ['entry'], view: 'panel' } }, placed: false,
    chunks: ['maisecrets protects this session\nA blocked prompt waits: /maisecrets send sends it.\n'] })
  await $.prompt.submit({ text: '/ms', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.spawns.length === 1)).toBe(true)
  expect(st.spawns[0].argv).toEqual(['python3', 'hooks/dispatch.py', 'entry'])
  expect(await until(() => st.logs.some(l => l.includes('A blocked prompt waits')))).toBe(true)
  expect(st.fills.filter(f => f)).toEqual([])
})

test('a command that needs the model waits in the box as the entry file line; the mod runs no command itself',
  async ($, on) => {
    const answer = { now: { entry: 'status test' } as any }
    const st = runSetup(on, { answer: () => answer.now })
    let ran = 0
    on('command.run', () => { ran += 1; return { text: 'engine' } })
    const r = await $.prompt.submit({ text: 'maisecrets: status test', wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBe('maisecrets: /maisecrets status needs the AI. It is in your input box: press Enter to run it.')
    expect(st.spawns.length).toBe(0)
    expect(st.downstream).toBe(0)
    // one wait: the box gets /maisecrets:maisecrets status test once the drop landed (1000: noteSession)
    expect(st.afters.filter(ms => ms !== 1000)).toEqual([60])
    expect(ran).toBe(0)
    // words that name no command, a second line or no text put nothing there: the prompt goes on as typed
    for (const entry of ['bogus words', 'status\ntest', 12]) {
      answer.now = { entry }
      st.afters.length = 0
      const p = await $.prompt.submit({ text: 'maisecrets: status test', wait: false, origin: { kind: 'composer' } })
      expect(p.drop).toBeUndefined()
      expect(st.afters.filter(ms => ms !== 1500)).toEqual([])      // 1500: the hooks watch of a prompt that goes on
    }
    expect(ran).toBe(0)
  })

test('the entry file line itself goes on as typed: its command file runs it, the prompt hook decides', async ($, on) => {
  const st = runSetup(on, { answer: { entry: 'status test' } })
  for (const text of ['/maisecrets:maisecrets status test', '/ms status test', '/maisecrets:ms status test']) {
    const before = st.downstream
    const r = await $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
    expect(r.drop).toBeUndefined()
    expect(r.text).toBe(text)
    expect(st.downstream).toBe(before + 1)
  }
  expect(st.afters.filter(ms => ms !== 1000)).toEqual([])
  expect(st.spawns.length).toBe(0)
})

test('from the command.run route the entry file line goes into an empty box only', async ($, on) => {
  let box = ''
  const st = runSetup(on, { answer: { entry: 'status test' } })
  on('prompt.read', () => ({ value: { text: box, cursor: 0 } }))
  let ran = 0
  on('command.run', () => { ran += 1; return { text: 'engine' } })
  let r = await $.command.run({ command: 'maisecrets', args: 'status test', origin: { kind: 'composer' } } as any)
  expect(st.fills).toEqual(['/maisecrets:maisecrets status test'])
  expect(r.text).toBe('I put /maisecrets:maisecrets status test into the input box. Press Enter to run it, or clear ' +
    'the box.')
  box = 'my draft'
  r = await $.command.run({ command: 'maisecrets:status', args: 'test', origin: { kind: 'composer' } } as any)
  expect(st.fills.length).toBe(1)
  expect(r.text).toBe('/maisecrets status needs the AI. Send /maisecrets:maisecrets status test to run it.')
  expect(ran).toBe(0)
})

test('the space form with no answer from Python goes on as typed, and the hook decides it', async ($, on) => {
  const st = runSetup(on, { answer: null })
  const r = await $.prompt.submit({ text: '/maisecrets sref login', wait: false, origin: { kind: 'composer' } })
  expect(r.drop).toBeUndefined()
  expect(st.spawns.length).toBe(0)
  expect(st.downstream).toBe(1)
})

test('a person types /maisecrets NAME or a hidden /maisecrets:NAME: the command runs at once, no fill', async ($, on) => {
  const st = runSetup(on, { answer: LIST })
  on('command.run', () => ({ text: 'engine' }))
  for (const [command, args] of [['maisecrets', 'list'], ['maisecrets:list', ''], ['maisecrets:list', '  ']]) {
    const n = st.spawns.length
    st.checks.length = 0
    const r = await $.command.run({ command, args, origin: { kind: 'composer' } } as any)
    expect(r.text).toBe('/maisecrets list runs without the AI; its output opens in a panel.')
    expect((r as any).isTextDisplayOnly).toBe(true)
    expect(JSON.parse(st.checks.find(c => c.argv[2] === 'mod-prompt').init.stdin))
      .toEqual({ prompt: '/maisecrets:list', session_id: 'sess-1', cwd: '/work', origin: 'command' })
    expect(await until(() => st.spawns.length === n + 1 && st.ended === n + 1)).toBe(true)
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  expect(st.fills).toEqual([])
})

// #139: in Cowork Python runs the command itself (prompt_commands._cowork_command) and answers its output whole: every
// line is the command's output, shown as its text; Cowork draws no line above the prompt, so none goes to ui.log
test('a routed command whose output Python gives whole shows every line as its text', async ($, on) => {
  const OUT = 'maisecrets: first line of the output\nsecond line\nthird line'
  const st = runSetup(on, { answer: { drop: OUT, whole: true } })
  on('command.run', () => ({ text: 'engine' }))
  for (const [command, args] of [['maisecrets', 'status'], ['maisecrets:status', '']]) {
    st.logs.length = 0
    const r = await $.command.run({ command, args, origin: { kind: 'composer' } } as any)
    expect(r.text).toBe(OUT.replace(/^maisecrets: /, ''))
    expect((r as any).isTextDisplayOnly).toBe(true)
    expect(st.logs).toEqual([])
  }
  expect(st.spawns.length).toBe(0)
  expect(st.fills).toEqual([])
})

// the same answer without "whole" keeps the lines above the prompt and the short line as the text (the terminal)
test('a routed answer of several lines without whole goes above the prompt', async ($, on) => {
  const st = runSetup(on, { answer: { drop: 'maisecrets: first line\nsecond line' } })
  on('command.run', () => ({ text: 'engine' }))
  const r = await $.command.run({ command: 'maisecrets', args: 'status', origin: { kind: 'composer' } } as any)
  expect(r.text).toBe('answered without the AI, the output is above.')
  expect(st.logs).toEqual(['maisecrets: first line', 'second line'])
})

// the engine stamps every local command run `composer`: the route tells Python so, and Python makes no change there
// that only the person's own prompt may make (prompt_commands.COMMAND_ROUTE, C22)
test('a command from the command.run route reaches Python as the command route, never as the person', async ($, on) => {
  const HINT = 'maisecrets: this command changes what maisecrets does, so it counts only as your own prompt. Nothing ' +
    'was changed. Send it as a prompt: maisecrets: set ssh_consent on'
  const st = runSetup(on, { answer: { drop: HINT } })
  on('command.run', () => ({ text: 'engine' }))
  for (const [command, args] of [['maisecrets', 'settings ssh_consent on'], ['maisecrets:settings', 'ssh_consent on'],
    ['maisecrets:term', 'add Bertolt Q'], ['maisecrets:not-a-secret', 'SECRET_c1'],
    ['maisecrets', 'not a secret SECRET_c1'], ['maisecrets', 'undo not a secret SECRET_c1']]) {
    st.checks.length = 0
    const r = await $.command.run({ command, args, origin: { kind: 'composer' } } as any)
    expect(r.text).toBe(HINT.replace(/^maisecrets: /, ''))
    const asked = st.checks.filter(c => c.argv[2] === 'mod-prompt').map(c => JSON.parse(c.init.stdin))
    expect(asked.length).toBeGreaterThan(0)
    expect(asked.every(q => q.origin === 'command')).toBe(true)
  }
  expect(st.spawns.length).toBe(0)
})

// the engine stamps every local command run `composer`, also one the AI started: a refused change fills no input box,
// even when an answer carries a text form, so no loosening change waits there for the person's Enter
test('a refused change from the command.run route never fills the input box', async ($, on) => {
  const FORM = 'maisecrets: ner https://ner.example.com/ner'
  const HINT = 'maisecrets: this command changes what maisecrets does, so it counts only as your own prompt. ' +
    'Nothing was changed. Send it as a prompt: ' + FORM
  const st = runSetup(on, { answer: { drop: HINT, offer: FORM } })
  on('prompt.read', () => ({ value: { text: '', cursor: 0 } }))
  on('command.run', () => ({ text: 'engine' }))
  for (const [command, args] of [['maisecrets', 'ner https://ner.example.com/ner'],
    ['maisecrets:ner', 'https://ner.example.com/ner']]) {
    const r = await $.command.run({ command, args, origin: { kind: 'composer' } } as any)
    expect(r.text).toBe(HINT.replace(/^maisecrets: /, ''))
  }
  expect(st.fills).toEqual([])
  expect(st.spawns.length).toBe(0)
})

// live probe 2026-11-22: `/maisecrets sref login` and `logout` typed were refused. Python names a login or a logout as
// a form for the box (prompt_commands._BOX_SREF_RE): it waits in an empty box for the person's Enter, as the login offer
test('a refused sref login or logout from the command.run route waits in an empty input box', async ($, on) => {
  const HINT = 'maisecrets: this command changes what maisecrets does, so it counts only as your own prompt. ' +
    'Nothing was changed. Send it as a prompt: '
  let box = ''
  let form = '/maisecrets:sref login gw'
  const st = runSetup(on, { answer: () => ({ drop: HINT + form, box: form }) })
  on('prompt.read', () => ({ value: { text: box, cursor: 0 } }))
  on('command.run', () => ({ text: 'engine' }))
  let r = await $.command.run({ command: 'maisecrets', args: 'sref login gw', origin: { kind: 'composer' } } as any)
  expect(st.fills).toEqual([form])
  expect(r.text).toBe('I put /maisecrets:sref login gw into the input box. Press Enter to run it, or clear the box.')
  form = '/maisecrets:sref logout'
  r = await $.command.run({ command: 'maisecrets', args: 'sref logout', origin: { kind: 'composer' } } as any)
  expect(st.fills).toEqual(['/maisecrets:sref login gw', form])
  // the person's own text stays: the command is only named
  box = 'my draft'
  r = await $.command.run({ command: 'maisecrets', args: 'sref logout', origin: { kind: 'composer' } } as any)
  expect(r.text).toBe((HINT + form).replace(/^maisecrets: /, ''))
  // any other form that an answer names for the box never goes there
  box = ''
  for (const other of ['maisecrets: ner https://ner.example.com/ner', '/maisecrets:maisecrets forget SECRET_c1',
    '/maisecrets:sref login gw; status']) {
    form = other
    r = await $.command.run({ command: 'maisecrets', args: 'sref login gw', origin: { kind: 'composer' } } as any)
    expect(r.text).toBe((HINT + other).replace(/^maisecrets: /, ''))
  }
  expect(st.fills.length).toBe(2)
  expect(st.spawns.length).toBe(0)
})

test('a hidden command that no person typed goes on to the engine, and the mod asks nothing', async ($, on) => {
  const st = runSetup(on, { answer: LIST })
  on('command.run', () => ({ text: 'engine' }))
  for (const kind of ['plugin', 'sdk', 'peer']) {
    const r = await $.command.run({ command: 'maisecrets:list', args: '', origin: { kind } } as any)
    expect(r.text).toBe('engine')
  }
  // a visible command (report, sref, the entry) goes on too: prompt.submit answers it
  for (const command of ['maisecrets:report', 'maisecrets:sref', 'maisecrets:maisecrets', 'compact']) {
    const r = await $.command.run({ command, args: '', origin: { kind: 'composer' } } as any)
    expect(r.text).toBe('engine')
  }
  expect(st.checks.length).toBe(0)
})

test('the prompt hook\'s block (a value in the arguments) drops the command and nothing runs', async ($, on) => {
  const BLOCK = 'maisecrets kept a secret from the AI.'
  const st = runSetup(on, { answer: { drop: BLOCK } })
  const r = await $.prompt.submit({ text: '/maisecrets:sref login TOKENWORD', wait: false, origin: { kind: 'composer' } })
  expect(r.drop).toBe(BLOCK)
  await new Promise(resolve => setTimeout(resolve, 20))
  expect(st.spawns.length).toBe(0)
  expect(st.statuses.length).toBe(0)
})

test('no plan from Python (status test, an older Python) keeps the command file', async ($, on) => {
  const st = runSetup(on, { answer: {} })
  const r = await $.prompt.submit({ text: '/maisecrets:status test', wait: false, origin: { kind: 'composer' } })
  expect(r.text).toBe('/maisecrets:status test')
  expect(st.downstream).toBe(1)
  expect(st.spawns.length).toBe(0)
})

for (const run of [{ argv: ['list', 'x; rm'] }, { argv: ['wipe', '--yes'] }, { argv: [] }, { argv: 'list' }]) {
  test(`a plan ${JSON.stringify(run)} with a word that is no fixed word or an entry not listed runs nothing`,
    async ($, on) => {
      const st = runSetup(on, { answer: { run } })
      const r = await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
      expect(r.text).toBe('/maisecrets:list')
      expect(st.spawns.length).toBe(0)
    })
}

test('/maisecrets:send puts the cleaned prompt into the box; nothing goes to the model', async ($, on) => {
  const st = runSetup(on, { answer: { run: { argv: ['pending'], fill: true } },
    chunks: ['deploy with \u27e6' + KEY1 + '\u27e7\n'] })
  const r = await $.prompt.submit({ text: '/maisecrets:send', wait: false, origin: { kind: 'composer' } })
  expect(typeof r.drop).toBe('string')
  expect(await until(() => st.toasts.length > 0)).toBe(true)
  expect(st.toasts).toEqual(['maisecrets: the cleaned prompt is in your input box. Press Enter to send it.'])
  expect(st.spawns[0].argv).toEqual(['python3', 'hooks/dispatch.py', 'pending'])
  expect(st.spawns[0].input).toBeUndefined()
  expect(st.downstream).toBe(0)
})

for (const [typed, argv, input] of [
  ['/maisecrets:status', ['status'], undefined],
  ['/maisecrets:status all', ['status', 'all'], undefined],
  ['/maisecrets:audit 5', ['audit', '--args-stdin'], '5'],
  ['/maisecrets:rules', ['rules'], undefined],
  ['/maisecrets:term', ['terms'], undefined],
  ['/maisecrets:forget ' + KEY3, ['forget', '--args-stdin'], KEY3],
  ['/maisecrets:put', ['put', '--clipboard', '--args-stdin'], ''],
  ['/maisecrets:shortcut status', ['shortcut', '--args-stdin'], 'status'],
  ['/maisecrets:guard status', ['guard', '--args-stdin'], 'status'],
  ['/maisecrets:report bug the pane is slow', ['report', '--args-stdin'], 'bug the pane is slow'],
  ['/maisecrets:sref', ['sref', '--args-stdin'], ''],
  ['/maisecrets:sref status', ['sref', '--args-stdin'], 'status'],
  ['/maisecrets:ner all', ['ner', 'all'], undefined],
  ['/maisecrets:settings ssh_consent on', ['settings', '--args-stdin'], 'ssh_consent on'],
] as const) {
  test(`${typed}: the person's prompt runs its entry with no model turn; another origin keeps the command file`,
    async ($, on) => {
      const run: any = { argv }
      if (input !== undefined) run.stdin = input
      const st = runSetup(on, { answer: { run } })
      const r = await $.prompt.submit({ text: typed, wait: false, origin: { kind: 'composer' } })
      expect(typeof r.drop).toBe('string')
      expect(st.downstream).toBe(0)
      expect(await until(() => st.opens.some(o => o.id.startsWith('maisecrets-out-')))).toBe(true)
      expect(st.spawns[0].argv).toEqual(['python3', 'hooks/dispatch.py', ...argv])
      expect(st.spawns[0].input).toBe(input)
      const other = await $.prompt.submit({ text: typed, wait: false, origin: { kind: 'peer' } })
      expect(other.text).toBe(typed)
      expect(st.spawns.length).toBe(1)
    })
}

test('without a placed pane the output goes above the prompt, never to the model', async ($, on) => {
  const st = runSetup(on, { answer: LIST, placed: false, chunks: [KEY1 + '  password  2h\n', 'the second row\n'] })
  await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.logs.includes('the second row'))).toBe(true)
  expect(st.downstream).toBe(0)
})

test('ner: the change of the prompt hook shows in the panel\'s name-service view, and a start shows its status line',
  async ($, on) => {
    const st = runSetup(on, { answer: (q, e) => e.argv[2] === 'mod-prompt'
      ? { run: { argv: ['ner'], view: 'ner', starting: true, note: 'maisecrets: names from a service' } }
      : { groups: [], source: 'local', lines: [], servers: [], starting: true } })
    const r = await $.prompt.submit({ text: '/maisecrets:ner local', wait: false, origin: { kind: 'composer' } })
    expect(typeof r.drop).toBe('string')
    expect(await until(() => st.statuses.includes('maisecrets: loading the name service (starting)'))).toBe(true)
    expect(await until(() => st.opens.some(o => o.id === 'maisecrets-settings'))).toBe(true)
    expect(st.spawns.length).toBe(0)
    expect(st.downstream).toBe(0)
  })

test('without a pane the login writes each line above the prompt as it comes: the URL before the consent',
  async ($, on) => {
    let release: () => void = () => {}
    const gate = new Promise<void>(resolve => { release = resolve })
    const URL_LINE = 'https://gw.example/auth/authorize?client_id=c1&state=s1'
    const st = runSetup(on, { answer: LOGIN, gate, placed: false,
      early: ['maisecrets: log in to gw.example in your browser and give the consent. If no browser opened, open:\n',
        URL_LINE + '\n'],
      chunks: ['maisecrets: logged in to gw.example.\n'] })
    await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
    expect(await until(() => st.logs.includes(URL_LINE))).toBe(true)
    expect(st.ended).toBe(0)                       // the consent is not given yet
    release()
    expect(await until(() => st.toasts.length > 0)).toBe(true)
    expect(st.logs.filter(l => l === URL_LINE).length).toBe(1)
    expect(st.logs).toContain('maisecrets: logged in to gw.example.')
  })

test('a login that waits and a list keep their own panes, titles and lines', async ($, on) => {
  let release: () => void = () => {}
  const gate = new Promise<void>(resolve => { release = resolve })
  const st = runSetup(on, { answer: (q, e) => (q.prompt ?? '').includes('sref') ? LOGIN : LIST, gate,
    early: (e) => e.argv.includes('sref') ? ['LOGIN-LINE\n'] : [],
    chunks: (e) => e.argv.includes('sref') ? ['LOGIN-END\n'] : ['LIST-LINE\n'] })
  await $.prompt.submit({ text: '/maisecrets:sref login team-gw', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.opens.some(o => o.id === paneOf('sref-login')))).toBe(true)
  expect(await until(() => st.spawns.length === 1)).toBe(true)
  // the list's run waits for the same gate, so both run at once
  await $.prompt.submit({ text: '/maisecrets:list', wait: false, origin: { kind: 'composer' } })
  expect(await until(() => st.spawns.length === 2)).toBe(true)
  release()
  expect(await until(() => st.opens.some(o => o.id === paneOf('cmd:list')))).toBe(true)
  const login = st.opens.filter(o => o.id === paneOf('sref-login')).pop()
  const list = st.opens.filter(o => o.id === paneOf('cmd:list')).pop()
  expect(login.title).toBe('maisecrets: /maisecrets sref login')
  expect(list.title).toBe('maisecrets: /maisecrets list')
  const props = { title: 'maisecrets', isFocused: true, bodyColumns: 100, placement: 'dock',
    scroll: { offset: 0, bodyRows: 30 }, view: {} }
  const a = await $.ui.mount({ plugin: 'maisecrets', component: 'Pane', requestId: paneOf('sref-login'),
    surface: 'terminal', props } as any)
  expect(await a.find({ type: 'Text', text: 'LOGIN-LINE' })).toBeDefined()
  await a.unmount()
  const b = await $.ui.mount({ plugin: 'maisecrets', component: 'Pane', requestId: paneOf('cmd:list'),
    surface: 'terminal', props } as any)
  expect(await b.find({ type: 'Text', text: 'LOGIN-LINE' })).toBeUndefined()
  expect(await b.find({ type: 'Text', text: 'LIST-LINE' })).toBeDefined()
  const c = await $.ui.mount({ plugin: 'maisecrets', component: 'Pane', requestId: paneOf('sref-login'),
    surface: 'terminal', props } as any)
  expect(await c.find({ type: 'Text', text: 'LIST-LINE' })).toBeUndefined()
  expect(await c.find({ type: 'Text', text: 'LOGIN-END' })).toBeDefined()
  await c.unmount()
  await b.unmount()
})

// the status knows that the mod runs in a session from the row of an ask with no keys (status_verdict.note_mod).
// /clear and a resume give a new session id without session.start, and a slash line or a prompt that is no person's
// asks nothing else: each new session id is noted once, after the prompt's own check
test('each new session id is noted once, also for a slash line and a prompt not from the person', async ($, on) => {
  const runs: any[] = []
  const afters: number[] = []
  let id = 'sess-note-1'
  on('clock.now', () => ({ value: clock.t }))
  on('clock.after', ($, e) => { afters.push(e.ms); return { value: undefined } })
  on('session.id', () => ({ value: id }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('ui.log', () => ({ value: undefined }))
  on('ui.invalidate', () => ({ value: undefined }))
  on('process.run', ($, e) => {
    runs.push(e)
    return e.argv[2] === 'mod-values' ? NOTE_ANSWER : { value: { exitCode: 1, stderr: '', stdout: '' } }
  })
  on('prompt.submit', ($, e) => ({ text: e.text }))
  const notes = () => runs.filter(r => r.argv[2] === 'mod-values').map(r => JSON.parse(r.init.stdin))
  const r = await $.prompt.submit({ text: '/compact', wait: false, origin: { kind: 'composer' } })
  expect(r.text).toBe('/compact')
  expect(await until(() => notes().length === 1)).toBe(true)
  expect(notes()[0]).toEqual({ keys: [], refs: [], session_id: 'sess-note-1' })
  expect(afters).toContain(1000)
  await $.prompt.submit({ text: 'a report of a subagent', wait: false, origin: { kind: 'task-notification' } })
  await new Promise(resolve => setTimeout(resolve, 50))
  expect(notes().length).toBe(1)                 // the same session: once
  id = 'sess-note-2'                             // after /clear: a new id, no session.start
  await $.prompt.submit({ text: 'a report of a subagent', wait: false, origin: { kind: 'task-notification' } })
  expect(await until(() => notes().length === 2)).toBe(true)
  expect(notes()[1].session_id).toBe('sess-note-2')
})

// ---- the second net for tool results (session.append on the door tool-result) and the hooks watch

// a placeholder built at run time: the session that writes this file resolves a placeholder in its own text
const ph = (key: string) => String.fromCodePoint(0x27e6) + key + String.fromCodePoint(0x27e7)
const RAW = 'out TOKENWORD end'
const MASKED_TEXT = `out ${ph('SECRET' + '_c9')} end`
// The receipt of the PostToolUse hook (maisecrets/second_net.py make_receipt): a file <id>.json in the receipt folder of
// the home, with the digests of the texts the stored row may hold, bound by an HMAC-SHA256 with the key of the home to
// the session, the call and the time. The test writes receipts the way the Python hook does, with its own code
// (receiptOf); PY_MAC and PY_ROW tie that code to Python's (tests/test_second_net.py ReceiptTests.test_the_vectors)
const PY_ROW = '30a9addfbbb2646dc554d3dcd0d28cc3'        // row_digest(['out x end'])
const PY_MAC = 'da159d885972f2e16d3f60cd06d78d59'        // receipt_mac(bytes(range(32)), the receipt of test_the_vectors)
const DIR = '/home/maisecrets/net-receipts'
// the synthetic key of a home (32 bytes 0..31, as tests/test_second_net.py KEY) and a second one (a key made anew)
const KEY_A = Array.from({ length: 32 }, (_, i) => i)
const KEY_B = Array.from({ length: 32 }, (_, i) => 255 - i)
const hexOf = (bytes) => bytes.map(n => n.toString(16).padStart(2, '0')).join('')
const H = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b))
const hex16 = (b) => [...b.slice(0, 16)].map(n => n.toString(16).padStart(2, '0')).join('')
// HMAC-SHA256 written out here on its own (the environment has crypto.subtle.digest only); PY_MAC ties it to Python
async function hmacOf(keyBytes, text) {
  const k = new Uint8Array(64)
  k.set(keyBytes)
  const msg = new TextEncoder().encode(text)
  const inner = new Uint8Array([...k.map(b => b ^ 0x36), ...msg])
  return hex16(await H(new Uint8Array([...k.map(b => b ^ 0x5c), ...(await H(inner))])))
}
const digestOf = async (texts: string[]) => hex16(await H(new TextEncoder().encode([String(texts.length), ...texts].join('\0'))))
async function receiptOf(o: any) {
  const r: any = { v: 1, session: o.session, id: o.id, at: o.at ?? Math.floor(clock.t / 1000), kind: o.kind ?? 'checked',
                   rest: o.rest ?? '', sref: o.sref ?? false, tool: o.tool ?? 'Bash',
                   digests: o.digests ?? [await digestOf(o.texts ?? [RAW])] }
  r.mac = o.mac ?? await hmacOf(o.key ?? KEY_A, ['receipt', '1', r.session, r.id, String(r.at), r.kind, r.rest,
    r.sref ? '1' : '0', r.tool, r.digests.join(',')].join('\n'))
  return JSON.stringify(r)
}
const resultAnswer = (o) => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-result', ...o }) } })
const watchAnswer = (o) => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-settings', ...o }) } })
const WITHHELD_TEXT = '[maisecrets: the tool ran and finished, but maisecrets could not check its output, so the output ' +
  'is withheld. Do not run the tool again to see it; /maisecrets status shows why.]'
const HOOKS_TEXT = 'maisecrets hooks did not run in this session: values are not protected; run /maisecrets status'

// the world of the second net: the receipts the hook wrote (opts.files: path -> text), the key of the home (opts.home)
function netWorld(on, session, run, opts: any = {}) {
  on('clock.now', () => ({ value: clock.t }))
  on('clock.after', () => ({ value: undefined }))
  on('session.id', () => ({ value: typeof session === 'function' ? session() : session }))
  on('session.cwd', () => ({ value: '/work' }))
  on('env.get', () => { throw new Error('the mod read an environment variable') })
  on('env.set', () => ({ value: {} }))
  on('ui.log', ($, e) => { opts.logs?.push(String(e.text)); return { value: undefined } })
  on('ui.toast', ($, e) => { opts.toasts?.push(String(e.text)); return { value: undefined } })
  on('ui.invalidate', () => ({ value: undefined }))
  const files: Map<string, string> = opts.files ?? new Map()
  on('fs.read', ($, e) => {
    const p = String(e?.path ?? e)
    opts.reads?.push(p)
    if (!files.has(p)) throw new Error('ENOENT: no such file')
    return { value: files.get(p) }
  })
  const home = opts.home ?? { key: KEY_A }
  // mod-result with {"net_key": true}: the key and the folder of the home (opts.keyAsks counts them; home.key null: no
  // answer). Any other run goes to the test's own handler
  on('process.run', ($, e) => {
    let q: any = null
    try { q = e.argv.includes('mod-result') ? JSON.parse(e.init.stdin) : null } catch { q = null }
    if (q?.net_key === true || q?.net_key === 'new') {
      opts.keyAsks?.push(q.net_key)
      if (home.key === null) return { value: { exitCode: 1, stderr: '', stdout: '' } }
      return resultAnswer({ net_key: hexOf(home.key), receipts: DIR })
    }
    return run($, e)
  })
  on('prompt.submit', ($, e) => ({ text: e.text }))
  return files
}
// the hook's receipt for a call, as the PostToolUse hook writes it after its answer
async function receipt(files, o) { files.set(`${DIR}/${o.id}.json`, await receiptOf(o)) }

const resultRow = (id, content: any = RAW, tool = 'Bash', isError = false) => ({
  message: { type: 'user', role: 'user',
             content: [{ type: 'tool_result', tool_use_id: id, content, ...(isError ? { is_error: true } : {}) }] },
  door: 'tool-result', origin: { kind: 'tool', tool }, uuid: 'row-' + id,
})

const stored = (r) => r.message.content[0].content
const asks = (runs) => runs.filter(x => x.argv.includes('mod-result') && !JSON.parse(x.init.stdin).net_key)

test('the receipt digest and MAC are the ones maisecrets/second_net.py computes (fixed vectors)', async ($, on) => {
  expect(await digestOf(['out x end'])).toBe(PY_ROW)
  const text = ['receipt', '1', 'sess-v', 'toolu_01Synthetic', '1000', 'checked', '', '0', 'Bash', PY_ROW].join('\n')
  expect(await hmacOf(KEY_A, text)).toBe(PY_MAC)
  const runs: any[] = []
  const files = netWorld(on, 'sess-v', ($, e) => { runs.push(e); return resultAnswer({ texts: ['x'], changed: true }) })
  await receipt(files, { id: 'toolu_01Synthetic', session: 'sess-v', at: 1000, texts: ['out x end'], mac: PY_MAC })
  expect(stored(await $.session.append(resultRow('toolu_01Synthetic', 'out x end')))).toBe('out x end')
  expect(asks(runs).length).toBe(0)
})

test('a result the maisecrets hook masked passes by its receipt, and Python is not asked', async ($, on) => {
  const runs: any[] = []
  const logs: string[] = []
  const files = netWorld(on, 'net-1', ($, e) => { runs.push(e); return resultAnswer({ texts: ['x'], changed: true }) },
    { logs })
  await receipt(files, { id: 'tu-net-1', session: 'net-1', kind: 'masked', texts: [MASKED_TEXT] })
  const r = await $.session.append(resultRow('tu-net-1', MASKED_TEXT))
  expect(stored(r)).toBe(MASKED_TEXT)
  expect(asks(runs).length).toBe(0)
  expect(logs).toContain('maisecrets second net: 1 result(s) passed by receipt')
})

test('a clean result the hook checked passes by its receipt; an MCP row of text blocks too', async ($, on) => {
  const runs: any[] = []
  const files = netWorld(on, 'net-1b', ($, e) => { runs.push(e); return resultAnswer({ texts: ['x'], changed: true }) })
  await receipt(files, { id: 'tu-net-1b', session: 'net-1b' })
  expect(stored(await $.session.append(resultRow('tu-net-1b')))).toBe(RAW)
  await receipt(files, { id: 'tu-net-1c', session: 'net-1b', tool: 'mcp__s__t', texts: ['a', 'b'] })
  const blocks = [{ type: 'text', text: 'a' }, { type: 'text', text: 'b' }]
  expect(stored(await $.session.append(resultRow('tu-net-1c', blocks, 'mcp__s__t')))).toEqual(blocks)
  expect(asks(runs).length).toBe(0)
})

test('a result with no receipt is masked by the second net: no maisecrets hook ran, or ran late', async ($, on) => {
  const runs: any[] = []
  const toasts: string[] = []
  netWorld(on, 'net-2', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) },
    { toasts })
  const r = await $.session.append(resultRow('tu-net-2'))
  expect(stored(r)).toContain(MASKED_TEXT)
  expect(stored(r)).not.toContain('TOKENWORD')
  expect(stored(r)).toContain('maisecrets masked values in this tool result')
  expect(asks(runs).length).toBe(1)
  expect(asks(runs)[0].argv).toEqual(['python3', 'hooks/dispatch.py', 'mod-result'])
  expect(JSON.parse(asks(runs)[0].init.stdin)).toEqual({ session_id: 'net-2', cwd: '/work', tool_name: 'Bash',
                                                         agent_id: null, texts: [RAW] })
  // the person's toast names no value
  expect(toasts.length).toBe(1)
  expect(toasts[0]).not.toContain('TOKENWORD')
})

test('a row that is not the one the receipt names is masked: another hook changed it, or the client dropped the answer',
  async ($, on) => {
    const runs: any[] = []
    const files = netWorld(on, 'net-2c', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) })
    // the hook masked it, but the row holds the raw output (an answer the client dropped, another hook's output)
    await receipt(files, { id: 'tu-net-2c', session: 'net-2c', kind: 'masked', texts: [MASKED_TEXT] })
    expect(stored(await $.session.append(resultRow('tu-net-2c')))).toContain(MASKED_TEXT)
    // the masked text with the raw value appended
    await receipt(files, { id: 'tu-net-2d', session: 'net-2c', kind: 'masked', texts: [MASKED_TEXT] })
    expect(stored(await $.session.append(resultRow('tu-net-2d', MASKED_TEXT + ' TOKENWORD')))).toContain(MASKED_TEXT)
    // text blocks in another order
    await receipt(files, { id: 'tu-net-2e', session: 'net-2c', texts: ['a', 'b'] })
    const swapped = [{ type: 'text', text: 'b' }, { type: 'text', text: 'a' }]
    await $.session.append(resultRow('tu-net-2e', swapped))
    expect(asks(runs).length).toBe(3)
  })

test('a forged receipt counts as none: another key, call, session, field, an old or a used one', async ($, on) => {
  const runs: any[] = []
  const files = netWorld(on, 'net-16', ($, e) => { runs.push(e); return resultAnswer({ texts: [RAW], changed: false }) })
  const forged = [
    { key: KEY_B },                                          // without the key of the home
    { session: 'net-other' },                                // a receipt of another session
    { at: Math.floor(clock.t / 1000) - 121 },                // older than the mod takes
    { at: Math.floor(clock.t / 1000) + 121 },                // from the future
    { mac: '0'.repeat(32) },                                 // no MAC of its fields
  ]
  for (const [i, f] of forged.entries()) {
    await receipt(files, { id: `tu-net-16-${i}`, session: 'net-16', ...f })
    await $.session.append(resultRow(`tu-net-16-${i}`))
    expect(asks(runs).length).toBe(i + 1)
  }
  // a field changed after the MAC: the receipt of call 5 under the name of call 6, and a changed rest
  files.set(`${DIR}/tu-net-16-6.json`, await receiptOf({ id: 'tu-net-16-5', session: 'net-16' }))
  await $.session.append(resultRow('tu-net-16-6'))
  const r = JSON.parse(await receiptOf({ id: 'tu-net-16-7', session: 'net-16' }))
  files.set(`${DIR}/tu-net-16-7.json`, JSON.stringify({ ...r, rest: '0 whole' }))
  await $.session.append(resultRow('tu-net-16-7'))
  expect(asks(runs).length).toBe(7)
  // the control: the real receipt of a call passes, once; the same row again is checked by Python
  await receipt(files, { id: 'tu-net-16-8', session: 'net-16' })
  expect(stored(await $.session.append(resultRow('tu-net-16-8')))).toBe(RAW)
  expect(asks(runs).length).toBe(7)
  await $.session.append(resultRow('tu-net-16-8'))
  expect(asks(runs).length).toBe(8)
})

test('a used receipt stays used while it could count: 500 later receipts do not free it', async ($, on) => {
  const runs: any[] = []
  const files = netWorld(on, 'net-17', ($, e) => { runs.push(e); return resultAnswer({ texts: [RAW], changed: false }) })
  for (let i = 0; i <= 500; i++) {
    await receipt(files, { id: `tu-net-17-${i}`, session: 'net-17' })
    await $.session.append(resultRow(`tu-net-17-${i}`))
  }
  expect(asks(runs).length).toBe(0)
  await $.session.append(resultRow('tu-net-17-0'))      // the first one again
  expect(asks(runs).length).toBe(1)
})

test('an error row is always checked by Python, also with a receipt; a media block in it is withheld', async ($, on) => {
  const runs: any[] = []
  const files = netWorld(on, 'net-3', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) })
  await receipt(files, { id: 'tu-net-3', session: 'net-3' })
  // a failed command (PostToolUseFailure cannot replace its output, anthropics/claude-code#97278)
  const r = await $.session.append(resultRow('tu-net-3', RAW, 'Bash', true))
  expect(stored(r)).toContain(MASKED_TEXT)
  expect(stored(r)).not.toContain('TOKENWORD')
  const img = { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'AAAA' } }
  const r2 = await $.session.append(resultRow('tu-net-3b', [{ type: 'text', text: RAW }, img], 'Bash', true))
  expect(stored(r2)).toBe('[maisecrets: the tool call ended with an error, but maisecrets could not check the error ' +
    'text, so it is withheld. /maisecrets status shows why.]')
  expect(asks(runs).length).toBe(2)
})

test('no answer from Python withholds the result, and the row is still stored: the session goes on', async ($, on) => {
  netWorld(on, 'net-4', () => ({ value: { exitCode: 1, stderr: 'boom', stdout: '' } }))
  const r = await $.session.append(resultRow('tu-net-4', [{ type: 'text', text: RAW }]))
  expect(stored(r)).toBe(WITHHELD_TEXT)
})

test('an error result that Python could not check is withheld with a text that claims no run', async ($, on) => {
  // the call may never have run (a refusal the mod did not see): "the tool ran and finished" would be wrong
  netWorld(on, 'net-4b', () => ({ value: { exitCode: 1, stderr: 'boom', stdout: '' } }))
  const r = await $.session.append(resultRow('tu-net-4b', 'PreToolUse:Bash hook error: refused', 'Bash', true))
  expect(stored(r)).toBe('[maisecrets: the tool call ended with an error, but maisecrets could not check the error ' +
    'text, so it is withheld. /maisecrets status shows why.]')
  expect(stored(r)).not.toContain('ran and finished')
  expect(r.message.content[0].is_error).toBe(true)
})

test('an answer of the wrong length withholds the result', async ($, on) => {
  netWorld(on, 'net-5', () => resultAnswer({ texts: [MASKED_TEXT, 'more'], changed: true }))
  expect(stored(await $.session.append(resultRow('tu-net-5')))).toBe(WITHHELD_TEXT)
})

test('a withheld answer of Python (names not checked, withhold) withholds the result', async ($, on) => {
  netWorld(on, 'net-5b', () => resultAnswer({ withheld: true }))
  expect(stored(await $.session.append(resultRow('tu-net-5b')))).toBe(WITHHELD_TEXT)
})

test('one Python start per row: a failed start of a Python that exists ends the search', async ($, on) => {
  const runs: any[] = []
  netWorld(on, 'net-6', ($, e) => { runs.push(e); return { value: { exitCode: 1, stderr: '', stdout: '' } } })
  const row = resultRow('tu-net-6a')
  row.message.content.push({ type: 'tool_result', tool_use_id: 'tu-net-6b', content: RAW })
  const r = await $.session.append(row)
  expect(r.message.content.map(b => b.content)).toEqual([WITHHELD_TEXT, WITHHELD_TEXT])
  expect(asks(runs).length).toBe(1)
})

test('a Python that is not there hands on to the next one; exit 3 too; the note of Python goes with the result',
  async ($, on) => {
    const runs: any[] = []
    netWorld(on, 'net-6c', ($, e) => {
      runs.push(e)
      // the rejection Claude Code 2.1.330 gives for a missing program (measured in the harness)
      if (e.argv[0] === 'python3') return { deny: 'failed to start: ENOENT: Executable not found in $PATH' }
      if (e.argv[0] === 'py') return { value: { exitCode: 3, stderr: '', stdout: '' } }
      return resultAnswer({ texts: [MASKED_TEXT], changed: true, note: 'names: not checked' })
    }, { home: { key: null } })
    const r = await $.session.append(resultRow('tu-net-6c'))
    expect(asks(runs).map(x => x.argv[0])).toEqual(['python3', 'py', 'python'])
    expect(stored(r)).toContain('names: not checked')
    expect(stored(r)).toContain(MASKED_TEXT)
  })

test('a timeout of the first Python withholds the result and starts no second one', async ($, on) => {
  const runs: any[] = []
  netWorld(on, 'net-6d', ($, e) => { runs.push(e); return { deny: 'the command timed out' } }, { home: { key: null } })
  expect(stored(await $.session.append(resultRow('tu-net-6d')))).toBe(WITHHELD_TEXT)
  expect(asks(runs).length).toBe(1)
})

// A call never ran when a PreToolUse hook refused it: its deny, or the engine's onFailure block of a hook that cannot
// start (harness plugin_folder_moved and plugin_folder_moved_guarded, measured on 2.1.333). core's error text then
// starts with `Error: PreToolUse:<tool> hook error:`; a run that failed has `Error: Exit code N` (bash_failed_output).
// Its text must reach the model also when no Python can run. The mod reads it at tool.call, from the result of the
// call; it has no tool.check hook, which the plugin directory refuses (it can change a permission decision)
const HOOK_REFUSAL = 'Error: PreToolUse:Bash hook error: refused by a hook'
// a PreToolUse refusal as the test kit raises it: the call ends with `Error: <reason>` and never reaches tool.run
const refuse = (on, reason = 'PreToolUse:Bash hook error: refused by a hook') =>
  on('classic.PreToolUse', () => ({ deny: reason }))
// a call that a hook beneath answers: the kit raises tool.run for it, as for a call that ran
const beneath = (on, result: string) => on('tool.call', () => ({ result, isError: true }))

test('a call a PreToolUse hook refused goes on as it is, and Python is not asked', async ($, on) => {
  const runs: any[] = []
  netWorld(on, 'net-10', ($, e) => { runs.push(e); return { value: { exitCode: 1, stderr: '', stdout: '' } } })
  refuse(on)
  await $.tool.call({ tool: 'Bash', tool_use_id: 'tu-net-10', command: 'cat .env' } as any)
  const r = await $.session.append(resultRow('tu-net-10', HOOK_REFUSAL, 'Bash', true))
  expect(stored(r)).toBe(HOOK_REFUSAL)                  // also when Python cannot run (it answers nothing)
  expect(asks(runs).length).toBe(0)
})

test('a row with an image does not pass by a receipt, and a refusal passes only as an error row', async ($, on) => {
  const runs: any[] = []
  const files = netWorld(on, 'net-10d', ($, e) => { runs.push(e); return resultAnswer({ texts: [RAW], changed: false }) })
  refuse(on)
  const img = { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'AAAA' } }
  await receipt(files, { id: 'tu-net-10d', session: 'net-10d', texts: [RAW] })
  await $.session.append(resultRow('tu-net-10d', [{ type: 'text', text: RAW }, img], 'mcp__s__t'))
  expect(asks(runs).length).toBe(1)                     // the scan reads text only: the row goes to Python
  await $.tool.call({ tool: 'Bash', tool_use_id: 'tu-net-10e', command: 'x' } as any)
  await $.session.append(resultRow('tu-net-10e', RAW))  // no error row: not a refusal
  expect(asks(runs).length).toBe(2)
})

test('a refusal passes once and only in the session of its call', async ($, on) => {
  const runs: any[] = []
  let session = 'net-10b'
  netWorld(on, () => session, ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) })
  refuse(on)
  await $.tool.call({ tool: 'Bash', tool_use_id: 'tu-net-10b', command: 'cat .env' } as any)
  session = 'net-10c'                                   // the same call id in another session ran: it is masked
  expect(stored(await $.session.append(resultRow('tu-net-10b', RAW, 'Bash', true)))).toContain(MASKED_TEXT)
  session = 'net-10b'
  expect(stored(await $.session.append(resultRow('tu-net-10b', 'refused', 'Bash', true)))).toBe('refused')
  expect(stored(await $.session.append(resultRow('tu-net-10b', RAW, 'Bash', true)))).toContain(MASKED_TEXT)  // once
  expect(asks(runs).length).toBe(2)
})

test('a call that ran and failed is masked, also when the hook beneath crashed', async ($, on) => {
  const runs: any[] = []
  netWorld(on, 'net-20', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) })
  beneath(on, `Error: Exit code 3\n${RAW}`)
  await $.tool.call({ tool: 'Bash', tool_use_id: 'tu-net-20', command: 'cat .env; false' } as any)
  expect(stored(await $.session.append(resultRow('tu-net-20', RAW, 'Bash', true)))).toContain(MASKED_TEXT)
  expect(asks(runs).length).toBe(1)
})

test('no refusal: a call that reached tool.run, whatever its error text; its error row goes to Python', async ($, on) => {
  const runs: any[] = []
  netWorld(on, 'net-22', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) })
  // the tool ran (the kit raises tool.run for a call a hook beneath answers), and its error has the refusal form
  beneath(on, HOOK_REFUSAL)
  await $.tool.call({ tool: 'Bash', tool_use_id: 'tu-net-22', command: 'x' } as any)
  expect(stored(await $.session.append(resultRow('tu-net-22', RAW, 'Bash', true)))).toContain(MASKED_TEXT)
  expect(asks(runs).length).toBe(1)
})

// the refusal form counts only for a built-in tool, with the tool's own name, at the start of the text
async function noRefusal($, on, tool: string, reason: string) {
  const runs: any[] = []
  netWorld(on, 'net-21', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) })
  refuse(on, reason)
  await $.tool.call({ tool, tool_use_id: 'tu-net-21', command: 'x' } as any)
  expect(stored(await $.session.append(resultRow('tu-net-21', RAW, tool, true)))).toContain(MASKED_TEXT)
  expect(asks(runs).length).toBe(1)
}
test('no refusal: an MCP tool, whose server writes its own error text; its error row goes to Python', async ($, on) => {
  await noRefusal($, on, 'mcp__s__t', 'PreToolUse:mcp__s__t hook error: x')
})
test('no refusal: the name of another tool; its error row goes to Python', async ($, on) => {
  await noRefusal($, on, 'Bash', 'PreToolUse:Read hook error: x')
})
test('no refusal: the form inside the text, not at its start; its error row goes to Python', async ($, on) => {
  await noRefusal($, on, 'Bash', 'Exit code 1\nPreToolUse:Bash hook error: x')
})

test('a placeholder in the result stays: the texts go to Python and back in order, media blocks stay', async ($, on) => {
  const img = { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'AAAA' } }
  const kept = `a ${ph('SECRET' + '_c1')}`
  netWorld(on, 'net-9', () => resultAnswer({ texts: [kept, MASKED_TEXT], changed: true }))
  const r = await $.session.append(resultRow('tu-net-9', [{ type: 'text', text: kept }, img, { type: 'text', text: RAW }],
    'Read'))
  const c = stored(r)
  expect(c.map(b => b.type)).toEqual(['text', 'text', 'image', 'text'])
  expect(c[1].text).toBe(kept)
  expect(c[3].text).toBe(MASKED_TEXT)
})

test('the key is asked for once per mod process, and a key the home made anew is asked for again', async ($, on) => {
  const runs: any[] = []
  const keyAsks: any[] = []
  const home: any = { key: KEY_A }
  const files = netWorld(on, 'net-18', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) },
    { home, keyAsks })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('command.register', () => ({ value: undefined }))
  // a session start drops the key the mod held (from an earlier test too) and asks for a new one
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true } as any)
  expect(keyAsks).toEqual(['new'])
  await receipt(files, { id: 'tu-net-18-1', session: 'net-18' })
  await receipt(files, { id: 'tu-net-18-2', session: 'net-18' })
  expect(stored(await $.session.append(resultRow('tu-net-18-1')))).toBe(RAW)
  expect(stored(await $.session.append(resultRow('tu-net-18-2')))).toBe(RAW)
  expect(keyAsks).toEqual(['new'])                      // the receipts of the session use the key it got
  // the home's key is made anew (a damaged file): the hook signs with the new key, the mod still holds the old one
  home.key = KEY_B
  await receipt(files, { id: 'tu-net-18-3', session: 'net-18', key: KEY_B })
  expect(stored(await $.session.append(resultRow('tu-net-18-3')))).toContain(MASKED_TEXT)   // the stale key: masked
  await receipt(files, { id: 'tu-net-18-4', session: 'net-18', key: KEY_B })
  expect(stored(await $.session.append(resultRow('tu-net-18-4')))).toBe(RAW)               // asked again: it passes
  expect(keyAsks).toEqual(['new', true])
  expect(asks(runs).length).toBe(1)
  home.key = KEY_A
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true } as any)   // for the next tests
  expect(keyAsks).toEqual(['new', true, 'new'])
})

test('no key from Python: every result goes to the second net, and the key is asked for again', async ($, on) => {
  const runs: any[] = []
  const keyAsks: any[] = []
  const home: any = { key: null }
  const files = netWorld(on, 'net-19', ($, e) => { runs.push(e); return resultAnswer({ texts: [MASKED_TEXT], changed: true }) },
    { home, keyAsks })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('command.register', () => ({ value: undefined }))
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true } as any)
  await receipt(files, { id: 'tu-net-19-0', session: 'net-19' })
  await $.session.append(resultRow('tu-net-19-0'))      // the start's own ask gave no key: this row asks no more
  const n = keyAsks.length
  await receipt(files, { id: 'tu-net-19-1', session: 'net-19' })
  expect(stored(await $.session.append(resultRow('tu-net-19-1')))).toContain(MASKED_TEXT)
  await receipt(files, { id: 'tu-net-19-2', session: 'net-19' })
  await $.session.append(resultRow('tu-net-19-2'))
  expect(keyAsks.length).toBe(n + 2)                    // each receipt asks again while no key came
  home.key = KEY_A                                      // Python answers again
  await receipt(files, { id: 'tu-net-19-3', session: 'net-19' })
  expect(stored(await $.session.append(resultRow('tu-net-19-3')))).toBe(RAW)
})

test('the mod registers no hook that an organization passes over (#112)', async ($, on) => {
  // what the client would raise on such an event never reaches the mod: a classic hook, a compaction, a context row
  netWorld(on, 'net-org', () => resultAnswer({ texts: ['x'], changed: false }))
  const text = 'PostToolUse:Bash hook additional context: a note'
  const r = await $.session.append({ message: { type: 'attachment', name: 'hook_additional_context',
                                                content: [{ type: 'text', text }] },
                                     door: 'hook-context', origin: { kind: 'engine' }, uuid: 'row-ctx-org' })
  expect(r.message.content[0].text).toBe(text)
})

// ---- the hooks watch: it starts from prompt.submit when a person's prompt goes on to the model

const watchPrompt = ($, text = 'hello') => $.prompt.submit({ text, wait: false, origin: { kind: 'composer' } })
const promptAnswer = (o: any = {}) => ({ value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-prompt', ...o }) } })

test('the watch: no prompt-hook row after a prompt shows one line, once per session', async ($, on) => {
  const logs: string[] = []
  const asked: any[] = []
  netWorld(on, 'watch-1', ($, e) => {
    if (e.argv[2] === 'mod-settings') { asked.push(JSON.parse(e.init.stdin)); return watchAnswer({ ran: false }) }
    return promptAnswer()
  }, { logs })
  await watchPrompt($)
  expect(await until(() => logs.some(l => l.includes('hooks did not run')))).toBe(true)
  expect(logs.filter(l => l.includes('hooks did not run'))).toEqual([HOOKS_TEXT])
  expect(asked[0]).toEqual({ action: 'hooks_ran', session_id: 'watch-1', since: clock.t / 1000 })
  await watchPrompt($, 'again')
  await new Promise(resolve => setTimeout(resolve, 50))
  expect(logs.filter(l => l.includes('hooks did not run')).length).toBe(1)
})

test('the watch says nothing when the hook ran, when Python gives no answer, or in Cowork', async ($, on) => {
  const logs: string[] = []
  let answer: any = { ran: true }
  let session = 'watch-2'
  const asked: any[] = []
  netWorld(on, () => session, ($, e) => {
    if (e.argv[2] !== 'mod-settings') return promptAnswer()
    // a failed ask tries the next Python too: each session is counted once
    const id = JSON.parse(e.init.stdin).session_id
    if (!asked.includes(id)) asked.push(id)
    return answer === null ? { value: { exitCode: 1, stderr: '', stdout: '' } } : watchAnswer(answer)
  }, { logs })
  await watchPrompt($)
  expect(await until(() => asked.length === 1)).toBe(true)
  answer = null
  session = 'watch-3'
  await watchPrompt($)
  expect(await until(() => asked.length === 2)).toBe(true)
  answer = { ran: null }                      // Cowork (status_verdict.hooks_watch)
  session = 'watch-4'
  await watchPrompt($)
  expect(await until(() => asked.length === 3)).toBe(true)
  session = 'watch-2'
  await watchPrompt($, 'again')               // known to run: not asked again
  await new Promise(resolve => setTimeout(resolve, 100))
  expect(asked).toEqual(['watch-2', 'watch-3', 'watch-4'])
  expect(logs.filter(l => l.includes('hooks did not run'))).toEqual([])
})

test('the watch tells nothing when the row of a slow prompt hook came before the second ask', async ($, on) => {
  const logs: string[] = []
  const asked: any[] = []
  netWorld(on, 'watch-6', ($, e) => {
    if (e.argv[2] !== 'mod-settings') return promptAnswer()
    asked.push(1)
    return watchAnswer({ ran: asked.length > 1 })        // no row at 1.5 s, the row at the second ask
  }, { logs })
  await watchPrompt($)
  expect(await until(() => asked.length === 2)).toBe(true)
  await new Promise(resolve => setTimeout(resolve, 50))
  expect(logs.filter(l => l.includes('hooks did not run'))).toEqual([])
})

test('the watch does not look at a prompt the mod dropped or a slash line', async ($, on) => {
  const runs: any[] = []
  netWorld(on, 'watch-5', ($, e) => {
    runs.push(e)
    return e.argv[2] === 'mod-prompt' ? promptAnswer({ drop: 'maisecrets dropped it' }) : watchAnswer({ ran: false })
  })
  await watchPrompt($)
  await $.prompt.submit({ text: '/compact', wait: false, origin: { kind: 'composer' } })
  await new Promise(resolve => setTimeout(resolve, 100))
  expect(runs.filter(x => x.argv[2] === 'mod-settings').length).toBe(0)
})

// ---- the band (#105, B11): the name check of a tool result of this turn left a rest

const BAND = { plugin: 'maisecrets', component: 'AbovePrompt', surface: 'terminal',
  props: { hasSurvey: false, isCollapsed: false, isWorking: false, maxRows: 10, bodyColumns: 160,
           scroll: { offset: 0, bodyRows: 9 }, view: {} } }
const bandText = async ($) => {
  const ui = await $.ui.mount(BAND as any)
  const t = await ui.find({ type: 'Text', text: /^maisecrets: (a result|\d+ results) of this turn/ })
  await ui.unmount()
  return t?.text
}
const ONE = 'maisecrets: a result of this turn '
// the band lives as long as the mod process: each test starts a new turn with a prompt of the person
function bandWorld(on, session, run, opts: any = {}) {
  return netWorld(on, session, ($, e) => (e.argv[2] === 'mod-prompt' ? promptAnswer() : run($, e)), opts)
}
const newTurn = ($, kind = 'composer') => $.prompt.submit({ text: 'the next question', wait: false, origin: { kind } })

test("a rest shows the share above the prompt; a later result without a rest keeps the line; only the person's next prompt takes it away",
  async ($, on) => {
  const files = bandWorld(on, 'band-1', () => resultAnswer({ texts: ['x'], changed: false }))
  await newTurn($)
  expect(await bandText($)).toBeUndefined()
  await receipt(files, { id: 'tu-band-1', session: 'band-1', rest: '70 rules' })
  await $.session.append(resultRow('tu-band-1'))
  const line = ONE + 'was checked for names in part (70 %); the rest went to the AI with the rules only'
  expect(await bandText($)).toBe(line)
  await receipt(files, { id: 'tu-band-2', session: 'band-1' })
  await $.session.append(resultRow('tu-band-2'))
  expect(await bandText($)).toBe(line)
  await newTurn($, 'task-notification')                       // no prompt of the person: the same turn
  expect(await bandText($)).toBe(line)
  await newTurn($)
  expect(await bandText($)).toBeUndefined()
})

test('parallel results by receipt: the band names the worst rest of the turn, no count (#132)', async ($, on) => {
  const files = bandWorld(on, 'band-2', () => resultAnswer({ texts: ['x'], changed: false }))
  await newTurn($)
  const rests = { 'tu-band-3': '70 rules', 'tu-band-4': '40 cut', 'tu-band-5': '' }
  for (const [id, rest] of Object.entries(rests)) {
    await receipt(files, { id, session: 'band-2', rest })
    await $.session.append(resultRow(id))
  }
  expect(await bandText($)).toBe(ONE +
    'was checked for names in part (40 %); the rest was withheld from the AI')
  await receipt(files, { id: 'tu-band-6', session: 'band-2', rest: '40 whole' })   // the same share: whole is worse
  await $.session.append(resultRow('tu-band-6'))
  expect(await bandText($)).toBe(ONE +
    'was checked for names in part (40 %); the whole result was withheld from the AI')
})

test('the second net: a rest, then a clean result and a subagent\'s clean result in the same turn keep the band',
  async ($, on) => {
    let rest: any = { share: 25, mode: 'cut' }
    bandWorld(on, 'band-3', () => resultAnswer({ texts: [RAW], changed: false, ...(rest ? { rest } : {}) }))
    await newTurn($)
    await $.session.append(resultRow('tu-band-7'))
    const line = ONE + 'was checked for names in part (25 %); the rest was withheld from the AI'
    expect(await bandText($)).toBe(line)
    rest = undefined
    expect(stored(await $.session.append(resultRow('tu-band-8')))).toBe(RAW)   // Python answered, with no rest
    expect(await bandText($)).toBe(line)
    expect(stored(await $.session.append({ ...resultRow('tu-band-9'), agentId: 'agent-band' }))).toBe(RAW)
    expect(await bandText($)).toBe(line)
  })

test('a result withheld by Python counts as not checked and withheld', async ($, on) => {
  bandWorld(on, 'band-4', () => resultAnswer({ withheld: true, rest: { share: 0, mode: 'whole' } }))
  await newTurn($)
  expect(stored(await $.session.append(resultRow('tu-band-10')))).toBe(WITHHELD_TEXT)
  expect(await bandText($)).toBe(ONE + 'was not checked for names; it was withheld from the AI')
})

test('a result too long for one request, and one the service did not answer for: rules only, the latter is worse',
  async ($, on) => {
    const files = bandWorld(on, 'band-5', () => resultAnswer({ texts: ['x'], changed: false }))
    await newTurn($)
    await receipt(files, { id: 'tu-band-11', session: 'band-5', rest: '0 long' })
    await $.session.append(resultRow('tu-band-11'))
    expect(await bandText($)).toBe(ONE + 'was not checked for names (too long for one request to the name service); ' +
      'it went to the AI with the rules only')
    await receipt(files, { id: 'tu-band-12', session: 'band-5', rest: '0 rules' })
    await $.session.append(resultRow('tu-band-12'))
    expect(await bandText($)).toBe(ONE +
      'was not checked for names (the name service did not answer); it went to the AI with the rules only')
  })

test('#176: the band names the reason of a result the service did not answer; another word keeps the old text',
  async ($, on) => {
    let rest: any = { share: 0, mode: 'rules', why: 'busy' }
    const files = bandWorld(on, 'band-176', () => resultAnswer({ texts: ['x'], changed: false, rest }))
    await newTurn($)
    await receipt(files, { id: 'tu-176-1', session: 'band-176', rest: '0 rules why:timeout' })
    await $.session.append(resultRow('tu-176-1'))
    expect(await bandText($)).toBe(ONE +
      'was not checked for names (the name service did not answer in time); it went to the AI with the rules only')
    await newTurn($)
    await $.session.append(resultRow('tu-176-2'))          // the second net's answer, as JSON
    expect(await bandText($)).toBe(ONE +
      'was not checked for names (the name service was busy); it went to the AI with the rules only')
    for (const why of ['constructor', 'not_a_reason', 'Timeout!']) {
      await newTurn($)
      rest = { share: 0, mode: 'rules', why }
      await $.session.append(resultRow(`tu-176-${why}`))
      expect(await bandText($)).toBe(NOT_ASKED_176)
    }
  })

const NOT_ASKED_176 = ONE +
  'was not checked for names (the name service did not answer); it went to the AI with the rules only'

test('a rest that is no share and mode of its form shows nothing', async ($, on) => {
  const files = bandWorld(on, 'band-6', () => resultAnswer({ texts: [RAW], changed: false, rest: { share: 100, mode: 'rules' } }))
  await newTurn($)
  await receipt(files, { id: 'tu-band-13', session: 'band-6', rest: '70 everything' })
  expect(stored(await $.session.append(resultRow('tu-band-13')))).toBe(RAW)
  expect(await bandText($)).toBeUndefined()
  await $.session.append(resultRow('tu-band-14'))       // Python's rest of the wrong form is none
  expect(await bandText($)).toBeUndefined()
})

// ---- #132: the name service cannot be asked: one state line with the reason and the step, not a band per turn

const stateText = async ($) => {
  const ui = await $.ui.mount(BAND as any)
  const t = await ui.find({ type: 'Text', text: /^maisecrets: names / })
  await ui.unmount()
  return t?.text
}
// the state line is asked of Python in the background: a short wait for its answer
const settle = () => new Promise(resolve => setTimeout(resolve, 50))
const DOWN = 'maisecrets: names are not checked since 07:42 (secrets still are): the name service does not answer → ' +
  '/maisecrets ner'
const UP = 'maisecrets: names are checked again'
const NOT_ASKED = ONE + 'was not checked for names (the name service did not answer); it went to the AI with the rules only'
const downOf = (cause) => `maisecrets: names are not checked (secrets still are): ${cause}`
// Python's answer to names_state (asked: the questions; line: null gives no answer); result: the second net's answer
function stateWorld(on, session, asked: any[], line: any = (q) => (q.cause === 'no_answer' ? DOWN : downOf(q.cause)),
                    result: any = () => ({ texts: ['x'], changed: false })) {
  on('turn.complete', ($, e) => ({ text: e.answer }))
  return bandWorld(on, session, async ($, e) => {
    if (e.argv[2] === 'mod-settings') {
      const q = JSON.parse(e.init.stdin)
      if (q.action !== 'names_state') return watchAnswer({})
      asked.push(q)
      const l = await line(q)
      return l === null ? { value: { exitCode: 1, stderr: '', stdout: '' } } : watchAnswer({ line: l })
    }
    return resultAnswer(result())
  })
}
async function rowWith(files, $, session, id, rest) {
  await receipt(files, { id, session, rest })
  await $.session.append(resultRow(id))
  await settle()
}
// the end of the main turn, then the person's next prompt
const endTurn = ($) => $.turn.complete({ answer: 'done', reason: 'answer' } as any)
const nextTurn = async ($) => { await endTurn($); await newTurn($) }

test('the name service down: one state line with the reason and the step, no band, and no new line while the state holds (#132)',
  async ($, on) => {
    const asked: any[] = []
    const files = stateWorld(on, 'state-1', asked)
    await newTurn($)
    await rowWith(files, $, 'state-1', 'tu-st-1', '0 rules no_answer')
    expect(await stateText($)).toBe(DOWN)
    expect(await bandText($)).toBeUndefined()
    expect(asked).toEqual([{ action: 'names_state', cause: 'no_answer' }])
    await rowWith(files, $, 'state-1', 'tu-st-2', '0 whole no_answer')
    expect(asked.length).toBe(1)
    expect(await bandText($)).toBeUndefined()
    await nextTurn($)
    expect(await stateText($)).toBeUndefined()
    await rowWith(files, $, 'state-1', 'tu-st-3', '0 rules no_answer')
    expect(await stateText($)).toBeUndefined()
    expect(await bandText($)).toBeUndefined()
    expect(asked.length).toBe(1)
  })

test('a prompt before the end of the turn keeps the state line for the next turn (#132)', async ($, on) => {
  const files = stateWorld(on, 'state-8', [])
  await newTurn($)
  await rowWith(files, $, 'state-8', 'tu-st-18', '0 rules no_answer')
  await newTurn($)                                  // typed while the turn ran: the line was not seen yet
  expect(await stateText($)).toBe(DOWN)
  await $.turn.complete({ answer: 'done', reason: 'answer', agentId: 'agent-st' } as any)   // a subagent's end
  await newTurn($)
  expect(await stateText($)).toBe(DOWN)
  await nextTurn($)
  expect(await stateText($)).toBeUndefined()
})

test('a new cause and the names checked again are each said once (#132)', async ($, on) => {
  const asked: any[] = []
  const files = stateWorld(on, 'state-2', asked)
  await newTurn($)
  await rowWith(files, $, 'state-2', 'tu-st-4', '0 rules no_answer')
  expect(await stateText($)).toBe(DOWN)
  await nextTurn($)
  await rowWith(files, $, 'state-2', 'tu-st-5', '0 rules login_ended')
  expect(await stateText($)).toBe(downOf('login_ended'))
  await nextTurn($)
  await rowWith(files, $, 'state-2', 'tu-st-6', 'ok')
  expect(await stateText($)).toBe(UP)
  expect(await bandText($)).toBeUndefined()
  await nextTurn($)
  await rowWith(files, $, 'state-2', 'tu-st-7', 'ok')
  expect(await stateText($)).toBeUndefined()
  await nextTurn($)
  await rowWith(files, $, 'state-2', 'tu-st-8', '0 rules no_answer')
  expect(await stateText($)).toBe(DOWN)
  expect(asked.map(q => q.cause)).toEqual(['no_answer', 'login_ended', 'no_answer'])
})

test('a partial check while the service works keeps the band and ends the down state (#132)', async ($, on) => {
  const files = stateWorld(on, 'state-3', [])
  await newTurn($)
  await rowWith(files, $, 'state-3', 'tu-st-9', '0 rules no_answer')
  await nextTurn($)
  await rowWith(files, $, 'state-3', 'tu-st-10', '70 rules')
  expect(await bandText($)).toBe(ONE + 'was checked for names in part (70 %); the rest went to the AI with the rules only')
  expect(await stateText($)).toBe(UP)
})

test('the source answers again in the turn of a result it could not check: that result goes into the band (#132)',
  async ($, on) => {
    const files = stateWorld(on, 'state-9', [])
    await newTurn($)
    await rowWith(files, $, 'state-9', 'tu-st-19', '0 rules no_answer')
    await rowWith(files, $, 'state-9', 'tu-st-20', 'ok')
    expect(await bandText($)).toBe(NOT_ASKED)
    expect(await stateText($)).toBe(UP)
  })

test('checked again before Python worded the down line: no line of either, the band names the result (#132)',
  async ($, on) => {
    let release: any = null
    const late = new Promise(resolve => { release = resolve })
    const files = stateWorld(on, 'state-6', [], async () => { await late; return DOWN })
    await newTurn($)
    await rowWith(files, $, 'state-6', 'tu-st-15', '0 rules no_answer')
    expect(await stateText($)).toBeUndefined()
    await rowWith(files, $, 'state-6', 'tu-st-16', 'ok')
    expect(await stateText($)).toBeUndefined()
    expect(await bandText($)).toBe(NOT_ASKED)
    release(null)
    await settle()
    expect(await stateText($)).toBeUndefined()
  })

test('a new cause still being worded, then checked again: the person who saw the first line hears it (#132)',
  async ($, on) => {
    let hold = false
    let release: any = null
    const late = new Promise(resolve => { release = resolve })
    const files = stateWorld(on, 'state-10', [], async (q) => { if (hold) await late; return downOf(q.cause) })
    await newTurn($)
    await rowWith(files, $, 'state-10', 'tu-st-21', '0 rules no_answer')
    expect(await stateText($)).toBe(downOf('no_answer'))
    await nextTurn($)
    hold = true
    await rowWith(files, $, 'state-10', 'tu-st-22', '0 rules login_ended')
    await rowWith(files, $, 'state-10', 'tu-st-23', 'ok')
    expect(await stateText($)).toBe(UP)
    release(null)
  })

test('the state line wraps, so its step at the end is never cut; the band is cut at the end (#132)', async ($, on) => {
  const files = stateWorld(on, 'state-11', [])
  await newTurn($)
  await rowWith(files, $, 'state-11', 'tu-st-24', '0 rules no_answer')
  await rowWith(files, $, 'state-11', 'tu-st-25', '70 rules')
  const ui = await $.ui.mount(BAND as any)
  const state = await ui.find({ type: 'Text', text: /^maisecrets: names / })
  const line = await ui.find({ type: 'Text', text: /^maisecrets: a result of this turn/ })
  await ui.unmount()
  expect(state?.props?.wrap).toBe('wrap')
  expect(line?.props?.wrap).toBe('truncate-end')
})

test('the second net\'s answer carries the cause and the checked mark too (#132)', async ($, on) => {
  const asked: any[] = []
  let a: any = { texts: [RAW], changed: false, rest: { share: 0, mode: 'rules', cause: 'local_down' } }
  stateWorld(on, 'state-4', asked, undefined, () => a)
  await newTurn($)
  expect(stored(await $.session.append(resultRow('tu-st-11')))).toBe(RAW)
  await settle()
  expect(await stateText($)).toBe(downOf('local_down'))
  expect(await bandText($)).toBeUndefined()
  a = { texts: [RAW], changed: false, checked: true }
  await nextTurn($)
  await $.session.append(resultRow('tu-st-12'))
  await settle()
  expect(await stateText($)).toBe(UP)
})

test('without an answer of Python the state line names the step of /maisecrets ner (#132)', async ($, on) => {
  const files = stateWorld(on, 'state-5', [], () => null)
  await newTurn($)
  await rowWith(files, $, 'state-5', 'tu-st-14', '0 rules no_answer')
  expect(await stateText($)).toBe('maisecrets: names are not checked (secrets still are) → /maisecrets ner')
})

test('a cause of another form is dropped: the result keeps its band and no state is asked (#132)', async ($, on) => {
  const asked: any[] = []
  const files = stateWorld(on, 'state-7', asked, undefined, () => ({ texts: [RAW], changed: false,
                                                                     rest: { share: 0, mode: 'rules', cause: 'No Answer!' } }))
  await newTurn($)
  await rowWith(files, $, 'state-7', 'tu-st-13', '0 rules no-answer!')
  expect(await bandText($)).toBe(NOT_ASKED)
  await nextTurn($)
  expect(stored(await $.session.append(resultRow('tu-st-17')))).toBe(RAW)
  await settle()
  expect(await bandText($)).toBe(NOT_ASKED)
  expect(await stateText($)).toBeUndefined()
  expect(asked.length).toBe(0)
})
