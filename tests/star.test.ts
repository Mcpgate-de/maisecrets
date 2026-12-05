// The line to star maisecrets (claude-mod/maisecrets-mod.mjs, maisecrets/star.py, #163), run by `claude plugin test`
// with $.process.run stubbed: dispatch.py mod-values answers whether the line may show, mod-star answers the click.
// Synthetic values only; the placeholders are built from their parts (see show-values.test.ts).
import { expect, mock, test } from 'claude-code/testing'

const P = (k: string) => '⟦' + k + '⟧'
const STORE: Record<string, string> = { EMAIL_c2: 'max@example.com', EMAIL_c3: 'eva@example.com' }
const TEXT = `Mail ${P('EMAIL_c2')}.`
const FULL = { columns: 120, rows: 40, isFullscreen: true }
const STAR = 'Star on GitHub'

// the Markdown node of the line and the answer's own node
const nodes = async (ui) => (await ui.findAll({ type: 'Markdown' })) as any[]
const starNode = async (ui) => (await nodes(ui)).find(n => String(n.props.text).includes(STAR))
const starLink = (n: any) => (n?.props.pressableLinks as string[] ?? []).find(l => l.endsWith('/star'))
const starRuns = (runs: string[][]) => runs.filter(a => a.includes('mod-star'))

function world(on, opts: { star?: boolean, ready?: boolean, runs?: string[][], toasts?: string[],
  starAnswer?: object | null, ids?: { id: string }, starExits?: number[] } = {}) {
  const clock = mock.clock(on, { now: 1_000_000 })
  mock.store(on)
  on('session.id', () => ({ value: opts.ids?.id ?? 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('ui.log', () => ({ value: undefined }))
  on('ui.toast', ($, e) => { opts.toasts?.push(e.text ?? e.message ?? String(e)); return { value: undefined } })
  on('process.run', ($, e) => {
    opts.runs?.push([...e.argv])
    if (e.argv.includes('mod-star') && opts.starExits?.length) {
      const code = opts.starExits.shift()!
      if (code !== 0) return { value: { exitCode: code, stdout: '', stderr: '' } }
    }
    if (e.argv.includes('mod-star')) {
      const a = opts.starAnswer === undefined ? { maisecrets: 'mod-star', how: 'starred', text: 'Thank you.' }
        : opts.starAnswer
      return { value: { exitCode: a ? 0 : 1, stderr: '', stdout: a ? JSON.stringify(a) : '' } }
    }
    if (!e.argv.includes('mod-values')) return { value: { exitCode: 1, stdout: '', stderr: '' } }
    const q = JSON.parse(e.init.stdin)
    const values = Object.fromEntries(q.keys.filter(k => STORE[k]).map(k => [k, STORE[k]]))
    const star = opts.star ?? true
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-values', mode: 'always',
      links: true, values, star, star_ready: opts.ready ?? star }) } }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('ui.render', ($, e) => {
    const { Markdown } = $.ui.resolve(e)
    return (globalThis as any).h(Markdown, { key: 'engine', text: e.props.text ?? '' })
  })
  return clock
}

async function answer($, clock, requestId: string, text = TEXT) {
  const ui = await $.ui.mount({ plugin: 'maisecrets', surface: 'terminal', component: 'AssistantMessage',
    props: { text, isFirstOfReply: true }, viewport: FULL, requestId })
  await clock.advance(10)
  return ui
}

const start = ($) => $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true })
const shownLock = async (ui) => (await nodes(ui)).some(n => String(n.props.text).includes('max@example.com \u{1F512}'))

test('the line stands under the first answer with a lock, in its own node, as a link of this process', async ($, on) => {
  const clock = world(on)
  await start($)
  const first = await answer($, clock, 'r1')
  expect(await shownLock(first)).toBe(true)                               // the premise: a lock is drawn
  const line = await starNode(first)
  expect(line?.props.text).toContain('kept from Claude by maisecrets')
  expect(starLink(line)).toContain('https://mcpgate.de/maisecrets/v#')
  // the answer's own node does not hold the line: an open code fence there cannot take it in
  expect((await nodes(first)).filter(n => String(n.props.text).includes(STAR))).toHaveLength(1)
  const second = await answer($, clock, 'r2')
  expect(await shownLock(second)).toBe(true)
  expect(await starNode(second)).toBeUndefined()                           // a second answer gets no line
  await first.unmount(); await second.unmount()
})

test('an answer whose placeholder shows no lock (inside a code fence) does not take the line', async ($, on) => {
  const clock = world(on)
  await start($)
  const fenced = await answer($, clock, 'r1', '```\n' + TEXT + '\n```')
  expect(await starNode(fenced)).toBeUndefined()
  const plain = await answer($, clock, 'r2')
  expect(await starNode(plain)).toBeTruthy()
  await fenced.unmount(); await plain.unmount()
})

test('no line when Python says no (setting off, or a star given)', async ($, on) => {
  const clock = world(on, { star: false, ready: false })
  await start($)
  const a = await answer($, clock, 'r1')
  expect(await shownLock(a)).toBe(true)
  expect(await starNode(a)).toBeUndefined()
  await a.unmount()
})

test('a click runs mod-star once, and the line goes for every later answer', async ($, on) => {
  const runs: string[][] = []
  const toasts: string[] = []
  const clock = world(on, { runs, toasts })
  await start($)
  const a = await answer($, clock, 'r1')
  expect(starRuns(runs)).toEqual([])                                     // nothing before a click
  const line = await starNode(a)
  await a.press({ key: line.key, link: { href: starLink(line) } as any })
  await clock.advance(10)
  expect(starRuns(runs)).toHaveLength(1)
  expect(starRuns(runs)[0].slice(-2)).toEqual(['hooks/dispatch.py', 'mod-star'])
  expect(toasts.join(' ')).toContain('Thank you.')
  expect(await starNode(a)).toBeUndefined()            // the line is gone: there is nothing to click again
  const b = await answer($, clock, 'r2')
  expect(await starNode(b)).toBeUndefined()            // and no later answer gets it
  expect(starRuns(runs)).toHaveLength(1)
  await a.unmount(); await b.unmount()
})

test('a link without the nonce of this process does nothing, a real one works', async ($, on) => {
  const runs: string[][] = []
  const clock = world(on, { runs })
  await start($)
  const a = await answer($, clock, 'r1')
  const line = await starNode(a)
  await a.press({ key: line.key, link: { href: 'https://mcpgate.de/maisecrets/v#0/star' } as any })
  await clock.advance(10)
  expect(starRuns(runs)).toEqual([])
  await a.press({ key: line.key, link: { href: starLink(line) } as any })     // the control: the action is on
  await clock.advance(10)
  expect(starRuns(runs)).toHaveLength(1)
  await a.unmount()
})

test('a failed star keeps the line and says why', async ($, on) => {
  const toasts: string[] = []
  const clock = world(on, { toasts, starAnswer: { maisecrets: 'mod-star', how: 'failed', text: 'Could not star it.' } })
  await start($)
  const a = await answer($, clock, 'r1')
  const line = await starNode(a)
  await a.press({ key: line.key, link: { href: starLink(line) } as any })
  await clock.advance(10)
  expect(toasts.join(' ')).toContain('Could not star it.')
  expect(await starNode(a)).toBeTruthy()
  await a.unmount()
})

test('a new session may show the line again under its first answer', async ($, on) => {
  const ids = { id: 'sess-1' }
  const clock = world(on, { ids })
  await start($)
  const a = await answer($, clock, 'r1')
  expect(await starNode(a)).toBeTruthy()
  ids.id = 'sess-2'
  // the new session's first ask (a key not drawn before) finds the new id, and the line is free again
  const b = await answer($, clock, 'r9', `Mail ${P('EMAIL_c3')}.`)
  await clock.advance(10)
  const again = await answer($, clock, 'r10', `Mail ${P('EMAIL_c3')}.`)
  expect(await starNode(b) ?? await starNode(again)).toBeTruthy()
  await a.unmount(); await b.unmount(); await again.unmount()
})

test('the line is its own node: the answer node does not hold it, and the line node holds no answer text', async ($, on) => {
  const clock = world(on)
  await start($)
  const a = await answer($, clock, 'r1')
  const line = await starNode(a)
  expect(String(line?.props.text)).not.toContain('max@example.com')
  const answerNode = (await nodes(a)).find(n => String(n.props.text).includes('max@example.com'))
  expect(String(answerNode?.props.text)).not.toContain(STAR)
  await a.unmount()
})

test('a lock the model typed itself does not take the line; the drawing must add one', async ($, on) => {
  const clock = world(on)
  await start($)
  const typed = await answer($, clock, 'r1', 'Your data is safe \u{1F512}\n```\n' + TEXT + '\n```')
  expect(await starNode(typed)).toBeUndefined()
  await typed.unmount()
})

test('an answer off the screen does not take the line; the next one on the screen does', async ($, on) => {
  const clock = world(on)
  await start($)
  // an answer that fetches the value but shows no lock (in a code fence)
  const fenced = await answer($, clock, 'r1', '```\n' + TEXT + '\n```')
  expect(await starNode(fenced)).toBeUndefined()
  const off = await $.ui.mount({ plugin: 'maisecrets', surface: 'terminal', component: 'AssistantMessage',
    props: { text: TEXT, isFirstOfReply: true, onScreen: null }, viewport: FULL, requestId: 'r2' })
  await clock.advance(10)
  expect(await shownLock(off)).toBe(true)            // the premise: it draws the lock from the cache
  expect(await starNode(off)).toBeUndefined()
  const shown = await answer($, clock, 'r3')
  expect(await starNode(shown)).toBeTruthy()
  await fenced.unmount(); await off.unmount(); await shown.unmount()
})

for (const [exits, expected, what] of [[[1], 1, 'a Python that ran and failed is not followed by another'],
  [[9009], 2, 'a Python that is missing (exit 9009) is followed by the next']] as const) {
  test(what, async ($, on) => {
    const runs: string[][] = []
    const clock = world(on, { runs, starExits: [...exits] })
    await start($)
    const a = await answer($, clock, 'r1')
    const line = await starNode(a)
    await a.press({ key: line.key, link: { href: starLink(line) } as any })
    await clock.advance(10)
    expect(starRuns(runs)).toHaveLength(expected)
    await a.unmount()
  })
}
