// The line to star maisecrets (claude-mod/maisecrets-mod.mjs, maisecrets/star.py, #163), run by `claude plugin test`
// with $.process.run stubbed: dispatch.py mod-values answers whether the line may show, mod-star answers the click.
// Synthetic values only; the placeholders are built from their parts (see show-values.test.ts).
import { expect, mock, test } from 'claude-code/testing'

const P = (k: string) => '⟦' + k + '⟧'
const STORE: Record<string, string> = { EMAIL_c2: 'max@example.com' }
const TEXT = `Mail ${P('EMAIL_c2')}.`
const FULL = { columns: 120, rows: 40, isFullscreen: true }
const STAR = 'Star on GitHub'

const link = (md: any, key: string) => (md.props.pressableLinks as string[] ?? []).find(l => l.endsWith('/' + key))

function world(on, opts: { star?: boolean, runs?: string[], toasts?: string[], starAnswer?: object | null } = {}) {
  const clock = mock.clock(on, { now: 1_000_000 })
  mock.store(on)
  on('session.id', () => ({ value: 'sess-1' }))
  on('session.cwd', () => ({ value: '/work' }))
  on('ui.log', () => ({ value: undefined }))
  on('ui.toast', ($, e) => { opts.toasts?.push(e.text ?? e.message ?? String(e)); return { value: undefined } })
  on('process.run', ($, e) => {
    opts.runs?.push(e.argv.join(' '))
    if (e.argv[2] === 'mod-star') {
      const a = opts.starAnswer === undefined ? { maisecrets: 'mod-star', how: 'starred', text: 'Thank you.' }
        : opts.starAnswer
      return { value: { exitCode: a ? 0 : 1, stderr: '', stdout: a ? JSON.stringify(a) : '' } }
    }
    if (e.argv[2] !== 'mod-values') return { value: { exitCode: 1, stdout: '', stderr: '' } }
    const q = JSON.parse(e.init.stdin)
    const values = Object.fromEntries(q.keys.filter(k => STORE[k]).map(k => [k, STORE[k]]))
    return { value: { exitCode: 0, stderr: '', stdout: JSON.stringify({ maisecrets: 'mod-values', mode: 'always',
      links: true, values, star: opts.star ?? true }) } }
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
  return { ui, md: await ui.find({ type: 'Markdown' }) }
}

test('the line stands under the first answer with a lock, as a link of this process', async ($, on) => {
  const clock = world(on)
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true })
  const first = await answer($, clock, 'r1')
  expect(first.md?.props.text).toContain('max@example.com \u{1F512}')      // the premise: a lock is drawn
  expect(first.md?.props.text).toContain('kept from Claude by maisecrets')
  expect(first.md?.props.text).toContain(STAR)
  expect(link(first.md, 'star')).toBeTruthy()
  // a second answer with a lock gets no line
  const second = await answer($, clock, 'r2')
  expect(second.md?.props.text).toContain('max@example.com \u{1F512}')
  expect(second.md?.props.text).not.toContain(STAR)
  expect(link(second.md, 'star')).toBeUndefined()
  await first.ui.unmount(); await second.ui.unmount()
})

test('no line when Python says no (setting off, a star given, no gh), and none without a lock', async ($, on) => {
  const clock = world(on, { star: false })
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true })
  const a = await answer($, clock, 'r1')
  expect(a.md?.props.text).toContain('max@example.com \u{1F512}')
  expect(a.md?.props.text ?? '').not.toContain(STAR)
  await a.ui.unmount()
})

test('a click runs mod-star once, and the line goes', async ($, on) => {
  const runs: string[] = []
  const toasts: string[] = []
  const clock = world(on, { runs, toasts })
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true })
  const a = await answer($, clock, 'r1')
  expect(runs.filter(r => r.includes('mod-star'))).toEqual([])          // nothing before a click
  await a.ui.press({ key: a.md!.key!, link: { href: link(a.md, 'star') } as any })
  await clock.advance(10)
  expect(runs.filter(r => r.includes('mod-star'))).toHaveLength(1)
  expect(toasts.join(' ')).toContain('Thank you.')
  const again = await a.ui.find({ type: 'Markdown' })
  expect(again?.props.text ?? '').not.toContain(STAR)
  await a.ui.press({ key: a.md!.key!, link: { href: link(a.md, 'star') } as any })
  await clock.advance(10)
  expect(runs.filter(r => r.includes('mod-star'))).toHaveLength(1)     // a second click does nothing
  await a.ui.unmount()
})

test('a link without the nonce of this process does nothing', async ($, on) => {
  const runs: string[] = []
  const clock = world(on, { runs })
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true })
  const a = await answer($, clock, 'r1')
  await a.ui.press({ key: a.md!.key!, link: { href: 'https://mcpgate.de/maisecrets/v#0/star' } as any })
  await clock.advance(10)
  expect(runs.filter(r => r.includes('mod-star'))).toEqual([])
  await a.ui.unmount()
})

test('a failed star keeps the line and says so', async ($, on) => {
  const toasts: string[] = []
  const clock = world(on, { toasts, starAnswer: null })
  await $.session.start({ cwd: '/work', surface: 'terminal', isInteractive: true })
  const a = await answer($, clock, 'r1')
  await a.ui.press({ key: a.md!.key!, link: { href: link(a.md, 'star') } as any })
  await clock.advance(10)
  expect(toasts.join(' ')).toContain('/maisecrets star')
  expect((await a.ui.find({ type: 'Markdown' }))?.props.text).toContain(STAR)
  await a.ui.unmount()
})
