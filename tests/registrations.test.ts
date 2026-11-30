// What the mod registers (claude-mod/maisecrets-mod.mjs register). Where an organization manages Claude Code (the
// built-in cc-plugin-sec-default), Claude Code passes over some hooks of a plugin the person installed, and it tells the
// person on /plugin and the model at the session start ("its session.append hook was skipped"), which reads as "the
// protection is off" (#112). The mod registers none of them. The list is the one of Claude Code 2.1.332
// (scripts/passed_over_events.py reads it from the newest local binary and fails when it changed)
import { expect, test } from 'claude-code/testing'
import { register } from '../claude-mod/maisecrets-mod.mjs'

export const PASSED_OVER = ['prompt.section', 'prompt.context', 'prompt.attachment', 'prompt.compose', 'skill.prompt',
  'attribution.text', 'session.compact', 'settings.read', 'session.info', 'session.redact', 'telemetry.log',
  'session.identity']
const PASSED_OVER_DOORS = ['attachment', 'hook-context', 'compaction']

function registrations() {
  const got: { name: string, filter: any }[] = []
  const on: any = (name: string, a: any) => {
    got.push({ name, filter: typeof a === 'function' ? undefined : a })
    return { catch: () => undefined }
  }
  register(on)
  return got
}

test('the mod registers no hook that an organization passes over (#112)', () => {
  const got = registrations()
  expect(got.length > 10).toBe(true)                                 // the population: the mod's real registrations
  expect(got.filter(r => r.name.startsWith('classic.')).map(r => r.name)).toEqual([])
  expect(got.filter(r => PASSED_OVER.includes(r.name)).map(r => r.name)).toEqual([])
  // http.fetch of any origin: the client passes over a module that hooks http.fetch at all
  expect(got.filter(r => r.name === 'http.fetch').length).toBe(0)
  // session.append only on the door tool-result, never on a door the client passes over, never without a door
  const appends = got.filter(r => r.name === 'session.append')
  expect(appends.map(r => r.filter?.door)).toEqual(['tool-result'])
  expect(appends.some(r => PASSED_OVER_DOORS.includes(r.filter?.door))).toBe(false)
})
