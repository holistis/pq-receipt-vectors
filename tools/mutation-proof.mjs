// Test the tester: plant one fault at a time in a copy of the reference verifier and demand that the test suite goes red.
// The copy lives in a temporary folder, so the real files are never touched, even when this run is killed.
// The unchanged suite must be green first, otherwise every fault would look caught. A pattern that is not found is an error, never a silent skip.
// Each fault is also run against the verdicts only (accept or reject, reason ignored): a fault that only the reason codes or the unit tests catch is reported as such,
// because a verifier written elsewhere would only be held to the verdicts.
// Usage: node tools/mutation-proof.mjs
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
import { FAULTS as MUTATIONS } from './faults.mjs'

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-mutation-'))
fs.cpSync(root, work, { recursive: true, filter: (from) => !/[\\/](node_modules|\.git)([\\/]|$)/.test(from) })
const target = path.join(work, 'src', 'verify.mjs')
const files = fs.readdirSync(path.join(work, 'test')).filter((f) => f.endsWith('.test.mjs')).map((f) => path.join('test', f))
const passes = (args) => { try { execFileSync(process.execPath, args, { cwd: work, stdio: 'pipe', env: { ...process.env, PQ_FAST: '1' } }); return true } catch { return false } }
const suiteGreen = () => passes(['--test', ...files])
const verdictsGreen = () => passes(['tools/verdict-only.mjs'])
const original = fs.readFileSync(target, 'utf8')
let survived = 0
let onlyByDetail = 0
try {
  if (!suiteGreen() || !verdictsGreen()) { console.log('STOP: the unchanged suite is not green, so no fault could be told apart'); process.exitCode = 2 } else {
    console.log(`baseline green with ${files.length} test files`)
    for (const [name, from, to] of MUTATIONS) {
      if (!original.includes(from)) { console.log('PATTERN NOT FOUND:', name); survived++; continue }
      fs.writeFileSync(target, original.replace(from, to))
      const caught = !suiteGreen()
      const byVerdict = !verdictsGreen()
      fs.writeFileSync(target, original)
      if (!caught) survived++
      else if (!byVerdict) onlyByDetail++
      console.log(!caught ? 'SURVIVED          ' : byVerdict ? 'caught (verdict)  ' : 'caught (detail)   ', name)
    }
    console.log(survived ? `${survived} of ${MUTATIONS.length} faults were not caught` : `all ${MUTATIONS.length} planted faults were caught`)
    console.log(`${MUTATIONS.length - survived - onlyByDetail} of them change an accept or reject verdict on some vector; ${onlyByDetail} are caught only by a reason code or a unit test, which a verifier written elsewhere would not be held to`)
    process.exitCode = survived ? 1 : 0
  }
} finally { fs.rmSync(work, { recursive: true, force: true }) }
