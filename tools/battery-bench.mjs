// Benchmark of the detectors against the planted faults: which of the faults of tools/faults.mjs does each detector notice?
//   tests     the unit tests of this repository (without the tests of the battery itself)
//   vectors   only accept or reject of the vectors, reason ignored (what a verifier written elsewhere is held to)
//   battery   the attack battery, black box, on the receipt of the fixture
// Every fault is planted in a copy of src/verify.mjs in a temporary folder; the real files are never touched. A detector "notices" a fault when it goes red.
// The unchanged copy must be green on all three first. Usage: node tools/battery-bench.mjs [--md file]
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { FAULTS } from './faults.mjs'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-bench-'))
fs.cpSync(root, work, { recursive: true, filter: (from) => !/[\\/](node_modules|\.git)([\\/]|$)/.test(from) })
const target = path.join(work, 'src', 'verify.mjs')
const original = fs.readFileSync(target, 'utf8')
const testFiles = fs.readdirSync(path.join(work, 'test')).filter((f) => f.endsWith('.test.mjs') && f !== 'battery.test.mjs').map((f) => path.join('test', f))
const green = (args) => { try { execFileSync(process.execPath, args, { cwd: work, stdio: 'pipe', env: { ...process.env, PQ_FAST: '1' } }); return true } catch { return false } }
const detectors = { tests: () => !green(['--test', ...testFiles]), vectors: () => !green(['tools/verdict-only.mjs']), battery: () => !green(['battery/run.mjs', '--target', 'ours']) }

const rows = []
try {
  for (const [name, check] of Object.entries(detectors)) if (check()) { console.log(`STOP: the unchanged copy is red on detector ${name}`); process.exit(2) }
  for (const [name, from, to] of FAULTS) {
    if (!original.includes(from)) { console.log('PATTERN NOT FOUND:', name); process.exit(2) }
    fs.writeFileSync(target, original.replace(from, to))
    rows.push({ name, ...Object.fromEntries(Object.entries(detectors).map(([d, check]) => [d, check()])) })
    fs.writeFileSync(target, original)
  }
} finally { fs.rmSync(work, { recursive: true, force: true }) }

const n = rows.length
const count = (f) => rows.filter(f).length
const lines = ['| fault | tests | vectors (verdict) | battery |', '|---|---|---|---|', ...rows.map((r) => `| ${r.name} | ${r.tests ? 'yes' : 'NO'} | ${r.vectors ? 'yes' : 'NO'} | ${r.battery ? 'yes' : 'NO'} |`)]
lines.push('', `Faults planted: ${n}.`, `Noticed by the tests: ${count((r) => r.tests)}. By the vectors alone (verdict): ${count((r) => r.vectors)}. By the battery alone: ${count((r) => r.battery)}.`,
  `Noticed by the vectors or the battery: ${count((r) => r.vectors || r.battery)}. By all three together: ${count((r) => r.tests || r.vectors || r.battery)}.`,
  `Only the battery notices: ${count((r) => r.battery && !r.vectors)}. Only the vectors notice: ${count((r) => r.vectors && !r.battery)}. Neither of the two notices: ${count((r) => !r.vectors && !r.battery)}.`)
const unseen = rows.filter((r) => !r.vectors && !r.battery).map((r) => `- ${r.name}`)
if (unseen.length) lines.push('', 'Not noticed by the vectors and not by the battery (a reason code, a limit, or a crash that the tests catch):', ...unseen)
const text = lines.join('\n') + '\n'
const out = process.argv.indexOf('--md')
if (out > 0) fs.writeFileSync(process.argv[out + 1], text)
process.stdout.write(text)
