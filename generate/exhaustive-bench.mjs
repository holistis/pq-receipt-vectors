// How many of the planted faults of tools/faults.mjs does the exhaustive comparison notice, and how many of those by accept or refuse alone?
// Every fault is planted in a copy of src/verify.mjs in a temporary folder; the real files are never touched.
// Usage: node exhaustive-bench.mjs
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildCases, judge } from './exhaustive.mjs'
import { FAULTS } from '../tools/faults.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const original = fs.readFileSync(path.join(here, '..', 'src', 'verify.mjs'), 'utf8')
const cases = buildCases()
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-exhaustive-'))
const rows = []
try {
  const baseline = judge((await import(pathToFileURL(path.join(here, '..', 'src', 'verify.mjs')).href)).verifyReceipt, cases)
  if (baseline.verdictMismatches || baseline.reasonMismatches) { console.log('STOP: the unchanged verifier already differs from the oracle'); process.exit(2) }
  let i = 0
  for (const [name, from, to] of FAULTS) {
    if (!original.includes(from)) { console.log('PATTERN NOT FOUND:', name); process.exit(2) }
    const file = path.join(work, `verify-${i++}.mjs`)
    fs.writeFileSync(file, original.replace(from, to))
    let result
    try { result = judge((await import(pathToFileURL(file).href)).verifyReceipt, cases) } catch { result = { verdictMismatches: 1, reasonMismatches: 0 } }
    rows.push({ name, verdict: result.verdictMismatches > 0, reason: result.reasonMismatches > 0 })
  }
} finally { fs.rmSync(work, { recursive: true, force: true }) }
const byVerdict = rows.filter((r) => r.verdict).length
const byReasonOnly = rows.filter((r) => !r.verdict && r.reason).length
console.log(`Faults planted: ${rows.length}. Noticed by accept or refuse against the oracle: ${byVerdict}. Noticed only by the reason code: ${byReasonOnly}. Not noticed: ${rows.length - byVerdict - byReasonOnly}.`)
for (const r of rows.filter((x) => !x.verdict)) console.log(`${r.reason ? 'reason only' : 'NOT noticed'}: ${r.name}`)
