// Attacks a verifier with the battery and says what it found.
// Usage: node battery/run.mjs --target ours [--verifier path/to/verify.mjs] [--json file] [--md file] [--keep dir] [--timeout seconds]
//   --target   name of a file in battery/targets/ (without .mjs) or a path to a target module
//   --json     write the full report (with every attacked receipt) to this file; '-' writes it to the output
//   --keep     write every receipt that revealed a finding to this folder, so a maker can replay it
// Exit code: 0 no findings, 1 findings, 2 the valid receipt was not accepted.
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runBattery, findings, renderMarkdown } from './core.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith('--') ? [...acc, [a.slice(2), all[i + 1] && !all[i + 1].startsWith('--') ? all[i + 1] : true]] : acc), []))
// The target is run in a child process that is killed when it does not finish: a verifier that blocks the event loop cannot be stopped from inside.
if (!args.child) {
  const total = (Number(args.timeout) || 600) * 1000
  const r = spawnSync(process.execPath, [fileURLToPath(import.meta.url), ...process.argv.slice(2), '--child'], { stdio: 'inherit', timeout: total, killSignal: 'SIGKILL' })
  if (r.error?.code === 'ETIMEDOUT' || r.signal === 'SIGKILL') { console.log(`The target did not finish within ${total / 1000} seconds and was stopped. That is a finding: a receipt can make this verifier hang.`); process.exit(3) }
  process.exit(r.status ?? 3)
}
if (!args.target) { console.error('usage: node battery/run.mjs --target <name|path> [--verifier path] [--json file] [--md file] [--keep dir]'); process.exit(64) }
const modulePath = fs.existsSync(path.join(here, 'targets', `${args.target}.mjs`)) ? path.join(here, 'targets', `${args.target}.mjs`) : path.resolve(args.target)
const make = (await import(pathToFileURL(modulePath).href)).default
const report = await runBattery(await make({ verifier: args.verifier }))
const text = renderMarkdown(report)
if (args.md && args.md !== true) fs.writeFileSync(args.md, text)
if (args.json === '-') process.stdout.write(JSON.stringify({ ...report, rows: report.rows?.map(({ receipt, ...r }) => r) }) + '\n')
else {
  if (args.json && args.json !== true) fs.writeFileSync(args.json, JSON.stringify(report, null, 2) + '\n')
  process.stdout.write(text)
}
if (args.keep && args.keep !== true && report.rows) {
  fs.mkdirSync(args.keep, { recursive: true })
  findings(report).forEach((r, i) => fs.writeFileSync(path.join(args.keep, `finding-${String(i + 1).padStart(2, '0')}-${r.group}.json`), JSON.stringify({ attack: r.label, expect: r.expect, got: r.got, receipt: r.receipt }, null, 2) + '\n'))
}
process.exit(report.aborted ? 2 : findings(report).length ? 1 : 0)
