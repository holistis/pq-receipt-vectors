// One command for everything that has to be green before a change is merged. It replaces nothing: it runs the checks that already exist, in the order of cost,
// and stops being cheap only when asked. The judgement of a person or a reader stays outside it; this is the part that a script can do.
// Usage: node tools/gate.mjs [--old-node path/to/node] [--bench]
//   --old-node   also run the tests, the verdicts and the battery with this (older) Node, for the lowest version the documents claim
//   --bench      also run the benchmark of the detectors and demand the battery to notice at least as many planted faults as BENCH_MIN_BATTERY
import { spawnSync, execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const args = process.argv.slice(2)
const oldNode = args.includes('--old-node') ? args[args.indexOf('--old-node') + 1] : null
const BENCH_MIN_BATTERY = 20
const results = []
const run = (name, exe, argv, cwd = root, check = (r) => r.status === 0) => {
  const start = Date.now()
  const r = spawnSync(exe, argv, { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  const ok = check(r)
  results.push({ name, ok, seconds: ((Date.now() - start) / 1000).toFixed(1), detail: ok ? '' : `${(r.stdout || '').trim().split('\n').slice(-6).join(' | ')} ${(r.stderr || '').trim().split('\n').slice(-3).join(' | ')}`.slice(0, 600) })
  return ok
}
const node = process.execPath
const testFiles = fs.readdirSync(path.join(root, 'test')).filter((f) => f.endsWith('.test.mjs')).map((f) => path.join('test', f))

run('tests', node, ['--test', ...testFiles])
run('vectors, verdict only', node, ['tools/verdict-only.mjs'])
run('attack battery on the reference verifier', node, ['battery/run.mjs', '--target', 'ours'])
if (fs.existsSync(path.join(root, 'generate', 'node_modules'))) {
  run('generator reproduces the committed files', node, ['make-vectors.mjs', '--check'], path.join(root, 'generate'))
  run('second verifier and fuzz agree', node, ['crosscheck.mjs'], path.join(root, 'generate'))
  run('every combination inside the bounds agrees with the oracle', node, ['exhaustive.mjs'], path.join(root, 'generate'))
} else results.push({ name: 'generator and cross-check', ok: false, seconds: '0', detail: 'generate/node_modules is missing: run npm ci --ignore-scripts in generate/' })
run('planted faults are all caught', node, ['tools/mutation-proof.mjs'])

// What must never be in a tracked file or in a message of a commit that is not yet on the main branch. Two separate checks: secrets and local paths are a safety matter,
// tool names are a rule of the maker for this repository (see CONTRIBUTING.md and the provenance section of the README) and can be switched off on their own.
const SECRETS = /C:\\|D:\\|Users[\\/]hp|ghp_[A-Za-z0-9]{20}|AKIA[0-9A-Z]{12}|BEGIN [A-Z ]*PRIVATE KEY/
const TOOL_NAMES = /Co-Authored-By|Generated with|\bClaude\b/
const tracked = execFileSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' }).split('\n').filter((f) => f && f !== 'tools/gate.mjs' && !f.endsWith('package-lock.json'))
let base = ''
try { base = execFileSync('git', ['merge-base', 'HEAD', 'origin/main'], { cwd: root, encoding: 'utf8' }).trim() } catch { base = '' }
const messages = execFileSync('git', ['log', base ? `${base}..HEAD` : 'HEAD', '--format=%an <%ae>%n%B'], { cwd: root, encoding: 'utf8' })
for (const [name, pattern] of [['no local paths or tokens in files and new commit messages', SECRETS], ['no tool names in files and new commit messages (a rule of the maker)', TOOL_NAMES]]) {
  const hits = tracked.filter((f) => pattern.test(fs.readFileSync(path.join(root, f), 'utf8')))
  const badMessages = pattern.test(messages)
  results.push({ name, ok: hits.length === 0 && !badMessages, seconds: '0', detail: [...hits.map((h) => `file ${h}`), badMessages ? 'a commit message' : ''].filter(Boolean).join(', ') })
}
if (oldNode) {
  const v = execFileSync(oldNode, ['--version'], { encoding: 'utf8' }).trim()
  run(`tests on ${v}`, oldNode, ['--test', ...testFiles])
  run(`battery on ${v}`, oldNode, ['battery/run.mjs', '--target', 'ours'])
  run(`second verifier and fuzz on ${v}`, oldNode, ['crosscheck.mjs'], path.join(root, 'generate'))
}
if (args.includes('--bench')) {
  run(`benchmark: the battery notices at least ${BENCH_MIN_BATTERY} planted faults`, node, ['tools/battery-bench.mjs'], root, (r) => r.status === 0 && Number((/By the battery alone: (\d+)/.exec(r.stdout) || [])[1]) >= BENCH_MIN_BATTERY)
}

for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.name} (${r.seconds} s)${r.detail ? '\n      ' + r.detail : ''}`)
const failed = results.filter((r) => !r.ok).length
console.log(failed ? `\n${failed} of ${results.length} checks failed` : `\nall ${results.length} checks passed`)
process.exit(failed ? 1 : 0)
