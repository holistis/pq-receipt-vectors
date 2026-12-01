import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const read = (f) => fs.readFileSync(new URL('../' + f, import.meta.url), 'utf8').replaceAll('\r\n', '\n')
const data = JSON.parse(read('vectors/receipt-policy-v1.json'))
const pkg = JSON.parse(read('package.json'))
const docs = ['README.md', 'METHOD.md', 'CHANGELOG.md']

test('the numbers in the README are the ones of the files: vectors, planted faults, random trials', () => {
  assert.ok(read('README.md').includes(`${data.vectors.length} vectors`))
  const faults = read('tools/faults.mjs').split('\n').filter((l) => l.startsWith("  ['")).length
  assert.ok(read('README.md').includes(`plant ${faults} faults`), 'README says another number of planted faults')
  assert.ok(read('CHANGELOG.md').includes(`${faults} faults`))
  assert.ok(read('README.md').includes('3000 randomly damaged') && read('generate/crosscheck.mjs').includes('|| 3000'))
  assert.ok(read('README.md').includes('Version ' + pkg.version))
})

test('METHOD.md names every reason code, every vector class and every algorithm the vectors use', () => {
  const method = read('METHOD.md')
  for (const r of new Set(data.vectors.map((v) => v.expect.reason).filter((r) => r !== 'OK'))) assert.ok(method.includes(r), r)
  for (const c of new Set(data.vectors.map((v) => v.class))) assert.ok(method.includes(`| ${c} |`), c)
  for (const a of data.knownAlgs) assert.ok(method.includes(a), a)
  assert.ok(method.includes(data.signingPrefix))
})

test('the Node version in the documents is the one package.json and the workflow ask for', () => {
  assert.equal(pkg.engines.node, '>=24.6.0')
  assert.ok(read('README.md').includes('Node 24.6 or newer') && read('METHOD.md').includes('Node 24.6 or newer'))
  assert.ok(read('.github/workflows/test.yml').includes("node-version: '24'"))
})

test('the generator dependencies are pinned to an exact version and the lock file is committed', () => {
  const g = JSON.parse(read('generate/package.json'))
  for (const [name, version] of Object.entries(g.dependencies)) assert.match(version, /^[0-9]+[.][0-9]+[.][0-9]+$/, name)
  assert.ok(fs.existsSync(new URL('../generate/package-lock.json', import.meta.url)))
  assert.deepEqual(Object.keys(pkg.dependencies || {}), [], 'the reference verifier has no dependencies')
})

test('every workflow action is pinned to a full commit, and the workflow runs the cross-check', () => {
  const text = read('.github/workflows/test.yml')
  for (const line of text.split('\n').filter((l) => l.includes('uses: '))) assert.ok(/@[0-9a-f]{40}/.test(line), line)
  assert.ok(text.includes('make-vectors.mjs --check') && text.includes('crosscheck.mjs') && text.includes('mutation-proof.mjs'))
})

test('the documents are plain text for people: no em or en dash, no double asterisks, no stray control characters', () => {
  for (const f of docs) {
    const text = read(f)
    assert.equal(/[–—]|\*\*/.test(text), false, f)
    assert.equal([...text].some((c) => c.charCodeAt(0) < 32 && c !== '\n'), false, f)
  }
})

test('the licence is MIT in the file and in package.json', () => {
  assert.ok(read('LICENSE').startsWith('MIT License'))
  assert.equal(pkg.license, 'MIT')
})

test('every path in the table of files of the README exists', () => {
  const rows = read('README.md').split('\n').filter((l) => /^[|] [A-Za-z]/.test(l) && !l.startsWith('| Path'))
  assert.ok(rows.length >= 8, 'the table of files is not found')
  for (const row of rows) {
    const p = row.split('|')[1].trim()
    assert.ok(fs.existsSync(new URL('../' + p, import.meta.url)), `README names ${p}, which does not exist`)
  }
})

