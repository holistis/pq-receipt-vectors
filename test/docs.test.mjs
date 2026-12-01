import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const read = (f) => fs.readFileSync(new URL('../' + f, import.meta.url), 'utf8').replaceAll('\r\n', '\n')
const data = JSON.parse(read('vectors/receipt-policy-v1.json'))
const pkg = JSON.parse(read('package.json'))
const docs = ['README.md', 'METHOD.md', 'CHANGELOG.md', 'SECURITY.md', 'CONTRIBUTING.md']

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
  assert.equal(pkg.engines.node, '>=24.8.0')
  assert.ok(read('README.md').includes('Node 24.8 or newer') && read('METHOD.md').includes('Node 24.8 or newer'))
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
  for (const file of fs.readdirSync(new URL('../.github/workflows/', import.meta.url)).filter((f) => f.endsWith('.yml'))) {
    for (const line of read('.github/workflows/' + file).split('\n').filter((l) => l.includes('uses: '))) assert.ok(/@[0-9a-f]{40}/.test(line), `${file}: ${line}`)
  }
  assert.ok(text.includes('make-vectors.mjs --check') && text.includes('crosscheck.mjs') && text.includes('mutation-proof.mjs'))
})

test('the release workflow only builds from a version tag, has the permissions that an attestation needs and no more, and tells how to verify', () => {
  const text = read('.github/workflows/release.yml')
  assert.ok(text.includes('attest-build-provenance') && text.includes('id-token: write') && text.includes('attestations: write') && text.includes('contents: write'))
  assert.ok(text.includes('^v[0-9]+') && text.includes('gh attestation verify'))
  assert.equal(/pull_request_target|secrets[.]/.test(text), false)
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
  const rows = read('README.md').split('## Files')[1].split('\n').filter((l) => /^[|] [A-Za-z]/.test(l) && !l.startsWith('| Path'))
  assert.ok(rows.length >= 8, 'the table of files is not found')
  for (const row of rows) {
    const p = row.split('|')[1].trim()
    assert.ok(fs.existsSync(new URL('../' + p, import.meta.url)), `README names ${p}, which does not exist`)
  }
})


test('the commands in the table of the README that checks the claims point at files that exist', () => {
  const section = read('README.md').split('## Check us')[1].split('## How much to trust')[0]
  const paths = [...section.matchAll(/node ([a-z./-]+[.]mjs)/g)].map((m) => m[1])
  assert.ok(paths.length >= 5, 'the table of commands is not found')
  for (const p of paths) assert.ok(fs.existsSync(new URL('../' + p, import.meta.url)) || fs.existsSync(new URL('../generate/' + p, import.meta.url)), p) // one command starts with cd generate
})

test('the track record names only versions that exist in the changelog, and lists the outside runs file', () => {
  const record = read('docs/TRACK-RECORD.md')
  const versions = [...record.matchAll(/^[|] ([0-9]+[.][0-9]+[.][0-9]+) [|]/gm)].map((m) => m[1])
  assert.ok(versions.length >= 3)
  for (const v of versions) assert.ok(read('CHANGELOG.md').includes('## ' + v), v)
  assert.ok(record.includes('OUTSIDE-RUNS.md') && fs.existsSync(new URL('../docs/OUTSIDE-RUNS.md', import.meta.url)))
  assert.equal(/[–—]|[*][*]/.test(record + read('docs/OUTSIDE-RUNS.md')), false, 'no em dash, en dash or double asterisks')
})

test('a vector id that has been published is never reused or lost: every one is still there, or retired with a reason', () => {
  const ids = JSON.parse(read('vectors/ids.json'))
  const now = new Set(data.vectors.map((v) => v.id))
  const retired = new Map(ids.retired.map((r) => [r.id, r.reason]))
  for (const id of ids.published) {
    if (retired.has(id)) assert.ok(retired.get(id).length > 20 && !now.has(id), `${id} is retired, so it must have a reason and must not be used again`)
    else assert.ok(now.has(id), `${id} was published and is gone without being retired`)
  }
  assert.equal(new Set(ids.published).size, ids.published.length)
})

test('the policy for reports and for contributions exists and says what is kept stable', () => {
  assert.ok(read('SECURITY.md').includes('wrong vector') && read('SECURITY.md').includes('not a certification'))
  assert.ok(read('CONTRIBUTING.md').includes('vectors/ids.json') && read('CONTRIBUTING.md').includes('tools/gate.mjs'))
  for (const f of ['.github/ISSUE_TEMPLATE/wrong-vector.md', '.github/ISSUE_TEMPLATE/outside-run.md', '.github/dependabot.yml']) assert.ok(fs.existsSync(new URL('../' + f, import.meta.url)), f)
})

test('the exhaustive comparison is described with the number that the script enforces', () => {
  const script = read('generate/exhaustive.mjs')
  assert.ok(script.includes('3375') && read('README.md').includes('3375 cases'))
  assert.equal(5 ** 3 * 3 ** 3, 3375)
  assert.ok(read('README.md').includes('generate/exhaustive.mjs') && fs.existsSync(new URL('../generate/exhaustive-bench.mjs', import.meta.url)))
})

test('the threat model names every class of vector and says what is not covered', () => {
  const model = read('docs/THREAT-MODEL.md')
  for (const c of new Set(data.vectors.map((v) => v.class))) if (c !== 'accept') assert.ok(model.includes(c), `the threat model does not name the class ${c}`)
  assert.ok(model.includes('What is outside this model') && model.includes('not a security audit'))
  assert.equal(/[–—]|[*][*]/.test(model), false)
})
