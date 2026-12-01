import test from 'node:test'
import assert from 'node:assert/strict'
import { runBattery, findings, ATTACKS, renderMarkdown } from '../battery/core.mjs'
import { codec } from '../battery/codec-envelope.mjs'
import { makeReceipt, makeVerifier, makeResigner } from '../battery/toy.mjs'
import makeOurs from '../battery/targets/ours.mjs'

const toy = (flags, extra = {}) => ({ name: 'toy', codec, policy: { require: ['A', 'C'], ...extra }, receipts: [makeReceipt('first receipt', { bindSet: flags.bindSet !== false, bindPayload: flags.checkPayload !== false }), makeReceipt('second receipt, other payload', { bindSet: flags.bindSet !== false, bindPayload: flags.checkPayload !== false })], resign: makeResigner({ bindSet: flags.bindSet !== false, bindPayload: flags.checkPayload !== false }), verify: makeVerifier(flags) })
const counts = async (flags, extra) => (await runBattery(toy(flags, extra))).summary
const grouped = (report, severity) => new Set(report.rows.filter((r) => r.severity === severity).map((r) => r.group))

test('the battery finds nothing in the reference verifier of this repository, and it attacks in every group', async () => {
  const report = await runBattery(await makeOurs())
  assert.equal(findings(report).length, 0, JSON.stringify(findings(report).map((r) => r.label)))
  assert.ok(report.summary.rows >= 60)
  for (const g of ['strip', 'duplicate', 'relabel', 'tamper-signature', 'tamper-payload', 'splice', 'encoding', 'structure', 'order', 'unknown-alg', 'size']) assert.ok(report.summary.groups[g]?.rows > 0, g)
})

test('a correct toy verifier gets no finding, so a finding on another toy is due to its defect only', async () => {
  const s = await counts({})
  assert.deepEqual([s.critical, s.functional, s.crash, s.slow], [0, 0, 0, 0])
  assert.ok(s.rows >= 60)
})

test('test the tester: each planted defect of a verifier is found, in the group where it belongs', async () => {
  const cases = [
    ['accepts everything', () => true, ['strip', 'tamper-signature', 'tamper-payload', 'relabel']],
    ['does not require the post-quantum entry (and does not bind the signer set)', { requireAll: false, bindSet: false }, ['strip']],
    ['skips entries it does not know (and does not bind the signer set)', { refuseUnknown: false, bindSet: false }, ['unknown-alg']],
    ['accepts the same algorithm twice (and does not bind the signer set)', { refuseDuplicates: false, bindSet: false }, ['duplicate']],
    ['reads signature text leniently', { strictEncoding: false }, ['encoding']],
    ['does not check the payload that was signed', { checkPayload: false }, ['tamper-payload', 'splice']],
    ['does not look at the key id of an entry (and does not bind the signer set)', { checkKid: false, bindSet: false }, ['relabel']],
    ['depends on the order of the entries', { orderDependent: true }, ['order']],
    ['does not require the post-quantum entry, although the signer set is bound', { requireAll: false }, ['policy']],
    ['accepts the same algorithm twice, although the signer set is bound', { refuseDuplicates: false }, ['policy']],
    ['skips entries it does not know, although the signer set is bound', { refuseUnknown: false }, ['policy']],
    ['does not look at the signature of an entry that is not required', { skipOptional: true }, ['policy']],
  ]
  for (const [name, flagsOrVerify, groups] of cases) {
    const target = toy(typeof flagsOrVerify === 'function' ? {} : flagsOrVerify)
    if (typeof flagsOrVerify === 'function') target.verify = flagsOrVerify
    const report = await runBattery(target)
    const hit = new Set([...grouped(report, 'critical'), ...grouped(report, 'functional')])
    for (const g of groups) assert.ok(hit.has(g), `${name}: nothing found in group ${g}; found in ${[...hit].join(', ')}`)
  }
})

test('a verifier that throws on bad input is reported as a crash, not as a refusal', async () => {
  const report = await runBattery(toy({ crashOnNull: true }, {}))
  assert.ok(report.summary.crash > 0)
  assert.ok(grouped(report, 'crash').has('structure'))
})

test('binding the signer set shows up as information: an optional entry that is removed is noticed, or it is not', async () => {
  const bound = await runBattery(toy({ bindSet: true }))
  const loose = await runBattery(toy({ bindSet: false }))
  const removalOfB = (r) => r.rows.find((x) => x.attack === 'strip-one' && x.label.includes('(B)'))
  assert.equal(removalOfB(bound).got, 'reject')
  assert.equal(removalOfB(loose).got, 'accept')
  assert.equal(removalOfB(loose).severity, 'info', 'the declared policy does not require B, so this is information and not a finding')
})

test('the declared policy decides what is a finding: a verifier that declares lenient encoding is not blamed for it', async () => {
  const report = await runBattery(toy({ strictEncoding: false }, { strictEncoding: false }))
  assert.equal(grouped(report, 'critical').has('encoding'), false)
  assert.ok(report.rows.some((r) => r.group === 'encoding' && r.severity === 'info'))
})

test('a receipt that the verifier does not accept is not attacked: the battery stops and says so', async () => {
  const target = toy({}); target.receipts = [{ ...target.receipts[0], payload: 'AAAA' }]
  const report = await runBattery(target)
  assert.ok(report.aborted)
  assert.ok(renderMarkdown(report).includes('Aborted'))
})

test('every attack has an id, a group and a sentence that says what it does, and ids are unique', () => {
  const ids = ATTACKS.map((a) => a.id)
  assert.equal(new Set(ids).size, ids.length)
  for (const a of ATTACKS) assert.ok(a.id && a.group && a.says.length > 10 && typeof a.make === 'function', a.id)
})

test('withdrawn trust: attacks on the signature of a withdrawn entry are information, and nothing else is loosened', async () => {
  const report = await runBattery(toy({}, { distrust: ['B'] }))
  assert.equal(findings(report).length, 0, JSON.stringify(findings(report).map((r) => r.label)))
  assert.ok(report.rows.some((r) => r.group === 'tamper-signature' && r.label.includes('(B)') && r.severity === 'info'), 'the flip of the signature of B is only information')
  assert.ok(report.rows.some((r) => r.group === 'tamper-signature' && r.label.includes('(A)') && r.severity === 'ok'), 'the flip of the signature of A is still judged')
  // a verifier that also stops looking at the signature of A, which is required, is found out
  const lax = toy({}, { distrust: ['B'] }); const real = lax.verify
  lax.verify = (native, policy) => real(native, { ...policy, distrust: ['A', 'B'] })
  const laxReport = await runBattery(lax)
  assert.ok(laxReport.rows.some((r) => r.severity === 'critical' && r.label.includes('(A)')), 'a verifier that lets the signature of a required entry go unchecked is a finding')
})
