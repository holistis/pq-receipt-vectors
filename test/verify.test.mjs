import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { verifyReceipt, decodeB64u } from '../src/verify.mjs'

const data = JSON.parse(fs.readFileSync(new URL('../vectors/receipt-policy-v1.json', import.meta.url), 'utf8'))
const good = data.vectors.find((v) => v.id === 'accept-dual-eddsa-mldsa65')
const clone = (x) => JSON.parse(JSON.stringify(x))
const run = (mutate, policy = good.policy) => { const e = clone(good.envelope); mutate(e); return verifyReceipt(e, data.trusted, policy) }

test('decodeB64u accepts exactly what encoding gives and nothing else', () => {
  assert.deepEqual([...decodeB64u('')], [])
  assert.deepEqual([...decodeB64u('AQID')], [1, 2, 3])
  for (const bad of ['AQID=', 'AQ+D', 'AQ/D', 'AQ ID', 'A', 'AR', 'AQI\n', 7, null, undefined, {}]) assert.throws(() => decodeB64u(bad), undefined, String(bad))
})

test('prototype names are not keys: a kid called constructor, __proto__ or toString is untrusted', () => {
  for (const kid of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    const r = run((e) => { e.signatures[0].kid = kid })
    assert.deepEqual([r.accept, r.reason], [false, 'UNTRUSTED_KEY'], kid)
  }
})

test('more than eight signatures, and nothing that looks like an envelope, are malformed', () => {
  assert.equal(run((e) => { while (e.signatures.length < 9) e.signatures.push(clone(e.signatures[0])) }).reason, 'MALFORMED')
  for (const junk of [null, undefined, 5, 'x', [], {}, { payload: 'AQID' }, { payload: 'AQID', signatures: 'no' }]) assert.equal(verifyReceipt(junk, data.trusted, good.policy).reason, 'MALFORMED', JSON.stringify(junk))
  assert.equal(run((e) => { e.payload = 5 }).reason, 'MALFORMED')
  assert.equal(run((e) => { e.signatures[0].sig = 5 }).reason, 'MALFORMED')
  assert.equal(run((e) => { e.signatures.push(null) }).reason, 'MALFORMED')
})

test('a policy that asks for an algorithm nobody can provide can never accept', () => {
  assert.equal(run(() => {}, { require: ['ML-DSA-87'] }).accept, false)
  assert.equal(run(() => {}, { require: ['EdDSA', 'ML-DSA-65', 'ES256K'] }).reason, 'MISSING_REQUIRED_ALG')
})

test('the verdict does not depend on the order of the signatures', () => {
  assert.equal(run((e) => e.signatures.reverse()).accept, true)
})

test('a policy that requires nothing still demands that every present signature is valid, and at least one is present', () => {
  assert.equal(run(() => {}, { require: [] }).accept, true)
  assert.equal(run((e) => { e.signatures[0].sig = e.signatures[0].sig.slice(0, -4) + 'AAAA' }, { require: [] }).accept, false)
})
