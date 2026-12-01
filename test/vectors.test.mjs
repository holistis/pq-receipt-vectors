import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { verifyReceipt, KNOWN_ALGS } from '../src/verify.mjs'

const data = JSON.parse(fs.readFileSync(new URL('../vectors/receipt-policy-v1.json', import.meta.url), 'utf8'))
const REASONS = ['OK', 'MALFORMED', 'UNKNOWN_ALG', 'DUPLICATE_ALG', 'MISSING_REQUIRED_ALG', 'UNTRUSTED_KEY', 'BAD_SIGNATURE']
const CLASSES = ['accept', 'downgrade', 'tamper', 'binding', 'forgery', 'agility', 'unknown-alg', 'duplicate', 'relabel', 'untrusted', 'malformed']

test('every vector gives the documented result, accept or reject and the reason, with the reference verifier', () => {
  for (const v of data.vectors) {
    const got = verifyReceipt(v.envelope, data.trusted, v.policy)
    assert.deepEqual({ accept: got.accept, reason: got.reason }, v.expect, v.id)
  }
})

test('the vector file is well formed: unique ids, known classes and reasons, accept only with reason OK, and every class and every reason is exercised', () => {
  const ids = data.vectors.map((v) => v.id)
  assert.equal(new Set(ids).size, ids.length, 'duplicate id')
  for (const v of data.vectors) {
    assert.ok(CLASSES.includes(v.class), `${v.id}: class ${v.class}`)
    assert.ok(REASONS.includes(v.expect.reason), `${v.id}: reason ${v.expect.reason}`)
    assert.equal(v.expect.accept, v.expect.reason === 'OK', `${v.id}: accept and reason disagree`)
    assert.ok(v.description.length > 20, `${v.id}: say what it tests`)
    assert.ok(v.policy.require.every((a) => KNOWN_ALGS.includes(a)), `${v.id}: policy asks for an unknown algorithm`)
  }
  for (const c of CLASSES) assert.ok(data.vectors.some((v) => v.class === c), `no vector of class ${c}`)
  for (const r of REASONS) assert.ok(data.vectors.some((v) => v.expect.reason === r), `no vector with reason ${r}`)
  assert.ok(data.vectors.filter((v) => v.expect.accept).length >= 4, 'a suite that only refuses cannot show that a verifier accepts anything')
})

test('the file names every known algorithm and only public keys; the test keys are derivable and protect nothing', () => {
  assert.deepEqual(data.knownAlgs, KNOWN_ALGS)
  for (const k of Object.values(data.trusted)) {
    assert.deepEqual(Object.keys(k).sort(), ['alg', 'spki'])
    assert.ok(KNOWN_ALGS.includes(k.alg))
  }
  assert.equal(/secret|private|seed/i.test(JSON.stringify(data.trusted)), false)
})

test('both required algorithms are exercised together: the dual policy appears in accepting and in refusing vectors', () => {
  const dual = data.vectors.filter((v) => v.policy.require.length === 2)
  assert.ok(dual.some((v) => v.expect.accept) && dual.some((v) => !v.expect.accept))
})
