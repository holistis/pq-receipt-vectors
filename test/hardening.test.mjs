import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import { verifyReceipt, decodeB64u, signingInput, signerSet, trustedKey } from '../src/verify.mjs'

// Cases found by a reader that threw odd input at the reference verifier. Each one used to give a wrong accept or a crash, or is a limit that was missing.
const data = JSON.parse(fs.readFileSync(new URL('../vectors/receipt-policy-v1.json', import.meta.url), 'utf8'))
const good = data.vectors.find((v) => v.id === 'accept-dual-eddsa-mldsa65')
const clone = (x) => JSON.parse(JSON.stringify(x))
const run = (mutate, policy = good.policy, trusted = data.trusted) => { const e = clone(good.envelope); mutate(e); return verifyReceipt(e, trusted, policy) }
const outcome = (r) => [r.accept, r.reason]
// The test keys are derivable from their labels, so a test can sign with them.
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex')
const edKey = (label) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, crypto.createHash('sha256').update(`pq-receipt-vectors/test-key/${label}`).digest()]), format: 'der', type: 'pkcs8' })
const payloadBytes = decodeB64u(good.envelope.payload)

test('every trusted key of the file is canonical DER and of the type its label says', () => {
  for (const [kid, entry] of Object.entries(data.trusted)) assert.ok(trustedKey(entry), kid)
})

test('a trusted key of another type than its label is never used: Ed25519 under the label ML-DSA-65 does not make a second post-quantum signature', () => {
  const trusted = { ...data.trusted, 'pq-1': { alg: 'ML-DSA-65', spki: data.trusted['ed-1'].spki } }
  const set = signerSet([{ alg: 'EdDSA', kid: 'ed-1' }, { alg: 'ML-DSA-65', kid: 'pq-1' }])
  const sig = crypto.sign(null, signingInput('ML-DSA-65', 'pq-1', set, payloadBytes), edKey('ed-1'))
  assert.equal(crypto.verify(null, signingInput('ML-DSA-65', 'pq-1', set, payloadBytes), crypto.createPublicKey({ key: decodeB64u(data.trusted['ed-1'].spki), format: 'der', type: 'spki' }), sig), true, 'the signature itself is valid, only the type is wrong')
  const r = run((e) => { e.signatures[1] = { alg: 'ML-DSA-65', kid: 'pq-1', sig: sig.toString('base64url') } }, good.policy, trusted)
  assert.deepEqual(outcome(r), [false, 'UNTRUSTED_KEY'])
})

test('ES256K means the curve secp256k1: a P-256 key under that label is not used', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const trusted = { 'k1-1': { alg: 'ES256K', spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') } }
  const sig = crypto.sign('sha256', signingInput('ES256K', 'k1-1', 'ES256K:k1-1', payloadBytes), { key: privateKey, dsaEncoding: 'ieee-p1363' })
  const r = run((e) => { e.signatures = [{ alg: 'ES256K', kid: 'k1-1', sig: sig.toString('base64url') }] }, { require: ['ES256K'] }, trusted)
  assert.deepEqual(outcome(r), [false, 'UNTRUSTED_KEY'])
})

test('a trusted key text that has extra bytes after the DER is not accepted, although OpenSSL would parse it', () => {
  const padded = Buffer.concat([decodeB64u(data.trusted['ed-1'].spki), Buffer.from([1, 2, 3, 4])]).toString('base64url')
  const r = run(() => {}, good.policy, { ...data.trusted, 'ed-1': { alg: 'EdDSA', spki: padded } })
  assert.deepEqual(outcome(r), [false, 'UNTRUSTED_KEY'])
})

test('a wrong policy or trusted set is an error of the caller and never an accept: it throws', () => {
  for (const bad of [undefined, null, {}, { require: '' }, { require: 'EdDSA' }, { require: new Set(['EdDSA']) }, { require: [5] }]) {
    assert.throws(() => verifyReceipt(good.envelope, data.trusted, bad), TypeError, String(JSON.stringify(bad)))
    assert.throws(() => verifyReceipt({ payload: good.envelope.payload, signatures: [good.envelope.signatures[0]] }, data.trusted, bad), TypeError)
  }
  for (const bad of [undefined, null, [], 'x', 5]) assert.throws(() => verifyReceipt(good.envelope, bad, good.policy), TypeError)
})

test('the withdrawal of trust is checked like the rest of the policy: a typo or a contradiction throws, a valid list does not', () => {
  for (const bad of ['ML-DSA-65', ['ML-DSA-6'], [5], { 0: 'EdDSA' }]) assert.throws(() => verifyReceipt(good.envelope, data.trusted, { require: ['EdDSA'], distrust: bad }), TypeError, JSON.stringify(bad))
  assert.throws(() => verifyReceipt(good.envelope, data.trusted, { require: ['EdDSA', 'ML-DSA-65'], distrust: ['ML-DSA-65'] }), TypeError)
  assert.equal(verifyReceipt(good.envelope, data.trusted, { require: ['EdDSA'], distrust: [] }).accept, true)
  assert.equal(verifyReceipt(good.envelope, data.trusted, { require: ['EdDSA'], distrust: ['ML-DSA-65'] }).accept, true)
})

test('a distrusted entry is not trusted by being ignored: removing it, adding it or changing its key id breaks the other signatures', () => {
  const policy = { require: ['EdDSA'], distrust: ['ML-DSA-65'] }
  assert.equal(verifyReceipt(good.envelope, data.trusted, policy).accept, true)
  const without = clone(good.envelope); without.signatures.splice(1, 1)
  assert.equal(verifyReceipt(without, data.trusted, policy).accept, false, 'the EdDSA signature covered the set with both entries')
  const relabelled = clone(good.envelope); relabelled.signatures[1].kid = 'pq-other'
  assert.equal(verifyReceipt(relabelled, data.trusted, policy).accept, false)
})

test('the withdrawal of trust is read from the policy itself, not from the prototype', () => {
  const policy = { require: ['EdDSA', 'ML-DSA-65'] }
  const flipped = clone(good.envelope); flipped.signatures[1].sig = flipped.signatures[1].sig.slice(0, -4) + 'AAAA'
  Object.prototype.distrust = ['ML-DSA-65']
  try { assert.equal(verifyReceipt(flipped, data.trusted, policy).accept, false, 'a polluted prototype must not withdraw trust in the lattice signature') } finally { delete Object.prototype.distrust }
})

test('every field is read exactly once, so what is checked is what is used', () => {
  const reads = {}
  const spy = (target, name, value, label) => Object.defineProperty(target, name, { enumerable: true, get() { reads[label] = (reads[label] || 0) + 1; return value } })
  const base = clone(good.envelope)
  const envelope = {}
  spy(envelope, 'payload', base.payload, 'payload')
  spy(envelope, 'signatures', base.signatures.map((s, i) => { const o = {}; for (const f of ['alg', 'kid', 'sig']) spy(o, f, s[f], `${i}.${f}`); return o }), 'signatures')
  assert.equal(verifyReceipt(envelope, data.trusted, good.policy).accept, true)
  assert.equal(Object.keys(reads).length, 8)
  for (const [label, count] of Object.entries(reads)) assert.equal(count, 1, label)
})

test('an envelope that makes the code throw is refused as malformed, it does not escape as an exception', () => {
  const hostile = { payload: good.envelope.payload, get signatures() { throw new Error('boom') } }
  assert.deepEqual(outcome(verifyReceipt(hostile, data.trusted, good.policy)), [false, 'MALFORMED'])
  const entry = { alg: 'EdDSA', get kid() { throw new Error('boom') }, sig: good.envelope.signatures[0].sig }
  assert.deepEqual(outcome(verifyReceipt({ payload: good.envelope.payload, signatures: [entry] }, data.trusted, { require: ['EdDSA'] })), [false, 'MALFORMED'])
})

test('the key id has a fixed shape, so the fields of the signing input cannot slide into each other', () => {
  // The signature of key ed-1 over a payload that starts with the signer set twice is also, byte for byte, the signature over payload "rest" under a key id with a line feed in it.
  const slidKid = 'ed-1\nEdDSA:ed-1'
  const slid = signingInput('EdDSA', slidKid, signerSet([{ alg: 'EdDSA', kid: slidKid }]), Buffer.from('rest'))
  const honestPayload = Buffer.from('EdDSA:ed-1\nEdDSA:ed-1\nrest')
  const original = signingInput('EdDSA', 'ed-1', signerSet([{ alg: 'EdDSA', kid: 'ed-1' }]), honestPayload)
  assert.ok(slid.equals(original), 'the two signing inputs are the same bytes')
  const sig = crypto.sign(null, original, edKey('ed-1')).toString('base64url')
  const trusted = { ...data.trusted, [slidKid]: data.trusted['ed-1'] }
  const policy = { require: ['EdDSA'] }
  const honest = verifyReceipt({ payload: honestPayload.toString('base64url'), signatures: [{ alg: 'EdDSA', kid: 'ed-1', sig }] }, trusted, policy)
  assert.deepEqual(outcome(honest), [true, 'OK'])
  const slidReceipt = verifyReceipt({ payload: Buffer.from('rest').toString('base64url'), signatures: [{ alg: 'EdDSA', kid: slidKid, sig }] }, trusted, policy)
  assert.deepEqual(outcome(slidReceipt), [false, 'MALFORMED'])
  for (const kid of ['', 'a'.repeat(65), 'ed 1', 'ed-1\n', 'ed-é1']) assert.equal(run((e) => { e.signatures[0].kid = kid }).reason, 'MALFORMED', JSON.stringify(kid))
})

test('there are limits on the size of the payload text and of a signature text, checked before any decoding work', () => {
  assert.equal(run((e) => { e.payload = 'A'.repeat(1048580) }).reason, 'MALFORMED')
  assert.equal(run((e) => { e.payload = 'A'.repeat(1048576) }).reason, 'BAD_SIGNATURE', 'exactly at the limit is still read')
  assert.equal(run((e) => { e.signatures[0].sig = 'A'.repeat(16388) }).reason, 'MALFORMED')
  assert.equal(run((e) => { e.signatures[0].sig = 'A'.repeat(16384) }).reason, 'BAD_SIGNATURE', 'exactly at the limit is still read')
})
