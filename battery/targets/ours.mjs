// The reference verifier of this repository as a target of the battery. A project that wants its own verifier attacked writes a file like this one.
// resign(model) is the signing hook: it makes every entry of the model valid for the receipt as presented, with the key the entry came from (entry.key),
// with an attacker key (entry.signAs = 'attacker'), or with another key that the verifier trusts for the same algorithm (entry.signAs = 'sibling').
// A project passes its own signer here.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { codec } from '../codec-envelope.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const PKCS8_SEED = { EdDSA: Buffer.from('302e020100300506032b657004220420', 'hex'), 'ML-DSA-65': Buffer.from('3034020100300b060960864801650304031204228020', 'hex') }
const SIGNING_PREFIX = 'x402-pq-vectors/v1'
const KEY_ALG = { 'ed-1': 'EdDSA', 'k1-1': 'ES256K', 'pq-1': 'ML-DSA-65' }
const ATTACKER = { EdDSA: 'ed-attacker', ES256K: 'k1-attacker', 'ML-DSA-65': 'pq-attacker' }
const SIBLING = { 'ed-1': 'ed-2' } // a second trusted key of the same algorithm exists for EdDSA only
const seedOf = (label) => crypto.createHash('sha256').update(`pq-receipt-vectors/test-key/${label}`).digest()

function privateKey(alg, label) {
  if (alg !== 'ES256K') return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_SEED[alg], seedOf(label)]), format: 'der', type: 'pkcs8' })
  const ecdh = crypto.createECDH('secp256k1')
  ecdh.setPrivateKey(seedOf(label))
  const point = ecdh.getPublicKey()
  return crypto.createPrivateKey({ key: { kty: 'EC', crv: 'secp256k1', d: seedOf(label).toString('base64url'), x: point.subarray(1, 33).toString('base64url'), y: point.subarray(33).toString('base64url') }, format: 'jwk' })
}

function resign(model) {
  const set = model.entries.map((e) => `${e.alg}:${e.kid}`).sort().join(',')
  return codec.encode({ ...model, entries: model.entries.map((e) => {
    const keyAlg = KEY_ALG[e.key]
    if (!keyAlg) return e // an entry that no key stands behind (an unknown algorithm) keeps what it has
    const label = e.signAs === 'attacker' ? ATTACKER[keyAlg] : e.signAs === 'sibling' ? SIBLING[e.key] : e.key
    const message = Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\n${e.alg}\n${e.kid}\n${set}\n`), model.payload])
    const key = privateKey(keyAlg, label)
    return { ...e, sig: keyAlg === 'ES256K' ? crypto.sign('sha256', message, { key, dsaEncoding: 'ieee-p1363' }) : crypto.sign(null, message, key) }
  }) })
}

// options.verifier: path of a verify.mjs to attack instead of the one of this repository (the benchmark uses it for a verifier with a planted fault)
export default async function target(options = {}) {
  const fixture = JSON.parse(fs.readFileSync(path.join(here, '..', 'fixtures', 'ours.json'), 'utf8'))
  const verifierPath = options.verifier ? path.resolve(options.verifier) : path.join(here, '..', '..', 'src', 'verify.mjs')
  const { verifyReceipt } = await import(pathToFileURL(verifierPath).href)
  // The same verifier is judged under five policies that it can be given, one of them with the trust in an algorithm withdrawn: each one decides what the attacks are expected to do.
  const policies = [{ require: fixture.policy.require }, { require: ['ES256K', 'ML-DSA-65'] }, { require: ['EdDSA'] }, { require: ['EdDSA', 'ES256K', 'ML-DSA-65'] }, { require: ['EdDSA'], distrust: ['ML-DSA-65'] }]
  return { name: 'pq-receipt-vectors reference verifier', codec, receipts: fixture.receipts, policies, resign, siblings: (entry) => entry.key in SIBLING, verify: (native, policy) => verifyReceipt(native, fixture.trusted, { require: policy.require, distrust: policy.distrust }) }
}
