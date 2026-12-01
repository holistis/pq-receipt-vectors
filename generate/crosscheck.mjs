// Second verifier, written separately by the same author (noble, pure JavaScript, written separately from src/verify.mjs) and a fuzz comparison.
// The reference verifier in src/ goes through OpenSSL. If the two ever disagree on accept or reject, one of them or one of the vectors is wrong.
// Usage: node crosscheck.mjs [trials]   (default 3000; the random generator is seeded, so a run can be repeated)
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js'
import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { verifyReceipt } from '../src/verify.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const data = JSON.parse(fs.readFileSync(path.join(here, '..', 'vectors', 'receipt-policy-v1.json'), 'utf8'))
const PREFIX = 'x402-pq-vectors/v1'
const SPKI_LEN = { EdDSA: 44, ES256K: 88, 'ML-DSA-65': 1974, 'SLH-DSA-SHA2-128s': 50 }
const RAW_LEN = { EdDSA: 32, ES256K: 65, 'ML-DSA-65': 1952, 'SLH-DSA-SHA2-128s': 32 }

function b64uStrict(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) return null
  const bytes = Buffer.from(text, 'base64url')
  return bytes.toString('base64url') === text ? bytes : null
}

// The policy again, in my own words: strict algorithms, each at most once, required ones present, every present signature valid under a trusted key of the same algorithm.
export function verifyWithNoble(envelope, trusted, policy) {
  if (!envelope || typeof envelope !== 'object' || !Array.isArray(envelope.signatures)) return false
  const list = envelope.signatures
  if (list.length < 1 || list.length > 8) return false
  if (typeof envelope.payload !== 'string' || envelope.payload.length > 1048576) return false
  const payload = b64uStrict(envelope.payload)
  if (payload === null) return false
  if (!list.every((s) => s && typeof s === 'object' && ['alg', 'kid', 'sig'].every((f) => typeof s[f] === 'string'))) return false
  if (!list.every((s) => /^[A-Za-z0-9._-]{1,64}$/.test(s.kid) && s.sig.length <= 16384)) return false
  if (!list.every((s) => Object.hasOwn(SPKI_LEN, s.alg))) return false
  if (new Set(list.map((s) => s.alg)).size !== list.length) return false
  const distrust = policy.distrust ?? []
  if (distrust.some((a) => policy.require.includes(a))) throw new TypeError('a policy that requires and distrusts the same algorithm')
  if (!policy.require.every((a) => list.some((s) => s.alg === a))) return false
  const signers = list.map((s) => `${s.alg}:${s.kid}`).sort().join(',') // the signer set, which every signature covers
  return list.every((s) => {
    if (distrust.includes(s.alg)) return b64uStrict(s.sig) !== null // withdrawn: bound by the signer set, its bytes and key id not looked at, its text still canonical
    const key = Object.hasOwn(trusted, s.kid) ? trusted[s.kid] : null
    if (!key || key.alg !== s.alg) return false
    const spki = b64uStrict(key.spki)
    const sig = b64uStrict(s.sig)
    if (!spki || !sig || spki.length !== SPKI_LEN[s.alg]) return false
    const raw = spki.subarray(spki.length - RAW_LEN[s.alg])
    const message = Buffer.concat([Buffer.from(`${PREFIX}\n${s.alg}\n${s.kid}\n${signers}\n`), payload])
    try {
      if (s.alg === 'EdDSA') return ed25519.verify(sig, message, raw)
      if (s.alg === 'ES256K') return secp256k1.verify(sig, message, raw, { prehash: true })
      if (s.alg === 'SLH-DSA-SHA2-128s') return slh_dsa_sha2_128s.verify(sig, message, raw)
      return ml_dsa65.verify(sig, message, raw)
    } catch { return false }
  })
}

let disagreements = 0
let compared = 0
const agree = (label, envelope, policy) => {
  compared++
  const a = verifyReceipt(envelope, data.trusted, policy).accept
  const b = verifyWithNoble(envelope, data.trusted, policy)
  if (a !== b) { disagreements++; console.log('DISAGREE', label, 'openssl:', a, 'noble:', b) }
  return a
}

for (const v of data.vectors) {
  const result = agree(v.id, v.envelope, v.policy)
  if (result !== v.expect.accept) { disagreements++; console.log('VECTOR WRONG for both verifiers:', v.id) }
}
console.log(`vectors: ${data.vectors.length} compared, disagreements so far: ${disagreements}`)

// seeded random generator, so a run can be repeated
let state = 0x9e3779b9
const rnd = () => { state = (state + 0x6d2b79f5) | 0; let t = Math.imul(state ^ (state >>> 15), 1 | state); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
const pick = (list) => list[Math.floor(rnd() * list.length)]
const clone = (x) => JSON.parse(JSON.stringify(x))
const flipByte = (text) => { const bytes = Buffer.from(text, 'base64url'); if (!bytes.length) return text; bytes[Math.floor(rnd() * bytes.length)] ^= 1 << Math.floor(rnd() * 8); return bytes.toString('base64url') }
const MUTATIONS = [
  (e) => { e.payload = flipByte(e.payload) },
  (e) => { const s = pick(e.signatures); s.sig = flipByte(s.sig) },
  (e) => { const s = pick(e.signatures); s.alg = pick(['EdDSA', 'ES256K', 'ML-DSA-65', 'SLH-DSA-SHA2-128s', 'ML-DSA-87', 'none']) },
  (e) => { const s = pick(e.signatures); s.kid = pick(['ed-1', 'k1-1', 'pq-1', 'pq-unknown', '']) },
  (e) => { e.signatures.splice(Math.floor(rnd() * e.signatures.length), 1) },
  (e) => { e.signatures.push(clone(pick(e.signatures))) },
  (e) => { const s = pick(e.signatures); s.sig = s.sig.slice(0, Math.max(0, s.sig.length - 1 - Math.floor(rnd() * 4))) },
  (e) => { const s = pick(e.signatures); s.sig += pick(['=', '+', '/', 'A', '-']) },
  (e) => { e.signatures.reverse() },
  (e) => { e.payload += pick(['=', 'A', '+']) },
  (e) => { const s = pick(e.signatures); s.alg = s.alg.toLowerCase() },
  (e) => { const s = pick(e.signatures); s.sig = s.sig.replaceAll('-', '+').replaceAll('_', '/') },
  (e) => { e.payload = e.payload.replaceAll('-', '+').replaceAll('_', '/') },
  (e) => { const s = pick(e.signatures); s.kid = pick(['ed-2', 'k1-unknown', 'ed-1\nX', 'constructor', 'a'.repeat(65)]) },
]
const trials = Number(process.argv[2]) || 3000
let accepted = 0
for (let i = 0; i < trials; i++) {
  const base = pick(data.vectors.filter((v) => v.expect.accept))
  const e = clone(base.envelope)
  const policy = clone(base.policy)
  for (let n = 1 + Math.floor(rnd() * 3); n > 0 && e.signatures.length; n--) pick(MUTATIONS)(e)
  if (rnd() < 0.2) policy.require = pick([['EdDSA'], ['ML-DSA-65'], ['ES256K', 'ML-DSA-65'], ['EdDSA', 'ES256K', 'ML-DSA-65'], ['EdDSA', 'SLH-DSA-SHA2-128s'], ['ML-DSA-65', 'SLH-DSA-SHA2-128s']])
  if (rnd() < 0.3) { const left = ['EdDSA', 'ES256K', 'ML-DSA-65', 'SLH-DSA-SHA2-128s'].filter((a) => !policy.require.includes(a)); policy.distrust = [pick(left)] }
  if (policy.distrust) policy.distrust = policy.distrust.filter((a) => !policy.require.includes(a)) // a policy that requires what it distrusts is a mistake of the caller, not an input
  if (agree(`trial ${i}`, e, policy)) accepted++
}
console.log(`fuzz: ${trials} mutated receipts compared, ${accepted} of them accepted by both, total compared ${compared}, disagreements ${disagreements}`)

// Two inputs on which the two verifiers are known to differ. They are not vectors, because strict-v1 does not decide them (METHOD.md, Known limits).
// They are checked here so that the statement in the documents stays true: if a library changes its mind, this run goes red and the documents have to change.
let knownChanged = 0
// expectOpenssl is true, false, or null when OpenSSL itself has changed its answer between versions (then only the answer of noble is pinned).
const knownDifference = (name, openssl, noble, expectOpenssl, expectNoble) => {
  const ok = (expectOpenssl === null || openssl === expectOpenssl) && noble === expectNoble
  if (!ok) knownChanged++
  console.log(!ok ? 'KNOWN DIFFERENCE CHANGED:' : openssl === noble ? 'documented case, the two verifiers agree on this OpenSSL:' : 'known difference, as documented:', name, '| openssl', process.versions.openssl, 'accepts:', openssl, '| noble accepts:', noble)
}
{
  // ES256K with the other value of s (n minus s): a different 64 bytes that verifies as well. OpenSSL accepts, noble refuses by default.
  const base = data.vectors.find((v) => v.id === 'accept-dual-es256k-mldsa65')
  const e = clone(base.envelope)
  const k1 = e.signatures.find((s) => s.alg === 'ES256K')
  const raw = Buffer.from(k1.sig, 'base64url')
  const n = secp256k1.Point.Fn.ORDER
  const twin = (n - BigInt('0x' + raw.subarray(32).toString('hex'))).toString(16).padStart(64, '0')
  k1.sig = Buffer.concat([raw.subarray(0, 32), Buffer.from(twin, 'hex')]).toString('base64url')
  knownDifference('ES256K signature with the other value of s', verifyReceipt(e, data.trusted, base.policy).accept, verifyWithNoble(e, data.trusted, base.policy), true, false)
}
{
  // Ed25519 with a public key of order 1 (the identity), R the identity and S zero: this holds for every message. noble accepts by default (ZIP-215 rules). OpenSSL has changed its answer: the one of Node 24.6.0 (3.5.2) accepts it, the one of Node 24.22 (3.5.9) refuses it.
  const identity = Buffer.alloc(32); identity[0] = 1
  const sig = Buffer.alloc(64); sig[0] = 1
  const trusted = { 'ed-zero': { alg: 'EdDSA', spki: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), identity]).toString('base64url') } }
  const envelope = { payload: Buffer.from('anything').toString('base64url'), signatures: [{ alg: 'EdDSA', kid: 'ed-zero', sig: sig.toString('base64url') }] }
  const policy = { require: ['EdDSA'] }
  knownDifference('Ed25519 identity key with a zero signature', verifyReceipt(envelope, trusted, policy).accept, verifyWithNoble(envelope, trusted, policy), null, true)
}
process.exit(disagreements || knownChanged ? 1 : 0)
