// Generates vectors/receipt-policy-v0.json. Everything is deterministic: the test keys come from fixed labels, and the signatures are deterministic
// (EdDSA, RFC 6979 ECDSA, ML-DSA without extra randomness), so running this again gives the same bytes. The signing is done with noble (pure JavaScript);
// the reference verifier in src/ uses OpenSSL through Node. Two implementations written by the same author have to agree before a vector counts; the comparison runs in the tests and in crosscheck.mjs.
// Usage: node make-vectors.mjs [--check]   (--check compares with the committed file and fails on any difference)
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { ed25519 } from '@noble/curves/ed25519.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { SIGNING_PREFIX } from '../src/verify.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const OUT = path.join(here, '..', 'vectors', 'receipt-policy-v0.json')
const b64 = (bytes) => Buffer.from(bytes).toString('base64url')
const seedOf = (label) => new Uint8Array(crypto.createHash('sha256').update(`pq-receipt-vectors/test-key/${label}`).digest())
const enc = new TextEncoder()
const input = (alg, kid, payload) => Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\n${alg}\n${kid}\n`, 'utf8'), payload])

// Test keys. Anyone can derive the private parts from the label (sha256 of "pq-receipt-vectors/test-key/<label>"): they protect nothing.
const SPKI_PREFIX = { EdDSA: '302a300506032b6570032100', ES256K: '3056301006072a8648ce3d020106052b8104000a034200', 'ML-DSA-65': '308207b2300b0609608648016503040312038207a100' }
const KEYS = {
  'ed-1': { alg: 'EdDSA', seed: seedOf('ed-1') },
  'k1-1': { alg: 'ES256K', seed: seedOf('k1-1') },
  'pq-1': { alg: 'ML-DSA-65', seed: seedOf('pq-1') },
  'pq-unknown': { alg: 'ML-DSA-65', seed: seedOf('pq-unknown') },
  'ed-2': { alg: 'EdDSA', seed: seedOf('ed-2') },
  'k1-unknown': { alg: 'ES256K', seed: seedOf('k1-unknown') },
}
for (const k of Object.values(KEYS)) {
  if (k.alg === 'EdDSA') k.raw = ed25519.getPublicKey(k.seed)
  if (k.alg === 'ES256K') k.raw = secp256k1.getPublicKey(k.seed, false)
  if (k.alg === 'ML-DSA-65') { const pair = ml_dsa65.keygen(k.seed); k.raw = pair.publicKey; k.secret = pair.secretKey }
  k.spki = b64(Buffer.concat([Buffer.from(SPKI_PREFIX[k.alg], 'hex'), Buffer.from(k.raw)]))
}
const trusted = Object.fromEntries(['ed-1', 'ed-2', 'k1-1', 'pq-1'].map((kid) => [kid, { alg: KEYS[kid].alg, spki: KEYS[kid].spki }]))

function sign(kid, message, { context } = {}) {
  const k = KEYS[kid]
  if (k.alg === 'EdDSA') return ed25519.sign(message, k.seed)
  if (k.alg === 'ES256K') return secp256k1.sign(message, k.seed, { prehash: true })
  return ml_dsa65.sign(message, k.secret, { extraEntropy: false, ...(context ? { context: enc.encode(context) } : {}) })
}
const entry = (kid, payload, over = {}) => {
  const k = KEYS[kid]
  const alg = over.alg ?? k.alg
  const label = over.kid ?? kid
  const message = over.rawMessage ?? input(alg, label, payload)
  return { alg, kid: label, sig: over.sig ?? b64(sign(kid, message, { context: over.context })) }
}
const flip = (text, position = 0) => { const bytes = Buffer.from(text, 'base64url'); bytes[position] ^= 0x01; return bytes.toString('base64url') }
// Changes only the spare bits of the last character, so the text decodes to the same bytes but is not what encoding those bytes gives back.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const nonCanonical = (text) => {
  const out = text.slice(0, -1) + ALPHABET[ALPHABET.indexOf(text.at(-1)) ^ 1]
  if (!Buffer.from(out, 'base64url').equals(Buffer.from(text, 'base64url')) || out === text) throw new Error('could not make a non-canonical variant')
  return out
}
const P1 = Buffer.from('{"v":1,"resource":"https://example.test/report/42","network":"eip155:8453","payer":"0x000000000000000000000000000000000000dEaD","amount":"10000","asset":"USDC","issuedAt":1796000000}')
const P2 = Buffer.from('{"v":1,"resource":"https://example.test/report/42","network":"eip155:8453","payer":"0x000000000000000000000000000000000000dEaD","amount":"20000","asset":"USDC","issuedAt":1796000000}')
// A second receipt whose payload text has minus and underscore in it, so that writing it with the standard alphabet changes the text but not the bytes.
const P3 = Buffer.from('{"v":1,"resource":"https://example.test/report/42?a=~~~>>>???","network":"eip155:8453","payer":"0x000000000000000000000000000000000000dEaD","amount":"10000","asset":"USDC","issuedAt":1796000000}')
// The same bytes written with plus and slash. Both decoders of Node read it; a strict verifier must not.
const standardAlphabet = (text) => {
  const out = text.replaceAll('-', '+').replaceAll('_', '/')
  if (out === text || !Buffer.from(out, 'base64').equals(Buffer.from(text, 'base64url'))) throw new Error('could not make a standard-alphabet variant')
  return out
}
const env = (payload, signatures) => ({ payload: b64(payload), signatures })
const DUAL = ['EdDSA', 'ML-DSA-65']
const v = (id, cls, description, require, envelope, accept, reason) => ({ id, class: cls, description, policy: { require }, envelope, expect: { accept, reason } })

const ed = entry('ed-1', P1), k1 = entry('k1-1', P1), pq = entry('pq-1', P1)
const vectors = [
  v('accept-dual-eddsa-mldsa65', 'accept', 'EdDSA and ML-DSA-65 both present and valid, policy requires both', DUAL, env(P1, [ed, pq]), true, 'OK'),
  v('accept-dual-es256k-mldsa65', 'accept', 'ES256K and ML-DSA-65 both present and valid, policy requires both', ['ES256K', 'ML-DSA-65'], env(P1, [k1, pq]), true, 'OK'),
  v('accept-classical-only-when-policy-is-classical', 'accept', 'Only EdDSA, and the policy only asks for EdDSA: the policy decides, nothing is refused for being classical', ['EdDSA'], env(P1, [ed]), true, 'OK'),
  v('accept-extra-valid-known-signature', 'accept', 'A third known signature that is valid is allowed next to the required two', DUAL, env(P1, [ed, k1, pq]), true, 'OK'),
  v('reject-downgrade-classical-only', 'downgrade', 'Policy requires both, only the classical EdDSA signature is present', DUAL, env(P1, [ed]), false, 'MISSING_REQUIRED_ALG'),
  v('reject-downgrade-pq-only', 'downgrade', 'Policy requires both, only the ML-DSA-65 signature is present', DUAL, env(P1, [pq]), false, 'MISSING_REQUIRED_ALG'),
  v('reject-downgrade-pq-entry-empty', 'downgrade', 'The ML-DSA-65 entry is kept but its signature is empty', DUAL, env(P1, [ed, { ...pq, sig: '' }]), false, 'BAD_SIGNATURE'),
  v('reject-classical-valid-pq-flipped-bit', 'tamper', 'EdDSA valid, one bit of the ML-DSA-65 signature flipped', DUAL, env(P1, [ed, { ...pq, sig: flip(pq.sig, 10) }]), false, 'BAD_SIGNATURE'),
  v('reject-classical-flipped-bit-pq-valid', 'tamper', 'ML-DSA-65 valid, one bit of the EdDSA signature flipped', DUAL, env(P1, [{ ...ed, sig: flip(ed.sig, 3) }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-payload-changed-after-signing', 'tamper', 'Both signatures made over amount 10000, the payload says 20000', DUAL, env(P2, [ed, pq]), false, 'BAD_SIGNATURE'),
  v('reject-signatures-of-another-receipt', 'tamper', 'Valid signatures of a different receipt attached to this payload', DUAL, env(P1, [entry('ed-1', P2), entry('pq-1', P2)]), false, 'BAD_SIGNATURE'),
  v('reject-truncated-pq-signature', 'tamper', 'The ML-DSA-65 signature is one byte short', DUAL, env(P1, [ed, { ...pq, sig: b64(Buffer.from(pq.sig, 'base64url').subarray(0, -1)) }]), false, 'BAD_SIGNATURE'),
  v('reject-pq-signature-with-other-context', 'tamper', 'The ML-DSA-65 signature was made with context string "x", the policy uses the empty context', DUAL, env(P1, [ed, entry('pq-1', P1, { context: 'x' })]), false, 'BAD_SIGNATURE'),
  v('reject-signature-without-alg-and-kid-binding', 'binding', 'Signatures made over the bare payload, without the label, algorithm and key id in front', DUAL, env(P1, [entry('ed-1', P1, { rawMessage: P1 }), entry('pq-1', P1, { rawMessage: P1 })]), false, 'BAD_SIGNATURE'),
  v('reject-unknown-algorithm-entry', 'unknown-alg', 'Both required signatures valid, plus an entry with an algorithm this policy does not know (ML-DSA-87)', DUAL, env(P1, [ed, pq, { alg: 'ML-DSA-87', kid: 'pq-87', sig: pq.sig }]), false, 'UNKNOWN_ALG'),
  v('reject-alg-none', 'unknown-alg', 'An entry with alg "none" and an empty signature next to valid ones', DUAL, env(P1, [ed, pq, { alg: 'none', kid: 'none', sig: '' }]), false, 'UNKNOWN_ALG'),
  v('reject-duplicate-algorithm', 'duplicate', 'Two EdDSA entries to look like two signatures; no ML-DSA-65', DUAL, env(P1, [ed, entry('ed-1', P1)]), false, 'DUPLICATE_ALG'),
  v('reject-duplicate-algorithm-with-all-required-present', 'duplicate', 'Both required signatures valid, plus a second valid EdDSA entry: the same algorithm twice is refused even when nothing is missing', DUAL, env(P1, [ed, pq, entry('ed-1', P1)]), false, 'DUPLICATE_ALG'),
  v('reject-eddsa-signature-relabelled-as-mldsa', 'relabel', 'The EdDSA signature bytes placed under the algorithm label ML-DSA-65', DUAL, env(P1, [ed, { alg: 'ML-DSA-65', kid: 'pq-1', sig: ed.sig }]), false, 'BAD_SIGNATURE'),
  v('reject-kid-of-other-algorithm', 'relabel', 'An ML-DSA-65 entry that points at the EdDSA key id', DUAL, env(P1, [ed, { ...pq, kid: 'ed-1' }]), false, 'UNTRUSTED_KEY'),
  v('reject-kid-points-at-another-trusted-key', 'relabel', 'A valid EdDSA signature of key ed-1, made over the signing input of key id ed-2, placed under ed-2: both keys are trusted, the signature belongs to the other one', DUAL, env(P1, [entry('ed-1', P1, { kid: 'ed-2' }), pq]), false, 'BAD_SIGNATURE'),
  v('reject-algorithm-label-in-other-case', 'unknown-alg', 'The EdDSA signature is valid, only the algorithm label is written eddsa: labels are compared exactly', DUAL, env(P1, [{ ...ed, alg: 'eddsa' }, pq]), false, 'UNKNOWN_ALG'),
  v('reject-valid-signature-from-untrusted-key', 'untrusted', 'A valid ML-DSA-65 signature made with a key that is not in the trusted set', DUAL, env(P1, [ed, entry('pq-unknown', P1)]), false, 'UNTRUSTED_KEY'),
  v('reject-extra-entry-with-untrusted-key', 'untrusted', 'Required two valid, plus an extra ES256K entry whose signature is valid but whose key is not trusted: extra entries are not skipped', DUAL, env(P1, [ed, entry('k1-unknown', P1), pq]), false, 'UNTRUSTED_KEY'),
  v('reject-downgrade-es256k-required-but-missing', 'downgrade', 'Policy requires ES256K and ML-DSA-65, only the ML-DSA-65 signature is present', ['ES256K', 'ML-DSA-65'], env(P1, [pq]), false, 'MISSING_REQUIRED_ALG'),
  v('reject-es256k-required-flipped-bit', 'tamper', 'Policy requires ES256K and ML-DSA-65, ML-DSA-65 valid, one bit of the ES256K signature flipped', ['ES256K', 'ML-DSA-65'], env(P1, [{ ...k1, sig: flip(k1.sig, 5) }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-extra-known-signature-invalid', 'tamper', 'Required two valid, an extra ES256K signature with a flipped bit: every present signature must verify', DUAL, env(P1, [ed, { ...k1, sig: flip(k1.sig, 5) }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-signatures-not-a-list', 'malformed', 'signatures is an object instead of a list', DUAL, { payload: b64(P1), signatures: { ed, pq } }, false, 'MALFORMED'),
  v('reject-no-signatures', 'malformed', 'An empty list of signatures', DUAL, env(P1, []), false, 'MALFORMED'),
  v('reject-base64-with-padding', 'malformed', 'The EdDSA signature written with base64 padding characters', DUAL, env(P1, [{ ...ed, sig: `${ed.sig}==` }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-noncanonical-base64-trailing-bits', 'malformed', 'The EdDSA signature text decodes to the right bytes but its last character carries spare bits that encoding would not produce', DUAL, env(P1, [{ ...ed, sig: nonCanonical(ed.sig) }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-standard-alphabet-in-signature', 'malformed', 'The ML-DSA-65 signature text uses the standard base64 characters plus and slash instead of minus and underscore: a lenient decoder reads the same bytes, a strict one refuses', DUAL, env(P1, [ed, { ...pq, sig: standardAlphabet(pq.sig) }]), false, 'BAD_SIGNATURE'),
  v('reject-noncanonical-payload-trailing-bits', 'malformed', 'The payload text decodes to the signed bytes but its last character carries spare bits that encoding would not produce', DUAL, { payload: nonCanonical(b64(P1)), signatures: [ed, pq] }, false, 'MALFORMED'),
  v('reject-standard-alphabet-in-payload', 'malformed', 'The payload text uses plus and slash instead of minus and underscore and decodes to the signed bytes in a lenient decoder', DUAL, { payload: standardAlphabet(b64(P3)), signatures: [entry('ed-1', P3), entry('pq-1', P3)] }, false, 'MALFORMED'),
  v('reject-base64-standard-alphabet', 'malformed', 'The payload text contains a character that is not in the base64url alphabet (a plus sign)', DUAL, { payload: Buffer.from(P1).toString('base64').replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/') + '+', signatures: [ed, pq] }, false, 'MALFORMED'),
]

const file = {
  format: 'pq-receipt-vectors',
  version: '0.1.0',
  policy: 'strict-v0 (see METHOD.md)',
  signingPrefix: SIGNING_PREFIX,
  knownAlgs: ['EdDSA', 'ES256K', 'ML-DSA-65'],
  testKeys: 'derivable from the labels: seed = sha256("pq-receipt-vectors/test-key/" + label); the keys protect nothing',
  trusted,
  vectors,
}
const text = JSON.stringify(file, null, 2) + '\n'
if (process.argv.includes('--check')) {
  const same = fs.existsSync(OUT) && fs.readFileSync(OUT, 'utf8').replaceAll('\r\n', '\n') === text
  console.log(same ? 'the committed vectors are exactly what the generator produces' : 'DIFFERENT: the committed vectors are not what the generator produces')
  process.exit(same ? 0 : 1)
}
fs.writeFileSync(OUT, text)
console.log('wrote', vectors.length, 'vectors,', Buffer.byteLength(text), 'bytes')
