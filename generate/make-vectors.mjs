// Generates vectors/receipt-policy-v1.json. Everything is deterministic: the test keys come from fixed labels, and the signatures are deterministic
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
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js'
import { SIGNING_PREFIX } from '../src/verify.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const OUT = path.join(here, '..', 'vectors', 'receipt-policy-v1.json')
const b64 = (bytes) => Buffer.from(bytes).toString('base64url')
const seedOf = (label) => new Uint8Array(crypto.createHash('sha256').update(`pq-receipt-vectors/test-key/${label}`).digest())
const enc = new TextEncoder()
// SLH-DSA wants a 48 byte seed: two hashes of the label, cut to length.
const seed48Of = (label) => new Uint8Array(Buffer.concat([crypto.createHash('sha256').update(`pq-receipt-vectors/test-key/${label}/a`).digest(), crypto.createHash('sha256').update(`pq-receipt-vectors/test-key/${label}/b`).digest().subarray(0, 16)]))

// Test keys. Anyone can derive the private parts from the label (sha256 of "pq-receipt-vectors/test-key/<label>"): they protect nothing.
const SPKI_PREFIX = { EdDSA: '302a300506032b6570032100', ES256K: '3056301006072a8648ce3d020106052b8104000a034200', 'ML-DSA-65': '308207b2300b0609608648016503040312038207a100', 'SLH-DSA-SHA2-128s': '3030300b0609608648016503040314032100' }
const KEYS = {
  'ed-1': { alg: 'EdDSA', seed: seedOf('ed-1') },
  'ed-2': { alg: 'EdDSA', seed: seedOf('ed-2') },
  'slh-1': { alg: 'SLH-DSA-SHA2-128s', seed: seed48Of('slh-1') },
  'k1-1': { alg: 'ES256K', seed: seedOf('k1-1') },
  'pq-1': { alg: 'ML-DSA-65', seed: seedOf('pq-1') },
  'pq-unknown': { alg: 'ML-DSA-65', seed: seedOf('pq-unknown') },
  'k1-unknown': { alg: 'ES256K', seed: seedOf('k1-unknown') },
  'ed-attacker': { alg: 'EdDSA', seed: seedOf('ed-attacker') },
  'pq-attacker': { alg: 'ML-DSA-65', seed: seedOf('pq-attacker') },
}
for (const k of Object.values(KEYS)) {
  if (k.alg === 'EdDSA') k.raw = ed25519.getPublicKey(k.seed)
  if (k.alg === 'ES256K') k.raw = secp256k1.getPublicKey(k.seed, false)
  if (k.alg === 'ML-DSA-65') { const pair = ml_dsa65.keygen(k.seed); k.raw = pair.publicKey; k.secret = pair.secretKey }
  if (k.alg === 'SLH-DSA-SHA2-128s') { const pair = slh_dsa_sha2_128s.keygen(k.seed); k.raw = pair.publicKey; k.secret = pair.secretKey }
  k.spki = b64(Buffer.concat([Buffer.from(SPKI_PREFIX[k.alg], 'hex'), Buffer.from(k.raw)]))
}
const trusted = Object.fromEntries(['ed-1', 'ed-2', 'k1-1', 'pq-1', 'slh-1'].map((kid) => [kid, { alg: KEYS[kid].alg, spki: KEYS[kid].spki }]))

function sign(key, message, { context } = {}) {
  const k = KEYS[key]
  if (k.alg === 'EdDSA') return ed25519.sign(message, k.seed)
  if (k.alg === 'ES256K') return secp256k1.sign(message, k.seed, { prehash: true })
  if (k.alg === 'SLH-DSA-SHA2-128s') return slh_dsa_sha2_128s.sign(message, k.secret, { extraEntropy: false })
  return ml_dsa65.sign(message, k.secret, { extraEntropy: false, ...(context ? { context: enc.encode(context) } : {}) })
}

// An entry is described by { key, kid?, alg?, context?, rawMessage? }: the key that signs, and what is written in the envelope (kid and alg default to the key's own).
// The signer set is "alg:kid" of every presented entry, sorted and joined with commas, and it is part of what each signature covers (METHOD.md, written again here on purpose).
const K = (key, more = {}) => ({ key, ...more })
const algOf = (spec) => spec.alg ?? KEYS[spec.key].alg
const kidOf = (spec) => spec.kid ?? spec.key
const setOf = (specs) => specs.map((s) => `${algOf(s)}:${kidOf(s)}`).sort().join(',')
const input = (alg, kid, set, payload) => Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\n${alg}\n${kid}\n${set}\n`, 'utf8'), payload])
const signed = (specs, payload = P1) => {
  const set = setOf(specs)
  return specs.map((s) => {
    const alg = algOf(s), kid = kidOf(s)
    const message = s.rawMessage ?? input(alg, kid, set, payload)
    return { alg, kid, sig: b64(sign(s.key, message, { context: s.context })) }
  })
}
const flip = (text, position = 0) => { const bytes = Buffer.from(text, 'base64url'); bytes[position] ^= 0x01; return bytes.toString('base64url') }
const flipped = (entry, position) => ({ ...entry, sig: flip(entry.sig, position) })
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
const DUAL_K1 = ['ES256K', 'ML-DSA-65']
const v = (id, cls, description, require, envelope, accept, reason, distrust) => ({ id, class: cls, description, policy: distrust ? { require, distrust } : { require }, envelope, expect: { accept, reason } })

// Each group is signed over its own signer set, so a signature belongs to the receipt it was made for.
const [ed, pq] = signed([K('ed-1'), K('pq-1')]) // the hybrid receipt: EdDSA and ML-DSA-65
const [k1h, pqk] = signed([K('k1-1'), K('pq-1')]) // the hybrid receipt with ES256K as the classical half
const [ed3, k13, pq3] = signed([K('ed-1'), K('k1-1'), K('pq-1')]) // three signatures
const [edAlone] = signed([K('ed-1')]) // a genuine classical-only receipt
const [pqAlone] = signed([K('pq-1')]) // a genuine post-quantum-only receipt
const [edT, pqT, slhT] = signed([K('ed-1'), K('pq-1'), K('slh-1')]) // three families: classical, lattice, hash-based
const [edS, slhS] = signed([K('ed-1'), K('slh-1')]) // classical and hash-based only
const CL_LAT = DUAL, CL_HASH = ['EdDSA', 'SLH-DSA-SHA2-128s'], LAT_HASH = ['ML-DSA-65', 'SLH-DSA-SHA2-128s']
const vectors = [
  v('accept-dual-eddsa-mldsa65', 'accept', 'EdDSA and ML-DSA-65 both present and valid, policy requires both', DUAL, env(P1, [ed, pq]), true, 'OK'),
  v('accept-dual-es256k-mldsa65', 'accept', 'ES256K and ML-DSA-65 both present and valid, policy requires both', DUAL_K1, env(P1, [k1h, pqk]), true, 'OK'),
  v('accept-classical-only-when-policy-is-classical', 'accept', 'A receipt that was made classical-only, and the policy only asks for EdDSA: the policy decides, nothing is refused for being classical', ['EdDSA'], env(P1, [edAlone]), true, 'OK'),
  v('accept-extra-valid-known-signature', 'accept', 'A third known signature that is valid is allowed next to the required two', DUAL, env(P1, [ed3, k13, pq3]), true, 'OK'),
  v('reject-downgrade-classical-only', 'downgrade', 'Policy requires both, the receipt was made classical-only and carries only the EdDSA signature', DUAL, env(P1, [edAlone]), false, 'MISSING_REQUIRED_ALG'),
  v('reject-downgrade-pq-only', 'downgrade', 'Policy requires both, the receipt was made post-quantum-only and carries only the ML-DSA-65 signature', DUAL, env(P1, [pqAlone]), false, 'MISSING_REQUIRED_ALG'),
  v('reject-downgrade-pq-entry-empty', 'downgrade', 'The ML-DSA-65 entry is kept but its signature is empty', DUAL, env(P1, [ed, { ...pq, sig: '' }]), false, 'BAD_SIGNATURE'),
  v('reject-downgrade-es256k-required-but-missing', 'downgrade', 'Policy requires ES256K and ML-DSA-65, only the ML-DSA-65 signature is present', DUAL_K1, env(P1, [pqAlone]), false, 'MISSING_REQUIRED_ALG'),
  v('reject-pq-half-stripped-from-hybrid-under-classical-policy', 'binding', 'A hybrid receipt with its ML-DSA-65 entry taken away, shown to a verifier that only asks for EdDSA: the EdDSA signature covered the signer set with both entries, so it no longer verifies', ['EdDSA'], env(P1, [ed]), false, 'BAD_SIGNATURE'),
  v('reject-classical-half-stripped-from-hybrid-under-pq-policy', 'binding', 'A hybrid receipt with its EdDSA entry taken away, shown to a verifier that only asks for ML-DSA-65: the ML-DSA-65 signature covered the signer set with both entries, so it no longer verifies', ['ML-DSA-65'], env(P1, [pq]), false, 'BAD_SIGNATURE'),
  v('reject-signature-without-alg-and-kid-binding', 'binding', 'Signatures made over the bare payload, without the label, algorithm, key id and signer set in front', DUAL, env(P1, signed([K('ed-1', { rawMessage: P1 }), K('pq-1', { rawMessage: P1 })])), false, 'BAD_SIGNATURE'),
  v('reject-signature-made-without-the-signer-set', 'binding', 'Signatures made over the label, algorithm, key id and payload but without the signer set: the construction of the first version, no longer accepted', DUAL, env(P1, signed([K('ed-1', { rawMessage: Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\nEdDSA\ned-1\n`), P1]) }), K('pq-1', { rawMessage: Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\nML-DSA-65\npq-1\n`), P1]) })])), false, 'BAD_SIGNATURE'),
  v('reject-classical-valid-pq-flipped-bit', 'tamper', 'EdDSA valid, one bit of the ML-DSA-65 signature flipped', DUAL, env(P1, [ed, flipped(pq, 10)]), false, 'BAD_SIGNATURE'),
  v('reject-classical-flipped-bit-pq-valid', 'tamper', 'ML-DSA-65 valid, one bit of the EdDSA signature flipped', DUAL, env(P1, [flipped(ed, 3), pq]), false, 'BAD_SIGNATURE'),
  v('reject-payload-changed-after-signing', 'tamper', 'Both signatures made over amount 10000, the payload says 20000', DUAL, env(P2, [ed, pq]), false, 'BAD_SIGNATURE'),
  v('reject-signatures-of-another-receipt', 'tamper', 'Valid signatures of a different receipt attached to this payload', DUAL, env(P1, signed([K('ed-1'), K('pq-1')], P2)), false, 'BAD_SIGNATURE'),
  v('reject-truncated-pq-signature', 'tamper', 'The ML-DSA-65 signature is one byte short', DUAL, env(P1, [ed, { ...pq, sig: b64(Buffer.from(pq.sig, 'base64url').subarray(0, -1)) }]), false, 'BAD_SIGNATURE'),
  v('reject-pq-signature-with-other-context', 'tamper', 'The ML-DSA-65 signature was made with context string "x", the policy uses the empty context', DUAL, env(P1, signed([K('ed-1'), K('pq-1', { context: 'x' })])), false, 'BAD_SIGNATURE'),
  v('reject-extra-known-signature-invalid', 'tamper', 'Required two valid, an extra ES256K signature with a flipped bit: every present signature must verify', DUAL, env(P1, [ed3, flipped(k13, 5), pq3]), false, 'BAD_SIGNATURE'),
  v('reject-es256k-required-flipped-bit', 'tamper', 'Policy requires ES256K and ML-DSA-65, ML-DSA-65 valid, one bit of the ES256K signature flipped', DUAL_K1, env(P1, [flipped(k1h, 5), pqk]), false, 'BAD_SIGNATURE'),
  v('reject-attacker-pq-signature-under-issuer-kid', 'forgery', 'A genuine EdDSA signature next to an ML-DSA-65 signature made by an attacker key and written under the issuer key id pq-1: the signer set is right, the signature does not verify under the key of the issuer', DUAL, env(P1, signed([K('ed-1'), K('pq-attacker', { kid: 'pq-1' })])), false, 'BAD_SIGNATURE'),
  v('reject-attacker-classical-signature-under-issuer-kid', 'forgery', 'A forged EdDSA signature made by an attacker key and written under the issuer key id ed-1, next to a genuine ML-DSA-65 signature: a signature that does not verify under the key of the issuer. A real quantum attacker would make one that does verify, which no vector can show', DUAL, env(P1, signed([K('ed-attacker', { kid: 'ed-1' }), K('pq-1')])), false, 'BAD_SIGNATURE'),
  v('reject-unknown-algorithm-entry', 'unknown-alg', 'Both required signatures valid, plus an entry with an algorithm this policy does not know (ML-DSA-87)', DUAL, env(P1, [ed, pq, { alg: 'ML-DSA-87', kid: 'pq-87', sig: pq.sig }]), false, 'UNKNOWN_ALG'),
  v('reject-alg-none', 'unknown-alg', 'An entry with alg "none" and an empty signature next to valid ones', DUAL, env(P1, [ed, pq, { alg: 'none', kid: 'none', sig: '' }]), false, 'UNKNOWN_ALG'),
  v('reject-algorithm-label-in-other-case', 'unknown-alg', 'The EdDSA signature is valid for the proper label, only the algorithm label is written eddsa: labels are compared exactly', DUAL, env(P1, [{ ...ed, alg: 'eddsa' }, pq]), false, 'UNKNOWN_ALG'),
  v('reject-duplicate-algorithm', 'duplicate', 'Two EdDSA entries to look like two signatures; no ML-DSA-65', DUAL, env(P1, signed([K('ed-1'), K('ed-1')])), false, 'DUPLICATE_ALG'),
  v('reject-duplicate-algorithm-with-all-required-present', 'duplicate', 'Both required signatures valid, plus a second valid EdDSA entry, every signature made over the signer set as presented: the same algorithm twice is refused even when nothing is missing', DUAL, env(P1, signed([K('ed-1'), K('pq-1'), K('ed-1')])), false, 'DUPLICATE_ALG'),
  v('reject-eddsa-signature-relabelled-as-mldsa', 'relabel', 'The EdDSA signature bytes placed under the algorithm label ML-DSA-65', DUAL, env(P1, [ed, { alg: 'ML-DSA-65', kid: 'pq-1', sig: ed.sig }]), false, 'BAD_SIGNATURE'),
  v('reject-kid-of-other-algorithm', 'relabel', 'An ML-DSA-65 entry that points at the EdDSA key id', DUAL, env(P1, signed([K('ed-1'), K('pq-1', { kid: 'ed-1' })])), false, 'UNTRUSTED_KEY'),
  v('reject-kid-points-at-another-trusted-key', 'relabel', 'A valid EdDSA signature of key ed-1, made over the signing input of key id ed-2, placed under ed-2: both keys are trusted, the signature belongs to the other one', DUAL, env(P1, signed([K('ed-1', { kid: 'ed-2' }), K('pq-1')])), false, 'BAD_SIGNATURE'),
  v('reject-valid-signature-from-untrusted-key', 'untrusted', 'A valid ML-DSA-65 signature made with a key that is not in the trusted set', DUAL, env(P1, signed([K('ed-1'), K('pq-unknown')])), false, 'UNTRUSTED_KEY'),
  v('reject-extra-entry-with-untrusted-key', 'untrusted', 'Required two valid, plus an extra ES256K entry whose signature is valid but whose key is not trusted: extra entries are not skipped', DUAL, env(P1, signed([K('ed-1'), K('k1-unknown'), K('pq-1')])), false, 'UNTRUSTED_KEY'),
  v('reject-signatures-not-a-list', 'malformed', 'signatures is an object instead of a list', DUAL, { payload: b64(P1), signatures: { ed, pq } }, false, 'MALFORMED'),
  v('reject-no-signatures', 'malformed', 'An empty list of signatures', DUAL, env(P1, []), false, 'MALFORMED'),
  v('reject-base64-with-padding', 'malformed', 'The EdDSA signature written with base64 padding characters', DUAL, env(P1, [{ ...ed, sig: `${ed.sig}==` }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-noncanonical-base64-trailing-bits', 'malformed', 'The EdDSA signature text decodes to the right bytes but its last character carries spare bits that encoding would not produce', DUAL, env(P1, [{ ...ed, sig: nonCanonical(ed.sig) }, pq]), false, 'BAD_SIGNATURE'),
  v('reject-standard-alphabet-in-signature', 'malformed', 'The ML-DSA-65 signature text uses the standard base64 characters plus and slash instead of minus and underscore: a lenient decoder reads the same bytes, a strict one refuses', DUAL, env(P1, [ed, { ...pq, sig: standardAlphabet(pq.sig) }]), false, 'BAD_SIGNATURE'),
  v('reject-noncanonical-payload-trailing-bits', 'malformed', 'The payload text decodes to the signed bytes but its last character carries spare bits that encoding would not produce', DUAL, { payload: nonCanonical(b64(P1)), signatures: [ed, pq] }, false, 'MALFORMED'),
  v('reject-standard-alphabet-in-payload', 'malformed', 'The payload text uses plus and slash instead of minus and underscore and decodes to the signed bytes in a lenient decoder', DUAL, { payload: standardAlphabet(b64(P3)), signatures: signed([K('ed-1'), K('pq-1')], P3) }, false, 'MALFORMED'),
  v('reject-base64-standard-alphabet', 'malformed', 'The payload text contains a character that is not in the base64url alphabet (a plus sign)', DUAL, { payload: Buffer.from(P1).toString('base64').replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/') + '+', signatures: [ed, pq] }, false, 'MALFORMED'),
  // Agility: a lattice signature next to a classical one is what ML-DSA-65 stands for, and the advice in the initial assessment of the Cryptography Incident Review Group of 30 November 2026 (cirg.org/statements/1) is to
  // combine schemes of different mathematical foundations and to be able to replace one quickly. These vectors show a hash-based third family, and the withdrawal of trust in one.
  v('accept-three-families-under-classical-and-lattice', 'agility', 'EdDSA, ML-DSA-65 and SLH-DSA all valid, the policy asks for the classical and the lattice signature: the hash-based one is a valid extra', CL_LAT, env(P1, [edT, pqT, slhT]), true, 'OK'),
  v('accept-three-families-under-classical-and-hash', 'agility', 'The same receipt under a policy that asks for the classical and the hash-based signature', CL_HASH, env(P1, [edT, pqT, slhT]), true, 'OK'),
  v('accept-three-families-under-lattice-and-hash', 'agility', 'The same receipt under a policy that asks for the lattice and the hash-based signature, with no classical one required', LAT_HASH, env(P1, [edT, pqT, slhT]), true, 'OK'),
  v('accept-classical-and-hash-only-receipt', 'agility', 'A receipt that was made with a classical and a hash-based signature only, under the policy that asks for exactly those', CL_HASH, env(P1, [edS, slhS]), true, 'OK'),
  v('accept-lattice-withdrawn-its-signature-is-valid', 'agility', 'Control: trust in ML-DSA-65 is withdrawn, its entry is still in the receipt and its signature is valid, the policy asks for the classical and the hash-based signature; this also passes when the withdrawal is ignored, it only guards that nothing breaks', CL_HASH, env(P1, [edT, pqT, slhT]), true, 'OK', ['ML-DSA-65']),
  v('accept-lattice-withdrawn-its-signature-is-garbage', 'agility', 'Trust in ML-DSA-65 is withdrawn and its signature is broken: it is not looked at, because it is bound by the signer set but not counted', CL_HASH, env(P1, [edT, flipped(pqT, 10), slhT]), true, 'OK', ['ML-DSA-65']),
  v('accept-withdrawn-entry-under-a-key-id-nobody-trusts', 'agility', 'Trust in ML-DSA-65 is withdrawn: the key id of that entry is not looked at either, here it is a key that is not in the trusted set', CL_HASH, env(P1, signed([K('ed-1'), K('pq-unknown'), K('slh-1')])), true, 'OK', ['ML-DSA-65']),
  v('reject-withdrawn-lattice-signature-text-with-padding', 'agility', 'Trust in ML-DSA-65 is withdrawn: its signature bytes are not checked, but the text of the signature must still be canonical base64url, here it has padding', CL_HASH, env(P1, [edT, { ...pqT, sig: pqT.sig + '==' }, slhT]), false, 'BAD_SIGNATURE', ['ML-DSA-65']),
  v('reject-bad-classical-signature-while-lattice-is-withdrawn', 'agility', 'Trust in ML-DSA-65 is withdrawn: that does not loosen anything else, a broken EdDSA signature is still refused', CL_HASH, env(P1, [flipped(edT, 3), pqT, slhT]), false, 'BAD_SIGNATURE', ['ML-DSA-65']),
  v('reject-hash-required-but-receipt-has-none', 'downgrade', 'Policy asks for the classical and the hash-based signature, the receipt carries a classical and a lattice signature only', CL_HASH, env(P1, signed([K('ed-1'), K('pq-1')])), false, 'MISSING_REQUIRED_ALG'),
  v('reject-hash-signature-flipped-bit', 'tamper', 'EdDSA valid, one bit of the SLH-DSA signature flipped', CL_HASH, env(P1, [edS, flipped(slhS, 20)]), false, 'BAD_SIGNATURE'),
  v('reject-hash-signature-truncated', 'tamper', 'The SLH-DSA signature is one byte short', CL_HASH, env(P1, [edS, { ...slhS, sig: b64(Buffer.from(slhS.sig, 'base64url').subarray(0, -1)) }]), false, 'BAD_SIGNATURE'),
  v('reject-hash-signature-relabelled-as-lattice', 'relabel', 'An SLH-DSA signature made under the label ML-DSA-65 and the key id of the lattice key', CL_LAT, env(P1, signed([K('ed-1'), K('slh-1', { alg: 'ML-DSA-65', kid: 'pq-1' })])), false, 'BAD_SIGNATURE'),
]

const file = {
  format: 'pq-receipt-vectors',
  version: '0.3.5',
  policy: 'strict-v1 (see METHOD.md)',
  signingPrefix: SIGNING_PREFIX,
  knownAlgs: ['EdDSA', 'ES256K', 'ML-DSA-65', 'SLH-DSA-SHA2-128s'],
  testKeys: 'derivable from the labels: seed = sha256("pq-receipt-vectors/test-key/" + label); the keys protect nothing',
  trusted,
  vectors,
}
const text = JSON.stringify(file, null, 2) + '\n'
// Two valid receipts for the attack battery (battery/targets/ours.mjs): the second one is there so that parts of another valid receipt can be spliced in.
const FIXTURE_OUT = path.join(here, '..', 'battery', 'fixtures', 'ours.json')
const fixtureText = JSON.stringify({ about: 'Two valid receipts of strict-v1 for the attack battery (EdDSA and ML-DSA-65 required, ES256K an extra), signed with the public test keys of this repository.', policy: { require: DUAL }, trusted, receipts: [env(P1, signed([K('ed-1'), K('k1-1'), K('pq-1')])), env(P2, signed([K('ed-1'), K('k1-1'), K('pq-1')], P2))] }, null, 2) + '\n'
const read = (file) => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n') : null)
if (process.argv.includes('--check')) {
  const same = read(OUT) === text && read(FIXTURE_OUT) === fixtureText
  console.log(same ? 'the committed vectors and battery fixture are exactly what the generator produces' : 'DIFFERENT: the committed vectors or battery fixture are not what the generator produces')
  process.exit(same ? 0 : 1)
}
fs.mkdirSync(path.dirname(FIXTURE_OUT), { recursive: true })
fs.writeFileSync(OUT, text)
fs.writeFileSync(FIXTURE_OUT, fixtureText)
console.log('wrote', vectors.length, 'vectors,', Buffer.byteLength(text), 'bytes, and the battery fixture')
