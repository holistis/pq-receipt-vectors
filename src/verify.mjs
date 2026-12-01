// Reference verifier for the "strict" policy of these vectors. It uses only the cryptography that ships with Node (OpenSSL), no dependencies.
// It exists to make the vectors executable and to show that they can be passed; it is not a library to ship. The policy is written in METHOD.md.
import crypto from 'node:crypto'

export const SIGNING_PREFIX = 'x402-pq-vectors/v1'
export const KNOWN_ALGS = ['EdDSA', 'ES256K', 'ML-DSA-65', 'SLH-DSA-SHA2-128s']
const MAX_SIGNATURES = 8
const MAX_PAYLOAD_TEXT = 1048576 // characters of base64url, so the work done before the first cheap refusal has a bound
const MAX_SIGNATURE_TEXT = 16384 // an ML-DSA-65 signature is 4412 characters, an SLH-DSA-SHA2-128s signature 10475
const KID_FORMAT = /^[A-Za-z0-9._-]{1,64}$/ // no line feed, so the fields of the signing input cannot slide into each other

// Strict base64url: only the URL alphabet, no padding, and the text must be what encoding the bytes gives back (no spare bits).
export function decodeB64u(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('not base64url')
  const bytes = Buffer.from(text, 'base64url')
  if (bytes.toString('base64url') !== text) throw new Error('not canonical base64url')
  return bytes
}

// The signer set of a receipt: every entry as "alg:kid", sorted by byte value (the default sort of these ASCII strings), joined with commas. Every signature covers it, so a signature made for a hybrid receipt
// stops verifying the moment another entry is taken away, added or relabelled. Without it, a verifier that is handed one half of a hybrid accepts that half alone.
export function signerSet(entries) {
  return entries.map((e) => `${e.alg}:${e.kid}`).sort().join(',')
}

// What one signature covers: a fixed label, the algorithm, the key id, the signer set, then the payload bytes. Binding alg and kid stops one signature being passed off under another label.
export function signingInput(alg, kid, set, payload) {
  return Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\n${alg}\n${kid}\n${set}\n`, 'utf8'), payload])
}

// The key a trusted entry stands for, or null when the entry cannot be used: not exactly canonical DER, or a key of another type than the label says.
const KEY_TYPE = {
  EdDSA: (key) => key.asymmetricKeyType === 'ed25519',
  ES256K: (key) => key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'secp256k1',
  'ML-DSA-65': (key) => key.asymmetricKeyType === 'ml-dsa-65',
  'SLH-DSA-SHA2-128s': (key) => key.asymmetricKeyType === 'slh-dsa-sha2-128s',
}
export function trustedKey(entry) {
  try {
    const der = decodeB64u(entry.spki)
    const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' })
    if (!key.export({ type: 'spki', format: 'der' }).equals(der)) return null
    return KEY_TYPE[entry.alg](key) ? key : null
  } catch { return null }
}

function checkSignature(alg, key, message, signature) {
  if (alg === 'EdDSA') return crypto.verify(null, message, key, signature)
  if (alg === 'ES256K') return crypto.verify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, signature)
  if (alg === 'ML-DSA-65') return crypto.verify(null, message, key, signature) // pure ML-DSA, empty context
  if (alg === 'SLH-DSA-SHA2-128s') return crypto.verify(null, message, key, signature) // pure SLH-DSA, empty context
  return false
}

const reject = (reason) => ({ accept: false, reason })

// A wrong policy or trusted set is a mistake of the caller, not of the receipt. It must never turn into an accept, so it throws instead of returning.
function readPolicy(trusted, policy) {
  if (!trusted || typeof trusted !== 'object' || Array.isArray(trusted)) throw new TypeError('trusted must be an object of key ids')
  if (!policy || typeof policy !== 'object' || !Array.isArray(policy.require) || !policy.require.every((a) => typeof a === 'string')) throw new TypeError('policy.require must be an array of algorithm names')
  // distrust: algorithms whose trust has been withdrawn (for instance after a break). An entry of such an algorithm is still part of the signer set, but its signature is neither
  // checked nor counted. A name that is not a known algorithm is a typo, and a typo must not switch anything silently.
  const distrust = Object.hasOwn(policy, 'distrust') && policy.distrust !== undefined ? policy.distrust : [] // an own field only: a polluted Object.prototype must not switch the check of extras off
  if (!Array.isArray(distrust) || !distrust.every((a) => KNOWN_ALGS.includes(a))) throw new TypeError('policy.distrust must be an array of known algorithm names')
  if (distrust.some((a) => policy.require.includes(a))) throw new TypeError('policy.require and policy.distrust name the same algorithm')
  return { required: [...policy.require], distrust: [...distrust] }
}

// envelope: { payload, signatures: [{ alg, kid, sig }] } (all text is base64url where it is bytes)
// trusted: { kid: { alg, spki } }   policy: { require: [alg, ...], distrust?: [alg, ...] }
export function verifyReceipt(envelope, trusted, policy) {
  const { required, distrust } = readPolicy(trusted, policy)
  try { return decide(envelope, trusted, required, distrust) } catch { return reject('MALFORMED') } // a hostile envelope that makes the code throw is refused
}

function decide(envelope, trusted, required, distrust) {
  const list = envelope && typeof envelope === 'object' ? envelope.signatures : null
  if (!Array.isArray(list)) return reject('MALFORMED')
  const count = list.length
  if (count < 1 || count > MAX_SIGNATURES) return reject('MALFORMED')
  const payloadText = envelope.payload
  if (typeof payloadText !== 'string' || payloadText.length > MAX_PAYLOAD_TEXT) return reject('MALFORMED')
  let payload
  try { payload = decodeB64u(payloadText) } catch { return reject('MALFORMED') }
  const entries = [] // every field is read once, so what is checked is what is used
  for (let i = 0; i < count; i++) {
    const s = list[i]
    if (!s || typeof s !== 'object') return reject('MALFORMED')
    const alg = s.alg, kid = s.kid, sig = s.sig
    if (typeof alg !== 'string' || typeof kid !== 'string' || typeof sig !== 'string') return reject('MALFORMED')
    if (!KID_FORMAT.test(kid) || sig.length > MAX_SIGNATURE_TEXT) return reject('MALFORMED')
    if (!KNOWN_ALGS.includes(alg)) return reject('UNKNOWN_ALG') // an algorithm we do not know is never skipped
    entries.push({ alg, kid, sig })
  }
  const algs = entries.map((e) => e.alg)
  if (new Set(algs).size !== algs.length) return reject('DUPLICATE_ALG')
  for (const need of required) if (!algs.includes(need)) return reject('MISSING_REQUIRED_ALG')
  const set = signerSet(entries)
  for (const e of entries) {
    if (distrust.includes(e.alg)) { // withdrawn: the entry is bound by the signer set, its key id and its bytes are not looked at, but its text must still be canonical base64url
      try { decodeB64u(e.sig) } catch { return reject('BAD_SIGNATURE') }
      continue
    }
    const known = Object.prototype.hasOwnProperty.call(trusted, e.kid) ? trusted[e.kid] : null
    if (!known || typeof known !== 'object' || known.alg !== e.alg) return reject('UNTRUSTED_KEY')
    const key = trustedKey(known)
    if (!key) return reject('UNTRUSTED_KEY')
    let ok = false
    try { ok = checkSignature(e.alg, key, signingInput(e.alg, e.kid, set, payload), decodeB64u(e.sig)) } catch { ok = false }
    if (!ok) return reject('BAD_SIGNATURE') // every signature that is present must verify, not only the required ones
  }
  return { accept: true, reason: 'OK' }
}
