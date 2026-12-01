// A toy format with HMAC "signatures", so that the battery can be tested without any post-quantum library: a verifier with a chosen defect, and a correct one.
// The receipt has the shape of the envelope of these vectors, three entries (A and C required, B optional), and the same codec is used.
// It is test equipment for the battery, not a signature scheme.
import crypto from 'node:crypto'

const SECRETS = { 'key-a': 'secret-a', 'key-b': 'secret-b', 'key-c': 'secret-c' }
const KNOWN = ['A', 'B', 'C']
const mac = (kid, input) => crypto.createHmac('sha256', SECRETS[kid]).update(input).digest()
const setOf = (entries) => entries.map((e) => `${e.alg}:${e.kid}`).sort().join(',')
const input = (alg, kid, set, payload, bindPayload = true) => Buffer.concat([Buffer.from(`toy\n${alg}\n${kid}\n${set === null ? '' : set + '\n'}`), bindPayload ? payload : Buffer.alloc(0)])

export function makeReceipt(payloadText, { bindSet = true, bindPayload = true } = {}) {
  const payload = Buffer.from(payloadText)
  const specs = [['A', 'key-a'], ['B', 'key-b'], ['C', 'key-c']]
  const set = bindSet ? setOf(specs.map(([alg, kid]) => ({ alg, kid }))) : null
  return { payload: payload.toString('base64url'), signatures: specs.map(([alg, kid]) => ({ alg, kid, sig: mac(kid, input(alg, kid, set, payload, bindPayload)).toString('base64url') })) }
}

// The signing hook of the toy: every entry is made valid for the receipt as presented, with the key the entry came from (entry.key), or with a key nobody trusts (entry.signAs).
export function makeResigner({ bindSet = true, bindPayload = true } = {}) {
  return (model) => {
    const set = bindSet ? setOf(model.entries) : null
    return { payload: model.payload.toString('base64url'), signatures: model.entries.map((e) => {
      const known = e.key in SECRETS
      const sig = !known ? e.sig : e.signAs === 'attacker' ? crypto.createHmac('sha256', 'attacker').update(input(e.alg, e.kid, set, model.payload, bindPayload)).digest() : mac(e.key, input(e.alg, e.kid, set, model.payload, bindPayload))
      return { alg: e.alg, kid: e.kid, sig: Buffer.from(sig).toString('base64url') }
    }) }
  }
}

// flags switch one defect on at a time. The default is a correct verifier for the policy { require: ['A', 'C'] }.
export function makeVerifier(flags = {}) {
  const f = { requireAll: true, refuseUnknown: true, refuseDuplicates: true, strictEncoding: true, bindSet: true, checkKid: true, orderDependent: false, crashOnNull: false, checkPayload: true, skipOptional: false, ...flags }
  return (native, policy = {}) => {
    if (f.crashOnNull && native.signatures.some((s) => s.sig === null)) throw new Error('boom')
    if (!native || !Array.isArray(native.signatures)) return false
    const decode = (text) => {
      if (typeof text !== 'string') throw new Error('not text')
      if (f.strictEncoding && (!/^[A-Za-z0-9_-]*$/.test(text) || Buffer.from(text, 'base64url').toString('base64url') !== text)) throw new Error('not canonical')
      return Buffer.from(text, 'base64')
    }
    let payload
    try { payload = decode(native.payload) } catch { return false }
    const entries = native.signatures
    if (entries.length < 1) return false
    for (const e of entries) if (!e || typeof e.alg !== 'string' || typeof e.kid !== 'string') return false
    if (f.refuseUnknown && entries.some((e) => !KNOWN.includes(e.alg))) return false
    if (f.refuseDuplicates && new Set(entries.map((e) => e.alg)).size !== entries.length) return false
    if (f.requireAll && !['A', 'C'].every((a) => entries.some((e) => e.alg === a))) return false
    if (f.orderDependent && entries[0].alg !== 'A') return false
    const set = f.bindSet ? setOf(entries) : null
    for (const e of entries) {
      if (!KNOWN.includes(e.alg)) continue
      if ((policy.distrust ?? []).includes(e.alg)) { try { decode(e.sig) } catch { return false } continue } // trust withdrawn: bound by the signer set, its bytes not looked at, its text still canonical
      if (f.skipOptional && !['A', 'C'].includes(e.alg)) continue // the defect: the signature of an entry that is not required is not looked at
      const kid = f.checkKid ? e.kid : 'key-' + e.alg.toLowerCase() // the defect: the key id of the entry is not looked at, the key follows from the algorithm
      if (!(kid in SECRETS)) return false
      if (kid !== 'key-' + e.alg.toLowerCase()) return false
      let sig
      try { sig = decode(e.sig) } catch { return false }
      const expected = mac(kid, input(e.alg, kid, set, payload, f.checkPayload))
      if (sig.length !== expected.length || !crypto.timingSafeEqual(sig, expected)) return false
    }
    return true
  }
}
