// Target: pqam (https://github.com/eltociear/pqam, written for commit 72f3750), attacked through verifyBy on a receipt object.
// Usage: node battery/run.mjs --target pqam --pqam <path to a copy of pqam whose dependencies are installed>
// Run it in a throwaway environment: it executes the code of another project.
//
// How pqam maps onto the battery (the mapping was suggested by its author):
//  - verifyBy(obj, keys) takes the list of keys that must sign (hybrid-AND). Every listed key must sign, a signer that is not listed is refused, an unknown algorithm is refused,
//    and so is a duplicate key id. The declared policy of the target is therefore: both algorithms required, duplicates and unknown algorithms refused.
//  - pqam builds its own signed message from the body and the kids of the key list, so the signing hook signs over the kids of the key list, not over the entries as presented.
//  - Whether the text of a signature is strictly canonical is not part of what pqam declares, so strictEncoding is false: those attacks are only reported, not judged.
import crypto from 'node:crypto'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const seed = (label) => new Uint8Array(crypto.createHash('sha256').update(`battery-pqam/${label}`).digest())
const clone = (x) => JSON.parse(JSON.stringify(x))

export default async function target(options = {}) {
  if (!options.pqam || options.pqam === true) throw new Error('give the path of a copy of pqam with --pqam')
  const dir = path.resolve(options.pqam)
  const load = async (file) => import(pathToFileURL(path.join(dir, 'src', file)).href)
  const { sign, verifyBy, signerFromSeed, publicKey, kid, hash, signingMessage, body, b64u } = await load('objects.mjs')
  const { ALGS } = await load('algs.mjs')

  const issuer = { ed: signerFromSeed('Ed25519', seed('ed')), ml: signerFromSeed('ML-DSA-65', seed('ml')) }
  const attacker = { Ed25519: signerFromSeed('Ed25519', seed('ed-attacker')), 'ML-DSA-65': signerFromSeed('ML-DSA-65', seed('ml-attacker')) }
  const keys = [publicKey(issuer.ed), publicKey(issuer.ml)]
  const keyIds = keys.map((k) => kid(k.alg, k.pub))
  const signerOf = new Map([[keyIds[0], issuer.ed], [keyIds[1], issuer.ml]])

  const make = (amount, at) => ({ v: 'pqam/0.1', type: 'receipt', mandate: crypto.createHash('sha256').update('mandate').digest('hex'), payment: { payee: 'eip155:9800:0x0000000000000000000000000000000000004057', asset: 'eip155:9800/erc20:0x97143B771D34ddb9130b807b135Ae675A5a963CA', amount, status: 'paid' }, window_used: amount, at })
  const receipts = [sign(make('80000000', 1797000000), [issuer.ed, issuer.ml]), sign(make('90000000', 1797000100), [issuer.ed, issuer.ml])]

  const parse = (payload) => { try { return JSON.parse(payload.toString('utf8')) } catch { return null } }
  const codec = {
    decode: (n) => ({ payload: Buffer.from(JSON.stringify(body(n))), entries: n.sig.map((e) => ({ alg: e.alg, kid: e.kid, sig: Buffer.from(b64u.dec(e.sig)), key: e.kid })) }),
    encode: (m) => ({ ...(parse(m.payload) ?? {}), sig: m.entries.map((e) => ({ alg: e.alg, kid: e.kid, sig: b64u.enc(e.sig) })) }),
    payloadEdits(m) {
      const base = parse(m.payload)
      const edit = (label, change) => { const x = clone(base); change(x); return { label, model: { ...m, payload: Buffer.from(JSON.stringify(x)) } } }
      return [
        edit('the amount changed', (x) => { x.payment.amount += '1' }),
        edit('the payee changed', (x) => { x.payment.payee = 'eip155:9800:0x0000000000000000000000000000000000004058' }),
        edit('the status changed', (x) => { x.payment.status = 'refused' }),
        edit('a field that pqam/0.1 does not define added', (x) => { x.extra = 1 }),
        edit('the time changed', (x) => { x.at += 1 }),
      ]
    },
    encodingVariants(m, i) {
      const base = this.encode(m)
      const text = base.sig[i].sig
      const out = []
      const add = (label, sig) => { const n = clone(base); n.sig[i].sig = sig; out.push({ label: `entry ${i} (${m.entries[i].alg}): ${label}`, native: n }) }
      add('signature text with padding', text + '=')
      const standard = text.replaceAll('-', '+').replaceAll('_', '/')
      if (standard !== text) add('signature text in the standard alphabet', standard)
      return out
    },
    structural(n) {
      const out = []
      const add = (label, change) => { const x = clone(n); change(x); out.push({ label, native: x }) }
      add('sig is an object', (x) => { x.sig = {} })
      add('sig is null', (x) => { x.sig = null })
      add('sig is a string', (x) => { x.sig = 'x' })
      add('sig is missing', (x) => { delete x.sig })
      add('an entry is null', (x) => { x.sig[0] = null })
      add('an entry has alg null', (x) => { x.sig[0].alg = null })
      add('an entry has sig as a number', (x) => { x.sig[0].sig = 5 })
      add('an entry has kid as a list', (x) => { x.sig[0].kid = ['x'] })
      add('an entry has no sig', (x) => { delete x.sig[0].sig })
      add('an entry has an extra field', (x) => { x.sig[0].extra = 1 })
      add('payment is missing', (x) => { delete x.payment })
      add('the type is another one', (x) => { x.type = 'invoice' })
      return out
    },
    noops(n) {
      const reorder = (o) => Object.fromEntries(Object.entries(o).reverse())
      const x = reorder(n)
      x.payment = reorder(n.payment)
      x.sig = n.sig.map(reorder)
      return [{ label: 'keys written in the other order', native: x }]
    },
  }

  // The signing hook: every entry is made valid for the receipt as presented, over the kids of the key list (that is what pqam signs over).
  function resign(model) {
    const obj = parse(model.payload)
    if (!obj) return codec.encode(model)
    const digest = hash(obj)
    const message = signingMessage('receipt', digest, keyIds)
    return codec.encode({ ...model, entries: model.entries.map((e) => {
      const own = signerOf.get(e.key)
      if (!own) return e // an entry that no key stands behind keeps what it has
      const signer = e.signAs === 'attacker' ? attacker[own.alg] : own
      return { ...e, sig: Buffer.from(ALGS[signer.alg].sign(message, signer.secretKey)) }
    }) })
  }

  const policy = { require: ['Ed25519', 'ML-DSA-65'], strictEncoding: false }
  return { name: 'pqam (verifyBy on a receipt)', codec, receipts, policy, resign, verify: (native) => { const r = verifyBy(native, keys); return { accept: r.ok === true, reason: r.code } } }
}
