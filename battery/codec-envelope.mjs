// The codec for the toy envelope of these vectors: { payload: base64url, signatures: [{ alg, kid, sig: base64url }] }.
// It is the example of what a project writes to put its own format into the battery.
const b64u = (bytes) => Buffer.from(bytes).toString('base64url')
const clone = (x) => JSON.parse(JSON.stringify(x))
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

export const codec = {
  decode: (n) => ({ payload: Buffer.from(n.payload, 'base64url'), entries: n.signatures.map((s) => ({ alg: s.alg, kid: s.kid, sig: Buffer.from(s.sig, 'base64url'), key: s.kid })) }),
  encode: (m) => ({ payload: b64u(m.payload), signatures: m.entries.map((e) => ({ alg: e.alg, kid: e.kid, sig: b64u(e.sig) })) }),

  encodingVariants(m, i) {
    const base = this.encode(m)
    const text = base.signatures[i].sig
    const variants = []
    const make = (label, sig) => { const n = clone(base); n.signatures[i].sig = sig; variants.push({ label: `entry ${i} (${m.entries[i].alg}): ${label}`, native: n }) }
    make('signature text with padding', `${text}==`)
    const standard = text.replaceAll('-', '+').replaceAll('_', '/')
    if (standard !== text) make('signature text in the standard alphabet', standard)
    const last = ALPHABET.indexOf(text.at(-1))
    const spare = text.slice(0, -1) + ALPHABET[last ^ 1]
    if (last >= 0 && Buffer.from(spare, 'base64url').equals(Buffer.from(text, 'base64url'))) make('signature text with spare bits set', spare)
    return variants
  },

  payloadEncodingVariants(m) {
    const base = this.encode(m)
    const text = base.payload
    const variants = []
    const make = (label, payload) => { const n = clone(base); n.payload = payload; variants.push({ label: `payload text ${label}`, native: n }) }
    if (text.length % 4 !== 0) make('with padding', text + '='.repeat(4 - (text.length % 4)))
    const standard = text.replaceAll('-', '+').replaceAll('_', '/')
    if (standard !== text) make('in the standard alphabet', standard)
    const last = ALPHABET.indexOf(text.at(-1))
    const spare = text.slice(0, -1) + ALPHABET[last ^ 1]
    if (last >= 0 && Buffer.from(spare, 'base64url').equals(Buffer.from(text, 'base64url'))) make('with spare bits set', spare)
    return variants
  },

  structural(n) {
    const out = []
    const add = (label, change) => { const x = clone(n); change(x); out.push({ label, native: x }) }
    add('signatures is an object', (x) => { x.signatures = {} })
    add('signatures is null', (x) => { x.signatures = null })
    add('signatures is a string', (x) => { x.signatures = 'x' })
    add('signatures is missing', (x) => { delete x.signatures })
    add('payload is missing', (x) => { delete x.payload })
    add('payload is a number', (x) => { x.payload = 5 })
    add('an entry is null', (x) => { x.signatures[0] = null })
    add('an entry has alg null', (x) => { x.signatures[0].alg = null })
    add('an entry has sig as a number', (x) => { x.signatures[0].sig = 5 })
    add('an entry has kid as a list', (x) => { x.signatures[0].kid = ['x'] })
    add('an entry has no sig', (x) => { delete x.signatures[0].sig })
    return out
  },

  noops(n) {
    const reorder = (o) => Object.fromEntries(Object.entries(o).reverse())
    const x = reorder(n)
    x.signatures = n.signatures.map(reorder)
    return [{ label: 'keys written in the other order', native: x }]
  },
}
