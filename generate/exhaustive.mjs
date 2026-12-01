// Every combination inside fixed bounds, against an oracle that is written from METHOD.md and shares no code with src/verify.mjs.
//   Receipts: for each of three algorithms (EdDSA, ML-DSA-65, SLH-DSA-SHA2-128s) one of five states of its entry: absent, valid, bad (a bit of the signature flipped),
//   untrusted (a valid signature of a key that is not in the trusted set, under another key id) or empty (an empty signature text): 5 x 5 x 5 = 125 receipts.
//   Policies: every algorithm is either required, distrusted or free: 3 x 3 x 3 = 27 policies. Every receipt under every policy: 3375 cases.
// The verifier gives accept or refuse (and a reason). The oracle says what METHOD.md demands. A difference in accept or refuse is a failure; a difference in the reason is reported.
// The oracle is tested too: a verifier that accepts everything and one that refuses everything must both be found out, or the run fails.
// Usage: node exhaustive.mjs [--verifier path/to/verify.mjs]
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js'
import { ed25519 } from '@noble/curves/ed25519.js'

const here = path.dirname(fileURLToPath(import.meta.url))
const vectors = JSON.parse(fs.readFileSync(path.join(here, '..', 'vectors', 'receipt-policy-v1.json'), 'utf8'))
const PREFIX = 'x402-pq-vectors/v1'
export const ALGS = ['EdDSA', 'ML-DSA-65', 'SLH-DSA-SHA2-128s']
export const STATES = ['absent', 'valid', 'bad', 'untrusted', 'empty']
const TRUSTED_KID = { EdDSA: 'ed-1', 'ML-DSA-65': 'pq-1', 'SLH-DSA-SHA2-128s': 'slh-1' }
const OTHER_KID = { EdDSA: 'ed-x', 'ML-DSA-65': 'pq-x', 'SLH-DSA-SHA2-128s': 'slh-x' }
const PAYLOAD = Buffer.from('{"v":1,"resource":"https://example.test/report/42","amount":"10000"}')
const sha = (text) => crypto.createHash('sha256').update(text).digest()
const seed32 = (label) => new Uint8Array(sha(`pq-receipt-vectors/test-key/${label}`))
const seed48 = (label) => new Uint8Array(Buffer.concat([sha(`pq-receipt-vectors/test-key/${label}/a`), sha(`pq-receipt-vectors/test-key/${label}/b`).subarray(0, 16)]))

const signers = {
  EdDSA: (label) => { const seed = seed32(label); return (message) => ed25519.sign(message, seed) },
  'ML-DSA-65': (label) => { const { secretKey } = ml_dsa65.keygen(seed32(label)); return (message) => ml_dsa65.sign(message, secretKey, { extraEntropy: false }) },
  'SLH-DSA-SHA2-128s': (label) => { const { secretKey } = slh_dsa_sha2_128s.keygen(seed48(label)); return (message) => slh_dsa_sha2_128s.sign(message, secretKey, { extraEntropy: false }) },
}
// the signing key of an entry is named by its key id label, which is the label of the test key (the untrusted ones are not in the trusted set)
const signerLabel = (kid) => kid

export function buildCases() {
  const signCache = new Map()
  const signed = (alg, kid, set) => {
    const key = `${alg}|${kid}|${set}`
    if (!signCache.has(key)) {
      const message = Buffer.concat([Buffer.from(`${PREFIX}\n${alg}\n${kid}\n${set}\n`), PAYLOAD])
      signCache.set(key, Buffer.from(signers[alg](signerLabel(kid))(message)))
    }
    return signCache.get(key)
  }
  const receipts = []
  for (const a of STATES) for (const b of STATES) for (const c of STATES) {
    const states = { EdDSA: a, 'ML-DSA-65': b, 'SLH-DSA-SHA2-128s': c }
    const presented = ALGS.filter((alg) => states[alg] !== 'absent').map((alg) => ({ alg, state: states[alg], kid: states[alg] === 'untrusted' ? OTHER_KID[alg] : TRUSTED_KID[alg] }))
    const set = presented.map((e) => `${e.alg}:${e.kid}`).sort().join(',')
    const signatures = presented.map((e) => {
      let sig = e.state === 'empty' ? Buffer.alloc(0) : signed(e.alg, e.kid, set)
      if (e.state === 'bad') { sig = Buffer.from(sig); sig[3] ^= 1 }
      return { alg: e.alg, kid: e.kid, sig: sig.toString('base64url') }
    })
    receipts.push({ states, envelope: { payload: PAYLOAD.toString('base64url'), signatures } })
  }
  const policies = []
  const ROLES = ['free', 'require', 'distrust']
  for (const a of ROLES) for (const b of ROLES) for (const c of ROLES) {
    const roles = { EdDSA: a, 'ML-DSA-65': b, 'SLH-DSA-SHA2-128s': c }
    const require = ALGS.filter((alg) => roles[alg] === 'require')
    const distrust = ALGS.filter((alg) => roles[alg] === 'distrust')
    policies.push({ roles, policy: distrust.length ? { require, distrust } : { require } })
  }
  return { receipts, policies, trusted: vectors.trusted }
}

// What METHOD.md demands, step by step, for receipts that are well formed (every case here is). No code of the verifier is used.
export function oracle(states, roles) {
  const present = ALGS.filter((alg) => states[alg] !== 'absent')
  if (present.length < 1) return { accept: false, reason: 'MALFORMED' }
  if (ALGS.some((alg) => roles[alg] === 'require' && states[alg] === 'absent')) return { accept: false, reason: 'MISSING_REQUIRED_ALG' }
  for (const alg of present) {
    if (roles[alg] === 'distrust') continue // bound by the signer set, neither checked nor counted
    if (states[alg] === 'untrusted') return { accept: false, reason: 'UNTRUSTED_KEY' }
    if (states[alg] === 'bad' || states[alg] === 'empty') return { accept: false, reason: 'BAD_SIGNATURE' }
  }
  return { accept: true, reason: 'OK' }
}

export function judge(verifyReceipt, cases) {
  let compared = 0, verdictMismatches = 0, reasonMismatches = 0
  const examples = []
  for (const r of cases.receipts) for (const p of cases.policies) {
    compared++
    let got
    try { got = verifyReceipt(r.envelope, cases.trusted, p.policy) } catch (error) { got = { accept: false, reason: 'THROWS' } }
    const want = oracle(r.states, p.roles)
    if (got.accept !== want.accept) { verdictMismatches++; if (examples.length < 5) examples.push({ states: r.states, roles: p.roles, want, got }) }
    else if (got.reason !== want.reason) reasonMismatches++
  }
  return { compared, verdictMismatches, reasonMismatches, examples }
}

async function main() {
  const args = process.argv.slice(2)
  const verifierPath = args.includes('--verifier') ? path.resolve(args[args.indexOf('--verifier') + 1]) : path.join(here, '..', 'src', 'verify.mjs')
  const { verifyReceipt } = await import(pathToFileURL(verifierPath).href)
  const cases = buildCases()
  // the oracle and the construction of the cases are tested first: a verifier that accepts everything, and one that refuses everything, must be found out
  const acceptAll = judge(() => ({ accept: true, reason: 'OK' }), cases), refuseAll = judge(() => ({ accept: false, reason: 'BAD_SIGNATURE' }), cases)
  const oracleAccepts = cases.receipts.flatMap((r) => cases.policies.map((p) => oracle(r.states, p.roles).accept)).filter(Boolean).length
  if (acceptAll.verdictMismatches === 0 || refuseAll.verdictMismatches === 0 || oracleAccepts === 0 || oracleAccepts === acceptAll.compared) { console.log('STOP: the oracle does not tell good verifiers from bad ones, so the run says nothing'); process.exit(2) }
  const result = judge(verifyReceipt, cases)
  if (result.compared !== 3375) { console.log(`STOP: expected 3375 cases, built ${result.compared}`); process.exit(2) }
  console.log(`${result.compared} cases (${cases.receipts.length} receipts x ${cases.policies.length} policies), ${oracleAccepts} of them to be accepted: verdict differs from the oracle in ${result.verdictMismatches}, reason differs in ${result.reasonMismatches}`)
  for (const e of result.examples) console.log('  example:', JSON.stringify(e))
  process.exit(result.verdictMismatches ? 1 : 0)
}
if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) await main()
