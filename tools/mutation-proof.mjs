// Test the tester: plant one fault at a time in a copy of the reference verifier and demand that the test suite goes red.
// The copy lives in a temporary folder, so the real files are never touched, even when this run is killed.
// The unchanged suite must be green first, otherwise every fault would look caught. A pattern that is not found is an error, never a silent skip.
// Each fault is also run against the verdicts only (accept or reject, reason ignored): a fault that only the reason codes or the unit tests catch is reported as such,
// because a verifier written elsewhere would only be held to the verdicts.
// Usage: node tools/mutation-proof.mjs
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const MUTATIONS = [
  ['no limit on the number of signatures', ' || count > MAX_SIGNATURES', ''],
  ['an empty list of signatures is allowed', 'count < 1 || ', ''],
  ['base64url text is not checked for spare bits', "if (bytes.toString('base64url') !== text) throw new Error('not canonical base64url')", ''],
  ['an unknown algorithm is not refused', "if (!KNOWN_ALGS.includes(alg)) return reject('UNKNOWN_ALG')", ''],
  ['the same algorithm may appear twice', "if (new Set(algs).size !== algs.length) return reject('DUPLICATE_ALG')", ''],
  ['the same algorithm may appear twice when nothing required is missing', "if (new Set(algs).size !== algs.length) return reject('DUPLICATE_ALG')", "if (new Set(algs).size !== algs.length && !required.every((a) => algs.includes(a))) return reject('DUPLICATE_ALG')"],
  ['required algorithms are not required (downgrade passes)', "for (const need of required) if (!algs.includes(need)) return reject('MISSING_REQUIRED_ALG')", ''],
  ['ES256K is not required even when the policy asks for it', "for (const need of required) if (!algs.includes(need)) return reject('MISSING_REQUIRED_ALG')", "for (const need of required) if (need !== 'ES256K' && !algs.includes(need)) return reject('MISSING_REQUIRED_ALG')"],
  ['an extra signature that does not verify is ignored', "if (!ok) return reject('BAD_SIGNATURE')", "if (!ok && required.includes(e.alg)) return reject('BAD_SIGNATURE')"],
  ['an extra entry with a key that is not trusted is skipped', "if (!known || typeof known !== 'object' || known.alg !== e.alg) return reject('UNTRUSTED_KEY')", "if (!known || typeof known !== 'object' || known.alg !== e.alg) { if (required.includes(e.alg)) return reject('UNTRUSTED_KEY'); continue }"],
  ['a key of another algorithm is accepted for the label', ' || known.alg !== e.alg', ''],
  ['the algorithm and key id are not part of what is signed', '`${SIGNING_PREFIX}\\n${alg}\\n${kid}\\n${set}\\n`', '`${SIGNING_PREFIX}\\n${set}\\n`'],
  ['the signer set is not part of what is signed (a hybrid can be separated)', '`${SIGNING_PREFIX}\\n${alg}\\n${kid}\\n${set}\\n`', '`${SIGNING_PREFIX}\\n${alg}\\n${kid}\\n`'],
  ['the signer set leaves out the key ids', "`${e.alg}:${e.kid}`", "`${e.alg}`"],
  ['the signer set is not sorted, so it depends on the order of the entries', ".sort().join(',')", ".join(',')"],
  ['the signer set covers only the entry itself', 'signingInput(e.alg, e.kid, set, payload), decodeB64u(e.sig)) } catch', 'signingInput(e.alg, e.kid, signerSet([e]), payload), decodeB64u(e.sig)) } catch'],
  ['a signature that fails with the signer set is tried again without it (the first construction)', 'try { ok = checkSignature(e.alg, key, signingInput(e.alg, e.kid, set, payload), decodeB64u(e.sig)) } catch { ok = false }', 'try { ok = checkSignature(e.alg, key, signingInput(e.alg, e.kid, set, payload), decodeB64u(e.sig)) || checkSignature(e.alg, key, Buffer.concat([Buffer.from(`${SIGNING_PREFIX}\\n${e.alg}\\n${e.kid}\\n`), payload]), decodeB64u(e.sig)) } catch { ok = false }'],
  ['ES256K is read as a DER signature', "dsaEncoding: 'ieee-p1363'", "dsaEncoding: 'der'"],
  ['a payload that cannot be decoded becomes an empty payload', "try { payload = decodeB64u(payloadText) } catch { return reject('MALFORMED') }", "try { payload = decodeB64u(payloadText) } catch { payload = Buffer.alloc(0) }"],
  ['an ML-DSA-65 signature always counts as valid', "if (alg === 'ML-DSA-65') return crypto.verify(null, message, key, signature)", "if (alg === 'ML-DSA-65') return true"],
  ['an EdDSA signature always counts as valid', "if (alg === 'EdDSA') return crypto.verify(null, message, key, signature)", "if (alg === 'EdDSA') return true"],
  ['the whole verification is skipped and everything is accepted', 'for (const e of entries) {\n    const known', 'for (const e of []) {\n    const known'],
  ['a signature text with the standard alphabet is read', 'decodeB64u(e.sig))', "Buffer.from(e.sig, 'base64'))"],
  ['the payload text is read leniently (standard alphabet, spare bits)', 'payload = decodeB64u(payloadText)', "payload = Buffer.from(payloadText, 'base64')"],
  ['algorithm labels are compared without regard to case', 'const alg = s.alg, kid = s.kid, sig = s.sig', "const alg = typeof s.alg === 'string' ? (KNOWN_ALGS.find((a) => a.toLowerCase() === s.alg.toLowerCase()) ?? s.alg) : s.alg, kid = s.kid, sig = s.sig"],
  ['any trusted key of the algorithm may verify, not the one the key id names', 'ok = checkSignature(e.alg, key, signingInput(e.alg, e.kid, set, payload), decodeB64u(e.sig))', 'ok = Object.values(trusted).filter((t) => t.alg === e.alg).some((t) => checkSignature(e.alg, trustedKey(t), signingInput(e.alg, e.kid, set, payload), decodeB64u(e.sig)))'],
  ['a trusted key of another type than its label is accepted', 'return KEY_TYPE[entry.alg](key) ? key : null', 'return key'],
  ['the curve of an ES256K key is not checked', " && key.asymmetricKeyDetails?.namedCurve === 'secp256k1'", ''],
  ['a trusted key text with extra bytes after the DER is accepted', "if (!key.export({ type: 'spki', format: 'der' }).equals(der)) return null", ''],
  ['a field is read again after it was checked', 'entries.push({ alg, kid, sig })', 'entries.push({ get alg() { return s.alg }, kid, sig })'],
  ['a wrong policy is not refused and can switch the downgrade check off', "if (!policy || typeof policy !== 'object' || !Array.isArray(policy.require) || !policy.require.every((a) => typeof a === 'string')) throw new TypeError('policy.require must be an array of algorithm names')", ''],
  ['a wrong trusted set is not refused', "if (!trusted || typeof trusted !== 'object' || Array.isArray(trusted)) throw new TypeError('trusted must be an object of key ids')", ''],
  ['an exception inside the check escapes instead of being a refusal', "try { return decide(envelope, trusted, required) } catch { return reject('MALFORMED') }", 'return decide(envelope, trusted, required)'],
  ['the key id may have any shape', '!KID_FORMAT.test(kid) || ', ''],
  ['the payload text has no size limit', ' || payloadText.length > MAX_PAYLOAD_TEXT', ''],
  ['a signature text has no size limit', ' || sig.length > MAX_SIGNATURE_TEXT', ''],
]

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-mutation-'))
fs.cpSync(root, work, { recursive: true, filter: (from) => !/[\\/](node_modules|\.git)([\\/]|$)/.test(from) })
const target = path.join(work, 'src', 'verify.mjs')
const files = fs.readdirSync(path.join(work, 'test')).filter((f) => f.endsWith('.test.mjs')).map((f) => path.join('test', f))
const passes = (args) => { try { execFileSync(process.execPath, args, { cwd: work, stdio: 'pipe' }); return true } catch { return false } }
const suiteGreen = () => passes(['--test', ...files])
const verdictsGreen = () => passes(['tools/verdict-only.mjs'])
const original = fs.readFileSync(target, 'utf8')
let survived = 0
let onlyByDetail = 0
try {
  if (!suiteGreen() || !verdictsGreen()) { console.log('STOP: the unchanged suite is not green, so no fault could be told apart'); process.exitCode = 2 } else {
    console.log(`baseline green with ${files.length} test files`)
    for (const [name, from, to] of MUTATIONS) {
      if (!original.includes(from)) { console.log('PATTERN NOT FOUND:', name); survived++; continue }
      fs.writeFileSync(target, original.replace(from, to))
      const caught = !suiteGreen()
      const byVerdict = !verdictsGreen()
      fs.writeFileSync(target, original)
      if (!caught) survived++
      else if (!byVerdict) onlyByDetail++
      console.log(!caught ? 'SURVIVED          ' : byVerdict ? 'caught (verdict)  ' : 'caught (detail)   ', name)
    }
    console.log(survived ? `${survived} of ${MUTATIONS.length} faults were not caught` : `all ${MUTATIONS.length} planted faults were caught`)
    console.log(`${MUTATIONS.length - survived - onlyByDetail} of them change an accept or reject verdict on some vector; ${onlyByDetail} are caught only by a reason code or a unit test, which a verifier written elsewhere would not be held to`)
    process.exitCode = survived ? 1 : 0
  }
} finally { fs.rmSync(work, { recursive: true, force: true }) }
