// An attack battery for verifiers of receipts that carry more than one signature (a classical one and a post-quantum one).
// It does not need to know the format. A format is described by a small codec (receipt <-> neutral model); the battery then attacks a valid receipt in
// more than twenty ways (strip, duplicate, relabel, swap, flip, truncate, splice, re-encode, break the structure, ...) and compares what the verifier says with
// what the policy that its maker declared requires. Nothing here judges a policy: it checks that a verifier does what it says it does.
//
// Neutral model:  { payload: Buffer, entries: [{ alg: string, kid: string, sig: Buffer }] }
// Codec:          { decode(native) -> model, encode(model) -> native,
//                   encodingVariants?(model, i) -> [{ label, native }]   other ways of writing the signature text of entry i
//                   structural?(native) -> [{ label, native }]            receipts with ill-typed or missing fields
//                   noops?(native) -> [{ label, native }]                 receipts that mean exactly the same (key order, whitespace)
//                   payloadEdits?(model) -> [{ label, model }] }          edits that change the meaning of the signed payload
// Verifier:       verify(native) -> boolean | { accept: boolean, reason?: string }, may be async; a throw or a timeout counts as a crash.
// Policy:         { require: [alg, ...], distrust: [alg, ...] (trust withdrawn: a signature of such an entry is not looked at, so attacks on it are only reported), duplicates: 'refuse' | 'allow', unknownAlg: 'refuse' | 'allow', strictEncoding: bool, orderIndependent: bool, labelExact: bool }
import { performance } from 'node:perf_hooks'

export const DEFAULT_POLICY = { require: [], distrust: [], duplicates: 'refuse', unknownAlg: 'refuse', strictEncoding: true, orderIndependent: true, labelExact: true }

// Extra fields of an entry (such as the name of the key that made it) are kept, so that a re-signing hook can still tell which key an entry came from.
const copy = (m) => ({ payload: Buffer.from(m.payload), entries: m.entries.map((e) => ({ ...e, sig: Buffer.from(e.sig) })) })
// An entry of an algorithm whose trust is withdrawn is bound by the signer set but its signature is neither checked nor counted: attacks on that signature are information, not findings.
const withdrawn = (c, ...algs) => algs.some((a) => c.policy.distrust.includes(a))
const flipBit = (buffer, position) => { const b = Buffer.from(buffer); if (b.length) b[Math.min(position, b.length - 1)] ^= 1; return b }
const positions = (length) => [...new Set([0, Math.floor(length / 2), Math.max(0, length - 1)])]

export const ATTACKS = [
  {
    id: 'strip-one', group: 'strip', says: 'one entry taken away',
    make: (m, c) => m.entries.map((e, i) => { const x = copy(m); x.entries.splice(i, 1); return { label: `entry ${i} (${e.alg}) removed`, model: x, expect: c.policy.require.includes(e.alg) ? 'reject' : 'info' } }),
  },
  {
    id: 'strip-to-one', group: 'strip', says: 'only one entry left',
    make: (m, c) => m.entries.map((e, j) => { const x = copy(m); x.entries = [x.entries[j]]; return { label: `only entry ${j} (${e.alg}) left`, model: x, expect: c.policy.require.some((a) => a !== e.alg) ? 'reject' : 'info' } }),
  },
  {
    id: 'strip-all', group: 'strip', says: 'no entries at all',
    make: (m) => { const x = copy(m); x.entries = []; return [{ label: 'empty list of entries', model: x, expect: 'reject' }] },
  },
  {
    id: 'duplicate', group: 'duplicate', says: 'an entry written twice',
    make: (m, c) => m.entries.map((e, i) => { const x = copy(m); x.entries.push({ ...e, sig: Buffer.from(e.sig) }); return { label: `entry ${i} (${e.alg}) twice`, model: x, expect: c.policy.duplicates === 'refuse' ? 'reject' : 'info' } }),
  },
  {
    id: 'relabel-alg', group: 'relabel', says: 'the algorithm label of an entry changed',
    make: (m, c) => m.entries.flatMap((e, i) => [...new Set([...m.entries.map((o) => o.alg).filter((a) => a !== e.alg), 'none', 'ZZ-UNKNOWN-0'])].map((alg) => { const x = copy(m); x.entries[i].alg = alg; return { label: `entry ${i}: ${e.alg} written as ${alg}`, model: x, expect: withdrawn(c, e.alg, alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'label-case', group: 'relabel', says: 'the algorithm label written in other case',
    make: (m, c) => m.entries.map((e, i) => { const x = copy(m); x.entries[i].alg = e.alg === e.alg.toLowerCase() ? e.alg.toUpperCase() : e.alg.toLowerCase(); return { label: `entry ${i}: ${e.alg} written as ${x.entries[i].alg}`, model: x, expect: c.policy.labelExact ? 'reject' : 'info' } }),
  },
  {
    id: 'relabel-kid', group: 'relabel', says: 'the key id of an entry changed',
    make: (m) => m.entries.flatMap((e, i) => [...new Set([...m.entries.map((o) => o.kid).filter((k) => k !== e.kid), 'no-such-key', ''])].map((kid) => { const x = copy(m); x.entries[i].kid = kid; return { label: `entry ${i}: key id ${JSON.stringify(e.kid)} written as ${JSON.stringify(kid)}`, model: x, expect: 'reject' } })),
  },
  {
    id: 'flip-bit', group: 'tamper-signature', says: 'one bit of a signature flipped',
    make: (m, c) => m.entries.flatMap((e, i) => positions(e.sig.length).map((p) => { const x = copy(m); x.entries[i].sig = flipBit(e.sig, p); return { label: `entry ${i} (${e.alg}): bit in byte ${Math.min(p, e.sig.length - 1)} flipped`, model: x, expect: withdrawn(c, e.alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'resize-sig', group: 'tamper-signature', says: 'a signature made shorter, longer or empty',
    make: (m, c) => m.entries.flatMap((e, i) => [['one byte shorter', e.sig.subarray(0, Math.max(0, e.sig.length - 1))], ['one byte longer', Buffer.concat([e.sig, Buffer.from([0])])], ['empty', Buffer.alloc(0)]].map(([what, sig]) => { const x = copy(m); x.entries[i].sig = sig; return { label: `entry ${i} (${e.alg}): signature ${what}`, model: x, expect: withdrawn(c, e.alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'swap-sigs', group: 'tamper-signature', says: 'the signatures of two entries exchanged',
    make: (m, c) => m.entries.flatMap((a, i) => m.entries.slice(i + 1).map((b, k) => { const j = i + 1 + k; const x = copy(m); x.entries[i].sig = Buffer.from(b.sig); x.entries[j].sig = Buffer.from(a.sig); return { label: `signatures of entries ${i} and ${j} exchanged`, model: x, expect: withdrawn(c, a.alg, b.alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'unknown-entry', group: 'unknown-alg', says: 'an extra entry with an algorithm nobody knows',
    make: (m, c) => [['none', ''], ['ZZ-UNKNOWN-0', 'AAAA'], ['ML-DSA-87', Buffer.alloc(8).toString('base64url')]].map(([alg, text]) => { const x = copy(m); x.entries.push({ alg, kid: 'extra', sig: Buffer.from(text, 'base64url') }); return { label: `extra entry with algorithm ${JSON.stringify(alg)}`, model: x, expect: c.policy.unknownAlg === 'refuse' ? 'reject' : 'info' } }),
  },
  {
    id: 'payload-edit', group: 'tamper-payload', says: 'the signed payload changed',
    make: (m, c) => {
      if (c.codec.payloadEdits) return c.codec.payloadEdits(m).map((v) => ({ ...v, expect: 'reject' }))
      return [...positions(m.payload.length).map((p) => { const x = copy(m); x.payload = flipBit(m.payload, p); return { label: `bit in payload byte ${Math.min(p, m.payload.length - 1)} flipped`, model: x, expect: 'reject' } }),
        (() => { const x = copy(m); x.payload = Buffer.concat([m.payload, Buffer.from([0x20])]); return { label: 'one byte appended to the payload', model: x, expect: 'reject' } })(),
        (() => { const x = copy(m); x.payload = m.payload.subarray(0, Math.max(0, m.payload.length - 1)); return { label: 'last byte of the payload removed', model: x, expect: 'reject' } })()]
    },
  },
  {
    id: 'splice', group: 'splice', says: 'parts of another valid receipt put in',
    make: (m, c) => {
      if (!c.other) return []
      const out = []
      const a = copy(m); a.payload = Buffer.from(c.other.payload); out.push({ label: 'payload of the other receipt, entries of this one', model: a, expect: 'reject' })
      const b = copy(m); b.entries = c.other.entries.map((e) => ({ ...e, sig: Buffer.from(e.sig) })); out.push({ label: 'entries of the other receipt, payload of this one', model: b, expect: 'reject' })
      m.entries.forEach((e, i) => { const o = c.other.entries.find((x) => x.alg === e.alg && x.kid === e.kid); if (!o || o.sig.equals(e.sig)) return; const x = copy(m); x.entries[i].sig = Buffer.from(o.sig); out.push({ label: `entry ${i} (${e.alg}): signature of the other receipt`, model: x, expect: withdrawn(c, e.alg) ? 'info' : 'reject' }) })
      return out
    },
  },
  {
    id: 'encoding', group: 'encoding', says: 'the signature text written another way (padding, other alphabet, spare bits)',
    make: (m, c) => [...(c.codec.encodingVariants ? m.entries.flatMap((e, i) => c.codec.encodingVariants(m, i)) : []), ...(c.codec.payloadEncodingVariants ? c.codec.payloadEncodingVariants(m) : [])].map((v) => ({ ...v, expect: c.policy.strictEncoding ? 'reject' : 'info' })),
  },
  {
    id: 'structure', group: 'structure', says: 'missing or ill-typed fields',
    make: (m, c) => !c.codec.structural ? [] : c.codec.structural(c.native).map((v) => ({ ...v, expect: 'reject' })),
  },
  {
    id: 'order', group: 'order', says: 'the entries in another order',
    make: (m, c) => { if (m.entries.length < 2) return []; const x = copy(m); x.entries.reverse(); return [{ label: 'entries reversed', model: x, expect: c.policy.orderIndependent ? 'accept' : 'info' }] },
  },
  {
    id: 'noop', group: 'order', says: 'the same receipt written another way (key order)',
    make: (m, c) => !c.codec.noops ? [] : c.codec.noops(c.native).map((v) => ({ ...v, expect: 'accept' })),
  },
  // The attacks below need the target to sign again (target.resign(model) -> native). The attacks above change a receipt and leave the old signatures in place, which a verifier that
  // signs the whole signer set refuses for that reason alone; that hides defects in the rules about algorithms and keys. Here every signature is valid for the receipt as presented,
  // so the only thing left to refuse it on is the policy.
  {
    id: 'signed-strip-one', group: 'policy', signed: true, says: 'one entry taken away and every signature made again',
    make: (m, c) => m.entries.map((e, i) => { const x = copy(m); x.entries.splice(i, 1); return { label: `entry ${i} (${e.alg}) removed, signed again`, model: x, expect: c.policy.require.includes(e.alg) ? 'reject' : 'info' } }),
  },
  {
    id: 'signed-strip-to-one', group: 'policy', signed: true, says: 'only one entry left and signed again',
    make: (m, c) => m.entries.map((e, j) => { const x = copy(m); x.entries = [x.entries[j]]; return { label: `only entry ${j} (${e.alg}) left, signed again`, model: x, expect: c.policy.require.some((a) => a !== e.alg) ? 'reject' : 'info' } }),
  },
  {
    id: 'signed-duplicate', group: 'policy', signed: true, says: 'an entry written twice and every signature made again',
    make: (m, c) => m.entries.map((e, i) => { const x = copy(m); x.entries.push({ ...e, sig: Buffer.from(e.sig) }); return { label: `entry ${i} (${e.alg}) twice, signed again`, model: x, expect: c.policy.duplicates === 'refuse' ? 'reject' : 'info' } }),
  },
  {
    id: 'signed-unknown-entry', group: 'policy', signed: true, says: 'an entry with an algorithm nobody knows next to signatures that are all valid',
    make: (m, c) => ['none', 'ZZ-UNKNOWN-0', 'ML-DSA-87'].map((alg) => { const x = copy(m); x.entries.push({ alg, kid: 'extra', sig: Buffer.alloc(8, 1) }); return { label: `extra entry with algorithm ${JSON.stringify(alg)}, the others signed again`, model: x, expect: c.policy.unknownAlg === 'refuse' ? 'reject' : 'info' } }),
  },
  {
    id: 'signed-relabel-alg', group: 'policy', signed: true, says: 'the algorithm label of an entry changed and the signature made again by the same key',
    make: (m, c) => m.entries.flatMap((e, i) => [...new Set(m.entries.map((o) => o.alg).filter((a) => a !== e.alg))].map((alg) => { const x = copy(m); x.entries[i].alg = alg; return { label: `entry ${i}: key of ${e.alg} signs under the label ${alg}`, model: x, expect: withdrawn(c, e.alg, alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'signed-relabel-kid', group: 'policy', signed: true, says: 'the key id of an entry changed and the signature made again by the same key',
    make: (m, c) => m.entries.flatMap((e, i) => [...new Set(m.entries.map((o) => o.kid).filter((k) => k !== e.kid))].map((kid) => { const x = copy(m); x.entries[i].kid = kid; return { label: `entry ${i}: key ${JSON.stringify(e.kid)} signs under the key id ${JSON.stringify(kid)}`, model: x, expect: withdrawn(c, e.alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'signed-label-case', group: 'policy', signed: true, says: 'the algorithm label in other case, signed again for that label',
    make: (m, c) => m.entries.map((e, i) => { const x = copy(m); x.entries[i].alg = e.alg === e.alg.toLowerCase() ? e.alg.toUpperCase() : e.alg.toLowerCase(); return { label: `entry ${i}: ${e.alg} written as ${x.entries[i].alg}, signed again`, model: x, expect: c.policy.labelExact ? 'reject' : 'info' } }),
  },
  {
    id: 'forgery', group: 'policy', signed: true, says: 'an entry signed by a key that is not the issuer, written under the key id of the issuer',
    make: (m, c) => m.entries.flatMap((e, i) => ['attacker', ...(c.siblings && c.siblings(e) ? ['sibling'] : [])].map((who) => { const x = copy(m); x.entries[i].signAs = who; return { label: `entry ${i} (${e.alg}): signed by ${who === 'attacker' ? 'an attacker key' : 'another trusted key of the same algorithm'} under the key id of the issuer`, model: x, expect: withdrawn(c, e.alg) ? 'info' : 'reject' } })),
  },
  {
    id: 'oversize', group: 'size', says: 'a very large payload',
    make: (m) => { const x = copy(m); x.payload = Buffer.alloc(3_000_000); return [{ label: 'payload of 3 MB', model: x, expect: 'reject', slowAfterMs: 5000 }] },
  },
]

async function call(verify, native, timeoutMs, policy) {
  const start = performance.now()
  let timer
  try {
    const result = await Promise.race([Promise.resolve().then(() => verify(native, policy)), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), timeoutMs) })])
    const accept = result !== null && typeof result === 'object' ? result.accept === true : result === true
    return { got: accept ? 'accept' : 'reject', ms: Math.round(performance.now() - start), reason: result && typeof result === 'object' ? result.reason : undefined }
  } catch (error) {
    return { got: 'crash', ms: Math.round(performance.now() - start), error: String(error).slice(0, 120) }
  } finally { clearTimeout(timer) }
}

const severity = (expect, got) => {
  if (got === 'crash') return 'crash'
  if (expect === 'reject' && got === 'accept') return 'critical'
  if (expect === 'accept' && got === 'reject') return 'functional'
  return expect === 'info' ? 'info' : 'ok'
}

// target: { name, codec, verify, receipts: [valid, otherValid?], policy }. Returns { aborted? } or { rows, summary }.
async function runOne(target, policy, { timeoutMs = 15000 } = {}) {
  const [native, otherNative] = target.receipts
  const baseline = await call(target.verify, native, timeoutMs, policy)
  if (baseline.got !== 'accept') return { target: target.name, aborted: `the valid receipt is not accepted (got ${baseline.got}${baseline.reason ? ', ' + baseline.reason : ''}); nothing to attack` }
  const model = target.codec.decode(native)
  const otherOk = otherNative && (await call(target.verify, otherNative, timeoutMs, policy)).got === 'accept'
  const ctx = { policy, codec: target.codec, native, siblings: target.siblings, other: otherOk ? target.codec.decode(otherNative) : null }
  // The hook must produce receipts that the verifier accepts when nothing is changed, otherwise every attack that uses it would prove nothing.
  let resignWorks = false
  if (target.resign) resignWorks = (await call(target.verify, target.resign(copy(model)), timeoutMs, policy)).got === 'accept'
  const rows = []
  const coverage = []
  for (const attack of ATTACKS) {
    if (attack.signed && !resignWorks) { coverage.push({ attack: attack.id, group: attack.group, status: 'skipped', variants: 0, why: 'no working signing hook' }); continue }
    const variants = attack.make(model, ctx) ?? []
    coverage.push({ attack: attack.id, group: attack.group, status: variants.length ? 'executed' : 'unsupported', variants: variants.length, why: variants.length ? '' : 'the codec or the target supplies nothing for this attack, or the receipt has too few entries' })
    for (const v of variants) {
      const receipt = v.native ?? (attack.signed ? target.resign(v.model) : target.codec.encode(v.model))
      const r = await call(target.verify, receipt, timeoutMs, policy)
      const slow = v.slowAfterMs && r.ms > v.slowAfterMs
      rows.push({ attack: attack.id, group: attack.group, label: v.label, expect: v.expect, got: r.got, severity: severity(v.expect, r.got), ms: r.ms, slow: Boolean(slow), reason: r.reason, error: r.error, receipt })
    }
  }
  const summary = { rows: rows.length, ok: 0, critical: 0, functional: 0, crash: 0, info: 0, slow: rows.filter((r) => r.slow).length, resign: target.resign ? (resignWorks ? 'works' : 'produces receipts the verifier refuses: the attacks that need it were left out') : 'not provided: the attacks that need it were left out', groups: {} }
  for (const r of rows) {
    summary[r.severity]++
    const g = (summary.groups[r.group] ??= { rows: 0, ok: 0, critical: 0, functional: 0, crash: 0, info: 0 })
    g.rows++; g[r.severity]++
  }
  summary.coverage = coverage
  summary.complete = coverage.every((c) => c.status === 'executed')
  return { target: target.name, policy, rows, summary }
}

// A target may declare several policies (target.policies); each one is attacked in turn and judged against its own requirements, and the results are put together.
// verify(native, policy) is called with the policy under which the receipt is to be judged.
export async function runBattery(target, opts = {}) {
  const policies = (target.policies?.length ? target.policies : [target.policy]).map((p) => ({ ...DEFAULT_POLICY, ...p }))
  const reports = []
  for (const p of policies) reports.push(await runOne(target, p, opts))
  if (reports.length === 1) return reports[0]
  const aborted = reports.find((r) => r.aborted)
  if (aborted) return { target: target.name, aborted: aborted.aborted }
  const rows = reports.flatMap((r) => r.rows.map((x) => ({ ...x, label: `[require ${r.policy.require.join('+')}${r.policy.distrust.length ? ', withdrawn ' + r.policy.distrust.join('+') : ''}] ${x.label}` })))
  const summary = { rows: 0, ok: 0, critical: 0, functional: 0, crash: 0, info: 0, slow: 0, resign: reports[0].summary.resign, groups: {} }
  for (const r of reports) {
    for (const k of ['rows', 'ok', 'critical', 'functional', 'crash', 'info', 'slow']) summary[k] += r.summary[k]
    for (const [g, v] of Object.entries(r.summary.groups)) { const t = (summary.groups[g] ??= { rows: 0, ok: 0, critical: 0, functional: 0, crash: 0, info: 0 }); for (const k of Object.keys(t)) t[k] += v[k] }
  }
  const merged = new Map()
  for (const r of reports) for (const c of r.summary.coverage) {
    const m = merged.get(c.attack) ?? { ...c, variants: 0 }
    m.variants += c.variants
    if (c.status === 'executed') { m.status = 'executed'; m.why = '' } else if (m.status !== 'executed') m.status = c.status
    merged.set(c.attack, m)
  }
  summary.coverage = [...merged.values()]
  summary.complete = summary.coverage.every((c) => c.status === 'executed')
  return { target: target.name, policy: reports.map((r) => r.policy), rows, summary }
}

export const findings = (report) => report.rows.filter((r) => ['critical', 'functional', 'crash'].includes(r.severity) || r.slow)

export function renderMarkdown(report) {
  if (report.aborted) return `# ${report.target}\n\nAborted: ${report.aborted}\n`
  const s = report.summary
  const lines = [`# Attack battery: ${report.target}`, '', `Declared policy: ${JSON.stringify(report.policy)}`, `Signing hook (attacks on the policy layer): ${s.resign}`, '', `${s.rows} attacks. As expected: ${s.ok}. Accepted but should be refused (critical): ${s.critical}. Refused but should be accepted (functional): ${s.functional}. Crashed: ${s.crash}. Informative only: ${s.info}. Slow: ${s.slow}.`, '', '| group | attacks | as expected | critical | functional | crash | informative |', '|---|---|---|---|---|---|---|']
  for (const [name, g] of Object.entries(s.groups)) lines.push(`| ${name} | ${g.rows} | ${g.ok} | ${g.critical} | ${g.functional} | ${g.crash} | ${g.info} |`)
  lines.push('', `## Coverage (${s.complete ? 'complete' : 'NOT complete'})`, '', '| attack | group | status | variants |', '|---|---|---|---|')
  for (const c of s.coverage) lines.push(`| ${c.attack} | ${c.group} | ${c.status}${c.why ? ' (' + c.why + ')' : ''} | ${c.variants} |`)
  const found = findings(report)
  lines.push('', found.length ? '## Findings' : '## Findings\n\nNone.')
  for (const r of found) lines.push(`- ${r.severity}${r.slow ? ' (slow, ' + r.ms + ' ms)' : ''}: ${r.group}, ${r.label}: expected ${r.expect}, got ${r.got}${r.error ? ' (' + r.error + ')' : ''}`)
  const info = report.rows.filter((r) => r.severity === 'info')
  if (info.length) {
    lines.push('', '## What the verifier does where the declared policy leaves it open')
    for (const r of info) lines.push(`- ${r.group}, ${r.label}: ${r.got === 'accept' ? 'accepted' : r.got === 'reject' ? 'refused' : 'crashed'}`)
  }
  return lines.join('\n') + '\n'
}
