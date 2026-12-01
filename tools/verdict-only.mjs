// Runs every vector against src/verify.mjs and compares only accept or reject, the way someone with a verifier of their own would: the reason code is ignored.
// Usage: node tools/verdict-only.mjs   (exit 0 when every verdict is as expected, 1 otherwise)
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { verifyReceipt } from '../src/verify.mjs'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const data = JSON.parse(fs.readFileSync(path.join(root, 'vectors', 'receipt-policy-v1.json'), 'utf8'))
const wrong = []
for (const v of data.vectors) {
  let accept
  try { accept = verifyReceipt(v.envelope, data.trusted, v.policy).accept } catch { accept = false }
  if (accept !== v.expect.accept) wrong.push(v.id)
}
console.log(wrong.length ? `verdict differs on: ${wrong.join(', ')}` : `all ${data.vectors.length} verdicts as expected`)
process.exit(wrong.length ? 1 : 0)
