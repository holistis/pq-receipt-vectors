// The reference verifier of this repository as a target of the battery. A project that wants its own verifier attacked writes a file like this one.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { codec } from '../codec-envelope.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))

// options.verifier: path of a verify.mjs to attack instead of the one of this repository (the benchmark uses it for a verifier with a planted fault)
export default async function target(options = {}) {
  const fixture = JSON.parse(fs.readFileSync(path.join(here, '..', 'fixtures', 'ours.json'), 'utf8'))
  const verifierPath = options.verifier ? path.resolve(options.verifier) : path.join(here, '..', '..', 'src', 'verify.mjs')
  const { verifyReceipt } = await import(pathToFileURL(verifierPath).href)
  const policy = { require: fixture.policy.require }
  return { name: 'pq-receipt-vectors reference verifier', codec, receipts: fixture.receipts, policy, verify: (native) => verifyReceipt(native, fixture.trusted, { require: policy.require }) }
}
