// A target for the test of the battery: it accepts the valid receipt and hangs on everything else, the way a verifier does that blocks the event loop.
import { codec } from '../battery/codec-envelope.mjs'
import { makeReceipt } from '../battery/toy.mjs'

export default async function target() {
  const receipt = makeReceipt('a receipt for a verifier that hangs')
  const known = JSON.stringify(receipt)
  return { name: 'a verifier that hangs', codec, policy: { require: ['A', 'C'] }, receipts: [receipt], verify: (native) => { if (JSON.stringify(native) === known) return true; for (;;) { /* blocks the event loop for good */ } } }
}
