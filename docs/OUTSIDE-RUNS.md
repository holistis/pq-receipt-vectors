# Runs by people outside this project

A run of the vectors or of the attack battery on a verifier that someone else wrote, or by someone else on this one. An entry is added only with the agreement of the person whose verifier or whose run it is, with the commit of this repository, the version of what was attacked, the command, the date and the result as it came out. A result that is bad for the verifier is as welcome here as a good one, and it is shown to its maker before it is public.

## 4 December 2026: PQSafe, the reference verifier of this repository, on another machine

Run by rayc0 for PQSafe, who offered it for this list in issue 10 and asked to be credited. Their report, pinned: https://github.com/PQSafe/pqsafe/blob/8093701457763cfd7faa73ca0481ba15e8723010/docs/interop/2026-12-04-receipt-verifier-run.md (it is in their pull request 21, which was not merged when this was written).

Commit of this repository: cb7b001ed5a13f53a3e4902b6245742181755def (v0.3.7).
What was run: the reference verifier of this repository, src/verify.mjs. It is not a verifier of their own.
Selection: every vector in vectors/receipt-policy-v1.json with expect.accept === true, each with its own policy and the trusted keys of the file. That is 11 of the 53 vectors: the 4 of the class accept and the 7 accept vectors of the class agility.
Runtime, as stated in their report: macOS, Node v25.8.1, OpenSSL 3.6.4. The CI of this repository runs Node 24.

Command, as given in their report:

```bash
set -euo pipefail
work=$(mktemp -d)
git clone --quiet https://github.com/holistis/pq-receipt-vectors.git "$work/vectors"
cd "$work/vectors"
git checkout --quiet --detach cb7b001ed5a13f53a3e4902b6245742181755def
node --input-type=module <<'JS'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { verifyReceipt } from './src/verify.mjs'
const data = JSON.parse(fs.readFileSync('vectors/receipt-policy-v1.json', 'utf8'))
const controls = data.vectors.filter(v => v.expect.accept === true)
assert.ok(controls.length > 0)
for (const v of controls) {
  const { accept, reason } = verifyReceipt(v.envelope, data.trusted, v.policy)
  assert.deepEqual({ accept, reason }, v.expect, v.id)
  console.log(v.id, accept, reason)
}
console.log(controls.length, 'published positive cases passed')
JS
```

Result as it came out: all 11 returned accept true with reason OK, and the last line was `11 published positive cases passed`.

What it shows: the 11 expected-accept results of v0.3.7 come out the same on another machine, with a newer Node and OpenSSL than the ones the CI of this repository runs. What it does not show: the 42 reject vectors were not part of the run, and it is the same verifier implementation, so it says nothing about a second verifier. Their report says the same.

Our own run of the same selection at the same commit: Node v24.22.3, OpenSSL 3.5.9, 11 of 11. The whole file on that runtime: 53 of 53.

Not an entry: on 3 December 2026 the maker of pqam ran, on his own verifier, two cases that this project had predicted by reading, and a third that he confirmed by running it. docs/MAPPING-PQAM.md has the details. No command was recorded, so it is not listed as a run here.

If you run the vectors or the battery against your own verifier and want it listed, open an issue with the command, the commits and the output. If a vector is wrong, say so in an issue: it is fixed in public, with the date, and you are named as the one who found it.
