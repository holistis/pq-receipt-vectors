# pq-receipt-vectors

Test vectors for signed payment receipts that carry a classical signature and a post-quantum signature. Each vector says what a verifier must accept and what it must refuse, with the refusals that matter for a move to new signatures: a receipt with the new signature stripped, with only the old one, with an algorithm the verifier does not know, with a signature relabelled, or with one valid and one broken signature.

53 vectors, written for receipts of HTTP 402 payments (x402), but the envelope here is a small toy and not the format of any project. Version 0.3.7.

## Who made it
Made by holistis (github.com/holistis). The same maker runs tokenizen (api.tokenizen.nl), an x402 service that issues EIP-712 receipts, and publishes agent-receipt-verify and x402-receipt-matrix. None of them signs with a post-quantum algorithm and none is needed for these vectors. The maker has no post-quantum format to sell, and a reader who weighs neutrality should still know about the rest.

## Why
Several proposals add post-quantum signatures to x402 payments or receipts. Where a proposal tests only by signing and verifying with the same library, the tests show that the library agrees with itself. A fixed set of inputs with fixed answers lets a verifier be held against the same target, as long as an adapter carries its receipts over without losing meaning. The existing standards (NIST FIPS 203, 204 and 205, RFC 9964 for ML-DSA in JOSE and COSE) define the algorithms; they do not say what a receipt verifier must do when a signature is missing or relabelled. That is what these vectors pin down, for one explicit policy.

## What it is not
- Not a standard and not endorsed by the x402 Foundation or anyone else. The policy (called strict-v1 in METHOD.md) is one reasonable policy, written so that downgrade becomes testable. Another policy can be valid; it just has to say what it does. Some of its rules are choices and not security requirements: METHOD.md lists them.
- Not a test of any project's real receipt format. To use the vectors with your format, map your envelope onto this one in a test harness and say so.
- Not a test of the algorithms. NIST publishes known answers for ML-DSA, SLH-DSA and ML-KEM, and Project Wycheproof has vectors for ML-DSA and ML-KEM. Use those for the algorithms.
- Covers only EdDSA (Ed25519), ES256K (ECDSA over secp256k1 with SHA-256), ML-DSA-65 and SLH-DSA-SHA2-128s, in their pure form. Not covered yet: other ML-DSA and SLH-DSA sizes, HashML-DSA, composite signature encodings, key rotation, and long-term validity (timestamps and anchoring).
- Not strict about signature malleability. Two inputs on which verifiers are known to differ (the other value of s in an ECDSA signature, and small-order Ed25519 keys) are left undecided and are named in METHOD.md.

## Related work
Other public sets cover the same ground for other formats and are worth reading next to this one:
- eltociear/pqam (read at commit 72f3750, 1 December 2026): signed spending mandates for agents with ML-DSA, hybrid where every key must verify and each signature is bound to the whole signer set. Its README lists conformance vectors for signatures, policy and admission. The 53 vectors are set against it, row by row, in docs/MAPPING-PQAM.md. Two of the readings were run by its maker on 3 December 2026, confirmed as bugs and fixed in 8baf560 (a signature text with spare bits was accepted, and a lone surrogate made the verify functions throw); one row stays a design difference, in his words.
- chopmob-cloud/ap2-pq-conformance (read at commit 6798574, 1 December 2026): cross-scheme conformance fixtures for AP2 payment mandates (AlgoVoi and PQSafe). On the AlgoVoi side the v1 signed input contains the object type and the required signer set.
- PQSafe/ap2-pq-test-vectors (read at commit e276b2d, 1 December 2026): a test set for an AP2 profile with ECDSA P-256 and ML-DSA-65. Its repository description says 78 vectors; its README lists five cases.

The hybrid separation weakness (a verifier that is handed only one half accepts it) was reported on AP2 issue 250 by eltociear, with the remedy: the signer set inside the signed message, and the issuer's key list inside the signed body (https://github.com/google-agentic-commerce/AP2/issues/250#issuecomment-7127315451). The first version of these vectors had the weakness too. Since 0.2.0 every signature here covers the signer set of the receipt as presented, a weaker form of the idea in pqam and in the v1 fixture of AlgoVoi. That closes the first direction of the report: one half of a hybrid shown alone. It does not close the second direction: an attacker who drops the new signature and shows a forged classical signature over a signer set of their own choosing. pqam closes that one with the issuer key list inside the signed body, and AlgoVoi v1 signs the required signer set; here the requirement of the new signature stays with the verifier (METHOD.md says why). The vector that tells a verifier with the binding from one without is reject-signature-made-without-the-signer-set; the two stripped-half vectors are demonstrations.

## The attack battery (prototype)
For a verifier that is not this one. The vectors are fixed inputs for one envelope; the battery in battery/ takes a valid receipt that carries a list of signatures (algorithm, key id, signature) over one payload, in any encoding that a small codec can map to that (a format whose signature is one composite object, or that needs certificate chains, does not fit a list of entries and needs a different codec), attacks it in many ways (strip, duplicate, relabel, swap, flip, truncate, splice, re-encode, break the structure, and, when the project gives a signing hook, sign again so that only the policy is left to refuse it), runs the verifier of the project on every result and compares with the policy that the project declares. It judges whether a verifier does what it says, not which policy is right. A clean run means that none of the attacks that ran changed the verdict against the declared policy. The report says per group how many attacks ran and which were skipped (for instance because the target gives no signing hook) or are not supported by the codec; only a run with nothing skipped is complete. It does not prove that a verifier is secure; attacks where the declared policy leaves the outcome open are only reported, not judged; and the attacks on the structure or on the writing of the receipt only run when the codec supplies them. The battery knows the withdrawal of trust (distrust) of strict-v1: when a policy withdraws trust in an algorithm, attacks on the signature or the key id of such an entry are only reported, and everything else is judged as before. battery/targets/ours.mjs is the example of a target; battery/toy.mjs is a format with HMAC signatures that is used to test the battery itself.

## Use it
```
node --test test/*.test.mjs        # the vectors and the extra tests against the reference verifier (Node 24.8 or newer: needs ML-DSA and SLH-DSA in node:crypto)
node tools/verdict-only.mjs        # only accept or reject per vector, the way a verifier of your own is held to them
node tools/mutation-proof.mjs      # plant 43 faults in a copy of the reference verifier, every one must turn the tests red
cd generate && npm ci --ignore-scripts && node make-vectors.mjs --check && node crosscheck.mjs
```
To hold your own verifier against the vectors: for every entry in vectors/receipt-policy-v1.json, apply the entry's policy to its envelope with the trusted keys of the file, and compare accept or reject with `expect.accept`. The reason code is informative: a verifier that refuses for another reason on the same input still passes.

## Run it on your verifier, and tell us the result
If you hold your own verifier against the 53 vectors, or run the attack battery on it, we list the result in docs/OUTSIDE-RUNS.md, with your agreement, whatever it is. A result that is bad for your verifier is as welcome as a good one, and you see how it is shown before it is public.
Open an issue with: the command you ran, the commit of this repository, the version of what you ran it on, the date, and the output as it came out. Say which vectors you ran: all 53, or a part.
So far one outside run is listed: PQSafe ran the 11 accept vectors with the reference verifier of this repository on another machine and runtime. That is a reproduction and not a second verifier, and the 42 reject vectors were not part of it. The list says so.

## Check us
Everything this README says about the files of this repository can be checked with the commands below. What it says about other projects, standards and the outside run is not covered by them: it points at public sources instead, with the commit that was read.

| what is claimed | the command that shows it |
|---|---|
| every vector gives the documented result with the reference verifier | node --test test/*.test.mjs |
| a verifier written elsewhere is held to accept or reject only | node tools/verdict-only.mjs |
| every one of the enumerated planted faults is noticed by the tests | node tools/mutation-proof.mjs |
| two verifiers agree on every vector and on random damage | cd generate && node crosscheck.mjs |
| the attack battery finds nothing in the reference verifier | node battery/run.mjs --target ours |
| all of the above, a pattern check for local paths and tokens, and a separate check for tool names (a rule of the maker for this repository), and the oldest Node that is claimed | node tools/gate.mjs --old-node path/to/node |

A run shows that the checks pass, not that the work is right. A release attestation shows where an archive was built, not that the code is correct. docs/TRACK-RECORD.md lists what was found in the work so far, by whom, and what was done about it. docs/OUTSIDE-RUNS.md lists runs by people outside the project, with their agreement.

## How much to trust the vectors
- The vectors are generated deterministically from fixed test keys (generate/make-vectors.mjs) with one implementation (noble, pure JavaScript).
- They are checked with a different implementation, the reference verifier in src/verify.mjs, which goes through OpenSSL by way of Node. All 53 agree with the documented result.
- A second verifier written separately in noble and the OpenSSL verifier were also compared on 3000 randomly damaged receipts: no disagreement (generate/crosscheck.mjs; the random generator is seeded). The damage mostly hits text and signature bytes, so this compares the cryptography and the encoding rules more than the edges of the policy. On the two inputs named above the two verifiers do differ, and crosscheck.mjs checks that they still do, so a change in a library shows up.
- The tests plant faults in a copy of the reference verifier to show that the vectors catch them (tools/mutation-proof.mjs). Of the 43 faults, the run reports how many change an accept or reject verdict on some vector and how many are caught only by a reason code or by a unit test of this repository. A verifier written elsewhere is held to the verdicts only.
- Every combination inside fixed bounds was compared with an oracle written from METHOD.md that shares no code with the verifier (generate/exhaustive.mjs; it is separately coded by the same maker, not independently specified or reviewed): for three algorithms, one entry each in one of five states (absent, valid, bad, untrusted, empty), under every assignment of required, distrusted or free to the algorithms, 3375 cases, with no difference in accept or refuse and none in the reason. The comparison is itself tested: a verifier that accepts everything and one that refuses everything must both be found out. Its bounds are narrow (no duplicates, no encoding, no other algorithms): on its own it notices 15 of the planted faults, the logic of presence, validity, trust and the withdrawal of trust, and leaves the rest to the vectors and the battery.
- The vectors, the reference verifier and the second verifier were written by the same author from the same reading of the policy. They show that two pieces of code do the same thing, not that the policy is the right one.
A third implementation, a different policy reading, or a vector you think is wrong: open an issue.

## Files
| Path | What |
|---|---|
| vectors/receipt-policy-v1.json | the vectors, the trusted public keys, the policy name |
| METHOD.md | the policy, what each signature covers, what each class of vector tests, what is left undecided |
| src/verify.mjs | reference verifier, Node only, no dependencies |
| generate/ | the generator and the cross-check (needs the pinned noble libraries; not needed to run the vectors) |
| battery/ | the attack battery: core, a codec for the toy envelope, targets, a toy format to test it |
| SECURITY.md | what counts as a problem, how to report a wrong vector, what to expect |
| CONTRIBUTING.md | how to change anything, and what is kept stable |
| vectors/ids.json | every vector id that has been published since 0.3.1, which is never reused |
| docs/THREAT-MODEL.md | who an attacker is assumed to be, what each class of vector protects, and what is not covered |
| docs/TRACK-RECORD.md | what was found in the work by the maker's own readers, and what was done about it |
| docs/OUTSIDE-RUNS.md | runs by people outside the project, with their agreement |
| docs/MAPPING-PQAM.md | the 53 vectors set against pqam, row by row, with what was read and what its maker ran |
| generate/exhaustive.mjs | every combination inside the bounds, compared with an oracle written from METHOD.md |
| generate/exhaustive-bench.mjs | which planted faults the exhaustive comparison notices |
| .github/workflows/release.yml | builds the archive of a release from its tag, with a checksum and a provenance attestation, so that a download can be checked against this repository |
| tools/gate.mjs | one command: the tests, the vectors, the battery, the generator check, the cross-check, the planted-fault proof and a pattern check for local paths and tokens, and a separate check for tool names (a rule of the maker for this repository) (--old-node and --bench add more) |
| tools/battery-bench.mjs | which of the planted faults are noticed by the tests, by the vectors and by the battery |
| tools/verdict-only.mjs | runs the vectors and compares accept or reject only |
| tools/mutation-proof.mjs | planted-fault proof, on a temporary copy |

Corrections are welcome in an issue and are made in public, with the date. Cite as: github.com/holistis/pq-receipt-vectors. MIT licence.
