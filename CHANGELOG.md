# Changelog

## 0.3.7
- docs/MAPPING-PQAM.md: the 53 vectors set against pqam, row by row, with what was read at commit 72f3750 and what its maker ran. He read it before publication and agreed to it. Two of the readings were real bugs in pqam and are fixed there (8baf560), one row is a design difference that he confirmed. A test keeps the counts in the table equal to its rows and to the vectors, and shows that it notices a planted fault in them. The vectors and the verifier are unchanged.

## 0.3.6
- Changes after an outside read of the repository and its documents: the README says less where it claimed more than the code shows (what one command can check, what an adapter must preserve, what a clean battery run covers, what the exhaustive oracle is, what a release attestation proves, which commit of other projects was read); the battery reports per group which attacks ran, were skipped or are unsupported, and a run that hangs is stopped and reported; the gate has a separate check for tool names; the release workflow refuses a tag whose commit has not passed the test check; the version tags are protected; a job runs the tests on the oldest Node that is claimed; docs/THREAT-MODEL.md says who the attacker is assumed to be. The vectors and the verifier are unchanged.

## 0.3.5
- The attack battery knows the withdrawal of trust in an algorithm (distrust): attacks on the signature or the key id of a withdrawn entry are information, nothing else is loosened, and a verifier that stops checking the signature of a required entry is still a finding (tested). The reference target is judged under a fifth policy with trust withdrawn. The vectors and the verifier are unchanged.

## 0.3.4
- A release workflow: for every version tag it builds the archive from that tag, writes SHA256SUMS and a provenance attestation, and puts both on the release. Check a download with: gh attestation verify pq-receipt-vectors-<tag>.tar.gz --repo holistis/pq-receipt-vectors. The vectors and the code are unchanged.

## 0.3.3
- generate/exhaustive.mjs: every combination of five states of an entry over three algorithms, under every assignment of required, distrusted or free to them (3375 cases), compared with an oracle that shares no code with the verifier. In the gate and in CI. generate/exhaustive-bench.mjs shows which of the planted faults it notices (15 of 43, by accept or refuse). The vectors and the code of the verifier are unchanged.

## 0.3.2
- A security and reporting policy (SECURITY.md), contribution rules that say what is kept stable (CONTRIBUTING.md), issue templates for a wrong vector and for an outside run, Dependabot for the actions and the generator, and vectors/ids.json: from now on a vector id is never reused or lost, and a test fails if one is. The vectors and the code are unchanged.

## 0.3.1
- Documents only: a section in the README that ties every claim to the command that shows it, docs/TRACK-RECORD.md with what the maker's own readers found in this work and what was done about it, and docs/OUTSIDE-RUNS.md for runs by people outside the project, which has no entry yet. The vectors and the code are unchanged.

## 0.3.0
- A hash-based algorithm, SLH-DSA-SHA2-128s, next to the lattice one: a different mathematical foundation, in the spirit of the advice of the Cryptography Incident Review Group, which on 30 November 2026 published an initial assessment of a reported quantum attack on structured lattices that it found far short of compromising the current standards (hybrids of schemes with different foundations, and systems in which one scheme can be replaced quickly; it does not name SLH-DSA). The reference verifier now needs Node 24.8 or newer, the first version with SLH-DSA in node:crypto.
- The policy can withdraw trust in an algorithm (distrust): its entries stay bound by the signer set but their signatures are neither checked nor counted. 53 vectors (were 40): thirteen new, in the new class agility and in downgrade, tamper and relabel.
- Planted-fault proof: 43 faults (were 36). The attack battery (battery/, a prototype) attacks a verifier of any format that a small codec can read, and tools/gate.mjs runs the tests, the vectors, the battery, the generator check, the cross-check, the planted-fault proof and a scan for local paths and secrets in one command (--old-node and --bench add more).

## 0.2.0
- The signer set is part of what every signature covers (alg:kid of every entry, sorted, joined with commas). One half of a hybrid receipt is refused when it is presented alone, even by a verifier that asks for nothing more than that half. The weakness was reported, with the remedy, on AP2 issue 250 by eltociear, and the first version here had it too. The requirement of the new signature itself still stays with the verifier (METHOD.md). The signing label is now x402-pq-vectors/v1, the policy is called strict-v1 and the file is vectors/receipt-policy-v1.json; the earlier names are gone, not kept beside the new ones.
- 40 vectors (were 35): one half of a hybrid presented alone (two), signatures made without the signer set, and the two forgeries under the issuer key id, which form a new class, forgery. Every signature in the file is made over the signer set of the receipt it belongs to, except those that a vector plants as wrong.
- Planted-fault proof: 36 faults (were 31), among them the signer set left out of what is signed, left unsorted, covering only the entry itself, or a fallback to the first construction.
- Related work in the README names the AP2 efforts that cover the same ground.

## 0.1.0
- First version: 35 vectors for the first policy over EdDSA, ES256K and ML-DSA-65, a reference verifier that needs only Node 24.6 or newer, a deterministic generator, and a second verifier, written separately by the same author, used to cross-check.
- Planted-fault proof: 31 faults in a copy of the reference verifier, every one turns the tests red, and the run says which of them change an accept or reject verdict on some vector.
- Hardening of the reference verifier after our own review (by the maker, not by an outside party): the type and the curve of a trusted key are checked against its label, a wrong policy or trusted set throws instead of silently switching the downgrade check off, every field is read once, a hostile envelope that makes the code throw is refused, size limits on the payload and signature text, a fixed shape for key ids.
