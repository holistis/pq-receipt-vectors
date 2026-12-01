# Changelog

## 0.2.0 (unreleased)
- The signer set is part of what every signature covers (alg:kid of every entry, sorted, joined with commas). A hybrid can no longer be separated: one half presented alone is refused even by a verifier that asks for nothing more than that half. The weakness was reported on AP2 issue 250 by eltociear, and the first version here had it too. The signing label is now x402-pq-vectors/v1, the policy is called strict-v1 and the file is vectors/receipt-policy-v1.json; the earlier names are gone, not kept beside the new ones.
- 40 vectors (were 35): one half of a hybrid presented alone (two), signatures made without the signer set, and the two forgeries under the issuer key id, which form a new class, forgery. Every signature in the file is made over the signer set of the receipt it belongs to.
- Planted-fault proof: 33 faults (were 31), among them the signer set left out of what is signed, and the key ids left out of the set.
- Related work in the README names the AP2 efforts that cover the same ground.

## 0.1.0
- First version: 35 vectors for the first policy over EdDSA, ES256K and ML-DSA-65, a reference verifier that needs only Node 24.6 or newer, a deterministic generator, and a second verifier, written separately by the same author, used to cross-check.
- Planted-fault proof: 31 faults in a copy of the reference verifier, every one turns the tests red, and the run says which of them change an accept or reject verdict on some vector.
- Hardening of the reference verifier after our own review (by the maker, not by an outside party): the type and the curve of a trusted key are checked against its label, a wrong policy or trusted set throws instead of silently switching the downgrade check off, every field is read once, a hostile envelope that makes the code throw is refused, size limits on the payload and signature text, a fixed shape for key ids.
