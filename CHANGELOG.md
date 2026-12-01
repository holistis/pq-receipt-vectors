# Changelog

## 0.1.0 (unreleased)
- First version: 35 vectors for the strict-v0 policy over EdDSA, ES256K and ML-DSA-65, a reference verifier that needs only Node 24.6 or newer, a deterministic generator, and a second verifier, written separately by the same author, used to cross-check.
- Planted-fault proof: 31 faults in a copy of the reference verifier, every one turns the tests red, and the run says which of them change an accept or reject verdict on some vector.
- Hardening of the reference verifier after our own review (by the maker, not by an outside party): the type and the curve of a trusted key are checked against its label, a wrong policy or trusted set throws instead of silently switching the downgrade check off, every field is read once, a hostile envelope that makes the code throw is refused, size limits on the payload and signature text, a fixed shape for key ids.
