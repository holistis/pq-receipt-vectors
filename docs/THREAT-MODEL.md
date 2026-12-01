# Threat model

Who the attacker is assumed to be, what each class of vector protects, and what is not covered. This repository tests how a verifier of receipts with more than one signature behaves; it does not test the algorithms and does not certify anything.

| attacker power | what the attacker tries | property the verifier must keep | classes of vector and checks | not covered |
|---|---|---|---|---|
| Can change bytes on the way (network or storage) | Change the payload, a signature, a label or a key id | Any change that is not a no-op is refused | tamper, relabel, malformed; the attack battery (flip, truncate, splice, re-encode, break the structure) | Nothing beyond the receipt format of the toy envelope |
| Can remove or add entries | Present one half of a hybrid, or add an entry | A receipt that lacks a required signature is refused; a half of a hybrid cannot be shown alone | downgrade, binding, duplicate, unknown-alg; the signer set that every signature covers | A requirement that the receipt itself does not carry (it stays with the verifier policy, see METHOD.md) |
| Has valid signatures of a key the verifier does not trust | Pass off a signature of its own key as the issuer's | The key must be trusted and belong to the algorithm of the entry | untrusted, forgery, relabel; the signing hook of the battery with an attacker key | Key distribution, rotation and revocation |
| Can forge one family of signatures (for example after a break of one algorithm) | Present a forged signature of the broken family next to a genuine one of another family | Every required family must verify, and trust in a broken family can be withdrawn without loosening the rest | agility (a hash-based third family, distrust), downgrade; the exhaustive comparison of every combination inside its bounds | What a real quantum attacker could forge: a signature that verifies under the issuer key cannot be shown by a vector, so the requirement of the new signature stays with the verifier |
| Controls the encoding | Write the same receipt in a second way (padding, other alphabet, spare bits) | One way of writing a signature or payload text | malformed (encoding strictness) | Whether a real format has to be that strict: that is a policy choice, named in METHOD.md |
| Controls the size | Send a very large payload or signature | The verifier refuses before it does expensive work | The size limits of METHOD.md (unit tests); the oversize attack of the battery | Denial of service beyond the sizes tried here; a target that hangs is stopped by the battery and reported |
| Differences between implementations | Exploit a point where two verifiers answer differently | Where strict-v1 decides, all verifiers agree; where it does not, the difference is named | The cross-check, and the two known differences that METHOD.md leaves undecided (the other value of s of an ECDSA signature, a public key of small order) | Any further difference that nobody has found |

## What is outside this model
Replay of a valid receipt, whether a receipt belongs to the payment it claims to settle (amount, payee, network, nonce, expiry), trusted time and long-term validity, composite signatures that are one object, certificate chains, side channels and key management. Some of these are planned (see the masterplan of the maker); none of them is claimed here.

## What a pass means
That the verifier did what strict-v1 says on the cases that ran. It is not a security audit and not a certification.
