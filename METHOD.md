# Method

## The envelope
A receipt is `{ payload, signatures }`. `payload` is base64url text of the bytes that are signed (no padding). `signatures` is a list of `{ alg, kid, sig }`, with `sig` in base64url. The file also holds `trusted`, a map from key id to `{ alg, spki }`: the public keys the verifier trusts, as base64url of the DER SubjectPublicKeyInfo. A trusted key must be exactly canonical DER, and of the type its algorithm names: Ed25519 for EdDSA, secp256k1 for ES256K, ML-DSA-65 for ML-DSA-65.

## What one signature covers
The bytes `x402-pq-vectors/v0`, a newline, the algorithm label, a newline, the key id, a newline, and then the payload bytes. Binding the algorithm and the key id into what is signed stops a signature from being passed off under another label. ML-DSA-65 is used in its pure form with an empty context. ES256K is ECDSA over secp256k1 with SHA-256, the signature as the 64 raw bytes r and s.

## The policy, called strict-v0
A verifier accepts a receipt when all of this holds, and refuses otherwise:
1. The envelope has a payload that is canonical base64url (at most 1,048,576 characters) and between 1 and 8 signature entries, each with text fields alg, kid and sig. A key id is 1 to 64 characters from A-Z, a-z, 0-9, dot, underscore and minus; a signature text is at most 8,192 characters. Otherwise: MALFORMED. The encoding of each signature text is checked in step 5, and a bad encoding there is reported as BAD_SIGNATURE.
2. Every alg is one of EdDSA, ES256K, ML-DSA-65, written exactly like that. An algorithm the verifier does not know is never skipped. Otherwise: UNKNOWN_ALG.
3. No algorithm appears twice. Otherwise: DUPLICATE_ALG.
4. Every algorithm the policy requires is present (the vector says which; usually EdDSA and ML-DSA-65). Otherwise: MISSING_REQUIRED_ALG.
5. For every entry that is present, not only the required ones: the key id is in the trusted set and belongs to the same algorithm (UNTRUSTED_KEY), and the signature is valid over the signing input (BAD_SIGNATURE).
Encoding is strict: padding, characters outside the base64url alphabet (the standard alphabet with plus and slash included), and spare bits that encoding would not produce make the text invalid.
The order of the steps decides which reason code a verifier reports when several things are wrong. Only accept or refuse is required; the reason is informative. Two reasons overlap on purpose: a key id that points at a key of another algorithm (UNTRUSTED_KEY) could also be reported as a bad signature.

## Why this policy
It makes downgrade testable: a receipt that keeps only the classical signature is refused when the policy asks for both. Other policies are legitimate, for example one that accepts a classical signature until a date. Such a verifier cannot pass the downgrade vectors, and that is the point of naming the policy: it has to say what it does.
The policy lives in the verifier, not in the receipt. Nothing signed says that both signatures were meant, so a verifier with a looser policy never notices that the new signature was stripped. A format that wants to carry the intention itself has to sign the list of algorithms, or use a composite signature. Two public AP2 efforts sign the signer set (see Related work in the README); strict-v0 does not.

## Where the policy is a choice and not a security requirement
- Unknown algorithms are refused, not skipped. Many verifiers of signed JSON skip an entry they do not understand. Refusing closes the way to an algorithm swap, and it also means that every deployed verifier breaks the day someone adds an algorithm to a receipt. Both are a price.
- No algorithm twice. A receipt cannot carry the old and the new key of the same algorithm during a key change. That is a cost for rotation.
- Canonical base64url. RFC 4648 and RFC 7515 do not demand it, and Node's decoder reads the other forms. The rule removes a second way to write the same signature. It is policy.
- The count (8), the sizes and the shape of a key id are limits that bound the work before the first cheap refusal. With three known algorithms and no duplicates, more than three entries are always refused anyway, so the count cannot change a verdict; only the reason code, MALFORMED, differs. The key id shape makes sure the line feeds in the signing input are the only separators: with free key ids, key id "ed-1" with payload "X\nrest" and key id "ed-1\nX" with payload "rest" would sign the same bytes. A format that allows free key ids should put lengths in front of the fields instead.

## The vector classes
| class | what it tests |
|---|---|
| accept | receipts a verifier must accept, including a classical-only receipt when the policy only asks for the classical signature, and an extra valid known signature |
| downgrade | the new signature stripped, replaced by an empty one, or the old one missing (with EdDSA and with ES256K as the required classical algorithm) |
| tamper | a flipped bit in either signature, a changed payload, signatures of another receipt, a truncated signature, a signature with another ML-DSA context, an extra known signature that is broken |
| binding | signatures made over the bare payload, without the algorithm and key id in front |
| unknown-alg | an entry with an algorithm that the policy does not know, "none", or a known label in the wrong case |
| duplicate | the same algorithm twice, with and without a required one missing |
| relabel | signature bytes under another algorithm label, a key id of another algorithm, a signature of one trusted key under the key id of another |
| untrusted | a valid signature from a key that is not in the trusted set, also as an extra entry |
| malformed | signatures that is not a list, an empty list, padding, a character outside the alphabet, spare bits, in a signature text and in the payload text |

## How the vectors were produced and checked
make-vectors.mjs derives the test keys from fixed labels (seed = sha256 of "pq-receipt-vectors/test-key/" and the label), signs with noble, and writes the file. Signing is deterministic, so running it again gives identical bytes, and `--check` fails on any difference. src/verify.mjs is the reference verifier and goes through OpenSSL by way of Node. crosscheck.mjs holds a second verifier written separately in noble and compares both on every vector and on 3000 randomly damaged receipts. tools/mutation-proof.mjs plants faults in a copy of the reference verifier one at a time and demands that the tests go red; it starts by demanding that the unchanged tests are green, and it reports which faults change a verdict on some vector.

## What a pass means
A verifier that passes every vector does what strict-v0 says on these 35 inputs. It does not prove the verifier is secure, that its algorithms are implemented correctly (use the NIST and Wycheproof vectors for that), or that a real receipt format is safe.

## Known limits
- The envelope and the signing input are invented for these vectors. A project's own format will differ.
- 35 vectors cover the cases listed above, not every way to fail. An empty payload is allowed by the rules and no vector covers it.
- ECDSA signatures have a malleable twin (the other value of s, n minus s). Verifiers differ: OpenSSL accepts the twin, noble refuses it by default. strict-v0 does not decide it, so there is no vector. crosscheck.mjs checks that the two verifiers of this repository still differ there.
- Ed25519 verifiers differ on keys and signatures of small order. For a public key of order one (the identity), R the identity and S zero, every message verifies under the ZIP-215 rules that noble uses by default, and OpenSSL refuses it. strict-v0 does not decide it, so there is no vector. crosscheck.mjs checks it too.
- The test keys are public. Do not use them for anything.
- Node 24.6 or newer is needed for the reference verifier, because it needs ML-DSA in node:crypto. It was run on the current Node 24 only.
