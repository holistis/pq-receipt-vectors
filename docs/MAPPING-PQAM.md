# Mapping the pq-receipt-vectors cases onto pqam

Written 2 December 2026 by holistis (github.com/holistis). Read on 3 December 2026 by the maker of pqam, eltociear, who agreed to its publication and confirmed the points below. Updated the same day.

Read this first. Every pqam verdict in this file was predicted by reading the source at commit 72f3750. We installed and ran nothing of pqam. On 3 December 2026 the maker of pqam ran three of the readings himself on 72f3750 and wrote the results on AP2 issue 250: row 35 (spare bits in a signature text were accepted) and the throw on a lone surrogate were real bugs, both fixed in 8baf560; row 6 (an empty signature text) gives reject, BadSignature, as read. He also read section 4 and wrote that it matches his understanding, and he confirmed row 3 as a design difference. Cells that he did not run are still read only. Each pqam cell ends with "(read)" or says what was run, and the cells that changed say which commit they are about. The other predictions are still readings and are not settled by a run. Where the text or the source does not decide an outcome, the cell says "not decided by the text".

Thank you to eltociear for the explanation on AP2 issue 250 that this follows: verifyBy, verifyEntries and admit as the places to plug in, the signed message that pqam builds itself, signerFromSeed for reproducible keys, and the advice to rebuild every case as the same mutation instead of reusing our signatures.

## Summary

53 vectors of pq-receipt-vectors 0.3.6 (policy strict-v1, METHOD.md).

| result | rows | meaning |
|---|---|---|
| same | 36 | the same mutation on a pqam receipt gives the same accept or reject (the code often differs); 35 at 72f3750, 36 from 8baf560 |
| differs | 1 | row 3: strict-v1 accepts and pqam refuses, a design difference confirmed by the maker (row 35 differed at 72f3750 and is the same from 8baf560) |
| N/A | 16 | no pqam equivalent, reason in the row |
| open | 0 | no row had to be left open, but section 5 lists what the readings rest on |

The difference: a valid extra signature from a key that is not in the verifier's key list (row 3, accepted by strict-v1, refused by pqam). A second one existed at 72f3750: a signature text with spare bits in its last character (row 35, refused by strict-v1, accepted by pqam); the maker of pqam confirmed it as a bug and fixed it in 8baf560. Section 4 explains where they come from.

## 1. How the cases were rebuilt

Base receipt R: a pqam receipt (SPEC.md section 6, the fields of the receipt in vectors/pqam-0.1.json), signed with sign() by two enforcer keys, Ed (Ed25519) and PQ (ML-DSA-65), entries in the order Ed, PQ as in our vectors. Other keys: ES (ES256K), Ed2 (a second Ed25519 key) and attacker keys. All come from signerFromSeed with fixed seeds.

K is the key list given to verifyBy. We map our policy.require to K: require [EdDSA, ML-DSA-65] becomes K = [Ed, PQ], and require [EdDSA] becomes K = [Ed]. This follows the reading that for receipts the key list is the caller's decision (section 4, last point).

Where a strict-v1 rule is policy and not cryptography ("a classical-only receipt is fine when the policy only asks for it", "PQ is required"), the row also gives the admit() reading, because that is where pqam keeps such rules (admission.mjs:30-42, SPEC.md section 5.1).

Result column: it compares accept or reject only. Reason codes are listed so the difference can be seen. Our codes are informative (METHOD.md); pqam's codes are part of its vectors.

Order of checks differs. pqam checks the shape first (objects.mjs:174-175), then each entry in the order presented, and reports a missing key last (objects.mjs:126). strict-v1 checks shape, unknown algorithm, duplicate and missing required algorithm before it looks at any entry (src/verify.mjs:76-113). So a code can depend on the order of entries. Every row uses the order of our vector, Ed first and PQ second.

All line references are to the files of pqam at 72f3750, except "ours", which are files of pq-receipt-vectors.

## 2. The tables

Columns: row number in vectors/receipt-policy-v1.json, our vector id, what it tests, pqam function, the mutation on a pqam receipt, our expected verdict, the pqam verdict predicted by reading, and the result.

### accept

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 0 | accept-dual-eddsa-mldsa65 | both required signatures valid | verifyBy | none. R signed by Ed and PQ, K = [Ed, PQ] | accept, OK | accept, pq_level 3 (read; objects.mjs:101-128, 131-133, algs.mjs:30) | same |
| 1 | accept-dual-es256k-mldsa65 | the same with ES256K | verifyBy | none. R signed by ES and PQ, K = [ES, PQ] | accept, OK | accept, pq_level 3 (read; objects.mjs:101-128) | same |
| 2 | accept-classical-only-when-policy-is-classical | a receipt made classical-only is accepted when the policy only asks for that | verifyBy, then admit | R signed by Ed only, K = [Ed]; then admit() with the default policy | accept, OK | verifyBy: accept, pq_level 0. admit: admitted, verdict admitted-with-warning, reason NoPqIssuance, as long as no transition date is set (read; objects.mjs:131-133, admission.mjs:36-37) | same, under the default admission policy |
| 3 | accept-extra-valid-known-signature | a valid third signature next to the two required ones is allowed | verifyBy | R signed by Ed and PQ, plus an ES signature over the same message inserted as the second entry; K = [Ed, PQ] | accept, OK | reject, UnexpectedSigner on the ES entry: it is not in K, whatever its bytes are (read; objects.mjs:114-115, header comment objects.mjs:15-16). Built the other way, signed by all three and offered K = [Ed, PQ], it is BadSignature on the first entry (objects.mjs:109, 124). The maker of pqam confirmed this as intended: K is exactly the set of keys that must sign, there is no tier of keys that are trusted but not required, and each signature binds the hash of the sorted kids of K | differs |

### downgrade

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 4 | reject-downgrade-classical-only | policy asks for both, receipt carries only the classical signature | verifyBy; admit for the policy reading | R made classical-only: signed by Ed alone. K = [Ed, PQ]. Policy reading: K = [Ed], then admit() with pq_required_from set | reject, MISSING_REQUIRED_ALG | reject, BadSignature: the one signature was made for the key set {Ed}, K asks for {Ed, PQ} (read; objects.mjs:109, 124). If the PQ entry is stripped from a hybrid instead: reject, MissingSignature (objects.mjs:126). Policy reading: verifyBy accepts with pq_level 0; admit() refuses with NoPqIssuance at or after pq_required_from on an anchor or block time (admission.mjs:41), and with UntrustedTime on a local clock or no time (admission.mjs:38-39) | same verdict, code differs |
| 5 | reject-downgrade-pq-only | the mirror: only the PQ signature | verifyBy | R signed by PQ alone, K = [Ed, PQ] | reject, MISSING_REQUIRED_ALG | reject, BadSignature (read; objects.mjs:109, 124). Stripped from a hybrid: MissingSignature (objects.mjs:126) | same verdict, code differs |
| 6 | reject-downgrade-pq-entry-empty | the PQ entry is kept but its signature is empty | verifyBy | R signed by Ed and PQ, PQ signature text set to the empty string, K = [Ed, PQ] | reject, BAD_SIGNATURE | reject, BadSignature: the empty text decodes to zero bytes and the ML-DSA wrapper returns false instead of throwing (read; objects.mjs:28-33, 124, algs.mjs:18-24; their test objects.test.mjs:19 shows a short signature gives false; the maker of pqam ran this row on 3 December 2026 and got reject, BadSignature) | same |
| 7 | reject-downgrade-es256k-required-but-missing | policy asks for ES256K and PQ, only PQ is present | verifyBy | R signed by PQ alone, K = [ES, PQ] | reject, MISSING_REQUIRED_ALG | reject, BadSignature (read; objects.mjs:109, 124). Stripped from a hybrid: MissingSignature (objects.mjs:126) | same verdict, code differs |
| 49 | reject-hash-required-but-receipt-has-none | policy asks for classical and hash-based, receipt has classical and lattice | N/A | none | reject, MISSING_REQUIRED_ALG | N/A: SLH-DSA is not in pqam's algorithm table (algs.mjs:28-58). The structure, a required family the receipt lacks, is row 7 | N/A |

### binding

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 8 | reject-pq-half-stripped-from-hybrid-under-classical-policy | one half of a hybrid shown alone to a verifier that only asks for that half | verifyBy | R signed by Ed and PQ, the PQ entry removed, K = [Ed] | reject, BAD_SIGNATURE | reject, BadSignature: the signature covers the key set {Ed, PQ} and K gives {Ed} (read; objects.mjs:72-76, 109, 124). The mirror of pqam's own vector at vectors/pqam-0.1.json:1822 | same |
| 9 | reject-classical-half-stripped-from-hybrid-under-pq-policy | the mirror | verifyBy | R signed by Ed and PQ, the Ed entry removed, K = [PQ] | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:109, 124). Same path as pqam's vector at vectors/pqam-0.1.json:1822 | same |
| 10 | reject-signature-without-alg-and-kid-binding | signatures made over the bare payload, no label, alg, kid or signer set | verifyBy | each entry signed over the bare digest SHA3-256(JCS(body)) only | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:72-76, 124). pqam binds the type tag and the set of kids, and a kid is derived from alg and public key (objects.mjs:42-45); it does not put the alg and kid of each single signature into the message on their own, so this tests the nearest binding, not the same one | same |
| 11 | reject-signature-made-without-the-signer-set | signatures made without the signer set | verifyBy | each entry signed over tag, 0x00 and digest, without the last 32 bytes (the hash of the kids) | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:72-76, 124) | same |

### tamper

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 12 | reject-classical-valid-pq-flipped-bit | one bit of the PQ signature flipped | verifyBy | R signed by Ed and PQ, one bit of the PQ signature flipped, K = [Ed, PQ] | reject, BAD_SIGNATURE | reject, BadSignature on the PQ entry (read; objects.mjs:124, algs.mjs:18-24) | same |
| 13 | reject-classical-flipped-bit-pq-valid | one bit of the EdDSA signature flipped | verifyBy | one bit of the Ed signature flipped | reject, BAD_SIGNATURE | reject, BadSignature on the Ed entry (read; objects.mjs:124, algs.mjs:36-42) | same |
| 14 | reject-payload-changed-after-signing | the signed content was edited | verifyBy | window_used edited after signing, still a valid shape (otherwise Malformed comes first, objects.mjs:174-175) | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:64-66, 124). Same path as pqam's vectors at vectors/pqam-0.1.json:528 and :1698 | same |
| 15 | reject-signatures-of-another-receipt | valid signatures of a different receipt attached | verifyBy | the signature list of a second receipt (different at) attached to R | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:64-66, 124) | same |
| 16 | reject-truncated-pq-signature | the PQ signature is one byte short | verifyBy | last byte of the PQ signature removed | reject, BAD_SIGNATURE | reject, BadSignature: the wrapper turns a bad length into false (read; algs.mjs:18-24, objects.mjs:124) | same |
| 17 | reject-pq-signature-with-other-context | ML-DSA signature made with context "x" | verifyBy | PQ signature made with ML-DSA-65 and context "x" (needs the noble API directly, sign() cannot do it) | reject, BAD_SIGNATURE | reject, BadSignature: pqam verifies with the empty context (read; algs.mjs:3-4, 18-24, objects.mjs:124) | same |
| 18 | reject-extra-known-signature-invalid | an extra signature with a flipped bit: every present signature must verify | verifyBy | R signed by Ed, ES and PQ, K = [Ed, ES, PQ], one bit of the ES signature flipped | reject, BAD_SIGNATURE | reject, BadSignature on the ES entry (read; objects.mjs:124). With K = [Ed, PQ] the same receipt is refused earlier, UnexpectedSigner (objects.mjs:115); the verdict stays reject but then the row no longer tests the signature check | same |
| 19 | reject-es256k-required-flipped-bit | one bit of the ES256K signature flipped | verifyBy | R signed by ES and PQ, one bit of the ES signature flipped, K = [ES, PQ] | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:124, algs.mjs:49-55) | same |
| 50 | reject-hash-signature-flipped-bit | one bit of the SLH-DSA signature flipped | N/A | none | reject, BAD_SIGNATURE | N/A: SLH-DSA is not in pqam (algs.mjs:28-58). The structure is row 12 | N/A |
| 51 | reject-hash-signature-truncated | the SLH-DSA signature is one byte short | N/A | none | reject, BAD_SIGNATURE | N/A: SLH-DSA is not in pqam. The structure is row 16 | N/A |

### forgery

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 20 | reject-attacker-pq-signature-under-issuer-kid | attacker PQ signature written under the issuer's key id | verifyBy | second entry made by an attacker ML-DSA-65 key over the right message, written with the kid of PQ | reject, BAD_SIGNATURE | reject, BadSignature (read; objects.mjs:114-115, 124). Same mutation as pqam's vector "Q-Day forgery" at vectors/pqam-0.1.json:685 | same |
| 21 | reject-attacker-classical-signature-under-issuer-kid | attacker classical signature under the issuer's key id | verifyBy | first entry made by an attacker Ed25519 key over the right message, written with the kid of Ed | reject, BAD_SIGNATURE | reject, BadSignature on the first entry (read; objects.mjs:124) | same |

### unknown-alg

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 22 | reject-unknown-algorithm-entry | an entry whose algorithm the verifier does not know | verifyBy | third entry with an algorithm name pqam does not know (SLH-DSA-SHAKE-256f, as pqam's own vector does). Our vector uses ML-DSA-87, which pqam knows | reject, UNKNOWN_ALG | reject, UnknownAlgorithm (read; objects.mjs:113). Same mutation as vectors/pqam-0.1.json:847. With the literal ML-DSA-87 and a kid not in K: reject, UnexpectedSigner (objects.mjs:115) | same |
| 23 | reject-alg-none | an entry with alg none | verifyBy | third entry {alg none, kid none, sig empty} | reject, UNKNOWN_ALG | reject, UnknownAlgorithm: the table lookup is Object.hasOwn on a frozen object (read; objects.mjs:113, algs.mjs:28) | same |
| 24 | reject-algorithm-label-in-other-case | labels are compared exactly | verifyBy | first entry labelled ed25519 instead of Ed25519 | reject, UNKNOWN_ALG | reject, UnknownAlgorithm (read; objects.mjs:113) | same |

### duplicate

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 25 | reject-duplicate-algorithm | the same algorithm twice, the required one missing | verifyBy | R signed by Ed and PQ, PQ removed, the Ed entry copied, K = [Ed, PQ] | reject, DUPLICATE_ALG | reject, Malformed on the second Ed entry, reached before the missing PQ entry (read; objects.mjs:116, 126). Their test objects.test.mjs:38 covers a repeated entry | same verdict, code differs |
| 26 | reject-duplicate-algorithm-with-all-required-present | the same algorithm twice, nothing missing | verifyBy | entries Ed, PQ, Ed (copy), K = [Ed, PQ] | reject, DUPLICATE_ALG | reject, Malformed on the third entry (read; objects.mjs:116). pqam refuses the same key twice, not the same algorithm twice (section 4) | same verdict, code differs |

### relabel

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 27 | reject-eddsa-signature-relabelled-as-mldsa | EdDSA signature bytes under the ML-DSA-65 label | verifyBy | second entry {alg ML-DSA-65, kid of PQ, sig = the Ed signature bytes} | reject, BAD_SIGNATURE | reject, BadSignature: a 64-byte text is not an ML-DSA signature and the wrapper returns false (read; algs.mjs:18-24, objects.mjs:124) | same |
| 28 | reject-kid-of-other-algorithm | an ML-DSA-65 entry that points at the EdDSA key id | verifyBy | second entry {alg ML-DSA-65, kid of Ed, sig of PQ} | reject, UNTRUSTED_KEY | reject, UnexpectedSigner: the listed key with that kid is Ed25519, not ML-DSA-65 (read; objects.mjs:115, checked before the duplicate test at :116) | same verdict, code differs |
| 29 | reject-kid-points-at-another-trusted-key | a valid signature under the kid of another trusted key | verifyBy | first entry {alg Ed25519, kid of Ed2, sig of Ed}, K = [Ed, PQ] | reject, BAD_SIGNATURE | reject, UnexpectedSigner: Ed2 is not in K (read; objects.mjs:115). In pqam a key is either in K or refused; there is no "trusted but not required" tier to point at, so the row is the nearest reading. If Ed2 were also in K and had to sign, it would be BadSignature (objects.mjs:124) | same verdict, code differs |
| 52 | reject-hash-signature-relabelled-as-lattice | SLH-DSA signature under the ML-DSA-65 label | N/A | none | reject, BAD_SIGNATURE | N/A: SLH-DSA is not in pqam. The structure is row 27 | N/A |

### untrusted

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 30 | reject-valid-signature-from-untrusted-key | a valid PQ signature by a key that is not trusted | verifyBy | second entry signed by an attacker ML-DSA-65 key over the right message, under its own kid | reject, UNTRUSTED_KEY | reject, UnexpectedSigner (read; objects.mjs:115). Same as pqam's vectors at vectors/pqam-0.1.json:766 and :1727 | same verdict, code differs |
| 31 | reject-extra-entry-with-untrusted-key | an extra entry, valid signature, key not trusted: extras are not skipped | verifyBy | extra ES entry from an attacker key inserted between Ed and PQ, over the right message | reject, UNTRUSTED_KEY | reject, UnexpectedSigner on the extra entry (read; objects.mjs:115) | same verdict, code differs |

### malformed

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 32 | reject-signatures-not-a-list | signatures is an object | verifyBy | sig replaced by an object {ed, pq} | reject, MALFORMED | reject, MissingSignature "no sig list" (read; objects.mjs:102) | same verdict, code differs |
| 33 | reject-no-signatures | an empty list | verifyBy | sig replaced by [] | reject, MALFORMED | reject, MissingSignature on the first key of K (read; objects.mjs:126) | same verdict, code differs |
| 34 | reject-base64-with-padding | a signature text with padding characters | verifyBy | the Ed signature text with == appended | reject, BAD_SIGNATURE | reject, Malformed: the decoder only allows A-Z a-z 0-9 minus and underscore (read; objects.mjs:30, 122) | same verdict, code differs |
| 35 | reject-noncanonical-base64-trailing-bits | a signature text whose last character carries spare bits | verifyBy | the Ed signature text (86 characters) with its last character changed in the 4 spare bits | reject, BAD_SIGNATURE | At 72f3750: accept. The decoder checked the alphabet but not the canonical form, and Node's decoder ignores spare bits, so the bytes were the same and the signature verified (read; confirmed by a run of the maker; objects.mjs:28-33, 120, 124). The decoder behaviour was also checked on plain Node 24.22.3, outside pqam. From 8baf560: reject, Malformed: b64u.dec round-trips the text and refuses anything that is not canonical, and SPEC.md section 5 now states the rule (read in the diff, not run by us) | same from 8baf560 (differed at 72f3750) |
| 36 | reject-standard-alphabet-in-signature | plus and slash instead of minus and underscore in a signature | verifyBy | the PQ signature text with every minus and underscore character replaced by plus and slash | reject, BAD_SIGNATURE | reject, Malformed: the same decoder test (read; objects.mjs:30, 122) | same verdict, code differs |
| 37 | reject-noncanonical-payload-trailing-bits | spare bits in the payload text | N/A | none | reject, MALFORMED | N/A: a pqam receipt has no payload text. The signed bytes are SHA3-256 of the JCS of the JSON body (objects.mjs:64-66). The nearest thing is the JCS refusals, safe integers only and no lone surrogates (jcs.mjs:22, 25), which none of our vectors cover | N/A |
| 38 | reject-standard-alphabet-in-payload | plus and slash in the payload text | N/A | none | reject, MALFORMED | N/A: no payload text, as row 37 | N/A |
| 39 | reject-base64-standard-alphabet | a plus sign in the payload text | N/A | none | reject, MALFORMED | N/A: no payload text, as row 37 | N/A |

### agility

| # | our id | tests | pqam fn | mutation on a pqam receipt | ours | pqam, predicted by reading, not run | result |
|---|---|---|---|---|---|---|---|
| 40 | accept-three-families-under-classical-and-lattice | a hash-based signature as a valid extra | N/A | none | accept, OK | N/A: SLH-DSA is not in pqam (algs.mjs:28-58); a receipt carrying it would be refused as UnknownAlgorithm (objects.mjs:113). The structure, a valid extra signature, is row 3 | N/A |
| 41 | accept-three-families-under-classical-and-hash | the same receipt, policy asks classical and hash-based | N/A | none | accept, OK | N/A: SLH-DSA is not in pqam; a key list naming it fails at once with UnknownAlgorithm (objects.mjs:106) | N/A |
| 42 | accept-three-families-under-lattice-and-hash | policy asks lattice and hash-based | N/A | none | accept, OK | N/A: SLH-DSA is not in pqam | N/A |
| 43 | accept-classical-and-hash-only-receipt | a receipt made with classical and hash-based only | N/A | none | accept, OK | N/A: SLH-DSA is not in pqam | N/A |
| 44 | accept-lattice-withdrawn-its-signature-is-valid | trust in ML-DSA-65 withdrawn, its signature valid (control) | N/A | none | accept, OK | N/A: pqam has no withdrawn-trust setting (no distrust or withdraw in src), and the vector needs SLH-DSA. The nearest expression, dropping the key from K, makes every signature fail because each one covers the full key set (objects.mjs:109); see section 4 | N/A |
| 45 | accept-lattice-withdrawn-its-signature-is-garbage | withdrawn, and its signature is broken | N/A | none | accept, OK | N/A: as row 44 | N/A |
| 46 | accept-withdrawn-entry-under-a-key-id-nobody-trusts | withdrawn, and its key id is unknown | N/A | none | accept, OK | N/A: as row 44 | N/A |
| 47 | reject-withdrawn-lattice-signature-text-with-padding | withdrawn, but the signature text must still be canonical | N/A | none | reject, BAD_SIGNATURE | N/A: as row 44 | N/A |
| 48 | reject-bad-classical-signature-while-lattice-is-withdrawn | withdrawn, a broken classical signature is still refused | N/A | none | reject, BAD_SIGNATURE | N/A: as row 44 | N/A |

## 3. Reading the codes

Our reasons and pqam's codes line up like this for the rows above: BAD_SIGNATURE and BadSignature; UNKNOWN_ALG and UnknownAlgorithm; UNTRUSTED_KEY and UnexpectedSigner; DUPLICATE_ALG and Malformed (pqam counts duplicates by kid); MALFORMED and Malformed or MissingSignature; MISSING_REQUIRED_ALG and MissingSignature when a key is simply absent, but BadSignature when the receipt was made for a smaller key set than K. The last one is the most common code difference in the tables (rows 4, 5, 7).

## 4. Where policy and cryptography diverge

Which signatures must be present. strict-v1 has two lists: require (which algorithms must be present) and trusted (which keys may sign at all). An entry that is trusted, known and valid but not required is accepted (rows 3 and 40 to 43). pqam has one list, K. Every key in K must sign and an entry by any other key is refused (objects.mjs:104-126). So a valid extra signature is an accept in strict-v1 and a refusal in pqam. This is the one design difference that moves a verdict among the mapped rows (row 3).

What a signature is bound to. strict-v1 binds the set of entries as presented (METHOD.md, "What one signature covers"). pqam binds the set of keys the verifier expects: the message ends with the hash of the sorted kids of K (objects.mjs:72-76, 109). A receipt made for one key set can only be verified by a verifier that asks for exactly that set. The consequence for the withdrawal rows (44 to 48), read from the code: if a verifier stops trusting one algorithm and removes its key from K, every signature fails with BadSignature, since each covers the larger set. If the key stays in K, its signature must verify. So a pqam verifier cannot leave a broken algorithm out of account unless the signers signed for the smaller set. In strict-v1 the withdrawn entry stays bound but is not counted. Which of the two is better depends on who should fix the set, the verifier or the signer. We do not claim either is wrong.

Where "PQ required" lives. In strict-v1 it is part of require. In pqam it sits in two places: in K (if the caller lists a PQ key, verifyBy refuses a receipt without it) and in admit(), a separate policy verdict with min_pq_level (default 3), a transition date and a trusted time (admission.mjs:17-42). A classical-only receipt checked against a classical-only K verifies and is then a policy matter for admit() (rows 2 and 4). This is the split of SPEC.md section 5.1, and it is the place for strict-v1 rules like "classical-only is acceptable until a date".

Time. strict-v1 has no notion of time (METHOD.md, "Known limits"). admit() refuses after a transition date only on a time from an anchor or a block, never on the verifier's own clock (admission.mjs:38-41).

Encoding. strict-v1 wants canonical base64url for the payload and for every signature. At 72f3750 pqam checked the alphabet and refused padding (objects.mjs:30) but did not check the canonical form, so spare bits passed (row 35); this was fixed in 8baf560. pqam has no payload text, and its JCS only allows safe integers and well-formed strings (jcs.mjs:22, 25).

Repeats. strict-v1 refuses the same algorithm twice. pqam refuses the same key twice (objects.mjs:116) and nothing stops two different keys of one algorithm from both being in K and both signing. None of our vectors has two different trusted keys of one algorithm both signing, so no row shows this.

The second direction in your note. You wrote that for a receipt pqam leaves "which keys must sign" to whoever supplies K. We read the same: verifyBy takes K from the caller (objects.mjs:173-179), the receipt body names no key (objects.mjs:302-308), and a mandate names its enforcer only by a CAIP-10 id (objects.mjs:251), so no signed list of enforcer keys exists for a receipt. No row of the table shows it differently. What differs is what stands behind a weak K: in pqam, admit() can still refuse (rows 2 and 4); in strict-v1 nothing stands behind require.

## 5. What we do not know or could not judge

Apart from the three runs by the maker of pqam named at the top, all pqam verdicts are readings. A run in a throwaway environment would settle the rest.

Library behaviour was not read. We did not read @noble/post-quantum 0.7.1 or @noble/curves 2.4.0 (pinned in package.json). Several rows (6, 12, 13, 16, 17, 19, 27) assume that verify returns false or throws on a flipped, short, empty or wrongly labelled signature. The wrappers turn both into false (algs.mjs:18-24, 36-42, 49-55), and pqam's own test checks that a 3-byte signature gives false (test/objects.test.mjs:19), but an empty text and the other lengths were not checked by us.

Row 35 rests on how Node decodes base64url. We checked it on plain Node 24.22.3 with a three-line snippet that does not touch pqam: AAA and AAB decode to the same bytes. pqam declares Node 20 or newer, and we did not check older versions.

The two inputs our METHOD.md leaves undecided, the other value of s in an ECDSA signature and small-order Ed25519 keys, have no row. Whether pqam accepts them depends on noble defaults that we did not read.

Codes that depend on the order of entries. Verdicts do not change, but a code can (for example row 3 built the other way, row 18 with K of two keys).

Row 3 could be read another way. If pqam's intent is that K may list more keys than are required to sign, the verdict would be accept. The code and the header comment (objects.mjs:15-16, 104-126) say every key in K must sign and any other signer is refused, so we predict refuse.

Rows 29 and 3 use the nearest reading, because pqam has no tier of keys that are trusted but not required.

The throw. payment.reason and payment.tx accept any string of 1 to 512 characters (objects.mjs:201, 231-232), and JCS throws on a lone surrogate (jcs.mjs:22). We read that verifyBy may throw an exception instead of returning a refusal for such a receipt. The maker of pqam ran it on 72f3750 and confirmed that it threw a CanonicalizationError, and fixed it in 8baf560: check() now canonicalises the object, so every verify function returns Malformed and does not throw (read in the diff, not run by us). A caller that treats an exception as a refusal got the same verdict before.

The N/A rows may gain an equivalent if pqam adds SLH-DSA or a way to withdraw trust. We did not read interop/ap2-pq-conformance or interop/ap2-evidence-pack, since they are about other objects than receipts.

## 6. What pqam tests that our 53 vectors do not

Fields the format does not define (vectors/pqam-0.1.json:1396), amounts as JSON numbers (:1315), a signature made under another type tag (:1088), a signature by the wrong role (:1007, :1643), a receipt or revoke checked against the wrong mandate (:1585), a minimum ML-DSA level (:3129) and admission against a trusted time (:3019 to :3145).

Cite as: github.com/holistis/pq-receipt-vectors, mapping onto pqam, 2 December 2026, updated 3 December 2026.

