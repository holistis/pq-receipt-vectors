# Contributing

Before you change anything, run `node tools/gate.mjs`. It runs every check and takes about a minute. A change that turns it red is not merged.

What is welcome: a vector that is wrong or missing (with the reason), a verifier that you ran the vectors or the battery against (see docs/OUTSIDE-RUNS.md), a target for the battery for your own format, a better wording where the text says more than the code does.

What is kept stable, so that others can rely on it:
- A vector id is never reused and never changes meaning. vectors/ids.json lists every id that has been published since 0.3.1; a test fails when one is missing. A vector that turns out to be wrong is retired with a reason in that file and in CHANGELOG.md, and a corrected one gets a new id.
- The signing label (x402-pq-vectors/v1) and the rules of strict-v1 change only with a new construction version, never inside a minor release.
- Numbers in the documents are tied to the files by tests. If you add a vector, the counts change in the same commit.

Changes go through a pull request, and the check named test has to pass. The maker answers when able, without a promise of a time.
