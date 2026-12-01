# Security and wrong vectors

What counts as a problem here, in order of how much it matters:
1. A vector that is wrong: it says accept where a verifier must refuse, or the other way round.
2. The reference verifier or the attack battery accepts something that the policy in METHOD.md says it must refuse.
3. Something in this repository that could harm a person who runs it: a script that reads or writes outside its own folder, a dependency problem, a release that does not match its tag.

How to report: use the private vulnerability reporting of this repository (the Security tab), or open an ordinary issue for a wrong vector. A wrong vector is not a secret: it is fixed in public, with the date, and the person who found it is named in the commit and in CHANGELOG.md unless they ask not to be.

What to expect: this project has one maker and no support contract. Reports are answered as soon as the maker can, with no promise of a time. Only the latest release is looked after. The test keys in this repository are public on purpose and protect nothing; reporting them is not needed.

This repository is not a certification and not a security audit of any verifier. A clean run shows that the checks passed, nothing more.
