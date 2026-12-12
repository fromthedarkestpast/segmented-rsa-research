---
name: audit-security-claim
description: Check a security, novelty or performance claim about the segmented RSA construction before it goes into a README, assessment or commit message. Use when writing or reviewing any statement about security, uniformity, or advantages.
---

# Audit a claim

Work through these in order and write the answer next to the claim.

1. **Who is the attacker and what do they hold?** Default: N and e only. A claim that needs
   the seeds, a factor, or a transcript is a different threat model and must say so.
2. **Ideal or actual?** Results that assume HKDF behaves as a random function hold in the
   ideal model only. Say "in the ideal-HKDF model" and do not upgrade it.
3. **Marginal or joint?** Uniformity of one factor does not cover the joint structure of
   seed and factor, or of p and q.
4. **Statistics on secret factors are not security.** Bit frequencies and chi-square tests
   describe the generator's output, not how hard N is to factor.
5. **Exact beats sampled.** Prefer enumeration at toy size, or a proof, over sampling. If
   sampling, correct for the number of comparisons (see `run-research-battery`).
6. **Control.** Compare against the conventional baseline under the same constraints
   (top two bits, odd, gcd(e, p-1) = 1, same primality test).
7. **Key management.** Count every secret that must be stored. Seeds equal the factors in
   size, so they save no storage and add a second secret of equal sensitivity.
8. **Prior art.** Deterministic RSA key generation from a seed exists (FIPS 186-5, and the
   C2SP det-keygen spec using HMAC_DRBG with a seed of at least 16 bytes). A claim of novelty has to say
   what this does that those do not.
9. **Self-checks.** A verifier that shares code with the generator shows consistency, not
   correctness (see `write-independent-verifier`).

## Wording

| Do not write | Write instead |
|---|---|
| "more secure than RSA" | "no demonstrated security advantage" |
| "uniform primes" | "each reachable prime is output with probability 1/\|S\| in the ideal-HKDF model, checked at toy size" |
| "205 bits of extra security" | "205 bits shared between seed and factor, a structural relationship that helps an attacker who learns a seed" |
| "attack-resistant" | "no attack from N alone found; seed leakage recovers the factor" |

Record outcomes in `research/ASSESSMENT.md` with the limitations beside the result.
