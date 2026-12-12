# Security and novelty assessment

Date: 2026-12-12. Scope: the HKDF-derived replacement variant in
`segmented_rsa_unrestricted.py`. The cross-prime variant (Test C in
`NEXT_TEST_PLAN.txt`) is not covered. Research prototype; nothing here is a
production-security claim.

## Bottom line

1. **It is not more secure than standard RSA key generation.** Nothing in the
   construction makes N harder to factor, and I found no way it makes N easier
   to factor from the public key alone.
2. **The public modulus looks like an ordinary one.** In the ideal-HKDF model
   each output factor is *exactly* uniform over the primes it can reach (see
   "Output distribution" below). So the construction does not weaken N, which
   is a real and checkable property, but it is the absence of a defect, not an
   advantage.
3. **The extra secrets cost you.** The seeds are as large as the factors and
   must be guarded like the private key. A leaked seed hands over its factor
   (toy attack included; RSA-size analysis rests on published bounds, not on
   code in this repo).
4. **As a security construction it is unlikely to interest practitioners.**
   Deterministic RSA key generation from a seed already exists with a 16-byte
   seed and standard analysis. As a worked example of *why* structure-preserving
   seeds add nothing, and of how to test such a claim honestly, it has some
   teaching and methodology value.

## Output distribution (new result)

For a fixed layout, a seed prime sp is uniform over the seed space S, the
replacement redraws the bits of the chosen segments, and the first acceptable
draw is kept. Group the primes of S by their bits outside the chosen segments:
sp lands in a group with probability proportional to the group's size, and the
output is uniform over the group minus sp. For any prime p in a group of size
k >= 2:

    P(p) = sum over sp != p in the group of [ 1/|S| * 1/(k-1) ] = 1/|S|

So every reachable prime has the same probability 1/|S|. This is a
"resample part of the number" step that leaves the uniform distribution
unchanged. Primes alone in their group are never output (the generator aborts
for such seeds).

Checked by exact brute-force enumeration with a sieve (not the repo's candidate
or isprime code, no sampling) at 16-bit factors:
`research/cryptanalysis/toy_exact_marginal.py`,
`research/cryptanalysis/test_toy_exact_marginal.py`. Every reachable prime came
out at exactly 1/|S| for every layout checked.

What this does and does not show:

- It holds under idealized HKDF output and for one factor's marginal
  distribution. It says nothing about the joint structure of seed and factor.
- At tiny sizes some layouts replace only forced bits or leave one prime per
  window, so some primes are unreachable and some seeds abort. That is a
  toy-size artifact, but see "Code findings" for its real-size footprint.
- This closes the open item in the test plan about a "largest single-position
  z of about 3.10 across 253 bit positions": the chance of a maximum that large
  under no effect is about 0.49 (Bonferroni, 0.39 Sidak). The mean bit-frequency
  gap (50.029% vs 49.873%) has z of about 0.10. Neither is an anomaly, and the
  exact-uniformity result predicts none.

## Seed leakage (new result)

Every factor keeps all seed bits outside at most C of Y segments, so it equals
its seed with at most two unknown blocks, and at most 40% of its bits unknown
(Y=5, C=2 is the worst case).

- Toy attack, implemented and tested: given N and one leaked seed, with Y, C and
  positions unknown, brute force over all 200 layouts recovers the factor at
  32-bit factors (`research/cryptanalysis/seed_leak_attack.py`). A seed from a
  different key recovers nothing.
- At RSA size brute force is infeasible and I did not implement the lattice
  attack. The published bound
  ([Herrmann and May, ASIACRYPT 2008](https://iacr.org/archive/asiacrypt2008/53500412/53500412.pdf),
  Theorem 4) gives, for a balanced modulus, polynomial-time recovery when the
  unknown part of a factor is up to about 50% of its bits in one block, and up
  to about 41.4% in two blocks (I computed these from the theorem's exponent).
  This scheme's worst case, 40%, is inside that range with little margin. The
  result is heuristic, and approaching the bound needs large lattices, so read
  it as a warning that the seeds must be treated as the private key, not as a
  demonstrated 2048-bit break.

Consequence: the README already says seed disclosure compromises the key. The
point to add is that seeds are not a *weaker-risk* secret than p and q; they
are an equally sensitive secret, stored in addition to the key.

## Storage and prior art

- The seeds are as large as the factors (b bits each, 2b in total), the same
  size as p and q. Storing seeds saves nothing over storing the key.
- A seed-based deterministic design needs far less: the
  [C2SP deterministic key generation spec](https://github.com/C2SP/C2SP/blob/main/det-keygen.md)
  derives RSA keys from a seed of at least 16 bytes through HMAC_DRBG, aligned
  with FIPS 186-5, mainly to make reproducible test vectors. That is a standard
  tool for the "regenerate a key from a seed" use case that this scheme would
  otherwise be motivated by.
- If the cross-prime variant copies segments between p and q, shared bits
  appear inside N itself. That is the setting where shared-structure attacks
  (Fermat-style factoring when the factors are close, lattice methods when bits
  are shared) apply, so it needs testing before any claim. This is a risk to
  test, not a finding.

## Code findings (fixed in this change)

| Finding | Evidence | Fix |
|---|---|---|
| The segmented search exhausts its window at small sizes (large Y, C=1), failing about 1.3% of 64-bit seed pairs, 0.7% at 80 bits, 0% at 96 and 128 | 600 trials per size | `make_key` draws fresh seeds, bounded by `MAX_SEED_REGENERATIONS`, and records `seed_regenerations` |
| `research/integrity/test_fault_injection.py` failed about 3% of CI runs for that reason | `make_record()` raised in 20 of 2000 calls at HEAD; 3 calls per run | Retry loop in the helper; 0 failures in 30 consecutive full runs |
| The verifier accepted transcripts using a later acceptable attempt, so outputs were not canonical | 20 of 20 constructed transcripts accepted | Verifier requires the first acceptable attempt |
| The verifier did not check that seeds are distinct probable primes, or that a factor differs from its seed | Composite-seed transcript accepted | Checks added |
| The verifier's work was unbounded in the attempt counter | Reading the code | `max_attempts` cap (default 100,000) |
| HKDF had no known-answer test | None existed | RFC 5869 test cases 1 to 3 added; the implementation matches |

The two new canonicity tests fail on the old verifier and pass on the new one.

## Performance (small sample)

At 512-bit factors, 15 keys per method: segmented median 0.070 s versus
conventional 0.047 s, about 1.5x. That comes from the extra seed searches. Treat
it as indicative only; it is not the full Test D benchmark.

## Not done

- No lattice or Coppersmith implementation, so no RSA-size attack result.
- No cross-prime variant and no 1024-bit benchmark.
- Integrity (0.1.1): an independent re-derivation (same author, same specification),
  known-answer vectors, a strict verification command and byte-level fault injection exist
  (`research/integrity/`). Transcript provenance is not covered: a self-consistent forged
  transcript passes, because nothing authenticates it.
- No formal reduction, side-channel analysis, or review of SymPy's primality test.
- The exact-distribution result is at toy size; the general statement rests on
  the symmetry argument above.
