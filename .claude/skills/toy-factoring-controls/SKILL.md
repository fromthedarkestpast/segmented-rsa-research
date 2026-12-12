---
name: toy-factoring-controls
description: Run controlled factoring comparisons of segmented versus conventional toy moduli using the same tools and hardware (Test E in the test plan). Use when measuring whether segmented moduli factor differently at small sizes.
---

# Controlled factoring experiments (Test E)

Goal: reproducible toy-scale results only. A toy comparison cannot support a claim about
RSA-2048.

## Design

- Generate paired sets: N segmented moduli and N conventional moduli at the same factor size.
  Use the same bit constraints and the same `E`. Below about 96-bit factors segmented
  generation can need seed regeneration; keep `seed_regenerations` in the log.
- Same factoring tool, same version, same machine, same time limit for both sets. Randomize
  the run order so load drift does not line up with one method.
- Start small. In pure Python, factoring 128-bit moduli (64-bit factors) takes a while;
  512-bit moduli (256-bit factors) need number-field-sieve tools and hours to days, so scale
  up only with the right tooling installed (check for `ecm`, `msieve`, `cado-nfs` or `yafu`).
- Record per modulus: method, parameters, runtime, success or failure, tool version.

## Analysis

- Compare runtime distributions with a rank test (Mann-Whitney) and report effect sizes with
  intervals, not a bare p-value.
- If an effect appears, check it against the exact-distribution result first: in the
  ideal-HKDF model one factor is uniform over reachable primes, so a difference in factoring
  time of N alone should not exist. A real difference points at a bug, a bias at small sizes
  (unreachable primes, aborted seeds) or a measurement artifact.
- Say plainly when the result is null.
