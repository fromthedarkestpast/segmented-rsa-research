---
name: segmented-rsa-research
description: Work on the segmented RSA key-generation research prototype: run tests and diagnostics, change the generator or verifier, add experiments, or write claims about security. Use for any edit to this repository's code, tests, or research docs.
---

# Segmented RSA research workflow

Research prototype only. Never present it as production cryptography.

## Run

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q                      # full suite, about 2 s, must stay flake-free
python research/cryptanalysis/distribution_analysis.py --samples 300 --factor-bits 256
python research/cryptanalysis/toy_exact_marginal.py --bits 16
```

## Rules for changes

- The candidate derivation (`hkdf`, `layout`, `positions`, `candidate`) is versioned by
  `SALT`. Changing it changes every derived key; bump the version label and keep a known answer.
- Tests must be deterministic or have a negligible failure rate. Sampling tests need a bound
  that is not tight; prefer exact enumeration or fixed seeds.
- Factor sizes below 96 bits can exhaust the replacement window (large Y, C=1). Expect
  `RuntimeError` from `segmented_prime` there and retry with fresh seeds.
- The verifier shares code with the generator. It checks consistency and canonicity, not
  independence. An independent implementation is still open (Test A).

## Claims discipline

Established here: HKDF matches RFC 5869; the output factor is exactly uniform over reachable
primes in the ideal model (toy-size enumeration); a leaked seed recovers a factor at toy size.
Not established: any security advantage, RSA-size attacks, the cross-prime variant.
Do not infer factoring security from statistics about secret factors. Update
`research/ASSESSMENT.md` when a result changes.

## Related skills

- `run-research-battery`: test suite, flake loop, diagnostics, how to read the numbers.
- `benchmark-keygen`: timing and attempt statistics (Test D), with a summarizer script.
- `audit-security-claim`: checklist and wording for any security or novelty statement.
- `write-independent-verifier`: derivation spec and plan for a second implementation (Test A).
- `partial-key-exposure-experiments`: seed-leak and lattice experiments at toy size (Test B).
- `cross-prime-variant`: spec and battery for the original cross-prime idea (Test C).
- `toy-factoring-controls`: matched factoring comparisons (Test E).
- `maintain-segmented-rsa-repo`: layout, CI, docs consistency, commit checks.
