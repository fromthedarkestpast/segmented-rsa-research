# Unrestricted Segmented RSA Prime-Generation Experiment

**Research prototype only. Do not use for real encryption, signatures, or production key generation.**

## Research question

Can a deterministic segmentation-and-replacement procedure, seeded by two independently generated secret primes, produce valid RSA factors in a reproducible way?

This is a custom **RSA key-generation experiment**, not a new RSA encryption algorithm. The resulting public-key arithmetic is ordinary two-prime RSA.

## Construction

For factor size b, generate two conventional random seed primes s_p and s_q. Combine their fixed-width encodings as secret input to HKDF-SHA-256. Derive:

- Y in {5, 6, ..., 10}, the number of segments;
- C in {1, 2}, the number of segments to replace;
- C distinct segment positions for each factor, selected from the complete range. The first and last segments are eligible.

Partition each seed's b-bit representation into Y balanced segments. Remainder bits are distributed among the first segments; no bits are dropped. For each attempt counter, derive replacement bits with a factor-specific, counter-specific HKDF label and replace the selected segments. Then set the top two bits and least-significant bit, reject candidates where gcd(65537, n-1) != 1, and run a probable-prime test. The first accepted output prime is used as the RSA factor. Multiply the two output factors to form the modulus.

**The seed primes are not the RSA factors.** Reconstructing the private key requires retaining both seed primes and using the identical algorithm version and parameters.

## Run

Python 3.10+.

```bash
python -m pip install -r requirements-dev.txt
pytest -q
python segmented_rsa_unrestricted.py --samples 100 --factor-bits 256
```

For a 2048-bit modulus smoke test, use `--factor-bits 1024`. Large runs may take time.

## Interpretation and limitations

- The method has no demonstrated security advantage over standard RSA key generation.
- It performs seed-prime generation **and** a second prime search, so additional work is expected.
- The output distribution has not been shown to be uniform or cryptographically equivalent to standard RSA prime generation.
- The seed/output relationship and fixed-bit structure require cryptanalysis; primality and RSA round-trip tests do not establish security.
- SymPy probable-prime testing and Python big integers are not production cryptographic components and are not constant-time.
- Deterministic regeneration does not add entropy or increase RSA security strength.
- Seed primes are secret key material. Loss prevents reconstruction; disclosure compromises the derived private key.

Use a maintained cryptographic library's standard RSA key-generation API with OAEP or PSS for real applications.

## Research status

An exploratory implementation for reproducibility, correctness testing, distribution analysis, and performance comparison. No novelty, security, or production-readiness claim is made.

**Use as a class (0.1.1):** `SegmentedRSAKey.generate(1024)` or `.from_seeds(seed_p, seed_q, bits)`; `.verify()` returns a list of failures (empty means OK); `.to_json()` is a secret transcript. Strict command: `python research/integrity/strict_verify.py transcript.json`; everything: `python research/integrity/full_check.py`.

**Versions:** `0.1.0` is the original state of this repository (tag `v0.1.0`). Fixes, analysis and tests made since belong to `0.1.1`; see [CHANGELOG.md](CHANGELOG.md).

See [research/ASSESSMENT.md](research/ASSESSMENT.md) for the current security and novelty assessment: the construction is not more secure than standard RSA key generation, its output factor is exactly uniform over reachable primes in the ideal model, and a leaked seed exposes its factor.


## Conventional RSA baseline

The standalone conventional implementation is kept in [Conventional Code/](Conventional%20Code/). It provides a clean baseline for comparison with segmented prime generation and uses the same candidate bit constraints, public exponent, SymPy primality test, and RSA round-trip checks.

### Conventional key-generation pipeline

![Conventional RSA key-generation pipeline](docs/diagrams/conventional-pipeline.svg)

### Conventional prime-search loop

![Conventional RSA prime-search loop](docs/diagrams/conventional-prime-search.svg)

Run the baseline from the repository root:

```bash
python "Conventional Code/conventional_rsa.py" --samples 100 --factor-bits 256
```

Its tests are included in the repository's main pytest suite.
## Visual documentation

The diagrams below describe the current repository implementation. They are explanatory schematics, not empirical performance results.

### Key-generation pipeline

![Segmented RSA key-generation pipeline](docs/diagrams/pipeline.svg)

### Segment replacement

![Illustrative segmented factor representation](docs/diagrams/segmentation.svg)

### Factor derivation steps

![Factor derivation details](docs/diagrams/derivation-details.svg)

Performance and distribution charts will be added only after reproducible benchmark data has been generated and committed.
