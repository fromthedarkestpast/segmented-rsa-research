# Segmented RSA: exploratory cryptanalysis

These diagnostics examine implementation structure and empirical output statistics. They are **not** a cryptanalysis proof, a security certification, or evidence that segmented RSA is harder to factor.

## Run

From the repository root:

```bash
python -m pip install -r requirements-dev.txt
python research/cryptanalysis/distribution_analysis.py --samples 300 --factor-bits 256
python -m pytest -q research/cryptanalysis
```

For a more relevant RSA-2048 sample, use `--factor-bits 1024`; this will take longer.

## What is measured

- Distribution of derived segment counts and replacement counts.
- Selected segment positions, grouped by Y (so positions are compared only when eligible).
- Prime-search attempts.
- Hamming distance between each seed and its resulting prime.
- Number of unchanged bits in unselected segments.
- Per-bit output-one frequency.

## Exact and attack-model scripts

```bash
python research/cryptanalysis/toy_exact_marginal.py --bits 16
python -m pytest -q research/cryptanalysis
```

- `toy_exact_marginal.py`: exact output distribution of one factor at toy sizes, by brute-force enumeration (no sampling).
- `seed_leak_attack.py`: toy brute-force recovery of a factor from N and one leaked seed. Toy scale only; RSA-size analysis would need lattice methods, which are not implemented here.

## Interpretation and limitations

The construction deliberately retains every unselected seed segment. Therefore the output factor is strongly related to its secret seed. The report quantifies this relationship; it does not show that an attacker can recover the seed or factor the public modulus.

The bit-frequency and position counts are descriptive only. Proper statistical testing needs larger samples, confidence intervals, multiple-testing corrections, and comparisons against conventional prime generation. Most importantly, an attacker sees N, not its factors; tests on generated factors are not a substitute for factoring attacks or a mathematical reduction.

Do not use this construction for production cryptography.
