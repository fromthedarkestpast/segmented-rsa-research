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

## Interpretation and limitations

The construction deliberately retains every unselected seed segment. Therefore the output factor is strongly related to its secret seed. The report quantifies this relationship; it does not show that an attacker can recover the seed or factor the public modulus.

The bit-frequency and position counts are descriptive only. Proper statistical testing needs larger samples, confidence intervals, multiple-testing corrections, and comparisons against conventional prime generation. Most importantly, an attacker sees N, not its factors; tests on generated factors are not a substitute for factoring attacks or a mathematical reduction.

Do not use this construction for production cryptography.
