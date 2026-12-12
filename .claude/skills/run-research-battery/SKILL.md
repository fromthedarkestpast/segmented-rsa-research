---
name: run-research-battery
description: Run the full test suite, flake check and research diagnostics for the segmented RSA repo and interpret the results correctly. Use before committing, when CI fails, or when asked to run or continue the tests.
---

# Run the research battery

From the repo root (Python 3.10+, `python -m pip install -r requirements-dev.txt`).

1. **Suite.** `python -m pytest -q` should report 27 passed in about 2 s. The paths come
   from `pyproject.toml` (`tests`, `research/cryptanalysis`, `research/integrity`).
2. **Flake check** after touching anything stochastic. Any failure in 30 runs is a bug in
   the test or the code, never bad luck:
   `for i in $(seq 30); do python -m pytest -q -p no:cacheprovider | tail -1; done | sort | uniq -c`
3. **Distribution diagnostic.** CI runs 1000 samples:
   `python research/cryptanalysis/distribution_analysis.py --samples 300 --factor-bits 256 --output /tmp/dist.json`
4. **Exact toy distribution.** `python research/cryptanalysis/toy_exact_marginal.py --bits 16`.
   Every row must end in `True`.
5. **Key-generation run.** `python segmented_rsa_unrestricted.py --samples 100 --factor-bits 256`
   writes `results.json` and `results.csv` into the current directory. Run it outside the
   repo (or at the root, where both are git-ignored). Summarize with the `benchmark-keygen` skill.
6. **Full integrity and security check.** `python research/integrity/full_check.py` (about 30 s, exit 0 only
   if every step passes; `--quick` for a short run). Run it before every commit that touches code.

## Interpreting results

- A maximum |z| over many bit positions needs a multiple-comparison correction:
  `python .claude/skills/run-research-battery/scripts/multiple_comparisons.py --z 3.10 --m 253`
  gives about 0.49 (Bonferroni), so the z of 3.10 in the test plan is not an anomaly.
- A chi-square test at alpha 0.05 fails once in 20 runs by design. Never put a tight
  sampling threshold in pytest; use exact enumeration or fixed seeds.
- Passing primality and round-trip tests shows correctness, not security.
- Below about 96-bit factors the replacement window can be exhausted (large Y, C=1). Failures
  there are expected and handled by `make_key` (see `tests/test_robustness.py`), but
  `distribution_analysis.py` and direct `segmented_prime` calls do not retry.

## Recording

Add a dated bullet to the COMPLETED section of `research/NEXT_TEST_PLAN.txt` with sample
counts, factor size, CI run id if any, and the numbers. Do not commit raw `results.json`.
