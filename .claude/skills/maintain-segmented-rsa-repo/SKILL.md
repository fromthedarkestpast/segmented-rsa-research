---
name: maintain-segmented-rsa-repo
description: Repository housekeeping for the segmented RSA project, covering layout, CI, diagrams, docs consistency and commit checks. Use when committing, opening a pull request, editing CI, or reconciling docs with code.
---

# Maintain the repository

## Layout

- `segmented_rsa_unrestricted.py`: generator, CLI, `make_key`.
- `segmented_rsa_keys.py`: `SegmentedRSAKey` class and strict transcript format (no new derivation).
- `Conventional Code/conventional_rsa.py`: baseline. `tests/test_conventional_rsa.py` is the copy
  pytest runs. `Conventional Code/tests/test_conventional_rsa.py` is a near-duplicate that
  `pyproject.toml` does not collect; keep them in sync or remove one.
- `research/cryptanalysis/`: diagnostics, exact toy distribution, seed-leak attack and tests.
- `research/integrity/`: verifier, independent derivation, `strict_verify.py` (CLI), `fault_sweep.py`,
  `full_check.py` (everything, one exit code) and their tests.
- `research/ASSESSMENT.md`, `research/NEXT_TEST_PLAN.txt`: current findings and plan.
- `docs/diagrams/*.svg`, `docs/*.pdf`: describe the implementation; update them if the
  algorithm changes.

## Before committing

1. `python research/integrity/full_check.py` (includes pytest), and the 30-run flake loop if randomness is involved (`run-research-battery`).
2. If the candidate derivation changed, change the salt version label and the known-answer tests.
3. Update `research/ASSESSMENT.md` or `NEXT_TEST_PLAN.txt` when a result changes.
4. Check README statements still match the code (segment eligibility, constraints, commands).
5. Never commit real keys or seed primes (`SECURITY.md`). Results files are git-ignored at the root.

## CI

`.github/workflows/tests.yml` runs pytest on Python 3.11 and the 1000-sample distribution
diagnostic, then uploads the JSON. A change that can make either flaky needs the flake loop.

## Branches and pull requests

Work on a branch named `claude/<topic>` or similar, keep commits logically separate (fix,
experiment, docs), and describe in the pull request what was measured and what was not.

## Versioning (strict)

- `0.1.0` is the untouched original (commit `010a5a0`, tag `v0.1.0`). Never edit, rebase or
  rewrite it. If the tag is missing on the remote, recreate it on `010a5a0` only.
- Every change after it belongs to `0.1.1` or later. Current working version: **0.1.1**.
- Each change adds a line to `CHANGELOG.md` under the current version. The version in
  `pyproject.toml` must equal the newest changelog heading (`tests/test_version.py`).
- Do not change the derivation (`SALT`, HKDF labels, candidate rules) inside 0.1.x; that
  changes every derived key and needs a new `SALT` label and a new minor version.
- Results, assessments and test-plan entries should name the version they were produced with.
