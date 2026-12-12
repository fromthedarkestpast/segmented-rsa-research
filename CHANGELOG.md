# Changelog

Versioning rule: `0.1.0` is the original state of the repository (commit `010a5a0`,
tag `v0.1.0`) and is never modified. All changes made after it belong to `0.1.1` and later.
The version in `pyproject.toml` must match the newest heading below (checked by
`tests/test_version.py`).

## 0.1.1 - 2026-12-12

Bug fixes, new analysis and tests. The derivation (`SALT`, HKDF labels, candidate rules) is
unchanged, so keys derived from the same seeds are identical to 0.1.0.

### Fixed
- `make_key` (segmented) aborted when the replacement window held no acceptable prime, which
  happens for about 1.3% of 64-bit seed pairs. It now draws fresh seeds, bounded by
  `MAX_SEED_REGENERATIONS`, and records `seed_regenerations` in each row.
- `research/integrity/test_fault_injection.py` failed about 3% of runs for the same reason
  (`make_record()` raised in 20 of 2000 calls); the helper now retries.
- The transcript verifier accepted non-canonical transcripts (a later acceptable attempt
  instead of the first), composite or equal seeds, a factor equal to its seed, and unbounded
  attempt counters. It now rejects all four.

### Added
- `research/integrity/independent_derivation.py`: second implementation of the v1 derivation
  using only `hashlib` and `hmac`, plus `research/integrity/vectors/v1.json` known-answer vectors.
- `research/cryptanalysis/toy_exact_marginal.py`: exact output distribution at toy size
  (each reachable prime has probability 1/|S| in the ideal-HKDF model).
- `research/cryptanalysis/seed_leak_attack.py`: toy recovery of a factor from one leaked seed.
- `research/ASSESSMENT.md`: security and novelty assessment.
- RFC 5869 known-answer tests for `hkdf()`; robustness and version tests.
- Repository skills under `.claude/skills/`.
- `segmented_rsa_keys.py`: `SegmentedRSAKey` class (`generate`, `from_seeds`, `verify`, `to_json`,
  `public_json`) over the unchanged derivation, plus a strict canonical transcript format.
  `repr` never shows secrets.
- `research/integrity/strict_verify.py`: strict verification command with exit codes
  (0 ok, 1 failed, 2 bad input). Adds a canonical-`d` check, bool/float/duplicate-key rejection,
  independent re-derivation, and FIPS-style bounds on |p-q| and d for bits >= 256.
- `research/integrity/fault_sweep.py`: byte-level fault injection (substitution, deletion,
  truncation of every position); about 12,800 mutations over 64/128/256-bit transcripts, none accepted.
- `research/integrity/full_check.py`: one command running every integrity and security check;
  wired into CI.
- Verified that the original 0.1.0 generator reproduces all known-answer vectors, so the
  derivation is unchanged.
- `strict_check` rejects bool, float and string values for numeric fields when called directly
  (found by `full_check.py`: `C=True` passed because `True == 1`).

### Changed
- `research/NEXT_TEST_PLAN.txt`, README files and `pyproject.toml` (version 0.1.1).

## 0.1.0

Original repository state before any of the changes above.
