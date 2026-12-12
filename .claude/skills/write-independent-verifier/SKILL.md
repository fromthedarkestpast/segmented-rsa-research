---
name: write-independent-verifier
description: Build or extend an independent verifier and known-answer vectors for the HKDF segmented RSA variant (Test A in the test plan). Use when writing a second implementation, fault-injection tests, or versioned test vectors.
---

# Independent verifier (Test A)

`research/integrity/verifier.py` imports the generator's `candidate`, `layout` and
`positions`, so it checks consistency and canonicality but not independence. A second
implementation must use only `hashlib` and `hmac` and its own primality test, and must not
import from `segmented_rsa_unrestricted`.

## Specification (version label `segmented-rsa-unrestricted-v1`)

- **HKDF** is RFC 5869 over SHA-256 with the fixed salt `b"segmented-rsa-unrestricted-v1"`,
  maximum output 255*32 bytes. Extract: `PRK = HMAC(salt, ikm)`. Expand: `T(i) = HMAC(PRK, T(i-1) || info || i)` with a one-byte counter from 1.
- **Master input** (`encode_seeds`): for each seed in order (p seed, q seed), the factor size
  in bits as 2 bytes big-endian, then the seed as `ceil(bits/8)` bytes big-endian.
- **Layout**: `v = HKDF(master, b"layout/Y-C", 32)`; `Y = 5 + v[0] % 6`; `C = 1 + v[1] % 2`.
- **Widths**: split `bits` into Y parts; the first `bits % Y` parts get one extra bit.
- **Positions** for factor f in {0, 1}: `scores = HKDF(master, "positions/f", 32*Y)`; take
  the C segment indices with the smallest 32-byte score (ties broken by index), sorted ascending.
- **Candidate** for attempt index k (0-based): `stream = int(HKDF(master, "replace/f/k", ceil(bits/8))) & (2^bits - 1)`.
  Walking segments from the most significant end, replace each chosen segment's bits with the
  same bit positions of `stream`; then OR in the top two bits and the lowest bit.
- **Acceptance**: candidate != its seed, candidate mod 65537 != 1, and a probable prime. The first
  acceptable candidate is the factor; the transcript attempt counter is k + 1.
- **Key**: N = p*q, lambda = lcm(p-1, q-1), d = e^-1 mod lambda, e = 65537.

Confirm each line above against the code before relying on it; the code is the reference.

## Vectors and faults

- Store versioned vectors as JSON under `research/integrity/vectors/` (seeds, Y, C, positions,
  attempts, p, q, N, d) and add a test that both implementations reproduce them.
- Test accidental corruption (single bit flips in serialized bytes) separately from
  adversarial rewriting (a consistent forged transcript), and say which one each test covers.
- The existing verifier already rejects non-minimal attempts, composite or equal seeds, and
  attempt counters above 100,000. The independent one must too.

## Status

Strict command: `python research/integrity/strict_verify.py transcript.json` (exit 0/1/2) and
`python research/integrity/full_check.py` for everything. Byte-level fault injection lives in
`research/integrity/fault_sweep.py`. Forgery of a self-consistent transcript is not detectable
without authentication.

Done: `research/integrity/independent_derivation.py` implements the specification above from
`hashlib` and `hmac` only, and `research/integrity/vectors/v1.json` holds five known-answer
vectors; `test_independent_derivation.py` checks both implementations against them and against
random keys. Still open: canonical serialization of whole transcripts, byte-level fault injection,
and adversarial rewrites. Regenerate the vectors only when the derivation version changes.
