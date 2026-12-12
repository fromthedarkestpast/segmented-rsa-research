---
name: benchmark-keygen
description: Benchmark segmented versus conventional RSA prime generation and summarize timing, attempts and seed regenerations (Test D in the test plan). Use when measuring performance at 256, 512 or 1024-bit factors.
---

# Benchmark key generation (Test D)

```bash
mkdir -p /tmp/bench && cd /tmp/bench
python <repo>/segmented_rsa_unrestricted.py --samples 100 --factor-bits 512
python <repo>/.claude/skills/benchmark-keygen/scripts/summarize_results.py results.json
```

The CLI runs both methods back to back, `--samples` keys each, and writes `results.json`.
The summary prints median, quartiles and maximum time, median and maximum prime-search
attempts, seed regenerations, and the segmented/conventional median ratio.

## Conventions

- Use at least 100 samples before quoting a median. 1024-bit factors are slow in pure
  Python with SymPy; start at 256 and 512, then scale up.
- Report the Python version, CPU, and the sample count next to every number.
- Compare like with like: both methods share the candidate constraints, the exponent 65537,
  SymPy's `isprime` and the round-trip check, so any gap comes from the extra seed searches.
- `make_key` already verifies the modulus bit length, p != q, invertibility of e modulo the
  Carmichael value, and the round trip, so a completed run passed those checks.
- Do not extrapolate to RSA-2048 from smaller sizes without measuring it, and do not claim
  performance beyond what the run measured.

## Reference point

15 keys per method at 512-bit factors: segmented median 0.070 s, conventional 0.047 s
(about 1.5x). That is a small sample and indicative only.
