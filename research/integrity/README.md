# Integrity / fault-injection research

Run from the repository root:

```bash
python -m pytest -q research/integrity
```

The verifier reconstructs layout, positions, candidate factors, and RSA
relationships from a transcript. Tests mutate seeds, layout metadata, selected
positions, search attempts, factors, modulus, and private exponent.

**Scope limitation:** this is a consistency checker using the same candidate
implementation. It can catch accidental corruption or mismatched records, but
it is not an independent implementation, cryptographic authentication, proof
of machine integrity, or protection against an attacker able to rewrite both
the transcript and verifier. A truly independent verifier and authenticated
transcript are future work.

## Strict verification command (0.1.1)

```bash
python research/integrity/strict_verify.py transcript.json   # exit 0 ok, 1 failed, 2 bad input
python research/integrity/full_check.py                       # everything, about 30 s; --quick for a short run
```

Create a transcript with `SegmentedRSAKey.generate(1024).to_json()`. **A transcript contains the
seeds, p, q and d: treat the file like a private key** and never commit it. The strict command
requires canonical parsing, shared-code consistency, an independent re-derivation, canonical `d`,
and (for 256+ bit factors) FIPS-style bounds on |p-q| and d.

It checks consistency and canonicality, not provenance: anyone can produce a self-consistent
transcript for keys they generated. Authenticating a transcript needs a MAC or signature, which
is not provided.

## Independent derivation and known-answer vectors

`independent_derivation.py` is a second implementation of the v1 derivation. It imports
nothing from the generator, only `hashlib` and `hmac`, and uses its own HKDF and
Miller-Rabin test. `vectors/v1.json` holds fixed-seed known-answer vectors (64, 128 and
256-bit factors); `test_independent_derivation.py` checks that both implementations
reproduce them and agree on random keys.

Limits: the same author wrote it from the same specification, so a shared misreading
would not be caught. Byte-level fault injection and adversarial transcript rewriting are
still open (Test A in `research/NEXT_TEST_PLAN.txt`).
