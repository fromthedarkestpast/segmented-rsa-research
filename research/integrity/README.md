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
