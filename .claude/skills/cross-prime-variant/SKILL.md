---
name: cross-prime-variant
description: Specify and implement the original cross-prime segment-copy variant as a separate module (Test C in the test plan) and run the same battery on it. Use when asked to build or compare the cross-prime construction.
---

# Cross-prime variant (Test C)

The HKDF variant in `segmented_rsa_unrestricted.py` must stay unchanged. Put the new one in
`segmented_rsa_crossprime.py` with its own tests and its own salt label
(for example `segmented-rsa-crossprime-v1`).

## Write the specification first

Settle each point in a short spec file before coding, because the plan leaves them open:

- replacement direction (p receives from q, q from p, or both);
- segment mapping (same index, shifted, or derived);
- collision handling when a copied segment makes p equal q or breaks a constraint;
- endpoint behavior for the first and last segments, including the forced top bits and lowest bit;
- whether source segments are copied or transformed.

## Risk to test before any claim

Copying segments between p and q puts bits shared by both factors inside N itself. That is
the setting where structure-specific factoring applies: Fermat-style factoring when the
factors are close, and lattice methods when a block of bits is common. Test these on toy
moduli before saying anything about security. This is a risk to examine, not a finding.

## Battery to repeat

1. Functional: primality, p != q, modulus bit length, gcd(e, lambda) = 1, round trip.
2. Distribution: the exact enumeration in `toy_exact_marginal.py` computes one factor's
   marginal. For this variant compute the **joint** distribution of (p, q) at toy size, since
   the marginal alone would hide the dependence.
3. Integrity: a verifier plus fault injection (see `write-independent-verifier`).
4. Cryptanalysis: Fermat and shared-block experiments at toy size, with conventional controls.
5. Performance: same conventions as `benchmark-keygen`.

PASS means both constructions are compared directly and reproducibly, as in the test plan.
