"""Deterministic transcript consistency checker for the research prototype.

This detects accidental inconsistencies against the same implementation. It is
not an independent implementation, a MAC, or proof against malicious tampering.

Checks beyond field-by-field regeneration:

* both seeds must be distinct probable primes (the construction's precondition);
* each attempt counter must be the *first* acceptable candidate, so a transcript
  that skips an earlier valid prime is rejected (the output must be canonical);
* each output factor must differ from its own seed and satisfy gcd(E, factor-1)=1;
* attempt counters above ``max_attempts`` are rejected, which bounds the work an
  untrusted transcript can make the verifier do.
"""
import math
from sympy import isprime
from segmented_rsa_unrestricted import (
    E, candidate, encode_seeds, layout, positions
)

FIELDS = (
    "bits", "seed_p", "seed_q", "Y", "C", "positions",
    "attempt_p", "attempt_q", "p", "q", "N", "e", "d"
)

DEFAULT_MAX_ATTEMPTS = 100_000  # matches the generator's default search limit


def _acceptable(value, seed):
    """The generator's acceptance rule applied to an already-derived candidate."""
    return value != seed and value % E != 1 and isprime(value)


def verify_transcript(record, max_attempts=DEFAULT_MAX_ATTEMPTS):
    """Return False if any derived field or RSA relationship is inconsistent."""
    try:
        if any(field not in record for field in FIELDS):
            return False
        bits = record["bits"]
        sp, sq = record["seed_p"], record["seed_q"]
        if bits < 64 or sp.bit_length() != bits or sq.bit_length() != bits:
            return False
        if sp == sq or not isprime(sp) or not isprime(sq):
            return False
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        pos = [positions(master, factor, y, c) for factor in (0, 1)]
        if record["Y"] != y or record["C"] != c or record["positions"] != pos:
            return False
        attempts = (record["attempt_p"], record["attempt_q"])
        if any(not 1 <= a <= max_attempts for a in attempts):
            return False

        factors = []
        for factor, (seed, attempt) in enumerate(zip((sp, sq), attempts)):
            # Canonical output: no earlier candidate may already be acceptable.
            for earlier in range(attempt - 1):
                value = candidate(seed, bits, widths, pos[factor], master, factor, earlier)
                if _acceptable(value, seed):
                    return False
            value = candidate(seed, bits, widths, pos[factor], master, factor, attempt - 1)
            if not _acceptable(value, seed):
                return False
            factors.append(value)

        p, q = factors
        if p != record["p"] or q != record["q"] or p == q:
            return False
        n = p * q
        if record["N"] != n or record["e"] != E:
            return False
        lam = math.lcm(p - 1, q - 1)
        if math.gcd(E, lam) != 1 or (E * record["d"]) % lam != 1:
            return False
        return n.bit_length() == 2 * bits
    except (ArithmeticError, KeyError, TypeError, ValueError, OverflowError, AttributeError):
        return False
