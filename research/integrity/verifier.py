"""Deterministic transcript consistency checker for the research prototype.

This detects accidental inconsistencies against the same implementation. It is
not an independent implementation, a MAC, or proof against malicious tampering.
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

def verify_transcript(record):
    """Return False if any derived field or RSA relationship is inconsistent."""
    try:
        if any(field not in record for field in FIELDS):
            return False
        bits = record["bits"]
        sp, sq = record["seed_p"], record["seed_q"]
        if bits < 64 or sp.bit_length() != bits or sq.bit_length() != bits:
            return False
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        pos = [positions(master, factor, y, c) for factor in (0, 1)]
        if record["Y"] != y or record["C"] != c or record["positions"] != pos:
            return False
        if not (1 <= record["attempt_p"] and 1 <= record["attempt_q"]):
            return False
        p = candidate(sp, bits, widths, pos[0], master, 0, record["attempt_p"] - 1)
        q = candidate(sq, bits, widths, pos[1], master, 1, record["attempt_q"] - 1)
        if p != record["p"] or q != record["q"] or p == q:
            return False
        if not isprime(p) or not isprime(q):
            return False
        n = p * q
        if record["N"] != n or record["e"] != E:
            return False
        lam = math.lcm(p - 1, q - 1)
        if math.gcd(E, lam) != 1 or (E * record["d"]) % lam != 1:
            return False
        return n.bit_length() == 2 * bits
    except (ArithmeticError, KeyError, TypeError, ValueError, OverflowError):
        return False
