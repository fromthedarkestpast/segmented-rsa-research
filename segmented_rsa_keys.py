"""Class API and strict transcript format for the segmented RSA research prototype.

Research only. A thin wrapper over the unchanged 0.1.x derivation in
segmented_rsa_unrestricted.py; it adds no new key-derivation behaviour.

A transcript contains the seed primes, both factors and the private exponent d.
Treat a transcript file exactly like a private key.
"""
from __future__ import annotations

import json
import math
import re

from sympy import isprime

from segmented_rsa_unrestricted import (
    E, MAX_SEED_REGENERATIONS, SALT, encode_seeds, layout, positions,
    search_prime, segmented_prime,
)

VERSION = "0.1.1"
DERIVATION = SALT.decode()  # "segmented-rsa-unrestricted-v1"
BIG_FIELDS = ("seed_p", "seed_q", "p", "q", "N", "d")      # decimal strings in JSON
SMALL_FIELDS = ("bits", "Y", "C", "attempt_p", "attempt_q", "e")
FIELDS = ("derivation", "bits", "seed_p", "seed_q", "Y", "C", "positions",
          "attempt_p", "attempt_q", "p", "q", "N", "e", "d")
MIN_BITS, MAX_BITS = 64, 4096
MAX_TRANSCRIPT_BYTES = 1_000_000
_CANONICAL_INT = re.compile(r"(0|[1-9][0-9]*)\Z")


def _reject_constant(name):
    raise ValueError(f"non-finite JSON constant {name!r}")


def _reject_float(text):
    raise ValueError(f"floating-point number {text!r} is not allowed")


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate JSON key")
    return dict(pairs)


def _is_int(value):
    return type(value) is int  # rejects bool, which is an int subclass


def dumps_transcript(record: dict) -> str:
    """Canonical JSON: fixed key order, big integers as decimal strings."""
    out = {}
    for name in FIELDS:
        value = record[name] if name != "derivation" else record.get("derivation", DERIVATION)
        out[name] = str(value) if name in BIG_FIELDS else value
    return json.dumps(out, separators=(",", ":")) + "\n"


def loads_transcript(text: str) -> dict:
    """Strict parser. Raises ValueError on anything that is not canonical."""
    if not isinstance(text, str) or len(text.encode("utf-8", "surrogatepass")) > MAX_TRANSCRIPT_BYTES:
        raise ValueError("transcript missing or too large")
    obj = json.loads(text, parse_float=_reject_float, parse_constant=_reject_constant,
                     object_pairs_hook=_no_duplicate_keys)
    if not isinstance(obj, dict) or set(obj) != set(FIELDS):
        raise ValueError("transcript must be an object with exactly the defined fields")
    if obj["derivation"] != DERIVATION:
        raise ValueError("unknown derivation label")
    record = {"derivation": obj["derivation"]}
    for name in BIG_FIELDS:
        value = obj[name]
        if not isinstance(value, str) or len(value) > 2600 or not _CANONICAL_INT.match(value):
            raise ValueError(f"{name} must be a canonical decimal string")
        record[name] = int(value)
    for name in SMALL_FIELDS:
        if not _is_int(obj[name]):
            raise ValueError(f"{name} must be an integer")
        record[name] = obj[name]
    pos = obj["positions"]
    if (not isinstance(pos, list) or len(pos) != 2 or
            any(not isinstance(row, list) or not all(_is_int(x) for x in row) for row in pos)):
        raise ValueError("positions must be two lists of integers")
    record["positions"] = [list(row) for row in pos]
    if not MIN_BITS <= record["bits"] <= MAX_BITS:
        raise ValueError(f"bits must be between {MIN_BITS} and {MAX_BITS}")
    return record


class SegmentedRSAKey:
    """A segmented-RSA research key: seeds, factors and exponents with a transcript.

    The repr never shows secret values. Use `to_json()` (secret) or `public_json()`.
    """

    __slots__ = ("_r",)
    VERSION = VERSION
    DERIVATION = DERIVATION

    def __init__(self, record: dict):
        self._r = dict(record)

    # -- construction --------------------------------------------------------
    @classmethod
    def from_seeds(cls, seed_p: int, seed_q: int, bits: int, max_attempts: int = 100_000):
        """Derive the key for two given seed primes (deterministic)."""
        if not MIN_BITS <= bits <= MAX_BITS:
            raise ValueError(f"bits must be between {MIN_BITS} and {MAX_BITS}")
        if seed_p == seed_q or seed_p.bit_length() != bits or seed_q.bit_length() != bits:
            raise ValueError("seeds must be distinct and exactly `bits` long")
        if not (isprime(seed_p) and isprime(seed_q)):
            raise ValueError("seeds must be probable primes")
        master = encode_seeds([seed_p, seed_q], bits)
        y, c, widths = layout(master, bits)
        pos = [positions(master, k, y, c) for k in (0, 1)]
        p, ap, _ = segmented_prime(seed_p, bits, widths, pos[0], master, 0, max_attempts)
        q, aq, _ = segmented_prime(seed_q, bits, widths, pos[1], master, 1, max_attempts)
        if p == q:
            raise RuntimeError("output factors collided")
        d = pow(E, -1, math.lcm(p - 1, q - 1))
        return cls({"derivation": DERIVATION, "bits": bits, "seed_p": seed_p, "seed_q": seed_q,
                    "Y": y, "C": c, "positions": pos, "attempt_p": ap, "attempt_q": aq,
                    "p": p, "q": q, "N": p * q, "e": E, "d": d})

    @classmethod
    def generate(cls, bits: int = 1024, max_attempts: int = 100_000):
        """Generate a fresh key; redraws seeds if the replacement window is exhausted."""
        for _ in range(MAX_SEED_REGENERATIONS + 1):
            sp, _, _ = search_prime(bits, max_attempts)
            sq, _, _ = search_prime(bits, max_attempts)
            if sp == sq:
                continue
            try:
                return cls.from_seeds(sp, sq, bits, max_attempts)
            except RuntimeError:
                continue
        raise RuntimeError("could not generate a key within the regeneration limit")

    @classmethod
    def from_json(cls, text: str):
        return cls(loads_transcript(text))

    # -- public data ---------------------------------------------------------
    @property
    def bits(self) -> int: return self._r["bits"]
    @property
    def n(self) -> int: return self._r["N"]
    @property
    def e(self) -> int: return self._r["e"]
    @property
    def public_key(self) -> tuple[int, int]: return (self._r["N"], self._r["e"])

    def public_json(self) -> str:
        return json.dumps({"derivation": DERIVATION, "N": str(self.n), "e": self.e},
                          separators=(",", ":")) + "\n"

    # -- secret data (explicit access only) ----------------------------------
    @property
    def private_exponent(self) -> int: return self._r["d"]
    @property
    def factors(self) -> tuple[int, int]: return (self._r["p"], self._r["q"])
    @property
    def seeds(self) -> tuple[int, int]: return (self._r["seed_p"], self._r["seed_q"])

    def to_json(self) -> str:
        """Canonical transcript. CONTAINS SECRETS (seeds, p, q, d)."""
        return dumps_transcript(self._r)

    def record(self) -> dict:
        return dict(self._r)

    # -- verification --------------------------------------------------------
    def verify(self, max_attempts: int = 100_000) -> list[str]:
        """Strict verification; returns a list of failures, empty means OK."""
        from research.integrity.strict_verify import strict_check
        return strict_check(self._r, max_attempts)

    def __repr__(self) -> str:
        return f"<SegmentedRSAKey bits={self.bits} N={self.n.bit_length()}-bit secrets hidden>"

    __str__ = __repr__
