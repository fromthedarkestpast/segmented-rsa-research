#!/usr/bin/env python3
"""Conventional two-prime RSA key-generation baseline for research comparison.

Research/educational implementation. Uses Python integers and SymPy probable
primality testing; it is not a production cryptographic implementation.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import secrets
import statistics
import time
from pathlib import Path

from sympy import isprime

E = 65537


def random_candidate(bits: int) -> int:
    """Return a uniformly random odd candidate with its top two bits set."""
    if bits < 3:
        raise ValueError("factor size must be at least 3 bits")
    return secrets.randbits(bits) | (3 << (bits - 2)) | 1


def search_prime(bits: int, max_attempts: int = 100_000) -> tuple[int, int, float]:
    """Search random candidates until a probable prime is found.

    Candidates for which E does not have an inverse modulo candidate - 1
    are skipped. Since E is prime, candidate % E == 1 is the relevant case.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts must be positive")

    started = time.perf_counter()
    for attempts in range(1, max_attempts + 1):
        candidate = random_candidate(bits)
        if candidate % E == 1:
            continue
        if isprime(candidate):
            return candidate, attempts, time.perf_counter() - started

    raise RuntimeError("prime search attempt limit exceeded")


def rsa_roundtrip(n: int, d: int) -> bool:
    """Small deterministic raw-RSA correctness check (not a padding test)."""
    return all(pow(pow(m, E, n), d, n) == m for m in (0, 1, 2, 42, n - 1))


def make_key(factor_bits: int, max_attempts: int = 100_000) -> dict:
    """Generate a conventional two-prime RSA key and return public metrics."""
    if factor_bits < 64:
        raise ValueError("factor_bits must be at least 64")

    started = time.perf_counter()
    p, attempts_p, time_p = search_prime(factor_bits, max_attempts)
    q, attempts_q, time_q = search_prime(factor_bits, max_attempts)
    while p == q:
        q, extra_attempts, extra_time = search_prime(factor_bits, max_attempts)
        attempts_q += extra_attempts
        time_q += extra_time

    n = p * q
    lam = math.lcm(p - 1, q - 1)
    d = pow(E, -1, lam)

    if n.bit_length() != 2 * factor_bits:
        raise AssertionError("unexpected modulus bit length")
    if not rsa_roundtrip(n, d):
        raise AssertionError("RSA round-trip check failed")

    return {
        "method": "conventional",
        "elapsed_seconds": time.perf_counter() - started,
        "factor_bits": [p.bit_length(), q.bit_length()],
        "modulus_bits": n.bit_length(),
        "attempts": [attempts_p, attempts_q],
        "prime_search_seconds": [time_p, time_q],
        "rsa_roundtrip": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--factor-bits", type=int, default=128)
    parser.add_argument("--max-attempts", type=int, default=100_000)
    parser.add_argument("--json", type=Path, default=Path("conventional-results.json"))
    parser.add_argument("--csv", type=Path, default=Path("conventional-results.csv"))
    args = parser.parse_args()

    if not 1 <= args.samples <= 10_000:
        parser.error("--samples must be between 1 and 10000")
    if args.factor_bits < 64 or args.max_attempts < 1:
        parser.error("invalid factor size or attempt limit")

    rows = []
    for sample in range(1, args.samples + 1):
        row = make_key(args.factor_bits, args.max_attempts)
        row["sample"] = sample
        rows.append(row)

    elapsed = [row["elapsed_seconds"] for row in rows]
    report = {
        "warning": "Research baseline only; not production cryptography.",
        "configuration": {
            "samples": args.samples,
            "factor_bits": args.factor_bits,
            "modulus_bits": 2 * args.factor_bits,
            "public_exponent": E,
        },
        "summary": {
            "keys": len(rows),
            "median_seconds": statistics.median(elapsed),
            "mean_seconds": statistics.mean(elapsed),
            "all_roundtrips_passed": all(row["rsa_roundtrip"] for row in rows),
        },
        "samples": rows,
    }

    args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    with args.csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=sorted({key for row in rows for key in row}))
        writer.writeheader()
        writer.writerows(rows)

    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
