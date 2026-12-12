#!/usr/bin/env python3
"""Strict transcript verification command (research prototype, version 0.1.1).

    python research/integrity/strict_verify.py transcript.json
    python research/integrity/strict_verify.py -            # read stdin

Exit status: 0 = every check passed, 1 = verification failed, 2 = unreadable or
non-canonical input. Nothing but "OK" on stdout means success.

A transcript passes only if ALL of these hold:
  1. strict canonical parsing (exact fields, no duplicates, no floats, no bools,
     canonical decimal strings);
  2. the shared-code verifier accepts it (first-acceptable attempt, distinct
     probable-prime seeds, factor != seed, e*d = 1 mod lambda);
  3. the independent derivation (hashlib/hmac only) reproduces layout, positions,
     attempt counters and both factors from the seeds;
  4. d is the canonical value e^-1 mod lcm(p-1, q-1) (not d + k*lambda);
  5. N = p*q has exactly 2*bits bits, p != q, raw round trips succeed;
  6. for bits >= 256: |p - q| > 2^(bits-100) and d > 2^bits (FIPS 186-5 style).

What it does NOT prove: that a transcript is the one an honest machine produced.
Anyone can forge a self-consistent transcript for keys they generated themselves.
Authentication needs a MAC or signature over the transcript, which is not provided.
"""
import argparse
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from segmented_rsa_keys import MAX_BITS, MIN_BITS, loads_transcript  # noqa: E402
from research.integrity import independent_derivation as indep  # noqa: E402
from research.integrity.verifier import verify_transcript  # noqa: E402

E = 65537
DEFAULT_MAX_ATTEMPTS = 100_000


def strict_check(record: dict, max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> list:
    """Return a list of failure strings; an empty list means the transcript passed."""
    failures = []
    try:
        # Types first: bool is an int subclass (True == 1) and must never pass as a number.
        numeric = ("bits", "seed_p", "seed_q", "Y", "C", "attempt_p", "attempt_q",
                   "p", "q", "N", "e", "d")
        if not isinstance(record, dict) or any(type(record.get(f)) is not int for f in numeric):
            return ["a numeric field is missing or is not a plain integer"]
        pos = record.get("positions")
        if (not isinstance(pos, list) or len(pos) != 2 or
                any(not isinstance(r, list) or any(type(x) is not int for x in r) for r in pos)):
            return ["positions must be two lists of plain integers"]
        bits = record["bits"]
        if not MIN_BITS <= bits <= MAX_BITS:
            return ["bits outside the supported range"]
        sp, sq, p, q = record["seed_p"], record["seed_q"], record["p"], record["q"]
        n, d = record["N"], record["d"]
        ap, aq = record["attempt_p"], record["attempt_q"]
        if not (1 <= ap <= max_attempts and 1 <= aq <= max_attempts):
            return ["attempt counter out of bounds"]

        if not verify_transcript(record, max_attempts):
            failures.append("shared-code consistency/canonicality check failed")

        derived = indep.derive(sp, sq, bits, max_attempts=max(ap, aq))
        if derived is None:
            failures.append("independent derivation found no factor within the claimed attempts")
        else:
            expected = (derived["Y"], derived["C"], derived["positions"],
                        derived["attempts"], derived["factors"])
            claimed = (record["Y"], record["C"], record["positions"], [ap, aq], [p, q])
            if expected != claimed:
                failures.append("independent derivation disagrees with the transcript")

        if p == q:
            failures.append("p equals q")
        if n != p * q or n.bit_length() != 2 * bits:
            failures.append("N is not p*q with 2*bits bits")
        if record["e"] != E:
            failures.append("public exponent is not 65537")
        lam = math.lcm(p - 1, q - 1)
        if math.gcd(E, lam) != 1:
            failures.append("gcd(e, lambda) != 1")
        elif d != pow(E, -1, lam):
            failures.append("d is not the canonical inverse of e modulo lcm(p-1, q-1)")
        if not all(pow(pow(m, E, n), d, n) == m for m in (0, 1, 2, 42, n - 1)):
            failures.append("raw RSA round trip failed")
        if bits >= 256:
            if abs(p - q) <= 1 << (bits - 100):
                failures.append("|p - q| is too small (Fermat-style factoring risk)")
            if d <= 1 << bits:
                failures.append("d is not larger than 2^bits")
    except Exception as exc:  # any malformed value must fail closed
        failures.append(f"verification raised {type(exc).__name__}")
    return failures


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("transcript", help="transcript JSON file, or - for stdin")
    parser.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
    args = parser.parse_args(argv)
    try:
        text = sys.stdin.read() if args.transcript == "-" else Path(args.transcript).read_text(encoding="utf-8")
        record = loads_transcript(text)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"INPUT ERROR: {exc}", file=sys.stderr)
        return 2
    failures = strict_check(record, args.max_attempts)
    if failures:
        for line in failures:
            print(f"FAIL: {line}", file=sys.stderr)
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
