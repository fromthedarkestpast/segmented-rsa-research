#!/usr/bin/env python3
"""Multiple-comparison p-values for the largest |z| among m comparisons.

Example: python multiple_comparisons.py --z 3.10 --m 253
"""
import argparse
from statistics import NormalDist


def corrected(z, m):
    single = 2 * (1 - NormalDist().cdf(abs(z)))
    return {
        "z": z,
        "comparisons": m,
        "single_two_sided_p": single,
        "bonferroni_p": min(1.0, m * single),
        "sidak_p": 1 - (1 - single) ** m,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--z", type=float, required=True)
    parser.add_argument("--m", type=int, required=True)
    args = parser.parse_args()
    if args.m < 1:
        parser.error("--m must be at least 1")
    for key, value in corrected(args.z, args.m).items():
        print(f"{key}: {value:.5f}" if isinstance(value, float) else f"{key}: {value}")
