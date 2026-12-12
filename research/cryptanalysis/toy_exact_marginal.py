"""Exact output distribution of the segment-replacement step at toy sizes.

Model (the "ideal HKDF" model): a seed prime is uniform over the allowed primes,
the layout (Y, C, chosen segments) is independent of it, and the replacement
bits are fresh uniform draws; the first acceptable draw is kept. Enumeration is
brute force over every seed and every replacement value with a sieve, so it does
not use the repository's candidate() or isprime().

Result (proved here by exact enumeration for small sizes, and by a one-line
symmetry argument in general): for a fixed layout, every prime whose window
contains at least one other prime is output with probability exactly 1/|S|,
where S is the seed space; primes that are alone in their window are never
output (the generator aborts for such seeds). So the output factor is uniform
over the reachable primes. The step is a "resample part of the number" move that
leaves the uniform distribution invariant.

This says the *marginal distribution of one factor* matches ordinary random
prime generation. It does NOT say anything about the secrecy of the seeds, the
joint structure of (seed, factor), or factoring hardness.
"""
import argparse
import itertools
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from segmented_rsa_unrestricted import E, balanced_widths


def sieve(limit):
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i::i] = bytearray(len(flags[i * i::i]))
    return flags


def segment_masks(bits, y):
    masks, offset = [], 0
    for width in balanced_widths(bits, y):
        masks.append(((1 << width) - 1) << (bits - offset - width))
        offset += width
    return masks


def seed_space(bits, flags):
    lo = 3 << (bits - 2)
    return [n for n in range(lo | 1, 1 << bits, 2) if flags[n] and n % E != 1]


def submasks(mask):
    sub = mask
    while True:
        yield sub
        if sub == 0:
            return
        sub = (sub - 1) & mask


def exact_marginal(bits, y, chosen, flags=None, seeds=None):
    """Return (distribution, aborting_seed_count, seed_count) for one layout."""
    flags = flags if flags is not None else sieve(1 << bits)
    seeds = seeds if seeds is not None else seed_space(bits, flags)
    forced = (3 << (bits - 2)) | 1
    mask = 0
    for index in chosen:
        mask |= segment_masks(bits, y)[index]
    dist, aborts = {}, 0
    for seed in seeds:
        base = seed & ~mask
        outputs = set()
        for sub in submasks(mask):
            value = (base | sub) | forced
            if value != seed and flags[value] and value % E != 1:
                outputs.add(value)
        if not outputs:
            aborts += 1
            continue
        weight = Fraction(1, len(seeds) * len(outputs))
        for value in outputs:
            dist[value] = dist.get(value, 0) + weight
    return dist, aborts, len(seeds)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bits", type=int, default=16)
    args = parser.parse_args()
    flags = sieve(1 << args.bits)
    seeds = seed_space(args.bits, flags)
    print(f"bits={args.bits}  |S|={len(seeds)}")
    print("Y  C  layouts  abort-fraction(min..max)  all-probabilities-equal-1/|S|")
    for y in range(5, 11):
        for c in (1, 2):
            layouts = list(itertools.combinations(range(y), c))
            aborts, exact = [], True
            for chosen in layouts:
                dist, abort, n = exact_marginal(args.bits, y, chosen, flags, seeds)
                aborts.append(abort / n)
                exact &= all(p == Fraction(1, n) for p in dist.values())
            print(f"{y:<2} {c}  {len(layouts):<7}  {min(aborts):.4f}..{max(aborts):.4f}"
                  f"             {exact}")


if __name__ == "__main__":
    main()
