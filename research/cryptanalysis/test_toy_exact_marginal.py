"""Exact (not sampled) checks of the segmented step's output distribution."""
import itertools
from fractions import Fraction

from research.cryptanalysis.toy_exact_marginal import (
    exact_marginal, seed_space, sieve
)

BITS = 16

def test_every_reachable_prime_is_output_with_probability_exactly_one_over_seed_space():
    flags = sieve(1 << BITS)
    seeds = seed_space(BITS, flags)
    checked = 0
    for y in range(5, 11):
        for c in (1, 2):
            # first, middle and last segment placements cover the boundary cases
            for chosen in list(itertools.combinations(range(y), c))[:: max(1, y // 2)]:
                dist, aborts, n = exact_marginal(BITS, y, chosen, flags, seeds)
                assert n == len(seeds)
                if not dist:
                    # Toy-size artifact: the replaced segment lies entirely in
                    # forced bits, so every seed aborts (candidate == seed).
                    assert aborts == n
                    continue
                assert all(p == Fraction(1, n) for p in dist.values()), (y, chosen)
                assert sum(dist.values()) == Fraction(n - aborts, n)
                checked += 1
    assert checked >= 12

def test_tiny_windows_cause_aborts_and_unreachable_primes():
    """Documents the small-size defect: some seeds have no other prime in their window."""
    flags = sieve(1 << BITS)
    seeds = seed_space(BITS, flags)
    # Y=10, C=1 at 16 bits replaces only 1-2 bits per segment.
    dist, aborts, n = exact_marginal(BITS, 10, (9,), flags, seeds)
    assert aborts > 0
    assert len(dist) < n
