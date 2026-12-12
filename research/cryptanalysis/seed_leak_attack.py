"""Toy partial-key-exposure attack: recover a factor of N from one leaked seed.

Threat model: the attacker holds the public modulus N and ONE secret seed prime,
but not Y, C, or the chosen segments. Every factor keeps all bits of its seed
outside at most C of Y segments, so the factor is the seed with at most two
blocks of unknown bits. Brute force over every layout (at most 200) and every
replacement value recovers the factor when the blocks are small.

Toy scale only. Brute force costs about 2^(replaced bits); that is feasible here
(32-bit factors) and infeasible at RSA sizes. At RSA sizes the right tool is
lattice-based partial-key-exposure factoring, not implemented in this
repository: for a balanced modulus, Coppersmith-style methods recover a factor
from a known fraction of its bits well below the 60% of bits this construction
always preserves (Herrmann and May, ASIACRYPT 2008, give a heuristic bound of
about 41% unknown bits for two unknown blocks, and 50% for one block). The toy
here demonstrates the relationship, not the RSA-size attack.

This does not show an attack from N alone. The attacker here already holds a
secret that the README says must be protected like the private key.
"""
import itertools
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from research.cryptanalysis.toy_exact_marginal import segment_masks, submasks


def recover_factor_from_seed(n, seed, bits):
    """Return a nontrivial factor of n found by perturbing seed, else None."""
    forced = (3 << (bits - 2)) | 1
    for y in range(5, 11):
        masks = segment_masks(bits, y)
        for c in (1, 2):
            for chosen in itertools.combinations(range(y), c):
                mask = 0
                for index in chosen:
                    mask |= masks[index]
                base = seed & ~mask
                for sub in submasks(mask):
                    value = (base | sub) | forced
                    if 1 < value < n and n % value == 0:
                        return value
    return None
