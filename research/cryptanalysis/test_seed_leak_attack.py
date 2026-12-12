"""A leaked seed prime reveals the modulus' factor at toy scale.

Seeds are fixed so the tests are deterministic (HKDF is deterministic given the
seeds); there is no sampling and nothing to flake.
"""
from sympy import nextprime

from segmented_rsa_unrestricted import E, encode_seeds, layout, positions, segmented_prime
from research.cryptanalysis.seed_leak_attack import recover_factor_from_seed

BITS = 32
START_PAIRS = [(0xC1234567, 0xD7654321), (0xC9876543, 0xDFEDCBA9), (0xCAFEBABE, 0xF00DFACE)]


def toy_key(start_p, start_q):
    """First deterministic seed pair at or after the given starts that yields a key."""
    sp, sq = start_p, start_q
    while True:
        sp, sq = nextprime(sp), nextprime(sq)
        if sp % E == 1 or sq % E == 1 or sp.bit_length() != BITS or sq.bit_length() != BITS:
            continue
        master = encode_seeds([sp, sq], BITS)
        y, c, widths = layout(master, BITS)
        pos = [positions(master, k, y, c) for k in (0, 1)]
        try:
            p, _, _ = segmented_prime(sp, BITS, widths, pos[0], master, 0, 20000)
            q, _, _ = segmented_prime(sq, BITS, widths, pos[1], master, 1, 20000)
        except RuntimeError:
            continue
        if p != q:
            return sp, sq, p, q


def test_leaked_seed_recovers_its_factor_without_knowing_the_layout():
    for start_p, start_q in START_PAIRS:
        sp, sq, p, q = toy_key(start_p, start_q)
        n = p * q
        assert recover_factor_from_seed(n, sp, BITS) == p or recover_factor_from_seed(n, sp, BITS) == q
        assert recover_factor_from_seed(n, sq, BITS) in (p, q)


def test_seed_of_a_different_key_does_not_recover_a_factor():
    sp, sq, p, q = toy_key(*START_PAIRS[0])
    other_sp, other_sq, _, _ = toy_key(*START_PAIRS[1])
    assert other_sp not in (sp, sq) and other_sq not in (sp, sq)
    n = p * q
    assert recover_factor_from_seed(n, other_sp, BITS) is None
    assert recover_factor_from_seed(n, other_sq, BITS) is None
