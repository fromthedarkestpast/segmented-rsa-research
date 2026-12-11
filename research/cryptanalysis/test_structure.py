"""Structural regression tests for exploratory cryptanalysis diagnostics."""
from segmented_rsa_unrestricted import encode_seeds, layout, positions, search_prime, segmented_prime

def test_unselected_segments_are_preserved_except_for_forced_endpoint_bits():
    bits = 256
    sp, _, _ = search_prime(bits, 100000)
    sq, _, _ = search_prime(bits, 100000)
    master = encode_seeds([sp, sq], bits)
    y, c, widths = layout(master, bits)
    selected = positions(master, 0, y, c)
    out, _, _ = segmented_prime(sp, bits, widths, selected, master, 0, 100000)
    offset = 0
    preserved = 0
    for index, width in enumerate(widths):
        shift = bits - offset - width
        mask = ((1 << width) - 1) << shift
        if index not in selected:
            preserved += width - ((sp ^ out) & mask).bit_count()
        offset += width
    assert preserved >= bits - sum(widths[j] for j in selected) - 3

def test_positions_are_distinct_and_cover_full_eligible_range():
    bits = 256
    for a in range(30):
        sp, _, _ = search_prime(bits, 100000)
        sq, _, _ = search_prime(bits, 100000)
        master = encode_seeds([sp, sq], bits)
        y, c, _ = layout(master, bits)
        for factor in (0, 1):
            chosen = positions(master, factor, y, c)
            assert len(chosen) == c
            assert len(set(chosen)) == c
            assert all(0 <= j < y for j in chosen)

def test_y_modulo_six_preimage_counts():
    counts = [sum(value % 6 == residue for value in range(256))
              for residue in range(6)]
    assert counts == [43, 43, 43, 43, 42, 42]
