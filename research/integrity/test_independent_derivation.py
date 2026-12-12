"""The independent derivation must agree with the generator and with versioned vectors."""
import json
from pathlib import Path

from segmented_rsa_unrestricted import encode_seeds, layout, positions, search_prime, segmented_prime
from research.integrity import independent_derivation as indep

VECTORS = json.loads((Path(__file__).parent / "vectors" / "v1.json").read_text())


def test_known_answer_vectors_reproduce_with_the_independent_implementation():
    assert VECTORS["version"] == "segmented-rsa-unrestricted-v1"
    assert len(VECTORS["vectors"]) >= 5
    for v in VECTORS["vectors"]:
        out = indep.derive(int(v["seed_p"]), int(v["seed_q"]), v["bits"])
        assert out is not None
        assert (out["Y"], out["C"]) == (v["Y"], v["C"])
        assert out["positions"] == v["positions"]
        assert out["attempts"] == v["attempts"]
        assert out["factors"] == [int(v["p"]), int(v["q"])]
        assert out["factors"][0] * out["factors"][1] == int(v["N"])


def test_known_answer_vectors_reproduce_with_the_generator():
    for v in VECTORS["vectors"]:
        bits, sp, sq = v["bits"], int(v["seed_p"]), int(v["seed_q"])
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        pos = [positions(master, k, y, c) for k in (0, 1)]
        p, ap, _ = segmented_prime(sp, bits, widths, pos[0], master, 0, 100000)
        q, aq, _ = segmented_prime(sq, bits, widths, pos[1], master, 1, 100000)
        assert (y, c, pos, [ap, aq], p, q) == (
            v["Y"], v["C"], v["positions"], v["attempts"], int(v["p"]), int(v["q"]))


def test_independent_derivation_agrees_with_generator_on_random_keys():
    agreed = 0
    for bits in (64, 128, 256):
        for _ in range(8):
            sp, _, _ = search_prime(bits, 100000)
            sq, _, _ = search_prime(bits, 100000)
            if sp == sq:
                continue
            master = encode_seeds([sp, sq], bits)
            y, c, widths = layout(master, bits)
            pos = [positions(master, k, y, c) for k in (0, 1)]
            try:
                p, ap, _ = segmented_prime(sp, bits, widths, pos[0], master, 0, 100000)
                q, aq, _ = segmented_prime(sq, bits, widths, pos[1], master, 1, 100000)
            except RuntimeError:
                continue  # exhausted replacement window; independent code would also fail
            out = indep.derive(sp, sq, bits)
            assert out is not None
            assert (out["Y"], out["C"], out["positions"], out["attempts"], out["factors"]) == (
                y, c, pos, [ap, aq], [p, q])
            agreed += 1
    assert agreed >= 15
