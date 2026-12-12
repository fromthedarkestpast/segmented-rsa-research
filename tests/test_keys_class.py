"""The class API must behave exactly like the unchanged functional code."""
import json
import math

import pytest
from sympy import isprime

import segmented_rsa_unrestricted as fn
from segmented_rsa_keys import DERIVATION, VERSION, SegmentedRSAKey


def test_version_constants_match_pyproject_and_salt():
    import re
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    assert re.search(r'^version\s*=\s*"([^"]+)"', text, re.M).group(1) == VERSION
    assert DERIVATION == fn.SALT.decode() == "segmented-rsa-unrestricted-v1"


def test_from_seeds_matches_the_functional_generator():
    sp, _, _ = fn.search_prime(128, 100000)
    sq, _, _ = fn.search_prime(128, 100000)
    while sq == sp:
        sq, _, _ = fn.search_prime(128, 100000)
    master = fn.encode_seeds([sp, sq], 128)
    y, c, widths = fn.layout(master, 128)
    pos = [fn.positions(master, k, y, c) for k in (0, 1)]
    try:
        p, ap, _ = fn.segmented_prime(sp, 128, widths, pos[0], master, 0, 100000)
        q, aq, _ = fn.segmented_prime(sq, 128, widths, pos[1], master, 1, 100000)
    except RuntimeError:
        pytest.skip("exhausted window for this random seed pair")
    key = SegmentedRSAKey.from_seeds(sp, sq, 128)
    assert key.factors == (p, q) and key.n == p * q and key.seeds == (sp, sq)
    assert key.record()["attempt_p"] == ap and key.record()["attempt_q"] == aq


def test_generate_produces_a_strictly_valid_key():
    key = SegmentedRSAKey.generate(128)
    assert key.verify() == []
    p, q = key.factors
    assert isprime(p) and isprime(q) and p != q
    assert key.n == p * q and key.n.bit_length() == 256
    assert (key.e * key.private_exponent) % math.lcm(p - 1, q - 1) == 1


def test_generate_is_never_the_same_twice():
    assert SegmentedRSAKey.generate(128).seeds != SegmentedRSAKey.generate(128).seeds


def test_repr_and_str_never_leak_secrets():
    key = SegmentedRSAKey.generate(128)
    secrets_ = [key.private_exponent, *key.factors, *key.seeds]
    for text in (repr(key), str(key), f"{key}", f"{key!r}"):
        assert all(str(s) not in text for s in secrets_)


def test_json_roundtrip_and_public_json_has_no_secrets():
    key = SegmentedRSAKey.generate(128)
    again = SegmentedRSAKey.from_json(key.to_json())
    assert again.record() == key.record() and again.verify() == []
    public = json.loads(key.public_json())
    assert set(public) == {"derivation", "N", "e"} and int(public["N"]) == key.n


def test_from_seeds_rejects_bad_inputs():
    sp, _, _ = fn.search_prime(128, 100000)
    with pytest.raises(ValueError):
        SegmentedRSAKey.from_seeds(sp, sp, 128)                 # equal seeds
    with pytest.raises(ValueError):
        SegmentedRSAKey.from_seeds(sp, sp + 1, 128)             # sp is odd, so sp + 1 is even and composite
    with pytest.raises(ValueError):
        SegmentedRSAKey.from_seeds(sp, sp + 2, 8)               # bits out of range (checked first)
