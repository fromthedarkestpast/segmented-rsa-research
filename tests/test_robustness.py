"""HKDF known-answer vectors and robustness regressions."""
import pytest

import segmented_rsa_unrestricted as seg

# RFC 5869 Appendix A, SHA-256 test cases 1-3. The module fixes its HKDF salt in
# SALT, so each vector patches SALT; the code under test is the real hkdf().
RFC5869 = [
    dict(ikm="0b" * 22, salt="000102030405060708090a0b0c", info="f0f1f2f3f4f5f6f7f8f9", length=42,
         okm="3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
             "34007208d5b887185865"),
    dict(ikm=bytes(range(0x00, 0x50)).hex(), salt=bytes(range(0x60, 0xb0)).hex(),
         info=bytes(range(0xb0, 0x100)).hex(), length=82,
         okm="b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
             "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
             "cc30c58179ec3e87c14c01d5c1f3434f1d87"),
    dict(ikm="0b" * 22, salt="", info="", length=42,
         okm="8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
             "9d201395faa4b61a96c8"),
]

@pytest.mark.parametrize("vector", RFC5869, ids=["tc1", "tc2", "tc3"])
def test_hkdf_matches_rfc5869_known_answers(monkeypatch, vector):
    monkeypatch.setattr(seg, "SALT", bytes.fromhex(vector["salt"]))
    out = seg.hkdf(bytes.fromhex(vector["ikm"]), bytes.fromhex(vector["info"]), vector["length"])
    assert out == bytes.fromhex(vector["okm"])

def test_hkdf_length_bounds():
    assert seg.hkdf(b"k", b"i", 0) == b""
    assert len(seg.hkdf(b"k", b"i", 255 * 32)) == 255 * 32
    with pytest.raises(ValueError):
        seg.hkdf(b"k", b"i", 255 * 32 + 1)

def test_make_key_regenerates_seeds_when_replacement_window_is_exhausted(monkeypatch):
    real = seg.segmented_prime
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("segmented prime search attempt limit exceeded")
        return real(*args, **kwargs)

    monkeypatch.setattr(seg, "segmented_prime", flaky)
    row = seg.make_key(128, True, 20000)
    assert row["seed_regenerations"] == 1
    assert row["rsa_roundtrip"] and row["deterministic_replay"]

def test_make_key_gives_up_after_bounded_regenerations(monkeypatch):
    def always_fails(*args, **kwargs):
        raise RuntimeError("segmented prime search attempt limit exceeded")

    monkeypatch.setattr(seg, "segmented_prime", always_fails)
    monkeypatch.setattr(seg, "MAX_SEED_REGENERATIONS", 2)
    with pytest.raises(RuntimeError):
        seg.make_key(128, True, 20000)
