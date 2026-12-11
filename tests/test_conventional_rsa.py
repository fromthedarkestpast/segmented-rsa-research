import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "Conventional Code" / "conventional_rsa.py"
SPEC = importlib.util.spec_from_file_location("conventional_rsa", MODULE_PATH)
conventional_rsa = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(conventional_rsa)

def test_random_candidate_has_expected_shape():
    bits = 128
    value = conventional_rsa.random_candidate(bits)
    assert value.bit_length() == bits
    assert value & 1 == 1
    assert (value >> (bits - 2)) & 3 == 3

def test_search_prime_returns_probable_prime():
    prime, attempts, elapsed = conventional_rsa.search_prime(128, 20_000)
    assert prime.bit_length() == 128
    assert conventional_rsa.isprime(prime)
    assert attempts >= 1
    assert elapsed >= 0

def test_conventional_key_roundtrip():
    result = conventional_rsa.make_key(256, 20_000)
    assert result["method"] == "conventional"
    assert result["modulus_bits"] == 512
    assert result["rsa_roundtrip"] is True
    assert len(result["attempts"]) == 2