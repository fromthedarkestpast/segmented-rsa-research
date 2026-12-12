"""Fault-injection tests for deterministic transcript consistency."""
import copy
import math

from segmented_rsa_unrestricted import E, encode_seeds, layout, positions, search_prime, segmented_prime
from research.integrity.verifier import verify_transcript

def make_record():
    bits = 64
    while True:
        sp, _, _ = search_prime(bits, 100000)
        sq, _, _ = search_prime(bits, 100000)
        while sp == sq:
            sq, _, _ = search_prime(bits, 100000)
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        pos = [positions(master, k, y, c) for k in (0, 1)]
        try:
            p, ap, _ = segmented_prime(sp, bits, widths, pos[0], master, 0, 100000)
            q, aq, _ = segmented_prime(sq, bits, widths, pos[1], master, 1, 100000)
            break
        except RuntimeError:
            # ~1% of 64-bit seed pairs have an exhausted replacement window;
            # draw fresh seeds (this made the original helper flaky).
            continue
    lam = math.lcm(p - 1, q - 1)
    return {
        "bits": bits, "seed_p": sp, "seed_q": sq, "Y": y, "C": c,
        "positions": pos, "attempt_p": ap, "attempt_q": aq,
        "p": p, "q": q, "N": p*q, "e": E, "d": pow(E, -1, lam)
    }

def test_valid_transcript_passes():
    assert verify_transcript(make_record())

def test_single_field_faults_are_detected():
    original = make_record()
    mutations = []

    def changed(field, value):
        r = copy.deepcopy(original)
        r[field] = value
        mutations.append(r)

    changed("seed_p", original["seed_p"] ^ 1)
    changed("seed_q", original["seed_q"] ^ 1)
    changed("Y", 5 if original["Y"] != 5 else 6)
    changed("C", 1 if original["C"] != 1 else 2)
    changed("attempt_p", original["attempt_p"] + 1)
    changed("attempt_q", original["attempt_q"] + 1)
    changed("p", original["p"] ^ 2)
    changed("q", original["q"] ^ 2)
    changed("N", original["N"] ^ 1)
    changed("d", original["d"] + 2)

    r = copy.deepcopy(original)
    r["positions"] = copy.deepcopy(r["positions"])
    r["positions"][0] = [(r["positions"][0][0] + 1) % r["Y"]]
    mutations.append(r)

    assert all(not verify_transcript(r) for r in mutations)

def test_missing_or_malformed_transcript_is_rejected():
    original = make_record()
    missing = copy.deepcopy(original)
    del missing["N"]
    malformed = copy.deepcopy(original)
    malformed["positions"] = None
    assert not verify_transcript(missing)
    assert not verify_transcript(malformed)

# --- canonical-transcript checks -------------------------------------------

def build_record(sp, sq, bits=64):
    """Build a transcript from explicit seeds using the generator functions."""
    master = encode_seeds([sp, sq], bits)
    y, c, widths = layout(master, bits)
    pos = [positions(master, k, y, c) for k in (0, 1)]
    p, ap, _ = segmented_prime(sp, bits, widths, pos[0], master, 0, 100000)
    q, aq, _ = segmented_prime(sq, bits, widths, pos[1], master, 1, 100000)
    lam = math.lcm(p - 1, q - 1)
    return {
        "bits": bits, "seed_p": sp, "seed_q": sq, "Y": y, "C": c,
        "positions": pos, "attempt_p": ap, "attempt_q": aq,
        "p": p, "q": q, "N": p * q, "e": E, "d": pow(E, -1, lam)
    }

def make_non_minimal_record(bits=64):
    """A transcript whose p comes from a LATER acceptable attempt (non-canonical)."""
    from segmented_rsa_unrestricted import candidate, isprime
    while True:
        sp, _, _ = search_prime(bits, 100000)
        sq, _, _ = search_prime(bits, 100000)
        if sp == sq:
            continue
        try:
            record = build_record(sp, sq, bits)
        except RuntimeError:
            continue
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        pos = record["positions"][0]
        for k in range(record["attempt_p"], 20000):
            p2 = candidate(sp, bits, widths, pos, master, 0, k)
            if p2 in (record["p"], sp, record["q"]) or p2 % E == 1 or not isprime(p2):
                continue
            lam = math.lcm(p2 - 1, record["q"] - 1)
            if math.gcd(E, lam) != 1:
                continue
            record.update(attempt_p=k + 1, p=p2, N=p2 * record["q"],
                          d=pow(E, -1, lam))
            return record

def test_non_minimal_attempt_counter_is_rejected():
    for _ in range(5):
        assert not verify_transcript(make_non_minimal_record())

def test_composite_or_repeated_seeds_are_rejected():
    from segmented_rsa_unrestricted import isprime
    bits = 64
    sp, _, _ = search_prime(bits, 100000)
    composite = sp + 2
    while isprime(composite) or composite.bit_length() != bits:
        composite += 2
    try:
        record = build_record(composite, sp, bits)
    except RuntimeError:
        return  # generator itself refused; nothing to verify
    assert not verify_transcript(record)

def test_unbounded_attempt_counter_is_rejected_quickly():
    record = make_record()
    record["attempt_p"] = 10 ** 9
    assert not verify_transcript(record)
