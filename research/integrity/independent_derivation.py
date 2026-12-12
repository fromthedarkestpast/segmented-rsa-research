"""Second implementation of the v1 derivation, written from the specification only.

Imports nothing from segmented_rsa_unrestricted: only hashlib and hmac, its own
HKDF, its own segment arithmetic and its own Miller-Rabin test. Given the two
seed primes it re-derives layout, positions, attempt counters and both factors.

Limits: the same author wrote it from the same specification (see
.claude/skills/write-independent-verifier/SKILL.md), so a misreading shared by
both would not be caught, and Miller-Rabin with fixed bases is deterministic only
below about 3.3e24 (a strong probable-prime test beyond that, as in the generator).
"""
import hashlib
import hmac

SALT = b"segmented-rsa-unrestricted-v1"
E = 65537
_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def hkdf(ikm, info, length):
    if not 0 <= length <= 255 * 32:
        raise ValueError("invalid HKDF length")
    prk = hmac.new(SALT, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def master_input(seeds, bits):
    size = (bits + 7) // 8
    return b"".join(bits.to_bytes(2, "big") + s.to_bytes(size, "big") for s in seeds)


def segment_widths(bits, y):
    quotient, remainder = divmod(bits, y)
    return [quotient + 1] * remainder + [quotient] * (y - remainder)


def is_probable_prime(n):
    if n < 2:
        return False
    for p in _BASES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in _BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def derive(seed_p, seed_q, bits, max_attempts=100_000):
    """Return {"Y", "C", "positions", "attempts", "factors"} or None if a search is exhausted."""
    master = master_input([seed_p, seed_q], bits)
    v = hkdf(master, b"layout/Y-C", 32)
    y, c = 5 + v[0] % 6, 1 + v[1] % 2
    widths = segment_widths(bits, y)
    chosen_all, attempts, factors = [], [], []
    for factor, seed in enumerate((seed_p, seed_q)):
        scores = hkdf(master, f"positions/{factor}".encode(), 32 * y)
        order = sorted(range(y), key=lambda j: (scores[32 * j:32 * (j + 1)], j))
        chosen = sorted(order[:c])
        for k in range(max_attempts):
            stream = int.from_bytes(
                hkdf(master, f"replace/{factor}/{k}".encode(), (bits + 7) // 8), "big"
            ) & ((1 << bits) - 1)
            value, offset = seed, 0
            for j, width in enumerate(widths):
                mask = ((1 << width) - 1) << (bits - offset - width)
                if j in chosen:
                    value = (value & ~mask) | (stream & mask)
                offset += width
            value |= (3 << (bits - 2)) | 1
            if value != seed and value % E != 1 and is_probable_prime(value):
                chosen_all.append(chosen)
                attempts.append(k + 1)
                factors.append(value)
                break
        else:
            return None
    return {"Y": y, "C": c, "positions": chosen_all, "attempts": attempts, "factors": factors}
