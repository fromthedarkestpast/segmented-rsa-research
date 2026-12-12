"""Byte-level fault injection over a serialized transcript (Test A, accidental corruption).

Every single-character substitution, every single-character deletion and every
truncation of the canonical JSON must either fail to parse or fail verification,
unless it parses to the identical record (reported separately as "equivalent").

Scope: accidental corruption. A forged but self-consistent transcript for keys the
forger generated is NOT detectable here; that needs authentication.
"""
from segmented_rsa_keys import loads_transcript

SUBSTITUTES = ("0", "9", "x", " ", "-", '"')


def sweep(text, check):
    """Return counts and the list of mutations that wrongly passed verification."""
    original = loads_transcript(text)
    stats = {"total": 0, "parse_rejected": 0, "verify_rejected": 0, "equivalent": 0, "wrongly_accepted": []}

    def probe(label, mutated):
        stats["total"] += 1
        try:
            record = loads_transcript(mutated)
        except ValueError:
            stats["parse_rejected"] += 1
            return
        if record == original:
            stats["equivalent"] += 1
        elif check(record):
            stats["wrongly_accepted"].append(label)
        else:
            stats["verify_rejected"] += 1

    for i, ch in enumerate(text):
        for sub in SUBSTITUTES:
            if sub != ch:
                probe(("sub", i, sub), text[:i] + sub + text[i + 1:])
        probe(("del", i), text[:i] + text[i + 1:])
    for i in range(len(text) - 1):
        probe(("trunc", i), text[:i])
    return stats
