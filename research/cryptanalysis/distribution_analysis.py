#!/usr/bin/env python3
"""Compare segmented output-prime diagnostics with conventional prime controls.

Exploratory research only. Frequency tests do not establish cryptographic security.
"""
import argparse, collections, json, statistics, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from segmented_rsa_unrestricted import (
    encode_seeds, layout, positions, search_prime, segmented_prime
)

def distinct_pair(bits, limit):
    p, ap, _ = search_prime(bits, limit)
    q, aq, _ = search_prime(bits, limit)
    while q == p:
        q, more, _ = search_prime(bits, limit)
        aq += more
    return (p, q), (ap, aq)

def bit_frequencies(values, bits):
    return [sum((value >> bit) & 1 for value in values) / len(values)
            for bit in range(bits)]

def run(samples=1000, bits=256, limit=100000):
    started = time.perf_counter()
    rows = []
    segmented_values, conventional_values = [], []
    segmented_attempts, conventional_attempts = [], []
    all_factors = []
    for _ in range(samples):
        (sp, sq), _ = distinct_pair(bits, limit)
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        factor_rows = []
        for factor, seed in enumerate((sp, sq)):
            selected = positions(master, factor, y, c)
            out, attempts, _ = segmented_prime(
                seed, bits, widths, selected, master, factor, limit
            )
            segmented_values.append(out)
            segmented_attempts.append(attempts)
            offset = 0
            changed = preserved = 0
            for index, width in enumerate(widths):
                shift = bits - offset - width
                mask = ((1 << width) - 1) << shift
                diff = ((seed ^ out) & mask).bit_count()
                if index in selected:
                    changed += diff
                else:
                    preserved += width - diff
                offset += width
            factor_rows.append({
                "selected": selected,
                "changed_bits_in_selected_segments": changed,
                "preserved_bits_in_unselected_segments": preserved,
                "hamming_distance_seed_to_output": (seed ^ out).bit_count()
            })
            all_factors.append(factor_rows[-1])

        (cp, cq), conv_attempts = distinct_pair(bits, limit)
        conventional_values.extend((cp, cq))
        conventional_attempts.extend(conv_attempts)
        rows.append({"Y": y, "C": c, "factors": factor_rows})

    seg_freq = bit_frequencies(segmented_values, bits)
    conv_freq = bit_frequencies(conventional_values, bits)
    positions_by_layout = {}
    for y in range(5, 11):
        group = [r for r in rows if r["Y"] == y]
        if group:
            positions_by_layout[str(y)] = {
                str(j): sum(j in r["factors"][k]["selected"]
                            for r in group for k in (0, 1))
                for j in range(y)
            }

    # For Y = 5 + byte % 6, the first two outcomes have 43/256 preimages
    # and the remaining four have 42/256 preimages.
    expected_y = {str(y): (43 if y in (5, 6) else 42) / 256
                  for y in range(5, 11)}
    y_counts = collections.Counter(r["Y"] for r in rows)
    elapsed = time.perf_counter() - started
    return {
        "warning": "Empirical diagnostics only; not a security proof.",
        "configuration": {"samples": samples, "factor_bits": bits,
                          "modulus_bits": 2 * bits},
        "elapsed_seconds": elapsed,
        "Y_counts": dict(y_counts),
        "Y_expected_probabilities_from_modulo_mapping": expected_y,
        "C_counts": dict(collections.Counter(r["C"] for r in rows)),
        "median_prime_search_attempts": {
            "segmented": statistics.median(segmented_attempts),
            "conventional": statistics.median(conventional_attempts)
        },
        "max_prime_search_attempts": {
            "segmented": max(segmented_attempts),
            "conventional": max(conventional_attempts)
        },
        "median_seed_output_hamming_distance": statistics.median(
            f["hamming_distance_seed_to_output"] for f in all_factors),
        "median_preserved_unselected_bits": statistics.median(
            f["preserved_bits_in_unselected_segments"] for f in all_factors),
        "median_changed_selected_bits": statistics.median(
            f["changed_bits_in_selected_segments"] for f in all_factors),
        "per_bit_one_frequency": {
            "segmented": seg_freq, "conventional": conv_freq,
            "max_absolute_difference": max(abs(a-b) for a,b in zip(seg_freq,conv_freq)),
            "excluding_forced_top_two_and_lsb": max(
                abs(seg_freq[i]-conv_freq[i]) for i in range(1,bits-2))
        },
        "selected_position_counts_by_Y": positions_by_layout,
        "samples": [{"Y": r["Y"], "C": r["C"], "factors": r["factors"]}
                    for r in rows]
    }

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--samples", type=int, default=1000)
    p.add_argument("--factor-bits", type=int, default=256)
    p.add_argument("--max-attempts", type=int, default=100000)
    p.add_argument("--output", type=Path, default=Path("distribution-report.json"))
    a = p.parse_args()
    if not 1 <= a.samples <= 10000 or a.factor_bits < 64 or a.max_attempts < 1:
        p.error("invalid limits")
    result = run(a.samples, a.factor_bits, a.max_attempts)
    a.output.write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items()
                      if k not in ("samples", "per_bit_one_frequency",
                                   "selected_position_counts_by_Y")}, indent=2))
