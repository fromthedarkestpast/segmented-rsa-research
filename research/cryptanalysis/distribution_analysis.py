#!/usr/bin/env python3
"""Exploratory diagnostics for segmented RSA. Not a security proof."""
import argparse, collections, json, statistics, sys, time
from pathlib import Path

# Make direct execution from the repository root reliable.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from segmented_rsa_unrestricted import (
    encode_seeds, layout, positions, search_prime, segmented_prime
)

def run(samples=300, bits=256, limit=100000):
    rows = []
    started = time.perf_counter()
    for _ in range(samples):
        sp, _, _ = search_prime(bits, limit)
        sq, _, _ = search_prime(bits, limit)
        while sp == sq:
            sq, _, _ = search_prime(bits, limit)
        master = encode_seeds([sp, sq], bits)
        y, c, widths = layout(master, bits)
        factor_rows = []
        for factor, seed in enumerate((sp, sq)):
            selected = positions(master, factor, y, c)
            out, attempts, _ = segmented_prime(
                seed, bits, widths, selected, master, factor, limit
            )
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
                "selected": selected, "attempts": attempts,
                "changed_bits_in_selected_segments": changed,
                "preserved_bits_in_unselected_segments": preserved,
                "hamming_distance_seed_to_output": (seed ^ out).bit_count(),
                "output": out
            })
        rows.append({"Y": y, "C": c, "factors": factor_rows})
    elapsed = time.perf_counter() - started
    factors = [f for row in rows for f in row["factors"]]
    bit_ones = [sum((f["output"] >> bit) & 1 for f in factors)
                for bit in range(bits)]
    positions_by_layout = {}
    for y in range(5, 11):
        group = [r for r in rows if r["Y"] == y]
        if group:
            positions_by_layout[str(y)] = {
                str(j): sum(j in r["factors"][k]["selected"]
                            for r in group for k in (0, 1))
                for j in range(y)
            }
    return {
        "warning": "Exploratory diagnostics only; no result proves or disproves RSA security.",
        "configuration": {"samples": samples, "factor_bits": bits, "modulus_bits": 2 * bits},
        "elapsed_seconds": elapsed,
        "Y_counts": dict(collections.Counter(r["Y"] for r in rows)),
        "C_counts": dict(collections.Counter(r["C"] for r in rows)),
        "median_prime_search_attempts": statistics.median(f["attempts"] for f in factors),
        "max_prime_search_attempts": max(f["attempts"] for f in factors),
        "median_seed_output_hamming_distance": statistics.median(
            f["hamming_distance_seed_to_output"] for f in factors),
        "median_preserved_unselected_bits": statistics.median(
            f["preserved_bits_in_unselected_segments"] for f in factors),
        "median_changed_selected_bits": statistics.median(
            f["changed_bits_in_selected_segments"] for f in factors),
        "output_bit_one_frequency": [x / len(factors) for x in bit_ones],
        "selected_position_counts_by_Y": positions_by_layout,
        "samples": [{"Y": r["Y"], "C": r["C"],
                     "factors": [{k: v for k, v in f.items() if k != "output"}
                                 for f in r["factors"]]} for r in rows]
    }

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--samples", type=int, default=300)
    p.add_argument("--factor-bits", type=int, default=256)
    p.add_argument("--max-attempts", type=int, default=100000)
    p.add_argument("--output", type=Path, default=Path("distribution-report.json"))
    a = p.parse_args()
    if not 1 <= a.samples <= 10000 or a.factor_bits < 64 or a.max_attempts < 1:
        p.error("invalid limits")
    result = run(a.samples, a.factor_bits, a.max_attempts)
    a.output.write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items()
                      if k not in ("samples", "output_bit_one_frequency",
                                   "selected_position_counts_by_Y")}, indent=2))
