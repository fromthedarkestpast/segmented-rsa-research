#!/usr/bin/env python3
"""Summarize a results.json written by segmented_rsa_unrestricted.py."""
import argparse
import json
import statistics


def quartiles(values):
    if len(values) < 2:
        return values[0], values[0], values[0]
    q1, med, q3 = statistics.quantiles(values, n=4, method="inclusive")
    return q1, med, q3


def summarize(report):
    rows = report["samples"]
    summary = {"configuration": report.get("configuration", {})}
    for method in sorted({row["method"] for row in rows}):
        group = [row for row in rows if row["method"] == method]
        seconds = [row["elapsed_seconds"] for row in group]
        attempts = [a for row in group for a in row["attempts"]]
        q1, med, q3 = quartiles(seconds)
        entry = {
            "keys": len(group),
            "seconds": {"q1": q1, "median": med, "q3": q3, "max": max(seconds)},
            "attempts": {"median": statistics.median(attempts), "max": max(attempts)},
            "modulus_bits": sorted({row["modulus_bits"] for row in group}),
            "all_roundtrips": all(row["rsa_roundtrip"] for row in group),
        }
        if method != "conventional":
            regens = [row.get("seed_regenerations", 0) for row in group]
            entry["seed_regenerations"] = {"total": sum(regens), "max": max(regens)}
            entry["all_deterministic_replays"] = all(
                row["deterministic_replay"] for row in group)
        summary[method] = entry
    if "conventional" in summary and "segmented_unrestricted" in summary:
        summary["segmented_over_conventional_median"] = (
            summary["segmented_unrestricted"]["seconds"]["median"]
            / summary["conventional"]["seconds"]["median"])
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", help="path to results.json")
    args = parser.parse_args()
    with open(args.results, encoding="utf-8") as handle:
        print(json.dumps(summarize(json.load(handle)), indent=2))
