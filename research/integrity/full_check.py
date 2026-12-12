#!/usr/bin/env python3
"""One command for the complete 0.1.1 security and integrity check.

    python research/integrity/full_check.py            # full (about 1 minute)
    python research/integrity/full_check.py --quick    # skip sweeps and repeat runs

Exit status 0 only if every step passes. Research prototype; passing this is
evidence of correctness and consistency, not of cryptographic security.
"""
import argparse
import json
import math
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import segmented_rsa_unrestricted as gen  # noqa: E402
from segmented_rsa_keys import VERSION, SegmentedRSAKey  # noqa: E402
from research.integrity import independent_derivation as indep  # noqa: E402
from research.integrity.fault_sweep import sweep  # noqa: E402
from research.integrity.strict_verify import strict_check  # noqa: E402

RESULTS = []


def step(name):
    def wrap(fn):
        def run(*args, **kwargs):
            started = time.perf_counter()
            try:
                detail = fn(*args, **kwargs)
                ok, detail = True, detail or ""
            except Exception as exc:  # noqa: BLE001 - report every failure, keep going
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            RESULTS.append(ok)
            print(f"[{'PASS' if ok else 'FAIL'}] {name} ({time.perf_counter() - started:.1f}s) {detail}")
        return run
    return wrap


@step("version: pyproject == changelog == class constant")
def check_version():
    pyproject = (ROOT / "pyproject.toml").read_text()
    version = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M).group(1)
    heading = re.findall(r"^## (\d+\.\d+\.\d+)\b", (ROOT / "CHANGELOG.md").read_text(), re.M)[0]
    assert version == heading == VERSION, (version, heading, VERSION)
    return f"= {version}"


@step("pytest suite")
def check_pytest():
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                          cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout[-600:]
    return done.stdout.strip().splitlines()[-1]


@step("known-answer vectors: generator, independent derivation and strict check agree")
def check_vectors():
    vectors = json.loads((ROOT / "research/integrity/vectors/v1.json").read_text())["vectors"]
    for v in vectors:
        sp, sq, bits = int(v["seed_p"]), int(v["seed_q"]), v["bits"]
        key = SegmentedRSAKey.from_seeds(sp, sq, bits)
        out = indep.derive(sp, sq, bits)
        assert key.factors == tuple(out["factors"]) == (int(v["p"]), int(v["q"]))
        assert key.record()["positions"] == out["positions"] == v["positions"]
        assert key.verify() == []
    return f"{len(vectors)} vectors"


@step("random keys: generator vs independent derivation vs strict check")
def check_random(count):
    agreed = 0
    for bits in (64, 128, 256, 512):
        for _ in range(count):
            key = SegmentedRSAKey.generate(bits)
            sp, sq = key.seeds
            out = indep.derive(sp, sq, bits)
            assert tuple(out["factors"]) == key.factors, f"{bits}-bit mismatch"
            failures = key.verify()
            assert failures == [], failures
            agreed += 1
    return f"{agreed} keys"


@step("byte-level fault injection (no mutation may pass)")
def check_sweep(bits_list):
    total = 0
    for bits in bits_list:
        text = SegmentedRSAKey.generate(bits).to_json()
        stats = sweep(text, lambda r: not strict_check(r))
        assert not stats["wrongly_accepted"], stats["wrongly_accepted"][:5]
        total += stats["total"]
    return f"{total} mutations, 0 accepted"


@step("field-level mutation of every transcript field")
def check_field_mutations():
    base = SegmentedRSAKey.generate(128).record()
    bad = []
    for name, value in base.items():
        if name == "derivation":
            continue
        variants = []
        if isinstance(value, int):
            variants = [value + 1, value - 1, value ^ 1, True if value == 1 else value + 2, 0]
        elif name == "positions":
            variants = [[row[:] for row in value][::-1], [[0], [0]], [], None]
        for new in variants:
            if new == value and type(new) is type(value):
                continue                                  # not a mutation
            if not strict_check(dict(base, **{name: new})):
                bad.append((name, new))                   # a mutated record was accepted
    assert not bad, bad[:3]
    return f"{len(base) - 1} fields"


@step("structural security properties (class and format)")
def check_properties():
    key = SegmentedRSAKey.generate(256)
    p, q = key.factors
    text = repr(key) + str(key)
    assert all(str(s) not in text for s in (key.private_exponent, p, q, *key.seeds)), "secret in repr"
    assert set(json.loads(key.public_json())) == {"derivation", "N", "e"}
    assert abs(p - q) > 1 << 156 and key.private_exponent > 1 << 256
    assert math.gcd(key.e, math.lcm(p - 1, q - 1)) == 1
    return "repr hides secrets; |p-q| and d above FIPS-style bounds"


@step("derivation constants unchanged since 0.1.0")
def check_salt():
    assert gen.SALT == b"segmented-rsa-unrestricted-v1" and gen.E == 65537
    return "SALT and E as in 0.1.0"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    print(f"segmented-rsa-research {VERSION}: full check")
    check_version()
    check_salt()
    check_pytest()
    check_vectors()
    check_properties()
    check_field_mutations()
    check_random(3 if args.quick else 15)
    if not args.quick:
        check_sweep((64, 128, 256))
    passed, total = sum(RESULTS), len(RESULTS)
    print(f"\n{passed}/{total} steps passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
