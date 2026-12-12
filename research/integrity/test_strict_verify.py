"""Strict verification, byte-level fault injection and CLI exit codes."""
import copy
import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

from segmented_rsa_keys import E, SegmentedRSAKey, dumps_transcript, loads_transcript
from research.integrity.fault_sweep import sweep
from research.integrity.strict_verify import main, strict_check
from research.integrity.verifier import verify_transcript

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((Path(__file__).parent / "vectors" / "v1.json").read_text())["vectors"]


def vector_key(index=0):
    v = VECTORS[index]
    return SegmentedRSAKey.from_seeds(int(v["seed_p"]), int(v["seed_q"]), v["bits"])


def test_known_answer_vectors_pass_strict_check():
    for i, v in enumerate(VECTORS):
        key = vector_key(i)
        assert key.verify() == []
        assert key.factors == (int(v["p"]), int(v["q"]))


def test_strict_check_catches_non_canonical_d_that_the_shared_verifier_accepts():
    record = vector_key(0).record()
    lam = math.lcm(record["p"] - 1, record["q"] - 1)
    record["d"] += lam                       # still satisfies e*d = 1 mod lambda
    assert verify_transcript(record)         # old behaviour: accepted
    assert strict_check(record)              # strict: rejected


def test_strict_check_fails_closed_on_malformed_values():
    base = vector_key(0).record()
    for field, value in (("bits", None), ("seed_p", "x"), ("positions", 5), ("N", -1), ("attempt_p", 0)):
        record = copy.deepcopy(base)
        record[field] = value
        assert strict_check(record), field


def test_strict_parser_rejects_noncanonical_input():
    good = vector_key(0).to_json()
    obj = json.loads(good)
    bad_texts = [
        good.replace('"attempt_p":', '"attempt_p":true,"x":', 1),          # extra field
        json.dumps({**obj, "attempt_p": True}),                            # bool as int
        json.dumps({**obj, "e": 65537.0}),                                 # float
        json.dumps({**obj, "N": "0" + obj["N"]}),                          # leading zero
        json.dumps({**obj, "N": int(obj["N"])}),                           # big int not as string
        json.dumps({**obj, "derivation": "other"}),                        # wrong label
        good[:-3] + "\n",                                                  # truncated
        good.replace('"bits":64', '"bits":64,"bits":64', 1),               # duplicate key
        good.replace('"bits":64', '"bits":NaN', 1),                        # constant
    ]
    for text in bad_texts:
        with pytest.raises(ValueError):
            loads_transcript(text)


def test_canonical_roundtrip_is_exact():
    text = vector_key(1).to_json()
    assert dumps_transcript(loads_transcript(text)) == text


def test_byte_level_fault_injection_has_no_false_accepts():
    for index in (0, 1):                      # two 64-bit vectors keep the sweep fast
        text = vector_key(index).to_json()
        stats = sweep(text, lambda r: not strict_check(r))
        assert stats["wrongly_accepted"] == [], stats["wrongly_accepted"][:5]
        assert stats["total"] > 2000
        assert stats["equivalent"] <= 3


def test_cli_exit_codes(tmp_path, capsys):
    good = tmp_path / "good.json"
    good.write_text(vector_key(0).to_json())
    assert main([str(good)]) == 0
    assert capsys.readouterr().out.strip() == "OK"

    obj = json.loads(good.read_text())
    obj["N"] = str(int(obj["N"]) + 2)
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(obj))
    assert main([str(forged)]) == 1

    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert main([str(broken)]) == 2
    assert main([str(tmp_path / "missing.json")]) == 2


def test_cli_runs_as_a_subprocess_from_another_directory(tmp_path):
    path = tmp_path / "t.json"
    path.write_text(vector_key(0).to_json())
    script = ROOT / "research" / "integrity" / "strict_verify.py"
    done = subprocess.run([sys.executable, str(script), str(path)], cwd=tmp_path,
                          capture_output=True, text=True)
    assert (done.returncode, done.stdout.strip()) == (0, "OK")


def test_strict_check_rejects_bool_and_other_non_int_types_even_when_called_directly():
    base = vector_key(0).record()
    for field in ("bits", "Y", "C", "attempt_p", "attempt_q", "e"):
        for fake in (True, False, float(base[field]), str(base[field])):
            record = copy.deepcopy(base)
            record[field] = fake
            assert strict_check(record), (field, fake)
    record = copy.deepcopy(base)
    record["positions"] = [[True], base["positions"][1]]
    assert strict_check(record)
    assert strict_check(None) and strict_check([])
    # the exact case that slipped through: C == 1 replaced by True
    for i in range(len(VECTORS)):
        record = vector_key(i).record()
        if record["C"] == 1:
            record["C"] = True
            assert strict_check(record)
