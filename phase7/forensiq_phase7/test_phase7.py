"""
ForensIQ Phase 7 - Test script.

Seals 5 dummy sequential "pipeline stages" (structured dicts, not real
CloudTrail data - Phase 1 data collection isn't complete yet) into a
fresh custody ledger, then verifies the resulting chain.

Also demonstrates tamper detection by corrupting one entry in a copy
of the ledger and re-verifying, to show verify.py actually catches it
(not just that it passes on an untouched chain).

Run: python3 test_phase7.py
"""

import os
import json
import shutil

import custody
import ledger as ledger_mod
import verify
from keys import keygen

TEST_LEDGER_PATH = os.path.join(os.path.dirname(__file__), "test_ledger.jsonl")
TAMPERED_LEDGER_PATH = os.path.join(os.path.dirname(__file__), "test_ledger_tampered.jsonl")

DUMMY_STAGES = [
    ("raw_cloudtrail_ingest", {
        "event_count": 134,
        "source": "forensiq-trail",
        "region": "ap-south-1",
    }),
    ("schema_normalisation", {
        "normalised_event_count": 134,
        "schema_version": "v1",
        "dropped_fields": ["userAgent"],
    }),
    ("heterogeneous_graph_construction", {
        "node_types": ["IAM_principal", "S3_bucket", "EC2_instance", "API_action", "session"],
        "node_count": 58,
        "edge_count": 211,
    }),
    ("rl_triage", {
        "admitted": 121,
        "deferred": 9,
        "discarded": 4,
        "policy_version": "triage_v0.3",
    }),
    ("hgnn_inference", {
        "reconstructed_chain_length": 5,
        "mitre_techniques_flagged": [
            "T1078", "T1526", "T1552.005", "T1136", "T1485",
        ],
        "model_checkpoint": "hgnn_epoch_40",
    }),
]


def clean_slate():
    for path in (TEST_LEDGER_PATH, TAMPERED_LEDGER_PATH):
        if os.path.exists(path):
            os.remove(path)


def seal_all_stages():
    print("=== Sealing 5 dummy pipeline stages ===")
    for i, (stage_name, stage_output) in enumerate(DUMMY_STAGES):
        entry = custody.seal_stage(
            ledger_path=TEST_LEDGER_PATH,
            stage_index=i,
            stage_name=stage_name,
            stage_output=stage_output,
        )
        print(f"  [{i}] {stage_name}: chain_hash={entry['chain_hash'][:16]}... "
              f"sig={entry['signature'][:16]}...")
    print()


def verify_clean_chain():
    print("=== Verifying untouched chain ===")
    result = verify.verify_chain(TEST_LEDGER_PATH)
    verify.print_report(result)
    assert result.ok, "Expected clean chain to verify OK"
    assert result.entries_checked == 5
    print()


def verify_stage_output_matches():
    print("=== Independent stage-output check (stage 2 vs real data) ===")
    stage_name, stage_output = DUMMY_STAGES[2]
    matches = verify.verify_stage_output(TEST_LEDGER_PATH, stage_index=2,
                                          actual_stage_output=stage_output)
    print(f"  Recomputed hash of real stage 2 output matches ledger: {matches}")
    assert matches
    print()


def demonstrate_tamper_detection():
    print("=== Tamper detection demo ===")
    shutil.copyfile(TEST_LEDGER_PATH, TAMPERED_LEDGER_PATH)

    entries = ledger_mod.read_entries(TAMPERED_LEDGER_PATH)
    # Tamper with stage 2's recorded output hash, simulating someone
    # editing the graph construction stage's output after the fact.
    entries[2]["stage_output_hash"] = "0" * 64

    with open(TAMPERED_LEDGER_PATH, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")

    result = verify.verify_chain(TAMPERED_LEDGER_PATH)
    verify.print_report(result)
    assert not result.ok, "Expected tampered chain to fail verification"
    assert result.first_failure_index == 2
    print("  Tampering correctly detected at the tampered stage.")
    print()


if __name__ == "__main__":
    if not os.path.exists(keygen.PRIVATE_KEY_PATH):
        print("No signing key found - run `python3 keys/keygen.py` first.")
        raise SystemExit(1)

    clean_slate()
    seal_all_stages()
    verify_clean_chain()
    verify_stage_output_matches()
    demonstrate_tamper_detection()

    print("All Phase 7 sanity checks passed.")
