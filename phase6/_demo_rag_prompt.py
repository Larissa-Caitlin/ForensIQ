"""Demo: render the actual prompt for one real RAG-eligible event, and
confirm _assert_no_ground_truth_leakage() fires correctly. No LLM called."""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import (
    build_classification_prompt, classify_via_rag, TECHNIQUE_CORPUS,
    CLASSIFICATION_SCHEMA, _assert_no_ground_truth_leakage,
)

# Pull one real event: a GetCommandInvocation node (known_ambiguous_family,
# never even reaches lookup()) and one no_table_entry-style event, straight
# from ct-logs-final via a fixed raw_event_ref already known from earlier
# Phase 6 runs (734cee0d-style SSM node from Step 3's own logged examples).
PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

# Grab the first flagged node whose eventName is GetCommandInvocation
# (known_ambiguous_family) by scanning nodes_api_action.jsonl directly --
# read-only, same file already used throughout Phase 6.
target = None
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["event_name"] == "GetCommandInvocation":
            target = r
            break

assert target is not None
m = re.match(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$", target["raw_event_ref"])
with gzip.open(PHASE1_DIR / m.group("file"), "rt", encoding="utf-8") as f:
    records = json.load(f)["Records"]
event = records[int(m.group("idx"))]
assert event["eventID"] == target["node_id"]

print("=" * 90)
print(f"Real event: node={target['node_id']}  eventName={event['eventName']}")
print("=" * 90)

system_prompt, user_prompt = build_classification_prompt(event)
print("\n--- SYSTEM PROMPT ---\n")
print(system_prompt)
print("\n--- USER PROMPT ---\n")
print(user_prompt)

print("\n--- CLASSIFICATION_SCHEMA ---\n")
print(json.dumps(CLASSIFICATION_SCHEMA, indent=2))

print("\n" + "=" * 90)
print("CONFIRM: classify_via_rag() raises NotImplementedError (no LLM called yet)")
print("=" * 90)
try:
    classify_via_rag(event, node_classification_confidence=0.85)
    print("ERROR: did not raise!")
except NotImplementedError as e:
    print(f"Raised as expected: {e}")

print("\n" + "=" * 90)
print("CONFIRM: _assert_no_ground_truth_leakage() fires on a poisoned event dict")
print("=" * 90)
poisoned = dict(event)
poisoned["pass_id"] = "3ffce392-95ce-4559-a786-5d35e2b3c605"
try:
    _assert_no_ground_truth_leakage(poisoned)
    print("ERROR: did not raise!")
except AssertionError as e:
    print(f"Raised as expected: {e}")

print("\nCONFIRM: clean real event passes the same assert without raising")
_assert_no_ground_truth_leakage(event)  # should not raise
print("  passed (no exception)")
