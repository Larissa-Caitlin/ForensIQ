#!/usr/bin/env python3
"""
ForensIQ Phase 8 - NODE_CONFIDENCE_FALLBACK_THRESHOLD sensitivity sweep on
the 5-incident held-out split, RAG_TECHNIQUE_CONFIDENCE_FLOOR held at 0.70.

Re-runs fallback_trigger.resolve_technique() over the persisted HGNN-flagged
held-out nodes with the node-confidence floor overridden per sweep value
(same override pattern as phase6/run_resolve_technique.py; the module
constant is restored afterwards and never written to disk). Nodes that land
on a RAG-eligible fallback_reason are resolved from rag_cache.json ONLY --
a cache miss is never sent to the LLM; it is counted and scored as
unresolved, and reported per row so the effect is visible.

Read-only: no saved result, checkpoint, or cache file is modified.

Sanity check: floor=0.70 must reproduce the headline TP=39 FP=0 FN=237.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from node_identification_metrics import compute_node_identification_metrics, _raw_event_by_node

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
import fallback_trigger
from fallback_trigger import resolve_technique
from rag_fallback import RAG_TECHNIQUE_CONFIDENCE_FLOOR, RAG_NO_MATCH, _cache_key, _cache_lookup

FLOORS = [0.50, 0.55, 0.60, 0.70, 0.80]
HEADLINE_FLOOR = 0.70
HEADLINE_COUNTS = (39, 0, 237)
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}

assert RAG_TECHNIQUE_CONFIDENCE_FLOOR == 0.70

with open(str(FORENSIQ_ROOT / "phase8/_heldout_true_label.json"), encoding="utf-8") as f:
    gt = json.load(f)
true_label_by_node = gt["true_label_by_node"]
held_out_node_ids = set(gt["held_out_node_ids"])

# HGNN-flagged held-out nodes (prob > 0.5) and their node confidences, as persisted
with open(str(FORENSIQ_ROOT / "phase8/_heldout_hgnn_results.jsonl"), encoding="utf-8") as f:
    node_conf = {r["event_id"]: r["node_classification_confidence"] for r in map(json.loads, f)}

raw_event_by_node = _raw_event_by_node(set(node_conf))


def rag_technique(node_id):
    """(technique_id or None, cache_hit) from the cache only."""
    cached = _cache_lookup(_cache_key(raw_event_by_node[node_id]))
    if cached is None:
        return None, False
    tid = cached["raw_classification"]
    if tid in (None, RAG_NO_MATCH) or cached["raw_confidence"] < RAG_TECHNIQUE_CONFIDENCE_FLOOR:
        tid = None
    return tid, True


def predictions_at_floor(floor):
    original = fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD
    fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD = floor
    try:
        resolved = {n: resolve_technique(raw_event_by_node[n], c) for n, c in node_conf.items()}
    finally:
        fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD = original

    preds, n_rag_eligible, n_cache_miss = [], 0, 0
    for node_id, r in resolved.items():
        tid, rp = r.technique_id, r.resolution_path
        if r.fallback_reason in RAG_ELIGIBLE_REASONS:
            n_rag_eligible += 1
            tid, hit = rag_technique(node_id)
            n_cache_miss += not hit
            rp = "rag_fallback" if tid else "unresolved"
        elif r.fallback_reason == "low_node_confidence":
            rp = "unresolved"
        preds.append({"node_id": node_id, "predicted_technique": tid,
                      "technique_confidence": r.technique_confidence,
                      "node_classification_confidence": r.node_classification_confidence,
                      "resolution_path": rp})
    return preds, n_rag_eligible, n_cache_miss


def fmt(x):
    return "-" if x is None else f"{x:.3f}"


print("node_floor | precision | recall | TP | FP | FN | rag_eligible | cache_miss")
rows = {}
for floor in FLOORS:
    preds, n_elig, n_miss = predictions_at_floor(floor)
    raw = compute_node_identification_metrics(held_out_node_ids, true_label_by_node, preds)["raw"]
    rows[floor] = raw
    print(f"{floor:.2f} | {fmt(raw['precision'])} | {fmt(raw['recall'])} | "
          f"{raw['tp']} | {raw['fp']} | {raw['fn']} | {n_elig} | {n_miss}")

h = rows[HEADLINE_FLOOR]
if (h["tp"], h["fp"], h["fn"]) != HEADLINE_COUNTS:
    print(f"\nSANITY CHECK FAILED: floor={HEADLINE_FLOOR} gave TP/FP/FN={h['tp']}/{h['fp']}/{h['fn']}, "
          f"headline is {'/'.join(map(str, HEADLINE_COUNTS))}.")
    sys.exit(1)
print(f"\nSanity check passed: floor={HEADLINE_FLOOR} reproduces headline TP/FP/FN=39/0/237.")
