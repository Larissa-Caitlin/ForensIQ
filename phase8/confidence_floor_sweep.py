#!/usr/bin/env python3
"""
ForensIQ Phase 8 - RAG_TECHNIQUE_CONFIDENCE_FLOOR sensitivity sweep on the
5-incident held-out split (reviewer request, paper revision).

The headline held-out result keeps rag_fallback.RAG_TECHNIQUE_CONFIDENCE_FLOOR
= 0.70 as the pre-declared operating point -- this script never modifies it.
Instead it re-applies the floor gate from rag_fallback.classify_via_rag_
detailed() (technique_id withheld when raw_confidence < floor) at each sweep
value, using the RAG results already in rag_cache.json for the HGNN pipeline's
RAG-eligible held-out nodes. CACHE-ONLY: a cache miss raises rather than
making a new (paid) LLM call, so every row reflects the exact same RAG outputs
as the headline run.

Everything else is held fixed: the persisted HGNN held-out predictions
(_heldout_hgnn_results.jsonl), the held-out ground-truth labels derived from
ground_truth.jsonl by run_heldout_hgnn_and_rulebased.py
(_heldout_true_label.json), and the scoring logic
(node_identification_metrics.compute_node_identification_metrics, raw).

Sanity check: the 0.70 row must reproduce precision=1.000, recall=0.141
(PHASE8_HELDOUT_RESULTS.md). On mismatch, the script reports the discrepancy
and exits non-zero without writing the results file.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from node_identification_metrics import compute_node_identification_metrics, _raw_event_by_node

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import RAG_NO_MATCH, _cache_key, _cache_lookup

FLOORS = [0.5, 0.6, 0.7, 0.8]
HEADLINE_FLOOR = 0.7
HEADLINE_PRECISION, HEADLINE_RECALL = "1.000", "0.141"
RESULTS_PATH = str(FORENSIQ_ROOT / "phase8/_confidence_floor_sweep_results.txt")

with open(str(FORENSIQ_ROOT / "phase8/_heldout_true_label.json"), encoding="utf-8") as f:
    gt = json.load(f)
true_label_by_node = gt["true_label_by_node"]
held_out_node_ids = set(gt["held_out_node_ids"])

with open(str(FORENSIQ_ROOT / "phase8/_heldout_hgnn_results.jsonl"), encoding="utf-8") as f:
    base_records = {r["event_id"]: r for r in map(json.loads, f)}

with open(str(FORENSIQ_ROOT / "phase8/_heldout_setup_state.json"), encoding="utf-8") as f:
    hgnn_rag_eligible = json.load(f)["hgnn_rag_eligible"]

raw_event_by_node = _raw_event_by_node(set(hgnn_rag_eligible))
rag_by_node = {}
for node_id in hgnn_rag_eligible:
    cached = _cache_lookup(_cache_key(raw_event_by_node[node_id]))
    if cached is None:
        raise RuntimeError(f"RAG cache miss for held-out node {node_id} -- refusing to make a new LLM call.")
    rag_by_node[node_id] = cached


def predictions_at_floor(floor):
    preds = []
    for node_id, r in base_records.items():
        tid, rp = r["technique_id"], r["resolution_path"]
        detail = rag_by_node.get(node_id)
        if detail is not None:
            # same gate as classify_via_rag_detailed(), same merge as
            # run_heldout_hgnn_and_rulebased.py
            tid = None if detail["raw_classification"] in (None, RAG_NO_MATCH) else detail["raw_classification"]
            if tid is not None and detail["raw_confidence"] < floor:
                tid = None
            rp = "rag_fallback" if tid else "unresolved"
        preds.append({"node_id": node_id, "predicted_technique": tid,
                      "technique_confidence": r["technique_confidence"],
                      "node_classification_confidence": r["node_classification_confidence"],
                      "resolution_path": rp})
    return preds


def fmt(x):
    return "-" if x is None else f"{x:.3f}"


rows = []
for floor in FLOORS:
    raw = compute_node_identification_metrics(held_out_node_ids, true_label_by_node, predictions_at_floor(floor))["raw"]
    rows.append((floor, raw))

lines = ["threshold | precision | recall"]
lines += [f"{floor:.2f} | {fmt(raw['precision'])} | {fmt(raw['recall'])}" for floor, raw in rows]
table = "\n".join(lines)
print(table)

headline = next(raw for floor, raw in rows if floor == HEADLINE_FLOOR)
if (fmt(headline["precision"]), fmt(headline["recall"])) != (HEADLINE_PRECISION, HEADLINE_RECALL):
    print(f"\nSANITY CHECK FAILED: floor={HEADLINE_FLOOR} gave precision={fmt(headline['precision'])}, "
          f"recall={fmt(headline['recall'])} (TP={headline['tp']} FP={headline['fp']} FN={headline['fn']}); "
          f"headline is precision={HEADLINE_PRECISION}, recall={HEADLINE_RECALL}. Results file not written.")
    sys.exit(1)

with open(RESULTS_PATH, "w", encoding="utf-8") as f:
    f.write(table + "\n")
print(f"\nSanity check passed (floor={HEADLINE_FLOOR} reproduces headline). Wrote {RESULTS_PATH}")
