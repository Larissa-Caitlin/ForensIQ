#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2c follow-up - 100-event stratified Adediran batch,
cost-reduced via prompt caching (see run_baseline_adediran.py's CACHING
NOTE above STAGE2_SYSTEM_PROMPT_TEMPLATE). Budget pre-approved up to $8.

Sample: 61 malicious : 39 benign, matching her paper's reported ratio
(not her exact per-technique distribution, which doesn't map onto this
project's 5 techniques). Drawn from the same 7-incident training universe,
EXCLUDING the 20 events already used in the pilot batch, so this run adds
genuinely new evidence rather than re-scoring already-seen events.

Spend tracked continuously; stops before exceeding $8 if the running total
trends there, per instruction.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from run_baseline_adediran import (
    classify_event, raw_event_by_node, universe, true_label_by_node,
)
from node_identification_metrics import compute_node_identification_metrics

BUDGET_CEILING_USD = 8.00
TARGET_MALICIOUS = 61
TARGET_BENIGN = 39

with open(str(FORENSIQ_ROOT / "phase8/_baseline_adediran_results.json"), encoding="utf-8") as f:
    pilot = json.load(f)
pilot_ids = set(pilot["predictions"].keys())

random.seed(2026)
pos_pool = [n for n in universe if n in true_label_by_node and n not in pilot_ids]
neg_pool = [n for n in universe if n not in true_label_by_node and n not in pilot_ids]
random.shuffle(pos_pool)
random.shuffle(neg_pool)

sample = pos_pool[:TARGET_MALICIOUS] + neg_pool[:TARGET_BENIGN]
random.shuffle(sample)  # interleave so early stopping (if it ever triggers) isn't all-one-class
n_actual_pos = sum(1 for n in sample if n in true_label_by_node)
n_actual_neg = len(sample) - n_actual_pos
print(f"100-event sample: {len(sample)} events -- {n_actual_pos} malicious (ground-truth-positive), "
      f"{n_actual_neg} benign (background) -- target was {TARGET_MALICIOUS}:{TARGET_BENIGN}")
print(f"Excludes the {len(pilot_ids)} events already used in the pilot batch.")

results = {}
running_cost = 0.0
n_stopped_early = 0
for i, node_id in enumerate(sample):
    if running_cost > BUDGET_CEILING_USD:
        print(f"\n*** RUNNING COST (${running_cost:.4f}) HAS EXCEEDED THE ${BUDGET_CEILING_USD:.2f} "
              f"CEILING. STOPPING at event {i}/{len(sample)}. ***")
        n_stopped_early = len(sample) - i
        break
    r = classify_event(raw_event_by_node[node_id])
    results[node_id] = r
    running_cost += r["cost_usd"]
    if (i + 1) % 10 == 0 or i == 0:
        print(f"  [{i+1:3d}/{len(sample)}] node={node_id[:8]}  -> {r['technique_id']}  "
              f"(conf={r['technique_confidence']:.2f})  running_total=${running_cost:.4f}"
              f"{'  ERROR: ' + r['error'] if r['error'] else ''}")

print(f"\nBatch complete: {len(results)} events processed, {n_stopped_early} not run "
      f"(stopped early: {n_stopped_early > 0})")
print(f"Total actual spend: ${running_cost:.4f} of ${BUDGET_CEILING_USD:.2f} ceiling")
print(f"Cost per event: ${running_cost/len(results):.4f}" if results else "")

# ==========================================================================
# Evaluate
# ==========================================================================
predictions = [
    {"node_id": nid, "predicted_technique": r["technique_id"],
     "technique_confidence": r["technique_confidence"],
     "node_classification_confidence": 1.0,
     "resolution_path": r["resolution_path"]}
    for nid, r in results.items()
]
batch_universe = set(results.keys())
batch_true_label = {n: t for n, t in true_label_by_node.items() if n in batch_universe}
node_id_result = compute_node_identification_metrics(batch_universe, batch_true_label, predictions)

print(f"\n{'='*90}\nEVALUATION (100-event batch, actual n={len(results)})\n{'='*90}")
print("--- RAW ---")
print(json.dumps(node_id_result["raw"], indent=2, default=str))
print("--- IDENTITY-FILTERED ---")
print(json.dumps(node_id_result["identity_filtered"], indent=2, default=str))

from collections import defaultdict, Counter
classification_counts = Counter(r["technique_id"] or "no_match" for r in results.values())
print(f"\nClassification distribution (sanity check): {dict(classification_counts)}")

n_cached_calls = sum(1 for r in results.values() if r.get("cache_read_tokens") and r["cache_read_tokens"] > 0)
print(f"\nStage-2 calls with nonzero cache_read (warm): {n_cached_calls} / {len(results)}")

with open(str(FORENSIQ_ROOT / "phase8/_baseline_adediran_100_results.json"), "w", encoding="utf-8") as f:
    json.dump({
        "sample_size": len(sample), "actual_run": len(results), "stopped_early": n_stopped_early,
        "n_malicious": n_actual_pos, "n_benign": n_actual_neg,
        "total_cost_usd": running_cost, "cost_per_event": running_cost / len(results) if results else None,
        "predictions": {nid: r for nid, r in results.items()},
        "metrics": node_id_result,
    }, f, indent=2, default=str)
print(f"\nWrote results to phase8\\_baseline_adediran_100_results.json")
