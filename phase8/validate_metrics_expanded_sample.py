#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 1 follow-up part 2 - expanded validation sample,
deliberately selected (not random/volume-scaled) to exercise the two
previously-zero-pair ordering mechanisms (burst_unordered cross-group
pairs, technique_documented_precedence).

Sample = original 3 incidents (37d40043, 02d11a1e, 883597a6) PLUS 4
targeted additions, selected via find_candidate_incidents.py:
  900a3c88  4 distinct burst_unordered groups, 51 burst nodes (burst-only, no TDP)
  3abf44d8  4 distinct burst_unordered groups, 51 burst nodes, + 1 of 3 TDP cases
  3ffce392  4 distinct burst_unordered groups, 51 burst nodes, + 1 of 3 TDP cases
  bd55e423  3 distinct burst_unordered groups, 50 burst nodes, + 1 of 3 TDP cases
-> all 3 known technique_documented_precedence cases in the full population are
   covered; 900a3c88 gives an independent (non-TDP-confounded) burst_unordered test.

Held-out incidents untouched -- none of these 7 are in the 5 locked held-out set
(reconfirmed below).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
import bisect
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from node_identification_metrics import (
    build_ground_truth_technique_labels, compute_node_identification_metrics,
)
from ordering_agreement_metrics import compute_ordering_agreement_metrics

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE6_FINAL_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"))

ORIGINAL_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d",
    "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d",
}
NEW_PASS_IDS = {
    "900a3c88-6f11-43be-b948-9d19d1fc9a0d",
    "3abf44d8-3ad8-4293-a645-ca8674dd3c70",
    "3ffce392-95ce-4559-a786-5d35e2b3c605",
    "bd55e423-0cc9-4d23-a223-7684a3d2163c",
}
SAMPLE_PASS_IDS = ORIGINAL_PASS_IDS | NEW_PASS_IDS

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
assert not (SAMPLE_PASS_IDS & held_out_pass_ids), "sample must be training-only"
print(f"Expanded sample: {len(SAMPLE_PASS_IDS)} incidents "
      f"({len(ORIGINAL_PASS_IDS)} original + {len(NEW_PASS_IDS)} newly added)")
print(f"Held-out boundary confirmed: 0 overlap with the 5 locked held-out pass_ids.\n")

rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()
event_time = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]
all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]


def build_incident_window(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


universe_by_incident = {pid: build_incident_window(pid) for pid in SAMPLE_PASS_IDS}
universe = set()
for nids in universe_by_incident.values():
    universe.update(nids)
print(f"Universe (union of {len(SAMPLE_PASS_IDS)} incident windows): {len(universe)} events")
for pid, nids in sorted(universe_by_incident.items(), key=lambda x: len(x[1])):
    tag = " (new)" if pid in NEW_PASS_IDS else " (original)"
    print(f"  {pid[:8]}{tag}: {len(nids)} events in window")

overlap_check = held_out_node_ids & universe
assert not overlap_check, f"held-out node leaked into sample universe: {overlap_check}"
print("Held-out boundary re-confirmed against full universe: 0 overlap.\n")

overlap_pairs = [n for n in universe if sum(1 for nids in universe_by_incident.values() if n in nids) > 1]
print(f"Nodes appearing in more than one incident window (should be 0): {len(overlap_pairs)}\n")

pass_id_by_node = {}
for pid, nids in universe_by_incident.items():
    for n in nids:
        pass_id_by_node.setdefault(n, pid)

# ==========================================================================
# NODE IDENTIFICATION METRICS
# ==========================================================================
print("=" * 90)
print("NODE IDENTIFICATION METRICS (expanded sample)")
print("=" * 90)

true_label_by_node, _ = build_ground_truth_technique_labels(SAMPLE_PASS_IDS, held_out_pass_ids)
true_label_by_node = {n: t for n, t in true_label_by_node.items() if n in universe}
print(f"Ground-truth-positive events in sample universe: {len(true_label_by_node)}")

with open(PHASE6_FINAL_PATH, encoding="utf-8") as f:
    all_phase6 = [json.loads(line) for line in f]
predictions = [
    {"node_id": r["event_id"], "predicted_technique": r["technique_id"],
     "technique_confidence": r["technique_confidence"],
     "node_classification_confidence": r["node_classification_confidence"],
     "resolution_path": r["resolution_path"]}
    for r in all_phase6 if r["event_id"] in universe
]
print(f"Predicted (flagged) nodes in sample universe: {len(predictions)}")

node_id_result = compute_node_identification_metrics(universe, true_label_by_node, predictions)
print("\n--- RAW ---")
print(json.dumps(node_id_result["raw"], indent=2, default=str))
print("\n--- IDENTITY-FILTERED ---")
print(json.dumps(node_id_result["identity_filtered"], indent=2, default=str))

# per-incident TP/FP/FN breakdown, same style as the follow-up part 1 report
predicted_by_node = {p["node_id"]: p for p in predictions}
per_incident_counts = defaultdict(lambda: {"tp": 0, "fp": 0, "fn_not_predicted": 0, "fn_unresolved": 0})
for nid in universe:
    true_tech = true_label_by_node.get(nid)
    pred = predicted_by_node.get(nid)
    pred_tech = pred["predicted_technique"] if pred else None
    resolution_path = pred["resolution_path"] if pred else "not_flagged"
    asserted = pred_tech is not None and resolution_path != "unresolved"
    pid8 = pass_id_by_node.get(nid, "?")[:8]
    if true_tech is not None:
        if asserted and pred_tech == true_tech:
            per_incident_counts[pid8]["tp"] += 1
        elif not asserted:
            if pred is None:
                per_incident_counts[pid8]["fn_not_predicted"] += 1
            else:
                per_incident_counts[pid8]["fn_unresolved"] += 1
        else:
            per_incident_counts[pid8]["fp"] += 1
    else:
        if asserted:
            per_incident_counts[pid8]["fp"] += 1

print(f"\n{'incident':10s} {'TP':>4s} {'FP':>4s} {'FN(not_pred)':>13s} {'FN(unresolved)':>15s}")
for pid8, c in sorted(per_incident_counts.items()):
    print(f"{pid8:10s} {c['tp']:4d} {c['fp']:4d} {c['fn_not_predicted']:13d} {c['fn_unresolved']:15d}")

# ==========================================================================
# ORDERING AGREEMENT METRICS
# ==========================================================================
print("\n" + "=" * 90)
print("ORDERING AGREEMENT METRICS (expanded sample, per incident)")
print("=" * 90)

ordered_by_node = {r["event_id"]: r for r in all_phase6
                    if r["event_id"] in universe and r.get("ordering_position") is not None}
print(f"Ordered nodes in sample universe: {len(ordered_by_node)}")

agg_pairs_per_source = defaultdict(int)
agg_overall_pairs = 0
for pid in sorted(SAMPLE_PASS_IDS):
    incident_nodes = [{"node_id": nid, "ordering_position": r["ordering_position"], "ordering_source": r["ordering_source"]}
                       for nid, r in ordered_by_node.items() if pass_id_by_node.get(nid) == pid]
    if not incident_nodes:
        print(f"\nincident {pid[:8]}: 0 ordered nodes -- skipping")
        continue
    result = compute_ordering_agreement_metrics(incident_nodes, event_time)
    agg_overall_pairs += result["overall"]["n_ground_truth_orderable_pairs"]
    for source, s in result["per_ordering_source"].items():
        agg_pairs_per_source[source] += s["n_ground_truth_orderable_pairs"]
    print(f"\nincident {pid[:8]}: {len(incident_nodes)} ordered nodes")
    print(f"  overall: {result['overall']}")
    for source, s in result["per_ordering_source"].items():
        if s["n_ground_truth_orderable_pairs"] > 0:
            print(f"  [{source}]: {s}")

print(f"\n{'='*90}\nAGGREGATE PER-SOURCE PAIR TABLE (expanded sample)\n{'='*90}")
print(f"Total ground-truth-orderable pairs: {agg_overall_pairs}")
for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
    print(f"  {source:32s}: {agg_pairs_per_source.get(source, 0)} pairs")
