#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 1 follow-up - investigate precision=1.0 and
ordering_agreement=1.000 from the training-sample validation run.
Read-only investigation, no new predictions/inference, reuses the exact
same sample/universe construction as validate_metrics_on_training_sample.py.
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
    identity_matches_technique, _raw_event_by_node,
)
from ordering_agreement_metrics import compute_ordering_agreement_metrics

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE6_FINAL_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"))

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d",
    "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d",
}

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()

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
    return all_ids_sorted[lo:hi], tmin, tmax


universe_by_incident = {}
window_bounds = {}
for pid in SAMPLE_PASS_IDS:
    nids, tmin, tmax = build_incident_window(pid)
    universe_by_incident[pid] = nids
    window_bounds[pid] = (tmin, tmax)

universe = set()
for nids in universe_by_incident.values():
    universe.update(nids)

pass_id_by_node = {}
for pid, nids in universe_by_incident.items():
    for n in nids:
        pass_id_by_node.setdefault(n, pid)

true_label_by_node, _ = build_ground_truth_technique_labels(SAMPLE_PASS_IDS, held_out_pass_ids)
true_label_by_node = {n: t for n, t in true_label_by_node.items() if n in universe}

with open(PHASE6_FINAL_PATH, encoding="utf-8") as f:
    all_phase6 = [json.loads(line) for line in f]
all_phase6_by_id = {r["event_id"]: r for r in all_phase6}

predictions = [
    {"node_id": r["event_id"], "predicted_technique": r["technique_id"],
     "technique_confidence": r["technique_confidence"],
     "node_classification_confidence": r["node_classification_confidence"],
     "resolution_path": r["resolution_path"]}
    for r in all_phase6 if r["event_id"] in universe
]

# ==========================================================================
# CHECK: could a predicted node "outside the training sample's ground-truth
# scope" fail to be checked as a potential FP? Test directly: is there ANY
# node in the FULL 2,456-node Phase 6 population whose event_time falls
# inside one of the 3 sample windows, but which was NOT included in
# `predictions` above (i.e. NOT captured by the universe-window build)?
# ==========================================================================
print("=" * 90)
print("CHECK: any Phase-6-flagged node whose time falls in a sample window but was "
      "missed from `universe`/`predictions`?")
print("=" * 90)


def in_any_sample_window(et):
    for pid, (tmin, tmax) in window_bounds.items():
        if tmin <= et <= tmax:
            return pid
    return None


missed = []
for r in all_phase6:
    et = event_time.get(r["event_id"])
    if et is None:
        continue
    hit_pid = in_any_sample_window(et)
    if hit_pid and r["event_id"] not in universe:
        missed.append((r["event_id"], hit_pid, r["technique_id"], r["resolution_path"]))

print(f"Phase-6-flagged nodes whose time falls in a sample window but were excluded from "
      f"universe/predictions: {len(missed)}")
for m in missed:
    print(f"  {m}")
if not missed:
    print("  NONE -- confirms the universe/prediction-set construction did not silently "
          "exclude any flagged node whose timestamp places it inside a sample incident's "
          "window. (This checks the window-membership pathway; it does not by itself prove "
          "no OTHER kind of gap exists -- see the resolution_path/technique cross-check below.)")

# Second angle on the same concern: for every predicted node actually
# scored, re-verify the FP/TP call by hand against raw ground truth,
# independent of compute_node_identification_metrics()'s own internals --
# i.e. don't just trust the module under test to grade itself.
print("\n" + "=" * 90)
print("INDEPENDENT RE-CHECK: for all 68 predicted (flagged) nodes in the universe, "
      "manually recompute TP/FP/FN classification without calling the metrics module, "
      "and compare against the module's own output.")
print("=" * 90)

manual_tp, manual_fp, manual_fn_predicted_wrong_or_unresolved = [], [], []
for p in predictions:
    nid = p["node_id"]
    true_tech = true_label_by_node.get(nid)
    pred_tech = p["predicted_technique"]
    asserted = pred_tech is not None and p["resolution_path"] != "unresolved"
    if true_tech is not None:
        if asserted and pred_tech == true_tech:
            manual_tp.append(nid)
        else:
            manual_fn_predicted_wrong_or_unresolved.append((nid, true_tech, pred_tech, p["resolution_path"]))
    else:
        if asserted:
            manual_fp.append((nid, pred_tech, p["resolution_path"]))

print(f"Manual TP count: {len(manual_tp)}")
print(f"Manual FP count (asserted technique on a non-ground-truth-positive node): {len(manual_fp)}")
for f in manual_fp:
    print(f"  FP: {f}")
print(f"Manual 'asserted-but-wrong-or-unresolved-on-a-real-positive' count: "
      f"{len(manual_fn_predicted_wrong_or_unresolved)} (these are the ones that are FN under "
      f"the spec's rule, EXCEPT any among them that are a wrong-technique assertion, which "
      f"the spec counts as FP not FN -- broken out next)")
wrong_technique_on_positive = [x for x in manual_fn_predicted_wrong_or_unresolved if x[2] is not None and x[1] != x[2] and x[3] != "unresolved"]
print(f"  Of those, wrong-technique-assertions specifically (spec: these count as FP): "
      f"{len(wrong_technique_on_positive)}")
for w in wrong_technique_on_positive:
    print(f"    {w}")

# ==========================================================================
# Full node-level TP/FN dump, per incident, with resolution_path breakdown
# ==========================================================================
print("\n" + "=" * 90)
print("FULL TP LIST (node_id, predicted_technique, resolution_path, incident)")
print("=" * 90)
node_id_result = compute_node_identification_metrics(universe, true_label_by_node, predictions)
predicted_by_node = {p["node_id"]: p for p in predictions}

tp_ids = node_id_result["raw"]["detail_counts"]  # counts only; need the actual module internals for ids
# recompute detail ids directly (module returns counts only in detail_counts by design -- get ids here for reporting)
tp_list, fn_not_predicted_list, fn_unresolved_list, fn_wrong_technique_list = [], [], [], []
for nid in universe:
    true_tech = true_label_by_node.get(nid)
    pred = predicted_by_node.get(nid)
    pred_tech = pred["predicted_technique"] if pred else None
    resolution_path = pred["resolution_path"] if pred else "not_flagged"
    asserted = pred_tech is not None and resolution_path != "unresolved"
    if true_tech is not None:
        if asserted and pred_tech == true_tech:
            tp_list.append((nid, pred_tech, resolution_path, pass_id_by_node.get(nid, "?")[:8]))
        elif not asserted:
            if pred is None:
                fn_not_predicted_list.append((nid, true_tech, pass_id_by_node.get(nid, "?")[:8]))
            else:
                fn_unresolved_list.append((nid, true_tech, pred["resolution_path"], pass_id_by_node.get(nid, "?")[:8]))
        # wrong-technique-on-positive counted as FP per spec, listed above already

per_incident_counts = defaultdict(lambda: {"tp": 0, "fn_not_predicted": 0, "fn_unresolved": 0, "fp": 0})
for nid, tech, rp, pid8 in tp_list:
    per_incident_counts[pid8]["tp"] += 1
for nid, tech, pid8 in fn_not_predicted_list:
    per_incident_counts[pid8]["fn_not_predicted"] += 1
for nid, tech, rp, pid8 in fn_unresolved_list:
    per_incident_counts[pid8]["fn_unresolved"] += 1
for nid, tech, rp in manual_fp:
    per_incident_counts[pass_id_by_node.get(nid, "?")[:8]]["fp"] += 1
for nid, true_tech, pred_tech, rp in wrong_technique_on_positive:
    per_incident_counts[pass_id_by_node.get(nid, "?")[:8]]["fp"] += 1

for nid, tech, rp, pid8 in sorted(tp_list, key=lambda x: x[3]):
    print(f"  TP  node={nid}  technique={tech}  resolution_path={rp}  incident={pid8}")

print("\n" + "=" * 90)
print("FULL FN LIST -- not_predicted (never flagged at all)")
print("=" * 90)
for nid, tech, pid8 in sorted(fn_not_predicted_list, key=lambda x: x[2]):
    print(f"  FN(not_predicted)  node={nid}  true_technique={tech}  incident={pid8}")

print("\n" + "=" * 90)
print("FULL FN LIST -- unresolved (flagged, resolve_technique() never cleared confidence floor)")
print("=" * 90)
for nid, tech, rp, pid8 in sorted(fn_unresolved_list, key=lambda x: x[3]):
    print(f"  FN(unresolved)  node={nid}  true_technique={tech}  resolution_path={rp}  incident={pid8}")

print("\n" + "=" * 90)
print("PER-INCIDENT RAW COUNT BREAKDOWN (TP / FP / FN)")
print("=" * 90)
print(f"{'incident':10s} {'TP':>4s} {'FP':>4s} {'FN(not_pred)':>13s} {'FN(unresolved)':>15s} {'FN total':>9s}")
total_tp = total_fp = total_fn = 0
for pid8, c in per_incident_counts.items():
    fn_total = c["fn_not_predicted"] + c["fn_unresolved"]
    print(f"{pid8:10s} {c['tp']:4d} {c['fp']:4d} {c['fn_not_predicted']:13d} {c['fn_unresolved']:15d} {fn_total:9d}")
    total_tp += c["tp"]; total_fp += c["fp"]; total_fn += fn_total
print(f"{'TOTAL':10s} {total_tp:4d} {total_fp:4d} {'':13s} {'':15s} {total_fn:9d}")
print(f"\nCross-check vs. module output: module says tp={node_id_result['raw']['tp']}, "
      f"fp={node_id_result['raw']['fp']}, fn={node_id_result['raw']['fn']}")
print(f"Manual recompute:                tp={total_tp}, fp={total_fp}, fn={total_fn}")
recall_check = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else None
print(f"Recomputed recall = {total_tp}/({total_tp}+{total_fn}) = {recall_check}  "
      f"(module reported: {node_id_result['raw']['recall']})")

# ==========================================================================
# ORDERING: pair counts per ordering_source, across the 3 incidents
# ==========================================================================
print("\n" + "=" * 90)
print("ORDERING: pair counts per ordering_source, across the sample")
print("=" * 90)
ordered_by_node = {r["event_id"]: r for r in all_phase6
                    if r["event_id"] in universe and r.get("ordering_position") is not None}

agg_pairs_per_source = defaultdict(int)
agg_overall_pairs = 0
for pid in sorted(SAMPLE_PASS_IDS):
    incident_nodes = [{"node_id": nid, "ordering_position": r["ordering_position"], "ordering_source": r["ordering_source"]}
                       for nid, r in ordered_by_node.items() if pass_id_by_node.get(nid) == pid]
    if not incident_nodes:
        continue
    result = compute_ordering_agreement_metrics(incident_nodes, event_time)
    agg_overall_pairs += result["overall"]["n_ground_truth_orderable_pairs"]
    for source, s in result["per_ordering_source"].items():
        agg_pairs_per_source[source] += s["n_ground_truth_orderable_pairs"]
    # also report which ordering_source VALUES are present among the ordered nodes themselves (not just pairs)
    sources_present = defaultdict(int)
    for n in incident_nodes:
        sources_present[n["ordering_source"]] += 1
    print(f"\nincident {pid[:8]}: {len(incident_nodes)} ordered nodes, ordering_source node-counts: {dict(sources_present)}")

print(f"\nTotal ground-truth-orderable pairs across sample (sum of per-incident 'overall'): {agg_overall_pairs}")
print("Pairs contributed per ordering_source (pair counted only when BOTH members share that source):")
for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
    print(f"  {source:30s}: {agg_pairs_per_source.get(source, 0)} pairs")

if agg_overall_pairs < 20:
    print(f"\nFLAG: total ground-truth-orderable pairs ({agg_overall_pairs}) is under ~20 -- not yet statistically meaningful.")
else:
    print(f"\nTotal pairs ({agg_overall_pairs}) exceeds the ~20 flag threshold, but per-source breakdown "
          f"must still be checked individually (see above) -- a large 'overall' total can still hide "
          f"near-zero coverage for specific ordering_source values.")

for source in ("burst_unordered", "technique_documented_precedence"):
    n = agg_pairs_per_source.get(source, 0)
    if n == 0:
        print(f"FLAG: '{source}' has ZERO ground-truth-orderable pairs anywhere in this sample -- "
              f"the 1.000 overall agreement figure includes NO test of this mechanism at all.")
