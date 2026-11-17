#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 3b - evaluate the corrected held-out HGNN and
rule-based results via node_identification_metrics.py and
ordering_agreement_metrics.py. Reports aggregate AND per-incident
breakdowns for every technique, per instruction.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from collections import defaultdict

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from node_identification_metrics import compute_node_identification_metrics
from ordering_agreement_metrics import compute_ordering_agreement_metrics

with open(str(FORENSIQ_ROOT / "phase8/_heldout_true_label.json"), encoding="utf-8") as f:
    gt = json.load(f)
true_label_by_node = gt["true_label_by_node"]
pass_id_by_node = gt["pass_id_by_node"]
held_out_node_ids = set(gt["held_out_node_ids"])

with open(str(FORENSIQ_ROOT / "phase2/normalized/nodes_api_action.jsonl"), encoding="utf-8") as f:
    event_time = {}
    for line in f:
        r = json.loads(line)
        if r["node_id"] in held_out_node_ids:
            event_time[r["node_id"]] = r["event_time_utc"]

TIER_BY_PASS = {}
with open(str(FORENSIQ_ROOT / "phase4/held_out_incidents.json"), encoding="utf-8") as f:
    ho = json.load(f)
for e in ho["held_out"]:
    TIER_BY_PASS[e["pass_id"]] = e["tier"]

RAG_TECHNIQUE_IDS = ("T1078.004", "T1580", "T1552.005", "T1136.003", "T1485")


def load_records(path):
    with open(path, encoding="utf-8") as f:
        return {json.loads(line)["event_id"]: json.loads(line) for line in f}


def evaluate_system(label, path):
    recs = load_records(path)
    predictions = [
        {"node_id": nid, "predicted_technique": r["technique_id"],
         "technique_confidence": r["technique_confidence"],
         "node_classification_confidence": r["node_classification_confidence"],
         "resolution_path": r["resolution_path"]}
        for nid, r in recs.items()
    ]
    result = compute_node_identification_metrics(held_out_node_ids, true_label_by_node, predictions)
    print(f"\n{'='*90}\n{label} -- NODE IDENTIFICATION, AGGREGATE (all 5 incidents)\n{'='*90}")
    print("--- RAW ---")
    print(json.dumps(result["raw"], indent=2, default=str))
    print("--- IDENTITY-FILTERED ---")
    print(json.dumps(result["identity_filtered"], indent=2, default=str))

    # per-incident, per-technique breakdown
    predicted_by_node = {p["node_id"]: p for p in predictions}
    print(f"\n{label} -- PER-INCIDENT, PER-TECHNIQUE TP/FP/FN")
    per_incident_tech = defaultdict(lambda: defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0}))
    for nid in held_out_node_ids:
        pid = pass_id_by_node.get(nid)
        if pid is None:
            continue
        true_tech = true_label_by_node.get(nid)
        pred = predicted_by_node.get(nid)
        pred_tech = pred["predicted_technique"] if pred else None
        rp = pred["resolution_path"] if pred else "not_flagged"
        asserted = pred_tech is not None and rp != "unresolved"
        if true_tech is not None:
            if asserted and pred_tech == true_tech:
                per_incident_tech[pid][true_tech]["tp"] += 1
            elif not asserted:
                per_incident_tech[pid][true_tech]["fn"] += 1
            else:
                per_incident_tech[pid][pred_tech]["fp"] += 1
        else:
            if asserted:
                per_incident_tech[pid][pred_tech]["fp"] += 1

    for pid in sorted(per_incident_tech, key=lambda p: TIER_BY_PASS.get(p, "")):
        print(f"\n  incident {pid[:8]} (tier={TIER_BY_PASS.get(pid,'?')}):")
        for tech in RAG_TECHNIQUE_IDS:
            c = per_incident_tech[pid].get(tech, {"tp": 0, "fp": 0, "fn": 0})
            if c["tp"] or c["fp"] or c["fn"]:
                print(f"    {tech:12s}: TP={c['tp']:3d} FP={c['fp']:3d} FN={c['fn']:3d}")

    # aggregate per technique (across all 5 incidents)
    print(f"\n{label} -- AGGREGATE PER-TECHNIQUE TP/FP/FN (sum across all 5 incidents)")
    agg_tech = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for pid, techs in per_incident_tech.items():
        for tech, c in techs.items():
            agg_tech[tech]["tp"] += c["tp"]
            agg_tech[tech]["fp"] += c["fp"]
            agg_tech[tech]["fn"] += c["fn"]
    for tech in RAG_TECHNIQUE_IDS:
        c = agg_tech.get(tech, {"tp": 0, "fp": 0, "fn": 0})
        prec = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else None
        rec = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else None
        print(f"    {tech:12s}: TP={c['tp']:3d} FP={c['fp']:3d} FN={c['fn']:3d}  "
              f"precision={prec}  recall={rec}")

    return result, recs


hgnn_result, hgnn_recs = evaluate_system("HGNN", str(FORENSIQ_ROOT / "phase8/_heldout_hgnn_results.jsonl"))
rb_result, rb_recs = evaluate_system("Rule-based", str(FORENSIQ_ROOT / "phase8/_heldout_rulebased_results.jsonl"))

# ==========================================================================
# ORDERING
# ==========================================================================
def evaluate_ordering(label, recs):
    ordered_by_node = {nid: r for nid, r in recs.items() if r.get("ordering_position") is not None}
    print(f"\n{'='*90}\n{label} -- ORDERING AGREEMENT\n{'='*90}")
    print(f"Ordered nodes: {len(ordered_by_node)}")
    agg_pairs_per_source = defaultdict(int)
    agg_overall = 0
    incidents_present = {pass_id_by_node.get(nid) for nid in ordered_by_node}
    incidents_present.discard(None)
    for pid in incidents_present:
        incident_nodes = [{"node_id": nid, "ordering_position": r["ordering_position"], "ordering_source": r["ordering_source"]}
                           for nid, r in ordered_by_node.items() if pass_id_by_node.get(nid) == pid]
        if len(incident_nodes) < 2:
            print(f"  incident {pid[:8]}: {len(incident_nodes)} ordered node(s) -- too few for any pair")
            continue
        result = compute_ordering_agreement_metrics(incident_nodes, event_time)
        agg_overall += result["overall"]["n_ground_truth_orderable_pairs"]
        for source, s in result["per_ordering_source"].items():
            agg_pairs_per_source[source] += s["n_ground_truth_orderable_pairs"]
        print(f"  incident {pid[:8]}: {len(incident_nodes)} ordered nodes, "
              f"overall={result['overall']}")
        for source, s in result["per_ordering_source"].items():
            if s["n_ground_truth_orderable_pairs"] > 0:
                print(f"      [{source}]: {s}")

    print(f"\n{label} TOTAL ground-truth-orderable pairs: {agg_overall}")
    for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
        print(f"    {source:32s}: {agg_pairs_per_source.get(source, 0)} pairs")
    return agg_overall, dict(agg_pairs_per_source)


hgnn_ordering = evaluate_ordering("HGNN", hgnn_recs)
rb_ordering = evaluate_ordering("Rule-based", rb_recs)

with open(str(FORENSIQ_ROOT / "phase8/_heldout_evaluation_summary.json"), "w", encoding="utf-8") as f:
    json.dump({
        "hgnn_node_id": hgnn_result, "rb_node_id": rb_result,
        "hgnn_ordering": {"total_pairs": hgnn_ordering[0], "per_source": hgnn_ordering[1]},
        "rb_ordering": {"total_pairs": rb_ordering[0], "per_source": rb_ordering[1]},
    }, f, indent=2, default=str)
print("\nWrote evaluation summary.")
