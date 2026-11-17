"""
Phase 10b, Part 2 data prep. Generalizes extract_incident_data.py to the
top-7 training incidents selected by combined diversity score (technique
count + ordering-mechanism diversity + resolution-path mix), reusing the
exact same real-data sourcing as the single-incident build:
  - phase6\\mitre_mapping_results_final.jsonl
  - phase2\\normalized\\nodes_api_action.jsonl +
    nodes_{iam_principal,session,ec2_instance,s3_bucket}.jsonl
  - phase2\\normalized\\edges.jsonl (NEXT excluded -- Phase 2/3
    raw-graph edge, not Phase 6 ordering; see Phase 10a docstring)
  - phase7\\forensiq_phase7\\_stage2_training_triage_decisions.jsonl

Writes one JSON file per incident (app/data/<short>.json) plus a lightweight
manifest.json (app/data/manifest.json) with the summary badges the list page
needs, so the list page never has to fetch/parse all 7 full incident files.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard
sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids
sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from fallback_trigger import AMBIGUOUS_EVENT_FAMILIES
sys.path.insert(0, str(FORENSIQ_ROOT / "phase10"))
from timeline_merge import build_unified_timeline, apply_timeline_positions
sys.path.insert(0, str(FORENSIQ_ROOT / "phase2"))
from normalize import build_global_ordering_index

DATA_DIR = Path(str(FORENSIQ_ROOT / "phase10/app/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Top 7 by combined score (technique_count + ordering_mechanism_diversity +
# has_both_resolution_paths), tiebreak by larger node count -- see
# PHASE10B_SELECTION_REPORT.md for the full ranked table.
SELECTED_SHORT_IDS = [
    "3abf44d8", "bd55e423", "3ffce392", "900a3c88",
    "02d11a1e", "534e3724", "883597a6",
]

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()

with open(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"), encoding="utf-8") as f:
    all_recs = [json.loads(l) for l in f]
# ALL flagged nodes (resolved AND unresolved) -- needed for the heatmap's
# no_match row / unresolved column, not just the resolved subset the graph
# view uses. resolved_ids stays scoped to technique_id-bearing nodes for
# api_action_nodes (the graph/report timeline), matching every prior script.
resolved = [r for r in all_recs if r["technique_id"] is not None]
resolved_ids = {r["event_id"] for r in resolved}
all_flagged_ids = {r["event_id"] for r in all_recs}

pass_id_by_node = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(str(FORENSIQ_ROOT / "phase2/normalized/ground_truth.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in all_flagged_ids and r["pass_id"] is not None and r["pass_id"] not in held_out_pass_ids:
                pass_id_by_node[r["event_id"]] = r["pass_id"]

by_incident = defaultdict(list)       # resolved-only, for api_action_nodes
by_incident_all = defaultdict(list)   # resolved + unresolved, for the heatmap
for r in all_recs:
    pid = pass_id_by_node.get(r["event_id"])
    if not pid:
        continue
    by_incident_all[pid].append(r)
    if r["technique_id"] is not None:
        by_incident[pid].append(r)

CUSTODY_STAGES = {}
with open(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/custody_ledger.jsonl"), encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        CUSTODY_STAGES[r["stage_index"]] = {
            "stage_index": r["stage_index"], "stage_name": r["stage_name"],
            "chain_hash": r["chain_hash"], "signature": r["signature"],
        }
# Training incidents' technique/resolution_path/ordering fields are produced
# by these three real Phase 6 stages (deterministic lookup, RAG fallback,
# ordering assignment) -- not fabricated, read from the real ledger above.
TRAINING_CUSTODY = [CUSTODY_STAGES[i] for i in (4, 5, 6)]

full_pids = {}
for short in SELECTED_SHORT_IDS:
    match = next((p for p in by_incident if p.startswith(short)), None)
    assert match, f"no training incident found for prefix {short}"
    full_pids[short] = match

event_time = {}
event_name = {}
raw_event_ref = {}
with open(str(FORENSIQ_ROOT / "phase2/normalized/nodes_api_action.jsonl"), encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in all_flagged_ids:
            event_time[r["node_id"]] = r["event_time_utc"]
            event_name[r["node_id"]] = r["event_name"]
            raw_event_ref[r["node_id"]] = r["raw_event_ref"]

# Phase 10g: real CloudTrail delivery-order signal, reused directly from the
# pipeline itself (assign_ordering_positions.py uses this exact function for
# its own delivery-order tie-breaking) rather than approximated by
# event_name -- see timeline_merge.py's module docstring for why.
global_order_index = build_global_ordering_index(Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final")))

triage_by_node = {}
with open(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_stage2_training_triage_decisions.jsonl"), encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        triage_by_node[r["node_id"]] = r

entity_files = {
    "iam_principal": ("nodes_iam_principal.jsonl", ["principal_type", "account_id", "name"]),
    "session": ("nodes_session.jsonl", ["session_type", "source_ip", "mfa_authenticated", "is_stolen_credential_session"]),
    "ec2_instance": ("nodes_ec2_instance.jsonl", ["region", "is_synthetic_target"]),
    "s3_bucket": ("nodes_s3_bucket.jsonl", ["region", "is_synthetic_target"]),
}
all_entity_records = {}  # node_type -> {node_id: record}
for node_type, (fname, fields) in entity_files.items():
    recs = {}
    with open(str(FORENSIQ_ROOT / f"phase2/normalized/{fname}"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            recs[r["node_id"]] = r
    all_entity_records[node_type] = (recs, fields)

ORDERING_SOURCES = ["timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"]
manifest_entries = []

for short in SELECTED_SHORT_IDS:
    pid = full_pids[short]
    resolved_recs = by_incident[pid]
    unresolved_recs = [r for r in by_incident_all[pid] if r["technique_id"] is None]

    # Phase 10f: unified timeline_position/placement covering BOTH resolved
    # and unresolved nodes, built on top of (not replacing) the real
    # ordering_position/ordering_source -- see timeline_merge.py.
    steps = build_unified_timeline(resolved_recs, unresolved_recs, event_time, event_name,
                                    global_order_index, raw_event_ref)
    merged_nodes = apply_timeline_positions(steps)

    incident_ids = {r["event_id"] for r in resolved_recs} | {r["event_id"] for r in unresolved_recs}

    api_nodes = []
    for r in merged_nodes:
        eid = r["event_id"]
        triage = triage_by_node.get(eid, {})
        api_nodes.append({
            "id": eid,
            "node_type": "api_action",
            "event_name": event_name.get(eid),
            "event_time_utc": event_time.get(eid),
            "technique_id": r["technique_id"],
            "technique_name": r["technique_name"],
            "tactic": r["tactic"],
            "technique_confidence": r["technique_confidence"],
            "resolution_path": r["resolution_path"],
            "node_classification_confidence": r["node_classification_confidence"],
            "ordering_position": r["ordering_position"],
            "ordering_source": r["ordering_source"],
            "timeline_position": r["timeline_position"],
            "timeline_ordering_source": r["timeline_ordering_source"],
            "placement": r["placement"],
            "rl_action_name": triage.get("action_name"),
        })
    api_nodes.sort(key=lambda n: (n["timeline_position"], n["placement"] != "pipeline"))
    assert len(api_nodes) == len(resolved_recs) + len(unresolved_recs), (
        f"{short}: node count mismatch after timeline merge -- "
        f"{len(api_nodes)} != {len(resolved_recs)}+{len(unresolved_recs)} (a node was dropped or duplicated)")

    context_edges = []
    connected_entity_ids = set()
    with open(str(FORENSIQ_ROOT / "phase2/normalized/edges.jsonl"), encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if e["edge_type"] == "NEXT":
                continue
            src, tgt = e["source"], e["target"]
            if src in incident_ids and tgt not in incident_ids:
                context_edges.append({"source": src, "target": tgt, "edge_type": e["edge_type"]})
                connected_entity_ids.add(tgt)
            elif tgt in incident_ids and src not in incident_ids:
                context_edges.append({"source": tgt, "target": src, "edge_type": e["edge_type"]})
                connected_entity_ids.add(src)
            elif src in incident_ids and tgt in incident_ids:
                context_edges.append({"source": src, "target": tgt, "edge_type": e["edge_type"]})
    seen = set()
    deduped_edges = []
    for e in context_edges:
        key = (e["source"], e["target"], e["edge_type"])
        if key not in seen:
            seen.add(key)
            deduped_edges.append(e)
    context_edges = deduped_edges

    entity_nodes = []
    found_entity_ids = set()
    for node_type, (recs, fields) in all_entity_records.items():
        for nid in connected_entity_ids:
            if nid in recs:
                r = recs[nid]
                entity_nodes.append({
                    "id": nid,
                    "node_type": node_type,
                    "label": nid.split("/")[-1] if "/" in nid else nid.split(":")[-1],
                    **{k: r.get(k) for k in fields},
                })
                found_entity_ids.add(nid)
    missing = connected_entity_ids - found_entity_ids
    assert not missing, f"{short}: entity ids referenced by edges but not found: {missing}"

    all_flagged_nodes = [
        {"id": r["event_id"], "technique_id": r["technique_id"], "resolution_path": r["resolution_path"]}
        for r in by_incident_all[pid]
    ]

    out_path = DATA_DIR / f"{short}.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({
            "pass_id": pid,
            "short_id": short,
            "dataset": "training",
            "training_set": True,
            "held_out": False,
            "api_action_nodes": api_nodes,
            "entity_nodes": entity_nodes,
            "context_edges": context_edges,
            "all_flagged_nodes": all_flagged_nodes,
            "custody": TRAINING_CUSTODY,
        }, f, indent=1)

    # ---- manifest summary (badges for the list page) ----
    # Phase 10f: api_nodes now includes unresolved nodes too (technique_id/
    # ordering_position=None). Every metric below that's specifically about
    # the REAL pipeline (techniques resolved, real ordering_source, real
    # ordering_position-based burst sizing) is scoped to resolved members
    # only, via `resolved_only`, so unresolved nodes' Nones don't corrupt
    # them -- new timeline-specific fields are added separately, not mixed in.
    resolved_only = [n for n in api_nodes if n["placement"] == "pipeline"]
    unresolved_only = [n for n in api_nodes if n["placement"] == "chronological"]
    techniques_present = sorted(set(n["technique_id"] for n in resolved_only))
    ordering_sources_present = sorted(
        {n["ordering_source"] for n in resolved_only}, key=ORDERING_SOURCES.index
    )
    n_det = sum(1 for n in resolved_only if n["resolution_path"] == "deterministic")
    n_rag = sum(1 for n in resolved_only if n["resolution_path"] == "rag_fallback")
    amb_count = sum(1 for n in api_nodes if n["event_name"] in AMBIGUOUS_EVENT_FAMILIES)

    manifest_entries.append({
        "short_id": short,
        "pass_id": pid,
        "dataset": "training",
        "held_out": False,
        "techniques": techniques_present,
        "ordering_sources": ordering_sources_present,
        "resolution_path_mix": {"deterministic": n_det, "rag_fallback": n_rag},
        "ambiguous_family_events": amb_count,
        "node_counts": {
            "api_action": len(resolved_only),
            "api_action_unresolved": len(unresolved_only),
            "api_action_total_timeline": len(api_nodes),
            "entity": len(entity_nodes),
            "total": len(api_nodes) + len(entity_nodes),
        },
        "edge_count": len(context_edges),
        "distinct_ordering_steps": len(set(n["ordering_position"] for n in resolved_only)),
        "distinct_timeline_steps": len(set(n["timeline_position"] for n in api_nodes)),
        "max_burst_cluster_size": max(
            [sum(1 for n in resolved_only if n["ordering_position"] == p and n["ordering_source"] == "burst_unordered")
             for p in set(n["ordering_position"] for n in resolved_only)] + [0]
        ),
    })
    print(f"{short}: resolved={len(resolved_only)} unresolved={len(unresolved_only)} "
          f"timeline_total={len(api_nodes)} entity={len(entity_nodes)} edges={len(context_edges)} "
          f"techs={techniques_present} sources={ordering_sources_present}")

with open(DATA_DIR / "_manifest_training.json", "w", encoding="utf-8") as f:
    json.dump(manifest_entries, f, indent=1)

print(f"\nwritten {len(SELECTED_SHORT_IDS)} incident files + _manifest_training.json to {DATA_DIR}")
print("run build_manifest.py next to merge with held-out entries into manifest.json")
