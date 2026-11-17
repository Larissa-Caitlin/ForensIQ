"""
Phase 10c data prep: real held-out incident JSON, same schema as the training
extraction (extract_multi_incident_data.py), sourced from Phase 8's actual
Step 3b headline run -- not re-run, not re-evaluated, just read:
  - phase8\\_heldout_hgnn_results.jsonl (235 real flagged
    held-out nodes, technique_id/resolution_path/ordering_position/
    ordering_source already computed by the real held-out evaluation --
    ordering_position for held-out nodes was a genuine output of that run,
    not derived here)
  - phase2\\normalized\\ground_truth.jsonl (event_id -> pass_id,
    restricted to the 5 held-out pass_ids -- the same sanctioned
    GroundTruthGuard exception heldout_composition_check.py already used)
  - phase2\\normalized\\edges.jsonl / nodes_api_action.jsonl /
    entity node files
  - phase7\\forensiq_phase7\\custody_ledger.jsonl (real seal
    covering the held-out evaluation: stage 12, phase8_heldout_evaluation)

No RL triage replication exists for held-out (Phase 7's triage replication
was training-only, see build_training_triage_decisions.py) -- rl_action_name
is written as null for held-out nodes rather than fabricated.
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
sys.path.insert(0, str(FORENSIQ_ROOT / "phase10"))
from timeline_merge import build_unified_timeline, apply_timeline_positions
sys.path.insert(0, str(FORENSIQ_ROOT / "phase2"))
from normalize import build_global_ordering_index

DATA_DIR = Path(str(FORENSIQ_ROOT / "phase10/app/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
SHORT_IDS = sorted({p[:8] for p in held_out_pass_ids})  # c03bae7d, 8bc379a5, 794cee0d, 4b50e67a, b3797aa3

with open(str(FORENSIQ_ROOT / "phase8/_heldout_hgnn_results.jsonl"), encoding="utf-8") as f:
    all_recs = [json.loads(l) for l in f]
resolved = [r for r in all_recs if r["technique_id"] is not None]
resolved_ids = {r["event_id"] for r in resolved}
all_flagged_ids = {r["event_id"] for r in all_recs}

pass_id_by_node = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(str(FORENSIQ_ROOT / "phase2/normalized/ground_truth.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in all_flagged_ids and r["pass_id"] in held_out_pass_ids:
                pass_id_by_node[r["event_id"]] = r["pass_id"]

by_incident = defaultdict(list)
by_incident_all = defaultdict(list)
for r in all_recs:
    pid = pass_id_by_node.get(r["event_id"])
    if not pid:
        continue
    by_incident_all[pid].append(r)
    if r["technique_id"] is not None:
        by_incident[pid].append(r)

full_pids = {}
for short in SHORT_IDS:
    match = next((p for p in held_out_pass_ids if p.startswith(short)), None)
    assert match, f"no held-out incident found for prefix {short}"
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

global_order_index = build_global_ordering_index(Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final")))

entity_files = {
    "iam_principal": ("nodes_iam_principal.jsonl", ["principal_type", "account_id", "name"]),
    "session": ("nodes_session.jsonl", ["session_type", "source_ip", "mfa_authenticated", "is_stolen_credential_session"]),
    "ec2_instance": ("nodes_ec2_instance.jsonl", ["region", "is_synthetic_target"]),
    "s3_bucket": ("nodes_s3_bucket.jsonl", ["region", "is_synthetic_target"]),
}
all_entity_records = {}
for node_type, (fname, fields) in entity_files.items():
    recs = {}
    with open(str(FORENSIQ_ROOT / f"phase2/normalized/{fname}"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            recs[r["node_id"]] = r
    all_entity_records[node_type] = (recs, fields)

with open(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/custody_ledger.jsonl"), encoding="utf-8") as f:
    CUSTODY_STAGES = {json.loads(l)["stage_index"]: json.loads(l) for l in open(
        str(FORENSIQ_ROOT / "phase7/forensiq_phase7/custody_ledger.jsonl"), encoding="utf-8")}
HELDOUT_CUSTODY = [{
    "stage_index": CUSTODY_STAGES[12]["stage_index"], "stage_name": CUSTODY_STAGES[12]["stage_name"],
    "chain_hash": CUSTODY_STAGES[12]["chain_hash"], "signature": CUSTODY_STAGES[12]["signature"],
}]

ORDERING_SOURCES = ["timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"]
manifest_entries = []

for short in SHORT_IDS:
    pid = full_pids[short]
    resolved_recs = by_incident[pid]
    unresolved_recs = [r for r in by_incident_all[pid] if r["technique_id"] is None]

    steps = build_unified_timeline(resolved_recs, unresolved_recs, event_time, event_name,
                                    global_order_index, raw_event_ref)
    merged_nodes = apply_timeline_positions(steps)

    incident_ids = {r["event_id"] for r in resolved_recs} | {r["event_id"] for r in unresolved_recs}

    api_nodes = []
    for r in merged_nodes:
        eid = r["event_id"]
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
            "rl_action_name": None,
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
            "dataset": "held_out",
            "training_set": False,
            "held_out": True,
            "api_action_nodes": api_nodes,
            "entity_nodes": entity_nodes,
            "context_edges": context_edges,
            "all_flagged_nodes": all_flagged_nodes,
            "custody": HELDOUT_CUSTODY,
        }, f, indent=1)

    resolved_only = [n for n in api_nodes if n["placement"] == "pipeline"]
    unresolved_only = [n for n in api_nodes if n["placement"] == "chronological"]
    techniques_present = sorted(set(n["technique_id"] for n in resolved_only))
    ordering_sources_present = sorted(
        {n["ordering_source"] for n in resolved_only if n["ordering_source"]}, key=lambda s: ORDERING_SOURCES.index(s)
    )
    n_det = sum(1 for n in resolved_only if n["resolution_path"] == "deterministic")
    n_rag = sum(1 for n in resolved_only if n["resolution_path"] == "rag_fallback")

    manifest_entries.append({
        "short_id": short,
        "pass_id": pid,
        "dataset": "held_out",
        "held_out": True,
        "techniques": techniques_present,
        "ordering_sources": ordering_sources_present,
        "resolution_path_mix": {"deterministic": n_det, "rag_fallback": n_rag},
        "ambiguous_family_events": None,
        "node_counts": {
            "api_action": len(resolved_only),
            "api_action_unresolved": len(unresolved_only),
            "api_action_total_timeline": len(api_nodes),
            "entity": len(entity_nodes),
            "total": len(api_nodes) + len(entity_nodes),
        },
        "edge_count": len(context_edges),
        "distinct_ordering_steps": len(set(n["ordering_position"] for n in resolved_only)) if resolved_only else 0,
        "distinct_timeline_steps": len(set(n["timeline_position"] for n in api_nodes)) if api_nodes else 0,
        "max_burst_cluster_size": max(
            [sum(1 for n in resolved_only if n["ordering_position"] == p and n["ordering_source"] == "burst_unordered")
             for p in set(n["ordering_position"] for n in resolved_only)] + [0]
        ) if resolved_only else 0,
        "unresolved_count": len(unresolved_only),
        "total_flagged": len(by_incident_all[pid]),
    })
    print(f"{short}: pid={pid} resolved={len(resolved_only)} unresolved={len(unresolved_only)} "
          f"timeline_total={len(api_nodes)} total_flagged={len(by_incident_all[pid])} "
          f"entity={len(entity_nodes)} edges={len(context_edges)} techs={techniques_present}")

with open(DATA_DIR / "_manifest_heldout.json", "w", encoding="utf-8") as f:
    json.dump(manifest_entries, f, indent=1)

print(f"\nwritten {len(SHORT_IDS)} held-out incident files + _manifest_heldout.json to {DATA_DIR}")
