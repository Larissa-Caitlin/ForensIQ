"""
Phase 10, Task 2 data extraction. Pulls REAL pipeline output for the
selected training incident (3abf44d8-3ad8-4293-a645-ca8674dd3c70) from the
same canonical artifacts used throughout Phase 8:
  - phase6\\mitre_mapping_results_final.jsonl (technique_id,
    resolution_path, node_classification_confidence, technique_confidence,
    ordering_position, ordering_source -- the FINAL Phase 6 merged output)
  - phase2\\normalized\\nodes_api_action.jsonl (event_name,
    event_time_utc)
  - phase2\\normalized\\nodes_{iam_principal,session,
    ec2_instance,s3_bucket}.jsonl (surrounding entity attributes)
  - phase2\\normalized\\edges.jsonl (PERFORMED_BY/TARGETS/
    ISSUED_IN/CREATES structural edges)
  - phase7\\forensiq_phase7\\_stage2_training_triage_decisions.jsonl
    (Phase 4 RL triage action_name, replicated in Phase 7)
No synthetic data -- every field written to the output JSON traces back to
one of these real, already-validated artifacts.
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

TARGET_PID = "3abf44d8-3ad8-4293-a645-ca8674dd3c70"
OUT_PATH = Path(str(FORENSIQ_ROOT / "phase10/incident_data.json"))

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
assert TARGET_PID not in held_out_pass_ids

with open(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"), encoding="utf-8") as f:
    all_recs = [json.loads(l) for l in f]
resolved = [r for r in all_recs if r["technique_id"] is not None]
resolved_ids = {r["event_id"] for r in resolved}

pass_id_by_node = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(str(FORENSIQ_ROOT / "phase2/normalized/ground_truth.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in resolved_ids and r["pass_id"] == TARGET_PID:
                pass_id_by_node[r["event_id"]] = r["pass_id"]

incident_recs = [r for r in resolved if r["event_id"] in pass_id_by_node]
incident_ids = {r["event_id"] for r in incident_recs}
assert len(incident_recs) == 63, f"expected 63 resolved nodes, got {len(incident_recs)}"

event_time = {}
event_name = {}
with open(str(FORENSIQ_ROOT / "phase2/normalized/nodes_api_action.jsonl"), encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in incident_ids:
            event_time[r["node_id"]] = r["event_time_utc"]
            event_name[r["node_id"]] = r["event_name"]

triage_by_node = {}
with open(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_stage2_training_triage_decisions.jsonl"), encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in incident_ids:
            triage_by_node[r["node_id"]] = r

# ---- api_action nodes ----
api_nodes = []
for r in incident_recs:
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
        "rl_action_name": triage.get("action_name"),
    })

# ---- structural edges touching this incident's api_action nodes ----
context_edges = []
connected_entity_ids = set()
with open(str(FORENSIQ_ROOT / "phase2/normalized/edges.jsonl"), encoding="utf-8") as f:
    for line in f:
        e = json.loads(line)
        if e["edge_type"] == "NEXT":
            continue  # Phase 2/3 raw-graph structural edge, not Phase 6 ordering -- excluded, see docstring
        src, tgt = e["source"], e["target"]
        if src in incident_ids and tgt not in incident_ids:
            context_edges.append({"source": src, "target": tgt, "edge_type": e["edge_type"]})
            connected_entity_ids.add(tgt)
        elif tgt in incident_ids and src not in incident_ids:
            context_edges.append({"source": tgt, "target": src, "edge_type": e["edge_type"]})
            connected_entity_ids.add(src)
        elif src in incident_ids and tgt in incident_ids:
            context_edges.append({"source": src, "target": tgt, "edge_type": e["edge_type"]})

# dedupe context edges (edges.jsonl has literal duplicate rows, confirmed during Phase 2/3 build)
seen = set()
deduped_edges = []
for e in context_edges:
    key = (e["source"], e["target"], e["edge_type"])
    if key not in seen:
        seen.add(key)
        deduped_edges.append(e)
context_edges = deduped_edges

# ---- surrounding entity nodes ----
entity_files = {
    "iam_principal": ("nodes_iam_principal.jsonl", ["principal_type", "account_id", "name"]),
    "session": ("nodes_session.jsonl", ["session_type", "source_ip", "mfa_authenticated", "is_stolen_credential_session"]),
    "ec2_instance": ("nodes_ec2_instance.jsonl", ["region", "is_synthetic_target"]),
    "s3_bucket": ("nodes_s3_bucket.jsonl", ["region", "is_synthetic_target"]),
}
entity_nodes = []
found_entity_ids = set()
for node_type, (fname, fields) in entity_files.items():
    with open(str(FORENSIQ_ROOT / f"phase2/normalized/{fname}"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["node_id"] in connected_entity_ids:
                entity_nodes.append({
                    "id": r["node_id"],
                    "node_type": node_type,
                    "label": r["node_id"].split("/")[-1] if "/" in r["node_id"] else r["node_id"].split(":")[-1],
                    **{k: r.get(k) for k in fields},
                })
                found_entity_ids.add(r["node_id"])

missing = connected_entity_ids - found_entity_ids
assert not missing, f"entity ids referenced by edges but not found in any node file: {missing}"

output = {
    "pass_id": TARGET_PID,
    "training_set": True,
    "held_out": False,
    "api_action_nodes": api_nodes,
    "entity_nodes": entity_nodes,
    "context_edges": context_edges,
}
with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(output, f, indent=1)

print(f"api_action_nodes: {len(api_nodes)}")
print(f"entity_nodes: {len(entity_nodes)} by type: "
      f"{ {t: sum(1 for e in entity_nodes if e['node_type']==t) for t in entity_files} }")
print(f"context_edges: {len(context_edges)} by type: "
      f"{ {et: sum(1 for e in context_edges if e['edge_type']==et) for et in set(e['edge_type'] for e in context_edges)} }")
print(f"distinct ordering_position steps: {len(set(n['ordering_position'] for n in api_nodes))}")
print(f"written to {OUT_PATH}")
