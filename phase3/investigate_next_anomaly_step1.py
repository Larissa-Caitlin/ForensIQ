"""
Step 1 of the NEXT-edge negative time_delta investigation. Read-only.
Touches ONLY graph.pt, node_id_index_api_action.json, and
nodes_api_action.jsonl (all non-ground-truth Phase 2/3 artifacts). Does NOT
open ground_truth.jsonl or campaign-manifest.jsonl -- that cross-reference
is done in a physically separate script (investigate_next_anomaly_step2.py)
per the task's explicit isolation requirement.

Writes the 159 negative-delta edges' details (node_ids, event times,
regions, deltas) to _next_negative_edges.json for step 2 to consume.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import torch
from torch_geometric.data import HeteroData

GRAPH_DIR = str(FORENSIQ_ROOT / "phase3/graph")
NORM_DIR = str(FORENSIQ_ROOT / "phase2/normalized")
OUT_PATH = str(FORENSIQ_ROOT / "phase3/_next_negative_edges.json")

data = torch.load(GRAPH_DIR + r"\graph.pt", weights_only=False)

with open(GRAPH_DIR + r"\node_id_index_api_action.json", encoding="utf-8") as f:
    node_id_to_idx = json.load(f)
idx_to_node_id = {v: k for k, v in node_id_to_idx.items()}

action_records = {}
with open(NORM_DIR + r"\nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        action_records[r["node_id"]] = r

ei = data["api_action", "NEXT", "api_action"].edge_index
deltas = data["api_action", "NEXT", "api_action"].edge_attr.squeeze(1)

negative_mask = deltas < 0
neg_indices = negative_mask.nonzero(as_tuple=True)[0].tolist()
print(f"Total NEXT edges: {ei.shape[1]}, negative: {len(neg_indices)}")

rows = []
for i in neg_indices:
    src_idx, tgt_idx = ei[0, i].item(), ei[1, i].item()
    src_id = idx_to_node_id[src_idx]
    tgt_id = idx_to_node_id[tgt_idx]
    src_rec = action_records[src_id]
    tgt_rec = action_records[tgt_id]
    rows.append({
        "source_node_id": src_id,
        "target_node_id": tgt_id,
        "source_event_time_utc": src_rec["event_time_utc"],
        "target_event_time_utc": tgt_rec["event_time_utc"],
        "source_aws_region": src_rec["aws_region"],
        "target_aws_region": tgt_rec["aws_region"],
        "source_event_name": src_rec["event_name"],
        "target_event_name": tgt_rec["event_name"],
        "time_delta_seconds": deltas[i].item(),
    })

with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(rows, f, indent=2)

print(f"Wrote {len(rows)} negative-delta edge records to {OUT_PATH}")

# distribution / time-of-day clustering -- no ground truth needed for this
from collections import Counter
from datetime import datetime

hours = Counter()
for r in rows:
    dt = datetime.strptime(r["source_event_time_utc"], "%Y-%m-%dT%H:%M:%SZ")
    hours[dt.hour] += 1
print("\nSource event hour-of-day distribution (UTC):")
for h in sorted(hours):
    print(f"  {h:02d}:00  {hours[h]}")

cross_region = sum(1 for r in rows if r["source_aws_region"] != r["target_aws_region"])
print(f"\nCross-region pairs among the 159: {cross_region} / {len(rows)}")

deltas_list = sorted(r["time_delta_seconds"] for r in rows)
print(f"\nFull sorted delta distribution (seconds): min={deltas_list[0]}, "
      f"p10={deltas_list[len(deltas_list)//10]}, median={deltas_list[len(deltas_list)//2]}, "
      f"p90={deltas_list[9*len(deltas_list)//10]}, max={deltas_list[-1]}")
print(deltas_list)
