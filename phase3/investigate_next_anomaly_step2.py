"""
Step 2 of the NEXT-edge negative time_delta investigation. Read-only.

Physically separate from step 1 and from build_graph.py: this is the ONLY
script in this investigation that opens ground_truth.jsonl, and it opens
nothing else Phase-3-related (no graph.pt, no build script imports). This
keeps the ground-truth read isolated from the graph-construction code path,
per the task's explicit instruction.

Consumes _next_negative_edges.json (produced by step 1, which never touches
ground truth) and adds pass_id / is_synthetic_pass_event for each edge's
source and target.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json

NORM_DIR = str(FORENSIQ_ROOT / "phase2/normalized")
IN_PATH = str(FORENSIQ_ROOT / "phase3/_next_negative_edges.json")
OUT_PATH = str(FORENSIQ_ROOT / "phase3/_next_negative_edges_with_gt.json")

with open(IN_PATH, encoding="utf-8") as f:
    rows = json.load(f)

gt_by_event = {}
with open(NORM_DIR + r"\ground_truth.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        gt_by_event[r["event_id"]] = r

for row in rows:
    src_gt = gt_by_event.get(row["source_node_id"])
    tgt_gt = gt_by_event.get(row["target_node_id"])
    row["source_pass_id"] = src_gt["pass_id"] if src_gt else None
    row["target_pass_id"] = tgt_gt["pass_id"] if tgt_gt else None
    row["source_is_synthetic_pass_event"] = src_gt["is_synthetic_pass_event"] if src_gt else False
    row["target_is_synthetic_pass_event"] = tgt_gt["is_synthetic_pass_event"] if tgt_gt else False

with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(rows, f, indent=2)

either_formal = sum(1 for r in rows if r["source_is_synthetic_pass_event"] or r["target_is_synthetic_pass_event"])
both_formal = sum(1 for r in rows if r["source_is_synthetic_pass_event"] and r["target_is_synthetic_pass_event"])
print(f"Total negative-delta edges: {len(rows)}")
print(f"Edges with source and/or target inside a formal-pass window: {either_formal}")
print(f"Edges with BOTH source and target inside a formal-pass window: {both_formal}")

from collections import Counter
pass_id_counts = Counter()
for r in rows:
    for pid in (r["source_pass_id"], r["target_pass_id"]):
        if pid:
            pass_id_counts[pid] += 1
print(f"\nDistinct formal pass_ids touched: {len(pass_id_counts)}")
for pid, cnt in pass_id_counts.most_common():
    print(f"  {pid}: {cnt}")

print(f"\nWrote enriched records to {OUT_PATH}")
