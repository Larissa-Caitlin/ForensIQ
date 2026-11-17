#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 1 follow-up part 2 - candidate incident discovery.

Finds, among mitre_mapping_results_final.jsonl's 375 ordered (training-only
-- held-out nodes were excluded upstream at Phase 5's flagging stage, so
this file structurally cannot contain held-out data) nodes:
  (a) incidents with >=2 DISTINCT burst_unordered groups (different
      event_time_utc) -- the only configuration that can produce a
      scoreable cross-burst pair, per ordering_agreement_metrics.py's own
      pairing rule (same ordering_source AND different true time).
  (b) which incident(s) contain the 3 known technique_documented_precedence
      nodes.
Read-only, no new predictions.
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

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE6_FINAL_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"))

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()

with open(PHASE6_FINAL_PATH, encoding="utf-8") as f:
    all_phase6 = [json.loads(line) for line in f]
ordered = [r for r in all_phase6 if r.get("ordering_position") is not None]
print(f"Total ordered nodes in mitre_mapping_results_final.jsonl: {len(ordered)}")
assert not (set(r["event_id"] for r in ordered) & held_out_node_ids), \
    "held-out node found among ordered nodes -- should be structurally impossible"
print("Confirmed: 0 held-out node_ids among ordered nodes (structurally guaranteed, reconfirmed).\n")

event_time = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]

pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in {o["event_id"] for o in ordered} and r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]

assert not (set(pass_id_by_event.values()) & held_out_pass_ids)

# ==========================================================================
# (a) incidents with >=2 distinct burst_unordered groups (different true time)
# ==========================================================================
print("=" * 90)
print("(a) burst_unordered groups per incident")
print("=" * 90)
by_incident_burst_groups = defaultdict(lambda: defaultdict(list))  # pid -> event_time -> [node_ids]
for r in ordered:
    if r["ordering_source"] != "burst_unordered":
        continue
    nid = r["event_id"]
    pid = pass_id_by_event.get(nid)
    if pid is None:
        continue
    by_incident_burst_groups[pid][event_time[nid]].append(nid)

candidates_burst = []
for pid, groups_by_time in by_incident_burst_groups.items():
    n_distinct_groups = len(groups_by_time)
    total_burst_nodes = sum(len(v) for v in groups_by_time.values())
    if n_distinct_groups >= 2:
        candidates_burst.append((pid, n_distinct_groups, total_burst_nodes))
    print(f"  incident {pid[:8]}: {n_distinct_groups} distinct burst_unordered group(s), "
          f"{total_burst_nodes} burst_unordered node(s) total  "
          f"{'<-- CANDIDATE (>=2 groups -> scoreable cross-burst pairs possible)' if n_distinct_groups >= 2 else '(only 1 group -> all same true time -> 0 scoreable pairs)'}")

print(f"\nCandidates with >=2 distinct burst_unordered groups: {len(candidates_burst)}")
for pid, n_groups, n_nodes in sorted(candidates_burst, key=lambda x: -x[1]):
    print(f"  {pid}  groups={n_groups}  nodes={n_nodes}")

# ==========================================================================
# (b) technique_documented_precedence nodes -> which incident(s)
# ==========================================================================
print("\n" + "=" * 90)
print("(b) technique_documented_precedence nodes")
print("=" * 90)
tdp_nodes = [r for r in ordered if r["ordering_source"] == "technique_documented_precedence"]
print(f"Total technique_documented_precedence nodes in full population: {len(tdp_nodes)}")
tdp_incidents = set()
for r in tdp_nodes:
    pid = pass_id_by_event.get(r["event_id"])
    tdp_incidents.add(pid)
    print(f"  node={r['event_id']}  technique={r['technique_id']}  incident={pid}")

print(f"\nDistinct incident(s) containing a technique_documented_precedence case: {len(tdp_incidents)}")
for pid in tdp_incidents:
    print(f"  {pid}")
    if pid in held_out_pass_ids:
        print(f"    *** HELD-OUT -- cannot be used for training-sample validation ***")
