import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

labels_by_node = {}
pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            labels_by_node[r["event_id"]] = r["is_synthetic_pass_event"]
            if r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_meta[r["node_id"]] = r

ARTIFACT_PASS_ID = "c6e353d0-25cc-4aa4-b78d-fc4908958b9b"

SSM_LIKE = {"GetCommandInvocation", "RegisterManagedInstance", "UpdateInstanceInformation",
            "DescribeInstanceInformation", "SendCommand", "StartSession"}

# 1. DescribeInstanceInformation: label split, overall and restricted to the artifact pass window
die_total = die_pos = 0
die_artifact = 0
for nid, lab in labels_by_node.items():
    meta = event_meta.get(nid)
    if meta is None or meta["event_name"] != "DescribeInstanceInformation":
        continue
    die_total += 1
    if lab:
        die_pos += 1

print(f"DescribeInstanceInformation across ALL labeled events: n={die_total}, positive={die_pos} "
      f"({100*die_pos/die_total:.2f}%)")

# how many DescribeInstanceInformation events fall inside the artifact pass's event set specifically
artifact_events = {nid for nid, pid in pass_id_by_event.items() if pid == ARTIFACT_PASS_ID}
print(f"Artifact pass ({ARTIFACT_PASS_ID[:8]}) labeled event count: {len(artifact_events)}")

# 2. For each SSM-like event name, positive/negative split, and which pass_ids (if any) they're positive in
for ename in sorted(SSM_LIKE):
    rows = [(nid, lab, pass_id_by_event.get(nid)) for nid, lab in labels_by_node.items()
            if event_meta.get(nid, {}).get("event_name") == ename]
    n = len(rows)
    n_pos = sum(1 for _, lab, _ in rows if lab)
    pos_pct = f"{100*n_pos/n:.2f}%" if n > 0 else "n/a"
    pos_passes = sorted({pid[:8] for _, lab, pid in rows if lab and pid})
    print(f"\n{ename}: n={n}  positive={n_pos} ({pos_pct})  "
          f"positive in incidents: {pos_passes}")

print(f"\nis 794cee0d among the positive-incident lists above? (checking membership)")
