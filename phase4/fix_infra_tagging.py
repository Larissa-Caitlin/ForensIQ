#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 7, Task 1 -- Correct infrastructure-tagging criterion.

Step 1b used "top-2-actor-groups-by-event-count" as a PROXY for infrastructure
identity. Step 6 found this missed grp37 (forensiq-dev/Terraform via a second
source IP), which is structurally identical to the two tagged groups (direct
IAM-user credentials, never generates a real CloudTrail sessionContext) but
ranked 5th by size, not top-2.

THE ACTUAL STRUCTURAL TEST (not a size proxy): an actor-group is
infrastructure-type if and only if NONE of its member events ever generate a
real CloudTrail sessionContext -- i.e. none of its events are the source of
an ISSUED_IN or CREATES edge in edges.jsonl. This is applied to ALL 253
actor-groups, not just grp37.

Updates phase4\\episode_assignment.json IN PLACE: episode_id is
left exactly as computed in Phase 4 Step 1 (unchanged); only episode_type is
recomputed. Purely a correction to a mislabeled property, not a
re-segmentation.

Ground truth is not touched anywhere in this script.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import re
from collections import defaultdict
from pathlib import Path

NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
EPISODE_PATH = PHASE4_DIR / "episode_assignment.json"

STRATUS_TAG_RE = re.compile(r"stratus-red-team_")
BARE_AWS_DOMAIN_RE = re.compile(r"^[a-z0-9.\-]+\.amazonaws\.com$")


def classify_user_agent(ua):
    if ua is None:
        return "__unknown__"
    if "Terraform/" in ua:
        return "terraform"
    if "aws-cli/" in ua:
        return "aws_cli"
    if "amazon-ssm-agent" in ua:
        return "ssm_agent"
    if STRATUS_TAG_RE.search(ua):
        return "stratus_direct"
    if BARE_AWS_DOMAIN_RE.match(ua):
        return "aws_internal"
    return "other_unclassified"


# --- reproduce Step 1's actor-groups exactly (same dedup, same deterministic
# sorted-key labeling), so grp<N> numbering matches episode_assignment.json ---
print("Rebuilding actor-groups (same method as Phase 4 Step 1)...")
action_records = {}
with open(NORM_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] not in action_records:
            action_records[r["node_id"]] = r

performed_by = {}
seen_pairs = set()
with open(NORM_DIR / "edges.jsonl", encoding="utf-8") as f:
    edges_raw = [json.loads(line) for line in f]
for e in edges_raw:
    if e["edge_type"] != "PERFORMED_BY":
        continue
    key = (e["source"], e["target"])
    if key in seen_pairs:
        continue
    seen_pairs.add(key)
    performed_by[e["source"]] = e["target"]


def actor_key(node_id, rec):
    principal = performed_by.get(node_id, "NO_PRINCIPAL")
    source_ip = rec.get("source_ip") or "NO_SOURCE_IP"
    ua_cat = classify_user_agent(rec.get("user_agent"))
    return (principal, source_ip, ua_cat)


groups = defaultdict(list)
for node_id, rec in action_records.items():
    groups[actor_key(node_id, rec)].append(node_id)

sorted_group_keys = sorted(groups.keys())
group_key_to_label = {gk: f"grp{i}" for i, gk in enumerate(sorted_group_keys)}
print(f"  {len(groups)} actor-groups rebuilt")

# --- THE ACTUAL STRUCTURAL TEST: does any event in this group have a real
# CloudTrail sessionContext (ISSUED_IN or CREATES edge as source)? ---
nodes_with_real_session = set()
for e in edges_raw:
    if e["edge_type"] in ("ISSUED_IN", "CREATES"):
        nodes_with_real_session.add(e["source"])
print(f"  {len(nodes_with_real_session)} nodes with a real CloudTrail sessionContext "
      f"(ISSUED_IN or CREATES edge source)")

new_infra_labels = set()
for gkey, node_ids in groups.items():
    has_real_session = any(nid in nodes_with_real_session for nid in node_ids)
    if not has_real_session:
        new_infra_labels.add(group_key_to_label[gkey])

print(f"\n  {len(new_infra_labels)} of {len(groups)} actor-groups qualify as infrastructure "
      f"under the actual structural test (never generate a real sessionContext).")

# --- load existing episode_assignment.json, compare old vs new per-node ---
with open(EPISODE_PATH, encoding="utf-8") as f:
    episode_assignment = json.load(f)
print(f"  Loaded {len(episode_assignment)} existing node assignments")

old_infra_groups = set()
for entry in episode_assignment.values():
    if entry["episode_type"] == "infrastructure":
        old_infra_groups.add(entry["episode_id"].split("_ep")[0])

flipped_to_infra = new_infra_labels - old_infra_groups
flipped_to_actor = old_infra_groups - new_infra_labels
print(f"\n  Groups flipping actor -> infrastructure: {sorted(flipped_to_infra)}")
print(f"  Groups flipping infrastructure -> actor: {sorted(flipped_to_actor)}")

new_assignment = {}
n_nodes_flipped_to_infra = 0
n_nodes_flipped_to_actor = 0
n_nodes_infra_new = 0
for node_id, entry in episode_assignment.items():
    grp_label = entry["episode_id"].split("_ep")[0]
    new_type = "infrastructure" if grp_label in new_infra_labels else "actor"
    if new_type != entry["episode_type"]:
        if new_type == "infrastructure":
            n_nodes_flipped_to_infra += 1
        else:
            n_nodes_flipped_to_actor += 1
    if new_type == "infrastructure":
        n_nodes_infra_new += 1
    new_assignment[node_id] = {"episode_id": entry["episode_id"], "episode_type": new_type}

with open(EPISODE_PATH, "w", encoding="utf-8") as f:
    json.dump(new_assignment, f, indent=0)

n_total = len(new_assignment)
print(f"\n=== Updated {EPISODE_PATH} in place ===")
print(f"  Nodes flipping actor -> infrastructure: {n_nodes_flipped_to_infra}")
print(f"  Nodes flipping infrastructure -> actor: {n_nodes_flipped_to_actor}")
print(f"  New overall infrastructure share: {n_nodes_infra_new}/{n_total} "
      f"({100*n_nodes_infra_new/n_total:.2f}%)  (previously 39.84%)")

n_episodes_infra_new = len(set(
    v["episode_id"] for v in new_assignment.values() if v["episode_type"] == "infrastructure"
))
n_episodes_total = len(set(v["episode_id"] for v in new_assignment.values()))
print(f"  New infrastructure-tagged episodes: {n_episodes_infra_new}/{n_episodes_total}")

with open(PHASE4_DIR / "_infra_tagging_correction_results.json", "w", encoding="utf-8") as f:
    json.dump({
        "n_actor_groups_total": len(groups),
        "n_infra_groups_new": len(new_infra_labels),
        "flipped_to_infrastructure": sorted(flipped_to_infra),
        "flipped_to_actor": sorted(flipped_to_actor),
        "n_nodes_flipped_to_infra": n_nodes_flipped_to_infra,
        "n_nodes_flipped_to_actor": n_nodes_flipped_to_actor,
        "new_infrastructure_node_share": n_nodes_infra_new / n_total,
        "old_infrastructure_node_share": 0.3984,
        "n_episodes_infra_new": n_episodes_infra_new,
        "n_episodes_total": n_episodes_total,
    }, f, indent=2, default=str)
print(f"\nCorrection summary written to _infra_tagging_correction_results.json")
