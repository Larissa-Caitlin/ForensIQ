#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 1b -- Infrastructure Tagging (implementation only).

HARD CONSTRAINT: never opens ground_truth.jsonl or campaign-manifest.jsonl.
Enforced via GroundTruthGuard() with an empty allowlist around the entire
main flow, same as Step 1.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import torch

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
OUT_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
EPISODE_PATH = OUT_DIR / "episode_assignment.json"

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


with GroundTruthGuard():  # empty allowlist -- both protected files hard-blocked
    print("Loading graph.pt and node index...")
    data = torch.load(GRAPH_DIR / "graph.pt", weights_only=False)
    with open(GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
        node_id_to_idx = json.load(f)
    idx_to_node_id = {v: k for k, v in node_id_to_idx.items()}

    # --- reproduce Step 1's actor-groups exactly, same code path, same
    # dedup, same deterministic sorted-key labeling, so grp<N> numbering
    # matches the existing episode_assignment.json exactly ---
    action_records = {}
    with open(NORM_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["node_id"] not in action_records:
                action_records[r["node_id"]] = r

    performed_by = {}
    seen_pairs = set()
    with open(NORM_DIR / "edges.jsonl", encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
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

    # --- DECISION 1: identify the top 2 actor-groups by event count ---
    sorted_groups = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    top2 = sorted_groups[:2]
    top2_labels = {group_key_to_label[k] for k, _ in top2}
    print("\nTop 2 actor-groups by event count (flagged as infrastructure):")
    for k, v in top2:
        print(f"  {group_key_to_label[k]}: principal={k[0]}  source_ip={k[1]}  "
              f"ua_category={k[2]}  count={len(v)}")
    print(f"  Flagged group labels: {sorted(top2_labels)}")

    # --- load existing episode_assignment.json, add episode_type, in place ---
    with open(EPISODE_PATH, encoding="utf-8") as f:
        episode_assignment = json.load(f)
    n_nodes = len(episode_assignment)
    print(f"\nLoaded existing episode_assignment.json: {n_nodes} nodes")

    # detect current format (plain string episode_id from Step 1, vs. an
    # already-tagged dict -- support re-running this script idempotently)
    sample_val = next(iter(episode_assignment.values()))
    already_tagged = isinstance(sample_val, dict)

    new_assignment = {}
    infra_episode_ids = set()
    actor_episode_ids = set()
    n_infra_nodes = 0
    for node_id, val in episode_assignment.items():
        episode_id = val["episode_id"] if already_tagged else val
        grp_label = episode_id.split("_ep")[0]
        episode_type = "infrastructure" if grp_label in top2_labels else "actor"
        new_assignment[node_id] = {"episode_id": episode_id, "episode_type": episode_type}
        if episode_type == "infrastructure":
            infra_episode_ids.add(episode_id)
            n_infra_nodes += 1
        else:
            actor_episode_ids.add(episode_id)

    with open(EPISODE_PATH, "w", encoding="utf-8") as f:
        json.dump(new_assignment, f, indent=0)

    n_total_episodes = len(infra_episode_ids) + len(actor_episode_ids)
    print(f"\nUpdated {EPISODE_PATH} in place with episode_type.")
    print(f"  Total episodes: {n_total_episodes}")
    print(f"  Episodes tagged infrastructure: {len(infra_episode_ids)} "
          f"({100*len(infra_episode_ids)/n_total_episodes:.2f}% of all episodes)")
    print(f"  Nodes tagged infrastructure: {n_infra_nodes} / {n_nodes} "
          f"({100*n_infra_nodes/n_nodes:.2f}%)")

    # --- TASK: re-check agreement rate excluding infrastructure episodes ---
    print("\n=== Re-scoped agreement-rate check (actor-type episodes only) ===")
    next_ei = data["api_action", "NEXT", "api_action"].edge_index
    next_deltas = data["api_action", "NEXT", "api_action"].edge_attr.squeeze(1)
    n_next_total = next_ei.shape[1]

    orig_agree = 0
    orig_disagree = 0
    rescoped_agree = 0
    rescoped_disagree = 0
    n_excluded = 0

    for i in range(n_next_total):
        src_idx, tgt_idx = next_ei[0, i].item(), next_ei[1, i].item()
        src_id = idx_to_node_id[src_idx]
        tgt_id = idx_to_node_id[tgt_idx]
        src_entry = new_assignment[src_id]
        tgt_entry = new_assignment[tgt_id]
        agree = src_entry["episode_id"] == tgt_entry["episode_id"]

        if agree:
            orig_agree += 1
        else:
            orig_disagree += 1

        is_infra = (src_entry["episode_type"] == "infrastructure"
                    or tgt_entry["episode_type"] == "infrastructure")
        if is_infra:
            n_excluded += 1
            continue

        if agree:
            rescoped_agree += 1
        else:
            rescoped_disagree += 1

    n_rescoped_total = rescoped_agree + rescoped_disagree
    orig_rate = orig_agree / n_next_total
    rescoped_rate = rescoped_agree / n_rescoped_total if n_rescoped_total else float("nan")

    print(f"  Original (Step 1) agreement rate, all {n_next_total} real NEXT edges: "
          f"{orig_agree}/{n_next_total} ({100*orig_rate:.2f}%)")
    print(f"  Real NEXT edges excluded (source and/or target in an infrastructure "
          f"episode): {n_excluded} / {n_next_total}")
    print(f"  Re-scoped agreement rate, actor-type episodes only: "
          f"{rescoped_agree}/{n_rescoped_total} "
          f"({100*rescoped_rate:.2f}% -- {'unchanged' if n_excluded == 0 else 'changed'})")
    print(f"  Re-scoped disagreement: {rescoped_disagree}/{n_rescoped_total} "
          f"({100*(1-rescoped_rate):.2f}%)" if n_rescoped_total else "  n/a")
