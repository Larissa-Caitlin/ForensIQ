#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 1 -- Episode Threshold Validation & InferredEpisode
Construction.

HARD CONSTRAINT: this script never opens ground_truth.jsonl or
campaign-manifest.jsonl. Enforced via ground_truth_guard.GroundTruthGuard()
with an EMPTY allowlist, wrapping the entire main flow below -- not just
documented, actually blocking both files if anything ever tries.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import math
import sys
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path

import torch

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
OUT_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
OUT_DIR.mkdir(parents=True, exist_ok=True)


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def pct(sorted_vals, p):
    if not sorted_vals:
        return None
    idx = min(int(len(sorted_vals) * p / 100), len(sorted_vals) - 1)
    return sorted_vals[idx]


# same closed taxonomy / classifier as Phase 3's build_graph.py, duplicated
# here (small, self-contained) rather than importing that monolithic script
import re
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


results = {}

with GroundTruthGuard():  # empty allowlist -- both protected files hard-blocked
    print("Loading graph.pt...")
    data = torch.load(GRAPH_DIR / "graph.pt", weights_only=False)

    with open(GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
        node_id_to_idx = json.load(f)
    idx_to_node_id = {v: k for k, v in node_id_to_idx.items()}
    print(f"  {len(node_id_to_idx)} api_action nodes indexed")

    # ----------------------------------------------------------------
    # TASK 1: threshold validation from graph.pt's real NEXT edges
    # ----------------------------------------------------------------
    print("\n=== TASK 1: threshold validation ===")
    next_ei = data["api_action", "NEXT", "api_action"].edge_index
    next_deltas = data["api_action", "NEXT", "api_action"].edge_attr.squeeze(1)
    abs_deltas = next_deltas.abs().tolist()
    abs_sorted = sorted(abs_deltas)
    n_next = len(abs_sorted)
    print(f"  Real NEXT edges: {n_next}")

    percentiles = {p: pct(abs_sorted, p) for p in (5, 25, 50, 75, 90, 95, 99)}
    print(f"  min={abs_sorted[0]:.1f}  max={abs_sorted[-1]:.1f}")
    for p, v in percentiles.items():
        print(f"  p{p}: {v:.1f}s")

    split_fractions = {}
    for thresh in (25, 30, 45, 60):
        n_split = sum(1 for d in abs_deltas if d > thresh)
        split_fractions[thresh] = n_split / n_next
        print(f"  threshold {thresh}s: {n_split}/{n_next} edges would split "
              f"({100*n_split/n_next:.2f}%)")

    results["task1"] = {
        "n_next_edges": n_next,
        "min": abs_sorted[0],
        "max": abs_sorted[-1],
        "percentiles": percentiles,
        "split_fractions": {str(k): v for k, v in split_fractions.items()},
        "full_sorted_abs_deltas": abs_sorted,
    }

    # ----------------------------------------------------------------
    # TASK 2: actor-grouping validation
    # ----------------------------------------------------------------
    print("\n=== TASK 2: actor-grouping validation ===")

    action_records = {}
    with open(NORM_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["node_id"] not in action_records:  # dedup, matches graph.pt/build_graph.py
                action_records[r["node_id"]] = r
    print(f"  api_action records (deduped): {len(action_records)}")
    assert len(action_records) == len(node_id_to_idx), (
        f"Deduped record count {len(action_records)} != node index count "
        f"{len(node_id_to_idx)} -- must match graph.pt's actual node set."
    )

    performed_by = {}  # action node_id -> principal_arn
    seen_pairs = set()
    raw_pb_count = 0
    with open(NORM_DIR / "edges.jsonl", encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if e["edge_type"] != "PERFORMED_BY":
                continue
            raw_pb_count += 1
            key = (e["source"], e["target"])
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            performed_by[e["source"]] = e["target"]
    print(f"  PERFORMED_BY edges: {raw_pb_count} raw -> {len(seen_pairs)} deduped")

    def actor_key(node_id, rec):
        principal = performed_by.get(node_id, "NO_PRINCIPAL")
        source_ip = rec.get("source_ip") or "NO_SOURCE_IP"
        ua_cat = classify_user_agent(rec.get("user_agent"))
        return (principal, source_ip, ua_cat)

    groups = defaultdict(list)  # actor_key -> [node_id, ...]
    for node_id, rec in action_records.items():
        groups[actor_key(node_id, rec)].append(node_id)

    group_sizes = sorted((len(v) for v in groups.values()), reverse=True)
    n_groups = len(groups)
    n_total = len(action_records)
    print(f"  distinct actor-groups: {n_groups}")
    print(f"  group size: min={group_sizes[-1]} max={group_sizes[0]} "
          f"median={group_sizes[len(group_sizes)//2]}")

    size_percentiles = {p: pct(sorted(group_sizes), p) for p in (5, 25, 50, 75, 90, 95, 99)}
    for p, v in size_percentiles.items():
        print(f"  p{p} group size: {v}")

    top_group_share = group_sizes[0] / n_total
    top5_share = sum(group_sizes[:5]) / n_total
    print(f"  largest group: {group_sizes[0]} events ({100*top_group_share:.1f}% of all {n_total})")
    print(f"  top 5 groups combined: {sum(group_sizes[:5])} events ({100*top5_share:.1f}%)")

    degenerate_flag = top_group_share > 0.10  # >10% of all events in one group
    if degenerate_flag:
        print(f"  DEGENERATE GROUP FLAGGED: largest group holds {100*top_group_share:.1f}% of all events")

    # identify which actor_key the top groups correspond to, for the report
    sorted_groups = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    top_groups_detail = [
        {"principal": k[0], "source_ip": k[1], "user_agent_category": k[2], "count": len(v)}
        for k, v in sorted_groups[:10]
    ]

    results["task2"] = {
        "n_groups": n_groups,
        "n_total_actions": n_total,
        "group_size_min": group_sizes[-1],
        "group_size_max": group_sizes[0],
        "group_size_median": group_sizes[len(group_sizes) // 2],
        "group_size_percentiles": size_percentiles,
        "top_group_share": top_group_share,
        "top5_group_share": top5_share,
        "degenerate_flag": degenerate_flag,
        "top_groups_detail": top_groups_detail,
    }

    # ----------------------------------------------------------------
    # TASK 3: InferredEpisode construction
    # ----------------------------------------------------------------
    print("\n=== TASK 3: InferredEpisode construction ===")

    # Threshold: NOT a percentile formula. Inspecting the full sorted abs-delta
    # distribution (see PHASE4_EPISODE_VALIDATION.md) shows a genuine empty gap
    # in the real data from 41.0s to 119.0s (92.3rd-92.4th percentile) -- no
    # NEXT edge has an abs(time_delta) in that range at all. Everything below
    # 41s is a smooth continuum (ordinary within-burst activity); everything
    # from 119s up is dominated by discrete SSM/service polling-interval
    # clusters (119-181s, 300s exactly = 5-minute SSM heartbeat, up to 600s),
    # not genuine gaps between bursts. 60.0s sits cleanly inside that empty
    # gap, well clear of both the top of the continuum and the bottom of the
    # polling-interval cluster -- any value in (41, 119) produces the
    # identical split count (86/1128), so this is not a sensitive pick.
    VALIDATED_THRESHOLD_SECONDS = 60.0
    print(f"  Using validated threshold: {VALIDATED_THRESHOLD_SECONDS}s "
          f"(chosen inside the observed empty gap 41.0s-119.0s, not a percentile formula)")
    results["task1"]["validated_threshold_seconds"] = VALIDATED_THRESHOLD_SECONDS

    sorted_group_keys = sorted(groups.keys())
    group_key_to_label = {gk: f"grp{i}" for i, gk in enumerate(sorted_group_keys)}

    episode_assignment = {}
    for gkey, node_ids in groups.items():
        sorted_ids = sorted(node_ids, key=lambda nid: parse_ts(action_records[nid]["event_time_utc"]))
        episode_idx = 0
        prev_time = None
        group_label = group_key_to_label[gkey]
        for nid in sorted_ids:
            t = parse_ts(action_records[nid]["event_time_utc"])
            if prev_time is not None:
                gap = (t - prev_time).total_seconds()
                if gap > VALIDATED_THRESHOLD_SECONDS:
                    episode_idx += 1
            episode_assignment[nid] = f"{group_label}_ep{episode_idx}"
            prev_time = t

    assert len(episode_assignment) == n_total, (
        f"episode_assignment has {len(episode_assignment)} entries, expected {n_total}"
    )
    n_episodes = len(set(episode_assignment.values()))
    print(f"  Assigned episode_id to all {len(episode_assignment)} nodes")
    print(f"  Total distinct episodes: {n_episodes}")

    with open(OUT_DIR / "episode_assignment.json", "w", encoding="utf-8") as f:
        json.dump(episode_assignment, f, indent=0)
    print(f"  Wrote {OUT_DIR / 'episode_assignment.json'}")

    # --- sanity check: real NEXT edges vs inferred episode boundaries ---
    agree = 0
    disagree = 0
    disagreement_examples = []
    for i in range(next_ei.shape[1]):
        src_idx, tgt_idx = next_ei[0, i].item(), next_ei[1, i].item()
        src_id = idx_to_node_id[src_idx]
        tgt_id = idx_to_node_id[tgt_idx]
        src_ep = episode_assignment[src_id]
        tgt_ep = episode_assignment[tgt_id]
        if src_ep == tgt_ep:
            agree += 1
        else:
            disagree += 1
            if len(disagreement_examples) < 10:
                disagreement_examples.append({
                    "source_node_id": src_id, "target_node_id": tgt_id,
                    "source_episode": src_ep, "target_episode": tgt_ep,
                    "time_delta_seconds": next_deltas[i].item(),
                })

    agreement_rate = agree / n_next
    print(f"\n  Real NEXT edges where both endpoints share one inferred episode: "
          f"{agree}/{n_next} ({100*agreement_rate:.2f}%)")
    print(f"  Real NEXT edges split by an inferred episode boundary: "
          f"{disagree}/{n_next} ({100*(1-agreement_rate):.2f}%)")

    results["task3"] = {
        "validated_threshold_seconds": VALIDATED_THRESHOLD_SECONDS,
        "n_episodes": n_episodes,
        "n_nodes_assigned": len(episode_assignment),
        "real_next_agree": agree,
        "real_next_disagree": disagree,
        "agreement_rate": agreement_rate,
        "disagreement_examples": disagreement_examples,
    }

with open(OUT_DIR / "_episode_build_results.json", "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)

print(f"\nSaved detailed results to {OUT_DIR / '_episode_build_results.json'}")
