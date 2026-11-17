#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 2 -- Smoke test for state.py + reward.py.

Not a training loop. Builds state for a handful of sample nodes spanning
both episode_types, simulates a small admit/defer/discard decision
sequence, and sanity-checks that state shapes/values and reward values are
well-formed. Console output only.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys
from datetime import timedelta

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action
from reward import RewardComputer

print("Loading StateBuilder and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
print(f"  StateBuilder: {len(sb.node_id_to_idx)} nodes indexed")
print(f"  RewardComputer: {len(rc._labels)} labeled events loaded (ground truth, reward.py only)")

# --------------------------------------------------------------------
# Sample selection: actor-type nodes, infrastructure-type nodes, and a
# few real-NEXT-edge nodes, sorted chronologically for a coherent
# simulated sequence.
# --------------------------------------------------------------------
actor_nodes = [nid for nid, e in sb.episode_assignment.items() if e["episode_type"] == "actor"]
infra_nodes = [nid for nid, e in sb.episode_assignment.items() if e["episode_type"] == "infrastructure"]
next_target_nodes = list(sb._next_gap_by_target.keys())

actor_sample = sorted(actor_nodes, key=lambda n: sb.event_time[n])[:5]
infra_sample = sorted(infra_nodes, key=lambda n: sb.event_time[n])[:5]
next_edge_sample = sorted(next_target_nodes, key=lambda n: sb.event_time[n])[:3]

sample_ids = list(dict.fromkeys(actor_sample + infra_sample + next_edge_sample))
sample_ids.sort(key=lambda n: sb.event_time[n])
print(f"\nSample: {len(actor_sample)} actor-type, {len(infra_sample)} infrastructure-type, "
      f"{len(next_edge_sample)} real-NEXT-edge-target nodes ({len(sample_ids)} total, "
      f"deduplicated, chronologically ordered)")

# --------------------------------------------------------------------
# Pass 1: observe each sample node, print state summary, take a
# deterministic round-robin action, compute reward, update bookkeeping.
# --------------------------------------------------------------------
print("\n=== Decision sequence ===")
event_dim = None
n_infra_null = 0
n_actor_aggregated = 0
rewards = []
deferred_for_pass2 = []

for i, node_id in enumerate(sample_ids):
    state = sb.get_state(node_id)
    ef = state["event_features"]
    if event_dim is None:
        event_dim = ef.shape[0]

    ec = state["episode_context"]
    if ec["episode_type"] == "infrastructure":
        assert ec["count_admitted_so_far"] is None and ec["cumulative_error_rate"] is None, (
            f"infrastructure episode {ec['episode_id']} should have null episode-context, got {ec}"
        )
        n_infra_null += 1
    else:
        assert ec["count_admitted_so_far"] is not None, (
            f"actor episode {ec['episode_id']} should have a numeric count_admitted_so_far, got None"
        )
        n_actor_aggregated += 1

    action = Action(i % 3)  # cycles ADMIT, DEFER, DISCARD deterministically
    latency = sb.get_latency_seconds(node_id)

    print(f"\n[{i}] node={node_id[:8]}  episode_type={ec['episode_type']:14s}  "
          f"action={action.name:8s}  has_next_context={state['has_next_context_scalar']:.0f}  "
          f"next_gap={state['next_edge_gap']}")
    print(f"     episode_context={ec}")
    print(f"     queue_state={state['queue_state']}")

    reward_info = rc.compute_reward(node_id, action, ec["episode_type"], latency)
    print(f"     latency={latency:.1f}s  reward={reward_info}")
    rewards.append(reward_info["reward"])

    sb.record_action(node_id, action)
    if action == Action.DEFER:
        deferred_for_pass2.append(node_id)

# --------------------------------------------------------------------
# Pass 2: resolve anything left deferred, a fixed 90s later, to exercise
# queue-dwell latency and queue_state shrinking as items clear.
# --------------------------------------------------------------------
print("\n=== Pass 2: resolving deferred nodes (simulated +90s) ===")
for node_id in deferred_for_pass2:
    later_time = sb.event_time[node_id] + timedelta(seconds=90)
    state = sb.get_state(node_id, current_time=later_time)
    ec = state["episode_context"]
    action = Action.ADMIT if ec["episode_type"] == "actor" else Action.DISCARD
    latency = sb.get_latency_seconds(node_id, current_time=later_time)

    print(f"\nnode={node_id[:8]}  episode_type={ec['episode_type']:14s}  action={action.name:8s}  "
          f"queue_state_before={state['queue_state']}")
    reward_info = rc.compute_reward(node_id, action, ec["episode_type"], latency)
    print(f"  latency={latency:.1f}s  reward={reward_info}")
    rewards.append(reward_info["reward"])

    sb.record_action(node_id, action, current_time=later_time)

# --------------------------------------------------------------------
# Summary stats
# --------------------------------------------------------------------
print("\n=== Summary ===")
print(f"State vector dimensionality (event_features): {event_dim}")
print(f"Instances with infrastructure-null episode-context: {n_infra_null}")
print(f"Instances with actor-aggregated episode-context: {n_actor_aggregated}")
print(f"Computed rewards over {len(rewards)} decisions: "
      f"min={min(rewards):.4f}  max={max(rewards):.4f}  mean={sum(rewards)/len(rewards):.4f}")
print(f"Reward values: {[round(r, 3) for r in rewards]}")

assert event_dim == 21, f"expected 21-dim event_features, got {event_dim}"

# --------------------------------------------------------------------
# None of the 11 randomly-sampled-by-time nodes above happened to be
# ground-truth-positive (expected -- only ~9% of events are), so the
# TP_reconstruction branch of the reward formula was never exercised.
# Explicitly check it against a real labeled-positive event.
# --------------------------------------------------------------------
print("\n=== Explicit TP_reconstruction branch check (labeled-positive event) ===")
labeled_positive_node = next(nid for nid, is_pos in rc._labels.items() if is_pos)
ec = sb.get_state(labeled_positive_node)["episode_context"]
tp_admit = rc.compute_reward(labeled_positive_node, Action.ADMIT, ec["episode_type"], 0.0)
tp_discard = rc.compute_reward(labeled_positive_node, Action.DISCARD, ec["episode_type"], 0.0)
print(f"node={labeled_positive_node[:8]} (labeled_positive=True), latency=0:")
print(f"  ADMIT   -> {tp_admit}")
print(f"  DISCARD -> {tp_discard}")
assert tp_admit["tp_component"] == 1.0
assert tp_admit["reward"] == 1.0, f"expected reward=1.0 (ALPHA*1) for TP admit, got {tp_admit['reward']}"
assert tp_discard["reward"] == 0.0, f"expected reward=0.0 for missed-detection discard, got {tp_discard['reward']}"
print("  TP branch arithmetic confirmed correct.")

print("\nSmoke test completed with no errors.")
