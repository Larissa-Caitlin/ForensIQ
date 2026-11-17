#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 5 -- Corrected held-out evaluation.

BUG FIXED (relative to train_ppo.py's original summarize_eval): that
function counted every *transition*, but a deferred event produces two
transitions -- the first-sight DEFER decision, then the forced-resolution
ADMIT/DISCARD for the same real-world event -- so events that got deferred
were counted twice in n_labeled_positive_seen / TP recall / FP rate,
inflating the trained policy's metrics relative to random by an amount
proportional to its own defer rate (34.0% trained vs 25.1% random).

FIX: re-key by node_id. Each event is counted exactly once, using whichever
transition actually resolved it -- the original transition if the action was
ADMIT/DISCARD, or the forced-resolution transition if it was deferred and
punted to incident-end (DEFER is never a terminal state, so it's never the
correct transition to score an event by).

Does NOT retrain, and does NOT modify train_ppo.py, state.py, or reward.py's
core reward logic -- loads the existing trained checkpoint and replays
inference-only rollouts against it, same as the original held-out eval did.

Ground truth accessed only via reward.py's existing RewardComputer
(GroundTruthGuard(allow=["ground_truth.jsonl"]) inside its __init__).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path

import torch
import torch.nn as nn
from torch.distributions import Categorical

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action
from reward import RewardComputer

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
HELD_OUT_PATH = PHASE4_DIR / "held_out_incidents.json"
CHECKPOINT_PATH = PHASE4_DIR / "policy_checkpoint.pt"
OUT_PATH = PHASE4_DIR / "held_out_eval_corrected.json"

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)

STATE_DIM = 40
HIDDEN_DIM = 64
DEFER_MASK_VALUE = -1e9


# ==========================================================================
# Duplicated (not imported, to avoid re-running train_ppo.py's top-level
# training loop as a side effect of import): flatten_state, ActorCritic,
# incident sequence construction, rollout collection. Kept behaviorally
# identical to train_ppo.py's versions.
# ==========================================================================
def _presence_value(x, transform=None):
    if x is None:
        return [0.0, 0.0]
    v = transform(x) if transform else float(x)
    return [1.0, float(v)]


def flatten_state(state):
    vec = []
    vec.extend(state["event_features"].tolist())
    vec.append(state["has_next_context_scalar"])
    ec = state["episode_context"]
    vec.append(1.0 if ec["episode_type"] == "actor" else 0.0)
    vec.extend(_presence_value(ec["count_admitted_so_far"]))
    vec.extend(_presence_value(ec["cumulative_error_rate"]))
    gap = state["next_edge_gap"]
    vec.extend(_presence_value(gap["abs_time_delta_seconds"], math.log1p))
    vec.extend(_presence_value(
        None if gap["is_negative_delta"] is None else float(gap["is_negative_delta"])
    ))
    q = state["queue_state"]
    vec.append(float(q["count_deferred"]))
    vec.extend(_presence_value(q["time_since_oldest_deferred_seconds"], math.log1p))
    vec.extend(_presence_value(q["mean_has_error_deferred"]))
    vec.extend(_presence_value(q["max_has_error_deferred"]))
    vec.extend(_presence_value(q["mean_abs_time_delta_deferred"], math.log1p))
    assert len(vec) == STATE_DIM
    return torch.tensor(vec, dtype=torch.float32)


class ActorCritic(nn.Module):
    def __init__(self, state_dim=STATE_DIM, hidden_dim=HIDDEN_DIM, n_actions=3):
        super().__init__()
        self.trunk = nn.Sequential(
            nn.Linear(state_dim, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim), nn.ReLU(),
        )
        self.policy_head = nn.Linear(hidden_dim, n_actions)
        self.value_head = nn.Linear(hidden_dim, 1)

    def forward(self, x):
        h = self.trunk(x)
        return self.policy_head(h), self.value_head(h).squeeze(-1)


class RandomPolicy(nn.Module):
    def forward(self, x):
        batch = x.shape[0]
        return torch.zeros(batch, 3), torch.zeros(batch)


def masked_logits(logits, mask_defer):
    if not mask_defer:
        return logits
    out = logits.clone()
    out[..., Action.DEFER] = DEFER_MASK_VALUE
    return out


with open(PHASE1_DIR / "formal-pass-ids.json", encoding="utf-8") as f:
    tier_map_raw = json.load(f)
tier_by_pass = {}
for tier, ids in tier_map_raw.items():
    for pid in ids:
        tier_by_pass[pid] = tier

with open(HELD_OUT_PATH, encoding="utf-8") as f:
    held_out_data = json.load(f)
held_out_pass_ids = [e["pass_id"] for e in held_out_data["held_out"]]

print("Loading StateBuilder and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

all_ids_sorted = sorted(sb.event_time.keys(), key=lambda n: sb.event_time[n])
all_times_sorted = [sb.event_time[n] for n in all_ids_sorted]

import bisect


def build_incident_sequence(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    if not pos_events:
        return []
    times = [sb.event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


incident_sequences = {pid: build_incident_sequence(pid) for pid in held_out_pass_ids}


def collect_incident_rollout(pass_id, policy_net, deterministic=False):
    node_seq = incident_sequences[pass_id]
    sb.reset_episode_bookkeeping()
    transitions = []

    def step(node_id, current_time, defer_allowed):
        state = sb.get_state(node_id, current_time=current_time)
        state_vec = flatten_state(state)
        logits, value = policy_net(state_vec.unsqueeze(0))
        logits, value = logits.squeeze(0), value.squeeze(0)
        eff_logits = masked_logits(logits, mask_defer=not defer_allowed)
        dist = Categorical(logits=eff_logits)
        action_idx = torch.argmax(eff_logits) if deterministic else dist.sample()
        action = Action(action_idx.item())
        latency = sb.get_latency_seconds(node_id, current_time=current_time)
        info = rc.compute_reward(node_id, action, state["episode_context"]["episode_type"], latency)
        sb.record_action(node_id, action, current_time=current_time)
        transitions.append({
            "node_id": node_id, "action_name": action.name,
            "reward": info["reward"], "tp_component": info["tp_component"],
            "fp_component": info["fp_component"], "latency_raw": info["latency_component"],
            "is_resolution": not defer_allowed,
        })

    for node_id in node_seq:
        step(node_id, sb.event_time[node_id], defer_allowed=True)
    if sb._deferred and node_seq:
        now = sb.event_time[node_seq[-1]]
        for node_id in list(sb._deferred.keys()):
            step(node_id, now, defer_allowed=False)
    return transitions


# ==========================================================================
# THE FIX: de-duplicate by node_id. Transitions are produced in order
# (first-sight, then resolutions appended after), so for any node_id with
# two transitions, the LAST one in the list is always the resolving
# (non-DEFER) decision -- keep that one for recall/FP/"seen" purposes.
# ==========================================================================
def dedupe_by_event(transitions):
    last_by_node = {}
    for t in transitions:
        last_by_node[t["node_id"]] = t  # later entries overwrite earlier -> keeps the resolving one
    return list(last_by_node.values())


def percentile_report(vals):
    if not vals:
        return {"count": 0}
    s = sorted(vals)
    def pct(p):
        idx = min(int(len(s) * p / 100), len(s) - 1)
        return s[idx]
    return {"count": len(s), "min": s[0], "max": s[-1], "p50": pct(50), "p90": pct(90),
            "mean": sum(s) / len(s)}


def summarize(transitions, rc):
    """Corrected summary: recall/FP/action-distribution computed from
    de-duplicated (one-per-event) data. mean_reward is intentionally NOT
    de-duplicated -- both the DEFER decision and the later resolution
    decision are genuine, separate reward-bearing actions the agent took
    (reward.py pays out a real latency-weighted reward at the DEFER step
    too), so summing/averaging reward over all transitions is correct as
    a "reward per decision" statistic, not the same bug as the label
    accounting. This distinction is reported explicitly, not silently
    picked one way.
    """
    n_transitions = len(transitions)
    mean_reward = sum(t["reward"] for t in transitions) / n_transitions if n_transitions else None

    # first-sight action distribution -- inherently one-per-event already,
    # never double-counted, since the first-sight loop visits each event
    # exactly once. This is the primary "action distribution".
    first_sight = [t for t in transitions if not t["is_resolution"]]
    fs_counts = defaultdict(int)
    for t in first_sight:
        fs_counts[t["action_name"]] += 1
    n_fs = len(first_sight)
    action_distribution_first_sight = {
        k: fs_counts.get(k, 0) / n_fs if n_fs else None for k in ("ADMIT", "DEFER", "DISCARD")
    }

    # de-duplicated (one row per real-world event) accounting
    deduped = dedupe_by_event(transitions)
    n_unique_events = len(deduped)
    disp_counts = defaultdict(int)
    for t in deduped:
        disp_counts[t["action_name"]] += 1
    final_disposition_distribution = {
        k: disp_counts.get(k, 0) / n_unique_events if n_unique_events else None
        for k in ("ADMIT", "DISCARD")  # DEFER can never be a final disposition
    }

    n_labeled_positive_seen = sum(1 for t in deduped if rc.is_labeled_positive(t["node_id"]))
    n_labeled_positive_admitted = sum(
        1 for t in deduped if rc.is_labeled_positive(t["node_id"]) and t["action_name"] == "ADMIT"
    )
    tp_recall_rate = (n_labeled_positive_admitted / n_labeled_positive_seen) if n_labeled_positive_seen else None

    fp_sum = sum(t["fp_component"] for t in deduped)
    n_admits_on_confirmed_negative = sum(
        1 for t in deduped if t["action_name"] == "ADMIT" and not rc.is_labeled_positive(t["node_id"])
    )
    fp_rate = (fp_sum / n_admits_on_confirmed_negative) if n_admits_on_confirmed_negative else None

    n_deferred_events = sum(1 for t in first_sight if t["action_name"] == "DEFER")
    latency_raw = [t["latency_raw"] for t in transitions]

    return {
        "n_transitions_raw": n_transitions,
        "n_unique_events": n_unique_events,
        "mean_reward_per_transition": mean_reward,
        "action_distribution_first_sight": action_distribution_first_sight,
        "final_disposition_distribution_deduped": final_disposition_distribution,
        "n_deferred_at_first_sight": n_deferred_events,
        "defer_rate_first_sight": (n_deferred_events / n_fs) if n_fs else None,
        "n_labeled_positive_seen_deduped": n_labeled_positive_seen,
        "n_labeled_positive_admitted_deduped": n_labeled_positive_admitted,
        "tp_recall_rate_deduped": tp_recall_rate,
        "fp_sum_deduped": fp_sum,
        "n_admits_on_confirmed_negative_deduped": n_admits_on_confirmed_negative,
        "fp_rate_deduped": fp_rate,
        "latency_raw_seconds": percentile_report(latency_raw),
    }


# ==========================================================================
# Load trained checkpoint, run corrected eval
# ==========================================================================
print(f"Loading checkpoint from {CHECKPOINT_PATH}...")
ckpt = torch.load(CHECKPOINT_PATH, weights_only=False)
policy_net = ActorCritic(state_dim=ckpt["state_dim"], hidden_dim=ckpt["hidden_dim"])
policy_net.load_state_dict(ckpt["model_state_dict"])
policy_net.eval()
print(f"  Checkpoint trained for {ckpt['n_iterations_run']} iterations")

random_policy_net = RandomPolicy()

print(f"\n=== Corrected per-incident + overall eval on {len(held_out_pass_ids)} held-out incidents ===")

trained_all, random_all = [], []
per_incident = {}
with torch.no_grad():
    for pass_id in held_out_pass_ids:
        trained_traj = collect_incident_rollout(pass_id, policy_net, deterministic=True)
        random_traj = collect_incident_rollout(pass_id, random_policy_net, deterministic=False)
        trained_all.extend(trained_traj)
        random_all.extend(random_traj)

        trained_summary = summarize(trained_traj, rc)
        random_summary = summarize(random_traj, rc)
        per_incident[pass_id] = {
            "tier": tier_by_pass[pass_id],
            "n_events_in_window": len(incident_sequences[pass_id]),
            "trained_policy": trained_summary,
            "random_baseline": random_summary,
        }
        print(f"\n[{tier_by_pass[pass_id]:10s}] {pass_id}")
        print(f"  events_in_window={len(incident_sequences[pass_id])}  "
              f"mean_reward={trained_summary['mean_reward_per_transition']:.4f}  "
              f"recall={trained_summary['tp_recall_rate_deduped']}  "
              f"fp_rate={trained_summary['fp_rate_deduped']}  "
              f"defer_rate={trained_summary['defer_rate_first_sight']:.3f}  "
              f"mean_latency={trained_summary['latency_raw_seconds']['mean']:.1f}s")

overall_trained = summarize(trained_all, rc)
overall_random = summarize(random_all, rc)

# ==========================================================================
# Correctness check: n_labeled_positive_seen must now match exactly between
# trained and random on the same 5 held-out incidents, since it's a fixed
# property of the data, not the policy.
# ==========================================================================
print("\n=== Correctness check: n_labeled_positive_seen (fixed data property) ===")
seen_trained = overall_trained["n_labeled_positive_seen_deduped"]
seen_random = overall_random["n_labeled_positive_seen_deduped"]
fix_verified = (seen_trained == seen_random)
print(f"  trained={seen_trained}  random={seen_random}  MATCH={fix_verified}")
if not fix_verified:
    print("  WARNING: fix did not fully resolve the mismatch -- investigate further.")

print("\n=== Overall corrected metrics vs. original (buggy) approximate figures ===")
print(f"  Original (buggy, from held_out_eval.json): recall=0.5678 (222/391)  fp_rate=0.0696 (68/977)")
print(f"  Corrected (deduped):                        recall={overall_trained['tp_recall_rate_deduped']:.4f} "
      f"({overall_trained['n_labeled_positive_admitted_deduped']}/{overall_trained['n_labeled_positive_seen_deduped']})  "
      f"fp_rate={overall_trained['fp_rate_deduped']:.4f} "
      f"({overall_trained['fp_sum_deduped']:.0f}/{overall_trained['n_admits_on_confirmed_negative_deduped']})")
print(f"  Corrected random baseline:                   recall={overall_random['tp_recall_rate_deduped']:.4f}  "
      f"fp_rate={overall_random['fp_rate_deduped']:.4f}")

# ==========================================================================
# Negative-reward incidents: identify + break down driver
# ==========================================================================
print("\n=== Negative-mean-reward incidents (corrected) ===")
incident_rewards = {pid: v["trained_policy"]["mean_reward_per_transition"] for pid, v in per_incident.items()}
negative_incidents = sorted([pid for pid, r in incident_rewards.items() if r < 0], key=lambda p: incident_rewards[p])
for pid in sorted(incident_rewards, key=lambda p: incident_rewards[p]):
    marker = " <-- NEGATIVE" if incident_rewards[pid] < 0 else ""
    print(f"  {tier_by_pass[pid]:10s} {pid}  mean_reward={incident_rewards[pid]:.4f}{marker}")

print(f"\nNegative-reward incidents: {negative_incidents}")
for pid in negative_incidents:
    s = per_incident[pid]["trained_policy"]
    print(f"\n  --- {pid} ({tier_by_pass[pid]}) driver breakdown ---")
    print(f"    recall={s['tp_recall_rate_deduped']}  "
          f"({s['n_labeled_positive_admitted_deduped']}/{s['n_labeled_positive_seen_deduped']} labeled-positive events admitted)")
    print(f"    fp_rate={s['fp_rate_deduped']}  "
          f"({s['fp_sum_deduped']:.0f}/{s['n_admits_on_confirmed_negative_deduped']} admitted-negatives were FPs)")
    print(f"    defer_rate_first_sight={s['defer_rate_first_sight']:.3f}  "
          f"mean_latency={s['latency_raw_seconds']['mean']:.1f}s  "
          f"p90_latency={s['latency_raw_seconds']['p90']}")
    print(f"    action_distribution_first_sight={s['action_distribution_first_sight']}")

# ==========================================================================
# Structural comparison: do the 2 negative incidents share anything beyond
# tier (event count, positive-label density, defer rate)?
# ==========================================================================
print("\n=== Structural comparison: negative-reward incidents vs. the other 3 ===")
print(f"{'pass_id':38s} {'tier':10s} {'n_events':>9s} {'pos_density':>12s} {'defer_rate':>11s} {'reward':>8s}")
for pid in held_out_pass_ids:
    n_events = per_incident[pid]["n_events_in_window"]
    n_pos = per_incident[pid]["trained_policy"]["n_labeled_positive_seen_deduped"]
    pos_density = n_pos / n_events if n_events else None
    defer_rate = per_incident[pid]["trained_policy"]["defer_rate_first_sight"]
    reward = incident_rewards[pid]
    flag = " <--" if pid in negative_incidents else ""
    print(f"{pid:38s} {tier_by_pass[pid]:10s} {n_events:9d} {pos_density:12.4f} {defer_rate:11.3f} {reward:8.4f}{flag}")

n_contained_in_held_out = sum(1 for pid in held_out_pass_ids if tier_by_pass[pid] == "contained")
n_negative_that_are_contained = sum(1 for pid in negative_incidents if tier_by_pass[pid] == "contained")
print(f"\nHeld-out set has {n_contained_in_held_out} contained-tier incidents out of {len(held_out_pass_ids)} total.")
print(f"{n_negative_that_are_contained} of {len(negative_incidents)} negative-reward incidents are contained-tier.")
print("With only 2 contained-tier incidents in the entire held-out set, both being negative is "
      "consistent with either a real tier effect or simple small-sample noise -- n=2 cannot "
      "distinguish between these; this is reported as inconclusive, not resolved.")

# ==========================================================================
# Write output
# ==========================================================================
results = {
    "bug_description": "Original eval counted every transition, double-counting deferred "
        "events (DEFER transition + later forced-resolution transition for the same "
        "node_id), inflating the trained policy's own recall/FP metrics relative to random "
        "by an amount proportional to its own defer rate (34.0% trained vs 25.1% random).",
    "fix_description": "Re-keyed by node_id; each event counted exactly once using its "
        "resolving (non-DEFER) transition. mean_reward is intentionally NOT de-duplicated "
        "since DEFER and its later resolution are two genuine, separate reward-bearing "
        "decisions, not a double-count of the same outcome.",
    "correctness_check": {
        "n_labeled_positive_seen_trained": seen_trained,
        "n_labeled_positive_seen_random": seen_random,
        "match": fix_verified,
    },
    "overall": {
        "trained_policy": overall_trained,
        "random_baseline": overall_random,
        "original_buggy_figures_for_comparison": {
            "recall": 0.5677749360613811, "fp_rate": 0.06960081883316274,
        },
    },
    "per_incident": per_incident,
    "negative_reward_incidents": negative_incidents,
    "structural_note": f"{n_negative_that_are_contained}/{len(negative_incidents)} negative-reward "
        f"incidents are contained-tier, out of {n_contained_in_held_out} contained-tier incidents "
        f"in the full 5-incident held-out set. n=2 is too small to distinguish a real tier effect "
        f"from small-sample noise -- reported as inconclusive.",
    "note": "Inference only, no gradient updates, no retraining. Read-only diagnostic on the "
        "existing policy_checkpoint.pt.",
}
with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)
print(f"\nWritten to {OUT_PATH}")
