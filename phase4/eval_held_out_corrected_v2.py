#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 7, Task 4 -- Corrected held-out evaluation of v2.

Identical de-duplication method to eval_held_out_corrected.py (Step 5's fix
applied unchanged) -- the only differences are pointing at
policy_checkpoint_v2.pt instead of policy_checkpoint.pt, writing to
held_out_eval_v2.json, and an added explicit 794cee0d/grp37 check plus a
new-failure-mode scan across all 5 held-out incidents (Task 4's requirement
not to assume the fix is purely positive).

Does NOT retrain. Does not modify train_ppo.py/state.py/reward.py.
held_out_incidents.json is read, never modified.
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
CHECKPOINT_PATH = PHASE4_DIR / "policy_checkpoint_v2.pt"
OUT_PATH = PHASE4_DIR / "held_out_eval_v2.json"
V1_EVAL_PATH = PHASE4_DIR / "held_out_eval_corrected.json"

TARGET_PASS_ID = "794cee0d-1793-4b40-a1b8-9444b007b097"

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)

STATE_DIM = 40
HIDDEN_DIM = 64
DEFER_MASK_VALUE = -1e9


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

print("Loading StateBuilder (corrected episode_assignment.json) and RewardComputer...")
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


def dedupe_by_event(transitions):
    last_by_node = {}
    for t in transitions:
        last_by_node[t["node_id"]] = t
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
    n_transitions = len(transitions)
    mean_reward = sum(t["reward"] for t in transitions) / n_transitions if n_transitions else None

    first_sight = [t for t in transitions if not t["is_resolution"]]
    fs_counts = defaultdict(int)
    for t in first_sight:
        fs_counts[t["action_name"]] += 1
    n_fs = len(first_sight)
    action_distribution_first_sight = {
        k: fs_counts.get(k, 0) / n_fs if n_fs else None for k in ("ADMIT", "DEFER", "DISCARD")
    }

    deduped = dedupe_by_event(transitions)
    n_unique_events = len(deduped)
    disp_counts = defaultdict(int)
    for t in deduped:
        disp_counts[t["action_name"]] += 1
    final_disposition_distribution = {
        k: disp_counts.get(k, 0) / n_unique_events if n_unique_events else None
        for k in ("ADMIT", "DISCARD")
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


print(f"Loading checkpoint from {CHECKPOINT_PATH}...")
ckpt = torch.load(CHECKPOINT_PATH, weights_only=False)
policy_net = ActorCritic(state_dim=ckpt["state_dim"], hidden_dim=ckpt["hidden_dim"])
policy_net.load_state_dict(ckpt["model_state_dict"])
policy_net.eval()
print(f"  Checkpoint trained for {ckpt['n_iterations_run']} iterations (v2, corrected episode_type)")

random_policy_net = RandomPolicy()

print(f"\n=== v2 corrected per-incident + overall eval on {len(held_out_pass_ids)} held-out incidents ===")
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

print("\n=== v1 vs v2 overall comparison ===")
with open(V1_EVAL_PATH, encoding="utf-8") as f:
    v1_eval = json.load(f)
v1_trained = v1_eval["overall"]["trained_policy"]
print(f"  v1 recall={v1_trained['tp_recall_rate_deduped']:.4f}  fp_rate={v1_trained['fp_rate_deduped']:.4f}")
print(f"  v2 recall={overall_trained['tp_recall_rate_deduped']:.4f}  fp_rate={overall_trained['fp_rate_deduped']:.4f}")

# ==========================================================================
# 794cee0d / grp37 specific check
# ==========================================================================
print(f"\n=== 794cee0d specific check (v1 grp37 collapse: 100% first-sight defer, 10.9% recall) ===")
v1_target = v1_eval["per_incident"][TARGET_PASS_ID]["trained_policy"]
v2_target = per_incident[TARGET_PASS_ID]["trained_policy"]
print(f"  v1: defer_rate={v1_target['defer_rate_first_sight']:.3f}  recall={v1_target['tp_recall_rate_deduped']}  "
      f"fp_rate={v1_target['fp_rate_deduped']}  mean_reward={v1_target['mean_reward_per_transition']:.4f}")
print(f"  v2: defer_rate={v2_target['defer_rate_first_sight']:.3f}  recall={v2_target['tp_recall_rate_deduped']}  "
      f"fp_rate={v2_target['fp_rate_deduped']}  mean_reward={v2_target['mean_reward_per_transition']:.4f}")

# ==========================================================================
# New-failure-mode scan: don't assume the fix is purely positive
# ==========================================================================
print("\n=== New-failure-mode scan (v2 vs v1, per incident) ===")
new_failure_modes = []
for pid in held_out_pass_ids:
    v1_s = v1_eval["per_incident"][pid]["trained_policy"]
    v2_s = per_incident[pid]["trained_policy"]
    v1_reward = v1_s["mean_reward_per_transition"]
    v2_reward = v2_s["mean_reward_per_transition"]
    v1_defer = v1_s["defer_rate_first_sight"]
    v2_defer = v2_s["defer_rate_first_sight"]
    degraded = v2_reward < v1_reward - 0.02  # meaningfully worse, not just noise
    newly_collapsed = v2_defer > 0.90 and v1_defer <= 0.90
    flag = []
    if degraded:
        flag.append("REWARD_DEGRADED")
    if newly_collapsed:
        flag.append("NEWLY_DEFER_COLLAPSED")
    print(f"  {tier_by_pass[pid]:10s} {pid[:8]}  v1_reward={v1_reward:.4f} -> v2_reward={v2_reward:.4f}  "
          f"v1_defer={v1_defer:.3f} -> v2_defer={v2_defer:.3f}  {flag}")
    if flag:
        new_failure_modes.append({"pass_id": pid, "tier": tier_by_pass[pid], "flags": flag,
                                   "v1_reward": v1_reward, "v2_reward": v2_reward,
                                   "v1_defer": v1_defer, "v2_defer": v2_defer})

if new_failure_modes:
    print(f"\n  {len(new_failure_modes)} incident(s) show a potential NEW failure mode -- not assuming the fix is purely positive.")
else:
    print("\n  No incident shows meaningful reward degradation or new defer-collapse relative to v1.")

# ==========================================================================
# Write output
# ==========================================================================
results = {
    "checkpoint": str(CHECKPOINT_PATH),
    "overall": {"trained_policy": overall_trained, "random_baseline": overall_random},
    "v1_vs_v2_overall": {
        "v1_recall": v1_trained["tp_recall_rate_deduped"], "v2_recall": overall_trained["tp_recall_rate_deduped"],
        "v1_fp_rate": v1_trained["fp_rate_deduped"], "v2_fp_rate": overall_trained["fp_rate_deduped"],
    },
    "target_794cee0d": {"v1": v1_target, "v2": v2_target},
    "per_incident": per_incident,
    "new_failure_modes": new_failure_modes,
    "note": "Inference only, no gradient updates, no retraining. episode_assignment.json "
            "corrected per Step 7 Task 1; policy_checkpoint_v2.pt trained from scratch on "
            "the corrected representation.",
}
with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)
print(f"\nWritten to {OUT_PATH}")
