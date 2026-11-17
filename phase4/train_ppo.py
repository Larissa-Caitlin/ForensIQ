#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 4 -- PPO Training Loop (first implementation pass).

GROUND TRUTH ACCESS: routed entirely through reward.py's existing
RewardComputer (GroundTruthGuard(allow=["ground_truth.jsonl"]) inside its
__init__). This file never opens ground_truth.jsonl or campaign-manifest.jsonl
directly. Incident tier metadata comes from
phase1\\ct-logs-final\\formal-pass-ids.json, which is neither
forbidden file -- it's a standalone pass_id->tier mapping with no
event-level content.

ROLLOUT-WINDOW LIMITATION (stated explicitly, not silently accepted): each
incident's rollout is bounded to [min, max] of that pass_id's own labeled
event timestamps (derived via reward.py's guarded interface), then includes
every event -- positive and background negative -- falling chronologically
inside that window. This means benign activity *outside* that window (before
the first labeled event or after the last one) is never part of any
incident's rollout, even though it may be temporally close to the incident.
Approved as-is for this first pass; a wider or campaign-manifest-informed
window is a possible future refinement, not implemented here.

This is a first training pass to get a working, honestly-evaluated
baseline -- not a tuned final model. ALPHA/BETA/GAMMA are not touched here.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import math
import random
import sys
from collections import OrderedDict, defaultdict
from datetime import datetime
from pathlib import Path

import torch
import torch.nn as nn
from torch.distributions import Categorical

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action, QUEUE_SUMMARY_K
from reward import RewardComputer, ALPHA, BETA, GAMMA

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
HELD_OUT_PATH = PHASE4_DIR / "held_out_incidents.json"
CHECKPOINT_PATH = PHASE4_DIR / "policy_checkpoint.pt"
TRAINING_LOG_PATH = PHASE4_DIR / "training_log.json"
HELD_OUT_EVAL_PATH = PHASE4_DIR / "held_out_eval.json"

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)

# --------------------------------------------------------------------------
# PPO hyperparameters (approved). RL_GAMMA is the RL discount factor --
# named distinctly from reward.py's GAMMA (the latency-penalty weight) to
# avoid confusion; they are unrelated constants.
# --------------------------------------------------------------------------
STATE_DIM = 40
HIDDEN_DIM = 64
LEARNING_RATE = 3e-4
RL_GAMMA = 0.99          # RL discount factor (unrelated to reward.py's GAMMA)
GAE_LAMBDA = 0.95
CLIP_EPS = 0.2
PPO_EPOCHS = 4
MINIBATCH_SIZE = 64
VALUE_LOSS_COEF = 0.5
ENTROPY_COEF = 0.01
MAX_GRAD_NORM = 0.5
MAX_ITERATIONS = 50
PLATEAU_WINDOW = 10
PLATEAU_STD_THRESHOLD = 0.02  # if last 10 iterations' mean-reward std falls below this, stop early


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def pct(sorted_vals, p):
    if not sorted_vals:
        return None
    idx = min(int(len(sorted_vals) * p / 100), len(sorted_vals) - 1)
    return sorted_vals[idx]


def percentile_report(vals):
    if not vals:
        return {"count": 0}
    s = sorted(vals)
    return {"count": len(s), "min": s[0], "max": s[-1], "p50": pct(s, 50),
             "p90": pct(s, 90), "mean": sum(s) / len(s)}


# ==========================================================================
# Incident tier metadata + held-out split
# ==========================================================================
with open(PHASE1_DIR / "formal-pass-ids.json", encoding="utf-8") as f:
    tier_map_raw = json.load(f)
tier_by_pass = {}
for tier, ids in tier_map_raw.items():
    for pid in ids:
        tier_by_pass[pid] = tier
all_pass_ids = set(tier_by_pass.keys())
print(f"Total genuine incidents: {len(all_pass_ids)} ({[(t, len(v)) for t, v in tier_map_raw.items()]})")

with open(HELD_OUT_PATH, encoding="utf-8") as f:
    held_out_data = json.load(f)
held_out_pass_ids = {e["pass_id"] for e in held_out_data["held_out"]}
training_pass_ids = sorted(all_pass_ids - held_out_pass_ids)
print(f"Held out: {len(held_out_pass_ids)}  |  Training: {len(training_pass_ids)}")
assert len(training_pass_ids) == 19, f"expected 19 training incidents, got {len(training_pass_ids)}"

# ==========================================================================
# StateBuilder / RewardComputer (loaded once, reused across all incidents)
# ==========================================================================
print("\nLoading StateBuilder and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

all_ids_sorted = sorted(sb.event_time.keys(), key=lambda n: sb.event_time[n])
all_times_sorted = [sb.event_time[n] for n in all_ids_sorted]

import bisect


def build_incident_sequence(pass_id):
    """[min, max] window of pass_id's own labeled-event timestamps, then
    every event (positive or background negative) chronologically inside
    that window. See the module docstring's ROLLOUT-WINDOW LIMITATION note
    -- this excludes benign activity outside the window by construction."""
    pos_events = events_by_pass.get(pass_id, [])
    if not pos_events:
        return []
    times = [sb.event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


incident_sequences = {pid: build_incident_sequence(pid) for pid in all_pass_ids}
print("Incident sequence sizes (training):",
      {pid[:8]: len(incident_sequences[pid]) for pid in training_pass_ids})
print("Incident sequence sizes (held-out):",
      {pid[:8]: len(incident_sequences[pid]) for pid in held_out_pass_ids})


# ==========================================================================
# State flattening: state.py's nested dict -> 40-dim float tensor.
# Every nullable field is encoded as an explicit (presence_flag, value) pair
# -- never silently zero-imputed, consistent with this project's established
# convention. Time-based nullable fields are log1p-scaled before the value
# slot, matching Step 3b's fix rather than reintroducing the raw-seconds
# scale problem into the policy's input.
# ==========================================================================
def _presence_value(x, transform=None):
    if x is None:
        return [0.0, 0.0]
    v = transform(x) if transform else float(x)
    return [1.0, float(v)]


def flatten_state(state):
    vec = []
    vec.extend(state["event_features"].tolist())                      # 21
    vec.append(state["has_next_context_scalar"])                      # 1

    ec = state["episode_context"]
    vec.append(1.0 if ec["episode_type"] == "actor" else 0.0)         # 1
    vec.extend(_presence_value(ec["count_admitted_so_far"]))          # 2
    vec.extend(_presence_value(ec["cumulative_error_rate"]))          # 2

    gap = state["next_edge_gap"]
    vec.extend(_presence_value(gap["abs_time_delta_seconds"], math.log1p))  # 2
    vec.extend(_presence_value(
        None if gap["is_negative_delta"] is None else float(gap["is_negative_delta"])
    ))                                                                 # 2

    q = state["queue_state"]
    vec.append(float(q["count_deferred"]))                            # 1
    vec.extend(_presence_value(q["time_since_oldest_deferred_seconds"], math.log1p))  # 2
    vec.extend(_presence_value(q["mean_has_error_deferred"]))         # 2
    vec.extend(_presence_value(q["max_has_error_deferred"]))          # 2
    vec.extend(_presence_value(q["mean_abs_time_delta_deferred"], math.log1p))  # 2

    assert len(vec) == STATE_DIM, f"flatten_state produced {len(vec)} dims, expected {STATE_DIM}"
    return torch.tensor(vec, dtype=torch.float32)


# ==========================================================================
# Actor-critic network: shared MLP trunk, policy + value heads.
# ==========================================================================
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


DEFER_MASK_VALUE = -1e9


def masked_logits(logits, mask_defer):
    if not mask_defer:
        return logits
    out = logits.clone()
    out[..., Action.DEFER] = DEFER_MASK_VALUE
    return out


# ==========================================================================
# Rollout collection for one incident. Stochastic sampling (training) --
# DEFER pushes to the queue; anything still deferred when the incident's
# event sequence ends gets force-resolved (admit/discard only, no re-defer)
# using the incident's final event time as "now", giving DEFER genuine,
# bounded latency cost within the incident boundary.
# ==========================================================================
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
        if deterministic:
            action_idx = torch.argmax(eff_logits)
        else:
            action_idx = dist.sample()
        log_prob = dist.log_prob(action_idx)
        action = Action(action_idx.item())

        latency = sb.get_latency_seconds(node_id, current_time=current_time)
        info = rc.compute_reward(node_id, action, state["episode_context"]["episode_type"], latency)
        sb.record_action(node_id, action, current_time=current_time)

        transitions.append({
            "node_id": node_id, "state_vec": state_vec, "action": action_idx.detach(),
            "log_prob": log_prob.detach(), "value": value.detach(),
            "reward": info["reward"], "tp_component": info["tp_component"],
            "fp_component": info["fp_component"], "latency_raw": info["latency_component"],
            "action_name": action.name, "defer_masked": not defer_allowed,
        })

    for node_id in node_seq:
        step(node_id, sb.event_time[node_id], defer_allowed=True)

    if sb._deferred and node_seq:
        now = sb.event_time[node_seq[-1]]
        for node_id in list(sb._deferred.keys()):
            step(node_id, now, defer_allowed=False)

    return transitions


# ==========================================================================
# GAE, computed per-incident (reset at incident boundaries -- locked design)
# ==========================================================================
def compute_gae(transitions):
    rewards = [t["reward"] for t in transitions]
    values = [t["value"].item() for t in transitions] + [0.0]  # bootstrap 0 at incident end
    advantages = [0.0] * len(transitions)
    gae = 0.0
    for i in reversed(range(len(transitions))):
        delta = rewards[i] + RL_GAMMA * values[i + 1] - values[i]
        gae = delta + RL_GAMMA * GAE_LAMBDA * gae
        advantages[i] = gae
    returns = [advantages[i] + values[i] for i in range(len(transitions))]
    return advantages, returns


# ==========================================================================
# PPO clipped-objective update
# ==========================================================================
def ppo_update(policy_net, optimizer, batch):
    state_vecs = torch.stack([t["state_vec"] for t in batch])
    actions = torch.stack([t["action"] for t in batch])
    old_log_probs = torch.stack([t["log_prob"] for t in batch])
    advantages = torch.tensor([t["advantage"] for t in batch], dtype=torch.float32)
    returns = torch.tensor([t["return"] for t in batch], dtype=torch.float32)
    defer_masked = torch.tensor([t["defer_masked"] for t in batch], dtype=torch.bool)

    advantages = (advantages - advantages.mean()) / (advantages.std() + 1e-8)

    n = len(batch)
    idx = list(range(n))
    policy_losses, value_losses, entropies = [], [], []

    for epoch in range(PPO_EPOCHS):
        random.shuffle(idx)
        for start in range(0, n, MINIBATCH_SIZE):
            mb_idx = idx[start:start + MINIBATCH_SIZE]
            mb_states = state_vecs[mb_idx]
            mb_actions = actions[mb_idx]
            mb_old_log_probs = old_log_probs[mb_idx]
            mb_advantages = advantages[mb_idx]
            mb_returns = returns[mb_idx]
            mb_defer_masked = defer_masked[mb_idx]

            logits, values = policy_net(mb_states)
            # apply the same per-sample defer mask used at collection time,
            # so the recomputed log_prob/entropy match the distribution the
            # action was actually sampled from
            eff_logits = logits.clone()
            eff_logits[mb_defer_masked, Action.DEFER] = DEFER_MASK_VALUE
            dist = Categorical(logits=eff_logits)
            new_log_probs = dist.log_prob(mb_actions)
            entropy = dist.entropy()

            ratio = torch.exp(new_log_probs - mb_old_log_probs)
            surr1 = ratio * mb_advantages
            surr2 = torch.clamp(ratio, 1 - CLIP_EPS, 1 + CLIP_EPS) * mb_advantages
            policy_loss = -torch.min(surr1, surr2).mean()
            value_loss = ((values - mb_returns) ** 2).mean()
            entropy_loss = -entropy.mean()

            loss = policy_loss + VALUE_LOSS_COEF * value_loss + ENTROPY_COEF * entropy_loss

            optimizer.zero_grad()
            loss.backward()
            nn.utils.clip_grad_norm_(policy_net.parameters(), MAX_GRAD_NORM)
            optimizer.step()

            policy_losses.append(policy_loss.item())
            value_losses.append(value_loss.item())
            entropies.append(entropy.mean().item())

    return {
        "policy_loss": sum(policy_losses) / len(policy_losses),
        "value_loss": sum(value_losses) / len(value_losses),
        "entropy": sum(entropies) / len(entropies),
    }


# ==========================================================================
# TASK 3: training loop
# ==========================================================================
print(f"\n=== Training: {len(training_pass_ids)} incidents/iteration, "
      f"up to {MAX_ITERATIONS} iterations, plateau-checked over last {PLATEAU_WINDOW} ===")

policy_net = ActorCritic()
optimizer = torch.optim.Adam(policy_net.parameters(), lr=LEARNING_RATE)

training_log = []
mean_reward_history = []

for iteration in range(MAX_ITERATIONS):
    iter_transitions = []
    iter_incident_totals = []
    for pass_id in training_pass_ids:
        traj = collect_incident_rollout(pass_id, policy_net, deterministic=False)
        if not traj:
            continue
        advantages, returns = compute_gae(traj)
        for t, adv, ret in zip(traj, advantages, returns):
            t["advantage"] = adv
            t["return"] = ret
        iter_transitions.extend(traj)
        iter_incident_totals.append(sum(t["reward"] for t in traj))

    update_stats = ppo_update(policy_net, optimizer, iter_transitions)

    n_total = len(iter_transitions)
    action_counts = defaultdict(int)
    for t in iter_transitions:
        action_counts[t["action_name"]] += 1
    action_dist = {k: v / n_total for k, v in action_counts.items()}
    for name in ("ADMIT", "DEFER", "DISCARD"):
        action_dist.setdefault(name, 0.0)

    mean_episode_reward = sum(iter_incident_totals) / len(iter_incident_totals)
    mean_reward_history.append(mean_episode_reward)

    tp_sum = sum(t["tp_component"] for t in iter_transitions)
    fp_sum = sum(t["fp_component"] for t in iter_transitions)
    mean_latency_raw = sum(t["latency_raw"] for t in iter_transitions) / n_total

    record = {
        "iteration": iteration,
        "mean_episode_reward": mean_episode_reward,
        "reward_components": {
            "tp_sum": tp_sum, "fp_sum": fp_sum,
            "mean_latency_raw_seconds": mean_latency_raw,
            "n_transitions": n_total,
        },
        "policy_loss": update_stats["policy_loss"],
        "value_loss": update_stats["value_loss"],
        "entropy": update_stats["entropy"],
        "action_distribution": action_dist,
    }
    training_log.append(record)
    print(f"[{iteration:3d}] mean_ep_reward={mean_episode_reward:8.4f}  "
          f"TP={tp_sum:5.0f}  FP={fp_sum:5.0f}  mean_lat={mean_latency_raw:8.1f}s  "
          f"pi_loss={update_stats['policy_loss']:7.4f}  v_loss={update_stats['value_loss']:7.4f}  "
          f"entropy={update_stats['entropy']:.4f}  "
          f"actions=A:{action_dist['ADMIT']:.2f}/D:{action_dist['DEFER']:.2f}/X:{action_dist['DISCARD']:.2f}")

    if len(mean_reward_history) >= PLATEAU_WINDOW:
        recent = mean_reward_history[-PLATEAU_WINDOW:]
        recent_std = (sum((r - sum(recent) / len(recent)) ** 2 for r in recent) / len(recent)) ** 0.5
        if recent_std < PLATEAU_STD_THRESHOLD:
            print(f"\nPlateau detected: std of last {PLATEAU_WINDOW} mean_episode_reward "
                  f"values = {recent_std:.4f} < {PLATEAU_STD_THRESHOLD}. Stopping early at "
                  f"iteration {iteration}.")
            break

with open(TRAINING_LOG_PATH, "w", encoding="utf-8") as f:
    json.dump(training_log, f, indent=2, default=str)
print(f"\nTraining log written to {TRAINING_LOG_PATH} ({len(training_log)} iterations)")

torch.save({
    "model_state_dict": policy_net.state_dict(),
    "state_dim": STATE_DIM, "hidden_dim": HIDDEN_DIM,
    "n_iterations_run": len(training_log),
    "hyperparameters": {
        "learning_rate": LEARNING_RATE, "rl_gamma": RL_GAMMA, "gae_lambda": GAE_LAMBDA,
        "clip_eps": CLIP_EPS, "ppo_epochs": PPO_EPOCHS, "minibatch_size": MINIBATCH_SIZE,
        "value_loss_coef": VALUE_LOSS_COEF, "entropy_coef": ENTROPY_COEF,
        "max_grad_norm": MAX_GRAD_NORM,
    },
}, CHECKPOINT_PATH)
print(f"Checkpoint saved to {CHECKPOINT_PATH}")

# ==========================================================================
# TASK 4: held-out evaluation -- inference only, no gradient updates, no
# reward-driven learning. Deterministic (argmax) action selection, since
# this is a sanity check on what the trained policy actually decides, not
# another sampled rollout.
# ==========================================================================
print(f"\n=== Held-out evaluation ({len(held_out_pass_ids)} incidents, "
      f"trained policy, deterministic, no gradient updates) ===")

policy_net.eval()


def evaluate_policy(pass_ids, policy_net_for_eval, deterministic=True):
    all_transitions = []
    per_incident = {}
    with torch.no_grad():
        for pass_id in pass_ids:
            traj = collect_incident_rollout(pass_id, policy_net_for_eval, deterministic=deterministic)
            all_transitions.extend(traj)
            per_incident[pass_id] = {
                "tier": tier_by_pass[pass_id],
                "n_transitions": len(traj),
                "mean_reward": sum(t["reward"] for t in traj) / len(traj) if traj else None,
            }
    return all_transitions, per_incident


def summarize_eval(transitions):
    n = len(transitions)
    action_counts = defaultdict(int)
    for t in transitions:
        action_counts[t["action_name"]] += 1
    action_dist = {k: action_counts.get(k, 0) / n for k in ("ADMIT", "DEFER", "DISCARD")}

    n_labeled_positive_seen = sum(1 for t in transitions if rc.is_labeled_positive(t["node_id"]))
    n_labeled_positive_admitted = sum(
        1 for t in transitions if rc.is_labeled_positive(t["node_id"]) and t["action_name"] == "ADMIT"
    )
    tp_rate = (n_labeled_positive_admitted / n_labeled_positive_seen) if n_labeled_positive_seen else None

    # FP scoring excludes infrastructure episodes (per reward.py) -- fp_component
    # is already 0 for those regardless of action, so summing fp_component and
    # dividing by the number of *scorable* (non-infrastructure) confirmed
    # negatives gives the true FP rate among events that could have been FPs.
    fp_sum = sum(t["fp_component"] for t in transitions)
    n_admits_on_confirmed_negative_scorable = sum(
        1 for t in transitions if t["action_name"] == "ADMIT" and not rc.is_labeled_positive(t["node_id"])
    )
    # denominator: confirmed-negative events NOT in an infrastructure episode
    # (fp_component can only ever be 1 for those) -- approximate via re-deriving
    # episode_type is not stored per transition; use fp_sum / admits-on-negatives
    # as the empirical FP rate among admitted confirmed-negatives instead, which
    # is well-defined without needing the exclusion set explicitly here.
    fp_rate_among_admitted_negatives = (
        fp_sum / n_admits_on_confirmed_negative_scorable if n_admits_on_confirmed_negative_scorable else None
    )

    latency_raw = [t["latency_raw"] for t in transitions]
    return {
        "n_transitions": n,
        "action_distribution": action_dist,
        "n_labeled_positive_seen": n_labeled_positive_seen,
        "n_labeled_positive_admitted": n_labeled_positive_admitted,
        "tp_recall_rate": tp_rate,
        "fp_sum": fp_sum,
        "n_admits_on_confirmed_negative": n_admits_on_confirmed_negative_scorable,
        "fp_rate_among_admitted_negatives": fp_rate_among_admitted_negatives,
        "latency_raw_seconds": percentile_report(latency_raw),
        "mean_reward": sum(t["reward"] for t in transitions) / n if n else None,
    }


held_out_transitions, held_out_per_incident = evaluate_policy(held_out_pass_ids, policy_net)
held_out_summary = summarize_eval(held_out_transitions)

print("Trained policy on held-out incidents:")
print(f"  action_distribution: {held_out_summary['action_distribution']}")
print(f"  TP recall rate: {held_out_summary['tp_recall_rate']}  "
      f"({held_out_summary['n_labeled_positive_admitted']}/{held_out_summary['n_labeled_positive_seen']})")
print(f"  FP rate among admitted confirmed-negatives: {held_out_summary['fp_rate_among_admitted_negatives']}  "
      f"(fp_sum={held_out_summary['fp_sum']}/{held_out_summary['n_admits_on_confirmed_negative']})")
print(f"  mean_reward: {held_out_summary['mean_reward']:.4f}")

# --- random-policy baseline on the SAME held-out incidents, for comparison ---
print("\nRandom-policy baseline on the same held-out incidents (for comparison)...")


class RandomPolicy(nn.Module):
    def forward(self, x):
        batch = x.shape[0]
        logits = torch.zeros(batch, 3)  # uniform
        values = torch.zeros(batch)
        return logits, values


random_policy_net = RandomPolicy()
random_transitions = []
with torch.no_grad():
    for pass_id in held_out_pass_ids:
        random_transitions.extend(collect_incident_rollout(pass_id, random_policy_net, deterministic=False))
random_summary = summarize_eval(random_transitions)
print(f"  action_distribution: {random_summary['action_distribution']}")
print(f"  TP recall rate: {random_summary['tp_recall_rate']}")
print(f"  FP rate among admitted confirmed-negatives: {random_summary['fp_rate_among_admitted_negatives']}")
print(f"  mean_reward: {random_summary['mean_reward']:.4f}")

held_out_eval_results = {
    "held_out_incidents": sorted(held_out_pass_ids),
    "per_incident": held_out_per_incident,
    "trained_policy": held_out_summary,
    "random_baseline": random_summary,
    "note": "Inference only -- no gradient updates or reward-driven learning "
            "occurred on held-out incidents. This is a first-pass sanity "
            "check of generalization, not a Phase 8 evaluation.",
}
with open(HELD_OUT_EVAL_PATH, "w", encoding="utf-8") as f:
    json.dump(held_out_eval_results, f, indent=2, default=str)
print(f"\nHeld-out evaluation written to {HELD_OUT_EVAL_PATH}")

# ==========================================================================
# TASK 5: honest plain-language summary
# ==========================================================================
print("\n=== TASK 5: Honest summary ===")

first_10_mean = sum(mean_reward_history[:10]) / min(10, len(mean_reward_history))
last_10_mean = sum(mean_reward_history[-10:]) / min(10, len(mean_reward_history))
reward_improved = last_10_mean > first_10_mean
print(f"Reward trend: first-10-iteration mean = {first_10_mean:.4f}, "
      f"last-10-iteration mean = {last_10_mean:.4f} -> "
      f"{'IMPROVED' if reward_improved else 'DID NOT IMPROVE / FLAT OR WORSE'}")

final_action_dist = training_log[-1]["action_distribution"]
max_action_share = max(final_action_dist.values())
collapsed = max_action_share > 0.90
print(f"Final training action distribution: {final_action_dist} -> "
      f"{'COLLAPSED to a near-single action (>90%)' if collapsed else 'no collapse observed'}")

trained_vs_random_tp = None
if held_out_summary["tp_recall_rate"] is not None and random_summary["tp_recall_rate"] is not None:
    trained_vs_random_tp = held_out_summary["tp_recall_rate"] - random_summary["tp_recall_rate"]
    print(f"Held-out TP recall: trained={held_out_summary['tp_recall_rate']:.4f} vs. "
          f"random={random_summary['tp_recall_rate']:.4f} (diff={trained_vs_random_tp:+.4f})")
print(f"Held-out mean reward: trained={held_out_summary['mean_reward']:.4f} vs. "
      f"random={random_summary['mean_reward']:.4f}")

print("\nPlain-language verdict:")
if not reward_improved:
    print("  Training reward did NOT show a clear improving trend over this first pass.")
if collapsed:
    print(f"  WARNING: policy action distribution collapsed toward a single action "
          f"({max(final_action_dist, key=final_action_dist.get)} = {max_action_share:.1%}).")
if trained_vs_random_tp is not None and abs(trained_vs_random_tp) < 0.05 and \
   abs(held_out_summary["mean_reward"] - random_summary["mean_reward"]) < 0.05:
    print("  Held-out performance does NOT look meaningfully different from the random "
          "baseline on this first pass -- this is reported directly, not dressed up.")
print("  This is a first implementation pass, not a converged or tuned result. "
      "ALPHA/BETA/GAMMA were not iterated on within this step, per scope.")
