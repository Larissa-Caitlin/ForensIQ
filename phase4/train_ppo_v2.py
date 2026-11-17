#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 7, Task 3 -- PPO retrain from scratch (v2).

Identical training logic to train_ppo.py (same hyperparameters, same
held_out_incidents.json, same rollout/GAE/PPO-update code) -- the only
differences are the output filenames (policy_checkpoint_v2.pt,
training_log_v2.json, so v1 files are never overwritten) and that this
version does NOT run its own held-out eval at the end: Step 7's Task 4
requires the CORRECTED (de-duplicated, per Step 5) eval method, which lives
in eval_held_out_corrected.py, not the original uncorrected evaluate_policy/
summarize_eval pair below train_ppo.py's checkpoint save. That is run
separately, pointed at policy_checkpoint_v2.pt, as its own step.

Retrains from scratch (fresh ActorCritic + fresh Adam optimizer, no loading
of policy_checkpoint.pt) because the state representation changed for a
meaningful slice of events: Step 7 Task 1 corrected episode_assignment.json's
episode_type from a "top-2-groups-by-size" proxy to the actual structural
test (does this actor-group ever generate a real CloudTrail sessionContext),
which reclassified 18,150 nodes from actor to infrastructure.

GROUND TRUTH ACCESS: routed entirely through reward.py's existing
RewardComputer. This file never opens ground_truth.jsonl or
campaign-manifest.jsonl directly.

ALPHA/BETA/GAMMA in reward.py are unchanged. held_out_incidents.json is read
but never modified.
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
CHECKPOINT_PATH = PHASE4_DIR / "policy_checkpoint_v2.pt"
TRAINING_LOG_PATH = PHASE4_DIR / "training_log_v2.json"

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)

STATE_DIM = 40
HIDDEN_DIM = 64
LEARNING_RATE = 3e-4
RL_GAMMA = 0.99
GAE_LAMBDA = 0.95
CLIP_EPS = 0.2
PPO_EPOCHS = 4
MINIBATCH_SIZE = 64
VALUE_LOSS_COEF = 0.5
ENTROPY_COEF = 0.01
MAX_GRAD_NORM = 0.5
MAX_ITERATIONS = 50
PLATEAU_WINDOW = 10
PLATEAU_STD_THRESHOLD = 0.02


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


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

print("\nLoading StateBuilder (with CORRECTED episode_assignment.json) and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

infra_check = defaultdict(int)
for e in sb.episode_assignment.values():
    infra_check[e["episode_type"]] += 1
print(f"  episode_assignment.json episode_type counts (should reflect Task 1's correction): {dict(infra_check)}")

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


incident_sequences = {pid: build_incident_sequence(pid) for pid in all_pass_ids}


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


DEFER_MASK_VALUE = -1e9


def masked_logits(logits, mask_defer):
    if not mask_defer:
        return logits
    out = logits.clone()
    out[..., Action.DEFER] = DEFER_MASK_VALUE
    return out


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


def compute_gae(transitions):
    rewards = [t["reward"] for t in transitions]
    values = [t["value"].item() for t in transitions] + [0.0]
    advantages = [0.0] * len(transitions)
    gae = 0.0
    for i in reversed(range(len(transitions))):
        delta = rewards[i] + RL_GAMMA * values[i + 1] - values[i]
        gae = delta + RL_GAMMA * GAE_LAMBDA * gae
        advantages[i] = gae
    returns = [advantages[i] + values[i] for i in range(len(transitions))]
    return advantages, returns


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


print(f"\n=== Training (v2, corrected episode_type): {len(training_pass_ids)} incidents/iteration, "
      f"up to {MAX_ITERATIONS} iterations, plateau-checked over last {PLATEAU_WINDOW} ===")

policy_net = ActorCritic()  # fresh network, no checkpoint loaded -- full retrain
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
    "note": "v2: retrained from scratch after Step 7's episode_type correction "
            "(top-2-by-size proxy -> actual sessionContext structural test).",
}, CHECKPOINT_PATH)
print(f"Checkpoint saved to {CHECKPOINT_PATH}")
print("\nDone. Held-out evaluation is run separately via the corrected eval script (Task 4).")
