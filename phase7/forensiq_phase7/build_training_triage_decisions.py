#!/usr/bin/env python3
"""
ForensIQ Phase 7 - Stage 2 real data: full training-set RL triage decision
records, produced by replaying policy_checkpoint_v2.pt (inference only, no
gradient updates) over every TRAINING (non-held-out) incident, using the
IDENTICAL two-pass rollout + de-dup mechanism as eval_held_out_corrected.py
/ eval_held_out_corrected_v2.py -- just pointed at training pass_ids
instead of held_out_pass_ids. flatten_state, ActorCritic, RandomPolicy,
build_incident_sequence, collect_incident_rollout, dedupe_by_event are
copied verbatim from those scripts (confirmed via diff that v1/v2 share
this logic unchanged), not reimplemented from scratch.

Held-out safety: build_incident_sequence(pass_id) pulls a time-window
SLICE of the entire event timeline (all events between that pass's own
min/max labeled-event time), not just that pass's own labeled events --
confirmed by reading eval_held_out_corrected.py and held_out_guard.py's
compute_held_out_node_ids() (which uses the IDENTICAL window-slice
method to define "held-out node" project-wide). This means a training
incident's window could in principle sweep in held-out-window events if
the windows happen to overlap in time -- not assumed safe, checked
directly below via HeldOutGuard.check_not_held_out() (the same sanctioned
mechanism used throughout Phase 5/6) against every node_id actually used
in any training rollout, BEFORE running the policy or trusting any output.

Correctness check (replicating held_out_eval_corrected.json's own
methodology): n_labeled_positive_seen_deduped must match exactly between
the trained-policy rollout and a random-policy rollout over the SAME
training incidents, since which events get *seen* is a fixed property of
the incident windows, not of the policy's decisions. If it doesn't match,
this script stops and reports rather than producing sealable output.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import json
import math
import random
import sys
import bisect
from collections import defaultdict
from pathlib import Path

import torch
import torch.nn as nn
from torch.distributions import Categorical

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
HELD_OUT_PATH = PHASE4_DIR / "held_out_incidents.json"
CHECKPOINT_PATH = PHASE4_DIR / "policy_checkpoint_v2.pt"
OUT_PATH = Path(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_stage2_training_triage_decisions.jsonl"))

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)

STATE_DIM = 40
HIDDEN_DIM = 64
DEFER_MASK_VALUE = -1e9


# ==========================================================================
# Copied verbatim from eval_held_out_corrected.py / _v2.py (confirmed
# identical between the two via diff) -- flatten_state, ActorCritic,
# RandomPolicy, masked_logits.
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


def dedupe_by_event(transitions):
    last_by_node = {}
    for t in transitions:
        last_by_node[t["node_id"]] = t
    return list(last_by_node.values())


# ==========================================================================
# Setup: same pattern as eval_held_out_corrected.py, but pass_id selection
# is TRAINING (all genuine passes minus the 5 held-out), not held-out.
# ==========================================================================
with open(HELD_OUT_PATH, encoding="utf-8") as f:
    held_out_data = json.load(f)
held_out_pass_ids = {e["pass_id"] for e in held_out_data["held_out"]}
print(f"Held-out pass_ids ({len(held_out_pass_ids)}): {sorted(held_out_pass_ids)}")

print("Loading StateBuilder and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

all_genuine_pass_ids = set(events_by_pass.keys())
training_pass_ids = sorted(all_genuine_pass_ids - held_out_pass_ids)
print(f"All genuine pass_ids: {len(all_genuine_pass_ids)}  "
      f"Held-out: {len(held_out_pass_ids)}  Training: {len(training_pass_ids)}")
assert held_out_pass_ids.issubset(all_genuine_pass_ids), "a held-out pass_id has no events at all -- unexpected"
assert not (set(training_pass_ids) & held_out_pass_ids)

all_ids_sorted = sorted(sb.event_time.keys(), key=lambda n: sb.event_time[n])
all_times_sorted = [sb.event_time[n] for n in all_ids_sorted]


def build_incident_sequence(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    if not pos_events:
        return []
    times = [sb.event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


training_sequences = {pid: build_incident_sequence(pid) for pid in training_pass_ids}
n_training_nodes_swept = sum(len(v) for v in training_sequences.values())
print(f"Training incident windows built: {len(training_sequences)}, "
      f"{n_training_nodes_swept} node-occurrences swept in (may include cross-incident overlap)")

# ==========================================================================
# HELD-OUT SAFETY CHECK -- before running any policy or trusting any
# output. Uses the SAME authoritative held-out node definition as every
# Phase 5/6 script (compute_held_out_node_ids(), the window-slice method),
# not a narrower pass_id-only check.
# ==========================================================================
print("\n=== HELD-OUT SAFETY CHECK ===")
held_out_node_ids, held_out_pass_ids_confirm = compute_held_out_node_ids()
assert held_out_pass_ids_confirm == held_out_pass_ids, "held_out_incidents.json and held_out_guard.py disagree on the 5 pass_ids"
guard = HeldOutGuard(held_out_node_ids)

all_training_nodes_used = set()
for pid, seq in training_sequences.items():
    all_training_nodes_used.update(seq)

print(f"Distinct node_ids swept into ANY training incident window: {len(all_training_nodes_used)}")
print(f"Held-out node_id set size (from compute_held_out_node_ids()): {len(held_out_node_ids)}")
try:
    guard.check_not_held_out(all_training_nodes_used)
    print("PASSED: 0 held-out node_ids present in any training incident window. Safe to proceed.")
    held_out_check_passed = True
except RuntimeError as e:
    print(f"*** HELD-OUT BOUNDARY VIOLATION -- STOPPING, NOT PROCEEDING TO ROLLOUT ***\n{e}")
    held_out_check_passed = False

if not held_out_check_passed:
    sys.exit(1)


def collect_incident_rollout(pass_id, policy_net, deterministic=False):
    node_seq = training_sequences[pass_id]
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
# Load checkpoint, run both rollouts over ALL training incidents.
# ==========================================================================
print(f"\nLoading checkpoint from {CHECKPOINT_PATH}...")
ckpt = torch.load(CHECKPOINT_PATH, weights_only=False)
policy_net = ActorCritic(state_dim=ckpt["state_dim"], hidden_dim=ckpt["hidden_dim"])
policy_net.load_state_dict(ckpt["model_state_dict"])
policy_net.eval()
print(f"  Checkpoint trained for {ckpt['n_iterations_run']} iterations (v2)")

random_policy_net = RandomPolicy()

print(f"\n=== Rollout over {len(training_pass_ids)} training incidents ===")
trained_all, random_all = [], []
with torch.no_grad():
    for pid in training_pass_ids:
        trained_traj = collect_incident_rollout(pid, policy_net, deterministic=True)
        random_traj = collect_incident_rollout(pid, random_policy_net, deterministic=False)
        trained_all.extend(trained_traj)
        random_all.extend(random_traj)

print(f"Total raw transitions: trained={len(trained_all)}  random={len(random_all)}")

trained_deduped = dedupe_by_event(trained_all)
random_deduped = dedupe_by_event(random_all)
print(f"Total de-duped (one per event): trained={len(trained_deduped)}  random={len(random_deduped)}")

# ==========================================================================
# CORRECTNESS CHECK -- same pattern as held_out_eval_corrected.json.
# ==========================================================================
print("\n=== Correctness check: n_labeled_positive_seen (fixed data property) ===")
n_labeled_positive_seen_trained = sum(1 for t in trained_deduped if rc.is_labeled_positive(t["node_id"]))
n_labeled_positive_seen_random = sum(1 for t in random_deduped if rc.is_labeled_positive(t["node_id"]))
match = (n_labeled_positive_seen_trained == n_labeled_positive_seen_random)
print(f"  trained={n_labeled_positive_seen_trained}  random={n_labeled_positive_seen_random}  MATCH={match}")

if not match:
    print("\n*** CORRECTNESS CHECK FAILED -- STOPPING. Not writing output, not sealing. ***")
    sys.exit(1)

print("\nCorrectness check PASSED. Writing de-duped trained-policy decision records...")
with open(OUT_PATH, "w", encoding="utf-8") as f:
    for t in sorted(trained_deduped, key=lambda t: t["node_id"]):
        f.write(json.dumps(t, default=str) + "\n")
print(f"Wrote {len(trained_deduped)} records to {OUT_PATH}")

action_counts = defaultdict(int)
for t in trained_deduped:
    action_counts[t["action_name"]] += 1
print(f"Final disposition distribution (deduped): {dict(action_counts)}")
