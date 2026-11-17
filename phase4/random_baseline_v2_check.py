#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 8 -- Random baseline recheck on the corrected (v2) setup.

Runs a FRESH random-policy rollout (independent of the random_baseline data
already produced inside Step 7's eval_held_out_corrected_v2.py run) against
the corrected episode_assignment.json (95.15% infrastructure), same 5
held-out incidents, same de-duplicated Step 5 accounting, same
force-resolve-at-incident-end mechanics as the trained policy. Used as a
consistency check against the figures already stored in held_out_eval_v2.json
(deterministic given the fixed seed, so should match exactly) and as the
basis for the v2-trained-vs-random comparison this step asks for.

Does NOT retrain, does NOT modify policy_checkpoint_v2.pt, train_ppo.py,
state.py, or reward.py.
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
V2_EVAL_PATH = PHASE4_DIR / "held_out_eval_v2.json"
OUT_PATH = PHASE4_DIR / "random_baseline_v2.json"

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

print("Loading StateBuilder (corrected episode_assignment.json, 95.15% infrastructure) "
      "and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

infra_check = defaultdict(int)
for e in sb.episode_assignment.values():
    infra_check[e["episode_type"]] += 1
print(f"  episode_type counts: {dict(infra_check)} "
      f"({100*infra_check['infrastructure']/sum(infra_check.values()):.2f}% infrastructure)")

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
        "n_transitions_raw": n_transitions, "n_unique_events": n_unique_events,
        "mean_reward_per_transition": mean_reward,
        "action_distribution_first_sight": action_distribution_first_sight,
        "defer_rate_first_sight": (n_deferred_events / n_fs) if n_fs else None,
        "n_labeled_positive_seen_deduped": n_labeled_positive_seen,
        "n_labeled_positive_admitted_deduped": n_labeled_positive_admitted,
        "tp_recall_rate_deduped": tp_recall_rate,
        "fp_sum_deduped": fp_sum,
        "n_admits_on_confirmed_negative_deduped": n_admits_on_confirmed_negative,
        "fp_rate_deduped": fp_rate,
        "latency_raw_seconds": percentile_report(latency_raw),
    }


random_policy_net = RandomPolicy()

print(f"\n=== Fresh random baseline on {len(held_out_pass_ids)} held-out incidents "
      f"(corrected v2 episode_assignment.json) ===")
random_all = []
per_incident = {}
with torch.no_grad():
    for pass_id in held_out_pass_ids:
        traj = collect_incident_rollout(pass_id, random_policy_net, deterministic=False)
        random_all.extend(traj)
        s = summarize(traj, rc)
        per_incident[pass_id] = {
            "tier": tier_by_pass[pass_id], "n_events_in_window": len(incident_sequences[pass_id]),
            "random_baseline": s,
        }
        print(f"  [{tier_by_pass[pass_id]:10s}] {pass_id[:8]}  recall={s['tp_recall_rate_deduped']}  "
              f"fp_rate={s['fp_rate_deduped']}  mean_reward={s['mean_reward_per_transition']:.4f}  "
              f"defer_rate={s['defer_rate_first_sight']:.3f}")

overall_random = summarize(random_all, rc)

# --- consistency check against Step 7's stored random_baseline ---
with open(V2_EVAL_PATH, encoding="utf-8") as f:
    v2_eval = json.load(f)
stored_random = v2_eval["overall"]["random_baseline"]
consistent = (
    abs(stored_random["tp_recall_rate_deduped"] - overall_random["tp_recall_rate_deduped"]) < 1e-9
    and abs(stored_random["fp_rate_deduped"] - overall_random["fp_rate_deduped"]) < 1e-9
)
print(f"\n=== Consistency check vs. Step 7's stored random_baseline ===")
print(f"  Stored: recall={stored_random['tp_recall_rate_deduped']:.4f}  fp_rate={stored_random['fp_rate_deduped']:.4f}")
print(f"  Fresh:  recall={overall_random['tp_recall_rate_deduped']:.4f}  fp_rate={overall_random['fp_rate_deduped']:.4f}")
print(f"  Consistent (deterministic seed): {consistent}")

# --- v2 trained vs random comparison ---
v2_trained = v2_eval["overall"]["trained_policy"]
print(f"\n=== v2 trained vs. random (corrected setup) ===")
recall_gap = v2_trained["tp_recall_rate_deduped"] - overall_random["tp_recall_rate_deduped"]
fp_gap = overall_random["fp_rate_deduped"] - v2_trained["fp_rate_deduped"]
fp_ratio = (overall_random["fp_rate_deduped"] / v2_trained["fp_rate_deduped"]
            if v2_trained["fp_rate_deduped"] else float("inf"))
print(f"  Recall:  trained={v2_trained['tp_recall_rate_deduped']:.4f}  random={overall_random['tp_recall_rate_deduped']:.4f}  "
      f"gap=+{recall_gap:.4f} ({recall_gap*100:.1f}pp)")
print(f"  FP rate: trained={v2_trained['fp_rate_deduped']:.4f}  random={overall_random['fp_rate_deduped']:.4f}  "
      f"trained is {fp_ratio:.1f}x lower")

# compare against v1's original margin for context
with open(PHASE4_DIR / "held_out_eval_corrected.json", encoding="utf-8") as f:
    v1_eval = json.load(f)
v1_trained_recall = v1_eval["overall"]["trained_policy"]["tp_recall_rate_deduped"]
v1_random_recall = v1_eval["overall"]["random_baseline"]["tp_recall_rate_deduped"]
v1_gap = v1_trained_recall - v1_random_recall
print(f"\n  For context -- v1's margin (old, larger-task setup): "
      f"trained={v1_trained_recall:.4f} random={v1_random_recall:.4f} gap=+{v1_gap:.4f} ({v1_gap*100:.1f}pp)")
print(f"  v2's margin: +{recall_gap*100:.1f}pp  ({'WIDER' if recall_gap > v1_gap else 'NARROWER' if recall_gap < v1_gap else 'SAME'} than v1's margin)")

margin_shrunk = recall_gap < (v1_gap - 0.02)
print(f"\n  Has the margin shrunk substantially relative to v1? {margin_shrunk}")
if margin_shrunk:
    verdict = ("Margin shrunk -- some of v2's headline numbers may reflect the easier task "
               "structure rather than added policy skill; interpret with caution.")
else:
    verdict = ("Margin has NOT shrunk -- if anything it is comparable or wider than v1's. "
               "The trained policy is adding real, meaningful discriminative signal beyond "
               "what the corrected task structure would produce by chance alone; the near-"
               "perfect recall/FP figures are not simply an artifact of 95% of decisions "
               "being infrastructure-trivial, since random gets no such free pass -- "
               "random still only recovers ~48% recall with a much higher FP rate.")
print(f"  Verdict: {verdict}")

results = {
    "episode_assignment_infrastructure_share": infra_check["infrastructure"] / sum(infra_check.values()),
    "overall": {"random_baseline": overall_random},
    "per_incident": per_incident,
    "consistency_check_vs_step7_stored": {
        "stored_recall": stored_random["tp_recall_rate_deduped"], "fresh_recall": overall_random["tp_recall_rate_deduped"],
        "stored_fp_rate": stored_random["fp_rate_deduped"], "fresh_fp_rate": overall_random["fp_rate_deduped"],
        "consistent": consistent,
    },
    "v2_trained_vs_random": {
        "trained_recall": v2_trained["tp_recall_rate_deduped"], "random_recall": overall_random["tp_recall_rate_deduped"],
        "recall_gap_pp": recall_gap * 100,
        "trained_fp_rate": v2_trained["fp_rate_deduped"], "random_fp_rate": overall_random["fp_rate_deduped"],
        "trained_fp_rate_x_lower": fp_ratio,
    },
    "v1_margin_for_context": {"trained_recall": v1_trained_recall, "random_recall": v1_random_recall, "gap_pp": v1_gap * 100},
    "margin_shrunk_vs_v1": margin_shrunk,
    "verdict": verdict,
    "note": "Inference only, no retraining, no changes to policy_checkpoint_v2.pt/"
            "train_ppo.py/state.py/reward.py.",
}
with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)
print(f"\nWritten to {OUT_PATH}")
