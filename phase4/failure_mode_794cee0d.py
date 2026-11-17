#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 6 -- Characterize the 794cee0d failure mode.

DIAGNOSTIC ONLY. No retraining, no changes to train_ppo.py/state.py/reward.py.
Loads the existing policy_checkpoint.pt and runs inference-only rollouts
(same pattern as eval_held_out_corrected.py) to answer Task 3/4; Tasks 1/2
are pure read-only comparisons of existing artifacts (graph.pt,
episode_assignment.json, nodes_api_action.jsonl).

Ground truth accessed only via reward.py's existing RewardComputer.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.distributions import Categorical

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action
from reward import RewardComputer

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
OUT_PATH = PHASE4_DIR / "failure_mode_794cee0d.json"

TARGET_PASS_ID = "794cee0d-1793-4b40-a1b8-9444b007b097"
SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)

STATE_DIM = 40
HIDDEN_DIM = 64
DEFER_MASK_VALUE = -1e9

FEATURE_NAMES_21 = (
    ["ua_cat_" + c for c in ("terraform", "aws_cli", "ssm_agent", "stratus_direct",
                              "aws_internal", "other_unclassified", "__unknown__")]
    + ["is_in_instance_execution", "has_error"]
    + ["aws_region_" + str(i) for i in range(3)]
    + ["event_category_" + str(i) for i in range(3)]
    + ["read_only"]
    + ["sin_hour", "cos_hour", "sin_dow", "cos_dow"]
    + ["has_next_context_in21"]
)
assert len(FEATURE_NAMES_21) == 21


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


def masked_logits(logits, mask_defer):
    if not mask_defer:
        return logits
    out = logits.clone()
    out[..., Action.DEFER] = DEFER_MASK_VALUE
    return out


print("Loading StateBuilder, RewardComputer, tier metadata, held-out split...")
sb = StateBuilder()
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

with open(PHASE1_DIR / "formal-pass-ids.json", encoding="utf-8") as f:
    tier_map_raw = json.load(f)
tier_by_pass = {}
for tier, ids in tier_map_raw.items():
    for pid in ids:
        tier_by_pass[pid] = tier
all_pass_ids = set(tier_by_pass.keys())

with open(PHASE4_DIR / "held_out_incidents.json", encoding="utf-8") as f:
    held_out_data = json.load(f)
held_out_pass_ids = {e["pass_id"] for e in held_out_data["held_out"]}
training_pass_ids = sorted(all_pass_ids - held_out_pass_ids)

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


target_seq = build_incident_sequence(TARGET_PASS_ID)
training_seqs = {pid: build_incident_sequence(pid) for pid in training_pass_ids}
training_pool = [nid for seq in training_seqs.values() for nid in seq]
print(f"794cee0d window: {len(target_seq)} events. Training pool: {len(training_pool)} events "
      f"across {len(training_pass_ids)} incidents.")

# raw event_name / event_source (not in the 21-dim x tensor -- separate embedding fields)
raw_fields = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] not in raw_fields:
            raw_fields[r["node_id"]] = {"event_name": r["event_name"], "event_source": r["event_source"]}

with open(PHASE4_DIR / "episode_assignment.json", encoding="utf-8") as f:
    episode_assignment = json.load(f)

# ==========================================================================
# TASK 1: 21-dim event feature + has_next_context distribution comparison
# ==========================================================================
print("\n=== TASK 1: Feature distribution comparison (794cee0d vs. 19 training incidents) ===")

x_full = torch.load(PHASE3_DIR / "graph.pt", weights_only=False)["api_action"].x
with open(PHASE3_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    node_id_to_idx = json.load(f)


def feature_matrix(node_ids):
    idxs = [node_id_to_idx[n] for n in node_ids]
    return x_full[idxs]


target_x = feature_matrix(target_seq)
training_x = feature_matrix(training_pool)

target_mean = target_x.mean(dim=0)
train_mean = training_x.mean(dim=0)
train_std = training_x.std(dim=0)

deviations = []
for i, name in enumerate(FEATURE_NAMES_21):
    tm, gm, gs = target_mean[i].item(), train_mean[i].item(), train_std[i].item()
    abs_diff = tm - gm
    z = abs_diff / gs if gs > 1e-6 else None
    deviations.append({
        "feature": name, "incident_mean": tm, "training_mean": gm,
        "training_std": gs, "abs_diff": abs_diff, "z_score": z,
    })

# has_next_context (surfaced separately from the 21-dim vector)
target_hnc = statistics.mean(sb._has_next_context_scalar(n) for n in target_seq)
train_hnc = statistics.mean(sb._has_next_context_scalar(n) for n in training_pool)
train_hnc_std = statistics.pstdev(sb._has_next_context_scalar(n) for n in training_pool)
deviations.append({
    "feature": "has_next_context_scalar", "incident_mean": target_hnc,
    "training_mean": train_hnc, "training_std": train_hnc_std,
    "abs_diff": target_hnc - train_hnc,
    "z_score": (target_hnc - train_hnc) / train_hnc_std if train_hnc_std > 1e-6 else None,
})

ranked = sorted(
    [d for d in deviations if d["z_score"] is not None],
    key=lambda d: abs(d["z_score"]), reverse=True
)
print("Top feature deviations (|z-score|, incident mean vs training mean):")
for d in ranked[:5]:
    print(f"  {d['feature']:32s} z={d['z_score']:+7.2f}  incident={d['incident_mean']:.4f}  "
          f"training={d['training_mean']:.4f} (+/-{d['training_std']:.4f})")

near_constant = [d for d in deviations if d["z_score"] is None and abs(d["abs_diff"]) > 0.01]
if near_constant:
    print("\nNear-constant-in-training features with a nonzero incident difference "
          "(no z-score possible, reported by raw diff instead):")
    for d in near_constant:
        print(f"  {d['feature']:32s} incident={d['incident_mean']:.4f}  training={d['training_mean']:.4f}  "
              f"diff={d['abs_diff']:+.4f}")

# event_name / event_source (categorical, not in the 21-dim tensor)
print("\n--- event_name / event_source distribution ---")
target_names = Counter(raw_fields[n]["event_name"] for n in target_seq)
train_names = Counter(raw_fields[n]["event_name"] for n in training_pool)
target_sources = Counter(raw_fields[n]["event_source"] for n in target_seq)
train_sources = Counter(raw_fields[n]["event_source"] for n in training_pool)

def top_share(counter, n):
    if not n:
        return None, None
    val, cnt = counter.most_common(1)[0]
    return val, cnt / n

t_name, t_name_share = top_share(target_names, len(target_seq))
tr_name, tr_name_share = top_share(train_names, len(training_pool))
print(f"  794cee0d dominant event_name: '{t_name}' ({t_name_share:.1%} of its events)")
print(f"  Training dominant event_name: '{tr_name}' ({tr_name_share:.1%} of training pool)")
# how common is 794cee0d's dominant event_name within the training pool specifically?
t_name_share_in_training = train_names.get(t_name, 0) / len(training_pool)
print(f"  '{t_name}' share WITHIN training pool: {t_name_share_in_training:.1%} "
      f"(794cee0d is {t_name_share/t_name_share_in_training if t_name_share_in_training else float('inf'):.1f}x "
      f"more concentrated in it, if finite)")

t_src, t_src_share = top_share(target_sources, len(target_seq))
tr_src, tr_src_share = top_share(train_sources, len(training_pool))
print(f"  794cee0d dominant event_source: '{t_src}' ({t_src_share:.1%})")
print(f"  Training dominant event_source: '{tr_src}' ({tr_src_share:.1%})")

# ==========================================================================
# TASK 2: episode/actor-group structural comparison
# ==========================================================================
print("\n=== TASK 2: Episode/actor-group structure ===")


def episode_type_mix(node_ids):
    c = Counter(episode_assignment[n]["episode_type"] for n in node_ids)
    total = len(node_ids)
    return {k: v / total for k, v in c.items()}, c


target_type_mix, target_type_counts = episode_type_mix(target_seq)
train_type_mix, train_type_counts = episode_type_mix(training_pool)
print(f"  794cee0d episode_type mix: {target_type_mix}  (counts: {dict(target_type_counts)})")
print(f"  Training episode_type mix: {train_type_mix}")

def actor_group_label(node_id):
    return episode_assignment[node_id]["episode_id"].split("_ep")[0]


target_groups = Counter(actor_group_label(n) for n in target_seq)
train_groups = Counter(actor_group_label(n) for n in training_pool)
n_target_groups = len(target_groups)
n_train_groups = len(train_groups)
print(f"\n  794cee0d spans {n_target_groups} distinct actor-groups (InferredEpisode grp label)")
print(f"  Training pool spans {n_train_groups} distinct actor-groups")

print("\n  794cee0d's actor-groups, share of its events, and their prevalence in training:")
target_group_detail = []
for grp, cnt in target_groups.most_common():
    share_in_target = cnt / len(target_seq)
    train_cnt = train_groups.get(grp, 0)
    share_in_training = train_cnt / len(training_pool) if training_pool else 0
    novel_to_training = train_cnt == 0
    target_group_detail.append({
        "group": grp, "count_in_794cee0d": cnt, "share_in_794cee0d": share_in_target,
        "count_in_training_pool": train_cnt, "share_in_training_pool": share_in_training,
        "absent_from_training": novel_to_training,
    })
    flag = " *** NEVER SEEN IN TRAINING ***" if novel_to_training else ""
    print(f"    {grp:8s} n={cnt:4d} ({share_in_target:5.1%} of incident)  "
          f"training_n={train_cnt:5d} ({share_in_training:5.1%} of training pool){flag}")

n_episodes_target = len(set(episode_assignment[n]["episode_id"] for n in target_seq))
print(f"\n  794cee0d spans {n_episodes_target} distinct InferredEpisode episode_ids "
      f"(vs {len(target_groups)} actor-groups -- {n_episodes_target/len(target_groups):.1f} episodes/group)")

# ==========================================================================
# Load trained checkpoint (inference only, for Tasks 3 & 4)
# ==========================================================================
print(f"\nLoading policy_checkpoint.pt for inference-only Task 3/4 checks...")
ckpt = torch.load(PHASE4_DIR / "policy_checkpoint.pt", weights_only=False)
policy_net = ActorCritic(state_dim=ckpt["state_dim"], hidden_dim=ckpt["hidden_dim"])
policy_net.load_state_dict(ckpt["model_state_dict"])
policy_net.eval()


def rollout_with_probs(pass_id, node_seq):
    """Like collect_incident_rollout, but also records full softmax action
    probabilities per first-sight decision, for Task 3's confidence check."""
    sb.reset_episode_bookkeeping()
    transitions = []

    def step(node_id, current_time, defer_allowed):
        state = sb.get_state(node_id, current_time=current_time)
        state_vec = flatten_state(state)
        with torch.no_grad():
            logits, value = policy_net(state_vec.unsqueeze(0))
        logits = logits.squeeze(0)
        eff_logits = masked_logits(logits, mask_defer=not defer_allowed)
        probs = F.softmax(eff_logits, dim=-1)
        action_idx = torch.argmax(eff_logits)
        action = Action(action_idx.item())
        latency = sb.get_latency_seconds(node_id, current_time=current_time)
        info = rc.compute_reward(node_id, action, state["episode_context"]["episode_type"], latency)
        sb.record_action(node_id, action, current_time=current_time)
        transitions.append({
            "node_id": node_id, "action_name": action.name,
            "probs": {a.name: probs[a.value].item() for a in Action},
            "reward": info["reward"], "tp_component": info["tp_component"],
            "fp_component": info["fp_component"], "latency_raw": info["latency_component"],
            "is_resolution": not defer_allowed,
            "labeled_positive": info["labeled_positive"],
        })

    for node_id in node_seq:
        step(node_id, sb.event_time[node_id], defer_allowed=True)
    if sb._deferred and node_seq:
        now = sb.event_time[node_seq[-1]]
        for node_id in list(sb._deferred.keys()):
            step(node_id, now, defer_allowed=False)
    return transitions


# ==========================================================================
# TASK 3: policy confidence check on 794cee0d's first-sight DEFER decisions
# ==========================================================================
print("\n=== TASK 3: Policy confidence on first-sight DEFER decisions (794cee0d) ===")
target_transitions = rollout_with_probs(TARGET_PASS_ID, target_seq)
first_sight_defers = [t for t in target_transitions if not t["is_resolution"] and t["action_name"] == "DEFER"]
print(f"  {len(first_sight_defers)} / {len(target_seq)} first-sight decisions were DEFER "
      f"({len(first_sight_defers)/len(target_seq):.1%})")

sample = first_sight_defers[:15]
defer_probs = [t["probs"]["DEFER"] for t in first_sight_defers]
mean_defer_prob = sum(defer_probs) / len(defer_probs) if defer_probs else None
high_confidence_count = sum(1 for p in defer_probs if p > 0.80)
print(f"  Mean DEFER probability across all {len(defer_probs)} first-sight defers: "
      f"{mean_defer_prob:.4f}" if mean_defer_prob else "  n/a")
print(f"  Decisions with DEFER probability > 0.80: {high_confidence_count}/{len(defer_probs)} "
      f"({high_confidence_count/len(defer_probs):.1%})" if defer_probs else "")
print(f"\n  Sample of {len(sample)} first-sight DEFER decisions, full action probabilities:")
for t in sample:
    p = t["probs"]
    print(f"    {t['node_id'][:8]}  ADMIT={p['ADMIT']:.3f}  DEFER={p['DEFER']:.3f}  "
          f"DISCARD={p['DISCARD']:.3f}  labeled_positive={t['labeled_positive']}")

confidence_verdict = "confident_learned_rule" if (mean_defer_prob and mean_defer_prob > 0.80) else \
    "low_confidence_near_uniform" if (mean_defer_prob and mean_defer_prob < 0.50) else "moderate_confidence"
print(f"\n  Verdict: {confidence_verdict}")

# ==========================================================================
# TASK 4: cross-check -- do training incidents sharing 794cee0d's dominant
# actor-group(s) show similar defer-heavy/collapsed behavior?
# ==========================================================================
print("\n=== TASK 4: Cross-check against training incidents sharing the same actor-group(s) ===")

# which training incidents touch 794cee0d's dominant actor-group(s)?
dominant_groups = [g["group"] for g in target_group_detail[:2] if not g["absent_from_training"]]
print(f"  794cee0d's dominant actor-group(s) also present in training: {dominant_groups}")

training_incident_group_membership = {}
for pid, seq in training_seqs.items():
    groups_in_incident = set(actor_group_label(n) for n in seq)
    training_incident_group_membership[pid] = groups_in_incident

matching_training_incidents = [
    pid for pid, groups in training_incident_group_membership.items()
    if any(g in groups for g in dominant_groups)
]
print(f"  Training incidents sharing >=1 of these group(s): {len(matching_training_incidents)} "
      f"/ {len(training_pass_ids)}")

cross_check_results = {}
if matching_training_incidents:
    print(f"\n  Running inference-only rollouts on matching training incidents "
          f"(checkpoint unchanged, no training):")
    for pid in matching_training_incidents:
        seq = training_seqs[pid]
        traj = rollout_with_probs(pid, seq)
        first_sight = [t for t in traj if not t["is_resolution"]]
        n_fs = len(first_sight)
        defer_count = sum(1 for t in first_sight if t["action_name"] == "DEFER")
        defer_rate = defer_count / n_fs if n_fs else None

        # de-duplicated recall/FP for this training incident under current policy
        last_by_node = {}
        for t in traj:
            last_by_node[t["node_id"]] = t
        deduped = list(last_by_node.values())
        n_pos = sum(1 for t in deduped if t["labeled_positive"])
        n_pos_admitted = sum(1 for t in deduped if t["labeled_positive"] and t["action_name"] == "ADMIT")
        recall = n_pos_admitted / n_pos if n_pos else None
        fp_sum = sum(t["fp_component"] for t in deduped)
        n_admit_neg = sum(1 for t in deduped if t["action_name"] == "ADMIT" and not t["labeled_positive"])
        fp_rate = fp_sum / n_admit_neg if n_admit_neg else None

        cross_check_results[pid] = {
            "tier": tier_by_pass[pid], "n_events": len(seq),
            "defer_rate_first_sight": defer_rate, "tp_recall": recall, "fp_rate": fp_rate,
            "shares_groups": sorted(g for g in dominant_groups if g in training_incident_group_membership[pid]),
        }
        print(f"    {tier_by_pass[pid]:10s} {pid[:8]}  defer_rate={defer_rate:.3f}  "
              f"recall={recall}  fp_rate={fp_rate}  shares={cross_check_results[pid]['shares_groups']}")

    similar_collapse = [pid for pid, r in cross_check_results.items()
                         if r["defer_rate_first_sight"] and r["defer_rate_first_sight"] > 0.80]
    print(f"\n  Training incidents also showing >80% first-sight defer rate: {len(similar_collapse)} "
          f"/ {len(matching_training_incidents)}")
    if similar_collapse:
        cross_check_verdict = "known_but_unlogged_pattern"
        print("  -> The same actor-group(s) DO trigger similar defer-heavy behavior in training "
              "incidents too -- this looks like a systematic pattern, not isolated to 794cee0d.")
    else:
        cross_check_verdict = "novel_to_held_out"
        print("  -> Training incidents sharing the same actor-group(s) do NOT show similarly "
              "collapsed behavior -- 794cee0d's collapse does not simply track group identity.")
else:
    cross_check_verdict = "no_matching_training_incidents"
    print("  No training incidents share 794cee0d's dominant actor-group(s) at all -- "
          "cannot cross-check via this route.")

print(f"\n  Cross-check verdict: {cross_check_verdict}")

# ==========================================================================
# Bottom line
# ==========================================================================
print("\n=== BOTTOM LINE ===")
top_z = ranked[0] if ranked else None
if cross_check_verdict == "known_but_unlogged_pattern":
    bottom_line = "b_systematic_blind_spot"
    bottom_line_text = (
        "Systematic blind spot the training data underrepresents. The same actor-group(s) "
        "dominant in 794cee0d also appear in training incidents, and those training incidents "
        "show similarly heavy first-sight deferral -- this is a pattern the policy learned "
        "consistently, not a one-off fluke of this specific held-out incident."
    )
elif cross_check_verdict == "novel_to_held_out" and confidence_verdict == "confident_learned_rule":
    bottom_line = "a_isolated_edge_case"
    bottom_line_text = (
        "Looks like a rare, isolated edge case. The policy is confidently (not uncertainly) "
        "choosing DEFER on 794cee0d's events -- suggesting a specific learned rule fired -- but "
        "training incidents sharing the same actor-group(s) do NOT reproduce the collapse, so "
        "whatever triggered it appears specific to this incident's exact event pattern rather "
        "than a general blind spot."
    )
elif confidence_verdict == "low_confidence_near_uniform":
    bottom_line = "c_inconclusive_low_confidence"
    bottom_line_text = (
        "Inconclusive, but leaning toward genuine uncertainty rather than a learned rule: the "
        "policy's DEFER probability on 794cee0d's events is not strongly confident, suggesting "
        "the network doesn't have a clear signal for this input pattern (underrepresented "
        "region of state space) rather than having confidently learned 'always defer here'."
    )
else:
    bottom_line = "c_inconclusive"
    bottom_line_text = (
        "Inconclusive with current data -- the evidence doesn't cleanly support either a "
        "confidently-learned isolated rule or a systematic cross-incident pattern. Needs more "
        "targeted follow-up before concluding either way."
    )
print(f"  [{bottom_line}] {bottom_line_text}")

# ==========================================================================
# Write results
# ==========================================================================
results = {
    "target_pass_id": TARGET_PASS_ID,
    "target_incident_size": len(target_seq),
    "training_pool_size": len(training_pool),
    "task1_feature_deviations": {
        "top_5_ranked_by_zscore": ranked[:5],
        "near_constant_features_with_diff": near_constant,
        "event_name": {
            "794cee0d_dominant": t_name, "794cee0d_share": t_name_share,
            "training_dominant": tr_name, "training_share": tr_name_share,
            "794cee0d_dominant_share_within_training_pool": t_name_share_in_training,
        },
        "event_source": {
            "794cee0d_dominant": t_src, "794cee0d_share": t_src_share,
            "training_dominant": tr_src, "training_share": tr_src_share,
        },
    },
    "task2_episode_structure": {
        "episode_type_mix_794cee0d": target_type_mix,
        "episode_type_mix_training": train_type_mix,
        "n_actor_groups_794cee0d": n_target_groups,
        "n_actor_groups_training_pool": n_train_groups,
        "n_inferred_episodes_794cee0d": n_episodes_target,
        "actor_group_detail": target_group_detail,
    },
    "task3_policy_confidence": {
        "n_first_sight_defers": len(first_sight_defers),
        "n_first_sight_total": len(target_seq),
        "first_sight_defer_rate": len(first_sight_defers) / len(target_seq),
        "mean_defer_probability": mean_defer_prob,
        "n_high_confidence_defers_over_0.80": high_confidence_count,
        "sample_probabilities": [
            {"node_id": t["node_id"], "probs": t["probs"], "labeled_positive": t["labeled_positive"]}
            for t in sample
        ],
        "verdict": confidence_verdict,
    },
    "task4_cross_check": {
        "dominant_groups_checked": dominant_groups,
        "matching_training_incidents": cross_check_results,
        "verdict": cross_check_verdict,
    },
    "bottom_line": {"category": bottom_line, "text": bottom_line_text},
    "note": "Diagnostic only -- no retraining, no fixes, no code changes to "
            "train_ppo.py/state.py/reward.py.",
}

with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)
print(f"\nWritten to {OUT_PATH}")
