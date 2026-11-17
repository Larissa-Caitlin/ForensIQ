#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 3b -- Validation of the log1p latency fix.

Re-runs the exact same simulation as Step 3's reward_diagnostics.py (same
seed=42, same policy code, same chronological node order, same resolution
mechanism) against the now-updated reward.py, so the decision sequence
(which node, which action, what raw latency) is bit-for-bit identical to
Step 3's run -- only the reward FORMULA changed. This gives a clean,
directly comparable before/after: "before" numbers are loaded from Step 3's
saved reward_scale_diagnostic.json, "after" numbers are freshly computed
here against the updated reward.py.

Ground truth is touched only via RewardComputer's existing guarded label
store, same boundary as Step 3. This script does not open ground_truth.jsonl
or campaign-manifest.jsonl itself.

DIAGNOSTIC/VALIDATION ONLY -- no RL training loop, policy, or optimizer code.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import random
import sys
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action
from reward import RewardComputer, ALPHA, BETA, GAMMA

BEFORE_PATH = Path(str(FORENSIQ_ROOT / "phase4/reward_scale_diagnostic.json"))
OUT_PATH = Path(str(FORENSIQ_ROOT / "phase4/reward_scale_validation.json"))
random.seed(42)  # identical seed to Step 3 -- reproduces the identical decision sequence

ACTIONS = list(Action)
RESOLUTION_PROB = 0.35


def pct(sorted_vals, p):
    if not sorted_vals:
        return None
    idx = min(int(len(sorted_vals) * p / 100), len(sorted_vals) - 1)
    return sorted_vals[idx]


def percentile_report(vals):
    if not vals:
        return {"count": 0}
    s = sorted(vals)
    return {
        "count": len(s), "min": s[0], "max": s[-1],
        "p25": pct(s, 25), "p50": pct(s, 50), "p75": pct(s, 75),
        "p90": pct(s, 90), "p95": pct(s, 95),
        "mean": sum(s) / len(s),
    }


def choose_action(has_error, weights_normal=(0.55, 0.25, 0.20), weights_error=(0.20, 0.60, 0.20)):
    weights = weights_error if has_error else weights_normal
    return random.choices(ACTIONS, weights=weights)[0]


with open(BEFORE_PATH, encoding="utf-8") as f:
    before = json.load(f)
print(f"Loaded Step 3 'before' results from {BEFORE_PATH}")
print(f"  Before: GAMMA={before['run_config']['current_gamma']}, "
      f"nonzero-latency median={before['gamma_back_calculation']['median_nonzero_latency_seconds']}, "
      f"p95/median ratio={before['normalization_recommendation']['nonzero_latency_p95_over_median_ratio']:.2f}")

print(f"\nAfter (this run): GAMMA={GAMMA}, latency term = GAMMA * log1p(latency_seconds)")

print("\nLoading StateBuilder and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()

all_node_ids = sorted(sb.event_time.keys(), key=lambda n: sb.event_time[n])
print(f"Replaying identical simulation ({len(all_node_ids)} nodes, seed=42) against updated reward.py...")

decisions = []
for i, node_id in enumerate(all_node_ids):
    state = sb.get_state(node_id)
    ec = state["episode_context"]
    has_error = sb._has_error_scalar(node_id) >= 0.5
    action = choose_action(has_error)
    latency = sb.get_latency_seconds(node_id)
    info = rc.compute_reward(node_id, action, ec["episode_type"], latency)
    decisions.append({
        "action": action.name,
        "latency_raw_seconds": info["latency_component"],
        "latency_penalty_term": info["latency_penalty_term"],
        "tp_component": info["tp_component"],
        "fp_component": info["fp_component"],
        "final_reward": info["reward"],
    })
    sb.record_action(node_id, action)

    if sb._deferred and random.random() < RESOLUTION_PROB:
        resolve_id = random.choice(list(sb._deferred.keys()))
        now = sb.event_time[node_id]
        resolve_state = sb.get_state(resolve_id, current_time=now)
        r_ec = resolve_state["episode_context"]
        r_has_error = sb._has_error_scalar(resolve_id) >= 0.5
        r_action = choose_action(r_has_error)
        r_latency = sb.get_latency_seconds(resolve_id, current_time=now)
        r_info = rc.compute_reward(resolve_id, r_action, r_ec["episode_type"], r_latency)
        decisions.append({
            "action": r_action.name,
            "latency_raw_seconds": r_info["latency_component"],
            "latency_penalty_term": r_info["latency_penalty_term"],
            "tp_component": r_info["tp_component"],
            "fp_component": r_info["fp_component"],
            "final_reward": r_info["reward"],
        })
        sb.record_action(resolve_id, r_action, current_time=now)

print(f"Total decisions: {len(decisions)}")

# sanity check: raw latency distribution should be IDENTICAL to Step 3's,
# since the formula change doesn't affect which decisions get made
raw_latencies = [d["latency_raw_seconds"] for d in decisions]
raw_report = percentile_report(raw_latencies)
before_all_actions = before["latency_raw_seconds_by_action"]["ALL_ACTIONS"]
raw_matches_before = (raw_report["count"] == before_all_actions["count"]
                       and raw_report["p50"] == before_all_actions["p50"]
                       and raw_report["max"] == before_all_actions["max"])
print(f"\nRaw latency distribution reproduced identically to Step 3: {raw_matches_before} "
      f"(n={raw_report['count']} vs {before_all_actions['count']}, "
      f"max={raw_report['max']} vs {before_all_actions['max']})")

# ==========================================================================
# NEW (after): distribution of the actual GAMMA-weighted latency penalty
# term now subtracted in the reward formula
# ==========================================================================
print("\n=== AFTER: latency_penalty_term = GAMMA * log1p(latency_seconds) ===")
nonzero_decisions = [d for d in decisions if d["latency_raw_seconds"] > 0]
penalty_all = [d["latency_penalty_term"] for d in decisions]
penalty_nonzero = [d["latency_penalty_term"] for d in nonzero_decisions]

penalty_all_report = percentile_report(penalty_all)
penalty_nonzero_report = percentile_report(penalty_nonzero)

print(f"  ALL decisions       n={penalty_all_report['count']}  "
      f"min={penalty_all_report['min']:.4f}  p50={penalty_all_report['p50']:.4f}  "
      f"p90={penalty_all_report['p90']:.4f}  p95={penalty_all_report['p95']:.4f}  "
      f"max={penalty_all_report['max']:.4f}")
print(f"  NONZERO-latency only n={penalty_nonzero_report['count']}  "
      f"min={penalty_nonzero_report['min']:.4f}  p50={penalty_nonzero_report['p50']:.4f}  "
      f"p75={penalty_nonzero_report['p75']:.4f}  p90={penalty_nonzero_report['p90']:.4f}  "
      f"p95={penalty_nonzero_report['p95']:.4f}  max={penalty_nonzero_report['max']:.4f}")

# confirm zero-latency decisions get exactly zero penalty (log1p(0) == 0)
zero_latency_penalties = [d["latency_penalty_term"] for d in decisions if d["latency_raw_seconds"] == 0]
all_exactly_zero = all(p == 0.0 for p in zero_latency_penalties)
print(f"\n  Zero-latency decisions ({len(zero_latency_penalties)}/{len(decisions)}) "
      f"get exactly zero penalty: {all_exactly_zero}")

# ==========================================================================
# Ratios on the NEW scale, directly comparable to Step 3's 21.7x / 33.0x
# ==========================================================================
print("\n=== Tail-dominance check: new scale vs. Step 3's raw-seconds scale ===")
new_p95_over_median = (penalty_nonzero_report["p95"] / penalty_nonzero_report["p50"]
                        if penalty_nonzero_report["p50"] else None)
new_max_over_median = (penalty_nonzero_report["max"] / penalty_nonzero_report["p50"]
                        if penalty_nonzero_report["p50"] else None)
old_p95_over_median = before["normalization_recommendation"]["nonzero_latency_p95_over_median_ratio"]
old_max_over_median = before["normalization_recommendation"]["nonzero_latency_max_over_median_ratio"]

print(f"  p95/median ratio:  BEFORE (raw seconds) = {old_p95_over_median:.2f}x   "
      f"AFTER (log1p-weighted) = {new_p95_over_median:.2f}x")
print(f"  max/median ratio:  BEFORE (raw seconds) = {old_max_over_median:.2f}x   "
      f"AFTER (log1p-weighted) = {new_max_over_median:.2f}x")

tp_fp_unit = 1.0  # ALPHA*1.0 or BETA*1.0
p95_vs_unit = penalty_nonzero_report["p95"] / tp_fp_unit
max_vs_unit = penalty_nonzero_report["max"] / tp_fp_unit
median_vs_unit = penalty_nonzero_report["p50"] / tp_fp_unit

print(f"\n  Latency penalty as a fraction of one TP/FP unit ({tp_fp_unit}):")
print(f"    median nonzero case: {median_vs_unit:.4f} ({100*median_vs_unit:.1f}%)")
print(f"    p95 case:            {p95_vs_unit:.4f} ({100*p95_vs_unit:.1f}%)")
print(f"    max (worst) case:    {max_vs_unit:.4f} ({100*max_vs_unit:.1f}%)")

TAIL_STILL_DOMINANT_THRESHOLD = 1.0  # if the tail penalty exceeds one full TP/FP unit, it still dominates
tail_still_dominant = max_vs_unit > TAIL_STILL_DOMINANT_THRESHOLD
print(f"\n  Does the worst-case (max) latency penalty still exceed/dominate a full "
      f"TP/FP unit? {tail_still_dominant} (max penalty = {max_vs_unit:.4f}x a TP/FP unit)")
if tail_still_dominant:
    print("  HONEST FINDING: the log1p fix did not fully bound the tail -- GAMMA likely "
          "needs further downward adjustment.")
else:
    print(f"  The tail is now bounded to {max_vs_unit:.1%} of a single TP/FP unit at worst "
          f"observed -- no longer dominant. Still a first calibrated estimate, not "
          f"validated against real training dynamics.")

# ==========================================================================
# Reward distribution comparison (final_reward, before vs after)
# ==========================================================================
final_rewards = [d["final_reward"] for d in decisions]
final_reward_report = percentile_report(final_rewards)
print(f"\n=== final_reward distribution (AFTER) ===")
print(f"  n={final_reward_report['count']}  min={final_reward_report['min']:.4f}  "
      f"p50={final_reward_report['p50']:.4f}  p95={final_reward_report['p95']:.4f}  "
      f"max={final_reward_report['max']:.4f}  mean={final_reward_report['mean']:.4f}")

# ==========================================================================
# Write results
# ==========================================================================
results = {
    "run_config": {
        "seed": 42,
        "resolution_prob": RESOLUTION_PROB,
        "n_decisions_total": len(decisions),
        "alpha": ALPHA, "beta": BETA,
        "gamma_before": before["run_config"]["current_gamma"],
        "gamma_after": GAMMA,
        "formula_before": "GAMMA * latency_seconds (linear)",
        "formula_after": "GAMMA * log1p(latency_seconds)",
    },
    "raw_latency_reproduced_identically": raw_matches_before,
    "zero_latency_gets_exact_zero_penalty": all_exactly_zero,
    "before_raw_seconds_scale": {
        "nonzero_latency_percentiles": before["latency_raw_seconds_by_action"]["NONZERO_ONLY"],
        "p95_over_median_ratio": old_p95_over_median,
        "max_over_median_ratio": old_max_over_median,
        "gamma_times_median": before["gamma_back_calculation"]["current_gamma_times_median_nonzero_latency"],
    },
    "after_log1p_weighted_scale": {
        "latency_penalty_term_all_decisions": penalty_all_report,
        "latency_penalty_term_nonzero_only": penalty_nonzero_report,
        "p95_over_median_ratio": new_p95_over_median,
        "max_over_median_ratio": new_max_over_median,
        "median_as_fraction_of_tp_fp_unit": median_vs_unit,
        "p95_as_fraction_of_tp_fp_unit": p95_vs_unit,
        "max_as_fraction_of_tp_fp_unit": max_vs_unit,
        "tail_still_dominant": tail_still_dominant,
    },
    "final_reward_distribution_after": final_reward_report,
    "note": "GAMMA=0.0117 is a first calibrated estimate derived from Step 3's "
            "diagnostic percentiles, not validated against real training dynamics. "
            "No RL training loop, policy, or optimizer code in this step.",
}

with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)

print(f"\nResults written to {OUT_PATH}")
