#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 3 -- Reward Scale Diagnostic.

Wrapper around state.py / reward.py, not a modification of either --
reward.py's compute_reward() already returns tp_component, fp_component,
and latency_component (== latency_raw_seconds, pre-gamma) separately, so no
change to its core logic was needed for Task 1. This script just runs a
large, realistic batch through the existing verified pipeline and collects
those components for percentile analysis.

Ground truth is touched only via RewardComputer's already-guarded label
store (loaded once inside GroundTruthGuard(allow=["ground_truth.jsonl"]) in
reward.py's __init__) -- this script never opens ground_truth.jsonl or
campaign-manifest.jsonl itself.

DIAGNOSTIC ONLY. Does not change ALPHA/BETA/GAMMA in reward.py. The
admit/defer/discard policy below is a simple seeded heuristic used purely to
generate a realistic, varied MIX of decisions and dwell times for
measurement purposes -- it is not a trained policy and must not be mistaken
for one.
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

OUT_PATH = Path(str(FORENSIQ_ROOT / "phase4/reward_scale_diagnostic.json"))
random.seed(42)  # reproducible diagnostic run

ACTIONS = list(Action)
RESOLUTION_PROB = 0.35  # per step, probability of resolving one deferred item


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


print("Loading StateBuilder and RewardComputer...")
sb = StateBuilder()
rc = RewardComputer()
n_positive = sum(1 for v in rc._labels.values() if v)
print(f"  {len(sb.node_id_to_idx)} nodes indexed")
print(f"  {n_positive} / {len(rc._labels)} labeled-positive events "
      f"({100*n_positive/len(rc._labels):.2f}% base rate, via reward.py's guarded label store)")

all_node_ids = sorted(sb.event_time.keys(), key=lambda n: sb.event_time[n])
print(f"\nProcessing all {len(all_node_ids)} nodes in full chronological order "
      f"(first-sight decisions), with probabilistic resolution of previously "
      f"deferred items using real subsequent event timestamps as 'now'...")

decisions = []  # each: dict of action/latency/components/episode_type/is_resolution
episode_ids_touched = set()  # every distinct episode_id seen in this run
episode_positive = defaultdict(bool)  # episode_id -> contains >=1 labeled-positive event

for i, node_id in enumerate(all_node_ids):
    state = sb.get_state(node_id)
    ec = state["episode_context"]
    has_error = sb._has_error_scalar(node_id) >= 0.5
    action = choose_action(has_error)
    latency = sb.get_latency_seconds(node_id)
    info = rc.compute_reward(node_id, action, ec["episode_type"], latency)

    episode_ids_touched.add(ec["episode_id"])
    if info["labeled_positive"]:
        episode_positive[ec["episode_id"]] = True

    decisions.append({
        "action": action.name,
        "latency_raw_seconds": latency,
        "tp_component": info["tp_component"],
        "fp_component": info["fp_component"],
        "final_reward": info["reward"],
        "episode_type": ec["episode_type"],
        "episode_id": ec["episode_id"],
        "is_resolution": False,
        "labeled_positive": info["labeled_positive"],
    })
    sb.record_action(node_id, action)

    # occasionally resolve a random currently-deferred item using this
    # node's real event_time as "now" -- a genuine later timestamp from the
    # actual event stream, not a synthetic offset
    if sb._deferred and random.random() < RESOLUTION_PROB:
        resolve_id = random.choice(list(sb._deferred.keys()))
        now = sb.event_time[node_id]
        resolve_state = sb.get_state(resolve_id, current_time=now)
        r_ec = resolve_state["episode_context"]
        r_has_error = sb._has_error_scalar(resolve_id) >= 0.5
        r_action = choose_action(r_has_error)  # can re-defer (extends dwell) or resolve
        r_latency = sb.get_latency_seconds(resolve_id, current_time=now)
        r_info = rc.compute_reward(resolve_id, r_action, r_ec["episode_type"], r_latency)

        episode_ids_touched.add(r_ec["episode_id"])
        if r_info["labeled_positive"]:
            episode_positive[r_ec["episode_id"]] = True

        decisions.append({
            "action": r_action.name,
            "latency_raw_seconds": r_latency,
            "tp_component": r_info["tp_component"],
            "fp_component": r_info["fp_component"],
            "final_reward": r_info["reward"],
            "episode_type": r_ec["episode_type"],
            "episode_id": r_ec["episode_id"],
            "is_resolution": True,
            "labeled_positive": r_info["labeled_positive"],
        })
        sb.record_action(resolve_id, r_action, current_time=now)

print(f"Total decisions simulated: {len(decisions)} "
      f"({sum(1 for d in decisions if not d['is_resolution'])} first-sight, "
      f"{sum(1 for d in decisions if d['is_resolution'])} resolution)")

n_episodes_with_positive = sum(1 for v in episode_positive.values() if v)
print(f"Distinct episodes touched: {len(episode_ids_touched)}, of which "
      f"{n_episodes_with_positive} ({100*n_episodes_with_positive/len(episode_ids_touched):.1f}%) "
      f"contain >=1 labeled-positive event (\"attack-containing\" episodes -- "
      f"the closest available proxy for incident type without touching "
      f"campaign-manifest.jsonl for per-technique labels, which this step "
      f"does not access)")

# ==========================================================================
# TASK 2: distributions
# ==========================================================================
print("\n=== Latency distribution by action type (raw seconds, pre-gamma) ===")
latency_by_action = defaultdict(list)
for d in decisions:
    latency_by_action[d["action"]].append(d["latency_raw_seconds"])

latency_reports = {}
for action_name in ("ADMIT", "DEFER", "DISCARD"):
    vals = latency_by_action.get(action_name, [])
    report = percentile_report(vals)
    latency_reports[action_name] = report
    nz = [v for v in vals if v > 0]
    print(f"  {action_name:8s} n={report.get('count',0):6d}  "
          f"min={report.get('min')}  p50={report.get('p50')}  p90={report.get('p90')}  "
          f"p95={report.get('p95')}  max={report.get('max')}  "
          f"(nonzero: {len(nz)}/{len(vals)} = {100*len(nz)/len(vals) if vals else 0:.1f}%)")

all_latencies = [d["latency_raw_seconds"] for d in decisions]
nonzero_latencies = [v for v in all_latencies if v > 0]
latency_reports["ALL_ACTIONS"] = percentile_report(all_latencies)
latency_reports["NONZERO_ONLY"] = percentile_report(nonzero_latencies)
print(f"\n  ALL_ACTIONS  n={len(all_latencies)}  p50={latency_reports['ALL_ACTIONS']['p50']}  "
      f"p90={latency_reports['ALL_ACTIONS']['p90']}  "
      f"(most decisions are immediate first-sight, latency=0 -- "
      f"{100*len(nonzero_latencies)/len(all_latencies):.1f}% are nonzero)")
print(f"  NONZERO_ONLY n={len(nonzero_latencies)}  p50={latency_reports['NONZERO_ONLY']['p50']}  "
      f"p90={latency_reports['NONZERO_ONLY']['p90']}  p95={latency_reports['NONZERO_ONLY']['p95']}  "
      f"max={latency_reports['NONZERO_ONLY']['max']}  "
      f"(the population actually relevant to gamma calibration)")

print("\n=== tp_component / fp_component distributions ===")
admit_decisions = [d for d in decisions if d["action"] == "ADMIT"]
n_admit = len(admit_decisions)
n_admit_labeled = sum(1 for d in admit_decisions if d["labeled_positive"])
n_admit_tp = sum(1 for d in admit_decisions if d["tp_component"] == 1.0)
n_admit_fp = sum(1 for d in admit_decisions if d["fp_component"] == 1.0)
n_admit_excluded_infra = sum(1 for d in admit_decisions
                              if d["episode_type"] == "infrastructure" and d["tp_component"] == 0.0
                              and d["fp_component"] == 0.0 and not d["labeled_positive"])
print(f"  ADMIT decisions: {n_admit}")
print(f"    tp_component==1.0 (true positives, ALPHA applies): {n_admit_tp} "
      f"({100*n_admit_tp/n_admit:.2f}% of admits)" if n_admit else "")
print(f"    fp_component==1.0 (false positives, BETA applies): {n_admit_fp} "
      f"({100*n_admit_fp/n_admit:.2f}% of admits)" if n_admit else "")
print(f"    admits on labeled-positive events seen at all: {n_admit_labeled}")
n_total_labeled_seen = sum(1 for d in decisions if d["labeled_positive"])
print(f"  Labeled-positive decisions encountered across the whole run: {n_total_labeled_seen} "
      f"({100*n_total_labeled_seen/len(decisions):.2f}% of all {len(decisions)} decisions -- "
      f"compare to the {100*n_positive/len(rc._labels):.2f}% true base rate)")

# ==========================================================================
# TASK 2: back-calculate a scale-matched gamma from the real percentiles
# ==========================================================================
print("\n=== Scale-matched GAMMA back-calculation ===")
# The binary TP/FP terms contribute exactly ALPHA*1.0 or BETA*1.0 (both
# currently 1.0) when they fire. We back-calculate the GAMMA that would make
# a "typical" nonzero latency penalty comparable to that unit, at two
# candidate target ratios: full parity (latency as strong as a TP/FP event)
# and a minor-shaping ratio (latency at ~10% weight, matching the apparent
# original intent of GAMMA=0.1 being "smaller").
median_nonzero_latency = latency_reports["NONZERO_ONLY"]["p50"]
p75_nonzero_latency = latency_reports["NONZERO_ONLY"]["p75"]

gamma_recommendations = {}
if median_nonzero_latency:
    gamma_recommendations["gamma_for_full_parity_at_median"] = round(1.0 / median_nonzero_latency, 6)
    gamma_recommendations["gamma_for_minor_shaping_10pct_at_median"] = round(0.1 / median_nonzero_latency, 6)
if p75_nonzero_latency:
    gamma_recommendations["gamma_for_full_parity_at_p75"] = round(1.0 / p75_nonzero_latency, 6)
    gamma_recommendations["gamma_for_minor_shaping_10pct_at_p75"] = round(0.1 / p75_nonzero_latency, 6)

print(f"  Current GAMMA in reward.py: {GAMMA} (unchanged by this step)")
print(f"  Median nonzero latency: {median_nonzero_latency}s, p75: {p75_nonzero_latency}s")
for k, v in gamma_recommendations.items():
    print(f"  {k}: {v}")
print(f"  For comparison, current GAMMA={GAMMA} * median_nonzero_latency={median_nonzero_latency} "
      f"= {GAMMA * median_nonzero_latency if median_nonzero_latency else 'n/a'} "
      f"(vs. a TP/FP unit of {ALPHA} / {BETA})")

# ==========================================================================
# TASK 2: normalize vs. rescale recommendation, from the observed shape
# ==========================================================================
print("\n=== Normalization vs. rescale recommendation ===")
s = sorted(nonzero_latencies)
skew_ratio = (s[-1] / latency_reports["NONZERO_ONLY"]["p50"]) if s and latency_reports["NONZERO_ONLY"]["p50"] else None
p95_over_p50 = (latency_reports["NONZERO_ONLY"]["p95"] / latency_reports["NONZERO_ONLY"]["p50"]
                if latency_reports["NONZERO_ONLY"]["p50"] else None)
print(f"  Nonzero-latency shape: max/median ratio = {skew_ratio}, p95/median ratio = {p95_over_p50}")

HEAVY_TAIL_THRESHOLD = 5.0  # if p95 is >5x the median, call it heavy-tailed
is_heavy_tailed = bool(p95_over_p50 and p95_over_p50 > HEAVY_TAIL_THRESHOLD)
if is_heavy_tailed:
    recommendation = "log1p"
    recommendation_reason = (
        f"p95/median ratio ({p95_over_p50:.2f}) exceeds the {HEAVY_TAIL_THRESHOLD} heavy-tail "
        f"threshold -- a single fixed GAMMA rescale would force a choice between "
        f"correctly weighting the typical (median) case and being dominated by rare "
        f"long-dwell outliers at p95+. log1p(latency_seconds) compresses the long tail "
        f"while preserving ordering and near-linear behavior for small values, avoiding "
        f"that trade-off."
    )
else:
    recommendation = "linear_rescale_via_gamma"
    recommendation_reason = (
        f"p95/median ratio ({p95_over_p50:.2f}) is within {HEAVY_TAIL_THRESHOLD}x -- the "
        f"nonzero-latency distribution is not heavily skewed, so a single fixed GAMMA "
        f"rescale (using the back-calculated values above) is not obviously undermined by "
        f"tail outliers and is simpler than introducing a log transform."
    )
print(f"  Distribution shape: {'HEAVY-TAILED' if is_heavy_tailed else 'roughly uniform / not heavily skewed'}")
print(f"  Recommendation: {recommendation}")
print(f"  Reasoning: {recommendation_reason}")

# ==========================================================================
# Write results JSON (data output, not documentation)
# ==========================================================================
results = {
    "run_config": {
        "seed": 42,
        "resolution_prob": RESOLUTION_PROB,
        "n_nodes_total": len(all_node_ids),
        "n_decisions_total": len(decisions),
        "n_first_sight": sum(1 for d in decisions if not d["is_resolution"]),
        "n_resolution": sum(1 for d in decisions if d["is_resolution"]),
        "current_alpha": ALPHA,
        "current_beta": BETA,
        "current_gamma": GAMMA,
    },
    "ground_truth_base_rate": {
        "n_labeled_positive": n_positive,
        "n_total": len(rc._labels),
        "fraction": n_positive / len(rc._labels),
    },
    "episode_coverage": {
        "n_episodes_touched": len(episode_ids_touched),
        "n_episodes_with_positive_event": n_episodes_with_positive,
    },
    "latency_raw_seconds_by_action": latency_reports,
    "tp_fp_component_summary": {
        "n_admit_decisions": n_admit,
        "n_admit_tp": n_admit_tp,
        "n_admit_fp": n_admit_fp,
        "admit_tp_fraction": (n_admit_tp / n_admit) if n_admit else None,
        "admit_fp_fraction": (n_admit_fp / n_admit) if n_admit else None,
        "n_labeled_positive_decisions_encountered": n_total_labeled_seen,
        "labeled_positive_decision_fraction": n_total_labeled_seen / len(decisions),
    },
    "gamma_back_calculation": {
        "median_nonzero_latency_seconds": median_nonzero_latency,
        "p75_nonzero_latency_seconds": p75_nonzero_latency,
        "recommendations": gamma_recommendations,
        "current_gamma_times_median_nonzero_latency": (
            GAMMA * median_nonzero_latency if median_nonzero_latency else None
        ),
    },
    "normalization_recommendation": {
        "nonzero_latency_max_over_median_ratio": skew_ratio,
        "nonzero_latency_p95_over_median_ratio": p95_over_p50,
        "heavy_tail_threshold_used": HEAVY_TAIL_THRESHOLD,
        "is_heavy_tailed": is_heavy_tailed,
        "recommendation": recommendation,
        "reasoning": recommendation_reason,
    },
    "note": "DIAGNOSTIC ONLY. ALPHA/BETA/GAMMA in reward.py were NOT changed by "
            "this script. The recommendation above is for a follow-up change to "
            "review and apply explicitly.",
}

with open(OUT_PATH, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)

print(f"\nResults written to {OUT_PATH}")
print("\nALPHA/BETA/GAMMA in reward.py were NOT modified by this script (diagnostic only).")
