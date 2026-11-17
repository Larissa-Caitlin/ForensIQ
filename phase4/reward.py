#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 2 -- Reward Computation.

THE ONLY FILE IN THIS STEP PERMITTED TO OPEN ground_truth.jsonl. Access is
scoped via GroundTruthGuard(allow=["ground_truth.jsonl"]) -- campaign-
manifest.jsonl remains hard-blocked even here. Ground truth is joined
against events by node_id (== eventID) purely to compute the reward scalar;
it is never written back into any state representation, node feature, or
graph edge. state.py has no knowledge of this module or of any label.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import Action

NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

# --------------------------------------------------------------------------
# R = alpha * TP_reconstruction - beta * FP_rate - gamma * log1p(latency)
#
# Phase 4 Step 3's diagnostic (reward_scale_diagnostic.json, 44,155 simulated
# decisions against the real graph) found the original linear GAMMA=0.1 term
# badly mis-scaled against realistic latencies: median nonzero latency was
# 5,224s, giving GAMMA*latency = 522.4 against a TP/FP unit of 1.0 -- three
# to four orders of magnitude too large. The nonzero-latency distribution is
# also heavy-tailed (p95/median = 21.7x, max/median = 33.0x), so a single
# linear rescale can't serve both the typical case and the tail at once.
# Step 3b applies log1p(latency_seconds) instead of the raw value inside the
# weighted term -- it compresses the tail while staying near-linear for
# small values, and correctly gives zero-latency decisions (74.5% of the
# Step 3 batch) exactly zero penalty since log1p(0) = 0.
#
# ALPHA and BETA are unchanged. GAMMA is recalibrated for the log1p scale:
# GAMMA = 0.1 / log1p(5224) ~= 0.0117, where 5224s is the real median
# nonzero latency from the Step 3 diagnostic -- targets latency as a ~10%
# minor shaping term relative to the TP/FP unit of 1.0 at the median nonzero
# case (same target ratio the original GAMMA=0.1 was apparently going for,
# just correctly computed against the log1p-transformed scale instead of
# raw seconds).
#
# FLAG: 0.0117 is a first calibrated estimate derived from the diagnostic
# batch's percentiles, NOT empirically validated against real training
# dynamics -- same caveat status as the original 1.0/1.0/0.1 placeholders.
# Revisit after the first real training pass; see Step 3b's validation
# output (reward_scale_validation.json) for whether the tail is now
# actually bounded to a sane multiple of the TP/FP unit, or whether GAMMA
# needs further iteration.
# --------------------------------------------------------------------------
ALPHA = 1.0     # weight on TP_reconstruction
BETA = 1.0      # weight on FP_rate
GAMMA = 0.0117  # weight on log1p(latency) -- recalibrated from linear 0.1, see above


class RewardComputer:
    """Loads ground_truth.jsonl once at construction (guarded, allowlisted),
    then computes the locked reward formula per decision. No other file in
    Phase 4 Step 2 touches ground truth."""

    def __init__(self, ground_truth_path=None):
        ground_truth_path = ground_truth_path or (NORM_DIR / "ground_truth.jsonl")
        self._labels = {}  # event_id -> is_synthetic_pass_event
        self._pass_id = {}  # event_id -> pass_id (str) or None
        with GroundTruthGuard(allow=["ground_truth.jsonl"]):
            with open(ground_truth_path, encoding="utf-8") as f:
                for line in f:
                    r = json.loads(line)
                    self._labels[r["event_id"]] = r["is_synthetic_pass_event"]
                    self._pass_id[r["event_id"]] = r["pass_id"]

    def is_labeled_positive(self, node_id):
        """True only for events falling inside a documented formal-pass
        detonate window. Missing/unknown node_ids are NOT scored as
        positive (see has_label)."""
        return self._labels.get(node_id, False)

    def has_label(self, node_id):
        return node_id in self._labels

    def get_pass_id(self, node_id):
        """pass_id (str) if node_id falls inside a formal-pass detonate
        window, else None. Exposed so incident-level rollout grouping
        (Phase 4 Step 4) can route through this already-guarded interface
        instead of any new file opening ground_truth.jsonl directly."""
        return self._pass_id.get(node_id)

    def events_by_pass_id(self):
        """dict: pass_id -> list of event_ids with that pass_id. Excludes
        events with no pass_id (None)."""
        out = {}
        for event_id, pid in self._pass_id.items():
            if pid is not None:
                out.setdefault(pid, []).append(event_id)
        return out

    def compute_reward(self, node_id, action, episode_type, latency_seconds):
        """Returns a dict with the total reward and its components, for a
        single (node, action) decision.

        TP_reconstruction: scored only for labeled-positive events (inside a
        documented detonate window). Unlabeled events are never scored for
        TP -- contributes 0, not an error, per the locked decision not to
        attempt TP scoring on unlabeled events.

        FP_rate: closed-environment assumption -- any confirmed-negative
        event (not labeled positive) that gets ADMITted counts as a false
        positive, EXCEPT events belonging to episode_type=="infrastructure"
        episodes, which are excluded from FP_rate entirely (neither
        rewarded nor penalized). Infrastructure episodes are structurally
        non-attack-shaped (operator Terraform tooling / CloudTrail
        self-logging, confirmed to never carry real session context in
        PHASE4_EPISODE_VALIDATION.md) -- scoring them for FP would let the
        agent farm trivial correctness (discard-everything-infrastructure
        is a free win with zero real triage judgment) and inflate apparent
        FP_rate performance without learning anything about actual attack
        discrimination.

        latency: gamma * log1p(latency_seconds) (Step 3b), using the
        caller-supplied decision-latency clock (see
        state.StateBuilder.get_latency_seconds) -- this function never
        derives latency itself and never touches a graph edge attribute.
        latency_component in the returned dict remains the RAW seconds
        value (unchanged, kept for logging/diagnostics); only the
        GAMMA-weighted term inside the summed reward uses log1p.
        """
        if not isinstance(action, Action):
            raise ValueError(f"action must be a state.Action, got {action!r}")

        labeled_positive = self.is_labeled_positive(node_id)
        scored_for_tp = labeled_positive  # unlabeled events: no TP attempt

        tp_component = 0.0
        if scored_for_tp and action == Action.ADMIT:
            tp_component = 1.0

        excluded_from_fp = (episode_type == "infrastructure")
        fp_component = 0.0
        if not excluded_from_fp and not labeled_positive and action == Action.ADMIT:
            fp_component = 1.0

        latency_component = float(latency_seconds)  # raw seconds, unchanged, for logging
        log1p_latency = math.log1p(latency_component)
        latency_penalty_term = GAMMA * log1p_latency  # the actual GAMMA-weighted term used below

        reward = (ALPHA * tp_component) - (BETA * fp_component) - latency_penalty_term

        return {
            "reward": reward,
            "tp_component": tp_component,
            "fp_component": fp_component,
            "latency_component": latency_component,
            "log1p_latency_component": log1p_latency,
            "latency_penalty_term": latency_penalty_term,
            "labeled_positive": labeled_positive,
            "excluded_from_fp": excluded_from_fp,
        }
