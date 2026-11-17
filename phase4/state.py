#!/usr/bin/env python3
"""
ForensIQ Phase 4, Step 2 -- State Representation.

NO GROUND TRUTH ACCESS IN THIS FILE. Reads only graph.pt,
phase4\\episode_assignment.json, and node/edge JSONLs under
phase2\\normalized\\. ground_truth.jsonl and
campaign-manifest.jsonl are never opened here -- that access is confined to
reward.py, which is the only file in this step permitted to read
ground_truth.jsonl (via GroundTruthGuard(allow=["ground_truth.jsonl"])).
Ground truth must never enter the state representation: no label, pass_id,
or is_synthetic_pass_event value is read, stored, or derivable from
anything in this module.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
from collections import OrderedDict
from datetime import datetime
from enum import IntEnum
from pathlib import Path

import torch

GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
EPISODE_ASSIGNMENT_PATH = Path(str(FORENSIQ_ROOT / "phase4/episode_assignment.json"))

# Bounded queue-summary window -- tunable, defined once, not hardcoded inline.
QUEUE_SUMMARY_K = 20


class Action(IntEnum):
    ADMIT = 0
    DEFER = 1
    DISCARD = 2


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def _derive_column_offset(feature_layout, field_name):
    """feature_layout is the list of (name, width, kind) tuples Phase 3's
    build_graph.py recorded in _build_summary_stats.json for api_action.
    Derives the column offset of `field_name` in the 21-dim x tensor
    programmatically, rather than hardcoding column indices that would
    silently go stale if the encoding ever changes."""
    offset = 0
    for name, width, _kind in feature_layout:
        if name == field_name:
            return offset, width
        offset += width
    raise ValueError(f"Field '{field_name}' not found in feature_layout")


class StateBuilder:
    """Builds the per-API-Action-node state representation at a decision
    point, and tracks the minimal running bookkeeping (episode aggregates,
    deferred queue, first-seen times) needed to do so across a sequence of
    decisions. No ground truth is read or stored anywhere in this class."""

    def __init__(self, graph_path=None, episode_assignment_path=None, norm_dir=None):
        graph_path = graph_path or (GRAPH_DIR / "graph.pt")
        episode_assignment_path = episode_assignment_path or EPISODE_ASSIGNMENT_PATH
        norm_dir = norm_dir or NORM_DIR

        data = torch.load(graph_path, weights_only=False)
        self.x = data["api_action"].x  # [32812, 21] float32

        with open(GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
            self.node_id_to_idx = json.load(f)
        self.idx_to_node_id = {v: k for k, v in self.node_id_to_idx.items()}

        with open(episode_assignment_path, encoding="utf-8") as f:
            self.episode_assignment = json.load(f)  # node_id -> {episode_id, episode_type}

        # raw event_time_utc per node -- needed for chronological queue/latency
        # bookkeeping; not stored in graph.pt's encoded tensors. Not ground truth.
        self.event_time = {}
        with open(norm_dir / "nodes_api_action.jsonl", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if r["node_id"] not in self.event_time:  # dedup, matches graph.pt
                    self.event_time[r["node_id"]] = parse_ts(r["event_time_utc"])

        # column offsets within the 21-dim x row, derived from Phase 3's own
        # recorded layout rather than hardcoded
        with open(GRAPH_DIR / "_build_summary_stats.json", encoding="utf-8") as f:
            build_stats = json.load(f)
        feature_layout = build_stats["feature_layout"]["api_action"]
        self._has_next_context_offset, _ = _derive_column_offset(feature_layout, "has_next_context")
        self._has_error_offset, _ = _derive_column_offset(feature_layout, "has_error")

        # precompute, per node, the gap to its predecessor within a real
        # session (NEXT edge where this node is the TARGET). Decomposed into
        # abs value + sign flag per the locked decision -- the raw signed
        # value is discarded immediately after decomposition and never
        # stored or returned.
        next_ei = data["api_action", "NEXT", "api_action"].edge_index
        next_deltas = data["api_action", "NEXT", "api_action"].edge_attr.squeeze(1)
        self._next_gap_by_target = {}
        for i in range(next_ei.shape[1]):
            tgt_idx = next_ei[1, i].item()
            tgt_id = self.idx_to_node_id[tgt_idx]
            raw_delta = next_deltas[i].item()
            self._next_gap_by_target[tgt_id] = (abs(raw_delta), raw_delta < 0)

        # running bookkeeping, mutated via record_action()
        self._episode_running = {}  # episode_id -> {"count_admitted": int, "admitted_error_count": int}
        self._deferred = OrderedDict()  # node_id -> {"enqueued_at": datetime, "has_error": bool}
        self._first_seen = {}  # node_id -> datetime, set on first get_state() call

    # ------------------------------------------------------------------
    def _event_features(self, node_id):
        idx = self.node_id_to_idx[node_id]
        row = self.x[idx]
        return row

    def _has_next_context_scalar(self, node_id):
        row = self._event_features(node_id)
        return float(row[self._has_next_context_offset].item())

    def _has_error_scalar(self, node_id):
        row = self._event_features(node_id)
        return float(row[self._has_error_offset].item())

    def _next_edge_gap(self, node_id):
        if node_id in self._next_gap_by_target:
            abs_delta, is_neg = self._next_gap_by_target[node_id]
            return {"abs_time_delta_seconds": abs_delta, "is_negative_delta": is_neg}
        return {"abs_time_delta_seconds": None, "is_negative_delta": None}

    def _episode_context(self, node_id):
        entry = self.episode_assignment[node_id]
        episode_id = entry["episode_id"]
        episode_type = entry["episode_type"]

        if episode_type == "infrastructure":
            # Locked decision: infrastructure episodes carry no real session
            # semantics (neither dominant infrastructure group ever
            # generates a CloudTrail sessionContext) and must NOT be treated
            # as diluted-but-valid session signal -- fields are null, not
            # computed/zeroed aggregates.
            return {
                "episode_id": episode_id,
                "episode_type": episode_type,
                "count_admitted_so_far": None,
                "cumulative_error_rate": None,
            }

        running = self._episode_running.get(episode_id, {"count_admitted": 0, "admitted_error_count": 0})
        count_admitted = running["count_admitted"]
        # Error rate is computed among ADMITTED events specifically (what
        # the agent has actually let through and can observe the outcome
        # of), not among all events merely seen in the episode.
        error_rate = (running["admitted_error_count"] / count_admitted) if count_admitted > 0 else None
        return {
            "episode_id": episode_id,
            "episode_type": episode_type,
            "count_admitted_so_far": count_admitted,
            "cumulative_error_rate": error_rate,
        }

    def _queue_state(self, current_time):
        n_deferred = len(self._deferred)
        count_deferred_capped = min(n_deferred, QUEUE_SUMMARY_K)

        if n_deferred == 0:
            return {
                "count_deferred": 0,
                "time_since_oldest_deferred_seconds": None,
                "mean_has_error_deferred": None,
                "max_has_error_deferred": None,
                "mean_abs_time_delta_deferred": None,
            }

        oldest_enqueued_at = next(iter(self._deferred.values()))["enqueued_at"]
        time_since_oldest = (current_time - oldest_enqueued_at).total_seconds()

        error_flags = [v["has_error"] for v in self._deferred.values()]
        mean_has_error = sum(error_flags) / len(error_flags)
        max_has_error = 1.0 if any(error_flags) else 0.0

        gaps = [
            self._next_gap_by_target[nid][0]
            for nid in self._deferred
            if nid in self._next_gap_by_target
        ]
        mean_abs_gap = (sum(gaps) / len(gaps)) if gaps else None

        return {
            "count_deferred": count_deferred_capped,
            "time_since_oldest_deferred_seconds": time_since_oldest,
            "mean_has_error_deferred": mean_has_error,
            "max_has_error_deferred": max_has_error,
            "mean_abs_time_delta_deferred": mean_abs_gap,
        }

    # ------------------------------------------------------------------
    def get_state(self, node_id, current_time=None):
        """Build the state dict for node_id. current_time defaults to the
        node's own event_time_utc (i.e. "now" is when this event arrives)."""
        if current_time is None:
            current_time = self.event_time[node_id]
        if node_id not in self._first_seen:
            self._first_seen[node_id] = current_time

        return {
            "node_id": node_id,
            "event_features": self._event_features(node_id),          # [21] tensor, unchanged
            "has_next_context_scalar": self._has_next_context_scalar(node_id),  # surfaced again, separately
            "episode_context": self._episode_context(node_id),
            "next_edge_gap": self._next_edge_gap(node_id),
            "queue_state": self._queue_state(current_time),
        }

    def record_action(self, node_id, action, current_time=None):
        """Update running bookkeeping after `action` is taken on node_id.
        Must be called after get_state() for the same node_id in a given
        decision sequence to keep first_seen/queue bookkeeping consistent."""
        if current_time is None:
            current_time = self.event_time[node_id]
        if node_id not in self._first_seen:
            self._first_seen[node_id] = current_time

        entry = self.episode_assignment[node_id]
        episode_id = entry["episode_id"]
        episode_type = entry["episode_type"]

        if action == Action.ADMIT:
            if episode_type == "actor":
                running = self._episode_running.setdefault(
                    episode_id, {"count_admitted": 0, "admitted_error_count": 0}
                )
                running["count_admitted"] += 1
                if self._has_error_scalar(node_id) >= 0.5:
                    running["admitted_error_count"] += 1
            self._deferred.pop(node_id, None)

        elif action == Action.DEFER:
            if node_id not in self._deferred:
                self._deferred[node_id] = {
                    "enqueued_at": self._first_seen[node_id],
                    "has_error": self._has_error_scalar(node_id) >= 0.5,
                }

        elif action == Action.DISCARD:
            self._deferred.pop(node_id, None)

        else:
            raise ValueError(f"Unknown action: {action}")

    def reset_episode_bookkeeping(self):
        """Reset per-episode running aggregates (actor-group episode
        context), the deferred queue, and first-seen times. Additive method,
        does not change existing behavior of any other method. Used by
        Phase 4 Step 4's PPO training loop to isolate each incident-level
        rollout, per the locked decision that queue state and
        episode-context aggregates reset at incident boundaries and are not
        carried across incidents. Does not reload graph/vocab data -- only
        clears mutable running state, so it's cheap to call once per
        incident rather than re-instantiating StateBuilder."""
        self._episode_running = {}
        self._deferred = OrderedDict()
        self._first_seen = {}

    def get_latency_seconds(self, node_id, current_time=None):
        """The agent's own decision-latency clock: time since this node was
        first observed, regardless of action -- covers both "time since
        first observation" (admit) and "accumulated queue dwell time"
        (defer/discard), which are the same quantity measured at different
        decision points. Independent of NEXT edge time_delta_seconds --
        this clock is never derived from graph edge attributes."""
        current_time = current_time or self.event_time[node_id]
        first_seen = self._first_seen.get(node_id, current_time)
        return (current_time - first_seen).total_seconds()
