"""
held_out_guard.py -- hard enforcement of the fixed 5-incident held-out split
during Phase 5 HGNN training, model selection, and early stopping.

Same spirit as phase3\\ground_truth_guard.py (an explicit,
raising boundary, not a convention or a comment), but a different mechanism
by necessity: ground_truth_guard.py intercepts builtins.open, because every
file read in this project funnels through one universal primitive. There is
no equivalent universal primitive for "a subset of already-loaded graph
nodes" -- so instead, HeldOutGuard is made the SOLE factory for
train/eval node-id splits. As long as training code asks this module for
its node subsets (which it must, since graph.pt carries no ground-truth
labels or incident membership itself), asking for the held-out subset while
a blocking guard is armed raises. This is the same "make the boundary the
only path in" principle, applied to a data-subset boundary instead of a
file-open boundary.

Why this exists (explicit rationale, not implicit): Phase 4's Step 6/7
correction happened because a scoping shortcut (infrastructure-tagging
proxy) went uncaught until diagnosed after the fact, well after the
original policy had already trained and been evaluated on it. This guard
exists so an equivalent shortcut -- accidentally letting a held-out
incident's nodes influence a gradient step, a hyperparameter choice, or an
early-stopping decision -- fails loudly the first time it happens, not
after the fact.

Usage:
    from held_out_guard import HeldOutGuard, compute_held_out_node_ids

    held_out_ids = compute_held_out_node_ids()  # frozenset of node_id strings

    guard = HeldOutGuard(held_out_ids)
    with guard.blocking():
        # entire training + model-selection + early-stopping loop lives here
        train_ids = guard.get_training_node_ids(all_api_action_node_ids)
        ...
        guard.get_held_out_node_ids(all_api_action_node_ids)  # raises RuntimeError

    # only AFTER the blocking context has exited, for the one-time final eval:
    held_out_eval_ids = guard.get_held_out_node_ids(all_api_action_node_ids)
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
HELD_OUT_INCIDENTS_PATH = PHASE4_DIR / "held_out_incidents.json"


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def compute_held_out_node_ids():
    """Derive the exact set of api_action node_ids belonging to the 5 fixed
    held-out incidents, using the identical [min, max]-labeled-event-window
    method Phase 4 used for incident sequences. Reads:
      - held_out_incidents.json (Phase 4 artifact -- the 5 pass_ids, NOT
        ground truth content)
      - nodes_api_action.jsonl (Phase 2 data -- event_time_utc, not a label)
      - ground_truth.jsonl, ONLY inside GroundTruthGuard(allow=[...]), for
        the event_id -> pass_id join needed to find each held-out pass_id's
        member events

    Returns a frozenset of node_id strings. Computed once; the result
    itself carries no label information (it's just a set of node_ids), so
    it is safe to hold outside the guard once computed -- the guard's job
    is to control how those ids get USED (training vs. eval), not to keep
    the ids themselves secret.
    """
    with open(HELD_OUT_INCIDENTS_PATH, encoding="utf-8") as f:
        held_out_data = json.load(f)
    held_out_pass_ids = {e["pass_id"] for e in held_out_data["held_out"]}

    event_time = {}
    with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["node_id"] not in event_time:
                event_time[r["node_id"]] = _parse_ts(r["event_time_utc"])

    pass_id_by_event = {}
    with GroundTruthGuard(allow=["ground_truth.jsonl"]):
        with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                pass_id_by_event[r["event_id"]] = r["pass_id"]

    events_by_pass = {}
    for event_id, pid in pass_id_by_event.items():
        if pid is not None:
            events_by_pass.setdefault(pid, []).append(event_id)

    all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
    all_times_sorted = [event_time[n] for n in all_ids_sorted]

    import bisect
    held_out_node_ids = set()
    for pass_id in held_out_pass_ids:
        pos_events = events_by_pass.get(pass_id, [])
        if not pos_events:
            continue
        times = [event_time[e] for e in pos_events]
        tmin, tmax = min(times), max(times)
        lo = bisect.bisect_left(all_times_sorted, tmin)
        hi = bisect.bisect_right(all_times_sorted, tmax)
        held_out_node_ids.update(all_ids_sorted[lo:hi])

    return frozenset(held_out_node_ids), held_out_pass_ids


class HeldOutGuard:
    """Sole factory for train-vs-held-out node id subsets. Blocks
    get_held_out_node_ids() (and check_not_held_out()) while a blocking()
    context is active. Not a builtins.open interceptor -- see module
    docstring for why the mechanism differs from GroundTruthGuard's."""

    def __init__(self, held_out_node_ids):
        self.held_out_node_ids = frozenset(held_out_node_ids)
        self._blocked = False

    @contextmanager
    def blocking(self):
        prev = self._blocked
        self._blocked = True
        try:
            yield self
        finally:
            self._blocked = False if not prev else prev

    def get_training_node_ids(self, candidate_node_ids):
        """The only sanctioned way to build a training/eval-during-training
        subset: always excludes the held-out set, regardless of whether the
        guard is currently blocking. Safe to call at any time."""
        return [n for n in candidate_node_ids if n not in self.held_out_node_ids]

    def get_held_out_node_ids(self, candidate_node_ids):
        """Returns the held-out subset of candidate_node_ids. RAISES if
        called while blocking() is active -- this is the enforcement
        point. Only call this after training/model-selection has fully
        finished, for the one-time final reported evaluation."""
        if self._blocked:
            raise RuntimeError(
                "HELD-OUT BOUNDARY VIOLATION: get_held_out_node_ids() called "
                "while HeldOutGuard.blocking() is active. The 5 held-out "
                "incidents may only be touched once, for final reported "
                "evaluation, after training/hyperparameter-selection/"
                "early-stopping has completely finished."
            )
        return [n for n in candidate_node_ids if n in self.held_out_node_ids]

    def check_not_held_out(self, node_ids):
        """Defense-in-depth: raises if ANY id in node_ids is in the
        held-out set, regardless of blocking state. Call this on any batch
        used for a gradient step, metric used for early stopping, or
        selection criterion used for architecture/hyperparameter choices."""
        overlap = self.held_out_node_ids.intersection(node_ids)
        if overlap:
            raise RuntimeError(
                f"HELD-OUT BOUNDARY VIOLATION: {len(overlap)} node_id(s) from "
                f"the fixed held-out split appeared in a training/selection "
                f"batch. Sample: {sorted(overlap)[:3]}"
            )
