#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 1 - validation run: node_identification_metrics and
ordering_agreement_metrics against real Phase 5/6/7 outputs, on a SMALL
sample of TRAINING incidents (held-out incidents untouched). Also runs the
reconstruction-latency instrumentation on the same sample.

Sample chosen: 3 modestly-sized, non-artifact training incidents (37d40043
n=149, 02d11a1e n=506, 883597a6 n=547 -- window sizes), deliberately
excluding c6e353d0 (the known 1,622-event SSM polling-burst artifact
already documented in held_out_incidents.json's excluded_from_consideration
list) since it would confound a sanity check with a known anomaly rather
than a representative case.

NO THRESHOLD/GATE LOGIC. Reports measured values only.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from node_identification_metrics import (
    build_ground_truth_technique_labels, compute_node_identification_metrics,
)
from ordering_agreement_metrics import compute_ordering_agreement_metrics

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder, Action
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import lookup
import fallback_trigger
from fallback_trigger import resolve_technique

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE6_FINAL_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"))

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d",
    "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d",
}


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


# ==========================================================================
# Held-out boundary: assert the sample is training-only before doing
# anything else.
# ==========================================================================
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
assert not (SAMPLE_PASS_IDS & held_out_pass_ids), "sample must be training-only"
print(f"Sample pass_ids (training-only, confirmed): {sorted(SAMPLE_PASS_IDS)}\n")

# ==========================================================================
# Build the "universe" for this sample: every event within these 3
# incidents' time windows (same window-slice method used everywhere else
# in this project for incident scoping).
# ==========================================================================
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()

event_time = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]
all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]

import bisect


def build_incident_window(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


universe_by_incident = {pid: build_incident_window(pid) for pid in SAMPLE_PASS_IDS}
universe = set()
for nids in universe_by_incident.values():
    universe.update(nids)
print(f"Universe (union of 3 incident windows): {len(universe)} events")
for pid, nids in universe_by_incident.items():
    print(f"  {pid[:8]}: {len(nids)} events in window")

overlap_check = held_out_node_ids & universe
assert not overlap_check, f"held-out node leaked into sample universe: {overlap_check}"
print("Held-out boundary re-confirmed: 0 overlap with sample universe.\n")

# ==========================================================================
# NODE IDENTIFICATION METRICS
# ==========================================================================
print("=" * 90)
print("NODE IDENTIFICATION METRICS")
print("=" * 90)

true_label_by_node, _ = build_ground_truth_technique_labels(SAMPLE_PASS_IDS, held_out_pass_ids)
true_label_by_node = {n: t for n, t in true_label_by_node.items() if n in universe}
print(f"Ground-truth-positive events in sample universe: {len(true_label_by_node)}")

with open(PHASE6_FINAL_PATH, encoding="utf-8") as f:
    all_phase6 = [json.loads(line) for line in f]
predictions = [
    {"node_id": r["event_id"], "predicted_technique": r["technique_id"],
     "technique_confidence": r["technique_confidence"],
     "node_classification_confidence": r["node_classification_confidence"],
     "resolution_path": r["resolution_path"]}
    for r in all_phase6 if r["event_id"] in universe
]
print(f"Predicted (flagged) nodes in sample universe: {len(predictions)} "
      f"(out of {len(universe)} total universe events -- the rest were never HGNN-flagged)")

node_id_result = compute_node_identification_metrics(universe, true_label_by_node, predictions)
print("\n--- RAW ---")
print(json.dumps(node_id_result["raw"], indent=2, default=str))
print("\n--- IDENTITY-FILTERED ---")
print(json.dumps(node_id_result["identity_filtered"], indent=2, default=str))
print(f"\nGround-truth-positive events excluded by identity filter: "
      f"{node_id_result['n_ground_truth_positive_excluded_by_identity_filter']}")
print(f"\n{node_id_result['baseline_comparability']}")

# ==========================================================================
# SANITY CHECK against PHASE6_STATUS.md's 0.961/0.170 (deterministic table
# alone, aggregate, all training incidents -- NOT the same population as
# this 3-incident full-pipeline sample, so exact equality isn't expected;
# checking DIRECTION and PLAUSIBILITY, not matching the number.)
# ==========================================================================
print("\n" + "=" * 90)
print("SANITY CHECK vs. PHASE6_STATUS.md (deterministic-table-alone: precision=0.961, recall=0.170)")
print("=" * 90)
raw = node_id_result["raw"]
print(f"This sample (full pipeline incl. RAG, 3 training incidents): "
      f"precision={raw['precision']}, recall={raw['recall']}")
print("Expected direction: recall should be HIGHER than 0.170 (full pipeline resolves more "
      "than the deterministic table alone, via RAG fallback on top of it); precision may be "
      "LOWER than 0.961 (RAG's own measured accuracy, esp. on T1580, is well below the "
      "deterministic table's precision -- see Phase 6's RAG validation results).")

# ==========================================================================
# ORDERING AGREEMENT METRICS (per incident, then note on aggregation)
# ==========================================================================
print("\n" + "=" * 90)
print("ORDERING AGREEMENT METRICS (per incident)")
print("=" * 90)

pass_id_by_node = {}
for pid, nids in universe_by_incident.items():
    for n in nids:
        pass_id_by_node.setdefault(n, pid)  # each universe node belongs to exactly one of the 3 windows here (no overlap expected, checked below)

overlap_pairs = [n for n in universe if sum(1 for nids in universe_by_incident.values() if n in nids) > 1]
print(f"Nodes appearing in more than one of the 3 incident windows (should be 0): {len(overlap_pairs)}")

ordered_by_node = {r["event_id"]: r for r in all_phase6
                    if r["event_id"] in universe and r.get("ordering_position") is not None}
print(f"Ordered nodes (ordering_position is not None) in sample universe: {len(ordered_by_node)}")

for pid in sorted(SAMPLE_PASS_IDS):
    incident_nodes = [{"node_id": nid, "ordering_position": r["ordering_position"], "ordering_source": r["ordering_source"]}
                       for nid, r in ordered_by_node.items() if pass_id_by_node.get(nid) == pid]
    if not incident_nodes:
        print(f"\nincident {pid[:8]}: 0 ordered nodes -- skipping (nothing resolved in this incident)")
        continue
    result = compute_ordering_agreement_metrics(incident_nodes, event_time)
    print(f"\nincident {pid[:8]}: {len(incident_nodes)} ordered nodes")
    print(f"  overall: {result['overall']}")
    for source, s in result["per_ordering_source"].items():
        if s["n_ground_truth_orderable_pairs"] > 0:
            print(f"  [{source}]: {s}")
print("\nNO BASELINE COUNTERPART for ordering metrics -- Alharthi (2024) cannot be scored on this axis.")

# ==========================================================================
# LATENCY INSTRUMENTATION (reconstruction path only -- distinct from
# Phase 7 custody-sealing overhead, labeled unambiguously)
# ==========================================================================
print("\n" + "=" * 90)
print("RECONSTRUCTION-PATH LATENCY (NOT the Phase 7 custody-sealing figure -- see label)")
print("=" * 90)
print("This measures RL-triage -> HGNN -> MITRE-deterministic-lookup -> ordering-assignment "
      "compute cost per event. It EXCLUDES RAG fallback LLM calls deliberately -- those are "
      "network/API-latency-dominated (~seconds, already documented separately in Phase 6's "
      "RAG validation results) and would swamp a 'reconstruction compute latency' figure if "
      "included live. This is DISTINCT FROM AND MUST NOT BE CONFUSED WITH the Phase 7 "
      "custody-sealing overhead figure (506.90ms for the full 7-stage chain, a completely "
      "different thing: chain-of-custody hashing/signing, not reconstruction).")

sample_ids = list(universe)[:200]  # small, bounded sample for latency measurement
print(f"\nTiming sample: {len(sample_ids)} events from the 3-incident universe.")

# RL triage: per-event state-build + forward pass (reusing StateBuilder,
# same mechanics as Part B's rollout, single first-sight pass only --
# latency of ONE decision, not a full defer/resolve rollout).
import math
import torch
import torch.nn as nn
from torch.distributions import Categorical

# Duplicated (not imported) from build_training_triage_decisions.py to
# avoid re-triggering that script's own full training-rollout side effect
# on import -- these are small, verbatim-identical definitions.
STATE_DIM = 40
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


class ActorCritic(nn.Module):
    def __init__(self, state_dim=STATE_DIM, hidden_dim=64, n_actions=3):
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


sb = StateBuilder()
ckpt = torch.load(str(FORENSIQ_ROOT / "phase4/policy_checkpoint_v2.pt"), weights_only=False)
policy_net = ActorCritic(state_dim=ckpt["state_dim"], hidden_dim=ckpt["hidden_dim"])
policy_net.load_state_dict(ckpt["model_state_dict"])
policy_net.eval()

rl_times = []
with torch.no_grad():
    for nid in sample_ids:
        t0 = time.perf_counter()
        state = sb.get_state(nid)
        state_vec = flatten_state(state)
        logits, value = policy_net(state_vec.unsqueeze(0))
        eff_logits = masked_logits(logits.squeeze(0), mask_defer=False)
        _ = Categorical(logits=eff_logits).sample()
        t1 = time.perf_counter()
        rl_times.append((t1 - t0) * 1000)

# MITRE deterministic lookup: resolve_technique() per event (table lookup
# + gating logic only -- no RAG call, since fallback-eligible events
# return technique_id=None from this stage by design).
raw_event_by_node = {}
import gzip, re
event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in sample_ids:
            event_meta[r["node_id"]] = r
REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for nid, meta in event_meta.items():
    m = REF_PATTERN.match(meta["raw_event_ref"])
    refs_by_file[m.group("file")].append((nid, int(m.group("idx"))))
for fname, entries in refs_by_file.items():
    with gzip.open(str(FORENSIQ_ROOT / "phase1/ct-logs-final") / Path(fname), "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for nid, rec_idx in entries:
        raw_event_by_node[nid] = records[rec_idx]

lookup_times = []
for nid in sample_ids:
    t0 = time.perf_counter()
    _ = resolve_technique(raw_event_by_node[nid], 0.9, hgnn_checkpoint_variant="without_triage")
    t1 = time.perf_counter()
    lookup_times.append((t1 - t0) * 1000)

# HGNN inference: ONE batched forward pass is how this actually runs in
# the real pipeline (a GNN scores the whole graph in one pass, not
# per-node calls) -- timed as a single batch over the sample, reported
# both as raw batch time and amortized ms/event. Reported both, not
# just the amortized figure, so the batching caveat is visible.
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

FULL_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"), ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"), ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"), ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"), ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"), ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"), ("session", "rev_CREATES", "api_action"),
    ("api_action", "NEXT", "api_action"),
]


class EdgeConditionedNEXT(MessagePassing):
    def __init__(self, in_dim, out_dim, edge_dim=2):
        super().__init__(aggr="mean")
        self.lin_msg = nn.Linear(in_dim + edge_dim, out_dim)

    def forward(self, x, edge_index, edge_attr):
        if isinstance(x, tuple):
            x = x[0]
        return self.propagate(edge_index, x=x, edge_attr=edge_attr)

    def message(self, x_j, edge_attr):
        return self.lin_msg(torch.cat([x_j, edge_attr], dim=-1))


class HeteroConvV2(nn.Module):
    def __init__(self, in_dims, hidden_dim=32, use_triage_feature=False):
        super().__init__()
        self.use_triage_feature = use_triage_feature
        api_action_in_dim = in_dims["api_action"] + (4 if use_triage_feature else 0)
        proj_in_dims = dict(in_dims)
        proj_in_dims["api_action"] = api_action_in_dim
        self.input_proj = nn.ModuleDict({ntype: nn.Linear(proj_in_dims[ntype], hidden_dim) for ntype in FULL_NODE_TYPES})

        def _rel_conv(rel):
            if rel == ("api_action", "NEXT", "api_action"):
                return EdgeConditionedNEXT(hidden_dim, hidden_dim, edge_dim=2)
            return SAGEConv((-1, -1), hidden_dim)

        self.conv1 = HeteroConv({rel: _rel_conv(rel) for rel in FULL_RELATIONS}, aggr="mean")
        self.conv2 = HeteroConv({rel: _rel_conv(rel) for rel in FULL_RELATIONS}, aggr="mean")
        self.classifier = nn.Linear(hidden_dim, 1)

    def forward(self, x_dict, edge_index_dict, edge_attr_dict, triage_feature=None):
        x_dict = dict(x_dict)
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        return self.classifier(h_dict["api_action"]).squeeze(-1)


data = torch.load(str(FORENSIQ_ROOT / "phase3/graph/graph.pt"), weights_only=False)
x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_edge_features = torch.cat([torch.log1p(next_edge_attr_raw.abs()), (next_edge_attr_raw < 0).float()], dim=1)
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}
hgnn_ckpt = torch.load(str(FORENSIQ_ROOT / "phase5/hgnn_checkpoint_final_without_triage.pt"), weights_only=False)
model = HeteroConvV2(hgnn_ckpt["in_dims"], hidden_dim=hgnn_ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(hgnn_ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    t0 = time.perf_counter()
    _ = torch.sigmoid(model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None))
    t1 = time.perf_counter()
hgnn_batch_ms = (t1 - t0) * 1000
n_graph_nodes = x_dict_full["api_action"].shape[0]
hgnn_amortized_ms_per_event = hgnn_batch_ms / n_graph_nodes

mean_rl = sum(rl_times) / len(rl_times)
mean_lookup = sum(lookup_times) / len(lookup_times)

print(f"\nRL triage (per event, single decision, n={len(rl_times)}): mean={mean_rl:.4f} ms")
print(f"MITRE deterministic lookup (per event, n={len(lookup_times)}): mean={mean_lookup:.4f} ms")
print(f"HGNN inference: single batched forward pass over the full graph "
      f"({n_graph_nodes} nodes) = {hgnn_batch_ms:.2f} ms total, "
      f"amortized = {hgnn_amortized_ms_per_event:.6f} ms/event "
      f"(batched -- NOT a per-event call, reported both ways deliberately)")

reconstruction_total_amortized = mean_rl + mean_lookup + hgnn_amortized_ms_per_event
print(f"\nReconstruction-path total (RL + HGNN[amortized] + MITRE-lookup, EXCLUDING RAG and "
      f"EXCLUDING ordering-assignment [see note]): {reconstruction_total_amortized:.4f} ms/event")
print("Ordering-assignment cost NOT separately re-timed here (Step 4's own edge-scoring-head "
      "cost was already characterized in Phase 6; re-measuring it is straightforward but out "
      "of scope for this metrics-implementation validation pass -- flagged, not silently "
      "included as zero.)")
print("\nNo threshold comparison performed -- reporting measured values only, per instruction.")
