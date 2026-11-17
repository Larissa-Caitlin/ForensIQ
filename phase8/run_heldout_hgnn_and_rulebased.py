#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 3b - the real held-out evaluation: HGNN pipeline and
rule-based-without-HGNN ablation, on the 5 locked held-out incidents.

SANCTIONED FINAL-EVAL EXCEPTION: this is the one-time, explicitly-requested
final held-out evaluation, run only after all training/validation/model-
selection work (Steps 1-2c) is complete -- exactly the use HeldOutGuard.
get_held_out_node_ids() itself documents as sanctioned ("only AFTER the
blocking context has exited, for the one-time final reported evaluation").
Ground-truth technique labels for held-out pass_ids are computed here via
an INVERTED guard (asserts pass_ids ARE a subset of held-out, the mirror
image of node_identification_metrics.build_ground_truth_technique_labels()'s
training-only guard) -- kept in this separate script rather than weakening
that function's own boundary, same approach as Step 3a's composition check.

RL TRIAGE NOTE: the task lists "RL triage -> HGNN classification -> MITRE
mapping -> ordering" as the pipeline stages. Confirmed by reading every
Phase 5/6 script that computes flagged_ids/resolve_technique() (and
reconfirmed for Phase 7's custody chain): RL triage's admit/defer/discard
decision does NOT gate or filter which nodes reach HGNN classification in
this project's actual built architecture -- they are two independent
signals computed over the same node population, not serially chained.
Since RL triage's decision has zero effect on any metric reported here,
it is NOT re-run for this evaluation (it would not change a single
number) -- stated explicitly rather than silently skipped.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
import dataclasses
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import LOOKUP_TABLE
from fallback_trigger import resolve_technique, MitreMappingResult
import rag_fallback
from rag_fallback import _cache_key, _cache_lookup

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from heuristic_node_classifier import classify_node_heuristic

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))

RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}
NODE_FLAG_THRESHOLD = 0.5
HIDDEN_DIM = 32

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


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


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
    def __init__(self, in_dims, hidden_dim=HIDDEN_DIM, use_triage_feature=False):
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
        if self.use_triage_feature:
            x_dict["api_action"] = torch.cat([x_dict["api_action"], triage_feature], dim=1)
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        return self.classifier(h_dict["api_action"]).squeeze(-1)


# ==========================================================================
# Held-out population + ground truth (sanctioned final-eval exception)
# ==========================================================================
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
with open(PHASE4_DIR / "held_out_incidents.json", encoding="utf-8") as f:
    held_out_data = json.load(f)
tier_by_pass = {e["pass_id"]: e["tier"] for e in held_out_data["held_out"]}
print(f"Held-out node population: {len(held_out_node_ids)} nodes across 5 incidents.")

stratus_to_mitre = {}
for candidates in LOOKUP_TABLE.values():
    for m in candidates:
        stratus_to_mitre.setdefault(m.stratus_technique_id, m.technique_id)

pass_id_by_event = {}
windows_raw = defaultdict(dict)
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["pass_id"] in held_out_pass_ids:
                pass_id_by_event[r["event_id"]] = r["pass_id"]
    with open(PHASE1_DIR / "campaign-manifest.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            pid = r.get("pass_id")
            if pid not in held_out_pass_ids:
                continue
            ev = r.get("event")
            if ev == "technique_start":
                windows_raw[(pid, r["technique"])]["start"] = r["utc"]
            elif ev == "technique_end":
                windows_raw[(pid, r["technique"])]["end"] = r["utc"]

event_time = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]

technique_windows = defaultdict(list)
for (pid, tech), w in windows_raw.items():
    if "start" in w and "end" in w:
        technique_windows[pid].append((tech, _parse_ts(w["start"]), _parse_ts(w["end"])))

true_label_by_node = {}
for event_id, pid in pass_id_by_event.items():
    if event_id not in event_time:
        continue
    ev_time = _parse_ts(event_time[event_id])
    matches = [tech for tech, start, end in technique_windows.get(pid, []) if start <= ev_time <= end]
    if matches:
        true_label_by_node[event_id] = stratus_to_mitre[matches[0]]

# pass_id per held-out node (for incident-scoped reporting/ordering),
# via window-slice per incident (same method as Step 3a)
pass_id_by_node = {}
sys.path.insert(0, str(PHASE4_DIR))
from reward import RewardComputer
rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()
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


windows_by_incident = {pid: build_incident_window(pid) for pid in held_out_pass_ids}
for pid, nids in windows_by_incident.items():
    for n in nids:
        pass_id_by_node[n] = pid

print(f"Ground-truth-positive held-out events: {len(true_label_by_node)}")

# ==========================================================================
# Raw events for ALL held-out nodes.
# ==========================================================================
event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in held_out_node_ids:
            event_meta[r["node_id"]] = r
REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for node_id in held_out_node_ids:
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    refs_by_file[m.group("file")].append((node_id, int(m.group("idx"))))
raw_event_by_node = {}
for fname, entries in refs_by_file.items():
    with gzip.open(PHASE1_DIR / "ct-logs-final" / fname, "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for node_id, rec_idx in entries:
        ev = records[rec_idx]
        assert ev["eventID"] == node_id
        raw_event_by_node[node_id] = ev
print(f"Raw events loaded for all {len(raw_event_by_node)} held-out nodes.")

# ==========================================================================
# HGNN classification (without-triage) over held-out nodes.
# ==========================================================================
print("\n" + "=" * 90)
print("HGNN PIPELINE")
print("=" * 90)
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_edge_features = torch.cat([torch.log1p(next_edge_attr_raw.abs()), (next_edge_attr_raw < 0).float()], dim=1)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}
ckpt = torch.load(PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt", weights_only=False)
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None))

hgnn_confidence_by_node = {}
for node_id in held_out_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        hgnn_confidence_by_node[node_id] = prob
hgnn_flagged_ids = set(hgnn_confidence_by_node.keys())
print(f"HGNN-flagged held-out nodes: {len(hgnn_flagged_ids)} / {len(held_out_node_ids)}")

hgnn_resolved = {}
for node_id, conf in hgnn_confidence_by_node.items():
    hgnn_resolved[node_id] = resolve_technique(raw_event_by_node[node_id], conf, hgnn_checkpoint_variant="without_triage")
hgnn_path_counts = defaultdict(int)
for r in hgnn_resolved.values():
    hgnn_path_counts[r.resolution_path] += 1
print(f"HGNN resolve_technique() (pre-RAG): {dict(hgnn_path_counts)}")

hgnn_rag_eligible = [n for n, r in hgnn_resolved.items()
                      if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS]
print(f"HGNN RAG-eligible: {len(hgnn_rag_eligible)}")

# ==========================================================================
# Rule-based classification over ALL held-out nodes (unconditional, same
# as training-sample methodology -- matches real HGNN's own unconditional
# behavior, not gated by RL).
# ==========================================================================
print("\n" + "=" * 90)
print("RULE-BASED PIPELINE")
print("=" * 90)
rb_flagged = {}
for node_id in held_out_node_ids:
    is_flagged, conf, reason = classify_node_heuristic(raw_event_by_node[node_id])
    if is_flagged:
        rb_flagged[node_id] = conf
print(f"Rule-based-flagged held-out nodes: {len(rb_flagged)} / {len(held_out_node_ids)}")

rb_resolved = {}
for node_id, conf in rb_flagged.items():
    rb_resolved[node_id] = resolve_technique(raw_event_by_node[node_id], conf, hgnn_checkpoint_variant="without_triage")
rb_path_counts = defaultdict(int)
for r in rb_resolved.values():
    rb_path_counts[r.resolution_path] += 1
print(f"Rule-based resolve_technique() (pre-RAG): {dict(rb_path_counts)}")

rb_rag_eligible = [n for n, r in rb_resolved.items()
                    if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS]
print(f"Rule-based RAG-eligible: {len(rb_rag_eligible)}")

# ==========================================================================
# RAG cache-check ONLY for both populations -- no spend yet, report
# projected cost before deciding.
# ==========================================================================
print("\n" + "=" * 90)
print("RAG CACHE CHECK (no spend yet)")
print("=" * 90)
all_rag_eligible_nodes = set(hgnn_rag_eligible) | set(rb_rag_eligible)
n_hit = n_miss = 0
for node_id in all_rag_eligible_nodes:
    key = _cache_key(raw_event_by_node[node_id])
    if _cache_lookup(key) is not None:
        n_hit += 1
    else:
        n_miss += 1
print(f"Combined unique RAG-eligible nodes (HGNN union rule-based): {len(all_rag_eligible_nodes)}")
print(f"Cache hits (free): {n_hit}   Cache misses (would need real spend): {n_miss}")
est_cost = n_miss * 0.03  # ballpark real-call average from prior runs
print(f"Projected new spend if all misses are called (~$0.03/call ballpark): ${est_cost:.2f}")

with open(str(FORENSIQ_ROOT / "phase8/_heldout_setup_state.json"), "w", encoding="utf-8") as f:
    json.dump({
        "held_out_node_count": len(held_out_node_ids),
        "hgnn_flagged": len(hgnn_flagged_ids),
        "rb_flagged": len(rb_flagged),
        "hgnn_rag_eligible": hgnn_rag_eligible,
        "rb_rag_eligible": rb_rag_eligible,
        "n_cache_hit": n_hit, "n_cache_miss": n_miss, "projected_cost": est_cost,
    }, f, indent=2, default=str)

# ==========================================================================
# APPROVED: $3 ceiling, proceed with real RAG calls.
# ==========================================================================
print("\n" + "=" * 90)
print(f"RAG EXECUTION -- approved, $3.00 ceiling")
print("=" * 90)
from rag_fallback import classify_via_rag_detailed

name_by_id, tactic_by_id = {}, {}
for candidates in LOOKUP_TABLE.values():
    for m in candidates:
        name_by_id.setdefault(m.technique_id, m.technique_name)
        tactic_by_id.setdefault(m.technique_id, m.tactic)

RAG_BUDGET_USD = 3.00
running_total = 0.0
rag_results_by_node = {}
stopped_early = []
for i, node_id in enumerate(sorted(all_rag_eligible_nodes)):
    if node_id in hgnn_confidence_by_node:
        conf = hgnn_confidence_by_node[node_id]
    else:
        conf = rb_flagged[node_id]
    detail = classify_via_rag_detailed(raw_event_by_node[node_id], conf, node_id=node_id)
    new_spend = 0.0 if detail.get("from_cache") else (detail.get("cost_usd") or 0.0)
    if running_total + new_spend > RAG_BUDGET_USD:
        print(f"  STOPPING: running_total=${running_total:.4f} + ${new_spend:.4f} would exceed ${RAG_BUDGET_USD:.2f}")
        stopped_early.append(node_id)
        continue
    running_total += new_spend
    rag_results_by_node[node_id] = detail
    if (i + 1) % 20 == 0 or i == 0 or i == len(all_rag_eligible_nodes) - 1:
        print(f"  [{i+1:3d}/{len(all_rag_eligible_nodes)}] node={node_id[:8]}  "
              f"-> {detail.get('technique_id')}  from_cache={detail.get('from_cache')}  "
              f"running_total=${running_total:.4f}")

print(f"\nRAG execution complete: {len(rag_results_by_node)} processed, {len(stopped_early)} stopped early.")
print(f"Total real spend: ${running_total:.4f} of ${RAG_BUDGET_USD:.2f}")

# merge RAG results into both resolved populations -- BUG FOUND AND FIXED:
# an earlier version applied a RAG result to a resolved_dict just because
# the node_id was PRESENT there, without checking that node was actually
# RAG-eligible UNDER THAT SPECIFIC classifier. A node flagged by both HGNN
# and rule-based, but RAG-eligible only under one of them (e.g. HGNN's own
# resolve_technique() call gated it to fallback_reason=="low_node_
# confidence", which is NEVER sent to RAG), would have that other
# classifier's legitimate (correctly-untouched) state silently overwritten
# by a RAG result computed for a completely different eligibility reason.
# Confirmed empirically before fixing: 138 of HGNN's 152 "rag_fallback"
# nodes were NOT in hgnn_rag_eligible at all -- almost all of them were
# low_node_confidence cases that should have stayed "unresolved". Fixed by
# restricting each dict's merge to its OWN eligible-node list specifically.
for node_id in hgnn_rag_eligible:
    detail = rag_results_by_node.get(node_id)
    if detail is None:
        continue  # stopped early before this node, if that ever happens
    tid = detail.get("technique_id")
    r = hgnn_resolved[node_id]
    r.technique_id = tid
    r.technique_name = name_by_id.get(tid) if tid else None
    r.tactic = tactic_by_id.get(tid) if tid else None
    r.technique_confidence = detail.get("technique_confidence") or 0.0
    r.resolution_path = "rag_fallback" if tid else "unresolved"

for node_id in rb_rag_eligible:
    detail = rag_results_by_node.get(node_id)
    if detail is None:
        continue
    tid = detail.get("technique_id")
    r = rb_resolved[node_id]
    r.technique_id = tid
    r.technique_name = name_by_id.get(tid) if tid else None
    r.tactic = tactic_by_id.get(tid) if tid else None
    r.technique_confidence = detail.get("technique_confidence") or 0.0
    r.resolution_path = "rag_fallback" if tid else "unresolved"

# SECOND BUG FOUND AND FIXED (distinct from the cross-contamination fix
# above): resolve_technique() sets resolution_path="rag_fallback" as a
# PLACEHOLDER for every non-deterministic path, including fallback_reason
# =="low_node_confidence" -- which is NEVER actually sent to RAG (per
# fallback_trigger.py's own design, reused unmodified). The merge step
# above only ever touches genuinely RAG-eligible nodes, so
# low_node_confidence nodes were left holding the stale placeholder
# (resolution_path="rag_fallback", technique_id=None) instead of being
# downgraded to "unresolved" -- exactly the correction Phase 6's original
# merge_rag_into_mapping_results.py already performed, which this script
# omitted. Confirmed empirically: of HGNN's 152 "rag_fallback" nodes after
# the FIRST fix, only 14 were genuinely RAG-eligible; the other 138 were
# still-stale low_node_confidence placeholders. Fixed here explicitly.
for resolved_dict in (hgnn_resolved, rb_resolved):
    for r in resolved_dict.values():
        if r.fallback_reason == "low_node_confidence" and r.technique_id is None:
            r.resolution_path = "unresolved"

hgnn_final_path_counts = defaultdict(int)
for r in hgnn_resolved.values():
    hgnn_final_path_counts[r.resolution_path] += 1
rb_final_path_counts = defaultdict(int)
for r in rb_resolved.values():
    rb_final_path_counts[r.resolution_path] += 1
print(f"\nHGNN final resolution_path distribution: {dict(hgnn_final_path_counts)}")
print(f"Rule-based final resolution_path distribution: {dict(rb_final_path_counts)}")

# ==========================================================================
# ORDERING -- reuse assign_ordering_positions.py's tie-breaking machinery,
# same import+monkeypatch pattern as every prior Phase 6/8 rerun, scoped
# to the 5 held-out incidents' resolved populations.
# ==========================================================================
print("\n" + "=" * 90)
print("ORDERING ASSIGNMENT (both pipelines)")
print("=" * 90)
import assign_ordering_positions as step4

for label, resolved_dict in (("HGNN", hgnn_resolved), ("rule-based", rb_resolved)):
    only_resolved = {n: r for n, r in resolved_dict.items() if r.technique_id is not None}
    step4.resolved = only_resolved
    step4.event_meta = {**step4.event_meta, **event_meta}
    step4.raw_event_by_node = {**step4.raw_event_by_node, **raw_event_by_node}

    by_incident_local = defaultdict(list)
    for n in only_resolved:
        pid = pass_id_by_node.get(n)
        if pid:
            by_incident_local[pid].append(n)

    for pid, node_ids in by_incident_local.items():
        node_ids_sorted = sorted(node_ids, key=lambda n: step4.event_meta[n]["event_time_utc"])
        groups = []
        cur_group = [node_ids_sorted[0]]
        for n in node_ids_sorted[1:]:
            if step4.event_meta[n]["event_time_utc"] == step4.event_meta[cur_group[-1]]["event_time_utc"]:
                cur_group.append(n)
            else:
                groups.append(cur_group)
                cur_group = [n]
        groups.append(cur_group)

        position = 0
        burst_log_local = []
        for group in groups:
            if len(group) == 1:
                node_id = group[0]
                mmr = only_resolved[node_id]
                mmr.ordering_position = position
                mmr.ordering_source = "timestamp"
                mmr.edge_score_signal = None
                position += 1
            else:
                position = step4.assign_tie_group(group, pid, position, burst_log_local)

    n_ordered = sum(1 for r in only_resolved.values() if r.ordering_position is not None)
    ordering_source_counts = defaultdict(int)
    for r in only_resolved.values():
        if r.ordering_source:
            ordering_source_counts[r.ordering_source] += 1
    print(f"\n{label}: {n_ordered} nodes ordered. ordering_source distribution: {dict(ordering_source_counts)}")
    if label == "HGNN":
        hgnn_resolved = {**hgnn_resolved, **only_resolved}
    else:
        rb_resolved = {**rb_resolved, **only_resolved}

# ==========================================================================
# Persist both final resolved populations for evaluation.
# ==========================================================================
def _dump(resolved_dict, path):
    with open(path, "w", encoding="utf-8") as f:
        for node_id in sorted(resolved_dict):
            f.write(json.dumps(dataclasses.asdict(resolved_dict[node_id]), default=str) + "\n")

_dump(hgnn_resolved, str(FORENSIQ_ROOT / "phase8/_heldout_hgnn_results.jsonl"))
_dump(rb_resolved, str(FORENSIQ_ROOT / "phase8/_heldout_rulebased_results.jsonl"))
print(f"\nWrote held-out HGNN and rule-based results to disk.")

with open(str(FORENSIQ_ROOT / "phase8/_heldout_true_label.json"), "w", encoding="utf-8") as f:
    json.dump({"true_label_by_node": true_label_by_node,
               "pass_id_by_node": pass_id_by_node,
               "held_out_node_ids": sorted(held_out_node_ids)}, f, indent=2, default=str)
print("Wrote held-out ground truth + incident mapping to disk.")
