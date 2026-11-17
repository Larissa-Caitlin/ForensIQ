#!/usr/bin/env python3
"""
ForensIQ — Phase 6: 25-event RAG validation batch.

First REAL calls to classify_via_rag() against real RAG-eligible training
events. Hard budget ceiling: $2.00 total (approved 2026-08-13, point
estimate ~$0.41, range ~$0.25-0.60). Running spend is tracked here and
checked BEFORE each call -- a call is never launched if the running total
plus this call's PER_CALL_MAX_BUDGET_USD circuit breaker could exceed the
ceiling. classify_via_rag()'s own --max-budget-usd protects a single call
from running away; this script's job is the multi-call ceiling.

SAMPLING, deliberately stratified, not pure random (stated explicitly):
  - 5 from the abstention-check population (RAG-eligible, no true label --
    background traffic RAG must correctly decline to label). Split
    proportionally to that population's own reason breakdown (16
    no_table_entry : 13 known_ambiguous_family) -> 3 : 2.
  - 8 from LABELED known_ambiguous_family nodes (113 available) --
    deliberately OVER-sampled relative to its share of the eligible pool,
    because this is the exact category the SSM-ambiguity corpus fix
    (T1580/T1552.005) was built for; a 25-event batch drawn purely
    proportionally (126/1857 ~= 6.8%) would give only ~2 examples of the
    highest-interest case.
  - 12 from LABELED no_table_entry nodes (1715 available) -- the bulk
    category, sampled last to fill out the batch.
Total: 5 + 8 + 12 = 25. Fixed seed (42, same convention as the rest of
this project) for a reproducible sample.

HELD-OUT BOUNDARY: identical hard exclusion as every prior Phase 6 script,
asserted. This batch draws ONLY from training incidents.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import random
import re
import sys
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
import fallback_trigger
from fallback_trigger import resolve_technique
import rag_fallback
from rag_fallback import classify_via_rag_detailed

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}
SEED = 42

TOTAL_BUDGET_USD = 2.00

FULL_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"),
    ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"),
    ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"),
    ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"),
    ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"),
    ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"),
    ("session", "rev_CREATES", "api_action"),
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
        self.input_proj = nn.ModuleDict({
            ntype: nn.Linear(proj_in_dims[ntype], hidden_dim) for ntype in FULL_NODE_TYPES
        })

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
# Reproduce Step 1/3's flagged training-node set (read-only).
# ==========================================================================
print("Loading graph.pt + checkpoint (read-only)...")
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}

x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_edge_features = torch.cat(
    [torch.log1p(next_edge_attr_raw.abs()), (next_edge_attr_raw < 0).float()], dim=1
)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}

ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(
        model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None)
    )

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))

confidence_by_node = {}
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        confidence_by_node[node_id] = prob
flagged_ids = set(confidence_by_node.keys())
assert not (flagged_ids & held_out_node_ids), "held-out node leaked into flagged set"

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in flagged_ids:
            event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for node_id in flagged_ids:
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

# ==========================================================================
# Oracle join (Steps 2/3 pattern) + RAG-eligible population.
# ==========================================================================
pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in flagged_ids and r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]
    windows_raw = defaultdict(dict)
    with open(PHASE1_DIR / "campaign-manifest.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            pid = r.get("pass_id")
            if pid is None or pid in held_out_pass_ids:
                continue
            ev = r.get("event")
            if ev == "technique_start":
                windows_raw[(pid, r["technique"])]["start"] = r["utc"]
            elif ev == "technique_end":
                windows_raw[(pid, r["technique"])]["end"] = r["utc"]
assert not (set(pid for pid, _ in windows_raw) & held_out_pass_ids)

technique_windows = defaultdict(list)
for (pid, tech), w in windows_raw.items():
    if "start" in w and "end" in w:
        technique_windows[pid].append((tech, _parse_ts(w["start"]), _parse_ts(w["end"])))

stratus_to_mitre = {}
for candidates in LOOKUP_TABLE.values():
    for m in candidates:
        stratus_to_mitre.setdefault(m.stratus_technique_id, m.technique_id)

true_label = {}
for node_id in flagged_ids:
    pid = pass_id_by_event.get(node_id)
    if pid is None:
        continue
    ev_time = _parse_ts(event_meta[node_id]["event_time_utc"])
    matches = [tech for tech, start, end in technique_windows.get(pid, []) if start <= ev_time <= end]
    if matches:
        true_label[node_id] = stratus_to_mitre[matches[0]]

resolved_step3 = {}
for node_id in flagged_ids:
    resolved_step3[node_id] = resolve_technique(
        raw_event_by_node[node_id], confidence_by_node[node_id], hgnn_checkpoint_variant="without_triage"
    )

rag_eligible_ids = {n for n, r in resolved_step3.items()
                     if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS}

abstention_pop = {n for n in rag_eligible_ids if n not in true_label}
labeled_known_amb = {n for n in rag_eligible_ids if n in true_label
                      and resolved_step3[n].fallback_reason == "known_ambiguous_family"}
labeled_no_table = {n for n in rag_eligible_ids if n in true_label
                     and resolved_step3[n].fallback_reason == "no_table_entry"}
print(f"Eligible pools: abstention={len(abstention_pop)}  labeled_known_ambiguous_family="
      f"{len(labeled_known_amb)}  labeled_no_table_entry={len(labeled_no_table)}")

# ==========================================================================
# Stratified sample: 5 abstention (3 no_table_entry : 2 known_ambiguous_family)
# + 8 labeled known_ambiguous_family + 12 labeled no_table_entry = 25.
# ==========================================================================
random.seed(SEED)
abstention_no_table = sorted(n for n in abstention_pop
                              if resolved_step3[n].fallback_reason == "no_table_entry")
abstention_known_amb = sorted(n for n in abstention_pop
                               if resolved_step3[n].fallback_reason == "known_ambiguous_family")
sample_abstention = random.sample(abstention_no_table, 3) + random.sample(abstention_known_amb, 2)
sample_known_amb = random.sample(sorted(labeled_known_amb), 8)
sample_no_table = random.sample(sorted(labeled_no_table), 12)

batch_node_ids = sample_abstention + sample_known_amb + sample_no_table
assert len(batch_node_ids) == 25
assert len(set(batch_node_ids)) == 25, "duplicate in sample"
print(f"\nSampled 25 nodes: {len(sample_abstention)} abstention, {len(sample_known_amb)} "
      f"labeled known_ambiguous_family, {len(sample_no_table)} labeled no_table_entry")

# ==========================================================================
# Run the batch, tracking cumulative spend against TOTAL_BUDGET_USD.
# ==========================================================================
print(f"\n{'='*90}\nRUNNING 25-EVENT VALIDATION BATCH (ceiling ${TOTAL_BUDGET_USD:.2f})\n{'='*90}")

results = []
running_total = 0.0
for i, node_id in enumerate(batch_node_ids, 1):
    projected = running_total + rag_fallback.PER_CALL_MAX_BUDGET_USD
    if projected > TOTAL_BUDGET_USD:
        print(f"\nSTOPPING before call {i}/25: running_total=${running_total:.4f} + "
              f"per-call cap ${rag_fallback.PER_CALL_MAX_BUDGET_USD:.2f} would exceed "
              f"${TOTAL_BUDGET_USD:.2f} ceiling.")
        break

    event = raw_event_by_node[node_id]
    reason = resolved_step3[node_id].fallback_reason
    label = true_label.get(node_id, "UNLABELED")
    t0 = datetime.now()
    detail = classify_via_rag_detailed(event, confidence_by_node[node_id], node_id=node_id)
    wall_ms = (datetime.now() - t0).total_seconds() * 1000

    # BUG FIX (2026-08-13): a cache hit's `cost_usd` is the ORIGINAL call's
    # cost, carried in the cache entry for record-keeping -- it must NOT be
    # re-added to running_total, since a cache hit spends nothing new. The
    # first version of this script added it unconditionally, overstating
    # the 25-event batch's total spend by $0.1466 ($0.6565 reported vs.
    # $0.5099 actual -- caught and corrected after the run, not before;
    # fixed here so it can't recur on the much larger 1,857-call run).
    actual_new_spend = 0.0 if detail.get("from_cache") else (detail["cost_usd"] or 0.0)
    running_total += actual_new_spend
    results.append({"node_id": node_id, "fallback_reason": reason, "true_label": label,
                     "event_name": event.get("eventName"), "wall_ms": wall_ms, **detail})

    print(f"[{i:2d}/25] node={node_id[:8]}  eventName={event.get('eventName'):24s}  "
          f"reason={reason:20s}  true_label={label:10s}  "
          f"-> classification={detail['raw_classification']}  confidence={detail['raw_confidence']}  "
          f"technique_id={detail['technique_id']}  from_cache={detail.get('from_cache', False)}  "
          f"new_spend=${actual_new_spend:.4f}  "
          f"wall_ms={wall_ms:.0f}  cache(create/read)={detail['cache_creation_tokens']}/"
          f"{detail['cache_read_tokens']}  attempts={detail['attempts']}  error={detail['error']}  "
          f"running_total=${running_total:.4f}")

print(f"\n{'='*90}\nBATCH COMPLETE: {len(results)}/25 calls made. Total spend: ${running_total:.4f} "
      f"of ${TOTAL_BUDGET_USD:.2f} ceiling.\n{'='*90}")

with open(Path(str(FORENSIQ_ROOT / "phase6/_rag_validation_batch_results.json")), "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, default=str)
print("Full results written to phase6/_rag_validation_batch_results.json")
