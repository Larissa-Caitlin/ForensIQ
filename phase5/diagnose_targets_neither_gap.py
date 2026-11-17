#!/usr/bin/env python3
"""
Diagnostic-only pass (NOT a retrain): investigate why the "targets_neither"
subgroup -- API Action nodes with no TARGETS edge to an EC2 Instance or S3
Bucket -- was consistently the STRONGEST subgroup on training data through
Phase 5 (F1 0.909-0.913 across v1b, v2-without-triage, final convergence)
but REVERSED to the WEAKEST subgroup on held-out evaluation (F1=0.837),
a larger drop than EC2 Instance despite "targets_neither" being the
largest subgroup by node count (17,021 training nodes) -- not explainable
by the same small-sample noise that plausibly explains the EC2 fluctuations.

Loads hgnn_checkpoint_final_without_triage.pt READ-ONLY (state_dict only,
never re-saved, never fine-tuned) and reuses the exact same architecture
definitions and structural (label-free) subgroup partitioning as
train_hgnn.py. Labels are read only inside GroundTruthGuard, only for
computing P/R/F1 and for the pass_id join, exactly as throughout Phase 5.
The 5 held-out incidents are read here because this is POST-hoc analysis
of an already-completed, already-accepted final evaluation -- not a new
training-influencing use, and no gradient/selection step touches them.

This script does three checks, in order:
  1. Composition: incident-tier (full/contained/recon) distribution and
     per-incident-type node counts, training vs. held-out, and whether
     "targets_neither" nodes are disproportionately drawn from a
     particular tier.
  2. Per-held-out-incident "targets_neither" F1 breakdown (5 incidents
     individually, not just pooled).
  3. Error inspection: sample FPs/FNs in the held-out "targets_neither"
     subgroup, looking for a pattern in event_name / event_source.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import bisect
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"

HIDDEN_DIM = 32


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


# ==========================================================================
# Load graph.pt + node index (identical to train_hgnn.py's top section)
# ==========================================================================
print("Loading graph.pt...")
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)

with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}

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
x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
in_dims_full = {ntype: data[ntype].x.shape[1] for ntype in FULL_NODE_TYPES}

next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_abs_log1p = torch.log1p(next_edge_attr_raw.abs())
next_is_negative = (next_edge_attr_raw < 0).float()
next_edge_features = torch.cat([next_abs_log1p, next_is_negative], dim=1)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}

ec2_targeters = set(data[("api_action", "TARGETS", "ec2_instance")].edge_index[0].tolist())
s3_targeters = set(data[("api_action", "TARGETS", "s3_bucket")].edge_index[0].tolist())


# ==========================================================================
# HeteroConvV2 / EdgeConditionedNEXT -- copied verbatim from train_hgnn.py
# so the saved state_dict loads cleanly. NOT modified, NOT retrained here.
# ==========================================================================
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
    def __init__(self, in_dims: dict, hidden_dim=HIDDEN_DIM, use_triage_feature=False):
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
        logits = self.classifier(h_dict["api_action"]).squeeze(-1)
        return logits


print(f"\nLoading {CHECKPOINT_FINAL_WITHOUT_PATH.name} (state_dict only, read-only, no retrain)...")
ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
assert ckpt["use_triage_feature"] is False
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
print(f"  loaded. converged_at_epoch={ckpt['converged_at_epoch']}, "
      f"train_f1={ckpt['train_prf1']['f1']:.4f}, "
      f"held_out_pooled_f1={ckpt['held_out_breakdown']['pooled']['f1']:.4f}, "
      f"held_out_targets_neither_f1={ckpt['held_out_breakdown']['targets_neither']['f1']:.4f}  "
      f"(reproducing this number below as a sanity check on the diagnostic setup)")

with torch.no_grad():
    all_logits = model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None)

# ==========================================================================
# Labels: GroundTruthGuard-only, exactly as throughout Phase 5.
# ==========================================================================
print("\nLoading labels (guarded)...")
labels_by_node = {}
pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            labels_by_node[r["event_id"]] = r["is_synthetic_pass_event"]
            if r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_meta[r["node_id"]] = r

# ==========================================================================
# Sanity check: reproduce the checkpoint's own held-out targets_neither F1
# using this script's independently-rebuilt graph/model, to confirm the
# diagnostic setup matches the original training script exactly before
# trusting any further breakdown computed here.
# ==========================================================================
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
held_out_ids_list = sorted(held_out_node_ids)
held_out_idx = torch.tensor([api_action_id_to_idx[n] for n in held_out_ids_list], dtype=torch.long)
held_out_labels = torch.tensor([1.0 if labels_by_node[n] else 0.0 for n in held_out_ids_list],
                                dtype=torch.float32)
ho_logits = all_logits[held_out_idx]


def _prf1(positions, logits_slice, labels_slice):
    if not positions:
        return None
    pos_t = torch.tensor(positions, dtype=torch.long)
    preds = (torch.sigmoid(logits_slice[pos_t]) > 0.5).float()
    lab = labels_slice[pos_t]
    tp = ((preds == 1) & (lab == 1)).sum().item(); fp = ((preds == 1) & (lab == 0)).sum().item()
    fn = ((preds == 0) & (lab == 1)).sum().item(); tn = ((preds == 0) & (lab == 0)).sum().item()
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"n": len(positions), "n_pos": int(tp + fn), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


idx_list = held_out_idx.tolist()
groups_all = {"targets_ec2_only": [], "targets_s3_only": [], "targets_neither": []}
for pos, global_idx in enumerate(idx_list):
    if global_idx in ec2_targeters:
        groups_all["targets_ec2_only"].append(pos)
    elif global_idx in s3_targeters:
        groups_all["targets_s3_only"].append(pos)
    else:
        groups_all["targets_neither"].append(pos)

reproduced_neither = _prf1(groups_all["targets_neither"], ho_logits, held_out_labels)
print(f"  reproduced targets_neither F1 here: {reproduced_neither['f1']:.4f}  "
      f"(matches checkpoint: {abs(reproduced_neither['f1'] - ckpt['held_out_breakdown']['targets_neither']['f1']) < 1e-6})")

# ==========================================================================
# Incident (pass_id) membership for ALL 24 genuine passes, via the same
# [min,max]-labeled-event-window join method used throughout Phase 4/5
# (held_out_guard.py, train_hgnn.py's triage-feature section). Purely
# structural (event_time_utc + pass_id join), not a new label-use pattern.
# ==========================================================================
with open(PHASE1_DIR / "formal-pass-ids.json", encoding="utf-8") as f:
    tier_map_raw = json.load(f)
tier_by_pass = {pid: tier for tier, ids in tier_map_raw.items() for pid in ids}
all_pass_ids = list(tier_by_pass.keys())

events_by_pass = defaultdict(list)
for event_id, pid in pass_id_by_event.items():
    events_by_pass[pid].append(event_id)

event_time = {nid: _parse_ts(r["event_time_utc"]) for nid, r in event_meta.items()}
all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]

incident_node_ids = {}
for pid in all_pass_ids:
    pos_events = events_by_pass.get(pid, [])
    if not pos_events:
        incident_node_ids[pid] = []
        continue
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    incident_node_ids[pid] = all_ids_sorted[lo:hi]

ARTIFACT_PASS_ID = "c6e353d0-25cc-4aa4-b78d-fc4908958b9b"  # known Phase 1 polling-collapse artifact

# ==========================================================================
# CHECK 1: composition -- tier distribution + targets_neither share,
# training vs. held-out, with and without the known artifact pass.
# ==========================================================================
print("\n" + "=" * 78)
print("CHECK 1: incident-type (tier) composition, training vs. held-out")
print("=" * 78)

training_pass_ids = [p for p in all_pass_ids if p not in held_out_pass_ids]
print(f"Training incidents: {len(training_pass_ids)}   Held-out incidents: {len(held_out_pass_ids)}")

tier_counts_train = Counter(tier_by_pass[p] for p in training_pass_ids)
tier_counts_ho = Counter(tier_by_pass[p] for p in held_out_pass_ids)
print(f"\nTier counts (# incidents):")
print(f"  training : {dict(tier_counts_train)}")
print(f"  held-out : {dict(tier_counts_ho)}")
print(f"Tier proportions:")
for t in ("full", "contained", "recon"):
    tr_frac = tier_counts_train.get(t, 0) / len(training_pass_ids)
    ho_frac = tier_counts_ho.get(t, 0) / len(held_out_pass_ids)
    print(f"  {t:10s} training={tr_frac:.3f}  held-out={ho_frac:.3f}  "
          f"{'*** over-represented in held-out ***' if ho_frac > tr_frac + 0.10 else ''}")

print(f"\nPer-incident node counts and targets_neither share "
      f"(node counted as targets_neither if it has no TARGETS edge to ec2_instance or s3_bucket):")


def _incident_neither_stats(pid):
    node_ids = incident_node_ids.get(pid, [])
    if not node_ids:
        return None
    idxs = [api_action_id_to_idx[n] for n in node_ids if n in api_action_id_to_idx]
    n_total = len(idxs)
    n_neither = sum(1 for i in idxs if i not in ec2_targeters and i not in s3_targeters)
    n_ec2 = sum(1 for i in idxs if i in ec2_targeters)
    n_s3 = sum(1 for i in idxs if i in s3_targeters)
    return {"n_total": n_total, "n_neither": n_neither, "n_ec2": n_ec2, "n_s3": n_s3,
            "neither_frac": n_neither / n_total if n_total else 0.0}


print("\n  -- TRAINING incidents --")
train_neither_total, train_total = 0, 0
for pid in sorted(training_pass_ids, key=lambda p: tier_by_pass[p]):
    st = _incident_neither_stats(pid)
    if st is None:
        continue
    artifact_flag = "  <-- KNOWN POLLING ARTIFACT (excluded from held-out consideration)" if pid == ARTIFACT_PASS_ID else ""
    print(f"    {pid[:8]}  tier={tier_by_pass[pid]:10s} n_total={st['n_total']:5d}  "
          f"n_neither={st['n_neither']:5d} ({st['neither_frac']*100:5.1f}%)  "
          f"n_ec2={st['n_ec2']:4d}  n_s3={st['n_s3']:5d}{artifact_flag}")
    train_neither_total += st["n_neither"]
    train_total += st["n_total"]

print(f"\n  Training pooled: n_total={train_total}  n_neither={train_neither_total}  "
      f"({100*train_neither_total/train_total:.1f}%)")
train_total_no_artifact = train_total - (_incident_neither_stats(ARTIFACT_PASS_ID) or {"n_total": 0})["n_total"]
train_neither_no_artifact = train_neither_total - (_incident_neither_stats(ARTIFACT_PASS_ID) or {"n_neither": 0})["n_neither"]
print(f"  Training pooled EXCLUDING artifact pass: n_total={train_total_no_artifact}  "
      f"n_neither={train_neither_no_artifact}  ({100*train_neither_no_artifact/train_total_no_artifact:.1f}%)")

print("\n  -- HELD-OUT incidents --")
ho_neither_total, ho_total = 0, 0
for pid in sorted(held_out_pass_ids, key=lambda p: tier_by_pass[p]):
    st = _incident_neither_stats(pid)
    print(f"    {pid[:8]}  tier={tier_by_pass[pid]:10s} n_total={st['n_total']:5d}  "
          f"n_neither={st['n_neither']:5d} ({st['neither_frac']*100:5.1f}%)  "
          f"n_ec2={st['n_ec2']:4d}  n_s3={st['n_s3']:5d}")
    ho_neither_total += st["n_neither"]
    ho_total += st["n_total"]

print(f"\n  Held-out pooled: n_total={ho_total}  n_neither={ho_neither_total}  "
      f"({100*ho_neither_total/ho_total:.1f}%)")

# ==========================================================================
# CHECK 2: per-held-out-incident targets_neither F1
# ==========================================================================
print("\n" + "=" * 78)
print("CHECK 2: per-held-out-incident targets_neither F1 (not just pooled)")
print("=" * 78)

held_out_idx_set = set(held_out_idx.tolist())
per_incident_results = {}
for pid in sorted(held_out_pass_ids, key=lambda p: tier_by_pass[p]):
    node_ids = incident_node_ids.get(pid, [])
    neither_positions = []
    for pos, global_idx in enumerate(idx_list):
        node_id = held_out_ids_list[pos]
        if node_id in node_ids and global_idx not in ec2_targeters and global_idx not in s3_targeters:
            neither_positions.append(pos)
    r = _prf1(neither_positions, ho_logits, held_out_labels)
    per_incident_results[pid] = r
    if r is None:
        print(f"  {pid[:8]} tier={tier_by_pass[pid]:10s}  n=0 targets_neither nodes")
    else:
        print(f"  {pid[:8]} tier={tier_by_pass[pid]:10s}  n={r['n']:4d} n_pos={r['n_pos']:3d}  "
              f"precision={r['precision']:.4f}  recall={r['recall']:.4f}  f1={r['f1']:.4f}  "
              f"(tp={r['tp']} fp={r['fp']} fn={r['fn']} tn={r['tn']})")

f1s = [r["f1"] for r in per_incident_results.values() if r is not None and r["n"] >= 5]
if f1s:
    print(f"\n  targets_neither F1 across held-out incidents (n>=5 only): "
          f"min={min(f1s):.4f}  max={max(f1s):.4f}  spread={max(f1s)-min(f1s):.4f}")
    uniform = (max(f1s) - min(f1s)) < 0.15
    print(f"  {'Roughly UNIFORM drop across incidents' if uniform else 'NOT uniform -- concentrated in specific incident(s)'}")

# ==========================================================================
# CHECK 3: error inspection -- FP/FN sample in held-out targets_neither
# ==========================================================================
print("\n" + "=" * 78)
print("CHECK 3: error inspection -- targets_neither held-out FPs/FNs")
print("=" * 78)

neither_positions_all = groups_all["targets_neither"]
pos_t = torch.tensor(neither_positions_all, dtype=torch.long)
preds = (torch.sigmoid(ho_logits[pos_t]) > 0.5).float()
probs = torch.sigmoid(ho_logits[pos_t])
lab = held_out_labels[pos_t]

fp_positions = [neither_positions_all[i] for i in range(len(neither_positions_all))
                if preds[i] == 1 and lab[i] == 0]
fn_positions = [neither_positions_all[i] for i in range(len(neither_positions_all))
                if preds[i] == 0 and lab[i] == 1]
tp_positions = [neither_positions_all[i] for i in range(len(neither_positions_all))
                if preds[i] == 1 and lab[i] == 1]
print(f"\ntargets_neither held-out: n={len(neither_positions_all)}  "
      f"tp={len(tp_positions)}  fp={len(fp_positions)}  fn={len(fn_positions)}")

pass_id_by_node = {}
for pid, node_ids in incident_node_ids.items():
    for n in node_ids:
        pass_id_by_node[n] = pid


def _describe(position):
    node_id = held_out_ids_list[position]
    meta = event_meta.get(node_id, {})
    prob = torch.sigmoid(all_logits[held_out_idx[position]]).item()
    pid = pass_id_by_node.get(node_id, "none")
    return (node_id, meta.get("event_name"), meta.get("event_source"),
            meta.get("read_only"), pid[:8] if pid != "none" else "none", prob)


print(f"\nFalse positives (predicted positive, truly negative) -- {len(fp_positions)} total, "
      f"showing up to 15:")
for position in fp_positions[:15]:
    nid, ename, esrc, ro, pid8, prob = _describe(position)
    print(f"    {nid[:8]}  event={ename:30s} source={esrc:25s} read_only={ro!s:6s} "
          f"incident={pid8}  p(attack)={prob:.3f}")

print(f"\nFalse negatives (predicted negative, truly positive/attack) -- {len(fn_positions)} total, "
      f"showing up to 15:")
for position in fn_positions[:15]:
    nid, ename, esrc, ro, pid8, prob = _describe(position)
    print(f"    {nid[:8]}  event={ename:30s} source={esrc:25s} read_only={ro!s:6s} "
          f"incident={pid8}  p(attack)={prob:.3f}")

fp_event_names = Counter(event_meta[held_out_ids_list[p]]["event_name"] for p in fp_positions)
fn_event_names = Counter(event_meta[held_out_ids_list[p]]["event_name"] for p in fn_positions)
all_neither_event_names = Counter(event_meta[held_out_ids_list[p]]["event_name"] for p in neither_positions_all)

print(f"\nEvent-name distribution, FPs: {fp_event_names.most_common(10)}")
print(f"Event-name distribution, FNs: {fn_event_names.most_common(10)}")
print(f"Event-name distribution, ALL held-out targets_neither (for reference): "
      f"{all_neither_event_names.most_common(10)}")

# Training-set targets_neither event-name distribution, for comparison
train_ids_list = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])
                   if i not in held_out_idx_set]
train_neither_event_names = Counter(
    event_meta[nid]["event_name"] for nid in train_ids_list
    if api_action_id_to_idx[nid] not in ec2_targeters and api_action_id_to_idx[nid] not in s3_targeters
)
print(f"\nEvent-name distribution, TRAINING targets_neither (for comparison): "
      f"{train_neither_event_names.most_common(10)}")

print("\n" + "=" * 78)
print("Diagnostic pass complete. hgnn_checkpoint_final_without_triage.pt was NOT modified.")
print("=" * 78)
