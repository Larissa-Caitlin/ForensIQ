#!/usr/bin/env python3
"""
ForensIQ — Phase 6, Step 3: run resolve_technique() (not lookup() alone)
across all 2,456 flagged training nodes.

Coverage validation (Step 2) is closed: mitre_lookup_table.py is stable at
aggregate precision=0.961 / recall=0.170 in isolation, with every recall
gap traced to a documented, deliberate cause (see coverage_validation.py's
docstring). No further table changes are pending from this script.

This step is the first time NODE_CONFIDENCE_FALLBACK_THRESHOLD (0.70) and
AMBIGUOUS_EVENT_FAMILIES actually run against real data, via
fallback_trigger.resolve_technique(). Goals:
  1. Full resolution_path / fallback_reason breakdown, aggregate and per
     true technique (technique labels via the same campaign-manifest.jsonl
     window-join oracle used in Step 2 -- read-only evaluation oracle only,
     never fed into resolve_technique() itself, which never sees ground
     truth).
  2. Decompose how much of the fallback volume is NEW on top of what
     lookup() alone already left unresolved -- since resolve_technique()
     checks known_ambiguous_family and low_node_confidence BEFORE ever
     calling lookup(), some nodes lookup() COULD have resolved get
     diverted before reaching the table. A per-node cross-tab (lookup()
     alone vs. resolve_technique()'s actual path) makes this precise
     rather than just comparing aggregate totals.
  3. Threshold sensitivity at 0.60 / 0.70 (current) / 0.80, via temporarily
     monkey-patching fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD
     for the sensitivity runs only (restored immediately after) -- this
     script does NOT edit fallback_trigger.py. Any actual threshold change
     requires explicit sign-off and the one-line justification convention
     already established in that file's docstring.

GROUND TRUTH BOUNDARY: same as coverage_validation.py --
GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]),
oracle-only, never a resolve_technique() input.

HELD-OUT BOUNDARY: same hard exclusion as every prior script, asserted.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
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
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import lookup, LOOKUP_TABLE
import fallback_trigger
from fallback_trigger import resolve_technique, AMBIGUOUS_EVENT_FAMILIES

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5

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
# Reproduce Step 1's flagged training-node set + confidences (read-only).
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
assert ckpt["use_triage_feature"] is False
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
print(f"Flagged training nodes: {len(flagged_ids)} (matches Step 1/2's 2,456 by construction)")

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
print(f"Resolved {len(raw_event_by_node)} raw events.")

# ==========================================================================
# True technique label per flagged node, via the Step 2 oracle join
# (ground_truth.jsonl pass_id + campaign-manifest.jsonl technique windows).
# Read-only evaluation oracle -- never passed into resolve_technique().
# ==========================================================================
print("\nLoading ground_truth.jsonl + campaign-manifest.jsonl (guarded, oracle join only)...")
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

true_label = {}  # node_id -> MITRE technique_id, only for labeled nodes
for node_id in flagged_ids:
    pid = pass_id_by_event.get(node_id)
    if pid is None:
        continue
    ev_time = _parse_ts(event_meta[node_id]["event_time_utc"])
    matches = [tech for tech, start, end in technique_windows.get(pid, []) if start <= ev_time <= end]
    if matches:
        true_label[node_id] = stratus_to_mitre[matches[0]]

n_labeled = len(true_label)
print(f"Flagged nodes: {len(flagged_ids)} total  |  labeled={n_labeled}  unlabeled={len(flagged_ids) - n_labeled}")

ALL_TECHNIQUES = sorted(set(stratus_to_mitre.values()))


# ==========================================================================
# Run resolve_technique() at the CURRENT threshold (0.70, unmodified
# fallback_trigger.py) across every flagged node.
# ==========================================================================
def run_resolve_at_threshold(threshold_override=None):
    """Runs resolve_technique() for all flagged nodes. If threshold_override
    is given, temporarily monkey-patches
    fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD for this call only,
    restoring it immediately after -- fallback_trigger.py itself is never
    edited by this function."""
    original = fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD
    if threshold_override is not None:
        fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD = threshold_override
    try:
        results = {}
        for node_id in flagged_ids:
            results[node_id] = resolve_technique(
                raw_event_by_node[node_id],
                confidence_by_node[node_id],
                hgnn_checkpoint_variant="without_triage",
            )
        return results
    finally:
        fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD = original


print(f"\nRunning resolve_technique() at the current threshold "
      f"({fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD}), unmodified fallback_trigger.py...")
results_070 = run_resolve_at_threshold()

# Also run lookup() alone, per node, for the cross-tab decomposition.
lookup_alone = {}
for node_id in flagged_ids:
    m = lookup(raw_event_by_node[node_id])
    lookup_alone[node_id] = m.technique_id if m else None

# ==========================================================================
# AGGREGATE resolution_path / fallback_reason breakdown
# ==========================================================================
print("\n" + "=" * 90)
print("AGGREGATE: resolve_technique() resolution_path / fallback_reason breakdown")
print("=" * 90)

path_counts = Counter(r.resolution_path for r in results_070.values())
print(f"\nresolution_path: {dict(path_counts)}  (of {len(flagged_ids)} flagged nodes)")

reason_counts = Counter(r.fallback_reason for r in results_070.values() if r.resolution_path == "rag_fallback")
print(f"fallback_reason (within rag_fallback): {dict(reason_counts)}")

# ==========================================================================
# PER-TECHNIQUE breakdown (using the oracle true_label; unlabeled reported
# separately)
# ==========================================================================
print("\n" + "=" * 90)
print("PER-TECHNIQUE: resolve_technique() breakdown (true label via Step 2 oracle join)")
print("=" * 90)

for tech in ALL_TECHNIQUES:
    node_ids = [n for n in flagged_ids if true_label.get(n) == tech]
    if not node_ids:
        print(f"\n{tech}: 0 labeled flagged nodes")
        continue
    paths = Counter(results_070[n].resolution_path for n in node_ids)
    reasons = Counter(results_070[n].fallback_reason for n in node_ids
                       if results_070[n].resolution_path == "rag_fallback")
    n_correct_det = sum(1 for n in node_ids
                         if results_070[n].resolution_path == "deterministic"
                         and results_070[n].technique_id == tech)
    print(f"\n{tech}: n={len(node_ids)}")
    print(f"  resolution_path: {dict(paths)}  (of which {n_correct_det} deterministic AND correct)")
    print(f"  fallback_reason: {dict(reasons)}")

unlabeled_ids = [n for n in flagged_ids if n not in true_label]
paths_u = Counter(results_070[n].resolution_path for n in unlabeled_ids)
reasons_u = Counter(results_070[n].fallback_reason for n in unlabeled_ids
                     if results_070[n].resolution_path == "rag_fallback")
print(f"\nUNLABELED (no true technique via oracle join): n={len(unlabeled_ids)}")
print(f"  resolution_path: {dict(paths_u)}")
print(f"  fallback_reason: {dict(reasons_u)}")

# ==========================================================================
# DECOMPOSITION: what do the confidence gate + ambiguous-family gate add
# ON TOP of what lookup() alone already left unresolved? Cross-tab per
# node: could lookup() alone have resolved it, vs. what resolve_technique()
# actually did.
# ==========================================================================
print("\n" + "=" * 90)
print("DECOMPOSITION: gates' effect beyond the table's own gaps")
print("=" * 90)

n_lookup_would_resolve = sum(1 for v in lookup_alone.values() if v is not None)
n_resolve_technique_deterministic = path_counts.get("deterministic", 0)
print(f"\nlookup() alone would resolve:        {n_lookup_would_resolve} / {len(flagged_ids)}")
print(f"resolve_technique() actually resolves (deterministic): {n_resolve_technique_deterministic} / {len(flagged_ids)}")

stolen = [n for n in flagged_ids
          if lookup_alone[n] is not None and results_070[n].resolution_path == "rag_fallback"]
stolen_reasons = Counter(results_070[n].fallback_reason for n in stolen)
print(f"\n'Stolen' nodes -- lookup() COULD have resolved these, but resolve_technique() diverted "
      f"them to fallback BEFORE reaching the table (gate order: known_ambiguous_family, then "
      f"low_node_confidence, then lookup()): {len(stolen)}")
print(f"  reasons: {dict(stolen_reasons)}")

newly_reasoned = [n for n in flagged_ids
                   if lookup_alone[n] is None and results_070[n].resolution_path == "rag_fallback"
                   and results_070[n].fallback_reason in ("known_ambiguous_family", "low_node_confidence")]
print(f"\nNodes lookup() alone ALSO could not resolve, but which now carry a more specific reason "
      f"(known_ambiguous_family / low_node_confidence) instead of no_table_entry/ambiguous_predicates "
      f"because a gate fired before lookup() ran: {len(newly_reasoned)}")
print(f"  (these were already unresolved either way -- gate order just relabels WHY, doesn't change "
      f"the resolution_path outcome for this subset)")

n_confidence_only = sum(1 for r in results_070.values() if r.fallback_reason == "low_node_confidence")
n_ambiguous_family_only = sum(1 for r in results_070.values() if r.fallback_reason == "known_ambiguous_family")
print(f"\nTotal low_node_confidence: {n_confidence_only}  |  Total known_ambiguous_family: {n_ambiguous_family_only}")
print(f"Of the {len(stolen)} 'stolen' (net-new fallback) nodes: "
      f"{stolen_reasons.get('known_ambiguous_family', 0)} known_ambiguous_family, "
      f"{stolen_reasons.get('low_node_confidence', 0)} low_node_confidence")

# ==========================================================================
# THRESHOLD SENSITIVITY: 0.60 / 0.70 (current) / 0.80, via temporary
# monkey-patch only. fallback_trigger.py is NOT edited by this script.
# ==========================================================================
print("\n" + "=" * 90)
print("THRESHOLD SENSITIVITY (temporary monkey-patch for this comparison only -- "
      "fallback_trigger.py NOT edited)")
print("=" * 90)

for thr in (0.60, 0.70, 0.80):
    res = run_resolve_at_threshold(threshold_override=thr)
    paths = Counter(r.resolution_path for r in res.values())
    reasons = Counter(r.fallback_reason for r in res.values() if r.resolution_path == "rag_fallback")
    n_det = paths.get("deterministic", 0)
    det_nodes = {n: r for n, r in res.items() if r.resolution_path == "deterministic"}
    # VERIFIED WRONG requires a true_label that DIFFERS from the resolved
    # technique_id -- distinct from UNVERIFIABLE (no true_label exists at
    # all, so nothing to check against). Conflating these two into one
    # "wrong/unverifiable" bucket overclaims: it reads as if some fraction
    # were confirmed incorrect, when (empirically, checked explicitly
    # below) the non-matching set has always been 100% unverifiable, 0%
    # verified wrong, at every threshold tested.
    n_verified_correct = sum(1 for n, r in det_nodes.items() if true_label.get(n) == r.technique_id)
    n_verified_wrong = sum(1 for n, r in det_nodes.items()
                            if n in true_label and true_label[n] != r.technique_id)
    n_unverifiable = sum(1 for n in det_nodes if n not in true_label)
    print(f"\nthreshold={thr}:")
    print(f"  resolution_path: {dict(paths)}")
    print(f"  fallback_reason: {dict(reasons)}")
    print(f"  of {n_det} deterministic resolutions: {n_verified_correct} verified correct "
          f"(labeled, matches oracle true_label), {n_verified_wrong} VERIFIED WRONG (labeled, "
          f"differs from oracle true_label), {n_unverifiable} unverifiable (no true_label at all "
          f"-- see _inspect_step3_unlabeled_and_wrong.py for the per-node breakdown of this set)")

print("\n" + "=" * 90)
print("Step 3 run complete. fallback_trigger.py NOT modified. mitre_lookup_table.py NOT modified. "
      "Held-out incidents not touched (asserted above, not just filtered).")
print("=" * 90)
