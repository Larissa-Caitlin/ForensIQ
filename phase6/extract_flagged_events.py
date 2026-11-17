#!/usr/bin/env python3
"""
ForensIQ — Phase 6, Step 1: wire the real input.

Loads hgnn_checkpoint_final_without_triage.pt (the trustworthy Phase 5
artifact, NOT _with_triage), runs it once over the full graph to get each
api_action node's P(attack-relevant), and cross-references every FLAGGED
node (P > 0.5, the model's own binary decision boundary -- distinct from
fallback_trigger.py's separate NODE_CONFIDENCE_FALLBACK_THRESHOLD=0.70,
which is applied downstream, not here) back to its raw CloudTrail event
dict, via nodes_api_action.jsonl's raw_event_ref pointer into
phase1\\ct-logs-final\\*.json.gz.

SCOPE: training nodes only in this step (via HeldOutGuard, same pattern as
Phases 4-5). The 5 held-out incidents are not touched here or in steps 2-4,
per instruction -- this whole step is dry-run/review only, not run across
the full graph yet.

This is READ-ONLY against hgnn_checkpoint_final_without_triage.pt (loaded,
never re-saved) and against ct-logs-final (never modified).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import re
import sys
import gzip
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5  # the HGNN's own binary decision boundary -- "is this node
                            # flagged at all". Separate from fallback_trigger.py's
                            # NODE_CONFIDENCE_FALLBACK_THRESHOLD (0.70), which decides
                            # whether an already-flagged node goes to RAG fallback.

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


# ==========================================================================
# HeteroConvV2 / EdgeConditionedNEXT -- copied verbatim from train_hgnn.py
# so the saved state_dict loads cleanly. NOT modified.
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


# ==========================================================================
# Load graph + checkpoint (read-only)
# ==========================================================================
print("Loading graph.pt...")
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}

x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}

next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_abs_log1p = torch.log1p(next_edge_attr_raw.abs())
next_is_negative = (next_edge_attr_raw < 0).float()
next_edge_features = torch.cat([next_abs_log1p, next_is_negative], dim=1)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}

print(f"Loading {CHECKPOINT_FINAL_WITHOUT_PATH.name} (read-only, state_dict only)...")
ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
assert ckpt["use_triage_feature"] is False
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()

with torch.no_grad():
    all_logits = model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None)
    all_probs = torch.sigmoid(all_logits)
print(f"  inference done. {all_probs.shape[0]} api_action nodes scored.")

# ==========================================================================
# Held-out boundary + training node scope (identical pattern to Phases 4-5)
# ==========================================================================
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))
print(f"Restricting this step to {len(train_node_ids)} training nodes "
      f"(held-out {len(held_out_node_ids)} nodes excluded, not touched).")

# ==========================================================================
# Flagged training nodes: P(attack-relevant) > NODE_FLAG_THRESHOLD
# ==========================================================================
flagged = []  # list of (node_id, global_idx, prob)
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        flagged.append((node_id, idx, prob))
flagged.sort(key=lambda t: -t[2])
print(f"Flagged training nodes (P > {NODE_FLAG_THRESHOLD}): {len(flagged)} / {len(train_node_ids)}")

# ==========================================================================
# raw_event_ref -> raw CloudTrail event dict, for flagged nodes only.
# raw_event_ref format: "<filename>.json.gz#Records[<idx>]"
# Grouped by source file so each .json.gz is opened/decompressed once,
# regardless of how many flagged nodes reference it.
# ==========================================================================
print("\nLoading raw_event_ref for flagged nodes from nodes_api_action.jsonl...")
raw_ref_by_node = {}
flagged_ids = {nid for nid, _, _ in flagged}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in flagged_ids:
            raw_ref_by_node[r["node_id"]] = r["raw_event_ref"]

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")

refs_by_file = {}
for node_id, ref in raw_ref_by_node.items():
    m = REF_PATTERN.match(ref)
    assert m, f"unexpected raw_event_ref format: {ref}"
    fname, rec_idx = m.group("file"), int(m.group("idx"))
    refs_by_file.setdefault(fname, []).append((node_id, rec_idx))

print(f"Flagged nodes reference {len(refs_by_file)} distinct raw log files "
      f"(each opened once).")

raw_event_by_node = {}
for fname, entries in refs_by_file.items():
    fpath = PHASE1_DIR / fname
    with gzip.open(fpath, "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for node_id, rec_idx in entries:
        event = records[rec_idx]
        assert event["eventID"] == node_id, (
            f"raw_event_ref mismatch: {fname}#Records[{rec_idx}] has eventID "
            f"{event['eventID']}, expected {node_id}"
        )
        raw_event_by_node[node_id] = event

print(f"Resolved {len(raw_event_by_node)} / {len(flagged)} raw events.")

# ==========================================================================
# DRY RUN ONLY: show the top 5 highest-confidence flagged nodes' full
# extraction (node_id, confidence, raw event) for review. Does NOT run
# resolve_technique() yet -- that's step 3, after step 2's coverage
# validation.
# ==========================================================================
print("\n" + "=" * 78)
print("SAMPLE (top 5 highest-confidence flagged training nodes) -- for review only")
print("=" * 78)
for node_id, idx, prob in flagged[:5]:
    event = raw_event_by_node[node_id]
    print(f"\nnode_id={node_id}  P(attack)={prob:.4f}")
    print(f"  eventSource={event.get('eventSource')}  eventName={event.get('eventName')}  "
          f"eventTime={event.get('eventTime')}")
    print(f"  userIdentity.type={ (event.get('userIdentity') or {}).get('type') }")
    print(f"  additionalEventData keys={list((event.get('additionalEventData') or {}).keys())}")
    print(f"  requestParameters keys={list((event.get('requestParameters') or {}).keys())}")

print("\n" + "=" * 78)
print(f"Step 1 extraction ready: {len(flagged)} flagged training nodes, "
      f"{len(raw_event_by_node)} raw events resolved and eventID-cross-checked.")
print("Not yet run against mitre_lookup_table.py / fallback_trigger.py -- that's step 3.")
print("=" * 78)
