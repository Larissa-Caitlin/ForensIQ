#!/usr/bin/env python3
"""
ForensIQ Phase 7 - seal_pipeline.py

Seals the real outputs of Phases 2-6 into custody_ledger.jsonl (a NEW
ledger, not test_ledger.jsonl/test_ledger_tampered.jsonl), using the
already-regenerated (non-sandbox) Ed25519 key. Locked stage order, per
plan:

  0: phase2_schema_normalisation  -> canonicalize_normalized_set() (6 files,
                                      ground_truth.jsonl excluded)
  1: phase3_graph_construction    -> canonicalize_graph() on graph.pt
  2: phase4_rl_triage             -> de-duped training-set decision records
                                      (build_training_triage_decisions.py's
                                      output; correctness-checked already)
  3: phase5_hgnn_inference        -> full unfiltered HGNN probability array
                                      over TRAINING nodes only, without-
                                      triage checkpoint
  4: phase6_deterministic_lookup  -> mitre_mapping_results_final.jsonl,
                                      resolution_path=="deterministic" (315)
  5: phase6_rag_fallback          -> same file, resolution_path==
                                      "rag_fallback" (60)
  6: phase6_ordering_assignment   -> full mitre_mapping_results_final.jsonl,
                                      post-ordering (2,456)

HELD-OUT NOTE (stages 0 and 1 specifically): Phase 2's normalized output
and Phase 3's graph.pt are, by construction, the shared PRE-SPLIT corpus
every later stage is carved from -- the train/held-out partition is first
applied starting at Phase 4 (training incidents only) and Phase 5 (HGNN
inference restricted to train_node_ids). So stages 0/1 legitimately
contain held-out-window events; this is reported explicitly per stage
below, not silently treated the same as stages 2-6 (which ARE checked and
confirmed to exclude the 5 held-out incidents).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import json
import sys
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase7/forensiq_phase7"))
import custody
from keys import keygen

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

from canonicalize_graph import canonicalize_graph
from canonicalize_normalized_set import canonicalize_normalized_set

LEDGER_PATH = str(FORENSIQ_ROOT / "phase7/forensiq_phase7/custody_ledger.jsonl")
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
PHASE6_FINAL_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"))
STAGE2_DECISIONS_PATH = Path(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_stage2_training_triage_decisions.jsonl"))

HELD_OUT_PASS_PREFIXES = ["c03bae7d", "8bc379a5", "794cee0d", "4b50e67a", "b3797aa3"]

if Path(LEDGER_PATH).exists():
    raise FileExistsError(
        f"{LEDGER_PATH} already exists -- refusing to run again and silently "
        "append a second, inconsistent chain onto it. Delete or move it first "
        "if a genuine re-seal is intended."
    )

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
assert {p[:8] for p in held_out_pass_ids} == set(HELD_OUT_PASS_PREFIXES)
print(f"Held-out boundary loaded: {len(held_out_node_ids)} held-out node_ids across 5 pass_ids.\n")


def report_held_out_check(stage_name, event_ids, is_pre_split=False):
    event_ids = set(event_ids)
    overlap = event_ids & held_out_node_ids
    if is_pre_split:
        print(f"  [{stage_name}] PRE-SPLIT stage: held-out/training partition does not "
              f"apply yet at this point in the pipeline (see module docstring). "
              f"{len(overlap)} of {len(event_ids)} sealed ids fall within a held-out "
              f"incident's time window, by design -- reported honestly, not filtered "
              f"or hidden.")
    else:
        status = "CONFIRMED CLEAN" if not overlap else "*** VIOLATION ***"
        print(f"  [{stage_name}] held-out exclusion check: {len(overlap)} of "
              f"{len(event_ids)} sealed ids are held-out -- {status}")
        if overlap:
            raise RuntimeError(f"Stage {stage_name}: held-out ids leaked into sealed data: "
                                f"{sorted(overlap)[:5]}")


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
        if self.use_triage_feature:
            x_dict["api_action"] = torch.cat([x_dict["api_action"], triage_feature], dim=1)
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        return self.classifier(h_dict["api_action"]).squeeze(-1)


def seal_and_report(stage_index, stage_name, stage_output):
    entry = custody.seal_stage(LEDGER_PATH, stage_index, stage_name, stage_output)
    print(f"  SEALED [{stage_index}] {stage_name}: chain_hash={entry['chain_hash'][:16]}...  "
          f"sig={entry['signature'][:16]}...  signer_key_id={entry['signer_key_id']}")
    return entry


print("=" * 90)
print("STAGE 0: phase2_schema_normalisation")
print("=" * 90)
stage0_data = canonicalize_normalized_set()
stage0_ids = [r["node_id"] for r in stage0_data["node_types"]["api_action"]]
report_held_out_check("stage0", stage0_ids, is_pre_split=True)
seal_and_report(0, "phase2_schema_normalisation", stage0_data)

print("\n" + "=" * 90)
print("STAGE 1: phase3_graph_construction")
print("=" * 90)
graph_data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
stage1_data = canonicalize_graph(graph_data)
stage1_ids = [nid for nid in stage1_data["node_types"]["api_action"]["node_id"]]
report_held_out_check("stage1", stage1_ids, is_pre_split=True)
seal_and_report(1, "phase3_graph_construction", stage1_data)
del graph_data  # free before HGNN load below

print("\n" + "=" * 90)
print("STAGE 2: phase4_rl_triage")
print("=" * 90)
with open(STAGE2_DECISIONS_PATH, encoding="utf-8") as f:
    stage2_data = [json.loads(line) for line in f]
stage2_ids = [r["node_id"] for r in stage2_data]
report_held_out_check("stage2", stage2_ids, is_pre_split=False)
seal_and_report(2, "phase4_rl_triage", stage2_data)

print("\n" + "=" * 90)
print("STAGE 3: phase5_hgnn_inference (full training-node probability array, without-triage)")
print("=" * 90)
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}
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

all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = sorted(guard.get_training_node_ids(all_api_action_ids))
stage3_data = [{"node_id": nid, "p_attack_relevant": all_probs[api_action_id_to_idx[nid]].item()}
               for nid in train_node_ids]
report_held_out_check("stage3", train_node_ids, is_pre_split=False)
seal_and_report(3, "phase5_hgnn_inference", stage3_data)
del data, all_probs

print("\n" + "=" * 90)
print("STAGE 4/5/6: phase6")
print("=" * 90)
with open(PHASE6_FINAL_PATH, encoding="utf-8") as f:
    phase6_records = [json.loads(line) for line in f]
assert len(phase6_records) == 2456

stage4_data = sorted([r for r in phase6_records if r["resolution_path"] == "deterministic"],
                      key=lambda r: r["event_id"])
assert len(stage4_data) == 315
report_held_out_check("stage4", [r["event_id"] for r in stage4_data], is_pre_split=False)
seal_and_report(4, "phase6_deterministic_lookup", stage4_data)

stage5_data = sorted([r for r in phase6_records if r["resolution_path"] == "rag_fallback"],
                      key=lambda r: r["event_id"])
assert len(stage5_data) == 60
report_held_out_check("stage5", [r["event_id"] for r in stage5_data], is_pre_split=False)
seal_and_report(5, "phase6_rag_fallback", stage5_data)

stage6_data = sorted(phase6_records, key=lambda r: r["event_id"])
report_held_out_check("stage6", [r["event_id"] for r in stage6_data], is_pre_split=False)
seal_and_report(6, "phase6_ordering_assignment", stage6_data)

print("\n" + "=" * 90)
print("ALL 7 STAGES SEALED. Running verify.verify_chain()...")
print("=" * 90)
import verify
result = verify.verify_chain(LEDGER_PATH)
verify.print_report(result)
print(f"\nresult.ok={result.ok}  entries_checked={result.entries_checked}")
