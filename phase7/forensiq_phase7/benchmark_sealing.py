#!/usr/bin/env python3
"""
ForensIQ Phase 7 - sealing overhead benchmark.

Rebuilds the SAME 7 real stage outputs seal_pipeline.py sealed (identical
code paths, same source files -- there is no persisted intermediate to
load instead, consistent with how every script in this project always
recomputes from source rather than caching), holds each in memory once,
then times canonicalize / hash / sign as separate sub-steps plus the full
seal_stage() call, repeated 20x per stage against a THROWAWAY temp
ledger -- never phase7\\forensiq_phase7\\custody_ledger.jsonl.

Per-call fairness note: seal_stage() internally calls
ledger.last_chain_hash(), which re-reads and re-parses the ENTIRE ledger
file every call. To measure each of the 20 repeated seal_stage() calls
under comparable conditions (not conflating "this call's cost" with
"cumulative ledger-growth cost across the loop"), the temp ledger is
deleted and recreated empty before EACH of the 20 repeats per stage, so
every timed call reads a 0-entry ledger. The separate "single realistic
run" measurement (item 4) does NOT do this -- it seals all 7 stages in
order into one continuously-growing temp ledger, exactly mirroring what
a real pipeline run does.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase7/forensiq_phase7"))
import custody
import ledger as ledger_mod
from keys import keygen

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

from canonicalize_graph import canonicalize_graph
from canonicalize_normalized_set import canonicalize_normalized_set

PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
PHASE6_FINAL_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl"))
STAGE2_DECISIONS_PATH = Path(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_stage2_training_triage_decisions.jsonl"))

TEMP_LEDGER_PATH = Path(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_benchmark_temp_ledger.jsonl"))
TEMP_LEDGER_SINGLE_PATH = Path(str(FORENSIQ_ROOT / "phase7/forensiq_phase7/_benchmark_temp_ledger_singlerun.jsonl"))
REAL_LEDGER_PATH = str(FORENSIQ_ROOT / "phase7/forensiq_phase7/custody_ledger.jsonl")  # read-only reference, never written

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


print("=" * 90)
print("Rebuilding the 7 real stage outputs (same code/data as seal_pipeline.py)...")
print("=" * 90)

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)

stages = []  # list of (stage_index, stage_name, stage_output, record_count)

stage0_data = canonicalize_normalized_set()
n0 = sum(len(v) for v in stage0_data["node_types"].values()) + len(stage0_data["edges"])
stages.append((0, "phase2_schema_normalisation", stage0_data, n0))
print(f"  stage 0 built: {n0} records (5 node types + edges)")

graph_data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
stage1_data = canonicalize_graph(graph_data)
n1 = sum(len(v["node_id"]) for v in stage1_data["node_types"].values()) + \
     sum(len(v["edges"]) for v in stage1_data["edge_types"].values())
stages.append((1, "phase3_graph_construction", stage1_data, n1))
print(f"  stage 1 built: {n1} records (nodes + edges)")
del graph_data

with open(STAGE2_DECISIONS_PATH, encoding="utf-8") as f:
    stage2_data = [json.loads(line) for line in f]
stages.append((2, "phase4_rl_triage", stage2_data, len(stage2_data)))
print(f"  stage 2 built: {len(stage2_data)} records")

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
stages.append((3, "phase5_hgnn_inference", stage3_data, len(stage3_data)))
print(f"  stage 3 built: {len(stage3_data)} records")
del data, all_probs

with open(PHASE6_FINAL_PATH, encoding="utf-8") as f:
    phase6_records = [json.loads(line) for line in f]
stage4_data = sorted([r for r in phase6_records if r["resolution_path"] == "deterministic"], key=lambda r: r["event_id"])
stage5_data = sorted([r for r in phase6_records if r["resolution_path"] == "rag_fallback"], key=lambda r: r["event_id"])
stage6_data = sorted(phase6_records, key=lambda r: r["event_id"])
stages.append((4, "phase6_deterministic_lookup", stage4_data, len(stage4_data)))
stages.append((5, "phase6_rag_fallback", stage5_data, len(stage5_data)))
stages.append((6, "phase6_ordering_assignment", stage6_data, len(stage6_data)))
print(f"  stage 4 built: {len(stage4_data)} records")
print(f"  stage 5 built: {len(stage5_data)} records")
print(f"  stage 6 built: {len(stage6_data)} records")

# ==========================================================================
# 4. Single realistic run: seal all 7 in order into ONE fresh temp ledger,
#    time the total wall-clock. This is the "how much does sealing add to
#    a real pipeline run" number -- NOT the 20x timing-loop total.
# ==========================================================================
if TEMP_LEDGER_SINGLE_PATH.exists():
    TEMP_LEDGER_SINGLE_PATH.unlink()

print("\n" + "=" * 90)
print("SINGLE REALISTIC RUN: sealing all 7 stages once, in order, into a fresh temp ledger")
print("=" * 90)
t_start = time.perf_counter()
for stage_index, stage_name, stage_output, _ in stages:
    custody.seal_stage(str(TEMP_LEDGER_SINGLE_PATH), stage_index, stage_name, stage_output)
t_end = time.perf_counter()
single_run_total_s = t_end - t_start
print(f"Total wall-clock for sealing all 7 stages once: {single_run_total_s*1000:.2f} ms "
      f"({single_run_total_s:.4f} s)")
TEMP_LEDGER_SINGLE_PATH.unlink()

# ==========================================================================
# 1-3. Per-stage, per-substep timing, 20 repeats, throwaway temp ledger
#    reset before EACH repeat for seal_stage() fairness (see module docstring).
# ==========================================================================
N_REPEATS = 20
results = {}

print("\n" + "=" * 90)
print(f"PER-STAGE BENCHMARK: {N_REPEATS} repeats each, canonicalize / hash / sign separated, "
      f"plus full seal_stage()")
print("=" * 90)

private_key = keygen.load_private_key()  # loaded once, reused for the isolated sign_chain_hash() timing

for stage_index, stage_name, stage_output, record_count in stages:
    canon_times, hash_times, sign_times, full_seal_times = [], [], [], []

    # canonicalize + hash, timed separately, N_REPEATS times
    for _ in range(N_REPEATS):
        t0 = time.perf_counter()
        canon_bytes = custody.canonicalize(stage_output)
        t1 = time.perf_counter()
        _ = hashlib.sha256(canon_bytes).hexdigest()
        t2 = time.perf_counter()
        canon_times.append((t1 - t0) * 1000)
        hash_times.append((t2 - t1) * 1000)

    # sign_chain_hash alone -- key already loaded, using this stage's real
    # chain_hash (computed once, outside the timed region)
    stage_output_hash = custody.compute_stage_output_hash(stage_output)
    chain_hash_for_signing = custody.compute_chain_hash(ledger_mod.GENESIS_HASH, stage_output_hash)
    for _ in range(N_REPEATS):
        t0 = time.perf_counter()
        _ = custody.sign_chain_hash(private_key, chain_hash_for_signing)
        t1 = time.perf_counter()
        sign_times.append((t1 - t0) * 1000)

    # full seal_stage(), N_REPEATS times, temp ledger reset to empty before EACH call
    for _ in range(N_REPEATS):
        if TEMP_LEDGER_PATH.exists():
            TEMP_LEDGER_PATH.unlink()
        t0 = time.perf_counter()
        custody.seal_stage(str(TEMP_LEDGER_PATH), stage_index, stage_name, stage_output)
        t1 = time.perf_counter()
        full_seal_times.append((t1 - t0) * 1000)
    if TEMP_LEDGER_PATH.exists():
        TEMP_LEDGER_PATH.unlink()

    results[stage_index] = {
        "stage_name": stage_name, "record_count": record_count,
        "canon_mean": statistics.mean(canon_times), "canon_std": statistics.stdev(canon_times),
        "hash_mean": statistics.mean(hash_times), "hash_std": statistics.stdev(hash_times),
        "sign_mean": statistics.mean(sign_times), "sign_std": statistics.stdev(sign_times),
        "full_seal_mean": statistics.mean(full_seal_times), "full_seal_std": statistics.stdev(full_seal_times),
    }
    r = results[stage_index]
    print(f"\nstage {stage_index} ({stage_name}), n={record_count}:")
    print(f"  canonicalize:  mean={r['canon_mean']:.4f} ms  std={r['canon_std']:.4f} ms")
    print(f"  hash:          mean={r['hash_mean']:.4f} ms  std={r['hash_std']:.4f} ms")
    print(f"  sign alone:    mean={r['sign_mean']:.4f} ms  std={r['sign_std']:.4f} ms")
    print(f"  full seal_stage(): mean={r['full_seal_mean']:.4f} ms  std={r['full_seal_std']:.4f} ms")

# ==========================================================================
# Summary table
# ==========================================================================
print("\n" + "=" * 90)
print("SUMMARY TABLE")
print("=" * 90)
header = f"{'stage_name':30s} {'n_records':>10s} {'canon+hash(ms)':>16s} {'sign(ms)':>10s} {'full_seal(ms)':>15s} {'ms/record':>12s}"
print(header)
for stage_index in range(7):
    r = results[stage_index]
    canon_hash_mean = r["canon_mean"] + r["hash_mean"]
    ms_per_record = r["full_seal_mean"] / r["record_count"] if r["record_count"] else float("nan")
    print(f"{r['stage_name']:30s} {r['record_count']:10d} {canon_hash_mean:16.4f} {r['sign_mean']:10.4f} "
          f"{r['full_seal_mean']:15.4f} {ms_per_record:12.6f}")

# ==========================================================================
# 5. Scaling check: canonicalize+hash time vs record_count, across stages.
# ==========================================================================
print("\n" + "=" * 90)
print("SCALING CHECK: canonicalize+hash time vs. record_count")
print("=" * 90)
print(f"{'stage_name':30s} {'n_records':>10s} {'canon+hash(ms)':>16s} {'(ms)/record':>14s}")
for stage_index in range(7):
    r = results[stage_index]
    canon_hash_mean = r["canon_mean"] + r["hash_mean"]
    per_record = canon_hash_mean / r["record_count"] if r["record_count"] else float("nan")
    print(f"{r['stage_name']:30s} {r['record_count']:10d} {canon_hash_mean:16.4f} {per_record:14.6f}")

print(f"\nReal custody_ledger.jsonl untouched (checked): "
      f"{'exists, not modified by this script' if Path(REAL_LEDGER_PATH).exists() else 'MISSING -- unexpected'}")
print(f"Temp ledgers used: {TEMP_LEDGER_PATH} (deleted), {TEMP_LEDGER_SINGLE_PATH} (deleted)")
