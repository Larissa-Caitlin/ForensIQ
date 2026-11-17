#!/usr/bin/env python3
"""
ForensIQ — Phase 6: concurrency test for the RAG fallback layer.

Fires 5 REAL calls concurrently (ThreadPoolExecutor, max_workers=5) against
5 events NOT already in rag_cache.json and NOT part of the 25-event
validation batch -- genuinely fresh, to test real cache-write-then-read
behavior under concurrency, not just re-read an already-warm entry.

BUDGET: $0.30 ceiling approved 2026-08-13. Since concurrent launch means
calls cannot be checked against a running total before each one starts
(all 5 launch near-simultaneously), the safety mechanism here is a
TIGHTENED per-call circuit breaker instead: rag_fallback.
PER_CALL_MAX_BUDGET_USD is temporarily monkey-patched from $0.20 to $0.06
for the duration of this test only (restored after) -- 5 x $0.06 = $0.30
is a genuine worst-case mathematical bound, not just an expectation.
$0.06 is still comfortably above the real measured per-call range from
the 25-event batch ($0.018-0.052).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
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
import fallback_trigger
from fallback_trigger import resolve_technique
import rag_fallback
from rag_fallback import classify_via_rag_detailed, _cache_key, _load_cache

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}
CONCURRENCY = 5
TOTAL_BUDGET_USD = 0.30
TIGHTENED_PER_CALL_CAP = 0.06  # 5 x 0.06 = 0.30, a real worst-case bound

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


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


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

resolved_step3 = {}
for node_id in flagged_ids:
    resolved_step3[node_id] = resolve_technique(
        raw_event_by_node[node_id], confidence_by_node[node_id], hgnn_checkpoint_variant="without_triage"
    )
rag_eligible_ids = {n for n, r in resolved_step3.items()
                     if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS}

# ==========================================================================
# Select 5 events NOT already in rag_cache.json (genuinely fresh cache
# writes) and NOT part of the 25-event batch.
# ==========================================================================
with open(str(FORENSIQ_ROOT / "phase6/_rag_validation_batch_results.json"), encoding="utf-8") as f:
    prior_batch_ids = {r["node_id"] for r in json.load(f)}

existing_cache = _load_cache()
existing_cache_keys = set(existing_cache.keys())

candidates = [n for n in sorted(rag_eligible_ids)
              if n not in prior_batch_ids and _cache_key(raw_event_by_node[n]) not in existing_cache_keys]
print(f"Candidates (eligible, not in prior batch, not already cached): {len(candidates)}")

import random
random.seed(43)  # different seed from the 25-event batch's 42, deliberately
test_node_ids = random.sample(candidates, 5)
print(f"Selected 5 fresh nodes: {[n[:8] for n in test_node_ids]}")
for n in test_node_ids:
    assert _cache_key(raw_event_by_node[n]) not in existing_cache_keys, f"{n} unexpectedly already cached"

# ==========================================================================
# Run concurrently, tightened per-call cap for a real $0.30 worst-case bound.
# ==========================================================================
original_cap = rag_fallback.PER_CALL_MAX_BUDGET_USD
rag_fallback.PER_CALL_MAX_BUDGET_USD = TIGHTENED_PER_CALL_CAP
print(f"\nTemporarily tightened PER_CALL_MAX_BUDGET_USD: {original_cap} -> {TIGHTENED_PER_CALL_CAP} "
      f"(restored after this test). Worst-case bound: {CONCURRENCY} x ${TIGHTENED_PER_CALL_CAP} = "
      f"${CONCURRENCY * TIGHTENED_PER_CALL_CAP:.2f}")

print(f"\n{'='*90}\nRUNNING {CONCURRENCY} CONCURRENT CALLS\n{'='*90}")

results = {}
batch_start = time.monotonic()


def _worker(node_id):
    t0 = time.monotonic()
    detail = classify_via_rag_detailed(raw_event_by_node[node_id], confidence_by_node[node_id], node_id=node_id)
    t1 = time.monotonic()
    return node_id, detail, (t1 - t0)


try:
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as executor:
        futures = {executor.submit(_worker, n): n for n in test_node_ids}
        for future in as_completed(futures):
            node_id, detail, call_wall_s = future.result()
            results[node_id] = {"detail": detail, "wall_s": call_wall_s}
finally:
    rag_fallback.PER_CALL_MAX_BUDGET_USD = original_cap
    print(f"\nPER_CALL_MAX_BUDGET_USD restored to {rag_fallback.PER_CALL_MAX_BUDGET_USD}")

batch_span_s = time.monotonic() - batch_start

print(f"\n{'='*90}\nRESULTS\n{'='*90}")
total_spend = 0.0
for node_id in test_node_ids:
    r = results[node_id]
    d = r["detail"]
    total_spend += d["cost_usd"] or 0.0
    print(f"node={node_id[:8]}  eventName={raw_event_by_node[node_id].get('eventName')}  "
          f"classification={d['raw_classification']}  confidence={d['raw_confidence']}  "
          f"cost=${d['cost_usd'] or 0:.4f}  call_wall_s={r['wall_s']:.1f}  "
          f"cache(create/read)={d['cache_creation_tokens']}/{d['cache_read_tokens']}  "
          f"attempts={d['attempts']}  error={d['error']}")

print(f"\nTotal batch wall-clock span (launch to last completion): {batch_span_s:.1f}s")
print(f"Individual call durations: {[round(results[n]['wall_s'], 1) for n in test_node_ids]}")
print(f"Total spend: ${total_spend:.4f} of ${TOTAL_BUDGET_USD:.2f} ceiling "
      f"(worst-case bound was ${CONCURRENCY * TIGHTENED_PER_CALL_CAP:.2f})")

n_cache_read_hits = sum(1 for n in test_node_ids if (results[n]["detail"]["cache_read_tokens"] or 0) > 0)
print(f"\nCalls showing cache_read_tokens > 0 despite concurrent/near-simultaneous launch: "
      f"{n_cache_read_hits} / {CONCURRENCY}")

with open(str(FORENSIQ_ROOT / "phase6/_rag_concurrency_test_results.json"), "w", encoding="utf-8") as f:
    json.dump({n: {**results[n]["detail"], "wall_s": results[n]["wall_s"]} for n in test_node_ids},
               f, indent=2, default=str)
print("\nFull results written to phase6/_rag_concurrency_test_results.json")
