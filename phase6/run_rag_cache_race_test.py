#!/usr/bin/env python3
"""
ForensIQ — Phase 6: deliberate cache-write race stress test for the
_cache_lock fix (2026-08-13).

The original bug only manifested under concurrent WRITES to genuinely
identical content -- a code/module load check does not reproduce that
condition, so this test deliberately forces it: 8 fresh, verified-
pairwise-distinct-content RAG-eligible events, each submitted 4 times,
CLUSTERED (not round-robin) so that at concurrency=5, multiple copies of
the SAME key are very likely in flight simultaneously -- e.g. the first 5
submissions are 4x node A + 1x node B, maximizing simultaneous-miss
pressure on a single key rather than spreading duplicates out (round-robin
would let concurrency=5 mostly drain before a repeat arrives, under-
stressing the exact race that broke before).

Total: 8 distinct x 4 = 32 submissions. Expected outcome if the fix works:
exactly 8 entries in rag_cache.json for these 8 keys, REGARDLESS of how
many of the 32 submissions ended up making a real (paid) call due to
simultaneous misses -- the invariant under test is "no lost writes", not
"minimum possible real-call count" (some redundant real calls on a
genuinely simultaneous multi-way miss are an accepted, documented residual
of this fix, not a failure).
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
N_DISTINCT = 8
N_REPEATS = 4
TOTAL_BUDGET_USD = 2.00  # generous vs. worst case (32 x ~$0.03 = ~$0.96) -- deliberately
                          # stress-testing a race, so padding for the possibility the
                          # fix doesn't fully hold and most/all 32 end up real calls.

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


print("Loading graph.pt + checkpoint (read-only)...")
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

ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None))

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))
assert not (train_node_ids & held_out_node_ids)

confidence_by_node = {}
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        confidence_by_node[node_id] = prob
flagged_ids = set(confidence_by_node.keys())
assert not (flagged_ids & held_out_node_ids)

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
    resolved_step3[node_id] = resolve_technique(raw_event_by_node[node_id], confidence_by_node[node_id],
                                                  hgnn_checkpoint_variant="without_triage")
rag_eligible_ids = {n for n, r in resolved_step3.items()
                     if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS}

# ==========================================================================
# Select 8 fresh nodes: not already cached, not used in any prior batch,
# and pairwise DISTINCT cache keys (verified, not assumed).
# ==========================================================================
prior_used = set()
for fname in ("_rag_validation_batch_results.json", "_rag_concurrency_test_results.json"):
    p = Path(str(FORENSIQ_ROOT / "phase6")) / fname
    if p.exists():
        with open(p, encoding="utf-8") as f:
            blob = json.load(f)
            ids = blob.keys() if isinstance(blob, dict) else [r["node_id"] for r in blob]
            prior_used.update(ids)
p = Path(str(FORENSIQ_ROOT / "phase6/_rag_intermediate_batch_checkpoint.jsonl.full_backup"))
if p.exists():
    with open(p, encoding="utf-8") as f:
        prior_used.update(json.loads(line)["node_id"] for line in f)

existing_cache_keys = set(_load_cache().keys())

candidates = [n for n in sorted(rag_eligible_ids)
              if n not in prior_used and _cache_key(raw_event_by_node[n]) not in existing_cache_keys]

import random
random.seed(45)
random.shuffle(candidates)

distinct_nodes = []
seen_keys = set()
for n in candidates:
    k = _cache_key(raw_event_by_node[n])
    if k not in seen_keys:
        distinct_nodes.append(n)
        seen_keys.add(k)
    if len(distinct_nodes) == N_DISTINCT:
        break

assert len(distinct_nodes) == N_DISTINCT, f"only found {len(distinct_nodes)} fresh distinct-key candidates"
keys = [_cache_key(raw_event_by_node[n]) for n in distinct_nodes]
assert len(set(keys)) == N_DISTINCT, "cache keys not pairwise distinct -- selection bug"
print(f"Selected {N_DISTINCT} fresh nodes, pairwise-distinct cache keys VERIFIED:")
for n, k in zip(distinct_nodes, keys):
    print(f"  {n[:8]}  {raw_event_by_node[n].get('eventName'):24s}  key={k}")

# CLUSTERED submission order (not round-robin): 4x node A, 4x node B, ...
# -- maximizes simultaneous-miss pressure per key at concurrency=5, the
# specific failure mode being re-tested.
submission_list = [n for n in distinct_nodes for _ in range(N_REPEATS)]
assert len(submission_list) == N_DISTINCT * N_REPEATS == 32
print(f"\nSubmission order (clustered, {len(submission_list)} total): "
      f"{[n[:8] for n in submission_list]}")
print(f"\nExpected outcome if _cache_lock fix works: exactly {N_DISTINCT} entries in rag_cache.json "
      f"for these {N_DISTINCT} keys after the run, regardless of how many of the 32 submissions "
      f"made a real call.")
print(f"Cost estimate: best case {N_DISTINCT} real calls x ~$0.028 = ~${N_DISTINCT*0.028:.2f}; "
      f"worst case (fix doesn't hold) {len(submission_list)} x ~$0.03 = ~${len(submission_list)*0.03:.2f}. "
      f"Requesting ${TOTAL_BUDGET_USD:.2f} ceiling.")

if "--run" not in sys.argv:
    print("\n(dry-run: no LLM calls made. Pass --run to execute.)")
    sys.exit(0)

# ==========================================================================
# Execute, concurrency=5, rolling window (same verified pattern as the
# intermediate batch).
# ==========================================================================
print(f"\n{'='*90}\nRUNNING {len(submission_list)} CALLS ({N_DISTINCT} distinct x {N_REPEATS} repeats), "
      f"CLUSTERED, concurrency={CONCURRENCY}\n{'='*90}")

results = []
running_total = 0.0
batch_start = time.monotonic()


def _worker(node_id):
    t0 = time.monotonic()
    detail = classify_via_rag_detailed(raw_event_by_node[node_id], confidence_by_node[node_id], node_id=node_id)
    wall_s = time.monotonic() - t0
    return node_id, detail, wall_s


with ThreadPoolExecutor(max_workers=CONCURRENCY) as executor:
    futures = {}
    submission_iter = iter(submission_list)

    def _submit_next():
        try:
            n = next(submission_iter)
        except StopIteration:
            return None
        f = executor.submit(_worker, n)
        futures[f] = n
        return f

    for _ in range(min(CONCURRENCY, len(submission_list))):
        _submit_next()

    completed = 0
    while futures:
        done_future = next(as_completed(futures))
        node_id = futures.pop(done_future)
        result_node_id, detail, wall_s = done_future.result()
        new_spend = 0.0 if detail.get("from_cache") else (detail["cost_usd"] or 0.0)
        running_total += new_spend
        completed += 1
        results.append({"node_id": result_node_id, "wall_s": wall_s, **detail})
        print(f"[{completed:2d}/{len(submission_list)}] node={result_node_id[:8]}  "
              f"from_cache={detail.get('from_cache', False)}  new_spend=${new_spend:.4f}  "
              f"wall_s={wall_s:.1f}  running_total=${running_total:.4f}")
        _submit_next()

batch_span_s = time.monotonic() - batch_start
print(f"\n{'='*90}\nRUN COMPLETE: {completed} submissions processed. Wall span: {batch_span_s:.1f}s. "
      f"Total spend: ${running_total:.4f} of ${TOTAL_BUDGET_USD:.2f}.\n{'='*90}")

n_real = sum(1 for r in results if not r.get("from_cache"))
n_cached = sum(1 for r in results if r.get("from_cache"))
print(f"\nOf {len(results)} submissions: {n_real} real calls, {n_cached} cache hits "
      f"(expected: {N_DISTINCT} distinct keys means AT LEAST {len(submission_list)-N_DISTINCT} "
      f"should be cache hits if the fix works perfectly with zero simultaneous-miss redundancy; "
      f"some extra real calls beyond {N_DISTINCT} are an accepted residual of simultaneous first-time "
      f"misses on the SAME key, not a failure -- the pass/fail signal is the final cache-file check below).")

# ==========================================================================
# THE ACTUAL TEST: does rag_cache.json now contain exactly N_DISTINCT
# entries for these keys -- i.e., were ALL of them correctly persisted,
# with none lost to a race (the original bug's signature)?
# ==========================================================================
final_cache = _load_cache()
present = [k for k in keys if k in final_cache]
missing = [k for k in keys if k not in final_cache]
print(f"\n{'='*90}\nCACHE-PERSISTENCE CHECK (the actual pass/fail test)\n{'='*90}")
print(f"Distinct keys expected: {N_DISTINCT}")
print(f"Keys present in rag_cache.json after the run: {len(present)}")
print(f"Keys MISSING (lost writes -- the original bug's signature): {len(missing)}")
if missing:
    print(f"  MISSING KEYS: {missing}")
    print("\n*** FIX DID NOT FULLY HOLD -- lost write(s) detected, same failure mode as before. ***")
else:
    print("\n*** FIX CONFIRMED: zero lost writes under deliberate clustered concurrent-miss stress. ***")

with open(str(FORENSIQ_ROOT / "phase6/_rag_cache_race_test_results.json"), "w", encoding="utf-8") as f:
    json.dump({"results": results, "expected_distinct_keys": N_DISTINCT,
               "keys_present_after_run": len(present), "keys_missing": missing}, f, indent=2, default=str)
print("\nFull results written to phase6/_rag_cache_race_test_results.json")
