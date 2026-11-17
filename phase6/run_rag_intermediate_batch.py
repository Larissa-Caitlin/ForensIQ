#!/usr/bin/env python3
"""
ForensIQ — Phase 6: ~193-event intermediate RAG validation batch.

Purpose: validate accuracy, concurrency/cache stability over a longer
stretch (~193 calls at concurrency=5, ~39 batches), and checkpoint/resume
robustness -- BEFORE committing to the full 1,857-call run. Approved
2026-08-13, $15 ceiling (point estimate ~$6 at the established $0.030/call
average).

SAMPLING: stratified by TRUE technique label (oracle), not random --
T1078.004 (3, all available), T1552.005 (30 of 83), T1580 (100 of 1535,
oversampling the known_ambiguous_family share), T1485 (40 of 207),
UNLABELED/abstention (20 of 29). T1136.003 excluded entirely: 0 RAG-
eligible representatives exist (100% resolve deterministically already).
Excludes all 30 nodes already used in the 25-event batch and 5-event
concurrency test.

HELD-OUT BOUNDARY: reconfirmed explicit, not assumed -- see
flagged_ids/held_out_node_ids assertions below, same pattern as every
prior Phase 6 script.

CHECKPOINT/RESUME: results are appended to
_rag_intermediate_batch_checkpoint.jsonl as EACH call completes (not
batched at the end), thread-safe via a lock. On startup, the script reads
this file, determines which of the target node_ids are already done, and
only submits the REMAINING ones -- a crash or interrupt partway through
loses at most the in-flight batch, not prior progress, and re-running
this script is idempotent (already-done nodes are never re-classified,
never re-billed).
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
import threading
import time
from collections import Counter, defaultdict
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
CHECKPOINT_FILE = Path(str(FORENSIQ_ROOT / "phase6/_rag_intermediate_batch_checkpoint.jsonl"))

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}
CONCURRENCY = 5
TOTAL_BUDGET_USD = 15.00
SEED = 44  # distinct from the 25-event batch (42) and concurrency test (43)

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
# CHECKPOINT/RESUME MECHANISM
# ==========================================================================
_checkpoint_lock = threading.Lock()


def load_checkpoint() -> dict:
    """Returns {node_id: result_dict} for every already-completed node."""
    done = {}
    if CHECKPOINT_FILE.exists():
        with open(CHECKPOINT_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                done[rec["node_id"]] = rec
    return done


def append_checkpoint(record: dict) -> None:
    """Thread-safe append -- one JSON object per line, flushed immediately
    so a crash loses at most the in-flight batch, never completed work."""
    with _checkpoint_lock:
        with open(CHECKPOINT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")
            f.flush()


if __name__ == "__main__" and "--test-checkpoint-logic" in sys.argv:
    # Self-test, no API calls: proves resume logic is correct before it's
    # trusted with real spend. Uses a throwaway checkpoint file.
    test_path = Path(str(FORENSIQ_ROOT / "phase6/_checkpoint_selftest.jsonl"))
    CHECKPOINT_FILE = test_path
    if test_path.exists():
        test_path.unlink()
    append_checkpoint({"node_id": "fake-a", "technique_id": "T1580"})
    append_checkpoint({"node_id": "fake-b", "technique_id": None})
    done = load_checkpoint()
    assert set(done.keys()) == {"fake-a", "fake-b"}
    assert done["fake-a"]["technique_id"] == "T1580"
    target = ["fake-a", "fake-b", "fake-c", "fake-d"]
    remaining = [n for n in target if n not in done]
    assert remaining == ["fake-c", "fake-d"], remaining
    # simulate resuming: append more, reload, confirm no duplication/loss
    append_checkpoint({"node_id": "fake-c", "technique_id": "T1485"})
    done2 = load_checkpoint()
    assert set(done2.keys()) == {"fake-a", "fake-b", "fake-c"}
    assert len(done2) == 3, "checkpoint reload produced wrong count -- corruption or duplication"
    test_path.unlink()
    print("CHECKPOINT SELF-TEST PASSED: load/append/resume logic verified, no API calls made.")
    sys.exit(0)

# ==========================================================================
# Setup (real, read-only) -- reproduces flagged/eligible population.
# ==========================================================================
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

# --- HELD-OUT BOUNDARY: reconfirmed, asserted, not assumed ---
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))
assert not (train_node_ids & held_out_node_ids), "held-out node leaked into training set"

confidence_by_node = {}
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        confidence_by_node[node_id] = prob
flagged_ids = set(confidence_by_node.keys())
assert not (flagged_ids & held_out_node_ids), "held-out node leaked into flagged set"
print(f"Held-out boundary reconfirmed: {len(held_out_node_ids)} held-out nodes, "
      f"0 present in flagged_ids (asserted).")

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
assert not (set(pid for pid, _ in windows_raw) & held_out_pass_ids), "held-out pass_id in technique windows"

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
    resolved_step3[node_id] = resolve_technique(raw_event_by_node[node_id], confidence_by_node[node_id],
                                                  hgnn_checkpoint_variant="without_triage")

rag_eligible_ids = {n for n, r in resolved_step3.items()
                     if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS}

# ==========================================================================
# Stratified sample -- see module docstring for the exact quotas.
# ==========================================================================
import random
random.seed(SEED)

prior_used = set()
for fname in ("_rag_validation_batch_results.json", "_rag_concurrency_test_results.json"):
    p = Path(str(FORENSIQ_ROOT / "phase6")) / fname
    if p.exists():
        with open(p, encoding="utf-8") as f:
            blob = json.load(f)
            ids = blob.keys() if isinstance(blob, dict) else [r["node_id"] for r in blob]
            prior_used.update(ids)

def _pool(label, reason=None):
    return sorted(n for n in rag_eligible_ids if n not in prior_used
                  and true_label.get(n, "UNLABELED") == label
                  and (reason is None or resolved_step3[n].fallback_reason == reason))

sample = []
sample += _pool("T1078.004")  # all 3
sample += random.sample(_pool("T1552.005", "known_ambiguous_family"), 15)
sample += random.sample(_pool("T1552.005", "no_table_entry"), 15)
sample += random.sample(_pool("T1580", "no_table_entry"), 70)
sample += random.sample(_pool("T1580", "known_ambiguous_family"), 30)
sample += random.sample(_pool("T1485", "no_table_entry"), 40)
sample += random.sample(_pool("UNLABELED"), 20)
assert len(sample) == len(set(sample)), "duplicate in stratified sample"
print(f"\nStratified sample built: {len(sample)} nodes")
print(f"  T1078.004={len(_pool('T1078.004'))} (all used)  "
      f"T1552.005 pool sizes: known_amb={len(_pool('T1552.005','known_ambiguous_family'))} "
      f"no_table={len(_pool('T1552.005','no_table_entry'))}")

with open(str(FORENSIQ_ROOT / "phase6/_rag_intermediate_sample.json"), "w", encoding="utf-8") as f:
    json.dump({"sample_node_ids": sample, "seed": SEED}, f, indent=2)
print("Sample written to phase6/_rag_intermediate_sample.json for review.")

if "--run" not in sys.argv:
    print("\n(dry-run: sample built and written, no LLM calls made. Pass --run to execute.)")
    sys.exit(0)

# ==========================================================================
# EXECUTION: checkpoint-aware, concurrency=5. Resumable -- already-done
# nodes (per CHECKPOINT_FILE) are skipped and never re-billed.
# ==========================================================================
done = load_checkpoint()
remaining = [n for n in sample if n not in done]
print(f"\n{'='*90}\nRESUMING: {len(done)} already done (from checkpoint), {len(remaining)} remaining "
      f"of {len(sample)} total\n{'='*90}")

running_total = sum((r.get("cost_usd") or 0.0) for r in done.values() if not r.get("from_cache"))
print(f"Spend already logged in checkpoint (prior run, if resuming): ${running_total:.4f}")


def _worker(node_id):
    t0 = time.monotonic()
    detail = classify_via_rag_detailed(raw_event_by_node[node_id], confidence_by_node[node_id], node_id=node_id)
    wall_s = time.monotonic() - t0
    record = {"node_id": node_id, "fallback_reason": resolved_step3[node_id].fallback_reason,
              "true_label": true_label.get(node_id, "UNLABELED"),
              "event_name": raw_event_by_node[node_id].get("eventName"), "wall_s": wall_s, **detail}
    return record


batch_start = time.monotonic()
n_stopped_early = 0
with ThreadPoolExecutor(max_workers=CONCURRENCY) as executor:
    futures = {}
    remaining_iter = iter(remaining)

    def _submit_next():
        try:
            n = next(remaining_iter)
        except StopIteration:
            return None
        f = executor.submit(_worker, n)
        futures[f] = n
        return f

    for _ in range(min(CONCURRENCY, len(remaining))):
        _submit_next()

    completed = 0
    while futures:
        # rolling window: pull exactly ONE newly-completed future, process
        # it, then submit exactly ONE replacement -- keeps up to CONCURRENCY
        # in flight at all times until remaining_iter is exhausted.
        done_future = next(as_completed(futures))
        node_id = futures.pop(done_future)
        record = done_future.result()
        new_spend = 0.0 if record.get("from_cache") else (record["cost_usd"] or 0.0)
        if running_total + new_spend > TOTAL_BUDGET_USD:
            print(f"\nSTOPPING: running_total=${running_total:.4f} + this call ${new_spend:.4f} "
                  f"would exceed ${TOTAL_BUDGET_USD:.2f} ceiling. Result NOT saved/billed for "
                  f"this node -- it remains unprocessed and resumable.")
            n_stopped_early += 1
            continue
        running_total += new_spend
        append_checkpoint(record)
        completed += 1
        print(f"[{completed:3d}/{len(remaining)}] node={node_id[:8]}  "
              f"eventName={record['event_name']:24s}  true_label={record['true_label']:10s}  "
              f"-> {record['raw_classification']}  conf={record['raw_confidence']}  "
              f"from_cache={record.get('from_cache', False)}  new_spend=${new_spend:.4f}  "
              f"wall_s={record['wall_s']:.1f}  running_total=${running_total:.4f}")
        _submit_next()

batch_span_s = time.monotonic() - batch_start
print(f"\n{'='*90}\nBATCH RUN COMPLETE (this invocation): {completed} processed, {n_stopped_early} "
      f"stopped by budget ceiling. Wall-clock span: {batch_span_s:.1f}s. Total spend: ${running_total:.4f} "
      f"of ${TOTAL_BUDGET_USD:.2f}.\n{'='*90}")
print("Re-run this script (with --run) to resume if incomplete -- checkpoint file preserves all progress.")
