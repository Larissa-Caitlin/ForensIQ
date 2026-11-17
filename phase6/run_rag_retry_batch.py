#!/usr/bin/env python3
"""
ForensIQ -- Phase 6: targeted retry of the full batch run's 300 hard
failures, restricted to the 155 approved non-T1485 nodes (T1580=83,
T1552.005=62, UNLABELED=10). T1485's 145 failures are deliberately
excluded -- diagnosed as correct high-confidence abstention on background
reads (GetObject/ListObjects) that never carry genuine T1485 signal (the
real DeleteObject/PutObject/ListObjectVersions events are already resolved
deterministically and never reach RAG), not a classification failure.

Live-tested 2026-08-13: the CLI failure condition (empty-stderr exit-1,
onset ~06:43 UTC during the full run) was confirmed cleared via 2 direct
test calls before this script was written -- both succeeded on attempt 1.

Reuses the SAME checkpoint file as the full run
(_rag_full_batch_checkpoint.jsonl), appending new records for retried
node_ids. This is a deliberate, real-world test of the append-only /
last-line-wins resume logic added to run_rag_full_batch.py, not just a
design check: does NOT rewrite or delete the stale failed lines, only
appends new ones, exactly like a real resume would.

No HGNN reload needed: node_classification_confidence is not used in the
RAG prompt (raw-event-only input, confirmed in the original design
review), so a placeholder value is passed. fallback_reason/true_label/
event_name are carried forward unchanged from each node's existing
(failed) checkpoint record, since none of those change on retry.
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
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import classify_via_rag_detailed

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
CHECKPOINT_FILE = Path(str(FORENSIQ_ROOT / "phase6/_rag_full_batch_checkpoint.jsonl"))

CONCURRENCY = 5
TOTAL_BUDGET_USD = 8.00
EXCLUDED_TRUE_LABEL = "T1485"

# ==========================================================================
# Identify retry targets from the checkpoint itself (dedup by node_id,
# keep-latest -- same pattern as _analyze_full_batch*.py).
# ==========================================================================
with open(CHECKPOINT_FILE, encoding="utf-8") as f:
    lines = f.readlines()
latest_idx = {}
for i, line in enumerate(lines):
    line = line.strip()
    if not line:
        continue
    latest_idx[json.loads(line)["node_id"]] = i
all_records = {json.loads(lines[i])["node_id"]: json.loads(lines[i]) for i in latest_idx.values()}

retry_records = {nid: rec for nid, rec in all_records.items()
                 if rec.get("error") and rec.get("true_label") != EXCLUDED_TRUE_LABEL}
print(f"Retry targets identified from checkpoint: {len(retry_records)}")
from collections import Counter
print("By true_label:", dict(Counter(r["true_label"] for r in retry_records.values())))
assert len(retry_records) == 155, f"expected 155 retry targets, found {len(retry_records)}"

if "--run" not in sys.argv:
    print("\n(dry-run: retry population confirmed, no LLM calls made. Pass --run to execute.)")
    sys.exit(0)

# ==========================================================================
# Raw event reconstruction (read-only, same pattern as every prior script).
# ==========================================================================
retry_ids = set(retry_records.keys())
event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in retry_ids:
            event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
from collections import defaultdict
refs_by_file = defaultdict(list)
for node_id in retry_ids:
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    refs_by_file[m.group("file")].append((node_id, int(m.group("idx"))))
raw_event_by_node = {}
for fname, entries in refs_by_file.items():
    with gzip.open(PHASE1_DIR / fname, "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for node_id, rec_idx in entries:
        ev = records[rec_idx]
        assert ev["eventID"] == node_id
        raw_event_by_node[node_id] = ev
print(f"Raw events reconstructed for all {len(raw_event_by_node)} retry targets.")

# ==========================================================================
# CHECKPOINT APPEND (identical lock pattern to run_rag_full_batch.py --
# deliberately reusing THE SAME FILE, not a separate one, to actually
# exercise append-only/last-line-wins resume in practice).
# ==========================================================================
_checkpoint_lock = threading.Lock()


def append_checkpoint(record: dict) -> None:
    with _checkpoint_lock:
        with open(CHECKPOINT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")
            f.flush()


def _worker(node_id):
    t0 = time.monotonic()
    detail = classify_via_rag_detailed(raw_event_by_node[node_id], 0.9, node_id=node_id)
    wall_s = time.monotonic() - t0
    old = retry_records[node_id]
    record = {"node_id": node_id, "fallback_reason": old["fallback_reason"],
              "true_label": old["true_label"], "event_name": old["event_name"],
              "wall_s": wall_s, **detail}
    return record


running_total = 0.0
n_stopped_early = 0
completed = 0
batch_start = time.monotonic()
remaining_iter = iter(sorted(retry_ids))
with ThreadPoolExecutor(max_workers=CONCURRENCY) as executor:
    futures = {}

    def _submit_next():
        try:
            n = next(remaining_iter)
        except StopIteration:
            return None
        f = executor.submit(_worker, n)
        futures[f] = n
        return f

    for _ in range(min(CONCURRENCY, len(retry_ids))):
        _submit_next()

    while futures:
        done_future = next(as_completed(futures))
        node_id = futures.pop(done_future)
        record = done_future.result()
        new_spend = 0.0 if record.get("from_cache") else (record["cost_usd"] or 0.0)
        if running_total + new_spend > TOTAL_BUDGET_USD:
            print(f"\nSTOPPING: running_total=${running_total:.4f} + this call ${new_spend:.4f} "
                  f"would exceed ${TOTAL_BUDGET_USD:.2f} ceiling. Result NOT saved/billed for "
                  f"this node -- it remains a hard failure, resumable later.")
            n_stopped_early += 1
            continue
        running_total += new_spend
        append_checkpoint(record)
        completed += 1
        status = "SUCCESS" if not record.get("error") else "STILL FAILED"
        print(f"[{completed:3d}/{len(retry_ids)}] node={node_id[:8]}  true_label={record['true_label']:10s}  "
              f"eventName={record['event_name']:24s}  -> {record.get('raw_classification')}  {status}  "
              f"from_cache={record.get('from_cache', False)}  running_total=${running_total:.4f}")
        _submit_next()

batch_span_s = time.monotonic() - batch_start
print(f"\n{'='*90}\nRETRY BATCH COMPLETE: {completed} processed, {n_stopped_early} stopped by budget ceiling. "
      f"Wall-clock span: {batch_span_s:.1f}s. Total spend: ${running_total:.4f} of ${TOTAL_BUDGET_USD:.2f}.\n{'='*90}")
