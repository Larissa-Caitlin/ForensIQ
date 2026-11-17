import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

with open(str(FORENSIQ_ROOT / "phase6/_rag_full_batch_checkpoint.jsonl"), encoding="utf-8") as f:
    lines = f.readlines()

# Dedupe by node_id, keep-latest-by-file-position: the checkpoint is
# append-only, so a node retried after a hard failure produces a SECOND
# line for the same node_id later in the file. Without this, a retried
# node would be double-counted (once as its stale failure, once as its
# new outcome). Keeping the LAST line per node_id, in final file order.
latest_idx = {}
for i, line in enumerate(lines):
    line = line.strip()
    if not line:
        continue
    latest_idx[json.loads(line)["node_id"]] = i
results = [json.loads(lines[i]) for i in sorted(latest_idx.values())]
n_dupe_lines = len(lines) - len(results)

print(f"Total lines: {len(lines)}  Distinct node_ids (deduped, keep-latest): {len(results)}  "
      f"(superseded/stale lines skipped: {n_dupe_lines})")

# ---- dedup / cache-hit rate ----
n_cached = sum(1 for r in results if r.get("from_cache"))
n_real = len(results) - n_cached
print(f"\nfrom_cache=True: {n_cached} ({100*n_cached/len(results):.1f}%)")
print(f"from_cache=False (real calls): {n_real} ({100*n_real/len(results):.1f}%)")

real_cost = sum(r["cost_usd"] or 0 for r in results if not r.get("from_cache"))
print(f"Sum of cost_usd for real calls: ${real_cost:.4f}")
if n_real:
    print(f"Real-call average: ${real_cost/n_real:.4f}")

# ---- per-technique real-call / dedup breakdown ----
by_label = defaultdict(list)
for r in results:
    by_label[r["true_label"]].append(r)

print(f"\n{'label':12s} {'n':>5s} {'real':>6s} {'cached':>7s} {'dedup%':>7s}")
for label, rows in sorted(by_label.items(), key=lambda kv: -len(kv[1])):
    real = sum(1 for r in rows if not r.get("from_cache"))
    cached = len(rows) - real
    print(f"{label:12s} {len(rows):5d} {real:6d} {cached:7d} {100*cached/len(rows):6.1f}%")

# ---- errors/retries ----
n_errors = sum(1 for r in results if r.get("error"))
retry_counts = Counter(r["attempts"] for r in results if not r.get("from_cache") and r.get("attempts"))
print(f"\nHard failures (exhausted retries): {n_errors}")
print(f"Attempts distribution (real calls): {dict(retry_counts)}")

# ---- latency across the run (stability check) ----
real_rows = [r for r in results if not r.get("from_cache") and r.get("wall_s") is not None]
wall_s = [r["wall_s"] for r in real_rows]
if wall_s:
    print(f"\nLatency (real calls, n={len(wall_s)}): mean={statistics.mean(wall_s):.1f}s  "
          f"median={statistics.median(wall_s):.1f}s  min={min(wall_s):.1f}s  max={max(wall_s):.1f}s")
    q = len(wall_s) // 4
    if q:
        print(f"  First quarter mean: {statistics.mean(wall_s[:q]):.1f}s   "
              f"Last quarter mean: {statistics.mean(wall_s[-q:]):.1f}s")

# cache token trend across real calls (first/mid/last)
print(f"\nCache creation/read trend (first 3 / middle 3 / last 3 real calls):")
for label, chunk in [("FIRST 3", real_rows[:3]),
                      ("MIDDLE 3", real_rows[len(real_rows)//2-1:len(real_rows)//2+2]),
                      ("LAST 3", real_rows[-3:])]:
    print(f"  {label}:")
    for r in chunk:
        print(f"    create={r.get('cache_creation_tokens')}  read={r.get('cache_read_tokens')}  "
              f"cost=${r.get('cost_usd') or 0:.4f}")

with open(str(FORENSIQ_ROOT / "phase6/_full_batch_by_label.json"), "w", encoding="utf-8") as f:
    json.dump({k: len(v) for k, v in by_label.items()}, f)
