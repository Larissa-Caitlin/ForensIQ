import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
from collections import Counter, defaultdict

with open(str(FORENSIQ_ROOT / "phase6/_rag_intermediate_batch_checkpoint.jsonl.full_backup"), encoding="utf-8") as f:
    results = [json.loads(line) for line in f]

print(f"Total records: {len(results)}")

# ---- dedup / cache-hit rate ----
n_cached = sum(1 for r in results if r.get("from_cache"))
n_real = len(results) - n_cached
print(f"\nfrom_cache=True (dedup hits): {n_cached} ({100*n_cached/len(results):.1f}%)")
print(f"from_cache=False (real calls): {n_real}")

real_cost = sum(r["cost_usd"] or 0 for r in results if not r.get("from_cache"))
print(f"Sum of cost_usd for real calls: ${real_cost:.4f}")
print(f"Refined cost-per-REAL-call average: ${real_cost/n_real:.4f}")
print(f"Effective cost-per-node (including free dedup hits): ${real_cost/len(results):.4f}")

# ---- cache creation/read trend across the run (stability check) ----
real_calls_in_order = [r for r in results if not r.get("from_cache")]
print(f"\nCache creation/read trend across the {len(real_calls_in_order)} real calls "
      f"(first 5, middle 5, last 5):")
for label, chunk in [("FIRST 5", real_calls_in_order[:5]),
                      ("MIDDLE 5", real_calls_in_order[len(real_calls_in_order)//2-2:len(real_calls_in_order)//2+3]),
                      ("LAST 5", real_calls_in_order[-5:])]:
    print(f"  {label}:")
    for r in chunk:
        print(f"    create={r['cache_creation_tokens']}  read={r['cache_read_tokens']}  "
              f"cost=${r['cost_usd']:.4f}  attempts={r['attempts']}  error={r['error']}")

# ---- retries / errors ----
retry_counts = Counter(r["attempts"] for r in real_calls_in_order)
print(f"\nAttempts distribution (real calls only): {dict(retry_counts)}")
n_errors = sum(1 for r in results if r.get("error"))
print(f"Calls with a logged error (after exhausting retries): {n_errors}")

# ---- latency stability across the run ----
wall_s_values = [r["wall_s"] for r in real_calls_in_order]
import statistics
print(f"\nLatency (real calls): mean={statistics.mean(wall_s_values):.1f}s  "
      f"median={statistics.median(wall_s_values):.1f}s  min={min(wall_s_values):.1f}s  "
      f"max={max(wall_s_values):.1f}s  stdev={statistics.stdev(wall_s_values):.1f}s")
first_half = wall_s_values[:len(wall_s_values)//2]
second_half = wall_s_values[len(wall_s_values)//2:]
print(f"First half mean: {statistics.mean(first_half):.1f}s   Second half mean: {statistics.mean(second_half):.1f}s")
