import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
from collections import Counter

with open(str(FORENSIQ_ROOT / "phase6/_rag_full_batch_checkpoint.jsonl"), encoding="utf-8") as f:
    results = [json.loads(line) for line in f]

err_rows = [r for r in results if r.get("error")]
print(f"Records with non-null 'error': {len(err_rows)}")

# Do error-bearing records still have a technique_id / valid classification?
have_tid = sum(1 for r in err_rows if r.get("technique_id") is not None)
print(f"  ...of those, technique_id is NOT None: {have_tid}")
print(f"  ...of those, technique_id IS None: {len(err_rows) - have_tid}")

# Sample a few
print("\nSample error-bearing records (first 5):")
for r in err_rows[:5]:
    print(json.dumps({k: r.get(k) for k in
          ["node_id","attempts","error","technique_id","technique_confidence",
           "from_cache","cost_usd","cache_creation_tokens","cache_read_tokens","wall_s"]}, indent=2))

# distinct error strings
err_texts = Counter(r["error"] if isinstance(r["error"], str) else json.dumps(r["error"]) for r in err_rows)
print("\nDistinct error message patterns (truncated, top 10):")
for msg, cnt in err_texts.most_common(10):
    print(f"  [{cnt}x] {str(msg)[:200]}")

# attempts==3 with NO error -- what do those look like?
a3_noerr = [r for r in results if r.get("attempts") == 3 and not r.get("error") and not r.get("from_cache")]
print(f"\nattempts=3, no error, real call: {len(a3_noerr)}")
if a3_noerr:
    print(json.dumps({k: a3_noerr[0].get(k) for k in
          ["node_id","attempts","error","technique_id","technique_confidence",
           "from_cache","cost_usd","cache_creation_tokens","cache_read_tokens","wall_s"]}, indent=2))

# None cache_creation_tokens among real calls -- how many, do they correlate with error/attempts
none_tok_real = [r for r in results if not r.get("from_cache") and r.get("cache_creation_tokens") is None]
print(f"\nReal calls with cache_creation_tokens=None: {len(none_tok_real)}")
if none_tok_real:
    ce = Counter(bool(r.get("error")) for r in none_tok_real)
    print(f"  error present among these: {ce}")
    at = Counter(r.get("attempts") for r in none_tok_real)
    print(f"  attempts distribution among these: {dict(at)}")
    print(json.dumps({k: none_tok_real[0].get(k) for k in
          ["node_id","attempts","error","technique_id","technique_confidence",
           "from_cache","cost_usd","cache_creation_tokens","cache_read_tokens","wall_s"]}, indent=2))
