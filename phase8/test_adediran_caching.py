#!/usr/bin/env python3
"""Empirical check: does restructuring stage-2's corpus into the system
prompt (keyed by retrieved combination) actually produce cache hits across
different events that retrieve the same top-3 combination? Small, cheap
test before committing to the 100-event run."""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys
sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
import random
from run_baseline_adediran import classify_event, raw_event_by_node, universe, true_label_by_node

random.seed(7)
pool = list(universe)
random.shuffle(pool)
test_ids = pool[:8]

print(f"Testing caching on {len(test_ids)} events...\n")
total_cost = 0.0
for i, nid in enumerate(test_ids):
    r = classify_event(raw_event_by_node[nid])
    total_cost += r["cost_usd"]
    print(f"[{i+1}/{len(test_ids)}] node={nid[:8]}  -> {r['technique_id']}  "
          f"retrieved={r['retrieved_ids']}  cost=${r['cost_usd']:.4f}  "
          f"cache_creation={r['cache_creation_tokens']}  cache_read={r['cache_read_tokens']}")

print(f"\nTotal cost: ${total_cost:.4f}  ({total_cost/len(test_ids):.4f}/event)")
print(f"Pilot batch rate (uncached structure): $0.0580/event")
