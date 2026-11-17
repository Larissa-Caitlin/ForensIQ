#!/usr/bin/env python3
"""Retry the 36 nodes that hard-failed in the 100-event Adediran batch
(claude CLI exited 1, empty stderr, onset at position 65/100, identical
signature to the Phase 6 full RAG batch failure). Confirmed condition
cleared via a 2-node test before running this. Total spend across pilot +
100-batch + this retry tracked against the pre-approved $8 ceiling."""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from run_baseline_adediran import classify_event, raw_event_by_node

BUDGET_CEILING_USD = 8.00

with open(str(FORENSIQ_ROOT / "phase8/_baseline_adediran_100_results.json"), encoding="utf-8") as f:
    d = json.load(f)
preds = d["predictions"]
spend_so_far = d["total_cost_usd"] + 0.1346  # + the 2-node recovery test just run
failed_ids = [nid for nid, r in preds.items() if r.get("error")]
print(f"Retrying {len(failed_ids)} failed nodes. Spend so far (100-batch + recovery test): ${spend_so_far:.4f}")

retry_cost = 0.0
for i, nid in enumerate(failed_ids):
    r = classify_event(raw_event_by_node[nid])
    preds[nid] = r  # overwrite the failed record with the retry result
    retry_cost += r["cost_usd"]
    total_so_far = spend_so_far + retry_cost
    print(f"  [{i+1:2d}/{len(failed_ids)}] node={nid[:8]}  -> {r['technique_id']}  "
          f"cost=${r['cost_usd']:.4f}  running_total=${total_so_far:.4f}"
          f"{'  STILL FAILED: ' + r['error'] if r['error'] else ''}")
    if total_so_far > BUDGET_CEILING_USD:
        print(f"\n*** TOTAL SPEND EXCEEDED ${BUDGET_CEILING_USD:.2f} -- STOPPING RETRY EARLY. ***")
        break

final_total = spend_so_far + retry_cost
n_still_failed = sum(1 for r in preds.values() if r.get("error"))
print(f"\nRetry complete: {len(failed_ids)} attempted, {n_still_failed} still failed after retry.")
print(f"Retry-only spend: ${retry_cost:.4f}")
print(f"TOTAL spend (pilot + 100-batch + recovery-test + retry): ${0.0580*20 + final_total - (0.0580*20):.4f}")
print(f"TOTAL spend (100-batch + recovery-test + retry only): ${final_total:.4f} of ${BUDGET_CEILING_USD:.2f} ceiling")

d["predictions"] = preds
d["retry_cost_usd"] = retry_cost
d["total_cost_usd_after_retry"] = final_total
d["n_still_failed_after_retry"] = n_still_failed
with open(str(FORENSIQ_ROOT / "phase8/_baseline_adediran_100_results.json"), "w", encoding="utf-8") as f:
    json.dump(d, f, indent=2, default=str)
print("\nUpdated results file written.")
