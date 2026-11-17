#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 3b - Alharthi reimplementation on the 5 held-out
incidents. Reuses train_gnn/train_q_network/evaluate from alharthi_seed_
sweep.py unchanged -- only the evaluation universe changes (held-out
population instead of the 7-incident training sample). Same 10 seeds as
the training-sample sweep (Step 1 Follow-Up Part 2), per the established
finding that a single seed is not trustworthy for this baseline.

No API cost -- pure local GNN/RL training and inference, same as every
prior Alharthi run.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import statistics
import sys

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
import alharthi_seed_sweep as sweep

SEEDS = [42, 7, 123, 1, 2, 3, 99, 555, 777, 2024]

held_out_node_ids = set(sweep.held_out_node_ids)
node_id_to_idx = {nid: i for i, nid in enumerate(sweep.api_action_node_ids)}
eval_idx_heldout = [node_id_to_idx[nid] for nid in sweep.api_action_node_ids if nid in held_out_node_ids]
eval_node_ids_heldout = [sweep.api_action_node_ids[i] for i in eval_idx_heldout]
print(f"Held-out evaluation population: {len(eval_node_ids_heldout)} nodes")

import torch


def evaluate_heldout(embeddings, q_net):
    with torch.no_grad():
        eval_states = embeddings[torch.tensor(eval_idx_heldout, dtype=torch.long)]
        eval_actions = q_net(eval_states).argmax(dim=1)
    tp = fp = fn = tn = 0
    for nid, action in zip(eval_node_ids_heldout, eval_actions.tolist()):
        is_pos = sweep.labels_by_node[nid]
        flagged = (action == sweep.ACTION_FLAG_TP)
        if is_pos and flagged: tp += 1
        elif not is_pos and flagged: fp += 1
        elif is_pos and not flagged: fn += 1
        else: tn += 1
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1": f1}


results = {}
for seed in SEEDS:
    torch.manual_seed(seed)
    embeddings = sweep.train_gnn(seed, reseed=False)
    q_net = sweep.train_q_network(embeddings, seed, reseed=False)
    r = evaluate_heldout(embeddings, q_net)
    results[seed] = r
    print(f"  seed={seed:5d}  TP={r['tp']:4d} FP={r['fp']:4d} FN={r['fn']:3d}  "
          f"P={r['precision']:.4f}  R={r['recall']:.4f}  F1={r['f1']:.4f}")

precisions = [r["precision"] for r in results.values()]
recalls = [r["recall"] for r in results.values()]
f1s = [r["f1"] for r in results.values()]
print(f"\nPrecision: mean={statistics.mean(precisions):.4f}  std={statistics.stdev(precisions):.4f}  "
      f"range=[{min(precisions):.4f}, {max(precisions):.4f}]")
print(f"Recall:    mean={statistics.mean(recalls):.4f}  std={statistics.stdev(recalls):.4f}  "
      f"range=[{min(recalls):.4f}, {max(recalls):.4f}]")
print(f"F1:        mean={statistics.mean(f1s):.4f}  std={statistics.stdev(f1s):.4f}  "
      f"range=[{min(f1s):.4f}, {max(f1s):.4f}]")

with open(str(FORENSIQ_ROOT / "phase8/_alharthi_heldout_results.json"), "w", encoding="utf-8") as f:
    json.dump({str(s): r for s, r in results.items()}, f, indent=2)
print("\nWrote results.")
