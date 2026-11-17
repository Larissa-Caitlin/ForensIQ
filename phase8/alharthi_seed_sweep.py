#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2b follow-up part 2 - seed sweep + instability
source isolation for the Alharthi reimplementation. Reuses the identical
architecture/reward table/training recipe from run_baseline_alharthi.py
(copied here as callable functions rather than re-importing a
top-level-executing script) -- graph/labels/universe built ONCE and shared
across all seed runs for efficiency; only the two training stages vary by
seed, exactly as in the original script.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
import bisect
import statistics
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import SAGEConv

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from build_homogeneous_graph import build_homogeneous_graph

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
HIDDEN_DIM = 32
GNN_EPOCHS = 60
GNN_LR = 1e-3
Q_EPOCHS = 40
Q_LR = 1e-3

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d", "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d", "900a3c88-6f11-43be-b948-9d19d1fc9a0d",
    "3abf44d8-3ad8-4293-a645-ca8674dd3c70", "3ffce392-95ce-4559-a786-5d35e2b3c605",
    "bd55e423-0cc9-4d23-a223-7684a3d2163c",
}

ACTION_FLAG_TP = 0
ACTION_DISCARD = 1


class HomogeneousGNN(nn.Module):
    def __init__(self, in_dim, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.conv1 = SAGEConv(in_dim, hidden_dim)
        self.conv2 = SAGEConv(hidden_dim, hidden_dim)
        self.classifier = nn.Linear(hidden_dim, 2)

    def embed(self, x, edge_index):
        h = F.relu(self.conv1(x, edge_index))
        h = F.relu(self.conv2(h, edge_index))
        return h

    def forward(self, x, edge_index):
        return self.classifier(self.embed(x, edge_index))


class QNetwork(nn.Module):
    def __init__(self, state_dim, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(state_dim, hidden_dim), nn.ReLU(), nn.Linear(hidden_dim, 2))

    def forward(self, state):
        return self.net(state)


def compute_reward(action, is_genuinely_positive: bool) -> float:
    if action == ACTION_FLAG_TP:
        return 1.0 if is_genuinely_positive else -1.0
    else:
        return -0.5 if is_genuinely_positive else 0.0


# ==========================================================================
# Shared setup -- built ONCE.
# ==========================================================================
print("Building homogeneous graph + labels + universe (once, shared across all seeds)...")
hg = build_homogeneous_graph()
x, edge_index = hg["x"], hg["edge_index"]
node_id_by_idx = hg["node_id_by_unified_idx"]
node_origin_type = hg["node_origin_type"]
n_api_action = sum(1 for t in node_origin_type if t == "api_action")

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
rc = RewardComputer()
labels_by_node = {nid: rc.is_labeled_positive(nid) for nid in node_id_by_idx[:n_api_action]}
api_action_node_ids = node_id_by_idx[:n_api_action]
train_node_ids = set(guard.get_training_node_ids(api_action_node_ids))
train_idx = torch.tensor([i for i in range(n_api_action) if node_id_by_idx[i] in train_node_ids], dtype=torch.long)
train_y = torch.tensor([1 if labels_by_node[node_id_by_idx[i]] else 0 for i in train_idx.tolist()], dtype=torch.long)
n_pos, n_neg = train_y.sum().item(), (train_y == 0).sum().item()
FULL_WEIGHT_RATIO = n_neg / max(n_pos, 1)

events_by_pass = rc.events_by_pass_id()
event_time = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]
all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]


def build_incident_window(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


universe = set()
for pid in SAMPLE_PASS_IDS:
    universe.update(build_incident_window(pid))
node_id_to_idx = {nid: i for i, nid in enumerate(api_action_node_ids)}
eval_idx = torch.tensor([node_id_to_idx[nid] for nid in universe], dtype=torch.long)
eval_node_ids = [api_action_node_ids[i] for i in eval_idx.tolist()]
print(f"Setup complete. Training nodes: {len(train_idx)}  Eval universe: {len(universe)}  "
      f"Full inverse-frequency weight ratio: {FULL_WEIGHT_RATIO:.4f}")


def train_gnn(seed, weight_ratio=FULL_WEIGHT_RATIO, epochs=GNN_EPOCHS, verbose=False, reseed=True):
    if reseed:
        torch.manual_seed(seed)
    gnn = HomogeneousGNN(in_dim=hg["max_width"], hidden_dim=HIDDEN_DIM)
    opt = torch.optim.Adam(gnn.parameters(), lr=GNN_LR)
    class_weight = torch.tensor([1.0, weight_ratio], dtype=torch.float32)
    for epoch in range(epochs):
        gnn.train()
        opt.zero_grad()
        logits = gnn(x, edge_index)
        loss = F.cross_entropy(logits[train_idx], train_y, weight=class_weight)
        loss.backward()
        opt.step()
    gnn.eval()
    with torch.no_grad():
        embeddings = gnn.embed(x, edge_index)
    return embeddings


def train_q_network(embeddings, seed, weight_ratio=FULL_WEIGHT_RATIO, epochs=Q_EPOCHS, reseed=True):
    if reseed:
        torch.manual_seed(seed)
    q_net = QNetwork(state_dim=HIDDEN_DIM, hidden_dim=HIDDEN_DIM)
    q_opt = torch.optim.Adam(q_net.parameters(), lr=Q_LR)
    train_states = embeddings[train_idx].detach()
    train_is_pos = [bool(v) for v in train_y.tolist()]
    class_weight = [1.0, weight_ratio]
    sample_weight = torch.tensor([class_weight[1] if p else class_weight[0] for p in train_is_pos])
    for epoch in range(epochs):
        q_net.train()
        q_opt.zero_grad()
        q_values = q_net(train_states)
        targets = q_values.detach().clone()
        for i, is_pos in enumerate(train_is_pos):
            targets[i, ACTION_FLAG_TP] = compute_reward(ACTION_FLAG_TP, is_pos)
            targets[i, ACTION_DISCARD] = compute_reward(ACTION_DISCARD, is_pos)
        per_sample_mse = ((q_values - targets) ** 2).mean(dim=1)
        loss = (per_sample_mse * sample_weight).mean()
        loss.backward()
        q_opt.step()
    q_net.eval()
    return q_net


def evaluate(embeddings, q_net):
    with torch.no_grad():
        eval_states = embeddings[eval_idx]
        eval_actions = q_net(eval_states).argmax(dim=1)
    tp = fp = fn = tn = 0
    for nid, action in zip(eval_node_ids, eval_actions.tolist()):
        is_pos = labels_by_node[nid]
        flagged = (action == ACTION_FLAG_TP)
        if is_pos and flagged: tp += 1
        elif not is_pos and flagged: fp += 1
        elif is_pos and not flagged: fn += 1
        else: tn += 1
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1": f1}


def run_full_pipeline(seed, weight_ratio=FULL_WEIGHT_RATIO):
    """Matches run_baseline_alharthi.py's EXACT RNG behavior: torch.manual_
    seed(seed) called ONCE, before GNN init -- both GNN and Q-network draw
    from the SAME continuing RNG stream (Q-network's init consumes
    whatever random state is left after GNN init + training), not two
    independent re-seeds. Verified to reproduce the original script's
    already-confirmed seed=42 result (TP=643/FP=620/FN=51) exactly before
    trusting this for the sweep -- an earlier version of this function
    re-seeded before each stage independently and did NOT reproduce the
    original result (got TP=640/FP=564 instead), confirming the RNG-stream
    behavior matters and needed to be matched deliberately, not assumed
    equivalent."""
    torch.manual_seed(seed)
    embeddings = train_gnn(seed, weight_ratio=weight_ratio, reseed=False)
    q_net = train_q_network(embeddings, seed, weight_ratio=weight_ratio, reseed=False)
    return evaluate(embeddings, q_net)


if __name__ == "__main__":
    # ======================================================================
    # 1. Ten-seed sweep, full pipeline, unmodified recipe.
    # ======================================================================
    SEEDS = [42, 7, 123, 1, 2, 3, 99, 555, 777, 2024]
    print(f"\n{'='*90}\n10-SEED FULL-PIPELINE SWEEP (unmodified recipe)\n{'='*90}")
    results_10 = {}
    for seed in SEEDS:
        r = run_full_pipeline(seed)
        results_10[seed] = r
        print(f"  seed={seed:5d}  TP={r['tp']:4d} FP={r['fp']:4d} FN={r['fn']:3d}  "
              f"P={r['precision']:.4f}  R={r['recall']:.4f}  F1={r['f1']:.4f}")

    precisions = [r["precision"] for r in results_10.values()]
    recalls = [r["recall"] for r in results_10.values()]
    f1s = [r["f1"] for r in results_10.values()]
    print(f"\nPrecision: mean={statistics.mean(precisions):.4f}  median={statistics.median(precisions):.4f}  "
          f"std={statistics.stdev(precisions):.4f}  range=[{min(precisions):.4f}, {max(precisions):.4f}]")
    print(f"Recall:    mean={statistics.mean(recalls):.4f}  median={statistics.median(recalls):.4f}  "
          f"std={statistics.stdev(recalls):.4f}  range=[{min(recalls):.4f}, {max(recalls):.4f}]")
    print(f"F1:        mean={statistics.mean(f1s):.4f}  median={statistics.median(f1s):.4f}  "
          f"std={statistics.stdev(f1s):.4f}  range=[{min(f1s):.4f}, {max(f1s):.4f}]")
    print(f"\nSorted precisions: {sorted(precisions)}")

    with open(str(FORENSIQ_ROOT / "phase8/_alharthi_10seed_results.json"), "w", encoding="utf-8") as f:
        json.dump({str(s): r for s, r in results_10.items()}, f, indent=2)

    # ======================================================================
    # 2a. Isolation diagnostic: FIX one trained GNN (seed=42's embeddings),
    # vary ONLY the Q-network's seed. If variance collapses relative to the
    # full-pipeline sweep, the Q-network/RL layer is the dominant source.
    # If variance stays high, the GNN's own embedding-space variance (or
    # the interaction) is implicated instead.
    # ==========================================================================
    print(f"\n{'='*90}\nDIAGNOSTIC A: fix GNN (seed=42), vary ONLY Q-network seed\n{'='*90}")
    fixed_embeddings = train_gnn(42)
    q_only_results = {}
    for seed in [42, 7, 123, 1, 2]:
        q_net = train_q_network(fixed_embeddings, seed)
        r = evaluate(fixed_embeddings, q_net)
        q_only_results[seed] = r
        print(f"  Q-seed={seed:5d}  TP={r['tp']:4d} FP={r['fp']:4d} FN={r['fn']:3d}  "
              f"P={r['precision']:.4f}  R={r['recall']:.4f}  F1={r['f1']:.4f}")
    qp = [r["precision"] for r in q_only_results.values()]
    print(f"\nQ-only precision: mean={statistics.mean(qp):.4f}  std={statistics.stdev(qp):.4f}  "
          f"range=[{min(qp):.4f}, {max(qp):.4f}]")

    # ======================================================================
    # 2b. Isolation diagnostic: FIX the Q-network training seed, vary ONLY
    # the GNN's seed (i.e. does GNN embedding variability alone drive it?).
    # ======================================================================
    print(f"\n{'='*90}\nDIAGNOSTIC A2: vary ONLY the GNN seed, fixed Q-network seed=42\n{'='*90}")
    gnn_only_results = {}
    for seed in [42, 7, 123, 1, 2]:
        emb = train_gnn(seed)
        q_net = train_q_network(emb, 42)
        r = evaluate(emb, q_net)
        gnn_only_results[seed] = r
        print(f"  GNN-seed={seed:5d}  TP={r['tp']:4d} FP={r['fp']:4d} FN={r['fn']:3d}  "
              f"P={r['precision']:.4f}  R={r['recall']:.4f}  F1={r['f1']:.4f}")
    gp = [r["precision"] for r in gnn_only_results.values()]
    print(f"\nGNN-only precision: mean={statistics.mean(gp):.4f}  std={statistics.stdev(gp):.4f}  "
          f"range=[{min(gp):.4f}, {max(gp):.4f}]")

    # ======================================================================
    # 3. Class-weight diagnostic: milder weight (sqrt of full ratio), same
    # 5 seeds, full pipeline. Purely diagnostic.
    # ======================================================================
    mild_ratio = FULL_WEIGHT_RATIO ** 0.5
    print(f"\n{'='*90}\nDIAGNOSTIC B: milder class weight ({mild_ratio:.4f} vs. full {FULL_WEIGHT_RATIO:.4f}), "
          f"5 seeds, full pipeline\n{'='*90}")
    mild_results = {}
    for seed in [42, 7, 123, 1, 2]:
        r = run_full_pipeline(seed, weight_ratio=mild_ratio)
        mild_results[seed] = r
        print(f"  seed={seed:5d}  TP={r['tp']:4d} FP={r['fp']:4d} FN={r['fn']:3d}  "
              f"P={r['precision']:.4f}  R={r['recall']:.4f}  F1={r['f1']:.4f}")
    mp = [r["precision"] for r in mild_results.values()]
    print(f"\nMild-weight precision: mean={statistics.mean(mp):.4f}  std={statistics.stdev(mp):.4f}  "
          f"range=[{min(mp):.4f}, {max(mp):.4f}]")

    with open(str(FORENSIQ_ROOT / "phase8/_alharthi_diagnostics.json"), "w", encoding="utf-8") as f:
        json.dump({
            "q_only_fixed_gnn": {str(s): r for s, r in q_only_results.items()},
            "gnn_only_fixed_q": {str(s): r for s, r in gnn_only_results.items()},
            "mild_weight": {str(s): r for s, r in mild_results.items()},
            "full_weight_ratio": FULL_WEIGHT_RATIO,
            "mild_weight_ratio": mild_ratio,
        }, f, indent=2)
    print("\nAll diagnostics complete.")
