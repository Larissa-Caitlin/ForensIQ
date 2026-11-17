#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2b - Alharthi (2024) baseline reimplementation.

Three locked design decisions (see task instructions, restated here so the
code is self-documenting):
  1. FEATURES: reused unchanged from this project's own node feature
     vectors (the without-triage HGNN's own features) -- no new feature
     engineering. Homogeneous collapse requires zero-padding to a uniform
     width (build_homogeneous_graph.py) -- a dimensional necessity, not a
     new feature.
  2. GRAPH STRUCTURE: homogeneous (build_homogeneous_graph.py) -- single
     node type, single edge type, no typed message passing, no edge
     attributes. Faithful to her Section VI-C, which describes standard
     (untyped) message passing.
  3. PIPELINE ORDER: GNN runs FIRST, produces embeddings; embeddings feed
     an RL agent which makes the FINAL binary TP/FP decision (her Section
     VI-D: "these embeddings are fed into the RL agent, which uses them to
     decide on actions"). This is the REVERSE of this project's own
     RL-then-HGNN order -- implemented in HER order here, deliberately not
     silently normalized to match this project's own pipeline.

WHAT SHE DOES NOT SPECIFY (stated plainly, not guessed silently):
  - No architecture hyperparameters (layer count, hidden dim, learning
    rate) -- Section VI-C/VI-B give the conceptual formulation only.
    Chosen here: 2-layer homogeneous SAGEConv, hidden_dim=32 (matching
    this project's own default for practical consistency, NOT because her
    paper specifies it), Adam lr=1e-3. Stated as a reasonable-faith
    default, not derived from her paper.
  - No training procedure. Her paper reports one preliminary aggregate
    number (~15-20% FP reduction on SIMULATED logs) with no defined
    formula behind it -- not something this reimplementation targets or
    could target. Trained here via straightforward supervised learning
    against this project's own existing is_synthetic_pass_event ground-
    truth label (the same label reward.py already uses project-wide) --
    NOT a multi-week hyperparameter search. This is a good-faith,
    minimally-tuned comparative reimplementation, not a research
    reproduction, consistent with her paper's own preliminary/exploratory
    status.
  - No multi-step/episodic RL structure -- Section VI-B's MDP description
    plus the explicit instruction not to give this agent sequential
    session-aware behavior (unlike this project's own RL triage agent)
    means each node is a ONE-STEP, immediately-terminal decision. This
    collapses the Bellman equation to Q(s,a) ~= r(s,a) directly (no
    bootstrapped future return term needed for a one-step episode), which
    is what TRAIN_Q_NETWORK below implements -- not a simplification of
    her design, a direct consequence of what "binary TP/FP filtering
    only, no sequential behavior" already means mathematically.

HELD-OUT BOUNDARY: training loss is computed ONLY over non-held-out
api_action nodes (same boundary every other Phase 5/6/8 script enforces).
Message passing itself necessarily traverses the WHOLE graph (GNNs need
real connectivity), exactly mirroring how the project's own real HGNN was
trained -- held-out nodes contribute no gradient, only structure.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
import bisect
from collections import defaultdict, Counter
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
HOMOGENEOUS_GRAPH_PATH = Path(str(FORENSIQ_ROOT / "phase8/homogeneous_graph.pt"))

HIDDEN_DIM = 32
GNN_EPOCHS = 60
GNN_LR = 1e-3
Q_EPOCHS = 40
Q_LR = 1e-3
SEED = int(sys.argv[1]) if len(sys.argv) > 1 else 42

torch.manual_seed(SEED)
print(f"SEED={SEED}")

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d",
    "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d",
    "900a3c88-6f11-43be-b948-9d19d1fc9a0d",
    "3abf44d8-3ad8-4293-a645-ca8674dd3c70",
    "3ffce392-95ce-4559-a786-5d35e2b3c605",
    "bd55e423-0cc9-4d23-a223-7684a3d2163c",
}


# ==========================================================================
# GNN (Section VI-C): standard homogeneous message-passing, own softmax
# head (implemented since her VI-C describes one), but per decision #3
# this head's output is NOT what's used for final evaluation -- the RL
# agent downstream makes the final call. Kept here for architectural
# faithfulness to what VI-C independently specifies.
# ==========================================================================
class HomogeneousGNN(nn.Module):
    def __init__(self, in_dim, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.conv1 = SAGEConv(in_dim, hidden_dim)
        self.conv2 = SAGEConv(hidden_dim, hidden_dim)
        self.classifier = nn.Linear(hidden_dim, 2)  # softmax head, VI-C's own output

    def embed(self, x, edge_index):
        h = F.relu(self.conv1(x, edge_index))
        h = F.relu(self.conv2(h, edge_index))
        return h

    def forward(self, x, edge_index):
        h = self.embed(x, edge_index)
        return self.classifier(h)  # logits, softmax via cross-entropy loss


# ==========================================================================
# RL agent (Section VI-B): Q-function over GNN embeddings, 2 actions
# (FLAG_TP=0, FLAG_FP=1 i.e. discard). One-step MDP -- see module docstring
# for why this collapses the Bellman target to the immediate reward.
# ==========================================================================
ACTION_FLAG_TP = 0
ACTION_DISCARD = 1


class QNetwork(nn.Module):
    def __init__(self, state_dim, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(state_dim, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, 2),  # Q-values for [FLAG_TP, DISCARD]
        )

    def forward(self, state):
        return self.net(state)


def compute_reward(action, is_genuinely_positive: bool) -> float:
    """Per her VI-B: 'reward higher for TP detection, lower for FP'.
    Chosen reward table (not specified by her, stated explicitly):
      FLAG_TP on a genuine positive  -> +1.0  (correct detection)
      FLAG_TP on a genuine negative  -> -1.0  (false positive -- penalized)
      DISCARD on a genuine negative  ->  0.0  (correct rejection, neutral)
      DISCARD on a genuine positive  -> -0.5  (missed detection, penalized
                                                 less harshly than a false
                                                 positive, consistent with
                                                 her stated asymmetry)
    """
    if action == ACTION_FLAG_TP:
        return 1.0 if is_genuinely_positive else -1.0
    else:
        return -0.5 if is_genuinely_positive else 0.0


# ==========================================================================
# Setup
# ==========================================================================
print("Building homogeneous graph...")
hg = build_homogeneous_graph()
x, edge_index = hg["x"], hg["edge_index"]
node_id_by_idx = hg["node_id_by_unified_idx"]
node_origin_type = hg["node_origin_type"]
api_action_offset = hg["offsets"]["api_action"]
n_api_action = sum(1 for t in node_origin_type if t == "api_action")
print(f"Homogeneous graph: {hg['n_total_nodes']} nodes, {hg['n_total_edges']} edges, "
      f"{n_api_action} of which are api_action-origin.")

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)

rc = RewardComputer()
labels_by_node = {nid: rc.is_labeled_positive(nid) for nid in node_id_by_idx[:n_api_action]}
api_action_node_ids = node_id_by_idx[:n_api_action]
train_node_ids = set(guard.get_training_node_ids(api_action_node_ids))
assert not (train_node_ids & held_out_node_ids)
print(f"Training api_action nodes (held-out excluded from loss, not from graph structure): "
      f"{len(train_node_ids)} / {n_api_action}")

train_idx = torch.tensor([i for i in range(n_api_action) if node_id_by_idx[i] in train_node_ids], dtype=torch.long)
train_y = torch.tensor([1 if labels_by_node[node_id_by_idx[i]] else 0 for i in train_idx.tolist()], dtype=torch.long)
pos_rate = train_y.float().mean().item()
print(f"Training label positive rate: {pos_rate:.4f} ({train_y.sum().item()} / {len(train_y)})")

# ==========================================================================
# GNN training -- supervised cross-entropy against is_synthetic_pass_event,
# training population only, class-weighted for the real imbalance.
# ==========================================================================
gnn = HomogeneousGNN(in_dim=hg["max_width"], hidden_dim=HIDDEN_DIM)
opt = torch.optim.Adam(gnn.parameters(), lr=GNN_LR)
n_pos, n_neg = train_y.sum().item(), (train_y == 0).sum().item()
class_weight = torch.tensor([1.0, n_neg / max(n_pos, 1)], dtype=torch.float32)
print(f"\nTraining GNN: {GNN_EPOCHS} epochs, full-batch, class_weight={class_weight.tolist()}")

for epoch in range(GNN_EPOCHS):
    gnn.train()
    opt.zero_grad()
    logits = gnn(x, edge_index)
    loss = F.cross_entropy(logits[train_idx], train_y, weight=class_weight)
    loss.backward()
    opt.step()
    if epoch % 10 == 0 or epoch == GNN_EPOCHS - 1:
        with torch.no_grad():
            pred = logits[train_idx].argmax(dim=1)
            acc = (pred == train_y).float().mean().item()
        print(f"  epoch {epoch:3d}  loss={loss.item():.4f}  train_acc={acc:.4f}")

gnn.eval()
with torch.no_grad():
    embeddings = gnn.embed(x, edge_index)  # [n_total_nodes, HIDDEN_DIM] -- what feeds the RL agent

# ==========================================================================
# RL agent training -- one-step Q-learning (Bellman target = immediate
# reward, no bootstrapping -- see module docstring), on FROZEN GNN
# embeddings as state, training population only.
# ==========================================================================
q_net = QNetwork(state_dim=HIDDEN_DIM, hidden_dim=HIDDEN_DIM)
q_opt = torch.optim.Adam(q_net.parameters(), lr=Q_LR)
train_states = embeddings[train_idx].detach()
train_is_pos = [bool(v) for v in train_y.tolist()]

# FIX (found by running, not assumed safe in advance): an UNWEIGHTED MSE
# loss over an 8.7%-positive training set lets the Q-network minimize
# average loss by collapsing to "always DISCARD" -- confirmed empirically
# (first run: train_action_acc plateaued at exactly 0.9129 = 1 - 0.0871,
# and the 7-incident eval produced TP=0/FP=0/FN=694, a degenerate
# always-discard policy, not a real test of her architecture). Fixed with
# the SAME per-class weighting already applied to the GNN's loss above --
# each sample's squared-error term is scaled by class_weight[y], so
# getting a rare positive's Q-values wrong costs as much in the loss as
# ~10 negatives.
print(f"\nTraining Q-network: {Q_EPOCHS} epochs, one-step MDP (Bellman target = immediate reward), "
      f"class-weighted loss (see fix note in code)")
sample_weight = torch.tensor([class_weight[1].item() if p else class_weight[0].item() for p in train_is_pos])
for epoch in range(Q_EPOCHS):
    q_net.train()
    q_opt.zero_grad()
    q_values = q_net(train_states)  # [n_train, 2]
    targets = q_values.detach().clone()
    for i, is_pos in enumerate(train_is_pos):
        targets[i, ACTION_FLAG_TP] = compute_reward(ACTION_FLAG_TP, is_pos)
        targets[i, ACTION_DISCARD] = compute_reward(ACTION_DISCARD, is_pos)
    per_sample_mse = ((q_values - targets) ** 2).mean(dim=1)
    loss = (per_sample_mse * sample_weight).mean()
    loss.backward()
    q_opt.step()
    if epoch % 10 == 0 or epoch == Q_EPOCHS - 1:
        with torch.no_grad():
            actions = q_values.argmax(dim=1)
            correct = sum(1 for a, p in zip(actions.tolist(), train_is_pos)
                          if (a == ACTION_FLAG_TP) == p)
            acc = correct / len(train_is_pos)
            flagged_rate = (actions == ACTION_FLAG_TP).float().mean().item()
        print(f"  epoch {epoch:3d}  loss={loss.item():.4f}  train_action_acc={acc:.4f}  "
              f"flagged_rate={flagged_rate:.4f}")

q_net.eval()

# ==========================================================================
# Inference over the 7-incident sample -- same universe as Step 1/2a.
# ==========================================================================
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
assert not (held_out_node_ids & universe)
print(f"\nEvaluation universe (7-incident sample, same as Step 1/2a): {len(universe)} events")

node_id_to_idx = {nid: i for i, nid in enumerate(api_action_node_ids)}
eval_idx = torch.tensor([node_id_to_idx[nid] for nid in universe], dtype=torch.long)
eval_node_ids = [api_action_node_ids[i] for i in eval_idx.tolist()]

with torch.no_grad():
    eval_states = embeddings[eval_idx]
    eval_q = q_net(eval_states)
    eval_actions = eval_q.argmax(dim=1)

tp = fp = fn = tn = 0
for nid, action in zip(eval_node_ids, eval_actions.tolist()):
    is_pos = labels_by_node[nid]
    flagged_tp = (action == ACTION_FLAG_TP)
    if is_pos and flagged_tp:
        tp += 1
    elif not is_pos and flagged_tp:
        fp += 1
    elif is_pos and not flagged_tp:
        fn += 1
    else:
        tn += 1

precision = tp / (tp + fp) if (tp + fp) else None
recall = tp / (tp + fn) if (tp + fn) else None
f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None

print(f"\n{'='*90}\nBINARY TP/FP RESULTS (Alharthi baseline, 7-incident sample)\n{'='*90}")
print(f"TP={tp}  FP={fp}  FN={fn}  TN={tn}")
print(f"precision={precision}  recall={recall}  f1={f1}")

results = {
    "seed": SEED,
    "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    "precision": precision, "recall": recall, "f1": f1,
    "n_universe": len(universe),
    "n_ground_truth_positive": sum(labels_by_node[n] for n in eval_node_ids),
    "fp_node_ids": [nid for nid, action in zip(eval_node_ids, eval_actions.tolist())
                     if action == ACTION_FLAG_TP and not labels_by_node[nid]],
}
out_path = str(FORENSIQ_ROOT / f"phase8/_baseline_alharthi_results_seed{SEED}.json")
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)
print(f"\nWrote results to {out_path}")
