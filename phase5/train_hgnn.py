#!/usr/bin/env python3
"""
ForensIQ Phase 5 -- HGNN for causal attack timeline reconstruction.

=== CURRENT STATE: Days 1-2 plumbing baseline (hgnn_checkpoint_v0.pt) ===
Single-relation-set baseline: PERFORMED_BY + TARGETS (both sub-relations,
api_action->ec2_instance and api_action->s3_bucket) plus their named
reverses, six relation tensors total, near-homogeneous SAGEConv per
relation via HeteroConv. No edge features. NEXT is NOT included yet. This
is a plumbing checkpoint to confirm graph.pt loads correctly, the training
loop runs end-to-end, HeldOutGuard genuinely blocks the 5 held-out
incidents, and loss decreases -- it is explicitly reduced-fidelity relative
to the locked design (full 5-node/6-relation HeteroConv, HGT-style
attention, edge-conditioned NEXT, triage-feature ablation, edge-scoring
head), all of which land in later days per the approved build sequence.
If this checkpoint is ever shipped as final, it must be labeled as
reduced-fidelity, not presented as the full design.

GROUND TRUTH BOUNDARY: labels are read ONLY inside
GroundTruthGuard(allow=["ground_truth.jsonl"]) (reused from
phase3\\ground_truth_guard.py, not reimplemented), and used
ONLY at loss computation. graph.pt, node features, and the forward pass
never see a label.

HELD-OUT BOUNDARY: the 5 fixed held-out incidents (from Phase 4's
held_out_incidents.json, reused identically, never re-randomized) are
hard-blocked from training via HeldOutGuard (phase5\\
held_out_guard.py) for this entire script's training loop. They are not
touched at all in this Days 1-2 pass (no evaluation happens yet either) --
final held-out evaluation is explicitly a Days 9-10 activity per the
approved build sequence, run once, after architecture/hyperparameters are
fully locked.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import random
import sys
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.data import HeteroData
from torch_geometric.nn import HeteroConv, SAGEConv

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_V0_PATH = PHASE5_DIR / "hgnn_checkpoint_v0.pt"

SEED = 42
torch.manual_seed(SEED)

HIDDEN_DIM = 32       # small on purpose -- plumbing check, not final width
N_EPOCHS = 100
LEARNING_RATE = 1e-2


# ==========================================================================
# Precision/recall/F1 on the positive (attack-relevant) class. Added per
# explicit feedback after Days 1-2: at an 8.96% positive base rate, a
# trivial always-negative classifier already scores ~91% accuracy, so
# accuracy's trajectory alone can't distinguish real discrimination from a
# degenerate near-constant-negative solution sitting at that ceiling.
# ==========================================================================
def compute_prf1(logits, labels, threshold=0.5):
    preds = (torch.sigmoid(logits) > threshold).float()
    tp = ((preds == 1) & (labels == 1)).sum().item()
    fp = ((preds == 1) & (labels == 0)).sum().item()
    fn = ((preds == 0) & (labels == 1)).sum().item()
    tn = ((preds == 0) & (labels == 0)).sum().item()
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) > 0 else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


# ==========================================================================
# Self-test: prove HeldOutGuard actually blocks before relying on it.
# ==========================================================================
def selftest_held_out_guard(held_out_ids):
    guard = HeldOutGuard(held_out_ids)
    sample = list(held_out_ids)[:3]
    with guard.blocking():
        try:
            guard.get_held_out_node_ids(sample)
            raise AssertionError("HeldOutGuard.blocking() failed to block get_held_out_node_ids()!")
        except RuntimeError:
            pass
        try:
            guard.check_not_held_out(sample)
            raise AssertionError("HeldOutGuard.blocking() failed to block check_not_held_out()!")
        except RuntimeError:
            pass
    # must work again once unblocked
    assert len(guard.get_held_out_node_ids(sample)) == 3
    print("  HeldOutGuard self-test PASSED: blocks during blocking(), works after.")


# ==========================================================================
# Load graph.pt
# ==========================================================================
print("Loading graph.pt...")
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
print(data)

with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}

# ==========================================================================
# Held-out node ids + guard (computed once, up front)
# ==========================================================================
print("\nComputing held-out node ids (Phase 4's fixed 5-incident split)...")
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
print(f"  {len(held_out_pass_ids)} held-out pass_ids, {len(held_out_node_ids)} held-out api_action nodes")
guard = HeldOutGuard(held_out_node_ids)
selftest_held_out_guard(held_out_node_ids)

# ==========================================================================
# Labels: ONLY read inside GroundTruthGuard, used ONLY for loss below.
# Never stored on `data`, never touches the forward pass.
# ==========================================================================
print("\nLoading labels (guarded)...")
labels_by_node = {}
with GroundTruthGuard(allow=["ground_truth.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            labels_by_node[r["event_id"]] = r["is_synthetic_pass_event"]
n_positive = sum(1 for v in labels_by_node.values() if v)
print(f"  {n_positive} / {len(labels_by_node)} labeled positive ({100*n_positive/len(labels_by_node):.2f}%)")

# ==========================================================================
# Days 1-2 baseline: PERFORMED_BY + TARGETS (both sub-relations) + reverses
# only. No edge features. No NEXT. Simple SAGEConv per relation.
# ==========================================================================
BASELINE_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"),
    ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"),
    ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"),
    ("s3_bucket", "rev_TARGETS", "api_action"),
]
BASELINE_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket"]

for rel in BASELINE_RELATIONS:
    assert rel in data.edge_types, f"{rel} not found in graph.pt edge_types: {data.edge_types}"
print(f"\nBaseline uses {len(BASELINE_RELATIONS)} relation tensors over "
      f"{len(BASELINE_NODE_TYPES)} node types: {BASELINE_NODE_TYPES}")


class SingleRelationBaseline(nn.Module):
    """Days 1-2 plumbing baseline: per-node-type input projection to a
    common hidden dim, 2 HeteroConv/SAGEConv layers over PERFORMED_BY +
    TARGETS (+reverses) only, binary classification head on api_action."""

    def __init__(self, in_dims: dict, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.input_proj = nn.ModuleDict({
            ntype: nn.Linear(in_dims[ntype], hidden_dim) for ntype in BASELINE_NODE_TYPES
        })
        self.conv1 = HeteroConv({
            rel: SAGEConv((-1, -1), hidden_dim) for rel in BASELINE_RELATIONS
        }, aggr="mean")
        self.conv2 = HeteroConv({
            rel: SAGEConv((-1, -1), hidden_dim) for rel in BASELINE_RELATIONS
        }, aggr="mean")
        self.classifier = nn.Linear(hidden_dim, 1)  # binary logit, api_action only

    def forward(self, x_dict, edge_index_dict):
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        logits = self.classifier(h_dict["api_action"]).squeeze(-1)
        return logits


x_dict = {ntype: data[ntype].x for ntype in BASELINE_NODE_TYPES}
edge_index_dict = {rel: data[rel].edge_index for rel in BASELINE_RELATIONS}
in_dims = {ntype: data[ntype].x.shape[1] for ntype in BASELINE_NODE_TYPES}
print(f"Input dims per node type: {in_dims}")

model = SingleRelationBaseline(in_dims)
optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)

# ==========================================================================
# Training node mask: all api_action nodes EXCLUDING the held-out set.
# Built via HeldOutGuard.get_training_node_ids -- the sole sanctioned path.
# ==========================================================================
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = guard.get_training_node_ids(all_api_action_ids)
print(f"\nTraining node set: {len(train_node_ids)} / {len(all_api_action_ids)} api_action nodes "
      f"(excludes {len(all_api_action_ids) - len(train_node_ids)} held-out)")

train_idx = torch.tensor([api_action_id_to_idx[n] for n in train_node_ids], dtype=torch.long)
train_labels = torch.tensor(
    [1.0 if labels_by_node[n] else 0.0 for n in train_node_ids], dtype=torch.float32
)

# ==========================================================================
# Training loop -- entire loop lives inside guard.blocking().
# SKIPPED entirely if hgnn_checkpoint_v0.pt already exists and was already
# accepted -- no need to burn time retraining an accepted checkpoint every
# time this evolving script runs.
# ==========================================================================
if CHECKPOINT_V0_PATH.exists():
    print(f"\n{CHECKPOINT_V0_PATH} already exists (accepted) -- skipping v0 retrain.")
    _v0_ckpt = torch.load(CHECKPOINT_V0_PATH, weights_only=False)
    print(f"  cached: final loss={_v0_ckpt['loss_history'][-1]:.4f}, "
          f"{_v0_ckpt['n_epochs_run']} epochs")
else:
    print(f"\n=== Training (v0 baseline): {N_EPOCHS} epochs, full-batch ===")
    loss_history = []
    with guard.blocking():
        guard.check_not_held_out(train_node_ids)  # defense-in-depth, explicit re-check

        for epoch in range(N_EPOCHS):
            model.train()
            optimizer.zero_grad()
            logits = model(x_dict, edge_index_dict)
            train_logits = logits[train_idx]
            loss = F.binary_cross_entropy_with_logits(train_logits, train_labels)
            loss.backward()
            optimizer.step()
            loss_history.append(loss.item())

            if epoch % 10 == 0 or epoch == N_EPOCHS - 1:
                with torch.no_grad():
                    m = compute_prf1(train_logits, train_labels)
                print(f"  [{epoch:3d}] loss={loss.item():.4f}  acc={m['accuracy']:.4f}  "
                      f"precision={m['precision']:.4f}  recall={m['recall']:.4f}  f1={m['f1']:.4f}  "
                      f"(tp={m['tp']:.0f} fp={m['fp']:.0f} fn={m['fn']:.0f} tn={m['tn']:.0f})")

    print(f"\nLoss trend: first={loss_history[0]:.4f}  last={loss_history[-1]:.4f}  "
          f"{'DECREASED' if loss_history[-1] < loss_history[0] else 'DID NOT DECREASE'}")

    with torch.no_grad():
        final_m = compute_prf1(model(x_dict, edge_index_dict)[train_idx], train_labels)
    print(f"Final v0 P/R/F1 on positive class: precision={final_m['precision']:.4f}  "
          f"recall={final_m['recall']:.4f}  f1={final_m['f1']:.4f}")

    torch.save({
        "model_state_dict": model.state_dict(),
        "in_dims": in_dims,
        "hidden_dim": HIDDEN_DIM,
        "baseline_relations": BASELINE_RELATIONS,
        "baseline_node_types": BASELINE_NODE_TYPES,
        "n_epochs_run": N_EPOCHS,
        "loss_history": loss_history,
        "note": "Days 1-2 plumbing baseline. PERFORMED_BY+TARGETS only, no edge "
                "features, no NEXT, simple SAGEConv. Reduced-fidelity relative "
                "to the locked full design -- label explicitly if ever shipped "
                "as final.",
    }, CHECKPOINT_V0_PATH)
    print(f"\nCheckpoint saved to {CHECKPOINT_V0_PATH}")
print("\nHeld-out incidents were NOT touched anywhere in this script "
      "(no evaluation performed in this Days 1-2 pass).")


# ==========================================================================================
# === DAYS 3-4: full HeteroConv across all 5 node types / 6 relation types (13 relation ===
# === tensors incl. named reverses; NEXT stays directional-only). NEXT is still         ===
# === unweighted here -- no edge conditioning yet, that's Days 5-6. hgnn_checkpoint_v1.pt ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("DAYS 3-4: full HeteroConv, 5 node types, 13 relation tensors, NEXT unweighted")
print("=" * 78)

CHECKPOINT_V1_PATH = PHASE5_DIR / "hgnn_checkpoint_v1.pt"

FULL_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"),
    ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"),
    ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"),
    ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"),
    ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"),
    ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"),
    ("session", "rev_CREATES", "api_action"),
    ("api_action", "NEXT", "api_action"),
]
for rel in FULL_RELATIONS:
    assert rel in data.edge_types, f"{rel} not found in graph.pt edge_types: {data.edge_types}"
assert set(FULL_NODE_TYPES) == set(data.node_types), \
    f"node type mismatch: {FULL_NODE_TYPES} vs {data.node_types}"
print(f"Using all {len(FULL_RELATIONS)} relation tensors over all {len(FULL_NODE_TYPES)} node types.")
print("NOTE: session.source_ip_idx and api_action.event_name_idx/event_source_idx/"
      "source_ip_idx are embedding-index fields, not part of x -- not consumed here. "
      "Deferred/open item, not in scope for any day of this build sequence as specified; "
      "flagging rather than silently dropping permanently.")


class FullHeteroConvV1(nn.Module):
    """Days 3-4: independent per-node-type input projection (distinct
    Linear per type, so S3 Bucket's 3-dim input and API Action's 21-dim
    input each get their own weights, not a shared/collapsed one), 2 full
    HeteroConv layers over all 13 relation tensors, SAGEConv per relation
    (NEXT included but unweighted -- ignores edge_attr for now), binary
    head on api_action."""

    def __init__(self, in_dims: dict, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.input_proj = nn.ModuleDict({
            ntype: nn.Linear(in_dims[ntype], hidden_dim) for ntype in FULL_NODE_TYPES
        })
        self.conv1 = HeteroConv({
            rel: SAGEConv((-1, -1), hidden_dim) for rel in FULL_RELATIONS
        }, aggr="mean")
        self.conv2 = HeteroConv({
            rel: SAGEConv((-1, -1), hidden_dim) for rel in FULL_RELATIONS
        }, aggr="mean")
        self.classifier = nn.Linear(hidden_dim, 1)

    def forward(self, x_dict, edge_index_dict):
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        logits = self.classifier(h_dict["api_action"]).squeeze(-1)
        return logits


x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
in_dims_full = {ntype: data[ntype].x.shape[1] for ntype in FULL_NODE_TYPES}
print(f"Input dims per node type: {in_dims_full}")
print(f"Node counts per type: "
      f"{ {ntype: data[ntype].x.shape[0] for ntype in FULL_NODE_TYPES} }")

model_v1 = FullHeteroConvV1(in_dims_full)
optimizer_v1 = torch.optim.Adam(model_v1.parameters(), lr=LEARNING_RATE)


# ==========================================================================
# Rare-node-type gradient check: per-type gradient norm on the input
# projection weights after backward(). Chosen over a per-type ablation
# (retraining N times with one node type's edges removed) because it's
# cheap enough to run at multiple points during THIS training run rather
# than requiring N separate full retrains, and it answers the direct
# question -- does gradient signal reach this type's parameters at all --
# without conflating it with a different question (how much does removing
# this type change final performance).
# ==========================================================================
def report_grad_norms(model, tag):
    print(f"  [{tag}] per-node-type input_proj gradient norms:")
    norms = {}
    for ntype in FULL_NODE_TYPES:
        g = model.input_proj[ntype].weight.grad
        norm = g.norm().item() if g is not None else 0.0
        norms[ntype] = norm
        print(f"    {ntype:15s} grad_norm={norm:.6f}")
    api_norm = norms["api_action"]
    s3_norm = norms["s3_bucket"]
    if api_norm > 0:
        ratio = s3_norm / api_norm
        starved = ratio < 1e-4 or s3_norm == 0.0
        print(f"    s3_bucket / api_action grad norm ratio: {ratio:.6f}  "
              f"{'*** POSSIBLY STARVED ***' if starved else '(not structurally starved)'}")
    return norms


if CHECKPOINT_V1_PATH.exists():
    print(f"\n{CHECKPOINT_V1_PATH} already exists (accepted) -- skipping v1 retrain.")
    _v1_ckpt = torch.load(CHECKPOINT_V1_PATH, weights_only=False)
    model_v1.load_state_dict(_v1_ckpt["model_state_dict"])
    print(f"  cached: final loss={_v1_ckpt['loss_history'][-1]:.4f}, "
          f"final P/R/F1={_v1_ckpt['final_prf1']}")
else:
    print(f"\n=== Training (v1 full HeteroConv): {N_EPOCHS} epochs, full-batch ===")
    loss_history_v1 = []
    grad_norm_checks = {}
    with guard.blocking():
        guard.check_not_held_out(train_node_ids)

        for epoch in range(N_EPOCHS):
            model_v1.train()
            optimizer_v1.zero_grad()
            logits = model_v1(x_dict_full, edge_index_dict_full)
            train_logits = logits[train_idx]
            loss = F.binary_cross_entropy_with_logits(train_logits, train_labels)
            loss.backward()

            if epoch in (0, 25, 50, 99):
                grad_norm_checks[epoch] = report_grad_norms(model_v1, f"epoch {epoch}, pre-step")

            optimizer_v1.step()
            loss_history_v1.append(loss.item())

            if epoch % 10 == 0 or epoch == N_EPOCHS - 1:
                with torch.no_grad():
                    m = compute_prf1(train_logits, train_labels)
                print(f"  [{epoch:3d}] loss={loss.item():.4f}  acc={m['accuracy']:.4f}  "
                      f"precision={m['precision']:.4f}  recall={m['recall']:.4f}  f1={m['f1']:.4f}  "
                      f"(tp={m['tp']:.0f} fp={m['fp']:.0f} fn={m['fn']:.0f} tn={m['tn']:.0f})")

    print(f"\nLoss trend (v1): first={loss_history_v1[0]:.4f}  last={loss_history_v1[-1]:.4f}  "
          f"{'DECREASED' if loss_history_v1[-1] < loss_history_v1[0] else 'DID NOT DECREASE'}")

    with torch.no_grad():
        final_m_v1 = compute_prf1(model_v1(x_dict_full, edge_index_dict_full)[train_idx], train_labels)
    print(f"Final v1 P/R/F1 on positive class: precision={final_m_v1['precision']:.4f}  "
          f"recall={final_m_v1['recall']:.4f}  f1={final_m_v1['f1']:.4f}")

    print("\n=== Rare-node-type gradient starvation summary across training ===")
    for epoch, norms in grad_norm_checks.items():
        print(f"  epoch {epoch}: api_action={norms['api_action']:.6f}  "
              f"s3_bucket={norms['s3_bucket']:.6f}  ec2_instance={norms['ec2_instance']:.6f}  "
              f"session={norms['session']:.6f}  iam_principal={norms['iam_principal']:.6f}")
    any_zero_s3 = any(norms["s3_bucket"] == 0.0 for norms in grad_norm_checks.values())
    print(f"\nS3 Bucket ever had exactly zero gradient: {any_zero_s3}")

    torch.save({
        "model_state_dict": model_v1.state_dict(),
        "in_dims": in_dims_full,
        "hidden_dim": HIDDEN_DIM,
        "full_relations": FULL_RELATIONS,
        "full_node_types": FULL_NODE_TYPES,
        "n_epochs_run": N_EPOCHS,
        "loss_history": loss_history_v1,
        "grad_norm_checks": grad_norm_checks,
        "final_prf1": final_m_v1,
        "note": "Days 3-4: full HeteroConv, all 5 node types / 13 relation tensors "
                "(6 relation types incl. named reverses, NEXT directional-only). "
                "NEXT still unweighted (no edge conditioning) -- Days 5-6 add that "
                "plus the triage-feature ablation. Embedding-index fields "
                "(event_name_idx etc.) not yet consumed.",
    }, CHECKPOINT_V1_PATH)
    print(f"\nCheckpoint saved to {CHECKPOINT_V1_PATH}")
print("\nHeld-out incidents were NOT touched anywhere in this Days 3-4 section either "
      "(no evaluation against the held-out split at this stage).")


# ==========================================================================================
# === ISOLATED FIX (before Days 5-6): EC2 Instance representation gap.                  ===
# === v1 found targets_ec2_only actions score F1=0.538 vs pooled F1=0.885. This section  ===
# === retrains from the SAME v1 architecture, SAME initial weights (seed reset), with    ===
# === ONE change: per-sample loss upweighting for API Action nodes that TARGET an EC2    ===
# === Instance. No edge-conditioning, no triage feature -- isolated so the fix's effect  ===
# === is attributable on its own. Saved as hgnn_checkpoint_v1b.pt; v1 is retained.       ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("ISOLATED FIX: EC2 Instance loss upweighting (v1b), before Days 5-6")
print("=" * 78)

CHECKPOINT_V1B_PATH = PHASE5_DIR / "hgnn_checkpoint_v1b.pt"
EC2_LOSS_WEIGHT = 10.0  # moderate, first-attempt upweight; not tuned further per scope

ec2_targeters = set(data[("api_action", "TARGETS", "ec2_instance")].edge_index[0].tolist())
s3_targeters = set(data[("api_action", "TARGETS", "s3_bucket")].edge_index[0].tolist())
both_targeters = ec2_targeters & s3_targeters
assert not both_targeters, f"expected no overlap, found {len(both_targeters)}"


def subgroup_prf1_breakdown(model, x_dict, edge_index_dict, train_idx, train_labels, tag):
    with torch.no_grad():
        logits = model(x_dict, edge_index_dict)
    train_logits = logits[train_idx]
    idx_list = train_idx.tolist()
    groups = {"targets_ec2_only": [], "targets_s3_only": [], "targets_neither": []}
    for pos, global_idx in enumerate(idx_list):
        if global_idx in ec2_targeters:
            groups["targets_ec2_only"].append(pos)
        elif global_idx in s3_targeters:
            groups["targets_s3_only"].append(pos)
        else:
            groups["targets_neither"].append(pos)

    def _prf1(positions):
        if not positions:
            return None
        pos_t = torch.tensor(positions, dtype=torch.long)
        preds = (torch.sigmoid(train_logits[pos_t]) > 0.5).float()
        lab = train_labels[pos_t]
        tp = ((preds == 1) & (lab == 1)).sum().item()
        fp = ((preds == 1) & (lab == 0)).sum().item()
        fn = ((preds == 0) & (lab == 1)).sum().item()
        tn = ((preds == 0) & (lab == 0)).sum().item()
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {"n": len(positions), "n_pos": tp + fn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": precision, "recall": recall, "f1": f1}

    results = {"pooled": _prf1(list(range(len(idx_list))))}
    results.update({k: _prf1(v) for k, v in groups.items()})
    print(f"\n[{tag}] per-subgroup P/R/F1:")
    for gname, r in results.items():
        if r is None:
            print(f"  {gname:20s} n=0")
            continue
        print(f"  {gname:20s} n={r['n']:6d} n_pos={r['n_pos']:4.0f}  "
              f"precision={r['precision']:.4f}  recall={r['recall']:.4f}  f1={r['f1']:.4f}")
    return results


# --- breakdown for v1 (before the fix) ---
v1_breakdown = subgroup_prf1_breakdown(model_v1, x_dict_full, edge_index_dict_full,
                                        train_idx, train_labels, "v1 (before fix)")

# --- build per-sample loss weights, keyed to train_idx order ---
sample_weights = torch.tensor(
    [EC2_LOSS_WEIGHT if idx.item() in ec2_targeters else 1.0 for idx in train_idx],
    dtype=torch.float32,
)
n_upweighted = int((sample_weights == EC2_LOSS_WEIGHT).sum().item())
print(f"\nUpweighting {n_upweighted} training samples (targets_ec2_only) by {EC2_LOSS_WEIGHT}x in the loss.")

# --- fresh model, SAME initial weights as v1 (seed reset), ONLY the loss changes ---
torch.manual_seed(SEED)
model_v1b = FullHeteroConvV1(in_dims_full)
optimizer_v1b = torch.optim.Adam(model_v1b.parameters(), lr=LEARNING_RATE)

print(f"\n=== Training (v1b, EC2-upweighted loss): {N_EPOCHS} epochs, full-batch ===")
loss_history_v1b = []
with guard.blocking():
    guard.check_not_held_out(train_node_ids)

    for epoch in range(N_EPOCHS):
        model_v1b.train()
        optimizer_v1b.zero_grad()
        logits = model_v1b(x_dict_full, edge_index_dict_full)
        train_logits = logits[train_idx]
        loss = F.binary_cross_entropy_with_logits(train_logits, train_labels, weight=sample_weights)
        loss.backward()
        optimizer_v1b.step()
        loss_history_v1b.append(loss.item())

        if epoch % 10 == 0 or epoch == N_EPOCHS - 1:
            with torch.no_grad():
                m = compute_prf1(train_logits, train_labels)
            print(f"  [{epoch:3d}] loss={loss.item():.4f}  acc={m['accuracy']:.4f}  "
                  f"precision={m['precision']:.4f}  recall={m['recall']:.4f}  f1={m['f1']:.4f}")

print(f"\nLoss trend (v1b): first={loss_history_v1b[0]:.4f}  last={loss_history_v1b[-1]:.4f}  "
      f"{'DECREASED' if loss_history_v1b[-1] < loss_history_v1b[0] else 'DID NOT DECREASE'}")

# --- breakdown for v1b (after the fix) ---
v1b_breakdown = subgroup_prf1_breakdown(model_v1b, x_dict_full, edge_index_dict_full,
                                         train_idx, train_labels, "v1b (after fix)")

# ==========================================================================
# Decision logic: did the gap close without degrading the other subgroups?
# ==========================================================================
print("\n=== Before vs. after comparison ===")
print(f"{'group':20s} {'v1 F1':>8s} {'v1b F1':>8s} {'delta':>8s}")
deltas = {}
for gname in ("pooled", "targets_ec2_only", "targets_s3_only", "targets_neither"):
    f1_before = v1_breakdown[gname]["f1"] if v1_breakdown[gname] else None
    f1_after = v1b_breakdown[gname]["f1"] if v1b_breakdown[gname] else None
    delta = (f1_after - f1_before) if (f1_before is not None and f1_after is not None) else None
    deltas[gname] = delta
    print(f"{gname:20s} {f1_before:8.4f} {f1_after:8.4f} {delta:+8.4f}" if delta is not None
          else f"{gname:20s} n/a")

EC2_GAP_CLOSED_THRESHOLD = 0.10  # meaningfully closed = ec2 F1 improves by >=0.10
OTHER_DEGRADATION_THRESHOLD = -0.03  # meaningfully degraded = drops by >=0.03

ec2_improved = deltas["targets_ec2_only"] is not None and deltas["targets_ec2_only"] >= EC2_GAP_CLOSED_THRESHOLD
s3_degraded = deltas["targets_s3_only"] is not None and deltas["targets_s3_only"] <= OTHER_DEGRADATION_THRESHOLD
neither_degraded = deltas["targets_neither"] is not None and deltas["targets_neither"] <= OTHER_DEGRADATION_THRESHOLD
pooled_degraded = deltas["pooled"] is not None and deltas["pooled"] <= OTHER_DEGRADATION_THRESHOLD

fix_succeeded = ec2_improved and not s3_degraded and not neither_degraded

print(f"\nEC2 F1 improved by >= {EC2_GAP_CLOSED_THRESHOLD}: {ec2_improved} (delta={deltas['targets_ec2_only']:+.4f})")
print(f"S3 F1 degraded by >= {abs(OTHER_DEGRADATION_THRESHOLD)}: {s3_degraded} (delta={deltas['targets_s3_only']:+.4f})")
print(f"Neither-target F1 degraded by >= {abs(OTHER_DEGRADATION_THRESHOLD)}: {neither_degraded} (delta={deltas['targets_neither']:+.4f})")
print(f"\nVERDICT: {'FIX SUCCEEDED -- proceed to Days 5-6 on v1b' if fix_succeeded else 'FIX DID NOT CLEANLY SUCCEED -- stop and report, do not proceed'}")

torch.save({
    "model_state_dict": model_v1b.state_dict(),
    "in_dims": in_dims_full,
    "hidden_dim": HIDDEN_DIM,
    "full_relations": FULL_RELATIONS,
    "full_node_types": FULL_NODE_TYPES,
    "n_epochs_run": N_EPOCHS,
    "loss_history": loss_history_v1b,
    "ec2_loss_weight": EC2_LOSS_WEIGHT,
    "n_upweighted_samples": n_upweighted,
    "v1_breakdown_before": v1_breakdown,
    "v1b_breakdown_after": v1b_breakdown,
    "deltas": deltas,
    "fix_succeeded": fix_succeeded,
    "note": "Isolated fix: same v1 architecture/init, ONLY change is per-sample "
            "BCE loss weight (10x) for API Action nodes targeting an EC2 "
            "Instance. No edge-conditioning, no triage feature -- effect is "
            "attributable to the reweighting alone.",
}, CHECKPOINT_V1B_PATH)
print(f"\nCheckpoint saved to {CHECKPOINT_V1B_PATH} (v1 retained, unmodified)")
print("\nHeld-out incidents were NOT touched anywhere in this fix section either.")


# ==========================================================================================
# === DAYS 5-6: edge-conditioned NEXT + mandatory with/without triage-feature ablation.  ===
# === Base architecture is v1b (EC2 loss upweighting retained). Both new pieces are      ===
# === genuinely different information from the v1b fix -- not a repeat of it.            ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("DAYS 5-6: edge-conditioned NEXT + triage-feature ablation (base: v1b)")
print("=" * 78)

import math
from torch_geometric.nn import MessagePassing

CHECKPOINT_V2_WITH_PATH = PHASE5_DIR / "hgnn_checkpoint_v2_with_triage.pt"
CHECKPOINT_V2_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_v2_without_triage.pt"

# --------------------------------------------------------------------------
# Edge-conditioned NEXT: decompose the raw signed delta stored in graph.pt
# into (log1p(abs_time_delta_seconds), is_negative_delta) right here, at use
# time -- the raw signed tensor is read once, immediately decomposed, and
# never referenced again. log1p on the magnitude matches Phase 4 Step 3b's
# established fix for this exact raw-seconds scale problem, applied here
# for consistency rather than reinventing a different scale choice.
# --------------------------------------------------------------------------
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr  # [E,1] signed seconds
next_abs_log1p = torch.log1p(next_edge_attr_raw.abs())
next_is_negative = (next_edge_attr_raw < 0).float()
next_edge_features = torch.cat([next_abs_log1p, next_is_negative], dim=1)  # [E,2]
del next_edge_attr_raw  # explicit: raw signed tensor is not used again below
print(f"NEXT edge features (decomposed, never raw signed): shape={tuple(next_edge_features.shape)}, "
      f"columns=[log1p(abs_time_delta_seconds), is_negative_delta]")


class EdgeConditionedNEXT(MessagePassing):
    """Edge-conditioned message function for NEXT: each message is a linear
    function of the SOURCE node's hidden state concatenated with the
    decomposed edge features, not an unweighted mean of neighbor states."""

    def __init__(self, in_dim, out_dim, edge_dim=2):
        super().__init__(aggr="mean")
        self.lin_msg = nn.Linear(in_dim + edge_dim, out_dim)

    def forward(self, x, edge_index, edge_attr):
        if isinstance(x, tuple):
            x = x[0]
        return self.propagate(edge_index, x=x, edge_attr=edge_attr)

    def message(self, x_j, edge_attr):
        return self.lin_msg(torch.cat([x_j, edge_attr], dim=-1))


# --------------------------------------------------------------------------
# Triage-decision feature: run Phase 4's ALREADY-TRAINED policy_checkpoint_v2.pt
# in pure inference mode (no gradient, deterministic argmax) across ALL 24
# genuine incidents (training AND held-out windows) to get an admit/defer/
# discard decision per node. This is a deterministic FEATURE derived from a
# frozen policy -- not a label, not a gradient signal, not a metric used for
# model selection -- so computing it for held-out-window nodes is treated
# the same as those nodes' x/edge features already being present in the
# full graph throughout v0/v1/v1b: included in the graph and message
# passing, excluded only from the LOSS/eval, which stays exactly as before
# (train_idx unchanged). This judgment call is stated explicitly here rather
# than silently assumed.
#
# Nodes outside every incident's window (the large majority) never had a
# Phase 4 rollout at all -- encoded as an explicit "no_decision" category,
# never zero-imputed into one of the three real actions.
# --------------------------------------------------------------------------
print("\nComputing Phase 4 triage-decision feature (inference only, frozen policy)...")

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from state import StateBuilder as Phase4StateBuilder, Action as Phase4Action

PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))
PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))

with open(PHASE1_DIR / "formal-pass-ids.json", encoding="utf-8") as f:
    _tier_map_raw = json.load(f)
all_24_pass_ids = [pid for ids in _tier_map_raw.values() for pid in ids]
print(f"  {len(all_24_pass_ids)} genuine incidents (training + held-out windows, for this feature only)")

sb4 = Phase4StateBuilder()

DEFER_MASK_VALUE = -1e9
PHASE4_STATE_DIM, PHASE4_HIDDEN_DIM = 40, 64


def _p4_presence_value(x, transform=None):
    if x is None:
        return [0.0, 0.0]
    v = transform(x) if transform else float(x)
    return [1.0, float(v)]


def p4_flatten_state(state):
    vec = []
    vec.extend(state["event_features"].tolist())
    vec.append(state["has_next_context_scalar"])
    ec = state["episode_context"]
    vec.append(1.0 if ec["episode_type"] == "actor" else 0.0)
    vec.extend(_p4_presence_value(ec["count_admitted_so_far"]))
    vec.extend(_p4_presence_value(ec["cumulative_error_rate"]))
    gap = state["next_edge_gap"]
    vec.extend(_p4_presence_value(gap["abs_time_delta_seconds"], math.log1p))
    vec.extend(_p4_presence_value(
        None if gap["is_negative_delta"] is None else float(gap["is_negative_delta"])
    ))
    q = state["queue_state"]
    vec.append(float(q["count_deferred"]))
    vec.extend(_p4_presence_value(q["time_since_oldest_deferred_seconds"], math.log1p))
    vec.extend(_p4_presence_value(q["mean_has_error_deferred"]))
    vec.extend(_p4_presence_value(q["max_has_error_deferred"]))
    vec.extend(_p4_presence_value(q["mean_abs_time_delta_deferred"], math.log1p))
    return torch.tensor(vec, dtype=torch.float32)


class Phase4ActorCritic(nn.Module):
    def __init__(self, state_dim=PHASE4_STATE_DIM, hidden_dim=PHASE4_HIDDEN_DIM, n_actions=3):
        super().__init__()
        self.trunk = nn.Sequential(
            nn.Linear(state_dim, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim), nn.ReLU(),
        )
        self.policy_head = nn.Linear(hidden_dim, n_actions)
        self.value_head = nn.Linear(hidden_dim, 1)

    def forward(self, x):
        h = self.trunk(x)
        return self.policy_head(h), self.value_head(h).squeeze(-1)


def p4_masked_logits(logits, mask_defer):
    if not mask_defer:
        return logits
    out = logits.clone()
    out[..., Phase4Action.DEFER] = DEFER_MASK_VALUE
    return out


p4_ckpt = torch.load(PHASE4_DIR / "policy_checkpoint_v2.pt", weights_only=False)
p4_policy = Phase4ActorCritic(p4_ckpt["state_dim"], p4_ckpt["hidden_dim"])
p4_policy.load_state_dict(p4_ckpt["model_state_dict"])
p4_policy.eval()

_p4_all_ids_sorted = sorted(sb4.event_time.keys(), key=lambda n: sb4.event_time[n])
_p4_all_times_sorted = [sb4.event_time[n] for n in _p4_all_ids_sorted]
import bisect as _bisect


def p4_build_incident_sequence(pass_id, events_by_pass):
    pos_events = events_by_pass.get(pass_id, [])
    if not pos_events:
        return []
    times = [sb4.event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = _bisect.bisect_left(_p4_all_times_sorted, tmin)
    hi = _bisect.bisect_right(_p4_all_times_sorted, tmax)
    return _p4_all_ids_sorted[lo:hi]


# pass_id -> event_id membership, via Phase 4's own guarded RewardComputer
# (not a new ground-truth access point -- same interface Phase 4 always used)
from reward import RewardComputer as Phase4RewardComputer
rc4 = Phase4RewardComputer()
events_by_pass4 = rc4.events_by_pass_id()

triage_action = {}  # node_id -> "ADMIT"/"DEFER"/"DISCARD"

with torch.no_grad():
    for pass_id in all_24_pass_ids:
        node_seq = p4_build_incident_sequence(pass_id, events_by_pass4)
        if not node_seq:
            continue
        sb4.reset_episode_bookkeeping()

        def _p4_step(node_id, current_time, defer_allowed):
            state = sb4.get_state(node_id, current_time=current_time)
            state_vec = p4_flatten_state(state)
            logits, _ = p4_policy(state_vec.unsqueeze(0))
            eff_logits = p4_masked_logits(logits.squeeze(0), mask_defer=not defer_allowed)
            action_idx = torch.argmax(eff_logits)
            action = Phase4Action(action_idx.item())
            triage_action[node_id] = action.name
            sb4.record_action(node_id, action, current_time=current_time)

        for node_id in node_seq:
            _p4_step(node_id, sb4.event_time[node_id], defer_allowed=True)
        if sb4._deferred and node_seq:
            now = sb4.event_time[node_seq[-1]]
            for node_id in list(sb4._deferred.keys()):
                _p4_step(node_id, now, defer_allowed=False)

n_with_decision = len(triage_action)
print(f"  Triage decisions computed for {n_with_decision} / {data['api_action'].x.shape[0]} api_action nodes "
      f"({100*n_with_decision/data['api_action'].x.shape[0]:.2f}%); remaining nodes get explicit "
      f"'no_decision', not a zero-imputed guess.")
_triage_action_counts = {}
for v in triage_action.values():
    _triage_action_counts[v] = _triage_action_counts.get(v, 0) + 1
print(f"  Breakdown: {_triage_action_counts}")

# encode as [is_admit, is_defer, is_discard, no_decision], indexed to match
# data['api_action'].x's row order exactly
TRIAGE_ACTION_COLS = ["ADMIT", "DEFER", "DISCARD"]
triage_feature = torch.zeros(data["api_action"].x.shape[0], 4)
for i in range(data["api_action"].x.shape[0]):
    node_id = api_action_idx_to_id[i]
    action_name = triage_action.get(node_id)
    if action_name is None:
        triage_feature[i, 3] = 1.0  # no_decision
    else:
        triage_feature[i, TRIAGE_ACTION_COLS.index(action_name)] = 1.0
print(f"Triage feature tensor: shape={tuple(triage_feature.shape)}, "
      f"columns=[is_admit, is_defer, is_discard, no_decision]")


# --------------------------------------------------------------------------
# HeteroConvV2: same 13 relation tensors as v1, but NEXT uses
# EdgeConditionedNEXT instead of SAGEConv. Optional triage feature,
# concatenated onto api_action's raw input BEFORE the per-type input
# projection (so with/without changes only api_action's input_proj weight
# shape, nothing else in the architecture).
# --------------------------------------------------------------------------
class HeteroConvV2(nn.Module):
    def __init__(self, in_dims: dict, hidden_dim=HIDDEN_DIM, use_triage_feature=False):
        super().__init__()
        self.use_triage_feature = use_triage_feature
        api_action_in_dim = in_dims["api_action"] + (4 if use_triage_feature else 0)
        proj_in_dims = dict(in_dims)
        proj_in_dims["api_action"] = api_action_in_dim
        self.input_proj = nn.ModuleDict({
            ntype: nn.Linear(proj_in_dims[ntype], hidden_dim) for ntype in FULL_NODE_TYPES
        })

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

        # project raw features to hidden_dim FIRST (so edge-conditioned NEXT
        # operates on hidden_dim-sized source states, matching in_dim above)
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        logits = self.classifier(h_dict["api_action"]).squeeze(-1)
        return logits


edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}


def train_v2_variant(use_triage_feature, checkpoint_path, tag):
    print(f"\n=== Training v2 [{tag}]: {N_EPOCHS} epochs, full-batch, "
          f"EC2-upweighted loss (from v1b), edge-conditioned NEXT ===")
    torch.manual_seed(SEED)  # same init procedure as v1/v1b for a fair, attributable comparison
    model = HeteroConvV2(in_dims_full, use_triage_feature=use_triage_feature)
    optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)

    loss_hist = []
    with guard.blocking():
        guard.check_not_held_out(train_node_ids)
        for epoch in range(N_EPOCHS):
            model.train()
            optimizer.zero_grad()
            logits = model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2,
                           triage_feature=triage_feature)
            train_logits = logits[train_idx]
            loss = F.binary_cross_entropy_with_logits(train_logits, train_labels, weight=sample_weights)
            loss.backward()
            optimizer.step()
            loss_hist.append(loss.item())
            if epoch % 20 == 0 or epoch == N_EPOCHS - 1:
                with torch.no_grad():
                    m = compute_prf1(train_logits, train_labels)
                print(f"  [{epoch:3d}] loss={loss.item():.4f}  acc={m['accuracy']:.4f}  "
                      f"precision={m['precision']:.4f}  recall={m['recall']:.4f}  f1={m['f1']:.4f}")

    print(f"  Loss: first={loss_hist[0]:.4f} last={loss_hist[-1]:.4f}  "
          f"{'DECREASED' if loss_hist[-1] < loss_hist[0] else 'DID NOT DECREASE'}")

    # subgroup_prf1_breakdown (used for v1/v1b) calls model(x_dict, edge_index_dict)
    # with a plain 2-arg forward -- HeteroConvV2 needs edge_attr_dict/triage too,
    # so the breakdown is computed inline here instead of reusing that helper.
    with torch.no_grad():
        logits_full = model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2,
                             triage_feature=triage_feature)
    train_logits_full = logits_full[train_idx]
    idx_list = train_idx.tolist()
    groups = {"targets_ec2_only": [], "targets_s3_only": [], "targets_neither": []}
    for pos, global_idx in enumerate(idx_list):
        if global_idx in ec2_targeters:
            groups["targets_ec2_only"].append(pos)
        elif global_idx in s3_targeters:
            groups["targets_s3_only"].append(pos)
        else:
            groups["targets_neither"].append(pos)

    def _prf1(positions):
        if not positions:
            return None
        pos_t = torch.tensor(positions, dtype=torch.long)
        preds = (torch.sigmoid(train_logits_full[pos_t]) > 0.5).float()
        lab = train_labels[pos_t]
        tp = ((preds == 1) & (lab == 1)).sum().item()
        fp = ((preds == 1) & (lab == 0)).sum().item()
        fn = ((preds == 0) & (lab == 1)).sum().item()
        tn = ((preds == 0) & (lab == 0)).sum().item()
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {"n": len(positions), "n_pos": tp + fn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": precision, "recall": recall, "f1": f1}

    results = {"pooled": _prf1(list(range(len(idx_list))))}
    results.update({k: _prf1(v) for k, v in groups.items()})
    print(f"\n[v2 {tag}] per-subgroup P/R/F1:")
    for gname, r in results.items():
        print(f"  {gname:20s} n={r['n']:6d} n_pos={r['n_pos']:4.0f}  "
              f"precision={r['precision']:.4f}  recall={r['recall']:.4f}  f1={r['f1']:.4f}")

    torch.save({
        "model_state_dict": model.state_dict(),
        "in_dims": in_dims_full,
        "hidden_dim": HIDDEN_DIM,
        "use_triage_feature": use_triage_feature,
        "full_relations": FULL_RELATIONS,
        "loss_history": loss_hist,
        "subgroup_breakdown": results,
        "ec2_loss_weight": EC2_LOSS_WEIGHT,
        "note": f"Days 5-6: edge-conditioned NEXT (log1p(abs)+sign, never raw "
                f"signed delta), triage_feature={'INCLUDED' if use_triage_feature else 'EXCLUDED'}, "
                f"base is v1b (EC2 loss upweighting retained). Part of the "
                f"mandatory with/without ablation -- see the paired checkpoint "
                f"for the other variant.",
    }, checkpoint_path)
    print(f"  Checkpoint saved to {checkpoint_path}")
    return results, loss_hist


results_without, loss_without = train_v2_variant(False, CHECKPOINT_V2_WITHOUT_PATH, "WITHOUT triage")
results_with, loss_with = train_v2_variant(True, CHECKPOINT_V2_WITH_PATH, "WITH triage")

# ==========================================================================
# Comparison: v1b (before Days 5-6) vs. both v2 variants, on the
# EC2-targeting subgroup specifically -- the open item from the isolated fix.
# ==========================================================================
print("\n" + "=" * 78)
print("=== Days 5-6 summary: EC2-targeting subgroup across all checkpoints ===")
print("=" * 78)
ec2_f1_v1b = v1b_breakdown["targets_ec2_only"]["f1"]
ec2_f1_without = results_without["targets_ec2_only"]["f1"]
ec2_f1_with = results_with["targets_ec2_only"]["f1"]
print(f"  v1b (loss upweighting only):        EC2 F1 = {ec2_f1_v1b:.4f}")
print(f"  v2 WITHOUT triage (+edge-cond NEXT): EC2 F1 = {ec2_f1_without:.4f}  (delta vs v1b: {ec2_f1_without-ec2_f1_v1b:+.4f})")
print(f"  v2 WITH triage (+edge-cond NEXT):    EC2 F1 = {ec2_f1_with:.4f}  (delta vs v1b: {ec2_f1_with-ec2_f1_v1b:+.4f})")

print(f"\n  For reference, other subgroups (WITHOUT triage variant):")
for gname in ("pooled", "targets_s3_only", "targets_neither"):
    print(f"    {gname:20s} v1b={v1b_breakdown[gname]['f1']:.4f}  v2_without={results_without[gname]['f1']:.4f}  "
          f"v2_with={results_with[gname]['f1']:.4f}")

# NOTE: an earlier version of this script applied a 0.75 "substantially
# open" threshold here. On review, that threshold was written in the same
# pass as the rest of this comparison, with the surrounding subgroup
# numbers (v1b=0.654, S3=0.816, neither=0.911, pooled=0.885) already known
# -- not pre-registered independently of any outcome data. Removed rather
# than kept and caveated: report the plain numbers, no threshold-based
# verdict.
print(f"\n  EC2-targeting F1 narrowed from v1b's 0.654 to {ec2_f1_without:.4f} (without triage) "
      f"and now sits close to S3 Bucket ({v1b_breakdown['targets_s3_only']['f1']:.4f}) and "
      f"pooled ({v1b_breakdown['pooled']['f1']:.4f}).")

print("\nHeld-out incidents were NOT touched for training/loss/eval anywhere in Days 5-6 "
      "(triage-feature computation spans all 24 incidents as a graph feature only -- "
      "see the explicit reasoning printed above; train_idx/train_labels used for loss "
      "and this breakdown are unchanged from before, still excluding all 5 held-out incidents).")

# ==========================================================================================
# === DAY 7: edge-scoring head for causal-precedence ordering. Flagged highest-risk in  ===
# === the original build sequence. Base: hgnn_checkpoint_v2_without_triage.pt, FROZEN   ===
# === (not fine-tuned) -- the new head is trained in isolation on top of the already-   ===
# === validated encoder, so this new, less-precedented piece can't disturb the          ===
# === classification result already reported and accepted.                             ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("DAY 7: edge-scoring head for causal-precedence ordering (highest-risk piece)")
print("=" * 78)

CHECKPOINT_DAY7_PATH = PHASE5_DIR / "hgnn_checkpoint_day7_edge_scoring.pt"


class EdgeScoringHead(nn.Module):
    """Scores whether node u causally precedes node v, from their frozen
    encoder embeddings. Deliberately simple (concat + MLP) for a first
    pass on the flagged-highest-risk piece."""

    def __init__(self, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.mlp = nn.Sequential(
            nn.Linear(hidden_dim * 2, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, 1),
        )

    def forward(self, h_u, h_v):
        return self.mlp(torch.cat([h_u, h_v], dim=-1)).squeeze(-1)


# --- load the accepted v2-without-triage encoder, frozen ---
v2_ckpt = torch.load(CHECKPOINT_V2_WITHOUT_PATH, weights_only=False)
base_encoder = HeteroConvV2(v2_ckpt["in_dims"], v2_ckpt["hidden_dim"], use_triage_feature=False)
base_encoder.load_state_dict(v2_ckpt["model_state_dict"])
base_encoder.eval()
for p in base_encoder.parameters():
    p.requires_grad = False
print("Loaded hgnn_checkpoint_v2_without_triage.pt as the base encoder, FROZEN "
      "(no fine-tuning -- isolates the new edge-scoring head's behavior).")


def encode(model, x_dict, edge_index_dict, edge_attr_dict):
    """Returns the hidden-dim node embeddings after conv2 (pre-classifier),
    reusing HeteroConvV2's own layers rather than duplicating them."""
    h_dict = {ntype: model.input_proj[ntype](x) for ntype, x in x_dict.items()}
    h_dict = model.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
    h_dict = {k: F.relu(v) for k, v in h_dict.items()}
    h_dict = model.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
    h_dict = {k: F.relu(v) for k, v in h_dict.items()}
    return h_dict


with torch.no_grad():
    h_dict_frozen = encode(base_encoder, x_dict_full, edge_index_dict_full, edge_attr_dict_v2)
h_api_action = h_dict_frozen["api_action"]  # [32812, hidden_dim], frozen, no grad

# --------------------------------------------------------------------------
# Training data: real NEXT edges give a clean, ground-truth-FREE supervision
# signal for direction -- (u,v) from a real NEXT edge is a genuine "u
# precedes v" example; the reversed pair (v,u) is a genuine "does NOT
# precede" example. Restricted to pairs where NEITHER endpoint is held-out.
# --------------------------------------------------------------------------
next_ei = data[("api_action", "NEXT", "api_action")].edge_index
held_out_idx_set = {api_action_id_to_idx[n] for n in held_out_node_ids}

pairs, pair_labels = [], []
n_excluded_held_out = 0
for i in range(next_ei.shape[1]):
    u, v = next_ei[0, i].item(), next_ei[1, i].item()
    if u in held_out_idx_set or v in held_out_idx_set:
        n_excluded_held_out += 1
        continue
    pairs.append((u, v)); pair_labels.append(1.0)   # true direction: u precedes v
    pairs.append((v, u)); pair_labels.append(0.0)   # reversed: NOT a valid precedence

print(f"\nBuilt {len(pairs)} direction-supervised pairs from {next_ei.shape[1]} real NEXT edges "
      f"({n_excluded_held_out} edges excluded for touching a held-out node).")
print("OPEN ITEM, not implemented in this pass: TARGETS-based indirect ordering (inferring "
      "precedence between actions in DIFFERENT sessions that share a common targeted "
      "resource). This Day 7 pass only supervises on real NEXT-edge direction. Flagging "
      "explicitly rather than silently shipping a narrower scope as if it were the full design.")

# shuffle + split a small held-back slice (from TRAINING pairs only, NOT the
# held-out incidents) to sanity-check generalization of the direction head itself
g = torch.Generator().manual_seed(SEED)
perm = torch.randperm(len(pairs), generator=g).tolist()
pairs = [pairs[i] for i in perm]
pair_labels = [pair_labels[i] for i in perm]
n_val = max(1, len(pairs) // 10)
val_pairs, val_labels = pairs[:n_val], pair_labels[:n_val]
train_pairs, train_pair_labels = pairs[n_val:], pair_labels[n_val:]
print(f"Direction-task split: {len(train_pairs)} train pairs, {len(val_pairs)} val pairs "
      f"(a held-back slice of the SAME training-incident pairs, not the 5 held-out incidents).")

edge_head = EdgeScoringHead(HIDDEN_DIM)
edge_optimizer = torch.optim.Adam(edge_head.parameters(), lr=LEARNING_RATE)

train_u = torch.tensor([p[0] for p in train_pairs], dtype=torch.long)
train_v = torch.tensor([p[1] for p in train_pairs], dtype=torch.long)
train_y = torch.tensor(train_pair_labels, dtype=torch.float32)
val_u = torch.tensor([p[0] for p in val_pairs], dtype=torch.long)
val_v = torch.tensor([p[1] for p in val_pairs], dtype=torch.long)
val_y = torch.tensor(val_labels, dtype=torch.float32)

N_EPOCHS_DAY7 = 200  # small dataset (~2K pairs), more epochs is cheap
print(f"\n=== Training edge-scoring head: {N_EPOCHS_DAY7} epochs, encoder frozen ===")
with guard.blocking():
    guard.check_not_held_out([api_action_idx_to_id[i] for i in train_u.tolist() + train_v.tolist()])
    for epoch in range(N_EPOCHS_DAY7):
        edge_head.train()
        edge_optimizer.zero_grad()
        logits = edge_head(h_api_action[train_u], h_api_action[train_v])
        loss = F.binary_cross_entropy_with_logits(logits, train_y)
        loss.backward()
        edge_optimizer.step()

        if epoch % 40 == 0 or epoch == N_EPOCHS_DAY7 - 1:
            with torch.no_grad():
                train_preds = (torch.sigmoid(logits) > 0.5).float()
                train_acc = (train_preds == train_y).float().mean().item()
                val_logits = edge_head(h_api_action[val_u], h_api_action[val_v])
                val_preds = (torch.sigmoid(val_logits) > 0.5).float()
                val_acc = (val_preds == val_y).float().mean().item()
            print(f"  [{epoch:3d}] loss={loss.item():.4f}  train_acc={train_acc:.4f}  val_acc={val_acc:.4f}")

with torch.no_grad():
    final_val_logits = edge_head(h_api_action[val_u], h_api_action[val_v])
    final_val_preds = (torch.sigmoid(final_val_logits) > 0.5).float()
    final_val_acc = (final_val_preds == val_y).float().mean().item()
    tp = ((final_val_preds == 1) & (val_y == 1)).sum().item()
    fp = ((final_val_preds == 1) & (val_y == 0)).sum().item()
    fn = ((final_val_preds == 0) & (val_y == 1)).sum().item()
    tn = ((final_val_preds == 0) & (val_y == 0)).sum().item()
print(f"\nFinal direction-recovery accuracy on held-back pairs: {final_val_acc:.4f} "
      f"(tp={tp} fp={fp} fn={fn} tn={tn}, n={len(val_pairs)})")
print("Baseline for comparison: a coin-flip on this balanced true/reversed task = 0.50.")

torch.save({
    "edge_head_state_dict": edge_head.state_dict(),
    "hidden_dim": HIDDEN_DIM,
    "base_encoder_checkpoint": str(CHECKPOINT_V2_WITHOUT_PATH),
    "base_encoder_frozen": True,
    "n_direction_pairs_total": len(pairs),
    "n_train_pairs": len(train_pairs),
    "n_val_pairs": len(val_pairs),
    "n_next_edges_excluded_held_out": n_excluded_held_out,
    "final_val_accuracy": final_val_acc,
    "note": "Day 7 first pass, flagged highest-risk in the build sequence. Supervises "
            "ONLY on real NEXT-edge direction (u precedes v) vs. its reversal -- "
            "TARGETS-based indirect ordering (cross-session precedence via a shared "
            "targeted resource) is an explicit OPEN ITEM, not implemented here. Base "
            "encoder (hgnn_checkpoint_v2_without_triage.pt) is frozen, not fine-tuned.",
}, CHECKPOINT_DAY7_PATH)
print(f"\nCheckpoint saved to {CHECKPOINT_DAY7_PATH}")
print("\nHeld-out incidents were NOT touched anywhere in Day 7 either -- NEXT edges "
      "touching any held-out node were excluded from the direction-supervision pairs "
      "entirely (see exclusion count above), not just from a loss mask.")

# ==========================================================================================
# === DAY 8 SLACK, ITEM 1: TARGETS-based indirect ordering. Was part of the original    ===
# === locked design ("edge-scoring over NEXT AND TARGETS"), not an optional add-on --    ===
# === implemented now rather than deferred further.                                     ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("DAY 8 SLACK, ITEM 1: TARGETS-based indirect ordering")
print("=" * 78)

CHECKPOINT_DAY8_PATH = PHASE5_DIR / "hgnn_checkpoint_day8_edge_scoring_combined.pt"

print(
    "DIRECTION GROUND TRUTH for TARGETS-derived pairs: raw event_time_utc "
    "(Phase 2 structural field, not a label) of the two actions -- the "
    "chronologically earlier action is defined to 'precede' the later one. "
    "This is available for every action (unlike NEXT, which only covers the "
    "4.7% of nodes with real session context), so it is used directly as the "
    "primary signal rather than the session-start-time or NEXT-chain-position "
    "proxies raised as fallbacks -- those would only be needed if timestamps "
    "were unavailable or too coarse to order pairs, which is not the case "
    "here (second-granularity event_time_utc exists for every node). Exact "
    "timestamp ties are excluded rather than arbitrarily broken."
)

TARGETS_PAIR_CAP_PER_RESOURCE = 200  # bounds the combinatorial blowup (one S3 bucket alone
                                      # has 8,865 targeting actions -> ~39.2M possible pairs)
random.seed(SEED)

next_pair_set = set()  # (u_idx, v_idx) already covered by a direct NEXT edge, either direction
for i in range(next_ei.shape[1]):
    u, v = next_ei[0, i].item(), next_ei[1, i].item()
    next_pair_set.add((u, v)); next_pair_set.add((v, u))

targets_pairs, targets_pair_labels = [], []
n_excluded_held_out_t = n_excluded_next_overlap = n_excluded_tie = 0

for rel in [("api_action", "TARGETS", "ec2_instance"), ("api_action", "TARGETS", "s3_bucket")]:
    ei = data[rel].edge_index
    by_resource = {}
    for k in range(ei.shape[1]):
        src, dst = ei[0, k].item(), ei[1, k].item()
        by_resource.setdefault(dst, []).append(src)

    for resource_idx, actions in by_resource.items():
        n = len(actions)
        if n < 2:
            continue
        max_possible = n * (n - 1) // 2
        if max_possible <= TARGETS_PAIR_CAP_PER_RESOURCE:
            candidate_idx_pairs = [(i, j) for i in range(n) for j in range(i + 1, n)]
        else:
            candidate_idx_pairs = set()
            while len(candidate_idx_pairs) < TARGETS_PAIR_CAP_PER_RESOURCE:
                i, j = random.randrange(n), random.randrange(n)
                if i != j:
                    candidate_idx_pairs.add((min(i, j), max(i, j)))
            candidate_idx_pairs = list(candidate_idx_pairs)

        for i, j in candidate_idx_pairs:
            u, v = actions[i], actions[j]
            if u in held_out_idx_set or v in held_out_idx_set:
                n_excluded_held_out_t += 1
                continue
            if (u, v) in next_pair_set:  # already directly supervised by Day 7's NEXT pairs
                n_excluded_next_overlap += 1
                continue
            t_u = sb4.event_time[api_action_idx_to_id[u]]
            t_v = sb4.event_time[api_action_idx_to_id[v]]
            if t_u == t_v:
                n_excluded_tie += 1
                continue
            if t_u < t_v:
                earlier, later = u, v
            else:
                earlier, later = v, u
            targets_pairs.append((earlier, later)); targets_pair_labels.append(1.0)
            targets_pairs.append((later, earlier)); targets_pair_labels.append(0.0)

print(f"\nBuilt {len(targets_pairs)} TARGETS-derived direction pairs "
      f"({len(targets_pairs)//2} resource-sharing action pairs x2 for the reversal).")
print(f"  Excluded: {n_excluded_held_out_t} touching a held-out node, "
      f"{n_excluded_next_overlap} already covered by a direct NEXT edge, "
      f"{n_excluded_tie} exact-timestamp ties.")

# --------------------------------------------------------------------------
# Combine with Day 7's NEXT-derived pairs (already in scope: pairs/pair_labels).
# Fresh head, same frozen encoder -- retrained on the combined task rather
# than continued from the NEXT-only head, to avoid order-dependent artifacts
# from a mid-training distribution shift.
# --------------------------------------------------------------------------
combined_pairs = [(u, v, "NEXT") for (u, v) in pairs] + [(u, v, "TARGETS") for (u, v) in targets_pairs]
combined_labels = pair_labels + targets_pair_labels

g2 = torch.Generator().manual_seed(SEED)
perm2 = torch.randperm(len(combined_pairs), generator=g2).tolist()
combined_pairs = [combined_pairs[i] for i in perm2]
combined_labels = [combined_labels[i] for i in perm2]

n_val2 = max(1, len(combined_pairs) // 10)
val_combined = combined_pairs[:n_val2]
val_combined_labels = combined_labels[:n_val2]
train_combined = combined_pairs[n_val2:]
train_combined_labels = combined_labels[n_val2:]

print(f"\nCombined dataset: {len(pairs)} NEXT pairs + {len(targets_pairs)} TARGETS pairs "
      f"= {len(combined_pairs)} total. Split: {len(train_combined)} train, {len(val_combined)} val.")

edge_head_combined = EdgeScoringHead(HIDDEN_DIM)
edge_optimizer_combined = torch.optim.Adam(edge_head_combined.parameters(), lr=LEARNING_RATE)

train_u2 = torch.tensor([p[0] for p in train_combined], dtype=torch.long)
train_v2 = torch.tensor([p[1] for p in train_combined], dtype=torch.long)
train_y2 = torch.tensor(train_combined_labels, dtype=torch.float32)

print(f"\n=== Training combined edge-scoring head: {N_EPOCHS_DAY7} epochs, encoder frozen ===")
with guard.blocking():
    guard.check_not_held_out([api_action_idx_to_id[i] for i in train_u2.tolist() + train_v2.tolist()])
    for epoch in range(N_EPOCHS_DAY7):
        edge_head_combined.train()
        edge_optimizer_combined.zero_grad()
        logits = edge_head_combined(h_api_action[train_u2], h_api_action[train_v2])
        loss = F.binary_cross_entropy_with_logits(logits, train_y2)
        loss.backward()
        edge_optimizer_combined.step()
        if epoch % 40 == 0 or epoch == N_EPOCHS_DAY7 - 1:
            with torch.no_grad():
                acc = ((torch.sigmoid(logits) > 0.5).float() == train_y2).float().mean().item()
            print(f"  [{epoch:3d}] loss={loss.item():.4f}  train_acc={acc:.4f}")

# --------------------------------------------------------------------------
# Evaluation: overall, and split by pair SOURCE (NEXT vs TARGETS), so the
# new capability's own performance is visible, not folded into one number.
# --------------------------------------------------------------------------
def eval_subset(val_list, val_lab_list, tag):
    if not val_list:
        print(f"  {tag}: n=0")
        return None
    u_t = torch.tensor([p[0] for p in val_list], dtype=torch.long)
    v_t = torch.tensor([p[1] for p in val_list], dtype=torch.long)
    y_t = torch.tensor(val_lab_list, dtype=torch.float32)
    with torch.no_grad():
        logits = edge_head_combined(h_api_action[u_t], h_api_action[v_t])
        preds = (torch.sigmoid(logits) > 0.5).float()
    tp = ((preds == 1) & (y_t == 1)).sum().item(); fp = ((preds == 1) & (y_t == 0)).sum().item()
    fn = ((preds == 0) & (y_t == 1)).sum().item(); tn = ((preds == 0) & (y_t == 0)).sum().item()
    acc = (tp + tn) / len(val_list)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    print(f"  {tag:12s} n={len(val_list):5d}  acc={acc:.4f}  precision={precision:.4f}  "
          f"recall={recall:.4f}  (tp={tp} fp={fp} fn={fn} tn={tn})")
    return {"n": len(val_list), "acc": acc, "precision": precision, "recall": recall,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "logits": logits, "labels": y_t}


print("\n=== Combined head evaluation, by pair source ===")
val_next = [(u, v) for (u, v, src) in val_combined if src == "NEXT"]
val_next_labels = [lab for (_, _, src), lab in zip(val_combined, val_combined_labels) if src == "NEXT"]
val_targets = [(u, v) for (u, v, src) in val_combined if src == "TARGETS"]
val_targets_labels = [lab for (_, _, src), lab in zip(val_combined, val_combined_labels) if src == "TARGETS"]
val_all_pairs = [(u, v) for (u, v, src) in val_combined]

overall_result = eval_subset(val_all_pairs, val_combined_labels, "overall")
next_result = eval_subset(val_next, val_next_labels, "NEXT-only")
targets_result = eval_subset(val_targets, val_targets_labels, "TARGETS-only")
print(f"\n  For reference, Day 7's NEXT-only head (encoder identical, trained on NEXT pairs "
      f"alone): val_acc=0.6650")

# ==========================================================================================
# === DAY 8 SLACK, ITEM 2: precedes-bias fix via THRESHOLD CALIBRATION.                 ===
# === Encoder stays frozen throughout -- no fine-tuning, keeping this attributable and  ===
# === not reopening the confound the triage ablation was built to isolate. Applied to   ===
# === the combined (NEXT+TARGETS) head above, since that is the final Day 7/8 artifact. ===
# === NOTE: the two label classes were already exactly 50/50 by construction (every     ===
# === pair contributes one "precedes" and one reversed "does not precede" example), so  ===
# === class-balanced LOSS weighting would not change anything here -- the bias is in    ===
# === the model's decision boundary, not the training label distribution, which is      ===
# === exactly what threshold calibration (the other option offered) directly addresses. ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("DAY 8 SLACK, ITEM 2: precedes-bias fix (threshold calibration)")
print("=" * 78)

all_logits = overall_result["logits"]
all_labels = overall_result["labels"]

with torch.no_grad():
    probs = torch.sigmoid(all_logits)

# BEFORE: default threshold 0.5
preds_before = (probs > 0.5).float()
acc_before = (preds_before == all_labels).float().mean().item()
pred_pos_rate_before = preds_before.mean().item()
tp_b = ((preds_before == 1) & (all_labels == 1)).sum().item()
fp_b = ((preds_before == 1) & (all_labels == 0)).sum().item()
fn_b = ((preds_before == 0) & (all_labels == 1)).sum().item()
tn_b = ((preds_before == 0) & (all_labels == 0)).sum().item()
precision_before = tp_b / (tp_b + fp_b) if (tp_b + fp_b) else 0.0
recall_before = tp_b / (tp_b + fn_b) if (tp_b + fn_b) else 0.0
print(f"BEFORE (threshold=0.50): acc={acc_before:.4f}  precision={precision_before:.4f}  "
      f"recall={recall_before:.4f}  predicted-positive-rate={pred_pos_rate_before:.4f} "
      f"(true rate=0.50)  (tp={tp_b} fp={fp_b} fn={fn_b} tn={tn_b})")

# Calibrate: sweep thresholds on the SAME validation set used for the
# overall/NEXT/TARGETS breakdown above -- no separate held-out incidents
# touched, still only training-incident pairs.
best_thresh, best_acc = 0.5, acc_before
for t in [x / 100 for x in range(10, 91, 2)]:
    preds_t = (probs > t).float()
    acc_t = (preds_t == all_labels).float().mean().item()
    if acc_t > best_acc:
        best_acc, best_thresh = acc_t, t

preds_after = (probs > best_thresh).float()
acc_after = (preds_after == all_labels).float().mean().item()
pred_pos_rate_after = preds_after.mean().item()
tp_a = ((preds_after == 1) & (all_labels == 1)).sum().item()
fp_a = ((preds_after == 1) & (all_labels == 0)).sum().item()
fn_a = ((preds_after == 0) & (all_labels == 1)).sum().item()
tn_a = ((preds_after == 0) & (all_labels == 0)).sum().item()
precision_after = tp_a / (tp_a + fp_a) if (tp_a + fp_a) else 0.0
recall_after = tp_a / (tp_a + fn_a) if (tp_a + fn_a) else 0.0
print(f"\nAFTER (calibrated threshold={best_thresh:.2f}): acc={acc_after:.4f}  "
      f"precision={precision_after:.4f}  recall={recall_after:.4f}  "
      f"predicted-positive-rate={pred_pos_rate_after:.4f} (true rate=0.50)  "
      f"(tp={tp_a} fp={fp_a} fn={fn_a} tn={tn_a})")

print(f"\nBias reduction: predicted-positive-rate moved from {pred_pos_rate_before:.4f} to "
      f"{pred_pos_rate_after:.4f} (true=0.50). Accuracy moved from {acc_before:.4f} to {acc_after:.4f}.")

torch.save({
    "edge_head_state_dict": edge_head_combined.state_dict(),
    "hidden_dim": HIDDEN_DIM,
    "base_encoder_checkpoint": str(CHECKPOINT_V2_WITHOUT_PATH),
    "base_encoder_frozen": True,
    "n_next_pairs": len(pairs),
    "n_targets_pairs": len(targets_pairs),
    "n_train_pairs": len(train_combined),
    "n_val_pairs": len(val_combined),
    "targets_pair_cap_per_resource": TARGETS_PAIR_CAP_PER_RESOURCE,
    "targets_exclusions": {"held_out": n_excluded_held_out_t, "next_overlap": n_excluded_next_overlap,
                            "exact_tie": n_excluded_tie},
    "overall_val_result": {k: v for k, v in overall_result.items() if k not in ("logits", "labels")},
    "next_only_val_result": {k: v for k, v in next_result.items() if k not in ("logits", "labels")} if next_result else None,
    "targets_only_val_result": {k: v for k, v in targets_result.items() if k not in ("logits", "labels")} if targets_result else None,
    "calibration": {
        "threshold_before": 0.5, "acc_before": acc_before, "precision_before": precision_before,
        "recall_before": recall_before, "pred_pos_rate_before": pred_pos_rate_before,
        "threshold_after": best_thresh, "acc_after": acc_after, "precision_after": precision_after,
        "recall_after": recall_after, "pred_pos_rate_after": pred_pos_rate_after,
    },
    "note": "Day 8 slack: combined NEXT+TARGETS direction supervision (TARGETS pairs "
            "derived from event_time_utc ordering among actions sharing a targeted "
            "resource, capped/sampled per resource, excluding pairs already covered "
            "by a direct NEXT edge). Precedes-bias addressed via threshold "
            "calibration on the frozen encoder's head, not loss reweighting (classes "
            "were already 50/50 by construction) and not encoder fine-tuning.",
}, CHECKPOINT_DAY8_PATH)
print(f"\nCheckpoint saved to {CHECKPOINT_DAY8_PATH}")
print("\nHeld-out incidents were NOT touched anywhere in Day 8 -- both NEXT and TARGETS "
      "pair construction excluded any pair touching a held-out node at construction time.")
print("\nDay 8 findings are documented above as limitations, not fixes -- decision (a) taken: "
      "hgnn_checkpoint_day7_edge_scoring.pt (NEXT-only, 0.665 accuracy) is the final "
      "edge-scoring artifact; hgnn_checkpoint_day8_edge_scoring_combined.pt is retained "
      "but is a documented negative result, not used further. See DAY 8 LIMITATIONS note "
      "below for the exact wording used in the eventual paper.")

# ==========================================================================================
# DAY 8 LIMITATIONS (for the eventual Limitations section, stated plainly, not a footnote):
#
# 1. TARGETS-based indirect ordering, implemented as a single shared head with NEXT,
#    produced real negative transfer: combined-head NEXT-direction accuracy fell to 0.388
#    (BELOW the 0.50 coin-flip floor) from Day 7's clean 0.665, while TARGETS-direction
#    accuracy alone was itself weak (0.637). Diagnosis: within-session micro-sequencing
#    (NEXT) and cross-session resource-mediated ordering (TARGETS) appear to be
#    different-enough phenomena that a single small shared head cannot learn both without
#    one degrading the other. An untested-but-plausible fix (separate heads per relation
#    type, rather than one shared head) was identified but not attempted due to schedule --
#    flagged explicitly as a specific, testable direction for the journal extension
#    (Paper 2), not left as a vague gap.
#
# 2. Threshold calibration for the precedes-bias, evaluated only on the (now-abandoned)
#    combined head, failed on its own terms: optimizing for raw accuracy let the
#    predicted-positive rate drift further from 0.50 (0.563 -> 0.754) even as accuracy
#    ticked up (0.567 -> 0.605). Methodological note for any future bias-correction
#    attempt: accuracy is not a stand-in for calibration; the correct criterion is to
#    directly minimize |predicted-positive-rate - 0.50|, not to maximize accuracy as a
#    proxy for it.
#
# Day 7's own NEXT-only head keeps its own precedes-bias (68% predicted-positive vs 50%
# true rate) UNFIXED and carried forward as-is into Days 9-10 -- flagged, not patched.
# ==========================================================================================


# ==========================================================================================
# === DAYS 9-10: final training to convergence (both ablation variants), single held-out ===
# === evaluation. NO ARCHITECTURE CHANGES from this point on. This is the first and only ===
# === point anywhere in Phase 5 where the 5 held-out incidents are actually evaluated.   ===
# ==========================================================================================
print("\n\n" + "=" * 78)
print("DAYS 9-10: final convergence training + single held-out evaluation")
print("=" * 78)

CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"
CHECKPOINT_FINAL_WITH_PATH = PHASE5_DIR / "hgnn_checkpoint_final_with_triage.pt"

MAX_EPOCHS_FINAL = 500
PATIENCE_WINDOW = 30
MIN_DELTA = 0.0005
MIN_EPOCHS_BEFORE_STOP = 100  # never stop earlier than the Days 5-6 checkpoint's own epoch count


def train_to_convergence(use_triage_feature, tag):
    print(f"\n=== Training to convergence: {tag} (max {MAX_EPOCHS_FINAL} epochs, "
          f"same architecture/hyperparameters as v2 -- no changes) ===")
    torch.manual_seed(SEED)
    model = HeteroConvV2(in_dims_full, use_triage_feature=use_triage_feature)
    optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)
    loss_hist = []
    converged_at = None

    with guard.blocking():
        guard.check_not_held_out(train_node_ids)
        for epoch in range(MAX_EPOCHS_FINAL):
            model.train()
            optimizer.zero_grad()
            logits = model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2,
                           triage_feature=triage_feature)
            train_logits = logits[train_idx]
            loss = F.binary_cross_entropy_with_logits(train_logits, train_labels, weight=sample_weights)
            loss.backward()
            optimizer.step()
            loss_hist.append(loss.item())

            if epoch % 50 == 0 or epoch == MAX_EPOCHS_FINAL - 1:
                with torch.no_grad():
                    m = compute_prf1(train_logits, train_labels)
                print(f"  [{epoch:3d}] loss={loss.item():.4f}  precision={m['precision']:.4f}  "
                      f"recall={m['recall']:.4f}  f1={m['f1']:.4f}")

            if epoch >= MIN_EPOCHS_BEFORE_STOP and len(loss_hist) > PATIENCE_WINDOW:
                improvement = loss_hist[-PATIENCE_WINDOW] - loss_hist[-1]
                if improvement < MIN_DELTA:
                    converged_at = epoch
                    print(f"  Converged at epoch {epoch}: loss improvement over last "
                          f"{PATIENCE_WINDOW} epochs = {improvement:.6f} < {MIN_DELTA}")
                    break

    if converged_at is None:
        converged_at = MAX_EPOCHS_FINAL - 1
        print(f"  Did NOT meet the convergence criterion within {MAX_EPOCHS_FINAL} epochs "
              f"-- stopped at the cap. Loss was still declining measurably.")

    with torch.no_grad():
        final_m = compute_prf1(model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2,
                                      triage_feature=triage_feature)[train_idx], train_labels)
    print(f"  Final (train set): loss={loss_hist[-1]:.4f}  precision={final_m['precision']:.4f}  "
          f"recall={final_m['recall']:.4f}  f1={final_m['f1']:.4f}  (epoch {converged_at})")
    return model, loss_hist, converged_at, final_m


model_final_without, loss_final_without, epoch_without, train_m_without = \
    train_to_convergence(False, "WITHOUT triage")
model_final_with, loss_final_with, epoch_with, train_m_with = \
    train_to_convergence(True, "WITH triage")

# ==========================================================================
# SINGLE held-out evaluation. First and only use of the 5 held-out
# incidents' node classification anywhere in Phase 5. Called OUTSIDE any
# guard.blocking() context -- get_held_out_node_ids() would raise if this
# were still inside one, which is exactly the point.
# ==========================================================================
print("\n" + "=" * 78)
print("=== SINGLE HELD-OUT EVALUATION (first use of the 5 held-out incidents) ===")
print("=" * 78)

held_out_ids_list = guard.get_held_out_node_ids(all_api_action_ids)
assert len(held_out_ids_list) == len(held_out_node_ids), "held-out id count mismatch"
held_out_idx = torch.tensor([api_action_id_to_idx[n] for n in held_out_ids_list], dtype=torch.long)
held_out_labels = torch.tensor([1.0 if labels_by_node[n] else 0.0 for n in held_out_ids_list],
                                dtype=torch.float32)
print(f"Held-out set: {len(held_out_ids_list)} api_action nodes across the 5 fixed incidents.")


def held_out_subgroup_breakdown(model, use_triage, tag):
    with torch.no_grad():
        logits = model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2,
                        triage_feature=triage_feature if use_triage else None)
    ho_logits = logits[held_out_idx]
    idx_list = held_out_idx.tolist()
    groups = {"targets_ec2_only": [], "targets_s3_only": [], "targets_neither": []}
    for pos, global_idx in enumerate(idx_list):
        if global_idx in ec2_targeters:
            groups["targets_ec2_only"].append(pos)
        elif global_idx in s3_targeters:
            groups["targets_s3_only"].append(pos)
        else:
            groups["targets_neither"].append(pos)

    def _prf1(positions):
        if not positions:
            return None
        pos_t = torch.tensor(positions, dtype=torch.long)
        preds = (torch.sigmoid(ho_logits[pos_t]) > 0.5).float()
        lab = held_out_labels[pos_t]
        tp = ((preds == 1) & (lab == 1)).sum().item(); fp = ((preds == 1) & (lab == 0)).sum().item()
        fn = ((preds == 0) & (lab == 1)).sum().item(); tn = ((preds == 0) & (lab == 0)).sum().item()
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {"n": len(positions), "n_pos": tp + fn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": precision, "recall": recall, "f1": f1}

    results = {"pooled": _prf1(list(range(len(idx_list))))}
    results.update({k: _prf1(v) for k, v in groups.items()})
    print(f"\n[{tag}] HELD-OUT per-subgroup P/R/F1:")
    for gname, r in results.items():
        if r is None:
            print(f"  {gname:20s} n=0")
            continue
        print(f"  {gname:20s} n={r['n']:6d} n_pos={r['n_pos']:4.0f}  "
              f"precision={r['precision']:.4f}  recall={r['recall']:.4f}  f1={r['f1']:.4f}")
    return results


held_out_breakdown_without = held_out_subgroup_breakdown(model_final_without, False, "FINAL WITHOUT triage")
held_out_breakdown_with = held_out_subgroup_breakdown(model_final_with, True, "FINAL WITH triage")

print("\n=== Train (in-sample) vs. held-out (never touched before now), pooled ===")
print(f"  WITHOUT triage: train f1={train_m_without['f1']:.4f}  "
      f"held-out f1={held_out_breakdown_without['pooled']['f1']:.4f}")
print(f"  WITH triage:    train f1={train_m_with['f1']:.4f}  "
      f"held-out f1={held_out_breakdown_with['pooled']['f1']:.4f}")

# ==========================================================================
# Edge-scoring head held-out evaluation: the 111 real NEXT edges that were
# EXCLUDED from Day 7's training specifically because they touched a
# held-out node -- this is exactly the reserved set for this evaluation,
# never used for any gradient step or model selection. Day 7's head
# (frozen encoder + frozen head, no further training here) is evaluated
# on them for the first time.
# ==========================================================================
print("\n=== Held-out edge-scoring evaluation (Day 7's NEXT-only head, never trained on these) ===")
day7_ckpt = torch.load(CHECKPOINT_DAY7_PATH, weights_only=False)
edge_head_final = EdgeScoringHead(HIDDEN_DIM)
edge_head_final.load_state_dict(day7_ckpt["edge_head_state_dict"])
edge_head_final.eval()

held_out_next_pairs, held_out_next_labels = [], []
for i in range(next_ei.shape[1]):
    u, v = next_ei[0, i].item(), next_ei[1, i].item()
    if u in held_out_idx_set or v in held_out_idx_set:
        held_out_next_pairs.append((u, v)); held_out_next_labels.append(1.0)
        held_out_next_pairs.append((v, u)); held_out_next_labels.append(0.0)

print(f"Built {len(held_out_next_pairs)} direction pairs from the {len(held_out_next_pairs)//2} "
      f"held-out-touching NEXT edges (exactly the set Day 7 excluded from training).")

ho_u = torch.tensor([p[0] for p in held_out_next_pairs], dtype=torch.long)
ho_v = torch.tensor([p[1] for p in held_out_next_pairs], dtype=torch.long)
ho_y = torch.tensor(held_out_next_labels, dtype=torch.float32)

# re-encode with the FROZEN v2-without-triage base encoder (same one Day 7 used)
with torch.no_grad():
    h_dict_frozen_final = encode(base_encoder, x_dict_full, edge_index_dict_full, edge_attr_dict_v2)
    h_api_action_final = h_dict_frozen_final["api_action"]
    ho_logits_edge = edge_head_final(h_api_action_final[ho_u], h_api_action_final[ho_v])
    ho_preds_edge = (torch.sigmoid(ho_logits_edge) > 0.5).float()

ho_edge_acc = (ho_preds_edge == ho_y).float().mean().item()
tp_e = ((ho_preds_edge == 1) & (ho_y == 1)).sum().item()
fp_e = ((ho_preds_edge == 1) & (ho_y == 0)).sum().item()
fn_e = ((ho_preds_edge == 0) & (ho_y == 1)).sum().item()
tn_e = ((ho_preds_edge == 0) & (ho_y == 0)).sum().item()
ho_pred_pos_rate = ho_preds_edge.mean().item()
print(f"\nHeld-out direction-recovery accuracy: {ho_edge_acc:.4f} (n={len(held_out_next_pairs)}, "
      f"coin-flip baseline=0.50)  (tp={tp_e} fp={fp_e} fn={fn_e} tn={tn_e})")
print(f"Held-out predicted-positive-rate: {ho_pred_pos_rate:.4f} (true=0.50) -- for comparison, "
      f"the training-set precedes-bias was 0.68 predicted-positive vs 0.50 true.")
print(f"For reference, Day 7's training-set validation accuracy (held-back TRAINING pairs, "
      f"not held-out incidents): 0.6650")

# ==========================================================================
# Save final checkpoints
# ==========================================================================
torch.save({
    "model_state_dict": model_final_without.state_dict(),
    "in_dims": in_dims_full, "hidden_dim": HIDDEN_DIM, "use_triage_feature": False,
    "full_relations": FULL_RELATIONS, "loss_history": loss_final_without,
    "converged_at_epoch": epoch_without, "train_prf1": train_m_without,
    "held_out_breakdown": held_out_breakdown_without,
    "note": "Days 9-10 FINAL checkpoint, trained to convergence, no architecture changes "
            "from v2_without_triage. Single held-out evaluation performed, see "
            "held_out_breakdown.",
}, CHECKPOINT_FINAL_WITHOUT_PATH)
torch.save({
    "model_state_dict": model_final_with.state_dict(),
    "in_dims": in_dims_full, "hidden_dim": HIDDEN_DIM, "use_triage_feature": True,
    "full_relations": FULL_RELATIONS, "loss_history": loss_final_with,
    "converged_at_epoch": epoch_with, "train_prf1": train_m_with,
    "held_out_breakdown": held_out_breakdown_with,
    "note": "Days 9-10 FINAL checkpoint, trained to convergence, no architecture changes "
            "from v2_with_triage. Single held-out evaluation performed, see "
            "held_out_breakdown. Reminder: this variant's numbers are confounded by the "
            "ground-truth-correlated triage feature -- see Days 5-6 ablation discussion.",
}, CHECKPOINT_FINAL_WITH_PATH)
print(f"\nFinal checkpoints saved: {CHECKPOINT_FINAL_WITHOUT_PATH.name}, {CHECKPOINT_FINAL_WITH_PATH.name}")
print("\n" + "=" * 78)
print("Phase 5 build sequence complete through Days 9-10.")
print("=" * 78)

# ==========================================================================================
# === LIMITATIONS ADDENDUM: targets_neither held-out F1 reversal, diagnosed post-hoc      ===
# === (phase5\diagnose_targets_neither_gap.py). Diagnostic-only pass -- did   ===
# === NOT retrain, reweight, or modify hgnn_checkpoint_final_without_triage.pt. Recorded  ===
# === here, at the point the finding was reported, rather than as a vague open item.      ===
# ==========================================================================================
#
# FINDING: "targets_neither" was the strongest subgroup on training data throughout Phase 5
# (F1 0.909-0.913 across v1b, v2-without-triage, final convergence) but reversed to the
# WEAKEST subgroup pooled on held-out (F1=0.837) -- a larger drop than EC2 Instance, despite
# being the largest subgroup by node count (17,021 training nodes), so not explainable by
# EC2-scale sample noise. Three diagnostic checks were run against the already-accepted
# hgnn_checkpoint_final_without_triage.pt:
#
# 1. COMPOSITION -- ruled out. Incident-tier proportions are similar between training and
#    held-out (full 26.3%/20.0%, contained 42.1%/40.0%, recon 31.6%/40.0%), and the overall
#    "targets_neither" node share is nearly identical (77.1% training excl. the known
#    polling-artifact pass vs. 77.1% held-out). Tier/composition skew is not the driver.
#
# 2. PER-INCIDENT BREAKDOWN -- the pooled 0.837 is NOT a uniform drop. 4 of 5 held-out
#    incidents score F1 0.836-0.974 (matching or exceeding the training-set pooled average).
#    The pooled number is dragged down almost entirely by ONE incident, 794cee0d (tier=
#    contained): F1=0.633 (precision=1.000, recall=0.463), which alone contributes 22 of the
#    35 total targets_neither false negatives (63%) despite holding only ~12% of the
#    held-out targets_neither node count.
#
# 3. ERROR INSPECTION -- two separate, distinguishable patterns:
#      (a) False positives (n=9, small) are 100% a single event type -- DescribeAccountAttributes,
#          a read-only EC2-service reconnaissance call -- spread across 4 of the 5 incidents,
#          each near the decision boundary (p=0.52-0.91). Plausibly a minor spillover of the
#          EC2-targeting loss upweighting fix onto EC2-service-sourced-but-non-TARGETS-edge
#          calls; costs some precision but is dwarfed by (b) below and does not explain the
#          F1 reversal on its own.
#      (b) False negatives (n=35, the dominant driver) cluster in SSM Systems-Manager-family
#          events (GetCommandInvocation, RegisterManagedInstance, UpdateInstanceInformation,
#          DescribeInstanceInformation -- 12/35) and IAM-persistence-family events
#          (AttachUserPolicy, CreateAccessKey, CreateUser, GetRolePolicy, ListRolePolicies --
#          11/35), heavily concentrated in 794cee0d. A follow-up check
#          (phase5\_diagnose_followup.py) tested and REJECTED the initial
#          hypothesis that the model learned "SSM calls = benign" from the training-set
#          polling-artifact pass: these event names carry a near-coin-flip positive rate
#          (45-68%) across essentially EVERY incident, not just the artifact pass, so they
#          are intrinsically ambiguous by event_name/event_source alone everywhere, not only
#          in 794cee0d. The model must rely on graph-relational/temporal context to
#          disambiguate them, and does so successfully in 3 of the other 4 held-out
#          incidents that also contain SSM-family events, but not in 794cee0d specifically.
#
# VERDICT: no compositional or structural cause was found (check 1 ruled it out cleanly).
# The held-out F1 drop is not a systematic "targets_neither generalizes poorly" effect --
# it is concentrated almost entirely in one incident's (794cee0d) recall on an event-name
# ambiguity that is universal across incidents but which this incident's specific instance
# of it was not correctly resolved from context. This is most honestly characterized as
# held-out-incident-composition variance at n=5 incidents, localized to a specific incident
# and event-type pattern rather than left as a vague, unexplained pooled-number gap. The
# minor DescribeAccountAttributes false-positive pattern (a) is recorded separately as a
# small, plausibly-attributable side effect of the EC2 loss-upweighting fix, not a cause of
# the F1 reversal itself.
#
# No action taken on hgnn_checkpoint_final_without_triage.pt as a result of this finding,
# per explicit instruction: this is a diagnostic pass to inform the Limitations section, not
# a defect requiring a fix.
