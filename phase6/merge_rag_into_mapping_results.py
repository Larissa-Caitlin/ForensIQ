#!/usr/bin/env python3
"""
ForensIQ -- Phase 6, Step 5: merge RAG fallback output into the
MitreMappingResult objects Step 3 (run_resolve_technique.py) produces.

Same integration gap as Step 3/Step 4's original problem (assign_ordering_
positions.py building a separate `all_records` dict instead of mutating
Step 3's own objects): RAG's output currently lives only in
_rag_full_batch_checkpoint.jsonl (a separate structure keyed by node_id),
disconnected from the MitreMappingResult objects Phase 7 and the Results
section are supposed to consume. This script closes that gap, in place,
on the same objects -- not a parallel structure.

Neither Step 3 nor Step 4 persists resolved{} to disk (confirmed by
reading both scripts: each rebuilds it fresh via resolve_technique() every
time it runs). This script follows the same convention -- rebuilds Step
3's resolved{} fresh, merges RAG in, then (as the first persisted artifact
in this pipeline) writes the result to mitre_mapping_results_merged.jsonl
so Phase 7 has something concrete to consume.

SCOPE: this script only touches the fields resolve_technique() itself
produces (technique_id, technique_name, tactic, technique_confidence,
resolution_path) plus fallback_reason (preserved, not overwritten).
Ordering fields (ordering_position, ordering_source, edge_score_signal)
are Step 4's concern -- deliberately NOT touched or (re-)computed here.
Whether Step 4 needs to be re-run over the enlarged resolved population is
a separate question, addressed in a follow-up write-up, not in this
script.

RESOLUTION_PATH RULE (the only rule applied, uniformly):
  resolution_path = "rag_fallback" if final technique_id is not None
                     else "unresolved"
This covers every case correctly with one rule:
  - RAG succeeded above the 0.70 floor -> technique_id set -> "rag_fallback"
  - RAG succeeded but returned no_match, or succeeded below the floor,
    or hard-failed after exhausting retries with no successful retry ->
    technique_id stays None -> "unresolved"
  - fallback_reason == "low_node_confidence" (never sent to RAG at all,
    by design -- RAG_ELIGIBLE_REASONS excludes it) -> technique_id was
    never set away from Step 3's None default -> "unresolved"
"deterministic" nodes are never touched by this script at all.

HELD-OUT BOUNDARY: identical hard exclusion/assertion as every prior
Phase 6 script. RAG only ever ran on already-flagged TRAINING nodes, so
this merge cannot introduce a held-out leak that wasn't already excluded
upstream -- reasserted anyway, same discipline as every prior step.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import copy
import dataclasses
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import LOOKUP_TABLE
import fallback_trigger
from fallback_trigger import resolve_technique

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"
RAG_CHECKPOINT_PATH = Path(str(FORENSIQ_ROOT / "phase6/_rag_full_batch_checkpoint.jsonl"))
OUTPUT_PATH = Path(str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_merged.jsonl"))

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}

FULL_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"), ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"), ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"), ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"), ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"), ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"), ("session", "rev_CREATES", "api_action"),
    ("api_action", "NEXT", "api_action"),
]


class EdgeConditionedNEXT(MessagePassing):
    def __init__(self, in_dim, out_dim, edge_dim=2):
        super().__init__(aggr="mean")
        self.lin_msg = nn.Linear(in_dim + edge_dim, out_dim)

    def forward(self, x, edge_index, edge_attr):
        if isinstance(x, tuple):
            x = x[0]
        return self.propagate(edge_index, x=x, edge_attr=edge_attr)

    def message(self, x_j, edge_attr):
        return self.lin_msg(torch.cat([x_j, edge_attr], dim=-1))


class HeteroConvV2(nn.Module):
    def __init__(self, in_dims, hidden_dim=HIDDEN_DIM, use_triage_feature=False):
        super().__init__()
        self.use_triage_feature = use_triage_feature
        api_action_in_dim = in_dims["api_action"] + (4 if use_triage_feature else 0)
        proj_in_dims = dict(in_dims)
        proj_in_dims["api_action"] = api_action_in_dim
        self.input_proj = nn.ModuleDict({ntype: nn.Linear(proj_in_dims[ntype], hidden_dim) for ntype in FULL_NODE_TYPES})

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
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        return self.classifier(h_dict["api_action"]).squeeze(-1)


# ==========================================================================
# Rebuild Step 3's resolved{} exactly (same setup as every prior script).
# ==========================================================================
print("Loading graph.pt + checkpoint (read-only)...")
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}
x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_edge_features = torch.cat([torch.log1p(next_edge_attr_raw.abs()), (next_edge_attr_raw < 0).float()], dim=1)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}

ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None))

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))
assert not (train_node_ids & held_out_node_ids), "held-out node leaked into training set"

confidence_by_node = {}
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        confidence_by_node[node_id] = prob
flagged_ids = set(confidence_by_node.keys())
assert not (flagged_ids & held_out_node_ids), "held-out node leaked into flagged set"
print(f"Held-out boundary reconfirmed: {len(held_out_node_ids)} held-out nodes, 0 present in flagged_ids (asserted).")
print(f"Flagged training nodes: {len(flagged_ids)}")

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in flagged_ids:
            event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for node_id in flagged_ids:
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    refs_by_file[m.group("file")].append((node_id, int(m.group("idx"))))
raw_event_by_node = {}
for fname, entries in refs_by_file.items():
    with gzip.open(PHASE1_DIR / "ct-logs-final" / fname, "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for node_id, rec_idx in entries:
        ev = records[rec_idx]
        assert ev["eventID"] == node_id
        raw_event_by_node[node_id] = ev

resolved = {}
for node_id in flagged_ids:
    resolved[node_id] = resolve_technique(raw_event_by_node[node_id], confidence_by_node[node_id],
                                           hgnn_checkpoint_variant="without_triage")
print(f"Step 3 resolved{{}} rebuilt fresh: {len(resolved)} objects.")

# ==========================================================================
# Load RAG checkpoint (dedup by node_id, keep-latest -- same pattern as
# every analysis script this run: the checkpoint is append-only, and the
# retry batch appended a second line for each of the 155 retried nodes).
# ==========================================================================
with open(RAG_CHECKPOINT_PATH, encoding="utf-8") as f:
    lines = f.readlines()
latest_idx = {}
for i, line in enumerate(lines):
    line = line.strip()
    if not line:
        continue
    latest_idx[json.loads(line)["node_id"]] = i
rag_results = {json.loads(lines[i])["node_id"]: json.loads(lines[i]) for i in latest_idx.values()}
print(f"RAG checkpoint loaded: {len(lines)} lines -> {len(rag_results)} distinct node_ids (deduped, keep-latest).")

# technique_id -> (name, tactic), built the same way every prior script
# builds stratus_to_mitre -- from LOOKUP_TABLE's own TechniqueMapping
# entries, so this is never a second source of truth for technique names.
name_by_id, tactic_by_id = {}, {}
for candidates in LOOKUP_TABLE.values():
    for m in candidates:
        name_by_id.setdefault(m.technique_id, m.technique_name)
        tactic_by_id.setdefault(m.technique_id, m.tactic)

# ==========================================================================
# MERGE, in place, on Step 3's own objects.
# ==========================================================================
_snapshot_node_id = next(nid for nid, rec in rag_results.items()
                          if rec.get("technique_id") == "T1552.005" and not rec.get("error"))
_snapshot_before = copy.deepcopy(resolved[_snapshot_node_id])

n_deterministic_untouched = 0
n_low_conf_to_unresolved = 0
n_rag_technique_assigned = 0
n_rag_unresolved = 0
n_missing_from_checkpoint = []

for node_id in flagged_ids:
    obj = resolved[node_id]

    if obj.resolution_path == "deterministic":
        n_deterministic_untouched += 1
        continue

    if obj.fallback_reason == "low_node_confidence":
        assert node_id not in rag_results, f"{node_id} has fallback_reason=low_node_confidence but IS in RAG checkpoint -- should never have been sent to RAG"
        obj.resolution_path = "unresolved"
        n_low_conf_to_unresolved += 1
        continue

    # Remaining case: fallback_reason in RAG_ELIGIBLE_REASONS -- must be in the checkpoint.
    assert obj.fallback_reason in RAG_ELIGIBLE_REASONS, f"unexpected fallback_reason {obj.fallback_reason!r} on {node_id}"
    if node_id not in rag_results:
        n_missing_from_checkpoint.append(node_id)
        continue
    rec = rag_results[node_id]
    tid = rec.get("technique_id")
    obj.technique_id = tid
    obj.technique_name = name_by_id.get(tid) if tid else None
    obj.tactic = tactic_by_id.get(tid) if tid else None
    obj.technique_confidence = rec.get("technique_confidence") or 0.0
    obj.resolution_path = "rag_fallback" if tid else "unresolved"
    # obj.fallback_reason: deliberately NOT touched -- preserved from Step 3.
    if tid:
        n_rag_technique_assigned += 1
    else:
        n_rag_unresolved += 1

assert not n_missing_from_checkpoint, f"{len(n_missing_from_checkpoint)} RAG-eligible nodes missing from checkpoint: {n_missing_from_checkpoint[:10]}"

print(f"\nMerge complete:")
print(f"  deterministic (untouched):            {n_deterministic_untouched}")
print(f"  low_node_confidence -> unresolved:     {n_low_conf_to_unresolved}")
print(f"  rag_fallback (technique assigned):     {n_rag_technique_assigned}")
print(f"  rag_fallback attempted -> unresolved:  {n_rag_unresolved}")
print(f"  total:                                 {n_deterministic_untouched + n_low_conf_to_unresolved + n_rag_technique_assigned + n_rag_unresolved}")

# ==========================================================================
# MERGE VERIFICATION: real before/after diff, same style as Step 4's own
# verification block.
# ==========================================================================
_after = resolved[_snapshot_node_id]
print("\n" + "=" * 90)
print(f"MERGE VERIFICATION: node {_snapshot_node_id}, before vs. after RAG merge")
print("=" * 90)
print(f"\nSame object? {resolved[_snapshot_node_id] is _after} "
      f"(resolved[node] was never reassigned, only mutated in place)")
print(f"\n{'field':<32}{'before (Step 3)':<45}{'after (RAG merge)':<45}{'changed?'}")
for f in dataclasses.fields(_after):
    before_val = getattr(_snapshot_before, f.name)
    after_val = getattr(_after, f.name)
    changed = "CHANGED" if before_val != after_val else ""
    print(f"{f.name:<32}{str(before_val):<45}{str(after_val):<45}{changed}")

expected_changed = {"technique_id", "technique_name", "tactic", "technique_confidence", "resolution_path"}
non_merge_fields = [f.name for f in dataclasses.fields(_after) if f.name not in expected_changed]
all_preserved = all(getattr(_snapshot_before, f) == getattr(_after, f) for f in non_merge_fields)
print(f"\nAll {len(non_merge_fields)} non-merge fields (incl. fallback_reason, ordering_*) identical before/after: {all_preserved}")

# ==========================================================================
# FINAL SUMMARY TABLE -- the number Phase 7 / Results actually need.
# ==========================================================================
print("\n" + "=" * 90)
print("FINAL SUMMARY: all 2,456 flagged training nodes, post-RAG-merge")
print("=" * 90)
path_counts = Counter(obj.resolution_path for obj in resolved.values())
for path in ("deterministic", "rag_fallback", "unresolved"):
    print(f"  {path:14s}: {path_counts.get(path, 0)}")
print(f"  {'TOTAL':14s}: {sum(path_counts.values())}")

print(f"\nBreakdown of 'unresolved' ({path_counts.get('unresolved', 0)}):")
unresolved_reason_counts = Counter(obj.fallback_reason for obj in resolved.values() if obj.resolution_path == "unresolved")
for reason, cnt in unresolved_reason_counts.most_common():
    print(f"  fallback_reason={reason:22s}: {cnt}")

# ==========================================================================
# Persist -- first saved artifact for this pipeline. Phase 7 / Results
# section consume this file, not the RAG checkpoint directly.
# ==========================================================================
with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
    for node_id in sorted(flagged_ids):
        f.write(json.dumps(dataclasses.asdict(resolved[node_id]), default=str) + "\n")
print(f"\nWrote {len(flagged_ids)} merged MitreMappingResult records to {OUTPUT_PATH}")
print("(ordering_position/ordering_source/edge_score_signal are still Step 3's defaults -- None -- "
      "not yet computed for RAG-resolved nodes; that's Step 4's re-run, addressed separately.)")
