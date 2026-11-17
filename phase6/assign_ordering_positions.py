#!/usr/bin/env python3
"""
ForensIQ — Phase 6, Step 4: timestamp-primary ordering, per locked design.

Assigns ordering_position to every RESOLVED node (technique_id is not
None -- currently only resolution_path=="deterministic", since RAG
fallback is unimplemented; written generically so RAG-resolved nodes slot
in unchanged once that lands) within its INCIDENT (pass_id).

GROUPING CHOICE (stated explicitly, not assumed): grouping is by incident
(pass_id), not by session. Real ISSUED_IN-backed sessions cover only
1,128 NEXT-edge-connected api_action nodes out of 32,812 total (~95% of
actions authenticate via static IAM keys and have no session at all, per
normalize.py's module docstring) -- restricting the timeline to sessions
would leave nearly all resolved nodes ungrouped. An incident-level
timeline is also what Phase 6 is actually FOR (a reconstructed causal
attack timeline per incident, feeding Phase 7), matching what Day 7/Days
9-10's edge-scoring head was built and validated for.

PRIMARY ORDERING: sort by event_time_utc (string comparison; CloudTrail
eventTime in this dataset has second granularity only -- no sub-second
field exists on any raw record, confirmed by inspection, so "same
timestamp" ties are exactly "same second"). This IS the same chronology
NEXT edges are built from (see normalize.py's module docstring / Phase 2's
METHODOLOGY ASSUMPTION) -- reused, not reimplemented.

An earlier attempt at reusing Phase 2/3's ordering machinery for
finer-than-second disambiguation (a composable per-event sort key
mirroring load_records_in_order()'s file-delivery tiebreak) was WRONG and
caught by an explicit equivalence check before use (see
normalize.build_global_ordering_index()'s docstring and
_verify_ordering_key_equivalence.py for the full account): that tiebreak
is a stateful k-way merge, not decomposable into an independent per-event
key. It doesn't matter for Step 4 regardless -- per the locked design,
same-second ties are NOT resolved via delivery order here at all; they go
to the edge-scoring head instead. build_global_ordering_index() is kept
available as a last-resort DETERMINISTIC tertiary tiebreak only for the
residual case where the edge-scoring head itself produces an exact
tie (see resolve_tie_group below), so no ordering_position is ever
decided by arbitrary dict/list iteration order.

TIE-BREAKING: hgnn_checkpoint_day7_edge_scoring.pt, invoked ONLY within a
same-second tie group, never to override an unambiguous timestamp
ordering. Uses the SAME frozen base encoder Day 7 was trained against --
hgnn_checkpoint_v2_without_triage.pt, NOT hgnn_checkpoint_final_without_
triage.pt -- since the edge head's weights were calibrated against v2's
embedding space specifically; using the further-trained final checkpoint
would silently feed it an incompatible embedding distribution.

GROUND TRUTH BOUNDARY NOTE: pass_id (for incident grouping only) is read
from ground_truth.jsonl under GroundTruthGuard, same guarded pattern as
Steps 2/3. This is a STRUCTURAL join (which incident's timeline does this
already-resolved node belong to), not a label use -- whether a node is
attack-relevant was already decided upstream (HGNN + table + gates,
Steps 1-3) before this script ever runs. Same reasoning Phase 5 used to
justify computing the triage feature on held-out-window nodes: grouping
membership is not gradient signal, not a selection criterion, not the
attack-relevance decision itself.

HELD-OUT BOUNDARY: identical hard exclusion as every prior Phase 6 script,
asserted rather than only filtered.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase2"))
from normalize import build_global_ordering_index

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
import fallback_trigger
from fallback_trigger import resolve_technique

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"
CHECKPOINT_V2_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_v2_without_triage.pt"
CHECKPOINT_DAY7_PATH = PHASE5_DIR / "hgnn_checkpoint_day7_edge_scoring.pt"

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5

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


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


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
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        return self.classifier(h_dict["api_action"]).squeeze(-1)


def encode(model, x_dict, edge_index_dict, edge_attr_dict):
    """Post-conv2 hidden embeddings, matching train_hgnn.py's encode() exactly."""
    h_dict = {ntype: model.input_proj[ntype](x) for ntype, x in x_dict.items()}
    h_dict = model.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
    h_dict = {k: F.relu(v) for k, v in h_dict.items()}
    h_dict = model.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
    h_dict = {k: F.relu(v) for k, v in h_dict.items()}
    return h_dict


class EdgeScoringHead(nn.Module):
    """Copied verbatim from train_hgnn.py so the saved state_dict loads cleanly."""

    def __init__(self, hidden_dim=HIDDEN_DIM):
        super().__init__()
        self.mlp = nn.Sequential(
            nn.Linear(hidden_dim * 2, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, 1),
        )

    def forward(self, h_u, h_v):
        return self.mlp(torch.cat([h_u, h_v], dim=-1)).squeeze(-1)


# ==========================================================================
# Reproduce Step 1/3's flagged training-node set + confidences + raw events.
# ==========================================================================
print("Loading graph.pt + node-classification checkpoint (read-only)...")
data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}

x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_edge_features = torch.cat(
    [torch.log1p(next_edge_attr_raw.abs()), (next_edge_attr_raw < 0).float()], dim=1
)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}

node_ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
assert node_ckpt["use_triage_feature"] is False
node_model = HeteroConvV2(node_ckpt["in_dims"], hidden_dim=node_ckpt["hidden_dim"], use_triage_feature=False)
node_model.load_state_dict(node_ckpt["model_state_dict"])
node_model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(
        node_model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None)
    )

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))

confidence_by_node = {}
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        confidence_by_node[node_id] = prob
flagged_ids = set(confidence_by_node.keys())
assert not (flagged_ids & held_out_node_ids), "held-out node leaked into flagged set"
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

# ==========================================================================
# Resolve every flagged node via resolve_technique() at the current
# threshold (0.70, unmodified fallback_trigger.py). Keep only RESOLVED
# nodes (technique_id is not None) -- currently always resolution_path==
# "deterministic" since RAG fallback is unimplemented.
# ==========================================================================
print(f"\nRunning resolve_technique() (threshold={fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD})...")
resolved = {}  # node_id -> MitreMappingResult, technique_id is not None
for node_id in flagged_ids:
    r = resolve_technique(raw_event_by_node[node_id], confidence_by_node[node_id],
                           hgnn_checkpoint_variant="without_triage")
    if r.technique_id is not None:
        resolved[node_id] = r
print(f"Resolved nodes to order: {len(resolved)} "
      f"(all resolution_path=='deterministic': "
      f"{all(r.resolution_path == 'deterministic' for r in resolved.values())})")

# ==========================================================================
# Incident grouping: pass_id per resolved node, via ground_truth.jsonl
# (guarded). See module docstring for why this is a structural join, not
# a label use. Held-out pass_ids excluded and asserted.
# ==========================================================================
pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in resolved and r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]

assert not (set(pass_id_by_event.values()) & held_out_pass_ids), \
    "held-out pass_id leaked into Step 4 incident grouping"

by_incident = defaultdict(list)
for node_id, pid in pass_id_by_event.items():
    by_incident[pid].append(node_id)
n_no_incident = len(resolved) - len(pass_id_by_event)
print(f"Resolved nodes with an incident (pass_id): {len(pass_id_by_event)} across {len(by_incident)} incidents  "
      f"|  resolved nodes with NO pass_id (background, not part of any incident -- excluded from ordering, "
      f"there is no timeline for them to belong to): {n_no_incident}")

# ==========================================================================
# Frozen encoder (v2-without-triage, matching what Day 7's head was
# trained against -- NOT the final convergence checkpoint) + frozen Day 7
# edge-scoring head.
# ==========================================================================
print("\nLoading frozen base encoder (hgnn_checkpoint_v2_without_triage.pt) + "
      "Day 7 edge-scoring head (read-only)...")
v2_ckpt = torch.load(CHECKPOINT_V2_WITHOUT_PATH, weights_only=False)
base_encoder = HeteroConvV2(v2_ckpt["in_dims"], v2_ckpt["hidden_dim"], use_triage_feature=False)
base_encoder.load_state_dict(v2_ckpt["model_state_dict"])
base_encoder.eval()
for p in base_encoder.parameters():
    p.requires_grad = False

day7_ckpt = torch.load(CHECKPOINT_DAY7_PATH, weights_only=False)
edge_head = EdgeScoringHead(HIDDEN_DIM)
edge_head.load_state_dict(day7_ckpt["edge_head_state_dict"])
edge_head.eval()

with torch.no_grad():
    h_dict_frozen = encode(base_encoder, x_dict_full, edge_index_dict_full, edge_attr_dict_v2)
h_api_action = h_dict_frozen["api_action"]


def pairwise_precedes_prob(node_a, node_b):
    """P(node_a precedes node_b), the real, single Day 7 head output for
    this exact pair -- never synthesized."""
    idx_a = api_action_id_to_idx[node_a]
    idx_b = api_action_id_to_idx[node_b]
    with torch.no_grad():
        logit = edge_head(h_api_action[idx_a].unsqueeze(0), h_api_action[idx_b].unsqueeze(0))
        return torch.sigmoid(logit).item()


# ==========================================================================
# Last-resort deterministic tiebreak: only reached if the edge-scoring
# head itself produces an exact tie within a tie group (pairwise score
# exactly 0.5 both ways -- vanishingly unlikely with a real trained head,
# but handled explicitly rather than left to arbitrary dict/list order).
# ==========================================================================
print("Building global CloudTrail ordering index (last-resort tertiary tiebreak only)...")
global_order_index = build_global_ordering_index(PHASE1_DIR / "ct-logs-final")


def mean_precedes_signal(node_ids):
    """For each node in a same-second tie group, the MEAN of
    pairwise_precedes_prob(node, other) over every other node in the
    group -- a real, head-derived quantity, computed and retained for
    EVERY same-second tie group regardless of how position is ultimately
    decided (see REVISION below). At group size 2 this reduces to the
    single real pairwise score for that pair. Purely informational as of
    the Step 4 revision: this value is stored on every affected record as
    a supplementary, non-deciding field (kept for the journal extension's
    TARGETS/ordering discussion), never used to set ordering_position.
    """
    scores = {}
    for a in node_ids:
        others = [b for b in node_ids if b != a]
        pairwise = [pairwise_precedes_prob(a, b) for b in others]
        scores[a] = sum(pairwise) / len(pairwise)
    return scores


# ==========================================================================
# REVISION (post-review): the edge-scoring head is disqualified from
# DECIDING position on cross-event-type same-second ties -- the first
# Step 4 run showed it ranking ListObjectVersions (recon) AFTER the
# DeleteObject burst it should logically precede, consistent with the
# head's own documented precedes-bias. Its raw pairwise output is still
# computed and retained as a supplementary field (mean_precedes_signal
# above), never discarded, just never decisive.
#
# Same-second ties are now split into two cases:
#   1. SAME eventName across the whole tie group (bulk-identical-action
#      bursts, e.g. 20x DeleteObject in one second): no real sub-second
#      order is claimed to exist. Collapsed into ONE ordering step --
#      every member shares the same ordering_position.
#      ordering_source = "burst_unordered".
#   2. Cross-event-type ties (different eventNames sharing a second, e.g.
#      ListObjectVersions vs. DeleteObject): ordered via
#      build_global_ordering_index() -- the REAL CloudTrail delivery-order
#      sequence Phase 2/3 already established (previously kept only as a
#      last-resort tertiary tiebreak) -- now promoted to the actual
#      tiebreaker for this case. Same-eventName clusters WITHIN a mixed
#      tie group are still collapsed into their own single burst step
#      (case 1) and that step is positioned relative to the other
#      clusters via delivery order; singleton clusters get
#      ordering_source = "delivery_order_tiebreak".
#
# SECOND REVISION (post-review): the check above showed even REAL delivery
# order gets ListObjectVersions-vs-DeleteObject backwards in 3 of 4
# affected incidents -- CloudTrail's S3 data-event delivery latency isn't
# reliable at same-second granularity for this specific adjacency either.
# Added a narrow, technique-scoped override, ranked ABOVE delivery order
# for exactly this one adjacency -- see apply_technique_documented_
# precedence() below. ordering_source = "technique_documented_precedence"
# marks nodes whose position this override actually changed, so it's
# traceable that a hardcoded public fact (not a statistical tiebreak)
# decided them. Not applied when delivery order already got it right
# (e.g. incident 900a3c88) -- that case keeps ordering_source=
# "delivery_order_tiebreak", unchanged.
# ==========================================================================

LOV_EVENT_NAME = "ListObjectVersions"
DELETE_EVENT_NAMES = {"DeleteObject", "DeleteObjects"}
S3_RANSOMWARE_TECHNIQUE_ID = "T1485"


def apply_technique_documented_precedence(clusters):
    """Forces the ListObjectVersions cluster to precede any DeleteObject/
    DeleteObjects cluster WITHIN THIS SAME-SECOND TIE GROUP ONLY, when
    every member of both clusters is already resolved (Step 3) to
    technique_id == "T1485" (aws.impact.s3-ransomware-individual-deletion).

    Source (hardcoded technique-behavior fact, NOT derived from what our
    training incidents showed -- the investigation surfaced the problem,
    this fix's justification stands on the public source alone):
    https://stratus-red-team.cloud/attack-techniques/AWS/aws.impact.s3-ransomware-individual-deletion/
    -- "List all available objects and their versions in the bucket"
    (a single upfront ListObjectVersions call), then "Delete all objects
    in the bucket one by one, using DeleteObject" -- no interleaving.
    Same citation standard as mitre_lookup_table.py's base entries.

    Scope, strictly: resolves ONLY the ListObjectVersions-vs-DeleteObject/
    DeleteObjects adjacency. Does not impose any order within a
    DeleteObject burst (stays burst_unordered). Does not touch any other
    cluster's relative position in this group. Does not apply to any
    other technique or event-name pair -- no generalized "recon before
    destruction" rule.

    Returns (clusters, overridden_node_ids). overridden_node_ids is empty
    unless this override actually changed the order (i.e. delivery order
    already had ListObjectVersions first -> no-op, no relabeling).
    """
    by_name = dict(clusters)
    delete_names_present = set(by_name) & DELETE_EVENT_NAMES
    if LOV_EVENT_NAME not in by_name or not delete_names_present:
        return clusters, set()

    lov_members = by_name[LOV_EVENT_NAME]
    delete_members = [n for dn in delete_names_present for n in by_name[dn]]
    relevant = lov_members + delete_members
    if not all(resolved[n].technique_id == S3_RANSOMWARE_TECHNIQUE_ID for n in relevant):
        return clusters, set()

    cluster_pos = {name: i for i, (name, _members) in enumerate(clusters)}
    if all(cluster_pos[LOV_EVENT_NAME] < cluster_pos[dn] for dn in delete_names_present):
        return clusters, set()  # already correct -- do not disturb, do not relabel

    remaining = [c for c in clusters if c[0] != LOV_EVENT_NAME]
    earliest_delete_idx = min(i for i, (name, _members) in enumerate(remaining)
                               if name in delete_names_present)
    remaining.insert(earliest_delete_idx, (LOV_EVENT_NAME, lov_members))
    return remaining, set(lov_members)


def assign_tie_group(group, pid, position, burst_log):
    """Assigns positions for one same-event_time_utc group (size >= 2).
    Returns the next free position. Mutates the MitreMappingResult objects
    in `resolved` DIRECTLY (ordering_position, ordering_source,
    edge_score_signal) -- these are the same Step 3 objects, not a
    parallel structure. pid/event_time_utc/event_name are NOT
    MitreMappingResult fields (they're structural/reporting context, not
    part of the Step 3 schema) and are looked up separately wherever
    needed for reporting, never written onto the record."""
    by_event_name = defaultdict(list)
    for n in group:
        by_event_name[raw_event_by_node[n]["eventName"]].append(n)

    signal = mean_precedes_signal(group)  # supplementary only, computed once for the whole group

    # order the distinct-eventName clusters relative to each other by real
    # CloudTrail delivery order (min global_order_index within each cluster)
    clusters = sorted(
        by_event_name.items(),
        key=lambda kv: min(global_order_index[event_meta[n]["raw_event_ref"]] for n in kv[1]),
    )
    clusters, overridden_nodes = apply_technique_documented_precedence(clusters)

    for event_name, members in clusters:
        if len(members) >= 2:
            # same-eventName burst: collapse to a single shared position
            for node_id in members:
                mmr = resolved[node_id]
                mmr.ordering_position = position
                mmr.ordering_source = "burst_unordered"
                mmr.edge_score_signal = signal[node_id]
            burst_log.append((pid, event_meta[members[0]]["event_time_utc"], event_name, len(members)))
            position += 1
        else:
            node_id = members[0]
            source = "technique_documented_precedence" if node_id in overridden_nodes else "delivery_order_tiebreak"
            mmr = resolved[node_id]
            mmr.ordering_position = position
            mmr.ordering_source = source
            mmr.edge_score_signal = signal[node_id]
            position += 1
    return position


# ==========================================================================
# MERGE VERIFICATION SNAPSHOT: capture one real node's MitreMappingResult
# BEFORE the ordering loop touches it, so the before/after diff below is
# real, not asserted. Taken here (Step 3's objects, untouched) rather than
# from a copy made after the fact.
# ==========================================================================
import copy
_snapshot_node_id = next(iter(pass_id_by_event))  # a node that WILL be ordered below
_snapshot_before = copy.deepcopy(resolved[_snapshot_node_id])

# ==========================================================================
# Main ordering assignment, per incident. Mutates the MitreMappingResult
# objects in `resolved` IN PLACE -- these are the exact Step 3 objects.
# No separate output structure; resolved IS the merged, coherent record.
# ==========================================================================
print("\n" + "=" * 90)
print("ORDERING ASSIGNMENT (writes ordering_position/ordering_source/edge_score_signal "
      "directly onto Step 3's MitreMappingResult objects)")
print("=" * 90)

burst_log = []  # (pass_id, event_time_utc, event_name, burst_size) -- reporting only
mixed_tie_examples = []

for pid, node_ids in by_incident.items():
    node_ids_sorted = sorted(node_ids, key=lambda n: event_meta[n]["event_time_utc"])

    groups = []
    cur_group = [node_ids_sorted[0]]
    for n in node_ids_sorted[1:]:
        if event_meta[n]["event_time_utc"] == event_meta[cur_group[-1]]["event_time_utc"]:
            cur_group.append(n)
        else:
            groups.append(cur_group)
            cur_group = [n]
    groups.append(cur_group)

    position = 0
    for group in groups:
        if len(group) == 1:
            node_id = group[0]
            mmr = resolved[node_id]
            mmr.ordering_position = position
            mmr.ordering_source = "timestamp"
            mmr.edge_score_signal = None
            position += 1
        else:
            n_distinct_names = len({raw_event_by_node[n]["eventName"] for n in group})
            if n_distinct_names > 1 and len(mixed_tie_examples) < 10:
                mixed_tie_examples.append((pid, group))
            position = assign_tie_group(group, pid, position, burst_log)

# ordered node_ids = exactly those with an incident (pass_id_by_event's keys)
ordered_node_ids = list(pass_id_by_event.keys())

# ==========================================================================
# Report
# ==========================================================================
n_total = len(ordered_node_ids)
source_counts = Counter(resolved[n].ordering_source for n in ordered_node_ids)
print(f"\nTotal ordered nodes: {n_total} across {len(by_incident)} incidents")
for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
    c = source_counts.get(source, 0)
    print(f"  ordering_source='{source}':".ljust(52) + f"{c} ({100*c/n_total:.1f}%)")
assert sum(source_counts.values()) == n_total
assert all(resolved[n].ordering_source in
           ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence")
           for n in ordered_node_ids), "some record has an ambiguous/unset ordering_source"
assert all(resolved[n].ordering_position is not None for n in ordered_node_ids), \
    "some ordered node has no ordering_position"

print(f"\n--- Burst log: {len(burst_log)} bursts collapsed (pass_id, event_time_utc, eventName, size) ---")
for pid, et, ename, size in sorted(burst_log, key=lambda t: -t[3])[:20]:
    print(f"  {pid[:8]}  {et}  {ename:25s}  burst_size={size}")
if len(burst_log) > 20:
    print(f"  ... and {len(burst_log) - 20} more (see full log for all)")

print(f"\n--- Mixed-eventName same-second ties: full resolution (up to 10 shown) ---")
for pid, group in mixed_tie_examples:
    et = event_meta[group[0]]["event_time_utc"]
    print(f"\nincident={pid[:8]}  event_time_utc={et}  group size={len(group)}")
    recs = sorted(group, key=lambda n: resolved[n].ordering_position)
    for n in recs:
        mmr = resolved[n]
        sig = f"{mmr.edge_score_signal:.4f}" if mmr.edge_score_signal is not None else "n/a"
        print(f"    node={n}  eventName={raw_event_by_node[n]['eventName']:22s}  "
              f"ordering_position={mmr.ordering_position}  ordering_source={mmr.ordering_source}  "
              f"edge_score_signal={sig}")

# ==========================================================================
# SPECIFIC CHECK: does ListObjectVersions now correctly precede its
# incident's DeleteObject burst, in every affected incident?
# ==========================================================================
print("\n" + "=" * 90)
print("CHECK: ListObjectVersions vs. DeleteObject ordering, per incident")
print("=" * 90)

by_incident_ordered = defaultdict(list)
for n in ordered_node_ids:
    by_incident_ordered[pass_id_by_event[n]].append(n)

all_correct = True
n_checked = 0
for pid, node_ids in by_incident_ordered.items():
    lov_nodes = [n for n in node_ids if raw_event_by_node[n]["eventName"] == "ListObjectVersions"]
    del_positions = [resolved[n].ordering_position for n in node_ids
                      if raw_event_by_node[n]["eventName"] == "DeleteObject"]
    if not lov_nodes or not del_positions:
        continue
    n_checked += 1
    lov_positions = [resolved[n].ordering_position for n in lov_nodes]
    lov_sources = sorted({resolved[n].ordering_source for n in lov_nodes})
    min_lov = min(lov_positions)
    min_del = min(del_positions)
    max_del = max(del_positions)
    correct = min_lov < min_del
    all_correct = all_correct and correct
    status = "CORRECT (precedes)" if correct else "*** STILL BACKWARDS ***"
    print(f"  {pid[:8]}: ListObjectVersions position(s)={sorted(set(lov_positions))} "
          f"(ordering_source={lov_sources})  "
          f"DeleteObject position range=[{min_del},{max_del}]  -- {status}")

print(f"\n{n_checked} incidents had both ListObjectVersions and DeleteObject among resolved nodes.")
print(f"ALL correct (ListObjectVersions precedes DeleteObject in every case): {all_correct}")

print("\n" + "=" * 90)
print("Step 4 ordering assignment complete. No checkpoints modified. "
      "Held-out incidents not touched (asserted above).")
print("=" * 90)

# ==========================================================================
# MERGE VERIFICATION: real before/after diff on one node, proving every
# Step 3 field survives untouched and only the 3 ordering fields change,
# on the SAME object (not a copy, not a separate structure).
# ==========================================================================
import dataclasses

print("\n" + "=" * 90)
print(f"MERGE VERIFICATION: node {_snapshot_node_id}, before vs. after Step 4")
print("=" * 90)

_after = resolved[_snapshot_node_id]
print(f"\nSame object? {resolved[_snapshot_node_id] is _after} "
      f"(trivially true -- the real check is whether it's the SAME object Step 3 produced, "
      f"which it is: resolved[node] was never reassigned, only mutated in place)")

print(f"\n{'field':<32}{'before (Step 3)':<45}{'after (Step 4)':<45}{'changed?'}")
for f in dataclasses.fields(_after):
    before_val = getattr(_snapshot_before, f.name)
    after_val = getattr(_after, f.name)
    changed = "CHANGED" if before_val != after_val else ""
    print(f"{f.name:<32}{str(before_val):<45}{str(after_val):<45}{changed}")

non_ordering_fields = [f.name for f in dataclasses.fields(_after)
                        if f.name not in ("ordering_position", "ordering_source", "edge_score_signal")]
all_preserved = all(getattr(_snapshot_before, f) == getattr(_after, f) for f in non_ordering_fields)
print(f"\nAll {len(non_ordering_fields)} non-ordering fields identical before/after: {all_preserved}")
print(f"ordering_position/ordering_source/edge_score_signal changed: "
      f"{any(getattr(_snapshot_before, f) != getattr(_after, f) for f in ('ordering_position', 'ordering_source', 'edge_score_signal'))}")

# ==========================================================================
# Sample records: one full MitreMappingResult per ordering_source value.
# ==========================================================================
print("\n" + "=" * 90)
print("SAMPLE RECORDS: one complete MitreMappingResult per ordering_source value")
print("=" * 90)

shown = set()
for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
    candidate = next((n for n in ordered_node_ids if resolved[n].ordering_source == source), None)
    if candidate is None:
        print(f"\n(no example found for ordering_source='{source}')")
        continue
    mmr = resolved[candidate]
    print(f"\n--- ordering_source='{source}'  (node={candidate}) ---")
    for f in dataclasses.fields(mmr):
        print(f"  {f.name} = {getattr(mmr, f.name)!r}")

print("\n" + "=" * 90)
print("Step 4 integration complete: resolved[node_id] IS the single, coherent per-node record.")
print("=" * 90)
