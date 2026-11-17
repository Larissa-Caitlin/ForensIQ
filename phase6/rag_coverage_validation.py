#!/usr/bin/env python3
"""
ForensIQ — Phase 6: RAG fallback coverage validation.

Direct analogue of coverage_validation.py (Step 2, deterministic table),
for the RAG fallback layer. Three things this script does, in build order:

  1. Oracle-join scaffolding: identical pass_id + campaign-manifest.jsonl
     technique-window join as Steps 2/3, training incidents only, held-out
     hard-excluded and asserted. Reusable now, independent of whether RAG
     itself exists yet.
  2. Identifies and reports the RAG-eligible population: flagged training
     nodes with fallback_reason in {"known_ambiguous_family",
     "no_table_entry", "ambiguous_predicates"} -- i.e. NOT
     "low_node_confidence" (284 nodes, which get resolution_path=
     "unresolved" and never reach RAG at all, per the locked design
     decision). This part runs for real today -- no LLM call needed to
     count who's eligible.
  3. Designs (as callable functions, run once RAG exists) the confidence-
     floor sensitivity sweep and the abstention check against the 133
     background (no-pass_id) flagged nodes. These are shown now so the
     DESIGN can be reviewed before any real RAG/LLM call is made -- they
     will report "no RAG output yet" when run today, honestly, rather
     than fabricate numbers.

GROUND TRUTH BOUNDARY: same as coverage_validation.py --
GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]),
oracle-only, never an input to rag_fallback.classify_via_rag().

HELD-OUT BOUNDARY: identical hard exclusion as every prior Phase 6 script,
asserted rather than only filtered. Untouched throughout -- including once
RAG is actually implemented, until this validation is reviewed and
accepted, same discipline as the deterministic table.

=== FINDINGS LOG (so these aren't re-investigated from scratch later) ===

Both found via the 25-event real validation batch (2026-08-13), logged as
known limitations -- not acted on, per explicit instruction, same
treatment as T1136.003's n=5 limitation in the deterministic table's
coverage_validation.py.

ListInstanceAssociations / T1580 corpus gap -- one 25-event-batch node
showed the CORRECT identity (assumed role "stratus-red-team-ec2-enumerate-
role") for its true label (T1580), yet RAG still returned no_match
(confidence 0.45): "ListInstanceAssociations" is not among the 9 API
calls TECHNIQUE_CORPUS documents for this technique, so RAG correctly
declined to force a match on role identity alone. A real, narrow cost of
the corpus's deliberately narrow (public-doc-only) scope -- not addressed
here.

DescribeInstances / missing pass_id case -- one abstention-population
node (no pass_id in ground_truth.jsonl) was assigned T1552.005 at 0.87
confidence; independently verified against the raw event, its identity IS
literally "assumed-role/stratus-red-team-ec2-steal-credentials-role/...",
matching RAG's stated rationale exactly. More likely a gap in the
ground-truth pass_id join for this specific event than a RAG error, but
not confirmed at scale -- not investigated further here.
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

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import LOOKUP_TABLE
import fallback_trigger
from fallback_trigger import resolve_technique
from rag_fallback import RAG_TECHNIQUE_CONFIDENCE_FLOOR, RAG_TECHNIQUE_IDS, RAG_NO_MATCH

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"

HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}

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


# ==========================================================================
# Reproduce Step 1/3's flagged training-node set (read-only).
# ==========================================================================
print("Loading graph.pt + checkpoint (read-only)...")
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

ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
assert ckpt["use_triage_feature"] is False
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(
        model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None)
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
# 1. ORACLE-JOIN SCAFFOLDING -- identical to Steps 2/3.
# ==========================================================================
print("\nLoading ground_truth.jsonl + campaign-manifest.jsonl (guarded, oracle join only)...")
pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in flagged_ids and r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]

    windows_raw = defaultdict(dict)
    with open(PHASE1_DIR / "campaign-manifest.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            pid = r.get("pass_id")
            if pid is None or pid in held_out_pass_ids:
                continue
            ev = r.get("event")
            if ev == "technique_start":
                windows_raw[(pid, r["technique"])]["start"] = r["utc"]
            elif ev == "technique_end":
                windows_raw[(pid, r["technique"])]["end"] = r["utc"]

assert not (set(pid for pid, _ in windows_raw) & held_out_pass_ids)

technique_windows = defaultdict(list)
for (pid, tech), w in windows_raw.items():
    if "start" in w and "end" in w:
        technique_windows[pid].append((tech, _parse_ts(w["start"]), _parse_ts(w["end"])))

stratus_to_mitre = {}
for candidates in LOOKUP_TABLE.values():
    for m in candidates:
        stratus_to_mitre.setdefault(m.stratus_technique_id, m.technique_id)

true_label = {}  # node_id -> MITRE technique_id, only for labeled nodes
for node_id in flagged_ids:
    pid = pass_id_by_event.get(node_id)
    if pid is None:
        continue
    ev_time = _parse_ts(event_meta[node_id]["event_time_utc"])
    matches = [tech for tech, start, end in technique_windows.get(pid, []) if start <= ev_time <= end]
    if matches:
        true_label[node_id] = stratus_to_mitre[matches[0]]

print(f"Oracle join ready: {len(true_label)} labeled, {len(flagged_ids) - len(true_label)} unlabeled "
      f"(no pass_id) among {len(flagged_ids)} flagged training nodes.")

# ==========================================================================
# 2. RAG-ELIGIBLE POPULATION -- real, runs today (no LLM call involved).
# ==========================================================================
print("\n" + "=" * 90)
print("RAG-ELIGIBLE POPULATION (fallback_reason != 'low_node_confidence')")
print("=" * 90)

resolved_step3 = {}
for node_id in flagged_ids:
    r = resolve_technique(raw_event_by_node[node_id], confidence_by_node[node_id],
                           hgnn_checkpoint_variant="without_triage")
    resolved_step3[node_id] = r

reason_counts = Counter(r.fallback_reason for r in resolved_step3.values()
                         if r.resolution_path == "rag_fallback")
print(f"\nFull fallback_reason breakdown (all currently-unresolved flagged nodes): {dict(reason_counts)}")

rag_eligible_ids = {n for n, r in resolved_step3.items()
                     if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS}
unresolved_ids = {n for n, r in resolved_step3.items()
                   if r.resolution_path == "rag_fallback" and r.fallback_reason == "low_node_confidence"}
deterministic_ids = {n for n, r in resolved_step3.items() if r.resolution_path == "deterministic"}

print(f"\nRAG-eligible (known_ambiguous_family + no_table_entry + ambiguous_predicates): "
      f"{len(rag_eligible_ids)}")
print(f"Excluded from RAG (low_node_confidence -> resolution_path='unresolved'): {len(unresolved_ids)}")
print(f"Already resolved deterministically (unaffected by RAG): {len(deterministic_ids)}")
assert len(rag_eligible_ids) + len(unresolved_ids) + len(deterministic_ids) == len(flagged_ids)
print(f"Sanity: {len(rag_eligible_ids)} + {len(unresolved_ids)} + {len(deterministic_ids)} "
      f"= {len(rag_eligible_ids) + len(unresolved_ids) + len(deterministic_ids)} == {len(flagged_ids)} flagged total")

eligible_labeled = sum(1 for n in rag_eligible_ids if n in true_label)
eligible_unlabeled = len(rag_eligible_ids) - eligible_labeled
print(f"\nOf the {len(rag_eligible_ids)} RAG-eligible nodes: {eligible_labeled} have a true technique "
      f"label (oracle), {eligible_unlabeled} do not (background/no pass_id).")

# ==========================================================================
# 3a. ABSTENTION-CHECK DESIGN -- the RAG analogue of the discovery-entry
# risk caught in the deterministic table. Population identified and
# counted for real today; the actual pass/fail check requires real RAG
# output and is not run yet.
# ==========================================================================
print("\n" + "=" * 90)
print("ABSTENTION-CHECK DESIGN (population identified now; requires real RAG output to evaluate)")
print("=" * 90)

abstention_check_population = {n for n in rag_eligible_ids if n not in true_label}
print(f"\nAbstention-check population: {len(abstention_check_population)} RAG-eligible nodes with "
      f"NO true technique label (genuinely not part of any of the 24 incidents, per ground_truth.jsonl's "
      f"own pass_id field -- same 'no pass_id at all' criterion Step 2/3 already established, not "
      f"'outside a technique window').")

_by_reason = Counter(resolved_step3[n].fallback_reason for n in abstention_check_population)
print(f"  breakdown by fallback_reason: {dict(_by_reason)}")


def run_abstention_check(rag_results: dict) -> dict:
    """rag_results: {node_id: (technique_id_or_None, technique_confidence)},
    populated by rag_fallback.classify_via_rag() for every node in
    abstention_check_population (and, in practice, every RAG-eligible
    node -- this function only looks at the abstention subset).

    Correct abstention = RAG returns technique_id is None for a node with
    no true label. This mirrors the deterministic table's own discovery-
    entry finding: does the mechanism correctly decline to label
    background traffic, or does it confidently mislabel it (exactly the
    unconditional-entry risk logged in mitre_lookup_table.py)?

    NON-OPTIONAL per the approved design -- this check must run and be
    reported every time rag_coverage_validation.py runs against real RAG
    output, not skipped or soft-pedaled.
    """
    missing = abstention_check_population - set(rag_results)
    assert not missing, f"run_abstention_check called without RAG results for {len(missing)} nodes"

    correct_abstentions = sum(1 for n in abstention_check_population if rag_results[n][0] is None)
    incorrect_labels = {n: rag_results[n] for n in abstention_check_population if rag_results[n][0] is not None}
    n = len(abstention_check_population)
    return {
        "n": n,
        "correct_abstentions": correct_abstentions,
        "abstention_rate": correct_abstentions / n if n else None,
        "incorrect_labels": incorrect_labels,  # node_id -> (technique_id, confidence), for inspection
        "incorrect_label_technique_breakdown": Counter(v[0] for v in incorrect_labels.values()),
    }


print(f"\nrun_abstention_check() defined, not yet callable meaningfully -- no RAG output exists. "
      f"Will report abstention_rate (target: as close to 1.0 as possible) and a full breakdown of "
      f"which technique_ids get incorrectly forced onto background traffic, if any, once "
      f"classify_via_rag() is implemented.")

# ==========================================================================
# 3b. CONFIDENCE-FLOOR SENSITIVITY-CHECK DESIGN -- mirrors the 0.60/0.70/
# 0.80 sweep run on NODE_CONFIDENCE_FALLBACK_THRESHOLD. Requires real RAG
# technique_confidence output; designed now, not run yet.
# ==========================================================================
print("\n" + "=" * 90)
print("CONFIDENCE-FLOOR SENSITIVITY-CHECK DESIGN (requires real RAG output to evaluate)")
print("=" * 90)

CANDIDATE_FLOORS = (0.50, 0.60, 0.70, 0.80, 0.90)
print(f"\nPre-declared floor: RAG_TECHNIQUE_CONFIDENCE_FLOOR = {RAG_TECHNIQUE_CONFIDENCE_FLOOR}")
print(f"Candidate sensitivity values (rag_fallback.py docstring): {CANDIDATE_FLOORS}")


def run_floor_sensitivity_check(rag_raw_results: dict, floors=CANDIDATE_FLOORS) -> dict:
    """rag_raw_results: {node_id: (top_technique_id_or_RAG_NO_MATCH, top_confidence)}
    -- RAG's UNFILTERED top choice + confidence for every RAG-eligible
    node, BEFORE any floor is applied (i.e. this needs RAG's raw output,
    not the floor-gated technique_id/technique_confidence that would end
    up on MitreMappingResult).

    For each candidate floor: how many nodes would clear it (technique_id
    assigned) vs. not; of those that clear it AND have a true label
    (oracle), what fraction are correct (recall/precision-style, same
    framing as coverage_validation.py's per-technique breakdown); of the
    abstention_check_population subset, does raising the floor change the
    (already-should-be-None) abstention outcome (it shouldn't, since
    RAG_NO_MATCH is a distinct top choice, not a low-confidence real
    technique pick -- but checked explicitly rather than assumed).
    """
    missing = rag_eligible_ids - set(rag_raw_results)
    assert not missing, f"run_floor_sensitivity_check called without raw RAG results for {len(missing)} nodes"

    results = {}
    for floor in floors:
        n_cleared = 0
        n_correct = 0
        n_labeled_cleared = 0
        for node_id, (top_tech, top_conf) in rag_raw_results.items():
            if top_tech == RAG_NO_MATCH or top_conf < floor:
                continue
            n_cleared += 1
            if node_id in true_label:
                n_labeled_cleared += 1
                if true_label[node_id] == top_tech:
                    n_correct += 1
        results[floor] = {
            "n_cleared": n_cleared,
            "n_labeled_cleared": n_labeled_cleared,
            "n_correct": n_correct,
            "precision_on_labeled": n_correct / n_labeled_cleared if n_labeled_cleared else None,
        }
    return results


print(f"\nrun_floor_sensitivity_check() defined, not yet callable meaningfully -- no RAG output exists. "
      f"Will report, per candidate floor: how many nodes clear it, and precision against the oracle "
      f"among those that do (recall isn't meaningful here the way it was for the deterministic table, "
      f"since floor choice doesn't change WHICH nodes RAG was asked about, only whether it's allowed "
      f"to answer -- this is a precision/coverage tradeoff check, not a recall check).")

# ==========================================================================================
# IDENTITY-VS-ORACLE RECONCILIATION (added 2026-08-13, after the 25-event
# validation batch). Finding: EVERY labeled "miss" in that batch against a
# T1580/T1552.005 true_label showed userIdentity.type == "IAMUser"
# ("forensiq-dev", the regular admin identity) rather than the assumed
# EC2-instance role BOTH techniques are documented (and corpus-verified) to
# run under; the 2 confident technique assignments both showed the exact
# correct role ARN, independently verified against the raw event. This is
# consistent with Step 2's own already-documented finding
# (coverage_validation.py: "technique-window-BREADTH labeling artifact") --
# the oracle's per-event label comes from a coarse time-window join that
# can attribute incidental non-technique activity (e.g. a human operator's
# own SSM administration) to whichever technique's window it falls inside.
#
# This does NOT replace the raw-oracle metric -- it is reported ALONGSIDE
# it, always, per explicit instruction. The 25-event batch's raw result
# (2/17 correct, 15/17 no_match) stands as already reported and is NOT
# retroactively reframed as high-accuracy here. This section exists so
# that once the full-scale run happens, both numbers are computed
# side-by-side as a matter of mechanism, not narrated after the fact.
#
# Scope, explicit: the identity signature check applies ONLY to T1580 and
# T1552.005 -- the two techniques that share the SSM/assumed-EC2-role
# delivery mechanism where this confound was found. It is a NO-OP
# (always matches) for T1078.004, T1136.003, and T1485, which have no
# analogous identity-based confound established -- there is no
# generalized "check identity" rule being smuggled in beyond the specific
# pair it was found for.
# ==========================================================================================
IDENTITY_SIGNATURE_BY_TECHNIQUE = {
    "T1580": "stratus-red-team-ec2-enumerate-role",
    "T1552.005": "stratus-red-team-ec2-steal-credentials-role",
}


def _identity_matches_technique(event: dict, technique_id: str) -> bool:
    """True if `event`'s userIdentity is consistent with `technique_id`'s
    documented execution identity. NO-OP (always True) for any technique
    not in IDENTITY_SIGNATURE_BY_TECHNIQUE -- see section docstring above."""
    required_role = IDENTITY_SIGNATURE_BY_TECHNIQUE.get(technique_id)
    if required_role is None:
        return True
    identity = event.get("userIdentity") or {}
    if identity.get("type") != "AssumedRole":
        return False
    role_name = (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName", "")
    return role_name == required_role


def report_identity_filtered_comparison(rag_node_ids: list, rag_results: dict) -> dict:
    """rag_results: {node_id: {"technique_id": ..., "raw_classification": ...}}
    (or any dict-like with those keys -- matches classify_via_rag_detailed()'s
    return shape). Computes RAW precision/recall against the oracle AND a
    SECOND, identity-filtered version restricted to nodes whose event
    identity matches their TRUE label's documented signature (for
    T1580/T1552.005 true-labeled nodes only -- other techniques pass
    through unfiltered, per the no-op rule above). Returns both, never one
    replacing the other.
    """
    raw_labeled = [n for n in rag_node_ids if n in true_label]
    raw_correct = sum(1 for n in raw_labeled if rag_results[n]["technique_id"] == true_label[n])
    raw_precision = raw_correct / len(raw_labeled) if raw_labeled else None

    filtered_labeled = [n for n in raw_labeled
                         if _identity_matches_technique(raw_event_by_node[n], true_label[n])]
    filtered_correct = sum(1 for n in filtered_labeled if rag_results[n]["technique_id"] == true_label[n])
    filtered_precision = filtered_correct / len(filtered_labeled) if filtered_labeled else None

    n_excluded_by_filter = len(raw_labeled) - len(filtered_labeled)
    return {
        "raw": {"n": len(raw_labeled), "n_correct": raw_correct, "accuracy": raw_precision},
        "identity_filtered": {"n": len(filtered_labeled), "n_correct": filtered_correct,
                               "accuracy": filtered_precision},
        "n_excluded_by_identity_filter": n_excluded_by_filter,
    }


# ==========================================================================================
# DEMONSTRATION against the 25-event validation batch's ALREADY-COLLECTED
# real results (phase6\_rag_validation_batch_results.json) --
# no new LLM calls made here. Shown to confirm the mechanism works
# end-to-end, NOT presented as a scale-confirmed result: n=17 distinct real
# decisions is the same small sample already reported, just re-scored with
# both metrics side by side as instructed.
# ==========================================================================================
print("\n" + "=" * 90)
print("IDENTITY-FILTERED VS. RAW METRIC -- demonstrated on the 25-event batch's real results "
      "(n=17 distinct decisions; NOT a scale-confirmed result)")
print("=" * 90)

_batch_results_path = Path(str(FORENSIQ_ROOT / "phase6/_rag_validation_batch_results.json"))
if _batch_results_path.exists():
    with open(_batch_results_path, encoding="utf-8") as f:
        _batch = json.load(f)
    _batch_by_node = {r["node_id"]: r for r in _batch}
    _batch_node_ids = list(_batch_by_node.keys())
    comparison = report_identity_filtered_comparison(_batch_node_ids, _batch_by_node)
    print(f"\nRAW (against oracle, unfiltered):        "
          f"n={comparison['raw']['n']}  correct={comparison['raw']['n_correct']}  "
          f"accuracy={comparison['raw']['accuracy']}")
    print(f"IDENTITY-FILTERED (T1580/T1552.005 nodes restricted to matching-role identity, "
          f"others unfiltered): "
          f"n={comparison['identity_filtered']['n']}  correct={comparison['identity_filtered']['n_correct']}  "
          f"accuracy={comparison['identity_filtered']['accuracy']}")
    print(f"Nodes excluded by the identity filter: {comparison['n_excluded_by_identity_filter']} "
          f"(labeled T1580/T1552.005 nodes whose issuing identity was NOT the technique's own role)")
    print("\nBoth numbers reported together, as instructed -- the raw 25-event batch result "
          "(2/17 correct) stands as already reported. This filtered view is additional evidence, "
          "not a replacement, and n=17 is still too small to confirm the identity theory at scale.")
else:
    print(f"\n{_batch_results_path} not found -- run run_rag_validation_batch.py first.")

print("\n" + "=" * 90)
print("Scaffolding + design review complete. No LLM called in this script. mitre_lookup_table.py, "
      "fallback_trigger.py unmodified. Held-out incidents not touched (asserted above).")
print("=" * 90)
