#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2a - rule-based-without-HGNN baseline: full run
over the Step 1 Part 2 7-incident training sample.

Pipeline: RL triage (policy_checkpoint_v2.pt, unmodified) -> [HGNN
REPLACED by heuristic_node_classifier.classify_node_heuristic()] -> MITRE
mapping (fallback_trigger.resolve_technique(), mitre_lookup_table.py,
rag_fallback.py -- all unmodified) -> ordering assignment
(assign_ordering_positions.py's tie-breaking logic, unmodified, imported
and reused exactly as the real Step 2 rerun did).

RAG SPEND DISCIPLINE: for any heuristic-flagged node whose fallback_reason
lands it in RAG_ELIGIBLE_REASONS, the EXISTING rag_cache.json is checked
directly (_cache_lookup()) -- a hit is used for free (same content-
addressed cache the real pipeline uses; if this event's content was
already processed by a prior real RAG run, e.g. because the real HGNN
also flagged it, the cached result applies here too, at zero new cost). A
MISS is NOT called -- no new spend without explicit budget approval, per
this project's standing discipline. Missed nodes are marked resolution_
path="unresolved" with fallback_reason preserved, and the exact count is
reported plainly, not silently absorbed into "unresolved" without
explanation.

Held-out incidents are never touched -- this script only ever runs over
event_time_by_node / raw_event_by_node restricted to the 7 sample training
incidents (identical set to Step 1 Part 2), and reasserts the held-out
boundary explicitly below.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
import bisect
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from heuristic_node_classifier import classify_node_heuristic

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from fallback_trigger import resolve_technique, MitreMappingResult
from mitre_lookup_table import LOOKUP_TABLE
import rag_fallback
from rag_fallback import _cache_key, _cache_lookup

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
OUTPUT_PATH = Path(str(FORENSIQ_ROOT / "phase8/_baseline_rulebased_results.jsonl"))

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d",
    "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d",
    "900a3c88-6f11-43be-b948-9d19d1fc9a0d",
    "3abf44d8-3ad8-4293-a645-ca8674dd3c70",
    "3ffce392-95ce-4559-a786-5d35e2b3c605",
    "bd55e423-0cc9-4d23-a223-7684a3d2163c",
}
RAG_ELIGIBLE_REASONS = {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
assert not (SAMPLE_PASS_IDS & held_out_pass_ids), "sample must be training-only"
print(f"Held-out boundary reconfirmed: 0 overlap between sample and 5 locked held-out pass_ids.\n")

rc = RewardComputer()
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


universe_by_incident = {pid: build_incident_window(pid) for pid in SAMPLE_PASS_IDS}
universe = set()
for nids in universe_by_incident.values():
    universe.update(nids)
assert not (held_out_node_ids & universe)
print(f"Universe: {len(universe)} events across {len(SAMPLE_PASS_IDS)} incidents "
      f"(identical to Step 1 Part 2's sample).")

pass_id_by_node = {}
for pid, nids in universe_by_incident.items():
    for n in nids:
        pass_id_by_node.setdefault(n, pid)

# ==========================================================================
# Raw events for the universe (needed by both the classifier and
# resolve_technique()).
# ==========================================================================
event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in universe:
            event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for node_id in universe:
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
print(f"Raw events loaded for all {len(raw_event_by_node)} universe nodes.")

# ==========================================================================
# STAGE (HGNN REPLACEMENT): heuristic classification over the WHOLE
# universe, unconditional on RL triage -- matching the real HGNN's own
# behavior exactly (confirmed by reading run_resolve_technique.py before
# writing this).
# ==========================================================================
flagged = {}  # node_id -> (confidence, match_reason)
for node_id in universe:
    is_flagged, conf, reason = classify_node_heuristic(raw_event_by_node[node_id])
    if is_flagged:
        flagged[node_id] = (conf, reason)

match_reason_counts = defaultdict(int)
for conf, reason in flagged.values():
    match_reason_counts[reason] += 1
print(f"\nHeuristic-flagged nodes: {len(flagged)} / {len(universe)} "
      f"({100*len(flagged)/len(universe):.1f}%)")
print(f"  by match reason: {dict(match_reason_counts)}")

# ==========================================================================
# STAGE (MITRE mapping, unmodified): resolve_technique() per flagged node.
# ==========================================================================
resolved = {}
for node_id, (conf, reason) in flagged.items():
    resolved[node_id] = resolve_technique(raw_event_by_node[node_id], conf,
                                           hgnn_checkpoint_variant="without_triage")

path_counts = defaultdict(int)
for r in resolved.values():
    path_counts[r.resolution_path] += 1
print(f"\nAfter resolve_technique() (pre-RAG): {dict(path_counts)}")
fallback_reason_counts = defaultdict(int)
for r in resolved.values():
    if r.fallback_reason:
        fallback_reason_counts[r.fallback_reason] += 1
print(f"fallback_reason breakdown: {dict(fallback_reason_counts)}")

# ==========================================================================
# RAG fallback -- cache-only, no new spend.
# ==========================================================================
rag_eligible_ids = [n for n, r in resolved.items()
                     if r.resolution_path == "rag_fallback" and r.fallback_reason in RAG_ELIGIBLE_REASONS]
print(f"\nRAG-eligible nodes: {len(rag_eligible_ids)}")

n_cache_hit = n_cache_miss = 0
for node_id in rag_eligible_ids:
    event = raw_event_by_node[node_id]
    key = _cache_key(event)
    cached = _cache_lookup(key)
    r = resolved[node_id]
    if cached is not None:
        n_cache_hit += 1
        tid = cached.get("technique_id")
        r.technique_id = tid
        # technique_name/tactic from LOOKUP_TABLE, same pattern as the real merge
        name_by_id, tactic_by_id = {}, {}
        for candidates in LOOKUP_TABLE.values():
            for m in candidates:
                name_by_id.setdefault(m.technique_id, m.technique_name)
                tactic_by_id.setdefault(m.technique_id, m.tactic)
        r.technique_name = name_by_id.get(tid) if tid else None
        r.tactic = tactic_by_id.get(tid) if tid else None
        r.technique_confidence = cached.get("technique_confidence") or 0.0
        r.resolution_path = "rag_fallback" if tid else "unresolved"
    else:
        n_cache_miss += 1
        # NOT called -- no new spend. Stays resolution_path="rag_fallback"
        # with technique_id=None, which is not a valid terminal state for
        # reporting -- reclassify explicitly as unresolved-pending-budget.
        r.resolution_path = "unresolved"
        r.fallback_reason = (r.fallback_reason or "") + "__RAG_NOT_RUN_PENDING_BUDGET_APPROVAL"

print(f"RAG cache hits (used, $0 new spend): {n_cache_hit}")
print(f"RAG cache misses (NOT called, marked unresolved-pending-budget): {n_cache_miss}")
print(f"Actual new RAG spend this run: $0.00 (cache-only)")

final_path_counts = defaultdict(int)
for r in resolved.values():
    final_path_counts[r.resolution_path] += 1
print(f"\nFinal resolution_path distribution: {dict(final_path_counts)}")

# ==========================================================================
# ORDERING ASSIGNMENT -- reuse assign_ordering_positions.py's tie-breaking
# machinery exactly, same import+monkeypatch pattern as the real Step 2
# ordering rerun, scoped to just these 7 incidents' resolved population.
# ==========================================================================
print("\n" + "=" * 90)
print("Importing assign_ordering_positions.py (executes its own original 315-node "
      "baseline run as an import side effect -- only its reusable functions/globals "
      "are used below, its own baseline output is not used for this baseline).")
print("=" * 90)
sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
import assign_ordering_positions as step4

only_resolved = {n: r for n, r in resolved.items() if r.technique_id is not None}
print(f"\nBaseline nodes with technique_id assigned (enter ordering): {len(only_resolved)}")

step4.resolved = only_resolved
step4.event_meta = {**step4.event_meta, **event_meta}  # ensure our nodes' event_meta is present
step4.raw_event_by_node = {**step4.raw_event_by_node, **raw_event_by_node}

pass_id_by_event_local = {n: pass_id_by_node[n] for n in only_resolved if n in pass_id_by_node}
by_incident_local = defaultdict(list)
for n, pid in pass_id_by_event_local.items():
    by_incident_local[pid].append(n)

burst_log = []
for pid, node_ids in by_incident_local.items():
    node_ids_sorted = sorted(node_ids, key=lambda n: step4.event_meta[n]["event_time_utc"])
    groups = []
    cur_group = [node_ids_sorted[0]]
    for n in node_ids_sorted[1:]:
        if step4.event_meta[n]["event_time_utc"] == step4.event_meta[cur_group[-1]]["event_time_utc"]:
            cur_group.append(n)
        else:
            groups.append(cur_group)
            cur_group = [n]
    groups.append(cur_group)

    position = 0
    for group in groups:
        if len(group) == 1:
            node_id = group[0]
            mmr = only_resolved[node_id]
            mmr.ordering_position = position
            mmr.ordering_source = "timestamp"
            mmr.edge_score_signal = None
            position += 1
        else:
            position = step4.assign_tie_group(group, pid, position, burst_log)

n_ordered = sum(1 for r in only_resolved.values() if r.ordering_position is not None)
print(f"Baseline nodes ordered: {n_ordered}")
ordering_source_counts = defaultdict(int)
for r in only_resolved.values():
    if r.ordering_source:
        ordering_source_counts[r.ordering_source] += 1
print(f"ordering_source distribution: {dict(ordering_source_counts)}")

# ==========================================================================
# Persist output, schema-matching mitre_mapping_results_final.jsonl exactly
# so the same metric modules apply unmodified.
# ==========================================================================
import dataclasses
with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
    for node_id in sorted(universe):
        if node_id in resolved:
            rec = dataclasses.asdict(resolved[node_id])
        else:
            rec = dataclasses.asdict(MitreMappingResult(
                event_id=node_id, technique_id=None, technique_name=None, tactic=None,
                technique_confidence=0.0, resolution_path="unresolved", fallback_reason=None,
                node_classification_confidence=0.0, hgnn_checkpoint_variant="rulebased_baseline_not_flagged",
            ))
        f.write(json.dumps(rec, default=str) + "\n")
print(f"\nWrote {len(universe)} records (full universe, flagged + not-flagged) to {OUTPUT_PATH}")
