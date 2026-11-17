#!/usr/bin/env python3
"""
ForensIQ -- Phase 6, Step 4 re-run: full ordering re-computation over the
375-node union (315 deterministic + 60 RAG-resolved), per the proposed-
and-approved answer to the ordering/burst interaction question.

Does NOT reimplement the ordering algorithm. Imports
assign_ordering_positions.py as a module -- which, on import, executes its
own original 315-node-only run in full (models, embeddings, tie-breaking,
everything) -- and reuses, unchanged:
  - event_meta, raw_event_by_node (already cover all 2,456 flagged nodes,
    population-independent)
  - global_order_index, h_api_action, edge_head, api_action_id_to_idx
    (population-independent: computed over the whole graph / all events)
  - assign_tie_group(), apply_technique_documented_precedence(),
    mean_precedes_signal() (the actual tie-breaking logic -- reused as the
    literal same function objects, not reimplemented, so there is no risk
    of subtly re-deriving the same rules differently)

The only thing rebuilt for the new population: pass_id_by_event/
by_incident (population-dependent: which nodes have an incident to belong
to), and `resolved` itself (loaded from mitre_mapping_results_merged.jsonl
-- Step 5's output -- filtered to technique_id is not None, giving 375
nodes instead of 315). assign_tie_group/apply_technique_documented_
precedence read `resolved` via the assign_ordering_positions module's own
global namespace (closures over module globals, not captured by value),
so monkey-patching step4.resolved to point at the new 375-node dict before
calling them is sufficient and correct -- confirmed by reading the
function bodies before relying on this.

step4.resolved (the ORIGINAL 315-node baseline, already fully ordered) is
kept as `baseline_resolved` for the before/after diff below -- never
mutated again after import completes.

HELD-OUT BOUNDARY: reasserted fresh for the new pass_id_by_event/
by_incident build, same as every prior script.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from collections import Counter, defaultdict

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from fallback_trigger import MitreMappingResult

MERGED_PATH = str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_merged.jsonl")
PHASE1_DIR = str(FORENSIQ_ROOT / "phase1")
PHASE2_DIR = str(FORENSIQ_ROOT / "phase2/normalized")
FINAL_OUTPUT_PATH = str(FORENSIQ_ROOT / "phase6/mitre_mapping_results_final.jsonl")

print("=" * 90)
print("Importing assign_ordering_positions.py -- this executes its ORIGINAL "
      "315-node-only run in full (baseline). Output below is that original run.")
print("=" * 90)
import assign_ordering_positions as step4

baseline_resolved = step4.resolved  # 315 nodes, already fully ordered -- never touched again
baseline_ordered_ids = set(step4.ordered_node_ids)
print(f"\nBaseline captured: {len(baseline_resolved)} resolved nodes, "
      f"{len(baseline_ordered_ids)} of them ordered (have an incident).")

# ==========================================================================
# Load Step 5's merged output, reconstruct MitreMappingResult objects,
# keep only technique_id is not None -- this is the 375-node population.
# ==========================================================================
with open(MERGED_PATH, encoding="utf-8") as f:
    merged_records = [json.loads(line) for line in f]
assert len(merged_records) == 2456

new_resolved = {}
for rec in merged_records:
    if rec["technique_id"] is not None:
        mmr = MitreMappingResult(**rec)
        new_resolved[mmr.event_id] = mmr

print(f"\nNew population (from mitre_mapping_results_merged.jsonl, technique_id is not None): "
      f"{len(new_resolved)} nodes")
n_new_rag_nodes = len(new_resolved) - sum(1 for r in new_resolved.values() if r.resolution_path == "deterministic")
print(f"  deterministic: {sum(1 for r in new_resolved.values() if r.resolution_path == 'deterministic')}")
print(f"  rag_fallback:  {sum(1 for r in new_resolved.values() if r.resolution_path == 'rag_fallback')}")
assert set(new_resolved) >= set(baseline_resolved), "new population must be a superset of the baseline"
newly_added_node_ids = set(new_resolved) - set(baseline_resolved)
print(f"  newly added vs. baseline (the RAG-resolved 60): {len(newly_added_node_ids)}")

# ==========================================================================
# Rebuild pass_id_by_event / by_incident for the NEW population. event_meta
# already covers all 2,456 flagged nodes (population-independent), reused
# unchanged from step4.
# ==========================================================================
pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(f"{PHASE2_DIR}/ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in new_resolved and r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]

assert not (set(pass_id_by_event.values()) & step4.held_out_pass_ids), \
    "held-out pass_id leaked into re-run incident grouping"

by_incident = defaultdict(list)
for node_id, pid in pass_id_by_event.items():
    by_incident[pid].append(node_id)
print(f"\nNew population: {len(pass_id_by_event)} nodes have an incident, across {len(by_incident)} incidents "
      f"(baseline had {len(baseline_ordered_ids)} nodes across {len(step4.by_incident)} incidents)")

# incidents that actually contain >=1 of the 60 newly-added nodes
incidents_with_new_nodes = {pid for pid, nids in by_incident.items()
                             if any(n in newly_added_node_ids for n in nids)}
print(f"\nIncidents containing at least one of the 60 newly-resolved nodes: {len(incidents_with_new_nodes)} "
      f"(out of {len(by_incident)} total incidents in the new run)")

# ==========================================================================
# MONKEY-PATCH step4.resolved to the new population, then re-run the exact
# same main assignment loop (copied verbatim from assign_ordering_
# positions.py lines 520-546), calling step4's own tie-breaking functions
# unchanged.
# ==========================================================================
step4.resolved = new_resolved

burst_log = []
mixed_tie_examples = []

for pid, node_ids in by_incident.items():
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
            mmr = new_resolved[node_id]
            mmr.ordering_position = position
            mmr.ordering_source = "timestamp"
            mmr.edge_score_signal = None
            position += 1
        else:
            n_distinct_names = len({step4.raw_event_by_node[n]["eventName"] for n in group})
            if n_distinct_names > 1 and len(mixed_tie_examples) < 10:
                mixed_tie_examples.append((pid, group))
            position = step4.assign_tie_group(group, pid, position, burst_log)

ordered_node_ids = list(pass_id_by_event.keys())
n_total = len(ordered_node_ids)
source_counts = Counter(new_resolved[n].ordering_source for n in ordered_node_ids)
assert sum(source_counts.values()) == n_total
assert all(new_resolved[n].ordering_position is not None for n in ordered_node_ids)

print("\n" + "=" * 90)
print("NEW RUN (375-node population) ordering_source distribution")
print("=" * 90)
for source in ("timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"):
    c = source_counts.get(source, 0)
    print(f"  ordering_source='{source}':".ljust(52) + f"{c} ({100*c/n_total:.1f}%)")
print(f"\nBaseline was: timestamp=92, burst_unordered=203, delivery_order_tiebreak=6, "
      f"technique_documented_precedence=3 (315 total)")

# ==========================================================================
# BLAST RADIUS: real before/after diff on ordering_source for every one of
# the ORIGINAL 315 deterministic nodes -- not asserted, computed.
# ==========================================================================
print("\n" + "=" * 90)
print("BLAST RADIUS: ordering_source changes among the ORIGINAL 315 deterministic nodes")
print("=" * 90)

changed_nodes = []
position_only_changed = []
for node_id in baseline_ordered_ids:
    before = baseline_resolved[node_id]
    after = new_resolved[node_id]
    if before.ordering_source != after.ordering_source:
        changed_nodes.append((node_id, before, after))
    elif before.ordering_position != after.ordering_position:
        position_only_changed.append((node_id, before, after))

print(f"\nOf {len(baseline_ordered_ids)} originally-ordered deterministic nodes:")
print(f"  ordering_source CHANGED: {len(changed_nodes)}")
print(f"  ordering_source same, ordering_position renumbered only (expected mechanical effect "
      f"of new nodes being inserted earlier in the same incident's timeline): {len(position_only_changed)}")
print(f"  fully unchanged (source AND position identical): "
      f"{len(baseline_ordered_ids) - len(changed_nodes) - len(position_only_changed)}")

if changed_nodes:
    print(f"\n--- Full before/after diff, every node whose ordering_source changed ---")
    for node_id, before, after in changed_nodes:
        pid = pass_id_by_event.get(node_id, "?")
        ename = step4.raw_event_by_node[node_id]["eventName"]
        print(f"\nnode={node_id}  incident={pid[:8] if pid != '?' else pid}  eventName={ename}")
        print(f"  ordering_source:   {before.ordering_source!r:28s} -> {after.ordering_source!r}")
        print(f"  ordering_position: {before.ordering_position!r:28s} -> {after.ordering_position!r}")
        print(f"  edge_score_signal: {before.edge_score_signal!r:28s} -> {after.edge_score_signal!r}")
else:
    print("\n(none -- no ordering_source changed for any of the original 315 deterministic nodes)")

# ==========================================================================
# technique_documented_precedence: did it fire on any NEW pairing this run
# that wasn't possible/didn't fire in the baseline?
# ==========================================================================
print("\n" + "=" * 90)
print("technique_documented_precedence CHECK")
print("=" * 90)
baseline_tdp_nodes = {n for n in baseline_ordered_ids if baseline_resolved[n].ordering_source == "technique_documented_precedence"}
new_tdp_nodes = {n for n in ordered_node_ids if new_resolved[n].ordering_source == "technique_documented_precedence"}
print(f"Baseline technique_documented_precedence nodes ({len(baseline_tdp_nodes)}): {sorted(baseline_tdp_nodes)}")
print(f"New-run technique_documented_precedence nodes ({len(new_tdp_nodes)}): {sorted(new_tdp_nodes)}")
newly_firing = new_tdp_nodes - baseline_tdp_nodes
print(f"\nNodes where this fired in the NEW run but not the baseline: {len(newly_firing)}")
for n in newly_firing:
    is_rag = n in newly_added_node_ids
    print(f"  node={n}  is_RAG_resolved_node={is_rag}  technique_id={new_resolved[n].technique_id}  "
          f"resolution_path={new_resolved[n].resolution_path}  eventName={step4.raw_event_by_node[n]['eventName']}")
if not newly_firing:
    print("  (none -- confirmed it did NOT newly fire on this population)")

# ==========================================================================
# MIXED BURST SPOT-CHECK: one same-second, same-eventName group containing
# both a deterministic and a RAG-resolved member.
# ==========================================================================
print("\n" + "=" * 90)
print("MIXED BURST SPOT-CHECK: same-second, same-eventName group with both a "
      "deterministic and a RAG-resolved member")
print("=" * 90)

mixed_burst_found = None
for pid, node_ids in by_incident.items():
    by_time_name = defaultdict(list)
    for n in node_ids:
        by_time_name[(step4.event_meta[n]["event_time_utc"], step4.raw_event_by_node[n]["eventName"])].append(n)
    for (et, ename), members in by_time_name.items():
        if len(members) < 2:
            continue
        has_det = any(new_resolved[n].resolution_path == "deterministic" for n in members)
        has_rag = any(n in newly_added_node_ids for n in members)
        if has_det and has_rag:
            mixed_burst_found = (pid, et, ename, members)
            break
    if mixed_burst_found:
        break

if mixed_burst_found:
    pid, et, ename, members = mixed_burst_found
    print(f"\nincident={pid[:8]}  event_time_utc={et}  eventName={ename}  burst size={len(members)}")
    for n in members:
        mmr = new_resolved[n]
        tag = "RAG-resolved" if n in newly_added_node_ids else "deterministic"
        print(f"  node={n}  [{tag}]  technique_id={mmr.technique_id}  "
              f"ordering_position={mmr.ordering_position}  ordering_source={mmr.ordering_source}")
    all_collapsed_together = len({new_resolved[n].ordering_position for n in members}) == 1
    all_burst_unordered = all(new_resolved[n].ordering_source == "burst_unordered" for n in members)
    print(f"\nAll members share one ordering_position: {all_collapsed_together}")
    print(f"All members tagged ordering_source='burst_unordered': {all_burst_unordered}")
    print(f"CONFIRMED: mixed-provenance burst collapsed correctly: {all_collapsed_together and all_burst_unordered}")
else:
    print("\n(no same-second, same-eventName group with both a deterministic and a RAG-resolved "
          "member exists in this population -- reporting this honestly rather than forcing an example.)")

# ==========================================================================
# Persist final combined artifact: all 2,456 nodes, resolution + ordering.
# ==========================================================================
final_by_id = {rec["event_id"]: rec for rec in merged_records}
for node_id, mmr in new_resolved.items():
    final_by_id[node_id]["ordering_position"] = mmr.ordering_position
    final_by_id[node_id]["ordering_source"] = mmr.ordering_source
    final_by_id[node_id]["edge_score_signal"] = mmr.edge_score_signal

with open(FINAL_OUTPUT_PATH, "w", encoding="utf-8") as f:
    for node_id in sorted(final_by_id):
        f.write(json.dumps(final_by_id[node_id], default=str) + "\n")
print(f"\nWrote {len(final_by_id)} final records (resolution + ordering) to {FINAL_OUTPUT_PATH}")
