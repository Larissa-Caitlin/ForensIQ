#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 3a - held-out composition check.

EXPLICITLY AUTHORIZED, READ-ONLY, ONE-TIME characterization of the 5 held-
out incidents' composition -- NOT training, NOT the actual Phase 8
evaluation, NOT a baseline run. No prediction, no metric computation
against a model output, no gradient, no inference beyond what's needed to
describe what ground truth already contains. This intentionally reads
held-out pass_ids' technique-window ground truth (via the same guarded
GroundTruthGuard pattern every other script uses), which
node_identification_metrics.build_ground_truth_technique_labels()
deliberately REFUSES to do (that function is scoped to training-sample
validation only) -- this script is the sanctioned, explicitly-requested
exception for composition characterization, kept entirely separate from
that training-scoped module rather than weakening its guard.

Does NOT run the real HGNN, the rule-based classifier's full resolve_
technique() pipeline, or any LLM call -- per instruction not to evaluate
yet. Where a "flagged count" is reported, it's the cheap, static rule-
based pattern-match count only (no model inference); the true HGNN-flagged
count requires actual inference and is deliberately deferred to the real
Step 3b evaluation, not computed here.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path
import bisect

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import LOOKUP_TABLE
from fallback_trigger import AMBIGUOUS_EVENT_FAMILIES

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE4_DIR = Path(str(FORENSIQ_ROOT / "phase4"))

RAG_TECHNIQUE_IDS = ("T1078.004", "T1580", "T1552.005", "T1136.003", "T1485")
ADEDIRAN_RATE_PER_EVENT = 0.0492  # validated cached rate, Step 2c follow-up


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


with open(PHASE4_DIR / "held_out_incidents.json", encoding="utf-8") as f:
    held_out_data = json.load(f)
held_out_entries = held_out_data["held_out"]
held_out_pass_ids = {e["pass_id"] for e in held_out_entries}
tier_by_pass = {e["pass_id"]: e["tier"] for e in held_out_entries}
print(f"5 held-out incidents (fixed since Phase 4): {sorted(held_out_pass_ids)}\n")

held_out_node_ids, held_out_pass_ids_confirm = compute_held_out_node_ids()
assert held_out_pass_ids_confirm == held_out_pass_ids
print(f"compute_held_out_node_ids() total (union of all 5 window-slices): {len(held_out_node_ids)}\n")

rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()
event_time = {}
event_name_by_node = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_time[r["node_id"]] = r["event_time_utc"]
        event_name_by_node[r["node_id"]] = r["event_name"]
all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]


def build_incident_window(pass_id):
    pos_events = events_by_pass.get(pass_id, [])
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    return all_ids_sorted[lo:hi]


windows_by_incident = {pid: build_incident_window(pid) for pid in held_out_pass_ids}
union_from_5_windows = set()
for nids in windows_by_incident.values():
    union_from_5_windows.update(nids)
print(f"Union of the 5 incidents' own window-slices (this script's own computation): "
      f"{len(union_from_5_windows)}")
print(f"Matches compute_held_out_node_ids()'s total exactly: {union_from_5_windows == set(held_out_node_ids)}\n")

# ==========================================================================
# Ground-truth technique labels for held-out incidents (explicit,
# authorized exception -- see module docstring).
# ==========================================================================
stratus_to_mitre = {}
for candidates in LOOKUP_TABLE.values():
    for m in candidates:
        stratus_to_mitre.setdefault(m.stratus_technique_id, m.technique_id)

pass_id_by_event = {}
windows_raw = defaultdict(dict)
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["pass_id"] in held_out_pass_ids:
                pass_id_by_event[r["event_id"]] = r["pass_id"]
    with open(PHASE1_DIR / "campaign-manifest.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            pid = r.get("pass_id")
            if pid not in held_out_pass_ids:
                continue
            ev = r.get("event")
            if ev == "technique_start":
                windows_raw[(pid, r["technique"])]["start"] = r["utc"]
            elif ev == "technique_end":
                windows_raw[(pid, r["technique"])]["end"] = r["utc"]

technique_windows = defaultdict(list)
for (pid, tech), w in windows_raw.items():
    if "start" in w and "end" in w:
        technique_windows[pid].append((tech, parse_ts(w["start"]), parse_ts(w["end"])))

true_label_by_node = {}
for event_id, pid in pass_id_by_event.items():
    if event_id not in event_time:
        continue
    ev_time = parse_ts(event_time[event_id])
    matches = [tech for tech, start, end in technique_windows.get(pid, []) if start <= ev_time <= end]
    if matches:
        true_label_by_node[event_id] = stratus_to_mitre[matches[0]]

# ==========================================================================
# TASK 1: per-incident technique coverage
# ==========================================================================
print("=" * 90)
print("TASK 1: per-incident MITRE technique coverage")
print("=" * 90)
technique_counts_by_incident = {}
all_techniques_seen = set()
for pid in held_out_pass_ids:
    nodes_in_window = set(windows_by_incident[pid])
    counts = Counter(true_label_by_node[n] for n in nodes_in_window if n in true_label_by_node)
    technique_counts_by_incident[pid] = counts
    all_techniques_seen.update(counts.keys())
    print(f"\n{pid} (tier={tier_by_pass[pid]}, window size={len(nodes_in_window)}):")
    for tech in RAG_TECHNIQUE_IDS:
        c = counts.get(tech, 0)
        print(f"    {tech:12s}: {c}")

print(f"\nTechniques with ZERO representation across ALL 5 held-out incidents combined:")
missing = [t for t in RAG_TECHNIQUE_IDS if t not in all_techniques_seen]
for t in missing:
    print(f"    *** {t} -- ABSENT FROM HELD-OUT SET ENTIRELY ***")
if not missing:
    print("    (none -- all 5 techniques appear at least once somewhere in the held-out set)")

aggregate_counts = Counter()
for counts in technique_counts_by_incident.values():
    aggregate_counts.update(counts)
print(f"\nAggregate technique counts across all 5 held-out incidents: {dict(aggregate_counts)}")

# ==========================================================================
# TASK 2: ordering mechanism coverage
# ==========================================================================
print("\n" + "=" * 90)
print("TASK 2: ordering mechanism coverage (structural proxy -- see caveat below)")
print("=" * 90)
print("CAVEAT: held-out nodes have never been through resolve_technique()/RAG/ordering "
      "(by design -- held-out is untouched until the real Phase 8 run). The counts below "
      "are a STRUCTURAL PROJECTION assuming every ground-truth-positive event were "
      "perfectly resolved to its true technique -- an optimistic upper bound on scoreable "
      "pairs, not a guarantee of what the real run will produce (real resolution rates "
      "for training incidents were well under 100%, per Steps 1-2c).")

total_orderable_pairs_all = 0
total_burst_source_pairs = 0
total_other_source_pairs = 0
for pid in held_out_pass_ids:
    nodes_in_window = set(windows_by_incident[pid])
    positive_nodes = [n for n in nodes_in_window if n in true_label_by_node]
    # group by (time, eventName) -- proxy for what WOULD become a burst_unordered
    # cluster if these nodes were resolved.
    groups = defaultdict(list)
    for n in positive_nodes:
        groups[(event_time[n], event_name_by_node[n])].append(n)
    multi_groups = {k: v for k, v in groups.items() if len(v) >= 2}
    n_distinct_multi_groups = len(multi_groups)
    n_burst_candidate_nodes = sum(len(v) for v in multi_groups.values())

    # total ground-truth-orderable pairs (any two positive nodes with different true time)
    times = [event_time[n] for n in positive_nodes]
    n = len(times)
    same_time_pairs = sum(c * (c - 1) // 2 for c in Counter(times).values())
    total_pairs = n * (n - 1) // 2
    orderable_pairs = total_pairs - same_time_pairs
    total_orderable_pairs_all += orderable_pairs

    print(f"\n{pid} (tier={tier_by_pass[pid]}):")
    print(f"    ground-truth-positive nodes: {n}")
    print(f"    distinct same-second/same-eventName groups (size>=2): {n_distinct_multi_groups} "
          f"({'CANDIDATE for cross-group burst_unordered pairs' if n_distinct_multi_groups >= 2 else 'insufficient for cross-group pairs (need >=2 distinct groups)'})")
    print(f"    nodes in such groups: {n_burst_candidate_nodes}")
    print(f"    total ground-truth-orderable pairs (optimistic, all-resolved projection): {orderable_pairs}")

    # T1485-specific: does this incident have BOTH ListObjectVersions and
    # DeleteObject/DeleteObjects among its T1485-labeled events? (the
    # precondition for technique_documented_precedence to even be POSSIBLE
    # -- independent of the 3 already-known training-only cases, which by
    # construction cannot be held-out nodes)
    t1485_nodes = [n for n in positive_nodes if true_label_by_node[n] == "T1485"]
    t1485_event_names = Counter(event_name_by_node[n] for n in t1485_nodes)
    has_lov = "ListObjectVersions" in t1485_event_names
    has_delete = ("DeleteObject" in t1485_event_names) or ("DeleteObjects" in t1485_event_names)
    if t1485_nodes:
        print(f"    T1485 event-name breakdown: {dict(t1485_event_names)}")
        print(f"    technique_documented_precedence PRECONDITION met (has both ListObjectVersions "
              f"AND DeleteObject/DeleteObjects): {has_lov and has_delete}")

print(f"\n{'='*90}\nTotal ground-truth-orderable pairs across all 5 held-out incidents "
      f"(optimistic, all-resolved projection): {total_orderable_pairs_all}\n{'='*90}")
if total_orderable_pairs_all < 30:
    print(f"FLAG: total ({total_orderable_pairs_all}) is under 30 -- held-out ordering agreement "
          f"will have limited statistical power regardless of the actual resolution rate achieved.")

# ==========================================================================
# TASK 3: 794cee0d specific check
# ==========================================================================
print("\n" + "=" * 90)
print("TASK 3: 794cee0d specific check (known Phase 5 label-ambiguity history)")
print("=" * 90)
pid_794 = "794cee0d-1793-4b40-a1b8-9444b007b097"
assert pid_794 in held_out_pass_ids
nodes_794 = set(windows_by_incident[pid_794])
counts_794 = technique_counts_by_incident[pid_794]
print(f"794cee0d event count (full window): {len(nodes_794)}")
print(f"794cee0d technique(s) present: {dict(counts_794)}")

ambiguous_event_names_present = Counter()
for n in nodes_794:
    ename = event_name_by_node[n]
    if ename in AMBIGUOUS_EVENT_FAMILIES:
        ambiguous_event_names_present[ename] += 1
print(f"\nAMBIGUOUS_EVENT_FAMILIES event-name counts within 794cee0d's window: "
      f"{dict(ambiguous_event_names_present)}")
print(f"Total ambiguous-family events in this incident: {sum(ambiguous_event_names_present.values())} "
      f"/ {len(nodes_794)} ({100*sum(ambiguous_event_names_present.values())/len(nodes_794):.1f}%)")

# ==========================================================================
# TASK 4: scale check + Adediran cost projection
# ==========================================================================
print("\n" + "=" * 90)
print("TASK 4: scale check for Adediran and rule-based baselines")
print("=" * 90)
total_raw_events = len(union_from_5_windows)
print(f"Total raw events across all 5 held-out incidents (Adediran's per-event unit): {total_raw_events}")
print(f"(This equals compute_held_out_node_ids()'s own total -- confirmed identical above -- "
      f"so 'node count' and 'raw event count' are the same number in this project, same as "
      f"confirmed for the training sample.)")

# rule-based flagging count: cheap, static pattern-match only, no resolve_technique()/RAG/ordering run.
event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in union_from_5_windows:
            event_meta[r["node_id"]] = r
n_lookup_match = sum(1 for n, meta in event_meta.items()
                      if (meta["event_source"], meta["event_name"]) in LOOKUP_TABLE)
n_ambiguous_match = sum(1 for n, meta in event_meta.items()
                         if meta["event_name"] in AMBIGUOUS_EVENT_FAMILIES
                         and (meta["event_source"], meta["event_name"]) not in LOOKUP_TABLE)
n_rulebased_flagged = n_lookup_match + n_ambiguous_match
print(f"\nRule-based heuristic flagged count (static pattern-match only, NOT an actual run): "
      f"{n_rulebased_flagged} / {total_raw_events} "
      f"({n_lookup_match} lookup-table match + {n_ambiguous_match} ambiguous-family-only match)")
print(f"HGNN-flagged count: NOT computed here -- requires actual model inference on held-out "
      f"data, which is deliberately deferred to the real Step 3b evaluation, not this "
      f"composition-only check.")

projected_adediran_cost = total_raw_events * ADEDIRAN_RATE_PER_EVENT
print(f"\nAdediran full held-out cost projection: {total_raw_events} events x "
      f"${ADEDIRAN_RATE_PER_EVENT}/event (validated cached rate) = ${projected_adediran_cost:.2f}")
