#!/usr/bin/env python3
"""
ForensIQ Phase 8, Step 2a follow-up - FP/FN concentration investigation
for the rule-based baseline. Read-only, reuses the exact same universe/
ground-truth construction as evaluate_baseline_rulebased.py.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
import bisect
from collections import defaultdict, Counter
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase8"))
from node_identification_metrics import build_ground_truth_technique_labels
from heuristic_node_classifier import classify_node_heuristic

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
BASELINE_PATH = Path(str(FORENSIQ_ROOT / "phase8/_baseline_rulebased_results.jsonl"))

SAMPLE_PASS_IDS = {
    "37d40043-3c26-4211-af02-5b5ea8884e1d",
    "02d11a1e-5f86-40fa-ace9-350218b1ed67",
    "883597a6-3d3f-4da1-94a2-cc04cf8cd40d",
    "900a3c88-6f11-43be-b948-9d19d1fc9a0d",
    "3abf44d8-3ad8-4293-a645-ca8674dd3c70",
    "3ffce392-95ce-4559-a786-5d35e2b3c605",
    "bd55e423-0cc9-4d23-a223-7684a3d2163c",
}

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()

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
pass_id_by_node = {}
for pid, nids in universe_by_incident.items():
    for n in nids:
        pass_id_by_node.setdefault(n, pid)

true_label_by_node, _ = build_ground_truth_technique_labels(SAMPLE_PASS_IDS, held_out_pass_ids)
true_label_by_node = {n: t for n, t in true_label_by_node.items() if n in universe}

with open(BASELINE_PATH, encoding="utf-8") as f:
    baseline_records = [json.loads(line) for line in f]
predicted_by_node = {r["event_id"]: r for r in baseline_records}

# raw events for the whole universe (needed for eventName/eventSource + re-deriving match reason)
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
        raw_event_by_node[node_id] = records[rec_idx]

# ==========================================================================
# Classify every universe node as TP/FP/FN, exactly matching the metrics
# module's own logic (independent recompute, not calling the module itself).
# ==========================================================================
fp_nodes, fn_nodes = [], []
for nid in universe:
    true_tech = true_label_by_node.get(nid)
    pred = predicted_by_node.get(nid)
    pred_tech = pred["technique_id"] if pred else None
    resolution_path = pred["resolution_path"] if pred else "not_flagged"
    asserted = pred_tech is not None and resolution_path != "unresolved"
    if true_tech is not None:
        if asserted and pred_tech == true_tech:
            pass  # TP
        elif not asserted:
            fn_nodes.append((nid, true_tech, "not_predicted" if pred is None else "unresolved"))
        else:
            fp_nodes.append((nid, pred_tech, true_tech))  # wrong-technique FP
    else:
        if asserted:
            fp_nodes.append((nid, pred_tech, None))  # on-negative FP

print(f"Recomputed: FP={len(fp_nodes)}  FN={len(fn_nodes)}  (expect 457 / 396)")

# ==========================================================================
# 1+2. FP breakdown: incident, predicted technique, triggering pattern
# ==========================================================================
print("\n" + "=" * 90)
print("FP BREAKDOWN BY INCIDENT")
print("=" * 90)
fp_by_incident = defaultdict(list)
for nid, pred_tech, true_tech in fp_nodes:
    pid8 = pass_id_by_node.get(nid, "?")[:8]
    fp_by_incident[pid8].append((nid, pred_tech, true_tech))

incident_event_counts = {pid: len(nids) for pid, nids in universe_by_incident.items()}
print(f"{'incident':10s} {'n_FP':>6s} {'%_of_total_FP':>14s} {'incident_size':>14s} {'FP/incident_size':>18s}")
total_fp = len(fp_nodes)
for pid8, items in sorted(fp_by_incident.items(), key=lambda x: -len(x[1])):
    full_pid = next(p for p in SAMPLE_PASS_IDS if p.startswith(pid8))
    isize = incident_event_counts[full_pid]
    print(f"{pid8:10s} {len(items):6d} {100*len(items)/total_fp:13.1f}% {isize:14d} {len(items)/isize:18.4f}")

print(f"\nWorst incident's share of total FPs: "
      f"{100*max(len(v) for v in fp_by_incident.values())/total_fp:.1f}%")

print("\n" + "=" * 90)
print("FP BREAKDOWN BY PREDICTED TECHNIQUE")
print("=" * 90)
fp_by_tech = Counter(pred_tech for _, pred_tech, _ in fp_nodes)
for tech, cnt in fp_by_tech.most_common():
    print(f"  {tech:12s}: {cnt:4d}  ({100*cnt/total_fp:.1f}%)")

print("\n" + "=" * 90)
print("FP BREAKDOWN BY TRIGGERING (eventSource, eventName) PATTERN")
print("=" * 90)
fp_by_pattern = Counter()
fp_match_reason = Counter()
for nid, pred_tech, true_tech in fp_nodes:
    ev = raw_event_by_node[nid]
    key = (ev.get("eventSource", ""), ev.get("eventName", ""))
    fp_by_pattern[key] += 1
    _, _, reason = classify_node_heuristic(ev)
    fp_match_reason[reason] += 1

for key, cnt in fp_by_pattern.most_common(15):
    print(f"  {str(key):55s}: {cnt:4d}  ({100*cnt/total_fp:.1f}%)")

worst_key, worst_cnt = fp_by_pattern.most_common(1)[0]
print(f"\nWorst single pattern's share of total FPs: {worst_key} -> {worst_cnt} ({100*worst_cnt/total_fp:.1f}%)")
print(f"\nMatch-reason breakdown across all FPs: {dict(fp_match_reason)}")

print("\n" + "=" * 90)
print("PER-INCIDENT: TOP 3 TRIGGERING PATTERNS")
print("=" * 90)
for pid8, items in sorted(fp_by_incident.items(), key=lambda x: -len(x[1])):
    patterns = Counter()
    for nid, pred_tech, true_tech in items:
        ev = raw_event_by_node[nid]
        patterns[(ev.get("eventSource", ""), ev.get("eventName", ""))] += 1
    top3 = patterns.most_common(3)
    print(f"  {pid8}: {top3}")

# ==========================================================================
# 3. Example events for the worst pattern
# ==========================================================================
print("\n" + "=" * 90)
print(f"EXAMPLE EVENTS for worst pattern {worst_key}")
print("=" * 90)
examples = [(nid, pred_tech, true_tech) for nid, pred_tech, true_tech in fp_nodes
            if (raw_event_by_node[nid].get("eventSource", ""), raw_event_by_node[nid].get("eventName", "")) == worst_key][:5]
for nid, pred_tech, true_tech in examples:
    ev = raw_event_by_node[nid]
    identity = ev.get("userIdentity", {})
    role = (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName", identity.get("type"))
    print(f"  node={nid}  predicted={pred_tech}  true_label={true_tech}  identity={role}")
    print(f"    userAgent={ev.get('userAgent','')[:100]}")

from heuristic_node_classifier import AMBIGUOUS_EVENT_FAMILIES
print(f"\nIs '{worst_key[1]}' in AMBIGUOUS_EVENT_FAMILIES (already-documented ambiguous name)? "
      f"{worst_key[1] in AMBIGUOUS_EVENT_FAMILIES}")

# ==========================================================================
# 4. FN breakdown, same style
# ==========================================================================
print("\n" + "=" * 90)
print("FN BREAKDOWN BY INCIDENT")
print("=" * 90)
fn_by_incident = defaultdict(list)
for nid, true_tech, reason in fn_nodes:
    pid8 = pass_id_by_node.get(nid, "?")[:8]
    fn_by_incident[pid8].append((nid, true_tech, reason))

total_fn = len(fn_nodes)
print(f"{'incident':10s} {'n_FN':>6s} {'%_of_total_FN':>14s} {'incident_size':>14s} {'FN/incident_size':>18s}")
for pid8, items in sorted(fn_by_incident.items(), key=lambda x: -len(x[1])):
    full_pid = next(p for p in SAMPLE_PASS_IDS if p.startswith(pid8))
    isize = incident_event_counts[full_pid]
    print(f"{pid8:10s} {len(items):6d} {100*len(items)/total_fn:13.1f}% {isize:14d} {len(items)/isize:18.4f}")

print(f"\nWorst incident's share of total FNs: "
      f"{100*max(len(v) for v in fn_by_incident.values())/total_fn:.1f}%")

print("\n" + "=" * 90)
print("FN BREAKDOWN BY TRUE TECHNIQUE")
print("=" * 90)
fn_by_tech = Counter(true_tech for _, true_tech, _ in fn_nodes)
for tech, cnt in fn_by_tech.most_common():
    print(f"  {tech:12s}: {cnt:4d}  ({100*cnt/total_fn:.1f}%)")

print("\n" + "=" * 90)
print("FN BREAKDOWN BY not_predicted vs unresolved")
print("=" * 90)
fn_by_reason = Counter(reason for _, _, reason in fn_nodes)
print(dict(fn_by_reason))
