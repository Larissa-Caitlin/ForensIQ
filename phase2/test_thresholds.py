import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import pickle
from collections import Counter
from datetime import datetime

MANIFEST_PATH = str(FORENSIQ_ROOT / "phase1/campaign-manifest.jsonl")
FORMAL_IDS_PATH = str(FORENSIQ_ROOT / "phase1/ct-logs-final/formal-pass-ids.json")


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


with open(FORMAL_IDS_PATH) as f:
    formal = json.load(f)
formal_ids = set(formal["full"]) | set(formal["contained"]) | set(formal["recon"])

with open(MANIFEST_PATH) as f:
    manifest_lines = f.readlines()

windows = []  # (pass_id, incident_type, technique, start_dt, end_dt)
for line in manifest_lines:
    rec = json.loads(line)
    if rec.get("event") == "pass_end" and rec.get("pass_id") in formal_ids:
        for t in rec["results"]:
            windows.append((
                rec["pass_id"], rec["incident_type"], t["technique"],
                parse_ts(t["detonate_start_utc"]), parse_ts(t["detonate_end_utc"])
            ))


def lookup_window(et):
    for pass_id, itype, tech, s, e in windows:
        if s <= et <= e:
            return (pass_id, tech)
    return None  # falls outside any known detonate window (dwell delay / inter-pass gap / background)


with open(str(FORENSIQ_ROOT / "phase2/_events_cache.pkl"), "rb") as f:
    events = pickle.load(f)  # (file_ts_rank, fname, idx, eventTime_dt, rec)

# Known SSM-polling burst window for pass c6e353d0 (from Phase 1 collapse)
POLLING_PASS_ID = "c6e353d0-25cc-4aa4-b78d-fc4908958b9b"

CANDIDATES = {
    "conservative (7s, ~p90)": 7,
    "moderate (25s, sits in the valley)": 25,
    "aggressive (120s, INSIDE the dwell-delay shoulder — expected to be risky)": 120,
}

for label, threshold in CANDIDATES.items():
    print(f"\n{'='*80}\nCANDIDATE: {label} -> threshold={threshold}s\n{'='*80}")

    # group into pseudo-sessions
    sessions = []
    current = [events[0]]
    for i in range(1, len(events)):
        gap = abs((events[i][3] - events[i-1][3]).total_seconds())
        if gap <= threshold:
            current.append(events[i])
        else:
            sessions.append(current)
            current = [events[i]]
    sessions.append(current)

    sizes = [len(s) for s in sessions]
    singleton_count = sum(1 for s in sizes if s == 1)
    multi_count = sum(1 for s in sizes if s > 1)
    print(f"Pseudo-sessions: {len(sessions)} total | {singleton_count} singleton | {multi_count} multi-event")
    print(f"Largest pseudo-session: {max(sizes)} events")
    print(f"Size distribution (top 10 largest): {sorted(sizes, reverse=True)[:10]}")

    # check pass-boundary crossing: does any pseudo-session's events map to >1 distinct pass_id?
    cross_pass_sessions = 0
    cross_technique_sessions = 0
    example_cross_pass = None
    example_cross_technique = None
    for s in sessions:
        if len(s) < 2:
            continue
        pass_ids_seen = set()
        tech_seen = set()
        for _, _, _, et, rec in s:
            w = lookup_window(et)
            if w:
                pass_ids_seen.add(w[0])
                tech_seen.add((w[0], w[1]))
        if len(pass_ids_seen) > 1:
            cross_pass_sessions += 1
            if example_cross_pass is None:
                example_cross_pass = (s, pass_ids_seen)
        elif len(tech_seen) > 1:
            cross_technique_sessions += 1
            if example_cross_technique is None:
                example_cross_technique = (s, tech_seen)

    print(f"Pseudo-sessions spanning >1 PASS (red flag): {cross_pass_sessions}")
    print(f"Pseudo-sessions spanning >1 TECHNIQUE within same pass: {cross_technique_sessions}")

    if example_cross_pass:
        s, pids = example_cross_pass
        print(f"  Example cross-PASS session: {len(s)} events, spans pass_ids: {[p[:8] for p in pids]}")
        print(f"    first event: {s[0][3]} {s[0][4].get('eventName')}")
        print(f"    last event:  {s[-1][3]} {s[-1][4].get('eventName')}")

    if example_cross_technique:
        s, techs = example_cross_technique
        print(f"  Example cross-TECHNIQUE session: {len(s)} events, spans: {[(p[:8],t) for p,t in techs]}")

    # check the known SSM-polling burst specifically: find every pseudo-session
    # that contains at least one DescribeInstanceInformation event from the
    # c6e353d0 pass, and report its size
    polling_session_sizes = []
    for s in sessions:
        has_polling_event = any(
            rec.get("eventName") == "DescribeInstanceInformation"
            and lookup_window(et) is not None
            and lookup_window(et)[0] == POLLING_PASS_ID
            for _, _, _, et, rec in s
        )
        if has_polling_event:
            polling_session_sizes.append(len(s))
    print(f"  Pseudo-sessions containing c6e353d0 SSM-polling events: {len(polling_session_sizes)}, sizes: {sorted(polling_session_sizes, reverse=True)}")
