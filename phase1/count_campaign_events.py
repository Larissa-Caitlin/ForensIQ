import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import glob
import os
from datetime import datetime
from collections import Counter, defaultdict

MANIFEST_PATH = str(FORENSIQ_ROOT / "phase1/campaign-manifest.jsonl")
LOG_DIRS = [str(FORENSIQ_ROOT / "phase1/ct-logs-final")]
CAMPAIGN_START = "2026-08-10T04:38:00Z"
CAMPAIGN_END = "2026-08-12T04:37:00Z"


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


campaign_start_dt = parse_ts(CAMPAIGN_START)
campaign_end_dt = parse_ts(CAMPAIGN_END)

# --- Step 1: build list of genuine passes and their per-technique detonate windows ---
with open(MANIFEST_PATH) as f:
    manifest_lines = f.readlines()

genuine_windows = []  # list of (incident_type, pass_id, technique, start_dt, end_dt)
disqualified_pass_ids = set()

# First pass: find all pass_end events, determine genuine vs not
pass_ends = []
for line in manifest_lines:
    rec = json.loads(line)
    if rec.get("event") == "pass_end" and rec.get("incident_type") in ("full", "contained", "recon"):
        pass_ends.append(rec)

with open(str(FORENSIQ_ROOT / "phase1/ct-logs-final/formal-pass-ids.json")) as f:
    FORMAL_PASS_IDS = json.load(f)
ALL_FORMAL_IDS = set(FORMAL_PASS_IDS["full"]) | set(FORMAL_PASS_IDS["contained"]) | set(FORMAL_PASS_IDS["recon"])

for rec in pass_ends:
    if rec["pass_id"] not in ALL_FORMAL_IDS:
        continue  # not one of the 24 formal passes (pilot/exploratory/disqualified)
    is_genuine = all(t["detonate_ok"] for t in rec["results"])
    if not is_genuine:
        disqualified_pass_ids.add(rec["pass_id"])
        continue
    for t in rec["results"]:
        start_dt = parse_ts(t["detonate_start_utc"])
        end_dt = parse_ts(t["detonate_end_utc"])
        genuine_windows.append((rec["incident_type"], rec["pass_id"], t["technique"], start_dt, end_dt))

print(f"Genuine passes found: {len({(w[0], w[1]) for w in genuine_windows})}")
print(f"Disqualified passes excluded: {len(disqualified_pass_ids)}")
print(f"Total genuine technique-detonate windows: {len(genuine_windows)}")
print()

# --- Step 2: load all CloudTrail records with userAgent containing stratus-red-team ---
all_records = []
for d in LOG_DIRS:
    for path in sorted(glob.glob(os.path.join(d, "*.json.gz"))):
        try:
            with gzip.open(path, "rt", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        for r in data.get("Records", []):
            ua = r.get("userAgent", "") or ""
            if "stratus-red-team" not in ua:
                continue
            try:
                et = parse_ts(r.get("eventTime", ""))
            except ValueError:
                continue
            if not (campaign_start_dt <= et <= campaign_end_dt):
                continue
            all_records.append((et, r))

print(f"Total stratus-red-team-tagged events in campaign window (both regions): {len(all_records)}")
print()

# --- Step 3: cross-reference each event against genuine windows ---
matched_events = []
for et, r in all_records:
    for incident_type, pass_id, technique, start_dt, end_dt in genuine_windows:
        if start_dt <= et <= end_dt:
            matched_events.append((incident_type, pass_id, technique, r))
            break  # count each event once, against the first matching window

by_type = Counter(m[0] for m in matched_events)
by_type_technique = defaultdict(Counter)
by_type_eventname = defaultdict(Counter)
for incident_type, pass_id, technique, r in matched_events:
    by_type_technique[incident_type][technique] += 1
    by_type_eventname[incident_type][r.get("eventName")] += 1

print("=== TOTAL GENUINE EVENTS (matched to a genuine pass's detonate window) ===")
print(sum(by_type.values()))
print()
print("=== BREAKDOWN BY INCIDENT TYPE ===")
for t in ("full", "contained", "recon"):
    print(f"{t}: {by_type[t]} events")
print()
print("=== BREAKDOWN BY INCIDENT TYPE + TECHNIQUE ===")
for t in ("full", "contained", "recon"):
    for tech, count in by_type_technique[t].most_common():
        print(f"  {t} / {tech}: {count}")
print()
print("=== BREAKDOWN BY INCIDENT TYPE + eventName (top 10 each) ===")
for t in ("full", "contained", "recon"):
    print(f"-- {t} --")
    for name, count in by_type_eventname[t].most_common(10):
        print(f"  {name}: {count}")

# Save full detail
out = {
    "campaign_window": {"start": CAMPAIGN_START, "end": CAMPAIGN_END},
    "genuine_passes_count": len({(w[0], w[1]) for w in genuine_windows}),
    "disqualified_passes_excluded": len(disqualified_pass_ids),
    "total_genuine_events": sum(by_type.values()),
    "by_incident_type": dict(by_type),
    "by_incident_type_technique": {t: dict(c) for t, c in by_type_technique.items()},
    "by_incident_type_eventname": {t: dict(c) for t, c in by_type_eventname.items()},
}
with open(str(FORENSIQ_ROOT / "phase1/ct-logs-final/campaign-cloudtrail-summary-formal24.json"), "w") as f:
    json.dump(out, f, indent=2)
print("\nSaved to phase1\\ct-logs-final\\campaign-cloudtrail-summary-formal24.json")
