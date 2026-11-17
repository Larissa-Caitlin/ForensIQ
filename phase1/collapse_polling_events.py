import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import glob
import os
from datetime import datetime

def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")

LOG_DIR = str(FORENSIQ_ROOT / "phase1/ct-logs-final")
PASS_ID = "c6e353d0-25cc-4aa4-b78d-fc4908958b9b"
TECHNIQUE = "aws.discovery.ec2-enumerate-from-instance"
start_dt = parse_ts("2026-08-12T03:14:47Z")
end_dt = parse_ts("2026-08-12T03:40:45Z")

GAP_THRESHOLD_SECONDS = 5  # consecutive DIE calls within this gap are one polling run

# --- load all stratus-red-team events in this pass's technique window ---
window_events = []
for path in glob.glob(os.path.join(LOG_DIR, "*.json.gz")):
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
        if start_dt <= et <= end_dt:
            window_events.append((et, r))

window_events.sort(key=lambda x: x[0])
before_count = len(window_events)

# --- separate DescribeInstanceInformation from everything else ---
die_events = [(et, r) for et, r in window_events if r.get("eventName") == "DescribeInstanceInformation"]
other_events = [(et, r) for et, r in window_events if r.get("eventName") != "DescribeInstanceInformation"]

def identity_key(r):
    ui = r.get("userIdentity", {})
    instance_ids = tuple(
        v for f in r.get("requestParameters", {}).get("filters", []) if f.get("key") == "InstanceIds"
        for v in f.get("values", [])
    )
    return (ui.get("accessKeyId"), instance_ids)

# --- group consecutive DIE events into polling runs ---
runs = []
current_run = []
for et, r in die_events:
    if not current_run:
        current_run = [(et, r)]
        continue
    prev_et, prev_r = current_run[-1]
    same_identity = identity_key(r) == identity_key(prev_r)
    gap = (et - prev_et).total_seconds()
    if same_identity and gap <= GAP_THRESHOLD_SECONDS:
        current_run.append((et, r))
    else:
        runs.append(current_run)
        current_run = [(et, r)]
if current_run:
    runs.append(current_run)

# --- collapse each run into a representative event ---
collapsed = []
for run in runs:
    first_et, first_r = run[0]
    last_et, last_r = run[-1]
    rep = dict(first_r)  # base representative on the first event's full record
    rep["polling_attempts"] = len(run)
    rep["polling_duration_seconds"] = (last_et - first_et).total_seconds()
    rep["_collapsed_from_event_ids"] = [r.get("eventID") for _, r in run]
    collapsed.append((first_et, rep))

after_die_count = len(collapsed)
after_total = len(other_events) + after_die_count

print(f"=== Pass {PASS_ID} / {TECHNIQUE} ===")
print(f"BEFORE: {before_count} total events ({len(die_events)} DescribeInstanceInformation + {len(other_events)} other)")
print(f"AFTER:  {after_total} total events ({after_die_count} collapsed DescribeInstanceInformation representative(s) + {len(other_events)} other, untouched)")
print()
print("=== polling runs detected ===")
for i, run in enumerate(runs, 1):
    first_et, first_r = run[0]
    last_et, last_r = run[-1]
    print(f"Run {i}: {len(run)} attempts, {first_et} -> {last_et} ({(last_et-first_et).total_seconds():.0f}s span)")

print()
print("=== representative event(s) ===")
for et, rep in collapsed:
    print(json.dumps(rep, indent=2, default=str)[:800])
    print("...")

# --- save the collapsed representative events + a manifest of what changed ---
out = {
    "pass_id": PASS_ID,
    "technique": TECHNIQUE,
    "before_total_events": before_count,
    "after_total_events": after_total,
    "before_die_events": len(die_events),
    "after_die_representative_events": after_die_count,
    "gap_threshold_seconds": GAP_THRESHOLD_SECONDS,
    "runs": [
        {
            "polling_attempts": len(run),
            "start": str(run[0][0]),
            "end": str(run[-1][0]),
            "duration_seconds": (run[-1][0] - run[0][0]).total_seconds(),
        }
        for run in runs
    ],
    "representative_events": [rep for _, rep in collapsed],
}
with open(str(FORENSIQ_ROOT / "phase1/ct-logs-final/c6e353d0-polling-collapse.json"), "w") as f:
    json.dump(out, f, indent=2, default=str)
print("\nSaved to phase1\\ct-logs-final\\c6e353d0-polling-collapse.json")
