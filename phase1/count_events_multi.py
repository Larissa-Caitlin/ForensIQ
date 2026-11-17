import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import glob
import os
from datetime import datetime
from collections import Counter

DIRS = [str(FORENSIQ_ROOT / "phase1/ct-logs"), str(FORENSIQ_ROOT / "phase1/ct-logs-global")]


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def load_all_records():
    all_records = []
    for d in DIRS:
        for path in sorted(glob.glob(os.path.join(d, "*.json.gz"))):
            with gzip.open(path, "rt", encoding="utf-8") as f:
                data = json.load(f)
                for r in data.get("Records", []):
                    r["_sourceFile"] = os.path.basename(path)
                    r["_sourceDir"] = os.path.basename(d)
                    all_records.append(r)
    return all_records


ALL_RECORDS = load_all_records()
TOTAL_EVENTS = len(ALL_RECORDS)
print(f"Total events scanned (both regions, combined): {TOTAL_EVENTS}")

techniques = [
    ("aws.initial-access.console-login-without-mfa", "2026-08-10T03:55:11Z", "2026-08-10T03:55:25Z",
     "calibration-results-console-login.json"),
    ("aws.credential-access.ec2-steal-instance-credentials", "2026-08-10T04:06:43Z", "2026-08-10T04:07:02Z",
     "calibration-results-steal-credentials.json"),
    ("aws.persistence.iam-create-admin-user", "2026-08-10T04:09:09Z", "2026-08-10T04:09:35Z",
     "calibration-results-create-admin-user.json"),
]

for technique, start_s, end_s, out_name in techniques:
    start_dt = parse_ts(start_s)
    end_dt = parse_ts(end_s)

    filtered = []
    for r in ALL_RECORDS:
        ua = r.get("userAgent", "") or ""
        if "stratus-red-team" not in ua:
            continue
        try:
            et = parse_ts(r.get("eventTime", ""))
        except ValueError:
            continue
        if start_dt <= et <= end_dt:
            filtered.append(r)

    counts = Counter(r.get("eventName") for r in filtered)
    distinct_event_names = sorted(counts.keys())

    result = {
        "technique": technique,
        "detonate_start_utc": start_s,
        "detonate_end_utc": end_s,
        "total_events_in_synced_logs_combined": TOTAL_EVENTS,
        "filtered_detonation_event_count": len(filtered),
        "distinct_event_names": distinct_event_names,
        "event_name_breakdown": dict(counts.most_common()),
        "filtered_events": [
            {
                "eventTime": r.get("eventTime"),
                "eventName": r.get("eventName"),
                "eventSource": r.get("eventSource"),
                "awsRegion": r.get("awsRegion"),
                "userAgent": r.get("userAgent"),
                "sourceIPAddress": r.get("sourceIPAddress"),
                "userIdentity": r.get("userIdentity"),
                "errorCode": r.get("errorCode"),
                "sourceDir": r.get("_sourceDir"),
                "sourceFile": r.get("_sourceFile"),
            }
            for r in filtered
        ],
    }

    out_path = os.path.join(str(FORENSIQ_ROOT / "phase1"), out_name)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print()
    print(f"=== {technique} ===")
    print(f"Filtered detonation events: {len(filtered)}")
    print(f"Breakdown: {dict(counts.most_common())}")
    print(f"Saved to {out_path}")
