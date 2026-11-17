import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import glob
import os
import sys
from datetime import datetime

LOG_DIR = str(FORENSIQ_ROOT / "phase1/ct-logs")


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def run(detonate_start, detonate_end, out_path, technique):
    start_dt = parse_ts(detonate_start)
    end_dt = parse_ts(detonate_end)

    all_records = []
    for path in sorted(glob.glob(os.path.join(LOG_DIR, "*.json.gz"))):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
            for r in data.get("Records", []):
                r["_sourceFile"] = os.path.basename(path)
                all_records.append(r)

    total_events = len(all_records)

    filtered = []
    for r in all_records:
        user_agent = r.get("userAgent", "") or ""
        event_time_str = r.get("eventTime", "")
        if "stratus-red-team" not in user_agent:
            continue
        try:
            event_dt = parse_ts(event_time_str)
        except ValueError:
            continue
        if start_dt <= event_dt <= end_dt:
            filtered.append(r)

    distinct_event_names = sorted({r.get("eventName") for r in filtered})

    result = {
        "technique": technique,
        "detonate_start_utc": detonate_start,
        "detonate_end_utc": detonate_end,
        "total_events_in_synced_logs": total_events,
        "filtered_detonation_event_count": len(filtered),
        "distinct_event_names": distinct_event_names,
        "filtered_events": [
            {
                "eventTime": r.get("eventTime"),
                "eventName": r.get("eventName"),
                "eventSource": r.get("eventSource"),
                "awsRegion": r.get("awsRegion"),
                "userAgent": r.get("userAgent"),
                "sourceIPAddress": r.get("sourceIPAddress"),
                "userIdentity": r.get("userIdentity"),
                "requestParameters": r.get("requestParameters"),
                "errorCode": r.get("errorCode"),
                "sourceFile": r.get("_sourceFile"),
            }
            for r in filtered
        ],
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print(f"Total events in synced logs: {total_events}")
    print(f"Filtered detonation-only events: {len(filtered)}")
    print(f"Distinct eventName values: {distinct_event_names}")
    print(f"Saved to {out_path}")


if __name__ == "__main__":
    start = sys.argv[1]
    end = sys.argv[2]
    out = sys.argv[3]
    technique = sys.argv[4]
    run(start, end, out, technique)
