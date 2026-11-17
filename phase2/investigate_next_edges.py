import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import glob
import os
import re
from collections import defaultdict, Counter
from datetime import datetime

LOG_DIR = str(FORENSIQ_ROOT / "phase1/ct-logs-final")

CT_FILENAME_RE = re.compile(
    r"^\d+_CloudTrail(?:-Digest)?_[a-z0-9-]+_(\d{8}T\d{4}Z)_[A-Za-z0-9]+\.json\.gz$"
)


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


files = [Path for Path in glob.glob(os.path.join(LOG_DIR, "*.json.gz"))]
files.sort(key=lambda p: (CT_FILENAME_RE.match(os.path.basename(p)).group(1), os.path.basename(p))
           if CT_FILENAME_RE.match(os.path.basename(p)) else (os.path.basename(p),))

records_in_order = []
for file_ts_rank, path in enumerate(files):
    fname = os.path.basename(path)
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            payload = json.load(f)
    except Exception:
        continue
    for idx, rec in enumerate(payload.get("Records", [])):
        records_in_order.append((rec, (file_ts_rank, fname, idx)))

print(f"Total records loaded: {len(records_in_order)}")

has_session_context = 0
is_console_login_no_ctx = 0
fallback_no_session = 0
fallback_by_principal = defaultdict(list)

for rec, ordering_key in records_in_order:
    user_identity = rec.get("userIdentity", {})
    principal_arn = user_identity.get("arn")
    event_name = rec.get("eventName", "")
    session_ctx = user_identity.get("sessionContext")

    if session_ctx:
        has_session_context += 1
    elif event_name == "ConsoleLogin":
        is_console_login_no_ctx += 1
    else:
        fallback_no_session += 1
        fallback_by_principal[principal_arn].append((rec, ordering_key))

print(f"\n=== ISSUED_IN edge coverage (has sessionContext) ===")
print(f"has sessionContext (-> ISSUED_IN): {has_session_context}")
print(f"ConsoleLogin, no sessionContext (-> CREATES): {is_console_login_no_ctx}")
print(f"NEITHER (-> fallback principal_arn grouping for NEXT): {fallback_no_session}")
print(f"Total: {has_session_context + is_console_login_no_ctx + fallback_no_session}")

print(f"\n=== fallback bucket: distinct principal_arns involved ===")
for arn, items in sorted(fallback_by_principal.items(), key=lambda x: -len(x[1])):
    print(f"  {arn}: {len(items)} events")

# --- show example NEXT chains for the fallback bucket, sorted by ordering_key ---
print(f"\n=== EXAMPLE fallback NEXT chains (first principal, chronological) ===")
for arn, items in sorted(fallback_by_principal.items(), key=lambda x: -len(x[1]))[:1]:
    items_sorted = sorted(items, key=lambda x: x[1])
    print(f"Principal: {arn} ({len(items_sorted)} events)")
    for rec, ok in items_sorted[:40]:
        et = rec.get("eventTime")
        en = rec.get("eventName")
        es = rec.get("eventSource")
        ua = (rec.get("userAgent") or "")[:40]
        print(f"  {et} | {en:35s} | {es:25s} | UA: {ua}")

# Check for large time gaps within a single principal's fallback sequence
# (a NEXT chain spanning a huge gap is a strong "garbage" signal)
print(f"\n=== gap analysis: time gaps between consecutive fallback events per principal ===")
for arn, items in sorted(fallback_by_principal.items(), key=lambda x: -len(x[1])):
    items_sorted = sorted(items, key=lambda x: x[1])
    if len(items_sorted) < 2:
        continue
    gaps = []
    for i in range(len(items_sorted) - 1):
        t1 = parse_ts(items_sorted[i][0]["eventTime"])
        t2 = parse_ts(items_sorted[i + 1][0]["eventTime"])
        gaps.append((t2 - t1).total_seconds())
    max_gap = max(gaps)
    min_gap = min(gaps)
    avg_gap = sum(gaps) / len(gaps)
    huge_gaps = sum(1 for g in gaps if g > 3600)
    print(f"  {arn}: {len(items_sorted)} events, {len(gaps)} NEXT edges would be created, "
          f"min_gap={min_gap:.0f}s max_gap={max_gap:.0f}s avg_gap={avg_gap:.0f}s huge_gaps(>1h)={huge_gaps}")
