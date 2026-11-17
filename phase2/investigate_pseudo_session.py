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
MANIFEST_PATH = str(FORENSIQ_ROOT / "phase1/campaign-manifest.jsonl")
FORMAL_IDS_PATH = str(FORENSIQ_ROOT / "phase1/ct-logs-final/formal-pass-ids.json")
TARGET_ARN = "arn:aws:iam::475554723963:user/forensiq-dev"

CT_FILENAME_RE = re.compile(
    r"^\d+_CloudTrail(?:-Digest)?_[a-z0-9-]+_(\d{8}T\d{4}Z)_[A-Za-z0-9]+\.json\.gz$"
)


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


# --- Step 0: load formal pass windows (per-technique detonate windows) ---
with open(FORMAL_IDS_PATH) as f:
    formal = json.load(f)
formal_ids = set(formal["full"]) | set(formal["contained"]) | set(formal["recon"])

with open(MANIFEST_PATH) as f:
    manifest_lines = f.readlines()

# windows: list of (pass_id, incident_type, technique, start_dt, end_dt)
windows = []
for line in manifest_lines:
    rec = json.loads(line)
    if rec.get("event") == "pass_end" and rec.get("pass_id") in formal_ids:
        for t in rec["results"]:
            windows.append((
                rec["pass_id"], rec["incident_type"], t["technique"],
                parse_ts(t["detonate_start_utc"]), parse_ts(t["detonate_end_utc"])
            ))


def lookup_window(et):
    """Return (pass_id, incident_type, technique) for the window containing et, or None."""
    for pass_id, itype, tech, s, e in windows:
        if s <= et <= e:
            return (pass_id, itype, tech)
    return None


# --- Step 1: load all forensiq-dev events, ordered by the two-level tiebreak ---
files = sorted(
    glob.glob(os.path.join(LOG_DIR, "*.json.gz")),
    key=lambda p: (CT_FILENAME_RE.match(os.path.basename(p)).group(1), os.path.basename(p))
    if CT_FILENAME_RE.match(os.path.basename(p)) else (os.path.basename(p),)
)

events = []
for file_ts_rank, path in enumerate(files):
    fname = os.path.basename(path)
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            payload = json.load(f)
    except Exception:
        continue
    for idx, rec in enumerate(payload.get("Records", [])):
        ui = rec.get("userIdentity", {})
        if ui.get("arn") != TARGET_ARN:
            continue
        try:
            et = parse_ts(rec["eventTime"])
        except (KeyError, ValueError):
            continue
        events.append((file_ts_rank, fname, idx, et, rec))

# sort by the two-level tiebreak (already in this order due to file loop + idx, but be explicit)
events.sort(key=lambda x: (x[0], x[1], x[2]))
print(f"Total forensiq-dev events (two-level tiebreak order): {len(events)}")

# --- Step 2: compute inter-event gaps (signed, then abs for clustering) ---
gaps_signed = []
gaps_abs = []
negative_count = 0
for i in range(len(events) - 1):
    t1 = events[i][3]
    t2 = events[i + 1][3]
    g = (t2 - t1).total_seconds()
    gaps_signed.append(g)
    gaps_abs.append(abs(g))
    if g < 0:
        negative_count += 1

print(f"Negative gaps (out-of-order by eventTime despite delivery-order tiebreak): {negative_count} / {len(gaps_signed)}")

def pct(data, p):
    s = sorted(data)
    idx = int(len(s) * p / 100)
    idx = min(idx, len(s) - 1)
    return s[idx]

print("\n=== Percentile table (abs gap, seconds) ===")
for p in (0, 10, 25, 50, 75, 90, 95, 99, 99.9, 100):
    print(f"  p{p}: {pct(gaps_abs, p):.1f}s")

print(f"\nMean: {sum(gaps_abs)/len(gaps_abs):.1f}s")

# --- Step 3: log-scale histogram to find natural valleys ---
import math
print("\n=== log-scale histogram (abs gap seconds) ===")
bins = [0, 1, 2, 3, 5, 10, 20, 30, 60, 120, 180, 300, 600, 1200, 3600, 7200, 999999999]
bin_labels = []
counts = [0] * (len(bins) - 1)
for g in gaps_abs:
    for i in range(len(bins) - 1):
        if bins[i] <= g < bins[i+1]:
            counts[i] += 1
            break
for i in range(len(bins) - 1):
    lo, hi = bins[i], bins[i+1]
    hi_label = f"{hi}" if hi < 999999999 else "inf"
    bar = "#" * min(counts[i] // 20, 100)
    print(f"  [{lo:6}, {hi_label:>6}) s: {counts[i]:6d}  {bar}")

with open(str(FORENSIQ_ROOT / "phase2/pseudo_session_gap_analysis.json"), "w") as f:
    json.dump({
        "total_events": len(events),
        "total_gaps": len(gaps_abs),
        "negative_gaps": negative_count,
        "percentiles": {str(p): pct(gaps_abs, p) for p in (0,10,25,50,75,90,95,99,99.9,100)},
        "mean": sum(gaps_abs)/len(gaps_abs),
        "histogram_bins": bins,
        "histogram_counts": counts,
    }, f, indent=2)

# stash events for next script
import pickle
with open(str(FORENSIQ_ROOT / "phase2/_events_cache.pkl"), "wb") as f:
    pickle.dump(events, f)
print("\nCached events for threshold analysis.")
