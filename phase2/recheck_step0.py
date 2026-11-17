import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys
sys.path.insert(0, str(FORENSIQ_ROOT / "phase2"))
import normalize
from pathlib import Path
from datetime import datetime

TARGET_ARN = "arn:aws:iam::475554723963:user/forensiq-dev"
INPUT_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


print("Running discover_and_order_files() + load_records_in_order() from the "
      "ACTUAL normalize.py (post-fix)...", file=sys.stderr)

files_by_region = normalize.discover_and_order_files(INPUT_DIR)
print(f"Files by region: { {r: len(v) for r, v in files_by_region.items()} }")

records_in_order, tie_fallback_count = normalize.load_records_in_order(files_by_region)
print(f"Total records: {len(records_in_order)}")
print(f"Cross-region eventTime tie fallbacks: {tie_fallback_count}")

# extract forensiq-dev events in the new correct order
fd_events = []
for rec, ordering_key, source_ref in records_in_order:
    ui = rec.get("userIdentity", {})
    if ui.get("arn") == TARGET_ARN:
        fd_events.append((ordering_key, parse_ts(rec["eventTime"]), rec))

print(f"\nforensiq-dev events (new order): {len(fd_events)}")

gaps_signed = []
for i in range(len(fd_events) - 1):
    t1 = fd_events[i][1]
    t2 = fd_events[i + 1][1]
    gaps_signed.append((t2 - t1).total_seconds())

negative = [g for g in gaps_signed if g < 0]
print(f"Negative gaps: {len(negative)} / {len(gaps_signed)} ({100*len(negative)/len(gaps_signed):.2f}%)")

def pct(data, p):
    s = sorted(data)
    if not s:
        return None
    idx = min(int(len(s) * p / 100), len(s) - 1)
    return s[idx]

abs_gaps = [abs(g) for g in gaps_signed]
print("\n=== Percentile table (abs gap, seconds) - full distribution, post-fix ===")
for p in (0, 10, 25, 50, 75, 90, 95, 99, 99.9, 100):
    print(f"  p{p}: {pct(abs_gaps, p):.1f}s")

if negative:
    neg_abs = [abs(g) for g in negative]
    print("\n=== Magnitude distribution of REMAINING negative gaps ===")
    for p in (0, 10, 25, 50, 75, 90, 95, 99, 100):
        print(f"  p{p}: {pct(neg_abs, p):.1f}s")
    print(f"  max: {max(neg_abs):.1f}s")

    over_25 = [g for g in neg_abs if g > 25]
    print(f"\nRemaining negative gaps exceeding 25s: {len(over_25)}")

    # same-region vs cross-region breakdown of the remaining >25s ones
    if over_25:
        # need to re-walk to find region pairs for the specific >25s negative gaps
        idx_map = []
        for i in range(len(fd_events) - 1):
            g = gaps_signed[i]
            if g < 0 and abs(g) > 25:
                r1 = fd_events[i][2].get("awsRegion")
                r2 = fd_events[i+1][2].get("awsRegion")
                idx_map.append((r1, r2, abs(g)))
        same = sum(1 for r1, r2, g in idx_map if r1 == r2)
        cross = len(idx_map) - same
        print(f"  same-region: {same}, cross-region: {cross}")
        for r1, r2, g in idx_map[:20]:
            print(f"    {r1} -> {r2}: {g:.0f}s")
else:
    print("\nNo negative gaps remain at all.")

# save cache for potential downstream use
import pickle
with open(str(FORENSIQ_ROOT / "phase2/_events_cache_v2.pkl"), "wb") as f:
    pickle.dump(fd_events, f)
print("\nSaved corrected events cache.")
