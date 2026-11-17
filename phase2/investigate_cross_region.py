import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import pickle
import json
import glob
import os
import re
from collections import Counter

CT_FILENAME_RE = re.compile(
    r"^\d+_CloudTrail(?:-Digest)?_[a-z0-9-]+_(\d{8}T\d{4}Z)_[A-Za-z0-9]+\.json\.gz$"
)
LOG_DIR = str(FORENSIQ_ROOT / "phase1/ct-logs-final")

with open(str(FORENSIQ_ROOT / "phase2/_events_cache.pkl"), "rb") as f:
    events = pickle.load(f)  # (file_ts_rank, fname, idx, eventTime_dt, rec), in delivery-order

# --- baseline region distribution across all forensiq-dev events ---
region_counts = Counter(e[4].get("awsRegion") for e in events)
total = len(events)
print("=== Baseline region distribution (all forensiq-dev events) ===")
for region, c in region_counts.most_common():
    print(f"  {region}: {c} ({100*c/total:.1f}%)")

# --- compute signed gaps + region pair for every consecutive pair ---
pairs = []
for i in range(len(events) - 1):
    t1 = events[i][3]
    t2 = events[i + 1][3]
    g = (t2 - t1).total_seconds()
    r1 = events[i][4].get("awsRegion")
    r2 = events[i + 1][4].get("awsRegion")
    pairs.append({
        "idx": i,
        "gap": g,
        "abs_gap": abs(g),
        "region1": r1,
        "region2": r2,
        "same_region": r1 == r2,
        "event1": events[i][4],
        "event2": events[i+1][4],
    })

negative_pairs = [p for p in pairs if p["gap"] < 0]
print(f"\nTotal negative gap pairs: {len(negative_pairs)}")

large_negative = [p for p in negative_pairs if p["abs_gap"] > 25]
small_negative = [p for p in negative_pairs if p["abs_gap"] <= 25]
print(f"Large (>25s magnitude): {len(large_negative)}")
print(f"Small (<=25s magnitude, mostly 1-5s): {len(small_negative)}")

range_60_300 = [p for p in negative_pairs if 60 <= p["abs_gap"] < 300]
print(f"In [60,300)s range specifically: {len(range_60_300)}")


def region_breakdown(label, pset):
    same = sum(1 for p in pset if p["same_region"])
    cross = len(pset) - same
    print(f"\n=== {label} (n={len(pset)}) ===")
    print(f"  same-region: {same} ({100*same/len(pset):.1f}%)" if pset else "  (empty)")
    print(f"  cross-region: {cross} ({100*cross/len(pset):.1f}%)" if pset else "")
    if cross > 0:
        as_then_us = sum(1 for p in pset if not p["same_region"] and p["region1"] == "ap-south-1" and p["region2"] == "us-east-1")
        us_then_as = sum(1 for p in pset if not p["same_region"] and p["region1"] == "us-east-1" and p["region2"] == "ap-south-1")
        other = cross - as_then_us - us_then_as
        print(f"    ap-south-1 -> us-east-1 (delivery order): {as_then_us} ({100*as_then_us/cross:.1f}% of cross)")
        print(f"    us-east-1 -> ap-south-1 (delivery order): {us_then_as} ({100*us_then_as/cross:.1f}% of cross)")
        if other:
            print(f"    other/unknown region combo: {other}")
    return same, cross


# Step 1 + baseline comparison
region_breakdown("ALL negative gaps (baseline for comparison)", negative_pairs)

# Step 2: the 351 large-magnitude ones, with directionality
region_breakdown("LARGE negative gaps (>25s magnitude, n=351 expected)", large_negative)

# the 247 in [60,300)s specifically
region_breakdown("[60,300)s negative gaps specifically (n=247 expected)", range_60_300)

# Step 4: the small (1-5s) ones
small_1_5 = [p for p in negative_pairs if 1 <= p["abs_gap"] < 5]
region_breakdown("SMALL negative gaps (1-5s magnitude, the 86.7% bucket)", small_1_5)

# cross-region share of the FULL (non-negative-gap-filtered) dataset, as the true baseline
all_cross = sum(1 for p in pairs if not p["same_region"])
print(f"\n=== Baseline cross-region share across ALL {len(pairs)} consecutive pairs (not just negative-gap ones) ===")
print(f"  cross-region: {all_cross} ({100*all_cross/len(pairs):.1f}%)")
print(f"  same-region: {len(pairs)-all_cross} ({100*(len(pairs)-all_cross)/len(pairs):.1f}%)")

# --- Step 3: check file discovery/ordering mechanism empirically ---
print("\n\n=== Step 3: file ordering mechanism ===")
files = glob.glob(os.path.join(LOG_DIR, "*.json.gz"))
def sort_key(p):
    fname = os.path.basename(p)
    m = CT_FILENAME_RE.match(fname)
    return (m.group(1), fname)

ordered_files = sorted(files, key=sort_key)

def file_region(fname):
    if "_ap-south-1_" in fname:
        return "ap-south-1"
    if "_us-east-1_" in fname:
        return "us-east-1"
    return "unknown"

ordered_regions = [file_region(os.path.basename(p)) for p in ordered_files]
print(f"Total files in discover_and_order_files() order: {len(ordered_files)}")
print(f"First 20 files' regions in delivery order: {ordered_regions[:20]}")

# count region-switches in the ordered file sequence (adjacent files with different region)
switches = sum(1 for i in range(len(ordered_regions)-1) if ordered_regions[i] != ordered_regions[i+1])
print(f"Region switches between adjacent files in the single sorted sequence: {switches} "
      f"(out of {len(ordered_regions)-1} adjacent file pairs)")
print("If switches > 0, the two regions ARE interleaved into one single delivery-order list, "
      "not processed as two independent per-region streams that get concatenated.")

# show a short real excerpt of the interleaving around a region switch, if any
for i in range(len(ordered_regions)-1):
    if ordered_regions[i] != ordered_regions[i+1]:
        print(f"\nExample interleave point at file index {i}:")
        for j in range(max(0,i-2), min(len(ordered_files), i+3)):
            print(f"  [{j}] {os.path.basename(ordered_files[j])} (region={ordered_regions[j]})")
        break
