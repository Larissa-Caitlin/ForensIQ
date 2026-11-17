"""One-off investigation (not a deliverable) to size incident rollouts
before proposing PPO architecture/training design. Uses only
formal-pass-ids.json (tier metadata, not ground_truth.jsonl or
campaign-manifest.jsonl) plus reward.py's existing guarded interface."""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase4"))
from reward import RewardComputer

NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


with open(str(FORENSIQ_ROOT / "phase1/ct-logs-final/formal-pass-ids.json"), encoding="utf-8") as f:
    tier_map_raw = json.load(f)
tier_by_pass = {}
for tier, ids in tier_map_raw.items():
    for pid in ids:
        tier_by_pass[pid] = tier
print(f"Tiers: {[(t, len(ids)) for t, ids in tier_map_raw.items()]}, total {len(tier_by_pass)}")

rc = RewardComputer()
events_by_pass = rc.events_by_pass_id()
print(f"Pass_ids with >=1 labeled event: {len(events_by_pass)}")

event_time = {}
with open(NORM_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] not in event_time:
            event_time[r["node_id"]] = parse_ts(r["event_time_utc"])

all_ids_sorted = sorted(event_time.keys(), key=lambda n: event_time[n])
all_times_sorted = [event_time[n] for n in all_ids_sorted]

import bisect
print(f"\n{'pass_id':38s} {'tier':10s} {'n_pos':>6s} {'span_sec':>10s} {'n_in_window':>12s}")
window_sizes = []
for pid in sorted(tier_by_pass.keys()):
    pos_events = events_by_pass.get(pid, [])
    tier = tier_by_pass[pid]
    if not pos_events:
        print(f"{pid:38s} {tier:10s} {0:6d} {'n/a':>10s} {'n/a':>12s}")
        continue
    times = [event_time[e] for e in pos_events]
    tmin, tmax = min(times), max(times)
    span = (tmax - tmin).total_seconds()
    lo = bisect.bisect_left(all_times_sorted, tmin)
    hi = bisect.bisect_right(all_times_sorted, tmax)
    n_in_window = hi - lo
    window_sizes.append(n_in_window)
    print(f"{pid:38s} {tier:10s} {len(pos_events):6d} {span:10.0f} {n_in_window:12d}")

print(f"\nWindow size stats: min={min(window_sizes)} max={max(window_sizes)} "
      f"mean={sum(window_sizes)/len(window_sizes):.0f} total_if_all_used={sum(window_sizes)}")
