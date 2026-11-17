import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import sys, json, gzip, re
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard
sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import compute_held_out_node_ids
sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import lookup, LOOKUP_TABLE


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()

pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["pass_id"] is not None:
                pass_id_by_event[r["event_id"]] = r["pass_id"]
    windows_raw = defaultdict(dict)
    with open(PHASE1_DIR / "campaign-manifest.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            pid = r.get("pass_id")
            if pid is None or pid in held_out_pass_ids:
                continue
            ev = r.get("event")
            if ev == "technique_start":
                windows_raw[(pid, r["technique"])]["start"] = r["utc"]
            elif ev == "technique_end":
                windows_raw[(pid, r["technique"])]["end"] = r["utc"]

technique_windows = defaultdict(list)
for (pid, tech), w in windows_raw.items():
    if "start" in w and "end" in w:
        technique_windows[pid].append((tech, _parse_ts(w["start"]), _parse_ts(w["end"])))

stratus_to_mitre = {}
for cands in LOOKUP_TABLE.values():
    for m in cands:
        stratus_to_mitre.setdefault(m.stratus_technique_id, m.technique_id)

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_meta[r["node_id"]] = r

candidates = []
for node_id, pid in pass_id_by_event.items():
    meta = event_meta.get(node_id)
    if not meta or meta["event_name"] != "GetCallerIdentity":
        continue
    ev_time = _parse_ts(meta["event_time_utc"])
    matches = [t for t, s, e in technique_windows.get(pid, []) if s <= ev_time <= e]
    true_label = stratus_to_mitre[matches[0]] if matches else None
    candidates.append((node_id, pid, true_label, meta))

print(f"Total training GetCallerIdentity events with a pass_id: {len(candidates)}")

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for node_id, pid, tl, meta in candidates:
    mm = REF_PATTERN.match(meta["raw_event_ref"])
    refs_by_file[mm.group("file")].append((node_id, int(mm.group("idx"))))

raw = {}
for fname, entries in refs_by_file.items():
    with gzip.open(PHASE1_DIR / "ct-logs-final" / fname, "rt", encoding="utf-8") as f:
        recs = json.load(f)["Records"]
    for node_id, idx in entries:
        raw[node_id] = recs[idx]

role_by_true_label = defaultdict(Counter)
table_said_t1552_but_wrong = []
for node_id, pid, tl, meta in candidates:
    ev = raw[node_id]
    identity = ev.get("userIdentity") or {}
    role = ""
    if identity.get("type") == "AssumedRole":
        arn = identity.get("arn", "")
        role = arn.split("/")[1] if "/" in arn else arn
        role_by_true_label[tl][role] += 1

    mapping = lookup(ev)
    table_said = mapping.technique_id if mapping else None
    if table_said == "T1552.005" and tl != "T1552.005":
        table_said_t1552_but_wrong.append((node_id, tl, role, meta["event_time_utc"]))

print("\nAssumedRole role names by true technique label:")
for tl, counter in role_by_true_label.items():
    print(f"  true_label={tl}: {dict(counter)}")

print(f"\n{len(table_said_t1552_but_wrong)} nodes where table said T1552.005 but true label differs:")
for node_id, tl, role, et in table_said_t1552_but_wrong[:20]:
    print(f"  node={node_id}  true_label={tl}  role={role}  eventTime={et}")
