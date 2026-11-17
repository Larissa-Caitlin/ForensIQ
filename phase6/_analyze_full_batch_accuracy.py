import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
from collections import defaultdict
from pathlib import Path

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

with open(str(FORENSIQ_ROOT / "phase6/_rag_full_batch_checkpoint.jsonl"), encoding="utf-8") as f:
    lines = f.readlines()

# Dedupe by node_id, keep-latest-by-file-position (see _analyze_full_batch.py
# for why: append-only checkpoint means a retried node has 2+ lines).
latest_idx = {}
for i, line in enumerate(lines):
    line = line.strip()
    if not line:
        continue
    latest_idx[json.loads(line)["node_id"]] = i
results = [json.loads(lines[i]) for i in sorted(latest_idx.values())]
print(f"Total lines: {len(lines)}  Distinct node_ids (deduped, keep-latest): {len(results)}")

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
_raw_cache = {}


def raw_event_for(node_id):
    if node_id in _raw_cache:
        return _raw_cache[node_id]
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    with gzip.open(PHASE1_DIR / m.group("file"), "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    ev = records[int(m.group("idx"))]
    _raw_cache[node_id] = ev
    return ev


IDENTITY_SIGNATURE_BY_TECHNIQUE = {
    "T1580": "stratus-red-team-ec2-enumerate-role",
    "T1552.005": "stratus-red-team-ec2-steal-credentials-role",
}


def identity_matches_technique(event, technique_id):
    required_role = IDENTITY_SIGNATURE_BY_TECHNIQUE.get(technique_id)
    if required_role is None:
        return True
    identity = event.get("userIdentity") or {}
    if identity.get("type") != "AssumedRole":
        return False
    role_name = (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName", "")
    return role_name == required_role


by_label = defaultdict(list)
for r in results:
    by_label[r["true_label"]].append(r)

print(f"{'label':12s} {'n':>5s} {'hardfail':>9s} {'raw_correct':>12s} {'raw_acc*':>9s}  |  "
      f"{'n_filt':>7s} {'filt_correct':>13s} {'filt_acc*':>10s}")
print("(* accuracy computed over NON-hard-failure rows only -- hard failures got no classification attempt outcome)")

overall_raw_n = overall_raw_correct = 0
overall_filt_n = overall_filt_correct = 0
overall_hardfail = 0

for label in ["T1078.004", "T1552.005", "T1580", "T1485", "UNLABELED"]:
    rows = by_label.get(label, [])
    if not rows:
        continue
    n = len(rows)
    hardfail_rows = [r for r in rows if r.get("error")]
    n_hardfail = len(hardfail_rows)
    scoreable_rows = [r for r in rows if not r.get("error")]
    overall_hardfail += n_hardfail

    if label == "UNLABELED":
        raw_correct = sum(1 for r in scoreable_rows if r["technique_id"] is None)
        raw_acc = raw_correct / len(scoreable_rows) if scoreable_rows else None
        acc_str = f"{raw_acc:.3f}" if raw_acc is not None else "n/a"
        print(f"{label:12s} {n:5d} {n_hardfail:9d} {raw_correct:12d} {acc_str:>9s}  |  "
              f"{'--':>7s} {'--':>13s} {'--':>10s}   (n scoreable={len(scoreable_rows)}; "
              f"accuracy = correct-abstention rate)")
        overall_raw_n += len(scoreable_rows)
        overall_raw_correct += raw_correct
        continue

    raw_correct = sum(1 for r in scoreable_rows if r["technique_id"] == label)
    raw_acc = raw_correct / len(scoreable_rows) if scoreable_rows else None

    filt_rows = [r for r in scoreable_rows if identity_matches_technique(raw_event_for(r["node_id"]), label)]
    n_filt = len(filt_rows)
    filt_correct = sum(1 for r in filt_rows if r["technique_id"] == label)
    filt_acc = (filt_correct / n_filt) if n_filt else None

    raw_acc_str = f"{raw_acc:.3f}" if raw_acc is not None else "n/a"
    filt_acc_str = f"{filt_acc:.3f}" if filt_acc is not None else "n/a"
    print(f"{label:12s} {n:5d} {n_hardfail:9d} {raw_correct:12d} {raw_acc_str:>9s}  |  "
          f"{n_filt:7d} {filt_correct:13d} {filt_acc_str:>10s}   (n scoreable={len(scoreable_rows)})")

    overall_raw_n += len(scoreable_rows)
    overall_raw_correct += raw_correct
    overall_filt_n += n_filt
    overall_filt_correct += filt_correct

print(f"\nTotal hard failures across all labels: {overall_hardfail}")
print(f"Overall RAW (technique labels only, scoreable rows): n={overall_raw_n - len(by_label.get('UNLABELED', [])) + sum(1 for r in by_label.get('UNLABELED', []) if not r.get('error'))} ...")
techlabels = ["T1078.004", "T1552.005", "T1580", "T1485"]
tech_n = sum(len([r for r in by_label.get(l, []) if not r.get("error")]) for l in techlabels)
tech_correct = sum(1 for l in techlabels for r in by_label.get(l, []) if not r.get("error") and r["technique_id"] == l)
print(f"Overall RAW accuracy (T1078.004+T1552.005+T1580+T1485 only): n={tech_n}  correct={tech_correct}  "
      f"acc={tech_correct/tech_n if tech_n else None}")
print(f"Overall IDENTITY-FILTERED accuracy: n={overall_filt_n}  correct={overall_filt_correct}  "
      f"acc={overall_filt_correct/overall_filt_n if overall_filt_n else None}")

false_positives_on_unlabeled = [r for r in by_label.get("UNLABELED", []) if not r.get("error") and r["technique_id"] is not None]
print(f"\nFalse technique assignments on UNLABELED (background) nodes: "
      f"{len(false_positives_on_unlabeled)} / {len([r for r in by_label.get('UNLABELED', []) if not r.get('error')])} scoreable")
for r in false_positives_on_unlabeled:
    print(f"  node={r['node_id'][:8]}  eventName={r['event_name']}  -> {r['technique_id']} (conf={r['raw_confidence']})")
