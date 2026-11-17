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

with open(str(FORENSIQ_ROOT / "phase6/_rag_intermediate_batch_checkpoint.jsonl.full_backup"), encoding="utf-8") as f:
    results = [json.loads(line) for line in f]

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")


def raw_event_for(node_id):
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    with gzip.open(PHASE1_DIR / m.group("file"), "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    return records[int(m.group("idx"))]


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

print(f"{'label':12s} {'n':>4s} {'raw_correct':>12s} {'raw_acc':>8s}  |  "
      f"{'n_filt':>7s} {'filt_correct':>13s} {'filt_acc':>9s}  {'n_excluded':>11s}")

overall_raw_n = overall_raw_correct = 0
overall_filt_n = overall_filt_correct = 0

for label in ["T1078.004", "T1552.005", "T1580", "T1485", "UNLABELED"]:
    rows = by_label.get(label, [])
    if not rows:
        continue
    n = len(rows)
    if label == "UNLABELED":
        # "correct" here = correctly abstained (technique_id is None)
        raw_correct = sum(1 for r in rows if r["technique_id"] is None)
        raw_acc = raw_correct / n
        print(f"{label:12s} {n:4d} {raw_correct:12d} {raw_acc:8.3f}  |  "
              f"{'--':>7s} {'--':>13s} {'--':>9s}  {'--':>11s}   (accuracy = correct abstention rate)")
        overall_raw_n += n
        overall_raw_correct += raw_correct
        continue

    raw_correct = sum(1 for r in rows if r["technique_id"] == label)
    raw_acc = raw_correct / n

    filt_rows = [r for r in rows if identity_matches_technique(raw_event_for(r["node_id"]), label)]
    n_filt = len(filt_rows)
    filt_correct = sum(1 for r in filt_rows if r["technique_id"] == label)
    filt_acc = (filt_correct / n_filt) if n_filt else None
    n_excluded = n - n_filt

    filt_acc_str = f"{filt_acc:.3f}" if filt_acc is not None else "n/a"
    print(f"{label:12s} {n:4d} {raw_correct:12d} {raw_acc:8.3f}  |  "
          f"{n_filt:7d} {filt_correct:13d} {filt_acc_str:>9s}  {n_excluded:11d}")

    overall_raw_n += n
    overall_raw_correct += raw_correct
    overall_filt_n += n_filt
    overall_filt_correct += filt_correct

print(f"\nOverall (T1078.004+T1552.005+T1580+T1485, technique-matching only, "
      f"UNLABELED reported separately above):")
print(f"  RAW:      n={overall_raw_n - len(by_label.get('UNLABELED', []))}  "
      f"correct={overall_raw_correct - sum(1 for r in by_label.get('UNLABELED', []) if r['technique_id'] is None)}")
print(f"  FILTERED: n={overall_filt_n}  correct={overall_filt_correct}  "
      f"accuracy={overall_filt_correct/overall_filt_n if overall_filt_n else None}")

# also: among ALL technique_id assignments RAG made (regardless of true
# label), how many were on UNLABELED nodes (false positives on background)?
false_positives_on_unlabeled = [r for r in by_label.get("UNLABELED", []) if r["technique_id"] is not None]
print(f"\nFalse technique assignments on UNLABELED (background) nodes: "
      f"{len(false_positives_on_unlabeled)} / {len(by_label.get('UNLABELED', []))}")
for r in false_positives_on_unlabeled:
    print(f"  node={r['node_id'][:8]}  eventName={r['event_name']}  -> {r['technique_id']} "
          f"(conf={r['raw_confidence']})")
