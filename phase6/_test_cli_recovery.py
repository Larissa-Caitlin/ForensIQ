import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from rag_fallback import classify_via_rag_detailed

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))

TEST_NODE_IDS = [
    "4455cbc1-dac0-3195-a4eb-d4e6fa2e301a",
    "4458294e-6511-4f39-beea-dc09719d570e",
]

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in TEST_NODE_IDS:
            event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")


def raw_event_for(node_id):
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    with gzip.open(PHASE1_DIR / m.group("file"), "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    ev = records[int(m.group("idx"))]
    assert ev["eventID"] == node_id
    return ev

for node_id in TEST_NODE_IDS:
    ev = raw_event_for(node_id)
    print(f"Testing node={node_id[:8]} eventName={ev.get('eventName')} ...")
    detail = classify_via_rag_detailed(ev, 0.9, node_id=node_id)
    print(json.dumps({k: detail.get(k) for k in
          ["technique_id", "technique_confidence", "raw_classification", "raw_confidence",
           "rationale", "cost_usd", "duration_ms", "attempts", "error", "from_cache"]}, indent=2))
    print()
