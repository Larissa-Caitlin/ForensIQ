import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json, gzip, re

node_id = "d48207ae-d199-48c1-8079-c9dac6411bcc"
PHASE2_DIR = str(FORENSIQ_ROOT / "phase2/normalized")
PHASE1_DIR = str(FORENSIQ_ROOT / "phase1/ct-logs-final")

target = None
with open(PHASE2_DIR + r"\nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] == node_id:
            target = r
            break

print("raw_event_ref:", target["raw_event_ref"])
print("event_time_utc:", target["event_time_utc"])

m = re.match(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$", target["raw_event_ref"])
with gzip.open(PHASE1_DIR + "\\" + m.group("file"), "rt", encoding="utf-8") as f:
    records = json.load(f)["Records"]
event = records[int(m.group("idx"))]
print(json.dumps(event.get("userIdentity"), indent=2))
print()
print("eventName:", event.get("eventName"), " eventSource:", event.get("eventSource"))
