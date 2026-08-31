import json, gzip, re

with open("_rag_validation_batch_results.json", encoding="utf-8") as f:
    results = json.load(f)

PHASE2_DIR = r"D:\forensiq\phase2\normalized"
PHASE1_DIR = r"D:\forensiq\phase1\ct-logs-final"

event_meta = {}
with open(PHASE2_DIR + r"\nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")


def raw_event_for(node_id):
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    with gzip.open(PHASE1_DIR + "\\" + m.group("file"), "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    return records[int(m.group("idx"))]


print(f"{'node':10s} {'event_name':24s} {'true_label':10s} {'RAG said':10s} {'identity.type':12s} {'role/user name'}")
for r in results:
    if r.get("from_cache"):
        continue  # only inspect distinct real decisions
    ev = raw_event_for(r["node_id"])
    identity = ev.get("userIdentity") or {}
    itype = identity.get("type", "?")
    if itype == "AssumedRole":
        name = (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName", "?")
    else:
        name = identity.get("userName", "?")
    print(f"{r['node_id'][:8]:10s} {r['event_name']:24s} {str(r['true_label']):10s} "
          f"{str(r['raw_classification']):10s} {itype:12s} {name}")
