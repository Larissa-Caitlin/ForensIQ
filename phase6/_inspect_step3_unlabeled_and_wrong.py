"""
Follow-up investigation on Step 3's output, requested by the user:
1. Break down the deterministic resolutions on UNLABELED nodes (no true
   technique via the campaign-manifest.jsonl oracle join) by technique_id
   and by the specific (eventSource, eventName) table entry that matched,
   at each of the three sensitivity thresholds (0.60/0.70/0.80). Purpose:
   check whether the broad PutObject/T1485 entry or the (structurally
   unconditional, no explicit predicate) T1580 discovery entries are
   responsible -- both were flagged in the table's own comments as relying
   on upstream gating (node confidence / not being flagged at all) rather
   than their own predicate to avoid false claims on background traffic.
2. For the "wrong/unverifiable" sensitivity bucket, split into genuinely
   VERIFIED WRONG (true_label exists and differs from the resolved
   technique_id) vs UNVERIFIABLE (no true_label at all) -- at each
   threshold, for every flagged node, not just a summary count.
Read-only. Does not modify mitre_lookup_table.py, fallback_trigger.py, or
any checkpoint.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import HeteroConv, SAGEConv, MessagePassing

sys.path.insert(0, str(FORENSIQ_ROOT / "phase3"))
from ground_truth_guard import GroundTruthGuard
sys.path.insert(0, str(FORENSIQ_ROOT / "phase5"))
from held_out_guard import HeldOutGuard, compute_held_out_node_ids
sys.path.insert(0, str(FORENSIQ_ROOT / "phase6"))
from mitre_lookup_table import lookup, LOOKUP_TABLE
import fallback_trigger
from fallback_trigger import resolve_technique

PHASE1_DIR = Path(str(FORENSIQ_ROOT / "phase1"))
PHASE2_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
PHASE3_GRAPH_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
PHASE5_DIR = Path(str(FORENSIQ_ROOT / "phase5"))
CHECKPOINT_FINAL_WITHOUT_PATH = PHASE5_DIR / "hgnn_checkpoint_final_without_triage.pt"
HIDDEN_DIM = 32
NODE_FLAG_THRESHOLD = 0.5
FULL_NODE_TYPES = ["api_action", "iam_principal", "ec2_instance", "s3_bucket", "session"]
FULL_RELATIONS = [
    ("api_action", "PERFORMED_BY", "iam_principal"),
    ("iam_principal", "rev_PERFORMED_BY", "api_action"),
    ("api_action", "TARGETS", "ec2_instance"),
    ("ec2_instance", "rev_TARGETS", "api_action"),
    ("api_action", "TARGETS", "s3_bucket"),
    ("s3_bucket", "rev_TARGETS", "api_action"),
    ("session", "BELONGS_TO", "iam_principal"),
    ("iam_principal", "rev_BELONGS_TO", "session"),
    ("api_action", "ISSUED_IN", "session"),
    ("session", "rev_ISSUED_IN", "api_action"),
    ("api_action", "CREATES", "session"),
    ("session", "rev_CREATES", "api_action"),
    ("api_action", "NEXT", "api_action"),
]


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


class EdgeConditionedNEXT(MessagePassing):
    def __init__(self, in_dim, out_dim, edge_dim=2):
        super().__init__(aggr="mean")
        self.lin_msg = nn.Linear(in_dim + edge_dim, out_dim)

    def forward(self, x, edge_index, edge_attr):
        if isinstance(x, tuple):
            x = x[0]
        return self.propagate(edge_index, x=x, edge_attr=edge_attr)

    def message(self, x_j, edge_attr):
        return self.lin_msg(torch.cat([x_j, edge_attr], dim=-1))


class HeteroConvV2(nn.Module):
    def __init__(self, in_dims, hidden_dim=HIDDEN_DIM, use_triage_feature=False):
        super().__init__()
        self.use_triage_feature = use_triage_feature
        api_action_in_dim = in_dims["api_action"] + (4 if use_triage_feature else 0)
        proj_in_dims = dict(in_dims)
        proj_in_dims["api_action"] = api_action_in_dim
        self.input_proj = nn.ModuleDict({
            ntype: nn.Linear(proj_in_dims[ntype], hidden_dim) for ntype in FULL_NODE_TYPES
        })

        def _rel_conv(rel):
            if rel == ("api_action", "NEXT", "api_action"):
                return EdgeConditionedNEXT(hidden_dim, hidden_dim, edge_dim=2)
            return SAGEConv((-1, -1), hidden_dim)

        self.conv1 = HeteroConv({rel: _rel_conv(rel) for rel in FULL_RELATIONS}, aggr="mean")
        self.conv2 = HeteroConv({rel: _rel_conv(rel) for rel in FULL_RELATIONS}, aggr="mean")
        self.classifier = nn.Linear(hidden_dim, 1)

    def forward(self, x_dict, edge_index_dict, edge_attr_dict, triage_feature=None):
        x_dict = dict(x_dict)
        if self.use_triage_feature:
            x_dict["api_action"] = torch.cat([x_dict["api_action"], triage_feature], dim=1)
        h_dict = {ntype: self.input_proj[ntype](x) for ntype, x in x_dict.items()}
        h_dict = self.conv1(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        h_dict = self.conv2(h_dict, edge_index_dict, edge_attr_dict=edge_attr_dict)
        h_dict = {k: F.relu(v) for k, v in h_dict.items()}
        return self.classifier(h_dict["api_action"]).squeeze(-1)


data = torch.load(PHASE3_GRAPH_DIR / "graph.pt", weights_only=False)
with open(PHASE3_GRAPH_DIR / "node_id_index_api_action.json", encoding="utf-8") as f:
    api_action_id_to_idx = json.load(f)
api_action_idx_to_id = {v: k for k, v in api_action_id_to_idx.items()}
x_dict_full = {ntype: data[ntype].x for ntype in FULL_NODE_TYPES}
edge_index_dict_full = {rel: data[rel].edge_index for rel in FULL_RELATIONS}
next_edge_attr_raw = data[("api_action", "NEXT", "api_action")].edge_attr
next_edge_features = torch.cat(
    [torch.log1p(next_edge_attr_raw.abs()), (next_edge_attr_raw < 0).float()], dim=1
)
del next_edge_attr_raw
edge_attr_dict_v2 = {("api_action", "NEXT", "api_action"): next_edge_features}

ckpt = torch.load(CHECKPOINT_FINAL_WITHOUT_PATH, weights_only=False)
model = HeteroConvV2(ckpt["in_dims"], hidden_dim=ckpt["hidden_dim"], use_triage_feature=False)
model.load_state_dict(ckpt["model_state_dict"])
model.eval()
with torch.no_grad():
    all_probs = torch.sigmoid(model(x_dict_full, edge_index_dict_full, edge_attr_dict_v2, triage_feature=None))

held_out_node_ids, held_out_pass_ids = compute_held_out_node_ids()
guard = HeldOutGuard(held_out_node_ids)
all_api_action_ids = [api_action_idx_to_id[i] for i in range(data["api_action"].x.shape[0])]
train_node_ids = set(guard.get_training_node_ids(all_api_action_ids))

confidence_by_node = {}
for node_id in train_node_ids:
    idx = api_action_id_to_idx[node_id]
    prob = all_probs[idx].item()
    if prob > NODE_FLAG_THRESHOLD:
        confidence_by_node[node_id] = prob
flagged_ids = set(confidence_by_node.keys())

event_meta = {}
with open(PHASE2_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["node_id"] in flagged_ids:
            event_meta[r["node_id"]] = r

REF_PATTERN = re.compile(r"^(?P<file>.+\.json\.gz)#Records\[(?P<idx>\d+)\]$")
refs_by_file = defaultdict(list)
for node_id in flagged_ids:
    m = REF_PATTERN.match(event_meta[node_id]["raw_event_ref"])
    refs_by_file[m.group("file")].append((node_id, int(m.group("idx"))))
raw_event_by_node = {}
for fname, entries in refs_by_file.items():
    with gzip.open(PHASE1_DIR / "ct-logs-final" / fname, "rt", encoding="utf-8") as f:
        records = json.load(f)["Records"]
    for node_id, rec_idx in entries:
        raw_event_by_node[node_id] = records[rec_idx]

pass_id_by_event = {}
with GroundTruthGuard(allow=["ground_truth.jsonl", "campaign-manifest.jsonl"]):
    with open(PHASE2_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["event_id"] in flagged_ids and r["pass_id"] is not None:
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

true_label = {}
for node_id in flagged_ids:
    pid = pass_id_by_event.get(node_id)
    if pid is None:
        continue
    ev_time = _parse_ts(event_meta[node_id]["event_time_utc"])
    matches = [t for t, s, e in technique_windows.get(pid, []) if s <= ev_time <= e]
    if matches:
        true_label[node_id] = stratus_to_mitre[matches[0]]


def run_resolve_at_threshold(threshold_override):
    original = fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD
    fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD = threshold_override
    try:
        results = {}
        for node_id in flagged_ids:
            results[node_id] = resolve_technique(
                raw_event_by_node[node_id], confidence_by_node[node_id],
                hgnn_checkpoint_variant="without_triage",
            )
        return results
    finally:
        fallback_trigger.NODE_CONFIDENCE_FALLBACK_THRESHOLD = original


print("=" * 90)
print("PART 1: deterministic resolutions on UNLABELED nodes, by technique_id and table entry")
print("=" * 90)

for thr in (0.60, 0.70, 0.80):
    res = run_resolve_at_threshold(thr)
    det_unlabeled = [n for n in flagged_ids
                     if res[n].resolution_path == "deterministic" and n not in true_label]
    print(f"\nthreshold={thr}: {len(det_unlabeled)} deterministic resolutions on unlabeled nodes")
    by_tech_and_key = Counter()
    for n in det_unlabeled:
        ev = raw_event_by_node[n]
        key = (ev.get("eventSource", ""), ev.get("eventName", ""))
        by_tech_and_key[(res[n].technique_id, key)] += 1
    for (tech, key), count in sorted(by_tech_and_key.items(), key=lambda kv: -kv[1]):
        print(f"  technique_id={tech}  key={key}  count={count}")
    for n in det_unlabeled:
        ev = raw_event_by_node[n]
        print(f"    node={n}  eventName={ev.get('eventName')}  eventSource={ev.get('eventSource')}  "
              f"technique_id={res[n].technique_id}  confidence={confidence_by_node[n]:.4f}  "
              f"eventTime={ev.get('eventTime')}")

print("\n" + "=" * 90)
print("PART 2: 'wrong/unverifiable' sensitivity bucket -- split VERIFIED WRONG vs UNVERIFIABLE")
print("=" * 90)

for thr in (0.60, 0.70, 0.80):
    res = run_resolve_at_threshold(thr)
    det = {n: r for n, r in res.items() if r.resolution_path == "deterministic"}
    verified_correct = [n for n, r in det.items() if true_label.get(n) == r.technique_id]
    verified_wrong = [n for n, r in det.items()
                       if n in true_label and true_label[n] != r.technique_id]
    unverifiable = [n for n, r in det.items() if n not in true_label]
    print(f"\nthreshold={thr}: n_deterministic={len(det)}")
    print(f"  verified_correct (labeled, matches):   {len(verified_correct)}")
    print(f"  verified_WRONG (labeled, differs):     {len(verified_wrong)}")
    print(f"  unverifiable (no true_label at all):   {len(unverifiable)}")
    for n in verified_wrong:
        ev = raw_event_by_node[n]
        print(f"    WRONG: node={n}  true_label={true_label[n]}  table_said={det[n].technique_id}  "
              f"eventName={ev.get('eventName')}  eventSource={ev.get('eventSource')}")
