#!/usr/bin/env python3
"""
ForensIQ Phase 3 -- Heterogeneous Graph Construction
=====================================================

Converts phase2\\normalized\\ (five node-type JSONL files +
edges.jsonl) into a PyTorch Geometric HeteroData object for HGNN input.

HARD GROUND-TRUTH BOUNDARY: this script must never read ground_truth.jsonl
or campaign-manifest.jsonl. Label tensor construction is out of scope here
and belongs in a separate, later script. Enforced below, not just stated:
builtins.open is wrapped to raise if either filename is ever opened, so a
future edit that accidentally reaches for one of those files fails loudly
instead of silently leaking ground truth into the graph.

Scope ends at producing and validating the HeteroData object. No Phase 4/5,
RL, or HGNN code here.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])

import builtins
import json
import math
import re
from collections import defaultdict, OrderedDict
from datetime import datetime
from pathlib import Path

import torch
from torch_geometric.data import HeteroData

# --------------------------------------------------------------------------
# Ground-truth boundary guard (enforced, not just documented)
# --------------------------------------------------------------------------
_FORBIDDEN_PATH_SUBSTRINGS = ("ground_truth.jsonl", "campaign-manifest.jsonl")
_real_open = builtins.open


def _guarded_open(file, *args, **kwargs):
    fname = str(file)
    for forbidden in _FORBIDDEN_PATH_SUBSTRINGS:
        if forbidden in fname:
            raise RuntimeError(
                f"GROUND TRUTH BOUNDARY VIOLATION: attempted to open '{fname}'. "
                "This script must never read ground_truth.jsonl or "
                "campaign-manifest.jsonl -- label construction belongs in a "
                "separate, later script."
            )
    return _real_open(file, *args, **kwargs)


builtins.open = _guarded_open

# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------
NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
OUT_DIR = Path(str(FORENSIQ_ROOT / "phase3/graph"))
OUT_DIR.mkdir(parents=True, exist_ok=True)


# Phase 2's reported final counts, for provenance/traceability only -- these
# are what PHASE2_SUMMARY.md, the cardinality report, and this task's own
# instructions cite. They are NOT the validation targets used below: Phase 3
# construction surfaced two upstream Phase 2 data-quality findings that make
# the raw counts unsafe to build a canonical graph from directly (see
# PHASE3_DEDUP_FINDINGS section below and PHASE3_SUMMARY.md). Both were
# investigated and the dedup approach explicitly confirmed with the user
# before implementing -- this is not a silent deviation.
PHASE2_REPORTED_NODE_COUNTS = {
    "iam_principal": 156, "session": 462, "ec2_instance": 61,
    "s3_bucket": 15, "api_action": 32819,
}
PHASE2_REPORTED_EDGE_COUNTS = {
    "PERFORMED_BY": 27482, "TARGETS": 26364, "BELONGS_TO": 1580,
    "ISSUED_IN": 1546, "NEXT": 1128, "CREATES": 44,
}

# Corrected validation targets after dedup (see PHASE3_DEDUP_FINDINGS below):
#   api_action: 7 node_ids are genuine AWS CloudTrail duplicate-delivery
#     artifacts (same eventID, identical content, delivered into two
#     separate log files in the same delivery window) -- 32819 -> 32812
#     true distinct events.
#   TARGETS: 12,284 excess edges from un-deduped normalize.py logic (S3
#     records list both a bucket-level and object-level ARN in
#     `resources[]`, both collapsing to the same bucket_arn, so one action
#     emits 2 identical TARGETS edges) -- 26364 -> 14080 distinct edges.
#   BELONGS_TO: 1,128 excess edges (normalize.py re-emits the session->
#     principal BELONGS_TO edge on every sessioned action, not once per
#     session) -- 1580 -> 452 distinct edges.
#   PERFORMED_BY: 1 excess edge, folded in from the api_action node dedup
#     above (one of the 7 duplicate-delivery events had a PERFORMED_BY edge
#     duplicated too) -- 27482 -> 27481 distinct edges.
#   ISSUED_IN, CREATES, NEXT: already clean, unaffected by dedup.
EXPECTED_NODE_COUNTS = {
    "iam_principal": 156,
    "session": 462,
    "ec2_instance": 61,
    "s3_bucket": 15,
    "api_action": 32812,
}
EXPECTED_EDGE_COUNTS = {
    "PERFORMED_BY": 27481,
    "TARGETS": 14080,
    "BELONGS_TO": 452,
    "ISSUED_IN": 1546,
    "NEXT": 1128,
    "CREATES": 44,
}

UNKNOWN = "__unknown__"


class BuildError(Exception):
    """Raised for any condition that should halt the build rather than
    degrade silently, per project preference for accuracy over optimism."""


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------
def load_jsonl(path: Path) -> list[dict]:
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def require_fields(records: list[dict], expected_fields: set, label: str):
    for i, r in enumerate(records):
        missing = expected_fields - r.keys()
        if missing:
            raise BuildError(
                f"{label} record #{i} (node_id={r.get('node_id')}) is missing "
                f"expected field(s) {missing}, per the cardinality report's "
                f"field inventory. Failing loudly rather than degrading."
            )


print("Loading node files...")
nodes_raw = {
    "iam_principal": load_jsonl(NORM_DIR / "nodes_iam_principal.jsonl"),
    "session": load_jsonl(NORM_DIR / "nodes_session.jsonl"),
    "ec2_instance": load_jsonl(NORM_DIR / "nodes_ec2_instance.jsonl"),
    "s3_bucket": load_jsonl(NORM_DIR / "nodes_s3_bucket.jsonl"),
    "api_action": load_jsonl(NORM_DIR / "nodes_api_action.jsonl"),
}

# --------------------------------------------------------------------------
# PHASE3_DEDUP_FINDINGS (1/2): api_action node_id duplicates
# Confirmed via raw_event_ref cross-check: 7 node_id (eventID) values each
# appear twice, always with identical event_name/event_source/
# event_time_utc/aws_region, sourced from two DIFFERENT delivery files in
# the same delivery window -- genuine AWS CloudTrail at-least-once
# duplicate delivery of S3 data events, not a normalize.py bug or hash
# collision. Deduped here (keep first occurrence; content is identical so
# the choice of which copy survives is immaterial) per explicit user
# confirmation. This was NOT silently decided.
# --------------------------------------------------------------------------
_api_action_raw_count = len(nodes_raw["api_action"])
_seen_action_ids = set()
_deduped_actions = []
_dropped_action_dupes = []
for r in nodes_raw["api_action"]:
    if r["node_id"] in _seen_action_ids:
        _dropped_action_dupes.append(r["node_id"])
        continue
    _seen_action_ids.add(r["node_id"])
    _deduped_actions.append(r)
nodes_raw["api_action"] = _deduped_actions
print(f"  api_action node dedup: {_api_action_raw_count} raw -> "
      f"{len(nodes_raw['api_action'])} distinct "
      f"({len(_dropped_action_dupes)} duplicate-delivery records dropped: "
      f"{_dropped_action_dupes})")

EXPECTED_FIELDS = {
    "iam_principal": {"node_id", "principal_type", "account_id", "name",
                       "access_key_ids", "first_seen_utc", "last_seen_utc",
                       "is_synthetic_target"},
    "session": {"node_id", "session_type", "creation_time_utc",
                "last_used_time_utc", "mfa_authenticated", "source_ip",
                "user_agent", "is_stolen_credential_session", "principal_arn"},
    "ec2_instance": {"node_id", "region", "vpc_id", "subnet_id",
                      "iam_instance_profile_arn", "first_seen_utc",
                      "last_seen_utc", "is_synthetic_target"},
    "s3_bucket": {"node_id", "region", "first_seen_utc", "last_seen_utc",
                  "is_synthetic_target"},
    "api_action": {"node_id", "event_name", "event_source", "event_time_utc",
                   "aws_region", "source_ip", "user_agent", "error_code",
                   "error_message", "event_category", "read_only",
                   "mitre_technique_id", "raw_event_ref"},
}

for ntype, records in nodes_raw.items():
    require_fields(records, EXPECTED_FIELDS[ntype], ntype)
    actual = len(records)
    expected = EXPECTED_NODE_COUNTS[ntype]
    if actual != expected:
        raise BuildError(
            f"Node count mismatch for {ntype}: got {actual}, expected "
            f"{expected} (post-dedup target -- see PHASE3_DEDUP_FINDINGS). "
            f"Refusing to proceed."
        )
    print(f"  {ntype}: {actual} records OK, all expected fields present")

print("\nLoading edges.jsonl...")
edges_raw = load_jsonl(NORM_DIR / "edges.jsonl")
edges_by_type = defaultdict(list)
for e in edges_raw:
    edges_by_type[e["edge_type"]].append(e)

# --------------------------------------------------------------------------
# PHASE3_DEDUP_FINDINGS (2/2): exact-duplicate (edge_type, source, target)
# tuples. Root cause is un-deduped normalize.py edge-emission logic, not
# random corruption (all `attrs` dicts are empty in this dataset, so a
# tuple-level dedup loses no information):
#   TARGETS -- S3 records list both a bucket-level and object-level ARN in
#     `resources[]`; both collapse to the same bucket_arn via
#     `r_arn.split("/")[0]`, so one action record emits 2 identical TARGETS
#     edges to that bucket. 26,364 -> 14,080 distinct edges.
#   BELONGS_TO -- re-emitted on every sessioned action's loop iteration
#     rather than once at session creation. 1,580 -> 452 distinct edges.
#   PERFORMED_BY -- 1 excess edge, from one of the 7 api_action
#     duplicate-delivery records above. 27,482 -> 27,481.
# ISSUED_IN, CREATES, NEXT were already exact-duplicate-free. Deduped here
# (keep first occurrence) per explicit user confirmation, not silently.
# --------------------------------------------------------------------------
for etype in list(edges_by_type.keys()):
    raw_count = len(edges_by_type[etype])
    seen = set()
    deduped = []
    for e in edges_by_type[etype]:
        key = (e["source"], e["target"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(e)
    edges_by_type[etype] = deduped
    if len(deduped) != raw_count:
        print(f"  {etype} edge dedup: {raw_count} raw -> {len(deduped)} distinct "
              f"({raw_count - len(deduped)} redundant edges dropped)")

for etype, expected in EXPECTED_EDGE_COUNTS.items():
    actual = len(edges_by_type.get(etype, []))
    if actual != expected:
        raise BuildError(
            f"Edge count mismatch for {etype}: got {actual}, expected "
            f"{expected} (post-dedup target -- see PHASE3_DEDUP_FINDINGS). "
            f"Refusing to proceed."
        )
    print(f"  {etype}: {actual} edges OK")

unexpected_types = set(edges_by_type) - set(EXPECTED_EDGE_COUNTS)
if unexpected_types:
    raise BuildError(f"Unexpected edge type(s) in edges.jsonl: {unexpected_types}")

# --------------------------------------------------------------------------
# 1. Node indexing (sort by node_id ascending, zero-indexed)
# --------------------------------------------------------------------------
print("\nBuilding node_id -> index mappings...")
node_index = {}  # ntype -> {node_id: idx}
node_order = {}  # ntype -> [node_id, ...] in index order

for ntype, records in nodes_raw.items():
    ids_sorted = sorted(r["node_id"] for r in records)
    mapping = {nid: i for i, nid in enumerate(ids_sorted)}
    node_index[ntype] = mapping
    node_order[ntype] = ids_sorted
    with open(OUT_DIR / f"node_id_index_{ntype}.json", "w", encoding="utf-8") as f:
        json.dump(mapping, f, indent=0)
    print(f"  node_id_index_{ntype}.json: {len(mapping)} entries")

# re-key raw records by node_id for O(1) lookup, and build index-ordered lists
records_by_id = {ntype: {r["node_id"]: r for r in recs} for ntype, recs in nodes_raw.items()}
records_in_index_order = {
    ntype: [records_by_id[ntype][nid] for nid in node_order[ntype]]
    for ntype in nodes_raw
}

# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
STRATUS_TAG_RE = re.compile(r"stratus-red-team_")
BARE_AWS_DOMAIN_RE = re.compile(r"^[a-z0-9.\-]+\.amazonaws\.com$")

# Closed taxonomy for user_agent category -- fixed, not derived from observed
# values, since it's defined by the classifier itself (see
# PHASE3_FIELD_INVESTIGATION.md / PHASE3_CAMPAIGN_TAG_CHECK.md). Shared
# vocab across Session and API Action since both use the same classifier.
USER_AGENT_CATEGORIES = [
    "terraform", "aws_cli", "ssm_agent", "stratus_direct",
    "aws_internal", "other_unclassified", UNKNOWN,
]
vocab_user_agent_category = {c: i for i, c in enumerate(USER_AGENT_CATEGORIES)}
with open(OUT_DIR / "vocab_user_agent_category.json", "w", encoding="utf-8") as f:
    json.dump(vocab_user_agent_category, f, indent=0)


def classify_user_agent(ua):
    """Same priority-ordered classification used in
    PHASE3_FIELD_INVESTIGATION.md / PHASE3_CAMPAIGN_TAG_CHECK.md. Only the
    resulting category label is ever persisted -- never the raw string or
    any substring of it -- so the embedded stratus-red-team_<uuid> token
    (present in most Session values and many API Action values) never
    reaches the encoded output."""
    if ua is None:
        return UNKNOWN
    if "Terraform/" in ua:
        return "terraform"
    if "aws-cli/" in ua:
        return "aws_cli"
    if "amazon-ssm-agent" in ua:
        return "ssm_agent"
    if STRATUS_TAG_RE.search(ua):
        return "stratus_direct"
    if BARE_AWS_DOMAIN_RE.match(ua):
        return "aws_internal"
    return "other_unclassified"


def is_in_instance_execution(ua, category):
    if category != "aws_cli" or ua is None:
        return False
    return "exec-env/stratus-red-team_" in ua


def to_bool_strict(value, field_name, node_id):
    if value is True:
        return 1.0
    if value is False:
        return 0.0
    raise BuildError(
        f"Field '{field_name}' on node {node_id} expected a strict boolean, "
        f"got {value!r}. Failing loudly rather than silently imputing."
    )


def build_vocab(values, include_unknown=True):
    """values: iterable of raw values (None allowed, filtered out). Returns
    (vocab_dict, ordered_list). Sorted for determinism; unknown bucket last."""
    distinct = sorted(set(v for v in values if v is not None), key=str)
    if include_unknown:
        distinct = distinct + [UNKNOWN]
    return {v: i for i, v in enumerate(distinct)}, distinct


def onehot(value, vocab):
    vec = [0.0] * len(vocab)
    idx = vocab.get(value, vocab.get(UNKNOWN))
    if idx is None:
        raise BuildError(f"Value {value!r} not in vocab and no {UNKNOWN} bucket present.")
    vec[idx] = 1.0
    return vec


def emb_index(value, vocab):
    return vocab.get(value, vocab.get(UNKNOWN))


def save_vocab(name, vocab):
    with open(OUT_DIR / f"vocab_{name}.json", "w", encoding="utf-8") as f:
        json.dump(vocab, f, indent=0)


def parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


data = HeteroData()
feature_layout = {}  # ntype -> [(field_name, width, kind), ...] for the summary
vocab_sizes = {}      # field label -> vocab size, for the summary

# --------------------------------------------------------------------------
# Shared source_ip vocab (Session + API Action)
# --------------------------------------------------------------------------
print("\nBuilding shared source_ip vocab (Session + API Action)...")
all_source_ips = (
    [r.get("source_ip") for r in nodes_raw["session"]]
    + [r.get("source_ip") for r in nodes_raw["api_action"]]
)
vocab_source_ip, _ = build_vocab(all_source_ips)
save_vocab("source_ip", vocab_source_ip)
vocab_sizes["source_ip (shared: session, api_action)"] = len(vocab_source_ip)
print(f"  vocab_source_ip.json: {len(vocab_source_ip)} entries (shared)")

# ==========================================================================
# 2. IAM PRINCIPAL
#    principal_type: one-hot | access_key_ids -> has_access_keys bool
#    name: DROPPED (leak risk, see PHASE3_CAMPAIGN_TAG_CHECK.md-adjacent finding)
#    is_synthetic_target: DROPPED (dead code, PHASE3_SYNTHETIC_TARGET_CHECK.md)
#    remaining: account_id -> one-hot (constant in this dataset, kept per
#    final decision rather than special-cased like is_synthetic_target)
#    excluded: node_id (ID), first_seen_utc/last_seen_utc (timestamp)
# ==========================================================================
print("\nEncoding IAM Principal features...")
iam_records = records_in_index_order["iam_principal"]

vocab_principal_type, _ = build_vocab([r["principal_type"] for r in iam_records])
vocab_account_id, _ = build_vocab([r["account_id"] for r in iam_records])
save_vocab("principal_type", vocab_principal_type)
save_vocab("account_id", vocab_account_id)
vocab_sizes["principal_type"] = len(vocab_principal_type)
vocab_sizes["account_id"] = len(vocab_account_id)

iam_rows = []
for r in iam_records:
    row = []
    row += onehot(r["principal_type"], vocab_principal_type)
    row += onehot(r["account_id"], vocab_account_id)
    has_access_keys = 1.0 if len(r.get("access_key_ids") or []) > 0 else 0.0
    row.append(has_access_keys)
    iam_rows.append(row)

data["iam_principal"].x = torch.tensor(iam_rows, dtype=torch.float32)
feature_layout["iam_principal"] = [
    ("principal_type", len(vocab_principal_type), "one-hot"),
    ("account_id", len(vocab_account_id), "one-hot"),
    ("has_access_keys", 1, "boolean"),
]
print(f"  iam_principal.x shape: {tuple(data['iam_principal'].x.shape)}")

# ==========================================================================
# 3. SESSION
#    source_ip: embedding index (shared vocab) | user_agent: 5-category one-hot
#    remaining: session_type -> one-hot; mfa_authenticated,
#    is_stolen_credential_session -> boolean
#    excluded: node_id (ID), creation_time_utc/last_used_time_utc (timestamp),
#    principal_arn (ID/foreign-key, excluded consistent with the cardinality
#    report's ID_OR_FREETEXT_FIELDS convention)
# ==========================================================================
print("\nEncoding Session features...")
session_records = records_in_index_order["session"]

vocab_session_type, _ = build_vocab([r["session_type"] for r in session_records])
save_vocab("session_type", vocab_session_type)
vocab_sizes["session_type"] = len(vocab_session_type)

session_uuid_leak_found = []
session_rows = []
session_source_ip_idx = []
for r in session_records:
    ua = r.get("user_agent")
    category = classify_user_agent(ua)
    if UUID_RE.search(category) or STRATUS_TAG_RE.search(category):
        session_uuid_leak_found.append((r["node_id"], category))

    row = []
    row += onehot(category, vocab_user_agent_category)
    row += onehot(r["session_type"], vocab_session_type)
    row.append(to_bool_strict(r["mfa_authenticated"], "mfa_authenticated", r["node_id"]))
    row.append(to_bool_strict(r["is_stolen_credential_session"], "is_stolen_credential_session", r["node_id"]))
    session_rows.append(row)
    session_source_ip_idx.append(emb_index(r.get("source_ip"), vocab_source_ip))

if session_uuid_leak_found:
    raise BuildError(
        f"UUID/stratus-tag leak detected in Session user_agent category "
        f"encoding: {session_uuid_leak_found[:5]}"
    )

data["session"].x = torch.tensor(session_rows, dtype=torch.float32)
data["session"].source_ip_idx = torch.tensor(session_source_ip_idx, dtype=torch.long)
feature_layout["session"] = [
    ("user_agent_category", len(vocab_user_agent_category), "one-hot"),
    ("session_type", len(vocab_session_type), "one-hot"),
    ("mfa_authenticated", 1, "boolean"),
    ("is_stolen_credential_session", 1, "boolean"),
]
print(f"  session.x shape: {tuple(data['session'].x.shape)}")
print(f"  session.source_ip_idx shape: {tuple(data['session'].source_ip_idx.shape)}")

# ==========================================================================
# 4. EC2 INSTANCE
#    is_synthetic_target: DROPPED (dead code)
#    remaining: region -> one-hot
#    excluded: node_id, vpc_id, subnet_id, iam_instance_profile_arn, timestamps
# ==========================================================================
print("\nEncoding EC2 Instance features...")
ec2_records = records_in_index_order["ec2_instance"]

vocab_region_ec2, _ = build_vocab([r["region"] for r in ec2_records])
save_vocab("region_ec2_instance", vocab_region_ec2)
vocab_sizes["region_ec2_instance"] = len(vocab_region_ec2)

ec2_rows = [onehot(r["region"], vocab_region_ec2) for r in ec2_records]
data["ec2_instance"].x = torch.tensor(ec2_rows, dtype=torch.float32)
feature_layout["ec2_instance"] = [("region", len(vocab_region_ec2), "one-hot")]
print(f"  ec2_instance.x shape: {tuple(data['ec2_instance'].x.shape)}")

# ==========================================================================
# 5. S3 BUCKET
#    is_synthetic_target: DROPPED (dead code)
#    remaining: region -> one-hot
#    excluded: node_id, timestamps
# ==========================================================================
print("\nEncoding S3 Bucket features...")
s3_records = records_in_index_order["s3_bucket"]

vocab_region_s3, _ = build_vocab([r["region"] for r in s3_records])
save_vocab("region_s3_bucket", vocab_region_s3)
vocab_sizes["region_s3_bucket"] = len(vocab_region_s3)

s3_rows = [onehot(r["region"], vocab_region_s3) for r in s3_records]
data["s3_bucket"].x = torch.tensor(s3_rows, dtype=torch.float32)
feature_layout["s3_bucket"] = [("region", len(vocab_region_s3), "one-hot")]
print(f"  s3_bucket.x shape: {tuple(data['s3_bucket'].x.shape)}")

# ==========================================================================
# 6. API ACTION
#    event_name, event_source, source_ip: embedding index
#    user_agent: 5-category one-hot (shared taxonomy with Session)
#    is_in_instance_execution, has_error, read_only, has_next_context: boolean
#    aws_region, event_category: one-hot
#    event_time_utc: cyclic sin/cos hour-of-day + day-of-week
#    error_code/error_message: DROPPED (replaced by has_error)
#    mitre_technique_id: excluded -- 100% null in this dataset, reserved for
#    Phase 5 (see normalize.py docstring: "populated Phase 5")
#    excluded: node_id, raw_event_ref (ID/free-text)
# ==========================================================================
print("\nEncoding API Action features...")
action_records = records_in_index_order["api_action"]

# has_next_context: true if this action node_id is the source of an
# ISSUED_IN or CREATES edge in edges.jsonl
actions_with_next_context = set()
for e in edges_by_type["ISSUED_IN"]:
    actions_with_next_context.add(e["source"])
for e in edges_by_type["CREATES"]:
    actions_with_next_context.add(e["source"])

vocab_event_name, _ = build_vocab([r["event_name"] for r in action_records])
vocab_event_source, _ = build_vocab([r["event_source"] for r in action_records])
vocab_aws_region, _ = build_vocab([r["aws_region"] for r in action_records])
vocab_event_category, _ = build_vocab([r["event_category"] for r in action_records])
save_vocab("event_name", vocab_event_name)
save_vocab("event_source", vocab_event_source)
save_vocab("aws_region", vocab_aws_region)
save_vocab("event_category", vocab_event_category)
vocab_sizes["event_name"] = len(vocab_event_name)
vocab_sizes["event_source"] = len(vocab_event_source)
vocab_sizes["aws_region"] = len(vocab_aws_region)
vocab_sizes["event_category"] = len(vocab_event_category)

action_uuid_leak_found = []
action_rows = []
action_event_name_idx = []
action_event_source_idx = []
action_source_ip_idx = []

TWO_PI = 2 * math.pi

for r in action_records:
    nid = r["node_id"]
    ua = r.get("user_agent")
    category = classify_user_agent(ua)
    if UUID_RE.search(category) or STRATUS_TAG_RE.search(category):
        action_uuid_leak_found.append((nid, category))

    in_instance = is_in_instance_execution(ua, category)
    has_error = (r.get("error_code") is not None) or (r.get("error_message") is not None)
    has_next = nid in actions_with_next_context

    dt = parse_ts(r["event_time_utc"])
    hour = dt.hour
    dow = dt.weekday()
    sin_hour = math.sin(TWO_PI * hour / 24)
    cos_hour = math.cos(TWO_PI * hour / 24)
    sin_dow = math.sin(TWO_PI * dow / 7)
    cos_dow = math.cos(TWO_PI * dow / 7)

    row = []
    row += onehot(category, vocab_user_agent_category)
    row.append(1.0 if in_instance else 0.0)
    row.append(1.0 if has_error else 0.0)
    row += onehot(r.get("aws_region"), vocab_aws_region)
    row += onehot(r.get("event_category"), vocab_event_category)
    row.append(to_bool_strict(r["read_only"], "read_only", nid))
    row += [sin_hour, cos_hour, sin_dow, cos_dow]
    row.append(1.0 if has_next else 0.0)
    action_rows.append(row)

    action_event_name_idx.append(emb_index(r["event_name"], vocab_event_name))
    action_event_source_idx.append(emb_index(r["event_source"], vocab_event_source))
    action_source_ip_idx.append(emb_index(r.get("source_ip"), vocab_source_ip))

if action_uuid_leak_found:
    raise BuildError(
        f"UUID/stratus-tag leak detected in API Action user_agent category "
        f"encoding: {action_uuid_leak_found[:5]}"
    )

data["api_action"].x = torch.tensor(action_rows, dtype=torch.float32)
data["api_action"].event_name_idx = torch.tensor(action_event_name_idx, dtype=torch.long)
data["api_action"].event_source_idx = torch.tensor(action_event_source_idx, dtype=torch.long)
data["api_action"].source_ip_idx = torch.tensor(action_source_ip_idx, dtype=torch.long)

feature_layout["api_action"] = [
    ("user_agent_category", len(vocab_user_agent_category), "one-hot"),
    ("is_in_instance_execution", 1, "boolean"),
    ("has_error", 1, "boolean"),
    ("aws_region", len(vocab_aws_region), "one-hot"),
    ("event_category", len(vocab_event_category), "one-hot"),
    ("read_only", 1, "boolean"),
    ("eventTime_cyclic (sin_hour,cos_hour,sin_dow,cos_dow)", 4, "cyclic"),
    ("has_next_context", 1, "boolean"),
]
print(f"  api_action.x shape: {tuple(data['api_action'].x.shape)}")
print(f"  api_action.event_name_idx shape: {tuple(data['api_action'].event_name_idx.shape)}")
print(f"  api_action.event_source_idx shape: {tuple(data['api_action'].event_source_idx.shape)}")
print(f"  api_action.source_ip_idx shape: {tuple(data['api_action'].source_ip_idx.shape)}")
print(f"  has_next_context true count: {len(actions_with_next_context)} / {len(action_records)}")

# ==========================================================================
# 7. EDGE CONSTRUCTION
#    Six forward relations from edges.jsonl, mapped through node_id_index.
#    Manually named reverse relations for every type except NEXT (stays
#    directional-only -- Phase 5's RL agent needs that directionality
#    preserved). No T.ToUndirected(). TARGETS splits into two physical PyG
#    relations (api_action->ec2_instance, api_action->s3_bucket) since PyG
#    requires one edge_index per (src_type, relation, dst_type) triple.
# ==========================================================================
print("\nBuilding edges...")

action_time_by_id = {r["node_id"]: r["event_time_utc"] for r in action_records}


def build_edge_index(edge_list, src_type, tgt_type):
    src_idx = node_index[src_type]
    tgt_idx = node_index[tgt_type]
    src_list, tgt_list = [], []
    for e in edge_list:
        s, t = e["source"], e["target"]
        if s not in src_idx:
            raise BuildError(f"Edge source {s!r} not found in {src_type} node index.")
        if t not in tgt_idx:
            raise BuildError(f"Edge target {t!r} not found in {tgt_type} node index.")
        src_list.append(src_idx[s])
        tgt_list.append(tgt_idx[t])
    return torch.tensor([src_list, tgt_list], dtype=torch.long)


# --- PERFORMED_BY: api_action -> iam_principal ---
ei = build_edge_index(edges_by_type["PERFORMED_BY"], "api_action", "iam_principal")
data["api_action", "PERFORMED_BY", "iam_principal"].edge_index = ei
data["iam_principal", "rev_PERFORMED_BY", "api_action"].edge_index = ei.flip(0)
print(f"  PERFORMED_BY: {ei.shape[1]} edges (+ rev_PERFORMED_BY)")

# --- TARGETS: api_action -> ec2_instance | s3_bucket (split by dest type) ---
targets_ec2, targets_s3 = [], []
for e in edges_by_type["TARGETS"]:
    t = e["target"]
    if t in node_index["ec2_instance"]:
        targets_ec2.append(e)
    elif t in node_index["s3_bucket"]:
        targets_s3.append(e)
    else:
        raise BuildError(f"TARGETS edge target {t!r} not found in either ec2_instance or s3_bucket index.")

ei_ec2 = build_edge_index(targets_ec2, "api_action", "ec2_instance")
ei_s3 = build_edge_index(targets_s3, "api_action", "s3_bucket")
data["api_action", "TARGETS", "ec2_instance"].edge_index = ei_ec2
data["api_action", "TARGETS", "s3_bucket"].edge_index = ei_s3
data["ec2_instance", "rev_TARGETS", "api_action"].edge_index = ei_ec2.flip(0)
data["s3_bucket", "rev_TARGETS", "api_action"].edge_index = ei_s3.flip(0)
print(f"  TARGETS: {ei_ec2.shape[1]} -> ec2_instance, {ei_s3.shape[1]} -> s3_bucket "
      f"(total {ei_ec2.shape[1] + ei_s3.shape[1]}) (+ rev_TARGETS x2)")

# --- BELONGS_TO: session -> iam_principal ---
ei = build_edge_index(edges_by_type["BELONGS_TO"], "session", "iam_principal")
data["session", "BELONGS_TO", "iam_principal"].edge_index = ei
data["iam_principal", "rev_BELONGS_TO", "session"].edge_index = ei.flip(0)
print(f"  BELONGS_TO: {ei.shape[1]} edges (+ rev_BELONGS_TO)")

# --- ISSUED_IN: api_action -> session ---
ei = build_edge_index(edges_by_type["ISSUED_IN"], "api_action", "session")
data["api_action", "ISSUED_IN", "session"].edge_index = ei
data["session", "rev_ISSUED_IN", "api_action"].edge_index = ei.flip(0)
print(f"  ISSUED_IN: {ei.shape[1]} edges (+ rev_ISSUED_IN)")

# --- CREATES: api_action -> session ---
ei = build_edge_index(edges_by_type["CREATES"], "api_action", "session")
data["api_action", "CREATES", "session"].edge_index = ei
data["session", "rev_CREATES", "api_action"].edge_index = ei.flip(0)
print(f"  CREATES: {ei.shape[1]} edges (+ rev_CREATES)")

# --- NEXT: api_action -> api_action, directional only, no reverse ---
next_edges = edges_by_type["NEXT"]
ei = build_edge_index(next_edges, "api_action", "api_action")
deltas = []
for e in next_edges:
    src_t = parse_ts(action_time_by_id[e["source"]])
    tgt_t = parse_ts(action_time_by_id[e["target"]])
    deltas.append((tgt_t - src_t).total_seconds())
data["api_action", "NEXT", "api_action"].edge_index = ei
data["api_action", "NEXT", "api_action"].edge_attr = torch.tensor(deltas, dtype=torch.float32).unsqueeze(1)
neg_deltas = [d for d in deltas if d < 0]
print(f"  NEXT: {ei.shape[1]} edges, no reverse. time_delta_seconds: "
      f"min={min(deltas):.1f} max={max(deltas):.1f} negative_count={len(neg_deltas)}")

# --------------------------------------------------------------------------
# 8. VALIDATION
# --------------------------------------------------------------------------
print("\nRunning validation checks...")
summary_stats = {
    "node_counts": {ntype: data[ntype].x.shape[0] for ntype in nodes_raw},
    "x_shapes": {ntype: list(data[ntype].x.shape) for ntype in nodes_raw},
    "feature_layout": feature_layout,
    "vocab_sizes": vocab_sizes,
    "edge_counts": {},
    "next_time_delta": {
        "min": min(deltas), "max": max(deltas),
        "negative_count": len(neg_deltas), "total": len(deltas),
    },
    "has_next_context_true": len(actions_with_next_context),
    "has_next_context_total": len(action_records),
    "uuid_leak_check": "PASS",
    "nan_inf_check": "PASS",
    "range_check": "PASS",
    "node_count_validation": "PASS",
    "edge_count_validation": "PASS",
    "phase2_reported_node_counts": PHASE2_REPORTED_NODE_COUNTS,
    "phase2_reported_edge_counts": PHASE2_REPORTED_EDGE_COUNTS,
    "dedup_findings": {
        "api_action_node_dedup": {
            "raw_count": _api_action_raw_count,
            "distinct_count": len(nodes_raw["api_action"]),
            "dropped_ids": _dropped_action_dupes,
            "cause": "Genuine AWS CloudTrail at-least-once duplicate delivery "
                "of 6 PutObject + 1 GetObject S3 data events; identical "
                "eventID and content, delivered into two separate log files "
                "in the same delivery window. Confirmed via raw_event_ref "
                "cross-check, not a normalize.py bug or hash collision.",
        },
        "edge_dedup_by_type": {
            etype: {
                "phase2_reported": PHASE2_REPORTED_EDGE_COUNTS[etype],
                "distinct": len(edges_by_type[etype]),
            }
            for etype in EXPECTED_EDGE_COUNTS
        },
        "edge_dedup_cause": "TARGETS: S3 records list both a bucket-level and "
            "object-level ARN in resources[], both collapsing to the same "
            "bucket_arn, so one action record emits 2 identical TARGETS "
            "edges. BELONGS_TO: normalize.py re-emits the session->principal "
            "edge on every sessioned action's loop iteration, not once per "
            "session. PERFORMED_BY: 1 excess edge, folded in from the "
            "api_action node dedup. ISSUED_IN/CREATES/NEXT were already "
            "exact-duplicate-free.",
    },
    "dropped_fields": {
        "iam_principal.name": "leak risk -- 34/35 non-null values match the "
            "stratus-red-team-<random> synthetic backdoor-user naming "
            "pattern (Stratus's IAM persistence technique), a node-level "
            "proxy for attack-created identity. Dropped entirely, not encoded "
            "in any form.",
        "iam_principal.is_synthetic_target": "confirmed dead code -- constant "
            "False, zero variance across all 156 records (see "
            "PHASE3_SYNTHETIC_TARGET_CHECK.md). Cleanup candidate for "
            "normalize.py.",
        "ec2_instance.is_synthetic_target": "same dead-code field, constant "
            "False across all 61 records.",
        "s3_bucket.is_synthetic_target": "same dead-code field, constant "
            "False across all 15 records.",
        "api_action.error_code / api_action.error_message": "replaced by the "
            "derived has_error boolean (OR of both fields' non-null status); "
            "raw values dropped from features.",
        "api_action.mitre_technique_id": "excluded -- 100% null in this "
            "dataset (32,819/32,819), reserved for Phase 5 per normalize.py's "
            "docstring (\"populated Phase 5\"). Not a leak concern, simply "
            "not yet populated.",
        "session.principal_arn": "excluded as an ID/foreign-key field, "
            "consistent with the cardinality report's ID_OR_FREETEXT_FIELDS "
            "convention (same treatment as node_id elsewhere).",
    },
}

for etype in EXPECTED_EDGE_COUNTS:
    if etype == "TARGETS":
        summary_stats["edge_counts"]["TARGETS"] = ei_ec2.shape[1] + ei_s3.shape[1]
        summary_stats["edge_counts"]["TARGETS_to_ec2_instance"] = ei_ec2.shape[1]
        summary_stats["edge_counts"]["TARGETS_to_s3_bucket"] = ei_s3.shape[1]
    else:
        key = {"PERFORMED_BY": ("api_action", "PERFORMED_BY", "iam_principal"),
               "BELONGS_TO": ("session", "BELONGS_TO", "iam_principal"),
               "ISSUED_IN": ("api_action", "ISSUED_IN", "session"),
               "NEXT": ("api_action", "NEXT", "api_action"),
               "CREATES": ("api_action", "CREATES", "session")}[etype]
        summary_stats["edge_counts"][etype] = data[key].edge_index.shape[1]

# node/edge counts already asserted against the post-dedup targets at load time above

# NaN / Inf / range check on every node type's x tensor
for ntype in nodes_raw:
    x = data[ntype].x
    if torch.isnan(x).any():
        summary_stats["nan_inf_check"] = "FAIL"
        raise BuildError(f"NaN detected in {ntype}.x")
    if torch.isinf(x).any():
        summary_stats["nan_inf_check"] = "FAIL"
        raise BuildError(f"Inf detected in {ntype}.x")
    if x.min() < -1.0 - 1e-6 or x.max() > 1.0 + 1e-6:
        summary_stats["range_check"] = "FAIL"
        raise BuildError(
            f"{ntype}.x has values outside [-1, 1] "
            f"(min={x.min().item()}, max={x.max().item()}); expected only "
            f"one-hot/boolean {{0,1}} and cyclic sin/cos [-1,1] values."
        )

# embedding index tensors: range check against their vocab sizes
emb_index_checks = [
    ("session", "source_ip_idx", len(vocab_source_ip)),
    ("api_action", "source_ip_idx", len(vocab_source_ip)),
    ("api_action", "event_name_idx", len(vocab_event_name)),
    ("api_action", "event_source_idx", len(vocab_event_source)),
]
for ntype, attr, vsize in emb_index_checks:
    t = getattr(data[ntype], attr)
    if t.min() < 0 or t.max() >= vsize:
        summary_stats["range_check"] = "FAIL"
        raise BuildError(f"{ntype}.{attr} out of range for vocab size {vsize}")

# NEXT edge_attr NaN check
if torch.isnan(data["api_action", "NEXT", "api_action"].edge_attr).any():
    summary_stats["nan_inf_check"] = "FAIL"
    raise BuildError("NaN detected in NEXT edge_attr (time_delta_seconds)")

# explicit UUID / stratus-tag leak grep over every persisted vocab file and
# over the fixed category taxonomy actually used for both node types
leak_hits = []
for vocab_file in OUT_DIR.glob("vocab_*.json"):
    text = vocab_file.read_text(encoding="utf-8")
    if STRATUS_TAG_RE.search(text) or UUID_RE.search(text):
        leak_hits.append(str(vocab_file))
if leak_hits:
    summary_stats["uuid_leak_check"] = "FAIL"
    raise BuildError(f"UUID/stratus-tag substring found in persisted vocab file(s): {leak_hits}")

print("  Node counts: PASS (match post-dedup targets)")
print("  Edge counts: PASS (match post-dedup targets)")
print("  NaN/Inf check: PASS")
print("  Range check: PASS")
print("  UUID/stratus-tag leak grep over vocab files: PASS (0 hits)")

# --------------------------------------------------------------------------
# Save
# --------------------------------------------------------------------------
torch.save(data, OUT_DIR / "graph.pt")
with open(OUT_DIR / "_build_summary_stats.json", "w", encoding="utf-8") as f:
    json.dump(summary_stats, f, indent=2, default=str)

print(f"\nSaved HeteroData to {OUT_DIR / 'graph.pt'}")
print(data)
