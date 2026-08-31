#!/usr/bin/env python3
"""
ForensIQ Phase 2 — Schema Normalization
=========================================

Converts raw synced CloudTrail logs (ct-logs-final\\, both regions,
S3 log-file pull via `aws s3 sync`) into the normalized graph-ready
schema for Phase 3 heterogeneous graph construction.

Locked node types (five, no others): IAM Principal, Session,
EC2 Instance, S3 Bucket, API Action.

InferredEpisode (a pseudo-session node type for the ~95% of API Action
events with no sessionContext, since forensiq-dev authenticates via
static IAM keys) is NOT YET IMPLEMENTED. An inactivity-gap heuristic
(25s) was investigated and validated against zero cross-pass/cross-
technique contamination, but a 2026-08-12 re-check after fixing
cross-region ordering found same-region large-magnitude negative gaps
(205 of 301 remaining >25s gaps, 68%) that were never isolated as their
own phenomenon — the cross-region fix alone was not sufficient to trust
the underlying gap measurements. InferredEpisode implementation is
paused pending that investigation. Until then, actions with no
ISSUED_IN/CREATES edge simply have no NEXT edges (this is the same
non-grouping outcome the fallback code produced before the fix, kept
intentionally rather than shipping something unvalidated).

METHODOLOGY ASSUMPTION (state verbatim in III.B, revised from the
original single-tier design after empirical investigation):

"Sub-second event ordering was resolved via a two-tier scheme.
Within a single AWS region, ordering uses CloudTrail log delivery
order (file timestamp) then file-internal record order, since
eventTime provides only second-granularity resolution; this tier was
validated empirically (small same-region gap magnitudes are 99.8%
same-region with no directional skew, consistent with ordinary
CloudTrail delivery jitter, median 1s). Across regions, delivery order
was found empirically unreliable: cross-region pairs, only 1.1% of the
dataset overall, made up ~34% of large-magnitude (>25s) negative-gap
pairs (~31x overrepresentation), skewed 79-89% in the direction of
us-east-1 events being delivered later than their true occurrence time
relative to ap-south-1 — consistent with us-east-1 (the account's
CloudTrail home region, receiving all global-service events plus its
own regional data-events) having longer/more variable delivery latency
than ap-south-1 in this account. Cross-region ordering therefore uses
eventTime directly (a k-way merge of the per-region delivery-ordered
streams), falling back to file delivery order only on exact eventTime
ties between regions — a narrow, logged last-resort case, not a
default. This is an empirically-driven correction to the original
single-tier assumption, not a redesign: within-region ordering is
unchanged."

Ground-truth fields (pass_id, is_synthetic_pass_event) are attached to
API Action nodes for evaluation/labeling only. They are written to a
SEPARATE ground_truth.jsonl file, not embedded in the node objects
consumed by feature extraction, so there is no code path by which
Phase 4/5 feature vectors can accidentally read them. This is a hard
architectural boundary, not a convention. Join method: per-technique
detonate_start_utc/detonate_end_utc time-window membership against the
formal pass_ids only (validated: zero overlap, between-pass or
within-pass cross-technique, across all 24 formal passes).

Usage:
    python normalize.py \
        --input-dir D:\\forensiq\\phase1\\ct-logs-final \
        --manifest D:\\forensiq\\phase1\\campaign-manifest.jsonl \
        --pass-ids D:\\forensiq\\phase1\\ct-logs-final\\formal-pass-ids.json \
        --output-dir D:\\forensiq\\phase2\\normalized

Fails loudly (raises, does not warn-and-continue) on:
  - missing/unreadable input files
  - a record missing eventID, eventTime, or eventSource
  - a pass_id in formal-pass-ids.json with no matching manifest entry
  - a CloudTrail filename that doesn't match the expected delivery
    naming pattern (ordering cannot be trusted if this assumption breaks)
"""

import argparse
import gzip
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional


# CloudTrail delivery filename pattern, e.g.:
# 123456789012_CloudTrail_ap-south-1_20260810T0500Z_abcdEFGHijkl.json.gz
# Group 1 = region, group 2 = delivery timestamp.
CT_FILENAME_RE = re.compile(
    r"^\d+_CloudTrail(?:-Digest)?_([a-z0-9-]+)_(\d{8}T\d{4}Z)_[A-Za-z0-9]+\.json\.gz$"
)

class NormalizationError(Exception):
    """Raised for any condition that should halt the pipeline rather
    than degrade silently, per project preference for accuracy over
    optimism."""


def parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Node dataclasses
# --------------------------------------------------------------------------

@dataclass
class IAMPrincipal:
    node_id: str  # ARN
    principal_type: str  # IAMUser | AssumedRole | Root | AWSService | FederatedUser
    account_id: str
    name: Optional[str] = None
    access_key_ids: set = field(default_factory=set)
    first_seen_utc: Optional[str] = None
    last_seen_utc: Optional[str] = None
    is_synthetic_target: bool = False

    def to_dict(self):
        d = asdict(self)
        d["access_key_ids"] = sorted(self.access_key_ids)
        return d


@dataclass
class Session:
    node_id: str  # sessionIssuer ARN + creation eventID
    session_type: str  # console | sts-assume-role | instance-profile | federated
    creation_time_utc: Optional[str] = None
    last_used_time_utc: Optional[str] = None
    mfa_authenticated: Optional[bool] = None
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None
    is_stolen_credential_session: bool = False
    principal_arn: Optional[str] = None  # backs BELONGS_TO edge

    def to_dict(self):
        return asdict(self)


@dataclass
class EC2Instance:
    node_id: str  # instanceId
    region: Optional[str] = None
    vpc_id: Optional[str] = None
    subnet_id: Optional[str] = None
    iam_instance_profile_arn: Optional[str] = None
    first_seen_utc: Optional[str] = None
    last_seen_utc: Optional[str] = None
    is_synthetic_target: bool = False

    def to_dict(self):
        return asdict(self)


@dataclass
class S3Bucket:
    node_id: str  # arn:aws:s3:::bucketname
    region: Optional[str] = None
    first_seen_utc: Optional[str] = None
    last_seen_utc: Optional[str] = None
    is_synthetic_target: bool = False

    def to_dict(self):
        return asdict(self)


@dataclass
class APIAction:
    node_id: str  # eventID
    event_name: str
    event_source: str
    event_time_utc: str
    aws_region: Optional[str] = None
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    event_category: Optional[str] = None  # Management | Data
    read_only: Optional[bool] = None
    mitre_technique_id: Optional[str] = None  # populated Phase 5
    raw_event_ref: Optional[str] = None  # pointer to source file + index
    ordering_key: tuple = field(default_factory=tuple)  # internal use only — final merged sequence position

    def to_dict(self):
        d = asdict(self)
        d.pop("ordering_key", None)  # internal ordering aid, not part of published schema
        return d


@dataclass
class Edge:
    edge_type: str
    source: str
    target: str
    attrs: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


# --------------------------------------------------------------------------
# File discovery and ordering (two-tier: same-region delivery order,
# cross-region eventTime merge — see module docstring)
# --------------------------------------------------------------------------

def discover_and_order_files(input_dir: Path) -> dict[str, list[Path]]:
    """Partition .json.gz CloudTrail files by AWS region, ordering each
    region's files independently by delivery filename timestamp. Raises
    if any file fails to match the expected naming pattern, since
    ordering correctness depends on it."""
    files = sorted(input_dir.rglob("*.json.gz"))
    if not files:
        raise NormalizationError(f"No .json.gz files found under {input_dir}")

    by_region: dict[str, list[Path]] = defaultdict(list)
    for p in files:
        m = CT_FILENAME_RE.match(p.name)
        if not m:
            raise NormalizationError(
                f"File does not match expected CloudTrail delivery naming "
                f"pattern, cannot trust file-order tiebreak: {p.name}"
            )
        by_region[m.group(1)].append(p)

    ordered_by_region: dict[str, list[Path]] = {}
    for region, region_files in by_region.items():
        ordered_by_region[region] = sorted(
            region_files,
            key=lambda p: (CT_FILENAME_RE.match(p.name).group(2), p.name),
        )
    return ordered_by_region


def load_records_in_order(files_by_region: dict[str, list[Path]]) -> tuple[list[tuple], int]:
    """Load every record, ordered by the two-tier scheme:

    1. Within each region: file delivery order, then array position
       within file (the original, validated same-region tiebreak,
       unchanged).
    2. Across regions: a k-way merge of the per-region streams driven
       directly by eventTime, since cross-region delivery order was
       empirically found unreliable (see module docstring). Falls back
       to file delivery order ONLY on an exact eventTime tie between
       regions' current heads — a genuine ambiguity between two
       different regions' clocks, not silently resolved. That
       fallback's frequency is counted and returned for reporting.

    Returns (records, tie_fallback_count) where records is a list of
    (record, ordering_key, source_ref); ordering_key is a simple
    sequential integer tuple reflecting final position in the
    correctly-merged sequence (source_ref retains full file/region/
    index provenance regardless)."""

    # --- Phase A: per-region streams, each internally ordered by the
    # validated same-region tiebreak ---
    per_region_streams: dict[str, list[tuple]] = {}
    for region, region_files in files_by_region.items():
        stream = []
        for file_ts_rank, path in enumerate(region_files):
            try:
                with gzip.open(path, "rt", encoding="utf-8") as f:
                    payload = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                raise NormalizationError(f"Failed to read/parse {path}: {e}") from e

            records = payload.get("Records")
            if records is None:
                raise NormalizationError(f"{path} has no top-level 'Records' array")

            for idx, rec in enumerate(records):
                event_time = rec.get("eventTime")
                if event_time is None:
                    raise NormalizationError(
                        f"Record at {path.name}#Records[{idx}] missing 'eventTime', "
                        f"required for cross-region ordering"
                    )
                source_ref = f"{path.name}#Records[{idx}]"
                same_region_tiebreak_key = (file_ts_rank, path.name, idx)
                stream.append((rec, event_time, same_region_tiebreak_key, source_ref))
        per_region_streams[region] = stream

    # --- Phase B: k-way merge across regions, driven by eventTime ---
    region_names = sorted(per_region_streams.keys())  # deterministic
    pointers = {r: 0 for r in region_names}
    lengths = {r: len(per_region_streams[r]) for r in region_names}

    def head_event_time(region):
        return per_region_streams[region][pointers[region]][1]

    merged: list[tuple] = []
    tie_fallback_count = 0

    while any(pointers[r] < lengths[r] for r in region_names):
        candidates = [r for r in region_names if pointers[r] < lengths[r]]
        min_time = min(head_event_time(r) for r in candidates)
        tied = [r for r in candidates if head_event_time(r) == min_time]

        if len(tied) == 1:
            chosen_region = tied[0]
        else:
            # Genuine ambiguity: eventTime identical across >=2 regions'
            # current heads. Fall back to file delivery order (last resort
            # only — logged, not silently applied).
            tie_fallback_count += 1
            chosen_region = min(tied, key=lambda r: per_region_streams[r][pointers[r]][2])

        rec, event_time, _tiebreak_key, source_ref = per_region_streams[chosen_region][pointers[chosen_region]]
        merged.append((rec, source_ref))
        pointers[chosen_region] += 1

    out = [(rec, (seq_idx,), source_ref) for seq_idx, (rec, source_ref) in enumerate(merged)]
    return out, tie_fallback_count


def build_global_ordering_index(input_dir: Path) -> dict[str, int]:
    """Returns {source_ref: global_sequence_position}, covering every
    record in input_dir, by literally re-running discover_and_order_files()
    + load_records_in_order() (both unmodified) and indexing their output.

    Added for Phase 6 Step 4, which needs to place a SUBSET of events
    (flagged/resolved api_action nodes) into the same total order
    load_records_in_order() already establishes for the full corpus,
    without duplicating its tiebreak logic.

    An earlier version of this function tried to avoid re-running the full
    corpus by computing a composable, per-event sort key -- (eventTime,
    file_delivery_timestamp, filename, record_index) -- on the theory that
    load_records_in_order()'s tiebreak rule is local to each pair and so a
    flat sort should reproduce it. That was WRONG, caught by an explicit
    equivalence check before use (see git history / conversation record,
    not shipped): load_records_in_order() is a K-WAY MERGE of per-region
    streams that are each fixed in file-delivery order and are NEVER
    internally re-sorted by eventTime -- eventTime is used only to decide
    WHICH region's current head to advance next, not to reorder a region's
    own stream. Because same-region delivery order is only approximately
    eventTime-monotonic (median ~1s jitter, per the module docstring), a
    flat global sort by eventTime can and does diverge from the actual
    merge's output whenever that local jitter occurs. The merge is
    therefore not decomposable into an independent per-event key, so this
    function reuses load_records_in_order() directly instead.

    Cost: re-reads the full ct-logs-final corpus (2,869 files, ~33k
    records) rather than just the subset of interest. Acceptable for a
    once-per-run Step 4 build; not intended to be called per-node.
    """
    files_by_region = discover_and_order_files(input_dir)
    merged, _tie_fallback_count = load_records_in_order(files_by_region)
    return {source_ref: seq_idx for seq_idx, (_rec, _ordering_key, source_ref) in enumerate(merged)}


# --------------------------------------------------------------------------
# Ground truth: per-technique detonate-window membership join
# --------------------------------------------------------------------------

def build_pass_windows(manifest_by_pass: dict, pass_ids: set) -> list[tuple]:
    """Build (pass_id, technique, start_dt, end_dt) windows from the
    per-technique detonate_start_utc/detonate_end_utc fields on each
    formal pass's pass_end manifest record. Validated (2026-08-12
    investigation): zero overlap, between-pass or within-pass
    cross-technique, across all 24 formal passes — a straightforward
    membership join is safe."""
    windows = []
    for pass_id in pass_ids:
        entry = manifest_by_pass[pass_id]
        for t in entry.get("results", []):
            windows.append((
                pass_id, t["technique"],
                parse_iso(t["detonate_start_utc"]),
                parse_iso(t["detonate_end_utc"]),
            ))
    return windows


def lookup_pass_window(event_time_dt: datetime, windows: list[tuple]):
    """Return pass_id if event_time_dt falls within some formal pass's
    technique detonate window, else None. Windows are validated
    non-overlapping, so at most one match is expected; linear scan is
    fine at this dataset's scale (24 passes, ~86 windows)."""
    for pass_id, _technique, start_dt, end_dt in windows:
        if start_dt <= event_time_dt <= end_dt:
            return pass_id
    return None


# --------------------------------------------------------------------------
# Normalization
# --------------------------------------------------------------------------

def require(rec: dict, field_name: str, source_ref: str):
    val = rec.get(field_name)
    if val is None:
        raise NormalizationError(
            f"Record at {source_ref} missing required field '{field_name}'"
        )
    return val


def classify_principal_type(user_identity: dict) -> str:
    t = user_identity.get("type", "")
    return {
        "IAMUser": "IAMUser",
        "AssumedRole": "AssumedRole",
        "Root": "Root",
        "AWSService": "AWSService",
        "FederatedUser": "FederatedUser",
    }.get(t, t or "Unknown")


def normalize(records_in_order: list[tuple], pass_ids: set, manifest_by_pass: dict):
    principals: dict[str, IAMPrincipal] = {}
    sessions: dict[str, Session] = {}
    instances: dict[str, EC2Instance] = {}
    buckets: dict[str, S3Bucket] = {}
    actions: list[APIAction] = []
    edges: list[Edge] = []
    ground_truth: list[dict] = []

    pass_windows = build_pass_windows(manifest_by_pass, pass_ids)

    for rec, ordering_key, source_ref in records_in_order:
        event_id = require(rec, "eventID", source_ref)
        event_time = require(rec, "eventTime", source_ref)
        event_source = require(rec, "eventSource", source_ref)
        event_name = rec.get("eventName", "")
        region = rec.get("awsRegion")
        source_ip = rec.get("sourceIPAddress")
        user_agent = rec.get("userAgent")
        error_code = rec.get("errorCode")
        error_message = rec.get("errorMessage")
        read_only = rec.get("readOnly")
        event_category = rec.get("eventCategory", "Management")

        action = APIAction(
            node_id=event_id,
            event_name=event_name,
            event_source=event_source,
            event_time_utc=event_time,
            aws_region=region,
            source_ip=source_ip,
            user_agent=user_agent,
            error_code=error_code,
            error_message=error_message,
            event_category=event_category,
            read_only=read_only,
            raw_event_ref=source_ref,
            ordering_key=ordering_key,
        )
        actions.append(action)

        # --- IAM Principal ---
        user_identity = rec.get("userIdentity", {})
        principal_arn = user_identity.get("arn")
        if principal_arn:
            p = principals.get(principal_arn)
            if p is None:
                p = IAMPrincipal(
                    node_id=principal_arn,
                    principal_type=classify_principal_type(user_identity),
                    account_id=user_identity.get("accountId", ""),
                    name=user_identity.get("userName"),
                    first_seen_utc=event_time,
                    last_seen_utc=event_time,
                )
                principals[principal_arn] = p
            else:
                p.last_seen_utc = event_time
            access_key = user_identity.get("accessKeyId")
            if access_key:
                p.access_key_ids.add(access_key)

            edges.append(Edge("PERFORMED_BY", action.node_id, principal_arn))

        # --- Session (from sessionContext, when present) ---
        session_ctx = user_identity.get("sessionContext")
        if session_ctx:
            issuer_arn = session_ctx.get("sessionIssuer", {}).get("arn", principal_arn or "unknown")
            creation_ts = session_ctx.get("attributes", {}).get("creationDate", event_time)
            session_id = f"{issuer_arn}|{creation_ts}"
            s = sessions.get(session_id)
            if s is None:
                s = Session(
                    node_id=session_id,
                    session_type="sts-assume-role" if user_identity.get("type") == "AssumedRole" else "instance-profile",
                    creation_time_utc=creation_ts,
                    last_used_time_utc=event_time,
                    mfa_authenticated=session_ctx.get("attributes", {}).get("mfaAuthenticated") == "true",
                    source_ip=source_ip,
                    user_agent=user_agent,
                    principal_arn=principal_arn,
                )
                sessions[session_id] = s
            else:
                s.last_used_time_utc = event_time

            edges.append(Edge("ISSUED_IN", action.node_id, session_id))
            edges.append(Edge("BELONGS_TO", session_id, s.principal_arn or "unknown"))

        elif event_name == "ConsoleLogin":
            # console session with no sessionContext (pre-session event)
            session_id = f"console|{principal_arn}|{event_time}"
            s = Session(
                node_id=session_id,
                session_type="console",
                creation_time_utc=event_time,
                last_used_time_utc=event_time,
                mfa_authenticated=rec.get("additionalEventData", {}).get("MFAUsed") == "Yes",
                source_ip=source_ip,
                user_agent=user_agent,
                principal_arn=principal_arn,
            )
            sessions[session_id] = s
            edges.append(Edge("CREATES", action.node_id, session_id))
            if principal_arn:
                edges.append(Edge("BELONGS_TO", session_id, principal_arn))

        # --- EC2 Instance (resource target) ---
        for resource in rec.get("resources", []):
            r_type = resource.get("type", "")
            r_arn = resource.get("ARN")
            if not r_arn:
                continue
            if "instance" in r_type.lower() or ":instance/" in r_arn:
                instance_id = r_arn.split("/")[-1]
                inst = instances.get(instance_id)
                if inst is None:
                    inst = EC2Instance(
                        node_id=instance_id,
                        region=region,
                        first_seen_utc=event_time,
                        last_seen_utc=event_time,
                    )
                    instances[instance_id] = inst
                else:
                    inst.last_seen_utc = event_time
                edges.append(Edge("TARGETS", action.node_id, instance_id))
            elif "bucket" in r_type.lower() or ":::" in r_arn:
                bucket_arn = r_arn.split("/")[0]  # strip object key if present
                bkt = buckets.get(bucket_arn)
                if bkt is None:
                    bkt = S3Bucket(
                        node_id=bucket_arn,
                        region=region,
                        first_seen_utc=event_time,
                        last_seen_utc=event_time,
                    )
                    buckets[bucket_arn] = bkt
                else:
                    bkt.last_seen_utc = event_time
                edges.append(Edge("TARGETS", action.node_id, bucket_arn))

        # --- Ground truth linkage (kept OUT of node objects) ---
        # Per-technique detonate-window membership join against the formal
        # pass_ids only (see build_pass_windows / lookup_pass_window).
        matched_pass_id = lookup_pass_window(parse_iso(event_time), pass_windows)
        ground_truth.append({
            "event_id": event_id,
            "event_time_utc": event_time,
            "pass_id": matched_pass_id,
            "is_synthetic_pass_event": matched_pass_id is not None,
        })

    # --- Materialize NEXT edges ---
    actions_sorted = sorted(actions, key=lambda a: a.ordering_key)

    session_of_action = {}
    for e in edges:
        if e.edge_type == "ISSUED_IN":
            session_of_action[e.source] = e.target

    # NEXT edges within real (ISSUED_IN-backed) sessions only. Actions with
    # no ISSUED_IN/CREATES edge (~95% of the dataset, since forensiq-dev
    # authenticates via static IAM keys and CloudTrail never attaches a
    # sessionContext for that) get NO NEXT edges for now. An inactivity-gap
    # pseudo-session heuristic (InferredEpisode) was investigated for this
    # bucket but is NOT implemented yet — see module docstring: a same-region
    # large-gap phenomenon was found in the 2026-08-12 ordering-fix re-check
    # that was never isolated on its own, so the underlying gap measurements
    # aren't trusted enough to build episode boundaries from yet.
    sessioned_actions = [a for a in actions_sorted if a.node_id in session_of_action]

    by_real_session: dict[str, list[APIAction]] = defaultdict(list)
    for a in sessioned_actions:
        by_real_session[session_of_action[a.node_id]].append(a)
    for session_id, seq in by_real_session.items():
        for i in range(len(seq) - 1):
            edges.append(Edge("NEXT", seq[i].node_id, seq[i + 1].node_id))

    return principals, sessions, instances, buckets, actions_sorted, edges, ground_truth


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def write_jsonl(path: Path, items: list[dict]):
    with open(path, "w", encoding="utf-8") as f:
        for item in items:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")


def load_pass_ids(path: Path) -> set:
    """formal-pass-ids.json is a dict keyed by incident_type
    (full/contained/recon), each a list of pass_ids — not a flat list.
    Flatten it here rather than assuming json.load(f) is already a list."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        flat = set()
        for v in data.values():
            flat.update(v)
        return flat
    return set(data)


def main():
    ap = argparse.ArgumentParser(description="ForensIQ Phase 2 normalization")
    ap.add_argument("--input-dir", required=True, type=Path)
    ap.add_argument("--manifest", required=True, type=Path)
    ap.add_argument("--pass-ids", required=True, type=Path)
    ap.add_argument("--output-dir", required=True, type=Path)
    args = ap.parse_args()

    if not args.input_dir.exists():
        raise NormalizationError(f"Input dir does not exist: {args.input_dir}")
    if not args.manifest.exists():
        raise NormalizationError(f"Manifest not found: {args.manifest}")
    if not args.pass_ids.exists():
        raise NormalizationError(f"Pass-ids file not found: {args.pass_ids}")

    pass_ids = load_pass_ids(args.pass_ids)

    manifest_by_pass = {}
    with open(args.manifest, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            # Not every manifest line carries a pass_id (campaign_start,
            # campaign_end, type_complete, pass_delay_* are campaign/type-
            # scoped, not pass-scoped) — skip those. Per-pass lines all
            # share one pass_id, so this dict naturally ends up holding
            # each pass_id's LAST line in file order, which is always its
            # pass_end record (the one with the "results" detonate windows
            # this script needs) since nothing is logged after pass_end
            # for a given pass_id.
            pass_id = entry.get("pass_id")
            if pass_id is None:
                continue
            manifest_by_pass[pass_id] = entry

    missing = pass_ids - set(manifest_by_pass.keys())
    if missing:
        raise NormalizationError(
            f"{len(missing)} pass_id(s) in formal-pass-ids.json have no "
            f"matching manifest entry: {sorted(missing)[:5]}..."
        )

    files_by_region = discover_and_order_files(args.input_dir)
    total_files = sum(len(v) for v in files_by_region.values())
    print(f"Discovered {total_files} CloudTrail delivery files across "
          f"{len(files_by_region)} region(s): "
          f"{ {r: len(v) for r, v in files_by_region.items()} }", file=sys.stderr)

    records_in_order, tie_fallback_count = load_records_in_order(files_by_region)
    print(f"Loaded {len(records_in_order)} raw records.", file=sys.stderr)
    print(f"Cross-region eventTime tie fallbacks (last resort): {tie_fallback_count}", file=sys.stderr)

    principals, sessions, instances, buckets, actions, edges, ground_truth = normalize(
        records_in_order, pass_ids, manifest_by_pass
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(args.output_dir / "nodes_iam_principal.jsonl", [p.to_dict() for p in principals.values()])
    write_jsonl(args.output_dir / "nodes_session.jsonl", [s.to_dict() for s in sessions.values()])
    write_jsonl(args.output_dir / "nodes_ec2_instance.jsonl", [i.to_dict() for i in instances.values()])
    write_jsonl(args.output_dir / "nodes_s3_bucket.jsonl", [b.to_dict() for b in buckets.values()])
    write_jsonl(args.output_dir / "nodes_api_action.jsonl", [a.to_dict() for a in actions])
    write_jsonl(args.output_dir / "edges.jsonl", [e.to_dict() for e in edges])
    write_jsonl(args.output_dir / "ground_truth.jsonl", ground_truth)  # kept separate — see module docstring

    print(f"Wrote: {len(principals)} IAM principals, {len(sessions)} sessions, "
          f"{len(instances)} EC2 instances, {len(buckets)} S3 buckets, "
          f"{len(actions)} API actions, {len(edges)} edges.", file=sys.stderr)
    print(f"Output: {args.output_dir}", file=sys.stderr)


if __name__ == "__main__":
    main()
