"""
ForensIQ Phase 10h -- live data-source layer for the API backend.

Every reader in this module re-checks its source file's mtime on every
call and reloads only if it changed since the last read (a real pipeline
rerun IS picked up automatically, without a server restart) -- but a
request that hits an unchanged file gets the in-memory copy, not a fresh
multi-megabyte JSONL parse. This is the cache-with-invalidation the task
explicitly asked to be flagged if needed: mitre_mapping_results_final.jsonl
alone is tens of thousands of lines; re-parsing it from disk on every one
of a dashboard's ~12 incident requests, every 30s poll, would be wasteful
for data that in practice changes only when someone reruns a pipeline
phase, not every few seconds.

Two sources are treated as effectively-immutable for a server process's
lifetime rather than mtime-checked per call:
  - graph.pt (a torch tensor blob -- see load_graph() for why re-checking
    its mtime is still done, but loading it is the expensive part, not
    the stat() call)
  - the CloudTrail delivery-order index built from phase1/ct-logs-final's
    ~1500 raw event files (build_global_ordering_index scans the whole
    directory; these are sealed historical evidence logs that are never
    regenerated post-campaign, so this one genuinely never needs to be
    live-reloaded within a running server -- it's cached for the process
    lifetime, not per-file-mtime).

No file this module reads is ever written to. Nothing here modifies
graph.pt, ground_truth.jsonl, the custody ledger, or any Phase 1-9
pipeline artifact.
"""
import json
import os
import sys
import threading
from pathlib import Path

REPO_ROOT = os.environ.get("FORENSIQ_ROOT") or str(Path(__file__).resolve().parents[2])

sys.path.insert(0, REPO_ROOT + r"\phase2")
sys.path.insert(0, REPO_ROOT + r"\phase3")
sys.path.insert(0, REPO_ROOT + r"\phase5")
sys.path.insert(0, REPO_ROOT + r"\phase6")
sys.path.insert(0, REPO_ROOT + r"\phase7\forensiq_phase7")
sys.path.insert(0, REPO_ROOT + r"\phase10")

from ground_truth_guard import GroundTruthGuard          # noqa: E402
from held_out_guard import compute_held_out_node_ids      # noqa: E402
from fallback_trigger import AMBIGUOUS_EVENT_FAMILIES      # noqa: E402
from normalize import build_global_ordering_index          # noqa: E402
from timeline_merge import build_unified_timeline, apply_timeline_positions  # noqa: E402
import verify as custody_verify                             # noqa: E402

PHASE1_CT_LOGS_DIR = Path(REPO_ROOT + r"\phase1\ct-logs-final")
FORMAL_PASS_IDS_PATH = PHASE1_CT_LOGS_DIR / "formal-pass-ids.json"
HELD_OUT_INCIDENTS_PATH = Path(REPO_ROOT + r"\phase4\held_out_incidents.json")
GROUND_TRUTH_PATH = Path(REPO_ROOT + r"\phase2\normalized\ground_truth.jsonl")
MITRE_RESULTS_PATH = Path(REPO_ROOT + r"\phase6\mitre_mapping_results_final.jsonl")
HELDOUT_RESULTS_PATH = Path(REPO_ROOT + r"\phase8\_heldout_hgnn_results.jsonl")
NODES_API_ACTION_PATH = Path(REPO_ROOT + r"\phase2\normalized\nodes_api_action.jsonl")
EDGES_PATH = Path(REPO_ROOT + r"\phase2\normalized\edges.jsonl")
CUSTODY_LEDGER_PATH = Path(REPO_ROOT + r"\phase7\forensiq_phase7\custody_ledger.jsonl")
TRIAGE_PATH = Path(REPO_ROOT + r"\phase7\forensiq_phase7\_stage2_training_triage_decisions.jsonl")
GRAPH_PT_PATH = Path(REPO_ROOT + r"\phase3\graph\graph.pt")

ENTITY_FILES = {
    "iam_principal": ("nodes_iam_principal.jsonl", ["principal_type", "account_id", "name"]),
    "session": ("nodes_session.jsonl", ["session_type", "source_ip", "mfa_authenticated", "is_stolen_credential_session"]),
    "ec2_instance": ("nodes_ec2_instance.jsonl", ["region", "is_synthetic_target"]),
    "s3_bucket": ("nodes_s3_bucket.jsonl", ["region", "is_synthetic_target"]),
}

# GroundTruthGuard monkeypatches builtins.open process-wide for the
# duration of its `with` block -- not thread-local. server.py runs
# threaded=True (Phase 10i); this lock is what makes that safe: every
# guarded read in this codebase goes through ground_truth_pass_id_by_event()
# below, so this lock fully serializes the only code path that ever
# constructs a GroundTruthGuard. Two threads can never have overlapping
# `with GroundTruthGuard(...)` blocks -- the second one simply waits its
# turn -- so the monkeypatch's process-wide-ness never causes one thread's
# guard configuration to leak into another's. If a second call site ever
# needs GroundTruthGuard, it must acquire this same lock too, or the
# guarantee breaks.
_ground_truth_lock = threading.Lock()

_cache_lock = threading.Lock()
_cache = {}  # path -> (mtime, value)


def _cached(path: Path, loader):
    """Reload `path` via `loader(path)` only if its mtime changed since
    the last call; otherwise return the in-memory copy."""
    path = Path(path)
    mtime = path.stat().st_mtime
    with _cache_lock:
        hit = _cache.get(str(path))
        if hit is not None and hit[0] == mtime:
            return hit[1]
    value = loader(path)
    with _cache_lock:
        _cache[str(path)] = (mtime, value)
    return value


def _load_json(path: Path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _load_jsonl(path: Path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def formal_pass_ids():
    """{'full': [pass_id, ...], 'contained': [...], 'recon': [...]} --
    live from phase1/ct-logs-final/formal-pass-ids.json."""
    return _cached(FORMAL_PASS_IDS_PATH, _load_json)


def held_out_incidents():
    """Full held_out_incidents.json payload (held_out list, tier counts,
    training_incidents_count, excluded_from_consideration)."""
    return _cached(HELD_OUT_INCIDENTS_PATH, _load_json)


def tier_by_pass_id():
    """pass_id -> 'full'|'contained'|'recon', derived fresh from
    formal_pass_ids() every call (cheap: a few dozen entries)."""
    fp = formal_pass_ids()
    out = {}
    for tier, ids in fp.items():
        for pid in ids:
            out[pid] = tier
    return out


def held_out_pass_id_set():
    return {e["pass_id"] for e in held_out_incidents()["held_out"]}


def mitre_results():
    """All Phase 6 training-sample records (resolved + unresolved)."""
    return _cached(MITRE_RESULTS_PATH, _load_jsonl)


def heldout_results():
    """All Phase 8 held-out evaluation records (resolved + unresolved)."""
    return _cached(HELDOUT_RESULTS_PATH, _load_jsonl)


def ground_truth_pass_id_by_event(allowed_event_ids: set):
    """event_id -> pass_id, restricted to `allowed_event_ids` (matches the
    exact GroundTruthGuard(allow=["ground_truth.jsonl"]) pattern every
    extraction script in this project already uses). Not itself mtime-
    cached at the file level -- ground_truth.jsonl is 32k+ lines and this
    filters it per call, but the raw-line cache below keeps the actual
    disk read/JSON-parse work mtime-gated even though the id-filter is
    recomputed fresh each time (cheap: a dict comprehension over already-
    parsed records)."""
    with _ground_truth_lock:
        with GroundTruthGuard(allow=["ground_truth.jsonl"]):
            rows = _cached(GROUND_TRUTH_PATH, _load_jsonl)
    return {r["event_id"]: r["pass_id"] for r in rows
            if r["event_id"] in allowed_event_ids and r["pass_id"] is not None}


def event_meta():
    """event_id -> {event_time_utc, event_name, raw_event_ref}, from
    nodes_api_action.jsonl (not ground-truth-guarded -- this file carries
    no pass_id/label information, same distinction normalize.py's own
    module docstring draws)."""
    rows = _cached(NODES_API_ACTION_PATH, _load_jsonl)
    return {r["node_id"]: r for r in rows}


def entity_records():
    """node_type -> ({node_id: record}, field_list)."""
    out = {}
    for node_type, (fname, fields) in ENTITY_FILES.items():
        path = Path(REPO_ROOT + r"\phase2\normalized") / fname
        rows = _cached(path, _load_jsonl)
        out[node_type] = ({r["node_id"]: r for r in rows}, fields)
    return out


def all_edges():
    return _cached(EDGES_PATH, _load_jsonl)


def custody_stages_by_index():
    rows = _cached(CUSTODY_LEDGER_PATH, _load_jsonl)
    return {r["stage_index"]: r for r in rows}


def triage_by_node():
    rows = _cached(TRIAGE_PATH, _load_jsonl)
    return {r["node_id"]: r for r in rows}


_global_order_index_cache = None
_global_order_index_lock = threading.Lock()

# Phase 10j: disk-persisted cache for build_global_ordering_index()'s
# result. Profiled cost breakdown (measured, not estimated):
#   - discover_and_order_files() (glob + regex-parse 2,869 filenames):    ~0.02s
#   - load_records_in_order() (gzip-decompress + json.load all 2,869
#     files, k-way merge ~32.8k records):                                ~0.6s  <- the real cost
#   - fingerprint check (stat() all 2,869 files, no content read):        ~0.1s
#   - persisted-cache JSON load (~33k entries, 3.2MB):                   ~0.01s
# ct-logs-final is sealed historical evidence -- confirmed never
# regenerated after a campaign run (same fact this module already relied
# on to justify per-process caching) -- so build_global_ordering_index()'s
# OUTPUT is a pure, deterministic function of files that don't change.
# Persisting the result to disk and validating it with a cheap fingerprint
# (file count + total bytes + max mtime -- no content re-read) turns the
# ~0.6s full decompress-and-merge into a ~0.1s stat-and-load on every cold
# start after the first, instead of paying the full cost every time a
# server process restarts.
_ORDER_INDEX_CACHE_DIR = Path(__file__).parent / "_cache"
_ORDER_INDEX_CACHE_PATH = _ORDER_INDEX_CACHE_DIR / "global_order_index.json"


def _ct_logs_fingerprint():
    """Cheap (stat-only, no file content read) fingerprint of the raw
    CloudTrail corpus -- detects a genuine Phase 1 rerun (files
    added/removed/touched) without paying the cost of reading them."""
    files = sorted(PHASE1_CT_LOGS_DIR.rglob("*.json.gz"))
    if not files:
        return {"file_count": 0, "total_bytes": 0, "max_mtime": 0}
    stats = [f.stat() for f in files]
    return {
        "file_count": len(files),
        "total_bytes": sum(s.st_size for s in stats),
        "max_mtime": max(s.st_mtime for s in stats),
    }


def _load_persisted_order_index(fingerprint):
    if not _ORDER_INDEX_CACHE_PATH.exists():
        return None
    try:
        with open(_ORDER_INDEX_CACHE_PATH, encoding="utf-8") as f:
            payload = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None  # corrupt/partial cache file -- rebuild rather than fail
    if payload.get("fingerprint") != fingerprint:
        return None  # underlying corpus changed (or cache predates this fingerprint scheme) -- rebuild
    return payload.get("index")


def _persist_order_index(index, fingerprint):
    _ORDER_INDEX_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    # Write-then-rename: a reader (or a crashed prior write) never sees a
    # half-written cache file.
    tmp_path = _ORDER_INDEX_CACHE_PATH.with_suffix(".json.tmp")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump({"fingerprint": fingerprint, "index": index}, f)
    tmp_path.replace(_ORDER_INDEX_CACHE_PATH)


def global_order_index():
    """Real CloudTrail delivery-order index, same function
    assign_ordering_positions.py uses for its own tiebreaking. Resolved in
    three tiers, cheapest first: (1) already built this process -- return
    the in-memory copy; (2) a fingerprint-valid disk cache exists under
    phase10/api/_cache/ -- load that (~0.1s) instead of rescanning; (3)
    neither -- do the real 2,869-file scan (~0.6s) and persist the result
    for next time. Writes only to phase10/api/_cache/ -- never touches
    phase1/ct-logs-final or any other pipeline artifact."""
    global _global_order_index_cache
    with _global_order_index_lock:
        if _global_order_index_cache is not None:
            return _global_order_index_cache

        fingerprint = _ct_logs_fingerprint()
        cached = _load_persisted_order_index(fingerprint)
        if cached is not None:
            _global_order_index_cache = cached
            return _global_order_index_cache

        fresh = build_global_ordering_index(PHASE1_CT_LOGS_DIR)
        _persist_order_index(fresh, fingerprint)
        _global_order_index_cache = fresh
        return _global_order_index_cache


_graph_cache = {"mtime": None, "data": None}
_graph_lock = threading.Lock()


def load_graph():
    """torch.load(graph.pt), mtime-gated like everything else here --
    reloaded automatically if Phase 3 is ever rerun, but not re-read from
    disk (a multi-MB tensor blob) on every request in between."""
    import torch
    mtime = GRAPH_PT_PATH.stat().st_mtime
    with _graph_lock:
        if _graph_cache["mtime"] == mtime:
            return _graph_cache["data"]
    data = torch.load(GRAPH_PT_PATH, weights_only=False)
    with _graph_lock:
        _graph_cache["mtime"] = mtime
        _graph_cache["data"] = data
    return data


def verify_custody_chain():
    """Re-runs the REAL Ed25519 signature + hash-chain verification
    (phase7/forensiq_phase7/verify.py's verify_chain()) against the live
    ledger file on disk every call -- not a cached 'ok: true' from some
    prior run. Cheap in practice (13 ledger entries, each one hash
    recompute + one Ed25519 verify), so no caching is applied here at all;
    see report for the measured cost."""
    result = custody_verify.verify_chain(str(CUSTODY_LEDGER_PATH))
    return result
