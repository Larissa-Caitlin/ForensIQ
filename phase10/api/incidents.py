"""
ForensIQ Phase 10h -- shared incident-building logic for the live API.

This is the SAME real-data sourcing and merge logic
extract_multi_incident_data.py / extract_heldout_incident_data.py already
used to write static app/data/*.json snapshots (see those two scripts'
docstrings for the original source-file list) -- refactored into
importable functions that return the data in-memory instead of writing
it to disk, and re-run fresh on every call via sources.py's mtime-gated
readers rather than once at export time.

Scope, stated plainly: this serves the SAME 12 incidents the static
export covered (the 7 training incidents PHASE10B_SELECTION_REPORT.md
selected for diversity, + all 5 held-out incidents) -- not all 19
training-eligible incidents. mitre_mapping_results_final.jsonl itself
only has real Phase 6 technique/ordering resolution for these 7 training
incidents' events (running that resolution against the other 12 training
incidents would mean re-running Phase 6/8 pipeline stages, which is
explicitly out of scope for this frontend-adjacent change). "Live" here
means "recomputed from the real source files on every request," not
"expanded to a larger incident set."
"""
import threading

import sources
from timeline_merge import build_unified_timeline, apply_timeline_positions
from fallback_trigger import AMBIGUOUS_EVENT_FAMILIES

# Same 7 short_ids, same reason, as extract_multi_incident_data.py's
# SELECTED_SHORT_IDS -- see PHASE10B_SELECTION_REPORT.md for the ranked
# selection table. This is an editorial/curation choice made once for the
# demo, not a live-changing quantity, so it stays a constant here exactly
# like it was in the static-export script.
TRAINING_SHORT_IDS = ["3abf44d8", "bd55e423", "3ffce392", "900a3c88", "02d11a1e", "534e3724", "883597a6"]

ORDERING_SOURCES = ["timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"]


def _held_out_short_ids():
    return sorted({p[:8] for p in sources.held_out_pass_id_set()})


def _resolve_full_pass_id(short_id, candidate_pass_ids):
    match = next((p for p in candidate_pass_ids if p.startswith(short_id)), None)
    if not match:
        raise KeyError(f"no incident found for short_id prefix {short_id!r}")
    return match


# --- Identity cache: short_id -> (pass_id, is_held_out) -------------------
# Phase 10i fix. Resolving a TRAINING short_id's identity used to call
# sources.ground_truth_pass_id_by_event() -- the one function in this
# codebase that opens ground_truth.jsonl through GroundTruthGuard -- on
# EVERY call, including from get_custody_status(). That made
# /api/custody/<id> secretly guard-dependent for 7 of the 12 incidents,
# contradicting the claim that custody never touches the guard.
#
# The fix: this 12-entry mapping is small, cheap to hold in memory, and
# only needs to change if held_out_incidents.json or ground_truth.jsonl
# themselves change (rare -- a Phase 4/2 rerun, not routine dashboard
# traffic). So it's resolved through the guard ONCE (mtime-gated, same
# cache-with-invalidation principle as sources.py, protected by
# sources.py's own _ground_truth_lock so this population step can never
# overlap with another guarded read even under threaded=True) and cached;
# every call after that -- including every /api/custody/<id> request --
# is a plain dict lookup that never touches builtins.open, the guard, or
# any lock at all. This is what makes the custody route genuinely safe to
# run concurrently: it doesn't just avoid NEEDING the guard, it now
# provably never calls into guarded code on the request path.
_identity_cache = {"key": None, "map": None}
_identity_cache_lock = threading.Lock()


def _build_identity_map():
    held_out_ids = sources.held_out_pass_id_set()
    held_out_short = sorted({p[:8] for p in held_out_ids})
    out = {}
    for short_id in held_out_short:
        out[short_id] = (_resolve_full_pass_id(short_id, held_out_ids), True)

    all_recs = sources.mitre_results()
    all_flagged_ids = {r["event_id"] for r in all_recs}
    pass_id_by_event = sources.ground_truth_pass_id_by_event(all_flagged_ids)  # the ONE guarded call, made here only
    training_candidate_ids = {pid for pid in pass_id_by_event.values() if pid not in held_out_ids}
    for short_id in TRAINING_SHORT_IDS:
        out[short_id] = (_resolve_full_pass_id(short_id, training_candidate_ids), False)
    return out


def _all_identities():
    key = (sources.HELD_OUT_INCIDENTS_PATH.stat().st_mtime, sources.GROUND_TRUTH_PATH.stat().st_mtime)
    with _identity_cache_lock:
        if _identity_cache["key"] == key:
            return _identity_cache["map"]
    fresh = _build_identity_map()  # built outside the lock -- the guard's own lock covers the actually-unsafe part
    with _identity_cache_lock:
        _identity_cache["key"] = key
        _identity_cache["map"] = fresh
        return fresh


def _incident_identity(short_id):
    """-> (pass_id, is_held_out) for any of the 12 live-served incidents.
    Guard-free on every call except the rare first-call-after-a-real-
    source-file-change cache rebuild (see _build_identity_map)."""
    identities = _all_identities()
    if short_id not in identities:
        raise KeyError(f"{short_id!r} is not one of the incidents this API serves "
                        f"(training: {TRAINING_SHORT_IDS}, held-out: {_held_out_short_ids()})")
    return identities[short_id]


def _build_incident(short_id):
    """Returns (pid, is_held_out, resolved_recs, unresolved_recs,
    all_recs_for_incident) for one incident, live from the real Phase
    6/8 result files -- the shared first half of both
    get_incident_detail() and build_manifest_entries()."""
    pid, is_held_out = _incident_identity(short_id)
    all_recs = sources.heldout_results() if is_held_out else sources.mitre_results()
    all_flagged_ids = {r["event_id"] for r in all_recs}
    held_out_ids = sources.held_out_pass_id_set()

    pass_id_by_event = sources.ground_truth_pass_id_by_event(all_flagged_ids)
    if is_held_out:
        incident_event_ids = {eid for eid, p in pass_id_by_event.items() if p == pid}
    else:
        incident_event_ids = {eid for eid, p in pass_id_by_event.items() if p == pid and p not in held_out_ids}

    incident_all_recs = [r for r in all_recs if r["event_id"] in incident_event_ids]
    resolved_recs = [r for r in incident_all_recs if r["technique_id"] is not None]
    unresolved_recs = [r for r in incident_all_recs if r["technique_id"] is None]
    return pid, is_held_out, resolved_recs, unresolved_recs, incident_all_recs


def get_incident_detail(short_id):
    """Full per-incident payload -- same shape as the old app/data/<id>.json
    static export."""
    pid, is_held_out, resolved_recs, unresolved_recs, incident_all_recs = _build_incident(short_id)

    ev_meta = sources.event_meta()
    event_time = {eid: m["event_time_utc"] for eid, m in ev_meta.items()}
    event_name = {eid: m["event_name"] for eid, m in ev_meta.items()}
    raw_event_ref = {eid: m["raw_event_ref"] for eid, m in ev_meta.items()}

    steps = build_unified_timeline_safe(resolved_recs, unresolved_recs, event_time, event_name, raw_event_ref)
    merged_nodes = apply_timeline_positions(steps)

    triage = sources.triage_by_node() if not is_held_out else {}
    api_nodes = []
    for r in merged_nodes:
        eid = r["event_id"]
        t = triage.get(eid, {})
        api_nodes.append({
            "id": eid,
            "node_type": "api_action",
            "event_name": event_name.get(eid),
            "event_time_utc": event_time.get(eid),
            "technique_id": r["technique_id"],
            "technique_name": r["technique_name"],
            "tactic": r["tactic"],
            "technique_confidence": r["technique_confidence"],
            "resolution_path": r["resolution_path"],
            "node_classification_confidence": r["node_classification_confidence"],
            "ordering_position": r["ordering_position"],
            "ordering_source": r["ordering_source"],
            "timeline_position": r["timeline_position"],
            "timeline_ordering_source": r["timeline_ordering_source"],
            "placement": r["placement"],
            "rl_action_name": t.get("action_name") if not is_held_out else None,
        })
    api_nodes.sort(key=lambda n: (n["timeline_position"], n["placement"] != "pipeline"))

    incident_ids = {r["event_id"] for r in resolved_recs} | {r["event_id"] for r in unresolved_recs}
    context_edges = []
    connected_entity_ids = set()
    for e in sources.all_edges():
        if e["edge_type"] == "NEXT":
            continue
        src, tgt = e["source"], e["target"]
        if src in incident_ids and tgt not in incident_ids:
            context_edges.append({"source": src, "target": tgt, "edge_type": e["edge_type"]})
            connected_entity_ids.add(tgt)
        elif tgt in incident_ids and src not in incident_ids:
            context_edges.append({"source": tgt, "target": src, "edge_type": e["edge_type"]})
            connected_entity_ids.add(src)
        elif src in incident_ids and tgt in incident_ids:
            context_edges.append({"source": src, "target": tgt, "edge_type": e["edge_type"]})
    seen, deduped = set(), []
    for e in context_edges:
        key = (e["source"], e["target"], e["edge_type"])
        if key not in seen:
            seen.add(key)
            deduped.append(e)
    context_edges = deduped

    entity_nodes = []
    for node_type, (recs, fields) in sources.entity_records().items():
        for nid in connected_entity_ids:
            if nid in recs:
                r = recs[nid]
                entity_nodes.append({
                    "id": nid, "node_type": node_type,
                    "label": nid.split("/")[-1] if "/" in nid else nid.split(":")[-1],
                    **{k: r.get(k) for k in fields},
                })

    all_flagged_nodes = [{"id": r["event_id"], "technique_id": r["technique_id"], "resolution_path": r["resolution_path"]}
                          for r in incident_all_recs]

    stages = sources.custody_stages_by_index()
    stage_indices = (12,) if is_held_out else (4, 5, 6)
    custody = [{"stage_index": stages[i]["stage_index"], "stage_name": stages[i]["stage_name"],
                "chain_hash": stages[i]["chain_hash"], "signature": stages[i]["signature"]}
               for i in stage_indices if i in stages]

    return {
        "pass_id": pid, "short_id": short_id,
        "dataset": "held_out" if is_held_out else "training",
        "training_set": not is_held_out, "held_out": is_held_out,
        "api_action_nodes": api_nodes, "entity_nodes": entity_nodes,
        "context_edges": context_edges, "all_flagged_nodes": all_flagged_nodes,
        "custody": custody,
    }


def build_unified_timeline_safe(resolved_recs, unresolved_recs, event_time, event_name, raw_event_ref):
    return build_unified_timeline(resolved_recs, unresolved_recs, event_time, event_name,
                                   sources.global_order_index(), raw_event_ref)


def _manifest_entry_for(short_id):
    pid, is_held_out, resolved_recs, unresolved_recs, incident_all_recs = _build_incident(short_id)
    ev_meta = sources.event_meta()
    event_time = {eid: m["event_time_utc"] for eid, m in ev_meta.items()}
    event_name = {eid: m["event_name"] for eid, m in ev_meta.items()}
    raw_event_ref = {eid: m["raw_event_ref"] for eid, m in ev_meta.items()}
    steps = build_unified_timeline_safe(resolved_recs, unresolved_recs, event_time, event_name, raw_event_ref)
    merged_nodes = apply_timeline_positions(steps)

    api_nodes = [{
        "technique_id": r["technique_id"], "ordering_source": r["ordering_source"],
        "ordering_position": r["ordering_position"], "resolution_path": r["resolution_path"],
        "placement": r["placement"], "timeline_position": r["timeline_position"],
        "event_name": event_name.get(r["event_id"]),
    } for r in merged_nodes]

    incident_ids = {r["event_id"] for r in resolved_recs} | {r["event_id"] for r in unresolved_recs}
    connected_entity_ids = set()
    edge_count = 0
    seen_edges = set()
    for e in sources.all_edges():
        if e["edge_type"] == "NEXT":
            continue
        src, tgt = e["source"], e["target"]
        if src in incident_ids and tgt not in incident_ids:
            key = (src, tgt, e["edge_type"])
            other = tgt
        elif tgt in incident_ids and src not in incident_ids:
            key = (tgt, src, e["edge_type"])
            other = src
        elif src in incident_ids and tgt in incident_ids:
            key = (src, tgt, e["edge_type"])
            other = None
        else:
            continue
        if key not in seen_edges:
            seen_edges.add(key)
            edge_count += 1
            if other:
                connected_entity_ids.add(other)
    entity_recs = sources.entity_records()
    entity_count = sum(1 for nid in connected_entity_ids
                        if any(nid in recs for recs, _fields in entity_recs.values()))

    resolved_only = [n for n in api_nodes if n["placement"] == "pipeline"]
    unresolved_only = [n for n in api_nodes if n["placement"] == "chronological"]
    techniques_present = sorted(set(n["technique_id"] for n in resolved_only))
    ordering_sources_present = sorted({n["ordering_source"] for n in resolved_only if n["ordering_source"]},
                                       key=ORDERING_SOURCES.index)
    n_det = sum(1 for n in resolved_only if n["resolution_path"] == "deterministic")
    n_rag = sum(1 for n in resolved_only if n["resolution_path"] == "rag_fallback")

    entry = {
        "short_id": short_id, "pass_id": pid,
        "dataset": "held_out" if is_held_out else "training", "held_out": is_held_out,
        "techniques": techniques_present, "ordering_sources": ordering_sources_present,
        "resolution_path_mix": {"deterministic": n_det, "rag_fallback": n_rag},
        "node_counts": {
            "api_action": len(resolved_only), "api_action_unresolved": len(unresolved_only),
            "api_action_total_timeline": len(api_nodes), "entity": entity_count,
            "total": len(api_nodes) + entity_count,
        },
        "edge_count": edge_count,
        "distinct_ordering_steps": len(set(n["ordering_position"] for n in resolved_only)) if resolved_only else 0,
        "distinct_timeline_steps": len(set(n["timeline_position"] for n in api_nodes)) if api_nodes else 0,
        "max_burst_cluster_size": max(
            [sum(1 for n in resolved_only if n["ordering_position"] == p and n["ordering_source"] == "burst_unordered")
             for p in set(n["ordering_position"] for n in resolved_only)] + [0]
        ) if resolved_only else 0,
    }
    if is_held_out:
        entry["ambiguous_family_events"] = None
        entry["unresolved_count"] = len(unresolved_only)
        entry["total_flagged"] = len(incident_all_recs)
    else:
        amb_count = sum(1 for n in api_nodes if n["event_name"] in AMBIGUOUS_EVENT_FAMILIES)
        entry["ambiguous_family_events"] = amb_count
    return entry


def list_incident_summaries():
    """Manifest.json-shaped list, live-recomputed."""
    tier_map = sources.tier_by_pass_id()
    all_short_ids = TRAINING_SHORT_IDS + _held_out_short_ids()
    entries = []
    for short_id in all_short_ids:
        entry = _manifest_entry_for(short_id)
        entry["tier"] = tier_map.get(entry["pass_id"])
        entries.append(entry)
    return entries


def get_custody_status(short_id):
    """Live re-verification (not a cached prior result) of the whole
    custody chain, reported alongside which stage(s) are this incident's."""
    pid, is_held_out = _incident_identity(short_id)
    result = sources.verify_custody_chain()
    stages = sources.custody_stages_by_index()
    stage_indices = (12,) if is_held_out else (4, 5, 6)

    # A stage counts as independently verified only if the chain
    # verification reached at least that far without a break -- once
    # verify_chain() hits a broken link, every stage after it is
    # untrustworthy too (that's what hash-chaining means), regardless of
    # whether that later stage's own hash/signature would check out in
    # isolation.
    reached = result.entries_checked if result.ok else (
        result.first_failure_index if result.first_failure_index is not None else 0)
    incident_stages = []
    for i in stage_indices:
        if i not in stages:
            continue
        s = stages[i]
        verified = result.ok or i < (result.first_failure_index or 0)
        incident_stages.append({
            "stage_index": s["stage_index"], "stage_name": s["stage_name"],
            "chain_hash": s["chain_hash"], "signature": s["signature"], "verified": verified,
        })

    return {
        "short_id": short_id, "pass_id": pid,
        "chain_ok": result.ok, "entries_checked": result.entries_checked,
        "first_failure_index": result.first_failure_index, "first_failure_reason": result.first_failure_reason,
        "incident_stages": incident_stages,
        "sealed": len(incident_stages) > 0,
        "verified": result.ok and len(incident_stages) > 0,
    }
