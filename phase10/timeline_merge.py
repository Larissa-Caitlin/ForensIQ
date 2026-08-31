"""
Phase 10f: builds a unified timeline position for BOTH resolved and
unresolved flagged nodes, without touching assign_ordering_positions.py or
its resolved-only ordering logic (that file/mechanism stays exactly as is --
this only adds a second, separate placement axis for the report/graph
timeline).

DESIGN (documented, not silently decided):
- Resolved nodes' real ordering_position/ordering_source are never modified.
- Grouping key reused from the real algorithm: (event_time_utc, event_name)
  -- verified empirically that every real ordering_position's members share
  exactly one event_name (0 violations across all 7 selected training
  incidents), so this key faithfully identifies "the same real burst/event"
  a resolved position represents. This is used ONLY for merge-matching
  (deciding whether an unresolved node belongs to an existing resolved
  position) -- never for ordering, see below.
- An unresolved node merges into an EXISTING resolved position when its own
  (event_time_utc, event_name) exactly matches that position's key -- this
  is the same "same real-world instant, same action" criterion
  assign_tie_group() itself uses internally.
- An unresolved node with no matching resolved position becomes (or joins) a
  brand-new step.
- SEQUENCE tie-break (Phase 10g revision): steps are sorted by
  (event_time_utc, global_order_index), NOT event_name. Two real bugs found
  and fixed together here:
    1. The original event_name-alphabetical tie-break was a documented
       placeholder for NEW unresolved-only steps sharing a timestamp with no
       resolved match -- disclosed as arbitrary, not yet replaced.
    2. Investigating (1) surfaced a SEPARATE, more serious bug: the same
       event_name-alphabetical key was ALSO being used to sort steps that
       already have a real ordering_position, and for positions that share
       an exact event_time_utc (confirmed real, e.g. 900a3c88's
       15:57:27Z group: real ordering_position 6/7/8 for GetCallerIdentity/
       DescribeInstances/ListInstanceAssociations), alphabetical-by-name
       does NOT preserve the real 6<7<8 order (verified: it produced
       timeline_position 24/23/26 -- positions 6 and 7 swapped). This
       silently contradicted the trusted Phase 6 ordering_position's own
       already-correct relative sequence.
    Both are fixed the same way: `global_order_index`, built by
    phase2/normalize.py's build_global_ordering_index() (the SAME function
    assign_ordering_positions.py itself already uses for its own delivery-
    order tie-breaking -- not reimplemented, reused directly, and it is
    exactly this project's own trusted "real CloudTrail delivery order"
    signal, not a guess). Verified before adopting it: for the 6/7/8 example
    above, global_order_index gives 13349/13351/13353 -- correctly
    monotonic. `raw_event_ref` (needed to look up an event's
    global_order_index entry) is already present on every node in
    nodes_api_action.jsonl, resolved or not, so this is available for
    unresolved nodes too, not just resolved ones.
"""
from collections import defaultdict


def build_unified_timeline(resolved_recs, unresolved_recs, event_time_by_id, event_name_by_id,
                            global_order_index, raw_event_ref_by_id):
    """
    resolved_recs / unresolved_recs: lists of the raw mitre_mapping_results-
    style dicts (event_id, technique_id, ordering_position, ordering_source, ...).
    global_order_index: {raw_event_ref: int}, from
      phase2.normalize.build_global_ordering_index() -- the real CloudTrail
      delivery-order signal, reused (not rebuilt) from the pipeline itself.
    raw_event_ref_by_id: {event_id: raw_event_ref}, from nodes_api_action.jsonl.
    Returns a list of step dicts, sorted and numbered by timeline_position:
      {timeline_position, time, ordering_source, is_pipeline_step (bool --
       true iff every member has a real ordering_position), resolved_members,
       unresolved_members}
    """
    resolved_by_pos = defaultdict(list)
    for r in resolved_recs:
        resolved_by_pos[r["ordering_position"]].append(r)

    # (time, event_name) -> position -- merge-matching key only, unaffected
    # by the ordering fix above.
    key_to_pos = {}
    for p, members in resolved_by_pos.items():
        t = event_time_by_id[members[0]["event_id"]]
        names = {event_name_by_id[m["event_id"]] for m in members}
        assert len(names) == 1, f"ordering_position {p} spans >1 event_name: {names} -- merge assumption violated"
        key_to_pos[(t, names.pop())] = p

    merges = defaultdict(list)     # position -> [unresolved records merged in]
    new_groups = defaultdict(list)  # (time, event_name) -> [unresolved records, own new step]
    for r in unresolved_recs:
        t = event_time_by_id[r["event_id"]]
        name = event_name_by_id[r["event_id"]]
        key = (t, name)
        if key in key_to_pos:
            merges[key_to_pos[key]].append(r)
        else:
            new_groups[key].append(r)

    def order_key(event_id):
        return global_order_index[raw_event_ref_by_id[event_id]]

    # Secondary key discriminator: a step derived from a real
    # ordering_position sorts by that position DIRECTLY (0, p) rather than by
    # global_order_index -- ordering_position is the trusted, already-final
    # answer, including deliberate technique_documented_precedence overrides
    # that intentionally do NOT match raw delivery order (verified: 4/304
    # resolved-position pairs sharing an exact timestamp are exactly this
    # case -- ListObjectVersions placed before DeleteObject on purpose,
    # global_order_index would silently undo that override). New
    # chronological-only steps have no ordering_position to trust, so they
    # use (1, global_order_index) -- the best real signal available for
    # them, and the (0, ...) vs (1, ...) discriminator means that on the
    # rare exact-timestamp tie between a resolved step and a new step (18
    # such timestamps found across the 12 app incidents), the resolved
    # step's already-correct position is never displaced by an
    # approximation; new steps cluster together ordered among themselves by
    # real delivery order, adjacent to rather than interleaved into the
    # resolved sequence.
    steps = []
    for p, members in resolved_by_pos.items():
        t = event_time_by_id[members[0]["event_id"]]
        steps.append({
            "sort_key": (t, (0, p)), "time": t,
            "resolved_members": members, "unresolved_members": merges.get(p, []),
            "ordering_source": members[0]["ordering_source"],
        })
    for (t, _name), members in new_groups.items():
        steps.append({
            "sort_key": (t, (1, order_key(members[0]["event_id"]))), "time": t,
            "resolved_members": [], "unresolved_members": members,
            "ordering_source": "chronological",
        })

    steps.sort(key=lambda s: s["sort_key"])
    for i, s in enumerate(steps):
        s["timeline_position"] = i
    return steps


def apply_timeline_positions(steps):
    """Mutates and returns a flat list of per-node dicts (technique_id,
    resolution_path, etc. -- caller supplies the base record) augmented with
    timeline_position/placement, for every resolved AND unresolved member
    across all steps. Real ordering_position/ordering_source are preserved
    unchanged on resolved members; unresolved members get
    ordering_position=None, ordering_source=None (both real -- they don't
    have one), plus the new timeline_position/placement/timeline_ordering_source."""
    out = []
    for s in steps:
        for r in s["resolved_members"]:
            out.append({**r, "timeline_position": s["timeline_position"],
                        "placement": "pipeline", "timeline_ordering_source": s["ordering_source"]})
        for r in s["unresolved_members"]:
            out.append({**r, "timeline_position": s["timeline_position"],
                        "placement": "chronological", "timeline_ordering_source": s["ordering_source"]})
    return out
