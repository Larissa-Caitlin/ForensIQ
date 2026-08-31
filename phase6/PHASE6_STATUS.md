# Phase 6 Status

Two separate, distinct claims — do not conflate them:

## Phase 6 deterministic path + ordering: COMPLETE

- `mitre_lookup_table.py`: built from public Stratus/AWS docs only, coverage-validated
  against training incidents (Step 2), aggregate precision 0.961 / recall 0.170 in
  isolation, every recall gap traced to a documented, deliberate cause (SSM-family
  exclusion, T1580 technique-window labeling-breadth artifact, T1136.003 n=5 sample
  size). One resolution-logic bug found and fixed (T1552.005 structurally
  unreachable via the GetCallerIdentity key), one predicate refined against a
  public GitHub source (Stratus role-name hardcoding).
- `fallback_trigger.py`: `resolve_technique()` validated end-to-end against all
  2,456 flagged training nodes (Step 3). `NODE_CONFIDENCE_FALLBACK_THRESHOLD=0.70`
  checked for sensitivity at 0.60/0.70/0.80, kept unchanged -- no data-driven case
  to move it. Zero verified-wrong deterministic resolutions at any threshold tested.
- `assign_ordering_positions.py`: timestamp-primary ordering with four
  `ordering_source` values (`timestamp`, `burst_unordered`,
  `delivery_order_tiebreak`, `technique_documented_precedence`) across all 304
  orderable resolved nodes (of 315 resolved total; 11 have no incident/pass_id and
  are excluded from ordering). The Day 7 edge-scoring head was found unfit to
  decide same-second cross-event-type order (demonstrated backwards result on
  ListObjectVersions-vs-DeleteObject) and was disqualified from setting position --
  its output is retained only as a non-deciding supplementary field
  (`edge_score_signal`). A narrow, technique-scoped override (sourced from
  Stratus's own public docs, not our data) resolves the one adjacency real
  delivery order also got wrong.

## Phase 6 RAG fallback: NOT STARTED

- 2,141 / 2,456 flagged training nodes (87.2%) currently have no technique
  assigned -- `resolution_path == "rag_fallback"`, `rag_fallback_stub()` raises
  `NotImplementedError` by design. This count is unchanged from Step 3 (confirmed
  2026-08-13: `assign_ordering_positions.py`'s own run reports
  "Resolved nodes to order: 315" against the same 2,456 flagged set, i.e. 2,141
  unresolved, identical to Step 3's original figure -- nothing between Step 3 and
  now has touched `mitre_lookup_table.py`'s or `fallback_trigger.py`'s decision
  logic).
- No RAG/LLM layer has been built. This is the ONLY point in the Phase 6 pipeline
  where an LLM may appear, per the locked design.

## Integration gap: CLOSED (found 2026-08-13, fixed 2026-08-13)

`assign_ordering_positions.py` previously built a separate, parallel `all_records`
dict instead of writing into Step 3's `MitreMappingResult` objects. Fixed:

- `assign_ordering_positions.py` now mutates `resolved[node_id]` (the exact
  `MitreMappingResult` objects `resolve_technique()` produced in Step 3) in place --
  `ordering_position`, `ordering_source`, `edge_score_signal` are set directly on
  those objects. No separate output structure exists anymore; `resolved[node_id]`
  is the single, coherent per-node record.
- `MitreMappingResult.ordering_source`'s type hint fixed to
  `Optional[Literal["timestamp", "burst_unordered", "delivery_order_tiebreak", "technique_documented_precedence"]]`
  -- the stale, never-produced `"edge_score_tiebreak"` value was dropped entirely.
- `edge_score_confidence` renamed to `edge_score_signal` on the dataclass, with its
  docstring rewritten to state explicitly it is supplementary metadata only, never
  decisional -- matching Step 4's revision, not the original "must be populated
  when deciding" contract.
- Merge integrity verified with a real before/after diff on one node
  (`40f56303-1d8c-4dc0-b190-084aa43ad857`): all 9 non-ordering fields
  (`event_id`, `technique_id`, `technique_name`, `tactic`, `technique_confidence`,
  `resolution_path`, `fallback_reason`, `node_classification_confidence`,
  `hgnn_checkpoint_variant`) identical before and after Step 4 ran; only
  `ordering_position`/`ordering_source`/`edge_score_signal` changed, on the same
  object (`resolved[node] was never reassigned, only mutated in place`).
- Counts unchanged by this fix (as expected -- it only changed WHERE the ordering
  result is stored, not what it is): 304/315 resolved nodes ordered across 19
  incidents, same 4-way `ordering_source` distribution (92 timestamp / 203
  burst_unordered / 6 delivery_order_tiebreak / 3 technique_documented_precedence),
  ListObjectVersions still correctly precedes its incident's DeleteObject burst in
  all 4 affected incidents.

**Consequence:** Phase 7 can now consume `resolved[node_id]` directly as one
complete record per node -- confirmed via sample records, one per
`ordering_source` value, each showing every `MitreMappingResult` field populated
or explicitly `None`.
