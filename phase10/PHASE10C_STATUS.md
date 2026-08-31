# Phase 10c — MITRE Heatmap + Reconstruction Report: Status

## Data prep

Both new views needed the **full flagged-node population** (resolved *and*
unresolved), not just the resolved subset the graph view uses — the existing
per-incident JSON only had the resolved subset, so `extract_multi_incident_data.py`
was extended to add an `all_flagged_nodes` field (real `technique_id`/
`resolution_path` for every flagged node, sourced from
`mitre_mapping_results_final.jsonl`, unfiltered this time) and a `custody`
field (real ledger rows pulled from `custody_ledger.jsonl`, not hardcoded).

**Held-out JSON now exists** (it didn't before): a new
`extract_heldout_incident_data.py` reads Phase 8's real Step 3b output
(`_heldout_hgnn_results.jsonl` — which already had genuine, previously-computed
`ordering_position`/`ordering_source` per held-out node, so no re-derivation
was needed) and produces the same-schema JSON for all 5 held-out incidents
(c03bae7d, 8bc379a5, 794cee0d, 4b50e67a, b3797aa3). `build_manifest.py` merges
both datasets into one `manifest.json`, tagged `dataset`/`held_out` per entry.
One real footnote found while cross-checking totals: 235 flagged held-out
nodes exist in Phase 8's output, but only 226 map to one of the 5 held-out
pass_ids — the other 9 have no pass_id at all (background events caught
inside a technique time-window, the same window-join-over-attribution pattern
already documented in Phase 6/8). Excluded correctly, not silently dropped.

The existing list page (`#/list`) now filters `manifest.incidents` to
`!held_out` so it's unaffected by the new held-out entries — still exactly 7
training cards (verified: `grep -c incident-card` = 7 after the change).

## 1. MITRE heatmap (`#/heatmap`)

6 rows (5 locked techniques + `no_match`) × 3 columns
(`resolved_lookup`/`resolved_rag`/`unresolved`), color intensity + exact
numeric label per cell, computed **client-side** from each incident's
`all_flagged_nodes` field (no precomputed/hardcoded counts in the manifest).
Dataset toggle switches between training (7 incidents) and held-out (5
incidents) — held-out button is present since held-out JSON now exists.

Real structural finding surfaced by the grid, not hidden: the `no_match` row
only ever has counts in `unresolved`, and the 4 present technique rows only
ever have counts in the two resolved columns — an exact consequence of Phase
6's `resolve_technique()` rule (`resolution_path == 'unresolved'` iff
`technique_id is None`). Documented in-page rather than presented as if the
grid were denser than it really is.

**Verification (self-test, real numbers, not a screenshot):**

```
?selftest=1#/heatmap                        (training, default)
SELFTEST_HEATMAP {"dataset":"training","incident_count":7,"cells_checked":18,
"total_from_render":599,"total_independent_recompute":599,"totals_match":true,
"mismatches":[],"all_pass":true}

?selftest=1&dataset=held_out#/heatmap
SELFTEST_HEATMAP {"dataset":"held_out","incident_count":5,"cells_checked":18,
"total_from_render":226,"total_independent_recompute":226,"totals_match":true,
"mismatches":[],"all_pass":true}
```

All 18 rendered cells (both datasets) match a **second, independent**
client-side recomputation (plain reduce over the same fetched JSON, not
calling the same `aggregateHeatmapGrid()` the page itself used) — this checks
that the rendered numbers are right, not just that the same function agrees
with itself.

## 2. Reconstruction report (`#/incident/:id/report`)

Plain-flow HTML (no absolute positioning / SVG force layout), so print/export
needs no special handling beyond a `@media print` rule hiding the nav
chrome — verified by opening the print preview, not assumed. Sections:
ordered timeline (via `computeStepGroups()`, a function factored out of
`IncidentView`'s own position-grouping logic and now called by *both* the
interactive playback and this static report — literal code reuse, not a
re-implementation), technique badges + resolution_path + confidence per
event, a resolution-path breakdown table sourced from `all_flagged_nodes`
(so it reflects the *true* classification funnel including unresolved nodes,
not just the graph-visible resolved subset), and a custody section listing
the real ledger stage(s) covering this incident's data (stages 4/5/6 for
training incidents' deterministic-lookup/RAG/ordering stages; stage 12,
`phase8_heldout_evaluation`, for held-out incidents) with real (truncated)
`chain_hash`/`signature` values read from `custody_ledger.jsonl`.

**Verified against a real held-out incident** (c03bae7d, the "full"-tier
one), not training-only:

```
?selftest=1#/incident/bd55e423/report        (training)
SELFTEST_REPORT {"incident":"bd55e423","held_out":false,"all_pass":true,"checks":{
"event_count":{"rendered":60,"expected":60,"pass":true},
"technique_badge_count":{"rendered":60,"expected":60,"pass":true},
"step_count":{"rendered":13,"expected":13,"pass":true,"step_head_pills":13},
"breakdown_total":{"rendered":135,"expected":135,"pass":true},
"custody_rows":{"rendered":3,"expected":3,"pass":true}}}

?selftest=1#/incident/c03bae7d/report        (held-out)
SELFTEST_REPORT {"incident":"c03bae7d","held_out":true,"all_pass":true,"checks":{
"event_count":{"rendered":6,"expected":6,"pass":true},
"technique_badge_count":{"rendered":6,"expected":6,"pass":true},
"step_count":{"rendered":6,"expected":6,"pass":true,"step_head_pills":6},
"breakdown_total":{"rendered":136,"expected":136,"pass":true},
"custody_rows":{"rendered":1,"expected":1,"pass":true}}}
```

136 = 6 resolved + 130 unresolved for c03bae7d, matching the extraction
script's own printed count exactly.

## Regression check

Re-ran Phase 10b's overlap and interaction self-tests after refactoring
`IncidentView` to use the new shared `computeStepGroups()` helper — both
still fully clean (`overlapping_pairs: 0` on the largest incident with all
clusters expanded; all 4 interaction checks still pass).

## Status

Both new routes built, wired into navigation (`#/list` → heatmap link,
`#/incident/<id>` → report link), and verified via self-tests that check
actual rendered DOM state against independently recomputed source-JSON
values — not visual inspection, not "didn't throw." Held-out JSON was built
specifically so the report route's held-out verification requirement could
be satisfied for real rather than skipped. Stopping here for review.
