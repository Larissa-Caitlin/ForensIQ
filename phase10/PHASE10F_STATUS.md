# Phase 10f — Chronological Placement for Unresolved Nodes

## Design: how unresolved nodes get interleaved (not appended)

`timeline_merge.py` (new, shared by both extraction scripts) builds a
**unified `timeline_position` axis** on top of — not replacing — the real
`ordering_position`. Reused grouping key: **`(event_time_utc, event_name)`**,
verified empirically to be the correct granularity before writing any merge
code (0 violations of "every real `ordering_position`'s members share
exactly one `event_name`" across all 7 selected training incidents).

- An unresolved node whose `(time, event_name)` **exactly matches** an
  existing resolved position merges into that position (the "same burst
  window as resolved ones" case) — this is literally the same grouping
  principle `assign_tie_group()` itself starts from, just without
  re-deriving CloudTrail delivery-order tie-breaking (out of scope, and not
  needed for an exact-key match).
- An unresolved node with no match becomes (or joins) a **new** step, sorted
  into the sequence by `(time, event_name)` — `event_name` is an explicit,
  disclosed tie-break for same-timestamp-different-action cases, since real
  CloudTrail delivery order isn't available to this script.
- `assign_ordering_positions.py` and every resolved node's real
  `ordering_position`/`ordering_source` are **untouched** — verified: every
  extraction run asserts `len(api_nodes) == len(resolved_recs) +
  len(unresolved_recs)` before writing, and it held on all 12 incidents,
  including c03bae7d's 6 + 130 = 136.

## Item 5 — timeline completeness/ordering self-test (`?test=timeline`), all 12 incidents

| incident | flagged | timeline | counts match | missing | duplicated | unresolved reconciles | chrono order violations | global order violations |
|---|---|---|---|---|---|---|---|---|
| 3abf44d8 | 134 | 134 | ✓ | 0 | 0 | ✓ (71=71) | 0 | 0 |
| bd55e423 | 135 | 135 | ✓ | 0 | 0 | ✓ (75=75) | 0 | 0 |
| 3ffce392 | 128 | 128 | ✓ | 0 | 0 | ✓ (71=71) | 0 | 0 |
| 900a3c88 | 135 | 135 | ✓ | 0 | 0 | ✓ (73=73) | 0 | 0 |
| 02d11a1e | 23 | 23 | ✓ | 0 | 0 | ✓ (11=11) | 0 | 0 |
| 534e3724 | 22 | 22 | ✓ | 0 | 0 | ✓ (10=10) | 0 | 0 |
| 883597a6 | 22 | 22 | ✓ | 0 | 0 | ✓ (11=11) | 0 | 0 |
| 4b50e67a | 20 | 20 | ✓ | 0 | 0 | ✓ (12=12) | 0 | 0 |
| 794cee0d | 21 | 21 | ✓ | 0 | 0 | ✓ (14=14) | 0 | 0 |
| 8bc379a5 | 30 | 30 | ✓ | 0 | 0 | ✓ (20=20) | 0 | 0 |
| b3797aa3 | 19 | 19 | ✓ | 0 | 0 | ✓ (11=11) | 0 | 0 |
| **c03bae7d** | **136** | **136** | ✓ | 0 | 0 | ✓ (130=130) | 0 | 0 |

**12/12 incidents, every check, zero exceptions.** No extraneous ids either
(checked, not shown above for brevity — 0 everywhere).

## Item 3 — headline reconciliation

**Correction to the task's own framing**: the task cited "134 total flagged
nodes" for c03bae7d, but that number belongs to 3abf44d8 (63 resolved + 71
unresolved = 134) — c03bae7d's real total is **136** (6 resolved + 130
unresolved), per Phase 10e's own investigation and re-confirmed here. Not
silently going along with the wrong number.

Report self-test, c03bae7d: `event_count: {"rendered":136,"expected":136,
"pass":true}`, `breakdown_total: {"rendered":136,"expected":136,"pass":true}`
— was 6 shown vs 136 total before this change; now reconciles exactly.
3abf44d8 (the incident the "134" figure actually describes): also 134/134,
confirmed via the same self-test.

## Item 2/4 — visual treatment

- Node fill: unresolved nodes use `--no-match` gray (`#8d8b84`), never a
  MITRE technique color — confirmed in code (`d.technique_id ?
  TECHNIQUE_COLOR[...] : NO_MATCH_COLOR`) and visually (screenshot,
  `534e3724`: gray gear-shaped icons for `RegisterManagedInstance` /
  `UpdateInstanceInformation` / etc., vs colored circles for resolved T1078.004/T1580/T1552.005 events).
- Node border: 3-way now — solid (deterministic), dashed `2,2`
  (rag_fallback), dotted `1,2` (unresolved) — distinct from both existing
  styles, not reusing rag_fallback's dash pattern.
- Step marker (hub circle): solid fill = pipeline-ordered step; hollow
  (`fill: var(--surface)`) + dashed outline = chronological-only step.
  Confirmed in the screenshot — steps 1-6 on 534e3724 render as hollow
  triangular/dashed markers, step 0 (real `ConsoleLogin`) stays solid.
- Legend: extended the existing "Resolution path" section with a third
  compact row (`unresolved`, dotted swatch) and renamed/repurposed
  "Sequence step marker" to explicitly read "pipeline vs. timestamp" with a
  one-line hint and a `chronological` row using a matching hollow/dashed
  SVG swatch — same row format as every other legend entry, no added prose.
- Report page: chronological steps get a dashed-border, transparent-background
  card (`.report-step-chronological`); chronologically-placed events show
  `(timestamp-ordered)` inline next to their event name and a dotted
  `unresolved` pill instead of a technique-confidence readout (technique
  confidence doesn't apply to a node with no resolved technique).

## Item 6 — label-overlap re-sweep, and what it actually found

This is where the real work was. The task's warning was correct:

**First sweep after adding unresolved nodes: 13,761 total overlaps across
the 36 checks**, ranging from 45 (534e3724, smallest incident) to **1,653**
(c03bae7d, the most unresolved-heavy). Not rounded down — reported at full
severity as found.

**Root cause, found by inspection, not assumed**: `computeLayout()`'s
`forceX` target function still read `xScale(d.ordering_position)` directly
(one call site Phase 10e's `n.ordering_position === p` → `n.timeline_position
=== p` sweep didn't touch, since it wasn't a filter expression). For every
chronologically-placed node, `ordering_position` is genuinely `null` (real —
they don't have one), so `xScale(null)` → `undefined` → d3-force's `(target -
x) * strength` computed `NaN`, which propagated through that node's velocity
and position on every subsequent tick, corrupting its layout for the entire
simulation. Confirmed via the actual symptom: overlapping label boxes at
literal negative screen coordinates (e.g. `left:-53`), multiple unrelated
nodes from far-apart steps all piled at ~(0,0) — a signature of NaN-collapsed
transforms, not ordinary crowding.

**Fix**: `xScale(d.ordering_position)` → `xScale(d.position)` (the field every
render node already carries, resolved or not, per Phase 10b's own earlier
fix for the same class of bug). Result: **0 real overlaps, immediately,
across all 36 checks** (12 incidents × 3 widths) — including 1,653 → 0 on
c03bae7d.

**Two secondary robustness fixes made while chasing this**, kept even though
the root-cause fix alone resolved the measured overlaps:
1. `resolveLabelOverlaps()`'s nudge pass applied each pair's correction
   immediately against that pass's stale measurements, letting a node in
   many simultaneous conflicts get nudged repeatedly per pass. Rewrote to
   accumulate all of a pass's suggested nudges per node and apply once,
   capped per pass.
2. Added a cumulative per-node displacement cap (220px total) across the
   whole resolution run, so no future bug of this kind can fling a node to
   an unbounded position again — a real "confirm it's real" test caught this
   class of failure once already; capping makes a repeat harder to hide.

**A second, independent, unrelated bug found during verification**: repeated
runs of the *shape*-only overlap self-test (Phase 10b's original check) on
`3abf44d8` at 1920px showed 1 overlapping pair in roughly 1 of 8 runs, 0 in
the rest — a real flake, not measurement noise (re-ran 8x explicitly to
confirm the pattern before treating it as real). Traced to `Math.random()`
jitter in initial node/entity positions — the architecture's stated
guarantee ("same input → same output, always") was never actually true
because of this. Replaced with a deterministic FNV-hash of each node's own
`id` (`seededJitter()`) — same spreading behavior, zero run-to-run variance.
Re-ran the same check 8x after the fix: 0/8.

### Final numbers, post-fix (all 3 fixes applied)

- **Label-overlap sweep**: 0 real cross-node overlaps / 36 checks (12
  incidents × 1280/1920/900px). 210 same-owner label/icon touches remain
  (a node's label sitting near its own icon by design, per Phase 10e) —
  disclosed, not counted as bugs.
- **Shape-overlap regression sweep**: 0 / 36 checks, re-run 8× on the one
  previously-flaky case to confirm determinism, not just re-run once.
- **Interaction self-test**: `all_pass: true` (technique filter, node-type
  filter, playback, expand/collapse all still correct against the ~2-3.5x
  larger node population).
- **Heatmap self-test**: unaffected, `all_pass: true`, 599/599 training
  total reconciles (heatmap already used `all_flagged_nodes`, untouched by
  this change).
- **Report self-test**: `all_pass: true` on both a training incident and
  c03bae7d, including the new event/breakdown-total reconciliation.

## What's NOT fully closed

- The 210 same-owner label/icon touches (a node's own label sitting ~2-3px
  from its own shape) are unchanged from Phase 10e's finding and still not
  addressed — explicitly out of scope for this task (which was about
  cross-node crowding from adding unresolved nodes, not this pre-existing,
  disclosed, non-confusing detail).
- The (time, event_name) merge key is a **documented simplification**, not
  a re-derivation of the real algorithm's full tie-breaking (CloudTrail
  delivery order, `technique_documented_precedence`) for unresolved nodes
  specifically. It was verified to be the correct key for merging into
  *existing* resolved positions (0 violations), but for brand-new
  chronological-only positions with a same-timestamp/different-event_name
  tie, `event_name` alphabetical ordering is a disclosed stand-in for real
  delivery order this script doesn't have access to. No case of this
  actually needing to fire was found in the 12 incidents' new-step
  construction beyond what's already covered by the (time, event_name) key,
  but it's a real, not fully faithful, edge case worth naming rather than
  silently assuming away.

## Status

Both the requested feature (interleaved chronological placement, distinct
visual treatment, reconciling breakdown table) and the two real bugs the
verification step surfaced (the `ordering_position`/`NaN` layout corruption,
and the `Math.random()` non-determinism) are fixed and re-verified with exact
numbers, not rounded-down claims. 12/12 incidents pass every completeness/
ordering check; 36/36 width×incident combinations show zero real overlaps
after the fix, versus 13,761 before it.
