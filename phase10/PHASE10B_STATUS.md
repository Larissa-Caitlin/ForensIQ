# Phase 10b — Interactive Multi-Page Front End: Status

## Part 1 — Overlap fix (blocking item, done first)

**Root cause found, not assumed.** The single-page demo's burst clusters were
force-simulated individually. A first attempted fix (collision/charge tuning)
looked fine in one headless screenshot but wasn't verified programmatically —
exactly the failure mode flagged in this task. The real fix:

- Bursts **> 12 nodes** (`BURST_COLLAPSE_THRESHOLD`, tunable in `app.js`)
  render as a single collapsed badge (circle + `×N` count) at their sequence
  step. Click/tap expands it into a **deterministic grid** — `cols =
  ceil(sqrt(N))`, cell spacing `= 2*(radius+padding)` — never force-simulated,
  so it is provably non-overlapping by construction regardless of N.
- Bursts ≤ 12 keep the original force-directed look.
- **A second real bug was caught during verification, not assumed fixed**:
  even with deterministic per-cluster grids, two *different* expanded
  clusters could still collide with each other, because both are `fx`/`fy`
  **pinned** — pinned nodes never move, so the collision force cannot
  separate two overlapping pinned grids no matter how many ticks run. Fixed
  by computing each step's required half-width up front (grid half-width for
  expanded steps, a fixed 46px for everything else) and laying out step
  centers as a **cumulative, non-uniform spacing** (`center[i] = center[i-1]
  + halfWidth[i-1] + gap + halfWidth[i]`) instead of a plain linear scale —
  adjacent steps' reserved zones can no longer overlap by construction.
- Layout is **fully deterministic and synchronous**: the force simulation is
  created with `.stop()` and ticked a fixed 400 times in a `for` loop before
  the first paint — no `requestAnimationFrame`, no "wait and hope it
  settled." This directly addresses the instruction not to rely on screenshot
  timing: there is no animation to race against.

### Verification (real, programmatic — `getBoundingClientRect()` on live DOM, not modeled coordinates)

Run via `?selftest=1&expand=all#/incident/<id>` (forces every collapsible
cluster open — the worst case — then measures actual rendered bounding boxes
of every visible node and counts pairwise overlaps), captured with
`chrome --headless --dump-dom` at each width (results below are the actual
`SELFTEST_RESULT` lines Chrome produced, not summarized):

| incident | max burst | width 1280 | width 1920 | width 900 |
|---|---|---|---|---|
| 3abf44d8 | 19 | 71 nodes, **0** overlaps | 71 nodes, **0** overlaps | 71 nodes, **0** overlaps |
| bd55e423 | 23 | 68 nodes, **0** overlaps | 68 nodes, **0** overlaps | 68 nodes, **0** overlaps |
| 3ffce392 | 22 | 63 nodes, **0** overlaps | 63 nodes, **0** overlaps | 63 nodes, **0** overlaps |
| 900a3c88 | 22 | 71 nodes, **0** overlaps | 71 nodes, **0** overlaps | 71 nodes, **0** overlaps |

Before the pinned-grid-collision fix, this same check on `bd55e423` (two
expanded clusters of 21 and 23 nodes sitting on a linear step scale) returned
**12 / 4 / 16 overlapping pairs** at 1280 / 1920 / 900px respectively — a real
failure the first fix attempt did not catch. All 12 checks above (4 incidents
× 3 widths) are 0 after the dynamic-spacing fix.

Default (collapsed) state was also checked for all 7 incidents at 1280px:
**0 overlaps in every case** (18, 26, 23, 32, 18, 18, 18 visible nodes
respectively).

## Part 2 — Data prep

Reused the exact Phase 10a scoring logic, extended to score all 19 training
incidents on technique count + ordering-mechanism diversity + resolution-path
mix. Top 7 selected (full ranked table in `PHASE10B_SELECTION_REPORT.md`):

| short_id | tech | mech | api nodes | max burst |
|---|---|---|---|---|
| 3abf44d8 | 4/5 | 4/4 | 63 | 19 |
| bd55e423 | 4/5 | 4/4 | 60 | 23 |
| 3ffce392 | 3/5 | 4/4 | 57 | 22 |
| 900a3c88 | 4/5 | 3/4 | 62 | 22 |
| 02d11a1e | 3/5 | 3/4 | 12 | 2 |
| 534e3724 | 3/5 | 3/4 | 12 | 2 |
| 883597a6 | 3/5 | 2/4 | 11 | 0 |

`extract_multi_incident_data.py` pulls each from the same real artifacts as
Phase 10a (`mitre_mapping_results_final.jsonl`, node/edge files, Phase 7's RL
triage replication) — no synthetic data, no hardcoded/inline data. Writes
`app/data/{short_id}.json` (7 files) + `app/data/manifest.json` (list-page
badge summary).

## Part 3 — List page

`#/list`: one card per incident — technique badges (5, present ones filled,
absent ones outlined), ordering-mechanism badges (4, same treatment),
deterministic/rag_fallback stacked-bar mix, node/edge/step/max-burst counts.
Click → `#/incident/<id>`. Verified rendering headlessly (screenshot: all 7
cards present, badges correct against `manifest.json`).

## Part 4 — Detail page

Builds on the Phase 10a graph (technique color, node-type shape,
resolution_path border, sequence spine). New, and functionally verified via a
second self-test mode (`?selftest=1&test=interactions`, which exercises the
real UI code paths and reads back actual DOM state — not just "no exception
thrown"):

- **Filters** (technique / resolution_path / node_type): dim
  (`opacity: 0.1`) non-matching nodes and their edges without touching
  layout — verified: toggling off `T1485` on bd55e423 dimmed exactly the 11
  nodes/badges carrying that technique; toggling off `iam_principal` dimmed
  all 4 IAM-principal nodes and nothing else.
- **Zoom/pan**: standard `d3.zoom`, scale extent `[0.3, 4]`.
- **Playback**: play/pause/step-forward/step-back/speed (0.5x/1x/2x), steps
  through `ordering_position` values in order. Verified: stepping to
  position 1 highlighted exactly the 1 node at that step; burst positions
  highlight **all** members (or their collapsed badge) simultaneously, never
  one-at-a-time, matching that the pipeline doesn't order `burst_unordered`
  siblings relative to each other.
- **Expand/collapse**: verified node count changes by exactly
  `member_count - 1` on expand (badge replaced by its members) and reverts
  exactly on collapse.

A real bug was caught and fixed during this build: navigating away from a
detail page mid-playback left its `setInterval` running against detached
DOM. Fixed by stopping the previous view's timer at the top of `router()`
before tearing down the page.

## Part 5 — Structure / how to run

```
app/
  index.html, styles.css, app.js
  data/manifest.json + 7 × <short_id>.json
```

Hash routing (`#/list`, `#/incident/<id>`) is entirely client-side. The app
fetches its JSON at runtime, which Chrome/Edge block from a plain `file://`
double-click — so it needs a one-line static serve (documented in
`app/README.md`):

```
cd D:\forensiq\phase10\app
python -m http.server 8000
```

then open `http://localhost:8000/index.html#/list`.

## Review pass

Did one real review pass before calling this final (per instruction), not
just a "looks done" pass — caught and fixed during that pass:
1. The pinned-grid cross-cluster overlap bug (Part 1, above) — the main
   finding, changed the layout algorithm materially.
2. A missing `position` field on regular/expanded `api_action` render nodes
   that made `forceLink` throw `node not found: hub-undefined` for every
   incident with any non-collapsed-badge step (caught via headless render,
   not assumed working after the code compiled).
3. The stale-`setInterval`-on-navigation leak (above).

All three are fixed and re-verified (the overlap and interaction self-tests
above were run *after* all three fixes, not before).

## Status

Part 1's overlap bug is fixed with real before/after numbers (12/4/16
overlapping pairs → 0/0/0 across all 4 large-burst incidents × 3 widths, plus
0 in the default collapsed state for all 7). Parts 2-5 built and functionally
verified against real pipeline data via headless render + DOM-state
self-tests, not visual inspection alone. Stopping here for review.
