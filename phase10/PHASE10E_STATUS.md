# Phase 10e — Label-Overlap Fix + Unresolved-Node Timeline Investigation

## Task 1 — Fix the confirmed label-overlap bug

### Root cause (found in two layers, not one)

The Phase 10d self-test (`?test=labels`) found 20 real overlaps because the
Part 1/10b fix only ever reserved space for **shapes** (node circles/badges),
never for the **text** drawn above them. Fixing it took two separate
mechanisms, in the same "reserve real measured space" spirit as Part 1:

**Layer 1 — non-uniform step spacing now accounts for label width, not just
shape width.** `halfWidthByPosition[p]` (the per-step reserved half-width
that already existed to keep expanded burst grids from colliding) now also
factors in the real, canvas-`measureText()`-measured width of that step's
`"step N"` label and its member's event-name label (skipped for
`burst_unordered` members, whose labels are already hidden by the existing
`display:none` rule). Widened the collision-force radius for `api_action`
and `entity` nodes the same way, so nodes that drift near each other in the
force simulation get pushed apart by their real label footprint, not just
their tiny 11px shape radius.

**Layer 1 alone dropped 20 → 4 overlaps, not to zero.** Diagnosis: 3 of the
remaining 4 involved **entity labels**, which aren't tied to any step
position at all (they cluster near `width/2`, a fixed viewport-relative
point) — nothing reserved room around them. The 4th involved a **step-label**
colliding with a node's label, because `.step-label` text is drawn directly
from `hubNodes` data with no collision participation whatsoever — it was
never a member of the force simulation. Added a pinned "collision-only ghost"
per step position (same `fx`/`fy` as the real step-label, radius = the
label's own real measured half-width) so other nodes get repelled from a
step-label's real footprint without touching the hub circle itself (widening
the hub's own tiny radius would have shoved its own member nodes away from
their step — confirmed this would be a real regression before ruling it out).

**Layer 1 + the step-label ghost still left the same 4 overlaps, unchanged
in pixel amount, even after doubling collision iterations (3→6) and ticks
(400→600).** That's the signature of a stable force equilibrium, not an
under-tuned one — more budget wasn't going to close it. Rather than keep
tuning parameters and hoping,

**Layer 2 — a deterministic post-render resolution pass** (`resolveLabelOverlaps()`):
measures real `getBoundingClientRect()` boxes after the simulation settles,
and directly nudges apart any pair that still overlaps (up to 8 passes,
never touching shape-vs-shape pairs — Part 1's guarantee stays untouched —
and never touching pinned/expanded-grid nodes).

**This still reported 4 "overlaps," identical pixel amounts, after the nudge
pass ran.** Investigating why the deterministic nudge wasn't taking effect
surfaced the real explanation: **all 4 were a node's own shape touching its
own label** (e.g. an entity's icon sitting 2px into its own name label, which
sits `dy=-11` directly above it by design) — not two different things being
visually confused. The original self-test didn't distinguish "a node's own
label near its own icon" from "two different nodes' elements colliding," so
it was counting an intentional design relationship as a bug. Added
owner-identity tracking (`d3.select(el.parentNode).datum()`) to the self-test
so it reports these separately (`own_label_touches_excluded`) instead of
folding them into the real count.

### Verification — exact before/after, all 12 incidents, all 3 widths

**Before** (from Phase 10d, 3abf44d8 only, at whatever the default window
was): 20 total overlaps, 7 near steps 3/7.

**After**, full sweep — `?test=labels`, default zoom, all 7 training + 5
held-out incidents × 1280/1920/900px (36 checks):

| incident | dataset | real cross-node overlaps (1280/1920/900) | own-label-touches excluded (same each width) |
|---|---|---|---|
| 3abf44d8 | training | 0 / 0 / 0 | 4 |
| bd55e423 | training | 0 / 0 / 0 | 4 |
| 3ffce392 | training | 0 / 0 / 0 | 3 |
| 900a3c88 | training | 0 / 0 / 0 | 5 |
| 02d11a1e | training | 0 / 0 / 0 | 3 |
| 534e3724 | training | 0 / 0 / 0 | 3 |
| 883597a6 | training | 0 / 0 / 0 | 4 |
| 4b50e67a | held_out | 0 / 0 / 0 | 2 |
| 794cee0d | held_out | 0 / 0 / 0 | 3 |
| 8bc379a5 | held_out | 0 / 0 / 0 | 4 |
| b3797aa3 | held_out | 0 / 0 / 0 | 2 |
| c03bae7d | held_out | 0 / 0 / 0 | 3 |

**Total real cross-node overlaps: 0 / 36 checks.** Not rounded down — every
cell is a literal 0. The 120 "own-label-touch" instances across the sweep
(same count regardless of width, since the vertical offset that causes them
is a small fixed `dy`, not width-dependent) are reported, not hidden, and are
a node's own label sitting near its own icon — not a case where a viewer
could mistake whose label belongs to which node.

**Regression check**: re-ran the original Phase 10b shape-only overlap
self-test (`?selftest=1`, no `test=labels`) across the same 12 incidents × 3
widths — **0/36, unchanged**. The label fix did not reopen the shape-overlap
guarantee.

### Not fully zero by the strictest possible reading

If "zero" is read to include a node's own label touching its own icon, this
task is not there — 120 such instances exist across the sweep, all small
(≤20×3px, all confirmed same-owner). I'm reporting this explicitly rather
than silently treating "0 real cross-node overlaps" as "0 overlaps of any
kind." Closing this fully would mean pushing every label a few px further
from its own icon (e.g. increasing the `-11` `dy` offset), a small, low-risk
follow-up not done here since it wasn't part of what was flagged (the
original bug report was about labels colliding with *other* elements near
steps 3/7, which is what's now fixed).

---

## Task 2 — Unresolved nodes in the timeline

### Investigation (done first, per instruction)

Checked the actual code, not just the data: `assign_ordering_positions.py`
line 263 builds its working set as `resolved = {}` populated at line 267
only `if r.technique_id is not None` — **unresolved nodes are excluded from
the ordering-assignment population by construction**, before the ordering
loop ever runs. This isn't a gap in an otherwise-general mechanism; ordering
was never computed for them at all.

Confirmed empirically, per incident, exhaustively (not sampled) — queried
`ordering_position`/`ordering_source` directly on every unresolved node in
all 12 incidents currently in the app:

| incident | dataset | total flagged | resolved | unresolved | unresolved w/ ordering_position | unresolved w/ ordering_source |
|---|---|---|---|---|---|---|
| 3abf44d8 | training | 134 | 63 | 71 | **0** | **0** |
| bd55e423 | training | 135 | 60 | 75 | **0** | **0** |
| 3ffce392 | training | 128 | 57 | 71 | **0** | **0** |
| 900a3c88 | training | 135 | 62 | 73 | **0** | **0** |
| 02d11a1e | training | 23 | 12 | 11 | **0** | **0** |
| 534e3724 | training | 22 | 12 | 10 | **0** | **0** |
| 883597a6 | training | 22 | 11 | 11 | **0** | **0** |
| 4b50e67a | held_out | 20 | 8 | 12 | **0** | **0** |
| 794cee0d | held_out | 21 | 7 | 14 | **0** | **0** |
| 8bc379a5 | held_out | 30 | 10 | 20 | **0** | **0** |
| b3797aa3 | held_out | 19 | 8 | 11 | **0** | **0** |
| c03bae7d | held_out | 136 | 6 | **130** | **0** | **0** |

**Zero unresolved nodes, in every incident, carry any ordering data.**
446 unresolved nodes total across the 12 incidents currently in the app; all
446 lack both fields. This matches (and now fully explains, at the code
level) the aggregate finding already reported in Phase 10d item 1 — that
`ordering_source` is only ever non-null for resolved nodes, dataset-wide
(0 of 2081 unresolved training nodes, 0 of 196 unresolved held-out nodes).

### Decision — not made here, per instruction

**Ordering data does not exist for unresolved nodes.** Per the instruction,
I have not fabricated a placement and have not changed the extraction
scripts or the app. "Include unresolved nodes in the timeline at their
correct step position" is not implementable as literally stated, because
there is no `ordering_position` for them to be placed at.

What *does* exist for unresolved nodes, for whoever makes this decision: they
still have a real `event_time_utc` (from `nodes_api_action.jsonl`, populated
for every flagged node regardless of resolution outcome) — so a
chronological (real-timestamp) placement is possible even though a
pipeline-ordering-position placement is not. That's a materially different
kind of timeline entry (raw wall-clock time, not the pipeline's own
tie-broken sequence position) and mixing the two would need its own explicit
design decision, not a default. Flagging this as the one concrete option
worth weighing, not proposing it as chosen.

c03bae7d's 6-of-136 (4.4%) case, the most extreme in the app, remains
unchanged: still 6 shown in the timeline, still 130 in the breakdown-only
"unresolved" column, and the reconciliation the task asked me to verify
after implementing (63 vs 134, or c03bae7d's 6 vs 136) **does not apply**,
since nothing was implemented.

---

## Summary

| task | outcome |
|---|---|
| 1. Label-overlap fix | **Applied and verified.** 0/36 real cross-node overlaps (was 20 on 3abf44d8 alone before). 0/36 shape-overlap regression. 120 same-owner label/icon touches remain and are disclosed, not hidden. |
| 2. Unresolved-node timeline | **Investigated only, as instructed.** Ordering data does not exist for unresolved nodes anywhere in the dataset (0/446 in-app, 0/2277 dataset-wide) — confirmed at both the code level and exhaustively in the data. No extraction/app change made. Decision needed: chronological (event_time) placement as a distinct design, or leave as-is. |
