# Phase 10d — Four Follow-Up Checks on the 3abf44d8 Report/Graph

Per-item findings below. **No behavior was changed** except adding one new
diagnostic self-test mode (`?test=labels`, item 4) — everything else is
read-only investigation, per instruction.

---

## 1. ordering_source values — CONFIRMED, informational only

Checked `assign_ordering_positions.py` directly: exactly 4 string literals
are ever written to `ordering_source` in the whole codebase —
`"timestamp"`, `"burst_unordered"`, `"delivery_order_tiebreak"`,
`"technique_documented_precedence"` (lines 482, 491, 539). `"timestamp"` is
not a placeholder or missing label — it's the real value meaning "position
came from an unambiguous real event timestamp, no tie-break needed," and the
app already documents it as such (`HUB_LABEL.timestamp = 'timestamp
(unambiguous)'`).

Exact counts, queried directly from the real source files (not the app's
12-incident subset):

**Training sample** (`mitre_mapping_results_final.jsonl`, 375 resolved nodes):

| ordering_source | count | % |
|---|---|---|
| burst_unordered | 207 | 55.2% |
| timestamp | 120 | 32.0% |
| delivery_order_tiebreak | 29 | 7.7% |
| **`null`** | **16** | **4.3%** |
| technique_documented_precedence | 3 | 0.8% |

**Held-out** (`_heldout_hgnn_results.jsonl`, 39 resolved nodes):

| ordering_source | count | % |
|---|---|---|
| timestamp | 35 | 89.7% |
| delivery_order_tiebreak | 4 | 10.3% |

(burst_unordered and technique_documented_precedence: 0 in held-out — consistent with
`_manifest_heldout` incidents' `max_burst_cluster_size` all being ≤2.)

**One real 5th value found and traced**: 16 training nodes are resolved
(`technique_id` set) but have `ordering_source = null` *and*
`ordering_position = null`. Inspected 3 directly — all `resolution_path
∈ {deterministic, rag_fallback}`, confirming they're genuinely resolved, just
never entered `assign_ordering_positions.py`'s per-incident loop. Checked
`unresolved` training/held-out nodes too: **0 of 2081 / 0 of 196** carry a
non-null `ordering_source` — ordering is only ever computed for resolved
nodes, confirming this is a "resolved but no recognized pass_id" gap, not an
ordering-logic bug. **Checked whether any of these 16 leaked into the app's
12 incident files: none did** (all 12 files' `api_action_nodes` build from
the same pass_id join that excludes them). No action needed — reported for
completeness only.

---

## 2. Legend completeness — CONFIRMED: dynamic, present-only, by implementation

Code (`app.js`):
```
const techPresent = [...new Set(this.data.api_action_nodes.map(n => n.technique_id))];   // line 841
const typesPresent = ['api_action', ...new Set(this.data.entity_nodes.map(n => n.node_type))]; // line 855
```
Both legend sections are built from **what's actually in the loaded
incident's data**, not from the fixed `ALL_TECHNIQUES` / `NODE_TYPES`
constants. `NODE_TYPES` (line 29) is defined but **never referenced anywhere
else in the file** — it's not wired to any "fixed complete legend" path, so
there's no code evidence a fixed legend was the intended design that's
currently broken.

**Empirical test, as instructed:**
- EC2 instance: incident `900a3c88` has an `ec2_instance` entity (confirmed
  in its JSON: `{'iam_principal': 4, 'session': 3, 'ec2_instance': 1,
  's3_bucket': 1}`). Loaded it headlessly and grepped the rendered DOM:
  **"EC2 instance" appears exactly once**, in the legend. Loaded `3abf44d8`
  for comparison (no ec2_instance entity): **zero occurrences**. Dynamic
  behavior confirmed directly, not inferred from code alone.
- T1136.003: **this test cannot be run against real data.** Queried
  `technique_id` across the *entire* canonical resolved population —
  training (375 nodes): `{T1485: 213, T1580: 111, T1552.005: 33,
  T1078.004: 18}`; held-out (39 nodes): `{T1580: 27, T1552.005: 7,
  T1078.004: 5}`. **T1136.003 has zero resolved occurrences anywhere in
  either dataset** — consistent with the already-documented Phase 8 finding
  that the pipeline never resolves T1136.003 in practice. No incident, real
  or hypothetical-but-real, could ever show a T1136.003 legend entry. I did
  not fabricate a synthetic incident to force this test to "pass."

**Conclusion**: the implemented behavior is dynamic/present-only, confirmed
by both code and a live test. This is not a bug against the code as written.
**No fix applied.** Whether the legend *should* instead be a fixed, complete
key (so a viewer always sees "this pipeline supports 5 techniques / 5 node
types" regardless of what one incident contains) is a real design choice —
flagging it as a decision point, not deciding it.

---

## 3. Unresolved-node timeline scope — CONFIRMED, reported, unchanged

`computeStepGroups(data.api_action_nodes)` feeds both the interactive
playback and the static report identically, and `data.api_action_nodes` is
built as the **resolved-only** subset in both extraction scripts
(`extract_multi_incident_data.py` / `extract_heldout_incident_data.py`).
Unresolved nodes are only ever visible in the resolution-path breakdown
table. This is uniform, deliberate current behavior across all 12 incidents
— not something specific to 3abf44d8.

Exact resolved/unresolved split, all 12 incidents currently in the app:

| incident | dataset | resolved | unresolved | total | % resolved |
|---|---|---|---|---|---|
| 3abf44d8 | training | 63 | 71 | 134 | 47.0% |
| bd55e423 | training | 60 | 75 | 135 | 44.4% |
| 3ffce392 | training | 57 | 71 | 128 | 44.5% |
| 900a3c88 | training | 62 | 73 | 135 | 45.9% |
| 02d11a1e | training | 12 | 11 | 23 | 52.2% |
| 534e3724 | training | 12 | 10 | 22 | 54.5% |
| 883597a6 | training | 11 | 11 | 22 | 50.0% |
| 4b50e67a | held_out | 8 | 12 | 20 | 40.0% |
| 794cee0d | held_out | 7 | 14 | 21 | 33.3% |
| 8bc379a5 | held_out | 10 | 20 | 30 | 33.3% |
| b3797aa3 | held_out | 8 | 11 | 19 | 42.1% |
| **c03bae7d** | held_out | 6 | **130** | 136 | **4.4%** |

Training average: 277/599 = **46.2%** resolved. Held-out average: 39/226 =
**17.3%** resolved (pulled down hard by c03bae7d's 4.4% — its report
timeline shows 6 of 136 flagged events). 3abf44d8's 47.0% is close to the
training-set typical rate; **c03bae7d is a much more severe case of the same
exclusion** and is worth weighing specifically if/when this gets decided,
since "only 6 of 136 events shown" reads very differently from "63 of 134."

**No change made** — reporting only, per instruction.

---

## 4. Overlap check, 3abf44d8, default zoom — REAL OVERLAP CONFIRMED (not a screenshot artifact)

The existing Phase 10b self-test only ever measured `.node-shape` boxes
(circles/paths/badges) — the only elements the force simulation's collision
force actually keeps apart. `.node-label` (event-name text) and
`.step-label` ("step N" text) are plain SVG text at a fixed offset above
whatever position the simulation gave their node, with **zero collision
avoidance**. Added a new self-test mode (`?test=labels`) that measures real
`getBoundingClientRect()` boxes for all three element classes and checks
every pair (skipping shape-vs-shape, already covered).

**Re-ran the original shape-only check first, to confirm it still holds:**
```
?selftest=1#/incident/3abf44d8
SELFTEST_RESULT {"overlapping_pairs":0,"visible_node_count":36}   -- unchanged, still true
```

**Label-inclusive check, default zoom (no expand=all, no pan/zoom applied):**
```
?selftest=1&test=labels#/incident/3abf44d8
zoom_state: "default (identity)"
elements_checked: 72 (36 shapes, 34 node_labels, 16 step_labels)
total_label_involving_overlaps: 20
overlaps_near_step_3_or_7: 7
```

These are real pixel measurements, not visual estimates. Examples (rounded
`getBoundingClientRect()` values):

- `GetCallerIdentity` label `[1376,401 → 1445,413]` overlaps
  `stratus-red-team-ec2-steal-credentials-role|...` label
  `[1209,401 → 1478,413]` by **69×12 px**.
- A node shape `[1404,416 → 1417,428]` overlaps the **"step 7"** label
  `[1397,427 → 1424,441]` by 13×1 px.
- The `stratus-red-team-ec2-enumerate-role|...` label
  `[743,418 → 986,430]` overlaps the **"step 3"** label
  `[789,427 → 815,441]` by 27×3 px, and also overlaps the **"step 4"**
  label by the same amount (the label is wide enough to span two step
  positions).
- `GetAccountSummary` label overlaps the `i-00e1f9acd3f7188bf` (EC2 instance)
  label by 19×6 px.

**Conclusion**: the crowding flagged from a screenshot near steps 3 and 7 is
**real, measured overlap** — not a screenshot-compression artifact. It's
specifically a **label-collision gap**, not a shape-collision regression:
node/badge shapes remain provably non-overlapping (Phase 10b's fix still
holds, confirmed above), but their text labels have no equivalent protection.

---

## Ready-to-apply vs. needs-a-decision

| # | Finding | Category |
|---|---|---|
| 1 | ordering_source values (incl. the 16-node null case) | **Informational only** — not a bug, no action applicable. |
| 2 | Legend is dynamic/present-only by implementation | **Confirmed as designed; not applied as a "fix" because there's no evidence it's broken.** Whether a *fixed, complete* legend is actually wanted instead is a **design decision** — flagging, not deciding. |
| 3 | Timeline shows resolved-only; unresolved excluded (46% training / 17% held-out avg resolved, c03bae7d as low as 4.4%) | **Needs a decision** — explicitly out of scope to change this pass. |
| 4 | Real label-vs-label and label-vs-step-marker overlap near steps 3 & 7 (up to 69×12 px) | **Ready-to-apply fix** — this is a genuine rendering bug, not a design ambiguity. Not fixed in this pass (verification/report only, per instruction); a reasonable direction would be a label-declutter pass (leader lines, truncation + full text on hover, or a text-avoidance force) but that's a follow-up, not decided here.
