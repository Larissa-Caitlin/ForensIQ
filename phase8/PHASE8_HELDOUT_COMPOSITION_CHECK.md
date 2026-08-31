# Phase 8, Step 3a — Held-Out Composition Check

**Scope:** read-only characterization of the 5 held-out incidents' composition, before
any Phase 8 evaluation touches them. No baseline run, no metric computation against a
prediction, no model inference, no LLM call. This is the first intentional read of
held-out ground truth in this project — explicitly authorized for this purpose only,
via a separate script (`heldout_composition_check.py`) kept apart from
`node_identification_metrics.py`'s training-scoped guard rather than weakening it.

**Sanity-checked before trusting anything else**: this script's own window-slice
computation for the 5 held-out incidents was cross-verified against
`compute_held_out_node_ids()`'s independently-computed total — **exact match, 2,220 =
2,220**, confirming the same authoritative held-out definition is in use here as
everywhere else in this project. One bug was caught and fixed before results were
trusted: an early version of the same-second/same-eventName grouping check passed a
`Counter`'s *values* (already counts) through `len()` again, crashing immediately —
fixed to use the counts directly, then rerun.

## 1. Per-incident MITRE technique coverage

| incident | tier | window size | T1078.004 | T1580 | T1552.005 | T1136.003 | T1485 |
|---|---|---|---|---|---|---|---|
| `c03bae7d` | full | 824 | 2 | 19 | 12 | 4 | **110** |
| `8bc379a5` | contained | 516 | 2 | 18 | 12 | 4 | 0 |
| `794cee0d` | contained | 538 | 2 | 20 | 19 | 5 | 0 |
| `4b50e67a` | recon | 151 | 5 | 19 | 0 | 0 | 0 |
| `b3797aa3` | recon | 191 | 2 | 21 | 0 | 0 | 0 |
| **aggregate** | | | **13** | **97** | **43** | **13** | **110** |

**No technique is entirely absent** — all 5 appear somewhere. But the distribution is
far from even, and one finding needs to be stated plainly for how Phase 8 frames
per-technique results:

- **T1485 is 100% concentrated in a single incident (`c03bae7d`).** Held-out T1485
  precision/recall will, in practice, be a single-incident result, not a 5-incident
  average — must be labeled as such wherever reported, not presented as if broadly
  sampled.
- T1552.005 and T1136.003 are absent from both `recon`-tier incidents
  (`4b50e67a`, `b3797aa3`) — expected and explicable (recon-tier incidents don't reach
  the credential-theft/persistence stages by design), not a red flag.
- T1078.004 and T1580 appear in all 5 incidents (foundational stages present regardless
  of tier).

## 2. Ordering mechanism coverage

**Caveat stated up front**: held-out nodes have never been through
`resolve_technique()`/RAG/ordering — the counts below are a **structural projection
assuming every ground-truth-positive event resolves perfectly**, an optimistic upper
bound, not a prediction of the real run's output. Training-sample resolution rates were
well under 100% throughout Steps 1–2c, so treat this as "what's structurally possible,"
not "what will happen."

| incident | GT-positive nodes | distinct multi-node time/name groups | cross-group burst candidate? | optimistic orderable pairs |
|---|---|---|---|---|
| `c03bae7d` | 147 | 9 | **yes** | 9,836 |
| `794cee0d` | 46 | 2 | **yes** | 1,000 |
| `4b50e67a` | 24 | 1 | no (need ≥2) | 268 |
| `8bc379a5` | 36 | 1 | no (need ≥2) | 616 |
| `b3797aa3` | 23 | 1 | no (need ≥2) | 246 |
| **total** | | | | **11,966** |

**`burst_unordered` cross-group pairs are only structurally possible in 2 of 5
incidents** (`c03bae7d`, `794cee0d`) — the same "most incidents are burst-poor, a few
are burst-rich" pattern already found in the training sample. The other 3 will only ever
contribute `timestamp`-source pairs (correct by construction) plus whatever thin
`delivery_order_tiebreak` pairs occur.

**`technique_documented_precedence`: the precondition is met for the first time ever**
(only in `c03bae7d`, the only incident with T1485 at all) — `c03bae7d`'s T1485 events
include both `ListObjectVersions` and `DeleteObject`. But **there is only 1
`ListObjectVersions` event in the entire held-out set**, so even in the best case this
mechanism can produce **at most 1 scoreable instance**, total, across all 5 incidents —
a real, nonzero possibility for the first time (training had exactly 0, permanently, by
construction), but still not statistically meaningful on its own if it does occur. Must
be reported as "n=1, not a rate" if it appears, not folded into a percentage.

**Worth flagging separately**: `c03bae7d`'s T1485 event-name breakdown is `GetObject:
51, DeleteObject: 51, GetBucketAcl: 2, PutObject: 3, ListObjectVersions: 1, ListObjects:
1, DescribeAccountAttributes: 1`. The `GetObject: 51` count strongly resembles the
already-documented technique-window-breadth labeling artifact from training (background
reads mislabeled as T1485) — likely the same phenomenon recurring here, not a new one.
Worth the same identity/event-type scrutiny the training T1485 findings already received,
when the real evaluation runs.

**11,966 total optimistic pairs is well above the 30-pair low-power threshold** — but
since this is an upper bound under an unrealistic 100%-resolution assumption, the
*actually achieved* pair count is unknown until the real run, and could be substantially
smaller.

## 3. 794cee0d specific check

538 events, techniques present: `T1580: 20, T1552.005: 19, T1136.003: 5, T1078.004: 2`
(no T1485, consistent with finding 1). `AMBIGUOUS_EVENT_FAMILIES` event-name counts
within its window: `GetCommandInvocation: 6, SendCommand: 2, GetCallerIdentity: 3,
CreateAccessKey: 1` — **12/538 events (2.2%)**.

**The same SSM/IAM-persistence-adjacent event family already flagged in Phase 5's
investigation is confirmed present in this incident's held-out ground truth.** This is
the risk factor traced then to a single-incident F1 drop in the "targets neither"
subgroup — its recurrence here is expected given the history, not a new finding, and
should be watched specifically for `794cee0d` when real results come in, rather than
treated as a general held-out-set concern.

## 4. Scale check and Adediran cost projection

| | value |
|---|---|
| Total raw events across all 5 held-out incidents (Adediran's per-event unit) | **2,220** |
| = `compute_held_out_node_ids()`'s own total | confirmed identical |
| Rule-based heuristic flagged count (static pattern-match only, not an actual run) | 347 / 2,220 (15.6%) — 310 lookup-table match + 37 ambiguous-family-only |
| HGNN-flagged count | **not computed** — requires real model inference on held-out data, deliberately deferred to the actual Step 3b evaluation |
| **Adediran full held-out cost projection** (2,220 events × validated $0.0492/event cached rate) | **$109.22** |

**This is a major budget decision that needs fresh, explicit approval before Step 3b** —
$109.22 is roughly 14x the largest ceiling approved so far in this project ($8) and far
beyond the original $5 training-sample ceiling. Not assumed approved by this check;
flagged here specifically so the decision can be made deliberately, not by momentum.

## Go/no-go verdict

**GO, with mandatory framing requirements — nothing here makes a Phase 8 metric
silently meaningless in the "zero data, can't compute at all" sense the training sample
hit (e.g. `burst_unordered`'s original 0-pair gap). But several results will have low
statistical power or single-incident dependency that MUST be stated explicitly in the
write-up, not smoothed into an aggregate number that looks more broadly representative
than it is:**

1. **T1485 precision/recall = a single-incident (`c03bae7d`) result.** State this
   explicitly every time T1485 numbers are reported for the held-out set.
2. **`technique_documented_precedence` can produce at most 1 scoreable pair, total.**
   If it appears, report it as "n=1, first non-training data point for this mechanism,"
   never as a rate or percentage.
3. **`burst_unordered` cross-group pairs are only possible in 2 of 5 incidents**
   (`c03bae7d`, `794cee0d`) — the other 3 contribute `timestamp`-only (and thin
   `delivery_order_tiebreak`) pairs. An aggregate ordering-agreement number will be
   disproportionately shaped by whichever of those 2 incidents resolves best.
4. **The 11,966-pair ordering total is an optimistic upper bound**, not a forecast — the
   real achieved count depends on the (currently unknown) held-out resolution rate and
   could be substantially smaller once the actual run happens.
5. **794cee0d's known SSM/IAM-persistence ambiguity risk factor is confirmed present**
   (2.2% of its events) — watch this incident specifically when real results land, per
   its documented Phase 5 history.
6. **Adediran's full-population cost ($109.22) requires a fresh, explicit budget
   decision before Step 3b runs anything** — not assumed carried over from the $8
   training-sample ceiling.

Not proceeding to any actual evaluation until this is reviewed.
