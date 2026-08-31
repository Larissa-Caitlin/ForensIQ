# Phase 8, Step 3b — Held-Out Evaluation Results

**This is the headline result for the paper — own pipeline (HGNN) vs. rule-based-without-
HGNN ablation vs. Alharthi reimplementation, on the 5 locked held-out incidents.
Adediran is out of scope for this run (training-sample numbers carried forward with a
stated limitation, per instruction). Not treated as final until reviewed.**

## Two real bugs found and fixed before any number here was trusted

The first run of the held-out HGNN/rule-based pipeline produced a suspicious number
(HGNN showing 152 `rag_fallback`-resolved nodes against only 72 genuinely RAG-eligible
ones) that was investigated, not reported. Two distinct bugs were found and fixed, in
sequence, before evaluation ran:

1. **Cross-contamination**: the RAG-merge step applied a result to a resolved_dict
   whenever a node_id was *present* there, without checking that node was actually
   RAG-eligible *under that specific classifier*. A node flagged by both HGNN and
   rule-based, RAG-eligible only under one of them, had the other's legitimate state
   silently overwritten. Fixed by restricting each merge to its own eligible-node list.
2. **Missed `low_node_confidence` downgrade**: after fix #1, HGNN still showed 152
   (should have been far fewer) — 138 of those were `fallback_reason=="low_node_
   confidence"` nodes still holding `resolve_technique()`'s placeholder
   `resolution_path=="rag_fallback"` (never actually sent to RAG, per design) instead of
   being downgraded to `"unresolved"` — the same correction Phase 6's original merge
   script already performed, omitted here. Fixed explicitly.

Both fixes were verified against the same, already-populated RAG cache (all 85 eligible
nodes cached from the first real run) — **$0.00 additional spend for either fix**. Final
numbers below are from the twice-corrected run. Real RAG spend for this step, total:
**$1.9779 of the approved $3.00 ceiling.**

## RL triage note

Per the task's stage list ("RL triage → HGNN classification → MITRE mapping →
ordering"): confirmed by re-reading every Phase 5/6 script that computes `flagged_ids`/
`resolve_technique()` (and Phase 7's own custody-chain treatment) that RL triage's
admit/defer/discard decision does **not** gate or filter which nodes reach HGNN
classification anywhere in this project's actual built architecture — they're two
independent signals over the same node population, not serially chained. Since RL
triage's decision would not change a single metric reported here, it was **not** re-run
for this evaluation — stated explicitly rather than silently skipped.

---

## 1. Node identification — aggregate (all 5 incidents)

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| **HGNN — raw** | 39 | 0 | 237 | **1.000** | 0.141 | 0.248 |
| HGNN — identity-filtered | 39 | 0 | 167 | 1.000 | 0.189 | 0.318 |
| **Rule-based — raw** | 102 | 206 | 165 | 0.331 | 0.382 | 0.355 |
| Rule-based — identity-filtered | 102 | 206 | 100 | 0.331 | 0.505 | 0.400 |
| **Alharthi (10-seed mean)** | — | — | — | 0.640 ± 0.170 | 0.887 ± 0.056 | 0.729 ± 0.093 |

276 ground-truth-positive events across the 5 incidents (206 after identity filtering).

## 2. Node identification — per-technique, AGGREGATE (mandatory for T1485, done uniformly for all 5)

**HGNN:**

| technique | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|
| T1078.004 | 5 | 0 | 8 | 1.000 | 0.385 |
| T1580 | 27 | 0 | 70 | 1.000 | 0.278 |
| T1552.005 | 7 | 0 | 36 | 1.000 | 0.163 |
| T1136.003 | 0 | 0 | 13 | — | **0.000** |
| **T1485 (single-incident, `c03bae7d` only)** | 0 | 0 | 110 | — | **0.000** |

**Rule-based:**

| technique | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|
| T1078.004 | 5 | 0 | 5 | 1.000 | 0.500 |
| T1580 | 30 | 0 | 63 | 1.000 | 0.323 |
| T1552.005 | 3 | 0 | 39 | 1.000 | 0.071 |
| T1136.003 | 9 | 0 | 3 | 1.000 | 0.750 |
| **T1485 (single-incident, `c03bae7d` only)** | 55 | **206** | 55 | 0.211 | 0.500 |

**206 of rule-based's 206 total FPs (100%) are T1485.** Every FP in the entire held-out
rule-based run is attributable to this one technique.

## 3. Node identification — PER-INCIDENT (all 5 techniques, format kept uniform so
nothing looks singled out)

**HGNN:**

| incident (tier) | T1078.004 | T1580 | T1552.005 | T1136.003 | T1485 |
|---|---|---|---|---|---|
| `8bc379a5` (contained) | TP1/FN1 | TP6/FN12 | TP3/FN9 | TP0/FN4 | — |
| `794cee0d` (contained) | TP1/FN1 | TP4/FN16 | TP2/FN17 | TP0/FN5 | — |
| `c03bae7d` (full) | TP1/FN1 | TP3/FN16 | TP2/FN10 | TP0/FN4 | **TP0/FN110** |
| `b3797aa3` (recon) | TP1/FN1 | TP7/FN14 | — | — | — |
| `4b50e67a` (recon) | TP1/FN4 | TP7/FN12 | — | — | — |

**Rule-based:**

| incident (tier) | T1078.004 | T1580 | T1552.005 | T1136.003 | T1485 |
|---|---|---|---|---|---|
| `8bc379a5` (contained) | TP1/FN1 | TP6/FN12 | TP1/FN11 | TP3/FN1 | FP28 |
| `794cee0d` (contained) | TP1/FN1 | TP6/FN13 | TP1/FN17 | TP3/FN1 | FP39 |
| `c03bae7d` (full) | TP1/FN1 | TP6/FN13 | TP1/FN11 | TP3/FN1 | **TP55/FP92/FN55** |
| `b3797aa3` (recon) | TP1/FN1 | TP6/FN13 | — | — | FP33 |
| `4b50e67a` (recon) | TP1/FN4 | TP6/FN12 | — | — | FP14 |

Note: `8bc379a5`/`794cee0d`/`b3797aa3`/`4b50e67a` show T1485 **FP-only** rows (no true
T1485 events in those incidents, per the Step 3a composition check — confirmed, not new)
— every FP there is the rule-based classifier wrongly flagging a `PutObject` event as
T1485 in an incident that has no genuine T1485 activity at all.

## 4. Ordering agreement

**Reported for completeness — the training-sample validation (Step 1 Follow-Up Part 2)
remains the primary evidence for how this metric behaves at scale.** Held-out pair
counts are much smaller, as expected from the Step 3a composition check.

**HGNN**: 39 ordered nodes, **135 total pairs**, all `timestamp` source:

| ordering_source | pairs |
|---|---|
| timestamp | 117 |
| burst_unordered | 0 |
| delivery_order_tiebreak | 0 |
| technique_documented_precedence | 0 |

**Rule-based**: 308 ordered nodes, **14,409 total pairs**:

| ordering_source | pairs | agreement |
|---|---|---|
| timestamp | 3,032 | 1.000 |
| burst_unordered | **5,117** | **1.000** |
| delivery_order_tiebreak | 0 | — |
| technique_documented_precedence | 0 (1 node tagged, but pairing needs ≥2 — see below) | — |

**Cross-axis consistency, worth stating explicitly**: HGNN's 0 `burst_unordered` pairs
is a direct, explained consequence of its node-ID axis result, not a separate anomaly —
the T1485 `DeleteObject` bursts that produce nearly all of rule-based's `burst_unordered`
pairs are exactly the events HGNN's 0% T1485 recall means it never resolved in the first
place. The two axes agree with each other.

**`technique_documented_precedence`**: exactly 1 node (`7c45046a...`, T1485) got this
tag under rule-based — precisely matching the Step 3a prediction that only one
`ListObjectVersions` event exists in the entire held-out set. **0 scoreable pairs
results, since pairing requires ≥2 same-source nodes in the same incident** — Step 3a's
original framing ("at most 1 scoreable pair") is refined here to the more precise
statement: a single tagged node can never form a pair at all, so the correct held-out
outcome for this mechanism was always going to be exactly 0 pairs, not "0 or 1."

## 5. Alharthi — held-out, 10 seeds

| seed | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| 42 | 247 | 265 | 29 | 0.482 | 0.895 | 0.627 |
| 7 | 245 | 185 | 31 | 0.570 | 0.888 | 0.694 |
| 123 | 254 | 21 | 22 | 0.924 | 0.920 | 0.922 |
| 1 | 204 | 16 | 72 | 0.927 | 0.739 | 0.823 |
| 2 | 256 | 250 | 20 | 0.506 | 0.928 | 0.655 |
| 3 | 253 | 212 | 23 | 0.544 | 0.917 | 0.683 |
| 99 | 236 | 69 | 40 | 0.774 | 0.855 | 0.812 |
| 555 | 256 | 186 | 20 | 0.579 | 0.928 | 0.713 |
| 777 | 248 | 216 | 28 | 0.535 | 0.899 | 0.670 |
| 2024 | 248 | 199 | 28 | 0.555 | 0.899 | 0.686 |
| **mean** | | | | **0.640** | **0.887** | **0.729** |
| **std** | | | | **0.170** | 0.056 | 0.093 |
| **range** | | | | [0.482, 0.927] | [0.739, 0.928] | [0.627, 0.922] |

Binary detection only — no technique assignment, no ordering output, same as training.

## 6. Adediran — carried forward with stated limitation, NOT run on held-out

Per instruction, Adediran is out of scope for this held-out run. Its numbers below are
the **training-sample results from Step 2c Follow-Up**, reported here only for
reference, not as a held-out result:

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Adediran (100-event training sample, post-retry) | 25 | 3 | 36 | 0.893 | 0.410 | 0.562 |

**Stated limitation**: held-out evaluation was skipped for Adediran due to
disproportionate cost for a comparator baseline (not core lineage) — the full
2,220-event held-out population projects to **$109.22** at the validated cached rate
(Step 3a), roughly 14x the ceiling approved for the training-sample follow-up. These
numbers must not be presented in the paper as a held-out result under any circumstance.

---

## 7. Sanity check — does held-out look consistent with training, or is there a
surprising reversal?

**No surprising reversals found.** Every held-out result is either a direct replication
of a training-sample finding or a quantitative (not directional) variation fully
explained by the Step 3a composition facts. Checked specifically:

- **HGNN precision ceiling behavior: confirmed, not reversed.** 1.000 precision, 0 FP,
  held-out — exactly the training-sample finding (also 1.000), now confirmed for the
  first time on genuinely unseen data. Recall dropped (0.141 raw vs. training's 0.392)
  — same qualitative pattern (conservative, high-precision), lower quantitatively.
- **Rule-based's PutObject/T1485 confound: confirmed and slightly more extreme, not
  reversed.** 100% of held-out FPs are T1485 (vs. 99.8% in training) — consistent with,
  and explained by, T1485 being a larger share of the held-out ground-truth-positive
  population (110/276 = 40%) than in the training sample, giving the same known
  confound more surface area, not a new failure mode.
- **Alharthi's precision instability: confirmed, not reversed.** std=0.170 held-out vs.
  0.163 training — same magnitude of seed-to-seed variance, same explanation applies
  (no Q-learning stabilization in the original spec).
- **Ordering: consistent with the Step 3a projection.** HGNN's thin ordering data and
  rule-based's rich `burst_unordered` coverage were both anticipated in the composition
  check, not discovered as a surprise now.

**One finding genuinely sharper than training data alone suggested, flagged for
explicit attention rather than smoothed in**: **HGNN's complete (0%) recall on both
T1136.003 and T1485** on held-out. T1485's collapse is explainable by its single-
incident concentration plus the known labeling-window artifact, and T1136.003's
weakness was visible but not previously a clean zero in training-sample data. Both going
to exactly 0/0 recall on held-out — rather than just "low" — is worth its own sentence
in the paper as a specific, named generalization gap for these two techniques, not
folded silently into the aggregate recall number.

## Confirmation: no threshold/gate logic

No pass/fail comparisons anywhere in the evaluation code beyond the explicit, disclosed
$3.00 RAG spend ceiling (a governance check, already reported as not exceeded — actual
spend $1.9779). All values above are measured.

## Status

Step 3b complete: both real bugs found during this run were caught and fixed before any
number was trusted (not discovered after the fact), all three in-scope systems evaluated
on the true held-out set, Adediran's scope limitation stated explicitly, and the
mandatory sanity check performed with one genuine finding flagged rather than smoothed
into a clean table. **Not treated as final — stopping here for review, as instructed.**

---

# Step 3b Follow-Up: T1136.003 and T1485 Zero-Recall Investigation

**Verdict up front: these are two mechanistically DIFFERENT findings, not one story.
T1136.003 is a genuine, confirmed generalization gap. T1485 is NOT a generalization
gap in the way it first appeared — it's a threshold-interaction pipeline effect
compounded by an incident-specific confidence-calibration gap for `c03bae7d`
specifically. The paper must describe these separately, not as "the HGNN has
limitations on rare techniques."**

## 1. Per-technique recall: training-sample vs. held-out

| technique | training (7-incident) TP/FN, recall | held-out TP/FN, recall |
|---|---|---|
| T1078.004 | 7/14, **0.333** | 5/8, **0.385** |
| T1580 | 38/94, **0.288** | 27/70, **0.278** |
| T1552.005 | 14/63, **0.182** | 7/36, **0.163** |
| T1136.003 | 0/39, **0.000** | 0/13, **0.000** |
| T1485 | 213/212, **0.501** | 0/110, **0.000** |

**Three of five techniques show comparable recall between training and held-out** —
T1078.004, T1580, and T1552.005 all land within a few points of their training figure.
**The 0.141 aggregate held-out recall is driven almost entirely by two techniques**, but
those two techniques got there by completely different routes, established below.

## 2. Node-level breakdown

### T1136.003 (13 held-out FN)

HGNN raw probability distribution across all 13: **only 2 of 13 exceed 0.5** (max
0.5414); **zero exceed 0.70**. Most of these events were never flagged by the HGNN at
all — genuinely low confidence, not a borderline case. This is the SAME pattern as
training: T1136.003 recall was already exactly 0.000 (0/39) in the 7-incident training
sample. **Confirmed consistent between training and held-out — a real, stable, already-
known technique-specific weakness, not something new surfacing only on held-out data.**

### T1485 (110 held-out FN)

**106 of 110 (96%) WERE correctly flagged by the HGNN** (probability > 0.5) — the model
does recognize these events as attack-relevant. But **every one of those 106 clusters
tightly in a 0.53–0.58 confidence band**, and **zero exceed the separate 0.70
`NODE_CONFIDENCE_FALLBACK_THRESHOLD`** that gates whether `resolve_technique()` even
attempts a technique lookup. Verified directly against the persisted results: all 106
show `resolution_path=="unresolved"`, `fallback_reason=="low_node_confidence"` — the
exact mechanism whose merge bug was just fixed elsewhere in this run, now confirmed
firing correctly (not a bug this time — a genuine consequence of where these events'
confidence lands). Sample:

```
node=5e4fb298  conf=0.5779  resolution_path=unresolved  fallback_reason=low_node_confidence
node=bafaeab3  conf=0.5779  resolution_path=unresolved  fallback_reason=low_node_confidence
node=673c65f9  conf=0.5779  resolution_path=unresolved  fallback_reason=low_node_confidence
```

**Answering the task's framing directly: this is "the node never had a fair chance,"
not "HGNN said the wrong thing."** The HGNN's own classification signal is correct
(flagged as attack-relevant); the technique-resolution stage never got invoked at all.
The remaining 4 of 110 are genuinely low-confidence (min 0.012) — a small residual that
does look like real non-recognition, not the threshold effect.

## 3. Comparison against training behavior

T1136.003: **already established above — fully consistent (0/39 → 0/13), a confirmed,
stable weakness.**

T1485: **training-sample TPs do NOT show the same confidence pattern at all.** Of 425
training-sample T1485 events, 423 exceed 0.5 and **419 (98.6%) exceed 0.70** — mean
confidence 0.889, with large clusters at 0.81, 0.98, and 0.99. Training-sample T1485
events are scored *confidently* by the HGNN and clear the fallback threshold easily.
**Held-out `c03bae7d`'s T1485 events, by contrast, cluster narrowly at 0.53–0.58 — a
completely different confidence regime for the identical technique.** This is not a
subtle difference; it's two visibly distinct distributions.

## 4. Incident-specific vs. technique-specific — resolved with direct evidence

**`c03bae7d` is not a uniformly hard incident for the HGNN.** Per the earlier per-
incident table, it shows genuine HGNN TPs on 3 of its other 4 techniques (T1078.004
TP=1, T1580 TP=3, T1552.005 TP=2) — the model isn't failing on everything this incident
contains, only on its T1485 events specifically.

**But the T1485-specific confidence gap between `c03bae7d` (0.53–0.58) and every
training incident's T1485 events (0.81–0.99, for the identical technique) is direct,
strong evidence of an incident-specific confound — not a general T1485 representation
failure.** If the HGNN's learned representation of "what T1485 looks like" were simply
weak, training-sample T1485 events would not score so consistently high. Something about
`c03bae7d`'s specific T1485 events (feature values, graph connectivity, or session
context distinct from training T1485 incidents) is depressing the model's confidence for
this one incident specifically. What exactly differs was not isolated further here (would
require feature-level ablation, out of scope for this diagnostic) — but the *existence*
of an incident-specific effect, as opposed to a general technique-level one, is now
directly evidenced, not asserted.

## Explicit verdict

- **T1136.003: genuine generalization gap.** Confirmed by consistent 0% recall in both
  training and held-out, with genuinely low (not borderline) HGNN confidence throughout.
  Fair for the paper to describe as a real, technique-specific weakness.
- **T1485: NOT a generalization gap in the way the raw 0% recall number suggests.** It is
  a **threshold-interaction pipeline effect** (correctly-flagged events excluded by the
  0.70 confidence-fallback gate, which `fallback_trigger.py`'s own docstring already
  states was set *a priori*, "before any fallback-rate numbers have been run" — this is
  the first concrete case where that a priori choice demonstrably excludes real,
  correctly-flagged attack events) **compounded by an incident-specific confidence-
  calibration gap for `c03bae7d`** that has not been further isolated. **The paper must
  not describe this as "the HGNN fails to generalize on T1485."** The accurate statement
  is closer to: *"`c03bae7d`'s T1485 events are correctly identified as attack-relevant
  by the HGNN (96% cross the node-flagging threshold) but score in a narrow band below
  the separate, a priori-set confidence-fallback threshold, so no technique is ever
  attempted for them — in contrast to training-sample T1485 events, which score
  confidently and clear that threshold easily."*
- **Pipeline artifact check, per the original instruction to rule this out**: no third
  bug was found. The `low_node_confidence` mechanism fired exactly as designed on
  legitimately low-in-the-gray-zone confidence values — this is real model output, not a
  repeat of the two bugs already fixed earlier in this run.

## Status

Step 3b Follow-Up complete. The aggregate 0.141 held-out recall figure should not be
cited in the paper without this distinction — T1136.003 and T1485 are not
interchangeable examples of "rare technique weakness," and lumping them together would
misstate what actually happened for T1485 specifically. Not proceeding further until
reviewed.
