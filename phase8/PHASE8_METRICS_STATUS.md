# Phase 8, Step 1 — Metric Implementation & Validation Status

**Scope of this step:** implement and sanity-check the two reconstruction-evaluation
metric modules plus latency instrumentation. No baselines implemented. No held-out
incidents touched. No threshold/gate logic anywhere.

**Retired figures:** the previously-recorded "reconstruction precision >90%, latency
<1ms/event" numbers have no source anywhere in this codebase, in Alharthi (2024), or in
any other cited paper (confirmed by a full repo + literature search in the prior
investigation). They are not referenced, compared against, or used as pass/fail gates
anywhere in this step's code, output, or this document. All results below are reported
as measured values only.

**Alharthi (2024) comparability:** read in full. It defines no precision/recall/F1
formula and has no reconstruction or ordering capability — a binary TP/FP log
classifier evaluated only qualitatively on simulated data. Consequence: only
`node_identification_metrics.py`'s axis has any counterpart in that paper.
`ordering_agreement_metrics.py` has none — its output is labeled as such everywhere it
appears, not presented next to a baseline number.

---

## 1. `node_identification_metrics.py` — exact definitions as implemented

**Ground truth source:** `ground_truth.jsonl` alone carries no per-event MITRE technique
label (only `pass_id`/`is_synthetic_pass_event`). Technique labels are derived via the
same oracle join every Phase 6 script already uses — `ground_truth.jsonl`'s `pass_id`
joined against `campaign-manifest.jsonl`'s `technique_start`/`technique_end` windows,
mapped through the deterministic table's own `stratus_technique_id → MITRE technique_id`
table — `GroundTruthGuard`-protected, oracle-only, never fed into any prediction.

**Confusion definition, implemented exactly as specified:**
- **TP** = a genuine ground-truth-positive event, predicted with `resolution_path !=
  "unresolved"`, and predicted technique == true technique.
- **FN** = a genuine ground-truth-positive event either never predicted at all (not in
  the prediction set — e.g. the HGNN never flagged it), or predicted but
  `resolution_path == "unresolved"`.
- **FP** = either (a) a non-unresolved technique assertion on a node that is not a
  genuine ground-truth-positive event, or (b) a genuine ground-truth-positive event that
  got a non-unresolved but *wrong* technique.

**One definitional note, disclosed explicitly (not silently baked in):** case FP(b) —
a wrong-technique guess on a real positive event — counts *only* toward FP, not also
toward FN, per the literal wording given ("FN = ... not predicted, OR ... unresolved" —
mismatch is listed only as an FP trigger). Recall's denominator therefore does not
double-penalize a single wrong-technique guess. This is implemented as specified, not
adjusted.

**Identity-filtered variant:** restricts the *ground-truth-positive* population to
events whose real CloudTrail identity matches their true technique's documented
assumed-role signature (`IDENTITY_SIGNATURE_BY_TECHNIQUE`, reused verbatim from
`rag_coverage_validation.py` — no-op for techniques with no analogous confound).
Negative/background nodes used for FP are **not** identity-filtered in either variant —
the filter corrects which positives are trustworthy ground truth; it doesn't change what
counts as a false assertion on background traffic. Both raw and identity-filtered
results are always reported together, never just one.

**Fail-loud guarantee:** raises `ValueError` if none of the predicted `node_id`s overlap
the evaluation universe at all, or if any predicted `node_id` falls outside the universe
— never silently drops unmatched IDs.

## 2. `ordering_agreement_metrics.py` — exact definitions as implemented

**Ground-truth order:** real `event_time_utc`, CloudTrail's native second granularity.
A pair is "ground-truth-orderable" only if the two events' true times differ — same-second
pairs have no ground-truth signal and are excluded from both metrics entirely (not
scored as right or wrong).

**Per-`ordering_source` attribution:** a pair is attributed to a source bucket only when
*both* members share that predicted `ordering_source` — a pair spanning two different
mechanisms is scored only in the "overall" bucket. Consequence (expected, not a bug):
`burst_unordered` pairs are, by construction, cross-burst comparisons only — same-burst
members share both position and true time, so those pairs are excluded from
ground-truth-orderable pairs automatically.

**Metrics:**
- Pairwise agreement = concordant / (concordant + discordant + tied-prediction) pairs.
  A tied prediction on a ground-truth-orderable pair cannot match a strict true order and
  counts as non-matching — tracked separately (`tied_predictions`), not folded into a
  generic mismatch bucket.
- Kendall's tau-b = `(P − Q) / sqrt((P+Q)·(P+Q+U))`, P=concordant, Q=discordant,
  U=predicted-ties (ground-truth ties, T, are 0 by construction since those pairs are
  excluded upstream). Implemented directly — no `scipy` available in this environment.

**No baseline counterpart:** every result dict carries an explicit
`baseline_comparability` string stating Alharthi (2024) cannot be scored on this axis.

## 3. Latency instrumentation

Measures RL-triage → HGNN → MITRE-deterministic-lookup compute cost per event.
**Deliberately excludes RAG fallback LLM calls** — those are network/API-latency-dominated
(~seconds, already characterized separately in Phase 6's RAG validation) and would swamp
a reconstruction-compute-latency figure if included live. **Ordering-assignment cost was
not separately re-timed in this validation pass** (flagged as out of scope for a metrics-
implementation sanity check, not silently treated as zero).

**Explicitly and unambiguously distinct from the Phase 7 custody-sealing overhead figure
(506.90ms for the full 7-stage chain)** — that number is hashing/signing overhead, a
completely different concern from reconstruction compute latency. Every latency output
in this step's code carries a label saying so, to prevent future conflation.

---

## Validation run — training sample

**Sample:** 3 modestly-sized, non-artifact training incidents — `37d40043` (149-event
window), `02d11a1e` (506), `883597a6` (547); 1,202 events total (union). Deliberately
excluded `c6e353d0` (the known 1,622-event SSM polling-burst artifact already documented
in `held_out_incidents.json`), since including it would confound a sanity check with a
known anomaly instead of a representative case. Held-out boundary reconfirmed (0
overlap) before any computation.

### Node identification results

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Raw | 30 | 0 | 75 | 1.000 | 0.286 | 0.444 |
| Identity-filtered | 30 | 0 | 37 | 1.000 | 0.448 | 0.619 |

105 ground-truth-positive events in the sample universe (67 after identity filtering);
68 of the 1,202 universe events were ever HGNN-flagged at all, of which 38 resolved to
`unresolved` (16 `no_table_entry`, 13 `known_ambiguous_family`, 9 `low_node_confidence`),
17 resolved deterministically (14×T1580, 3×T1078.004), and 13 via RAG (7×T1552.005,
6×T1580) — all 30 non-unresolved assertions in this sample happened to be correct.

### Ordering agreement results (per incident)

| Incident | n ordered | overall agreement | overall τ-b | sources represented |
|---|---|---|---|---|
| `02d11a1e` | 12 | 1.000 (64/64 pairs) | 1.000 | timestamp (28 pairs) |
| `37d40043` | 7 | 1.000 (21/21 pairs) | 1.000 | timestamp (21 pairs) |
| `883597a6` | 11 | 1.000 (53/53 pairs) | 1.000 | timestamp (21), delivery_order_tiebreak (4) |

### Latency results

- RL triage: mean 0.130 ms/event (n=200)
- MITRE deterministic lookup: mean 0.0013 ms/event (n=200)
- HGNN inference: 46.85 ms for one batched forward pass over the full 32,812-node graph
  → 0.00143 ms/event amortized (reported both ways — this is a batched op, not a
  per-event call)
- **Reconstruction-path total (RL + HGNN[amortized] + lookup, excluding RAG and
  ordering-assignment): 0.133 ms/event**

---

## Discrepancies found — reported, not smoothed over

**1. Precision came in at 1.0, higher than the direction I predicted before running
(I expected it to land below the deterministic table's own 0.961), not lower.**
Investigated rather than accepted at face value: of the 68 flagged nodes in this sample,
only 30 got a non-`unresolved` technique assigned (17 deterministic + 13 RAG), and all 30
happened to be correct. The deterministic 17 being clean is unsurprising (0.961 aggregate
precision, already established). The RAG 13/13 being clean is a smaller, genuinely
lucky-looking sample — RAG's previously-measured accuracy (Phase 6: 36–60% for
T1552.005, ~35–45% filtered for T1580) was computed as raw-correct-over-all-attempts,
which is dragged down heavily by correct abstentions on background noise; it is **not**
the same conditional quantity as "given RAG actually asserted a technique (didn't
abstain), how often is it right," which is what this precision metric measures and which
plausibly is higher. But n=13 is too small to conclude RAG's conditional precision is
actually ~1.0 — this reads as a small-sample outcome consistent with known behavior, not
a broken metric, but it should **not** be over-interpreted as a confirmed high-precision
finding until a larger sample is run. Flagging this explicitly rather than either raising
a false alarm or claiming unwarranted confidence.

**2. Ordering agreement came in at a clean 1.000 across every incident and every bucket.**
This is the *expected* result for a correctly-functioning implementation, not a red flag
that needs explaining away: `ordering_position` is fundamentally assigned by sorting
groups chronologically by real `event_time_utc` (Phase 6 Step 4's own construction), so
near-perfect agreement on `timestamp`-sourced pairs is close to guaranteed by design
whenever the position-assignment code itself has no bug — this validates that the new
metric module correctly recovers known-correct structure, rather than showing a
meaningless number. The one genuinely non-trivial check in this sample —
`883597a6`'s 4 cross-tie-group `delivery_order_tiebreak` pairs, which are **not**
guaranteed correct by construction the way plain chronological sort is — also came back
fully concordant. Recall count is small (4 pairs); this is a passing sanity check, not
yet a statistically strong validation of the tiebreak mechanism specifically.

**3. Recall direction check passed as predicted:** raw recall (0.286) and identity-filtered
recall (0.448) are both meaningfully higher than the deterministic-table-alone recall of
0.170 logged in `PHASE6_STATUS.md` — consistent with the expectation that the full
pipeline (deterministic + RAG) resolves strictly more than the deterministic table in
isolation. No inconsistency here. (Note: this is a directional sanity check, not a claim
of equivalence — the `PHASE6_STATUS.md` figure was computed over all training incidents
aggregate, not this specific 3-incident sample, so exact numeric comparison isn't
meaningful, only direction.)

---

## Confirmation: no threshold/gate logic anywhere

Checked directly (not just asserted) — grepped both metric modules for any numeric
comparison. The only matches are: a docstring comment naming the *retired* ">90%" figure
(documentation, not code), and two division-by-zero guards (`(precision + recall) > 0`
before computing F1; `denom > 0` before computing Kendall's tau-b). No pass/fail
threshold, no comparison to the retired 90%/<1ms figures, no gate of any kind exists in
`node_identification_metrics.py`, `ordering_agreement_metrics.py`, or the validation
runner. Every function returns measured values only.

---

## Held-out boundary

`SAMPLE_PASS_IDS` asserted disjoint from the 5 held-out pass_ids before any computation;
the resulting sample universe asserted to have 0 overlap with `compute_held_out_node_ids()`'s
output. Held-out incidents were not read, joined against, or scored anywhere in this step.

## Stop point (original)

Per instruction: stopping here. Alharthi/Adediran/rule-based baselines not implemented.
Held-out incidents not evaluated. Awaiting direction before proceeding to baseline
implementation.

---

# Step 1 Follow-Up: Investigating precision=1.0 and ordering=1.000

Prompted by an explicit instruction not to trust a clean number without checking it.
Investigation script: `investigate_precision_and_ordering.py` (read-only, reuses the
same sample/universe as the original validation run, no new inference).

## 1. Precision = 1.0 investigation

### Raw TP/FP/FN counts, per incident

| incident | TP | FP | FN (not predicted) | FN (unresolved) | FN total |
|---|---|---|---|---|---|
| `883597a6` | 11 | 0 | 23 | 11 | 34 |
| `02d11a1e` | 12 | 0 | 16 | 11 | 27 |
| `37d40043` | 7 | 0 | 1 | 13 | 14 |
| **TOTAL** | **30** | **0** | **40** | **35** | **75** |

Recomputed recall = 30/(30+75) = **0.2857142857142857** — matches the module's reported
0.2857142857142857 exactly.

### Independent re-verification (not trusting the module to grade itself)

Recomputed TP/FP/FN from scratch, by hand, without calling
`compute_node_identification_metrics()`: **TP=30, FP=0, FN=75** — identical to the
module's own output in every field. No discrepancy between the module and a from-scratch
manual recount.

### Do TPs span resolution_path types, or only the "easy" deterministic case?

They genuinely span both — not concentrated in deterministic-only:

- **Deterministic TPs (17):** all T1580 (12) and T1078.004 (3)/(2) — consistent with the
  deterministic table's already-known high precision (0.961 aggregate).
- **RAG-fallback TPs (13):** T1552.005 (7) and T1580 (6) — genuine RAG successes, not a
  degenerate case. Full node-level list is in the investigation script's output (30 TPs
  total, e.g. `f385b6ba...` T1552.005/rag_fallback, `7dd12e54...` T1580/rag_fallback,
  `52c79b87...` T1552.005/rag_fallback, etc.)

### FN breakdown

75 FNs total: 40 never flagged by the HGNN at all (`fn_not_predicted`), 35 flagged but
resolved to `unresolved` (`fn_unresolved`). One pattern worth flagging as a substantive
(not metric-bug) observation: **T1136.003 never appears as a correctly-identified TP
anywhere in this sample** — every T1136.003 ground-truth-positive event in the sample
(11 of them, all in `883597a6`/`02d11a1e`) falls in `fn_not_predicted`, meaning the miss
happens upstream at HGNN flagging, not at the deterministic-lookup or RAG stage. This is
a real pipeline characteristic worth carrying into Step 2, not a metric defect — flagged
here rather than investigated further, since fixing it is out of scope for a metrics
validation pass.

### Could the metric be silently failing to count a true FP?

Checked directly, two ways, not asserted:

1. **Window-membership gap check:** scanned the *entire* 2,456-node Phase 6 population
   for any node whose real event_time falls inside one of the 3 sample windows but was
   excluded from `universe`/`predictions`. **Result: 0.** The universe-construction logic
   does not silently drop any in-window flagged node from FP-checking.
2. **Wrong-technique-on-a-real-positive check:** of the 35 nodes that were flagged AND
   assigned a technique on a genuine positive event but didn't count as TP, checked how
   many were specifically a *wrong-technique assertion* (which the spec counts as FP, not
   FN) rather than `unresolved`. **Result: 0** — all 35 are legitimate `unresolved` cases,
   not silently-reclassified wrong-technique misses hiding in the FN bucket.

**Verdict on precision=1.0:** the matching logic is correctly strict/conservative — it is
not failing to count any FP that should exist in this sample. But the result rests on
only 30 TP and 0 FP, of which only 13 are RAG-derived. Zero observed false positives in
a sample this small is expected-if-things-are-working, but is not yet strong evidence
that the *system* has zero false-positive tendency — it would take very few actual
mismatches in a larger sample to move precision meaningfully off 1.0. The code is
verified correct; the number itself is not yet statistically load-bearing.

## 2. Ordering agreement = 1.000 investigation

### ordering_source values present (node-level tags, not yet pairs)

| incident | timestamp | burst_unordered | delivery_order_tiebreak | technique_documented_precedence |
|---|---|---|---|---|
| `02d11a1e` | 8 | 2 | 2 | 0 |
| `37d40043` | 7 | 0 | 0 | 0 |
| `883597a6` | 7 | 0 | 4 | 0 |

### Ground-truth-orderable PAIRS actually contributed per source (the number that matters)

| ordering_source | pairs |
|---|---|
| timestamp | 70 |
| burst_unordered | **0** |
| delivery_order_tiebreak | 4 |
| technique_documented_precedence | **0** |

Total ground-truth-orderable pairs across the sample: **138**.

**This is exactly the failure mode the task asked me to check for.** Despite `02d11a1e`
having 2 nodes individually tagged `burst_unordered`, they contribute **zero** pairs —
because burst members share both position and true time by construction (same-second,
same-eventName), so they're excluded from ground-truth-orderable pairs automatically, as
designed. That's correct behavior for the metric, but it means **the 1.000 agreement
figure contains no actual test of whether `burst_unordered` predictions are trustworthy**
— there was never a genuine ground-truth-orderable pair involving that mechanism to get
wrong. `technique_documented_precedence` didn't even appear as a node tag anywhere in the
3-incident sample (unsurprising given it's rare — only 3 nodes carry this tag in the
*entire* 2,456-node Phase 6 population), so it is **completely untested**, not just
thinly tested.

The only two mechanisms that were actually exercised:
- **`timestamp`** (70 pairs, 100% concordant): this is expected to be close to 1.000
  by construction — `ordering_position` is assigned by sorting groups chronologically by
  real `event_time_utc`, so near-perfect agreement here mainly confirms the position-
  assignment code has no bug, not that anything hard was correctly resolved.
- **`delivery_order_tiebreak`** (4 pairs, 100% concordant): this one *is* a genuine,
  non-trivial test — cross-tie-group ordering isn't guaranteed correct by construction the
  way plain chronological sort is. But n=4 is far too small to call this validated.

**Verdict on ordering=1.000:** the 138-pair "total" figure looks superficially
substantial, but per-source decomposition (which is exactly why the task required
reporting it this way rather than one collapsed number) shows the result is carried
entirely by the one mechanism that's easy to get right by construction. The two
`ordering_source` values with the most interesting reliability questions attached to them
per the Phase 6 findings — `burst_unordered` (the single largest category in the full
population, ~55% of all ordered nodes) and `technique_documented_precedence` — have **zero
tested pairs** in this sample. 1.000 here is an easy-subset artifact, not a validated
agreement score, exactly as the task's framing anticipated.

## 3. Discrepancy writeup (reproduced in full, not summarized)

> **1. Precision came in at 1.0, higher than the direction I predicted before running
> (I expected it to land below the deterministic table's own 0.961), not lower.**
> Investigated rather than accepted at face value: of the 68 flagged nodes in this sample,
> only 30 got a non-`unresolved` technique assigned (17 deterministic + 13 RAG), and all 30
> happened to be correct. The deterministic 17 being clean is unsurprising (0.961 aggregate
> precision, already established). The RAG 13/13 being clean is a smaller, genuinely
> lucky-looking sample — RAG's previously-measured accuracy (Phase 6: 36–60% for
> T1552.005, ~35–45% filtered for T1580) was computed as raw-correct-over-all-attempts,
> which is dragged down heavily by correct abstentions on background noise; it is **not**
> the same conditional quantity as "given RAG actually asserted a technique (didn't
> abstain), how often is it right," which is what this precision metric measures and which
> plausibly is higher. But n=13 is too small to conclude RAG's conditional precision is
> actually ~1.0 — this reads as a small-sample outcome consistent with known behavior, not
> a broken metric, but it should **not** be over-interpreted as a confirmed high-precision
> finding until a larger sample is run. Flagging this explicitly rather than either raising
> a false alarm or claiming unwarranted confidence.
>
> **2. Ordering agreement came in at a clean 1.000 across every incident and every bucket.**
> This is the *expected* result for a correctly-functioning implementation, not a red flag
> that needs explaining away: `ordering_position` is fundamentally assigned by sorting
> groups chronologically by real `event_time_utc` (Phase 6 Step 4's own construction), so
> near-perfect agreement on `timestamp`-sourced pairs is close to guaranteed by design
> whenever the position-assignment code itself has no bug — this validates that the new
> metric module correctly recovers known-correct structure, rather than showing a
> meaningless number. The one genuinely non-trivial check in this sample —
> `883597a6`'s 4 cross-tie-group `delivery_order_tiebreak` pairs, which are **not**
> guaranteed correct by construction the way plain chronological sort is — also came back
> fully concordant. Recall count is small (4 pairs); this is a passing sanity check, not
> yet a statistically strong validation of the tiebreak mechanism specifically.
>
> **3. Recall direction check passed as predicted:** raw recall (0.286) and identity-filtered
> recall (0.448) are both meaningfully higher than the deterministic-table-alone recall of
> 0.170 logged in `PHASE6_STATUS.md` — consistent with the expectation that the full
> pipeline (deterministic + RAG) resolves strictly more than the deterministic table in
> isolation. No inconsistency here. (Note: this is a directional sanity check, not a claim
> of equivalence — the `PHASE6_STATUS.md` figure was computed over all training incidents
> aggregate, not this specific 3-incident sample, so exact numeric comparison isn't
> meaningful, only direction.)

**Note on this original writeup, now that the follow-up investigation is complete:** point
2 above was correct as far as it went (the metric implementation is validated as bug-free)
but did not yet decompose *how many pairs* were actually behind that 1.000, which is the
gap this follow-up closes. The original writeup should not be read as having already
established statistical sufficiency — it hadn't; this section does.

## Explicit verdict

**Needs a larger/more varied sample. Step 1 is NOT yet closed. Not proceeding to
baselines.**

Reasoning:
- **The code is validated as correct.** Both metric modules were independently
  re-checked (manual TP/FP/FN recount matches exactly; window-membership gap check found
  zero silent exclusions; wrong-technique-vs-unresolved miscount check found zero
  misclassifications). There is no evidence of a bug in either module.
- **The numbers are not yet trustworthy as characterizations of the system.** Precision=1.0
  rests on only 30 TP / 0 FP (13 of the TPs from RAG) — too thin to treat as a stable
  precision estimate. Ordering=1.000 is carried almost entirely by the one mechanism
  (`timestamp`) that's close to guaranteed-correct by construction; the two mechanisms
  with real, Phase-6-documented reliability questions attached to them —
  `burst_unordered` (the largest single category in the full population) and
  `technique_documented_precedence` — contributed **zero** tested pairs.

**What a larger/more varied sample needs to include**, before Step 1 can be reasonably
closed: enough incidents to get real `burst_unordered` cross-group pairs (not just
within-burst nodes, which structurally can never produce a scoreable pair) and at least
one incident containing a `technique_documented_precedence` case (rare — only 3 exist in
the full 2,456-node population, so this may require deliberately selecting for it rather
than random incident sampling); and enough RAG-fallback assertions that a 0-FP outcome
would mean something statistically, not just be a small-sample coincidence.

---

# Step 1 Follow-Up Part 2: Targeted sample selection for the untested ordering mechanisms

## 1. Candidate incident selection + justification

Queried `mitre_mapping_results_final.jsonl` directly (the already-computed, real
ordering output) rather than guessing: for every training incident, counted (a) how
many *distinct* `burst_unordered` groups (different `event_time_utc`) it contains — only
incidents with ≥2 distinct groups can produce a scoreable cross-burst pair, since
same-burst members share both position and true time by construction (confirmed against
`ordering_agreement_metrics.py`'s own pairing rule before selecting, not assumed) — and
(b) which incident(s) contain each of the 3 known `technique_documented_precedence` nodes
in the full population.

**Result:**

| incident | distinct burst_unordered groups | burst nodes | technique_documented_precedence? |
|---|---|---|---|
| `900a3c88` | 4 | 51 | no |
| `3abf44d8` | 4 | 51 | **yes** (1 case) |
| `3ffce392` | 4 | 51 | **yes** (1 case) |
| `bd55e423` | 3 | 50 | **yes** (1 case) |
| `534e3724` | 1 | 2 | no |
| `02d11a1e` | 1 | 2 | no |

All 3 known `technique_documented_precedence` cases in the entire training population are
covered by exactly these 3 incidents (`3abf44d8`, `3ffce392`, `bd55e423`) — no training
incident contains more than one. **Selected 4 additional incidents:** `900a3c88`,
`3abf44d8`, `3ffce392`, `bd55e423` — the three that carry a TDP case, plus `900a3c88` as
an independent burst-only test not confounded with the TDP cases. This is not a random or
volume-based addition — each was chosen specifically because it structurally contains one
of the two previously-untested cases.

None of the 7 sample incidents (3 original + 4 new) are among the 5 locked held-out
pass_ids — reconfirmed both before and after building the universe.

## 2. Rerun validation

**Expanded sample: 7 incidents, 4,496 events** (universe union; 0 nodes appear in more
than one incident window, confirmed).

### Per-`ordering_source` pair table — the number that matters

| ordering_source | prior (3-incident) sample | expanded (7-incident) sample |
|---|---|---|
| timestamp | 70 | 129 |
| burst_unordered | **0** | **3,335** |
| delivery_order_tiebreak | 4 | 18 |
| technique_documented_precedence | **0** | **0** (see below — structural, not a selection miss) |

`burst_unordered` went from completely untested to 3,335 real, cross-group pairs — all
1.000 concordant. This is now a genuinely substantial, non-trivial validation of that
mechanism (each pair reflects two independently-placed bursts within an incident, ordered
relative to each other via real delivery-order sorting — not guaranteed correct by
construction the way plain chronological placement is).

**`technique_documented_precedence` is still 0 pairs, despite including all 3 known
cases — investigated, and this is a structural dataset fact, not a selection failure:**
checked directly which incident each of the 3 TDP nodes belongs to — `1bb15967→3ffce392`,
`6b58c150→3abf44d8`, `ac338548→bd55e423` — **one TDP node per incident, in three different
incidents.** Since `ordering_agreement_metrics.py` scores pairs *within* a single incident
only (position numbering and the ground-truth-orderable-pair concept are both
incident-scoped — comparing position 3 in one incident against position 5 in an unrelated
incident is meaningless, there's no shared timeline), a source bucket needs **two**
same-source nodes in the *same* incident to produce a pair. No training incident has that
for `technique_documented_precedence`, and — since this was true even after deliberately
selecting for every known instance — no amount of additional training-incident sampling
can fix this. **This mechanism cannot be validated via pairwise agreement in this
population; it is reported here as a permanent methodology limitation, not something to
keep retrying.** (Whether a held-out incident happens to contain 2+ such cases is unknown
and not investigated — held-out incidents are out of scope for this step.)

### Updated precision/recall/F1 and TP/FP/FN

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Raw | 272 | 0 | 422 | 1.000 | 0.392 | 0.563 |
| Identity-filtered | 272 | 0 | 318 | 1.000 | 0.461 | 0.631 |

694 ground-truth-positive events in the expanded universe (590 after identity filtering);
615 of 4,496 universe events were ever HGNN-flagged. TP resolution_path breakdown: 247
deterministic + 25 RAG-fallback = 272 (checked directly, not inferred) — RAG-derived TPs
nearly doubled (13→25) with the sample expansion, still zero FPs among them.

Per-incident raw counts:

| incident | TP | FP | FN(not_pred) | FN(unresolved) |
|---|---|---|---|---|
| `02d11a1e` | 12 | 0 | 16 | 11 |
| `37d40043` | 7 | 0 | 1 | 13 |
| `883597a6` | 11 | 0 | 23 | 11 |
| `900a3c88` | 62 | 0 | 14 | 73 |
| `3abf44d8` | 63 | 0 | 14 | 71 |
| `3ffce392` | 57 | 0 | 18 | 71 |
| `bd55e423` | 60 | 0 | 11 | 75 |

## 3. Discrepancy check vs. the prior (3-incident) run

| metric | prior | expanded | swing | explanation |
|---|---|---|---|---|
| precision (raw) | 1.000 (30 TP / 0 FP) | 1.000 (272 TP / 0 FP) | none | zero FPs held across a 9× larger sample — meaningfully strengthens confidence this isn't a small-sample fluke, though it still doesn't prove a zero-FP rate for the full/held-out population |
| recall (raw) | 0.286 | 0.392 | +0.106 | the 4 newly-added "full-tier" incidents have a somewhat higher resolved-fraction among their (much larger) ground-truth-positive populations than the original 3 smaller incidents — a real, explicable shift from incident composition, not an anomaly |
| recall (identity-filtered) | 0.448 | 0.461 | +0.013 | roughly stable — small movement, consistent with more data rather than a changed pattern |
| F1 (raw) | 0.444 | 0.563 | +0.119 | tracks the recall increase directly (precision unchanged at 1.000) |
| ordering agreement, overall | 1.000 | 1.000 | none | held, but now backed by 5,588 pairs (up from 138), including 3,335 real burst_unordered pairs (up from 0) — the number didn't change, but what it's backed by changed substantially |

No swing here is unexplained or alarming — each one has a specific, checked cause, not
just a new number reported next to an old one.

## Explicit verdict (Part 2)

**Step 1 is now validated enough to close, with one specific, permanent, clearly-documented
exception.**

- **Node identification metric:** trustworthy. 272 TP / 0 FP across a diverse 7-incident,
  4,496-event sample, spanning both deterministic (247) and RAG-fallback (25) resolution
  paths, with zero false positives holding at 9× the prior sample size. Code independently
  re-verified as bug-free in Part 1. This is now a substantively stronger result than the
  original thin 30-TP sample, not just a bigger number.
- **Ordering agreement — `timestamp`, `burst_unordered`, `delivery_order_tiebreak`:**
  trustworthy. `burst_unordered` in particular went from a complete blind spot (0 pairs) to
  a robust 3,335-pair validation, all concordant. `delivery_order_tiebreak` improved from 4
  to 18 pairs — better, still comparatively thin, but no longer effectively untested.
- **Ordering agreement — `technique_documented_precedence`:** **cannot be validated via
  this pairwise-agreement method in the training population, full stop.** Not a sample-size
  problem — every known instance (all 3) is the only one in its incident, so no pairing is
  structurally possible no matter which or how many training incidents are included. This
  needs a different validation approach entirely (e.g. direct manual/qualitative
  confirmation of the 3 known cases, which Phase 6 Step 4 already did — "4 incidents had
  both ListObjectVersions and DeleteObject among resolved nodes... ALL correct" — rather
  than a pairwise statistic) and should be carried into the Phase 8 methodology write-up as
  a named, permanent limitation of the pairwise-agreement metric for this one mechanism,
  not as an open validation task to keep re-attempting with more samples.

**Recommendation: proceed to baseline implementation**, carrying forward the
`technique_documented_precedence` limitation as documented methodology scope (to be stated
plainly wherever ordering results are eventually reported), rather than continuing to
block on it.
