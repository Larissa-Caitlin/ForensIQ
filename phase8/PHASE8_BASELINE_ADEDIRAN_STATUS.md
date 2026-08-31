# Phase 8, Step 2c — Adediran et al. 2026 Baseline Reimplementation Status

**Scope:** implement and validate the Adediran et al. 2026 (CMC) two-stage RAG baseline
as a **comparator, not core lineage** — lighter validation treatment than Alharthi/
rule-based per instruction (basic sanity check only, not multi-seed/concentration
analysis). Held-out incidents not touched.

## What her paper specifies

Two-stage pipeline: stage 1 uses an LLM to generate a natural-language search query
from a raw CloudTrail JSON event; stage 2 retrieves top-k relevant chunks from a
knowledge base (MITRE ATT&CK + AWS Threat Technique Catalogue + threat blogs) and uses
RAG-grounded prompting to classify the event to a specific MITRE technique. Unlike
Alharthi, she reports real accuracy/precision/recall/F1 via scikit-learn against expert
ground truth (78%/85%/78%/79%, Gemini 2.5 Pro). Her method classifies single,
independent CloudTrail events — no session context, no graph structure, no temporal
correlation (explicitly named as future work in her paper: "Graph-Based Attack Chain
Reconstruction," "Temporal Event Sequences").

## Three substitutions, as implemented

**1. Model — Claude, not Gemini 2.5 Pro.** Same `$CLAUDE_CODE_EXECPATH` CLI mechanism
this project's own Phase 6 RAG fallback layer already uses (haiku model, structured
JSON output, per-call budget circuit breaker). **Her reported 78/85/78/79% figures are
Gemini-specific and are not a target this reimplementation claims to reproduce.**

**2. Knowledge base — MITRE ATT&CK + Stratus Red Team docs, blogs excluded.** Reused
`rag_fallback.TECHNIQUE_CORPUS` directly (per locked decision #3 — no new corpus
authored from scratch), which draws from MITRE ATT&CK technique pages and Stratus Red
Team's detonation documentation. Two things stated explicitly, not left implicit:
- Stratus's docs stand in for her "AWS Threat Technique Catalogue" component —
  functionally similar (documented, source-cited technique mechanics), not a literal
  1:1 source substitution.
- The web-crawled "recent blogs" component is **excluded entirely** — a
  reproducibility-driven scope reduction (a live crawl would make the knowledge base
  non-reproducible run-to-run; building a static blog-snapshot corpus was out of scope
  for this validation step).

Each of the 5 technique entries is treated as one retrieval chunk (already short,
single-topic, non-overlapping — no sub-chunking needed at this scale).

**3. Technique scope — closed-world, 5 techniques + no_match.** Matches every other
baseline in this project (not her broader MITRE Enterprise Cloud matrix).

## Pipeline implementation

**Stage 1 (query generation):** Claude is given the raw event's fields
(`EVENT_FIELDS_FOR_PROMPT`, reused from `rag_fallback.py`) and asked to produce a
one-sentence natural-language search query describing the activity — explicitly
instructed not to assume malice.

**Retrieval (between stages):** simple lexical keyword-overlap scoring
(`adediran_knowledge_base.retrieve_top_k`) between the stage-1 query and each of the 5
corpus chunks, top-3 selected. No embedding infrastructure was available or specified as
required; with only 5 chunks total, keyword overlap is a legitimate, cheap, reproducible
method that genuinely uses stage 1's output to narrow stage 2's context — stated
explicitly as a reasonable-faith choice, not a claim of matching whatever retrieval
method her paper used internally (unspecified).

**Stage 2 (RAG-grounded classification):** Claude is given the query, the raw event
again, and **only the top-3 retrieved chunks** (not all 5) plus a no_match option, and
asked to classify — same closed-world-plus-abstention structure as this project's own
RAG fallback layer, but genuinely gated by retrieval rather than always seeing the full
corpus.

## Evaluation-unit caveat — raw events, not graph nodes, stated explicitly

**Full raw-event population for the 7-incident sample: 4,496 events.** This is the SAME
number as the graph-node universe used elsewhere (`nodes_api_action.jsonl` is already a
1:1 event↔node mapping, confirmed during the earlier "1,176" investigation) — but it
**differs from the FLAGGED-subset counts** actually evaluated for the HGNN (615) and
rule-based (804) baselines, since Adediran's method has no pre-filtering stage at all —
every raw event is independently classified, with the same full-universe scope Alharthi's
binary detector also uses. **`node_identification_metrics.py`'s technique-matched
precision/recall/F1 is the one axis genuinely comparable in kind across all baselines**,
but the evaluation *population* differs by design (full universe here and for Alharthi,
flagged-only for the HGNN/rule-based baselines) — this is not an apples-to-apples count
comparison even where the metric formula is identical.

## API spend — governance followed as specified

A 20-event stratified cost-estimation batch (10 ground-truth-positive, 10 background)
ran first, per instruction, before committing to the full population:

| | value |
|---|---|
| Test batch size | 20 events (40 real calls, 2 stages each, before any retries) |
| Test batch actual cost | **$1.1603** |
| Cost per event | $0.0580 |
| **Projected full-population cost (4,496 events)** | **$260.83** |
| $5.00 ceiling | **exceeded by ~52x** |

**Stopped here, as instructed — the full 4,496-event population was NOT run.** Reported
results below are from the 20-event test batch only.

## Training-sample results (20-event test batch)

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Raw | 5 | 1 | 5 | 0.833 | 0.500 | 0.625 |
| Identity-filtered | 5 | 1 | 5 | 0.833 | 0.500 | 0.625 |

10 ground-truth-positive events in the batch (of 20). Identity-filtered results are
identical to raw at this sample size — not enough T1580/T1552.005 cases in a 20-event
batch to meaningfully exercise the identity filter differently; not a claim that
filtering had no effect, just that n is too small here to show one either way.

## Basic sanity check (per instruction: not the extended forensic treatment)

Classification distribution: `{T1552.005: 2, T1580: 4, no_match: 14}`. **Not
degenerate**: no_match is the plurality (70%) but not universal, and both represented
techniques appear more than once — not collapsed to "everything no_match" or "everything
one technique." Confidence values span a reasonable range (0.78–0.98) rather than
clustering at one extreme. No further forensic pass conducted, per the task's own
explicit scope for this baseline as a comparator rather than core lineage.

## Confirmation: no threshold/gate logic

No pass/fail comparisons anywhere in `adediran_knowledge_base.py` or
`run_baseline_adediran.py` beyond the explicit, disclosed $5 cost-ceiling stop (a spend
governance check, not a result threshold). All classification/metric values reported are
measured.

---

# Step 2c Follow-Up: Larger, Cost-Reduced Batch (100 events, $8 pre-approved)

## 1. Prompt caching — checked, implemented, real savings confirmed

Checked directly rather than assumed: since stage-2's retrieved top-3 combination
varies per event, the original structure (corpus text inside the per-event *user*
prompt) could never benefit from Anthropic's server-side prompt cache, which caches
shared *prefixes* — and the corpus was never a shared prefix across different events'
user prompts. **Restructured** so the retrieved technique_block lives in the *system*
prompt instead, keyed only by *which* top-3 combination was retrieved (not by event).
With only 5 techniques and top_k=3, there are just C(5,3)=10 possible combinations — so
any two events that retrieve the same combination now share a byte-identical system
prompt and can hit the cache, even though they're different events. Only the genuinely
per-event content (query + raw event JSON) stays in the user prompt, which is never
cacheable.

**Verified empirically before committing to the larger run** (small 8-event test):
cold calls (first occurrence of a combination) showed ~19,400–19,700 cache-creation
tokens / 0 cache-read; warm calls (repeat combination) showed ~3,500–5,300 creation /
14,000–15,700 read — the identical pattern already validated for this project's own RAG
fallback layer in Phase 6, now confirmed to reproduce under this baseline's different
prompt structure too, not assumed to carry over automatically.

**Resulting cost per event**: pilot (uncached structure) $0.0580/event → 100-event batch
(cached, computed over all 100 successfully-completed events) **$0.0492/event** — about
15% cheaper, consistent with the small-test estimate. 57 of the first 64 stage-2 calls in
the 100-event run showed nonzero cache_read (warm).

## 2. 100-event sample composition

Stratified from the same 7-incident training universe, matching her paper's ~61:39
malicious:benign ratio (not her exact per-technique distribution, which doesn't map onto
this project's 5 techniques) — **excluding** the 20 events already used in the pilot
batch, so this adds genuinely new evidence rather than re-scoring already-seen events.

| | target | actual |
|---|---|---|
| Malicious (ground-truth-positive) | 61 | 61 |
| Benign (background) | 39 | 39 |
| Total | 100 | 100 |

## 3. A real failure wall hit mid-run — investigated and resolved, not smoothed over

The initial 100-event run hit **the identical failure signature already diagnosed in
Phase 6's full RAG batch**: `claude CLI exited 1: stderr=''`. Checked precisely rather
than eyeballed from the sampled print lines: **0 failures for the first 64 events, then
a hard wall — 36/36 consecutive failures from position 65 through 100, zero recoveries**
within that run. Of the 36 failed nodes, 21 were ground-truth-positive (a meaningful
fraction of the sample's 61 positives never got a genuine classification attempt).

Followed the same protocol as the Phase 6 precedent: tested 2 of the failed nodes
directly — both succeeded — confirming the condition had cleared. **Retried all 36
failed nodes** (within the pre-approved budget, see below): **all 36 succeeded, 0 still
failed.** The numbers reported below are from the complete, post-retry 100-event batch —
not the initial run with 36% missing data.

## Actual total spend

| | cost |
|---|---|
| 100-event initial run (64 successes + 36 free failures) | $2.8030 |
| 2-node recovery test | $0.1346 |
| 36-node retry (all succeeded) | $1.9781 |
| **Total (this follow-up)** | **$4.9157** of $8.00 ceiling |
| Pilot batch (prior step, separate $5 ceiling) | $1.1603 |
| **Grand total, both Adediran validation stages** | **$6.0760** |

## 4. Results — complete 100-event batch, post-retry

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Raw | 25 | 3 | 36 | 0.893 | 0.410 | 0.562 |
| Identity-filtered | 25 | 3 | 25 | 0.893 | 0.500 | 0.641 |

61 ground-truth-positive events in the batch (50 after identity filtering).

## 5. Comparison against the pilot batch — reported plainly, not editorialized

| | n (positive) | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| Pilot (20-event) | 10 | 5 | 1 | 5 | 0.833 | 0.500 |
| 100-event batch | 61 | 25 | 3 | 36 | 0.893 | 0.410 |

Precision is close between the two (0.833 → 0.893). Recall moved down at the larger
sample size (0.500 → 0.410, raw; 0.500 → 0.500 exactly on the identity-filtered view).
The pilot's n=10 positives was explicitly flagged as too thin to trust as a stable
number — this is now the case where "trust the larger sample" and "the larger sample
moved" are both true at once, not something to explain away in either direction.

## 6. Sanity check

Classification distribution: `{no_match: 72, T1485: 19, T1580: 3, T1552.005: 4,
T1136.003: 2}`. **Not degenerate**: no_match is again the plurality (72%, roughly
consistent with the pilot's 70%) but not universal, and 4 of the 5 known techniques are
represented (T1078.004 does not appear in this 100-event sample — worth noting, not
alarming, given how few T1078.004 ground-truth events exist in the training population
generally, per earlier phases' findings). No extended forensic pass conducted, per this
baseline's comparator scope.

## Status

Step 2c follow-up complete: caching implemented and its saving confirmed empirically,
100-event stratified batch run to completion (including recovering from a real mid-run
failure wall via the same protocol already established in Phase 6, not a new ad hoc
fix), spend $6.076 total across both Adediran validation stages, within governance
throughout. Not proceeding to the held-out run until this is reviewed.
