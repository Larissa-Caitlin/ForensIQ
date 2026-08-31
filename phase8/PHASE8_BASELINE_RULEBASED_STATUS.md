# Phase 8, Step 2a — Rule-Based-Without-HGNN Baseline (Ablation) Status

**Scope:** implement and validate the HGNN ablation baseline on the Step 1 Part 2
7-incident training sample. Alharthi/Adediran baselines not implemented. Held-out
incidents not touched.

## 1. Heuristic classifier — exact logic, reuse vs. new

`heuristic_node_classifier.py` replaces ONLY the HGNN node-classification stage.
Every other stage — RL triage (`policy_checkpoint_v2.pt`), MITRE mapping
(`mitre_lookup_table.py` + `fallback_trigger.py` + `rag_fallback.py`), and ordering
assignment (`assign_ordering_positions.py`'s tie-breaking logic) — is reused
**exactly as built, unmodified**, so the comparison isolates the HGNN's specific
contribution.

**Rule:** a node is flagged (analogous to HGNN `P>0.5`) if EITHER:
- **(a)** its `(eventSource, eventName)` key exists in `mitre_lookup_table.LOOKUP_TABLE`
  (matches one of the Stratus-documented event patterns for the 5 locked techniques), OR
- **(b)** its `eventName` is in `fallback_trigger.AMBIGUOUS_EVENT_FAMILIES` (Phase 5's
  own already-documented finding that these names carry high positive rate by name
  alone).

**Confidence:** fixed at 1.0 for any flagged node (a rule match is binary, not a
continuous score).

### Reuse vs. new — explicitly flagged

Both conditions reuse existing, already-vetted project logic — no heuristic was
invented from scratch. **But condition (a) crosses a stage boundary that needs to be
disclosed, not left implicit:** `LOOKUP_TABLE` is structurally part of the *downstream*
MITRE-mapping stage, not a generic, technique-agnostic "does this look attack-relevant"
signal the way the HGNN's learned graph-structural representation is. A node flagged via
condition (a) is, **by construction, guaranteed to already have a table entry** — so it
will essentially always resolve deterministically downstream, never via `no_table_entry`.
This is a real methodological leak: this baseline's apparent behavior on
already-table-covered event types is not what a first-principles rule-based classifier
(e.g. off-hours access, burst-rate anomalies, new-IP signals) would produce, and that
distinction matters for how this ablation should be read in the paper — it's better
understood as "MITRE mapping without the HGNN's discrimination step" than as "a fully
independent classification method."

**Second disclosed consequence:** with `node_classification_confidence` fixed at 1.0,
every flagged node trivially clears `NODE_CONFIDENCE_FALLBACK_THRESHOLD` (0.70) — this
baseline can **structurally never** produce a `fallback_reason=="low_node_confidence"`
case, unlike the real HGNN (284 such cases in the full population), because its
confidence is a real continuous probability that sometimes falls in the 0.5–0.70 band
and this baseline's isn't.

**RAG spend discipline:** RAG-eligible nodes were resolved via the existing
`rag_cache.json` (content-addressed, same cache the real pipeline uses) — a hit costs
$0 and was used; a **miss was NOT called** (no new spend authorized for this task) and
is marked `unresolved` with the reason preserved, count reported below rather than
silently absorbed.

## 2. Training-sample results (identical 7-incident universe as Step 1 Part 2)

Universe: 4,496 events across `37d40043, 02d11a1e, 883597a6, 900a3c88, 3abf44d8,
3ffce392, bd55e423`. Held-out boundary reconfirmed (0 overlap) before and after.

**Classification funnel:** 804/4,496 flagged (17.9%) — 745 via lookup-table match, 59
via ambiguous-family match. Pre-RAG: 725 deterministic + 79 RAG-eligible
(`known_ambiguous_family` only — no `no_table_entry`/`ambiguous_predicates` cases at
all, confirming the expected consequence of condition (a) above). Of 79 RAG-eligible: 54
cache hits (used, $0), 25 cache misses (NOT called, marked unresolved). **Actual new RAG
spend this run: $0.00.** Final: 725 deterministic + 12 rag_fallback + 67 unresolved.

**Ordering:** 737 nodes entered ordering (725 + 12). Distribution: `burst_unordered`=431,
`timestamp`=285, `delivery_order_tiebreak`=18, `technique_documented_precedence`=3 (all 3
known TDP cases captured — expected, since `ListObjectVersions`/`DeleteObject` are both
`LOOKUP_TABLE` keys for T1485).

### Node identification metrics

| | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Raw | 280 | 457 | 396 | 0.380 | 0.414 | 0.396 |
| Identity-filtered | 280 | 457 | 296 | 0.380 | 0.486 | 0.427 |

FP breakdown: 439 on-negative (flagged background events with no genuine technique) +
18 wrong-technique. TP resolution_path: 268 deterministic + 12 rag_fallback = 280.

Per-incident:

| incident | TP | FP | FN(not_pred) | FN(unresolved) |
|---|---|---|---|---|
| `02d11a1e` | 10 | 27 | 18 | 9 |
| `37d40043` | 7 | 10 | 8 | 5 |
| `883597a6` | 10 | 41 | 21 | 9 |
| `900a3c88` | 64 | 83 | 76 | 9 |
| `3abf44d8` | 63 | 99 | 72 | 9 |
| `3ffce392` | 62 | 85 | 71 | 10 |
| `bd55e423` | 64 | 112 | 70 | 9 |

### Ordering agreement metrics

| ordering_source | pairs | agreement | kendall_tau_b |
|---|---|---|---|
| timestamp | 6,404 | 1.000 | 1.000 |
| burst_unordered | 18,570 | 1.000 | 1.000 |
| delivery_order_tiebreak | 14 | 1.000 | 1.000 |
| technique_documented_precedence | 0 | — | — |

`technique_documented_precedence` is still unscoreable for the same structural reason
documented in Step 1 Part 2 (each of the 3 known cases is the only one in its incident —
unrelated to which classifier produced the resolved population).

## 3. Direct ablation comparison (identical 7-incident, 4,496-event sample)

| metric | HGNN pipeline (Step 1 Part 2) | Rule-based baseline (this doc) |
|---|---|---|
| Flagged nodes | 615 | 804 |
| Resolved (technique assigned) | 272 | 737 |
| TP | 272 | 280 |
| FP | 0 | 457 |
| FN | 422 | 396 |
| Precision (raw) | 1.000 | 0.380 |
| Recall (raw) | 0.392 | 0.414 |
| F1 (raw) | 0.563 | 0.396 |
| Precision (identity-filtered) | 1.000 | 0.380 |
| Recall (identity-filtered) | 0.461 | 0.486 |
| F1 (identity-filtered) | 0.631 | 0.427 |
| Ordering: timestamp pairs | 129 | 6,404 |
| Ordering: burst_unordered pairs | 3,335 | 18,570 |
| Ordering: delivery_order_tiebreak pairs | 18 | 14 |
| Ordering: technique_documented_precedence pairs | 0 | 0 |
| Ordering agreement (all tested sources) | 1.000 | 1.000 |

**Numbers reported plainly, no editorializing on which is "better."**

**Flag for investigation, per instruction not to explain away a surprising result:**
recall is *slightly higher* for the rule-based baseline (0.414 vs. 0.392 raw) despite
the HGNN having zero false positives and the baseline having 457. This is worth
surfacing explicitly rather than smoothing over: the heuristic's looser, pattern-only
matching catches marginally more true positives at the cost of a large number of false
positives, while the HGNN appears considerably more conservative — trading a small
amount of recall for a precision advantage that goes from 0.380 to a perfect 1.000. This
is *plausible* given how each classifier reaches its decision (the HGNN has graph-context
signal to withhold a flag on borderline-but-benign matches; the heuristic has no such
signal and either matches a name/pattern or doesn't), but plausibility is not the same
as confirmation — this specific relationship (comparable recall, wildly different
precision) should be checked again once the held-out run and the Alharthi/Adediran
baselines are in place, not treated as settled from one training sample.

**Ordering agreement is identical (1.000) between the two pipelines wherever both
produce a scoreable pair.** This is expected and explicable, not surprising: ordering
agreement measures the *tie-breaking algorithm's* correctness given whatever set of
nodes ends up resolved — the algorithm itself (`assign_ordering_positions.py`) is
byte-for-byte identical between the two pipelines, so it will place any resolved node
in its chronologically/delivery-order-correct position regardless of whether that node's
technique assignment is itself correct. **The ordering axis cannot show an HGNN
advantage in this comparison by construction** — the node-identification axis (precision
in particular) is where this ablation's real signal lives, and it shows a large, clearly
attributable difference.

## Confirmation: no threshold/gate logic

No pass/fail comparisons, no threshold checks, anywhere in `heuristic_node_classifier.py`,
`run_baseline_rulebased.py`, or `evaluate_baseline_rulebased.py`. All values above are
measured and reported plainly.

---

# Step 2a Follow-Up: FP/FN Concentration Investigation

**Verdict up front: the raw 0.380 precision / 0.414 recall figures are NOT a general
ablation result — they are dominated by one specific, already-known interaction
involving a single technique (T1485) and a single event pattern. Reported here in
full, not smoothed over.**

## 1+2. FP breakdown and concentration

**By incident** — roughly proportional to incident size, NOT concentrated in one
incident (worst incident, `bd55e423`, holds only 24.5% of total FPs, close to its
18.9% share of universe events):

| incident | n_FP | % of total FP | incident size | FP / incident size |
|---|---|---|---|---|
| `bd55e423` | 112 | 24.5% | 848 | 0.132 |
| `3abf44d8` | 99 | 21.7% | 829 | 0.119 |
| `3ffce392` | 85 | 18.6% | 809 | 0.105 |
| `900a3c88` | 83 | 18.2% | 808 | 0.103 |
| `883597a6` | 41 | 9.0% | 547 | 0.075 |
| `02d11a1e` | 27 | 5.9% | 506 | 0.053 |
| `37d40043` | 10 | 2.2% | 149 | 0.067 |

**By predicted technique and triggering pattern — this is where the real concentration
is, and it's extreme:**

| predicted technique | count | % of total FP |
|---|---|---|
| T1485 | 456 | 99.8% |
| T1580 | 1 | 0.2% |

| triggering (eventSource, eventName) | count | % of total FP |
|---|---|---|
| `(s3.amazonaws.com, PutObject)` | 456 | 99.8% |
| `(s3.amazonaws.com, ListBuckets)` | 1 | 0.2% |

**Worst single pattern's share of total FPs: 99.8%.** Every incident's top FP-triggering
pattern is the same: `PutObject`. This is unambiguously **skewed, not broad noisiness**.

## 3. Root cause of the dominant pattern — known, not new

`PutObject` is **not** in `AMBIGUOUS_EVENT_FAMILIES` — the FP is entirely from condition
(a), `mitre_lookup_table.LOOKUP_TABLE`. Checking that table directly: the `("s3.amazonaws.com",
"PutObject")` entry for T1485 is **unconditional by design** — its own code comment
(quoted from `mitre_lookup_table.py`) says: *"PutObject alone is extremely common benign
S3 activity — this entry only applies in the ransom-note context... this entry is
deliberately left broad and relies on the RAG fallback / low-confidence routing to catch
ordinary PutObject traffic that the HGNN did NOT flag as attack-relevant in the first
place."*

**That is exactly the mechanism this baseline breaks.** By construction, this baseline
has no HGNN pre-filter — every `PutObject` event in the sample gets flagged with fixed
confidence 1.0 and resolves deterministically to T1485, regardless of context. Example
flagged events (all real, all false positives):

```
node=fe2aa7c8-...  identity=IAMUser        userAgent=Terraform/1.3.10 ...
node=162ced2d-...  identity=AWSService     userAgent=cloudtrail.amazonaws.com
node=82e47699-...  identity=IAMUser        userAgent=Terraform/1.3.10 ...
node=5b27b9ad-...  identity=AWSService     userAgent=cloudtrail.amazonaws.com
node=ef00c08e-...  identity=IAMUser        userAgent=Terraform/1.3.10 ...
```

These are routine infrastructure writes (Terraform-managed IAMUser activity,
CloudTrail's own self-logging) — not attacker action. **This is not a genuinely new
failure mode.** It is the first empirical confirmation of a risk the table's own author
already flagged in writing as a known, accepted design trade-off contingent on the HGNN
filter being present. This baseline is the first experiment that actually removes that
filter, and the predicted failure occurred exactly as anticipated.

**6 of the 280 TPs are genuine `PutObject`→T1485 matches** (real ransom-note-context
uploads) — so this pattern isn't valueless, it's just wildly imprecise without the
missing context (6 correct vs. 456 wrong, out of 462 total firings of this one rule).

**Precision excluding only the `PutObject`→T1485 pattern:** TP=280, FP=1 →
**precision = 0.9964** — nearly identical to the HGNN pipeline's 1.000. This confirms the
457-FP result is almost entirely one interaction, not general classifier noise.

## 4. FN=396 breakdown

**Correction made during this investigation:** the first breakdown attempt
miscategorized all 396 FN as "flagged but unresolved" — a bug in how the investigation
script checked "was this node ever flagged" (it read from the full per-node output dump,
which includes placeholder "never flagged" sentinel records, so the `is this None` check
never triggered). Corrected by checking the `hgnn_checkpoint_variant` field directly
against the sentinel marker instead of trusting record presence:

| | count | % of total FN |
|---|---|---|
| never flagged at all | 336 | 84.8% |
| flagged, unresolved (RAG cache-miss or below-floor/no_match) | 60 | 15.2% |

**By true technique** — also skewed, and the skew has a known cause:

| technique | FN count | % of total FN |
|---|---|---|
| T1485 | 211 | 53.3% |
| T1580 | 87 | 22.0% |
| T1552.005 | 71 | 17.9% |
| T1136.003 | 20 | 5.1% |
| T1078.004 | 7 | 1.8% |

**All 211 T1485 FN cases are "never flagged"**, and their event types are `GetObject`
(203), `ListObjects` (4), `DescribeAccountAttributes` (4) — none of which are
`LOOKUP_TABLE` keys or `AMBIGUOUS_EVENT_FAMILIES` names, so the heuristic correctly never
touches them. **This is the same already-documented technique-window-breadth ground-truth
artifact from Phase 6** (most "T1485-labeled" events are incidental `GetObject` reads
inside the technique's time window, not genuine destructive calls) — not a new
classifier weakness, and not really a "miss" in any meaningful sense, since these events
were never genuinely part of the T1485 attack pattern to begin with.

**Recomputed metrics excluding T1485 entirely** (both its TP and FN, since its ground
truth is independently known to be compromised in this dataset):

| | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| Excluding T1485 | 66 | 19 | 185 | 0.777 | 0.263 |

## Reading the headline numbers

**The raw 0.380 precision / 0.414 recall figures should NOT be cited as a general
ablation result.** Three different lenses on the same data tell three different, all
useful, stories:

1. **Raw (as first reported):** precision 0.380, recall 0.414 — dominated by the
   PutObject/T1485 interaction described above.
2. **Excluding only the PutObject→T1485 pattern:** precision 0.996 — shows the rest of
   the heuristic's assertions are nearly as clean as the HGNN's.
3. **Excluding T1485 entirely (cleanest ground truth):** precision 0.777, recall 0.263 —
   likely the fairest single-number characterization of general rule-based-vs-HGNN
   performance on the 4 techniques whose labels aren't independently known to be
   compromised. This shows a real, meaningful HGNN advantage on both axes (vs. the
   HGNN's un-excluded 1.000/0.392 on the same sample) — smaller than the raw comparison
   suggested, but genuine.

**For the paper:** report all three, not just the headline pair — the raw number alone
would overstate how bad the heuristic is (by conflating it with a known table-design
trade-off) and understate it if T1485 were silently dropped without explanation. The
PutObject/T1485 finding itself is worth its own sentence in the ablation discussion: it's
a concrete, first-time empirical demonstration of why the HGNN pre-filter is
architecturally necessary, not just generally beneficial.

---

# Step 2a Follow-Up Part 2: T1485 FN Attribution — Direct Evidence, Not Pattern-Name Matching

**Verdict up front: fully explained, with one precise correction to how completely the
prior writeup's event-type enumeration matched what's actually in the data — 207/211
(98.1%) are exactly the previously-named pattern; the remaining 4/211 (1.9%) are a
structurally identical but previously-unnamed instance of the same mechanism, not a
different root cause.**

## 1. Full enumeration of all 211 T1485 FN events

All 211 were pulled (under the ~50 "full enumeration" guidance would have meant
sampling, but since there are only 3 distinct event types among the 211, every type was
enumerated in full rather than sampling within types):

| eventName | count | eventSource | readOnly | userIdentity | incident distribution |
|---|---|---|---|---|---|
| `GetObject` | 203 | s3.amazonaws.com | True (203/203) | IAMUser (203/203) | ~51 per incident, evenly spread across all 4 large incidents |
| `ListObjects` | 4 | s3.amazonaws.com | True (4/4) | IAMUser (4/4) | 1 per incident (all 4) |
| `DescribeAccountAttributes` | 4 | **ec2.amazonaws.com** | True (4/4) | IAMUser (4/4) | 1 per incident (all 4) |

## 2. Do these match the documented Phase 6 pattern?

**`GetObject` (203) — yes, exactly, verified at the event level, not just by name.**
Every single one targets `requestParameters.bucketName` = `stratus-red-team-ransomware-
bucket-*` — the *same bucket the genuine T1485 attack targets* — with `readOnly=True`
and `userIdentity.type=IAMUser` (the regular admin identity, not the attacker's assumed
role). This is precisely the documented signature: read-only verification/incidental
traffic against the target bucket, swept into the technique's time window, structurally
incapable of being the actual destructive call sequence (`DeleteObject`/`PutObject`-
ransom-note/`ListObjectVersions`).

**`ListObjects` (4) — yes, exactly, same evidence, and literally the same node
previously discussed.** One of the 4 (`c4eab1ad`) is the identical node already quoted
earlier in this project's Phase 6 work (*"Event is s3:ListObjects (v2), not the
s3:ListObjectVersions call specified in T1485"*). Same bucket-targeting pattern, same
`readOnly=True`/`IAMUser` signature as the `GetObject` cases.

**`DescribeAccountAttributes` (4) — structurally consistent with the same mechanism, but
NOT a previously-named event type in the Phase 6 writeup, which only ever named
`GetObject`/`ListObjects`.** This call is on `ec2.amazonaws.com`, not S3 at all —
`requestParameters={"accountAttributeNameSet": {}, "filterSet": {}}`, a generic
account-limits query, no error, `readOnly=True`, `userIdentity.type=IAMUser`. It shares
every structural marker of the documented mechanism (read-only, non-destructive, wrong
identity for genuine attack traffic, one per incident — clearly incidental/periodic
infrastructure activity, not attacker action) but it targets a completely different
service and API than anything previously enumerated for T1485.

## 3. Is `DescribeAccountAttributes` a genuinely new failure mode?

**No — not a different root cause, but it is new information the prior writeup didn't
have.** The underlying mechanism (window-breadth over-attribution: any incidental,
temporally-coincident, non-technique traffic gets swept into a technique's ground-truth
label by the campaign-manifest.jsonl window join) is a property of the *labeling
methodology*, not of any specific event type — so finding a *new* incidental event type
caught by it is exactly what that mechanism predicts will keep happening as more data is
examined, not a contradiction of it. It's the same category of finding as the
already-documented "11 non-technique-relevant nodes" list from `mitre_lookup_table.py`
(`ListBuckets`, `GetAccountSummary`, `ListRoles`, `GetAccountAuthorizationDetails`,
`ListUsers`) — `DescribeAccountAttributes` simply wasn't on that list before. This
investigation extends the enumeration; it doesn't identify a new explanation.

## 4. Explained fraction — stated precisely, not rounded up

| | count | % of 211 T1485 FN | status |
|---|---|---|---|
| `GetObject` | 203 | 96.2% | exactly matches prior documented pattern (verified at event level) |
| `ListObjects` | 4 | 1.9% | exactly matches prior documented pattern (same node previously discussed) |
| `DescribeAccountAttributes` | 4 | 1.9% | same underlying mechanism, confirmed structurally, but a previously-unnamed event type |

**All 211/211 (100%) show the identical structural signature** of the known artifact
(`readOnly=True`, `userIdentity.type=IAMUser`, non-destructive semantics, one clean
mechanism candidate per node) — verified directly against raw event data, not inferred
from the event name alone. **207/211 (98.1%) match the exact event types already named
in the Phase 6 writeup; 4/211 (1.9%) extend that enumeration to a new but mechanically
identical event type.** There is no unexplained residual — the 1.9% "new" cases are
explained by the same mechanism, just not by the same prior sentence.

## Status

Step 2a is now closed: node/ordering metrics implemented and validated, the FP
concentration finding (PutObject/T1485) traced to a known, disclosed table-design
trade-off, and the FN concentration finding (T1485 window-breadth) now confirmed with
direct event-level evidence rather than pattern-name matching, with one small,
precisely-characterized extension to the prior enumeration. Not proceeding to the
Alharthi or Adediran baselines until this is reviewed.
