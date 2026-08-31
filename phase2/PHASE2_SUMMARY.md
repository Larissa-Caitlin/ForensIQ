# Phase 2 Summary — Schema Normalization

Status: **closed in current state**. Deliverable is `D:\forensiq\phase2\normalized\`,
produced by `normalize.py` against the real 24-incident formal dataset
(`ct-logs-final`, both regions, manifest-driven ground truth). `InferredEpisode`
pseudo-sessioning was investigated but is **not implemented** — see Limitations (d).

---

## a. Schema overview

**Five node types** (locked, no others):

| Node type | Count |
|---|---|
| IAM Principal | 156 |
| Session | 462 |
| EC2 Instance | 61 |
| S3 Bucket | 15 |
| API Action | 32,819 |

**Edge types populated:**

| Edge type | Count | Meaning |
|---|---|---|
| PERFORMED_BY | 27,482 | API Action → IAM Principal |
| TARGETS | 26,364 | API Action → EC2 Instance / S3 Bucket |
| BELONGS_TO | 1,580 | Session → IAM Principal |
| ISSUED_IN | 1,546 | API Action → Session (real CloudTrail `sessionContext`) |
| NEXT | 1,128 | API Action → API Action, sequential, session-scoped only |
| CREATES | 44 | API Action (`ConsoleLogin`) → Session |
| **Total** | **58,144** | |

Node counts reflect **all** activity in `ct-logs-final` across the full campaign
window (including pilot and disqualified passes, not only the 24 formal ones).
Ground truth (section c) is a labeling overlay on top of this full graph, not a
filter on which nodes were created.

---

## b. Ordering tiebreak — as actually implemented

Two-tier scheme, distinct from the original single-tier design:

- **Same-region ordering:** file-delivery-timestamp, then array-position within
  file. Unchanged from the original design and empirically validated: small
  same-region gap magnitudes are 99.8% same-region, 1-5s, with no directional
  skew — consistent with ordinary CloudTrail delivery jitter. This tier works
  as originally intended.
- **Cross-region ordering:** direct `eventTime` comparison — a k-way merge of
  the per-region delivery-ordered streams. File-delivery-order is used only as
  a documented last-resort tiebreak when two regions' current-head records
  have an identical `eventTime` (906 such fallback cases in the real run,
  logged, not silently applied).

This is a **correction to an original single-tier design**, made after
empirically confirming the single-tier version was unreliable across regions:
cross-region pairs were only 1.1% of the dataset baseline, but made up ~34% of
large-magnitude (>25s) negative-gap pairs — a ~31x overrepresentation — skewed
79-89% in the direction of `us-east-1` events being delivered later than their
true occurrence time relative to `ap-south-1`.

---

## c. Ground truth join

- **Method:** per-technique `detonate_start_utc`/`detonate_end_utc` window
  membership, joined against the 24 formal `pass_id`s only. Validated
  beforehand: zero overlap, between-pass or within-pass cross-technique,
  across all 24 formal passes.
- **Storage:** kept entirely in a separate `ground_truth.jsonl` file, never
  embedded in `nodes_api_action.jsonl` or any other node object — a hard
  boundary so no Phase 4/5 feature-extraction code path can read it by
  accident.
- **Coverage:** 2,940 / 32,819 events (9.0%) matched `is_synthetic_pass_event:
  true`; all 24 formal `pass_id`s are represented (zero formal passes with
  zero matched events).
- **Bug found and fixed along the way:** the manifest-loading loop originally
  assumed every `campaign-manifest.jsonl` line carries a `pass_id` field.
  Several line types (`campaign_start`, `campaign_end`, `type_complete`, etc.)
  are campaign/type-scoped, not pass-scoped, and have no `pass_id` — this
  raised a `KeyError` on the real run. Fixed to skip non-pass-scoped lines.

---

## d. Limitations

**i. Cross-region delivery-latency ordering bias — identified, quantified, and CORRECTED.**
Cross-region pairs (1.1% of the dataset) made up ~34% of large-magnitude
(>25s) negative-gap pairs (~31x overrepresentation), skewed 79-89% toward
`us-east-1` events being delivered later than their true occurrence time
relative to `ap-south-1` — consistent with `us-east-1` (the account's
CloudTrail home region) having longer/more variable delivery latency. This is
resolved: cross-region ordering now uses `eventTime` directly instead of
delivery-order (section b).

**ii. Same-region large-gap ordering anomaly — NOT resolved, cause not yet identified.**
After the cross-region fix, 301 negative-gap pairs still exceed 25s in
magnitude for `forensiq-dev` events, and 205 of those (68%) are same-region —
a phenomenon that was never isolated or explained on its own; same-region
ordering was only validated for its *small*-gap (1-5s jitter) behavior, not
this large-gap tail. Consequence: `NEXT` edges are currently materialized only
for the 4.7% of API Action events with real CloudTrail session context
(`sessionContext`-derived `ISSUED_IN`, or `ConsoleLogin`-derived `CREATES`).
The remaining ~95% of events have no `NEXT` edge at all. An inactivity-gap
pseudo-session inference approach (`InferredEpisode`, 25s threshold) was
designed and validated against pass/technique boundaries (zero contamination
across all 24 formal passes at that threshold), but implementation was paused
pending resolution of the same-region ordering anomaly, since the underlying
gap measurements aren't trustworthy enough yet to build episode boundaries
from. This is scoped as a **pre-Phase-4 prerequisite, not a Phase 2 blocker**
— Phase 4 (the RL agent) is the first phase that actually consumes `NEXT`-edge
sequencing.

---

## e. Open item for later

Same-region large-gap anomaly and `InferredEpisode` implementation to be revisited before Phase 4 begins.
