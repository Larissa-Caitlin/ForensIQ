# Phase 3 NEXT-Edge Negative time_delta Investigation

Read-only. Two physically separate scripts, per the task's isolation requirement:
`investigate_next_anomaly_step1.py` (touches only `graph.pt`, `node_id_index_api_action.json`,
`nodes_api_action.jsonl`, `edges.jsonl` — no ground truth) produced the 159-edge detail
dump and the time-of-day/session clustering; `investigate_next_anomaly_step2.py` (the
*only* script here that opens `ground_truth.jsonl`, and it opens nothing else) added the
formal-pass cross-reference on top. Neither script touches `graph.pt`'s construction path
or `build_graph.py`.

---

## 1. Distribution: is −300s an outlier or representative of the tail?

**Outlier — clearly.** Full sorted distribution of all 159 negative deltas: min −300.0s,
p10 −22.0s, median −3.0s, p90 −1.0s, max −1.0s. Three natural tiers emerge:

| Tier | Range | Count | % of 159 |
|---|---|---|---|
| 1 — ordinary jitter | −1s to −5s | 120 | 75.5% |
| 2 — known large-gap anomaly range | −6s to −41s | 37 | 23.3% |
| 3 — new outlier | exactly −300.0s | **2** | 1.3% |

**Tier 1 (75.5%) is not a new problem.** It matches, in both magnitude and rate, the
same-region delivery jitter Phase 2 already validated and documented as expected,
benign CloudTrail behavior (`PHASE2_SUMMARY.md` section b: "small same-region gap
magnitudes are 99.8% same-region, 1-5s, with no directional skew"). These 120 edges are
that exact phenomenon, now visible as a signed negative value specifically because NEXT
only connects session-scoped pairs.

**Tier 2 (23.3%) falls inside the already-documented, still-unresolved anomaly.**
`PHASE2_SUMMARY.md` Limitation ii describes exactly this same-region large-gap tail
(205/301 gaps >25s at the time of that writing) as a known, deferred, pre-Phase-4
prerequisite. These 37 edges are that same phenomenon surfacing within NEXT pairs
specifically — not a new finding, a confirmation of the existing one.

**Tier 3 (1.3%, both exactly −300.0s) is new and worth flagging on its own.** Both
outliers connect two `UpdateInstanceInformation` events in `ap-south-1`, in sessions
belonging to `stratus-red-team-ec2-enumerate-role`. `UpdateInstanceInformation` is the
SSM agent's periodic heartbeat call, which fires on a fixed 5-minute interval — 300
seconds is not an arbitrary magnitude, it is exactly one heartbeat cycle. This reads as
the same underlying same-region ordering-precision issue (Tier 2's cause), but landing on
a pair of events whose real spacing happens to be a full, regular SSM interval instead of
a few seconds — a particularly clean, large-magnitude example of the same root cause,
not a structurally different one. Full detail for both:

| source_node_id | target_node_id | source_time | target_time | event_name |
|---|---|---|---|---|
| `9c562352-9416-4032-8bac-a448a912b197` | `dc4ae150-328d-47ba-87b3-f95736122ded` | 2026-08-10T01:07:04Z | 2026-08-10T01:02:04Z | UpdateInstanceInformation |
| `da4460b6-bec7-40f3-8460-50b20170e369` | `d9670e5b-9710-442e-8021-3195e8cf0899` | 2026-08-10T03:57:04Z | 2026-08-10T03:52:04Z | UpdateInstanceInformation |

## 2. Clustering: pass_id, technique, time-of-day

**Not concentrated in specific pass_ids.** All 24 formal pass_ids are touched (source
and/or target falls in that pass's window), ranging 1–9 occurrences each, roughly
proportional to each pass's overall activity level — no pass stands out as
disproportionately affected. 79/159 (49.7%) have source and/or target inside a formal
pass window; 63/159 (39.6%) have *both* endpoints inside the same or a formal window.
This is spread evenly enough that it reads as a general property of same-region ordering
precision, not something specific to one technique or incident.

**Technique-level clustering could not be determined from `ground_truth.jsonl` alone** —
that file carries `pass_id` but not per-technique labels; per-technique detonate windows
live in `campaign-manifest.jsonl`, which this investigation was explicitly scoped to
leave untouched. Flagging this as a real limitation of this pass rather than silently
skipping it: if technique-level detail is needed later, it requires a separate,
explicitly-authorized read of `campaign-manifest.jsonl`.

**Session clustering (derived from `edges.jsonl`'s `ISSUED_IN` edges, no ground truth
needed): the 159 edges touch 66 distinct sessions**, no single session dominating (max 6
occurrences in one session). Every one of the top 10 most-affected sessions belongs to
`stratus-red-team-ec2-enumerate-role` — the EC2 instance role whose SSM agent is the
source of Phase 1's previously-documented `DescribeInstanceInformation` polling-burst
finding. This is consistent with, not contradictory to, that finding: it's the same
role's high-frequency SSM chatter producing more adjacent same-region pairs, and
therefore more opportunities for the ordering-precision issue to surface.

**Time-of-day (source event hour, UTC):** spread across most of the day (01:00–19:00,
peak at 07:00 with 28 occurrences), no obvious single-hour concentration pattern that
would point to something like a specific batch job or DST-adjacent artifact.

**Cross-region pairs: 33/159 (20.8%)** — higher than the ~1.1% cross-region baseline
share of the full dataset, but the cross-region ordering fix (Phase 2 section b) already
uses `eventTime` directly for cross-region pairs, so these 33 are not explained by the
same same-region-jitter mechanism as the other 126; they may reflect residual cross-region
tie-fallback cases (906 logged in the original build) rather than the same-region anomaly.
Not investigated further here — flagged as a secondary, smaller-scale observation.

## 3. Recommendation

**Option (c): leave `time_delta_seconds` as-is (true signed value), with Phase 4
explicitly required to handle sign at the point of feature/reward use.**

Reasoning, tied to what's actually known about Phase 4's design (`R = α×TP_reconstruction
− β×FP_rate − γ×latency`, per the locked design decisions):

- **Option (a), drop these 159 edges entirely**, would delete 159 real, valid sequential
  relationships within genuine sessions — including many inside formal-pass windows
  (63) — over what is, for 75.5% of cases, ordinary sub-5-second delivery jitter that
  Phase 2 already validated as benign. The graph topology (which action follows which
  in a session) is correct; only the scalar time gap attached to it is occasionally
  imprecise. Dropping the edge throws away the correct topological information to fix an
  imprecise attribute — the wrong trade.
- **Option (b), clip negative deltas to zero**, silently destroys real magnitude
  information. It's a defensible simplification for Tier 1 (−1 to −5s ≈ 0 is a reasonable
  approximation) but actively wrong for Tier 3: clipping the two −300s SSM-heartbeat
  pairs to 0 replaces a real 5-minute gap with a false "simultaneous" signal, which is a
  worse distortion than the current sign error.
- **Option (c)** preserves all information and defers the interpretation decision to
  Phase 4, where the actual downstream use is known. Since `γ×latency` in the reward
  implies latency should behave as a non-negative quantity, Phase 4's feature/reward
  pipeline will need to make an explicit choice anyway (e.g. `abs(time_delta_seconds)` if
  only magnitude matters, or treating `time_delta_seconds < 0` as an auxiliary
  data-quality/uncertainty flag rather than literal reordering). That choice belongs
  where the reward function is actually defined, not baked into the data layer now.
- This is not a new architectural risk: 98.7% of the negative deltas are already-known,
  already-bounded, already-documented Phase 2 phenomena (Tiers 1–2). Only the 2-edge
  Tier 3 is new, and it is now characterized and explainable (SSM heartbeat interval), not
  mysterious.

No code changes made; this is a recommendation for the Phase 4 label/feature-join script
to act on, not an edit to `build_graph.py` or `graph.pt`.
