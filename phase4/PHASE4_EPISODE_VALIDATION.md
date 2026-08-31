# Phase 4, Step 1 — Episode Threshold Validation

Built by `D:\forensiq\phase4\build_episodes.py`, run in `D:\forensiq\venv`. Reads
`D:\forensiq\phase3\graph\graph.pt` and `D:\forensiq\phase2\normalized\` (node/edge
JSONLs only). `ground_truth.jsonl` and `campaign-manifest.jsonl` were never opened —
enforced by wrapping the entire script body in `ground_truth_guard.GroundTruthGuard()`
with an empty allowlist, so either file would hard-fail the run if anything ever tried.

Output: `D:\forensiq\phase4\episode_assignment.json` (`node_id -> episode_id`, all 32,812
API Action nodes). `graph.pt` itself untouched.

---

## Task 1 — Threshold validation

Distribution of `abs(time_delta_seconds)` across all 1,128 real NEXT edges:

| Stat | Value |
|---|---|
| min | 0.0s |
| p5 | 0.0s |
| p25 | 0.0s |
| p50 | 1.0s |
| p75 | 5.0s |
| p90 | 29.0s |
| p95 | 149.0s |
| p99 | 300.0s |
| max | 600.0s |

Split fraction at candidate thresholds:

| Threshold | Edges split | % |
|---|---|---|
| 25s | 122/1128 | 10.82% |
| 30s | 93/1128 | 8.24% |
| 45s | 86/1128 | 7.62% |
| 60s | 86/1128 | 7.62% |

**45s and 60s give the identical split count — not a coincidence.** Inspecting the full
sorted distribution directly (not just percentiles) shows the data is not a smooth
continuum: there is a genuine **empty gap from 41.0s to 119.0s** (92.3rd to 92.4th
percentile) — zero NEXT edges have an abs-delta anywhere in that 78-second range. Below
41s the distribution rises smoothly (ordinary within-burst activity, consistent with
Phase 2's already-validated same-region jitter). From 119s onward it is dominated by
discrete polling-interval clusters: 119–181s, a jump to a tight cluster at **exactly
300.0s** (append­­ing ~25 times — the SSM agent's 5-minute `UpdateInstanceInformation`
heartbeat, same phenomenon already identified in
`PHASE3_NEXT_ANOMALY_INVESTIGATION.md`), then 466s and 600s (heartbeat multiples).

**25s does not sit in this gap** (it falls inside the smooth low-magnitude continuum,
splitting 122 edges instead of 86 — cutting through genuine within-burst activity rather
than at a real structural boundary), so **25s is not supported by this data** and is
correctly not used as a default here.

**Recommendation: 60.0s.** Chosen inside the observed empty gap (41s–119s), not from a
percentile formula — any value in that range produces the identical split behavior, so
the exact pick within it is not sensitive. This is the value used for Task 3.

## Task 2 — Actor-grouping validation

Grouping key: `(IAM principal via PERFORMED_BY edge, source_ip, user_agent 5-category)`.
**Note on the `user_agent` component:** the raw string was not used — it embeds a
per-technique-execution `stratus-red-team_<uuid>` tag (`PHASE3_CAMPAIGN_TAG_CHECK.md`)
that would fragment actor-groups along attack-execution boundaries and indirectly encode
pass identity into `episode_id`. The Phase 3 5-category classification
(`terraform`/`aws_cli`/`ssm_agent`/`stratus_direct`/`aws_internal`/`other_unclassified`)
was used instead, applying the existing project rule rather than a new one. Actions with
no `PERFORMED_BY` edge (5,331 of 32,812 — CloudTrail's own `AWSService`-type
self-logging events, no `userIdentity.arn`) got an explicit `NO_PRINCIPAL` placeholder
rather than being dropped.

| Stat | Value |
|---|---|
| Distinct actor-groups | 253 |
| Group size: min / median / max | 1 / 2 / 8,368 |
| p75 / p90 / p95 / p99 | 6 / 70 / 352 / 3,917 |

**Degenerate group flagged — the grouping is not well-behaved.** The largest group holds
**8,368 events (25.5% of all 32,812)**; the top 5 groups combined hold **23,598 (71.9%)**.
The top two groups by themselves already illustrate why this matters:

| Rank | Principal | source_ip | UA category | Size |
|---|---|---|---|---|
| 1 | `forensiq-dev` (the real operator) | `223.178.80.193` | `terraform` | 8,368 |
| 2 | `NO_PRINCIPAL` | `cloudtrail.amazonaws.com` | `aws_internal` | 4,704 |

Both are **campaign-duration-spanning identities with no internal session boundary of
their own** — the operator's workstation IP is constant across the entire multi-day
campaign, and CloudTrail's self-logging of its own S3 delivery writes is likewise
continuous background activity. Neither has anything resembling AWS's own
session/credential-issuance boundaries (unlike, say, an STS AssumeRole session, which
naturally starts and ends). For these two groups — accounting for **40% of the entire
dataset** — the within-group time threshold is doing essentially all of the real work of
segmenting activity into episodes, exactly the failure mode the task asked to watch for.
This is a real limitation of the `(principal, source_ip, user_agent category)` key, not
a data artifact to explain away.

## Task 3 — InferredEpisode construction and agreement sanity check

Threshold: 60.0s (Task 1). All 32,812 nodes assigned an `episode_id`
(`grp<N>_ep<M>`); **2,319 distinct episodes** total.

**Agreement with real NEXT-edge session structure: 921/1,128 (81.65%)** of real NEXT
edges have both endpoints in the same inferred episode; **207/1,128 (18.35%)** are split
by an inferred boundary.

**The 207 disagreements are not what a first look suggests.** Splitting them by cause:

| Cause | Count | % of disagreements |
|---|---|---|
| Direct — the edge's own `abs(time_delta)` genuinely exceeds 60s | 86 | 41.5% |
| Interleaving — the edge's own delta is ≤60s, but another event from a *different real session* sharing the same actor-group key sits between source and target in the group's chronological order, and that intervening gap exceeds 60s | **121** | **58.5%** |

The majority cause is **not** the threshold being wrong for that pair — it's the
actor-group being coarser than a real session, so two actions that are directly adjacent
in one real session get chronologically interleaved with actions from a *different* real
session that happens to share the same `(principal, source_ip, user_agent category)`
tuple. This is a structural property of the grouping key, not fixable by retuning the
threshold.

**Breaking down where disagreement actually concentrates**, by actor-group:

- **`grp72`** (`AWSServiceRoleForResourceExplorer`, source_ip
  `resource-explorer-2.amazonaws.com`, `aws_internal`): 553 real NEXT edges — **0
  disagreements**. A single, continuous, unambiguous automated-service identity maps
  cleanly onto its own real sessions; the method works essentially perfectly here.
- **`grp142`** (`stratus-red-team-ec2-enumerate-role` on instance `i-02e9eff3e1289df76`,
  source_ip `3.6.119.53`, `ssm_agent`): 89 real NEXT edges — **82 direct disagreements**
  (92% of this group's edges). This is the SSM heartbeat actor-group: its real,
  legitimate polling cadence (multi-minute, including the 300s heartbeat interval
  identified in Task 1) is structurally longer than the 60s threshold that works well for
  the rest of the dataset. A single global threshold cannot serve both this group's
  natural cadence and the sub-41s bulk of the distribution simultaneously — one
  necessarily loses.
- The remaining ~119 groups contribute the bulk of the 121 interleaving-caused
  disagreements, 1–3 each, spread thin — consistent with many small groups each
  representing a handful of real, short-lived sessions.

**Net read:** the 60s threshold is well-supported by Task 1's evidence for the dominant
regime of the data, and produces perfect or near-perfect agreement for well-behaved,
single-identity actor-groups. But agreement is not uniform — it fails structurally for
(a) the `ssm_agent` category's genuinely longer polling cadence, and (b) any actor-group
whose key conflates multiple real, concurrent, or sequential sessions (the two
degenerate groups from Task 2 in particular). These are limitations of the
`(principal, source_ip, user_agent category)` grouping key and of a single global
threshold, not of the 60s value specifically — stated plainly rather than smoothed over,
per the task's instruction, and left for whoever picks up episode-construction
refinement to weigh, not fixed here.

---

## Scope note

This step ends here, as instructed: no RL agent, state representation, or reward
function code was written. `ground_truth.jsonl` and `campaign-manifest.jsonl` were never
opened by `build_episodes.py`.
