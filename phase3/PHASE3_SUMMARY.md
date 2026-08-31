# Phase 3 Summary — Heterogeneous Graph Construction

Status: **built and validated**. Deliverable is `D:\forensiq\phase3\graph\graph.pt`
(a PyTorch Geometric `HeteroData` object), built by `D:\forensiq\phase3\build_graph.py`
from `D:\forensiq\phase2\normalized\`. `ground_truth.jsonl` and `campaign-manifest.jsonl`
were never opened — enforced at runtime by a `builtins.open` guard at the top of the
script, not just documented. Execution environment: `D:\forensiq\venv`
(PyTorch 2.13.0 CPU, PyTorch Geometric 2.8.0.post1).

Scope ends here: no Phase 4/5, RL, or HGNN code was written.

---

## a. Two upstream Phase 2 data-quality findings, discovered during this build

Phase 3's node-indexing step was the first point in the pipeline that required
`node_id` to behave as a true unique primary key, and the first that required
`edges.jsonl` to contain no redundant parallel edges. Both assumptions turned out to be
false in the real data. Both were investigated, confirmed with concrete evidence, and
resolved only after explicit user confirmation — not silently.

**1. `api_action` node_id duplicates (7 records).** Confirmed via `raw_event_ref`
cross-check: 6 `PutObject` + 1 `GetObject` S3 data events each have an identical
`eventID`, identical `event_name`/`event_source`/`event_time_utc`/`aws_region`, but were
delivered into two *different* CloudTrail log files within the same delivery window
(e.g. `..._1645Z_BgBEDlmEBtyyjKKL.json.gz#Records[0]` and
`..._1645Z_LoUfres42L8uhzDp.json.gz#Records[0]`). This is genuine AWS CloudTrail
at-least-once duplicate delivery, not a `normalize.py` bug or UUID collision.
`nodes_api_action.jsonl`'s reported 32,819 records include these 7 duplicates; the true
distinct-event count is **32,812**. All 14 corresponding `ground_truth.jsonl` entries
have `pass_id: null` (benign background CloudTrail-logging-bucket activity, unrelated to
any formal pass), so this does not affect the ground-truth-positive event count.
Deduped (kept first occurrence; content is identical between copies, so the choice is
immaterial).

**2. Large-scale exact-duplicate `(edge_type, source, target)` tuples in `edges.jsonl`.**
23% of all 58,144 edges (13,413 rows) were exact duplicates of another edge row, from two
separate, un-deduped `normalize.py` loop behaviors (all edges' `attrs` dicts are empty in
this dataset, so tuple-level dedup loses no information):

| Edge type | Phase 2 reported | Distinct | Excess | Cause |
|---|---|---|---|---|
| TARGETS | 26,364 | **14,080** | 12,284 (46.6%) | S3 records list both a bucket-level and object-level ARN in `resources[]`; both collapse to the same `bucket_arn` via `.split("/")[0]`, so one action record emits 2 identical TARGETS edges. |
| BELONGS_TO | 1,580 | **452** | 1,128 (71.4%) | `normalize.py` re-emits the session→principal BELONGS_TO edge on every sessioned action's loop iteration, not once per session. |
| PERFORMED_BY | 27,482 | **27,481** | 1 | Folded in from the 7-record `api_action` node dedup above. |
| ISSUED_IN | 1,546 | 1,546 | 0 | Already clean. |
| CREATES | 44 | 44 | 0 | Already clean. |
| NEXT | 1,128 | 1,128 | 0 | Already clean. |

Deduped to distinct `(source, target)` pairs per type — a GNN should not have a
relationship's message-passing weight arbitrarily inflated by how many times
`normalize.py`'s loop happened to touch it.

**Recommendation for `normalize.py` (not actioned here, out of this script's scope):**
add an `eventID`-level dedup pass on ingest, and dedupe `TARGETS`/`BELONGS_TO` edge
emission at the point of construction rather than relying on downstream consumers to
catch it.

---

## b. Node indexing

Deterministic, sorted-ascending, zero-indexed per type. Persisted to
`D:\forensiq\phase3\graph\node_id_index_<type>.json`.

| Node type | Count (post-dedup) | Index file |
|---|---|---|
| IAM Principal | 156 | `node_id_index_iam_principal.json` |
| Session | 462 | `node_id_index_session.json` |
| EC2 Instance | 61 | `node_id_index_ec2_instance.json` |
| S3 Bucket | 15 | `node_id_index_s3_bucket.json` |
| API Action | **32,812** | `node_id_index_api_action.json` |

---

## c. Feature tensors (`x`) — final shapes and layout

| Node type | `x` shape | Column layout (in order) |
|---|---|---|
| IAM Principal | **[156, 6]** | `principal_type` one-hot (3) + `account_id` one-hot (2) + `has_access_keys` bool (1) |
| Session | **[462, 12]** | `user_agent_category` one-hot (7) + `session_type` one-hot (3) + `mfa_authenticated` bool (1) + `is_stolen_credential_session` bool (1) |
| EC2 Instance | **[61, 2]** | `region` one-hot (2) |
| S3 Bucket | **[15, 3]** | `region` one-hot (3) |
| API Action | **[32812, 21]** | `user_agent_category` one-hot (7) + `is_in_instance_execution` bool (1) + `has_error` bool (1) + `aws_region` one-hot (3) + `event_category` one-hot (3) + `read_only` bool (1) + cyclic `sin_hour,cos_hour,sin_dow,cos_dow` (4) + `has_next_context` bool (1) |

All one-hot vocabularies include an explicit `__unknown__` bucket (never zero-imputed),
even where not currently exercised by this dataset. Boolean fields are single-column
scalars (0.0/1.0), not 2-column one-hot, for consistency with API Action's explicit
boolean fields.

Separate embedding-index tensors (kept apart from `x`, meant for an `nn.Embedding` layer
in a later phase, not baked into one-hot columns):

| Tensor | Shape | Vocab file | Vocab size |
|---|---|---|---|
| `session.source_ip_idx` | [462] | `vocab_source_ip.json` (**shared** with API Action) | **77** |
| `api_action.source_ip_idx` | [32812] | same shared file | 77 |
| `api_action.event_name_idx` | [32812] | `vocab_event_name.json` | **224** (223 distinct + unknown) |
| `api_action.event_source_idx` | [32812] | `vocab_event_source.json` | **74** (73 distinct + unknown) |

Other vocab sizes: `principal_type` 3, `account_id` 2, `session_type` 3,
`region_ec2_instance` 2, `region_s3_bucket` 3, `aws_region` 3, `event_category` 3,
`user_agent_category` 7 (fixed closed taxonomy: `terraform`, `aws_cli`, `ssm_agent`,
`stratus_direct`, `aws_internal`, `other_unclassified`, `__unknown__` — shared between
Session and API Action).

---

## d. Fields dropped or excluded, with reasoning (traceability)

| Field | Node type | Reason |
|---|---|---|
| `name` | IAM Principal | **Leak risk.** 34/35 non-null values match the `stratus-red-team-<random>` synthetic backdoor-user naming pattern (Stratus's IAM persistence technique) — a node-level proxy for attack-created identity. Dropped entirely, not encoded in any form. |
| `is_synthetic_target` | IAM Principal, EC2 Instance, S3 Bucket | Confirmed dead code — constant `False`, zero variance across all 232 records that carry it (`PHASE3_SYNTHETIC_TARGET_CHECK.md`). Flagged as a `normalize.py` cleanup candidate. |
| `error_code`, `error_message` | API Action | Replaced by the derived `has_error` boolean (OR of both fields' non-null status). Raw values dropped from features. |
| `mitre_technique_id` | API Action | 100% null in this dataset (32,812/32,812). Reserved for Phase 5 per `normalize.py`'s own docstring ("populated Phase 5") — not a leak concern, simply not yet populated. |
| `principal_arn` | Session | Excluded as an ID/foreign-key field, consistent with the cardinality report's `ID_OR_FREETEXT_FIELDS` convention (same treatment as `node_id` elsewhere). |
| `user_agent` (raw string) | Session, API Action | Never encoded raw — collapsed to the 5-category taxonomy per `PHASE3_FIELD_INVESTIGATION.md` / `PHASE3_CAMPAIGN_TAG_CHECK.md`. Verified: 0 UUID/`stratus-red-team_` substrings survive in any persisted vocab file. |
| `node_id`, ARNs, `raw_event_ref`, all `*_utc` timestamp fields | all types | Excluded as ID/free-text/timestamp fields throughout, consistent with the cardinality report's convention. |

---

## e. Edge construction

Six forward relations built from the deduped `edges.jsonl`, mapped through the
node-index files above, plus manually-named reverse relations for every type except
NEXT (kept directional-only for Phase 5's RL agent). `TARGETS` splits into two physical
PyG relations (`api_action→ec2_instance`, `api_action→s3_bucket`) since PyG requires one
`edge_index` per `(src_type, relation, dst_type)` triple. No `T.ToUndirected()` used.

| Relation | Edges | Reverse |
|---|---|---|
| `(api_action, PERFORMED_BY, iam_principal)` | 27,481 | `rev_PERFORMED_BY` |
| `(api_action, TARGETS, ec2_instance)` | 247 | `rev_TARGETS` |
| `(api_action, TARGETS, s3_bucket)` | 13,833 | `rev_TARGETS` |
| `(session, BELONGS_TO, iam_principal)` | 452 | `rev_BELONGS_TO` |
| `(api_action, ISSUED_IN, session)` | 1,546 | `rev_ISSUED_IN` |
| `(api_action, CREATES, session)` | 44 | `rev_CREATES` |
| `(api_action, NEXT, api_action)` | 1,128 | **none** (directional only) |

`NEXT` carries `edge_attr = time_delta_seconds` (target event_time − source event_time,
seconds): min **−300.0s**, max **600.0s**, **159 of 1,128 (14.1%) negative**. This is not
a new Phase 3 defect — it is the known, still-unresolved Phase 2 same-region large-gap
ordering anomaly (`PHASE2_SUMMARY.md`, Limitation ii), reported here honestly rather than
smoothed over. `time_delta_seconds` is computed and stored as-is; no correction applied.

No placeholder/synthetic NEXT edges were added for the 32,812 − 1,590 = 31,222 (95.2%)
API Action nodes without real session context — absence is the correct representation,
captured instead by the `has_next_context` feature (true for 1,590/32,812 nodes).

---

## f. Validation results

| Check | Result |
|---|---|
| Node counts match post-dedup targets (156 / 462 / 61 / 15 / 32,812) | **PASS** |
| Edge counts match post-dedup targets (27,481 / 14,080 / 452 / 1,546 / 1,128 / 44) | **PASS** |
| No NaN in any feature tensor | **PASS** |
| No Inf in any feature tensor | **PASS** |
| All `x` tensor values within [−1, 1] (one-hot/boolean {0,1}, cyclic sin/cos [−1,1]) | **PASS** |
| All embedding-index tensors within their vocab's valid range | **PASS** |
| No `stratus-red-team_<uuid>` or UUID substring in any persisted `vocab_*.json` file (Session and API Action `user_agent` encoding) | **PASS (0 hits)** |
| Ground-truth boundary: `ground_truth.jsonl` / `campaign-manifest.jsonl` never opened | **PASS (enforced at runtime, not just asserted)** |

---

## g. Output inventory

`D:\forensiq\phase3\graph\`:
`graph.pt`, `node_id_index_{iam_principal,session,ec2_instance,s3_bucket,api_action}.json`,
`vocab_{principal_type,account_id,session_type,region_ec2_instance,region_s3_bucket,event_name,event_source,aws_region,event_category,source_ip,user_agent_category}.json`,
`_build_summary_stats.json` (machine-readable version of this summary's numbers).

`D:\forensiq\phase3\build_graph.py` — the build script itself, re-runnable, deterministic.

---

## h. Why PERFORMED_BY barely deduped (1 edge) while TARGETS (46.6%) and BELONGS_TO (71.4%) did

All three relations are built inside the same per-record loop in `normalize()`
(`normalize.py`), but their construction patterns differ structurally in a way that fully
explains the gap — confirmed against the actual code, not inferred.

**PERFORMED_BY — one edge per record, unconditionally 1:1, no inner loop:**
```python
principal_arn = user_identity.get("arn")
if principal_arn:
    ...
    edges.append(Edge("PERFORMED_BY", action.node_id, principal_arn))
```
`action.node_id` is the record's own `eventID`, unique per record (except the 7
CloudTrail-redelivery duplicates). There is no list being iterated here — at most one
PERFORMED_BY edge can ever be emitted per record, and its `(source, target)` pair is
therefore structurally almost incapable of repeating across two *different* records. The
only way a duplicate can arise is if the same `action.node_id` string itself repeats
(the 7-record redelivery case) *and* that record has a populated `userIdentity.arn`.

**TARGETS — loops over `resources[]`, a list that can contain multiple entries pointing
to the same target:**
```python
for resource in rec.get("resources", []):
    ...
    bucket_arn = r_arn.split("/")[0]  # strip object key if present
    edges.append(Edge("TARGETS", action.node_id, bucket_arn))
```
S3 `PutObject`/`GetObject` CloudTrail records commonly list *both* a bucket-level ARN and
an object-level ARN in `resources[]`; both collapse to the same `bucket_arn` after the
`.split("/")[0]` truncation, so **one single record** can legitimately emit 2 identical
TARGETS edges — a duplication mechanism entirely internal to one record's own resource
list, independent of the redelivery issue.

**BELONGS_TO — re-emitted on every sessioned record, not gated on session creation:**
```python
s = sessions.get(session_id)
if s is None:
    s = Session(...)
    sessions[session_id] = s
else:
    s.last_used_time_utc = event_time

edges.append(Edge("ISSUED_IN", action.node_id, session_id))
edges.append(Edge("BELONGS_TO", session_id, s.principal_arn or "unknown"))
```
Note the `if s is None: ... else: ...` branch only controls whether a *new* `Session`
object is constructed — both branches fall through to the same two `edges.append(...)`
calls. So `BELONGS_TO` is appended once per record that has `sessionContext`, for every
record, regardless of whether its session already exists. A session used across N
actions gets its BELONGS_TO edge emitted N times, all with the identical
`(session_id, principal_arn)` pair. This is the least record-local of the three
mechanisms — its duplication rate scales with session activity level, not with any single
record's structure — which is exactly why it has the highest relative duplication rate
(71.4%) despite being architecturally the simplest of the three edges.

**Conclusion:** PERFORMED_BY's near-zero duplication was not coincidence — it is
structurally protected by having no inner loop and a source key (`action.node_id`) that
is unique per record by construction. TARGETS and BELONGS_TO both lack that protection,
via two different mechanisms (intra-record list collapse vs. cross-record re-emission
within a session), which also explains why their duplication *rates* differ from each
other (bounded per-record vs. unbounded per-session).
