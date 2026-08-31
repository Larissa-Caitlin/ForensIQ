# Phase 10g — Four Pending Items

**Headline: item 3 found real, exposed AWS identity material and one real
private key, in the D:\forensiq tree, not yet in a git repo.** No secret
material (no `secretAccessKey`, no session token) was found anywhere, and no
remediation was performed — reported for a decision, per instruction. See
item 3 below; do not skip to the other items without reading it first.

---

## Item 3 — Ed25519 key + AWS credential scan (STOPPED, reporting only)

### Ed25519 private key: found, exactly one

`D:\forensiq\phase7\forensiq_phase7\keys\private\custody_signing_key.pem` —
real PKCS8-format Ed25519 private key (`-----BEGIN PRIVATE KEY-----`, 119
bytes, matches Ed25519 key size exactly). Confirmed no other private-key
files anywhere in the tree (`-----BEGIN (RSA |EC |OPENSSH |)PRIVATE
KEY-----` search: only 2 hits total — this file, and an unrelated string
constant inside the `cryptography` library's own source in `venv/`, not a
key). The matching public key (`keys/public/custody_verify_key.pem`) is
expected to be public and is not a concern.

**Not modified, not moved.** This is the real key the custody chain's 13
signed entries depend on — if this repo goes public, this file must not go
with it (or the custody chain's signing capability is compromised for
anyone who has it).

### AWS credentials: no secrets found, but real account/identity data is exposed

**No `secretAccessKey`, `sessionToken`, or any 200+ character base64-style
token value was found anywhere in the tree** (targeted regex search across
all JSON/JSONL files: 0 matches; field-name search for
`secret_access_key`/`SecretAccessKey`/`sessionToken`/etc.: 0 matches
anywhere). AWS never includes secret material in CloudTrail logs by design,
and this project's own generation script never embeds AWS credentials in
code (`phase1/run_campaign.py` uses `AWS_PROFILE=default`, i.e. credentials
came from the local machine's own AWS CLI config, outside this tree —
confirmed by reading the script, not assumed).

**What IS present: real AWS Access Key IDs** (not secrets by themselves —
AWS's own docs describe the access key ID as non-secret — but real,
identifying, and best practice against publishing regardless):

- **`AKIAW5OKFHB5UN64SFH6`** — a real, **long-term** (does not expire) access
  key ID belonging to IAM user `forensiq-dev`
  (`arn:aws:iam::<ACCOUNT_ID>:user/forensiq-dev`), account **`<ACCOUNT_ID>`**.
  Appears in 10 files, including `phase2\normalized\nodes_iam_principal.jsonl`
  (line 1 and elsewhere) and every `phase1\calibration-results*.json` file.
  This is the one access key ID in the dataset that doesn't self-expire —
  the others below are all temporary.
- **~120+ distinct `ASIA...`-prefixed temporary (STS AssumeRole) access key
  IDs**, spread across 156 IAM principal records in the same file. These are
  session credentials with a hard AWS-enforced expiry (max 12h) tied to
  activity between 2026-08-09 and 2026-08-12 — today is 2026-08-18, so
  **every one of these is already expired and cannot be used regardless of
  exposure.**
- Full file list with AKIA/ASIA matches (18 files, counts = matching lines):
  `phase1\calibration-log.txt` (1), `phase1\calibration-results-console-login.json` (1),
  `phase1\calibration-results-create-admin-user.json` (4),
  `phase1\calibration-results-ransomware.json` (106),
  `phase1\calibration-results-run1.json` (6), `phase1\calibration-results-run2.json` (15),
  `phase1\calibration-results-steal-credentials.json` (7),
  `phase1\calibration-results.json` (6),
  `phase1\ct-logs-final\c6e353d0-polling-collapse.json` (2),
  `phase2\_events_cache.pkl` (25,923 — binary cache of the full raw corpus),
  `phase2\_events_cache_v2.pkl` (25,927 — same, newer cache),
  `phase2\normalized\nodes_iam_principal.jsonl` (122),
  `phase6\_demo_rag_prompt_output.log` (1), `phase6\_inspect_t1552_output.log` (11).
- **4 files are NOT the user's own data** — `phase6\_raw_sources\extracted_iam_admin.txt`,
  `extracted_steal_creds.txt`, `stratus_iam_admin.html`, `stratus_steal_creds.html` —
  confirmed by reading their content: these are local copies of **Stratus Red
  Team's own public documentation pages**, containing that open-source
  project's own illustrative example (account `017622104382`,
  `user/christophe` — a different account, not this project's). Lower
  concern, but they are third-party published material sitting in the tree,
  worth knowing about if redistributing.

**Adjacent, non-credential finding worth flagging in the same breath**: the
real CloudTrail records also carry a real `sourceIPAddress`
(`223.178.80.193`, confirmed the only value in the sample checked) — a
real-world IP that geolocates to wherever these exercises were actually run
from. Not an AWS credential, but the same "identifies real infrastructure"
category the task's concern is really about.

**Also checked, clean**: `D:\forensiq\phase10\app\data\*.json` (the files
the Phase 10 web app actually serves) — 0 AKIA/ASIA matches. The extraction
scripts never pull `access_key_ids` into the exported per-incident JSON, so
the demo app itself does not carry this exposure even though the underlying
dataset does.

**Repo state**: `D:\forensiq` is **not currently a git repository** (no
`.git` directory) and has no project-level `.gitignore` (only one inside
`venv/`). If `git init` happens before this is addressed, everything above
— plus the `venv/` directory itself — would be tracked by default.

**Stopping here, as instructed.** No files modified, moved, or deleted.
Remediation (rotate the `forensiq-dev` key, scrub/redact the calibration
files, `.gitignore` the key directory and pkl caches, or accept the risk
given expired-anyway session tokens and long-term-key-still-live status) is
a decision for you to make, not something I've acted on.

---

## Item 1 — T1136.003 count discrepancy (RESOLVED — no conflict, different scopes)

**Both figures are correct. They measure different things and were never
meant to be compared.** Traced each to its real source and independently
re-derived both (not just quoted from old reports):

**Phase 8's "0/39 (training), 0/13 (held-out)"** = TP/(TP+FN) recall, where
the denominator is the **ground-truth-positive node count** for T1136.003
specifically — i.e., how many real nodes' true label (from
`ground_truth.jsonl` + `campaign-manifest.jsonl` technique windows, via
`node_identification_metrics.build_ground_truth_technique_labels()`) is
T1136.003, regardless of what the pipeline did with them.
- "39" = T1136.003 ground-truth count in Phase 8's **own** 7-incident
  validation sample: `{37d40043, 02d11a1e, 883597a6, 900a3c88, 3abf44d8,
  3ffce392, bd55e423}` (`validate_metrics_expanded_sample.py`'s
  `SAMPLE_PASS_IDS`). Independently re-ran
  `build_ground_truth_technique_labels()` on exactly this set: **T1136.003 =
  39**, confirmed.
- "13" = T1136.003 ground-truth count across all 5 held-out incidents.
  Independently re-ran the same function on the held-out set: **T1136.003 =
  13**, confirmed.

**Phase 10's "375 training + 39 held-out"** (from Phase 10d's legend
investigation) = the **total count of nodes the pipeline actually resolved
to ANY of the 4 techniques it ever resolves** (T1078.004/T1580/T1552.005/
T1485), summed across ALL 19 training incidents / all 5 held-out incidents
— from `mitre_mapping_results_final.jsonl` / `_heldout_hgnn_results.jsonl`'s
`technique_id is not None` filter. T1136.003 contributes exactly 0 to each
sum (it never resolves), but the sums themselves answer "how many nodes did
`resolve_technique()` ever successfully classify," not "how many real
T1136.003 instances exist."

**The apparent conflict is coincidence**: Phase 10's held-out total (39,
any-technique resolved count) happens to numerically equal Phase 8's
training denominator (39, T1136.003-specific ground-truth count) — two
completely unrelated quantities that landed on the same integer. On the
training side they don't even coincide (375 vs 39), which is itself a clue
they were never the same measurement.

**One related, non-conflicting fact surfaced while tracing this**: Phase
10's own "top 7" incident selection (`3abf44d8, bd55e423, 3ffce392,
900a3c88, 02d11a1e, 534e3724, 883597a6`) differs from Phase 8's validation
sample by exactly one incident (`534e3724` vs `37d40043`) — independently
selected for different purposes (Phase 8: exercise ordering mechanisms for
metrics validation; Phase 10: visual diversity for a demo), not an error.
Running Phase 8's ground-truth function on Phase 10's set instead gives
T1136.003 = 55, not 39 — a real, expected consequence of the different
incident set, not a bug in either figure.

**No figures changed anywhere**, per instruction — this was purely tracing
and reporting.

---

## Item 2 — real CloudTrail delivery order for the tie-break (IMPLEMENTED — found unambiguous, and it fixed a real pre-existing bug)

**Found an unambiguously more accurate field, already trusted and reused by
the real pipeline itself**: `raw_event_ref` (present on every node in
`nodes_api_action.jsonl`, resolved or not) plus `global_order_index`, built
by `phase2/normalize.py`'s `build_global_ordering_index()` — the exact same
function `assign_ordering_positions.py` already calls for its own
delivery-order tie-breaking. Not a new heuristic; reused directly (0.7
seconds, 32,819 entries, confirmed by timing it).

**What raw eventID/sub-second timestamps offer (checked, both ruled out)**:
- `eventID` — a random UUID (AWS's own documented behavior: it is a GUID,
  not a sequence number). Sorting by it would be exactly as arbitrary as
  event_name.
- `eventTime` sub-second precision — does not exist. Every raw CloudTrail
  record checked (both `ct-logs-final` summaries and the original
  `ct-logs/*.json.gz` delivery batches) has second-granularity `eventTime`
  only; this is an AWS platform limitation, not something Phase 2
  normalization discarded.
- Raw delivery-batch file/array order — considered, but `phase2/normalize.py`
  itself documents (in `build_global_ordering_index()`'s own docstring) that
  an earlier version of this exact idea was tried and proven wrong via an
  explicit equivalence check: real per-region delivery streams are
  fixed-order but NOT eventTime-monotonic (~1s median jitter), so a flat
  composable sort key diverges from the real K-way-merge result. This
  project already did the hard verification work here; reusing its output
  is the correct move, not re-litigating it.

**Implemented in `timeline_merge.py`**, reused (not rebuilt) by both
extraction scripts. Two real things fixed together, both found during this
investigation:

1. **The original event_name-alphabetical tie-break for brand-new
   chronological-only steps** (the thing item 2 was actually about) —
   replaced with `global_order_index`.
2. **A separate, more serious pre-existing bug**, surfaced while verifying
   (1): the same event_name-alphabetical key was ALSO being used to order
   steps that already have a real `ordering_position`. For positions sharing
   an exact timestamp (confirmed real — 15 such timestamps across the 7
   training incidents), alphabetical-by-name did not reliably preserve the
   trusted `ordering_position` sequence. Concrete example caught: 900a3c88's
   `15:57:27Z` group, real order 6→7→8
   (`GetCallerIdentity`→`DescribeInstances`→`ListInstanceAssociations`), was
   rendering as timeline_position 24→23→26 — **positions 6 and 7 silently
   swapped** in the app's own timeline before this fix.

**Design decision made explicit, not silently applied**: a resolved step's
secondary sort key is its own real `ordering_position` directly (never
re-derived from `global_order_index`), because `ordering_position` can
contain a deliberate `technique_documented_precedence` override that
intentionally does NOT match raw delivery order — confirmed real: 4 of 304
resolved-position pairs sharing an exact timestamp are exactly this case
(`ListObjectVersions` placed before `DeleteObject` on purpose). Using
`global_order_index` there would have silently undone a correct, deliberate
override. New chronological-only steps (no real `ordering_position` to
trust) use `global_order_index`.

**Verification, exact numbers:**
- Exhaustive check, all 12 incidents: every consecutive pair of resolved
  positions' real `ordering_position` order is preserved by
  `timeline_position` — **304/304 pairs, 0 violations** (was 4 violations
  before the discriminator fix, in exactly the TDP cases described above).
- Full regression re-run after the change: timeline self-test **12/12
  incidents pass**; shape-overlap sweep **0/36** (unchanged); label-overlap
  sweep **0/36** (unchanged).
- Practical impact on the current 12 incidents' NEW-step event_name ties
  specifically (the case item 2 literally asked about): **0** — every new
  chronological-only step's members already share one event_name in this
  dataset, so the old event_name tie-break never actually fired for that
  exact case. Implemented anyway per the explicit go-ahead ("replace if
  unambiguously more accurate"), both because it's now proven correct and
  because it fixed the real, already-firing bug described above (15 known
  cases, 4 of which were live violations).

---

## Item 4 — legend completeness: two options, no implementation

Phase 10d already confirmed (code + a live test) that both legends are
dynamic/present-only, and that a live test for T1136.003 specifically is
impossible (0 resolved occurrences dataset-wide, confirmed again in item 1
above). This section is the requested options write-up only.

**Option (a) — keep dynamic (current behavior).**
- What it is: legend rows are built from `Set(...)` over the loaded
  incident's own `api_action_nodes`/`entity_nodes` — only shows categories
  actually present.
- Tradeoff: a viewer never sees a category that isn't in the current
  incident, and — confirmed in item 1 above — T1136.003 will **never**
  appear in any legend, on any incident, for as long as it continues to
  never resolve. A viewer has no way to learn from the legend alone that
  the pipeline even supports 5 techniques.
- Cost: zero — already implemented, this is the status quo.

**Option (b) — fixed, complete legend (all 5 techniques, all 5 node types,
always shown; absent ones dimmed/grayed rather than omitted).**
- What it is: legend rows built from the fixed `ALL_TECHNIQUES` /
  `NODE_TYPES` constants (already defined in `app.js`, currently unused for
  this purpose) instead of each incident's own data; a row for a category
  absent from the current incident renders in a visually muted state
  (matching the existing `.filtered-off` dimmed style already used
  elsewhere in the same legend) instead of not rendering at all.
- Tradeoff: always communicates the full technique/node-type universe the
  pipeline supports, including T1136.003 (labeled as never-yet-resolved
  rather than implying it doesn't exist) — more honest about the pipeline's
  scope, at the cost of a legend that's sometimes mostly grayed-out on small
  incidents (e.g. `cc278148`-scale incidents with 1 technique present).
- Cost: small, contained. Both `ALL_TECHNIQUES` and `NODE_TYPES` constants
  already exist; the change is swapping the `Set(...)`-derived candidate
  list for the fixed constant and adding a `present ? '' : 'dimmed'` class,
  in the same two `buildLegend()` loops that already exist. No data model or
  extraction-script changes needed either way — this is presentation-layer
  only.

**Not implemented, either option — this needs a decision**, per instruction.

---

## Summary

| item | outcome |
|---|---|
| 1. T1136.003 discrepancy | **Resolved.** No conflict — different denominators (ground-truth-positive count vs. any-technique-resolved count) that coincidentally shared a value. No figures changed. |
| 2. CloudTrail delivery order | **Implemented.** Found and reused the pipeline's own trusted `global_order_index` mechanism; fixed the tie-break AND a separate real pre-existing ordering bug it surfaced (304/304 verified correct, was 4 violations). |
| 3. Key/credential scan | **Stopped after reporting, as instructed.** 1 real Ed25519 private key, 1 real long-term AWS access key ID (`forensiq-dev`), ~120 expired temporary ones, real account ID and source IP, all findings with file paths given. No secret/session material found. Nothing modified — remediation is your call. |
| 4. Legend completeness | **Options written up, not implemented**, per instruction. Recommend making the decision before any further Phase 10 legend work, since it affects both the technique and node-type sections identically. |
