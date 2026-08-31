# Phase 3 Addendum: `is_synthetic_target` Check

Read-only follow-up feeding the pending EC2Instance/S3Bucket feature-scope decision.
`ground_truth.jsonl` and `campaign-manifest.jsonl` read only for the cross-reference in
step 3, not modified. No graph-construction code, no encoding decision made here.

---

## 1. Source of `is_synthetic_target`

Grepped `D:\forensiq\phase2\normalize.py` for `is_synthetic_target`: **3 matches total,
all dataclass field declarations, zero assignments anywhere else in the file.**

```
119:    is_synthetic_target: bool = False   # IAMPrincipal
152:    is_synthetic_target: bool = False   # EC2Instance
164:    is_synthetic_target: bool = False   # S3Bucket
```

There is no line anywhere in `normalize()` (or elsewhere in the file) that ever sets
`is_synthetic_target = True`, on any of the three dataclasses that carry it. It is a
dataclass default that is never overridden during node construction — the field is
**dead code**: declared, present in every output record, but never wired to any
computation.

## 2. Distribution

| Node type | Total records | `True` | `False` |
|---|---|---|---|
| EC2 Instance | 61 | 0 | 61 |
| S3 Bucket | 15 | 0 | 15 |
| IAM Principal (same dead field, checked for context) | 156 | 0 | 156 |

**100% `False` across all 232 records that carry this field. Zero variance.**

## 3. Cross-reference against `ground_truth.jsonl` / `campaign-manifest.jsonl`

Since `is_synthetic_target` is constant (always `False`), there is no `True` bucket to
correlate against anything — by definition a zero-variance field cannot correlate with
any other variable. But the underlying question the field's name implies — *do
attack-tooling-provisioned/targeted resources actually exist among these 61 EC2
instances and 15 S3 buckets?* — is answerable independently, via `TARGETS` edges in
`edges.jsonl` joined against `ground_truth.jsonl`'s `is_synthetic_pass_event` label:

| Node type | Total | Targeted by any action | Targeted by a **formal-pass** action |
|---|---|---|---|
| EC2 Instance | 61 | 61 | **35** |
| S3 Bucket | 15 | 15 | **7** |

Real attack-provenance signal genuinely exists in the graph: 35 of 61 EC2 instances and
7 of 15 S3 buckets are targeted by at least one formal-pass (ground-truth-positive)
action. **None of that is reflected in `is_synthetic_target`** — the field is `False`
for all 61 and all 15 regardless of this split. The actual provenance signal lives in
the `TARGETS` edge structure joined against `ground_truth.jsonl`, which is correctly
walled off from feature extraction per the project's hard ground-truth boundary — it is
not, and must not be, duplicated into a node attribute.

## 4. Conclusion

**`is_synthetic_target` encodes something structurally unrelated to attack-vs-real
distinction — technically safe to use as a feature, with a caveat: it is safe only
because it is dead, constant, zero-information code, not because it was validated as a
meaningful non-leaking signal.**

The name suggests it was intended to mark attack-tooling-provisioned resources, and
such resources demonstrably exist (35/61 EC2 instances, 7/15 S3 buckets, per the
ground-truth cross-reference above) — but the field was never actually wired to that
logic in `normalize.py`. Including it in EC2Instance/S3Bucket features would add a
one-hot column with a single category (`False`) and zero variance across all 76
records: harmless (no leak, since it carries no information at all), but also
contributes nothing. Dropping it is equally safe and slightly cleaner, since a
constant column adds width without signal. This is not a meaningful choice either way —
flagging it back to the EC2/S3 scope decision as a non-blocking detail, not a reason to
prefer one option over the other.
