import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json
from collections import Counter, defaultdict

NORMALIZED_DIR = str(FORENSIQ_ROOT / "phase2/normalized")
OUT_PATH = str(FORENSIQ_ROOT / "phase3/PHASE3_CARDINALITY_REPORT.md")

NODE_FILES = [
    ("IAM Principal", "nodes_iam_principal.jsonl"),
    ("Session", "nodes_session.jsonl"),
    ("EC2 Instance", "nodes_ec2_instance.jsonl"),
    ("S3 Bucket", "nodes_s3_bucket.jsonl"),
    ("API Action", "nodes_api_action.jsonl"),
]

# Fields excluded from the categorical/string table as obvious free-text or
# ID fields (identifying, near-unique-per-record, not meaningful for
# one-hot/embedding cardinality decisions). Explicit, not inferred silently.
ID_OR_FREETEXT_FIELDS = {
    "node_id", "arn", "account_id", "principal_arn", "raw_event_ref",
    "request_id", "name", "iam_instance_profile_arn", "vpc_id", "subnet_id",
}

# Timestamp fields — listed in the field inventory but excluded from the
# categorical table (not categorical data).
TIMESTAMP_FIELD_SUFFIXES = ("_utc",)

# Fields that are list/set-valued rather than scalar — handled separately,
# not forced into the scalar top-15 table.
LIST_VALUED_FIELDS = {"access_key_ids"}


def load_records(path):
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def is_timestamp_field(field_name):
    return any(field_name.endswith(suf) for suf in TIMESTAMP_FIELD_SUFFIXES)


def analyze_node_type(label, filename):
    path = f"{NORMALIZED_DIR}\\{filename}"
    records = load_records(path)
    n = len(records)

    # 1. union of all field names across records
    all_fields = set()
    for r in records:
        all_fields.update(r.keys())
    all_fields_set = all_fields
    all_fields = sorted(all_fields)

    lines = []
    lines.append(f"## {label}\n")
    lines.append(f"**File:** `{filename}`  \n**Record count:** {n}\n")
    lines.append(f"**All fields present (union across records):** {', '.join(f'`{f}`' for f in all_fields)}\n")

    # list-valued fields handled separately
    for field_name in sorted(LIST_VALUED_FIELDS & all_fields_set):
        lengths = Counter()
        total_distinct_values = set()
        null_count = 0
        for r in records:
            v = r.get(field_name)
            if v is None:
                null_count += 1
                continue
            lengths[len(v)] += 1
            total_distinct_values.update(v)
        lines.append(f"\n**List-valued field `{field_name}`** (handled separately, not a scalar categorical):\n")
        lines.append(f"- Records with null/missing: {null_count}")
        lines.append(f"- Distribution of list length: {dict(sorted(lengths.items()))}")
        lines.append(f"- Total distinct values across all records: {len(total_distinct_values)}\n")

    # categorical/string fields: everything except ID/free-text and timestamps
    # and list-valued fields
    categorical_fields = [
        f for f in all_fields
        if f not in ID_OR_FREETEXT_FIELDS
        and not is_timestamp_field(f)
        and f not in LIST_VALUED_FIELDS
    ]

    lines.append(f"\n**Categorical/string fields analyzed:** {', '.join(f'`{f}`' for f in categorical_fields)}")
    excluded = [f for f in all_fields if f not in categorical_fields and f not in LIST_VALUED_FIELDS]
    lines.append(f"**Excluded (ID/free-text/timestamp):** {', '.join(f'`{f}`' for f in excluded)}\n")

    high_cardinality_flags = []

    for field_name in categorical_fields:
        values = []
        null_count = 0
        for r in records:
            v = r.get(field_name)
            if v is None:
                null_count += 1
            else:
                values.append(v)
        counter = Counter(values)
        distinct_count = len(counter)

        lines.append(f"\n### `{field_name}`\n")
        lines.append(f"- Distinct values: {distinct_count}")
        lines.append(f"- Null/missing: {null_count} / {n}")
        if distinct_count > 50:
            high_cardinality_flags.append(field_name)
            lines.append(f"- **FLAGGED: distinct count > 50 (embedding candidate, not one-hot)**")

        lines.append(f"\n| Value | Count |")
        lines.append(f"|---|---|")
        for val, cnt in counter.most_common(15):
            val_display = str(val)
            if len(val_display) > 60:
                val_display = val_display[:57] + "..."
            lines.append(f"| `{val_display}` | {cnt} |")

    if high_cardinality_flags:
        lines.append(f"\n**High-cardinality fields (>50 distinct) in {label}:** "
                      f"{', '.join(f'`{f}`' for f in high_cardinality_flags)}\n")
    else:
        lines.append(f"\n**No fields exceeded the 50-distinct-value threshold in {label}.**\n")

    return "\n".join(lines), records


report_sections = []
api_action_records = None

for label, filename in NODE_FILES:
    section, records = analyze_node_type(label, filename)
    report_sections.append(section)
    if label == "API Action":
        api_action_records = records

# Item 4: separate deep-dive on API Action event_name / event_source
lines = ["## API Action deep-dive: `event_name` and `event_source`\n"]
for field_name in ("event_name", "event_source"):
    values = [r.get(field_name) for r in api_action_records if r.get(field_name)]
    null_count = sum(1 for r in api_action_records if not r.get(field_name))
    counter = Counter(values)
    lines.append(f"### `{field_name}`\n")
    lines.append(f"- Distinct values: {len(counter)}")
    lines.append(f"- Null/missing/empty: {null_count} / {len(api_action_records)}")
    lines.append(f"\n| Value | Count |")
    lines.append(f"|---|---|")
    for val, cnt in counter.most_common(15):
        lines.append(f"| `{val}` | {cnt} |")
    lines.append("")
api_action_deep_dive = "\n".join(lines)

with open(OUT_PATH, "w", encoding="utf-8") as f:
    f.write("# Phase 3 Cardinality Report\n\n")
    f.write("Data inspection only — no encoding decisions or graph-construction code. "
            "Source: `phase2\\normalized\\` node JSONL files only "
            "(`ground_truth.jsonl` and `campaign-manifest.jsonl` not touched).\n\n")
    f.write("---\n\n")
    f.write("\n\n---\n\n".join(report_sections))
    f.write("\n\n---\n\n")
    f.write(api_action_deep_dive)

print(f"Report written to {OUT_PATH}")
print(f"Report length: {sum(len(s) for s in report_sections)} chars (sections only)")
