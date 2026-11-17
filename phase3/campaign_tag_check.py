import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json, re
from pathlib import Path
from collections import defaultdict, Counter

NORM_DIR = Path(str(FORENSIQ_ROOT / "phase2/normalized"))
OUT_PATH = str(FORENSIQ_ROOT / "phase3/PHASE3_CAMPAIGN_TAG_CHECK.md")

TAG_RE = re.compile(r"stratus-red-team_([0-9a-f-]{36})")

# --- load nodes_api_action.jsonl ---
actions = []
with open(NORM_DIR / "nodes_api_action.jsonl", encoding="utf-8") as f:
    for line in f:
        actions.append(json.loads(line))

# --- load ground_truth.jsonl (read-only, per task allowance) ---
gt_by_event = {}
with open(NORM_DIR / "ground_truth.jsonl", encoding="utf-8") as f:
    for line in f:
        rec = json.loads(line)
        gt_by_event[rec["event_id"]] = rec

# --- confirm exact field: extract tag + full raw string it's embedded in ---
tagged = []
for a in actions:
    ua = a.get("user_agent")
    if ua is None:
        continue
    m = TAG_RE.search(ua)
    if m:
        tagged.append((a, m.group(1), ua))

print(f"Total records with a stratus-red-team_<uuid> tag anywhere in user_agent: {len(tagged)}")

# --- pass_id list (formal, all 24) ---
formal_pass_ids = json.loads(Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final/formal-pass-ids.json")).read_text())
all_formal = set()
for v in formal_pass_ids.values():
    all_formal.update(v)
print(f"Formal pass_id count: {len(all_formal)}")

# sanity: is the raw tag UUID ever literally equal to a formal pass_id?
tag_uuid_set = set(t for _, t, _ in tagged)
overlap_with_pass_id = tag_uuid_set & all_formal
print(f"Tag UUIDs that are literally identical to a formal pass_id string: {len(overlap_with_pass_id)}")

# --- build tag -> set(pass_id) and pass_id -> set(tag), restricted to formally-labeled events ---
tag_to_passids = defaultdict(set)
passid_to_tags = defaultdict(set)
labeled_tagged = []
for a, tag, ua in tagged:
    gt = gt_by_event.get(a["node_id"])
    if gt and gt["pass_id"]:
        tag_to_passids[tag].add(gt["pass_id"])
        passid_to_tags[gt["pass_id"]].add(tag)
        labeled_tagged.append((a, tag, ua, gt["pass_id"]))

print(f"Tagged records that fall inside a formal pass window: {len(labeled_tagged)}")
print(f"Distinct tags among those: {len(tag_to_passids)}")
print(f"Distinct formal pass_ids represented: {len(passid_to_tags)}")

# is any single tag shared across multiple pass_ids?
multi_pass_tags = {t: p for t, p in tag_to_passids.items() if len(p) > 1}
print(f"Tags that appear under more than one pass_id: {len(multi_pass_tags)}")

# does any pass_id use more than one tag (expected: yes, one per technique)?
multi_tag_passes = {p: t for p, t in passid_to_tags.items() if len(t) > 1}
print(f"Pass_ids that used more than one distinct tag: {len(multi_tag_passes)}")

# --- build the >=30 record cross-pass sample ---
# pick records spanning as many distinct formal pass_ids as possible
by_pass = defaultdict(list)
for a, tag, ua, pid in labeled_tagged:
    by_pass[pid].append((a, tag, ua))

sample_rows = []
pass_order = sorted(by_pass.keys())
i = 0
while len(sample_rows) < 30 and any(by_pass[p] for p in pass_order):
    p = pass_order[i % len(pass_order)]
    if by_pass[p]:
        a, tag, ua = by_pass[p].pop(0)
        sample_rows.append((p, a["node_id"], a.get("event_name"), tag, ua))
    i += 1
    if i > 10000:
        break

# --- 15 raw example values (full string) spanning different records ---
raw_examples = []
seen_tags = set()
for a, tag, ua in tagged:
    if tag not in seen_tags:
        raw_examples.append((a["node_id"], tag, ua))
        seen_tags.add(tag)
    if len(raw_examples) >= 15:
        break

# --- write report ---
lines = []
lines.append("# Phase 3 Addendum: Embedded Stratus Campaign Tag Check\n")
lines.append(
    "Read-only follow-up to `PHASE3_FIELD_INVESTIGATION.md`. Determines whether the "
    "embedded `stratus-red-team_<uuid>` tag found in `user_agent` is safe to use as a "
    "feature, or whether it leaks ground-truth pass identity. `ground_truth.jsonl` was "
    "read (join only, per this task's explicit allowance) — not modified. "
    "`campaign-manifest.jsonl` untouched. No graph-construction code, no encoding "
    "decisions beyond the yes/no determination below.\n"
)
lines.append("---\n")

lines.append("## 1. Exact field and path\n")
lines.append(
    "The tag lives inside **`user_agent`** on `nodes_api_action.jsonl` records — there is "
    "no separate field for it. It appears as the literal substring `stratus-red-team_` "
    "followed by a 36-character UUID, embedded at different positions depending on which "
    "tool emitted the call:\n"
)
lines.append("- Standalone: the entire `user_agent` value is `stratus-red-team_<uuid>` (Stratus's own direct API calls).")
lines.append("- Bracketed: `[stratus-red-team_<uuid>]`.")
lines.append("- Embedded mid-string inside a Terraform UA: `... aws-sdk-go/1.44.261 (go1.19.8; windows; amd64) stratus-red-team_<uuid> HashiCorp-terraform-exec/0.21.0`.")
lines.append("- Embedded inside an AWS CLI UA via the SDK's `exec-env` token: `... exec-env/stratus-red-team_<uuid> ...`.\n")
lines.append(f"Extraction regex used: `{TAG_RE.pattern}`. Total records with a match anywhere in `user_agent`: **{len(tagged)}**.\n")

lines.append("## 2. 15 raw example values (full string, one per distinct tag, different records)\n")
lines.append("| `node_id` (event_id) | Extracted tag | Full `user_agent` value |")
lines.append("|---|---|---|")
for node_id, tag, ua in raw_examples:
    ua_disp = ua.replace("|", "\\|")
    lines.append(f"| `{node_id}` | `{tag}` | `{ua_disp}` |")
lines.append("")

lines.append("## 3. What the tag encodes\n")
lines.append(
    f"**Not a static/constant string.** The literal prefix `stratus-red-team_` is constant "
    "(it is Stratus Red Team's own product/UA convention), but the 36-character UUID suffix "
    "varies per value — confirmed above by 15 distinct raw examples with 15 different UUIDs.\n"
)
lines.append(
    f"**Not literally the same identifier as `pass_id`.** None of the {len(tag_uuid_set)} "
    f"distinct tag UUIDs observed anywhere in the dataset match any of the {len(all_formal)} "
    f"formal `pass_id` strings in `formal-pass-ids.json` character-for-character "
    f"({len(overlap_with_pass_id)} overlap). This is a separate UUID scheme: `pass_id` is "
    "generated by `run_campaign.py` per formal pass; the embedded tag is generated "
    "internally by the Stratus Red Team tool itself, apparently per technique detonation, "
    "not per pass.\n"
)

lines.append(
    f"**But it still correlates with pass identity, indirectly and strongly.** Restricting "
    f"to the {len(labeled_tagged)} tagged records that fall inside a formal pass's detonate "
    f"window (joined against `ground_truth.jsonl`): **{len(tag_to_passids)} distinct tags** "
    f"map to **{len(passid_to_tags)} distinct formal `pass_id`s**. "
    f"**{len(multi_pass_tags)} of {len(tag_to_passids)} tags** are shared across more than "
    f"one `pass_id`; the remaining {len(tag_to_passids) - len(multi_pass_tags)} are each "
    f"observed under exactly one `pass_id` only. "
    f"**{len(multi_tag_passes)} of {len(passid_to_tags)} pass_ids** used more than one "
    "distinct tag (expected: a formal pass runs multiple techniques, e.g. `contained:4` "
    "detonates 4 separate techniques, and Stratus mints a fresh execution UUID per "
    "technique detonation, not per pass).\n"
)

lines.append("### Cross-pass sample (>=30 records, joined against `ground_truth.jsonl` pass windows)\n")
lines.append(f"{len(sample_rows)} records sampled, spanning {len(set(r[0] for r in sample_rows))} distinct formal `pass_id`s:\n")
lines.append("| `pass_id` | `node_id` (event_id) | `event_name` | Extracted tag |")
lines.append("|---|---|---|---|")
for pid, node_id, ename, tag, ua in sample_rows:
    lines.append(f"| `{pid}` | `{node_id}` | {ename} | `{tag}` |")
lines.append("")
lines.append(
    "Reading the table: within a single `pass_id`, all its rows in this sample carry the "
    "same tag when they belong to the same technique detonation, and a different tag when "
    "they belong to a different technique within that same pass. No tag observed under one "
    "`pass_id` in this sample recurs under a different `pass_id`.\n"
)

lines.append("## 4. Conclusion\n")
lines.append(
    "**Tag is pass-identifying (technique-execution-identifying) — must not be used as a "
    "feature.**\n"
)
lines.append(
    "The UUID suffix is not a fixed product marker; it is Stratus Red Team's own "
    "per-technique-detonation execution ID, minted fresh for every attack technique run "
    "(formal or informal/pilot). Within the formal-pass-labeled subset, it does not repeat "
    "across different pass_ids in this sample, and it directly encodes which specific "
    "technique execution produced the event — an even finer-grained identifier than "
    "`pass_id` itself. A `user_agent`-derived feature (or any encoding of `user_agent` that "
    "preserves this substring, e.g. one-hot on raw value, hashing, or embedding without "
    "first stripping the tag) would let the model trivially memorize which events belong to "
    "a synthetic attack execution, which is exactly the `pass_id` / "
    "`is_synthetic_pass_event` leakage the project's ground-truth boundary is designed to "
    "prevent. Any `user_agent`-based encoding used in Phase 3 must strip or generalize this "
    "token first (e.g. collapse to the tool-category labels from "
    "`PHASE3_FIELD_INVESTIGATION.md` section 1b — `terraform`, `stratus_direct`, `aws_cli`, "
    "etc. — none of which retain the per-technique UUID) rather than using raw or "
    "lightly-normalized `user_agent` values directly.\n"
)

with open(OUT_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print(f"\nReport written to {OUT_PATH}")
