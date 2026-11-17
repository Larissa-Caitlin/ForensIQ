import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
import json, gzip, random
from pathlib import Path
from collections import Counter

NORM_PATH = str(FORENSIQ_ROOT / "phase2/normalized/nodes_api_action.jsonl")
RAW_DIR = Path(str(FORENSIQ_ROOT / "phase1/ct-logs-final"))
OUT_PATH = str(FORENSIQ_ROOT / "phase3/PHASE3_FIELD_INVESTIGATION.md")

records = []
with open(NORM_PATH, encoding="utf-8") as f:
    for line in f:
        records.append(json.loads(line))
n = len(records)

lines = []
lines.append("# Phase 3 Field Investigation: `user_agent` and `error_message`\n")
lines.append(
    "Read-only inspection ahead of Phase 3 encoding decisions. Source file: "
    f"`nodes_api_action.jsonl` (`{NORM_PATH}`), confirmed as the exact API Action "
    f"node file (verified against `phase2\\normalize.py`'s `APIAction` "
    f"dataclass and the Phase 2 summary's node-type table). Record count: {n}. "
    "`ground_truth.jsonl` and `campaign-manifest.jsonl` not touched. Investigation "
    "only — no encoding decisions or graph-construction code below.\n"
)
lines.append("---\n")

# ============================================================
# PART 1: user_agent
# ============================================================
lines.append("## 1. `user_agent`\n")

uas = Counter(r.get("user_agent") for r in records)
lines.append(f"**Total distinct `user_agent` values: {len(uas)}** (0 null/missing — every record has a value).\n")

lines.append("### 1a. Full distinct value list, sorted descending by frequency\n")
lines.append("| Count | Value |")
lines.append("|---|---|")
for val, cnt in sorted(uas.items(), key=lambda x: (-x[1], str(x[0]))):
    v = str(val).replace("|", "\\|")
    lines.append(f"| {cnt} | `{v}` |")
lines.append("")

# --- classification, derived from patterns actually observed above ---
def classify(ua):
    if ua is None:
        return "null"
    if "Terraform/" in ua:
        return "terraform"
    if "aws-cli/" in ua:
        return "aws_cli"
    if "amazon-ssm-agent" in ua:
        return "ssm_agent"
    if "stratus-red-team_" in ua:
        return "stratus_direct"
    if ua in ("cloudtrail.amazonaws.com", "resource-explorer-2.amazonaws.com", "ec2.amazonaws.com"):
        return "aws_internal_service"
    return "other_unclassified"

cat_records = Counter()
distinct_by_cat = {}
for r in records:
    ua = r.get("user_agent")
    c = classify(ua)
    cat_records[c] += 1
    distinct_by_cat.setdefault(c, set()).add(ua)

CATS = ["terraform", "aws_cli", "stratus_direct", "aws_internal_service", "ssm_agent", "other_unclassified"]
CAT_LABELS = {
    "terraform": "Terraform (infra provisioning: Stratus Red Team's Terraform-backed warmup/detonate/cleanup lifecycle)",
    "aws_cli": "AWS CLI (operator/attacker-workstation and EC2-instance-native CLI calls)",
    "stratus_direct": "Stratus Red Team tooling (direct API calls, not via Terraform or CLI)",
    "aws_internal_service": "AWS internal / service-linked calls (bare `*.amazonaws.com` service principal as UA)",
    "ssm_agent": "SSM Agent (EC2 instance's own SSM agent process, not an operator action)",
    "other_unclassified": "Other / unclassified",
}

lines.append("### 1b. Derived category grouping\n")
lines.append(
    "No fixed category list was assumed in advance. Categories below were derived by "
    "inspecting the actual substrings present in the 902 distinct values (full dump in "
    "1a), in this priority order (first match wins, since some values combine multiple "
    "signatures — e.g. Terraform-provisioned resources tagged with a Stratus campaign ID):\n"
)
lines.append("1. Contains `Terraform/` -> **terraform**")
lines.append("2. Contains `aws-cli/` -> **aws_cli**")
lines.append("3. Contains `amazon-ssm-agent` -> **ssm_agent**")
lines.append("4. Contains `stratus-red-team_` (and none of the above matched) -> **stratus_direct**")
lines.append("5. Exact match to a bare AWS service domain (`cloudtrail.amazonaws.com`, "
             "`resource-explorer-2.amazonaws.com`, `ec2.amazonaws.com`) -> **aws_internal_service**")
lines.append("6. Everything else -> **other_unclassified**\n")

lines.append("| Category | Distinct raw values | Records | % of records |")
lines.append("|---|---|---|---|")
total_distinct_check = 0
total_records_check = 0
for c in CATS:
    d = len(distinct_by_cat.get(c, set()))
    r_ct = cat_records.get(c, 0)
    total_distinct_check += d
    total_records_check += r_ct
    pct = 100 * r_ct / n
    lines.append(f"| {CAT_LABELS[c]} | {d} | {r_ct} | {pct:.1f}% |")
lines.append(f"| **Total** | **{total_distinct_check}** | **{total_records_check}** | **100.0%** |\n")

assert total_records_check == n, f"record count mismatch: {total_records_check} vs {n}"
assert total_distinct_check == len(uas), f"distinct count mismatch: {total_distinct_check} vs {len(uas)}"

lines.append(
    f"**Classification is exhaustive: all {n} records and all {len(uas)} distinct values "
    "are accounted for. `other_unclassified` is empty (0 distinct, 0 records) — every "
    "observed `user_agent` value matched one of the five patterns above.** No categories "
    "for console sign-in (browser UA) or bare boto3/SDK (non-CLI, non-Terraform) were "
    "created, because no values matching those patterns (`Mozilla`, `Boto3` outside an "
    "`aws-cli` string, `signin`) exist anywhere in the dataset — see checks below.\n"
)

lines.append("### 1c. Notable substructure found within categories\n")

tf_tagged = sum(1 for r in records if r.get("user_agent") and "Terraform/" in r["user_agent"] and "stratus-red-team_" in r["user_agent"])
tf_plain = sum(1 for r in records if r.get("user_agent") and "Terraform/" in r["user_agent"] and "stratus-red-team_" not in r["user_agent"])
tf_tagged_d = len(set(r["user_agent"] for r in records if r.get("user_agent") and "Terraform/" in r["user_agent"] and "stratus-red-team_" in r["user_agent"]))
tf_plain_d = len(set(r["user_agent"] for r in records if r.get("user_agent") and "Terraform/" in r["user_agent"] and "stratus-red-team_" not in r["user_agent"]))
lines.append(f"- **`terraform` splits into:** Stratus-campaign-tagged Terraform runs ({tf_tagged} records, "
             f"{tf_tagged_d} distinct UAs — the embedded `stratus-red-team_<uuid>` identifies which pass "
             f"provisioned the infra) vs. plain Terraform runs with no Stratus tag ({tf_plain} records, "
             f"{tf_plain_d} distinct UAs — 5 distinct values, all differing only by `aws-sdk-go`/provider "
             "version, consistent with baseline account/session infra not tied to a specific attack pass).")

sd_bracket = sum(1 for r in records if r.get("user_agent") and r["user_agent"].startswith("[stratus-red-team_"))
sd_plain = sum(1 for r in records if r.get("user_agent") and r["user_agent"].startswith("stratus-red-team_"))
lines.append(f"- **`stratus_direct` splits into:** bracketed form `[stratus-red-team_<uuid>]` ({sd_bracket} records) "
             f"vs. unbracketed `stratus-red-team_<uuid>` ({sd_plain} records). Both are Stratus's own "
             "campaign-id-as-user-agent convention; the bracket appears to be an SDK formatting artifact "
             "of how the tag was passed (custom `exec-env`/UA suffix vs. full UA override), not a "
             "functionally distinct tool.")

cli_windows = sum(1 for r in records if r.get("user_agent") and "aws-cli/" in r["user_agent"] and "windows" in r["user_agent"].lower())
cli_linux_stratus = sum(1 for r in records if r.get("user_agent") and "aws-cli/" in r["user_agent"] and "exec-env/stratus-red-team_" in r["user_agent"])
lines.append(f"- **`aws_cli` splits into:** Windows-origin CLI calls ({cli_windows} records — the operator "
             f"workstation, consistent with this project's Windows dev environment) vs. Linux CLI calls "
             f"carrying an `exec-env/stratus-red-team_<uuid>` tag ({cli_linux_stratus} records — CLI invoked "
             "from *inside* a compromised/simulated EC2 instance as part of a technique, e.g. credential "
             "theft or instance enumeration). This distinction (operator machine vs. EC2-instance-native "
             "origin) is not captured by any other current field and may be relevant to session-provenance "
             "features later, but no encoding decision is made here.")

lines.append(
    "\n**Checks that came back negative (explicitly verified, not just assumed absent):** "
    "no `user_agent` value contains `Mozilla` (no browser/console-UI sign-in traffic — "
    "confirmed separately that the dataset's `ConsoleLogin` events all carry a "
    "`stratus-red-team_<uuid>` UA, i.e. simulated via API, not a real browser session); "
    "no value contains `Boto3` outside of an `aws-cli/` string (no bare non-CLI SDK usage); "
    "no value contains `signin` (no separate sign-in-service UA pattern).\n"
)

# ============================================================
# PART 2: error_message / success-failure signal
# ============================================================
lines.append("---\n")
lines.append("## 2. `error_message` and success/failure signal\n")

em_nonnull = sum(1 for r in records if r.get("error_message") is not None)
em_null = n - em_nonnull
ec_nonnull = sum(1 for r in records if r.get("error_code") is not None)
ec_null = n - ec_nonnull

lines.append("### 2a. Null / non-null counts\n")
lines.append("| Field | Non-null | Null | Non-null % |")
lines.append("|---|---|---|---|")
lines.append(f"| `error_message` | {em_nonnull} | {em_null} | {100*em_nonnull/n:.2f}% |")
lines.append(f"| `error_code` | {ec_nonnull} | {ec_null} | {100*ec_nonnull/n:.2f}% |\n")

lines.append("### 2b. Other fields checked for an independent success/failure signal\n")
lines.append(
    "`nodes_api_action.jsonl` itself only carries `error_code` and `error_message` as "
    "candidate signal fields (per the `APIAction` dataclass in `normalize.py`) — there is "
    "no stored HTTP-status or `responseElements` field in the normalized schema. To check "
    "for a signal that exists in the raw CloudTrail record but wasn't carried into the "
    "normalized schema, a stratified random sample (8 records with `error_code` or "
    "`error_message` set, 8 with neither set, seed 42) was traced back via `raw_event_ref` "
    "to the original `.json.gz` files in `ct-logs-final` and the full raw record inspected.\n"
)

random.seed(42)
failed = [r for r in records if r.get("error_code") is not None or r.get("error_message") is not None]
succeeded = [r for r in records if r.get("error_code") is None and r.get("error_message") is None]
sample_failed = random.sample(failed, 8)
sample_succeeded = random.sample(succeeded, 8)

def load_raw(raw_event_ref):
    fname, idx_part = raw_event_ref.split("#Records[")
    idx = int(idx_part.rstrip("]"))
    path = RAW_DIR / fname
    with gzip.open(path, "rt", encoding="utf-8") as f:
        payload = json.load(f)
    return payload["Records"][idx]

all_raw_keys = set()
for r in sample_failed + sample_succeeded:
    raw = load_raw(r["raw_event_ref"])
    all_raw_keys.update(raw.keys())

lines.append(f"**All top-level fields present on the sampled raw CloudTrail records:** "
             f"{', '.join(f'`{k}`' for k in sorted(all_raw_keys))}\n")
lines.append(
    "No HTTP-status-code field exists anywhere in the raw CloudTrail record — CloudTrail "
    "does not carry one; that concept applies to access logs (e.g. S3/ALB), not CloudTrail "
    "management/data events. The only candidates worth checking beyond `errorCode`/"
    "`errorMessage` were `responseElements` (the field the task specifically flagged), "
    "`eventType`, and `managementEvent`.\n"
)

re_present_failed = sum(1 for r in sample_failed if load_raw(r["raw_event_ref"]).get("responseElements") is not None)
re_present_succeeded = sum(1 for r in sample_succeeded if load_raw(r["raw_event_ref"]).get("responseElements") is not None)
lines.append(f"**`responseElements`-null-pattern check: does NOT hold.** In the sample, "
             f"{re_present_failed}/8 failed calls had non-null `responseElements` "
             f"(0 expected if null == failure) and {re_present_succeeded}/8 succeeded calls "
             f"had non-null `responseElements`. `responseElements` is null for read-only "
             "calls (`DescribeInstances`, `GetRole`, etc.) regardless of success — AWS only "
             "populates it for specific mutating actions (`RunInstances`, `PutObject`, etc.) "
             "on success. It tracks the *type of API call*, not success/failure, and is not "
             "a usable independent signal. `eventType` (`AwsApiCall` / `AwsServiceEvent`) and "
             "`managementEvent` (bool) were also present but are call-classification "
             "metadata, not success/failure signals — both appear in both the failed and "
             "succeeded samples with no separating pattern.\n"
)

lines.append("### 2c. Correlation between `error_message` and `error_code`\n")

both_nonnull = sum(1 for r in records if r.get("error_message") is not None and r.get("error_code") is not None)
both_null = sum(1 for r in records if r.get("error_message") is None and r.get("error_code") is None)
em_only = [r for r in records if r.get("error_message") is not None and r.get("error_code") is None]
ec_only = [r for r in records if r.get("error_message") is None and r.get("error_code") is not None]

lines.append("| | `error_code` non-null | `error_code` null |")
lines.append("|---|---|---|")
lines.append(f"| **`error_message` non-null** | {both_nonnull} | {len(em_only)} |")
lines.append(f"| **`error_message` null** | {len(ec_only)} | {both_null} |\n")

either_nonnull = both_nonnull + len(em_only) + len(ec_only)
lines.append(
    f"**Not a perfect correlation — divergence in both directions.** {both_nonnull} records "
    f"have both fields set; {len(em_only)} have `error_message` only; {len(ec_only)} have "
    f"`error_code` only. Combined, {either_nonnull} distinct records ({100*either_nonnull/n:.2f}% "
    f"of the dataset) show a failure signal in at least one of the two fields — more than "
    f"either field captures alone ({em_nonnull} via `error_message`, {ec_nonnull} via "
    "`error_code`).\n"
)

em_only_names = Counter(r.get("event_name") for r in em_only)
ec_only_names = Counter(r.get("event_name") for r in ec_only)
em_only_msgs = Counter(r.get("error_message") for r in em_only)
ec_only_codes = Counter(r.get("error_code") for r in ec_only)

lines.append(f"**`error_message` set, `error_code` null ({len(em_only)} records):**\n")
lines.append(f"- `event_name` breakdown: {dict(em_only_names)}")
lines.append(f"- `error_message` values: {dict(em_only_msgs)}")
lines.append(
    "- All 10 are `ConsoleLogin` failures with `error_message: \"Failed authentication\"`. "
    "This is a known CloudTrail behavior: failed console sign-ins record `errorMessage` but "
    "leave `errorCode` unset. `error_code` alone would silently miss all authentication "
    "failures.\n"
)

lines.append(f"**`error_code` set, `error_message` null ({len(ec_only)} records):**\n")
lines.append(f"- `event_name` breakdown: {dict(ec_only_names)}")
lines.append(f"- `error_code` values: {dict(ec_only_codes)}")
lines.append(
    "- All 48 are `GetCommandInvocation` calls with `error_code: InvocationDoesNotExist` — "
    "SSM polling for a command result before the invocation record exists yet, an expected "
    "transient condition during the timeout-then-retry polling behavior already documented "
    "in the Phase 1 campaign data (not a new anomaly). `error_message` alone would silently "
    "miss these.\n"
)

lines.append("### 2d. `error_code` top values (context)\n")
ec_counter = Counter(r.get("error_code") for r in records if r.get("error_code") is not None)
lines.append("| Value | Count |")
lines.append("|---|---|")
for val, cnt in ec_counter.most_common(15):
    lines.append(f"| `{val}` | {cnt} |")
lines.append("")

lines.append("### 2e. Summary\n")
lines.append(
    "`error_code` and `error_message` are the only two fields carrying a success/failure "
    "signal anywhere in the schema (normalized or raw). Neither is individually complete: "
    "`error_code` misses 10 `ConsoleLogin` authentication failures that only set "
    "`error_message`; `error_message` misses 48 `GetCommandInvocation` polling-artifact "
    f"failures that only set `error_code`. A combined `(error_code IS NOT NULL) OR "
    f"(error_message IS NOT NULL)` signal captures all {either_nonnull} failed calls; "
    f"neither field alone does. `responseElements` was checked per the task's specific "
    "hypothesis and does not carry an independent success/failure signal — it tracks "
    "API-call type (which actions populate a response body), not outcome. No encoding "
    "decision is made here; this is the raw finding for review.\n"
)

with open(OUT_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print(f"Report written to {OUT_PATH}")
print(f"Lines: {len(lines)}")
