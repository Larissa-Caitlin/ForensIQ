"""
ForensIQ — Phase 6: RAG Fallback Layer
=========================================

Replaces fallback_trigger.rag_fallback_stub() for the 1,857 flagged
training nodes with fallback_reason in {"known_ambiguous_family",
"no_table_entry", "ambiguous_predicates"} -- i.e. nodes the HGNN IS
confident are attack-relevant (they cleared NODE_CONFIDENCE_FALLBACK_
THRESHOLD), but which mitre_lookup_table.py's deterministic table
couldn't map to a technique.

SCOPE, EXPLICIT: this module is NEVER called for fallback_reason ==
"low_node_confidence" (284 nodes). Those nodes get resolution_path =
"unresolved" and never enter this call chain at all -- see the design
discussion (Phase 6 chat record, pre-build): technique-assignment is a
strictly more specific claim than attack-relevance, so RAG answering
"which technique" cannot retroactively firm up a doubt the HGNN itself
has about relevance. Running RAG on low-confidence nodes would quietly
undo NODE_CONFIDENCE_FALLBACK_THRESHOLD's own stated purpose.

INPUT BOUNDARY: this module's entry point has the SAME signature shape as
mitre_lookup_table.lookup() -- (event: dict, node_classification_
confidence: float) -- and only ever receives the raw CloudTrail event
dict already used throughout Phase 6 (Steps 1-3). It has no import of
ground_truth_guard, no path to ground_truth.jsonl or campaign-
manifest.jsonl content. This is enforced structurally (the raw event dict
never contains pass_id/technique fields to begin with -- those live in
files this module never opens) AND defensively (see
_assert_no_ground_truth_leakage below), per the project's "assert, don't
just filter" convention (same spirit as GroundTruthGuard/HeldOutGuard).

RETRIEVAL CORPUS: the same 5 Stratus techniques already in
mitre_lookup_table.py, sourced from MITRE ATT&CK's own technique pages
plus Stratus's public per-technique docs (same two source types, same
citation discipline as the deterministic table -- see that module's
docstring). NOT built or filtered by looking at which eventNames appear
in our captured incidents. Deliberately narrow (not a broader Cloud
Matrix corpus): the synthetic campaign is closed-world -- every training
incident's events belong to one of these 5 techniques or to none -- so a
broader corpus only risks the LLM picking a technique that's structurally
impossible given the campaign design, unverifiable against campaign-
manifest.jsonl either way.

All 5 technique descriptions are placed directly in-context on every
call (no embedding-based top-k retrieval): the corpus is small enough
(5 short technique write-ups) that a ranking step only adds a failure
mode (a bad rank could exclude the correct technique from context) for
no benefit. An explicit 6th option, "none of these techniques match /
insufficient evidence", is always presented alongside the 5 -- RAG must
be able to correctly abstain on background traffic it was asked about,
not be forced to pick one of 5.

PROMPT/SCHEMA: forces a 6-way structured classification (5 techniques +
explicit no-match) with a required confidence value -- see
build_classification_prompt() and CLASSIFICATION_SCHEMA below. No
free-form text output is accepted as the decision; a short rationale
field is retained for audit only and never used to derive
technique_id/technique_confidence.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])
from typing import Optional

# ==========================================================================
# CONFIDENCE FLOOR -- pre-declared now, before any RAG output exists, so it
# cannot become an after-the-fact-chosen value picked once we can see how
# many events would fall below it. Same discipline as fallback_trigger.py's
# NODE_CONFIDENCE_FALLBACK_THRESHOLD (see that module's docstring for the
# precedent this follows).
#
# Value: 0.70. Placeholder-status: NOT yet tuned -- chosen for symmetry
# with NODE_CONFIDENCE_FALLBACK_THRESHOLD's own bar, not derived from any
# RAG output (none exists yet). Per the same discipline, if this value
# needs adjusting, it may ONLY be adjusted by looking at RAG accuracy/
# abstention behavior on TRAINING incidents (via campaign-manifest.jsonl,
# same oracle as the deterministic table's coverage_validation.py) --
# never against the 5 held-out incidents. Any change must be logged with
# a one-line justification in this file's history.
#
# Candidate sensitivity values to check once real RAG technique_confidence
# output exists (rag_coverage_validation.py): 0.50, 0.60, 0.70, 0.80, 0.90.
# Wider band than the node-confidence gate's 0.60/0.70/0.80 sweep, because
# LLM self-reported/structured-output confidence is a differently-shaped,
# less-precedented signal than the HGNN's sigmoid output -- no prior in
# this project establishes where a reasonable range even sits, so the
# sweep should cover more ground before narrowing.
# ==========================================================================
RAG_TECHNIQUE_CONFIDENCE_FLOOR = 0.70

# The 6 possible RAG classification outcomes: the 5 locked techniques, or
# explicit abstention. No other technique_id may ever be returned by this
# module -- closed-world, matching the synthetic campaign's actual scope.
RAG_TECHNIQUE_IDS = ("T1078.004", "T1580", "T1552.005", "T1136.003", "T1485")
RAG_NO_MATCH = "no_match"  # RAG's own explicit abstention signal, distinct
                            # from "not yet attempted" or "below floor"

# ==========================================================================
# RETRIEVAL CORPUS -- all 5 entries placed directly in-context on every
# call (see module docstring for why no embedding-based retrieval step is
# used). Each entry cites BOTH a Stratus Red Team technique page (exact
# detonation mechanics -- what API calls actually fire) and a MITRE ATT&CK
# technique page (the tactic-level framing), same two source types and
# same per-entry citation discipline as mitre_lookup_table.py's module
# docstring sourcing table. Pulled fresh from both sites for this corpus
# (not copied from mitre_lookup_table.py's docstring, not derived from
# anything observed in ct-logs-final).
# ==========================================================================
TECHNIQUE_CORPUS: dict[str, dict] = {
    "T1078.004": {
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access",
        "stratus_technique_id": "aws.initial-access.console-login-without-mfa",
        "description": (
            "An attacker signs in to the AWS Management Console using valid IAM "
            "user credentials, with multi-factor authentication NOT enabled on "
            "the account. This is a legitimate authentication event, not an "
            "exploit -- the risk is the absence of MFA on an account that has "
            "console access. A successful console login produces a CloudTrail "
            "ConsoleLogin event (eventSource=signin.amazonaws.com) with "
            "additionalEventData.MFAUsed == \"No\" and "
            "responseElements.ConsoleLogin == \"Success\"; the userIdentity "
            "block contains a complete IAM user ARN (failed logins lack this)."
        ),
        "sources": [
            {"claim": "detonation mechanics, real captured CloudTrail trace (single "
                      "signin:ConsoleLogin event)",
             "url": "https://stratus-red-team.cloud/attack-techniques/AWS/aws.initial-access.console-login-without-mfa/"},
            {"claim": "MITRE ATT&CK tactic/technique framing",
             "url": "https://attack.mitre.org/techniques/T1078/004/"},
        ],
    },
    "T1580": {
        "name": "Cloud Infrastructure Discovery",
        "tactic": "Discovery",
        "stratus_technique_id": "aws.discovery.ec2-enumerate-from-instance",
        "description": (
            "An attacker who has compromised an EC2 instance runs a fixed sequence "
            "of 9 read-only discovery API calls, executed OVER SSM (Systems Manager) "
            "command execution, under the instance's own IAM role identity, to "
            "enumerate the account's resources and configuration: "
            "sts:GetCallerIdentity, s3:ListBuckets, iam:GetAccountSummary, "
            "iam:ListRoles, iam:ListUsers, iam:GetAccountAuthorizationDetails, "
            "ec2:DescribeSnapshots, cloudtrail:DescribeTrails, guardduty:ListDetectors. "
            "All calls run under an assumed role named "
            "\"stratus-red-team-ec2-enumerate-role\". "
            "IMPORTANT: because these discovery commands are SSM-delivered, the "
            "underlying ssm:SendCommand / ssm:GetCommandInvocation / "
            "ssm:DescribeInstanceInformation events this generates are shared with "
            "aws.credential-access.ec2-steal-instance-credentials (T1552.005), which "
            "is ALSO SSM-delivered -- an SSM event alone does not distinguish the "
            "two. The reliable distinguishing signals are (a) the assumed-role name "
            "(enumerate-role vs. steal-credentials-role) and (b) the accompanying "
            "non-SSM call pattern: this technique's broad 9-call discovery set, "
            "versus T1552.005's narrower GetCallerIdentity + DescribeInstances pair."
        ),
        "sources": [
            {"claim": "detonation mechanics, SSM delivery, full 9-call discovery list",
             "url": "https://stratus-red-team.cloud/attack-techniques/AWS/aws.discovery.ec2-enumerate-from-instance/"},
            {"claim": "MITRE ATT&CK tactic/technique framing",
             "url": "https://attack.mitre.org/techniques/T1580/"},
            {"claim": "assumed-role name \"stratus-red-team-ec2-enumerate-role\" "
                      "(hardcoded, non-configurable)",
             "url": "https://raw.githubusercontent.com/DataDog/stratus-red-team/main/v2/internal/attacktechniques/aws/discovery/ec2-enumerate-from-instance/main.tf"},
        ],
    },
    "T1552.005": {
        "name": "Unsecured Credentials: Cloud Instance Metadata API",
        "tactic": "Credential Access",
        "stratus_technique_id": "aws.credential-access.ec2-steal-instance-credentials",
        "description": (
            "An attacker who has compromised an EC2 instance steals its IAM role's "
            "temporary credentials via the instance metadata service, then uses them "
            "to make AWS API calls as if from outside the instance -- simulating "
            "credential exfiltration. Detonation runs in two stages, BOTH executed "
            "over SSM (Systems Manager) command execution: (1) an SSM command run on "
            "the instance retrieves the temporary credentials -- this stage generates "
            "ssm:SendCommand, ssm:GetCommandInvocation, and ssm:DescribeInstanceInformation "
            "events; (2) the retrieved credentials are then used to make exactly two "
            "API calls: sts:GetCallerIdentity and ec2:DescribeInstances. All of this "
            "happens under an assumed role named "
            "\"stratus-red-team-ec2-steal-credentials-role\". "
            "IMPORTANT: because stage (1) is SSM-delivered, the ssm:SendCommand / "
            "ssm:GetCommandInvocation / ssm:DescribeInstanceInformation events it "
            "generates are NOT unique to this technique -- aws.discovery."
            "ec2-enumerate-from-instance (T1580) is ALSO SSM-delivered and shares "
            "this exact SSM event footprint. The two techniques are only reliably "
            "distinguished by (a) the assumed-role name in userIdentity "
            "(steal-credentials-role vs. enumerate-role) and (b) which non-SSM calls "
            "follow: exactly GetCallerIdentity + DescribeInstances for THIS technique, "
            "versus the broader 9-call discovery set for T1580. An SSM event alone, "
            "without either of these two signals present in the same context, is "
            "genuinely ambiguous between the two techniques -- and may legitimately "
            "be neither, since SSM is also used for ordinary EC2 instance "
            "administration unrelated to any attack."
        ),
        "sources": [
            {"claim": "detonation mechanics, SSM sequencing, real captured CloudTrail trace",
             "url": "https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.ec2-steal-instance-credentials/"},
            {"claim": "MITRE ATT&CK tactic/technique framing",
             "url": "https://attack.mitre.org/techniques/T1552/005/"},
            {"claim": "assumed-role name \"stratus-red-team-ec2-steal-credentials-role\" "
                      "(hardcoded, non-configurable -- verified in Phase 6's earlier predicate fix)",
             "url": "https://raw.githubusercontent.com/DataDog/stratus-red-team/main/v2/internal/attacktechniques/aws/credential-access/ec2-steal-instance-credentials/main.tf"},
        ],
    },
    "T1136.003": {
        "name": "Create Account: Cloud Account",
        "tactic": "Persistence",
        "stratus_technique_id": "aws.persistence.iam-create-admin-user",
        "description": (
            "An attacker creates a new backdoor IAM user with full "
            "administrative privileges, to maintain long-term persistent "
            "access independent of the originally-compromised identity. Three "
            "sequential API calls: iam:CreateUser (new IAM user), "
            "iam:AttachUserPolicy attaching the AWS-managed AdministratorAccess "
            "policy (arn:aws:iam::aws:policy/AdministratorAccess) specifically "
            "-- attaching a DIFFERENT policy is not this technique -- and "
            "iam:CreateAccessKey to generate programmatic credentials for the "
            "new user."
        ),
        "sources": [
            {"claim": "detonation mechanics, real captured CloudTrail trace (all 3 "
                      "calls, including the exact AdministratorAccess policyArn)",
             "url": "https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-create-admin-user/"},
            {"claim": "MITRE ATT&CK tactic/technique framing",
             "url": "https://attack.mitre.org/techniques/T1136/003/"},
        ],
    },
    # SOURCING NOTE: unlike the other four entries, this technique's Stratus
    # docs page has no "Detonation logs" captured-real-trace section to cross-
    # check against (checked directly, 2026-08-13 -- absent, not overlooked).
    # This description rests on the page's prose alone (unambiguous on direct
    # reading: List -> Delete-one-by-one -> PutObject ransom note, no
    # interleaving), not on a captured trace like T1078.004/T1552.005/
    # T1136.003 have. Comparatively thinner sourcing basis, flagged here so
    # it's visible if this entry is ever implicated in a downstream
    # misclassification -- same practice as mitre_lookup_table.py's
    # discovery-entries no-predicate-risk comment.
    "T1485": {
        "name": "Data Destruction",
        "tactic": "Impact",
        "stratus_technique_id": "aws.impact.s3-ransomware-individual-deletion",
        "description": (
            "An attacker destroys the contents of an S3 bucket to simulate a "
            "ransomware-style impact. The detonation is a single upfront "
            "s3:ListObjectVersions call to enumerate every object and version "
            "in the bucket, followed by sequential s3:DeleteObject calls "
            "deleting each object version one by one (no interleaving -- the "
            "listing happens once, before any deletion), and finally an "
            "s3:PutObject call uploading a ransom note to the bucket as the "
            "last step. Because DeleteObject targets EVERY version "
            "individually, a single bucket's deletion can produce dozens of "
            "DeleteObject calls in rapid succession, often within the same "
            "one-second CloudTrail timestamp resolution."
        ),
        "sources": [
            {"claim": "detonation mechanics (prose description only -- see "
                      "SOURCING NOTE above this entry, no captured-trace section "
                      "exists on this page)",
             "url": "https://stratus-red-team.cloud/attack-techniques/AWS/aws.impact.s3-ransomware-individual-deletion/"},
            {"claim": "MITRE ATT&CK tactic/technique framing",
             "url": "https://attack.mitre.org/techniques/T1485/"},
        ],
    },
}

# The explicit 6th option. Not an implicit "else" branch -- presented to
# the model as a first-class, equally-weighted choice alongside the 5
# techniques, with its own exact wording (used verbatim in the prompt
# template below).
NO_MATCH_OPTION_WORDING = (
    "None of these five techniques match this event, or there is insufficient "
    "evidence in the event fields provided to confidently attribute it to any "
    "of them. This is a valid, expected answer for ordinary background AWS "
    "activity that happens to share an event name with one of the techniques "
    "above without actually being part of it."
)


# ==========================================================================
# PROMPT TEMPLATE + STRUCTURED OUTPUT SCHEMA
#
# Forces the 6-way choice with a required, calibrated-as-possible
# confidence value -- no free-form text decision. RATIONALE is retained
# in the schema for audit/debugging only; technique_id and
# technique_confidence are read exclusively from CLASSIFICATION and
# CONFIDENCE, never inferred from the rationale text.
# ==========================================================================
SYSTEM_PROMPT = (
    "You are classifying a single AWS CloudTrail event against a fixed, closed "
    "set of five known attack techniques. You will be given the event's raw "
    "fields and the five techniques' documented behavior, sourced from public "
    "MITRE ATT&CK and Stratus Red Team documentation. Your job is to decide "
    "whether this event is consistent with exactly one of the five techniques, "
    "or with none of them.\n\n"
    "Rules:\n"
    "- Base your judgment ONLY on the event fields and technique descriptions "
    "provided below. Do not use outside knowledge about this AWS account, this "
    "campaign, or any other context.\n"
    "- Choose \"no_match\" whenever the evidence is ambiguous, insufficient, or "
    "consistent with ordinary background AWS activity. Do not force a match to "
    "avoid choosing no_match -- an honest no_match is the correct answer far "
    "more often than a confident wrong technique.\n"
    "- Your confidence value must reflect your actual uncertainty. A confidence "
    "of 1.0 means you are certain; use the low end of the scale freely when "
    "the evidence is thin.\n"
    "- Respond ONLY in the required structured format."
)

USER_PROMPT_TEMPLATE = """Here are the five candidate techniques:

{technique_block}

6. no_match
{no_match_wording}

Here is the event to classify (raw CloudTrail fields only):

{event_block}

Classify this event as exactly one of: {technique_id_list}, no_match.
Provide your classification, a confidence value from 0.0 to 1.0, and a brief
one-sentence rationale."""

# Fields forwarded from the raw CloudTrail event into the prompt. Deliberately
# the same fields lookup()/resolve_technique() already receive -- nothing
# beyond what's already flowing through the pipeline today. Fields absent on
# a given event are simply omitted (not padded with a placeholder).
EVENT_FIELDS_FOR_PROMPT = (
    "eventName", "eventSource", "eventTime", "awsRegion", "sourceIPAddress",
    "userAgent", "userIdentity", "requestParameters", "responseElements",
    "additionalEventData", "readOnly", "errorCode", "errorMessage", "resources",
)

CLASSIFICATION_SCHEMA = {
    "type": "object",
    "properties": {
        "classification": {
            "type": "string",
            "enum": [*RAG_TECHNIQUE_IDS, RAG_NO_MATCH],
            "description": "Exactly one of the 5 technique_ids or 'no_match'.",
        },
        "confidence": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
            "description": "Calibrated confidence in the classification above.",
        },
        "rationale": {
            "type": "string",
            "description": "One-sentence justification. Audit/debug only -- "
                            "never parsed for the decision itself.",
        },
    },
    "required": ["classification", "confidence", "rationale"],
    "additionalProperties": False,
}


def build_classification_prompt(event: dict) -> tuple[str, str]:
    """Renders the actual (system_prompt, user_prompt) strings for one
    event. Pure string-building, no network/LLM call -- safe to call and
    inspect before any real classification is attempted."""
    def _render_sources(sources):
        return "\n".join(f"   Source ({s['claim']}): {s['url']}" for s in sources)

    technique_block = "\n\n".join(
        f"{i+1}. {tid} -- {info['name']} ({info['tactic']})\n"
        f"   {info['description']}\n"
        f"{_render_sources(info['sources'])}"
        for i, (tid, info) in enumerate(TECHNIQUE_CORPUS.items())
    )
    event_subset = {k: event[k] for k in EVENT_FIELDS_FOR_PROMPT if k in event}
    import json as _json
    event_block = _json.dumps(event_subset, indent=2, default=str)
    user_prompt = USER_PROMPT_TEMPLATE.format(
        technique_block=technique_block,
        no_match_wording=NO_MATCH_OPTION_WORDING,
        event_block=event_block,
        technique_id_list=", ".join(RAG_TECHNIQUE_IDS),
    )
    return SYSTEM_PROMPT, user_prompt


def _assert_no_ground_truth_leakage(event: dict) -> None:
    """Defensive, belt-and-suspenders check -- should be structurally
    unreachable (the raw event dict never contains these fields), but
    asserted explicitly per this project's "assert, don't just filter"
    convention (GroundTruthGuard, HeldOutGuard). Raises loudly rather than
    silently passing through if a future refactor ever accidentally wires
    a richer, label-carrying dict into this function."""
    forbidden_fields = (
        "pass_id", "is_synthetic_pass_event",  # ground_truth.jsonl
        "technique", "technique_start_utc", "technique_end_utc",
        "detonate_start_utc", "detonate_end_utc", "results",  # campaign-manifest.jsonl
    )
    leaked = [f for f in forbidden_fields if f in event]
    assert not leaked, (
        f"GROUND TRUTH BOUNDARY VIOLATION: event dict passed to rag_fallback "
        f"contains field(s) {leaked}, which only exist in ground_truth.jsonl or "
        f"campaign-manifest.jsonl. This function must only ever see the raw "
        f"CloudTrail event dict."
    )


# ==========================================================================
# ACTUAL LLM CALL MECHANISM
#
# Mechanism approved after empirical testing (Phase 6 chat record,
# 2026-08-13): shells out to the `claude` CLI binary itself
# ($CLAUDE_CODE_EXECPATH), in non-interactive structured-output mode, using
# THIS session's already-live authentication -- no anthropic SDK install,
# no separate ANTHROPIC_API_KEY. Verified real (not assumed) before use:
#   - `--json-schema` produces a genuine parsed/validated `structured_output`
#     field matching CLASSIFICATION_SCHEMA's enum/required/type constraints
#     at the API level, not just via prompt instruction.
#   - `--bare` mode (which would strip harness overhead) requires
#     ANTHROPIC_API_KEY specifically and fails without it ("Not logged in")
#     -- confirmed unusable in this environment, not used.
#   - Every call bills against THIS Claude Code session's own usage --
#     stated explicitly, not incidental.
#
# Cost/budget discipline: PER_CALL_MAX_BUDGET_USD is a per-call circuit
# breaker via --max-budget-usd. Batch-level (multi-call) budget ceilings are
# NOT enforced here -- that's the orchestrating batch script's job (it must
# track cumulative spend and stop launching new calls before a ceiling,
# this module only protects a single call from running away).
# ==========================================================================
import hashlib
import json as _json
import os
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

CLAUDE_CLI_PATH = os.environ.get("CLAUDE_CODE_EXECPATH", "claude")
RAG_MODEL = "haiku"
PER_CALL_MAX_BUDGET_USD = 0.20  # circuit breaker; comfortably above the
                                 # ~$0.04-0.07 measured/estimated per-call cost
MAX_RETRIES = 3
CALL_TIMEOUT_SECONDS = 60

CACHE_PATH = Path(str(FORENSIQ_ROOT / "phase6/rag_cache.json"))
FAILURE_LOG_PATH = Path(str(FORENSIQ_ROOT / "phase6/rag_failures.jsonl"))

# Fields excluded from the content-addressed cache key: eventTime (timing
# shouldn't affect classification, and including it would make almost every
# event a cache miss) and userAgent (confirmed from a real event: contains a
# per-detonation-run random UUID, e.g. "stratus-red-team_c09f7b44-...",
# which would prevent ANY cache hit if included -- not a guess, verified
# against the actual demo event's userAgent field).
CACHE_EXCLUDED_FIELDS = {"eventTime", "userAgent"}


def _corpus_fingerprint() -> str:
    """Hash of the CURRENT corpus + prompt template content. Automatically
    invalidates the cache if either changes -- deliberately NOT a manually-
    bumped version string, given today's corpus bug is proof of exactly the
    failure mode a forgotten manual bump would cause."""
    payload = (
        _json.dumps(TECHNIQUE_CORPUS, sort_keys=True)
        + SYSTEM_PROMPT + USER_PROMPT_TEMPLATE + NO_MATCH_OPTION_WORDING
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _cache_key(event: dict) -> str:
    content_fields = {
        k: v for k, v in event.items()
        if k in EVENT_FIELDS_FOR_PROMPT and k not in CACHE_EXCLUDED_FIELDS
    }
    content_hash = hashlib.sha256(
        _json.dumps(content_fields, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    return f"{_corpus_fingerprint()}:{content_hash}"


# ==========================================================================
# BUG FOUND AND FIXED (2026-08-13, during the 193-event intermediate batch's
# real interruption/resume test): _load_cache()/_save_cache() had NO lock
# around their read-modify-write cycle, unlike run_rag_intermediate_batch.py's
# checkpoint file (which was correctly locked from the start). Under
# CONCURRENCY=5, multiple threads could each load a stale snapshot of
# rag_cache.json, make their own real (paid) call, then save -- with the
# LAST writer's snapshot silently clobbering entries other threads had
# already written. Measured impact: the 193-event batch made 119 real
# calls, but only 57 entries survived into rag_cache.json -- roughly half
# of the successfully-computed, already-paid-for results were lost to this
# race, discovered only because a follow-up resume test re-billed for
# nodes that should have been free cache hits. Fixed with _cache_lock
# below: the fast read-check is locked, the slow LLM call happens OUTSIDE
# the lock (so concurrency isn't serialized), and the write re-loads the
# cache under the lock immediately before saving (so it merges with, not
# overwrites, whatever other threads wrote in the meantime). This does not
# eliminate every possible race (two threads can still both miss on a
# brand-new key simultaneously and both pay once) but it eliminates the
# lost-write failure mode, which was the actual observed bug.
# ==========================================================================
_cache_lock = threading.Lock()


def _load_cache() -> dict:
    if CACHE_PATH.exists():
        with open(CACHE_PATH, encoding="utf-8") as f:
            return _json.load(f)
    return {}


def _save_cache(cache: dict) -> None:
    with open(CACHE_PATH, "w", encoding="utf-8") as f:
        _json.dump(cache, f, indent=2)


def _cache_lookup(key: str):
    """Thread-safe cache read. Returns the cached entry dict or None."""
    with _cache_lock:
        cache = _load_cache()
        return cache.get(key)


def _cache_store(key: str, value: dict) -> None:
    """Thread-safe cache write: re-loads immediately before saving so a
    concurrent writer's entry is merged with, not overwritten by, this one."""
    with _cache_lock:
        cache = _load_cache()
        cache[key] = value
        _save_cache(cache)


def _log_failure(key: str, error: str) -> None:
    with open(FAILURE_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(_json.dumps({
            "key": key, "error": str(error),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }) + "\n")


def _call_claude_cli(system_prompt: str, user_prompt: str) -> dict:
    """Exactly one subprocess call attempt. Returns the parsed JSON response
    dict, or raises RuntimeError on non-zero exit / unparseable stdout /
    timeout. No retry logic here -- see _classify_with_retry."""
    cmd = [
        CLAUDE_CLI_PATH, "--print", "--output-format", "json",
        "--model", RAG_MODEL,
        "--system-prompt", system_prompt,
        "--json-schema", _json.dumps(CLASSIFICATION_SCHEMA),
        "--max-budget-usd", str(PER_CALL_MAX_BUDGET_USD),
        user_prompt,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                               timeout=CALL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"claude CLI timed out after {CALL_TIMEOUT_SECONDS}s") from e
    if proc.returncode != 0:
        raise RuntimeError(f"claude CLI exited {proc.returncode}: stderr={proc.stderr[:500]!r}")
    try:
        return _json.loads(proc.stdout)
    except _json.JSONDecodeError as e:
        raise RuntimeError(f"claude CLI stdout not valid JSON: {e}; stdout={proc.stdout[:500]!r}") from e


def _classify_with_retry(event: dict, max_retries: int = MAX_RETRIES) -> dict:
    """Calls _call_claude_cli up to max_retries times (exponential backoff:
    1s, 2s, ...), validating the structured_output on each attempt (real
    classification in the enum, confidence a float in [0,1] -- defensive
    re-check, never trusting the API's schema enforcement blindly). Returns
    the full raw response dict (with "_attempts" added) on success, or
    raises RuntimeError after exhausting retries."""
    last_error = None
    for attempt in range(1, max_retries + 1):
        try:
            response = _call_claude_cli(*build_classification_prompt(event))
            if response.get("is_error"):
                raise RuntimeError(f"API error: {response.get('result')}")
            structured = response.get("structured_output")
            if not structured:
                raise RuntimeError(f"no structured_output in response: {response.get('result')!r}")
            classification = structured.get("classification")
            confidence = structured.get("confidence")
            if classification not in (*RAG_TECHNIQUE_IDS, RAG_NO_MATCH):
                raise RuntimeError(f"classification {classification!r} not in allowed enum")
            if not isinstance(confidence, (int, float)) or not (0.0 <= confidence <= 1.0):
                raise RuntimeError(f"confidence {confidence!r} not a float in [0,1]")
            response["_attempts"] = attempt
            return response
        except Exception as e:
            last_error = e
            if attempt < max_retries:
                time.sleep(2 ** (attempt - 1))
    raise RuntimeError(f"failed after {max_retries} attempts: {last_error}")


def classify_via_rag_detailed(event: dict, node_classification_confidence: float,
                               node_id: str = "") -> dict:
    """Full-detail classification result -- used internally by
    classify_via_rag() and directly by the batch-validation orchestration,
    which needs cost/latency/cache/retry data that the minimal public
    interface below deliberately doesn't expose (per the approved schema:
    MitreMappingResult gets only technique_id + technique_confidence, no
    new rag_outcome field).

    Checks the content-addressed cache FIRST (see _cache_key) -- a cache
    hit costs nothing and makes no call.
    """
    _assert_no_ground_truth_leakage(event)
    key = _cache_key(event)
    cached = _cache_lookup(key)  # thread-safe; see BUG FOUND AND FIXED above
    if cached is not None:
        result = dict(cached)
        result["from_cache"] = True
        return result

    try:
        response = _classify_with_retry(event)
    except Exception as e:
        _log_failure(node_id or key, str(e))
        return {
            "raw_classification": None, "raw_confidence": None, "rationale": None,
            "technique_id": None, "technique_confidence": 0.0,
            "cost_usd": 0.0, "duration_ms": None,
            "cache_creation_tokens": None, "cache_read_tokens": None,
            "attempts": MAX_RETRIES, "error": str(e), "from_cache": False,
        }

    structured = response["structured_output"]
    raw_classification = structured["classification"]
    raw_confidence = float(structured["confidence"])
    technique_id = None if raw_classification == RAG_NO_MATCH else raw_classification
    if technique_id is not None and raw_confidence < RAG_TECHNIQUE_CONFIDENCE_FLOOR:
        technique_id = None  # below floor -- confidence kept, technique_id withheld

    usage = response.get("usage", {})
    result = {
        "raw_classification": raw_classification, "raw_confidence": raw_confidence,
        "rationale": structured.get("rationale"),
        "technique_id": technique_id, "technique_confidence": raw_confidence,
        "cost_usd": response.get("total_cost_usd", 0.0),
        "duration_ms": response.get("duration_ms"),
        "cache_creation_tokens": usage.get("cache_creation_input_tokens"),
        "cache_read_tokens": usage.get("cache_read_input_tokens"),
        "attempts": response.get("_attempts"), "error": None, "from_cache": False,
    }
    _cache_store(key, {k: v for k, v in result.items() if k != "from_cache"})  # thread-safe
    return result


def classify_via_rag(event: dict, node_classification_confidence: float) -> tuple[Optional[str], float]:
    """Single entry point, called only for fallback_reason in
    {"known_ambiguous_family", "no_table_entry", "ambiguous_predicates"}
    (never "low_node_confidence" -- see module docstring).

    Returns (technique_id, technique_confidence):
      - technique_id is one of RAG_TECHNIQUE_IDS if RAG's top choice
        cleared RAG_TECHNIQUE_CONFIDENCE_FLOOR, else None (either RAG
        chose RAG_NO_MATCH, or its top technique choice was below floor,
        or the call failed after MAX_RETRIES attempts -- see
        rag_failures.jsonl to distinguish the latter).
      - technique_confidence is ALWAYS RAG's real, honest confidence for
        its top choice, even when it's below the floor and technique_id
        is None -- never zeroed out on a genuine low-confidence answer,
        never left as a placeholder, and NEVER defaulted to or conflated
        with 1.0 (that value is reserved for a clean deterministic-table
        match, resolve_technique()'s own contract). Exception: a hard
        call failure (exhausted retries) DOES report 0.0, since there is
        no real confidence value to report -- distinguishable from a
        genuine low score via rag_failures.jsonl.
    """
    detail = classify_via_rag_detailed(event, node_classification_confidence)
    return detail["technique_id"], detail["technique_confidence"]
