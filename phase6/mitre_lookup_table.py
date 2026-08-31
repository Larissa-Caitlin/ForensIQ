"""
ForensIQ — Phase 6: Deterministic MITRE ATT&CK Lookup Table
=============================================================

CONSTRUCTION BOUNDARY (read before editing this table):

This table was built EXCLUSIVELY from Stratus Red Team's public per-technique
documentation (https://stratus-red-team.cloud/attack-techniques/AWS/...) and
AWS's public API/CloudTrail reference. It does NOT cross-reference which
eventNames actually appear in this project's own captured ct-logs-final
incidents, and it was NOT tuned by looking at ct-logs-final at all.

Why this matters: the five Stratus techniques used in this project are a
fixed, known set (see PROJECT memory), and the 24 captured incidents are the
same 24 incidents this table will ultimately be evaluated against. If table
coverage had been built by inspecting which eventNames our own campaign
happened to produce, that would be a softer version of the same "peeking at
held-out data" problem ground_truth_guard.py exists to prevent in Phases 4-5
— just moved from model-training time to table-construction time. A table
built from an attacker's technique behavior in the abstract, and only
*validated* (never *constructed*) against our own ground truth, keeps that
boundary intact.

Practical consequence: this table may have gaps or extra entries relative to
what ct-logs-final actually contains. That is expected and correct — it is
what makes the coverage_validation.py check (run against TRAINING incidents
only, via ground_truth.jsonl) a genuine held-out-style test of an
independently-built table, rather than a self-fulfilling check of a table
that was reverse-engineered from the answer key.

Sourcing, per technique (all public, dated to when this table was written —
re-verify against Stratus's docs if the tool version changes upstream):

  1. aws.initial-access.console-login-without-mfa
     -> stratus-red-team.cloud/attack-techniques/AWS/aws.initial-access.console-login-without-mfa/
     MITRE: Initial Access -> Valid Accounts: Cloud Accounts (T1078.004)

  2. aws.discovery.ec2-enumerate-from-instance
     -> stratus-red-team.cloud/attack-techniques/AWS/aws.discovery.ec2-enumerate-from-instance/
     MITRE: Discovery -> Cloud Infrastructure Discovery (T1580)

  3. aws.credential-access.ec2-steal-instance-credentials
     -> stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.ec2-steal-instance-credentials/
     MITRE: Credential Access -> Unsecured Credentials: Cloud Instance Metadata API (T1552.005)

  4. aws.persistence.iam-create-admin-user
     -> stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-create-admin-user/
     MITRE: Persistence / Privilege Escalation -> Create Account: Cloud Account (T1136.003)

  5. aws.impact.s3-ransomware-individual-deletion
     -> stratus-red-team.cloud/attack-techniques/AWS/aws.impact.s3-ransomware-individual-deletion/
     MITRE: Impact -> Data Destruction (T1485)

NOTE ON DEFENSE EVASION: per the project's locked dataset decisions, Defense
Evasion was deliberately excluded from the Stratus campaign (Stratus's
Defense Evasion coverage targets logging infrastructure itself, e.g.
cloudtrail-stop). This table therefore does not need Defense Evasion
coverage for the 24 captured incidents, but recon/background AWS API noise
unrelated to any of the five techniques will still appear in the graph
(that's expected — see fallback_trigger.py for how unmatched events are
handled, they are NOT forced into one of these five techniques).
"""

from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass(frozen=True)
class TechniqueMapping:
    technique_id: str
    technique_name: str
    tactic: str
    stratus_technique_id: str
    # Optional predicate for disambiguation when eventName alone is
    # insufficient or shared across multiple techniques/tactics.
    # Receives the raw CloudTrail event dict, returns True if this
    # mapping applies to this specific event instance.
    predicate: Optional[Callable[[dict], bool]] = None


def _mfa_not_used(event: dict) -> bool:
    """console-login-without-mfa disambiguator.

    ConsoleLogin fires on every console login, not just unsafe ones.
    additionalEventData.MFAUsed == "No" is the field Stratus's own docs
    identify as the signal (see aws.initial-access.console-login-without-mfa
    docs, additionalEventData.MFAUsed).
    """
    additional = event.get("additionalEventData") or {}
    return additional.get("MFAUsed") == "No"


# Hardcoded, non-configurable per-technique IAM role names, confirmed from
# Stratus Red Team's own public Terraform source (not from our own captured
# incidents -- see the docstring of _via_ssm_on_ec2_role below for the exact
# file citations). Both techniques run under an assumed EC2-instance role,
# but each has its own fixed role name; neither file has a `variable` block,
# so the name cannot be end-user-configured away from these literals.
STRATUS_EC2_STEAL_CREDENTIALS_ROLE = "stratus-red-team-ec2-steal-credentials-role"


def _via_ssm_on_ec2_role(event: dict) -> bool:
    """ec2-steal-instance-credentials disambiguator.

    This technique is executed by running commands over SSM under the
    identity of the EC2 instance role (per Stratus's own documented
    detonation mechanics). The role's NAME, not just its type, is the
    distinguishing signal, because aws.discovery.ec2-enumerate-from-instance
    ALSO runs under an assumed EC2-instance role -- checking
    userIdentity.type == "AssumedRole" alone does not discriminate between
    the two techniques (both are AssumedRole). This was discovered via
    Phase 6 Step 2 coverage validation: after fixing the GetCallerIdentity
    key's resolution-order bug (see that table entry's change-log comment),
    T1552.005 precision was only 0.355 -- 27/31 false positives were
    genuinely AssumedRole GetCallerIdentity calls, just from the WRONG
    technique's role.

    Root cause and fix, confirmed from Stratus's own public GitHub source
    (not from our own captured incidents -- the table's construction
    boundary applies to this refinement exactly as it did to the table's
    original entries):
      - aws.credential-access.ec2-steal-instance-credentials:
        v2/internal/attacktechniques/aws/credential-access/
        ec2-steal-instance-credentials/main.tf -- locals.resource_prefix =
        "stratus-red-team-ec2-steal-credentials" (hardcoded, no variable
        block) -> role name "stratus-red-team-ec2-steal-credentials-role".
      - aws.discovery.ec2-enumerate-from-instance:
        v2/internal/attacktechniques/aws/discovery/
        ec2-enumerate-from-instance/main.tf -- locals.resource_prefix =
        "stratus-red-team-ec2-enumerate" (hardcoded, no variable block) ->
        role name "stratus-red-team-ec2-enumerate-role".
    Both confirmed non-configurable (no `variable` blocks in either file),
    so the exact-match check below is a stable, tool-level fact, not
    something tuned to this campaign's specific outcomes.

    NOTE: SSM eventNames themselves (SendCommand, GetCommandInvocation,
    etc.) remain intentionally NOT hard-mapped -- this predicate only
    disambiguates the GetCallerIdentity key. That's the exact event family
    Phase 5 flagged as label-ambiguous by eventName alone (SSM /
    IAM-persistence family, 45-68% positive rate by name alone); those
    still fall through to RAG fallback by design -- see fallback_trigger.py,
    AMBIGUOUS_EVENT_FAMILIES.
    """
    identity = event.get("userIdentity") or {}
    if identity.get("type") != "AssumedRole":
        return False
    session_issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    role_name = session_issuer.get("userName", "")
    if not role_name:
        # Fallback if sessionIssuer is absent for some reason: parse the
        # role-name segment out of the ARN itself
        # ("arn:...:assumed-role/<role-name>/<session-name>").
        arn_parts = identity.get("arn", "").split("/")
        role_name = arn_parts[1] if len(arn_parts) > 1 else ""
    return role_name == STRATUS_EC2_STEAL_CREDENTIALS_ROLE


# -----------------------------------------------------------------------
# The table itself.
#
# Keyed on (eventSource, eventName) exactly as they appear in raw CloudTrail
# records — NOT on any field from ground_truth.jsonl, pass_id, or
# is_synthetic_pass_event. Multiple TechniqueMapping entries under the same
# key are resolved by EXCLUSIVE SINGLE MATCH: a candidate matches if its
# predicate is None or returns True; if exactly one candidate matches, that
# one is returned; if zero match OR MORE THAN ONE match simultaneously, the
# lookup returns None and the caller routes to the RAG fallback. This means
# an unconditional (predicate=None) entry sharing a key with a conditional
# entry will ALWAYS tie against that entry whenever its predicate succeeds
# -- so a predicate=None fallback only "wins alone" when every other
# candidate under the same key fails. Entries intended as a fallback for
# "the specific predicate above did NOT match" must be written with an
# explicit negated predicate, not predicate=None -- see the GetCallerIdentity
# entry below for the corrected pattern.
#
# CHANGE LOG: this comment previously said resolution was "the first
# predicate that returns True" (ordered-priority semantics). That was
# inaccurate -- the code has always implemented exclusive-single-match
# semantics (see lookup() below), not ordered priority. The mismatch was
# found during Phase 6 Step 2 coverage validation, when it caused
# T1552.005 to be structurally unreachable via the GetCallerIdentity key
# (see that entry's fix below) -- corrected here to describe actual
# behavior, independent of that fix.
# -----------------------------------------------------------------------

LOOKUP_TABLE: dict[tuple[str, str], list[TechniqueMapping]] = {

    # --- 1. Initial Access: console-login-without-mfa -------------------
    ("signin.amazonaws.com", "ConsoleLogin"): [
        TechniqueMapping(
            technique_id="T1078.004",
            technique_name="Valid Accounts: Cloud Accounts",
            tactic="Initial Access",
            stratus_technique_id="aws.initial-access.console-login-without-mfa",
            predicate=_mfa_not_used,
        ),
        # ConsoleLogin events WITH MFA used are legitimate logins, not this
        # technique. No mapping is provided for that case; such events
        # should simply not be flagged as attack-relevant by the HGNN in
        # the first place (this table only runs on already-flagged nodes).
    ],

    # --- 2. Discovery: ec2-enumerate-from-instance -----------------------
    # Full discovery command set per Stratus's documented detonation:
    # sts:GetCallerIdentity, s3:ListBuckets, iam:GetAccountSummary,
    # iam:ListRoles, iam:ListUsers, iam:GetAccountAuthorizationDetails,
    # ec2:DescribeSnapshots, cloudtrail:DescribeTrails, guardduty:ListDetectors
    #
    # These 8 entries (all but GetCallerIdentity, handled separately below)
    # have NO predicate -- eventName/eventSource alone is treated as
    # sufficient, relying on upstream gating (node-classification
    # confidence, and simply not being flagged in the first place) rather
    # than their own logic to avoid confidently mislabeling background
    # traffic. This was a THEORETICAL risk when the table was built (same
    # category as PutObject/T1485's broad entry below). Phase 6 Step 3
    # (run_resolve_technique.py, cross-checked against
    # _inspect_step3_unlabeled_and_wrong.py) turned it into an OBSERVED
    # one: at NODE_CONFIDENCE_FALLBACK_THRESHOLD=0.70, 10 of the 11
    # deterministic resolutions on flagged nodes with NO true attack-pass
    # label at all (confirmed via ground_truth.jsonl's own pass_id field,
    # not merely outside a technique window) were exactly these 5 discovery
    # entries (ListBuckets, GetAccountSummary x2, ListRoles x2,
    # GetAccountAuthorizationDetails x2, ListUsers x2) -- several at high
    # node-classification confidence (up to 0.99). PutObject/T1485's entry,
    # by contrast, was NOT implicated in this same sample (0 occurrences).
    # These 11 nodes are NOT known to be wrong -- there is no ground truth
    # saying they're something else, only an absence of a positive label --
    # but they ARE a concrete, observed instance of the risk this comment
    # originally described only in the abstract. Left unchanged pending a
    # decision on whether these 5 keys need their own disambiguating
    # predicate (none identified yet -- Stratus's docs don't document a
    # distinguishing signal beyond eventName itself for these calls).
    ("s3.amazonaws.com", "ListBuckets"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("iam.amazonaws.com", "GetAccountSummary"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("iam.amazonaws.com", "ListRoles"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("iam.amazonaws.com", "ListUsers"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("iam.amazonaws.com", "GetAccountAuthorizationDetails"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("ec2.amazonaws.com", "DescribeSnapshots"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("cloudtrail.amazonaws.com", "DescribeTrails"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    ("guardduty.amazonaws.com", "ListDetectors"): [
        TechniqueMapping("T1580", "Cloud Infrastructure Discovery", "Discovery",
                          "aws.discovery.ec2-enumerate-from-instance"),
    ],
    # sts:GetCallerIdentity is shared with ec2-steal-instance-credentials
    # (see entry below) — this is the deliberate overlap point.

    # --- 3. Credential Access: ec2-steal-instance-credentials ------------
    ("sts.amazonaws.com", "GetCallerIdentity"): [
        TechniqueMapping(
            technique_id="T1552.005",
            technique_name="Unsecured Credentials: Cloud Instance Metadata API",
            tactic="Credential Access",
            stratus_technique_id="aws.credential-access.ec2-steal-instance-credentials",
            predicate=_via_ssm_on_ec2_role,
        ),
        TechniqueMapping(
            technique_id="T1580",
            technique_name="Cloud Infrastructure Discovery",
            tactic="Discovery",
            stratus_technique_id="aws.discovery.ec2-enumerate-from-instance",
            # FIX (Phase 6 Step 2, post coverage-validation): this was
            # previously predicate=None, intended as "the fallback when the
            # AssumedRole/SSM predicate above doesn't match." That does NOT
            # work under lookup()'s actual exclusive-single-match semantics
            # (see the module comment above the table): predicate=None
            # matches UNCONDITIONALLY, so whenever the T1552.005 entry's
            # predicate succeeded, BOTH entries matched simultaneously and
            # lookup() returned None (ambiguous) instead of the T1552.005
            # entry -- making T1552.005 structurally unreachable through
            # this key regardless of userIdentity content. Confirmed via
            # training-data inspection: 11/11 sampled ambiguous_predicates
            # misses had userIdentity.type == "AssumedRole" (i.e. the
            # T1552.005 predicate was CORRECTLY matching every time) --
            # the predicate's condition was never wrong, only this entry's
            # fallback logic was. Fixed by making the two entries explicitly
            # mutually exclusive: this one now only matches when the
            # AssumedRole/SSM predicate did NOT match.
            predicate=lambda e: not _via_ssm_on_ec2_role(e),
        ),
    ],
    # SSM command-execution events used to run discovery/theft commands on
    # the compromised instance. Stratus's own docs describe this technique
    # as executing "over SSM" under the instance role. Exact SSM eventNames
    # (e.g. SendCommand, GetCommandInvocation) are intentionally NOT hard-
    # mapped here to a single technique: this is precisely the label-
    # ambiguous SSM family Phase 5 already flagged (45-68% positive rate by
    # name alone, shared across ec2-enumerate-from-instance and
    # ec2-steal-instance-credentials). Force-mapping them here would
    # reintroduce, at the lookup-table layer, exactly the ambiguity Phase 5
    # diagnosed at the model layer. They fall through to RAG fallback by
    # design — see fallback_trigger.py.

    # --- 4. Persistence / Privilege Escalation: iam-create-admin-user ----
    ("iam.amazonaws.com", "CreateUser"): [
        TechniqueMapping("T1136.003", "Create Account: Cloud Account",
                          "Persistence", "aws.persistence.iam-create-admin-user"),
    ],
    ("iam.amazonaws.com", "AttachUserPolicy"): [
        TechniqueMapping(
            technique_id="T1136.003",
            technique_name="Create Account: Cloud Account",
            tactic="Persistence",
            stratus_technique_id="aws.persistence.iam-create-admin-user",
            # Per Stratus's docs, the detonation attaches the AWS-managed
            # AdministratorAccess policy specifically. AttachUserPolicy
            # with a different policyArn is not this technique — flag as
            # ambiguous rather than silently mismapping.
            predicate=lambda e: (e.get("requestParameters") or {}).get("policyArn", "").endswith(
                "/AdministratorAccess"
            ),
        ),
    ],

    # --- 5. Impact: s3-ransomware-individual-deletion ---------------------
    ("s3.amazonaws.com", "ListObjectVersions"): [
        TechniqueMapping("T1485", "Data Destruction", "Impact",
                          "aws.impact.s3-ransomware-individual-deletion"),
    ],
    ("s3.amazonaws.com", "DeleteObject"): [
        TechniqueMapping("T1485", "Data Destruction", "Impact",
                          "aws.impact.s3-ransomware-individual-deletion"),
    ],
    ("s3.amazonaws.com", "PutObject"): [
        TechniqueMapping(
            technique_id="T1485",
            technique_name="Data Destruction",
            tactic="Impact",
            stratus_technique_id="aws.impact.s3-ransomware-individual-deletion",
            # Stratus's docs specify this technique uploads a ransom note
            # as its final step. PutObject alone is extremely common
            # benign S3 activity — this entry only applies in the ransom-
            # note context. No cheap predicate distinguishes a ransom note
            # from ordinary uploads at the event level alone, so this
            # entry is deliberately left broad and relies on the RAG
            # fallback / low-confidence routing to catch ordinary PutObject
            # traffic that the HGNN did NOT flag as attack-relevant in the
            # first place (this table only ever runs on already-flagged
            # nodes, which substantially narrows the practical ambiguity).
            predicate=None,
        ),
    ],
}


def lookup(event: dict) -> Optional[TechniqueMapping]:
    """Deterministic lookup: (eventSource, eventName) [+ predicate] -> TechniqueMapping.

    Resolution is EXCLUSIVE SINGLE MATCH, not ordered priority: a candidate
    "matches" if its predicate is None or returns True; the result is
    returned only if EXACTLY ONE candidate matches. Returns None if no
    table entry exists for the key, if the key exists but zero candidates
    matched, or if the key exists and MORE THAN ONE candidate matched
    simultaneously (multiple simultaneous matches under one key must be
    made mutually exclusive by the entries' own predicates -- lookup()
    itself never breaks ties by list order). All of these cases mean
    "route to RAG fallback", handled by the caller (see fallback_trigger.py:
    resolve_technique()).
    """
    key = (event.get("eventSource", ""), event.get("eventName", ""))
    candidates = LOOKUP_TABLE.get(key)
    if not candidates:
        return None

    matched = [
        mapping for mapping in candidates
        if mapping.predicate is None or mapping.predicate(event)
    ]

    if len(matched) == 1:
        return matched[0]

    # Zero matches (all predicates failed) or multiple simultaneous matches
    # (genuinely ambiguous) both fall through to RAG fallback rather than
    # guessing.
    return None
