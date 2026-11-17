"""
ForensIQ Phase 1 - simulated attack campaign runner.

Runs a Stratus Red Team technique chain as one or more sequential "passes",
with a random 1-5 minute dwell delay between each technique within a pass to
simulate realistic attacker behavior. Each technique runs its full
warmup -> detonate -> cleanup lifecycle before the next one starts (keeps
blast radius / cost contained - no resources from multiple techniques exist
simultaneously).

The chain length is controlled by --incident-type:
  full       - all 5 steps (initial access -> discovery -> credential access
               -> persistence -> impact)
  contained  - steps 1-4, skips the S3 ransomware / impact step
  recon      - steps 1-2 only (console login, EC2 enumeration)

--count runs that many passes of the given incident_type in sequence, with a
random 2-5 minute delay between passes (separate from, and in addition to,
the 1-5 minute dwell delay between techniques within a pass). Each pass gets
its own pass_id.

Writes one JSON-line manifest record per lifecycle event (pass start/end,
technique start/end, warmup/detonate/cleanup start/end, dwell delays) to
MANIFEST_PATH, tagged with both pass_id and incident_type so passes can be
grouped/filtered by type later. Detonate windows can be correlated against
CloudTrail afterward the same way prior single-technique runs were.

Uses the 'default' AWS profile (maps to the forensiq-dev IAM user in this
account - see calibration-log.txt) and ap-south-1, matching every prior run
in this project. Requires SSM / IAM / EC2 / S3 permissions already granted
to forensiq-dev during Phase 1 calibration.

Usage:
    python run_campaign.py --incident-type full --count 9
    python run_campaign.py --incident-type contained --count 10
    python run_campaign.py --incident-type recon --count 8

    # Auto-chain multiple types in one run, with a shared hard deadline:
    python run_campaign.py --chain-plan "full:8,contained:10,recon:8" \\
        --stop-by-utc 2026-08-10T09:05:00Z

--stop-by-utc applies to every pass in the chain, across type boundaries -
the deadline is checked immediately before each pass would start (whether
continuing the current type's count or starting the next type). A
'type_complete' manifest event is logged after each type finishes (in full,
or cut short by the deadline), so progress can be read from the manifest
without waiting for the whole chain to finish.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[1])

import argparse
import json
import os
import random
import subprocess
import time
import uuid
from datetime import datetime, timezone

STRATUS_BIN = r"D:\tools\gopath\bin\stratus.exe"
MANIFEST_PATH = str(FORENSIQ_ROOT / "phase1/campaign-manifest.jsonl")

ALL_TECHNIQUES = [
    "aws.initial-access.console-login-without-mfa",
    "aws.discovery.ec2-enumerate-from-instance",
    "aws.credential-access.ec2-steal-instance-credentials",
    "aws.persistence.iam-create-admin-user",
    "aws.impact.s3-ransomware-individual-deletion",
]

INCIDENT_TYPE_TECHNIQUES = {
    "full": ALL_TECHNIQUES,                 # all 5 steps
    "contained": ALL_TECHNIQUES[:4],        # steps 1-4, skip s3-ransomware-individual-deletion
    "recon": ALL_TECHNIQUES[:2],            # steps 1-2 only
}

DWELL_MIN_SECONDS = 60
DWELL_MAX_SECONDS = 300

PASS_DELAY_MIN_SECONDS = 120
PASS_DELAY_MAX_SECONDS = 300

DETONATE_RETRY_WAIT_SECONDS = 30
OUTPUT_TAIL_CHARS = 500

MAX_GENUINE_ATTEMPTS_MULTIPLIER = 3

# 20 minutes. Chosen from observed 2026-08-10 data: the longest legitimate
# (eventually-successful-or-failed-on-its-own) call was a 990s cleanup and a
# 535s detonate, both slow due to network retry/backoff, not a real hang. A
# genuine hang (ec2-steal-instance-credentials waiting on an instance that
# never registered with SSM) sat at 857s+ and was confirmed via direct AWS
# checks to never resolve on its own. This timeout sits comfortably above the
# legitimate maximum so it never kills real-but-slow work, while still
# bounding what was previously an unbounded wait.
SUBPROCESS_TIMEOUT_SECONDS = 1200
TIMEOUT_RETURNCODE = -9999

RUN_ENV = dict(os.environ)
RUN_ENV["AWS_PROFILE"] = "default"
RUN_ENV["AWS_REGION"] = "ap-south-1"


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_event(manifest_fh, **fields):
    record = {"utc": utcnow(), **fields}
    line = json.dumps(record)
    manifest_fh.write(line + "\n")
    manifest_fh.flush()
    print(line)
    return record


def run_stratus(subcommand, technique):
    """Run `stratus <subcommand> <technique>`, return (returncode, stdout, stderr).
    Enforces SUBPROCESS_TIMEOUT_SECONDS - subprocess.run() kills the child
    process tree itself when the timeout fires (this is standard library
    behavior, not something implemented here), so no manual process-killing
    is needed for a hang like today's SSM-registration incident. On timeout,
    returns TIMEOUT_RETURNCODE with whatever partial stdout/stderr had been
    captured, so callers see it as an ordinary (non-zero) failure."""
    try:
        result = subprocess.run(
            [STRATUS_BIN, subcommand, technique],
            env=RUN_ENV,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECONDS,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout or ""
        err = (e.stderr or "") + f"\n[run_campaign.py] Killed after exceeding {SUBPROCESS_TIMEOUT_SECONDS}s timeout"
        return TIMEOUT_RETURNCODE, out, err


def output_tails(rc, out, err):
    """On any non-zero exit, capture the tail of stdout/stderr for
    self-diagnosis; empty strings on success to keep successful records lean."""
    if rc == 0:
        return "", ""
    return (
        out[-OUTPUT_TAIL_CHARS:] if out else "",
        err[-OUTPUT_TAIL_CHARS:] if err else "",
    )


def detonate_with_retry(manifest_fh, pass_id, incident_type, technique):
    """Run `stratus detonate` for a technique, retrying once on failure after
    a fixed wait. Both attempts are logged individually (tagged attempt: 1/2)
    so a retry is always visible in the manifest, never silently hidden.
    Returns (ok, overall_start_utc, overall_end_utc) where overall_start is
    the first attempt's start and overall_end is the last attempt's end -
    the full window to use when correlating against CloudTrail, since a
    failed first attempt can still have made real API calls."""

    overall_start = None
    ok = False
    end = None

    for attempt in (1, 2):
        start = utcnow()
        if overall_start is None:
            overall_start = start
        log_event(manifest_fh, event="detonate_start", pass_id=pass_id,
                   incident_type=incident_type, technique=technique,
                   attempt=attempt, detonate_start_utc=start)
        rc, out, err = run_stratus("detonate", technique)
        end = utcnow()
        ok = rc == 0
        stdout_tail, stderr_tail = output_tails(rc, out, err)
        log_event(manifest_fh, event="detonate_end", pass_id=pass_id,
                   incident_type=incident_type, technique=technique,
                   attempt=attempt, detonate_start_utc=start, detonate_end_utc=end,
                   returncode=rc, ok=ok, stdout_tail=stdout_tail, stderr_tail=stderr_tail)

        if ok or attempt == 2:
            break

        log_event(manifest_fh, event="detonate_retry_wait_start", pass_id=pass_id,
                   incident_type=incident_type, technique=technique,
                   seconds=DETONATE_RETRY_WAIT_SECONDS, after_attempt=attempt)
        time.sleep(DETONATE_RETRY_WAIT_SECONDS)
        log_event(manifest_fh, event="detonate_retry_wait_end", pass_id=pass_id,
                   incident_type=incident_type, technique=technique,
                   after_attempt=attempt)

    return ok, overall_start, end


def run_technique(manifest_fh, pass_id, incident_type, technique):
    """Run warmup -> detonate -> cleanup for one technique. Cleanup always
    attempted even if warmup/detonate fails, to avoid leaving resources
    behind. Returns a status dict for the pass summary."""

    log_event(manifest_fh, event="technique_start", pass_id=pass_id,
              incident_type=incident_type, technique=technique)

    status = {"technique": technique, "warmup_ok": None, "detonate_ok": None, "cleanup_ok": None}

    try:
        log_event(manifest_fh, event="warmup_start", pass_id=pass_id,
                   incident_type=incident_type, technique=technique)
        rc, out, err = run_stratus("warmup", technique)
        status["warmup_ok"] = rc == 0
        stdout_tail, stderr_tail = output_tails(rc, out, err)
        log_event(manifest_fh, event="warmup_end", pass_id=pass_id,
                   incident_type=incident_type, technique=technique,
                   returncode=rc, ok=status["warmup_ok"],
                   stdout_tail=stdout_tail, stderr_tail=stderr_tail)

        detonate_ok, detonate_start, detonate_end = detonate_with_retry(
            manifest_fh, pass_id, incident_type, technique)
        status["detonate_ok"] = detonate_ok
        status["detonate_start_utc"] = detonate_start
        status["detonate_end_utc"] = detonate_end

    finally:
        # Always attempt cleanup, even if warmup/detonate failed above.
        log_event(manifest_fh, event="cleanup_start", pass_id=pass_id,
                   incident_type=incident_type, technique=technique)
        rc, out, err = run_stratus("cleanup", technique)
        status["cleanup_ok"] = rc == 0
        stdout_tail, stderr_tail = output_tails(rc, out, err)
        log_event(manifest_fh, event="cleanup_end", pass_id=pass_id,
                   incident_type=incident_type, technique=technique,
                   returncode=rc, ok=status["cleanup_ok"],
                   stdout_tail=stdout_tail, stderr_tail=stderr_tail)

    log_event(manifest_fh, event="technique_end", pass_id=pass_id,
               incident_type=incident_type, technique=technique, status=status)
    return status


def dwell_delay(manifest_fh, pass_id, incident_type, next_technique):
    seconds = random.uniform(DWELL_MIN_SECONDS, DWELL_MAX_SECONDS)
    log_event(manifest_fh, event="dwell_delay_start", pass_id=pass_id,
              incident_type=incident_type, seconds=round(seconds, 1),
              next_technique=next_technique)
    time.sleep(seconds)
    log_event(manifest_fh, event="dwell_delay_end", pass_id=pass_id,
               incident_type=incident_type, next_technique=next_technique)


def is_genuine_pass(results):
    """A pass counts toward a genuine-completion target if every technique's
    detonate actually succeeded - matching the precedent established during
    the 2026-08-10 full-batch audit: a cosmetic cleanup-only failure (detonate
    succeeded, cleanup didn't) still counts as genuine; a real detonate
    failure on any technique does not, regardless of warmup/cleanup outcome."""
    return all(r["detonate_ok"] for r in results)


def run_pass(manifest_fh, incident_type, techniques):
    pass_id = str(uuid.uuid4())
    pass_start = utcnow()

    log_event(manifest_fh, event="pass_start", pass_id=pass_id,
               incident_type=incident_type, pass_start_utc=pass_start,
               techniques=techniques)

    results = []
    for i, technique in enumerate(techniques):
        results.append(run_technique(manifest_fh, pass_id, incident_type, technique))
        if i < len(techniques) - 1:
            dwell_delay(manifest_fh, pass_id, incident_type, techniques[i + 1])

    pass_end = utcnow()
    overall_ok = all(r["warmup_ok"] and r["detonate_ok"] and r["cleanup_ok"] for r in results)
    log_event(manifest_fh, event="pass_end", pass_id=pass_id,
               incident_type=incident_type, pass_start_utc=pass_start,
               pass_end_utc=pass_end, overall_ok=overall_ok, results=results)

    print(f"\nPass {pass_id} ({incident_type}) complete: {pass_start} -> {pass_end}")
    return pass_id, pass_start, pass_end, overall_ok, results


def pass_delay(manifest_fh, incident_type, after_pass_number, before_pass_number):
    seconds = random.uniform(PASS_DELAY_MIN_SECONDS, PASS_DELAY_MAX_SECONDS)
    log_event(manifest_fh, event="pass_delay_start", incident_type=incident_type,
              seconds=round(seconds, 1), after_pass=after_pass_number,
              before_pass=before_pass_number)
    time.sleep(seconds)
    log_event(manifest_fh, event="pass_delay_end", incident_type=incident_type,
               after_pass=after_pass_number, before_pass=before_pass_number)


def parse_chain_plan(plan_str):
    """Parse 'full:8,contained:10,recon:8' into [("full", 8), ("contained", 10), ("recon", 8)]."""
    plan = []
    for part in plan_str.split(","):
        incident_type, count_str = part.strip().split(":")
        incident_type = incident_type.strip()
        if incident_type not in INCIDENT_TYPE_TECHNIQUES:
            raise ValueError(f"Unknown incident_type '{incident_type}' in --chain-plan")
        plan.append((incident_type, int(count_str)))
    return plan


def parse_deadline(deadline_str):
    return datetime.strptime(deadline_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def run_campaign(manifest_fh, plan, stop_by, require_genuine=False):
    """Run a sequence of (incident_type, count) batches back-to-back, auto-chaining
    between types. Before every single pass - whether continuing the current type's
    count or starting the next type - checks the shared deadline; if reached, no
    further pass is started (whatever's in-flight already completed its own full
    lifecycle before this check runs, since the check only happens between passes).
    Logs a 'type_complete' event after each type finishes (fully or cut short by
    the deadline), so progress is visible without waiting for the whole campaign.

    If require_genuine is True, 'count' means genuine passes, not attempts: a
    pass that fails is_genuine_pass() (see that function for the exact rule -
    any technique's detonate genuinely failing disqualifies it, a cosmetic
    cleanup-only failure does not) is logged as 'pass_disqualified' and doesn't
    count toward the target - another attempt is launched automatically to make
    up for it, up to MAX_GENUINE_ATTEMPTS_MULTIPLIER * count total attempts per
    type, after which a 'genuine_target_unreachable' event is logged and the
    whole campaign stops (same as hitting the deadline) rather than retrying
    forever against a systemic failure."""

    log_event(manifest_fh, event="campaign_start",
              plan=[{"incident_type": t, "count": c} for t, c in plan],
              stop_by_utc=stop_by.strftime("%Y-%m-%dT%H:%M:%SZ") if stop_by else None,
              require_genuine=require_genuine)

    stopped_early = False

    for incident_type, count in plan:
        techniques = INCIDENT_TYPE_TECHNIQUES[incident_type]
        type_results = []
        genuine_count = 0
        attempt_number = 0
        max_attempts = count * MAX_GENUINE_ATTEMPTS_MULTIPLIER if require_genuine else count

        while (genuine_count if require_genuine else attempt_number) < count:
            if stop_by and datetime.now(timezone.utc) >= stop_by:
                log_event(manifest_fh, event="campaign_stopped_by_deadline",
                           incident_type=incident_type, attempt_number=attempt_number + 1,
                           genuine_count=genuine_count if require_genuine else None,
                           planned_count=count, stop_by_utc=stop_by.strftime("%Y-%m-%dT%H:%M:%SZ"))
                stopped_early = True
                break

            attempt_number += 1
            if attempt_number > max_attempts:
                log_event(manifest_fh, event="genuine_target_unreachable",
                           incident_type=incident_type, genuine_count=genuine_count,
                           target=count, attempts_made=attempt_number - 1)
                stopped_early = True
                break

            label = f"attempt {attempt_number}" + (f" (genuine {genuine_count}/{count} so far)" if require_genuine else "")
            print(f"\n=== {incident_type} {label} ===")
            pass_id, pass_start, pass_end, overall_ok, results = run_pass(manifest_fh, incident_type, techniques)
            type_results.append({"pass_id": pass_id, "pass_start_utc": pass_start,
                                  "pass_end_utc": pass_end, "overall_ok": overall_ok})

            if require_genuine:
                if is_genuine_pass(results):
                    genuine_count += 1
                else:
                    failed = [r["technique"] for r in results if not r["detonate_ok"]]
                    log_event(manifest_fh, event="pass_disqualified", pass_id=pass_id,
                               incident_type=incident_type, failed_techniques=failed,
                               genuine_count_so_far=genuine_count, target=count)

            target_reached = (genuine_count if require_genuine else attempt_number) >= count
            if not target_reached:
                pass_delay(manifest_fh, incident_type, attempt_number, attempt_number + 1)

        log_event(manifest_fh, event="type_complete", incident_type=incident_type,
                   completed_passes=len(type_results), attempts_made=attempt_number,
                   genuine_passes=genuine_count if require_genuine else None,
                   planned_count=count,
                   all_ok=all(r["overall_ok"] for r in type_results) if type_results else None,
                   results=type_results, stopped_early=stopped_early)
        print(f"\n=== {incident_type} complete: {len(type_results)} attempt(s)"
              + (f", {genuine_count}/{count} genuine" if require_genuine else f"/{count}") + " ===")

        if stopped_early:
            break

    log_event(manifest_fh, event="campaign_end", deadline_hit=stopped_early)
    return stopped_early


def main():
    parser = argparse.ArgumentParser(description="Run a Stratus Red Team incident-simulation campaign.")
    parser.add_argument("--incident-type", choices=sorted(INCIDENT_TYPE_TECHNIQUES.keys()),
                         help="Which technique chain to run: full (5 steps), contained (4 steps), recon (2 steps). "
                              "Ignored if --chain-plan is given.")
    parser.add_argument("--count", type=int, default=1,
                         help="Number of passes of this incident_type to run in sequence (default: 1). "
                              "Ignored if --chain-plan is given.")
    parser.add_argument("--chain-plan",
                         help="Comma-separated incident_type:count pairs to auto-chain in sequence, "
                              "e.g. 'full:8,contained:10,recon:8'. Overrides --incident-type/--count.")
    parser.add_argument("--stop-by-utc",
                         help="ISO8601 UTC deadline, e.g. 2026-08-10T09:05:00Z. No new pass is started "
                              "at or after this time, regardless of type/count progress; whatever pass "
                              "is already in flight still completes its full lifecycle including cleanup.")
    parser.add_argument("--require-genuine", action="store_true",
                         help="Treat 'count' as the number of GENUINE passes needed, not attempts. A pass "
                              "where any technique's detonate genuinely fails is logged as "
                              "'pass_disqualified' and doesn't count - another attempt is launched "
                              "automatically to compensate, up to %dx the target per type." % MAX_GENUINE_ATTEMPTS_MULTIPLIER)
    args = parser.parse_args()

    if args.chain_plan:
        plan = parse_chain_plan(args.chain_plan)
    else:
        if not args.incident_type:
            parser.error("--incident-type is required unless --chain-plan is given")
        plan = [(args.incident_type, args.count)]

    stop_by = parse_deadline(args.stop_by_utc) if args.stop_by_utc else None

    with open(MANIFEST_PATH, "a", encoding="utf-8") as manifest_fh:
        stopped_early = run_campaign(manifest_fh, plan, stop_by, require_genuine=args.require_genuine)

    print(f"\nCampaign finished (stopped_early={stopped_early}). Plan was: {plan}")
    print(f"Manifest: {MANIFEST_PATH}")


if __name__ == "__main__":
    main()
