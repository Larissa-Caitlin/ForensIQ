#!/usr/bin/env python3
"""
ForensIQ Phase 7/8 integration - extend the existing 7-entry custody chain
with Phase 8's real outputs. Appends stage_index 7-12 to the SAME ledger
(phase7\\forensiq_phase7\\custody_ledger.jsonl) -- does not
create a new ledger, does not touch entries 0-6.

SEAL GRANULARITY (proposed and justified before sealing, per instruction):
6 seals, one per major Phase 8 step, matching the Phase 6 precedent's own
reasoning (that chain split into 3 seals -- deterministic/RAG/ordering --
because those sub-stages ran at genuinely different times with different
provenance, not because of an arbitrary per-file or per-phase rule).
Phase 8's 6 steps show the same property, confirmed directly from file
timestamps before deciding the split (not assumed):
  Step 1  (metrics implementation + validation):      Aug 14 21:41-22:10
  Step 2a (rule-based baseline):                       Aug 15 10:24-11:02
  Step 2b (Alharthi baseline, training-sample):        Aug 15 11:17-11:44
  Step 2c (Adediran baseline, training + 100-event):   Aug 15 11:54-15:55
  Step 3a (held-out composition check):                Aug 15 16:03
  Step 3b (held-out evaluation, headline result):      Aug 15 16:14-17:19
Six non-overlapping time windows, six genuinely separate real-world work
sessions (including, for Step 2c, a real API-cost gap between the pilot and
100-event runs, and for Step 3b, a real bug-found-and-fixed cycle) -- this
is "one seal per file" territory pulled back to step-level granularity
where the actual provenance boundaries are, and "one seal for all of
Phase 8" would collapse six distinct real events into one, losing exactly
the kind of provenance distinction Phase 6 already established matters.

WHAT GETS SEALED: real data artifacts, not prose summaries. Every .md
STATUS doc's actual underlying JSON/JSONL result files and the raw
captured .log output of each real computation run are loaded and
canonicalized into each stage's sealed payload -- the .md files themselves
are referenced by name in a manifest but are not the evidentiary content;
the real data is. For Step 3b specifically, BOTH the buggy intermediate
runs' logs and the final corrected run are included (not just the clean
final answer) -- preserving the real audit trail of the two bugs found and
fixed, consistent with this project's standing discipline of never hiding
a caught mistake.
"""

import os as _fq_os
from pathlib import Path as _FqPath
FORENSIQ_ROOT = _FqPath(_fq_os.environ.get("FORENSIQ_ROOT") or _FqPath(__file__).resolve().parents[2])
import json
import sys
from pathlib import Path

sys.path.insert(0, str(FORENSIQ_ROOT / "phase7/forensiq_phase7"))
import custody

PHASE8_DIR = Path(str(FORENSIQ_ROOT / "phase8"))
LEDGER_PATH = str(FORENSIQ_ROOT / "phase7/forensiq_phase7/custody_ledger.jsonl")


def _load_json_or_text(path: Path):
    if not path.exists():
        return {"__missing__": str(path)}
    if path.suffix == ".log":
        return path.read_text(encoding="utf-8", errors="replace")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        # .jsonl -- one JSON object per line
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def build_stage_payload(step_name: str, code_files: list, data_files: list, log_files: list) -> dict:
    return {
        "step": step_name,
        "code_files_manifest": sorted(code_files),
        "data": {f: _load_json_or_text(PHASE8_DIR / f) for f in data_files},
        "captured_output_logs": {f: _load_json_or_text(PHASE8_DIR / f) for f in log_files},
    }


STAGES = [
    (7, "phase8_metrics_implementation_and_validation", build_stage_payload(
        "Step 1: metrics implementation + validation (+ follow-ups)",
        code_files=["node_identification_metrics.py", "ordering_agreement_metrics.py",
                    "validate_metrics_on_training_sample.py", "investigate_precision_and_ordering.py",
                    "find_candidate_incidents.py", "validate_metrics_expanded_sample.py"],
        data_files=[],
        log_files=["_validation_output.log", "_investigation_output.log",
                    "_candidate_incidents_output.log", "_expanded_validation_output.log"],
    )),
    (8, "phase8_rulebased_baseline", build_stage_payload(
        "Step 2a: rule-based-without-HGNN baseline (+ follow-up)",
        code_files=["heuristic_node_classifier.py", "run_baseline_rulebased.py",
                    "evaluate_baseline_rulebased.py", "investigate_baseline_fp_fn_concentration.py"],
        data_files=["_baseline_rulebased_results.jsonl"],
        log_files=["_baseline_rulebased_run_output.log", "_evaluate_baseline_output.log",
                    "_fp_fn_concentration_output.log"],
    )),
    (9, "phase8_alharthi_baseline_training", build_stage_payload(
        "Step 2b: Alharthi reimplementation, training-sample (+ follow-ups)",
        code_files=["build_homogeneous_graph.py", "run_baseline_alharthi.py", "alharthi_seed_sweep.py"],
        data_files=["_baseline_alharthi_results.json", "_baseline_alharthi_results_seed42.json",
                    "_baseline_alharthi_results_seed7.json", "_baseline_alharthi_results_seed123.json",
                    "_alharthi_10seed_results.json", "_alharthi_diagnostics.json"],
        log_files=["_baseline_alharthi_run_output.log", "_alharthi_seed_sweep_output.log"],
    )),
    (10, "phase8_adediran_baseline_training", build_stage_payload(
        "Step 2c: Adediran reimplementation, training-sample pilot + 100-event (+ follow-ups)",
        code_files=["adediran_knowledge_base.py", "run_baseline_adediran.py", "test_adediran_caching.py",
                    "run_baseline_adediran_100.py", "retry_adediran_100_failures.py"],
        data_files=["_baseline_adediran_results.json", "_baseline_adediran_100_results.json"],
        log_files=["_baseline_adediran_run_output.log", "_adediran_caching_test_output.log",
                    "_baseline_adediran_100_run_output.log", "_adediran_100_retry_output.log"],
    )),
    (11, "phase8_heldout_composition_check", build_stage_payload(
        "Step 3a: held-out composition check (read-only characterization)",
        code_files=["heldout_composition_check.py"],
        data_files=[],
        log_files=["_heldout_composition_check_output.log"],
    )),
    (12, "phase8_heldout_evaluation", build_stage_payload(
        "Step 3b: held-out evaluation -- HGNN/rule-based/Alharthi on the 5 held-out incidents "
        "(headline result). Includes BOTH buggy intermediate runs and the final corrected run, "
        "preserving the real audit trail of the two bugs found and fixed during this step "
        "(+ Step 3b Follow-Up T1136.003/T1485 investigation).",
        code_files=["run_alharthi_heldout.py", "run_heldout_hgnn_and_rulebased.py", "evaluate_heldout.py"],
        data_files=["_alharthi_heldout_results.json", "_heldout_evaluation_summary.json",
                    "_heldout_hgnn_results.jsonl", "_heldout_rulebased_results.jsonl",
                    "_heldout_setup_state.json", "_heldout_true_label.json"],
        log_files=["_heldout_setup_output.log", "_alharthi_heldout_output.log",
                    "_heldout_full_run_output.log",  # buggy run 1 (cross-contamination bug)
                    "_heldout_full_run_output_fixed.log",  # buggy run 2 (low_node_confidence bug)
                    "_heldout_full_run_output_fixed2.log",  # final corrected run
                    "_evaluate_heldout_output.log"],
    )),
]

if __name__ == "__main__":
    print("=" * 90)
    print("SEAL GRANULARITY: 6 seals, one per major Phase 8 step (see module docstring for the "
          "timestamp-based justification, confirmed before sealing, not assumed).")
    print("=" * 90)
    for idx, name, payload in STAGES:
        n_missing = sum(1 for v in {**payload["data"], **payload["captured_output_logs"]}.values()
                         if isinstance(v, dict) and "__missing__" in v)
        if n_missing:
            raise RuntimeError(f"Stage {idx} ({name}) has {n_missing} missing referenced file(s) -- "
                                f"refusing to seal an incomplete payload.")
        print(f"  stage {idx}: {name} -- {len(payload['code_files_manifest'])} code files referenced, "
              f"{len(payload['data'])} data artifacts, {len(payload['captured_output_logs'])} captured logs")

    print("\nAll referenced files present. Proceeding to seal.\n")
    for idx, name, payload in STAGES:
        entry = custody.seal_stage(LEDGER_PATH, idx, name, payload)
        print(f"  SEALED [{idx}] {name}: chain_hash={entry['chain_hash'][:16]}...  "
              f"sig={entry['signature'][:16]}...  signer_key_id={entry['signer_key_id']}")

    print("\n" + "=" * 90)
    print("VERIFYING FULL EXTENDED CHAIN (original 7 + new 6 = 13 entries)")
    print("=" * 90)
    sys.path.insert(0, str(FORENSIQ_ROOT / "phase7/forensiq_phase7"))
    import verify
    result = verify.verify_chain(LEDGER_PATH)
    verify.print_report(result)
    print(f"\nresult.ok={result.ok}  entries_checked={result.entries_checked}")
