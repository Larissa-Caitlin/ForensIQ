"""
ForensIQ Phase 7 - Custody ledger verification.

Walks a ledger end-to-end and checks, per entry, two independent things:
  (a) chain_hash correctly derives from prev_chain_hash + stage_output_hash
  (b) the Ed25519 signature over chain_hash validates against the known
      public key

Reports the first point of divergence rather than a bare pass/fail, so
a failure is defensible/explainable in the paper ("tampering detected
at stage N: <reason>") rather than an opaque boolean.

Note: this verifies internal consistency of the ledger and signatures.
It does NOT independently confirm that a given stage_output_hash
matches some external stage output unless the caller separately
recomputes compute_stage_output_hash() on the real data and compares -
see verify_stage_output() below for that check.
"""

from dataclasses import dataclass, field

import ledger as ledger_mod
from custody import compute_chain_hash, compute_stage_output_hash, verify_signature
from keys import keygen


@dataclass
class VerificationResult:
    ok: bool
    entries_checked: int
    first_failure_index: int = None
    first_failure_reason: str = None
    details: list = field(default_factory=list)


def verify_chain(ledger_path: str, public_key_path: str = keygen.PUBLIC_KEY_PATH) -> VerificationResult:
    """
    Walk the entire ledger and verify chain integrity + signatures.
    Returns a VerificationResult. Does not raise on tampering - tampering
    is a normal, expected result to report, not an exceptional code path.
    """
    entries = ledger_mod.read_entries(ledger_path)
    public_key = keygen.load_public_key(public_key_path)

    expected_prev = ledger_mod.GENESIS_HASH
    result = VerificationResult(ok=True, entries_checked=0)

    for entry in entries:
        idx = entry.get("stage_index")
        detail = {"stage_index": idx, "stage_name": entry.get("stage_name")}

        # 1. Chain linkage: does this entry's prev_chain_hash match what
        #    the previous entry actually produced?
        if entry["prev_chain_hash"] != expected_prev:
            detail["failure"] = (
                f"prev_chain_hash mismatch: expected {expected_prev}, "
                f"found {entry['prev_chain_hash']}"
            )
            _record_failure(result, idx, detail)
            break

        # 2. Recompute chain_hash from prev_chain_hash + stage_output_hash
        #    and confirm it matches what's stored.
        recomputed = compute_chain_hash(entry["prev_chain_hash"], entry["stage_output_hash"])
        if recomputed != entry["chain_hash"]:
            detail["failure"] = (
                f"chain_hash mismatch: recomputed {recomputed}, "
                f"stored {entry['chain_hash']}"
            )
            _record_failure(result, idx, detail)
            break

        # 3. Signature validity over the stored chain_hash.
        if not verify_signature(public_key, entry["chain_hash"], entry["signature"]):
            detail["failure"] = "signature invalid for stored chain_hash"
            _record_failure(result, idx, detail)
            break

        detail["failure"] = None
        result.details.append(detail)
        result.entries_checked += 1
        expected_prev = entry["chain_hash"]

    return result


def verify_stage_output(ledger_path: str, stage_index: int, actual_stage_output) -> bool:
    """
    Independent check: does the *real* output of a given stage still
    hash to what's recorded in the ledger for that stage_index?
    This is separate from verify_chain() because it requires the
    caller to supply the real stage output data, which verify_chain()
    never sees.
    """
    entries = ledger_mod.read_entries(ledger_path)
    for entry in entries:
        if entry["stage_index"] == stage_index:
            return compute_stage_output_hash(actual_stage_output) == entry["stage_output_hash"]
    raise ValueError(f"No ledger entry found for stage_index={stage_index}")


def _record_failure(result: VerificationResult, idx, detail: dict) -> None:
    result.ok = False
    result.first_failure_index = idx
    result.first_failure_reason = detail["failure"]
    result.details.append(detail)


def print_report(result: VerificationResult) -> None:
    """Human-readable summary, suitable for a terminal or paper appendix log."""
    print(f"Entries checked: {result.entries_checked}")
    if result.ok:
        print("Chain integrity: VALID (all hashes chain correctly, all signatures verify)")
    else:
        print(f"Chain integrity: TAMPERING DETECTED")
        print(f"  First failure at stage_index={result.first_failure_index}")
        print(f"  Reason: {result.first_failure_reason}")
