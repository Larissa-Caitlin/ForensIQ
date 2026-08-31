# Phase 7 Chain-of-Custody Module — Inventory

Extracted location: `D:\forensiq\phase7\forensiq_phase7\`
(`forensiq_phase7\` already existed prior to this inventory — not re-extracted, per instruction not to overwrite.)

Note: `keys/private/custody_signing_key.pem` and `keys/public/custody_verify_key.pem`
already exist on disk, meaning `keygen.py` has already been run at some point
before this inventory. Their contents are deliberately NOT included below (not
requested, and private key material shouldn't be echoed into a report).
`keygen.py` was not run as part of this task.

---

## Function/class signature summary

### keygen.py (`keys/keygen.py`)

- `generate_keypair(private_path: str = PRIVATE_KEY_PATH, public_path: str = PUBLIC_KEY_PATH, overwrite: bool = False) -> str`
  Generates a new Ed25519 keypair and writes both PEM files to disk; refuses to overwrite an existing private key unless `overwrite=True`. Returns the new key's `key_id` fingerprint.

- `load_private_key(private_path: str = PRIVATE_KEY_PATH) -> Ed25519PrivateKey`
  Loads and returns an Ed25519 private key from a PEM file path. No caching.

- `load_public_key(public_path: str = PUBLIC_KEY_PATH) -> Ed25519PublicKey`
  Loads and returns an Ed25519 public key from a PEM file path.

- `key_id_from_public_key(public_key: Ed25519PublicKey) -> str`
  Takes a loaded public key object; returns the first 16 hex chars of the SHA-256 digest of its raw 32-byte form.

### ledger.py

- `append_entry(ledger_path: str, entry: dict) -> None`
  Takes a ledger file path and one sealed entry dict; appends it as a single JSON line, always in append mode (never truncates).

- `read_entries(ledger_path: str) -> list`
  Takes a ledger file path; returns all entries as a list of dicts, in order. Raises `ValueError` if any line fails to parse as JSON.

- `last_chain_hash(ledger_path: str) -> str`
  Takes a ledger file path; returns the `chain_hash` of the most recent entry, or `GENESIS_HASH` ("0"*64) if the ledger is empty or missing.

### custody.py

- `canonicalize(stage_output) -> bytes`
  Takes any stage output (bytes/bytearray, or any JSON-serializable object); returns deterministic bytes — raw bytes as-is, or `sort_keys=True` JSON encoding otherwise.

- `compute_stage_output_hash(stage_output) -> str`
  Takes a raw stage output; returns the SHA-256 hex digest of its canonicalized form.

- `compute_chain_hash(prev_chain_hash: str, stage_output_hash: str) -> str`
  Takes two 64-char hex SHA-256 strings; returns SHA-256 hex of their concatenated raw digest bytes (not the hex strings).

- `sign_chain_hash(private_key: Ed25519PrivateKey, chain_hash: str) -> str`
  Takes a loaded private key and a chain_hash hex string; returns a base64-encoded Ed25519 signature over the hash's raw bytes.

- `verify_signature(public_key, chain_hash: str, signature_b64: str) -> bool`
  Takes a loaded public key, a chain_hash hex string, and a base64 signature; returns `True`/`False`, never raises.

- `seal_stage(ledger_path: str, stage_index: int, stage_name: str, stage_output, private_key_path: str = keygen.PRIVATE_KEY_PATH, public_key_path: str = keygen.PUBLIC_KEY_PATH) -> dict`
  Takes a ledger path, a stage's index/name/output, and key paths; hashes, chains, signs, and appends the entry. Returns the entry dict written.

### verify.py

- `VerificationResult` (dataclass) — fields: `ok: bool`, `entries_checked: int`, `first_failure_index: int = None`, `first_failure_reason: str = None`, `details: list = field(default_factory=list)`.
  Holds the outcome of one `verify_chain()` run.

- `verify_chain(ledger_path: str, public_key_path: str = keygen.PUBLIC_KEY_PATH) -> VerificationResult`
  Takes a ledger path and a public key path; walks every entry checking chain linkage, recomputed chain_hash, and signature validity, stopping at the first failure. Returns a `VerificationResult`.

- `verify_stage_output(ledger_path: str, stage_index: int, actual_stage_output) -> bool`
  Takes a ledger path, a stage index, and the caller-supplied real stage output; returns whether its recomputed hash matches the ledger's recorded hash for that stage.

- `_record_failure(result: VerificationResult, idx, detail: dict) -> None`
  Internal helper. Takes an in-progress `VerificationResult`, a stage index, and a failure detail dict; mutates the result to mark it failed.

- `print_report(result: VerificationResult) -> None`
  Takes a `VerificationResult`; prints a human-readable pass/fail summary.

---

## Full source

### keygen.py (`keys/keygen.py`)

```python
"""
ForensIQ Phase 7 - Ed25519 key generation and loading.

This module is the ONLY place in the codebase that touches private key
material directly. custody.py and verify.py only ever call load_private_key()
/ load_public_key() with a path; they never generate keys or hold raw key
bytes beyond what's needed for a single sign/verify call.

Usage:
    python keygen.py
        -> writes keys/private/custody_signing_key.pem
           writes keys/public/custody_verify_key.pem

Design notes:
- Private key is written PEM-encoded, unencrypted, with 0600 permissions.
  This is a research prototype: the threat model is "demonstrate the
  chain-of-custody mechanism works," not "withstand disk theft on a
  shared machine." If this ever needs to move to a real deployment
  threat model, swap NoEncryption() below for BestAvailableEncryption()
  and prompt for a passphrase.
- Public key fingerprint (key_id) is the first 16 hex chars of the
  SHA-256 of the raw public key bytes. Used in ledger entries so a
  verifier can confirm which key signed an entry without needing the
  full key inline.
"""

import os
import stat
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

PRIVATE_KEY_PATH = os.path.join(
    os.path.dirname(__file__), "private", "custody_signing_key.pem"
)
PUBLIC_KEY_PATH = os.path.join(
    os.path.dirname(__file__), "public", "custody_verify_key.pem"
)


def generate_keypair(private_path: str = PRIVATE_KEY_PATH,
                      public_path: str = PUBLIC_KEY_PATH,
                      overwrite: bool = False) -> str:
    """
    Generate a new Ed25519 keypair and write both halves to disk.
    Returns the key_id (fingerprint) of the generated public key.
    Refuses to overwrite an existing private key unless overwrite=True,
    since silently regenerating keys would invalidate every signature
    already in the ledger.
    """
    if os.path.exists(private_path) and not overwrite:
        raise FileExistsError(
            f"Private key already exists at {private_path}. "
            "Refusing to overwrite (would invalidate existing ledger "
            "signatures). Pass overwrite=True if this is intentional."
        )

    os.makedirs(os.path.dirname(private_path), exist_ok=True)
    os.makedirs(os.path.dirname(public_path), exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(private_path, "wb") as f:
        f.write(private_bytes)
    # Lock down private key permissions: owner read/write only.
    os.chmod(private_path, stat.S_IRUSR | stat.S_IWUSR)

    with open(public_path, "wb") as f:
        f.write(public_bytes)

    return key_id_from_public_key(public_key)


def load_private_key(private_path: str = PRIVATE_KEY_PATH) -> Ed25519PrivateKey:
    """Load the Ed25519 private key from a PEM file. No caching, no globals."""
    with open(private_path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(public_path: str = PUBLIC_KEY_PATH) -> Ed25519PublicKey:
    """Load the Ed25519 public key from a PEM file."""
    with open(public_path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def key_id_from_public_key(public_key: Ed25519PublicKey) -> str:
    """
    Short fingerprint for a public key: first 16 hex chars of SHA-256
    over the raw (32-byte) public key bytes. Used in ledger entries to
    record which key signed an entry, without embedding the full key.
    """
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


if __name__ == "__main__":
    kid = generate_keypair()
    print(f"Generated Ed25519 keypair.")
    print(f"  Private key: {PRIVATE_KEY_PATH}")
    print(f"  Public key:  {PUBLIC_KEY_PATH}")
    print(f"  Key ID (fingerprint): {kid}")
```

### ledger.py

```python
"""
ForensIQ Phase 7 - Custody ledger storage.

Format: JSON Lines (.jsonl). One sealed entry per line. Append-only by
convention: the only write path is append_entry(), which always opens
in 'a' mode and never seeks or truncates. Reading is a separate,
independent code path (read_entries()) so verification can't
accidentally mutate the ledger it's checking.

Entry schema (all fields required):
{
  "stage_index":      int,    sequential position in the chain, 0-based
  "stage_name":       str,    human-readable stage identifier
  "timestamp_utc":    str,    ISO-8601 UTC timestamp of sealing
  "stage_output_hash":str,    64-char hex SHA-256 of canonicalized stage output
  "prev_chain_hash":  str,    64-char hex; "0"*64 for the genesis entry
  "chain_hash":       str,    64-char hex SHA-256(prev_chain_hash || stage_output_hash)
  "signature":        str,    base64-encoded Ed25519 signature over chain_hash
  "signer_key_id":    str,    16-char fingerprint of the signing public key
}
"""

import json
import os

GENESIS_HASH = "0" * 64


def append_entry(ledger_path: str, entry: dict) -> None:
    """
    Append one sealed entry to the ledger as a single JSON line.
    Never opens in write/truncate mode - append-only, always.
    """
    os.makedirs(os.path.dirname(ledger_path) or ".", exist_ok=True)
    line = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    with open(ledger_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_entries(ledger_path: str) -> list:
    """
    Read all entries from the ledger in order. Returns a list of dicts.
    Raises ValueError on any line that isn't valid JSON, since a
    corrupted line is itself evidence of tampering worth surfacing
    immediately rather than silently skipping.
    """
    if not os.path.exists(ledger_path):
        return []
    entries = []
    with open(ledger_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(
                    f"Ledger corrupted at line {line_num} in {ledger_path}: {e}"
                )
    return entries


def last_chain_hash(ledger_path: str) -> str:
    """
    Return the chain_hash of the most recent entry, or GENESIS_HASH if
    the ledger is empty/doesn't exist yet. This is what the next
    seal_stage() call chains onto.
    """
    entries = read_entries(ledger_path)
    if not entries:
        return GENESIS_HASH
    return entries[-1]["chain_hash"]
```

### custody.py

```python
"""
ForensIQ Phase 7 - Cryptographic chain-of-custody sealing.

Implements Methodology III.F: every pipeline stage output is sealed with
SHA-256 hash chaining (each stage's hash incorporates the prior stage's
chain hash) and Ed25519 digital signing, applied continuously at every
stage - not just once at the end.

This module never generates or holds key material beyond a single
sign() call; it always loads keys via keys.keygen.load_private_key().

Threat model this defends against:
- Silent edit of a single stage's output after the fact -> changes
  stage_output_hash -> changes chain_hash -> invalidates that entry's
  signature AND every downstream chain_hash.
- Reordering or splicing entries from a different run -> breaks the
  prev_chain_hash linkage, caught by verify.py.
- Forged entry without the private key -> signature check fails.

What it does NOT defend against (worth being explicit about for the
paper): if an attacker controls the signing key and rewrites the whole
ledger from scratch, an internally-consistent-but-fake ledger can be
built. Custody integrity is only as strong as private key custody -
hence keygen.py isolating and locking down the private key file.
"""

import hashlib
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import base64

import ledger as ledger_mod
from keys import keygen


def canonicalize(stage_output) -> bytes:
    """
    Turn a stage output into deterministic bytes for hashing.

    - bytes/bytearray: hashed as-is.
    - anything else (dict, list, str, int, ...): JSON-encoded with
      sort_keys=True and no extraneous whitespace, so the same logical
      content always produces the same bytes regardless of dict
      insertion order. This is what stage_output_hash is computed over.

    Note: this means the ledger records a hash of the output, not the
    output itself. Re-verifying "did stage N actually produce this
    data" requires re-canonicalizing the real stage output and
    comparing hashes at check time - the ledger alone proves the
    chain/signatures are internally consistent, not that the recorded
    hash matches some specific external artifact unless you check it.
    """
    if isinstance(stage_output, (bytes, bytearray)):
        return bytes(stage_output)
    return json.dumps(stage_output, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_stage_output_hash(stage_output) -> str:
    """SHA-256 hex digest of the canonicalized stage output."""
    return hashlib.sha256(canonicalize(stage_output)).hexdigest()


def compute_chain_hash(prev_chain_hash: str, stage_output_hash: str) -> str:
    """
    chain_hash = SHA256(prev_chain_hash_bytes || stage_output_hash_bytes)

    Concatenates the raw digest bytes (not hex strings) of the two
    32-byte hashes before hashing, per the locked design.
    """
    prev_bytes = bytes.fromhex(prev_chain_hash)
    stage_bytes = bytes.fromhex(stage_output_hash)
    return hashlib.sha256(prev_bytes + stage_bytes).hexdigest()


def sign_chain_hash(private_key: Ed25519PrivateKey, chain_hash: str) -> str:
    """
    Sign the chain_hash (not the raw stage output) with Ed25519.
    Signing the chain_hash, rather than the stage output alone, is what
    binds each entry into its position in the sequence - a signature
    over stage output alone wouldn't catch reordering or splicing.
    Returns base64-encoded signature.
    """
    signature = private_key.sign(bytes.fromhex(chain_hash))
    return base64.b64encode(signature).decode("ascii")


def verify_signature(public_key, chain_hash: str, signature_b64: str) -> bool:
    """Verify an Ed25519 signature over a chain_hash. Returns bool, never raises."""
    try:
        signature = base64.b64decode(signature_b64)
        public_key.verify(signature, bytes.fromhex(chain_hash))
        return True
    except (InvalidSignature, ValueError):
        return False


def seal_stage(ledger_path: str,
                stage_index: int,
                stage_name: str,
                stage_output,
                private_key_path: str = keygen.PRIVATE_KEY_PATH,
                public_key_path: str = keygen.PUBLIC_KEY_PATH) -> dict:
    """
    Seal one pipeline stage's output and append it to the custody ledger.

    Steps:
      1. Canonicalize + SHA-256 the stage output.
      2. Chain that hash onto the previous entry's chain_hash (or the
         genesis hash if this is the first entry).
      3. Sign the resulting chain_hash with Ed25519.
      4. Append the sealed entry to the ledger.

    Returns the entry dict that was written.

    Called once per pipeline stage, continuously through the pipeline -
    not just once at the end - per locked Methodology III.F.
    """
    prev_chain_hash = ledger_mod.last_chain_hash(ledger_path)
    stage_output_hash = compute_stage_output_hash(stage_output)
    chain_hash = compute_chain_hash(prev_chain_hash, stage_output_hash)

    private_key = keygen.load_private_key(private_key_path)
    signature = sign_chain_hash(private_key, chain_hash)

    public_key = keygen.load_public_key(public_key_path)
    signer_key_id = keygen.key_id_from_public_key(public_key)

    entry = {
        "stage_index": stage_index,
        "stage_name": stage_name,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z"),
        "stage_output_hash": stage_output_hash,
        "prev_chain_hash": prev_chain_hash,
        "chain_hash": chain_hash,
        "signature": signature,
        "signer_key_id": signer_key_id,
    }

    ledger_mod.append_entry(ledger_path, entry)
    return entry
```

### verify.py

```python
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
```

### test_phase7.py

```python
"""
ForensIQ Phase 7 - Test script.

Seals 5 dummy sequential "pipeline stages" (structured dicts, not real
CloudTrail data - Phase 1 data collection isn't complete yet) into a
fresh custody ledger, then verifies the resulting chain.

Also demonstrates tamper detection by corrupting one entry in a copy
of the ledger and re-verifying, to show verify.py actually catches it
(not just that it passes on an untouched chain).

Run: python3 test_phase7.py
"""

import os
import json
import shutil

import custody
import ledger as ledger_mod
import verify
from keys import keygen

TEST_LEDGER_PATH = os.path.join(os.path.dirname(__file__), "test_ledger.jsonl")
TAMPERED_LEDGER_PATH = os.path.join(os.path.dirname(__file__), "test_ledger_tampered.jsonl")

DUMMY_STAGES = [
    ("raw_cloudtrail_ingest", {
        "event_count": 134,
        "source": "forensiq-trail",
        "region": "ap-south-1",
    }),
    ("schema_normalisation", {
        "normalised_event_count": 134,
        "schema_version": "v1",
        "dropped_fields": ["userAgent"],
    }),
    ("heterogeneous_graph_construction", {
        "node_types": ["IAM_principal", "S3_bucket", "EC2_instance", "API_action", "session"],
        "node_count": 58,
        "edge_count": 211,
    }),
    ("rl_triage", {
        "admitted": 121,
        "deferred": 9,
        "discarded": 4,
        "policy_version": "triage_v0.3",
    }),
    ("hgnn_inference", {
        "reconstructed_chain_length": 5,
        "mitre_techniques_flagged": [
            "T1078", "T1526", "T1552.005", "T1136", "T1485",
        ],
        "model_checkpoint": "hgnn_epoch_40",
    }),
]


def clean_slate():
    for path in (TEST_LEDGER_PATH, TAMPERED_LEDGER_PATH):
        if os.path.exists(path):
            os.remove(path)


def seal_all_stages():
    print("=== Sealing 5 dummy pipeline stages ===")
    for i, (stage_name, stage_output) in enumerate(DUMMY_STAGES):
        entry = custody.seal_stage(
            ledger_path=TEST_LEDGER_PATH,
            stage_index=i,
            stage_name=stage_name,
            stage_output=stage_output,
        )
        print(f"  [{i}] {stage_name}: chain_hash={entry['chain_hash'][:16]}... "
              f"sig={entry['signature'][:16]}...")
    print()


def verify_clean_chain():
    print("=== Verifying untouched chain ===")
    result = verify.verify_chain(TEST_LEDGER_PATH)
    verify.print_report(result)
    assert result.ok, "Expected clean chain to verify OK"
    assert result.entries_checked == 5
    print()


def verify_stage_output_matches():
    print("=== Independent stage-output check (stage 2 vs real data) ===")
    stage_name, stage_output = DUMMY_STAGES[2]
    matches = verify.verify_stage_output(TEST_LEDGER_PATH, stage_index=2,
                                          actual_stage_output=stage_output)
    print(f"  Recomputed hash of real stage 2 output matches ledger: {matches}")
    assert matches
    print()


def demonstrate_tamper_detection():
    print("=== Tamper detection demo ===")
    shutil.copyfile(TEST_LEDGER_PATH, TAMPERED_LEDGER_PATH)

    entries = ledger_mod.read_entries(TAMPERED_LEDGER_PATH)
    # Tamper with stage 2's recorded output hash, simulating someone
    # editing the graph construction stage's output after the fact.
    entries[2]["stage_output_hash"] = "0" * 64

    with open(TAMPERED_LEDGER_PATH, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")

    result = verify.verify_chain(TAMPERED_LEDGER_PATH)
    verify.print_report(result)
    assert not result.ok, "Expected tampered chain to fail verification"
    assert result.first_failure_index == 2
    print("  Tampering correctly detected at the tampered stage.")
    print()


if __name__ == "__main__":
    if not os.path.exists(keygen.PRIVATE_KEY_PATH):
        print("No signing key found - run `python3 keys/keygen.py` first.")
        raise SystemExit(1)

    clean_slate()
    seal_all_stages()
    verify_clean_chain()
    verify_stage_output_matches()
    demonstrate_tamper_detection()

    print("All Phase 7 sanity checks passed.")
```
