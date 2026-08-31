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
