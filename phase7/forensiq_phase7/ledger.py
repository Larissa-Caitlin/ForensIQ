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
