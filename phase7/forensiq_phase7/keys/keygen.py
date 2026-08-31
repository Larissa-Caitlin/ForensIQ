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
