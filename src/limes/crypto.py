"""Ed25519 cryptography, canonical key fingerprints, and offline Key record verification."""

from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from limes import SCHEMA_VERSION_KEY
from limes.jcs import canonical_object_hash


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, str, str]:
    """Generate an Ed25519 keypair, returning (private_key, encoded_public_key, fingerprint)."""
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_encoded = "ed25519:" + base64.b64encode(pub_raw).decode("ascii")
    fp = fingerprint_from_public_key(pub_encoded, "ed25519")
    return priv, pub_encoded, fp


def decode_ed25519_public_bytes(public_key_str: str) -> bytes:
    """Decode raw 32-byte Ed25519 public key from 'ed25519:<base64>'."""
    if not public_key_str.startswith("ed25519:"):
        raise ValueError("Expected 'ed25519:<base64>' public key string")
    raw = base64.b64decode(public_key_str[len("ed25519:") :], validate=True)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 public key, got {len(raw)} bytes")
    return raw


def fingerprint_from_public_key(public_key_str: str, algorithm: str) -> str:
    """Compute canonical key_fingerprint per RFC-001 v0.1.2 §2.1."""
    if algorithm == "ed25519":
        raw = decode_ed25519_public_bytes(public_key_str)
        return "ed25519:" + hashlib.sha256(raw).hexdigest()
    if algorithm == "ssh-ed25519":
        parts = public_key_str.strip().split()
        if len(parts) < 2 or parts[0] != "ssh-ed25519":
            raise ValueError("Invalid ssh-ed25519 public key line")
        wire_blob = base64.b64decode(parts[1], validate=True)
        return "ssh-ed25519:" + hashlib.sha256(wire_blob).hexdigest()
    raise ValueError(f"Unsupported key algorithm for offline derivation: {algorithm}")


def fingerprint_slug(fingerprint: str) -> str:
    """Convert canonical fingerprint into a safe filename slug for keys/<slug>.json."""
    return fingerprint.replace(":", "_")


def sign_digest(private_key: Ed25519PrivateKey, hex_digest: str) -> str:
    """Sign a 64-hex SHA-256 canonical digest with Ed25519."""
    if len(hex_digest) != 64:
        raise ValueError("Expected 64-hex SHA-256 digest to sign")
    sig_bytes = private_key.sign(hex_digest.encode("ascii"))
    return "ed25519:" + base64.b64encode(sig_bytes).decode("ascii")


def verify_digest_signature(
    public_key_str: str, algorithm: str, hex_digest: str, signature_str: str
) -> bool:
    """Verify a detached signature over a 64-hex canonical digest."""
    try:
        if algorithm == "ed25519":
            if not signature_str.startswith("ed25519:"):
                return False
            raw_pub = decode_ed25519_public_bytes(public_key_str)
            pub_key = Ed25519PublicKey.from_public_bytes(raw_pub)
            sig_bytes = base64.b64decode(signature_str[len("ed25519:") :], validate=True)
            pub_key.verify(sig_bytes, hex_digest.encode("ascii"))
            return True
        if algorithm == "ssh-ed25519":
            if not signature_str.startswith("ssh-ed25519:"):
                return False
            pub_key = serialization.load_ssh_public_key(public_key_str.encode("utf-8"))
            if not isinstance(pub_key, Ed25519PublicKey):
                return False
            sig_bytes = base64.b64decode(signature_str[len("ssh-ed25519:") :], validate=True)
            pub_key.verify(sig_bytes, hex_digest.encode("ascii"))
            return True
    except (ValueError, InvalidSignature, TypeError):
        return False
    return False


def save_private_key(path: Path, private_key: Ed25519PrivateKey) -> None:
    """Save an Ed25519 private key in PEM format with strict 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, pem)
    finally:
        os.close(fd)


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM file."""
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"Expected Ed25519 private key in {path}")
    return key


def public_key_from_private(private_key: Ed25519PrivateKey) -> tuple[str, str]:
    """Return (encoded_public_key, canonical_fingerprint) from an Ed25519 private key."""
    pub_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_encoded = "ed25519:" + base64.b64encode(pub_raw).decode("ascii")
    return pub_encoded, fingerprint_from_public_key(pub_encoded, "ed25519")


def build_key_record(
    private_key: Ed25519PrivateKey,
    owner_id: str,
    actor_type: str,
    *,
    steering_human_id: str | None = None,
    agent_model: str | None = None,
    model_family: str | None = None,
    external_claims: list[dict[str, str]] | None = None,
    revocation: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Create a self-signed limes.key.v0.1 record."""
    pub_encoded, fp = public_key_from_private(private_key)
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION_KEY,
        "fingerprint": fp,
        "algorithm": "ed25519",
        "public_key": pub_encoded,
        "owner_id": owner_id,
        "actor_type": actor_type,
        "created_at": created_at or utc_now_iso(),
    }
    if steering_human_id is not None:
        record["steering_human_id"] = steering_human_id
    if agent_model is not None:
        record["agent_model"] = agent_model
    if model_family is not None:
        record["model_family"] = model_family
    if external_claims:
        record["external_claims"] = external_claims
    if revocation is not None:
        record["revocation"] = revocation

    digest = canonical_object_hash(record, exclude_keys=("signature",))
    record["signature"] = sign_digest(private_key, digest)
    return record


def verify_key_record(key_record: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify canonical fingerprint derivation and self-signature on a Key record."""
    errors: list[str] = []
    algo = key_record.get("algorithm", "")
    pub = key_record.get("public_key", "")
    fp = key_record.get("fingerprint", "")
    sig = key_record.get("signature", "")

    try:
        expected_fp = fingerprint_from_public_key(pub, algo)
    except ValueError as exc:
        return False, [f"Key fingerprint derivation failed: {exc}"]

    if fp != expected_fp:
        errors.append(f"Key fingerprint mismatch: declared {fp}, derived {expected_fp}")

    digest = canonical_object_hash(key_record, exclude_keys=("signature",))
    if not verify_digest_signature(pub, algo, digest, sig):
        errors.append(f"Invalid self-signature on key record {fp}")

    return len(errors) == 0, errors
