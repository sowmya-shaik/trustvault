"""Cryptographic helpers for passwords, opaque sessions, and audit HMAC chaining."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Argon2id with OWASP-aligned parameters for memory-hard password hashing
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
)

GENESIS_HASH = "0" * 64


def utcnow() -> datetime:
    """Return timezone-aware current UTC timestamp."""
    return datetime.now(timezone.utc)


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against its stored Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def generate_session_token() -> str:
    """Generate a 256-bit cryptographically random opaque session token."""
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of an opaque session token for DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def canonical_audit_payload(
    *,
    seq_num: int,
    actor_id: str | None,
    actor_email: str,
    actor_role: str,
    action: str,
    outcome: str,
    document_id: str | None,
    target_user_id: str | None,
    created_at_iso: str,
    metadata: dict[str, Any],
    prev_hash: str,
) -> str:
    """Build a deterministic canonical JSON string for HMAC-SHA256 chaining."""
    payload = {
        "seq_num": seq_num,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "actor_role": actor_role,
        "action": action,
        "outcome": outcome,
        "document_id": document_id,
        "target_user_id": target_user_id,
        "created_at": created_at_iso,
        "metadata": metadata,
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_audit_hmac(secret: str, canonical_payload: str) -> str:
    """Compute HMAC-SHA256 hex digest for an audit entry."""
    return hmac.new(
        secret.encode("utf-8"),
        canonical_payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
