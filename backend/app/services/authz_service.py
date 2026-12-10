"""Centralized server-side authorization guard enforcing G1, G2, G3, and G4."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Document, DocumentShare, User
from app.security import utcnow
from app.services.audit_service import record_audit_event

Capability = Literal[
    "READ_METADATA",
    "VIEW_PREVIEW",
    "DOWNLOAD_RAW",
    "SHARE",
    "REVOKE",
    "DELETE_DOC",
    "VIEW_DOC_AUDIT",
]


@dataclass(frozen=True)
class AuthzResult:
    document: Document
    access_level: Literal["OWNER", "VIEW", "DOWNLOAD", "ADMIN"]
    share: DocumentShare | None = None


def _deny(
    db: Session,
    *,
    actor: User,
    document: Document | None,
    document_id: str,
    capability: Capability,
    reason: str,
    ip_address: str | None,
    user_agent: str | None,
    status_code: int = status.HTTP_403_FORBIDDEN,
    detail: str = "You do not have permission to perform this action.",
) -> None:
    # Roll back any uncommitted state on caller's session, then persist ACCESS_DENIED cleanly
    db.rollback()
    record_audit_event(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        actor_role=actor.role,
        action="ACCESS_DENIED",
        outcome="DENIED",
        document_id=document.id if document else None,
        document_title=document.title if document else None,
        ip_address=ip_address,
        user_agent=user_agent,
        metadata={
            "requested_document_id": document_id,
            "capability": capability,
            "reason": reason,
        },
    )
    db.commit()
    raise HTTPException(status_code=status_code, detail=detail)


def authorize_document_action(
    db: Session,
    *,
    actor: User,
    document_id: str,
    capability: Capability,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> AuthzResult:
    """Verify actor identity, ownership, active share, and capability on the server.

    This single centralized guard enforces:
    - G1: Prevents IDOR / URL tampering / direct API bypass
    - G2: Immediately rejects revoked or expired shares on live DB state
    - G3: Blocks VIEW users from DOWNLOAD_RAW and sharing mutations
    - G4: Restricts SHARE, REVOKE, and DELETE_DOC to Owner (or emergency Admin revoke/delete)
    """
    doc = db.execute(select(Document).where(Document.id == document_id)).scalar_one_or_none()
    if doc is None or doc.status != "ACTIVE":
        _deny(
            db,
            actor=actor,
            document=doc,
            document_id=document_id,
            capability=capability,
            reason="document_not_found_or_deleted",
            ip_address=ip_address,
            user_agent=user_agent,
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found or no longer accessible.",
        )

    assert doc is not None  # for type-checkers

    # 1. Document Owner has full owner rights on their own active document
    if doc.owner_id == actor.id:
        return AuthzResult(document=doc, access_level="OWNER", share=None)

    # 2. Admin Governance Boundaries (G4):
    # Admins can inspect metadata/audit trails and perform emergency revoke/delete,
    # but cannot silently view/download another user's private document or grant shares.
    if actor.role == "ADMIN":
        if capability in {"READ_METADATA", "VIEW_DOC_AUDIT", "REVOKE", "DELETE_DOC"}:
            return AuthzResult(document=doc, access_level="ADMIN", share=None)
        _deny(
            db,
            actor=actor,
            document=doc,
            document_id=document_id,
            capability=capability,
            reason="admin_boundary_restricted",
            ip_address=ip_address,
            user_agent=user_agent,
            detail="Admins cannot access confidential file bytes or create shares on behalf of owners.",
        )

    # 3. Non-owner standard users can NEVER share, revoke, delete, or view document audit trails (G4)
    if capability in {"SHARE", "REVOKE", "DELETE_DOC", "VIEW_DOC_AUDIT"}:
        _deny(
            db,
            actor=actor,
            document=doc,
            document_id=document_id,
            capability=capability,
            reason="owner_only_action",
            ip_address=ip_address,
            user_agent=user_agent,
            detail="Only the document owner can perform this action.",
        )

    # 4. Check live ACTIVE share in DB (G2 immediate revocation + expiry enforcement)
    share = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.recipient_id == actor.id,
            DocumentShare.status == "ACTIVE",
        )
    ).scalar_one_or_none()

    if share is None:
        _deny(
            db,
            actor=actor,
            document=doc,
            document_id=document_id,
            capability=capability,
            reason="revoked_or_missing_share",
            ip_address=ip_address,
            user_agent=user_agent,
            detail="Access denied: you do not have an active share for this document.",
        )

    assert share is not None

    # Check share expiration timestamp if configured
    if share.expires_at is not None:
        exp = share.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= utcnow():
            _deny(
                db,
                actor=actor,
                document=doc,
                document_id=document_id,
                capability=capability,
                reason="share_expired",
                ip_address=ip_address,
                user_agent=user_agent,
                detail="Access denied: your sharing permission has expired.",
            )

    # Check optional verified-email policy enforced on this share
    if share.require_verified_recipient and not actor.email_verified:
        _deny(
            db,
            actor=actor,
            document=doc,
            document_id=document_id,
            capability=capability,
            reason="unverified_email_blocked",
            ip_address=ip_address,
            user_agent=user_agent,
            detail="Access denied: document owner requires email verification before opening this share.",
        )

    # 5. Enforce VIEW vs DOWNLOAD permission boundary (G3)
    if capability == "DOWNLOAD_RAW" and share.permission != "DOWNLOAD":
        _deny(
            db,
            actor=actor,
            document=doc,
            document_id=document_id,
            capability=capability,
            reason="view_only_cannot_download",
            ip_address=ip_address,
            user_agent=user_agent,
            detail="Permission denied: you only have VIEW access and cannot download this document.",
        )

    level: Literal["VIEW", "DOWNLOAD"] = (
        "DOWNLOAD" if share.permission == "DOWNLOAD" else "VIEW"
    )
    return AuthzResult(document=doc, access_level=level, share=share)
