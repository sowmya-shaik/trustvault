"""Document sharing, permission updates, and immediate revocation routes."""

from __future__ import annotations

from datetime import timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_client_ip, get_current_user, get_user_agent
from app.models import DocumentShare, User
from app.schemas import ShareGrantRequest, ShareItem
from app.security import utcnow
from app.services.audit_service import record_audit_event
from app.services.authz_service import authorize_document_action

router = APIRouter(prefix="/api/documents/{doc_id}/shares", tags=["shares"])


def _to_share_item(share: DocumentShare, recipient: User) -> ShareItem:
    return ShareItem(
        id=share.id,
        document_id=share.document_id,
        recipient_id=recipient.id,
        recipient_email=recipient.email,
        recipient_name=recipient.full_name,
        recipient_verified=bool(recipient.email_verified),
        permission=share.permission,  # type: ignore[arg-type]
        status=share.status,  # type: ignore[arg-type]
        require_verified_recipient=bool(share.require_verified_recipient),
        expires_at=share.expires_at,
        created_at=share.created_at,
        updated_at=share.updated_at,
        revoked_at=share.revoked_at,
    )


@router.get("", response_model=list[ShareItem])
def list_document_shares(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ShareItem]:
    # Only document Owner or Admin (audit/governance) can inspect sharing list
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="VIEW_DOC_AUDIT",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    rows = db.execute(
        select(DocumentShare, User)
        .join(User, User.id == DocumentShare.recipient_id)
        .where(DocumentShare.document_id == authz.document.id)
        .order_by(DocumentShare.created_at.desc())
    ).all()
    return [_to_share_item(share, recipient) for share, recipient in rows]


@router.post("", response_model=ShareItem, status_code=status.HTTP_201_CREATED)
def grant_or_update_share(
    doc_id: str,
    payload: ShareGrantRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ShareItem:
    # Strictly owner-only (enforces G4)
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="SHARE",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document

    recipient_email = payload.recipient_email.strip().lower()
    recipient = db.execute(
        select(User).where(User.email == recipient_email, User.is_active.is_(True))
    ).scalar_one_or_none()
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user account not found.",
        )

    if recipient.id == doc.owner_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share a document with its own owner.",
        )

    expires_at = payload.expires_at
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= utcnow():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Expiration time must be in the future.",
            )

    existing_active = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.recipient_id == recipient.id,
            DocumentShare.status == "ACTIVE",
        )
    ).scalar_one_or_none()

    if existing_active is not None:
        old_permission = existing_active.permission
        existing_active.permission = payload.permission
        existing_active.expires_at = expires_at
        existing_active.require_verified_recipient = payload.require_verified
        existing_active.updated_at = utcnow()
        record_audit_event(
            db,
            actor_id=current_user.id,
            actor_email=current_user.email,
            actor_role=current_user.role,
            action="PERMISSION_UPDATED",
            outcome="SUCCESS",
            document_id=doc.id,
            document_title=doc.title,
            target_user_id=recipient.id,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            metadata={
                "recipient_email": recipient.email,
                "old_permission": old_permission,
                "new_permission": payload.permission,
                "require_verified": payload.require_verified,
                "expires_at": expires_at.isoformat() if expires_at else None,
            },
        )
        db.commit()
        db.refresh(existing_active)
        return _to_share_item(existing_active, recipient)

    share = DocumentShare(
        document_id=doc.id,
        recipient_id=recipient.id,
        granted_by=current_user.id,
        permission=payload.permission,
        status="ACTIVE",
        require_verified_recipient=payload.require_verified,
        expires_at=expires_at,
    )
    db.add(share)
    db.flush()

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="SHARE",
        outcome="SUCCESS",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=recipient.id,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={
            "recipient_email": recipient.email,
            "permission": payload.permission,
            "require_verified": payload.require_verified,
            "expires_at": expires_at.isoformat() if expires_at else None,
        },
    )
    db.commit()
    db.refresh(share)
    return _to_share_item(share, recipient)


@router.delete("/{recipient_id}")
def revoke_share(
    doc_id: str,
    recipient_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="REVOKE",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document

    active_share = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.recipient_id == recipient_id,
            DocumentShare.status == "ACTIVE",
        )
    ).scalar_one_or_none()

    if active_share is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active share found for this user.",
        )

    recipient = db.execute(select(User).where(User.id == recipient_id)).scalar_one_or_none()
    now = utcnow()
    active_share.status = "REVOKED"
    active_share.revoked_at = now
    active_share.revoked_by = current_user.id
    active_share.updated_at = now

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="REVOKE",
        outcome="SUCCESS",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=recipient_id,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={
            "recipient_email": recipient.email if recipient else recipient_id,
            "revoked_permission": active_share.permission,
        },
    )
    db.commit()
    return {"message": "Access revoked immediately."}
