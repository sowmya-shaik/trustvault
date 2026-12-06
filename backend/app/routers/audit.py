"""Audit trail inspection, cryptographic chain verification, and security analytics routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_client_ip, get_current_user, get_user_agent, require_admin
from app.models import AuditLog, User
from app.schemas import AnalyticsResponse, AuditLogItem, AuditVerifyResponse
from app.services.audit_service import compute_security_analytics, verify_audit_chain
from app.services.authz_service import authorize_document_action

router = APIRouter(tags=["audit"])


def _to_audit_item(row: AuditLog) -> AuditLogItem:
    return AuditLogItem(
        id=row.id,
        seq_num=row.seq_num,
        actor_id=row.actor_id,
        actor_email=row.actor_email_snapshot,
        actor_role=row.actor_role_snapshot,
        action=row.action,
        outcome=row.outcome,  # type: ignore[arg-type]
        document_id=row.document_id,
        document_title=row.document_title_snapshot,
        target_user_id=row.target_user_id,
        ip_address=row.ip_address,
        metadata=row.metadata_json or {},
        prev_hash=row.prev_hash,
        entry_hash=row.entry_hash,
        created_at=row.created_at,
    )


@router.get("/api/documents/{doc_id}/audit", response_model=list[AuditLogItem])
def get_document_audit_trail(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AuditLogItem]:
    """Document owners and authorized admins can inspect audit history for a document."""
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="VIEW_DOC_AUDIT",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    rows = (
        db.execute(
            select(AuditLog)
            .where(AuditLog.document_id == authz.document.id)
            .order_by(AuditLog.seq_num.desc())
        )
        .scalars()
        .all()
    )
    return [_to_audit_item(r) for r in rows]


@router.get("/api/audit", response_model=list[AuditLogItem])
def get_system_audit_trail(
    action: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    actor_email: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[AuditLogItem]:
    """Admin-only global tamper-evident audit log explorer."""
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action.strip().upper())
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome.strip().upper())
    if actor_email:
        stmt = stmt.where(AuditLog.actor_email_snapshot.ilike(f"%{actor_email.strip()}%"))

    rows = (
        db.execute(stmt.order_by(AuditLog.seq_num.desc()).limit(limit))
        .scalars()
        .all()
    )
    return [_to_audit_item(r) for r in rows]


@router.get("/api/audit/verify", response_model=AuditVerifyResponse)
def verify_audit_integrity(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AuditVerifyResponse:
    """Admin-only verification of sequential HMAC-SHA256 hash chain."""
    return verify_audit_chain(db)


@router.get("/api/audit/analytics", response_model=AnalyticsResponse)
def get_security_analytics(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalyticsResponse:
    """Security event metrics & anomaly detection (scoped to Owner docs, or global for Admin)."""
    return compute_security_analytics(db, viewer=current_user)
