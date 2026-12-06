"""Tamper-evident append-only audit service and security anomaly analytics."""

from __future__ import annotations

import json
import threading
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuditChainState, AuditLog, Document, DocumentShare, User
from app.schemas import AnalyticsResponse, AuditVerifyResponse, SecurityAlert
from app.security import (
    GENESIS_HASH,
    canonical_audit_payload,
    compute_audit_hmac,
    utcnow,
)

# Serializes chain-head updates within a single process when running on SQLite.
# On PostgreSQL, row-level `SELECT ... FOR UPDATE` provides cross-process serialization.
_sqlite_chain_lock = threading.Lock()
_mirror_file_lock = threading.Lock()


def _flush_audit_mirrors(session: Session) -> None:
    pending = session.info.pop("_pending_audit_mirrors", [])
    if not pending:
        return
    with _mirror_file_lock:
        with settings.audit_mirror_path.open("a", encoding="utf-8") as fh:
            for item in pending:
                fh.write(json.dumps(item, separators=(",", ":"), ensure_ascii=True) + "\n")
    if settings.audit_webhook_url:
        for item in pending:
            try:
                httpx.post(settings.audit_webhook_url, json=item, timeout=2.0)
            except Exception:
                pass


def _clear_audit_mirrors(session: Session) -> None:
    session.info.pop("_pending_audit_mirrors", None)


def _queue_audit_mirror(db: Session, payload: dict[str, Any]) -> None:
    if not db.info.get("_audit_mirror_hooked"):
        event.listen(db, "after_commit", _flush_audit_mirrors)
        event.listen(db, "after_rollback", _clear_audit_mirrors)
        db.info["_audit_mirror_hooked"] = True
    db.info.setdefault("_pending_audit_mirrors", []).append(payload)


def _format_iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds")


def record_audit_event(
    db: Session,
    *,
    actor_id: str | None,
    actor_email: str,
    actor_role: str,
    action: str,
    outcome: str,
    document_id: str | None = None,
    document_title: str | None = None,
    target_user_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a single tamper-evident entry to audit_logs inside the caller's transaction."""
    dialect = db.get_bind().dialect.name
    meta = metadata or {}
    created_at = utcnow()
    created_iso = _format_iso_utc(created_at)

    def _append() -> AuditLog:
        stmt = select(AuditChainState).where(AuditChainState.id == 1)
        if dialect == "postgresql":
            stmt = stmt.with_for_update()

        chain_state = db.execute(stmt).scalar_one_or_none()
        if chain_state is None:
            chain_state = AuditChainState(id=1, last_seq=0, last_hash=GENESIS_HASH)
            db.add(chain_state)
            db.flush()

        next_seq = chain_state.last_seq + 1
        prev_hash = chain_state.last_hash

        canonical = canonical_audit_payload(
            seq_num=next_seq,
            actor_id=actor_id,
            actor_email=actor_email,
            actor_role=actor_role,
            action=action,
            outcome=outcome,
            document_id=document_id,
            target_user_id=target_user_id,
            created_at_iso=created_iso,
            metadata=meta,
            prev_hash=prev_hash,
        )
        entry_hash = compute_audit_hmac(settings.audit_hmac_secret, canonical)

        entry = AuditLog(
            id=str(uuid.uuid4()),
            seq_num=next_seq,
            actor_id=actor_id,
            actor_email_snapshot=actor_email,
            actor_role_snapshot=actor_role,
            action=action,
            outcome=outcome,
            document_id=document_id,
            document_title_snapshot=document_title,
            target_user_id=target_user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata_json=meta,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=created_at,
        )
        db.add(entry)
        chain_state.last_seq = next_seq
        chain_state.last_hash = entry_hash
        db.flush()
        _queue_audit_mirror(
            db,
            {
                "id": entry.id,
                "seq_num": next_seq,
                "actor_id": actor_id,
                "actor_email": actor_email,
                "actor_role": actor_role,
                "action": action,
                "outcome": outcome,
                "document_id": document_id,
                "target_user_id": target_user_id,
                "created_at": created_iso,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            },
        )
        return entry

    if dialect == "sqlite":
        with _sqlite_chain_lock:
            return _append()
    return _append()


def record_isolated_audit_event(
    bind_engine,
    **kwargs: Any,
) -> None:
    """Persist an audit entry (e.g., ACCESS_DENIED / LOGIN_FAILED) in its own committed transaction."""
    with Session(bind=bind_engine) as audit_db:
        record_audit_event(audit_db, **kwargs)
        audit_db.commit()


def verify_audit_chain(db: Session) -> AuditVerifyResponse:
    """Verify sequential continuity, prev_hash linkage, and HMAC-SHA256 for all audit logs."""
    rows = (
        db.execute(select(AuditLog).order_by(AuditLog.seq_num.asc()))
        .scalars()
        .all()
    )
    expected_seq = 1
    expected_prev = GENESIS_HASH

    for row in rows:
        if row.seq_num != expected_seq:
            return AuditVerifyResponse(
                valid=False,
                total_entries=len(rows),
                broken_at_seq=expected_seq,
                reason=f"Sequence gap detected: expected seq_num={expected_seq}, found {row.seq_num}.",
            )
        if row.prev_hash != expected_prev:
            return AuditVerifyResponse(
                valid=False,
                total_entries=len(rows),
                broken_at_seq=row.seq_num,
                reason=f"Chain linkage broken at seq_num={row.seq_num}: prev_hash mismatch.",
            )

        canonical = canonical_audit_payload(
            seq_num=row.seq_num,
            actor_id=row.actor_id,
            actor_email=row.actor_email_snapshot,
            actor_role=row.actor_role_snapshot,
            action=row.action,
            outcome=row.outcome,
            document_id=row.document_id,
            target_user_id=row.target_user_id,
            created_at_iso=_format_iso_utc(row.created_at),
            metadata=row.metadata_json or {},
            prev_hash=row.prev_hash,
        )
        recomputed = compute_audit_hmac(settings.audit_hmac_secret, canonical)
        if recomputed != row.entry_hash:
            return AuditVerifyResponse(
                valid=False,
                total_entries=len(rows),
                broken_at_seq=row.seq_num,
                reason=f"HMAC signature mismatch at seq_num={row.seq_num}: record payload tampered.",
            )

        expected_seq += 1
        expected_prev = row.entry_hash

    mirror_verified = False
    if settings.audit_mirror_path.is_file():
        mirror_lines = [
            line.strip()
            for line in settings.audit_mirror_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if mirror_lines:
            db_hashes = {row.seq_num: row.entry_hash for row in rows}
            for raw_line in mirror_lines:
                item = json.loads(raw_line)
                m_seq = int(item["seq_num"])
                if db_hashes.get(m_seq) != item["entry_hash"]:
                    return AuditVerifyResponse(
                        valid=False,
                        total_entries=len(rows),
                        broken_at_seq=m_seq,
                        reason=f"Out-of-band audit mirror mismatch at seq_num={m_seq}: database altered or truncated.",
                    )
            mirror_verified = True

    return AuditVerifyResponse(
        valid=True,
        total_entries=len(rows),
        broken_at_seq=None,
        reason=(
            "All audit entries verified against HMAC-SHA256 hash chain and out-of-band mirror."
            if rows and mirror_verified
            else "All audit entries verified against HMAC-SHA256 hash chain."
            if rows
            else "Audit log is empty (genesis state valid)."
        ),
    )


def compute_security_analytics(
    db: Session,
    *,
    viewer: User,
) -> AnalyticsResponse:
    """Compute security event metrics, daily trends, and anomaly alerts."""
    now = utcnow()
    since_24h = now - timedelta(hours=24)
    since_7d = now - timedelta(days=6)

    if viewer.role == "ADMIN":
        doc_count = db.execute(
            select(func.count(Document.id)).where(Document.status == "ACTIVE")
        ).scalar_one()
        share_count = db.execute(
            select(func.count(DocumentShare.id)).where(DocumentShare.status == "ACTIVE")
        ).scalar_one()
        logs = db.execute(select(AuditLog).order_by(AuditLog.created_at.desc())).scalars().all()
    else:
        owned_doc_ids = (
            db.execute(select(Document.id).where(Document.owner_id == viewer.id))
            .scalars()
            .all()
        )
        doc_count = db.execute(
            select(func.count(Document.id)).where(
                Document.owner_id == viewer.id, Document.status == "ACTIVE"
            )
        ).scalar_one()
        share_count = db.execute(
            select(func.count(DocumentShare.id))
            .join(Document, Document.id == DocumentShare.document_id)
            .where(
                Document.owner_id == viewer.id,
                Document.status == "ACTIVE",
                DocumentShare.status == "ACTIVE",
            )
        ).scalar_one()
        if owned_doc_ids:
            logs = (
                db.execute(
                    select(AuditLog)
                    .where(AuditLog.document_id.in_(owned_doc_ids))
                    .order_by(AuditLog.created_at.desc())
                )
                .scalars()
                .all()
            )
        else:
            logs = []

    action_counts = Counter(log.action for log in logs)
    denied_24h = 0
    failed_logins_24h = 0

    daily_buckets: dict[str, dict[str, int]] = {}
    for offset in range(7):
        day_str = (since_7d + timedelta(days=offset)).strftime("%Y-%m-%d")
        daily_buckets[day_str] = {"success": 0, "denied": 0}

    denied_by_actor: dict[str, list[AuditLog]] = defaultdict(list)
    failed_login_by_email: dict[str, list[AuditLog]] = defaultdict(list)
    post_revoke_hits: dict[tuple[str, str], list[AuditLog]] = defaultdict(list)

    for log in logs:
        ts = log.created_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        day_key = ts.astimezone(timezone.utc).strftime("%Y-%m-%d")
        if day_key in daily_buckets:
            if log.outcome == "DENIED":
                daily_buckets[day_key]["denied"] += 1
            else:
                daily_buckets[day_key]["success"] += 1

        if ts >= since_24h:
            if log.outcome == "DENIED":
                denied_24h += 1
                denied_by_actor[log.actor_email_snapshot].append(log)
                if log.action == "ACCESS_DENIED" and log.document_id and (log.metadata_json or {}).get("reason") == "revoked_or_missing_share":
                    # Check if this actor ever had a revoked share on this document
                    if log.actor_id:
                        post_revoke_hits[(log.actor_email_snapshot, log.document_id)].append(log)
            if log.action == "LOGIN_FAILED":
                failed_logins_24h += 1
                failed_login_by_email[log.actor_email_snapshot].append(log)

    alerts: list[SecurityAlert] = []

    for email, events in failed_login_by_email.items():
        if len(events) >= 3:
            alerts.append(
                SecurityAlert(
                    severity="HIGH",
                    code="BRUTE_FORCE_LOGIN",
                    title="Repeated Failed Login Attempts",
                    description=f"{len(events)} failed login attempts detected for {email} in the last 24 hours.",
                    actor_email=email,
                    count=len(events),
                    latest_at=events[0].created_at,
                )
            )

    for email, events in denied_by_actor.items():
        if len(events) >= 2:
            alerts.append(
                SecurityAlert(
                    severity="HIGH" if len(events) >= 4 else "MEDIUM",
                    code="UNAUTHORIZED_ACCESS_PROBE",
                    title="Multiple Unauthorized Access Attempts",
                    description=f"{email} triggered {len(events)} denied resource requests (possible IDOR/permission probing).",
                    actor_email=email,
                    count=len(events),
                    latest_at=events[0].created_at,
                )
            )

    for (email, doc_id), events in post_revoke_hits.items():
        if events:
            has_revoked = db.execute(
                select(DocumentShare.id).where(
                    DocumentShare.document_id == doc_id,
                    DocumentShare.status == "REVOKED",
                    DocumentShare.recipient_id == events[0].actor_id,
                )
            ).first()
            if has_revoked:
                alerts.append(
                    SecurityAlert(
                        severity="MEDIUM",
                        code="POST_REVOCATION_REPLAY",
                        title="Post-Revocation Access Replay Blocked",
                        description=f"Revoked user {email} attempted to re-access '{events[0].document_title_snapshot or doc_id}' {len(events)} time(s).",
                        actor_email=email,
                        count=len(events),
                        latest_at=events[0].created_at,
                    )
                )

    if viewer.role == "ADMIN":
        chain_check = verify_audit_chain(db)
        if not chain_check.valid:
            alerts.insert(
                0,
                SecurityAlert(
                    severity="HIGH",
                    code="AUDIT_CHAIN_TAMPERED",
                    title="Audit Trail Integrity Violation",
                    description=chain_check.reason or "Cryptographic audit chain verification failed.",
                    actor_email=None,
                    count=1,
                    latest_at=now,
                ),
            )

    daily_activity = [
        {"date": day, "success": vals["success"], "denied": vals["denied"]}
        for day, vals in daily_buckets.items()
    ]

    return AnalyticsResponse(
        total_documents=doc_count,
        total_active_shares=share_count,
        total_audit_events=len(logs),
        denied_events_24h=denied_24h,
        failed_logins_24h=failed_logins_24h,
        action_breakdown=dict(action_counts),
        daily_activity=daily_activity,
        alerts=alerts,
    )
