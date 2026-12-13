"""Document upload, listing, View-only preview rendering, protected download, and deletion."""

from __future__ import annotations

import hashlib
from datetime import timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.dependencies import get_client_ip, get_current_user, get_user_agent
from app.models import Document, DocumentShare, User
from app.schemas import (
    DocumentSummary,
    IntegrityVerifyResponse,
    TextPreviewResponse,
    ViewSessionResponse,
)
from app.security import utcnow
from app.services.audit_service import record_audit_event
from app.services.authz_service import authorize_document_action
from app.storage import (
    PREVIEW_TEXT_MIMES,
    compute_stored_sha256,
    read_private_bytes,
    render_preview_page_png,
    render_preview_text_page,
    shred_private_blob,
    validate_and_store_upload,
)

router = APIRouter(prefix="/api/documents", tags=["documents"])


def _doc_summary(
    doc: Document,
    owner: User,
    access_level: str,
    active_share_count: int = 0,
    expires_at=None,
) -> DocumentSummary:
    return DocumentSummary(
        id=doc.id,
        title=doc.title,
        original_filename=doc.original_filename,
        mime_type=doc.mime_type,
        file_size_bytes=doc.file_size_bytes,
        sha256_checksum=doc.sha256_checksum,
        page_count=doc.page_count,
        owner_id=doc.owner_id,
        owner_name=owner.full_name,
        owner_email=owner.email,
        access_level=access_level,  # type: ignore[arg-type]
        active_share_count=active_share_count,
        expires_at=expires_at,
        created_at=doc.created_at,
    )


async def _read_bounded_upload(file: UploadFile, max_bytes: int) -> bytes:
    """Stream upload in 1 MB chunks and abort early if file exceeds MAX_UPLOAD_MB."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 1024 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            max_mb = max_bytes // (1024 * 1024)
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {max_mb} MB.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("", response_model=DocumentSummary, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentSummary:
    raw_bytes = await _read_bounded_upload(file, settings.max_upload_bytes)
    safe_filename, mime_type, storage_key, sha256_hex, size_bytes, page_count = (
        validate_and_store_upload(
            original_filename=file.filename or "document",
            content=raw_bytes,
            db=db,
        )
    )
    clean_title = (title or safe_filename).strip()[:200] or safe_filename

    try:
        doc = Document(
            owner_id=current_user.id,
            title=clean_title,
            original_filename=safe_filename,
            mime_type=mime_type,
            file_size_bytes=size_bytes,
            storage_key=storage_key,
            sha256_checksum=sha256_hex,
            page_count=page_count,
            status="ACTIVE",
        )
        db.add(doc)
        db.flush()

        record_audit_event(
            db,
            actor_id=current_user.id,
            actor_email=current_user.email,
            actor_role=current_user.role,
            action="UPLOAD",
            outcome="SUCCESS",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            metadata={
                "mime_type": mime_type,
                "file_size_bytes": size_bytes,
                "sha256_checksum": sha256_hex,
            },
        )
        db.commit()
        db.refresh(doc)
    except Exception:
        db.rollback()
        shred_private_blob(storage_key, db=None)
        raise

    return _doc_summary(doc, current_user, "OWNER", active_share_count=0)


@router.get("/owned", response_model=list[DocumentSummary])
def list_owned_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DocumentSummary]:
    docs = (
        db.execute(
            select(Document)
            .where(Document.owner_id == current_user.id, Document.status == "ACTIVE")
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )
    if not docs:
        return []

    doc_ids = [d.id for d in docs]
    now = utcnow()
    counts_rows = db.execute(
        select(DocumentShare.document_id, func.count(DocumentShare.id))
        .where(
            DocumentShare.document_id.in_(doc_ids),
            DocumentShare.status == "ACTIVE",
            (DocumentShare.expires_at.is_(None)) | (DocumentShare.expires_at > now),
        )
        .group_by(DocumentShare.document_id)
    ).all()
    counts_map = {doc_id: count for doc_id, count in counts_rows}

    return [
        _doc_summary(d, current_user, "OWNER", active_share_count=counts_map.get(d.id, 0))
        for d in docs
    ]


@router.get("/shared", response_model=list[DocumentSummary])
def list_shared_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DocumentSummary]:
    now = utcnow()
    rows = db.execute(
        select(Document, DocumentShare, User)
        .join(DocumentShare, DocumentShare.document_id == Document.id)
        .join(User, User.id == Document.owner_id)
        .where(
            DocumentShare.recipient_id == current_user.id,
            DocumentShare.status == "ACTIVE",
            Document.status == "ACTIVE",
        )
        .order_by(DocumentShare.updated_at.desc())
    ).all()

    results: list[DocumentSummary] = []
    for doc, share, owner in rows:
        if share.expires_at is not None:
            exp = share.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= now:
                continue
        results.append(
            _doc_summary(
                doc,
                owner,
                share.permission,
                active_share_count=0,
                expires_at=share.expires_at,
            )
        )
    return results


@router.get("/{doc_id}", response_model=DocumentSummary)
def get_document_metadata(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentSummary:
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="READ_METADATA",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    owner = db.execute(select(User).where(User.id == authz.document.owner_id)).scalar_one()
    share_count = 0
    if authz.access_level in {"OWNER", "ADMIN"}:
        share_count = db.execute(
            select(func.count(DocumentShare.id)).where(
                DocumentShare.document_id == authz.document.id,
                DocumentShare.status == "ACTIVE",
            )
        ).scalar_one()
    return _doc_summary(
        authz.document,
        owner,
        authz.access_level,
        active_share_count=share_count,
        expires_at=authz.share.expires_at if authz.share else None,
    )


@router.post("/{doc_id}/view-session", response_model=ViewSessionResponse)
def start_view_session(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ViewSessionResponse:
    """Authorize VIEW access and emit exactly one VIEW audit log per document open."""
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="VIEW_PREVIEW",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document
    preview_mode = "TEXT" if doc.mime_type in PREVIEW_TEXT_MIMES else "IMAGE_PAGES"
    watermark = f"TRUSTVAULT • {current_user.email} • {utcnow().strftime('%Y-%m-%d %H:%M UTC')}"

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="VIEW",
        outcome="SUCCESS",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"access_level": authz.access_level, "preview_mode": preview_mode},
    )
    db.commit()

    return ViewSessionResponse(
        document_id=doc.id,
        title=doc.title,
        mime_type=doc.mime_type,
        page_count=doc.page_count,
        preview_mode=preview_mode,  # type: ignore[arg-type]
        access_level=authz.access_level,  # type: ignore[arg-type]
        watermark_text=watermark,
    )


@router.get("/{doc_id}/preview/pages/{page_number}")
def get_preview_page(
    doc_id: str,
    page_number: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Re-verify permission LIVE on every page fetch so revocation is instantaneous (G2)."""
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="VIEW_PREVIEW",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document
    watermark = f"TRUSTVAULT VIEW-ONLY • {current_user.email}"

    if doc.mime_type in PREVIEW_TEXT_MIMES:
        content, total_pages = render_preview_text_page(
            storage_key=doc.storage_key,
            mime_type=doc.mime_type,
            page_number=page_number,
            db=db,
        )
        return TextPreviewResponse(
            document_id=doc.id,
            page_number=page_number,
            total_pages=total_pages,
            content=content,
            watermark_text=watermark,
        )

    png_bytes = render_preview_page_png(
        storage_key=doc.storage_key,
        mime_type=doc.mime_type,
        page_number=page_number,
        watermark_text=watermark,
        db=db,
    )
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{doc_id}/download")
def download_document(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Strictly requires OWNER or DOWNLOAD permission (blocks VIEW users with 403)."""
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="DOWNLOAD_RAW",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document
    raw_bytes = read_private_bytes(doc.storage_key, db=db)
    if hashlib.sha256(raw_bytes).hexdigest() != doc.sha256_checksum:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Document SHA-256 integrity verification failed.",
        )

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="DOWNLOAD",
        outcome="SUCCESS",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"access_level": authz.access_level, "file_size_bytes": doc.file_size_bytes},
    )
    db.commit()

    safe_dl_name = doc.original_filename.replace('"', "")
    return Response(
        content=raw_bytes,
        media_type=doc.mime_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_dl_name}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
            "Pragma": "no-cache",
        },
    )


@router.post("/{doc_id}/verify-integrity", response_model=IntegrityVerifyResponse)
def verify_document_integrity(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IntegrityVerifyResponse:
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="READ_METADATA",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document
    actual = compute_stored_sha256(doc.storage_key, db=db)
    if actual is None:
        return IntegrityVerifyResponse(
            document_id=doc.id,
            valid=False,
            expected_sha256=doc.sha256_checksum,
            actual_sha256=None,
            reason="Stored blob missing from private storage.",
        )
    valid = actual == doc.sha256_checksum
    return IntegrityVerifyResponse(
        document_id=doc.id,
        valid=valid,
        expected_sha256=doc.sha256_checksum,
        actual_sha256=actual,
        reason="SHA-256 checksum matches original upload." if valid else "File checksum mismatch detected!",
    )


@router.delete("/{doc_id}")
def delete_document(
    doc_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    authz = authorize_document_action(
        db,
        actor=current_user,
        document_id=doc_id,
        capability="DELETE_DOC",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    doc = authz.document
    now = utcnow()

    doc.status = "DELETED"
    doc.deleted_at = now
    doc.deleted_by = current_user.id

    active_shares = (
        db.execute(
            select(DocumentShare).where(
                DocumentShare.document_id == doc.id,
                DocumentShare.status == "ACTIVE",
            )
        )
        .scalars()
        .all()
    )
    for share in active_shares:
        share.status = "REVOKED"
        share.revoked_at = now
        share.revoked_by = current_user.id

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="DELETE",
        outcome="SUCCESS",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"revoked_shares_count": len(active_shares)},
    )
    shred_private_blob(doc.storage_key, db=db)
    db.commit()

    return {"message": "Document permanently deleted and all active shares revoked."}
