"""Optional local demo seed script creating realistic test users and sample confidential docs."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pymupdf as fitz
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import engine, init_db
from app.models import Document, DocumentShare, User
from app.security import hash_password
from app.services.audit_service import record_audit_event
from app.storage import validate_and_store_upload


def _make_demo_pdf(title: str, lines: list[str]) -> bytes:
    doc = fitz.open()
    for page_idx in range(2):
        page = doc.new_page()
        page.insert_text((72, 72), f"{title} — Page {page_idx + 1}")
        y = 110
        for line in lines:
            page.insert_text((72, y), line)
            y += 22
    raw = doc.tobytes()
    doc.close()
    return raw


def seed() -> None:
    init_db(engine)
    with Session(engine) as db:
        users_spec = [
            ("admin@trustvault.com", "Security Admin", "AdminDemo!2026", "ADMIN"),
            ("alice@trustvault.com", "Alice Verma (Owner)", "AliceDemo!2026", "USER"),
            ("bob@trustvault.com", "Bob Nair (Reviewer)", "BobDemo!2026", "USER"),
            ("charlie@trustvault.com", "Charlie Rao (External)", "CharlieDemo!2026", "USER"),
        ]
        user_map: dict[str, User] = {}
        for email, name, pw, role in users_spec:
            u = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
            if u is None:
                u = User(
                    email=email,
                    full_name=name,
                    password_hash=hash_password(pw),
                    role=role,
                    is_active=True,
                )
                db.add(u)
                db.flush()
                record_audit_event(
                    db,
                    actor_id=u.id,
                    actor_email=u.email,
                    actor_role=u.role,
                    action="SIGNUP",
                    outcome="SUCCESS",
                    metadata={"seeded": True},
                )
            user_map[email] = u

        alice = user_map["alice@trustvault.com"]
        bob = user_map["bob@trustvault.com"]

        existing_docs = db.execute(
            select(Document).where(Document.owner_id == alice.id)
        ).scalars().all()

        if not existing_docs:
            pdf_bytes = _make_demo_pdf(
                "Q4 Security Architecture & Merger Brief",
                [
                    "Classification: CONFIDENTIAL - INTERNAL REVIEW ONLY",
                    "1. Zero-trust server-side authorization enforced on all endpoints.",
                    "2. View-only recipients receive watermarked raster previews.",
                    "3. Revocation invalidates access immediately across all links.",
                ],
            )
            safe_name, mime, key, checksum, size, pages = validate_and_store_upload(
                original_filename="Q4_Security_Brief.pdf",
                content=pdf_bytes,
                db=db,
            )
            doc = Document(
                owner_id=alice.id,
                title="Q4 Security Architecture Brief",
                original_filename=safe_name,
                mime_type=mime,
                file_size_bytes=size,
                storage_key=key,
                sha256_checksum=checksum,
                page_count=pages,
                status="ACTIVE",
            )
            db.add(doc)
            db.flush()
            record_audit_event(
                db,
                actor_id=alice.id,
                actor_email=alice.email,
                actor_role=alice.role,
                action="UPLOAD",
                outcome="SUCCESS",
                document_id=doc.id,
                document_title=doc.title,
                metadata={"seeded": True},
            )
            share = DocumentShare(
                document_id=doc.id,
                recipient_id=bob.id,
                granted_by=alice.id,
                permission="VIEW",
                status="ACTIVE",
            )
            db.add(share)
            db.flush()
            record_audit_event(
                db,
                actor_id=alice.id,
                actor_email=alice.email,
                actor_role=alice.role,
                action="SHARE",
                outcome="SUCCESS",
                document_id=doc.id,
                document_title=doc.title,
                target_user_id=bob.id,
                metadata={"recipient_email": bob.email, "permission": "VIEW"},
            )

        db.commit()
    print("Demo users and sample confidential document seeded successfully.")


if __name__ == "__main__":
    seed()
