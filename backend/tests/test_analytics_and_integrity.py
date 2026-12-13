"""Tests for AES-256-GCM at-rest encryption, DOCX safe preview, audit mirror, integrity, and analytics."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import storage as storage_module
from app.models import Document, DocumentBlob
from app.routers import documents as documents_router
from app.services import audit_service as audit_service_module


def _signup(client: TestClient, email: str, name: str, password: str = "StrongPass!123"):
    resp = client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": name, "password": password},
    )
    assert resp.status_code == 201
    return resp.json()


def _make_docx(paragraphs: list[str]) -> bytes:
    body_xml = "".join(
        f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body_xml}</w:body></w:document>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def test_text_preview_integrity_delete_and_analytics_alerts(client_factory, isolated_env):
    _, SessionLocal, storage_dir = isolated_env
    alice = client_factory()
    bob = client_factory()

    _signup(alice, "alice@test.com", "Alice Owner")
    bob_user = _signup(bob, "bob@test.com", "Bob Recipient")

    # Upload confidential UTF-8 text report
    secret_text = b"CONFIDENTIAL TRUSTVAULT MEMO\nLine 2: Revenue = $4.2M\n"
    up = alice.post(
        "/api/documents",
        files={"file": ("memo.txt", secret_text, "text/plain")},
        data={"title": "Confidential Memo"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Verify stored blob on disk is TVENV1 envelope-encrypted ciphertext (never plaintext)
    with SessionLocal() as db:
        doc_row = db.execute(select(Document).where(Document.id == doc_id)).scalar_one()
        blob_path = Path(storage_dir) / doc_row.storage_key
        raw_disk = blob_path.read_bytes()
        assert raw_disk.startswith(b"TVENV1")
        assert b"CONFIDENTIAL TRUSTVAULT MEMO" not in raw_disk

    # Integrity verification decrypts and matches original SHA-256
    integrity = alice.post(f"/api/documents/{doc_id}/verify-integrity")
    assert integrity.status_code == 200
    assert integrity.json()["valid"] is True

    # Share VIEW with Bob -> Bob views text preview -> Download blocked -> Revoked -> Bob replays
    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@test.com", "permission": "VIEW"},
    )
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 200
    txt_page = bob.get(f"/api/documents/{doc_id}/preview/pages/1")
    assert txt_page.status_code == 200
    assert "CONFIDENTIAL TRUSTVAULT MEMO" in txt_page.json()["content"]
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    alice.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}")
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 403

    analytics = alice.get("/api/audit/analytics").json()
    alert_codes = {a["code"] for a in analytics["alerts"]}
    assert "POST_REVOCATION_REPLAY" in alert_codes
    assert "UNAUTHORIZED_ACCESS_PROBE" in alert_codes

    # Audit mirror file received all committed events out-of-band
    mirror_lines = audit_service_module.settings.audit_mirror_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(mirror_lines) >= 6
    parsed_first = json.loads(mirror_lines[0])
    assert parsed_first["seq_num"] == 1
    assert "entry_hash" in parsed_first

    # Delete document: shreds physical blob on disk, revokes shares, preserves audit logs
    assert alice.delete(f"/api/documents/{doc_id}").status_code == 200
    assert not blob_path.exists()
    assert alice.get(f"/api/documents/{doc_id}").status_code == 404


def test_docx_safe_preview_and_aes_disk_tamper_detection(client_factory, isolated_env):
    _, SessionLocal, storage_dir = isolated_env
    alice = client_factory()
    bob = client_factory()

    _signup(alice, "alice@test.com", "Alice")
    _signup(bob, "bob@test.com", "Bob")

    # Reject fake ZIP masquerading as .docx
    fake_docx = alice.post(
        "/api/documents",
        files={"file": ("fake.docx", b"not-a-zip", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    )
    assert fake_docx.status_code == 400

    docx_bytes = _make_docx(["Board Resolution 2026", "Clause 1: Zero Trust Access Control"])
    up = alice.post(
        "/api/documents",
        files={
            "file": (
                "resolution.docx",
                docx_bytes,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
        data={"title": "Board Resolution"},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Share VIEW with Bob -> gets extracted read-only text, blocked on /download
    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@test.com", "permission": "VIEW"},
    )
    vs = bob.post(f"/api/documents/{doc_id}/view-session")
    assert vs.status_code == 200
    assert vs.json()["preview_mode"] == "TEXT"

    page = bob.get(f"/api/documents/{doc_id}/preview/pages/1")
    assert page.status_code == 200
    assert "Board Resolution 2026" in page.json()["content"]
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Corrupt 1 byte in encrypted blob on disk -> AES-GCM authentication tag catches tampering
    with SessionLocal() as db:
        doc_row = db.execute(select(Document).where(Document.id == doc_id)).scalar_one()
        blob_path = Path(storage_dir) / doc_row.storage_key
        corrupted = bytearray(blob_path.read_bytes())
        corrupted[-1] ^= 0xFF
        blob_path.write_bytes(bytes(corrupted))

    tampered = alice.post(f"/api/documents/{doc_id}/verify-integrity")
    assert tampered.status_code == 200
    assert tampered.json()["valid"] is False


def test_password_rotation_revokes_other_sessions(client_factory):
    s1 = client_factory()
    s2 = client_factory()

    s1.post(
        "/api/auth/signup",
        json={"email": "rotate@test.com", "full_name": "Rotate User", "password": "OldPass!123"},
    )
    assert s2.post(
        "/api/auth/login",
        json={"email": "rotate@test.com", "password": "OldPass!123"},
    ).status_code == 200

    # Rotate password from s1 -> s2 is immediately invalidated
    rot = s1.post(
        "/api/auth/change-password",
        json={"current_password": "OldPass!123", "new_password": "NewPass!456"},
    )
    assert rot.status_code == 200
    assert s1.get("/api/auth/me").status_code == 200
    assert s2.get("/api/auth/me").status_code == 401

    # Old password fails; new password works
    assert client_factory().post(
        "/api/auth/login",
        json={"email": "rotate@test.com", "password": "OldPass!123"},
    ).status_code == 401
    assert client_factory().post(
        "/api/auth/login",
        json={"email": "rotate@test.com", "password": "NewPass!456"},
    ).status_code == 200


def test_email_otp_verification_lockout_and_verified_share_policy(client_factory):
    alice = client_factory()
    bob = client_factory()

    alice_u = alice.post(
        "/api/auth/signup",
        json={"email": "alice.ver@test.com", "full_name": "Alice Verified", "password": "StrongPass!123"},
    ).json()
    assert alice_u["email_verified"] is False

    bob.post(
        "/api/auth/signup",
        json={"email": "bob.unver@test.com", "full_name": "Bob Unverified", "password": "StrongPass!123"},
    )

    # Upload a document and share with require_verified=True
    up = alice.post(
        "/api/documents",
        files={"file": ("secret.txt", b"Verified-only classified memo", "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    share = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={
            "recipient_email": "bob.unver@test.com",
            "permission": "VIEW",
            "require_verified": True,
        },
    )
    assert share.status_code == 201
    assert share.json()["require_verified_recipient"] is True

    # Unverified Bob is blocked by require_verified_recipient policy -> 403
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 403

    # Request OTP in sandbox mode & verify 5-attempt lockout
    sent = bob.post("/api/auth/send-verification")
    assert sent.status_code == 200
    assert sent.json()["delivery_mode"] == "sandbox"
    otp1 = sent.json()["demo_code"]
    assert len(otp1) == 6

    wrong_otp = "000000" if otp1 != "000000" else "999999"
    for _ in range(4):
        assert bob.post("/api/auth/verify-email", json={"code": wrong_otp}).status_code == 400
    # 5th wrong guess invalidates OTP and returns 429
    assert bob.post("/api/auth/verify-email", json={"code": wrong_otp}).status_code == 429
    # Even the old valid OTP is now invalidated
    assert bob.post("/api/auth/verify-email", json={"code": otp1}).status_code == 400

    # Request fresh OTP and verify successfully
    sent2 = bob.post("/api/auth/send-verification")
    assert sent2.status_code == 200
    otp2 = sent2.json()["demo_code"]
    verified = bob.post("/api/auth/verify-email", json={"code": otp2})
    assert verified.status_code == 200
    assert verified.json()["email_verified"] is True

    # Now Bob can access the restricted share seamlessly
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 200


def test_database_blob_storage_envelope_and_shredding(client_factory, isolated_env, monkeypatch: pytest.MonkeyPatch):
    _, SessionLocal, storage_dir = isolated_env
    patched = replace(storage_module.settings, storage_backend="database")
    monkeypatch.setattr(storage_module, "settings", patched)

    alice = client_factory()
    _signup(alice, "alice.dbblob@test.com", "Alice DB Blob")

    secret = b"Database-backed durable confidential payload"
    up = alice.post(
        "/api/documents",
        files={"file": ("durable.txt", secret, "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    with SessionLocal() as db:
        doc_row = db.execute(select(Document).where(Document.id == doc_id)).scalar_one()
        blob_row = db.execute(
            select(DocumentBlob).where(DocumentBlob.storage_key == doc_row.storage_key)
        ).scalar_one_or_none()
        assert blob_row is not None
        assert bytes(blob_row.encrypted_payload).startswith(b"TVENV1")
        assert secret not in bytes(blob_row.encrypted_payload)
        assert not (Path(storage_dir) / doc_row.storage_key).exists()

    # Integrity verification, preview, and download all work from DB blob
    assert alice.post(f"/api/documents/{doc_id}/verify-integrity").json()["valid"] is True
    assert alice.post(f"/api/documents/{doc_id}/view-session").status_code == 200
    assert alice.get(f"/api/documents/{doc_id}/preview/pages/1").json()["content"] == secret.decode()
    dl = alice.get(f"/api/documents/{doc_id}/download")
    assert dl.status_code == 200
    assert dl.content == secret

    # Deleting document shreds the DB blob row atomically
    assert alice.delete(f"/api/documents/{doc_id}").status_code == 200
    with SessionLocal() as db:
        gone = db.execute(
            select(DocumentBlob).where(DocumentBlob.storage_key == doc_row.storage_key)
        ).scalar_one_or_none()
        assert gone is None


def test_oversized_upload_rejected_early(client_factory, isolated_env, monkeypatch: pytest.MonkeyPatch):
    patched = replace(documents_router.settings, max_upload_bytes=1024)
    monkeypatch.setattr(documents_router, "settings", patched)

    alice = client_factory()
    _signup(alice, "alice.size@test.com", "Alice Size")

    too_big = b"A" * 2048
    res = alice.post(
        "/api/documents",
        files={"file": ("big.txt", too_big, "text/plain")},
    )
    assert res.status_code == 413
