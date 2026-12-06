"""Additional tests for document integrity, soft-delete audit preservation, text preview, and threat analytics."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models import Document


def _signup(client: TestClient, email: str, name: str, password: str = "StrongPass!123"):
    resp = client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": name, "password": password},
    )
    assert resp.status_code == 201
    return resp.json()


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

    # Integrity verification succeeds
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
    # Post-revocation replay attempts trigger analytics alerts
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 403

    analytics = alice.get("/api/audit/analytics").json()
    alert_codes = {a["code"] for a in analytics["alerts"]}
    assert "POST_REVOCATION_REPLAY" in alert_codes
    assert "UNAUTHORIZED_ACCESS_PROBE" in alert_codes

    # Delete document: shreds physical blob on disk, revokes shares, preserves audit logs
    with SessionLocal() as db:
        doc_row = db.execute(select(Document).where(Document.id == doc_id)).scalar_one()
        blob_path = Path(storage_dir) / doc_row.storage_key
        assert blob_path.is_file()

    assert alice.delete(f"/api/documents/{doc_id}").status_code == 200
    assert not blob_path.exists()
    assert alice.get(f"/api/documents/{doc_id}").status_code == 404
