"""Comprehensive automated security test suite covering Hard Gates G1-G5."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pymupdf as fitz
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.models import AuditLog, DocumentShare
from app.security import utcnow
from app.services.audit_service import verify_audit_chain


def _make_sample_pdf(num_pages: int = 2) -> bytes:
    doc = fitz.open()
    for i in range(1, num_pages + 1):
        page = doc.new_page()
        page.insert_text((72, 72), f"Confidential TrustVault Page {i}")
    raw = doc.tobytes()
    doc.close()
    return raw


def _signup(client: TestClient, email: str, name: str, password: str = "StrongPass!123"):
    resp = client.post(
        "/api/auth/signup",
        json={"email": email, "full_name": name, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _login(client: TestClient, email: str, password: str = "StrongPass!123"):
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _upload_pdf(client: TestClient, title: str = "Board Strategy.pdf", pages: int = 2):
    pdf_bytes = _make_sample_pdf(pages)
    resp = client.post(
        "/api/documents",
        files={"file": ("strategy.pdf", pdf_bytes, "application/pdf")},
        data={"title": title},
    )
    assert resp.status_code == 201, resp.text
    return resp.json(), pdf_bytes


# ---------------------------------------------------------------------------
# G1: Server-side authorization & IDOR / direct API protection
# ---------------------------------------------------------------------------
def test_g1_unauthorized_and_idor_blocked(client_factory):
    alice = client_factory()
    bob = client_factory()
    anon = client_factory()

    _signup(alice, "alice@test.com", "Alice Owner")
    _signup(bob, "bob@test.com", "Bob Attacker")

    doc, _ = _upload_pdf(alice, "Top Secret Plan")
    doc_id = doc["id"]

    # Unauthenticated direct calls rejected
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401
    assert anon.post(f"/api/documents/{doc_id}/view-session").status_code == 401

    # Bob probing Alice's doc ID across every endpoint -> 403
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/preview/pages/1").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/shares").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403

    # Non-existent / guessed UUID -> 404
    fake_id = "00000000-0000-4000-8000-000000000099"
    assert bob.get(f"/api/documents/{fake_id}").status_code == 404


# ---------------------------------------------------------------------------
# G2: Immediate revocation (old links, old doc IDs, download & preview pages)
# ---------------------------------------------------------------------------
def test_g2_immediate_revocation_kills_old_links_and_ids(client_factory):
    alice = client_factory()
    bob = client_factory()

    _signup(alice, "alice@test.com", "Alice Owner")
    bob_user = _signup(bob, "bob@test.com", "Bob Recipient")

    doc, _ = _upload_pdf(alice, "Q4 Financials", pages=3)
    doc_id = doc["id"]

    # Grant DOWNLOAD access to Bob
    share_resp = alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@test.com", "permission": "DOWNLOAD"},
    )
    assert share_resp.status_code == 201

    # Bob can view page 1 and download before revocation
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/preview/pages/1").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200
    assert len(bob.get("/api/documents/shared").json()) == 1

    # Owner revokes Bob's access
    rev = alice.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}")
    assert rev.status_code == 200

    # Immediately: old preview link (page 2), view-session, metadata, and download ALL fail with 403
    assert bob.get(f"/api/documents/{doc_id}/preview/pages/2").status_code == 403
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403

    # Shared with Me disappears immediately
    assert bob.get("/api/documents/shared").json() == []

    # Cache-Control prevents stale browser caching
    alice_dl = alice.get(f"/api/documents/{doc_id}/download")
    assert "no-store" in alice_dl.headers.get("cache-control", "")


# ---------------------------------------------------------------------------
# G3: Permission enforcement (VIEW cannot download; VIEW serves watermarked PNG)
# ---------------------------------------------------------------------------
def test_g3_view_vs_download_enforcement(client_factory):
    alice = client_factory()
    viewer = client_factory()
    downloader = client_factory()

    _signup(alice, "alice@test.com", "Alice Owner")
    _signup(viewer, "viewer@test.com", "Viewer User")
    _signup(downloader, "dl@test.com", "Downloader User")

    doc, raw_pdf = _upload_pdf(alice, "Merger Memo")
    doc_id = doc["id"]

    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "viewer@test.com", "permission": "VIEW"},
    )
    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "dl@test.com", "permission": "DOWNLOAD"},
    )

    # Viewer can start view session and get watermarked PNG preview (NOT raw PDF)
    vs = viewer.post(f"/api/documents/{doc_id}/view-session")
    assert vs.status_code == 200
    assert vs.json()["access_level"] == "VIEW"

    page1 = viewer.get(f"/api/documents/{doc_id}/preview/pages/1")
    assert page1.status_code == 200
    assert page1.headers["content-type"] == "image/png"
    assert not page1.content.startswith(b"%PDF-")

    # Viewer attempting raw download endpoint -> 403 Forbidden
    blocked_dl = viewer.get(f"/api/documents/{doc_id}/download")
    assert blocked_dl.status_code == 403

    # Downloader succeeds and receives exact original PDF bytes
    ok_dl = downloader.get(f"/api/documents/{doc_id}/download")
    assert ok_dl.status_code == 200
    assert ok_dl.content == raw_pdf
    assert "attachment" in ok_dl.headers.get("content-disposition", "")


# ---------------------------------------------------------------------------
# G4: Owner-only control & Admin boundaries
# ---------------------------------------------------------------------------
def test_g4_owner_only_and_admin_boundaries(client_factory):
    alice = client_factory()
    bob = client_factory()
    charlie = client_factory()
    admin = client_factory()

    _signup(alice, "alice@test.com", "Alice Owner")
    bob_user = _signup(bob, "bob@test.com", "Bob Downloader")
    _signup(charlie, "charlie@test.com", "Charlie Outsider")
    _login(admin, "admin@trustvault.com", "AdminStrongPass!99")

    # Signup mass-assignment attempt for role=ADMIN must be rejected
    evil_signup = client_factory().post(
        "/api/auth/signup",
        json={
            "email": "evil@test.com",
            "full_name": "Evil",
            "password": "StrongPassword!1",
            "role": "ADMIN",
        },
    )
    assert evil_signup.status_code == 422

    doc, _ = _upload_pdf(alice, "IP Patent")
    doc_id = doc["id"]

    # Give Bob DOWNLOAD permission
    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@test.com", "permission": "DOWNLOAD"},
    )

    # Bob (even with DOWNLOAD) CANNOT re-share, revoke, delete, or view audit trail
    assert (
        bob.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": "charlie@test.com", "permission": "VIEW"},
        ).status_code
        == 403
    )
    assert bob.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}").status_code == 403
    assert bob.delete(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403

    # Regular users CANNOT access admin system audit routes
    assert bob.get("/api/audit").status_code == 403
    assert bob.get("/api/audit/verify").status_code == 403

    # Admin CAN inspect document audit & global audit, and verify chain
    assert admin.get(f"/api/documents/{doc_id}/audit").status_code == 200
    assert admin.get("/api/audit").status_code == 200
    assert admin.get("/api/audit/verify").json()["valid"] is True

    # Admin CANNOT silently download or create shares on owner's confidential doc
    assert admin.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert (
        admin.post(
            f"/api/documents/{doc_id}/shares",
            json={"recipient_email": "charlie@test.com", "permission": "VIEW"},
        ).status_code
        == 403
    )


# ---------------------------------------------------------------------------
# G5: Exactly one audit entry per action + tamper-evidence & DB immutability
# ---------------------------------------------------------------------------
def test_g5_single_audit_entry_and_tamper_detection(client_factory, isolated_env):
    engine, SessionLocal, _ = isolated_env
    alice = client_factory()
    bob = client_factory()
    admin = client_factory()

    _signup(alice, "alice@test.com", "Alice Owner")
    bob_user = _signup(bob, "bob@test.com", "Bob User")
    _login(admin, "admin@trustvault.com", "AdminStrongPass!99")

    doc, _ = _upload_pdf(alice, "Audit Spec", pages=3)
    doc_id = doc["id"]

    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@test.com", "permission": "DOWNLOAD"},
    )
    # 1 view-session + 3 page fetches -> must create ONLY 1 VIEW entry
    assert bob.post(f"/api/documents/{doc_id}/view-session").status_code == 200
    for page in (1, 2, 3):
        assert bob.get(f"/api/documents/{doc_id}/preview/pages/{page}").status_code == 200

    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200
    assert alice.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}").status_code == 200

    doc_audit = alice.get(f"/api/documents/{doc_id}/audit").json()
    actions = [entry["action"] for entry in doc_audit]
    assert actions.count("UPLOAD") == 1
    assert actions.count("SHARE") == 1
    assert actions.count("VIEW") == 1
    assert actions.count("DOWNLOAD") == 1
    assert actions.count("REVOKE") == 1

    # Chain verification passes
    verify_res = admin.get("/api/audit/verify").json()
    assert verify_res["valid"] is True

    # Database trigger blocks UPDATE and DELETE on audit_logs
    with engine.begin() as conn:
        with pytest.raises(Exception):
            conn.execute(text("UPDATE audit_logs SET action = 'LOGIN' WHERE seq_num = 1"))
    with engine.begin() as conn:
        with pytest.raises(Exception):
            conn.execute(text("DELETE FROM audit_logs WHERE seq_num = 1"))

    # Even if an attacker dropped triggers and altered a row directly, HMAC chain catches it
    with engine.begin() as conn:
        conn.execute(text("DROP TRIGGER IF EXISTS trg_audit_logs_no_update"))
        conn.execute(text("UPDATE audit_logs SET action = 'VIEW' WHERE seq_num = 2"))

    with SessionLocal() as db:
        tamper_check = verify_audit_chain(db)
        assert tamper_check.valid is False
        assert tamper_check.broken_at_seq == 2


# ---------------------------------------------------------------------------
# Concurrency, Session Expiration/Logout, Expiry, & Upload Security
# ---------------------------------------------------------------------------
def test_concurrent_access_and_revocation_chain_stays_linear(client_factory, isolated_env):
    _, SessionLocal, _ = isolated_env
    alice = client_factory()
    bob = client_factory()

    _signup(alice, "alice@test.com", "Alice")
    bob_user = _signup(bob, "bob@test.com", "Bob")
    doc, _ = _upload_pdf(alice, "Concurrent Doc", pages=2)
    doc_id = doc["id"]

    alice.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "bob@test.com", "permission": "DOWNLOAD"},
    )

    def _bob_download():
        return bob.get(f"/api/documents/{doc_id}/download").status_code

    def _alice_revoke():
        return alice.delete(f"/api/documents/{doc_id}/shares/{bob_user['id']}").status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(_bob_download) for _ in range(4)] + [pool.submit(_alice_revoke)]
        results = [f.result() for f in futures]

    # Every download returned either 200 (pre-revoke) or 403 (post-revoke); revoke returned 200
    assert results[-1] == 200
    assert all(code in (200, 403) for code in results[:-1])

    # Post-revoke must always be 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Hash chain remained strictly linear without sequence gaps or forks
    with SessionLocal() as db:
        assert verify_audit_chain(db).valid is True


def test_session_logout_expiry_and_upload_validation(client_factory, isolated_env):
    _, SessionLocal, _ = isolated_env
    alice = client_factory()

    # Password policy enforcement: reject <8 chars and weak passwords
    short_pw = alice.post(
        "/api/auth/signup",
        json={"email": "short@test.com", "full_name": "Short", "password": "Ab1!"},
    )
    assert short_pw.status_code == 422

    weak_pw = alice.post(
        "/api/auth/signup",
        json={"email": "weak@test.com", "full_name": "Weak", "password": "lowercaseonly"},
    )
    assert weak_pw.status_code == 422

    short_login = alice.post(
        "/api/auth/login",
        json={"email": "short@test.com", "password": "123"},
    )
    assert short_login.status_code == 422

    _signup(alice, "alice@test.com", "Alice")

    # Reject HTML/XSS upload & MIME spoofing (.pdf with non-PDF bytes)
    bad_html = alice.post(
        "/api/documents",
        files={"file": ("evil.html", b"<script>alert(1)</script>", "text/html")},
    )
    assert bad_html.status_code == 400

    spoof_pdf = alice.post(
        "/api/documents",
        files={"file": ("fake.pdf", b"not a real pdf", "application/pdf")},
    )
    assert spoof_pdf.status_code == 400

    # Logout invalidates server-side session immediately
    assert alice.post("/api/auth/logout").status_code == 200
    assert alice.get("/api/auth/me").status_code == 401

    # Expired share check
    bob = client_factory()
    _login(alice, "alice@test.com")
    bob_user = _signup(bob, "bob@test.com", "Bob")
    doc, _ = _upload_pdf(alice, "Timed Secret")
    alice.post(
        f"/api/documents/{doc['id']}/shares",
        json={"recipient_email": "bob@test.com", "permission": "VIEW"},
    )
    with SessionLocal() as db:
        share = db.execute(
            select(DocumentShare).where(
                DocumentShare.document_id == doc["id"],
                DocumentShare.recipient_id == bob_user["id"],
            )
        ).scalar_one()
        share.expires_at = utcnow() - timedelta(minutes=1)
        db.commit()

    assert bob.get(f"/api/documents/{doc['id']}").status_code == 403
