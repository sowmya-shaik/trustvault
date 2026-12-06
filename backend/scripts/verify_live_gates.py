"""Standalone live-environment verification script for Hard Gates G1-G5.

Usage:
    python scripts/verify_live_gates.py --base-url http://127.0.0.1:8000
    python scripts/verify_live_gates.py --base-url https://your-deployed-app.vercel.app
"""

from __future__ import annotations

import argparse
import sys
import uuid

import httpx
import pymupdf as fitz


def _make_pdf() -> bytes:
    doc = fitz.open()
    p1 = doc.new_page()
    p1.insert_text((72, 72), "TrustVault Live Verification Page 1")
    p2 = doc.new_page()
    p2.insert_text((72, 72), "TrustVault Live Verification Page 2")
    raw = doc.tobytes()
    doc.close()
    return raw


def run_checks(base_url: str) -> int:
    base_url = base_url.rstrip("/")
    suffix = uuid.uuid4().hex[:8]
    alice_email = f"alice.{suffix}@example.com"
    bob_email = f"bob.{suffix}@example.com"
    charlie_email = f"charlie.{suffix}@example.com"
    password = "VerifyGate!2026"

    alice = httpx.Client(base_url=base_url, timeout=20.0)
    bob = httpx.Client(base_url=base_url, timeout=20.0)
    charlie = httpx.Client(base_url=base_url, timeout=20.0)
    anon = httpx.Client(base_url=base_url, timeout=20.0)

    results: list[tuple[str, bool, str]] = []

    try:
        health = anon.get("/api/health")
        if health.status_code != 200:
            print(f"Health check failed: {health.status_code} {health.text}")
            return 1

        assert alice.post("/api/auth/signup", json={"email": alice_email, "full_name": "Alice Live", "password": password}).status_code == 201
        bob_data = bob.post("/api/auth/signup", json={"email": bob_email, "full_name": "Bob Live", "password": password}).json()
        assert charlie.post("/api/auth/signup", json={"email": charlie_email, "full_name": "Charlie Live", "password": password}).status_code == 201

        pdf_bytes = _make_pdf()
        up = alice.post(
            "/api/documents",
            files={"file": ("live_verify.pdf", pdf_bytes, "application/pdf")},
            data={"title": "Live Gate Probe"},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # G1: IDOR & unauthorized access blocked
        g1_ok = (
            anon.get(f"/api/documents/{doc_id}/download").status_code == 401
            and charlie.get(f"/api/documents/{doc_id}").status_code == 403
            and charlie.get(f"/api/documents/{doc_id}/download").status_code == 403
        )
        results.append(("G1 - Server-Side Authorization & IDOR", g1_ok, "Anon=401, Outsider=403"))

        # G3: VIEW permission cannot download
        alice.post(f"/api/documents/{doc_id}/shares", json={"recipient_email": bob_email, "permission": "VIEW"})
        view_page = bob.get(f"/api/documents/{doc_id}/preview/pages/1")
        view_dl = bob.get(f"/api/documents/{doc_id}/download")
        g3_ok = (
            view_page.status_code == 200
            and view_page.headers.get("content-type", "").startswith("image/png")
            and view_dl.status_code == 403
        )
        results.append(("G3 - View vs Download Enforcement", g3_ok, "Preview=PNG 200, Download=403"))

        # G4: Non-owner cannot share or delete
        g4_ok = (
            bob.post(f"/api/documents/{doc_id}/shares", json={"recipient_email": charlie_email, "permission": "VIEW"}).status_code == 403
            and bob.delete(f"/api/documents/{doc_id}").status_code == 403
        )
        results.append(("G4 - Owner-Only Control", g4_ok, "Recipient share/delete=403"))

        # G2: Immediate revocation kills old links & doc IDs
        alice.post(f"/api/documents/{doc_id}/shares", json={"recipient_email": bob_email, "permission": "DOWNLOAD"})
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200
        assert alice.delete(f"/api/documents/{doc_id}/shares/{bob_data['id']}").status_code == 200
        g2_ok = (
            bob.get(f"/api/documents/{doc_id}/preview/pages/2").status_code == 403
            and bob.get(f"/api/documents/{doc_id}/download").status_code == 403
            and bob.get("/api/documents/shared").json() == []
        )
        results.append(("G2 - Immediate Revocation", g2_ok, "Post-revoke page2/download=403"))

        # G5: Audit log records single entries & no mutation routes exist
        doc_audit = alice.get(f"/api/documents/{doc_id}/audit").json()
        actions = [a["action"] for a in doc_audit]
        g5_ok = (
            actions.count("UPLOAD") == 1
            and actions.count("REVOKE") == 1
            and alice.delete(f"/api/documents/{doc_id}/audit").status_code in (404, 405)
        )
        results.append(("G5 - Tamper-Evident Audit Trail", g5_ok, f"Logged actions={len(actions)}, mutation=405"))

    finally:
        alice.close()
        bob.close()
        charlie.close()
        anon.close()

    print("\n=== TrustVault Live Security Gate Report ===")
    all_passed = True
    for gate, passed, detail in results:
        status_str = "PASS" if passed else "FAIL"
        print(f"[{status_str}] {gate}: {detail}")
        if not passed:
            all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    sys.exit(run_checks(args.base_url))
