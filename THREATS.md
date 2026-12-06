# TrustVault Threat Model (`THREATS.md`)

This document identifies realistic threat vectors against TrustVault, concrete attack scenarios, implemented server-side mitigations mapped directly to automated security tests, and honest residual risks.

---

## 1. Threat Matrix & Mitigation Mapping

| Threat ID | Threat & Attack Scenario | Security Gate | Implemented Mitigation | Linked Security Test(s) |
| :--- | :--- | :---: | :--- | :--- |
| **T1** | **IDOR / Broken Object Level Authorization (BOLA)**: Attacker alters document UUID in `/api/documents/{id}`, `/download`, `/preview/pages/1`, `/shares`, or `/audit` via `curl`/DevTools. | **G1** | Every document/share/audit endpoint invokes centralized `authorize_document_action()` (`backend/app/services/authz_service.py`) verifying authenticated `user_id` against `owner_id` or active `document_shares`. Denied attempts are logged as `ACCESS_DENIED`. | `test_g1_unauthorized_and_idor_blocked` |
| **T2** | **Post-Revocation Replay & Stale Caching**: Revoked user opens a previously copied preview/download URL, keeps an open viewer tab, or relies on browser/proxy cache. | **G2** | Zero S3 pre-signed URLs and zero permission claims in cookies/tokens. Every page fetch (`/preview/pages/{n}`) and `/download` queries live `document_shares.status = 'ACTIVE'` in DB and sets `Cache-Control: no-store, no-cache, must-revalidate, private`. | `test_g2_immediate_revocation_kills_old_links_and_ids` |
| **T3** | **View-Only Bypass to Download Raw File**: A `VIEW`-only user hides UI restrictions in DevTools or hits `/api/documents/{id}/download` directly, or inspects network responses from `/view`. | **G3** | `/download` strictly requires `OWNER` or `DOWNLOAD` permission (`403` for `VIEW`). `/preview/pages/{n}` never returns original PDF/image binaries—the server rasterizes PDFs via PyMuPDF and stamps a diagonal viewer watermark into fresh PNGs (or serves bounded UTF-8 text JSON). | `test_g3_view_vs_download_enforcement`, `test_text_preview_integrity_delete_and_analytics_alerts` |
| **T4** | **Horizontal/Vertical Privilege Escalation**: Recipient with `DOWNLOAD` tries to re-share, revoke, or delete a document; attacker sends `{"role": "ADMIN"}` on signup; regular user calls `/api/audit`. | **G4** | Signup Pydantic schema (`SignupRequest`) sets `extra="forbid"` and server hardcodes `role="USER"`. `SHARE`, `REVOKE`, `DELETE_DOC` reject non-owners. Admin governance routes enforce `require_admin`, while Admins are blocked from silently downloading private file bytes or creating shares. | `test_g4_owner_only_and_admin_boundaries` |
| **T5** | **Audit Log Tampering, Deletion, or Duplicate Logging**: Attacker or buggy code updates/deletes `audit_logs`, triggers multiple `VIEW` logs per document open, or races concurrent writes to fork hash chain. | **G5** | Zero `UPDATE`/`DELETE` routes; DB triggers (`trg_audit_logs_no_update`, `trg_audit_logs_no_delete`) abort SQL mutations; `audit_chain_state` row lock (`FOR UPDATE` on Postgres / `BEGIN IMMEDIATE` on SQLite) linearizes `seq_num`; HMAC-SHA256 links `prev_hash` + canonical fields; `view-session` logs 1 `VIEW` per open. | `test_g5_single_audit_entry_and_tamper_detection`, `test_concurrent_access_and_revocation_chain_stays_linear` |
| **T6** | **Stored XSS / Path Traversal / MIME Spoofing on Upload**: Attacker uploads `evil.html`, `.svg` script payload, `../../app.py`, or renames a binary/script to `fake.pdf`. | **F2 / AppSec** | Strict extension + magic-byte signature verification (`_detect_magic_mime` in `backend/app/storage.py`); `os.path.basename` + UUID `storage_key` outside web root; `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`. | `test_session_logout_expiry_and_upload_validation` |
| **T7** | **Session Hijacking, CSRF, & Brute-Force Login**: XSS steals `localStorage` tokens, attacker replays logged-out cookie, or scripts password guessing. | **F1 / AuthN** | Opaque 256-bit random session token stored as SHA-256 `token_hash` in `user_sessions`, delivered in `HttpOnly; SameSite=Lax` cookie; logout sets `revoked_at` immediately; Argon2id hashing + per-IP/email rate limiter + dummy timing equalization. | `test_session_logout_expiry_and_upload_validation` |

---

## 2. Concurrency & Race Condition Analysis

- **Revoke vs. Concurrent Download**: If Owner revokes access while a recipient fires parallel `/download` requests, transactional DB state ensures every request reads either the pre-commit active share or post-commit revoked state—never a half-revoked state. All subsequent requests deterministically receive `403 Forbidden`.
- **Concurrent Audit Hash-Chain Writes**: Naive `MAX(seq_num) + 1` causes chain forks or unique constraint collisions under concurrency. TrustVault locks the single row in `audit_chain_state` (`SELECT ... FOR UPDATE` in PostgreSQL; `BEGIN IMMEDIATE` in SQLite) before computing `entry_hash`, keeping the chain strictly linear. Verified by `test_concurrent_access_and_revocation_chain_stays_linear`.

---

## 3. Honest Residual Risks & Production Hardening Path

We explicitly avoid over-claiming security guarantees where fundamental boundaries exist:

1. **The "Analog Hole" for `VIEW` Permission**: While TrustVault prevents `VIEW` users from downloading original PDFs/files and stamps dynamic viewer watermarks on server-rendered preview PNGs, **no web application can stop a human from taking a photograph of their monitor or capturing browser screen pixels**. Mitigation in enterprise environments requires OS-level VDI/DRM or client watermarking (which our watermark already supports for forensic attribution).
2. **Hash-Chain Tamper-Evidence vs. True Immutability**: DB triggers + HMAC-SHA256 chaining detect tampering and block application-level modifications, and every committed entry is mirrored out-of-band to `audit_mirror.jsonl` (plus optional `AUDIT_WEBHOOK_URL` webhook sink). **However, if an attacker compromises both the PostgreSQL superuser role (to drop triggers) and `AUDIT_HMAC_SECRET` without an external webhook configured, they could still rewrite local records.** Full cloud immutability requires pointing `AUDIT_WEBHOOK_URL` to an external Write-Once-Read-Many (WORM) sink such as AWS S3 Object Lock or a separate SIEM.
3. **In-Memory Login Rate Limiter**: The sliding-window rate limiter in `backend/app/dependencies.py` protects single-instance deployments; multi-replica production deployments should back it with Redis so limits apply across all workers.
4. **Encrypted File Key Management**: All stored blobs use **per-file AES-256-GCM envelope encryption** (`TVENV1`: a random 256-bit Data Encryption Key per document, wrapped by the master Key Encryption Key from `FILE_ENCRYPTION_KEY`) and SHA-256 checksums (`POST /api/documents/{id}/verify-integrity`). Raw disk snapshots cannot expose plaintext, and disk tampering invalidates the GCM authentication tag. For cloud HSM compliance, wrapping DEKs via an external KMS (AWS/GCP KMS) is recommended.
