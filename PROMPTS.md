# AI Engineering & Prompt Log (`PROMPTS.md`)

This log documents the real phased engineering prompts, design decisions, rejected AI shortcuts, and bug fixes discovered during development and testing of **TrustVault**.

---

## 1. Phase-by-Phase Engineering Progression

1. **Phase 1–2 (Requirements, Marking Scheme & Hard-Gate Analysis)**:
   - *Prompt focus*: Analyzed the 8 mandatory workflows, 5 security gates (`G1`–`G5`), and common hackathon rejection traps before writing code.
   - *Key decision*: Identified early that using S3/Supabase pre-signed URLs for file viewing/downloading would violate **G2 (Immediate Revocation)**, and sending raw PDFs with `Content-Disposition: inline` would violate **G3 (View vs. Download)**.

2. **Phase 3–4 (Architecture, Schema & Stack Evaluation)**:
   - *Prompt focus*: Designed PostgreSQL schema (`users`, `user_sessions`, `documents`, `document_shares`, `audit_chain_state`, `audit_logs`) and selected **FastAPI + SQLAlchemy 2.0 + PostgreSQL (with SQLite dev parity) + Next.js App Router (TypeScript)**.
   - *Key decision*: Used **Next.js `/api/*` rewrite proxy** + **DB-backed opaque `HttpOnly` cookies** instead of JWTs in `localStorage` so sessions are immediately revocable on logout and immune to XSS token theft and cross-origin cookie blocking.

3. **Phase 5–8 (Security Core, Private Storage, Revocation & Audit Chain)**:
   - *Prompt focus*: Implemented centralized authorization guard (`authorize_document_action`), magic-byte upload validation, PyMuPDF/Pillow watermarked preview renderer, atomic `SHARE`/`REVOKE`, and serialized HMAC-SHA256 audit logging.

4. **Phase 9–10 (Dashboard UI & Adversarial Security Testing)**:
   - *Prompt focus*: Built enterprise Dark/Light dashboard, viewer modal, share/revoke modal, audit timeline drawer, protected `/documents/[id]` route, and security analytics page; ran `pytest` adversarial suite (`test_security_gates.py`, `test_analytics_and_integrity.py`).

5. **Phase 11–12 (Hardening Upgrades, Render Cloud Deployment & Live Proxy Fix)**:
   - *Prompt focus*: Added per-file AES-256-GCM envelope encryption (`TVENV1`), safe ZIP/XML `.docx` preview extraction, out-of-band `audit_mirror.jsonl` cross-verification, password rotation with automatic other-session revocation, and `render.yaml` Blueprint deployment (`trustvault-db` + `trustvault-api` + `trustvault-web`). Verified live G1–G5 gates against `https://trustvault-web-s145.onrender.com`.

---

## 2. Where Initial Approaches / AI Patterns Were Rejected or Corrected

| Issue Encountered | Initial / Common AI Pattern | Why It Was Wrong or Risky | What We Changed & Why |
| :--- | :--- | :--- | :--- |
| **Pre-signed URLs for files** | Generating 10-minute S3/cloud pre-signed URLs for fast downloads. | Violates **G2**: if an owner revokes access after 10 seconds, the copied URL continues working for 9m50s. | Stream all bytes and preview pages strictly through authenticated FastAPI endpoints checking live DB `document_shares.status = 'ACTIVE'`. |
| **View-Only via hidden UI button** | Serving the raw PDF to a client-side PDF viewer and hiding the Download icon. | Violates **G3**: any user can save the raw PDF from the browser Network tab or `curl`. | Separated `/view-session` + `/preview/pages/{n}` (renders watermarked PNGs via PyMuPDF + Pillow) from `/download` (blocked with `403` for `VIEW` users). |
| **Duplicate `VIEW` audit logs** | Logging `VIEW` inside the file/page fetch endpoint. | Violates **G5** ("exactly one audit entry"): scrolling a 5-page PDF or HTTP range requests creates 5+ `VIEW` rows. | `POST /view-session` creates **1** `VIEW` audit row when opening a document; `/preview/pages/{n}` re-verifies live DB permissions without creating duplicate `VIEW` entries. |
| **Document deletion breaking `audit_logs`** | Standard `ON DELETE CASCADE` on foreign keys. | Deleting a document would erase its audit logs (**G5 failure**) and break the hash chain. | Used soft-delete (`status = 'DELETED'`) + `ON DELETE RESTRICT` on `audit_logs.document_id` + physical blob shredding on disk (`shred_private_blob`). |
| **SQLite `seq_num` race condition (caught in testing!)** | Holding a Python lock only around `db.flush()` before `db.commit()`. | Running `test_concurrent_access_and_revocation_chain_stays_linear` failed with `UNIQUE constraint failed: audit_logs.seq_num` because snapshot isolation read stale `last_seq`. | Added `BEGIN IMMEDIATE` on SQLite engine transactions (`database.py`) and `SELECT ... FOR UPDATE` on PostgreSQL, plus single-connection `db.rollback()` before `ACCESS_DENIED` logging. |
| **`.test` TLD rejected by Pydantic `EmailStr`** | Seeding `admin@trustvault.test` in pytest fixtures. | `email-validator` rejects RFC 2606 `.test` reserved domains with HTTP `422`. | Changed test admin fixture email to `admin@trustvault.com` and verified all tests pass cleanly. |
| **Inconsistent 8-char login validation** | `LoginRequest` allowed `min_length=1` while form relied on browser tooltips. | Submitting `< 8` character passwords on Sign In did not enforce/display the 8-character policy consistently. | Enforced `min_length=8` on `LoginRequest`, added uppercase/lowercase/digit validation on `SignupRequest`, added `noValidate` inline alerts + 4-rule strength meter in `page.tsx`. |
| **Render Free Tier `500` proxy failure** | Using `fromService: { property: host }` in `render.yaml` + build-time `next.config.ts` `rewrites()`. | Render Free Web Services block inbound private network traffic on `host`, and build-time rewrites freeze `BACKEND_URL`. | Replaced `rewrites()` with a runtime Next.js App Router proxy (`frontend/src/app/api/[...path]/route.ts`) forwarding cookies/streams dynamically, switched `render.yaml` to `envVarKey: RENDER_EXTERNAL_URL`, and adjusted `config.py` secret checks (`>= 20` chars) for Render `generateValue`. |

---

## 3. Honest Engineering Choices

- **Admin vs. Owner Separation**: Rather than giving `ADMIN` unlimited silent access to read/download private user documents, we separated governance (`VIEW_DOC_AUDIT`, global `/api/audit`, `/api/audit/verify`, emergency `REVOKE`/`DELETE_DOC`) from confidential file consumption (`DOWNLOAD_RAW`), preventing silent admin snooping while satisfying **G4**.
- **Security Event Analytics (CSE Data Science Alignment)**: Added deterministic anomaly detection (`BRUTE_FORCE_LOGIN`, `UNAUTHORIZED_ACCESS_PROBE`, `POST_REVOCATION_REPLAY`, `AUDIT_CHAIN_TAMPERED`) directly over the audit ledger rather than adding heavyweight ML dependencies that could obscure core security logic.
