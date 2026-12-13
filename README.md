# TrustVault — Zero-Trust Secure Document-Sharing System

TrustVault is a security-first confidential document-sharing platform built for the **Snovasys Hackathon Round 2**. Users upload private files, grant granular `VIEW` or `DOWNLOAD` permissions to specific recipients, revoke access instantaneously (invalidating old links and open tabs), and inspect a tamper-evident, HMAC-SHA256 hash-chained audit trail.

---

## 1. Architecture Overview

```
Browser (Next.js UI, Dark/Light)
   │  HttpOnly SameSite=Lax Cookie
   ▼
Next.js Same-Origin Proxy (/api/* -> Backend)
   │
   ▼
FastAPI Backend
   ├── Session Auth Middleware (SHA-256 token lookup in user_sessions)
   ├── Centralized AuthZ Guard (authorize_document_action -> G1, G2, G3, G4)
   ├── Document & Preview Service (Magic-byte validation, PyMuPDF watermarked PNGs)
   ├── Audit Service (Serialized chain lock + HMAC-SHA256 + Analytics)
   ├── PostgreSQL (Constraints, Partial Unique Indexes, Append-Only Triggers)
   └── Private Blob Storage (UUID keys outside web root, SHA-256 checksums)
```

---

## 2. Technology Stack & Evaluation (Phase 4 Justification)

| Layer | Choice | Why It Was Selected |
| :--- | :--- | :--- |
| **Frontend** | **Next.js 15 (App Router, TypeScript) + Tailwind CSS** | Same-origin `/api/*` rewrite proxy allows `HttpOnly; SameSite=Lax` cookies without third-party cookie failures; clean modular UI with Dark/Light themes. |
| **Backend** | **FastAPI (Python)** | Explicit dependency injection (`Depends`) for auth/authz, strict Pydantic v2 input validation (`extra="forbid"`), and readable async/sync request pipelines. |
| **Database** | **PostgreSQL 16** *(SQLite WAL parity for local dev/tests)* | ACID transactions, partial unique indexes (`WHERE status = 'ACTIVE'`), `SELECT ... FOR UPDATE` row locking for linear audit chaining, and `BEFORE UPDATE OR DELETE` triggers. |
| **Auth & Sessions** | **Argon2id + DB-backed Opaque Cookie Sessions** | Memory-hard password hashing (`argon2-cffi`); instant server-side session invalidation on logout/revocation; zero tokens in `localStorage`. |
| **Private Storage** | **AES-256-GCM Encrypted Blob Store + PyMuPDF/Pillow** | Zero public URLs or pre-signed links (preserves G2). Files are encrypted at rest with AES-256-GCM (`cryptography`), and server rasterizes `VIEW` previews to watermarked PNGs (or safe `.docx`/text slices) so raw files never reach `VIEW`-only clients (G3). |
| **Audit Integrity** | **Append-Only DB Triggers + Serialized HMAC-SHA256 Chain + Mirror** | Prevents app/SQL edits, detects tampering via sequential `prev_hash` + `AUDIT_HMAC_SECRET`, and mirrors committed logs out-of-band (`audit_mirror.jsonl` / `AUDIT_WEBHOOK_URL`). |
| **Testing** | **Pytest + FastAPI TestClient + Live `httpx` Gate Runner** | Real HTTP/DB integration tests across multiple isolated user clients and concurrent threads. |
| **Hosting** | **Docker Compose / Render (Backend + Postgres) + Vercel (Frontend)** | Reliable free/low-cost cloud deployment with clean environment-variable separation. |

---

## 3. Repository Structure

```text
trustvault/
├── backend/
│   ├── alembic/                  # Alembic DB migrations (0001_initial_schema.py)
│   ├── app/
│   │   ├── config.py             # Env-based settings + production secret validation
│   │   ├── database.py           # Engine, session factory, append-only triggers
│   │   ├── dependencies.py       # Cookie session auth, admin guard, login rate limit
│   │   ├── main.py               # FastAPI app, security headers, CORS, bootstrap
│   │   ├── models.py             # SQLAlchemy 2.0 schema models & constraints
│   │   ├── schemas.py            # Strict Pydantic schemas
│   │   ├── security.py           # Argon2id, SHA-256 tokens, HMAC-SHA256 canonicalization
│   │   ├── storage.py            # Magic-byte validation, private store, watermarked PNGs
│   │   ├── routers/              # auth, documents, shares, audit, users
│   │   └── services/             # authz_service.py & audit_service.py
│   ├── scripts/
│   │   └── verify_live_gates.py  # Live G1-G5 probe against local or deployed URL
│   ├── tests/
│   │   ├── conftest.py
│   │   ├── test_security_gates.py
│   │   └── test_analytics_and_integrity.py
│   ├── Dockerfile
│   ├── requirements.txt
│   └── seed_demo.py
├── frontend/
│   ├── src/app/                  # /, /dashboard, /documents/[id], /security, /api/[...path]
│   ├── src/components/           # Navbar, ShareModal, DocumentViewerModal, AuditDrawer
│   ├── src/lib/                  # Typed API client & TypeScript models
│   ├── Dockerfile
│   └── next.config.ts            # Runtime API proxy lives in src/app/api/[...path]/route.ts
├── docker-compose.yml
├── .env.example
├── THREATS.md
├── PROMPTS.md
└── README.md
```

---

## 4. Local Setup & Running

### Option A: Local Python + Node.js (Fastest for Development)

1. **Backend**:
   ```powershell
   cd backend
   .\.venv\Scripts\activate
   alembic upgrade head
   python seed_demo.py   # Optional: creates demo accounts + sample PDF
   uvicorn app.main:app --reload --port 8000
   ```
2. **Frontend** (new terminal):
   ```powershell
   cd frontend
   npm run dev
   ```
3. Open `http://localhost:3000`.

### Option B: Docker Compose with PostgreSQL 16
```bash
cp .env.example .env
docker compose up --build
```

---

## 5. Environment Variables

See [`.env.example`](.env.example):
- `APP_ENV`: `development` or `production` (enforces non-default `AUDIT_HMAC_SECRET` and `FILE_ENCRYPTION_KEY` `>= 20` chars in production).
- `DATABASE_URL`: PostgreSQL connection string (`postgresql+psycopg://...`) or SQLite fallback.
- `AUDIT_HMAC_SECRET`: Random secret key (`>= 20` chars) used to sign the `audit_logs` hash chain.
- `FILE_ENCRYPTION_KEY`: Random secret key (`>= 20` chars) used to derive the KEK for per-file AES-256-GCM envelope encryption (`TVENV1`).
- `AUDIT_WEBHOOK_URL`: Optional external SIEM/WORM webhook endpoint receiving committed audit records.
- `COOKIE_SECURE`: Set `true` behind HTTPS in production.
- `ADMIN_BOOTSTRAP_EMAIL` / `ADMIN_BOOTSTRAP_PASSWORD`: Optional initial `ADMIN` account created on startup.
- `BACKEND_URL`: Target backend URL used at runtime by `frontend/src/app/api/[...path]/route.ts`.

---

## 6. Security Testing & Live Verification

Run the automated security test suite (`G1`–`G5`, concurrency, tampering, upload validation):
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

Verify a running local or deployed server end-to-end:
```powershell
cd backend
.\.venv\Scripts\python.exe scripts\verify_live_gates.py --base-url https://trustvault-web-s145.onrender.com
```

### Live Deployed Verification (`https://trustvault-web-s145.onrender.com`)
Verified on `2026-12-09` against the live Render + PostgreSQL deployment:
```text
LIVE_HEALTH=200 {"status":"ok","service":"trustvault-api"}
[PASS] G1 - Server-Side Authorization & IDOR: Anon=401, Outsider=403
[PASS] G3 - View vs Download Enforcement: Preview=PNG 200, Download=403
[PASS] G4 - Owner-Only Control: Recipient share/delete=403
[PASS] G2 - Immediate Revocation: Post-revoke page2/download=403
[PASS] G5 - Tamper-Evident Audit Trail: Logged actions=12, mutation=405
```

---

## 7. Demo Walkthrough Script (For Evaluators)

If seeded via `python seed_demo.py`:
- **Alice (Owner)**: `alice@trustvault.com` / `AliceDemo!2026`
- **Bob (Recipient)**: `bob@trustvault.com` / `BobDemo!2026`
- **Charlie (Unauthorized User)**: `charlie@trustvault.com` / `CharlieDemo!2026`
- **Security Admin**: `admin@trustvault.com` / `AdminDemo!2026`

Suggested live demo sequence:
1. Sign in as **Alice**, upload a PDF -> show it starts **Private**.
2. Share with **Bob** as `VIEW` -> sign in as **Bob** in an incognito window, view watermarked pages, and demonstrate that `/api/documents/{id}/download` returns `403 Forbidden`.
3. Sign in as **Charlie**, paste the exact document URL/ID -> blocked with `403 Forbidden` (**G1**).
4. As **Alice**, click **Revoke Now** for Bob -> Bob's next page click and old link immediately fail (**G2**) and document vanishes from *Shared with Me*.
5. Inspect Document **Audit Timeline** and log in as **Admin** at `/security` to show the **HMAC-SHA256 Chain Verified Intact** banner and **Post-Revocation Replay** alert (**G5**).

---

## 8. Deployment Guide (Render Blueprint / Docker / Vercel)

- **One-Click Render Blueprint (`render.yaml`)**: Provisions `trustvault-db` (PostgreSQL), `trustvault-api` (FastAPI + Alembic migrations), and `trustvault-web` (Next.js runtime proxy wired via `RENDER_EXTERNAL_URL`).
- **Live URL:** **https://trustvault-web-s145.onrender.com**

---

## 9. Known Limitations

- **Client Screen Capture**: Server-rendered watermarked previews prevent raw file extraction for `VIEW` users, but cannot stop physical camera photos or OS screenshots.
- **Single-Host Blob Storage**: On PostgreSQL (`STORAGE_BACKEND=auto`), per-file AES-256-GCM envelope-encrypted blobs (`TVENV1`) persist durably inside the `document_blobs` table across container restarts; for massive files beyond 15 MB or multi-region CDN scale, swapping `storage.py` to private S3/R2 object storage + cloud KMS (still proxied through FastAPI, never pre-signed URLs) is recommended.
- **External WORM SIEM & Redis Rate Limiting**: Database triggers + HMAC-SHA256 chaining + out-of-band `audit_mirror.jsonl` cross-verification detect local tampering, and `AUDIT_WEBHOOK_URL` supports shipping to an external WORM store; provisioning an external S3 Object Lock SIEM, Redis-backed distributed rate limiting, and SMTP email reset flows remain future production enhancements.
