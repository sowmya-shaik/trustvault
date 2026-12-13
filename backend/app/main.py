"""FastAPI application entrypoint with security headers, CORS, and admin bootstrap."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import engine, init_db
from app.models import User
from app.routers import audit, auth, documents, shares, users
from app.security import hash_password


def _bootstrap_admin_if_configured() -> None:
    """Create initial ADMIN account from env vars if configured and not yet present."""
    if not settings.admin_bootstrap_email or not settings.admin_bootstrap_password:
        return
    email = settings.admin_bootstrap_email.strip().lower()
    with Session(engine) as db:
        existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if existing is None:
            admin = User(
                email=email,
                full_name=settings.admin_bootstrap_name,
                password_hash=hash_password(settings.admin_bootstrap_password),
                role="ADMIN",
                is_active=True,
            )
            db.add(admin)
            db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db(engine)
    _bootstrap_admin_if_configured()
    yield


app = FastAPI(
    title="TrustVault Secure Document-Sharing API",
    version="1.0.0",
    docs_url="/api/docs" if settings.app_env != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Request-ID"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/api"):
        response.headers.setdefault(
            "Cache-Control", "no-store, no-cache, must-revalidate, private"
        )
    return response


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(_request: Request, _exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal error occurred."},
    )


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "trustvault-api"}


app.include_router(auth.router)
app.include_router(documents.router)
app.include_router(shares.router)
app.include_router(audit.router)
app.include_router(users.router)
