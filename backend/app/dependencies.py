"""FastAPI authentication dependencies and brute-force rate limiting."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from datetime import timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User, UserSession
from app.security import hash_token, utcnow
from app.services.audit_service import record_audit_event

# Simple sliding-window in-memory rate limiter for login attempts
_login_attempts: dict[str, list[float]] = defaultdict(list)
_rate_lock = threading.Lock()
MAX_LOGIN_ATTEMPTS = 12
LOGIN_WINDOW_SECONDS = 300


def get_client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:45]
    if request.client:
        return request.client.host[:45]
    return None


def get_user_agent(request: Request) -> str | None:
    ua = request.headers.get("user-agent")
    return ua[:300] if ua else None


def check_login_rate_limit(key: str) -> None:
    now = time.monotonic()
    with _rate_lock:
        recent = [t for t in _login_attempts[key] if now - t < LOGIN_WINDOW_SECONDS]
        _login_attempts[key] = recent
        if len(recent) >= MAX_LOGIN_ATTEMPTS:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Please wait a few minutes.",
            )


def record_failed_login_attempt(key: str) -> None:
    now = time.monotonic()
    with _rate_lock:
        _login_attempts[key].append(now)


def clear_login_rate_limit(key: str) -> None:
    with _rate_lock:
        _login_attempts.pop(key, None)


def get_current_session_and_user(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Authenticate caller strictly from server-verified HttpOnly session cookie."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token_digest = hash_token(raw_token)
    session_row = db.execute(
        select(UserSession).where(UserSession.token_hash == token_digest)
    ).scalar_one_or_none()

    if session_row is None or session_row.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or has been revoked.",
        )

    exp = session_row.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= utcnow():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired. Please sign in again.",
        )

    user = db.execute(select(User).where(User.id == session_row.user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or unavailable.",
        )

    return session_row, user


def get_current_user(
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
) -> User:
    return session_and_user[1]


def require_admin(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Enforce ADMIN role on governance routes and log denied attempts."""
    if current_user.role != "ADMIN":
        db.rollback()
        record_audit_event(
            db,
            actor_id=current_user.id,
            actor_email=current_user.email,
            actor_role=current_user.role,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            metadata={"path": str(request.url.path), "reason": "admin_role_required"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user
