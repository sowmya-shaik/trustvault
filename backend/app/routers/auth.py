"""Authentication, session management, and account routes."""

from __future__ import annotations

import hmac
import secrets
import smtplib
from datetime import timedelta, timezone
from email.message import EmailMessage

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.dependencies import (
    check_login_rate_limit,
    clear_login_rate_limit,
    get_client_ip,
    get_current_session_and_user,
    get_current_user,
    get_user_agent,
    record_failed_login_attempt,
)
from app.models import User, UserSession
from app.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    SendVerificationResponse,
    SessionInfo,
    SignupRequest,
    UserPublic,
    VerifyEmailRequest,
)
from app.security import (
    generate_session_token,
    hash_password,
    hash_token,
    utcnow,
    verify_password,
)
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/api/auth", tags=["auth"])

# Pre-computed dummy hash to equalize timing when email does not exist
_DUMMY_HASH = hash_password("TrustVault-Constant-Time-Dummy-Secret!")


def _set_session_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


def _to_user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,  # type: ignore[arg-type]
        email_verified=bool(user.email_verified),
        created_at=user.created_at,
    )


def _send_smtp_otp(recipient_email: str, otp_code: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = "TrustVault Security Verification Code"
    msg["From"] = settings.smtp_from or settings.smtp_user or "noreply@trustvault.local"
    msg["To"] = recipient_email
    msg.set_content(
        f"Your TrustVault 6-digit verification code is: {otp_code}\n\n"
        "This code expires in 15 minutes and locks after 5 incorrect attempts."
    )
    if settings.smtp_port == 465:
        with smtplib.SMTP_SSL(settings.smtp_host or "", settings.smtp_port, timeout=10) as smtp:
            if settings.smtp_user and settings.smtp_password:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(settings.smtp_host or "", settings.smtp_port, timeout=10) as smtp:
            smtp.starttls()
            if settings.smtp_user and settings.smtp_password:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)


@router.post("/signup", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def signup(
    payload: SignupRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> UserPublic:
    normalized_email = payload.email.strip().lower()
    existing = db.execute(
        select(User).where(User.email == normalized_email)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=normalized_email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role="USER",  # Always enforced server-side; never trusted from client
        is_active=True,
    )
    db.add(user)
    db.flush()

    raw_token = generate_session_token()
    session_row = UserSession(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
    )
    db.add(session_row)

    record_audit_event(
        db,
        actor_id=user.id,
        actor_email=user.email,
        actor_role=user.role,
        action="SIGNUP",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"method": "password"},
    )
    db.commit()
    db.refresh(user)

    _set_session_cookie(response, raw_token)
    return _to_user_public(user)


@router.post("/login", response_model=UserPublic)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> UserPublic:
    normalized_email = payload.email.strip().lower()
    client_ip = get_client_ip(request)
    ua = get_user_agent(request)
    rate_key = f"{client_ip or 'unknown'}:{normalized_email}"

    check_login_rate_limit(rate_key)

    user = db.execute(
        select(User).where(User.email == normalized_email)
    ).scalar_one_or_none()

    if user is None:
        verify_password(payload.password, _DUMMY_HASH)
        record_failed_login_attempt(rate_key)
        db.rollback()
        record_audit_event(
            db,
            actor_id=None,
            actor_email=normalized_email,
            actor_role="ANON",
            action="LOGIN_FAILED",
            outcome="DENIED",
            ip_address=client_ip,
            user_agent=ua,
            metadata={"reason": "invalid_credentials"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active or not verify_password(payload.password, user.password_hash):
        record_failed_login_attempt(rate_key)
        db.rollback()
        record_audit_event(
            db,
            actor_id=user.id,
            actor_email=user.email,
            actor_role=user.role,
            action="LOGIN_FAILED",
            outcome="DENIED",
            ip_address=client_ip,
            user_agent=ua,
            metadata={"reason": "invalid_credentials" if user.is_active else "inactive_account"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    clear_login_rate_limit(rate_key)

    raw_token = generate_session_token()
    session_row = UserSession(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        ip_address=client_ip,
        user_agent=ua,
        expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
    )
    db.add(session_row)

    record_audit_event(
        db,
        actor_id=user.id,
        actor_email=user.email,
        actor_role=user.role,
        action="LOGIN",
        outcome="SUCCESS",
        ip_address=client_ip,
        user_agent=ua,
        metadata={"session_id": session_row.id},
    )
    db.commit()

    _set_session_cookie(response, raw_token)
    return _to_user_public(user)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    session_row, user = session_and_user
    session_row.revoked_at = utcnow()
    record_audit_event(
        db,
        actor_id=user.id,
        actor_email=user.email,
        actor_role=user.role,
        action="LOGOUT",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"session_id": session_row.id},
    )
    db.commit()
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return {"message": "Signed out cleanly."}


@router.get("/me", response_model=UserPublic)
def me(current_user: User = Depends(get_current_user)) -> UserPublic:
    return _to_user_public(current_user)


@router.get("/sessions", response_model=list[SessionInfo])
def list_sessions(
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
) -> list[SessionInfo]:
    current_session, user = session_and_user
    rows = (
        db.execute(
            select(UserSession)
            .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
            .order_by(UserSession.created_at.desc())
        )
        .scalars()
        .all()
    )
    now = utcnow()
    result = []
    for row in rows:
        exp = row.expires_at
        if exp.tzinfo is None:
            from datetime import timezone
            exp = exp.replace(tzinfo=timezone.utc)
        if exp > now:
            result.append(
                SessionInfo(
                    id=row.id,
                    ip_address=row.ip_address,
                    user_agent=row.user_agent,
                    created_at=row.created_at,
                    expires_at=row.expires_at,
                    is_current=(row.id == current_session.id),
                )
            )
    return result


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _, user = session_and_user
    target = db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user.id,
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    target.revoked_at = utcnow()
    db.commit()
    return {"message": "Session revoked."}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Rotate user password and immediately revoke all other active sessions."""
    current_session, user = session_and_user
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from current password.",
        )

    now = utcnow()
    user.password_hash = hash_password(payload.new_password)
    user.updated_at = now

    other_sessions = (
        db.execute(
            select(UserSession).where(
                UserSession.user_id == user.id,
                UserSession.id != current_session.id,
                UserSession.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    for sess in other_sessions:
        sess.revoked_at = now

    record_audit_event(
        db,
        actor_id=user.id,
        actor_email=user.email,
        actor_role=user.role,
        action="PASSWORD_CHANGED",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"revoked_other_sessions": len(other_sessions)},
    )
    db.commit()
    return {
        "message": f"Password updated and {len(other_sessions)} other session(s) revoked."
    }


@router.post("/send-verification", response_model=SendVerificationResponse)
def send_email_verification(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SendVerificationResponse:
    """Issue a SHA-256 hashed 6-digit OTP (SMTP delivery or sandbox mode if SMTP unset)."""
    if current_user.email_verified:
        return SendVerificationResponse(
            message="Your email identity is already verified.",
            delivery_mode="already_verified",
        )

    otp = f"{secrets.randbelow(900000) + 100000}"
    current_user.verification_code_hash = hash_token(otp)
    current_user.verification_expires_at = utcnow() + timedelta(minutes=15)
    current_user.verification_attempts = 0

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="EMAIL_VERIFICATION_SENT",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"delivery": "smtp" if settings.smtp_host else "sandbox"},
    )
    db.commit()

    if settings.smtp_host:
        try:
            _send_smtp_otp(current_user.email, otp)
            return SendVerificationResponse(
                message=f"Verification code sent to {current_user.email}.",
                delivery_mode="smtp",
                expires_in_minutes=15,
            )
        except Exception:
            # Fall back transparently to sandbox code only outside strict SMTP failures? Better: report safely
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Unable to deliver email via configured SMTP server.",
            )

    return SendVerificationResponse(
        message="6-digit verification code issued (SMTP not configured; sandbox preview enabled).",
        delivery_mode="sandbox",
        expires_in_minutes=15,
        demo_code=otp,
    )


@router.post("/verify-email", response_model=UserPublic)
def verify_email_code(
    payload: VerifyEmailRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserPublic:
    """Verify 6-digit OTP with 5-attempt lockout and constant-time digest comparison."""
    if current_user.email_verified:
        return _to_user_public(current_user)

    if not current_user.verification_code_hash or not current_user.verification_expires_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active verification code. Request a new 6-digit code first.",
        )

    exp = current_user.verification_expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= utcnow():
        current_user.verification_code_hash = None
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has expired. Please request a new code.",
        )

    submitted_hash = hash_token(payload.code)
    if not hmac.compare_digest(submitted_hash, current_user.verification_code_hash):
        current_user.verification_attempts += 1
        attempts = current_user.verification_attempts
        if attempts >= 5:
            current_user.verification_code_hash = None
            current_user.verification_expires_at = None
        record_audit_event(
            db,
            actor_id=current_user.id,
            actor_email=current_user.email,
            actor_role=current_user.role,
            action="ACCESS_DENIED",
            outcome="DENIED",
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
            metadata={"reason": "invalid_email_otp", "attempt": attempts},
        )
        db.commit()
        if attempts >= 5:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many wrong verification codes. Code invalidated—request a new one.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid verification code ({5 - attempts} attempt(s) remaining).",
        )

    now = utcnow()
    current_user.email_verified = True
    current_user.email_verified_at = now
    current_user.verification_code_hash = None
    current_user.verification_expires_at = None
    current_user.verification_attempts = 0

    record_audit_event(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="EMAIL_VERIFIED",
        outcome="SUCCESS",
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        metadata={"verified_at": now.isoformat()},
    )
    db.commit()
    db.refresh(current_user)
    return _to_user_public(current_user)
