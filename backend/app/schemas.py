"""Strict Pydantic request/response schemas (explicit input allowlists)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned


    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not any(c.isupper() for c in v) or not any(c.islower() for c in v):
            raise ValueError("Password must include both uppercase and lowercase letters.")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must include at least one number.")
        return v


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=8, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password_strength(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("New password must be at least 8 characters long.")
        if not any(c.isupper() for c in v) or not any(c.islower() for c in v):
            raise ValueError("New password must include both uppercase and lowercase letters.")
        if not any(c.isdigit() for c in v):
            raise ValueError("New password must include at least one number.")
        return v


class UserPublic(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    role: Literal["USER", "ADMIN"]
    email_verified: bool = False
    created_at: datetime


class UserSearchItem(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    email_verified: bool = False


class VerifyEmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class SendVerificationResponse(BaseModel):
    message: str
    delivery_mode: Literal["smtp", "sandbox", "already_verified"]
    expires_in_minutes: int = 15
    demo_code: str | None = None


class SessionInfo(BaseModel):
    id: str
    ip_address: str | None
    user_agent: str | None
    created_at: datetime
    expires_at: datetime
    is_current: bool


class DocumentSummary(BaseModel):
    id: str
    title: str
    original_filename: str
    mime_type: str
    file_size_bytes: int
    sha256_checksum: str
    page_count: int
    owner_id: str
    owner_name: str
    owner_email: str
    access_level: Literal["OWNER", "VIEW", "DOWNLOAD", "ADMIN"]
    active_share_count: int = 0
    expires_at: datetime | None = None
    created_at: datetime


class ViewSessionResponse(BaseModel):
    document_id: str
    title: str
    mime_type: str
    page_count: int
    preview_mode: Literal["IMAGE_PAGES", "TEXT"]
    access_level: Literal["OWNER", "VIEW", "DOWNLOAD"]
    watermark_text: str


class TextPreviewResponse(BaseModel):
    document_id: str
    page_number: int
    total_pages: int
    content: str
    watermark_text: str


class ShareGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient_email: EmailStr
    permission: Literal["VIEW", "DOWNLOAD"]
    expires_at: datetime | None = None
    require_verified: bool = False


class ShareItem(BaseModel):
    id: str
    document_id: str
    recipient_id: str
    recipient_email: EmailStr
    recipient_name: str
    recipient_verified: bool = False
    permission: Literal["VIEW", "DOWNLOAD"]
    status: Literal["ACTIVE", "REVOKED"]
    require_verified_recipient: bool = False
    expires_at: datetime | None
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None


class AuditLogItem(BaseModel):
    id: str
    seq_num: int
    actor_id: str | None
    actor_email: str
    actor_role: str
    action: str
    outcome: Literal["SUCCESS", "DENIED"]
    document_id: str | None
    document_title: str | None
    target_user_id: str | None
    ip_address: str | None
    metadata: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_at_seq: int | None = None
    reason: str | None = None


class IntegrityVerifyResponse(BaseModel):
    document_id: str
    valid: bool
    expected_sha256: str
    actual_sha256: str | None
    reason: str | None = None


class SecurityAlert(BaseModel):
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    code: str
    title: str
    description: str
    actor_email: str | None = None
    count: int
    latest_at: datetime


class AnalyticsResponse(BaseModel):
    total_documents: int
    total_active_shares: int
    total_audit_events: int
    denied_events_24h: int
    failed_logins_24h: int
    action_breakdown: dict[str, int]
    daily_activity: list[dict[str, Any]]
    alerts: list[SecurityAlert]
