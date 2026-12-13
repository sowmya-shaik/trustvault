"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_env: str
    database_url: str
    audit_hmac_secret: str
    file_encryption_key: str
    audit_mirror_path: Path
    audit_webhook_url: str | None
    session_cookie_name: str
    session_ttl_hours: int
    cookie_secure: bool
    storage_backend: str
    storage_root: Path
    max_upload_bytes: int
    cors_origins: list[str]
    admin_bootstrap_email: str | None
    admin_bootstrap_password: str | None
    admin_bootstrap_name: str
    smtp_host: str | None
    smtp_port: int
    smtp_user: str | None
    smtp_password: str | None
    smtp_from: str | None

    @classmethod
    def from_env(cls) -> "Settings":
        app_env = os.getenv("APP_ENV", "development").strip().lower()
        default_db = f"sqlite:///{(BASE_DIR / 'trustvault_dev.db').as_posix()}"
        database_url = os.getenv("DATABASE_URL", default_db).strip()

        if database_url.startswith("postgres://"):
            database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
        elif database_url.startswith("postgresql://") and "+psycopg" not in database_url:
            database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)

        audit_hmac_secret = os.getenv(
            "AUDIT_HMAC_SECRET",
            "dev-only-audit-hmac-secret-change-in-production",
        )
        file_encryption_key = os.getenv(
            "FILE_ENCRYPTION_KEY",
            "dev-only-file-encryption-secret-change-in-prod",
        )
        if app_env == "production":
            if (
                not audit_hmac_secret
                or audit_hmac_secret == "dev-only-audit-hmac-secret-change-in-production"
                or len(audit_hmac_secret) < 20
            ):
                raise RuntimeError(
                    "AUDIT_HMAC_SECRET must be set to >=20 random characters in production."
                )
            if (
                not file_encryption_key
                or file_encryption_key == "dev-only-file-encryption-secret-change-in-prod"
                or len(file_encryption_key) < 20
            ):
                raise RuntimeError(
                    "FILE_ENCRYPTION_KEY must be set to >=20 random characters in production."
                )

        storage_backend = os.getenv("STORAGE_BACKEND", "auto").strip().lower()
        if storage_backend not in {"auto", "database", "filesystem"}:
            raise RuntimeError("STORAGE_BACKEND must be 'auto', 'database', or 'filesystem'.")

        storage_root = Path(
            os.getenv("STORAGE_ROOT", str(BASE_DIR / "private_storage"))
        ).resolve()
        storage_root.mkdir(parents=True, exist_ok=True)

        audit_mirror_path = Path(
            os.getenv("AUDIT_MIRROR_PATH", str(BASE_DIR / "audit_mirror.jsonl"))
        ).resolve()
        audit_mirror_path.parent.mkdir(parents=True, exist_ok=True)

        audit_webhook_url = os.getenv("AUDIT_WEBHOOK_URL", "").strip() or None

        cors_raw = os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
        cors_origins = [origin.strip() for origin in cors_raw.split(",") if origin.strip()]

        max_mb = int(os.getenv("MAX_UPLOAD_MB", "15"))
        session_ttl_hours = int(os.getenv("SESSION_TTL_HOURS", "24"))

        return cls(
            app_env=app_env,
            database_url=database_url,
            audit_hmac_secret=audit_hmac_secret,
            file_encryption_key=file_encryption_key,
            audit_mirror_path=audit_mirror_path,
            audit_webhook_url=audit_webhook_url,
            session_cookie_name=os.getenv("SESSION_COOKIE_NAME", "tv_session"),
            session_ttl_hours=session_ttl_hours,
            cookie_secure=_parse_bool(
                os.getenv("COOKIE_SECURE"),
                default=(app_env == "production"),
            ),
            storage_backend=storage_backend,
            storage_root=storage_root,
            max_upload_bytes=max_mb * 1024 * 1024,
            cors_origins=cors_origins,
            admin_bootstrap_email=os.getenv("ADMIN_BOOTSTRAP_EMAIL"),
            admin_bootstrap_password=os.getenv("ADMIN_BOOTSTRAP_PASSWORD"),
            admin_bootstrap_name=os.getenv("ADMIN_BOOTSTRAP_NAME", "TrustVault Security Admin"),
            smtp_host=os.getenv("SMTP_HOST", "").strip() or None,
            smtp_port=int(os.getenv("SMTP_PORT", "587")),
            smtp_user=os.getenv("SMTP_USER", "").strip() or None,
            smtp_password=os.getenv("SMTP_PASSWORD", "").strip() or None,
            smtp_from=os.getenv("SMTP_FROM", "").strip() or None,
        )


settings = Settings.from_env()
