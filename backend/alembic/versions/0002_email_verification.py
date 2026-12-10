"""Add email verification fields and verified-recipient share policy.

Revision ID: 0002_email_verification
Revises: 0001_initial_schema
Create Date: 2026-12-10
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_email_verification"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("email_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "users",
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("verification_code_hash", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("verification_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("verification_attempts", sa.Integer(), nullable=False, server_default="0"),
    )

    op.add_column(
        "document_shares",
        sa.Column(
            "require_verified_recipient",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.drop_constraint("ck_audit_action", "audit_logs", type_="check")
        op.create_check_constraint(
            "ck_audit_action",
            "audit_logs",
            "action IN ('SIGNUP','LOGIN','LOGIN_FAILED','LOGOUT','PASSWORD_CHANGED','EMAIL_VERIFICATION_SENT','EMAIL_VERIFIED','UPLOAD','SHARE','PERMISSION_UPDATED','REVOKE','VIEW','DOWNLOAD','DELETE','ACCESS_DENIED')",
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.drop_constraint("ck_audit_action", "audit_logs", type_="check")
        op.create_check_constraint(
            "ck_audit_action",
            "audit_logs",
            "action IN ('SIGNUP','LOGIN','LOGIN_FAILED','LOGOUT','PASSWORD_CHANGED','UPLOAD','SHARE','PERMISSION_UPDATED','REVOKE','VIEW','DOWNLOAD','DELETE','ACCESS_DENIED')",
        )
    op.drop_column("document_shares", "require_verified_recipient")
    op.drop_column("users", "verification_attempts")
    op.drop_column("users", "verification_expires_at")
    op.drop_column("users", "verification_code_hash")
    op.drop_column("users", "email_verified_at")
    op.drop_column("users", "email_verified")
