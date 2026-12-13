"""Add durable encrypted document_blobs table for database-backed blob persistence.

Revision ID: 0003_document_blobs
Revises: 0002_email_verification
Create Date: 2026-12-13
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_document_blobs"
down_revision = "0002_email_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "document_blobs",
        sa.Column("storage_key", sa.String(length=255), primary_key=True),
        sa.Column("encrypted_payload", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("document_blobs")
