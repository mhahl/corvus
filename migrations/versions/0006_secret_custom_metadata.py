"""Add secret-level custom KV metadata column (secrets.custom_metadata) with GIN index.

Revision ID: 0006_secret_custom_metadata
Revises: 0005_secret_version_notes
Create Date: 2026-12-11 08:55:00
"""
from __future__ import annotations

from alembic import op

revision = "0006_secret_custom_metadata"
down_revision = "0005_secret_version_notes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE secrets
            ADD COLUMN IF NOT EXISTS custom_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

        CREATE INDEX IF NOT EXISTS ix_secrets_custom_metadata_gin
            ON secrets USING gin (custom_metadata);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP INDEX IF EXISTS ix_secrets_custom_metadata_gin;
        ALTER TABLE secrets DROP COLUMN IF EXISTS custom_metadata;
        """
    )
