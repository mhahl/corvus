"""Add universal secret expiry column (secrets.expires_at) with partial index and X.509 backfill.

Revision ID: 0003_secret_expiry
Revises: 0002_oidc_directory_sync
Create Date: 2026-12-10 14:00:00
"""
from __future__ import annotations

from alembic import op

revision = "0003_secret_expiry"
down_revision = "0002_oidc_directory_sync"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE secrets
            ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NULL;

        CREATE INDEX IF NOT EXISTS ix_secrets_expires_at
            ON secrets (expires_at)
            WHERE expires_at IS NOT NULL;

        UPDATE secrets
        SET expires_at = (non_sensitive_meta->>'not_after')::timestamptz
        WHERE expires_at IS NULL
          AND non_sensitive_meta ? 'not_after'
          AND (non_sensitive_meta->>'not_after') ~ '^\\d{4}-\\d{2}-\\d{2}T';
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP INDEX IF EXISTS ix_secrets_expires_at;
        ALTER TABLE secrets DROP COLUMN IF EXISTS expires_at;
        """
    )
