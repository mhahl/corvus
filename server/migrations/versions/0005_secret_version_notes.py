"""Add optional change_note column to secret_versions for rotation/audit notes.

Revision ID: 0005_secret_version_notes
Revises: 0004_self_access_introspection
Create Date: 2026-12-10 15:40:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_secret_version_notes"
down_revision = "0004_self_access_introspection"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("secret_versions", sa.Column("change_note", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("secret_versions", "change_note")
