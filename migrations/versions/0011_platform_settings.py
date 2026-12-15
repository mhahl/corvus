"""Add platform_settings table with FORCE RLS for runtime branding/platform config.

Revision ID: 0011_platform_settings
Revises: 0010_ma_rw_soft_delete
Create Date: 2026-12-15 11:15:00
"""
from __future__ import annotations

from alembic import op

revision = "0011_platform_settings"
down_revision = "0010_ma_rw_soft_delete"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE platform_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_by TEXT
        );

        INSERT INTO platform_settings (key, value)
        VALUES ('app_name', 'Corvus')
        ON CONFLICT (key) DO NOTHING;

        ALTER TABLE platform_settings ENABLE ROW LEVEL SECURITY;
        ALTER TABLE platform_settings FORCE ROW LEVEL SECURITY;

        GRANT ALL PRIVILEGES ON platform_settings TO corvus_migrator;
        GRANT SELECT, INSERT, UPDATE ON platform_settings TO corvus_app;

        CREATE POLICY platform_settings_select ON platform_settings FOR SELECT
            USING (true);

        CREATE POLICY platform_settings_insert ON platform_settings FOR INSERT
            WITH CHECK (
                app.subject_type() = 'user'
                AND app.has_permission(NULL::ltree, 'roles', 'update')
            );

        CREATE POLICY platform_settings_update ON platform_settings FOR UPDATE
            USING (
                app.subject_type() = 'user'
                AND app.has_permission(NULL::ltree, 'roles', 'update')
            )
            WITH CHECK (
                app.subject_type() = 'user'
                AND app.has_permission(NULL::ltree, 'roles', 'update')
            );
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS platform_settings;
        """
    )
