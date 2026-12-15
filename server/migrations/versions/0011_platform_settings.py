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

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_migrator') THEN
                GRANT ALL PRIVILEGES ON platform_settings TO corvus_migrator;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON platform_settings TO corvus_app;
            END IF;
        END $$;

        CREATE POLICY platform_settings_select ON platform_settings FOR SELECT
            USING (true);

        CREATE POLICY platform_settings_insert ON platform_settings FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) = 'user'
                AND app.has_permission(NULL::ltree, 'roles', 'update')
            );

        CREATE POLICY platform_settings_update ON platform_settings FOR UPDATE
            USING (
                current_setting('app.subject_type', true) = 'user'
                AND app.has_permission(NULL::ltree, 'roles', 'update')
            )
            WITH CHECK (
                current_setting('app.subject_type', true) = 'user'
                AND app.has_permission(NULL::ltree, 'roles', 'update')
            );

        CREATE POLICY platform_settings_delete ON platform_settings FOR DELETE
            USING (
                current_setting('app.subject_type', true) = 'user'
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
