"""Add app.should_log_ma_secret_read() and index to deduplicate MachineAccount
metadata read audit events (e.g. periodic corvus-agent polling).

Revision ID: 0012_ma_read_audit_dedupe
Revises: 0011_platform_settings
Create Date: 2026-12-15 12:55:00
"""
from __future__ import annotations

from alembic import op

revision = "0012_ma_read_audit_dedupe"
down_revision = "0011_platform_settings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_audit_logs_ma_read_dedupe
            ON audit_logs (actor_id, resource_id, "timestamp" DESC)
            WHERE actor_type = 'machine_account'
              AND action = 'read'
              AND resource_type = 'secrets'
              AND status = 'allow';

        CREATE OR REPLACE FUNCTION app.should_log_ma_secret_read(
            p_actor_id TEXT,
            p_resource_id TEXT,
            p_source_ip TEXT,
            p_dedupe_seconds INT
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            IF COALESCE(p_dedupe_seconds, 0) <= 0 THEN
                RETURN TRUE;
            END IF;
            RETURN NOT EXISTS (
                SELECT 1
                FROM audit_logs a
                WHERE a.actor_type = 'machine_account'
                  AND a.actor_id = p_actor_id
                  AND a.action = 'read'
                  AND a.resource_type = 'secrets'
                  AND a.status = 'allow'
                  AND a.resource_id = p_resource_id
                  AND COALESCE(a.source_ip, '') = COALESCE(p_source_ip, '')
                  AND a."timestamp" >= NOW() - make_interval(secs => p_dedupe_seconds)
            );
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT EXECUTE ON FUNCTION
                    app.should_log_ma_secret_read(TEXT, TEXT, TEXT, INT)
                    TO corvus_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.should_log_ma_secret_read(TEXT, TEXT, TEXT, INT);
        DROP INDEX IF EXISTS ix_audit_logs_ma_read_dedupe;
        """
    )
