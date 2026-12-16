"""Add read-only KEK version distribution RPC and corvus_migrator-only DEK re-wrap trigger guard.

Revision ID: 0014_kek_observability_and_trigger_guard
Revises: 0013_cli_device_auth
Create Date: 2026-12-16 15:10:00
"""
from __future__ import annotations

from alembic import op

revision = "0014_kek_observability_guard"
down_revision = "0013_cli_device_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Read-only per-KEK distribution summary for Settings -> Platform & security.
        -- Gated identically to app.get_platform_encryption_stats (admin / audit roles only).
        CREATE OR REPLACE FUNCTION app.get_kek_version_distribution()
        RETURNS TABLE (
            key_version INT,
            version_count BIGINT,
            oldest_created_at TIMESTAMPTZ,
            newest_created_at TIMESTAMPTZ
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            IF NOT (
                app.has_permission(NULL, 'roles', 'list')
                OR app.has_permission(NULL, 'auditLogs', 'list')
                OR app.has_permission(NULL, 'auditLogs', 'view_audit')
            ) THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT
                sv.key_version::INT,
                COUNT(*)::BIGINT AS version_count,
                MIN(sv.created_at) AS oldest_created_at,
                MAX(sv.created_at) AS newest_created_at
            FROM secret_versions sv
            GROUP BY sv.key_version
            ORDER BY sv.key_version ASC;
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT EXECUTE ON FUNCTION app.get_kek_version_distribution() TO corvus_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_migrator') THEN
                GRANT EXECUTE ON FUNCTION app.get_kek_version_distribution() TO corvus_migrator;
            END IF;
        END $$;

        -- Harden secret_versions immutability trigger so corvus_migrator can re-wrap
        -- wrapped_dek & key_version WITHOUT ever disabling trg_secret_versions_immutable.
        -- encrypted_payload and all metadata/identity columns remain strictly immutable.
        CREATE OR REPLACE FUNCTION app.block_secret_version_update()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF current_user = 'corvus_migrator'
               AND COALESCE(current_setting('app.kek_rewrap', true), '') = 'on'
               AND NEW.id = OLD.id
               AND NEW.node_id = OLD.node_id
               AND NEW.version = OLD.version
               AND NEW.encrypted_payload = OLD.encrypted_payload
               AND NEW.change_note IS NOT DISTINCT FROM OLD.change_note
               AND NEW.created_by = OLD.created_by
               AND NEW.created_at = OLD.created_at
            THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'secret_versions rows are immutable and cannot be updated';
        END;
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.get_kek_version_distribution();

        CREATE OR REPLACE FUNCTION app.block_secret_version_update()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'secret_versions rows are immutable and cannot be updated';
        END;
        $$;
        """
    )
