"""Add cli_device_codes table and SECURITY DEFINER helpers for OIDC-backed CLI device login.

Revision ID: 0013_cli_device_auth
Revises: 0012_ma_read_audit_dedupe
Create Date: 2026-12-16 07:50:00
"""
from __future__ import annotations

from alembic import op

revision = "0013_cli_device_auth"
down_revision = "0012_ma_read_audit_dedupe"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE cli_device_codes (
            id UUID PRIMARY KEY,
            device_code_hash TEXT NOT NULL UNIQUE,
            user_code TEXT NOT NULL,
            client_name TEXT NOT NULL DEFAULT '',
            requested_ip VARCHAR(64),
            status VARCHAR(16) NOT NULL DEFAULT 'pending',
            expires_at TIMESTAMPTZ NOT NULL,
            approved_by TEXT,
            pat_id UUID,
            pat_name TEXT,
            pat_expires_at TIMESTAMPTZ,
            encrypted_pat BYTEA,
            wrapped_dek BYTEA,
            key_version INT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CONSTRAINT ck_cli_device_codes_status CHECK (status IN ('pending', 'approved', 'denied', 'consumed'))
        );

        CREATE INDEX ix_cli_device_codes_user_code ON cli_device_codes (user_code) WHERE status = 'pending';
        CREATE INDEX ix_cli_device_codes_expires_at ON cli_device_codes (expires_at);

        ALTER TABLE cli_device_codes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE cli_device_codes FORCE ROW LEVEL SECURITY;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_migrator') THEN
                GRANT ALL PRIVILEGES ON cli_device_codes TO corvus_migrator;
            END IF;
        END $$;

        -- No direct table privileges for corvus_app; all access goes through scoped SECURITY DEFINER helpers.

        CREATE OR REPLACE FUNCTION app.create_cli_device_code(
            p_id UUID,
            p_device_code_hash TEXT,
            p_user_code TEXT,
            p_client_name TEXT,
            p_requested_ip TEXT,
            p_expires_at TIMESTAMPTZ
        )
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            -- Opportunistically purge stale rows expired > 1 hour ago
            DELETE FROM cli_device_codes
            WHERE expires_at < NOW() - INTERVAL '1 hour';

            INSERT INTO cli_device_codes (
                id, device_code_hash, user_code, client_name, requested_ip, status, expires_at
            )
            VALUES (
                p_id, p_device_code_hash, p_user_code, COALESCE(p_client_name, ''), p_requested_ip, 'pending', p_expires_at
            );
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.lookup_cli_device_by_user_code(p_user_code TEXT)
        RETURNS TABLE (
            id UUID,
            user_code TEXT,
            client_name TEXT,
            requested_ip VARCHAR(64),
            status VARCHAR(16),
            expires_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            IF current_setting('app.subject_type', true) <> 'user' THEN
                RETURN;
            END IF;
            RETURN QUERY
            SELECT d.id, d.user_code, d.client_name, d.requested_ip, d.status, d.expires_at, d.created_at
            FROM cli_device_codes d
            WHERE d.user_code = UPPER(TRIM(p_user_code))
              AND d.status = 'pending'
              AND d.expires_at > NOW()
            ORDER BY d.created_at DESC
            LIMIT 1;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.approve_cli_device_code(
            p_id UUID,
            p_approved_by TEXT,
            p_pat_id UUID,
            p_pat_name TEXT,
            p_pat_expires_at TIMESTAMPTZ,
            p_encrypted_pat BYTEA,
            p_wrapped_dek BYTEA,
            p_key_version INT
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_updated INT;
        BEGIN
            IF current_setting('app.subject_type', true) <> 'user' THEN
                RETURN FALSE;
            END IF;
            UPDATE cli_device_codes
            SET status = 'approved',
                approved_by = p_approved_by,
                pat_id = p_pat_id,
                pat_name = p_pat_name,
                pat_expires_at = p_pat_expires_at,
                encrypted_pat = p_encrypted_pat,
                wrapped_dek = p_wrapped_dek,
                key_version = p_key_version
            WHERE id = p_id
              AND status = 'pending'
              AND expires_at > NOW();
            GET DIAGNOSTICS v_updated = ROW_COUNT;
            RETURN v_updated = 1;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.deny_cli_device_code(
            p_id UUID,
            p_denied_by TEXT
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_updated INT;
        BEGIN
            IF current_setting('app.subject_type', true) <> 'user' THEN
                RETURN FALSE;
            END IF;
            UPDATE cli_device_codes
            SET status = 'denied',
                approved_by = p_denied_by,
                encrypted_pat = NULL,
                wrapped_dek = NULL
            WHERE id = p_id
              AND status = 'pending'
              AND expires_at > NOW();
            GET DIAGNOSTICS v_updated = ROW_COUNT;
            RETURN v_updated = 1;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.poll_cli_device_code(p_device_code_hash TEXT)
        RETURNS TABLE (
            id UUID,
            status VARCHAR(16),
            approved_by TEXT,
            pat_id UUID,
            pat_name TEXT,
            pat_expires_at TIMESTAMPTZ,
            encrypted_pat BYTEA,
            wrapped_dek BYTEA,
            key_version INT,
            expires_at TIMESTAMPTZ
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_row cli_device_codes%ROWTYPE;
        BEGIN
            SELECT * INTO v_row
            FROM cli_device_codes d
            WHERE d.device_code_hash = p_device_code_hash
            FOR UPDATE;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            IF v_row.expires_at <= NOW() AND v_row.status IN ('pending', 'approved') THEN
                UPDATE cli_device_codes
                SET status = 'consumed', encrypted_pat = NULL, wrapped_dek = NULL
                WHERE cli_device_codes.id = v_row.id;
                RETURN QUERY SELECT
                    v_row.id, 'expired'::VARCHAR(16), v_row.approved_by,
                    NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ,
                    NULL::BYTEA, NULL::BYTEA, NULL::INT, v_row.expires_at;
                RETURN;
            END IF;

            IF v_row.status = 'approved' THEN
                UPDATE cli_device_codes
                SET status = 'consumed', encrypted_pat = NULL, wrapped_dek = NULL
                WHERE cli_device_codes.id = v_row.id;
                RETURN QUERY SELECT
                    v_row.id, 'approved'::VARCHAR(16), v_row.approved_by,
                    v_row.pat_id, v_row.pat_name, v_row.pat_expires_at,
                    v_row.encrypted_pat, v_row.wrapped_dek, v_row.key_version, v_row.expires_at;
                RETURN;
            END IF;

            RETURN QUERY SELECT
                v_row.id, v_row.status, v_row.approved_by,
                NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ,
                NULL::BYTEA, NULL::BYTEA, NULL::INT, v_row.expires_at;
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT EXECUTE ON FUNCTION app.create_cli_device_code(UUID, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ) TO corvus_app;
                GRANT EXECUTE ON FUNCTION app.lookup_cli_device_by_user_code(TEXT) TO corvus_app;
                GRANT EXECUTE ON FUNCTION app.approve_cli_device_code(UUID, TEXT, UUID, TEXT, TIMESTAMPTZ, BYTEA, BYTEA, INT) TO corvus_app;
                GRANT EXECUTE ON FUNCTION app.deny_cli_device_code(UUID, TEXT) TO corvus_app;
                GRANT EXECUTE ON FUNCTION app.poll_cli_device_code(TEXT) TO corvus_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.poll_cli_device_code(TEXT);
        DROP FUNCTION IF EXISTS app.deny_cli_device_code(UUID, TEXT);
        DROP FUNCTION IF EXISTS app.approve_cli_device_code(UUID, TEXT, UUID, TEXT, TIMESTAMPTZ, BYTEA, BYTEA, INT);
        DROP FUNCTION IF EXISTS app.lookup_cli_device_by_user_code(TEXT);
        DROP FUNCTION IF EXISTS app.create_cli_device_code(UUID, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ);
        DROP TABLE IF EXISTS cli_device_codes;
        """
    )
