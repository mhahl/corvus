"""Add least-privilege aggregate Prometheus vault metrics SECURITY DEFINER RPC.

Revision ID: 0016_prometheus_metrics_rpc
Revises: 0015_subtree_authz_guards
Create Date: 2026-12-26 16:25:00
"""
from __future__ import annotations

from alembic import op

revision = "0016_prometheus_metrics_rpc"
down_revision = "0015_subtree_authz_guards"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Aggregate-only vault/platform inventory RPC for Corvus's internal Prometheus exporter.
        -- Returns strictly non-sensitive integer counts, KEK version counts, and indexed audit retention
        -- timestamps; never exposes secret values, ciphertexts, paths, names, user IDs, or tokens.
        CREATE OR REPLACE FUNCTION app.get_prometheus_vault_metrics(
            p_active_key_version INT,
            p_default_expiry_warning_days INT DEFAULT 30,
            p_default_audit_retention_days INT DEFAULT 90
        )
        RETURNS TABLE (
            secrets_active BIGINT,
            secrets_deleted BIGINT,
            directories_active BIGINT,
            directories_deleted BIGINT,
            secrets_expired BIGINT,
            secrets_expiring_soon BIGINT,
            secrets_expiry_ok BIGINT,
            secrets_no_expiry BIGINT,
            secret_versions_total BIGINT,
            secret_versions_needing_rewrap BIGINT,
            kek_version_counts JSONB,
            machine_accounts_active BIGINT,
            machine_accounts_disabled BIGINT,
            machine_accounts_expired BIGINT,
            pats_active BIGINT,
            pats_revoked BIGINT,
            pats_expired BIGINT,
            roles_count BIGINT,
            role_bindings_count BIGINT,
            secret_types_count BIGINT,
            oidc_users_count BIGINT,
            oidc_groups_count BIGINT,
            cli_device_codes_pending BIGINT,
            audit_logs_approx_rows BIGINT,
            audit_logs_oldest_epoch DOUBLE PRECISION,
            effective_expiry_warning_days INT,
            effective_audit_retention_days INT
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_now TIMESTAMPTZ := NOW();
            v_warning_days INT := LEAST(GREATEST(COALESCE(p_default_expiry_warning_days, 30), 1), 365);
            v_retention_days INT := LEAST(GREATEST(COALESCE(p_default_audit_retention_days, 90), 1), 3650);
            v_raw_warning TEXT;
            v_raw_retention TEXT;
            v_expiry_cutoff TIMESTAMPTZ;
        BEGIN
            SELECT value INTO v_raw_warning FROM platform_settings WHERE key = 'expiry_warning_days';
            IF v_raw_warning IS NOT NULL AND btrim(v_raw_warning) ~ '^[0-9]+$' THEN
                v_warning_days := LEAST(GREATEST(btrim(v_raw_warning)::INT, 1), 365);
            END IF;

            SELECT value INTO v_raw_retention FROM platform_settings WHERE key = 'audit_retention_days';
            IF v_raw_retention IS NOT NULL AND btrim(v_raw_retention) ~ '^[0-9]+$' THEN
                v_retention_days := LEAST(GREATEST(btrim(v_raw_retention)::INT, 1), 3650);
            END IF;

            v_expiry_cutoff := v_now + make_interval(days => v_warning_days);

            RETURN QUERY
            SELECT
                (SELECT COUNT(*)::BIGINT FROM nodes WHERE node_type = 'secret' AND deleted_at IS NULL),
                (SELECT COUNT(*)::BIGINT FROM nodes WHERE node_type = 'secret' AND deleted_at IS NOT NULL),
                (SELECT COUNT(*)::BIGINT FROM nodes WHERE node_type = 'directory' AND deleted_at IS NULL),
                (SELECT COUNT(*)::BIGINT FROM nodes WHERE node_type = 'directory' AND deleted_at IS NOT NULL),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM secrets s
                    JOIN nodes n ON n.id = s.node_id
                    WHERE n.node_type = 'secret' AND n.deleted_at IS NULL
                      AND s.expires_at IS NOT NULL AND s.expires_at <= v_now
                ),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM secrets s
                    JOIN nodes n ON n.id = s.node_id
                    WHERE n.node_type = 'secret' AND n.deleted_at IS NULL
                      AND s.expires_at IS NOT NULL AND s.expires_at > v_now AND s.expires_at <= v_expiry_cutoff
                ),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM secrets s
                    JOIN nodes n ON n.id = s.node_id
                    WHERE n.node_type = 'secret' AND n.deleted_at IS NULL
                      AND s.expires_at IS NOT NULL AND s.expires_at > v_expiry_cutoff
                ),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM secrets s
                    JOIN nodes n ON n.id = s.node_id
                    WHERE n.node_type = 'secret' AND n.deleted_at IS NULL
                      AND s.expires_at IS NULL
                ),
                (SELECT COUNT(*)::BIGINT FROM secret_versions),
                (SELECT COUNT(*)::BIGINT FROM secret_versions WHERE key_version <> p_active_key_version),
                COALESCE(
                    (
                        SELECT jsonb_object_agg(kv::TEXT, cnt)
                        FROM (
                            SELECT sv.key_version AS kv, COUNT(*)::BIGINT AS cnt
                            FROM secret_versions sv
                            GROUP BY sv.key_version
                        ) k
                    ),
                    '{}'::jsonb
                ),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM machine_accounts
                    WHERE enabled = TRUE AND (expires_at IS NULL OR expires_at > v_now)
                ),
                (SELECT COUNT(*)::BIGINT FROM machine_accounts WHERE enabled = FALSE),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM machine_accounts
                    WHERE enabled = TRUE AND expires_at IS NOT NULL AND expires_at <= v_now
                ),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM personal_access_tokens
                    WHERE revoked_at IS NULL AND expires_at > v_now
                ),
                (SELECT COUNT(*)::BIGINT FROM personal_access_tokens WHERE revoked_at IS NOT NULL),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM personal_access_tokens
                    WHERE revoked_at IS NULL AND expires_at <= v_now
                ),
                (SELECT COUNT(*)::BIGINT FROM roles),
                (SELECT COUNT(*)::BIGINT FROM role_bindings),
                (SELECT COUNT(*)::BIGINT FROM secret_types),
                (SELECT COUNT(*)::BIGINT FROM oidc_users),
                (SELECT COUNT(*)::BIGINT FROM oidc_groups),
                (
                    SELECT COUNT(*)::BIGINT
                    FROM cli_device_codes
                    WHERE status = 'pending' AND expires_at > v_now
                ),
                GREATEST(
                    COALESCE(
                        (
                            SELECT c.reltuples::BIGINT
                            FROM pg_class c
                            JOIN pg_namespace ns ON ns.oid = c.relnamespace
                            WHERE ns.nspname = 'public' AND c.relname = 'audit_logs'
                        ),
                        0
                    ),
                    0
                ),
                EXTRACT(EPOCH FROM (SELECT MIN("timestamp") FROM audit_logs))::DOUBLE PRECISION,
                v_warning_days,
                v_retention_days;
        END;
        $$;

        REVOKE ALL ON FUNCTION app.get_prometheus_vault_metrics(INT, INT, INT) FROM PUBLIC;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT EXECUTE ON FUNCTION app.get_prometheus_vault_metrics(INT, INT, INT) TO corvus_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_migrator') THEN
                GRANT EXECUTE ON FUNCTION app.get_prometheus_vault_metrics(INT, INT, INT) TO corvus_migrator;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.get_prometheus_vault_metrics(INT, INT, INT);
        """
    )
