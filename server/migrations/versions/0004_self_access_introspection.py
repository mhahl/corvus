"""Add least-privilege PostgreSQL RLS self-introspection and admin platform stats bridges.

Revision ID: 0004_self_access_introspection
Revises: 0003_secret_expiry
Create Date: 2026-12-10 14:35:00
"""
from __future__ import annotations

from alembic import op

revision = "0004_self_access_introspection"
down_revision = "0003_secret_expiry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION app.get_my_effective_bindings()
        RETURNS TABLE (
            binding_id UUID,
            binding_name VARCHAR(128),
            role_name VARCHAR(128),
            role_scope VARCHAR(16),
            scope_node_id UUID,
            scope_path TEXT,
            matched_via JSONB,
            rules JSONB
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
            v_groups JSONB;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');

            IF v_subject_type IS NULL OR v_subject_id IS NULL THEN
                RETURN;
            END IF;

            BEGIN
                v_groups := COALESCE(NULLIF(current_setting('app.groups', true), ''), '[]')::jsonb;
            EXCEPTION WHEN others THEN
                v_groups := '[]'::jsonb;
            END;

            RETURN QUERY
            SELECT
                rb.id,
                rb.name,
                r.name,
                r.scope,
                rb.scope_node_id,
                n.full_path,
                COALESCE(
                    (
                        SELECT jsonb_agg(jsonb_build_object('kind', s->>'kind', 'name', s->>'name'))
                        FROM jsonb_array_elements(rb.subjects) AS s
                        WHERE (v_subject_type = 'machine_account' AND s->>'kind' = 'MachineAccount' AND s->>'name' = v_subject_id)
                           OR (
                               v_subject_type = 'user'
                               AND (
                                   (s->>'kind' = 'User' AND s->>'name' = v_subject_id)
                                   OR (s->>'kind' = 'Group' AND v_groups ? (s->>'name'))
                               )
                           )
                    ),
                    '[]'::jsonb
                ) AS matched_via,
                r.rules
            FROM role_bindings rb
            JOIN roles r ON r.id = rb.role_id
            LEFT JOIN nodes n ON n.id = rb.scope_node_id
            WHERE app.subject_matches_binding(rb.subjects)
              AND (rb.scope_node_id IS NULL OR n.deleted_at IS NULL)
            ORDER BY
                (rb.scope_node_id IS NOT NULL) ASC,
                n.full_path ASC NULLS FIRST,
                r.name ASC,
                rb.name ASC;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.get_my_recent_audit_logs(p_limit INT DEFAULT 10)
        RETURNS TABLE (
            id BIGINT,
            event_timestamp TIMESTAMPTZ,
            action VARCHAR(64),
            resource_type VARCHAR(64),
            resource_path TEXT,
            status VARCHAR(16),
            source_ip VARCHAR(64),
            details JSONB
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
            v_limit INT;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');

            IF v_subject_type IS NULL OR v_subject_id IS NULL THEN
                RETURN;
            END IF;

            v_limit := LEAST(GREATEST(COALESCE(p_limit, 10), 1), 50);

            RETURN QUERY
            SELECT
                a.id,
                a."timestamp" AS event_timestamp,
                a.action,
                a.resource_type,
                a.resource_path,
                a.status,
                a.source_ip,
                a.details
            FROM audit_logs a
            WHERE a.actor_type = v_subject_type
              AND a.actor_id = v_subject_id
            ORDER BY a.id DESC
            LIMIT v_limit;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.get_platform_encryption_stats(p_active_key_version INT)
        RETURNS TABLE (
            total_versions BIGINT,
            versions_needing_rewrap BIGINT,
            key_versions JSONB,
            schema_revision TEXT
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
                COUNT(*)::BIGINT AS total_versions,
                COUNT(*) FILTER (WHERE sv.key_version <> p_active_key_version)::BIGINT AS versions_needing_rewrap,
                COALESCE(
                    (
                        SELECT jsonb_agg(kv ORDER BY kv)
                        FROM (SELECT DISTINCT sv2.key_version AS kv FROM secret_versions sv2) sub
                    ),
                    '[]'::jsonb
                ) AS key_versions,
                COALESCE(
                    (SELECT av.version_num::TEXT FROM alembic_version av LIMIT 1),
                    'unknown'
                ) AS schema_revision
            FROM secret_versions sv;
        END;
        $$;

        GRANT EXECUTE ON FUNCTION app.get_my_effective_bindings() TO corvus_app;
        GRANT EXECUTE ON FUNCTION app.get_my_recent_audit_logs(INT) TO corvus_app;
        GRANT EXECUTE ON FUNCTION app.get_platform_encryption_stats(INT) TO corvus_app;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.get_platform_encryption_stats(INT);
        DROP FUNCTION IF EXISTS app.get_my_recent_audit_logs(INT);
        DROP FUNCTION IF EXISTS app.get_my_effective_bindings();
        """
    )
