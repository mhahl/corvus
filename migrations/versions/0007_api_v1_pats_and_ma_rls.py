"""Add personal_access_tokens table with FORCE RLS and allow RBAC-governed writes for MachineAccounts.

Revision ID: 0007_api_v1_pats_and_ma_rls
Revises: 0006_secret_custom_metadata
Create Date: 2026-12-11 11:42:00
"""
from __future__ import annotations

from alembic import op

revision = "0007_api_v1_pats_and_ma_rls"
down_revision = "0006_secret_custom_metadata"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- =====================================================================
        -- 1. Personal Access Tokens (User CLI/Script Bearer Tokens)
        -- =====================================================================
        CREATE TABLE personal_access_tokens (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_subject_id TEXT NOT NULL,
            name VARCHAR(128) NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            token_prefix VARCHAR(32) NOT NULL UNIQUE,
            token_hash TEXT NOT NULL,
            expires_at TIMESTAMPTZ NULL,
            revoked_at TIMESTAMPTZ NULL,
            last_used_at TIMESTAMPTZ NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE UNIQUE INDEX uq_pat_user_active_name
            ON personal_access_tokens (user_subject_id, name)
            WHERE revoked_at IS NULL;

        CREATE INDEX ix_pat_user_subject_id
            ON personal_access_tokens (user_subject_id);

        CREATE OR REPLACE FUNCTION app.lookup_pat_for_auth(p_prefix TEXT)
        RETURNS TABLE (
            id UUID,
            user_subject_id TEXT,
            display_name TEXT,
            token_hash TEXT,
            expires_at TIMESTAMPTZ,
            revoked_at TIMESTAMPTZ,
            groups JSONB
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            RETURN QUERY
            SELECT
                p.id,
                p.user_subject_id,
                COALESCE(NULLIF(u.display_name, ''), p.user_subject_id) AS display_name,
                p.token_hash,
                p.expires_at,
                p.revoked_at,
                COALESCE(
                    (
                        SELECT jsonb_agg(m.group_name ORDER BY m.group_name)
                        FROM oidc_group_memberships m
                        WHERE m.user_subject_id = p.user_subject_id
                    ),
                    '[]'::jsonb
                ) AS groups
            FROM personal_access_tokens p
            LEFT JOIN oidc_users u ON u.subject_id = p.user_subject_id
            WHERE p.token_prefix = p_prefix
            LIMIT 1;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.touch_pat_last_used(p_id UUID)
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            UPDATE personal_access_tokens SET last_used_at = NOW() WHERE id = p_id;
        END;
        $$;

        ALTER TABLE personal_access_tokens ENABLE ROW LEVEL SECURITY;
        ALTER TABLE personal_access_tokens FORCE ROW LEVEL SECURITY;

        CREATE POLICY pat_select ON personal_access_tokens FOR SELECT
            USING (
                (
                    current_setting('app.subject_type', true) = 'user'
                    AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
                )
                OR app.has_permission(NULL, 'machineAccounts', 'list')
            );

        CREATE POLICY pat_insert ON personal_access_tokens FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) = 'user'
                AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
            );

        CREATE POLICY pat_update ON personal_access_tokens FOR UPDATE
            USING (
                (
                    current_setting('app.subject_type', true) = 'user'
                    AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
                )
                OR app.has_permission(NULL, 'machineAccounts', 'delete')
            )
            WITH CHECK (
                (
                    current_setting('app.subject_type', true) = 'user'
                    AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
                )
                OR app.has_permission(NULL, 'machineAccounts', 'delete')
            );

        CREATE POLICY pat_delete ON personal_access_tokens FOR DELETE
            USING (
                (
                    current_setting('app.subject_type', true) = 'user'
                    AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
                )
                OR app.has_permission(NULL, 'machineAccounts', 'delete')
            );

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT INSERT, UPDATE, DELETE ON personal_access_tokens TO corvus_app;
                GRANT SELECT (
                    id, user_subject_id, name, description, token_prefix,
                    expires_at, revoked_at, last_used_at, created_at
                ) ON personal_access_tokens TO corvus_app;
                GRANT EXECUTE ON FUNCTION
                    app.lookup_pat_for_auth(TEXT),
                    app.touch_pat_last_used(UUID)
                    TO corvus_app;
            END IF;
        END $$;

        -- =====================================================================
        -- 2. Lift hardcoded machine_account write/trash block in RLS policies
        --    (RBAC Role verbs strictly govern read vs write for all principals)
        -- =====================================================================
        DROP POLICY IF EXISTS nodes_select_deleted ON nodes;
        CREATE POLICY nodes_select_deleted ON nodes FOR SELECT
            USING (
                deleted_at IS NOT NULL
                AND (
                    app.has_permission(
                        ancestor_ltree,
                        CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                        'delete'
                    )
                    OR app.has_permission(
                        ancestor_ltree,
                        CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                        'restore'
                    )
                    OR app.has_permission(
                        ancestor_ltree,
                        CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                        'purge'
                    )
                )
            );

        DROP POLICY IF EXISTS nodes_insert ON nodes;
        CREATE POLICY nodes_insert ON nodes FOR INSERT
            WITH CHECK (
                deleted_at IS NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'create'
                )
            );

        DROP POLICY IF EXISTS nodes_update_active ON nodes;
        CREATE POLICY nodes_update_active ON nodes FOR UPDATE
            USING (
                deleted_at IS NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'update'
                )
            )
            WITH CHECK (
                deleted_at IS NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'update'
                )
            );

        DROP POLICY IF EXISTS nodes_soft_delete ON nodes;
        CREATE POLICY nodes_soft_delete ON nodes FOR UPDATE
            USING (
                deleted_at IS NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'delete'
                )
            )
            WITH CHECK (
                deleted_at IS NOT NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'delete'
                )
            );

        DROP POLICY IF EXISTS nodes_restore ON nodes;
        CREATE POLICY nodes_restore ON nodes FOR UPDATE
            USING (
                deleted_at IS NOT NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'restore'
                )
            )
            WITH CHECK (
                deleted_at IS NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'restore'
                )
            );

        DROP POLICY IF EXISTS nodes_purge ON nodes;
        CREATE POLICY nodes_purge ON nodes FOR DELETE
            USING (
                deleted_at IS NOT NULL
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'purge'
                )
            );

        DROP POLICY IF EXISTS secrets_select ON secrets;
        CREATE POLICY secrets_select ON secrets FOR SELECT
            USING (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND (
                          (
                              n.deleted_at IS NULL
                              AND (
                                  app.has_permission(n.ancestor_ltree, 'secrets', 'get')
                                  OR app.has_permission(n.ancestor_ltree, 'secrets', 'list')
                                  OR app.has_permission(n.ancestor_ltree, 'secrets', 'read_secret_value')
                              )
                          )
                          OR (
                              n.deleted_at IS NOT NULL
                              AND (
                                  app.has_permission(n.ancestor_ltree, 'secrets', 'restore')
                                  OR app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                              )
                          )
                      )
                )
            );

        DROP POLICY IF EXISTS secrets_insert ON secrets;
        CREATE POLICY secrets_insert ON secrets FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND n.deleted_at IS NULL
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'create')
                )
            );

        DROP POLICY IF EXISTS secrets_update ON secrets;
        CREATE POLICY secrets_update ON secrets FOR UPDATE
            USING (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND n.deleted_at IS NULL
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'update')
                )
            )
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'update')
                )
            );

        DROP POLICY IF EXISTS secrets_delete ON secrets;
        CREATE POLICY secrets_delete ON secrets FOR DELETE
            USING (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                )
            );

        DROP POLICY IF EXISTS secret_versions_select ON secret_versions;
        CREATE POLICY secret_versions_select ON secret_versions FOR SELECT
            USING (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secret_versions.node_id
                      AND (
                          n.deleted_at IS NULL
                          OR (
                              app.has_permission(n.ancestor_ltree, 'secrets', 'restore')
                              OR app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                          )
                      )
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'read_secret_value')
                )
            );

        DROP POLICY IF EXISTS secret_versions_insert ON secret_versions;
        CREATE POLICY secret_versions_insert ON secret_versions FOR INSERT
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secret_versions.node_id
                      AND n.deleted_at IS NULL
                      AND (
                          app.has_permission(n.ancestor_ltree, 'secrets', 'create')
                          OR app.has_permission(n.ancestor_ltree, 'secrets', 'update')
                      )
                )
            );

        DROP POLICY IF EXISTS secret_versions_delete ON secret_versions;
        CREATE POLICY secret_versions_delete ON secret_versions FOR DELETE
            USING (
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secret_versions.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                )
            );
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS personal_access_tokens CASCADE;
        DROP FUNCTION IF EXISTS app.lookup_pat_for_auth(TEXT);
        DROP FUNCTION IF EXISTS app.touch_pat_last_used(UUID);
        """
    )
