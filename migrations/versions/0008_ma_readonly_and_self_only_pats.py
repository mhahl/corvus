"""Restore read-only RLS for MachineAccounts, enforce self-only mandatory-expiry PATs,
add RoleBinding global name check, debounce access timestamps, and add ESO fetch audit dedupe.

Revision ID: 0008_ma_ro_and_self_only_pats
Revises: 0007_api_v1_pats_and_ma_rls
Create Date: 2026-12-13 14:55:00
"""
from __future__ import annotations

from alembic import op

revision = "0008_ma_ro_and_self_only_pats"
down_revision = "0007_api_v1_pats_and_ma_rls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- =====================================================================
        -- 1. Enforce mandatory expiration and strictly self-only RLS on PATs
        -- =====================================================================
        UPDATE personal_access_tokens
        SET expires_at = LEAST(created_at + INTERVAL '365 days', NOW() + INTERVAL '90 days')
        WHERE expires_at IS NULL;

        ALTER TABLE personal_access_tokens
            ALTER COLUMN expires_at SET NOT NULL;

        DROP POLICY IF EXISTS pat_select ON personal_access_tokens;
        CREATE POLICY pat_select ON personal_access_tokens FOR SELECT
            USING (
                current_setting('app.subject_type', true) = 'user'
                AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
            );

        DROP POLICY IF EXISTS pat_insert ON personal_access_tokens;
        CREATE POLICY pat_insert ON personal_access_tokens FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) = 'user'
                AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
            );

        DROP POLICY IF EXISTS pat_update ON personal_access_tokens;
        CREATE POLICY pat_update ON personal_access_tokens FOR UPDATE
            USING (
                current_setting('app.subject_type', true) = 'user'
                AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
            )
            WITH CHECK (
                current_setting('app.subject_type', true) = 'user'
                AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
            );

        DROP POLICY IF EXISTS pat_delete ON personal_access_tokens;
        CREATE POLICY pat_delete ON personal_access_tokens FOR DELETE
            USING (
                current_setting('app.subject_type', true) = 'user'
                AND user_subject_id = NULLIF(current_setting('app.subject_id', true), '')
            );

        -- =====================================================================
        -- 2. Restore read-only RLS boundaries for machine_account across all tables
        -- =====================================================================
        DROP POLICY IF EXISTS nodes_select_deleted ON nodes;
        CREATE POLICY nodes_select_deleted ON nodes FOR SELECT
            USING (
                deleted_at IS NOT NULL
                AND current_setting('app.subject_type', true) <> 'machine_account'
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
                AND current_setting('app.subject_type', true) <> 'machine_account'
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
                AND current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'update'
                )
            )
            WITH CHECK (
                deleted_at IS NULL
                AND current_setting('app.subject_type', true) <> 'machine_account'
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
                AND current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'delete'
                )
            )
            WITH CHECK (
                deleted_at IS NOT NULL
                AND current_setting('app.subject_type', true) <> 'machine_account'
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
                AND current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'restore'
                )
            )
            WITH CHECK (
                deleted_at IS NULL
                AND current_setting('app.subject_type', true) <> 'machine_account'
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
                AND current_setting('app.subject_type', true) <> 'machine_account'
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
                              AND current_setting('app.subject_type', true) <> 'machine_account'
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
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND n.deleted_at IS NULL
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'create')
                )
            );

        DROP POLICY IF EXISTS secrets_update ON secrets;
        CREATE POLICY secrets_update ON secrets FOR UPDATE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND n.deleted_at IS NULL
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'update')
                )
            )
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'update')
                )
            );

        DROP POLICY IF EXISTS secrets_delete ON secrets;
        CREATE POLICY secrets_delete ON secrets FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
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
                              current_setting('app.subject_type', true) <> 'machine_account'
                              AND (
                                  app.has_permission(n.ancestor_ltree, 'secrets', 'restore')
                                  OR app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                              )
                          )
                      )
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'read_secret_value')
                )
            );

        DROP POLICY IF EXISTS secret_versions_insert ON secret_versions;
        CREATE POLICY secret_versions_insert ON secret_versions FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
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
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secret_versions.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                )
            );

        -- Admin/RBAC tables: also disallow machine_account mutations even if bound to cluster-admin
        DROP POLICY IF EXISTS secret_types_insert ON secret_types;
        CREATE POLICY secret_types_insert ON secret_types FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'secretTypes', 'create')
            );

        DROP POLICY IF EXISTS secret_types_update ON secret_types;
        CREATE POLICY secret_types_update ON secret_types FOR UPDATE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'secretTypes', 'update')
            )
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'secretTypes', 'update')
            );

        DROP POLICY IF EXISTS secret_types_delete ON secret_types;
        CREATE POLICY secret_types_delete ON secret_types FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'secretTypes', 'delete')
                AND NOT is_builtin
            );

        DROP POLICY IF EXISTS roles_insert ON roles;
        CREATE POLICY roles_insert ON roles FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'roles', 'create')
            );

        DROP POLICY IF EXISTS roles_update ON roles;
        CREATE POLICY roles_update ON roles FOR UPDATE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'roles', 'update')
                AND NOT is_builtin
            )
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'roles', 'update')
                AND NOT is_builtin
            );

        DROP POLICY IF EXISTS roles_delete ON roles;
        CREATE POLICY roles_delete ON roles FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'roles', 'delete')
                AND NOT is_builtin
            );

        DROP POLICY IF EXISTS role_bindings_insert ON role_bindings;
        CREATE POLICY role_bindings_insert ON role_bindings FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(scope_ltree, 'roleBindings', 'create')
            );

        DROP POLICY IF EXISTS role_bindings_update ON role_bindings;
        CREATE POLICY role_bindings_update ON role_bindings FOR UPDATE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(scope_ltree, 'roleBindings', 'update')
            )
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(scope_ltree, 'roleBindings', 'update')
            );

        DROP POLICY IF EXISTS role_bindings_delete ON role_bindings;
        CREATE POLICY role_bindings_delete ON role_bindings FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(scope_ltree, 'roleBindings', 'delete')
            );

        DROP POLICY IF EXISTS machine_accounts_insert ON machine_accounts;
        CREATE POLICY machine_accounts_insert ON machine_accounts FOR INSERT
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'machineAccounts', 'create')
            );

        DROP POLICY IF EXISTS machine_accounts_update ON machine_accounts;
        CREATE POLICY machine_accounts_update ON machine_accounts FOR UPDATE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'machineAccounts', 'update')
            )
            WITH CHECK (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'machineAccounts', 'update')
            );

        DROP POLICY IF EXISTS machine_accounts_delete ON machine_accounts;
        CREATE POLICY machine_accounts_delete ON machine_accounts FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND app.has_permission(NULL, 'machineAccounts', 'delete')
            );

        -- =====================================================================
        -- 3. Global RoleBinding name collision check + Debounced timestamps + ESO audit dedupe
        -- =====================================================================
        CREATE OR REPLACE FUNCTION app.role_binding_name_exists(p_name TEXT)
        RETURNS BOOLEAN
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
            SELECT EXISTS (SELECT 1 FROM role_bindings WHERE name = p_name);
        $$;

        CREATE OR REPLACE FUNCTION app.record_node_access(p_node_id UUID)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_ltree LTREE;
            v_type VARCHAR(16);
            v_deleted TIMESTAMPTZ;
            v_resource TEXT;
        BEGIN
            SELECT ancestor_ltree, node_type, deleted_at
            INTO v_ltree, v_type, v_deleted
            FROM nodes
            WHERE id = p_node_id;

            IF NOT FOUND OR v_deleted IS NOT NULL THEN
                RETURN FALSE;
            END IF;

            v_resource := CASE WHEN v_type = 'directory' THEN 'directories' ELSE 'secrets' END;

            IF NOT (
                app.has_permission(v_ltree, v_resource, 'get')
                OR app.has_permission(v_ltree, v_resource, 'list')
                OR (v_type = 'secret' AND app.has_permission(v_ltree, 'secrets', 'read_secret_value'))
            ) THEN
                RETURN FALSE;
            END IF;

            UPDATE nodes
            SET last_accessed_at = NOW()
            WHERE id = p_node_id
              AND (last_accessed_at IS NULL OR last_accessed_at < NOW() - INTERVAL '60 seconds');
            RETURN TRUE;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.touch_machine_account_last_used(p_id UUID)
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            UPDATE machine_accounts
            SET last_used_at = NOW()
            WHERE id = p_id
              AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '60 seconds');
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.touch_pat_last_used(p_id UUID)
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            UPDATE personal_access_tokens
            SET last_used_at = NOW()
            WHERE id = p_id
              AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '60 seconds');
        END;
        $$;

        CREATE INDEX IF NOT EXISTS ix_audit_logs_eso_dedupe
            ON audit_logs (actor_id, resource_id, "timestamp" DESC)
            WHERE actor_type = 'machine_account' AND action = 'eso_fetch' AND status = 'allow';

        CREATE OR REPLACE FUNCTION app.should_log_eso_fetch(
            p_actor_id TEXT,
            p_resource_id TEXT,
            p_version INT,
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
                  AND a.action = 'eso_fetch'
                  AND a.status = 'allow'
                  AND a.resource_id = p_resource_id
                  AND COALESCE(a.source_ip, '') = COALESCE(p_source_ip, '')
                  AND a.details->>'version' = p_version::TEXT
                  AND a."timestamp" >= NOW() - make_interval(secs => p_dedupe_seconds)
            );
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT EXECUTE ON FUNCTION
                    app.role_binding_name_exists(TEXT),
                    app.should_log_eso_fetch(TEXT, TEXT, INT, TEXT, INT)
                    TO corvus_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.should_log_eso_fetch(TEXT, TEXT, INT, TEXT, INT);
        DROP INDEX IF EXISTS ix_audit_logs_eso_dedupe;
        DROP FUNCTION IF EXISTS app.role_binding_name_exists(TEXT);
        ALTER TABLE personal_access_tokens ALTER COLUMN expires_at DROP NOT NULL;
        """
    )
