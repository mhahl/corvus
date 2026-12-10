"""Initial schema, PostgreSQL RLS policies, triggers, and SECURITY DEFINER bridge functions.

Revision ID: 0001_initial_schema_and_rls
Revises:
Create Date: 2026-12-10 10:30:00
"""
from __future__ import annotations

from alembic import op

revision = "0001_initial_schema_and_rls"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE EXTENSION IF NOT EXISTS ltree;
        CREATE EXTENSION IF NOT EXISTS pgcrypto;
        CREATE SCHEMA IF NOT EXISTS app;

        -- Core Tables
        CREATE TABLE nodes (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            parent_id UUID REFERENCES nodes(id) ON DELETE CASCADE,
            name VARCHAR(128) NOT NULL,
            node_type VARCHAR(16) NOT NULL CHECK (node_type IN ('directory', 'secret')),
            full_path TEXT NOT NULL,
            ancestor_ltree LTREE NOT NULL UNIQUE,
            created_by TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_accessed_at TIMESTAMPTZ,
            deleted_at TIMESTAMPTZ,
            deleted_by TEXT,
            CONSTRAINT ck_nodes_name_valid CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
        );
        CREATE INDEX ix_nodes_parent_id ON nodes(parent_id);
        CREATE UNIQUE INDEX uq_nodes_active_full_path ON nodes(full_path) WHERE deleted_at IS NULL;
        CREATE INDEX ix_nodes_ancestor_ltree_gist ON nodes USING GIST (ancestor_ltree);

        CREATE TABLE secret_types (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            name VARCHAR(128) NOT NULL UNIQUE,
            display_name VARCHAR(256) NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            is_builtin BOOLEAN NOT NULL DEFAULT FALSE,
            schema_spec JSONB NOT NULL,
            created_by TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE secrets (
            node_id UUID PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
            secret_type_id UUID NOT NULL REFERENCES secret_types(id) ON DELETE RESTRICT,
            current_version INTEGER NOT NULL DEFAULT 1,
            non_sensitive_meta JSONB NOT NULL DEFAULT '{}'::jsonb
        );

        CREATE TABLE secret_versions (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            node_id UUID NOT NULL REFERENCES secrets(node_id) ON DELETE CASCADE,
            version INTEGER NOT NULL,
            encrypted_payload BYTEA NOT NULL,
            wrapped_dek BYTEA NOT NULL,
            key_version INTEGER NOT NULL DEFAULT 1,
            created_by TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CONSTRAINT uq_secret_versions_node_version UNIQUE (node_id, version)
        );
        CREATE INDEX ix_secret_versions_node_version ON secret_versions(node_id, version DESC);

        CREATE TABLE roles (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            name VARCHAR(128) NOT NULL UNIQUE,
            scope VARCHAR(16) NOT NULL CHECK (scope IN ('cluster', 'directory')),
            description TEXT NOT NULL DEFAULT '',
            rules JSONB NOT NULL DEFAULT '[]'::jsonb,
            is_builtin BOOLEAN NOT NULL DEFAULT FALSE,
            created_by TEXT NOT NULL DEFAULT 'system',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE role_bindings (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            name VARCHAR(128) NOT NULL UNIQUE,
            role_id UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
            scope_node_id UUID REFERENCES nodes(id) ON DELETE CASCADE,
            scope_ltree LTREE,
            subjects JSONB NOT NULL DEFAULT '[]'::jsonb,
            is_builtin BOOLEAN NOT NULL DEFAULT FALSE,
            created_by TEXT NOT NULL DEFAULT 'system',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX ix_role_bindings_scope_ltree_gist ON role_bindings USING GIST (scope_ltree);

        CREATE TABLE machine_accounts (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            name VARCHAR(128) NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            token_prefix VARCHAR(32) UNIQUE,
            token_hash TEXT,
            expires_at TIMESTAMPTZ,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            last_used_at TIMESTAMPTZ,
            created_by TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE audit_logs (
            id BIGSERIAL PRIMARY KEY,
            timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            actor_type VARCHAR(32) NOT NULL,
            actor_id TEXT NOT NULL,
            actor_groups JSONB NOT NULL DEFAULT '[]'::jsonb,
            action VARCHAR(64) NOT NULL,
            resource_type VARCHAR(64) NOT NULL,
            resource_id TEXT,
            resource_path TEXT,
            status VARCHAR(16) NOT NULL,
            source_ip VARCHAR(64),
            details JSONB NOT NULL DEFAULT '{}'::jsonb
        );
        CREATE INDEX ix_audit_logs_timestamp ON audit_logs(timestamp DESC);
        CREATE INDEX ix_audit_logs_actor_id ON audit_logs(actor_id);
        CREATE INDEX ix_audit_logs_action ON audit_logs(action);
        CREATE INDEX ix_audit_logs_resource_path ON audit_logs(resource_path);
        CREATE INDEX ix_audit_logs_status ON audit_logs(status);

        -- =====================================================================
        -- Immutability & Tree Synchronization Triggers
        -- =====================================================================

        CREATE OR REPLACE FUNCTION app.block_secret_version_update()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'secret_versions rows are immutable and cannot be updated';
        END;
        $$;

        CREATE TRIGGER trg_secret_versions_immutable
            BEFORE UPDATE ON secret_versions
            FOR EACH ROW EXECUTE FUNCTION app.block_secret_version_update();

        CREATE OR REPLACE FUNCTION app.protect_audit_logs()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                RAISE EXCEPTION 'audit_logs are append-only and cannot be updated';
            END IF;
            IF TG_OP = 'DELETE' THEN
                IF current_user <> 'corvus_migrator'
                   OR COALESCE(current_setting('app.audit_prune', true), '') <> 'on' THEN
                    RAISE EXCEPTION 'audit_logs cannot be deleted outside migrator retention prune';
                END IF;
            END IF;
            RETURN OLD;
        END;
        $$;

        CREATE TRIGGER trg_audit_logs_protect
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION app.protect_audit_logs();

        CREATE OR REPLACE FUNCTION app.sync_role_binding_scope_ltree()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_ltree LTREE;
            v_type VARCHAR(16);
        BEGIN
            IF NEW.scope_node_id IS NULL THEN
                NEW.scope_ltree := NULL;
            ELSE
                SELECT ancestor_ltree, node_type INTO v_ltree, v_type
                FROM nodes
                WHERE id = NEW.scope_node_id;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'RoleBinding scope_node_id % not found', NEW.scope_node_id;
                END IF;
                IF v_type <> 'directory' THEN
                    RAISE EXCEPTION 'RoleBinding scope_node_id must reference a directory node';
                END IF;
                NEW.scope_ltree := v_ltree;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER trg_role_bindings_sync_ltree
            BEFORE INSERT OR UPDATE OF scope_node_id ON role_bindings
            FOR EACH ROW EXECUTE FUNCTION app.sync_role_binding_scope_ltree();

        CREATE OR REPLACE FUNCTION app.sync_descendants_on_node_change()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            -- Guard against recursive re-entry when updating descendants
            IF pg_trigger_depth() > 1 THEN
                RETURN NEW;
            END IF;

            IF NEW.full_path <> OLD.full_path OR NEW.ancestor_ltree <> OLD.ancestor_ltree THEN
                UPDATE nodes
                SET
                    full_path = NEW.full_path || substring(full_path FROM char_length(OLD.full_path) + 1),
                    ancestor_ltree = NEW.ancestor_ltree || subpath(ancestor_ltree, nlevel(OLD.ancestor_ltree)),
                    updated_at = NOW()
                WHERE ancestor_ltree <@ OLD.ancestor_ltree
                  AND id <> NEW.id;

                UPDATE role_bindings rb
                SET scope_ltree = n.ancestor_ltree
                FROM nodes n
                WHERE rb.scope_node_id = n.id
                  AND n.ancestor_ltree <@ NEW.ancestor_ltree;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER trg_nodes_sync_descendants
            AFTER UPDATE OF full_path, ancestor_ltree ON nodes
            FOR EACH ROW EXECUTE FUNCTION app.sync_descendants_on_node_change();

        -- =====================================================================
        -- PostgreSQL RLS Helper & SECURITY DEFINER Bridge Functions
        -- =====================================================================

        CREATE OR REPLACE FUNCTION app.subject_matches_binding(p_subjects JSONB)
        RETURNS BOOLEAN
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
                RETURN FALSE;
            END IF;

            IF v_subject_type = 'machine_account' THEN
                RETURN EXISTS (
                    SELECT 1
                    FROM jsonb_array_elements(p_subjects) AS s
                    WHERE s->>'kind' = 'MachineAccount'
                      AND s->>'name' = v_subject_id
                );
            END IF;

            IF v_subject_type = 'user' THEN
                BEGIN
                    v_groups := COALESCE(NULLIF(current_setting('app.groups', true), ''), '[]')::jsonb;
                EXCEPTION WHEN others THEN
                    v_groups := '[]'::jsonb;
                END;

                RETURN EXISTS (
                    SELECT 1
                    FROM jsonb_array_elements(p_subjects) AS s
                    WHERE (s->>'kind' = 'User' AND s->>'name' = v_subject_id)
                       OR (s->>'kind' = 'Group' AND v_groups ? (s->>'name'))
                );
            END IF;

            RETURN FALSE;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.role_allows(p_rules JSONB, p_resource TEXT, p_verb TEXT)
        RETURNS BOOLEAN
        LANGUAGE sql
        IMMUTABLE
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM jsonb_array_elements(p_rules) AS rule
                WHERE (rule->'resources' ? p_resource OR rule->'resources' ? '*')
                  AND (rule->'verbs' ? p_verb OR rule->'verbs' ? '*')
            );
        $$;

        CREATE OR REPLACE FUNCTION app.has_permission(
            target_ltree LTREE,
            p_resource TEXT,
            p_verb TEXT
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');

            -- Fail-closed if no authenticated RLS context is bound
            IF v_subject_type IS NULL OR v_subject_id IS NULL THEN
                RETURN FALSE;
            END IF;

            RETURN EXISTS (
                SELECT 1
                FROM role_bindings rb
                JOIN roles r ON r.id = rb.role_id
                WHERE app.subject_matches_binding(rb.subjects)
                  AND (
                      rb.scope_ltree IS NULL
                      OR (target_ltree IS NOT NULL AND rb.scope_ltree @> target_ltree)
                  )
                  AND app.role_allows(r.rules, p_resource, p_verb)
            );
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.has_any_permission(p_resource TEXT, p_verb TEXT)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');
            IF v_subject_type IS NULL OR v_subject_id IS NULL THEN
                RETURN FALSE;
            END IF;

            RETURN EXISTS (
                SELECT 1
                FROM role_bindings rb
                JOIN roles r ON r.id = rb.role_id
                WHERE app.subject_matches_binding(rb.subjects)
                  AND app.role_allows(r.rules, p_resource, p_verb)
            );
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.has_descendant_permission(dir_ltree LTREE)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');
            IF v_subject_type IS NULL OR v_subject_id IS NULL OR dir_ltree IS NULL THEN
                RETURN FALSE;
            END IF;

            RETURN EXISTS (
                SELECT 1
                FROM role_bindings rb
                JOIN roles r ON r.id = rb.role_id
                WHERE app.subject_matches_binding(rb.subjects)
                  AND rb.scope_ltree IS NOT NULL
                  AND dir_ltree @> rb.scope_ltree
                  AND dir_ltree <> rb.scope_ltree
                  AND (
                      app.role_allows(r.rules, 'secrets', 'list')
                      OR app.role_allows(r.rules, 'secrets', 'get')
                      OR app.role_allows(r.rules, 'secrets', 'read_secret_value')
                      OR app.role_allows(r.rules, 'directories', 'list')
                      OR app.role_allows(r.rules, 'directories', 'get')
                  )
            );
        END;
        $$;

        -- Narrow SECURITY DEFINER bridge for read-only users & ESO to update last_accessed_at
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

            UPDATE nodes SET last_accessed_at = NOW() WHERE id = p_node_id;
            RETURN TRUE;
        END;
        $$;

        -- Narrow SECURITY DEFINER bridge for machine account token authentication
        CREATE OR REPLACE FUNCTION app.lookup_machine_account_for_auth(p_prefix TEXT)
        RETURNS TABLE (
            id UUID,
            name VARCHAR(128),
            token_hash TEXT,
            enabled BOOLEAN,
            expires_at TIMESTAMPTZ
        )
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            RETURN QUERY
            SELECT ma.id, ma.name, ma.token_hash, ma.enabled, ma.expires_at
            FROM machine_accounts ma
            WHERE ma.token_prefix = p_prefix
            LIMIT 1;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.touch_machine_account_last_used(p_id UUID)
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            UPDATE machine_accounts SET last_used_at = NOW() WHERE id = p_id;
        END;
        $$;

        -- Narrow SECURITY DEFINER bridge for writing immutable audit entries
        CREATE OR REPLACE FUNCTION app.write_audit_log(
            p_actor_type TEXT,
            p_actor_id TEXT,
            p_actor_groups JSONB,
            p_action TEXT,
            p_resource_type TEXT,
            p_resource_id TEXT,
            p_resource_path TEXT,
            p_status TEXT,
            p_source_ip TEXT,
            p_details JSONB
        )
        RETURNS BIGINT
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_id BIGINT;
        BEGIN
            INSERT INTO audit_logs (
                actor_type, actor_id, actor_groups, action,
                resource_type, resource_id, resource_path,
                status, source_ip, details
            ) VALUES (
                p_actor_type, p_actor_id, COALESCE(p_actor_groups, '[]'::jsonb), p_action,
                p_resource_type, p_resource_id, p_resource_path,
                p_status, p_source_ip, COALESCE(p_details, '{}'::jsonb)
            )
            RETURNING id INTO v_id;
            RETURN v_id;
        END;
        $$;

        -- =====================================================================
        -- Enable & Force Row-Level Security on All Sensitive Tables
        -- =====================================================================

        ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE nodes FORCE ROW LEVEL SECURITY;

        ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
        ALTER TABLE secrets FORCE ROW LEVEL SECURITY;

        ALTER TABLE secret_versions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE secret_versions FORCE ROW LEVEL SECURITY;

        ALTER TABLE secret_types ENABLE ROW LEVEL SECURITY;
        ALTER TABLE secret_types FORCE ROW LEVEL SECURITY;

        ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
        ALTER TABLE roles FORCE ROW LEVEL SECURITY;

        ALTER TABLE role_bindings ENABLE ROW LEVEL SECURITY;
        ALTER TABLE role_bindings FORCE ROW LEVEL SECURITY;

        ALTER TABLE machine_accounts ENABLE ROW LEVEL SECURITY;
        ALTER TABLE machine_accounts FORCE ROW LEVEL SECURITY;

        ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

        -- NODES POLICIES
        CREATE POLICY nodes_select_active ON nodes FOR SELECT
            USING (
                deleted_at IS NULL
                AND (
                    app.has_permission(
                        ancestor_ltree,
                        CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                        'list'
                    )
                    OR app.has_permission(
                        ancestor_ltree,
                        CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                        'get'
                    )
                    OR (
                        node_type = 'secret'
                        AND app.has_permission(ancestor_ltree, 'secrets', 'read_secret_value')
                    )
                    OR (
                        node_type = 'directory'
                        AND current_setting('app.subject_type', true) <> 'machine_account'
                        AND app.has_descendant_permission(ancestor_ltree)
                    )
                )
            );

        CREATE POLICY nodes_select_deleted ON nodes FOR SELECT
            USING (
                deleted_at IS NOT NULL
                AND current_setting('app.subject_type', true) <> 'machine_account'
                AND (
                    app.has_permission(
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
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'update'
                )
            );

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
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'delete'
                )
            );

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
                AND app.has_permission(
                    ancestor_ltree,
                    CASE WHEN node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                    'restore'
                )
            );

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

        -- SECRETS POLICIES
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
                EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'update')
                )
            );

        CREATE POLICY secrets_delete ON secrets FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secrets.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                )
            );

        -- SECRET_VERSIONS POLICIES (strictly separates secrets:read_secret_value from metadata)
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

        CREATE POLICY secret_versions_delete ON secret_versions FOR DELETE
            USING (
                current_setting('app.subject_type', true) <> 'machine_account'
                AND EXISTS (
                    SELECT 1 FROM nodes n
                    WHERE n.id = secret_versions.node_id
                      AND app.has_permission(n.ancestor_ltree, 'secrets', 'purge')
                )
            );

        -- SECRET_TYPES POLICIES
        CREATE POLICY secret_types_select ON secret_types FOR SELECT
            USING (NULLIF(current_setting('app.subject_id', true), '') IS NOT NULL);

        CREATE POLICY secret_types_insert ON secret_types FOR INSERT
            WITH CHECK (app.has_permission(NULL, 'secretTypes', 'create'));

        CREATE POLICY secret_types_update ON secret_types FOR UPDATE
            USING (app.has_permission(NULL, 'secretTypes', 'update'))
            WITH CHECK (app.has_permission(NULL, 'secretTypes', 'update'));

        CREATE POLICY secret_types_delete ON secret_types FOR DELETE
            USING (app.has_permission(NULL, 'secretTypes', 'delete') AND NOT is_builtin);

        -- ROLES POLICIES
        CREATE POLICY roles_select ON roles FOR SELECT
            USING (
                app.has_permission(NULL, 'roles', 'list')
                OR app.has_permission(NULL, 'roles', 'get')
                OR app.has_any_permission('roleBindings', 'list')
                OR app.has_any_permission('roleBindings', 'create')
            );

        CREATE POLICY roles_insert ON roles FOR INSERT
            WITH CHECK (app.has_permission(NULL, 'roles', 'create'));

        CREATE POLICY roles_update ON roles FOR UPDATE
            USING (app.has_permission(NULL, 'roles', 'update') AND NOT is_builtin)
            WITH CHECK (app.has_permission(NULL, 'roles', 'update') AND NOT is_builtin);

        CREATE POLICY roles_delete ON roles FOR DELETE
            USING (app.has_permission(NULL, 'roles', 'delete') AND NOT is_builtin);

        -- ROLE_BINDINGS POLICIES
        CREATE POLICY role_bindings_select ON role_bindings FOR SELECT
            USING (
                app.has_permission(scope_ltree, 'roleBindings', 'list')
                OR app.has_permission(scope_ltree, 'roleBindings', 'get')
            );

        CREATE POLICY role_bindings_insert ON role_bindings FOR INSERT
            WITH CHECK (app.has_permission(scope_ltree, 'roleBindings', 'create'));

        CREATE POLICY role_bindings_update ON role_bindings FOR UPDATE
            USING (app.has_permission(scope_ltree, 'roleBindings', 'update'))
            WITH CHECK (app.has_permission(scope_ltree, 'roleBindings', 'update'));

        CREATE POLICY role_bindings_delete ON role_bindings FOR DELETE
            USING (app.has_permission(scope_ltree, 'roleBindings', 'delete'));

        -- MACHINE_ACCOUNTS POLICIES
        CREATE POLICY machine_accounts_select ON machine_accounts FOR SELECT
            USING (
                app.has_permission(NULL, 'machineAccounts', 'list')
                OR app.has_permission(NULL, 'machineAccounts', 'get')
            );

        CREATE POLICY machine_accounts_insert ON machine_accounts FOR INSERT
            WITH CHECK (app.has_permission(NULL, 'machineAccounts', 'create'));

        CREATE POLICY machine_accounts_update ON machine_accounts FOR UPDATE
            USING (app.has_permission(NULL, 'machineAccounts', 'update'))
            WITH CHECK (app.has_permission(NULL, 'machineAccounts', 'update'));

        CREATE POLICY machine_accounts_delete ON machine_accounts FOR DELETE
            USING (app.has_permission(NULL, 'machineAccounts', 'delete'));

        -- AUDIT_LOGS POLICIES (append-only via app.write_audit_log; read requires auditLogs)
        CREATE POLICY audit_logs_select ON audit_logs FOR SELECT
            USING (
                app.has_permission(NULL, 'auditLogs', 'list')
                OR app.has_permission(NULL, 'auditLogs', 'get')
                OR app.has_permission(NULL, 'auditLogs', 'view_audit')
            );

        -- =====================================================================
        -- Least-Privilege Grants for corvus_app Role
        -- =====================================================================
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT USAGE ON SCHEMA public, app TO corvus_app;
                GRANT SELECT, INSERT, UPDATE, DELETE ON
                    nodes, secrets, secret_versions, secret_types, roles, role_bindings
                    TO corvus_app;
                GRANT INSERT, UPDATE, DELETE ON machine_accounts TO corvus_app;
                GRANT SELECT (id, name, description, token_prefix, expires_at, enabled, last_used_at, created_by, created_at)
                    ON machine_accounts TO corvus_app;
                GRANT SELECT ON audit_logs TO corvus_app;
                GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO corvus_app;
                GRANT EXECUTE ON FUNCTION
                    app.subject_matches_binding(JSONB),
                    app.role_allows(JSONB, TEXT, TEXT),
                    app.has_permission(LTREE, TEXT, TEXT),
                    app.has_any_permission(TEXT, TEXT),
                    app.has_descendant_permission(LTREE),
                    app.record_node_access(UUID),
                    app.lookup_machine_account_for_auth(TEXT),
                    app.touch_machine_account_last_used(UUID),
                    app.write_audit_log(TEXT, TEXT, JSONB, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB)
                    TO corvus_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS audit_logs CASCADE;
        DROP TABLE IF EXISTS machine_accounts CASCADE;
        DROP TABLE IF EXISTS role_bindings CASCADE;
        DROP TABLE IF EXISTS roles CASCADE;
        DROP TABLE IF EXISTS secret_versions CASCADE;
        DROP TABLE IF EXISTS secrets CASCADE;
        DROP TABLE IF EXISTS secret_types CASCADE;
        DROP TABLE IF EXISTS nodes CASCADE;
        DROP SCHEMA IF EXISTS app CASCADE;
        """
    )
