"""Add OIDC directory sync tables (oidc_users, oidc_groups, oidc_group_memberships) with PostgreSQL RLS.

Revision ID: 0002_oidc_directory_sync
Revises: 0001_initial_schema_and_rls
Create Date: 2026-12-10 13:05:00
"""
from __future__ import annotations

from alembic import op

revision = "0002_oidc_directory_sync"
down_revision = "0001_initial_schema_and_rls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE oidc_users (
            subject_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL DEFAULT '',
            email TEXT NOT NULL DEFAULT '',
            first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE oidc_groups (
            name TEXT PRIMARY KEY,
            first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE oidc_group_memberships (
            group_name TEXT NOT NULL REFERENCES oidc_groups(name) ON DELETE CASCADE,
            user_subject_id TEXT NOT NULL REFERENCES oidc_users(subject_id) ON DELETE CASCADE,
            synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (group_name, user_subject_id)
        );
        CREATE INDEX ix_oidc_memberships_user ON oidc_group_memberships(user_subject_id);

        -- Helper functions for OIDC directory RLS
        CREATE OR REPLACE FUNCTION app.caller_in_group(p_group TEXT)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_groups JSONB;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            IF v_subject_type <> 'user' THEN
                RETURN FALSE;
            END IF;
            BEGIN
                v_groups := COALESCE(NULLIF(current_setting('app.groups', true), ''), '[]')::jsonb;
            EXCEPTION WHEN others THEN
                v_groups := '[]'::jsonb;
            END;
            RETURN v_groups ? p_group;
        END;
        $$;

        CREATE OR REPLACE FUNCTION app.caller_shares_group_with(p_other_subject TEXT)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_groups JSONB;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            IF v_subject_type <> 'user' THEN
                RETURN FALSE;
            END IF;
            BEGIN
                v_groups := COALESCE(NULLIF(current_setting('app.groups', true), ''), '[]')::jsonb;
            EXCEPTION WHEN others THEN
                v_groups := '[]'::jsonb;
            END;
            RETURN EXISTS (
                SELECT 1
                FROM oidc_group_memberships m
                WHERE m.user_subject_id = p_other_subject
                  AND v_groups ? m.group_name
            );
        END;
        $$;

        -- Narrow SECURITY DEFINER bridge invoked on verified OIDC login/session refresh
        CREATE OR REPLACE FUNCTION app.sync_oidc_identity(
            p_subject_id TEXT,
            p_display_name TEXT,
            p_email TEXT,
            p_groups JSONB
        )
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_group TEXT;
        BEGIN
            IF p_subject_id IS NULL OR btrim(p_subject_id) = '' THEN
                RETURN;
            END IF;

            INSERT INTO oidc_users (subject_id, display_name, email, first_seen_at, last_seen_at)
            VALUES (p_subject_id, COALESCE(p_display_name, ''), COALESCE(p_email, ''), NOW(), NOW())
            ON CONFLICT (subject_id) DO UPDATE
            SET
                display_name = COALESCE(NULLIF(EXCLUDED.display_name, ''), oidc_users.display_name),
                email = COALESCE(NULLIF(EXCLUDED.email, ''), oidc_users.email),
                last_seen_at = NOW();

            FOR v_group IN
                SELECT DISTINCT btrim(val)
                FROM jsonb_array_elements_text(COALESCE(p_groups, '[]'::jsonb)) AS val
                WHERE btrim(val) <> ''
            LOOP
                INSERT INTO oidc_groups (name, first_seen_at, last_seen_at)
                VALUES (v_group, NOW(), NOW())
                ON CONFLICT (name) DO UPDATE SET last_seen_at = NOW();

                INSERT INTO oidc_group_memberships (group_name, user_subject_id, synced_at)
                VALUES (v_group, p_subject_id, NOW())
                ON CONFLICT (group_name, user_subject_id) DO UPDATE SET synced_at = NOW();
            END LOOP;

            -- Prune memberships that were removed from this user's OIDC groups claim
            DELETE FROM oidc_group_memberships m
            WHERE m.user_subject_id = p_subject_id
              AND NOT EXISTS (
                  SELECT 1
                  FROM jsonb_array_elements_text(COALESCE(p_groups, '[]'::jsonb)) AS val
                  WHERE btrim(val) = m.group_name
              );
        END;
        $$;

        -- Enable & Force Row-Level Security
        ALTER TABLE oidc_users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE oidc_users FORCE ROW LEVEL SECURITY;

        ALTER TABLE oidc_groups ENABLE ROW LEVEL SECURITY;
        ALTER TABLE oidc_groups FORCE ROW LEVEL SECURITY;

        ALTER TABLE oidc_group_memberships ENABLE ROW LEVEL SECURITY;
        ALTER TABLE oidc_group_memberships FORCE ROW LEVEL SECURITY;

        -- Admins/RBAC managers see all synced groups & rosters; regular users see own groups & fellow members
        CREATE POLICY oidc_groups_select ON oidc_groups FOR SELECT
            USING (
                app.caller_in_group(name)
                OR app.has_permission(NULL, 'roleBindings', 'list')
                OR app.has_permission(NULL, 'roles', 'list')
            );

        CREATE POLICY oidc_group_memberships_select ON oidc_group_memberships FOR SELECT
            USING (
                app.caller_in_group(group_name)
                OR app.has_permission(NULL, 'roleBindings', 'list')
                OR app.has_permission(NULL, 'roles', 'list')
            );

        CREATE POLICY oidc_users_select ON oidc_users FOR SELECT
            USING (
                subject_id = NULLIF(current_setting('app.subject_id', true), '')
                OR app.caller_shares_group_with(subject_id)
                OR app.has_permission(NULL, 'roleBindings', 'list')
                OR app.has_permission(NULL, 'roles', 'list')
            );

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT SELECT ON oidc_users, oidc_groups, oidc_group_memberships TO corvus_app;
                GRANT EXECUTE ON FUNCTION
                    app.caller_in_group(TEXT),
                    app.caller_shares_group_with(TEXT),
                    app.sync_oidc_identity(TEXT, TEXT, TEXT, JSONB)
                    TO corvus_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS oidc_group_memberships CASCADE;
        DROP TABLE IF EXISTS oidc_groups CASCADE;
        DROP TABLE IF EXISTS oidc_users CASCADE;
        DROP FUNCTION IF EXISTS app.sync_oidc_identity(TEXT, TEXT, TEXT, JSONB);
        DROP FUNCTION IF EXISTS app.caller_shares_group_with(TEXT);
        DROP FUNCTION IF EXISTS app.caller_in_group(TEXT);
        """
    )
