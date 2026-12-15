"""Allow RBAC-governed MachineAccount soft-delete (move to Trash) for ESO PushSecret
deletionPolicy: Delete while keeping Trash viewing, restore, permanent purge, PATs,
and all admin/RBAC/SecretType/MachineAccount tables hard-blocked in PostgreSQL RLS.

Revision ID: 0010_ma_rw_soft_delete
Revises: 0009_corvus_agent_ma_escrow
Create Date: 2026-12-14 20:50:00
"""
from __future__ import annotations

from alembic import op

revision = "0010_ma_rw_soft_delete"
down_revision = "0009_corvus_agent_ma_escrow"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Delegate active node soft-delete to RBAC app.has_permission() so MachineAccounts
        -- explicitly bound to roles with secrets:delete / directories:delete (e.g. eso-readwrite,
        -- eso-writer, secret-editor) can move items to Trash for ESO PushSecret deletionPolicy: Delete.
        -- Trash viewing (nodes_select_deleted), restore (nodes_restore), permanent purge
        -- (nodes_purge / secrets_delete / secret_versions_delete), PATs, and all admin/RBAC tables
        -- remain strictly blocked for machine_account principals.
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

        -- Because PostgreSQL RLS also enforces SELECT policies on the resulting row of an
        -- UPDATE referencing target columns (WHERE id = ...), a machine_account cannot run a
        -- direct SQL UPDATE setting deleted_at IS NOT NULL while nodes_select_deleted remains
        -- strictly blocked for machine_account. This SECURITY DEFINER bridge enforces the exact
        -- same app.has_permission(..., 'delete') RBAC check inside PostgreSQL while keeping
        -- Trash completely invisible (nodes_select_deleted) and non-restorable/non-purgeable
        -- for machine_account principals.
        CREATE OR REPLACE FUNCTION app.soft_delete_node(
            p_node_id UUID,
            p_deleted_by TEXT,
            p_deleted_at TIMESTAMPTZ DEFAULT now()
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
            v_node_type VARCHAR(16);
            v_ancestor_ltree LTREE;
            v_deleted_at TIMESTAMPTZ;
            v_resource TEXT;
            v_ts TIMESTAMPTZ;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');
            IF v_subject_type IS NULL OR v_subject_id IS NULL THEN
                RAISE EXCEPTION 'Unauthenticated RLS context cannot soft-delete nodes'
                    USING ERRCODE = '42501';
            END IF;

            SELECT node_type, ancestor_ltree, deleted_at
            INTO v_node_type, v_ancestor_ltree, v_deleted_at
            FROM nodes
            WHERE id = p_node_id;

            IF NOT FOUND OR v_deleted_at IS NOT NULL THEN
                RETURN FALSE;
            END IF;

            v_resource := CASE WHEN v_node_type = 'directory' THEN 'directories' ELSE 'secrets' END;
            IF NOT app.has_permission(v_ancestor_ltree, v_resource, 'delete') THEN
                RAISE EXCEPTION 'Permission denied to soft-delete node %', p_node_id
                    USING ERRCODE = '42501';
            END IF;

            v_ts := COALESCE(p_deleted_at, now());
            UPDATE nodes
            SET deleted_at = v_ts,
                deleted_by = COALESCE(NULLIF(p_deleted_by, ''), v_subject_id),
                updated_at = v_ts
            WHERE id = p_node_id
              AND deleted_at IS NULL;

            RETURN FOUND;
        END;
        $$;

        REVOKE ALL ON FUNCTION app.soft_delete_node(UUID, TEXT, TIMESTAMPTZ) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION app.soft_delete_node(UUID, TEXT, TIMESTAMPTZ) TO corvus_app;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS app.soft_delete_node(UUID, TEXT, TIMESTAMPTZ);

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
        """
    )
