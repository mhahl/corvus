"""Allow RBAC-governed MachineAccount vault creation/rotation for corvus-agent
while keeping hard RLS blocks on deletes, trash, and admin/RBAC/PAT tables.

Revision ID: 0009_corvus_agent_ma_escrow
Revises: 0008_ma_ro_and_self_only_pats
Create Date: 2026-12-14 10:30:00
"""
from __future__ import annotations

from alembic import op

revision = "0009_corvus_agent_ma_escrow"
down_revision = "0008_ma_ro_and_self_only_pats"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Allow MachineAccounts with descendant permissions (e.g. bound to /hosts/<host>)
        -- to traverse ancestor directories when resolving paths.
        DROP POLICY IF EXISTS nodes_select_active ON nodes;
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
                        AND app.has_descendant_permission(ancestor_ltree)
                    )
                )
            );

        -- Delegate vault INSERT and active UPDATE to RBAC app.has_permission()
        -- so MachineAccounts bound to 'corvus-agent' (or similar roles) can escrow
        -- new secrets/versions without gaining read_secret_value, delete, or RBAC rights.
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
        """
    )


def downgrade() -> None:
    op.execute(
        """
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
        """
    )
