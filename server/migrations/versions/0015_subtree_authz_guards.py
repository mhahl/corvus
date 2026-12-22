"""Enforce descendant authorization on directory subtree moves and purges.

Revision ID: 0015_subtree_authz_guards
Revises: 0014_kek_observability_guard
Create Date: 2026-12-22 15:35:00
"""
from __future__ import annotations

from alembic import op

revision = "0015_subtree_authz_guards"
down_revision = "0014_kek_observability_guard"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Check whether the active RLS caller is authorized to move a node's entire
        -- descendant subtree (including RLS-hidden rows) to p_new_ltree.
        -- Uses SECURITY DEFINER to inspect hidden descendants without leaking their paths.
        CREATE OR REPLACE FUNCTION app.can_move_subtree(
            p_node_id UUID,
            p_new_ltree LTREE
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
            v_old_ltree LTREE;
            v_node_type TEXT;
            v_root_res TEXT;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');
            IF v_subject_type IS NULL OR v_subject_id IS NULL OR v_subject_type = 'machine_account' THEN
                RETURN FALSE;
            END IF;

            SELECT ancestor_ltree, node_type
              INTO v_old_ltree, v_node_type
            FROM nodes
            WHERE id = p_node_id
              AND deleted_at IS NULL;

            IF v_old_ltree IS NULL THEN
                RETURN FALSE;
            END IF;

            v_root_res := CASE WHEN v_node_type = 'directory' THEN 'directories' ELSE 'secrets' END;
            IF NOT app.has_permission(v_old_ltree, v_root_res, 'update') THEN
                RETURN FALSE;
            END IF;

            IF p_new_ltree = v_old_ltree THEN
                RETURN TRUE;
            END IF;

            IF p_new_ltree <@ v_old_ltree THEN
                RETURN FALSE;
            END IF;

            IF NOT app.has_permission(p_new_ltree, v_root_res, 'create') THEN
                RETURN FALSE;
            END IF;

            RETURN NOT EXISTS (
                SELECT 1
                FROM nodes d
                WHERE d.ancestor_ltree <@ v_old_ltree
                  AND d.id <> p_node_id
                  AND nlevel(d.ancestor_ltree) > nlevel(v_old_ltree)
                  AND (
                      NOT app.has_permission(
                          d.ancestor_ltree,
                          CASE WHEN d.node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                          'update'
                      )
                      OR NOT app.has_permission(
                          p_new_ltree || subpath(d.ancestor_ltree, nlevel(v_old_ltree)),
                          CASE WHEN d.node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                          'create'
                      )
                  )
            );
        END;
        $$;

        -- Check whether the active RLS caller is authorized to permanently purge a
        -- soft-deleted node and every descendant row (including RLS-hidden rows)
        -- that ON DELETE CASCADE would remove.
        CREATE OR REPLACE FUNCTION app.can_purge_subtree(p_node_id UUID)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_subject_type TEXT;
            v_subject_id TEXT;
            v_ltree LTREE;
            v_node_type TEXT;
            v_deleted_at TIMESTAMPTZ;
            v_root_res TEXT;
        BEGIN
            v_subject_type := NULLIF(current_setting('app.subject_type', true), '');
            v_subject_id := NULLIF(current_setting('app.subject_id', true), '');
            IF v_subject_type IS NULL OR v_subject_id IS NULL OR v_subject_type = 'machine_account' THEN
                RETURN FALSE;
            END IF;

            SELECT ancestor_ltree, node_type, deleted_at
              INTO v_ltree, v_node_type, v_deleted_at
            FROM nodes
            WHERE id = p_node_id;

            IF v_ltree IS NULL OR v_deleted_at IS NULL THEN
                RETURN FALSE;
            END IF;

            v_root_res := CASE WHEN v_node_type = 'directory' THEN 'directories' ELSE 'secrets' END;
            IF NOT app.has_permission(v_ltree, v_root_res, 'purge') THEN
                RETURN FALSE;
            END IF;

            RETURN NOT EXISTS (
                SELECT 1
                FROM nodes d
                WHERE d.ancestor_ltree <@ v_ltree
                  AND (
                      d.deleted_at IS NULL
                      OR NOT app.has_permission(
                          d.ancestor_ltree,
                          CASE WHEN d.node_type = 'directory' THEN 'directories' ELSE 'secrets' END,
                          'purge'
                      )
                  )
            );
        END;
        $$;

        -- Defense-in-depth trigger preventing raw SQL subtree moves under corvus_app
        -- from bypassing descendant authorization via app.sync_descendants_on_node_change().
        -- Intentionally runs as SECURITY INVOKER so current_user reflects the caller role.
        CREATE OR REPLACE FUNCTION app.guard_subtree_move()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            IF pg_trigger_depth() > 1 OR current_user = 'corvus_migrator' THEN
                RETURN NEW;
            END IF;

            IF NEW.ancestor_ltree <> OLD.ancestor_ltree THEN
                IF NOT app.can_move_subtree(NEW.id, NEW.ancestor_ltree) THEN
                    RAISE EXCEPTION 'Not permitted to move one or more items within this directory'
                        USING ERRCODE = '42501';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER trg_nodes_guard_subtree_move
            BEFORE UPDATE OF ancestor_ltree ON nodes
            FOR EACH ROW EXECUTE FUNCTION app.guard_subtree_move();

        -- Defense-in-depth trigger preventing raw SQL deletes under corvus_app
        -- from cascading permanent deletion to unauthorized/hidden descendants.
        -- Intentionally runs as SECURITY INVOKER so current_user reflects the caller role.
        CREATE OR REPLACE FUNCTION app.guard_subtree_purge()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            IF pg_trigger_depth() > 1 OR current_user = 'corvus_migrator' THEN
                RETURN OLD;
            END IF;

            IF NOT app.can_purge_subtree(OLD.id) THEN
                RAISE EXCEPTION 'Not permitted to permanently purge one or more items within this directory'
                    USING ERRCODE = '42501';
            END IF;
            RETURN OLD;
        END;
        $$;

        CREATE TRIGGER trg_nodes_guard_subtree_purge
            BEFORE DELETE ON nodes
            FOR EACH ROW EXECUTE FUNCTION app.guard_subtree_purge();

        REVOKE ALL ON FUNCTION app.can_move_subtree(UUID, LTREE) FROM PUBLIC;
        REVOKE ALL ON FUNCTION app.can_purge_subtree(UUID) FROM PUBLIC;
        REVOKE ALL ON FUNCTION app.guard_subtree_move() FROM PUBLIC;
        REVOKE ALL ON FUNCTION app.guard_subtree_purge() FROM PUBLIC;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
                GRANT EXECUTE ON FUNCTION app.can_move_subtree(UUID, LTREE) TO corvus_app;
                GRANT EXECUTE ON FUNCTION app.can_purge_subtree(UUID) TO corvus_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_migrator') THEN
                GRANT EXECUTE ON FUNCTION app.can_move_subtree(UUID, LTREE) TO corvus_migrator;
                GRANT EXECUTE ON FUNCTION app.can_purge_subtree(UUID) TO corvus_migrator;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TRIGGER IF EXISTS trg_nodes_guard_subtree_purge ON nodes;
        DROP TRIGGER IF EXISTS trg_nodes_guard_subtree_move ON nodes;
        DROP FUNCTION IF EXISTS app.guard_subtree_purge();
        DROP FUNCTION IF EXISTS app.guard_subtree_move();
        DROP FUNCTION IF EXISTS app.can_purge_subtree(UUID);
        DROP FUNCTION IF EXISTS app.can_move_subtree(UUID, LTREE);
        """
    )
