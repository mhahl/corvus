from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from corvus.db.models import Node
from corvus.metrics.registry import record_secret_operation
from corvus.secrets.errors import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
)


def soft_delete_node(
    session: Session,
    *,
    node_id: uuid.UUID,
    deleted_by: str,
    recursive: bool = False,
) -> list[Node]:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is not None:
        raise NotFoundError("Node not found")

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "delete"):
        if node.node_type == "secret":
            record_secret_operation(action="soft_delete", result="denied")
        raise PermissionDeniedError(f"Not permitted to delete {node.full_path}")

    descendants = list(
        session.scalars(
            select(Node).where(
                text("nodes.ancestor_ltree <@ CAST(:ltree AS ltree)"),
                Node.id != node.id,
                Node.deleted_at.is_(None),
            ).params(ltree=node.ancestor_ltree)
        )
    )
    if descendants and not recursive:
        raise CorvusError(
            f"Directory '{node.full_path}' is not empty ({len(descendants)} child item(s)). Confirm recursive deletion to proceed.",
            status_code=409,
        )

    now = datetime.now(timezone.utc)
    affected = [node, *descendants]
    for item in affected:
        item_res = "directories" if item.node_type == "directory" else "secrets"
        if not has_permission(session, item.ancestor_ltree, item_res, "delete"):
            raise PermissionDeniedError(f"Not permitted to delete child {item.full_path}")

    for item in affected:
        session.execute(
            text("SELECT app.soft_delete_node(:node_id, :deleted_by, :deleted_at)"),
            {"node_id": item.id, "deleted_by": deleted_by, "deleted_at": now},
        )
        session.expunge(item)
        item.deleted_at = now
        item.deleted_by = deleted_by
        item.updated_at = now
        if item.node_type == "secret":
            record_secret_operation(action="soft_delete", result="ok")

    return affected


def restore_node(session: Session, *, node_id: uuid.UUID) -> list[Node]:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is None:
        raise NotFoundError("Deleted node not found")

    if node.parent_id is not None:
        parent = session.get(Node, node.parent_id)
        if not parent or parent.deleted_at is not None:
            raise CorvusError(
                "Restore the parent directory first before restoring this item.",
                status_code=409,
            )

    conflict = session.scalar(
        select(Node).where(Node.full_path == node.full_path, Node.deleted_at.is_(None))
    )
    if conflict:
        raise CorvusError(
            f"An active node already exists at '{node.full_path}'. Rename or delete it before restoring.",
            status_code=409,
        )

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "restore"):
        if node.node_type == "secret":
            record_secret_operation(action="restore_trash", result="denied")
        raise PermissionDeniedError(f"Not permitted to restore {node.full_path}")

    descendants = list(
        session.scalars(
            select(Node).where(
                text("nodes.ancestor_ltree <@ CAST(:ltree AS ltree)"),
                Node.id != node.id,
                Node.deleted_at.is_not(None),
            ).params(ltree=node.ancestor_ltree)
        )
    )
    affected = [node, *descendants]
    now = datetime.now(timezone.utc)
    for item in affected:
        item_res = "directories" if item.node_type == "directory" else "secrets"
        if not has_permission(session, item.ancestor_ltree, item_res, "restore"):
            raise PermissionDeniedError(f"Not permitted to restore child {item.full_path}")
        item.deleted_at = None
        item.deleted_by = None
        item.updated_at = now
        if item.node_type == "secret":
            record_secret_operation(action="restore_trash", result="ok")

    session.flush()
    return affected


def purge_node(session: Session, *, node_id: uuid.UUID) -> Node:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is None:
        raise NotFoundError("Soft-deleted node not found")

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "purge"):
        if node.node_type == "secret":
            record_secret_operation(action="purge", result="denied")
        raise PermissionDeniedError(f"Not permitted to permanently purge {node.full_path}")

    can_purge_all = session.execute(
        text("SELECT app.can_purge_subtree(:node_id)"),
        {"node_id": node.id},
    ).scalar_one()
    if not can_purge_all:
        if node.node_type == "secret":
            record_secret_operation(action="purge", result="denied")
        raise PermissionDeniedError("Not permitted to permanently purge one or more items within this directory")

    node_type = node.node_type
    session.delete(node)
    session.flush()
    if node_type == "secret":
        record_secret_operation(action="purge", result="ok")
    return node


def purge_all_trash(session: Session) -> list[str]:
    """Permanently purge all RLS-visible soft-deleted items whose full subtree is permitted."""
    deleted_nodes = list(
        session.scalars(
            select(Node)
            .where(Node.deleted_at.is_not(None))
            .order_by(func.length(Node.full_path).desc())
        )
    )
    purged_paths: list[str] = []
    for node in deleted_nodes:
        resource = "directories" if node.node_type == "directory" else "secrets"
        if not has_permission(session, node.ancestor_ltree, resource, "purge"):
            continue
        live = session.get(Node, node.id)
        if live is None:
            continue
        can_purge_all = session.execute(
            text("SELECT app.can_purge_subtree(:node_id)"),
            {"node_id": live.id},
        ).scalar_one()
        if not can_purge_all:
            continue
        purged_paths.append(live.full_path)
        live_type = live.node_type
        session.delete(live)
        session.flush()
        if live_type == "secret":
            record_secret_operation(action="purge", result="ok")
    return purged_paths
