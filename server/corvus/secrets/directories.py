from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from corvus.db.models import Node, node_uuid_to_ltree_label
from corvus.secrets.errors import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
    normalize_path,
    validate_node_name,
)


def create_directory(
    session: Session,
    *,
    name: str,
    parent_id: uuid.UUID | None,
    created_by: str,
) -> Node:
    clean_name = validate_node_name(name)
    node_id = uuid.uuid4()
    label = node_uuid_to_ltree_label(node_id)

    if parent_id is not None:
        parent = session.get(Node, parent_id)
        if not parent or parent.deleted_at is not None or parent.node_type != "directory":
            raise NotFoundError("Parent directory not found")
        full_path = f"{parent.full_path.rstrip('/')}/{clean_name}"
        ancestor_ltree = f"{parent.ancestor_ltree}.{label}"
    else:
        full_path = f"/{clean_name}"
        ancestor_ltree = label

    if not has_permission(session, ancestor_ltree, "directories", "create"):
        raise PermissionDeniedError(f"Not permitted to create directory at {full_path}")

    existing = session.scalar(
        select(Node).where(Node.full_path == full_path, Node.deleted_at.is_(None))
    )
    if existing:
        raise CorvusError(f"A node already exists at '{full_path}'", status_code=409)

    node = Node(
        id=node_id,
        parent_id=parent_id,
        name=clean_name,
        node_type="directory",
        full_path=full_path,
        ancestor_ltree=ancestor_ltree,
        created_by=created_by,
    )
    session.add(node)
    session.flush()
    return node


def ensure_directory_hierarchy(
    session: Session,
    full_path: str,
    *,
    created_by: str,
    enforce_rbac: bool = True,
) -> tuple[Node, bool]:
    """Ensure every directory segment in `full_path` exists (mkdir -p).

    When `enforce_rbac` is False (seeder only), inserts nodes directly without RBAC checks.
    """
    clean = normalize_path(full_path)
    if clean == "/":
        raise CorvusError("Directory path cannot be '/'", status_code=400)
    segments = [seg for seg in clean.split("/") if seg]
    parent: Node | None = None
    created_any = False
    running = ""
    for seg in segments:
        running = f"{running}/{seg}"
        existing = session.scalar(
            select(Node).where(Node.full_path == running, Node.deleted_at.is_(None))
        )
        if existing:
            if existing.node_type != "directory":
                raise CorvusError(f"Path '{running}' exists as a secret, not a directory", status_code=409)
            parent = existing
        else:
            if enforce_rbac:
                parent = create_directory(
                    session,
                    name=seg,
                    parent_id=parent.id if parent else None,
                    created_by=created_by,
                )
            else:
                clean_seg = validate_node_name(seg)
                nid = uuid.uuid4()
                label = node_uuid_to_ltree_label(nid)
                ltree_val = f"{parent.ancestor_ltree}.{label}" if parent else label
                node = Node(
                    id=nid,
                    parent_id=parent.id if parent else None,
                    name=clean_seg,
                    node_type="directory",
                    full_path=running,
                    ancestor_ltree=ltree_val,
                    created_by=created_by,
                )
                session.add(node)
                session.flush()
                parent = node
            created_any = True
    assert parent is not None
    return parent, created_any


def rename_or_move_node(
    session: Session,
    *,
    node_id: uuid.UUID,
    new_name: str | None = None,
    new_parent_id: uuid.UUID | None = None,
    move_to_root: bool = False,
) -> Node:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is not None:
        raise NotFoundError("Node not found")

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "update"):
        raise PermissionDeniedError(f"Not permitted to update {node.full_path}")

    target_name = validate_node_name(new_name) if new_name is not None else node.name
    label = node_uuid_to_ltree_label(node.id)

    if move_to_root:
        target_parent = None
        new_full_path = f"/{target_name}"
        new_ltree = label
    elif new_parent_id is not None and new_parent_id != node.parent_id:
        target_parent = session.get(Node, new_parent_id)
        if not target_parent or target_parent.deleted_at is not None or target_parent.node_type != "directory":
            raise NotFoundError("Destination parent directory not found")
        if node.node_type == "directory":
            is_cycle = session.execute(
                text("SELECT CAST(:dest AS ltree) <@ CAST(:src AS ltree)"),
                {"dest": target_parent.ancestor_ltree, "src": node.ancestor_ltree},
            ).scalar_one()
            if is_cycle:
                raise CorvusError("Cannot move a directory into itself or one of its descendants")
        new_full_path = f"{target_parent.full_path.rstrip('/')}/{target_name}"
        new_ltree = f"{target_parent.ancestor_ltree}.{label}"
    else:
        target_parent = session.get(Node, node.parent_id) if node.parent_id else None
        parent_prefix = target_parent.full_path.rstrip("/") if target_parent else ""
        new_full_path = f"{parent_prefix}/{target_name}"
        new_ltree = node.ancestor_ltree

    if new_ltree != node.ancestor_ltree:
        if not has_permission(session, new_ltree, resource, "create"):
            raise PermissionDeniedError(f"Not permitted to move {resource} into destination path")
        if node.node_type == "directory":
            can_move_all = session.execute(
                text("SELECT app.can_move_subtree(:node_id, CAST(:new_ltree AS ltree))"),
                {"node_id": node.id, "new_ltree": new_ltree},
            ).scalar_one()
            if not can_move_all:
                raise PermissionDeniedError("Not permitted to move one or more items within this directory")

    if new_full_path != node.full_path:
        conflict = session.scalar(
            select(Node).where(
                Node.full_path == new_full_path,
                Node.deleted_at.is_(None),
                Node.id != node.id,
            )
        )
        if conflict:
            raise CorvusError(f"Destination path '{new_full_path}' already exists", status_code=409)

    node.name = target_name
    node.parent_id = target_parent.id if target_parent else None
    node.full_path = new_full_path
    node.ancestor_ltree = new_ltree
    node.updated_at = datetime.now(timezone.utc)
    session.flush()
    return node
