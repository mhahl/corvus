from __future__ import annotations

import uuid
from typing import Any

from flask import current_app
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from corvus.db.models import Node, Secret, SecretType
from corvus.secrets.expiry import evaluate_expiry
from corvus.secrets.service import CorvusError, NotFoundError, TreeNodeView, normalize_path
from corvus.settings import get_runtime_settings


def _sf():
    return current_app.extensions["corvus_session_factory"]


def _crypto():
    return current_app.extensions["corvus_crypto"]


def _warning_days() -> int:
    return get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).expiry_warning_days


def _serialize_tree(views: list[TreeNodeView]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for v in views:
        n = v.node
        item: dict[str, Any] = {
            "id": str(n.id),
            "parent_id": str(n.parent_id) if n.parent_id else None,
            "name": n.name,
            "node_type": n.node_type,
            "path": n.full_path,
            "is_traversal_only": v.is_traversal_only,
            "children": _serialize_tree(v.children),
        }
        if n.node_type == "secret" and n.secret:
            exp = evaluate_expiry(n.secret.expires_at, warning_days=_warning_days())
            item["current_version"] = n.secret.current_version
            item["labels"] = dict(n.secret.custom_metadata or {})
            item["expires_at"] = exp.isoformat
            item["expiry_status"] = exp.status
        out.append(item)
    return out


def _resolve_secret_type(session, raw_type: Any) -> SecretType:
    val = str(raw_type or "").strip()
    if not val:
        raise CorvusError("'secret_type' (name or UUID) is required", status_code=400)
    try:
        st_uuid = uuid.UUID(val)
        st = session.get(SecretType, st_uuid)
    except ValueError:
        st = session.scalar(select(SecretType).where(SecretType.name == val))
    if not st:
        raise NotFoundError(f"SecretType '{val}' not found")
    return st


def _load_active_secret_by_path(session, raw_path: str) -> Node:
    clean = normalize_path(raw_path)
    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.full_path == clean, Node.node_type == "secret", Node.deleted_at.is_(None))
    )
    if not node or not node.secret:
        raise NotFoundError(f"Secret '{clean}' not found or access denied")
    return node


def _load_active_dir_by_path(session, raw_path: str) -> Node:
    clean = normalize_path(raw_path)
    node = session.scalar(
        select(Node).where(
            Node.full_path == clean,
            Node.node_type == "directory",
            Node.deleted_at.is_(None),
        )
    )
    if not node:
        raise NotFoundError(f"Directory '{clean}' not found or access denied")
    return node
