from __future__ import annotations

import uuid
from typing import Any

from flask import jsonify, request
from sqlalchemy import select, text
from sqlalchemy.orm import joinedload

from corvus.api.v1 import (
    api_audit,
    api_auth_method,
    api_ctx,
    api_token_prefix,
    api_v1_bp,
    ensure_directory_hierarchy,
    json_body,
    parse_bool_param,
    parse_uuid_param,
    resolve_parent_dir,
    serialize_directory,
    serialize_role_binding,
    serialize_secret,
)
from corvus.api.v1.vault_helpers import (
    _load_active_dir_by_path,
    _serialize_tree,
    _sf,
    _warning_days,
)
from corvus.db.models import Node, PersonalAccessToken, RoleBinding, Secret
from corvus.db.rls import rls_session
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    build_accessible_tree,
    create_directory,
    escape_sql_like,
    normalize_path,
    record_node_access,
    rename_or_move_node,
    search_vault,
    soft_delete_node,
)


@api_v1_bp.route("/whoami", methods=["GET"])
def whoami():
    ctx = api_ctx()
    with rls_session(_sf(), ctx) as session:
        rows = session.execute(
            text(
                """
                SELECT binding_id, binding_name, role_name, role_scope,
                       scope_node_id, scope_path, matched_via, rules
                FROM app.get_my_effective_bindings()
                """
            )
        ).mappings().all()
        bindings = [
            {
                "binding_id": str(r["binding_id"]),
                "binding_name": r["binding_name"],
                "role_name": r["role_name"],
                "role_scope": r["role_scope"],
                "scope_node_id": str(r["scope_node_id"]) if r["scope_node_id"] else None,
                "scope_path": r["scope_path"],
                "matched_via": list(r["matched_via"] or []),
                "rules": list(r["rules"] or []),
            }
            for r in rows
        ]
        auth_method = api_auth_method()
        tok_prefix = api_token_prefix()
        pat_id: str | None = None
        pat_name: str | None = None
        pat_expires_at: str | None = None
        if auth_method == "pat" and tok_prefix:
            pat = session.scalar(
                select(PersonalAccessToken).where(
                    PersonalAccessToken.token_prefix == tok_prefix,
                    PersonalAccessToken.revoked_at.is_(None),
                )
            )
            if pat:
                pat_id = str(pat.id)
                pat_name = pat.name
                pat_expires_at = pat.expires_at.isoformat() if pat.expires_at else None

        return jsonify(
            {
                "subject_type": ctx.subject_type,
                "subject_id": ctx.subject_id,
                "display_name": ctx.display_name or ctx.subject_id,
                "groups": list(ctx.groups),
                "auth_method": auth_method,
                "token_prefix": tok_prefix,
                "pat_id": pat_id,
                "pat_name": pat_name,
                "pat_expires_at": pat_expires_at,
                "effective_bindings": bindings,
            }
        )


@api_v1_bp.route("/tree", methods=["GET"])
def get_tree():
    with rls_session(_sf(), api_ctx()) as session:
        tree = build_accessible_tree(session)
        return jsonify({"items": _serialize_tree(tree)})


@api_v1_bp.route("/search", methods=["GET"])
def search():
    q = (request.args.get("q") or "").strip()
    limit_raw = request.args.get("limit", "20")
    try:
        limit = max(1, min(100, int(limit_raw)))
    except ValueError:
        raise CorvusError("Invalid 'limit' parameter", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        res = search_vault(session, query=q, caller_groups=list(api_ctx().groups), limit=limit)
        return jsonify(res)


@api_v1_bp.route("/directories", methods=["GET"])
def list_directories():
    parent_id_raw = (request.args.get("parent_id") or "").strip()
    prefix_raw = (request.args.get("prefix") or "").strip()
    with rls_session(_sf(), api_ctx()) as session:
        stmt = select(Node).where(Node.node_type == "directory", Node.deleted_at.is_(None))
        if parent_id_raw:
            stmt = stmt.where(Node.parent_id == parse_uuid_param(parent_id_raw, "parent_id"))
        if prefix_raw:
            clean_pref = normalize_path(prefix_raw).rstrip("/")
            like_pat = f"{escape_sql_like(clean_pref)}/%" if clean_pref else "/%"
            stmt = stmt.where((Node.full_path == clean_pref) | Node.full_path.like(like_pat, escape="\\"))
        dirs = list(session.scalars(stmt.order_by(Node.full_path.asc())))
        return jsonify({"count": len(dirs), "directories": [serialize_directory(d) for d in dirs]})


@api_v1_bp.route("/directories", methods=["POST"])
def create_directory_api():
    body = json_body(required=True)
    create_parents = parse_bool_param(body.get("create_parents"), default=False)
    full_path_raw = (body.get("path") or "").strip()
    name_raw = (body.get("name") or "").strip()

    with rls_session(_sf(), api_ctx()) as session:
        if full_path_raw:
            clean = normalize_path(full_path_raw)
            if clean == "/":
                raise CorvusError("Directory path cannot be '/'", status_code=400)
            if create_parents:
                node, created = ensure_directory_hierarchy(session, clean, created_by=api_ctx().subject_id)
                api_audit(
                    "create",
                    "directories",
                    resource_id=str(node.id),
                    resource_path=node.full_path,
                    details={"create_parents": True, "created": created},
                )
                return jsonify({"created": created, "directory": serialize_directory(node)}), (201 if created else 200)
            parent_path, leaf_name = clean.rsplit("/", 1)
            parent_id = resolve_parent_dir(
                session,
                parent_path_raw=parent_path or "/",
                create_parents=False,
                created_by=api_ctx().subject_id,
            )
            node = create_directory(session, name=leaf_name, parent_id=parent_id, created_by=api_ctx().subject_id)
        else:
            if not name_raw:
                raise CorvusError("Provide 'path' or 'name'", status_code=400)
            parent_id = resolve_parent_dir(
                session,
                parent_id_raw=body.get("parent_id"),
                parent_path_raw=body.get("parent_path"),
                create_parents=create_parents,
                created_by=api_ctx().subject_id,
            )
            node = create_directory(session, name=name_raw, parent_id=parent_id, created_by=api_ctx().subject_id)

        api_audit("create", "directories", resource_id=str(node.id), resource_path=node.full_path)
        return jsonify({"created": True, "directory": serialize_directory(node)}), 201


def _serialize_directory_detail(session, node: Node) -> dict[str, Any]:
    record_node_access(session, node.id)
    children = list(
        session.scalars(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.parent_id == node.id, Node.deleted_at.is_(None))
            .order_by(Node.node_type.asc(), Node.name.asc())
        )
    )
    bindings = list(
        session.scalars(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .where(RoleBinding.scope_node_id == node.id)
            .order_by(RoleBinding.name.asc())
        )
    )
    child_items: list[dict[str, Any]] = []
    for c in children:
        if c.node_type == "secret" and c.secret:
            child_items.append(
                serialize_secret(c, c.secret, warning_days=_warning_days(), include_fields=False)
            )
        else:
            child_items.append(serialize_directory(c))

    out = serialize_directory(node)
    out["children"] = child_items
    out["role_bindings"] = [serialize_role_binding(b) for b in bindings]
    return out


@api_v1_bp.route("/directories/by-path", methods=["GET"])
def get_directory_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_dir_by_path(session, raw_path)
        api_audit("read", "directories", resource_id=str(node.id), resource_path=node.full_path)
        return jsonify(_serialize_directory_detail(session, node))


@api_v1_bp.route("/directories/<uuid:node_id>", methods=["GET"])
def get_directory_by_id(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node).where(Node.id == node_id, Node.node_type == "directory", Node.deleted_at.is_(None))
        )
        if not node:
            raise NotFoundError("Directory not found or access denied")
        api_audit("read", "directories", resource_id=str(node.id), resource_path=node.full_path)
        return jsonify(_serialize_directory_detail(session, node))


def _patch_directory(session, node: Node, body: dict[str, Any]) -> dict[str, Any]:
    new_name = body.get("name")
    move_to_root = parse_bool_param(body.get("move_to_root"), default=False)
    new_parent_id = None
    if not move_to_root and ("parent_id" in body or "parent_path" in body):
        if body.get("parent_id") is None and body.get("parent_path") in (None, "/"):
            move_to_root = True
        else:
            new_parent_id = resolve_parent_dir(
                session,
                parent_id_raw=body.get("parent_id"),
                parent_path_raw=body.get("parent_path"),
                create_parents=parse_bool_param(body.get("create_parents"), default=False),
                created_by=api_ctx().subject_id,
            )
            if new_parent_id is None:
                move_to_root = True

    old_path = node.full_path
    updated = rename_or_move_node(
        session,
        node_id=node.id,
        new_name=str(new_name) if new_name is not None else None,
        new_parent_id=new_parent_id,
        move_to_root=move_to_root,
    )
    api_audit(
        "update",
        "directories",
        resource_id=str(updated.id),
        resource_path=updated.full_path,
        details={"old_path": old_path, "new_path": updated.full_path},
    )
    return serialize_directory(updated)


@api_v1_bp.route("/directories/by-path", methods=["PATCH"])
def patch_directory_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_dir_by_path(session, raw_path)
        return jsonify({"directory": _patch_directory(session, node, body)})


@api_v1_bp.route("/directories/<uuid:node_id>", methods=["PATCH"])
def patch_directory_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node).where(Node.id == node_id, Node.node_type == "directory", Node.deleted_at.is_(None))
        )
        if not node:
            raise NotFoundError("Directory not found or access denied")
        return jsonify({"directory": _patch_directory(session, node, body)})


def _delete_directory(session, node: Node, recursive: bool) -> dict[str, Any]:
    deleted = soft_delete_node(session, node_id=node.id, deleted_by=api_ctx().subject_id, recursive=recursive)
    api_audit(
        "delete",
        "directories",
        resource_id=str(node.id),
        resource_path=node.full_path,
        details={"recursive": recursive, "deleted_count": len(deleted)},
    )
    return {"deleted": True, "path": node.full_path, "deleted_count": len(deleted)}


@api_v1_bp.route("/directories/by-path", methods=["DELETE"])
def delete_directory_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    recursive = parse_bool_param(request.args.get("recursive"), default=False)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_dir_by_path(session, raw_path)
        return jsonify(_delete_directory(session, node, recursive))


@api_v1_bp.route("/directories/<uuid:node_id>", methods=["DELETE"])
def delete_directory_by_id(node_id: uuid.UUID):
    recursive = parse_bool_param(request.args.get("recursive"), default=False)
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node).where(Node.id == node_id, Node.node_type == "directory", Node.deleted_at.is_(None))
        )
        if not node:
            raise NotFoundError("Directory not found or access denied")
        return jsonify(_delete_directory(session, node, recursive))
