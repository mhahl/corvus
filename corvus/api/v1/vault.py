"""External REST API v1 routes: whoami, tree, search, directories, secrets, versions, expiring, trash."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from flask import current_app, jsonify, request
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
    serialize_version,
)
from corvus.crd.engine import (
    apply_secret_yaml,
    export_secret_redacted_yaml,
    export_secret_unredacted_yaml,
)
from corvus.db.models import Node, RoleBinding, Secret, SecretType, SecretVersion
from corvus.db.rls import rls_session
from corvus.secrets.expiry import evaluate_expiry, parse_expiry_input
from corvus.secrets.metadata import (
    diff_custom_metadata,
    has_metadata_diff,
    parse_selector_expression,
)
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    TreeNodeView,
    build_accessible_tree,
    create_directory,
    create_secret,
    decrypt_secret_version,
    diff_secret_versions,
    has_permission,
    list_expiring_secrets,
    normalize_path,
    purge_all_trash,
    purge_node,
    record_node_access,
    rename_or_move_node,
    restore_node,
    restore_secret_version,
    search_vault,
    soft_delete_node,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
)


def _sf():
    return current_app.extensions["corvus_session_factory"]


def _crypto():
    return current_app.extensions["corvus_crypto"]


def _warning_days() -> int:
    return current_app.extensions["corvus_config"].expiry_warning_days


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


# =============================================================================
# Identity, Tree & Search
# =============================================================================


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
        return jsonify(
            {
                "subject_type": ctx.subject_type,
                "subject_id": ctx.subject_id,
                "display_name": ctx.display_name or ctx.subject_id,
                "groups": list(ctx.groups),
                "auth_method": api_auth_method(),
                "token_prefix": api_token_prefix(),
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


# =============================================================================
# Directories (UUID + by-path + mkdir -p)
# =============================================================================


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
            like_pat = f"{clean_pref}/%" if clean_pref else "/%"
            stmt = stmt.where((Node.full_path == clean_pref) | Node.full_path.like(like_pat))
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
                api_audit("create", "directories", resource_id=str(node.id), resource_path=node.full_path, details={"create_parents": True, "created": created})
                return jsonify({"created": created, "directory": serialize_directory(node)}), (201 if created else 200)
            parent_path, leaf_name = clean.rsplit("/", 1)
            parent_id = resolve_parent_dir(session, parent_path_raw=parent_path or "/", create_parents=False, created_by=api_ctx().subject_id)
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


# =============================================================================
# Secrets (UUID + by-path + Upsert + Metadata + Expiry + YAML)
# =============================================================================


@api_v1_bp.route("/secrets", methods=["GET"])
def list_secrets_api():
    parent_id_raw = (request.args.get("parent_id") or "").strip()
    prefix_raw = (request.args.get("prefix") or "").strip()
    selector_raw = (request.args.get("selector") or "").strip()
    secret_type_raw = (request.args.get("secret_type") or "").strip()
    try:
        limit = max(1, min(500, int(request.args.get("limit", "100"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        raise CorvusError("Invalid 'limit' or 'offset' parameter", status_code=400)

    selector_clauses = parse_selector_expression(selector_raw) if selector_raw else []

    with rls_session(_sf(), api_ctx()) as session:
        stmt = (
            select(Node)
            .join(Secret, Secret.node_id == Node.id)
            .join(SecretType, SecretType.id == Secret.secret_type_id)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if parent_id_raw:
            stmt = stmt.where(Node.parent_id == parse_uuid_param(parent_id_raw, "parent_id"))
        if prefix_raw:
            clean_pref = normalize_path(prefix_raw).rstrip("/")
            like_pat = f"{clean_pref}/%" if clean_pref else "/%"
            stmt = stmt.where(Node.full_path.like(like_pat))
        if secret_type_raw:
            stmt = stmt.where(SecretType.name == secret_type_raw)
        for sel_k, sel_v in selector_clauses:
            if sel_v is None:
                stmt = stmt.where(Secret.custom_metadata.has_key(sel_k))
            else:
                stmt = stmt.where(Secret.custom_metadata.contains({sel_k: sel_v}))

        nodes = list(session.scalars(stmt.order_by(Node.full_path.asc()).offset(offset).limit(limit)))
        items = [
            serialize_secret(n, n.secret, warning_days=_warning_days(), include_fields=False)
            for n in nodes
            if n.secret
        ]
        return jsonify({"count": len(items), "offset": offset, "limit": limit, "secrets": items})


@api_v1_bp.route("/secrets", methods=["POST"])
def create_secret_api():
    body = json_body(required=True)
    create_parents = parse_bool_param(body.get("create_parents"), default=False)
    full_path_raw = (body.get("path") or "").strip()
    name_raw = (body.get("name") or "").strip()
    data = body.get("data")
    if not isinstance(data, dict):
        raise CorvusError("'data' must be a JSON object of field values", status_code=400)
    labels = body.get("labels")
    change_note = (body.get("change_note") or "").strip() or None
    expires_at = parse_expiry_input(body.get("expires_at")) if body.get("expires_at") not in (None, "") else None

    with rls_session(_sf(), api_ctx()) as session:
        st = _resolve_secret_type(session, body.get("secret_type") or body.get("secret_type_id"))
        if full_path_raw:
            clean = normalize_path(full_path_raw)
            if clean == "/":
                raise CorvusError("Secret path cannot be '/'", status_code=400)
            parent_path, leaf_name = clean.rsplit("/", 1)
            parent_id = resolve_parent_dir(
                session,
                parent_path_raw=parent_path or "/",
                create_parents=create_parents,
                created_by=api_ctx().subject_id,
            )
            secret_name = leaf_name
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
            secret_name = name_raw

        node = create_secret(
            session,
            _crypto(),
            name=secret_name,
            parent_id=parent_id,
            secret_type_id=st.id,
            raw_payload=data,
            created_by=api_ctx().subject_id,
            expires_at=expires_at,
            change_note=change_note,
            custom_metadata=labels,
        )
        assert node.secret is not None
        api_audit(
            "create",
            "secrets",
            resource_id=str(node.id),
            resource_path=node.full_path,
            details={
                "secret_type": st.name,
                "expires_at": node.secret.expires_at.isoformat() if node.secret.expires_at else None,
                "labels": node.secret.custom_metadata or {},
                "change_note": change_note,
            },
        )
        return jsonify(
            {"secret": serialize_secret(node, node.secret, warning_days=_warning_days())}
        ), 201


def _get_secret_response(session, node: Node):
    assert node.secret is not None
    include_data = parse_bool_param(request.args.get("include_data"), default=False)
    version_raw = (request.args.get("version") or "").strip()
    version_int: int | None = None
    if version_raw:
        try:
            version_int = int(version_raw)
        except ValueError:
            raise CorvusError("Invalid 'version' parameter", status_code=400)

    if include_data:
        n, sec, sv, payload = decrypt_secret_version(
            session, _crypto(), node_id=node.id, version=version_int
        )
        api_audit(
            "reveal_secret",
            "secrets",
            resource_id=str(n.id),
            resource_path=n.full_path,
            details={"version": sv.version, "mode": "include_data"},
        )
        return jsonify(
            serialize_secret(
                n,
                sec,
                warning_days=_warning_days(),
                data=payload,
                version_returned=sv.version,
            )
        )

    record_node_access(session, node.id)
    api_audit("read", "secrets", resource_id=str(node.id), resource_path=node.full_path)
    return jsonify(serialize_secret(node, node.secret, warning_days=_warning_days()))


@api_v1_bp.route("/secrets/by-path", methods=["GET"])
def get_secret_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return _get_secret_response(session, node)


@api_v1_bp.route("/secrets/<uuid:node_id>", methods=["GET"])
def get_secret_by_id(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return _get_secret_response(session, node)


def _get_secret_value_response(session, node: Node):
    version_raw = (request.args.get("version") or "").strip()
    field_id = (request.args.get("field") or "").strip()
    version_int: int | None = None
    if version_raw:
        try:
            version_int = int(version_raw)
        except ValueError:
            raise CorvusError("Invalid 'version' parameter", status_code=400)

    n, sec, sv, payload = decrypt_secret_version(
        session, _crypto(), node_id=node.id, version=version_int
    )
    if field_id:
        if field_id not in payload:
            raise NotFoundError(f"Field '{field_id}' not found on secret '{n.full_path}'")
        api_audit(
            "reveal_secret",
            "secrets",
            resource_id=str(n.id),
            resource_path=n.full_path,
            details={"version": sv.version, "field": field_id},
        )
        return jsonify(
            {
                "id": str(n.id),
                "path": n.full_path,
                "version": sv.version,
                "field": field_id,
                "value": payload[field_id],
            }
        )

    api_audit(
        "reveal_secret",
        "secrets",
        resource_id=str(n.id),
        resource_path=n.full_path,
        details={"version": sv.version},
    )
    return jsonify(
        {
            "id": str(n.id),
            "path": n.full_path,
            "secret_type": sec.secret_type.name,
            "version": sv.version,
            "data": payload,
            "labels": dict(sec.custom_metadata or {}),
        }
    )


@api_v1_bp.route("/secrets/by-path/value", methods=["GET"])
def get_secret_value_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return _get_secret_value_response(session, node)


@api_v1_bp.route("/secrets/<uuid:node_id>/value", methods=["GET"])
def get_secret_value_by_id(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return _get_secret_value_response(session, node)


def _update_secret_from_body(session, node: Node, body: dict[str, Any]) -> dict[str, Any]:
    assert node.secret is not None
    data = body.get("data")
    if not isinstance(data, dict):
        raise CorvusError("'data' must be a JSON object of field values", status_code=400)
    preserve_blank = parse_bool_param(body.get("preserve_blank_secrets"), default=False)
    clear_expiry = parse_bool_param(body.get("clear_expiry"), default=False)
    has_expiry = "expires_at" in body
    expires_at = None
    if has_expiry and not clear_expiry:
        if body.get("expires_at") in (None, ""):
            clear_expiry = True
        else:
            expires_at = parse_expiry_input(body.get("expires_at"))

    has_labels = "labels" in body
    old_labels = dict(node.secret.custom_metadata or {})
    new_labels = body.get("labels") if has_labels else None
    change_note = (body.get("change_note") or "").strip() or None

    sv = update_secret_value(
        session,
        _crypto(),
        node_id=node.id,
        raw_payload=data,
        updated_by=api_ctx().subject_id,
        preserve_blank_secrets=preserve_blank,
        expires_at=expires_at,
        update_expiry=has_expiry and not clear_expiry and expires_at is not None,
        clear_expiry=clear_expiry,
        change_note=change_note,
        custom_metadata=new_labels,
        update_metadata=has_labels,
    )
    audit_details: dict[str, Any] = {
        "version": sv.version,
        "change_note": change_note,
        "expires_at": node.secret.expires_at.isoformat() if node.secret.expires_at else None,
    }
    if has_labels:
        diff = diff_custom_metadata(old_labels, node.secret.custom_metadata)
        if has_metadata_diff(diff):
            audit_details["metadata_diff"] = diff
    api_audit("update", "secrets", resource_id=str(node.id), resource_path=node.full_path, details=audit_details)
    return {
        "version": serialize_version(sv),
        "secret": serialize_secret(node, node.secret, warning_days=_warning_days()),
    }


@api_v1_bp.route("/secrets/by-path", methods=["PUT"])
def put_secret_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    allow_create = parse_bool_param(request.args.get("create"), default=False)
    body = json_body(required=True)
    clean_path = normalize_path(raw_path)

    with rls_session(_sf(), api_ctx()) as session:
        existing = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.full_path == clean_path, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if existing and existing.secret:
            return jsonify({"created": False, **_update_secret_from_body(session, existing, body)})

        if not allow_create:
            raise NotFoundError(f"Secret '{clean_path}' not found (pass ?create=true to upsert)")

        data = body.get("data")
        if not isinstance(data, dict):
            raise CorvusError("'data' must be a JSON object of field values", status_code=400)
        st = _resolve_secret_type(session, body.get("secret_type") or body.get("secret_type_id") or "text")
        parent_path, leaf_name = clean_path.rsplit("/", 1)
        parent_id = resolve_parent_dir(
            session,
            parent_path_raw=parent_path or "/",
            create_parents=parse_bool_param(body.get("create_parents"), default=True),
            created_by=api_ctx().subject_id,
        )
        expires_at = parse_expiry_input(body.get("expires_at")) if body.get("expires_at") not in (None, "") else None
        change_note = (body.get("change_note") or "").strip() or None
        node = create_secret(
            session,
            _crypto(),
            name=leaf_name,
            parent_id=parent_id,
            secret_type_id=st.id,
            raw_payload=data,
            created_by=api_ctx().subject_id,
            expires_at=expires_at,
            change_note=change_note,
            custom_metadata=body.get("labels"),
        )
        assert node.secret is not None
        api_audit(
            "create",
            "secrets",
            resource_id=str(node.id),
            resource_path=node.full_path,
            details={"upsert": True, "secret_type": st.name, "labels": node.secret.custom_metadata or {}},
        )
        return jsonify(
            {"created": True, "secret": serialize_secret(node, node.secret, warning_days=_warning_days())}
        ), 201


@api_v1_bp.route("/secrets/<uuid:node_id>", methods=["PUT"])
def put_secret_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return jsonify(_update_secret_from_body(session, node, body))


def _patch_secret(session, node: Node, body: dict[str, Any]) -> dict[str, Any]:
    assert node.secret is not None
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
        "secrets",
        resource_id=str(updated.id),
        resource_path=updated.full_path,
        details={"old_path": old_path, "new_path": updated.full_path},
    )
    return serialize_secret(updated, node.secret, warning_days=_warning_days())


@api_v1_bp.route("/secrets/by-path", methods=["PATCH"])
def patch_secret_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return jsonify({"secret": _patch_secret(session, node, body)})


@api_v1_bp.route("/secrets/<uuid:node_id>", methods=["PATCH"])
def patch_secret_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return jsonify({"secret": _patch_secret(session, node, body)})


def _put_secret_metadata(session, node: Node, body: dict[str, Any]) -> dict[str, Any]:
    if "labels" not in body:
        raise CorvusError("Request body must include 'labels' mapping", status_code=400)
    updated_node, old_meta = update_secret_metadata(
        session, node_id=node.id, custom_metadata=body.get("labels")
    )
    assert updated_node.secret is not None
    new_meta = dict(updated_node.secret.custom_metadata or {})
    diff = diff_custom_metadata(old_meta, new_meta)
    api_audit(
        "update_metadata",
        "secrets",
        resource_id=str(updated_node.id),
        resource_path=updated_node.full_path,
        details={**diff, "count": len(new_meta)},
    )
    return {
        "id": str(updated_node.id),
        "path": updated_node.full_path,
        "current_version": updated_node.secret.current_version,
        "labels": new_meta,
        "diff": diff,
    }


@api_v1_bp.route("/secrets/by-path/metadata", methods=["PUT", "PATCH"])
def put_secret_metadata_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return jsonify(_put_secret_metadata(session, node, body))


@api_v1_bp.route("/secrets/<uuid:node_id>/metadata", methods=["PUT", "PATCH"])
def put_secret_metadata_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return jsonify(_put_secret_metadata(session, node, body))


def _put_secret_expiry(session, node: Node, body: dict[str, Any]) -> dict[str, Any]:
    if "expires_at" not in body:
        raise CorvusError("Request body must include 'expires_at' (ISO-8601 string or null)", status_code=400)
    raw_exp = body.get("expires_at")
    new_exp = None if raw_exp in (None, "") else parse_expiry_input(str(raw_exp))
    updated_node, old_exp = update_secret_expiry(session, node_id=node.id, expires_at=new_exp)
    assert updated_node.secret is not None
    exp_info = evaluate_expiry(updated_node.secret.expires_at, warning_days=_warning_days())
    api_audit(
        "update_expiry",
        "secrets",
        resource_id=str(updated_node.id),
        resource_path=updated_node.full_path,
        details={
            "old_expires_at": old_exp.isoformat() if old_exp else None,
            "new_expires_at": new_exp.isoformat() if new_exp else None,
        },
    )
    return {
        "id": str(updated_node.id),
        "path": updated_node.full_path,
        "current_version": updated_node.secret.current_version,
        "expires_at": exp_info.isoformat,
        "expiry_status": exp_info.status,
        "expired": exp_info.is_expired,
        "days_remaining": exp_info.days_remaining,
    }


@api_v1_bp.route("/secrets/by-path/expiry", methods=["PUT", "PATCH"])
def put_secret_expiry_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return jsonify(_put_secret_expiry(session, node, body))


@api_v1_bp.route("/secrets/<uuid:node_id>/expiry", methods=["PUT", "PATCH"])
def put_secret_expiry_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return jsonify(_put_secret_expiry(session, node, body))


def _delete_secret(session, node: Node) -> dict[str, Any]:
    soft_delete_node(session, node_id=node.id, deleted_by=api_ctx().subject_id, recursive=False)
    api_audit("delete", "secrets", resource_id=str(node.id), resource_path=node.full_path)
    return {"deleted": True, "id": str(node.id), "path": node.full_path}


@api_v1_bp.route("/secrets/by-path", methods=["DELETE"])
def delete_secret_by_path():
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return jsonify(_delete_secret(session, node))


@api_v1_bp.route("/secrets/<uuid:node_id>", methods=["DELETE"])
def delete_secret_by_id(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node).where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node:
            raise NotFoundError("Secret not found or access denied")
        return jsonify(_delete_secret(session, node))


@api_v1_bp.route("/secrets/<uuid:node_id>/yaml", methods=["GET"])
def export_secret_yaml_api(node_id: uuid.UUID):
    unredact = parse_bool_param(request.args.get("unredact"), default=False)
    with rls_session(_sf(), api_ctx()) as session:
        if unredact:
            node, sec, sv, payload = decrypt_secret_version(session, _crypto(), node_id=node_id)
            yaml_text = export_secret_unredacted_yaml(node, sec, payload)
            api_audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "api_yaml_unredact", "version": sv.version},
            )
            return jsonify({"id": str(node.id), "path": node.full_path, "redacted": False, "yaml": yaml_text})

        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        yaml_text = export_secret_redacted_yaml(node, node.secret)
        return jsonify({"id": str(node.id), "path": node.full_path, "redacted": True, "yaml": yaml_text})


@api_v1_bp.route("/secrets/<uuid:node_id>/yaml", methods=["POST"])
def apply_secret_yaml_api(node_id: uuid.UUID):
    if request.is_json:
        body = json_body(required=True)
        yaml_text = str(body.get("yaml") or "")
        dry_run = parse_bool_param(body.get("dry_run"), default=parse_bool_param(request.args.get("dry_run"), default=False))
        change_note = (body.get("change_note") or "").strip() or None
    else:
        yaml_text = request.get_data(as_text=True)
        dry_run = parse_bool_param(request.args.get("dry_run"), default=False)
        change_note = None

    if not yaml_text.strip():
        raise CorvusError("YAML payload is required", status_code=400)

    with rls_session(_sf(), api_ctx()) as session:
        summary = apply_secret_yaml(
            session,
            _crypto(),
            node_id=node_id,
            yaml_text=yaml_text,
            actor_id=api_ctx().subject_id,
            dry_run=dry_run,
            change_note=change_note,
        )
        api_audit(
            "yaml_dry_run" if dry_run else "update",
            "secrets",
            resource_id=str(node_id),
            resource_path=summary.final_path,
            details={
                "via": "yaml",
                "changed_fields": summary.changed_fields,
                "preserved_secret_fields": summary.preserved_secret_fields,
                "expiry_changed": summary.expiry_changed,
                "metadata_changed": summary.metadata_changed,
                "metadata_diff": summary.metadata_diff if summary.metadata_changed else None,
                "version": summary.new_version,
            },
        )
        return jsonify(
            {
                "dry_run": summary.dry_run,
                "has_changes": summary.has_changes,
                "id": str(summary.node_id),
                "path": summary.final_path,
                "renamed_from": summary.renamed_from,
                "renamed_to": summary.renamed_to,
                "new_version": summary.new_version,
                "changed_fields": summary.changed_fields,
                "preserved_secret_fields": summary.preserved_secret_fields,
                "expiry_changed": summary.expiry_changed,
                "old_expires_at": summary.old_expires_at,
                "new_expires_at": summary.new_expires_at,
                "metadata_changed": summary.metadata_changed,
                "metadata_diff": summary.metadata_diff,
            }
        )


# =============================================================================
# Secret Versions (List, Inspect, Diff, Restore)
# =============================================================================


@api_v1_bp.route("/secrets/<uuid:node_id>/versions", methods=["GET"])
def list_secret_versions_api(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        if not has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"):
            raise PermissionDeniedError("Missing secrets:read_secret_value permission")
        versions = list(
            session.scalars(
                select(SecretVersion)
                .where(SecretVersion.node_id == node.id)
                .order_by(SecretVersion.version.desc())
            )
        )
        return jsonify(
            {
                "id": str(node.id),
                "path": node.full_path,
                "current_version": node.secret.current_version,
                "versions": [serialize_version(v) for v in versions],
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions/<int:version>", methods=["GET"])
def inspect_secret_version_api(node_id: uuid.UUID, version: int):
    with rls_session(_sf(), api_ctx()) as session:
        node, sec, sv, payload = decrypt_secret_version(
            session, _crypto(), node_id=node_id, version=version
        )
        api_audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node.id),
            resource_path=node.full_path,
            details={"version": sv.version, "purpose": "api_version_inspect"},
        )
        return jsonify(
            {
                "id": str(node.id),
                "path": node.full_path,
                "secret_type": sec.secret_type.name,
                "version": serialize_version(sv),
                "data": payload,
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/diff", methods=["GET"])
def diff_secret_version_api(node_id: uuid.UUID, version: int):
    target_raw = (request.args.get("target") or "").strip()
    target_int: int | None = None
    if target_raw:
        try:
            target_int = int(target_raw)
        except ValueError:
            raise CorvusError("Invalid 'target' version parameter", status_code=400)
    reveal = parse_bool_param(request.args.get("reveal"), default=False)

    with rls_session(_sf(), api_ctx()) as session:
        diff = diff_secret_versions(
            session,
            _crypto(),
            node_id=node_id,
            source_version=version,
            target_version=target_int,
            reveal_secrets=reveal,
        )
        api_audit(
            "reveal_secret" if reveal else "diff_secret_versions",
            "secrets",
            resource_id=str(node_id),
            resource_path=diff["node"].full_path,
            details={
                "source_version": diff["source_sv"].version,
                "target_version": diff["target_sv"].version,
                "reveal_secrets": reveal,
            },
        )
        return jsonify(
            {
                "id": str(diff["node"].id),
                "path": diff["node"].full_path,
                "source_version": serialize_version(diff["source_sv"]),
                "target_version": serialize_version(diff["target_sv"]),
                "changed_count": diff["changed_count"],
                "reveal_secrets": diff["reveal_secrets"],
                "rows": diff["rows"],
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/restore", methods=["POST"])
def restore_secret_version_api(node_id: uuid.UUID, version: int):
    body = json_body(required=False)
    change_note = (body.get("change_note") or "").strip() or None
    with rls_session(_sf(), api_ctx()) as session:
        sv = restore_secret_version(
            session,
            _crypto(),
            node_id=node_id,
            source_version=version,
            updated_by=api_ctx().subject_id,
            change_note=change_note,
        )
        node = session.get(Node, node_id)
        api_audit(
            "restore_version",
            "secrets",
            resource_id=str(node_id),
            resource_path=node.full_path if node else None,
            details={"restored_from": version, "new_version": sv.version, "change_note": sv.change_note},
        )
        return jsonify({"restored_from": version, "version": serialize_version(sv)}), 201


# =============================================================================
# Expiring Secrets & Trash
# =============================================================================


@api_v1_bp.route("/expiring", methods=["GET"])
def list_expiring_api():
    window = (request.args.get("window") or "all").strip().lower()
    if window not in {"all", "expired", "7", "30", "90"}:
        raise CorvusError("window must be one of: all, expired, 7, 30, 90", status_code=400)
    now = datetime.now(timezone.utc)
    expired_only = window == "expired"
    within_days = int(window) if window in {"7", "30", "90"} else None

    with rls_session(_sf(), api_ctx()) as session:
        rows = list_expiring_secrets(
            session, within_days=within_days, expired_only=expired_only, now=now
        )
        items = [
            serialize_secret(n, sec, warning_days=_warning_days(), include_fields=False)
            for n, sec in rows
        ]
        return jsonify({"window": window, "count": len(items), "secrets": items})


@api_v1_bp.route("/trash", methods=["GET"])
def list_trash_api():
    with rls_session(_sf(), api_ctx()) as session:
        deleted_nodes = list(
            session.scalars(
                select(Node)
                .where(Node.deleted_at.is_not(None))
                .order_by(Node.deleted_at.desc())
            )
        )
        items = [
            {
                "id": str(n.id),
                "name": n.name,
                "node_type": n.node_type,
                "path": n.full_path,
                "deleted_by": n.deleted_by,
                "deleted_at": n.deleted_at.isoformat() if n.deleted_at else None,
            }
            for n in deleted_nodes
        ]
        return jsonify({"count": len(items), "items": items})


@api_v1_bp.route("/trash/<uuid:node_id>/restore", methods=["POST"])
def restore_trash_node_api(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        restored = restore_node(session, node_id=node_id)
        node = restored[0]
        res = "directories" if node.node_type == "directory" else "secrets"
        api_audit("restore", res, resource_id=str(node.id), resource_path=node.full_path, details={"count": len(restored)})
        return jsonify(
            {
                "restored": True,
                "id": str(node.id),
                "path": node.full_path,
                "node_type": node.node_type,
                "count": len(restored),
            }
        )


@api_v1_bp.route("/trash/<uuid:node_id>", methods=["DELETE"])
def purge_trash_node_api(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = purge_node(session, node_id=node_id)
        res = "directories" if node.node_type == "directory" else "secrets"
        api_audit("purge", res, resource_id=str(node_id), resource_path=node.full_path)
        return jsonify({"purged": True, "id": str(node_id), "path": node.full_path})


@api_v1_bp.route("/trash", methods=["DELETE"])
def empty_trash_api():
    with rls_session(_sf(), api_ctx()) as session:
        purged = purge_all_trash(session)
        api_audit("purge", "trash", details={"purged_count": len(purged), "paths": purged[:50]})
        return jsonify({"purged_count": len(purged), "paths": purged})
