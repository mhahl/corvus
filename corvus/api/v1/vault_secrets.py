from __future__ import annotations

import uuid
from typing import Any

from flask import jsonify, request
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from corvus.api.v1 import (
    api_audit,
    api_ctx,
    api_v1_bp,
    json_body,
    parse_bool_param,
    parse_uuid_param,
    resolve_parent_dir,
    serialize_secret,
    serialize_version,
)
from corvus.api.v1.vault_helpers import (
    _crypto,
    _load_active_secret_by_path,
    _resolve_secret_type,
    _sf,
    _warning_days,
)
from corvus.db.models import Node, Secret, SecretType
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
    create_secret,
    decrypt_secret_version,
    escape_sql_like,
    normalize_path,
    record_node_access,
    rename_or_move_node,
    soft_delete_node,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
)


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
            like_pat = f"{escape_sql_like(clean_pref)}/%" if clean_pref else "/%"
            stmt = stmt.where(Node.full_path.like(like_pat, escape="\\"))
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
    if "include_data" in request.args:
        raise CorvusError(
            "Plaintext retrieval via '?include_data' is not supported on metadata endpoints; use '/value' or '/versions/<version>'",
            status_code=400,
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
