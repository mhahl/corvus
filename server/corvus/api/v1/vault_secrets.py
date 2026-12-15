from __future__ import annotations

import uuid
from typing import Any

from flask import current_app, jsonify, request
from sqlalchemy import select, text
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
from corvus.settings import get_runtime_settings
from corvus.secrets.expiry import evaluate_expiry, parse_expiry_input
from corvus.secrets.metadata import (
    diff_custom_metadata,
    has_metadata_diff,
    parse_selector_expression,
)
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    create_secret,
    decrypt_secret_version,
    escape_sql_like,
    has_permission,
    normalize_path,
    record_node_access,
    rename_or_move_node,
    soft_delete_node,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
    update_secret_value_if_changed,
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
    ctx = api_ctx()
    should_log = True
    if ctx.subject_type == "machine_account":
        dedupe_seconds = get_runtime_settings(
            current_app.extensions["corvus_engine"],
            current_app.extensions["corvus_config"],
        ).eso_audit_dedupe_seconds
        if dedupe_seconds > 0:
            should_log = bool(
                session.execute(
                    text(
                        """
                        SELECT app.should_log_ma_secret_read(
                            :actor_id, :resource_id, :source_ip, :dedupe_seconds
                        )
                        """
                    ),
                    {
                        "actor_id": ctx.subject_id,
                        "resource_id": str(node.id),
                        "source_ip": ctx.source_ip,
                        "dedupe_seconds": dedupe_seconds,
                    },
                ).scalar_one()
            )
    if should_log:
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


def _update_secret_from_body(
    session,
    node: Node,
    body: dict[str, Any],
    *,
    skip_unchanged: bool = False,
) -> dict[str, Any]:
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

    sv, changed = update_secret_value_if_changed(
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
        skip_unchanged=skip_unchanged,
    )
    if changed:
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
        "unchanged": not changed,
        "version": serialize_version(sv),
        "secret": serialize_secret(node, node.secret, warning_days=_warning_days()),
    }


def _parse_optional_json_or_raw() -> tuple[dict[str, Any] | None, str]:
    raw_text = request.get_data(cache=True, as_text=True)
    parsed = request.get_json(silent=True)
    if parsed is None and raw_text.strip():
        parsed = request.get_json(force=True, silent=True)
    if isinstance(parsed, dict):
        return parsed, raw_text
    if parsed is not None:
        raise CorvusError("JSON request body must be an object", status_code=400)
    return None, raw_text


def _extract_property_push_value(
    parsed_body: dict[str, Any] | None,
    raw_text: str,
    *,
    prop_name: str,
    raw_path: str,
    clean_path: str,
) -> Any:
    """Extract a single property value from ESO PushSecret or REST bodies."""
    if parsed_body is not None:
        if "value" in parsed_body:
            return parsed_body["value"]
        if isinstance(parsed_body.get("data"), dict) and prop_name in parsed_body["data"]:
            return parsed_body["data"][prop_name]
        if prop_name in parsed_body:
            return parsed_body[prop_name]
        if clean_path in parsed_body:
            return parsed_body[clean_path]
        if raw_path in parsed_body:
            return parsed_body[raw_path]
        if len(parsed_body) == 1:
            # Handle ESO default remoteKey-keyed single-value JSON map when remoteKey differs slightly
            only_key, only_val = next(iter(parsed_body.items()))
            if only_key not in {"secret_type", "secret_type_id", "labels", "expires_at", "change_note"}:
                return only_val
        raise CorvusError(
            f"Provide 'value', 'data.{prop_name}', or '{prop_name}' when pushing property '{prop_name}'",
            status_code=400,
        )
    return raw_text


@api_v1_bp.route("/secrets/by-path", methods=["PUT", "POST"])
def put_secret_by_path():
    parsed_body, raw_text = _parse_optional_json_or_raw()
    raw_path = (request.args.get("path") or "").strip()
    if not raw_path and request.method == "POST" and parsed_body and isinstance(parsed_body.get("path"), str):
        raw_path = parsed_body["path"].strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)

    clean_path = normalize_path(raw_path)
    if clean_path == "/":
        raise CorvusError("Secret path cannot be '/'", status_code=400)

    default_create = request.method == "POST"
    allow_create = parse_bool_param(request.args.get("create"), default=default_create)
    fmt = (request.args.get("format") or "envelope").strip().lower()
    if fmt not in {"envelope", "raw"}:
        raise CorvusError("Query parameter 'format' must be 'envelope' or 'raw'", status_code=400)

    prop_name = (request.args.get("property") or "").strip()
    query_secret_type = (request.args.get("secret_type") or "").strip()

    if fmt == "raw":
        if parsed_body is None and not prop_name:
            raise CorvusError("Expected a JSON object request body for format=raw", status_code=400)
        envelope_body: dict[str, Any] = {}
        explicit_secret_type = query_secret_type or None
        skip_unchanged = parse_bool_param(request.args.get("skip_unchanged"), default=False)
        if_not_exists = parse_bool_param(request.args.get("if_not_exists"), default=False)
        create_parents = parse_bool_param(request.args.get("create_parents"), default=True)
    else:
        if parsed_body is None and not prop_name:
            raise CorvusError("Expected a JSON object request body", status_code=400)
        envelope_body = dict(parsed_body or {})
        explicit_secret_type = (
            query_secret_type
            or (str(envelope_body.get("secret_type") or "").strip() or None)
        )
        skip_unchanged = parse_bool_param(
            request.args.get("skip_unchanged")
            if "skip_unchanged" in request.args
            else envelope_body.get("skip_unchanged"),
            default=False,
        )
        if_not_exists = parse_bool_param(
            request.args.get("if_not_exists")
            if "if_not_exists" in request.args
            else envelope_body.get("if_not_exists"),
            default=False,
        )
        create_parents = parse_bool_param(
            request.args.get("create_parents")
            if "create_parents" in request.args
            else envelope_body.get("create_parents"),
            default=True,
        )

    with rls_session(_sf(), api_ctx()) as session:
        existing = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.full_path == clean_path, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if existing and existing.secret:
            if explicit_secret_type and explicit_secret_type != existing.secret.secret_type.name:
                raise CorvusError(
                    f"Secret '{clean_path}' already exists with secret_type '{existing.secret.secret_type.name}' "
                    f"(cannot overwrite with secret_type '{explicit_secret_type}')",
                    status_code=409,
                )

            if prop_name:
                if not has_permission(session, existing.ancestor_ltree, "secrets", "update"):
                    raise PermissionDeniedError(f"Not permitted to update secret at {clean_path}")
                if not has_permission(session, existing.ancestor_ltree, "secrets", "read_secret_value"):
                    raise PermissionDeniedError(
                        "Partial '?property=' updates require secrets:read_secret_value permission to preserve sibling fields"
                    )
                _n, _sec, _cur_sv, cur_payload = decrypt_secret_version(
                    session, _crypto(), node_id=existing.id
                )
                if if_not_exists and cur_payload.get(prop_name) not in (None, ""):
                    return jsonify(
                        {
                            "created": False,
                            "unchanged": True,
                            "skipped": "if_not_exists",
                            "secret": serialize_secret(existing, existing.secret, warning_days=_warning_days()),
                        }
                    )
                pushed_val = _extract_property_push_value(
                    parsed_body, raw_text, prop_name=prop_name, raw_path=raw_path, clean_path=clean_path
                )
                merged_data = dict(cur_payload)
                merged_data[prop_name] = pushed_val
                update_body = dict(envelope_body)
                update_body["data"] = merged_data
                if not update_body.get("change_note") and request.args.get("change_note"):
                    update_body["change_note"] = request.args.get("change_note", "").strip() or None
                return jsonify(
                    {
                        "created": False,
                        **_update_secret_from_body(
                            session, existing, update_body, skip_unchanged=skip_unchanged
                        ),
                    }
                )

            if if_not_exists:
                return jsonify(
                    {
                        "created": False,
                        "unchanged": True,
                        "skipped": "if_not_exists",
                        "secret": serialize_secret(existing, existing.secret, warning_days=_warning_days()),
                    }
                )

            if fmt == "raw":
                update_body = {
                    "data": dict(parsed_body or {}),
                    "change_note": (request.args.get("change_note") or "").strip() or None,
                }
            else:
                update_body = envelope_body
            return jsonify(
                {
                    "created": False,
                    **_update_secret_from_body(
                        session, existing, update_body, skip_unchanged=skip_unchanged
                    ),
                }
            )

        if not allow_create:
            raise NotFoundError(f"Secret '{clean_path}' not found (pass ?create=true to upsert)")

        if prop_name:
            pushed_val = _extract_property_push_value(
                parsed_body, raw_text, prop_name=prop_name, raw_path=raw_path, clean_path=clean_path
            )
            data: dict[str, Any] = {prop_name: pushed_val}
            default_type = "text" if prop_name == "content" else "kv"
        elif fmt == "raw":
            data = dict(parsed_body or {})
            default_type = "kv"
        else:
            raw_data = envelope_body.get("data")
            if not isinstance(raw_data, dict):
                raise CorvusError("'data' must be a JSON object of field values", status_code=400)
            data = raw_data
            default_type = "text"

        st_ref = explicit_secret_type or envelope_body.get("secret_type_id") or default_type
        st = _resolve_secret_type(session, st_ref)
        parent_path, leaf_name = clean_path.rsplit("/", 1)
        parent_id = resolve_parent_dir(
            session,
            parent_path_raw=parent_path or "/",
            create_parents=create_parents,
            created_by=api_ctx().subject_id,
        )
        expires_at = (
            parse_expiry_input(envelope_body.get("expires_at"))
            if envelope_body.get("expires_at") not in (None, "")
            else None
        )
        change_note = (
            (envelope_body.get("change_note") or request.args.get("change_note") or "").strip() or None
        )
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
            custom_metadata=envelope_body.get("labels"),
        )
        assert node.secret is not None
        api_audit(
            "create",
            "secrets",
            resource_id=str(node.id),
            resource_path=node.full_path,
            details={
                "upsert": True,
                "secret_type": st.name,
                "format": fmt,
                "property": prop_name or None,
                "labels": node.secret.custom_metadata or {},
            },
        )
        return jsonify(
            {
                "created": True,
                "unchanged": False,
                "secret": serialize_secret(node, node.secret, warning_days=_warning_days()),
            }
        ), 201


@api_v1_bp.route("/secrets/<uuid:node_id>", methods=["PUT"])
def put_secret_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    skip_unchanged = parse_bool_param(
        request.args.get("skip_unchanged") if "skip_unchanged" in request.args else body.get("skip_unchanged"),
        default=False,
    )
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        return jsonify(_update_secret_from_body(session, node, body, skip_unchanged=skip_unchanged))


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
    prop_name = (request.args.get("property") or "").strip()
    ignore_not_found = parse_bool_param(request.args.get("ignore_not_found"), default=False)
    clean_path = normalize_path(raw_path)

    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.full_path == clean_path, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            if ignore_not_found:
                return jsonify({"deleted": False, "not_found": True, "path": clean_path})
            raise NotFoundError(f"Secret '{clean_path}' not found or access denied")

        if not prop_name:
            return jsonify(_delete_secret(session, node))

        if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
            raise PermissionDeniedError(f"Not permitted to update secret '{node.full_path}'")
        if not has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"):
            raise PermissionDeniedError(
                "Deleting a single '?property=' requires secrets:read_secret_value permission"
            )

        _n, sec, _cur_sv, cur_payload = decrypt_secret_version(session, _crypto(), node_id=node.id)
        schema = SecretTypeSchemaSpec.model_validate(sec.secret_type.schema_spec)
        static_fields = {f.id: f for f in schema.inputs.fields}

        if prop_name in static_fields:
            if prop_name in schema.inputs.required:
                raise CorvusError(
                    f"Cannot delete required field '{prop_name}' on secret_type '{sec.secret_type.name}'",
                    status_code=400,
                )
            fspec = static_fields[prop_name]
            cleared_val: Any = False if fspec.type == "boolean" else ""
            if cur_payload.get(prop_name) in (None, "", False):
                if ignore_not_found:
                    return jsonify(
                        {"deleted": False, "not_found": True, "path": node.full_path, "property": prop_name}
                    )
                raise NotFoundError(f"Property '{prop_name}' is not set on secret '{node.full_path}'")
            new_payload = dict(cur_payload)
            new_payload[prop_name] = cleared_val
            sv = update_secret_value(
                session,
                _crypto(),
                node_id=node.id,
                raw_payload=new_payload,
                updated_by=api_ctx().subject_id,
                change_note=f"Removed property '{prop_name}'",
            )
            api_audit(
                "update",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"removed_property": prop_name, "version": sv.version},
            )
            return jsonify(
                {
                    "deleted": True,
                    "secret_deleted": False,
                    "property": prop_name,
                    "version": serialize_version(sv),
                    "secret": serialize_secret(node, sec, warning_days=_warning_days()),
                }
            )

        if not schema.inputs.allow_extra_fields:
            if ignore_not_found:
                return jsonify(
                    {"deleted": False, "not_found": True, "path": node.full_path, "property": prop_name}
                )
            raise NotFoundError(f"Property '{prop_name}' not found on secret '{node.full_path}'")

        if prop_name not in cur_payload:
            if ignore_not_found:
                return jsonify(
                    {"deleted": False, "not_found": True, "path": node.full_path, "property": prop_name}
                )
            raise NotFoundError(f"Property '{prop_name}' not found on secret '{node.full_path}'")

        new_payload = {k: v for k, v in cur_payload.items() if k != prop_name}
        if not new_payload:
            res = _delete_secret(session, node)
            res["secret_deleted"] = True
            res["property"] = prop_name
            return jsonify(res)

        sv = update_secret_value(
            session,
            _crypto(),
            node_id=node.id,
            raw_payload=new_payload,
            updated_by=api_ctx().subject_id,
            change_note=f"Removed property '{prop_name}'",
        )
        api_audit(
            "update",
            "secrets",
            resource_id=str(node.id),
            resource_path=node.full_path,
            details={"removed_property": prop_name, "version": sv.version},
        )
        return jsonify(
            {
                "deleted": True,
                "secret_deleted": False,
                "property": prop_name,
                "version": serialize_version(sv),
                "secret": serialize_secret(node, sec, warning_days=_warning_days()),
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>", methods=["DELETE"])
def delete_secret_by_id(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node).where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node:
            raise NotFoundError("Secret not found or access denied")
        return jsonify(_delete_secret(session, node))


def _duplicate_secret(session, source_node_id: uuid.UUID, body: dict[str, Any]) -> dict[str, Any]:
    new_name = (body.get("name") or "").strip()
    if not new_name:
        raise CorvusError("'name' is required to duplicate a secret", status_code=400)

    source_node, source_sec, _sv, payload = decrypt_secret_version(
        session,
        _crypto(),
        node_id=source_node_id,
    )
    if body.get("move_to_root"):
        dest_parent_id = None
    elif "destination_parent_id" in body or "destination_parent_path" in body:
        dest_parent_id = resolve_parent_dir(
            session,
            parent_id_raw=body.get("destination_parent_id"),
            parent_path_raw=body.get("destination_parent_path"),
            create_parents=parse_bool_param(body.get("create_parents"), default=False),
            created_by=api_ctx().subject_id,
        )
    else:
        dest_parent_id = source_node.parent_id

    change_note = (body.get("change_note") or "").strip() or f"Duplicated from {source_node.full_path}"
    new_node = create_secret(
        session,
        _crypto(),
        name=new_name,
        parent_id=dest_parent_id,
        secret_type_id=source_sec.secret_type_id,
        raw_payload=payload,
        created_by=api_ctx().subject_id,
        expires_at=source_sec.expires_at,
        change_note=change_note,
        custom_metadata=dict(source_sec.custom_metadata or {}),
    )
    assert new_node.secret is not None
    api_audit(
        "duplicate",
        "secrets",
        resource_id=str(new_node.id),
        resource_path=new_node.full_path,
        details={"source_node_id": str(source_node.id), "source_path": source_node.full_path},
    )
    return {"secret": serialize_secret(new_node, new_node.secret, warning_days=_warning_days())}


@api_v1_bp.route("/secrets/by-path/duplicate", methods=["POST"])
def duplicate_secret_by_path():
    raw_path = (request.args.get("path") or "").strip()
    body = json_body(required=True)
    if not raw_path and isinstance(body.get("path"), str):
        raw_path = body["path"].strip()
    if not raw_path:
        raise CorvusError("Query parameter 'path' is required", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        node = _load_active_secret_by_path(session, raw_path)
        return jsonify(_duplicate_secret(session, node.id, body)), 201


@api_v1_bp.route("/secrets/<uuid:node_id>/duplicate", methods=["POST"])
def duplicate_secret_by_id(node_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        return jsonify(_duplicate_secret(session, node_id, body)), 201
