from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any

from flask import current_app, jsonify
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from corvus.api.v1 import (
    api_audit,
    api_ctx,
    api_v1_bp,
    json_body,
    parse_uuid_param,
    serialize_role,
    serialize_role_binding,
    serialize_secret_type,
)
from corvus.db.models import (
    Node,
    OidcGroup,
    OidcGroupMembership,
    Role,
    RoleBinding,
    Secret,
    SecretType,
)
from corvus.db.rls import rls_session
from corvus.rbac.service import (
    create_or_update_role,
    create_or_update_role_binding,
    delete_role,
    delete_role_binding,
    update_role_binding_by_id,
    update_role_by_id,
)
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
    normalize_path,
)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _sf():
    return current_app.extensions["corvus_session_factory"]


def _resolve_binding_scope_node_id(session, body: dict[str, Any]) -> uuid.UUID | None:
    if body.get("scope_node_id") not in (None, ""):
        return parse_uuid_param(body.get("scope_node_id"), "scope_node_id")
    raw_path = (body.get("scope_path") or "").strip()
    if raw_path:
        clean = normalize_path(raw_path)
        if clean == "/":
            return None
        node = session.scalar(
            select(Node).where(
                Node.full_path == clean,
                Node.node_type == "directory",
                Node.deleted_at.is_(None),
            )
        )
        if not node:
            raise NotFoundError(f"Scope directory '{clean}' not found")
        return node.id
    return None


@api_v1_bp.route("/secret-types", methods=["GET"])
def list_secret_types_api():
    with rls_session(_sf(), api_ctx()) as session:
        types = list(session.scalars(select(SecretType).order_by(SecretType.name.asc())))
        return jsonify({"count": len(types), "secret_types": [serialize_secret_type(st) for st in types]})


@api_v1_bp.route("/secret-types/<string:id_or_name>", methods=["GET"])
def get_secret_type_api(id_or_name: str):
    with rls_session(_sf(), api_ctx()) as session:
        st: SecretType | None = None
        try:
            st = session.get(SecretType, uuid.UUID(id_or_name))
        except ValueError:
            st = session.scalar(select(SecretType).where(SecretType.name == id_or_name))
        if not st:
            raise NotFoundError(f"SecretType '{id_or_name}' not found")
        return jsonify(serialize_secret_type(st))


@api_v1_bp.route("/secret-types", methods=["POST"])
def create_secret_type_api():
    body = json_body(required=True)
    name = (body.get("name") or "").strip().lower()
    display_name = (body.get("display_name") or "").strip()
    description = (body.get("description") or "").strip()
    schema_spec = body.get("schema_spec")
    if not schema_spec and "inputs" in body:
        schema_spec = {"inputs": body["inputs"]}

    if not name or not _NAME_RE.match(name):
        raise CorvusError("Valid 'name' is required (alphanumeric, '.', '_', '-', max 128 chars)", status_code=400)
    if not display_name:
        raise CorvusError("'display_name' is required", status_code=400)
    if not isinstance(schema_spec, dict):
        raise CorvusError("'schema_spec' (or 'inputs') object is required", status_code=400)

    validated = SecretTypeSchemaSpec.model_validate(schema_spec).model_dump()

    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "secretTypes", "create"):
            raise PermissionDeniedError("Not permitted to create secret types")
        if session.scalar(select(SecretType).where(SecretType.name == name)):
            raise CorvusError(f"SecretType '{name}' already exists", status_code=409)
        st = SecretType(
            name=name,
            display_name=display_name,
            description=description,
            is_builtin=False,
            schema_spec=validated,
            created_by=api_ctx().subject_id,
        )
        session.add(st)
        session.flush()
        api_audit("create", "secretTypes", resource_id=str(st.id), resource_path=st.name)
        return jsonify({"secret_type": serialize_secret_type(st)}), 201


@api_v1_bp.route("/secret-types/<uuid:type_id>", methods=["PUT"])
def update_secret_type_api(type_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "secretTypes", "update"):
            raise PermissionDeniedError("Not permitted to update secret types")
        st = session.get(SecretType, type_id)
        if not st:
            raise NotFoundError("SecretType not found")
        if st.is_builtin:
            raise PermissionDeniedError("Built-in secret types cannot be modified")

        if "display_name" in body:
            dn = str(body.get("display_name") or "").strip()
            if not dn:
                raise CorvusError("'display_name' cannot be empty", status_code=400)
            st.display_name = dn
        if "description" in body:
            st.description = str(body.get("description") or "").strip()
        if "schema_spec" in body or "inputs" in body:
            raw_spec = body.get("schema_spec") if "schema_spec" in body else {"inputs": body["inputs"]}
            st.schema_spec = SecretTypeSchemaSpec.model_validate(raw_spec).model_dump()
        st.updated_at = datetime.now(timezone.utc)
        session.flush()
        api_audit("update", "secretTypes", resource_id=str(st.id), resource_path=st.name)
        return jsonify({"secret_type": serialize_secret_type(st)})


@api_v1_bp.route("/secret-types/<uuid:type_id>", methods=["DELETE"])
def delete_secret_type_api(type_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "secretTypes", "delete"):
            raise PermissionDeniedError("Not permitted to delete secret types")
        st = session.get(SecretType, type_id)
        if not st:
            raise NotFoundError("SecretType not found")
        if st.is_builtin:
            raise PermissionDeniedError("Built-in secret types cannot be deleted")
        in_use = session.scalar(select(Secret.node_id).where(Secret.secret_type_id == st.id).limit(1))
        if in_use:
            raise CorvusError("Cannot delete a SecretType that is still referenced by secrets", status_code=409)
        name = st.name
        session.delete(st)
        session.flush()
        api_audit("delete", "secretTypes", resource_id=str(type_id), resource_path=name)
        return jsonify({"deleted": True, "id": str(type_id), "name": name})


@api_v1_bp.route("/roles", methods=["GET"])
def list_roles_api():
    with rls_session(_sf(), api_ctx()) as session:
        roles = list(session.scalars(select(Role).order_by(Role.scope.asc(), Role.name.asc())))
        return jsonify({"count": len(roles), "roles": [serialize_role(r) for r in roles]})


@api_v1_bp.route("/roles/<uuid:role_id>", methods=["GET"])
def get_role_api(role_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        role = session.get(Role, role_id)
        if not role:
            raise NotFoundError("Role not found")
        return jsonify(serialize_role(role))


@api_v1_bp.route("/roles", methods=["POST"])
def create_role_api():
    body = json_body(required=True)
    name = (body.get("name") or "").strip()
    scope = (body.get("scope") or "directory").strip()
    description = (body.get("description") or "").strip()
    rules = body.get("rules")
    if not isinstance(rules, list):
        raise CorvusError("'rules' must be a non-empty list of rule objects", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        role, created = create_or_update_role(
            session,
            name=name,
            scope=scope,
            description=description,
            rules=rules,
            actor_id=api_ctx().subject_id,
            enforce_rbac=True,
        )
        api_audit("create" if created else "update", "roles", resource_id=str(role.id), resource_path=role.name)
        return jsonify({"created": created, "role": serialize_role(role)}), (201 if created else 200)


@api_v1_bp.route("/roles/<uuid:role_id>", methods=["PUT"])
def update_role_api(role_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        existing = session.get(Role, role_id)
        if not existing:
            raise NotFoundError("Role not found")
        scope = (body.get("scope") or existing.scope).strip()
        description = str(body.get("description")) if "description" in body else existing.description
        rules = body.get("rules") if "rules" in body else existing.rules
        if not isinstance(rules, list):
            raise CorvusError("'rules' must be a list of rule objects", status_code=400)
        role = update_role_by_id(
            session,
            role_id=role_id,
            scope=scope,
            description=description,
            rules=rules,
        )
        api_audit("update", "roles", resource_id=str(role.id), resource_path=role.name)
        return jsonify({"role": serialize_role(role)})


@api_v1_bp.route("/roles/<uuid:role_id>", methods=["DELETE"])
def delete_role_api(role_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        role = delete_role(session, role_id)
        api_audit("delete", "roles", resource_id=str(role.id), resource_path=role.name)
        return jsonify({"deleted": True, "id": str(role.id), "name": role.name})


@api_v1_bp.route("/role-bindings", methods=["GET"])
def list_role_bindings_api():
    with rls_session(_sf(), api_ctx()) as session:
        bindings = list(
            session.scalars(
                select(RoleBinding)
                .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
                .order_by(RoleBinding.name.asc())
            )
        )
        return jsonify({"count": len(bindings), "role_bindings": [serialize_role_binding(b) for b in bindings]})


@api_v1_bp.route("/role-bindings/<uuid:binding_id>", methods=["GET"])
def get_role_binding_api(binding_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        rb = session.scalar(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .where(RoleBinding.id == binding_id)
        )
        if not rb:
            raise NotFoundError("RoleBinding not found")
        return jsonify(serialize_role_binding(rb))


@api_v1_bp.route("/role-bindings", methods=["POST"])
def create_role_binding_api():
    body = json_body(required=True)
    name = (body.get("name") or "").strip()
    role_name = (body.get("role_name") or "").strip()
    subjects = body.get("subjects")
    if not isinstance(subjects, list):
        raise CorvusError("'subjects' must be a list of {kind, name} objects", status_code=400)
    with rls_session(_sf(), api_ctx()) as session:
        scope_node_id = _resolve_binding_scope_node_id(session, body)
        rb, created = create_or_update_role_binding(
            session,
            name=name,
            role_name=role_name,
            scope_node_id=scope_node_id,
            subjects=subjects,
            actor_id=api_ctx().subject_id,
            enforce_rbac=True,
        )
        rb_loaded = session.scalar(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .where(RoleBinding.id == rb.id)
        )
        assert rb_loaded is not None
        api_audit(
            "create" if created else "update",
            "roleBindings",
            resource_id=str(rb_loaded.id),
            resource_path=rb_loaded.name,
            details={"role": role_name, "scope_path": rb_loaded.scope_node.full_path if rb_loaded.scope_node else None},
        )
        return jsonify({"created": created, "role_binding": serialize_role_binding(rb_loaded)}), (201 if created else 200)


@api_v1_bp.route("/role-bindings/<uuid:binding_id>", methods=["PUT"])
def update_role_binding_api(binding_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        existing = session.scalar(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .where(RoleBinding.id == binding_id)
        )
        if not existing:
            raise NotFoundError("RoleBinding not found")
        role_name = (body.get("role_name") or existing.role.name).strip()
        subjects = body.get("subjects") if "subjects" in body else existing.subjects
        if not isinstance(subjects, list):
            raise CorvusError("'subjects' must be a list of {kind, name} objects", status_code=400)
        if "scope_node_id" in body or "scope_path" in body:
            scope_node_id = _resolve_binding_scope_node_id(session, body)
        else:
            scope_node_id = existing.scope_node_id

        rb = update_role_binding_by_id(
            session,
            binding_id=binding_id,
            role_name=role_name,
            scope_node_id=scope_node_id,
            subjects=subjects,
        )
        rb_loaded = session.scalar(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .where(RoleBinding.id == rb.id)
        )
        assert rb_loaded is not None
        api_audit("update", "roleBindings", resource_id=str(rb_loaded.id), resource_path=rb_loaded.name)
        return jsonify({"role_binding": serialize_role_binding(rb_loaded)})


@api_v1_bp.route("/role-bindings/<uuid:binding_id>", methods=["DELETE"])
def delete_role_binding_api(binding_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        rb = delete_role_binding(session, binding_id)
        api_audit("delete", "roleBindings", resource_id=str(rb.id), resource_path=rb.name)
        return jsonify({"deleted": True, "id": str(rb.id), "name": rb.name})


@api_v1_bp.route("/groups", methods=["GET"])
def list_groups_api():
    with rls_session(_sf(), api_ctx()) as session:
        groups = list(session.scalars(select(OidcGroup).order_by(OidcGroup.name.asc())))
        memberships = list(
            session.scalars(
                select(OidcGroupMembership)
                .options(joinedload(OidcGroupMembership.user))
                .order_by(OidcGroupMembership.group_name.asc(), OidcGroupMembership.user_subject_id.asc())
            )
        )
        by_group: dict[str, list[dict[str, Any]]] = {g.name: [] for g in groups}
        for m in memberships:
            if m.group_name in by_group:
                by_group[m.group_name].append(
                    {
                        "subject_id": m.user_subject_id,
                        "display_name": m.user.display_name if m.user else m.user_subject_id,
                        "email": m.user.email if m.user else "",
                        "synced_at": m.synced_at.isoformat() if m.synced_at else None,
                    }
                )
        items = [
            {
                "name": grp.name,
                "first_seen_at": grp.first_seen_at.isoformat() if grp.first_seen_at else None,
                "last_seen_at": grp.last_seen_at.isoformat() if grp.last_seen_at else None,
                "members": by_group.get(grp.name, []),
            }
            for grp in groups
        ]
        return jsonify({"count": len(items), "groups": items})
