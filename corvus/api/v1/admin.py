"""External REST API v1 routes: secret types, RBAC, groups, machine accounts, PATs, audit, YAML, ESO test."""
from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import Response, current_app, jsonify, request
from sqlalchemy import func, select, text
from sqlalchemy.orm import joinedload

from corvus.api.v1 import (
    api_audit,
    api_ctx,
    api_v1_bp,
    json_body,
    parse_bool_param,
    parse_uuid_param,
    serialize_audit_log,
    serialize_machine_account,
    serialize_pat,
    serialize_role,
    serialize_role_binding,
    serialize_secret_type,
)
from corvus.auth.machine_token import generate_machine_token
from corvus.auth.personal_token import generate_personal_token
from corvus.crd.engine import apply_yaml_documents, export_all_config_yaml
from corvus.db.models import (
    AuditLog,
    MachineAccount,
    Node,
    OidcGroup,
    OidcGroupMembership,
    PersonalAccessToken,
    Role,
    RoleBinding,
    Secret,
    SecretType,
)
from corvus.db.rls import rls_session
from corvus.eso.service import simulate_eso_access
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


# =============================================================================
# Secret Types
# =============================================================================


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


# =============================================================================
# RBAC: Roles & RoleBindings
# =============================================================================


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


# =============================================================================
# Synced OIDC Groups
# =============================================================================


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


# =============================================================================
# Machine Accounts
# =============================================================================


@api_v1_bp.route("/machine-accounts", methods=["GET"])
def list_machine_accounts_api():
    with rls_session(_sf(), api_ctx()) as session:
        accounts = list(session.scalars(select(MachineAccount).order_by(MachineAccount.name.asc())))
        return jsonify({"count": len(accounts), "machine_accounts": [serialize_machine_account(a) for a in accounts]})


@api_v1_bp.route("/machine-accounts/<uuid:ma_id>", methods=["GET"])
def get_machine_account_api(ma_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        ma = session.get(MachineAccount, ma_id)
        if not ma:
            raise NotFoundError("MachineAccount not found")
        return jsonify(serialize_machine_account(ma))


@api_v1_bp.route("/machine-accounts", methods=["POST"])
def create_machine_account_api():
    body = json_body(required=True)
    name = (body.get("name") or "").strip()
    description = (body.get("description") or "").strip()
    if not name or not _NAME_RE.match(name):
        raise CorvusError("Valid 'name' is required (alphanumeric, '.', '_', '-', max 128 chars)", status_code=400)
    expires_at = None
    if body.get("expires_days") not in (None, ""):
        days = int(body["expires_days"])
        if days < 1:
            raise CorvusError("'expires_days' must be a positive integer", status_code=400)
        expires_at = datetime.now(timezone.utc) + timedelta(days=days)

    full_token, prefix, token_hash = generate_machine_token()
    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "machineAccounts", "create"):
            raise PermissionDeniedError("Not permitted to create MachineAccounts")
        if session.scalar(select(MachineAccount).where(MachineAccount.name == name)):
            raise CorvusError(f"MachineAccount '{name}' already exists", status_code=409)
        ma = MachineAccount(
            name=name,
            description=description,
            token_prefix=prefix,
            token_hash=token_hash,
            expires_at=expires_at,
            enabled=parse_bool_param(body.get("enabled"), default=True),
            created_by=api_ctx().subject_id,
        )
        session.add(ma)
        session.flush()
        api_audit("create", "machineAccounts", resource_id=str(ma.id), resource_path=ma.name)
        return jsonify({"machine_account": serialize_machine_account(ma), "token": full_token}), 201


@api_v1_bp.route("/machine-accounts/<uuid:ma_id>", methods=["PATCH"])
def patch_machine_account_api(ma_id: uuid.UUID):
    body = json_body(required=True)
    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "machineAccounts", "update"):
            raise PermissionDeniedError("Not permitted to update MachineAccounts")
        ma = session.get(MachineAccount, ma_id)
        if not ma:
            raise NotFoundError("MachineAccount not found")
        if "description" in body:
            ma.description = str(body.get("description") or "").strip()
        if "enabled" in body:
            ma.enabled = parse_bool_param(body.get("enabled"), default=ma.enabled)
        session.flush()
        api_audit(
            "update",
            "machineAccounts",
            resource_id=str(ma.id),
            resource_path=ma.name,
            details={"enabled": ma.enabled},
        )
        return jsonify({"machine_account": serialize_machine_account(ma)})


@api_v1_bp.route("/machine-accounts/<uuid:ma_id>/rotate", methods=["POST"])
def rotate_machine_account_api(ma_id: uuid.UUID):
    body = json_body(required=False)
    expires_at = None
    if body.get("expires_days") not in (None, ""):
        days = int(body["expires_days"])
        if days < 1:
            raise CorvusError("'expires_days' must be a positive integer", status_code=400)
        expires_at = datetime.now(timezone.utc) + timedelta(days=days)

    full_token, prefix, token_hash = generate_machine_token()
    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "machineAccounts", "update"):
            raise PermissionDeniedError("Not permitted to rotate MachineAccount tokens")
        ma = session.get(MachineAccount, ma_id)
        if not ma:
            raise NotFoundError("MachineAccount not found")
        session.execute(
            text(
                """
                UPDATE machine_accounts
                SET token_prefix = :prefix, token_hash = :hash, expires_at = :expires_at
                WHERE id = :id
                """
            ),
            {"prefix": prefix, "hash": token_hash, "expires_at": expires_at, "id": ma.id},
        )
        session.flush()
        session.expire(ma)
        ma_refreshed = session.get(MachineAccount, ma_id)
        assert ma_refreshed is not None
        api_audit("rotate_token", "machineAccounts", resource_id=str(ma_refreshed.id), resource_path=ma_refreshed.name)
        return jsonify({"machine_account": serialize_machine_account(ma_refreshed), "token": full_token})


@api_v1_bp.route("/machine-accounts/<uuid:ma_id>", methods=["DELETE"])
def delete_machine_account_api(ma_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        if not has_permission(session, None, "machineAccounts", "delete"):
            raise PermissionDeniedError("Not permitted to delete MachineAccounts")
        ma = session.get(MachineAccount, ma_id)
        if not ma:
            raise NotFoundError("MachineAccount not found")
        name = ma.name
        session.delete(ma)
        session.flush()
        api_audit("delete", "machineAccounts", resource_id=str(ma_id), resource_path=name)
        return jsonify({"deleted": True, "id": str(ma_id), "name": name})


# =============================================================================
# Personal Access Tokens (User PATs)
# =============================================================================


@api_v1_bp.route("/tokens", methods=["GET"])
def list_pats_api():
    include_revoked = parse_bool_param(request.args.get("include_revoked"), default=False)
    with rls_session(_sf(), api_ctx()) as session:
        stmt = select(PersonalAccessToken).order_by(PersonalAccessToken.created_at.desc())
        if not include_revoked:
            stmt = stmt.where(PersonalAccessToken.revoked_at.is_(None))
        pats = list(session.scalars(stmt))
        return jsonify({"count": len(pats), "tokens": [serialize_pat(p) for p in pats]})


@api_v1_bp.route("/tokens", methods=["POST"])
def create_pat_api():
    ctx = api_ctx()
    if ctx.subject_type != "user":
        raise PermissionDeniedError("Only human user identities can mint personal access tokens")
    body = json_body(required=True)
    name = (body.get("name") or "").strip()
    description = (body.get("description") or "").strip()[:500]
    if not name or not _NAME_RE.match(name):
        raise CorvusError("Valid 'name' is required (alphanumeric, '.', '_', '-', max 128 chars)", status_code=400)

    expires_at = None
    if "expires_days" in body:
        raw_days = body.get("expires_days")
        if raw_days not in (None, ""):
            days = int(raw_days)
            if days < 1:
                raise CorvusError("'expires_days' must be a positive integer", status_code=400)
            expires_at = datetime.now(timezone.utc) + timedelta(days=days)
    else:
        expires_at = datetime.now(timezone.utc) + timedelta(days=90)

    full_token, prefix, token_hash = generate_personal_token()
    with rls_session(_sf(), ctx) as session:
        existing = session.scalar(
            select(PersonalAccessToken).where(
                PersonalAccessToken.user_subject_id == ctx.subject_id,
                PersonalAccessToken.name == name,
                PersonalAccessToken.revoked_at.is_(None),
            )
        )
        if existing:
            raise CorvusError(f"Active personal access token '{name}' already exists", status_code=409)
        pat = PersonalAccessToken(
            user_subject_id=ctx.subject_id,
            name=name,
            description=description,
            token_prefix=prefix,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        session.add(pat)
        session.flush()
        api_audit(
            "create",
            "personalAccessTokens",
            resource_id=str(pat.id),
            resource_path=pat.name,
            details={"expires_at": expires_at.isoformat() if expires_at else None},
        )
        return jsonify({"personal_access_token": serialize_pat(pat), "token": full_token}), 201


@api_v1_bp.route("/tokens/<uuid:pat_id>", methods=["DELETE"])
def revoke_pat_api(pat_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        pat = session.get(PersonalAccessToken, pat_id)
        if not pat:
            raise NotFoundError("Personal access token not found or access denied")
        if pat.revoked_at is None:
            pat.revoked_at = datetime.now(timezone.utc)
            session.flush()
        api_audit(
            "revoke",
            "personalAccessTokens",
            resource_id=str(pat.id),
            resource_path=pat.name,
            details={"owner": pat.user_subject_id},
        )
        return jsonify({"revoked": True, "personal_access_token": serialize_pat(pat)})


# =============================================================================
# Audit Logs
# =============================================================================


@api_v1_bp.route("/audit", methods=["GET"])
def list_audit_api():
    action = (request.args.get("action") or "").strip()
    actor = (request.args.get("actor") or "").strip()
    status = (request.args.get("status") or "").strip()
    path_q = (request.args.get("path") or "").strip()
    date_from = (request.args.get("date_from") or "").strip()
    date_to = (request.args.get("date_to") or "").strip()
    fmt = (request.args.get("format") or "json").strip().lower()
    try:
        page = max(1, int(request.args.get("page", "1")))
        per_page = max(1, min(500, int(request.args.get("per_page", "50"))))
    except ValueError:
        raise CorvusError("Invalid 'page' or 'per_page' parameter", status_code=400)

    with rls_session(_sf(), api_ctx()) as session:
        if not (
            has_permission(session, None, "auditLogs", "list")
            or has_permission(session, None, "auditLogs", "view_audit")
        ):
            raise PermissionDeniedError("Missing auditLogs:list permission")

        stmt = select(AuditLog)
        if action:
            stmt = stmt.where(AuditLog.action == action)
        if actor:
            stmt = stmt.where(AuditLog.actor_id.ilike(f"%{actor}%"))
        if status:
            stmt = stmt.where(AuditLog.status == status)
        if path_q:
            stmt = stmt.where(AuditLog.resource_path.ilike(f"%{path_q}%"))
        if date_from:
            dt_from = datetime.strptime(date_from, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            stmt = stmt.where(AuditLog.timestamp >= dt_from)
        if date_to:
            dt_to = datetime.strptime(date_to, "%Y-%m-%d").replace(tzinfo=timezone.utc) + timedelta(days=1)
            stmt = stmt.where(AuditLog.timestamp < dt_to)

        total = int(session.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        rows = list(
            session.scalars(
                stmt.order_by(AuditLog.id.desc()).offset((page - 1) * per_page).limit(per_page)
            )
        )

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["id", "timestamp", "actor_type", "actor_id", "action", "resource_type", "resource_path", "status", "source_ip", "details"]
            )
            for r in rows:
                writer.writerow(
                    [
                        r.id,
                        r.timestamp.isoformat() if r.timestamp else "",
                        r.actor_type,
                        r.actor_id,
                        r.action,
                        r.resource_type,
                        r.resource_path or "",
                        r.status,
                        r.source_ip or "",
                        json.dumps(r.details or {}),
                    ]
                )
            return Response(buf.getvalue(), mimetype="text/csv")

        return jsonify(
            {
                "total": total,
                "page": page,
                "per_page": per_page,
                "items": [serialize_audit_log(r) for r in rows],
            }
        )


# =============================================================================
# Declarative Configuration YAML
# =============================================================================


@api_v1_bp.route("/yaml", methods=["GET"])
def export_yaml_api():
    with rls_session(_sf(), api_ctx()) as session:
        exported = export_all_config_yaml(session)
        if (request.args.get("format") or "").strip().lower() == "raw" or "yaml" in (request.headers.get("Accept") or ""):
            return Response(exported, mimetype="application/yaml")
        return jsonify({"yaml": exported})


@api_v1_bp.route("/yaml", methods=["POST"])
def apply_yaml_api():
    if request.is_json:
        body = json_body(required=True)
        yaml_text = str(body.get("yaml") or "")
        dry_run = parse_bool_param(body.get("dry_run"), default=parse_bool_param(request.args.get("dry_run"), default=False))
    else:
        yaml_text = request.get_data(as_text=True)
        dry_run = parse_bool_param(request.args.get("dry_run"), default=False)

    if not yaml_text.strip():
        raise CorvusError("YAML payload is required", status_code=400)

    with rls_session(_sf(), api_ctx()) as session:
        results = apply_yaml_documents(
            session,
            yaml_text,
            actor_id=api_ctx().subject_id,
            dry_run=dry_run,
            is_seeder=False,
        )
        api_audit(
            "yaml_dry_run" if dry_run else "yaml_apply",
            "config",
            details={"resources": [f"{r.kind}/{r.name}:{r.action}" for r in results]},
        )
        return jsonify(
            {
                "dry_run": dry_run,
                "count": len(results),
                "results": [
                    {"kind": r.kind, "name": r.name, "action": r.action, "dry_run": r.dry_run}
                    for r in results
                ],
            }
        )


# =============================================================================
# ESO Access Simulation
# =============================================================================


@api_v1_bp.route("/eso/test", methods=["POST"])
def eso_test_api():
    body = json_body(required=True)
    ma_id = parse_uuid_param(body.get("machine_account_id"), "machine_account_id")
    mode = (body.get("mode") or "path").strip().lower()
    path = (body.get("path") or "").strip() or None
    prefix = (body.get("prefix") or "").strip() or None
    selector = (body.get("selector") or "").strip() or None
    warning_days = current_app.extensions["corvus_config"].expiry_warning_days

    with rls_session(_sf(), api_ctx()) as caller_session:
        res = simulate_eso_access(
            _sf(),
            caller_session=caller_session,
            ma_id=ma_id,
            mode=mode,
            path=path,
            prefix=prefix,
            selector=selector,
            warning_days=warning_days,
        )
        api_audit(
            "eso_access_test",
            "machineAccounts",
            resource_id=str(ma_id),
            resource_path=res["account_name"],
            status="allow" if res["ok"] else "deny",
            details={
                "mode": res["mode"],
                "target": res["target"],
                "selector": res["selector"],
                "http_status": res["http_status"],
                "total_matched": res["total_matched_count"],
            },
        )
        resolved_out = [
            {
                "path": item["path"],
                "type": item["type"],
                "version": item["version"],
                "expires_at": item["expiry"].isoformat,
                "expiry_status": item["expiry"].status,
                "labels": item["labels"],
                "field_ids": item["field_ids"],
                "flat_keys": item["flat_keys"],
            }
            for item in res["resolved_secrets"]
        ]
        return jsonify(
            {
                "http_status": res["http_status"],
                "ok": res["ok"],
                "account_name": res["account_name"],
                "mode": res["mode"],
                "target": res["target"],
                "selector": res["selector"],
                "message": res["message"],
                "remediation": res["remediation"],
                "total_matched_count": res["total_matched_count"],
                "hidden_by_caller_rls_count": res["hidden_by_caller_rls_count"],
                "resolved_secrets": resolved_out,
            }
        )
