"""External REST API v1 (/api/v1/*) blueprint with strict Bearer auth, JSON serializers, and audit helpers."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import structlog
from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import select
from sqlalchemy.orm import Session
from werkzeug.exceptions import HTTPException

from corvus.audit.logger import get_logger, write_audit_event
from corvus.auth.api_auth import authenticate_api_bearer
from corvus.auth.machine_token import AuthenticationError
from corvus.auth.oidc_proxy import get_client_ip
from corvus.db.models import (
    AuditLog,
    MachineAccount,
    Node,
    PersonalAccessToken,
    Role,
    RoleBinding,
    Secret,
    SecretType,
    SecretVersion,
)
from corvus.db.rls import RLSContext
from corvus.metrics.registry import record_auth_attempt
from corvus.secrets.expiry import evaluate_expiry
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    ensure_directory_hierarchy,
    get_masked_secret_fields,
    normalize_path,
)

api_v1_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")
_log = get_logger("corvus.api_v1")


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def api_ctx() -> RLSContext:
    return g.rls_ctx


def api_auth_method() -> str:
    return getattr(g, "api_auth_method", "unknown")


def api_token_prefix() -> str:
    return getattr(g, "api_token_prefix", "")


def api_audit(
    action: str,
    resource_type: str,
    *,
    resource_id: str | None = None,
    resource_path: str | None = None,
    status: str = "allow",
    details: dict[str, Any] | None = None,
) -> None:
    ctx = api_ctx()
    merged = {
        "source": "api_v1",
        "auth_method": api_auth_method(),
        "token_prefix": api_token_prefix(),
    }
    if details:
        merged.update(details)
    write_audit_event(
        current_app.extensions["corvus_engine"],
        actor_type=ctx.subject_type,
        actor_id=ctx.subject_id,
        actor_groups=ctx.groups,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_path=resource_path,
        status=status,
        source_ip=ctx.source_ip,
        details=merged,
    )


def json_body(*, required: bool = False) -> dict[str, Any]:
    raw = request.get_json(silent=True)
    if raw is None and request.get_data(cache=True, as_text=True).strip():
        raw = request.get_json(force=True, silent=True)
    if raw is None:
        if required:
            raise CorvusError("Expected a JSON object request body", status_code=400)
        return {}
    if not isinstance(raw, dict):
        raise CorvusError("JSON request body must be an object", status_code=400)
    return raw


def parse_bool_param(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def parse_uuid_param(raw: Any, label: str = "id") -> uuid.UUID:
    try:
        return uuid.UUID(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise CorvusError(f"Invalid UUID for '{label}'", status_code=400) from exc


def resolve_parent_dir(
    session: Session,
    *,
    parent_id_raw: Any = None,
    parent_path_raw: Any = None,
    create_parents: bool = False,
    created_by: str = "",
) -> uuid.UUID | None:
    """Resolve optional parent_id or parent_path to a directory UUID (or None for root)."""
    if parent_id_raw not in (None, ""):
        return parse_uuid_param(parent_id_raw, "parent_id")
    if parent_path_raw not in (None, ""):
        clean = normalize_path(str(parent_path_raw))
        if clean == "/":
            return None
        parent = session.scalar(
            select(Node).where(
                Node.full_path == clean,
                Node.node_type == "directory",
                Node.deleted_at.is_(None),
            )
        )
        if parent:
            return parent.id
        if create_parents:
            node, _ = ensure_directory_hierarchy(session, clean, created_by=created_by)
            return node.id
        raise NotFoundError(f"Parent directory '{clean}' not found")
    return None


def serialize_directory(node: Node) -> dict[str, Any]:
    return {
        "id": str(node.id),
        "parent_id": str(node.parent_id) if node.parent_id else None,
        "name": node.name,
        "node_type": node.node_type,
        "path": node.full_path,
        "created_by": node.created_by,
        "created_at": _iso(node.created_at),
        "updated_at": _iso(node.updated_at),
        "last_accessed_at": _iso(node.last_accessed_at),
    }


def serialize_secret(
    node: Node,
    secret: Secret,
    *,
    warning_days: int = 30,
    include_fields: bool = True,
    data: dict[str, Any] | None = None,
    version_returned: int | None = None,
) -> dict[str, Any]:
    exp = evaluate_expiry(secret.expires_at, warning_days=warning_days)
    out: dict[str, Any] = {
        "id": str(node.id),
        "parent_id": str(node.parent_id) if node.parent_id else None,
        "name": node.name,
        "path": node.full_path,
        "secret_type": secret.secret_type.name if secret.secret_type else None,
        "secret_type_id": str(secret.secret_type_id),
        "secret_type_display_name": secret.secret_type.display_name if secret.secret_type else None,
        "current_version": secret.current_version,
        "labels": dict(secret.custom_metadata or {}),
        "non_sensitive_meta": dict(secret.non_sensitive_meta or {}),
        "expires_at": exp.isoformat,
        "expiry_status": exp.status,
        "expired": exp.is_expired,
        "days_remaining": exp.days_remaining,
        "created_by": node.created_by,
        "created_at": _iso(node.created_at),
        "updated_at": _iso(node.updated_at),
        "last_accessed_at": _iso(node.last_accessed_at),
    }
    if include_fields and secret.secret_type is not None:
        out["fields"] = get_masked_secret_fields(secret.secret_type, secret.non_sensitive_meta or {})
    if data is not None:
        out["version"] = version_returned if version_returned is not None else secret.current_version
        out["data"] = data
    return out


def serialize_version(sv: SecretVersion) -> dict[str, Any]:
    return {
        "id": str(sv.id),
        "node_id": str(sv.node_id),
        "version": sv.version,
        "key_version": sv.key_version,
        "change_note": sv.change_note,
        "created_by": sv.created_by,
        "created_at": _iso(sv.created_at),
    }


def serialize_secret_type(st: SecretType) -> dict[str, Any]:
    return {
        "id": str(st.id),
        "name": st.name,
        "display_name": st.display_name,
        "description": st.description,
        "is_builtin": st.is_builtin,
        "schema_spec": st.schema_spec,
        "created_by": st.created_by,
        "created_at": _iso(st.created_at),
        "updated_at": _iso(st.updated_at),
    }


def serialize_role(role: Role) -> dict[str, Any]:
    return {
        "id": str(role.id),
        "name": role.name,
        "scope": role.scope,
        "description": role.description,
        "rules": role.rules,
        "is_builtin": role.is_builtin,
        "created_by": role.created_by,
        "created_at": _iso(role.created_at),
        "updated_at": _iso(role.updated_at),
    }


def serialize_role_binding(rb: RoleBinding) -> dict[str, Any]:
    return {
        "id": str(rb.id),
        "name": rb.name,
        "role_id": str(rb.role_id),
        "role_name": rb.role.name if rb.role else None,
        "role_scope": rb.role.scope if rb.role else None,
        "scope_node_id": str(rb.scope_node_id) if rb.scope_node_id else None,
        "scope_path": rb.scope_node.full_path if rb.scope_node else None,
        "subjects": rb.subjects,
        "is_builtin": rb.is_builtin,
        "created_by": rb.created_by,
        "created_at": _iso(rb.created_at),
        "updated_at": _iso(rb.updated_at),
    }


def serialize_machine_account(ma: MachineAccount) -> dict[str, Any]:
    return {
        "id": str(ma.id),
        "name": ma.name,
        "description": ma.description,
        "token_prefix": ma.token_prefix,
        "enabled": ma.enabled,
        "expires_at": _iso(ma.expires_at),
        "last_used_at": _iso(ma.last_used_at),
        "created_by": ma.created_by,
        "created_at": _iso(ma.created_at),
    }


def serialize_pat(pat: PersonalAccessToken) -> dict[str, Any]:
    return {
        "id": str(pat.id),
        "user_subject_id": pat.user_subject_id,
        "name": pat.name,
        "description": pat.description,
        "token_prefix": pat.token_prefix,
        "expires_at": _iso(pat.expires_at),
        "revoked_at": _iso(pat.revoked_at),
        "last_used_at": _iso(pat.last_used_at),
        "created_at": _iso(pat.created_at),
    }


def serialize_audit_log(row: AuditLog) -> dict[str, Any]:
    return {
        "id": row.id,
        "timestamp": _iso(row.timestamp),
        "actor_type": row.actor_type,
        "actor_id": row.actor_id,
        "actor_groups": row.actor_groups,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "resource_path": row.resource_path,
        "status": row.status,
        "source_ip": row.source_ip,
        "details": row.details,
    }


_MACHINE_ACCOUNT_WRITE_ENDPOINTS = frozenset(
    {
        "api_v1.create_directory_api",
        "api_v1.patch_directory_by_path",
        "api_v1.patch_directory_by_id",
        "api_v1.delete_directory_by_path",
        "api_v1.delete_directory_by_id",
        "api_v1.create_secret_api",
        "api_v1.put_secret_by_path",
        "api_v1.put_secret_by_id",
        "api_v1.patch_secret_by_path",
        "api_v1.patch_secret_by_id",
        "api_v1.put_secret_metadata_by_path",
        "api_v1.put_secret_metadata_by_id",
        "api_v1.put_secret_expiry_by_path",
        "api_v1.put_secret_expiry_by_id",
        "api_v1.delete_secret_by_path",
        "api_v1.delete_secret_by_id",
        "api_v1.duplicate_secret_by_path",
        "api_v1.duplicate_secret_by_id",
        "api_v1.restore_secret_version_api",
    }
)


@api_v1_bp.before_request
def authenticate_api_v1_request():
    """Enforce strict Bearer token authentication for all /api/v1/* routes (except OpenAPI and device auth)."""
    if request.endpoint == "api_v1.openapi_spec" and request.method == "GET":
        return None
    if request.endpoint in {"api_v1.device_auth_start", "api_v1.device_auth_token"} and request.method == "POST":
        return None

    engine = current_app.extensions["corvus_engine"]
    source_ip = get_client_ip(request)
    try:
        ctx, method, prefix = authenticate_api_bearer(request, engine)
    except AuthenticationError as exc:
        raw_auth = request.headers.get("Authorization", "").strip()
        raw_tok = raw_auth[7:].strip() if raw_auth.startswith("Bearer ") else ""
        if raw_tok.startswith("corvus_pat_"):
            attempted_method = "pat"
        elif raw_tok.startswith("corvus_ma_"):
            attempted_method = "machine_account"
        else:
            attempted_method = "unknown"
        record_auth_attempt(plane="api_v1", method=attempted_method, result="deny")
        write_audit_event(
            engine,
            actor_type="api_client",
            actor_id="unauthenticated",
            action="auth_failure",
            resource_type="api_v1",
            resource_path=request.path,
            status="deny",
            source_ip=source_ip,
            details={"reason": exc.message, "method": request.method},
        )
        return jsonify({"error": exc.message, "status": 401}), 401

    record_auth_attempt(plane="api_v1", method=method, result="allow")

    if method == "machine_account" and request.method not in {"GET", "HEAD", "OPTIONS"}:
        allowed_write = (
            request.method in {"POST", "PUT", "PATCH", "DELETE"}
            and request.endpoint in _MACHINE_ACCOUNT_WRITE_ENDPOINTS
        )
        if not allowed_write:
            write_audit_event(
                engine,
                actor_type=ctx.subject_type,
                actor_id=ctx.subject_id,
                actor_groups=ctx.groups,
                action="api_write_denied",
                resource_type="api_v1",
                resource_path=request.path,
                status="deny",
                source_ip=source_ip,
                details={
                    "source": "api_v1",
                    "auth_method": method,
                    "token_prefix": prefix,
                    "method": request.method,
                    "reason": "Machine accounts cannot perform this mutation",
                },
            )
            return (
                jsonify(
                    {
                        "error": (
                            "Machine accounts cannot perform this mutation; use a Personal Access Token "
                            "(corvus_pat_...) or a permitted vault write endpoint"
                        ),
                        "status": 403,
                    }
                ),
                403,
            )

    g.rls_ctx = ctx
    g.api_auth_method = method
    g.api_token_prefix = prefix
    structlog.contextvars.bind_contextvars(
        actor_type=ctx.subject_type,
        actor_id=ctx.subject_id,
        auth_method=method,
        token_prefix=prefix,
    )
    return None


@api_v1_bp.errorhandler(CorvusError)
def _handle_corvus_error(exc: CorvusError):
    _log.debug("api_corvus_error", path=request.path, status=exc.status_code, error=exc.message)
    return jsonify({"error": exc.message, "status": exc.status_code}), exc.status_code


@api_v1_bp.errorhandler(ValueError)
def _handle_value_error(exc: ValueError):
    _log.debug("api_value_error", path=request.path, status=400, error=str(exc))
    return jsonify({"error": str(exc), "status": 400}), 400


@api_v1_bp.errorhandler(HTTPException)
def _handle_http_error(exc: HTTPException):
    code = exc.code or 500
    _log.debug("api_http_error", path=request.path, status=code, error=exc.description)
    return jsonify({"error": exc.description or "Request error", "status": code}), code


# Register route submodules on api_v1_bp
from corvus.api.v1 import admin as _admin_routes  # noqa: E402, F401
from corvus.api.v1 import auth_device as _auth_device_routes  # noqa: E402, F401
from corvus.api.v1 import openapi as _openapi_routes  # noqa: E402, F401
from corvus.api.v1 import vault as _vault_routes  # noqa: E402, F401
