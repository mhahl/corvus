from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
)
import structlog
from sqlalchemy import select, text
from sqlalchemy.orm import joinedload

from corvus.audit.logger import get_logger, write_audit_event
from corvus.auth.machine_token import AuthenticationError
from corvus.auth.oidc_proxy import (
    authenticate_oidc_proxy,
    get_client_ip,
    sync_oidc_identity_if_needed,
)
from corvus.crd.engine import export_directory_yaml, export_secret_redacted_yaml
from corvus.db.models import Node, Role, RoleBinding, Secret, SecretType, SecretVersion
from corvus.metrics.registry import record_auth_attempt
from corvus.settings import get_runtime_settings
from corvus.db.rls import RLSContext
from corvus.secrets.metadata import parse_metadata_form_json
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    NotFoundError,
    count_expiring_alerts,
    get_masked_secret_fields,
    has_permission,
    record_node_access,
)
from corvus.security.headers import CSRFError, validate_csrf_request

web_bp = Blueprint("web", __name__)
_log = get_logger("corvus.web")


def _is_htmx() -> bool:
    return request.headers.get("HX-Request", "").lower() == "true"


def _htmx_redirect(location: str):
    if _is_htmx():
        resp = Response("", status=200)
        resp.headers["HX-Redirect"] = location
        target = urlsplit(location)
        if target.fragment:
            current_raw = request.headers.get("HX-Current-URL", "")
            if not current_raw:
                resp.headers["HX-Refresh"] = "true"
            else:
                current = urlsplit(current_raw)
                if current.path == target.path and current.query == target.query:
                    resp.headers["HX-Refresh"] = "true"
        return resp
    return redirect(location)


def _htmx_form_error(message: str, status_code: int = 400):
    return render_template("partials/form_feedback.html", error_message=message), status_code


def _htmx_or_flash_error(message: str, fallback_location: str, status_code: int = 400):
    if _is_htmx():
        return _htmx_form_error(message, status_code=status_code)
    flash(message, "error")
    return redirect(fallback_location)


@web_bp.before_request
def authenticate_web_request():
    """Authenticate every Web UI route via oauth2-proxy headers and enforce CSRF on mutations."""
    cfg = current_app.extensions["corvus_config"]
    engine = current_app.extensions["corvus_engine"]
    source_ip = get_client_ip(request)

    try:
        g.rls_ctx = authenticate_oidc_proxy(request, cfg)
    except AuthenticationError as exc:
        record_auth_attempt(plane="web", method="oidc_proxy", result="deny")
        _log.warning(
            "web_auth_denied",
            path=request.path,
            source_ip=source_ip,
            reason=exc.message,
        )
        write_audit_event(
            engine,
            actor_type="user",
            actor_id="unauthenticated",
            action="auth_failure",
            resource_type="web_ui",
            resource_path=request.path,
            status="deny",
            source_ip=source_ip,
            details={"reason": exc.message},
        )
        return render_template("error.html", code=401, title="Authentication required", message=exc.message), 401

    record_auth_attempt(plane="web", method="oidc_proxy", result="allow")

    structlog.contextvars.bind_contextvars(
        actor_type=g.rls_ctx.subject_type,
        actor_id=g.rls_ctx.subject_id,
    )

    try:
        sync_oidc_identity_if_needed(
            engine,
            g.rls_ctx,
            email=request.headers.get("X-Forwarded-Email", "").strip(),
        )
    except Exception as exc:
        _log.warning(
            "oidc_identity_sync_failed",
            subject_id=g.rls_ctx.subject_id,
            error_type=type(exc).__name__,
            exc_info=True,
        )

    try:
        validate_csrf_request(request)
    except CSRFError as exc:
        record_auth_attempt(plane="web", method="csrf", result="deny")
        _log.warning(
            "web_csrf_denied",
            path=request.path,
            method=request.method,
            source_ip=source_ip,
            reason=exc.message,
        )
        write_audit_event(
            engine,
            actor_type=g.rls_ctx.subject_type,
            actor_id=g.rls_ctx.subject_id,
            actor_groups=g.rls_ctx.groups,
            action="csrf_failure",
            resource_type="web_ui",
            resource_path=request.path,
            status="deny",
            source_ip=source_ip,
            details={"reason": exc.message},
        )
        return render_template("error.html", code=403, title="Invalid CSRF token", message=exc.message), 403


def _has_any_permission(session, resource: str, verb: str) -> bool:
    return bool(
        session.execute(
            text("SELECT app.has_any_permission(:resource, :verb)"),
            {"resource": resource, "verb": verb},
        ).scalar_one()
    )


def _nav_permissions(session) -> dict[str, Any]:
    warning_days = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).expiry_warning_days
    expired_count, expiring_soon_count = count_expiring_alerts(session, warning_days=warning_days)
    return {
        "can_create_root_dir": has_permission(session, None, "directories", "create"),
        "can_create_root_secret": has_permission(session, None, "secrets", "create"),
        "can_create_any_dir": _has_any_permission(session, "directories", "create"),
        "can_create_any_secret": _has_any_permission(session, "secrets", "create"),
        "can_delete_any": _has_any_permission(session, "secrets", "delete")
        or _has_any_permission(session, "directories", "delete"),
        "can_purge_any": _has_any_permission(session, "secrets", "purge")
        or _has_any_permission(session, "directories", "purge"),
        "can_view_rbac": has_permission(session, None, "roles", "list")
        or has_permission(session, None, "roleBindings", "list"),
        "can_manage_secret_types": has_permission(session, None, "secretTypes", "create")
        or has_permission(session, None, "secretTypes", "update"),
        "can_view_machine_accounts": has_permission(session, None, "machineAccounts", "list"),
        "can_view_audit": has_permission(session, None, "auditLogs", "list")
        or has_permission(session, None, "auditLogs", "view_audit"),
        "can_view_trash": _has_any_permission(session, "secrets", "restore")
        or _has_any_permission(session, "secrets", "purge")
        or _has_any_permission(session, "directories", "restore")
        or _has_any_permission(session, "directories", "purge"),
        "expired_count": expired_count,
        "expiring_soon_count": expiring_soon_count,
        "expiring_alert_count": expired_count + expiring_soon_count,
    }


def _extract_secret_form_payload(form) -> dict[str, Any]:
    """Extract field_* inputs and optional kv_payload_json from Flask MultiDict."""
    raw_payload: dict[str, Any] = {}
    kv_raw = (form.get("kv_payload_json") or "").strip()
    if kv_raw:
        try:
            parsed_kv = json.loads(kv_raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid key-value payload JSON") from exc
        if not isinstance(parsed_kv, dict):
            raise ValueError("Key-value payload must be a JSON object")
        raw_payload.update(parsed_kv)
    for key in form.keys():
        if key.startswith("field_"):
            vals = form.getlist(key)
            raw_payload[key[6:]] = vals[-1] if vals else ""
    return raw_payload


def _extract_metadata_form(form) -> tuple[bool, dict[str, str]]:
    """Extract and validate custom_metadata_json from a form submission if present."""
    if "custom_metadata_json" not in form:
        return False, {}
    return True, parse_metadata_form_json(form.get("custom_metadata_json"))


def _join_yaml_docs(parts: list[str]) -> str:
    cleaned = [p.strip() for p in parts if p and p.strip()]
    return "\n---\n".join(cleaned)


def _ctx() -> RLSContext:
    return g.rls_ctx


def _audit(
    action: str,
    resource_type: str,
    *,
    resource_id: str | None = None,
    resource_path: str | None = None,
    status: str = "allow",
    details: dict[str, Any] | None = None,
) -> None:
    ctx = _ctx()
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
        details=details,
    )


def _load_node_detail_context(session, node_id: uuid.UUID) -> dict[str, Any]:
    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.id == node_id, Node.deleted_at.is_(None))
    )
    if not node:
        raise NotFoundError("Node not found or access denied")

    breadcrumbs: list[Node] = []
    curr = node
    while curr is not None:
        breadcrumbs.append(curr)
        curr = session.get(Node, curr.parent_id) if curr.parent_id else None
    breadcrumbs.reverse()

    all_dirs = list(
        session.scalars(
            select(Node)
            .where(Node.node_type == "directory", Node.deleted_at.is_(None))
            .order_by(Node.full_path.asc())
        )
    )
    secret_types = list(session.scalars(select(SecretType).order_by(SecretType.display_name.asc())))
    default_secret_schema = (
        SecretTypeSchemaSpec.model_validate(secret_types[0].schema_spec) if secret_types else None
    )

    if node.node_type == "directory":
        record_node_access(session, node.id)
        is_traversal_only = not (
            has_permission(session, node.ancestor_ltree, "directories", "get")
            or has_permission(session, node.ancestor_ltree, "directories", "list")
        )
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
                .options(joinedload(RoleBinding.role))
                .where(RoleBinding.scope_node_id == node.id)
                .order_by(RoleBinding.name.asc())
            )
        )
        roles = list(session.scalars(select(Role).order_by(Role.name.asc())))
        return {
            "selected_node": node,
            "is_traversal_only": is_traversal_only,
            "breadcrumbs": breadcrumbs,
            "children": children,
            "all_dirs": all_dirs,
            "secret_types": secret_types,
            "default_secret_schema": default_secret_schema,
            "bindings": bindings,
            "roles": roles,
            "yaml_preview": export_directory_yaml(node),
            "perms": SimpleNamespace(
                create_dir=has_permission(session, node.ancestor_ltree, "directories", "create"),
                create_secret=has_permission(session, node.ancestor_ltree, "secrets", "create"),
                update=has_permission(session, node.ancestor_ltree, "directories", "update"),
                delete=has_permission(session, node.ancestor_ltree, "directories", "delete"),
                update_secret=has_permission(session, node.ancestor_ltree, "secrets", "update"),
                delete_secret=has_permission(session, node.ancestor_ltree, "secrets", "delete"),
                manage_rbac=has_permission(session, node.ancestor_ltree, "roleBindings", "create"),
                delete_binding=has_permission(session, node.ancestor_ltree, "roleBindings", "delete"),
                yaml_editable=has_permission(session, node.ancestor_ltree, "directories", "update")
                or has_permission(session, node.ancestor_ltree, "roleBindings", "create"),
            ),
        }

    assert node.secret is not None
    record_node_access(session, node.id)
    can_reveal = has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value")
    fields = get_masked_secret_fields(node.secret.secret_type, node.secret.non_sensitive_meta)
    edit_schema = SecretTypeSchemaSpec.model_validate(node.secret.secret_type.schema_spec)
    edit_non_sensitive_values = {
        f["id"]: f["value"] for f in fields if not f["secret"] and f["value"] is not None
    }
    edit_kv_keys = list((node.secret.non_sensitive_meta or {}).get("kv_keys") or [])
    versions: list[SecretVersion] = []
    if can_reveal:
        versions = list(
            session.scalars(
                select(SecretVersion)
                .where(SecretVersion.node_id == node.id)
                .order_by(SecretVersion.version.desc())
            )
        )

    return {
        "selected_node": node,
        "secret": node.secret,
        "secret_type": node.secret.secret_type,
        "edit_schema": edit_schema,
        "edit_non_sensitive_values": edit_non_sensitive_values,
        "edit_kv_keys": edit_kv_keys,
        "fields": fields,
        "versions": versions,
        "breadcrumbs": breadcrumbs,
        "all_dirs": all_dirs,
        "secret_types": secret_types,
        "default_secret_schema": default_secret_schema,
        "yaml_preview": export_secret_redacted_yaml(node, node.secret),
        "perms": SimpleNamespace(
            reveal=can_reveal,
            update=has_permission(session, node.ancestor_ltree, "secrets", "update"),
            delete=has_permission(session, node.ancestor_ltree, "secrets", "delete"),
            duplicate=can_reveal and _has_any_permission(session, "secrets", "create"),
        ),
    }
