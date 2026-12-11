from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy import func, select, text
from sqlalchemy.orm import joinedload

from corvus.audit.logger import write_audit_event
from corvus.auth.machine_token import AuthenticationError, generate_machine_token
from corvus.auth.personal_token import generate_personal_token
from corvus.auth.oidc_proxy import (
    authenticate_oidc_proxy,
    get_client_ip,
    sync_oidc_identity_if_needed,
)
from corvus.crd.engine import (
    apply_secret_yaml,
    apply_yaml_documents,
    export_all_config_yaml,
    export_directory_yaml,
    export_machine_account_yaml,
    export_role_binding_yaml,
    export_role_yaml,
    export_secret_redacted_yaml,
    export_secret_type_yaml,
    export_secret_unredacted_yaml,
)
from corvus.db.models import (
    AuditLog,
    MachineAccount,
    Node,
    OidcGroup,
    OidcGroupMembership,
    OidcUser,
    PersonalAccessToken,
    Role,
    RoleBinding,
    Secret,
    SecretType,
    SecretVersion,
)
from corvus.db.rls import RLSContext, rls_session
from corvus.eso.manifests import (
    ESOWizardOptions,
    VALID_REFRESH_INTERVALS,
    parse_allowed_namespaces,
    render_default_secret_store_yaml,
    render_eso_manifests,
    render_single_secret_external_secret_yaml,
    sanitize_k8s_name,
)
from corvus.eso.service import (
    list_eso_integrations,
    list_eso_readable_roles,
    provision_eso_wizard,
    simulate_eso_access,
)
from corvus.rbac.service import (
    ALL_RESOURCES,
    ALL_VERBS,
    create_or_update_role,
    create_or_update_role_binding,
    delete_role,
    delete_role_binding,
    update_role_binding_by_id,
    update_role_by_id,
)
from corvus.secrets.expiry import evaluate_expiry, parse_expiry_input
from corvus.secrets.metadata import (
    diff_custom_metadata,
    has_metadata_diff,
    parse_metadata_form_json,
)
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    build_accessible_tree,
    count_expiring_alerts,
    create_directory,
    create_secret,
    decrypt_secret_version,
    diff_secret_versions,
    get_masked_secret_fields,
    has_permission,
    list_expiring_secrets,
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
from corvus.security.headers import CSRFError, validate_csrf_request

web_bp = Blueprint("web", __name__)


def _is_htmx() -> bool:
    return request.headers.get("HX-Request", "").lower() == "true"


@web_bp.before_request
def authenticate_web_request():
    """Authenticate every Web UI route via oauth2-proxy headers and enforce CSRF on mutations."""
    cfg = current_app.extensions["corvus_config"]
    engine = current_app.extensions["corvus_engine"]
    source_ip = get_client_ip(request)

    try:
        g.rls_ctx = authenticate_oidc_proxy(request, cfg)
    except AuthenticationError as exc:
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

    try:
        sync_oidc_identity_if_needed(
            engine,
            g.rls_ctx,
            email=request.headers.get("X-Forwarded-Email", "").strip(),
        )
    except Exception:
        pass

    try:
        validate_csrf_request(request)
    except CSRFError as exc:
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
    warning_days = current_app.extensions["corvus_config"].expiry_warning_days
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
    """Extract field_* inputs from Flask MultiDict, taking the last value so hidden+checkbox boolean pairs work."""
    raw_payload: dict[str, Any] = {}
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

    # Build breadcrumbs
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
            "perms": {
                "create_dir": has_permission(session, node.ancestor_ltree, "directories", "create"),
                "create_secret": has_permission(session, node.ancestor_ltree, "secrets", "create"),
                "update": has_permission(session, node.ancestor_ltree, "directories", "update"),
                "delete": has_permission(session, node.ancestor_ltree, "directories", "delete"),
                "manage_rbac": has_permission(session, node.ancestor_ltree, "roleBindings", "create"),
            },
        }

    # Secret detail
    assert node.secret is not None
    record_node_access(session, node.id)
    can_reveal = has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value")
    fields = get_masked_secret_fields(node.secret.secret_type, node.secret.non_sensitive_meta)
    edit_schema = SecretTypeSchemaSpec.model_validate(node.secret.secret_type.schema_spec)
    edit_non_sensitive_values = {
        f["id"]: f["value"] for f in fields if not f["secret"] and f["value"] is not None
    }
    versions: list[SecretVersion] = []
    if can_reveal:
        versions = list(
            session.scalars(
                select(SecretVersion)
                .where(SecretVersion.node_id == node.id)
                .order_by(SecretVersion.version.desc())
            )
        )

    eso_base_url = current_app.extensions["corvus_config"].eso_base_url
    eso_secret_yaml = render_single_secret_external_secret_yaml(
        eso_base_url,
        node_name=node.name,
        full_path=node.full_path,
        field_ids=[f["id"] for f in fields],
    )

    return {
        "selected_node": node,
        "secret": node.secret,
        "secret_type": node.secret.secret_type,
        "edit_schema": edit_schema,
        "edit_non_sensitive_values": edit_non_sensitive_values,
        "fields": fields,
        "versions": versions,
        "breadcrumbs": breadcrumbs,
        "all_dirs": all_dirs,
        "secret_types": secret_types,
        "default_secret_schema": default_secret_schema,
        "yaml_preview": export_secret_redacted_yaml(node, node.secret),
        "eso_secret_yaml": eso_secret_yaml,
        "perms": {
            "reveal": can_reveal,
            "update": has_permission(session, node.ancestor_ltree, "secrets", "update"),
            "delete": has_permission(session, node.ancestor_ltree, "secrets", "delete"),
        },
    }


@web_bp.route("/", methods=["GET"])
def index():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        tree = build_accessible_tree(session)
        nav_perms = _nav_permissions(session)
        secret_types = list(session.scalars(select(SecretType).order_by(SecretType.display_name.asc())))
        default_secret_schema = (
            SecretTypeSchemaSpec.model_validate(secret_types[0].schema_spec) if secret_types else None
        )
        all_dirs = list(
            session.scalars(
                select(Node)
                .where(Node.node_type == "directory", Node.deleted_at.is_(None))
                .order_by(Node.full_path.asc())
            )
        )
        active_secrets = list(
            session.scalars(
                select(Secret)
                .join(Node, Node.id == Secret.node_id)
                .where(Node.deleted_at.is_(None))
            )
        )
        secret_count = len(active_secrets)
        warning_days = current_app.extensions["corvus_config"].expiry_warning_days
        now = datetime.now(timezone.utc)
        expiring_secrets_count = 0
        expired_secrets_count = 0
        for sec in active_secrets:
            info = evaluate_expiry(sec.expires_at, warning_days=warning_days, now=now)
            if info.is_expired:
                expired_secrets_count += 1
            elif info.is_expiring_soon:
                expiring_secrets_count += 1
        return render_template(
            "tree.html",
            active_nav="secrets",
            ctx=_ctx(),
            nav_perms=nav_perms,
            tree=tree,
            selected_node=None,
            secret_types=secret_types,
            default_secret_schema=default_secret_schema,
            all_dirs=all_dirs,
            secret_count=secret_count,
            expiring_secrets_count=expiring_secrets_count,
            expired_secrets_count=expired_secrets_count,
        )


@web_bp.route("/expiring", methods=["GET"])
def expiring_view():
    sf = current_app.extensions["corvus_session_factory"]
    warning_days = current_app.extensions["corvus_config"].expiry_warning_days
    window = (request.args.get("window") or "all").strip().lower()
    if window not in {"all", "expired", "7", "30", "90"}:
        window = "all"

    now = datetime.now(timezone.utc)
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        all_tracked = list_expiring_secrets(session, now=now)

        expired_count = 0
        within_7_count = 0
        within_30_count = 0
        items: list[dict[str, Any]] = []

        for node, sec in all_tracked:
            info = evaluate_expiry(sec.expires_at, warning_days=warning_days, now=now)
            if info.is_expired:
                expired_count += 1
            elif info.days_remaining is not None:
                if info.days_remaining <= 7:
                    within_7_count += 1
                if info.days_remaining <= 30:
                    within_30_count += 1

            include = True
            if window == "expired":
                include = info.is_expired
            elif window in {"7", "30", "90"}:
                limit_days = int(window)
                include = info.is_expired or (
                    info.days_remaining is not None and info.days_remaining <= limit_days
                )
            if include:
                items.append(
                    {
                        "node": node,
                        "secret": sec,
                        "expiry": info,
                        "can_update": has_permission(session, node.ancestor_ltree, "secrets", "update"),
                    }
                )

        return render_template(
            "expiring.html",
            active_nav="expiring",
            ctx=_ctx(),
            nav_perms=nav_perms,
            window=window,
            items=items,
            total_tracked=len(all_tracked),
            expired_count=expired_count,
            within_7_count=within_7_count,
            within_30_count=within_30_count,
        )


@web_bp.route("/tree/partial", methods=["GET"])
def tree_partial():
    sf = current_app.extensions["corvus_session_factory"]
    selected_id = request.args.get("selected", "")
    with rls_session(sf, _ctx()) as session:
        tree = build_accessible_tree(session)
        nav_perms = _nav_permissions(session)
        return render_template("partials/tree_sidebar.html", tree=tree, selected_id=selected_id, nav_perms=nav_perms)


@web_bp.route("/nodes/<uuid:node_id>", methods=["GET"])
def node_detail(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            detail = _load_node_detail_context(session, node_id)
            _audit(
                "read",
                "directories" if detail["selected_node"].node_type == "directory" else "secrets",
                resource_id=str(node_id),
                resource_path=detail["selected_node"].full_path,
            )
            if _is_htmx():
                tpl = (
                    "partials/directory_detail.html"
                    if detail["selected_node"].node_type == "directory"
                    else "partials/secret_detail.html"
                )
                return render_template(tpl, ctx=_ctx(), **detail)

            tree = build_accessible_tree(session)
            nav_perms = _nav_permissions(session)
            secret_count = len(
                list(
                    session.scalars(
                        select(Node.id).where(Node.node_type == "secret", Node.deleted_at.is_(None))
                    )
                )
            )
            return render_template(
                "tree.html",
                active_nav="secrets",
                ctx=_ctx(),
                nav_perms=nav_perms,
                tree=tree,
                secret_count=secret_count,
                **detail,
            )
    except CorvusError as exc:
        return render_template("error.html", code=exc.status_code, title="Access error", message=exc.message), exc.status_code


@web_bp.route("/directories", methods=["POST"])
def create_directory_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "")
    parent_raw = request.form.get("parent_id", "").strip()
    parent_id = uuid.UUID(parent_raw) if parent_raw else None

    try:
        with rls_session(sf, _ctx()) as session:
            node = create_directory(session, name=name, parent_id=parent_id, created_by=_ctx().subject_id)
            _audit("create", "directories", resource_id=str(node.id), resource_path=node.full_path)
            flash(f"Directory '{node.full_path}' created.", "success")
            return redirect(url_for("web.node_detail", node_id=node.id))
    except CorvusError as exc:
        _audit("create", "directories", status="deny" if exc.status_code == 403 else "error", details={"name": name, "error": exc.message})
        flash(exc.message, "error")
        return redirect(url_for("web.node_detail", node_id=parent_id) if parent_id else url_for("web.index"))


@web_bp.route("/secrets/fields-partial", methods=["GET"])
def secret_fields_partial():
    sf = current_app.extensions["corvus_session_factory"]
    type_id_raw = request.args.get("secret_type_id", "").strip()
    raw_prefix = request.args.get("prefix", "htmx_").strip()
    safe_prefix = "".join(ch for ch in raw_prefix if ch.isalnum() or ch in {"_", "-"})[:32] or "htmx_"
    if not type_id_raw:
        return ""
    with rls_session(sf, _ctx()) as session:
        st = session.get(SecretType, uuid.UUID(type_id_raw))
        if not st:
            return ""
        schema = SecretTypeSchemaSpec.model_validate(st.schema_spec)
        return render_template(
            "partials/secret_type_fields.html",
            schema=schema,
            values={},
            is_edit=False,
            show_plain_secrets=False,
            field_id_prefix=safe_prefix,
        )


@web_bp.route("/api/search", methods=["GET"])
def global_search_api():
    """RLS-enforced JSON search endpoint powering the Cmd+K / Ctrl+K command palette."""
    sf = current_app.extensions["corvus_session_factory"]
    q = request.args.get("q", "").strip()
    with rls_session(sf, _ctx()) as session:
        res = search_vault(session, query=q, caller_groups=_ctx().groups)
        for item in res["secrets"]:
            item["url"] = url_for("web.node_detail", node_id=uuid.UUID(item["id"]))
        for item in res["directories"]:
            item["url"] = url_for("web.node_detail", node_id=uuid.UUID(item["id"]))
        for item in res["roles"]:
            item["url"] = url_for("web.rbac_view")
        for item in res["groups"]:
            item["url"] = url_for("web.groups_view")
        return jsonify(res)


@web_bp.route("/secrets", methods=["POST"])
def create_secret_route():
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    name = request.form.get("name", "")
    parent_raw = request.form.get("parent_id", "").strip()
    parent_id = uuid.UUID(parent_raw) if parent_raw else None
    secret_type_id = uuid.UUID(request.form["secret_type_id"])
    raw_payload = _extract_secret_form_payload(request.form)
    change_note = request.form.get("change_note", "").strip() or None

    try:
        expires_at = parse_expiry_input(request.form.get("expires_at"))
        _has_meta, custom_metadata = _extract_metadata_form(request.form)
        with rls_session(sf, _ctx()) as session:
            node = create_secret(
                session,
                crypto,
                name=name,
                parent_id=parent_id,
                secret_type_id=secret_type_id,
                raw_payload=raw_payload,
                created_by=_ctx().subject_id,
                expires_at=expires_at,
                change_note=change_note,
                custom_metadata=custom_metadata,
            )
            effective_exp = node.secret.expires_at if node.secret else None
            audit_details: dict[str, Any] = {
                "expires_at": effective_exp.isoformat() if effective_exp else None,
                "change_note": change_note,
            }
            if custom_metadata:
                audit_details["labels"] = custom_metadata
            _audit(
                "create",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details=audit_details,
            )
            flash(f"Secret '{node.full_path}' created and encrypted.", "success")
            return redirect(url_for("web.node_detail", node_id=node.id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        _audit("create", "secrets", status="error", details={"name": name, "error": msg})
        flash(msg, "error")
        return redirect(url_for("web.node_detail", node_id=parent_id) if parent_id else url_for("web.index"))


@web_bp.route("/secrets/<uuid:node_id>/update", methods=["POST"])
def update_secret_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    raw_payload = _extract_secret_form_payload(request.form)
    change_note = request.form.get("change_note", "").strip() or None

    clear_expiry = request.form.get("clear_expiry") in {"1", "true", "on"}
    raw_expires = request.form.get("expires_at", "").strip()

    try:
        expires_at = None if clear_expiry else parse_expiry_input(raw_expires)
        has_meta, custom_metadata = _extract_metadata_form(request.form)
        with rls_session(sf, _ctx()) as session:
            existing_sec = session.get(Secret, node_id)
            old_meta = dict(existing_sec.custom_metadata or {}) if existing_sec else {}
            sv = update_secret_value(
                session,
                crypto,
                node_id=node_id,
                raw_payload=raw_payload,
                updated_by=_ctx().subject_id,
                preserve_blank_secrets=True,
                expires_at=expires_at,
                update_expiry=bool(raw_expires) and not clear_expiry,
                clear_expiry=clear_expiry,
                change_note=change_note,
                custom_metadata=custom_metadata,
                update_metadata=has_meta,
            )
            node = session.get(Node, node_id)
            effective_exp = node.secret.expires_at if (node and node.secret) else None
            audit_details: dict[str, Any] = {
                "version": sv.version,
                "expires_at": effective_exp.isoformat() if effective_exp else None,
                "change_note": change_note,
            }
            if has_meta:
                meta_diff = diff_custom_metadata(old_meta, custom_metadata)
                if has_metadata_diff(meta_diff):
                    audit_details["metadata_diff"] = meta_diff
            _audit(
                "update",
                "secrets",
                resource_id=str(node_id),
                resource_path=node.full_path if node else None,
                details=audit_details,
            )
            flash(f"Saved new secret version v{sv.version}.", "success")
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        _audit("update", "secrets", resource_id=str(node_id), status="error", details={"error": msg})
        flash(msg, "error")
    return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/secrets/<uuid:node_id>/expiry", methods=["POST"])
def update_secret_expiry_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    clear_expiry = request.form.get("clear_expiry") in {"1", "true", "on"}
    raw_expires = request.form.get("expires_at", "").strip()

    try:
        new_expires_at = None if (clear_expiry or not raw_expires) else parse_expiry_input(raw_expires)
        with rls_session(sf, _ctx()) as session:
            node, old_expires_at = update_secret_expiry(
                session,
                node_id=node_id,
                expires_at=new_expires_at,
            )
            _audit(
                "update_expiry",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={
                    "old_expires_at": old_expires_at.isoformat() if old_expires_at else None,
                    "new_expires_at": new_expires_at.isoformat() if new_expires_at else None,
                },
            )
            if new_expires_at:
                flash(
                    f"Updated expiry for '{node.full_path}' to {new_expires_at.strftime('%Y-%m-%d %H:%M UTC')}.",
                    "success",
                )
            else:
                flash(f"Cleared expiry date for '{node.full_path}'.", "success")
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        _audit(
            "update_expiry",
            "secrets",
            resource_id=str(node_id),
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"error": msg},
        )
        flash(msg, "error")
    return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/secrets/<uuid:node_id>/metadata", methods=["POST"])
def update_secret_metadata_route(node_id: uuid.UUID):
    """Update secret KV metadata labels in-place without creating a new encrypted version."""
    sf = current_app.extensions["corvus_session_factory"]
    try:
        new_meta = parse_metadata_form_json(request.form.get("custom_metadata_json"))
        with rls_session(sf, _ctx()) as session:
            node, old_meta = update_secret_metadata(
                session,
                node_id=node_id,
                custom_metadata=new_meta,
            )
            diff = diff_custom_metadata(old_meta, new_meta)
            _audit(
                "update_metadata",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={
                    "added": diff["added"],
                    "updated": diff["updated"],
                    "removed": diff["removed"],
                    "count": len(new_meta),
                },
            )
            if has_metadata_diff(diff):
                flash(
                    f"Updated metadata labels for '{node.full_path}' ({len(new_meta)} label(s)).",
                    "success",
                )
            else:
                flash(f"No metadata label changes for '{node.full_path}'.", "success")
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "update_metadata",
            "secrets",
            resource_id=str(node_id),
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"error": msg},
        )
        if _is_htmx():
            return render_template("error.html", code=status_code, title="Metadata update error", message=msg), status_code
        flash(msg, "error")
    return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/secrets/<uuid:node_id>/yaml/unredact", methods=["POST"])
def unredact_secret_yaml_route(node_id: uuid.UUID):
    """Audited HTMX endpoint returning the Fairway Secret YAML editor with decrypted plaintext values."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    timeout = current_app.extensions["corvus_config"].reveal_timeout_seconds
    try:
        with rls_session(sf, _ctx()) as session:
            node, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=node_id)
            unredacted = export_secret_unredacted_yaml(node, sec, payload)
            redacted = export_secret_redacted_yaml(node, sec)
            perms = {
                "reveal": True,
                "update": has_permission(session, node.ancestor_ltree, "secrets", "update"),
                "delete": has_permission(session, node.ancestor_ltree, "secrets", "delete"),
            }
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "yaml_unredact", "version": sv.version},
            )
            return render_template(
                "partials/secret_yaml_panel.html",
                selected_node=node,
                secret=sec,
                perms=perms,
                yaml_content=unredacted,
                redacted_yaml=redacted,
                is_unredacted=True,
                timeout=timeout,
            )
    except CorvusError as exc:
        _audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node_id),
            status="deny" if exc.status_code == 403 else "error",
            details={"purpose": "yaml_unredact", "reason": exc.message},
        )
        return render_template("partials/secret_yaml_feedback.html", error_message=exc.message), exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/yaml/redact", methods=["POST"])
def redact_secret_yaml_route(node_id: uuid.UUID):
    """HTMX endpoint restoring the Fairway Secret YAML editor back to redacted mode (zero decryption)."""
    sf = current_app.extensions["corvus_session_factory"]
    timeout = current_app.extensions["corvus_config"].reveal_timeout_seconds
    try:
        with rls_session(sf, _ctx()) as session:
            node = session.scalar(
                select(Node)
                .options(joinedload(Node.secret).joinedload(Secret.secret_type))
                .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
            )
            if not node or not node.secret:
                raise NotFoundError("Secret not found")
            redacted = export_secret_redacted_yaml(node, node.secret)
            perms = {
                "reveal": has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"),
                "update": has_permission(session, node.ancestor_ltree, "secrets", "update"),
                "delete": has_permission(session, node.ancestor_ltree, "secrets", "delete"),
            }
            return render_template(
                "partials/secret_yaml_panel.html",
                selected_node=node,
                secret=node.secret,
                perms=perms,
                yaml_content=redacted,
                redacted_yaml=redacted,
                is_unredacted=False,
                timeout=timeout,
            )
    except CorvusError as exc:
        return render_template("partials/secret_yaml_feedback.html", error_message=exc.message), exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/yaml/apply", methods=["POST"])
def apply_secret_yaml_route(node_id: uuid.UUID):
    """Dry-run or apply edited single-Secret CRD YAML under PostgreSQL RLS."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    yaml_text = request.form.get("yaml_text", "")
    mode = (request.form.get("mode") or "apply").strip().lower()
    dry_run = mode == "dry_run"

    try:
        with rls_session(sf, _ctx()) as session:
            summary = apply_secret_yaml(
                session,
                crypto,
                node_id=node_id,
                yaml_text=yaml_text,
                actor_id=_ctx().subject_id,
                dry_run=dry_run,
            )
            audit_details: dict[str, Any] = {
                "source": "yaml",
                "changed_fields": summary.changed_fields,
                "preserved_secret_fields": summary.preserved_secret_fields,
                "expiry_changed": summary.expiry_changed,
                "metadata_changed": summary.metadata_changed,
            }
            if summary.metadata_changed:
                audit_details["metadata_diff"] = summary.metadata_diff
            if summary.new_version is not None:
                audit_details["version"] = summary.new_version
            if summary.renamed_to is not None:
                audit_details["renamed_from"] = summary.renamed_from
                audit_details["renamed_to"] = summary.renamed_to

            _audit(
                "yaml_dry_run" if dry_run else "update",
                "secrets",
                resource_id=str(node_id),
                resource_path=summary.final_path,
                details=audit_details,
            )

            if dry_run:
                return render_template("partials/secret_yaml_feedback.html", summary=summary)

            parts: list[str] = []
            if summary.renamed_to:
                parts.append(f"renamed to '{summary.renamed_to}'")
            if summary.new_version is not None:
                parts.append(f"saved as v{summary.new_version}")
            if summary.expiry_changed:
                parts.append("updated expiry" if summary.new_expires_at else "cleared expiry")
            if summary.metadata_changed:
                parts.append("updated metadata labels")
            if parts:
                flash("Applied Secret YAML: " + ", ".join(parts) + ".", "success")
            else:
                flash("Secret YAML validated with no changes.", "success")
            return redirect(url_for("web.node_detail", node_id=node_id) + "#yaml")
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "yaml_dry_run" if dry_run else "update",
            "secrets",
            resource_id=str(node_id),
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"source": "yaml", "error": msg},
        )
        if dry_run or _is_htmx():
            return render_template("partials/secret_yaml_feedback.html", error_message=msg), status_code
        flash(msg, "error")
        return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/nodes/<uuid:node_id>/edit-form", methods=["POST"])
def preload_secret_edit_form(node_id: uuid.UUID):
    """Audited HTMX endpoint pre-filling all current decrypted fields into the Edit & Save form."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    try:
        with rls_session(sf, _ctx()) as session:
            node, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=node_id)
            schema = SecretTypeSchemaSpec.model_validate(sec.secret_type.schema_spec)
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "edit_preload", "version": sv.version},
            )
            return render_template(
                "partials/secret_type_fields.html",
                schema=schema,
                values=payload,
                is_edit=True,
                show_plain_secrets=True,
                field_id_prefix="edit_",
                fields_grid_mode=True,
            )
    except CorvusError as exc:
        _audit("reveal_secret", "secrets", resource_id=str(node_id), status="deny", details={"purpose": "edit_preload", "reason": exc.message})
        return f'<div class="alert alert-soft alert-error text-xs">{exc.message}</div>', exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/inspect", methods=["POST"])
def inspect_secret_version_route(node_id: uuid.UUID, version: int):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    try:
        with rls_session(sf, _ctx()) as session:
            node, _sec, sv, payload = decrypt_secret_version(
                session, crypto, node_id=node_id, version=version
            )
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "version_inspect", "version": sv.version},
            )
            return render_template(
                "partials/version_inspect.html",
                node_id=node.id,
                version=sv.version,
                payload=payload,
                timeout=current_app.extensions["corvus_config"].reveal_timeout_seconds,
            )
    except CorvusError as exc:
        return f'<div class="alert alert-soft alert-error text-xs">{exc.message}</div>', exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/diff", methods=["POST"])
def diff_secret_version_route(node_id: uuid.UUID, version: int):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    reveal_secrets = request.form.get("reveal") in {"1", "true", "on"}
    try:
        with rls_session(sf, _ctx()) as session:
            diff_data = diff_secret_versions(
                session,
                crypto,
                node_id=node_id,
                source_version=version,
                reveal_secrets=reveal_secrets,
            )
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(diff_data["node"].id),
                resource_path=diff_data["node"].full_path,
                details={
                    "purpose": "version_diff_reveal" if reveal_secrets else "version_diff",
                    "source_version": diff_data["source_sv"].version,
                    "target_version": diff_data["target_sv"].version,
                },
            )
            return render_template(
                "partials/version_diff.html",
                node_id=diff_data["node"].id,
                diff=diff_data,
                timeout=current_app.extensions["corvus_config"].reveal_timeout_seconds,
            )
    except CorvusError as exc:
        return f'<div class="alert alert-soft alert-error text-xs">{exc.message}</div>', exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/restore", methods=["POST"])
def restore_secret_version_route(node_id: uuid.UUID, version: int):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    try:
        with rls_session(sf, _ctx()) as session:
            sv = restore_secret_version(
                session,
                crypto,
                node_id=node_id,
                source_version=version,
                updated_by=_ctx().subject_id,
            )
            node = session.get(Node, node_id)
            _audit(
                "update",
                "secrets",
                resource_id=str(node_id),
                resource_path=node.full_path if node else None,
                details={"restored_from_version": version, "new_version": sv.version},
            )
            flash(f"Restored v{version} as new active version v{sv.version}.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/nodes/<uuid:node_id>/reveal/<field_id>", methods=["POST"])
def reveal_secret_field(node_id: uuid.UUID, field_id: str):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    version_raw = request.form.get("version") or request.args.get("version")
    version_int = int(version_raw) if version_raw else None

    try:
        with rls_session(sf, _ctx()) as session:
            node, _sec, sv, payload = decrypt_secret_version(
                session, crypto, node_id=node_id, version=version_int
            )
            value = payload.get(field_id, "")
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"field_id": field_id, "version": sv.version},
            )
            return render_template(
                "partials/revealed_field.html",
                node_id=node.id,
                field_id=field_id,
                value=str(value),
                version=sv.version,
                timeout=current_app.extensions["corvus_config"].reveal_timeout_seconds,
            )
    except CorvusError as exc:
        _audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node_id),
            status="deny",
            details={"field_id": field_id, "reason": exc.message},
        )
        return f'<div class="alert alert-soft alert-error text-xs">{exc.message}</div>', exc.status_code


@web_bp.route("/nodes/<uuid:node_id>/rename-move", methods=["POST"])
def rename_move_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    new_name = request.form.get("new_name", "").strip() or None
    dest_raw = request.form.get("destination_parent_id", "").strip()
    move_to_root = dest_raw == "__ROOT__"
    new_parent_id = None if (not dest_raw or move_to_root) else uuid.UUID(dest_raw)

    try:
        with rls_session(sf, _ctx()) as session:
            node = rename_or_move_node(
                session,
                node_id=node_id,
                new_name=new_name,
                new_parent_id=new_parent_id,
                move_to_root=move_to_root,
            )
            _audit(
                "update",
                "directories" if node.node_type == "directory" else "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"operation": "rename_or_move"},
            )
            flash(f"Updated path to '{node.full_path}'.", "success")
    except CorvusError as exc:
        _audit("update", "nodes", resource_id=str(node_id), status="error", details={"error": exc.message})
        flash(exc.message, "error")
    return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/nodes/<uuid:node_id>/delete", methods=["POST"])
def delete_node_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    recursive = request.form.get("recursive") == "true"
    parent_redirect = None

    try:
        with rls_session(sf, _ctx()) as session:
            node = session.get(Node, node_id)
            parent_redirect = node.parent_id if node else None
            path_before = node.full_path if node else None
            affected = soft_delete_node(
                session,
                node_id=node_id,
                deleted_by=_ctx().subject_id,
                recursive=recursive,
            )
            _audit(
                "delete",
                "directories" if affected[0].node_type == "directory" else "secrets",
                resource_id=str(node_id),
                resource_path=path_before,
                details={"soft_delete": True, "affected_count": len(affected)},
            )
            flash(f"Moved {len(affected)} item(s) to Trash.", "success")
            return redirect(url_for("web.node_detail", node_id=parent_redirect) if parent_redirect else url_for("web.index"))
    except CorvusError as exc:
        _audit("delete", "nodes", resource_id=str(node_id), status="deny" if exc.status_code == 403 else "error", details={"error": exc.message})
        flash(exc.message, "error")
        return redirect(url_for("web.node_detail", node_id=node_id))


# =============================================================================
# RBAC Management (GUI + CRD YAML)
# =============================================================================


def _join_yaml_docs(parts: list[str]) -> str:
    cleaned = [p.strip() for p in parts if p and p.strip()]
    return "\n---\n".join(cleaned)


# =============================================================================
# OIDC Groups & Effective Access (GUI + Fairway YAML)
# =============================================================================


@web_bp.route("/groups", methods=["GET"])
def groups_view():
    sf = current_app.extensions["corvus_session_factory"]
    caller = _ctx()
    with rls_session(sf, caller) as session:
        nav_perms = _nav_permissions(session)
        synced_groups = list(session.scalars(select(OidcGroup).order_by(OidcGroup.name.asc())))
        memberships = list(
            session.scalars(
                select(OidcGroupMembership)
                .options(joinedload(OidcGroupMembership.user))
                .order_by(OidcGroupMembership.group_name.asc(), OidcGroupMembership.user_subject_id.asc())
            )
        )
        all_users_count = len(list(session.scalars(select(OidcUser.subject_id))))
        bindings = list(
            session.scalars(
                select(RoleBinding)
                .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
                .order_by(RoleBinding.name.asc())
            )
        )
        roles = list(session.scalars(select(Role).order_by(Role.name.asc())))
        dirs = list(
            session.scalars(
                select(Node)
                .where(Node.node_type == "directory", Node.deleted_at.is_(None))
                .order_by(Node.full_path.asc())
            )
        )

        members_by_group: dict[str, list[OidcUser]] = {}
        for m in memberships:
            if m.user is not None:
                members_by_group.setdefault(m.group_name, []).append(m.user)

        bindings_by_group: dict[str, list[RoleBinding]] = {}
        group_bindings_unique: list[RoleBinding] = []
        seen_binding_ids: set[uuid.UUID] = set()
        for b in bindings:
            has_group_subj = False
            for s in b.subjects:
                if s.get("kind") == "Group" and s.get("name"):
                    bindings_by_group.setdefault(s["name"], []).append(b)
                    has_group_subj = True
            if has_group_subj and b.id not in seen_binding_ids:
                seen_binding_ids.add(b.id)
                group_bindings_unique.append(b)

        synced_map = {g.name: g for g in synced_groups}
        all_group_names = sorted(
            set(synced_map.keys()) | set(bindings_by_group.keys()) | set(caller.groups)
        )

        groups_data = []
        for gname in all_group_names:
            sg = synced_map.get(gname)
            groups_data.append(
                {
                    "name": gname,
                    "is_member": gname in caller.groups,
                    "synced_from_oidc": sg is not None,
                    "last_seen_at": sg.last_seen_at if sg else None,
                    "members": members_by_group.get(gname, []),
                    "bindings": bindings_by_group.get(gname, []),
                }
            )

        groups_yaml = _join_yaml_docs([export_role_binding_yaml(b) for b in group_bindings_unique])
        if not groups_yaml:
            groups_yaml = (
                "apiVersion: corvus.io/v1alpha1\n"
                "kind: RoleBinding\n"
                "metadata:\n"
                "  name: developers-prod-viewer\n"
                "  directoryPath: /prod\n"
                "roleRef:\n"
                "  kind: ClusterRole\n"
                "  name: secret-viewer\n"
                "subjects:\n"
                "  - kind: Group\n"
                "    name: developers\n"
            )

        return render_template(
            "groups.html",
            active_nav="groups",
            ctx=caller,
            nav_perms=nav_perms,
            groups_data=groups_data,
            total_synced_users=all_users_count,
            total_group_bindings=len(group_bindings_unique),
            roles=roles,
            dirs=dirs,
            groups_yaml=groups_yaml,
            can_manage_bindings=has_permission(session, None, "roleBindings", "create")
            or _has_any_permission(session, "roleBindings", "create"),
        )


@web_bp.route("/rbac", methods=["GET"])
def rbac_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        roles = list(session.scalars(select(Role).order_by(Role.scope.asc(), Role.name.asc())))
        bindings = list(
            session.scalars(
                select(RoleBinding)
                .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
                .order_by(RoleBinding.name.asc())
            )
        )
        dirs = list(
            session.scalars(
                select(Node)
                .where(Node.node_type == "directory", Node.deleted_at.is_(None))
                .order_by(Node.full_path.asc())
            )
        )
        role_yamls = {str(r.id): export_role_yaml(r) for r in roles}
        binding_yamls = {str(b.id): export_role_binding_yaml(b) for b in bindings}
        rbac_all_yaml = _join_yaml_docs(
            [role_yamls[str(r.id)] for r in roles] + [binding_yamls[str(b.id)] for b in bindings]
        )
        roles_json_map = {
            str(r.id): json.dumps(
                {
                    "id": str(r.id),
                    "name": r.name,
                    "scope": r.scope,
                    "description": r.description,
                    "rules": r.rules,
                    "update_url": url_for("web.update_role_route", role_id=r.id),
                }
            )
            for r in roles
        }
        bindings_json_map = {
            str(b.id): json.dumps(
                {
                    "id": str(b.id),
                    "name": b.name,
                    "role_name": b.role.name,
                    "scope_node_id": str(b.scope_node_id) if b.scope_node_id else "",
                    "subjects": b.subjects,
                    "update_url": url_for("web.update_binding_route", binding_id=b.id),
                }
            )
            for b in bindings
        }
        return render_template(
            "rbac.html",
            active_nav="rbac",
            ctx=_ctx(),
            nav_perms=nav_perms,
            roles=roles,
            bindings=bindings,
            dirs=dirs,
            role_yamls=role_yamls,
            binding_yamls=binding_yamls,
            roles_json_map=roles_json_map,
            bindings_json_map=bindings_json_map,
            rbac_all_yaml=rbac_all_yaml,
            all_resources=ALL_RESOURCES,
            all_verbs=ALL_VERBS,
            can_create_role=has_permission(session, None, "roles", "create"),
            can_update_role=has_permission(session, None, "roles", "update"),
            can_create_binding=has_permission(session, None, "roleBindings", "create") or bool(dirs),
            can_update_binding=has_permission(session, None, "roleBindings", "update")
            or _has_any_permission(session, "roleBindings", "update"),
        )


def _parse_role_rules_from_form(form) -> list[dict[str, Any]]:
    rules_json_raw = form.get("rules_json", "").strip()
    if rules_json_raw:
        try:
            parsed = json.loads(rules_json_raw)
        except json.JSONDecodeError as exc:
            raise CorvusError(f"Invalid rules JSON: {exc}") from exc
        if not isinstance(parsed, list):
            raise CorvusError("Role rules must be a JSON list")
        rules: list[dict[str, Any]] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            res = [str(r).strip() for r in (item.get("resources") or []) if str(r).strip()]
            verbs = [str(v).strip() for v in (item.get("verbs") or []) if str(v).strip()]
            if res or verbs:
                rules.append({"apiGroups": ["corvus.io"], "resources": res, "verbs": verbs})
        return rules
    resources = form.getlist("resources")
    verbs = form.getlist("verbs")
    return [{"apiGroups": ["corvus.io"], "resources": resources, "verbs": verbs}]


def _parse_subjects_from_form(form) -> list[dict[str, str]]:
    subjects_json_raw = form.get("subjects_json", "").strip()
    if subjects_json_raw:
        try:
            parsed = json.loads(subjects_json_raw)
        except json.JSONDecodeError as exc:
            raise CorvusError(f"Invalid subjects JSON: {exc}") from exc
        if isinstance(parsed, list):
            return [
                {"kind": str(s.get("kind", "Group")).strip(), "name": str(s.get("name", "")).strip()}
                for s in parsed
                if isinstance(s, dict) and str(s.get("name", "")).strip()
            ]
    subject_kind = form.get("subject_kind", "Group")
    subject_names = [s.strip() for s in form.get("subject_names", "").split(",") if s.strip()]
    return [{"kind": subject_kind, "name": s} for s in subject_names]


@web_bp.route("/rbac/roles", methods=["POST"])
def create_role_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "")
    scope = request.form.get("scope", "directory")
    description = request.form.get("description", "")

    try:
        rules = _parse_role_rules_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            role, created = create_or_update_role(
                session,
                name=name,
                scope=scope,
                description=description,
                rules=rules,
                actor_id=_ctx().subject_id,
            )
            _audit("create" if created else "update", "roles", resource_id=str(role.id), resource_path=role.name)
            flash(f"Role '{role.name}' saved.", "success")
    except CorvusError as exc:
        _audit("create", "roles", status="deny" if exc.status_code == 403 else "error", details={"name": name, "error": exc.message})
        flash(exc.message, "error")
    return redirect(url_for("web.rbac_view"))


@web_bp.route("/rbac/roles/<uuid:role_id>/update", methods=["POST"])
def update_role_route(role_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    scope = request.form.get("scope", "directory")
    description = request.form.get("description", "")
    try:
        rules = _parse_role_rules_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            role = update_role_by_id(
                session,
                role_id=role_id,
                scope=scope,
                description=description,
                rules=rules,
            )
            _audit("update", "roles", resource_id=str(role.id), resource_path=role.name)
            flash(f"Role '{role.name}' updated.", "success")
    except CorvusError as exc:
        _audit("update", "roles", resource_id=str(role_id), status="deny" if exc.status_code == 403 else "error", details={"error": exc.message})
        flash(exc.message, "error")
    return redirect(url_for("web.rbac_view"))


@web_bp.route("/rbac/roles/<uuid:role_id>/delete", methods=["POST"])
def delete_role_route(role_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            role = delete_role(session, role_id)
            _audit("delete", "roles", resource_id=str(role_id), resource_path=role.name)
            flash(f"Role '{role.name}' deleted.", "success")
    except CorvusError as exc:
        _audit("delete", "roles", resource_id=str(role_id), status="deny", details={"error": exc.message})
        flash(exc.message, "error")
    return redirect(url_for("web.rbac_view"))


@web_bp.route("/rbac/bindings", methods=["POST"])
def create_binding_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "")
    role_name = request.form.get("role_name", "")
    scope_node_raw = request.form.get("scope_node_id", "").strip()
    scope_node_id = uuid.UUID(scope_node_raw) if scope_node_raw else None
    redirect_node = request.form.get("redirect_node_id", "").strip()
    redirect_to = request.form.get("redirect_to", "").strip()

    try:
        subjects = _parse_subjects_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            binding, created = create_or_update_role_binding(
                session,
                name=name,
                role_name=role_name,
                scope_node_id=scope_node_id,
                subjects=subjects,
                actor_id=_ctx().subject_id,
            )
            _audit("create" if created else "update", "roleBindings", resource_id=str(binding.id), resource_path=binding.name)
            flash(f"RoleBinding '{binding.name}' saved.", "success")
    except CorvusError as exc:
        _audit("create", "roleBindings", status="deny" if exc.status_code == 403 else "error", details={"name": name, "error": exc.message})
        flash(exc.message, "error")

    if redirect_node:
        return redirect(url_for("web.node_detail", node_id=uuid.UUID(redirect_node)))
    if redirect_to == "groups":
        return redirect(url_for("web.groups_view"))
    return redirect(url_for("web.rbac_view"))


@web_bp.route("/rbac/bindings/<uuid:binding_id>/update", methods=["POST"])
def update_binding_route(binding_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    role_name = request.form.get("role_name", "")
    scope_node_raw = request.form.get("scope_node_id", "").strip()
    scope_node_id = uuid.UUID(scope_node_raw) if scope_node_raw else None
    try:
        subjects = _parse_subjects_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            binding = update_role_binding_by_id(
                session,
                binding_id=binding_id,
                role_name=role_name,
                scope_node_id=scope_node_id,
                subjects=subjects,
            )
            _audit("update", "roleBindings", resource_id=str(binding.id), resource_path=binding.name)
            flash(f"RoleBinding '{binding.name}' updated.", "success")
    except CorvusError as exc:
        _audit("update", "roleBindings", resource_id=str(binding_id), status="deny" if exc.status_code == 403 else "error", details={"error": exc.message})
        flash(exc.message, "error")
    return redirect(url_for("web.rbac_view"))


@web_bp.route("/rbac/bindings/<uuid:binding_id>/delete", methods=["POST"])
def delete_binding_route(binding_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    redirect_node = request.form.get("redirect_node_id", "").strip()
    redirect_to = request.form.get("redirect_to", "").strip()
    try:
        with rls_session(sf, _ctx()) as session:
            binding = delete_role_binding(session, binding_id)
            _audit("delete", "roleBindings", resource_id=str(binding_id), resource_path=binding.name)
            flash(f"RoleBinding '{binding.name}' deleted.", "success")
    except CorvusError as exc:
        _audit("delete", "roleBindings", resource_id=str(binding_id), status="deny", details={"error": exc.message})
        flash(exc.message, "error")

    if redirect_node:
        return redirect(url_for("web.node_detail", node_id=uuid.UUID(redirect_node)))
    if redirect_to == "groups":
        return redirect(url_for("web.groups_view"))
    return redirect(url_for("web.rbac_view"))


# =============================================================================
# Secret Types (Built-in & AAP-style Custom)
# =============================================================================


@web_bp.route("/secret-types", methods=["GET"])
def secret_types_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        types = list(session.scalars(select(SecretType).order_by(SecretType.is_builtin.desc(), SecretType.name.asc())))
        type_yamls = {str(st.id): export_secret_type_yaml(st) for st in types}
        secret_types_all_yaml = _join_yaml_docs([type_yamls[str(st.id)] for st in types])
        types_json_map = {}
        for st in types:
            req_set = set(st.schema_spec.get("inputs", {}).get("required", []))
            fields_list = []
            for f in st.schema_spec.get("inputs", {}).get("fields", []):
                fields_list.append(
                    {
                        "id": f.get("id", ""),
                        "label": f.get("label", ""),
                        "type": f.get("type", "string"),
                        "secret": bool(f.get("secret", False)),
                        "multiline": bool(f.get("multiline", False)),
                        "required": f.get("id") in req_set,
                        "choices_csv": ", ".join(f.get("choices") or []),
                        "help_text": f.get("help_text", ""),
                    }
                )
            types_json_map[str(st.id)] = json.dumps(
                {
                    "id": str(st.id),
                    "name": st.name,
                    "display_name": st.display_name,
                    "description": st.description,
                    "fields": fields_list,
                    "update_url": url_for("web.update_secret_type_route", type_id=st.id),
                }
            )
        return render_template(
            "secret_types.html",
            active_nav="secret_types",
            ctx=_ctx(),
            nav_perms=nav_perms,
            secret_types=types,
            type_yamls=type_yamls,
            types_json_map=types_json_map,
            secret_types_all_yaml=secret_types_all_yaml,
            can_create=has_permission(session, None, "secretTypes", "create"),
            can_update=has_permission(session, None, "secretTypes", "update"),
            can_delete=has_permission(session, None, "secretTypes", "delete"),
        )


def _parse_secret_type_schema_from_json(fields_json: str) -> SecretTypeSchemaSpec:
    raw_fields = json.loads(fields_json)
    required_ids = [f["id"].strip() for f in raw_fields if f.get("required") and f.get("id", "").strip()]
    cleaned_fields = []
    for f in raw_fields:
        entry: dict[str, Any] = {
            "id": f.get("id", "").strip(),
            "label": f.get("label", "").strip(),
            "type": f.get("type", "string"),
            "secret": bool(f.get("secret", False)),
            "multiline": bool(f.get("multiline", False)),
            "help_text": f.get("help_text", "").strip(),
        }
        choices_raw = (f.get("choices_csv") or "").strip()
        if choices_raw:
            entry["choices"] = [c.strip() for c in choices_raw.split(",") if c.strip()]
        cleaned_fields.append(entry)
    return SecretTypeSchemaSpec.model_validate({"inputs": {"fields": cleaned_fields, "required": required_ids}})


@web_bp.route("/secret-types", methods=["POST"])
def create_secret_type_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "").strip()
    display_name = request.form.get("display_name", "").strip()
    description = request.form.get("description", "").strip()
    fields_json = request.form.get("fields_json", "[]")

    try:
        spec = _parse_secret_type_schema_from_json(fields_json)

        with rls_session(sf, _ctx()) as session:
            if not has_permission(session, None, "secretTypes", "create"):
                raise PermissionDeniedError("Not permitted to create custom SecretTypes")
            if session.scalar(select(SecretType).where(SecretType.name == name)):
                raise CorvusError(f"SecretType '{name}' already exists", status_code=409)
            st = SecretType(
                name=name,
                display_name=display_name or name,
                description=description,
                is_builtin=False,
                schema_spec=spec.model_dump(),
                created_by=_ctx().subject_id,
            )
            session.add(st)
            session.flush()
            _audit("create", "secretTypes", resource_id=str(st.id), resource_path=st.name)
            flash(f"Custom SecretType '{st.display_name}' created.", "success")
    except Exception as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        _audit("create", "secretTypes", status="error", details={"name": name, "error": msg})
        flash(msg, "error")
    return redirect(url_for("web.secret_types_view"))


@web_bp.route("/secret-types/<uuid:type_id>/update", methods=["POST"])
def update_secret_type_route(type_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    display_name = request.form.get("display_name", "").strip()
    description = request.form.get("description", "").strip()
    fields_json = request.form.get("fields_json", "[]")

    try:
        spec = _parse_secret_type_schema_from_json(fields_json)
        with rls_session(sf, _ctx()) as session:
            st = session.get(SecretType, type_id)
            if not st:
                raise NotFoundError("SecretType not found")
            if st.is_builtin:
                raise PermissionDeniedError("Built-in SecretTypes cannot be modified")
            if not has_permission(session, None, "secretTypes", "update"):
                raise PermissionDeniedError("Not permitted to update SecretTypes")
            st.display_name = display_name or st.name
            st.description = description
            st.schema_spec = spec.model_dump()
            st.updated_at = datetime.now(timezone.utc)
            session.flush()
            _audit("update", "secretTypes", resource_id=str(st.id), resource_path=st.name)
            flash(f"Custom SecretType '{st.display_name}' updated.", "success")
    except Exception as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        _audit("update", "secretTypes", resource_id=str(type_id), status="error", details={"error": msg})
        flash(msg, "error")
    return redirect(url_for("web.secret_types_view"))


@web_bp.route("/secret-types/<uuid:type_id>/delete", methods=["POST"])
def delete_secret_type_route(type_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            st = session.get(SecretType, type_id)
            if not st:
                raise NotFoundError("SecretType not found")
            if st.is_builtin:
                raise PermissionDeniedError("Built-in SecretTypes cannot be deleted")
            if not has_permission(session, None, "secretTypes", "delete"):
                raise PermissionDeniedError("Not permitted to delete SecretTypes")
            in_use = session.scalar(select(Secret.node_id).where(Secret.secret_type_id == st.id).limit(1))
            if in_use:
                raise CorvusError("Cannot delete a SecretType that is currently in use by existing secrets", status_code=409)
            session.delete(st)
            session.flush()
            _audit("delete", "secretTypes", resource_id=str(type_id), resource_path=st.name)
            flash(f"SecretType '{st.name}' deleted.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.secret_types_view"))


# =============================================================================
# Audit Logs & JSON/CSV Export
# =============================================================================


def _parse_audit_datetime(raw: str, *, end_of_day: bool = False) -> datetime | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        if len(cleaned) == 10:
            dt = datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end_of_day:
                dt = dt + timedelta(days=1) - timedelta(microseconds=1)
            return dt
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _apply_audit_filters(stmt):
    actor = request.args.get("actor", "").strip()
    action = request.args.get("action", "").strip()
    status = request.args.get("status", "").strip()
    path_q = request.args.get("path", "").strip()
    date_from = _parse_audit_datetime(request.args.get("date_from", ""), end_of_day=False)
    date_to = _parse_audit_datetime(request.args.get("date_to", ""), end_of_day=True)
    if actor:
        stmt = stmt.where(AuditLog.actor_id.ilike(f"%{actor}%"))
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if status:
        stmt = stmt.where(AuditLog.status == status)
    if path_q:
        stmt = stmt.where(AuditLog.resource_path.ilike(f"%{path_q}%"))
    if date_from is not None:
        stmt = stmt.where(AuditLog.timestamp >= date_from)
    if date_to is not None:
        stmt = stmt.where(AuditLog.timestamp <= date_to)
    return stmt


def _query_audit_logs(session, limit: int = 50, offset: int = 0) -> tuple[list[AuditLog], int]:
    total = int(session.scalar(_apply_audit_filters(select(func.count(AuditLog.id)))) or 0)
    stmt = (
        _apply_audit_filters(select(AuditLog))
        .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return list(session.scalars(stmt)), total


@web_bp.route("/audit", methods=["GET"])
def audit_view():
    sf = current_app.extensions["corvus_session_factory"]
    per_page = 50
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        if not nav_perms["can_view_audit"]:
            return render_template("error.html", code=403, title="Access denied", message="Missing auditLogs:view_audit permission."), 403
        logs, total_count = _query_audit_logs(session, limit=per_page, offset=(page - 1) * per_page)
        total_pages = max(1, (total_count + per_page - 1) // per_page)
        if page > total_pages:
            page = total_pages
            logs, total_count = _query_audit_logs(session, limit=per_page, offset=(page - 1) * per_page)
        start_idx = (page - 1) * per_page + 1 if total_count > 0 else 0
        end_idx = min(page * per_page, total_count)
        return render_template(
            "audit.html",
            active_nav="audit",
            ctx=_ctx(),
            nav_perms=nav_perms,
            logs=logs,
            total_count=total_count,
            page=page,
            per_page=per_page,
            total_pages=total_pages,
            start_idx=start_idx,
            end_idx=end_idx,
            filters={
                "actor": request.args.get("actor", ""),
                "action": request.args.get("action", ""),
                "status": request.args.get("status", ""),
                "path": request.args.get("path", ""),
                "date_from": request.args.get("date_from", ""),
                "date_to": request.args.get("date_to", ""),
            },
        )


@web_bp.route("/audit/export", methods=["GET"])
def audit_export():
    sf = current_app.extensions["corvus_session_factory"]
    fmt = request.args.get("format", "json").lower()
    with rls_session(sf, _ctx()) as session:
        if not (
            has_permission(session, None, "auditLogs", "list")
            or has_permission(session, None, "auditLogs", "view_audit")
        ):
            return render_template("error.html", code=403, title="Access denied", message="Missing auditLogs permission."), 403
        logs, _total = _query_audit_logs(session, limit=5000, offset=0)
        _audit("export_audit", "auditLogs", details={"format": fmt, "count": len(logs)})

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["id", "timestamp", "actor_type", "actor_id", "action", "resource_type", "resource_path", "status", "source_ip", "details"]
            )
            for row in logs:
                writer.writerow(
                    [
                        row.id,
                        row.timestamp.isoformat(),
                        row.actor_type,
                        row.actor_id,
                        row.action,
                        row.resource_type,
                        row.resource_path or "",
                        row.status,
                        row.source_ip or "",
                        json.dumps(row.details),
                    ]
                )
            return Response(
                buf.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=corvus-audit-logs.csv"},
            )

        data = [
            {
                "id": row.id,
                "timestamp": row.timestamp.isoformat(),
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
            for row in logs
        ]
        return Response(
            json.dumps(data, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=corvus-audit-logs.json"},
        )


# =============================================================================
# Trash (Soft-Deleted Items: Restore & Permanent Purge)
# =============================================================================


@web_bp.route("/trash", methods=["GET"])
def trash_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        deleted_nodes = list(
            session.scalars(
                select(Node)
                .where(Node.deleted_at.is_not(None))
                .order_by(Node.deleted_at.desc())
            )
        )
        return render_template(
            "trash.html",
            active_nav="trash",
            ctx=_ctx(),
            nav_perms=nav_perms,
            deleted_nodes=deleted_nodes,
        )


@web_bp.route("/trash/<uuid:node_id>/restore", methods=["POST"])
def restore_node_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            restored = restore_node(session, node_id=node_id)
            _audit("restore", "nodes", resource_id=str(node_id), resource_path=restored[0].full_path, details={"count": len(restored)})
            flash(f"Restored {len(restored)} item(s) at '{restored[0].full_path}'.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.trash_view"))


@web_bp.route("/trash/<uuid:node_id>/purge", methods=["POST"])
def purge_node_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            node = purge_node(session, node_id=node_id)
            _audit("purge", "nodes", resource_id=str(node_id), resource_path=node.full_path)
            flash(f"Permanently purged '{node.full_path}'.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.trash_view"))


@web_bp.route("/trash/empty", methods=["POST"])
def empty_trash_route():
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            purged = purge_all_trash(session)
            _audit("purge", "nodes", details={"action": "empty_trash", "count": len(purged), "paths": purged[:50]})
            if purged:
                flash(f"Permanently purged {len(purged)} item(s) from Trash.", "success")
            else:
                flash("No soft-deleted items were eligible to purge.", "warning")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.trash_view"))


# =============================================================================
# Kubernetes CRD-Style YAML Console
# =============================================================================


@web_bp.route("/yaml", methods=["GET", "POST"])
def yaml_console():
    sf = current_app.extensions["corvus_session_factory"]
    results = None
    yaml_input = ""
    error_message = None

    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        exported_yaml = export_all_config_yaml(session)

        if request.method == "POST":
            yaml_input = request.form.get("yaml_text", "")
            dry_run = request.form.get("mode") == "dry_run"
            return_url = request.form.get("return_url", "").strip()
            safe_return = return_url if (return_url.startswith("/") and not return_url.startswith("//")) else ""
            try:
                results = apply_yaml_documents(
                    session,
                    yaml_input,
                    actor_id=_ctx().subject_id,
                    dry_run=dry_run,
                    is_seeder=False,
                )
                _audit(
                    "yaml_dry_run" if dry_run else "yaml_apply",
                    "crd_yaml",
                    details={"count": len(results), "items": [f"{r.kind}/{r.name}:{r.action}" for r in results]},
                )
                if dry_run:
                    if _is_htmx():
                        return render_template("partials/fairway_yaml_feedback.html", results=results, dry_run=True)
                    summary = ", ".join(f"{r.kind}/{r.name} ({r.action})" for r in results)
                    if safe_return:
                        flash(f"Dry run passed: {summary}", "success")
                        return redirect(safe_return)
                else:
                    exported_yaml = export_all_config_yaml(session)
                    flash(f"Applied {len(results)} CRD resource(s).", "success")
                    if _is_htmx():
                        resp = Response("", status=200)
                        resp.headers["HX-Redirect"] = safe_return or url_for("web.yaml_console")
                        return resp
                    if safe_return:
                        return redirect(safe_return)
            except CorvusError as exc:
                error_message = exc.message
                _audit(
                    "yaml_apply",
                    "crd_yaml",
                    status="deny" if exc.status_code == 403 else "error",
                    details={"error": exc.message},
                )
                if _is_htmx():
                    return render_template("partials/fairway_yaml_feedback.html", error_message=exc.message), exc.status_code
                if safe_return:
                    flash(exc.message, "error")
                    return redirect(safe_return)

        return render_template(
            "yaml_console.html",
            active_nav="yaml",
            ctx=_ctx(),
            nav_perms=nav_perms,
            yaml_input=yaml_input,
            exported_yaml=exported_yaml,
            results=results,
            error_message=error_message,
        )


# =============================================================================
# Profile (Identity, Groups, Effective Access, Personal Access Tokens, Activity)
# =============================================================================


def _render_profile_page(
    session,
    *,
    generated_pat: str | None = None,
    generated_pat_name: str | None = None,
    initial_tab_override: str | None = None,
) -> str:
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    nav_perms = _nav_permissions(session)
    oidc_user = session.scalar(
        select(OidcUser).where(OidcUser.subject_id == ctx.subject_id)
    )

    binding_rows = session.execute(
        text(
            """
            SELECT binding_id, binding_name, role_name, role_scope,
                   scope_node_id, scope_path, matched_via, rules
            FROM app.get_my_effective_bindings()
            """
        )
    ).mappings().all()
    effective_bindings = [
        {
            "binding_id": row["binding_id"],
            "binding_name": row["binding_name"],
            "role_name": row["role_name"],
            "role_scope": row["role_scope"],
            "scope_node_id": row["scope_node_id"],
            "scope_path": row["scope_path"],
            "matched_via": list(row["matched_via"] or []),
            "rules": list(row["rules"] or []),
        }
        for row in binding_rows
    ]

    recent_rows = session.execute(
        text(
            """
            SELECT id, event_timestamp, action, resource_type,
                   resource_path, status, source_ip, details
            FROM app.get_my_recent_audit_logs(:limit)
            """
        ),
        {"limit": 10},
    ).mappings().all()
    recent_activity = [dict(row) for row in recent_rows]

    all_pats = list(
        session.scalars(
            select(PersonalAccessToken).order_by(
                PersonalAccessToken.revoked_at.is_not(None).asc(),
                PersonalAccessToken.created_at.desc(),
            )
        )
    )
    my_pats = [p for p in all_pats if p.user_subject_id == ctx.subject_id]
    other_user_pats = [p for p in all_pats if p.user_subject_id != ctx.subject_id]
    can_admin_revoke_pats = has_permission(session, None, "machineAccounts", "delete")
    now_utc = datetime.now(timezone.utc)

    secrets_count = int(
        session.scalar(
            select(func.count())
            .select_from(Node)
            .where(Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        or 0
    )
    dirs_count = int(
        session.scalar(
            select(func.count())
            .select_from(Node)
            .where(Node.node_type == "directory", Node.deleted_at.is_(None))
        )
        or 0
    )
    access_summary = {
        "secrets_count": secrets_count,
        "dirs_count": dirs_count,
        "bindings_count": len(effective_bindings),
        "groups_count": len(ctx.groups),
    }

    return render_template(
        "profile.html",
        active_nav="profile",
        ctx=ctx,
        nav_perms=nav_perms,
        oidc_user=oidc_user,
        effective_bindings=effective_bindings,
        recent_activity=recent_activity,
        my_pats=my_pats,
        other_user_pats=other_user_pats,
        can_admin_revoke_pats=can_admin_revoke_pats,
        generated_pat=generated_pat,
        generated_pat_name=generated_pat_name,
        now_utc=now_utc,
        api_base_url=request.host_url.rstrip("/"),
        access_summary=access_summary,
        initial_profile_tab=initial_tab_override or "overview",
        sign_out_url=cfg.sign_out_url,
    )


@web_bp.route("/profile", methods=["GET"])
def profile_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        return _render_profile_page(session)


@web_bp.route("/profile/tokens", methods=["POST"])
def create_pat_route():
    sf = current_app.extensions["corvus_session_factory"]
    ctx = _ctx()
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip()
    expires_days_raw = (request.form.get("expires_days") or "").strip()

    try:
        if not name:
            raise CorvusError("Token name is required")
        if len(name) > 128:
            raise CorvusError("Token name must be 128 characters or fewer")

        expires_at = None
        if expires_days_raw:
            try:
                days = int(expires_days_raw)
            except ValueError as exc:
                raise CorvusError("Expiration days must be a positive integer") from exc
            if days < 1 or days > 3650:
                raise CorvusError("Expiration days must be between 1 and 3650")
            expires_at = datetime.now(timezone.utc) + timedelta(days=days)

        full_token, prefix, token_hash = generate_personal_token()
        with rls_session(sf, ctx) as session:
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
            _audit(
                "create",
                "personalAccessTokens",
                resource_id=str(pat.id),
                resource_path=pat.name,
                details={
                    "token_prefix": prefix,
                    "expires_at": expires_at.isoformat() if expires_at else None,
                },
            )
            html = _render_profile_page(
                session,
                generated_pat=full_token,
                generated_pat_name=pat.name,
                initial_tab_override="tokens",
            )
            resp = Response(html, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            return resp
    except CorvusError as exc:
        flash(exc.message, "error")
        return redirect(url_for("web.profile_view") + "#tokens")


@web_bp.route("/profile/tokens/<uuid:pat_id>/revoke", methods=["POST"])
def revoke_pat_route(pat_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    ctx = _ctx()
    try:
        with rls_session(sf, ctx) as session:
            pat = session.get(PersonalAccessToken, pat_id)
            if not pat:
                raise NotFoundError("Personal access token not found")
            if pat.revoked_at is None:
                pat.revoked_at = datetime.now(timezone.utc)
                session.flush()
            _audit(
                "revoke",
                "personalAccessTokens",
                resource_id=str(pat.id),
                resource_path=pat.name,
                details={
                    "owner": pat.user_subject_id,
                    "token_prefix": pat.token_prefix,
                },
            )
            flash(f"Revoked personal access token '{pat.name}'.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.profile_view") + "#tokens")


# =============================================================================
# Settings (Appearance, Workspace Preferences, Platform Status)
# =============================================================================


@web_bp.route("/settings", methods=["GET"])
def settings_view():
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    with rls_session(sf, ctx) as session:
        nav_perms = _nav_permissions(session)
        show_platform_tab = bool(nav_perms["can_view_rbac"] or nav_perms["can_view_audit"])
        platform_info: dict[str, Any] | None = None
        if show_platform_tab:
            stats_row = session.execute(
                text(
                    """
                    SELECT total_versions, versions_needing_rewrap, key_versions, schema_revision
                    FROM app.get_platform_encryption_stats(:active_ver)
                    """
                ),
                {"active_ver": cfg.active_key_version},
            ).mappings().first()
            platform_info = {
                "environment": cfg.environment,
                "cipher": "AES-256-GCM",
                "active_key_version": cfg.active_key_version,
                "loaded_key_versions": sorted(cfg.master_keys.keys()),
                "reveal_timeout_seconds": cfg.reveal_timeout_seconds,
                "expiry_warning_days": cfg.expiry_warning_days,
                "require_proxy_secret": cfg.require_proxy_secret,
                "eso_base_url": cfg.eso_base_url,
                "total_versions": int(stats_row["total_versions"]) if stats_row else 0,
                "versions_needing_rewrap": int(stats_row["versions_needing_rewrap"]) if stats_row else 0,
                "db_key_versions": list(stats_row["key_versions"] or []) if stats_row else [],
                "schema_revision": stats_row["schema_revision"] if stats_row else "unknown",
            }

        return render_template(
            "settings.html",
            active_nav="settings",
            ctx=ctx,
            nav_perms=nav_perms,
            show_platform_tab=show_platform_tab,
            platform_info=platform_info,
            initial_settings_tab="appearance",
        )


# =============================================================================
# External Access (Machine Accounts + External Secrets Setup Wizard & Tester)
# =============================================================================


def _render_external_access_page(
    session,
    *,
    generated_token: str | None = None,
    generated_account_name: str | None = None,
    initial_tab_override: str | None = None,
) -> str:
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    nav_perms = _nav_permissions(session)

    can_view_ma = bool(nav_perms["can_view_machine_accounts"])
    can_create_ma = has_permission(session, None, "machineAccounts", "create")
    can_update_ma = has_permission(session, None, "machineAccounts", "update")
    can_delete_ma = has_permission(session, None, "machineAccounts", "delete")
    can_create_binding = _has_any_permission(session, "roleBindings", "create")

    accounts = list(session.scalars(select(MachineAccount).order_by(MachineAccount.name.asc()))) if can_view_ma else []
    account_yamls = {str(ma.id): export_machine_account_yaml(ma) for ma in accounts}
    ma_all_yaml = _join_yaml_docs([account_yamls[str(ma.id)] for ma in accounts]) or (
        "apiVersion: corvus.io/v1alpha1\nkind: MachineAccount\nmetadata:\n  name: eso-cluster\nspec:\n  description: External Secrets Operator\n  enabled: true\n"
    )

    eso_integrations = list_eso_integrations(session) if can_view_ma else []
    eso_roles = list_eso_readable_roles(session) if can_create_binding else []
    eso_dirs = list(
        session.scalars(
            select(Node)
            .where(Node.node_type == "directory", Node.deleted_at.is_(None))
            .order_by(Node.full_path.asc())
        )
    )
    eso_secret_nodes = list(
        session.scalars(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.node_type == "secret", Node.deleted_at.is_(None))
            .order_by(Node.full_path.asc())
            .limit(250)
        )
    )
    eso_secrets_list: list[dict[str, Any]] = []
    for sn in eso_secret_nodes:
        if not sn.secret:
            continue
        schema = SecretTypeSchemaSpec.model_validate(sn.secret.secret_type.schema_spec)
        eso_secrets_list.append(
            {
                "id": str(sn.id),
                "name": sn.name,
                "path": sn.full_path,
                "parent_id": str(sn.parent_id) if sn.parent_id else "",
                "type_name": sn.secret.secret_type.display_name,
                "fields": [f.id for f in schema.inputs.fields],
                "labels": sn.secret.custom_metadata or {},
            }
        )

    # Deep-link pre-selection (?eso_secret=, ?eso_dir=, ?eso_ma=)
    prefill_secret_id = request.args.get("eso_secret", "").strip()
    prefill_dir_id = request.args.get("eso_dir", "").strip()
    prefill_ma_id = request.args.get("eso_ma", "").strip()
    has_eso_deeplink = bool(prefill_secret_id or prefill_dir_id or prefill_ma_id)
    if initial_tab_override:
        initial_ea_tab = initial_tab_override
    elif has_eso_deeplink or not can_view_ma:
        initial_ea_tab = "eso"
    else:
        initial_ea_tab = "machine-accounts"

    prefill_sync_mode = "single_data"
    prefill_scope_dir_id = prefill_dir_id
    prefill_secret_path = eso_secrets_list[0]["path"] if eso_secrets_list else "/production/example"
    prefill_prefix_path = (eso_dirs[0].full_path + "/") if eso_dirs else "/production/"
    if prefill_secret_id:
        for item in eso_secrets_list:
            if item["id"] == prefill_secret_id:
                prefill_secret_path = item["path"]
                if not prefill_scope_dir_id and item["parent_id"]:
                    prefill_scope_dir_id = item["parent_id"]
                break
    elif prefill_dir_id:
        prefill_sync_mode = "prefix_extract"
        for d in eso_dirs:
            if str(d.id) == prefill_dir_id:
                prefill_prefix_path = d.full_path.rstrip("/") + "/"
                break

    if can_create_ma and not prefill_ma_id:
        default_identity_mode = "create"
    elif can_view_ma and eso_integrations:
        default_identity_mode = "existing"
    else:
        default_identity_mode = "manifest_only"

    if prefill_ma_id and can_view_ma:
        default_identity_mode = "existing"

    eso_active_ma_count = sum(1 for item in eso_integrations if item["is_active"])
    eso_bound_scopes_count = sum(
        1 for item in eso_integrations for b in item["bindings"] if b["grants_secret_read"]
    )

    eso_ctx = {
        "base_url": cfg.eso_base_url,
        "integrations": eso_integrations,
        "active_ma_count": eso_active_ma_count,
        "total_ma_count": len(eso_integrations),
        "bound_scopes_count": eso_bound_scopes_count,
        "dirs": eso_dirs,
        "secrets": eso_secrets_list,
        "roles": eso_roles,
        "refresh_intervals": VALID_REFRESH_INTERVALS,
        "perms": {
            "can_view_ma": can_view_ma,
            "can_create_ma": can_create_ma,
            "can_create_binding": can_create_binding,
        },
        "prefill": {
            "identity_mode": default_identity_mode,
            "ma_id": prefill_ma_id or (str(eso_integrations[0]["account"].id) if eso_integrations else ""),
            "secret_id": prefill_secret_id or (eso_secrets_list[0]["id"] if eso_secrets_list else ""),
            "secret_path": prefill_secret_path,
            "dir_id": prefill_scope_dir_id or (str(eso_dirs[0].id) if eso_dirs else ""),
            "prefix_path": prefill_prefix_path,
            "sync_mode": prefill_sync_mode,
        },
    }

    return render_template(
        "external_access.html",
        active_nav="external_access",
        ctx=ctx,
        nav_perms=nav_perms,
        accounts=accounts,
        account_yamls=account_yamls,
        machine_accounts_all_yaml=ma_all_yaml,
        eso_store_yaml=render_default_secret_store_yaml(cfg.eso_base_url),
        generated_token=generated_token,
        generated_account_name=generated_account_name,
        can_view_ma=can_view_ma,
        can_create_ma=can_create_ma,
        can_update_ma=can_update_ma,
        can_delete_ma=can_delete_ma,
        eso_ctx=eso_ctx,
        initial_ea_tab=initial_ea_tab,
    )


@web_bp.route("/external-access", methods=["GET"])
def external_access_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        return _render_external_access_page(session)


@web_bp.route("/external-access/machine-accounts", methods=["POST"])
def create_machine_account_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    expires_days_raw = request.form.get("expires_days", "").strip()
    expires_at = None
    if expires_days_raw:
        days = int(expires_days_raw)
        if days > 0:
            expires_at = datetime.now(timezone.utc) + timedelta(days=days)

    try:
        full_token, prefix, token_hash = generate_machine_token()
        with rls_session(sf, _ctx()) as session:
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
                enabled=True,
                created_by=_ctx().subject_id,
            )
            session.add(ma)
            session.flush()
            _audit("create", "machineAccounts", resource_id=str(ma.id), resource_path=ma.name)
            html = _render_external_access_page(
                session,
                generated_token=full_token,
                generated_account_name=ma.name,
                initial_tab_override="machine-accounts",
            )
            resp = Response(html, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            return resp
    except Exception as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        flash(msg, "error")
        return redirect(url_for("web.external_access_view"))


@web_bp.route("/external-access/machine-accounts/<uuid:ma_id>/rotate", methods=["POST"])
def rotate_machine_account_token(ma_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    expires_days_raw = request.form.get("expires_days", "").strip()
    expires_at = None
    if expires_days_raw and int(expires_days_raw) > 0:
        expires_at = datetime.now(timezone.utc) + timedelta(days=int(expires_days_raw))

    try:
        full_token, prefix, token_hash = generate_machine_token()
        with rls_session(sf, _ctx()) as session:
            ma = session.get(MachineAccount, ma_id)
            if not ma:
                raise NotFoundError("MachineAccount not found")
            if not has_permission(session, None, "machineAccounts", "update"):
                raise PermissionDeniedError("Not permitted to rotate MachineAccount tokens")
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
            _audit("rotate_token", "machineAccounts", resource_id=str(ma.id), resource_path=ma.name)
            html = _render_external_access_page(
                session,
                generated_token=full_token,
                generated_account_name=ma.name,
                initial_tab_override="machine-accounts",
            )
            resp = Response(html, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            return resp
    except CorvusError as exc:
        flash(exc.message, "error")
        return redirect(url_for("web.external_access_view"))


@web_bp.route("/external-access/machine-accounts/<uuid:ma_id>/toggle", methods=["POST"])
def toggle_machine_account(ma_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            ma = session.get(MachineAccount, ma_id)
            if not ma:
                raise NotFoundError("MachineAccount not found")
            if not has_permission(session, None, "machineAccounts", "update"):
                raise PermissionDeniedError("Not permitted to update MachineAccount")
            ma.enabled = not ma.enabled
            session.flush()
            _audit("update", "machineAccounts", resource_id=str(ma.id), resource_path=ma.name, details={"enabled": ma.enabled})
            flash(f"MachineAccount '{ma.name}' {'enabled' if ma.enabled else 'disabled'}.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.external_access_view"))


@web_bp.route("/external-access/machine-accounts/<uuid:ma_id>/delete", methods=["POST"])
def delete_machine_account(ma_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            ma = session.get(MachineAccount, ma_id)
            if not ma:
                raise NotFoundError("MachineAccount not found")
            if not has_permission(session, None, "machineAccounts", "delete"):
                raise PermissionDeniedError("Not permitted to delete MachineAccount")
            name = ma.name
            session.delete(ma)
            session.flush()
            _audit("delete", "machineAccounts", resource_id=str(ma_id), resource_path=name)
            flash(f"MachineAccount '{name}' deleted.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.external_access_view"))


@web_bp.route("/external-access/eso/wizard/provision", methods=["POST"])
def eso_wizard_provision_route():
    """HTMX endpoint for the Settings -> External Secrets Setup Wizard.

    Atomically provisions optional MachineAccount + directory RoleBindings under PostgreSQL RLS
    and renders spec-accurate ESO v1/v1beta1 manifests (redacted by default, with live token toggle).
    """
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()

    identity_mode = (request.form.get("identity_mode") or "manifest_only").strip()
    existing_ma_raw = (request.form.get("existing_ma_id") or "").strip()
    new_ma_name = (request.form.get("new_ma_name") or "").strip()
    new_ma_desc = (request.form.get("new_ma_description") or "").strip()
    new_ma_exp_raw = (request.form.get("new_ma_expires_days") or "").strip()
    role_name = (request.form.get("role_name") or "eso-reader").strip() or "eso-reader"
    raw_dir_ids = [v.strip() for v in request.form.getlist("scope_dir_ids") if v.strip()]

    store_kind = (request.form.get("store_kind") or "SecretStore").strip()
    api_version = (request.form.get("api_version") or "external-secrets.io/v1").strip()
    store_name = (request.form.get("store_name") or "corvus-webhook").strip()
    namespace = (request.form.get("namespace") or "default").strip()
    auth_secret_name = (request.form.get("auth_secret_name") or "corvus-eso-token").strip()
    auth_secret_namespace = (request.form.get("auth_secret_namespace") or "").strip()
    allowed_namespaces_raw = (request.form.get("allowed_namespaces") or "").strip()
    refresh_interval = (request.form.get("refresh_interval") or "1h").strip()
    sync_mode = (request.form.get("sync_mode") or "single_data").strip()
    secret_id_raw = (request.form.get("secret_id") or "").strip()
    secret_path_raw = (request.form.get("secret_path") or "").strip()
    secret_version_raw = (request.form.get("secret_version") or "").strip()
    prefix_dir_id_raw = (request.form.get("prefix_dir_id") or "").strip()
    prefix_path_raw = (request.form.get("prefix_path") or "").strip()
    label_selector = (request.form.get("label_selector") or "").strip()
    external_secret_name = (request.form.get("external_secret_name") or "").strip()
    target_secret_name = (request.form.get("target_secret_name") or "").strip()
    ca_provider_type = (request.form.get("ca_provider_type") or "none").strip()
    ca_provider_name = (request.form.get("ca_provider_name") or "").strip()
    ca_provider_key = (request.form.get("ca_provider_key") or "ca.crt").strip()

    try:
        existing_ma_id = uuid.UUID(existing_ma_raw) if (identity_mode == "existing" and existing_ma_raw) else None
        new_ma_expires_days: int | None = None
        if new_ma_exp_raw:
            new_ma_expires_days = int(new_ma_exp_raw)
            if new_ma_expires_days < 1:
                raise CorvusError("Token expiration days must be a positive integer")
        scope_dir_ids = [uuid.UUID(d) for d in raw_dir_ids] if identity_mode != "manifest_only" else []
        allowed_namespaces = parse_allowed_namespaces(allowed_namespaces_raw)

        with rls_session(sf, ctx) as session:
            # Resolve target secret / prefix metadata under caller RLS
            resolved_secret_path = secret_path_raw or "/production/example"
            resolved_secret_fields = ["content"]
            resolved_secret_name = "corvus-secret"
            if secret_id_raw:
                sec_node = session.scalar(
                    select(Node)
                    .options(joinedload(Node.secret).joinedload(Secret.secret_type))
                    .where(
                        Node.id == uuid.UUID(secret_id_raw),
                        Node.node_type == "secret",
                        Node.deleted_at.is_(None),
                    )
                )
                if sec_node and sec_node.secret:
                    resolved_secret_path = sec_node.full_path
                    resolved_secret_name = sec_node.name
                    schema = SecretTypeSchemaSpec.model_validate(sec_node.secret.secret_type.schema_spec)
                    resolved_secret_fields = [f.id for f in schema.inputs.fields]

            resolved_prefix_path = prefix_path_raw or "/production/"
            resolved_prefix_name = "corvus-bundle"
            if prefix_dir_id_raw:
                dir_node = session.scalar(
                    select(Node).where(
                        Node.id == uuid.UUID(prefix_dir_id_raw),
                        Node.node_type == "directory",
                        Node.deleted_at.is_(None),
                    )
                )
                if dir_node:
                    resolved_prefix_path = dir_node.full_path.rstrip("/") + "/"
                    resolved_prefix_name = dir_node.name

            default_es_name = sanitize_k8s_name(
                resolved_prefix_name if sync_mode == "prefix_extract" else resolved_secret_name,
                fallback="corvus-synced-secret",
            )

            # Validate manifest options BEFORE mutating DB so invalid K8s options never half-provision
            pre_opts = ESOWizardOptions(
                eso_base_url=cfg.eso_base_url,
                api_version=api_version,
                store_kind=store_kind,
                store_name=store_name or "corvus-webhook",
                namespace=namespace or "default",
                auth_secret_name=auth_secret_name or "corvus-eso-token",
                auth_secret_namespace=auth_secret_namespace,
                allowed_namespaces=allowed_namespaces,
                token_value=None,
                refresh_interval=refresh_interval,
                sync_mode=sync_mode,
                external_secret_name=external_secret_name or default_es_name,
                target_secret_name=target_secret_name or external_secret_name or default_es_name,
                secret_path=resolved_secret_path,
                secret_fields=resolved_secret_fields,
                secret_version=secret_version_raw,
                prefix_path=resolved_prefix_path,
                label_selector=label_selector,
                ca_provider_type=ca_provider_type,
                ca_provider_name=ca_provider_name,
                ca_provider_key=ca_provider_key,
            ).normalized()

            prov = provision_eso_wizard(
                session,
                actor_id=ctx.subject_id,
                identity_mode=identity_mode,
                existing_ma_id=existing_ma_id,
                new_ma_name=new_ma_name,
                new_ma_description=new_ma_desc,
                new_ma_expires_days=new_ma_expires_days,
                scope_dir_ids=scope_dir_ids,
                role_name=role_name,
            )

            ma = prov["machine_account"]
            if prov["created_account"] and ma is not None:
                _audit(
                    "create",
                    "machineAccounts",
                    resource_id=str(ma.id),
                    resource_path=ma.name,
                    details={"source": "eso_wizard"},
                )
            for cb in prov["created_bindings"]:
                _audit(
                    "create",
                    "roleBindings",
                    resource_id=cb["id"],
                    resource_path=cb["scope_path"],
                    details={
                        "source": "eso_wizard",
                        "binding_name": cb["name"],
                        "role": cb["role_name"],
                        "machine_account": ma.name if ma else None,
                    },
                )

            final_opts = ESOWizardOptions(
                **{**pre_opts.__dict__, "token_value": prov["generated_token"]}
            ).normalized()
            manifests = render_eso_manifests(final_opts)

            _audit(
                "eso_wizard_provision",
                "machineAccounts",
                resource_id=str(ma.id) if ma else None,
                resource_path=ma.name if ma else None,
                details={
                    "identity_mode": identity_mode,
                    "created_account": prov["created_account"],
                    "created_bindings": [b["scope_path"] for b in prov["created_bindings"]],
                    "skipped_bindings": [b["scope_path"] for b in prov["skipped_bindings"]],
                    "store_kind": final_opts.store_kind,
                    "api_version": final_opts.api_version,
                    "sync_mode": final_opts.sync_mode,
                },
            )

            html = render_template(
                "partials/eso_wizard_result.html",
                error_message=None,
                opts=final_opts,
                prov=prov,
                manifests=manifests,
                has_live_token=bool(prov["generated_token"]),
            )
            resp = Response(html, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            return resp
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "eso_wizard_provision",
            "machineAccounts",
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"identity_mode": identity_mode, "error": msg},
        )
        return (
            render_template("partials/eso_wizard_result.html", error_message=msg),
            status_code,
        )


@web_bp.route("/external-access/eso/test", methods=["POST"])
def eso_access_test_route():
    """HTMX endpoint simulating real MachineAccount RLS access (zero plaintext decryption)."""
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()

    ma_id_raw = (request.form.get("test_ma_id") or "").strip()
    mode = (request.form.get("test_mode") or "path").strip().lower()
    path = (request.form.get("test_path") or "").strip()
    prefix = (request.form.get("test_prefix") or "/").strip()
    selector = (request.form.get("test_selector") or "").strip()

    try:
        if not ma_id_raw:
            raise CorvusError("Select a MachineAccount to test")
        ma_id = uuid.UUID(ma_id_raw)
        with rls_session(sf, ctx) as caller_session:
            result = simulate_eso_access(
                sf,
                caller_session=caller_session,
                ma_id=ma_id,
                mode=mode,
                path=path,
                prefix=prefix,
                selector=selector,
                warning_days=cfg.expiry_warning_days,
            )
            _audit(
                "eso_access_test",
                "machineAccounts",
                resource_id=str(ma_id),
                resource_path=result["account_name"],
                status="allow" if result["ok"] else "deny",
                details={
                    "mode": result["mode"],
                    "target": result["target"],
                    "selector": result["selector"],
                    "http_status": result["http_status"],
                    "total_matched": result["total_matched_count"],
                },
            )
            return render_template("partials/eso_test_result.html", error_message=None, result=result)
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "eso_access_test",
            "machineAccounts",
            resource_id=ma_id_raw or None,
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"error": msg},
        )
        return (
            render_template("partials/eso_test_result.html", error_message=msg, result=None),
            status_code,
        )
