from __future__ import annotations

import csv
import io
import json
import math
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from flask import Response, current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import func, select
from sqlalchemy.orm import joinedload

from corvus.audit.logger import apply_audit_log_filters
from corvus.auth.machine_token import create_machine_account, rotate_machine_account
from corvus.crd.engine import (
    apply_yaml_documents,
    export_all_config_yaml,
    export_machine_account_yaml,
    export_secret_type_yaml,
)
from corvus.db.models import AuditLog, MachineAccount, RoleBinding, Secret, SecretType
from corvus.db.rls import rls_session
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
)
from corvus.web.helpers import (
    _audit,
    _ctx,
    _has_any_permission,
    _htmx_or_flash_error,
    _htmx_redirect,
    _is_htmx,
    _join_yaml_docs,
    _nav_permissions,
    web_bp,
)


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
        can_create = has_permission(session, None, "secretTypes", "create")
        can_update = has_permission(session, None, "secretTypes", "update")
        can_delete = has_permission(session, None, "secretTypes", "delete")
        return render_template(
            "secret_types.html",
            active_nav="secret_types",
            ctx=_ctx(),
            nav_perms=nav_perms,
            secret_types=types,
            type_yamls=type_yamls,
            types_json_map=types_json_map,
            secret_types_all_yaml=secret_types_all_yaml,
            can_create=can_create,
            can_update=can_update,
            can_delete=can_delete,
            yaml_editable=can_create or can_update,
            initial_filter=request.args.get("q", "").strip(),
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
            return _htmx_redirect(url_for("web.secret_types_view"))
    except Exception as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("create", "secretTypes", status="deny" if status_code == 403 else "error", details={"name": name, "error": msg})
        return _htmx_or_flash_error(msg, url_for("web.secret_types_view"), status_code=status_code)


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
            return _htmx_redirect(url_for("web.secret_types_view"))
    except Exception as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("update", "secretTypes", resource_id=str(type_id), status="deny" if status_code == 403 else "error", details={"error": msg})
        return _htmx_or_flash_error(msg, url_for("web.secret_types_view"), status_code=status_code)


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


def _apply_audit_filters(stmt):
    return apply_audit_log_filters(
        stmt,
        AuditLog,
        action=request.args.get("action", "").strip(),
        actor=request.args.get("actor", "").strip(),
        status=request.args.get("status", "").strip(),
        path_q=request.args.get("path", "").strip(),
        date_from=request.args.get("date_from", "").strip(),
        date_to=request.args.get("date_to", "").strip(),
        strict_dates=False,
    )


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


_ALLOWED_RETURN_ENDPOINTS = {
    "/groups": "web.groups_view",
    "/machine-accounts": "web.machine_accounts_view",
    "/rbac": "web.rbac_view",
    "/secret-types": "web.secret_types_view",
    "/yaml": "web.yaml_console",
}
_ALLOWED_RETURN_FRAGMENTS = frozenset({"yaml", "roles"})


def _safe_return_url(raw: str) -> str:
    candidate = raw.strip()
    if not candidate or "\\" in candidate:
        return ""
    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or parsed.path.startswith("//"):
        return ""
    if parsed.query:
        return ""
    endpoint = _ALLOWED_RETURN_ENDPOINTS.get(parsed.path)
    if endpoint is not None:
        base = url_for(endpoint)
    elif parsed.path.startswith("/nodes/"):
        raw_id = parsed.path[len("/nodes/") :]
        try:
            node_id = uuid.UUID(raw_id)
        except ValueError:
            return ""
        base = url_for("web.node_detail", node_id=node_id)
    else:
        return ""
    if parsed.fragment in _ALLOWED_RETURN_FRAGMENTS:
        return f"{base}#{parsed.fragment}"
    return base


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
            safe_return = _safe_return_url(request.form.get("return_url", ""))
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
                        return render_template("partials/crd_yaml_feedback.html", results=results, dry_run=True)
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
                    return render_template("partials/crd_yaml_feedback.html", error_message=exc.message), exc.status_code
                if safe_return:
                    flash(exc.message, "error")
                    return redirect(safe_return)

        yaml_editable = (
            nav_perms["can_create_any_dir"]
            or nav_perms["can_manage_secret_types"]
            or has_permission(session, None, "roles", "create")
            or has_permission(session, None, "roles", "update")
            or has_permission(session, None, "roleBindings", "create")
            or _has_any_permission(session, "roleBindings", "create")
            or has_permission(session, None, "machineAccounts", "create")
            or has_permission(session, None, "machineAccounts", "update")
        )
        return render_template(
            "yaml_console.html",
            active_nav="yaml",
            ctx=_ctx(),
            nav_perms=nav_perms,
            yaml_input=yaml_input,
            exported_yaml=exported_yaml,
            results=results,
            error_message=error_message,
            yaml_editable=yaml_editable,
        )


def _render_machine_accounts_page(
    session,
    *,
    generated_token: str | None = None,
    generated_account_name: str | None = None,
) -> str | tuple[str, int]:
    ctx = _ctx()
    nav_perms = _nav_permissions(session)
    if not nav_perms["can_view_machine_accounts"]:
        return (
            render_template(
                "error.html",
                code=403,
                title="Access denied",
                message="Missing machineAccounts:list permission.",
            ),
            403,
        )

    can_create_ma = has_permission(session, None, "machineAccounts", "create")
    can_update_ma = has_permission(session, None, "machineAccounts", "update")
    can_delete_ma = has_permission(session, None, "machineAccounts", "delete")

    now_utc = datetime.now(timezone.utc)
    accounts = list(session.scalars(select(MachineAccount).order_by(MachineAccount.name.asc())))
    account_yamls = {str(ma.id): export_machine_account_yaml(ma) for ma in accounts}
    ma_bindings_map: dict[str, list[dict[str, str]]] = {ma.name: [] for ma in accounts}
    visible_bindings = list(
        session.scalars(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .order_by(RoleBinding.name.asc())
        )
    )
    for rb in visible_bindings:
        role_name = rb.role.name if rb.role else "unknown"
        scope_path = rb.scope_node.full_path if rb.scope_node else "cluster-wide"
        for subj in rb.subjects or []:
            if isinstance(subj, dict) and subj.get("kind") == "MachineAccount":
                sname = str(subj.get("name") or "")
                if sname in ma_bindings_map:
                    ma_bindings_map[sname].append(
                        {"role_name": role_name, "scope_path": scope_path, "binding_name": rb.name}
                    )
    ma_remaining_days = {
        str(ma.id): str(max(1, math.ceil((ma.expires_at - now_utc).total_seconds() / 86400)))
        if (ma.expires_at and ma.expires_at > now_utc)
        else ""
        for ma in accounts
    }
    ma_all_yaml = _join_yaml_docs([account_yamls[str(ma.id)] for ma in accounts]) or (
        "apiVersion: corvus.io/v1alpha1\nkind: MachineAccount\nmetadata:\n"
        "  name: eso-cluster\nspec:\n  description: External Secrets Operator\n  enabled: true\n"
    )

    return render_template(
        "machine_accounts.html",
        active_nav="machine_accounts",
        ctx=ctx,
        nav_perms=nav_perms,
        accounts=accounts,
        account_yamls=account_yamls,
        ma_bindings_map=ma_bindings_map,
        ma_remaining_days=ma_remaining_days,
        machine_accounts_all_yaml=ma_all_yaml,
        generated_token=generated_token,
        generated_account_name=generated_account_name,
        now_utc=now_utc,
        api_base_url=request.host_url.rstrip("/"),
        can_create_ma=can_create_ma,
        can_update_ma=can_update_ma,
        can_delete_ma=can_delete_ma,
        yaml_editable=can_create_ma or can_update_ma,
        initial_filter=request.args.get("q", "").strip(),
    )


@web_bp.route("/external-access", methods=["GET"])
def external_access_redirect():
    return redirect(url_for("web.machine_accounts_view"), code=302)


@web_bp.route("/machine-accounts", methods=["GET"])
def machine_accounts_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        return _render_machine_accounts_page(session)


@web_bp.route("/machine-accounts", methods=["POST"])
def create_machine_account_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    expires_days_raw = request.form.get("expires_days", "").strip()

    try:
        with rls_session(sf, _ctx()) as session:
            ma, full_token = create_machine_account(
                session,
                name=name,
                description=description,
                expires_days=expires_days_raw or None,
                enabled=True,
                created_by=_ctx().subject_id,
            )
            _audit(
                "create",
                "machineAccounts",
                resource_id=str(ma.id),
                resource_path=ma.name,
                details={"token_prefix": ma.token_prefix},
            )
            rendered = _render_machine_accounts_page(
                session,
                generated_token=full_token,
                generated_account_name=ma.name,
            )
            if isinstance(rendered, tuple):
                return rendered
            resp = Response(rendered, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            if _is_htmx():
                resp.headers["HX-Retarget"] = "body"
                resp.headers["HX-Reswap"] = "innerHTML"
                resp.headers["HX-Push-Url"] = url_for("web.machine_accounts_view")
            return resp
    except CorvusError as exc:
        _audit(
            "create",
            "machineAccounts",
            status="deny" if exc.status_code == 403 else "error",
            details={"name": name, "error": exc.message},
        )
        return _htmx_or_flash_error(exc.message, url_for("web.machine_accounts_view"), status_code=exc.status_code)


@web_bp.route("/machine-accounts/<uuid:ma_id>/rotate", methods=["POST"])
def rotate_machine_account_token(ma_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    expires_days_raw = request.form.get("expires_days", "").strip()

    try:
        with rls_session(sf, _ctx()) as session:
            ma, full_token = rotate_machine_account(
                session,
                ma_id=ma_id,
                expires_days=expires_days_raw or None,
            )
            _audit(
                "rotate_token",
                "machineAccounts",
                resource_id=str(ma.id),
                resource_path=ma.name,
                details={"token_prefix": ma.token_prefix},
            )
            rendered = _render_machine_accounts_page(
                session,
                generated_token=full_token,
                generated_account_name=ma.name,
            )
            if isinstance(rendered, tuple):
                return rendered
            resp = Response(rendered, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            if _is_htmx():
                resp.headers["HX-Retarget"] = "body"
                resp.headers["HX-Reswap"] = "innerHTML"
                resp.headers["HX-Push-Url"] = url_for("web.machine_accounts_view")
            return resp
    except CorvusError as exc:
        return _htmx_or_flash_error(exc.message, url_for("web.machine_accounts_view"), status_code=exc.status_code)


@web_bp.route("/machine-accounts/<uuid:ma_id>/toggle", methods=["POST"])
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
    return redirect(url_for("web.machine_accounts_view"))


@web_bp.route("/machine-accounts/<uuid:ma_id>/delete", methods=["POST"])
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
    return redirect(url_for("web.machine_accounts_view"))
