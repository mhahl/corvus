from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from flask import Response, current_app, jsonify, request
from sqlalchemy import func, select

from corvus.api.v1 import (
    api_audit,
    api_ctx,
    api_v1_bp,
    json_body,
    parse_bool_param,
    serialize_audit_log,
    serialize_machine_account,
    serialize_pat,
)
from corvus.audit.logger import apply_audit_log_filters
from corvus.auth.machine_token import create_machine_account, rotate_machine_account
from corvus.auth.personal_token import create_personal_access_token
from corvus.settings import (
    DEFAULT_BANNER_BG,
    DEFAULT_BANNER_FG,
    get_runtime_settings,
    is_valid_sign_out_url,
    reset_runtime_platform_settings,
    upsert_platform_settings,
    validate_hex_color,
)
from corvus.crd.engine import apply_yaml_documents, export_all_config_yaml
from corvus.db.models import AuditLog, MachineAccount, PersonalAccessToken
from corvus.db.rls import rls_session
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
)


def _sf():
    return current_app.extensions["corvus_session_factory"]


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
    enabled = parse_bool_param(body.get("enabled"), default=True)
    with rls_session(_sf(), api_ctx()) as session:
        ma, full_token = create_machine_account(
            session,
            name=name,
            description=description,
            expires_days=body.get("expires_days"),
            enabled=enabled,
            created_by=api_ctx().subject_id,
        )
        api_audit(
            "create",
            "machineAccounts",
            resource_id=str(ma.id),
            resource_path=ma.name,
            details={"token_prefix": ma.token_prefix},
        )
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
    with rls_session(_sf(), api_ctx()) as session:
        ma_refreshed, full_token = rotate_machine_account(
            session,
            ma_id=ma_id,
            expires_days=body.get("expires_days"),
        )
        api_audit(
            "rotate_token",
            "machineAccounts",
            resource_id=str(ma_refreshed.id),
            resource_path=ma_refreshed.name,
            details={"token_prefix": ma_refreshed.token_prefix},
        )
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
    body = json_body(required=True)
    name = (body.get("name") or "").strip()
    description = (body.get("description") or "").strip()

    max_ttl = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).pat_max_ttl_days

    with rls_session(_sf(), ctx) as session:
        pat, full_token = create_personal_access_token(
            session,
            ctx=ctx,
            name=name,
            description=description,
            expires_days=body.get("expires_days"),
            max_expires_days=max_ttl if max_ttl > 0 else None,
        )
        api_audit(
            "create",
            "personalAccessTokens",
            resource_id=str(pat.id),
            resource_path=pat.name,
            details={"token_prefix": pat.token_prefix, "expires_at": pat.expires_at.isoformat()},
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

        stmt = apply_audit_log_filters(
            select(AuditLog),
            AuditLog,
            action=action,
            actor=actor,
            status=status,
            path_q=path_q,
            date_from=date_from,
            date_to=date_to,
            strict_dates=True,
        )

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


def _serialize_platform_settings(runtime) -> dict[str, object]:
    return {
        "app_name": runtime.app_name,
        "reveal_timeout_seconds": runtime.reveal_timeout_seconds,
        "expiry_warning_days": runtime.expiry_warning_days,
        "eso_audit_dedupe_seconds": runtime.eso_audit_dedupe_seconds,
        "sign_out_url": runtime.sign_out_url,
        "env_banner_text": runtime.env_banner_text,
        "env_banner_bg": runtime.env_banner_bg,
        "env_banner_fg": runtime.env_banner_fg,
        "pat_max_ttl_days": runtime.pat_max_ttl_days,
        "audit_retention_days": runtime.audit_retention_days,
    }


@api_v1_bp.route("/settings/platform", methods=["GET"])
def get_platform_settings_api():
    with rls_session(_sf(), api_ctx()) as session:
        if not (
            has_permission(session, None, "roles", "list")
            or has_permission(session, None, "auditLogs", "list")
            or has_permission(session, None, "roles", "update")
        ):
            raise PermissionDeniedError("Administrator or audit permission required")
        runtime = get_runtime_settings(
            current_app.extensions["corvus_engine"],
            current_app.extensions["corvus_config"],
        )
        return jsonify({"settings": _serialize_platform_settings(runtime)})


@api_v1_bp.route("/settings/platform", methods=["PUT", "PATCH"])
def update_platform_settings_api():
    ctx = api_ctx()
    body = json_body(required=True)
    updates: dict[str, str] = {}

    if "app_name" in body:
        val = str(body.get("app_name") or "").strip()
        if not val or len(val) > 64:
            raise CorvusError("'app_name' must be 1-64 characters", status_code=400)
        updates["app_name"] = val

    int_specs = {
        "reveal_timeout_seconds": (5, 3600),
        "expiry_warning_days": (1, 365),
        "eso_audit_dedupe_seconds": (0, 86400),
        "pat_max_ttl_days": (0, 3650),
        "audit_retention_days": (1, 3650),
    }
    for key, (lo, hi) in int_specs.items():
        if key in body:
            try:
                iv = int(body[key])
            except (TypeError, ValueError) as exc:
                raise CorvusError(f"'{key}' must be an integer between {lo} and {hi}", status_code=400) from exc
            if iv < lo or iv > hi:
                raise CorvusError(f"'{key}' must be between {lo} and {hi}", status_code=400)
            updates[key] = str(iv)

    if "sign_out_url" in body:
        url_val = str(body.get("sign_out_url") or "").strip()
        if not url_val or not is_valid_sign_out_url(url_val):
            raise CorvusError("'sign_out_url' must start with '/' or 'https://'", status_code=400)
        updates["sign_out_url"] = url_val

    if "env_banner_text" in body:
        txt = str(body.get("env_banner_text") or "").strip()
        if len(txt) > 160:
            raise CorvusError("'env_banner_text' must be 160 characters or fewer", status_code=400)
        updates["env_banner_text"] = txt

    if "env_banner_bg" in body:
        updates["env_banner_bg"] = validate_hex_color(str(body.get("env_banner_bg") or ""), default=DEFAULT_BANNER_BG)
    if "env_banner_fg" in body:
        updates["env_banner_fg"] = validate_hex_color(str(body.get("env_banner_fg") or ""), default=DEFAULT_BANNER_FG)

    if not updates:
        raise CorvusError("No recognized setting fields provided", status_code=400)

    with rls_session(_sf(), ctx) as session:
        if ctx.subject_type != "user" or not has_permission(session, None, "roles", "update"):
            raise PermissionDeniedError("Cluster administrator access is required")
        upsert_platform_settings(session, updates, actor_id=ctx.subject_id)
        api_audit("update_platform_settings", "platform_setting", details=updates)

    runtime = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    )
    return jsonify({"settings": _serialize_platform_settings(runtime)})


@api_v1_bp.route("/settings/platform/reset", methods=["POST"])
def reset_platform_settings_api():
    ctx = api_ctx()
    with rls_session(_sf(), ctx) as session:
        if ctx.subject_type != "user" or not has_permission(session, None, "roles", "update"):
            raise PermissionDeniedError("Cluster administrator access is required")
        reset_runtime_platform_settings(session)
        api_audit("reset_platform_settings", "platform_setting")

    runtime = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    )
    return jsonify({"reset": True, "settings": _serialize_platform_settings(runtime)})
