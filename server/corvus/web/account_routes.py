from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

from flask import Response, current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import func, select, text

from corvus.api.v1.auth_device import DEVICE_AAD_NAMESPACE, get_external_base_url, normalize_user_code
from corvus.auth.personal_token import PAT_MAX_EXPIRES_DAYS, create_personal_access_token
from corvus.db.models import AuditLog, Node, OidcUser, PersonalAccessToken, PlatformSetting
from corvus.db.rls import rls_session
from corvus.maintain.rotation import get_kek_inventory_rls
from corvus.rbac.service import has_permission
from corvus.secrets.service import CorvusError, NotFoundError
from corvus.settings import (
    DEFAULT_BANNER_BG,
    DEFAULT_BANNER_FG,
    get_runtime_settings,
    is_valid_sign_out_url,
    reset_runtime_platform_settings,
    upsert_platform_settings,
    validate_hex_color,
)
from corvus.web.helpers import (
    _audit,
    _ctx,
    _htmx_or_flash_error,
    _is_htmx,
    _nav_permissions,
    web_bp,
)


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

    my_pats = list(
        session.scalars(
            select(PersonalAccessToken).order_by(
                PersonalAccessToken.revoked_at.is_not(None).asc(),
                PersonalAccessToken.created_at.desc(),
            )
        )
    )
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

    runtime = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        cfg,
    )
    return render_template(
        "profile.html",
        active_nav="profile",
        ctx=ctx,
        nav_perms=nav_perms,
        oidc_user=oidc_user,
        effective_bindings=effective_bindings,
        recent_activity=recent_activity,
        my_pats=my_pats,
        generated_pat=generated_pat,
        generated_pat_name=generated_pat_name,
        now_utc=now_utc,
        api_base_url=request.host_url.rstrip("/"),
        access_summary=access_summary,
        initial_profile_tab=initial_tab_override or "overview",
        sign_out_url=runtime.sign_out_url,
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

    max_ttl = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).pat_max_ttl_days

    try:
        with rls_session(sf, ctx) as session:
            pat, full_token = create_personal_access_token(
                session,
                ctx=ctx,
                name=name,
                description=description,
                expires_days=expires_days_raw,
                max_expires_days=max_ttl if max_ttl > 0 else None,
            )
            _audit(
                "create",
                "personalAccessTokens",
                resource_id=str(pat.id),
                resource_path=pat.name,
                details={
                    "token_prefix": pat.token_prefix,
                    "expires_at": pat.expires_at.isoformat(),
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
            if _is_htmx():
                resp.headers["HX-Retarget"] = "body"
                resp.headers["HX-Reswap"] = "innerHTML"
                resp.headers["HX-Push-Url"] = url_for("web.profile_view") + "#tokens"
            return resp
    except CorvusError as exc:
        return _htmx_or_flash_error(exc.message, url_for("web.profile_view") + "#tokens", status_code=exc.status_code)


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


@web_bp.route("/settings", methods=["GET"])
def settings_view():
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    runtime = get_runtime_settings(current_app.extensions["corvus_engine"], cfg)
    with rls_session(sf, ctx) as session:
        nav_perms = _nav_permissions(session)
        show_platform_tab = bool(nav_perms["can_view_rbac"] or nav_perms["can_view_audit"])
        can_manage_app_name = has_permission(session, None, "roles", "update")
        platform_info: dict[str, Any] | None = None
        kek_inventory = None
        dr_activity: dict[str, Any] = {}
        if show_platform_tab:
            kek_inventory = get_kek_inventory_rls(session, cfg)
            platform_info = {
                "environment": cfg.environment,
                "cipher": "AES-256-GCM",
                "active_key_version": cfg.active_key_version,
                "loaded_key_versions": kek_inventory.loaded_key_versions,
                "reveal_timeout_seconds": runtime.reveal_timeout_seconds,
                "expiry_warning_days": runtime.expiry_warning_days,
                "eso_audit_dedupe_seconds": runtime.eso_audit_dedupe_seconds,
                "sign_out_url": runtime.sign_out_url,
                "env_banner_text": runtime.env_banner_text,
                "env_banner_bg": runtime.env_banner_bg,
                "env_banner_fg": runtime.env_banner_fg,
                "pat_max_ttl_days": runtime.pat_max_ttl_days,
                "audit_retention_days": runtime.audit_retention_days,
                "require_proxy_secret": cfg.require_proxy_secret,
                "total_versions": kek_inventory.total_versions,
                "versions_needing_rewrap": kek_inventory.versions_needing_rewrap,
                "db_key_versions": kek_inventory.db_key_versions,
                "schema_revision": kek_inventory.schema_revision,
            }
            if nav_perms["can_view_audit"]:
                for action_key in ("rotate_keys", "backup_create", "backup_restore"):
                    latest_ev = session.scalar(
                        select(AuditLog)
                        .where(AuditLog.action == action_key)
                        .order_by(AuditLog.id.desc())
                        .limit(1)
                    )
                    if latest_ev is not None:
                        dr_activity[action_key] = {
                            "timestamp": latest_ev.timestamp,
                            "actor_id": latest_ev.actor_id,
                            "status": latest_ev.status,
                            "details": latest_ev.details or {},
                        }

    return render_template(
        "settings.html",
        active_nav="settings",
        ctx=ctx,
        nav_perms=nav_perms,
        show_platform_tab=show_platform_tab,
        platform_info=platform_info,
        kek_inventory=kek_inventory,
        dr_activity=dr_activity,
        can_manage_app_name=can_manage_app_name,
        initial_settings_tab="appearance",
    )


@web_bp.route("/settings/app-name", methods=["POST"])
def settings_app_name_update():
    sf = current_app.extensions["corvus_session_factory"]
    ctx = _ctx()
    raw_name = (request.form.get("app_name") or "").strip()
    if not raw_name:
        flash("Application name cannot be empty.", "error")
        return redirect(url_for("web.settings_view") + "#platform")
    if len(raw_name) > 64:
        flash("Application name must be 64 characters or fewer.", "error")
        return redirect(url_for("web.settings_view") + "#platform")

    with rls_session(sf, ctx) as session:
        if not has_permission(session, None, "roles", "update"):
            flash("Permission denied: cluster administrator access is required.", "error")
            return redirect(url_for("web.settings_view") + "#platform")

        setting = session.scalar(
            select(PlatformSetting).where(PlatformSetting.key == "app_name")
        )
        if setting is None:
            session.add(
                PlatformSetting(
                    key="app_name",
                    value=raw_name,
                    updated_by=ctx.subject_id,
                )
            )
        else:
            setting.value = raw_name
            setting.updated_at = datetime.now(timezone.utc)
            setting.updated_by = ctx.subject_id

        _audit(
            "update_platform_setting",
            "platform_setting",
            resource_id="app_name",
            details={"app_name": raw_name},
        )
        flash(f"Application name updated to '{raw_name}'.", "success")

    return redirect(url_for("web.settings_view") + "#platform")


def _parse_int_field(name: str, raw: str | None, *, min_value: int, max_value: int) -> int:
    cleaned = (raw or "").strip()
    try:
        val = int(cleaned)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer between {min_value} and {max_value}.") from exc
    if val < min_value or val > max_value:
        raise ValueError(f"{name} must be between {min_value} and {max_value}.")
    return val


@web_bp.route("/settings/platform", methods=["POST"])
def settings_platform_update():
    sf = current_app.extensions["corvus_session_factory"]
    ctx = _ctx()

    try:
        reveal_timeout = _parse_int_field(
            "Reveal auto-mask timeout",
            request.form.get("reveal_timeout_seconds"),
            min_value=5,
            max_value=3600,
        )
        expiry_warning = _parse_int_field(
            "Expiry warning threshold",
            request.form.get("expiry_warning_days"),
            min_value=1,
            max_value=365,
        )
        eso_dedupe = _parse_int_field(
            "ESO audit deduplication window",
            request.form.get("eso_audit_dedupe_seconds"),
            min_value=0,
            max_value=86400,
        )
        pat_max_ttl = _parse_int_field(
            "PAT max lifetime",
            request.form.get("pat_max_ttl_days"),
            min_value=0,
            max_value=3650,
        )
        audit_retention = _parse_int_field(
            "Audit retention days",
            request.form.get("audit_retention_days"),
            min_value=1,
            max_value=3650,
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("web.settings_view") + "#platform")

    sign_out_url = (request.form.get("sign_out_url") or "").strip()
    if not sign_out_url or not is_valid_sign_out_url(sign_out_url):
        flash("Sign-out URL must start with '/' or 'https://'.", "error")
        return redirect(url_for("web.settings_view") + "#platform")

    banner_text = (request.form.get("env_banner_text") or "").strip()
    if len(banner_text) > 160:
        flash("Classification banner text must be 160 characters or fewer.", "error")
        return redirect(url_for("web.settings_view") + "#platform")

    banner_bg = validate_hex_color(request.form.get("env_banner_bg"), default=DEFAULT_BANNER_BG)
    banner_fg = validate_hex_color(request.form.get("env_banner_fg"), default=DEFAULT_BANNER_FG)

    updates = {
        "reveal_timeout_seconds": str(reveal_timeout),
        "expiry_warning_days": str(expiry_warning),
        "eso_audit_dedupe_seconds": str(eso_dedupe),
        "sign_out_url": sign_out_url,
        "env_banner_text": banner_text,
        "env_banner_bg": banner_bg,
        "env_banner_fg": banner_fg,
        "pat_max_ttl_days": str(pat_max_ttl),
        "audit_retention_days": str(audit_retention),
    }

    with rls_session(sf, ctx) as session:
        if not has_permission(session, None, "roles", "update"):
            flash("Permission denied: cluster administrator access is required.", "error")
            return redirect(url_for("web.settings_view") + "#platform")

        upsert_platform_settings(session, updates, actor_id=ctx.subject_id)
        _audit(
            "update_platform_settings",
            "platform_setting",
            details=updates,
        )
        flash("Platform settings updated.", "success")

    return redirect(url_for("web.settings_view") + "#platform")


@web_bp.route("/settings/platform/reset", methods=["POST"])
def settings_platform_reset():
    sf = current_app.extensions["corvus_session_factory"]
    ctx = _ctx()

    with rls_session(sf, ctx) as session:
        if not has_permission(session, None, "roles", "update"):
            flash("Permission denied: cluster administrator access is required.", "error")
            return redirect(url_for("web.settings_view") + "#platform")

        reset_runtime_platform_settings(session)
        _audit("reset_platform_settings", "platform_setting")
        flash("Runtime platform settings reset to environment defaults.", "success")

    return redirect(url_for("web.settings_view") + "#platform")


def _build_cli_pat_name(client_name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", (client_name or "host").strip()).strip("-._")[:48] or "host"
    suffix = secrets.token_hex(3)
    return f"corvus-cli-{slug}-{suffix}"


@web_bp.route("/device", methods=["GET"])
def device_verify_view():
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    runtime = get_runtime_settings(current_app.extensions["corvus_engine"], cfg)
    max_ttl = min(PAT_MAX_EXPIRES_DAYS, runtime.pat_max_ttl_days) if runtime.pat_max_ttl_days > 0 else PAT_MAX_EXPIRES_DAYS
    default_ttl = min(30, max_ttl)

    raw_code = (request.args.get("code") or "").strip()
    norm_code = normalize_user_code(raw_code) if raw_code else ""
    pending_device = None
    lookup_error = None

    with rls_session(sf, ctx) as session:
        nav_perms = _nav_permissions(session)
        if norm_code:
            row = session.execute(
                text(
                    """
                    SELECT id, user_code, client_name, requested_ip, status, expires_at, created_at
                    FROM app.lookup_cli_device_by_user_code(:user_code)
                    """
                ),
                {"user_code": norm_code},
            ).mappings().first()
            if row:
                pending_device = dict(row)
            else:
                lookup_error = "Invalid or expired verification code."

        return render_template(
            "device_verify.html",
            active_nav="",
            ctx=ctx,
            nav_perms=nav_perms,
            pending_device=pending_device,
            submitted_code=norm_code,
            lookup_error=lookup_error,
            completed_state=None,
            default_ttl_days=default_ttl,
            max_ttl_days=max_ttl,
        )


@web_bp.route("/device", methods=["POST"])
def device_verify_submit():
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    crypto = current_app.extensions["corvus_crypto"]
    ctx = _ctx()
    runtime = get_runtime_settings(current_app.extensions["corvus_engine"], cfg)
    max_ttl = min(PAT_MAX_EXPIRES_DAYS, runtime.pat_max_ttl_days) if runtime.pat_max_ttl_days > 0 else PAT_MAX_EXPIRES_DAYS
    default_ttl = min(30, max_ttl)

    norm_code = normalize_user_code(request.form.get("user_code"))
    decision = (request.form.get("decision") or "").strip().lower()
    expires_days_raw = (request.form.get("expires_days") or str(default_ttl)).strip()

    with rls_session(sf, ctx) as session:
        nav_perms = _nav_permissions(session)
        row = session.execute(
            text(
                """
                SELECT id, user_code, client_name, requested_ip, status, expires_at, created_at
                FROM app.lookup_cli_device_by_user_code(:user_code)
                """
            ),
            {"user_code": norm_code},
        ).mappings().first()

        if not row:
            return render_template(
                "device_verify.html",
                active_nav="",
                ctx=ctx,
                nav_perms=nav_perms,
                pending_device=None,
                submitted_code=norm_code,
                lookup_error="Verification code expired or already used. Run 'corvus login' again.",
                completed_state=None,
                default_ttl_days=default_ttl,
                max_ttl_days=max_ttl,
            ), 400

        if decision == "deny":
            session.execute(
                text("SELECT app.deny_cli_device_code(:id, :denied_by)"),
                {"id": row["id"], "denied_by": ctx.subject_id},
            )
            _audit(
                "cli_device_deny",
                "auth",
                resource_id=str(row["id"]),
                status="deny",
                details={"client_name": row["client_name"], "requested_ip": row["requested_ip"]},
            )
            return render_template(
                "device_verify.html",
                active_nav="",
                ctx=ctx,
                nav_perms=nav_perms,
                pending_device=None,
                submitted_code="",
                lookup_error=None,
                completed_state="denied",
                default_ttl_days=default_ttl,
                max_ttl_days=max_ttl,
            )

        try:
            pat_name = _build_cli_pat_name(str(row["client_name"] or "host"))
            pat, full_token = create_personal_access_token(
                session,
                ctx=ctx,
                name=pat_name,
                description=f"corvus-cli device login from {row['client_name'] or row['requested_ip'] or 'CLI'}",
                expires_days=expires_days_raw,
                max_expires_days=runtime.pat_max_ttl_days if runtime.pat_max_ttl_days > 0 else None,
            )
        except CorvusError as exc:
            flash(exc.message, "error")
            return redirect(url_for("web.device_verify_view", code=norm_code))

        blob = crypto.encrypt_secret(
            {"token": full_token},
            node_id=row["id"],
            secret_type_id=DEVICE_AAD_NAMESPACE,
            version=1,
        )
        ok = bool(
            session.execute(
                text(
                    """
                    SELECT app.approve_cli_device_code(
                        :id, :approved_by, :pat_id, :pat_name, :pat_expires_at,
                        :encrypted_pat, :wrapped_dek, :key_version
                    )
                    """
                ),
                {
                    "id": row["id"],
                    "approved_by": ctx.subject_id,
                    "pat_id": pat.id,
                    "pat_name": pat.name,
                    "pat_expires_at": pat.expires_at,
                    "encrypted_pat": blob.encrypted_payload,
                    "wrapped_dek": blob.wrapped_dek,
                    "key_version": blob.key_version,
                },
            ).scalar_one()
        )
        if not ok:
            raise CorvusError("Device code expired before approval could complete", status_code=409)

        _audit(
            "cli_device_approve",
            "personalAccessTokens",
            resource_id=str(pat.id),
            resource_path=pat.name,
            details={
                "device_code_id": str(row["id"]),
                "client_name": row["client_name"],
                "requested_ip": row["requested_ip"],
                "expires_at": pat.expires_at.isoformat(),
            },
        )
        return render_template(
            "device_verify.html",
            active_nav="",
            ctx=ctx,
            nav_perms=nav_perms,
            pending_device=None,
            submitted_code="",
            lookup_error=None,
            completed_state="approved",
            approved_pat_name=pat.name,
            approved_expires_at=pat.expires_at.strftime("%Y-%m-%d %H:%M UTC"),
            default_ttl_days=default_ttl,
            max_ttl_days=max_ttl,
        )


def _cli_login_ttl_presets(max_ttl: int) -> list[tuple[int, str]]:
    candidates = [
        (1, "1 day (24h)"),
        (7, "7 days"),
        (30, "30 days"),
    ]
    presets = [(days, label) for days, label in candidates if days <= max_ttl]
    if not presets:
        presets = [(max_ttl, f"{max_ttl} day" if max_ttl == 1 else f"{max_ttl} days")]
    return presets


def _build_cli_login_commands(server_url: str, token: str | None = None) -> dict[str, str]:
    http_flag = " --allow-insecure-http" if server_url.startswith("http://") else ""
    device_cmd = f"corvus{http_flag} login --url {server_url}"
    out = {"device_cmd": device_cmd}
    if token:
        out["login_cmd"] = f"corvus{http_flag} login --url {server_url} --token {token}"
        out["stdin_cmd"] = f"printf '%s' '{token}' | corvus{http_flag} login --url {server_url} --token-stdin"
        out["env_cmd"] = f"export CORVUS_URL='{server_url}' CORVUS_TOKEN='{token}'"
    return out


@web_bp.route("/cli-login", methods=["GET"])
def cli_login_view():
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    runtime = get_runtime_settings(current_app.extensions["corvus_engine"], cfg)
    max_ttl = min(PAT_MAX_EXPIRES_DAYS, runtime.pat_max_ttl_days) if runtime.pat_max_ttl_days > 0 else PAT_MAX_EXPIRES_DAYS
    presets = _cli_login_ttl_presets(max_ttl)
    default_ttl = presets[0][0]
    server_url = get_external_base_url()
    commands = _build_cli_login_commands(server_url)

    with rls_session(sf, ctx) as session:
        nav_perms = _nav_permissions(session)
        return render_template(
            "cli_login.html",
            active_nav="profile",
            ctx=ctx,
            nav_perms=nav_perms,
            server_url=server_url,
            ttl_presets=presets,
            default_ttl_days=default_ttl,
            max_ttl_days=max_ttl,
            commands=commands,
            issued=None,
        )


@web_bp.route("/cli-login", methods=["POST"])
def cli_login_generate():
    sf = current_app.extensions["corvus_session_factory"]
    cfg = current_app.extensions["corvus_config"]
    ctx = _ctx()
    runtime = get_runtime_settings(current_app.extensions["corvus_engine"], cfg)
    max_ttl = min(PAT_MAX_EXPIRES_DAYS, runtime.pat_max_ttl_days) if runtime.pat_max_ttl_days > 0 else PAT_MAX_EXPIRES_DAYS
    presets = _cli_login_ttl_presets(max_ttl)
    default_ttl = presets[0][0]
    server_url = get_external_base_url()

    expires_days_raw = (request.form.get("expires_days") or str(default_ttl)).strip()
    custom_label = (request.form.get("token_label") or "").strip()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    suffix = secrets.token_hex(2)
    if custom_label:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", custom_label).strip("-")[:48] or "session"
        pat_name = f"cli-{slug}-{suffix}"
    else:
        pat_name = f"cli-login-{ts}-{suffix}"

    try:
        with rls_session(sf, ctx) as session:
            nav_perms = _nav_permissions(session)
            pat, full_token = create_personal_access_token(
                session,
                ctx=ctx,
                name=pat_name,
                description="Issued via Web UI Copy login command",
                expires_days=expires_days_raw,
                max_expires_days=runtime.pat_max_ttl_days if runtime.pat_max_ttl_days > 0 else None,
            )
            _audit(
                "create",
                "personalAccessTokens",
                resource_id=str(pat.id),
                resource_path=pat.name,
                details={
                    "via": "web_cli_login",
                    "token_prefix": pat.token_prefix,
                    "expires_at": pat.expires_at.isoformat(),
                },
            )
            commands = _build_cli_login_commands(server_url, full_token)
            html = render_template(
                "cli_login.html",
                active_nav="profile",
                ctx=ctx,
                nav_perms=nav_perms,
                server_url=server_url,
                ttl_presets=presets,
                default_ttl_days=default_ttl,
                max_ttl_days=max_ttl,
                commands=commands,
                issued={
                    "token": full_token,
                    "pat_id": str(pat.id),
                    "pat_name": pat.name,
                    "token_prefix": pat.token_prefix,
                    "expires_at": pat.expires_at.strftime("%Y-%m-%d %H:%M UTC"),
                },
            )
            resp = Response(html, status=200)
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            return resp
    except CorvusError as exc:
        flash(exc.message, "error")
        return redirect(url_for("web.cli_login_view"))
