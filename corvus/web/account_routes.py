from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from flask import Response, current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import func, select, text

from corvus.auth.personal_token import create_personal_access_token
from corvus.db.models import Node, OidcUser, PersonalAccessToken, PlatformSetting
from corvus.db.rls import rls_session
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
                "total_versions": int(stats_row["total_versions"]) if stats_row else 0,
                "versions_needing_rewrap": int(stats_row["versions_needing_rewrap"]) if stats_row else 0,
                "db_key_versions": list(stats_row["key_versions"] or []) if stats_row else [],
                "schema_revision": stats_row["schema_revision"] if stats_row else "unknown",
            }

        runtime = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        cfg,
    )
    return render_template(
            "settings.html",
            active_nav="settings",
            ctx=ctx,
            nav_perms=nav_perms,
            show_platform_tab=show_platform_tab,
            platform_info=platform_info,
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
