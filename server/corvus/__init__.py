from __future__ import annotations

import os
import re
import time
import uuid
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as pkg_version

import structlog
from flask import Flask, g, got_request_exception, jsonify, request
from sqlalchemy import text

from corvus.api.eso import eso_bp
from corvus.api.v1 import api_v1_bp
from corvus.audit.logger import configure_logging, describe_db_target, get_logger
from corvus.auth.oidc_proxy import get_client_ip
from corvus.config import CorvusConfig
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_app_engine, get_session_factory
from corvus.maintain.cli import register_maintain_cli
from corvus.metrics import (
    classify_http_request,
    dec_http_in_progress,
    inc_http_in_progress,
    record_http_request,
    set_metrics_enabled,
)
from corvus.secrets.expiry import evaluate_expiry
from corvus.security.headers import apply_security_headers, get_csrf_token
from corvus.settings import get_runtime_settings
from corvus.web.routes import web_bp

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _app_version() -> str:
    try:
        return pkg_version("corvus")
    except PackageNotFoundError:
        return "dev"


def _resolve_request_id() -> str:
    incoming = (request.headers.get("X-Request-ID") or "").strip()
    if incoming and _REQUEST_ID_RE.fullmatch(incoming):
        return incoming
    return uuid.uuid4().hex[:16]


def _log_unhandled_exception(sender: Flask, exception: BaseException, **extra) -> None:
    """Log unhandled Flask request exceptions with request correlation and full traceback."""
    ctx = getattr(g, "rls_ctx", None)
    get_logger("corvus.http").error(
        "unhandled_request_exception",
        method=request.method,
        path=request.path,
        endpoint=request.endpoint,
        source_ip=get_client_ip(request),
        actor_type=ctx.subject_type if ctx else None,
        actor_id=ctx.subject_id if ctx else None,
        exc_info=(type(exception), exception, exception.__traceback__),
    )


def create_app(config: CorvusConfig | None = None) -> Flask:
    cfg = config or CorvusConfig.from_env()
    configure_logging(cfg.log_level, cfg.log_format)
    set_metrics_enabled(cfg.metrics_enabled)

    app_log = get_logger("corvus.app")
    http_log = get_logger("corvus.http")

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.secret_key = cfg.flask_secret_key
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = cfg.csrf_cookie_secure

    engine = create_app_engine(cfg.database_url, echo=cfg.sql_echo)
    session_factory = get_session_factory(engine)
    crypto = EnvelopeCrypto(cfg.master_keys, cfg.active_key_version)

    app.extensions["corvus_config"] = cfg
    app.extensions["corvus_engine"] = engine
    app.extensions["corvus_session_factory"] = session_factory
    app.extensions["corvus_crypto"] = crypto

    app.register_blueprint(eso_bp)
    app.register_blueprint(api_v1_bp)
    app.register_blueprint(web_bp)

    got_request_exception.connect(_log_unhandled_exception, app)

    @app.template_filter("utc_iso")
    def utc_iso_filter(dt: datetime | None) -> str:
        if dt is None:
            return "-"
        dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        return dt_utc.strftime("%Y-%m-%d %H:%M:%SZ")

    @app.template_filter("relative_time")
    def relative_time_filter(dt: datetime | None) -> str:
        if dt is None:
            return "-"
        dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        delta_s = int((datetime.now(timezone.utc) - dt_utc).total_seconds())
        if delta_s < 0:
            return dt_utc.strftime("%Y-%m-%d %H:%M:%SZ")
        if delta_s < 60:
            return "just now"
        if delta_s < 3600:
            return f"{delta_s // 60}m ago"
        if delta_s < 86400:
            return f"{delta_s // 3600}h ago"
        days = delta_s // 86400
        if days <= 30:
            return f"{days}d ago"
        return dt_utc.strftime("%Y-%m-%d")

    @app.context_processor
    def inject_globals():
        runtime = get_runtime_settings(engine, cfg) if not request.path.startswith("/static/") else None

        def expiry_info(secret_obj):
            warning_days = runtime.expiry_warning_days if runtime else cfg.expiry_warning_days
            if secret_obj is None:
                return evaluate_expiry(None, warning_days=warning_days)
            return evaluate_expiry(secret_obj.expires_at, warning_days=warning_days)

        return {
            "app_name": runtime.app_name if runtime else "Corvus",
            "csrf_token": get_csrf_token,
            "frontend_debug": bool(app.debug or cfg.log_level == "DEBUG"),
            "reveal_timeout_seconds": runtime.reveal_timeout_seconds if runtime else cfg.reveal_timeout_seconds,
            "expiry_warning_days": runtime.expiry_warning_days if runtime else cfg.expiry_warning_days,
            "sign_out_url": runtime.sign_out_url if runtime else cfg.sign_out_url,
            "env_banner_text": runtime.env_banner_text if runtime else "",
            "env_banner_bg": runtime.env_banner_bg if runtime else "#15803d",
            "env_banner_fg": runtime.env_banner_fg if runtime else "#ffffff",
            "expiry_info": expiry_info,
        }

    @app.before_request
    def bind_request_logging_context():
        structlog.contextvars.clear_contextvars()
        req_id = _resolve_request_id()
        g.request_id = req_id
        g.request_start_mono = time.monotonic()
        structlog.contextvars.bind_contextvars(request_id=req_id)

        track_http, plane, route = classify_http_request(
            path=request.path,
            blueprint=request.blueprint,
            endpoint=request.endpoint,
            url_rule=request.url_rule.rule if request.url_rule is not None else None,
        )
        g.metrics_track_http = track_http
        g.metrics_plane = plane
        g.metrics_route = route
        g.metrics_in_progress_active = False
        if track_http:
            inc_http_in_progress(plane)
            g.metrics_in_progress_active = True

    @app.after_request
    def finalize_response_and_log(response):
        is_static = request.path.startswith("/static/")
        apply_security_headers(response, is_static=is_static)

        req_id = getattr(g, "request_id", None)
        if req_id:
            response.headers["X-Request-ID"] = req_id

        start_mono = getattr(g, "request_start_mono", None)
        duration_s = (time.monotonic() - start_mono) if start_mono is not None else None
        duration_ms = round(duration_s * 1000.0, 2) if duration_s is not None else None
        ctx = getattr(g, "rls_ctx", None)
        status_code = response.status_code

        if getattr(g, "metrics_track_http", False):
            record_http_request(
                method=request.method,
                plane=getattr(g, "metrics_plane", "other"),
                route=getattr(g, "metrics_route", "unmatched"),
                status_code=status_code,
                duration_seconds=duration_s,
            )

        log_fields = {
            "method": request.method,
            "path": request.path,
            "endpoint": request.endpoint,
            "status": status_code,
            "duration_ms": duration_ms,
            "source_ip": get_client_ip(request),
            "is_htmx": request.headers.get("HX-Request", "").lower() == "true",
        }
        if ctx is not None:
            log_fields["actor_type"] = ctx.subject_type
            log_fields["actor_id"] = ctx.subject_id

        is_low_noise = is_static or request.path == "/healthz"
        if status_code >= 500:
            http_log.error("http_request", **log_fields)
        elif status_code >= 400:
            http_log.warning("http_request", **log_fields)
        elif is_low_noise:
            http_log.debug("http_request", **log_fields)
        else:
            http_log.info("http_request", **log_fields)

        return response

    @app.teardown_request
    def clear_request_logging_context(_exc=None):
        if getattr(g, "metrics_in_progress_active", False):
            g.metrics_in_progress_active = False
            dec_http_in_progress(getattr(g, "metrics_plane", "other"))
        structlog.contextvars.clear_contextvars()

    @app.route("/healthz", methods=["GET"])
    def healthz():
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return jsonify({"status": "ok"}), 200
        except Exception as exc:
            app_log.warning("healthz_db_check_failed", error_type=type(exc).__name__)
            return jsonify({"status": "error"}), 503

    register_maintain_cli(app, cfg)

    app_log.info(
        "corvus_app_started",
        version=_app_version(),
        environment=cfg.environment,
        log_level=cfg.log_level,
        log_format=cfg.log_format,
        pid=os.getpid(),
        active_key_version=cfg.active_key_version,
        loaded_key_versions=sorted(cfg.master_keys.keys()),
        require_proxy_secret=cfg.require_proxy_secret,
        reveal_timeout_seconds=cfg.reveal_timeout_seconds,
        expiry_warning_days=cfg.expiry_warning_days,
        metrics_enabled=cfg.metrics_enabled,
        metrics_bind=cfg.metrics_bind if cfg.metrics_enabled else None,
        metrics_auth_enabled=bool(cfg.metrics_token),
        metrics_db_stats_enabled=cfg.metrics_db_stats_enabled,
        **describe_db_target(cfg.database_url),
    )
    return app
