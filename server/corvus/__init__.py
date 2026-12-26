from __future__ import annotations

from datetime import datetime, timezone

from flask import Flask, jsonify, request
from sqlalchemy import text

from corvus.api.eso import eso_bp
from corvus.api.v1 import api_v1_bp
from corvus.audit.logger import configure_logging
from corvus.config import CorvusConfig
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_app_engine, get_session_factory
from corvus.maintain.cli import register_maintain_cli
from corvus.secrets.expiry import evaluate_expiry
from corvus.security.headers import apply_security_headers, get_csrf_token
from corvus.settings import get_runtime_settings
from corvus.web.routes import web_bp


def create_app(config: CorvusConfig | None = None) -> Flask:
    cfg = config or CorvusConfig.from_env()
    configure_logging(cfg.log_level)

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.secret_key = cfg.flask_secret_key
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = cfg.csrf_cookie_secure

    engine = create_app_engine(cfg.database_url)
    session_factory = get_session_factory(engine)
    crypto = EnvelopeCrypto(cfg.master_keys, cfg.active_key_version)

    app.extensions["corvus_config"] = cfg
    app.extensions["corvus_engine"] = engine
    app.extensions["corvus_session_factory"] = session_factory
    app.extensions["corvus_crypto"] = crypto

    app.register_blueprint(eso_bp)
    app.register_blueprint(api_v1_bp)
    app.register_blueprint(web_bp)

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

    @app.after_request
    def set_headers(response):
        is_static = request.path.startswith("/static/")
        return apply_security_headers(response, is_static=is_static)

    @app.route("/healthz", methods=["GET"])
    def healthz():
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return jsonify({"status": "ok"}), 200
        except Exception:
            return jsonify({"status": "error"}), 503

    register_maintain_cli(app, cfg)
    return app
