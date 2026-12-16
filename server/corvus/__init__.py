from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import click
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from flask import Flask, jsonify, request
from sqlalchemy import select, text
from sqlalchemy.orm import joinedload

from corvus.api.eso import eso_bp
from corvus.api.v1 import api_v1_bp
from corvus.audit.logger import configure_logging, write_audit_event
from corvus.config import CorvusConfig
from corvus.crd.seeder import seed_builtin_yaml
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_app_engine, create_migrator_engine, get_session_factory
from corvus.db.models import Node, Secret, SecretVersion
from corvus.dr.cli import register_dr_cli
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

    _register_cli(app, cfg)
    return app


def _register_cli(app: Flask, cfg: CorvusConfig) -> None:
    @app.cli.command("migrate")
    def migrate_cmd() -> None:
        """Run Alembic database migrations under corvus_migrator."""
        candidates = [
            Path.cwd(),
            Path(__file__).resolve().parent.parent,
            Path("/app"),
        ]
        root = next((p for p in candidates if (p / "alembic.ini").is_file()), None)
        if root is None:
            raise FileNotFoundError("Could not locate alembic.ini")
        alembic_cfg = AlembicConfig(str(root / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(root / "migrations"))
        alembic_command.upgrade(alembic_cfg, "head")
        click.echo("Database migrations applied cleanly.")

    @app.cli.command("seed")
    def seed_cmd() -> None:
        """Idempotently seed built-in Roles, SecretTypes, and bootstrap admin bindings under corvus_migrator."""
        migrator_engine = create_migrator_engine(cfg.migrator_database_url)
        migrator_sf = get_session_factory(migrator_engine)
        try:
            with migrator_sf() as session:
                with session.begin():
                    results = seed_builtin_yaml(
                        session,
                        bootstrap_admin_group=cfg.bootstrap_admin_group,
                        bootstrap_admin_user=cfg.bootstrap_admin_user,
                    )
            for res in results:
                click.echo(f"{res.kind}/{res.name}: {res.action}")
        finally:
            migrator_engine.dispose()

    @app.cli.command("rotate-keys")
    def rotate_keys_cmd() -> None:
        """Re-wrap all SecretVersion DEKs under the active KEK version (runs under corvus_migrator)."""
        migrator_engine = create_migrator_engine(cfg.migrator_database_url)
        migrator_sf = get_session_factory(migrator_engine)
        crypto = EnvelopeCrypto(cfg.master_keys, cfg.active_key_version)
        rotated = 0
        try:
            with migrator_sf() as session:
                with session.begin():
                    rows = session.scalars(
                        select(SecretVersion).where(SecretVersion.key_version != cfg.active_key_version)
                    ).all()
                    for sv in rows:
                        new_wrapped, new_ver = crypto.rewrap_dek(
                            sv.wrapped_dek, sv.key_version, node_id=sv.node_id
                        )
                        # Secret versions are immutable for payload; update only wrapped_dek & key_version
                        # via explicit SQL while temporarily disabling the payload trigger inside migrator tx.
                        session.execute(
                            text("ALTER TABLE secret_versions DISABLE TRIGGER trg_secret_versions_immutable")
                        )
                        session.execute(
                            text(
                                """
                                UPDATE secret_versions
                                SET wrapped_dek = :wrapped_dek, key_version = :key_version
                                WHERE id = :id
                                """
                            ),
                            {"wrapped_dek": new_wrapped, "key_version": new_ver, "id": sv.id},
                        )
                        session.execute(
                            text("ALTER TABLE secret_versions ENABLE TRIGGER trg_secret_versions_immutable")
                        )
                        rotated += 1
            click.echo(f"Re-wrapped {rotated} secret version DEK(s) to key version v{cfg.active_key_version}.")
        finally:
            migrator_engine.dispose()

    @app.cli.command("audit-prune")
    @click.option(
        "--older-than-days",
        type=int,
        default=None,
        help="Delete audit logs older than N days (defaults to platform setting audit_retention_days or 90).",
    )
    def audit_prune_cmd(older_than_days: int | None) -> None:
        """Prune historical audit logs older than N days (runs exclusively under corvus_migrator)."""
        migrator_engine = create_migrator_engine(cfg.migrator_database_url)
        effective_days = (
            get_runtime_settings(migrator_engine, cfg).audit_retention_days
            if older_than_days is None
            else older_than_days
        )
        if effective_days < 1:
            migrator_engine.dispose()
            raise click.BadParameter("--older-than-days must be >= 1")
        cutoff = datetime.now(timezone.utc) - timedelta(days=effective_days)
        try:
            with migrator_engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.audit_prune', 'on', true)"))
                deleted = conn.execute(
                    text("DELETE FROM audit_logs WHERE timestamp < :cutoff"),
                    {"cutoff": cutoff},
                ).rowcount
            click.echo(f"Pruned {deleted} audit log record(s) older than {cutoff.isoformat()}.")
        finally:
            migrator_engine.dispose()

    @app.cli.command("check-expiring")
    @click.option(
        "--days",
        type=int,
        default=None,
        help="Include active secrets expiring within N days (defaults to CORVUS_EXPIRY_WARNING_DAYS).",
    )
    @click.option(
        "--expired-only",
        is_flag=True,
        default=False,
        help="Report only secrets that are already expired.",
    )
    @click.option(
        "--json",
        "as_json",
        is_flag=True,
        default=False,
        help="Emit machine-readable JSON output (metadata only, never secret values).",
    )
    @click.option(
        "--fail-on-expired",
        is_flag=True,
        default=False,
        help="Exit with code 2 when one or more active secrets are expired.",
    )
    def check_expiring_cmd(
        days: int | None,
        expired_only: bool,
        as_json: bool,
        fail_on_expired: bool,
    ) -> None:
        """Report expired and soon-to-expire secrets (metadata only; runs under corvus_migrator)."""
        migrator_engine = create_migrator_engine(cfg.migrator_database_url)
        warning_days = (
            get_runtime_settings(migrator_engine, cfg).expiry_warning_days
            if days is None
            else days
        )
        if warning_days < 0:
            migrator_engine.dispose()
            raise click.BadParameter("--days must be >= 0")

        now = datetime.now(timezone.utc)
        migrator_sf = get_session_factory(migrator_engine)
        try:
            with migrator_sf() as session:
                stmt = (
                    select(Node, Secret)
                    .join(Secret, Secret.node_id == Node.id)
                    .options(joinedload(Secret.secret_type))
                    .where(
                        Node.node_type == "secret",
                        Node.deleted_at.is_(None),
                        Secret.expires_at.is_not(None),
                    )
                )
                if expired_only:
                    stmt = stmt.where(Secret.expires_at <= now)
                else:
                    stmt = stmt.where(Secret.expires_at <= now + timedelta(days=warning_days))
                stmt = stmt.order_by(Secret.expires_at.asc(), Node.full_path.asc())
                rows = session.execute(stmt).all()

                items: list[dict[str, object]] = []
                expired_count = 0
                expiring_count = 0
                for node, sec in rows:
                    info = evaluate_expiry(sec.expires_at, warning_days=warning_days, now=now)
                    if info.is_expired:
                        expired_count += 1
                    else:
                        expiring_count += 1
                    items.append(
                        {
                            "id": str(node.id),
                            "path": node.full_path,
                            "secret_type": sec.secret_type.name,
                            "current_version": sec.current_version,
                            "expires_at": info.isoformat,
                            "status": info.status,
                            "days_remaining": info.days_remaining,
                        }
                    )
        finally:
            migrator_engine.dispose()

        if as_json:
            click.echo(
                json.dumps(
                    {
                        "checked_at": now.isoformat(),
                        "warning_days": warning_days,
                        "expired_only": expired_only,
                        "expired_count": expired_count,
                        "expiring_count": expiring_count,
                        "total": len(items),
                        "secrets": items,
                    },
                    indent=2,
                )
            )
        else:
            if not items:
                click.echo(f"No expired or expiring secrets (within {warning_days} day(s)).")
            else:
                click.echo(
                    f"Found {expired_count} expired and {expiring_count} expiring secret(s) (within {warning_days}d):"
                )
                for item in items:
                    click.echo(
                        f"  [{str(item['status']).upper():8}] {item['path']} "
                        f"({item['secret_type']}, v{item['current_version']}) - expires {item['expires_at']}"
                    )

        if fail_on_expired and expired_count > 0:
            sys.exit(2)

    @app.cli.command("revoke-user")
    @click.option(
        "--subject",
        required=True,
        help="User subject ID (e.g. dev@corvus.local) whose PATs and cached OIDC groups should be revoked.",
    )
    def revoke_user_cmd(subject: str) -> None:
        """Revoke active PATs and purge cached OIDC group memberships for an offboarded user (runs under corvus_migrator)."""
        clean_subject = subject.strip()
        if not clean_subject:
            raise click.BadParameter("--subject must be non-empty")

        migrator_engine = create_migrator_engine(cfg.migrator_database_url)
        now = datetime.now(timezone.utc)
        try:
            with migrator_engine.begin() as conn:
                revoked_pats = conn.execute(
                    text(
                        """
                        UPDATE personal_access_tokens
                        SET revoked_at = :now
                        WHERE user_subject_id = :subject AND revoked_at IS NULL
                        """
                    ),
                    {"now": now, "subject": clean_subject},
                ).rowcount or 0
                cleared_groups = conn.execute(
                    text("DELETE FROM oidc_group_memberships WHERE user_subject_id = :subject"),
                    {"subject": clean_subject},
                ).rowcount or 0

            write_audit_event(
                migrator_engine,
                actor_type="system",
                actor_id="corvus_migrator",
                action="revoke_user_access",
                resource_type="users",
                resource_path=clean_subject,
                status="allow",
                details={
                    "revoked_pats": int(revoked_pats),
                    "cleared_oidc_memberships": int(cleared_groups),
                },
            )
            click.echo(
                f"Offboarded '{clean_subject}': revoked {revoked_pats} PAT(s) and cleared {cleared_groups} cached OIDC group membership(s)."
            )
        finally:
            migrator_engine.dispose()

    register_dr_cli(app, cfg)
