"""Day-2 PostgreSQL maintenance and Master KEK lifecycle CLI commands for corvus-maintain."""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import click
from sqlalchemy import select, text
from sqlalchemy.orm import joinedload

from corvus.audit.logger import write_audit_event
from corvus.config import CorvusConfig
from corvus.crd.seeder import seed_builtin_yaml
from corvus.db.engine import create_migrator_engine, get_session_factory
from corvus.db.models import Node, Secret
from corvus.maintain.archive import run_alembic_upgrade
from corvus.maintain.crypto_utils import write_secret_file
from corvus.maintain.rotation import (
    KekRotationError,
    generate_master_kek,
    get_kek_inventory_migrator,
    rotate_master_keys,
)
from corvus.secrets.expiry import evaluate_expiry
from corvus.settings import DEFAULT_AUDIT_RETENTION_DAYS

EXIT_OK = 0
EXIT_CHECK_FAILED = 2


def _read_db_setting_int(
    engine: Any,
    key: str,
    *,
    default: int,
    min_value: int,
    max_value: int,
) -> int:
    try:
        with engine.connect() as conn:
            raw = conn.execute(
                text("SELECT value FROM platform_settings WHERE key = :key"),
                {"key": key},
            ).scalar_one_or_none()
        if raw is not None and str(raw).strip():
            val = int(str(raw).strip())
            return max(min_value, min(max_value, val))
    except Exception:
        pass
    return default


def build_ops_commands(
    *,
    cfg: CorvusConfig | None,
    get_migrator_url: Any,
    load_optional_master_keys: Any,
) -> list[click.Command]:
    """Build Day-2 maintenance and Master KEK Click commands for corvus-maintain & Flask CLI."""

    @click.command("migrate")
    def migrate_cmd() -> None:
        """Run Alembic database migrations to head under corvus_migrator."""
        migrator_url = get_migrator_url(cfg)
        run_alembic_upgrade(migrator_url, "head")
        click.echo("Database migrations applied cleanly.")

    @click.command("seed")
    def seed_cmd() -> None:
        """Idempotently seed built-in Roles, SecretTypes, and bootstrap admin bindings under corvus_migrator."""
        migrator_url = get_migrator_url(cfg)
        bootstrap_group = (
            cfg.bootstrap_admin_group
            if cfg is not None
            else os.environ.get("CORVUS_BOOTSTRAP_ADMIN_GROUP", "").strip()
        )
        bootstrap_user = (
            cfg.bootstrap_admin_user
            if cfg is not None
            else os.environ.get("CORVUS_BOOTSTRAP_ADMIN_USER", "").strip()
        )
        migrator_engine = create_migrator_engine(migrator_url)
        migrator_sf = get_session_factory(migrator_engine)
        try:
            with migrator_sf() as session:
                with session.begin():
                    results = seed_builtin_yaml(
                        session,
                        bootstrap_admin_group=bootstrap_group,
                        bootstrap_admin_user=bootstrap_user,
                    )
            for res in results:
                click.echo(f"{res.kind}/{res.name}: {res.action}")
        finally:
            migrator_engine.dispose()

    @click.command("audit-prune")
    @click.option(
        "--older-than-days",
        type=int,
        default=None,
        help="Delete audit logs older than N days (defaults to platform setting audit_retention_days or 90).",
    )
    def audit_prune_cmd(older_than_days: int | None) -> None:
        """Prune historical audit logs older than N days (runs exclusively under corvus_migrator)."""
        migrator_url = get_migrator_url(cfg)
        migrator_engine = create_migrator_engine(migrator_url)
        try:
            effective_days = (
                _read_db_setting_int(
                    migrator_engine,
                    "audit_retention_days",
                    default=DEFAULT_AUDIT_RETENTION_DAYS,
                    min_value=1,
                    max_value=3650,
                )
                if older_than_days is None
                else older_than_days
            )
            if effective_days < 1:
                raise click.BadParameter("--older-than-days must be >= 1")
            cutoff = datetime.now(timezone.utc) - timedelta(days=effective_days)
            with migrator_engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.audit_prune', 'on', true)"))
                deleted = conn.execute(
                    text("DELETE FROM audit_logs WHERE timestamp < :cutoff"),
                    {"cutoff": cutoff},
                ).rowcount
            click.echo(f"Pruned {deleted} audit log record(s) older than {cutoff.isoformat()}.")
        finally:
            migrator_engine.dispose()

    @click.command("check-expiring")
    @click.option(
        "--days",
        type=int,
        default=None,
        help="Include active secrets expiring within N days (defaults to platform setting / CORVUS_EXPIRY_WARNING_DAYS).",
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
        migrator_url = get_migrator_url(cfg)
        migrator_engine = create_migrator_engine(migrator_url)
        env_default_days = (
            cfg.expiry_warning_days
            if cfg is not None
            else max(1, int(os.environ.get("CORVUS_EXPIRY_WARNING_DAYS", "30")))
        )
        try:
            warning_days = (
                _read_db_setting_int(
                    migrator_engine,
                    "expiry_warning_days",
                    default=env_default_days,
                    min_value=1,
                    max_value=365,
                )
                if days is None
                else days
            )
            if warning_days < 0:
                raise click.BadParameter("--days must be >= 0")

            now = datetime.now(timezone.utc)
            migrator_sf = get_session_factory(migrator_engine)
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
            sys.exit(EXIT_CHECK_FAILED)

    @click.command("revoke-user")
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

        migrator_url = get_migrator_url(cfg)
        migrator_engine = create_migrator_engine(migrator_url)
        now = datetime.now(timezone.utc)
        try:
            with migrator_engine.begin() as conn:
                revoked_pats = (
                    conn.execute(
                        text(
                            """
                            UPDATE personal_access_tokens
                            SET revoked_at = :now
                            WHERE user_subject_id = :subject AND revoked_at IS NULL
                            """
                        ),
                        {"now": now, "subject": clean_subject},
                    ).rowcount
                    or 0
                )
                cleared_groups = (
                    conn.execute(
                        text("DELETE FROM oidc_group_memberships WHERE user_subject_id = :subject"),
                        {"subject": clean_subject},
                    ).rowcount
                    or 0
                )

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
                f"Offboarded '{clean_subject}': revoked {revoked_pats} PAT(s) and "
                f"cleared {cleared_groups} cached OIDC group membership(s)."
            )
        finally:
            migrator_engine.dispose()

    @click.command("generate-kek")
    @click.option(
        "--version",
        "key_version",
        type=int,
        default=None,
        help="Explicit KEK version integer (defaults to 1, or max(existing)+1 with --merge-env).",
    )
    @click.option(
        "--merge-env",
        is_flag=True,
        help="Merge the newly generated KEK alongside existing CORVUS_MASTER_KEY / CORVUS_MASTER_KEYS_JSON in memory.",
    )
    @click.option(
        "--output-format",
        type=click.Choice(["env", "k8s-secret", "json"]),
        default="env",
        show_default=True,
        help="Output format for the generated KEK / merged key map.",
    )
    @click.option(
        "-o",
        "--output",
        "out_file",
        default=None,
        help="Write generated key output to a 0600 file instead of stdout.",
    )
    def generate_kek_cmd(
        key_version: int | None,
        merge_env: bool,
        output_format: str,
        out_file: str | None,
    ) -> None:
        """Generate a cryptographically random 256-bit Master KEK (and optional merged dual-KEK config)."""
        existing_keys: dict[int, bytes] | None = None
        if merge_env:
            loaded_keys, _ = load_optional_master_keys(cfg)
            if not loaded_keys:
                raise click.ClickException(
                    "--merge-env requires CORVUS_MASTER_KEY or CORVUS_MASTER_KEYS_JSON to be set."
                )
            existing_keys = loaded_keys

        try:
            gen = generate_master_kek(existing_keys=existing_keys, version=key_version)
            rendered = gen.format_output(output_format)
        except KekRotationError as exc:
            raise click.ClickException(str(exc)) from exc

        if out_file:
            write_secret_file(Path(out_file), rendered, mode=0o600)
            click.echo(
                f"Generated Master KEK v{gen.version} (fingerprint={gen.fingerprint}) -> {out_file} (mode 0600)."
            )
        else:
            click.echo(rendered, nl=False)

    @click.command("kek-status")
    @click.option(
        "--fail-on-pending",
        is_flag=True,
        help="Exit with code 2 if any SecretVersions still require re-wrapping to the active KEK.",
    )
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    def kek_status_cmd(fail_on_pending: bool, as_json: bool) -> None:
        """Inspect per-KEK version counts, key fingerprints, missing keys, and retirement readiness."""
        migrator_url = get_migrator_url(cfg)
        master_keys, active_ver = load_optional_master_keys(cfg)
        inv = get_kek_inventory_migrator(migrator_url, master_keys, active_ver)

        if as_json:
            click.echo(json.dumps(inv.to_dict(), indent=2))
        else:
            click.echo(
                f"Active KEK: {f'kek-v{inv.active_key_version}' if inv.active_key_version is not None else '(none)'}  "
                f"|  Total SecretVersions: {inv.total_versions}  "
                f"|  Pending re-wrap: {inv.versions_needing_rewrap}  "
                f"|  Schema: {inv.schema_revision}"
            )
            if inv.entries:
                click.echo("")
                click.echo(f"{'VERSION':<10} {'FINGERPRINT':<25} {'VERSIONS':>10} {'SHARE':>8}  STATUS")
                click.echo("-" * 74)
                for e in inv.entries:
                    fp = e.fingerprint or "(not loaded)"
                    click.echo(
                        f"kek-v{e.key_version:<5} {fp:<25} {e.version_count:>10} {e.share_percent:>7.1f}%  {e.status.upper()}"
                    )
            click.echo("")
            click.echo(f"Next step: {inv.next_recommended_action}")

        if not inv.is_healthy or (fail_on_pending and inv.versions_needing_rewrap > 0):
            sys.exit(EXIT_CHECK_FAILED)

    @click.command("rotate-keys")
    @click.option(
        "--batch-size",
        type=int,
        default=500,
        show_default=True,
        help="Rows to re-wrap per atomic corvus_migrator transaction batch.",
    )
    @click.option(
        "--dry-run",
        is_flag=True,
        help="Report how many SecretVersion DEKs would be re-wrapped without modifying the database.",
    )
    @click.option(
        "-y",
        "--yes",
        "assume_yes",
        is_flag=True,
        help="Confirm all runtime pods have rolled with the new active KEK (required in non-interactive Jobs).",
    )
    @click.option(
        "--skip-verify",
        is_flag=True,
        help="Skip post-rotation AES-256-GCM decryptability verification.",
    )
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    def rotate_keys_cmd(
        batch_size: int,
        dry_run: bool,
        assume_yes: bool,
        skip_verify: bool,
        as_json: bool,
    ) -> None:
        """Re-wrap SecretVersion DEKs to the active Master KEK in batched corvus_migrator transactions."""
        migrator_url = get_migrator_url(cfg)
        master_keys, active_ver = load_optional_master_keys(cfg)
        if not master_keys or active_ver is None:
            raise click.ClickException(
                "Configure CORVUS_MASTER_KEYS_JSON and CORVUS_ACTIVE_KEY_VERSION before running rotate-keys."
            )

        if not dry_run and not assume_yes:
            if sys.stdin.isatty():
                confirmed = click.confirm(
                    f"Confirm ALL running Corvus web/API pods have rolled with kek-v{active_ver} loaded before re-wrapping DEKs?",
                    default=False,
                )
                if not confirmed:
                    raise click.ClickException("Aborted. Roll runtime pods with the new KEK first, then re-run rotate-keys.")
            else:
                raise click.ClickException(
                    f"Non-interactive rotate-keys requires --yes to confirm all runtime pods have rolled with "
                    f"kek-v{active_ver} loaded (or pass --dry-run to preview)."
                )

        try:
            res = rotate_master_keys(
                migrator_url,
                master_keys,
                active_ver,
                batch_size=batch_size,
                dry_run=dry_run,
                verify_decrypt=not skip_verify,
            )
        except KekRotationError as exc:
            raise click.ClickException(str(exc)) from exc

        if as_json:
            click.echo(json.dumps(res.to_dict(), indent=2))
            return

        if res.dry_run:
            click.echo(
                f"[DRY-RUN] Would re-wrap {res.rotated_count} secret version DEK(s) from "
                f"key version(s) {res.source_key_versions} to kek-v{res.target_key_version} "
                f"({res.target_key_fingerprint})."
            )
            return

        click.echo(
            f"Re-wrapped {res.rotated_count} secret version DEK(s) to kek-v{res.target_key_version} "
            f"({res.target_key_fingerprint}) in {res.batches_executed} batch(es) ({res.duration_seconds:.2f}s)."
        )
        if not skip_verify and res.verified_decrypt_count > 0:
            click.echo(f"Verified AES-256-GCM decryptability of {res.verified_decrypt_count} secret version(s).")
        if res.retirable_key_versions:
            ret_str = ", ".join(f"kek-v{v}" for v in res.retirable_key_versions)
            click.echo(
                f"Next steps:\n"
                f"  1. Update offline DR escrow: corvus-maintain export-recovery-kit --mode shamir\n"
                f"  2. Run full verification:    corvus-maintain dr-check\n"
                f"  3. Remove retired key(s) ({ret_str}) from runtime CORVUS_MASTER_KEYS_JSON and roll pods\n"
                f"     (keep retired keys in offline DR escrow until old backups expire)."
            )

    return [
        migrate_cmd,
        seed_cmd,
        audit_prune_cmd,
        check_expiring_cmd,
        revoke_user_cmd,
        generate_kek_cmd,
        kek_status_cmd,
        rotate_keys_cmd,
    ]
