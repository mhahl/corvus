"""Click CLI commands for Corvus Backup, Restore, Key Escrow, and Disaster Recovery."""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import click
from flask import Flask

from corvus.config import CorvusConfig
from corvus.maintain.archive import (
    BackupArchiveError,
    create_backup,
    restore_backup,
)
from corvus.maintain.breakglass import (
    BREAKGLASS_DEFAULT_TTL_HOURS,
    BreakGlassError,
    mint_breakglass_pat,
)
from corvus.maintain.crypto_utils import (
    BackupCryptoError,
    generate_backup_keypair,
    write_secret_file,
)
from corvus.maintain.extract import extract_secrets_from_archive
from corvus.maintain.metrics import MetricSample, write_prometheus_metrics
from corvus.maintain.recovery_kit import (
    RecoveryKitError,
    RecoveryPayload,
    combine_keys_shamir,
    export_passphrase_kit,
    extract_share_tokens_from_text,
    recover_passphrase_kit,
    split_keys_shamir,
    write_shamir_cards,
)
from corvus.maintain.storage import (
    StorageConfig,
    StorageError,
    default_backup_filename,
    download_backup,
    list_backups,
    parent_target_for_prune,
    prune_backups,
    resolve_output_uri,
    upload_backup,
)
from corvus.maintain.ops_cli import build_ops_commands
from corvus.maintain.verify import run_dr_check, verify_backup_archive

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CHECK_FAILED = 2


def _read_optional_secret_value(
    direct_value: str | None,
    file_path: str | None,
    env_var_name: str | None,
) -> str | None:
    if direct_value:
        return direct_value
    if file_path:
        p = Path(file_path)
        if not p.is_file():
            raise click.ClickException(f"Secret file not found: {p}")
        return p.read_text(encoding="utf-8").strip()
    if env_var_name:
        val = os.environ.get(env_var_name, "").strip()
        if val:
            return val
    return None


def _load_optional_master_keys(cfg: CorvusConfig | None = None) -> tuple[dict[int, bytes] | None, int | None]:
    if cfg is not None:
        return cfg.master_keys, cfg.active_key_version
    keys_json = os.environ.get("CORVUS_MASTER_KEYS_JSON", "").strip()
    if keys_json:
        try:
            raw = json.loads(keys_json)
            if not isinstance(raw, dict) or not raw:
                raise ValueError("CORVUS_MASTER_KEYS_JSON must be a non-empty JSON object")
            keys: dict[int, bytes] = {}
            for ver_str, b64_key in raw.items():
                ver = int(ver_str)
                key_bytes = base64.b64decode(b64_key)
                if len(key_bytes) != 32:
                    raise ValueError(f"Master key v{ver} must be 32 bytes")
                keys[ver] = key_bytes
            active_ver = int(os.environ.get("CORVUS_ACTIVE_KEY_VERSION", str(max(keys))))
            if active_ver not in keys:
                raise ValueError(f"CORVUS_ACTIVE_KEY_VERSION={active_ver} not found in CORVUS_MASTER_KEYS_JSON")
            return keys, active_ver
        except Exception as exc:
            raise click.ClickException(f"Invalid CORVUS_MASTER_KEYS_JSON: {exc}") from exc

    single_key = os.environ.get("CORVUS_MASTER_KEY", "").strip()
    if single_key:
        try:
            key_bytes = base64.b64decode(single_key)
            if len(key_bytes) != 32:
                raise ValueError("CORVUS_MASTER_KEY must decode to 32 bytes")
            return {1: key_bytes}, 1
        except Exception as exc:
            raise click.ClickException(f"Invalid CORVUS_MASTER_KEY: {exc}") from exc

    return None, None


def _get_migrator_url(cfg: CorvusConfig | None = None) -> str:
    if cfg is not None:
        return cfg.migrator_database_url
    url = os.environ.get("CORVUS_MIGRATOR_DATABASE_URL", "").strip() or os.environ.get("DATABASE_URL", "").strip()
    if not url:
        raise click.ClickException(
            "CORVUS_MIGRATOR_DATABASE_URL must be set (pointing to the corvus_migrator PostgreSQL role)."
        )
    return url


def _get_optional_app_url(cfg: CorvusConfig | None = None) -> str | None:
    if cfg is not None:
        return cfg.database_url
    url = os.environ.get("CORVUS_DATABASE_URL", "").strip()
    return url or None


def _s3_options(fn: Any) -> Any:
    """Shared S3-compatible storage CLI options."""
    decorators = [
        click.option("--s3-endpoint-url", default=None, help="Custom S3 endpoint URL (MinIO, Ceph RGW, R2, B2)."),
        click.option("--s3-region", default=None, help="S3 region (defaults to CORVUS_BACKUP_S3_REGION / AWS_REGION)."),
        click.option("--s3-path-style/--no-s3-path-style", default=None, help="Force S3 path-style addressing."),
        click.option("--s3-ca-bundle", default=None, help="Custom TLS CA bundle path for S3 endpoints."),
        click.option("--s3-sse", default=None, type=click.Choice(["AES256", "aws:kms"]), help="S3 server-side encryption mode."),
        click.option("--s3-kms-key-id", default=None, help="KMS key ID/ARN when using --s3-sse aws:kms."),
    ]
    for dec in reversed(decorators):
        fn = dec(fn)
    return fn


def build_dr_commands(cfg: CorvusConfig | None = None) -> list[click.Command]:
    """Build all Corvus DR Click commands (shared between standalone corvus-maintain and flask CLI)."""

    @click.command("generate-backup-keypair")
    @click.option("--private-out", default=None, help="Write X25519 private key to a 0600 file.")
    @click.option("--public-out", default=None, help="Write X25519 public key to a file.")
    @click.option("--json", "as_json", is_flag=True, help="Emit keypair as JSON.")
    def generate_backup_keypair_cmd(private_out: str | None, public_out: str | None, as_json: bool) -> None:
        """Generate an X25519 keypair for write-only asymmetric backup encryption."""
        kp = generate_backup_keypair()
        if private_out:
            write_secret_file(Path(private_out), kp.private_key + "\n", mode=0o600)
        if public_out:
            p = Path(public_out)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(kp.public_key + "\n", encoding="utf-8")

        if as_json:
            click.echo(
                json.dumps(
                    {
                        "public_key": kp.public_key,
                        "private_key": kp.private_key if not private_out else f"<written to {private_out}>",
                        "fingerprint": kp.fingerprint,
                    },
                    indent=2,
                )
            )
            return

        click.echo(f"Fingerprint: {kp.fingerprint}")
        click.echo(f"Public Key (mount in backup CronJob as CORVUS_BACKUP_RECIPIENT_KEY):\n  {kp.public_key}")
        if private_out:
            click.echo(f"Private Key written to {private_out} (mode 0600). Escrow offline via export-recovery-kit!")
        else:
            click.echo(f"Private Key (STORE OFFLINE — NEVER mount in backup CronJob):\n  {kp.private_key}")

    @click.command("backup")
    @click.option(
        "-o",
        "--output",
        "outputs",
        multiple=True,
        help=(
            "Destination path, directory, '-' (stdout), or s3://bucket/prefix/ "
            "(repeatable for offsite mirrors; defaults to CORVUS_BACKUP_OUTPUTS)."
        ),
    )
    @click.option("--recipient-key", default=None, help="X25519 backup public key (corvus-bpub-v1:...) for write-only encryption.")
    @click.option("--recipient-key-file", default=None, help="File containing X25519 backup public key.")
    @click.option("--passphrase", default=None, help="Symmetric encryption passphrase (prefer --passphrase-env or --passphrase-file).")
    @click.option("--passphrase-file", default=None, help="File containing symmetric backup passphrase.")
    @click.option(
        "--passphrase-env",
        default="CORVUS_BACKUP_PASSPHRASE",
        show_default=True,
        help="Environment variable holding symmetric backup passphrase.",
    )
    @click.option("--allow-unencrypted", is_flag=True, help="Explicitly allow creating an unencrypted archive (NOT recommended).")
    @click.option("--exclude-audit-logs", is_flag=True, help="Exclude audit_logs table for smaller vault-only snapshots.")
    @click.option("--keep-last", type=int, default=None, help="After backup, prune target directory/prefix keeping the newest N backups.")
    @click.option("--retention-days", type=int, default=None, help="After backup, prune backups older than N days.")
    @click.option("--metrics-file", default=None, help="Write Prometheus textfile metrics (.prom) atomically.")
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    @_s3_options
    def backup_cmd(
        outputs: tuple[str, ...],
        recipient_key: str | None,
        recipient_key_file: str | None,
        passphrase: str | None,
        passphrase_file: str | None,
        passphrase_env: str,
        allow_unencrypted: bool,
        exclude_audit_logs: bool,
        keep_last: int | None,
        retention_days: int | None,
        metrics_file: str | None,
        as_json: bool,
        s3_endpoint_url: str | None,
        s3_region: str | None,
        s3_path_style: bool | None,
        s3_ca_bundle: str | None,
        s3_sse: str | None,
        s3_kms_key_id: str | None,
    ) -> None:
        """Create an atomic, integrity-checked, encrypted backup snapshot of Corvus under corvus_migrator."""
        migrator_url = _get_migrator_url(cfg)
        master_keys, _ = _load_optional_master_keys(cfg)

        eff_outputs = list(outputs)
        if not eff_outputs:
            env_outs = os.environ.get("CORVUS_BACKUP_OUTPUTS", "").strip()
            if env_outs:
                eff_outputs = [item.strip() for item in env_outs.split(",") if item.strip()]
        if not eff_outputs:
            raise click.ClickException("Specify at least one -o/--output target (or set CORVUS_BACKUP_OUTPUTS).")

        eff_recipient = _read_optional_secret_value(recipient_key, recipient_key_file, "CORVUS_BACKUP_RECIPIENT_KEY")
        eff_passphrase = _read_optional_secret_value(passphrase, passphrase_file, passphrase_env)
        if eff_recipient and eff_passphrase:
            # Explicit CLI flags take precedence over ambient env vars
            if recipient_key or recipient_key_file:
                eff_passphrase = None
            elif passphrase or passphrase_file:
                eff_recipient = None
            else:
                # Both env vars set — default to write-only X25519 public key
                eff_passphrase = None

        storage_cfg = StorageConfig.from_env(
            endpoint_url=s3_endpoint_url,
            region=s3_region,
            path_style=s3_path_style,
            ca_bundle=s3_ca_bundle,
            sse=s3_sse,
            kms_key_id=s3_kms_key_id,
        )

        encrypted = bool(eff_recipient or eff_passphrase)
        filename = default_backup_filename(encrypted=encrypted)

        try:
            with tempfile.TemporaryDirectory(prefix="corvus-backup-stage-") as tmp_dir:
                staged_file = Path(tmp_dir) / filename
                summary = create_backup(
                    migrator_url,
                    staged_file,
                    passphrase=eff_passphrase,
                    recipient_public_key=eff_recipient,
                    allow_unencrypted=allow_unencrypted,
                    include_audit_logs=not exclude_audit_logs,
                    master_keys=master_keys,
                )

                written_uris: list[str] = []
                for target_spec in eff_outputs:
                    resolved = resolve_output_uri(target_spec, filename)
                    uploaded = upload_backup(
                        staged_file,
                        resolved,
                        config=storage_cfg,
                        sha256_hex=summary.archive_sha256,
                    )
                    written_uris.append(uploaded)
                summary.outputs = written_uris

            prune_reports: list[dict[str, Any]] = []
            if keep_last is not None or retention_days is not None:
                seen_prune_targets: set[str] = set()
                for target_spec in eff_outputs:
                    if target_spec.strip() == "-":
                        continue
                    ptarget = parent_target_for_prune(target_spec)
                    if ptarget in seen_prune_targets:
                        continue
                    seen_prune_targets.add(ptarget)
                    pr = prune_backups(
                        ptarget,
                        config=storage_cfg,
                        keep_last=keep_last,
                        older_than_days=retention_days,
                    )
                    prune_reports.append(pr.to_dict())

            if metrics_file:
                now_ts = datetime.now(timezone.utc).timestamp()
                samples = [
                    MetricSample(
                        "corvus_backup_last_success_timestamp_seconds",
                        "Unix timestamp of the last successful Corvus backup.",
                        "gauge",
                        round(now_ts, 3),
                    ),
                    MetricSample(
                        "corvus_backup_duration_seconds",
                        "Duration of the last Corvus backup in seconds.",
                        "gauge",
                        round(summary.duration_seconds, 3),
                    ),
                    MetricSample(
                        "corvus_backup_size_bytes",
                        "Size of the last Corvus backup archive in bytes.",
                        "gauge",
                        summary.archive_size_bytes,
                    ),
                    MetricSample(
                        "corvus_backup_rows_total",
                        "Total database rows exported in the last Corvus backup.",
                        "gauge",
                        sum(summary.table_counts.values()),
                    ),
                    MetricSample(
                        "corvus_backup_secret_versions_total",
                        "Secret versions exported in the last Corvus backup.",
                        "gauge",
                        summary.table_counts.get("secret_versions", 0),
                    ),
                ]
                write_prometheus_metrics(Path(metrics_file), samples)

            if "-" in eff_outputs:
                # Never pollute stdout stream when writing backup archive to '-'
                return

            payload = summary.to_dict()
            if prune_reports:
                payload["prune"] = prune_reports

            if as_json:
                click.echo(json.dumps(payload, indent=2))
            else:
                enc_label = summary.encryption_mode if summary.encrypted else "UNENCRYPTED"
                click.echo(
                    f"Backup created ({enc_label}, schema={summary.schema_revision}, "
                    f"rows={sum(summary.table_counts.values())}, size={summary.archive_size_bytes} bytes, "
                    f"sha256={summary.archive_sha256[:16]}...):"
                )
                for uri in summary.outputs:
                    click.echo(f"  -> {uri}")
                for pr_dict in prune_reports:
                    click.echo(
                        f"  Pruned {pr_dict['target']}: deleted={pr_dict['deleted_count']}, "
                        f"kept={pr_dict['kept_count']}, locked_skipped={pr_dict['skipped_locked_count']}"
                    )
        except (BackupArchiveError, BackupCryptoError, StorageError) as exc:
            raise click.ClickException(str(exc)) from exc

    @click.command("restore")
    @click.option("-i", "--input", "input_uri", required=True, help="Backup archive path, '-' (stdin), or s3://bucket/key.")
    @click.option("--private-key", default=None, help="X25519 backup decryption private key (corvus-bsec-v1:...).")
    @click.option("--private-key-file", default=None, help="File containing X25519 backup private key.")
    @click.option("--passphrase", default=None, help="Backup decryption passphrase.")
    @click.option("--passphrase-file", default=None, help="File containing backup decryption passphrase.")
    @click.option("--passphrase-env", default="CORVUS_BACKUP_PASSPHRASE", show_default=True)
    @click.option("--clean", is_flag=True, help="Clear existing database tables before restoring.")
    @click.option("--confirm-overwrite", is_flag=True, help="Required with --clean to confirm overwriting a non-empty database.")
    @click.option(
        "--auto-migrate",
        is_flag=True,
        help="Stage-migrate target DB to the archive's schema_revision before restore, then upgrade to Alembic head.",
    )
    @click.option("--dry-run", is_flag=True, help="Verify archive, schema compatibility, and KEKs without modifying the database.")
    @click.option("--skip-key-check", is_flag=True, help="Skip Master KEK compatibility verification (for cold DB-only staging).")
    @click.option("--skip-post-verify", is_flag=True, help="Skip automatic post-restore dr-check.")
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    @_s3_options
    def restore_cmd(
        input_uri: str,
        private_key: str | None,
        private_key_file: str | None,
        passphrase: str | None,
        passphrase_file: str | None,
        passphrase_env: str,
        clean: bool,
        confirm_overwrite: bool,
        auto_migrate: bool,
        dry_run: bool,
        skip_key_check: bool,
        skip_post_verify: bool,
        as_json: bool,
        s3_endpoint_url: str | None,
        s3_region: str | None,
        s3_path_style: bool | None,
        s3_ca_bundle: str | None,
        s3_sse: str | None,
        s3_kms_key_id: str | None,
    ) -> None:
        """Atomically restore a Corvus backup archive into PostgreSQL under corvus_migrator."""
        migrator_url = _get_migrator_url(cfg)
        app_url = _get_optional_app_url(cfg)
        master_keys, active_ver = _load_optional_master_keys(cfg)

        eff_priv = _read_optional_secret_value(private_key, private_key_file, "CORVUS_BACKUP_PRIVATE_KEY")
        eff_pass = _read_optional_secret_value(passphrase, passphrase_file, passphrase_env)
        storage_cfg = StorageConfig.from_env(
            endpoint_url=s3_endpoint_url,
            region=s3_region,
            path_style=s3_path_style,
            ca_bundle=s3_ca_bundle,
            sse=s3_sse,
            kms_key_id=s3_kms_key_id,
        )

        try:
            with tempfile.TemporaryDirectory(prefix="corvus-restore-dl-") as tmp_dir:
                local_archive = download_backup(input_uri, Path(tmp_dir) / "input.archive", config=storage_cfg)
                summary = restore_backup(
                    migrator_url,
                    local_archive,
                    passphrase=eff_pass,
                    private_key=eff_priv,
                    master_keys=master_keys,
                    active_key_version=active_ver,
                    app_database_url=app_url,
                    clean=clean,
                    confirm_overwrite=confirm_overwrite,
                    auto_migrate=auto_migrate,
                    dry_run=dry_run,
                    skip_key_check=skip_key_check,
                    skip_post_verify=skip_post_verify,
                )
        except (BackupArchiveError, BackupCryptoError, StorageError) as exc:
            raise click.ClickException(str(exc)) from exc

        if as_json:
            click.echo(json.dumps(summary.to_dict(), indent=2))
        else:
            verb = "Dry-run passed" if summary.dry_run else "Restore completed"
            click.echo(
                f"{verb} (source_rev={summary.source_schema_revision}, target_rev={summary.target_schema_revision}, "
                f"rows={sum(summary.table_counts.values())}, duration={summary.duration_seconds:.2f}s)."
            )
            if summary.post_verify_passed is not None:
                status_str = "PASSED" if summary.post_verify_passed else "FAILED"
                click.echo(f"Post-restore DR verification: {status_str}")

        if summary.post_verify_passed is False:
            sys.exit(EXIT_CHECK_FAILED)

    @click.command("verify-backup")
    @click.option("-i", "--input", "input_uri", required=True, help="Backup archive path, '-', or s3://bucket/key.")
    @click.option("--private-key", default=None, help="X25519 backup private key.")
    @click.option("--private-key-file", default=None, help="File containing X25519 backup private key.")
    @click.option("--passphrase", default=None, help="Backup decryption passphrase.")
    @click.option("--passphrase-file", default=None, help="File containing backup decryption passphrase.")
    @click.option("--passphrase-env", default="CORVUS_BACKUP_PASSPHRASE", show_default=True)
    @click.option(
        "--verify-decrypt/--no-verify-decrypt",
        default=True,
        show_default=True,
        help="Verify AES-256-GCM decryptability of every secret version against Master KEKs (no plaintext emitted).",
    )
    @click.option("--metrics-file", default=None, help="Write Prometheus textfile metrics (.prom) atomically.")
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    @_s3_options
    def verify_backup_cmd(
        input_uri: str,
        private_key: str | None,
        private_key_file: str | None,
        passphrase: str | None,
        passphrase_file: str | None,
        passphrase_env: str,
        verify_decrypt: bool,
        metrics_file: str | None,
        as_json: bool,
        s3_endpoint_url: str | None,
        s3_region: str | None,
        s3_path_style: bool | None,
        s3_ca_bundle: str | None,
        s3_sse: str | None,
        s3_kms_key_id: str | None,
    ) -> None:
        """Verify backup archive integrity and cryptographic decryptability without touching any database."""
        master_keys, active_ver = _load_optional_master_keys(cfg)
        eff_priv = _read_optional_secret_value(private_key, private_key_file, "CORVUS_BACKUP_PRIVATE_KEY")
        eff_pass = _read_optional_secret_value(passphrase, passphrase_file, passphrase_env)
        storage_cfg = StorageConfig.from_env(
            endpoint_url=s3_endpoint_url,
            region=s3_region,
            path_style=s3_path_style,
            ca_bundle=s3_ca_bundle,
            sse=s3_sse,
            kms_key_id=s3_kms_key_id,
        )

        try:
            with tempfile.TemporaryDirectory(prefix="corvus-verify-dl-") as tmp_dir:
                local_archive = download_backup(input_uri, Path(tmp_dir) / "verify.archive", config=storage_cfg)
                report = verify_backup_archive(
                    local_archive,
                    passphrase=eff_pass,
                    private_key=eff_priv,
                    master_keys=master_keys,
                    active_key_version=active_ver,
                    verify_decrypt=verify_decrypt,
                )
        except StorageError as exc:
            raise click.ClickException(str(exc)) from exc

        if metrics_file:
            write_prometheus_metrics(
                Path(metrics_file),
                [
                    MetricSample(
                        "corvus_backup_verify_passed",
                        "1 if backup verification passed, 0 otherwise.",
                        "gauge",
                        1 if report.passed else 0,
                    ),
                    MetricSample(
                        "corvus_backup_verify_versions_verified",
                        "Secret versions cryptographically verified in archive.",
                        "gauge",
                        report.versions_verified,
                    ),
                ],
            )

        if as_json:
            click.echo(json.dumps(report.to_dict(), indent=2))
        else:
            click.echo(
                f"Backup verification {'PASSED' if report.passed else 'FAILED'} "
                f"(schema={report.schema_revision or 'unknown'}, versions_verified={report.versions_verified}/{report.versions_total}):"
            )
            for chk in report.checks:
                click.echo(f"  [{chk.status.upper():4}] {chk.name}: {chk.message}")

        if not report.passed:
            sys.exit(EXIT_CHECK_FAILED)

    @click.command("extract-secret")
    @click.option("-i", "--input", "input_uri", required=True, help="Backup archive path, '-', or s3://bucket/key.")
    @click.option("--path", "secret_path", default=None, help="Exact vault path to extract (e.g. /prod/db-creds).")
    @click.option("--prefix", "path_prefix", default=None, help="Directory prefix to extract all matching secrets (e.g. /prod).")
    @click.option(
        "--version",
        "version_num",
        type=int,
        default=None,
        help="Specific secret version to extract (defaults to current_version).",
    )
    @click.option("--include-deleted", is_flag=True, help="Include soft-deleted secrets from Trash.")
    @click.option("--format", "out_fmt", type=click.Choice(["yaml", "json"]), default="yaml", show_default=True)
    @click.option("-o", "--output", "out_file", default=None, help="Write extracted secret(s) to a 0600 file instead of stdout.")
    @click.option("--private-key", default=None, help="X25519 backup private key.")
    @click.option("--private-key-file", default=None, help="File containing X25519 backup private key.")
    @click.option("--passphrase", default=None, help="Backup decryption passphrase.")
    @click.option("--passphrase-file", default=None, help="File containing backup decryption passphrase.")
    @click.option("--passphrase-env", default="CORVUS_BACKUP_PASSPHRASE", show_default=True)
    @_s3_options
    def extract_secret_cmd(
        input_uri: str,
        secret_path: str | None,
        path_prefix: str | None,
        version_num: int | None,
        include_deleted: bool,
        out_fmt: str,
        out_file: str | None,
        private_key: str | None,
        private_key_file: str | None,
        passphrase: str | None,
        passphrase_file: str | None,
        passphrase_env: str,
        s3_endpoint_url: str | None,
        s3_region: str | None,
        s3_path_style: bool | None,
        s3_ca_bundle: str | None,
        s3_sse: str | None,
        s3_kms_key_id: str | None,
    ) -> None:
        """Offline, read-only decryption & extraction of specific secret(s) from a backup archive."""
        master_keys, active_ver = _load_optional_master_keys(cfg)
        if not master_keys:
            raise click.ClickException("Set CORVUS_MASTER_KEY or CORVUS_MASTER_KEYS_JSON to decrypt extracted secrets.")
        eff_priv = _read_optional_secret_value(private_key, private_key_file, "CORVUS_BACKUP_PRIVATE_KEY")
        eff_pass = _read_optional_secret_value(passphrase, passphrase_file, passphrase_env)
        storage_cfg = StorageConfig.from_env(
            endpoint_url=s3_endpoint_url,
            region=s3_region,
            path_style=s3_path_style,
            ca_bundle=s3_ca_bundle,
            sse=s3_sse,
            kms_key_id=s3_kms_key_id,
        )

        try:
            with tempfile.TemporaryDirectory(prefix="corvus-extract-dl-") as tmp_dir:
                local_archive = download_backup(input_uri, Path(tmp_dir) / "extract.archive", config=storage_cfg)
                extracted = extract_secrets_from_archive(
                    local_archive,
                    master_keys=master_keys,
                    active_key_version=active_ver,
                    passphrase=eff_pass,
                    private_key=eff_priv,
                    secret_path=secret_path,
                    path_prefix=path_prefix,
                    version=version_num,
                    include_deleted=include_deleted,
                )
        except (BackupArchiveError, BackupCryptoError, StorageError) as exc:
            raise click.ClickException(str(exc)) from exc

        if not extracted:
            raise click.ClickException("No matching secrets found in backup archive.")

        if out_fmt == "json":
            rendered = json.dumps([item.to_dict() for item in extracted], indent=2) + "\n"
        else:
            rendered = "---\n".join(item.yaml_doc for item in extracted)

        if out_file:
            write_secret_file(Path(out_file), rendered, mode=0o600)
            click.echo(f"Extracted {len(extracted)} secret(s) to {out_file} (mode 0600).")
        else:
            click.echo(rendered, nl=False)

    @click.command("backup-list")
    @click.argument("target")
    @click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
    @_s3_options
    def backup_list_cmd(
        target: str,
        as_json: bool,
        s3_endpoint_url: str | None,
        s3_region: str | None,
        s3_path_style: bool | None,
        s3_ca_bundle: str | None,
        s3_sse: str | None,
        s3_kms_key_id: str | None,
    ) -> None:
        """List Corvus backup archives in a local directory or S3 prefix (newest first)."""
        storage_cfg = StorageConfig.from_env(
            endpoint_url=s3_endpoint_url,
            region=s3_region,
            path_style=s3_path_style,
            ca_bundle=s3_ca_bundle,
            sse=s3_sse,
            kms_key_id=s3_kms_key_id,
        )
        try:
            items = list_backups(target, config=storage_cfg)
        except StorageError as exc:
            raise click.ClickException(str(exc)) from exc

        if as_json:
            click.echo(
                json.dumps(
                    {
                        "target": target,
                        "count": len(items),
                        "backups": [
                            {
                                "uri": i.uri,
                                "name": i.name,
                                "size_bytes": i.size_bytes,
                                "last_modified": i.last_modified.isoformat(),
                            }
                            for i in items
                        ],
                    },
                    indent=2,
                )
            )
            return

        if not items:
            click.echo(f"No Corvus backup archives found in {target}.")
            return
        for i in items:
            click.echo(f"{i.last_modified.strftime('%Y-%m-%d %H:%M:%SZ')}  {i.size_bytes:>10} B  {i.uri}")

    @click.command("backup-prune")
    @click.argument("target")
    @click.option("--keep-last", type=int, default=None, help="Always retain at least the newest N backups.")
    @click.option("--older-than-days", type=int, default=None, help="Prune backups older than N days.")
    @click.option("--dry-run", is_flag=True, help="Report which backups would be pruned without deleting them.")
    @click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
    @_s3_options
    def backup_prune_cmd(
        target: str,
        keep_last: int | None,
        older_than_days: int | None,
        dry_run: bool,
        as_json: bool,
        s3_endpoint_url: str | None,
        s3_region: str | None,
        s3_path_style: bool | None,
        s3_ca_bundle: str | None,
        s3_sse: str | None,
        s3_kms_key_id: str | None,
    ) -> None:
        """Apply retention pruning to a local backup directory or S3 prefix (S3 Object Lock aware)."""
        storage_cfg = StorageConfig.from_env(
            endpoint_url=s3_endpoint_url,
            region=s3_region,
            path_style=s3_path_style,
            ca_bundle=s3_ca_bundle,
            sse=s3_sse,
            kms_key_id=s3_kms_key_id,
        )
        try:
            res = prune_backups(
                target,
                config=storage_cfg,
                keep_last=keep_last,
                older_than_days=older_than_days,
                dry_run=dry_run,
            )
        except StorageError as exc:
            raise click.ClickException(str(exc)) from exc

        if as_json:
            click.echo(json.dumps(res.to_dict(), indent=2))
            return

        prefix = "[DRY-RUN] " if res.dry_run else ""
        click.echo(
            f"{prefix}Prune {res.target}: deleted={len(res.deleted)}, kept={len(res.kept)}, "
            f"skipped_locked={len(res.skipped_locked)}."
        )
        for locked in res.skipped_locked:
            click.echo(f"  [WARN] Object locked / delete denied (skipped): {locked['uri']}", err=True)

    @click.command("dr-check")
    @click.option(
        "--sample",
        type=int,
        default=0,
        show_default=True,
        help="Verify only the N most recent secret versions (0 = verify ALL).",
    )
    @click.option("--skip-decrypt", is_flag=True, help="Skip AES-256-GCM decryptability verification.")
    @click.option("--metrics-file", default=None, help="Write Prometheus textfile metrics (.prom) atomically.")
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    def dr_check_cmd(sample: int, skip_decrypt: bool, metrics_file: str | None, as_json: bool) -> None:
        """Run full live DR readiness & post-restore checks (extensions, schema, RLS, triggers, KEK decryptability)."""
        migrator_url = _get_migrator_url(cfg)
        app_url = _get_optional_app_url(cfg)
        master_keys, active_ver = _load_optional_master_keys(cfg)

        report = run_dr_check(
            migrator_url,
            master_keys=master_keys,
            active_key_version=active_ver,
            app_database_url=app_url,
            verify_decrypt=not skip_decrypt,
            sample_limit=sample,
        )

        if metrics_file:
            write_prometheus_metrics(
                Path(metrics_file),
                [
                    MetricSample(
                        "corvus_dr_check_passed",
                        "1 if live DR readiness check passed, 0 otherwise.",
                        "gauge",
                        1 if report.passed else 0,
                    ),
                    MetricSample(
                        "corvus_dr_check_versions_total",
                        "Total secret versions stored in PostgreSQL.",
                        "gauge",
                        report.versions_total,
                    ),
                    MetricSample(
                        "corvus_dr_check_versions_verified",
                        "Secret versions verified decryptable during DR check.",
                        "gauge",
                        report.versions_verified,
                    ),
                ],
            )

        if as_json:
            click.echo(json.dumps(report.to_dict(), indent=2))
        else:
            click.echo(
                f"DR Readiness Check {'PASSED' if report.passed else 'FAILED'} "
                f"(verified {report.versions_verified}/{report.versions_total} secret versions):"
            )
            for chk in report.checks:
                click.echo(f"  [{chk.status.upper():4}] {chk.name}: {chk.message}")

        if not report.passed:
            sys.exit(EXIT_CHECK_FAILED)

    @click.command("export-recovery-kit")
    @click.option("--mode", type=click.Choice(["passphrase", "shamir"]), default="passphrase", show_default=True)
    @click.option(
        "-o",
        "--output",
        "output_path",
        required=True,
        help="Output JSON kit file (passphrase mode) or directory for custody cards (shamir mode).",
    )
    @click.option("--keys-only", is_flag=True, help="Export ONLY Master KEKs (exclude backup private key).")
    @click.option("--backup-key-only", is_flag=True, help="Export ONLY the X25519 backup private key (exclude Master KEKs).")
    @click.option("--backup-private-key", default=None, help="X25519 backup private key (corvus-bsec-v1:...) to include in kit.")
    @click.option("--backup-private-key-file", default=None, help="File containing X25519 backup private key.")
    @click.option("--passphrase", default=None, help="Passphrase for passphrase-mode recovery kit.")
    @click.option("--passphrase-file", default=None, help="File containing passphrase for recovery kit.")
    @click.option("--passphrase-env", default="CORVUS_RECOVERY_KIT_PASSPHRASE", show_default=True)
    @click.option("--threshold", type=int, default=3, show_default=True, help="Shamir threshold M (minimum shares needed to recover).")
    @click.option("--shares", type=int, default=5, show_default=True, help="Shamir total shares N to generate.")
    @click.option("--label", default="", help="Optional environment/site label (e.g. prod-us-east-1).")
    @click.option("--json", "as_json", is_flag=True, help="Emit metadata summary as JSON.")
    def export_recovery_kit_cmd(
        mode: str,
        output_path: str,
        keys_only: bool,
        backup_key_only: bool,
        backup_private_key: str | None,
        backup_private_key_file: str | None,
        passphrase: str | None,
        passphrase_file: str | None,
        passphrase_env: str,
        threshold: int,
        shares: int,
        label: str,
        as_json: bool,
    ) -> None:
        """Export Master KEKs and/or X25519 backup private key to an offline passphrase kit or M-of-N Shamir shares."""
        if keys_only and backup_key_only:
            raise click.ClickException("Cannot combine --keys-only and --backup-key-only.")

        master_keys: dict[int, bytes] = {}
        active_ver: int | None = None
        if not backup_key_only:
            loaded_keys, loaded_active = _load_optional_master_keys(cfg)
            if loaded_keys:
                master_keys = loaded_keys
                active_ver = loaded_active

        bpriv: str | None = None
        if not keys_only:
            bpriv = _read_optional_secret_value(backup_private_key, backup_private_key_file, "CORVUS_BACKUP_PRIVATE_KEY")

        if not master_keys and not bpriv:
            raise click.ClickException(
                "No keys available to export. Configure CORVUS_MASTER_KEY / CORVUS_MASTER_KEYS_JSON "
                "and/or provide --backup-private-key / --backup-private-key-file."
            )

        payload = RecoveryPayload(
            master_keys=master_keys,
            active_key_version=active_ver,
            backup_private_key=bpriv,
            label=label.strip(),
            exported_at=datetime.now(timezone.utc).isoformat(),
        )

        try:
            if mode == "passphrase":
                eff_pass = _read_optional_secret_value(passphrase, passphrase_file, passphrase_env)
                if not eff_pass:
                    eff_pass = click.prompt("Recovery kit passphrase", hide_input=True, confirmation_prompt=True)
                kit_doc = export_passphrase_kit(payload, eff_pass)
                out_file = Path(output_path)
                write_secret_file(out_file, json.dumps(kit_doc, indent=2, sort_keys=True) + "\n", mode=0o600)
                if as_json:
                    click.echo(json.dumps({"mode": "passphrase", "output": str(out_file), "header": kit_doc["header"]}, indent=2))
                else:
                    click.echo(f"Exported passphrase-encrypted recovery kit to {out_file} (mode 0600).")
                    click.echo(f"Fingerprints: {json.dumps(kit_doc['header']['key_fingerprints'])}")
            else:
                bundle = split_keys_shamir(payload, threshold=threshold, shares=shares)
                out_dir = Path(output_path)
                cards = write_shamir_cards(bundle, out_dir)
                if as_json:
                    click.echo(
                        json.dumps(
                            {
                                "mode": "shamir",
                                "kit_id": bundle.kit_id,
                                "threshold": bundle.threshold,
                                "total_shares": bundle.total_shares,
                                "key_fingerprints": bundle.key_fingerprints,
                                "files": [str(p) for p in cards],
                            },
                            indent=2,
                        )
                    )
                else:
                    click.echo(
                        f"Generated {bundle.total_shares} Shamir recovery share cards (threshold={bundle.threshold}, "
                        f"kit_id={bundle.kit_id}) in {out_dir} (mode 0600):"
                    )
                    for p in cards:
                        click.echo(f"  - {p}")
        except (RecoveryKitError, BackupCryptoError) as exc:
            raise click.ClickException(str(exc)) from exc

    @click.command("recover-keys")
    @click.option("--kit-file", default=None, help="Path to passphrase-encrypted recovery kit JSON file.")
    @click.option("--passphrase", default=None, help="Passphrase for --kit-file.")
    @click.option("--passphrase-file", default=None, help="File containing passphrase for --kit-file.")
    @click.option("--passphrase-env", default="CORVUS_RECOVERY_KIT_PASSPHRASE", show_default=True)
    @click.option("--share", "shares", multiple=True, help="Shamir share token (repeatable).")
    @click.option(
        "--shares-file",
        "shares_files",
        multiple=True,
        help="File or directory containing Shamir share tokens / custody cards (repeatable).",
    )
    @click.option(
        "--output-format",
        type=click.Choice(["env", "k8s-secret", "json"]),
        default="env",
        show_default=True,
        help="Format for reconstructed keys.",
    )
    @click.option("-o", "--output", "out_file", default=None, help="Write reconstructed keys to a 0600 file instead of stdout.")
    @click.option("--verify-only", is_flag=True, help="Verify reconstruction and print key fingerprints WITHOUT printing key material.")
    def recover_keys_cmd(
        kit_file: str | None,
        passphrase: str | None,
        passphrase_file: str | None,
        passphrase_env: str,
        shares: tuple[str, ...],
        shares_files: tuple[str, ...],
        output_format: str,
        out_file: str | None,
        verify_only: bool,
    ) -> None:
        """Reconstruct Master KEKs and/or backup private key offline (zero DB or CORVUS_* env required)."""
        using_kit = bool(kit_file)
        using_shamir = bool(shares or shares_files)
        if using_kit == using_shamir:
            raise click.ClickException("Specify either --kit-file OR Shamir shares (--share / --shares-file).")

        try:
            if using_kit:
                assert kit_file is not None
                p = Path(kit_file)
                if not p.is_file():
                    raise click.ClickException(f"Recovery kit file not found: {p}")
                kit_doc = json.loads(p.read_text(encoding="utf-8"))
                eff_pass = _read_optional_secret_value(passphrase, passphrase_file, passphrase_env)
                if not eff_pass:
                    eff_pass = click.prompt("Recovery kit passphrase", hide_input=True)
                recovered = recover_passphrase_kit(kit_doc, eff_pass)
            else:
                collected: list[str] = list(shares)
                for sf in shares_files:
                    sp = Path(sf)
                    if sp.is_dir():
                        for child in sorted(sp.iterdir()):
                            if child.is_file():
                                collected.extend(extract_share_tokens_from_text(child.read_text(encoding="utf-8")))
                    elif sp.is_file():
                        collected.extend(extract_share_tokens_from_text(sp.read_text(encoding="utf-8")))
                    else:
                        raise click.ClickException(f"Share path not found: {sp}")
                recovered = combine_keys_shamir(collected)
        except (RecoveryKitError, BackupCryptoError, json.JSONDecodeError) as exc:
            raise click.ClickException(str(exc)) from exc

        if verify_only:
            click.echo(
                json.dumps(
                    {
                        "verified": True,
                        "label": recovered.label,
                        "exported_at": recovered.exported_at,
                        "key_versions": sorted(recovered.master_keys.keys()),
                        "active_key_version": recovered.active_key_version,
                        "has_backup_private_key": bool(recovered.backup_private_key),
                        "key_fingerprints": recovered.key_fingerprints(),
                    },
                    indent=2,
                )
            )
            return

        rendered = recovered.format_output(output_format)
        if out_file:
            write_secret_file(Path(out_file), rendered, mode=0o600)
            click.echo(f"Recovered keys written to {out_file} (mode 0600).")
        else:
            click.echo(rendered, nl=False)

    @click.command("mint-breakglass-pat")
    @click.option("--subject", required=True, help="User subject ID (e.g. admin@example.com) for the break-glass PAT.")
    @click.option(
        "--ttl-hours",
        type=int,
        default=BREAKGLASS_DEFAULT_TTL_HOURS,
        show_default=True,
        help="Short-lived lifetime in hours (strictly 1-24).",
    )
    @click.option("--name", default=None, help="Optional PAT name (defaults to breakglass-dr-<timestamp>).")
    @click.option("--reason", default="disaster-recovery-breakglass", show_default=True, help="Audit reason for minting.")
    @click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON output.")
    def mint_breakglass_pat_cmd(
        subject: str,
        ttl_hours: int,
        name: str | None,
        reason: str,
        as_json: bool,
    ) -> None:
        """Mint a strictly short-lived (1-24h) audited PAT under corvus_migrator for IdP-down DR break-glass."""
        migrator_url = _get_migrator_url(cfg)
        try:
            res = mint_breakglass_pat(
                migrator_url,
                subject=subject,
                ttl_hours=ttl_hours,
                name=name,
                reason=reason,
            )
        except BreakGlassError as exc:
            raise click.ClickException(str(exc)) from exc

        if as_json:
            click.echo(json.dumps(res.to_dict(), indent=2))
            return

        click.echo(f"Minted break-glass PAT '{res.name}' for '{res.subject}' (expires {res.expires_at}, prefix={res.token_prefix}):")
        click.echo(f"  {res.token}")
        click.echo(f"Cached OIDC groups: {', '.join(res.cached_groups) if res.cached_groups else '(none)'}")
        for w in res.warnings:
            click.echo(f"  [WARN] {w}", err=True)

    return [
        generate_backup_keypair_cmd,
        backup_cmd,
        restore_cmd,
        verify_backup_cmd,
        extract_secret_cmd,
        backup_list_cmd,
        backup_prune_cmd,
        dr_check_cmd,
        export_recovery_kit_cmd,
        recover_keys_cmd,
        mint_breakglass_pat_cmd,
    ]


def build_maintain_commands(cfg: CorvusConfig | None = None) -> list[click.Command]:
    """Build all 19 flat Corvus maintenance, KEK, and DR Click commands."""
    ops_cmds = build_ops_commands(
        cfg=cfg,
        get_migrator_url=_get_migrator_url,
        load_optional_master_keys=_load_optional_master_keys,
    )
    return ops_cmds + build_dr_commands(cfg)


def register_maintain_cli(app: Flask, cfg: CorvusConfig) -> None:
    """Attach all Corvus maintenance, KEK, and DR commands to the Flask CLI."""
    for cmd in build_maintain_commands(cfg):
        app.cli.add_command(cmd)


def register_dr_cli(app: Flask, cfg: CorvusConfig) -> None:
    """Backward-compatible alias for register_maintain_cli."""
    register_maintain_cli(app, cfg)
