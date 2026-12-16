"""Unified backup storage layer supporting local paths, stdin/stdout, and S3-compatible object storage."""
from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from corvus.maintain.crypto_utils import write_secret_file

BACKUP_FILE_EXTENSIONS = (".corvus-backup.enc", ".corvus-backup")


class StorageError(RuntimeError):
    """Raised when uploading, downloading, listing, or pruning backups fails."""


@dataclass(frozen=True)
class StorageConfig:
    endpoint_url: str | None = None
    region: str | None = None
    path_style: bool = False
    ca_bundle: str | None = None
    sse: str | None = None
    kms_key_id: str | None = None

    @classmethod
    def from_env(
        cls,
        *,
        endpoint_url: str | None = None,
        region: str | None = None,
        path_style: bool | None = None,
        ca_bundle: str | None = None,
        sse: str | None = None,
        kms_key_id: str | None = None,
    ) -> "StorageConfig":
        def _env_bool(name: str, default: bool = False) -> bool:
            raw = os.environ.get(name, "").strip().lower()
            if not raw:
                return default
            return raw in {"1", "true", "yes", "on"}

        eff_endpoint = endpoint_url or os.environ.get("CORVUS_BACKUP_S3_ENDPOINT_URL", "").strip() or None
        eff_region = (
            region
            or os.environ.get("CORVUS_BACKUP_S3_REGION", "").strip()
            or os.environ.get("AWS_REGION", "").strip()
            or os.environ.get("AWS_DEFAULT_REGION", "").strip()
            or None
        )
        eff_path_style = path_style if path_style is not None else _env_bool("CORVUS_BACKUP_S3_PATH_STYLE", False)
        eff_ca = (
            ca_bundle
            or os.environ.get("CORVUS_BACKUP_S3_CA_BUNDLE", "").strip()
            or os.environ.get("AWS_CA_BUNDLE", "").strip()
            or None
        )
        eff_sse = sse or os.environ.get("CORVUS_BACKUP_S3_SSE", "").strip() or None
        eff_kms = kms_key_id or os.environ.get("CORVUS_BACKUP_S3_KMS_KEY_ID", "").strip() or None
        return cls(
            endpoint_url=eff_endpoint,
            region=eff_region,
            path_style=eff_path_style,
            ca_bundle=eff_ca,
            sse=eff_sse,
            kms_key_id=eff_kms,
        )


@dataclass(frozen=True)
class BackupObject:
    uri: str
    name: str
    size_bytes: int
    last_modified: datetime


@dataclass
class PruneResult:
    target: str
    deleted: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    skipped_locked: list[dict[str, str]] = field(default_factory=list)
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "deleted_count": len(self.deleted),
            "kept_count": len(self.kept),
            "skipped_locked_count": len(self.skipped_locked),
            "deleted": self.deleted,
            "kept": self.kept,
            "skipped_locked": self.skipped_locked,
            "dry_run": self.dry_run,
        }


def is_s3_uri(uri: str) -> bool:
    return uri.strip().lower().startswith("s3://")


def parse_s3_uri(uri: str) -> tuple[str, str]:
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "s3" or not parsed.netloc:
        raise StorageError(f"Invalid S3 URI (expected s3://bucket/key): {uri}")
    bucket = parsed.netloc
    key = parsed.path.lstrip("/")
    return bucket, key


def _is_backup_filename(name: str) -> bool:
    return any(name.endswith(ext) for ext in BACKUP_FILE_EXTENSIONS)


def default_backup_filename(*, encrypted: bool, now: datetime | None = None) -> str:
    ts = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    ext = ".corvus-backup.enc" if encrypted else ".corvus-backup"
    return f"corvus-backup-{ts}{ext}"


def resolve_output_uri(output_spec: str, filename: str) -> str:
    """Resolve an output target (file, directory, '-', or s3://bucket/prefix/) into a concrete URI/path."""
    spec = output_spec.strip()
    if spec == "-":
        return "-"
    if is_s3_uri(spec):
        bucket, key = parse_s3_uri(spec)
        if not key or key.endswith("/"):
            return f"s3://{bucket}/{key}{filename}"
        return f"s3://{bucket}/{key}"
    path = Path(spec)
    if spec.endswith(os.sep) or spec.endswith("/") or path.is_dir():
        return str(path / filename)
    return str(path)


def parent_target_for_prune(output_spec: str) -> str:
    """Derive the directory or S3 prefix to prune from a backup target specification."""
    spec = output_spec.strip()
    if is_s3_uri(spec):
        bucket, key = parse_s3_uri(spec)
        if not key or key.endswith("/"):
            return f"s3://{bucket}/{key}"
        if "/" in key:
            prefix = key.rsplit("/", 1)[0] + "/"
            return f"s3://{bucket}/{prefix}"
        return f"s3://{bucket}/"
    path = Path(spec)
    if spec.endswith(os.sep) or spec.endswith("/") or path.is_dir():
        return str(path)
    return str(path.parent)


def _build_s3_client(config: StorageConfig) -> Any:
    try:
        import boto3
        from botocore.config import Config as BotoConfig
    except ImportError as exc:
        raise StorageError(
            "S3 support requires 'boto3'. Install with: pip install 'corvus[s3]' (or use the official Corvus container image)."
        ) from exc

    s3_cfg_kwargs: dict[str, Any] = {}
    if config.path_style:
        s3_cfg_kwargs["addressing_style"] = "path"
    boto_cfg = BotoConfig(
        signature_version="s3v4",
        s3=s3_cfg_kwargs or None,
        retries={"max_attempts": 5, "mode": "standard"},
    )
    client_kwargs: dict[str, Any] = {"config": boto_cfg}
    if config.endpoint_url:
        client_kwargs["endpoint_url"] = config.endpoint_url
    if config.region:
        client_kwargs["region_name"] = config.region
    if config.ca_bundle:
        client_kwargs["verify"] = config.ca_bundle
    return boto3.client("s3", **client_kwargs)


def upload_backup(
    local_file: Path,
    target_uri: str,
    *,
    config: StorageConfig,
    sha256_hex: str = "",
    s3_client: Any = None,
) -> str:
    """Copy or upload a prepared local backup archive to stdout ('-'), a local path, or S3."""
    spec = target_uri.strip()
    if spec == "-":
        with local_file.open("rb") as fh:
            shutil.copyfileobj(fh, sys.stdout.buffer)
            sys.stdout.buffer.flush()
        return "-"

    if is_s3_uri(spec):
        bucket, key = parse_s3_uri(spec)
        if not key or key.endswith("/"):
            raise StorageError(f"S3 upload destination must be an object key, not a prefix: {spec}")
        client = s3_client or _build_s3_client(config)
        extra_args: dict[str, Any] = {
            "ContentType": "application/octet-stream",
            "Metadata": {"corvus-backup-sha256": sha256_hex} if sha256_hex else {},
        }
        if config.sse:
            extra_args["ServerSideEncryption"] = config.sse
        if config.kms_key_id:
            extra_args["SSEKMSKeyId"] = config.kms_key_id
            extra_args.setdefault("ServerSideEncryption", "aws:kms")
        try:
            client.upload_file(str(local_file), bucket, key, ExtraArgs=extra_args)
        except Exception as exc:
            raise StorageError(f"Failed to upload backup to {spec}: {exc}") from exc
        return spec

    dest = Path(spec)
    if dest.resolve() == local_file.resolve():
        os.chmod(dest, 0o600)
        return str(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    write_secret_file(dest, local_file.read_bytes(), mode=0o600)
    return str(dest)


def download_backup(
    source_uri: str,
    dest_file: Path,
    *,
    config: StorageConfig,
    s3_client: Any = None,
) -> Path:
    """Download or copy a backup archive from stdin ('-'), local file, or S3 into dest_file."""
    spec = source_uri.strip()
    dest_file.parent.mkdir(parents=True, exist_ok=True)

    if spec == "-":
        data = sys.stdin.buffer.read()
        if not data:
            raise StorageError("No backup data received on stdin")
        write_secret_file(dest_file, data, mode=0o600)
        return dest_file

    if is_s3_uri(spec):
        bucket, key = parse_s3_uri(spec)
        if not key or key.endswith("/"):
            raise StorageError(f"S3 input must be an object key, not a prefix: {spec}")
        client = s3_client or _build_s3_client(config)
        try:
            client.download_file(bucket, key, str(dest_file))
            os.chmod(dest_file, 0o600)
        except Exception as exc:
            raise StorageError(f"Failed to download backup from {spec}: {exc}") from exc
        return dest_file

    src = Path(spec)
    if not src.is_file():
        raise StorageError(f"Backup file not found: {src}")
    shutil.copy2(src, dest_file)
    os.chmod(dest_file, 0o600)
    return dest_file


def list_backups(
    target_uri: str,
    *,
    config: StorageConfig,
    s3_client: Any = None,
) -> list[BackupObject]:
    """List Corvus backup archives in a local directory or S3 prefix, sorted newest-first."""
    spec = target_uri.strip()
    items: list[BackupObject] = []

    if is_s3_uri(spec):
        bucket, prefix = parse_s3_uri(spec)
        client = s3_client or _build_s3_client(config)
        try:
            paginator = client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get("Contents") or []:
                    key = str(obj["Key"])
                    name = key.rsplit("/", 1)[-1]
                    if not _is_backup_filename(name):
                        continue
                    lm = obj["LastModified"]
                    if isinstance(lm, datetime):
                        lm_utc = lm.replace(tzinfo=timezone.utc) if lm.tzinfo is None else lm.astimezone(timezone.utc)
                    else:
                        lm_utc = datetime.now(timezone.utc)
                    items.append(
                        BackupObject(
                            uri=f"s3://{bucket}/{key}",
                            name=name,
                            size_bytes=int(obj.get("Size", 0)),
                            last_modified=lm_utc,
                        )
                    )
        except Exception as exc:
            raise StorageError(f"Failed to list S3 backups at {spec}: {exc}") from exc
    else:
        directory = Path(spec)
        if not directory.is_dir():
            raise StorageError(f"Backup directory does not exist: {directory}")
        for entry in directory.iterdir():
            if not entry.is_file() or not _is_backup_filename(entry.name):
                continue
            stat = entry.stat()
            items.append(
                BackupObject(
                    uri=str(entry),
                    name=entry.name,
                    size_bytes=stat.st_size,
                    last_modified=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc),
                )
            )

    items.sort(key=lambda o: (o.last_modified, o.name), reverse=True)
    return items


def _is_object_lock_or_permission_error(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        err = response.get("Error") or {}
        code = str(err.get("Code") or "")
        msg = str(err.get("Message") or "").lower()
        if code in {"AccessDenied", "MethodNotAllowed", "InvalidObjectState"}:
            return True
        if "object lock" in msg or "worm" in msg or "retention" in msg or "legal hold" in msg:
            return True
    text = str(exc).lower()
    return any(tok in text for tok in ("accessdenied", "object lock", "retention", "legal hold"))


def prune_backups(
    target_uri: str,
    *,
    config: StorageConfig,
    keep_last: int | None = None,
    older_than_days: int | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
    s3_client: Any = None,
) -> PruneResult:
    """Prune old backups in a local directory or S3 prefix while gracefully warning on S3 Object Lock."""
    if keep_last is None and older_than_days is None:
        raise StorageError("Specify at least one retention rule: keep_last and/or older_than_days")
    if keep_last is not None and keep_last < 1:
        raise StorageError("keep_last must be >= 1")
    if older_than_days is not None and older_than_days < 1:
        raise StorageError("older_than_days must be >= 1")

    ref_now = now or datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(days=older_than_days) if older_than_days is not None else None
    backups = list_backups(target_uri, config=config, s3_client=s3_client)

    result = PruneResult(target=target_uri, dry_run=dry_run)
    to_delete: list[BackupObject] = []

    for idx, obj in enumerate(backups):
        # keep_last guarantees the newest N backups are always preserved.
        if keep_last is not None and idx < keep_last:
            result.kept.append(obj.uri)
            continue
        exceeds_count = keep_last is not None and idx >= keep_last
        exceeds_age = cutoff is not None and obj.last_modified < cutoff
        if (keep_last is not None and older_than_days is not None and (exceeds_count and exceeds_age)) or (
            keep_last is not None and older_than_days is None and exceeds_count
        ) or (
            keep_last is None and older_than_days is not None and exceeds_age
        ):
            to_delete.append(obj)
        else:
            result.kept.append(obj.uri)

    if dry_run or not to_delete:
        result.deleted = [obj.uri for obj in to_delete]
        return result

    if is_s3_uri(target_uri):
        client = s3_client or _build_s3_client(config)
        for obj in to_delete:
            bucket, key = parse_s3_uri(obj.uri)
            try:
                client.delete_object(Bucket=bucket, Key=key)
                result.deleted.append(obj.uri)
            except Exception as exc:
                if _is_object_lock_or_permission_error(exc):
                    result.skipped_locked.append({"uri": obj.uri, "reason": str(exc)})
                else:
                    raise StorageError(f"Failed to delete S3 backup {obj.uri}: {exc}") from exc
    else:
        for obj in to_delete:
            try:
                Path(obj.uri).unlink()
                result.deleted.append(obj.uri)
            except PermissionError as exc:
                result.skipped_locked.append({"uri": obj.uri, "reason": str(exc)})
            except OSError as exc:
                raise StorageError(f"Failed to delete local backup {obj.uri}: {exc}") from exc

    return result
