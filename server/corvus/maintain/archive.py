"""Portable PostgreSQL logical snapshot backup and staged-migration atomic restore engine."""
from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import io
import json
import os
import tarfile
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, text

from corvus.audit.logger import write_audit_event
from corvus.db.engine import create_migrator_engine
from corvus.maintain.crypto_utils import (
    BackupCryptoError,
    compute_file_sha256,
    compute_key_fingerprint,
    decrypt_file_chunked,
    encrypt_file_chunked,
    is_encrypted_backup_file,
    write_secret_file,
)

BACKUP_FORMAT_VERSION = "corvus-backup/v1"

# Strict FK / topological order for export & insert.
BACKUP_TABLES: tuple[str, ...] = (
    "secret_types",
    "roles",
    "nodes",
    "secrets",
    "secret_versions",
    "role_bindings",
    "machine_accounts",
    "personal_access_tokens",
    "oidc_users",
    "oidc_groups",
    "oidc_group_memberships",
    "platform_settings",
    "audit_logs",
)

# Reverse dependency order for --clean (includes ephemeral cli_device_codes).
CLEAN_DELETE_ORDER: tuple[str, ...] = (
    "cli_device_codes",
    "audit_logs",
    "platform_settings",
    "oidc_group_memberships",
    "oidc_groups",
    "oidc_users",
    "personal_access_tokens",
    "machine_accounts",
    "role_bindings",
    "secret_versions",
    "secrets",
    "nodes",
    "roles",
    "secret_types",
)

# All 14 tables that must have ENABLE + FORCE ROW LEVEL SECURITY at head.
ALL_RLS_TABLES: tuple[str, ...] = (
    "nodes",
    "secret_types",
    "secrets",
    "secret_versions",
    "roles",
    "role_bindings",
    "machine_accounts",
    "personal_access_tokens",
    "audit_logs",
    "oidc_users",
    "oidc_groups",
    "oidc_group_memberships",
    "platform_settings",
    "cli_device_codes",
)

# Tables that indicate meaningful data when checking for accidental overwrite.
NON_EMPTY_CHECK_TABLES: tuple[str, ...] = (
    "nodes",
    "secrets",
    "secret_versions",
    "roles",
    "role_bindings",
    "machine_accounts",
    "personal_access_tokens",
    "audit_logs",
    "secret_types",
)

# Explicit per-table deterministic ordering queries (nodes MUST be topological by nlevel).
TABLE_ORDER_BY: dict[str, str] = {
    "secret_types": "name ASC, id ASC",
    "roles": "scope ASC, name ASC, id ASC",
    "nodes": "nlevel(ancestor_ltree) ASC, full_path ASC, id ASC",
    "secrets": "node_id ASC",
    "secret_versions": "node_id ASC, version ASC",
    "role_bindings": "name ASC, id ASC",
    "machine_accounts": "name ASC, id ASC",
    "personal_access_tokens": "user_subject_id ASC, created_at ASC, id ASC",
    "oidc_users": "subject_id ASC",
    "oidc_groups": "name ASC",
    "oidc_group_memberships": "group_name ASC, user_subject_id ASC",
    "platform_settings": "key ASC",
    "audit_logs": "id ASC",
}

# Column PostgreSQL types requiring explicit casts on insert.
UUID_COLUMNS = frozenset({"id", "parent_id", "node_id", "secret_type_id", "role_id", "scope_node_id"})
LTREE_COLUMNS = frozenset({"ancestor_ltree", "scope_ltree"})
JSONB_COLUMNS = frozenset({"schema_spec", "non_sensitive_meta", "custom_metadata", "rules", "subjects", "actor_groups", "details"})


class BackupArchiveError(RuntimeError):
    """Raised when creating, inspecting, or restoring a Corvus backup archive fails."""


@dataclass
class BackupSummary:
    format_version: str
    created_at: str
    corvus_version: str
    schema_revision: str
    encrypted: bool
    encryption_mode: str | None
    include_audit_logs: bool
    archive_size_bytes: int
    archive_sha256: str
    duration_seconds: float
    key_versions_present: list[int]
    table_counts: dict[str, int]
    outputs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": self.format_version,
            "created_at": self.created_at,
            "corvus_version": self.corvus_version,
            "schema_revision": self.schema_revision,
            "encrypted": self.encrypted,
            "encryption_mode": self.encryption_mode,
            "include_audit_logs": self.include_audit_logs,
            "archive_size_bytes": self.archive_size_bytes,
            "archive_sha256": self.archive_sha256,
            "duration_seconds": round(self.duration_seconds, 3),
            "key_versions_present": self.key_versions_present,
            "table_counts": self.table_counts,
            "total_rows": sum(self.table_counts.values()),
            "outputs": self.outputs,
        }


@dataclass
class RestoreSummary:
    dry_run: bool
    source_schema_revision: str
    target_schema_revision: str
    migrated_to_head: bool
    encrypted: bool
    encryption_mode: str | None
    table_counts: dict[str, int]
    key_versions_present: list[int]
    duration_seconds: float
    post_verify_passed: bool | None = None
    post_verify_report: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "source_schema_revision": self.source_schema_revision,
            "target_schema_revision": self.target_schema_revision,
            "migrated_to_head": self.migrated_to_head,
            "encrypted": self.encrypted,
            "encryption_mode": self.encryption_mode,
            "table_counts": self.table_counts,
            "total_rows": sum(self.table_counts.values()),
            "key_versions_present": self.key_versions_present,
            "duration_seconds": round(self.duration_seconds, 3),
            "post_verify_passed": self.post_verify_passed,
            "post_verify_report": self.post_verify_report,
        }


@dataclass
class UnpackedArchive:
    manifest: dict[str, Any]
    encrypted: bool
    encryption_mode: str | None
    encryption_header: dict[str, Any] | None
    tables_dir: Path
    table_digests: dict[str, str]
    table_row_counts: dict[str, int]


def get_corvus_version() -> str:
    try:
        return importlib.metadata.version("corvus")
    except importlib.metadata.PackageNotFoundError:
        return "0.1.0"


def locate_alembic_root() -> Path:
    candidates = [
        Path.cwd(),
        Path(__file__).resolve().parents[2],
        Path("/app"),
    ]
    for path in candidates:
        if (path / "alembic.ini").is_file() and (path / "migrations").is_dir():
            return path
    raise BackupArchiveError("Could not locate alembic.ini and migrations/ directory")


def _make_alembic_config() -> AlembicConfig:
    root = locate_alembic_root()
    cfg = AlembicConfig(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    return cfg


def get_alembic_head_revision() -> str:
    script = ScriptDirectory.from_config(_make_alembic_config())
    heads = script.get_heads()
    if len(heads) != 1:
        raise BackupArchiveError(f"Expected single Alembic head revision, found: {heads}")
    return heads[0]


def get_known_alembic_revisions() -> set[str]:
    script = ScriptDirectory.from_config(_make_alembic_config())
    return {rev.revision for rev in script.walk_revisions()}


def run_alembic_upgrade(migrator_database_url: str, target_revision: str = "head") -> None:
    cfg = _make_alembic_config()
    prev = os.environ.get("CORVUS_MIGRATOR_DATABASE_URL")
    os.environ["CORVUS_MIGRATOR_DATABASE_URL"] = migrator_database_url
    try:
        alembic_command.upgrade(cfg, target_revision)
    finally:
        if prev is None:
            os.environ.pop("CORVUS_MIGRATOR_DATABASE_URL", None)
        else:
            os.environ["CORVUS_MIGRATOR_DATABASE_URL"] = prev


def encode_row_value(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (bytes, bytearray, memoryview)):
        return {"__b64__": base64.b64encode(bytes(val)).decode("ascii")}
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, datetime):
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
        return dt.isoformat()
    return val


def decode_row_value(col_name: str, val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, dict) and set(val.keys()) == {"__b64__"}:
        return base64.b64decode(val["__b64__"])
    if col_name in JSONB_COLUMNS:
        return json.dumps(val, separators=(",", ":"))
    return val


def _existing_public_tables(conn: Any) -> set[str]:
    rows = conn.execute(
        text(
            """
            SELECT tablename
            FROM pg_tables
            WHERE schemaname = 'public'
            """
        )
    ).scalars().all()
    return set(rows)


def _get_table_columns(conn: Any, table: str) -> list[str]:
    rows = conn.execute(
        text(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = :table
            ORDER BY ordinal_position ASC
            """
        ),
        {"table": table},
    ).scalars().all()
    return list(rows)


def _get_current_alembic_revision(conn: Any) -> str | None:
    tables = _existing_public_tables(conn)
    if "alembic_version" not in tables:
        return None
    return conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar_one_or_none()


def create_backup(
    migrator_database_url: str,
    dest_file: Path,
    *,
    passphrase: str | None = None,
    recipient_public_key: str | None = None,
    allow_unencrypted: bool = False,
    include_audit_logs: bool = True,
    master_keys: dict[int, bytes] | None = None,
    record_audit: bool = True,
    chunk_size: int | None = None,
) -> BackupSummary:
    """Create a consistent REPEATABLE READ snapshot of Corvus PostgreSQL state into dest_file."""
    import time

    started = time.monotonic()

    if passphrase and recipient_public_key:
        raise BackupArchiveError("Specify either passphrase OR recipient_public_key, not both")
    encrypted = bool(passphrase or recipient_public_key)
    if not encrypted and not allow_unencrypted:
        raise BackupArchiveError(
            "Backup encryption is required by default. Provide --recipient-key / CORVUS_BACKUP_RECIPIENT_KEY "
            "or --passphrase / CORVUS_BACKUP_PASSPHRASE, or pass --allow-unencrypted to opt out."
        )

    engine = create_migrator_engine(migrator_database_url)
    created_at = datetime.now(timezone.utc).isoformat()
    corvus_version = get_corvus_version()
    table_counts: dict[str, int] = {}
    table_meta: dict[str, dict[str, Any]] = {}
    key_versions_present: list[int] = []
    sequences: dict[str, dict[str, Any]] = {}
    schema_revision = ""

    try:
        with tempfile.TemporaryDirectory(prefix="corvus-backup-") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            tar_path = tmp_dir / "snapshot.tar.gz"

            with engine.connect() as conn:
                # Single atomic point-in-time snapshot across all tables & sequences.
                iso_conn = conn.execution_options(isolation_level="REPEATABLE READ", postgresql_readonly=True)
                with iso_conn.begin():
                    existing = _existing_public_tables(iso_conn)
                    rev = _get_current_alembic_revision(iso_conn)
                    if not rev:
                        raise BackupArchiveError(
                            "Database does not appear initialized (alembic_version table is missing or empty)"
                        )
                    schema_revision = str(rev)

                    if "secret_versions" in existing:
                        kv_rows = iso_conn.execute(
                            text("SELECT DISTINCT key_version FROM secret_versions ORDER BY key_version ASC")
                        ).scalars().all()
                        key_versions_present = [int(v) for v in kv_rows]

                    if include_audit_logs and "audit_logs" in existing:
                        seq_name = iso_conn.execute(
                            text("SELECT pg_get_serial_sequence('audit_logs', 'id')")
                        ).scalar_one_or_none()
                        if seq_name:
                            seq_row = iso_conn.execute(
                                text(f"SELECT last_value, is_called FROM {seq_name}")
                            ).mappings().one()
                            sequences["audit_logs_id_seq"] = {
                                "last_value": int(seq_row["last_value"]),
                                "is_called": bool(seq_row["is_called"]),
                            }

                    tables_to_export = [
                        t for t in BACKUP_TABLES if t in existing and (include_audit_logs or t != "audit_logs")
                    ]

                    with tarfile.open(tar_path, mode="w:gz") as tf:
                        for table in tables_to_export:
                            columns = _get_table_columns(iso_conn, table)
                            order_clause = TABLE_ORDER_BY.get(table, "1")
                            col_list_sql = ", ".join(f'"{c}"' for c in columns)
                            result = iso_conn.execute(
                                text(f'SELECT {col_list_sql} FROM "{table}" ORDER BY {order_clause}')
                            )

                            buf = io.BytesIO()
                            hasher = hashlib.sha256()
                            row_count = 0
                            for row in result.mappings():
                                encoded = {c: encode_row_value(row[c]) for c in columns}
                                line = (json.dumps(encoded, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
                                buf.write(line)
                                hasher.update(line)
                                row_count += 1

                            raw_bytes = buf.getvalue()
                            info = tarfile.TarInfo(name=f"tables/{table}.jsonl")
                            info.size = len(raw_bytes)
                            info.mtime = int(datetime.now(timezone.utc).timestamp())
                            info.mode = 0o600
                            tf.addfile(info, io.BytesIO(raw_bytes))

                            table_counts[table] = row_count
                            table_meta[table] = {
                                "row_count": row_count,
                                "columns": columns,
                                "sha256": hasher.hexdigest(),
                            }

                        key_fingerprints: dict[str, str] = {}
                        if master_keys:
                            for ver, key_bytes in sorted(master_keys.items()):
                                key_fingerprints[str(ver)] = compute_key_fingerprint(key_bytes)

                        manifest = {
                            "format_version": BACKUP_FORMAT_VERSION,
                            "created_at": created_at,
                            "corvus_version": corvus_version,
                            "schema_revision": schema_revision,
                            "database_dialect": "postgresql",
                            "include_audit_logs": include_audit_logs,
                            "excluded_tables": ["cli_device_codes"] + ([] if include_audit_logs else ["audit_logs"]),
                            "key_versions_present": key_versions_present,
                            "key_fingerprints": key_fingerprints,
                            "sequences": sequences,
                            "tables": table_meta,
                        }
                        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
                        m_info = tarfile.TarInfo(name="manifest.json")
                        m_info.size = len(manifest_bytes)
                        m_info.mtime = int(datetime.now(timezone.utc).timestamp())
                        m_info.mode = 0o600
                        tf.addfile(m_info, io.BytesIO(manifest_bytes))

            encryption_mode: str | None = None
            if encrypted:
                enc_kwargs: dict[str, Any] = {
                    "passphrase": passphrase,
                    "recipient_public_key": recipient_public_key,
                }
                if chunk_size is not None:
                    enc_kwargs["chunk_size"] = chunk_size
                enc_header = encrypt_file_chunked(tar_path, dest_file, **enc_kwargs)
                encryption_mode = str(enc_header["mode"])
            else:
                write_secret_file(dest_file, tar_path.read_bytes(), mode=0o600)

            archive_size = dest_file.stat().st_size
            archive_sha256 = compute_file_sha256(dest_file)
            duration = time.monotonic() - started

        if record_audit:
            write_audit_event(
                engine,
                actor_type="system",
                actor_id="corvus_migrator",
                action="backup_create",
                resource_type="dr_backup",
                resource_path=dest_file.name,
                status="allow",
                details={
                    "format_version": BACKUP_FORMAT_VERSION,
                    "schema_revision": schema_revision,
                    "encrypted": encrypted,
                    "encryption_mode": encryption_mode or "none",
                    "include_audit_logs": include_audit_logs,
                    "archive_size_bytes": archive_size,
                    "archive_sha256": archive_sha256,
                    "key_versions_present": key_versions_present,
                    "table_counts": table_counts,
                },
            )

        return BackupSummary(
            format_version=BACKUP_FORMAT_VERSION,
            created_at=created_at,
            corvus_version=corvus_version,
            schema_revision=schema_revision,
            encrypted=encrypted,
            encryption_mode=encryption_mode,
            include_audit_logs=include_audit_logs,
            archive_size_bytes=archive_size,
            archive_sha256=archive_sha256,
            duration_seconds=duration,
            key_versions_present=key_versions_present,
            table_counts=table_counts,
        )
    finally:
        engine.dispose()


@contextmanager
def open_and_verify_archive_bundle(
    archive_path: Path,
    *,
    passphrase: str | None = None,
    private_key: str | None = None,
) -> Iterator[UnpackedArchive]:
    """Decrypt (if encrypted), unpack safely, and verify manifest & per-table SHA-256 + row counts."""
    if not archive_path.is_file():
        raise BackupArchiveError(f"Backup archive not found: {archive_path}")

    with tempfile.TemporaryDirectory(prefix="corvus-unpack-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        encrypted = is_encrypted_backup_file(archive_path)
        enc_header: dict[str, Any] | None = None
        enc_mode: str | None = None

        if encrypted:
            tar_path = tmp_dir / "decrypted.tar.gz"
            try:
                enc_header = decrypt_file_chunked(
                    archive_path,
                    tar_path,
                    passphrase=passphrase,
                    private_key=private_key,
                )
            except BackupCryptoError as exc:
                raise BackupArchiveError(str(exc)) from exc
            enc_mode = str(enc_header.get("mode") or "")
        else:
            tar_path = archive_path

        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)

        try:
            with tarfile.open(tar_path, mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.islnk() or member.issym() or member.isdev():
                        raise BackupArchiveError(f"Refusing unsafe tar member type: {member.name}")
                    norm = Path(member.name)
                    if norm.is_absolute() or ".." in norm.parts:
                        raise BackupArchiveError(f"Refusing unsafe tar path traversal: {member.name}")
                    if not (member.name == "manifest.json" or (member.name.startswith("tables/") and member.name.endswith(".jsonl"))):
                        raise BackupArchiveError(f"Unexpected file inside backup archive: {member.name}")
                    dest = extract_dir / member.name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    extracted_fh = tf.extractfile(member)
                    if extracted_fh is None:
                        continue
                    write_secret_file(dest, extracted_fh.read(), mode=0o600)
        except tarfile.TarError as exc:
            raise BackupArchiveError(f"Corrupted backup tar.gz archive: {exc}") from exc

        manifest_path = extract_dir / "manifest.json"
        if not manifest_path.is_file():
            raise BackupArchiveError("Backup archive is missing manifest.json")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise BackupArchiveError(f"Malformed manifest.json: {exc}") from exc

        if not isinstance(manifest, dict) or manifest.get("format_version") != BACKUP_FORMAT_VERSION:
            raise BackupArchiveError(
                f"Unsupported backup format version: {manifest.get('format_version') if isinstance(manifest, dict) else 'unknown'}"
            )

        tables_spec = manifest.get("tables")
        if not isinstance(tables_spec, dict):
            raise BackupArchiveError("Invalid manifest.json: missing 'tables' object")

        tables_dir = extract_dir / "tables"
        digests: dict[str, str] = {}
        counts: dict[str, int] = {}

        for table_name, meta in tables_spec.items():
            table_file = tables_dir / f"{table_name}.jsonl"
            if not table_file.is_file():
                raise BackupArchiveError(f"Backup archive missing table file: tables/{table_name}.jsonl")
            actual_sha = compute_file_sha256(table_file)
            expected_sha = str(meta.get("sha256") or "")
            if actual_sha != expected_sha:
                raise BackupArchiveError(
                    f"Integrity check failed for table '{table_name}': expected sha256 {expected_sha}, got {actual_sha}"
                )
            row_count = 0
            with table_file.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        row_count += 1
            expected_count = int(meta.get("row_count", -1))
            if row_count != expected_count:
                raise BackupArchiveError(
                    f"Row count mismatch for table '{table_name}': manifest={expected_count}, actual={row_count}"
                )
            digests[table_name] = actual_sha
            counts[table_name] = row_count

        yield UnpackedArchive(
            manifest=manifest,
            encrypted=encrypted,
            encryption_mode=enc_mode,
            encryption_header=enc_header,
            tables_dir=tables_dir,
            table_digests=digests,
            table_row_counts=counts,
        )


def _check_master_keys_for_manifest(
    manifest: dict[str, Any],
    master_keys: dict[int, bytes] | None,
) -> None:
    required_versions = [int(v) for v in (manifest.get("key_versions_present") or [])]
    if not required_versions:
        return
    if not master_keys:
        raise BackupArchiveError(
            f"Backup contains encrypted secrets using KEK version(s) {required_versions}, "
            "but no Master KEKs are configured (set CORVUS_MASTER_KEY / CORVUS_MASTER_KEYS_JSON or pass --skip-key-check)."
        )
    missing = [v for v in required_versions if v not in master_keys]
    if missing:
        raise BackupArchiveError(
            f"Missing required Master KEK version(s) {missing} (loaded: {sorted(master_keys.keys())})"
        )
    manifest_fps = manifest.get("key_fingerprints") or {}
    for ver in required_versions:
        expected_fp = manifest_fps.get(str(ver))
        if expected_fp:
            actual_fp = compute_key_fingerprint(master_keys[ver])
            if actual_fp != expected_fp:
                raise BackupArchiveError(
                    f"Master KEK v{ver} fingerprint mismatch: backup expects {expected_fp}, configured key is {actual_fp}"
                )


def _database_has_existing_data(conn: Any) -> dict[str, int]:
    existing = _existing_public_tables(conn)
    non_empty: dict[str, int] = {}
    for table in NON_EMPTY_CHECK_TABLES:
        if table in existing:
            cnt = int(conn.execute(text(f'SELECT COUNT(*) FROM "{table}"')).scalar_one() or 0)
            if cnt > 0:
                non_empty[table] = cnt
    return non_empty


def _reset_schema_for_staged_migration(engine: Engine) -> None:
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS app CASCADE"))
        conn.execute(text("DROP TABLE IF EXISTS alembic_version CASCADE"))
        existing = _existing_public_tables(conn)
        drop_targets = [t for t in CLEAN_DELETE_ORDER if t in existing]
        if drop_targets:
            joined = ", ".join(f'"{t}"' for t in drop_targets)
            conn.execute(text(f"DROP TABLE IF EXISTS {joined} CASCADE"))


def _insert_table_rows(conn: Any, table: str, table_file: Path, valid_columns: list[str]) -> int:
    rows_to_insert: list[dict[str, Any]] = []
    with table_file.open("r", encoding="utf-8") as fh:
        for line in fh:
            cleaned = line.strip()
            if not cleaned:
                continue
            rows_to_insert.append(json.loads(cleaned))

    if not rows_to_insert:
        return 0

    cols = [c for c in valid_columns if c in rows_to_insert[0]]
    col_sql = ", ".join(f'"{c}"' for c in cols)
    placeholders: list[str] = []
    for c in cols:
        if c in UUID_COLUMNS:
            placeholders.append(f"CAST(:{c} AS uuid)")
        elif c in LTREE_COLUMNS:
            placeholders.append(f"CAST(:{c} AS ltree)")
        elif c in JSONB_COLUMNS:
            placeholders.append(f"CAST(:{c} AS jsonb)")
        else:
            placeholders.append(f":{c}")

    insert_sql = text(f'INSERT INTO "{table}" ({col_sql}) VALUES ({", ".join(placeholders)})')
    batch_size = 500
    for idx in range(0, len(rows_to_insert), batch_size):
        batch = rows_to_insert[idx : idx + batch_size]
        params = [{c: decode_row_value(c, row.get(c)) for c in cols} for row in batch]
        conn.execute(insert_sql, params)
    return len(rows_to_insert)


def restore_backup(
    migrator_database_url: str,
    archive_path: Path,
    *,
    passphrase: str | None = None,
    private_key: str | None = None,
    master_keys: dict[int, bytes] | None = None,
    active_key_version: int | None = None,
    app_database_url: str | None = None,
    clean: bool = False,
    confirm_overwrite: bool = False,
    auto_migrate: bool = False,
    dry_run: bool = False,
    skip_key_check: bool = False,
    skip_post_verify: bool = False,
) -> RestoreSummary:
    """Atomically restore a Corvus backup archive into PostgreSQL under corvus_migrator."""
    import time

    started = time.monotonic()
    engine = create_migrator_engine(migrator_database_url)

    try:
        with open_and_verify_archive_bundle(
            archive_path,
            passphrase=passphrase,
            private_key=private_key,
        ) as unpacked:
            manifest = unpacked.manifest
            backup_rev = str(manifest["schema_revision"])
            known_revs = get_known_alembic_revisions()
            head_rev = get_alembic_head_revision()

            if backup_rev not in known_revs:
                raise BackupArchiveError(
                    f"Backup schema revision '{backup_rev}' is not recognized by this Corvus version "
                    f"(head='{head_rev}'). Deploy a Corvus image at or newer than '{backup_rev}'."
                )

            if not skip_key_check:
                _check_master_keys_for_manifest(manifest, master_keys)

            with engine.connect() as conn:
                current_rev = _get_current_alembic_revision(conn)
                non_empty = _database_has_existing_data(conn)

            if non_empty:
                if not (clean and confirm_overwrite):
                    details = ", ".join(f"{k}={v}" for k, v in sorted(non_empty.items()))
                    raise BackupArchiveError(
                        f"Target database is not empty ({details}). "
                        "Pass BOTH --clean and --confirm-overwrite to replace existing data."
                    )

            needs_staged_migration = current_rev != backup_rev
            if needs_staged_migration and not auto_migrate:
                raise BackupArchiveError(
                    f"Target database schema revision ({current_rev or 'uninitialized'}) does not match "
                    f"backup schema revision '{backup_rev}'. Pass --auto-migrate to stage-migrate automatically."
                )

            if dry_run:
                return RestoreSummary(
                    dry_run=True,
                    source_schema_revision=backup_rev,
                    target_schema_revision=head_rev if auto_migrate else (current_rev or backup_rev),
                    migrated_to_head=bool(auto_migrate and backup_rev != head_rev),
                    encrypted=unpacked.encrypted,
                    encryption_mode=unpacked.encryption_mode,
                    table_counts=dict(unpacked.table_row_counts),
                    key_versions_present=[int(v) for v in (manifest.get("key_versions_present") or [])],
                    duration_seconds=time.monotonic() - started,
                    post_verify_passed=None,
                )

            # Stage 1: Ensure DB schema is at exact backup_rev before atomic data insert.
            if needs_staged_migration:
                if current_rev is not None:
                    _reset_schema_for_staged_migration(engine)
                run_alembic_upgrade(migrator_database_url, backup_rev)

            # Stage 2: Atomic single-transaction restore of all archive tables + sequence state.
            restored_counts: dict[str, int] = {}
            with engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.audit_prune', 'on', true)"))
                existing = _existing_public_tables(conn)

                # Always clear tables on --clean or fresh staged migration (e.g. default platform_settings row).
                for del_table in CLEAN_DELETE_ORDER:
                    if del_table in existing:
                        conn.execute(text(f'DELETE FROM "{del_table}"'))

                archive_tables = manifest["tables"]
                for table in BACKUP_TABLES:
                    if table not in archive_tables or table not in existing:
                        continue
                    db_cols = _get_table_columns(conn, table)
                    table_file = unpacked.tables_dir / f"{table}.jsonl"
                    restored_counts[table] = _insert_table_rows(conn, table, table_file, db_cols)

                # Restore audit_logs_id_seq continuity.
                if "audit_logs" in existing:
                    seq_name = conn.execute(
                        text("SELECT pg_get_serial_sequence('audit_logs', 'id')")
                    ).scalar_one_or_none()
                    if seq_name:
                        max_id = conn.execute(text("SELECT MAX(id) FROM audit_logs")).scalar_one_or_none()
                        seq_info = (manifest.get("sequences") or {}).get("audit_logs_id_seq") or {}
                        manifest_val = int(seq_info.get("last_value", 0) or 0)
                        if max_id is None and manifest_val <= 0:
                            conn.execute(text(f"SELECT setval('{seq_name}', 1, false)"))
                        else:
                            next_val = max(int(max_id or 0), manifest_val, 1)
                            conn.execute(
                                text(f"SELECT setval('{seq_name}', :val, true)"),
                                {"val": next_val},
                            )

            # Stage 3: If archive was from an older schema revision, migrate forward to head.
            migrated_to_head = False
            final_rev = backup_rev
            if auto_migrate and backup_rev != head_rev:
                run_alembic_upgrade(migrator_database_url, "head")
                migrated_to_head = True
                final_rev = head_rev

            # Stage 4: Record immutable restore audit event.
            write_audit_event(
                engine,
                actor_type="system",
                actor_id="corvus_migrator",
                action="backup_restore",
                resource_type="dr_backup",
                resource_path=archive_path.name,
                status="allow",
                details={
                    "source_schema_revision": backup_rev,
                    "target_schema_revision": final_rev,
                    "migrated_to_head": migrated_to_head,
                    "encrypted": unpacked.encrypted,
                    "encryption_mode": unpacked.encryption_mode or "none",
                    "table_counts": restored_counts,
                },
            )

            post_verify_passed: bool | None = None
            post_verify_report: dict[str, Any] | None = None
            if not skip_post_verify:
                from corvus.maintain.verify import run_dr_check

                report = run_dr_check(
                    migrator_database_url,
                    master_keys=master_keys,
                    active_key_version=active_key_version,
                    app_database_url=app_database_url,
                    verify_decrypt=bool(master_keys) and not skip_key_check,
                )
                post_verify_passed = report.passed
                post_verify_report = report.to_dict()

            return RestoreSummary(
                dry_run=False,
                source_schema_revision=backup_rev,
                target_schema_revision=final_rev,
                migrated_to_head=migrated_to_head,
                encrypted=unpacked.encrypted,
                encryption_mode=unpacked.encryption_mode,
                table_counts=restored_counts,
                key_versions_present=[int(v) for v in (manifest.get("key_versions_present") or [])],
                duration_seconds=time.monotonic() - started,
                post_verify_passed=post_verify_passed,
                post_verify_report=post_verify_report,
            )
    finally:
        engine.dispose()
