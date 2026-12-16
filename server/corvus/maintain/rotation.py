"""Master KEK generation, read-only inventory inspection, and batched corvus_migrator DEK re-wrapping."""
from __future__ import annotations

import base64
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from corvus.audit.logger import write_audit_event
from corvus.config import CorvusConfig
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_migrator_engine
from corvus.maintain.crypto_utils import compute_key_fingerprint


class KekRotationError(ValueError):
    """Raised when KEK generation or DEK re-wrapping fails validation or verification."""


@dataclass(frozen=True)
class GeneratedKek:
    version: int
    key_b64: str
    fingerprint: str
    merged_keys_b64: dict[int, str] | None = None

    def format_output(self, output_format: str = "env") -> str:
        fmt = output_format.strip().lower()
        if fmt == "json":
            data: dict[str, Any] = {
                "version": self.version,
                "key_b64": self.key_b64,
                "fingerprint": self.fingerprint,
            }
            if self.merged_keys_b64 is not None:
                data["active_key_version"] = self.version
                data["master_keys_json"] = {str(v): k for v, k in sorted(self.merged_keys_b64.items())}
            return json.dumps(data, indent=2, sort_keys=True) + "\n"

        keys_map = (
            self.merged_keys_b64
            if self.merged_keys_b64 is not None
            else {self.version: self.key_b64}
        )
        keys_json = json.dumps({str(v): k for v, k in sorted(keys_map.items())}, separators=(",", ":"))

        if fmt == "env":
            lines = [
                f"# Generated Master KEK v{self.version} (fingerprint: {self.fingerprint})",
                f"export CORVUS_MASTER_KEYS_JSON='{keys_json}'",
                f"export CORVUS_ACTIVE_KEY_VERSION='{self.version}'",
            ]
            if self.merged_keys_b64 is None and self.version == 1:
                lines.append(f"export CORVUS_MASTER_KEY='{self.key_b64}'")
            return "\n".join(lines) + "\n"

        if fmt == "k8s-secret":
            return (
                f"# Generated Master KEK v{self.version} (fingerprint: {self.fingerprint})\n"
                "apiVersion: v1\n"
                "kind: Secret\n"
                "metadata:\n"
                "  name: corvus-app-secrets\n"
                "  namespace: corvus\n"
                "type: Opaque\n"
                "stringData:\n"
                f"  CORVUS_MASTER_KEYS_JSON: '{keys_json}'\n"
                f"  CORVUS_ACTIVE_KEY_VERSION: \"{self.version}\"\n"
            )

        raise KekRotationError(f"Unsupported output format: {output_format}")


@dataclass(frozen=True)
class KekVersionEntry:
    key_version: int
    version_count: int
    is_active: bool
    is_loaded: bool
    status: str  # "active" | "pending" | "retirable" | "missing"
    fingerprint: str | None
    share_percent: float
    oldest_created_at: datetime | None = None
    newest_created_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_version": self.key_version,
            "version_count": self.version_count,
            "is_active": self.is_active,
            "is_loaded": self.is_loaded,
            "status": self.status,
            "fingerprint": self.fingerprint,
            "share_percent": round(self.share_percent, 1),
            "oldest_created_at": self.oldest_created_at.isoformat() if self.oldest_created_at else None,
            "newest_created_at": self.newest_created_at.isoformat() if self.newest_created_at else None,
        }


@dataclass(frozen=True)
class KekInventory:
    active_key_version: int | None
    loaded_key_versions: list[int]
    db_key_versions: list[int]
    missing_db_key_versions: list[int]
    retirable_key_versions: list[int]
    total_versions: int
    versions_needing_rewrap: int
    schema_revision: str
    suggested_next_version: int
    next_recommended_action: str
    entries: list[KekVersionEntry] = field(default_factory=list)

    @property
    def is_healthy(self) -> bool:
        return len(self.missing_db_key_versions) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.is_healthy,
            "active_key_version": self.active_key_version,
            "loaded_key_versions": self.loaded_key_versions,
            "db_key_versions": self.db_key_versions,
            "missing_db_key_versions": self.missing_db_key_versions,
            "retirable_key_versions": self.retirable_key_versions,
            "total_versions": self.total_versions,
            "versions_needing_rewrap": self.versions_needing_rewrap,
            "schema_revision": self.schema_revision,
            "suggested_next_version": self.suggested_next_version,
            "next_recommended_action": self.next_recommended_action,
            "entries": [e.to_dict() for e in self.entries],
        }


@dataclass(frozen=True)
class KekRotationResult:
    dry_run: bool
    target_key_version: int
    target_key_fingerprint: str
    source_key_versions: list[int]
    rotated_count: int
    remaining_count: int
    batches_executed: int
    verified_decrypt_count: int
    duration_seconds: float
    retirable_key_versions: list[int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "target_key_version": self.target_key_version,
            "target_key_fingerprint": self.target_key_fingerprint,
            "source_key_versions": self.source_key_versions,
            "rotated_count": self.rotated_count,
            "remaining_count": self.remaining_count,
            "batches_executed": self.batches_executed,
            "verified_decrypt_count": self.verified_decrypt_count,
            "duration_seconds": round(self.duration_seconds, 3),
            "retirable_key_versions": self.retirable_key_versions,
        }


def generate_master_kek(
    *,
    existing_keys: dict[int, bytes] | None = None,
    version: int | None = None,
) -> GeneratedKek:
    """Generate a cryptographically random 256-bit Master KEK and optional merged key map."""
    raw = os.urandom(32)
    b64 = base64.b64encode(raw).decode("ascii")
    fp = compute_key_fingerprint(raw)

    if existing_keys:
        target_ver = version if version is not None else (max(existing_keys) + 1)
        if target_ver < 1:
            raise KekRotationError("KEK version must be >= 1")
        if target_ver in existing_keys:
            raise KekRotationError(
                f"KEK version v{target_ver} already exists in configured keys {sorted(existing_keys.keys())}; "
                "pick a higher version number."
            )
        merged = {ver: base64.b64encode(k).decode("ascii") for ver, k in sorted(existing_keys.items())}
        merged[target_ver] = b64
        return GeneratedKek(version=target_ver, key_b64=b64, fingerprint=fp, merged_keys_b64=merged)

    target_ver = version if version is not None else 1
    if target_ver < 1:
        raise KekRotationError("KEK version must be >= 1")
    return GeneratedKek(version=target_ver, key_b64=b64, fingerprint=fp, merged_keys_b64=None)


def _assemble_kek_inventory(
    *,
    master_keys: dict[int, bytes] | None,
    active_key_version: int | None,
    dist_rows: list[dict[str, Any]],
    total_versions: int,
    versions_needing_rewrap: int,
    schema_revision: str,
) -> KekInventory:
    loaded_map = master_keys or {}
    loaded_versions = sorted(loaded_map.keys())
    db_map: dict[int, dict[str, Any]] = {int(r["key_version"]): r for r in dist_rows}
    db_versions = sorted(db_map.keys())
    all_versions = sorted(set(loaded_versions) | set(db_versions))

    missing_versions = [v for v in db_versions if v not in loaded_map]
    retirable_versions = [
        v for v in loaded_versions if v != active_key_version and int(db_map.get(v, {}).get("version_count", 0)) == 0
    ]

    entries: list[KekVersionEntry] = []
    for ver in all_versions:
        is_loaded = ver in loaded_map
        is_active = active_key_version is not None and ver == active_key_version and is_loaded
        row = db_map.get(ver)
        count = int(row["version_count"]) if row else 0
        share = (count / total_versions * 100.0) if total_versions > 0 else 0.0
        fp = compute_key_fingerprint(loaded_map[ver]) if is_loaded else None
        if not is_loaded:
            status = "missing"
        elif is_active:
            status = "active"
        elif count > 0:
            status = "pending"
        else:
            status = "retirable"
        entries.append(
            KekVersionEntry(
                key_version=ver,
                version_count=count,
                is_active=is_active,
                is_loaded=is_loaded,
                status=status,
                fingerprint=fp,
                share_percent=share,
                oldest_created_at=row["oldest_created_at"] if row else None,
                newest_created_at=row["newest_created_at"] if row else None,
            )
        )

    next_ver = (max(all_versions) + 1) if all_versions else 1

    if missing_versions:
        action = (
            f"URGENT: Restore missing Master KEK version(s) {missing_versions} into CORVUS_MASTER_KEYS_JSON "
            "before attempting reads or rotation."
        )
    elif versions_needing_rewrap > 0 and active_key_version is not None:
        action = (
            f"Confirm all runtime pods have rolled with kek-v{active_key_version}, then run: "
            "corvus-maintain rotate-keys"
        )
    elif retirable_versions:
        ret_str = ", ".join(f"kek-v{v}" for v in retirable_versions)
        action = (
            f"All versions synced to kek-v{active_key_version}. Update offline DR escrow "
            f"(corvus-maintain export-recovery-kit), then safely remove {ret_str} from runtime CORVUS_MASTER_KEYS_JSON "
            "(keep retired keys in offline escrow until old backups expire)."
        )
    elif active_key_version is None:
        action = "No Master KEKs configured in this environment (0 secret versions stored)."
    else:
        action = f"All secret versions are synced to active kek-v{active_key_version}."

    return KekInventory(
        active_key_version=active_key_version,
        loaded_key_versions=loaded_versions,
        db_key_versions=db_versions,
        missing_db_key_versions=missing_versions,
        retirable_key_versions=retirable_versions,
        total_versions=total_versions,
        versions_needing_rewrap=versions_needing_rewrap,
        schema_revision=schema_revision,
        suggested_next_version=next_ver,
        next_recommended_action=action,
        entries=entries,
    )


def get_kek_inventory_rls(session: Session, cfg: CorvusConfig) -> KekInventory:
    """Read-only per-KEK inventory for Settings -> Platform & security under corvus_app RLS."""
    stats_row = session.execute(
        text(
            """
            SELECT total_versions, versions_needing_rewrap, key_versions, schema_revision
            FROM app.get_platform_encryption_stats(:active_ver)
            """
        ),
        {"active_ver": cfg.active_key_version},
    ).mappings().first()

    dist_rows = [
        dict(r)
        for r in session.execute(
            text(
                """
                SELECT key_version, version_count, oldest_created_at, newest_created_at
                FROM app.get_kek_version_distribution()
                """
            )
        ).mappings().all()
    ]

    total = int(stats_row["total_versions"]) if stats_row else 0
    pending = int(stats_row["versions_needing_rewrap"]) if stats_row else 0
    schema_rev = str(stats_row["schema_revision"]) if stats_row else "unknown"

    return _assemble_kek_inventory(
        master_keys=cfg.master_keys,
        active_key_version=cfg.active_key_version,
        dist_rows=dist_rows,
        total_versions=total,
        versions_needing_rewrap=pending,
        schema_revision=schema_rev,
    )


def get_kek_inventory_migrator(
    migrator_database_url: str,
    master_keys: dict[int, bytes] | None,
    active_key_version: int | None,
) -> KekInventory:
    """Inspect live KEK distribution directly under corvus_migrator for corvus-maintain kek-status."""
    engine = create_migrator_engine(migrator_database_url)
    try:
        with engine.connect() as conn:
            dist_rows = [
                dict(r)
                for r in conn.execute(
                    text(
                        """
                        SELECT
                            key_version::INT AS key_version,
                            COUNT(*)::BIGINT AS version_count,
                            MIN(created_at) AS oldest_created_at,
                            MAX(created_at) AS newest_created_at
                        FROM secret_versions
                        GROUP BY key_version
                        ORDER BY key_version ASC
                        """
                    )
                ).mappings().all()
            ]
            schema_rev = str(
                conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar_one_or_none() or "unknown"
            )
    finally:
        engine.dispose()

    total = sum(int(r["version_count"]) for r in dist_rows)
    if active_key_version is not None:
        pending = sum(int(r["version_count"]) for r in dist_rows if int(r["key_version"]) != active_key_version)
    else:
        pending = total

    return _assemble_kek_inventory(
        master_keys=master_keys,
        active_key_version=active_key_version,
        dist_rows=dist_rows,
        total_versions=total,
        versions_needing_rewrap=pending,
        schema_revision=schema_rev,
    )


def rotate_master_keys(
    migrator_database_url: str,
    master_keys: dict[int, bytes],
    active_key_version: int,
    *,
    batch_size: int = 500,
    dry_run: bool = False,
    verify_decrypt: bool = True,
) -> KekRotationResult:
    """Re-wrap SecretVersion DEKs to active_key_version in idempotent batched corvus_migrator transactions."""
    if not master_keys:
        raise KekRotationError("No Master KEKs configured. Set CORVUS_MASTER_KEYS_JSON and CORVUS_ACTIVE_KEY_VERSION.")
    if active_key_version not in master_keys:
        raise KekRotationError(f"Active key version v{active_key_version} is not present in configured Master KEKs.")
    if batch_size < 1:
        raise KekRotationError("--batch-size must be >= 1")

    started = time.monotonic()
    crypto = EnvelopeCrypto(master_keys, active_key_version)
    target_fp = compute_key_fingerprint(master_keys[active_key_version])
    engine = create_migrator_engine(migrator_database_url)

    try:
        with engine.connect() as conn:
            pending_rows = conn.execute(
                text(
                    """
                    SELECT key_version::INT AS key_version, COUNT(*)::BIGINT AS cnt
                    FROM secret_versions
                    WHERE key_version <> :active
                    GROUP BY key_version
                    ORDER BY key_version ASC
                    """
                ),
                {"active": active_key_version},
            ).mappings().all()

        source_versions = [int(r["key_version"]) for r in pending_rows]
        pending_total = sum(int(r["cnt"]) for r in pending_rows)
        missing = [v for v in source_versions if v not in master_keys]
        if missing:
            raise KekRotationError(
                f"Cannot rotate keys: stored secret_versions require Master KEK version(s) {missing}, "
                f"which are not loaded (loaded: {sorted(master_keys.keys())})."
            )

        if dry_run or pending_total == 0:
            inv = get_kek_inventory_migrator(migrator_database_url, master_keys, active_key_version)
            return KekRotationResult(
                dry_run=dry_run,
                target_key_version=active_key_version,
                target_key_fingerprint=target_fp,
                source_key_versions=source_versions,
                rotated_count=pending_total if dry_run else 0,
                remaining_count=pending_total if dry_run else 0,
                batches_executed=0,
                verified_decrypt_count=0,
                duration_seconds=time.monotonic() - started,
                retirable_key_versions=inv.retirable_key_versions,
            )

        rotated_total = 0
        batches_executed = 0
        rotated_ids: list[str] = []

        while True:
            with engine.begin() as conn:
                rows = conn.execute(
                    text(
                        """
                        SELECT id, node_id, wrapped_dek, key_version
                        FROM secret_versions
                        WHERE key_version <> :active
                        ORDER BY id ASC
                        LIMIT :lim
                        FOR UPDATE SKIP LOCKED
                        """
                    ),
                    {"active": active_key_version, "lim": batch_size},
                ).mappings().all()

                if not rows:
                    break

                conn.execute(text("SELECT set_config('app.kek_rewrap', 'on', true)"))
                try:
                    for row in rows:
                        row_id = str(row["id"])
                        node_id = uuid.UUID(str(row["node_id"]))
                        old_ver = int(row["key_version"])
                        new_wrapped, new_ver = crypto.rewrap_dek(
                            bytes(row["wrapped_dek"]),
                            old_ver,
                            node_id=node_id,
                        )
                        updated = conn.execute(
                            text(
                                """
                                UPDATE secret_versions
                                SET wrapped_dek = :wrapped_dek, key_version = :key_version
                                WHERE id = CAST(:id AS uuid) AND key_version = :old_ver
                                """
                            ),
                            {
                                "wrapped_dek": new_wrapped,
                                "key_version": new_ver,
                                "id": row_id,
                                "old_ver": old_ver,
                            },
                        ).rowcount
                        if updated == 1:
                            rotated_total += 1
                            rotated_ids.append(row_id)
                finally:
                    conn.execute(text("SELECT set_config('app.kek_rewrap', 'off', true)"))

                batches_executed += 1

        verified_count = 0
        if verify_decrypt and rotated_ids:
            with engine.connect() as conn:
                verify_rows = conn.execute(
                    text(
                        """
                        SELECT sv.id, sv.node_id, s.secret_type_id, sv.version,
                               sv.encrypted_payload, sv.wrapped_dek, sv.key_version
                        FROM secret_versions sv
                        JOIN secrets s ON s.node_id = sv.node_id
                        WHERE sv.key_version = :active
                        """
                    ),
                    {"active": active_key_version},
                ).mappings().all()

            for vr in verify_rows:
                try:
                    crypto.decrypt_secret(
                        bytes(vr["encrypted_payload"]),
                        bytes(vr["wrapped_dek"]),
                        int(vr["key_version"]),
                        node_id=uuid.UUID(str(vr["node_id"])),
                        secret_type_id=uuid.UUID(str(vr["secret_type_id"])),
                        version=int(vr["version"]),
                    )
                    verified_count += 1
                except Exception as exc:
                    raise KekRotationError(
                        f"Post-rotation decrypt verification failed for node={vr['node_id']} v{vr['version']}: {exc}"
                    ) from exc

        with engine.connect() as conn:
            remaining = int(
                conn.execute(
                    text("SELECT COUNT(*) FROM secret_versions WHERE key_version <> :active"),
                    {"active": active_key_version},
                ).scalar_one()
                or 0
            )

        inv_after = get_kek_inventory_migrator(migrator_database_url, master_keys, active_key_version)
        duration = time.monotonic() - started

        write_audit_event(
            engine,
            actor_type="system",
            actor_id="corvus_migrator",
            action="rotate_keys",
            resource_type="encryption_keys",
            resource_path=f"kek-v{active_key_version}",
            status="allow",
            details={
                "rotated_count": rotated_total,
                "remaining_count": remaining,
                "batches_executed": batches_executed,
                "source_key_versions": source_versions,
                "target_key_version": active_key_version,
                "target_key_fingerprint": target_fp,
                "verified_decrypt_count": verified_count,
            },
        )

        return KekRotationResult(
            dry_run=False,
            target_key_version=active_key_version,
            target_key_fingerprint=target_fp,
            source_key_versions=source_versions,
            rotated_count=rotated_total,
            remaining_count=remaining,
            batches_executed=batches_executed,
            verified_decrypt_count=verified_count,
            duration_seconds=duration,
            retirable_key_versions=inv_after.retirable_key_versions,
        )
    finally:
        engine.dispose()
