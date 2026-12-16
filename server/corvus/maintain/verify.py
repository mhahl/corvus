"""Offline backup archive verification and live PostgreSQL 16 + RLS + KEK DR readiness checks."""
from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import text

from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_app_engine, create_migrator_engine
from corvus.maintain.archive import (
    ALL_RLS_TABLES,
    BackupArchiveError,
    get_alembic_head_revision,
    open_and_verify_archive_bundle,
)
from corvus.maintain.crypto_utils import compute_key_fingerprint

REQUIRED_TRIGGERS: tuple[tuple[str, str], ...] = (
    ("secret_versions", "trg_secret_versions_immutable"),
    ("audit_logs", "trg_audit_logs_protect"),
    ("role_bindings", "trg_role_bindings_sync_ltree"),
    ("nodes", "trg_nodes_sync_descendants"),
)


@dataclass
class CheckItem:
    name: str
    status: str  # "pass" | "warn" | "fail"
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class BackupVerifyReport:
    passed: bool
    archive_path: str
    encrypted: bool
    encryption_mode: str | None
    schema_revision: str
    created_at: str
    table_counts: dict[str, int]
    key_versions_present: list[int]
    versions_total: int
    versions_verified: int
    checks: list[CheckItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "archive_path": self.archive_path,
            "encrypted": self.encrypted,
            "encryption_mode": self.encryption_mode,
            "schema_revision": self.schema_revision,
            "created_at": self.created_at,
            "table_counts": self.table_counts,
            "key_versions_present": self.key_versions_present,
            "versions_total": self.versions_total,
            "versions_verified": self.versions_verified,
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass
class DRCheckReport:
    passed: bool
    checked_at: str
    versions_total: int
    versions_verified: int
    checks: list[CheckItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "checked_at": self.checked_at,
            "versions_total": self.versions_total,
            "versions_verified": self.versions_verified,
            "fail_count": sum(1 for c in self.checks if c.status == "fail"),
            "warn_count": sum(1 for c in self.checks if c.status == "warn"),
            "pass_count": sum(1 for c in self.checks if c.status == "pass"),
            "checks": [c.to_dict() for c in self.checks],
        }


def _decode_b64_field(value: Any) -> bytes:
    if isinstance(value, dict) and "__b64__" in value:
        return base64.b64decode(value["__b64__"])
    raise ValueError("Expected base64-encoded binary field")


def verify_backup_archive(
    archive_path: Path,
    *,
    passphrase: str | None = None,
    private_key: str | None = None,
    master_keys: dict[int, bytes] | None = None,
    active_key_version: int | None = None,
    verify_decrypt: bool = True,
) -> BackupVerifyReport:
    """Verify backup integrity (decryption, SHA-256, row counts) and optionally AES-256-GCM decryptability."""
    checks: list[CheckItem] = []

    try:
        with open_and_verify_archive_bundle(
            archive_path,
            passphrase=passphrase,
            private_key=private_key,
        ) as unpacked:
            manifest = unpacked.manifest
            checks.append(
                CheckItem(
                    name="archive_integrity",
                    status="pass",
                    message=(
                        f"Verified {len(unpacked.table_row_counts)} table(s) "
                        f"({sum(unpacked.table_row_counts.values())} total rows); all SHA-256 digests match."
                    ),
                    details={"encrypted": unpacked.encrypted, "encryption_mode": unpacked.encryption_mode or "none"},
                )
            )

            key_versions_present = [int(v) for v in (manifest.get("key_versions_present") or [])]
            manifest_fps = manifest.get("key_fingerprints") or {}
            versions_total = int(unpacked.table_row_counts.get("secret_versions", 0))
            versions_verified = 0

            if verify_decrypt:
                if versions_total == 0:
                    checks.append(
                        CheckItem(
                            name="secret_decryptability",
                            status="pass",
                            message="Archive contains 0 secret versions (nothing to decrypt).",
                        )
                    )
                elif not master_keys:
                    checks.append(
                        CheckItem(
                            name="secret_decryptability",
                            status="fail",
                            message=(
                                f"Archive contains {versions_total} secret version(s) using KEK(s) {key_versions_present}, "
                                "but no Master KEKs were provided (pass --no-verify-decrypt for offline storage-only checks)."
                            ),
                        )
                    )
                else:
                    missing_keks = [v for v in key_versions_present if v not in master_keys]
                    fp_mismatches: list[str] = []
                    for v in key_versions_present:
                        if v in master_keys and str(v) in manifest_fps:
                            actual_fp = compute_key_fingerprint(master_keys[v])
                            if actual_fp != manifest_fps[str(v)]:
                                fp_mismatches.append(f"v{v}: expected {manifest_fps[str(v)]}, got {actual_fp}")

                    if missing_keks:
                        checks.append(
                            CheckItem(
                                name="kek_coverage",
                                status="fail",
                                message=f"Missing required Master KEK version(s): {missing_keks}",
                            )
                        )
                    elif fp_mismatches:
                        checks.append(
                            CheckItem(
                                name="kek_coverage",
                                status="fail",
                                message=f"Master KEK fingerprint mismatch: {'; '.join(fp_mismatches)}",
                            )
                        )
                    else:
                        checks.append(
                            CheckItem(
                                name="kek_coverage",
                                status="pass",
                                message=f"All required KEK version(s) {key_versions_present} are loaded and verified.",
                            )
                        )
                        eff_active = active_key_version if active_key_version in master_keys else max(master_keys)
                        crypto = EnvelopeCrypto(master_keys, eff_active)

                        # Build node_id -> secret_type_id map from secrets.jsonl
                        secret_type_map: dict[str, uuid.UUID] = {}
                        secrets_file = unpacked.tables_dir / "secrets.jsonl"
                        if secrets_file.is_file():
                            with secrets_file.open("r", encoding="utf-8") as fh:
                                for line in fh:
                                    if not line.strip():
                                        continue
                                    row = json.loads(line)
                                    secret_type_map[str(row["node_id"])] = uuid.UUID(str(row["secret_type_id"]))

                        decrypt_failures: list[str] = []
                        sv_file = unpacked.tables_dir / "secret_versions.jsonl"
                        with sv_file.open("r", encoding="utf-8") as fh:
                            for line in fh:
                                if not line.strip():
                                    continue
                                row = json.loads(line)
                                node_id_str = str(row["node_id"])
                                st_id = secret_type_map.get(node_id_str)
                                if st_id is None:
                                    decrypt_failures.append(f"node={node_id_str} v{row['version']}: missing parent secret row")
                                    continue
                                try:
                                    crypto.decrypt_secret(
                                        _decode_b64_field(row["encrypted_payload"]),
                                        _decode_b64_field(row["wrapped_dek"]),
                                        int(row["key_version"]),
                                        node_id=uuid.UUID(node_id_str),
                                        secret_type_id=st_id,
                                        version=int(row["version"]),
                                    )
                                    versions_verified += 1
                                except Exception as exc:
                                    decrypt_failures.append(
                                        f"node={node_id_str} v{row['version']} (k{row['key_version']}): {type(exc).__name__}"
                                    )

                        if decrypt_failures:
                            checks.append(
                                CheckItem(
                                    name="secret_decryptability",
                                    status="fail",
                                    message=(
                                        f"Failed to decrypt {len(decrypt_failures)} of {versions_total} secret version(s)."
                                    ),
                                    details={"sample_failures": decrypt_failures[:10]},
                                )
                            )
                        else:
                            checks.append(
                                CheckItem(
                                    name="secret_decryptability",
                                    status="pass",
                                    message=(
                                        f"Successfully verified AES-256-GCM decryptability of all "
                                        f"{versions_verified} secret version(s)."
                                    ),
                                )
                            )
            else:
                checks.append(
                    CheckItem(
                        name="secret_decryptability",
                        status="warn",
                        message="Skipped cryptographic decryptability verification (--no-verify-decrypt).",
                    )
                )

            passed = all(c.status != "fail" for c in checks)
            return BackupVerifyReport(
                passed=passed,
                archive_path=str(archive_path),
                encrypted=unpacked.encrypted,
                encryption_mode=unpacked.encryption_mode,
                schema_revision=str(manifest.get("schema_revision") or ""),
                created_at=str(manifest.get("created_at") or ""),
                table_counts=dict(unpacked.table_row_counts),
                key_versions_present=key_versions_present,
                versions_total=versions_total,
                versions_verified=versions_verified,
                checks=checks,
            )
    except BackupArchiveError as exc:
        checks.append(CheckItem(name="archive_integrity", status="fail", message=str(exc)))
        return BackupVerifyReport(
            passed=False,
            archive_path=str(archive_path),
            encrypted=False,
            encryption_mode=None,
            schema_revision="",
            created_at="",
            table_counts={},
            key_versions_present=[],
            versions_total=0,
            versions_verified=0,
            checks=checks,
        )


def run_dr_check(
    migrator_database_url: str,
    *,
    master_keys: dict[int, bytes] | None = None,
    active_key_version: int | None = None,
    app_database_url: str | None = None,
    verify_decrypt: bool = True,
    sample_limit: int = 0,
) -> DRCheckReport:
    """Run full live DR readiness & post-restore verification against PostgreSQL 16."""
    checked_at = datetime.now(timezone.utc).isoformat()
    checks: list[CheckItem] = []
    versions_total = 0
    versions_verified = 0

    engine = create_migrator_engine(migrator_database_url)
    try:
        with engine.connect() as conn:
            # 1. PostgreSQL version, extensions, and app schema
            pg_ver_num = int(conn.execute(text("SHOW server_version_num")).scalar_one())
            pg_ver_str = str(conn.execute(text("SHOW server_version")).scalar_one())
            exts = set(
                conn.execute(text("SELECT extname FROM pg_extension WHERE extname IN ('ltree', 'pgcrypto')")).scalars().all()
            )
            has_app_schema = bool(
                conn.execute(
                    text("SELECT 1 FROM information_schema.schemata WHERE schema_name = 'app'")
                ).scalar_one_or_none()
            )
            missing_exts = sorted({"ltree", "pgcrypto"} - exts)
            if pg_ver_num < 160000 or missing_exts or not has_app_schema:
                checks.append(
                    CheckItem(
                        name="postgres_prerequisites",
                        status="fail",
                        message=(
                            f"PostgreSQL prerequisites failed (version={pg_ver_str}, "
                            f"missing_extensions={missing_exts}, app_schema={has_app_schema})."
                        ),
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="postgres_prerequisites",
                        status="pass",
                        message=f"PostgreSQL {pg_ver_str} with ltree, pgcrypto, and app schema verified.",
                    )
                )

            # 2. Schema revision == Alembic head
            head_rev = get_alembic_head_revision()
            current_rev = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar_one_or_none()
            if current_rev != head_rev:
                checks.append(
                    CheckItem(
                        name="schema_revision",
                        status="fail",
                        message=f"Schema revision mismatch: database is '{current_rev}', expected head '{head_rev}'.",
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="schema_revision",
                        status="pass",
                        message=f"Database schema is at Alembic head ({head_rev}).",
                    )
                )

            # 3. Dual role security attributes & token_hash column privilege isolation
            roles_rows = conn.execute(
                text(
                    """
                    SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls
                    FROM pg_roles
                    WHERE rolname IN ('corvus_app', 'corvus_migrator')
                    """
                )
            ).mappings().all()
            roles_map = {str(r["rolname"]): dict(r) for r in roles_rows}
            role_issues: list[str] = []
            app_role = roles_map.get("corvus_app")
            mig_role = roles_map.get("corvus_migrator")
            if not app_role:
                role_issues.append("corvus_app role missing")
            else:
                if app_role["rolsuper"]:
                    role_issues.append("corvus_app MUST NOT be SUPERUSER")
                if app_role["rolbypassrls"]:
                    role_issues.append("corvus_app MUST have NOBYPASSRLS")
                if app_role["rolcreatedb"] or app_role["rolcreaterole"]:
                    role_issues.append("corvus_app MUST have NOCREATEDB NOCREATEROLE")
                for tbl in ("machine_accounts", "personal_access_tokens"):
                    can_select_hash = bool(
                        conn.execute(
                            text("SELECT has_column_privilege('corvus_app', :tbl, 'token_hash', 'SELECT')"),
                            {"tbl": tbl},
                        ).scalar_one()
                    )
                    if can_select_hash:
                        role_issues.append(f"corvus_app must NOT have SELECT on {tbl}.token_hash")
            if not mig_role:
                role_issues.append("corvus_migrator role missing")
            elif not mig_role["rolbypassrls"]:
                role_issues.append("corvus_migrator must have BYPASSRLS")

            if role_issues:
                checks.append(
                    CheckItem(
                        name="database_roles",
                        status="fail",
                        message="; ".join(role_issues),
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="database_roles",
                        status="pass",
                        message=(
                            "Dual roles verified (corvus_app is least-privilege NOBYPASSRLS "
                            "with token_hash hidden; corvus_migrator has BYPASSRLS)."
                        ),
                    )
                )

            # 4. FORCE ROW LEVEL SECURITY on all 14 tables & triggers enabled
            rls_rows = conn.execute(
                text(
                    """
                    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relkind = 'r'
                    """
                )
            ).mappings().all()
            rls_map = {str(r["relname"]): (bool(r["relrowsecurity"]), bool(r["relforcerowsecurity"])) for r in rls_rows}
            rls_failures: list[str] = []
            for tbl in ALL_RLS_TABLES:
                state = rls_map.get(tbl)
                if state is None:
                    rls_failures.append(f"{tbl}: table missing")
                elif state != (True, True):
                    rls_failures.append(f"{tbl}: rls={state[0]}, force_rls={state[1]}")

            trig_rows = conn.execute(
                text(
                    """
                    SELECT c.relname, t.tgname, t.tgenabled
                    FROM pg_trigger t
                    JOIN pg_class c ON c.oid = t.tgrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND NOT t.tgisinternal
                    """
                )
            ).mappings().all()
            trig_map = {(str(r["relname"]), str(r["tgname"])): str(r["tgenabled"]) for r in trig_rows}
            for tbl, tname in REQUIRED_TRIGGERS:
                tstate = trig_map.get((tbl, tname))
                if tstate != "O":
                    rls_failures.append(f"trigger {tbl}.{tname} not enabled (state={tstate})")

            if rls_failures:
                checks.append(
                    CheckItem(
                        name="rls_and_triggers",
                        status="fail",
                        message=f"RLS/trigger violations: {'; '.join(rls_failures)}",
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="rls_and_triggers",
                        status="pass",
                        message=(
                            f"FORCE ROW LEVEL SECURITY enabled on all {len(ALL_RLS_TABLES)} tables "
                            f"and all {len(REQUIRED_TRIGGERS)} protection triggers active."
                        ),
                    )
                )

            # 5. Referential ltree & audit sequence integrity
            integrity_issues: list[str] = []
            mismatched_bindings = int(
                conn.execute(
                    text(
                        """
                        SELECT COUNT(*)
                        FROM role_bindings rb
                        JOIN nodes n ON n.id = rb.scope_node_id
                        WHERE rb.scope_ltree IS DISTINCT FROM n.ancestor_ltree
                        """
                    )
                ).scalar_one()
                or 0
            )
            if mismatched_bindings > 0:
                integrity_issues.append(f"{mismatched_bindings} role_binding(s) have stale scope_ltree")

            seq_name = conn.execute(text("SELECT pg_get_serial_sequence('audit_logs', 'id')")).scalar_one_or_none()
            if seq_name:
                max_audit_id = int(conn.execute(text("SELECT COALESCE(MAX(id), 0) FROM audit_logs")).scalar_one() or 0)
                seq_row = conn.execute(text(f"SELECT last_value, is_called FROM {seq_name}")).mappings().one()
                effective_seq = int(seq_row["last_value"]) if seq_row["is_called"] else 0
                if max_audit_id > effective_seq:
                    integrity_issues.append(
                        f"audit_logs_id_seq ({effective_seq}) is behind MAX(audit_logs.id) ({max_audit_id})"
                    )

            if integrity_issues:
                checks.append(
                    CheckItem(
                        name="data_integrity",
                        status="fail",
                        message="; ".join(integrity_issues),
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="data_integrity",
                        status="pass",
                        message="ltree binding scopes and audit_logs sequence continuity verified.",
                    )
                )

            # 6. Admin access continuity check
            admin_bindings = conn.execute(
                text(
                    """
                    SELECT rb.name, jsonb_array_length(rb.subjects) AS subj_count
                    FROM role_bindings rb
                    JOIN roles r ON r.id = rb.role_id
                    WHERE r.name = 'cluster-admin' AND rb.scope_node_id IS NULL
                    """
                )
            ).mappings().all()
            total_admin_subjects = sum(int(r["subj_count"] or 0) for r in admin_bindings)
            if total_admin_subjects == 0:
                checks.append(
                    CheckItem(
                        name="admin_continuity",
                        status="warn",
                        message=(
                            "No subjects are currently bound to cluster-admin ClusterRoleBinding "
                            "(risk of post-DR lockout; run seed with CORVUS_BOOTSTRAP_ADMIN_GROUP/USER)."
                        ),
                    )
                )
            else:
                checks.append(
                    CheckItem(
                        name="admin_continuity",
                        status="pass",
                        message=(
                            f"Verified {total_admin_subjects} cluster-admin subject binding(s) "
                            f"across {len(admin_bindings)} ClusterRoleBinding(s)."
                        ),
                    )
                )

            # 7. Master KEK coverage & cryptographic decryptability
            versions_total = int(conn.execute(text("SELECT COUNT(*) FROM secret_versions")).scalar_one() or 0)
            db_key_versions = [
                int(v)
                for v in conn.execute(
                    text("SELECT DISTINCT key_version FROM secret_versions ORDER BY key_version ASC")
                ).scalars().all()
            ]
            if not verify_decrypt:
                checks.append(
                    CheckItem(
                        name="secret_decryptability",
                        status="warn",
                        message=(
                            f"Skipped cryptographic decryptability check (--skip-decrypt); "
                            f"{versions_total} version(s) in DB using KEK(s) {db_key_versions}."
                        ),
                    )
                )
            elif versions_total == 0:
                checks.append(
                    CheckItem(
                        name="secret_decryptability",
                        status="pass",
                        message="Database contains 0 secret versions (nothing to decrypt).",
                    )
                )
            elif not master_keys:
                checks.append(
                    CheckItem(
                        name="secret_decryptability",
                        status="fail",
                        message=(
                            f"Database contains {versions_total} secret version(s) using KEK(s) {db_key_versions}, "
                            "but no Master KEKs are configured."
                        ),
                    )
                )
            else:
                missing_keks = [v for v in db_key_versions if v not in master_keys]
                if missing_keks:
                    checks.append(
                        CheckItem(
                            name="secret_decryptability",
                            status="fail",
                            message=(
                                f"Missing Master KEK version(s) {missing_keks} required to decrypt stored secrets "
                                f"(loaded: {sorted(master_keys.keys())})."
                            ),
                        )
                    )
                else:
                    eff_active = active_key_version if active_key_version in master_keys else max(master_keys)
                    crypto = EnvelopeCrypto(master_keys, eff_active)
                    limit_sql = f" LIMIT {int(sample_limit)}" if sample_limit > 0 else ""
                    rows = conn.execute(
                        text(
                            f"""
                            SELECT sv.node_id, s.secret_type_id, sv.version,
                                   sv.encrypted_payload, sv.wrapped_dek, sv.key_version
                            FROM secret_versions sv
                            JOIN secrets s ON s.node_id = sv.node_id
                            ORDER BY sv.created_at DESC, sv.id ASC
                            {limit_sql}
                            """
                        )
                    ).mappings().all()

                    failures: list[str] = []
                    for r in rows:
                        try:
                            crypto.decrypt_secret(
                                bytes(r["encrypted_payload"]),
                                bytes(r["wrapped_dek"]),
                                int(r["key_version"]),
                                node_id=uuid.UUID(str(r["node_id"])),
                                secret_type_id=uuid.UUID(str(r["secret_type_id"])),
                                version=int(r["version"]),
                            )
                            versions_verified += 1
                        except Exception as exc:
                            failures.append(f"node={r['node_id']} v{r['version']}: {type(exc).__name__}")

                    if failures:
                        checks.append(
                            CheckItem(
                                name="secret_decryptability",
                                status="fail",
                                message=f"Failed to decrypt {len(failures)} of {len(rows)} tested secret version(s).",
                                details={"sample_failures": failures[:10]},
                            )
                        )
                    else:
                        needing_rewrap = int(
                            conn.execute(
                                text("SELECT COUNT(*) FROM secret_versions WHERE key_version != :active"),
                                {"active": eff_active},
                            ).scalar_one()
                            or 0
                        )
                        status = "warn" if needing_rewrap > 0 else "pass"
                        msg = (
                            f"Verified AES-256-GCM decryptability of {versions_verified}/{versions_total} secret version(s) "
                            f"across KEK(s) {db_key_versions}."
                        )
                        if needing_rewrap > 0:
                            msg += f" Note: {needing_rewrap} version(s) are not yet re-wrapped to active KEK v{eff_active}."
                        checks.append(
                            CheckItem(
                                name="secret_decryptability",
                                status=status,
                                message=msg,
                                details={
                                    "active_key_version": eff_active,
                                    "db_key_versions": db_key_versions,
                                    "versions_needing_rewrap": needing_rewrap,
                                    "key_fingerprints": {
                                        str(v): compute_key_fingerprint(k) for v, k in sorted(master_keys.items())
                                    },
                                },
                            )
                        )

        # 8. Optional live corvus_app connectivity probe
        if app_database_url:
            app_engine = create_app_engine(app_database_url)
            try:
                with app_engine.connect() as aconn:
                    current_user = str(aconn.execute(text("SELECT current_user")).scalar_one())
                checks.append(
                    CheckItem(
                        name="runtime_app_connectivity",
                        status="pass",
                        message=f"Runtime database connection succeeded as role '{current_user}'.",
                    )
                )
            except Exception as exc:
                checks.append(
                    CheckItem(
                        name="runtime_app_connectivity",
                        status="fail",
                        message=f"Runtime CORVUS_DATABASE_URL connection failed: {exc}",
                    )
                )
            finally:
                app_engine.dispose()

    except Exception as exc:
        checks.append(CheckItem(name="database_connectivity", status="fail", message=f"Database check failed: {exc}"))
    finally:
        engine.dispose()

    passed = all(c.status != "fail" for c in checks)
    return DRCheckReport(
        passed=passed,
        checked_at=checked_at,
        versions_total=versions_total,
        versions_verified=versions_verified,
        checks=checks,
    )
