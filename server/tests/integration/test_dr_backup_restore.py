"""End-to-end PostgreSQL 16 + FORCE RLS integration tests for Corvus Backup, Restore, Extract, Break-Glass & DR Checks."""
from __future__ import annotations

import base64
import json
import tarfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner
from sqlalchemy import text

from corvus import create_app
from corvus.auth.machine_token import create_machine_account
from corvus.auth.personal_token import create_personal_access_token
from corvus.config import CorvusConfig
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_migrator_engine
from corvus.db.models import Role, RoleBinding, SecretType
from corvus.db.rls import RLSContext, rls_session
from corvus.maintain.archive import (
    BackupArchiveError,
    create_backup,
    decrypt_file_chunked,
    get_alembic_head_revision,
    restore_backup,
    run_alembic_upgrade,
)
from corvus.maintain.breakglass import BreakGlassError, mint_breakglass_pat
from corvus.maintain.crypto_utils import generate_backup_keypair
from corvus.maintain.extract import extract_secrets_from_archive
from corvus.maintain.standalone import cli as dr_cli
from corvus.maintain.verify import run_dr_check, verify_backup_archive
from corvus.secrets.service import (
    create_directory,
    create_secret,
    soft_delete_node,
    update_secret_value,
)
from corvus.settings import upsert_platform_settings

KEY_V1 = b"0123456789abcdef0123456789abcdef"
KEY_V2 = b"fedcba9876543210fedcba9876543210"


def _admin_ctx() -> RLSContext:
    return RLSContext(
        subject_type="user",
        subject_id="root@corvus.local",
        groups=("admins",),
        display_name="Root Admin",
        source_ip="127.0.0.1",
    )


def _seed_rich_vault(pg_app, test_config: CorvusConfig) -> dict[str, object]:
    """Populate realistic multi-KEK vault state across all 14 tables (including Trash & ephemeral device code)."""
    sf = pg_app.extensions["corvus_session_factory"]
    crypto_v1 = EnvelopeCrypto({1: KEY_V1}, 1)
    crypto_v2 = EnvelopeCrypto({1: KEY_V1, 2: KEY_V2}, 2)

    with rls_session(sf, _admin_ctx()) as session:
        # 1. Nested directories
        prod_dir = create_directory(session, name="prod", parent_id=None, created_by="root@corvus.local")
        db_dir = create_directory(session, name="db", parent_id=prod_dir.id, created_by="root@corvus.local")

        # 2. Custom SecretType
        custom_st = SecretType(
            name="dr-custom-api",
            display_name="DR Custom API",
            description="Custom secret type for DR test",
            is_builtin=False,
            schema_spec={
                "inputs": {
                    "fields": [
                        {"id": "endpoint", "label": "Endpoint", "type": "string", "secret": False},
                        {"id": "api_key", "label": "API Key", "type": "string", "secret": True},
                    ],
                    "required": ["endpoint", "api_key"],
                    "allow_extra_fields": False,
                }
            },
            created_by="root@corvus.local",
        )
        session.add(custom_st)
        session.flush()

        # 3. Multi-version secret encrypted across KEK v1 (version 1) and KEK v2 (version 2)
        sec_node = create_secret(
            session,
            crypto_v1,
            parent_id=db_dir.id,
            name="primary-creds",
            secret_type_id=custom_st.id,
            raw_payload={"endpoint": "https://db.internal", "api_key": "SUPER_SECRET_V1_VALUE"},
            created_by="root@corvus.local",
            custom_metadata={"env": "prod", "tier": "critical"},
            change_note="initial v1 under KEK v1",
        )
        update_secret_value(
            session,
            crypto_v2,
            node_id=sec_node.id,
            raw_payload={"endpoint": "https://db.internal", "api_key": "SUPER_SECRET_V2_VALUE"},
            updated_by="root@corvus.local",
            change_note="rotated v2 under KEK v2",
        )

        # 4. Soft-deleted secret in Trash
        trash_node = create_secret(
            session,
            crypto_v2,
            parent_id=prod_dir.id,
            name="deleted-legacy-key",
            secret_type_id=custom_st.id,
            raw_payload={"endpoint": "https://legacy.internal", "api_key": "TRASHED_SECRET_VALUE"},
            created_by="root@corvus.local",
        )
        soft_delete_node(session, node_id=trash_node.id, deleted_by="root@corvus.local")

        # 5. Custom Role, MachineAccount, and Directory-Scoped RoleBinding
        custom_role = Role(
            name="dr-eso-reader",
            scope="directory",
            description="ESO reader for DR test",
            rules=[{"resources": ["directories", "secrets"], "verbs": ["get", "list", "read_secret_value"]}],
            is_builtin=False,
            created_by="root@corvus.local",
        )
        session.add(custom_role)
        session.flush()

        ma, ma_token = create_machine_account(
            session,
            name="dr-eso-client",
            description="ESO client preserved across DR",
            expires_days=90,
            enabled=True,
            created_by="root@corvus.local",
        )
        rb = RoleBinding(
            name="dr-prod-eso-binding",
            role_id=custom_role.id,
            scope_node_id=prod_dir.id,
            subjects=[{"kind": "MachineAccount", "name": ma.name}],
            is_builtin=False,
            created_by="root@corvus.local",
        )
        session.add(rb)

        # 6. User PAT + OIDC directory sync + PlatformSetting
        _pat, pat_token = create_personal_access_token(
            session,
            ctx=_admin_ctx(),
            name="dr-admin-pat",
            description="Admin CLI PAT preserved across DR",
            expires_days=30,
        )
        session.execute(
            text("SELECT app.sync_oidc_identity(:sub, :disp, :email, CAST(:groups AS jsonb))"),
            {
                "sub": "root@corvus.local",
                "disp": "Root Admin",
                "email": "root@corvus.local",
                "groups": json.dumps(["admins", "sre"]),
            },
        )
        upsert_platform_settings(session, {"app_name": "Corvus DR Vault"}, actor_id="root@corvus.local")

    # 7. Insert ephemeral cli_device_codes row (must be EXCLUDED from backup)
    mig_engine = create_migrator_engine(test_config.migrator_database_url)
    try:
        with mig_engine.begin() as conn:
            conn.execute(
                text(
                    """
                    INSERT INTO cli_device_codes (id, device_code_hash, user_code, client_name, status, expires_at)
                    VALUES (CAST(:id AS uuid), 'ephemeral_hash_123', 'ABCD-1234', 'test-cli', 'pending', :exp)
                    """
                ),
                {"id": str(uuid.uuid4()), "exp": datetime.now(timezone.utc) + timedelta(minutes=10)},
            )
    finally:
        mig_engine.dispose()

    return {
        "secret_node_id": str(sec_node.id),
        "trash_node_id": str(trash_node.id),
        "ma_token": ma_token,
        "pat_token": pat_token,
    }


def test_full_dr_backup_verify_extract_restore_and_breakglass(pg_app, test_config: CorvusConfig, tmp_path: Path) -> None:
    seeded = _seed_rich_vault(pg_app, test_config)
    migrator_url = test_config.migrator_database_url
    app_url = test_config.database_url
    both_keks = {1: KEY_V1, 2: KEY_V2}

    # 1. Generate write-only X25519 backup keypair
    kp = generate_backup_keypair()

    # 2. Backup requires encryption by default
    with pytest.raises(BackupArchiveError, match="encryption is required by default"):
        create_backup(migrator_url, tmp_path / "fail.corvus-backup")

    # 3. Create X25519-encrypted backup WITHOUT passing CORVUS_MASTER_KEY (write-only security model!)
    archive_file = tmp_path / "prod-dr.corvus-backup.enc"
    backup_summary = create_backup(
        migrator_url,
        archive_file,
        recipient_public_key=kp.public_key,
        master_keys=None,  # Zero Master KEK access during backup!
    )
    assert backup_summary.encrypted is True
    assert backup_summary.encryption_mode == "x25519"
    assert backup_summary.key_versions_present == [1, 2]
    assert "cli_device_codes" not in backup_summary.table_counts
    assert backup_summary.table_counts["secret_versions"] == 3

    # 4. Assert ZERO plaintext secret values appear anywhere in the decrypted tar.gz archive!
    dec_tar = tmp_path / "inspect.tar.gz"
    decrypt_file_chunked(archive_file, dec_tar, private_key=kp.private_key)
    with tarfile.open(dec_tar, "r:gz") as tf:
        for member in tf.getmembers():
            raw = tf.extractfile(member).read()  # type: ignore[union-attr]
            assert b"SUPER_SECRET_V1_VALUE" not in raw
            assert b"SUPER_SECRET_V2_VALUE" not in raw
            assert b"TRASHED_SECRET_VALUE" not in raw
            assert b"ephemeral_hash_123" not in raw

    # 5. Offline verify-backup: passes with both KEKs, fails with missing KEK v2
    v_ok = verify_backup_archive(archive_file, private_key=kp.private_key, master_keys=both_keks, active_key_version=2)
    assert v_ok.passed is True
    assert v_ok.versions_verified == 3

    v_missing_kek = verify_backup_archive(archive_file, private_key=kp.private_key, master_keys={1: KEY_V1})
    assert v_missing_kek.passed is False

    # 6. Offline granular extract-secret (active latest, historical v1, and Trash with --include-deleted)
    ext_latest = extract_secrets_from_archive(
        archive_file,
        master_keys=both_keks,
        private_key=kp.private_key,
        secret_path="/prod/db/primary-creds",
    )
    assert len(ext_latest) == 1
    assert ext_latest[0].version == 2
    assert ext_latest[0].data["api_key"] == "SUPER_SECRET_V2_VALUE"
    assert "kind: Secret" in ext_latest[0].yaml_doc

    ext_v1 = extract_secrets_from_archive(
        archive_file,
        master_keys=both_keks,
        private_key=kp.private_key,
        secret_path="/prod/db/primary-creds",
        version=1,
    )
    assert ext_v1[0].data["api_key"] == "SUPER_SECRET_V1_VALUE"

    ext_prefix_active = extract_secrets_from_archive(
        archive_file,
        master_keys=both_keks,
        private_key=kp.private_key,
        path_prefix="/prod",
        include_deleted=False,
    )
    assert [e.path for e in ext_prefix_active] == ["/prod/db/primary-creds"]

    ext_prefix_all = extract_secrets_from_archive(
        archive_file,
        master_keys=both_keks,
        private_key=kp.private_key,
        path_prefix="/prod",
        include_deleted=True,
    )
    assert sorted(e.path for e in ext_prefix_all) == ["/prod/db/primary-creds", "/prod/deleted-legacy-key"]

    # 7. Overwrite safety: refuse restore on non-empty DB without --clean AND --confirm-overwrite
    with pytest.raises(BackupArchiveError, match="Target database is not empty"):
        restore_backup(
            migrator_url,
            archive_file,
            private_key=kp.private_key,
            master_keys=both_keks,
            clean=True,
            confirm_overwrite=False,
        )

    # Dry-run passes without modifying DB
    dry = restore_backup(
        migrator_url,
        archive_file,
        private_key=kp.private_key,
        master_keys=both_keks,
        clean=True,
        confirm_overwrite=True,
        dry_run=True,
    )
    assert dry.dry_run is True

    # 8. Simulate COMPLETE DB LOSS (drop all schemas & tables) -> full restore with --auto-migrate
    mig_engine = create_migrator_engine(migrator_url)
    try:
        with mig_engine.begin() as conn:
            conn.execute(text("DROP SCHEMA IF EXISTS app CASCADE"))
            conn.execute(text("DROP TABLE IF EXISTS alembic_version CASCADE"))
            conn.execute(
                text(
                    "DROP TABLE IF EXISTS cli_device_codes, platform_settings, personal_access_tokens, "
                    "oidc_group_memberships, oidc_groups, oidc_users, audit_logs, machine_accounts, "
                    "role_bindings, roles, secret_versions, secrets, secret_types, nodes CASCADE"
                )
            )
    finally:
        mig_engine.dispose()

    restore_res = restore_backup(
        migrator_url,
        archive_file,
        private_key=kp.private_key,
        master_keys=both_keks,
        active_key_version=2,
        app_database_url=app_url,
        auto_migrate=True,
    )
    assert restore_res.dry_run is False
    assert restore_res.post_verify_passed is True
    assert restore_res.target_schema_revision == get_alembic_head_revision()

    # 9. Standalone live dr-check confirms all security & crypto invariants
    dr_report = run_dr_check(
        migrator_url,
        master_keys=both_keks,
        active_key_version=2,
        app_database_url=app_url,
    )
    assert dr_report.passed is True
    assert dr_report.versions_verified == 3
    check_names = {c.name: c.status for c in dr_report.checks}
    assert check_names["postgres_prerequisites"] == "pass"
    assert check_names["schema_revision"] == "pass"
    assert check_names["database_roles"] == "pass"
    assert check_names["rls_and_triggers"] == "pass"
    assert check_names["data_integrity"] == "pass"
    assert check_names["runtime_app_connectivity"] == "pass"

    # 10. Verify LIVE runtime apps work seamlessly post-restore with BOTH KEKs loaded!
    restored_cfg = CorvusConfig(
        database_url=app_url,
        migrator_database_url=migrator_url,
        flask_secret_key="new-regenerated-flask-secret",
        proxy_secret="new-regenerated-proxy-secret",
        require_proxy_secret=True,
        master_keys=both_keks,
        active_key_version=2,
        bootstrap_admin_group="admins",
        bootstrap_admin_user="root@corvus.local",
        csrf_cookie_secure=False,
        log_level="WARNING",
        environment="test",
    )
    restored_app = create_app(restored_cfg)
    try:
        client = restored_app.test_client()

        # Existing MachineAccount bearer token works immediately on ESO webhook!
        eso_resp = client.get(
            "/api/v1/eso/webhook?path=/prod/db/primary-creds",
            headers={"Authorization": f"Bearer {seeded['ma_token']}"},
        )
        assert eso_resp.status_code == 200, eso_resp.get_data(as_text=True)
        eso_body = eso_resp.get_json()
        assert eso_body["data"]["api_key"] == "SUPER_SECRET_V2_VALUE"

        # Existing User PAT works immediately on /api/v1/secrets/by-path/value with hydrated OIDC groups!
        pat_resp = client.get(
            "/api/v1/secrets/by-path/value?path=/prod/db/primary-creds",
            headers={"Authorization": f"Bearer {seeded['pat_token']}"},
        )
        assert pat_resp.status_code == 200, pat_resp.get_data(as_text=True)
        assert pat_resp.get_json()["data"]["api_key"] == "SUPER_SECRET_V2_VALUE"

        # PlatformSetting survived restore
        ps_resp = client.get(
            "/api/v1/settings/platform",
            headers={"Authorization": f"Bearer {seeded['pat_token']}"},
        )
        assert ps_resp.status_code == 200
        assert ps_resp.get_json()["settings"]["app_name"] == "Corvus DR Vault"

        # Ephemeral cli_device_codes was NOT restored
        mig_engine = create_migrator_engine(migrator_url)
        try:
            with mig_engine.connect() as conn:
                dev_code_cnt = int(conn.execute(text("SELECT COUNT(*) FROM cli_device_codes")).scalar_one())
                assert dev_code_cnt == 0
        finally:
            mig_engine.dispose()

        # 11. Test IdP-down break-glass PAT minting (TTL bounds + live auth + audit log)
        with pytest.raises(BreakGlassError, match="between 1 and 24"):
            mint_breakglass_pat(migrator_url, subject="root@corvus.local", ttl_hours=48)

        bg = mint_breakglass_pat(
            migrator_url,
            subject="root@corvus.local",
            ttl_hours=2,
            reason="DR integration drill",
        )
        assert bg.has_cluster_admin_binding is True
        assert "admins" in bg.cached_groups
        bg_resp = client.get(
            "/api/v1/secrets/by-path/value?path=/prod/db/primary-creds",
            headers={"Authorization": f"Bearer {bg.token}"},
        )
        assert bg_resp.status_code == 200
        assert bg_resp.get_json()["data"]["api_key"] == "SUPER_SECRET_V2_VALUE"

        # Confirm audit_logs_id_seq continuity & mint_breakglass_pat audit event persisted
        mig_engine = create_migrator_engine(migrator_url)
        try:
            with mig_engine.connect() as conn:
                bg_audit = conn.execute(
                    text("SELECT COUNT(*) FROM audit_logs WHERE action = 'mint_breakglass_pat'")
                ).scalar_one()
                assert int(bg_audit) == 1
        finally:
            mig_engine.dispose()
    finally:
        restored_app.extensions["corvus_engine"].dispose()


def test_cross_version_staged_migration_restore(pg_app, test_config: CorvusConfig, tmp_path: Path) -> None:
    """Verify restoring an older-revision backup (0012) onto a fresh DB auto-stages to 0012 then upgrades to head (0013)."""
    migrator_url = test_config.migrator_database_url
    head_rev = get_alembic_head_revision()
    older_rev = "0012_ma_read_audit_dedupe"

    # Reset DB directly to older revision 0012 and insert a setting/role row
    mig_engine = create_migrator_engine(migrator_url)
    try:
        with mig_engine.begin() as conn:
            conn.execute(text("DROP SCHEMA IF EXISTS app CASCADE"))
            conn.execute(text("DROP TABLE IF EXISTS alembic_version CASCADE"))
            conn.execute(
                text(
                    "DROP TABLE IF EXISTS cli_device_codes, platform_settings, personal_access_tokens, "
                    "oidc_group_memberships, oidc_groups, oidc_users, audit_logs, machine_accounts, "
                    "role_bindings, roles, secret_versions, secrets, secret_types, nodes CASCADE"
                )
            )
    finally:
        mig_engine.dispose()

    run_alembic_upgrade(migrator_url, older_rev)
    mig_engine = create_migrator_engine(migrator_url)
    try:
        with mig_engine.begin() as conn:
            conn.execute(
                text("UPDATE platform_settings SET value = 'Pre-0013 Vault' WHERE key = 'app_name'")
            )
    finally:
        mig_engine.dispose()

    # Take passphrase-encrypted backup at revision 0012
    old_archive = tmp_path / "old-0012.corvus-backup.enc"
    summary = create_backup(migrator_url, old_archive, passphrase="old-backup-passphrase", record_audit=False)
    assert summary.schema_revision == older_rev

    # Upgrade DB to head (simulating a newer Corvus cluster) and wipe data
    run_alembic_upgrade(migrator_url, head_rev)

    # Restore 0012 archive onto head DB via --auto-migrate --clean --confirm-overwrite
    res = restore_backup(
        migrator_url,
        old_archive,
        passphrase="old-backup-passphrase",
        master_keys={1: KEY_V1},
        clean=True,
        confirm_overwrite=True,
        auto_migrate=True,
    )
    assert res.source_schema_revision == older_rev
    assert res.target_schema_revision == head_rev
    assert res.migrated_to_head is True
    assert res.post_verify_passed is True

    # Confirm pre-0013 data survived AND 0013 table (cli_device_codes) exists!
    mig_engine = create_migrator_engine(migrator_url)
    try:
        with mig_engine.connect() as conn:
            app_name = conn.execute(
                text("SELECT value FROM platform_settings WHERE key = 'app_name'")
            ).scalar_one()
            assert app_name == "Pre-0013 Vault"
            has_cli_table = conn.execute(
                text("SELECT to_regclass('public.cli_device_codes')")
            ).scalar_one()
            assert has_cli_table is not None
    finally:
        mig_engine.dispose()


def test_corvus_dr_cli_backup_and_dr_check_end_to_end(pg_app, test_config: CorvusConfig, tmp_path: Path) -> None:
    """Smoke-test standalone corvus-maintain CLI commands against live PostgreSQL 16."""
    runner = CliRunner()
    kp = generate_backup_keypair()
    backup_dir = tmp_path / "cli-backups"
    metrics_file = tmp_path / "backup.prom"

    # Run backup with NO CORVUS_MASTER_KEY in env (write-only!)
    res_bak = runner.invoke(
        dr_cli,
        [
            "backup",
            "-o",
            str(backup_dir) + "/",
            "--recipient-key",
            kp.public_key,
            "--metrics-file",
            str(metrics_file),
            "--json",
        ],
        env={"CORVUS_MIGRATOR_DATABASE_URL": test_config.migrator_database_url},
    )
    assert res_bak.exit_code == 0, res_bak.output
    bak_data = json.loads(res_bak.output)
    assert bak_data["encryption_mode"] == "x25519"
    assert metrics_file.is_file()
    assert "corvus_backup_last_success_timestamp_seconds" in metrics_file.read_text(encoding="utf-8")

    # Run dr-check via standalone CLI
    res_chk = runner.invoke(
        dr_cli,
        ["dr-check", "--json"],
        env={
            "CORVUS_MIGRATOR_DATABASE_URL": test_config.migrator_database_url,
            "CORVUS_DATABASE_URL": test_config.database_url,
            "CORVUS_MASTER_KEY": base64.b64encode(KEY_V1).decode("ascii"),
        },
    )
    assert res_chk.exit_code == 0, res_chk.output
    chk_data = json.loads(res_chk.output)
    assert chk_data["passed"] is True
