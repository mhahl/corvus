"""PostgreSQL 16 + FORCE RLS integration tests for read-only KEK observability and corvus-maintain CLI."""
from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from corvus import create_app
from corvus.config import CorvusConfig
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.engine import create_app_engine, create_migrator_engine
from corvus.db.models import SecretType
from corvus.db.rls import RLSContext, rls_session
from corvus.maintain.crypto_utils import compute_key_fingerprint
from corvus.maintain.rotation import KekRotationError, rotate_master_keys
from corvus.maintain.standalone import cli as maintain_cli
from corvus.maintain.verify import run_dr_check
from corvus.secrets.service import create_directory, create_secret, update_secret_value

KEY_V1 = b"0123456789abcdef0123456789abcdef"
KEY_V2 = b"fedcba9876543210fedcba9876543210"
KEY_V1_B64 = base64.b64encode(KEY_V1).decode("ascii")
KEY_V2_B64 = base64.b64encode(KEY_V2).decode("ascii")


def _proxy_headers(email: str, groups: str = "") -> dict[str, str]:
    return {
        "X-Corvus-Proxy-Secret": "test-proxy-secret",
        "X-Forwarded-Email": email,
        "X-Forwarded-User": email,
        "X-Forwarded-Groups": groups,
    }


def _admin_ctx() -> RLSContext:
    return RLSContext(
        subject_type="user",
        subject_id="root@corvus.local",
        groups=("admins",),
        display_name="Root Admin",
        source_ip="127.0.0.1",
    )


def _seed_multi_version_secrets(pg_app) -> list[str]:
    """Create 3 SecretVersions under kek-v1 and 1 SecretVersion under kek-v2."""
    sf = pg_app.extensions["corvus_session_factory"]
    crypto_v1 = EnvelopeCrypto({1: KEY_V1}, 1)
    crypto_v2 = EnvelopeCrypto({1: KEY_V1, 2: KEY_V2}, 2)

    node_ids: list[str] = []
    with rls_session(sf, _admin_ctx()) as session:
        st = session.scalar(select(SecretType).where(SecretType.name == "text"))
        assert st is not None
        prod = create_directory(session, name="kek-test", parent_id=None, created_by="root@corvus.local")

        for idx in range(3):
            n = create_secret(
                session,
                crypto_v1,
                parent_id=prod.id,
                name=f"v1-secret-{idx}",
                secret_type_id=st.id,
                raw_payload={"content": f"secret-v1-body-{idx}", "notes": ""},
                created_by="root@corvus.local",
            )
            node_ids.append(str(n.id))

        # Add a v2 version on the first secret
        update_secret_value(
            session,
            crypto_v2,
            node_id=n.id,
            raw_payload={"content": "secret-v2-body", "notes": "rotated"},
            updated_by="root@corvus.local",
        )
    return node_ids


def test_readonly_settings_kek_observability_zero_leak_and_rls(pg_app, test_config: CorvusConfig) -> None:
    _seed_multi_version_secrets(pg_app)

    # Boot app with dual-KEK config (v1 + v2 loaded, active=2)
    dual_cfg = CorvusConfig(
        database_url=test_config.database_url,
        migrator_database_url=test_config.migrator_database_url,
        flask_secret_key="test-flask-secret-key",
        proxy_secret="test-proxy-secret",
        require_proxy_secret=True,
        master_keys={1: KEY_V1, 2: KEY_V2},
        active_key_version=2,
        bootstrap_admin_group="admins",
        bootstrap_admin_user="root@corvus.local",
        csrf_cookie_secure=False,
        log_level="WARNING",
        environment="test",
    )
    dual_app = create_app(dual_cfg)
    try:
        client = dual_app.test_client()
        admin_resp = client.get("/settings", headers=_proxy_headers("root@corvus.local", "admins"))
        assert admin_resp.status_code == 200
        html = admin_resp.get_data(as_text=True)

        # Shows non-secret fingerprints, pending re-wrap badge, and corvus-maintain CLI reference
        assert compute_key_fingerprint(KEY_V1) in html
        assert compute_key_fingerprint(KEY_V2) in html
        assert "3 pending re-wrap" in html
        assert "Pending re-wrap" in html
        assert "DR &amp; maintenance activity" in html
        assert "corvus-maintain rotate-keys" in html

        # CRITICAL ZERO-LEAK CHECK: raw base64 Master KEKs must NEVER appear in HTML
        assert KEY_V1_B64 not in html
        assert KEY_V2_B64 not in html

        # Non-admin user does NOT see Platform & Security tab or KEK fingerprints
        dev_resp = client.get("/settings", headers=_proxy_headers("dev@corvus.local", "developers"))
        assert dev_resp.status_code == 200
        dev_html = dev_resp.get_data(as_text=True)
        assert compute_key_fingerprint(KEY_V1) not in dev_html
        assert "Envelope encryption" not in dev_html

        # Direct SQL RLS check: app.get_kek_version_distribution() returns 0 rows for non-admin user
        dev_ctx = RLSContext(
            subject_type="user",
            subject_id="dev@corvus.local",
            groups=("developers",),
            display_name="Dev",
            source_ip="127.0.0.1",
        )
        with rls_session(dual_app.extensions["corvus_session_factory"], dev_ctx) as session:
            rows = session.execute(text("SELECT * FROM app.get_kek_version_distribution()")).all()
            assert rows == []
    finally:
        dual_app.extensions["corvus_engine"].dispose()


def test_hardened_secret_versions_trigger_blocks_app_role_and_payload_mutation(pg_app, test_config: CorvusConfig) -> None:
    _seed_multi_version_secrets(pg_app)

    # 1. corvus_app CANNOT update secret_versions even with cluster-admin RLS context + app.kek_rewrap = 'on'
    app_engine = create_app_engine(test_config.database_url)
    try:
        try:
            with app_engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.subject_type', 'user', true)"))
                conn.execute(text("SELECT set_config('app.subject_id', 'root@corvus.local', true)"))
                conn.execute(text("SELECT set_config('app.groups', '[\"admins\"]', true)"))
                conn.execute(text("SELECT set_config('app.kek_rewrap', 'on', true)"))
                res = conn.execute(text("UPDATE secret_versions SET key_version = 2 WHERE key_version = 1"))
                assert res.rowcount == 0
        except DBAPIError:
            pass
    finally:
        app_engine.dispose()

    # Confirm all 3 v1 rows are completely untouched
    mig_engine = create_migrator_engine(test_config.migrator_database_url)
    try:
        with mig_engine.connect() as conn:
            v1_cnt = int(conn.execute(text("SELECT COUNT(*) FROM secret_versions WHERE key_version = 1")).scalar_one())
            assert v1_cnt == 3

        # 2. Even corvus_migrator with app.kek_rewrap = 'on' CANNOT modify encrypted_payload!
        with pytest.raises(DBAPIError, match="immutable"):
            with mig_engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.kek_rewrap', 'on', true)"))
                conn.execute(text("UPDATE secret_versions SET encrypted_payload = '\\x00'::bytea"))
    finally:
        mig_engine.dispose()


def test_corvus_maintain_generate_kek_status_batched_rotation_and_day2_zero_flask_env(
    pg_app, test_config: CorvusConfig, tmp_path: Path
) -> None:
    _seed_multi_version_secrets(pg_app)
    runner = CliRunner()
    migrator_url = test_config.migrator_database_url
    dual_keys_json = json.dumps({"1": KEY_V1_B64, "2": KEY_V2_B64})

    # 1. generate-kek standalone & --merge-env (zero DB or Flask env vars)
    gen_out = tmp_path / "dual-kek.env"
    res_gen = runner.invoke(
        maintain_cli,
        ["generate-kek", "--merge-env", "--output-format", "env", "-o", str(gen_out)],
        env={"CORVUS_MASTER_KEYS_JSON": dual_keys_json, "CORVUS_ACTIVE_KEY_VERSION": "2"},
    )
    assert res_gen.exit_code == 0, res_gen.output
    assert stat.S_IMODE(gen_out.stat().st_mode) == 0o600
    gen_text = gen_out.read_text(encoding="utf-8")
    assert "CORVUS_ACTIVE_KEY_VERSION='3'" in gen_text
    assert KEY_V1_B64 in gen_text
    assert KEY_V2_B64 in gen_text

    # 2. kek-status --fail-on-pending exits 2 while v1 versions remain
    res_status = runner.invoke(
        maintain_cli,
        ["kek-status", "--fail-on-pending", "--json"],
        env={
            "CORVUS_MIGRATOR_DATABASE_URL": migrator_url,
            "CORVUS_MASTER_KEYS_JSON": dual_keys_json,
            "CORVUS_ACTIVE_KEY_VERSION": "2",
        },
    )
    assert res_status.exit_code == 2
    st_data = json.loads(res_status.output)
    assert st_data["versions_needing_rewrap"] == 3
    assert st_data["total_versions"] == 4

    # 3. Missing-KEK fail-fast guard: trying rotate-keys with only v2 loaded fails with zero mutations
    with pytest.raises(KekRotationError, match="require Master KEK version"):
        rotate_master_keys(migrator_url, {2: KEY_V2}, 2)

    # 4. Snapshot exact encrypted_payload bytes before rotation
    mig_engine = create_migrator_engine(migrator_url)
    try:
        with mig_engine.connect() as conn:
            before_payloads = {
                str(r["id"]): bytes(r["encrypted_payload"])
                for r in conn.execute(text("SELECT id, encrypted_payload FROM secret_versions")).mappings().all()
            }
    finally:
        mig_engine.dispose()

    # 5. Non-interactive rotate-keys without --yes must fail fast
    res_no_yes = runner.invoke(
        maintain_cli,
        ["rotate-keys"],
        env={
            "CORVUS_MIGRATOR_DATABASE_URL": migrator_url,
            "CORVUS_MASTER_KEYS_JSON": dual_keys_json,
            "CORVUS_ACTIVE_KEY_VERSION": "2",
        },
    )
    assert res_no_yes.exit_code != 0
    assert "requires --yes" in res_no_yes.output

    # 6. --dry-run succeeds without modifying DB
    res_dry = runner.invoke(
        maintain_cli,
        ["rotate-keys", "--dry-run", "--json"],
        env={
            "CORVUS_MIGRATOR_DATABASE_URL": migrator_url,
            "CORVUS_MASTER_KEYS_JSON": dual_keys_json,
            "CORVUS_ACTIVE_KEY_VERSION": "2",
        },
    )
    assert res_dry.exit_code == 0, res_dry.output
    assert json.loads(res_dry.output)["rotated_count"] == 3

    # 7. Batched rotate-keys (--batch-size 2 -> 2 batches for 3 rows) + verify + audit!
    res_rot = runner.invoke(
        maintain_cli,
        ["rotate-keys", "--yes", "--batch-size", "2", "--json"],
        env={
            "CORVUS_MIGRATOR_DATABASE_URL": migrator_url,
            "CORVUS_MASTER_KEYS_JSON": dual_keys_json,
            "CORVUS_ACTIVE_KEY_VERSION": "2",
        },
    )
    assert res_rot.exit_code == 0, res_rot.output
    rot_data = json.loads(res_rot.output)
    assert rot_data["rotated_count"] == 3
    assert rot_data["remaining_count"] == 0
    assert rot_data["batches_executed"] == 2
    assert rot_data["verified_decrypt_count"] == 4
    assert rot_data["retirable_key_versions"] == [1]

    # Confirm encrypted_payload bytes are byte-for-byte identical and audit event recorded
    mig_engine = create_migrator_engine(migrator_url)
    try:
        with mig_engine.connect() as conn:
            after_payloads = {
                str(r["id"]): bytes(r["encrypted_payload"])
                for r in conn.execute(text("SELECT id, encrypted_payload FROM secret_versions")).mappings().all()
            }
            assert after_payloads == before_payloads
            audit_cnt = int(
                conn.execute(text("SELECT COUNT(*) FROM audit_logs WHERE action = 'rotate_keys'")).scalar_one()
            )
            assert audit_cnt == 1
    finally:
        mig_engine.dispose()

    # 8. Post-rotation kek-status --fail-on-pending exits 0 and flags kek-v1 as retirable
    res_status_after = runner.invoke(
        maintain_cli,
        ["kek-status", "--fail-on-pending", "--json"],
        env={
            "CORVUS_MIGRATOR_DATABASE_URL": migrator_url,
            "CORVUS_MASTER_KEYS_JSON": dual_keys_json,
            "CORVUS_ACTIVE_KEY_VERSION": "2",
        },
    )
    assert res_status_after.exit_code == 0, res_status_after.output
    st_after = json.loads(res_status_after.output)
    assert st_after["versions_needing_rewrap"] == 0
    assert st_after["retirable_key_versions"] == [1]

    # 9. Retired-v1 dr-check passes 100% with ONLY KEY_V2 loaded!
    dr_rep = run_dr_check(
        migrator_url,
        master_keys={2: KEY_V2},
        active_key_version=2,
        app_database_url=test_config.database_url,
    )
    assert dr_rep.passed is True
    assert dr_rep.versions_verified == 4

    # 10. Verify Day-2 commands run via corvus-maintain with ZERO Flask/proxy/KEK env vars!
    mig_only_env = {"CORVUS_MIGRATOR_DATABASE_URL": migrator_url}
    assert runner.invoke(maintain_cli, ["migrate"], env=mig_only_env).exit_code == 0
    assert runner.invoke(maintain_cli, ["seed"], env=mig_only_env).exit_code == 0
    assert runner.invoke(maintain_cli, ["check-expiring", "--json"], env=mig_only_env).exit_code == 0
    assert runner.invoke(maintain_cli, ["audit-prune", "--older-than-days", "365"], env=mig_only_env).exit_code == 0
    assert runner.invoke(maintain_cli, ["revoke-user", "--subject", "ghost@corvus.local"], env=mig_only_env).exit_code == 0
