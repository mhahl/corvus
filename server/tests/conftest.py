from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import text

from corvus import create_app
from corvus.config import CorvusConfig
from corvus.crd.seeder import seed_builtin_yaml
from corvus.db.engine import create_migrator_engine, get_session_factory

TEST_MASTER_KEY_B64 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")


def _pg_available() -> bool:
    return bool(os.environ.get("CORVUS_TEST_DATABASE_URL"))


@pytest.fixture(scope="session")
def test_config() -> CorvusConfig:
    db_url = os.environ.get(
        "CORVUS_TEST_DATABASE_URL",
        "postgresql+psycopg://corvus_app:corvus_app_dev@127.0.0.1:5432/corvus",
    )
    migrator_url = os.environ.get(
        "CORVUS_TEST_MIGRATOR_URL",
        "postgresql+psycopg://corvus_migrator:corvus_migrator_dev@127.0.0.1:5432/corvus",
    )
    return CorvusConfig(
        database_url=db_url,
        migrator_database_url=migrator_url,
        flask_secret_key="test-flask-secret-key",
        proxy_secret="test-proxy-secret",
        require_proxy_secret=True,
        master_keys={1: base64.b64decode(TEST_MASTER_KEY_B64)},
        active_key_version=1,
        bootstrap_admin_group="admins",
        bootstrap_admin_user="root@corvus.local",
        reveal_timeout_seconds=60,
        csrf_cookie_secure=False,
        log_level="WARNING",
        environment="test",
    )


@pytest.fixture()
def pg_app(test_config: CorvusConfig):
    if not _pg_available():
        pytest.skip("Set CORVUS_TEST_DATABASE_URL to run PostgreSQL RLS integration tests")

    os.environ["CORVUS_MIGRATOR_DATABASE_URL"] = test_config.migrator_database_url
    root = Path(__file__).resolve().parent.parent
    alembic_cfg = AlembicConfig(str(root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(root / "migrations"))

    # Clean slate for each integration test
    mig_engine = create_migrator_engine(test_config.migrator_database_url)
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
    alembic_command.upgrade(alembic_cfg, "head")

    mig_sf = get_session_factory(mig_engine)
    with mig_sf() as session:
        with session.begin():
            seed_builtin_yaml(
                session,
                bootstrap_admin_group=test_config.bootstrap_admin_group,
                bootstrap_admin_user=test_config.bootstrap_admin_user,
            )
    mig_engine.dispose()

    app = create_app(test_config)
    app.config["TESTING"] = True
    yield app
    app.extensions["corvus_engine"].dispose()
