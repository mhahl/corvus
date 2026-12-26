"""PostgreSQL 16 integration tests for Corvus Prometheus metrics RPC, instrumentation, and live server."""
from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy import select, text
from werkzeug.test import Client

from corvus.auth.machine_token import clear_machine_token_cache, create_machine_account
from corvus.auth.personal_token import create_personal_access_token
from corvus.db.engine import create_migrator_engine
from corvus.db.models import Role, RoleBinding, SecretType
from corvus.db.rls import RLSContext, rls_session
from corvus.metrics.server import MetricsServerManager, create_metrics_wsgi_app
from corvus.secrets.service import create_directory, create_secret, soft_delete_node


def _admin_headers(proxy_secret: str) -> dict[str, str]:
    return {
        "X-Corvus-Proxy-Secret": proxy_secret,
        "X-Forwarded-Email": "root@corvus.local",
        "X-Forwarded-User": "root@corvus.local",
        "X-Forwarded-Preferred-Username": "Root Admin",
        "X-Forwarded-Groups": "admins",
    }


def _parse_metrics(body: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    parsed: dict[str, list[tuple[dict[str, str], float]]] = {}
    for family in text_string_to_metric_families(body):
        for sample in family.samples:
            parsed.setdefault(sample.name, []).append((dict(sample.labels), float(sample.value)))
    return parsed


def _metric_val(
    parsed: dict[str, list[tuple[dict[str, str], float]]],
    name: str,
    labels: dict[str, str] | None = None,
) -> float:
    expected = labels or {}
    for sample_labels, value in parsed.get(name, []):
        if all(sample_labels.get(k) == v for k, v in expected.items()):
            return value
    raise AssertionError(f"Metric {name}{expected} not found in {parsed.get(name)}")


def test_prometheus_vault_metrics_rpc_permissions_and_exact_counts(pg_app) -> None:
    cfg = pg_app.extensions["corvus_config"]
    engine = pg_app.extensions["corvus_engine"]
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    admin_ctx = RLSContext(subject_type="user", subject_id="root@corvus.local", groups=("admins",))

    # 1. Verify least-privilege function grants: PUBLIC denied, corvus_app allowed
    with engine.connect() as conn:
        pub_exec = conn.execute(
            text("SELECT has_function_privilege('public', 'app.get_prometheus_vault_metrics(integer, integer, integer)', 'execute')")
        ).scalar_one()
        app_exec = conn.execute(
            text("SELECT has_function_privilege('corvus_app', 'app.get_prometheus_vault_metrics(integer, integer, integer)', 'execute')")
        ).scalar_one()
        assert pub_exec is False
        assert app_exec is True

    # 2. Populate realistic vault, expiry, KEK, MachineAccount, PAT, and pending device code state
    now = datetime.now(timezone.utc)
    with rls_session(sf, admin_ctx) as session:
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        assert text_type is not None

        dir_active = create_directory(session, name="prom-active", parent_id=None, created_by=admin_ctx.subject_id)
        dir_del = create_directory(session, name="prom-deleted", parent_id=None, created_by=admin_ctx.subject_id)
        soft_delete_node(session, node_id=dir_del.id, deleted_by=admin_ctx.subject_id)

        # Active secrets across all 4 expiry states
        create_secret(
            session,
            crypto,
            name="sec-expired",
            parent_id=dir_active.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "v1"},
            created_by=admin_ctx.subject_id,
            expires_at=now - timedelta(days=2),
        )
        create_secret(
            session,
            crypto,
            name="sec-soon",
            parent_id=dir_active.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "v2"},
            created_by=admin_ctx.subject_id,
            expires_at=now + timedelta(days=5),
        )
        create_secret(
            session,
            crypto,
            name="sec-ok",
            parent_id=dir_active.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "v3"},
            created_by=admin_ctx.subject_id,
            expires_at=now + timedelta(days=90),
        )
        create_secret(
            session,
            crypto,
            name="sec-none",
            parent_id=dir_active.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "v4"},
            created_by=admin_ctx.subject_id,
            expires_at=None,
        )
        # Soft-deleted expired secret (must NOT count in active expiry states)
        sec_deleted = create_secret(
            session,
            crypto,
            name="sec-deleted",
            parent_id=dir_active.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "v5"},
            created_by=admin_ctx.subject_id,
            expires_at=now - timedelta(days=10),
        )
        soft_delete_node(session, node_id=sec_deleted.id, deleted_by=admin_ctx.subject_id)

        # MachineAccounts: 1 active, 1 disabled, 1 expired
        create_machine_account(session, name="ma-active", created_by=admin_ctx.subject_id)
        create_machine_account(session, name="ma-disabled", enabled=False, created_by=admin_ctx.subject_id)
        ma_expired, _ = create_machine_account(session, name="ma-expired", created_by=admin_ctx.subject_id)

        # PATs: 1 active, 1 revoked, 1 expired
        create_personal_access_token(session, ctx=admin_ctx, name="pat-active", expires_days=30)
        pat_revoked, _ = create_personal_access_token(session, ctx=admin_ctx, name="pat-revoked", expires_days=30)
        pat_revoked.revoked_at = now - timedelta(hours=1)
        pat_expired, _ = create_personal_access_token(session, ctx=admin_ctx, name="pat-expired", expires_days=30)
        ma_exp_id = ma_expired.id
        pat_exp_id = pat_expired.id

    # Mark ma-expired & pat-expired with past timestamps via migrator (bypassing create validation)
    mig_engine = create_migrator_engine(cfg.migrator_database_url)
    try:
        with mig_engine.begin() as conn:
            conn.execute(
                text("UPDATE machine_accounts SET expires_at = :past WHERE id = :id"),
                {"past": now - timedelta(days=1), "id": ma_exp_id},
            )
            conn.execute(
                text("UPDATE personal_access_tokens SET expires_at = :past WHERE id = :id"),
                {"past": now - timedelta(days=1), "id": pat_exp_id},
            )
    finally:
        mig_engine.dispose()

    # Create 1 pending CLI device code via API
    client = pg_app.test_client()
    dev_resp = client.post("/api/v1/auth/device", json={"client_name": "pytest-cli"})
    assert dev_resp.status_code == 200

    # Scrape via WSGI app with active_key_version=2 so all 5 v1 secret_versions count as needing rewrap
    scrape_cfg = replace(
        cfg,
        active_key_version=2,
        master_keys={1: cfg.master_keys[1], 2: cfg.master_keys[1]},
        metrics_db_cache_seconds=0,
    )
    wsgi = create_metrics_wsgi_app(scrape_cfg, engine=engine)
    metrics_client = Client(wsgi)
    resp = metrics_client.get("/metrics")
    assert resp.status_code == 200
    parsed = _parse_metrics(resp.get_data(as_text=True))

    assert _metric_val(parsed, "corvus_db_up") == 1.0
    assert _metric_val(parsed, "corvus_secrets", {"state": "active"}) == 4.0
    assert _metric_val(parsed, "corvus_secrets", {"state": "deleted"}) == 1.0
    assert _metric_val(parsed, "corvus_directories", {"state": "active"}) == 1.0
    assert _metric_val(parsed, "corvus_directories", {"state": "deleted"}) == 1.0
    assert _metric_val(parsed, "corvus_secrets_expiry", {"state": "expired"}) == 1.0
    assert _metric_val(parsed, "corvus_secrets_expiry", {"state": "expiring_soon"}) == 1.0
    assert _metric_val(parsed, "corvus_secrets_expiry", {"state": "ok"}) == 1.0
    assert _metric_val(parsed, "corvus_secrets_expiry", {"state": "none"}) == 1.0
    assert _metric_val(parsed, "corvus_secret_versions") == 5.0
    assert _metric_val(parsed, "corvus_secret_versions_needing_rewrap") == 5.0
    assert _metric_val(parsed, "corvus_secret_versions_by_kek", {"key_version": "1"}) == 5.0
    assert _metric_val(parsed, "corvus_secret_versions_by_kek", {"key_version": "2"}) == 0.0
    assert _metric_val(parsed, "corvus_machine_accounts", {"state": "active"}) == 1.0
    assert _metric_val(parsed, "corvus_machine_accounts", {"state": "disabled"}) == 1.0
    assert _metric_val(parsed, "corvus_machine_accounts", {"state": "expired"}) == 1.0
    assert _metric_val(parsed, "corvus_personal_access_tokens", {"state": "active"}) == 1.0
    assert _metric_val(parsed, "corvus_personal_access_tokens", {"state": "revoked"}) == 1.0
    assert _metric_val(parsed, "corvus_personal_access_tokens", {"state": "expired"}) == 1.0
    assert _metric_val(parsed, "corvus_cli_device_codes_pending") == 1.0
    assert _metric_val(parsed, "corvus_audit_retention_days") == 90.0
    assert _metric_val(parsed, "corvus_audit_logs_oldest_timestamp_seconds") > 0.0


def test_end_to_end_http_auth_eso_crypto_audit_and_zero_leak(pg_app) -> None:
    clear_machine_token_cache()
    cfg = pg_app.extensions["corvus_config"]
    engine = pg_app.extensions["corvus_engine"]
    sf = pg_app.extensions["corvus_session_factory"]
    admin_ctx = RLSContext(subject_type="user", subject_id="root@corvus.local", groups=("admins",))

    # Mint a PAT and a MachineAccount bound to secret-reader
    with rls_session(sf, admin_ctx) as session:
        _pat, pat_token = create_personal_access_token(session, ctx=admin_ctx, name="metrics-pat", expires_days=30)
        ma, ma_token = create_machine_account(session, name="metrics-eso-ma", created_by=admin_ctx.subject_id)
        reader_role = session.scalar(select(Role).where(Role.name == "secret-reader"))
        assert reader_role is not None
        session.add(
            RoleBinding(
                name="metrics-eso-reader-binding",
                role_id=reader_role.id,
                scope_node_id=None,
                scope_ltree=None,
                subjects=[{"kind": "MachineAccount", "name": ma.name}],
                created_by=admin_ctx.subject_id,
            )
        )

    client = pg_app.test_client()

    # 1. Excluded routes (/healthz and /static/*) must NOT appear in HTTP metrics
    assert client.get("/healthz").status_code == 200
    client.get("/static/css/app.css")

    # 2. Web UI auth allow + deny
    assert client.get("/").status_code == 401
    assert client.get("/", headers=_admin_headers(cfg.proxy_secret)).status_code == 200

    # 3. API v1 auth deny + create secret with PAT
    assert client.get("/api/v1/whoami", headers={"Authorization": "Bearer corvus_pat_00000000_invalid"}).status_code == 401

    sensitive_value = "SUPER_SECRET_DO_NOT_LEAK_987654"
    secret_path = "/metrics-e2e/ultra-secret-path"
    create_resp = client.put(
        f"/api/v1/secrets/by-path?path={secret_path}&create=true",
        headers={"Authorization": f"Bearer {pat_token}"},
        json={
            "secret_type": "text",
            "create_parents": True,
            "data": {"content": sensitive_value},
        },
    )
    assert create_resp.status_code in (200, 201)

    # 4. ESO webhook: deny + two fetches (first Argon2id miss, second cache hit)
    assert client.get(f"/api/v1/eso/webhook?path={secret_path}").status_code == 401
    eso_1 = client.get(
        f"/api/v1/eso/webhook?path={secret_path}",
        headers={"Authorization": f"Bearer {ma_token}"},
    )
    assert eso_1.status_code == 200
    eso_2 = client.get(
        f"/api/v1/eso/webhook?path={secret_path}",
        headers={"Authorization": f"Bearer {ma_token}"},
    )
    assert eso_2.status_code == 200

    # 5. Start live dedicated MetricsServerManager on 127.0.0.1:0 with Bearer auth
    metrics_token = "live-scrape-token-abc123"
    live_cfg = replace(cfg, metrics_bind="127.0.0.1:0", metrics_token=metrics_token, metrics_db_cache_seconds=0)
    mgr = MetricsServerManager(live_cfg, engine=engine)
    host, port = mgr.start()
    try:
        # Unauthenticated request rejected with 401
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://{host}:{port}/metrics", timeout=3)
        assert exc_info.value.code == 401

        req = urllib.request.Request(
            f"http://{host}:{port}/metrics",
            headers={"Authorization": f"Bearer {metrics_token}"},
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
    finally:
        mgr.stop()

    # Zero leakage check: secrets, paths, tokens, and emails must NEVER appear in /metrics
    for forbidden in (sensitive_value, "ultra-secret-path", "metrics-e2e", pat_token, ma_token, metrics_token, "root@corvus.local"):
        assert forbidden not in body, f"Sensitive string {forbidden!r} leaked into /metrics!"

    parsed = _parse_metrics(body)

    # Excluded routes check
    http_routes = {labels.get("route") for labels, _ in parsed.get("corvus_http_requests_total", [])}
    assert "/healthz" not in http_routes
    assert "/static/<path:filename>" not in http_routes
    assert "/api/v1/eso/webhook" in http_routes
    assert "/api/v1/secrets/by-path" in http_routes

    # Domain counters & DB pool gauges check
    assert _metric_val(parsed, "corvus_auth_attempts_total", {"plane": "web", "method": "oidc_proxy", "result": "deny"}) >= 1.0
    assert _metric_val(parsed, "corvus_auth_attempts_total", {"plane": "web", "method": "oidc_proxy", "result": "allow"}) >= 1.0
    assert _metric_val(parsed, "corvus_auth_attempts_total", {"plane": "api_v1", "method": "pat", "result": "deny"}) >= 1.0
    assert _metric_val(parsed, "corvus_auth_attempts_total", {"plane": "api_v1", "method": "pat", "result": "allow"}) >= 1.0
    assert _metric_val(parsed, "corvus_auth_attempts_total", {"plane": "eso", "method": "machine_account", "result": "deny"}) >= 1.0
    assert _metric_val(parsed, "corvus_auth_attempts_total", {"plane": "eso", "method": "machine_account", "result": "allow"}) >= 2.0
    assert _metric_val(parsed, "corvus_machine_token_cache_total", {"result": "miss"}) >= 1.0
    assert _metric_val(parsed, "corvus_machine_token_cache_total", {"result": "hit"}) >= 1.0
    assert _metric_val(parsed, "corvus_secret_operations_total", {"action": "create", "result": "ok"}) >= 1.0
    assert _metric_val(parsed, "corvus_secret_operations_total", {"action": "read_value", "result": "ok"}) >= 2.0
    assert _metric_val(parsed, "corvus_secret_operations_total", {"action": "eso_fetch", "result": "ok"}) >= 2.0
    assert _metric_val(parsed, "corvus_crypto_operations_total", {"operation": "encrypt", "key_version": "1", "result": "ok"}) >= 1.0
    assert _metric_val(parsed, "corvus_crypto_operations_total", {"operation": "decrypt", "key_version": "1", "result": "ok"}) >= 2.0
    assert _metric_val(parsed, "corvus_db_pool_connections", {"state": "pool_size"}) >= 1.0
    assert _metric_val(parsed, "corvus_db_up") == 1.0
    assert _metric_val(parsed, "corvus_metrics_scrapes_total", {"status": "401"}) >= 1.0
