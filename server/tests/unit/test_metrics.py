"""Unit tests for Corvus Prometheus metrics config, WSGI server, collector caching, and multiprocess mode."""
from __future__ import annotations

import base64
import logging
import os
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from prometheus_client import CollectorRegistry, Counter, multiprocess
from prometheus_client.parser import text_string_to_metric_families
from werkzeug.test import Client

from corvus.config import CorvusConfig
from corvus.metrics.db_collector import CorvusPlatformCollector
from corvus.metrics.registry import classify_http_request
from corvus.metrics.server import (
    MetricsServerManager,
    create_metrics_wsgi_app,
    parse_bind_address,
)

_KEY_B64 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")


def _make_config(**overrides: Any) -> CorvusConfig:
    defaults: dict[str, Any] = {
        "database_url": "postgresql+psycopg://corvus_app:corvus_app_dev@127.0.0.1:5432/corvus",
        "migrator_database_url": "postgresql+psycopg://corvus_migrator:corvus_migrator_dev@127.0.0.1:5432/corvus",
        "flask_secret_key": "unit-test-flask-secret",
        "proxy_secret": "unit-test-proxy-secret",
        "require_proxy_secret": True,
        "master_keys": {1: base64.b64decode(_KEY_B64), 2: base64.b64decode(_KEY_B64)},
        "active_key_version": 2,
        "environment": "test",
        "metrics_enabled": True,
        "metrics_bind": "127.0.0.1:0",
        "metrics_token": "",
        "metrics_db_stats_enabled": True,
        "metrics_db_cache_seconds": 15,
    }
    defaults.update(overrides)
    return CorvusConfig(**defaults)


def _sample_metrics_row() -> dict[str, Any]:
    return {
        "secrets_active": 12,
        "secrets_deleted": 2,
        "directories_active": 4,
        "directories_deleted": 1,
        "secrets_expired": 1,
        "secrets_expiring_soon": 3,
        "secrets_expiry_ok": 5,
        "secrets_no_expiry": 3,
        "secret_versions_total": 25,
        "secret_versions_needing_rewrap": 7,
        "kek_version_counts": {"1": 7, "2": 18},
        "machine_accounts_active": 3,
        "machine_accounts_disabled": 1,
        "machine_accounts_expired": 1,
        "pats_active": 4,
        "pats_revoked": 2,
        "pats_expired": 1,
        "roles_count": 6,
        "role_bindings_count": 5,
        "secret_types_count": 10,
        "oidc_users_count": 8,
        "oidc_groups_count": 3,
        "cli_device_codes_pending": 2,
        "audit_logs_approx_rows": 1500,
        "audit_logs_oldest_epoch": 1700000000.0,
        "effective_expiry_warning_days": 30,
        "effective_audit_retention_days": 90,
    }


class _FakeResult:
    def __init__(self, row: dict[str, Any] | None) -> None:
        self._row = row

    def mappings(self):
        return self

    def first(self):
        return self._row


class _FakeConnection:
    def __init__(self, engine: "_FakeEngine") -> None:
        self._engine = engine

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        return False

    def execute(self, _stmt, _params=None):
        self._engine.query_count += 1
        if self._engine.raise_exc is not None:
            raise self._engine.raise_exc
        return _FakeResult(self._engine.row)


class _FakeEngine:
    def __init__(self, row: dict[str, Any] | None = None, raise_exc: Exception | None = None) -> None:
        self.row = row
        self.raise_exc = raise_exc
        self.query_count = 0

    def connect(self):
        return _FakeConnection(self)


def _parse_metrics(body: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    parsed: dict[str, list[tuple[dict[str, str], float]]] = {}
    for family in text_string_to_metric_families(body):
        for sample in family.samples:
            parsed.setdefault(sample.name, []).append((dict(sample.labels), float(sample.value)))
    return parsed


def test_config_metrics_env_defaults_overrides_and_repr_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CORVUS_FLASK_SECRET_KEY", "test-flask-secret")
    monkeypatch.setenv("CORVUS_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setenv("CORVUS_MASTER_KEY", _KEY_B64)
    for key in (
        "CORVUS_METRICS_ENABLED",
        "CORVUS_METRICS_BIND",
        "CORVUS_METRICS_TOKEN",
        "CORVUS_METRICS_DB_STATS_ENABLED",
        "CORVUS_METRICS_DB_CACHE_SECONDS",
        "CORVUS_METRICS_MULTIPROC_DIR",
        "PROMETHEUS_MULTIPROC_DIR",
    ):
        monkeypatch.delenv(key, raising=False)

    cfg_default = CorvusConfig.from_env()
    assert cfg_default.metrics_enabled is True
    assert cfg_default.metrics_bind == "0.0.0.0:9090"
    assert cfg_default.metrics_token == ""
    assert cfg_default.metrics_db_stats_enabled is True
    assert cfg_default.metrics_db_cache_seconds == 15

    secret_token = "corvus-metrics-super-secret-token-value"
    monkeypatch.setenv("CORVUS_METRICS_ENABLED", "false")
    monkeypatch.setenv("CORVUS_METRICS_BIND", "127.0.0.1:9191")
    monkeypatch.setenv("CORVUS_METRICS_TOKEN", secret_token)
    monkeypatch.setenv("CORVUS_METRICS_DB_STATS_ENABLED", "false")
    monkeypatch.setenv("CORVUS_METRICS_DB_CACHE_SECONDS", "999")
    monkeypatch.setenv("CORVUS_METRICS_MULTIPROC_DIR", "/tmp/custom-prom")

    cfg_custom = CorvusConfig.from_env()
    assert cfg_custom.metrics_enabled is False
    assert cfg_custom.metrics_bind == "127.0.0.1:9191"
    assert cfg_custom.metrics_token == secret_token
    assert secret_token not in repr(cfg_custom)
    assert cfg_custom.metrics_db_stats_enabled is False
    assert cfg_custom.metrics_db_cache_seconds == 300
    assert cfg_custom.metrics_multiproc_dir == "/tmp/custom-prom"

    monkeypatch.setenv("CORVUS_METRICS_DB_CACHE_SECONDS", "-10")
    assert CorvusConfig.from_env().metrics_db_cache_seconds == 0


def test_parse_bind_address() -> None:
    assert parse_bind_address("0.0.0.0:9090") == ("0.0.0.0", 9090)
    assert parse_bind_address("127.0.0.1:0") == ("127.0.0.1", 0)
    assert parse_bind_address("localhost:9100") == ("localhost", 9100)
    assert parse_bind_address("[::]:9090") == ("::", 9090)
    assert parse_bind_address("[::1]:9091") == ("::1", 9091)

    for bad in ("", "9090", "0.0.0.0", "0.0.0.0:abc", "0.0.0.0:70000", "0.0.0.0:-1", "[::1]", ":9090"):
        with pytest.raises(ValueError):
            parse_bind_address(bad)


def test_classify_http_request_excludes_healthz_and_static() -> None:
    assert classify_http_request(path="/healthz", blueprint=None, endpoint="healthz", url_rule="/healthz") == (
        False,
        "",
        "",
    )
    assert classify_http_request(
        path="/static/css/app.css", blueprint=None, endpoint="static", url_rule="/static/<path:filename>"
    ) == (False, "", "")
    assert classify_http_request(
        path="/api/v1/eso/webhook", blueprint="eso", endpoint="eso.eso_webhook", url_rule="/api/v1/eso/webhook"
    ) == (True, "eso", "/api/v1/eso/webhook")
    assert classify_http_request(
        path="/api/v1/secrets/1234",
        blueprint="api_v1",
        endpoint="api_v1.get_secret_by_id",
        url_rule="/api/v1/secrets/<uuid:node_id>",
    ) == (True, "api_v1", "/api/v1/secrets/<uuid:node_id>")
    assert classify_http_request(
        path="/secrets/does-not-exist", blueprint=None, endpoint=None, url_rule=None
    ) == (True, "other", "unmatched")


def test_wsgi_metrics_routing_methods_headers_and_openmetrics() -> None:
    reg = CollectorRegistry()
    sample_counter = Counter("corvus_unit_sample_total", "Sample unit counter.", registry=reg)
    sample_counter.inc(3)

    engine = _FakeEngine(row=_sample_metrics_row())
    wsgi = create_metrics_wsgi_app(_make_config(), engine=engine, process_registry=reg, start_time=1700001234.5)
    client = Client(wsgi)

    resp_404 = client.get("/")
    assert resp_404.status_code == 404
    assert resp_404.headers["X-Content-Type-Options"] == "nosniff"
    assert resp_404.headers["X-Frame-Options"] == "DENY"

    resp_405 = client.post("/metrics")
    assert resp_405.status_code == 405
    assert resp_405.headers["Allow"] == "GET, HEAD"

    resp_head = client.head("/metrics")
    assert resp_head.status_code == 200
    assert resp_head.get_data() == b""
    assert int(resp_head.headers["Content-Length"]) > 0

    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["Content-Type"]
    assert "no-store" in resp.headers["Cache-Control"]
    body = resp.get_data(as_text=True)
    parsed = _parse_metrics(body)

    assert parsed["corvus_unit_sample_total"] == [({}, 3.0)]
    assert parsed["corvus_build_info"][0][0]["environment"] == "test"
    assert parsed["corvus_build_info"][0][1] == 1.0
    assert parsed["corvus_process_start_time_seconds"] == [({}, 1700001234.5)]
    assert parsed["corvus_active_kek_version"] == [({}, 2.0)]
    assert parsed["corvus_loaded_kek_versions"] == [({}, 2.0)]
    assert parsed["corvus_db_up"] == [({}, 1.0)]
    assert ({ "state": "active" }, 12.0) in parsed["corvus_secrets"]
    assert ({ "state": "deleted" }, 2.0) in parsed["corvus_secrets"]
    assert ({ "state": "expired" }, 1.0) in parsed["corvus_secrets_expiry"]
    assert ({ "state": "expiring_soon" }, 3.0) in parsed["corvus_secrets_expiry"]
    assert parsed["corvus_secret_versions"] == [({}, 25.0)]
    assert parsed["corvus_secret_versions_needing_rewrap"] == [({}, 7.0)]
    assert ({ "key_version": "1" }, 7.0) in parsed["corvus_secret_versions_by_kek"]
    assert ({ "key_version": "2" }, 18.0) in parsed["corvus_secret_versions_by_kek"]
    assert parsed["corvus_cli_device_codes_pending"] == [({}, 2.0)]
    assert parsed["corvus_audit_logs_approx_rows"] == [({}, 1500.0)]
    assert parsed["corvus_audit_logs_oldest_timestamp_seconds"] == [({}, 1700000000.0)]
    assert parsed["corvus_audit_retention_days"] == [({}, 90.0)]

    # Verify OpenMetrics 1.0.0 negotiation and strict gauge naming (no _total on gauges)
    resp_om = client.get("/metrics", headers={"Accept": "application/openmetrics-text; version=1.0.0"})
    assert resp_om.status_code == 200
    assert "openmetrics-text" in resp_om.headers["Content-Type"]
    om_body = resp_om.get_data(as_text=True)
    assert "# EOF\n" in om_body
    for line in om_body.splitlines():
        if line.startswith("# TYPE "):
            _, _, metric_name, metric_type = line.split(" ", 3)
            if metric_type == "gauge":
                assert not metric_name.endswith("_total"), f"Gauge {metric_name} must not end in _total"

    # Confirm scrape stats reflect prior 404, 405, and 200s
    om_parsed_lines = [ln for ln in om_body.splitlines() if ln.startswith("corvus_metrics_scrapes_total")]
    assert any('status="404"' in ln for ln in om_parsed_lines)
    assert any('status="405"' in ln for ln in om_parsed_lines)
    assert any('status="200"' in ln for ln in om_parsed_lines)


def test_wsgi_metrics_bearer_auth_and_no_token_leak(caplog: pytest.LogCaptureFixture) -> None:
    token = "metrics-bearer-secret-99887766"
    cfg = _make_config(metrics_token=token, metrics_db_stats_enabled=False)
    wsgi = create_metrics_wsgi_app(cfg, process_registry=CollectorRegistry())
    client = Client(wsgi)

    with caplog.at_level(logging.WARNING):
        r_missing = client.get("/metrics")
        assert r_missing.status_code == 401
        assert "Bearer" in r_missing.headers["WWW-Authenticate"]

        r_wrong = client.get("/metrics", headers={"Authorization": "Bearer wrong-token"})
        assert r_wrong.status_code == 401

        r_scheme = client.get("/metrics", headers={"Authorization": f"Basic {token}"})
        assert r_scheme.status_code == 401

        r_ok = client.get("/metrics", headers={"Authorization": f"Bearer {token}"})
        assert r_ok.status_code == 200
        body = r_ok.get_data(as_text=True)

    assert token not in body
    assert token not in caplog.text
    assert 'corvus_metrics_scrapes_total{status="401"} 3.0' in body


def test_platform_collector_ttl_cache_disabled_and_failure_fallback() -> None:
    # 1. TTL cache coalescing
    engine = _FakeEngine(row=_sample_metrics_row())
    collector = CorvusPlatformCollector(_make_config(metrics_db_cache_seconds=60), engine=engine)
    list(collector.collect())
    list(collector.collect())
    assert engine.query_count == 1

    # 2. TTL=0 queries every scrape
    collector_no_cache = CorvusPlatformCollector(_make_config(metrics_db_cache_seconds=0), engine=engine)
    list(collector_no_cache.collect())
    list(collector_no_cache.collect())
    assert engine.query_count == 3

    # 3. DB failure sets corvus_db_up=0 and omits stale inventory gauges
    failing_engine = _FakeEngine(raise_exc=RuntimeError("connection timed out"))
    failing_collector = CorvusPlatformCollector(_make_config(), engine=failing_engine)
    families = {f.name: f for f in failing_collector.collect()}
    assert families["corvus_build_info"].samples[0].value == 1.0
    assert families["corvus_db_up"].samples[0].value == 0.0
    assert "corvus_secrets" not in families
    assert "corvus_secret_versions" not in families

    # 4. CORVUS_METRICS_DB_STATS_ENABLED=false never queries PostgreSQL
    unused_engine = _FakeEngine(row=_sample_metrics_row())
    disabled_collector = CorvusPlatformCollector(
        _make_config(metrics_db_stats_enabled=False), engine=unused_engine
    )
    disabled_families = {f.name: f for f in disabled_collector.collect()}
    assert unused_engine.query_count == 0
    assert "corvus_build_info" in disabled_families
    assert "corvus_process_start_time_seconds" in disabled_families
    assert "corvus_db_up" not in disabled_families


def test_metrics_server_manager_live_http_and_bind_conflict() -> None:
    cfg = _make_config(metrics_bind="127.0.0.1:0", metrics_db_stats_enabled=False)
    manager = MetricsServerManager(cfg, process_registry=CollectorRegistry())
    host, port = manager.start()
    try:
        assert host == "127.0.0.1"
        assert port > 0
        with urllib.request.urlopen(f"http://{host}:{port}/metrics", timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "corvus_build_info" in body

        # Starting a second server on the exact same port should fail cleanly with OSError
        conflict_mgr = MetricsServerManager(
            _make_config(metrics_bind=f"{host}:{port}", metrics_db_stats_enabled=False),
            process_registry=CollectorRegistry(),
        )
        with pytest.raises(OSError):
            conflict_mgr.start()
    finally:
        manager.stop()


def test_multiprocess_aggregation_and_mark_process_dead(tmp_path: Path) -> None:
    mp_dir = tmp_path / "prom_mp"
    mp_dir.mkdir(mode=0o700)

    # Run a child worker process with PROMETHEUS_MULTIPROC_DIR set before importing prometheus_client
    child_code = (
        "import os; "
        "from corvus.metrics.registry import inc_http_in_progress, record_http_request; "
        "inc_http_in_progress('api_v1'); "
        "record_http_request(method='GET', plane='api_v1', route='/api/v1/whoami', status_code=200, duration_seconds=0.042); "
        "print(os.getpid())"
    )
    env = dict(os.environ)
    env["PROMETHEUS_MULTIPROC_DIR"] = str(mp_dir)
    proc = subprocess.run(
        [sys.executable, "-c", child_code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    child_pid = int(proc.stdout.strip().splitlines()[-1])

    wsgi = create_metrics_wsgi_app(
        _make_config(metrics_db_stats_enabled=False),
        multiproc_dir=str(mp_dir),
    )
    client = Client(wsgi)

    body_before = client.get("/metrics").get_data(as_text=True)
    parsed_before = _parse_metrics(body_before)
    assert any(
        labels.get("route") == "/api/v1/whoami" and labels.get("status") == "200" and val == 1.0
        for labels, val in parsed_before.get("corvus_http_requests_total", [])
    )
    assert any(
        labels.get("plane") == "api_v1" and val == 1.0
        for labels, val in parsed_before.get("corvus_http_requests_in_progress", [])
    )

    # Simulate Gunicorn child_exit hook cleaning up dead worker livesum gauges
    multiprocess.mark_process_dead(child_pid, path=str(mp_dir))

    body_after = client.get("/metrics").get_data(as_text=True)
    parsed_after = _parse_metrics(body_after)
    # Counter persists across worker exit
    assert any(
        labels.get("route") == "/api/v1/whoami" and val == 1.0
        for labels, val in parsed_after.get("corvus_http_requests_total", [])
    )
    # livesum gauge drops to 0 / disappears after dead worker cleanup
    in_prog = [
        val
        for labels, val in parsed_after.get("corvus_http_requests_in_progress", [])
        if labels.get("plane") == "api_v1"
    ]
    assert sum(in_prog) == 0.0


def test_gunicorn_conf_enables_multiprocess_before_prometheus_import(tmp_path: Path) -> None:
    """Guard against importing corvus/prometheus_client before PROMETHEUS_MULTIPROC_DIR is set."""
    mp_dir = tmp_path / "gunicorn_mp"
    env = dict(os.environ)
    env.pop("PROMETHEUS_MULTIPROC_DIR", None)
    env["CORVUS_METRICS_ENABLED"] = "true"
    env["CORVUS_METRICS_MULTIPROC_DIR"] = str(mp_dir)

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import os, corvus.gunicorn_conf, prometheus_client.values; "
                "print(os.environ.get('PROMETHEUS_MULTIPROC_DIR')); "
                "print(prometheus_client.values.ValueClass.__name__)"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    lines = proc.stdout.strip().splitlines()
    assert lines[-2] == str(mp_dir)
    assert lines[-1] == "MmapedValue"
    assert mp_dir.is_dir()
