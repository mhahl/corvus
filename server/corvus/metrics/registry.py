"""Worker-side Prometheus metric registry and strictly bounded recording helpers.

Initializes `prometheus_client` lazily on first use so importing `corvus` (for example
when Gunicorn loads `python:corvus.gunicorn_conf`) never imports `prometheus_client`
before `PROMETHEUS_MULTIPROC_DIR` is configured in the environment.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Any

from corvus.audit.logger import get_logger

_log = get_logger("corvus.metrics")

_METRICS_ENABLED: bool = True
_INIT_LOCK = threading.Lock()
_BUNDLE: _MetricsBundle | None = None

_VALID_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_VALID_HTTP_PLANES = frozenset({"web", "api_v1", "eso", "other"})
_VALID_AUTH_PLANES = frozenset({"web", "api_v1", "eso", "device"})
_VALID_AUTH_METHODS = frozenset({"oidc_proxy", "pat", "machine_account", "device_code", "csrf", "unknown"})
_VALID_AUTH_RESULTS = frozenset({"allow", "deny"})
_VALID_CACHE_RESULTS = frozenset({"hit", "miss"})
_VALID_SECRET_ACTIONS = frozenset(
    {"create", "update", "read_value", "restore_version", "soft_delete", "restore_trash", "purge", "eso_fetch"}
)
_VALID_SECRET_RESULTS = frozenset({"ok", "denied", "not_found", "error"})
_VALID_CRYPTO_OPS = frozenset({"encrypt", "decrypt", "rewrap"})
_VALID_CRYPTO_RESULTS = frozenset({"ok", "error"})
_VALID_AUDIT_STATUSES = frozenset({"allow", "deny", "error", "unknown"})
_ACTION_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

HTTP_DURATION_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)


@dataclass(frozen=True)
class _MetricsBundle:
    registry: Any
    http_requests_total: Any
    http_request_duration_seconds: Any
    http_requests_in_progress: Any
    auth_attempts_total: Any
    machine_token_cache_total: Any
    secret_operations_total: Any
    crypto_operations_total: Any
    audit_events_total: Any
    audit_db_write_failures_total: Any
    db_pool_connections: Any


def _ensure_bundle() -> _MetricsBundle:
    global _BUNDLE
    if _BUNDLE is not None:
        return _BUNDLE
    with _INIT_LOCK:
        if _BUNDLE is not None:
            return _BUNDLE
        from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

        registry = CollectorRegistry()
        _BUNDLE = _MetricsBundle(
            registry=registry,
            http_requests_total=Counter(
                "corvus_http_requests_total",
                "Total Corvus HTTP requests (excluding /healthz and /static).",
                ["method", "plane", "route", "status"],
                registry=registry,
            ),
            http_request_duration_seconds=Histogram(
                "corvus_http_request_duration_seconds",
                "Corvus HTTP request duration in seconds (excluding /healthz and /static).",
                ["method", "plane", "route"],
                buckets=HTTP_DURATION_BUCKETS,
                registry=registry,
            ),
            http_requests_in_progress=Gauge(
                "corvus_http_requests_in_progress",
                "In-flight Corvus HTTP requests across live workers (excluding /healthz and /static).",
                ["plane"],
                multiprocess_mode="livesum",
                registry=registry,
            ),
            auth_attempts_total=Counter(
                "corvus_auth_attempts_total",
                "Total authentication and CSRF validation attempts by plane, method, and outcome.",
                ["plane", "method", "result"],
                registry=registry,
            ),
            machine_token_cache_total=Counter(
                "corvus_machine_token_cache_total",
                "Total MachineAccount Argon2id verification cache lookups by result.",
                ["result"],
                registry=registry,
            ),
            secret_operations_total=Counter(
                "corvus_secret_operations_total",
                "Total vault secret lifecycle and ESO fetch operations.",
                ["action", "result"],
                registry=registry,
            ),
            crypto_operations_total=Counter(
                "corvus_crypto_operations_total",
                "Total AES-256-GCM envelope encrypt, decrypt, and DEK rewrap operations.",
                ["operation", "key_version", "result"],
                registry=registry,
            ),
            audit_events_total=Counter(
                "corvus_audit_events_total",
                "Total audit events emitted by action and status.",
                ["action", "status"],
                registry=registry,
            ),
            audit_db_write_failures_total=Counter(
                "corvus_audit_db_write_failures_total",
                "Total failed attempts to persist immutable audit events to PostgreSQL.",
                registry=registry,
            ),
            db_pool_connections=Gauge(
                "corvus_db_pool_connections",
                "SQLAlchemy runtime connection pool counts summed across live workers.",
                ["state"],
                multiprocess_mode="livesum",
                registry=registry,
            ),
        )
        return _BUNDLE


def get_process_registry() -> Any:
    """Return the lazily initialized worker-process CollectorRegistry."""
    return _ensure_bundle().registry


def set_metrics_enabled(enabled: bool) -> None:
    global _METRICS_ENABLED
    _METRICS_ENABLED = bool(enabled)


def is_metrics_enabled() -> bool:
    return _METRICS_ENABLED


def classify_http_request(
    *,
    path: str,
    blueprint: str | None,
    endpoint: str | None,
    url_rule: str | None,
) -> tuple[bool, str, str]:
    """Classify a Flask request into (should_track, plane, bounded_route).

    Excludes /healthz and /static/* to keep HTTP metrics focused on API/ESO/Web traffic
    and uses Flask's URL rule template (never raw request.path) to prevent high cardinality
    or secret-path leakage.
    """
    if path == "/healthz" or endpoint == "healthz":
        return False, "", ""
    if path.startswith("/static/") or endpoint == "static":
        return False, "", ""

    if blueprint == "eso":
        plane = "eso"
    elif blueprint == "api_v1":
        plane = "api_v1"
    elif blueprint == "web":
        plane = "web"
    else:
        plane = "other"

    route = url_rule if url_rule else "unmatched"
    return True, plane, route


def inc_http_in_progress(plane: str) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        safe_plane = plane if plane in _VALID_HTTP_PLANES else "other"
        _ensure_bundle().http_requests_in_progress.labels(plane=safe_plane).inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="http_in_progress_inc", error_type=type(exc).__name__)


def dec_http_in_progress(plane: str) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        safe_plane = plane if plane in _VALID_HTTP_PLANES else "other"
        _ensure_bundle().http_requests_in_progress.labels(plane=safe_plane).dec()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="http_in_progress_dec", error_type=type(exc).__name__)


def record_http_request(
    *,
    method: str,
    plane: str,
    route: str,
    status_code: int,
    duration_seconds: float | None,
) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        bundle = _ensure_bundle()
        upper_method = (method or "").upper()
        safe_method = upper_method if upper_method in _VALID_HTTP_METHODS else "OTHER"
        safe_plane = plane if plane in _VALID_HTTP_PLANES else "other"
        safe_route = route or "unmatched"
        safe_status = str(int(status_code))

        bundle.http_requests_total.labels(
            method=safe_method,
            plane=safe_plane,
            route=safe_route,
            status=safe_status,
        ).inc()

        if duration_seconds is not None and duration_seconds >= 0.0:
            bundle.http_request_duration_seconds.labels(
                method=safe_method,
                plane=safe_plane,
                route=safe_route,
            ).observe(duration_seconds)
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="http_request", error_type=type(exc).__name__)


def record_auth_attempt(*, plane: str, method: str, result: str) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        safe_plane = plane if plane in _VALID_AUTH_PLANES else "web"
        safe_method = method if method in _VALID_AUTH_METHODS else "unknown"
        safe_result = result if result in _VALID_AUTH_RESULTS else "deny"
        _ensure_bundle().auth_attempts_total.labels(
            plane=safe_plane,
            method=safe_method,
            result=safe_result,
        ).inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="auth_attempt", error_type=type(exc).__name__)


def record_machine_token_cache(*, hit: bool) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        res = "hit" if hit else "miss"
        if res in _VALID_CACHE_RESULTS:
            _ensure_bundle().machine_token_cache_total.labels(result=res).inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="machine_token_cache", error_type=type(exc).__name__)


def record_secret_operation(*, action: str, result: str) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        safe_action = action if action in _VALID_SECRET_ACTIONS else "read_value"
        safe_result = result if result in _VALID_SECRET_RESULTS else "error"
        _ensure_bundle().secret_operations_total.labels(action=safe_action, result=safe_result).inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="secret_operation", error_type=type(exc).__name__)


def record_crypto_operation(*, operation: str, key_version: int | str, result: str) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        safe_op = operation if operation in _VALID_CRYPTO_OPS else "decrypt"
        safe_res = result if result in _VALID_CRYPTO_RESULTS else "error"
        if isinstance(key_version, int) and key_version >= 0:
            safe_kv = str(key_version)
        else:
            safe_kv = "unknown"
        _ensure_bundle().crypto_operations_total.labels(
            operation=safe_op,
            key_version=safe_kv,
            result=safe_res,
        ).inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="crypto_operation", error_type=type(exc).__name__)


def record_audit_event(*, action: str, status: str) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        cleaned_action = (action or "").strip().lower()
        safe_action = cleaned_action if _ACTION_NAME_RE.fullmatch(cleaned_action) else "other"
        cleaned_status = (status or "").strip().lower()
        safe_status = cleaned_status if cleaned_status in _VALID_AUDIT_STATUSES else "unknown"
        _ensure_bundle().audit_events_total.labels(action=safe_action, status=safe_status).inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="audit_event", error_type=type(exc).__name__)


def record_audit_db_failure() -> None:
    if not _METRICS_ENABLED:
        return
    try:
        _ensure_bundle().audit_db_write_failures_total.inc()
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="audit_db_failure", error_type=type(exc).__name__)


def update_db_pool_metrics(pool: Any) -> None:
    """Snapshot SQLAlchemy QueuePool metrics into worker-local livesum Gauges."""
    if not _METRICS_ENABLED or pool is None:
        return
    try:
        size_fn = getattr(pool, "size", None)
        checkedin_fn = getattr(pool, "checkedin", None)
        checkedout_fn = getattr(pool, "checkedout", None)
        overflow_fn = getattr(pool, "overflow", None)
        if not (callable(size_fn) and callable(checkedin_fn) and callable(checkedout_fn) and callable(overflow_fn)):
            return

        pool_gauge = _ensure_bundle().db_pool_connections
        pool_gauge.labels(state="pool_size").set(float(size_fn()))
        pool_gauge.labels(state="checked_in").set(float(checkedin_fn()))
        pool_gauge.labels(state="checked_out").set(float(checkedout_fn()))
        pool_gauge.labels(state="overflow").set(float(max(0, overflow_fn())))
    except Exception as exc:
        _log.debug("metrics_record_failed", metric="db_pool_connections", error_type=type(exc).__name__)
