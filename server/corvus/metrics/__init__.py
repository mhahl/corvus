"""Corvus Prometheus observability subsystem.

Exports lightweight worker-side recording helpers without eagerly importing
`prometheus_client` so `corvus.gunicorn_conf` can configure `PROMETHEUS_MULTIPROC_DIR`
before `prometheus_client` selects its value backend.
"""
from __future__ import annotations

from corvus.metrics.registry import (
    classify_http_request,
    dec_http_in_progress,
    get_process_registry,
    inc_http_in_progress,
    is_metrics_enabled,
    record_audit_db_failure,
    record_audit_event,
    record_auth_attempt,
    record_crypto_operation,
    record_http_request,
    record_machine_token_cache,
    record_secret_operation,
    set_metrics_enabled,
    update_db_pool_metrics,
)

__all__ = [
    "classify_http_request",
    "dec_http_in_progress",
    "get_process_registry",
    "inc_http_in_progress",
    "is_metrics_enabled",
    "record_audit_db_failure",
    "record_audit_event",
    "record_auth_attempt",
    "record_crypto_operation",
    "record_http_request",
    "record_machine_token_cache",
    "record_secret_operation",
    "set_metrics_enabled",
    "update_db_pool_metrics",
]
