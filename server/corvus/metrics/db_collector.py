"""On-demand TTL-cached PostgreSQL aggregate metrics collector for Corvus."""
from __future__ import annotations

import threading
import time
from importlib.metadata import PackageNotFoundError, version as pkg_version
from typing import Any, Iterator

from prometheus_client.core import GaugeMetricFamily
from sqlalchemy import Engine, create_engine, text

from corvus.audit.logger import get_logger
from corvus.config import CorvusConfig
from corvus.settings import DEFAULT_AUDIT_RETENTION_DAYS

_log = get_logger("corvus.metrics.db")


def resolve_app_version() -> str:
    try:
        return pkg_version("corvus")
    except PackageNotFoundError:
        return "dev"


def create_metrics_engine(
    database_url: str,
    *,
    connect_timeout_seconds: int = 2,
    statement_timeout_ms: int = 2000,
) -> Engine:
    """Create a minimal dedicated SQLAlchemy engine for internal metrics collection.

    Enforces tight connect and statement timeouts so a slow or unreachable PostgreSQL
    instance cannot stall Prometheus scrapes.
    """
    kwargs: dict[str, Any] = {
        "pool_pre_ping": True,
        "pool_size": 1,
        "max_overflow": 1,
        "pool_timeout": max(1, connect_timeout_seconds),
        "future": True,
    }
    if database_url.startswith("postgresql"):
        kwargs["connect_args"] = {
            "connect_timeout": max(1, connect_timeout_seconds),
            "options": f"-c statement_timeout={max(100, statement_timeout_ms)}",
        }
    return create_engine(database_url, **kwargs)


class CorvusPlatformCollector:
    """Custom Prometheus collector emitting build/KEK/process metadata and cached DB gauges.

    All gauge names follow strict OpenMetrics / Prometheus conventions (no `_total` suffix
    on gauges). When `config.metrics_db_stats_enabled` is false, PostgreSQL is never queried.
    """

    def __init__(
        self,
        config: CorvusConfig,
        *,
        engine: Engine | None = None,
        start_time: float | None = None,
        version: str | None = None,
    ) -> None:
        self._config = config
        self._engine = engine
        self._start_time = float(start_time if start_time is not None else time.time())
        self._version = version or resolve_app_version()
        self._lock = threading.Lock()
        self._cached_row: dict[str, Any] | None = None
        self._cached_at_mono: float = 0.0
        self._last_duration_seconds: float = 0.0

    def _query_db_metrics(self) -> tuple[bool, dict[str, Any] | None, float]:
        """Fetch aggregate vault metrics with thread-safe TTL cache coalescing."""
        assert self._engine is not None
        ttl = max(0, int(self._config.metrics_db_cache_seconds))

        with self._lock:
            now_mono = time.monotonic()
            if ttl > 0 and self._cached_row is not None and (now_mono - self._cached_at_mono) < ttl:
                return True, self._cached_row, self._last_duration_seconds

            t0 = time.monotonic()
            try:
                with self._engine.connect() as conn:
                    row = conn.execute(
                        text(
                            """
                            SELECT *
                            FROM app.get_prometheus_vault_metrics(
                                :active_ver,
                                :default_warning_days,
                                :default_retention_days
                            )
                            """
                        ),
                        {
                            "active_ver": int(self._config.active_key_version),
                            "default_warning_days": int(self._config.expiry_warning_days),
                            "default_retention_days": int(DEFAULT_AUDIT_RETENTION_DAYS),
                        },
                    ).mappings().first()
                duration = max(0.0, time.monotonic() - t0)
                if row is None:
                    self._cached_row = None
                    self._last_duration_seconds = duration
                    _log.warning("metrics_db_collect_empty_result")
                    return False, None, duration
                row_dict = dict(row)
                self._cached_row = row_dict
                self._cached_at_mono = time.monotonic()
                self._last_duration_seconds = duration
                return True, row_dict, duration
            except Exception as exc:
                duration = max(0.0, time.monotonic() - t0)
                self._cached_row = None
                self._last_duration_seconds = duration
                _log.warning(
                    "metrics_db_collect_failed",
                    error_type=type(exc).__name__,
                    duration_ms=round(duration * 1000.0, 2),
                )
                return False, None, duration

    def collect(self) -> Iterator[GaugeMetricFamily]:
        build_info = GaugeMetricFamily(
            "corvus_build_info",
            "Corvus server build and environment metadata.",
            labels=["version", "environment"],
        )
        build_info.add_metric([self._version, self._config.environment], 1.0)
        yield build_info

        yield GaugeMetricFamily(
            "corvus_process_start_time_seconds",
            "Start time of the Corvus metrics/master process since unix epoch in seconds.",
            value=self._start_time,
        )

        yield GaugeMetricFamily(
            "corvus_active_kek_version",
            "Currently configured active Master KEK version.",
            value=float(self._config.active_key_version),
        )

        yield GaugeMetricFamily(
            "corvus_loaded_kek_versions",
            "Number of Master KEK versions loaded in runtime configuration.",
            value=float(len(self._config.master_keys)),
        )

        if not self._config.metrics_db_stats_enabled or self._engine is None:
            return

        db_ok, row, duration = self._query_db_metrics()

        yield GaugeMetricFamily(
            "corvus_db_up",
            "1 if the latest PostgreSQL aggregate metrics query succeeded, 0 otherwise.",
            value=1.0 if db_ok else 0.0,
        )

        yield GaugeMetricFamily(
            "corvus_metrics_db_scrape_duration_seconds",
            "Duration of the latest PostgreSQL aggregate metrics RPC query in seconds.",
            value=duration,
        )

        if not db_ok or row is None:
            return

        secrets_g = GaugeMetricFamily(
            "corvus_secrets",
            "Number of vault secrets by lifecycle state.",
            labels=["state"],
        )
        secrets_g.add_metric(["active"], float(row["secrets_active"]))
        secrets_g.add_metric(["deleted"], float(row["secrets_deleted"]))
        yield secrets_g

        dirs_g = GaugeMetricFamily(
            "corvus_directories",
            "Number of vault directories by lifecycle state.",
            labels=["state"],
        )
        dirs_g.add_metric(["active"], float(row["directories_active"]))
        dirs_g.add_metric(["deleted"], float(row["directories_deleted"]))
        yield dirs_g

        expiry_g = GaugeMetricFamily(
            "corvus_secrets_expiry",
            "Number of active vault secrets by expiry state.",
            labels=["state"],
        )
        expiry_g.add_metric(["expired"], float(row["secrets_expired"]))
        expiry_g.add_metric(["expiring_soon"], float(row["secrets_expiring_soon"]))
        expiry_g.add_metric(["ok"], float(row["secrets_expiry_ok"]))
        expiry_g.add_metric(["none"], float(row["secrets_no_expiry"]))
        yield expiry_g

        yield GaugeMetricFamily(
            "corvus_expiry_warning_days",
            "Effective secret expiry warning threshold in days.",
            value=float(row["effective_expiry_warning_days"]),
        )

        yield GaugeMetricFamily(
            "corvus_secret_versions",
            "Total immutable secret versions stored in PostgreSQL.",
            value=float(row["secret_versions_total"]),
        )

        yield GaugeMetricFamily(
            "corvus_secret_versions_needing_rewrap",
            "Secret versions whose wrapped DEK uses a non-active Master KEK version.",
            value=float(row["secret_versions_needing_rewrap"]),
        )

        raw_kek_counts = row.get("kek_version_counts") or {}
        kek_counts: dict[int, int] = {int(ver): 0 for ver in self._config.master_keys}
        if isinstance(raw_kek_counts, dict):
            for k, v in raw_kek_counts.items():
                try:
                    kek_counts[int(k)] = int(v)
                except (TypeError, ValueError):
                    continue

        kek_g = GaugeMetricFamily(
            "corvus_secret_versions_by_kek",
            "Number of secret versions wrapped under each Master KEK version.",
            labels=["key_version"],
        )
        for kv in sorted(kek_counts):
            kek_g.add_metric([str(kv)], float(kek_counts[kv]))
        yield kek_g

        ma_g = GaugeMetricFamily(
            "corvus_machine_accounts",
            "Number of MachineAccounts by lifecycle state.",
            labels=["state"],
        )
        ma_g.add_metric(["active"], float(row["machine_accounts_active"]))
        ma_g.add_metric(["disabled"], float(row["machine_accounts_disabled"]))
        ma_g.add_metric(["expired"], float(row["machine_accounts_expired"]))
        yield ma_g

        pat_g = GaugeMetricFamily(
            "corvus_personal_access_tokens",
            "Number of Personal Access Tokens by lifecycle state.",
            labels=["state"],
        )
        pat_g.add_metric(["active"], float(row["pats_active"]))
        pat_g.add_metric(["revoked"], float(row["pats_revoked"]))
        pat_g.add_metric(["expired"], float(row["pats_expired"]))
        yield pat_g

        yield GaugeMetricFamily("corvus_roles", "Number of RBAC roles.", value=float(row["roles_count"]))
        yield GaugeMetricFamily(
            "corvus_role_bindings", "Number of RBAC role bindings.", value=float(row["role_bindings_count"])
        )
        yield GaugeMetricFamily(
            "corvus_secret_types", "Number of registered secret types.", value=float(row["secret_types_count"])
        )
        yield GaugeMetricFamily(
            "corvus_oidc_users", "Number of synced OIDC users.", value=float(row["oidc_users_count"])
        )
        yield GaugeMetricFamily(
            "corvus_oidc_groups", "Number of synced OIDC groups.", value=float(row["oidc_groups_count"])
        )
        yield GaugeMetricFamily(
            "corvus_cli_device_codes_pending",
            "Number of unexpired pending CLI device authorization codes.",
            value=float(row["cli_device_codes_pending"]),
        )
        yield GaugeMetricFamily(
            "corvus_audit_logs_approx_rows",
            "Approximate audit_logs table row count from pg_class.reltuples.",
            value=float(row["audit_logs_approx_rows"]),
        )

        oldest_epoch = row.get("audit_logs_oldest_epoch")
        if oldest_epoch is not None:
            yield GaugeMetricFamily(
                "corvus_audit_logs_oldest_timestamp_seconds",
                "Unix timestamp of the oldest retained row in audit_logs.",
                value=float(oldest_epoch),
            )

        yield GaugeMetricFamily(
            "corvus_audit_retention_days",
            "Effective audit log retention window in days.",
            value=float(row["effective_audit_retention_days"]),
        )
