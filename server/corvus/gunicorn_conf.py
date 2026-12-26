"""Gunicorn runtime configuration with unified Corvus structlog container logging.

Loaded via `gunicorn --config python:corvus.gunicorn_conf corvus:create_app()`.
Routes Gunicorn's own logs through Corvus's `structlog` formatter so container
stdout stays 100% uniform (JSON by default, or human-readable console when
`CORVUS_LOG_FORMAT=console`) and honors `CORVUS_LOG_LEVEL`.
"""
from __future__ import annotations

import os
import shutil
import sys


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


_METRICS_ENABLED = _env_bool("CORVUS_METRICS_ENABLED", default=True)
_METRICS_BIND = os.environ.get("CORVUS_METRICS_BIND", "0.0.0.0:9090").strip() or "0.0.0.0:9090"
_METRICS_MULTIPROC_DIR = (
    os.environ.get("CORVUS_METRICS_MULTIPROC_DIR", "").strip()
    or os.environ.get("PROMETHEUS_MULTIPROC_DIR", "").strip()
    or "/tmp/corvus-prometheus-multiproc"
)

if _METRICS_ENABLED:
    # CRITICAL: Must initialize directory and set PROMETHEUS_MULTIPROC_DIR BEFORE any
    # `corvus.*` import (which transitively imports `prometheus_client`), so workers
    # inherit multiprocess MmapedValue mode instead of single-process MutexValue mode.
    try:
        shutil.rmtree(_METRICS_MULTIPROC_DIR, ignore_errors=True)
        os.makedirs(_METRICS_MULTIPROC_DIR, mode=0o700, exist_ok=True)
        os.environ["PROMETHEUS_MULTIPROC_DIR"] = _METRICS_MULTIPROC_DIR
    except Exception:
        pass

import structlog  # noqa: E402

from corvus.audit.logger import (  # noqa: E402
    build_log_renderer,
    build_shared_processors,
    configure_logging,
    get_logger,
    normalize_log_format,
    normalize_log_level,
)

_LEVEL_NAME, _LEVEL_INT = normalize_log_level(os.environ.get("CORVUS_LOG_LEVEL", "INFO"))
_LOG_FORMAT = normalize_log_format(os.environ.get("CORVUS_LOG_FORMAT", "json"))
_ENABLE_GUNICORN_ACCESS_LOG = _env_bool("CORVUS_GUNICORN_ACCESS_LOG", default=False)

_METRICS_SERVER = None

bind = os.environ.get("CORVUS_BIND", "0.0.0.0:8080").strip() or "0.0.0.0:8080"
workers = _env_int("CORVUS_WORKERS", 4, minimum=1)
threads = _env_int("CORVUS_THREADS", 2, minimum=1)
timeout = _env_int("CORVUS_TIMEOUT", 60, minimum=5)
graceful_timeout = _env_int("CORVUS_GRACEFUL_TIMEOUT", 30, minimum=5)
keepalive = _env_int("CORVUS_KEEPALIVE", 5, minimum=1)

loglevel = _LEVEL_NAME.lower()
errorlog = "-"
accesslog = "-" if _ENABLE_GUNICORN_ACCESS_LOG else None
capture_output = True

_shared_processors = build_shared_processors()
_renderer = build_log_renderer(_LOG_FORMAT)

logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "corvus": {
            "()": structlog.stdlib.ProcessorFormatter,
            "foreign_pre_chain": _shared_processors,
            "processors": [
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                _renderer,
            ],
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "corvus",
            "stream": sys.stdout,
        },
    },
    "root": {
        "handlers": ["console"],
        "level": _LEVEL_NAME,
    },
    "loggers": {
        "gunicorn.error": {
            "level": _LEVEL_NAME,
            "handlers": ["console"],
            "propagate": False,
        },
        "gunicorn.access": {
            "level": _LEVEL_NAME,
            "handlers": ["console"],
            "propagate": False,
        },
    },
}


def on_starting(server) -> None:
    configure_logging(_LEVEL_NAME, _LOG_FORMAT)
    if _METRICS_ENABLED:
        try:
            os.makedirs(_METRICS_MULTIPROC_DIR, mode=0o700, exist_ok=True)
        except Exception as exc:
            get_logger("corvus.gunicorn").error(
                "gunicorn_metrics_multiproc_dir_init_failed",
                multiproc_dir=_METRICS_MULTIPROC_DIR,
                error_type=type(exc).__name__,
                exc_info=True,
            )
    get_logger("corvus.gunicorn").info(
        "gunicorn_starting",
        bind=bind,
        workers=workers,
        threads=threads,
        timeout=timeout,
        log_level=_LEVEL_NAME,
        log_format=_LOG_FORMAT,
        gunicorn_access_log=_ENABLE_GUNICORN_ACCESS_LOG,
        metrics_enabled=_METRICS_ENABLED,
        metrics_bind=_METRICS_BIND if _METRICS_ENABLED else None,
    )


def when_ready(server) -> None:
    global _METRICS_SERVER
    log = get_logger("corvus.gunicorn")
    log.info(
        "gunicorn_ready",
        bind=bind,
        workers=workers,
        threads=threads,
        master_pid=os.getpid(),
    )
    if not _METRICS_ENABLED:
        return
    try:
        from corvus.config import CorvusConfig
        from corvus.metrics.server import MetricsServerManager

        cfg = CorvusConfig.from_env()
        manager = MetricsServerManager(cfg, multiproc_dir=_METRICS_MULTIPROC_DIR)
        bound_host, bound_port = manager.start()
        _METRICS_SERVER = manager
        log.info(
            "gunicorn_metrics_server_started",
            metrics_bind=f"{bound_host}:{bound_port}",
            metrics_auth_enabled=bool(cfg.metrics_token),
            metrics_db_stats_enabled=cfg.metrics_db_stats_enabled,
            metrics_db_cache_seconds=cfg.metrics_db_cache_seconds,
            multiproc_dir=_METRICS_MULTIPROC_DIR,
        )
    except Exception as exc:
        # Degrade gracefully: observability failure must never block vault traffic on :8080.
        log.error(
            "gunicorn_metrics_server_start_failed",
            metrics_bind=_METRICS_BIND,
            error_type=type(exc).__name__,
            exc_info=True,
        )


def child_exit(server, worker) -> None:
    if not _METRICS_ENABLED:
        return
    try:
        from prometheus_client import multiprocess

        multiprocess.mark_process_dead(worker.pid)
    except Exception as exc:
        get_logger("corvus.gunicorn").warning(
            "gunicorn_metrics_mark_process_dead_failed",
            worker_pid=worker.pid,
            error_type=type(exc).__name__,
        )


def worker_int(worker) -> None:
    get_logger("corvus.gunicorn").warning("gunicorn_worker_interrupted", worker_pid=worker.pid)


def worker_abort(worker) -> None:
    get_logger("corvus.gunicorn").error("gunicorn_worker_aborted", worker_pid=worker.pid)


def on_exit(server) -> None:
    global _METRICS_SERVER
    if _METRICS_SERVER is not None:
        try:
            _METRICS_SERVER.stop()
        except Exception as exc:
            get_logger("corvus.gunicorn").warning(
                "gunicorn_metrics_server_stop_failed",
                error_type=type(exc).__name__,
            )
        finally:
            _METRICS_SERVER = None
    get_logger("corvus.gunicorn").info("gunicorn_exiting", master_pid=os.getpid())
