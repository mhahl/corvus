"""Gunicorn runtime configuration with unified Corvus structlog container logging.

Loaded via `gunicorn --config python:corvus.gunicorn_conf corvus:create_app()`.
Routes Gunicorn's own logs through Corvus's `structlog` formatter so container
stdout stays 100% uniform (JSON by default, or human-readable console when
`CORVUS_LOG_FORMAT=console`) and honors `CORVUS_LOG_LEVEL`.
"""
from __future__ import annotations

import os
import sys

import structlog

from corvus.audit.logger import (
    build_log_renderer,
    build_shared_processors,
    configure_logging,
    get_logger,
    normalize_log_format,
    normalize_log_level,
)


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


_LEVEL_NAME, _LEVEL_INT = normalize_log_level(os.environ.get("CORVUS_LOG_LEVEL", "INFO"))
_LOG_FORMAT = normalize_log_format(os.environ.get("CORVUS_LOG_FORMAT", "json"))
_ENABLE_GUNICORN_ACCESS_LOG = _env_bool("CORVUS_GUNICORN_ACCESS_LOG", default=False)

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
    get_logger("corvus.gunicorn").info(
        "gunicorn_starting",
        bind=bind,
        workers=workers,
        threads=threads,
        timeout=timeout,
        log_level=_LEVEL_NAME,
        log_format=_LOG_FORMAT,
        gunicorn_access_log=_ENABLE_GUNICORN_ACCESS_LOG,
    )


def when_ready(server) -> None:
    get_logger("corvus.gunicorn").info(
        "gunicorn_ready",
        bind=bind,
        workers=workers,
        threads=threads,
        master_pid=os.getpid(),
    )


def worker_int(worker) -> None:
    get_logger("corvus.gunicorn").warning("gunicorn_worker_interrupted", worker_pid=worker.pid)


def worker_abort(worker) -> None:
    get_logger("corvus.gunicorn").error("gunicorn_worker_aborted", worker_pid=worker.pid)


def on_exit(server) -> None:
    get_logger("corvus.gunicorn").info("gunicorn_exiting", master_pid=os.getpid())
