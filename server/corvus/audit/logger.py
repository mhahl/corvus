from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import os
import re
import sys
from typing import Any
from urllib.parse import urlsplit

import structlog
from sqlalchemy import Engine, text

SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|private_key|passphrase|token|authorization|proxy_secret|dek|kek|cookie|master_key)",
    re.IGNORECASE,
)
SAFE_AUDIT_KEYS = frozenset(
    {
        "token_prefix",
        "secret_type",
        "secret_type_id",
        "preserved_secret_fields",
        "require_proxy_secret",
        "active_key_version",
        "loaded_key_versions",
        "auth_method",
    }
)
TOKEN_VALUE_PATTERN = re.compile(r"corvus_(ma|pat)_[A-Za-z0-9_-]+")
VALID_LOG_LEVELS = frozenset({"CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG"})


def redact_sensitive_dict(data: Any) -> Any:
    """Recursively redact sensitive keys and Corvus Bearer tokens before logging or persisting."""
    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for k, v in data.items():
            k_str = str(k)
            if k_str.lower() not in SAFE_AUDIT_KEYS and SENSITIVE_KEY_PATTERN.search(k_str):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_sensitive_dict(v)
        return cleaned
    if isinstance(data, list):
        return [redact_sensitive_dict(item) for item in data]
    if isinstance(data, tuple):
        return [redact_sensitive_dict(item) for item in data]
    if isinstance(data, str):
        return TOKEN_VALUE_PATTERN.sub(r"corvus_\1_[REDACTED]", data)
    return data


def _redact_processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    return redact_sensitive_dict(event_dict)


def normalize_log_level(raw_level: str | None, default: str = "INFO") -> tuple[str, int]:
    """Normalize a log level name (e.g. 'debug', 'WARN') into (canonical_name, stdlib_int)."""
    cleaned = (raw_level or default).strip().upper()
    if cleaned == "WARN":
        cleaned = "WARNING"
    if cleaned not in VALID_LOG_LEVELS:
        cleaned = default.upper()
    return cleaned, getattr(logging, cleaned, logging.INFO)


def normalize_log_format(raw_format: str | None = None) -> str:
    """Resolve log renderer format: 'json' (default, container-friendly) or 'console'."""
    val = (raw_format if raw_format is not None else os.environ.get("CORVUS_LOG_FORMAT", "json")).strip().lower()
    if val in {"console", "text", "pretty", "dev"}:
        return "console"
    return "json"


def build_shared_processors() -> list[Any]:
    """Return structlog processors shared by both structlog and bridged stdlib/Gunicorn loggers."""
    return [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _redact_processor,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]


def build_log_renderer(log_format: str) -> Any:
    """Return the final structlog renderer for the requested format."""
    if normalize_log_format(log_format) == "console":
        return structlog.dev.ConsoleRenderer(colors=bool(getattr(sys.stdout, "isatty", lambda: False)()))
    return structlog.processors.JSONRenderer()


def describe_db_target(database_url: str) -> dict[str, Any]:
    """Extract non-sensitive connection metadata (host, port, database, user) for startup logs."""
    try:
        parsed = urlsplit(database_url)
        return {
            "db_host": parsed.hostname or "unknown",
            "db_port": parsed.port or 5432,
            "db_name": (parsed.path or "").lstrip("/") or "unknown",
            "db_user": parsed.username or "unknown",
        }
    except Exception:
        return {"db_host": "unknown", "db_port": 5432, "db_name": "unknown", "db_user": "unknown"}


def configure_logging(log_level: str = "INFO", log_format: str | None = None) -> None:
    """Configure unified structlog + stdlib logging to stdout with sensitive-field redaction.

    All application (`corvus.*`) and third-party stdlib loggers (Flask, Werkzeug,
    Gunicorn, Alembic, SQLAlchemy) emit through the same `ProcessorFormatter` so
    container logs stay uniform, timestamped (UTC ISO-8601), request-correlated,
    and safe from accidental credential leakage.
    """
    level_name, level = normalize_log_level(log_level)
    resolved_format = normalize_log_format(log_format)
    shared_processors = build_shared_processors()
    renderer = build_log_renderer(resolved_format)

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(level)

    # Keep noisy library loggers quiet unless explicitly diagnosing at DEBUG level.
    noisy_level = logging.INFO if level <= logging.DEBUG else logging.WARNING
    for noisy_name in ("urllib3", "botocore", "boto3", "s3transfer", "werkzeug"):
        logging.getLogger(noisy_name).setLevel(noisy_level)
    # SQLAlchemy SQL echo is opt-in via CORVUS_SQL_ECHO to avoid flooding DEBUG logs.
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("alembic").setLevel(logging.INFO if level <= logging.INFO else level)

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )

    get_logger("corvus.logging").debug(
        "logging_configured",
        log_level=level_name,
        log_format=resolved_format,
    )


def get_logger(name: str = "corvus") -> Any:
    """Return a bound structlog stdlib logger for the given Corvus subsystem."""
    return structlog.stdlib.get_logger(name)


def write_audit_event(
    engine: Engine,
    *,
    actor_type: str,
    actor_id: str,
    actor_groups: list[str] | tuple[str, ...] = (),
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    resource_path: str | None = None,
    status: str = "allow",
    source_ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> int | None:
    """Persist an immutable audit log record in an independent transaction and emit structured JSON."""
    safe_details = redact_sensitive_dict(details or {})
    groups_list = list(actor_groups)
    log = get_logger("corvus.audit")
    log.info(
        "audit_event",
        actor_type=actor_type,
        actor_id=actor_id,
        actor_groups=groups_list,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_path=resource_path,
        status=status,
        source_ip=source_ip,
        details=safe_details,
    )

    from corvus.metrics.registry import record_audit_db_failure, record_audit_event

    record_audit_event(action=action, status=status)

    try:
        with engine.begin() as conn:
            row_id = conn.execute(
                text(
                    """
                    SELECT app.write_audit_log(
                        :actor_type,
                        :actor_id,
                        CAST(:actor_groups AS jsonb),
                        :action,
                        :resource_type,
                        :resource_id,
                        :resource_path,
                        :status,
                        :source_ip,
                        CAST(:details AS jsonb)
                    )
                    """
                ),
                {
                    "actor_type": actor_type,
                    "actor_id": actor_id,
                    "actor_groups": json.dumps(groups_list),
                    "action": action,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "resource_path": resource_path,
                    "status": status,
                    "source_ip": source_ip,
                    "details": json.dumps(safe_details),
                },
            ).scalar_one()
            return int(row_id)
    except Exception:
        record_audit_db_failure()
        get_logger("corvus.audit").exception("audit_db_write_failed")
        return None


def escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE/ILIKE metacharacters ('\\', '%', '_') for literal substring matching."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def parse_audit_datetime(raw: str, *, end_of_day: bool = False) -> datetime | None:
    """Parse YYYY-MM-DD or ISO-8601 timestamp into UTC datetime."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) == 10:
        dt = datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if end_of_day:
            dt = dt + timedelta(days=1) - timedelta(microseconds=1)
        return dt
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def apply_audit_log_filters(
    stmt: Any,
    audit_model: Any,
    *,
    action: str = "",
    actor: str = "",
    status: str = "",
    path_q: str = "",
    date_from: str = "",
    date_to: str = "",
    strict_dates: bool = False,
) -> Any:
    """Apply consistent audit log filters across Web UI and REST API v1."""
    if action:
        stmt = stmt.where(audit_model.action == action)
    if actor:
        stmt = stmt.where(audit_model.actor_id.ilike(f"%{escape_like_pattern(actor)}%", escape="\\"))
    if status:
        stmt = stmt.where(audit_model.status == status)
    if path_q:
        stmt = stmt.where(audit_model.resource_path.ilike(f"%{escape_like_pattern(path_q)}%", escape="\\"))
    if date_from:
        try:
            dt_from = parse_audit_datetime(date_from, end_of_day=False)
        except ValueError:
            if strict_dates:
                raise
            dt_from = None
        if dt_from is not None:
            stmt = stmt.where(audit_model.timestamp >= dt_from)
    if date_to:
        try:
            dt_to = parse_audit_datetime(date_to, end_of_day=True)
        except ValueError:
            if strict_dates:
                raise
            dt_to = None
        if dt_to is not None:
            stmt = stmt.where(audit_model.timestamp <= dt_to)
    return stmt
