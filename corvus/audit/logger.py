from __future__ import annotations

import json
import logging
import re
from typing import Any

import structlog
from sqlalchemy import Engine, text

SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|private_key|passphrase|token|authorization|proxy_secret|dek|kek|cookie)",
    re.IGNORECASE,
)
SAFE_AUDIT_KEYS = frozenset({"token_prefix"})
TOKEN_VALUE_PATTERN = re.compile(r"corvus_(ma|pat)_[A-Za-z0-9_-]+")


def redact_sensitive_dict(data: Any) -> Any:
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
    if isinstance(data, str):
        return TOKEN_VALUE_PATTERN.sub(r"corvus_\1_[REDACTED]", data)
    return data


def _redact_processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    return redact_sensitive_dict(event_dict)


def configure_logging(log_level: str = "INFO") -> None:
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(format="%(message)s", level=level)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _redact_processor,
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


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
    log = structlog.get_logger("corvus.audit")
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
        structlog.get_logger("corvus.audit").exception("audit_db_write_failed")
        return None
