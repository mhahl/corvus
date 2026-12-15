from __future__ import annotations

import re
import uuid

from sqlalchemy import text
from sqlalchemy.orm import Session

NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class CorvusError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class PermissionDeniedError(CorvusError):
    def __init__(self, message: str = "Permission denied") -> None:
        super().__init__(message, status_code=403)


class NotFoundError(CorvusError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(message, status_code=404)


def validate_node_name(name: str) -> str:
    cleaned = name.strip()
    if not NODE_NAME_RE.match(cleaned):
        raise CorvusError(
            "Name must start with an alphanumeric character and contain only letters, digits, '.', '_', or '-' (max 128 chars)."
        )
    return cleaned


def normalize_path(path: str) -> str:
    cleaned = "/" + path.strip().strip("/")
    if cleaned == "/":
        return "/"
    return cleaned


def escape_sql_like(value: str) -> str:
    """Escape SQL LIKE/ILIKE metacharacters ('\\', '%', '_') for literal prefix/substring matching."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def has_permission(
    session: Session,
    target_ltree: str | None,
    resource: str,
    verb: str,
) -> bool:
    result = session.execute(
        text("SELECT app.has_permission(CAST(:ltree AS ltree), :resource, :verb)"),
        {"ltree": target_ltree, "resource": resource, "verb": verb},
    ).scalar_one()
    return bool(result)


def record_node_access(session: Session, node_id: uuid.UUID) -> bool:
    result = session.execute(
        text("SELECT app.record_node_access(:node_id)"),
        {"node_id": node_id},
    ).scalar_one()
    return bool(result)
