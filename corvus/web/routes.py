"""Web UI Blueprint entrypoint registering all focused web route modules."""

from __future__ import annotations

from corvus.web import (  # noqa: F401
    account_routes,
    platform_routes,
    rbac_routes,
    secret_routes,
    vault_routes,
)
from corvus.web.helpers import web_bp

__all__ = ["web_bp"]
