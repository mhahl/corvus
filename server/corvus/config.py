from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_master_keys() -> tuple[dict[int, bytes], int]:
    """Parse versioned master KEKs from CORVUS_MASTER_KEYS_JSON or CORVUS_MASTER_KEY."""
    keys_json = os.environ.get("CORVUS_MASTER_KEYS_JSON", "").strip()
    if keys_json:
        raw = json.loads(keys_json)
        if not isinstance(raw, dict) or not raw:
            raise ValueError("CORVUS_MASTER_KEYS_JSON must be a non-empty JSON object mapping version ints to base64 keys")
        keys: dict[int, bytes] = {}
        for ver_str, b64_key in raw.items():
            ver = int(ver_str)
            key_bytes = base64.b64decode(b64_key)
            if len(key_bytes) != 32:
                raise ValueError(f"Master key version {ver} must decode to exactly 32 bytes (256 bits)")
            keys[ver] = key_bytes
        active_ver = int(os.environ.get("CORVUS_ACTIVE_KEY_VERSION", str(max(keys))))
        if active_ver not in keys:
            raise ValueError(f"CORVUS_ACTIVE_KEY_VERSION={active_ver} not found in CORVUS_MASTER_KEYS_JSON")
        return keys, active_ver

    single_key = os.environ.get("CORVUS_MASTER_KEY", "").strip()
    if single_key:
        key_bytes = base64.b64decode(single_key)
        if len(key_bytes) != 32:
            raise ValueError("CORVUS_MASTER_KEY must be base64-encoded 32 bytes (256 bits)")
        return {1: key_bytes}, 1

    raise ValueError(
        "No master encryption key configured. Set CORVUS_MASTER_KEY or CORVUS_MASTER_KEYS_JSON."
    )


@dataclass(frozen=True)
class CorvusConfig:
    database_url: str
    migrator_database_url: str
    flask_secret_key: str
    proxy_secret: str
    require_proxy_secret: bool
    master_keys: dict[int, bytes] = field(repr=False)
    active_key_version: int = 1
    bootstrap_admin_group: str = ""
    bootstrap_admin_user: str = ""
    reveal_timeout_seconds: int = 60
    expiry_warning_days: int = 30
    csrf_cookie_secure: bool = True
    log_level: str = "INFO"
    log_format: str = "json"
    sql_echo: bool = False
    environment: str = "production"
    eso_audit_dedupe_seconds: int = 300
    sign_out_url: str = "/oauth2/sign_out"
    metrics_enabled: bool = True
    metrics_bind: str = "0.0.0.0:9090"
    metrics_token: str = field(default="", repr=False)
    metrics_db_stats_enabled: bool = True
    metrics_db_cache_seconds: int = 15
    metrics_multiproc_dir: str = ""

    @classmethod
    def from_env(cls) -> "CorvusConfig":
        db_url = os.environ.get(
            "CORVUS_DATABASE_URL",
            "postgresql+psycopg://corvus_app:corvus_app_dev@localhost:5432/corvus",
        )
        migrator_url = os.environ.get(
            "CORVUS_MIGRATOR_DATABASE_URL",
            os.environ.get(
                "DATABASE_URL",
                "postgresql+psycopg://corvus_migrator:corvus_migrator_dev@localhost:5432/corvus",
            ),
        )
        flask_secret = os.environ.get("CORVUS_FLASK_SECRET_KEY", "").strip()
        if not flask_secret:
            raise ValueError("CORVUS_FLASK_SECRET_KEY must be set")

        proxy_secret = os.environ.get("CORVUS_PROXY_SECRET", "").strip()
        require_proxy_secret = _parse_bool(os.environ.get("CORVUS_REQUIRE_PROXY_SECRET"), default=True)
        if require_proxy_secret and not proxy_secret:
            raise ValueError("CORVUS_PROXY_SECRET must be set when CORVUS_REQUIRE_PROXY_SECRET is true")

        master_keys, active_ver = _parse_master_keys()

        raw_cache_secs = os.environ.get("CORVUS_METRICS_DB_CACHE_SECONDS", "15").strip()
        try:
            metrics_db_cache_seconds = max(0, min(300, int(raw_cache_secs)))
        except ValueError:
            metrics_db_cache_seconds = 15

        metrics_multiproc_dir = (
            os.environ.get("CORVUS_METRICS_MULTIPROC_DIR", "").strip()
            or os.environ.get("PROMETHEUS_MULTIPROC_DIR", "").strip()
        )

        return cls(
            database_url=db_url,
            migrator_database_url=migrator_url,
            flask_secret_key=flask_secret,
            proxy_secret=proxy_secret,
            require_proxy_secret=require_proxy_secret,
            master_keys=master_keys,
            active_key_version=active_ver,
            bootstrap_admin_group=os.environ.get("CORVUS_BOOTSTRAP_ADMIN_GROUP", "").strip(),
            bootstrap_admin_user=os.environ.get("CORVUS_BOOTSTRAP_ADMIN_USER", "").strip(),
            reveal_timeout_seconds=int(os.environ.get("CORVUS_REVEAL_TIMEOUT_SECONDS", "60")),
            expiry_warning_days=max(1, int(os.environ.get("CORVUS_EXPIRY_WARNING_DAYS", "30"))),
            csrf_cookie_secure=_parse_bool(os.environ.get("CORVUS_CSRF_COOKIE_SECURE"), default=True),
            log_level=os.environ.get("CORVUS_LOG_LEVEL", "INFO").strip().upper() or "INFO",
            log_format=(os.environ.get("CORVUS_LOG_FORMAT", "json").strip().lower() or "json"),
            sql_echo=_parse_bool(os.environ.get("CORVUS_SQL_ECHO"), default=False),
            environment=os.environ.get("CORVUS_ENV", "production"),
            eso_audit_dedupe_seconds=max(0, int(os.environ.get("CORVUS_ESO_AUDIT_DEDUPE_SECONDS", "300"))),
            sign_out_url=os.environ.get("CORVUS_SIGN_OUT_URL", "/oauth2/sign_out").strip() or "/oauth2/sign_out",
            metrics_enabled=_parse_bool(os.environ.get("CORVUS_METRICS_ENABLED"), default=True),
            metrics_bind=os.environ.get("CORVUS_METRICS_BIND", "0.0.0.0:9090").strip() or "0.0.0.0:9090",
            metrics_token=os.environ.get("CORVUS_METRICS_TOKEN", "").strip(),
            metrics_db_stats_enabled=_parse_bool(os.environ.get("CORVUS_METRICS_DB_STATS_ENABLED"), default=True),
            metrics_db_cache_seconds=metrics_db_cache_seconds,
            metrics_multiproc_dir=metrics_multiproc_dir,
        )
