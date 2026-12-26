"""Runtime platform settings loader, validator, and persistence helpers."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping

from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from corvus.audit.logger import get_logger
from corvus.config import CorvusConfig
from corvus.db.models import PlatformSetting

_log = get_logger("corvus.settings")

DEFAULT_BANNER_BG = "#15803d"
DEFAULT_BANNER_FG = "#ffffff"
DEFAULT_PAT_MAX_TTL_DAYS = 0
DEFAULT_AUDIT_RETENTION_DAYS = 90

RUNTIME_SETTING_KEYS: tuple[str, ...] = (
    "reveal_timeout_seconds",
    "expiry_warning_days",
    "eso_audit_dedupe_seconds",
    "sign_out_url",
    "env_banner_text",
    "env_banner_bg",
    "env_banner_fg",
    "pat_max_ttl_days",
    "audit_retention_days",
)

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


@dataclass(frozen=True)
class RuntimePlatformSettings:
    """Merged runtime settings (DB overrides layered on top of CorvusConfig env defaults)."""

    app_name: str
    reveal_timeout_seconds: int
    expiry_warning_days: int
    eso_audit_dedupe_seconds: int
    sign_out_url: str
    env_banner_text: str
    env_banner_bg: str
    env_banner_fg: str
    pat_max_ttl_days: int
    audit_retention_days: int


def _parse_bounded_int(
    raw: str | None,
    *,
    default: int,
    min_value: int,
    max_value: int,
) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError:
        return default
    return max(min_value, min(max_value, parsed))


def validate_hex_color(value: str | None, *, default: str) -> str:
    """Return a strict #RRGGBB hex color or fall back to default."""
    cleaned = (value or "").strip()
    if _HEX_COLOR_RE.fullmatch(cleaned):
        return cleaned.lower()
    return default


def is_valid_sign_out_url(value: str) -> bool:
    """Allow relative paths (/...) or explicit https:// URLs."""
    return value.startswith("/") or value.startswith("https://")


def build_runtime_settings(
    raw_map: Mapping[str, str],
    cfg: CorvusConfig,
) -> RuntimePlatformSettings:
    """Merge a raw key->value map from platform_settings with CorvusConfig defaults."""
    app_name = (raw_map.get("app_name") or "").strip() or "Corvus"
    if len(app_name) > 64:
        app_name = app_name[:64]

    sign_out_raw = (raw_map.get("sign_out_url") or "").strip()
    sign_out_url = sign_out_raw if sign_out_raw and is_valid_sign_out_url(sign_out_raw) else cfg.sign_out_url

    banner_text = (raw_map.get("env_banner_text") or "").strip()[:160]

    return RuntimePlatformSettings(
        app_name=app_name,
        reveal_timeout_seconds=_parse_bounded_int(
            raw_map.get("reveal_timeout_seconds"),
            default=max(5, min(3600, cfg.reveal_timeout_seconds)),
            min_value=5,
            max_value=3600,
        ),
        expiry_warning_days=_parse_bounded_int(
            raw_map.get("expiry_warning_days"),
            default=max(1, min(365, cfg.expiry_warning_days)),
            min_value=1,
            max_value=365,
        ),
        eso_audit_dedupe_seconds=_parse_bounded_int(
            raw_map.get("eso_audit_dedupe_seconds"),
            default=max(0, min(86400, cfg.eso_audit_dedupe_seconds)),
            min_value=0,
            max_value=86400,
        ),
        sign_out_url=sign_out_url,
        env_banner_text=banner_text,
        env_banner_bg=validate_hex_color(raw_map.get("env_banner_bg"), default=DEFAULT_BANNER_BG),
        env_banner_fg=validate_hex_color(raw_map.get("env_banner_fg"), default=DEFAULT_BANNER_FG),
        pat_max_ttl_days=_parse_bounded_int(
            raw_map.get("pat_max_ttl_days"),
            default=DEFAULT_PAT_MAX_TTL_DAYS,
            min_value=0,
            max_value=3650,
        ),
        audit_retention_days=_parse_bounded_int(
            raw_map.get("audit_retention_days"),
            default=DEFAULT_AUDIT_RETENTION_DAYS,
            min_value=1,
            max_value=3650,
        ),
    )


def get_runtime_settings(engine: Engine, cfg: CorvusConfig) -> RuntimePlatformSettings:
    """Load platform_settings from PostgreSQL, falling back to CorvusConfig defaults on any error."""
    raw_map: dict[str, str] = {}
    try:
        with engine.connect() as conn:
            rows = conn.execute(text("SELECT key, value FROM platform_settings")).all()
            for row in rows:
                raw_map[str(row[0])] = str(row[1])
    except Exception as exc:
        _log.warning("runtime_settings_load_failed", error_type=type(exc).__name__)
    return build_runtime_settings(raw_map, cfg)


def upsert_platform_settings(
    session: Session,
    updates: Mapping[str, str],
    *,
    actor_id: str,
) -> None:
    """Persist setting overrides within an active RLS session."""
    now = datetime.now(timezone.utc)
    existing = {
        row.key: row
        for row in session.scalars(
            select(PlatformSetting).where(PlatformSetting.key.in_(list(updates.keys())))
        )
    }
    for key, value in updates.items():
        row = existing.get(key)
        if row is None:
            session.add(
                PlatformSetting(
                    key=key,
                    value=value,
                    updated_at=now,
                    updated_by=actor_id,
                )
            )
        else:
            row.value = value
            row.updated_at = now
            row.updated_by = actor_id


def reset_runtime_platform_settings(session: Session) -> None:
    """Remove runtime/banner overrides so environment defaults take effect (preserves app_name)."""
    rows = session.scalars(
        select(PlatformSetting).where(PlatformSetting.key.in_(list(RUNTIME_SETTING_KEYS)))
    ).all()
    for row in rows:
        session.delete(row)
