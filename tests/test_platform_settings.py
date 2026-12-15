"""Unit tests for runtime platform_settings merging, validation, and bounds."""
from __future__ import annotations

from corvus.config import CorvusConfig
from corvus.settings import (
    DEFAULT_AUDIT_RETENTION_DAYS,
    DEFAULT_BANNER_BG,
    DEFAULT_BANNER_FG,
    DEFAULT_PAT_MAX_TTL_DAYS,
    build_runtime_settings,
    is_valid_sign_out_url,
    validate_hex_color,
)


def _sample_config() -> CorvusConfig:
    return CorvusConfig(
        database_url="postgresql+psycopg://app:app@localhost:5432/corvus",
        migrator_database_url="postgresql+psycopg://mig:mig@localhost:5432/corvus",
        flask_secret_key="test-flask-secret",
        proxy_secret="test-proxy-secret",
        require_proxy_secret=True,
        master_keys={1: b"\x00" * 32},
        active_key_version=1,
        reveal_timeout_seconds=45,
        expiry_warning_days=21,
        eso_audit_dedupe_seconds=120,
        sign_out_url="/oauth2/sign_out",
    )


def test_build_runtime_settings_falls_back_to_config_defaults():
    cfg = _sample_config()
    runtime = build_runtime_settings({}, cfg)

    assert runtime.app_name == "Corvus"
    assert runtime.reveal_timeout_seconds == 45
    assert runtime.expiry_warning_days == 21
    assert runtime.eso_audit_dedupe_seconds == 120
    assert runtime.sign_out_url == "/oauth2/sign_out"
    assert runtime.env_banner_text == ""
    assert runtime.env_banner_bg == DEFAULT_BANNER_BG
    assert runtime.env_banner_fg == DEFAULT_BANNER_FG
    assert runtime.pat_max_ttl_days == DEFAULT_PAT_MAX_TTL_DAYS
    assert runtime.audit_retention_days == DEFAULT_AUDIT_RETENTION_DAYS


def test_build_runtime_settings_applies_db_overrides_and_clamps():
    cfg = _sample_config()
    runtime = build_runtime_settings(
        {
            "app_name": "Secret Server",
            "reveal_timeout_seconds": "99999",
            "expiry_warning_days": "0",
            "eso_audit_dedupe_seconds": "600",
            "sign_out_url": "https://auth.example.com/logout",
            "env_banner_text": "PRE-PROD // INTERNAL",
            "env_banner_bg": "#B91C1C",
            "env_banner_fg": "#FFFFFF",
            "pat_max_ttl_days": "30",
            "audit_retention_days": "180",
        },
        cfg,
    )

    assert runtime.app_name == "Secret Server"
    assert runtime.reveal_timeout_seconds == 3600
    assert runtime.expiry_warning_days == 1
    assert runtime.eso_audit_dedupe_seconds == 600
    assert runtime.sign_out_url == "https://auth.example.com/logout"
    assert runtime.env_banner_text == "PRE-PROD // INTERNAL"
    assert runtime.env_banner_bg == "#b91c1c"
    assert runtime.env_banner_fg == "#ffffff"
    assert runtime.pat_max_ttl_days == 30
    assert runtime.audit_retention_days == 180


def test_validate_hex_color_and_sign_out_url_reject_unsafe_values():
    assert validate_hex_color("red; background: url(x)", default=DEFAULT_BANNER_BG) == DEFAULT_BANNER_BG
    assert validate_hex_color("#12abEF", default=DEFAULT_BANNER_BG) == "#12abef"
    assert is_valid_sign_out_url("/oauth2/sign_out") is True
    assert is_valid_sign_out_url("https://idp.example.com/logout") is True
    assert is_valid_sign_out_url("javascript:alert(1)") is False
